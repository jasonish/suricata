/* Copyright (C) 2026 Open Information Security Foundation
 *
 * You can copy, redistribute or modify this Program under the terms of
 * the GNU General Public License version 2 as published by the Free
 * Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * version 2 along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA
 * 02110-1301, USA.
 */

//! DNP3 object definitions and the generic point decoder and EVE logger.
//!
//! Every supported group/variation is described by an [`ObjectDef`]:
//! the ordered list of fields on the wire, whether the points are
//! packed bits, and the qualifier constraints. The definitions
//! themselves live in [`super::object_table`]. The decoder reads from
//! a bounded little-endian cursor and appends points to the caller's
//! vector; on failure the points decoded so far are kept and `false`
//! is returned. Points hold one [`Value`] per field, which the logger
//! emits under the field names.
//!
//! EVE logging keeps the key names and presence rules of the former C
//! logger: empty byte arrays omit their key, and a four character
//! vendor code is logged up to its first NUL and only when it is valid
//! UTF-8.

use super::object::{until_nul, DecodeStatus, Point};
use super::object_table::OBJECTS;
use super::reader::*;
use crate::jsonbuilder::{JsonBuilder, JsonError};

use self::Kind::*;

/// Where a variable length field takes its length from.
#[derive(Debug, PartialEq, Eq)]
pub enum Len {
    /// An integer field decoded earlier in the same point.
    Field(&'static str),
    /// The qualifier's object size prefix minus the bytes already
    /// consumed by the point.
    Prefix,
}

/// Wire encoding of a field.
#[derive(Debug, PartialEq, Eq)]
pub enum Kind {
    U8,
    U16,
    OptionalU16,
    U24,
    U32,
    I16,
    I32,
    F32,
    F64,
    /// 48-bit absolute or relative time.
    Time,
    /// One octet of bit fields, least significant bit first, as
    /// (name, width) pairs.
    Bits(&'static [(&'static str, u8)]),
    /// Four character string.
    Vstr4,
    /// Byte array logged as base64.
    Bytes(Len),
    /// Character array logged as a string; a length taken from the
    /// prefix must stay below `max`.
    Chars {
        len: Len,
        max: usize,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub struct FieldDef {
    pub name: &'static str,
    pub kind: Kind,
}

/// Description of one group/variation.
#[derive(Debug, PartialEq, Eq)]
pub struct ObjectDef {
    pub group: u8,
    pub variation: u8,
    /// Width in bits of the single packed field, for objects whose
    /// points are packed into octets.
    pub packed: Option<u8>,
    /// Required qualifier prefix code, if any.
    pub require_prefix_code: Option<u8>,
    /// Whether the qualifier must carry an object size prefix.
    pub require_size_prefix: bool,
    pub fields: &'static [FieldDef],
}

/// Look up the definition of a group/variation.
pub fn find_object(group: u8, variation: u8) -> Option<&'static ObjectDef> {
    OBJECTS
        .binary_search_by_key(&(group, variation), |o| (o.group, o.variation))
        .ok()
        .map(|i| &OBJECTS[i])
}

/// A decoded field value.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    U8(u8),
    U16(u16),
    U32(u32),
    U64(u64),
    I16(i16),
    I32(i32),
    F32(f32),
    F64(f64),
    /// The raw octet of a bit field group.
    Bits(u8),
    Bytes(Vec<u8>),
    Chars(Vec<u8>),
    Vstr4([u8; 4]),
}

impl Value {
    fn as_len(&self) -> Option<usize> {
        match self {
            Value::U8(v) => Some(usize::from(*v)),
            Value::U16(v) => Some(usize::from(*v)),
            Value::U32(v) => Some(*v as usize),
            _ => None,
        }
    }
}

/// Read a value or abort the decoder with `false`.
macro_rules! try_read {
    ($e:expr) => {
        match $e {
            Some(v) => v,
            None => return false,
        }
    };
}

/// The length held by an earlier integer field of the point.
fn length_field(def: &ObjectDef, values: &[Value], name: &str) -> Option<usize> {
    let index = def.fields.iter().position(|f| f.name == name)?;
    values.get(index)?.as_len()
}

/// Decode the fields of one point. `offset` is the cursor length right
/// after the prefix, from which the bytes consumed so far are derived
/// for prefix-sized fields.
fn decode_fields(
    def: &ObjectDef, buf: &mut &[u8], prefix: u32, offset: usize, values: &mut Vec<Value>,
) -> bool {
    for field in def.fields {
        let value = match &field.kind {
            U8 => Value::U8(try_read!(read_u8(buf))),
            // A status-only file object ends immediately after the name.
            OptionalU16 if buf.is_empty() => Value::U16(0),
            OptionalU16 | U16 => Value::U16(try_read!(read_u16(buf))),
            U24 => Value::U32(try_read!(read_u24(buf))),
            U32 => Value::U32(try_read!(read_u32(buf))),
            I16 => Value::I16(try_read!(read_i16(buf))),
            I32 => Value::I32(try_read!(read_i32(buf))),
            F32 => Value::F32(try_read!(read_f32(buf))),
            F64 => Value::F64(try_read!(read_f64(buf))),
            Time => Value::U64(try_read!(read_u48(buf))),
            Bits(_) => Value::Bits(try_read!(read_u8(buf))),
            Vstr4 => {
                let b = try_read!(read_bytes(buf, 4));
                Value::Vstr4([b[0], b[1], b[2], b[3]])
            }
            Bytes(len) => {
                let len = match len {
                    Len::Prefix => {
                        let consumed = offset - buf.len();
                        if (prefix as usize) < consumed {
                            return false;
                        }
                        // The C decoder stored this length in 16 bits.
                        ((prefix as usize) - consumed) as u16 as usize
                    }
                    Len::Field(name) => try_read!(length_field(def, values, name)),
                };
                Value::Bytes(try_read!(read_bytes(buf, len)).to_vec())
            }
            Chars { len, max } => {
                let len = match len {
                    Len::Prefix => {
                        let consumed = offset - buf.len();
                        if (prefix as usize) < consumed || (prefix as usize) - consumed >= *max {
                            return false;
                        }
                        (prefix as usize) - consumed
                    }
                    Len::Field(name) => try_read!(length_field(def, values, name)),
                };
                Value::Chars(try_read!(read_bytes(buf, len)).to_vec())
            }
        };
        values.push(value);
    }
    true
}

/// Decode `count` points of an object whose points are not packed.
fn decode_points(
    def: &'static ObjectDef, buf: &mut &[u8], prefix_code: u8, start: u32, count: u32,
    points: &mut Vec<Point>,
) -> bool {
    if let Some(code) = def.require_prefix_code {
        if prefix_code != code {
            return false;
        }
    }
    if def.require_size_prefix && !prefix_is_size(prefix_code) {
        return false;
    }
    if (buf.len() as u64) < u64::from(count / 8) {
        return false;
    }
    let mut point_index = start;
    let mut remaining = count;
    while remaining > 0 {
        remaining -= 1;
        let prefix = try_read!(read_prefix(buf, prefix_code));
        let offset = buf.len();
        let mut values = Vec::with_capacity(def.fields.len());
        if !decode_fields(def, buf, prefix, offset, &mut values) {
            return false;
        }
        points.push(Point::new(point_index, prefix_code, prefix, def, values));
        point_index = point_index.wrapping_add(1);
    }
    true
}

/// Decode `count` points of an object whose points are packed into
/// octets, `width` bits each. The prefix, if any, is read once for the
/// whole object.
fn decode_packed(
    def: &'static ObjectDef, width: u8, buf: &mut &[u8], prefix_code: u8, start: u32, count: u32,
    points: &mut Vec<Point>,
) -> bool {
    let prefix = try_read!(read_prefix(buf, prefix_code));
    let mask = (1u8 << width) - 1;
    let mut point_index = start;
    let mut remaining = count;
    while remaining > 0 {
        let octet = try_read!(read_u8(buf));
        let mut shift = 0;
        while shift < 8 && remaining > 0 {
            let values = vec![Value::U8((octet >> shift) & mask)];
            points.push(Point::new(point_index, prefix_code, prefix, def, values));
            remaining -= 1;
            point_index = point_index.wrapping_add(1);
            shift += width;
        }
    }
    true
}

/// Decode the points of one object header, appending to `points`.
pub fn decode_object(
    group: u8, variation: u8, buf: &mut &[u8], prefix_code: u8, start: u32, count: u32,
    points: &mut Vec<Point>,
) -> DecodeStatus {
    let Some(def) = find_object(group, variation) else {
        return DecodeStatus::Unknown;
    };
    let ok = match def.packed {
        Some(width) => decode_packed(def, width, buf, prefix_code, start, count, points),
        None => decode_points(def, buf, prefix_code, start, count, points),
    };
    if ok {
        DecodeStatus::Ok
    } else {
        DecodeStatus::Malformed
    }
}

impl Point {
    /// The value of a field, or of a bit field, by name.
    #[cfg(test)]
    pub fn get(&self, name: &str) -> Option<Value> {
        for (field, value) in self.def.fields.iter().zip(&self.values) {
            if let (Bits(subs), Value::Bits(octet)) = (&field.kind, value) {
                let mut shift = 0;
                for (sub, width) in *subs {
                    if *sub == name {
                        return Some(Value::U8((octet >> shift) & ((1u8 << width) - 1)));
                    }
                    shift += width;
                }
            } else if field.name == name {
                return Some(value.clone());
            }
        }
        None
    }

    /// Log the fields into the current JSON object.
    pub fn log(&self, jb: &mut JsonBuilder) -> Result<(), JsonError> {
        for (field, value) in self.def.fields.iter().zip(&self.values) {
            match (&field.kind, value) {
                (Bits(subs), Value::Bits(octet)) => {
                    let mut shift = 0;
                    for (name, width) in *subs {
                        jb.set_uint(name, (octet >> shift) & ((1u8 << width) - 1))?;
                        shift += width;
                    }
                }
                (_, Value::U8(v)) => {
                    jb.set_uint(field.name, *v)?;
                }
                (_, Value::U16(v)) => {
                    jb.set_uint(field.name, *v)?;
                }
                (_, Value::U32(v)) => {
                    jb.set_uint(field.name, *v)?;
                }
                (_, Value::U64(v)) => {
                    jb.set_uint(field.name, *v)?;
                }
                (_, Value::I16(v)) => {
                    jb.set_int(field.name, i64::from(*v))?;
                }
                (_, Value::I32(v)) => {
                    jb.set_int(field.name, i64::from(*v))?;
                }
                (_, Value::F32(v)) => {
                    jb.set_float(field.name, f64::from(*v))?;
                }
                (_, Value::F64(v)) => {
                    jb.set_float(field.name, *v)?;
                }
                (_, Value::Bytes(b)) => {
                    if !b.is_empty() {
                        jb.set_base64(field.name, b)?;
                    }
                }
                (_, Value::Chars(c)) => {
                    if c.is_empty() {
                        jb.set_string(field.name, "")?;
                    } else {
                        jb.set_string_from_bytes(field.name, c)?;
                    }
                }
                (_, Value::Vstr4(v)) => {
                    if let Ok(s) = std::str::from_utf8(until_nul(v)) {
                        jb.set_string(field.name, s)?;
                    }
                }
                (_, Value::Bits(_)) => {}
            }
        }
        Ok(())
    }


}

#[cfg(test)]
mod tests {
    use super::*;
    fn log_point(point: &Point) -> String {
        let mut jb = JsonBuilder::try_new_object().unwrap();
        point.log(&mut jb).unwrap();
        jb.close().unwrap();
        jb.as_str().to_owned()
    }

    fn decode(
        group: u8, variation: u8, input: &[u8], prefix_code: u8, start: u32, count: u32,
    ) -> (DecodeStatus, Vec<Point>, usize) {
        let mut buf = input;
        let mut points = Vec::new();
        let status = decode_object(
            group,
            variation,
            &mut buf,
            prefix_code,
            start,
            count,
            &mut points,
        );
        (status, points, input.len() - buf.len())
    }

    #[test]
    fn file_status_with_optional_data_length() {
        let mut input = vec![0; 34];
        input[0] = 1;
        input.push(b'x');
        let (result, points, used) = decode(70, 1, &input, 0, 0, 1);
        assert_eq!(result, DecodeStatus::Ok);
        assert_eq!(used, input.len());
        assert_eq!(points[0].get("data_size"), Some(Value::U16(0)));
        input.push(1);
        assert_ne!(decode(70, 1, &input, 0, 0, 1).0, DecodeStatus::Ok);
        input.extend([0, b'z']);
        let (result, points, _) = decode(70, 1, &input, 0, 0, 1);
        assert_eq!(result, DecodeStatus::Ok);
        assert_eq!(points[0].get("data"), Some(Value::Chars(vec![b'z'])));
    }

    #[test]
    fn test_counter_with_flags() {
        // G20V1: flags octet then 32-bit little-endian count.
        let input = [0x21, 0x10, 0x00, 0x00, 0x00, 0x81, 0xff, 0xff, 0xff, 0xff];
        let (status, points, consumed) = decode(20, 1, &input, 0, 7, 2);
        assert_eq!(status, DecodeStatus::Ok);
        assert_eq!(consumed, 10);
        assert_eq!(points.len(), 2);
        assert_eq!(points[0].index, 7);
        assert_eq!(points[0].prefix, 0);
        assert_eq!(points[0].size, 0);
        assert_eq!(points[0].get("online"), Some(Value::U8(1)));
        assert_eq!(points[0].get("restart"), Some(Value::U8(0)));
        assert_eq!(points[0].get("rollover"), Some(Value::U8(1)));
        assert_eq!(points[0].get("count"), Some(Value::U32(16)));
        assert_eq!(points[0].get("nosuchfield"), None);
        assert_eq!(points[1].index, 8);
        assert_eq!(points[1].get("online"), Some(Value::U8(1)));
        assert_eq!(points[1].get("reserved0"), Some(Value::U8(1)));
        assert_eq!(points[1].get("count"), Some(Value::U32(u32::MAX)));
        assert_eq!(
            log_point(&points[0]),
            r#"{"online":1,"restart":0,"comm_lost":0,"remote_forced":0,"local_forced":0,"rollover":1,"discontinuity":0,"reserved0":0,"count":16}"#
        );
    }

    #[test]
    fn test_counter_event_with_time_and_index_prefix() {
        // G22V5 with a 2 byte index prefix (qualifier prefix code 2):
        // index, flags, count, 48-bit time.
        let input = [
            0x34, 0x12, // index 0x1234
            0x01, // flags
            0x78, 0x56, 0x34, 0x12, // count
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, // time
        ];
        let (status, points, consumed) = decode(22, 5, &input, 2, 0, 1);
        assert_eq!(status, DecodeStatus::Ok);
        assert_eq!(consumed, input.len());
        assert_eq!(points[0].index, 0x1234);
        assert_eq!(points[0].prefix, 0x1234);
        assert_eq!(points[0].size, 0);
        assert_eq!(points[0].get("count"), Some(Value::U32(0x12345678)));
        assert_eq!(points[0].get("timestamp"), Some(Value::U64(0x060504030201)));
    }

    #[test]
    fn test_packed_binary_inputs() {
        // G1V1: eight points fit in one octet; count 8 must consume
        // exactly one byte (the C implementation read one byte too many).
        let input = [0b1010_0101, 0xff];
        let (status, points, consumed) = decode(1, 1, &input, 0, 10, 8);
        assert_eq!(status, DecodeStatus::Ok);
        assert_eq!(consumed, 1);
        let states: Vec<Value> = points.iter().map(|p| p.get("state").unwrap()).collect();
        assert_eq!(states, [1, 0, 1, 0, 0, 1, 0, 1].map(Value::U8));
        assert_eq!(points[0].index, 10);
        assert_eq!(points[7].index, 17);

        // Nine points need two octets.
        let (status, points, consumed) = decode(1, 1, &input, 0, 0, 9);
        assert_eq!(status, DecodeStatus::Ok);
        assert_eq!(consumed, 2);
        assert_eq!(points.len(), 9);
        assert_eq!(points[8].get("state"), Some(Value::U8(1)));

        // Zero points consume nothing.
        let (status, points, consumed) = decode(1, 1, &input, 0, 0, 0);
        assert_eq!(status, DecodeStatus::Ok);
        assert_eq!(consumed, 0);
        assert!(points.is_empty());

        // Truncated: nine points but one octet.
        let (status, points, consumed) = decode(1, 1, &input[..1], 0, 0, 9);
        assert_eq!(status, DecodeStatus::Malformed);
        assert_eq!(consumed, 1);
        assert_eq!(points.len(), 8);
    }

    #[test]
    fn test_packed_double_bit_binary_inputs() {
        // G3V1: four two-bit points per octet. Five points need two
        // octets and must all be decoded.
        let input = [0b1110_0100, 0b0000_0011];
        let (status, points, consumed) = decode(3, 1, &input, 0, 0, 5);
        assert_eq!(status, DecodeStatus::Ok);
        assert_eq!(consumed, 2);
        let states: Vec<Value> = points.iter().map(|p| p.get("state").unwrap()).collect();
        assert_eq!(states, [0, 1, 2, 3, 3].map(Value::U8));
    }

    #[test]
    fn test_negative_analog_value() {
        // G30V1: flags then signed 32-bit value.
        let input = [0x01, 0xfe, 0xff, 0xff, 0xff];
        let (status, points, _) = decode(30, 1, &input, 0, 0, 1);
        assert_eq!(status, DecodeStatus::Ok);
        assert_eq!(points[0].get("value"), Some(Value::I32(-2)));
        assert_eq!(
            log_point(&points[0]),
            r#"{"online":1,"restart":0,"comm_lost":0,"remote_forced":0,"local_forced":0,"over_range":0,"reference_err":0,"reserved0":0,"value":-2}"#
        );
    }

    #[test]
    fn test_float_analog_value() {
        // G30V5: flags then single precision float.
        let mut input = vec![0x00];
        input.extend_from_slice(&1.5f32.to_le_bytes());
        let (status, points, _) = decode(30, 5, &input, 0, 0, 1);
        assert_eq!(status, DecodeStatus::Ok);
        assert_eq!(points[0].get("value"), Some(Value::F32(1.5)));
        assert!(log_point(&points[0]).ends_with(r#""value":1.5}"#));
    }

    #[test]
    fn test_file_specification_with_size_prefix() {
        // G70V8 requires a 2 byte size prefix (prefix code 5); the string
        // length is the prefix minus the bytes already consumed.
        let input = [0x03, 0x00, b'a', b'b', b'c', 0x00, 0x00];
        let (status, points, consumed) = decode(70, 8, &input, 5, 0, 2);
        assert_eq!(status, DecodeStatus::Ok);
        assert_eq!(consumed, 7);
        assert_eq!(points.len(), 2);
        assert_eq!(points[0].size, 3);
        assert_eq!(points[0].prefix, 3);
        assert_eq!(points[0].index, 0);
        assert_eq!(
            points[0].get("file_specification"),
            Some(Value::Chars(b"abc".to_vec()))
        );
        assert_eq!(log_point(&points[0]), r#"{"file_specification":"abc"}"#);
        assert_eq!(log_point(&points[1]), r#"{"file_specification":""}"#);

        // Wrong prefix code is a malformed object, nothing consumed.
        let (status, points, consumed) = decode(70, 8, &input, 0, 0, 1);
        assert_eq!(status, DecodeStatus::Malformed);
        assert_eq!(consumed, 0);
        assert!(points.is_empty());

        // Prefix claims more bytes than available.
        let input = [0x10, 0x00, b'a'];
        let (status, points, _) = decode(70, 8, &input, 5, 0, 1);
        assert_eq!(status, DecodeStatus::Malformed);
        assert!(points.is_empty());
    }

    #[test]
    fn test_authentication_challenge_with_size_prefix() {
        // G120V1 with prefix code 5: csq, usr, mal, reason, then the
        // challenge data which fills the rest of the prefixed size.
        let input = [
            0x0a, 0x00, // size prefix: 10 bytes
            0x01, 0x00, 0x00, 0x00, // csq
            0x02, 0x00, // usr
            0x03, // mal
            0x04, // reason
            0xde, 0xad, // challenge data
        ];
        let (status, points, consumed) = decode(120, 1, &input, 5, 0, 1);
        assert_eq!(status, DecodeStatus::Ok);
        assert_eq!(consumed, input.len());
        assert_eq!(points[0].get("csq"), Some(Value::U32(1)));
        assert_eq!(points[0].get("usr"), Some(Value::U16(2)));
        assert_eq!(points[0].get("mal"), Some(Value::U8(3)));
        assert_eq!(points[0].get("reason"), Some(Value::U8(4)));
        assert_eq!(
            points[0].get("challenge_data"),
            Some(Value::Bytes(vec![0xde, 0xad]))
        );
        assert_eq!(
            log_point(&points[0]),
            r#"{"csq":1,"usr":2,"mal":3,"reason":4,"challenge_data":"3q0="}"#
        );
        // An empty byte array omits its key, like the C logger.
        let input = [0x08, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x03, 0x04];
        let (status, points, _) = decode(120, 1, &input, 5, 0, 1);
        assert_eq!(status, DecodeStatus::Ok);
        assert_eq!(
            log_point(&points[0]),
            r#"{"csq":1,"usr":2,"mal":3,"reason":4}"#
        );

        // Size prefix smaller than the fixed fields.
        let input = [0x04, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x03, 0x04];
        let (status, points, _) = decode(120, 1, &input, 5, 0, 1);
        assert_eq!(status, DecodeStatus::Malformed);
        assert!(points.is_empty());
    }

    #[test]
    fn test_unknown_and_partial() {
        let input = [0x01, 0x10, 0x00, 0x00, 0x00, 0x01, 0x10];
        let (status, points, consumed) = decode(200, 1, &input, 0, 0, 1);
        assert_eq!(status, DecodeStatus::Unknown);
        assert_eq!(consumed, 0);
        assert!(points.is_empty());

        // Second counter is truncated: first point kept, status malformed.
        let (status, points, consumed) = decode(20, 1, &input, 0, 0, 2);
        assert_eq!(status, DecodeStatus::Malformed);
        assert_eq!(points.len(), 1);
        assert_eq!(consumed, 6);
    }

    #[test]
    fn test_object_table_is_sorted() {
        for pair in OBJECTS.windows(2) {
            assert!((pair[0].group, pair[0].variation) < (pair[1].group, pair[1].variation));
        }
        assert_eq!(OBJECTS.len(), 151);
        assert!(find_object(20, 1).is_some());
        assert!(find_object(20, 9).is_none());
        // Every length field names an earlier integer field.
        for def in OBJECTS {
            for (i, field) in def.fields.iter().enumerate() {
                if let Bytes(Len::Field(name))
                | Chars {
                    len: Len::Field(name),
                    ..
                } = &field.kind
                {
                    let pos = def.fields.iter().position(|f| f.name == *name);
                    assert!(
                        pos.is_some() && pos.unwrap() < i,
                        "G{}V{} {}",
                        def.group,
                        def.variation,
                        name
                    );
                }
            }
        }
    }

    #[test]
    fn test_vendor_code_logging() {
        // G83V1: 4 character vendor code, object id, length, data objects.
        let input = [b'A', b'C', 0x00, b'X', 0x01, 0x00, 0x02, 0x00, 0xaa, 0xbb];
        let (status, points, _) = decode(83, 1, &input, 0, 0, 1);
        assert_eq!(status, DecodeStatus::Ok);
        // The vendor code is logged up to its first NUL.
        assert_eq!(
            log_point(&points[0]),
            r#"{"vendor_code":"AC","object_id":1,"length":2,"data_objects":"qrs="}"#
        );
        // A vendor code that is not valid UTF-8 is dropped, as the C logger
        // did through its C string conversion.
        let input = [0xff, 0xfe, b'A', b'B', 0x01, 0x00, 0x00, 0x00];
        let (status, points, _) = decode(83, 1, &input, 0, 0, 1);
        assert_eq!(status, DecodeStatus::Ok);
        assert_eq!(log_point(&points[0]), r#"{"object_id":1,"length":0}"#);
    }
}
