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

//! Bounded little-endian readers used by the DNP3 object decoders.
//!
//! Every reader takes a `&mut &[u8]` cursor. On success the value is
//! returned and the cursor advances past the consumed bytes. On short
//! input `None` is returned and the cursor is left untouched, matching
//! the behaviour of the C `DNP3Read*` helpers which only advance on
//! success.

/// Take `n` bytes from the front of the cursor.
pub fn read_bytes<'a>(buf: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    if buf.len() < n {
        return None;
    }
    let (head, rest) = buf.split_at(n);
    *buf = rest;
    Some(head)
}

pub fn read_u8(buf: &mut &[u8]) -> Option<u8> {
    read_bytes(buf, 1).map(|b| b[0])
}

pub fn read_u16(buf: &mut &[u8]) -> Option<u16> {
    read_bytes(buf, 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
}

/// Three byte little-endian unsigned integer.
pub fn read_u24(buf: &mut &[u8]) -> Option<u32> {
    read_bytes(buf, 3).map(|b| u32::from_le_bytes([b[0], b[1], b[2], 0]))
}

pub fn read_u32(buf: &mut &[u8]) -> Option<u32> {
    read_bytes(buf, 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// Six byte little-endian unsigned integer, the DNP3 absolute time
/// format (milliseconds since the epoch).
pub fn read_u48(buf: &mut &[u8]) -> Option<u64> {
    read_bytes(buf, 6).map(|b| u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], 0, 0]))
}

pub fn read_u64(buf: &mut &[u8]) -> Option<u64> {
    read_bytes(buf, 8).map(|b| u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
}

pub fn read_i16(buf: &mut &[u8]) -> Option<i16> {
    read_u16(buf).map(|v| v as i16)
}

pub fn read_i32(buf: &mut &[u8]) -> Option<i32> {
    read_u32(buf).map(|v| v as i32)
}

/// IEEE 754 single precision, little-endian byte order on the wire.
pub fn read_f32(buf: &mut &[u8]) -> Option<f32> {
    read_u32(buf).map(f32::from_bits)
}

/// IEEE 754 double precision, little-endian byte order on the wire.
pub fn read_f64(buf: &mut &[u8]) -> Option<f64> {
    read_u64(buf).map(f64::from_bits)
}

/// Width in bytes of the per-point prefix selected by the qualifier
/// prefix code. Codes 0 and 7 (and any invalid code) carry no prefix.
pub fn prefix_len(prefix_code: u8) -> usize {
    match prefix_code {
        0x01 | 0x04 => 1,
        0x02 | 0x05 => 2,
        0x03 | 0x06 => 4,
        _ => 0,
    }
}

/// True if the prefix code selects an object size prefix rather than
/// an index prefix.
pub fn prefix_is_size(prefix_code: u8) -> bool {
    matches!(prefix_code, 0x04..=0x06)
}

/// Read the per-point prefix for the given prefix code. Codes without a
/// prefix yield 0 without consuming input.
pub fn read_prefix(buf: &mut &[u8], prefix_code: u8) -> Option<u32> {
    match prefix_len(prefix_code) {
        0 => Some(0),
        1 => read_u8(buf).map(u32::from),
        2 => read_u16(buf).map(u32::from),
        4 => read_u32(buf),
        _ => unreachable!(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_short_input_does_not_advance() {
        let data = [0x01u8, 0x02, 0x03];
        let mut buf: &[u8] = &data;
        assert_eq!(read_u32(&mut buf), None);
        assert_eq!(buf.len(), 3);
        assert_eq!(read_u24(&mut buf), Some(0x030201));
        assert_eq!(buf.len(), 0);
        assert_eq!(read_u8(&mut buf), None);
    }

    #[test]
    fn test_little_endian_integers() {
        let data = [0x01u8, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        let mut buf: &[u8] = &data;
        assert_eq!(read_u16(&mut buf), Some(0x0201));
        let mut buf: &[u8] = &data;
        assert_eq!(read_u32(&mut buf), Some(0x04030201));
        let mut buf: &[u8] = &data;
        assert_eq!(read_u48(&mut buf), Some(0x060504030201));
        assert_eq!(buf.len(), 2);
        let mut buf: &[u8] = &data;
        assert_eq!(read_u64(&mut buf), Some(0x0807060504030201));
    }

    #[test]
    fn test_signed_integers() {
        let mut buf: &[u8] = &[0xff, 0xff];
        assert_eq!(read_i16(&mut buf), Some(-1));
        let mut buf: &[u8] = &[0xfe, 0xff, 0xff, 0xff];
        assert_eq!(read_i32(&mut buf), Some(-2));
    }

    #[test]
    fn test_floats() {
        let mut buf: &[u8] = &1.5f32.to_le_bytes();
        assert_eq!(read_f32(&mut buf), Some(1.5));
        let mut buf: &[u8] = &(-2.25f64).to_le_bytes();
        assert_eq!(read_f64(&mut buf), Some(-2.25));
    }

    #[test]
    fn test_prefix() {
        let data = [0x01u8, 0x02, 0x03, 0x04];
        for code in [0u8, 7, 8, 0xff] {
            let mut buf: &[u8] = &data;
            assert_eq!(read_prefix(&mut buf, code), Some(0));
            assert_eq!(buf.len(), 4);
        }
        for code in [1u8, 4] {
            let mut buf: &[u8] = &data;
            assert_eq!(read_prefix(&mut buf, code), Some(1));
            assert_eq!(buf.len(), 3);
        }
        for code in [2u8, 5] {
            let mut buf: &[u8] = &data;
            assert_eq!(read_prefix(&mut buf, code), Some(0x0201));
            assert_eq!(buf.len(), 2);
        }
        for code in [3u8, 6] {
            let mut buf: &[u8] = &data;
            assert_eq!(read_prefix(&mut buf, code), Some(0x04030201));
            assert_eq!(buf.len(), 0);
        }
        let mut buf: &[u8] = &data[..1];
        assert_eq!(read_prefix(&mut buf, 2), None);
        assert_eq!(buf.len(), 1);
        assert!(prefix_is_size(4) && prefix_is_size(5) && prefix_is_size(6));
        assert!(!prefix_is_size(0) && !prefix_is_size(1) && !prefix_is_size(7));
    }
}
