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

//! DNP3 object and point containers shared by the generated decoders
//! and the application layer parser.

use super::objects::{ObjectDef, Value};

/// A decoded point of a DNP3 object.
#[derive(Debug, Clone, PartialEq)]
pub struct Point {
    /// Raw prefix value read for the point (index or size), 0 when
    /// the qualifier carries no prefix.
    pub prefix: u32,
    /// Index of the point. For index-prefixed objects this is the
    /// prefix value, otherwise the position in the range starting at
    /// the range start.
    pub index: u32,
    /// Size of the point when the qualifier carries a size prefix.
    pub size: u32,
    /// The object definition the point was decoded with.
    pub def: &'static ObjectDef,
    /// One value per field of the definition.
    pub values: Vec<Value>,
}

impl Point {
    /// Build a point the way the C `DNP3AddPoint` did: index and size
    /// are derived from the prefix according to the prefix code.
    pub fn new(
        point_index: u32, prefix_code: u8, prefix: u32, def: &'static ObjectDef, values: Vec<Value>,
    ) -> Self {
        let mut point = Point {
            prefix,
            index: point_index,
            size: 0,
            def,
            values,
        };
        match prefix_code {
            0x01..=0x03 => point.index = prefix,
            0x04..=0x06 => point.size = prefix,
            _ => {}
        }
        point
    }
}

/// A DNP3 object header with its decoded points.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Object {
    pub group: u8,
    pub variation: u8,
    pub qualifier: u8,
    pub prefix_code: u8,
    pub range_code: u8,
    pub start: u32,
    pub stop: u32,
    pub count: u32,
    pub points: Vec<Point>,
}

/// The bytes of a C string field up to its first NUL, the way the C
/// logger saw fixed-size character fields.
pub fn until_nul(bytes: &[u8]) -> &[u8] {
    match bytes.iter().position(|&b| b == 0) {
        Some(i) => &bytes[..i],
        None => bytes,
    }
}

/// Outcome of decoding the points of one object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeStatus {
    /// All points decoded.
    Ok,
    /// Known object but the data was truncated or invalid. Points
    /// decoded before the failure are kept.
    Malformed,
    /// No decoder for this group/variation.
    Unknown,
}
