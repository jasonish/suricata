/* Copyright (C) 2007-2022 Open Information Security Foundation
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

//! Bounded binary and text conversion shared by byte operations.

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Error { Truncated, NoDigits, Overflow }

/// Return the number of bytes consumed, including leading space, sign
/// and any base prefix. A zero text width scans only the supplied slice.
pub(super) fn extract(data: &[u8], width: usize, base: Option<u32>, little: bool)
        -> Result<(usize, u64), Error> {
    let Some(mut radix) = base else {
        if width > 8 { return Err(Error::Overflow) }
        let bytes = data.get(..width).ok_or(Error::Truncated)?;
        let mut value = [0; 8];
        if little {
            value[..width].copy_from_slice(bytes);
            return Ok((width, u64::from_le_bytes(value)))
        }
        value[8 - width..].copy_from_slice(bytes);
        return Ok((width, u64::from_be_bytes(value)))
    };
    let bytes = if width == 0 { data } else { data.get(..width).ok_or(Error::Truncated)? };
    let mut pos = bytes.iter().take_while(|&&b| matches!(b, b' ' | 9..=13)).count();
    let negative = bytes.get(pos) == Some(&b'-');
    if matches!(bytes.get(pos), Some(b'+' | b'-')) { pos += 1; }
    if matches!(radix, 0 | 16) &&
            matches!(&bytes[pos..], [b'0', b'x' | b'X', d, ..] if d.is_ascii_hexdigit()) {
        pos += 2;
        radix = 16;
    } else if radix == 0 {
        radix = if bytes.get(pos) == Some(&b'0') { 8 } else { 10 };
    }
    let start = pos;
    let mut value = 0u64;
    while let Some(digit) = bytes.get(pos).and_then(|&b| (b as char).to_digit(radix)) {
        value = value.checked_mul(radix.into()).and_then(|v| v.checked_add(digit.into()))
            .ok_or(Error::Overflow)?;
        pos += 1;
    }
    if pos == start { return Err(Error::NoDigits) }
    Ok((pos, if negative { value.wrapping_neg() } else { value }))
}

// src/util-byte.c. Rust uses checked narrowing in place of the C output
// pointers. NoDigits and Overflow replace the two error sentinels.
#[cfg(test)]
mod tests {
    use super::*;
    use Error::*;

    macro_rules! binary {
        ($test:ident, $bytes:expr, $little:literal, $expected:expr) => {
            #[test]
            fn $test() {
                let bytes = $bytes;
                assert_eq!(extract(&bytes, bytes.len(), None, $little), Ok((bytes.len(), $expected)));
            }
        };
    }

    binary!(byte_test01, [2, 1], true, 0x0102);
    binary!(byte_test02, [1, 2], false, 0x0102);
    binary!(byte_test03, [4, 3, 2, 1], true, 0x01020304);
    binary!(byte_test04, [1, 2, 3, 4], false, 0x01020304);
    binary!(byte_test05, [8, 7, 6, 5, 4, 3, 2, 1], true, 0x0102030405060708);
    binary!(byte_test06, [1, 2, 3, 4, 5, 6, 7, 8], false, 0x0102030405060708);

    macro_rules! decimal {
        ($test:ident, $text:expr, $ty:ty, $expected:expr) => {
            #[test]
            fn $test() {
                let bytes = $text;
                let (n, value) = extract(bytes, bytes.len(), Some(10), false).unwrap();
                assert_eq!(n, bytes.len());
                assert_eq!(<$ty>::try_from(value as i64).unwrap(), $expected);
            }
        };
    }

    decimal!(byte_test07, b"1234567890", u64, 1234567890);
    decimal!(byte_test08, b"1234567890", u32, 1234567890);
    decimal!(byte_test09, b"12345", u16, 12345);
    decimal!(byte_test10, b"123", u8, 123);
    decimal!(byte_test11, b"-1234567890", i64, -1234567890);
    decimal!(byte_test12, b"-1234567890", i32, -1234567890);
    decimal!(byte_test13, b"-12345", i16, -12345);
    decimal!(byte_test14, b"-123", i8, -123);
    decimal!(byte_test15, b"4294967295", u32, u32::MAX);

    #[test]
    fn byte_test16() {
        let (n, value) = extract(b"4294967296", 10, Some(10), false).unwrap();
        assert_eq!(n, 10);
        assert!(u32::try_from(value).is_err());
    }

    #[test]
    fn byte_test17() {
        let text = |base, available, data: &[u8]| extract(&data[..available], 0, Some(base), false);
        assert_eq!(extract(b"12345", 2, Some(10), false), Ok((2, 12)));
        assert_eq!(extract(b"12", 3, Some(10), false), Err(Truncated));
        assert_eq!(text(10, 2, b"12345"), Ok((2, 12)));
        assert_eq!(text(10, 0, b"12345"), Err(NoDigits));
        assert_eq!(text(10, 3, b"x12"), Err(NoDigits));
        assert_eq!(text(10, 3, b"   1"), Err(NoDigits));
        assert_eq!(text(10, 28, b"0000000000000000000000999991"), Ok((28, 999991)));
        assert_eq!(text(10, 26, b"                         79"), Ok((26, 7)));
        assert_eq!(text(10, 4, b"0000"), Ok((4, 0)));
        assert_eq!(text(10, 21, b"184467440737095516160"), Err(Overflow));
        assert_eq!(text(10, 20, b"18446744073709551615"), Ok((20, u64::MAX)));
        assert_eq!(text(16, 4, b"0x1fz"), Ok((4, 0x1f)));
        assert_eq!(text(16, 2, b"0x1f"), Ok((1, 0)));
        assert_eq!(text(16, 3, b"0xz"), Ok((1, 0)));
        assert_eq!(text(8, 3, b"0179"), Ok((3, 0o17)));
        assert_eq!(text(0, 4, b"0x1f"), Ok((4, 0x1f)));
        assert_eq!(text(0, 4, b"0017"), Ok((4, 0o17)));
        assert_eq!(text(0, 2, b"17"), Ok((2, 17)));
        assert_eq!(text(10, 3, b"-05"), Ok((3, 5u64.wrapping_neg())));
        assert_eq!(text(10, 24, b"123456789012345678901234"), Err(Overflow));
        assert_eq!(text(10, 24, b"-12345678901234567890123"), Err(Overflow));
        assert_eq!(text(10, 23, b"00009999999999999999999"), Ok((23, 9999999999999999999)));
    }

    #[test]
    fn byte_test18() {
        for (data, value) in [(b"04", 0), (b"14", 1), (b"0x", 0)] {
            assert_eq!(extract(&data[..1], 0, Some(10), false), Ok((1, value)));
        }
    }
}
