/* Copyright (C) 2024 Open Information Security Foundation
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

// Author: Jeff Lucovsky <jlucovsky@oisf.net>

use crate::detect::error::RuleParseError;
use crate::detect::parser::{parse_token, take_until_whitespace};
use crate::detect::{ByteBase, ByteEndian, get_endian_value, get_string_value};

use nom8::bytes::complete::tag;
use nom8::character::complete::multispace0;
use nom8::sequence::preceded;
use nom8::{Err, IResult, Parser};

pub const DETECT_BYTE_EXTRACT_FLAG_RELATIVE: u16 = 0x01;
pub const DETECT_BYTE_EXTRACT_FLAG_STRING: u16 = 0x02;
pub const DETECT_BYTE_EXTRACT_FLAG_ALIGN: u16 = 0x04;
pub const DETECT_BYTE_EXTRACT_FLAG_ENDIAN: u16 = 0x08;
pub const DETECT_BYTE_EXTRACT_FLAG_SLICE: u16 = 0x10;
pub const DETECT_BYTE_EXTRACT_FLAG_MULTIPLIER: u16 = 0x20;
pub const DETECT_BYTE_EXTRACT_FLAG_NBYTES: u16 = 0x40;
pub const DETECT_BYTE_EXTRACT_FLAG_OFFSET: u16 = 0x80;
pub const DETECT_BYTE_EXTRACT_FLAG_BASE: u16 = 0x100;

pub const DETECT_BYTE_EXTRACT_MULTIPLIER_DEFAULT: u16 = 1;

const BASE_DEFAULT: ByteBase = ByteBase::BaseDec;

// Fixed position parameter count: bytes, offset, variable
const DETECT_BYTE_EXTRACT_FIXED_PARAM_COUNT: usize = 3;
// Optional parameters: endian, relative, string, dce, slice, align, multiplier
const DETECT_BYTE_EXTRACT_MAX_PARAM_COUNT: usize = 10;

#[derive(Debug, PartialEq, Eq)]
pub struct ByteExtract<'a> {
    pub nbytes: u8,
    pub offset: i16,
    pub name: &'a str,
    pub flags: u16,
    pub endian: ByteEndian,
    pub base: ByteBase,
    pub align_value: u8,
    pub multiplier_value: u16,
}

pub fn parse_byteextract(input: &str) -> IResult<&str, ByteExtract<'_>, RuleParseError<&str>> {
    // Inner utility function for easy error creation.
    fn make_error(reason: String) -> nom8::Err<RuleParseError<&'static str>> {
        Err::Error(RuleParseError::InvalidByteExtract(reason))
    }
    let (_, values) = nom8::multi::separated_list1(
        tag(","),
        preceded(multispace0, nom8::bytes::complete::is_not(",")),
    )
    .parse(input)?;

    if values.len() < DETECT_BYTE_EXTRACT_FIXED_PARAM_COUNT
        || values.len() > DETECT_BYTE_EXTRACT_MAX_PARAM_COUNT
    {
        return Err(make_error(format!("Incorrect argument string; at least {} values must be specified but no more than {}: {:?}",
            DETECT_BYTE_EXTRACT_FIXED_PARAM_COUNT, DETECT_BYTE_EXTRACT_MAX_PARAM_COUNT, input)));
    }

    let (_, name) = parse_token(values[2])?;
    if name.contains('\0') {
        return Err(make_error("invalid byte_extract variable name".to_string()));
    }
    let mut byte_extract = ByteExtract {
        nbytes: values[0]
            .parse::<u8>()
            .map_err(|_| make_error(format!("invalid nbytes value: {}", values[0])))?,
        offset: values[1]
            .parse::<i16>()
            .map_err(|_| make_error(format!("invalid offset value: {}", values[1])))?,
        name,
        flags: 0,
        endian: ByteEndian::BigEndian,
        base: BASE_DEFAULT,
        align_value: 0,
        multiplier_value: DETECT_BYTE_EXTRACT_MULTIPLIER_DEFAULT,
    };

    for value in values.iter().skip(DETECT_BYTE_EXTRACT_FIXED_PARAM_COUNT) {
        let (mut val, mut name) = take_until_whitespace(value)?;
        val = val.trim();
        name = name.trim();
        match name {
            "align" => {
                if 0 != (byte_extract.flags & DETECT_BYTE_EXTRACT_FLAG_ALIGN) {
                    return Err(make_error("align already set".to_string()));
                }
                byte_extract.align_value = val
                    .parse::<u8>()
                    .map_err(|_| make_error(format!("invalid align value: {}", val)))?;
                if !(byte_extract.align_value == 2 || byte_extract.align_value == 4) {
                    return Err(make_error(format!(
                        "invalid align value: must be 2 or 4: {}",
                        val
                    )));
                }
                byte_extract.flags |= DETECT_BYTE_EXTRACT_FLAG_ALIGN;
            }
            "slice" => {
                if 0 != (byte_extract.flags & DETECT_BYTE_EXTRACT_FLAG_SLICE) {
                    return Err(make_error("slice already set".to_string()));
                }
                byte_extract.flags |= DETECT_BYTE_EXTRACT_FLAG_SLICE;
            }
            "dce" | "big" | "little" => {
                if 0 != (byte_extract.flags & DETECT_BYTE_EXTRACT_FLAG_ENDIAN) {
                    return Err(make_error("endianess already set".to_string()));
                }
                if let Some(endian) = get_endian_value(name) {
                    byte_extract.endian = endian;
                } else {
                    return Err(make_error(format!("invalid endian value: {}", val)));
                };
                byte_extract.flags |= DETECT_BYTE_EXTRACT_FLAG_ENDIAN;
            }
            "string" => {
                if 0 != (byte_extract.flags & DETECT_BYTE_EXTRACT_FLAG_STRING) {
                    return Err(make_error("string already set".to_string()));
                }
                if 0 != (byte_extract.flags & DETECT_BYTE_EXTRACT_FLAG_BASE) {
                    return Err(make_error(
                        "base specified before string; use \"string, base\"".to_string(),
                    ));
                }
                byte_extract.flags |= DETECT_BYTE_EXTRACT_FLAG_STRING;
            }
            "oct" | "dec" | "hex" => {
                if 0 == (byte_extract.flags & DETECT_BYTE_EXTRACT_FLAG_STRING) {
                    return Err(make_error("string must be set first".to_string()));
                }
                if 0 != (byte_extract.flags & DETECT_BYTE_EXTRACT_FLAG_BASE) {
                    return Err(make_error("base already set".to_string()));
                }
                if let Some(base) = get_string_value(name) {
                    byte_extract.base = base;
                } else {
                    return Err(make_error(format!("invalid string value: {}", val)));
                };
                byte_extract.flags |= DETECT_BYTE_EXTRACT_FLAG_BASE;
            }
            "relative" => {
                if 0 != (byte_extract.flags & DETECT_BYTE_EXTRACT_FLAG_RELATIVE) {
                    return Err(make_error("relative already set".to_string()));
                }
                byte_extract.flags |= DETECT_BYTE_EXTRACT_FLAG_RELATIVE;
            }
            "multiplier" => {
                if 0 != (byte_extract.flags & DETECT_BYTE_EXTRACT_FLAG_MULTIPLIER) {
                    return Err(make_error("multiplier already set".to_string()));
                }
                let mult = val
                    .parse::<u32>()
                    .map_err(|_| make_error(format!("invalid multiplier value: {}", val)))?;
                if mult == 0 || mult > u32::from(u16::MAX) {
                    return Err(make_error(format!(
                        "invalid multiplier value: must be between 0 and {}: {}",
                        u16::MAX,
                        val
                    )));
                }
                byte_extract.multiplier_value = mult as u16;
                byte_extract.flags |= DETECT_BYTE_EXTRACT_FLAG_MULTIPLIER;
            }
            _ => {
                return Err(make_error(format!("unknown byte_extract option: {}", name)));
            }
        };
    }

    // string w/out base: default is set to decimal so no error

    // base w/out string
    if 0 != byte_extract.flags & DETECT_BYTE_EXTRACT_FLAG_BASE
        && (0 == byte_extract.flags & DETECT_BYTE_EXTRACT_FLAG_STRING)
    {
        return Err(make_error("must specify string with base".to_string()));
    }

    if 0 != byte_extract.flags & DETECT_BYTE_EXTRACT_FLAG_STRING
        && 0 != byte_extract.flags & DETECT_BYTE_EXTRACT_FLAG_ENDIAN
    {
        return Err(make_error(
            "can't specify string and an endian value".to_string(),
        ));
    }

    if (DETECT_BYTE_EXTRACT_FLAG_STRING | DETECT_BYTE_EXTRACT_FLAG_SLICE)
        == (byte_extract.flags & (DETECT_BYTE_EXTRACT_FLAG_STRING | DETECT_BYTE_EXTRACT_FLAG_SLICE))
    {
        return Err(make_error(
            "string and slice are mutually exclusive".to_string(),
        ));
    }

    Ok((input, byte_extract))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(clippy::too_many_arguments)]
    fn valid_test(
        args: &str, nbytes: u8, offset: i16, var_name_str: &str, base: ByteBase,
        endian: ByteEndian, align_value: u8, multiplier_value: u16, flags: u16,
    ) {
        let bed = ByteExtract {
            nbytes,
            offset,
            name: var_name_str,
            base,
            endian,
            align_value,
            multiplier_value,
            flags,
        };

        let (_, val) = parse_byteextract(args).unwrap();
        assert_eq!(val, bed);
    }

    #[test]
    fn parser_valid() {
        assert!(parse_byteextract("4, 2, one").is_ok());
        assert!(parse_byteextract("4, 2, one, relative").is_ok());
        assert!(parse_byteextract("4, 2, one, relative, multiplier 10").is_ok());
        assert!(parse_byteextract("4, 2, one, big").is_ok());
        assert!(parse_byteextract("4, 2, one, little").is_ok());
        assert!(parse_byteextract("4, 2, one, dce").is_ok());
        assert!(parse_byteextract("4, 2, one, string").is_ok());
        assert!(parse_byteextract("4, 2, one, string, hex").is_ok());
        assert!(parse_byteextract("4, 2, one, string, dec").is_ok());
        assert!(parse_byteextract("4, 2, one, string, oct").is_ok());
        assert!(parse_byteextract("4, 2, one, align 4").is_ok());
        assert!(parse_byteextract("4, 2, one, align 4, relative").is_ok());
        assert!(parse_byteextract("4, 2, one, align 2, relative").is_ok());
        assert!(parse_byteextract("4, 2, one, align 4, relative, big").is_ok());
        assert!(parse_byteextract("4, 2, one, align 4, relative, dce").is_ok());
        assert!(parse_byteextract("4, 2, one, align 4, relative, little").is_ok());
        assert!(parse_byteextract("4, 2, one, align 4, relative, little, multiplier 2").is_ok());
        assert!(
            parse_byteextract("4, 2, one, align 4, relative, little, multiplier 2, slice").is_ok()
        );
    }
    #[test]
    // Invalid token combinations
    fn parser_invalid() {
        assert!(parse_byteextract("4").is_err());
        assert!(parse_byteextract("4, 2").is_err());
        assert!(parse_byteextract("4, 605536").is_err());
        assert!(parse_byteextract("4, -605536").is_err());
        assert!(parse_byteextract("4, 65536").is_err());
        assert!(parse_byteextract("4, -65536").is_err());
        assert!(parse_byteextract("4, 2, one, align 4, align 4").is_err());
        assert!(parse_byteextract("4, 2, one, relative, relative").is_err());
        assert!(parse_byteextract("4, 2, one, hex").is_err());
        assert!(parse_byteextract("4, 2, one, dec").is_err());
        assert!(parse_byteextract("4, 2, one, oct").is_err());
        assert!(parse_byteextract("4, 2, one, little, little").is_err());
        assert!(parse_byteextract("4, 2, one, slice, slice").is_err());
        assert!(parse_byteextract("4, 2, one, multiplier").is_err());
        assert!(parse_byteextract("4, 2, one, multiplier 0").is_err());
        assert!(parse_byteextract("4, 2, one, multiplier 65536").is_err());
        assert!(parse_byteextract("4, 2, one, multiplier -1").is_err());
        assert!(parse_byteextract("4, 2, one, multiplier 2, multiplier 2").is_err());
        assert!(parse_byteextract(
            "4, 2, one, align 4, relative, little, multiplier 2, string hex"
        )
        .is_err());
    }

    #[test]
    fn test_parser_valid() {
        valid_test(
            "4, 2, one",
            4,
            2,
            "one",
            BASE_DEFAULT,
            ByteEndian::BigEndian,
            0,
            DETECT_BYTE_EXTRACT_MULTIPLIER_DEFAULT,
            0,
        );
        valid_test(
            "4, 2, one, relative",
            4,
            2,
            "one",
            BASE_DEFAULT,
            ByteEndian::BigEndian,
            0,
            DETECT_BYTE_EXTRACT_MULTIPLIER_DEFAULT,
            DETECT_BYTE_EXTRACT_FLAG_RELATIVE,
        );
        valid_test(
            "4, 2, one, string",
            4,
            2,
            "one",
            BASE_DEFAULT,
            ByteEndian::BigEndian,
            0,
            DETECT_BYTE_EXTRACT_MULTIPLIER_DEFAULT,
            DETECT_BYTE_EXTRACT_FLAG_STRING,
        );
        valid_test(
            "4, 2, one, string, hex",
            4,
            2,
            "one",
            ByteBase::BaseHex,
            ByteEndian::BigEndian,
            0,
            DETECT_BYTE_EXTRACT_MULTIPLIER_DEFAULT,
            DETECT_BYTE_EXTRACT_FLAG_BASE | DETECT_BYTE_EXTRACT_FLAG_STRING,
        );
        valid_test(
            "4, 2, one, dce",
            4,
            2,
            "one",
            BASE_DEFAULT,
            ByteEndian::EndianDCE,
            0,
            DETECT_BYTE_EXTRACT_MULTIPLIER_DEFAULT,
            DETECT_BYTE_EXTRACT_FLAG_ENDIAN,
        );
        valid_test(
            "4, 2, one, align 4, relative, little, multiplier 2, slice",
            4,
            2,
            "one",
            ByteBase::BaseDec,
            ByteEndian::LittleEndian,
            4,
            2,
            DETECT_BYTE_EXTRACT_FLAG_ENDIAN
                | DETECT_BYTE_EXTRACT_FLAG_RELATIVE
                | DETECT_BYTE_EXTRACT_FLAG_MULTIPLIER
                | DETECT_BYTE_EXTRACT_FLAG_ALIGN
                | DETECT_BYTE_EXTRACT_FLAG_SLICE,
        );
    }
}
