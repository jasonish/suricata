/* Copyright (C) 2025 Open Information Security Foundation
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
//
use crate::detect::error::RuleParseError;
use crate::detect::float::{detect_match_float, detect_parse_float, DetectFloatData};
use crate::detect::parser::take_until_whitespace;

use nom8::bytes::complete::tag;
use nom8::character::complete::multispace0;
use nom8::sequence::preceded;
use nom8::{Err, IResult, Parser};

#[repr(C)]
#[derive(Default, Debug)]
pub struct DetectEntropyData {
    offset: i32,
    nbytes: i32,
    fv_idx: i32,
    value: DetectFloatData<f64>,
}

impl DetectEntropyData {
    pub fn parse(input: &str) -> Option<Self> {
        parse_entropy(input, &mut 0).ok().map(|(_, data)| data)
    }

    pub fn evaluate(&self, data: &[u8]) -> Option<(f64, bool)> {
        let data = data.get(self.offset.max(0) as usize..)?;
        let data = if self.nbytes > 0 { data.get(..self.nbytes as usize)? } else { data };
        let entropy = calculate_entropy(data);
        Some((entropy, detect_match_float(&self.value, entropy)))
    }

    pub fn new() -> Self {
        Self {
            ..Default::default()
        }
    }
}

// All options have default values except for the entropy value
const DETECT_ENTROPY_FIXED_PARAM_COUNT: usize = 1;
const DETECT_ENTROPY_MAX_PARAM_COUNT: usize = 4;
pub const DETECT_ENTROPY_FLAG_BYTES: u8 = 0x01;
pub const DETECT_ENTROPY_FLAG_OFFSET: u8 = 0x02;
pub const DETECT_ENTROPY_FLAG_VALUE: u8 = 0x04;

fn parse_entropy<'a>(
    input: &'a str, flags: &'a mut u8,
) -> IResult<&'a str, DetectEntropyData, RuleParseError<&'a str>> {
    // Inner utility function for easy error creation.
    fn make_error(reason: String) -> nom8::Err<RuleParseError<&'static str>> {
        Err::Error(RuleParseError::InvalidEntropy(reason))
    }
    let (_, values) = nom8::multi::separated_list1(
        tag(","),
        preceded(multispace0, nom8::bytes::complete::is_not(",")),
    )
    .parse(input)?;

    if values.len() < DETECT_ENTROPY_FIXED_PARAM_COUNT
        || values.len() > DETECT_ENTROPY_MAX_PARAM_COUNT
    {
        return Err(make_error(format!("Incorrect argument string; at least {} values must be specified but no more than {}: {:?}",
            DETECT_ENTROPY_FIXED_PARAM_COUNT, DETECT_ENTROPY_MAX_PARAM_COUNT, input)));
    }

    let mut entropy = DetectEntropyData::new();
    for value in values {
        let (mut val, mut name) = take_until_whitespace(value)?;
        val = val.trim();
        name = name.trim();
        match name {
            "bytes" => {
                if 0 != (*flags & DETECT_ENTROPY_FLAG_BYTES) {
                    return Err(make_error("bytes already set".to_string()));
                }
                entropy.nbytes = val
                    .parse::<i32>()
                    .map_err(|_| make_error(format!("invalid bytes value: {}", val)))?;
                *flags |= DETECT_ENTROPY_FLAG_BYTES;
            }
            "offset" => {
                if 0 != (*flags & DETECT_ENTROPY_FLAG_OFFSET) {
                    return Err(make_error("offset already set".to_string()));
                }
                entropy.offset = val
                    .parse::<i32>()
                    .map_err(|_| make_error(format!("invalid offset value: {}", val)))?;
                if entropy.offset > 65535 || entropy.offset < -65535 {
                    return Err(make_error(format!(
                        "invalid offset value: must be between -65535 and 65535: {}",
                        val
                    )));
                }
                *flags |= DETECT_ENTROPY_FLAG_OFFSET;
            }
            "value" => {
                if 0 != (*flags & DETECT_ENTROPY_FLAG_VALUE) {
                    return Err(make_error("value already set".to_string()));
                }
                if let Ok((_, ctx)) = detect_parse_float::<f64>(val) {
                    entropy.value = ctx;
                    *flags |= DETECT_ENTROPY_FLAG_VALUE;
                } else {
                    return Err(make_error(format!("invalid entropy value: {}", val)));
                }
            }
            _ => {
                return Err(make_error(format!("unknown entropy option: {}", name)));
            }
        };
    }

    // an entropy value is required
    if (*flags & DETECT_ENTROPY_FLAG_VALUE) != DETECT_ENTROPY_FLAG_VALUE {
        return Err(make_error(format!(
            "required entropy parameter missing: \"{:?}\"",
            input
        )));
    }

    Ok((input, entropy))
}

fn calculate_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }

    // Use a 256-element array to store byte frequencies
    let mut frequency = [0u32; 256];

    // Calculate the frequency of each byte
    for &byte in data.iter() {
        frequency[byte as usize] += 1;
    }

    // Calculate entropy using byte frequencies
    let length_f64 = data.len() as f64;
    frequency.iter().fold(0.0, |entropy, &count| {
        if count > 0 {
            let probability = count as f64 / length_f64;
            entropy - probability * probability.log2()
        } else {
            entropy
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::float::DetectFloatMode;
    use num_traits::float::FloatCore;
    // structure equality only used by test cases
    impl PartialEq for DetectEntropyData {
        fn eq(&self, other: &Self) -> bool {
            self.value == other.value && self.offset == other.offset && self.nbytes == other.nbytes
        }
    }

    fn valid_test(
        args: &str, nbytes: i32, offset: i32, value: f64, mode: DetectFloatMode, flags: u8,
    ) {
        let ctx = DetectFloatData {
            arg1: value,
            arg2: FloatCore::min_value(),
            mode,
        };
        let ded = DetectEntropyData {
            offset,
            nbytes,
            fv_idx: 0,
            value: ctx,
        };

        let mut parsed_flags = 0;
        let (_, val) = parse_entropy(args, &mut parsed_flags).unwrap();
        assert_eq!(flags, parsed_flags);
        assert_eq!(val, ded);
    }

    #[test]
    fn test_parse_entropy_valid() {
        valid_test(
            "value 7",
            0,
            0,
            7.0,
            DetectFloatMode::DetectFloatModeEqual,
            DETECT_ENTROPY_FLAG_VALUE,
        );
        valid_test(
            "bytes 4, value >= 7",
            4,
            0,
            7.0,
            DetectFloatMode::DetectFloatModeGte,
            DETECT_ENTROPY_FLAG_VALUE | DETECT_ENTROPY_FLAG_BYTES,
        );
        valid_test(
            "bytes 4, value != 7",
            4,
            0,
            7.0,
            DetectFloatMode::DetectFloatModeNe,
            DETECT_ENTROPY_FLAG_VALUE | DETECT_ENTROPY_FLAG_BYTES,
        );
        valid_test(
            "bytes 4, value <7",
            4,
            0,
            7.0,
            DetectFloatMode::DetectFloatModeLt,
            DETECT_ENTROPY_FLAG_VALUE | DETECT_ENTROPY_FLAG_BYTES,
        );
        valid_test(
            "bytes 4, value <= 7",
            4,
            0,
            7.0,
            DetectFloatMode::DetectFloatModeLte,
            DETECT_ENTROPY_FLAG_VALUE | DETECT_ENTROPY_FLAG_BYTES,
        );
        valid_test(
            "bytes 4, value = 7",
            4,
            0,
            7.0,
            DetectFloatMode::DetectFloatModeEqual,
            DETECT_ENTROPY_FLAG_VALUE | DETECT_ENTROPY_FLAG_BYTES,
        );
        valid_test(
            "bytes 4, value > 7",
            4,
            0,
            7.0,
            DetectFloatMode::DetectFloatModeGt,
            DETECT_ENTROPY_FLAG_VALUE | DETECT_ENTROPY_FLAG_BYTES,
        );
        valid_test(
            "bytes 4, offset 30, value > 7",
            4,
            30,
            7.0,
            DetectFloatMode::DetectFloatModeGt,
            DETECT_ENTROPY_FLAG_VALUE | DETECT_ENTROPY_FLAG_BYTES | DETECT_ENTROPY_FLAG_OFFSET,
        );
        valid_test(
            "bytes 4, offset 30, value 7",
            4,
            30,
            7.0,
            DetectFloatMode::DetectFloatModeEqual,
            DETECT_ENTROPY_FLAG_VALUE | DETECT_ENTROPY_FLAG_BYTES | DETECT_ENTROPY_FLAG_OFFSET,
        );
        valid_test(
            "bytes 4, offset 30,  value < 7",
            4,
            30,
            7.0,
            DetectFloatMode::DetectFloatModeLt,
            DETECT_ENTROPY_FLAG_VALUE | DETECT_ENTROPY_FLAG_BYTES | DETECT_ENTROPY_FLAG_OFFSET,
        );
        valid_test(
            "bytes 4, offset 30,value <= 7",
            4,
            30,
            7.0,
            DetectFloatMode::DetectFloatModeLte,
            DETECT_ENTROPY_FLAG_VALUE | DETECT_ENTROPY_FLAG_BYTES | DETECT_ENTROPY_FLAG_OFFSET,
        );
    }

    #[test]
    fn test_parse_entropy_invalid() {
        let mut parsed_flags = 0;
        assert!(parse_entropy("", &mut parsed_flags,).is_err());
        assert!(parse_entropy("value ? 7.0", &mut parsed_flags,).is_err());
        assert!(parse_entropy("bytes 100", &mut parsed_flags,).is_err());
        assert!(parse_entropy("offset 100", &mut parsed_flags,).is_err());
        assert!(parse_entropy("bytes 100, offset 100", &mut parsed_flags,).is_err());
        assert!(parse_entropy("bytes 1, offset 10, value 7.0, extra", &mut parsed_flags,).is_err());
    }

    #[test]
    fn checked_entropy_window() {
        let e = DetectEntropyData::parse("bytes 4, offset 2, value = 1").unwrap();
        assert_eq!(e.evaluate(b"xyaabbcc"), Some((1.0, true)));
        assert_eq!(e.evaluate(b"xyaaaa"), Some((0.0, false)));
        assert!(e.evaluate(b"xyaab").is_none());
        assert!(e.evaluate(b"x").is_none());
    }

    #[test]
    fn test_entropy_calculation() {
        // Test data
        let data = b"aaaaaaa"; // All the same byte

        // Calculate entropy
        let entropy = calculate_entropy(data.as_slice());

        // Expected entropy is 0 (no randomness)
        assert!(
            (entropy - 0.0).abs() < 1e-6,
            "Entropy should be 0.0 for identical bytes"
        );

        // Test data with more randomness
        let data = b"abcdabcd"; // Equal distribution

        // Calculate entropy
        let entropy = calculate_entropy(data.as_slice());

        // Expected entropy is 2 (each byte has 1/4 probability)
        assert!(
            (entropy - 2.0).abs() < 1e-6,
            "Entropy should be 2.0 for uniform distribution of 4 values"
        );

        // Test empty data
        let data: [u8; 0] = [];

        // Calculate entropy
        let entropy = calculate_entropy(data.as_slice());

        // Expected entropy is 0 (no data)
        assert!(
            (entropy - 0.0).abs() < 1e-6,
            "Entropy should be 0.0 for empty data"
        );

        // Test mixed data
        let data = b"aaabbcc";

        // Calculate entropy
        let entropy = calculate_entropy(data.as_slice());

        // Verify entropy is non-zero and less than maximum
        assert!(
            entropy > 0.0 && entropy <= 8.0,
            "Entropy should be between 0.0 and 8.0"
        );
    }
}
