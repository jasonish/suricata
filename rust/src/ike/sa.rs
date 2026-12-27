/* Copyright (C) 2020-2021 Open Information Security Foundation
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

// Author: Frank Honza <frank.honza@dcso.de>

use super::ipsec_parser::IkeV2Transform;
use super::parser::AttributeType;
use super::uint::{detect_match_uint, detect_parse_uint, DetectUintData};
use super::IKETransaction;
use crate::detect::EnumString;
use nom8::bytes::complete::take_while;
use nom8::combinator::map_opt;
use nom8::{AsChar, Parser};

#[derive(Debug, PartialEq)]
pub(super) struct DetectIkeChosenSa {
    attribute: AttributeType,
    value: DetectUintData<u32>,
}

pub(super) fn ike_detect_chosen_sa_parse_aux(i: &str) -> Option<DetectIkeChosenSa> {
    let (i, attribute) = map_opt(
        take_while::<_, &str, nom8::error::Error<_>>(|c: char| c.is_alpha() || c == '_'),
        |s: &str| AttributeType::from_str(s),
    )
    .parse(i)
    .ok()?;
    let (_i, value) = detect_parse_uint(i).ok()?;
    Some(DetectIkeChosenSa { attribute, value })
}

impl DetectIkeChosenSa {
    pub(super) fn matches(&self, tx: &IKETransaction) -> bool {
        let value = if tx.ike_version == 1 {
            tx.hdr.ikev1_transforms.first().and_then(|attrs| attrs.iter()
                .filter(|attr| attr.attribute_type == self.attribute)
                .find_map(|attr| attr.numeric_value))
        } else {
            tx.hdr.ikev2_transforms.iter().find_map(|item| match item {
                IkeV2Transform::Encryption(e) if self.attribute == AttributeType::AlgEnc => Some(e.0.into()),
                IkeV2Transform::Auth(e) if self.attribute == AttributeType::AlgAuth => Some(e.0.into()),
                IkeV2Transform::PRF(e) if self.attribute == AttributeType::AlgPrf => Some(e.0.into()),
                IkeV2Transform::DH(e) if self.attribute == AttributeType::AlgDh => Some(e.0.into()),
                _ => None,
            })
        };
        value.is_some_and(|v| detect_match_uint(&self.value, v))
    }
}

#[cfg(test)]
mod tests {

    use super::*;
    use super::super::uint::DetectUintMode;

    #[test]
    fn test_ike_detect_chosen_sa_parse_aux() {
        let r0 = ike_detect_chosen_sa_parse_aux("alg_hash=2").unwrap();
        assert_eq!(
            r0,
            DetectIkeChosenSa {
                attribute: AttributeType::AlgHash,
                value: DetectUintData::<u32> {
                    mode: DetectUintMode::DetectUintModeEqual,
                    arg1: 2,
                    arg2: 0,
                },
            }
        );
        let r1 = ike_detect_chosen_sa_parse_aux("alg_hash!=2").unwrap();
        assert_eq!(
            r1,
            DetectIkeChosenSa {
                attribute: AttributeType::AlgHash,
                value: DetectUintData::<u32> {
                    mode: DetectUintMode::DetectUintModeNe,
                    arg1: 2,
                    arg2: 0,
                },
            }
        );
    }
}
