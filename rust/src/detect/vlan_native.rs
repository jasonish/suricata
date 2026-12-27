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

use super::uint::{detect_parse_array_uint, DetectUintArrayData, DetectUintIndex};

pub static VLAN_MAX_LAYERS: i32 = 3;

pub fn detect_parse_vlan_id(s: &str) -> Option<DetectUintArrayData<u16>> {
    let r = detect_parse_array_uint(s);
    if let Some(a) = &r {
        if a.du.arg1 > 0xFFF || a.du.arg2 > 0xFFF {
            // vlan id is encoded on 12 bits
            SCLogError!("vlan id should be less than 4096");
            return None;
        }
        match a.index {
            DetectUintIndex::All => {
                // keep previous behavior that vlan.id: all matched only if there was vlan
                return Some(DetectUintArrayData {
                    du: a.du.clone(),
                    index: DetectUintIndex::All,
                    start: a.start,
                    end: a.end,
                });
            }
            DetectUintIndex::Index((_, i))
                if !(-VLAN_MAX_LAYERS..=VLAN_MAX_LAYERS - 1).contains(&i) =>
            {
                SCLogError!(
                    "vlan id index should belong in range {:?}",
                    (-VLAN_MAX_LAYERS..=VLAN_MAX_LAYERS - 1)
                );
                return None;
            }
            _ => {}
        }
    }
    return r;
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::detect::uint::{DetectUintData, DetectUintMode};

    #[test]
    fn test_detect_parse_vlan_id() {
        assert_eq!(
            detect_parse_vlan_id("300").unwrap(),
            DetectUintArrayData {
                du: DetectUintData {
                    arg1: 300,
                    arg2: 0,
                    mode: DetectUintMode::DetectUintModeEqual,
                },
                index: DetectUintIndex::Any,
                start: 0,
                end: 0,
            }
        );
        assert_eq!(
            detect_parse_vlan_id("300,any").unwrap(),
            DetectUintArrayData {
                du: DetectUintData {
                    arg1: 300,
                    arg2: 0,
                    mode: DetectUintMode::DetectUintModeEqual,
                },
                index: DetectUintIndex::Any,
                start: 0,
                end: 0,
            }
        );
        assert_eq!(
            detect_parse_vlan_id("300,all").unwrap(),
            DetectUintArrayData {
                du: DetectUintData {
                    arg1: 300,
                    arg2: 0,
                    mode: DetectUintMode::DetectUintModeEqual,
                },
                index: DetectUintIndex::All,
                start: 0,
                end: 0,
            }
        );
        assert_eq!(
            detect_parse_vlan_id("200,1").unwrap(),
            DetectUintArrayData {
                du: DetectUintData {
                    arg1: 200,
                    arg2: 0,
                    mode: DetectUintMode::DetectUintModeEqual,
                },
                index: DetectUintIndex::Index((false, 1)),
                start: 0,
                end: 0,
            }
        );
        assert_eq!(
            detect_parse_vlan_id("200,-1").unwrap(),
            DetectUintArrayData {
                du: DetectUintData {
                    arg1: 200,
                    arg2: 0,
                    mode: DetectUintMode::DetectUintModeEqual,
                },
                index: DetectUintIndex::Index((false, -1)),
                start: 0,
                end: 0,
            }
        );
        assert_eq!(
            detect_parse_vlan_id("!200,2").unwrap(),
            DetectUintArrayData {
                du: DetectUintData {
                    arg1: 200,
                    arg2: 0,
                    mode: DetectUintMode::DetectUintModeNe,
                },
                index: DetectUintIndex::Index((false, 2)),
                start: 0,
                end: 0,
            }
        );
        assert_eq!(
            detect_parse_vlan_id(">200,2").unwrap(),
            DetectUintArrayData {
                du: DetectUintData {
                    arg1: 200,
                    arg2: 0,
                    mode: DetectUintMode::DetectUintModeGt,
                },
                index: DetectUintIndex::Index((false, 2)),
                start: 0,
                end: 0,
            }
        );
        assert_eq!(
            detect_parse_vlan_id("200-300,0").unwrap(),
            DetectUintArrayData {
                du: DetectUintData {
                    arg1: 200,
                    arg2: 300,
                    mode: DetectUintMode::DetectUintModeRange,
                },
                index: DetectUintIndex::Index((false, 0)),
                start: 0,
                end: 0,
            }
        );
        assert_eq!(
            detect_parse_vlan_id("0xC8,2").unwrap(),
            DetectUintArrayData {
                du: DetectUintData {
                    arg1: 200,
                    arg2: 0,
                    mode: DetectUintMode::DetectUintModeEqual,
                },
                index: DetectUintIndex::Index((false, 2)),
                start: 0,
                end: 0,
            }
        );
        assert!(detect_parse_vlan_id("200abc").is_none());
        assert!(detect_parse_vlan_id("4096").is_none());
        assert!(detect_parse_vlan_id("600,abc").is_none());
        assert!(detect_parse_vlan_id("600,100").is_none());
        assert!(detect_parse_vlan_id("123,-4").is_none());
        assert!(detect_parse_vlan_id("1,2,3").is_none());
    }
}
