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

#[derive(Clone, Debug, PartialEq, EnumStringU8)]
#[repr(u8)]
pub enum NTPMode {
    Reserved = 0,
    SymmetricActive = 1,
    SymmetricPassive = 2,
    Client = 3,
    Server = 4,
    Broadcast = 5,
    Control = 6,
    Private = 7,
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::detect::uint::DetectUintMode;

    #[test]
    fn test_ntp_parse_known_mode_strings() {
        let ctx = detect_parse_uint_enum::<u8, NTPMode>("reserved").unwrap();
        assert_eq!(ctx.arg1, 0);
        assert_eq!(ctx.mode, DetectUintMode::DetectUintModeEqual);

        let ctx = detect_parse_uint_enum::<u8, NTPMode>("symmetric_active").unwrap();
        assert_eq!(ctx.arg1, 1);
        assert_eq!(ctx.mode, DetectUintMode::DetectUintModeEqual);

        let ctx = detect_parse_uint_enum::<u8, NTPMode>("symmetric_passive").unwrap();
        assert_eq!(ctx.arg1, 2);
        assert_eq!(ctx.mode, DetectUintMode::DetectUintModeEqual);

        let ctx = detect_parse_uint_enum::<u8, NTPMode>("client").unwrap();
        assert_eq!(ctx.arg1, 3);
        assert_eq!(ctx.mode, DetectUintMode::DetectUintModeEqual);

        let ctx = detect_parse_uint_enum::<u8, NTPMode>("server").unwrap();
        assert_eq!(ctx.arg1, 4);
        assert_eq!(ctx.mode, DetectUintMode::DetectUintModeEqual);

        let ctx = detect_parse_uint_enum::<u8, NTPMode>("broadcast").unwrap();
        assert_eq!(ctx.arg1, 5);
        assert_eq!(ctx.mode, DetectUintMode::DetectUintModeEqual);

        let ctx = detect_parse_uint_enum::<u8, NTPMode>("control").unwrap();
        assert_eq!(ctx.arg1, 6);
        assert_eq!(ctx.mode, DetectUintMode::DetectUintModeEqual);

        let ctx = detect_parse_uint_enum::<u8, NTPMode>("private").unwrap();
        assert_eq!(ctx.arg1, 7);
        assert_eq!(ctx.mode, DetectUintMode::DetectUintModeEqual);
    }

    #[test]
    fn test_ntp_parse_mode_integer() {
        let ctx = detect_parse_uint_enum::<u8, NTPMode>("255").unwrap();
        assert_eq!(ctx.arg1, 255);
        assert_eq!(ctx.mode, DetectUintMode::DetectUintModeEqual);
    }

    #[test]
    fn test_ntp_parse_mode_invalid() {
        assert!(detect_parse_uint_enum::<u8, NTPMode>("invalid_mode").is_none());
        assert!(detect_parse_uint_enum::<u8, NTPMode>("symmetric_private").is_none());
        assert!(detect_parse_uint_enum::<u8, NTPMode>("256").is_none());
    }
}
