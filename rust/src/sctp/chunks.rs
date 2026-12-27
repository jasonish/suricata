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

// Author: Giuseppe Longo <glongo@oisf.net>

/// SCTP chunk types (RFC 4960 sec 3.2)
#[repr(u8)]
#[derive(EnumStringU8)]
pub enum SctpChunkType {
    Data = 0x00,
    Init = 0x01,
    InitAck = 0x02,
    Sack = 0x03,
    Heartbeat = 0x04,
    HbAck = 0x05,
    Abort = 0x06,
    Shutdown = 0x07,
    ShutdownAck = 0x08,
    Error = 0x09,
    CookieEcho = 0x0A,
    CookieAck = 0x0B,
    Ecne = 0x0C,
    Cwr = 0x0D,
    ShutdownComplete = 0x0E,
    ForwardTsn = 0xC0,
}

#[cfg(test)]
mod test {
    use super::*;
    use super::DetectUintMode;

    #[test]
    fn parse_numeric() {
        let ctx = detect_parse_uint_enum::<u8, SctpChunkType>("0").unwrap();
        assert_eq!(ctx.arg1, 0);
        let ctx = detect_parse_uint_enum::<u8, SctpChunkType>("1").unwrap();
        assert_eq!(ctx.arg1, 1);
        let ctx = detect_parse_uint_enum::<u8, SctpChunkType>("192").unwrap();
        assert_eq!(ctx.arg1, 0xC0);
    }

    #[test]
    fn parse_named() {
        let ctx = detect_parse_uint_enum::<u8, SctpChunkType>("data").unwrap();
        assert_eq!(ctx.arg1, 0);
        let ctx = detect_parse_uint_enum::<u8, SctpChunkType>("init").unwrap();
        assert_eq!(ctx.arg1, 1);
        let ctx = detect_parse_uint_enum::<u8, SctpChunkType>("init_ack").unwrap();
        assert_eq!(ctx.arg1, 2);
        let ctx = detect_parse_uint_enum::<u8, SctpChunkType>("sack").unwrap();
        assert_eq!(ctx.arg1, 3);
        let ctx = detect_parse_uint_enum::<u8, SctpChunkType>("heartbeat").unwrap();
        assert_eq!(ctx.arg1, 4);
        let ctx = detect_parse_uint_enum::<u8, SctpChunkType>("hb_ack").unwrap();
        assert_eq!(ctx.arg1, 5);
        let ctx = detect_parse_uint_enum::<u8, SctpChunkType>("abort").unwrap();
        assert_eq!(ctx.arg1, 6);
        let ctx = detect_parse_uint_enum::<u8, SctpChunkType>("shutdown").unwrap();
        assert_eq!(ctx.arg1, 7);
        let ctx = detect_parse_uint_enum::<u8, SctpChunkType>("cookie_echo").unwrap();
        assert_eq!(ctx.arg1, 0x0A);
        let ctx = detect_parse_uint_enum::<u8, SctpChunkType>("forward_tsn").unwrap();
        assert_eq!(ctx.arg1, 0xC0);
    }

    #[test]
    fn parse_case_insensitive() {
        let ctx = detect_parse_uint_enum::<u8, SctpChunkType>("INIT").unwrap();
        assert_eq!(ctx.arg1, 1);
        let ctx = detect_parse_uint_enum::<u8, SctpChunkType>("Init").unwrap();
        assert_eq!(ctx.arg1, 1);
        let ctx = detect_parse_uint_enum::<u8, SctpChunkType>("INIT_ACK").unwrap();
        assert_eq!(ctx.arg1, 2);
    }

    #[test]
    fn parse_negation() {
        let ctx = detect_parse_uint_enum::<u8, SctpChunkType>("!init").unwrap();
        assert_eq!(ctx.arg1, 1);
        assert_eq!(ctx.mode, DetectUintMode::DetectUintModeNe);
    }

    #[test]
    fn parse_invalid() {
        assert!(detect_parse_uint_enum::<u8, SctpChunkType>("foo").is_none());
        assert!(detect_parse_uint_enum::<u8, SctpChunkType>("").is_none());
    }
}
