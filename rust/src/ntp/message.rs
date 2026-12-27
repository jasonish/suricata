/* Copyright (C) 2017-2026 Open Information Security Foundation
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

// written by Pierre Chifflier  <chifflier@wzdftpd.net>

use ntp_parser::{parse_ntp, NtpPacket};

pub(crate) struct Message {
    pub version: u8,
    pub mode: u8,
    pub stratum: u8,
    pub reference: [u8; 4],
}

pub(crate) fn parse(data: &[u8]) -> nom7::IResult<&[u8], Message> {
    let (rest, packet) = parse_ntp(data)?;
    let (version, mode, stratum, id) = match packet {
        NtpPacket::V3(p) => (3, p.mode.0, p.stratum, p.ref_id),
        NtpPacket::V4(p) => (4, p.mode.0, p.stratum, p.ref_id),
    };
    Ok((rest, Message { version, mode, stratum, reference: id.to_be_bytes() }))
}

#[cfg(test)]
mod tests {
    use super::super::request::REQ;

    #[test]
    fn test_ntp_parse_request_valid() {
        let (rest, msg) = super::parse(REQ).unwrap();
        assert!(rest.is_empty());
        assert_eq!((msg.version, msg.mode, msg.stratum), (4, 3, 0));
        assert_eq!(msg.reference, [0; 4]);
    }
}
