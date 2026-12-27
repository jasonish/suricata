/* Copyright (C) 2017-2025 Open Information Security Foundation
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

// written by Clément Galland <clement.galland@epita.fr>

use nom8::bytes::streaming::{tag, take_while};
use nom8::combinator::map_res;
use nom8::number::streaming::be_u8;
use nom8::IResult;
use nom8::Parser;
use std::str;
const READREQUEST: u8 = 1;
const WRITEREQUEST: u8 = 2;
const DATA: u8 = 3;
const ACK: u8 = 4;
const ERROR: u8 = 5;

#[derive(Debug, PartialEq, Eq)]
pub struct Request {
    pub opcode: u8,
    pub filename: String,
    pub mode: String,
}

impl Request {
    pub fn new(opcode: u8, filename: String, mode: String) -> Request {
        Request {
            opcode,
            filename,
            mode: mode.to_lowercase(),
        }
    }
    pub fn is_mode_ok(&self) -> bool {
        matches!(self.mode.as_str(), "netascii" | "mail" | "octet")
    }
    pub fn is_opcode_ok(&self) -> bool {
        matches!(self.opcode, READREQUEST | WRITEREQUEST | ACK | DATA | ERROR)
    }
}

fn getstr(i: &[u8]) -> IResult<&[u8], &str> {
    map_res(take_while(|c| c != 0), str::from_utf8).parse(i)
}

fn tftp_request(slice: &[u8]) -> IResult<&[u8], Request> {
    let (i, _) = tag(&[0u8][..]).parse(slice)?;
    let (i, opcode) = be_u8.parse(i)?;
    let (i, filename) = getstr(i)?;
    let (i, _) = tag(&[0u8][..]).parse(i)?;
    let (i, mode) = getstr(i)?;
    Ok((
        i,
        Request::new(
            opcode,
            String::from(filename),
            String::from(mode),
        ),
    ))
}

pub fn parse_tftp_request(input: &[u8]) -> Option<Request> {
    let (_, tx) = tftp_request(input).ok()?;
    (tx.is_mode_ok() && tx.is_opcode_ok()).then_some(tx)
}

#[cfg(test)]
mod test {
    use super::*;
    static READ_REQUEST: [u8; 20] = [
        0x00, 0x01, 0x72, 0x66, 0x63, 0x31, 0x33, 0x35, 0x30, 0x2e, 0x74, 0x78, 0x74, 0x00, 0x6f,
        0x63, 0x74, 0x65, 0x74, 0x00,
    ];
    /* filename not terminated */
    static READ_REQUEST_INVALID_1: [u8; 20] = [
        0x00, 0x01, 0x72, 0x66, 0x63, 0x31, 0x33, 0x35, 0x30, 0x2e, 0x74, 0x78, 0x74, 0x6e, 0x6f,
        0x63, 0x74, 0x65, 0x74, 0x00,
    ];
    /* garbage */
    static READ_REQUEST_INVALID_2: [u8; 3] = [0xff, 0xff, 0xff];
    static WRITE_REQUEST: [u8; 20] = [
        0x00, 0x02, 0x72, 0x66, 0x63, 0x31, 0x33, 0x35, 0x30, 0x2e, 0x74, 0x78, 0x74, 0x00, 0x6f,
        0x63, 0x74, 0x65, 0x74, 0x00,
    ];
    /* filename not terminated */
    static INVALID_OPCODE: [u8; 20] = [
        0x00, 0x06, 0x72, 0x66, 0x63, 0x31, 0x33, 0x35, 0x30, 0x2e, 0x74, 0x78, 0x74, 0x6e, 0x6f,
        0x63, 0x74, 0x65, 0x74, 0x00,
    ];
    static INVALID_MODE: [u8; 20] = [
        0x00, 0x01, 0x72, 0x66, 0x63, 0x31, 0x33, 0x35, 0x30, 0x2e, 0x74, 0x78, 0x74, 0x00, 0x63,
        0x63, 0x63, 0x63, 0x63, 0x00,
    ];

    #[test]
    pub fn test_parse_tftp_read_request_1() {
        let tx = Request {
            opcode: READREQUEST,
            filename: String::from("rfc1350.txt"),
            mode: String::from("octet"),
        };

        let txp = parse_tftp_request(&READ_REQUEST[..]).unwrap();
        assert_eq!(tx, txp);
    }

    #[test]
    pub fn test_parse_tftp_write_request_1() {
        let tx = Request {
            opcode: WRITEREQUEST,
            filename: String::from("rfc1350.txt"),
            mode: String::from("octet"),
        };

        let txp = parse_tftp_request(&WRITE_REQUEST[..]).unwrap();
        assert_eq!(tx, txp);
    }

    // Invalid request: filename not terminated
    #[test]
    pub fn test_parse_tftp_read_request_2() {
        assert_eq!(None, parse_tftp_request(&READ_REQUEST_INVALID_1[..]));
    }

    // Invalid request: garbage input
    #[test]
    pub fn test_parse_tftp_read_request_3() {
        assert_eq!(None, parse_tftp_request(&READ_REQUEST_INVALID_2[..]));
    }

    #[test]
    pub fn test_parse_tftp_invalid_opcode_1() {
        assert_eq!(None, parse_tftp_request(&INVALID_OPCODE[..]));
    }

    #[test]
    pub fn test_parse_tftp_invalid_mode() {
        assert_eq!(None, parse_tftp_request(&INVALID_MODE[..]));
    }
}
