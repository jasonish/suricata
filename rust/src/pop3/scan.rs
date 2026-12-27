/* Copyright (C) 2025-2026 Open Information Security Foundation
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

use nom8::{
    bytes::complete::{take_while, take_while_m_n},
    bytes::streaming::{tag, take_until},
    combinator::map_res,
    {AsChar, IResult, Parser},
};

#[inline]
fn is_base64_char(b: u8) -> bool {
    b.is_alphanum() || b"+/=".contains(&b)
}

fn parse_base64_message(input: &[u8]) -> IResult<&[u8], &[u8]> {
    let (input, value) = take_while(is_base64_char).parse(input)?;
    let (input, _) = tag("\r\n").parse(input)?;
    Ok((input, value))
}

fn find_end_of_header(input: &[u8]) -> IResult<&[u8], &[u8]> {
    let (input, value) = take_until("\r\n").parse(input)?;
    let (input, _) = tag("\r\n").parse(input)?;
    Ok((input, value))
}

fn find_end_of_message(input: &[u8]) -> IResult<&[u8], &[u8]> {
    let (input, value) = take_until(".\r\n").parse(input)?;
    let (input, _) = tag(".\r\n").parse(input)?;
    Ok((input, value))
}

fn parse_response_header_with_octets(input: &[u8]) -> IResult<&[u8], u32> {
    let (input, size) = map_res(
        take_while_m_n(1, 10, |b: u8| b.is_ascii_digit()),
        std::str::from_utf8,
    )
    .parse(input)?;
    let size: u32 = size.parse::<u32>().unwrap_or_default();
    Ok((input, size))
}

impl POP3State {
    /// Search a multiline response for the end of message marker and return
    /// the data after it. When an incomplete response is passed in again with
    /// more data, resume where the previous search stopped instead of
    /// searching the whole response again.
    fn find_end_of_multiline<'a>(&mut self, start: &'a [u8]) -> Option<&'a [u8]> {
        // Back up 2 bytes so a 3 byte marker split across calls is found.
        let skip = std::cmp::min(self.eom_search_offset.saturating_sub(2), start.len());
        match find_end_of_message(&start[skip..]) {
            Ok((rem, _eom)) => {
                self.eom_search_offset = 0;
                Some(rem)
            }
            _ => {
                self.eom_search_offset = start.len();
                None
            }
        }
    }

    fn on_request_gap(&mut self) {
        self.request_gap = true;
        self.auth_data_scanned = 0;
    }

    fn on_response_gap(&mut self) {
        self.response_gap = true;
        self.eom_search_offset = 0;
    }
}
