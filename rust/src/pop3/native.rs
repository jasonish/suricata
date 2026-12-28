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

//! POP3 parser state. The stream retains incomplete input, so search
//! offsets are relative to the start of the outstanding message.
use super::{direction, Transaction, EVENTS, PARSER};
use sawp::{parser::{Direction, Parse}, probe::{Probe, Status as ProbeStatus}};
use sawp_pop3::{Command, InnerMessage, Keyword, Response, Status};
use std::collections::VecDeque;

#[derive(Default)]
pub struct POP3State {
    pub(super) next: u64,
    pub(super) raw_ready: bool,
    pub(super) limit: usize,
    pub(super) queue: VecDeque<Transaction>,
    pub(super) retired: Option<Box<Transaction>>,
    pub(super) guess_tx: bool,
    pub(super) inspection: super::PolicyInspection,
    pub(super) retained_retr: bool,
    pub(super) updates: crate::hooks::Updates,
    pub(super) delivery: crate::hooks::Delivery,
    pub(super) hook_queue: [VecDeque<Transaction>; 2],
    pub(super) tls: bool,
    pub(super) stopped: bool,
    request_gap: bool,
    response_gap: bool,
    auth_data_next: bool,
    auth_data_scanned: usize,
    eom_search_offset: usize,
    skip_body: usize,
    retr: bool,
}

include!("scan.rs");

impl POP3State {
    pub fn new() -> Self { Self::default() }

    pub(super) fn gap(&mut self, dir: usize) {
        if dir == 0 { self.on_request_gap() } else { self.on_response_gap() }
    }

    fn add(&mut self, limit: usize) -> Option<usize> {
        if self.queue.len() > limit {
            for tx in self.queue.iter_mut().filter(|tx| !tx.complete) {
                tx.events.push(EVENTS[0]);
                tx.complete = true;
            }
            self.stopped = true;
            return None
        }
        self.queue.push_back(Transaction { id: self.next, ..Default::default() });
        self.next += 1;
        Some(self.queue.len() - 1)
    }

    fn command(&mut self, data: &[u8], limit: usize) -> Option<usize> {
        if self.auth_data_next {
            let skip = self.auth_data_scanned.min(data.len());
            let rest = match parse_base64_message(&data[skip..]) {
                Ok((rest, _)) => rest,
                Err(nom8::Err::Incomplete(_)) => {
                    self.auth_data_scanned = data.len() - usize::from(data.ends_with(b"\r"));
                    return None
                }
                Err(_) => {
                    self.stopped = true;
                    return None
                }
            };
            self.auth_data_scanned = 0;
            self.auth_data_next = false;
            let id = self.add(limit)?;
            self.queue[id].request = Some(Command {
                keyword: Keyword::Unknown("<SASL DATA>".into()), args: Vec::new(),
            });
            return Some(data.len() - rest.len())
        }
        let (rem, _) = find_end_of_header(data).ok()?;
        let end = data.len() - rem.len();
        let Ok((_, Some(msg))) = PARSER.parse(&data[..end], Direction::ToServer) else {
            self.stopped = true;
            return None
        };
        let InnerMessage::Command(command) = msg.inner else { return None };
        let id = self.add(limit)?;
        self.queue[id].errors(msg.error_flags);
        self.queue[id].request = Some(command);
        Some(end)
    }

    fn skip_message(&mut self, data: &[u8], index: Option<usize>) -> Option<usize> {
        let rest = self.find_end_of_multiline(data)?;
        self.retr = false;
        if let Some(i) = index { self.queue[i].complete = true; }
        Some(data.len() - rest.len())
    }

    fn response(&mut self, data: &[u8], limit: usize) -> Option<usize> {
        // An unretired RETR has no response object even when the
        // multiline body finished. The response cursor still points to
        // that command. Keep only its kind after it has been logged.
        let index = if self.retained_retr { None } else { self.queue.iter().position(|tx| !tx.complete) };
        if self.skip_body != 0 {
            let n = self.skip_body.min(data.len());
            self.skip_body -= n;
            return Some(n)
        }
        // A challenge can immediately follow counted RETR data. It ends
        // the current response even if the preceding search was partial.
        if data.starts_with(b"+ \r\n") {
            self.retained_retr = false;
            if let Some(i) = index {
                self.auth_data_next = self.queue[i].request.as_ref().is_some_and(|c| c.keyword == Keyword::AUTH);
                self.queue[i].response = Some(Response { status: Status::OK, header: Vec::new(), data: Vec::new() });
                self.queue[i].complete = true;
            }
            self.retr = false;
            self.eom_search_offset = 0;
            return Some(4)
        }
        if self.retr {
            return self.skip_message(data, index)
        }
        let (body, header) = if self.eom_search_offset == 0 {
            find_end_of_header(data).ok()?
        } else {
            (data, &data[..0])
        };
        let command = index.and_then(|i| self.queue[i].request.as_ref());
        let keyword = if self.retained_retr { Some(&Keyword::RETR) } else { command.map(|c| &c.keyword) };
        let mut end = data.len() - body.len();
        if !header.starts_with(b"-ERR") {
            let multiline = match keyword {
                Some(Keyword::LIST | Keyword::UIDL) => command.is_some_and(|c| c.args.is_empty()),
                Some(Keyword::TOP | Keyword::RETR) => true,
                _ => false,
            };
            if keyword == Some(&Keyword::RETR) {
                self.retr = true;
                if header.starts_with(b"+OK ") && header.ends_with(b"octets") {
                    self.skip_body = parse_response_header_with_octets(&header[4..])
                        .map_or(0, |(_, size)| size as usize);
                    return Some(end)
                }
                // Do not retain or log the downloaded message as a status line.
                return self.skip_message(data, index)
            }
            if multiline {
                end = data.len() - self.find_end_of_multiline(data)?.len();
            } else if keyword == Some(&Keyword::CAPA) && !body.is_empty() {
                if let Ok((rest, _)) = find_end_of_message(body) {
                    end = data.len() - rest.len();
                }
            }
        }
        self.eom_search_offset = 0;
        let Ok((_, Some(msg))) = PARSER.parse(&data[..end], Direction::ToClient) else {
            self.stopped = true;
            return None
        };
        let InnerMessage::Response(response) = msg.inner else { return None };
        if std::mem::take(&mut self.retained_retr) { return Some(end) }
        let index = match index { Some(i) => i, None => self.add(limit)? };
        let tx = &mut self.queue[index];
        if response.status == Status::OK {
            match tx.request.as_ref().map(|c| &c.keyword) {
                Some(Keyword::AUTH) => self.auth_data_next = true,
                Some(Keyword::STLS) => self.tls = true,
                _ => {}
            }
        }
        tx.errors(msg.error_flags);
        tx.response = Some(response);
        tx.complete = true;
        self.raw_ready = true;
        Some(end)
    }

    pub(super) fn feed(&mut self, dir: usize, mut data: &[u8], limit: usize) -> usize {
        let gap = if dir == 0 { &mut self.request_gap } else { &mut self.response_gap };
        if *gap {
            if PARSER.probe(data, direction(dir == 1)) != ProbeStatus::Recognized { return data.len() }
            *gap = false;
        }
        let len = data.len();
        while !data.is_empty() && !self.stopped && !self.tls {
            let consumed = if dir == 0 { self.command(data, limit) } else { self.response(data, limit) };
            let Some(n) = consumed.filter(|&n| n > 0) else { break };
            data = &data[n..];
        }
        len - data.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    include!("scan_tests.rs");

    #[test]
    fn test_multiline_status_line_not_parsed_again() {
        let mut state = POP3State::new();
        assert_eq!(state.feed(0, b"LIST\r\n", 8), 6);
        assert_eq!(state.feed(1, b"+OK\r\nabc", 8), 0);
        assert_eq!(state.eom_search_offset, 8);
        assert_eq!(state.feed(1, b"+OKxxabcdef", 8), 0);
        assert_eq!(state.eom_search_offset, 11);
    }

    #[test]
    fn test_retr_octets_lines_are_data() {
        let mut state = POP3State::new();
        assert_eq!(state.feed(0, b"RETR 1\r\n", 8), 8);
        let first = b"+OK 0 octets\r\n+OK 0 octets\r\n";
        assert_eq!(state.feed(1, first, 8), 14);
        assert_eq!(state.feed(1, first, 8), 0);
        assert!(!state.queue[0].complete);
    }

    #[test]
    fn test_challenge_clears_search_offset() {
        let mut state = POP3State::new();
        assert_eq!(state.feed(0, b"RETR 1\r\nLIST\r\n", 8), 14);
        let first = b"+OK 3 octets\r\nabc+ \r\n+OK\r\n1 100\r\n";
        let consumed = state.feed(1, first, 8);
        assert_eq!(consumed, 21);
        let mut second = first[consumed..].to_vec();
        second.extend_from_slice(b".\r\n");
        assert_eq!(state.feed(1, &second, 8), second.len());
        let list = state.queue.iter().find(|tx| {
            matches!(tx.request.as_ref().map(|c| &c.keyword), Some(Keyword::LIST))
        });
        let response = list.unwrap().response.as_ref().unwrap();
        assert_eq!(response.data, vec![b"1 100".to_vec()]);
    }

    #[test]
    fn test_auth_data_scan_resumes() {
        let mut state = POP3State::new();
        state.auth_data_next = true;
        assert_eq!(state.feed(0, b"QUJD", 8), 0);
        assert_eq!(state.auth_data_scanned, 4);
        assert_eq!(state.feed(0, b"!!!!QUJD", 8), 0);
        assert_eq!(state.auth_data_scanned, 8);
    }

    #[test]
    fn test_auth_data_split_crlf() {
        let mut state = POP3State::new();
        state.auth_data_next = true;
        assert_eq!(state.feed(0, b"QUJD\r", 8), 0);
        assert_eq!(state.auth_data_scanned, 4);
        assert_eq!(state.feed(0, b"QUJD\r\n", 8), 6);
        assert!(!state.auth_data_next);
        assert_eq!(state.auth_data_scanned, 0);
        assert_eq!(state.queue.len(), 1);
    }

    #[test]
    fn test_auth_data_scan_reset_on_gap() {
        let mut state = POP3State::new();
        state.auth_data_next = true;
        assert_eq!(state.feed(0, b"QUJDQUJD", 8), 0);
        assert_eq!(state.auth_data_scanned, 8);
        state.on_request_gap();
        assert_eq!(state.auth_data_scanned, 0);
    }

    #[test]
    fn probe_recovers_an_acknowledged_gap() {
        let mut state = POP3State::new();
        state.gap(0);
        assert_eq!(state.feed(0, b"partial", 8), 7);
        assert!(state.request_gap);
        assert_eq!(state.feed(0, b"STAT\r\n", 8), 6);
        assert!(!state.request_gap);
        state.gap(1);
        assert_eq!(state.feed(1, b"suffix", 8), 6);
        assert!(state.response_gap);
        assert_eq!(state.feed(1, b"+OK 1 128\r\n", 8), 11);
        assert!(!state.response_gap);
        assert!(state.queue[0].complete);
    }
}
