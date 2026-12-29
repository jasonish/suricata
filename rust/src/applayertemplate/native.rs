/* Copyright (C) 2018-2022 Open Information Security Foundation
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

//! The template parser owns transactions independently of the TCP engine.
//! Both adapters use the same length-prefixed messages and probe.
use super::parser::{self, probe};
use std::collections::VecDeque;

pub struct Transaction {
    pub(super) bits: crate::hooks::Bits,
    pub(crate) policy: crate::firewall::MessageStatus,
    pub id: u64,
    pub request: String,
    pub response: Option<String>,
    pub(super) inspected: [bool; 2],
    pub(super) request_inspected: bool,
    pub(super) over_limit: bool,
    pub(super) logged: bool,
}

#[derive(Debug, PartialEq, Eq)]
struct AppLayerResult {
    status: i8,
    consumed: usize,
    needed: usize,
}

impl AppLayerResult {
    fn ok() -> Self { Self { status: 0, consumed: 0, needed: 0 } }
}

pub struct TemplateState {
    pub(super) pending: VecDeque<Transaction>,
    pub(super) retired: Option<Box<Transaction>>,
    pub(super) updates: crate::hooks::Updates,
    pub(super) parsed: Option<usize>,
    pub(crate) active: bool,
    pub(super) gaps: [bool; 2],
    pub(super) next: u64,
    pub(super) limit: usize,
    pub(super) retained: usize,
    pub(super) stopped: bool,
    needed: [usize; 2],
    pub(super) extension: Option<std::sync::Arc<super::Registration>>,
    pub(super) diagnostics: Option<super::Diagnostics>,
    pub(super) parser_error: Option<std::io::Error>,
}

impl TemplateState {
    pub(super) fn new() -> Self {
        Self { pending: VecDeque::new(), retired: None, updates: Default::default(),
            parsed: None, active: false, gaps: [false; 2], next: 0, limit: 256,
            retained: 0, stopped: false, needed: [0; 2], extension: None, diagnostics: None, parser_error: None }
    }

    pub(super) fn feed(&mut self, dir: usize, bytes: &[u8]) -> usize {
        if !self.gaps[dir] && bytes.len() < self.needed[dir] { return 0 }
        let result = if dir == 0 { self.parse_request(bytes) } else { self.parse(bytes, dir) };
        self.needed[dir] = result.needed;
        if result.status == 1 { result.consumed } else { bytes.len() }
    }

    fn parse_request(&mut self, bytes: &[u8]) -> AppLayerResult {
        self.parse(bytes, 0)
    }

    fn parse(&mut self, data: &[u8], dir: usize) -> AppLayerResult {
        if self.gaps[dir] {
            let recognized = self.extension.as_ref().map_or_else(
                || probe(data).is_ok(), |ext| ext.parser.probe(data));
            if !recognized { return AppLayerResult::ok() }
            self.gaps[dir] = false;
        }
        let mut bytes = data;
        while !bytes.is_empty() && !self.stopped {
            let result = if let Some(ext) = &self.extension {
                use suricata_plugin::protocol::Parsed;
                match ext.parser.parse(dir == 1, bytes) {
                    Ok(Parsed::Complete { consumed, message }) => Some((&bytes[consumed..], message.to_owned())),
                    Ok(Parsed::Incomplete(needed)) => {
                        return AppLayerResult { status: 1, consumed: data.len() - bytes.len(), needed };
                    }
                    Ok(Parsed::Invalid) => None,
                    Err(error) => {
                        self.parser_error = Some(error);
                        None
                    }
                }
            } else {
                match parser::parse_message(bytes) {
                    Ok(decoded) => Some(decoded),
                    Err(nom8::Err::Incomplete(_)) => {
                        return AppLayerResult { status: 1, consumed: data.len() - bytes.len(), needed: bytes.len() + 1 };
                    }
                    Err(_) => None,
                }
            };
            let Some((rest, message)) = result else {
                self.stopped = true;
                break;
            };
            bytes = rest;
            if self.retained + message.len() > 2 * 1024 * 1024 {
                self.stopped = true;
                break;
            }
            if dir == 0 {
                if let Some(log) = &self.diagnostics {
                    let _ = crate::logging::write_record(log, &format!("Notice: template: Request: {message}"));
                }
                self.retained += message.len();
                self.pending.push_back(Transaction { id: self.next, bits: Default::default(),
                    policy: Default::default(), request: message, response: None,
                    over_limit: self.pending.len() >= self.limit,
                    inspected: [false; 2], request_inspected: false, logged: false });
                self.next += 1;
                self.stopped = self.pending.len() >= self.limit;
            } else if let Some(tx) = self.pending.iter_mut().find(|tx| tx.response.is_none()) {
                self.retained += message.len();
                tx.response = Some(message);
                if let Some(log) = &self.diagnostics {
                    let _ = crate::logging::write_record(log, "Notice: template: Found response for request:");
                    let _ = crate::logging::write_record(log, &format!("Notice: template: - Request: {:?}", Some(&tx.request)));
                    let _ = crate::logging::write_record(log, &format!("Notice: template: - Response: {:?}", tx.response));
                }
            }
        }
        if self.stopped { AppLayerResult { status: -1, consumed: 0, needed: 0 } }
        else { AppLayerResult::ok() }
    }

}

include!("template_tests.rs");
