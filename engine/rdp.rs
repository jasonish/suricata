//! RDP negotiation and initial connection metadata.
#[path = "../rust/src/rdp/error.rs"]
mod error;
#[allow(clippy::enum_variant_names, clippy::needless_return)]
#[path = "../rust/src/rdp/parser.rs"]
mod parser;
#[path = "../rust/src/rdp/util.rs"]
mod util;
#[path = "../rust/src/rdp/windows.rs"]
mod windows;

use crate::{decode::Packet, driver::{Replay, Sink, Stats}, flow::Flow};
use parser::*;
use crate::rules::Rule;
use std::{collections::BTreeMap, io};
use tls_parser::{parse_tls_plaintext, TlsMessage, TlsMessageHandshake, TlsRecordType};

include!("../rust/src/rdp/items.rs");

#[allow(clippy::needless_return)]
mod fields {
    use super::{parser::*, windows, RdpTransactionItem, Transaction as RdpTransaction};
    use crate::jsonbuilder::{JsonBuilder, JsonError};
    use x509_parser::prelude::{FromDer, X509Certificate};
    include!("../rust/src/rdp/fields.rs");
}

pub struct Transaction {
    bits: crate::hooks::Bits,
    pub id: u64,
    item: RdpTransactionItem,
}

impl Transaction {
    fn dir(&self) -> usize {
        usize::from(!matches!(self.item, RdpTransactionItem::X224ConnectionRequest(_) |
            RdpTransactionItem::McsConnectRequest(_)))
    }

    pub fn metadata(&self) -> io::Result<serde_json::Value> {
        let mut js = crate::jsonbuilder::JsonBuilder::try_new_object().map_err(io::Error::other)?;
        fields::log(self, &mut js).map_err(io::Error::other)?;
        js.close().map_err(io::Error::other)?;
        let mut value: serde_json::Value = serde_json::from_str(js.as_str())?;
        Ok(value["rdp"].take())
    }
}

fn probe_rdp(input: &[u8]) -> bool {
    !input.is_empty() && input[0] == TpktVersion::T123 as u8
}

fn probe_tls_handshake(input: &[u8]) -> bool {
    !input.is_empty() && input[0] == u8::from(TlsRecordType::Handshake)
}

#[derive(Clone)]
pub struct Settings {
    ports: crate::app_proto::Probe,
    detect_only: bool,
}

impl Settings {
    pub fn load(config: &BTreeMap<String, String>) -> anyhow::Result<Option<Self>> {
        let ports = crate::app_proto::Probe::load(config, "rdp", "tcp", "3389")?;
        Ok(ports.enabled().then_some(Self { detect_only: !ports.parse, ports }))
    }

    pub fn detect(&self, flow: &Flow, prefix: &[u8]) -> bool {
        self.ports.accepts(flow) && probe_rdp(prefix)
    }
}

#[derive(Default)]
pub struct State {
    tls: bool,
    pub(crate) stopped: bool,
    pub detected: bool,
    detect_only: bool,
    guess_tx: bool,
    pending: Vec<Transaction>,
    inspect: [Vec<Transaction>; 2],
    pub(crate) pending_inspection: [bool; 2],
}

impl State {
    pub(crate) fn guess(&self, id: u64) -> Option<(usize, &Transaction)> {
        self.pending.iter().chain(self.inspect.iter().flatten()).find(|tx| tx.id == id + 1)
            .map(|tx| (tx.dir(), tx))
    }

    // This parser logs and releases messages after the packet rules run.
    pub(crate) fn first_pending(&self, dir: usize, count: u64) -> u64 {
        self.pending.iter().chain(self.inspect[1 - dir].iter()).filter(|tx| tx.dir() != dir)
            .map(|tx| tx.id - 1).min().unwrap_or(count)
    }

    fn feed(&mut self, input: &[u8], reverse: bool, flow_tx: &mut u64, counts: &mut Stats) -> usize {
        let mut bytes = input;
        while !bytes.is_empty() && !self.stopped {
            self.detected = true;
            let item = if self.tls {
                match parse_tls_plaintext(bytes) {
                    Ok((rest, record)) => {
                        bytes = rest;
                        if !reverse { continue }
                        record.msg.iter().find_map(|message| {
                            if let TlsMessage::Handshake(TlsMessageHandshake::Certificate(list)) = message {
                                self.stopped = true;
                                Some(RdpTransactionItem::TlsCertificateChain(list.cert_chain.iter()
                                    .map(|cert| CertificateBlob { data: cert.data.to_vec() }).collect()))
                            } else { None }
                        })
                    }
                    Err(nom7::Err::Incomplete(_)) => break,
                    Err(_) => { self.stopped = true; counts.rdp_errors += 1; break }
                }
            } else {
                match parse_t123_tpkt(bytes) {
                    Ok((rest, packet)) => {
                        bytes = rest;
                        match packet.child {
                            T123TpktChild::X224ConnectionRequest(req) if !reverse =>
                                Some(RdpTransactionItem::X224ConnectionRequest(req)),
                            T123TpktChild::X224ConnectionConfirm(conf) if reverse =>
                                Some(RdpTransactionItem::X224ConnectionConfirm(conf)),
                            T123TpktChild::Data(data) => match data.child {
                                X223DataChild::McsConnectRequest(req) if !reverse =>
                                    Some(RdpTransactionItem::McsConnectRequest(req)),
                                X223DataChild::McsConnectResponse(resp) if reverse => {
                                    self.stopped = true;
                                    Some(RdpTransactionItem::McsConnectResponse(resp))
                                }
                                _ => None,
                            },
                            _ => None,
                        }
                    }
                    Err(nom8::Err::Incomplete(_)) => break,
                    Err(_) if probe_tls_handshake(bytes) => {
                        self.tls = true;
                        continue;
                    }
                    Err(_) => { self.stopped = true; counts.rdp_errors += 1; break }
                }
            };
            if let Some(item) = item {
                counts.rdp_tx += 1;
                *flow_tx += 1;
                self.pending.push(Transaction { id: *flow_tx, item, bits: Default::default() });
            }
        }
        if self.stopped { input.len() } else { input.len() - bytes.len() }
    }
}

pub fn packet(flow: &mut Flow, packet: &Packet, reverse: bool, settings: &Settings, replay: &Replay,
              rules: &[Rule], counts: &mut Stats) -> bool {
    let before_errors = counts.rdp_errors;
    let state = flow.rdp.get_or_insert_with(|| {
        if settings.detect_only { counts.rdp_flows += 1; }
        else { flow.detection.defer_counter(crate::app_proto::App::Rdp); }
        Box::new(State { detect_only: settings.detect_only, guess_tx: replay.guess_tx, ..Default::default() })
    });
    // The RDP transaction parser stops after negotiation. The TCP
    // stream remains visible to frame rules and logging until close.
    let dir = usize::from(reverse);
    let side = if replay.inline { dir } else { 1 - dir };
    let ack = (!replay.inline).then(|| u32::from_be_bytes(packet.header[8..12].try_into().unwrap()));
    if !settings.detect_only && flow.app_error.is_none() && packet.header[13] & 0x16 == 0x10 &&
            flow.flags[side] & 1 == 0 && flow.streams[side].as_mut().is_some_and(|s|
                s.delivery_gap(flow.raw.as_deref(), side, ack, flow.progress[1 - side].last_ack())) {
        flow.gap[side] = true;
        counts.rdp_gaps += 1;
        if let Some(raw) = &mut flow.raw { raw.trigger(side); }
        state.stopped = true;
        return true
    }
    if state.stopped && !replay.log_frames && !replay.budget.has_frame_rules() {
        if let Some(stream) = &mut flow.streams[dir] {
            if replay.inline || flow.app_error.is_some() { stream.release_cursor(); }
            else { stream.track_tail(packet); }
        }
        return false
    }
    let stream = flow.streams[dir].get_or_insert_with(|| Box::new(replay.budget.stream()));
    if !settings.detect_only { stream.observe("rdp", replay, rules); }
    stream.accept(packet);
    if let Some(stream) = &mut flow.streams[side] {
        let before = flow.transactions;
        stream.feed(ack, |data| {
            if settings.detect_only {
                state.detected = true;
                data.len()
            } else { state.feed(data, side == 1, &mut flow.transactions, counts) }
        });
        if !replay.inline && flow.transactions != before {
            if let Some(raw) = &mut flow.raw { raw.trigger(side); }
        }
    }
    counts.rdp_errors != before_errors
}

impl State {
    fn inspect(&self, flow: &mut Flow, reverse: bool, number: Option<u64>,
               rules: &[Rule], counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
        // The verdict needs the new messages now. Retain them until
        // packet signatures have had a chance to guess the transaction.
        let dir = usize::from(reverse);
        for rule in rules.iter().filter(|r| r.header.rdp) {
            if !rule.matches_hook(flow, reverse, 1) { continue }
            let current = self.pending.iter().filter(|tx| tx.dir() == dir);
            for tx in self.inspect[dir].iter().chain(current).rev() {
                if rule.scoped_alert(flow, reverse, counts, (tx.id - 1) as usize, &tx.bits) {
                    output.rdp(flow, reverse, number, tx, Some(rule))?;
                }
            }
        }
        Ok(())
    }

    fn deliver(&mut self, flow: &Flow, reverse: bool, number: Option<u64>,
               rules: &[Rule], output: &mut impl Sink) -> io::Result<()> {
        // Each RDP message is an immediately complete one-sided transaction.
        // Passive parsing logs on the peer ACK and inspects on the next
        // packet in the sender's direction, or at EOF.
        let hooks = rules.iter().any(|r| r.header.rdp && r.hook().is_some());
        for tx in self.pending.drain(..) {
            output.rdp(flow, reverse, number, &tx, None)?;
            if hooks || self.guess_tx {
                self.inspect[tx.dir()].push(tx);
            }
        }
        self.inspect[usize::from(reverse)].clear();
        Ok(())
    }
}

pub fn inspect(flow: &mut Flow, input: crate::driver::MessagePacket, rules: &[Rule],
               counts: &mut Stats, output: &mut impl Sink) -> io::Result<bool> {
    let crate::driver::MessagePacket { packet, reverse, firewall } = input;
    let dir = usize::from(reverse);
    let Some(mut state) = flow.rdp.take() else { return Ok(false) };
    let mut blocked = false;
    if let Some((fw, replay, wire)) = firewall.filter(|_|
            !state.inspect[dir].is_empty() || state.pending.iter().any(|tx| tx.dir() == dir)) {
        flow.rdp = Some(state);
        blocked = fw.filter_message(flow, packet, reverse, (replay, wire), counts, output)?;
        state = flow.rdp.take().unwrap();
        let current = state.pending.iter().filter(|tx| tx.dir() == dir);
        let messages = state.inspect[dir].iter().chain(current).map(crate::firewall::Message::Rdp);
        blocked = blocked || fw.messages(flow, packet, reverse, messages, counts, output)?;
        // A one-sided transaction leaves work at EOF when only its
        // sender has a rule group, or a packet policy skipped both.
        let groups = fw.message_groups(flow, crate::app_proto::App::Rdp);
        state.pending_inspection = std::array::from_fn(|side|
            flow.firewall.skip_app || groups[dir] && !groups[side]);
    }
    if blocked {
        // The ordinary packet pass (including flush) will be skipped.
        state.deliver(flow, reverse, Some(counts.packets), &[], output)?;
    } else {
        state.inspect(flow, reverse, Some(counts.packets), rules, counts, output)?;
    }
    flow.rdp = Some(state);
    Ok(blocked)
}

pub fn flush(flow: &mut Flow, reverse: bool, number: Option<u64>, rules: &[Rule],
             output: &mut impl Sink) -> io::Result<()> {
    if let Some(mut state) = flow.rdp.take() {
        state.deliver(flow, reverse, number, rules, output)?;
        flow.rdp = Some(state);
    }
    Ok(())
}

pub(crate) fn drain(flow: &mut Flow, dir: usize, counts: &mut Stats) {
    if let Some(state) = flow.rdp.as_mut().filter(|s| !s.stopped && !s.detect_only) {
        if let Some(stream) = &mut flow.streams[dir] {
            stream.feed(None, |bytes| state.feed(bytes, dir == 1, &mut flow.transactions, counts));
        }
    }
}

pub fn finish(flow: &mut Flow, rules: &[Rule], counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
    let Some(mut state) = flow.rdp.take() else { return Ok(()) };
    if !state.detect_only {
        for dir in 0..2 {
            if let Some(stream) = &mut flow.streams[dir] {
                stream.feed(None, |data| state.feed(data, dir == 1, &mut flow.transactions, counts));
            }
            state.inspect(flow, dir == 1, None, rules, counts, output)?;
            state.deliver(flow, dir == 1, None, rules, output)?;
        }
    }
    flow.rdp = Some(state);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_probe_rdp() {
        let buf: &[u8] = &[0x03, 0x00];
        assert!(probe_rdp(buf));
    }

    #[test]
    fn test_probe_rdp_other() {
        let buf: &[u8] = &[0x04, 0x00];
        assert!(!probe_rdp(buf));
    }

    #[test]
    fn test_probe_tls_handshake() {
        let buf: &[u8] = &[0x16, 0x00];
        assert!(probe_tls_handshake(buf));
    }

    #[test]
    fn test_probe_tls_handshake_other() {
        let buf: &[u8] = &[0x17, 0x00];
        assert!(!probe_tls_handshake(buf));
    }

    const COOKIE: &[u8] = b"\x03\x00\x00% \xe0\x00\x00\x00\x00\x00Cookie: mstshash=user123\x0d\x0a";
    const REQUEST: &[u8] = b"\x03\x00\x00\x16\x02\xf0\x80\x7f\x65Duca\x08\x03\xc0\x08\x00\x00\x00\x00\x00";
    const RESPONSE: &[u8] = b"\x03\x00\x00\x09\x02\xf0\x80\x7ff";

    fn cookie_request() -> RdpTransactionItem {
        RdpTransactionItem::X224ConnectionRequest(X224ConnectionRequest {
            cdt: 0,
            dst_ref: 0,
            src_ref: 0,
            class: 0,
            options: 0,
            cookie: Some(RdpCookie { mstshash: String::from("user123") }),
            negotiation_request: None,
            data: Vec::new(),
        })
    }

    fn split(data: &[u8], at: usize, reverse: bool, expected: RdpTransactionItem) {
        let (mut state, mut stats, mut id) = (State::default(), Stats::default(), 0);
        assert_eq!(state.feed(&data[..at], reverse, &mut id, &mut stats), 0);
        assert!(state.pending.is_empty());
        assert_eq!(state.feed(data, reverse, &mut id, &mut stats), data.len());
        assert_eq!(state.pending.len(), 1);
        assert_eq!(state.pending[0].item, expected);
        assert_eq!(stats.rdp_errors, 0);
    }

    #[test]
    fn test_parse_ts_rdp() {
        split(COOKIE, 8, false, cookie_request());
    }

    #[test]
    fn test_parse_tc_rdp() {
        split(RESPONSE, 5, true, RdpTransactionItem::McsConnectResponse(McsConnectResponse {}));
    }

    fn invalid(reverse: bool) {
        let (mut state, mut stats, mut id) = (State::default(), Stats::default(), 0);
        state.feed(&[3, 0, 0, 1, 0], reverse, &mut id, &mut stats);
        assert_eq!(stats.rdp_errors, 1);
        assert!(state.stopped && state.pending.is_empty());
    }

    #[test]
    fn test_parse_ts_other() {
        invalid(false);
    }

    #[test]
    fn test_parse_tc_other() {
        invalid(true);
    }

    #[test]
    fn test_parse_ts_overrun_then_rdp() {
        let (mut state, mut stats, mut id) = (State::default(), Stats::default(), 0);
        let bytes = [b"\x03\x00\x00\x12\x02\xf0\x80\x7feDuca\x04\x01\xc0\xff\x00".as_slice(), COOKIE].concat();
        assert_eq!(state.feed(&bytes, false, &mut id, &mut stats), bytes.len());
        assert_eq!(state.pending.len(), 1);
        assert_eq!(state.pending[0].item, cookie_request());
    }

    fn requests(count: usize) -> State {
        let (mut state, mut stats, mut id) = (State::default(), Stats::default(), 0);
        let data = REQUEST.repeat(count);
        assert_eq!(state.feed(&data, false, &mut id, &mut stats), data.len());
        assert_eq!(state.pending.len(), count);
        assert_eq!(id, count as u64);
        assert_eq!(stats.rdp_tx, id);
        state
    }

    #[test]
    fn test_state_new_tx() {
        let state = requests(2);
        assert_eq!(state.pending[0].id, 1);
        assert_eq!(state.pending[1].id, 2);
        assert!(!state.tls && !state.stopped);
    }

    #[test]
    fn test_tx_skip_inspect_direction() {
        for (input, reverse) in [(REQUEST, false), (RESPONSE, true)] {
            let (mut state, mut stats, mut id) = (State::default(), Stats::default(), 0);
            assert_eq!(state.feed(input, !reverse, &mut id, &mut stats), input.len());
            assert!(state.pending.is_empty());
            assert_eq!(state.feed(input, reverse, &mut id, &mut stats), input.len());
            assert_eq!(state.pending.len(), 1);
            assert_eq!(state.pending[0].id, 1);
        }
    }

    #[test]
    fn test_state_get_tx() {
        let state = requests(3);
        let tx = state.pending.iter().find(|tx| tx.id == 2).unwrap();
        assert!(std::ptr::eq(tx, &state.pending[1]));
        assert_eq!(tx.metadata().unwrap()["tx_id"], 2);
    }

    #[test]
    fn test_state_free_tx() {
        let mut state = requests(3);
        // Native pending records are released on delivery. Removing a
        // prefix must leave the remaining transaction IDs stable.
        drop(state.pending.drain(..1));
        assert_eq!(state.pending.len(), 2);
        assert_eq!(state.pending[0].id, 2);
        assert_eq!(state.pending[1].id, 3);
        assert!(state.pending.iter().all(|tx| tx.id != 1));
        let mut stats = Stats::default();
        let mut id = 3;
        state.feed(REQUEST, false, &mut id, &mut stats);
        assert_eq!(state.pending[2].id, 4);
    }

    #[test]
    fn split_negotiation_request() {
        let bytes = [3, 0, 0, 11, 6, 0xe0, 0, 0, 0, 0, 0];
        let mut state = State::default();
        let mut counts = Stats::default();
        let mut id = 0;
        for size in 1..bytes.len() {
            assert_eq!(state.feed(&bytes[..size], false, &mut id, &mut counts), 0);
        }
        assert_eq!(state.feed(&bytes, false, &mut id, &mut counts), bytes.len());
        assert_eq!(counts.rdp_tx, 1);
        assert_eq!(state.pending[0].metadata().unwrap()["event_type"], "initial_request");
    }
}
