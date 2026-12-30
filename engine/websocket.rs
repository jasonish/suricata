//! HTTP/1 upgrade to WebSocket. Keep wire frames separate from the
//! unmasked, reassembled and optionally inflated message inspected by rules.
use crate::{detect::EnumString, driver::{MessagePacket, Replay, Sink, Stats}, flow::Flow,
    rules::{Action, Rule}, uint::{detect_match_uint, detect_parse_uint, detect_parse_uint_bitflags,
        detect_parse_uint_enum, DetectBitflagModifier, DetectUintData}};
use anyhow::{bail, Context, Result};
use flate2::{Decompress, FlushDecompress};
use serde_json::{json, Value};
use std::{collections::BTreeMap, io};
use suricata_derive::EnumStringU8;

#[path = "../rust/src/websocket/parser.rs"]
mod parser;
use parser::{WebSocketOpcode, WebSocketPdu};

#[derive(Clone, Copy)]
pub struct Settings {
    detect_only: bool,
    limit: u32,
    ratio: u64,
}

impl Settings {
    pub fn load(config: &BTreeMap<String, String>) -> Result<Self> {
        let limit = crate::config::size::protocol_limit(config, "websocket.max-payload-size", 65535)?;
        let mut ratio = 128;
        if let Some(value) = config.get("app-layer.protocols.websocket.max-ratio") {
            match crate::conf::get_memval(value) {
                Ok(n @ 0..=1032) => ratio = n,
                Ok(_) => crate::rules::log_load(config,
                    "Error: websocket: Invalid value for websocket.max-ratio: must be less than or equal to 1032")?,
                Err(_) => crate::rules::log_load(config, "Error: websocket: Invalid value for websocket.max-ratio")?,
            }
        }
        let detect_only = crate::config::transports(config, "websocket")?[1] == crate::config::ParserMode::Detect;
        Ok(Self { limit, ratio, detect_only })
    }
}

#[derive(Default)]
struct Side {
    skip: u64,
    needed: usize,
    offered: u64,
    updated: bool,
    count: u64,
    slots: usize,
    fragments: Vec<u8>,
    compressed: Option<bool>,
    inflate: Option<Decompress>,
    abandoned: bool,
}

#[derive(PartialEq, Eq, Clone, Copy)]
pub enum Part { Header, Pdu, Data, Payload }

impl Part {
    pub fn frame(name: &str) -> Result<Self> {
        Ok(match name.strip_prefix("websocket.").unwrap_or(name) {
            "header" => Self::Header,
            "pdu" => Self::Pdu,
            "data" => Self::Data,
            _ => bail!("unsupported WebSocket frame {name}"),
        })
    }
}

#[derive(EnumStringU8)]
#[repr(u8)]
enum Flag { Fin = 0x80, Comp = 0x40 }

pub enum Field {
    Opcode(DetectUintData<u8>),
    Mask(DetectUintData<u32>),
    Flags(DetectUintData<u8>),
    Event(&'static str),
}

const SKIPPED: &str = "skip_end_of_payload";
const LIMIT: &str = "reassembly_limit_reached";
const RATIO: &str = "decompression_bomb";

impl Field {
    pub fn parse(key: &str, value: &str) -> Result<Self> {
        Ok(match key {
            "websocket.opcode" => Self::Opcode(detect_parse_uint_enum::<_, WebSocketOpcode>(value)
                .context("invalid WebSocket opcode")?),
            "websocket.flags" => Self::Flags(detect_parse_uint_bitflags::<_, Flag>(value, DetectBitflagModifier::Plus, false)
                .context("invalid WebSocket flags")?),
            "websocket.mask" => Self::Mask(detect_parse_uint(value).ok().context("invalid WebSocket mask")?.1),
            "app-layer-event" => Self::Event([SKIPPED, LIMIT, RATIO].into_iter()
                .find(|s| value.strip_prefix("websocket.") == Some(*s)).context("unknown WebSocket event")?),
            _ => bail!("unsupported WebSocket field {key}"),
        })
    }

    pub fn matches(&self, tx: &Transaction) -> bool {
        match self {
            Self::Opcode(v) => detect_match_uint(v, tx.pdu.opcode),
            Self::Mask(v) => tx.pdu.mask.is_some_and(|mask| detect_match_uint(v, mask)),
            Self::Flags(v) => detect_match_uint(v, tx.pdu.flags),
            Self::Event(name) => tx.events.contains(name),
        }
    }
}

pub struct Transaction {
    bits: crate::hooks::Bits,
    pub id: u64,
    offset: u64,
    frame_ids: [u64; 3],
    header: usize,
    wire_len: usize,
    raw: Vec<u8>,
    pdu: WebSocketPdu,
    events: Vec<&'static str>,
}

impl Transaction {
    pub fn bytes(&self, part: Part) -> &[u8] {
        match part {
            Part::Header => &self.raw[..self.header],
            Part::Pdu => &self.raw,
            Part::Data => &self.raw[self.header..],
            Part::Payload => &self.pdu.payload,
        }
    }

    pub fn frame(&self, part: Part) -> (&'static str, u64, u64, &[u8]) {
        let (name, frame, start) = match part {
            Part::Header => ("header", 1, 0),
            Part::Pdu => ("pdu", 2, 0),
            Part::Data => ("data", 3, self.header),
            Part::Payload => unreachable!(),
        };
        (name, self.frame_ids[frame - 1], self.offset + start as u64, self.bytes(part))
    }

    // After a passive flow drop no rule can inspect this message.
    // Only acknowledged frame previews remain to be logged.
    fn retain_frames(&mut self) -> bool {
        if self.frame_ids == [0; 3] { return false }
        self.pdu.payload = Vec::new();
        let preview = self.header + crate::stream::frame::PREVIEW;
        if self.raw.len() > preview {
            self.raw.truncate(preview);
            self.raw.shrink_to_fit();
        }
        true
    }

    pub fn metadata(&self) -> Value {
        let opcode = WebSocketOpcode::from_u(self.pdu.opcode)
            .map_or_else(|| format!("unknown-{}", self.pdu.opcode), |op| op.to_str().to_owned());
        let mut v = json!({"fin":self.pdu.fin, "opcode":opcode});
        if let Some(mask) = self.pdu.mask { v["mask"] = json!(mask); }
        v
    }
}

impl Side {
    fn message(&mut self, tx: &mut Transaction, opts: Settings) {
        let pdu = &mut tx.pdu;
        if pdu.to_skip != 0 {
            self.skip = pdu.to_skip;
            tx.events.push(SKIPPED);
        }
        // Control frames do not participate in a fragmented data message.
        if pdu.opcode >= 8 { return }
        let mut compressed = pdu.compress;
        if !self.fragments.is_empty() || !pdu.fin {
            if self.fragments.is_empty() { self.compressed = Some(compressed); }
            let room = (opts.limit as usize).saturating_sub(self.fragments.len());
            if pdu.payload.len() >= room && room != 0 { tx.events.push(LIMIT); }
            self.fragments.extend_from_slice(&pdu.payload[..room.min(pdu.payload.len())]);
            if !pdu.fin { return }
            compressed = self.compressed.take().unwrap_or(false);
            pdu.payload = std::mem::take(&mut self.fragments);
        }
        if !compressed || self.abandoned { return }
        // RFC 7692 removes the four-byte SYNC_FLUSH trailer. Retain the
        // decompression context independently in each direction.
        pdu.payload.extend_from_slice(&[0, 0, 255, 255]);
        let decoder = self.inflate.get_or_insert_with(|| Decompress::new(false));
        let start = decoder.total_in();
        let mut out = Vec::new();
        let mut chunk = [0; 8192];
        loop {
            let pos = decoder.total_in();
            let before = decoder.total_out();
            let input = &pdu.payload[(pos - start) as usize..];
            if decoder.decompress(input, &mut chunk, FlushDecompress::Sync).is_err() { break }
            let n = (decoder.total_out() - before) as usize;
            let take = n.min(opts.limit as usize - out.len());
            out.extend_from_slice(&chunk[..take]);
            if decoder.total_out() > u64::from(opts.limit) &&
                    decoder.total_out() > opts.ratio.saturating_mul(decoder.total_in()) {
                self.abandoned = true;
                self.inflate = None;
                tx.events.push(RATIO);
                break
            }
            if (n == 0 && pos == decoder.total_in()) ||
                    (n < chunk.len() && decoder.total_in() - start == pdu.payload.len() as u64) { break }
        }
        if !out.is_empty() { pdu.payload = out; }
    }
}

pub struct State {
    settings: Settings,
    sides: [Side; 2],
    pending: [Vec<Transaction>; 2],
    next_update: [bool; 2],
    pub(crate) previous: Option<Box<crate::http::State>>,
    pub(crate) http_count: u64,
    retired: Option<(usize, Box<Transaction>)>,
    next: u64,
    logged: u64,
    deferred: Option<(usize, bool)>,
    frame_kinds: [bool; 3],
    log_frames: bool,
    reserve_stream: bool,
    pub(crate) pending_inspection: [bool; 2],
    seen: [bool; 2],
    stopped: bool,
}

impl State {
    pub fn new(settings: Settings, previous: Option<Box<crate::http::State>>) -> Self {
        Self { settings, sides: Default::default(), pending: Default::default(), next_update: [false; 2], next: 0, logged: 0,
            frame_kinds: [true; 3], log_frames: false, reserve_stream: false,
            pending_inspection: [false; 2], seen: [false; 2],
            stopped: settings.detect_only, previous, http_count: 0, retired: None, deferred: None }
    }

    pub(crate) fn guess(&self, id: u64) -> Option<(usize, &Transaction)> {
        crate::packet_tx::message(&self.pending, &self.retired, id, |tx| tx.id)
    }

    pub(crate) fn both_sides(&self) -> bool { self.seen == [true; 2] }

    pub(crate) fn first_pending(&self) -> u64 {
        self.pending.iter().filter_map(|txs| txs.first().map(|tx| tx.id))
            .min().unwrap_or(self.next)
    }

    fn feed(&mut self, dir: usize, offset: u64, input: &[u8]) -> usize {
        if !input.is_empty() { self.previous = None; }
        let side = &mut self.sides[dir];
        let edge = offset + input.len() as u64;
        side.updated |= edge > side.offered;
        side.offered = edge;
        if input.len() < side.needed { return 0 }
        side.needed = 0;
        // The parser checks the previous skip count once per input
        // slice. A limit reached inside the loop affects the next call.
        let skip = side.skip.min(input.len() as u64);
        side.skip -= skip;
        let mut pos = skip as usize;
        while pos < input.len() && !self.stopped {
            let (rest, pdu) = match parser::parse_message(&input[pos..], self.settings.limit) {
                Ok(parsed) => parsed,
                Err(nom8::Err::Incomplete(nom8::Needed::Size(n))) => {
                    side.needed = (input.len() - pos).saturating_add(n.get());
                    break
                }
                Err(_) => break,
            };
            if self.pending[dir].len() >= 1024 {
                self.stopped = true;
                break
            }
            let end = input.len() - rest.len();
            let frame_ids = self.frame_kinds.map(|on| {
                // The stream itself consumes one frame slot. A full
                // list drops frame declarations, never transactions.
                if !on || side.slots + usize::from(self.reserve_stream) >= crate::frames::record::MAX_PENDING {
                    return 0
                }
                side.slots += 1;
                side.count += 1;
                side.count + u64::from(self.reserve_stream)
            });
            let mut tx = Transaction { id: self.next, bits: Default::default(), frame_ids, offset: offset + pos as u64,
                header: end - pos - pdu.payload.len(), wire_len: end - pos, raw: input[pos..end].to_vec(), pdu, events: Vec::new() };
            side.message(&mut tx, self.settings);
            self.pending[dir].push(tx);
            self.next += 1;
            pos = end;
        }
        pos
    }

    fn inspect(&mut self, flow: &mut Flow, delivery: Option<(usize, u64, bool)>, rules: &[Rule],
               counts: &mut Stats, output: &mut impl Sink, guess: bool) -> io::Result<()> {
        let number = delivery.map(|(_, n, _)| n);
        use crate::frames::End;
        let old = self.logged;
        self.logged = self.next;
        counts.websocket_tx += self.next - flow.transactions;
        flow.transactions = self.next;
        for (dir, pending) in self.pending.iter().enumerate() {
            if delivery.is_some_and(|(d, ..)| d != dir) { continue }
            // The last EOF packet flushes the stream preview even
            // when a partial message has no final length.
            let end = match delivery {
                // A passive tail first delivered at EOF has already
                // been assigned a final length by stream reassembly.
                None if self.sides[dir].needed != 0 && pending.last().is_none_or(|tx| tx.id < old) =>
                    Some(if dir == 0 { End::Partial } else { End::LastPartial }),
                None => Some(End::Timeout),
                Some((_, n, true)) => Some(End::Ack(n)),
                _ => None,
            };
            let updated = std::mem::take(&mut self.sides[dir].updated);
            let stream = if self.reserve_stream && (updated || end.is_some()) {
                crate::frames::inspect_stream_end(flow, dir, "websocket", end, rules.iter().enumerate())
            } else { None };
            let reverse = dir == 1;
            // The two EOF deliveries each have their own packet alert queue.
            // Rules are ranked, and equal ranks visit newest transactions first.
            flow.vars.begin_scores();
            let mut alerts = crate::frames::Alerts::new("websocket", reverse);
            let mut batch = crate::rules::FrameBatch::new(flow, reverse);
            for (rank, rule) in rules.iter().enumerate() {
                if !rule.header.websocket {
                    if let Some(view) = stream.as_ref().filter(|s| s.matched(rank)) {
                        if rule.frame_alert(flow, reverse, counts) { alerts.frame(rule, view.frame()); }
                    }
                    continue
                }
                let part = rule.websocket_frame();
                for tx in pending.iter().rev() {
                    if let Some(part) = part {
                        let (_, id, _, bytes) = tx.frame(part);
                        if id == 0 || !batch.allows(rule, id, bytes) { continue }
                    }
                    if !rule.matches_websocket(flow, tx, reverse) { continue }
                    // The frame logger receives the parser's one-based ID.
                    // A transaction alert uses the engine's zero-based ID.
                    let frame = part.map(|part| (tx, part));
                    let id = tx.id as usize + usize::from(frame.is_some());
                    if !rule.scoped_alert(flow, reverse, counts, id, &tx.bits) { continue }
                    let detail = if frame.is_some() {
                        // The first EOF packet cannot refer to messages
                        // first parsed on the peer's later EOF packet.
                        self.pending[dir].iter().find(|item| item.id == tx.id + 1).or_else(||
                            self.pending[1 - dir].iter().find(|item| item.id == tx.id + 1 &&
                                (number.is_some() || item.id < old)))
                    } else { Some(tx) };
                    alerts.transaction(rule, (detail, frame));
                }
                if flow.action == Some(Action::Pass) { break }
            }
            alerts.emit(flow, number, output, |output, rule, (tx, frame)|
                output.websocket(Event { flow, number, reverse, tx, frame, rule: Some(rule) }))?;
            if self.log_frames {
                if let Some(view) = stream {
                    view.log_frame(flow, number, output)?;
                }
                for tx in pending {
                    for part in [Part::Header, Part::Pdu, Part::Data] {
                        let (kind, id, offset, bytes) = tx.frame(part);
                        if id == 0 { continue }
                        let length = match part {
                            Part::Data => tx.wire_len - tx.header,
                            Part::Header => tx.header,
                            _ => tx.wire_len,
                        };
                        let frame = crate::frames::Frame { kind, id, offset, bytes, length: length as u64,
                            complete: true, tx: Some(tx.id + 1) };
                        output.application_frame(crate::frames::Event { flow, protocol: "websocket",
                            number, reverse, frame, rule: None })?;
                    }
                }
            }
            if delivery.is_none() && dir == 0 { output.complete_packet()?; }
        }
        // A raw stream match on this packet may still disable logging
        // for the first message. Keep the whole batch in parser order.
        if let Some((dir, ..)) = delivery {
            if old == 0 && self.next != 0 && rules.iter().any(|r| r.disables_tx_log() && r.stream_width().is_some()) {
                self.deferred = Some((dir, guess));
                return Ok(())
            }
        }
        self.log_transactions(flow, delivery.map(|(dir, n, _)| (dir, n)), old, guess, false, output)
    }

    fn log_transactions(&mut self, flow: &Flow, delivery: Option<(usize, u64)>, old: u64,
                        guess: bool, retain: bool, output: &mut impl Sink) -> io::Result<()> {
        let (side, number) = delivery.unzip();
        for (dir, pending) in self.pending.iter_mut().enumerate() {
            let reverse = side.unwrap_or(dir) == 1;
            for tx in pending.iter().filter(|tx| tx.id >= old) {
                for event in &tx.events {
                    output.anomaly(flow, number, reverse, "websocket", event, tx.id as usize)?;
                }
                if tx.bits.log_enabled() && flow.log_tx(crate::app_proto::App::Websocket, tx.id) {
                    output.websocket(Event { flow, number, reverse, tx: Some(tx), frame: None, rule: None })?;
                }
            }
            if !retain && side.is_none_or(|d| d == dir) {
                if guess { self.retired = pending.pop().map(|tx| (dir, Box::new(tx))); }
                pending.clear();
                self.sides[dir].slots = 0;
            } else if flow.passive_drop && self.log_frames {
                pending.retain_mut(Transaction::retain_frames);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Event<'a> {
    pub flow: &'a Flow,
    pub number: Option<u64>,
    pub reverse: bool,
    pub tx: Option<&'a Transaction>,
    pub frame: Option<(&'a Transaction, Part)>,
    pub rule: Option<&'a Rule>,
}

pub fn packet(flow: &mut Flow, input: MessagePacket, replay: &Replay,
              rules: &[Rule], counts: &mut Stats, output: &mut impl Sink) -> io::Result<bool> {
    let MessagePacket { packet, reverse, .. } = input;
    let mut blocked = false;
    if let Some(mut state) = flow.websocket.take() {
        if !replay.guess_tx { state.previous = None; }
        if state.next == 0 {
            if let Some((fw, _, _)) = input.firewall.filter(|_| packet.payload.is_empty() &&
                    flow.detection.current() == crate::app_proto::App::Http) {
                fw.change_packet(flow, input, true, [], counts, output)?;
                fw.change_packet(flow, input, false, [], counts, output)?;
            }
            state.log_frames = replay.log_frames;
            state.frame_kinds = [Part::Header, Part::Pdu, Part::Data].map(|part|
                replay.log_frames || rules.iter().any(|r| r.websocket_frame() == Some(part)));
            state.reserve_stream = replay.log_frames || rules.iter().any(|r| r.stream_frame() == Some("websocket"));
        }
        if !state.stopped {
            flow.streams[usize::from(reverse)].get_or_insert_with(|| Box::new(replay.budget.stream()))
                .observe("websocket", replay, rules);
            if !crate::stream::application(flow, packet, reverse, replay, |side, offset, data| state.feed(side, offset, data)) {
                state.stopped = true;
            }
            if state.stopped { counts.websocket_errors += 1; }
        }
        let dir = usize::from(reverse);
        if let Some((fw, _, wire)) = input.firewall.filter(|_| !state.pending[dir].is_empty()) {
            flow.websocket = Some(state);
            blocked = fw.filter_message(flow, packet, reverse, (replay, wire), counts, output)?;
            state = flow.websocket.take().unwrap();
            // A flow blocked on the initial direction never completes
            // protocol detection on the peer.
            if !state.seen[dir] {
                state.seen[dir] = true;
                if state.both_sides() { counts.websocket_flows += 1; }
            }
            state.pending_inspection = fw.pending_message(flow, crate::app_proto::App::Websocket, dir);
            let messages = state.pending[dir].iter().map(crate::firewall::Message::Websocket);
            blocked = blocked || fw.messages(flow, packet, reverse, messages, counts, output)?;
        }
        let rules = if blocked { &[][..] } else { rules };
        // An ACK can log transactions immediately. A passive flow
        // drop delays the frame logger until the worker receives
        // the next pending update for that direction or EOF.
        if flow.passive_drop && !replay.inline && state.log_frames {
            let ready = std::mem::replace(&mut state.next_update[dir], state.next > state.logged);
            if !ready {
                let old = state.logged;
                state.logged = state.next;
                counts.websocket_tx += state.next - flow.transactions;
                flow.transactions = state.next;
                state.log_transactions(flow, Some((dir, counts.packets)), old, replay.guess_tx, true, output)?;
                flow.websocket = Some(state);
                return Ok(blocked)
            }
        }
        let delivery = (dir, counts.packets, crate::frames::closes(flow, packet));
        state.inspect(flow, Some(delivery), rules, counts, output, replay.guess_tx)?;
        flow.websocket = Some(state);
    }
    Ok(blocked)
}

pub(crate) fn flush(flow: &mut Flow, number: u64, output: &mut impl Sink) -> io::Result<()> {
    let Some((dir, guess)) = flow.websocket.as_mut().and_then(|s| s.deferred.take()) else { return Ok(()) };
    let mut state = flow.websocket.take().unwrap();
    state.log_transactions(flow, Some((dir, number)), 0, guess, false, output)?;
    flow.websocket = Some(state);
    Ok(())
}

pub(crate) fn drain(flow: &mut Flow, dir: usize, counts: &mut Stats) {
    if flow.firewall.blocked { return }
    if let Some(state) = flow.websocket.as_mut().filter(|s| !s.stopped) {
        if let Some(stream) = &mut flow.streams[dir] {
            let offset = stream.consumed;
            stream.feed_record(flow.raw.as_deref(), dir, None, |bytes| state.feed(dir, offset, bytes));
        }
        counts.websocket_tx += state.next - flow.transactions;
        flow.transactions = state.next;
    }
}

pub fn finish(flow: &mut Flow, rules: &[Rule], counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
    if flow.firewall.blocked { return Ok(()) }
    if let Some(mut state) = flow.websocket.take() {
        if !state.stopped {
            crate::stream::finish_application(flow, |side, offset, data| state.feed(side, offset, data));
        }
        state.inspect(flow, None, rules, counts, output, false)?;
        flow.websocket = Some(state);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(limit: u32) -> State {
        State::new(Settings { limit, ratio: 128, detect_only: false }, None)
    }

    #[test]
    fn delayed_frames_bound_previews_and_release_message_data() {
        let mut ws = state(16384);
        ws.reserve_stream = true;
        let mut batch = vec![0x81, 126, 0x20, 0];
        batch.resize(8196, b'a');
        batch.extend_from_slice(&[0x81, 1, b'b'].repeat(100));
        assert_eq!(ws.feed(1, 0, &batch), batch.len());
        assert_eq!(ws.next, 101);
        ws.pending[1].retain_mut(Transaction::retain_frames);
        assert_eq!(ws.pending[1].len(), 86);
        let first = &ws.pending[1][0];
        assert_eq!(first.wire_len, 8196);
        assert_eq!(first.bytes(Part::Data).len(), crate::stream::frame::PREVIEW);
        assert!(first.bytes(Part::Payload).is_empty());
        assert_eq!(ws.pending[1].last().unwrap().frame_ids, [257, 258, 259]);
    }

    #[test]
    fn wire_frame_and_message_are_independent() {
        let mut ws = state(32);
        let bytes = b"\x81\x82\x01\x02\x03\x04ik";
        assert_eq!(ws.feed(0, 100, &bytes[..7]), 0);
        assert_eq!(ws.feed(0, 100, bytes), bytes.len());
        let tx = &ws.pending[0][0];
        assert_eq!(tx.frame(Part::Data), ("data", 3, 106, &b"ik"[..]));
        assert_eq!(tx.bytes(Part::Payload), b"hi");
        assert!(Field::parse("websocket.flags", "fin,!comp").unwrap().matches(tx));
        assert!(Field::parse("websocket.opcode", "text").unwrap().matches(tx));
        assert!(!Field::parse("websocket.opcode", "!text").unwrap().matches(tx));
        assert!(Field::parse("websocket.mask", "0x01020304").unwrap().matches(tx));
    }

    #[test]
    fn control_frame_and_other_direction_leave_fragments_intact() {
        let mut ws = state(12);
        ws.feed(0, 0, b"\x01\x02ab\x89\x01x");
        ws.feed(1, 0, b"\x81\x01e");
        ws.feed(0, 7, b"\x80\x02cd");
        assert_eq!(ws.pending[0][1].bytes(Part::Payload), b"x");
        assert_eq!(ws.pending[0][2].bytes(Part::Payload), b"abcd");
        assert_eq!(ws.pending[1][0].bytes(Part::Payload), b"e");
    }

    #[test]
    fn empty_fragment_leaves_space_for_a_new_message() {
        let mut ws = state(2);
        ws.feed(0, 0, b"\x01\x00\x80\x02ok");
        let last = &ws.pending[0][1];
        assert!(last.events.is_empty());
        assert_eq!(last.bytes(Part::Payload), b"ok");
    }

    #[test]
    fn payload_limit_takes_effect_on_the_next_parser_call() {
        let mut ws = state(2);
        assert_eq!(ws.feed(0, 0, b"\x81\x04xy\x89\x00"), 6);
        assert_eq!(ws.pending[0].len(), 2);
        assert_eq!(ws.pending[0][1].offset, 4);
        assert_eq!(ws.sides[0].skip, 2);
        assert_eq!(ws.feed(0, 6, b"ab\x81\x01x"), 5);
        assert_eq!(ws.pending[0][2].offset, 8);
        assert_eq!(ws.pending[0][2].bytes(Part::Payload), b"x");
    }

    #[test]
    fn skip_across_packets_before_next_frame() {
        let mut ws = state(2);
        assert_eq!(ws.feed(0, 0, b"\x81\x05abc"), 4);
        assert_eq!(ws.sides[0].skip, 3);
        assert_eq!(ws.feed(0, 4, b"c"), 0);
        assert_eq!(ws.feed(0, 4, b"cde\x81\x01x"), 6);
        assert_eq!(ws.pending[0][0].events, [SKIPPED]);
        assert_eq!(ws.pending[0][1].bytes(Part::Payload), b"x");
        assert_eq!(ws.pending[0][1].offset, 7);
    }
}
