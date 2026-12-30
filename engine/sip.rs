//! SIP datagrams and acknowledged TCP messages.
#[path = "../rust/src/sip/parser.rs"]
pub mod parser;

use crate::decode::Protocol;
use crate::driver::{MessagePacket, Replay, Sink, Stats};
use crate::flow::Flow;
use crate::rules::{Rule, Selection};
use crate::frames::{End, Event as FrameEvent, Frame, StreamInspection};
use serde_json::{json, Value};
use std::rc::Rc;
use std::io;

const LIMIT: usize = 256 * 1024;
use parser::SIP_TCP_MAX_HEADERS_LEN as MAX_HEADERS;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParseEvent { InvalidData, InvalidHeaderValue, HeadersTooLong }

impl ParseEvent {
    pub fn parse(name: &str) -> Option<Self> {
        [Self::InvalidData, Self::InvalidHeaderValue, Self::HeadersTooLong]
            .into_iter().find(|e| e.name() == name)
    }

    fn name(self) -> &'static str {
        match self {
            Self::InvalidData => "invalid_data",
            Self::InvalidHeaderValue => "invalid_header_value",
            Self::HeadersTooLong => "headers_too_long",
        }
    }
}

pub fn field(option: &str) -> Option<&'static str> {
    ["sdp.origin", "sdp.session_name", "sdp.session_info", "sdp.uri", "sdp.phone_number",
     "sdp.email", "sdp.connection_data", "sdp.bandwidth", "sdp.time", "sdp.repeat_time",
     "sdp.timezone", "sdp.encryption_key", "sdp.attribute", "sdp.media.media",
     "sdp.media.encryption_key", "sdp.media.connection_data", "sdp.media.media_info",
     "sdp.media.attribute", "sdp.media.bandwidth", "sip.method", "sip.uri", "sip.protocol", "sip.request_line", "sip.response_line",
     "sip.stat_code", "sip.stat_msg", "sip.from", "sip.to", "sip.user_agent", "sip.via",
     "sip.content_length", "sip.content_type", "frame:pdu", "frame:request.line",
     "frame:request.headers", "frame:request.body", "frame:response.line",
     "frame:response.headers", "frame:response.body"].into_iter().find(|&v| v == option)
}

#[derive(Default)]
pub struct State {
    detect_only: bool,
    pending: [Vec<Message>; 2],
    guess_tx: bool,
    retired: Option<(usize, Box<Message>)>,
    scanned: [usize; 2],
    offset: [u64; 2],
    frames: [u64; 2],
    log_frames: bool,
    capture: bool,
    open: [u64; 2],
    updated: [bool; 2],
    offered: [u64; 2],
    retained: [usize; 2],
    closing: bool,
}

impl State {
    pub(crate) fn guess(&self, id: u64) -> Option<(usize, &Message)> {
        crate::packet_tx::message(&self.pending, &self.retired, id, |tx| tx.id)
    }

    pub(crate) fn first_pending(&self, count: u64) -> u64 {
        self.pending.iter().filter_map(|txs| txs.first().map(|tx| tx.id))
            .min().unwrap_or(count)
    }

    fn retire(&mut self, dir: usize, tx: Message) {
        if self.guess_tx {
            let tx = Message { id: tx.id, log: tx.log, ..Default::default() };
            self.retired = Some((dir, Box::new(tx)));
        }
    }
}

#[derive(Clone, Copy)]
pub struct Event<'a> {
    pub flow: &'a Flow,
    pub number: Option<u64>,
    pub reverse: bool,
    pub tx: &'a Message,
    pub rule: Option<&'a Rule>,
}

#[derive(Default)]
pub struct Message {
    bits: crate::hooks::Bits,
    pub log: Value,
    pub id: u64,
    errors: u8,
    headers: parser::SipHeaders,
    // Pipelined messages share the captured TCP slice. The PDU
    // starts at the message. SIP subframes use the slice's origin.
    raw: Rc<[u8]>,
    start: usize,
    consumed: usize,
    unlogged: bool,
    line: usize,
    body: usize,
    offset: Option<u64>,
    frames: [u64; 4],
    next_log: Option<Value>,
}

impl Message {
    fn record(&mut self, error: ParseEvent) { self.errors |= 1 << error as u8; }

    pub fn has_event(&self, error: ParseEvent) -> bool { self.errors & (1 << error as u8) != 0 }

    pub fn frame_log(&self) -> Option<&Value> { self.next_log.as_ref() }

    fn parse(data: &[u8]) -> Option<(Self, usize)> {
        let line = parser::sip_take_line(data).ok()?.1?;
        let mut tx = Self::default();
        let (body, invalid, remaining) = if data.starts_with(b"SIP/") {
            let (rest, r) = parser::parse_response(data).ok()?;
            tx.log = json!({"version": r.version, "code": r.code, "reason": r.reason, "response_line": line});
            tx.headers = r.headers;
            tx.line = r.response_line_len as usize;
            debug_assert_eq!(tx.line + r.headers_len as usize + 2 + r.body_len as usize, data.len());
            tx.body = r.body_offset as usize;
            (r.body, r.invalid_header_value, rest.len())
        } else {
            let (rest, r) = parser::parse_request(data).ok()?;
            tx.log = json!({"method": r.method, "uri": r.path, "version": r.version, "request_line": line});
            tx.headers = r.headers;
            tx.line = r.request_line_len as usize;
            debug_assert_eq!(tx.line + r.headers_len as usize + 2 + r.body_len as usize, data.len());
            tx.body = r.body_offset as usize;
            (r.body, r.invalid_header_value, rest.len())
        };
        if let Some(body) = body { tx.log["sdp"] = crate::sdp::log(&body); }
        if invalid { tx.record(ParseEvent::InvalidHeaderValue); }
        Some((tx, data.len() - remaining))
    }

    fn part(&self, name: &str) -> Option<(usize, usize, &[u8])> {
        if name == "pdu" {
            return Some((0, self.start, self.raw.get(self.start..self.start + self.consumed)?))
        }
        if self.log.is_null() || self.start + self.body > self.raw.len() { return None }
        let prefix = if self.log.get("method").is_some() { "request." } else { "response." };
        match name.strip_prefix(prefix)? {
            "line" => Some((1, 0, &self.raw[..self.line])),
            "headers" if self.body >= 2 => Some((2, self.line, &self.raw[self.line..self.body-2])),
            "body" if self.start + self.body < self.raw.len() =>
                Some((3, self.body, &self.raw[self.body..self.raw.len() - self.start])),
            _ => None,
        }
    }

    fn frame_tx(&self, name: &str) -> Option<u64> {
        let (index, _, _) = self.part(name)?;
        (index != 0 || self.offset.is_some()).then_some(self.id + 1)
    }

    pub fn view(&self, name: &'static str) -> Option<crate::frames::Frame<'_>> {
        let (index, start, data) = self.part(name)?;
        if self.frames[index] == 0 { return None }
        let limit = if self.offset.is_some() { 4095 } else { 256 };
        Some(crate::frames::Frame { kind: name, id: self.frames[index],
            offset: self.offset.unwrap_or(0) + start as u64, length: data.len() as u64,
            bytes: &data[..data.len().min(limit)], complete: true, tx: self.frame_tx(name) })
    }

    pub fn matches(&self, field: &str, test: impl Fn(&[u8]) -> bool) -> bool {
        if let Some(name) = field.strip_prefix("frame:") {
            return self.part(name).is_some_and(|(_, _, b)| test(b));
        }
        if let Some(key) = field.strip_prefix("sdp.") {
            let sdp = &self.log["sdp"];
            let (objects, key) = if let Some(media) = key.strip_prefix("media.") {
                (&sdp["media_descriptions"], media)
            } else if matches!(key, "time" | "repeat_time") {
                (&sdp["time_descriptions"], key)
            } else { (sdp, key) };
            let key = match key { "attribute" => "attributes", "bandwidth" => "bandwidths", k => k };
            let matches = |v: &Value| v.as_str().is_some_and(|s| test(s.as_bytes()));
            let check = |o: &Value| o[key].as_array().map_or_else(|| matches(&o[key]), |a| a.iter().any(matches));
            return objects.as_array().map_or_else(|| check(objects), |a| a.iter().any(check));
        }
        let key = match field {
            "sip.from" => "From", "sip.to" => "To", "sip.via" => "Via",
            "sip.user_agent" => "User-Agent", "sip.content_length" => "Content-Length",
            "sip.content_type" => "Content-Type",
            other => {
                let key = match other {
                    "sip.protocol" => "version", "sip.stat_code" => "code", "sip.stat_msg" => "reason",
                    _ => &other[4..],
                };
                return self.log[key].as_str().is_some_and(|s| test(s.as_bytes()));
            }
        };
        self.headers.get(key).is_some_and(|values| values.iter().any(|v| test(v)))
    }
}

#[allow(clippy::too_many_arguments)]
fn inspect(flow: &mut Flow, messages: &[Message], dir: usize, number: Option<u64>,
           stream: Option<StreamInspection>, rules: Selection<'_>, counts: &mut Stats,
           output: &mut impl Sink) -> io::Result<()> {
    let reverse = dir != 0;
    // At EOF the open PDU spans the unconsumed tail, even if the
    // parser never found headers or assigned a transaction number.
    let open = flow.sip.as_ref().filter(|s| number.is_none() || s.closing)
        .map_or(0, |s| s.open[dir]);
    // Detection orders alerts by rule rank, then by descending frame
    // ID for messages parsed together. The standalone logger walks in
    // creation order after all alerts from this packet.
    flow.vars.begin_scores();
    let mut alerts = crate::frames::Alerts::new("sip", reverse);
    let mut batch = crate::rules::FrameBatch::new(flow, reverse);
    for (rank, rule) in rules.ranked_sip() {
        if let Some(view) = stream.as_ref().filter(|v| v.matched(rank)) {
            if rule.frame_alert(flow, reverse, counts) { alerts.frame(rule, view.frame()); }
            continue
        }
        let frame = rule.sip_frame();
        if frame == Some("pdu") && open != 0 &&
                flow.streams[dir].as_ref().is_some_and(|s| !s.pending().is_empty() &&
                    rule.matches_frame(flow, reverse, s.pending())) && rule.frame_alert(flow, reverse, counts) {
            // The open PDU borrows the stream inside the mutable flow.
            // Resolve its preview once the remaining rules have run.
            alerts.transaction(rule, None);
        }
        for tx in messages.iter().rev() {
            if let Some(name) = frame {
                let Some((index, _, data)) = tx.part(name) else { continue };
                if !batch.allows(rule, tx.frames[index], data) { continue }
            }
            if frame.is_none() && tx.log.is_null() || !rule.matches_sip(flow, tx, reverse) { continue }
            let id = match frame {
                Some(name) => tx.frame_tx(name),
                None => Some(tx.id),
            };
            if frame.is_none() {
                if !rule.scoped_alert(flow, reverse, counts, tx.id as usize, &tx.bits) { continue }
            } else if !rule.inspect_application(flow, reverse, counts, id.map(|id| id as usize)) { continue }
            alerts.transaction(rule, Some(tx));
        }
    }
    alerts.emit(flow, number, output, |output, rule, tx| {
        if let Some(tx) = tx {
            output.sip(Event { flow, number, reverse, tx, rule: Some(rule) })
        } else {
            let s = flow.streams[dir].as_ref().unwrap();
            let frame = Frame { kind: "pdu", id: open, offset: s.consumed,
                length: s.pending().len() as u64, bytes: s.pending(), complete: false, tx: None };
            output.application_frame(FrameEvent { flow, protocol: "sip", number, reverse,
                frame, rule: Some(rule) })
        }
    })?;
    if let Some(view) = stream {
        view.log_frame(flow, number, output)?;
    }
    if flow.sip.as_ref().is_some_and(|s| s.log_frames) {
        let parts = if reverse { ["pdu", "response.line", "response.headers", "response.body"] }
            else { ["pdu", "request.line", "request.headers", "request.body"] };
        for tx in messages {
            for frame in parts.into_iter().filter_map(|kind| tx.view(kind)) {
                if let Some(s) = flow.streams[dir].as_ref().filter(|_| flow.proto == Protocol::Tcp) {
                    let progress = s.consumed.saturating_sub(frame.offset);
                    if progress < frame.length && progress < crate::stream::frame::WINDOW && number.is_some() {
                        continue
                    }
                }
                output.application_frame(FrameEvent { flow, protocol: "sip", number, reverse, frame, rule: None })?;
            }
        }
    }
    Ok(())
}

fn log(flow: &Flow, tx: &Message, number: Option<u64>, reverse: bool, output: &mut impl Sink) -> io::Result<()> {
    if tx.has_event(ParseEvent::InvalidHeaderValue) {
        output.anomaly(flow, number, reverse, "sip", ParseEvent::InvalidHeaderValue.name(), tx.id as usize)?;
    }
    if tx.bits.log_enabled() && flow.log_tx(crate::app_proto::App::Sip, tx.id) && !tx.log.is_null() { output.sip(Event { flow, number, reverse, tx, rule: None })?; }
    Ok(())
}

fn flush(flow: &mut Flow, dir: usize, number: Option<u64>, rules: Selection<'_>,
         counts: &mut Stats, output: &mut impl Sink, input: Option<MessagePacket>) -> io::Result<bool> {
    let state = flow.sip.as_mut().unwrap();
    let messages = std::mem::take(&mut state.pending[dir]);
    state.retained[dir] = 0;
    let updated = std::mem::take(&mut state.updated[dir]);
    let open = state.open[dir];
    let log_frames = state.log_frames;
    let end = match number {
        Some(n) if state.closing => Some(End::Ack(n)),
        Some(_) => None,
        None => Some(End::Timeout),
    };
    let mut blocked = false;
    if let Some(input) = input.filter(|i| i.firewall.is_some()) {
        for tx in &messages {
            if input.blocked(flow, crate::firewall::Message::Sip(tx), counts, output)? {
                blocked = true;
                break;
            }
        }
    }
    let rules = if blocked { Selection::default() } else { rules };
    let stream = if updated && flow.transactions != 0 || end.is_some() {
        crate::frames::inspect_stream_end(flow, dir, "sip", end, rules.ranked_sip())
    } else { None };
    inspect(flow, &messages, dir, number, stream, rules, counts, output)?;
    if end.is_some() && open != 0 && log_frames {
        if let Some(s) = flow.streams[dir].as_ref().filter(|s| !s.pending().is_empty()) {
            let frame = Frame { kind: "pdu", id: open, offset: s.consumed,
                length: s.pending().len() as u64, bytes: s.pending(), complete: false, tx: None };
            output.application_frame(FrameEvent { flow, protocol: "sip", number,
                reverse: dir != 0, frame, rule: None })?;
            flow.sip.as_mut().unwrap().open[dir] = 0;
        }
    }
    for tx in messages {
        if tx.unlogged { log(flow, &tx, number, dir != 0, output)?; }
        flow.sip.as_mut().unwrap().retire(dir, tx);
    }
    Ok(blocked)
}

// The header delimiter gates parsing. Content-Length can describe
// more or fewer bytes than the current delivery consumes.
fn length(data: &[u8], scanned: &mut usize) -> Result<Option<usize>, ParseEvent> {
    let start = (*scanned).min(data.len()).saturating_sub(3);
    *scanned = data.len();
    let Some(position) = parser::sip_headers_end(&data[start..]) else {
        // The TCP parser bounds only the wait for a missing delimiter.
        return if data.len() >= MAX_HEADERS { Err(ParseEvent::HeadersTooLong) } else { Ok(None) }
    };
    let end = start + position;
    for line in data[..end].split(|&b| b == b'\n') {
        let Some(i) = line.iter().position(|&b| b == b':') else { continue };
        let name = line[..i].trim_ascii();
        if name.eq_ignore_ascii_case(b"content-length") || name.eq_ignore_ascii_case(b"l") {
            let n = std::str::from_utf8(line[i+1..].trim_ascii()).ok()
                .and_then(|v| v.parse::<usize>().ok()).ok_or(ParseEvent::InvalidData)?;
            return end.checked_add(n).map(Some).ok_or(ParseEvent::InvalidData);
        }
    }
    Ok(Some(end))
}

struct Delivery {
    dir: usize,
    ack: Option<u32>,
    number: Option<u64>,
}

struct Slice<'a> {
    data: &'a [u8],
    wire: &'a std::cell::OnceCell<Rc<[u8]>>,
    start: usize,
}

fn consume(flow: &mut Flow, input: Slice<'_>, delivery: &Delivery, rules: Selection<'_>,
           counts: &mut Stats, output: &mut impl Sink) -> io::Result<(usize, Option<Message>)> {
    let Delivery { dir, ack, number } = *delivery;
    let tcp = flow.proto == Protocol::Tcp;
    let data = &input.data[input.start..];
    let wire = || Rc::clone(input.wire.get_or_init(|| Rc::from(&input.data[..input.data.len().min(LIMIT)])));
    let state = flow.sip.as_mut().unwrap();
    // ACKs and FINs can present the same incomplete tail again.
    // Only a longer delivery constitutes new input for detection.
    let edge = state.offset[dir] + data.len() as u64;
    state.updated[dir] |= edge > state.offered[dir];
    state.offered[dir] = edge;
    if state.open[dir] == 0 && (state.log_frames || rules.sip().any(|r| r.sip_frame() == Some("pdu"))) {
        state.frames[dir] += 1;
        state.open[dir] = state.frames[dir];
    }
    let mut failure = None;
    let size = if tcp {
        let state = flow.sip.as_mut().unwrap();
        // Once the headers are complete the parser sees the available
        // slice. A large declared body can span several inline packets
        // even when a passive ACK would deliver it all at once.
        match length(data, &mut state.scanned[dir]) {
            Ok(Some(_)) => data.len(),
            Ok(None) => return Ok((0, None)),
            Err(error) => { failure = Some(error); data.len() }
        }
    } else { data.len() };
    let bytes = &data[..size];
    let state = flow.sip.as_mut().unwrap();
    state.scanned[dir] = 0;
    let offset = state.offset[dir];
    let mut frames = [0; 4];
    frames[0] = std::mem::take(&mut state.open[dir]);
    let mut allocate = |i: usize, name: &str| {
        if state.log_frames || rules.sip().any(|r| r.sip_frame() == Some(name)) {
            state.frames[dir] += 1;
            frames[i] = state.frames[dir];
        }
    };
    let parsed = if failure.is_none() { Message::parse(bytes) } else { None };
    let Some((mut tx, consumed)) = parsed.filter(|(tx, _)| tx.log.get("code").is_some() == (dir == 1)) else {
        state.offset[dir] += size as u64;
        counts.sip_errors[usize::from(tcp)] += 1;
        if tcp { state.open[dir] = frames[0]; }
        // The parser attaches an error to its last transaction, if retained.
        if let Some(last) = state.pending.iter_mut().filter_map(|p| p.last_mut())
            .find(|tx| tx.id + 1 == flow.transactions) {
            let error = failure.unwrap_or(ParseEvent::InvalidData);
            last.record(error);
            let id = last.id;
            output.anomaly(flow, number, (dir != 0) ^ ack.is_some(), "sip", error.name(), id as usize)?;
        }
        if !tcp && frames[0] != 0 {
            // UDP opens its PDU before trying to parse the datagram.
            // There is no transaction ID on the PDU, even on success.
            let tx = Message { frames, raw: wire(), consumed: size, ..Message::default() };
            let selected = if counts.app_error_policy.is_some() { Selection::default() } else { rules };
            inspect(flow, &[tx], dir, number, None, selected, counts, output)?;
        }
        return Ok((size, None))
    };
    // The frame may describe the full declared body while the SDP
    // parser consumed only a prefix. The remaining bytes stay in TCP
    // for the next delivery and can require a final stream-end packet.
    let consumed = if tcp { consumed } else { size };
    state.offset[dir] += consumed as u64;
    allocate(1, if dir == 0 { "request.line" } else { "response.line" });
    allocate(2, if dir == 0 { "request.headers" } else { "response.headers" });
    if tx.body < size { allocate(3, if dir == 0 { "request.body" } else { "response.body" }); }
    tx.frames = frames;
    if state.capture { tx.raw = wire(); }
    tx.start = input.start;
    tx.consumed = consumed;
    tx.id = flow.transactions;
    flow.transactions += 1;
    counts.sip_tx[usize::from(tcp)] += 1;
    if tcp {
        tx.offset = Some(offset.saturating_sub(input.start as u64));
        // The parser's frame transaction numbers are one-based. The
        // alert logger looks them up as zero-based transaction indices.
        for pending in &mut state.pending {
            if let Some(prev) = pending.last_mut().filter(|p| p.id + 1 == tx.id && p.frames != [0; 4]) {
                prev.next_log = Some(tx.log.clone());
            }
        }
        if ack.is_some() {
            flush(flow, 1-dir, number, rules, counts, output, None)?;
            log(flow, &tx, number, dir == 0, output)?;
        } else {
            // Defer inline inspection until TCP has restored the
            // stream. Only the peer-confirmed prefix goes into EVE.
            tx.unlogged = true;
        }
        let state = flow.sip.as_mut().unwrap();
        let pending = &mut state.pending[dir];
        let added = if pending.last().is_some_and(|m| Rc::ptr_eq(&m.raw, &tx.raw)) { 0 } else { tx.raw.len() };
        if (tx.unlogged || !rules.rules.is_empty() || state.log_frames) &&
                pending.len() < 64 && state.retained[dir] + added <= LIMIT {
            state.retained[dir] += added;
            pending.push(tx);
        } else {
            if tx.unlogged { log(flow, &tx, number, dir != 0, output)?; }
            flow.sip.as_mut().unwrap().retire(dir, tx);
        }
        Ok((consumed, None))
    } else {
        Ok((consumed, Some(tx)))
    }
}

fn deliver(flow: &mut Flow, d: Delivery, rules: Selection<'_>, counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
    if let Some(mut stream) = flow.streams[d.dir].take() {
        let mut result = Ok(());
        // A split SIP body can be larger than an inspection chunk.
        // Hold the borrowed window while consume updates the flow.
        let shared = flow.raw.take_if(|raw| stream.inline_source(Some(raw), d.dir).is_some());
        stream.feed_record(shared.as_deref(), d.dir, d.ack, |bytes| {
            let mut pos = 0;
            let wire = std::cell::OnceCell::new();
            while pos < bytes.len() {
                let input = Slice { data: bytes, wire: &wire, start: pos };
                match consume(flow, input, &d, rules, counts, output) {
                    Ok((0, _)) => break,
                    Ok((n, _)) => pos += n,
                    Err(e) => { result = Err(e); break }
                }
            }
            pos
        });
        if shared.is_some() { flow.raw = shared; }
        flow.streams[d.dir] = Some(stream);
        result?;
    }
    Ok(())
}

pub enum Outcome { Invalid, Blocked, Inspected }

pub fn packet(flow: &mut Flow, input: MessagePacket, replay: &Replay,
              rules: Selection<'_>, counts: &mut Stats, output: &mut impl Sink,
              datagram: Option<&mut crate::driver::AlertQueue>) -> io::Result<Outcome> {
    let MessagePacket { packet, reverse, .. } = input;
    let dir = usize::from(reverse);
    let number = Some(counts.packets);
    if flow.sip.is_none() {
        let transport = usize::from(flow.proto == Protocol::Tcp);
        let mode = replay.sip[transport];
        if flow.proto == Protocol::Tcp && mode == crate::config::ParserMode::Parse {
            flow.detection.defer_counter(crate::app_proto::App::Sip);
        } else if transport == 1 || flow.detection.first_datagram() {
            counts.sip_flows[transport] += 1;
        }
        let stream = flow.proto == Protocol::Tcp && (replay.log_frames ||
            rules.rules.iter().any(|r| r.stream_frame() == Some("sip")));
        let capture = replay.log_frames || rules.sip().any(|r| r.sip_frame().is_some());
        flow.sip = Some(Box::new(State { capture, log_frames: replay.log_frames, frames: [u64::from(stream); 2],
            detect_only: mode == crate::config::ParserMode::Detect,
            guess_tx: flow.proto == Protocol::Tcp && replay.guess_tx, ..State::default() }));
    }
    if flow.sip.as_ref().is_some_and(|s| s.detect_only) { return Ok(Outcome::Inspected) }
    if flow.proto == Protocol::Udp {
        let wire = std::cell::OnceCell::new();
        let bytes = Slice { data: packet.payload, wire: &wire, start: 0 };
        let (_, tx) = consume(flow, bytes, &Delivery { dir, ack: None, number }, rules, counts, output)?;
        let Some(tx) = tx else { return Ok(Outcome::Invalid) };
        let blocked = input.blocked(flow, crate::firewall::Message::Sip(&tx), counts, output)?;
        if !blocked {
            inspect(flow, std::slice::from_ref(&tx), dir, number, None, rules, counts, output)?;
        }
        log(flow, &tx, number, reverse, output)?;
        if blocked { return Ok(Outcome::Blocked) }
        if let Some(slot) = datagram {
            slot.datagram = Some(crate::driver::DatagramTx::new(crate::app_proto::App::Sip, tx.id, tx.log));
        }
        return Ok(Outcome::Inspected)
    }
    flow.sip.as_mut().unwrap().closing = crate::frames::closes(flow, packet);
    let share = flow.borrow_inline(replay, dir) && !flow.sip.as_ref().unwrap().capture;
    let stream = flow.streams[dir].get_or_insert_with(|| Box::new(replay.budget.stream()));
    stream.observe("sip", replay, rules.rules);
    stream.accept_delivery(flow.raw.as_deref(), dir, packet, share);
    if replay.inline {
        deliver(flow, Delivery { dir, ack: None, number }, rules, counts, output)?;
    } else if packet.header[13] & 16 != 0 {
        let ack = Some(u32::from_be_bytes(packet.header[8..12].try_into().unwrap()));
        deliver(flow, Delivery { dir: 1-dir, ack, number }, rules, counts, output)?;
    }
    let blocked = flush(flow, dir, number, rules, counts, output, Some(input))?;
    Ok(if blocked { Outcome::Blocked } else { Outcome::Inspected })
}

pub fn finish(flow: &mut Flow, rules: Selection<'_>, counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
    if flow.sip.as_ref().is_some_and(|s| !s.detect_only) {
        for dir in 0..2 {
            deliver(flow, Delivery { dir, ack: None, number: None }, rules, counts, output)?;
            flush(flow, dir, None, rules, counts, output, None)?;
            output.complete_packet()?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_headers_and_compact_length() {
        let data = b"UPDATE sip:a@example.com SIP/2.0\r\nl: 3\r\n\r\nabc";
        let mut scanned = 0;
        for n in 1..data.len()-3 {
            assert_eq!(length(&data[..n], &mut scanned), Ok(None));
            assert_eq!(scanned, n);
        }
        assert_eq!(length(&data[..data.len()-3], &mut scanned), Ok(Some(data.len())));
        assert_eq!(length(b"SIP/2.0 200 OK\r\nContent-Length: 18446744073709551615\r\n\r\n", &mut 0), Err(ParseEvent::InvalidData));
    }

    #[test]
    fn only_incomplete_tcp_headers_reach_header_limit() {
        let mut scanned = 0;
        let mut data = vec![b'a'; MAX_HEADERS];
        assert_eq!(length(&data[..MAX_HEADERS-1], &mut scanned), Ok(None));
        assert_eq!(length(&data, &mut scanned), Err(ParseEvent::HeadersTooLong));
        data.extend_from_slice(b"\r\n\r\n");
        assert_eq!(length(&data, &mut 0), Ok(Some(data.len())));
        let head = b"SIP/2.0 200 OK\r\nContent-Length: 65536\r\n\r\n";
        assert_eq!(length(head, &mut 0), Ok(Some(head.len() + 65536)));
    }

    #[test]
    fn tcp_progress_follows_the_parsers_consumed_prefix() {
        let input = b"INVITE sip:a@example.com SIP/2.0\r\nContent-Length: 4\r\n\r\ntail";
        let (tx, consumed) = Message::parse(input).unwrap();
        assert_eq!(consumed, tx.body);
        assert_eq!(&input[consumed..], b"tail");
    }

    #[test]
    fn header_bytes_and_repeated_values() {
        let (tx, _) = Message::parse(b"INVITE sip:a@example.com SIP/2.0\r\nVia: one\r\nVia: two\r\nUser-Agent: \xff\r\n\r\n").unwrap();
        assert!(tx.matches("sip.via", |v| v == b"two"));
        assert!(tx.matches("sip.user_agent", |v| v == [255]));
        assert!(tx.has_event(ParseEvent::InvalidHeaderValue));
        assert!(!tx.matches("sip.stat_code", |_| true));
    }
}
