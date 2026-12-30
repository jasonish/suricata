//! IMAP parser adapter for the native TCP stream and EVE sinks.
use crate::decode::Packet;
use crate::driver::{Replay, Sink, Stats};
use crate::flow::Flow;
use crate::rules::Rule;
use serde_json::{json, Value};
use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::io;

#[path = "../rust/src/imap/parser.rs"]
mod parser;
mod frames;

use crate::direction::Direction;

impl Direction {
    fn from_dir(dir: usize) -> Self { if dir == 0 { Self::ToServer } else { Self::ToClient } }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum ImapStateProgress { ImapStateInProgress, ImapStateComplete }

enum ImapEvent { TooManyTransactions, InvalidData, LineTooLong, DataLimitReached, TooManyResponses }

const EVENTS: [&str; 5] = ["too_many_transactions", "invalid_data", "line_too_long",
    "data_limit_reached", "too_many_responses"];

pub fn event_id(name: &str) -> Option<u8> {
    EVENTS.iter().position(|&s| s == name).map(|id| id as u8)
}

#[derive(Debug, Default)]
struct Updates {
    bits: crate::hooks::Bits,
    updated_ts: bool,
    updated_tc: bool,
    events: Vec<u8>,
    reported: usize,
    inspected: [bool; 2],
    inspected_before_eof: [bool; 2],
    hook_seen: [bool; 2],
    policy_accepted: Cell<bool>,
    skipped: Option<usize>,
    logged: bool,
    matches: Vec<(bool, u32, u32)>,
}

#[derive(Debug, Default)]
struct AppLayerTxData(Updates);

impl AppLayerTxData {
    fn new() -> Self { Self::default() }
    fn for_direction(dir: Direction) -> Self {
        let mut data = Self::new();
        data.0.updated_ts = dir.is_to_server();
        data.0.updated_tc = dir.is_to_client();
        data.0.skipped = Some(usize::from(dir.is_to_server()));
        data.0.inspected[usize::from(dir.is_to_server())] = true;
        data
    }
    fn set_event(&mut self, id: u8) { self.0.events.push(id); }
}

#[derive(Default)]
struct AppLayerStateData {
    pdus: [frames::Pdus; 2],
    inline: bool,
    first_frame: u64,
    log_frames: bool,
    reserve_stream: bool,
    final_ack: bool,
    updated: [bool; 2],
    offered: [u64; 2],
    started_tls: bool,
    pending_log: Option<bool>,
    detection_only: bool,
    request_probed: bool,
    one_direction: bool,
    incomplete_at_close: bool,
    inspect_transactions: [bool; 2],
    drained: [bool; 2],
    hold_transition: bool,
    hold_default: bool,
    updates: crate::hooks::Updates,
    parsed: Option<usize>,
    delivery: crate::hooks::Delivery,
}

struct StreamSlice<'a> {
    data: &'a [u8],
    offset: u64,
}

impl StreamSlice<'_> {
    fn as_slice(&self) -> &[u8] { self.data }
}

#[derive(Default)]
struct AppLayerResult { consumed: u32, needed: u32 }

impl AppLayerResult {
    fn ok() -> Self { Self::default() }
    fn incomplete(consumed: u32, needed: u32) -> Self { Self { consumed, needed } }
    fn is_incomplete(&self) -> bool { self.needed != 0 }
}

#[derive(Debug)]
pub struct Pdu {
    pub id: u64,
    pub offset: u64,
    pub length: usize,
    pub bytes: Vec<u8>,
    pub reverse: bool,
    tx: Option<u64>,
    complete: bool,
    logged: bool,
    pruned: bool,
    gap: Option<frames::Gap>,
    progress: usize,
}

struct Frame { offset: u64 }

#[derive(Default)]
struct Hooks {
    tls: Cell<bool>,
    raw: Cell<bool>,
    occupied: usize,
    frames: RefCell<Vec<(u64, usize, Option<u64>)>>,
}

type ParserFlow<'a> = &'a Hooks;

fn start_frame(hooks: ParserFlow, stream: &StreamSlice, start: &[u8]) -> Option<Frame> {
    if hooks.occupied + hooks.frames.borrow().len() >= frames::SLOTS { return None }
    Some(Frame { offset: stream.offset + (stream.data.len() - start.len()) as u64 })
}

impl Frame {
    fn set_len(&self, hooks: ParserFlow, len: i64) {
        hooks.frames.borrow_mut().push((self.offset, len as usize, None));
    }

    fn set_tx(&self, hooks: ParserFlow, tx: u64) {
        if let Some(last) = hooks.frames.borrow_mut().last_mut() { last.2 = Some(tx); }
    }
}

fn request_tls(flow: ParserFlow) { flow.tls.set(true); }
fn inspect_raw(hooks: ParserFlow, _: i32) { hooks.raw.set(true); }
macro_rules! SCLogDebug { ($($arg:tt)*) => {}; }

include!("../rust/src/imap/state.rs");
include!("../rust/src/imap/redact.rs");

#[derive(Clone, Copy)]
pub struct Settings {
    pub enabled: bool,
    detection_only: bool,
    depth: usize,
    max_tx: usize,
    max_responses: usize,
}

impl Settings {
    pub fn load(config: &std::collections::BTreeMap<String, String>) -> anyhow::Result<Self> {
        use crate::config::{protocols::count, ParserMode};
        use std::num::NonZeroUsize;

        let mode = crate::config::transports(config, "imap")?[1];
        let mut settings = Self {
            detection_only: mode == ParserMode::Detect,
            enabled: mode.enabled(),
            depth: 0,
            max_tx: IMAP_MAX_TX_DEFAULT,
            max_responses: IMAP_MAX_RESPONSES_DEFAULT,
        };
        if mode == ParserMode::Parse {
            settings.depth = crate::config::size::protocol_limit(config, "imap.stream-depth", 0)? as usize;
        }
        if mode.enabled() {
            settings.max_tx = count(config, "imap", "max-tx", NonZeroUsize::new(settings.max_tx).unwrap())?.get();
            settings.max_responses = count(config, "imap", "max-responses",
                NonZeroUsize::new(settings.max_responses).unwrap())?.get();
        }
        Ok(settings)
    }
}

pub fn detect(flow: &Flow, input: &[u8], reverse: bool, registered: bool) -> bool {
    if flow.imap.is_some() { return true }
    if flow.smtp.is_some() || flow.http.is_some() || flow.ssh.is_some() || flow.ftp.is_some() ||
        flow.tls.is_some() || flow.http2.is_some() || flow.smb.is_some() || input.is_empty() { return false }
    if registered {
        return matches!(probe(input, Direction::from_dir(reverse.into())), ProbeResult::Match { flip: false });
    }
    if reverse {
        return [b"* OK ".as_slice(), b"* NO ", b"* BAD ", b"* LIST ", b"* ESEARCH ", b"* STATUS ", b"* FLAGS "]
            .iter().any(|p| input.get(..p.len()).is_some_and(|v| v.eq_ignore_ascii_case(p)));
    }
    capability(input)
}

// The port-independent client pattern runs once 17 bytes are available.
// Its entire match must fit in that prefix and the tag must have a digit.
fn capability(input: &[u8]) -> bool {
    let Some(prefix) = input.get(..17) else { return false };
    let Some(pos) = prefix.iter().position(|&b| b == b' ') else { return false };
    prefix[..pos].iter().any(u8::is_ascii_digit) &&
        prefix[pos..].get(..11).is_some_and(|r| r.eq_ignore_ascii_case(b" CAPABILITY"))
}

#[test]
fn capability_probe_window() {
    assert!(!capability(b"A1 CAPABILITY\r\n"));
    assert!(capability(b"A1 capability\r\n2 NOOP\r\n"));
    assert!(capability(b"AB1234 CAPABILITY\r\n"));
    assert!(!capability(b"AB12345 CAPABILITY\r\n"));
    assert!(!capability(b"ABCDEF CAPABILITY\r\n"));
}

impl ImapTransaction {
    pub fn log(&self) -> Value {
        let mut data = json!({});
        if !self.requests.is_empty() {
            let sensitive = matches!(self.command, Some(ImapCommand::Authenticate | ImapCommand::Login));
            let lines = self.requests.iter().filter_map(|request| {
                if self.may_hold_credentials { return Some(String::from_utf8_lossy(REDACTED).into_owned()) }
                log_request_line(request, sensitive).map(|v| crate::eve::text(&v))
            }).collect::<Vec<_>>();
            data["requests"] = json!(lines);
        }
        if !self.response_lines.is_empty() {
            data["responses"] = json!(self.response_lines.iter().map(|v| crate::eve::text(v)).collect::<Vec<_>>());
        }
        if self.reply_truncated { data["reply_truncated"] = json!(true); }
        data
    }

    pub fn event(&self, id: u8) -> bool { self.tx_data.0.events.contains(&id) }

    pub(crate) fn policy_accepted(&self) -> &Cell<bool> { &self.tx_data.0.policy_accepted }

    pub fn progress(&self) -> [bool; 2] {
        [self.progress_ts == ImapStateProgress::ImapStateComplete, self.complete()]
    }
}

#[derive(Clone, Copy)]
pub struct Event<'a> {
    pub flow: &'a Flow,
    pub number: Option<u64>,
    pub reverse: bool,
    pub tx: &'a ImapTransaction,
    pub rule: Option<&'a Rule>,
    pub frame: Option<&'a Pdu>,
}

#[derive(Clone, Copy)]
pub struct Inspection<'a> {
    pub tx: Option<&'a ImapTransaction>,
    pub frame: Option<&'a Pdu>,
}

impl ImapState {
    // A gap can interrupt an open PDU without ever closing its frame.
    // Keep the parser's oldest unfinished frame visible to reassembly.
    pub(crate) fn oldest_frame(&self, dir: usize) -> Option<u64> {
        self.state_data.pdus[dir].queue.iter().find(|p| !p.complete).map(|p| p.offset)
    }

    // Publish the transition when the delivery reaches inspection.
    pub(crate) fn compressed(&self) -> bool {
        self.compressed && self.state_data.parsed.is_none()
    }

    pub(crate) fn guess(&self, id: u64) -> Option<&ImapTransaction> {
        self.transactions.iter().find(|tx| tx.tx_id == id + 1)
    }

    pub(crate) fn skipped(&self, id: u64, dir: usize) -> bool {
        self.guess(id).is_some_and(|tx| tx.tx_data.0.skipped == Some(dir))
    }

    pub(crate) fn first_pending(&self) -> u64 {
        self.transactions.front().map_or(self.tx_id, |tx| tx.tx_id - 1)
    }

    pub(crate) fn inspected(&self, dir: usize) -> (u64, bool) {
        let pending = self.transactions.iter().find(|tx| !tx.progress()[dir]);
        (pending.map_or(self.tx_id, |tx| tx.tx_id - 1), self.state_data.delivery.active)
    }

    pub(crate) fn unfinished(&self) -> bool {
        self.state_data.incomplete_at_close || self.transactions.iter().any(|tx| tx.progress() != [true; 2])
    }

    pub(crate) fn pending_terminal(&self, dir: usize) -> bool {
        // On a passive closing ACK both parsers can finish while only
        // the packet direction gets an inspection pass. A completed
        // transaction holds both cursors until the peer group has run,
        // except for a side already inspected before EOF.
        let group = self.state_data.inspect_transactions;
        self.state_data.final_ack && !self.state_data.inline && self.transactions.iter().any(|tx| {
            let data = &tx.tx_data.0;
            tx.complete() && (!group[dir] || !data.inspected_before_eof[dir]) &&
                (0..2).any(|i| group[i] && !data.inspected[i])
        })
    }

    pub(crate) fn latest_id(&self) -> Option<usize> {
        self.tx_id.checked_sub(1).map(|id| id as usize)
    }

    // Inline hooks inspect every delivery while the side is open, then
    // the completion transition once. Keep pipelined transactions distinct.
    pub fn pending(&self, dir: usize, have_rules: bool) -> impl Iterator<Item = (Option<&ImapTransaction>, Vec<&Pdu>)> {
        let start = self.state_data.first_frame;
        let pdus = &self.state_data.pdus[dir].queue;
        let mut earlier = false;
        self.transactions.iter().filter_map(move |tx| {
            let data = &tx.tx_data.0;
            // An earlier incomplete transaction holds the inspection
            // cursor. A default has no saved candidate of its own.
            if data.inspected[dir] && (have_rules || !earlier) { return None }
            earlier = true;
            let frames = pdus.iter().filter(|p| p.complete && p.id >= start &&
                p.tx == Some(tx.tx_id - 1)).collect::<Vec<_>>();
            let updated = if dir == 0 { data.updated_ts } else { data.updated_tc };
            (updated || !frames.is_empty() || !data.hook_seen[dir] || tx.progress()[dir])
                .then_some((Some(tx), frames))
        }).chain(pdus.iter().filter(move |p| p.complete && p.id >= start && p.tx.is_none())
            .map(|p| (None, vec![p])))
    }

    fn consume(&mut self, dir: usize, offset: u64, bytes: &[u8], frames: bool, hooks: &Hooks) -> usize {
        let edge = offset + bytes.len() as u64;
        // An incomplete line requests at least one more byte. Revisiting
        // the same ACK must not release deferred parser events.
        if edge <= self.state_data.offered[dir] { return 0 }
        self.state_data.parsed = Some(dir);
        self.state_data.updated[dir] = true;
        self.state_data.offered[dir] = edge;
        if dir == 0 && !self.state_data.request_probed {
            let result = probe(bytes, Direction::ToServer);
            if matches!(result, ProbeResult::Match { flip: false }) {
                self.state_data.request_probed = true;
            } else if bytes.len() >= 16 {
                self.state_data.request_probed = true;
                self.state_data.one_direction = self.state_data.pdus[1].id != 0 &&
                    !bytes.iter().any(u8::is_ascii_whitespace);
            }
        }
        let data = StreamSlice { data: bytes, offset };
        let result = if dir == 0 { self.parse_request(hooks, data) } else { self.parse_response(hooks, data) };
        let result = self.limit_pending_line(hooks, Direction::from_dir(dir), result);
        self.state_data.started_tls |= hooks.tls.get();
        let consumed = if result.is_incomplete() { result.consumed as usize } else { bytes.len() };
        let pdus = &mut self.state_data.pdus[dir];
        if frames {
            pdus.extend_gaps(offset, bytes);
            let reserve = self.state_data.reserve_stream;
            for (start, length, tx) in hooks.frames.take() {
                pdus.push(dir, (offset, bytes), start, Some(length), tx, reserve);
            }
            let open = if dir == 0 { &self.request_frame } else { &self.response_frame };
            if let Some(frame) = open.as_ref().filter(|f| f.offset < offset + consumed as u64) {
                pdus.push(dir, (offset, &bytes[..consumed]), frame.offset, None, None, reserve);
            }
        } else {
            pdus.id += hooks.frames.borrow().len() as u64;
        }
        consumed
    }

    fn deliver(&mut self, flow: &mut Flow, dir: usize, ack: Option<u32>, frames: bool) {
        let Some(stream) = &mut flow.streams[dir] else { return };
        loop {
            let offset = stream.consumed;
            let offered = self.state_data.offered[dir];
            let occupied = self.state_data.pdus[dir].occupied() + usize::from(self.state_data.reserve_stream);
            let hooks = Hooks { occupied, ..Hooks::default() };
            stream.feed_record(flow.raw.as_deref(), dir, ack,
                |data| self.consume(dir, offset, data, frames, &hooks));
            if hooks.raw.get() {
                flow.session.trigger_raw(flow.raw.as_deref_mut(), dir);
            }
            let Some(edge) = ack.filter(|a| stream.acknowledged_gap(*a)) else { break };
            let open = if dir == 0 { &self.request_frame } else { &self.response_frame };
            if let Some(frame) = open {
                let pdus = &mut self.state_data.pdus[dir];
                if frames {
                    let base = stream.consumed;
                    pdus.push(dir, (base, stream.pending()), frame.offset, None, None,
                        self.state_data.reserve_stream);
                    pdus.interrupt(frame.offset);
                } else {
                    pdus.id += 1;
                }
            }
            let incomplete = !stream.pending().is_empty() && self.state_data.offered[dir] > offered;
            let Some(gap) = stream.resume_line_gap(edge) else { break };
            flow.gap[dir] = true;
            flow.gap_count[dir] = flow.gap_count[dir].saturating_add(1);
            if dir == 0 { self.on_request_gap(gap as u32); } else { self.on_response_gap(gap as u32); }
            // A passive delivery that already supplied an incomplete
            // line resumes the following region on the next ACK.
            if incomplete && !self.state_data.inline { break }
        }
    }

    fn inspect(&mut self, flow: &mut Flow, dir: usize, rules: &[Rule], counts: &mut Stats,
               output: &mut impl Sink, number: Option<u64>) -> io::Result<()> {
        let previous = flow.transactions;
        counts.imap_tx += self.tx_id - previous;
        flow.transactions = self.tx_id;
        let reverse = dir == 1;
        if number.is_some() && self.state_data.one_direction { flow.detection.fail_request(); }
        // An ACK with no parser work can still deliver outstanding
        // frames, but it must not complete the peer's inspection pass.
        if number.is_some() && !self.state_data.delivery.active && !self.state_data.final_ack {
            self.state_data.pending_log = Some(reverse);
            return self.inspect_frames(flow, dir, rules, counts, output, number)
        }
        // One packet can advance several pipelined commands. Alerts are
        // ranked by signature, newest transaction first within each rank.
        // Keep progress visible to all rules before clearing update flags.
        flow.vars.begin_scores();
        let mut alerts = Vec::new();
        for rule in rules.iter().filter(|r| r.header.imap && !r.imap_frame()) {
            let hook = rule.hook().is_some();
            let key = (reverse, rule.gid, rule.sid);
            for (index, tx) in self.transactions.iter_mut().enumerate().rev() {
                let data = &tx.tx_data.0;
                if data.inspected[dir] { continue }
                let changed = if reverse { data.updated_tc } else { data.updated_ts };
                if hook {
                    // A new two-sided transaction exposes both started
                    // hooks. One-sided greetings skip their peer.
                    if !changed && tx.tx_id <= previous && !tx.progress()[dir] &&
                            (!self.state_data.inline || data.hook_seen[dir]) { continue }
                } else if (!changed && !tx.progress()[dir] && data.events.is_empty()) ||
                        data.matches.contains(&key) {
                    continue
                }
                if !rule.matches_imap(flow, Some(tx), reverse, None) { continue }
                if !hook { tx.tx_data.0.matches.push(key); }
                if rule.scoped_alert(flow, reverse, counts, (tx.tx_id - 1) as usize, &tx.tx_data.0.bits) {
                    alerts.push((rule, index));
                }
            }
        }
        for (rule, index) in alerts {
            let tx = &self.transactions[index];
            output.imap(Event { flow, number, reverse, tx, rule: Some(rule), frame: None })?;
        }
        for tx in &mut self.transactions {
            let complete = tx.progress()[dir];
            let data = &mut tx.tx_data.0;
            if reverse { data.updated_tc = false; } else { data.updated_ts = false; }
            data.hook_seen[dir] = true;
            data.inspected[dir] |= complete;
        }
        if self.state_data.started_tls || self.compressed {
            // STARTTLS and COMPRESS retire both directions. In passive mode the
            // packet completing the response can carry a ClientHello.
            for side in 0..2 {
                self.inspect_frames(flow, side, rules, counts, output, None)?;
                if side == 0 {
                    self.log_transactions(flow, None, reverse, output)?;
                    output.complete_packet()?;
                }
            }
        } else {
            self.inspect_frames(flow, dir, rules, counts, output, number)?;
        }
        if let Some(number) = number {
            if std::mem::take(&mut self.state_data.one_direction) {
                output.packet_anomaly(flow, number, reverse, "imap", "APPLAYER_DETECT_PROTOCOL_ONLY_ONE_DIRECTION")?;
            }
        }
        // The packet queue still owns any raw stream alerts. Wait
        // until they have been emitted before logging or freeing the
        // transaction. Stream ends and protocol upgrades drain here.
        if number.is_some() && !self.state_data.started_tls && !self.compressed {
            self.state_data.pending_log = Some(reverse);
            return Ok(())
        }
        self.log_transactions(flow, number, reverse, output)
    }

    fn inspect_frames(&mut self, flow: &mut Flow, dir: usize, rules: &[Rule], counts: &mut Stats,
                      output: &mut impl Sink, number: Option<u64>) -> io::Result<()> {
        let reverse = dir == 1;
        use crate::frames::{End, Event as FrameEvent};
        let open = if dir == 0 { &self.request_frame } else { &self.response_frame };
        let tail = open.as_ref().zip(flow.streams[dir].as_ref()).filter(|(_, s)| !s.pending().is_empty());
        let end = match number {
            None if flow.protocol_switching => Some(End::Encrypted),
            None if tail.is_some() => {
                if let Some((frame, stream)) = tail.filter(|_| self.state_data.log_frames ||
                        rules.iter().any(Rule::imap_frame)) {
                    self.state_data.pdus[dir].push(dir, (stream.consumed, stream.pending()),
                        frame.offset, None, None, self.state_data.reserve_stream);
                }
                // A parser waiting for more input has no final length.
                // The last timeout packet can still flush its preview.
                if dir == 0 { Some(End::Partial) }
                else if self.state_data.inline { Some(End::LastPartial) }
                else { Some(End::Timeout) }
            }
            None => Some(End::Timeout),
            Some(n) if self.state_data.final_ack => Some(End::Ack(n)),
            _ => None,
        };
        let mut preview = None;
        let updated = std::mem::take(&mut self.state_data.updated[dir]);
        if updated || end.is_some() {
            preview = crate::frames::inspect_stream_end(flow, dir, "imap", end, rules.iter().enumerate());
        } else if let Some(stream) = &mut flow.streams[dir] {
            stream.slide_frame(flow.progress[1 - dir].last_ack());
            return Ok(())
        }
        let inline = self.state_data.inline;
        let closed = end.is_some();
        let batch = &self.state_data.pdus[dir];
        let pdus = &batch.queue;
        let candidates = batch.candidates(flow, reverse, rules);
        let mut ordered = Vec::new();
        if !pdus.is_empty() && rules.iter().any(Rule::imap_frame) {
            ordered.extend(pdus.iter());
            ordered.sort_unstable_by_key(|p| (std::cmp::Reverse(p.tx), p.id));
        }
        // A response can have several independently matchable PDUs. Keep
        // frames parsed on a peer ACK until their own direction runs.
        let mut batch = crate::rules::FrameBatch::new(flow, reverse);
        for (rank, rule) in rules.iter().enumerate() {
            if let Some(view) = preview.as_ref().filter(|v| v.matched(rank)) {
                view.alert(flow, number, rule, counts, output)?;
            }
            if !rule.imap_frame() { continue }
            for &frame in &ordered {
                let Some(data) = frame.window(inline, closed) else { continue };
                if !batch.allows(rule, frame.id, data) { continue }
                let tx = frame.tx.and_then(|id| self.guess(id));
                if !rule.matches_imap_frame(flow, tx, reverse, Some(data), frame.progress) { continue }
                let times = candidates.get(&(frame.id, rank)).copied().unwrap_or(1);
                for _ in 0..times {
                    if !rule.inspect_application(flow, reverse, counts, frame.tx.map(|id| id as usize)) { continue }
                    if let Some(tx) = tx {
                        output.imap(Event { flow, number, reverse, tx, rule: Some(rule), frame: Some(frame) })?;
                    } else {
                        output.application_frame(FrameEvent { flow, number, reverse, protocol: "imap",
                            frame: frame.view(flow), rule: Some(rule) })?;
                    }
                }
            }
        }
        if self.state_data.log_frames {
            if let Some(view) = preview {
                view.log_frame(flow, number, output)?;
            }
            for pdu in pdus.iter().filter(|p| p.ready(closed && !matches!(end, Some(End::Partial)))) {
                output.application_frame(FrameEvent { flow, number, reverse, protocol: "imap",
                    frame: pdu.view(flow), rule: None })?;
            }
        }
        let ack = flow.streams[dir].as_ref().and_then(|stream| {
            let seq = stream.base_seq()?;
            let ack = flow.progress[1 - dir].last_ack()?;
            Some(stream.consumed.saturating_add_signed(i64::from(ack.wrapping_sub(seq) as i32)))
        });
        self.state_data.pdus[dir].advance(inline, self.state_data.log_frames, ack);
        Ok(())
    }

    fn log_transactions(&mut self, flow: &Flow, number: Option<u64>, reverse: bool,
                        output: &mut impl Sink) -> io::Result<()> {
        let mut done = Vec::new();
        for tx in &mut self.transactions {
            for event in &tx.tx_data.0.events[tx.tx_data.0.reported..] {
                output.anomaly(flow, number, reverse, "imap", EVENTS[*event as usize], (tx.tx_id - 1) as usize)?;
            }
            tx.tx_data.0.reported = tx.tx_data.0.events.len();
            let complete = tx.complete() || flow.complete_at_depth(tx.progress());
            if complete && !tx.tx_data.0.logged {
                tx.tx_data.0.logged = true;
                if tx.tx_data.0.bits.log_enabled() && flow.log_tx(crate::app_proto::App::Imap, tx.tx_id - 1) {
                    output.imap(Event { flow, number, reverse, tx, rule: None, frame: None })?;
                }
            }
            // Without a transaction inspection group the logger is the
            // last consumer. An open continuation can then become the
            // most recent command again before the next client line.
            if number.is_some() && !self.state_data.delivery.cleanup && !self.state_data.final_ack { continue }
            // A default on the final transaction can end the packet
            // before the full-inspection flag is set. Keep it available
            // for a continuation until another transaction supersedes it.
            if tx.tx_id == self.tx_id && (self.state_data.hold_transition ||
                    self.state_data.hold_default || tx.policy_accepted().get()) { continue }
            if flow.protocol_switching && self.state_data.pdus[1].queue.iter().any(|p|
                    p.tx == Some(tx.tx_id - 1)) { continue }
            if complete && (0..2).all(|dir| !self.state_data.inspect_transactions[dir] ||
                    tx.tx_data.0.inspected[dir]) {
                done.push(tx.tx_id - 1);
            }
        }
        for id in done { self.free_tx(id); }
        Ok(())
    }
}

// In passive mode an ACK can complete COMPRESS before its own payload
// needs a descriptor. Let the parser decide from the tagged response,
// including ambiguous tags and rejected commands. Leave inspection and
// logging for the normal packet path.
pub(crate) fn acknowledge_compress(flow: &mut Flow, packet: &Packet, replay: &Replay, rules: &[Rule]) -> bool {
    if flow.session.asynchronous || packet.header[13] & 0x14 != 0x10 || packet.payload.is_empty() ||
            !flow.imap.as_ref().is_some_and(|s| s.transactions.iter().rev().any(|tx|
                tx.command == Some(ImapCommand::Compress) && !tx.complete())) {
        return false
    }
    let mut state = flow.imap.take().unwrap();
    let ack = u32::from_be_bytes(packet.header[8..12].try_into().unwrap());
    let frames = replay.log_frames || replay.firewall || rules.iter().any(Rule::imap_frame);
    state.deliver(flow, 1, Some(ack), frames);
    let compressed = state.compressed;
    flow.imap = Some(state);
    compressed
}

#[allow(clippy::too_many_arguments)]
pub fn packet(flow: &mut Flow, input: crate::driver::MessagePacket, settings: Settings, replay: &Replay,
              selected: crate::rules::Selection<'_>, counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
    let crate::driver::MessagePacket { packet, reverse, .. } = input;
    let rules = selected.rules;
    if flow.imap.as_ref().is_some_and(|s| s.compressed()) { return Ok(()) }
    let first = flow.imap.is_none();
    if first && !reverse && flow.progress[1].at_depth() && !settings.detection_only &&
            flow.detection.request_without_greeting(crate::app_proto::App::Imap) {
        flow.streams[0].get_or_insert_with(|| Box::new(replay.budget.stream())).parser_depth(settings.depth);
        return Ok(())
    }
    let mut state = flow.imap.take().unwrap_or_else(|| {
        flow.detection.defer_counter(crate::app_proto::App::Imap);
        Box::new(ImapState { max_tx: settings.max_tx, max_responses: settings.max_responses, ..Default::default() })
    });
    if settings.detection_only {
        flow.finish_probe();
        state.state_data.detection_only = true;
        flow.imap = Some(state);
        return Ok(())
    }
    let dir = usize::from(reverse);
    let share = flow.borrow_inline(replay, dir);
    let stream = flow.streams[dir].get_or_insert_with(|| Box::new(replay.budget.stream()));
    stream.observe("imap", replay, rules);
    // The segment that triggered detection already passed TCP's
    // depth check before this parser was selected.
    if !first { stream.parser_depth(settings.depth); }
    stream.record_window(IMAP_MAX_PENDING_LINE + 65536);
    stream.accept_delivery(flow.raw.as_deref(), dir, packet, share);
    if first { stream.parser_depth(settings.depth); }
    // An ACK after the depth flush cannot expose an unacknowledged tail.
    if stream.at_depth() { stream.stop(); }
    state.state_data.log_frames = replay.log_frames;
    state.state_data.final_ack = crate::frames::closes(flow, packet);
    state.state_data.reserve_stream = replay.log_frames || rules.iter().any(|r| r.stream_frame() == Some("imap"));
    let frames = replay.log_frames || replay.firewall || rules.iter().any(Rule::imap_frame);
    state.state_data.inline = replay.inline;
    state.state_data.inspect_transactions = [false, true].map(|reverse| replay.firewall ||
        replay.detection_enabled && selected.tcp_group(flow.ports[1], reverse));
    state.state_data.hold_default = input.firewall.is_some_and(|(fw, _, _)| fw.imap_groups.contains(&false));
    state.state_data.first_frame = state.state_data.pdus[dir].next_id(state.state_data.reserve_stream);
    // A passive reset carries no new application ACK. A pending
    // request can still be completed while draining its reply below.
    if !replay.inline && packet.header[13] & 4 != 0 && flow.tcp_state == "closed" {
        state.state_data.incomplete_at_close = state.unfinished();
    }
    if replay.inline || (flow.session.asynchronous && flow.session.previous != Some("syn_recv")) {
        // A one-sided SYN/ACK pickup confirms the session on the
        // following ACK. Its first bytes wait for the next update.
        // One-sided capture advances the sending stream without a
        // peer ACK. Preserve parser calls at the packet boundaries.
        let edge = flow.streams[dir].as_ref().and_then(|s| s.inline_edge(flow.progress[1-dir].last_ack()));
        state.deliver(flow, dir, edge, frames);
    } else if state.state_data.parsed.is_none() && packet.header[13] & 0x14 == 0x10 {
        let ack = u32::from_be_bytes(packet.header[8..12].try_into().unwrap());
        state.deliver(flow, 1-dir, Some(ack), frames);
    }
    state.state_data.delivery = state.state_data.updates.packet(dir, state.state_data.parsed.take());
    if flow.state() == "closed" && packet.header[13] & 0x17 == 0x10 {
        // The inline ACK reaches only its own parser. A pending reply
        // still needs EOF in the opposite direction at flow expiry.
        if replay.inline {
            if !flow.progress[dir].at_depth() {
                state.complete_transactions_at_eof(Direction::from_dir(dir));
            }
        } else {
            for tx in &mut state.transactions {
                tx.tx_data.0.inspected_before_eof = tx.tx_data.0.inspected;
            }
            for (side, stream) in flow.streams.iter().enumerate() {
                if stream.as_ref().is_some_and(|s| s.consumed != 0) {
                    state.complete_transactions_at_eof(Direction::from_dir(side));
                }
            }
        }
    }
    if state.state_data.started_tls || state.compressed {
        flow.imap_tls = state.state_data.started_tls;
        // Stop payload inspection on the next packet. The ACK
        // carrying the transition still satisfies wire-size tests.
        state.state_data.hold_transition = replay.guess_tx || input.firewall.is_some();
        if let Some((fw, _, _)) = input.firewall {
            for peer in [true, false] {
                fw.change_filter(flow, input, peer, counts, output, |flow, end, side, counts, output| {
                    fw.imap(&state, flow, end, side, counts, output)
                })?;
                if peer {
                    flow.with_protocol_flush(|flow| state.log_transactions(flow, None, reverse, output))?;
                    output.complete_packet()?;
                }
            }
        }
        flow.with_protocol_flush(|flow| state.inspect(flow, dir, rules, counts, output, None))?;
        output.complete_packet()?;
        if replay.guess_tx && state.transactions.back().is_some_and(|tx| tx.tx_id == state.tx_id) {
            if let Some(tx) = state.transactions.pop_back() { flow.switch_imap(tx); }
        }
        if !state.state_data.started_tls {
            flow.imap = Some(state);
        }
        return Ok(())
    }
    if !replay.firewall {
        state.inspect(flow, dir, rules, counts, output, Some(counts.packets))?;
    }
    flow.imap = Some(state);
    Ok(())
}

pub fn flush(flow: &mut Flow, number: u64, output: &mut impl Sink) -> io::Result<()> {
    if let Some(mut state) = flow.imap.take() {
        if let Some(reverse) = state.state_data.pending_log.take() {
            state.log_transactions(flow, Some(number), reverse, output)?;
        }
        flow.imap = Some(state);
    }
    Ok(())
}

pub fn after_firewall(flow: &mut Flow, reverse: bool, rules: &[Rule], counts: &mut Stats,
                      output: &mut impl Sink) -> io::Result<()> {
    if let Some(mut state) = flow.imap.take() {
        let dir = usize::from(reverse);
        state.inspect(flow, dir, rules, counts, output, Some(counts.packets))?;
        flow.imap = Some(state);
    }
    Ok(())
}

// The final unacknowledged response may be parsed on the to-client
// timeout packet. The to-server packet must still see the request.
pub(crate) fn drain(flow: &mut Flow, dir: usize, rules: &[Rule], counts: &mut Stats) {
    if let Some(mut state) = flow.imap.take() {
        if !state.compressed && !state.state_data.detection_only && !state.state_data.drained[dir] {
            state.state_data.drained[dir] = true;
            state.deliver(flow, dir, None, state.state_data.log_frames || rules.iter().any(Rule::imap_frame));
            if flow.streams[dir].as_ref().is_some_and(|stream| stream.consumed > 0) {
                state.complete_transactions_at_eof(Direction::from_dir(dir));
            }
            counts.imap_tx += state.tx_id - flow.transactions;
            flow.transactions = state.tx_id;
            if state.tx_id > 0 { flow.detection.identify_at_eof(crate::app_proto::App::Imap); }
        }
        flow.imap = Some(state);
    }
}

pub fn finish(flow: &mut Flow, rules: &[Rule], counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
    // A flow verdict ends inspection without generating an EOF response
    // to an outstanding request. Complete transactions were flushed above.
    if flow.firewall.blocked {
        // A filter may deny a parsed request before the detection hooks
        // run. Keep the parser's transaction ID without logging a reply.
        if let Some(state) = &flow.imap {
            counts.imap_tx += state.tx_id - flow.transactions;
            flow.transactions = state.tx_id;
        }
        return Ok(())
    }
    if let Some(mut state) = flow.imap.take() {
        if state.compressed || state.state_data.detection_only {
            flow.imap = Some(state);
            return Ok(())
        }
        for dir in 0..2 {
            if !state.state_data.drained[dir] {
                state.deliver(flow, dir, None, state.state_data.log_frames || rules.iter().any(Rule::imap_frame));
            }
            // A reset after the loss of a literal tail closes the
            // stream without an EOF callback for an orphan response.
            // No transaction has been allocated for it yet.
            if dir == 1 && !state.state_data.drained[dir] && flow.tcp_state == "closed" &&
                    flow.progress[dir].missing_tail() &&
                    state.pending_response_literal.as_ref().is_some_and(|p| p.tx_id.is_none()) {
                state.pending_response_literal = None;
            }
            state.complete_transactions_at_eof(Direction::from_dir(dir));
            state.inspect(flow, dir, rules, counts, output, None)?;
            // Each direction at EOF is a separate pseudo-packet.
            output.complete_packet()?;
        }
        flow.imap = Some(state);
    }
    Ok(())
}
