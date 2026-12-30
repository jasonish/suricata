//! PostgreSQL v3 transactions on reassembled TCP streams.
use crate::driver::{Replay, Sink, Stats};
use crate::flow::Flow;
use crate::rules::Rule;
use nom8::IResult;
use std::collections::{BTreeMap, VecDeque};
use std::io;

macro_rules! SCLogDebug { ($($arg:tt)*) => {}; }

#[path = "../rust/src/pgsql/parser.rs"]
#[allow(dead_code, clippy::needless_return)]
mod parser;
use parser::{ConsolidatedDataRowPacket, PgsqlBEMessage, PgsqlFEMessage, PgsqlParseError};

include!("../rust/src/pgsql/progress.rs");

mod logger {
    use super::{parser::*, PgsqlTransaction};
    use crate::jsonbuilder::{JsonBuilder, JsonError};
    const PGSQL_LOG_PASSWORDS: u32 = 1;
    include!("../rust/src/pgsql/log.rs");
}

#[derive(Clone, Copy)]
pub struct Settings {
    max_tx: usize,
    max_responses: usize,
    depth: usize,
    detect_only: bool,
}

impl Settings {
    pub fn load(config: &BTreeMap<String, String>) -> anyhow::Result<Option<Self>> {
        let mode = crate::config::transports(config, "pgsql")?[1];
        if !mode.enabled() { return Ok(None) }
        let depth = crate::config::size::parser_depth(config, "pgsql")?.unwrap_or(0);
        let max_tx = crate::config::protocols::max_transactions(config, "pgsql", 1024)?;
        let mut max_responses = 64;
        if let Some(value) = config.get("app-layer.protocols.pgsql.max-responses") {
            match value.parse::<usize>() {
                Ok(n @ 21..=64) => max_responses = n,
                other => {
                    let detail = other.map(|n| format!(" of {n}")).unwrap_or_default();
                    crate::rules::log_load(config, &format!(
                        "Warning: pgsql: Invalid value{detail} for pgsql.max-responses, keeping default of {max_responses}"))?;
                }
            }
        }
        Ok(Some(Self {
            depth, max_tx, max_responses,
            detect_only: mode == crate::config::ParserMode::Detect,
        }))
    }
}

pub struct PgsqlTransaction {
    bits: crate::hooks::Bits,
    pub(crate) policy: crate::firewall::MessageStatus,
    pub tx_id: u64,
    tx_req_state: PgsqlTxProgress,
    tx_res_state: PgsqlTxProgress,
    requests: Vec<PgsqlFEMessage>,
    responses: Vec<PgsqlBEMessage>,
    data_row_cnt: u64,
    data_size: u64,
    events: Vec<&'static str>,
    reported: usize,
    inspected: bool,
    hook_done: [bool; 2],
    checked: [usize; 2],
    logged: bool,
}

impl PgsqlTransaction {
    fn incomplete_error(&self) -> bool {
        self.tx_res_state != PgsqlTxProgress::FlushedOut && self.requests.is_empty() && self.responses.is_empty()
    }

    fn sum_data_size(&mut self, n: u64) { self.data_size = self.data_size.saturating_add(n); }

    fn event(&mut self, name: &'static str) {
        if !self.events.contains(&name) { self.events.push(name); }
    }

    fn summary(&mut self, identifier: u8) -> ConsolidatedDataRowPacket {
        ConsolidatedDataRowPacket { identifier, is_malformed: false,
            row_cnt: std::mem::take(&mut self.data_row_cnt), data_size: std::mem::take(&mut self.data_size) }
    }

    pub fn metadata(&self, passwords: bool) -> Option<serde_json::Value> {
        let mut js = crate::jsonbuilder::JsonBuilder::try_new_object().ok()?;
        logger::log_pgsql(self, u32::from(passwords), &mut js).ok()?;
        js.close().ok()?;
        serde_json::from_str::<serde_json::Value>(js.as_str()).ok()?.get_mut("pgsql").map(|v| v.take())
    }

    pub(crate) fn progress(&self, dir: usize) -> usize {
        [self.tx_req_state, self.tx_res_state][dir] as usize
    }

    pub(crate) fn matches(&self, flow: &Flow, reverse: bool, rule: &Rule) -> bool {
        let events = &self.events[self.checked[usize::from(reverse)]..];
        rule.matches_pgsql(flow, reverse, self, events, &[], false)
    }

    pub(crate) fn complete(&self, dir: usize) -> bool {
        [self.tx_req_state, self.tx_res_state][dir] >= PgsqlTxProgress::Done
    }

    pub fn has_direction(&self, reverse: bool) -> bool {
        if reverse { !self.responses.is_empty() } else { !self.requests.is_empty() }
    }

    pub fn query(&self) -> Option<&[u8]> {
        self.requests.iter().find_map(|r| match r {
            PgsqlFEMessage::SimpleQuery(q) => Some(q.payload.as_slice()),
            _ => None,
        })
    }
}

#[derive(Clone, Copy)]
pub struct Event<'a> {
    pub flow: &'a Flow,
    pub tx: &'a PgsqlTransaction,
    pub number: Option<u64>,
    pub rule: Option<&'a Rule>,
    pub reverse: bool,
    pub payload: &'a [u8],
}

pub struct PgsqlState {
    settings: Settings,
    state_progress: PgsqlStateProgress,
    raw_ready: bool,
    transactions: VecDeque<PgsqlTransaction>,
    tx_id: u64,
    pending: [Vec<u8>; 2],
    pub detected: bool,
    identified: [bool; 2],
    final_inspection: crate::rules::FinalInspection,
    pending_policy: bool,
    firewall: bool,
    // A terminal command can finish both directions before packet output.
    retired: Option<PgsqlTransaction>,
    guess_tx: bool,
    stopped: bool,
    gap: [bool; 2],
}

impl PgsqlState {
    pub(crate) fn guess(&self) -> Option<&PgsqlTransaction> {
        match self.transactions.len() {
            0 => self.retired.as_ref(),
            1 => self.transactions.front(),
            _ => None,
        }
    }

    fn new(settings: Settings) -> Self {
        Self { settings, raw_ready: false, state_progress: PgsqlStateProgress::IdleState, transactions: VecDeque::new(),
            tx_id: 0, pending: Default::default(), detected: false, identified: [false; 2], final_inspection: Default::default(), pending_policy: false, firewall: false, retired: None, guess_tx: false,
            stopped: false, gap: [false; 2] }
    }

    pub(crate) fn identified(&self, side: usize) -> bool {
        self.identified[side]
    }

    pub(crate) fn pending_terminal(&self, dir: usize) -> bool {
        self.final_inspection.pending(dir)
    }

    pub(crate) fn unfinished(&self) -> bool {
        self.pending_policy || self.transactions.iter().any(|tx| !tx.logged || tx.tx_res_state < PgsqlTxProgress::Done)
    }

    fn probe(dir: usize, bytes: &[u8]) -> bool {
        if dir == 0 { parser::parse_request(bytes).is_ok() }
        else { parser::parse_ssl_response(bytes).is_ok() || parser::pgsql_parse_response(bytes).is_ok() }
    }

    fn new_tx(&mut self) -> PgsqlTransaction {
        self.tx_id += 1;
        if self.transactions.len() > self.settings.max_tx {
            let index = self.transactions.len() - self.settings.max_tx - 1;
            let old = &mut self.transactions[index];
            if old.tx_res_state < PgsqlTxProgress::Done {
                old.tx_res_state = PgsqlTxProgress::FlushedOut;
                old.event("too_many_transactions");
            }
            old.checked = [old.events.len(); 2];
        }
        PgsqlTransaction { tx_id: self.tx_id, bits: Default::default(), policy: Default::default(), tx_req_state: PgsqlTxProgress::Init,
            tx_res_state: PgsqlTxProgress::Init, requests: vec![], responses: vec![],
            data_row_cnt: 0, data_size: 0, events: vec![], reported: 0, inspected: false, hook_done: [false; 2], checked: [0; 2], logged: false }
    }

    fn request(&mut self, req: PgsqlFEMessage) {
        use PgsqlStateProgress::*;
        let next = self.request_next_state(&req);
        if let Some(state) = next { self.state_progress = state; }
        // Every complete message participates in transaction selection.
        // An unrecognized frontend message keeps the current state and
        // can allocate an ID without supplying a loggable request.
        let Some(tx) = self.find_or_create_tx() else { return };
        let Some(state) = next else { return };
        if let PgsqlFEMessage::ConsolidatedCopyDataIn(msg) = &req {
            tx.sum_data_size(msg.data_size);
            tx.data_row_cnt += 1;
        } else if matches!(state, CopyDoneReceived | CopyFailReceived) && tx.data_row_cnt > 0 {
            // The backend CommandComplete also reports the incoming row totals.
            let summary = ConsolidatedDataRowPacket { identifier: b'd', is_malformed: false,
                row_cnt: tx.data_row_cnt, data_size: tx.data_size };
            tx.requests.push(PgsqlFEMessage::ConsolidatedCopyDataIn(summary));
        }
        if Self::request_is_complete(state) && tx.requests.len() < 2 {
            tx.requests.push(req);
            tx.tx_req_state = PgsqlTxProgress::Done;
            if matches!(state, ConnectionTerminated | CancelRequestReceived) {
                tx.tx_res_state = PgsqlTxProgress::Done;
            }
            self.raw_ready = true;
        }
    }

    fn response(&mut self, msg: PgsqlBEMessage) {
        use PgsqlBEMessage::*;
        let limit = self.settings.max_responses;
        let state = self.response_process_next_state(&msg);
        if let Some(next) = state { self.state_progress = next; }
        let Some(tx) = self.find_or_create_tx() else { return };
        tx.tx_res_state = PgsqlTxProgress::Received;
        if msg.is_malformed() { tx.event("malformed_response"); }
        if matches!(msg, ConsolidatedDataRow(_) | ConsolidatedCopyDataOut(_)) {
            tx.data_row_cnt += 1;
            return;
        }
        if matches!(msg, UnknownMessageType(_) | NoticeResponse(_) | NotificationResponse(_) |
                AuthenticationSSPI(_)) { return }
        let summary = tx.data_row_cnt > 0 && matches!(msg, CommandComplete(_) | CopyDone(_));
        if tx.responses.len() + usize::from(summary) >= limit {
            tx.event("too_many_responses");
        } else {
            if summary {
                let item = if matches!(msg, CommandComplete(_)) {
                    ConsolidatedDataRow(tx.summary(b'D'))
                } else {
                    ConsolidatedCopyDataOut(tx.summary(b'd'))
                };
                tx.responses.push(item);
            }
            tx.responses.push(msg);
        }
        if state.is_some_and(Self::response_is_complete) {
            tx.tx_req_state = PgsqlTxProgress::Done;
            tx.tx_res_state = PgsqlTxProgress::Done;
            self.raw_ready = true;
        }
    }

    fn feed(&mut self, dir: usize, bytes: &[u8]) -> usize {
        // After a gap the next chunk can start inside a message. Consume
        // it without changing transaction state until a whole message parses.
        if self.gap[dir] {
            if !Self::probe(dir, bytes) { return bytes.len() }
            self.gap[dir] = false;
        }
        let mut data = bytes;
        while !data.is_empty() && !self.stopped {
            if self.state_progress == PgsqlStateProgress::Finished { self.stopped = true; break }
            let parsed = if dir == 0 {
                Self::state_based_req_parsing(self.state_progress, data).map(|(rest, req)| {
                    self.request(req);
                    rest
                })
            } else {
                Self::state_based_resp_parsing(self.state_progress, data).map(|(rest, msg)| {
                    self.response(msg);
                    rest
                })
            };
            match parsed {
                Ok(rest) if rest.len() < data.len() => data = rest,
                Err(nom8::Err::Incomplete(_)) => break,
                Err(nom8::Err::Error(err)) => {
                    let event = match err {
                        PgsqlParseError::InvalidLength => { self.stopped = true; "invalid_length" }
                        PgsqlParseError::NomError(_, nom8::error::ErrorKind::Switch) =>
                            if dir == 0 { "malformed_request" } else { "malformed_response" },
                        _ => { data = &[]; break }
                    };
                    let mut tx = self.new_tx();
                    tx.event(event);
                    self.transactions.push_back(tx);
                    data = &[];
                }
                _ => self.stopped = true,
            }
        }
        if self.stopped { bytes.len() } else { bytes.len() - data.len() }
    }

    fn replay(&mut self, flow: &mut Flow, dir: usize, ack: Option<u32>, capture: bool, overlap: usize) -> bool {
        let mut delivered = false;
        let Some(stream) = &mut flow.streams[dir] else { return false };
        loop {
            stream.feed(ack, |data| {
                let used = self.feed(dir, data);
                delivered |= used > 0;
                if capture && used > 0 && !self.gap[dir] {
                    let pending = &mut self.pending[dir];
                    let size = used.min(65535);
                    let keep = overlap.min(65535 - size);
                    if pending.len() > keep { pending.drain(..pending.len() - keep); }
                    pending.extend_from_slice(&data[used - size..used]);
                }
                used
            });
            if ack.and_then(|a| stream.resume_line_gap(a)).is_none() { break }
            self.gap[dir] = true;
            self.pending[dir].clear();
            flow.gap[dir] = true;
            flow.gap_count[dir] += 1;
        }
        if std::mem::take(&mut self.raw_ready) && ack.is_some() {
            if let Some(raw) = &mut flow.raw { raw.trigger(dir); }
        }
        delivered
    }

    fn inspect(&mut self, flow: &mut Flow, dir: usize, delivery: Option<(u64, bool)>,
               rules: &[Rule], counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
        let number = delivery.map(|d| d.0);
        let inspect_hooks = delivery.is_none_or(|d| d.1);
        counts.pgsql_tx += self.tx_id.saturating_sub(flow.transactions);
        flow.transactions = self.tx_id;
        let payload = &self.pending[dir];
        let mut last = true;
        flow.vars.begin_scores();
        let mut alerts = Vec::new();
        for (index, tx) in self.transactions.iter_mut().enumerate().rev() {
            if number.is_some() && tx.incomplete_error() { continue }
            let direction = if number.is_none() && tx.events.contains(&"malformed_request") { 0 } else { dir };
            for name in &tx.events[tx.reported..] {
                output.anomaly(flow, number, direction == 1, "pgsql", name, (tx.tx_id - 1) as usize)?;
            }
            tx.reported = tx.events.len();
            let events = &tx.events[tx.checked[direction]..];
            let complete = tx.complete(direction);
            for rule in rules {
                if !rule.header.pgsql { continue }
                if let Some(minimum) = rule.hook() {
                    if !inspect_hooks || tx.hook_done[direction] || minimum > usize::from(complete) { continue }
                    if rule.matches_pgsql(flow, direction == 1, tx, events, payload, false) &&
                            rule.scoped_alert(flow, direction == 1, counts, (tx.tx_id - 1) as usize, &tx.bits) {
                        alerts.push((rule, index, direction));
                    }
                    continue
                }
                if rule.pgsql_payload() && (!last || payload.is_empty()) { continue }
                if rule.matches_pgsql(flow, direction == 1, tx, events, payload, tx.inspected) &&
                        rule.scoped_alert(flow, direction == 1, counts, (tx.tx_id - 1) as usize, &tx.bits) {
                    alerts.push((rule, index, direction));
                }
            }
            last = false;
            tx.hook_done[direction] |= complete && inspect_hooks;
            if dir == 0 { tx.inspected = true; }
            tx.checked[direction] = tx.events.len();
        }
        for (rule, index, direction) in alerts {
            let tx = &self.transactions[index];
            output.pgsql(Event { flow, tx, number, rule: Some(rule), reverse: direction == 1, payload })?;
        }
        let eof = number.is_none();
        self.log(flow, number, eof, output)?;
        let hooks = self.firewall || rules.iter().any(|r| r.header.pgsql && r.hook().is_some());
        // Terminate can complete and log on a passive response ACK.
        // The next request inspection still needs its empty query list.
        let query = rules.iter().any(|r| r.header.pgsql && r.tests_absence());
        while self.transactions.front().is_some_and(|tx| tx.logged &&
                (!query || eof || tx.inspected) &&
                (!hooks || eof || tx.hook_done == [true; 2]) &&
                (eof || tx.events.iter().enumerate().all(|(i, name)|
                    tx.checked[usize::from(*name != "malformed_request")] > i))) {
            let retired = self.transactions.pop_front();
            if self.guess_tx { self.retired = retired; }
        }
        Ok(())
    }

    fn log(&mut self, flow: &Flow, number: Option<u64>, eof: bool, output: &mut impl Sink) -> io::Result<()> {
        // An incomplete request can survive a TCP gap. It must not
        // delay logging completed responses to subsequent requests.
        for tx in &mut self.transactions {
            if number.is_some() && tx.incomplete_error() { continue }
            if !eof && !tx.complete(1) && !flow.complete_at_depth([tx.complete(0), false]) { continue }
            if !tx.logged {
                if tx.bits.log_enabled() && flow.log_tx(crate::app_proto::App::Pgsql, tx.tx_id - 1) {
                    output.pgsql(Event { flow, tx, number, rule: None, reverse: false, payload: &[] })?;
                } else if tx.tx_id == self.tx_id && output.transaction_logs().pgsql {
                    self.final_inspection.hold_log();
                }
                tx.logged = true;
            }
        }
        Ok(())
    }
}

// A final passive ACK delivers peer EOF after the client's stream
// frame. If the server never spoke, wait for a synthetic EOF instead.
pub(crate) fn response_eof(flow: &mut Flow, number: u64, output: &mut impl Sink) -> io::Result<()> {
    if let Some(mut state) = flow.pgsql.take() {
        // The closing ACK cannot finish an incomplete response whose
        // tail never reached the stream. The worker will log it at EOF.
        let incomplete = flow.progress[1].has_discarded_data() &&
            flow.streams[1].as_ref().is_some_and(|s| !s.pending().is_empty());
        if state.identified[1] && !incomplete { state.log(flow, Some(number), true, output)?; }
        flow.pgsql = Some(state);
    }
    Ok(())
}

pub fn packet(flow: &mut Flow, input: crate::driver::MessagePacket, settings: Settings,
              replay: &Replay, rules: &[Rule], counts: &mut Stats, output: &mut impl Sink) -> io::Result<bool> {
    let crate::driver::MessagePacket { packet, reverse, .. } = input;
    let mut blocked = false;
    let mut state = flow.pgsql.take().unwrap_or_else(|| {
        Box::new(PgsqlState { firewall: input.firewall.is_some(), ..PgsqlState::new(settings) })
    });
    let dir = usize::from(reverse);
    state.guess_tx = replay.guess_tx;
    // Either side can log the final transaction. It stays available for
    // packet alerts until both directional inspection IDs have advanced.
    if state.retired.as_ref().is_some_and(|tx| tx.tx_id != state.tx_id ||
            flow.inspected_transaction(crate::app_proto::App::Pgsql, tx.tx_id)) {
        state.retired = None;
    }
    if !state.stopped && (!settings.detect_only || !state.detected) {
        let stream = flow.streams[dir].get_or_insert_with(|| Box::new(replay.budget.stream()));
        stream.observe("pgsql", replay, rules);
        if state.detected { stream.parser_depth(settings.depth); }
        stream.accept(packet);
        // The parser starts on the first successful probe, but the
        // peer still has its own protocol detection notification.
        if !state.identified[dir] && PgsqlState::probe(dir, stream.pending()) {
            state.identified[dir] = true;
            if !state.detected {
                state.detected = true;
                stream.parser_depth(settings.depth);
                if settings.detect_only {
                    counts.pgsql_flows += 1;
                    flow.streams = [None, None];
                } else {
                    flow.detection.defer_counter(crate::app_proto::App::Pgsql);
                }
            }
        }
    }
    if state.detected && !settings.detect_only && !state.stopped {
        let side = if replay.inline { dir } else { 1 - dir };
        let ack = if replay.inline {
            flow.streams[side].as_ref().and_then(|s| s.inline_edge(flow.progress[1-side].last_ack()))
        } else { Some(u32::from_be_bytes(packet.header[8..12].try_into().unwrap())) };
        let capture = rules.iter().any(|r| r.header.pgsql && r.pgsql_payload());
        let before = state.tx_id;
        let delivered = state.replay(flow, side, ack, capture,
            if replay.inline { replay.chunk[side] } else { 65535 });
        // Terminate and CancelRequest have no response. Both halves
        // complete together, but only this packet's direction has seen
        // the new transaction. In passive mode the next packet from
        // the sender inspects the data that its peer acknowledged.
        if state.tx_id > before {
            // A cancel connection carries a single request. The peer
            // closes without a reply, so there is no second probe to
            // publish the deferred application flow counter.
            if state.state_progress == PgsqlStateProgress::CancelRequestReceived {
                flow.detection.count_pending(counts);
            }
            state.final_inspection = if matches!(state.state_progress,
                    PgsqlStateProgress::ConnectionTerminated | PgsqlStateProgress::CancelRequestReceived) {
                if state.firewall { crate::rules::FinalInspection::peer(dir) }
                else { crate::rules::FinalInspection::complete(rules.into(), flow.ports[1], dir) }
            } else { Default::default() };
        } else if !replay.inline || !packet.payload.is_empty() || packet.header[13] & 4 != 0 {
            state.final_inspection.inspect(dir);
        }
        // Inline inspection includes overlap only when new bytes arrive.
        let saved = if replay.inline && !delivered {
            Some(std::mem::take(&mut state.pending[dir]))
        } else { None };
        let updated = !replay.inline || delivered || state.firewall && packet.header[13] & 4 != 0;
        let upgrading = state.state_progress == PgsqlStateProgress::Finished;
        if let Some((fw, _, wire)) = input.firewall.filter(|_| !upgrading && updated && !state.transactions.is_empty()) {
            flow.pgsql = Some(state);
            blocked = fw.filter_message(flow, packet, reverse, (replay, wire), counts, output)?;
            state = flow.pgsql.take().unwrap();
            state.pending_policy = flow.firewall.skip_app;
            let messages = state.transactions.iter()
                .filter(|tx| !tx.hook_done[dir] && !tx.incomplete_error())
                .map(crate::firewall::Message::Pgsql);
            blocked = blocked || fw.messages(flow, packet, reverse, messages, counts, output)?;
        }
        let rules = if blocked { &[][..] } else { rules };
        if upgrading {
            // The next parser will own the deferred counter slot.
            flow.detection.count_pending(counts);
            flow.pgsql_tls = true;
            if let Some((fw, _, _)) = input.firewall {
                // The SSL negotiation is logged by the first flush,
                // before the response hooks on the second flush.
                for side in [1 - dir, dir] {
                    let messages = state.transactions.iter()
                        .filter(|tx| !tx.hook_done[side] && !tx.incomplete_error())
                        .map(crate::firewall::Message::Pgsql);
                    fw.change_packet(flow, input, side != dir, messages, counts, output)?;
                    if side != dir {
                        state.log(flow, None, true, output)?;
                        output.complete_packet()?;
                    }
                }
            }
            state.inspect(flow, dir, None, rules, counts, output)?;
            flow.transactions = 0;
            return Ok(blocked);
        }
        state.inspect(flow, dir, Some((counts.packets, updated)), rules, counts, output)?;
        if let Some(saved) = saved { state.pending[dir] = saved; }
        if !replay.inline { state.pending[dir].clear(); }
    }
    flow.pgsql = Some(state);
    Ok(blocked)
}

pub(crate) fn drain(flow: &mut Flow, counts: &mut Stats) {
    if let Some(mut state) = flow.pgsql.take().filter(|s| s.detected) {
        for dir in 0..2 {
            state.pending[dir].clear();
            state.replay(flow, dir, None, false, 0);
        }
        counts.pgsql_tx += state.tx_id.saturating_sub(flow.transactions);
        flow.transactions = state.tx_id;
        flow.pgsql = Some(state);
    }
}

pub fn finish(flow: &mut Flow, rules: &[Rule], counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
    if flow.firewall.blocked { return Ok(()) }
    if let Some(mut state) = flow.pgsql.take() {
        if state.pending_terminal(0) && rules.iter().any(|r| r.header.pgsql && r.tests_absence()) {
            state.inspect(flow, 0, None, rules, counts, output)?;
        }
        state.inspect(flow, 1, None, rules, counts, output)?;
        flow.pgsql = Some(state);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> PgsqlState {
        PgsqlState::new(Settings { max_tx: 4, max_responses: 21, depth: 0, detect_only: false })
    }

    #[test]
    fn bounded_response_list_and_one_event() {
        let mut state = state();
        let query = b"Q\x00\x00\x00\x0dselect 1\x00";
        state.feed(0, query);
        for _ in 0..30 { state.feed(1, b"C\x00\x00\x00\x07OK\x00"); }
        let tx = &state.transactions[0];
        assert_eq!(tx.responses.len(), 21);
        assert_eq!(tx.events, ["too_many_responses"]);
    }

    #[test]
    fn default_configuration_disables_parser() {
        assert!(Settings::load(&BTreeMap::new()).unwrap().is_none());
        let config = BTreeMap::from([
            ("app-layer.protocols.pgsql.enabled".into(), "yes".into()),
            ("app-layer.protocols.pgsql.max-responses".into(), "20".into()),
        ]);
        assert_eq!(Settings::load(&config).unwrap().unwrap().max_responses, 64);
    }

    #[test]
    fn transport_registration_overrides_default_mode() {
        let mut config = BTreeMap::from([
            ("app-layer.protocols.pgsql.tcp.enabled".into(), "detection-only".into()),
            ("app-layer.protocols.pgsql.detection-ports.dp".into(), "[15432,15433]".into()),
        ]);
        assert!(Settings::load(&config).unwrap().unwrap().detect_only);
        config.insert("app-layer.protocols.pgsql.enabled".into(), "yes".into());
        config.insert("app-layer.protocols.pgsql.tcp.enabled".into(), "no".into());
        assert!(Settings::load(&config).unwrap().is_none());
    }

    #[test]
    fn flush_preserves_query_state_and_selects_a_transaction() {
        let mut state = state();
        let requests = b"Q\x00\x00\x00\x0dselect 1\x00H\x00\x00\x00\x04";
        assert_eq!(state.feed(0, requests), requests.len());
        assert_eq!(state.state_progress, PgsqlStateProgress::SimpleQueryReceived);
        assert_eq!(state.transactions.len(), 2);
        assert_eq!(state.transactions[0].requests.len(), 1);
        assert!(state.transactions[1].requests.is_empty());
    }

    #[test]
    fn unknown_state_without_transaction() {
        let mut state = state();
        state.state_progress = PgsqlStateProgress::UnknownState;
        assert!(state.find_or_create_tx().is_none());
    }

    const SSL: &[u8] = b"\x00\x00\x00\x08\x04\xd2\x16\x2f";

    #[test]
    fn test_response_probe() {
        /* Authentication Request MD5 password salt value f211a3ed */
        let buf: &[u8] = &[
            0x52, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x05, 0xf2, 0x11, 0xa3, 0xed,
        ];
        assert!(PgsqlState::probe(1, buf));

        /* R  8 -- Authentication Cleartext */
        let buf: &[u8] = &[0x52, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x03];
        assert!(PgsqlState::probe(1, buf));

        let buf: &[u8] = &[
            /* R */ 0x52, /* 54 */ 0x00, 0x00, 0x00, 0x36, /* 12 */ 0x00, 0x00,
            0x00, 0x0c, /* signature */ 0x76, 0x3d, 0x64, 0x31, 0x50, 0x58, 0x61, 0x38, 0x54,
            0x4b, 0x46, 0x50, 0x5a, 0x72, 0x52, 0x33, 0x4d, 0x42, 0x52, 0x6a, 0x4c, 0x79, 0x33,
            0x2b, 0x4a, 0x36, 0x79, 0x78, 0x72, 0x66, 0x77, 0x2f, 0x7a, 0x7a, 0x70, 0x38, 0x59,
            0x54, 0x39, 0x65, 0x78, 0x56, 0x37, 0x73, 0x38, 0x3d,
        ];
        assert!(PgsqlState::probe(1, buf));

        /* S   26 -- parameter status application_name psql*/
        let buf: &[u8] = &[
            0x53, 0x00, 0x00, 0x00, 0x1a, 0x61, 0x70, 0x70, 0x6c, 0x69, 0x63, 0x61, 0x74, 0x69,
            0x6f, 0x6e, 0x5f, 0x6e, 0x61, 0x6d, 0x65, 0x00, 0x70, 0x73, 0x71, 0x6c, 0x00,
        ];
        assert!(PgsqlState::probe(1, buf));
    }

    #[test]
    fn test_request_events() {
        let mut pg = state();
        assert_eq!(pg.feed(0, SSL), SSL.len());
        assert_eq!(pg.state_progress, PgsqlStateProgress::SSLRequestReceived);
    }

    #[test]
    fn test_request_gap_resync() {
        let mut pg = state();
        pg.gap[0] = true;
        assert_eq!(pg.feed(0, SSL), SSL.len());
        assert!(!pg.gap[0]);
        assert_eq!(pg.state_progress, PgsqlStateProgress::SSLRequestReceived);
    }

    #[test]
    fn test_request_gap_no_resync() {
        for chunk in [&SSL[..3], b"ECT * FROM secrets;"] {
            let mut pg = state();
            pg.gap[0] = true;
            assert_eq!(pg.feed(0, chunk), chunk.len());
            assert!(pg.gap[0]);
            assert_eq!(pg.state_progress, PgsqlStateProgress::IdleState);
            assert!(pg.transactions.is_empty());
        }
        // With no gap, keep the prefix for the next reassembly attempt.
        assert_eq!(state().feed(0, &SSL[..3]), 0);
    }

    #[test]
    fn test_incomplete_request() {
        let mut pg = state();
        for n in 0..=2 {
            assert_eq!(pg.feed(0, &SSL[..n]), 0);
            assert!(pg.transactions.is_empty());
        }
        assert_eq!(pg.feed(0, SSL), SSL.len());
        assert_eq!(pg.transactions.len(), 1);
    }

    #[test]
    fn test_find_or_create_tx() {
        let mut pg = state();
        pg.state_progress = PgsqlStateProgress::UnknownState;
        assert!(pg.find_or_create_tx().is_none());
        pg.state_progress = PgsqlStateProgress::IdleState;
        assert!(pg.find_or_create_tx().is_some());
        pg.state_progress = PgsqlStateProgress::SSLRejectedReceived;
        assert_eq!(pg.find_or_create_tx().unwrap().tx_id, 1);
    }

    #[test]
    fn test_row_cnt() {
        let mut pg = state();
        let query = b"Q\x00\x00\x00\x0dselect 1\x00";
        assert_eq!(pg.feed(0, query), query.len());
        assert_eq!(pg.transactions[0].data_row_cnt, 0);
        let row = b"D\x00\x00\x00\x0b\x00\x01\x00\x00\x00\x011";
        assert_eq!(pg.feed(1, row), row.len());
        assert_eq!(pg.transactions[0].data_row_cnt, 1);
    }

    #[test]
    fn partial_and_complete_query() {
        let mut state = state();
        let query = b"Q\x00\x00\x00\x0dselect 1\x00";
        assert_eq!(state.feed(0, &query[..8]), 0);
        assert_eq!(state.feed(0, query), query.len());
        assert_eq!(state.transactions.len(), 1);
        assert_eq!(state.transactions[0].query(), Some(b"select 1".as_slice()));
    }
}
