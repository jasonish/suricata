//! POP3 commands and responses. Keep pending requests in wire order and
//! withhold multiline responses until their terminating dot line arrives.
use crate::{driver::{MessagePacket, Replay, Sink, Stats}, flow::Flow, rules::{Action, Rule}};
use anyhow::Result;
use sawp::{parser::Direction, probe::{Probe, Status as ProbeStatus}};
use sawp_pop3::{Command, ErrorFlag, Flag, Flags, Response, Status, POP3};
use serde_json::{json, Value};
use std::{collections::BTreeMap, io};

const PARSER: POP3 = POP3 {};

#[derive(Clone)]
pub struct Settings {
    ports: crate::app_proto::Probe,
    limit: usize,
    depth: Option<usize>,
}

impl Settings {
    pub fn load(config: &BTreeMap<String, String>) -> Result<Self> {
        let ports = crate::app_proto::Probe::load(config, "pop3", "tcp", "110")?;
        let (depth, limit) = if crate::config::transports(config, "pop3")?[1].enabled() {
            let depth = crate::config::size::parser_depth(config, "pop3")?;
            let limit = crate::config::protocols::max_transactions(config, "pop3", 256)?;
            (depth, limit)
        } else { (None, 256) };
        Ok(Self { ports, limit, depth })
    }

    pub fn accepts(&self, flow: &Flow) -> bool { self.ports.accepts(flow) }

    pub fn detect(&self, flow: &Flow, data: &[u8], reverse: bool) -> bool {
        flow.pop3.is_some() || (self.accepts(flow) && data.len() >= 5 &&
            PARSER.probe(data, direction(reverse)) == ProbeStatus::Recognized)
    }
}

fn direction(reverse: bool) -> Direction {
    if reverse { Direction::ToClient } else { Direction::ToServer }
}

const EVENTS: [&str; 5] = [
    "too_many_transactions", "request_too_long", "incorrect_argument_count", "unknown_command", "response_too_long",
];

pub fn event(name: &str) -> Option<&'static str> {
    EVENTS.into_iter().find(|&s| s == name)
}

#[derive(Default)]
pub struct Transaction {
    pub id: u64,
    request: Option<Command>,
    response: Option<Response>,
    pub events: Vec<&'static str>,
    complete: bool,
    logged: bool,
    hook_progress: [u8; 2],
    pub(crate) policy: crate::firewall::MessageStatus,
    bits: crate::hooks::Bits,
}

impl Transaction {
    fn log(&mut self, flow: &Flow, number: Option<u64>, reverse: bool, output: &mut impl Sink) -> io::Result<()> {
        if !self.logged {
            if self.bits.log_enabled() && flow.log_tx(crate::app_proto::App::Pop3, self.id) {
                output.pop3(Event { flow, number, reverse, tx: self, rule: None })?;
            }
            self.logged = true;
        }
        Ok(())
    }

    pub(crate) fn ready(&self, dir: usize) -> bool {
        self.complete || if dir == 1 { self.response.is_some() } else { self.request.is_some() }
    }

    fn errors(&mut self, flags: Flags<ErrorFlag>) {
        for flag in ErrorFlag::ITEMS.iter().filter(|&&f| flags.contains(f)) {
            self.events.push(match flag {
                ErrorFlag::CommandTooLong => EVENTS[1],
                ErrorFlag::IncorrectArgumentNum => EVENTS[2],
                ErrorFlag::UnknownKeyword => EVENTS[3],
                ErrorFlag::ResponseTooLong => EVENTS[4],
            });
        }
    }

    pub fn metadata(&self) -> Value {
        let strings = |v: &[Vec<u8>]| v.iter().map(|s| crate::eve::text(s)).collect::<Vec<_>>();
        let mut value = json!({});
        if let Some(command) = &self.request {
            value["request"] = json!({"command":command.keyword.to_string(),"args":strings(&command.args)});
        }
        if let Some(response) = &self.response {
            value["response"] = json!({"success":response.status == Status::OK, "status":response.status.to_str(),
                "header":crate::eve::text(&response.header), "data":strings(&response.data)});
        }
        value
    }
}

#[path = "../rust/src/pop3/native.rs"]
#[allow(clippy::module_inception)]
mod pop3;
pub use pop3::POP3State as State;

#[derive(Default, PartialEq)]
enum PolicyInspection {
    #[default]
    Disabled,
    Paired,
    Unpaired,
    Skipped,
}

impl State {
    pub(crate) fn guess(&self, id: u64) -> Option<&Transaction> {
        self.retired.as_deref().filter(|tx| tx.id == id)
            .or_else(|| self.queue.iter().chain(self.hook_queue.iter().flatten()).find(|tx| tx.id == id))
    }

    pub(crate) fn inspected(&self, dir: usize) -> (u64, bool) {
        let pending = self.queue.iter().find(|tx| !tx.complete &&
            if dir == 0 { tx.request.is_none() } else { tx.response.is_none() });
        (pending.map_or(self.next, |tx| tx.id), self.delivery.active)
    }

    pub(crate) fn unfinished(&self) -> bool {
        self.inspection == PolicyInspection::Skipped || self.queue.iter().any(|tx| !tx.complete)
    }

    fn inspect_hooks(&mut self, flow: &mut Flow, number: Option<u64>, reverse: bool, rules: &[Rule],
                     counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
        let delivery = if number.is_none() { crate::hooks::Delivery::EOF } else { self.delivery };
        if !delivery.active { return Ok(()) }
        let dir = usize::from(reverse);
        let ready = |tx: &Transaction| tx.ready(dir);
        // A request exposes its pending response hook immediately. Completed
        // replies remain inspectable on the next packet from the server.
        let mut matches = Vec::new();
        for tx in self.hook_queue[dir].iter().chain(&self.queue) {
            let progress = usize::from(ready(tx));
            if tx.hook_progress[dir] > progress as u8 { continue }
            for rule in rules.iter().filter(|r| r.header.pop3 && r.hook().is_some_and(|p| p <= progress)) {
                if rule.matches_pop3(flow, tx, reverse) && rule.stage_transaction(flow, reverse, &tx.bits) {
                    matches.push((rule, tx));
                }
            }
        }
        matches.sort_unstable_by_key(|(rule, tx)| (rule.rank, std::cmp::Reverse(tx.id)));
        for (rule, tx) in matches {
            if rule.deliver_transaction(flow, reverse, counts, tx.id as usize) {
                output.pop3(Event { flow, number, reverse, tx, rule: Some(rule) })?;
            }
        }
        for tx in &mut self.queue {
            if ready(tx) || delivery.cleanup { tx.hook_progress[dir] = 1 + u8::from(ready(tx)); }
        }
        self.hook_queue[dir].clear();
        Ok(())
    }

    fn account(&self, transactions: &mut u64, counts: &mut Stats) {
        // A failed parser call can still leave transactions for the
        // logger. Only successful calls contribute to the tx counter.
        if !self.stopped { counts.pop3_tx += self.next - *transactions; }
        *transactions = self.next;
    }

    fn inspect(&mut self, flow: &mut Flow, number: Option<u64>, reverse: bool, rules: &[Rule],
               counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
        self.account(&mut flow.transactions, counts);
        let hooks = self.inspection != PolicyInspection::Disabled ||
            rules.iter().any(|r| r.header.pop3 && r.hook().is_some());
        if hooks {
            self.inspect_hooks(flow, number, reverse, rules, counts, output)?;
            if number.is_none() { self.inspect_hooks(flow, number, !reverse, rules, counts, output)?; }
        }
        if self.retired.as_ref().is_some_and(|tx| tx.id + 1 < self.next) { self.retired = None; }
        // A fatal error closes both directions on the current packet.
        while self.queue.front().is_some_and(|tx| tx.complete || self.stopped || number.is_none() ||
                flow.complete_at_depth([tx.ready(0), tx.ready(1)])) {
            let mut tx = self.queue.pop_front().unwrap();
            // Missing directional inspection can prevent transaction
            // cleanup. Preserve the parser cursor without retaining data.
            if matches!(self.inspection, PolicyInspection::Unpaired | PolicyInspection::Skipped) &&
                    tx.response.is_none() && tx.request.as_ref().is_some_and(|c| c.keyword == sawp_pop3::Keyword::RETR) {
                self.retained_retr = true;
            }
            for rule in rules.iter().filter(|r| r.header.pop3 && r.hook().is_none()) {
                if !rule.matches_pop3(flow, &tx, reverse) { continue }
                if rule.scoped_alert(flow, reverse, counts, tx.id as usize, &tx.bits) {
                    output.pop3(Event { flow, number, reverse, tx: &tx, rule: Some(rule) })?;
                }
                if flow.action == Some(Action::Pass) { break }
            }
            for name in &tx.events {
                output.anomaly(flow, number, reverse, "pop3", name, tx.id as usize)?;
            }
            tx.log(flow, number, reverse, output)?;
            let other = usize::from(!reverse);
            if hooks && number.is_some() && tx.hook_progress[other] < 2 &&
                    self.hook_queue[other].len() <= self.limit {
                self.hook_queue[other].push_back(tx);
            } else if self.guess_tx && tx.id + 1 == self.next {
                self.retired = Some(Box::new(tx));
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
    pub tx: &'a Transaction,
    pub rule: Option<&'a Rule>,
}

#[allow(clippy::too_many_arguments)]
pub fn packet(flow: &mut Flow, input: MessagePacket, settings: &Settings,
              replay: &Replay, rules: &[Rule], counts: &mut Stats, output: &mut impl Sink) -> io::Result<bool> {
    let MessagePacket { packet, reverse, .. } = input;
    let mut blocked = false;
    let first = flow.pop3.is_none();
    let mut state = flow.pop3.take().unwrap_or_else(|| {
        if settings.ports.parse {
            flow.detection.defer_counter(crate::app_proto::App::Pop3);
        } else {
            counts.pop3_flows += 1;
        }
        let mut state = State::new();
        state.limit = settings.limit;
        state.guess_tx = replay.guess_tx;
        Box::new(state)
    });
    if !settings.ports.parse {
        flow.finish_probe();
        state.stopped = true;
    }
    let dir = usize::from(reverse);
    if !state.stopped {
        let stream = flow.streams[dir].get_or_insert_with(|| Box::new(replay.budget.stream()));
        if let Some(depth) = settings.depth.filter(|_| !first) { stream.parser_depth(depth); }
        stream.observe("pop3", replay, rules);
        let mut parsed = None;
        if !crate::stream::application(flow, packet, reverse, replay, |dir, _, data| {
            parsed = Some(dir);
            state.feed(dir, data, settings.limit)
        }) {
            let side = usize::from(!reverse);
            let ack = u32::from_be_bytes(packet.header[8..12].try_into().unwrap());
            if let Some(stream) = &mut flow.streams[side] {
                while !state.stopped && stream.resume_line_gap(ack).is_some() {
                    flow.gap_count[side] += 1;
                    state.gap(side);
                    stream.feed(Some(ack), |data| state.feed(side, data, settings.limit));
                }
            }
        }
        if let Some(stream) = &mut flow.streams[dir] {
            if let Some(depth) = settings.depth.filter(|_| first) { stream.parser_depth(depth); }
            // A truncated multiline response must not be parsed as
            // the next command's reply on a later ACK.
            if stream.at_depth() { stream.stop(); }
        }
        // Authentication challenges and continuation bytes do not
        // trigger raw inspection until the command or response completes.
        let response = std::mem::take(&mut state.raw_ready);
        if response || state.next != flow.transactions {
            flow.trigger_raw(usize::from(if replay.inline { reverse } else { !reverse }));
        }
        state.delivery = state.updates.packet(usize::from(reverse), parsed);
        if state.stopped {
            counts.pop3_errors += 1;
            flow.parser_failure(counts, "pop3");
        }
    }
    if let Some((fw, _, wire)) = input.firewall.filter(|_| !state.tls && state.delivery.active &&
            (!state.queue.is_empty() || !state.hook_queue[dir].is_empty())) {
        flow.pop3 = Some(state);
        blocked = fw.filter_message(flow, packet, reverse, (replay, wire), counts, output)?;
        state = flow.pop3.take().unwrap();
        let messages = state.hook_queue[dir].iter().chain(&state.queue)
            .filter(|tx| tx.hook_progress[dir] <= u8::from(tx.ready(dir)))
            .map(crate::firewall::Message::Pop3);
        blocked = blocked || fw.messages(flow, packet, reverse, messages, counts, output)?;
        state.inspection = if flow.firewall.skip_app {
            state.delivery.active = false;
            PolicyInspection::Skipped
        } else if fw.message_groups(flow, crate::app_proto::App::Pop3).contains(&false) {
            PolicyInspection::Unpaired
        } else { PolicyInspection::Paired };
    }
    let rules = if blocked { &[][..] } else { rules };
    if state.tls {
        flow.detection.count_pending(counts);
        flow.pop3_tls = true;
        if let Some((fw, _, _)) = input.firewall {
            for side in [1 - dir, dir] {
                let messages = state.hook_queue[side].iter().chain(&state.queue)
                    .filter(|tx| tx.hook_progress[side] <= u8::from(tx.ready(side)))
                    .map(crate::firewall::Message::Pop3);
                fw.change_packet(flow, input, side != dir, messages, counts, output)?;
                if side != dir {
                    for tx in &mut state.queue { tx.log(flow, None, reverse, output)?; }
                    output.complete_packet()?;
                }
            }
        }
        state.inspect(flow, None, reverse, rules, counts, output)?;
        flow.transactions = 0;
    } else {
        state.inspect(flow, Some(counts.packets), reverse, rules, counts, output)?;
        flow.pop3 = Some(state);
    }
    Ok(blocked)
}

pub(crate) fn drain(flow: &mut Flow, dir: usize, counts: &mut Stats) {
    if let (Some(state), Some(stream)) = (&mut flow.pop3, &mut flow.streams[dir]) {
        if state.stopped { return }
        let limit = state.limit;
        stream.feed_record(flow.raw.as_deref(), dir, None, |data| state.feed(dir, data, limit));
        state.account(&mut flow.transactions, counts);
    }
}

pub fn finish(flow: &mut Flow, rules: &[Rule], counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
    if flow.firewall.blocked { return Ok(()) }
    if let Some(mut state) = flow.pop3.take() {
        if !state.stopped {
            let limit = state.limit;
            crate::stream::finish_application(flow, |side, _, data| state.feed(side, data, limit));
        }
        state.inspect(flow, None, false, rules, counts, output)?;
        flow.pop3 = Some(state);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_delivery_retains_transaction_ids_without_counting_new_requests() {
        let mut state = State::default();
        let mut counts = Stats::default();
        let mut transactions = 0;
        state.feed(0, b"NOOP\r\n", 1);
        state.account(&mut transactions, &mut counts);
        assert_eq!((transactions, counts.pop3_tx), (1, 1));
        state.feed(0, b"NOOP\r\nNOOP\r\n", 1);
        assert!(state.stopped);
        state.account(&mut transactions, &mut counts);
        assert_eq!((transactions, counts.pop3_tx), (2, 1));
    }

    #[test]
    fn pipelined_multiline_and_error() {
        let mut state = State::default();
        assert_eq!(state.feed(0, b"LIST\r\nUIDL 1\r\n", 8), 14);
        let reply = b"+OK list\r\n1 10\r\n.\r\n-ERR no entry\r\n";
        for n in 0..19 {
            assert_eq!(state.feed(1, &reply[..n], 8), 0);
        }
        assert_eq!(state.feed(1, reply, 8), reply.len());
        assert_eq!(state.queue[0].metadata()["response"]["data"], json!(["1 10"]));
        assert_eq!(state.queue[1].metadata()["response"]["success"], false);
    }

    #[test]
    fn upgrade_stops_at_response_boundary() {
        let mut state = State::default();
        state.feed(0, b"STLS\r\n", 8);
        assert_eq!(state.feed(1, b"+OK ready\r\n\x16\x03\x01", 8), 11);
        assert!(state.tls);
        assert!(state.queue[0].complete);
    }

    #[test]
    fn split_retr_body_and_terminator() {
        let mut state = State::default();
        state.feed(0, b"RETR 1\r\n", 8);
        let first = b"+OK 6 octets\r\ntest";
        assert_eq!(state.feed(1, first, 8), first.len());
        assert_eq!(state.feed(1, b"\r\n.\r", 8), 2);
        assert_eq!(state.feed(1, b".\r\n", 8), 3);
        assert!(state.queue[0].complete);
        assert!(state.queue[0].response.is_none());
    }
}
