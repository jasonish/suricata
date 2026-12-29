//! Length-prefixed request/reply example. The wire parser is shared
//! with the legacy template, while the native engine owns transaction
//! lifetimes, stream delivery, inspection and output.
#[path = "../rust/src/applayertemplate/parser.rs"]
mod parser;

use crate::app_proto::Probe;
use crate::driver::{Replay, Sink, Stats};
use crate::flow::Flow;
use crate::rules::Rule;
use std::collections::BTreeMap;
use std::io;

use std::sync::Arc;
use suricata_plugin::protocol::Protocol;

const REGISTERED: &str = "engine.protocol.";

pub struct Registration {
    pub name: Arc<str>,
    pub id: u16,
    pub parser: Protocol,
    probe: Probe,
    limit: usize,
}

type Diagnostics = Arc<BTreeMap<String, String>>;

#[derive(Clone, Default)]
pub struct Settings {
    probe: Probe,
    diagnostics: Option<Diagnostics>,
    limit: usize,
    pub extensions: Vec<Arc<Registration>>,
}

pub fn registered(vars: &BTreeMap<String, String>, name: &str) -> Option<u16> {
    vars.get(&format!("{REGISTERED}{name}"))?.parse().ok()
}

pub fn names(config: &BTreeMap<String, String>) -> impl Iterator<Item = &str> {
    config.keys().filter_map(|key| key.strip_prefix(REGISTERED))
}

// Only modules loaded by this run can register protocol IDs. A YAML value
// or command-line override cannot create an inspection buffer on its own.
pub fn register(modules: &[suricata_plugin::Module], config: &mut BTreeMap<String, String>)
        -> anyhow::Result<Vec<Arc<Registration>>> {
    let mut extensions = Vec::new();
    config.retain(|key, _| !key.starts_with(REGISTERED));
    for parser in modules.iter().filter_map(|m| m.protocol.as_ref()) {
        let name = &parser.name;
        let key = format!("app-layer.protocols.{name}");
        let probe = Probe::load(config, name, "tcp", &parser.port.to_string())?;
        if !probe.enabled() { continue }
        let limit = config.get(&format!("{key}.max-tx")).map_or(Ok(256), |v| v.parse::<usize>())?;
        let id = u16::try_from(extensions.len())?;
        anyhow::ensure!(!crate::inventory::reserved(name) &&
            config.insert(format!("{REGISTERED}{name}"), id.to_string()).is_none(),
            "conflicting plugin protocol {name}");
        extensions.push(Arc::new(Registration { name: name.clone(), id, parser: parser.clone(), probe, limit }));
    }
    Ok(extensions)
}

impl Settings {
    pub fn load(config: &BTreeMap<String, String>) -> anyhow::Result<Self> {
        if !config.contains_key("app-layer.protocols.template.enabled") { return Ok(Self::default()) }
        if !crate::config::transports(config, "template")?[1].enabled() {
            crate::rules::log_load(config, "Notice: template: Protocol detector and parser disabled for TEMPLATE.")?;
            return Ok(Self::default())
        }
        let probe = Probe::load(config, "template", "tcp", "7000")?;
        let limit = crate::config::protocols::max_transactions(config, "template", 256)?;
        crate::rules::log_load(config, "Notice: template: Rust template parser registered.")?;
        let diagnostics = Some(Arc::new(crate::logging::settings(config)));
        Ok(Self { probe, limit, diagnostics, extensions: Vec::new() })
    }

    pub fn interested(&self, flow: &Flow, bytes: &[u8]) -> bool {
        (self.probe.accepts(flow) && bytes.first().is_some_and(u8::is_ascii_digit)) ||
            self.extensions.iter().any(|ext| ext.probe.accepts(flow))
    }

    pub fn select(&self, flow: &Flow, bytes: &[u8]) -> Option<Selection> {
        if let Some(state) = &flow.template {
            return Some(Selection(state.extension.clone()));
        }
        for ext in &self.extensions {
            if ext.probe.accepts(flow) && ext.parser.probe(bytes) {
                return Some(Selection(Some(ext.clone())));
            }
        }
        (self.probe.accepts(flow) && probe(bytes)).then_some(Selection(None))
    }
}

pub struct Selection(Option<Arc<Registration>>);

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Counters {
    pub flows: u64,
    pub tx: u64,
    pub errors: u64,
}

pub fn probe(bytes: &[u8]) -> bool {
    parser::probe(bytes).is_ok()
}

#[path = "../rust/src/applayertemplate/native.rs"]
mod state;
pub use state::{TemplateState as State, Transaction};

#[derive(Clone, Copy)]
pub struct Event<'a> {
    pub flow: &'a Flow,
    pub tx: &'a Transaction,
    pub name: &'a str,
    pub number: Option<u64>,
    pub reverse: bool,
    pub rule: Option<&'a Rule>,
}

impl Transaction {
    pub(crate) fn matches(&self, flow: &Flow, reverse: bool, rule: &Rule) -> bool {
        let data = if reverse { self.response.as_deref().unwrap_or_default() } else { &self.request };
        rule.matches_template("template", flow, reverse, self.over_limit, data.as_bytes())
    }

    pub(crate) fn metadata(&self) -> serde_json::Value {
        let mut value = serde_json::json!({"request":self.request});
        if let Some(reply) = &self.response { value["response"] = serde_json::json!(reply); }
        value
    }
}

impl State {
    pub(crate) fn guess(&self, id: u64) -> Option<&Transaction> {
        self.retired.as_deref().filter(|tx| tx.id == id)
            .or_else(|| self.pending.iter().find(|tx| tx.id == id))
    }

    pub(crate) fn inspected(&self) -> u64 {
        self.pending.iter().find(|tx| tx.response.is_none()).map_or(self.next, |tx| tx.id)
    }

    pub fn name(&self) -> &str {
        self.extension.as_ref().map_or("template", |ext| &ext.name)
    }

    pub fn registration(&self) -> Option<&Registration> { self.extension.as_deref() }

    fn counters<'a>(&self, stats: &'a mut Stats) -> &'a mut Counters {
        let name = self.extension.as_ref().map_or_else(|| Arc::from("template"), |ext| ext.name.clone());
        stats.message_protocols.entry(name).or_default()
    }

    fn deliver(&mut self, flow: &mut Flow, dir: usize, ack: Option<u32>, counts: &mut Stats) {
        let Some(stream) = &mut flow.streams[dir] else { return };
        if self.stopped { return }
        let before = flow.transactions;
        loop {
            stream.feed(ack, |b| { self.parsed = Some(dir); self.feed(dir, b) });
            if self.stopped || ack.and_then(|n| stream.resume_line_gap(n)).is_none() { break }
            self.gaps[dir] = true;
            flow.gap_count[dir] += 1;
            flow.gap[dir] = true;
        }
        flow.transactions = self.next;
        let counters = self.counters(counts);
        // A failed call still owns the transaction for logging and
        // detection. Only successful calls add to the tx counter.
        if self.stopped && self.extension.is_none() {
            counters.errors += 1;
            flow.detection.stop_counter(crate::app_proto::App::Template);
            flow.parser_failure(counts, "template");
        } else {
            counters.tx += flow.transactions - before;
            if self.stopped { counters.errors += 1; }
        }
    }

    fn inspect(&mut self, flow: &mut Flow, packet: Option<(bool, u64)>, rules: &[Rule],
               counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
        if let Some(error) = self.parser_error.take() { return Err(error) }
        let name = self.extension.as_ref().map_or("template", |ext| ext.name.as_ref());
        let number = packet.map(|(_, n)| n);
        // A bare ACK may name a transaction, but only a parser update
        // or stream end makes its next inspection phase eligible.
        if packet.is_some() && !self.active && flow.tcp_state != "closed" { return Ok(()) }
        for tx in &mut self.pending {
            if tx.response.is_none() && !self.stopped {
                if let Some((reverse, _)) = packet {
                    // The request buffer is available before the reply
                    // advances both completion hooks. Never match it twice.
                    for rule in rules {
                        let buffer = !reverse && !tx.request_inspected && rule.hook().is_none();
                        if (buffer || rule.hook() == Some(0)) && rule.matches_template(name, flow, reverse, tx.over_limit,
                                if reverse { &[] } else { tx.request.as_bytes() }) &&
                                rule.scoped_alert(flow, reverse, counts, tx.id as usize, &tx.bits) {
                            output.template(Event { flow, tx, name, reverse, number, rule: Some(rule) })?;
                        }
                    }
                    tx.request_inspected |= !reverse;
                    continue
                }
            }
            for (dir, data) in [Some(tx.request.as_str()), tx.response.as_deref()].into_iter().enumerate() {
                let reverse = dir == 1;
                if tx.inspected[dir] || packet.is_some_and(|(side, _)| side != reverse) { continue }
                tx.inspected[dir] = true;
                let Some(message) = data else { continue };
                for rule in rules {
                    if !reverse && tx.request_inspected && rule.hook().is_none() { continue }
                    if !(tx.response.is_none() && rule.hook() == Some(1)) &&
                            rule.matches_template(name, flow, reverse, tx.over_limit, message.as_bytes()) &&
                            rule.scoped_alert(flow, reverse, counts, tx.id as usize, &tx.bits) {
                        output.template(Event { flow, tx, name, reverse, number, rule: Some(rule) })?;
                    }
                }
            }
            if !tx.logged {
                let reverse = packet.is_some_and(|(side, _)| side);
                if tx.over_limit && self.extension.is_none() {
                    output.anomaly(flow, number, reverse, name, "too_many_transactions", tx.id as usize)?;
                }
                output.template(Event { flow, tx, name, number, reverse, rule: None })?;
                tx.logged = true;
            }
        }
        if self.retired.as_ref().is_some_and(|tx| tx.id + 1 < self.next) { self.retired = None; }
        while self.pending.front().is_some_and(|tx| tx.inspected == [true; 2]) {
            let tx = self.pending.pop_front().unwrap();
            self.retained -= tx.request.len() + tx.response.as_ref().map_or(0, String::len);
            if flow.packet_guess.is_some() && tx.id + 1 == self.next {
                self.retired = Some(Box::new(tx));
            }
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
pub fn packet(flow: &mut Flow, input: crate::driver::MessagePacket, settings: &Settings, selected: Selection, replay: &Replay,
              rules: &[Rule], counts: &mut Stats, output: &mut impl Sink) -> io::Result<bool> {
    let crate::driver::MessagePacket { packet: p, reverse, .. } = input;
    let mut blocked = false;
    let new_flow = flow.template.is_none();
    let mut state = flow.template.take().unwrap_or_else(|| {
        let mut state = State::new();
        state.extension = selected.0;
        if state.extension.is_none() && settings.probe.parse {
            state.diagnostics = settings.diagnostics.clone();
            flow.detection.defer_counter(crate::app_proto::App::Template);
        }
        state.next = flow.transactions;
        state.limit = state.extension.as_ref().map_or(settings.limit, |ext| ext.limit);
        Box::new(state)
    });
    if state.extension.as_ref().map_or(settings.probe.parse, |ext| ext.probe.parse) {
        let dir = usize::from(reverse);
        let stream = flow.streams[dir].get_or_insert_with(|| Box::new(replay.budget.stream()));
        stream.observe("template", replay, rules);
        stream.accept(p);
        if replay.inline || flow.session.asynchronous {
            state.deliver(flow, dir, None, counts);
        } else if p.header[13] & 16 != 0 {
            let ack = u32::from_be_bytes(p.header[8..12].try_into().unwrap());
            state.deliver(flow, 1 - dir, Some(ack), counts);
        }
        state.active = state.updates.packet(dir, state.parsed.take()).active;
        if let Some((fw, _, wire)) = input.firewall.filter(|_| state.extension.is_none() &&
                (state.active || flow.tcp_state == "closed")) {
            flow.template = Some(state);
            blocked = fw.filter_message(flow, p, reverse, (replay, wire), counts, output)?;
            state = flow.template.take().unwrap();
            let messages = state.pending.iter().filter(|tx| !tx.inspected[dir])
                .map(crate::firewall::Message::Template);
            blocked = blocked || fw.messages(flow, p, reverse, messages, counts, output)?;
        }
        let rules = if blocked { &[][..] } else { rules };
        state.inspect(flow, Some((reverse, counts.packets)), rules, counts, output)?;
    } else {
        state.stopped = true;
    }
    if new_flow && !flow.firewall.blocked && (state.extension.is_some() || !settings.probe.parse) {
        state.counters(counts).flows += 1;
    }
    flow.template = Some(state);
    Ok(blocked)
}

pub(crate) fn drain(flow: &mut Flow, dir: usize, counts: &mut Stats) {
    if let Some(mut state) = flow.template.take() {
        state.deliver(flow, dir, None, counts);
        flow.template = Some(state);
    }
}

pub fn finish(flow: &mut Flow, rules: &[Rule], counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
    if flow.firewall.blocked { return Ok(()) }
    if let Some(mut state) = flow.template.take() {
        for dir in 0..2 { state.deliver(flow, dir, None, counts); }
        state.inspect(flow, None, rules, counts, output)?;
        flow.template = Some(state);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_and_pipelined_messages() {
        assert!(probe(b"3:"));
        assert!(!probe(b"1234567890:"));
        let mut state = State::new();
        state.limit = 8;
        assert_eq!(state.feed(0, b"3:one3:t"), 5);
        assert_eq!(state.feed(0, b"3:two"), 5);
        state.feed(1, b"1:A1:B");
        assert_eq!(state.pending[0].response.as_deref(), Some("A"));
        assert_eq!(state.pending[1].response.as_deref(), Some("B"));
        assert_eq!(state.next, 2);
    }
}
