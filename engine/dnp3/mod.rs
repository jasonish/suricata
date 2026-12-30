//! Native adaptation of rust/dnp3/v1 at f14b72fa94. Link, transport,
//! object and EVE logic live here without the C registration and Lua glue.
mod parser;
mod object;
mod objects;
mod object_table;
mod reader;
mod log;
pub(crate) mod lua;

#[derive(Clone, Copy)]
pub struct Limits {
    tx: u64,
    objects: u64,
    points: u64,
}

impl Default for Limits {
    fn default() -> Self { Self { tx: 32, objects: 2048, points: 16384 } }
}

const INDICATORS: [&str; 16] = [
    "no_func_code_support", "object_unknown", "parameter_error", "event_buffer_overflow",
    "already_executing", "config_corrupt", "reserved_2", "reserved_1", "all_stations",
    "class_1_events", "class_2_events", "class_3_events", "need_time", "local_control",
    "device_trouble", "device_restart",
];

use crate::decode::Packet;
use crate::decoder_events::Wire;
use crate::driver::{Replay, Sink, Stats};
use crate::flow::Flow;
use crate::rules::Rule;
use crate::uint::{detect_match_uint, detect_parse_uint_enum, DetectUintData};

mod detect {
    use suricata_derive::{EnumStringU8, EnumStringU16};
    use crate::uint::{detect_parse_uint_bitflags, DetectBitflagModifier, DetectUintData};
    #[cfg(test)]
    use crate::uint::detect_parse_uint_enum;
    pub(super) fn indicators(s: &str) -> Option<DetectUintData<u16>> {
        dnp3_detect_ind_parse(s)
    }

    include!("../../rust/src/dnp3/fields.rs");
}
use anyhow::{ensure, Context, Result};
use parser::Dnp3State;
use std::io;
pub use parser::Dnp3Transaction as Transaction;

#[derive(Clone)]
pub struct Settings {
    pub ports: crate::app_proto::Probe,
    limits: Limits,
}

impl Settings {
    pub fn load(config: &std::collections::BTreeMap<String, String>) -> Result<Option<Self>> {
        // The reference registers the fallback 20000 only in unit-test
        // mode. A production detector requires explicit configured ports.
        let mode = crate::config::transports(config, "dnp3")?[1];
        if !mode.enabled() { return Ok(None) }
        let ports = crate::app_proto::Probe::load(config, "dnp3", "tcp", "")?;
        if !ports.enabled() { return Ok(None) }
        let mut limits = Limits::default();
        if mode == crate::config::ParserMode::Parse {
            // Only the transaction budget accepts zero and signed values.
            // Port registration must succeed before these settings are read.
            limits.tx = crate::config::integer_or(config,
                "app-layer.protocols.dnp3.max-tx", limits.tx as i64)? as u64;
            for (key, value) in [("max-points", &mut limits.points), ("max-objects", &mut limits.objects)] {
                let n = crate::config::integer_or(config,
                    &format!("app-layer.protocols.dnp3.{key}"), *value as i64)?;
                if n > 0 { *value = n as u64; }
            }
        }
        Ok(Some(Self { ports, limits }))
    }

    pub fn detect(&self, flow: &Flow, prefix: &[u8]) -> bool {
        self.ports.accepts(flow) && parser::probe(prefix)
    }
}

pub enum Field {
    Function(DetectUintData<u8>),
    Object(u8, u8),
    Indicators(DetectUintData<u16>),
    Event(String),
}

// StringParseUint8 uses strict base-zero conversion. Leading whitespace
// belongs to the conversion. A trailing separator or suffix is an error.
fn object_number(text: &str) -> Option<u8> {
    if text.len() > 23 { return None }
    let text = text.trim_start_matches(|c: char| c.is_ascii_whitespace());
    let number = text.strip_prefix(['+', '-']).unwrap_or(text);
    let (digits, base) = if let Some(rest) = number.strip_prefix("0x").or_else(|| number.strip_prefix("0X")) {
        (rest, 16)
    } else if number.starts_with('0') {
        (number, 8)
    } else {
        (number, 10)
    };
    if digits.starts_with('+') { return None }
    let value = u8::from_str_radix(digits, base).ok()?;
    (!text.starts_with('-') || value == 0).then_some(value)
}

impl Field {
    pub fn parse(key: &str, value: &str) -> Result<Self> {
        Ok(match key {
            "dnp3_func" => Self::Function(detect_parse_uint_enum::<u8, detect::Dnp3Func>(value)
                .context("invalid DNP3 function")?),
            "dnp3_obj" => {
                let (g, v) = value.split_once(',').context("expected group,variation")?;
                Self::Object(object_number(g).context("invalid DNP3 group")?,
                    object_number(v).context("invalid DNP3 variation")?)
            }
            "dnp3_ind" => Self::Indicators(detect::indicators(value).context("invalid DNP3 indicator")?),
            "app-layer-event" => {
                let name = value.strip_prefix("dnp3.").context("expected DNP3 event")?.to_ascii_uppercase();
                ensure!(matches!(name.as_str(), "FLOODED" | "LEN_TOO_SMALL" | "BAD_LINK_CRC" |
                    "BAD_TRANSPORT_CRC" | "MALFORMED" | "UNKNOWN_OBJECT" | "TOO_MANY_POINTS" |
                    "TOO_MANY_OBJECTS" | "TOO_LONG_REASSEMBLY"),
                    "unknown DNP3 event");
                Self::Event(name)
            }
            _ => anyhow::bail!("unknown DNP3 keyword"),
        })
    }

    pub fn matches(&self, tx: &Transaction) -> bool {
        let iin = u16::from_be_bytes([tx.iin.iin1, tx.iin.iin2]);
        match self {
            Self::Function(c) => !tx.buffer.is_empty() && detect_match_uint(c, tx.ah.function_code),
            Self::Object(g, v) => tx.objects.iter().any(|o| o.group == *g && o.variation == *v),
            Self::Indicators(c) => !tx.is_request && detect_match_uint(c, iin),
            Self::Event(name) => tx.events.iter().any(|e| e.name() == name),
        }
    }
}

#[derive(Clone, Copy)]
pub struct Event<'a> {
    pub flow: &'a Flow,
    pub tx: &'a Transaction,
    pub wire: Option<Wire<'a>>,
    pub rule: Option<&'a Rule>,
    pub payload: &'a [u8],
}

impl Event<'_> {
    pub fn metadata(&self) -> Option<serde_json::Value> {
        let mut builder = crate::jsonbuilder::JsonBuilder::try_new_object().ok()?;
        let logged = if self.rule.is_some() { log::alert(self.tx, &mut builder) }
            else { log::event(self.tx, &mut builder) };
        // An incomplete fragment still opens an empty object on an
        // alert. The parser's return value only signals a complete body.
        if !logged && (self.rule.is_none() || self.tx.done) { return None }
        builder.close().ok()?;
        serde_json::from_str::<serde_json::Value>(builder.as_str()).ok()?.get_mut("dnp3").map(|v| v.take())
    }
}

#[derive(Default)]
pub struct State {
    parser: Dnp3State,
    retired: Option<Box<Transaction>>,
    guess_tx: bool,
    stopped: bool,
    pending_inspection: [bool; 2],
    payload: [Vec<u8>; 2],
}

impl State {
    pub(crate) fn guess(&self, id: u64) -> Option<&Transaction> {
        self.retired.as_deref().filter(|tx| tx.tx_num == id + 1)
            .or_else(|| self.parser.transactions.iter().find(|tx| tx.tx_num == id + 1))
    }

    pub(crate) fn first_pending(&self) -> u64 {
        self.parser.transactions.front().map_or(self.parser.transaction_max, |tx| tx.tx_num - 1)
    }

    pub(crate) fn inspected(&self) -> u64 {
        self.parser.transactions.iter().find(|tx| !tx.done && !tx.flood_done)
            .map_or(self.parser.transaction_max, |tx| tx.tx_num - 1)
    }

    pub(crate) fn identified(&self, dir: usize) -> bool { self.parser.identified[dir] }

    pub(crate) fn unfinished(&self, dir: usize) -> bool {
        self.pending_inspection[dir] || self.parser.transactions.iter().any(|tx| !tx.done && !tx.flood_done)
    }

    fn deliver(&mut self, flow: &mut Flow, dir: usize, ack: Option<u32>, counts: &mut Stats) {
        let Some(stream) = &mut flow.streams[dir] else { return };
        if self.stopped { return }
        loop {
            stream.feed(ack, |data| {
                self.payload[dir].clear();
                self.payload[dir].extend_from_slice(&data[..data.len().min(65536)]);
                if !self.parser.parse(data, dir == 0) {
                    self.stopped = true;
                    counts.dnp3_errors += 1;
                }
                data.len()
            });
            if self.stopped || ack.and_then(|n| stream.resume_gap(n)).is_none() { break }
            flow.gap[dir] = true;
            flow.gap_count[dir] += 1;
            self.parser.gap(dir);
        }
        if std::mem::take(&mut self.parser.raw_ready) && ack.is_some() {
            flow.trigger_raw(dir);
        }
        counts.dnp3_tx += self.parser.transaction_max - flow.transactions;
        flow.transactions = self.parser.transaction_max;
    }

    fn inspect(&mut self, flow: &mut Flow, reverse: bool, wire: Option<Wire<'_>>, rules: &[Rule],
               counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
        let mut release = Vec::new();
        for tx in &mut self.parser.transactions {
            let finished = tx.done || tx.flood_done;
            let inspect = tx.is_request != reverse || wire.is_none();
            // Events belong to the fragment that raised them. Keep
            // them on the transaction for later detection passes.
            if !tx.logged {
                for error in &tx.events[tx.logged_events..] {
                    output.anomaly(flow, wire.map(|w| w.number), reverse, "dnp3", error.name(), tx.tx_num as usize - 1)?;
                }
                tx.logged_events = tx.events.len();
            }
            if !finished && (!inspect || tx.buffer.len() <= tx.inspected) { continue }
            let dir = usize::from(!tx.is_request);
            let payload = &self.payload[dir];
            // Without inspection rules the logger is the last consumer.
            // A later framing error needs its own transaction even if
            // the parser ran on an ACK from the opposite direction.
            if inspect || rules.is_empty() {
                let mut alerts = Vec::new();
                for rule in rules {
                    let key = (rule.gid, rule.sid);
                    if rule.hook().is_some_and(|p| p > usize::from(finished)) ||
                            tx.matched.contains(&key) || !rule.matches_dnp3(flow, tx) { continue }
                    if rule.script.as_ref().is_some_and(|s| !s.matches(rule, Some(flow), crate::lua::Event::Dnp3(tx))) { continue }
                    if !finished && !rule.plain_hook() { tx.matched.push(key); }
                    if !rule.scoped_alert(flow, !tx.is_request, counts, (tx.tx_num - 1) as usize, &tx.bits) { continue }
                    alerts.push(rule);
                }
                for rule in alerts {
                    output.dnp3(Event { flow, tx, wire, rule: Some(rule), payload })?;
                }
                tx.inspected = tx.buffer.len();
                if finished { release.push(tx.tx_num - 1); }
            }
            if tx.done && !tx.logged && !tx.buffer.is_empty() && tx.bits.log_enabled() && flow.log_tx(crate::app_proto::App::Dnp3, tx.tx_num - 1) {
                output.dnp3(Event { flow, tx, wire, rule: None, payload })?;
            }
            tx.logged = finished;
        }
        self.retired = None;
        for id in release {
            let tx = self.parser.free_tx(id);
            if self.guess_tx && id + 2 >= flow.transactions { self.retired = tx.map(Box::new); }
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
pub fn packet(flow: &mut Flow, packet: &Packet, reverse: bool, wire: Wire<'_>, settings: &Settings,
              replay: &Replay, firewall: Option<&crate::firewall::Firewall>, rules: &[Rule],
              counts: &mut Stats, output: &mut impl Sink) -> io::Result<bool> {
    let mut state = flow.dnp3.take().unwrap_or_else(|| {
        flow.detection.defer_counter(crate::app_proto::App::Dnp3);
        let mut state = State::default();
        state.parser.limits = settings.limits;
        state.guess_tx = replay.guess_tx;
        state.stopped = !settings.ports.parse;
        if state.stopped { state.parser.identified[usize::from(reverse)] = true; }
        Box::new(state)
    });
    let mut blocked = false;
    if settings.ports.parse && !state.stopped {
        let dir = usize::from(reverse);
        let stream = flow.streams[dir].get_or_insert_with(|| Box::new(replay.budget.stream()));
        stream.observe("dnp3", replay, rules);
        stream.accept(packet);
        if replay.inline {
            let ack = flow.streams[dir].as_ref().and_then(|s| s.inline_edge(flow.progress[1-dir].last_ack()));
            state.deliver(flow, dir, ack, counts);
        } else if packet.header[13] & 16 != 0 {
            let ack = u32::from_be_bytes(packet.header[8..12].try_into().unwrap());
            state.deliver(flow, 1-dir, Some(ack), counts);
        }
        if let Some(fw) = firewall.filter(|_| !packet.payload.is_empty()) {
            flow.dnp3 = Some(state);
            blocked = fw.filter_message(flow, packet, reverse, (replay, &wire), counts, output)?;
            state = flow.dnp3.take().unwrap();
            let skipped = blocked || flow.firewall.skip_app;
            for tx in &mut state.parser.transactions {
                if tx.is_request == reverse || tx.logged { continue }
                tx.policy_pending = skipped || !fw.dnp3_candidate(flow, tx);
                if tx.policy_pending {
                    // A packet verdict skips both application passes.
                    // Otherwise only the last default needs another pass.
                    state.pending_inspection = [skipped; 2];
                    state.pending_inspection[dir] = true;
                }
            }
            let messages = state.parser.transactions.iter()
                .filter(|tx| tx.is_request != reverse && !tx.logged)
                .map(crate::firewall::Message::Dnp3);
            blocked = blocked || fw.messages(flow, packet, reverse, messages, counts, output)?;
        }
        let td = if blocked || flow.firewall.pass_flow || flow.firewall.pass_packet { &[][..] } else { rules };
        state.inspect(flow, reverse, Some(wire), td, counts, output)?;
    }
    flow.dnp3 = Some(state);
    Ok(blocked)
}

pub(crate) fn drain(flow: &mut Flow, dir: usize, counts: &mut Stats) {
    if let Some(mut state) = flow.dnp3.take() {
        state.deliver(flow, dir, None, counts);
        flow.dnp3 = Some(state);
    }
}

pub fn finish(flow: &mut Flow, rules: &[Rule], counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
    if let Some(mut state) = flow.dnp3.take() {
        for dir in 0..2 { state.deliver(flow, dir, None, counts); }
        state.inspect(flow, false, None, rules, counts, output)?;
        flow.dnp3 = Some(state);
    }
    Ok(())
}
