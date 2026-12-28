//! Modbus/TCP shares message parsing, transaction association, rule tests
//! and JSON field encoding with the legacy Rust parser.
#[allow(clippy::module_inception)]
mod modbus {
    use sawp::error::{Error as SawpError, ErrorKind as SawpErrorKind};
    use sawp::parser::{Direction, Parse};
    use sawp_modbus::{AccessType, ErrorFlags, Flags, Message};

    #[derive(Debug, PartialEq)]
    pub enum AppLayerResult { Done, Failed, Incomplete(u32, u32) }

    impl AppLayerResult {
        pub(super) fn ok() -> Self { Self::Done }
        fn err() -> Self { Self::Failed }
        fn incomplete(consumed: u32, needed: u32) -> Self { Self::Incomplete(consumed, needed) }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    pub enum ModbusEvent {
        UnsolicitedResponse, InvalidFunctionCode, InvalidLength, InvalidValue,
        InvalidExceptionCode, ValueMismatch, Flooded, InvalidProtocolId,
    }

    impl ModbusEvent {
        pub fn name(self) -> &'static str {
            match self {
                Self::UnsolicitedResponse => "unsolicited_response",
                Self::InvalidFunctionCode => "invalid_function_code",
                Self::InvalidLength => "invalid_length",
                Self::InvalidValue => "invalid_value",
                Self::InvalidExceptionCode => "invalid_exception_code",
                Self::ValueMismatch => "value_mismatch",
                Self::Flooded => "flooded",
                Self::InvalidProtocolId => "invalid_protocol_id",
            }
        }
    }

    pub struct ModbusTransaction {
        pub(super) bits: crate::hooks::Bits,
        pub(crate) policy: crate::firewall::MessageStatus,
        pub id: u64,
        pub request: Option<Message>,
        pub response: Option<Message>,
        pub events: Vec<ModbusEvent>,
        pub updated: bool,
        pub reported: usize,
        pub inspected: [bool; 2],
        pub hooks: crate::hooks::Transaction,
    }

    impl ModbusTransaction {
        fn new(id: u64) -> Self {
            Self { id, bits: Default::default(), policy: Default::default(), request: None, response: None, events: Vec::new(), updated: true, reported: 0, inspected: [false; 2], hooks: Default::default() }
        }

        fn mark_updated(&mut self) { self.updated = true; self.hooks.update(); }
        fn set_event(&mut self, event: ModbusEvent) { self.events.push(event); }
    }

    #[derive(Default)]
    pub struct ModbusState {
        pub transactions: Vec<ModbusTransaction>,
        tx_id: u64,
        givenup: bool,
    }

    include!("../rust/src/modbus/state.rs");
}

mod fields {
    use super::modbus::ModbusTransaction;
    use crate::jsonbuilder::{JsonBuilder, JsonError};
    use sawp_modbus::{Data, Message, Read, Write};
    include!("../rust/src/modbus/fields.rs");
}

#[allow(clippy::needless_return, clippy::upper_case_acronyms)]
mod detect {
    use super::modbus::ModbusTransaction;
    use crate::uint::detect_parse_uint_enum;
    use lazy_static::lazy_static;
    use regex::Regex;
    use sawp_modbus::{AccessType, CodeCategory, Data, Flags, FunctionCode, Message, Read, Write};
    use std::ops::{Range, RangeInclusive};
    use std::os::raw::c_int;
    use std::str::FromStr;
    use suricata_derive::{EnumStringU8, EnumStringU16};

    #[cfg(test)]
    use super::modbus::AppLayerResult;
    #[cfg(test)]
    use crate::{detect::EnumString, uint::DetectUintMode};

    fn tx_get_message(tx: &ModbusTransaction, direction: u8) -> Option<&Message> {
        if direction == 0 { tx.request.as_ref() } else { tx.response.as_ref() }
    }

    macro_rules! debug_validate_bug_on {
        ($invalid:expr) => { debug_assert!(!$invalid) };
    }

    use crate::uint::{DetectUintData, detect_match_uint, detect_parse_uint};
    use super::modbus::ModbusEvent;
    use anyhow::{Context, Result, bail};

    type Get<T> = fn(&ModbusTransaction, u8) -> Option<T>;

    pub enum Field {
        Legacy(DetectModbusRust),
        Byte(Get<u8>, DetectUintData<u8>),
        Word(Get<u16>, DetectUintData<u16>),
        Event(ModbusEvent),
    }

    impl Field {
        pub fn parse(key: &str, arg: &str) -> Result<Self> {
            let num = || detect_parse_uint::<u16>(arg).map(|(_, v)| v)
                .map_err(|_| anyhow::anyhow!("invalid {key}"));
            Ok(match key {
                "modbus" => Self::Legacy(parse_unit_id(arg).or_else(|_| parse_function(arg))
                    .or_else(|_| parse_access(arg)).map_err(|_| anyhow::anyhow!("invalid modbus expression"))?),
                "modbus.function" => Self::Byte(tx_get_function,
                    detect_parse_uint_enum::<_, ModbusFunctionCode>(arg).context("invalid function")?),
                "modbus.subfunction" => Self::Word(tx_get_subfunction,
                    detect_parse_uint_enum::<_, ModbusDiagnosticSubfunction>(arg).context("invalid subfunction")?),
                "modbus.exception_code" => Self::Byte(tx_get_exception_code,
                    detect_parse_uint_enum::<_, ModbusExceptionCode>(arg).context("invalid exception code")?),
                "modbus.unit_id" => Self::Byte(|tx,d| Some(tx_get_message(tx,d)?.unit_id),
                    detect_parse_uint(arg).map_err(|_| anyhow::anyhow!("invalid unit ID"))?.1),
                "modbus.transaction_id" => Self::Word(|tx,d| Some(tx_get_message(tx,d)?.transaction_id), num()?),
                "modbus.protocol_id" => Self::Word(|tx,d| Some(tx_get_message(tx,d)?.protocol_id), num()?),
                "modbus.read.address" => Self::Word(tx_get_read_address, num()?),
                "modbus.read.quantity" => Self::Word(tx_get_read_quantity, num()?),
                "modbus.write.address" => Self::Word(tx_get_write_address, num()?),
                "modbus.write.value" => Self::Word(tx_get_write_value, num()?),
                "modbus.write.quantity" => Self::Word(tx_get_write_quantity, num()?),
                "app-layer-event" => Self::Event(match arg {
                    "modbus.unsolicited_response" => ModbusEvent::UnsolicitedResponse,
                    "modbus.invalid_function_code" => ModbusEvent::InvalidFunctionCode,
                    "modbus.invalid_length" => ModbusEvent::InvalidLength,
                    "modbus.invalid_value" => ModbusEvent::InvalidValue,
                    "modbus.invalid_exception_code" => ModbusEvent::InvalidExceptionCode,
                    "modbus.value_mismatch" => ModbusEvent::ValueMismatch,
                    "modbus.flooded" => ModbusEvent::Flooded,
                    "modbus.invalid_protocol_id" => ModbusEvent::InvalidProtocolId,
                    _ => bail!("unknown Modbus event {arg}"),
                }),
                _ => bail!("unsupported Modbus keyword {key}"),
            })
        }

        pub fn matches(&self, tx: &ModbusTransaction, reverse: bool) -> bool {
            let dir = u8::from(reverse);
            match self {
                Self::Legacy(rule) => !reverse && modbus_inspect(tx, rule) == 1,
                Self::Byte(get, test) => get(tx, dir).is_some_and(|v| detect_match_uint(test, v)),
                Self::Word(get, test) => get(tx, dir).is_some_and(|v| detect_match_uint(test, v)),
                Self::Event(event) => tx.events.contains(event),
            }
        }
    }
    include!("../rust/src/modbus/keywords.rs");
}

pub use detect::Field;
pub use modbus::ModbusTransaction as Transaction;
use modbus::{AppLayerResult, ModbusState};
use crate::{driver::{MessagePacket, Replay, Sink, Stats}, flow::Flow, rules::Rule};
use sawp::parser::Direction;
use std::io;

#[derive(Clone)]
pub struct Settings {
    pub ports: crate::app_proto::Probe,
}

impl Settings {
    pub fn load(config: &std::collections::BTreeMap<String, String>) -> anyhow::Result<Option<Self>> {
        if !crate::config::transports(config, "modbus")?[1].enabled() { return Ok(None) }
        let ports = crate::app_proto::Probe::load(config, "modbus", "tcp", "502")?;
        Ok(Some(Self { ports }))
    }

    pub fn detect(&self, flow: &Flow, prefix: &[u8]) -> bool {
        self.ports.accepts(flow) && recognized(prefix)
    }
}

fn recognized(prefix: &[u8]) -> bool {
    use sawp::probe::{Probe, Status};
    modbus::MODBUS_PARSER.probe(prefix, Direction::Unknown) == Status::Recognized
}

#[derive(Default)]
pub struct State {
    parser: ModbusState,
    retired: Option<Box<Transaction>>,
    pub(crate) active: bool,
    updates: crate::hooks::Updates,
    parsed: Option<usize>,
    raw_ready: bool,
    pub(crate) identified: [bool; 2],
    stopped: bool,
    pending_policy: bool,
}

#[derive(Clone, Copy)]
pub struct Event<'a> {
    pub flow: &'a Flow,
    pub number: Option<u64>,
    pub reverse: bool,
    pub tx: &'a Transaction,
    pub rule: Option<&'a Rule>,
}

impl Transaction {
    pub fn metadata(&self) -> io::Result<serde_json::Value> {
        let mut js = crate::jsonbuilder::JsonBuilder::try_new_object().map_err(io::Error::other)?;
        fields::log(self, &mut js).map_err(io::Error::other)?;
        js.close().map_err(io::Error::other)?;
        let mut value: serde_json::Value = serde_json::from_str(js.as_str())?;
        Ok(value["modbus"].take())
    }
}

impl State {
    pub(crate) fn guess(&self, id: u64) -> Option<&Transaction> {
        self.retired.as_deref().filter(|tx| tx.id == id + 1)
            .or_else(|| self.parser.transactions.iter().find(|tx| tx.id == id + 1))
    }

    pub(crate) fn inspected(&self, count: u64) -> u64 {
        self.parser.transactions.iter().find(|tx| tx.response.is_none()).map_or(count, |tx| tx.id - 1)
    }

    pub(crate) fn unfinished(&self) -> bool {
        self.pending_policy || self.parser.transactions.iter().any(|tx| tx.updated)
    }

    fn feed(&mut self, side: usize, input: &[u8]) -> usize {
        if self.stopped { return input.len() }
        self.parsed = Some(side);
        if !self.identified[side] { self.identified[side] = recognized(input); }
        let direction = if side == 0 { Direction::ToServer } else { Direction::ToClient };
        match self.parser.parse_with(input, direction, |_| self.raw_ready = true) {
            AppLayerResult::Done => input.len(),
            AppLayerResult::Incomplete(n, _) => n as usize,
            AppLayerResult::Failed => { self.stopped = true; input.len() }
        }
    }

    fn deliver(&mut self, flow: &mut Flow, side: usize, ack: Option<u32>,
               budget: &crate::stream::Budget, counts: &mut Stats) -> bool {
        let Some(stream) = &mut flow.streams[side] else { return true };
        if self.stopped { return true }
        stream.feed(ack, |data| self.feed(side, data));
        // The reference passes SAWP direction values (0/1) to a
        // stream flag test for 0x04. Both release the response side.
        if std::mem::take(&mut self.raw_ready) && ack.is_some() {
            flow.session.trigger_raw(flow.raw.as_deref_mut(), 1);
        }
        if self.stopped {
            counts.modbus_errors += 1;
        } else if ack.is_some_and(|n| stream.acknowledged_gap(n)) {
            // Modbus does not accept gaps. An out-of-order segment
            // alone is insufficient until the peer acknowledges it.
            flow.gap[side] = true;
            flow.gap_count[side] += 1;
            counts.modbus_gaps += 1;
            self.stopped = true;
        } else {
            return true
        }
        budget.disable_parser(flow);
        false
    }

    fn inspect(&mut self, flow: &mut Flow, reverse: bool, input: Option<(MessagePacket, bool)>,
               rules: &[Rule], counts: &mut Stats, output: &mut impl Sink) -> io::Result<bool> {
        let dir = usize::from(reverse);
        let number = input.map(|_| counts.packets);
        let mut blocked = input.is_some_and(|(_, blocked)| blocked);
        let delivery = number.map(|_| self.updates.packet(dir, self.parsed.take()));
        self.active = delivery.is_none_or(|d| d.active);
        let policy = input.and_then(|(p, _)| p.firewall.map(|(fw, _, _)| (fw, p.packet)));
        let hooks = policy.is_some() || rules.iter().any(|r| r.header.modbus && r.hook().is_some());
        if hooks {
            let mut ready = Vec::new();
            for tx in self.parser.transactions.iter_mut().rev() {
                if tx.hooks.visit(dir, tx.response.is_some(), delivery) { ready.push(&*tx); }
            }
            if let Some((fw, packet)) = policy.filter(|_| !ready.is_empty()) {
                self.pending_policy = flow.firewall.skip_app;
                let messages = ready.iter().rev().copied().map(crate::firewall::Message::Modbus);
                blocked = blocked || fw.messages(flow, packet, reverse, messages, counts, output)?;
            }
            for rule in rules.iter().filter(|r| !blocked && r.header.modbus && r.hook().is_some()) {
                for &tx in &ready {
                    if (rule.hook() == Some(0) || tx.response.is_some()) && rule.matches_modbus(flow, tx, reverse) &&
                            rule.scoped_alert(flow, reverse, counts, (tx.id - 1) as usize, &tx.bits) {
                        output.modbus(Event { flow, number, reverse, tx, rule: Some(rule) })?;
                    }
                }
            }
        }
        // Packet filtering suppresses rule actions, but parser and
        // logger cursors still pass the completed message.
        let rules = if blocked { &[][..] } else { rules };
        for tx in &mut self.parser.transactions {
            if tx.id > flow.transactions {
                counts.modbus_tx += 1;
                flow.transactions = tx.id;
            }
            if !tx.inspected[dir] && (if reverse { tx.response.is_some() } else { tx.request.is_some() }) {
                for rule in rules {
                    if rule.hook().is_none() && rule.matches_modbus(flow, tx, reverse) &&
                            rule.scoped_alert(flow, reverse, counts, (tx.id - 1) as usize, &tx.bits) {
                        output.modbus(Event { flow, number, reverse, tx, rule: Some(rule) })?;
                    }
                }
                tx.inspected[dir] = true;
            }
            for event in &tx.events[tx.reported..] {
                output.anomaly(flow, number, reverse, "modbus", event.name(), (tx.id - 1) as usize)?;
            }
            tx.reported = tx.events.len();
            // A request left open at EOF still has a response inspection
            // pass. Deliver its transaction record after the second pass.
            if tx.updated && ((tx.request.is_some() && tx.response.is_some()) || number.is_none() && reverse) {
                if tx.bits.log_enabled() && flow.log_tx(crate::app_proto::App::Modbus, tx.id - 1) {
                    output.modbus(Event { flow, number, reverse: false, tx, rule: None })?;
                }
                tx.updated = false;
            }
        }
        let release = |tx: &Transaction| tx.inspected == [true; 2] && (!hooks || tx.hooks.finished());
        if self.retired.as_ref().is_some_and(|tx| tx.id < flow.transactions) { self.retired = None; }
        if flow.packet_guess.is_some() && self.parser.transactions.last()
                .is_some_and(|tx| tx.id == flow.transactions && release(tx)) {
            self.retired = self.parser.transactions.pop().map(Box::new);
        }
        self.parser.transactions.retain(|tx| !release(tx));
        Ok(blocked)
    }
}

pub enum Outcome { Continue, Blocked, Failed }

pub fn packet(flow: &mut Flow, input: MessagePacket, settings: &Settings, replay: &Replay,
              rules: &[Rule], counts: &mut Stats, output: &mut impl Sink) -> io::Result<Outcome> {
    let MessagePacket { packet, reverse, .. } = input;
    let mut blocked = false;
    let mut state = flow.modbus.take().unwrap_or_else(|| {
        if settings.ports.parse {
            flow.detection.defer_counter(crate::app_proto::App::Modbus);
        } else {
            counts.modbus_flows += 1;
        }
        Box::new(State { stopped: !settings.ports.parse, ..State::default() })
    });
    let mut ok = true;
    if !settings.ports.parse {
        flow.finish_probe();
        state.identified[usize::from(reverse)] = true;
    } else if !state.stopped {
        let dir = usize::from(reverse);
        let stream = flow.streams[dir].get_or_insert_with(|| Box::new(replay.budget.stream()));
        stream.observe("modbus", replay, rules);
        stream.accept(packet);
        if packet.header[13] & 16 != 0 {
            let ack = u32::from_be_bytes(packet.header[8..12].try_into().unwrap());
            ok = state.deliver(flow, 1 - dir, Some(ack), replay.budget, counts);
        }
        if ok && replay.inline {
            ok = state.deliver(flow, dir, None, replay.budget, counts);
            if flow.state() == "closed" && packet.header[13] & 0x17 == 0x10 {
                state.parsed = Some(dir);
            }
        }
        if let Some((fw, _, wire)) = input.firewall {
            flow.modbus = Some(state);
            blocked = fw.filter_message(flow, packet, reverse, (replay, wire), counts, output)?;
            state = flow.modbus.take().unwrap();
        }
        blocked = state.inspect(flow, reverse, Some((input, blocked)), rules, counts, output)?;
    }
    flow.modbus = Some(state);
    Ok(if blocked { Outcome::Blocked } else if ok { Outcome::Continue } else { Outcome::Failed })
}

pub(crate) fn drain(flow: &mut Flow, dir: usize, counts: &mut Stats) {
    if let (Some(state), Some(stream)) = (&mut flow.modbus, &mut flow.streams[dir]) {
        stream.feed(None, |data| state.feed(dir, data));
        if let Some(tx) = state.parser.transactions.last().filter(|tx| tx.id > flow.transactions) {
            counts.modbus_tx += tx.id - flow.transactions;
            flow.transactions = tx.id;
        }
    }
}

pub fn finish(flow: &mut Flow, rules: &[Rule], counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
    if flow.firewall.blocked { return Ok(()) }
    if let Some(mut state) = flow.modbus.take() {
        for (dir, stream) in flow.streams.iter_mut().enumerate() {
            if let Some(stream) = stream { stream.feed(None, |data| state.feed(dir, data)); }
        }
        for reverse in [false, true] { state.inspect(flow, reverse, None, rules, counts, output)?; }
        flow.modbus = Some(state);
    }
    Ok(())
}

#[cfg(test)]
mod legacy;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_and_parse_split_request() {
        let config = [("app-layer.protocols.modbus.enabled".into(), "yes".into())].into_iter().collect();
        let settings = Settings::load(&config).unwrap().unwrap();
        let mut flow = crate::legacy::tcp_flow(502);
        let request = [0, 1, 0, 0, 0, 6, 10, 1, 0, 0, 0, 1];
        let mut state = State::default();
        for end in 1..request.len() {
            assert!(!settings.detect(&flow, &request[..end]));
            assert_eq!(state.feed(0, &request[..end]), 0);
        }
        assert!(settings.detect(&flow, &request));
        flow.ports[1] = 503;
        assert!(!settings.detect(&flow, &request));
        assert_eq!(state.feed(0, &request), request.len());
        assert_eq!(state.parser.transactions.len(), 1);
        assert_eq!(state.parser.transactions[0].request.as_ref().unwrap().unit_id, 10);
    }
}
