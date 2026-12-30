//! MQTT wire parsing and transaction assembly.
#![allow(clippy::upper_case_acronyms, clippy::needless_return)]
#[path = "../rust/src/mqtt/parser.rs"]
pub mod parser;
#[path = "../rust/src/mqtt/mqtt_property.rs"]
pub mod mqtt_property;
pub mod mqtt_message {
    use num_derive::FromPrimitive;
    include!("../rust/src/mqtt/mqtt_message.rs");
}
mod detect {
    use super::mqtt_message::{MQTTMessage, MQTTOperation};
    use crate::uint::{detect_match_uint, detect_parse_uint_bitflags, detect_uint_match_at_index,
        DetectBitflagModifier, DetectUintArrayData, DetectUintData, DetectUintIndex};
    use std::os::raw::c_int;
    use suricata_derive::EnumStringU8;

    include!("../rust/src/mqtt/keywords.rs");

    #[cfg(test)]
    mod test {
        use crate::uint::detect_parse_array_uint_enum;
        include!("../rust/src/mqtt/keyword_tests.rs");
    }
}
#[allow(clippy::module_inception)]
mod mqtt {
    use super::mqtt_message::MQTTOperation;
    include!("../rust/src/mqtt/limits.rs");
    pub(super) fn truncated(op: &MQTTOperation) -> bool { msg_has_too_many_properties(op) }
    pub struct MQTTTransaction {
        pub msg: Vec<super::mqtt_message::MQTTMessage>,
    }
}
mod logger {
    include!("../rust/src/mqtt/log.rs");

    pub(super) fn value(tx: &MQTTTransaction, passwords: bool, limit: usize) -> std::io::Result<serde_json::Value> {
        let mut js = JsonBuilder::try_new_object().map_err(std::io::Error::other)?;
        log_mqtt(tx, u32::from(passwords), limit, &mut js).map_err(std::io::Error::other)?;
        js.close().map_err(std::io::Error::other)?;
        Ok(serde_json::from_str::<serde_json::Value>(js.as_str())?["mqtt"].take())
    }
}

use crate::driver::{Replay, Sink, Stats};
use crate::flow::Flow;
use crate::rules::{Rule, Selection};
use mqtt_message::{MQTTMessage, MQTTOperation as Op};
use std::collections::VecDeque;
use std::io;

const CONNECT: u32 = u32::MAX;
const MAX_BUFFERED: usize = 2 * 1024 * 1024;

#[derive(Clone, Copy)]
pub struct Limits {
    pub length: u32,
    pub transactions: usize,
    pub messages: usize,
    pub subscribe: usize,
    pub unsubscribe: usize,
}

impl Default for Limits {
    fn default() -> Self { Self { length: 1024 * 1024, transactions: 1024, messages: 1024, subscribe: 100, unsubscribe: 100 } }
}

impl Limits {
    pub fn load(config: &std::collections::BTreeMap<String, String>) -> anyhow::Result<Option<Self>> {
        let mut limits = Self::default();
        let enabled = crate::config::transports(config, "mqtt")?[1].enabled();
        if enabled {
            limits.transactions = crate::config::protocols::max_transactions(config, "mqtt", limits.transactions)?;
            if let Some(value) = config.get("app-layer.protocols.mqtt.max-messages") {
                match value.parse::<usize>() {
                    Ok(n) => limits.messages = n,
                    Err(_) => crate::rules::log_load(config, "Warning: mqtt: Invalid value for mqtt.max-messages")?,
                }
            }
            if let Some(value) = config.get("app-layer.protocols.mqtt.max-msg-length") {
                match crate::conf::get_memval(value) {
                    Ok(n) => limits.length = n as u32,
                    Err(_) => crate::rules::log_load(config,
                        &format!("Error: mqtt: Invalid value for mqtt.max-msg-length: {value}"))?,
                }
            }
        }
        // The detection keywords register independently of the parser.
        for (name, limit) in [("unsubscribe", &mut limits.unsubscribe), ("subscribe", &mut limits.subscribe)] {
            let key = format!("app-layer.protocols.mqtt.{name}-topic-match-limit");
            if let Some(value) = config.get(&key) {
                match value.parse::<isize>() {
                    Ok(n) => *limit = if n > 0 { n as usize } else { usize::MAX },
                    Err(_) => crate::rules::log_load(config, &format!("Error: Invalid value for {key}"))?,
                }
            }
        }
        Ok(enabled.then_some(limits))
    }
}

pub(crate) fn probe(data: &[u8]) -> bool {
    parser::parse_fixed_header(data).is_ok_and(|(_, h)|
        h.message_type != mqtt_message::MQTTTypeCode::UNASSIGNED && h.qos_level <= 2)
}

#[derive(Clone, Copy)]
pub(crate) struct Event<'a> {
    pub flow: &'a Flow,
    pub number: Option<u64>,
    pub tx: &'a Transaction,
    pub rule: Option<&'a Rule>,
}

pub(crate) struct Transaction {
    bits: crate::hooks::Bits,
    pub id: u64,
    pub reverse: bool,
    inner: mqtt::MQTTTransaction,
    key: Option<u32>,
    pub complete: bool,
    pub(crate) policy: crate::firewall::MessageStatus,
    logged: bool,
    dirty: bool,
    events: Vec<&'static str>,
    reported: usize,
    matched: Vec<u32>,
    version: u8,
    size: usize,
    topic_limits: [usize; 2],
}

impl Transaction {
    pub fn value(&self, passwords: bool, limit: usize) -> io::Result<serde_json::Value> {
        logger::value(&self.inner, passwords, limit)
    }
}

#[derive(Default)]
pub(crate) struct State {
    frames: [Frames; 2],
    version: u8,
    connected: bool,
    limit: Limits,
    skip: [usize; 2],
    stopped: bool,
    pending: VecDeque<Transaction>,
    retired: Option<Transaction>,
    guess_tx: bool,
    pending_inspection: [bool; 2],
    firewall: bool,
    retained: usize,
}

impl State {
    pub(crate) fn guess(&self) -> Option<&Transaction> {
        match self.pending.len() {
            0 => self.retired.as_ref(),
            1 => self.pending.front(),
            _ => None,
        }
    }

    pub(crate) fn stopped(&self) -> bool { self.stopped }

    pub(crate) fn unfinished(&self, dir: usize) -> bool {
        self.pending_inspection[dir] || self.pending.iter().any(|tx| !tx.complete)
    }

    pub fn new(limit: Limits, log: bool, rules: &[Rule]) -> Self {
        let stream = log || rules.iter().any(|r| r.stream_frame() == Some("mqtt"));
        let enabled = stream || rules.iter().any(|r| r.mqtt_frame().is_some());
        let kinds = ["pdu", "header", "data"].map(|k| log || rules.iter().any(|r| r.mqtt_frame() == Some(k)));
        let frames = std::array::from_fn(|_| Frames { enabled, kinds, log, id: u64::from(stream), ..Frames::default() });
        Self { limit, frames, ..Self::default() }
    }

    fn push(&mut self, msg: Option<MQTTMessage>, reverse: bool, size: usize, next: &mut u64) {
        while self.pending.len() >= 65536 || self.retained + size > MAX_BUFFERED {
            let Some(tx) = self.pending.pop_front() else { break };
            self.retained -= tx.size;
        }
        let op = msg.as_ref().map(|m| &m.op);
        let response = match op {
            Some(Op::CONNACK(_)) => Some((CONNECT, "missing_connect", true)),
            Some(Op::PUBREC(v) | Op::PUBREL(v)) => Some((v.message_id.into(), "missing_publish", false)),
            Some(Op::PUBACK(v) | Op::PUBCOMP(v)) => Some((v.message_id.into(), "missing_publish", true)),
            Some(Op::SUBACK(v)) => Some((v.message_id.into(), "missing_subscribe", true)),
            Some(Op::UNSUBACK(v)) => Some((v.message_id.into(), "missing_unsubscribe", true)),
            _ => None,
        };
        if let Some((key, _, complete)) = response {
            if let Some(tx) = self.pending.iter_mut().find(|tx| tx.key == Some(key)) {
                if key == CONNECT { self.connected = true; }
                tx.dirty = true;
                // Only PUBREC and PUBREL can extend an exchange
                // without finishing it. Always retain the final reply.
                if complete || tx.inner.msg.len() < self.limit.messages {
                    tx.inner.msg.push(msg.unwrap());
                    tx.size += size;
                    self.retained += size;
                } else if tx.events.len() < usize::from(u8::MAX) {
                    // AppLayerDecoderEvents records each overflow,
                    // including a PUBREL following a rejected PUBREC.
                    tx.events.push("too_many_messages");
                }
                if complete { tx.key = None; tx.complete = true; }
                return;
            }
        }
        let mut events = Vec::new();
        let mut key = None;
        let mut complete = true;
        if op.is_some_and(mqtt::truncated) { events.push("too_many_properties"); }
        match op {
            None => events.push("malformed_traffic"),
            Some(Op::CONNECT(conn)) => {
                self.version = conn.protocol_version;
                key = Some(CONNECT);
                complete = false;
                if self.connected { events.push("double_connect"); }
            }
            Some(Op::UNASSIGNED) => events.push("unassigned_msg_type"),
            Some(Op::TRUNCATED(_)) => {}
            Some(op) => {
                if let Some((_, missing, _)) = response {
                    events.push(missing);
                } else if matches!(op, Op::PUBLISH(_) | Op::SUBSCRIBE(_) | Op::UNSUBSCRIBE(_)) {
                    match msg.as_ref().unwrap().header.qos_level {
                        0 => {}
                        1 | 2 => {
                            key = match op {
                                Op::PUBLISH(v) => v.message_id.map(u32::from),
                                Op::SUBSCRIBE(v) => Some(v.message_id.into()),
                                Op::UNSUBSCRIBE(v) => Some(v.message_id.into()),
                                _ => None,
                            };
                            complete = false;
                            if key.is_none() { events.push("missing_msg_id"); }
                        }
                        _ => { complete = false; events.push("invalid_qos_level"); }
                    }
                }
                if !self.connected && !matches!(op, Op::CONNACK(_)) { events.push("unintroduced_message"); }
            }
        }
        // Acknowledgments update existing transactions before this check.
        // Force the oldest unfinished exchange through detection and logging
        // on the next inspection pass instead of silently discarding it.
        if self.pending.len() > self.limit.transactions {
            if let Some(old) = self.pending.iter_mut().find(|tx| !tx.complete) {
                if old.events.len() < usize::from(u8::MAX) {
                    old.events.push("too_many_transactions");
                }
                old.complete = true;
                old.key = None;
                old.dirty = true;
            }
        }
        // A missing or invalid message ID still leaves an unfinished
        // transaction. It remains subject to max-tx and EOF logging.
        self.pending.push_back(Transaction {
            id: *next, reverse, key, complete, dirty: true, policy: Default::default(), logged: false, version: self.version,
            bits: Default::default(), events, reported: 0, matched: Vec::new(), size,
            topic_limits: [self.limit.subscribe, self.limit.unsubscribe],
            inner: mqtt::MQTTTransaction { msg: msg.into_iter().collect() },
        });
        self.retained += size;
        *next += 1;
    }

    fn consume(&mut self, bytes: &[u8], dir: usize, next: &mut u64) -> usize {
        let frames = &mut self.frames[dir];
        let received = frames.offset + bytes.len() as u64;
        frames.updated |= received > frames.received;
        frames.received = received;
        let mut pos = 0;
        while pos < bytes.len() {
            if self.stopped { return bytes.len() }
            if self.skip[dir] != 0 {
                let n = self.skip[dir].min(bytes.len() - pos);
                self.skip[dir] -= n;
                pos += n;
                continue;
            }
            let input = &bytes[pos..];
            match parser::parse_message(input, self.version, self.limit.length) {
                Ok((rest, msg)) => {
                    let len = input.len() - rest.len();
                    if let Op::TRUNCATED(v) = &msg.op {
                        self.skip[dir] = v.skipped_length;
                    } else if len == 0 { break }
                    // The reference marks truncated messages as to-client in both parsers.
                    // A skipped message still opens a zero-length PDU
                    // before its skip count is applied. No header or
                    // data frame is created for those bytes.
                    self.frames[dir].record(bytes, pos, len, msg.header.remaining_length as usize);
                    self.push(Some(msg), dir != 0 || len == 0, len, next);
                    pos += len;
                }
                Err(nom8::Err::Incomplete(_)) => break,
                Err(_) => {
                    self.push(None, dir != 0, 0, next);
                    self.stopped = true;
                }
            }
        }
        self.frames[dir].offset += pos as u64;
        pos
    }
}

// Check the direction being delivered. In inline mode the confirming
// ACK can precede the next data seen on that stream.
fn check_gap(flow: &mut Flow, dir: usize, ack: u32, counts: &mut Stats) {
    let Some(state) = &mut flow.mqtt else { return };
    if !state.stopped() && flow.streams[dir].as_mut().is_some_and(|s| s.acknowledged_gap(ack)) {
        state.stopped = true;
        flow.gap[dir] = true;
        counts.mqtt_gaps += 1;
        flow.detection.count_pending(counts);
        flow.parser_failure(counts, "mqtt");
    }
}

fn deliver(flow: &mut Flow, dir: usize, ack: Option<u32>, counts: &mut Stats) {
    if let Some(stream) = &mut flow.streams[dir] {
        let old = flow.transactions;
        let state = flow.mqtt.as_mut().unwrap();
        if state.stopped() { return }
        stream.feed_record(flow.raw.as_deref(), dir, ack,
            |bytes| state.consume(bytes, dir, &mut flow.transactions));
        if state.stopped() {
            // The error transaction remains available for the anomaly
            // logger and detection. Only a successful parse increments
            // the transaction counter for this delivery.
            counts.mqtt_errors += 1;
            flow.parser_failure(counts, "mqtt");
        } else {
            counts.mqtt_tx += flow.transactions - old;
            // Responses that complete an existing transaction leave
            // the raw stream pending until another message or EOF.
            if flow.transactions != old {
                flow.trigger_raw(dir);
            }
        }
    }
}

fn emit(flow: &mut Flow, reverse: bool, delivery: Option<(u64, bool)>, rules: Selection<'_>,
        counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
    let number = delivery.map(|v| v.0);
    let active = delivery.is_none_or(|v| v.1);
    let mut state = flow.mqtt.take().unwrap();
    let dir = usize::from(reverse);
    if state.stopped {
        // Fatal parser errors finish the current packet's frame
        // logger. There will be no more application updates in the
        // opposite direction, even if it still has a queued message.
        state.frames[dir].failed = true;
        state.frames[1 - dir].retire();
        if let Some(stream) = &mut flow.streams[1 - dir] { stream.take_frame(); }
        if state.frames[dir].received == 0 {
            state.frames[dir].retire();
            if let Some(stream) = &mut flow.streams[dir] { stream.take_frame(); }
        }
    }
    let score_frames = state.frames[dir].enabled && rules.frame_scores();
    if score_frames { output.defer_frames()?; }
    state.frames[dir].emit(flow, reverse, number, rules, counts, output)?;
    flow.vars.begin_scores();
    let mut alerts = Vec::new();
    for (_, rule) in rules.mqtt() {
        if rule.mqtt_frame().is_some() || rule.stream_frame().is_some() || !rule.header.mqtt { continue }
        for (index, tx) in state.pending.iter_mut().enumerate().rev() {
            if !active || !tx.dirty || tx.reverse != reverse || tx.matched.contains(&rule.sid) ||
                    rule.hook().is_some_and(|min| min > usize::from(tx.complete)) ||
                    !rule.matches_mqtt(flow, tx) { continue }
            if tx.complete || !rule.plain_hook() { tx.matched.push(rule.sid); }
            if !rule.scoped_alert(flow, reverse, counts, tx.id as usize, &tx.bits) { continue }
            alerts.push((rule, index));
        }
    }
    if score_frames { output.score_frames(flow)?; }
    for (rule, index) in alerts {
        let tx = &state.pending[index];
        output.mqtt(Event { flow, number, tx, rule: Some(rule) })?;
    }
    // A passive closing ACK releases messages without a packet ID.
    // A CONNECT whose reply exceeded the size limit can also be
    // logged here. A one-sided handshake still has to wait for EOF.
    let closed = !counts.ips && flow.tcp_state == "closed" && state.frames.iter().all(|f| f.fin) &&
        !flow.progress.iter().any(|side| side.missing_data_at_eof());
    // The first synthetic packet can complete a message, but only
    // the second closes the peer's side of a pending exchange.
    let eof = number.is_none() && reverse;
    let reply = state.frames[1].received != 0;
    for tx in &mut state.pending {
        // A reply can finish a transaction on the opposite packet
        // direction. Only wait for its inspection pass if a group
        // can actually inspect it. Otherwise it occupies a max-tx slot.
        // The firewall can also inspect the transaction using a
        // protocol default, even in the absence of any signatures.
        if active && tx.reverse == reverse || tx.complete && tx.dirty &&
                !state.firewall && !rules.tcp_group(flow.ports[1], tx.reverse) {
            tx.dirty = false;
        }
        for name in &tx.events[tx.reported..] {
            output.anomaly(flow, number, reverse, "mqtt", name, tx.id as usize)?;
        }
        tx.reported = tx.events.len();
        let ready = closed && (tx.key.is_none() || tx.key == Some(CONNECT) && reply);
        if !tx.logged && (tx.complete || ready || eof) {
            if tx.bits.log_enabled() && flow.log_tx(crate::app_proto::App::Mqtt, tx.id) {
                output.mqtt(Event { flow, number, tx, rule: None })?;
            }
            tx.logged = true;
        }
    }
    if state.guess_tx && state.pending.back().is_some_and(|tx| tx.logged && !tx.dirty && tx.complete) {
        state.retained -= state.pending.back().unwrap().size;
        state.retired = state.pending.pop_back();
    }
    state.pending.retain(|tx| {
        if tx.logged && !tx.dirty && (tx.complete || number.is_none()) { state.retained -= tx.size; false } else { true }
    });
    flow.mqtt = Some(state);
    Ok(())
}

pub(crate) fn packet(flow: &mut Flow, input: crate::driver::MessagePacket, replay: &Replay,
                     rules: Selection<'_>, counts: &mut Stats, output: &mut impl Sink) -> io::Result<bool> {
    let crate::driver::MessagePacket { packet, reverse, .. } = input;
    if flow.mqtt.as_ref().is_some_and(|s| s.stopped()) {
        emit(flow, reverse, Some((counts.packets, true)), rules, counts, output)?;
        return Ok(false)
    }
    let dir = usize::from(reverse);
    let share = flow.borrow_inline(replay, dir) && !flow.mqtt.as_ref().unwrap().frames[dir].enabled;
    let stream = flow.streams[dir].get_or_insert_with(|| Box::new(replay.budget.stream()));
    stream.observe("mqtt", replay, rules.rules);
    stream.accept_delivery(flow.raw.as_deref(), dir, packet, share);
    if replay.inline {
        if let Some(edge) = stream.inline_edge(flow.progress[1-dir].last_ack()) {
            check_gap(flow, dir, edge, counts);
        }
        deliver(flow, dir, None, counts);
    } else if packet.header[13] & 16 != 0 {
        let ack = u32::from_be_bytes(packet.header[8..12].try_into().unwrap());
        check_gap(flow, 1-dir, ack, counts);
        deliver(flow, 1-dir, Some(ack), counts);
    }
    // An inline ACK alone cannot deliver the transaction updated
    // by a reply. Keep that update pending for the next message or EOF.
    let active = !replay.inline || !packet.payload.is_empty() || flow.state() == "closed";
    let state = flow.mqtt.as_mut().unwrap();
    state.guess_tx = replay.guess_tx;
    state.firewall = input.firewall.is_some();
    state.retired = None;
    let mut blocked = false;
    if let Some((fw, _, _)) = input.firewall.filter(|_| active &&
            state.pending.iter().any(|tx| tx.dirty && tx.reverse == reverse)) {
        let pending = std::mem::take(&mut state.pending);
        let messages = pending.iter().filter(|tx| tx.dirty && tx.reverse == reverse)
            .map(crate::firewall::Message::Mqtt);
        blocked = input.blocked_messages(flow, messages, counts, output)?;
        let groups = fw.message_groups(flow, crate::app_proto::App::Mqtt);
        let state = flow.mqtt.as_mut().unwrap();
        // Transactions are directional. An update handled only by a
        // default policy can still require work at EOF. A later message
        // in the other direction doesn't finish that transaction.
        if flow.firewall.skip_app {
            state.pending_inspection = [true; 2];
        } else if !groups[dir] {
            state.pending_inspection[1 - dir] = true;
        }
        state.pending = pending;
    }
    let selected = if blocked { Selection::from(&[][..]) } else { rules };
    emit(flow, reverse, Some((counts.packets, active)), selected, counts, output)?;
    if packet.header[13] & 1 != 0 {
        flow.mqtt.as_mut().unwrap().frames[dir].fin = true;
    }
    Ok(blocked)
}

pub(crate) fn finish(flow: &mut Flow, rules: Selection<'_>, counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
    if flow.mqtt.is_some() && !flow.firewall.blocked {
        for dir in 0..2 {
            deliver(flow, dir, None, counts);
            emit(flow, dir != 0, None, rules, counts, output)?;
            if dir == 0 { output.complete_packet()?; }
        }
    }
    Ok(())
}

use crate::uint::{detect_match_uint, detect_parse_array_uint, detect_parse_array_uint_enum,
    detect_parse_uint, DetectUintArrayData, DetectUintData};
use anyhow::{ensure, Context};
use mqtt_message::MQTTTypeCode;

pub(crate) fn buffer(name: &str) -> Option<&'static str> {
    if let Some(frame) = ["frame:pdu", "frame:header", "frame:data"].into_iter().find(|s| *s == name) {
        return Some(frame);
    }
    ["connect.protocol_string", "connect.clientid", "connect.username", "connect.password",
     "connect.willtopic", "connect.willmessage", "publish.topic", "publish.message",
     "subscribe.topic", "unsubscribe.topic"].into_iter().find(|s| name.strip_prefix("mqtt.") == Some(*s))
}

impl Transaction {
    pub fn matches(&self, field: &str, test: impl Fn(&[u8]) -> bool) -> bool {
        // The configured limit counts topics across all messages in this transaction.
        let messages = &self.inner.msg;
        match field {
            "subscribe.topic" => return detect::subscribe_topics(messages)
                .take(self.topic_limits[0]).any(|v| test(v.as_bytes())),
            "unsubscribe.topic" => return detect::unsubscribe_topics(messages)
                .take(self.topic_limits[1]).any(|v| test(v.as_bytes())),
            _ => {}
        }
        // Single-value CONNECT and PUBLISH buffers are only published
        // for nonempty fields. A zero-length client ID is an absent list.
        let test = |data: &[u8]| !data.is_empty() && test(data);
        messages.iter().any(|m| match (&m.op, field) {
            (Op::CONNECT(c), "connect.protocol_string") => test(c.protocol_string.as_bytes()),
            (Op::CONNECT(c), "connect.clientid") => test(c.client_id.as_bytes()),
            (Op::CONNECT(c), "connect.username") => c.username.as_ref().is_some_and(|s| test(s.as_bytes())),
            (Op::CONNECT(c), "connect.password") => c.password.as_deref().is_some_and(test),
            (Op::CONNECT(c), "connect.willtopic") => c.will_topic.as_ref().is_some_and(|s| test(s.as_bytes())),
            (Op::CONNECT(c), "connect.willmessage") => c.will_message.as_deref().is_some_and(test),
            (Op::PUBLISH(p), "publish.topic") => test(p.topic.as_bytes()),
            (Op::PUBLISH(p), "publish.message") => test(&p.message),
            _ => false,
        })
    }
}

pub(crate) enum Field {
    Version(DetectUintData<u8>),
    Reason(DetectUintArrayData<u8>),
    Qos(u8),
    SessionPresent(bool),
    Flags(DetectUintData<u8>),
    ConnectFlags(DetectUintData<u8>),
    Type(DetectUintArrayData<u8>),
    Event(String),
}

impl Field {
    pub fn parse(option: &str) -> anyhow::Result<Option<Self>> {
        let Some((key, val)) = option.split_once(':') else { return Ok(None) };
        let val = val.trim();
        Ok(Some(match key {
            "app-layer-event" if val.starts_with("mqtt.") => {
                let name = &val[5..];
                ensure!(matches!(name, "malformed_traffic" | "missing_connect" | "missing_publish" |
                    "missing_subscribe" | "missing_unsubscribe" | "missing_msg_id" | "double_connect" |
                    "unintroduced_message" | "invalid_qos_level" | "unassigned_msg_type" |
                    "too_many_properties" | "too_many_messages" | "too_many_transactions"), "unknown MQTT event");
                Self::Event(name.to_owned())
            }
            "mqtt.type" => Self::Type(detect_parse_array_uint_enum::<u8, MQTTTypeCode>(val)
                .context("invalid MQTT type")?),
            "mqtt.flags" => Self::Flags(detect::mqtt_flags_parse(val).context("invalid MQTT flags")?),
            "mqtt.connect.flags" => Self::ConnectFlags(detect::mqtt_connflags_parse(val)
                .context("invalid MQTT CONNECT flags")?),
            "mqtt.connack.session_present" => Self::SessionPresent(match val.parse::<u8>()? {
                0 => false, 1 => true, _ => anyhow::bail!("invalid MQTT session present flag"),
            }),
            "mqtt.qos" => Self::Qos(detect::mqtt_qos_parse(val).context("invalid MQTT QoS")?),
            "mqtt.protocol_version" => Self::Version(detect_parse_uint(val).ok()
                .context("invalid MQTT protocol version")?.1),
            "mqtt.reason_code" => Self::Reason(detect_parse_array_uint(val).context("invalid MQTT reason code")?),
            _ => return Ok(None),
        }))
    }

    pub fn matches(&self, tx: &Transaction) -> bool {
        let messages = &tx.inner.msg;
        match self {
            Self::Version(c) => detect_match_uint(c, tx.version),
            Self::Event(name) => tx.events.contains(&name.as_str()),
            Self::Type(c) => detect::mqtt_tx_has_type(messages, c, tx.complete) == 1,
            Self::SessionPresent(want) => tx.reverse && messages.iter().any(|m|
                matches!(&m.op, Op::CONNACK(reply) if reply.session_present == *want)),
            Self::Qos(qos) => detect::mqtt_tx_has_qos(messages, *qos) == 1,
            Self::Flags(c) => detect::mqtt_tx_has_flags(messages, c) == 1,
            Self::ConnectFlags(c) => detect::mqtt_tx_has_conn_flags(messages, c) == 1,
            Self::Reason(c) => detect::mqtt_reason_matches(messages, c, tx.complete) == 1,
        }
    }
}

struct Frame {
    id: u64,
    kind: &'static str,
    start: u64,
    length: u64,
    data: Vec<u8>,
}

impl Frame {
    fn view(&self) -> crate::frames::Frame<'_> {
        let bytes = &self.data[..self.data.len().min(4095)];
        crate::frames::Frame { kind: self.kind, id: self.id, offset: self.start, length: self.length,
            bytes, complete: true, tx: None }
    }
}

#[derive(Default)]
struct Frames {
    enabled: bool,
    kinds: [bool; 3],
    log: bool,
    id: u64,
    offset: u64,
    fin: bool,
    updated: bool,
    failed: bool,
    received: u64,
    queued: Vec<Frame>,
    retained: usize,
}

impl Frames {
    fn retire(&mut self) {
        *self = Self { fin: self.fin, ..Self::default() };
    }

    fn record(&mut self, bytes: &[u8], pos: usize, size: usize, remaining: usize) {
        if !self.enabled { return }
        // Header and data offsets in the reference use the start of the
        // delivered TCP slice, even when it contains several MQTT PDUs.
        let parts = [("pdu", pos, size), ("header", 0, 2), ("data", 2, remaining)];
        for (on, (kind, start, length)) in self.kinds.into_iter().zip(parts).take(if size == 0 { 1 } else { 3 }) {
            if !on { continue }
            self.id += 1;
            if self.queued.len() >= 1024 || self.retained + length > MAX_BUFFERED { continue }
            let Some(data) = bytes.get(start..start + length) else { continue };
            self.queued.push(Frame { id: self.id, kind, start: self.offset + start as u64,
                length: length as u64, data: data.to_vec() });
            self.retained += length;
        }
    }

    fn emit(&mut self, flow: &mut Flow, reverse: bool, number: Option<u64>, rules: Selection<'_>,
            counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
        use crate::frames::{End, Event};
        if !self.enabled { return Ok(()) }
        let dir = usize::from(reverse);
        let end = match number {
            None => Some(End::Timeout),
            Some(n) if self.failed => Some(End::ParserError(n)),
            Some(n) if (self.fin || flow.flags[dir] & 4 != 0) && flow.tcp_state == "closed" => Some(End::Ack(n)),
            _ => None,
        };
        let mut preview = None;
        if std::mem::take(&mut self.updated) || end.is_some() {
            preview = crate::frames::inspect_stream_end(flow, dir, "mqtt", end, rules.mqtt());
        } else if let Some(stream) = &mut flow.streams[dir] {
            stream.slide_frame(flow.progress[1 - dir].last_ack());
        }
        let mut batch = crate::rules::FrameBatch::new(flow, reverse);
        for (rank, rule) in rules.mqtt() {
            if let Some(view) = preview.as_ref().filter(|v| v.matched(rank)) {
                view.alert(flow, number, rule, counts, output)?;
            }
            let Some(kind) = rule.mqtt_frame() else { continue };
            if self.failed { continue }
            for frame in &self.queued {
                if frame.kind != kind || frame.data.is_empty() ||
                        !batch.allows(rule, frame.id, &frame.data) ||
                        !rule.matches_mqtt_frame(flow, reverse, &frame.data) { continue }
                if !rule.frame_alert(flow, reverse, counts) { continue }
                output.application_frame(Event { flow, number, reverse, protocol: "mqtt",
                    frame: frame.view(), rule: Some(rule) })?;
            }
        }
        if self.log {
            if let Some(view) = preview {
                view.log_frame(flow, number, output)?;
            }
            for frame in &self.queued {
                output.application_frame(Event { flow, number, reverse, protocol: "mqtt",
                    frame: frame.view(), rule: None })?;
            }
        }
        self.queued.clear();
        self.retained = 0;
        if end.is_some() { self.retire(); }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_waits_for_the_fixed_header() {
        assert!(!probe(&[0x10]));
        assert!(probe(&[0x10, 14]));
        assert!(probe(&[0xc0, 0]));
        assert!(!probe(&[0, 0]));
        assert!(!probe(&[0x36, 0]));
    }

    #[test]
    fn split_and_skip_preserves_next_pdu() {
        let mut state = State::new(Limits { length: 4, ..Limits::default() }, false, &[]);
        let mut n = 0;
        assert_eq!(state.consume(&[0x30], 0, &mut n), 0);
        assert_eq!(state.consume(&[0x30, 6, 0, 1], 0, &mut n), 4);
        assert_eq!(state.skip, [4, 0]);
        assert_eq!(state.consume(b"data\xc0\0", 0, &mut n), 6);
        assert_eq!(n, 2);
        assert_eq!(state.pending[0].value(false, 4).unwrap()["publish"]["skipped_length"], 8);
        assert!(state.pending[1].value(false, 4).unwrap()["pingreq"].is_object());
    }

    #[test]
    fn skipped_message_reserves_one_pdu_without_copying_its_body() {
        let mut state = State::new(Limits { length: 4, ..Limits::default() }, true, &[]);
        let mut n = 0;
        state.consume(&[0x30, 6, 0, 1], 0, &mut n);
        assert_eq!(state.frames[0].retained, 0);
        state.consume(b"data\xc0\0", 0, &mut n);
        let frames = &state.frames[0].queued;
        assert_eq!(frames.len(), 4);
        assert_eq!((frames[0].id, frames[0].length), (2, 0));
        assert_eq!((frames[1].id, frames[1].start, frames[1].length), (3, 8, 2));
        assert_eq!(frames[2].kind, "header");
        assert_eq!(frames[3].kind, "data");
    }

    #[test]
    fn replies_match_identifiers_out_of_order() {
        let mut state = State::new(Limits { length: 1024, ..Limits::default() }, false, &[]);
        let mut n = 0;
        state.consume(b"\x32\x05\x00\x01a\x00\x01\x32\x05\x00\x01b\x00\x02", 0, &mut n);
        state.consume(b"\x40\x02\x00\x02", 1, &mut n);
        assert_eq!(n, 2);
        assert!(!state.pending[0].complete);
        assert!(state.pending[1].complete);
        assert_eq!(state.pending[1].value(false, 1024).unwrap()["puback"]["message_id"], 2);
    }

    #[test]
    fn qos_two_limit_keeps_the_acknowledgement_and_counts_each_overflow() {
        for (limit, kept, errors) in [(0, 2, 2), (1, 2, 2), (2, 3, 1), (3, 4, 0)] {
            let mut state = State::new(Limits { messages: limit, ..Default::default() }, false, &[]);
            state.connected = true;
            let mut next = 0;
            state.consume(b"\x34\x05\x00\x01a\x00\x01", 0, &mut next);
            state.consume(b"\x50\x02\x00\x01", 1, &mut next);
            state.consume(b"\x62\x02\x00\x01", 0, &mut next);
            assert!(!state.pending[0].complete);
            state.consume(b"\x70\x02\x00\x01", 1, &mut next);
            assert_eq!(next, 1);
            let tx = &state.pending[0];
            assert!(tx.complete);
            assert_eq!(tx.events, vec!["too_many_messages"; errors]);
            assert_eq!(tx.inner.msg.len(), kept);
            assert_eq!(tx.value(false, 1024).unwrap()["pubcomp"]["message_id"], 1);
        }
    }

    #[test]
    fn session_present_inspects_server_transactions() {
        let mut state = State::new(Limits { length: 1024, ..Limits::default() }, false, &[]);
        let mut next = 0;
        state.consume(b"\x20\x02\x01\x00", 1, &mut next);
        assert!(Field::SessionPresent(true).matches(&state.pending[0]));
        assert!(!Field::SessionPresent(false).matches(&state.pending[0]));
    }

    #[test]
    fn topic_match_limits_and_indexed_tests() {
        let make_state = |subscribe: &str, unsubscribe: &str| {
            let policy = crate::flow::Policy::from_config(&[
                ("app-layer.protocols.mqtt.subscribe-topic-match-limit".into(), subscribe.into()),
                ("app-layer.protocols.mqtt.unsubscribe-topic-match-limit".into(), unsubscribe.into()),
            ].into()).unwrap();
            let mut state = State::new(policy.mqtt_limit.unwrap(), false, &[]);
            let mut next = 0;
            state.consume(b"\x82\x0a\x00\x01\x00\x01a\x00\x00\x01b\x01", 0, &mut next);
            state.consume(b"\x90\x04\x00\x01\x00\x01", 1, &mut next);
            state.consume(b"\xa2\x08\x00\x02\x00\x01a\x00\x01b", 0, &mut next);
            state
        };
        let state = make_state("1", "0");
        let sub = &state.pending[0];
        assert!(sub.matches("subscribe.topic", |v| v == b"a"));
        assert!(!sub.matches("subscribe.topic", |v| v == b"b"));
        assert!(state.pending[1].matches("unsubscribe.topic", |v| v == b"b"));
        let matches = |rule| Field::parse(rule).unwrap().unwrap().matches(sub);
        assert!(matches("mqtt.type:SUBACK,-1"));
        assert!(!matches("mqtt.type:SUBSCRIBE,1"));
        assert!(matches("mqtt.type:count 2"));
        assert!(matches("mqtt.reason_code:1,1"));
        assert!(!matches("mqtt.reason_code:1,0"));
        let state = make_state("-1", "1");
        assert!(state.pending[0].matches("subscribe.topic", |v| v == b"b"));
        assert!(!state.pending[1].matches("unsubscribe.topic", |v| v == b"b"));
    }

    #[test]
    fn reject_ambiguous_match_domains() {
        for option in ["mqtt.connack.session_present:2", "mqtt.connack.session_present:true",
                       "mqtt.qos:3", "mqtt.flags:dup,!dup", "mqtt.type:unknown",
                       "frame:pdu; content:\"a\"; mqtt.type:CONNECT"] {
            assert!(Rule::parse(&format!("alert mqtt any any -> any any ({option}; sid:1;)")).is_err());
        }
    }
}
