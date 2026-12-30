// The parser uses these two module paths in both applications.
#[allow(clippy::module_inception, clippy::upper_case_acronyms)]
pub mod dns {
    use bitflags::bitflags;
    use suricata_derive::NativeAppLayerEvent as AppLayerEvent;
    pub(crate) use crate::detect::EnumString;

    include!("../rust/src/dns/event.rs");

    macro_rules! dns_enum {
        ($name:ident { $($variant:ident = $number:tt),* $(,)? }) => {
            #[derive(Clone, Debug, suricata_derive::EnumStringU16)]
            pub enum $name { $($variant = $number),* }

            impl $name {
                pub(crate) fn display(code: u16) -> std::borrow::Cow<'static, str> {
                    use std::borrow::Cow;
                    match code {
                        $($number => Cow::Borrowed(stringify!($variant)),)*
                        _ => Cow::Owned(code.to_string()),
                    }
                }

                pub fn label(code: u16) -> String { Self::display(code).into_owned() }
            }
        };
    }

    include!("../rust/src/dns/types.rs");

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::dns::parse;
        include!("../rust/src/dns/test_data.rs");
        include!("dns/legacy.rs");
    }
}

#[path = "../rust/src/dns/parser.rs"]
mod parser;
mod frames;
#[path = "dns_detect.rs"]
pub(crate) mod detect;
#[path = "../rust/src/dns/probe.rs"]
pub(crate) mod probe;

pub use dns::*;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Kind {
    #[default]
    Dns,
    Llmnr,
    Mdns,
}

pub const COUNTERS: [&str; 5] = ["dns_udp", "dns_tcp", "llmnr_udp", "llmnr_tcp", "mdns"];

impl Kind {
    pub fn counter(self, transport: usize) -> usize {
        match self { Self::Dns => transport, Self::Llmnr => 2 + transport, Self::Mdns => 4 }
    }

    pub fn name(self) -> &'static str {
        match self { Self::Dns => "dns", Self::Llmnr => "llmnr", Self::Mdns => "mdns" }
    }

    pub fn parse(name: &str) -> Option<Self> {
        match name { "dns" => Some(Self::Dns), "llmnr" => Some(Self::Llmnr),
            "mdns" => Some(Self::Mdns), _ => None }
    }
}

#[derive(Debug)]
pub struct Message {
    pub kind: Kind,
    pub bytes: Vec<u8>,
    pub wire_len: usize,
    pub frame: u64,
    pub offset: u64,
    pub next_log: Option<serde_json::Value>,
    pub packet_alerts: u16,
    wire: DNSMessage,
    pub events: Vec<&'static str>,
}

impl std::ops::Deref for Message {
    type Target = DNSMessage;
    fn deref(&self) -> &Self::Target { &self.wire }
}

pub fn parse(data: &[u8], reverse: bool) -> Option<Message> {
    let (rest, header) = parser::dns_parse_header(data).ok()?;
    let (_, (wire, flags)) = parser::dns_parse_body(rest, data, header).ok()?;
    let bits = wire.header.flags;
    let mut events = Vec::new();
    if wire.invalid_additionals { events.push(DNSEvent::InvalidAdditionals.as_str()); }
    if wire.invalid_authorities { events.push(DNSEvent::InvalidAuthorities.as_str()); }
    if reverse && bits & 0x8000 == 0 { events.push(DNSEvent::NotResponse.as_str()); }
    if !reverse && bits & 0x8000 != 0 { events.push(DNSEvent::NotRequest.as_str()); }
    if bits & 0x40 != 0 { events.push(DNSEvent::ZFlagSet.as_str()); }
    if (bits >> 11) & 15 >= 7 { events.push(DNSEvent::InvalidOpcode.as_str()); }
    if flags.contains(DNSNameFlags::TRUNCATED) { events.push(DNSEvent::NameTooLong.as_str()); }
    if flags.contains(DNSNameFlags::INFINITE_LOOP) { events.push(DNSEvent::InfiniteLoop.as_str()); }
    if flags.contains(DNSNameFlags::LABEL_LIMIT) { events.push(DNSEvent::TooManyLabels.as_str()); }
    Some(Message { kind: Kind::Dns, packet_alerts: 0, wire, events, wire_len: data.len(), frame: 0, offset: 0, bytes: Vec::new(), next_log: None })
}

#[derive(Default)]
pub(crate) struct State {
    pub kind: Kind,
    pub detect_only: bool,
    pub pending: [Vec<(u64, Message)>; 2],
    pub(crate) final_inspection: crate::rules::FinalInspection,
    pub frames: [u64; 2],
    resync: [bool; 2],
    log_frames: bool,
    pub history: [Vec<u8>; 2],
    pub retained: [usize; 2],
    first_query: Option<u16>,
    config: Option<Box<LogConfig>>,
}

impl State {
    pub(crate) fn record_packet_alerts(&mut self, id: u64, alerts: u16) {
        for pending in &mut self.pending {
            if let Some((_, msg)) = pending.last_mut().filter(|(tx, _)| *tx == id) {
                msg.packet_alerts = alerts;
            }
        }
    }
}

// DNS requests and replies have separate transaction IDs. Carry the request
// setting to one reply using the wire ID and the parser's 500-entry history.
#[derive(Default)]
struct LogConfig {
    pending: std::collections::HashSet<u16>,
    order: std::collections::VecDeque<u16>,
}

impl LogConfig {
    fn add(&mut self, id: u16) {
        if self.order.len() == 500 {
            if let Some(oldest) = self.order.pop_front() { self.pending.remove(&oldest); }
        }
        self.order.push_back(id);
        self.pending.insert(id);
    }
}

impl Message {
    pub(crate) fn alert_log(&self, id: u64) -> serde_json::Value {
        if self.kind == Kind::Dns {
            crate::dns_eve::Settings::alert(self, id)
        } else { crate::dns_eve::local(self) }
    }

    pub(crate) fn packet_tx(&self, id: u64) -> crate::driver::DatagramTx {
        let log = self.alert_log(id);
        crate::driver::DatagramTx {
            app: crate::app_proto::App::dns(self.kind), id, log, alerts: self.packet_alerts,
        }
    }

    pub(crate) fn metadata(&self, tracked: Option<(&Flow, bool)>, id: u64) -> serde_json::Value {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use serde_json::json;
        let reverse = tracked.is_some_and(|(_, d)| d);
        let tcp = tracked.is_some_and(|(flow, _)| flow.proto == Protocol::Tcp);
        let bytes = &self.bytes[..self.bytes.len().min(if tcp { 4095 } else { 256 })];
        let mut preview = Vec::new();
        let payload = if let Some((flow, dir)) = tracked.filter(|_| tcp) {
            let frame = crate::frames::Frame { kind: "pdu", id: self.frame, offset: self.offset,
                length: self.bytes.len() as u64, bytes, complete: true, tx: Some(id + 1) };
            frame.acknowledged(flow, usize::from(dir), &mut preview).bytes
        } else { bytes };
        let text: String = payload.iter().map(|&b| if b.is_ascii_graphic() || matches!(b, b' ' | b'\n' | b'\r') {
            b as char
        } else { '.' }).collect();
        let mut row = json!({"type":"pdu", "id":self.frame, "length":self.bytes.len(),
            "direction":if reverse { "toclient" } else { "toserver" }, "tx_id":id + 1,
            "payload":STANDARD.encode(payload), "payload_printable":text, "complete":true});
        if tcp { row["stream_offset"] = json!(self.offset); }
        row
    }
}

use crate::decode::{Packet, Protocol};
use crate::driver::{Alert, Replay, Sink, Stats, Transaction};
use crate::flow::Flow;
use crate::rules::Selection;

pub(crate) struct Input<'a> {
    pub firewall: Option<&'a crate::firewall::Firewall>,
    pub kind: Kind,
    pub packet: Packet<'a>,
    pub wire: crate::decoder_events::Wire<'a>,
    pub reassembled: bool,
}

// ACK delivery logs the peer's messages on this packet, but detection
// inspects transactions for the current direction. Inline delivery and
// datagrams log and inspect each message in the same pass.
#[allow(clippy::too_many_arguments)]
pub(crate) fn packet(flow: &mut Flow, input: Input, reverse: bool, replay: &Replay,
                    selected: Selection<'_>, counts: &mut Stats, output: &mut impl Sink,
                    inspect_rules: &mut crate::driver::Inspection) -> std::io::Result<bool> {
    let rules = selected.rules;
    let Input { firewall, kind, packet, wire, reassembled } = input;
    let crate::decoder_events::Wire { time, frame, link, .. } = wire;
    let (inline, budget, chunk) = (replay.inline, replay.budget, replay.chunk);
    let mut source = packet;
    if packet.proto == Protocol::Tcp && !inline {
        std::mem::swap(&mut source.src, &mut source.dst);
        source.ports.reverse();
    }
    let transport = usize::from(packet.proto == Protocol::Tcp);
    let counter = kind.counter(transport);
    if kind == Kind::Dns && transport == 0 && flow.dns.is_none() &&
            !probe::probe(packet.payload, packet.payload.len()).0 {
        return Ok(false)
    }
    let streams = &mut flow.streams;
    let direction = reverse ^ (packet.proto == Protocol::Tcp && !inline);
    let mut state = flow.dns.take().unwrap_or_default();
    state.kind = kind;
    let dir = usize::from(reverse);
    let mut inspect = std::mem::take(&mut state.pending[dir]);
    state.retained[dir] = 0;
    let requirements = selected.dns_requirements();
    let frame_rules = requirements.frames(kind, replay.log_frames);
    let payload = replay.log_frames || output.dns_bytes() || requirements.payload;
    state.log_frames = replay.log_frames;
    let stream_frame = transport == 1 && (replay.log_frames || requirements.stream(kind));
    let mut messages = Vec::new();
    let mut consume = |offset: u64, bytes: &[u8]| {
        if transport == 1 && !bytes.is_empty() {
            flow.session.trigger_raw(flow.raw.as_deref_mut(), usize::from(direction));
        }
        if let Some(mut message) = parse(bytes, direction) {
            message.kind = kind;
            if kind != Kind::Dns {
                message.events.retain(|e| !matches!(*e, "not_request" | "not_response" | "z_flag_set"));
            }
            if message.invalid_authorities || message.invalid_additionals {
                counts.events.increment("dns.invalid_section");
            }
            let dir = usize::from(direction);
            state.frames[dir] += 1;
            message.frame = state.frames[dir] + u64::from(stream_frame);
            message.offset = offset;
            if payload { message.bytes.extend_from_slice(bytes); }
            let id = flow.transactions;
            flow.transactions += 1;
            messages.push((id, message));
        } else if transport == 1 {
            // The DNS, mDNS and LLMNR datagram adapters consume an
            // unparseable message without failing the parser callback.
            counts.dns_errors[counter] += 1;
        }
        Ok(())
    };
    match packet.proto {
        Protocol::Udp => consume(0, packet.payload)?,
        Protocol::Tcp => {
            let dir = usize::from(reverse);
            let stream = streams[dir].get_or_insert_with(|| Box::new(budget.stream()));
            stream.observe(kind.name(), replay, rules);
            stream.accept(&packet);
            let side = usize::from(direction);
            let ack = if inline { stream.inline_edge(flow.progress[1-dir].last_ack()) }
                else { Some(u32::from_be_bytes(packet.header[8..12].try_into().unwrap())) };
            if inline || packet.header[13] & 0x10 != 0 {
                if let Some(source) = streams[side].as_mut() {
                    let gaps = source.deliver(ack, &mut state.resync[side], |bytes| {
                        let (valid, _, partial) = probe::probe_tcp(bytes);
                        valid || partial
                    }, consume)?;
                    flow.gap[side] |= gaps != 0;
                    flow.gap_count[side] += gaps;
                }
            }
        }
        _ => {}
    }
    if !messages.is_empty() {
        // UDP accounts only the first probe of the flow. A reply
        // may select DNS later and still produce parsed transactions.
        if messages[0].0 == 0 && (transport == 1 || flow.detection.first_datagram()) {
            if transport == 1 && matches!(kind, Kind::Dns | Kind::Llmnr) {
                flow.detection.defer_counter(crate::app_proto::App::dns(kind));
            } else {
                counts.dns_flows[counter] += 1;
            }
        }
        // Firewall verdicts can end packet processing before the
        // detection pass. A parsed message in each direction already
        // resolves the pending TCP protocol count.
        if transport == 1 && !state.frames.contains(&0) {
            flow.detection.count_pending(counts);
        }
        counts.dns_tx[counter] += messages.len() as u64;
    }
    let passive = packet.proto == Protocol::Tcp && !inline;
    let app = crate::app_proto::App::dns(kind);
    if transport == 0 && !messages.is_empty() { flow.detection.select_datagram(app); }
    let packet_rules = selected.packet_app(app) || replay.guess_tx && !selected.rules.is_empty();
    let mixed = packet.proto == Protocol::Udp && packet_rules;
    if transport == 1 && frame_rules {
        if passive { frames::link(&mut inspect, messages.first()); }
        else { frames::link(&mut messages, None); }
    }
    // Apply the request policy when a response is parsed. A passive
    // TCP ACK can also deliver an earlier request to inspection below.
    // Its policy cannot apply retroactively to this batch of replies.
    let mut disabled = std::collections::BTreeSet::new();
    if let Some(config) = state.config.as_mut() {
        for (id, message) in &messages {
            if message.header.flags & 0x8000 != 0 && config.pending.remove(&message.header.tx_id) {
                disabled.insert(*id);
            }
        }
    }
    // A response packet may match before passive reassembly delivers
    // its bytes on the peer ACK. Keep the wire ID of transaction zero
    // until its response has arrived, without retaining the message.
    for (id, message) in &messages {
        if kind != Kind::Dns { continue }
        if *id == 0 && message.header.flags & 0x8000 == 0 {
            state.first_query = Some(message.header.tx_id);
        } else if message.header.flags & 0x8000 != 0 && state.first_query == Some(message.header.tx_id) {
            state.first_query = None;
        }
    }
    if !flow.log_tx(app, 0) {
        disabled.insert(0);
        if let Some(id) = state.first_query.take() {
            state.config.get_or_insert_with(Default::default).add(id);
        }
    }
    let ready = if passive { &mut inspect } else { &mut messages };
    let mut hits = Vec::new();
    let mut blocked = false;
    if let Some(fw) = firewall.filter(|_| !ready.is_empty()) {
        flow.dns = Some(state);
        blocked = fw.filter_message(flow, &packet, reverse, (replay, &wire), counts, output)?;
        state = flow.dns.take().unwrap();
    }
    let mut candidates = Vec::new();
    for (index, (id, message)) in ready.iter_mut().enumerate() {
        if blocked { break }
        if let Some(fw) = firewall {
            if fw.message(flow, &packet, reverse, crate::firewall::Message::Dns(*id, message), counts, output)? {
                blocked = true;
                break;
            }
            if flow.bypassed { break }
        }
        // DNS frames start at the message, but the TCP stream includes
        // the length prefix. Inline inspection also retains earlier PDUs
        // within the raw window.
        let history = &mut state.history[dir];
        if packet.proto == Protocol::Tcp && requirements.history {
            if !inline { history.clear(); }
            history.extend_from_slice(&(message.bytes.len() as u16).to_be_bytes());
            history.extend_from_slice(&message.bytes);
            if inline {
                let discard = history.len().saturating_sub(chunk[dir].clamp(1, 256 * 1024));
                history.drain(..discard);
            }
        }
        let bits = crate::hooks::Bits::default();
        for (rank, rule) in selected.dns(flow, reverse, message, history, &mut candidates) {
            if inspect_rules.passed(rank) { break }
            let mut current = packet;
            if rule.related_frame("dns") == Some("pdu") {
                if !requirements.related(kind, replay.log_frames) ||
                        !rule.matches_frame(flow, reverse, &message.bytes) { continue }
            } else {
                current.payload = if history.is_empty() || rule.dns_frame { &message.bytes } else { history };
                if !rule.matches(&current, Some((flow, reverse)), Some(message)) { continue }
            }
            if let Some(script) = &rule.script {
                let event = if rule.dns_packet_script() {
                    crate::lua::Event::DnsPacket(message, &packet, wire)
                } else { crate::lua::Event::Dns(message) };
                if !script.matches(rule, Some(flow), event) { continue }
            }
            let defer_frame = transport == 1 && rule.dns_pdu();
            if !defer_frame && !inspect_rules.publish(rule, rank, flow, reverse, Some(&bits)) { continue }
            if rule.disables_tx_log() {
                disabled.insert(*id);
                if kind == Kind::Dns && message.header.flags & 0x8000 == 0 {
                    state.config.get_or_insert_with(Default::default).add(message.header.tx_id);
                }
            }
            if defer_frame {
                hits.push((rank, Some(index)));
                continue
            }
            let alert_id = *id as usize + usize::from(rule.dns_pdu());
            if !inspect_rules.matched(rule, rank, alert_id, flow, reverse, counts) { continue }
            if !rule.dns_pdu() && rule.guess_dns_transaction() {
                message.packet_alerts = message.packet_alerts.saturating_add(1);
            }
            let action = flow.app_alerts.rate_action(rank, None).unwrap_or(rule.action);
            let drop = counts.ips && action == crate::rules::Action::Drop;
            if mixed && inspect_rules.defer_dns_alert(rank, drop, counts) {
                // A deferred DNS record already has a packet queue entry.
                flow.app_alerts.defer(rank);
                continue
            }
            output.alert(Alert { interface: None, datagram: None, timestamp_carry: flow.packet_carry, reject: None, pre_flow: None, packet_verdict: None, packet_vars: None, time, frame, link, reassembled, packet: &packet, number: counts.packets,
                rule, blocked: drop,
                tracked: Some((flow, reverse)), dns: Some((*id, message)) })?;
        }
    }
    if transport == 1 && (stream_frame || frame_rules) &&
            (!ready.is_empty() || crate::frames::closes(flow, &packet)) {
        frames::deliver(flow, dir, kind, ready, hits, Some((&packet, wire, reassembled)),
            rules, inspect_rules, counts, output)?;
    }
    // A response picked up midstream owns its PDU even if this flow
    // has never seen a request (e.g. unicast replies to multicast LLMNR).
    if replay.log_frames {
        for (id, message) in ready {
            message.log_frame(flow, reverse, Some(counts.packets), *id, output)?;
        }
    }
    state.final_inspection.inspect(dir);
    if passive && !messages.is_empty() {
        state.final_inspection = crate::rules::FinalInspection::complete(selected, flow.ports[1], dir);
    }
    // UDP retains the parsed message through the final alert pass.
    // TCP advances the inspection cursor before that pass.
    if !mixed && packet_rules && replay.guess_tx {
        // A passive ACK can deliver a reply before the request has
        // passed inspection in this direction. Use the old cursor for
        // this packet, then advance it to the newly parsed messages.
        let current = if passive && !inspect.is_empty() { &inspect } else { &messages };
        if let [(id, message)] = current.as_slice() {
            inspect_rules.datagram(message.packet_tx(*id));
        }
    }
    // On a wire drop the drop logger runs before transaction loggers.
    // An ACK-driven parse logs the peer's traffic on a different packet.
    let deferred = if passive { None } else { inspect_rules.deferred_dns(mixed) };
    for (id, message) in &messages {
        for name in &message.events {
            output.anomaly(flow, Some(counts.packets), reverse, kind.name(), name, *id as usize)?;
        }
        if deferred.is_some() || disabled.contains(id) { continue }
        log(flow, &source, wire, *id, message, output)?;
    }
    if let Some(logs) = deferred {
        logs.extend(messages.into_iter().map(|(id, msg)| (id, msg, !disabled.contains(&id))));
    } else if passive && (replay.log_frames || requirements.inspects(kind) ||
            replay.guess_tx && packet_rules) {
        let peer = usize::from(direction);
        let pending = &mut state.pending[peer];
        for (id, message) in messages {
            let size = message.wire_len;
            if pending.len() >= 256 || state.retained[peer] + size > 256 * 1024 { break }
            state.retained[peer] += size;
            pending.push((id, message));
        }
    }
    flow.dns = Some(state);
    Ok(blocked)
}

pub(crate) fn log(flow: &Flow, packet: &Packet, wire: crate::decoder_events::Wire,
                  id: u64, message: &Message, output: &mut impl Sink) -> std::io::Result<()> {
    output.dns(Transaction { flow, wire, time: wire.time, packet, number: wire.number,
        flow_id: flow.public_id, id, message })
}

pub(crate) fn finish(flow: &mut Flow, selected: Selection<'_>, counts: &mut Stats,
                     output: &mut impl Sink, inspect_rules: &mut crate::driver::Inspection) -> std::io::Result<()> {
    let Some(state) = &mut flow.dns else { return Ok(()) };
    if flow.proto == Protocol::Tcp && flow.session.midstream && flow.packets[1] != 0 && flow.transactions == 0 &&
            flow.streams.iter().flatten().any(|s| {
                let bytes = s.pending();
                !bytes.is_empty() && matches!(probe::probe_tcp(bytes), (false, _, false))
            }) {
        flow.detection.finish_unknown(false);
    }
    let log_frames = state.log_frames;
    let requirements = selected.dns_requirements();
    let kind = state.kind;
    let mut candidates = Vec::new();
    for (dir, mut pending) in std::mem::take(&mut state.pending).into_iter().enumerate() {
        let mut hits = Vec::new();
        if !pending.is_empty() && requirements.frames(kind, log_frames) {
            frames::link(&mut pending, None);
        }
        for (index, (id, msg)) in pending.iter().enumerate() {
            let bits = crate::hooks::Bits::default();
            for (rank, rule) in selected.dns(flow, dir == 1, msg, &[], &mut candidates) {
                if rule.related_frame("dns") == Some("pdu") {
                    if requirements.related(kind, log_frames) && rule.matches_frame(flow, dir == 1, &msg.bytes) {
                        hits.push((rank, Some(index)));
                    }
                    continue
                }
                if !rule.dns_timeout(flow, dir == 1, msg) { continue }
                if rule.script.as_ref().is_some_and(|s| !s.matches(rule, Some(flow), crate::lua::Event::Dns(msg))) { continue }
                if rule.dns_frame {
                    hits.push((rank, Some(index)));
                    continue
                }
                if !inspect_rules.publish(rule, rank, flow, dir == 1, Some(&bits)) { continue }
                if !inspect_rules.matched(rule, rank, *id as usize, flow, dir == 1, counts) { continue }
                output.dns_timeout(flow, rule, dir == 1, *id, msg)?;
            }
        }
        if flow.proto == Protocol::Tcp {
            frames::deliver(flow, dir, kind, &pending, hits, None, selected.rules, inspect_rules, counts, output)?;
        }
        if log_frames {
            for (id, msg) in pending { msg.log_frame(flow, dir == 1, None, id, output)?; }
        }
        // Each direction is delivered on a distinct EOF packet.
        if dir == 0 && flow.proto == Protocol::Tcp { output.complete_packet()?; }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_names_use_distinct_flags() {
        let mut data = [0u8; 12];
        data[2] = 5;
        let mut msg = parse(&data, false).unwrap();
        msg.kind = Kind::Llmnr;
        let record = crate::dns_eve::local(&msg);
        assert_eq!(record["flags"], serde_json::json!(["c", "t"]));
        assert!(record.get("rcode").is_none());
        msg.kind = Kind::Mdns;
        let record = crate::dns_eve::local(&msg);
        assert_eq!(record["flags"], serde_json::json!(["aa", "rd"]));
        assert_eq!(record["rcode"], 0);
    }

    #[test]
    fn header_events_survive_parsing() {
        let mut data = [0u8; 12];
        data[2] = 9 << 3;
        data[3] = 0x40;
        let msg = parse(&data, false).unwrap();
        assert_eq!(msg.events, ["z_flag_set", "invalid_opcode"]);
        assert!(parse(&data[..11], false).is_none());
    }
}
