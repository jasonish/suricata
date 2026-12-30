//! Passive identification and handshake metadata. Stop parsing at NEWKEYS.
use crate::decode::Packet;
use crate::driver::{Replay, Sink, Stats};
use crate::encryption::EncryptionHandling::{ENCRYPTION_HANDLING_BYPASS, ENCRYPTION_HANDLING_FULL};
use crate::flow::Flow;
use crate::rules::{Rule, Selection};
use crate::ssh_parser as parser;
use std::io;

const MAX_BANNER: usize = 256;

#[cfg(test)]
mod legacy;

mod frames;

pub fn display(bytes: &[u8]) -> String {
    let end = bytes.len().min(MAX_BANNER);
    let mut value = String::from_utf8_lossy(&bytes[..end]).into_owned();
    if end < bytes.len() {
        value.push_str(&format!("[truncated {} additional bytes]", bytes.len() - end));
    }
    value
}

#[derive(Clone, Copy, PartialEq)]
pub enum Buffer { Protocol, Software, Hash(bool), Algorithms(bool) }

impl Buffer {
    pub fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "ssh.proto" => Self::Protocol,
            "ssh.software" => Self::Software,
            "ssh.hassh" => Self::Hash(false),
            "ssh.hassh.server" => Self::Hash(true),
            "ssh.hassh.string" => Self::Algorithms(false),
            "ssh.hassh.server.string" => Self::Algorithms(true),
            _ => return None,
        })
    }

    pub fn get(self, side: &Side, reverse: bool) -> Option<&[u8]> {
        let value = match self {
            Self::Protocol => &side.protocol,
            Self::Software => &side.software,
            Self::Hash(server) if server == reverse => &side.hash,
            Self::Algorithms(server) if server == reverse => &side.algorithms,
            _ => return None,
        };
        (!value.is_empty()).then_some(value)
    }
}

#[derive(Default)]
pub struct Side {
    pub protocol: Vec<u8>,
    pub software: Vec<u8>,
    pub hash: Vec<u8>,
    pub algorithms: Vec<u8>,
    pub failure: Option<(&'static str, &'static str)>,
    records: u64,
    pub(crate) identified: bool,
    waiting_eol: bool,
    pub long_banner: bool,
    pub long_kex_seen: bool,
    long_kex: bool,
    skip: usize,
    partial: Option<(u64, usize)>,
    waiting_kex: bool,
    pub(crate) partial_progress: usize,
    done: bool,
    updated: bool,
    pub new_keys: bool,
}

impl Side {
    pub fn progress(&self) -> usize {
        if self.new_keys { 2 } else { usize::from(!self.protocol.is_empty() && !self.waiting_eol) }
    }

    fn feed(&mut self, mut data: &[u8], reverse: bool, hassh: bool,
            mut visit: impl FnMut(u64, usize, &[u8])) -> usize {
        let len = data.len();
        self.partial_progress = 0;
        if self.done { return len }
        // Even a fragment retained for the next delivery updates the
        // transaction. A frozen direction has no further updates.
        self.updated = true;
        self.partial = None;
        self.waiting_kex = false;
        if self.waiting_eol {
            let Ok((rest, _)) = parser::ssh_parse_line(data) else { return len };
            self.waiting_eol = false;
            data = rest;
        } else if self.protocol.is_empty() {
            // Passive parsing starts when the peer acknowledges the
            // prefix. The rest of the identification line may come later.
            self.identified |= data.starts_with(b"SSH-");
            let (rest, line) = match parser::ssh_parse_line(data) {
                Ok(pair) => pair,
                Err(_) if len < MAX_BANNER => return 0,
                Err(_) => {
                    self.waiting_eol = true;
                    (&data[len..], data)
                }
            };
            let Ok((_, banner)) = parser::ssh_parse_banner(line) else {
                self.failure = Some(("invalid_banner", "banner"));
                self.done = true;
                return len;
            };
            self.long_banner = line.len() >= MAX_BANNER;
            self.protocol = banner.protover.to_vec();
            self.software = banner.swver.to_vec();
            data = rest;
        }
        while !data.is_empty() {
            if self.skip > 0 {
                let size = self.skip.min(data.len());
                self.skip -= size;
                data = &data[size..];
                continue;
            }
            let (rest, record) = match parser::ssh_parse_record(data) {
                Ok(record) => record,
                Err(nom8::Err::Incomplete(_)) => {
                    if let Ok((_, head)) = parser::ssh_parse_record_header(data) {
                        // The record callback is for complete messages.
                        // Frame inspection can start at the header.
                        self.partial = Some((self.records, len - data.len()));
                        // NEWKEYS switches this direction on the header,
                        // independently of when the final padding arrives.
                        if head.msg_code == parser::MessageCode::NewKeys {
                            self.new_keys = true;
                            self.done = true;
                            return len;
                        }
                        if head.pkt_len - 2 >= 65535 {
                            self.long_kex |= head.msg_code == parser::MessageCode::Kexinit && hassh;
                            self.records += 1;
                            self.skip = head.pkt_len as usize - (data.len() - 4);
                            return len;
                        }
                        self.waiting_kex = hassh && head.msg_code == parser::MessageCode::Kexinit;
                        // Keep the bytes for a later complete-record match.
                        // Only HASSH needs the body redelivered by TCP.
                        self.partial_progress = if self.waiting_kex { 6 } else { data.len() };
                    }
                    break;
                }
                Err(_) => {
                    self.failure = Some(("invalid_record", "kex"));
                    self.done = true;
                    return len;
                }
            };
            visit(self.records, len - data.len(), &data[..data.len() - rest.len()]);
            self.records += 1;
            match record.msg_code {
                parser::MessageCode::NewKeys | parser::MessageCode::Disconnect => {
                    self.new_keys = record.msg_code == parser::MessageCode::NewKeys;
                    self.done = true;
                    return len;
                }
                parser::MessageCode::Kexinit if hassh && self.hash.is_empty() => {
                    if let Ok((_, exchange)) = parser::ssh_parse_key_exchange(&data[6..data.len() - rest.len()]) {
                        exchange.generate_hassh(&mut self.algorithms, &mut self.hash, &reverse);
                    }
                }
                _ => {}
            }
            data = rest;
        }
        len - data.len()
    }
}

type Hits = std::collections::BTreeMap<(u32, u32), Vec<Option<Frame>>>;

// The parser numbers the enabled frame types within each record.
fn frame_bit(name: &str) -> u8 {
    match name { "record.hdr" => 1, "record.data" => 2, _ => 4 }
}

fn record(hits: &mut Hits, rule: &Rule, index: u64, offset: u64, pdu: &[u8], enabled: u8) {
    let key = (rule.gid, rule.sid);
    // A raw record rule signals once, a frame rule once per PDU.
    if hits.get(&key).is_some_and(|v| rule.ssh_frame.is_none() || v.len() >= 256) { return }
    let (start, data) = match rule.ssh_frame {
        Some("record.hdr") => (0, &pdu[..6]),
        Some("record.data") => (6, &pdu[6..]),
        _ => (0, pdu),
    };
    if rule.ssh_record_matches(data) {
        hits.entry(key).or_default().push(rule.ssh_frame.map(|name| Frame {
            name, offset: offset + start,
            id: u64::from(enabled >> 3) + index * u64::from((enabled & 7).count_ones()) +
                u64::from((enabled & (2 * frame_bit(name) - 1)).count_ones()),
            length: data.len() as u64, complete: true, bytes: data[..data.len().min(4096)].to_vec(),
        }));
    }
}

pub struct Frame {
    pub name: &'static str,
    pub id: u64,
    pub offset: u64,
    pub length: u64,
    pub complete: bool,
    pub bytes: Vec<u8>,
}

#[derive(Default)]
pub struct State {
    bits: crate::hooks::Bits,
    pub sides: [Side; 2],
    alerted: [std::collections::BTreeSet<(u32, u32)>; 2],
    logged: bool,
    pub packet_drop: bool,
    pending_banner_error: bool,
    empty_stream: Option<usize>,
    pub parser_error: bool,
    recognized: bool,
    full: bool,
    eof: [bool; 2],
    pub detect_end: bool,
    pub hook_eof: bool,
    hooks: crate::hooks::Session,
    pending: [Hits; 2],
    log_frames: bool,
    framing: bool,
    inline: bool,
    records: [frames::Records; 2],
    pub firewall_frames: Hits,
    pub(crate) policy_update: bool,
    hassh: bool,
}

impl State {
    pub(crate) fn awaiting_frame(&self, dir: usize) -> bool {
        self.inline && self.framing && !self.records[dir].opened() && self.records[1 - dir].opened()
    }

    fn encrypted(&self) -> bool {
        self.sides.iter().all(|s| s.new_keys)
    }

    fn failed(&self) -> bool {
        self.sides.iter().any(|s| s.failure.is_some())
    }

    pub(crate) fn full_frames(&self) -> bool { self.full && self.framing && self.encrypted() }

    pub(crate) fn request_closes(&self) -> bool {
        self.full && !self.logged && self.encrypted() && self.eof == [false, true]
    }

    fn stopped(&self) -> bool {
        self.failed() && !self.pending_banner_error
    }
}

// In full mode NEWKEYS does not end the transaction. An inline
// closing packet can set EOF on just one side. The other direction
// may be delivered later by the worker during shutdown.
pub(crate) fn eof(flow: &mut Flow, dir: usize, number: Option<u64>, output: &mut impl Sink) -> io::Result<()> {
    let Some(state) = flow.ssh.as_mut().filter(|s| s.full && s.encrypted()) else { return Ok(()) };
    state.eof[dir] = true;
    if state.eof[1 - dir] && (number.is_some() || !state.framing) { flush(flow, number, output)?; }
    Ok(())
}

pub(crate) fn timeout(flow: &mut Flow, dir: usize, rules: Selection<'_>, counts: &mut Stats,
        output: &mut impl Sink, inspection: &mut crate::driver::Inspection) -> io::Result<()> {
    if dir == 0 && flow.ssh.as_ref().is_some_and(|s| s.request_closes() && s.framing) {
        // The inline response already reached EOF on the wire. Finish
        // this packet's frames before retiring the only transaction.
        process(flow, (dir, None, None), rules, None, counts, output, inspection)?;
        deliver(flow, dir, None, rules, counts, output, inspection)?;
        flush(flow, None, output)?;
    }
    eof(flow, dir, None, output)
}

pub fn flush(flow: &mut Flow, number: Option<u64>, output: &mut impl Sink) -> io::Result<()> {
    if let Some(state) = flow.ssh.as_mut() {
        if !state.logged && state.sides.iter().any(|s| !s.protocol.is_empty()) {
            state.logged = true;
            if state.bits.log_enabled() && flow.log_tx(crate::app_proto::App::Ssh, 0) {
                output.ssh(flow, number, None, None)?;
            }
            // A synthetic log packet ends before the next directional
            // hook is inspected, even during a single flow drain.
            if number.is_none() { output.complete_packet()?; }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn packet(flow: &mut Flow, packet: &Packet, reverse: bool, replay: &Replay,
              rules: Selection<'_>, firewall: Option<&crate::firewall::Firewall>,
              counts: &mut Stats, output: &mut impl Sink, inspection: &mut crate::driver::Inspection) -> io::Result<()> {
    if replay.detect_only.identify(flow, crate::app_proto::App::Ssh, counts) { return Ok(()) }
    if packet.header[13] & 4 != 0 && flow.tcp_state != "closed" { return Ok(()) }
    let dir = usize::from(reverse);
    let share = flow.borrow_inline(replay, dir);
    let state = flow.ssh.get_or_insert_with(Default::default);
    state.firewall_frames.clear();
    state.policy_update = false;
    state.inline = replay.inline;
    state.full = replay.ssh_handling == ENCRYPTION_HANDLING_FULL;
    state.log_frames = replay.log_frames;
    state.framing = state.log_frames || rules.ssh().any(|(_, r)|
        r.ssh_frame.is_some() || r.stream_frame() == Some("ssh"));
    state.packet_drop = false;
    state.hassh |= replay.hassh || rules.ssh().any(|(_, r)| r.hassh());
    if !state.stopped() && (!state.sides[dir].done ||
            state.framing && (state.full || !replay.inline) && !state.detect_end && state.sides[dir].new_keys) {
        let stream = flow.streams[dir].get_or_insert_with(|| Box::new(replay.budget.stream()));
        stream.observe("ssh", replay, rules.rules);
        stream.accept_delivery(flow.raw.as_deref(), dir, packet, share && !state.framing);
    }
    let encrypted = state.encrypted();
    let inspect = if replay.inline { dir } else { 1 - dir };
    let ack = if replay.inline { None } else if packet.header[13] & 16 != 0 {
        Some(u32::from_be_bytes(packet.header[8..12].try_into().unwrap()))
    } else { return Ok(()) };
    process(flow, (inspect, ack, Some(counts.packets)), rules, firewall, counts, output, inspection)?;
    // ACK-based parsing sees the peer's bytes first. Inspect the resulting
    // transactions and frames on the next packet in their own direction, or at stream end.
    if !encrypted && flow.ssh.as_ref().unwrap().detect_end {
        let deferred = firewall.is_some() && !flow.firewall.accepted;
        // The synthetic log packets already see bypass counters. The
        // triggering packet is not part of the bypassed traffic.
        if replay.ssh_handling == ENCRYPTION_HANDLING_BYPASS { flow.bypassed = true; }
        // In passive mode the ACK ends inspection of the peer's
        // records. Inline, the current delivery still owns its prefix.
        if !replay.inline {
            if let Some(history) = &mut flow.payloads { history.retire(); }
        }
        // The protocol transition wakes both raw inspection groups.
        // Passive mode inspects their acknowledged bytes immediately.
        // Inline mode waits for the next data packet in each direction.
        for side in 0..2 { flow.trigger_raw(side); }
        let first = reverse ^ replay.inline;
        let wire_payload = replay.inline && flow.ssh.as_ref().unwrap().sides[dir].updated &&
            rules.ssh().any(|(_, rule)| rule.payload_prefilter());
        crate::driver::account_flush(flow, first, flow.end, counts, output)?;
        // The two stream-end pseudo packets have distinct alert
        // limits. Resume the triggering packet's budget afterwards.
        let wire = std::mem::take(&mut flow.app_alerts);
        let inspect_packets = rules.packet_app(crate::app_proto::App::Ssh) || flow.raw.is_some() ||
            rules.rules.iter().any(Rule::protocol_flush);
        let framing = flow.ssh.as_ref().unwrap().framing;
        // A passive rule can combine an acknowledged window with an
        // SSH field. Complete the first window before logging, but let
        // the other direction still inspect the same transaction.
        let pending_raw = inspect_packets && !replay.inline &&
            rules.ssh().any(|(_, r)| r.transaction_payload());
        // NEWKEYS ends inspection on two synthetic packets. Keep each
        // packet's alerts, frames and trace together through delivery.
        // Its decision cannot apply to the triggering wire ACK.
        let prior = flow.packet_action.take();
        for direction in [first, !first] {
            let side = usize::from(direction);
            if output.tcp_trace_enabled() {
                crate::driver::trace_change(flow, direction, direction != first, flow.end, output)?;
            }
            flow.app_alerts = Default::default();
            if inspect_packets {
                flow.protocol_switching = true;
                crate::stream::protocol_flush(flow, direction, rules, counts, output, None)?;
                inspection.protocol_flush(flow, direction, rules.rules, replay.guess_tx, counts, output)?;
                flow.protocol_switching = false;
                if !deferred && !pending_raw && !framing { flush(flow, None, output)?; }
            }
            // The inline parser already inspected the direction
            // that supplied NEWKEYS on the wire packet.
            if !replay.inline || direction != first {
                hook_alerts(flow, side, None, rules, counts, output, inspection)?;
            }
            deliver(flow, side, None, rules, counts, output, inspection)?;
            if !deferred { flush(flow, None, output)?; }
            output.complete_packet()?;
            if !replay.inline && crate::stream::segments::track_ssh(flow, side) {
                crate::stream::segments::prune(flow, side, replay);
            }
            flow.packet_action = None;
            flow.ssh.as_mut().unwrap().packet_drop = false;
        }
        flow.packet_action = prior;
        for side in [1 - dir, dir] {
            for rule in rules.ssh().map(|(_, r)| r).filter(|r| r.header.ssh && r.protocol_hostbits()) {
                if !rule.matches_ssh(flow, side) || !inspection.host_match(rule, flow, side == 1) { continue }
                let decision = rule.application_decision(flow, side == 1, counts);
                if decision == crate::threshold::Decision::Skip { continue }
                rule.vars.apply(&mut flow.vars);
                if rule.report_application_alert(flow, side == 1, counts, decision) {
                    flow.ssh.as_mut().unwrap().packet_drop = counts.ips && decision.action(rule.action) == crate::rules::Action::Drop;
                    output.ssh(flow, None, Some((rule, side == 1)), None)?;
                    flow.ssh.as_mut().unwrap().packet_drop = false;
                }
            }
        }
        flow.app_alerts = wire;
        // The raw match still belongs to the wire segment. Its alert
        // follows both synthetic stream-end packets, including traces.
        if wire_payload {
            transactions(flow, dir, Some(counts.packets), rules, counts, output, inspection, true)?;
        }
        if replay.ssh_handling == ENCRYPTION_HANDLING_BYPASS {
            // The transition belongs to the wire packet. Its packet
            // rules still run before later packets bypass the engine.
            flow.bypassed = false;
            flow.bypass_pending = true;
        }
    } else {
        // Full inspection keeps the transaction open after the metadata
        // parser stops. An inline segment can supply another raw match.
        // In passive mode the FIN itself only closes that direction.
        let state = flow.ssh.as_ref().unwrap();
        let data = if replay.inline { !packet.payload.is_empty() } else { packet.header[13] & 1 == 0 };
        let raw = data && state.full && state.sides[dir].new_keys && !state.sides[dir].updated &&
            flow.raw.as_ref().is_some_and(|r| r.transaction_ready(dir));
        deliver(flow, dir, Some(counts.packets), rules, counts, output, inspection)?;
        if raw {
            transactions(flow, dir, Some(counts.packets), rules, counts, output, inspection, true)?;
        }
    }
    if flow.ssh.as_mut().unwrap().hooks.deliver(dir) {
        hook_alerts(flow, dir, Some(counts.packets), rules, counts, output, inspection)?;
    }
    // The transition to encrypted traffic delivers a stream-end packet
    // in each direction before packet detection on the wire packet.
    if !encrypted && !replay.firewall && flow.ssh.as_ref().unwrap().detect_end {
        for side in [1 - dir, dir] {
            if let Some(rule) = rules.ssh().map(|(_, r)| r).find(|rule| rule.ssh_protocol_pass() &&
                    rule.matches_ssh(flow, side) && inspection.host_match(rule, flow, side == 1)) {
                let decision = rule.application_decision(flow, side == 1, counts);
                if decision == crate::threshold::Decision::Skip { continue }
                rule.vars.apply(&mut flow.vars);
                if !rule.noalert && decision != crate::threshold::Decision::Silent {
                    counts.alerts += 1;
                    if rule.explicit_alert {
                        flow.alerted = true;
                        output.ssh(flow, None, Some((rule, side == 1)), None)?;
                    } else { counts.silent_pass += 1; }
                }
            }
        }
    }
    if replay.inline && flow.tcp_state == "closed" {
        eof(flow, dir, Some(counts.packets), output)?;
    }
    // The passive final ACK advances both parsers only after both
    // banners arrived. A single banner waits for the peer at EOF.
    if !replay.inline && flow.tcp_state == "closed" && flow.flags.iter().all(|f| f & 1 != 0) &&
            !flow.progress.iter().any(|side| side.missing_data_at_eof()) &&
            flow.ssh.as_ref().unwrap().sides.iter().all(|s| !s.protocol.is_empty()) {
        flush(flow, Some(counts.packets), output)?;
    }
    Ok(())
}

pub fn finish(flow: &mut Flow, rules: Selection<'_>, counts: &mut Stats, output: &mut impl Sink,
              inspection: &mut crate::driver::Inspection, inline: bool) -> io::Result<()> {
    let Some(state) = flow.ssh.as_mut() else { return Ok(()) };
    state.hook_eof = true;
    let full_frames = state.full_frames();
    let logged = state.logged && !full_frames;
    if let Some(dir) = state.empty_stream.take() {
        let frame = crate::frames::Frame { id: 1, kind: "stream", length: 0, offset: 0,
            bytes: &[], complete: false, tx: None };
        output.application_frame(crate::frames::Event { flow, protocol: "ssh", number: None,
            reverse: dir == 1, frame, rule: None })?;
    }
    for dir in 0..2 {
        if !logged {
            let encrypted = flow.ssh.as_ref().unwrap().detect_end;
            process(flow, (dir, None, None), rules, None, counts, output, inspection)?;
            if !encrypted && flow.ssh.as_ref().unwrap().detect_end {
                crate::driver::detect_flush(flow, (dir != 0) ^ inline, flow.timeout_time, counts, output)?;
            }
            deliver(flow, dir, None, rules, counts, output, inspection)?;
        }
        // TCP has already released the window for a timeout packet.
        // Use the ranks saved by the final pass over that direction.
        let state = flow.ssh.as_ref().unwrap();
        if !inline && state.full && state.sides[dir].new_keys &&
                flow.payload_matches.as_ref().is_some_and(|m| !m[dir].is_empty()) {
            transactions(flow, dir, None, rules, counts, output, inspection, true)?;
        }
        hook_alerts(flow, dir, None, rules, counts, output, inspection)?;
        if dir == 0 && !full_frames && flow.ssh.as_ref().unwrap().framing { output.complete_packet()?; }
    }
    flush(flow, None, output)
}

fn hook_alerts(flow: &mut Flow, dir: usize, number: Option<u64>, rules: Selection<'_>,
               counts: &mut Stats, output: &mut impl Sink, inspection: &mut crate::driver::Inspection) -> io::Result<()> {
    let state = flow.ssh.as_ref().unwrap();
    if state.sides[dir].protocol.is_empty() { return Ok(()) }
    let progress = state.sides[dir].progress();
    for (rank, rule) in rules.ssh() {
        if inspection.passed(rank) { break }
        if !rule.header.ssh || !rule.plain_hook() || rule.action == crate::rules::Action::Pass { continue }
        let key = (rule.gid, rule.sid);
        let state = flow.ssh.as_ref().unwrap();
        if state.alerted[dir].contains(&key) || !rule.matches_ssh(flow, dir) { continue }
        if !inspection.publish(rule, rank, flow, dir == 1, Some(&state.bits)) {
            if rule.missed_bit_hook(progress) { flow.ssh.as_mut().unwrap().alerted[dir].insert(key); }
            continue
        }
        if rule.hook() != Some(progress) {
            flow.ssh.as_mut().unwrap().alerted[dir].insert(key);
        }
        if inspection.matched(rule, rank, 0, flow, dir == 1, counts) {
            output.ssh(flow, number, Some((rule, dir == 1)), None)?;
        }
    }
    Ok(())
}

pub(crate) fn log_records(flow: &mut Flow, dir: usize, number: Option<u64>, output: &mut impl Sink) -> io::Result<()> {
    let state = flow.ssh.as_mut().unwrap();
    if !state.framing { return Ok(()) }
    let mut records = std::mem::take(&mut state.records[dir]);
    let (log, inline) = (state.log_frames, state.inline);
    records.deliver(flow, dir, number, log, inline, output)?;
    flow.ssh.as_mut().unwrap().records[dir] = records;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn transactions(flow: &mut Flow, dir: usize, number: Option<u64>, rules: Selection<'_>,
                counts: &mut Stats, output: &mut impl Sink, inspection: &mut crate::driver::Inspection,
                raw_only: bool) -> io::Result<()> {
    let mut alerts = Vec::new();
    for (rank, rule) in rules.ssh() {
        if inspection.passed(rank) { break }
        let key = (rule.gid, rule.sid);
        let raw = rule.payload_prefilter() || rule.negated_payload();
        let state = flow.ssh.as_ref().unwrap();
        if raw_only {
            // Passive delivery may also complete a pending SSH field
            // test. A negated literal needs a parser update of its own.
            if !rule.payload_prefilter() &&
                    (state.inline || !rule.transaction_payload() || rule.negated_payload()) { continue }
        } else if raw && state.inline && state.detect_end && !state.hook_eof {
            continue
        }
        if rule.stream_frame().is_some() || rule.ssh_protocol_pass() || rule.protocol_hostbits() || rule.plain_hook() ||
                rule.ssh_record() || (!raw && state.alerted[dir].contains(&key)) ||
                !rule.matches_ssh(flow, dir) { continue }
        if !rule.frame_rule && !rule.hosts.is_empty() && !inspection.host_test(rule, flow, dir == 1) {
            flow.ssh.as_mut().unwrap().sides[dir].updated = true;
            continue
        }
        let state = flow.ssh.as_mut().unwrap();
        // A raw prefilter can supply a new candidate for each
        // delivered stream window, even in the same SSH transaction.
        if !raw { state.alerted[dir].insert(key); }
        if let Some(script) = &rule.script {
            let state = flow.ssh.take().unwrap();
            let matched = script.matches(rule, Some(flow), crate::lua::Event::Ssh(&state));
            flow.ssh = Some(state);
            if !matched { continue }
        }
        let bits = &flow.ssh.as_ref().unwrap().bits;
        if !inspection.publish(rule, rank, flow, dir == 1, Some(bits)) { continue }
        if !inspection.matched(rule, rank, 0, flow, dir == 1, counts) { continue }
        alerts.push(rule);
    }
    for rule in alerts {
        output.ssh(flow, number, Some((rule, dir == 1)), None)?;
    }
    Ok(())
}

fn deliver(flow: &mut Flow, dir: usize, number: Option<u64>, rules: Selection<'_>,
           counts: &mut Stats, output: &mut impl Sink, inspection: &mut crate::driver::Inspection) -> io::Result<()> {
    let mut pending = std::mem::take(&mut flow.ssh.as_mut().unwrap().pending[dir]);
    let state = flow.ssh.as_ref().unwrap();
    if state.framing && !state.failed() && (state.records[dir].updated || number.is_none()) {
        state.records[dir].matches(dir, flow, rules, state.inline, &mut pending);
    }
    let mut preview = None;
    if state.framing {
        let end = match number {
            None if state.detect_end => Some(crate::frames::End::Encrypted),
            None if state.sides[dir].waiting_kex => Some(crate::frames::End::Partial),
            None => Some(crate::frames::End::Timeout),
            Some(n) if flow.tcp_state == "closed" => Some(crate::frames::End::Ack(n)),
            _ => None,
        };
        if state.records[dir].updated || end.is_some() {
            let failed = state.failed();
            preview = crate::frames::inspect_stream_end(flow, dir, "ssh", end,
                rules.ssh().filter(|_| !failed));
        } else if let Some(stream) = &mut flow.streams[dir] {
            stream.slide_frame(flow.progress[1 - dir].last_ack());
        }
    }
    // The side parsed on a passive ACK is delivered with its next
    // packet. This also gives scripts and thresholds the correct peer
    // metadata and timestamp.
    let side = &mut flow.ssh.as_mut().unwrap().sides[dir];
    if std::mem::take(&mut side.updated) && (!side.protocol.is_empty() || side.failure.is_some()) {
        transactions(flow, dir, number, rules, counts, output, inspection, false)?;
    }
    if pending.is_empty() && preview.is_none() { return log_records(flow, dir, number, output) }
    for (rank, rule) in rules.ssh() {
        if inspection.passed(rank) { break }
        if let Some(view) = preview.as_ref().filter(|v| v.matched(rank)) {
            view.alert(flow, number, rule, counts, output)?;
        }
        let Some(frames) = pending.get(&(rule.gid, rule.sid)) else { continue };
        if !rule.ssh_record() || !rule.matches_ssh(flow, dir) { continue }
        for frame in frames {
            if inspection.passed(rank) { break }
            if number.is_none() && frame.is_some() {
                let alert = rule.transaction_alert(flow, dir == 1, counts, 0);
                flow.ssh.as_mut().unwrap().packet_drop = flow.verdict() == Some(crate::rules::Action::Drop);
                if !alert { continue }
            } else if !inspection.publish(rule, rank, flow, dir == 1, None) ||
                    !inspection.matched(rule, rank, 0, flow, dir == 1, counts) { continue }
            output.ssh(flow, number, Some((rule, dir == 1)), frame.as_ref())?;
        }
    }
    if let Some(view) = preview {
        view.log_frame(flow, number, output)?;
    }
    log_records(flow, dir, number, output)
}

fn process(flow: &mut Flow, delivery: (usize, Option<u32>, Option<u64>), rules: Selection<'_>,
           firewall: Option<&crate::firewall::Firewall>, counts: &mut Stats, output: &mut impl Sink, inspection: &mut crate::driver::Inspection) -> io::Result<()> {
    let (inspect, ack, number) = delivery;
    let state = flow.ssh.as_mut().unwrap();
    if state.stopped() { return Ok(()) }
    let side = &mut state.sides[inspect];
    if side.done && !(state.full && state.framing && side.new_keys) { return Ok(()) }
    let was_long = side.long_banner;
    let banner_pending = side.progress() == 0;
    let hits = &mut state.pending[inspect];
    if let Some(stream) = &mut flow.streams[inspect] {
        let base = stream.consumed;
        let fw_frames = firewall.into_iter().flat_map(|fw| (0..2).flat_map(|dir| fw.ssh_frames(dir)));
        let enabled = rules.ssh().map(|(_, r)| r).chain(fw_frames).filter_map(|r| r.ssh_frame)
            .fold(0, |mask, name| mask | frame_bit(name));
        let mask = enabled;
        let enabled = if state.log_frames { 15 } else { mask | (u8::from(stream.frame_enabled()) << 3) };
        // Without a stream frame, the first binary record creates
        // the frame lists for both directions. The peer's banner
        // cannot advance the new list until its next parser update.
        let opening = state.framing && enabled & 8 == 0 && state.records.iter().all(|r| !r.opened());
        let records = &mut state.records[inspect];
        stream.feed_delivery(flow.raw.as_deref(), inspect, ack, |bytes| {
            state.hooks.parsed(inspect);
            state.policy_update = true;
            let waiting = side.waiting_kex;
            let mut end = 0;
            let used = side.feed(bytes, inspect == 1, state.hassh, |index, pos, pdu| {
                end = pos + pdu.len();
                if state.framing { records.open(index, base + pos as u64, pdu, enabled, mask); }
                for rule in rules.ssh().map(|(_, r)| r).filter(|r| r.ssh_record() &&
                        r.ssh_frame.is_none() && r.stream_frame().is_none()) {
                    record(hits, rule, index, base + pos as u64, pdu, enabled);
                }
                if let Some(fw) = firewall {
                    for rule in fw.ssh_frames(inspect) {
                        record(&mut state.firewall_frames, rule, index, base + pos as u64, pdu, enabled);
                    }
                }
            });
            // A coalesced tail at the transition can expose one final
            // header before the opposite direction reaches NEWKEYS.
            if state.framing {
                if let Some((index, pos)) = side.partial.take() {
                    records.open(index, base + pos as u64, &bytes[pos..], enabled, mask);
                } else if side.new_keys && (end != 0 || state.full) && used >= end + 6 {
                    records.open(side.records, base + end as u64, &bytes[end..used], enabled, mask);
                }
                // HASSH requests the whole KEXINIT body after the
                // header. Intermediate segments do not produce another
                // parser update while that body is still outstanding.
                let held = waiting && side.waiting_kex && end == 0;
                records.append(base, bytes, held);
            }
            used
        });
        if opening && records.opened() {
            if let Some(history) = &mut flow.payloads {
                history.frame_progress(1 - inspect, 0, None);
            }
        }
    }
    if banner_pending && side.progress() != 0 && side.failure.is_none() &&
            flow.streams[inspect].as_ref().is_some_and(|s| {
                // A complete record header after the banner is enough
                // to skip a partial body unless HASSH needs the key exchange.
                let rest = &s.pending()[..s.available(ack)];
                rest.is_empty() || parser::ssh_parse_record_header(rest).is_ok_and(|(_, head)|
                    !state.hassh || head.msg_code != parser::MessageCode::Kexinit)
            }) {
        flow.session.trigger_raw(flow.raw.as_deref_mut(), inspect);
    }
    if side.done && hits.is_empty() && !state.framing {
        flow.streams[inspect] = None;
    }
    let long_banner = side.long_banner && !was_long;
    let failed = side.failure;
    let long_kex = std::mem::take(&mut side.long_kex);
    side.long_kex_seen |= long_kex;
    let valid = !side.protocol.is_empty();
    // A port alone does not identify SSH. If the first banner
    // fails, report the detection and parser events when the peer
    // establishes the protocol, in the direction of that packet.
    let reverse = (inspect != 0) ^ ack.is_some();
    if matches!(failed, Some(("invalid_banner", _))) {
        state.pending_banner_error = true;
        if state.sides[1 - inspect].protocol.is_empty() { return Ok(()) }
    }
    // A reset releases the peer's final bytes on stream end. A
    // banner seen only there is not a new protocol on a wire packet.
    if valid && number.is_some() && flow.tcp_state != "closed" && !state.recognized {
        state.recognized = true;
        flow.detection.defer_counter(crate::app_proto::App::Ssh);
    }
    let banner_error = state.pending_banner_error && (valid || failed.is_some());
    if banner_error || failed.is_some() {
        // An invalid peer banner still completes the second probe.
        // Account for the recognized direction before inline policy
        // can end the flow without a timeout inspection.
        if banner_error { flow.detection.count_pending(counts); }
        counts.ssh_errors += 1;
        state.parser_error = true;
        if number.is_none() && !counts.ips {
            flow.app_error = Some(crate::flow::ParserPolicy::Ignore);
        }
    }
    if state.parser_error && state.framing {
        // A parser failure terminates both streams. Log the received
        // prefix of the current direction, without inspecting it or
        // releasing the peer's remaining bytes at a later timeout.
        let dir = usize::from(reverse);
        state.records[1 - dir] = Default::default();
        if let Some(stream) = &mut flow.streams[1 - dir] { stream.take_frame(); }
        if banner_error && ack.is_some() {
            // The other direction identified SSH after a failed
            // banner. Only an empty stream placeholder survives.
            if state.log_frames { state.empty_stream = Some(dir); }
            if let Some(stream) = &mut flow.streams[dir] { stream.take_frame(); }
        } else {
            let end = number.map_or(crate::frames::End::Timeout, crate::frames::End::ParserError);
            if let Some(view) = crate::frames::inspect_stream_end(flow, dir, "ssh", Some(end),
                    std::iter::empty()) {
                view.deliver(flow, number, rules.rules, counts, output)?;
            }
            log_records(flow, dir, number, output)?;
        }
    }
    if banner_error {
        flow.ssh.as_mut().unwrap().pending_banner_error = false;
        if let Some(n) = number {
            output.packet_anomaly(flow, n, reverse, "ssh", "APPLAYER_DETECT_PROTOCOL_ONLY_ONE_DIRECTION")?;
        }
        output.anomaly(flow, number, reverse, "ssh", "invalid_banner", 0)?;
    }
    if let Some((name, _)) = failed.filter(|(name, _)| *name != "invalid_banner") {
        output.anomaly(flow, number, reverse, "ssh", name, 0)?;
    }
    if long_kex { output.anomaly(flow, number, (inspect != 0) ^ ack.is_some(), "ssh", "long_kex_record", 0)?; }
    if !valid && failed.is_none() { return Ok(()) }
    flow.transactions = 1;
    if flow.ssh.as_ref().is_some_and(|s| !s.full && s.encrypted()) {
        // The second NEWKEYS may first be delivered at EOF.
        flow.ssh.as_mut().unwrap().detect_end = true;
        // During packet processing the first synthetic delivery logs
        // the transaction after its directional packet rules have run.
        if number.is_none() && !flow.ssh.as_ref().unwrap().framing {
            flush(flow, None, output)?;
        }
    }
    if long_banner {
        // On an inline or stream-end delivery, detection precedes
        // transaction anomaly logging on this same packet.
        if ack.is_none() { deliver(flow, inspect, number, rules, counts, output, inspection)?; }
        output.anomaly(flow, number, (inspect != 0) ^ ack.is_some(), "ssh", "long_banner", 0)?;
    }
    let state = flow.ssh.as_ref().unwrap();
    if state.failed() || !state.encrypted() && state.sides.iter().all(|s| s.done) {
        flush(flow, number, output)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn complete_records_have_distinct_ids_and_stop_at_session_start() {
        let mut side = Side::default();
        let banner = b"SSH-2.0-client\r\n";
        assert_eq!(side.feed(banner, false, false, |_, _, _| {}), banner.len());
        let data = b"\0\0\0\x04\x02\x02ab\0\0\0\x04\x02\x15cdtrailing";
        assert_eq!(side.feed(&data[..5], false, false, |_, _, _| panic!()), 0);
        let mut seen = Vec::new();
        assert_eq!(side.feed(data, false, false, |id, pos, pdu| {
            seen.push((id, pos, pdu.len()));
        }), data.len());
        assert_eq!(seen, [(0, 0, 8), (1, 8, 8)]);
        assert!(side.new_keys);
    }

    #[test]
    fn long_banner_waits_for_end_of_line_without_republishing() {
        let mut side = Side::default();
        let mut line = b"SSH-2.0-".to_vec();
        line.resize(MAX_BANNER, b'a');
        assert_eq!(side.feed(&line[..255], true, false, |_, _, _| {}), 0);
        assert!(!side.long_banner);
        assert_eq!(side.feed(&line, true, false, |_, _, _| {}), MAX_BANNER);
        assert!(side.long_banner);
        assert_eq!(side.progress(), 0);
        let published = side.software.clone();
        assert_eq!(side.feed(b"more", true, false, |_, _, _| {}), 4);
        assert_eq!(side.feed(b"\r\n", true, false, |_, _, _| {}), 2);
        assert_eq!(side.progress(), 1);
        assert_eq!(side.software, published);
        assert_eq!(display(&[b'a'; 300]), format!("{}[truncated 44 additional bytes]", "a".repeat(256)));
    }
}
