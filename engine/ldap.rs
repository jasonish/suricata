//! LDAP and CLDAP message association, inspection and transaction logging.
#[allow(clippy::needless_return, clippy::upper_case_acronyms)]
mod types {
    use suricata_derive::{EnumStringU8, EnumStringU32};
    include!("../rust/src/ldap/types.rs");
}

mod fields {
    use super::{Transaction as LdapTransaction, types::*};
    use crate::{detect::EnumString, jsonbuilder::{JsonBuilder, JsonError}};
    use ldap_parser::{filter::*, ldap::*};
    include!("../rust/src/ldap/fields.rs");
}

use crate::{decode::Protocol, driver::{MessagePacket, Replay, Sink, Stats}, flow::Flow, rules::Rule, uint::*};
use anyhow::{Context, Result, bail};
use ldap_parser::{asn1_rs::ToStatic, ldap::*};
use std::{collections::{BTreeMap, BTreeSet}, io};
use types::*;

pub enum Field {
    Request(DetectUintData<u8>),
    Version(DetectUintData<u8>),
    Authentication(DetectUintData<u8>),
    Response(DetectUintArrayData<u8>),
    ResultCode(DetectUintArrayData<u32>),
    Count(DetectUintData<u32>),
    Event(&'static str),
}

const EVENTS: [&str; 6] = ["too_many_transactions", "invalid_data", "request_not_found",
    "incomplete_data", "too_many_responses", "message_too_large"];

impl Field {
    pub fn parse(key: &str, arg: &str) -> Result<Self> {
        Ok(match key {
            "app-layer-event" => {
                let event = arg.strip_prefix("ldap.").context("expected LDAP event")?;
                Self::Event(EVENTS.into_iter().find(|e| *e == event).context("unknown LDAP event")?)
            }
            "ldap.request.operation" => Self::Request(detect_parse_uint_enum::<_, ProtocolOpCode>(arg).context("invalid operation")?),
            "ldap.bind_request.version" => Self::Version(detect_parse_uint(arg).ok().context("invalid version")?.1),
            "ldap.bind_request.authentication" => Self::Authentication(detect_parse_uint_enum::<_, BindAuthenticationChoice>(arg).context("invalid authentication")?),
            "ldap.responses.operation" => Self::Response(detect_parse_array_uint_enum::<_, ProtocolOpCode>(arg).context("invalid operations")?),
            "ldap.responses.result_code" => Self::ResultCode(detect_parse_array_uint_enum::<_, LdapResultCode>(arg).context("invalid result code")?),
            "ldap.responses.count" => Self::Count(detect_parse_uint(arg).ok().context("invalid count")?.1),
            _ => bail!("unsupported LDAP field {key}"),
        })
    }

    pub(crate) fn direction(&self) -> Option<bool> {
        match self {
            Self::Request(_) | Self::Version(_) | Self::Authentication(_) => Some(false),
            Self::Response(_) | Self::ResultCode(_) | Self::Count(_) => Some(true),
            Self::Event(_) => None,
        }
    }

    pub fn matches(&self, tx: &Transaction, reverse: bool) -> bool {
        if let Self::Event(name) = self { return tx.events.contains(name) }
        if reverse {
            return match self {
                Self::Response(test) => detect_uint_match_at_index(&tx.responses, test,
                    |msg| Some(msg.protocol_op.tag().0 as u8), tx.complete) == 1,
                Self::ResultCode(test) => detect_uint_match_at_index(&tx.responses, test,
                    get_ldap_result_code, tx.complete) == 1,
                Self::Count(test) => detect_match_uint(test, tx.responses.len() as u32),
                _ => false,
            };
        }
        let Some(req) = &tx.request else { return false };
        match (self, &req.protocol_op) {
            (Self::Request(test), op) => detect_match_uint(test, op.tag().0 as u8),
            (Self::Version(test), ProtocolOp::BindRequest(req)) => detect_match_uint(test, req.version),
            (Self::Authentication(test), ProtocolOp::BindRequest(req)) => detect_match_uint(test,
                match req.authentication {
                    AuthenticationChoice::Simple(_) => BindAuthenticationChoice::Simple as u8,
                    AuthenticationChoice::Sasl(_) => BindAuthenticationChoice::Sasl as u8,
                }),
            _ => false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Buffer { RequestDn, ResponseDn, Message, RequestAttribute, ResponseAttribute, Mechanism, Credentials }

impl Buffer {
    pub fn parse(key: &str) -> Result<Self> {
        Ok(match key {
            "ldap.request.dn" => Self::RequestDn,
            "ldap.responses.dn" => Self::ResponseDn,
            "ldap.responses.message" => Self::Message,
            "ldap.request.attribute_type" => Self::RequestAttribute,
            "ldap.responses.attribute_type" => Self::ResponseAttribute,
            "ldap.bind_request.sasl.mechanism" => Self::Mechanism,
            "ldap.bind_request.sasl.credentials" => Self::Credentials,
            _ => bail!("unsupported LDAP buffer {key}"),
        })
    }

    pub(crate) fn reverse(self) -> bool {
        matches!(self, Self::ResponseDn | Self::Message | Self::ResponseAttribute)
    }

    pub fn matches(self, tx: &Transaction, reverse: bool, test: impl Fn(&[u8]) -> bool) -> bool {
        use ProtocolOp::*;
        if reverse {
            return tx.responses.iter().any(|msg| {
                // The response message list has a slot for every reply.
                // A search entry has an empty diagnostic message.
                let result = match &msg.protocol_op {
                    SearchResultEntry(entry) => return match self {
                        Self::ResponseDn => test(entry.object_name.0.as_bytes()),
                        Self::Message => test(b""),
                        Self::ResponseAttribute => entry.attributes.iter().any(|a| test(a.attr_type.0.as_bytes())),
                        _ => false,
                    },
                    BindResponse(r) => &r.result,
                    ExtendedResponse(r) => &r.result,
                    ModifyResponse(r) => &r.result,
                    SearchResultDone(r) | AddResponse(r) | DelResponse(r) | ModDnResponse(r) | CompareResponse(r) => r,
                    _ => return self == Self::Message && test(b""),
                };
                match self {
                    Self::ResponseDn => test(result.matched_dn.0.as_bytes()),
                    Self::Message => test(result.diagnostic_message.0.as_bytes()),
                    _ => false,
                }
            });
        }
        let Some(msg) = &tx.request else { return false };
        match (self, &msg.protocol_op) {
            (Self::RequestAttribute, SearchRequest(r)) => r.attributes.iter().any(|a| test(a.0.as_bytes())),
            (Self::RequestAttribute, AddRequest(r)) => r.attributes.iter().any(|a| test(a.attr_type.0.as_bytes())),
            (Self::RequestAttribute, ModifyRequest(r)) => r.changes.iter().any(|a| test(a.modification.attr_type.0.as_bytes())),
            (Self::RequestAttribute, CompareRequest(r)) => test(r.ava.attribute_desc.0.as_bytes()),
            (Self::Mechanism | Self::Credentials, BindRequest(r)) => match &r.authentication {
                AuthenticationChoice::Sasl(s) if self == Self::Mechanism => test(s.mechanism.0.as_bytes()),
                AuthenticationChoice::Sasl(s) => s.credentials.as_ref().is_some_and(|c| test(c)),
                _ => false,
            },
            (Self::RequestDn, op) => test(match op {
                BindRequest(r) => &r.name,
                AddRequest(r) => &r.entry,
                SearchRequest(r) => &r.base_object,
                ModifyRequest(r) => &r.object,
                DelRequest(r) => r,
                ModDnRequest(r) => &r.entry,
                CompareRequest(r) => &r.entry,
                _ => return false,
            }.0.as_bytes()),
            _ => false,
        }
    }
}

#[derive(Default)]
pub struct Transaction {
    bits: crate::hooks::Bits,
    pub id: usize,
    request: Option<LdapMessage<'static>>,
    responses: Vec<LdapMessage<'static>>,
    pub(crate) complete: bool,
    pub(crate) policy: crate::firewall::MessageStatus,
    packet_alerts: u16,
    dirty: [bool; 2],
    hook_done: [bool; 2],
    logged: bool,
    carrier: bool,
    events: Vec<&'static str>,
    reported: usize,
    matched: [BTreeSet<u32>; 2],
    bytes: usize,
}

impl Transaction {
    fn event(&mut self, name: &'static str) {
        // Multiple skipped messages can report the same event on a single
        // exchange. Keep the event count bounded like the decoder's u8 count.
        if self.events.len() < usize::from(u8::MAX) {
            self.events.push(name);
            self.dirty = [true; 2];
        }
    }
}

#[derive(Clone, Copy)]
pub struct Event<'a> {
    pub flow: &'a Flow,
    pub number: Option<u64>,
    pub reverse: bool,
    pub tx: &'a Transaction,
    pub frame: Option<crate::frames::Frame<'a>>,
    pub rule: Option<&'a Rule>,
}

impl Transaction {
    pub fn metadata(&self) -> io::Result<serde_json::Value> {
        let mut js = crate::jsonbuilder::JsonBuilder::try_new_object().map_err(io::Error::other)?;
        fields::log_ldap(self, &mut js).map_err(io::Error::other)?;
        js.close().map_err(io::Error::other)?;
        let mut value: serde_json::Value = serde_json::from_str(js.as_str())?;
        Ok(value["ldap"].take())
    }
}

#[derive(Clone)]
pub struct Settings {
    pub(crate) ports: [crate::app_proto::Probe; 2],
    limits: Limits,
}

#[derive(Clone, Copy)]
struct Limits {
    max_tx: usize,
    max_responses: usize,
    limit: usize,
}

impl Settings {
    pub fn load(config: &BTreeMap<String, String>) -> Result<Self> {
        // TCP and UDP register independently, including detection-only
        // mode. Invalid limits leave the shared defaults in effect.
        let mut diagnostics = String::new();
        let mut read = |key: &str, default: usize| {
            let Some(value) = config.get(&format!("app-layer.protocols.ldap.{key}")) else {
                return default
            };
            let parsed = if key == "max-message-size" {
                // This setting is a decimal byte count. Only the message
                // size treats zero as unlimited and saturates on 32-bit.
                value.parse::<u64>().ok().map(|n| if n == 0 { usize::MAX }
                    else { usize::try_from(n).unwrap_or(usize::MAX) })
            } else { value.parse::<usize>().ok() };
            if let Some(n) = parsed { return n }
            let level = if key == "max-responses" { "Warning" } else { "Error" };
            diagnostics.push_str(&format!("{level}: ldap: Invalid value for ldap.{key}\n"));
            default
        };
        let limits = Limits {
            max_tx: read("max-tx", 256),
            limit: read("max-message-size", 1024 * 1024),
            max_responses: read("max-responses", 1024),
        };
        if !diagnostics.is_empty() {
            for mode in crate::config::transports(config, "ldap")? {
                if mode.enabled() { crate::rules::log_load(config, &diagnostics)?; }
            }
        }
        let ports = |transport| crate::app_proto::Probe::load(config, "ldap", transport, "389,3268");
        Ok(Self {
            ports: [ports("udp")?, ports("tcp")?],
            limits,
        })
    }

    pub fn accepts(&self, tcp: bool, flow: &Flow) -> bool {
        self.ports[usize::from(tcp)].accepts(flow)
    }

    pub fn response(&self, packet: &crate::decode::Packet) -> bool {
        self.ports[1].response(packet, true) && self.message(packet.payload, true)
    }

    pub fn detect(&self, tcp: bool, flow: &Flow, prefix: &[u8], reverse: bool) -> bool {
        self.accepts(tcp, flow) && self.message(prefix, reverse)
    }

    pub fn datagram_direction(&self, flow: &Flow, prefix: &[u8], pickup: bool) -> Option<bool> {
        if !self.ports[0].accepts_midstream(flow, pickup) || prefix.first() != Some(&0x30) { return None }
        ldap_parse_msg(prefix, self.limits.limit).ok().map(|(_, msg)| ldap_is_response(&msg))
    }

    fn message(&self, prefix: &[u8], reverse: bool) -> bool {
        prefix.first() == Some(&0x30) && ldap_parse_msg(prefix, self.limits.limit)
            .is_ok_and(|(_, msg)| if reverse { ldap_is_response(&msg) } else { ldap_is_request(&msg) })
    }
}

struct Frame {
    offset: u64,
    pub id: u64,
    pub reverse: bool,
    pub tx: Option<usize>,
    complete: bool,
    pub data: Vec<u8>,
}

impl Frame {
    fn view(&self, tcp: bool) -> crate::frames::Frame<'_> {
        let limit = if tcp { 4096 } else { 256 };
        crate::frames::Frame { kind: "pdu", id: self.id, offset: self.offset,
            length: self.data.len() as u64, tx: self.tx.map(|id| id as u64),
            bytes: &self.data[..self.data.len().min(limit)], complete: self.complete && self.data.len() <= limit }
    }
}

#[derive(Default)]
pub struct State {
    transactions: Vec<Transaction>,
    // Unbind and Abandon can complete and be logged on the request.
    // Keep one through packet inspection without cloning its fields.
    retired: Option<Box<Transaction>>,
    guess_tx: bool,
    udp_groups: [bool; 2],
    firewall: bool,
    pending_policy: bool,
    carriers: usize,
    next: usize,
    settings: Option<Limits>,
    resync: [bool; 2],
    skip: [usize; 2],
    frames: Vec<Frame>,
    frame_id: [u64; 2],
    frame_offset: [u64; 2],
    capture_frames: bool,
    log_stream: bool,
    updated: [bool; 2],
    // The responder can identify a protocol after the request exceeded
    // the probe limit. Replay the saved request before this response.
    response_probe: bool,
    defer_request: bool,
    closing: bool,
    response_eof: bool,
    failed_response: bool,
    invalid: bool,
    upgrade: bool,
    stopped: bool,
    retained: usize,
    errors: u64,
}

fn resync_accepts(input: &[u8], limit: usize) -> bool {
    ldap_oversize_skip(input, limit).is_some() || ldap_parse_msg(input, limit).is_ok()
}

impl State {
    pub(crate) fn unfinished(&self) -> bool {
        self.pending_policy || self.transactions.iter().any(|tx| !tx.complete)
    }

    pub(crate) fn guess(&self) -> Option<&Transaction> {
        match self.transactions.as_slice() {
            [] => self.retired.as_deref(),
            [tx] => Some(tx),
            _ => None,
        }
    }

    // CLDAP requests and replies share a transaction. The alert
    // metadata limit follows it across the two datagrams.
    pub(crate) fn record_packet_alerts(&mut self, id: u64, alerts: u16) {
        if let Some(tx) = self.transactions.iter_mut().find(|tx| tx.id as u64 == id) {
            tx.packet_alerts = alerts;
        }
    }

    fn handle_skip(&mut self, dir: usize, len: usize) -> usize {
        let consumed = self.skip[dir].min(len);
        self.skip[dir] -= consumed;
        consumed
    }

    fn gap(&mut self, dir: usize, len: usize) {
        if self.handle_skip(dir, len) != len {
            self.resync[dir] = true;
        }
    }

    fn new_tx(&mut self, max_tx: usize) -> Option<usize> {
        if self.transactions.len() - self.carriers > max_tx {
            for tx in self.transactions.iter_mut().filter(|tx| !tx.complete) {
                tx.complete = true;
                tx.event("too_many_transactions");
            }
            return None;
        }
        let index = self.transactions.len();
        self.transactions.push(Transaction { id: self.next, ..Default::default() });
        self.next += 1;
        Some(index)
    }

    // A completed exchange may already have been logged. In that case
    // attach the event to a separate empty transaction, capped independently
    // so a skipped message never displaces a parsed request.
    fn message_too_large(&mut self, max_tx: usize) -> Option<usize> {
        if self.transactions.last().is_none_or(|tx| tx.complete) && self.carriers < max_tx {
            self.transactions.push(Transaction {
                id: self.next, complete: true, carrier: true, ..Default::default()
            });
            self.next += 1;
            self.carriers += 1;
        }
        let tx = self.transactions.last_mut()?;
        tx.event("message_too_large");
        Some(tx.id)
    }

    fn save_frame(&mut self, dir: usize, position: usize, bytes: &[u8], tx: Option<usize>, udp: bool, complete: bool) {
        if !self.capture_frames { return }
        self.frame_id[dir] += 1;
        let offset = self.frame_offset[dir] + position as u64;
        self.frames.push(Frame { id: self.frame_id[dir] + u64::from(!udp && self.log_stream), offset,
            reverse: dir == 1, tx: tx.map(|id| id + 1), complete, data: bytes.to_vec() });
    }

    fn feed(&mut self, dir: usize, input: &[u8], settings: Limits, udp: bool) -> usize {
        self.updated[dir] = true;
        if self.stopped { return input.len() }
        if self.resync[dir] {
            if !resync_accepts(input, settings.limit) {
                return input.len();
            }
            self.resync[dir] = false;
        }
        let mut bytes = input;
        while !bytes.is_empty() && !self.upgrade {
            if self.skip[dir] > 0 {
                let n = self.handle_skip(dir, bytes.len());
                bytes = &bytes[n..];
                continue;
            }
            if !udp {
                if let Some((header, len)) = ldap_oversize_skip(bytes, settings.limit) {
                    if dir == 1 && self.frame_offset[dir] == 0 && bytes.len() == input.len() {
                        self.failed_response = true;
                    }
                    let tx = self.message_too_large(settings.max_tx);
                    // Only the header is a frame. Skip the body without
                    // allocating storage proportional to the declaration.
                    self.save_frame(dir, input.len() - bytes.len(), &bytes[..header], tx, false, true);
                    self.skip[dir] = len;
                    continue;
                }
            }
            let (rest, msg) = match ldap_parse_msg(bytes, settings.limit) {
                Ok(pair) => pair,
                Err(nom7::Err::Incomplete(_)) if !udp => break,
                Err(err) => {
                    if !udp {
                        self.save_frame(dir, input.len() - bytes.len(), bytes, None, false, false);
                        self.stopped = true;
                        self.invalid = true;
                    }
                    if let Some(tx) = self.transactions.last_mut().filter(|tx| !tx.logged) {
                        tx.event(if err.is_incomplete() { "incomplete_data" } else { "invalid_data" });
                    }
                    self.errors += 1;
                    return input.len();
                }
            };
            let size = bytes.len() - rest.len();
            if size == 0 || self.retained.saturating_add(size) > 16 * 1024 * 1024 { return input.len() }
            let response = dir == 1;
            if !udp && response != ldap_is_response(&msg) { return input.len() }
            let existing = if response {
                // A repeated datagram can still refer to a completed
                // request awaiting inspection on the other side.
                self.transactions.iter().position(|tx| (udp || !tx.complete) &&
                    tx.request.as_ref().is_some_and(|req| req.message_id == msg.message_id))
            } else { None };
            let index = if let Some(i) = existing { i } else {
                let Some(i) = self.new_tx(settings.max_tx) else {
                    self.stopped = true;
                    self.errors += 1;
                    return input.len();
                };
                i
            };
            let tx = &mut self.transactions[index];
            tx.dirty[dir] = true;
            if response {
                let code = get_ldap_result_code(&msg);
                tx.complete |= code.is_some() || existing.is_none();
                if matches!(msg.protocol_op, ProtocolOp::ExtendedResponse(_)) {
                    self.upgrade = code == Some(0) && tx.request.as_ref().is_some_and(|req|
                        matches!(&req.protocol_op, ProtocolOp::ExtendedRequest(r)
                            if r.request_name.0 == "1.3.6.1.4.1.1466.20037"));
                } else if existing.is_none() { tx.event("request_not_found"); }
                if existing.is_none() || tx.responses.len() < settings.max_responses {
                    tx.responses.push(msg.to_static());
                    tx.bytes += size;
                    self.retained += size;
                } else {
                    tx.event("too_many_responses");
                }
            } else {
                tx.complete = matches!(msg.protocol_op, ProtocolOp::UnbindRequest | ProtocolOp::AbandonRequest(_));
                tx.request = Some(msg.to_static());
                tx.bytes += size;
                self.retained += size;
            }
            let id = (!udp || response).then_some(tx.id);
            self.save_frame(dir, input.len() - bytes.len(), &bytes[..size], id, udp, true);
            // CLDAP receives a single request or a sequence of responses.
            if udp && !response { return input.len() }
            bytes = rest;
        }
        input.len() - bytes.len()
    }

    fn inspect_frames(&mut self, flow: &mut Flow, dir: usize, number: Option<u64>, rules: &[Rule],
                      counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
        use crate::frames::{self, End};
        let tcp = flow.proto == Protocol::Tcp;
        let reverse = dir == 1;
        // Frames recovered during responder detection are not delivered
        // on the ACK that caused the initial request to be replayed.
        if self.defer_request && !reverse && number.is_some() { return Ok(()) }
        let mut preview = None;
        if tcp && self.log_stream {
            let end = match number {
                None if self.upgrade => Some(End::Encrypted),
                None => Some(End::Timeout),
                Some(n) if self.invalid => Some(End::ParserError(n)),
                Some(n) if self.closing => Some(End::Ack(n)),
                _ => None,
            };
            if std::mem::take(&mut self.updated[dir]) || end.is_some() {
                preview = frames::inspect_stream_end(flow, dir, "ldap", end, rules.iter().enumerate());
            } else if let Some(stream) = &mut flow.streams[dir] {
                stream.slide_frame(flow.progress[1 - dir].last_ack());
            }
            // A logger without a stream signature uses the short prefix
            // retained by the stream instead of an inspection window.
            if let Some(end) = end {
                frames::emit_stream(flow, dir, end, rules, counts, output)?;
            } else {
                frames::log_stream(flow, dir, "ldap", number, false, output)?;
            }
        }
        if !self.frames.iter().any(|r| r.reverse == reverse) {
            if let Some(view) = preview {
                view.deliver(flow, number, rules, counts, output)?;
            }
            return Ok(())
        }
        let mut batch = crate::rules::FrameBatch::new(flow, reverse);
        for (index, rule) in rules.iter().enumerate() {
            if self.invalid { break }
            if let Some(view) = preview.as_ref().filter(|v| v.matches.binary_search(&index).is_ok()) {
                if rule.frame_alert(flow, reverse, counts) {
                    output.application_frame(frames::Event { flow, protocol: "ldap", number,
                        reverse, frame: view.frame(), rule: Some(rule) })?;
                }
            }
            if !rule.inspects_frame("ldap", "pdu") { continue }
            for record in self.frames.iter().filter(|r| r.reverse == reverse) {
                if batch.allows(rule, record.id, &record.data) &&
                        rule.matches_frame(flow, reverse, &record.data) &&
                        rule.inspect_application(flow, reverse, counts, record.tx) {
                    // The frame carries a one-based identifier. Alert
                    // metadata uses that exact identifier to look up a
                    // still-live transaction, which can be the next one.
                    let frame = record.view(tcp);
                    if let Some(tx) = record.tx.and_then(|id| self.transactions.iter().find(|t| t.id == id)) {
                        output.ldap(Event { flow, number, reverse, tx, frame: Some(frame), rule: Some(rule) })?;
                    } else {
                        output.application_frame(frames::Event { flow, protocol: "ldap", number,
                            reverse, frame, rule: Some(rule) })?;
                    }
                }
            }
        }
        if let Some(view) = preview.filter(|v| v.log) {
            output.application_frame(frames::Event { flow, protocol: "ldap", number,
                reverse, frame: view.frame(), rule: None })?;
        }
        for record in self.frames.extract_if(.., |r| r.reverse == reverse) {
            output.application_frame(frames::Event { flow, protocol: "ldap", number,
                reverse, frame: record.view(tcp), rule: None })?;
        }
        Ok(())
    }

    fn inspect(&mut self, flow: &mut Flow, reverse: bool, delivery: Option<(u64, bool)>, rules: &[Rule],
               counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
        let number = delivery.map(|d| d.0);
        let inspect_hooks = delivery.is_none_or(|d| d.1);
        let dir = usize::from(reverse);
        if std::mem::take(&mut self.failed_response) && flow.detection.fail_response() {
            output.detection_anomaly(flow, number, reverse, "ldap", "APPLAYER_DETECT_PROTOCOL_ONLY_ONE_DIRECTION")?;
        }
        if self.errors != 0 { flow.parser_failure(counts, if flow.proto == Protocol::Tcp { "ldap_tcp" } else { "ldap_udp" }); }
        counts.ldap_errors[usize::from(flow.proto == Protocol::Tcp)] += std::mem::take(&mut self.errors);
        let frames = self.log_stream || !self.frames.is_empty();
        let score_frames = frames && rules.iter().any(Rule::scores_frames);
        if score_frames { output.defer_frames()?; }
        if frames {
            self.inspect_frames(flow, dir, number, rules, counts, output)?;
        }
        if self.invalid {
            self.frames.clear();
            self.log_stream = false;
            for stream in flow.streams.iter_mut().flatten() { stream.take_frame(); }
        }
        let total = self.next as u64;
        counts.ldap_tx[usize::from(flow.proto == Protocol::Tcp)] += total.saturating_sub(flow.transactions);
        flow.transactions = flow.transactions.max(total);
        // Rank alerts by signature and then by descending transaction
        // ID. Keep updates visible until every signature has inspected
        // them, including pipelined requests and out-of-order replies.
        flow.vars.begin_scores();
        let mut alerts = Vec::new();
        let missing = rules.iter().any(|r| r.header.ldap && r.tests_absence());
        for rule in rules.iter().filter(|r| r.header.ldap) {
            let hook = rule.hook();
            for (index, tx) in self.transactions.iter_mut().enumerate().rev() {
                if let Some(phase) = hook {
                    if !inspect_hooks || tx.hook_done[dir] || phase > usize::from(tx.complete) { continue }
                } else if !inspect_hooks && rule.tests_absence() || tx.matched[dir].contains(&rule.sid) ||
                        !(tx.dirty[dir] || rule.tests_absence() && tx.complete && !tx.hook_done[dir]) {
                    continue
                }
                if !rule.matches_ldap(flow, tx, reverse) { continue }
                if hook.is_none() { tx.matched[dir].insert(rule.sid); }
                if rule.scoped_alert(flow, reverse, counts, tx.id, &tx.bits) {
                    alerts.push((rule, index));
                }
            }
        }
        if score_frames { output.score_frames(flow)?; }
        for (rule, index) in alerts {
            let tx = &self.transactions[index];
            output.ldap(Event { flow, number, reverse, tx, frame: None, rule: Some(rule) })?;
        }
        for tx in &mut self.transactions {
            if !missing || inspect_hooks { tx.dirty[dir] = false; }
            if missing && tx.complete && !tx.hook_done[1 - dir] {
                tx.dirty[1 - dir] = true;
            }
            if inspect_hooks { tx.hook_done[dir] = tx.complete; }
            for name in &tx.events[tx.reported..] {
                output.anomaly(flow, number, reverse, "ldap", name, tx.id)?;
            }
            tx.reported = tx.events.len();
            // An unanswered CLDAP request stays incomplete. Only TCP
            // gets a synthetic stream end to flush partial transactions.
            // Give both directions a chance to inspect their remaining
            // frames before declaring an unanswered request final.
            // Parser failure closes both directions for logging, even
            // when later datagrams can still be parsed.
            let last = self.invalid || self.response_eof || flow.proto == Protocol::Udp && flow.app_error.is_some() ||
                number.is_none() && reverse && flow.proto == Protocol::Tcp;
            if !tx.logged && (tx.complete || last) {
                if tx.bits.log_enabled() && flow.log_tx(crate::app_proto::App::Ldap, tx.id as u64) {
                    output.ldap(Event { flow, number, reverse: false, tx, frame: None, rule: None })?;
                }
                tx.logged = true;
            }
        }
        let hooks = self.firewall || rules.iter().any(|r| r.header.ldap && r.hook().is_some());
        let done = |tx: &Transaction| tx.complete && tx.logged && !tx.dirty.contains(&true) &&
            (!hooks || tx.hook_done == [true; 2]) &&
            self.udp_groups.iter().zip(tx.hook_done).all(|(&group, seen)| !group || seen);
        if self.guess_tx && self.transactions.len() == 1 && done(&self.transactions[0]) {
            let tx = self.transactions.pop().unwrap();
            self.retained -= tx.bytes;
            self.carriers -= usize::from(tx.carrier);
            self.retired = Some(Box::new(tx));
        }
        self.transactions.retain(|tx| {
            if done(tx) {
                self.retained -= tx.bytes;
                self.carriers -= usize::from(tx.carrier);
                false
            } else { true }
        });
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
pub fn packet(flow: &mut Flow, input: MessagePacket, settings: &Settings, replay: &Replay,
              selected: crate::rules::Selection<'_>, counts: &mut Stats, output: &mut impl Sink,
              datagram: Option<&mut crate::driver::AlertQueue>) -> io::Result<bool> {
    let rules = selected.rules;
    let MessagePacket { packet, reverse, .. } = input;
    let mut blocked = false;
    let tcp = flow.proto == Protocol::Tcp;
    let mut state = flow.ldap.take().unwrap_or_else(|| {
        if tcp && settings.ports[1].parse {
            flow.detection.defer_counter(crate::app_proto::App::Ldap);
        } else if tcp || flow.detection.first_datagram() {
            counts.ldap_flows[usize::from(tcp)] += 1;
        }
        Box::default()
    });
    state.retired = None;
    state.guess_tx = tcp && replay.guess_tx;
    if !tcp && replay.detection_enabled {
        state.udp_groups = [false, true].map(|side| selected.udp_group(flow.ports[1], side));
    }
    state.firewall = input.firewall.is_some();
    if settings.ports[usize::from(tcp)].parse {
        state.log_stream = replay.log_frames || rules.iter().any(|r| r.stream_frame() == Some("ldap"));
        state.capture_frames = replay.log_frames || rules.iter().any(|r| r.inspects_frame("ldap", "pdu"));
        let settings = settings.limits;
        let dir = usize::from(reverse);
        if tcp {
            if state.invalid {
                flow.ldap = Some(state);
                return Ok(false)
            }
            state.closing = crate::frames::closes(flow, packet);
            // The final passive ACK can bring an established reply
            // stream to EOF. An unanswered request stays pending until
            // the peer's timeout delivery when it sent no bytes.
            state.response_eof = state.closing && !replay.inline && !reverse &&
                flow.streams[1].as_ref().is_some_and(|s| s.consumed != 0);
            if !reverse && (!replay.inline || !packet.payload.is_empty() || state.closing) {
                state.defer_request = false;
            }
            if state.settings.is_none() && reverse {
                if let Some(request) = flow.streams[0].as_mut() {
                    state.response_probe = ldap_oversize_skip(request.pending(), settings.limit).is_some();
                    if state.response_probe { request.observe("ldap", replay, rules); }
                }
            }
            state.settings = Some(settings);
            let share = flow.borrow_inline(replay, dir) && !state.response_probe;
            let stream = flow.streams[dir].get_or_insert_with(|| Box::new(replay.budget.stream()));
            stream.observe("ldap", replay, rules);
            stream.accept_delivery(flow.raw.as_deref(), dir, packet, share);
            let side = if replay.inline { dir } else { 1 - dir };
            if state.response_probe && side == 1 {
                let ready = flow.streams[1].as_ref().is_some_and(|s|
                    replay.inline || s.available(flow.progress[0].last_ack()) != 0);
                if ready {
                    state.response_probe = false;
                    state.defer_request = true;
                    flow.detection.fail_request();
                    output.packet_anomaly(flow, counts.packets, reverse, "ldap",
                        "APPLAYER_DETECT_PROTOCOL_ONLY_ONE_DIRECTION")?;
                    if let Some(request) = flow.streams[0].as_mut() {
                        state.frame_offset[0] = request.consumed;
                        request.feed(flow.progress[1].last_ack(), |data| state.feed(0, data, settings, false));
                    }
                }
            }
            if let Some(stream) = flow.streams[side].as_mut().filter(|_| !state.response_probe) {
                let ack = if replay.inline { stream.inline_edge(flow.progress[1-dir].last_ack()) }
                    else { Some(u32::from_be_bytes(packet.header[8..12].try_into().unwrap())) };
                loop {
                    state.frame_offset[side] = stream.consumed;
                    stream.feed_record(flow.raw.as_deref(), side, ack,
                        |data| state.feed(side, data, settings, false));
                    let Some(gap) = ack.and_then(|a| stream.resume_line_gap(a)) else { break };
                    state.gap(side, gap);
                    flow.gap[side] = true;
                    flow.gap_count[side] += 1;
                }
            }
            flow.ldap_tls = state.upgrade;
        } else {
            state.skip[dir] = 0;
            state.feed(dir, packet.payload, settings, true);
            if let Some(slot) = datagram {
                if let Some(tx) = state.transactions.iter().rev().find(|tx| tx.dirty[dir]) {
                    slot.datagram = Some(crate::driver::DatagramTx {
                        app: crate::app_proto::App::Ldap, id: tx.id as u64,
                        log: tx.metadata()?, alerts: tx.packet_alerts,
                    });
                }
            }
        }
        let updated = !tcp || !replay.inline || !packet.payload.is_empty() || packet.header[13] & 5 != 0;
        if let Some((fw, _, wire)) = input.firewall.filter(|_| updated && !state.upgrade && !state.transactions.is_empty()) {
            flow.ldap = Some(state);
            blocked = fw.filter_message(flow, packet, reverse, (replay, wire), counts, output)?;
            state = flow.ldap.take().unwrap();
            state.pending_policy = tcp && flow.firewall.skip_app;
            let messages = state.transactions.iter().filter(|tx| !tx.hook_done[dir])
                .map(crate::firewall::Message::Ldap);
            blocked = blocked || fw.messages(flow, packet, reverse, messages, counts, output)?;
        }
        let rules = if blocked { &[][..] } else { rules };
        if tcp && state.upgrade {
            // StartTLS retires LDAP on a pair of detection packets before
            // the TLS parser gets the next bytes, regardless of direction.
            flow.detection.count_pending(counts);
            state.settings = None;
            for side in [false, true] {
                if let Some((fw, _, _)) = input.firewall {
                    let messages = state.transactions.iter().filter(|tx| !tx.hook_done[usize::from(side)])
                        .map(crate::firewall::Message::Ldap);
                    fw.change_packet(flow, input, reverse != side, messages, counts, output)?;
                }
                state.inspect(flow, side, None, rules, counts, output)?;
                output.complete_packet()?;
            }
            state.log_stream = false;
        } else {
            state.inspect(flow, reverse, Some((counts.packets, updated)), rules, counts, output)?;
        }
    } else if tcp {
        flow.finish_probe();
    }
    flow.ldap = Some(state);
    Ok(blocked)
}

pub fn finish(flow: &mut Flow, rules: &[Rule], counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
    if flow.firewall.blocked { return Ok(()) }
    if let Some(mut state) = flow.ldap.take() {
        if let Some(settings) = state.settings {
            for (dir, stream) in flow.streams.iter_mut().enumerate() {
                if let Some(stream) = stream {
                    state.frame_offset[dir] = stream.consumed;
                    stream.feed_record(flow.raw.as_deref(), dir, None,
                        |bytes| state.feed(dir, bytes, settings, false));
                }
            }
            flow.ldap_tls = state.upgrade;
        }
        for reverse in [false, true] {
            state.inspect(flow, reverse, None, rules, counts, output)?;
            if !reverse && state.log_stream { output.complete_packet()?; }
        }
        if flow.ldap_tls && flow.tls.is_none() {
            // The LDAP transaction belongs to the retired parser. A
            // failed StartTLS leaves no current protocol transaction.
            flow.transactions = 0;
            for name in ["APPLAYER_UNEXPECTED_PROTOCOL", "APPLAYER_NO_TLS_AFTER_STARTTLS"] {
                output.anomaly(flow, None, false, "ldap", name, 0)?;
            }
        }
        flow.ldap = Some(state);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    #[test]
    fn message_size_uses_decimal_bytes_and_only_its_zero_disables_a_limit() {
        let mut config = BTreeMap::from([
            ("app-layer.protocols.ldap.max-tx".into(), "0".into()),
            ("app-layer.protocols.ldap.max-message-size".into(), "0".into()),
            ("app-layer.protocols.ldap.max-responses".into(), "0".into()),
        ]);
        let limits = Settings::load(&config).unwrap().limits;
        assert_eq!((limits.max_tx, limits.limit, limits.max_responses), (0, usize::MAX, 0));
        for (value, expected) in [("128", 128), ("18446744073709551615", usize::MAX)] {
            config.insert("app-layer.protocols.ldap.max-message-size".into(), value.into());
            assert_eq!(Settings::load(&config).unwrap().limits.limit, expected);
        }
    }

    #[test]
    fn invalid_limits_keep_the_defaults() {
        let config = BTreeMap::from([
            ("app-layer.protocols.ldap.enabled".into(), "no".into()),
            ("app-layer.protocols.ldap.max-tx".into(), "-1".into()),
            ("app-layer.protocols.ldap.max-message-size".into(), "2 KiB".into()),
            ("app-layer.protocols.ldap.max-responses".into(), "18446744073709551616".into()),
        ]);
        let limits = Settings::load(&config).unwrap().limits;
        assert_eq!((limits.max_tx, limits.limit, limits.max_responses), (256, 1048576, 1024));
    }

    #[test]
    fn resync_accepts_parse_or_skip() {
        // a message that parses within the cap resyncs
        assert!(resync_accepts(&bytes("300c020101600702010304008000"), 1024));
        // an over-cap message the skip can consume also resyncs, so a gap
        // followed by one does not stall the flow on the buffer
        assert!(resync_accepts(&bytes("30847fffffff"), 1024));
        // neither a header the skip cannot take nor an incomplete one is a
        // resync: the flow keeps waiting
        assert!(!resync_accepts(&bytes("04847fffffff"), 1024));
        assert!(!resync_accepts(
            &bytes("100c020101600702010304008000"),
            1024
        ));
        assert!(!resync_accepts(&bytes("3084"), 1024));
    }

    #[test]
    fn skip_counter_is_per_direction_and_decrements() {
        let mut state = State { skip: [10, 7], ..Default::default() };
        assert_eq!(state.handle_skip(0, 4), 4);
        assert_eq!(state.skip, [6, 7]);
        assert_eq!(state.handle_skip(0, 100), 6);
        assert_eq!(state.skip, [0, 7]);
        assert_eq!(state.handle_skip(1, 3), 3);
        assert_eq!(state.skip[1], 4);
        state.skip[1] = 0;
        assert_eq!(state.handle_skip(1, 5), 0);
    }

    #[test]
    fn gap_fully_inside_skip_is_absorbed() {
        let mut state = State { skip: [100, 0], ..Default::default() };
        state.gap(0, 40);
        assert_eq!(state.skip, [60, 0]);
        assert_eq!(state.resync, [false; 2]);
        state.gap(0, 60);
        assert_eq!(state.skip[0], 0);
        assert!(!state.resync[0]);
    }

    #[test]
    fn gap_reaching_past_skip_arms_resync() {
        let mut state = State { skip: [30, 0], ..Default::default() };
        state.gap(0, 50);
        assert_eq!(state.skip[0], 0);
        assert_eq!(state.resync, [true, false]);
    }

    #[test]
    fn gap_without_skip_arms_resync() {
        let mut state = State::default();
        state.gap(0, 10);
        assert!(state.resync[0]);
        assert_eq!(state.skip[0], 0);
    }

    const LIMIT: usize = 256;

    #[test]
    fn oversize_event_carrier_when_no_transaction() {
        let mut state = State::default();
        for id in 0..2 {
            assert_eq!(state.message_too_large(LIMIT), Some(id));
            assert_eq!(state.transactions.len(), id + 1);
            let tx = &state.transactions[id];
            assert!(tx.complete && tx.carrier);
            assert_eq!(tx.events, ["message_too_large"]);
            assert_eq!(tx.dirty, [true; 2]);
        }
    }

    #[test]
    fn oversize_event_rides_incomplete_tx() {
        let mut state = State::default();
        state.new_tx(LIMIT).unwrap();
        assert_eq!(state.message_too_large(LIMIT), Some(0));
        assert_eq!(state.transactions.len(), 1);
        assert!(!state.transactions[0].complete);
        assert_eq!(state.transactions[0].events, ["message_too_large"]);
    }

    #[test]
    fn oversize_event_at_queue_limit_gets_carrier() {
        let mut state = State::default();
        for _ in 0..=LIMIT { state.new_tx(LIMIT).unwrap(); }
        state.transactions.last_mut().unwrap().complete = true;
        let count = state.transactions.len();
        assert!(count > LIMIT);
        let id = state.message_too_large(LIMIT);
        assert_eq!(state.transactions.len(), count + 1);
        assert!(!state.transactions[0].complete);
        assert_eq!(id, state.transactions.last().map(|tx| tx.id));
        assert_ne!(id, Some(0));
    }

    #[test]
    fn oversize_carrier_does_not_consume_the_exchange_budget() {
        let mut state = State::default();
        for _ in 0..LIMIT { state.new_tx(LIMIT).unwrap(); }
        state.transactions.last_mut().unwrap().complete = true;
        state.message_too_large(LIMIT).unwrap();
        assert!(state.transactions.last().unwrap().carrier);
        let next = state.new_tx(LIMIT).unwrap();
        assert!(!state.transactions[next].carrier);
        assert!(!state.transactions[0].complete);
    }

    #[test]
    fn oversize_event_after_completed_exchange_gets_carrier() {
        let mut state = State::default();
        state.new_tx(LIMIT).unwrap();
        state.transactions[0].complete = true;
        state.message_too_large(LIMIT);
        assert_eq!(state.transactions.len(), 2);
        assert!(state.transactions[1].complete);
        assert_eq!(state.transactions[1].events, ["message_too_large"]);
    }

    #[test]
    fn event_carriers_are_bounded_separately() {
        let mut state = State::default();
        assert_eq!(state.message_too_large(2), Some(0));
        assert_eq!(state.message_too_large(2), Some(1));
        assert_eq!(state.message_too_large(2), Some(1));
        assert_eq!(state.carriers, 2);
        assert_eq!(state.transactions.len(), 2);
        assert_eq!(state.transactions[1].events, ["message_too_large"; 2]);
    }

    const UNBIND: &[u8] = &[0x30, 5, 2, 1, 3, 0x42, 0];

    #[test]
    fn transport_selection_and_partial_messages() {
        let settings = Settings::load(&BTreeMap::from([
            ("app-layer.protocols.ldap.tcp.detection-ports.dp".into(), "[1389, 3268]".into()),
            ("app-layer.protocols.ldap.udp.enabled".into(), "no".into()),
        ])).unwrap();
        assert!(settings.detect(true, &crate::legacy::tcp_flow(1389), UNBIND, false));
        assert!(!settings.detect(true, &crate::legacy::tcp_flow(389), UNBIND, false));
        assert!(!settings.detect(false, &crate::legacy::tcp_flow(389), UNBIND, false));
        assert!(!settings.detect(true, &crate::legacy::tcp_flow(3268), UNBIND, true));
        let mut state = State::default();
        for n in 1..UNBIND.len() {
            assert_eq!(state.feed(0, &UNBIND[..n], settings.limits, false), 0);
        }
        assert!(state.transactions.is_empty());
        assert_eq!(state.feed(0, UNBIND, settings.limits, false), UNBIND.len());
        assert!(state.transactions[0].complete);
    }

    #[test]
    fn skipped_header_frame_keeps_id_and_offset_across_deliveries() {
        let mut limits = Settings::load(&BTreeMap::new()).unwrap().limits;
        limits.limit = 5;
        let mut state = State { capture_frames: true, log_stream: true, ..State::default() };
        assert_eq!(state.feed(0, &[0x30], limits, false), 0);
        assert!(state.frames.is_empty());
        assert_eq!(state.feed(0, &[0x30, 6, 0, 0], limits, false), 4);
        state.frame_offset[0] = 4;
        let rest = [&[0; 4][..], UNBIND].concat();
        assert_eq!(state.feed(0, &rest, limits, false), rest.len());
        assert_eq!(state.frames.len(), 2);
        let header = state.frames[0].view(true);
        assert_eq!((header.id, header.offset, header.tx), (2, 0, Some(1)));
        assert_eq!(header.bytes, [0x30, 6]);
        let request = state.frames[1].view(true);
        assert_eq!((request.id, request.offset, request.tx), (3, 8, Some(2)));
        assert_eq!(request.bytes, UNBIND);
    }

    #[test]
    fn skip_large_message_across_segments() {
        let mut limits = Settings::load(&BTreeMap::new()).unwrap().limits;
        limits.limit = 5;
        let mut state = State::default();
        assert_eq!(state.feed(0, &[0x30, 6, 0, 0], limits, false), 4);
        assert_eq!(state.skip, [4, 0]);
        let data = [&[0; 4][..], UNBIND].concat();
        assert_eq!(state.feed(0, &data, limits, false), data.len());
        assert_eq!(state.skip, [0, 0]);
        assert_eq!(state.transactions.len(), 2);
        assert!(state.transactions[0].carrier);
        assert!(!state.transactions[1].carrier);
        assert_eq!(state.retained, UNBIND.len());
    }
}
