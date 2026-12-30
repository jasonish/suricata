//! EtherNet/IP encapsulation, CIP messages and per-direction inspection.
#[path = "../rust/src/enip/constant.rs"]
mod constant;
#[allow(dead_code, clippy::needless_return)]
#[path = "../rust/src/enip/parser.rs"]
mod parser;

use crate::{decode::{Packet, Protocol}, detect::EnumString, driver::{Replay, Sink, Stats}, flow::Flow, rules::Rule};
use constant::{EnipCommand, EnipStatus};
use parser::{EnipPdu, EnipPayload, EnipItemPayload};
use std::{collections::BTreeMap, io};

#[allow(clippy::needless_return)]
mod association {
    use super::*;
    include!("../rust/src/enip/association.rs");

    pub(super) fn accepts(data: &[u8]) -> bool { probe(data) }
    pub(super) fn pair(req: &EnipPdu, resp: &EnipPdu) -> bool { response_matches_request(req, resp) }
}

#[allow(clippy::needless_return)]
mod fields {
    use super::{parser::*, Transaction as EnipTransaction, EnipCommand, EnipStatus};
    use crate::{detect::EnumString, jsonbuilder::{JsonBuilder, JsonError}};
    include!("../rust/src/enip/fields.rs");
}

#[allow(clippy::needless_return)]
mod detect {
    use super::{parser::*, Transaction as EnipTransaction, EnipCommand, EnipStatus};
    use crate::uint::*;
    use anyhow::{Context, Result, bail};
    use nom8::{character::complete::{char, digit1, space0}, combinator::{map_opt, opt, verify},
        error::{make_error, ErrorKind}, IResult, Parser};

    use crate::direction::Direction;

    pub enum Field {
        Command(DetectUintData<u16>),
        Status(DetectUintData<u32>),
        Service(DetectCipServiceData),
        CipStatus(DetectUintData<u8>),
        Extended(DetectUintData<u16>),
        Segment(u8, DetectUintArrayData<u32>),
        Version(DetectUintData<u16>),
        Identity(fn(&EnipTransaction) -> Option<u16>, DetectUintData<u16>),
        State(DetectUintData<u8>),
        Serial(DetectUintData<u32>),
        Invalid,
        TooMany,
    }

    impl Field {
        pub fn parse(key: &str, arg: &str) -> Result<Self> {
            let word = || detect_parse_uint::<u16>(arg).ok().context("invalid ENIP value").map(|p| p.1);
            Ok(match key {
                "enip_command" => Self::Command(detect_parse_uint_enum::<_, EnipCommand>(arg).context("invalid ENIP command")?),
                "enip.status" => Self::Status(detect_parse_uint_enum::<_, EnipStatus>(arg).context("invalid ENIP status")?),
                "cip_service" => Self::Service(enip_parse_cip_service(arg).ok().context("invalid CIP service")?.1),
                "enip.cip_status" => Self::CipStatus(detect_parse_uint(arg).ok().context("invalid CIP status")?.1),
                "enip.cip_extendedstatus" => Self::Extended(word()?),
                "enip.cip_class" | "enip.cip_instance" | "enip.cip_attribute" => {
                    let kind = match key { "enip.cip_class" => 8, "enip.cip_instance" => 9, _ => 12 };
                    Self::Segment(kind, detect_parse_array_uint(arg).context("invalid CIP segment")?)
                }
                "enip.protocol_version" => Self::Version(word()?),
                "enip.capabilities" => Self::Identity(tx_get_capabilities, word()?),
                "enip.device_type" => Self::Identity(tx_get_device_type, word()?),
                "enip.identity_status" => Self::Identity(tx_get_identity_status, word()?),
                "enip.product_code" => Self::Identity(tx_get_product_code, word()?),
                "enip.revision" => Self::Identity(tx_get_revision, word()?),
                "enip.vendor_id" => Self::Identity(tx_get_vendor_id, word()?),
                "enip.state" => Self::State(detect_parse_uint(arg).ok().context("invalid ENIP state")?.1),
                "enip.serial" => Self::Serial(detect_parse_uint(arg).ok().context("invalid ENIP serial")?.1),
                "app-layer-event" if arg == "enip.invalid_pdu" => Self::Invalid,
                "app-layer-event" if arg == "enip.too_many_transactions" => Self::TooMany,
                _ => bail!("unsupported ENIP field {key}"),
            })
        }

        pub fn matches(&self, tx: &EnipTransaction, reverse: bool) -> bool {
            let dir = if reverse { Direction::ToClient } else { Direction::ToServer };
            let Some(pdu) = (if reverse { &tx.response } else { &tx.request }) else {
                return matches!(self, Self::TooMany) && tx.limit_events != 0
            };
            match self {
                Self::Invalid => pdu.invalid,
                Self::TooMany => tx.limit_events != 0,
                Self::Command(test) => detect_match_uint(test, pdu.header.cmd),
                Self::Status(test) => enip_get_status(tx, dir).is_some_and(|v| detect_match_uint(test, v)),
                Self::Service(test) => enip_tx_has_cip_service(tx, dir, test) == 1,
                Self::CipStatus(test) => reverse && enip_tx_has_cip_status(tx, test) == 1,
                Self::Extended(test) => reverse && enip_tx_has_cip_extendedstatus(tx, test) == 1,
                Self::Segment(12, test) => !reverse && enip_tx_has_cip_attribute(tx, test) == 1,
                Self::Segment(kind, test) => !reverse && enip_tx_has_cip_segment(tx, test, *kind) == 1,
                Self::Version(test) => tx_get_protocol_version(tx, dir).is_some_and(|v| detect_match_uint(test, v)),
                Self::Identity(get, test) => reverse && get(tx).is_some_and(|v| detect_match_uint(test, v)),
                Self::State(test) => reverse && tx_get_state(tx).is_some_and(|v| detect_match_uint(test, v)),
                Self::Serial(test) => reverse && tx_get_serial(tx).is_some_and(|v| detect_match_uint(test, v)),
            }
        }
    }
    include!("../rust/src/enip/keywords.rs");
}

pub use detect::Field;

#[derive(Clone)]
pub struct Settings {
    pub ports: crate::app_proto::Probe,
    limit: usize,
    detect_only: bool,
}

impl Settings {
    pub fn load(config: &BTreeMap<String, String>) -> anyhow::Result<[Option<Self>; 2]> {
        // Both transports share this limit. It is read before either
        // detection switch, even when both are disabled.
        let limit = crate::config::protocols::max_transactions(config, "enip", 1024)?;
        let [udp, tcp] = crate::config::transports(config, "enip")?;
        let register = |mode: crate::config::ParserMode, transport| -> anyhow::Result<Option<Self>> {
            if !mode.enabled() { return Ok(None) }
            let detect_only = mode == crate::config::ParserMode::Detect;
            let ports = crate::app_proto::Probe::load(config, "enip", transport, "44818")?;
            Ok(Some(Self { ports, limit, detect_only }))
        };
        Ok([register(udp, "udp")?, register(tcp, "tcp")?])
    }

    pub fn detect(&self, flow: &Flow, data: &[u8]) -> bool {
        self.ports.accepts(flow) && association::accepts(data)
    }

    pub(crate) fn detect_udp(&self, flow: &Flow, data: &[u8], pickup: bool) -> bool {
        self.ports.accepts_midstream(flow, pickup) && association::accepts(data)
    }

    pub fn response(&self, packet: &Packet) -> bool {
        self.ports.response(packet, true) && packet.ports[0] != packet.ports[1] &&
            (packet.payload.is_empty() || association::accepts(packet.payload))
    }
}

#[derive(Default)]
pub struct Transaction {
    bits: crate::hooks::Bits,
    pub id: u64,
    request: Option<EnipPdu>,
    response: Option<EnipPdu>,
    frames: [Vec<Frame>; 2],
    done: bool,
    limit_events: usize,
    invalid_events: usize,
    logged: bool,
    inspected: [bool; 2],
    pub(crate) policy: crate::firewall::MessageStatus,
    retained: usize,
}

impl Transaction {
    fn pending(&self, side: usize) -> bool {
        !self.inspected[side] && if side == 0 { self.request.is_some() } else { self.response.is_some() }
    }

    pub fn name(&self, product: bool) -> Option<&[u8]> {
        match &self.response.as_ref()?.payload {
            EnipPayload::ListIdentity(list) if product => match &list.first()?.payload {
                EnipItemPayload::Identity(item) => Some(&item.product_name),
                _ => None,
            },
            EnipPayload::ListServices(list) if !product => match &list.first()?.payload {
                EnipItemPayload::Services(item) => Some(&item.service_name),
                _ => None,
            },
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
pub struct Event<'a> {
    pub flow: &'a Flow,
    pub tx: &'a Transaction,
    pub reverse: bool,
    pub number: Option<u64>,
    pub rule: Option<&'a Rule>,
    pub frame: Option<&'a Frame>,
}

impl Transaction {
    pub fn metadata(&self) -> io::Result<serde_json::Value> {
        let mut js = crate::jsonbuilder::JsonBuilder::try_new_object().map_err(io::Error::other)?;
        fields::log_enip(self, &mut js).map_err(io::Error::other)?;
        js.close().map_err(io::Error::other)?;
        let mut value: serde_json::Value = serde_json::from_str(js.as_str())?;
        Ok(value["enip"].take())
    }
}

pub struct Frame {
    pub kind: &'static str,
    pub id: u64,
    pub offset: u64,
    data: std::sync::Arc<[u8]>,
    range: std::ops::Range<usize>,
    length: usize,
}

impl Frame {
    pub fn bytes(&self) -> &[u8] { &self.data[self.range.clone()] }

    fn complete(&self) -> bool { self.range.len() == self.length }

    pub(crate) fn view(&self, tx: u64) -> crate::frames::Frame<'_> {
        crate::frames::Frame { kind: self.kind, id: self.id, offset: self.offset,
            bytes: self.bytes(), length: self.length as u64, complete: self.complete(), tx: Some(tx) }
    }

    // A connected item starts after the two-byte sequence number,
    // but the frame length still includes those two bytes. TCP can
    // supply them on a later delivery. Never join across a stream gap.
    fn extend(&mut self, offset: u64, input: &[u8]) {
        if self.complete() || self.offset + self.range.len() as u64 != offset { return }
        let Some(suffix) = input.get(..self.length - self.range.len()) else { return };
        let mut data = Vec::with_capacity(self.length);
        data.extend_from_slice(self.bytes());
        data.extend_from_slice(suffix);
        self.data = data.into();
        self.range = 0..self.length;
    }

    fn parse(pdu: &EnipPdu, data: &[u8], offset: u64, next: &mut u64,
             enabled: Option<&[&str]>, following: Option<&[u8]>) -> Vec<Self> {
        use parser::{CipDir, EnipCipRequestPayload, EnipCipResponsePayload};
        if enabled.is_some_and(<[_]>::is_empty) { return Vec::new() }
        let bytes: std::sync::Arc<[u8]> = data.into();
        let mut frames = Vec::new();
        let mut add = |kind: &'static str, start: usize, len: usize, connected: bool| {
            if enabled.is_some_and(|kinds| !kinds.contains(&kind)) { return }
            // Reserve the ID even if a datagram cannot supply this frame.
            *next += 1;
            let Some(end) = start.checked_add(len) else { return };
            let mut frame = Self { kind, id: *next, offset: offset + start as u64,
                data: bytes.clone(), range: start..end.min(data.len()), length: len };
            if end > data.len() {
                let Some(rest) = following else { return };
                if !connected || end - data.len() != 2 || start >= data.len() { return }
                frame.extend(offset + data.len() as u64, rest);
            }
            frames.push(frame);
        };
        add("hdr", 0, 24, false);
        add("data", 24, data.len() - 24, false);
        add("pdu", 0, data.len(), false);
        for item in parser::enip_pdu_get_items(pdu) {
            add("enip.item", item.start, 4 + item.item_length as usize, false);
        }
        if let EnipPayload::Cip(cip) = &pdu.payload {
            for item in &cip.items {
                let EnipItemPayload::Data(d) = &item.payload else { continue };
                add("cip", item.cip_offset, item.item_length as usize, d.seq_num.is_some());
                let multi = match &d.cip.cipdir {
                    CipDir::Request(r) => match &r.payload { EnipCipRequestPayload::Multiple(m) => m, _ => continue },
                    CipDir::Response(r) => match &r.payload { EnipCipResponsePayload::Multiple(m) => m, _ => continue },
                    _ => continue,
                };
                for (&pos, &len) in multi.offset_list.iter().zip(&multi.size_list) {
                    add("cip", item.cip_offset + multi.offset_from_cip + pos as usize, len, false);
                }
            }
        }
        frames
    }
}

#[derive(Default)]
pub struct State {
    pending_inspection: bool,
    transactions: Vec<Transaction>,
    retired: Option<Box<Transaction>>,
    next: u64,
    frame_ids: [u64; 2],
    // Only the last connected item can end beyond the current PDU.
    // Its transaction can retire before the rest of the frame arrives.
    open: [Option<(u64, Frame)>; 2],
    // Consecutive ACKs may deliver the suffix before the first
    // inspection moves an incomplete frame out of its transaction.
    queued: [Option<u64>; 2],
    // A logger enables all frame kinds. With signatures alone only
    // the selected kinds consume IDs and require retained wire bytes.
    frame_kinds: Option<Vec<&'static str>>,
    log_frames: bool,
    offset: [u64; 2],
    limit: usize,
    detect_only: bool,
    inline: bool,
    logging: bool,
    grouped: [bool; 2],
    updated: [bool; 2],
    retained: usize,
    resync: [bool; 2],
    errors: u64,
}

impl State {
    pub(crate) fn guess(&self, id: u64) -> Option<&Transaction> {
        self.retired.as_deref().filter(|tx| tx.id == id)
            .or_else(|| self.transactions.iter().find(|tx| tx.id == id))
    }

    pub(crate) fn requests_only(&self) -> bool {
        self.offset[0] != 0 && self.offset[1] == 0
    }

    pub(crate) fn unfinished(&self, dir: usize) -> bool {
        if self.pending_inspection { return true }
        // The log cursor cannot pass an outstanding entry if logging
        // is disabled or a later transaction has already been freed.
        let Some(last) = self.transactions.last() else { return false };
        !self.logging || last.id + 1 < self.next || self.transactions.iter().any(|tx| {
            let missing = if dir == 0 { tx.request.is_none() } else { tx.response.is_none() };
            !tx.logged || !self.grouped[dir] || !tx.done && missing ||
                tx.limit_events != 0 && !tx.inspected[dir]
        })
    }

    pub(crate) fn inspected(&self, dir: usize) -> u64 {
        self.transactions.iter().find(|tx| !tx.done &&
            if dir == 0 { tx.request.is_none() } else { tx.response.is_none() })
            .map_or(self.next, |tx| tx.id)
    }

    fn extend_frame(&mut self, side: usize, input: &[u8]) {
        if let Some((_, frame)) = &mut self.open[side] {
            frame.extend(self.offset[side], input);
        }
        if let Some(id) = self.queued[side] {
            if let Some(tx) = self.transactions.iter_mut().rev().find(|tx| tx.id == id) {
                for frame in &mut tx.frames[side] {
                    frame.extend(self.offset[side], input);
                }
            }
        }
    }

    fn feed(&mut self, side: usize, input: &[u8], tcp: bool) -> usize {
        self.extend_frame(side, input);
        if self.resync[side] {
            if !association::accepts(input) { return input.len() }
            self.resync[side] = false;
        }
        let mut bytes = input;
        while bytes.len() >= 24 {
            let size = 24 + usize::from(u16::from_le_bytes([bytes[2], bytes[3]]));
            if bytes.len() < size { break }
            let (data, rest) = bytes.split_at(size);
            bytes = rest;
            let offset = self.offset[side];
            self.offset[side] += size as u64;
            let Ok((_, pdu)) = parser::parse_enip_pdu(data) else { self.errors += 1; continue };
            let found = if side == 1 {
                self.transactions.iter_mut().position(|tx| {
                    if tx.response.is_some() { return false }
                    let Some(request) = &tx.request else { return false };
                    tx.done = true;
                    association::pair(request, &pdu)
                })
            } else { None };
            if self.retained + size > 16 * 1024 * 1024 { self.errors += 1; continue }
            let index = if let Some(index) = found { index } else {
                if self.transactions.len() >= self.limit {
                    // Reaching max-tx completes the outstanding requests.
                    // Only the first transaction carries the limit event.
                    if let Some(first) = self.transactions.first_mut() {
                        first.limit_events += 1;
                    }
                    for tx in &mut self.transactions { tx.done = true; }
                    if !tcp { break }
                    continue;
                }
                self.transactions.push(Transaction { id: self.next, ..Default::default() });
                self.next += 1;
                self.transactions.len() - 1
            };
            let tx = &mut self.transactions[index];
            tx.frames[side] = Frame::parse(&pdu, data, offset, &mut self.frame_ids[side],
                self.frame_kinds.as_deref(), tcp.then_some(rest));
            if tx.frames[side].iter().any(|frame| !frame.complete()) {
                self.queued[side] = Some(tx.id);
            }
            self.retained += size;
            tx.retained += size;
            tx.invalid_events += usize::from(pdu.invalid);
            if side == 0 { tx.request = Some(pdu); }
            else { tx.response = Some(pdu); }
            if !tcp { break }
        }
        input.len() - bytes.len()
    }

    fn inspect(&mut self, flow: &mut Flow, reverse: bool, delivery: Option<(u64, bool, bool)>, rules: &[Rule],
               counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
        let number = delivery.map(|(n, _, _)| n);
        let transport = usize::from(flow.proto == Protocol::Tcp);
        counts.enip_errors[transport] += std::mem::take(&mut self.errors);
        counts.enip_tx[transport] += self.next.saturating_sub(flow.transactions);
        flow.transactions = self.next;
        let side = usize::from(reverse);
        // A passive TCP ACK parses the other direction. Detection
        // sees the new event now, but cleanup runs on the next packet
        // in each direction. Inline packets update their own direction.
        let parsed = delivery.is_none_or(|(_, closed, updated)| {
            updated || closed && self.offset[side] != 0
        });
        let deferred = transport == 1 && !self.inline && delivery.is_some();
        let cleanup = std::mem::take(&mut self.updated[side]) || !deferred && parsed;
        if deferred && parsed { self.updated = [true; 2]; }
        let inspect_limit = parsed || cleanup;
        let end = match delivery {
            None => Some(crate::frames::End::Timeout),
            Some((n, true, _)) => Some(crate::frames::End::Ack(n)),
            _ => None,
        };
        let stream = if transport == 1 && (end.is_some() || self.transactions.iter().any(|tx| tx.pending(side))) {
            crate::frames::inspect_stream_end(flow, side, "enip", end, rules.iter().enumerate())
        } else { None };
        if end.is_some() {
            if let Some(stream) = &flow.streams[side] {
                self.extend_frame(side, stream.pending());
            }
        }
        self.queued[side] = None;
        let previous = self.open[side].take_if(|(_, frame)| frame.complete() || end.is_some());
        let mut alerts = Vec::new();
        let mut batch = crate::rules::FrameBatch::new(flow, reverse);
        for (rank, rule) in rules.iter().enumerate() {
            if !rule.header.enip {
                if let Some(view) = stream.as_ref().filter(|s| s.matched(rank)) {
                    view.alert(flow, number, rule, counts, output)?;
                }
                continue
            }
            if let Some(kind) = rule.enip_frame() {
                // Alert order is by decreasing transaction ID. Multiple
                // items within a transaction retain their wire order.
                let current = self.transactions.iter().rev().filter(|tx| tx.pending(side))
                    .flat_map(|tx| tx.frames[side].iter().map(move |frame| (tx.id, Some(tx), frame)));
                let late = previous.as_ref().map(|(id, frame)| {
                    (*id, self.transactions.iter().find(|tx| tx.id == *id), frame)
                });
                for (id, tx, frame) in current.chain(late) {
                    if frame.kind != kind || !frame.complete() && !self.inline ||
                            !batch.allows(rule, frame.id, frame.bytes()) ||
                            !rule.matches_enip(flow, tx, reverse, Some(frame)) { continue }
                    if let Some(tx) = tx {
                        if rule.scoped_alert(flow, reverse, counts, id as usize, &tx.bits) {
                            output.enip(Event { flow, tx, number, reverse, rule: Some(rule), frame: Some(frame) })?;
                        }
                    } else if rule.transaction_alert(flow, reverse, counts, id as usize) {
                        // Frame ID and transaction ID survive retirement.
                        // Transaction fields and metadata do not.
                        output.application_frame(crate::frames::Event { flow, protocol: "enip", number,
                            reverse, frame: frame.view(id), rule: Some(rule) })?;
                    }
                }
            } else {
                for tx in &self.transactions {
                    if tx.inspected[side] { continue }
                    if !tx.pending(side) && (!inspect_limit || tx.limit_events == 0 || !rule.enip_limit()) { continue }
                    if !rule.matches_enip(flow, Some(tx), reverse, None) { continue }
                    if !rule.scoped_alert(flow, reverse, counts, tx.id as usize, &tx.bits) { continue }
                    alerts.push((rule, tx));
                }
            }
        }
        for (rule, tx) in alerts {
            output.enip(Event { flow, tx, number, reverse, rule: Some(rule), frame: None })?;
        }
        if let Some(view) = stream {
            view.log_frame(flow, number, output)?;
        }
        if let Some((id, frame)) = previous.filter(|_| self.log_frames) {
            output.application_frame(crate::frames::Event { flow, protocol: "enip", number,
                reverse, frame: frame.view(id), rule: None })?;
        }
        for tx in &mut self.transactions {
            if tx.pending(side) || inspect_limit && tx.done {
                tx.inspected[side] = true;
                for frame in tx.frames[side].drain(..) {
                    if !frame.complete() && end.is_none() {
                        self.open[side] = Some((tx.id, frame));
                    } else if self.log_frames {
                        output.application_frame(crate::frames::Event { flow, protocol: "enip", number,
                            reverse, frame: frame.view(tx.id), rule: None })?;
                    }
                }
            }
        }
        // Parser failure marks both sides at EOF even if the policy
        // continues parsing subsequent datagrams.
        let both_closed = transport == 0 && flow.app_error.is_some() ||
            !self.inline && self.offset.iter().all(|n| *n != 0) &&
                matches!(end, Some(crate::frames::End::Ack(_)));
        // A request without a response is final only after the peer's
        // last open record receives its own EOF inspection.
        let at_eof = number.is_none() && reverse;
        for tx in &mut self.transactions {
            // Invalid PDUs are reported on delivery, including UDP
            // requests which never acquire a matching response.
            for _ in 0..std::mem::take(&mut tx.invalid_events) {
                output.anomaly(flow, number, reverse, "enip", "invalid_pdu", tx.id as usize)?;
            }
            if !tx.logged && (tx.done || at_eof || both_closed) {
                for _ in 0..tx.limit_events {
                    output.anomaly(flow, number, reverse, "enip", "too_many_transactions", tx.id as usize)?;
                }
                if tx.bits.log_enabled() && flow.log_tx(crate::app_proto::App::Enip, tx.id) {
                    output.enip(Event { flow, tx, number, reverse: false, rule: None, frame: None })?;
                }
                tx.logged = true;
            }
        }
        self.retired = None;
        let keep = flow.proto == Protocol::Udp || flow.packet_guess.is_some();
        if !cleanup { return Ok(()) }
        self.transactions.retain_mut(|tx| {
            let inspected = self.grouped.iter().zip(tx.inspected).all(|(&group, seen)| !group || seen);
            if tx.done && tx.logged && inspected && !tx.pending(side) {
                self.retained -= tx.retained;
                if keep && tx.id + 1 == self.next {
                    self.retired = Some(Box::new(std::mem::take(tx)));
                }
                false
            } else { true }
        });
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
pub fn packet(flow: &mut Flow, input: crate::driver::MessagePacket, settings: &Settings, replay: &Replay,
              selected: crate::rules::Selection<'_>, counts: &mut Stats, output: &mut impl Sink) -> io::Result<bool> {
    let crate::driver::MessagePacket { packet, reverse, .. } = input;
    let mut blocked = false;
    let rules = selected.rules;
    let tcp = flow.proto == Protocol::Tcp;
    let mut state = flow.enip.take().unwrap_or_else(|| {
        if tcp && !settings.detect_only {
            flow.detection.defer_counter(crate::app_proto::App::Enip);
        } else if tcp || flow.detection.first_datagram() {
            counts.enip_flows[usize::from(tcp)] += 1;
        }
        let stream = tcp && (replay.log_frames || rules.iter().any(|r| r.stream_frame() == Some("enip")));
        let frame_kinds = (!replay.log_frames).then(|| {
            let mut kinds: Vec<_> = rules.iter().filter_map(Rule::enip_frame).collect();
            kinds.sort_unstable();
            kinds.dedup();
            kinds
        });
        Box::new(State { limit: settings.limit, detect_only: settings.detect_only, frame_kinds,
            inline: tcp && replay.inline, logging: output.transaction_logs().enip,
            frame_ids: [u64::from(stream); 2], log_frames: replay.log_frames, ..Default::default() })
    });
    if !settings.detect_only {
        if tcp && replay.detection_enabled {
            state.grouped = [false, true].map(|reverse| selected.tcp_group(flow.ports[1], reverse));
        }
        let dir = usize::from(reverse);
        let before = state.offset;
        if tcp {
            let stream = flow.streams[dir].get_or_insert_with(|| Box::new(replay.budget.stream()));
            stream.observe("enip", replay, rules);
            stream.accept(packet);
            let side = if replay.inline { dir } else { 1 - dir };
            if let Some(stream) = &mut flow.streams[side] {
                let ack = (!replay.inline).then(|| u32::from_be_bytes(packet.header[8..12].try_into().unwrap()));
                loop {
                    stream.feed(ack, |data| state.feed(side, data, true));
                    let Some(gap) = ack.and_then(|a| stream.resume_line_gap(a)) else { break };
                    state.offset[side] += gap as u64;
                    state.resync[side] = true;
                    flow.gap[side] = true;
                }
            }
        } else {
            // UDP delivers one PDU per datagram. A short header or body
            // cannot be completed by bytes from the following datagram.
            if state.feed(dir, packet.payload, false) == 0 && !packet.payload.is_empty() {
                state.errors += 1;
            }
            if state.errors != 0 { flow.parser_failure(counts, "enip_udp"); }
        }
        let delivery = (counts.packets, tcp && crate::frames::closes(flow, packet), before != state.offset);
        if input.firewall.is_some() && state.transactions.iter().any(|tx| tx.pending(dir)) {
            // A connection may have several outstanding requests. Carry
            // transaction acceptance with the request until its reply.
            let transactions = std::mem::take(&mut state.transactions);
            flow.enip = Some(state);
            let messages = transactions.iter().filter(|tx| tx.pending(dir)).map(crate::firewall::Message::Enip);
            blocked = input.blocked_messages(flow, messages, counts, output)?;
            state = flow.enip.take().unwrap();
            state.transactions = transactions;
            state.pending_inspection = tcp && flow.firewall.skip_app;
        }
        state.inspect(flow, reverse, Some(delivery), if blocked { &[] } else { rules }, counts, output)?;
    } else if tcp {
        flow.finish_probe();
    }
    flow.enip = Some(state);
    Ok(blocked)
}

pub(crate) fn drain(flow: &mut Flow, dir: usize, counts: &mut Stats) {
    if let (Some(state), Some(stream)) = (&mut flow.enip, &mut flow.streams[dir]) {
        let ack = if state.inline { None } else { flow.progress[1 - dir].last_ack() };
        stream.feed(ack, |data| state.feed(dir, data, true));
        counts.enip_tx[1] += state.next.saturating_sub(flow.transactions);
        flow.transactions = state.next;
    }
}

pub fn finish(flow: &mut Flow, rules: &[Rule], counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
    // UDP teardown has no stream EOF packet to complete an unmatched
    // request or response. Completed pairs were logged on the wire.
    // A firewall flow drop also prevents stream EOF delivery. Do not
    // manufacture an ENIP log for its unanswered request at shutdown.
    if flow.proto == Protocol::Udp || flow.firewall.blocked { return Ok(()) }
    if let Some(mut state) = flow.enip.take() {
        if state.detect_only { flow.enip = Some(state); return Ok(()) }
        for (dir, stream) in flow.streams.iter_mut().enumerate() {
            if let Some(stream) = stream {
                let ack = if state.inline { None } else { flow.progress[1 - dir].last_ack() };
                stream.feed(ack, |bytes| state.feed(dir, bytes, true));
            }
        }
        for reverse in [false, true] {
            state.inspect(flow, reverse, None, rules, counts, output)?;
            if !reverse { output.complete_packet()?; }
        }
        flow.enip = Some(state);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connected_frame_uses_contiguous_tcp_bytes_only() {
        // SendUnitData with a single connected GetAttributeSingle item.
        let mut data = [0; 46];
        data[0] = 0x70;
        data[2] = 22;
        data[30] = 1;
        data[32..].copy_from_slice(&[0xb1, 0, 10, 0, 1, 0, 0x0e, 3, 0x20, 1, 0x24, 1, 0x30, 1]);
        let state = || State { limit: 2, frame_kinds: Some(vec!["cip"]), ..Default::default() };
        let mut split = state();
        assert_eq!(split.feed(0, &data, true), data.len());
        let frame = &split.transactions[0].frames[0][0];
        assert_eq!((frame.offset, frame.length, frame.complete()), (38, 10, false));
        assert_eq!(frame.bytes(), &data[38..]);
        assert_eq!(split.feed(0, &data[..1], true), 0);
        assert!(!split.transactions[0].frames[0][0].complete());
        assert_eq!(split.feed(0, &data[..2], true), 0);
        let mut joined = state();
        joined.feed(0, &data.repeat(2), true);
        let frame = &split.transactions[0].frames[0][0];
        assert!(frame.complete());
        assert_eq!(frame.bytes(), joined.transactions[0].frames[0][0].bytes());
        assert_eq!(&frame.bytes()[8..], &data[..2]);

        let mut gap = state();
        gap.feed(0, &data, true);
        gap.offset[0] += 1;
        gap.feed(0, &data, true);
        assert!(!gap.transactions[0].frames[0][0].complete());
        let mut udp = state();
        udp.feed(0, &data, false);
        assert!(udp.transactions[0].frames[0].is_empty());
        assert_eq!(udp.frame_ids[0], 1);
    }

    #[test]
    fn max_transactions_completes_the_batch() {
        let mut data = [0; 28];
        data[0] = 0x65;
        data[2] = 4;
        data[24] = 1;
        let mut state = State { limit: 2, ..Default::default() };
        assert_eq!(state.feed(0, &data.repeat(2), true), 56);
        assert!(state.transactions.iter().all(|tx| !tx.done && tx.limit_events == 0));
        assert_eq!(state.feed(0, &data, true), 28);
        assert!(state.transactions.iter().all(|tx| tx.done));
        assert_eq!(state.transactions[0].limit_events, 1);
        assert_eq!(state.transactions[1].limit_events, 0);
        assert_eq!((state.next, state.errors), (2, 0));
    }

    #[test]
    fn frame_kinds_reserve_only_enabled_ids() {
        let mut data = [0; 28];
        data[0] = 0x65;
        data[2] = 4;
        data[24] = 1;
        let mut state = State { limit: 2, frame_kinds: Some(vec!["pdu"]),
            frame_ids: [1; 2], ..Default::default() };
        state.feed(0, &data.repeat(2), true);
        for (index, tx) in state.transactions.iter().enumerate() {
            assert!(tx.pending(0));
            assert!(!tx.pending(1));
            assert_eq!(tx.frames[0].len(), 1);
            assert_eq!(tx.frames[0][0].kind, "pdu");
            assert_eq!(tx.frames[0][0].id, index as u64 + 2);
        }
        let mut state = State { limit: 1, frame_kinds: Some(Vec::new()), ..Default::default() };
        state.feed(0, &data, true);
        assert!(state.transactions[0].pending(0));
        assert!(state.transactions[0].frames[0].is_empty());
    }

    #[test]
    fn split_session_and_response() {
        let mut data = [0; 28];
        data[0] = 0x65;
        data[2] = 4;
        data[24] = 1;
        let mut state = State { limit: 2, ..Default::default() };
        for n in 0..data.len() {
            assert_eq!(state.feed(0, &data[..n], true), 0);
        }
        assert_eq!(state.feed(0, &data, true), 28);
        data[4] = 1;
        assert_eq!(state.feed(1, &data, true), 28);
        assert_eq!(state.transactions.len(), 1);
        let tx = &state.transactions[0];
        assert!(tx.done);
        assert_eq!(tx.frames[0][0].bytes().len(), 24);
        assert_eq!(tx.frames[1][1].bytes(), &[1, 0, 0, 0]);
        assert_eq!(tx.frames[1][2].id, 3);
    }
}
