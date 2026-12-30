//! IKE over UDP. Retain negotiated metadata on the flow, deliver each
//! input transaction to inspection and logging, then release its buffers.
use crate::{detect::EnumString, driver::{Sink, Stats}, flow::Flow, rules::{Action, Rule}, uint};
use anyhow::{bail, Context, Result};
use std::io;
use suricata_derive::EnumStringU8 as EventNames;

extern crate ipsec_parser;
use uint::{detect_match_uint, detect_parse_uint, DetectUintData};

fn to_hex(data: &[u8]) -> String { hex::encode(data) }

macro_rules! SCLogDebug { ($($arg:tt)*) => {}; }
#[path = "../rust/src/ike/events.rs"]
mod events;
#[path = "../rust/src/ike/fields.rs"]
mod fields;
#[path = "../rust/src/ike/ikev1.rs"]
mod ikev1;
#[allow(clippy::upper_case_acronyms)]
#[path = "../rust/src/ike/ikev2.rs"]
mod ikev2;
#[allow(dead_code, clippy::too_many_arguments)]
#[path = "../rust/src/ike/parser.rs"]
mod parser;
#[path = "../rust/src/ike/log.rs"]
mod log;
#[path = "../rust/src/ike/sa.rs"]
mod sa;

use events::IkeEvent;
type IKEState = State;
type IKETransaction = Transaction;

use crate::direction::Direction;

#[derive(Default)]
pub struct Transaction {
    pub id: u64,
    ike_version: u8,
    direction: Direction,
    hdr: fields::IkeHeaderWrapper,
    payload_types: fields::IkePayloadWrapper,
    notify_types: Vec<ipsec_parser::NotifyType>,
    errors: u32,
    events: Vec<IkeEvent>,
}

impl Transaction {
    fn set_event(&mut self, event: IkeEvent) { self.events.push(event); }

    fn exchange(&self) -> Option<u8> {
        if self.ike_version == 1 { self.hdr.ikev1_header.exchange_type }
        else { Some(self.hdr.ikev2_header.exch_type.0) }
    }
}

#[derive(Default)]
pub struct State {
    next: u64,
    stopped: bool,
    transactions: Vec<Transaction>,
    ikev1_container: ikev1::Ikev1Container,
    ikev2_container: ikev2::Ikev2Container,
}

impl State {
    fn new_tx(&mut self, direction: Direction) -> Transaction {
        let id = self.next;
        self.next += 1;
        Transaction { id, direction, ..Default::default() }
    }

    fn set_event(&mut self, event: IkeEvent) {
        if let Some(tx) = self.transactions.last_mut() { tx.set_event(event); }
    }

    fn parse(&mut self, bytes: &[u8], reverse: bool) -> bool {
        if bytes.is_empty() { return true }
        let Ok((data, header)) = parser::parse_isakmp_header(bytes) else { return false };
        if header.length as usize != bytes.len() { return false }
        let direction = if reverse { Direction::ToClient } else { Direction::ToServer };
        match header.maj_ver {
            1 => ikev1::handle_ikev1(self, data, header, direction).is_ok(),
            2 => {
                ikev2::handle_ikev2(self, data, header, direction);
                true
            }
            _ => false,
        }
    }
}

pub fn probe(bytes: &[u8]) -> bool {
    let Ok((_, hdr)) = parser::parse_isakmp_header(bytes) else { return false };
    hdr.maj_ver == 1 || (hdr.maj_ver == 2 && hdr.min_ver == 0 &&
        (34..=37).contains(&hdr.exch_type) && hdr.length as usize == bytes.len())
}

#[derive(Clone, Copy, PartialEq)]
pub enum Buffer { Initiator, Responder, Vendor, Nonce, Key }

impl Buffer {
    pub fn parse(name: &str) -> Result<Self> {
        Ok(match name {
            "ike.init_spi" => Self::Initiator,
            "ike.resp_spi" => Self::Responder,
            "ike.vendor" => Self::Vendor,
            "ike.nonce_payload" => Self::Nonce,
            "ike.key_exchange_payload" => Self::Key,
            _ => bail!("unknown IKE buffer {name}"),
        })
    }

    pub fn matches(self, tx: &Transaction, test: impl Fn(&[u8]) -> bool) -> bool {
        let response = tx.direction == Direction::ToClient;
        let v1 = &tx.hdr.ikev1_header;
        match self {
            Self::Initiator => !response && test(tx.hdr.spi_initiator.as_bytes()),
            Self::Responder => response && test(tx.hdr.spi_responder.as_bytes()),
            Self::Vendor => !response && v1.vendor_ids.iter().any(|s| test(s.as_bytes())),
            Self::Nonce => !v1.nonce.is_empty() && test(&v1.nonce),
            Self::Key => !v1.key_exchange.is_empty() && test(&v1.key_exchange),
        }
    }
}

pub struct Field(Test);

enum Test {
    Exchange(DetectUintData<u8>),
    Attribute(sa::DetectIkeChosenSa),
    Nonce(DetectUintData<u32>),
    Key(DetectUintData<u32>),
    Event(IkeEvent),
}

impl Field {
    pub fn parse(key: &str, value: &str) -> Result<Self> {
        Ok(Self(match key {
            "ike.exchtype" => Test::Exchange(detect_parse_uint(value).ok().context("invalid IKE exchange type")?.1),
            "ike.chosen_sa_attribute" => Test::Attribute(sa::ike_detect_chosen_sa_parse_aux(value).context("invalid IKE attribute")?),
            "ike.nonce_payload_length" => Test::Nonce(detect_parse_uint(value).ok().context("invalid IKE nonce length")?.1),
            "ike.key_exchange_payload_length" => Test::Key(detect_parse_uint(value).ok().context("invalid IKE key length")?.1),
            "app-layer-event" => Test::Event(value.split_once('.').and_then(|(_, name)| IkeEvent::from_str(name))
                .context("unknown IKE event")?),
            _ => bail!("unsupported IKE field {key}"),
        }))
    }

    pub(crate) fn direction(&self) -> Option<bool> {
        matches!(self.0, Test::Attribute(_)).then_some(true)
    }

    pub(crate) fn progress(&self) -> usize { usize::from(!matches!(self.0, Test::Event(_))) }

    pub fn matches(&self, tx: &Transaction) -> bool {
        let hdr = &tx.hdr.ikev1_header;
        match &self.0 {
            Test::Exchange(u) => tx.exchange().is_some_and(|v| detect_match_uint(u, v)),
            Test::Attribute(test) => tx.direction == Direction::ToClient && test.matches(tx),
            Test::Nonce(u) => tx.ike_version == 1 && !hdr.nonce.is_empty() && detect_match_uint(u, hdr.nonce.len() as u32),
            Test::Key(u) => tx.ike_version == 1 && !hdr.key_exchange.is_empty() && detect_match_uint(u, hdr.key_exchange.len() as u32),
            Test::Event(event) => tx.events.contains(event),
        }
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

impl Event<'_> {
    pub fn metadata(&self, extended: bool) -> io::Result<serde_json::Value> {
        let state = self.flow.ike.as_ref().expect("active IKE transaction");
        let mut js = crate::jsonbuilder::JsonBuilder::try_new_object().map_err(io::Error::other)?;
        log::log_ike(state, self.tx, u32::from(extended), &mut js).map_err(io::Error::other)?;
        js.close().map_err(io::Error::other)?;
        let mut value: serde_json::Value = serde_json::from_str(js.as_str())?;
        Ok(value["ike"].take())
    }
}

pub fn packet(flow: &mut Flow, input: crate::driver::MessagePacket, parse: bool,
              mut rules: crate::driver::PacketRules<'_>, counts: &mut Stats, output: &mut impl Sink) -> io::Result<bool> {
    let reverse = input.reverse;
    let state = flow.ike.get_or_insert_with(|| {
        if flow.detection.first_datagram() { counts.ike_flows += 1; }
        Box::default()
    });
    if !parse || state.stopped { return Ok(false) }
    if !state.parse(input.packet.payload, reverse) {
        state.stopped = true;
        counts.ike_errors += 1;
    }
    let mut txs = std::mem::take(&mut state.transactions);
    if !state.stopped { counts.ike_tx += state.next - flow.transactions; }
    flow.transactions = state.next;
    let inspect = !state.stopped;
    if !inspect { flow.parser_failure(counts, "ike"); }
    let mut blocked = false;
    let number = Some(counts.packets);
    for (index, tx) in txs.iter().enumerate() {
        if !blocked && inspect {
            blocked = input.blocked(flow, crate::firewall::Message::Ike(tx), counts, output)?;
        }
        if !blocked && index == 0 {
            rules.capture(crate::app_proto::App::Ike, tx.id, ||
                Event { flow, number, reverse, tx, rule: None }.metadata(true))?;
        }
        let bits = crate::hooks::Bits::default();
        let mut alerts = Vec::new();
        for rule in if blocked { &[] } else { rules.selected.rules } {
            if !rule.matches_ike(flow, tx, reverse) { continue }
            if rule.scoped_alert(flow, reverse, counts, tx.id as usize, &bits) {
                alerts.push(rule);
            }
            if flow.action == Some(Action::Pass) { break }
        }
        for rule in alerts {
            output.ike(Event { flow, number, reverse, tx, rule: Some(rule) })?;
        }
        for event in &tx.events {
            output.anomaly(flow, number, reverse, "ike", event.to_str(), tx.id as usize)?;
        }
        if bits.log_enabled() && flow.log_tx(crate::app_proto::App::Ike, tx.id) {
            output.ike(Event { flow, number, reverse, tx, rule: None })?;
        }
    }
    txs.clear();
    flow.ike.as_mut().unwrap().transactions = txs;
    Ok(blocked)
}

#[cfg(test)]
mod legacy;
