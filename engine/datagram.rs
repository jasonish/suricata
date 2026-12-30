//! UDP protocols with one transaction per datagram.
use crate::app_proto::Probe;
use crate::config::ParserMode;
use crate::driver::{Sink, Stats};
use crate::flow::Flow;
use crate::ntp;
use crate::rules::{Comparison, Rule};
use anyhow::{bail, Result};
use serde_json::{json, Value};
use snmp_parser::*;
use std::io;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Protocol { Ntp, Snmp, Dht }

impl Protocol {
    pub fn eve_name(self) -> &'static str {
        if self == Self::Dht { "bittorrent_dht" } else { self.name() }
    }

    pub fn name(self) -> &'static str {
        match self { Self::Ntp => "ntp", Self::Snmp => "snmp", Self::Dht => "bittorrent-dht" }
    }
}

#[derive(Clone)]
pub struct Registration {
    pub(crate) ntp: Probe,
    pub(crate) snmp: Probe,
    dht: ParserMode,
}

impl Registration {
    pub fn load(config: &std::collections::BTreeMap<String, String>) -> Result<Self> {
        Ok(Self {
            ntp: Probe::load(config, "ntp", "udp", "123")?,
            snmp: Probe::load(config, "snmp", "udp", "161,162")?,
            dht: crate::config::transports(config, "bittorrent-dht")?[0],
        })
    }

    pub(crate) fn dht(&self, data: &[u8]) -> bool {
        self.dht.enabled() && data.starts_with(b"d1:ad2:id20:")
    }

    pub(crate) fn parse(&self, proto: Protocol) -> bool {
        match proto {
            Protocol::Ntp => self.ntp.parse,
            Protocol::Snmp => self.snmp.parse,
            Protocol::Dht => self.dht == ParserMode::Parse,
        }
    }
}

// Protocol detection needs the version and envelope shape. Decoding
// the PDU belongs to the parser and can fail after identification.
pub(crate) fn probe_snmp(data: &[u8]) -> bool {
    use der_parser::{ber::BerObjectContent, der::parse_der_sequence};
    let Ok((_, envelope)) = parse_der_sequence(data) else { return false };
    let BerObjectContent::Sequence(fields) = envelope.content else { return false };
    matches!(fields.as_slice(), [version, _, _] if matches!(version.as_u32(), Ok(0 | 1))) ||
        matches!(fields.as_slice(), [version, _, _, _] if version.as_u32() == Ok(3))
}

const TRAPS: [&str; 7] = ["coldstart", "warmstart", "linkdown", "linkup",
    "authenticationfailure", "egpneighborloss", "enterprisespecific"];

const PDUS: [&str; 9] = ["get_request", "get_next_request", "response", "set_request",
    "trap_v1", "get_bulk_request", "inform_request", "trap_v2", "report"];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParseEvent { MalformedData, UnsolicitedResponse, MalformedPacket, VersionMismatch, UnknownSecurityModel }

impl ParseEvent {
    fn parse(proto: Protocol, name: &str) -> Option<Self> {
        let (protocol, event) = name.split_once('.')?;
        if protocol != proto.name() { return None }
        match (proto, event) {
            (Protocol::Ntp | Protocol::Snmp, "malformed_data") => Some(Self::MalformedData),
            (Protocol::Ntp, "unsolicited_response") => Some(Self::UnsolicitedResponse),
            (Protocol::Dht, "malformed_packet") => Some(Self::MalformedPacket),
            (Protocol::Snmp, "version_mismatch") => Some(Self::VersionMismatch),
            (Protocol::Snmp, "unknown_security_model") => Some(Self::UnknownSecurityModel),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::MalformedData => "malformed_data",
            Self::UnsolicitedResponse => "unsolicited_response",
            Self::MalformedPacket => "malformed_packet",
            Self::VersionMismatch => "version_mismatch",
            Self::UnknownSecurityModel => "unknown_security_model",
        }
    }
}

pub struct Message {
    pub protocol: Protocol,
    pub log: Value,
    pdu: Option<u32>,
    ntp: Option<ntp::ntp::Message>,
    usm: Option<String>,
    events: u8,
}

impl Message {
    pub fn parse(protocol: Protocol, data: &[u8]) -> Option<Self> {
        match protocol {
            Protocol::Snmp => Self::snmp(data),
            Protocol::Ntp => Self::ntp(data),
            Protocol::Dht => None,
        }
    }

    fn record(&mut self, event: ParseEvent) { self.events |= 1 << event as u8; }

    fn has_event(&self, event: ParseEvent) -> bool { self.events & (1 << event as u8) != 0 }

    fn track_version(&mut self, initial: &mut Option<u8>) {
        // The first envelope selects the version for both directions.
        // Subsequent mismatches keep that version in EVE and snmp.version.
        let Some(version) = self.log["version"].as_u64() else { return };
        let expected = *initial.get_or_insert(version as u8);
        if version != u64::from(expected) {
            self.record(ParseEvent::VersionMismatch);
            self.log["version"] = json!(expected);
        }
    }

    fn snmp(data: &[u8]) -> Option<Self> {
        let (_, message) = parse_snmp_generic_message(data).ok()?;
        let mut log = json!({});
        let mut usm = None;
        let mut unknown_model = false;
        let pdu = match message {
            SnmpGenericMessage::V1(msg) | SnmpGenericMessage::V2(msg) => {
                log["version"] = json!(msg.version + 1);
                log["community"] = json!(msg.community);
                Some(msg.pdu)
            }
            SnmpGenericMessage::V3(msg) => {
                log["version"] = json!(msg.version);
                if let SecurityParameters::USM(user) = msg.security_params {
                    usm = Some(user.msg_user_name);
                } else {
                    unknown_model = true;
                }
                if let ScopedPduData::Plaintext(plain) = msg.data {
                    if let Some(user) = &usm { log["usm"] = json!(user); }
                    Some(plain.data)
                } else {
                    log["pdu_type"] = json!("encrypted");
                    None
                }
            }
        };
        let kind = pdu.as_ref().map(|p| p.pdu_type().0);
        if let Some(pdu) = pdu {
            let value = pdu.pdu_type().0;
            log["pdu_type"] = json!(PDUS.get(value as usize).map(|s| s.to_string())
                .unwrap_or_else(|| format!("Unknown(0x{value:x})")));
            match &pdu {
                SnmpPdu::Generic(p) if p.err.0 != 0 => log["error"] = json!(format!("{:?}", p.err)),
                SnmpPdu::TrapV1(t) => {
                    log["trap_type"] = json!(format!("{:?}", t.generic_trap));
                    log["trap_oid"] = json!(t.enterprise.to_string());
                    let NetworkAddress::IPv4(addr) = t.agent_addr;
                    log["trap_address"] = json!(addr.to_string());
                }
                _ => {}
            }
            let vars = pdu.vars_iter().map(|v| v.oid.to_string()).collect::<Vec<_>>();
            if !vars.is_empty() { log["vars"] = json!(vars); }
        }
        let mut tx = Self { protocol: Protocol::Snmp, log, pdu: kind, usm, ntp: None, events: 0 };
        if unknown_model { tx.record(ParseEvent::UnknownSecurityModel); }
        Some(tx)
    }

    fn ntp(data: &[u8]) -> Option<Self> {
        let (_, msg) = ntp::ntp::parse(data).ok()?;
        let [a, b, c, d] = msg.reference;
        let log = json!({"version":msg.version, "mode":msg.mode, "stratum":msg.stratum,
            "reference_id":format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}")});
        Some(Self { protocol: Protocol::Ntp, log, pdu: None, usm: None, ntp: Some(msg), events: 0 })
    }

    pub fn buffer(&self, key: &str) -> Option<&[u8]> {
        if key == "usm" { return self.usm.as_deref().map(str::as_bytes) }
        if key == "reference_id" { return self.ntp.as_ref().map(|msg| msg.reference.as_slice()) }
        self.log.get(key)?.as_str().map(str::as_bytes)
    }
}

pub enum Field {
    Ntp(ntp::detect::Field),
    Number(&'static str, Comparison),
    Event(ParseEvent),
}

impl Field {
    pub fn parse(proto: Protocol, option: &str) -> Result<Option<Self>> {
        let Some((key, value)) = option.split_once(':') else { return Ok(None) };
        let key = match (proto, key) {
            (_, "app-layer-event") => return Ok(ParseEvent::parse(proto, value.trim()).map(Self::Event)),
            (Protocol::Ntp, _) => return Ok(ntp::detect::Field::parse(key, value.trim())?.map(Self::Ntp)),
            (Protocol::Snmp, "snmp.version") => "version",
            (Protocol::Snmp, "snmp.trap_type") => "trap_type",
            (Protocol::Snmp, "snmp.pdu_type") => "pdu_type",
            _ => return Ok(None),
        };
        let v = value.trim();
        let name = v.trim_start_matches('!');
        let number = match key {
            "trap_type" => TRAPS.iter().position(|p| p.eq_ignore_ascii_case(name)),
            "pdu_type" => PDUS.iter().position(|p| p.eq_ignore_ascii_case(name)),
            _ => None,
        };
        let cmp = match number {
            Some(_) if v.starts_with("!!") => bail!("invalid negation"),
            Some(n) if v.starts_with('!') => Comparison { mode: crate::uint::DetectUintMode::DetectUintModeNe, ..Comparison::equal(n as u64) },
            Some(n) => Comparison::equal(n as u64),
            None => Comparison::parse_bound(v, 255)?,
        };
        Ok(Some(Self::Number(key, cmp)))
    }

    pub fn matches(&self, msg: &Message) -> bool {
        let (key, cmp) = match self {
            Self::Ntp(field) => return msg.ntp.as_ref().is_some_and(|m| field.matches(m)),
            Self::Event(event) => return msg.has_event(*event),
            Self::Number(key, cmp) => (key, cmp),
        };
        let v = if *key == "trap_type" {
            msg.log["trap_type"].as_str().and_then(|s| TRAPS.iter().position(|p| p.eq_ignore_ascii_case(s))).map(|i| i as u64)
        } else if *key == "pdu_type" { msg.pdu.map(u64::from) } else { msg.log[*key].as_u64() };
        v.is_some_and(|n| cmp.matches(n))
    }
}

#[derive(Clone, Copy)]
pub struct Event<'a> {
    pub flow: &'a Flow,
    pub number: u64,
    pub reverse: bool,
    pub tx: &'a Message,
    pub rule: Option<&'a Rule>,
}

pub fn packet(flow: &mut Flow, input: crate::driver::MessagePacket, mut rules: crate::driver::PacketRules<'_>,
              counts: &mut Stats, output: &mut impl Sink, (proto, parse): (Protocol, bool),
              parsed: Option<Message>) -> io::Result<bool> {
    let crate::driver::MessagePacket { packet, reverse, firewall } = input;
    let data = packet.payload;
    let index = proto as usize;
    let mut malformed = false;
    let message = match proto {
        Protocol::Dht => {
            let Some((log, error)) = crate::bittorrent_dht::parse(data)? else { return Ok(false) };
            malformed = error;
            Some(Message { protocol: proto, log, pdu: None, ntp: None, usm: None, events: 0 })
        }
        Protocol::Ntp | Protocol::Snmp => parsed.or_else(|| Message::parse(proto, data)),
    };
    let Some(mut tx) = message else {
        if parse && matches!(proto, Protocol::Ntp | Protocol::Snmp) && flow.datagram == Some(proto) && flow.transactions > 0 {
            // NTP and SNMP set malformed_data on a retained transaction
            // only. The preceding datagram has already been inspected and
            // freed. Count the parser failure without recreating that tx.
            if firewall.is_none() {
                counts.datagram_errors[index] += 1;
                flow.parser_failure(counts, proto.eve_name());
            }
        }
        return Ok(false)
    };
    if flow.datagram.is_none() {
        flow.datagram = Some(proto);
        if flow.detection.first_datagram() { counts.datagram_flows[index] += 1; }
    }
    if !parse { return Ok(false) }
    flow.transactions += 1;
    if proto == Protocol::Snmp { tx.track_version(&mut flow.snmp_version); }
    if malformed {
        flow.parser_failure(counts, proto.eve_name());
        counts.datagram_errors[index] += 1;
        tx.record(ParseEvent::MalformedPacket);
    } else {
        counts.datagram_tx[index] += 1;
    }
    // Parser exceptions precede transaction detection. Still report the
    // malformed message and its event when policy consumes the packet.
    let inspect = !malformed || counts.app_error_policy.is_none_or(|policy| {
        use crate::flow::ParserPolicy::*;
        policy == Ignore || !counts.ips && matches!(policy, Reject | RejectBoth)
    });
    if inspect && input.blocked(flow, crate::firewall::Message::Datagram(&tx), counts, output)? {
        output.datagram(Event { flow, number: counts.packets, reverse, tx: &tx, rule: None })?;
        return Ok(true);
    }
    rules.capture(crate::app_proto::App::datagram(proto), flow.transactions - 1, || Ok(tx.log.clone()))?;
    let signatures = if inspect { rules.selected.rules } else { &[] };
    let bits = crate::hooks::Bits::default();
    let mut alerts = Vec::new();
    for rule in signatures {
        if rule.matches_datagram(flow, &tx, reverse) {
            if rule.script.as_ref().is_some_and(|s| !s.matches(rule, Some(flow), crate::lua::Event::Datagram(&tx))) { continue }
            if !rule.scoped_alert(flow, reverse, counts, (flow.transactions - 1) as usize, &bits) { continue }
            alerts.push(rule);
        }
    }
    for rule in alerts {
        output.datagram(Event { flow, number: counts.packets, reverse, tx: &tx, rule: Some(rule) })?;
    }
    for event in [ParseEvent::MalformedPacket, ParseEvent::VersionMismatch, ParseEvent::UnknownSecurityModel] {
        if tx.has_event(event) {
            output.anomaly(flow, Some(counts.packets), reverse, proto.name(), event.name(), flow.transactions as usize - 1)?;
        }
    }
    if bits.log_enabled() && flow.log_tx(crate::app_proto::App::datagram(proto), flow.transactions - 1) {
        output.datagram(Event { flow, number: counts.packets, reverse, tx: &tx, rule: None })?;
    }
    Ok(false)
}
