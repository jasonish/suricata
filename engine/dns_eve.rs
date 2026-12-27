use crate::dns::*;
use crate::driver::Transaction;
use crate::eve::{address, capture_time};
use serde::ser::{Serialize, SerializeMap, Serializer};
use std::borrow::Cow;
use serde_json::{json, Value};
use std::collections::BTreeMap;

use crate::eve::text;

fn name(obj: &mut Value, key: &str, n: &DNSName) {
    obj[key] = text(&n.value).into();
    if n.flags.contains(DNSNameFlags::TRUNCATED) {
        obj[format!("{key}_truncated")] = json!(true);
    }
}

fn hex(data: &[u8], separator: &str) -> String {
    data.iter().map(|byte| format!("{byte:02x}")).collect::<Vec<_>>().join(separator)
}

pub(crate) fn fields(data: &DNSRData) -> (&'static str, Vec<Value>) {
    use DNSRData::*;
    let (key, value) = match data {
        A(bytes) | AAAA(bytes) => {
            let addr: std::net::IpAddr = match bytes.len() {
                4 => <[u8; 4]>::try_from(bytes.as_slice()).unwrap().into(),
                16 => <[u8; 16]>::try_from(bytes.as_slice()).unwrap().into(),
                _ => return ("rdata", vec![json!("")]),
            };
            ("rdata", json!(address(addr)))
        }
        CNAME(n) | PTR(n) | MX(n) | NS(n) => ("rdata", json!(text(&n.value))),
        NULL(data) => ("rdata", json!(text(data))),
        TXT(parts) => return ("rdata", parts.iter().map(|v| json!(text(v))).collect()),
        SRV(s) => ("srv", json!({"priority": s.priority, "weight": s.weight,
            "port": s.port, "name": text(&s.target.value)})),
        SOA(s) => {
            let mut soa = json!({"serial": s.serial, "refresh": s.refresh, "retry": s.retry,
                "expire": s.expire, "minimum": s.minimum});
            name(&mut soa, "mname", &s.mname);
            name(&mut soa, "rname", &s.rname);
            ("soa", soa)
        }
        SSHFP(s) => ("sshfp", json!({"algo": s.algo, "type": s.fp_type,
            "fingerprint": hex(&s.fingerprint, ":")})),
        OPT(options) => ("opt", Value::Array(options.iter()
            .map(|o| json!({"code": o.code, "data": hex(&o.data, "")})).collect())),
        Unknown(_) => ("", Value::Null),
    };
    (key, vec![value])
}

// Keep questions and owner names borrowed through serialization. The
// same representation feeds standalone records, alerts and v2 conversion.
pub(crate) struct Payload<'a> {
    settings: &'a Settings,
    msg: &'a DNSMessage,
    id: u64,
}

fn label(bytes: &[u8]) -> Cow<'_, str> {
    std::str::from_utf8(bytes).map(Cow::Borrowed).unwrap_or_else(|_| Cow::Owned(text(bytes)))
}

#[derive(serde::Serialize)]
struct Question<'a> {
    rrtype: Cow<'static, str>,
    rrname: Cow<'a, str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rrname_truncated: Option<bool>,
}

struct Answer<'a> {
    kind: Cow<'static, str>,
    rr: &'a DNSAnswerEntry,
    key: &'static str,
    value: Value,
}

impl Serialize for Answer<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut row = serializer.serialize_map(None)?;
        row.serialize_entry("rrtype", &self.kind)?;
        row.serialize_entry("ttl", &self.rr.ttl)?;
        row.serialize_entry("rrname", &label(&self.rr.name.value))?;
        if self.rr.name.flags.contains(DNSNameFlags::TRUNCATED) {
            row.serialize_entry("rrname_truncated", &true)?;
        }
        if !self.key.is_empty() { row.serialize_entry(self.key, &self.value)?; }
        row.end()
    }
}

impl Serialize for Payload<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let msg = self.msg;
        let flags = msg.header.flags;
        let mut dns = serializer.serialize_map(None)?;
        dns.serialize_entry("version", &3)?;
        dns.serialize_entry("type", if flags & 0x8000 != 0 { "response" } else { "request" })?;
        dns.serialize_entry("tx_id", &self.id)?;
        dns.serialize_entry("id", &msg.header.tx_id)?;
        dns.serialize_entry("flags", &format_args!("{flags:x}"))?;
        dns.serialize_entry("opcode", &((flags >> 11) & 15))?;
        dns.serialize_entry("rcode", &DNSRcode::display(flags & 15))?;
        for (field, mask) in [("qr", 0x8000), ("aa", 0x400), ("tc", 0x200), ("rd", 0x100),
                              ("ra", 0x80), ("z", 0x40)] {
            if flags & mask != 0 { dns.serialize_entry(field, &true)?; }
        }
        if !msg.queries.is_empty() {
            let queries: Vec<_> = msg.queries.iter().filter_map(|q| {
                let kind = DNSRecordType::display(q.rrtype);
                self.settings.allowed(&kind).then(|| Question {
                    rrtype: kind, rrname: label(&q.name.value),
                    rrname_truncated: q.name.flags.contains(DNSNameFlags::TRUNCATED).then_some(true),
                })
            }).collect();
            dns.serialize_entry("queries", &queries)?;
        }
        let mut answers = Vec::new();
        for (section, records) in [("answers", &msg.answers), ("authorities", &msg.authorities),
                                   ("additionals", &msg.additionals)] {
            if records.is_empty() { continue }
            let mut rows = Vec::with_capacity(records.len());
            for rr in records {
                if matches!(&rr.data, DNSRData::OPT(values) if values.is_empty()) { continue }
                let kind = DNSRecordType::display(rr.rrtype);
                if !self.settings.v2 && !self.settings.allowed(&kind) { continue }
                let (key, values) = fields(&rr.data);
                for value in values {
                    rows.push(Answer { kind: kind.clone(), rr, key, value });
                }
            }
            if !rows.is_empty() && (self.settings.detailed || section != "answers") {
                dns.serialize_entry(section, &rows)?;
            }
            if self.settings.grouped && section == "answers" { answers = rows; }
        }
        if self.settings.grouped && !msg.answers.is_empty() {
            // Reuse the converted data for both formats. TXT can have
            // multiple values and OPT never belongs to a grouped answer.
            let mut grouped: BTreeMap<&str, Vec<&Value>> = BTreeMap::new();
            for row in &answers {
                if !row.key.is_empty() && row.key != "opt" {
                    grouped.entry(&row.kind).or_default().push(&row.value);
                }
            }
            dns.serialize_entry("grouped", &grouped)?;
        }
        dns.end()
    }
}

pub struct Settings {
    v2: bool,
    requests: bool,
    responses: bool,
    types: Vec<String>,
    detailed: bool,
    grouped: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self { v2: false, requests: true, responses: true, types: Vec::new(), detailed: true, grouped: true }
    }
}

// A bare "dns" entry has no configuration node. Only a mapping
// (including an empty one) consults the environment for a default.
fn version(config: &BTreeMap<String, String>, base: &str) -> Result<u8, String> {
    let value = config.get(&format!("{base}.version")).cloned()
        .or_else(|| std::env::var("SURICATA_EVE_DNS_VERSION").ok());
    let Some(value) = value else { return Ok(3) };
    value.trim_ascii_start().parse::<u8>().map_err(|_| value)
}

#[derive(Default)]
pub(crate) struct VersionNotices {
    removed: bool,
    deprecated: bool,
}

impl VersionNotices {
    pub(crate) fn report(&mut self, config: &BTreeMap<String, String>, base: &str) -> anyhow::Result<()> {
        if !config.contains_key(base) { return Ok(()) }
        let message = match version(config, base) {
            Ok(1) if !std::mem::replace(&mut self.removed, true) =>
                "Warning: output-json-dns: DNS EVE v1 logging has been removed, will use v2".into(),
            Ok(2) if !std::mem::replace(&mut self.deprecated, true) =>
                "Notice: output-json-dns: DNS EVE v2 logging has been deprecated and will be removed in Suricata 9.0".into(),
            Ok(1..=3) => return Ok(()),
            Ok(number) => format!("Warning: output-json-dns: Invalid EVE DNS version {number}, will use v3"),
            Err(value) => format!("Warning: output-json-dns: Failed to parse EVE DNS log version of \"{value}\""),
        };
        crate::config::diagnostic(config, &message)
    }
}

impl Settings {
    pub fn new(config: &BTreeMap<String, String>, prefix: &str) -> Self {
        Self::for_protocol(config, prefix, "dns")
    }

    pub fn for_protocol(config: &BTreeMap<String, String>, prefix: &str, name: &str) -> Self {
        let base = config.keys().find_map(|k| {
            let (index, rest) = k.strip_prefix(prefix)?.split_once('.')?;
            (rest.split('.').next()? == name).then(|| format!("{prefix}{index}.{name}"))
        });
        let enabled = |key| {
            let setting = base.as_ref().and_then(|b| config.get(&format!("{b}.{key}")));
            !matches!(setting.map(String::as_str), Some("no" | "false"))
        };
        let list = |key| -> Vec<String> {
            config.iter().filter(|(k, _)| base.as_ref()
                .is_some_and(|b| k.starts_with(&format!("{b}.{key}."))))
                .map(|(_, v)| v.to_ascii_uppercase()).collect()
        };
        let formats = list("formats");
        let show = |what: &str| formats.is_empty() || formats.iter().any(|s| s == what);
        let v2 = base.as_ref().is_some_and(|b| version(config, b) == Ok(2));
        Self { v2, requests: enabled("requests"), responses: enabled("responses"), types: list("types"),
            detailed: show("DETAILED"), grouped: show("GROUPED") }
    }

    pub(crate) fn alert_payload(msg: &DNSMessage, id: u64) -> Option<Payload<'_>> {
        // Alerts use detailed v3 for both directions and all record types.
        static ALERT: std::sync::LazyLock<Settings> = std::sync::LazyLock::new(||
            Settings { grouped: false, ..Settings::default() });
        ALERT.payload(msg, id)
    }

    pub fn alert(msg: &DNSMessage, id: u64) -> Option<Value> {
        Self::alert_payload(msg, id).map(|payload| json!(payload))
    }

    fn allowed(&self, kind: &str) -> bool {
        self.types.is_empty() || self.types.iter().any(|name| name == kind)
    }

    pub(crate) fn v2(&self) -> bool { self.v2 }

    pub(crate) fn payload<'a>(&'a self, msg: &'a DNSMessage, id: u64) -> Option<Payload<'a>> {
        let response = msg.header.flags & 0x8000 != 0;
        if (response && !self.responses) || (!response && !self.requests) { return None }
        if (self.v2 || !self.types.is_empty()) &&
                !msg.queries.iter().any(|q| self.allowed(&DNSRecordType::display(q.rrtype))) {
            return None
        }
        Some(Payload { settings: self, msg, id })
    }

    pub fn message(&self, msg: &DNSMessage, id: u64) -> Option<Value> {
        self.payload(msg, id).map(|payload| json!(payload))
    }

    pub fn events(&self, tx: Transaction<'_>, compress: bool) -> Vec<Value> {
        let p = tx.packet;
        let local_kind = tx.message.kind != Kind::Dns;
        // Local name resolution and DNS v2 are logged in flow order.
        // A multicast reply can also be the first packet of its own flow.
        let (src, dst, ports) = if local_kind || self.v2 {
            (tx.flow.src, tx.flow.dst, tx.flow.ports)
        } else {
            (p.src, p.dst, p.ports)
        };
        let mut event = Value::Object(serde_json::Map::with_capacity(14));
        event["event_type"] = "dns".into();
        event["timestamp"] = capture_time(tx.time, tx.wire.ingress.timestamp_carry).into();
        event["flow_id"] = tx.flow_id.into();
        event["pcap_cnt"] = tx.number.into();
        event["pkt_src"] = "wire/pcap".into();
        event["proto"] = p.proto.name().into();
        event["ip_v"] = if p.src.is_ipv4() { 4 } else { 6 }.into();
        event["src_ip"] = crate::eve::format_ip(src, compress).into();
        event["dest_ip"] = crate::eve::format_ip(dst, compress).into();
        event["src_port"] = ports[0].into();
        event["dest_port"] = ports[1].into();
        if !p.context.vlan().is_empty() { event["vlan"] = json!(p.context.vlan()); }
        if local_kind {
            let key = tx.message.kind.name();
            event["event_type"] = json!(key);
            event[key] = local(tx.message);
            return vec![event];
        }
        // The DNS transaction logger needs at least one enabled
        // question. Header-only messages still have IDs and can be
        // attached to an alert, but do not produce standalone records.
        if tx.message.queries.is_empty() { return Vec::new() }
        let Some(mut dns) = self.message(tx.message, tx.id) else { return Vec::new() };
        if self.v2 {
            let fields = dns.as_object_mut().unwrap();
            fields.remove("queries");
            fields.insert("version".into(), json!(2));
            if tx.message.header.flags & 0x8000 != 0 {
                fields.remove("tx_id");
                fields.insert("type".into(), json!("answer"));
                if let Some(q) = tx.message.queries.first() {
                    name(&mut dns, "rrname", &q.name);
                    dns["rrtype"] = DNSRecordType::label(q.rrtype).into();
                }
            } else {
                fields.retain(|key, _| matches!(key.as_str(), "version" | "id" | "tx_id" | "z" | "opcode"));
                fields.insert("type".into(), json!("query"));
                return tx.message.queries.iter().filter_map(|q| {
                    let kind = DNSRecordType::label(q.rrtype);
                    if !self.types.is_empty() && !self.types.contains(&kind) { return None }
                    let mut row = event.clone();
                    row["dns"] = dns.clone();
                    name(&mut row["dns"], "rrname", &q.name);
                    row["dns"]["rrtype"] = json!(kind);
                    Some(row)
                }).collect();
            }
        }
        event["dns"] = dns;
        vec![event]
    }
}

pub fn local(msg: &Message) -> Value {
    let flags = msg.header.flags;
    let mut row = json!({"type": if flags & 0x8000 != 0 { "response" } else { "request" },
        "id":msg.header.tx_id, "opcode":(flags >> 11) & 15});
    let labels: &[&str] = if msg.kind == Kind::Mdns {
        row["rcode"] = json!(flags & 15);
        &["aa", "tc", "rd", "ra", "z", "ad", "cd"]
    } else {
        &["c", "tc", "t"]
    };
    let set: Vec<_> = labels.iter().enumerate()
        .filter_map(|(i, label)| (flags & (0x400 >> i) != 0).then_some(label)).collect();
    if !set.is_empty() { row["flags"] = json!(set); }
    if !msg.queries.is_empty() {
        row["queries"] = Value::Array(msg.queries.iter().map(|q| {
            let mut item = json!({"rrtype": DNSRecordType::label(q.rrtype).to_lowercase()});
            name(&mut item, "rrname", &q.name);
            item
        }).collect());
    }
    for (section, records) in [("answers", &msg.answers), ("authorities", &msg.authorities),
                               ("additionals", &msg.additionals)] {
        if records.is_empty() { continue }
        row[section] = Value::Array(records.iter().map(|rr| {
            let mut item = json!({});
            name(&mut item, "rrname", &rr.name);
            let key = DNSRecordType::label(rr.rrtype).to_lowercase();
            item[key] = match &rr.data {
                DNSRData::TXT(_) => Value::Array(fields(&rr.data).1),
                DNSRData::Unknown(bytes) => json!(text(bytes)),
                _ => fields(&rr.data).1.pop().unwrap_or_default(),
            };
            item
        }).collect());
    }
    row
}
