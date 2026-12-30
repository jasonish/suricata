//! UDP QUIC probing, Initial and legacy handshake transactions.
//! The shared parser handles the public handshake. We never inspect 1-RTT data.
use crate::{driver::{Sink, Stats}, flow::Flow, ja4::{JA4, JA4Impl}, rules::{Action, Rule}};
use anyhow::{bail, Result};
use md5::{Digest, Md5};
use serde_json::{json, Value};
use std::{collections::BTreeMap, io};

#[path = "../rust/src/quic/error.rs"]
mod error;
#[allow(clippy::needless_return)]
#[path = "../rust/src/quic/crypto.rs"]
mod crypto;
#[allow(clippy::needless_return)]
#[path = "../rust/src/quic/parser.rs"]
mod parser;
#[allow(clippy::needless_return)]
mod frames {
    use num_derive::FromPrimitive;
    include!("../rust/src/quic/frames.rs");
}
mod cyu {
    macro_rules! SCLogDebug { ($($arg:tt)*) => {}; }
    include!("../rust/src/quic/cyu.rs");
}

use frames::{Frame, StreamTag, QuicTlsExtension, QUIC_MAX_CRYPTO_FRAG_LEN};
use parser::{QuicData, QuicHeader, QuicType};

const DCID_LEN: usize = 16;

#[derive(Clone, Copy)]
enum Handling { Full, Track, Bypass }

#[derive(Clone)]
pub struct Settings {
    pub(crate) probe: crate::app_proto::Probe,
    handling: Handling,
}

impl Settings {
    pub fn load(config: &BTreeMap<String, String>) -> Result<Self> {
        let value = |s| config.get(&format!("app-layer.protocols.quic.{s}")).map(String::as_str);
        let probe = crate::app_proto::Probe::load(config, "quic", "udp", "[443,80]")?;
        let handling = match value("encryption-handling") {
            None | Some("track-only") => Handling::Track,
            Some("full") => Handling::Full,
            Some("bypass") => Handling::Bypass,
            Some(v) => bail!("Unknown value {v} for quic.encryption-handling."),
        };
        Ok(Self { probe, handling })
    }

    pub fn accepts(&self, flow: &Flow, data: &[u8], pickup: bool) -> bool {
        flow.quic.is_some() || (self.probe.accepts_midstream(flow, pickup) &&
            QuicHeader::from_bytes(data, DCID_LEN).is_ok())
    }
}

#[derive(Default)]
pub struct State {
    keys: Option<crypto::QuicKeys>,
    retried: bool,
    hello: [bool; 2],
    fragments: [(Vec<u8>, u32); 2],
    stopped: bool,
    pub(crate) skip_payload: bool,
}

#[derive(Default)]
pub struct Transaction {
    bits: crate::hooks::Bits,
    header: Option<QuicHeader>,
    pub reverse: bool,
    cyu: Vec<cyu::Cyu>,
    sni: Option<Vec<u8>>,
    ua: Option<Vec<u8>>,
    extensions: Vec<QuicTlsExtension>,
    pub ja3: Option<crate::tls::Fingerprint>,
    ja4: Option<JA4>,
    pub anomaly: Option<&'static str>,
}

impl Transaction {
    pub fn metadata(&self) -> Value {
        let mut v = json!({});
        if let Some(header) = &self.header { v["version"] = json!(String::from(header.version)); }
        if let Some(sni) = &self.sni { v["sni"] = json!(String::from_utf8_lossy(sni)); }
        if let Some(ua) = &self.ua { v["ua"] = json!(String::from_utf8_lossy(ua)); }
        if !self.cyu.is_empty() {
            v["cyu"] = Value::Array(self.cyu.iter().map(|fp| json!({"string":fp.string,"hash":fp.hash})).collect());
        }
        if let Some(fp) = &self.ja3 { v[if self.reverse { "ja3s" } else { "ja3" }] = json!(fp); }
        if let Some(fp) = &self.ja4 { v["ja4"] = json!(fp.as_ref()); }
        if !self.extensions.is_empty() {
            v["extensions"] = Value::Array(self.extensions.iter().map(|ext| {
                let mut e = json!({"type":ext.etype.0});
                if let Some(name) = frames::quic_tls_extension_name(ext.etype.0) { e["name"] = json!(name); }
                if !ext.values.is_empty() {
                    e["values"] = json!(ext.values.iter().map(|s| String::from_utf8_lossy(s)).collect::<Vec<_>>());
                }
                e
            }).collect());
        }
        v
    }
}

impl State {
    fn frames(&mut self, tx: &mut Transaction, payload: &[u8], header: &QuicHeader) {
        let dir = usize::from(tx.reverse);
        let (frag, offset) = std::mem::take(&mut self.fragments[dir]);
        let Ok(data) = QuicData::from_bytes(payload, &frag, offset) else {
            tx.anomaly = Some("ERROR_ON_DATA");
            self.stopped = true;
            return
        };
        tx.cyu = cyu::Cyu::generate(header, &data.frames);
        for frame in data.frames {
            match frame {
                Frame::Stream(stream) => {
                    for (tag, bytes) in stream.tags.into_iter().flatten() {
                        match tag {
                            StreamTag::Sni => tx.sni = Some(bytes),
                            StreamTag::Uaid => tx.ua = Some(bytes),
                            _ => {}
                        }
                    }
                }
                Frame::CryptoFrag(f) => {
                    if f.length < QUIC_MAX_CRYPTO_FRAG_LEN {
                        self.fragments[dir] = (f.data, f.offset as u32);
                    } else {
                        tx.anomaly = Some("CRYPTO_FRAG_TOO_LONG");
                    }
                }
                Frame::Crypto(c) => {
                    self.hello[dir] = true;
                    if !tx.reverse { tx.ja4 = c.hs.as_ref().and_then(JA4::try_new); }
                    if let Some(string) = c.ja3 {
                        tx.ja3 = Some(crate::tls::Fingerprint { hash: hex::encode(Md5::digest(&string)), string });
                    }
                    for ext in &c.extv {
                        if ext.etype == tls_parser::TlsExtensionType::ServerName {
                            tx.sni = ext.values.first().cloned();
                        }
                    }
                    tx.extensions.extend(c.extv);
                }
                _ => {}
            }
        }
    }

    // One UDP datagram may contain several long packets. Consume exactly
    // the declared packet length, retaining only the incomplete hello.
    fn parse(&mut self, mut input: &[u8], reverse: bool) -> Vec<Transaction> {
        let mut result = Vec::new();
        while !input.is_empty() && !self.stopped && !self.hello[usize::from(reverse)] {
            let Ok((rest, header)) = QuicHeader::from_bytes(input, DCID_LEN) else {
                self.stopped = true;
                break
            };
            if header.ty == QuicType::Short { break }
            let Some((data, next)) = rest.split_at_checked(usize::from(header.length)) else {
                self.stopped = true;
                break
            };
            let mut tx = Transaction { reverse, ..Default::default() };
            if header.ty == QuicType::Initial {
                if self.keys.is_none() {
                    self.keys = crypto::quic_keys_initial(header.version.0, &header.dcid);
                }
                if let Some(keys) = self.keys.as_ref().filter(|_| !data.is_empty()) {
                    let mut plain = Vec::with_capacity(data.len());
                    match keys.decode_initial(!reverse, &header, data, input, input.len() - rest.len(), &mut plain) {
                        Ok(len) => self.frames(&mut tx, &plain[..len], &header),
                        Err(()) => {
                            self.stopped = true;
                            tx.anomaly = Some("FAILED_DECRYPT");
                        }
                    }
                } else { self.frames(&mut tx, data, &header); }
            } else if reverse && header.ty == QuicType::Retry && !self.retried && self.keys.is_some() {
                // Only the first Retry can restart the client's Initial.
                self.retried = true;
                self.keys = None;
                self.hello[0] = false;
                self.fragments[0] = Default::default();
            }
            tx.header = Some(header);
            result.push(tx);
            input = next;
        }
        result
    }
}

#[derive(Clone, Copy, PartialEq)]
pub enum Field {
    Version, Sni, UserAgent, Cyu(bool), Ja3(bool, bool), Ja4,
}

impl Field {
    pub fn parse(key: &str) -> Option<Self> {
        Some(match key {
            "quic.version" => Self::Version,
            "quic.sni" => Self::Sni,
            "quic.ua" => Self::UserAgent,
            "quic.cyu.hash" => Self::Cyu(true),
            "quic.cyu.string" => Self::Cyu(false),
            "ja3.hash" | "ja3_hash" => Self::Ja3(false, true),
            "ja3.string" | "ja3_string" => Self::Ja3(false, false),
            "ja3s.hash" => Self::Ja3(true, true),
            "ja3s.string" => Self::Ja3(true, false),
            "ja4.hash" => Self::Ja4,
            _ => return None,
        })
    }

    pub fn matches(self, tx: &Transaction, test: impl Fn(&[u8]) -> bool) -> bool {
        match self {
            Self::Version => tx.header.as_ref().is_some_and(|h| h.flags.is_long && test(&h.version_buf)),
            Self::Sni => tx.sni.as_deref().is_some_and(test),
            Self::UserAgent => tx.ua.as_deref().is_some_and(test),
            Self::Cyu(hash) => tx.cyu.iter().any(|v| test(if hash { v.hash.as_bytes() } else { v.string.as_bytes() })),
            Self::Ja3(server, hash) => tx.reverse == server && tx.ja3.as_ref().is_some_and(|v|
                test(if hash { v.hash.as_bytes() } else { v.string.as_bytes() })),
            Self::Ja4 => tx.ja4.as_ref().is_some_and(|v| test(v.as_ref().as_bytes())),
        }
    }
}

#[derive(Clone, Copy)]
pub struct Event<'a> {
    pub flow: &'a Flow,
    pub tx: &'a Transaction,
    pub number: u64,
    pub id: u64,
    pub rule: Option<&'a Rule>,
}

pub fn packet(flow: &mut Flow, input: crate::driver::MessagePacket, settings: &Settings,
              mut rules: crate::driver::PacketRules<'_>, counts: &mut Stats, output: &mut impl Sink) -> io::Result<bool> {
    let reverse = input.reverse;
    let state = flow.quic.get_or_insert_with(|| {
        if flow.detection.first_datagram() { counts.quic_flows += 1; }
        Box::default()
    });
    // The packet completing the second hello was admitted with a
    // payload. The encrypted-traffic mask applies to later datagrams.
    flow.skip_payload |= state.skip_payload;
    if !settings.probe.parse || state.stopped { return Ok(false) }
    let txs = state.parse(input.packet.payload, reverse);
    if state.hello == [true; 2] {
        state.skip_payload = !matches!(settings.handling, Handling::Full);
        flow.bypass_pending |= matches!(settings.handling, Handling::Bypass);
    }
    let inspect = !state.stopped;
    if !inspect {
        counts.quic_errors += 1;
        flow.parser_failure(counts, "quic");
    }
    let start = flow.transactions;
    flow.transactions += txs.len() as u64;
    counts.quic_tx += txs.len() as u64;
    let number = counts.packets;
    let mut blocked = false;
    let mut alerts = Vec::new();
    for (index, tx) in txs.iter().enumerate() {
        let id = start + index as u64;
        if inspect && input.blocked(flow, crate::firewall::Message::Quic(id, tx), counts, output)? {
            blocked = true;
            break;
        }
        if index == 0 {
            rules.capture(crate::app_proto::App::Quic, id, || Ok(tx.metadata()))?;
        }
        for rule in rules.selected.rules {
            if !rule.matches_quic(flow, tx, rules.selected.rules) { continue }
            if rule.script.as_ref().is_some_and(|s| !s.matches(rule, Some(flow), crate::lua::Event::Quic(tx))) { continue }
            if rule.scoped_alert(flow, reverse, counts, id as usize, &tx.bits) {
                alerts.push((rule, tx, id));
            }
            if rule.action == Action::Pass { break }
        }
    }
    for (rule, tx, id) in alerts {
        output.quic(Event { flow, tx, number, id, rule: Some(rule) })?;
    }
    for (index, tx) in txs.iter().enumerate() {
        let id = start + index as u64;
        if let Some(event) = tx.anomaly { output.anomaly(flow, Some(number), reverse, "quic", event, id as usize)?; }
        if tx.bits.log_enabled() && flow.log_tx(crate::app_proto::App::Quic, id) {
            output.quic(Event { flow, tx, number, id, rule: None })?;
        }
    }
    Ok(blocked)
}
