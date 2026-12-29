//! Convert engine events to the read-only, versioned plugin interfaces.
use crate::decode::Packet;
use crate::decoder_events::Wire;
use crate::driver::{Alert, Sink, Stats, Transaction};
use crate::flow::Flow;
use chrono::{DateTime, Utc};
use serde_json::Value;
use std::cell::RefCell;
use std::io;
use std::net::IpAddr;
use suricata_plugin::{api::{self, Observation}, Logger, Module};

/// One independent set of plugin output contexts per replay. Modules
/// and compiled rules may outlive any number of queued jobs.
pub struct OutputPlugins {
    pub loggers: Option<Loggers>,
    pub destinations: std::collections::BTreeMap<String, suricata_plugin::Destination>,
}

impl OutputPlugins {
    pub fn open(modules: &[Module], config: &std::collections::BTreeMap<String, String>) -> anyhow::Result<Self> {
        use crate::control::Target;
        let loggers = Loggers::open(modules)?;
        let mut destinations = std::collections::BTreeMap::new();
        if !modules.is_empty() {
            for (key, kind) in config {
                if kind != "eve-log" || !key.strip_prefix("outputs.").is_some_and(|s| s.parse::<usize>().is_ok()) {
                    continue
                }
                let prefix = format!("{key}.eve-log");
                let get = |name: &str| config.get(&format!("{prefix}.{name}")).map(String::as_str);
                let name = Target::eve_type(get);
                if Target::builtin(name) || name == "redis" || matches!(get("enabled"), Some("false" | "no" | "0")) {
                    continue
                }
                // Report an unrecognized name in output order, after
                // any earlier destination has initialized.
                if let Some(destination) = modules.iter().find_map(|module| module.open(name)) {
                    destinations.insert(prefix, destination);
                }
            }
        }
        Ok(Self { loggers, destinations })
    }

    pub fn finish(self) -> io::Result<()> {
        if let Some(hooks) = self.loggers { hooks.finish()?; }
        for destination in self.destinations.into_values() { destination.finish()?; }
        Ok(())
    }
}

pub struct Loggers(RefCell<Vec<Logger>>);

impl Loggers {
    pub fn open(modules: &[Module]) -> io::Result<Option<Self>> {
        let mut loggers = Vec::new();
        for module in modules {
            if let Some(logger) = module.logger()? { loggers.push(logger); }
        }
        Ok((!loggers.is_empty()).then(|| Self(RefCell::new(loggers))))
    }

    pub fn finish(self) -> io::Result<()> {
        for logger in self.0.into_inner() { logger.finish()?; }
        Ok(())
    }

    fn record(&self, event: &Observation, bytes: &[u8]) -> io::Result<()> {
        for logger in self.0.borrow_mut().iter_mut() {
            logger.observe(event, bytes)?;
        }
        Ok(())
    }
}

pub trait Enrich {
    // A plugin can add fields after seeing the complete mutable record.
    fn needs_event(&self) -> bool { true }
    fn enrich(&self, event: &mut Value) -> io::Result<()>;
}

impl Enrich for () {
    fn needs_event(&self) -> bool { false }
    fn enrich(&self, _: &mut Value) -> io::Result<()> { Ok(()) }
}

fn merge(event: &mut Value, bytes: &[u8]) -> io::Result<()> {
    if bytes.is_empty() { return Ok(()) }
    let fields: serde_json::Map<String, Value> = serde_json::from_slice(bytes)?;
    let base = event.as_object_mut().ok_or_else(|| io::Error::other("expected EVE object"))?;
    if let Some(name) = fields.keys().find(|name| base.contains_key(*name)) {
        return Err(io::Error::other(format!("logger would overwrite EVE field {name}")));
    }
    base.extend(fields);
    Ok(())
}

impl Enrich for &Loggers {
    fn enrich(&self, event: &mut Value) -> io::Result<()> {
        let id = event["flow_id"].as_u64().unwrap_or_default();
        for logger in self.0.borrow_mut().iter_mut().filter(|l| l.enriches()) {
            let input = serde_json::to_vec(event)?;
            merge(event, logger.enrich(id, &input)?)?;
        }
        Ok(())
    }
}

fn address(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V6(ip) => ip.octets(),
        IpAddr::V4(ip) => {
            let mut addr = [0; 16];
            addr[..4].copy_from_slice(&ip.octets());
            addr
        }
    }
}

fn observation(flow: &Flow, kind: u32) -> Observation {
    let mut app_proto = [0; 32];
    let name = flow.detection.name().unwrap_or("unknown").as_bytes();
    let len = name.len().min(app_proto.len() - 1);
    app_proto[..len].copy_from_slice(&name[..len]);
    Observation {
        kind, timestamp_us: flow.end.timestamp_micros(), flow_id: flow.public_id,
        packets: flow.packets, bytes: flow.bytes, app_proto,
        ip_version: if flow.src.is_ipv4() { 4 } else { 6 }, ip_proto: flow.proto.number(),
        src_ip: address(flow.src), dest_ip: address(flow.dst), src_port: flow.ports[0],
        dest_port: flow.ports[1], ..Default::default()
    }
}

impl Sink for &Loggers {
    fn packet(&mut self, packet: &Packet, wire: Wire<'_>) -> io::Result<()> {
        let event = Observation {
            kind: api::PACKET, timestamp_us: wire.time.timestamp_micros(), packet_number: wire.number,
            ip_version: if packet.src.is_ipv4() { 4 } else { 6 }, ip_proto: packet.proto.number(),
            src_ip: address(packet.src), dest_ip: address(packet.dst),
            src_port: packet.ports[0], dest_port: packet.ports[1], ..Default::default()
        };
        self.record(&event, wire.frame)
    }

    fn tracked(&mut self, flow: &Flow, reverse: bool, wire: Wire<'_>) -> io::Result<()> {
        let mut event = observation(flow, api::FLOW_UPDATE);
        event.timestamp_us = wire.time.timestamp_micros();
        event.packet_number = wire.number;
        event.direction = if reverse { 2 } else { 1 };
        if matches!(flow.packets, [0, 1] | [1, 0]) {
            self.record(&Observation { kind: api::FLOW_START, ..event }, &[])?;
        }
        self.record(&event, wire.frame)
    }

    fn dns_bytes(&self) -> bool { true }

    fn dns(&mut self, tx: Transaction<'_>) -> io::Result<()> {
        let mut event = observation(tx.flow, api::DNS);
        event.timestamp_us = tx.time.timestamp_micros();
        event.packet_number = tx.number;
        event.tx_id = tx.id;
        event.direction = if tx.packet.src == tx.flow.src && tx.packet.ports == tx.flow.ports { 1 } else { 2 };
        self.record(&event, &tx.message.bytes)
    }

    fn flow(&mut self, flow: &Flow) -> io::Result<()> {
        self.record(&observation(flow, api::FLOW_END), &[])
    }

    fn alert(&mut self, _: Alert<'_>) -> io::Result<()> { Ok(()) }
    fn stats(&mut self, _: DateTime<Utc>, _: &Stats) -> io::Result<()> { Ok(()) }
    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn logger_fields_are_additive() {
        let mut event = json!({"flow_id":9});
        for invalid in [b"[]".as_slice(), b"bad", br#"{"a":true,"flow_id":1}"#] {
            assert!(merge(&mut event, invalid).is_err());
            assert_eq!(event, json!({"flow_id":9}));
        }
        merge(&mut event, br#"{"example":{"answer":42}}"#).unwrap();
        assert_eq!(event, json!({"flow_id":9, "example":{"answer":42}}));
        assert!(merge(&mut event, br#"{"example":false}"#).is_err());
    }
}
