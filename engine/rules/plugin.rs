//! Compiled plugin tests belong to the packet conditions even when a
//! sticky buffer is active. Earlier instances are passed to setup in rule
//! order. No raw registration IDs or mutable signature pointers escape.
use super::{Condition, Packet};
use anyhow::Result;
use std::sync::Arc;
use suricata_plugin::keyword::{self, Keyword, Prior};

pub(super) struct Test {
    keyword: Arc<dyn Keyword>,
    negated: bool,
    bytes: Vec<u8>,
}

fn instances<'a>(conditions: &'a [Condition], name: &'a str) -> impl DoubleEndedIterator<Item = &'a Test> {
    conditions.iter().filter_map(move |condition| match condition {
        Condition::Plugin(test) if test.keyword.name() == name => Some(test.as_ref()),
        _ => None,
    })
}

impl Test {
    pub(super) fn parse(keyword: &Arc<dyn Keyword>, value: &str, conditions: &[Condition]) -> Result<Box<Self>> {
        let negative = value.strip_prefix('!');
        let argument = negative.unwrap_or(value).trim_start();
        let negated = negative.is_some();
        let previous: Vec<_> = instances(conditions, keyword.name())
            .map(|test| Prior { negated: test.negated, bytes: &test.bytes }).collect();
        let bytes = keyword.compile(argument, negated, &previous)?;
        Ok(Box::new(Self { keyword: Arc::clone(keyword), negated, bytes }))
    }

    pub(super) fn matches(&self, packet: &Packet) -> bool {
        self.keyword.matches(&self.bytes, &keyword::Packet {
            version: if packet.src.is_ipv4() { 4 } else { 6 }, protocol: packet.proto.number(),
            ttl: packet.ttl, ports: packet.ports, ip: packet.ip_header,
            transport: packet.transport_header(), payload: packet.payload,
        }) == Some(!self.negated)
    }
}

#[cfg(test)]
mod tests;
