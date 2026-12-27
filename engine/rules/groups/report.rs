//! Startup statistics describe logical signature groups. The packet
//! index can combine these groups or share their matcher contexts.
use super::{Mask, Ports, Protocol, Rule, Settings};
use crate::rules::{analysis, prefilter::pattern, Buffer, Content};
use anyhow::Result;
use std::collections::{BTreeMap, BTreeSet};

mod buffers;

const SIDES: [&str; 2] = ["toserver", "toclient"];
const BUILTIN: [&str; 7] = ["toserver TCP packet", "toclient TCP packet",
    "toserver TCP stream", "toclient TCP stream", "toserver UDP packet",
    "toclient UDP packet", "other IP packet"];

struct Signature<'a> {
    rule: &'a Rule,
    swapped: bool,
    enabled: [bool; 2],
    selected: Option<&'a Content>,
}

impl<'a> Signature<'a> {
    fn new(rule: &'a Rule, swapped: bool) -> Self {
        let enabled = [false, true].map(|reverse| rule.group_direction(reverse));
        Self { rule, swapped, enabled, selected: if rule.stream_prefilter { None } else { pattern(rule) } }
    }

    fn accepts(&self, proto: Protocol, side: usize) -> bool {
        let h = &self.rule.header;
        if !self.enabled[side] || h.arp || h.ether ||
                h.ip_protocols.as_ref().is_some_and(|set| !set.contains(proto.number())) {
            return false
        }
        match h.group_protocol() {
            Some(Protocol::Icmp) if h.ipv6.is_none() => proto.is_icmp(),
            Some(p) => proto == p,
            None if self.rule.app_protocol() => matches!(proto, Protocol::Tcp | Protocol::Udp),
            None => true,
        }
    }
}

#[derive(Default)]
struct Report {
    unique: usize,
    // Deduplicate by the signature membership of each matcher, which
    // may be a smaller set than the containing rule group.
    builtin: [BTreeSet<Vec<usize>>; 7],
    buffers: buffers::Buffers,
    log: Vec<String>,
}

impl Report {
    fn groups(&mut self, proto: &str, side: usize, total: usize, unique: usize) {
        let category = if proto == "OTHER" { "proto" } else { "port" };
        self.log.push(format!("Perf: detect: {proto} {}: {total} {category} groups, {unique} unique SGH's, {} copies",
            SIDES[side], total - unique));
        self.unique += unique;
    }

    fn matchers(&mut self, signatures: &[Signature], members: &[usize], proto: Protocol, side: usize) {
        let mut packet = Vec::new();
        let mut stream = Vec::new();
        let mut group = buffers::Group::default();
        for &index in members {
            let sig = &signatures[index];
            let Some(content) = sig.selected else { continue };
            if !matches!(content.buffer, Buffer::Payload) {
                group.add(index, sig.rule, content);
                continue
            }
            if sig.rule.dns_frame { continue }
            if proto == Protocol::Tcp && !analysis::needs_packet(sig.rule) {
                stream.push(index);
                if !analysis::anchored(sig.rule) { continue }
            }
            packet.push(index);
        }
        self.buffers.insert(group, side);
        if !packet.is_empty() {
            let index = match proto { Protocol::Tcp => side, Protocol::Udp => 4 + side, _ => 6 };
            self.builtin[index].insert(packet);
        }
        if !stream.is_empty() { self.builtin[2 + side].insert(stream); }
    }

    fn transport(&mut self, signatures: &[Signature], proto: Protocol, settings: &Settings) {
        let priority = &settings.priority[usize::from(proto == Protocol::Udp)];
        for (side, &limit) in settings.groups.iter().enumerate() {
            let mut events = BTreeMap::new();
            for (rank, sig) in signatures.iter().enumerate().filter(|(_, sig)| sig.accepts(proto, side)) {
                for (start, end) in sig.rule.header.intervals((side != 0) ^ sig.swapped) {
                    Ports::interval(&mut events, priority, rank, start, end);
                }
            }
            let plan = Ports::sweep(events, Mask::new(signatures.len()), limit, false);
            let mut unique = BTreeSet::new();
            for range in &plan.groups {
                if unique.insert(&range.members.0) {
                    self.matchers(signatures, &range.members.ranks().collect::<Vec<_>>(), proto, side);
                }
            }
            self.groups(proto.name(), side, plan.groups.len(), unique.len());
        }
    }

    fn protocols(&mut self, signatures: &[Signature]) {
        // Non-TCP/UDP protocols share the table across both directions.
        let mut unique = BTreeSet::new();
        let candidates: Vec<_> = signatures.iter().enumerate().filter(|(_, sig)|
            !matches!(sig.rule.header.group_protocol(), Some(Protocol::Tcp | Protocol::Udp)) &&
            !sig.rule.app_protocol()).collect();
        for side in 0..2 {
            let mut count = 0;
            let previous = unique.len();
            if !candidates.is_empty() {
                for number in 0..=u8::MAX {
                    let proto = match number {
                        6 | 17 => continue,
                        1 => Protocol::Icmp, 58 => Protocol::Icmp6, 2 => Protocol::Igmp,
                        132 => Protocol::Sctp, n => Protocol::Other(n),
                    };
                    let members: Vec<_> = candidates.iter().filter_map(|&(index, sig)|
                        sig.accepts(proto, side).then_some(index)).collect();
                    if members.is_empty() { continue }
                    count += 1;
                    if !unique.contains(&members) {
                        self.matchers(signatures, &members, proto, side);
                        unique.insert(members);
                    }
                }
            }
            self.groups("OTHER", side, count, unique.len() - previous);
        }
    }
}

pub(crate) fn startup(rules: &[Rule], config: &BTreeMap<String, String>, tenant: Option<u32>) -> Result<()> {
    let mut messages = analysis::summary(rules, tenant);
    if crate::logging::performance(config, "detect") {
        let settings = rules.first().map(|r| r.detection.clone()).unwrap_or_default();
        let mut signatures = Vec::new();
        for rule in rules.iter().filter(|r| !analysis::ip_only(r)) {
            signatures.push(Signature::new(rule, false));
            if rule.header.both { signatures.push(Signature::new(rule, true)); }
        }
        let mut report = Report::default();
        report.log.push("Config: detect: building signature grouping structure, stage 1: preprocessing rules... complete".into());
        for proto in [Protocol::Tcp, Protocol::Udp] {
            report.transport(&signatures, proto, &settings);
        }
        report.protocols(&signatures);
        report.log.push(format!("Perf: detect: Unique rule groups: {}", report.unique));
        for (name, contexts) in BUILTIN.into_iter().zip(report.builtin) {
            report.log.push(format!("Perf: detect: Builtin MPM \"{name}\": {}", contexts.len()));
        }
        report.buffers.report(&mut report.log);
        messages.push('\n');
        messages.push_str(&report.log.join("\n"));
    }
    crate::config::diagnostic(config, &messages)
}
