//! rule_group.json describes the logical groups before matcher sharing.
use super::{analysis, signatures, transport_plan, Protocol, Rule, Settings, Signature, SIDES};
use crate::rules::{prefilter::strength, Condition};
use anyhow::Result;
use serde::ser::{Serialize, SerializeMap, Serializer};
use serde_json::{json, Value};
use std::collections::BTreeMap;

#[derive(Default)]
struct Patterns {
    sizes: BTreeMap<usize, usize>,
    count: usize,
    total: usize,
    min: usize,
    max: usize,
}

impl Patterns {
    fn add(&mut self, bytes: &[u8]) {
        // The last size bin covers all patterns of 255 bytes and up.
        // Strength is measured over the entire original content.
        *self.sizes.entry(bytes.len().min(255)).or_default() += 1;
        let value = strength(bytes);
        self.min = if self.count == 0 { value } else { self.min.min(value) };
        self.max = self.max.max(value);
        self.count += 1;
        self.total += value;
    }

    fn histogram(self) -> Vec<Value> {
        let mut bins: Vec<_> = self.sizes.into_iter().map(|(size, count)| json!({"size":size,"count":count})).collect();
        bins.push(json!({"total":self.count, "avg_strength":self.total / self.count,
            "min_strength":self.min, "max_strength":self.max}));
        bins
    }
}

// The output format uses the original buffer name for transformed
// lists too. Emit one entry per list in registration order, even when
// two keys coincide. A serde_json::Value map would lose the first one.
#[derive(Clone, Default)]
struct Lists<T>(BTreeMap<(usize, String), T>);

impl<T: Serialize> Serialize for Lists<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for ((_, name), value) in &self.0 { map.serialize_entry(name, value)?; }
        map.end()
    }
}

#[derive(Clone, Default, serde::Serialize)]
struct Counts {
    total: usize,
    #[serde(flatten)]
    buffers: Lists<usize>,
}

#[derive(Clone, serde::Serialize)]
struct Stats {
    total: usize,
    types: Value,
    #[serde(flatten)]
    protocols: BTreeMap<&'static str, Counts>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mpm: Option<Lists<Vec<Value>>>,
}

#[derive(Clone, serde::Serialize)]
struct Group {
    id: usize,
    rules: Vec<Value>,
    stats: Stats,
    score: u8,
}

#[derive(serde::Serialize)]
struct Row {
    port: u16,
    port2: u16,
    rulegroup: Group,
}

#[derive(serde::Serialize)]
struct Icmp {
    rulegroup: Group,
}

#[derive(Default, serde::Serialize)]
struct Report {
    icmpv4: BTreeMap<&'static str, Icmp>,
    tcp: BTreeMap<&'static str, Vec<Row>>,
    udp: BTreeMap<&'static str, Vec<Row>>,
    icmpv6: BTreeMap<&'static str, Icmp>,
}

// A transport group checks TCP or UDP before inspecting its rules.
// Such a rule can omit its own protocol check. Frames still need one
// because some registrations span both transports. A generic IP rule
// can acquire decoder-only handling without declaring pkthdr.
fn any_five(rule: &Rule) -> bool {
    let header = &rule.header;
    if rule.explicit_pkthdr || header.wildcards() != [true; 4] { return false }
    if header.proto.is_none() && header.ip_protocols.is_none() && !rule.app_protocol() {
        return true
    }
    if header.ipv6.is_some() || rule.frame_rule { return false }
    if let Some(set) = &header.ip_protocols { return set.contains(6) || set.contains(17) }
    matches!(header.proto, None | Some(Protocol::Tcp | Protocol::Udp))
}

fn protocol(rule: &Rule) -> &'static str {
    match analysis::protocol(rule) {
        "unknown" => "payload",
        "http" if rule.header.http_version.is_none() => "http_any",
        name => name,
    }
}

fn stats(signatures: &[Signature], ranks: &[usize], details: bool, views: &mut analysis::Views) -> Stats {
    let mut protocols = BTreeMap::<_, Counts>::new();
    let mut patterns = BTreeMap::<_, Patterns>::new();
    let mut any = 0;
    let mut mpm = 0;
    let mut depth = 0;
    let mut end = 0;
    let mut negative = 0;
    let mut no_mpm = 0;
    let mut prefilter = 0;
    let mut syn = 0;
    for &index in ranks {
        let sig = &signatures[index];
        let rule = sig.rule;
        if any_five(rule) { any += 1; }
        if analysis::prefilter(rule, sig.selected).is_some() { prefilter += 1; }
        let block = protocols.entry(protocol(rule)).or_default();
        block.total += 1;
        let Some(c) = sig.selected else {
            if sig.payload_no_mpm { no_mpm += 1; }
            if rule.conditions.iter().any(|c| matches!(c, Condition::Flags(test)
                if crate::uint::detect_match_uint(test, 2))) { syn += 1; }
            continue
        };
        mpm += 1;
        if analysis::pattern_depth(rule, c) { depth += 1; }
        if c.end { end += 1; }
        if c.negative { negative += 1; }
        let list = views.id(rule, c.buffer, &c.transforms);
        *block.buffers.0.entry(list.clone()).or_default() += 1;
        if details { patterns.entry(list).or_default().add(&c.bytes); }
    }
    let types = json!({"mpm": mpm, "non_mpm": ranks.len() - mpm,
        "mpm_depth":depth, "mpm_endswith":end, "negated_mpm":negative,
        "payload_but_no_mpm":no_mpm, "prefilter":prefilter, "syn":syn, "any5":any});
    let mpm = details.then(|| Lists(patterns.into_iter().map(|(list, p)| (list, p.histogram())).collect()));
    Stats { total: ranks.len(), types, protocols, mpm }
}

pub(in crate::rules) fn grouping(rules: &[Rule], config: &BTreeMap<String, String>) -> Result<impl Serialize> {
    let settings = Settings::load(config)?;
    let members = crate::config::flag(config, "detect.profiling.grouping.include-rules", false);
    let details = crate::config::flag(config, "detect.profiling.grouping.include-mpm-stats", false);
    let signatures = signatures(rules);
    let mut views = analysis::Views::new(config);
    for rule in rules { views.register(rule); }
    let mut group = |ranks: &[usize], id, score| {
        let mut rules = Vec::new();
        if members {
            rules.extend(ranks.iter().map(|&i| json!({"sig_id":signatures[i].rule.sid})));
        }
        Group { id, rules, stats: stats(&signatures, ranks, details, &mut views), score }
    };
    let mut report = Report::default();
    let mut next = 0;
    for (proto, table) in [(Protocol::Tcp, &mut report.tcp), (Protocol::Udp, &mut report.udp)] {
        for (side, direction) in SIDES.into_iter().enumerate() {
            let plan = transport_plan(&signatures, proto, side, &settings);
            let mut ranges: Vec<_> = plan.groups.into_iter().map(|range| {
                let ranks: Vec<_> = range.members.ranks().collect();
                (range.start, range.end, range.score, ranks)
            }).collect();
            ranges.sort_by_key(|(lo, hi, score, ranks)|
                ((*lo, *hi) == (0, u16::MAX), std::cmp::Reverse((*score, ranks.len())), *lo));
            let mut rows = Vec::new();
            let mut groups = BTreeMap::new();
            for (start, end, score, ranks) in ranges {
                let entry = groups.entry(ranks).or_insert_with_key(|ranks| {
                    let id = next;
                    next += 1;
                    group(ranks, id, score)
                });
                rows.push(Row { port: start, port2: end, rulegroup: entry.clone() });
            }
            table.insert(direction, rows);
        }
    }
    // The other IP protocols share one group identifier space across
    // directions. Only the two ICMP protocols appear in the JSON file.
    let mut ids = BTreeMap::new();
    for (side, proto, ranks) in super::other_protocols(&signatures) {
        let id = *ids.entry(ranks.clone()).or_insert_with(|| {
            next += 1;
            next - 1
        });
        let table = match proto {
            Protocol::Icmp => &mut report.icmpv4,
            Protocol::Icmp6 => &mut report.icmpv6,
            _ => continue,
        };
        table.insert(SIDES[side], Icmp { rulegroup: group(&ranks, id, 0) });
    }
    Ok(report)
}
