//! Select positive frame literals once per inspection window. A rule
//! iterator may span several parsers and can outlive a tenant reload.
//! Keep the matcher with its rules and the hit mask with the exact bytes.
use super::{field_literal, Matcher, Rule, MIN_PATTERNS};
use crate::{decode::Protocol, flow::Flow, rules::groups::Contexts};
use std::{collections::BTreeMap, sync::Arc};

pub(in crate::rules) struct Binding {
    index: Arc<Index>,
    slot: usize,
}

struct Search {
    // Ports outside this context are left to the full header matcher.
    // Unusual tuples can be valid after a protocol or direction change.
    always: Vec<u64>,
    matchers: Vec<Matcher>,
}

type Local = Option<Contexts<Option<Arc<Search>>>>;

enum Index {
    Shared(Search),
    Local(Box<[[Local; 2]; 2]>),
}

fn key(rule: &Rule) -> Option<(&'static str, &'static str)> {
    if let Some(protocol) = rule.stream_frame() { return Some((protocol, "stream")) }
    if rule.dns_frame { return Some((rule.header.dns?.name(), "pdu")) }
    None
}

pub(super) fn bind(rules: &mut [Rule]) {
    let mut by_frame = BTreeMap::<_, Vec<usize>>::new();
    for (rank, rule) in rules.iter().enumerate() {
        if !rule.frame_rule || rule.smtp_base64 || rule.script.is_some() { continue }
        let Some(name) = key(rule) else { continue };
        by_frame.entry(name).or_default().push(rank);
    }
    for ranks in by_frame.values().filter(|v| v.len() >= MIN_PATTERNS) {
        let literals: Vec<_> = ranks.iter().filter_map(|&rank| {
            let rule = &rules[rank];
            let (_, content) = field_literal(rule, |field|
                (!rule.dns_frame || matches!(field, super::Buffer::Payload)).then_some(()))?;
            content.transforms.is_empty().then_some((rank, content.fast_bytes(), content.nocase))
        }).collect();
        if literals.len() < MIN_PATTERNS { continue }
        let settings = &rules[0].detection;
        let build = |mask: Option<&[u64]>| {
            let mut sets = [Vec::new(), Vec::new()];
            for (slot, &(_, bytes, nocase)) in literals.iter().enumerate() {
                if mask.is_some_and(|m| m[slot / 64] & (1 << (slot % 64)) == 0) { continue }
                sets[usize::from(nocase)].push((bytes, slot));
            }
            if sets[0].len() + sets[1].len() < MIN_PATTERNS { return None }
            let matchers = Matcher::build(sets, settings.multi_pattern)?;
            let mut always = vec![u64::MAX; literals.len().div_ceil(64)];
            for &slot in matchers.iter().flat_map(|m| &m.ranks) {
                always[slot / 64] &= !(1 << (slot % 64));
            }
            Some(Search { always, matchers })
        };
        let ranks: Vec<_> = literals.iter().map(|&(rank, ..)| rank).collect();
        let index = if settings.shared("frame") {
            let Some(search) = build(None) else { continue };
            Index::Shared(search)
        } else {
            // Identical port masks need only one immutable matcher.
            let mut cache = BTreeMap::new();
            Index::Local(Box::new([false, true].map(|udp| [false, true].map(|reverse|
                Contexts::frames(rules, &ranks, udp, reverse, |mask| {
                    cache.entry(mask.to_vec()).or_insert_with(|| build(Some(mask)).map(Arc::new)).clone()
                })
            ))))
        };
        let index = Arc::new(index);
        for (slot, rank) in ranks.into_iter().enumerate() {
            rules[rank].frame_plan = Some(Box::new(Binding { index: index.clone(), slot }));
        }
    }
}

pub(crate) struct FrameCandidates<'b, 'r> {
    data: &'b [u8],
    udp: bool,
    reverse: bool,
    server: u16,
    last: Option<&'r Index>,
    hits: Vec<u64>,
}

impl<'b, 'r> FrameCandidates<'b, 'r> {
    pub(crate) fn new(flow: &Flow, reverse: bool, data: &'b [u8]) -> Self {
        Self { data, udp: flow.proto == Protocol::Udp, reverse, server: flow.ports[1],
            last: None, hits: Vec::new() }
    }

    pub(crate) fn allows(&mut self, rule: &'r Rule) -> bool {
        let Some(plan) = &rule.frame_plan else { return true };
        let index = plan.index.as_ref();
        if !self.last.is_some_and(|prev| std::ptr::eq(prev, index)) {
            self.last = Some(index);
            self.hits.clear();
            let context = match index {
                Index::Shared(search) => Some(search),
                Index::Local(table) => table[usize::from(self.udp)][usize::from(self.reverse)]
                    .as_ref().and_then(|ports| ports.get(self.server).as_deref()),
            };
            if let Some(search) = context {
                self.hits.extend_from_slice(&search.always);
                if !Matcher::search(&search.matchers, self.data, &mut self.hits) {
                    self.hits.clear();
                }
            }
        }
        self.hits.is_empty() || self.hits[plan.slot / 64] & (1 << (plan.slot % 64)) != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{Compiled, settings::Settings};

    fn rules(mode: &str, override_value: Option<&str>) -> Vec<Rule> {
        let mut config = BTreeMap::from([("detect.sgh-mpm-context".to_owned(), mode.to_owned())]);
        if let Some(value) = override_value {
            config.insert("detect.mpm.frame.shared".to_owned(), value.to_owned());
        }
        let settings = Arc::new(Settings::load(&config).unwrap());
        let mut rules = Vec::new();
        for port in [53, 5353] {
            for n in 0..40 {
                let sid = rules.len() + 1;
                let mut rule = Rule::parse(&format!(
                    r#"alert tcp any any -> any {port} (flow:to_server; frame:dns.stream; content:"ITEM{n:02}"; nocase; sid:{sid};)"#)).unwrap();
                rule.detection = settings.clone();
                rules.push(rule);
            }
        }
        rules
    }

    #[test]
    fn local_and_shared_use_the_same_frame_bytes() {
        for (mode, setting, shared) in [("single", None, true), ("full", None, false),
                ("single", Some("no"), false), ("full", Some("yes"), true)] {
            let compiled = Compiled::new(rules(mode, setting));
            let group = compiled.select(None);
            let plan = group.rules[0].frame_plan.as_ref().unwrap();
            assert_eq!(matches!(*plan.index, Index::Shared(_)), shared);
            for (port, expected) in [(53, vec![3, 39]), (5353, vec![43, 79])] {
                let flow = crate::legacy::tcp_flow(port);
                let data = b"item03 and item39";
                let mut candidates = FrameCandidates::new(&flow, false, data);
                let hits: Vec<_> = group.rules.iter().enumerate()
                    .filter(|(_, rule)| candidates.allows(rule) && rule.matches_frame(&flow, false, data))
                    .map(|(rank, _)| rank).collect();
                assert_eq!(hits, expected);
                assert_eq!(group.rules.iter().filter(|rule| candidates.allows(rule)).count(),
                    if shared { 4 } else { 42 });
            }
        }
    }

    #[test]
    fn unindexed_rules_and_another_tenant_do_not_inherit_hits() {
        let mut list = rules("single", None);
        for (i, option) in [r#"content:!"miss";"#, "bsize:>0;", r#"content:!"item"; nocase;"#]
                .iter().enumerate() {
            list.push(Rule::parse(&format!(
                "alert tcp any any -> any any (frame:dns.stream; {option} sid:{};)", i + 100)).unwrap());
        }
        let mut other = rules("single", None);
        other.reverse();
        for rule in &mut other { rule.tenant = Some(2); }
        list.extend(other);
        let compiled = Compiled::new(list);
        let flow = crate::legacy::tcp_flow(53);
        let mut matches = FrameCandidates::new(&flow, false, b"item00");
        for tenant in [None, Some(2), None] {
            let selected = compiled.select(tenant);
            let hits: Vec<_> = selected.rules.iter().filter(|rule| matches.allows(rule))
                .map(|rule| rule.sid).collect();
            if tenant.is_some() { assert_eq!(hits, [41, 1]); }
            else { assert_eq!(hits, [1, 41, 100, 101, 102]); }
        }
    }
}
