//! Select positive frame literals once per inspection window. A rule
//! iterator may span several parsers and can outlive a tenant reload.
//! Keep the matcher with its rules and the hit mask with the exact bytes.
use super::{field_literal, Buffer, Matcher, MultiPattern, Rule, MIN_PATTERNS};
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

fn key(rule: &Rule, field: Buffer) -> Option<(&'static str, &'static str)> {
    // Some rules also inspect transaction data. Only a literal on this
    // exact frame is mandatory in the bytes supplied by its parser.
    if let Some(protocol) = rule.stream_frame() { return Some((protocol, "stream")) }
    match field {
        Buffer::Payload if rule.dns_frame => Some((rule.header.dns?.name(), "pdu")),
        Buffer::Payload if rule.frame_filter.is_some() => {
            let selector = rule.frame_filter?;
            Some((selector.protocol, selector.kind))
        }
        Buffer::Payload if rule.ssh_frame.is_some() => Some(("ssh", rule.ssh_frame?)),
        Buffer::Payload if rule.smtp_frame.is_some() => Some(("smtp", rule.smtp_frame?)),
        Buffer::Payload if rule.tls_frame.is_some() => Some(("tls", rule.tls_frame?)),
        Buffer::Payload if rule.nfs_frame.is_some() => Some(("nfs", rule.nfs_frame?)),
        Buffer::Http(crate::http::Buffer::Message(reverse)) =>
            Some(("http", if reverse { "response" } else { "request" })),
        Buffer::Http(crate::http::Buffer::Frame(section)) if rule.frame == Some(section) => {
            use crate::http2::Section;
            let kind = match section { Section::Header => "hdr", Section::Pdu => "pdu", Section::Data => "data" };
            Some((if rule.header.doh2 { "doh2" } else { "http2" }, kind))
        }
        Buffer::Imap("pdu") => Some(("imap", "pdu")),
        Buffer::Sip(name) => Some(("sip", name.strip_prefix("frame:")?)),
        Buffer::Mqtt(name) => Some(("mqtt", name.strip_prefix("frame:")?)),
        Buffer::RfbFrame => Some(("rfb", "pdu")),
        Buffer::Smb(name) if name.contains('.') => Some(("smb", name)),
        Buffer::DceFrame(name) => Some(("dcerpc", name)),
        Buffer::Websocket(crate::websocket::Part::Header) => Some(("websocket", "header")),
        Buffer::Websocket(crate::websocket::Part::Pdu) => Some(("websocket", "pdu")),
        Buffer::Websocket(crate::websocket::Part::Data) => Some(("websocket", "data")),
        Buffer::Telnet(name) => Some(("telnet", name)),
        Buffer::EnipFrame(name) => Some(("enip", name)),
        _ => None,
    }
}

pub(super) fn bind(rules: &mut [Rule]) {
    let mut by_frame = BTreeMap::<_, Vec<(usize, &super::Content)>>::new();
    for (rank, rule) in rules.iter().enumerate() {
        if !rule.frame_rule || rule.smtp_base64 || rule.script.is_some() { continue }
        let Some((name, content)) = field_literal(rule, |buffer| key(rule, *buffer)) else { continue };
        if !content.transforms.is_empty() { continue }
        by_frame.entry(name).or_default().push((rank, content));
    }
    let mut plans = Vec::new();
    for literals in by_frame.values().filter(|v| v.len() >= MIN_PATTERNS) {
        let settings = &rules[0].detection;
        let build = |mask: Option<&[u64]>| {
            let mut sets = [Vec::new(), Vec::new()];
            for (slot, &(_, content)) in literals.iter().enumerate() {
                if mask.is_some_and(|m| m[slot / 64] & (1 << (slot % 64)) == 0) { continue }
                sets[usize::from(content.nocase)].push((content.fast_bytes(), slot));
            }
            if sets[0].len() + sets[1].len() < MIN_PATTERNS { return None }
            // As with packet groups, avoid replicating the two-byte
            // lookup table in every local context.
            let algorithm = match settings.multi_pattern {
                MultiPattern::Auto if mask.is_some() => MultiPattern::Ac,
                other => other,
            };
            let matchers = Matcher::build(sets, algorithm)?;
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
        plans.push((Arc::new(index), ranks));
    }
    for (index, ranks) in plans {
        for (slot, rank) in ranks.into_iter().enumerate() {
            rules[rank].frame_plan = Some(Box::new(Binding { index: index.clone(), slot }));
        }
    }
}

#[derive(Clone, Copy)]
struct Route {
    udp: bool,
    reverse: bool,
    server: u16,
}

impl Route {
    fn new(flow: &Flow, reverse: bool) -> Self {
        Self { udp: flow.proto == Protocol::Udp, reverse, server: flow.ports[1] }
    }
}

pub(crate) struct FrameCandidates<'b, 'r> {
    data: &'b [u8],
    route: Route,
    last: Option<&'r Index>,
    hits: Vec<u64>,
}

impl<'b, 'r> FrameCandidates<'b, 'r> {
    pub(crate) fn new(flow: &Flow, reverse: bool, data: &'b [u8]) -> Self {
        Self { data, route: Route::new(flow, reverse), last: None, hits: Vec::new() }
    }

    pub(crate) fn allows(&mut self, rule: &'r Rule) -> bool {
        let Some(plan) = &rule.frame_plan else { return true };
        let index = plan.index.as_ref();
        if !self.last.is_some_and(|prev| std::ptr::eq(prev, index)) {
            self.last = Some(index);
            self.hits.clear();
            let context = match index {
                Index::Shared(search) => Some(search),
                Index::Local(table) => table[usize::from(self.route.udp)][usize::from(self.route.reverse)]
                    .as_ref().and_then(|ports| ports.get(self.route.server).as_deref()),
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

// Multiple frames can be delivered on one packet. Preserve rule-major
// order without repeating the same search for each signature. Keep the
// optional cache local to the delivery and bound the total scratch used.
// Each parser supplies the actual inspection window, never the preview.
pub(crate) struct FrameBatch<'b, 'r> {
    route: Route,
    windows: BTreeMap<u64, FrameCandidates<'b, 'r>>,
    words: usize,
}

impl<'b, 'r> FrameBatch<'b, 'r> {
    pub(crate) fn new(flow: &Flow, reverse: bool) -> Self {
        Self { route: Route::new(flow, reverse), windows: BTreeMap::new(), words: 0 }
    }

    pub(crate) fn allows(&mut self, rule: &'r Rule, id: u64, data: &'b [u8]) -> bool {
        if rule.frame_plan.is_none() { return true }
        if self.windows.len() >= 1024 || self.words >= 32 * 1024 { return true }
        let window = self.windows.entry(id).or_insert_with(|| FrameCandidates {
            route: self.route, data, last: None, hits: Vec::new(),
        });
        // A partial frame can have more than one view within a delivery.
        if !std::ptr::eq(window.data, data) {
            window.last = None;
            window.data = data;
        }
        let before = window.hits.capacity();
        let result = window.allows(rule);
        self.words += window.hits.capacity() - before;
        result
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

    #[test]
    fn queued_frames_search_only_their_own_buffer() {
        for (header, prefix, name) in [
            ("tcp", "", "ldap.pdu"), ("dcerpc", "", "dcerpc.pdu"), ("mqtt", "", "mqtt.pdu"),
            ("nfs", "", "nfs.rpc.pdu"), ("smb", "", "smb2.pdu"), ("tcp", "", "imap.pdu"),
            ("telnet", "", "telnet.pdu"), ("enip", "", "enip.pdu"), ("rfb", "", "rfb.pdu"),
            ("sip", "", "sip.pdu"), ("tls", "", "tls.pdu"), ("ssh", "", "ssh.record.pdu"),
            ("smtp", "", "smtp.command_line"), ("websocket", "", "websocket.pdu"),
            ("http", "flow:to_server; ", "http1.request"), ("tcp", "", "http2.pdu"),
            ("tcp", "", "doh2.pdu"),
        ] {
            let mut rules: Vec<_> = (1..=10).map(|sid| Rule::parse(&format!(
                r#"alert {header} any any -> any any ({prefix}frame:{name}; content:"item{sid:02}"; sid:{sid};)"#))
                .unwrap_or_else(|e| panic!("{name} {e}"))).collect();
            bind(&mut rules);
            assert!(rules.iter().all(|r| r.frame_plan.is_some()), "{name}");
            let flow = crate::legacy::tcp_flow(53);
            let mut batch = FrameBatch::new(&flow, false);
            for rule in &rules {
                assert_eq!(batch.allows(rule, 10, b"item01"), rule.sid == 1, "{name}");
                assert_eq!(batch.allows(rule, 11, b"item10"), rule.sid == 10, "{name}");
            }
            // Reusing an ID for a new window must not reuse stale hits.
            assert!(!batch.allows(&rules[0], 10, b"item02"));
            assert!(batch.allows(&rules[1], 10, b"item02"));
            assert_eq!(batch.windows.len(), 2);
            batch.words = 32 * 1024;
            assert!(batch.allows(&rules[1], 12, b"unseen"));
            assert_eq!(batch.windows.len(), 2);
        }
    }
}
