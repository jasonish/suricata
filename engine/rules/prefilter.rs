//! Build one immutable payload search per tenant and rule generation.
//! A hit only selects a candidate. The normal matcher still owns cursor,
//! header, flow and action semantics.
#[cfg(test)]
mod payload;

mod dns;
mod endpoints;
mod frame;
pub(super) use frame::Binding;
pub(crate) use frame::{FrameBatch, FrameCandidates};
mod headers;
mod http;
pub(crate) use http::{BodyHistory, HttpBody};
mod pairs;
mod tls;

use super::groups::Groups;
use super::settings::MultiPattern;
use super::{Buffer, Condition, Content, Rule, Transforms};
use aho_corasick::AhoCorasick;
use std::collections::BTreeMap;
use std::sync::Arc;

#[test]
fn http_body_candidates_follow_the_shared_port_group() {
    let group: Vec<_> = ["udp", "tcp"].into_iter().enumerate().map(|(i, proto)|
        Rule::parse(&format!(r#"alert {proto} any any -> any 80 (http.request_body; content:"HE"; sid:{};)"#, i+1)).unwrap()
    ).collect();
    assert!(!group[0].http_candidate(&group[..1], 80, false, 1));
    assert!(group[0].http_candidate(&group, 80, false, 1));
    assert!(!group[0].http_candidate(&group, 8080, false, 1));
}

pub(super) fn strength(bytes: &[u8]) -> usize {
    let mut seen = [false; 256];
    bytes.iter().map(|&b| {
        if std::mem::replace(&mut seen[b as usize], true) { 1 }
        else if b.is_ascii_alphabetic() { 3 }
        else if b.is_ascii_graphic() || matches!(b, 0 | 1 | 32 | 255) { 4 }
        else { 6 }
    }).sum()
}

// Equal length and strength patterns are chosen in buffer registration
// order. A transformed view is registered after the built-in buffers.
fn buffer_order(rule: &Rule, c: &Content) -> usize {
    use crate::{dns_detect::Buffer as Dns, tls::Buffer as Tls};
    if !c.transforms.is_empty() { return c.view_order + 1 }
    match c.buffer {
        Buffer::Tls(field) => [
            Tls::Sni, Tls::Issuer, Tls::Subject, Tls::Serial, Tls::Fingerprint,
            Tls::Certs, Tls::AltName, Tls::Alpn, Tls::RandomTime, Tls::RandomBytes,
            Tls::Random, Tls::Ja3(false, true), Tls::Ja3(false, false),
            Tls::Ja3(true, true), Tls::Ja3(true, false), Tls::Ja4,
        ].iter().position(|f| *f == field).unwrap_or(usize::MAX),
        Buffer::Dns(field) => [
            Dns::Queries, Dns::Answers, Dns::Additionals, Dns::Authorities, Dns::QueryName,
            Dns::AnswerName, Dns::Response, Dns::MdnsResponse, Dns::Query,
        ].iter().position(|f| *f == field).unwrap_or(usize::MAX),
        field if field.transaction_progress().is_some() => super::analysis::buffer_order(rule, field),
        _ => 0,
    }
}

// Choose the list before comparing literal lengths. Response-only
// HTTP lists are a fallback. An explicit to_client selector on a
// bidirectional list cannot set the length but may tie that length.
fn paired_http_pattern<'a>(rule: &Rule, contents: impl Iterator<Item = &'a Content> + Clone) -> Option<&'a Content> {
    use crate::http::Buffer as Http;
    let rank = |c: &Content| {
        let response = matches!(c.buffer, Buffer::Http(field)
            if field.direction() == Some(true) && c.file_instance == 0);
        let priority = match c.buffer {
            Buffer::Http(Http::Method | Http::Status) => 4,
            Buffer::Payload | Buffer::Http(Http::StatusMessage) => 3,
            _ => 2,
        };
        (!c.fast_pattern, c.negative, response, priority)
    };
    let best = contents.clone().map(rank).min()?;
    let candidates = contents.filter(|c| rank(c) == best);
    let length = candidates.clone().filter(|c| c.fast_pattern || c.side != Some(true) ||
        matches!(c.buffer, Buffer::Http(field) if field.direction() == Some(true) && c.file_instance == 0))
        .map(|c| c.bytes.len()).max()?;
    candidates.filter(|c| c.bytes.len() == length).enumerate().max_by(|(i, a), (j, b)| {
        strength(&a.bytes).cmp(&strength(&b.bytes))
            .then_with(|| a.transforms.is_empty().cmp(&b.transforms.is_empty()))
            .then_with(|| super::analysis::buffer_order(rule, b.buffer).cmp(&super::analysis::buffer_order(rule, a.buffer)))
            .then_with(|| j.cmp(i))
    }).map(|(_, c)| c)
}

pub(super) fn pattern(rule: &Rule) -> Option<&Content> {
    let contents = rule.conditions.iter().filter_map(|c| match c {
        Condition::Content(c) => Some(c),
        _ => None,
    }).filter(|c| c.supports_mpm && !c.optional()).flat_map(|c| std::iter::once(c).chain(&c.following))
        .filter(|c| !c.bytes.is_empty() && !c.literal_pcre && c.pattern.is_none() &&
            !c.transforms.dynamic() && !c.transforms.decode.is_some_and(|d| d.legacy));
    if rule.header.paired && rule.header.http && rule.header.dns.is_none() {
        return paired_http_pattern(rule, contents)
    }
    contents.enumerate().max_by(|(i, a), (j, b)| {
            let rank = |c: &Content| (c.fast_pattern, !c.negative,
                matches!(c.buffer, Buffer::Http(_) | Buffer::DceStub) || c.file_buffer().is_some(),
                c.buffer.transaction_progress().is_some() || matches!(c.buffer, Buffer::Tls(_) | Buffer::Dns(_)),
                rule.header.paired && c.side == Some(false), c.bytes.len());
            rank(a).cmp(&rank(b))
                .then_with(|| strength(&a.bytes).cmp(&strength(&b.bytes)))
                .then_with(|| a.transforms.is_empty().cmp(&b.transforms.is_empty()))
                .then_with(|| buffer_order(rule, b).cmp(&buffer_order(rule, a)))
                .then_with(|| j.cmp(i))
        }).map(|(_, c)| c)
}

impl Rule {
    /// A literal in another transport group can only reach inspection
    /// through the same shared buffer search on the active server port.
    /// Negated contents and full per-group matchers stay in their group.
    pub(crate) fn tls_quic_candidate(&self, group: &[Rule], flow: &crate::flow::Flow) -> bool {
        if self.header.group_proto.is_none_or(|proto| proto == flow.proto) { return true }
        let Some(needle) = pattern(self).filter(|p| !p.negative) else { return false };
        let field = needle.buffer.fingerprint_alias();
        use crate::quic::Field;
        let name = match field {
            Buffer::Tls(f) => f.name(),
            Buffer::Quic(Field::Version) => "quic_version",
            Buffer::Quic(Field::Sni) => "quic_sni",
            Buffer::Quic(Field::UserAgent) => "quic_ua",
            Buffer::Quic(Field::Cyu(true)) => "quic.cyu.hash",
            Buffer::Quic(Field::Cyu(false)) => "quic.cyu.string",
            _ => return false,
        };
        if !self.detection.shared(name) { return false }
        let reverse = !self.header.paired && match field {
            Buffer::Tls(f) => f.direction().unwrap_or(false),
            _ => false,
        };
        group.iter().any(|rule| {
            let h = &rule.header;
            (h.tls || h.quic) && h.group_protocol().is_none_or(|proto| proto == flow.proto) &&
                h.server_port_group(flow.ports[1], reverse && !h.paired) &&
                pattern(rule).is_some_and(|p| !p.negative && p.transforms == needle.transforms &&
                    p.buffer.fingerprint_alias() == field)
        })
    }

    /// HTTP modifiers select the parser independently of the rule's
    /// transport. A non-TCP header alone never enables HTTP inspection.
    /// In the shared pattern context, a UDP literal can be a candidate
    /// when the TCP port group also searches that HTTP buffer.
    pub(crate) fn http_candidate(&self, group: &[Rule], port: u16, reverse: bool, version: u8) -> bool {
        use crate::decode::Protocol;
        // A raw packet rule with dsize or replace runs once in the packet
        // path after protocol identification, never again per transaction.
        if self.app_payload { return false }
        match self.header.proto {
            None | Some(Protocol::Tcp) => return true,
            Some(Protocol::Udp) if self.header.http => (),
            _ => return false,
        }
        let Some(needle) = pattern(self).filter(|p| !p.negative) else { return false };
        let Buffer::Http(field) = needle.buffer else { return false };
        use crate::http::Buffer as Http;
        let name = match field {
            Http::Stream | Http::Message(_) | Http::Frame(_) => "frame",
            Http::Filename => "file.name",
            Http::Upload => "file_data",
            Http::HeaderName => "http2:header_name",
            _ => super::analysis::describe(field).0,
        };
        if !self.detection.shared(name) { return false }
        group.iter().any(|rule| {
            rule.header.http && matches!(rule.header.proto, None | Some(Protocol::Tcp)) &&
                rule.header.http_version.is_none_or(|v| v == version) &&
                rule.header.server_port_group(port, reverse) &&
                !rule.conditions.iter().any(|c| matches!(c, Condition::Reverse(dir) if *dir != reverse)) &&
                pattern(rule).is_some_and(|p| !p.negative && p.transforms == needle.transforms &&
                    matches!(p.buffer, Buffer::Http(other) if other == field))
        })
    }
}

// Every selected literal must be present in the exact field bytes
// visited by the scalar matcher. Never infer a requirement from a
// negative test, a dynamic transform or a condition with observable writes.
fn field_literal<F>(rule: &Rule, select: impl Fn(&Buffer) -> Option<F>) -> Option<(F, &Content)> {
    if rule.header.paired ||
            rule.conditions.iter().any(|c| matches!(c, Condition::Dataset(..) | Condition::Entropy(..))) {
        return None
    }
    rule.conditions.iter().filter_map(|condition| {
        let Condition::Content(head) = condition else { return None };
        if head.optional() { return None }
        let field = select(&head.buffer)?;
        // Relative byte tests move within the same instance. Stop at a
        // decoder or transform that may change the bytes for later steps.
        let tail = head.following.iter().take_while(|part|
            head.transforms.is_empty() && part.transforms.is_empty() && !part.optional());
        let literal = std::iter::once(head).chain(tail).filter(|c|
            !c.negative && c.pattern.is_none() && !c.literal_pcre &&
            (c.transforms.is_empty() || c.transforms.single_text().is_some()) &&
            !c.fast_bytes().is_empty() &&
            !c.modifiers.as_ref().is_some_and(|m| m.operation.is_some()))
            .max_by_key(|c| (c.fast_pattern, c.fast_bytes().len()))?;
        Some((field, literal))
    }).max_by_key(|(_, c)| (c.fast_pattern, c.fast_bytes().len()))
}

#[derive(Clone, Copy, PartialEq)]
struct View<F> {
    field: F,
    transform: Option<super::text::Transform>,
}

struct Fields<F>(Vec<(View<F>, Vec<Matcher>)>);

impl<F: Copy + PartialEq> Fields<F> {
    fn build(rules: &[Rule], always: &mut [Vec<u64>],
             literal: impl Fn(&Rule) -> Option<(F, &Content)>) -> Self {
        type Patterns<'a> = [Vec<(&'a [u8], usize)>; 2];
        let mut buffers: Vec<(View<F>, Patterns<'_>)> = Vec::new();
        for (rank, rule) in rules.iter().enumerate() {
            if !always.iter().any(|mask| mask[rank / 64] & (1 << (rank % 64)) != 0) { continue }
            let Some((field, content)) = literal(rule) else { continue };
            let field = View { field, transform: content.transforms.single_text() };
            let i = buffers.iter().position(|(f, _)| *f == field).unwrap_or_else(|| {
                buffers.push((field, Default::default()));
                buffers.len() - 1
            });
            buffers[i].1[usize::from(content.nocase)].push((content.fast_bytes(), rank));
        }
        let mut fields = Vec::new();
        for (field, sets) in buffers {
            if sets.iter().map(Vec::len).sum::<usize>() < MIN_PATTERNS { continue }
            let Some(matchers) = Matcher::build(sets, rules[0].detection.multi_pattern) else { continue };
            for &rank in matchers.iter().flat_map(|m| &m.ranks) {
                for mask in &mut *always { mask[rank / 64] &= !(1 << (rank % 64)); }
            }
            fields.push((field, matchers));
        }
        Self(fields)
    }

    fn is_empty(&self) -> bool { self.0.is_empty() }

    fn search(&self, scratch: &mut [u64],
              mut visit: impl FnMut(F, &mut dyn FnMut(&[u8]) -> bool) -> bool) -> bool {
        self.0.iter().all(|(view, matchers)| visit(view.field, &mut |data| {
            let mut bytes = std::borrow::Cow::Borrowed(data);
            if let Some(transform) = view.transform { transform.apply(&mut bytes); }
            Matcher::search(matchers, &bytes, scratch)
        }))
    }
}

// Existing single-rule searches avoid building and scanning an automaton
// on small rule sets.
const MIN_PATTERNS: usize = 8;

// The set of rules that can run at each inspection point is fixed for
// the lifetime of a tenant generation. Masks use the original rule ranks
// so combining them with a port group or payload hit preserves ordering.
#[derive(Clone, Copy)]
pub(crate) enum PacketInspection {
    All,
    Headers,
    AfterStream { ips: bool },
}

struct Scopes {
    groups: super::groups::TransportGroups,
    packet: Vec<u64>,
    headers_only: Vec<u64>,
    after_stream: [Vec<u64>; 2],
    packet_apps: std::collections::BTreeSet<crate::app_proto::App>,
    packet_captures: Vec<usize>,
    frame_scores: bool,
    transaction_stream: Vec<usize>,
    transaction_datagram: Vec<usize>,
    stream: [Vec<u64>; 2],
    timeout: Vec<usize>,
    ip_hosts: Vec<usize>,
    config: Vec<usize>,
    dns: dns::Index,
    http: http::Index,
    http_frames: Vec<usize>,
    h2_frames: Vec<usize>,
    nfs: Vec<usize>,
    mqtt: Vec<usize>,
    smtp: Vec<usize>,
    ftp: Vec<usize>,
    ftp_data: Vec<usize>,
    sip: Vec<usize>,
    smb: Vec<usize>,
    tls: tls::Index,
    ssh: Vec<usize>,
}

impl Scopes {
    fn build(rules: &[Rule]) -> Self {
        let mask = || vec![0u64; rules.len().div_ceil(64)];
        let mut scopes = Self { groups: Default::default(), packet: mask(), headers_only: mask(), after_stream: [mask(), mask()],
            frame_scores: rules.iter().any(Rule::scores_frames),
            packet_captures: Vec::new(), packet_apps: Default::default(), transaction_stream: Vec::new(), transaction_datagram: Vec::new(),
            stream: [mask(), mask()], timeout: Vec::new(), ip_hosts: Vec::new(), config: Vec::new(),
            dns: dns::Index::build(rules),
            http: http::Index::build(rules), http_frames: Vec::new(),
            smtp: Vec::new(), ftp: Vec::new(), ftp_data: Vec::new(), sip: Vec::new(),
            smb: Vec::new(), tls: tls::Index::build(rules),
            h2_frames: Vec::new(), nfs: Vec::new(), mqtt: Vec::new(), ssh: Vec::new() };
        for (rank, rule) in rules.iter().enumerate() {
            let word = rank / 64;
            let flag = 1u64 << (rank % 64);
            if rule.packet_candidate() {
                scopes.packet[word] |= flag;
                if rule.preview_log_policy() { scopes.config.push(rank); }
                if !rule.inspects_packet_payload() { scopes.headers_only[word] |= flag; }
                for (inline, after) in scopes.after_stream.iter_mut().enumerate() {
                    if rule.inspection_width(inline == 0).is_none() || rule.also_inspects_packet() {
                        after[word] |= flag;
                    }
                }
            }
            if let Some(app) = rule.packet_protocol() { scopes.packet_apps.insert(app); }
            if rule.captures_packet() { scopes.packet_captures.push(rank); }
            let raw = [true, false].map(|passive| rule.inspection_width(passive).is_some());
            // Mixed signatures need reassembly, but never compete for an
            // independent raw alert in the stream candidate list below.
            if rule.transaction_datagram() { scopes.transaction_datagram.push(rank); }
            if rule.transaction_stream() {
                scopes.transaction_stream.push(rank);
                scopes.groups.add(rule, [true; 2]);
            } else {
                scopes.groups.add(rule, raw);
            }
            for (enabled, stream) in raw.into_iter().zip(&mut scopes.stream) {
                if enabled { stream[word] |= flag; }
            }
            if rule.protocol_timeout() { scopes.timeout.push(rank); }
            if rule.early_hosts() { scopes.ip_hosts.push(rank); }
            if rule.frame.is_some() || matches!(rule.stream_frame(), Some("http2" | "doh2")) ||
                    rule.related_frame("http2").is_some() || rule.related_frame("doh2").is_some() {
                scopes.h2_frames.push(rank);
            }
            if rule.header.nfs || rule.generic_file() || rule.generic_magic() || rule.nfs_event() { scopes.nfs.push(rank); }
            if rule.header.mqtt || rule.mqtt_frame().is_some() || rule.stream_frame() == Some("mqtt") {
                scopes.mqtt.push(rank);
            }
            if rule.header.smtp || rule.smtp_frame.is_some() || rule.generic_file() ||
                    rule.generic_magic() || rule.body_md5() || rule.smtp_file_data() { scopes.smtp.push(rank); }
            if rule.header.ftp { scopes.ftp.push(rank); }
            if rule.header.transfer || rule.generic_magic() || rule.generic_file() ||
                    (rule.filestore && rule.header.plain_tcp) { scopes.ftp_data.push(rank); }
            if rule.header.sip || rule.sip_frame().is_some() || rule.stream_frame() == Some("sip") {
                scopes.sip.push(rank);
            }
            if rule.header.smb || rule.smb_without_stub() || rule.related_frame("smb").is_some() || rule.smb_file() || rule.smb_event.is_some() { scopes.smb.push(rank); }
            if rule.inspect_ssh() || rule.ssh_frame.is_some() || rule.hassh() || rule.stream_frame() == Some("ssh") {
                scopes.ssh.push(rank);
            }
            if rule.http_frame() || rule.related_frame("http").is_some() { scopes.http_frames.push(rank); }
        }
        scopes
    }
}

impl Rule {
    // Link signatures, scripts and SSH transaction passes may use a
    // different tuple than the packet that triggered inspection.
    fn wire_tuple(&self) -> bool {
        !self.header.arp && !self.header.ether && !self.ssh_transaction_pass() && self.script.is_none()
    }

    fn packet_candidate(&self) -> bool {
        // Keep link, script and packet-bound application predicates on the
        // wire path. A protocol-only rule may also run before a transaction.
        let h = &self.header;
        if h.ether || h.arp || self.script.is_some() || self.app_payload ||
                self.protocol_hostbits() || self.ssh_transaction_pass() { return true }
        if self.frame_filter.is_some() || self.ssh_frame.is_some() || !self.tx_required.is_empty() { return false }
        // SMTP attachments inspect transactions. Keep the special
        // to-client packet signatures and signatures with raw content.
        if h.smtp && !self.smtp_packet() && !self.conditions.iter().any(|c|
                matches!(c, Condition::Content(Content { buffer: Buffer::Payload, .. }))) {
            return false
        }
        if h.http && !self.protocol_only() || h.tls && !self.tls_packet() { return false }
        !(h.pgsql || h.rfb || h.nfs || h.ldap || h.enip || h.modbus || h.template.is_some() ||
            h.imap || h.datagram.is_some() || h.transfer || h.ftp || h.mqtt ||
            h.dhcp || h.sip || h.krb || h.websocket || h.telnet || h.pop3 || h.ike || h.quic ||
            h.dns.is_some() || self.smtp_frame.is_some())
    }
}

// The two runtime modes share an index. The mode-specific mask is
// still applied after the literal search.
struct TcpSearch {
    after: Option<Index>,
    stream: Option<Index>,
}

impl TcpSearch {
    fn build(rules: &[Rule], groups: &Groups, scopes: &Scopes, reverse: bool) -> Option<Box<Self>> {
        let settings = &rules[0].detection;
        let eligible = groups.tcp_union(reverse)?;
        let filter = |buffer: &str, scope: &[Vec<u64>; 2]| {
            if !settings.shared(buffer) { return None }
            let mut mask = eligible.clone();
            for (i, word) in mask.iter_mut().enumerate() {
                *word &= scope[0][i] | scope[1][i];
            }
            Index::build_for(rules, MIN_PATTERNS, Some(&mask), true)
        };
        let after = filter("tcp-packet", &scopes.after_stream);
        let stream = filter("tcp-stream", &scopes.stream);
        if after.is_none() && stream.is_none() { return None }
        Some(Box::new(Self { after, stream }))
    }
}

struct Indexes {
    endpoints: endpoints::Table,
    scopes: Scopes,
    payload: Option<Index>,
    tcp: [Option<Box<TcpSearch>>; 2],
    udp: Option<Box<Index>>,
    groups: Groups,
    headers: Vec<headers::Table>,
}

struct RuleGroup {
    rules: Vec<Rule>,
    pre_flow: Vec<usize>,
    pre_stream: Vec<usize>,
    indexes: Option<Indexes>,
    slots: crate::threshold::Slots,
}

impl Drop for RuleGroup {
    fn drop(&mut self) { self.slots.retire(&self.rules); }
}

#[derive(Clone)]
pub(crate) struct Compiled {
    pub(crate) routes: Option<Arc<crate::tunnels::Settings>>,
    pub(crate) thresholds: crate::threshold::Binding,
    hosts: crate::hostbits::Table,
    groups: BTreeMap<Option<u32>, Arc<RuleGroup>>,
    skip_prefilter: bool,
}

impl Compiled {
    #[cfg(test)]
    pub(crate) fn new(rules: Vec<Rule>) -> Arc<Self> { Self::compile(rules, false) }

    #[cfg(test)]
    pub(crate) fn compile(rules: Vec<Rule>, skip_prefilter: bool) -> Arc<Self> {
        Self::with_hosts(rules, skip_prefilter, Default::default())
    }

    pub(crate) fn with_hosts(mut rules: Vec<Rule>, skip_prefilter: bool, hosts: crate::hostbits::Table) -> Arc<Self> {
        let mut result = Self { routes: None, hosts, thresholds: Default::default(), groups: BTreeMap::new(), skip_prefilter };
        // Each tenant is ordered independently, then appended in ascending
        // ID order. Keep the original allocation for the default group.
        while let Some(last) = rules.last() {
            let tenant = last.tenant;
            let start = rules.partition_point(|r| r.tenant < tenant);
            let group = if start == 0 { std::mem::take(&mut rules) } else { rules.split_off(start) };
            result.insert(tenant, group);
        }
        Arc::new(result)
    }

    fn insert(&mut self, tenant: Option<u32>, mut rules: Vec<Rule>) {
        debug_assert!(rules.iter().all(|r| r.tenant == tenant));
        // All signatures, including later reloads and new tenants, use
        // the same host and IP-pair budgets as packet and socket updates.
        for rule in &mut rules {
            rule.bind_hosts(&self.hosts);
        }
        let slots = self.thresholds.bind(&mut rules);
        if !self.skip_prefilter {
            for rule in &mut rules { rule.prepare_stream(); }
        }
        let indexes = (!self.skip_prefilter &&
            (rules.len() >= MIN_PATTERNS || rules.first().is_some_and(|r| r.detection.auto_prefilter)))
            .then(|| {
                let groups = Groups::build(&rules);
                frame::bind(&mut rules);
                let scopes = Scopes::build(&rules);
                let payload = Index::build(&rules, MIN_PATTERNS);
                let mut tcp = [None, None];
                let mut udp = None;
                let settings = &rules[0].detection;
                let large = rules.len() >= 1024 && payload.as_ref().is_some_and(|idx|
                    idx.matchers.iter().any(|m| m.pairs.is_some()));
                if large && (settings.shared("tcp-packet") || settings.shared("tcp-stream")) {
                    tcp = [false, true].map(|rev| TcpSearch::build(&rules, &groups, &scopes, rev));
                }
                if large && settings.shared("udp-packet") {
                    // The shared UDP matcher also covers non-directional
                    // packets. TCP-only literals cannot match this tuple.
                    let mut mask = scopes.packet.clone();
                    for (rank, rule) in rules.iter().enumerate() {
                        if rule.header.proto == Some(crate::decode::Protocol::Tcp) && rule.wire_tuple() {
                            mask[rank / 64] &= !(1 << (rank % 64));
                        }
                    }
                    udp = Index::build_for(&rules, MIN_PATTERNS, Some(&mask), true).map(Box::new);
                }
                Indexes {
                    endpoints: endpoints::Table::build(&rules, |r| r.packet_candidate() && r.wire_tuple()),
                    scopes, payload, groups, tcp, udp,
                    headers: headers::Table::build(&rules),
                }
            });
        // Early hooks have their own groups even without a pattern
        // index. Save the ranks for this tenant on load and reload.
        let mut pre_flow = Vec::new();
        let mut pre_stream = Vec::new();
        for (rank, rule) in rules.iter().enumerate() {
            match rule.packet_hook {
                Some(super::PacketHook::PreFlow) => pre_flow.push(rank),
                Some(super::PacketHook::PreStream) => pre_stream.push(rank),
                None => (),
            }
        }
        self.groups.insert(tenant, Arc::new(RuleGroup { rules, pre_flow, pre_stream, indexes, slots }));
    }

    pub(crate) fn reload(&self, rules: Vec<Rule>) -> Arc<Self> {
        if self.routes.is_none() && self.groups.keys().all(Option::is_none) {
            return Self::with_hosts(rules, self.skip_prefilter, self.hosts.clone())
        }
        let mut updated = self.clone();
        updated.insert(None, rules);
        Arc::new(updated)
    }

    #[cfg(unix)]
    pub(crate) fn tenants(&self, routes: Arc<crate::tunnels::Settings>,
            changes: Vec<(u32, Vec<Rule>)>, removed: Option<u32>) -> Arc<Self> {
        let mut updated = self.clone();
        updated.routes = Some(routes);
        if let Some(id) = removed { updated.groups.remove(&Some(id)); }
        for (id, group) in changes { updated.insert(Some(id), group); }
        Arc::new(updated)
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &Rule> {
        self.groups.values().flat_map(|g| g.rules.iter())
    }

    pub(crate) fn len(&self) -> usize { self.groups.values().map(|g| g.rules.len()).sum() }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool { self.len() == 0 }

    pub(crate) fn packet_hooks(&self, tenant: Option<u32>) -> (&[usize], &[usize]) {
        match self.groups.get(&tenant) {
            Some(group) => (&group.pre_flow, &group.pre_stream),
            None => (&[], &[]),
        }
    }

    pub(crate) fn select(&self, tenant: Option<u32>) -> Selection<'_> {
        let Some(group) = self.groups.get(&tenant) else { return Selection::from(&[][..]) };
        let lookup = group.indexes.as_ref();
        Selection { rules: &group.rules, index: lookup.and_then(|i| i.payload.as_ref()), lookup }
    }
}

// On the last packet only one direction has seen the completed
// transaction. A group on the other side can hold up cleanup for
// both cursors. Visiting the same side twice cannot release them.
#[derive(Clone, Copy, Default)]
pub(crate) struct FinalInspection {
    peer: usize,
    pending: [bool; 2],
}

impl FinalInspection {
    // A bare inline ACK cannot start the peer's inspection. Until all
    // groups have run, cleanup holds both cursors. A transaction logger
    // can already have advanced the side that inspected the close.
    pub(crate) fn inline_close(group: [bool; 2], seen: [bool; 2], logged: bool) -> [bool; 2] {
        if (0..2).all(|dir| !group[dir] || seen[dir]) { return [false; 2] }
        [0, 1].map(|dir| !logged || !group[dir] || !seen[dir])
    }

    pub(crate) fn peer(dir: usize) -> Self {
        Self { peer: 1 - dir, pending: [dir == 1, dir == 0] }
    }

    pub(crate) fn complete(rules: Selection<'_>, server: u16, dir: usize) -> Self {
        Self { peer: 1 - dir, pending: rules.pending_tcp(server, [dir == 0, dir == 1], [true; 2]) }
    }

    // A silent transaction records completion without advancing the
    // log cursor. Until cleanup, it holds both inspection directions.
    pub(crate) fn hold_log(&mut self) {
        if self.pending.contains(&true) { self.pending = [true; 2]; }
    }

    pub(crate) fn inspect(&mut self, dir: usize) {
        if self.peer == dir { self.pending = [false; 2]; }
    }

    pub(crate) fn pending(&self, dir: usize) -> bool { self.pending[dir] }
}

#[test]
fn skipped_log_waits_for_peer_inspection() {
    let mut terminal = FinalInspection::peer(0);
    terminal.hold_log();
    terminal.inspect(0);
    assert!(terminal.pending(0) && terminal.pending(1));
    terminal.inspect(1);
    terminal.hold_log();
    assert!(!terminal.pending(0) && !terminal.pending(1));
}

#[test]
fn inline_close_waits_for_an_unseen_group() {
    let seen = [true, false];
    let both = [true; 2];
    assert_eq!(FinalInspection::inline_close(both, seen, false), both);
    assert_eq!(FinalInspection::inline_close(both, seen, true), [false, true]);
    assert_eq!(FinalInspection::inline_close([false, true], seen, true), both);
    assert_eq!(FinalInspection::inline_close([true, false], seen, false), [false; 2]);
    assert_eq!(FinalInspection::inline_close(both, both, false), [false; 2]);
}

#[test]
fn terminal_transaction_waits_for_the_remaining_signature_group() {
    for (predicate, expected) in [
        ("", [false, false]),
        ("flow:to_server;", [true, true]),
        ("flow:to_client;", [false, false]),
        ("dsize:>0;", [true, false]),
    ] {
        let rules = [Rule::parse(&format!("alert tcp any any -> any any ({predicate} sid:1;)")).unwrap()];
        let selected = Selection::from(&rules[..]);
        let incomplete = selected.pending_tcp(25, [false, true], [false, true]);
        assert_eq!(incomplete, [true, matches!(predicate, "" | "flow:to_server;")], "{predicate}");
        let mut state = FinalInspection::complete(selected, 25, 1);
        state.inspect(1);
        assert_eq!(state.pending, expected, "{predicate}");
        state.inspect(0);
        assert_eq!(state.pending, [false; 2]);
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct Selection<'a> {
    pub(crate) rules: &'a [Rule],
    index: Option<&'a Index>,
    lookup: Option<&'a Indexes>,
}

impl<'a> From<&'a [Rule]> for Selection<'a> {
    fn from(rules: &'a [Rule]) -> Self { Self { rules, index: None, lookup: None } }
}

impl Rule {
    pub(crate) fn scores_metadata(&self) -> bool {
        self.conditions.iter().any(|c| matches!(c, Condition::Entropy(..)))
    }

    pub(crate) fn scores_frames(&self) -> bool {
        (self.header.mqtt || self.header.ldap || self.header.smtp) && self.scores_metadata()
    }
}

impl<'a> Selection<'a> {
    pub(crate) fn frame_scores(self) -> bool {
        self.lookup.map_or_else(|| self.rules.iter().any(Rule::scores_frames), |i| i.scopes.frame_scores)
    }

    pub(crate) fn packet_captures(self) -> bool {
        self.lookup.map_or_else(|| self.rules.iter().any(Rule::captures_packet),
            |i| !i.scopes.packet_captures.is_empty())
    }

    pub(crate) fn timeout_captures(self, flow: &crate::flow::Flow) -> bool {
        self.ranked(self.lookup.map(|i| i.scopes.packet_captures.as_slice())).any(|(_, r)|
            (self.lookup.is_some() || r.captures_packet()) &&
            ((r.header.http && flow.http.is_some()) || r.inspection_width(true).is_some()) &&
            (r.header.flow_matches(flow, false) || r.header.flow_matches(flow, true)))
    }

    pub(crate) fn packet_app(self, app: crate::app_proto::App) -> bool {
        self.lookup.map_or_else(|| self.rules.iter().any(|r| r.packet_protocol() == Some(app)),
            |i| i.scopes.packet_apps.contains(&app))
    }

    // Scalar and QA paths keep the complete list. Never renumber rules
    // after filtering. Alert queues and paired transactions use these
    // ranks to look up the original signature.
    fn ranked(self, ranks: Option<&'a [usize]>) -> impl Iterator<Item = (usize, &'a Rule)> {
        let mut next = 0;
        std::iter::from_fn(move || {
            let rank = if let Some(ranks) = ranks { *ranks.get(next)? } else { next };
            let rule = self.rules.get(rank)?;
            next += 1;
            Some((rank, rule))
        })
    }

    pub(super) fn packet_config(self) -> impl Iterator<Item = &'a Rule> {
        self.ranked(self.lookup.map(|i| i.scopes.config.as_slice()))
            .filter(move |(_, r)| self.lookup.is_some() || r.preview_log_policy() && r.packet_candidate())
            .map(|(_, r)| r)
    }

    pub(crate) fn early_hosts(self) -> impl Iterator<Item = (usize, &'a Rule)> {
        self.ranked(self.lookup.map(|i| i.scopes.ip_hosts.as_slice()))
            .filter(move |(_, r)| self.lookup.is_some() || r.early_hosts())
    }

    pub(crate) fn http_frame_rules(self) -> impl Iterator<Item = (usize, &'a Rule)> {
        self.ranked(self.lookup.map(|i| i.scopes.http_frames.as_slice()))
    }

    pub(crate) fn nfs(self) -> impl Iterator<Item = &'a Rule> {
        self.ranked(self.lookup.map(|i| i.scopes.nfs.as_slice())).map(|(_, r)| r)
    }

    pub(crate) fn mqtt(self) -> impl Iterator<Item = (usize, &'a Rule)> {
        self.ranked(self.lookup.map(|i| i.scopes.mqtt.as_slice()))
    }

    pub(crate) fn ranked_smtp(self) -> impl Iterator<Item = (usize, &'a Rule)> {
        self.ranked(self.lookup.map(|i| i.scopes.smtp.as_slice()))
    }

    pub(crate) fn smtp(self) -> impl Iterator<Item = &'a Rule> {
        self.ranked_smtp().map(|(_, rule)| rule)
    }

    pub(crate) fn ftp(self) -> impl Iterator<Item = &'a Rule> {
        self.ranked(self.lookup.map(|i| i.scopes.ftp.as_slice())).map(|(_, r)| r)
    }

    pub(crate) fn ftp_data(self) -> impl Iterator<Item = &'a Rule> {
        self.ranked(self.lookup.map(|i| i.scopes.ftp_data.as_slice())).map(|(_, r)| r)
    }

    pub(crate) fn ranked_sip(self) -> impl Iterator<Item = (usize, &'a Rule)> {
        self.ranked(self.lookup.map(|i| i.scopes.sip.as_slice()))
    }

    pub(crate) fn sip(self) -> impl Iterator<Item = &'a Rule> {
        self.ranked_sip().map(|(_, r)| r)
    }

    pub(crate) fn smb(self) -> impl Iterator<Item = (usize, &'a Rule)> {
        self.ranked(self.lookup.map(|i| i.scopes.smb.as_slice()))
    }

    pub(crate) fn ssh(self) -> impl Iterator<Item = (usize, &'a Rule)> {
        self.ranked(self.lookup.map(|i| i.scopes.ssh.as_slice()))
    }

    pub(crate) fn h2_frames(self) -> impl Iterator<Item = (usize, &'a Rule)> {
        self.ranked(self.lookup.map(|i| i.scopes.h2_frames.as_slice()))
    }

    pub(crate) fn timeout_rules(self) -> impl Iterator<Item = &'a Rule> {
        let ranks = self.lookup.map(|i| i.scopes.timeout.as_slice());
        let mut next = 0;
        std::iter::from_fn(move || loop {
            let i = if let Some(ranks) = ranks { *ranks.get(next)? } else { next };
            let rule = self.rules.get(i)?;
            next += 1;
            if ranks.is_some() || rule.protocol_timeout() { return Some(rule) }
        })
    }

    /// A completed transaction can be released once each direction
    /// with a signature group has inspected it. Until then the cursor
    /// on an ungrouped side has not advanced either.
    /// If the parser is still waiting for its peer, only a direction
    /// actually inspected on the wire can have advanced independently.
    pub(crate) fn pending_tcp(self, server: u16, seen: [bool; 2], complete: [bool; 2]) -> [bool; 2] {
        if seen == [true; 2] { return [false; 2] }
        let group = [false, true].map(|reverse| self.tcp_group(server, reverse));
        if complete == [true; 2] && (0..2).all(|i| !group[i] || seen[i]) { return [false; 2] }
        [0, 1].map(|i| !group[i] || !seen[i])
    }

    pub(crate) fn tcp_group(self, server: u16, reverse: bool) -> bool {
        self.lookup.map_or_else(|| self.rules.iter().any(|r| r.tcp_group(server, reverse)),
            |i| i.scopes.groups.tcp(server, reverse))
    }

    pub(crate) fn udp_group(self, server: u16, reverse: bool) -> bool {
        self.lookup.map_or_else(|| self.rules.iter().any(|r| r.udp_group(server, reverse)),
            |i| i.scopes.groups.udp(server, reverse))
    }

    pub(crate) fn match_transaction_payload(self, flow: &mut crate::flow::Flow, dir: usize, data: &[u8]) {
        let udp = flow.proto == crate::decode::Protocol::Udp;
        let ranks = self.lookup.map(|i| if udp {
            i.scopes.transaction_datagram.as_slice()
        } else {
            i.scopes.transaction_stream.as_slice()
        });
        for (_, rule) in self.ranked(ranks) {
            if rule.transaction_payload() && rule.header.proto.is_none_or(|p| p == flow.proto) &&
                    rule.payload_list_matches(data) {
                flow.payload_matches.get_or_insert_with(Default::default)[dir].push(rule.rank);
            }
        }
    }

    pub(crate) fn has_stream(self, ips: bool) -> bool {
        match self.lookup {
            Some(i) => !i.scopes.transaction_stream.is_empty() ||
                i.scopes.stream[usize::from(ips)].iter().any(|word| *word != 0),
            None => self.rules.iter().any(|r| r.transaction_stream() || r.inspection_width(!ips).is_some()),
        }
    }

    pub(crate) fn raw_group(self, server: u16, reverse: bool, ips: bool) -> bool {
        if let Some(index) = self.lookup { return index.scopes.groups.raw(server, reverse, ips) }
        self.rules.iter().any(|rule| (rule.transaction_stream() ||
            rule.inspection_width(!ips).is_some()) && rule.tcp_group(server, reverse))
    }

    pub(crate) fn inspects_stream(self, index: usize, ips: bool) -> bool {
        match self.lookup {
            Some(i) => i.scopes.stream[usize::from(ips)][index / 64] & (1 << (index % 64)) != 0,
            None => self.rules[index].inspection_width(!ips).is_some(),
        }
    }

    pub(crate) fn stream_candidates<'s>(self, data: &[u8], server: u16, reverse: bool,
            ips: bool, scratch: &'s mut Vec<u64>)
            -> impl Iterator<Item = (usize, &'a Rule)> + 's where 'a: 's {
        // Reassembly stores ports in flow order. Use the server side
        // even when the delivery was triggered by an opposite-side ACK.
        let route = self.lookup.and_then(|i| i.groups.stream(server, reverse));
        let search = self.lookup.and_then(|i| i.tcp[usize::from(reverse)].as_deref());
        let index = search.and_then(|s| s.stream.as_ref()).or(route.and_then(|(_, i)| i)).or(self.index);
        let selection = Self { index, ..self };
        let scope = self.lookup.map(|i| i.scopes.stream[usize::from(ips)].as_slice());
        selection.filtered(data, route.map(|(mask, _)| mask), scope, None, scratch)
    }

    #[cfg(test)]
    pub(crate) fn candidates<'s>(self, data: &[u8], scratch: &'s mut Vec<u64>)
            -> impl Iterator<Item = (usize, &'a Rule)> + 's where 'a: 's {
        self.filtered(data, None, None, None, scratch)
    }

    // Fragments and tunnel envelopes do not have a flow direction.
    // Apply the common header and content filters without choosing a
    // client/server port group or excluding a rule by application scope.
    pub(crate) fn untracked_candidates<'s>(self, packet: &crate::decode::Packet,
            scratch: &'s mut Vec<u64>) -> impl Iterator<Item = (usize, &'a Rule)> + 's where 'a: 's {
        self.filtered(packet.payload, None, None, Some(packet), scratch)
    }

    pub(crate) fn packet_candidates<'s>(self, packet: &crate::decode::Packet, reverse: bool,
            inspection: PacketInspection, scratch: &'s mut Vec<u64>) -> impl Iterator<Item = (usize, &'a Rule)> + 's where 'a: 's {
        let route = self.lookup.and_then(|i| i.groups.packet(packet.proto, reverse, packet.ports));
        // The header-only mask already excludes every payload predicate.
        let index = match inspection {
            PacketInspection::Headers => None,
            _ if packet.proto == crate::decode::Protocol::Udp => self.lookup.and_then(|i| i.udp.as_deref())
                .or(route.and_then(|(_, i)| i)).or(self.index),
            PacketInspection::AfterStream { .. } if packet.proto == crate::decode::Protocol::Tcp =>
                self.lookup.and_then(|i| i.tcp[usize::from(reverse)].as_ref())
                    .and_then(|s| s.after.as_ref()).or(route.and_then(|(_, i)| i)).or(self.index),
            _ => route.and_then(|(_, index)| index).or(self.index),
        };
        let selection = Self { index, ..self };
        let scope = self.lookup.map(|i| match inspection {
            PacketInspection::Headers => i.scopes.headers_only.as_slice(),
            PacketInspection::AfterStream { ips } => i.scopes.after_stream[usize::from(ips)].as_slice(),
            PacketInspection::All => i.scopes.packet.as_slice(),
        });
        selection.filtered(packet.payload, route.map(|(mask, _)| mask), scope, Some(packet), scratch)
    }

    fn filtered<'s>(self, data: &[u8], mask: Option<&'a [u64]>, scope: Option<&'a [u64]>,
                    packet: Option<&crate::decode::Packet>, scratch: &'s mut Vec<u64>)
            -> impl Iterator<Item = (usize, &'a Rule)> + 's where 'a: 's {
        let mut searched = self.index.is_some_and(|index| index.search(data, scratch));
        let headers = self.lookup.map_or(&[][..], |i| i.headers.as_slice());
        for allowed in scope.into_iter().chain(headers.iter().filter_map(|table| table.mask(packet?))) {
            if searched {
                for (word, allowed) in scratch.iter_mut().zip(allowed) { *word &= allowed; }
            } else {
                scratch.clear();
                scratch.extend_from_slice(allowed);
                searched = true;
            }
        }
        let words = if searched {
            if let Some(mask) = mask {
                debug_assert_eq!(scratch.len(), mask.len());
                for (word, allowed) in scratch.iter_mut().zip(mask) { *word &= allowed; }
            }
            if let (Some(index), Some(packet)) = (self.lookup, packet) {
                index.endpoints.filter(self.rules, packet.src, packet.dst, packet.ports, scratch);
            }
            Some(scratch.as_slice())
        } else { mask };
        self.matching(words)
    }

    fn matching<'s>(self, words: Option<&'s [u64]>)
            -> impl Iterator<Item = (usize, &'a Rule)> + 's where 'a: 's {
        let rules = self.rules;
        let mut next = 0;
        let mut bits = 0u64;
        std::iter::from_fn(move || {
            let i = if let Some(words) = words {
                while bits == 0 {
                    bits = *words.get(next)?;
                    next += 1;
                }
                let i = (next - 1) * 64 + bits.trailing_zeros() as usize;
                bits &= bits - 1;
                i
            } else {
                let i = next;
                next += 1;
                i
            };
            rules.get(i).map(|rule| (i, rule))
        })
    }

    // Retain sufficient history for rules that did not hit in this block.
    pub(crate) fn overlap(self, ips: bool, smtp: bool) -> usize {
        self.index.map_or(0, |index| {
            let (width, sliding) = index.overlap[usize::from(ips)];
            if sliding && smtp { width.max(2500) } else { width }
        })
    }
}

struct Matcher {
    ac: AhoCorasick,
    pairs: Option<pairs::Pairs>,
    // Equal literals, including slices of different contents, share
    // an identifier and a range in this list of original rule ranks.
    offsets: Vec<usize>,
    ranks: Vec<usize>,
}

pub(super) struct Index {
    matchers: Vec<Matcher>,
    always: Vec<u64>,
    overlap: [(usize, bool); 2],
}

fn mandatory(rule: &Rule) -> Option<&Content> {
    if rule.script.is_some() || rule.captures.is_some() || rule.header.ether || rule.header.arp ||
            rule.header.pkthdr || (rule.app_protocol() && !rule.app_payload &&
                !(rule.header.http && rule.inspection_width(true).is_some() && !rule.packet_candidate())) ||
            rule.conditions.iter().any(|part| match part {
                Condition::Dataset(..) | Condition::Entropy(..) => true,
                Condition::Content(head) => std::iter::once(head).chain(&head.following).any(|c|
                    !matches!(c.buffer, Buffer::Payload) || c.optional()),
                _ => false,
            }) {
        return None;
    }
    // Legacy Base64 steps can change the rest of a relative chain.
    // A required, untransformed prefix still sees the packet bytes.
    if rule.conditions.iter().any(|part| matches!(part, Condition::Content(head) if
            std::iter::once(head).chain(&head.following).any(|c| c.transforms != Transforms::default()))) {
        let (_, raw) = field_literal(rule, |_| Some(()))?;
        return raw.transforms.is_empty().then_some(raw)
    }
    // Byte operations can move the cursor but cannot change the raw
    // bytes. Only a real literal in the chain may select the signature.
    pattern(rule).filter(|c| !c.negative && !c.fast_bytes().is_empty() &&
        !c.modifiers.as_ref().is_some_and(|m| m.operation.is_some()))
}

impl Matcher {
    fn build(sets: [Vec<(&[u8], usize)>; 2], algorithm: MultiPattern) -> Option<Vec<Self>> {
        let mut matchers = Vec::new();
        for (case, mut entries) in sets.into_iter().enumerate() {
            if entries.is_empty() { continue }
            entries.sort_unstable();
            let mut literals = Vec::new();
            let mut offsets = Vec::new();
            let mut ranks = Vec::with_capacity(entries.len());
            for (literal, rank) in entries {
                if literals.last() != Some(&literal) {
                    literals.push(literal);
                    offsets.push(ranks.len());
                }
                ranks.push(rank);
            }
            offsets.push(ranks.len());
            // The compact AC variant uses sparse transitions in a
            // contiguous NFA. Auto lets the builder pick a DFA when small.
            let kind = (algorithm == MultiPattern::Compact).then_some(aho_corasick::AhoCorasickKind::ContiguousNFA);
            let pairs = if algorithm == MultiPattern::Auto { pairs::Pairs::build(&literals, case == 1) }
                else { None };
            let ac = match AhoCorasick::builder().kind(kind).ascii_case_insensitive(case == 1).build(literals) {
                Ok(ac) => ac,
                Err(error) => {
                    eprintln!("Warning: literal search disabled for this rule group: {error}");
                    return None;
                }
            };
            matchers.push(Matcher { ac, pairs, ranks, offsets });
        }
        Some(matchers)
    }

    fn marked(&self, id: usize, scratch: &[u64]) -> bool {
        let first = self.ranks[self.offsets[id]];
        scratch[first / 64] & (1 << (first % 64)) != 0
    }

    fn mark(&self, id: usize, scratch: &mut [u64]) {
        for &rank in &self.ranks[self.offsets[id]..self.offsets[id + 1]] {
            scratch[rank / 64] |= 1 << (rank % 64);
        }
    }

    fn search(matchers: &[Self], data: &[u8], scratch: &mut [u64]) -> bool {
        for matcher in matchers {
            if matcher.pairs.as_ref().is_some_and(|p| p.search(matcher, data, scratch)) { continue }
            // Nested and duplicate literals can produce many reports per
            // byte. Fall back to the complete scan if too many accumulate.
            let mut remaining = matcher.ac.patterns_len();
            let limit = data.len().saturating_add(remaining);
            for (n, hit) in matcher.ac.find_overlapping_iter(data).enumerate() {
                if n >= limit { return false }
                let id = hit.pattern().as_usize();
                if matcher.marked(id, scratch) { continue }
                matcher.mark(id, scratch);
                remaining -= 1;
                if remaining == 0 { break }
            }
        }
        true
    }
}

impl Index {
    fn build(rules: &[Rule], minimum: usize) -> Option<Self> {
        Self::build_for(rules, minimum, None, true)
    }

    pub(super) fn group(rules: &[Rule], mask: &[u64]) -> Option<Self> {
        Self::build_for(rules, MIN_PATTERNS, Some(mask), false)
    }

    fn build_for(rules: &[Rule], minimum: usize, mask: Option<&[u64]>, shared: bool) -> Option<Self> {
        if rules.len() < minimum { return None }
        let mut always = vec![0u64; rules.len().div_ceil(64)];
        let mut sets = [Vec::new(), Vec::new()];
        for (rank, rule) in rules.iter().enumerate() {
            if mask.is_some_and(|words| words[rank / 64] & (1 << (rank % 64)) == 0) { continue }
            if let Some(content) = mandatory(rule) {
                sets[usize::from(content.nocase)].push((content.fast_bytes(), rank));
            } else {
                always[rank / 64] |= 1 << (rank % 64);
            }
        }
        if sets.iter().map(Vec::len).sum::<usize>() < minimum { return None }
        // Full contexts can contain many overlapping port groups.
        // Keep the extra two-byte tables on shared indexes only.
        let algorithm = match rules[0].detection.multi_pattern {
            MultiPattern::Auto if !shared => MultiPattern::Ac,
            other => other,
        };
        let matchers = Matcher::build(sets, algorithm)?;
        let overlap = [true, false].map(|passive| {
            let mut overlap = 0;
            let mut smtp = false;
            for rule in rules {
                if let Some(width) = rule.inspection_width(passive) {
                    overlap = overlap.max(width.saturating_sub(1));
                    smtp |= rule.header.smtp;
                }
            }
            (overlap, smtp)
        });
        Some(Self { matchers, always, overlap })
    }

    fn search(&self, data: &[u8], scratch: &mut Vec<u64>) -> bool {
        scratch.clear();
        scratch.extend_from_slice(&self.always);
        Matcher::search(&self.matchers, data, scratch)
    }
}

#[cfg(test)]
mod legacy;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode::Packet;
    use crate::legacy::{tcp_exchange, tcp_flow};
    use crate::rules::ByteValues;

    fn group(tenant: Option<u32>, opts: &[&str]) -> Vec<Rule> {
        opts.iter().enumerate().map(|(i, opts)| {
            let mut rule = Rule::parse(&format!("alert tcp any any -> any any ({opts} sid:{};)", i + 1)).unwrap();
            rule.tenant = tenant;
            rule
        }).collect()
    }

    #[test]
    fn tcp_inspection_groups_match_scalar_rules_on_every_port() {
        let mut rules = Vec::new();
        for (i, (header, conditions)) in [
            ("tcp any 63 <> any [0,127,65535]", r#"content:"first";"#),
            ("tcp any 64:130 -> any 80", r#"flow:to_client; content:"second";"#),
            ("tcp any any -> any [62:67,135:400]", "flow:to_server; dsize:>0;"),
            ("tcp any 511 -> any 512", r#"flow:no_stream; content:"third";"#),
            ("http any any -> any 8080", r#"http.uri; content:"/";"#),
            ("tcp any 65530:65535 -> any 1234", "dsize:0;"),
            ("udp any any -> any any", r#"content:"udp";"#),
            ("ip any any -> any any", ""),
        ].into_iter().enumerate() {
            rules.push(Rule::parse(&format!("alert {header} ({conditions} sid:{};)", i + 1)).unwrap());
        }
        rules.extend(group(Some(11), &[r#"content:"any";"#; MIN_PATTERNS]));
        rules.extend(group(Some(12), &["flow:to_server; dsize:0;"; MIN_PATTERNS]));
        let compiled = Compiled::new(rules);
        let selected = compiled.select(None);
        assert!(selected.lookup.is_some());
        let scalar = Selection::from(selected.rules);
        for reverse in [false, true] {
            for port in 0..=u16::MAX {
                assert_eq!(selected.tcp_group(port, reverse), scalar.tcp_group(port, reverse),
                    "TCP port {port}, reverse {reverse}");
                for ips in [false, true] {
                    assert_eq!(selected.raw_group(port, reverse, ips), scalar.raw_group(port, reverse, ips),
                        "raw port {port}, reverse {reverse}, ips {ips}");
                }
            }
        }
        let all = compiled.select(Some(11));
        let headers = compiled.select(Some(12));
        for port in [0, 63, 64, 32768, 65535] {
            assert!(all.raw_group(port, true, false));
            assert!(headers.tcp_group(port, false));
            assert!(!headers.tcp_group(port, true));
            assert!(!headers.raw_group(port, false, true));
        }
    }

    #[test]
    fn application_bits_survive_reload_and_share_the_packet_table() {
        for simple in [true, false] {
            let table = crate::hostbits::Table::default();
            let flow = tcp_flow(21);
            let signatures = |op: &str| vec![Rule::parse(&format!(
                r#"alert ftp any any -> any any (ftp.command; content:"QUIT"; xbits:{op},seen,track ip_src; sid:1;)"#)).unwrap()];
            let initial = Compiled::with_hosts(signatures("set"), simple, table.clone());
            assert!(initial.select(None).rules[0].application_hosts(&flow, false));
            let replaced = initial.reload(signatures("isset"));
            let reader = &replaced.select(None).rules[0];
            assert!(reader.application_hosts(&flow, false));
            assert!(!reader.application_hosts(&flow, true));
            let clear = signatures("unset");
            table.apply(&clear[0].hosts, flow.src, flow.dst, 0);
            assert!(!reader.application_hosts(&flow, false));
            #[cfg(unix)]
            {
                let additional = replaced.tenants(Default::default(), vec![(2, group(Some(2),
                    &["xbits:set,seen,track ip_dst;"]))], None);
                assert!(additional.select(Some(2)).rules[0].application_hosts(&flow, true));
                assert!(reader.application_hosts(&flow, false));
            }
        }
    }

    #[test]
    fn queued_updates_are_visible_to_later_transactions_before_packet_commit() {
        let table = crate::hostbits::Table::default();
        let f = tcp_flow(53);
        let rules = group(None, &["xbits:set,seen,track ip_pair;", "xbits:toggle,seen,track ip_pair;",
            "xbits:isset,seen,track ip_pair;", "xbits:isset,seen,track ip_src;"]);
        let changes = [(0, f.src, f.dst, 0), (1, f.dst, f.src, 0)];
        let visible = |i: usize, n| table.test_pending(&rules[i].hosts, f.dst, f.src, 0, &changes[..n], &rules);
        assert!(!visible(2, 0));
        assert!(visible(2, 1));
        assert!(!visible(3, 1));
        assert!(!visible(2, 2));
        assert!(!visible(2, 0));
    }

    #[test]
    fn frame_header_checks_storage_only_at_delivery() {
        let mut flow = tcp_flow(53);
        let frame = Rule::parse(r#"alert dns any any -> any any (frame:dns.pdu; content:"x"; flowbits:isset,mark; sid:1;)"#).unwrap();
        let tx = Rule::parse(r#"alert dns any any -> any any (dns.query; content:"x"; flowbits:isset,mark; sid:2;)"#).unwrap();
        assert!(frame.matches_variables(&flow));
        assert!(!frame.frame_header(&flow));
        flow.vars.named_mut().integers.insert("other".into(), 1);
        assert!(frame.frame_header(&flow));
        assert!(!tx.matches_variables(&flow));
        flow.vars.named_mut().bits.insert("mark".into());
        assert!(tx.matches_variables(&flow));
    }

    #[test]
    fn compare_packet_and_stream_matches() {
        let rules = group(None, &[
            r#"content:"ab";"#, r#"content:"ABC"; nocase;"#, r#"content:"b";"#,
            r#"content:"ab"; fast_pattern;"#, r#"content:"b"; startswith;"#,
            r#"content:"BC"; nocase; endswith;"#, r#"content:"a"; content:"b"; distance:0; within:2;"#,
            r#"content:"ab"; offset:1; depth:2;"#, r#"content:"b"; content:!"ab";"#,
            r#"content:"|ff 00|";"#, r#"content:"a"; nocase; content:"b";"#,
            r#"content:"AB"; nocase; content:"|ff|"; distance:-1; within:2;"#,
            r#"content:"abc"; dsize:>3;"#, r#"content:!"a";"#, r#"pcre:"/b+/";"#,
            r#"content:"a"; pcre:"/b/R";"#, r#"flow:only_stream; content:"ABC";"#,
            r#"content:"ABC"; nocase; depth:3;"#, "dsize:1;", "",
            r#"byte_test:1,=,65,0; content:"bc"; nocase;"#,
            r#"content:"a"; byte_jump:1,0,relative; content:"b"; distance:0;"#,
        ]);
        let compiled = Compiled::new(rules);
        let selected = compiled.select(None);
        assert!(selected.index.is_some());
        let full = Selection::from(compiled.select(None).rules);
        let frames = tcp_exchange(80, &[(false, b"test")]);
        let packet = Packet::decode(101, &frames[3], false).unwrap();
        let flow = tcp_flow(80);
        let mut scratch = Vec::new();
        for len in 0..=5 {
            let alphabet = b"abABc\xff\0";
            for mut n in 0..alphabet.len().pow(len) {
                let data: Vec<_> = (0..len).map(|_| {
                    let byte = alphabet[n % alphabet.len()];
                    n /= alphabet.len();
                    byte
                }).collect();
                let packet = Packet { payload: &data, ..packet };
                let mut check = |selection: Selection<'_>| {
                    let mut hits = Vec::new();
                    for (i, rule) in selection.candidates(&data, &mut scratch) {
                        let wire = rule.matches(&packet, Some((&flow, false)), None);
                        let stream = rule.inspection_width(true).is_some() &&
                            rule.stream_matches(&flow, false, &data, 0, data.len() / 2..data.len(), &mut ByteValues::default());
                        if wire || stream { hits.push((i, wire, stream)); }
                    }
                    hits
                };
                assert_eq!(check(full), check(selected), "{data:?}");
            }
        }
    }

    #[test]
    fn installed_stream_plans_follow_rule_actions_and_reload() {
        let rules = |action: &str| {
            let mut entries = group(None, &[
                r#"content:"abc";"#, r#"content:"abc"; depth:3;"#,
                r#"content:"abc"; content:"def"; distance:5; within:3;"#,
                r#"content:"abc"; content:"xyz";"#,
                r#"content:"abc"; flow:no_stream;"#, r#"content:"abc"; dsize:3;"#,
                r#"flow:only_stream; pcre:"/xyz/";"#, "flow:to_client;",
            ]);
            entries.push(Rule::parse(&format!(
                r#"{action} tcp any any -> any any (content:"reply"; sid:20;)"#)).unwrap());
            entries
        };
        let first = Compiled::new(rules("alert"));
        let second = first.reload(rules("drop"));
        let third = second.reload(rules("pass"));
        for (generation, action) in [(first, "alert"), (second, "drop"), (third, "pass")] {
            let reference = Compiled::compile(rules(action), true);
            let selected = generation.select(None);
            let scalar = reference.select(None);
            for (left, right) in selected.rules.iter().zip(scalar.rules) {
                assert!(right.stream_plan.is_none());
                let plan = left.stream_plan.as_ref().unwrap();
                assert_eq!(plan.bounded, right.packet_bound());
                assert_eq!(plan.compound, right.inspection_width(true) == Some(65536) && right.compound_stream());
                for passive in [false, true] {
                    assert_eq!(left.inspection_width(passive), right.inspection_width(passive));
                }
            }
            assert!(selected.inspects_stream(8, true));
            assert!(selected.inspects_stream(8, false));
        }
    }

    #[test]
    fn packet_and_stream_contexts_can_be_overridden_independently() {
        use crate::decode::Protocol;
        for local in 0..8 {
            let mut config = BTreeMap::new();
            for (i, name) in ["tcp-packet", "tcp-stream", "udp-packet"].into_iter().enumerate() {
                config.insert(format!("detect.mpm.{name}.shared"), (local & (1 << i) == 0).to_string());
            }
            let settings = Arc::new(crate::rules::settings::Settings::load(&config).unwrap());
            let mut rules = Vec::new();
            for proto in ["tcp", "udp"] {
                for n in 0..MIN_PATTERNS {
                    let sid = rules.len() + 1;
                    let mut rule = Rule::parse(&format!(
                        r#"alert {proto} any any -> any 80 (content:"test-{n}"; sid:{sid};)"#)).unwrap();
                    rule.detection = Arc::clone(&settings);
                    rules.push(rule);
                }
            }
            let groups = Groups::build(&rules);
            let tcp = groups.packet(Protocol::Tcp, false, [8765, 80]).unwrap();
            let stream = groups.stream(80, false).unwrap();
            let udp = groups.packet(Protocol::Udp, false, [8765, 80]).unwrap();
            assert_eq!(tcp.1.is_some(), local & 1 != 0);
            assert_eq!(stream.1.is_some(), local & 2 != 0);
            assert_eq!(udp.1.is_some(), local & 4 != 0);
            assert_eq!(tcp.0, stream.0);
            assert_ne!(tcp.0, udp.0);
        }
    }

    #[test]
    fn transport_searches_keep_global_ranks_in_both_directions() {
        let patterns = (0..1024).map(|n| {
            let (header, dir) = match n % 4 {
                0 => ("any any -> any [80,443]", "to_server"),
                1 => ("any 80 -> any any", "to_client"),
                2 => ("any any <> any 443", "to_server"),
                _ => ("any any -> any any", "to_client"),
            };
            let bound = if n % 8 < 4 { "offset:0;" } else { "" };
            Rule::parse(&format!(r#"alert tcp {header} (flow:{dir}; content:"{n:04}"; {bound} sid:{};)"#, n+1)).unwrap()
        });
        let udp = (0..64).map(|n| {
            let header = if n % 2 == 0 { "udp any any -> any 53" } else { "ip any any -> any any" };
            Rule::parse(&format!(r#"alert {header} (content:"udp{n:02}"; sid:{};)"#, n+1025)).unwrap()
        });
        let compiled = Compiled::new(patterns.chain(udp).collect());
        let selected = compiled.select(None);
        let mut scratch = Vec::new();
        let data = b"0000 0001 0002 0003 0004 0005 0006 0007 1022 1023";
        for reverse in [false, true] {
            assert!(selected.lookup.unwrap().udp.is_some());
            let wire = crate::legacy::tcp_frame(53, usize::from(reverse), 1, 1, 16, b"udp00 udp63 0000");
            let mut packet = Packet::decode(101, &wire, false).unwrap();
            packet.proto = crate::decode::Protocol::Udp;
            let scalar = selected.rules.iter().filter(|r| r.matches(&packet, None, None))
                .map(|r| r.sid).collect::<Vec<_>>();
            let actual = selected.packet_candidates(&packet, reverse, PacketInspection::All, &mut scratch)
                .filter(|(_, r)| r.matches(&packet, None, None)).map(|(_, r)| r.sid).collect::<Vec<_>>();
            assert_eq!(scalar, actual);
            assert!(actual.contains(&1088));
            let tcp = selected.lookup.unwrap().tcp[usize::from(reverse)].as_ref().unwrap();
            assert!(tcp.after.is_some() && tcp.stream.is_some());
            for port in [80, 443, 1000] {
                let flow = tcp_flow(port);
                let wire = crate::legacy::tcp_frame(port, usize::from(reverse), 1, 1, 16, data);
                let packet = Packet::decode(101, &wire, false).unwrap();
                for ips in [false, true] {
                    let packet_hit = |r: &Rule| (r.inspection_width(!ips).is_none() || r.also_inspects_packet()) &&
                        r.matches(&packet, Some((&flow, reverse)), None);
                    let stream_hit = |r: &Rule| r.inspection_width(!ips).is_some() &&
                        r.stream_matches(&flow, reverse, data, 0, 0..data.len(), &mut ByteValues::default());
                    let expected = |hit: &dyn Fn(&Rule) -> bool| selected.rules.iter().enumerate()
                        .filter(|(_, r)| hit(r)).map(|(i, _)| i).collect::<Vec<_>>();
                    let packet_hits = selected.packet_candidates(&packet, reverse, PacketInspection::AfterStream { ips }, &mut scratch)
                        .filter(|(_, r)| packet_hit(r)).map(|(i, _)| i).collect::<Vec<_>>();
                    assert_eq!(packet_hits, expected(&packet_hit));
                    let stream_hits = selected.stream_candidates(data, port, reverse, ips, &mut scratch)
                        .filter(|(_, r)| stream_hit(r)).map(|(i, _)| i).collect::<Vec<_>>();
                    assert_eq!(stream_hits, expected(&stream_hit));
                    if port == 80 { assert!(!packet_hits.is_empty() && !stream_hits.is_empty()); }
                }
            }
        }
    }

    #[test]
    fn decoded_content_requires_only_the_raw_prefix_in_the_packet() {
        let rules = (1..=10).map(|n| Rule::parse(&format!(
            r#"alert tcp any any -> any any (content:"field{n}="; base64_decode:bytes 4, relative; base64_data; content:"foo"; startswith; sid:{n};)"#)).unwrap());
        let compiled = Compiled::new(rules.collect());
        let selected = compiled.select(None);
        assert!(selected.index.is_some());
        for (data, expected) in [(b"field9=Zm9v", true), (b"field9=YmFy", false)] {
            let wire = crate::legacy::tcp_frame(80, 0, 1, 1, 16, data);
            let packet = Packet::decode(101, &wire, false).unwrap();
            let candidates = selected.candidates(data, &mut Vec::new()).map(|(_, r)| r.sid).collect::<Vec<_>>();
            assert_eq!(candidates, [9]);
            assert_eq!(selected.rules[8].matches(&packet, None, None), expected);
        }
    }

    #[test]
    fn size_only_rules_keep_their_payload_requirements_after_a_stream_drop() {
        let rules = group(None, &["dsize:0;", "dsize:<1024;", "dsize:<=1024;",
            "dsize:>0;", "dsize:!0;", "dsize:>=1;", "dsize:1<>2048;", "dsize:1;"]);
        assert!(rules[..3].iter().all(|r| !r.inspects_packet_payload()));
        assert!(rules[3..].iter().all(Rule::inspects_packet_payload));
    }

    #[test]
    fn packet_masks_preserve_scalar_dispatch_before_and_after_stream_inspection() {
        let signatures = group(None, &[
            r#"content:"hello";"#, r#"content:"hello"; offset:0;"#,
            r#"content:"hello"; startswith;"#, r#"content:"hello"; dsize:5;"#,
            r#"content:!"bye";"#, r#"content:"hello"; flow:no_stream;"#,
            r#"content:"hello"; flow:only_stream;"#, r#"content:"hello"; endswith;"#,
            r#"byte_test:1,=,104,0; content:"hello";"#,
            r#"byte_test:1,=,104,0; content:"other";"#, "dsize:0;", "",
        ]);
        let compiled = Compiled::new(signatures);
        let selected = compiled.select(None);
        let frames = tcp_exchange(80, &[(false, b"hello")]);
        let packet = Packet::decode(101, &frames[3], false).unwrap();
        let flow = tcp_flow(80);
        let mut scratch = Vec::new();
        for empty in [false, true] {
            let packet = Packet { payload: if empty { &[] } else { b"hello" }, ..packet };
            for stage in [PacketInspection::All, PacketInspection::Headers,
                          PacketInspection::AfterStream { ips: true },
                          PacketInspection::AfterStream { ips: false }] {
                let eligible = |rule: &Rule| match stage {
                    PacketInspection::All => true,
                    PacketInspection::Headers => !rule.inspects_packet_payload(),
                    PacketInspection::AfterStream { ips } =>
                        rule.inspection_width(!ips).is_none() || rule.also_inspects_packet(),
                };
                let scalar = selected.rules.iter().enumerate().filter(|(_, rule)|
                    eligible(rule) && rule.matches(&packet, Some((&flow, false)), None))
                    .map(|(rank, _)| rank).collect::<Vec<_>>();
                let mut hits = Vec::new();
                for (rank, rule) in selected.packet_candidates(&packet, false, stage, &mut scratch) {
                    assert!(eligible(rule));
                    if rule.matches(&packet, Some((&flow, false)), None) { hits.push(rank); }
                }
                assert_eq!(hits, scalar);
            }
        }
    }

    #[test]
    fn untracked_packets_filter_content_without_requiring_transport_ports() {
        use crate::decode::Protocol;
        let vars = std::collections::BTreeMap::from([("detect.prefilter.default".into(), "auto".into())]);
        let patterns = (0..96).map(|n| Rule::compile(&format!(
            r#"alert ip any any -> any any (content:"word{n}."; sid:{};)"#, n + 1), &vars).unwrap());
        let other = ["ttl:64;", "ttl:63;", "ip_proto:47;", r#"content:!"word5.";"#, ""]
            .iter().enumerate().map(|(n, options)| Rule::compile(
                &format!("alert ip any any -> any any ({options} sid:{};)", n + 100), &vars).unwrap());
        let rules = Compiled::new(patterns.chain(other).collect());
        let selected = rules.select(None);
        let data = crate::legacy::tcp_frame(80, 0, 1, 1, 16, b"");
        let base = Packet::decode(101, &data, false).unwrap();
        let mut scratch = Vec::new();
        for proto in [Protocol::Fragment(6), Protocol::Gre, Protocol::Other(253)] {
            for payload in [b"word5.word70.".as_slice(), b""] {
                let packet = Packet { proto, payload, ttl: 64, ports: [0; 2], header: &[], ..base };
                let expected: Vec<_> = selected.rules.iter().filter(|r| r.matches(&packet, None, None))
                    .map(|r| r.sid).collect();
                let candidates: Vec<_> = selected.untracked_candidates(&packet, &mut scratch).collect();
                assert!(candidates.len() < selected.rules.len());
                let matches: Vec<_> = candidates.iter().filter(|(_, r)| r.matches(&packet, None, None))
                    .map(|(_, r)| r.sid).collect();
                assert_eq!(matches, expected);
                assert!(matches.contains(&100) && matches.contains(&104));
            }
        }
    }

    #[test]
    fn no_prefilter_survives_a_new_generation() {
        let rules = || group(None, &[r#"content:"sample";"#; MIN_PATTERNS + 1]);
        let normal = Compiled::new(rules());
        let simple = Compiled::compile(rules(), true);
        let mut scratch = Vec::new();
        assert!(normal.select(None).index.is_some());
        assert_eq!(normal.select(None).candidates(b"other", &mut scratch).count(), 0);
        for generation in [&simple, &simple.reload(rules())] {
            let selection = generation.select(None);
            assert!(selection.index.is_none() && selection.lookup.is_none());
            assert_eq!(selection.candidates(b"other", &mut scratch).count(), generation.len());
        }
    }

    #[test]
    fn ordering_tenants_and_repeated_hits() {
        let mut opts = vec![r#"content:"abc";"#; 135];
        opts[0] = r#"content:"bc"; nocase;"#;
        opts[64] = r#"content:"ABC";"#;
        opts[129] = "dsize:3;";
        opts[132] = r#"content:"abcabcXYZ";"#;
        let mut rules = group(None, &opts);
        rules.extend(group(Some(10), &[r#"content:"xyz";"#; 12]));
        rules.extend(group(Some(20), &[""; 2]));
        let compiled = Compiled::new(rules);
        let mut scratch = Vec::new();
        let mut ranks = |tenant, data: &[u8]| compiled.select(tenant).candidates(data, &mut scratch)
            .map(|(i, _)| i).collect::<Vec<_>>();
        assert_eq!(ranks(None, b"ABC"), [0, 64, 129]);
        assert_eq!(ranks(None, b"abc"), (0..135).filter(|&i| i != 64 && i != 132).collect::<Vec<_>>());
        assert_eq!(ranks(None, b"x"), [129]);
        assert_eq!(ranks(None, b"abcabcabcabc"), (0..135).filter(|&i| i != 64 && i != 132).collect::<Vec<_>>());
        assert!(ranks(Some(10), b"abc").is_empty());
        assert_eq!(ranks(Some(10), b"xyz"), (0..12).collect::<Vec<_>>());
        assert_eq!(ranks(Some(20), b""), [0, 1]);
        assert!(ranks(Some(30), b"abc").is_empty());
        assert_eq!(compiled.select(None).overlap(false, false), 8);
    }
}
