//! Immutable TCP and UDP packet groups, in tenant-local rule order.
//! The port sweep also supplies the engine-analysis group report.
use super::{Buffer, Condition, Rule, prefilter::Index, settings::Settings};
use crate::decode::Protocol;
use std::collections::BTreeMap;
use std::sync::Arc;

mod report;
pub(crate) use report::startup;
pub(super) use report::grouping;

// Per transport and direction. If a profile asks for more groups than
// fit, merge the remaining ports. Never discard a possible match.
const MASK_BYTES: usize = 2 * 1024 * 1024;
const MAX_INTERVALS: usize = 256 * 1024;

#[derive(Clone)]
struct Mask(Vec<u64>);

impl Mask {
    fn new(rules: usize) -> Self { Self(vec![0; rules.div_ceil(64)]) }

    fn set(&mut self, rank: usize, enter: bool) {
        let bit = 1 << (rank % 64);
        if enter { self.0[rank / 64] |= bit; }
        else { self.0[rank / 64] &= !bit; }
    }

    fn union(&mut self, other: &Self) {
        for (word, bits) in self.0.iter_mut().zip(&other.0) { *word |= bits; }
    }

    fn ranks(&self) -> impl Iterator<Item = usize> + '_ {
        self.0.iter().copied().enumerate().flat_map(|(word, mut bits)| {
            std::iter::from_fn(move || {
                if bits == 0 { return None }
                let bit = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                Some(64 * word + bit)
            })
        })
    }
}

pub(super) fn direction(rule: &Rule, reverse: bool) -> bool {
    !rule.conditions.iter().any(|c| matches!(c, Condition::Reverse(d) if *d != reverse))
}

pub(super) fn buffer_direction(condition: &Condition) -> Option<bool> {
    let buffer = match condition {
        Condition::Content(c) => &c.buffer,
        Condition::Dataset(field, _) | Condition::Entropy(field, _) |
        Condition::FrameSize(field @ Buffer::Sip(_), _) => field,
        Condition::BufferSize(field, ..) => return field.direction(),
        Condition::Ldap(field) => return field.direction(),
        Condition::FtpReceived(_) => return Some(true),
        _ => return None,
    };
    use crate::{ike::Buffer as Ike, quic::Field as Quic};
    match buffer {
        Buffer::Mqtt("publish.topic" | "publish.message") => None,
        Buffer::Mqtt(_) | Buffer::Smb(_) if buffer.transaction_progress().is_some() => Some(false),
        Buffer::PgsqlQuery | Buffer::Ike(Ike::Initiator | Ike::Vendor) |
        Buffer::Quic(Quic::Sni | Quic::UserAgent | Quic::Cyu(_)) => Some(false),
        Buffer::RfbName | Buffer::Krb(_) | Buffer::Ike(Ike::Responder) => Some(true),
        Buffer::Email(_) | Buffer::Imap("request") | Buffer::Ftp("ftp.command" | "ftp.command_data") => Some(false),
        Buffer::Imap("response") | Buffer::Ftp("ftp.completion_code" | "ftp.reply") => Some(true),
        Buffer::Ldap(field) => Some(field.reverse()),
        Buffer::Sip("sip.method" | "sip.request_line" | "sip.uri") => Some(false),
        Buffer::Sip("sip.stat_code" | "sip.stat_msg" | "sip.response_line") => Some(true),
        Buffer::Ssh(crate::ssh::Buffer::Hash(server) | crate::ssh::Buffer::Algorithms(server)) => Some(*server),
        Buffer::Quic(crate::quic::Field::Ja3(server, _)) => Some(*server),
        Buffer::Quic(crate::quic::Field::Ja4) => Some(false),
        Buffer::Http(field) => field.direction(),
        Buffer::Tls(field) => field.direction(),
        Buffer::Dns(field) => field.direction(),
        _ => None,
    }
}

impl Rule {
    pub(crate) fn group_direction(&self, reverse: bool) -> bool {
        direction(self, reverse) && (self.header.paired ||
            self.conditions.iter().filter_map(|condition| match condition {
                // HTTP/1 message frames can be selected by either
                // port group. The frame itself owns the direction.
                Condition::Content(super::Content { buffer: Buffer::Http(field), .. }) |
                Condition::BufferSize(field, ..) if field.frame_name().is_some() => None,
                // A generic file selector registers both directions, even
                // when HTTP ultimately supplies a response body.
                Condition::Content(content) if content.file_instance != 0 => None,
                Condition::Content(c) if self.header.smtp && c.buffer == Buffer::FileMagic => c.side.or(Some(false)),
                Condition::CertValidity(_) => Some(true),
                _ => buffer_direction(condition),
            }).all(|d| d == reverse))
    }

    // Transaction cleanup waits for the opposite detection pass only
    // when it has a signature group. This is a group membership test,
    // before address, data and other per-packet predicates are applied.
    pub(crate) fn tcp_group(&self, server: u16, reverse: bool) -> bool {
        self.transport_inspection(Protocol::Tcp) && self.group_direction(reverse) && self.header.server_port_group(server, reverse)
    }

    pub(crate) fn udp_group(&self, server: u16, reverse: bool) -> bool {
        self.transport_inspection(Protocol::Udp) && self.group_direction(reverse) && self.header.server_port_group(server, reverse)
    }

    fn transport_inspection(&self, proto: Protocol) -> bool {
        self.header.group_protocol().is_none_or(|p| p == proto) &&
            !self.header.arp && !self.header.ether &&
            self.header.ip_protocols.as_ref().is_none_or(|set| set.contains(proto.number())) &&
            !self.once_per_direction(proto)
    }
}

// Unlike packet candidate masks, transaction cleanup needs an exact
// answer even when several small packet groups share a fallback mask.
// Most rulesets have a wildcard in each direction. Allocate 8 KiB
// only for a union of specific ports and release it on a wildcard.
#[derive(Default)]
enum Coverage {
    #[default]
    Empty,
    All,
    Ports(crate::header::PortMask),
}

impl Coverage {
    fn include(&mut self, endpoint: &crate::header::Endpoint) {
        if matches!(self, Self::All) { return }
        if endpoint.port_ranges() == [(0, u16::MAX)] {
            *self = Self::All;
            return
        }
        if matches!(self, Self::Empty) {
            *self = Self::Ports(crate::header::PortMask::new());
        }
        if let Self::Ports(ports) = self { ports.include(endpoint); }
    }

    fn include_rule(&mut self, rule: &Rule, reverse: bool) {
        let (src, dst, both) = rule.header.endpoints();
        if reverse || both { self.include(src); }
        if !reverse || both { self.include(dst); }
    }

    fn contains(&self, port: u16) -> bool {
        match self {
            Self::Empty => false,
            Self::All => true,
            Self::Ports(mask) => mask.contains(port),
        }
    }
}

// A shared MPM context can return a signature from the other transport
// only if this port group runs the same buffer search. Record that
// coverage once per tenant. Address, port and flow predicates still run
// against the original rule before an alert can be raised.
#[derive(Default)]
pub(crate) struct SharedList([Coverage; 2]);

impl SharedList {
    pub(crate) fn searches(&self, port: u16, reverse: bool) -> bool {
        self.0[usize::from(reverse)].contains(port)
    }
}

pub(super) fn share_lists(rules: &mut [Rule]) {
    #[derive(Default)]
    struct Search {
        list: SharedList,
        candidates: Vec<usize>,
    }
    let mut searches = BTreeMap::new();
    for (rank, rule) in rules.iter_mut().enumerate() {
        rule.header.shared_list = None;
        let Some(content) = super::prefilter::pattern(rule) else { continue };
        let buffer = content.buffer;
        if !matches!(buffer, Buffer::Dns(_) | Buffer::DceStub) &&
                buffer.transaction_progress().is_none() { continue }
        if !content.transforms.shareable() { continue }
        let name = super::analysis::buffer_name(rule, buffer);
        if !rule.detection.shared(&name) { continue }
        let key = (name, content.transforms.names().collect::<Vec<_>>());
        let lists = searches.entry(key).or_insert_with(|| [Search::default(), Search::default()]);
        for (search, protocol) in lists.iter_mut().zip([Protocol::Tcp, Protocol::Udp]) {
            if rule.transport_inspection(protocol) {
                for (dir, ports) in search.list.0.iter_mut().enumerate() {
                    if rule.group_direction(dir == 1) { ports.include_rule(rule, dir == 1); }
                }
            } else if !content.negative && rule.header.proto.is_some_and(|p| p != protocol) {
                // A negative test can enable a local search but its absence
                // cannot nominate a signature from another group.
                search.candidates.push(rank);
            }
        }
    }
    for Search { list, candidates } in searches.into_values().flatten() {
        if candidates.is_empty() || list.0.iter().all(|c| matches!(c, Coverage::Empty)) { continue }
        let shared = Arc::new(list);
        for rank in candidates { rules[rank].header.shared_list = Some(shared.clone()); }
    }
}

// Application policy rules participate in TCP group selection even
// though the firewall evaluates them separately from detection rules.
#[derive(Default)]
pub(crate) struct FirewallStreams([Coverage; 2]);

impl FirewallStreams {
    pub(crate) fn add(&mut self, rule: &Rule, dir: usize) {
        if rule.header.stream == Some(false) || !rule.transport_inspection(Protocol::Tcp) ||
                !rule.group_direction(dir != 0) { return }
        if !rule.frame_rule && rule.conditions.iter().any(super::payload::payload) {
            self.0[dir].include_rule(rule, dir != 0);
        }
    }

    pub(crate) fn enabled(&self, port: u16) -> [bool; 2] {
        self.0.each_ref().map(|side| side.contains(port))
    }
}

#[test]
fn policy_streams_use_the_hook_direction_and_server_ports() {
    let mut raw = FirewallStreams::default();
    for text in [
        r#"alert http any any -> any any (http.uri; content:"/"; sid:1;)"#,
        r#"alert udp any any -> any any (content:"a"; sid:2;)"#,
        r#"alert tcp any any -> any any (flow:no_stream; content:"a"; sid:3;)"#,
    ] {
        raw.add(&Rule::parse(text).unwrap(), 0);
    }
    assert_eq!(raw.enabled(80), [false, false]);
    let request = Rule::parse(r#"alert tcp any any -> any [80,443] (content:"a"; sid:4;)"#).unwrap();
    let response = Rule::parse(r#"alert tcp any 80 -> any any (content:"b"; sid:5;)"#).unwrap();
    raw.add(&request, 0);
    raw.add(&response, 1);
    assert_eq!(raw.enabled(80), [true, true]);
    assert_eq!(raw.enabled(443), [true, false]);
    assert_eq!(raw.enabled(81), [false, false]);
}

#[derive(Default)]
pub(super) struct TransportGroups {
    tcp: [Coverage; 2],
    udp: [Coverage; 2],
    stream: [[Coverage; 2]; 2],
}

impl TransportGroups {
    pub(super) fn add(&mut self, rule: &Rule, stream: [bool; 2]) {
        let tcp = rule.transport_inspection(Protocol::Tcp);
        let udp = rule.transport_inspection(Protocol::Udp);
        if !tcp && !udp { return }
        for (dir, reverse) in [false, true].into_iter().enumerate() {
            if !rule.group_direction(reverse) { continue }
            let include = |ports: &mut Coverage| ports.include_rule(rule, reverse);
            if udp { include(&mut self.udp[dir]); }
            if !tcp { continue }
            include(&mut self.tcp[dir]);
            for (enabled, group) in stream.into_iter().zip(&mut self.stream[dir]) {
                if enabled { include(group); }
            }
        }
    }

    pub(super) fn tcp(&self, server: u16, reverse: bool) -> bool {
        self.tcp[usize::from(reverse)].contains(server)
    }

    pub(super) fn udp(&self, server: u16, reverse: bool) -> bool {
        self.udp[usize::from(reverse)].contains(server)
    }

    pub(super) fn raw(&self, server: u16, reverse: bool, ips: bool) -> bool {
        self.stream[usize::from(reverse)][usize::from(ips)].contains(server)
    }
}

#[test]
fn datagram_groups_track_server_ports_and_both_directions() {
    let mut groups = TransportGroups::default();
    let rules = [
        "udp any any -> any 389 (flow:to_server; dsize:>0; sid:1;)",
        "udp any 3268 -> any any (flow:to_client; dsize:>0; sid:2;)",
        "tcp any any -> any any (dsize:>0; sid:3;)",
    ].map(|s| Rule::parse(&format!("alert {s}")).unwrap());
    for rule in &rules { groups.add(rule, [false; 2]); }
    for (server, expected) in [(389, [true, false]), (3268, [false, true]), (53, [false; 2])] {
        for (i, reverse) in [false, true].into_iter().enumerate() {
            assert_eq!(groups.udp(server, reverse), expected[i]);
            assert_eq!(rules.iter().any(|rule| rule.udp_group(server, reverse)), expected[i]);
            assert!(groups.tcp(server, reverse));
        }
    }
}

#[test]
fn response_group_uses_server_port_and_rule_direction() {
    for (header, predicates, present) in [
        ("tcp any any -> any any", "dsize:>0;", true),
        ("tcp any any -> any 80", "dsize:>0;", true),
        ("tcp any 80 -> any any", "dsize:>0;", false),
        ("tcp any any -> any any", "flow:to_server; dsize:>0;", false),
        ("udp any any -> any any", "dsize:>0;", false),
        ("udp any any -> any any", "ja3s.string; content:\",\";", false),
        ("tcp any any -> any any", "ja3s.string; content:\",\";", true),
        ("ip any any -> any any", "ja3s.string; content:\",\";", true),
        ("http any any -> any any", "http.uri; content:\"a\";", false),
        ("http any any -> any any", "http.stat_code; content:\"200\";", true),
        ("ip any any -> any any", "", false),
        ("ip any any -> any any", "dsize:>0;", true),
    ] {
        let rule = Rule::parse(&format!("alert {header} ({predicates} sid:1;)"));
        if !cfg!(feature = "ja3") && predicates.starts_with("ja3s.") {
            assert!(rule.is_err());
        } else {
            assert_eq!(rule.unwrap().tcp_group(445, true), present, "{header} {predicates}");
        }
    }
}

#[derive(Default)]
struct Changes {
    update: Vec<(usize, bool)>,
    score: u8,
    count: usize,
    separate: bool,
}

struct Range {
    start: u16,
    end: u16,
    score: u8,
    members: Mask,
}

struct Ports {
    // Ranges are in lookup order. The last entry always ends at 65535.
    routes: Vec<(u16, usize)>,
    groups: Vec<Range>,
    fallback: Mask,
    // A port group can have a private packet search, stream search or
    // both. Both may reuse the same index with their respective scopes.
    packet_local: bool,
    stream_local: bool,
    contexts: Vec<Option<Index>>,
}

impl Ports {
    fn build(rules: &[Rule], proto: Protocol, reverse: bool, settings: &Settings)
            -> Option<Self> {
        let priority = &settings.priority[usize::from(proto == Protocol::Udp)];
        let mut events = BTreeMap::<u32, Changes>::new();
        let mut fallback = Mask::new(rules.len());
        let mut intervals = 0;
        for (rank, rule) in rules.iter().enumerate() {
            // Such tests can inspect another tuple or run outside the
            // ordinary packet header matcher. Keep them in every mask.
            if rule.header.both || rule.header.paired || rule.header.ether ||
                    rule.header.arp || rule.script.is_some() || rule.app_protocol() ||
                    !matches!(rule.header.group_protocol(), Some(Protocol::Tcp | Protocol::Udp)) {
                fallback.set(rank, true);
                continue;
            }
            if rule.header.group_protocol() != Some(proto) || !direction(rule, reverse) { continue }
            for (start, end) in rule.header.intervals(reverse) {
                intervals += 1;
                if intervals > MAX_INTERVALS { return None }
                Self::interval(&mut events, priority, rank, start, end);
            }
        }
        if intervals == 0 && fallback.ranks().count() == rules.len() { return None }

        let mut groups = Self::sweep(events, fallback, settings.groups[usize::from(reverse)], true);
        let tcp = proto == Protocol::Tcp;
        groups.packet_local = !settings.shared(if tcp { "tcp-packet" } else { "udp-packet" });
        groups.stream_local = tcp && !settings.shared("tcp-stream");
        if groups.packet_local || groups.stream_local {
            groups.contexts = groups.groups.iter().map(|g| &g.members).chain([&groups.fallback])
                .map(|mask| Index::group(rules, &mask.0)).collect();
        }
        Some(groups)
    }

    fn interval(events: &mut BTreeMap<u32, Changes>, priority: &std::collections::BTreeSet<u16>,
                rank: usize, start: u16, end: u16) {
        let changes = events.entry(start.into()).or_default();
        if start == end && priority.contains(&start) { changes.score = 111; }
        changes.update.push((rank, true));
        events.entry(u32::from(end) + 1).or_default().update.push((rank, false));
    }

    fn sweep(mut events: BTreeMap<u32, Changes>, fallback: Mask, requested: usize, packet: bool) -> Self {
        // First rank the spans without copying a rule mask at each edge.
        events.entry(0).or_default();
        events.entry(65536).or_default();
        let mut count = 0;
        let mut order = Vec::new();
        for (&port, changes) in &mut events {
            for &(_, enter) in &changes.update {
                if enter { count += 1; } else { count -= 1; }
            }
            changes.count = count;
            if count != 0 { order.push((std::cmp::Reverse((changes.score, count)), port)); }
        }
        let mut limit = if requested == 0 { order.len() } else { requested };
        if packet {
            let bytes = size_of::<Range>() + size_of_val(fallback.0.as_slice());
            limit = limit.min((MASK_BYTES / bytes).saturating_sub(2));
        }
        if limit < order.len() { order.sort_unstable(); }
        for &(_, port) in &order[..limit.min(order.len())] {
            events.get_mut(&port).unwrap().separate = true;
        }

        // Only dedicated groups need a copy. For a run of merged
        // spans, add newly entered rules to the union incrementally.
        let mut groups = Vec::with_capacity(limit.min(order.len()) + 1);
        let mut routes = Vec::with_capacity(events.len() - 1);
        let mut merged = None;
        let mut extending = false;
        let mut active = fallback.clone();
        let mut events = events.into_iter().peekable();
        while let Some((start, changes)) = events.next() {
            let Some(&(next, _)) = events.peek() else { break };
            let end = (next - 1) as u16;
            for &(rank, enter) in &changes.update { active.set(rank, enter); }
            let index = if changes.count == 0 {
                usize::MAX
            } else if changes.separate {
                groups.push(Range { start: start as u16, end, members: active.clone(),
                    score: changes.score });
                groups.len() - 1
            } else {
                let index = *merged.get_or_insert_with(|| {
                    groups.push(Range { start: 0, end: u16::MAX, score: 0, members: fallback.clone() });
                    groups.len() - 1
                });
                groups[index].score = groups[index].score.max(changes.score);
                let union = &mut groups[index].members;
                if extending {
                    for &(rank, enter) in &changes.update {
                        if enter { union.set(rank, true); }
                    }
                } else {
                    union.union(&active);
                }
                index
            };
            extending = Some(index) == merged;
            routes.push((end, index));
        }
        Self { routes, groups, fallback, contexts: Vec::new(), packet_local: false, stream_local: false }
    }

    fn lookup(&self, port: u16, local: bool) -> (&[u64], Option<&Index>) {
        let i = self.routes.partition_point(|&(end, _)| end < port);
        let route = self.routes[i].1.min(self.groups.len());
        let mask = self.groups.get(route).map_or(&self.fallback, |g| &g.members);
        let index = if local { self.contexts.get(route).and_then(Option::as_ref) } else { None };
        (&mask.0, index)
    }

    #[cfg(test)]
    fn find(&self, port: u16) -> &[u64] { self.lookup(port, false).0 }
}

pub(super) struct Groups([[Option<Ports>; 2]; 2]);

// The packet masks admit every application rule. For frame literals,
// sweep only the rules on this buffer and retain the same range limits.
pub(super) struct Contexts<T> {
    routes: Vec<(u16, usize)>,
    entries: Vec<T>,
}

impl<T> Contexts<T> {
    pub(super) fn frames(rules: &[Rule], ranks: &[usize], udp: bool, reverse: bool,
            mut compile: impl FnMut(&[u64]) -> T) -> Option<Self> {
        let proto = if udp { Protocol::Udp } else { Protocol::Tcp };
        let settings = &rules[0].detection;
        let mut events = BTreeMap::new();
        let mut fallback = Mask::new(ranks.len());
        let mut intervals = 0;
        for (slot, &rank) in ranks.iter().enumerate() {
            let rule = &rules[rank];
            if rule.header.group_protocol().is_some_and(|p| p != proto) || !direction(rule, reverse) {
                continue
            }
            if rule.header.both || rule.header.paired {
                fallback.set(slot, true);
                continue
            }
            for (start, end) in rule.header.intervals(reverse) {
                intervals += 1;
                if intervals > MAX_INTERVALS { return None }
                Ports::interval(&mut events, &settings.priority[usize::from(udp)], slot, start, end);
            }
        }
        if intervals == 0 && fallback.ranks().next().is_none() { return None }
        let ports = Ports::sweep(events, fallback, settings.groups[usize::from(reverse)], true);
        let entries = ports.groups.iter().map(|g| &g.members).chain([&ports.fallback])
            .map(|members| compile(&members.0)).collect();
        Some(Self { routes: ports.routes, entries })
    }

    pub(super) fn get(&self, server: u16) -> &T {
        let i = self.routes.partition_point(|&(end, _)| end < server);
        &self.entries[self.routes[i].1.min(self.entries.len() - 1)]
    }
}

impl Groups {
    pub(super) fn build(rules: &[Rule]) -> Self {
        let settings = &rules[0].detection;
        Self([Protocol::Tcp, Protocol::Udp].map(|proto| [false, true].map(|reverse|
            Ports::build(rules, proto, reverse, settings))))
    }

    // A shared matcher sees all ports in this TCP direction. Use the
    // actual groups so merged ranges and bidirectional exceptions agree.
    pub(super) fn tcp_union(&self, reverse: bool) -> Option<Vec<u64>> {
        let ports = self.0[0][usize::from(reverse)].as_ref()?;
        let mut all = ports.fallback.clone();
        for group in &ports.groups { all.union(&group.members); }
        Some(all.0)
    }

    pub(super) fn stream(&self, server: u16, reverse: bool) -> Option<(&[u64], Option<&Index>)> {
        let group = self.0[0][usize::from(reverse)].as_ref()?;
        Some(group.lookup(server, group.stream_local))
    }

    pub(super) fn packet(&self, proto: Protocol, reverse: bool, ports: [u16; 2])
            -> Option<(&[u64], Option<&Index>)> {
        let transport = match proto {
            Protocol::Tcp => 0,
            Protocol::Udp => 1,
            _ => return None,
        };
        let group = self.0[transport][usize::from(reverse)].as_ref()?;
        Some(group.lookup(ports[usize::from(!reverse)], group.packet_local))
    }
}

#[cfg(test)]
mod tests;
