//! Retain disjoint ranges of incomplete datagrams under the receiving host policy.
use crate::decode::{fragment_layer, word, Context, Packet, Protocol};
use std::net::{Ipv4Addr, Ipv6Addr};
use chrono::{DateTime, TimeDelta, Utc};
use std::collections::{BTreeMap, BTreeSet};
use crate::flow::ParserPolicy;

mod trackers;
mod timeouts;
pub(crate) use timeouts::Timeouts;

type Result<T> = std::result::Result<T, &'static str>;

#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
struct Key {
    context: Context,
    addresses: [u8; 32],
    v6: bool,
    id: u32,
    proto: u8,
}

#[derive(Clone, Copy)]
pub struct Piece<'a> {
    link: u32,
    header: &'a [u8],
    key: Key,
    prefix: &'a [u8],
    payload: &'a [u8],
    offset: usize,
    more: bool,
    ip_start: usize,
    next_field: usize,
}

impl<'a> Piece<'a> {
    pub fn on_device(mut self, device: u16) -> Self {
        self.key.context.device = device;
        self
    }

    // A configured tunnel ID separates fragment trackers. The capture
    // endpoints and recursion level are properties of the current packet.
    pub fn on_tunnel(mut self, id: Option<u32>) -> Self {
        self.key.context.tunnel_id = id;
        self
    }

    fn next_header(&self) -> u8 {
        if self.key.v6 { self.header[self.header.len() - 8] } else { self.key.proto }
    }

    pub(crate) fn ip_tunnel(&self) -> bool { matches!(self.next_header(), 4 | 41) }

    pub fn packet(&self, ignore_checksum: bool) -> Packet<'a> {
        let h = self.header;
        let (src, dst, ttl, next, options) = if self.key.v6 {
            (Ipv6Addr::from(<[u8; 16]>::try_from(&h[8..24]).unwrap()).into(),
             Ipv6Addr::from(<[u8; 16]>::try_from(&h[24..40]).unwrap()).into(), h[7], 44, &[][..])
        } else {
            (Ipv4Addr::from(<[u8; 4]>::try_from(&h[12..16]).unwrap()).into(),
             Ipv4Addr::from(<[u8; 4]>::try_from(&h[16..20]).unwrap()).into(), h[8], h[9], &h[20..])
        };
        Packet { context: self.key.context, src, dst, proto: Protocol::Fragment(next),
            ports: [0; 2], ttl, sctp: None, ignore_checksum: ignore_checksum && self.key.context.tunnel.is_none(),
            ip_header: h, options, header: &[], payload: &[] }
    }

    pub fn parse(link: u32, frame: &'a [u8]) -> Result<Self> {
        let (mut context, kind, ip, frame) = fragment_layer(link, frame)?;
        // Fragment sizes can differ within a datagram.
        if let Some(gre) = &mut context.gre { gre.size = 0; }
        let link = context.gre.map_or(link, |g| g.link);
        let ip_start = frame.len() - ip.len();
        let mut addresses = [0; 32];
        let bad = "defrag.invalid";
        match kind {
            0x0800 => {
                let h = ip.get(..20).ok_or(bad)?;
                let len = usize::from(h[0] & 15) * 4;
                if len < 20 { return Err(bad) }
                let bits = word(&h[6..]);
                addresses[..8].copy_from_slice(&h[12..20]);
                Ok(Self {
                    link, header: ip.get(..len).ok_or(bad)?,
                    key: Key { context, addresses, v6: false, id: word(&h[4..]).into(), proto: h[9] },
                    prefix: frame.get(..ip_start + len).ok_or(bad)?,
                    payload: ip.get(len..usize::from(word(&h[2..]))).ok_or(bad)?,
                    offset: usize::from(bits & 0x1fff) * 8,
                    more: bits & 0x2000 != 0, ip_start, next_field: 9,
                })
            }
            0x86dd => {
                let h = ip.get(..40).ok_or(bad)?;
                addresses.copy_from_slice(&h[8..40]);
                let mut field = 6;
                let mut pos = 40;
                while ip[field] != 44 {
                    let ext = ip.get(pos..pos + 8).ok_or(bad)?;
                    let len = match ip[field] {
                        0 | 43 | 60 => (usize::from(ext[1]) + 1) * 8,
                        51 => (usize::from(ext[1]) + 2) * 4,
                        _ => return Err(bad),
                    };
                    field = pos;
                    pos += len;
                }
                let frag = ip.get(pos..pos + 8).ok_or(bad)?;
                let bits = word(&frag[2..]);
                Ok(Self {
                    link, header: &ip[..pos + 8],
                    key: Key { context, addresses, v6: true,
                        // IPv6 tracks the Fragment extension itself. The
                        // offset-zero header supplies the next protocol.
                        id: u32::from_be_bytes(frag[4..8].try_into().unwrap()), proto: 44 },
                    prefix: &frame[..ip_start + pos],
                    payload: ip.get(pos + 8..40 + usize::from(word(&h[4..]))).ok_or(bad)?,
                    offset: usize::from(bits & 0xfff8), more: bits & 1 != 0,
                    ip_start, next_field: field,
                })
            }
            _ => Err(bad),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum Policy {
    #[default]
    Bsd,
    BsdRight,
    Linux,
    Windows,
    Solaris,
    First,
    #[cfg(test)]
    Last,
}

impl Policy {
    fn replace(self, offset: usize, end: usize, old: &Part) -> bool {
        match self {
            Self::Bsd => offset < old.offset,
            Self::BsdRight => offset >= old.offset,
            Self::Linux => offset <= old.offset,
            Self::Windows => offset < old.offset && end > old.end,
            Self::Solaris => offset < old.offset && end >= old.end,
            Self::First => false,
            #[cfg(test)]
            Self::Last => true,
        }
    }
}

struct Part {
    // Keep the original bounds even after a split. Policy decisions
    // depend on the fragment as received, not just its retained slice.
    offset: usize,
    end: usize,
    bytes: Vec<u8>,
}

#[derive(Default)]
struct Datagram {
    policy: Policy,
    timeout: TimeDelta,
    link: u32,
    prefix: Vec<u8>,
    ip_start: usize,
    parts: BTreeMap<usize, Part>,
    received: usize,
    end: Option<usize>,
}

impl Datagram {
    fn add(&mut self, p: Piece) -> Result<bool> {
        let end = p.offset + p.payload.len();
        if end + if p.key.v6 { 0 } else { 20 } > 65535 {
            return Err(if p.key.v6 { "ipv6.frag_pkt_too_large" } else { "ipv4.frag_pkt_too_large" });
        }
        if p.payload.is_empty() || (p.more && !p.payload.len().is_multiple_of(8)) {
            return Err("defrag.invalid");
        }
        if self.end.is_some_and(|len| end > len || (!p.more && end != len)) {
            // An inconsistent final length cannot extend an existing
            // datagram. Report a repeated range on the arriving packet.
            if self.parts.range(..end).next_back().is_some_and(|(key, part)| key + part.bytes.len() > p.offset) {
                return Ok(true)
            }
            return Err("defrag.invalid");
        }
        // A fragment completely trimmed by a preceding range never
        // enters the queue. Its MF flag cannot terminate the datagram.
        if !p.more && self.parts.range(..=p.offset).next_back().is_some_and(|(key, old)|
                *key + old.bytes.len() >= end && !self.policy.replace(p.offset, end, old)) {
            return Ok(true)
        }
        let overlap = self.insert(p.offset, p.payload);
        if !p.more { self.end = Some(end); }
        if p.offset == 0 && self.prefix.is_empty() {
            self.link = p.link;
            self.prefix = p.prefix.to_vec();
            self.ip_start = p.ip_start;
            self.prefix[p.ip_start + p.next_field] = p.next_header();
        }
        Ok(overlap)
    }

    fn keep(&mut self, offset: usize, end: usize, start: usize, data: &[u8]) {
        if data.is_empty() { return }
        self.received += data.len();
        self.parts.insert(start, Part { offset, end, bytes: data.to_vec() });
    }

    // Each pass resolves one existing range. Preserve both tails when a
    // higher-priority fragment lands in the middle of an older fragment.
    fn insert(&mut self, offset: usize, data: &[u8]) -> bool {
        let end = offset + data.len();
        let mut start = offset;
        let mut scan = self.parts.range(..offset).next_back()
            .filter(|(key, p)| **key + p.bytes.len() > offset).map_or(offset, |(&key, _)| key);
        let mut overlap = false;
        let mut resolved = false;
        while scan < end {
            let Some((&key, old)) = self.parts.range(scan..end).next() else { break };
            overlap = true;
            scan = key + old.bytes.len();
            // BSD stores an incoming range trimmed by its predecessor
            // at the advanced offset. It follows an older equal-offset
            // range whose left edge was clipped after insertion.
            let clipped_tie = self.policy == Policy::Bsd && start > offset && old.offset == offset;
            let replace = !resolved && (clipped_tie || self.policy.replace(offset, end, old));
            // Linux can trim the incoming left edge before displacing
            // one following range. Windows and Solaris stop at the
            // first overlap. Later ranges retain their copy order.
            resolved |= match self.policy {
                Policy::Linux => offset <= old.offset || end <= old.end,
                Policy::Windows | Policy::Solaris => true,
                _ => false,
            };
            if replace {
                let old = self.parts.remove(&key).unwrap();
                self.received -= old.bytes.len();
                if key < offset { self.keep(old.offset, old.end, key, &old.bytes[..offset - key]); }
                if scan > end { self.keep(old.offset, old.end, end, &old.bytes[end - key..]); }
            } else {
                if start < key {
                    self.keep(offset, end, start, &data[start - offset..key - offset]);
                }
                start = scan;
            }
        }
        if start < end { self.keep(offset, end, start, &data[start - offset..]); }
        overlap
    }

    fn finish(self, v6: bool) -> Result<Vec<u8>> {
        let mut frame = self.prefix;
        let h = &mut frame[self.ip_start..];
        // A queued range can start beyond the final (MF=0) fragment.
        // Validate coverage across the queue, but copy only to the end
        // of the declared payload.
        let end = self.end.unwrap_or(self.received);
        let len = h.len() + end - if v6 { 40 } else { 0 };
        let len = u16::try_from(len).map_err(|_| "defrag.too_large")?.to_be_bytes();
        if v6 {
            h[4..6].copy_from_slice(&len);
        } else {
            // Defrag adjusts the fields changed on the first fragment.
            // Preserve any original checksum error, including offload
            // captures. FixChecksum operates on the native header words.
            let old = u16::from_ne_bytes([h[2], h[3]])
                .wrapping_add(u16::from_ne_bytes([h[6], h[7]]));
            let sum = u32::from(u16::from_ne_bytes([h[10], h[11]])) + u32::from(old);
            let delta = sum.wrapping_sub(u32::from(u16::from_ne_bytes(len)));
            let checksum = (delta >> 16) + (delta & 0xffff);
            h[2..4].copy_from_slice(&len);
            h[6..8].fill(0);
            h[10..12].copy_from_slice(&(checksum as u16).to_ne_bytes());
        }
        frame.reserve(end);
        for (start, part) in self.parts {
            if start >= end { break }
            frame.extend_from_slice(&part.bytes[..part.bytes.len().min(end - start)]);
        }
        Ok(frame)
    }

}

pub struct Outcome {
    pub complete: Option<(Vec<u8>, Context, u32)>,
    pub overlap: Option<&'static str>,
    pub blocked: bool,
}

#[derive(Clone)]
pub struct Settings {
    pub(crate) timeouts: Option<std::sync::Arc<Timeouts>>,
    rows: u32,
    capacity: usize,
    initial: usize,
    memcap: usize,
    seed: u32,
    max_frags: usize,
    timeout: TimeDelta,
    policy: crate::flow::PacketPolicy,
    ips: bool,
}

impl Settings {
    pub(crate) fn limit(&self) -> usize { self.memcap }
    #[cfg(unix)]
    pub(crate) fn reserved(&self) -> usize { self.initial }

    pub fn load(config: &BTreeMap<String, String>) -> anyhow::Result<Self> {
        use trackers::{ROW, TRACKER};
        let get = |name| config.get(&format!("defrag.{name}")).map(String::as_str);
        let integer = |name| get(name).and_then(crate::config::integer);
        let number = |name, default| get(name).and_then(|s| s.parse::<u32>().ok()).unwrap_or(default);
        let memcap = get("memcap").map_or(Ok(16 << 20), crate::flow::byte_size)?;
        let rows = number("hash-size", 4096);
        let buckets = (rows as usize).checked_mul(ROW)
            .ok_or_else(|| anyhow::anyhow!("defrag.hash-size overflow"))?;
        anyhow::ensure!(buckets <= memcap, "max defrag memcap is smaller than projected hash size");
        let capacity = (memcap - buckets) / TRACKER;
        let reserve = if get("prealloc").and_then(crate::config::boolean) == Some(true) {
            number("trackers", 1000) as usize
        } else { 0 };
        anyhow::ensure!(reserve <= capacity, "preallocating defrag trackers failed: max defrag memcap reached");
        let initial = buckets + reserve * TRACKER;
        let max_frags = integer("max-frags").and_then(|n| u32::try_from(n).ok())
            .filter(|&n| n != 0).unwrap_or(65535) as usize;
        let timeout = integer("timeout").unwrap_or(60);
        anyhow::ensure!((1..=86400).contains(&timeout), "defrag.timeout must be between 1 and 86400 seconds");
        let policy = crate::flow::PacketPolicy::load(config, "defrag.memcap-policy")?;
        Ok(Self { timeouts: None, rows, capacity, initial, memcap, seed: 0, max_frags, timeout: TimeDelta::seconds(timeout),
            policy, ips: false })
    }

    pub(crate) fn initialize(&mut self, ips: bool, random: bool) {
        use std::hash::{BuildHasher, RandomState};
        self.ips = ips;
        if random { self.seed = RandomState::new().hash_one("defrag") as u32; }
    }

    pub(crate) fn action(&self) -> ParserPolicy {
        self.policy.action(self.ips)
    }

    pub(crate) fn report_hosts(&self, log: &mut Vec<String>) {
        if let Some(timeouts) = &self.timeouts { log.extend_from_slice(&timeouts.messages); }
    }

    pub(crate) fn report(&self, log: &mut Vec<String>, preallocate: bool) {
        use trackers::{ROW, TRACKER};
        let buckets = self.rows as usize * ROW;
        log.push(format!("Config: defrag-hash: allocated {buckets} bytes of memory for the defrag hash... {} buckets of size {ROW}", self.rows));
        if preallocate {
            let count = (self.initial - buckets) / TRACKER;
            log.push(format!("Config: defrag-hash: preallocated {count} defrag trackers of size {TRACKER}"));
        }
        log.push(format!("Config: defrag-hash: defrag memory usage: {} bytes, maximum: {}", self.initial, self.memcap));
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Counters {
    pub memuse: usize,
    pub soft_reuse: u64,
    pub hard_reuse: u64,
    pub manager_timeouts: u64,
    pub policy: Option<ParserPolicy>,
    pub policy_hits: u64,
    pub drops: u64,
    pub timeouts: u64,
    pub max_frags: u64,
    pub max_trackers: u64,
}

impl Counters {
    pub fn merge(&mut self, other: &Self) {
        self.memuse = self.memuse.max(other.memuse);
        self.soft_reuse += other.soft_reuse;
        self.hard_reuse += other.hard_reuse;
        self.manager_timeouts += other.manager_timeouts;
        self.policy = self.policy.or(other.policy);
        self.policy_hits += other.policy_hits;
        self.drops += other.drops;
        self.timeouts += other.timeouts;
        self.max_frags += other.max_frags;
        self.max_trackers += other.max_trackers;
    }
}

pub struct Fragments {
    memory: Option<crate::memory::Pool>,
    settings: Settings,
    hosts: crate::stream::Policies,
    pieces: usize,
    pub counters: Counters,
    pending: BTreeMap<Key, (DateTime<Utc>, Datagram)>,
    deadlines: BTreeSet<(DateTime<Utc>, Key)>,
    trackers: trackers::Trackers,
    next_sweep: std::time::Instant,
    replay_sample: Option<(i64, usize)>,
}

impl Fragments {
    pub fn new(settings: Settings) -> Self {
        let action = settings.action();
        let counters = Counters { memuse: settings.initial,
            policy: (action != ParserPolicy::Ignore).then_some(action), ..Counters::default() };
        Self { memory: None, settings, hosts: Default::default(), pending: Default::default(), deadlines: Default::default(),
            pieces: 0, trackers: Default::default(), counters,
            replay_sample: None, next_sweep: std::time::Instant::now() + std::time::Duration::from_secs(1) }
    }

    pub(crate) fn with_memory(mut self, pool: &crate::memory::Pool) -> Self {
        pool.observe(self.settings.initial);
        self.memory = Some(pool.clone());
        self
    }

    pub fn with_policies(mut self, hosts: crate::stream::Policies) -> Self {
        self.hosts = hosts;
        self
    }

    fn remove(&mut self, key: Key) -> Option<Datagram> {
        let (deadline, datagram) = self.pending.remove(&key)?;
        self.deadlines.remove(&(deadline, key));
        self.pieces -= datagram.parts.len();
        Some(datagram)
    }

    pub fn push(&mut self, piece: Piece, time: DateTime<Utc>) -> Result<Outcome> {
        let key = piece.key;
        if !self.reserve_tracker(key, time) {
            self.counters.max_trackers += 1;
            let action = self.settings.action();
            if action != ParserPolicy::Ignore { self.counters.policy_hits += 1; }
            let blocked = self.settings.ips && matches!(action,
                ParserPolicy::DropPacket | ParserPolicy::DropFlow | ParserPolicy::Reject | ParserPolicy::RejectBoth);
            if blocked { self.counters.drops += 1; }
            return Ok(Outcome { complete: None, overlap: None, blocked })
        }
        let result = self.insert(piece, time);
        if !self.pending.contains_key(&key) { self.complete_tracker(key); }
        result
    }

    fn insert(&mut self, piece: Piece, time: DateTime<Utc>) -> Result<Outcome> {
        let key = piece.key;
        let mut datagram = self.remove(key).unwrap_or_else(|| {
            let dst = piece.packet(false).dst;
            let timeout = self.settings.timeouts.as_ref().and_then(|t| t.lookup(dst))
                .unwrap_or(self.settings.timeout);
            Datagram { policy: self.hosts.fragments(dst), timeout, ..Datagram::default() }
        });
        let overlap = datagram.add(piece)?.then_some(if key.v6 { "ipv6.frag_overlap" } else { "ipv4.frag_overlap" });
        if self.pieces + datagram.parts.len() > self.settings.max_frags {
            self.counters.max_frags += 1;
            return Err(if key.v6 { "ipv6.frag_ignored" } else { "ipv4.frag_ignored" });
        }
        if datagram.end.is_some_and(|end| end <= datagram.received) &&
                datagram.parts.last_key_value().is_some_and(|(start, part)|
                    start + part.bytes.len() == datagram.received) {
            let link = datagram.link;
            return datagram.finish(key.v6).map(|bytes| {
                let mut context = key.context;
                if let Some(gre) = &mut context.gre { gre.size = bytes.len(); }
                Outcome { complete: Some((bytes, context, link)), overlap, blocked: false }
            }).map_err(|_| if key.v6 {
                "ipv6.frag_pkt_too_large"
            } else { "ipv4.frag_pkt_too_large" });
        }
        self.pieces += datagram.parts.len();
        // Defrag stores a whole-second expiry relative to the latest fragment.
        let deadline = DateTime::from_timestamp(time.timestamp() + datagram.timeout.num_seconds(), 0)
            .unwrap_or(DateTime::<Utc>::MAX_UTC);
        self.deadlines.insert((deadline, key));
        self.pending.insert(key, (deadline, datagram));
        Ok(Outcome { complete: None, overlap, blocked: false })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configured_limits_and_capture_time_release_storage() {
        let mut config = BTreeMap::from([("defrag.timeout".into(), "0".into())]);
        assert!(Settings::load(&config).is_err());
        config.insert("defrag.timeout".into(), "2".into());
        config.insert("defrag.max-frags".into(), "1".into());
        let mut fragments = Fragments::new(Settings::load(&config).unwrap());
        let first = [0x45,0,0,28,0,1,32,0,64,17,0,0,127,0,0,1,127,0,0,2,1,2,3,4,5,6,7,8];
        let mut second = first;
        second[5] = 2;
        let now = DateTime::<Utc>::UNIX_EPOCH;
        assert!(fragments.push(Piece::parse(228, &first).unwrap(), now).unwrap().complete.is_none());
        assert!(matches!(fragments.push(Piece::parse(228, &second).unwrap(), now), Err("ipv4.frag_ignored")));
        assert_eq!(fragments.counters.max_frags, 1);
        let later = now + TimeDelta::seconds(3);
        fragments.sweep(later);
        // The first tracker aged out and the second was retired on error.
        assert_eq!(fragments.counters.manager_timeouts, 2);
        fragments.push(Piece::parse(228, &second).unwrap(), later).unwrap();
        assert_eq!(fragments.pieces, 1);
        assert_eq!(fragments.counters.timeouts, 0);
        config.insert("defrag.memcap".into(), "1 B".into());
        assert!(Settings::load(&config).is_err());
        config.insert("defrag.memcap".into(), "1".into());
        assert!(Settings::load(&config).is_err());
        config.insert("defrag.hash-size".into(), "1".into());
        config.insert("defrag.memcap".into(), trackers::ROW.to_string());
        let mut settings = Settings::load(&config).unwrap();
        settings.initialize(true, false);
        let mut fragments = Fragments::new(settings);
        assert!(fragments.push(Piece::parse(228, &first).unwrap(), now).unwrap().blocked);
        assert_eq!(fragments.pieces, 0);
        assert_eq!(fragments.counters.max_trackers, 1);
    }

    #[test]
    fn offline_sweeps_wait_for_a_batch_and_an_advancing_capture_second() {
        let config = BTreeMap::from([("defrag.timeout".into(), "2".into())]);
        let mut fragments = Fragments::new(Settings::load(&config).unwrap());
        let piece = [0x45,0,0,28,0,1,32,0,64,17,0,0,127,0,0,1,127,0,0,2,1,2,3,4,5,6,7,8];
        let start = DateTime::from_timestamp(10, 0).unwrap();
        assert!(!fragments.replay_due(8, 8));
        fragments.push(Piece::parse(228, &piece).unwrap(), start).unwrap();
        assert!(!fragments.replay_due(0, 8));
        assert!(!fragments.replay_due(7, 8));
        assert!(fragments.replay_due(8, 8));
        assert!(fragments.replay_due(512, 1024));
        fragments.replay_tick(start + TimeDelta::seconds(1));
        assert_eq!(fragments.pieces, 1);
        fragments.replay_tick(start + TimeDelta::seconds(2));
        assert_eq!(fragments.pieces, 0);
        assert_eq!(fragments.counters.manager_timeouts, 1);
        assert!(!fragments.replay_due(16, 8));
        let sampled = fragments.counters.memuse;
        for id in [1, 2] {
            let mut next = piece;
            next[5] = id;
            fragments.push(Piece::parse(228, &next).unwrap(), start + TimeDelta::seconds(2)).unwrap();
        }
        assert!(fragments.counters.memuse > sampled);
        fragments.finish_replay(start + TimeDelta::seconds(2));
        assert_eq!(fragments.counters.memuse, sampled);
        assert_eq!(fragments.pieces, 2);
    }

    #[test]
    fn bsd_keeps_the_first_equal_offset() {
        let mut datagram = Datagram::default();
        assert!(!datagram.insert(4, b"aaaa"));
        assert!(datagram.insert(4, b"bbbbbb"));
        assert_eq!(datagram.parts[&4].bytes, b"aaaa");
        assert_eq!(datagram.parts[&8].bytes, b"bb");
        assert_eq!(datagram.received, 6);
    }

    #[test]
    fn bsd_clipped_tie_replaces_a_later_covered_range() {
        let mut datagram = Datagram::default();
        assert!(!datagram.insert(4, b"aaaa"));
        assert!(!datagram.insert(8, b"bbbb"));
        assert!(!datagram.insert(12, b"cccc"));
        assert!(datagram.insert(2, b"000000000000"));
        assert!(datagram.insert(4, b"111111"));
        assert!(datagram.insert(12, b"222222"));
        assert!(datagram.insert(0, b"333"));
        let bytes: Vec<_> = datagram.parts.values().flat_map(|p| p.bytes.iter().copied()).collect();
        assert_eq!(datagram.received, bytes.len());
        assert_eq!(bytes, b"333000000000002222");
    }

    #[test]
    fn disjoint_coverage_retains_original_priority_after_a_trim() {
        let mut datagram = Datagram::default();
        datagram.insert(8, b"abcdefgh");
        datagram.insert(0, b"123456789AB");
        datagram.insert(10, b"xxxxxx");
        datagram.insert(3, b"zzzzzzzzzz");
        let bytes: Vec<_> = datagram.parts.values().flat_map(|p| p.bytes.iter().copied()).collect();
        assert_eq!(bytes, b"123456789ABzzfgh");
        assert_eq!(datagram.received, 16);
    }
}

#[cfg(test)]
mod legacy;

#[cfg(test)]
mod reassembly;
