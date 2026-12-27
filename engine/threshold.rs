//! Per-signature counters. Windows include their end timestamp.
use crate::rules::{self, Action, Rule};
use crate::driver::Stats;
use crate::flow::Flow;
use anyhow::{bail, ensure, Context, Result};
use chrono::{DateTime, Utc};
use std::sync::{Arc, Mutex};
use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;

mod memory;
mod cache;
pub(crate) use memory::{Limits, Usage};

/// The wire endpoints remain available even when flow admission failed.
/// A missing id must never create a shared, artificial by-flow window.
#[derive(Clone, Copy)]
pub(crate) struct Subject {
    src: IpAddr,
    dst: IpAddr,
    ports: [u16; 2],
    id: Option<u64>,
    time: DateTime<Utc>,
}

impl Subject {
    pub fn flow((f, reverse): (&Flow, bool)) -> Self {
        let mut data = Self { src: f.src, dst: f.dst, ports: f.ports, id: Some(f.id), time: f.end };
        if reverse {
            std::mem::swap(&mut data.src, &mut data.dst);
            data.ports.swap(0, 1);
        }
        data
    }

    pub fn decoder(src: IpAddr, dst: IpAddr, time: DateTime<Utc>) -> Self {
        Self { src, dst, ports: [0; 2], id: None, time }
    }

    pub fn packet(packet: &crate::decode::Packet, time: DateTime<Utc>) -> Self {
        Self { src: packet.src, dst: packet.dst, ports: packet.ports, id: None, time }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Mode { Limit, Every, Both, Detection, Backoff, Rate(Action, i64) }

#[derive(Clone, Copy, PartialEq)]
enum Track { Source, Destination, Pair, Flow, Rule }

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Key { Host(IpAddr), Pair(IpAddr, IpAddr), Flow(u64), Rule }

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Decision { Alert, Silent, Skip, Override(Action) }

impl Decision {
    pub(crate) fn action(self, default: Action) -> Action {
        if let Self::Override(action) = self { action } else { default }
    }
}

const BITMAP_WORDS: usize = 65536 / u64::BITS as usize;
const BITMAP_BYTES: usize = BITMAP_WORDS * size_of::<u64>();
const BITMAP_BUDGET: usize = 16 * 1024 * 1024;

type Slot = (usize, Key);

struct Window {
    seconds: Option<i64>,
    active: Option<i64>,
    start: DateTime<Utc>,
    total: u64,
    next: u64,
    ports: Option<Box<[u64]>>,
    fallback: bool,
}

// Bound insertion work at capacity as well as storage. A full map scan
// per unseen host would make large, short-lived UDP flows quadratic.
#[derive(Default)]
struct Windows {
    entries: BTreeMap<Slot, Window>,
    order: VecDeque<Slot>,
    last_sweep: Option<DateTime<Utc>>,
}

// Host, address-pair and rule windows consume the same allocation
// budget across all signatures and tenants. Flow-local windows do not.
#[derive(Clone, Default)]
pub(crate) struct Binding {
    pool: Arc<Pool>,
    next: usize,
}

#[derive(Default)]
struct Pool {
    windows: Arc<Mutex<Windows>>,
    shared: Arc<Mutex<memory::Shared>>,
}

// A replacement can be queued while a worker is still using the old
// group. Never reuse its slots or reclaim them before the last reader.
pub(crate) struct Slots {
    pool: std::sync::Weak<Pool>,
    range: std::ops::Range<usize>,
}

impl Binding {
    pub(crate) fn bind(&mut self, rules: &mut [Rule]) -> Slots {
        let start = self.next;
        for rule in rules {
            let Some(main) = &mut rule.threshold else { continue };
            let assign = |filter: &mut Filter| {
                filter.shared = Some(Arc::clone(&self.pool.shared));
                if filter.track != Track::Flow {
                    filter.slot = self.next + filter.track as usize;
                    filter.windows = Arc::clone(&self.pool.windows);
                }
            };
            assign(main);
            for other in &mut main.additional { assign(other); }
            self.next += 5;
        }
        Slots { pool: Arc::downgrade(&self.pool), range: start..self.next }
    }

    pub(crate) fn sample(&self, stats: &mut Stats) {
        self.pool.shared.lock().unwrap().sample(stats);
    }
}

impl Slots {
    pub(crate) fn retire(&self, rules: &[Rule]) {
        if self.range.is_empty() { return }
        let Some(pool) = self.pool.upgrade() else { return };
        let Ok(mut windows) = pool.windows.lock() else { return };
        let mut released = 0;
        windows.entries.retain(|(slot, _), w| {
            if !self.range.contains(slot) { return true }
            released += usize::from(w.ports.is_some());
            false
        });
        windows.order.retain(|(slot, _)| !self.range.contains(slot));
        for filter in rules.iter().filter_map(|r| r.threshold.as_ref()).flat_map(Filter::iter) {
            if filter.track == Track::Flow && filter.unique_ports() {
                if let Ok(mut local) = filter.windows.lock() {
                    released += local.entries.values().filter(|w| w.ports.is_some()).count();
                    local.entries.clear();
                }
            }
        }
        if let Ok(mut shared) = pool.shared.lock() {
            shared.release(released * BITMAP_BYTES);
        };
    }
}

pub struct Filter {
    slot: usize,
    shared: Option<Arc<Mutex<memory::Shared>>>,
    mode: Mode,
    track: Track,
    count: u64,
    seconds: i64,
    multiplier: u64,
    unique: Option<usize>,
    windows: Arc<Mutex<Windows>>,
    additional: Vec<Filter>,
}

impl Filter {
    pub fn parse(value: &str, detection: bool) -> Result<Self> {
        Self::parse_fields(value, detection, false)
    }

    fn parse_fields(value: &str, detection: bool, rate: bool) -> Result<Self> {
        let mut fields = BTreeMap::new();
        for (index, part) in value.split(',').enumerate() {
            let (key, arg) = part.trim().split_once(char::is_whitespace).context("invalid threshold")?;
            ensure!(key != "unique_on" || index == 3, "unique_on must follow track, count and seconds");
            if matches!(key, "seconds" | "count" | "multiplier") {
                ensure!(arg.trim().bytes().all(|b| b.is_ascii_digit()), "invalid threshold number");
            }
            ensure!(fields.insert(key, arg.trim()).is_none(), "duplicate threshold field {key}");
        }
        let mode = match (detection, fields.remove("type")) {
            (true, None) => Mode::Detection,
            (false, Some("threshold")) => Mode::Every,
            (false, Some("limit")) => Mode::Limit,
            (false, Some("both")) => Mode::Both,
            (false, Some("backoff")) => Mode::Backoff,
            _ => bail!("invalid threshold type"),
        };
        let track = match fields.remove("track") {
            Some("by_src") => Track::Source,
            Some("by_dst") => Track::Destination,
            Some("by_both") => Track::Pair,
            Some("by_flow") => Track::Flow,
            Some("by_rule") => Track::Rule,
            _ => bail!("invalid threshold tracker"),
        };
        if detection && !rate {
            ensure!(!matches!(track, Track::Pair | Track::Rule), "invalid detection_filter tracker");
        }
        let count = fields.remove("count").context("missing count")?.parse::<u32>()?;
        ensure!(!detection || count > 0, "zero detection_filter count");
        let (seconds, multiplier) = if mode == Mode::Backoff {
            let factor = fields.remove("multiplier").context("missing multiplier")?.parse::<u32>()?;
            ensure!((1..=65535).contains(&count) && (2..=65535).contains(&factor) &&
                track == Track::Flow, "invalid threshold backoff");
            (0, factor)
        } else {
            let seconds = fields.remove("seconds").context("missing seconds")?.parse::<u32>()?;
            ensure!(!detection || seconds > 0, "zero detection_filter duration");
            (seconds, 0)
        };
        let unique = match fields.remove("unique_on") {
            None => None,
            Some("src_port") if detection => Some(0),
            Some("dst_port") if detection => Some(1),
            _ => bail!("invalid unique_on"),
        };
        ensure!(fields.is_empty(), "unknown threshold field");
        Ok(Self { mode, track, count: count.into(), seconds: seconds.into(), multiplier: multiplier.into(),
            unique, slot: 0, shared: None, windows: Arc::default(), additional: Vec::new() })
    }

    // A threshold registered under a sticky buffer can coexist with
    // another one. The runtime counters are keyed by signature and track,
    // not by the position of a keyword in that signature.
    pub fn append(&mut self, mut filter: Filter) {
        if let Some(other) = self.iter().find(|other| other.track == filter.track) {
            filter.windows = Arc::clone(&other.windows);
        }
        self.additional.push(filter);
    }

    pub fn iter(&self) -> impl Iterator<Item = &Filter> {
        std::iter::once(self).chain(self.additional.iter())
    }

    pub fn by_flow(&self) -> bool { self.iter().any(|f| f.track == Track::Flow) }

    pub fn keyword(&self) -> &'static str {
        if self.mode == Mode::Detection { "detection_filter" } else { "threshold" }
    }

    pub fn unique_ports(&self) -> bool { self.unique.is_some() }

    fn with_windows<T>(&self, stats: &mut Stats, run: impl FnOnce(&mut Windows, &mut Stats) -> T) -> T {
        let mut windows = self.windows.lock().unwrap();
        if let Some(shared) = &self.shared {
            shared.lock().unwrap().update(stats, |stats| run(&mut windows, stats))
        } else { run(&mut windows, stats) }
    }

    pub fn clear(&self, stats: &mut Stats) {
        for filter in self.iter() {
            filter.with_windows(stats, |windows, stats| {
                let released = windows.entries.values().filter(|w| w.ports.is_some()).count();
                stats.bitmap_memuse = stats.bitmap_memuse.saturating_sub(released * BITMAP_BYTES);
                *windows = Windows::default();
            });
        }
    }

    pub fn expire_bitmaps(&self, time: DateTime<Utc>, stats: &mut Stats) {
        for filter in self.iter().filter(|f| f.unique_ports()) {
            filter.with_windows(stats, |windows, stats| filter.sweep(windows, time, stats));
        }
    }

    fn sweep(&self, windows: &mut Windows, time: DateTime<Utc>, stats: &mut Stats) {
        if windows.last_sweep == Some(time) { return }
        windows.last_sweep = Some(time);
        let Windows { entries, order, .. } = windows;
        entries.retain(|_, window| {
            if !self.expired(window, time) { return true }
            if window.ports.is_some() {
                stats.bitmap_memuse = stats.bitmap_memuse.saturating_sub(BITMAP_BYTES);
            }
            false
        });
        order.retain(|k| entries.contains_key(k));
    }

    pub fn check(&self, subject: Subject, stats: &mut Stats) -> Decision {
        for filter in self.iter() {
            let result = filter.check_one(subject, stats);
            if result != Decision::Alert { return result }
        }
        Decision::Alert
    }

    fn check_one(&self, subject: Subject, stats: &mut Stats) -> Decision {
        let Subject { src, dst, ports, id, time } = subject;
        let key = match self.track {
            Track::Source => Key::Host(src),
            Track::Destination => Key::Host(dst),
            Track::Pair => Key::Pair(src.min(dst), src.max(dst)),
            Track::Flow => match id {
                Some(id) => Key::Flow(id),
                None => return Decision::Skip,
            },
            Track::Rule => Key::Rule,
        };
        let port = self.unique.map(|i| ports[i]);
        let result = self.update(key, time, port, stats);
        if matches!(result, Decision::Silent | Decision::Skip) { stats.suppressed += 1; }
        result
    }

    // A rate filter retains both its counting window and its action
    // timeout. The reference compares the latter in whole seconds.
    fn expired(&self, window: &Window, now: DateTime<Utc>) -> bool {
        window.seconds.is_some_and(|n| now - window.start > chrono::TimeDelta::seconds(n)) &&
            window.active.is_none_or(|until| now.timestamp() > until)
    }

    fn update(&self, key: Key, time: DateTime<Utc>, port: Option<u16>, stats: &mut Stats) -> Decision {
        if self.mode == Mode::Every && self.count == 1 && self.track != Track::Flow {
            return Decision::Alert
        }
        let cache_limit = stats.thresholds.limits.cache;
        let cacheable = cache_limit != 0 && matches!(key, Key::Host(IpAddr::V4(_))) &&
            matches!(self.mode, Mode::Both | Mode::Limit);
        let key = (self.slot, key);
        // Cache hits are local to the worker. Only the window and its
        // allocation budget are shared by workers using this ruleset.
        if cacheable && stats.thresholds.cache().contains(key, time) { return Decision::Silent }
        self.with_windows(stats, |windows, stats| {
            let mut first = !windows.entries.contains_key(&key);
            if first {
                loop {
                    let fits = if self.track == Track::Flow {
                        windows.entries.len() < 65536
                    } else {
                        stats.thresholds.reserve(windows.entries.len() + 1, stats.bitmap_memuse)
                    };
                    let Some(&oldest) = windows.order.front() else {
                        if !fits { return Decision::Skip }
                        break
                    };
                    if fits && !self.expired(&windows.entries[&oldest], time) { break }
                    windows.order.pop_front();
                    if windows.entries.remove(&oldest).unwrap().ports.is_some() {
                        stats.bitmap_memuse = stats.bitmap_memuse.saturating_sub(BITMAP_BYTES);
                    }
                }
                windows.order.push_back(key);
            }
            let window = windows.entries.entry(key).or_insert_with(|| Window {
                seconds: (self.mode != Mode::Backoff).then_some(self.seconds),
                active: None, start: time, total: 0, next: self.count, ports: None, fallback: false,
            });
            if let (Mode::Rate(action, _), Some(until)) = (self.mode, window.active) {
                if time.timestamp() <= until { return Decision::Override(action) }
                window.active = None;
                return Decision::Alert
            }
            if self.expired(window, time) {
                first = true;
                window.start = time;
                window.total = 0;
                if let Some(bits) = &mut window.ports { bits.fill(0); }
            }
            // If the port bitmap cannot be allocated the reference falls back
            // to ordinary counting for the lifetime of this tracker.
            if port.is_some() && window.ports.is_none() && !window.fallback {
                let mut words = Vec::new();
                if !stats.thresholds.bitmap_fits(stats.bitmap_memuse) ||
                        words.try_reserve_exact(BITMAP_WORDS).is_err() {
                    stats.bitmap_alloc_fail += 1;
                    window.fallback = true;
                } else {
                    words.resize(BITMAP_WORDS, 0u64);
                    window.ports = Some(words.into_boxed_slice());
                    stats.bitmap_memuse += BITMAP_BYTES;
                }
            }
            if let (Some(port), Some(bits)) = (port, &mut window.ports) {
                let word = &mut bits[usize::from(port / 64)];
                let mask = 1_u64 << (port % 64);
                if *word & mask == 0 {
                    window.total += 1;
                    *word |= mask;
                }
            } else {
                window.total = window.total.saturating_add(1);
            }
            match self.mode {
                Mode::Limit if first => Decision::Alert,
                Mode::Every | Mode::Both if first && self.count == 0 => Decision::Skip,
                Mode::Rate(action, timeout) if window.total > self.count => {
                    window.active = Some(time.timestamp() + timeout);
                    Decision::Override(action)
                }
                Mode::Detection if window.total <= self.count => Decision::Skip,
                Mode::Both if window.total < self.count => Decision::Skip,
                Mode::Both | Mode::Limit if window.total > self.count => {
                    if cacheable {
                        let expires = window.start.checked_add_signed(chrono::TimeDelta::seconds(self.seconds))
                            .unwrap_or(DateTime::<Utc>::MAX_UTC);
                        stats.thresholds.cache().insert(key, expires, cache_limit);
                    }
                    Decision::Silent
                }
                Mode::Every if window.total < self.count => Decision::Skip,
                Mode::Every => {
                    window.total = 0;
                    Decision::Alert
                }
                Mode::Backoff if window.total != window.next => Decision::Skip,
                Mode::Backoff => {
                    window.next = window.next.saturating_mul(self.multiplier);
                    Decision::Alert
                }
                _ => Decision::Alert,
            }
        })
    }
}

pub struct Suppress {
    track: Track,
    address: crate::header::Endpoint,
}

impl Suppress {
    pub fn matches(&self, subject: Subject) -> bool {
        let Subject { src, dst, .. } = subject;
        (self.track != Track::Destination && self.address.matches(src, 0)) ||
            (self.track != Track::Source && self.address.matches(dst, 0))
    }
}

struct Directive<'a> {
    kind: &'a str,
    gid: u32,
    sid: u32,
    fields: BTreeMap<&'a str, &'a str>,
}

fn parse_directive(line: &str) -> Result<Directive<'_>> {
    let (kind, body) = line.split_once(char::is_whitespace).context("missing threshold fields")?;
    let mut fields = BTreeMap::new();
    let mut depth = 0usize;
    for part in body.split(|ch| {
        if ch == '[' { depth += 1 }
        if ch == ']' { depth = depth.saturating_sub(1) }
        ch == ',' && depth == 0
    }) {
        let (key, arg) = part.trim().split_once(char::is_whitespace).context("invalid threshold field")?;
        ensure!(fields.insert(key, arg.trim()).is_none(), "duplicate field {key}");
    }
    let gid = fields.remove("gen_id").context("missing gen_id")?.parse::<u32>()?;
    let sid = fields.remove("sig_id").context("missing sig_id")?.parse::<u32>()?;
    ensure!(gid != 0 || sid == 0, "specific sid requires gid");
    Ok(Directive { kind, gid, sid, fields })
}

// Explicit references to a firewall rule are fatal even when the normal
// rule loader tolerates malformed threshold directives.
pub fn validate_firewall(vars: &BTreeMap<String, String>, ids: &std::collections::BTreeSet<(u32, u32)>) -> Result<()> {
    let Some(path) = vars.get("threshold-file") else { return Ok(()) };
    let contents = std::fs::read_to_string(path).with_context(|| format!("reading {path}"))?;
    for line in joined_lines(&contents).lines() {
        let Ok(Directive { kind, gid, sid, .. }) = parse_directive(line.split('#').next().unwrap().trim()) else { continue };
        if sid == 0 && matches!(kind, "suppress" | "threshold" | "event_filter") {
            let count = ids.iter().filter(|(group, _)| gid == 0 || gid == *group).count();
            if count > 0 {
                println!("Warning: threshold-config: Ignoring {count} firewall rules: firewall rules can't be thresholded");
            }
        }
        if sid != 0 && ids.contains(&(gid, sid)) {
            let operation = match kind {
                "suppress" => "suppress",
                "threshold" | "event_filter" => "threshold",
                _ => continue,
            };
            bail!("can't {operation} sid {sid}, gid {gid}: firewall rule");
        }
    }
    Ok(())
}

fn directive(line: &str, rules: &mut [Rule], vars: &BTreeMap<String, String>) -> Result<()> {
    let Directive { kind, gid, sid, mut fields } = parse_directive(line)?;
    let selected = |r: &&mut Rule| (gid == 0 || gid == r.gid) && (sid == 0 || sid == r.sid);
    let mut targets = rules.iter_mut().filter(selected).collect::<Vec<_>>();
    if kind == "suppress" {
        let (track, ip) = match (fields.remove("track"), fields.remove("ip")) {
            (Some("by_src"), Some(ip)) => (Track::Source, ip),
            (Some("by_dst"), Some(ip)) => (Track::Destination, ip),
            (Some("by_either"), Some(ip)) => (Track::Pair, ip),
            (None, None) => (Track::Rule, "any"),
            _ => bail!("invalid suppress"),
        };
        ensure!(fields.is_empty(), "unknown suppress field");
        let parse = || crate::header::Endpoint::parse(ip, "any", vars);
        parse()?;
        for rule in targets {
            rule.suppress.push(Suppress { track, address: parse()? });
        }
    } else {
        let rate = match kind {
            "threshold" | "event_filter" => None,
            "rate_filter" => {
                let action = match fields.remove("new_action") {
                    Some("drop" | "reject") => Action::Drop,
                    Some("alert") => Action::Alert,
                    Some("pass") => Action::Pass,
                    _ => bail!("invalid rate action"),
                };
                let timeout = fields.remove("timeout").context("missing timeout")?.parse::<u32>()?;
                Some(Mode::Rate(action, timeout.into()))
            }
            _ => bail!("unknown threshold directive {kind}"),
        };
        let args = fields.iter().map(|(k,v)| format!("{k} {v}")).collect::<Vec<_>>().join(",");
        let parse = || -> Result<Filter> {
            let mut filter = Filter::parse_fields(&args, rate.is_some(), rate.is_some())?;
            if let Some(mode) = rate {
                ensure!(filter.unique.is_none(), "unexpected unique_on");
                filter.mode = mode;
            }
            Ok(filter)
        };
        parse()?;
        for rule in &mut targets {
            // Wildcards supply defaults. A specific event filter
            // replaces the most recent threshold or detection filter.
            // Rate actions always yield to an existing rule filter.
            if let Some(current) = &mut rule.threshold {
                if sid == 0 || rate.is_some() { continue }
                if current.additional.pop().is_some() {
                    current.append(parse()?);
                    continue
                }
            }
            rule.threshold = Some(parse()?);
        }
    }
    Ok(())
}

fn joined_lines(contents: &str) -> String {
    contents.replace("\\\r\n", " ").replace("\\\n", " ")
}

pub fn load(rules: &mut [Rule], vars: &BTreeMap<String, String>, strict: bool, tenant: Option<u32>) -> Result<()> {
    let summary = |count: usize| {
        let prefix = tenant.map(|id| format!("tenant id {id}: ")).unwrap_or_default();
        rules::log_load(vars, &format!("Info: threshold-config: {prefix}Threshold config parsed: {count} rule(s) found"))
    };
    let Some(path) = vars.get("threshold-file") else { return summary(0) };
    let contents = match std::fs::read_to_string(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            rules::log_load(vars, &format!("Warning: threshold-config: Error loading threshold configuration from {path}: {e}"))?;
            return Ok(())
        }
        other => other.with_context(|| format!("reading {path}"))?,
    };
    let mut count = 0;
    let joined = joined_lines(&contents);
    for (i, line) in joined.lines().enumerate() {
        let line = line.split('#').next().unwrap().trim();
        if line.is_empty() { continue }
        if let Err(err) = directive(line, rules, vars) {
            let message = format!("Error loading threshold configuration {path}:{}: {err:#}", i + 1);
            rules::log_load(vars, &message)?;
            if strict { bail!("{message}") }
            eprintln!("{message}");
        } else {
            count += 1;
        }
    }
    summary(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn replacement_retains_peer_counts_and_releases_only_retired_slots() {
        let rule = |id| {
            let mut r = Rule::parse("alert udp any any -> any any (sid:1;)").unwrap();
            r.threshold = Some(Filter::parse("track by_src, count 1, seconds 5, unique_on dst_port", true).unwrap());
            r.tenant = Some(id);
            r
        };
        let mut stats = Stats::default();
        let first = rules::Compiled::new(vec![rule(1), rule(3)]);
        let check = |rules: &rules::Compiled, id, port, stats: &mut Stats| {
            rules.select(Some(id)).rules[0].threshold.as_ref().unwrap()
                .update(Key::Rule, DateTime::UNIX_EPOCH, Some(port), stats)
        };
        assert_eq!(check(&first, 1, 10, &mut stats), Decision::Skip);
        assert_eq!(check(&first, 3, 10, &mut stats), Decision::Skip);
        let second = first.tenants(Arc::default(), vec![(1, vec![rule(1)])], None);
        assert_eq!(check(&second, 1, 11, &mut stats), Decision::Skip);
        assert_eq!(check(&second, 3, 11, &mut stats), Decision::Alert);
        assert_eq!(check(&first, 1, 11, &mut stats), Decision::Alert);
        assert_eq!(stats.bitmap_memuse, 3 * BITMAP_BYTES);
        drop(first);
        second.thresholds.sample(&mut stats);
        assert_eq!(stats.bitmap_memuse, 2 * BITMAP_BYTES);
        let third = second.tenants(Arc::default(), Vec::new(), Some(1));
        drop(second);
        assert!(third.select(Some(1)).rules.is_empty());
        assert_eq!(check(&third, 3, 12, &mut stats), Decision::Alert);
        assert_eq!(stats.bitmap_memuse, BITMAP_BYTES);
    }

    #[test]
    fn distinct_and_inclusive_deadline() {
        let mut stats = Stats::default();
        let filter = Filter::parse("track by_src, count 1, seconds 5, unique_on dst_port", true).unwrap();
        let now = DateTime::UNIX_EPOCH;
        assert_eq!(filter.update(Key::Rule, now, Some(1), &mut stats), Decision::Skip);
        assert_eq!(filter.update(Key::Rule, now, Some(1), &mut stats), Decision::Skip);
        let end = now + chrono::TimeDelta::seconds(5);
        assert_eq!(filter.update(Key::Rule, end, Some(2), &mut stats), Decision::Alert);
        assert_eq!(filter.update(Key::Rule, end + chrono::TimeDelta::microseconds(1), Some(2), &mut stats), Decision::Skip);
    }

    #[test]
    fn rate_timeout_outlives_count_window() {
        let mut filter = Filter::parse("track by_src, count 1, seconds 1", true).unwrap();
        filter.mode = Mode::Rate(Action::Drop, 20);
        let mut stats = Stats::default();
        let mut check = |second| filter.update(Key::Rule,
            DateTime::UNIX_EPOCH + chrono::TimeDelta::seconds(second), None, &mut stats);
        assert_eq!(check(0), Decision::Alert);
        assert_eq!(check(1), Decision::Override(Action::Drop));
        assert_eq!(check(21), Decision::Override(Action::Drop));
        assert_eq!(check(22), Decision::Alert);
    }

    #[test]
    fn group_defaults_and_signature_overrides() {
        let vars = BTreeMap::new();
        let mut rules = [
            Rule::parse("alert mqtt any any -> any any (mqtt.type:CONNECT; detection_filter:track by_src,count 5,seconds 60; sid:1;)").unwrap(),
            Rule::parse("alert tcp any any -> any any (sid:2;)").unwrap(),
            Rule::parse("alert ip any any -> any any (gid:2; sid:3;)").unwrap(),
        ];
        directive("threshold gen_id 1, sig_id 0, type limit, track by_src, count 2, seconds 60",
                  &mut rules, &vars).unwrap();
        directive("event_filter gen_id 0, sig_id 0, type both, track by_dst, count 3, seconds 60",
                  &mut rules, &vars).unwrap();
        let counts = |rules: &[Rule]| rules.iter().map(|r| r.threshold.as_ref().unwrap().count).collect::<Vec<_>>();
        assert_eq!(counts(&rules), [5, 2, 3]);
        directive("threshold gen_id 1, sig_id 1, type threshold, track by_src, count 4, seconds 60",
                  &mut rules, &vars).unwrap();
        directive("rate_filter gen_id 1, sig_id 2, track by_src, count 8, seconds 60, new_action alert, timeout 5",
                  &mut rules, &vars).unwrap();
        assert_eq!(counts(&rules), [4, 2, 3]);
        assert!(rules[0].threshold.as_ref().unwrap().mode == Mode::Every);
    }

    #[test]
    fn both_suppresses_actions_only_before_count() {
        let mut stats = Stats::default();
        let filter = Filter::parse("track by_rule, type both, count 2, seconds 60", false).unwrap();
        for expected in [Decision::Skip, Decision::Alert, Decision::Silent] {
            assert_eq!(filter.update(Key::Rule, DateTime::UNIX_EPOCH, None, &mut stats), expected);
        }
    }
}

#[cfg(test)]
mod legacy;
