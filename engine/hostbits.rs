use anyhow::{bail, ensure, Result};
use crate::decode::Packet;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

#[derive(Clone, Copy)]
enum Action { Test(bool), Set, Unset, Toggle }

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Key {
    Ip(IpAddr),
    Pair(IpAddr, IpAddr),
}

#[derive(Clone, Copy)]
enum Track { Src, Dst, Pair, Unspecified }

pub(crate) type Pending = (usize, IpAddr, IpAddr, i64);

pub struct Operation {
    pub name: String,
    track: Track,
    extended: bool,
    action: Action,
    seconds: u32,
}

pub enum Directive {
    NoAlert,
    TxSet(String),
    TxTest(String),
    Host(Operation),
}

pub fn parse(text: &str, extended: bool) -> Result<Directive> {
    // xbits tokenizes on commas, skipping empty fields. A value follows
    // the first space in each token. hostbits uses a stricter positional list.
    let mut fields = text.split(',').map(|s| if extended {
        s.trim_start_matches([' ', '\t'])
    } else { s.trim() }).filter(|s| !extended || !s.is_empty());
    let word = |s: &str| {
        let word = s.trim_end_matches(' ');
        ensure!(!word.chars().any(char::is_whitespace), "unexpected hostbit value");
        Ok::<_, anyhow::Error>(word.to_owned())
    };
    let action = match word(fields.next().unwrap_or_default())?.as_str() {
        "noalert" if fields.next().is_none() => return Ok(Directive::NoAlert),
        "isset" => Action::Test(true),
        "isnotset" => Action::Test(false),
        "set" => Action::Set,
        "unset" => Action::Unset,
        "toggle" => Action::Toggle,
        _ => bail!("unknown hostbit action"),
    };
    let mut name = word(fields.next().unwrap_or_default())?;
    if !extended {
        ensure!(!name.is_empty() && name.len() < 256, "invalid hostbit name");
        let track = match fields.next() {
            Some("dst") => Track::Dst,
            None | Some("src") => Track::Src,
            _ => bail!("unsupported hostbit tracker"),
        };
        ensure!(fields.next().is_none(), "unexpected hostbit field");
        return Ok(Directive::Host(Operation { name, action, track, seconds: 300, extended }));
    }
    // The reference copies the xbit name to a 256-byte NUL-terminated buffer.
    if name.len() > 255 {
        ensure!(name.is_char_boundary(255), "truncated xbit name");
        name.truncate(255);
    }
    let (mut track, mut seconds) = (None, None);
    for field in fields {
        let Some((kind, value)) = field.split_once(' ') else { bail!("missing xbits value") };
        let value = value.trim_start_matches([' ', '\t']);
        ensure!(track.is_none() || seconds.is_none(), "unexpected xbits field");
        match kind {
            "track" => {
                ensure!(track.replace(value).is_none(), "duplicate xbits tracker");
            }
            "expire" => {
                let n = value.parse::<u32>()?;
                ensure!(n > 0 && seconds.replace(n).is_none(), "invalid xbits expiration");
            }
            // DetectXbitParse skips unknown key/value pairs until both
            // recognized arguments have been seen.
            _ => {}
        }
    }
    let track = match track {
        Some("ip_src") => Track::Src,
        Some("ip_dst") => Track::Dst,
        Some("ip_pair") => Track::Pair,
        Some("tx") => return match action {
            Action::Set => Ok(Directive::TxSet(name)),
            Action::Test(true) => Ok(Directive::TxTest(name)),
            _ => bail!("tx xbits only support set and isset"),
        },
        None => Track::Unspecified,
        _ => bail!("unsupported xbits tracker"),
    };
    Ok(Directive::Host(Operation { name, action, track, seconds: seconds.unwrap_or(30), extended }))
}

impl Operation {
    pub(crate) fn register(&self, names: &crate::rules::analysis::Names) {
        use crate::rules::analysis::Kind;
        names.register(match self.track {
            Track::Src | Track::Dst => Kind::Host, Track::Pair => Kind::Pair,
            Track::Unspecified => Kind::Unspecified,
        }, &self.name);
    }

    fn key(&self, src: IpAddr, dst: IpAddr) -> Option<Key> {
        Some(match self.track {
            Track::Src => Key::Ip(src),
            Track::Dst => Key::Ip(dst),
            Track::Pair => Key::Pair(src.min(dst), src.max(dst)),
            // VAR_TYPE_NOT_SET has no match handler, including isnotset.
            Track::Unspecified => return None,
        })
    }

    #[cfg(unix)]
    pub fn is_host(&self) -> bool {
        matches!(self.track, Track::Src | Track::Dst)
    }

    pub fn describe(&self, checks: &mut Vec<serde_json::Value>, writes: &mut Vec<serde_json::Value>) {
        let list = if matches!(self.action, Action::Test(_)) { checks } else { writes };
        if !self.extended {
            list.push(serde_json::json!({"name":"hostbits"}));
            return
        }
        let cmd = match self.action {
            Action::Test(true) => "isset", Action::Test(false) => "isnotset",
            Action::Set => "set", Action::Unset => "unset", Action::Toggle => "toggle",
        };
        let track = match self.track { Track::Src | Track::Unspecified => "ip_src", Track::Dst => "ip_dst", Track::Pair => "ip_pair" };
        list.push(serde_json::json!({"name":"xbits", "xbits":{
            "name":self.name, "cmd":cmd, "track":track, "expire":self.seconds}}));
    }

    // Signature ordering compares host usage first, then pair usage.
    // In each scope, writers precede read-modify-write rules and readers.
    pub fn order(ops: &[Self]) -> (u8, u8) {
        let (mut host, mut pair) = ((false, false), (false, false));
        for op in ops {
            let (reads, writes) = match op.track {
                Track::Src | Track::Dst => &mut host,
                Track::Pair => &mut pair,
                Track::Unspecified => continue,
            };
            match op.action {
                Action::Test(_) => *reads = true,
                _ => *writes = true,
            }
        }
        let rank = |usage| match usage {
            (false, true) => 0, (true, true) => 1, (true, false) => 2, (false, false) => 3,
        };
        (rank(host), rank(pair))
    }
}

// Microseconds since the epoch, as in the packet timestamp. The bit
// remains set through the exact deadline.
const SECOND: i64 = 1_000_000;

mod pool;
use pool::{Admission, Pool};

impl Key {
    fn pool(self) -> usize { usize::from(matches!(self, Self::Pair(_, _))) }
}

#[derive(Default)]
struct Entry {
    stamp: i64,
    bits: BTreeMap<String, i64>,
}

/// All detection workers and the control socket share a host and IP-pair
/// budget. A combined test and update must observe one table snapshot.
#[derive(Clone, Default)]
pub struct Table(Arc<Mutex<State>>);

impl Table {
    pub(crate) fn load(config: &BTreeMap<String, String>, no_random: bool) -> Result<Self> {
        Ok(Self(Arc::new(Mutex::new(State::load(config, no_random)?))))
    }

    pub(crate) fn memory(&self) -> [crate::stats::Allocation; 2] {
        self.0.lock().unwrap().pools.each_ref().map(Pool::memory)
    }

    #[cfg(unix)]
    pub(crate) fn set_limit(&self, pair: bool, value: usize) -> Result<(), usize> {
        self.0.lock().unwrap().pools[usize::from(pair)].set_limit(value)
    }

    pub(crate) fn report_host(&self, config: &BTreeMap<String, String>) -> Result<()> {
        self.0.lock().unwrap().pools[0].report(config)
    }

    pub(crate) fn report(&self, config: &BTreeMap<String, String>) -> Result<()> {
        for pool in self.0.lock().unwrap().pools.iter().rev() { pool.report(config)?; }
        Ok(())
    }

    #[cfg(unix)]
    pub fn remove(&mut self, ip: IpAddr, name: &str) -> bool {
        self.0.lock().unwrap().remove_key(Key::Ip(ip), name)
    }

    #[cfg(any(unix, test))]
    pub fn set(&mut self, ip: IpAddr, name: &str, now: i64, seconds: u32) -> bool {
        self.0.lock().unwrap().set(ip, name, now, seconds)
    }

    #[cfg(unix)]
    pub fn list(&mut self, ip: IpAddr, now: i64) -> Vec<serde_json::Value> {
        self.0.lock().unwrap().list(ip, now)
    }

    pub fn evaluate(&mut self, ops: &[Operation], packet: &Packet, now: i64) -> bool {
        self.evaluate_ips(ops, packet.src, packet.dst, now)
    }

    pub fn evaluate_ips(&self, ops: &[Operation], src: IpAddr, dst: IpAddr, now: i64) -> bool {
        if ops.is_empty() { return true }
        let mut state = self.0.lock().unwrap();
        if !state.test(ops, src, dst, now) { return false }
        state.apply(ops, src, dst, now);
        true
    }

    pub(crate) fn test_pending(&self, ops: &[Operation], src: IpAddr, dst: IpAddr, now: i64,
                               pending: &[Pending], rules: &[crate::rules::Rule]) -> bool {
        ops.is_empty() || self.0.lock().unwrap().test_pending(ops, src, dst, now, pending, rules)
    }

    pub fn apply(&self, ops: &[Operation], src: IpAddr, dst: IpAddr, now: i64) {
        if !ops.is_empty() { self.0.lock().unwrap().apply(ops, src, dst, now); }
    }
}

struct State {
    deadlines: BTreeSet<(i64, Key, String)>,
    hosts: BTreeMap<Key, Entry>,
    pools: [Pool; 2],
}

impl Default for State {
    fn default() -> Self {
        Self::new([Pool::defaults(false), Pool::defaults(true)])
    }
}

impl State {
    fn new(pools: [Pool; 2]) -> Self {
        Self { deadlines: BTreeSet::new(), hosts: BTreeMap::new(), pools }
    }

    pub(crate) fn load(config: &BTreeMap<String, String>, no_random: bool) -> Result<Self> {
        Ok(Self::new([Pool::load(false, config, no_random)?, Pool::load(true, config, no_random)?]))
    }

    fn lookup(&mut self, key: Key) -> Option<&mut Entry> {
        let entry = self.hosts.get_mut(&key)?;
        self.pools[key.pool()].touch(key, &mut entry.stamp);
        Some(entry)
    }

    fn expire(&mut self, now: i64) {
        while self.deadlines.first().is_some_and(|entry| entry.0 < now) {
            let (_, ip, name) = self.deadlines.pop_first().unwrap();
            self.remove_key(ip, &name);
        }
    }

    fn remove_key(&mut self, ip: Key, name: &str) -> bool {
        let Some(host) = self.hosts.get_mut(&ip) else { return false };
        let Some(deadline) = host.bits.remove(name) else { return false };
        if host.bits.is_empty() {
            self.pools[ip.pool()].remove(ip, host.stamp);
            self.hosts.remove(&ip);
        }
        self.deadlines.remove(&(deadline, ip, name.to_owned()));
        true
    }

    #[cfg(any(unix, test))]
    pub fn set(&mut self, ip: IpAddr, name: &str, now: i64, seconds: u32) -> bool {
        self.set_key(Key::Ip(ip), name, now, seconds)
    }

    fn set_key(&mut self, ip: Key, name: &str, now: i64, seconds: u32) -> bool {
        // Set does not check the deadline of an existing bit. A read
        // after expiry removes the old bit before the next set.
        if self.lookup(ip).is_some_and(|entry| entry.bits.contains_key(name)) { return true }
        if !self.hosts.contains_key(&ip) {
            // Only reclaim unrelated entries when admitting a new host
            // would otherwise recycle or exhaust the pool.
            if self.pools[ip.pool()].full() { self.expire(now); }
            let pool = &mut self.pools[ip.pool()];
            match pool.admit(ip) {
                Admission::Unavailable => return false,
                Admission::Recycle(old) => {
                    if let Some(previous) = self.hosts.remove(&old) {
                        for (name, deadline) in previous.bits {
                            self.deadlines.remove(&(deadline, old, name));
                        }
                    }
                }
                Admission::Spare => (),
            }
            let entry = self.hosts.entry(ip).or_default();
            pool.touch(ip, &mut entry.stamp);
        }
        let deadline = now.saturating_add(i64::from(seconds) * SECOND);
        self.deadlines.insert((deadline, ip, name.to_owned()));
        self.hosts.get_mut(&ip).unwrap().bits.insert(name.to_owned(), deadline);
        true
    }

    #[cfg(unix)]
    pub fn list(&mut self, ip: IpAddr, now: i64) -> Vec<serde_json::Value> {
        self.expire(now);
        self.lookup(Key::Ip(ip)).into_iter().flat_map(|entry| entry.bits.iter()).take(256).map(|(name, deadline)|
            serde_json::json!({"name": name, "expire": deadline.div_euclid(SECOND) - now.div_euclid(SECOND)})).collect()
    }

    fn test(&mut self, ops: &[Operation], src: IpAddr, dst: IpAddr, now: i64) -> bool {
        self.test_pending(ops, src, dst, now, &[], &[])
    }

    fn test_pending(&mut self, ops: &[Operation], src: IpAddr, dst: IpAddr, now: i64,
                    pending: &[Pending], rules: &[crate::rules::Rule]) -> bool {
        for op in ops {
            let Action::Test(want) = op.action else { continue };
            let Some(ip) = op.key(src, dst) else { return false };
            let mut deadline = self.lookup(ip).and_then(|host| host.bits.get(&op.name).copied());
            for &(rank, from, to, stamp) in pending {
                for update in &rules[rank].hosts {
                    if op.name != update.name || update.key(from, to) != Some(ip) { continue }
                    match update.action {
                        Action::Test(_) => continue,
                        Action::Unset => deadline = None,
                        Action::Toggle if deadline.is_some() => deadline = None,
                        _ => { deadline.get_or_insert(stamp.saturating_add(i64::from(update.seconds) * SECOND)); }
                    }
                }
            }
            if deadline.is_some_and(|t| t < now) {
                self.remove_key(ip, &op.name);
                deadline = None;
            }
            if deadline.is_some() != want { return false }
        }
        true
    }

    pub fn apply(&mut self, ops: &[Operation], src: IpAddr, dst: IpAddr, now: i64) {
        for op in ops {
            let Some(ip) = op.key(src, dst) else { continue };
            match op.action {
                Action::Test(_) => continue,
                Action::Unset => { self.remove_key(ip, &op.name); }
                Action::Toggle if self.remove_key(ip, &op.name) => {}
                _ => { self.set_key(ip, &op.name, now, op.seconds); }
            }
        }
    }
}

#[cfg(test)]
mod legacy;

#[cfg(test)]
fn operation(text: &str, extended: bool) -> Operation {
    let Directive::Host(op) = parse(text, extended).unwrap() else { panic!("expected a host bit") };
    op
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_writers_precede_pair_writers_even_when_reading_a_pair() {
        let mut rules = [
            "xbits:set,p,track ip_pair;",
            "hostbits:set,h;",
            "hostbits:set,h; xbits:isset,p,track ip_pair;",
            "hostbits:isset,h;",
            "xbits:isset,p,track ip_pair;",
            "hostbits:isset,h; xbits:set,p,track ip_pair;",
        ].into_iter().enumerate().map(|(i, opts)| crate::rules::Rule::parse(
            &format!("alert udp any any -> any any ({opts} sid:{};)", i + 1)).unwrap())
            .collect::<Vec<_>>();
        crate::rules::order(&mut rules, &Default::default()).unwrap();
        assert_eq!(rules.iter().map(|r| r.sid).collect::<Vec<_>>(), [3, 2, 6, 4, 1, 5]);
    }

    #[test]
    fn a_test_and_update_has_one_winner_across_workers() {
        let mut control = Table::default();
        let src = "192.0.2.1".parse().unwrap();
        let dst = "198.51.100.1".parse().unwrap();
        let barrier = std::sync::Barrier::new(8);
        let ops = [operation("isnotset,seen,track ip_pair", true), operation("set,seen,track ip_pair,expire 2", true)];
        std::thread::scope(|scope| {
            let mut workers = Vec::new();
            for _ in 0..8 {
                let table = control.clone();
                let (ops, barrier) = (&ops, &barrier);
                workers.push(scope.spawn(move || {
                    barrier.wait();
                    table.evaluate_ips(ops, src, dst, 100)
                }));
            }
            assert_eq!(workers.into_iter().map(|w| u8::from(w.join().unwrap())).sum::<u8>(), 1);
        });
        assert!(!control.test_pending(&ops, dst, src, 100 + 2 * SECOND, &[], &[]));
        assert!(control.test_pending(&ops, dst, src, 101 + 2 * SECOND, &[], &[]));
        let worker = control.clone();
        assert!(control.set(src, "local", 3 * SECOND, 10));
        assert!(worker.test_pending(&[operation("isset,local,track ip_src", true)], src, dst, 4 * SECOND, &[], &[]));
    }

    #[test]
    fn host_and_pair_quotas_reclaim_all_bits_independently() {
        let config = BTreeMap::from([
            ("host.hash-size".to_owned(), "4096".to_owned()),
            ("host.prealloc".to_owned(), "0".to_owned()),
            ("host.memcap".to_owned(), "262264".to_owned()),
            ("ippair.hash-size".to_owned(), "4096".to_owned()),
            ("ippair.prealloc".to_owned(), "1".to_owned()),
            ("ippair.memcap".to_owned(), "262280".to_owned()),
        ]);
        let mut table = State::load(&config, true).unwrap();
        let [a, b, c] = ["192.0.2.1", "192.0.2.2", "192.0.2.3"].map(|s| s.parse().unwrap());
        let pair = Key::Pair(a, b);
        assert!(table.set_key(pair, "one", 0, 20));
        assert!(table.set(b, "two", 0, 10));
        assert!(table.set(b, "three", 0, 10));
        assert!(table.set(c, "five", 0, 5));
        assert!(!table.hosts.contains_key(&Key::Ip(b)));
        assert_eq!(table.deadlines.len(), 2);
        assert!(table.lookup(pair).is_some());
        table.expire(5 * SECOND);
        assert!(table.lookup(Key::Ip(c)).is_some());
        table.expire(5 * SECOND + 1);
        assert_eq!(table.deadlines.len(), 1);
        assert!(table.set(a, "six", 6 * SECOND, 7));
        assert!(table.set_key(Key::Pair(b, c), "seven", 6 * SECOND, 8));
        assert!(table.lookup(pair).is_none());
        assert_eq!(table.deadlines.len(), 2);
        assert!(table.lookup(Key::Ip(a)).is_some());
        table.expire(21 * SECOND);
        assert!(table.hosts.is_empty() && table.deadlines.is_empty());
    }

    #[test]
    fn occupied_destination_cannot_recycle_itself() {
        let config = BTreeMap::from([
            ("host.hash-size".into(), "1".into()),
            ("host.memcap".into(), "184".into()),
            ("host.prealloc".into(), "1".into()),
        ]);
        let mut table = State::load(&config, true).unwrap();
        let a = "192.0.2.1".parse().unwrap();
        let b = "192.0.2.2".parse().unwrap();
        assert!(table.set(a, "x", 0, 1));
        assert!(!table.set(b, "y", 0, 1));
        assert!(table.lookup(Key::Ip(a)).is_some());
        assert!(table.set(b, "y", SECOND + 1, 1));
        assert_eq!(table.deadlines.len(), 1);
    }

    #[test]
    fn host_budget_can_cover_only_the_hash() {
        let config = BTreeMap::from([
            ("host.hash-size".into(), "16".into()),
            ("host.memcap".into(), "1kb".into()),
            ("host.prealloc".into(), "0".into()),
        ]);
        let mut table = State::load(&config, true).unwrap();
        assert!(!table.set("192.0.2.9".parse().unwrap(), "x", 0, 1));
        assert!(table.hosts.is_empty() && table.deadlines.is_empty());
    }

    #[test]
    fn pair_is_symmetric_and_separate_from_host_entries() {
        let mut frame = [0u8; 28];
        frame[0] = 0x45;
        frame[3] = 28;
        frame[9] = 17;
        frame[15] = 1;
        frame[19] = 2;
        frame[25] = 8;
        let mut p = Packet::decode(101, &frame, false).unwrap();
        let mut table = Table::default();
        assert!(table.evaluate(&[operation("set,a,track ip_pair", true)], &p, 1));
        assert!(!table.evaluate(&[operation("isset,a,track ip_src", true)], &p, 2));
        std::mem::swap(&mut p.src, &mut p.dst);
        let check = [operation("isset,a,track ip_pair", true)];
        assert!(table.evaluate(&check, &p, 3));
        assert!(!table.evaluate(&check, &p, 31 * SECOND + 1));
    }

    #[test]
    fn repeated_pair_set_keeps_the_original_subsecond_deadline_in_both_directions() {
        let [a, b] = ["192.0.2.2", "192.0.2.1"].map(|s| s.parse().unwrap());
        let table = Table::default();
        let set = [operation("set,short,track ip_pair,expire 2", true)];
        let check = [operation("isset,short,track ip_pair", true)];
        assert!(table.evaluate_ips(&set, a, b, 400_000));
        assert!(table.evaluate_ips(&check, b, a, 500_000));
        assert!(table.evaluate_ips(&set, a, b, 1_200_000));
        assert!(table.evaluate_ips(&check, a, b, 2_399_999));
        assert!(table.evaluate_ips(&check, b, a, 2_400_000));
        assert!(!table.evaluate_ips(&check, b, a, 2_400_001));
        assert!(table.0.lock().unwrap().deadlines.is_empty());
    }

    #[test]
    fn expired_bit_is_removed_on_read_even_after_a_repeated_set() {
        let [a, b] = ["192.0.2.2", "192.0.2.1"].map(|s| s.parse().unwrap());
        for track in ["ip_src", "ip_pair"] {
            let table = Table::default();
            let set = [operation(&format!("set,x,track {track},expire 2"), true)];
            let check = [operation(&format!("isset,x,track {track}"), true)];
            assert!(table.evaluate_ips(&set, a, b, 0));
            assert!(table.evaluate_ips(&set, a, b, 3 * SECOND));
            assert!(!table.evaluate_ips(&check, a, b, 3 * SECOND));
            assert!(table.evaluate_ips(&set, a, b, 3 * SECOND));
            assert!(table.evaluate_ips(&check, a, b, 5 * SECOND));
        }
    }

    #[test]
    fn repeat_set_preserves_the_first_deadline() {
        let mut table = State::default();
        let ip = "::1".parse().unwrap();
        assert!(table.set(ip, "one", 1, 5));
        assert!(table.set(ip, "one", 2, 10));
        table.expire(5 * SECOND + 1);
        assert_eq!(table.deadlines.len(), 1);
        table.expire(5 * SECOND + 2);
        assert!(table.hosts.is_empty());
    }
}
