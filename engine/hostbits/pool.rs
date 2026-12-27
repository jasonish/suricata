//! Host and IP-pair quotas follow the reference accounting units. The
//! Rust maps allocate lazily, including the reserved spare entries.
use super::Key;
use crate::logging::write;
use anyhow::{bail, Result};
use std::collections::{BTreeMap, BTreeSet};

type Config = BTreeMap<String, String>;
const BUCKET: u64 = 64;

pub(super) enum Admission { Unavailable, Spare, Recycle(Key) }

pub(super) struct Pool {
    name: &'static str,
    cap: u64,
    hash: u64,
    slot: u64,
    allocated: u64,
    seed: u32,
    cursor: u32,
    active: u64,
    clock: i64,
    order: BTreeMap<u32, BTreeSet<(i64, Key)>>,
}

impl Pool {
    pub(super) fn defaults(pair: bool) -> Self {
        Self { name: if pair { "ippair" } else { "host" },
            cap: 16 * 1024 * 1024, hash: 4096 * BUCKET, slot: if pair { 136 } else { 120 },
            allocated: 1000, seed: 0, cursor: 0, active: 0, clock: 0, order: BTreeMap::new() }
    }

    pub(super) fn load(pair: bool, config: &Config, no_random: bool) -> Result<Self> {
        let mut pool = Self::defaults(pair);
        let key = pool.name;
        if !no_random {
            use std::hash::{BuildHasher, RandomState};
            pool.seed = RandomState::new().hash_one(key) as u32;
        }
        let get = |field: &str| config.get(&format!("{key}.{field}"));
        let fail = |detail: String| -> Result<Self> {
            let message = format!("Error: {key}: {detail}");
            write(config, &message)?;
            bail!("{message}")
        };
        if let Some(value) = get("memcap") {
            let Ok(bytes) = crate::config::size::byte_size(value) else {
                return fail(format!("Error parsing {key}.memcap from conf file - {value}.  Killing engine"));
            };
            pool.cap = bytes as u64;
        }
        if let Some(n) = get("hash-size").and_then(|v| v.parse::<u32>().ok()) {
            pool.hash = BUCKET * u64::from(n);
        }
        if let Some(value) = get("prealloc") {
            if let Ok(n) = value.parse::<u32>() {
                pool.allocated = u64::from(n);
            } else {
                write(config, &format!("Warning: {key}: Invalid conf entry found for \"{key}.prealloc\".  Using default value of \"{}\".", pool.allocated))?;
            }
        }
        if pool.hash > pool.cap {
            return fail(format!("allocating {key} hash failed: max {key} memcap is smaller than projected hash size. Memcap: {}, Hash table size {}. Calculate total hash size by multiplying \"{key}.hash-size\" with {BUCKET}, which is the hash bucket size.", pool.cap, pool.hash));
        }
        if !pair {
            write(config, &format!("Config: host: allocated {} bytes of memory for the host hash... {} buckets of size {BUCKET}",
                pool.hash, pool.hash / BUCKET))?;
        }
        if pool.allocated > pool.capacity() {
            let needed = pool.hash + (pool.capacity() + 1) * pool.slot;
            return fail(format!("preallocating {key}s failed: max {key} memcap reached. Memcap {}, Memuse {needed}.", pool.cap));
        }
        if !pair {
            write(config, &format!("Config: host: preallocated {} hosts of size {}\nConfig: host: {}",
                pool.allocated, pool.slot, pool.usage()))?;
        }
        Ok(pool)
    }

    fn capacity(&self) -> u64 { (self.cap - self.hash) / self.slot }

    pub(super) fn memory(&self) -> crate::stats::Allocation {
        crate::stats::Allocation { memuse: self.hash + self.allocated * self.slot, memcap: self.cap }
    }

    #[cfg(unix)]
    pub(super) fn set_limit(&mut self, value: usize) -> Result<(), usize> {
        let used = self.memory().memuse;
        if value as u64 <= used { return Err(used as usize) }
        self.cap = value as u64;
        Ok(())
    }

    fn usage(&self) -> String {
        let current = self.memory();
        format!("{} memory usage: {} bytes, maximum: {}", self.name, current.memuse, current.memcap)
    }

    pub(super) fn report(&self, config: &Config) -> Result<()> {
        write(config, &format!("Perf: {}: {}", self.name, self.usage()))
    }

    fn bucket(&self, key: Key) -> u32 {
        fn bytes(ip: std::net::IpAddr) -> ([u8; 16], usize) {
            match ip {
                std::net::IpAddr::V4(addr) => {
                    let mut data = [0; 16];
                    data[..4].copy_from_slice(&addr.octets());
                    (data, 4)
                }
                std::net::IpAddr::V6(addr) => (addr.octets(), 16),
            }
        }
        // The C table orders a pair by native word values, then hashes
        // the address bytes in that order.
        let hash = match key {
            Key::Ip(ip) => {
                let (data, size) = bytes(ip);
                crate::lookup3::seeded(&data[..size], false, self.seed)
            }
            Key::Pair(a, b) => {
                let (a, n) = bytes(a);
                let (b, m) = bytes(b);
                let words = |data: [u8; 16]| std::array::from_fn::<_, 4, _>(|i|
                    u32::from_ne_bytes(data.as_chunks::<4>().0[i]));
                let mut data = [0; 32];
                let (first, last) = if words(a) <= words(b) { (&a[..n], &b[..m]) } else { (&b[..m], &a[..n]) };
                data[..first.len()].copy_from_slice(first);
                data[first.len()..n + m].copy_from_slice(last);
                crate::lookup3::seeded(&data[..n + m], false, self.seed)
            }
        };
        hash % ((self.hash / BUCKET) as u32).max(1)
    }

    pub(super) fn full(&self) -> bool { self.active >= self.capacity() }

    pub(super) fn admit(&mut self, key: Key) -> Admission {
        if !self.full() {
            self.allocated = self.allocated.max(self.active + 1);
            return Admission::Spare
        }
        // The reference holds the destination bucket lock while trying
        // to recycle another bucket's tail. Walk only occupied buckets.
        let locked = self.bucket(key);
        let candidate = self.order.range((self.cursor + 1)..).chain(self.order.range(..=self.cursor))
            .find(|(bucket, _)| **bucket != locked)
            .and_then(|(bucket, entries)| entries.last().map(|(stamp, old)| (*bucket, *stamp, *old)));
        let Some((bucket, stamp, old)) = candidate else { return Admission::Unavailable };
        self.cursor = bucket;
        self.remove(old, stamp);
        Admission::Recycle(old)
    }

    pub(super) fn remove(&mut self, key: Key, stamp: i64) {
        let bucket = self.bucket(key);
        if let Some(entries) = self.order.get_mut(&bucket) {
            if entries.remove(&(stamp, key)) { self.active -= 1; }
            if entries.is_empty() { self.order.remove(&bucket); }
        }
    }

    pub(super) fn touch(&mut self, key: Key, stamp: &mut i64) {
        let bucket = self.bucket(key);
        let entries = self.order.entry(bucket).or_default();
        // New entries go at the tail. A lookup moves the entry to the
        // head, independently of any out-of-order capture timestamps.
        self.clock += 1;
        if *stamp != 0 {
            entries.remove(&(*stamp, key));
            *stamp = -self.clock;
        } else {
            self.active += 1;
            *stamp = self.clock;
        }
        entries.insert((*stamp, key));
    }
}
