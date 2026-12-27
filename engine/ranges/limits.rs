//! Account the range index separately from streamed HTTP body bytes.
//! The global table holds its preallocation, dynamically added entries,
//! and blocks waiting for earlier portions of a file.
use crate::config::size::byte_size;
use crate::logging::write;
use crate::stats::Allocation;
use anyhow::Result;
use std::collections::BTreeMap;

const BUCKET: u64 = 64;
const ENTRY: u64 = if cfg!(target_pointer_width = "64") { 152 } else { 92 };
const DEFAULT_CAP: u64 = 100 * 1024 * 1024;
const PREFIX: &str = "app-layer.protocols.http.byterange";

type Config = BTreeMap<String, String>;

pub(super) struct Limits {
    pub(super) timeout: i64,
    slots: u64,
    pub(super) memory: Allocation,
    enabled: bool,
}

impl Default for Limits {
    fn default() -> Self {
        Self::new(256, 1000, DEFAULT_CAP, 60)
    }
}

impl Limits {
    fn new(rows: u32, prealloc: u32, memcap: u64, timeout: u32) -> Self {
        let slots = u64::from(prealloc);
        let memuse = u64::from(rows) * BUCKET + slots * ENTRY;
        Self { timeout: i64::from(timeout), slots, enabled: rows > 0, memory: Allocation { memuse, memcap } }
    }

    pub(super) fn load(config: &Config) -> Result<Self> {
        let get = |name: &str| config.get(&format!("{PREFIX}.{name}"));
        let mut timeout = 60;
        if let Some(value) = get("timeout") {
            timeout = match value.parse::<u32>() {
                Ok(n) => n,
                Err(_) => {
                    write(config, &format!("Warning: app-layer-htp-range: timeout value cannot be deduced: {value}, resetting to default"))?;
                    0
                }
            };
        }
        let number = |name: &str, default: u32| -> Result<u32> {
            let Some(value) = get(name) else { return Ok(default) };
            if let Ok(n) = value.parse::<u32>() { return Ok(n) }
            write(config, &format!("Warning: thash: Invalid conf entry found for \"{PREFIX}.{name}\".  Using default value of \"{default}\"."))?;
            Ok(default)
        };
        let rows = number("hash-size", 256)?;
        let prealloc = number("prealloc", 1000)?;
        let cap = match get("memcap").map(|s| byte_size(s)) {
            None => DEFAULT_CAP,
            Some(Ok(bytes)) => bytes as u64,
            Some(Err(_)) => {
                let value = get("memcap").unwrap();
                write(config, &format!("Warning: app-layer-htp-range: memcap value cannot be deduced: {value}, resetting to default"))?;
                write(config, &format!("Error: thash: Error parsing {PREFIX}.memcap from conf file - {value}.  Killing engine"))?;
                return Ok(Self::new(0, 0, 0, 0))
            }
        };
        let limits = Self::new(rows, prealloc, cap, timeout);
        let hash = u64::from(rows) * BUCKET;
        if hash > cap {
            write(config, &format!("Error: thash: allocating hash failed: max hash memcap is smaller than projected hash size. Memcap: {cap}, Hash table size {hash}. Calculate total hash size by multiplying \"hash-size\" with {BUCKET}, which is the hash bucket size."))?;
        } else if limits.memory.memuse > cap {
            let needed = hash + ((cap - hash) / ENTRY + 1) * ENTRY;
            write(config, &format!("Error: thash: preallocating data failed: max thash memcap reached. Memcap {cap}, Memuse {needed}."))?;
        } else if rows != 0 {
            return Ok(limits)
        }
        // The range table is optional. No allocations can be made if
        // its initialization failed. Other HTTP inspection stays active.
        Ok(Self::new(0, 0, 0, 0))
    }

    pub(super) fn slot(&mut self, active: usize) -> bool {
        if (active as u64) < self.slots { return true }
        if ENTRY > self.free() { return false }
        self.slots += 1;
        self.memory.memuse += ENTRY;
        true
    }

    pub(super) fn free(&self) -> u64 {
        if !self.enabled { return 0 }
        if self.memory.memcap == 0 { return u64::MAX }
        self.memory.memcap - self.memory.memuse
    }
}
