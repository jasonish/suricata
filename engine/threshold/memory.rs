//! Accounting in the reference table's units. The Rust maps grow on
//! demand, but the configured cap includes buckets and spare entries.
use super::*;
use crate::config::{integer, size::byte_size};

const ROW: u64 = 64;
const ENTRY: u64 = if cfg!(target_pointer_width = "64") { 168 } else { 144 };
const CACHE_FIXED: u64 = if cfg!(target_pointer_width = "64") { 136 } else { 104 };
const CACHE_ENTRY: u64 = if cfg!(target_pointer_width = "64") { 88 } else { 60 };

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Limits {
    pub(super) cache: usize,
    pub(super) cap: u64,
    buckets: u64,
    prealloc: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self { cache: 256, cap: BITMAP_BUDGET as u64, buckets: 16384 * ROW, prealloc: 1000 }
    }
}

impl Limits {
    pub(crate) fn load(config: &BTreeMap<String, String>) -> Result<Self> {
        let mut limits = Self::default();
        let get = |key| config.get(key).map(String::as_str);
        if let Some(n) = get("detect.thresholds.cache.max-entries").and_then(integer) {
            ensure!((256..=1048576).contains(&n), "Invalid value for detect.thresholds.cache.max-entries");
            limits.cache = n as usize;
        }
        if let Some(n) = get("detect.thresholds.hash-size").and_then(integer) {
            ensure!((256..=i64::from(i32::MAX)).contains(&n), "detect.thresholds.hash-size out of range");
            limits.buckets = n as u64 * ROW;
        }
        if let Some(value) = get("detect.thresholds.memcap") {
            limits.cap = byte_size(value).context("Error parsing detect.thresholds.memcap")? as u64;
            if limits.cap == 0 { limits.cap = 32 << 20; }
        }
        // THashInitConfig applies these generic table overrides last.
        if let Some(value) = get("thresholds.memcap") {
            limits.cap = byte_size(value).context("Error parsing thresholds.memcap")? as u64;
        }
        if let Some(n) = get("thresholds.hash-size").and_then(|s| s.parse::<u32>().ok()) {
            limits.buckets = u64::from(n) * ROW;
        }
        if let Some(n) = get("thresholds.prealloc").and_then(|s| s.parse::<u32>().ok()) {
            limits.prealloc = u64::from(n);
        }
        ensure!(limits.buckets <= limits.cap, "max hash memcap is smaller than projected hash size");
        ensure!(limits.minimum() <= limits.cap, "preallocating data failed: max thash memcap reached");
        Ok(limits)
    }

    fn minimum(self) -> u64 { self.buckets + self.prealloc * ENTRY }

    pub(crate) fn disable_cache(&mut self) { self.cache = 0; }

    pub(crate) fn ordered(self, queues: usize) -> Usage {
        // The ordered path accounts for the configured queue reservations
        // but has one local cache and no worker reports to merge.
        let mut usage = self.usage(1);
        usage.cache_base *= queues as u64;
        usage
    }

    pub(crate) fn usage(self, workers: usize) -> Usage {
        let base = if self.cache == 0 { 0 } else {
            CACHE_FIXED + (self.cache.next_power_of_two() * size_of::<usize>()) as u64
        };
        Usage { limits: self, allocated: self.minimum(), cache_base: base * workers as u64,
            local: None, workers: (workers > 1 && self.cache > 0).then(|| Vec::with_capacity(workers)) }
    }
}

/// Trackers and distinct-port bitmaps share one cap. A worker cannot
/// infer current bitmap usage from its own allocations since another
/// worker can expire its trackers. Serialize changes with the window.
#[derive(Default)]
pub(super) struct Shared {
    allocated: u64,
    bitmaps: usize,
}

impl Shared {
    pub(super) fn release(&mut self, bytes: usize) {
        self.bitmaps = self.bitmaps.saturating_sub(bytes);
    }

    pub(super) fn sample(&self, stats: &mut Stats) {
        stats.thresholds.allocated = stats.thresholds.allocated.max(self.allocated);
        stats.bitmap_memuse = self.bitmaps;
    }

    pub(super) fn update<T>(&mut self, stats: &mut Stats, run: impl FnOnce(&mut Stats) -> T) -> T {
        self.sample(stats);
        let value = run(stats);
        self.allocated = stats.thresholds.allocated;
        self.bitmaps = stats.bitmap_memuse;
        value
    }
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Usage {
    pub(super) limits: Limits,
    allocated: u64,
    cache_base: u64,
    // A stats snapshot can share the local cache until the next update.
    local: Option<Arc<cache::Cache>>,
    workers: Option<Vec<cache::Report>>,
}

impl Default for Usage {
    fn default() -> Self { Limits::default().usage(1) }
}

impl Usage {
    pub(super) fn cache(&mut self) -> &mut cache::Cache {
        Arc::make_mut(self.local.get_or_insert_with(Arc::default))
    }

    pub(crate) fn reset_cache(&mut self) {
        if let Some(cache) = &mut self.local { Arc::make_mut(cache).clear(); }
    }

    fn local_report(&self) -> cache::Report {
        self.local.as_ref().map_or_else(cache::Report::default, |c| c.report())
    }

    pub(crate) fn merge(&mut self, part: &Self) {
        self.allocated = self.allocated.max(part.allocated);
        if let Some(workers) = &mut self.workers {
            workers.push(part.local_report());
        } else {
            // A single worker can publish its cache snapshot directly.
            self.local.clone_from(&part.local);
        }
    }

    pub(crate) fn report(&self, config: &BTreeMap<String, String>) -> Result<()> {
        if self.limits.cache == 0 || !crate::logging::performance(config, "detect") { return Ok(()) }
        let Some(workers) = &self.workers else {
            return rules::log_load(config, &self.local_report().message())
        };
        let lines: Vec<_> = workers.iter().map(|r| r.message()).collect();
        rules::log_load(config, &lines.join("
"))
    }

    pub(super) fn reserve(&mut self, entries: usize, bitmaps: usize) -> bool {
        let needed = self.limits.buckets + entries as u64 * ENTRY;
        // Reuse preallocated or previously released tracker slots without
        // charging the cap again, even on bitmap allocation failure.
        if needed <= self.allocated { return true }
        if needed > self.limits.cap.saturating_sub(bitmaps as u64) { return false }
        self.allocated = needed;
        true
    }

    pub(super) fn bitmap_fits(&self, used: usize) -> bool {
        self.allocated + BITMAP_BYTES as u64 <= self.limits.cap.saturating_sub(used as u64)
    }

    pub(crate) fn counters(&self, stats: &Stats) -> serde_json::Value {
        let cached = self.local_report().entries + self.workers.iter().flatten().map(|r| r.entries).sum::<usize>();
        serde_json::json!({"memuse": self.allocated + stats.bitmap_memuse as u64,
            "memcap": self.limits.cap,
            "cache": {"memuse": self.cache_base + cached as u64 * CACHE_ENTRY},
            "bitmap_memuse": stats.bitmap_memuse, "bitmap_alloc_fail": stats.bitmap_alloc_fail})
    }
}
