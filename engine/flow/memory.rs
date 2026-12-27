//! Flow admission and spare capacity. Use the reference release's logical
//! bucket and base flow charges for the operator's byte settings. The Rust
//! tree has no fixed bucket allocation, and spares are a reservation, so
//! neither a huge hash size nor prealloc needs an eager allocation.
use super::*;
use std::sync::{Arc, atomic::{AtomicU32, AtomicUsize, Ordering}};
use crate::stats::flows::Admission;

const BLOCK: usize = 100;

/// The shared reservation holds logical base slots. Actual packet state
/// is allocated lazily by the owning worker under the flow byte budget.
pub(super) struct Spares {
    available: AtomicUsize,
    prune: AtomicU32,
}

impl Spares {
    fn take(&self) -> usize {
        let mut available = self.available.load(Ordering::Relaxed);
        while available != 0 {
            let count = available.min(BLOCK);
            match self.available.compare_exchange_weak(available, available - count, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => return count,
                Err(current) => available = current,
            }
        }
        0
    }
}

const BUCKET: usize = 64;
pub(super) const BASE: usize = 296;

#[derive(Clone, Copy)]
pub(super) struct Capacity {
    pub(super) bytes: usize,
    hash: usize,
    prealloc: usize,
    target: usize,
    expanded: usize,
    recovery: usize,
}

impl Capacity {
    pub(super) fn load(config: &BTreeMap<String, String>, bytes: usize, expanded: usize) -> Result<Self> {
        let buckets = config.get("flow.hash-size").map_or("65536", String::as_str)
            .trim().parse::<u32>().ok().filter(|&n| n != 0)
            .ok_or_else(|| anyhow::anyhow!("invalid flow.hash-size, expected 1-4294967295"))?;
        let hash = (buckets as usize).checked_mul(BUCKET)
            .ok_or_else(|| anyhow::anyhow!("flow.hash-size exceeds address space"))?;
        let slots = bytes.saturating_sub(hash) / BASE;
        ensure!(slots > 0, "flow.memcap must accommodate the flow hash and at least one flow");
        let prealloc = config.get("flow.prealloc").and_then(|s| s.trim().parse::<u32>().ok())
            .unwrap_or(10000) as usize;
        let recovery = config.get("flow.emergency-recovery").and_then(|s| s.trim().parse().ok())
            .filter(|n| (1..=100).contains(n)).unwrap_or(30);
        // The initial pool is built in whole blocks, even when the
        // requested count is smaller. Never charge beyond the memcap.
        let full = prealloc.div_ceil(BLOCK).saturating_mul(BLOCK);
        let target = prealloc;
        let prealloc = if full <= slots { full } else { prealloc.min(slots) };
        Ok(Self { bytes, hash, prealloc, target, expanded, recovery })
    }

    pub(super) fn spares(self) -> Arc<Spares> {
        Arc::new(Spares { available: AtomicUsize::new(self.prealloc), prune: AtomicU32::new(0) })
    }

    // There is no bucket array in the Rust table. A bounded portion of
    // that reservation can keep frequently used tuples expanded. Allow
    // for partially occupied tree nodes and never allocate eagerly.
    pub(super) fn cache_limit(self) -> usize {
        (self.hash / self.expanded / 2).min(512)
    }

    #[cfg(unix)]
    pub(super) fn initial(self) -> usize { self.hash + self.prealloc * BASE }

    pub(super) fn rows(self) -> usize { self.hash / BUCKET }

    pub(super) fn slots(self) -> usize {
        (self.bytes - self.hash) / BASE
    }

    pub(super) fn partition(self, i: usize, n: usize) -> Self {
        // Split complete slots first. Rounding each worker's byte budget
        // separately would lose slots when the worker count changes.
        let part = |x: usize| x / n + usize::from(i < x % n);
        let hash = part(self.hash);
        let bytes = hash + part(self.slots()) * BASE + part((self.bytes - self.hash) % BASE);
        Self { bytes, hash, prealloc: part(self.prealloc), ..self }
    }
}

#[derive(Default)]
pub(super) struct Pressure {
    local: usize,
    retry_after: Option<i64>,
    admission: Admission,
    reserved: usize,
    recovery_ticks: u8,
    pub(super) emergency: bool,
    pub(super) entered: u64,
    pub(super) recovered: u64,
}

impl Pressure {
    fn refill(&mut self, pool: &Spares, second: i64) {
        if self.local != 0 || (self.emergency && self.retry_after.is_some_and(|t| t >= second)) { return }
        self.local = pool.take();
        self.admission.sync += 1;
        self.admission.borrowed += self.local as u64;
        if self.local == 0 {
            self.admission.empty += 1;
            if self.emergency { self.retry_after = Some(second); }
        } else if self.local < BLOCK {
            self.admission.incomplete += 1;
        }
    }

    pub(super) fn acquire(&mut self, pool: &Spares, second: i64) {
        self.refill(pool, second);
        self.local = self.local.saturating_sub(1);
    }

    pub(super) fn release(&mut self, pool: &Spares, recycle: bool) {
        let slots = if recycle { 1 } else {
            self.local += 1;
            if self.local < BLOCK * 2 { return }
            self.local -= BLOCK;
            BLOCK
        };
        pool.available.fetch_add(slots, Ordering::Relaxed);
        self.admission.returned += slots as u64;
    }
}

impl Table {
    pub(crate) fn admission(&self) -> Admission {
        Admission { initial: self.policy.current_capacity().prealloc as u64, ..self.pressure.admission }
    }

    fn resident(&self) -> usize {
        // The active record can acquire parser state during inspection,
        // before the next lookup reclassifies it in prepare().
        let mut compact = self.cached;
        if let Some(flow) = self.pending.as_ref().or_else(|| self.active.as_ref().and_then(|key| self.flows.get(key)).map(Box::as_ref)) {
            compact = compact - usize::from(flow.cached) + usize::from(compact::eligible(flow));
        }
        let cap = self.policy.current_capacity();
        // Detached worker timeouts still own their state until the
        // local logger drains them. Do not admit a new flow into that
        // space while a previous row is waiting for delivery.
        let full = self.flows.len() + usize::from(self.pending.is_some()) - compact;
        cap.hash + (self.datagrams.len() + compact + self.local_compact) * BASE +
            (full + self.local.len() - self.local_compact) * cap.expanded + self.address_usage()
    }

    fn address_usage(&self) -> usize {
        self.addresses.as_ref().map_or(0, crate::memory::Pool::used)
    }

    pub(super) fn address_room(&self, key: &Key) -> usize {
        let cap = self.policy.current_capacity();
        let extra = if self.pending.is_some() || self.flows.contains_key(key) { 0 }
            else if self.active.is_some() && self.policy.rate.is_none() { BASE }
            else { cap.expanded };
        let floor = cap.hash + cap.prealloc * BASE + self.address_usage();
        cap.bytes.saturating_sub(self.resident().saturating_add(extra).max(floor))
    }

    pub fn usage(&mut self) -> (usize, usize) {
        // A sample closes the packet. Classify its last active flow once
        // before the admission and pressure checks for the next packet.
        self.settle();
        let cap = self.policy.current_capacity();
        let floor = cap.hash + cap.prealloc * BASE + self.address_usage();
        let high = self.pressure.reserved.max(floor).max(self.resident()).min(cap.bytes);
        if self.reservation.reserve_to(high) { self.pressure.reserved = high; }
        (high, cap.bytes)
    }

    // FlowSparePoolUpdate runs once per manager tick, before expiring
    // rows. The target is the requested preallocation, not its rounded
    // startup size. Reserve memory before publishing new slots. A worker
    // can borrow a block concurrently, so abandon a stale adjustment.
    pub(super) fn balance_spares(&mut self, pressure: u32) -> u32 {
        let pool = &self.policy.spares.available;
        let target = self.policy.capacity.target;
        let available = pool.load(Ordering::Relaxed);
        let percent = (available as u64 * 100) / target.max(1) as u64;
        if (90..=110).contains(&percent) { return pressure }
        let cap = self.policy.current_capacity();
        let floor = cap.hash + cap.prealloc * BASE + self.address_usage();
        let used = self.resident().max(floor);
        let old = self.pressure.reserved;
        if available < target {
            // The final block can be partially filled at the memcap.
            let blocks = (target - available) / BLOCK + 1;
            let size = old.max(used);
            let add = blocks.saturating_mul(BLOCK).min(cap.bytes.saturating_sub(size) / BASE);
            if add == 0 { return pressure }
            let new = size + add * BASE;
            if !self.reservation.reserve_to(new) { return pressure }
            if pool.compare_exchange(available, available + add, Ordering::Relaxed, Ordering::Relaxed).is_err() {
                self.reservation.release(new - old);
                return pressure
            }
            self.pressure.reserved = new;
            self.pressure.admission.replenished += add as u64;
        } else {
            // Return one tenth of the excess, in complete blocks.
            let count = ((available - target) / 10).min(old.saturating_sub(used) / BASE);
            let remove = count / BLOCK * BLOCK;
            if remove == 0 || pool.compare_exchange(available, available - remove,
                    Ordering::Relaxed, Ordering::Relaxed).is_err() {
                return pressure
            }
            self.reservation.release(remove * BASE);
            self.pressure.reserved -= remove * BASE;
            self.pressure.admission.reclaimed += remove as u64;
        }
        let mut sample = crate::driver::Memory::default();
        sample.include(self.policy.flow_memory.used(), self.policy.flow_memory.limit());
        pressure.max(sample.pressure)
    }

    pub fn full(&self) -> bool {
        self.policy.current_capacity().bytes.saturating_sub(self.resident()) < BASE
    }

    pub fn emergencies(&self) -> (u64, u64) {
        (self.pressure.entered, self.pressure.recovered)
    }

    fn emergency(&mut self, on: bool) {
        self.pressure.emergency = on;
        self.pressure.recovery_ticks = 0;
        if on { self.pressure.entered += 1; } else { self.pressure.recovered += 1; }
        self.deadlines.clear();
        for (&key, f) in &mut self.flows {
            f.deadline = self.policy.deadline(f, on);
            f.scheduled = f.deadline;
            self.deadlines.insert((f.scheduled, key));
        }
        self.datagrams.refresh(&self.policy, on);
    }

    // FlowManager counts consecutive work units above the configured
    // percentage of shared spares. A local worker cache cannot satisfy
    // the recovery condition for the rest of the workers.
    pub(super) fn manager_recover(&mut self) {
        if !self.pressure.emergency { return }
        let pool = &self.policy.spares;
        let cap = self.policy.capacity;
        let count = pool.available.load(Ordering::Relaxed);
        if count as u64 * 100 / cap.target.max(1) as u64 > cap.recovery as u64 {
            self.pressure.recovery_ticks += 1;
            if self.pressure.recovery_ticks >= 30 { self.emergency(false); }
        } else {
            self.pressure.recovery_ticks = 0;
        }
    }

    // Standalone tables without a manager reclaim entries synchronously.
    pub(super) fn recover(&mut self) {
        if !self.pressure.emergency { return }
        let cap = self.policy.current_capacity();
        let free = cap.bytes.saturating_sub(self.resident()) / BASE;
        if free >= (cap.prealloc.max(1) * cap.recovery).div_ceil(100) {
            self.emergency(false);
        }
    }

    /// An exhausted table must still deliver packets on existing flows.
    /// Err means the packet has no flow, and can still match packet rules.
    pub fn reserve(&mut self, p: &Packet, now: DateTime<Utc>) -> Result<Option<Flow>, ()> {
        if p.is_ipv4_error() { return Ok(None) }
        // With room for even a new full record, track_filtered can do
        // the only key construction and lookup. Memory pressure still
        // needs the exact tuple and its admission charge below.
        let cap = self.policy.current_capacity();
        if cap.bytes.saturating_sub(self.resident()) >= cap.expanded.max(BASE) {
            return Ok(None)
        }
        let key = Key::new(p, self.policy.vlan, self.policy.recursion);
        self.prepare(&key);
        if self.flows.contains_key(&key) { return Ok(None) }
        let charge = if self.active.is_some() && self.policy.rate.is_none() {
            BASE
        } else {
            cap.expanded
        };
        let available = cap.bytes.saturating_sub(self.resident());
        if available >= charge { return Ok(None) }
        self.pressure.refill(&self.policy.spares, now.timestamp());
        if !self.pressure.emergency { self.emergency(true); }

        // FlowGetUsedFlow advances the shared cursor by five, then
        // visits up to six consecutive row heads. An occupied row
        // whose newest entry is still active counts as a rejection.
        const TRIES: u32 = 5;
        let rows = self.policy.capacity.rows();
        // FlowGetFlowFromHash still holds the incoming bucket lock
        // throughout admission. It cannot reclaim a neighbour there.
        let held = key.tuple_hash(self.policy.hash_seed) as usize % rows;
        let cursor = self.policy.spares.prune.fetch_add(TRIES, Ordering::Relaxed);
        let mut index = cursor as usize % rows;
        for tried in 1..=TRIES + 1 {
            index = if index + 1 == rows { 0 } else { index + 1 };
            if index == held {
                self.pressure.admission.busy += 1;
                continue
            }
            let Some(key) = self.rows.head(index) else { continue };
            let small = available + BASE >= charge;
            let eligible = if let Some(flow) = self.flows.get(&key) {
                let seconds = match flow.state() {
                    "new" => 1,
                    "established" => 5,
                    "closed" => 3,
                    _ => 29,
                };
                (!flow.cached || small) && now.timestamp() - flow.end.timestamp() > seconds
            } else {
                small && self.datagrams.evictable(&key, now)
            };
            if eligible {
                self.pressure.admission.evaluated += u64::from(tried);
                return Ok(self.remove_key(&key, Removal::Worker("forced")))
            }
            self.pressure.admission.rejected += 1;
        }
        // Include the terminating test on a failed scan.
        self.pressure.admission.evaluated += u64::from(TRIES + 2);
        Err(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool(target: usize, slots: usize) -> Table {
        let config = [
            ("flow.hash-size".into(), "1".into()),
            ("flow.prealloc".into(), target.to_string()),
            ("flow.memcap".into(), (BUCKET + BASE * slots).to_string()),
        ].into();
        let mut table = Table::new(Policy::from_config(&config).unwrap());
        table.usage();
        table
    }

    #[test]
    fn manager_replenishes_then_trims_spares_in_blocks() {
        let mut table = pool(10000, 20000);
        let pool = table.policy.spares.clone();
        for _ in 0..1000 { table.pressure.acquire(&pool, 1); }
        table.balance_spares(0);
        assert_eq!(pool.available.load(Ordering::Relaxed), 9000);
        assert_eq!(table.usage().0, BUCKET + BASE * 10000);
        for _ in 0..100 { table.pressure.acquire(&pool, 2); }
        // A shortage of 11 full blocks requests a twelfth.
        assert_eq!(table.balance_spares(0), 56);
        assert_eq!(pool.available.load(Ordering::Relaxed), 10100);
        assert_eq!(table.usage().0, BUCKET + BASE * 11200);
        for _ in 0..1100 { table.pressure.release(&pool, true); }
        for count in [11100, 11000, 11000] {
            table.balance_spares(0);
            assert_eq!(pool.available.load(Ordering::Relaxed), count);
            assert_eq!(table.usage().0, BUCKET + BASE * count);
            assert_eq!(table.policy.flow_memory.used(), table.usage().0);
        }
        assert_eq!(table.admission().replenished, 1200);
        assert_eq!(table.admission().reclaimed, 200);
    }

    #[test]
    fn emergency_recovery_needs_consecutive_healthy_passes() {
        let mut table = pool(1000, 1000);
        let spares = table.policy.spares.clone();
        table.emergency(true);
        for _ in 0..29 { table.manager_recover(); }
        assert_eq!(table.emergencies(), (1, 0));
        // Exactly 30 percent resets the streak. Returning one more
        // block starts it again.
        for _ in 0..700 { table.pressure.acquire(&spares, 0); }
        table.manager_recover();
        for _ in 0..100 { table.pressure.release(&spares, true); }
        for _ in 0..29 { table.manager_recover(); }
        assert!(table.pressure.emergency);
        table.manager_recover();
        assert!(!table.pressure.emergency);
        assert_eq!(table.emergencies(), (1, 1));
    }

    #[test]
    fn manager_preserves_requested_target_and_limits_the_last_block() {
        for (target, limit, added) in [(0, 500, 0), (20, 500, 100), (100, 137, 37)] {
            let mut table = pool(target, limit);
            let pool = table.policy.spares.clone();
            table.pressure.acquire(&pool, 1);
            table.balance_spares(0);
            assert_eq!(pool.available.load(Ordering::Relaxed), added);
            assert_eq!(table.admission().replenished, added as u64);
            let (_, cap) = table.usage();
            assert!(table.policy.flow_memory.used() <= cap);
        }
    }
}
