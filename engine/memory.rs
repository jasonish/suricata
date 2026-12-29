//! Memory charges that are released automatically with their owning objects.
use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};

#[derive(Clone)]
pub(crate) struct Pool(Arc<Usage>);

struct Usage {
    limit: AtomicUsize,
    used: AtomicUsize,
}

impl Pool {
    pub(crate) fn new(limit: usize) -> Self {
        Self(Arc::new(Usage { limit: AtomicUsize::new(if limit == 0 { usize::MAX } else { limit }),
            used: AtomicUsize::new(0) }))
    }

    pub(crate) fn limit(&self) -> usize { self.0.limit.load(Ordering::Relaxed) }

    // Only the control thread changes a ceiling. Admissions recheck
    // after a successful reservation to cover a concurrent reduction.
    #[cfg(unix)]
    pub(crate) fn set_limit(&self, value: usize) -> Result<(), usize> {
        let limit = if value == 0 { usize::MAX } else { value };
        let used = self.used();
        if used >= limit { return Err(used) }
        let prior = self.0.limit.swap(limit, Ordering::SeqCst);
        let used = self.0.used.load(Ordering::SeqCst);
        if used >= limit {
            self.0.limit.store(prior, Ordering::SeqCst);
            return Err(used)
        }
        Ok(())
    }

    // Defrag tracks a single logical table. Multiple packet readers
    // report their high water marks against the same reservation.
    pub(crate) fn observe(&self, bytes: usize) {
        if bytes > self.used() { self.0.used.fetch_max(bytes, Ordering::Relaxed); }
    }

    pub(crate) fn used(&self) -> usize { self.0.used.load(Ordering::Relaxed) }

    pub(crate) fn tracker(&self) -> Charge { Charge { pool: self.clone(), bytes: 0 } }

    pub(crate) fn claim(&self, bytes: usize) -> Option<Charge> {
        let mut charge = self.tracker();
        charge.grow(bytes).then_some(charge)
    }
}

pub(crate) struct Charge {
    pool: Pool,
    bytes: usize,
}

impl Charge {
    pub(crate) fn limit(&self) -> usize { self.pool.limit() }

    #[cfg(test)]
    pub(crate) fn bytes(&self) -> usize { self.bytes }

    pub(crate) fn resize(&mut self, target: usize) -> bool {
        if target > self.bytes { return self.grow(target - self.bytes) }
        if target < self.bytes { self.release(self.bytes - target); }
        true
    }

    pub(crate) fn grow(&mut self, amount: usize) -> bool {
        let usage = &self.pool.0;
        let mut used = usage.used.load(Ordering::Relaxed);
        loop {
            if amount > self.limit().saturating_sub(used) { return false }
            match usage.used.compare_exchange_weak(used, used + amount, Ordering::SeqCst, Ordering::Relaxed) {
                Ok(_) if used + amount > usage.limit.load(Ordering::SeqCst) => {
                    usage.used.fetch_sub(amount, Ordering::Relaxed);
                    return false
                }
                Ok(_) => break,
                Err(current) => used = current,
            }
        }
        self.bytes += amount;
        true
    }

    // Some callers receive an already allocated buffer with a successful
    // reservation. Include it in this owner's charge for later admissions.
    pub(crate) fn account_allocated(&mut self, amount: usize) {
        self.pool.0.used.fetch_add(amount, Ordering::Relaxed);
        self.bytes += amount;
    }

    pub(crate) fn release(&mut self, amount: usize) {
        self.bytes -= amount;
        self.pool.0.used.fetch_sub(amount, Ordering::Relaxed);
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        if self.bytes > 0 { self.release(self.bytes); }
    }
}

#[cfg(all(test, unix))]
#[test]
fn a_limit_change_applies_to_existing_reservations() {
    let pool = Pool::new(1000);
    let mut held = pool.clone().claim(900).unwrap();
    assert_eq!(pool.set_limit(900), Err(900));
    assert_eq!(held.limit(), 1000);
    pool.set_limit(950).unwrap();
    assert!(!held.grow(51));
    assert!(held.grow(50));
    pool.set_limit(0).unwrap();
    assert!(held.grow(1001));
    drop(held);
    assert_eq!(pool.used(), 0);
}

#[test]
fn workers_return_tcp_state_to_the_shared_limit() {
    let pool = Pool::new(1024);
    let worker = pool.clone();
    let mut charge = pool.claim(900).unwrap();
    assert!(worker.claim(125).is_none());
    assert!(!charge.grow(usize::MAX));
    charge.release(100);
    let other = worker.claim(224).unwrap();
    assert_eq!(pool.used(), 1024);
    drop(other);
    assert!(charge.grow(224));
    drop(charge);
    assert_eq!(pool.used(), 0);
}

// The worker's TCP session and segment caches share the same policy.
// A slot can be reused immediately from the cache. Additional returns
// wait for a batch transfer to the pool, whose free list is bounded by
// its initial reservation. Only overflow slots release the memory cap.
#[derive(Default)]
pub(crate) struct TcpCache {
    cached: std::cell::Cell<usize>,
    returns: std::cell::Cell<usize>,
    free: std::cell::Cell<usize>,
    vacant: std::cell::Cell<usize>,
}

pub(crate) enum Allocation { Cached, Pooled, New }

impl TcpCache {
    const BATCH: usize = 64;

    pub(crate) fn preallocate(&self, count: usize) { self.free.set(count); }

    pub(crate) fn acquire(&self) -> Allocation {
        if self.cached.get() != 0 {
            self.cached.set(self.cached.get() - 1);
            Allocation::Cached
        } else if self.free.get() != 0 {
            self.free.set(self.free.get() - 1);
            self.vacant.set(self.vacant.get() + 1);
            Allocation::Pooled
        } else {
            Allocation::New
        }
    }

    #[must_use]
    pub(crate) fn recycle(&self, count: usize) -> usize {
        let restored = count.min(self.vacant.get());
        self.vacant.set(self.vacant.get() - restored);
        self.free.set(self.free.get() + restored);
        count - restored
    }

    #[must_use]
    pub(crate) fn release(&self, count: usize) -> usize {
        let kept = count.min(Self::BATCH - self.cached.get());
        self.cached.set(self.cached.get() + kept);
        if count == kept { return 0 }
        // A full batch is flushed by the *next* return.
        let queued = self.returns.get() + (count - kept);
        let flushed = (queued - 1) / Self::BATCH * Self::BATCH;
        self.returns.set(queued - flushed);
        self.recycle(flushed)
    }

    #[cfg(test)]
    pub(crate) fn cached(&self) -> usize { self.cached.get() }
}

#[test]
fn tcp_worker_cache_drains_only_when_another_return_arrives() {
    let cache = TcpCache::default();
    cache.preallocate(8);
    for _ in 0..8 { assert!(matches!(cache.acquire(), Allocation::Pooled)); }
    for _ in 8..193 { assert!(matches!(cache.acquire(), Allocation::New)); }
    assert_eq!(cache.release(128), 0);
    assert_eq!(cache.release(1), 56);
    assert_eq!(cache.release(64), 64);
    for _ in 0..64 { assert!(matches!(cache.acquire(), Allocation::Cached)); }
    for _ in 0..8 { assert!(matches!(cache.acquire(), Allocation::Pooled)); }
    assert!(matches!(cache.acquire(), Allocation::New));
    assert_eq!(cache.recycle(9), 1);
}
