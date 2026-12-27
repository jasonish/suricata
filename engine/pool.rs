//! Worker-local object pools. A lease can cross a channel, and always
//! returns to its original pool, including when a queued job is dropped.
use std::io;
use std::ops::{Deref, DerefMut};
use std::sync::{Arc, Mutex};

struct Inventory<T> {
    spare: Vec<T>,
    retain: usize,
    outstanding: usize,
}

type Shared<T> = Arc<Mutex<Inventory<T>>>;

/// One independent free list per worker. A zero limit allows growth on
/// demand and retains only the preallocated count. The factory receives the worker index. Returned values retain
/// their contents until the next user resets them.
pub struct Pools<T> {
    workers: Vec<Shared<T>>,
    limit: usize,
    preallocate: usize,
    create: fn(usize) -> T,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Counts {
    pub available: usize,
    pub outstanding: usize,
    pub allocated: usize,
    pub limit: Option<usize>,
}

/// An owned checkout. Dropping the pool before its last lease is safe.
pub struct Lease<T> {
    worker: usize,
    owner: Shared<T>,
    value: Option<T>,
}

impl<T> Pools<T> {
    pub fn new(workers: usize, limit: usize, preallocate: usize, create: fn(usize) -> T) -> io::Result<Self> {
        if limit != 0 && preallocate > limit {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "preallocation exceeds pool limit"))
        }
        let mut pools = Self { workers: Vec::new(), limit, preallocate, create };
        pools.workers.try_reserve_exact(workers).map_err(io::Error::other)?;
        for _ in 0..workers { pools.expand()?; }
        Ok(pools)
    }

    /// Add a worker without invalidating outstanding leases.
    pub fn expand(&mut self) -> io::Result<usize> {
        let worker = self.workers.len();
        self.workers.try_reserve(1).map_err(io::Error::other)?;
        let mut spare = Vec::new();
        spare.try_reserve_exact(self.preallocate).map_err(io::Error::other)?;
        spare.resize_with(self.preallocate, || (self.create)(worker));
        let retain = if self.limit == 0 { self.preallocate } else { self.limit };
        self.workers.push(Arc::new(Mutex::new(Inventory { spare, retain, outstanding: 0 })));
        Ok(worker)
    }

    pub fn counts(&self, worker: usize) -> Option<Counts> {
        let pool = self.workers.get(worker)?.lock().unwrap();
        Some(Counts { available: pool.spare.len(), outstanding: pool.outstanding,
            allocated: pool.spare.len() + pool.outstanding, limit: (self.limit != 0).then_some(self.limit) })
    }

    /// A missing or saturated worker cannot provide a lease. Reserve the
    /// return slot here so that dropping a lease never allocates.
    pub fn get(&self, worker: usize) -> Option<Lease<T>> {
        let owner = self.workers.get(worker)?;
        let mut pool = owner.lock().unwrap();
        let outstanding = pool.outstanding.checked_add(1)?;
        if self.limit != 0 && outstanding > self.limit { return None }
        if pool.spare.is_empty() {
            let target = outstanding.min(pool.retain);
            pool.spare.try_reserve(target).ok()?;
        }
        let value = pool.spare.pop();
        pool.outstanding = outstanding;
        drop(pool);
        // The factory can unwind. Keep the reservation in the lease so
        // its destructor releases it even when initialization fails.
        let mut lease = Lease { worker, owner: Arc::clone(owner), value };
        if lease.value.is_none() { lease.value = Some((self.create)(worker)); }
        Some(lease)
    }
}

impl<T> Lease<T> {
    pub fn worker(&self) -> usize { self.worker }
}

impl<T> Deref for Lease<T> {
    type Target = T;
    fn deref(&self) -> &T { self.value.as_ref().unwrap() }
}

impl<T> DerefMut for Lease<T> {
    fn deref_mut(&mut self) -> &mut T { self.value.as_mut().unwrap() }
}

impl<T> Drop for Lease<T> {
    fn drop(&mut self) {
        let mut pool = self.owner.lock().unwrap();
        pool.outstanding -= 1;
        if pool.spare.len() < pool.retain {
            if let Some(value) = self.value.take() { pool.spare.push(value); }
        }
    }
}

#[cfg(test)]
mod legacy;
