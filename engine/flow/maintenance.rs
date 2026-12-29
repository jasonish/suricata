//! Manage the two expiry indexes without sending parser or stream
//! objects away from the worker that owns their allocation budget.
mod rows;

pub(super) use rows::Rows;
use super::{compact, Key, Policy, Table};
use crate::affinity::{Settings, MANAGEMENT};
use anyhow::{ensure, Result};
use chrono::{DateTime, Utc};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::{mpsc, Arc, atomic::{AtomicUsize, Ordering}};
use std::thread;

type Job = Box<dyn FnOnce() + Send>;

/// Each queue has a fixed capacity. Closing all queues before joining
/// also covers a partial startup failure.
pub(crate) struct Pool {
    queues: Vec<mpsc::SyncSender<Job>>,
    threads: Vec<thread::JoinHandle<()>>,
    next: AtomicUsize,
}

impl Pool {
    pub(crate) fn start(name: &str, count: usize, capacity: usize, placement: &mut Settings) -> io::Result<Self> {
        let mut pool = Self { queues: Vec::new(), threads: Vec::new(), next: AtomicUsize::new(0) };
        for i in 1..=count {
            let (tx, rx) = mpsc::sync_channel::<Job>(capacity);
            let binding = placement.assign(MANAGEMENT, None);
            let label = if name == "CW" { name.to_owned() } else { format!("{name}#{i:02}") };
            let mut builder = thread::Builder::new().name(label);
            if let Some(size) = placement.stack { builder = builder.stack_size(size); }
            let modules = crate::logging::modules();
            let handle = builder.spawn(move || modules.scope(|| {
                if let Some(binding) = binding { binding.apply(); }
                for job in rx { job(); }
            }))?;
            pool.threads.push(handle);
            pool.queues.push(tx);
        }
        Ok(pool)
    }

    pub(crate) fn len(&self) -> usize { self.queues.len() }

    pub(crate) fn rewind(&self) {
        self.next.store(0, Ordering::Relaxed);
    }

    pub(crate) fn next(&self) -> usize {
        self.next.fetch_add(1, Ordering::Relaxed) % self.len()
    }

    pub(crate) fn run<T: Send + 'static>(&self, index: usize,
        job: impl FnOnce() -> T + Send + 'static) -> io::Result<T> {
        let (tx, rx) = mpsc::sync_channel(1);
        self.submit(index, move || { let _ = tx.send(job()); })?;
        rx.recv().map_err(|_| io::Error::other("maintenance thread failed to return a result"))
    }

    pub(crate) fn submit(&self, index: usize, job: impl FnOnce() + Send + 'static) -> io::Result<()> {
        self.queues[index].send(Box::new(job)).map_err(|_| io::Error::other("flow maintenance thread stopped"))
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        self.queues.clear();
        for thread in self.threads.drain(..) { let _ = thread.join(); }
    }
}

#[derive(Clone, Default)]
pub(crate) struct Managers(Option<Arc<Pool>>);

impl Managers {
    pub(super) fn process<T: Send + 'static>(&self, job: impl FnOnce() -> T + Send + 'static) -> io::Result<T> {
        let Some(pool) = &self.0 else { return Ok(job()) };
        pool.run(pool.next(), job)
    }
}

pub(crate) fn count(config: &BTreeMap<String, String>, key: &str) -> Result<usize> {
    let n = crate::config::integer_or(config, key, 1)?;
    if !(1..=1024).contains(&n) {
        crate::logging::write(config, &format!("Error: flow-manager: invalid {key} setting {n}"))?;
    }
    ensure!((1..=1024).contains(&n), "invalid {key} setting {n}");
    Ok(n as usize)
}

impl Policy {
    pub(crate) fn use_managers(&mut self, pool: &Arc<Pool>) {
        // Each queued replay owns an independent spare reservation.
        self.spares = self.capacity.spares();
        self.managers = Managers(Some(pool.clone()));
    }
}

// Bound each handoff between packet processing and maintenance.
pub(crate) const BATCH: usize = 256;

type Deadline = (DateTime<Utc>, Key);

/// Pop a bounded batch in global deadline order. Compact flow keys
/// expand only for due entries, preserving the compact table's memory cap.
fn select(full: &mut BTreeSet<Deadline>, compact: &mut compact::Deadlines, now: DateTime<Utc>) -> Vec<Deadline> {
    let mut due = Vec::new();
    while due.len() < BATCH {
        let next = full.first().copied();
        let udp = compact.first().map(|(at, pair)| (*at, pair.key()));
        let Some(item) = next.into_iter().chain(udp).min() else { break };
        if item.0 > now { break }
        if Some(item) == next { full.pop_first(); } else { compact.pop_first(); }
        due.push(item);
    }
    due
}

impl Table {
    pub(crate) fn maintain(&mut self, time: DateTime<Utc>, pressure: u32) {
        if self.work_due(time) && self.first().is_none_or(|(at, _)| at > time) {
            let pressure = self.manager_pressure(pressure);
            self.rows.walk(time.timestamp_millis(), pressure, self.pressure.emergency, |key| {
                self.flows.get(key).map_or_else(|| self.compact.deadline(key), |f| f.deadline).timestamp()
            });
            self.manager_recover();
        }
    }

    pub(crate) fn managed(&self) -> bool { self.policy.managers.0.is_some() }

    // Compact datagrams have no parser or stream state to walk.
    // Amortize their manager handoff over a full default packet pool.
    // Row lookups, memory pressure and EOF still check expiry directly.
    pub(crate) fn manager_boundary(&mut self, received: u64) -> bool {
        let pool = self.policy.max_pending_packets;
        let compact = self.flows.len() == self.cached && self.compact.tcp == 0 && self.compact.len() != 0;
        let interval = if compact { 4 * BATCH } else { BATCH };
        let poll = pool.min(interval as u64);
        if self.pressure.emergency {
            return received.is_multiple_of(pool.min(BATCH as u64))
        }
        if self.rows.starting() || (received == 1 && self.managed()) {
            // Approximate the worker's clock in the middle of each
            // interval. Full flows need an earlier handoff than plain
            // datagrams, which have no parser work between packets.
            let span = if compact { poll } else { poll.min(64) };
            let step = (span / 16).max(1);
            if received != 1 && received < span && !received.is_multiple_of(step) { return false }
            self.rows.progress(received + step / 2, span);
            return true
        }
        received > poll && received.is_multiple_of(poll)
    }

    pub(crate) fn finish_initial(&mut self) -> bool {
        if !self.rows.starting() { return false }
        self.rows.progress(1, 1);
        true
    }

    fn manager_pressure(&mut self, pressure: u32) -> u32 {
        if self.rows.starting() { pressure } else { self.balance_spares(pressure) }
    }

    pub(crate) fn work_due(&self, time: DateTime<Utc>) -> bool {
        self.rows.ready(time.timestamp_millis(), self.pressure.emergency)
    }

    // Only rows in the current work unit can expire here. At EOF
    // the rest still belong to the shutdown walk.
    pub(crate) fn manager_pass(&mut self, time: DateTime<Utc>, pressure: u32)
            -> io::Result<impl Iterator<Item = super::Flow> + '_> {
        debug_assert!(self.retiring.is_empty());
        if self.work_due(time) && self.due(time) {
            let pressure = self.manager_pressure(pressure);
            let rows = std::mem::take(&mut self.rows);
            let emergency = self.pressure.emergency;
            let (rows, selected) = self.policy.managers.process(move ||
                rows.select(time.timestamp_millis(), pressure, emergency))?;
            self.rows = rows;
            // Only the owner can check current deadlines and release
            // state. Preserve manager order, newest first in each row.
            for index in selected {
                self.rows.check(index, time.timestamp(), |key| {
                    let at = self.flows.get(key).map_or_else(|| self.compact.deadline(key), |f| f.deadline);
                    if at <= time { self.retiring.push_back(*key); }
                    (at.timestamp(), at <= time)
                });
            }
            self.manager_recover();
        } else {
            self.maintain(time, pressure);
        }
        Ok(std::iter::from_fn(|| {
            let key = self.retiring.pop_front()?;
            self.remove_key(&key, super::Removal::Manager)
        }))
    }

    pub(crate) fn manager_counts(&self, pressure: u32) -> Vec<crate::stats::flows::Manager> {
        self.rows.sample(pressure)
    }

    /// Called at a sweep boundary. No packet can update this worker's
    /// tables until the caller has drained the returned batch.
    pub(crate) fn sweep(&mut self, time: DateTime<Utc>) -> io::Result<Option<super::Flow>> {
        if self.policy.managers.0.is_none() { return Ok(self.expire(time)) }
        if let Some(key) = self.retiring.pop_front() {
            return Ok(self.remove_key(&key, super::Removal::Manager))
        }
        if !self.due(time) { return Ok(None) }
        let mut full = std::mem::take(&mut self.deadlines);
        let mut compact = std::mem::take(&mut self.compact.deadlines);
        let (full, compact, mut due) = self.policy.managers.process(move || {
            let due = select(&mut full, &mut compact, time);
            (full, compact, due)
        })?;
        self.deadlines = full;
        self.compact.deadlines = compact;
        // Active flows extend deadlines lazily. An updated deadline
        // beyond the batch belongs back in the index, even if already
        // due. Within this batch restore the actual delivery order.
        let last = *due.last().expect("due index has a first entry");
        let mut changed = false;
        due.retain_mut(|item| {
            let before = item.0;
            if let Some(flow) = self.flows.get_mut(&item.1) {
                flow.scheduled = flow.deadline;
                item.0 = flow.deadline;
                if *item > last { self.deadlines.insert(*item); }
            } else {
                self.compact.reconcile(item, last);
            }
            changed |= before != item.0;
            *item <= last
        });
        if changed { due.sort_unstable(); }
        self.retiring.extend(due.into_iter().map(|(_, key)| key));
        // due() restored the true minimum before transferring the index.
        let key = self.retiring.pop_front().expect("first due flow has a current deadline");
        Ok(self.remove_key(&key, super::Removal::Manager))
    }
}

#[test]
fn thread_counts_use_config_integer_syntax_and_inclusive_limits() {
    for key in ["flow.managers", "flow.recyclers"] {
        for (value, expected) in [("bad", Some(1)), ("0", None), ("1", Some(1)),
            ("0x10", Some(16)), ("1024", Some(1024)), ("1025", None)] {
            let settings = BTreeMap::from([(key.to_string(), value.to_string())]);
            assert_eq!(count(&settings, key).ok(), expected, "{key}={value}");
        }
    }
}
