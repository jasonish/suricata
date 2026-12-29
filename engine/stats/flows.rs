//! Flow worker and recycler accounting. A protocol EOF may change
//! parser state, so measure pending directions before processing it.
use crate::flow::Flow;
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct End {
    pub(crate) states: BTreeMap<&'static str, u64>,
    tcp: BTreeMap<&'static str, u64>,
    liberal: u64,
}

impl End {
    pub(crate) fn record(&mut self, flow: &Flow) {
        let state = if !flow.bypassed { flow.state() }
            else if flow.capture_bypass { "capture_bypassed" } else { "local_bypassed" };
        *self.states.entry(state).or_default() += 1;
        // A TCP packet can create a flow without creating a session.
        if flow.session.slot.allocated {
            *self.tcp.entry(flow.tcp_state).or_default() += 1;
            self.liberal += u64::from(flow.lossy());
        }
    }

    fn merge(&mut self, other: &Self) {
        for (target, source) in [(&mut self.states, &other.states), (&mut self.tcp, &other.tcp)] {
            for (&key, n) in source { *target.entry(key).or_default() += n; }
        }
        self.liberal += other.liberal;
    }

    pub(super) fn flows(&self) -> u64 { self.states.values().sum() }
    pub(super) fn sessions(&self) -> u64 { self.tcp.values().sum() }

    pub(super) fn fields(&self) -> Value {
        let mut end = json!({"state": self.states, "tcp_state": self.tcp, "tcp_liberal": self.liberal});
        for name in ["new", "established", "closed", "local_bypassed", "capture_bypassed"] {
            if end["state"][name].is_null() { end["state"][name] = json!(0); }
        }
        for name in ["none", "syn_sent", "syn_recv", "established", "fin_wait1", "fin_wait2",
                "time_wait", "last_ack", "close_wait", "closing", "closed"] {
            if end["tcp_state"][name].is_null() { end["tcp_state"][name] = json!(0); }
        }
        end
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub(super) struct Queue {
    pub(super) end: End,
    sum: u64,
    high: u64,
}

impl Queue {
    fn merge(&mut self, other: &Self) {
        self.end.merge(&other.end);
        self.sum += other.sum;
        self.high = self.high.max(other.high);
    }

    pub(super) fn fields(&self) -> Value {
        // Each queue starts empty. Sample it again on each submission.
        let count = self.end.flows();
        json!({"recycled": count, "queue_avg": self.sum / (count + 1), "queue_max": self.high})
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Retired {
    pub(crate) worker: End,
    pub(crate) recycler: End,
    pub(super) queues: Vec<Queue>,
    pub(super) reuse: u64,
    pub(super) injected: u64,
    pub(super) injected_max: u64,
    pub(super) evicted: u64,
    pub(super) pending: u64,
    pub(super) packets: u64,
    pub(super) timed_out: u64,
    pub(super) timed_out_pending: u64,
}

impl Retired {
    #[cfg(test)]
    pub(crate) fn new_datagram() -> Self {
        let mut retired = Self::default();
        retired.recycler.states.insert("new", 1);
        retired
    }

    pub(crate) fn merge(&mut self, other: &Self) {
        self.worker.merge(&other.worker);
        self.recycler.merge(&other.recycler);
        self.ensure_recyclers(other.queues.len());
        for (queue, part) in self.queues.iter_mut().zip(&other.queues) { queue.merge(part); }
        self.reuse += other.reuse;
        self.injected += other.injected;
        self.injected_max = self.injected_max.max(other.injected_max);
        self.evicted += other.evicted;
        self.pending += other.pending;
        self.packets += other.packets;
        self.timed_out += other.timed_out;
        self.timed_out_pending += other.timed_out_pending;
    }

    pub(super) fn total(&self) -> End {
        let mut end = self.worker.clone();
        end.merge(&self.recycler);
        end
    }

    pub(crate) fn sweep(&mut self, expired: u64, pending: u64) {
        self.timed_out += expired;
        self.timed_out_pending += pending;
        self.injected += pending;
    }

    // Only a wire packet taking work from the manager contributes
    // to the maximum. Idle and shutdown flushes still count in total.
    pub(crate) fn wire_batch(&mut self, pending: u64) {
        self.injected_max = self.injected_max.max(pending);
    }

    pub(crate) fn start(&mut self, flow: &Flow, ips: bool) {
        // Emergency eviction logs a victim directly from the lookup
        // path. It never enters the worker timeout queue.
        if flow.recycle || flow.reason == "forced" { return }
        self.reuse += u64::from(flow.reason == "tcp_reuse");
        // Only the per-packet work loop has a bounded eviction budget.
        // A shutdown injection is drained outside that loop.
        if flow.reason == "shutdown" { self.injected += 1; } else { self.evicted += 1; }
        // Dropped IPS flows still travel through the worker queue,
        // but do not inject any further packets into inspection.
        if flow.inspection_dropped(ips) { return }
        let packets = (0..2).filter(|&dir| crate::flow::needs_timeout(flow, dir, false)).count() as u64;
        self.packets += packets;
        self.pending += u64::from(packets != 0);
    }

    pub(crate) fn ensure_recyclers(&mut self, count: usize) {
        if count > self.queues.len() { self.queues.resize_with(count, Queue::default); }
    }

    pub(super) fn recycling(&self) -> Value {
        let count = self.recycler.flows();
        let samples = count + self.queues.len() as u64;
        let sum = self.queues.iter().map(|q| q.sum).sum::<u64>();
        let high = self.queues.iter().map(|q| q.high).max().unwrap_or(0);
        json!({"recycled": count, "queue_avg": sum.checked_div(samples).unwrap_or(0), "queue_max": high})
    }

    pub(crate) fn finish(&mut self, flow: &Flow, queued: Option<crate::driver::Delivery>) {
        // FlowGetUsedFlow logs the victim directly. Neither a worker
        // nor a recycler accounts for an end when the slot is reused.
        if flow.reason == "forced" { return }
        if flow.recycle { self.recycler.record(flow); } else { self.worker.record(flow); }
        if let Some(job) = queued {
            self.ensure_recyclers(job.thread + 1);
            let queue = &mut self.queues[job.thread];
            queue.end.record(flow);
            // Sample already published work at each submission.
            // Add each new flow once, even if the batch is still
            // private. The high water mark includes the entire batch.
            queue.sum += job.waiting + 1;
            queue.high = queue.high.max(job.depth);
        }
    }
}

/// Spare reservations are shared by all packet workers. Aggregate the
/// transfers before computing either the pool size or the average batch.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub(crate) struct Admission {
    pub(crate) initial: u64,
    pub(crate) borrowed: u64,
    pub(crate) returned: u64,
    pub(crate) replenished: u64,
    pub(crate) reclaimed: u64,
    pub(crate) sync: u64,
    pub(crate) incomplete: u64,
    pub(crate) empty: u64,
    pub(crate) evaluated: u64,
    pub(crate) busy: u64,
    pub(crate) rejected: u64,
}

impl Admission {
    pub(crate) fn merge(&mut self, part: Self) {
        self.initial += part.initial;
        self.borrowed += part.borrowed;
        self.returned += part.returned;
        self.replenished += part.replenished;
        self.reclaimed += part.reclaimed;
        self.sync += part.sync;
        self.incomplete += part.incomplete;
        self.empty += part.empty;
        self.evaluated += part.evaluated;
        self.busy += part.busy;
        self.rejected += part.rejected;
    }

    pub(super) fn spare(&self) -> u64 {
        (self.initial + self.returned + self.replenished).saturating_sub(self.borrowed + self.reclaimed)
    }

    pub(super) fn average(&self) -> u64 {
        self.borrowed.checked_div(self.sync - self.empty).unwrap_or(0)
    }
}

/// A manager owns one range of the logical flow hash. Packet workers
/// each see a disjoint set of flows in that range.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct Manager {
    pub(crate) rate: u64,
    pub(crate) passes: u64,
    pub(crate) longest: u64,
    pub(crate) active: u64,
    pub(crate) expired: u64,
    pub(crate) pending: u64,
}

impl Manager {
    fn add(&mut self, other: &Self) {
        self.active += other.active;
        self.expired += other.expired;
        self.pending += other.pending;
        self.longest = self.longest.max(other.longest);
    }

    pub(crate) fn merge(all: &mut Vec<Self>, workers: &[Self]) {
        if workers.len() > all.len() { all.resize(workers.len(), Self::default()); }
        for (manager, local) in all.iter_mut().zip(workers) {
            manager.add(local);
            manager.rate = manager.rate.max(local.rate);
            manager.passes = manager.passes.max(local.passes);
        }
    }

    pub(super) fn sum(managers: &[Self], retired: &Retired) -> Self {
        let mut total = Self::default();
        for part in managers {
            total.add(part);
            total.rate += part.rate;
            total.passes += part.passes;
        }
        if managers.is_empty() {
            total.expired = retired.timed_out;
            total.pending = retired.timed_out_pending;
        }
        total
    }

    pub(super) fn fields(&self) -> Value {
        json!({"rows_per_sec": self.rate, "full_hash_pass": self.passes, "rows_maxlen": self.longest,
            "flows_checked": self.active + self.expired, "flows_notimeout": self.active,
            "flows_timeout": self.expired, "flows_evicted": self.expired, "flows_evicted_needs_work": self.pending})
    }
}
