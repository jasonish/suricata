//! Idle and shutdown flows without pending TCP work are logged by recyclers.
//! Parser state, per-thread allocation guards and borrowed plugin
//! callbacks never have to cross a thread boundary.
use super::{Files, Outputs, SharedSinks};
use crate::affinity::Settings;
use crate::driver::{Delivery, FlowRecord, LogThread};
use crate::flow::{maintenance::{count, Pool}, Flow, Policy};
use anyhow::Result;
use std::collections::BTreeMap;
use std::io;
use std::sync::{Arc, Mutex, mpsc, atomic::{AtomicU64, Ordering}};

type Records = Vec<(usize, Vec<FlowRecord>)>;

// FlowCleanupHash publishes a private queue every 25 flows. Keep
// only owned output records here, never a flow or a plugin callback.
const SHUTDOWN_BATCH: usize = 25;

struct Batch {
    thread: usize,
    flows: u64,
    records: Records,
}

pub(super) struct Recyclers {
    sinks: SharedSinks,
    batch: Mutex<Option<Batch>>,
    pool: Arc<Pool>,
    state: Arc<State>,
}

struct State {
    processed: Vec<AtomicU64>,
    pending: Vec<AtomicU64>,
    error: Mutex<Option<io::Error>>,
}

impl State {
    fn check(&self) -> io::Result<()> {
        match &*self.error.lock().unwrap() {
            Some(e) => Err(io::Error::new(e.kind(), e.to_string())),
            None => Ok(()),
        }
    }
}

fn deliver(sinks: &SharedSinks, records: Records) -> io::Result<()> {
    if records.is_empty() { return Ok(()) }
    let mut sinks = sinks.lock().map_err(|_| io::Error::other("output worker failed"))?;
    for (index, events) in records {
        for mut event in events { sinks[index].write_flow(&mut event)?; }
    }
    Ok(())
}

impl Recyclers {
    pub(super) fn len(&self) -> usize { self.pool.len() }

    fn enqueue(&self, records: Records, shutdown: bool) -> io::Result<Delivery> {
        self.state.check()?;
        if !shutdown {
            // Expiry during capture must not wait for another flow.
            return self.submit(Batch { thread: self.pool.next(), flows: 1, records })
        }
        let mut local = self.batch.lock().unwrap();
        let batch = local.get_or_insert_with(|| Batch {
            thread: self.pool.next(), flows: 0, records: Vec::new(),
        });
        batch.records.extend(records);
        batch.flows += 1;
        if batch.flows == SHUTDOWN_BATCH as u64 {
            return self.submit(local.take().unwrap())
        }
        let thread = batch.thread;
        let waiting = self.state.pending[thread].load(Ordering::Relaxed);
        Ok(Delivery { thread, depth: waiting + batch.flows, waiting })
    }

    fn submit(&self, batch: Batch) -> io::Result<Delivery> {
        let Batch { thread, flows, records } = batch;
        let state = self.state.clone();
        let sinks = self.sinks.clone();
        // Do not retain the pool or hold the writers' lock while waiting
        // for space. On early exit the last pool owner joins every thread.
        let waiting = state.pending[thread].fetch_add(flows, Ordering::Relaxed);
        if let Err(e) = self.pool.submit(thread, move || {
            state.pending[thread].fetch_sub(flows, Ordering::Relaxed);
            match deliver(&sinks, records) {
                Ok(()) => { state.processed[thread].fetch_add(flows, Ordering::Relaxed); }
                Err(e) => { state.error.lock().unwrap().get_or_insert(e); }
            }
        }) {
            self.state.pending[thread].fetch_sub(flows, Ordering::Relaxed);
            return Err(e)
        }
        Ok(Delivery { thread, depth: waiting + flows, waiting })
    }

    fn wait(&self) -> io::Result<()> {
        if let Some(batch) = self.batch.lock().unwrap().take() { self.submit(batch)?; }
        let (tx, rx) = mpsc::channel();
        for i in 0..self.pool.len() {
            let tx = tx.clone();
            self.pool.submit(i, move || { let _ = tx.send(()); })?;
        }
        drop(tx);
        if rx.iter().count() != self.pool.len() {
            return Err(io::Error::other("flow recycler stopped before flushing"));
        }
        self.state.check()
    }
}

impl Drop for Recyclers {
    fn drop(&mut self) {
        // Normal flushes wait and propagate errors. A later parser
        // or plugin error can also end a run partway through a batch.
        if let Ok(local) = self.batch.get_mut() {
            if let Some(batch) = local.take() { let _ = self.submit(batch); }
        }
    }
}

fn open_thread(sinks: &SharedSinks, role: LogThread) -> io::Result<()> {
    let mut sinks = sinks.lock().map_err(|_| io::Error::other("output worker failed"))?;
    for sink in sinks.iter_mut() { sink.open_thread(role)?; }
    Ok(())
}

impl Files {
    pub(crate) fn open_worker(&self, owner: std::thread::ThreadId) -> io::Result<()> {
        if self.threaded { open_thread(&self.sinks, LogThread::Worker(owner))?; }
        Ok(())
    }

    pub(crate) fn open_recyclers(&self) -> io::Result<()> {
        if !self.threaded { return Ok(()) }
        let Some(recyclers) = &self.recyclers else { return Ok(()) };
        for index in 0..recyclers.pool.len() {
            let sinks = self.sinks.clone();
            recyclers.pool.run(index, move || open_thread(&sinks, LogThread::Recycler))??;
        }
        Ok(())
    }

    pub(super) fn finish_flows(&self) -> io::Result<()> {
        if let Some(recyclers) = &self.recyclers { recyclers.wait()?; }
        Ok(())
    }

    pub(super) fn recycle(&self, flow: &Flow, recyclers: &Recyclers) -> io::Result<Delivery> {
        let mut records = Records::new();
        let mut sinks = self.sinks.lock().map_err(|_| io::Error::other("output worker failed"))?;
        for (index, sink) in sinks.iter_mut().enumerate() {
            let mut events = Vec::new();
            sink.prepare_flow(flow, &mut events)?;
            if !events.is_empty() { records.push((index, events)); }
        }
        drop(sinks);
        recyclers.enqueue(records, flow.reason == "shutdown")
    }
}

/// A command socket processes one file at a time. Its threads can outlive
/// a replay, but must never retain its writers, counters or flow state.
#[derive(Clone)]
pub(crate) struct Maintenance {
    managers: Arc<Pool>,
    recyclers: Arc<Pool>,
    counters: Option<Arc<Pool>>,
}

impl Maintenance {
    pub(crate) fn start(config: &BTreeMap<String, String>, placement: &mut Settings,
                        counters: bool) -> Result<Self> {
        let managers = count(config, "flow.managers")?;
        let manager_pool = Arc::new(Pool::start("FM", managers, 1, placement)?);
        crate::logging::write(config, &format!("Config: flow-manager: using {managers} flow manager threads"))?;
        let n = count(config, "flow.recyclers")?;
        let recyclers = Arc::new(Pool::start("FR", n, (256 / n / SHUTDOWN_BATCH).max(1), placement)?);
        crate::logging::write(config, &format!("Config: flow-manager: using {n} flow recycler threads"))?;
        let counters = if counters && crate::stats::summary_enabled(config) {
            Some(Arc::new(Pool::start("CW", 1, 1, placement)?))
        } else { None };
        Ok(Self { managers: manager_pool, recyclers, counters })
    }
}

impl Outputs<'_> {
    pub(crate) fn needs_counters(&self) -> bool {
        self.files.interval.is_some() && self.plugins.is_empty()
    }

    pub(crate) fn attach_maintenance(&mut self, policy: &mut Policy,
                                     threads: Maintenance, plan: Option<&crate::workers::Plan>) -> Result<(usize, usize)> {
        let managers = threads.managers.len();
        threads.managers.rewind();
        policy.use_managers(&threads.managers);
        let pool = threads.recyclers;
        pool.rewind();
        let n = pool.len();
        let processed = (0..n).map(|_| AtomicU64::new(0)).collect();
        self.files.recyclers = Some(Arc::new(Recyclers {
            sinks: self.files.sinks.clone(), batch: Mutex::new(None),
            pool, state: Arc::new(State { processed, pending: (0..n).map(|_| AtomicU64::new(0)).collect(),
                error: Mutex::new(None) }),
        }));
        // The stats writer owns a separate numbered file even in
        // single mode. Register files in startup order, including idle
        // packet workers and recyclers that never receive a flow.
        if let Some(counters) = threads.counters.filter(|_| self.needs_counters()) {
            if self.files.threaded {
                let sinks = self.files.sinks.clone();
                counters.run(0, move || open_thread(&sinks, LogThread::Counters))??;
            }
            self.files.counters = Some(counters);
        }
        if plan.is_none() {
            self.files.open_worker(std::thread::current().id())?;
            self.files.open_recyclers()?;
        } else if self.files.threaded && matches!(plan, Some(crate::workers::Plan::Dispatch(_))) {
            open_thread(&self.files.sinks, LogThread::Receiver)?;
        }
        Ok((managers, n))
    }

    pub(crate) fn report_recyclers(&self, config: &BTreeMap<String, String>) -> Result<()> {
        let Some(recyclers) = &self.files.recyclers else { return Ok(()) };
        recyclers.wait()?;
        if !crate::logging::performance(config, "flow-manager") { return Ok(()) }
        let log = Arc::new(crate::logging::settings(config));
        // Preserve the emitting thread's identity in structured logs.
        for (index, counter) in recyclers.state.processed.iter().enumerate() {
            let log = log.clone();
            let n = counter.load(Ordering::Relaxed);
            recyclers.pool.run(index, move ||
                crate::logging::write(&log, &format!("Perf: flow-manager: {n} flows processed")))??;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::driver::{Alert, Sink, Stats};
    use chrono::{DateTime, Utc};

    struct Recorder(mpsc::Sender<(String, u64)>);

    impl Sink for Recorder {
        fn alert(&mut self, _: Alert<'_>) -> io::Result<()> { unreachable!() }
        fn flow(&mut self, _: &Flow) -> io::Result<()> { unreachable!() }
        fn stats(&mut self, _: DateTime<Utc>, _: &Stats) -> io::Result<()> { unreachable!() }
        fn flush(&mut self) -> io::Result<()> { Ok(()) }

        fn write_flow(&mut self, record: &mut FlowRecord) -> io::Result<()> {
            let id = match record {
                FlowRecord::Fields(item) => item.as_u64(),
                FlowRecord::Encoded(line) => line.first().copied().map(u64::from),
            }.ok_or_else(|| io::Error::other("failed write"))?;
            self.0.send((std::thread::current().name().unwrap().into(), id)).unwrap();
            Ok(())
        }
    }

    fn recorder() -> (Recyclers, mpsc::Receiver<(String, u64)>) {
        let (tx, rx) = mpsc::channel();
        let sinks: SharedSinks = Arc::new(Mutex::new(vec![Box::new(Recorder(tx))]));
        let recyclers = Recyclers {
            sinks, batch: Mutex::new(None),
            pool: Arc::new(Pool::start("FR", 2, 1, &mut Settings::default()).unwrap()),
            state: Arc::new(State {
                pending: vec![AtomicU64::new(0), AtomicU64::new(0)],
                processed: vec![AtomicU64::new(0), AtomicU64::new(0)], error: Mutex::new(None),
            }),
        };
        (recyclers, rx)
    }

    #[test]
    fn shutdown_dispatches_full_batches_and_drains_the_tail() {
        let (recyclers, rx) = recorder();
        let record = |n: u8| vec![(0, vec![FlowRecord::Encoded(vec![n])])];
        for index in 0..25 {
            let job = recyclers.enqueue(record(index), true).unwrap();
            assert_eq!((job.thread, job.depth, job.waiting), (0, u64::from(index) + 1, 0));
        }
        for n in 0..25 {
            assert_eq!(rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap(), ("FR#01".into(), n));
        }
        // Even a flow with no configured logger occupies one slot.
        let job = recyclers.enqueue(Vec::new(), true).unwrap();
        assert_eq!((job.thread, job.depth), (1, 1));
        assert_eq!(recyclers.enqueue(record(26), true).unwrap().depth, 2);
        assert!(rx.try_recv().is_err());
        recyclers.wait().unwrap();
        assert_eq!(rx.try_recv().unwrap(), ("FR#02".into(), 26));
        assert_eq!(recyclers.state.processed[0].load(Ordering::Relaxed), 25);
        assert_eq!(recyclers.state.processed[1].load(Ordering::Relaxed), 2);

        recyclers.enqueue(record(27), true).unwrap();
        drop(recyclers);
        assert_eq!(rx.try_recv().unwrap(), ("FR#01".into(), 27));
    }

    #[test]
    fn queued_records_drain_in_order_and_preserve_write_failures() {
        let (recyclers, rx) = recorder();
        for index in 0u8..32 {
            let record = if index % 4 < 2 {
                FlowRecord::Fields(index.into())
            } else {
                FlowRecord::Encoded(vec![index])
            };
            let job = recyclers.enqueue(vec![(0, vec![record])], false).unwrap();
            assert_eq!(job.thread, index as usize % 2);
            assert!(job.depth > 0);
        }
        recyclers.wait().unwrap();
        assert!(recyclers.state.pending.iter().all(|n| n.load(Ordering::Relaxed) == 0));
        let mut delivered: Vec<_> = rx.try_iter().collect();
        // Keep the per-thread FIFO order even when the threads interleave.
        delivered.sort_by(|a, b| a.0.cmp(&b.0));
        for (i, name) in ["FR#01", "FR#02"].into_iter().enumerate() {
            let values: Vec<u64> = delivered.iter().filter_map(|(thread, v)| (thread == name).then_some(*v)).collect();
            assert_eq!(values, (i as u64..32).step_by(2).collect::<Vec<_>>());
        }
        recyclers.enqueue(vec![(0, vec![FlowRecord::Encoded(Vec::new())])], true).unwrap();
        assert_eq!(recyclers.wait().unwrap_err().to_string(), "failed write");
        assert!(recyclers.enqueue(vec![], false).is_err());
    }
}
