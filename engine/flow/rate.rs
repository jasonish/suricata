//! Per-direction flow byte counts in the reference's one-second buckets.
use super::{byte_size, BTreeMap};
use anyhow::{ensure, Context, Result};

#[derive(Clone, Copy)]
pub(super) struct Policy {
    interval: usize,
    threshold: u64,
}

impl Policy {
    pub(super) fn parse(config: &BTreeMap<String, String>) -> Result<Option<Self>> {
        if !config.keys().any(|k| k == "flow.rate-tracking" || k.starts_with("flow.rate-tracking.")) {
            return Ok(None)
        }
        let bytes = config.get("flow.rate-tracking.bytes").context("No value for flow tracking bytes")?;
        let threshold = byte_size(bytes.trim()).context("Invalid value for flow tracking bytes")? as u64;
        let interval = config.get("flow.rate-tracking.interval").context("No value for flow tracking interval")?
            .trim().parse::<u16>().context("Invalid value for flow tracking interval")?;
        ensure!(interval != 0, "Invalid value for flow tracking interval");
        Ok(Some(Self { interval: interval.into(), threshold }))
    }

    pub(super) fn tracker(self, pool: &crate::memory::Pool, available: usize) -> Option<Box<Tracker>> {
        // FlowRateStoreInit reserves two 40-byte direction descriptors
        // and both rings before recording the first packet.
        let bytes = 2 * (40 + self.interval * size_of::<u64>());
        if available < bytes { return None }
        Some(Box::new(Tracker { windows: Default::default(), marked: [false; 2],
            _charge: pool.claim(bytes)? }))
    }
}

#[derive(Default)]
struct Window {
    start: Option<i64>,
    last: usize,
    sum: u64,
    buckets: Vec<u64>,
}

impl Window {
    fn clear(&mut self, range: std::ops::RangeInclusive<usize>) {
        for value in &mut self.buckets[range] { self.sum -= std::mem::take(value); }
    }

    fn update(&mut self, time: i64, length: u64, interval: usize) {
        if self.buckets.is_empty() { self.buckets.resize(interval, 0); }
        let start = *self.start.get_or_insert(time);
        let elapsed = time.saturating_sub(start);
        if elapsed < 0 {
            self.buckets.fill(0);
            self.start = Some(time);
            self.sum = 0;
            self.last = 0;
        }
        let elapsed = elapsed.max(0) as usize;
        let mut slot = elapsed % interval;
        // A wrap immediately after the final open bucket advances the
        // ring. An idle flow that missed a full interval starts over.
        if self.last == interval - 1 && self.last != slot {
            if slot != 0 { self.clear(0..=slot); }
            slot = 0;
            self.start = Some(time);
        } else if elapsed >= interval {
            self.buckets.fill(0);
            self.sum = 0;
            slot = 0;
            self.start = Some(time);
        }
        if slot > self.last {
            self.clear(self.last + 1..=slot);
        } else if slot < self.last {
            self.clear(slot..=slot);
            self.start = Some(time);
        }
        self.buckets[slot] += length;
        self.sum += length;
        self.last = slot;
    }
}

pub(super) struct Tracker {
    _charge: crate::memory::Charge,
    windows: [Window; 2],
    pub(super) marked: [bool; 2],
}

impl Tracker {
    pub(super) fn reverse(&mut self) {
        self.windows.swap(0, 1);
        self.marked.swap(0, 1);
    }

    pub(super) fn update(&mut self, policy: Policy, dir: usize, time: i64, length: u64) {
        if self.marked[dir] { return }
        let window = &mut self.windows[dir];
        window.update(time, length, policy.interval);
        if window.sum >= policy.threshold {
            self.marked[dir] = true;
            *window = Window::default();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_second_wrap_and_idle() {
        let mut win = Window::default();
        for (time, bytes, sum) in [(1, 2, 2), (1, 7, 9), (2, 4, 13), (3, 8, 21),
                                   (4, 5, 17), (6, 12, 17), (7, 11, 23), (15, 6, 6), (8, 3, 3)] {
            win.update(time, bytes, 3);
            assert_eq!(win.sum, sum);
        }
    }

    #[test]
    fn independently_latched_directions() {
        let policy = Policy { interval: 2, threshold: 100 };
        let mut rate = policy.tracker(&crate::memory::Pool::new(112), 112).unwrap();
        rate.update(policy, 0, 100, 70);
        rate.update(policy, 1, 100, 30);
        assert_eq!(rate.marked, [false, false]);
        rate.update(policy, 0, 101, 30);
        assert_eq!(rate.marked, [true, false]);
        rate.update(policy, 1, 104, 70);
        assert_eq!(rate.marked, [true, false]);
        rate.update(policy, 1, 104, 40);
        assert_eq!(rate.marked, [true, true]);
        assert!(rate.windows.iter().all(|w| w.buckets.is_empty()));
    }
}

#[cfg(test)]
mod legacy;
