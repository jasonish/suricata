//! Offline packet time at a dispatch barrier. All earlier jobs on each
//! queue run before the clock update, even when a worker is backlogged.
use chrono::{DateTime, Utc};
use std::time::{Duration, Instant};

const STALE: Duration = Duration::from_secs(5);

#[derive(Clone, Copy)]
struct Stamp {
    packet: DateTime<Utc>,
    touched: Option<Instant>,
}

pub(crate) struct Timeline {
    workers: Vec<Option<Stamp>>,
    next: usize,
    last: Option<DateTime<Utc>>,
}

impl Timeline {
    pub(crate) fn new(workers: usize) -> Self {
        Self { workers: vec![None; workers], next: 0, last: None }
    }

    pub(crate) fn initialize(&mut self, first: DateTime<Utc>) {
        self.last = None;
        self.next = 0;
        self.workers.fill(Some(Stamp { packet: first, touched: None }));
    }

    // Autofp hashes packets that request a flow. Decoder-only packets
    // advance successive queues even though no flow table entry is made.
    pub(crate) fn route(&mut self, key: Option<u64>) -> usize {
        if let Some(hash) = key { return hash as usize % self.workers.len() }
        let index = self.next;
        self.next = (index + 1) % self.workers.len();
        index
    }

    pub(crate) fn record(&mut self, worker: usize, packet: DateTime<Utc>, now: Instant) {
        self.workers[worker] = Some(Stamp { packet, touched: Some(now) });
    }

    pub(super) fn minimum(&mut self, ceiling: DateTime<Utc>, now: Instant) -> DateTime<Utc> {
        let current = self.timestamp(ceiling, now);
        self.last = Some(current);
        current
    }

    pub(crate) fn timestamp(&self, ceiling: DateTime<Utc>, now: Instant) -> DateTime<Utc> {
        // TmThreadsGetMinimalTimestamp uses an all-zero SCTime_t as
        // its unset marker. A capture starting at the epoch must not
        // leave idle queues pinning the clock after the first packet.
        let stamps = self.workers.iter().flatten().filter(|s| s.packet != DateTime::UNIX_EPOCH);
        let newest = stamps.clone().map(|s| s.packet).max().unwrap_or(ceiling).max(ceiling);
        let mut active = None;
        let mut fallback = None;
        for stamp in stamps {
            // Unused queues must not pin the replay clock on a fast machine.
            // A queue receiving packets may lag in packet time indefinitely.
            let sleeping = match stamp.touched {
                None if (newest - stamp.packet) > chrono::TimeDelta::seconds(STALE.as_secs() as i64) => continue,
                None => false,
                Some(t) => now.saturating_duration_since(t) > STALE,
            };
            let time = stamp.packet;
            fallback = Some(time.min(fallback.unwrap_or(time)));
            if !sleeping {
                active = Some(time.min(active.unwrap_or(time)));
            }
        }
        // During drain all workers can be asleep or already gone. Hold
        // packet time in both cases. A zero stamp does not provide
        // a ceiling. Otherwise never expire past an incoming frame.
        let time = active.or(fallback).or(self.last).unwrap_or(ceiling);
        if ceiling == DateTime::UNIX_EPOCH { time } else { time.min(ceiling) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flowless_packets_advance_successive_queues() {
        let mut clock = Timeline::new(3);
        clock.initialize(at(1));
        assert_eq!(clock.route(None), 0);
        assert_eq!(clock.route(Some(8)), 2);
        assert_eq!(clock.route(None), 1);
        assert_eq!(clock.route(None), 2);
        assert_eq!(clock.route(None), 0);
        clock.initialize(at(2));
        assert_eq!(clock.route(None), 0);
    }

    fn at(seconds: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(seconds, 0).unwrap()
    }

    #[test]
    fn epoch_is_not_an_active_worker_time() {
        let now = Instant::now();
        let mut clock = Timeline::new(3);
        clock.initialize(at(0));
        clock.record(0, at(0), now);
        assert_eq!(clock.minimum(at(0), now), at(0));
        let tick = at(0) + chrono::TimeDelta::microseconds(1);
        clock.record(1, tick, now);
        assert_eq!(clock.minimum(at(1), now), tick);
        clock.record(1, at(2), now);
        assert_eq!(clock.minimum(at(2), now), at(2));
    }

    #[test]
    fn zero_tail_preserves_the_last_minimum_until_the_next_file() {
        let now = Instant::now();
        let mut clock = Timeline::new(2);
        clock.initialize(at(11));
        clock.record(0, at(12), now);
        clock.record(1, at(0), now);
        assert_eq!(clock.minimum(at(0), now), at(12));
        clock.record(0, at(0), now);
        assert_eq!(clock.minimum(at(0), now), at(12));
        clock.initialize(at(0));
        assert_eq!(clock.minimum(at(0), now), at(0));
    }

    #[test]
    fn oldest_packet_time() {
        let now = Instant::now();
        let mut clock = Timeline::new(3);
        for i in 0..3 {
            clock.record(i, at(1000 + 2 * i as i64), now);
        }
        assert_eq!(clock.minimum(at(1004), now), at(1000));
    }

    #[test]
    fn packet_lag_is_not_inactivity() {
        let now = Instant::now();
        let mut clock = Timeline::new(3);
        for (i, packet) in [1000, 1027, 1030].into_iter().enumerate() {
            clock.record(i, at(packet), now);
        }
        assert_eq!(clock.minimum(at(1030), now), at(1000));
    }

    #[test]
    fn unused_at_boundary() {
        let now = Instant::now();
        let mut clock = Timeline::new(2);
        clock.initialize(at(1000));
        clock.record(1, at(1005), now);
        assert_eq!(clock.minimum(at(1005), now), at(1000));
    }

    #[test]
    fn unused_behind() {
        let now = Instant::now();
        let mut clock = Timeline::new(3);
        clock.initialize(at(1000));
        clock.record(2, at(1030), now);
        assert_eq!(clock.minimum(at(1030), now), at(1030));
    }

    #[test]
    fn reused_slot_has_no_time() {
        let now = Instant::now();
        let mut clock = Timeline::new(2);
        clock.record(0, at(1000), now);
        clock.workers[0] = None;
        clock.record(1, at(1030), now);
        assert_eq!(clock.minimum(at(1030), now), at(1030));
    }

    #[test]
    fn all_asleep_excludes_never_used_queues() {
        let now = Instant::now();
        let mut clock = Timeline::new(2);
        clock.initialize(at(1000));
        clock.record(1, at(1030), now);
        assert_eq!(clock.minimum(at(1030), now + Duration::from_secs(6)), at(1030));
    }

    #[test]
    fn drain_preserves_last_packet_time() {
        let now = Instant::now();
        let mut clock = Timeline::new(1);
        clock.record(0, at(1000), now);
        assert_eq!(clock.minimum(at(1001), now), at(1000));
        clock.workers.clear();
        assert_eq!(clock.minimum(at(1030), now), at(1000));
        assert_eq!(clock.minimum(at(1031), now), at(1000));
    }

    #[test]
    fn new_replay_reanchors_all_worker_clocks() {
        let now = Instant::now();
        let mut clock = Timeline::new(2);
        clock.record(0, at(1000), now);
        assert!(clock.workers.iter().any(Option::is_none));
        clock.workers.remove(0);
        assert!(clock.workers.iter().any(Option::is_none));
        clock.record(0, at(1000), now);
        assert!(clock.workers.iter().all(Option::is_some));
        clock.workers.insert(0, None);
        assert!(clock.workers.iter().any(Option::is_none));
        clock.initialize(at(2000));
        assert!(clock.workers.iter().all(Option::is_some));
        assert_eq!(clock.minimum(at(2000), now), at(2000));
    }

    #[test]
    fn inactivity_uses_host_time_and_packet_order_can_reverse() {
        let mut clock = Timeline::new(2);
        let start = Instant::now();
        let later = start + Duration::from_secs(6);
        clock.record(0, at(1000), start);
        clock.record(1, at(1010), start + STALE);
        assert_eq!(clock.minimum(at(1010), start + STALE), at(1000));
        assert_eq!(clock.minimum(at(1010), later), at(1010));
        assert_eq!(clock.minimum(at(1003), later), at(1003));
        assert_eq!(clock.minimum(at(1020), later + STALE), at(1000));
    }
}
