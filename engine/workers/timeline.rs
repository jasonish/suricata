//! Offline packet time at a dispatch barrier. All earlier jobs on each
//! queue run before the clock update, even when a worker is backlogged.
use chrono::{DateTime, Utc};
use std::time::{Duration, Instant};

const STALE: Duration = Duration::from_secs(5);

// Arithmetic uses a normalized instant. Keep the PCAP fraction with
// its sample as the minimum changes queues, including across a barrier.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct PacketTime {
    pub time: DateTime<Utc>,
    pub carry: bool,
}

impl From<DateTime<Utc>> for PacketTime {
    fn from(time: DateTime<Utc>) -> Self { Self { time, carry: false } }
}

#[derive(Clone, Copy)]
struct Stamp {
    packet: PacketTime,
    touched: Option<Instant>,
}

pub(crate) struct Timeline {
    workers: Vec<Option<Stamp>>,
    // The receive thread is initialized with the workers but never
    // executes FlowWorker. It participates in the minimum until the
    // capture moves past the unused-thread window, even with one worker.
    receiver: Option<Stamp>,
    next: usize,
    next_manager: u64,
    last: Option<PacketTime>,
}

impl Timeline {
    pub(crate) fn new(workers: usize) -> Self {
        Self { workers: vec![None; workers], receiver: None, next: 0, next_manager: 0, last: None }
    }

    pub(crate) fn initialize(&mut self, first: PacketTime) {
        self.last = None;
        self.next = 0;
        self.next_manager = 0;
        self.receiver = Some(Stamp { packet: first, touched: None });
        self.workers.fill(self.receiver);
    }

    // In a sparse file one packet can advance the clock by seconds.
    // Approximate the independent manager timer by dispatch progress,
    // allowing two queue rotations or one packet pool, whichever comes
    // first. The final clock always gets a poll, even in a short file.
    pub(super) fn poll_manager(&mut self, packets: u64, pool: u64) -> bool {
        if packets < self.next_manager { return false }
        let interval = pool.min(2 * super::DISPATCH_CAPACITY as u64);
        self.next_manager = packets.saturating_add(interval);
        true
    }

    // Autofp hashes packets that request a flow. Decoder-only packets
    // advance successive queues even though no flow table entry is made.
    pub(crate) fn route(&mut self, key: Option<u64>) -> usize {
        if let Some(hash) = key { return hash as usize % self.workers.len() }
        let index = self.next;
        self.next = (index + 1) % self.workers.len();
        index
    }

    pub(crate) fn record(&mut self, worker: usize, packet: PacketTime, now: Instant) {
        self.workers[worker] = Some(Stamp { packet, touched: Some(now) });
    }

    pub(super) fn minimum(&mut self, ceiling: PacketTime, now: Instant) -> PacketTime {
        let current = self.timestamp(ceiling, now);
        self.last = Some(current);
        current
    }

    pub(crate) fn timestamp(&self, ceiling: PacketTime, now: Instant) -> PacketTime {
        // TmThreadsGetMinimalTimestamp uses an all-zero SCTime_t as
        // its unset marker. A capture starting at the epoch must not
        // leave idle queues pinning the clock after the first packet.
        let stamps = self.workers.iter().flatten().chain(&self.receiver).filter(|s| s.packet.time != DateTime::UNIX_EPOCH);
        let newest = stamps.clone().map(|s| s.packet).max().unwrap_or(ceiling).max(ceiling);
        let mut active = None;
        let mut fallback = None;
        for stamp in stamps {
            // Unused queues must not pin the replay clock on a fast machine.
            // A queue receiving packets may lag in packet time indefinitely.
            let sleeping = match stamp.touched {
                None if (newest.time - stamp.packet.time) > chrono::TimeDelta::seconds(STALE.as_secs() as i64) => continue,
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
        if ceiling.time == DateTime::UNIX_EPOCH { time } else { time.min(ceiling) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manager_polling_is_bounded_by_dispatch_progress_and_resets_per_file() {
        let mut times = Timeline::new(4);
        times.initialize(at(1));
        assert!(times.poll_manager(0, 1024));
        assert!(!times.poll_manager(511, 1024));
        assert!(times.poll_manager(512, 1024));
        times.initialize(at(2));
        assert!(times.poll_manager(513, 64));
        assert!(!times.poll_manager(576, 64));
        assert!(times.poll_manager(577, 64));
    }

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

    fn at(seconds: i64) -> PacketTime {
        DateTime::from_timestamp(seconds, 0).unwrap().into()
    }

    #[test]
    fn epoch_is_not_an_active_worker_time() {
        let now = Instant::now();
        let mut clock = Timeline::new(3);
        clock.initialize(at(0));
        clock.record(0, at(0), now);
        assert_eq!(clock.minimum(at(0), now), at(0));
        let tick = (at(0).time + chrono::TimeDelta::microseconds(1)).into();
        clock.record(1, tick, now);
        assert_eq!(clock.minimum(at(1), now), tick);
        clock.record(1, at(2), now);
        assert_eq!(clock.minimum(at(2), now), at(2));
    }

    #[test]
    fn minimum_keeps_the_selected_queues_capture_fraction() {
        let now = Instant::now();
        let mut clock = Timeline::new(2);
        let raw = PacketTime { time: at(12).time, carry: true };
        clock.initialize(at(10));
        clock.record(0, raw, now);
        assert_eq!(clock.minimum(at(13), now), at(10));
        clock.record(1, at(13), now);
        assert_eq!(clock.minimum(at(13), now), at(10));
        clock.record(1, at(16), now);
        assert_eq!(clock.minimum(at(16), now), raw);
        clock.record(0, at(17), now);
        assert_eq!(clock.minimum(at(17), now), at(16));
    }

    #[test]
    fn zero_tail_preserves_the_last_minimum_until_the_next_file() {
        let now = Instant::now();
        let mut clock = Timeline::new(2);
        clock.initialize(at(0));
        clock.record(0, at(12), now);
        clock.record(1, at(0), now);
        assert_eq!(clock.minimum(at(0), now), at(12));
        clock.record(0, at(0), now);
        assert_eq!(clock.minimum(at(0), now), at(12));
        clock.initialize(at(0));
        assert_eq!(clock.minimum(at(0), now), at(0));
    }

    #[test]
    fn initialized_receiver_is_idle_after_five_seconds_of_packet_time() {
        let now = Instant::now();
        let mut clock = Timeline::new(1);
        clock.initialize(at(10));
        clock.record(0, at(15), now);
        assert_eq!(clock.minimum(at(15), now), at(10));
        let later = (at(15).time + chrono::TimeDelta::microseconds(1)).into();
        clock.record(0, later, now);
        assert_eq!(clock.minimum(later, now), later);
        // No worker now has a nonzero time. The receiver again
        // supplies the minimum, just as for a nonzero rewind.
        clock.record(0, at(0), now);
        assert_eq!(clock.minimum(at(0), now), at(10));
        clock.initialize(at(20));
        clock.record(0, at(21), now);
        assert_eq!(clock.minimum(at(21), now), at(20));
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
