//! Sparse representation of the reference hash rows and tracker reserve.
//! Packet data is limited by the separate fragment pool.
use super::*;
use std::collections::VecDeque;
use std::ops::Bound::{Excluded, Unbounded};

pub(super) const ROW: usize = if cfg!(target_pointer_width = "64") { 48 } else { 28 };
pub(super) const TRACKER: usize = if cfg!(target_pointer_width = "64") { 144 } else { 112 };

#[derive(Default)]
pub(super) struct Trackers {
    // Finished trackers remain on the row until a lookup or a prune.
    rows: BTreeMap<u32, VecDeque<Option<Key>>>,
    occupied: usize,
    prune: u32,
}

impl Settings {
    fn row(&self, key: Key) -> u32 {
        if self.rows <= 1 { return 0 }
        let mut input = [0; 44];
        let width = if key.v6 { 16 } else { 4 };
        let (a, rest) = key.addresses.split_at(width);
        let b = &rest[..width];
        let words = |v: &[u8]| -> [u32; 4] {
            let mut result = [0; 4];
            for (out, bytes) in result.iter_mut().zip(v.as_chunks::<4>().0) {
                *out = u32::from_ne_bytes(*bytes);
            }
            result
        };
        let (src, dst) = if words(a) > words(b) { (a, b) } else { (b, a) };
        input[..width].copy_from_slice(src);
        input[width..2 * width].copy_from_slice(dst);
        let suffix = &mut input[2 * width..2 * width + 12];
        suffix[..4].copy_from_slice(&key.id.to_ne_bytes());
        for (out, tag) in suffix[4..10].as_chunks_mut::<2>().0.iter_mut().zip(key.context.vlan()) {
            out.copy_from_slice(&tag.to_ne_bytes());
        }
        let tunnel = key.context.tunnel_id.unwrap_or(0) as u16;
        suffix[10..].copy_from_slice(&tunnel.to_ne_bytes());
        crate::lookup3::seeded(&input[..2 * width + 12], false, self.seed) % self.rows
    }
}

impl Trackers {
    fn forget(&mut self, row: u32, key: Key, completed: bool) {
        let bucket = self.rows.get_mut(&row).unwrap();
        let at = bucket.iter().position(|k| *k == Some(key)).unwrap();
        if completed {
            bucket[at] = None;
        } else {
            bucket.remove(at);
            self.occupied -= 1;
            if bucket.is_empty() { self.rows.remove(&row); }
        }
    }

    fn recycle(&mut self, locked: u32, rows: u32) -> Option<Option<Key>> {
        // The lookup already owns this row. Only other rows are eligible
        // for reuse. Start after the last row inspected by the pruner.
        let row = self.rows.range((Excluded(self.prune), Unbounded))
            .chain(self.rows.range(..=self.prune))
            .map(|(&n, _)| n).find(|&n| n != locked)?;
        let bucket = self.rows.get_mut(&row).unwrap();
        let old = bucket.pop_front().unwrap();
        if bucket.is_empty() { self.rows.remove(&row); }
        self.occupied -= 1;
        self.prune = row % rows.max(1);
        Some(old)
    }
}

impl Fragments {
    pub(super) fn expire_tracker(&mut self, key: Key) {
        self.trackers.forget(self.settings.row(key), key, false);
    }

    pub(super) fn complete_tracker(&mut self, key: Key) {
        self.trackers.forget(self.settings.row(key), key, true);
    }

    pub(super) fn reserve_tracker(&mut self, key: Key, time: DateTime<Utc>) -> bool {
        let row = self.settings.row(key);
        if let Some(bucket) = self.trackers.rows.get_mut(&row) {
            let mut i = 0;
            while i < bucket.len() {
                match bucket[i] {
                    Some(existing) if self.pending[&existing].0 <= time => {
                        let (deadline, data) = self.pending.remove(&existing).unwrap();
                        self.deadlines.remove(&(deadline, existing));
                        self.pieces -= data.parts.len();
                        bucket.remove(i);
                        self.trackers.occupied -= 1;
                        self.counters.timeouts += 1;
                    }
                    Some(existing) if existing == key => return true,
                    Some(_) => i += 1,
                    None => {
                        bucket.remove(i);
                        self.trackers.occupied -= 1;
                        self.counters.timeouts += 1;
                    }
                }
            }
        }
        let capacity = self.memory.as_ref().map_or(self.settings.capacity, |m|
            m.limit().saturating_sub(self.settings.rows as usize * ROW) / TRACKER);
        if self.trackers.occupied >= capacity {
            match self.trackers.recycle(row, self.settings.rows) {
                None => return false,
                Some(Some(old)) => {
                    self.remove(old);
                    self.counters.hard_reuse += 1;
                }
                Some(None) => self.counters.soft_reuse += 1,
            }
        }
        self.trackers.rows.entry(row).or_default().push_front(Some(key));
        self.trackers.occupied += 1;
        let usage = self.settings.rows as usize * ROW + self.trackers.occupied * TRACKER;
        self.counters.memuse = self.counters.memuse.max(usage);
        if let Some(memory) = &mut self.memory {
            memory.observe(self.counters.memuse);
        }
        true
    }

    // Ordinary lookups expire only trackers in the selected row.
    // The manager visits every row when its own clock advances.
    pub(crate) fn sweep(&mut self, time: DateTime<Utc>) {
        while let Some(&(deadline, key)) = self.deadlines.first() {
            if deadline > time { break }
            self.remove(key);
            self.expire_tracker(key);
            self.counters.manager_timeouts += 1;
        }
        let retired = self.trackers.occupied - self.pending.len();
        if retired != 0 {
            self.counters.manager_timeouts += retired as u64;
            self.trackers.rows.retain(|_, row| {
                row.retain(Option::is_some);
                !row.is_empty()
            });
            self.trackers.occupied -= retired;
        }
        self.next_sweep = std::time::Instant::now() + std::time::Duration::from_secs(1);
    }

    // On replay, the manager checks for a new capture second even
    // when the entire file is read in less than a second of wall time.
    // Sample after a bounded batch, including unrelated packets. A
    // lookup in the same row can still expire its tracker immediately.
    pub(crate) fn replay_due(&self, received: u64, pool: u64) -> bool {
        self.trackers.occupied != 0 && received != 0 &&
            received.is_multiple_of(pool.min(2 * crate::flow::maintenance::BATCH as u64))
    }

    pub(crate) fn replay_tick(&mut self, time: DateTime<Utc>) {
        let second = time.timestamp();
        if self.trackers.occupied == 0 { return }
        if self.replay_sample.is_some_and(|(prev, _)| prev != 0 && second <= prev) { return }
        self.replay_sample = Some((second, self.counters.memuse));
        self.sweep(time);
    }

    pub(crate) fn finish_replay(&mut self, time: DateTime<Utc>) {
        // A manager that already visited this second does not report
        // allocations made later in the same second or run an extra pass.
        if let Some((prev, bytes)) = self.replay_sample {
            if prev != 0 && time.timestamp() <= prev {
                self.counters.memuse = bytes;
                return
            }
        }
        self.sweep(time);
    }

    pub(crate) fn tick(&mut self, time: DateTime<Utc>) {
        if self.trackers.occupied != 0 && std::time::Instant::now() >= self.next_sweep {
            self.sweep(time);
        }
    }
}
