//! Short circuit IPv4 by-source and by-destination suppression until the
//! inclusive deadline. The ordered index bounds eviction work per lookup.
use super::*;
use std::collections::BTreeSet;

type Deadline = (DateTime<Utc>, u64);

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(super) struct Report {
    hits: u64,
    missed: u64,
    stale: u64,
    checks: u64,
    expired: u64,
    pub(super) entries: usize,
}

impl Report {
    pub(super) fn message(self) -> String {
        // The cache is queried only for supported IPv4 trackers.
        format!("Perf: detect: threshold thread cache stats: cnt:{} nosupport:0 miss_expired:{} miss:{} hit:{}, entries:{}, housekeeping: checks:{}, expired:{}",
            self.hits + self.missed + self.stale, self.stale, self.missed, self.hits,
            self.entries, self.checks, self.expired)
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct Cache {
    report: Report,
    entries: BTreeMap<Slot, Deadline>,
    deadlines: BTreeSet<(Deadline, Slot)>,
    sequence: u64,
    last: i64,
}

impl Cache {
    fn evict(&mut self) {
        if let Some((_, key)) = self.deadlines.pop_first() { self.entries.remove(&key); }
    }

    pub(super) fn contains(&mut self, key: Slot, now: DateTime<Utc>) -> bool {
        // As in ThresholdCacheExpire, do at most two background removals
        // on the first lookup in each second. Always check the hit itself.
        if now.timestamp() > self.last {
            self.last = now.timestamp();
            // The reference counts both visits, even when the earliest
            // deadline hasn't passed and nothing will be removed.
            self.report.checks += self.deadlines.len().min(2) as u64;
            for _ in 0..2 {
                if self.deadlines.first().is_none_or(|((at, _), _)| *at >= now) { break }
                self.evict();
                self.report.expired += 1;
            }
        }
        let Some(&deadline) = self.entries.get(&key) else {
            self.report.missed += 1;
            return false
        };
        if deadline.0 >= now {
            self.report.hits += 1;
            return true
        }
        self.report.stale += 1;
        self.deadlines.remove(&(deadline, key));
        self.entries.remove(&key);
        false
    }

    pub(super) fn insert(&mut self, key: Slot, at: DateTime<Utc>, limit: usize) {
        if self.entries.len() >= limit { self.evict(); }
        self.sequence = self.sequence.wrapping_add(1);
        let deadline = (at, self.sequence);
        if let Some(old) = self.entries.insert(key, deadline) { self.deadlines.remove(&(old, key)); }
        self.deadlines.insert((deadline, key));
    }

    pub(super) fn report(&self) -> Report { Report { entries: self.entries.len(), ..self.report } }

    pub(super) fn clear(&mut self) {
        self.entries.clear();
        self.deadlines.clear();
        self.last = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evicts_earliest_deadline_then_oldest_insertion_and_keeps_boundary() {
        let mut cache = Cache::default();
        let t = DateTime::UNIX_EPOCH;
        let key = |rank| (rank, Key::Rule);
        let time = |n| t + chrono::TimeDelta::seconds(n);
        for (i, expiry) in [(0, 10), (1, 8), (2, 8), (3, 20)] {
            cache.insert(key(i), time(expiry), 3);
        }
        assert_eq!(cache.report().entries, 3);
        assert!(!cache.contains(key(1), time(1)));
        assert!(cache.contains(key(2), time(8)));
        assert!(!cache.contains(key(2), time(8) + chrono::TimeDelta::microseconds(1)));
        assert!(cache.contains(key(0), time(10)));
        assert!(cache.contains(key(3), time(11)));
        assert_eq!(cache.report(), Report { hits: 3, missed: 1, stale: 1, entries: 1,
            checks: 8, expired: 1 });
    }
}
