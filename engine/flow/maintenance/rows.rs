//! The deadline indexes find manager work in time order. A packet
//! lookup instead visits one row from newest to oldest. Share that
//! sparse row index with periodic manager work and the shutdown walk.
use super::Key;
use crate::stats::flows::Manager;
use std::collections::BTreeMap;

struct Region {
    start: usize,
    end: usize,
    cursor: usize,
    counters: Manager,
}

impl Region {
    fn rate(&self, pressure: u32) -> usize {
        (((self.end - self.start) as f32 * (pressure.clamp(10, 100) as f32 / 100.0)) as usize).max(1)
    }
}

#[derive(Default)]
struct Row {
    keys: Vec<Key>,
    // A scan records the earliest deadline in whole seconds. A packet
    // extending the deadline without changing state leaves this hint
    // unchanged, so the next scan can count a still-active flow again.
    next_check: i64,
}

#[derive(Default)]
pub(in crate::flow) struct Rows {
    count: usize,
    regions: Vec<Region>,
    occupied: BTreeMap<usize, Row>,
    // In single-worker replay, advance the first scan in lockstep
    // with the capture clock (completed packets, initial batch size).
    initial: Option<(u64, u64)>,
    next: Option<i64>,
    emergency: bool,
}

impl Rows {
    pub(in crate::flow) fn for_policy(policy: &super::Policy) -> Self {
        let n = policy.managers.0.as_ref().map_or(0, |pool| pool.len());
        Self::new(policy.capacity.rows(), n)
    }

    fn new(count: usize, n: usize) -> Self {
        if n == 0 { return Self { count, ..Self::default() } }
        let width = count / n;
        let regions = (0..n).map(|i| {
            let start = width * i;
            let end = if i + 1 == n { count } else { start + width };
            Region { start, end, cursor: start, counters: Manager::default() }
        }).collect();
        Self { count, regions, ..Self::default() }
    }

    // The first live match ends a lookup. Pack newer survivors against
    // the end of the vector as we go, then close one gap. Removing each
    // timeout separately would scan and shift long rows repeatedly.
    pub(in crate::flow) fn expire(&mut self, hash: u32, lookup: &Key, mut detach: impl FnMut(&Key) -> bool) {
        let index = hash as usize % self.count;
        let Some(row) = self.occupied.get_mut(&index) else { return };
        let mut start = 0;
        let mut kept = row.keys.len();
        for i in (0..row.keys.len()).rev() {
            let key = &row.keys[i];
            if detach(key) { continue }
            if key == lookup {
                start = i + 1;
                break
            }
            kept -= 1;
            if kept != i { row.keys[kept] = row.keys[i]; }
        }
        if kept != start {
            row.keys.drain(start..kept);
            self.trim(index);
        }
    }

    pub(in crate::flow) fn insert(&mut self, public_id: u64, key: Key) {
        // Only the low word holds the tuple hash. Ignore the time bits.
        let index = public_id as u32 as usize % self.count;
        let row = self.occupied.entry(index).or_default();
        if row.keys.is_empty() { row.keys.reserve_exact(1); }
        row.keys.push(key);
        row.next_check = 0;
    }

    pub(in crate::flow) fn invalidate(&mut self, public_id: u64) {
        let index = public_id as u32 as usize % self.count;
        self.occupied.get_mut(&index).expect("indexed flow row").next_check = 0;
    }

    pub(in crate::flow) fn head(&self, index: usize) -> Option<Key> {
        self.occupied.get(&index)?.keys.last().copied()
    }

    pub(in crate::flow) fn remove(&mut self, public_id: u64, key: &Key, timeout: bool, pending: bool) {
        let index = public_id as u32 as usize % self.count;
        let row = self.occupied.get_mut(&index).expect("occupied flow row");
        if timeout && !self.regions.is_empty() {
            let owner = self.regions.partition_point(|r| r.end <= index);
            let counters = &mut self.regions[owner].counters;
            counters.longest = counters.longest.max(row.keys.len() as u64);
            counters.expired += 1;
            counters.pending += u64::from(pending);
        }
        let pos = row.keys.iter().rposition(|k| k == key).expect("indexed flow key");
        row.keys.remove(pos);
        self.trim(index);
    }

    fn trim(&mut self, index: usize) {
        let row = self.occupied.get_mut(&index).unwrap();
        if row.keys.is_empty() { self.occupied.remove(&index); }
        else if row.keys.capacity() > 4 * row.keys.len() { row.keys.shrink_to_fit(); }
    }

    // Both shutdown passes walk the same hash rows, newest first.
    // Separate pending work without copying the remaining keys.
    pub(in crate::flow) fn extract<T>(&mut self, mut take: impl FnMut(&Key) -> Option<T>) -> Vec<T> {
        let mut work = Vec::new();
        for row in self.occupied.values_mut() {
            let start = work.len();
            row.keys.retain(|key| {
                let Some(item) = take(key) else { return true };
                work.push(item);
                false
            });
            work[start..].reverse();
        }
        work
    }

    pub(in crate::flow) fn into_keys(self) -> impl Iterator<Item = Key> {
        self.occupied.into_values().flat_map(|row| row.keys.into_iter().rev())
    }

    pub(super) fn sample(&self, pressure: u32) -> Vec<Manager> {
        self.regions.iter().map(|r| {
            let mut counters = r.counters;
            if counters.rate == 0 { counters.rate = r.rate(pressure) as u64; }
            counters
        }).collect()
    }

    pub(super) fn progress(&mut self, done: u64, total: u64) {
        self.initial = Some((done.min(total), total));
    }

    pub(super) fn starting(&self) -> bool { self.initial.is_some() }

    pub(super) fn ready(&self, ms: i64, emergency: bool) -> bool {
        !self.regions.is_empty() &&
            (self.starting() || (emergency && !self.emergency) || self.next.is_none_or(|next| ms >= next))
    }

    // With nothing due, only the counters and next scan time change.
    pub(super) fn walk(&mut self, ms: i64, pressure: u32, emergency: bool,
                       mut deadline: impl FnMut(&Key) -> i64) {
        self.walk_rows(ms, pressure, emergency, |_, row, stats| {
            if row.next_check <= ms.div_euclid(1000) {
                row.next_check = row.keys.iter().map(&mut deadline).min().unwrap();
                stats.longest = stats.longest.max(row.keys.len() as u64);
                stats.active += row.keys.len() as u64;
            }
        });
    }

    // The manager only needs the sparse index to select its rows.
    // Keep the keys in place so a long collision chain costs one index.
    pub(super) fn select(mut self, ms: i64, pressure: u32, emergency: bool) -> (Self, Vec<usize>) {
        let mut selected = Vec::new();
        self.walk_rows(ms, pressure, emergency, |index, _, _| selected.push(index));
        (self, selected)
    }

    // The hint only affects sampling. Always consult the full deadline
    // before releasing a flow, including a change to emergency timeouts.
    pub(super) fn check(&mut self, index: usize, now: i64, mut inspect: impl FnMut(&Key) -> (i64, bool)) {
        let row = self.occupied.get_mut(&index).unwrap();
        let mut live = 0;
        let mut next = i64::MAX;
        for key in row.keys.iter().rev() {
            let (deadline, expired) = inspect(key);
            next = next.min(deadline);
            live += usize::from(!expired);
        }
        if row.next_check <= now || live < row.keys.len() {
            row.next_check = next;
            let owner = self.regions.partition_point(|r| r.end <= index);
            let stats = &mut self.regions[owner].counters;
            stats.longest = stats.longest.max(row.keys.len() as u64);
            stats.active += live as u64;
        }
    }

    fn walk_rows(&mut self, ms: i64, pressure: u32, emergency: bool,
                 mut visit: impl FnMut(usize, &mut Row, &mut Manager)) {
        if !self.ready(ms, emergency) {
            return
        }
        self.emergency = emergency;
        if emergency { self.initial = None; }
        let initial = self.initial;
        let mut interval = 1000;
        for region in &mut self.regions {
            let rate = region.rate(pressure);
            let stats = &mut region.counters;
            // A pressure sample sizes the next work unit. The current
            // walk uses the allocation from the previous manager pass.
            let scheduled = if stats.rate == 0 { rate } else { stats.rate as usize };
            if stats.rate == 0 || (!emergency && initial.is_none()) { stats.rate = rate as u64; }
            let width = region.end - region.start;
            if width == 0 { continue }
            let mut remaining = if emergency { width }
            else if let Some((done, total)) = initial {
                let target = region.start + (scheduled as u64 * done / total) as usize;
                target.saturating_sub(region.cursor)
            } else { scheduled.min(width) };
            interval = interval.min(if emergency { 250 } else { 1000 - (rate / 1000).min(750) });
            let start = region.cursor;
            while remaining > 0 {
                let n = remaining.min(region.end - region.cursor);
                for (&index, row) in self.occupied.range_mut(region.cursor..region.cursor + n) {
                    visit(index, row, stats);
                }
                region.cursor += n;
                if region.cursor == region.end { region.cursor = region.start; }
                remaining -= n;
            }
            // The reference counts a wrap only when the new cursor is
            // below the previous one. Emergency walks always count.
            if emergency || region.cursor < start { stats.passes += 1; }
        }
        if initial.is_none() || self.next.is_none() {
            self.next = Some(ms.saturating_add(interval as i64));
        }
        if initial.is_some_and(|(done, total)| done == total) { self.initial = None; }
    }
}

#[test]
fn every_live_and_expired_prefix_keeps_row_order() {
    let mut packet = super::super::tests::packet();
    let keys: [Key; 8] = std::array::from_fn(|i| {
        packet.ports[0] = 4000 + i as u16;
        Key::new(&packet, true, true)
    });
    for mask in 0..128u8 {
        let expired = |i: usize| mask & (1 << i) != 0;
        // The last lookup has no matching entry.
        for (target, lookup) in keys.iter().enumerate() {
            let mut rows = Rows::new(1, 0);
            for &key in &keys[..7] { rows.insert(0, key); }
            let mut visits = Vec::new();
            rows.expire(0, lookup, |key| {
                let i = keys.iter().position(|k| k == key).unwrap();
                visits.push(i);
                expired(i)
            });
            let first = if target < 7 && !expired(target) { target } else { 0 };
            assert_eq!(visits, (first..7).rev().collect::<Vec<_>>());
            let expected = (0..7).rev().filter(|&i| i < first || !expired(i)).map(|i| keys[i]);
            assert!(rows.into_keys().eq(expected), "mask {mask}, target {target}");
        }
    }
}

#[test]
fn active_rows_keep_the_first_deadline_until_due_or_invalidated() {
    let mut rows = Rows::new(1, 1);
    let key = Key::new(&super::super::tests::packet(), true, true);
    rows.insert(0, key);
    for t in 100..=110 {
        if t == 101 { rows.invalidate(0); }
        rows.walk(t * 1000, 20, false, |_| t + 3);
    }
    let stats = rows.sample(20)[0];
    assert_eq!((stats.active, stats.passes, stats.longest), (5, 0, 1));
    // An emergency timer can be shorter than the recorded deadline.
    rows.check(0, 111, |_| (111, true));
    rows.remove(0, &key, true, false);
    assert_eq!(rows.sample(20)[0].expired, 1);
}

#[test]
fn initial_clock_samples_share_one_walk_and_timer() {
    let mut rows = Rows::new(100, 2);
    let key = Key::new(&super::super::tests::packet(), true, true);
    for id in [0, 5, 10, 15, 50, 55, 60, 65] { rows.insert(id, key); }
    rows.progress(1, 2);
    rows.walk(100, 40, false, |_| i64::MAX);
    assert!(rows.starting());
    assert!(rows.sample(40).iter().all(|s| s.active == 2));
    // Switching from full to compact flows can change the sampling
    // interval. Never move the cursor backwards or double-count a row.
    rows.progress(1, 4);
    rows.walk(200, 80, false, |_| i64::MAX);
    assert!(rows.sample(40).iter().all(|s| s.active == 2));
    rows.progress(1, 1);
    let (rows, selected) = rows.select(500, 80, false);
    assert_eq!(selected, [10, 15, 60, 65]);
    assert!(!rows.starting());
    assert!(!rows.ready(1099, false));
    assert!(rows.ready(1100, false));
    assert!(rows.ready(501, true));
}

#[test]
fn partial_passes_and_emergency_cover_only_owned_rows() {
    let mut rows = Rows::new(11, 2);
    let key = Key::new(&super::super::tests::packet(), true, true);
    for id in [0, 1 << 47, 4, 5, 10] { rows.insert(id, key); }
    rows.walk(0, 40, false, |_| i64::MAX);
    let first = rows.sample(40);
    assert_eq!((first[0].active, first[0].longest, first[1].active), (2, 2, 1));
    rows.walk(250, 40, false, |_| i64::MAX);
    assert_eq!(rows.sample(40), first);
    rows.remove(4, &key, true, true);
    rows.walk(300, 98, true, |_| i64::MAX);
    let last = rows.sample(98);
    assert_eq!((last[0].expired, last[0].pending, last[0].passes), (1, 1, 1));
    assert_eq!((last[1].active, last[1].expired, last[1].passes), (2, 0, 1));
}
