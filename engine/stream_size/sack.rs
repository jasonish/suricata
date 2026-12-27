//! Selective acknowledgements for one advertised receive window.
//! Intervals are half open, ordered in TCP serial space and disjoint.
//! No storage is allocated until the first accepted SACK block.

use crate::memory::{Charge, Pool};

// Charge against stream.memcap like the reference SACK tree (two u32
// edges, three pointers, colour and padding). The compact vector holds
// only the edges. Empty trackers are discarded after cumulative ACKs.
const RECORD: usize = 2 * size_of::<u32>() + 4 * size_of::<usize>();

#[derive(Default)]
pub(super) struct Tracker(Option<Box<Ranges>>);

impl Tracker {
    pub(super) fn bytes(&self) -> u32 { self.0.as_ref().map_or(0, |ranges| ranges.bytes()) }

    pub(super) fn update(&mut self, pool: &Pool, ack: u32, window: u32, end: u32, wire_ack: u32, blocks: &[u8]) {
        if self.0.is_none() && blocks.is_empty() { return }
        let ranges = self.0.get_or_insert_with(|| Box::new(Ranges::new(pool)));
        ranges.update(ack, window, end, wire_ack, blocks);
        if ranges.records.is_empty() { self.0 = None; }
    }
}

struct Ranges {
    charge: Charge,
    records: Vec<(u32, u32)>,
    size: u32,
}

// Limit sparse outstanding intervals per direction. Reaching the limit
// still permits merging and pruning the existing entries.
const MAX_RANGES: usize = 4096;

fn before(a: u32, b: u32) -> bool { (a.wrapping_sub(b) as i32) < 0 }

#[cfg(test)]
impl Default for Ranges {
    fn default() -> Self { Self::new(&Pool::new(0)) }
}

impl Ranges {
    fn new(pool: &Pool) -> Self { Self { charge: pool.tracker(), records: Vec::new(), size: 0 } }

    fn release(&mut self, count: usize) {
        if count == 0 { return }
        self.charge.release(count * RECORD);
        let n = self.records.len();
        if self.records.capacity() > n * 4 { self.records.shrink_to(n * 2); }
    }

    fn bytes(&self) -> u32 { self.size }

    fn insert(&mut self, ack: u32, window: u32, mut left: u32, mut right: u32) {
        if !before(left, right) || before(right, ack) || before(ack.wrapping_add(window), left) {
            return
        }
        let start = self.records.partition_point(|&(_, end)| before(end, left));
        let mut stop = start;
        while let Some(&(lo, hi)) = self.records.get(stop) {
            if before(right, lo) { break }
            if before(lo, left) { left = lo; }
            if before(right, hi) { right = hi; }
            self.size -= hi.wrapping_sub(lo);
            stop += 1;
        }
        if start == stop {
            if self.records.len() == MAX_RANGES || !self.charge.grow(RECORD) { return }
            if self.records.try_reserve(1).is_err() {
                self.charge.release(RECORD);
                return
            }
            self.records.insert(start, (left, right));
        } else {
            self.records[start] = (left, right);
            self.records.drain(start + 1..stop);
            self.release(stop - start - 1);
        }
        self.size += right.wrapping_sub(left);
    }

    fn prune(&mut self, ack: u32) {
        let past = self.records.partition_point(|&(_, hi)| !before(ack, hi));
        for (lo, hi) in self.records.drain(..past) {
            self.size -= hi.wrapping_sub(lo);
        }
        self.release(past);
        if let Some((lo, _)) = self.records.first_mut() {
            if before(*lo, ack) {
                self.size -= ack.wrapping_sub(*lo);
                *lo = ack;
            }
        }
    }

    fn update(&mut self, ack: u32, window: u32, end: u32, wire_ack: u32, blocks: &[u8]) {
        if !self.records.is_empty() { self.prune(ack); }
        for (i, record) in blocks.as_chunks::<8>().0.iter().enumerate() {
            let left = u32::from_be_bytes(record[..4].try_into().unwrap());
            let right = u32::from_be_bytes(record[4..].try_into().unwrap());
            // StreamTcpSackUpdatePacket reserves the second record for
            // D-SACK comparison and skips blocks below the wire ACK.
            if i == 1 || before(left, wire_ack) || !before(ack, right) || before(end, right) {
                continue
            }
            self.insert(ack, window, if before(left, ack) { ack } else { left }, right);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_record_budget_across_flows() {
        let pool = Pool::new(2 * RECORD);
        let mut other = Ranges::new(&pool);
        {
            let mut ranges = Ranges::new(&pool);
            ranges.insert(100, 100, 110, 120);
            ranges.insert(100, 100, 130, 140);
            ranges.insert(100, 100, 150, 160);
            other.insert(100, 100, 150, 160);
            assert_eq!(pool.used(), 2 * RECORD);
            assert_eq!((ranges.bytes(), other.bytes()), (20, 0));
            ranges.insert(100, 100, 120, 130);
            assert_eq!(pool.used(), RECORD);
            other.insert(100, 100, 150, 160);
            assert_eq!((ranges.bytes(), other.bytes()), (30, 10));
            assert_eq!(pool.used(), 2 * RECORD);
        }
        assert_eq!(pool.used(), RECORD);
        other.prune(160);
        assert_eq!(pool.used(), 0);
    }

    #[test]
    fn tracker_drops_capacity_on_ack_and_rejected_insert() {
        let pool = Pool::new(RECORD);
        let mut tracker = Tracker::default();
        let block = [0, 0, 0, 110, 0, 0, 0, 120];
        tracker.update(&pool, 100, 30, 105, 100, &block);
        assert!(tracker.0.is_none());
        tracker.update(&pool, 100, 30, 130, 100, &block);
        assert_eq!(pool.used(), RECORD);
        tracker.update(&pool, 110, 30, 140, 110, &[]);
        assert_eq!(pool.used(), RECORD);
        tracker.update(&pool, 120, 30, 150, 120, &[]);
        assert_eq!(pool.used(), 0);
        assert!(tracker.0.is_none());
    }

    #[test]
    fn wrap_around_and_ack_progress() {
        let mut ranges = Ranges::default();
        let ack = u32::MAX - 30;
        ranges.insert(ack, 128, 2, 10);
        ranges.insert(ack, 128, u32::MAX - 9, 3);
        assert_eq!(ranges.bytes(), 20);
        ranges.prune(u32::MAX);
        assert_eq!(ranges.bytes(), 11);
        ranges.prune(10);
        assert_eq!(ranges.bytes(), 0);
        assert!(ranges.records.is_empty());
    }

    #[test]
    fn duplicate_selective_ack_and_window_limits() {
        let mut ranges = Ranges::default();
        let raw: Vec<_> = [95u32, 98, 108, 110, 115, 120, 127, 134]
            .into_iter().flat_map(u32::to_be_bytes).collect();
        ranges.update(100, 30, 130, 100, &raw);
        assert_eq!(ranges.records, [(115, 120)]);
        ranges.update(117, 30, 147, 99, &raw[16..24]);
        assert_eq!(ranges.records, [(117, 120)]);
        ranges.update(120, 30, 150, 120, &[]);
        assert_eq!(ranges.bytes(), 0);
    }

    #[test]
    fn selective_ack_01() {
        let mut ranges = Ranges::default();
        ranges.insert(0, 100, 1, 10);
        assert_eq!(ranges.bytes(), 9);
        ranges.insert(0, 100, 10, 20);
        assert_eq!(ranges.bytes(), 19);
        ranges.insert(0, 100, 10, 20);
        assert_eq!(ranges.bytes(), 19);
        ranges.insert(0, 100, 1, 20);
        assert_eq!(ranges.bytes(), 19);
        assert_eq!(ranges.records[0].0, 1);
        assert_eq!(ranges.records[0].1, 20);
        assert_eq!(ranges.bytes(), 19);
    }

    #[test]
    fn selective_ack_02() {
        let mut ranges = Ranges::default();
        ranges.insert(0, 100, 10, 20);
        ranges.insert(0, 100, 1, 20);
        assert_eq!(ranges.records[0].0, 1);
        assert_eq!(ranges.records[0].1, 20);
        assert_eq!(ranges.bytes(), 19);
    }

    #[test]
    fn selective_ack_03() {
        let mut ranges = Ranges::default();
        ranges.insert(0, 100, 10, 20);
        ranges.insert(0, 100, 5, 15);
        ranges.insert(0, 100, 15, 25);
        assert_eq!(ranges.records[0].0, 5);
        assert_eq!(ranges.records[0].1, 25);
        assert_eq!(ranges.bytes(), 20);
    }

    #[test]
    fn selective_ack_04() {
        let mut ranges = Ranges::default();
        ranges.insert(0, 100, 0, 20);
        ranges.insert(0, 100, 30, 50);
        ranges.insert(0, 100, 10, 25);
        assert_eq!(ranges.records[0].0, 0);
        assert_eq!(ranges.records[0].1, 25);
        assert_eq!(ranges.bytes(), 45);
    }

    #[test]
    fn selective_ack_05() {
        let mut ranges = Ranges::default();
        ranges.insert(0, 100, 0, 20);
        ranges.insert(0, 100, 30, 50);
        ranges.insert(0, 100, 10, 35);
        assert_eq!(ranges.records[0].0, 0);
        assert_eq!(ranges.records[0].1, 50);
        assert_eq!(ranges.bytes(), 50);
    }

    #[test]
    fn selective_ack_06() {
        let mut ranges = Ranges::default();
        ranges.insert(0, 100, 0, 9);
        ranges.insert(0, 100, 11, 19);
        ranges.insert(0, 100, 21, 29);
        ranges.insert(0, 100, 31, 39);
        ranges.insert(0, 100, 0, 40);
        assert_eq!(ranges.records[0].0, 0);
        assert_eq!(ranges.records[0].1, 40);
        assert_eq!(ranges.bytes(), 40);
    }

    #[test]
    fn selective_ack_07() {
        let mut ranges = Ranges::default();
        ranges.insert(0, 100, 0, 9);
        ranges.insert(0, 100, 11, 19);
        ranges.insert(0, 100, 21, 29);
        ranges.insert(0, 100, 31, 39);
        ranges.insert(0, 100, 0, 40);
        assert_eq!(ranges.records[0].0, 0);
        assert_eq!(ranges.records[0].1, 40);
        assert_eq!(ranges.bytes(), 40);
        ranges.prune(10);
        assert_eq!(ranges.bytes(), 30);
    }

    #[test]
    fn selective_ack_08() {
        let mut ranges = Ranges::default();
        ranges.insert(0, 100, 0, 9);
        ranges.insert(0, 100, 11, 19);
        ranges.insert(0, 100, 21, 29);
        ranges.insert(0, 100, 31, 39);
        ranges.insert(0, 100, 0, 40);
        assert_eq!(ranges.records[0].0, 0);
        assert_eq!(ranges.records[0].1, 40);
        assert_eq!(ranges.bytes(), 40);
        ranges.prune(41);
        assert_eq!(ranges.bytes(), 0);
    }

    #[test]
    fn selective_ack_09() {
        let mut ranges = Ranges::default();
        ranges.insert(0, 100, 0, 9);
        ranges.insert(0, 100, 11, 19);
        ranges.insert(0, 100, 21, 29);
        ranges.insert(0, 100, 31, 39);
        ranges.insert(0, 100, 0, 40);
        assert_eq!(ranges.records[0].0, 0);
        assert_eq!(ranges.records[0].1, 40);
        assert_eq!(ranges.bytes(), 40);
        ranges.prune(39);
        assert_eq!(ranges.bytes(), 1);
    }

    #[test]
    fn selective_ack_10() {
        let mut ranges = Ranges::default();
        ranges.insert(0, 1000, 100, 119);
        ranges.insert(0, 1000, 111, 119);
        ranges.insert(0, 1000, 121, 129);
        ranges.insert(0, 1000, 131, 139);
        ranges.insert(0, 1000, 100, 140);
        assert_eq!(ranges.records[0].0, 100);
        assert_eq!(ranges.records[0].1, 140);
        assert_eq!(ranges.bytes(), 40);
        ranges.prune(99);
        assert_eq!(ranges.bytes(), 40);
    }

    #[test]
    fn selective_ack_11() {
        let mut ranges = Ranges::default();
        ranges.insert(0, 1000, 100, 119);
        ranges.insert(0, 1000, 111, 119);
        ranges.insert(0, 1000, 121, 129);
        ranges.insert(0, 1000, 131, 139);
        ranges.insert(0, 1000, 101, 140);
        assert_eq!(ranges.records[0].0, 100);
        assert_eq!(ranges.records[0].1, 140);
        assert_eq!(ranges.bytes(), 40);
        ranges.prune(99);
        assert_eq!(ranges.bytes(), 40);
    }

    #[test]
    fn selective_ack_12() {
        let mut ranges = Ranges::default();
        ranges.insert(0, 2000, 800, 1000);
        ranges.insert(0, 2000, 700, 900);
        ranges.insert(0, 2000, 600, 800);
        ranges.insert(0, 2000, 500, 700);
        ranges.insert(0, 2000, 100, 600);
        assert_eq!(ranges.records[0].0, 100);
        assert_eq!(ranges.records[0].1, 1000);
        assert_eq!(ranges.bytes(), 900);
        ranges.insert(0, 2000, 0, 1000);
        assert_eq!(ranges.bytes(), 1000);
        ranges.prune(500);
        assert_eq!(ranges.bytes(), 500);
    }

    #[test]
    fn selective_ack_13() {
        let mut ranges = Ranges::default();
        for i in 0..10 {
            ranges.insert(10000, 2000, 100 + 20 * i, 110 + 20 * i);
        }
        assert_eq!(ranges.bytes(), 0);
    }

    #[test]
    fn selective_ack_14() {
        let mut ranges = Ranges::default();
        for i in 0..10 {
            ranges.insert(1000, 2000, 4000 + 20 * i, 4010 + 20 * i);
        }
        assert_eq!(ranges.bytes(), 0);
    }
}
