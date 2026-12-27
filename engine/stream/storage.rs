//! Storage for TCP reassembly. Consecutive bytes have a sliding head.
//! Data after a gap occupies packet-sized allocations, so a gap never
//! requires a zero-filled allocation proportional to its sequence span.

use std::collections::BTreeMap;
use std::ops::{Deref, DerefMut};
use anyhow::{Context, Result, ensure};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Failure { Memory, Regions, Limit, NoSegment, Buffer }

#[derive(Clone, Copy)]
pub(crate) struct Limits {
    pub(super) count: u16,
    pub(super) size: u32,
    pub(super) gap: u32,
}

fn region_count(wanted: u16) -> u16 {
    if wanted == 0 { 256 } else { wanted.min(256) }
}

impl Default for Limits {
    fn default() -> Self {
        Self { count: 8, size: 4 * 1024 * 1024, gap: 262144 }
    }
}

impl Limits {
    pub(crate) fn report(self, log: &mut Vec<String>, config: &BTreeMap<String, String>, cap: usize) {
        if let Some(wanted) = config.get("stream.reassembly.max-regions")
                .and_then(|s| s.trim().parse::<u16>().ok()).filter(|n| *n != self.count) {
            let detail = if wanted == 0 { "is no longer unlimited" } else { "is out of range" };
            log.push(format!("Warning: stream-tcp-reassemble: max-regions {wanted} {detail}: using {}", self.count));
        }
        log.push(format!("Config: stream-tcp-reassemble: stream.reassembly \"max-regions\": {}", self.count));
        let size = self.size;
        if size != 0 {
            if size < 64 * 1024 {
                log.push(format!("Warning: stream-tcp-reassemble: stream.reassembly.max-region-size {size} is small: inserts that do not fit are dropped, which can effectively disable reassembly"));
            }
            let bound = u64::from(size) * u64::from(self.count);
            if cap > 0 && bound > (cap / 8) as u64 {
                log.push(format!("Warning: stream-tcp-reassemble: stream.reassembly.max-region-size x max-regions lets one stream store {} MiB behind holes, more than 1/8 of the {} MiB reassembly memcap", bound >> 20, cap >> 20));
            }
        }
        log.push(format!("Config: stream-tcp-reassemble: stream.reassembly \"max-region-size\": {size}"));
    }

    pub(crate) fn load(config: &BTreeMap<String, String>) -> Result<Self> {
        let mut limits = Self::default();
        if let Some(value) = config.get("stream.reassembly.max-regions") {
            let wanted = value.trim().parse::<u16>().context("invalid stream.reassembly.max-regions")?;
            limits.count = region_count(wanted);
        }
        if let Some(value) = config.get("stream.reassembly.max-region-size") {
            limits.size = crate::config::size::size_u32(value)?;
            ensure!(limits.size == 0 || (2048..=1 << 30).contains(&limits.size),
                "stream.reassembly.max-region-size must be 0 or between 2048 and 1 GiB");
        }
        Ok(limits)
    }

    // Coordinates are relative to the end of the consecutive run. A
    // verified in-order extension is exempt from the sparse size cap.
    pub(super) fn check(&self, next: u32, dense: usize, queue: &Queue, start: u32, len: usize)
            -> Result<u16, Failure> {
        let left = start.wrapping_sub(next);
        let length = u32::try_from(len).map_err(|_| Failure::Limit)?;
        let right = left.checked_add(length).filter(|v| *v <= i32::MAX as u32)
            .ok_or(Failure::Limit)?;
        if length > REGION_LIMIT || (left == 0 && dense > (REGION_LIMIT - length) as usize) {
            return Err(Failure::Limit)
        }
        if left == 0 && queue.is_empty() { return Ok(1) }
        // Most out-of-order traffic is within a few packets of the head.
        // This upper bound avoids walking the entire queue on each insert.
        let extent = queue.back().map_or(right, |(seq, _)|
            right.max(seq.wrapping_sub(next).saturating_add(queue.longest)));
        if extent <= self.gap && (self.size == 0 || extent <= self.size) &&
                extent <= REGION_LIMIT.saturating_sub(dense as u32) {
            return Ok(1)
        }

        let split = queue.position(next, left);
        let existing = |(seq, data): &Segment| {
            let pos = seq.wrapping_sub(next);
            (pos, pos + data.len() as u32)
        };
        let intervals = queue.range(..split).map(existing)
            .chain(std::iter::once((left, right))).chain(queue.range(split..).map(existing));
        let mut count = 1;
        let mut origin = 0u32;
        let mut end = 0u32;
        let mut prefix = 0u32;
        for (start, stop) in intervals {
            if start > end.saturating_add(self.gap) {
                count += 1;
                if count > self.count { return Err(Failure::Regions) }
                origin = start;
            }
            if start <= prefix { prefix = prefix.max(stop); }
            end = end.max(stop);
            let retained = if origin == 0 { dense as u32 } else { 0 };
            if end - origin > REGION_LIMIT.saturating_sub(retained) { return Err(Failure::Limit) }
            if self.size != 0 && end.saturating_sub(origin.max(prefix)) > self.size {
                return Err(Failure::Regions)
            }
        }
        Ok(count)
    }
}

const REGION_LIMIT: u32 = 1 << 30;
type Segment = (u32, Vec<u8>);
pub(super) const SEGMENT_SIZE: usize = std::mem::size_of::<Segment>();

// Sort by distance to the next byte, never by the wire sequence number.
// Removing from the front does not move the surviving segments.
#[derive(Default)]
pub(super) struct Queue {
    segments: std::collections::VecDeque<Segment>,
    pub(super) latest: usize,
    longest: u32,
}

impl Deref for Queue {
    type Target = std::collections::VecDeque<Segment>;
    fn deref(&self) -> &Self::Target { &self.segments }
}

impl Queue {
    fn position(&self, next: u32, offset: u32) -> usize {
        self.partition_point(|(seq, _)| seq.wrapping_sub(next) <= offset)
    }

    pub(super) fn overlaps(&self, next: u32, start: u32, len: usize) -> std::ops::Range<usize> {
        let left = start.wrapping_sub(next);
        let from = left.checked_sub(self.longest).map_or(0, |pos| self.position(next, pos));
        from..self.position(next, left + len as u32 - 1)
    }

    pub(super) fn parts_mut(&mut self, range: std::ops::Range<usize>) -> impl Iterator<Item = &mut Segment> {
        self.segments.range_mut(range)
    }

    pub(super) fn prepare(&mut self, len: usize) -> Result<Vec<u8>, Failure> {
        self.segments.try_reserve(1).map_err(|_| Failure::Memory)?;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(len).map_err(|_| Failure::Memory)?;
        Ok(bytes)
    }

    pub(super) fn insert(&mut self, next: u32, seq: u32, data: Vec<u8>) {
        self.longest = self.longest.max(data.len() as u32);
        self.latest = self.position(next, seq.wrapping_sub(next));
        self.segments.insert(self.latest, (seq, data));
    }

    pub(super) fn pop(&mut self) -> Segment {
        let part = self.segments.pop_front().unwrap();
        if self.is_empty() {
            *self = Self::default();
        } else if self.capacity() >= 256 && self.len() < self.capacity() / 4 {
            self.segments.shrink_to(self.len() * 2);
        }
        part
    }

    // Overlap policy has already chosen each byte. Present it just once.
    pub(super) fn runs(&self, next: u32) -> impl Iterator<Item = (usize, &[u8])> {
        let mut edge = 0usize;
        self.iter().filter_map(move |(seq, data)| {
            let start = seq.wrapping_sub(next) as usize;
            let skip = edge.saturating_sub(start);
            if skip >= data.len() { return None }
            edge = start + data.len();
            Some((start + skip, &data[skip..]))
        })
    }
}

#[derive(Default)]
pub(super) struct Dense {
    storage: Vec<u8>,
    head: usize,
}

impl Deref for Dense {
    type Target = [u8];
    fn deref(&self) -> &[u8] { &self.storage[self.head..] }
}

impl DerefMut for Dense {
    fn deref_mut(&mut self) -> &mut [u8] { &mut self.storage[self.head..] }
}

impl Dense {
    pub(super) fn deferred(&self) -> usize { self.head }

    pub(super) fn capacity(&self) -> usize { self.storage.capacity() }

    fn compact(&mut self) {
        if self.head == 0 { return }
        let len = self.len();
        self.storage.copy_within(self.head.., 0);
        self.storage.truncate(len);
        self.head = 0;
    }

    pub(super) fn reserve(&mut self, len: usize, limit: usize) -> Result<(), Failure> {
        if len > self.storage.capacity() - self.storage.len() && self.head != 0 {
            self.compact();
        }
        let required = self.storage.len().checked_add(len).ok_or(Failure::Limit)?;
        if required > self.capacity() && required > limit { return Err(Failure::Memory) }
        if self.capacity().saturating_mul(2) > limit || self.storage.try_reserve(len).is_err() {
            self.storage.try_reserve_exact(len).map_err(|_| Failure::Memory)?;
        }
        Ok(())
    }

    pub(super) fn append(&mut self, bytes: &[u8]) {
        self.storage.extend_from_slice(bytes);
    }

    pub(super) fn slide(&mut self, count: usize) {
        self.head += count;
        if self.is_empty() {
            self.storage.clear();
            self.head = 0;
            if self.storage.capacity() > 4096 { self.storage = Vec::new(); }
        } else if self.head >= 4096 && self.head >= self.len() {
            self.compact();
            if self.len() < self.storage.capacity() / 4 {
                self.storage.shrink_to(self.len().saturating_mul(2).max(4096));
            }
        }
    }
}

#[cfg(test)]
mod legacy;
