//! Logical reservations for the per-worker TCP segment pool. Payload
//! storage is charged independently as the reassembly window grows.
use super::{Budget, Failure, Retained, Usage};
use crate::decode::Packet;
use crate::driver::{Replay, Stats};
use crate::flow::Flow;
use crate::memory::Allocation;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;
use anyhow::{Context, Result};

// TcpSegment uses four native pointers and 24 bytes of packed fields.
// Conditional PCAP storage adds a timestamp, two lengths, a pointer
// and the initial 64-byte packet header allocation.
pub(crate) const SLOT: usize = 24 + 4 * size_of::<usize>();
const HEADER: usize = (16 + size_of::<usize>()).next_multiple_of(align_of::<u64>()) + 64;
const EXHAUSTED: &str = "failed to setup/expand stream segment pool. Expand stream.reassembly.memcap?";

pub(crate) fn load(config: &BTreeMap<String, String>) -> Result<usize> {
    let Some(value) = config.get("stream.reassembly.segment-prealloc") else { return Ok(2048) };
    value.parse::<u32>().map(|v| v as usize)
        .with_context(|| format!("segment-prealloc of {value} is invalid"))
}

pub(crate) fn allocation(slots: usize, workers: usize, headers: bool, limit: usize) -> Result<usize> {
    let size = if headers { SLOT + HEADER } else { SLOT };
    slots.checked_mul(workers).and_then(|n| n.checked_mul(size))
        .filter(|bytes| *bytes <= limit).context(EXHAUSTED)
}

impl Budget {
    // The coordinator has already reserved all parallel workers' slots
    // together. Attribute this worker's share to its own memory sample.
    pub(crate) fn preallocate(&self, slots: usize, workers: usize, headers: bool) -> Result<()> {
        let bytes = allocation(slots, workers, headers, self.limit())?;
        debug_assert_eq!(self.0.get(), 0);
        self.0.usage.set(Usage { fixed: bytes, ..Usage::default() });
        self.0.slot_size.set(if headers { SLOT + HEADER } else { SLOT });
        self.0.slots.preallocate(slots * workers);
        Ok(())
    }

    fn acquire(&self, counts: &mut Stats) -> Result<(), Failure> {
        match self.0.slots.acquire() {
            Allocation::Cached => counts.segment_cache += 1,
            Allocation::New if !self.0.reserve_fixed(self.0.slot_size.get().max(SLOT), self.2) => {
                counts.segment_denied += 1;
                return Err(Failure::NoSegment)
            }
            _ => counts.segment_pool += 1,
        }
        Ok(())
    }

    // One descriptor per accepted TCP segment, independent of how many
    // consumers (protocol, raw detection, alert payload) read its data.
    pub(crate) fn track_segment(&self, flow: &mut Flow, dir: usize, p: &Packet,
                                depth: usize, different: bool, counts: &mut Stats) -> bool {
        let flags = p.header[13];
        // Packet rules can see payload even when the TCP state handler
        // did not queue it. A reset can reopen an earlier state, but a
        // session that stays closed cannot accept more stream data.
        if p.payload.is_empty() || flags & 4 != 0 ||
                flow.tcp_state == "none" ||
                flow.session.previous == Some("closed") && flow.tcp_state == "closed" ||
                flow.tcp_state == "syn_sent" && flags & 2 == 0 ||
                flags & 2 != 0 && (!flow.session.fast_open || flow.session.ignored_syn_data) ||
                flow.session.repeated_fin(flags) ||
                flow.session.stopped[dir] || flow.progress[dir].at_depth() {
            return true
        }
        let seq = u32::from_be_bytes(p.header[4..8].try_into().unwrap())
            .wrapping_add(u32::from(flags & 2 != 0));
        let first = flow.progress[dir].isn().map_or(seq, |v| v.wrapping_add(1));
        // Reject the entire segment crossing the depth limit, before
        // allocating a descriptor. The driver reports the transition.
        let len = p.payload.len();
        if depth != 0 {
            if flow.progress[dir].past_depth(seq, len, depth) { return true }
            let base = flow.session.segments.as_ref().and_then(|w| w.sides[dir].base).unwrap_or(first);
            if seq.wrapping_add(len as u32).wrapping_sub(base) as i32 <= 0 { return true }
        }

        if let Err(why) = self.acquire(counts) {
            self.0.failure.set(Some(why));
            return false
        }
        let window = flow.session.segments.get_or_insert_with(|| Box::new(Window::new(&self.0)));
        let result = window.insert(dir, first, seq, len, self.2);
        flow.session.overlap = result.overlap;
        if result.overlap {
            counts.segment_overlap += 1;
            // An exact duplicate has its own normalization path. The
            // counter records differences found on neighbouring spans.
            if different && !result.duplicate { counts.overlap_diff += 1; }
        }
        if let Some(failure) = result.failure {
            if failure == Failure::Buffer {
                if result.overlap { counts.overlap_failed += 1; }
                else { counts.insert_failed += 1; }
            }
            self.0.failure.set(Some(failure));
            return false
        }
        true
    }
}

impl Retained {
    fn return_slots(&self, count: usize) {
        let freed = self.slots.release(count);
        if freed > 0 { self.release_fixed(freed * self.slot_size.get().max(SLOT)); }
    }
}

// Each region beyond the embedded primary has two pointers, two
// lengths and an absolute stream offset in the reference allocation.
const REGION_HEADER: usize = 16 + 2 * size_of::<usize>();
// StreamingBufferBlock packs a u64 offset and u32 length around
// the native red-black tree link (three pointers and a padded color).
const BLOCK: usize = 12 + 4 * size_of::<usize>();
const PAGE: usize = 2048;
const GAP_STEP: usize = 4096;
const DENSE_STEP: usize = 1024 * 1024;

struct Region {
    start: u64,
    capacity: usize,
}

impl Region {
    fn end(&self) -> u64 { self.start + self.capacity as u64 }
    fn charge(&self) -> usize { self.capacity + REGION_HEADER }
}

#[derive(Default)]
struct Side {
    // Sequence at the left edge and its monotonically increasing offset.
    base: Option<u32>,
    offset: u64,
    capacity: usize,
    spans: BTreeSet<(u64, u64)>,
    extra: Option<Box<Extra>>,
}

// In-order TCP without conditional PCAP logging needs neither container.
#[derive(Default)]
struct Extra {
    sparse: Vec<Region>,
    // A rejected insert advances the segment list's right edge but
    // cannot contribute any bytes to an application or raw probe.
    refused_end: Option<u32>,
    saved: BTreeMap<(u64, u64), crate::pcap_log::Saved>,
    // Once a hole appears, the buffer tracks disjoint runs until the
    // last byte is retired. Adjacent segments share a single block.
    blocks: BTreeMap<u64, u64>,
    live: u64,
    deferred: usize,
    deferred_data: usize,
}

impl Extra {
    fn add_block(&mut self, (mut left, mut right): (u64, u64), budget: &Retained,
                 limit: usize) -> Result<(), Failure> {
        // The new node must fit even when consolidation returns it.
        if !budget.reserve_fixed(BLOCK, limit) { return Err(Failure::Buffer) }
        let before = self.blocks.len();
        if let Some((&start, &end)) = self.blocks.range(..left).next_back() {
            if end >= left { left = start; }
        }
        while let Some((&start, &end)) = self.blocks.range(left..).next() {
            if start > right { break }
            self.blocks.remove(&start);
            self.live -= end - start;
            right = right.max(end);
        }
        if self.blocks.len() < before {
            budget.release_fixed((before - self.blocks.len()) * BLOCK);
        }
        self.live += right - left;
        self.blocks.insert(left, right);
        Ok(())
    }

    fn trim_blocks(&mut self, target: u64, budget: &Retained) {
        let before = self.blocks.len();
        while let Some((&start, &end)) = self.blocks.first_key_value() {
            if start >= target { break }
            self.blocks.pop_first();
            self.live -= end.min(target) - start;
            if end > target {
                self.blocks.insert(target, end);
                break
            }
        }
        if self.blocks.len() < before {
            budget.release_fixed((before - self.blocks.len()) * BLOCK);
        }
    }
}

impl Side {
    fn sparse(&self) -> bool { self.extra.as_ref().is_some_and(|e| !e.blocks.is_empty()) }

    // Only a run beginning at the current base is in order. The
    // descriptor list may contain later segments beyond a hole.
    fn contiguous_end(&self) -> u64 {
        if let Some(extra) = self.extra.as_deref().filter(|e| !e.blocks.is_empty()) {
            extra.blocks.get(&self.offset).copied().unwrap_or(self.offset)
        } else {
            self.spans.last().map_or(self.offset, |&(_, end)| end)
        }
    }

    fn track_blocks(&mut self, span: (u64, u64), budget: &Retained,
                    limit: usize) -> Result<(), Failure> {
        if !self.sparse() {
            let end = self.spans.last().map_or(self.offset, |&(_, end)| end);
            if span.0 <= end { return Ok(()) }
            if end > self.offset {
                self.extra.get_or_insert_with(Default::default)
                    .add_block((self.offset, end), budget, limit)?;
            }
        }
        self.extra.get_or_insert_with(Default::default).add_block(span, budget, limit)
    }

    fn regions(&self) -> &[Region] {
        self.extra.as_ref().map_or(&[], |extra| &extra.sparse)
    }

    fn regions_mut(&mut self) -> &mut Vec<Region> {
        &mut self.extra.get_or_insert_with(Default::default).sparse
    }

    fn charge(&self) -> usize {
        self.capacity + self.regions().iter().map(Region::charge).sum::<usize>()
    }

    // Keep the common in-order path allocation free. A segment close
    // enough to two regions can bridge them. Compute the reservation
    // before modifying either region so a refusal leaves both intact.
    fn reserve(&mut self, (left, right): (u64, u64), budget: &Retained, limit: usize)
            -> Result<(), Failure> {
        // Insertion first compacts any physically deferred slide.
        if let Some(extra) = &mut self.extra { extra.deferred = 0; }
        let end = self.offset + self.capacity as u64;
        if right <= end { return Ok(()) }
        let limits = budget.limits.get();
        let gap = u64::from(limits.gap);
        let primary = left <= end + gap;
        let sparse = self.extra.as_ref().map_or(&[][..], |extra| extra.sparse.as_slice());
        let first = if primary { 0 } else { sparse.partition_point(|r| r.end() + gap < left) };
        let mut past = sparse.partition_point(|r| r.start <= right + gap);
        // The initial page is a separate allocation. It remains
        // charged if growing to the full first segment fails.
        if primary && past == 0 && self.capacity == 0 {
            let initial = sparse.first().map_or(PAGE, |r| PAGE.min((r.start - self.offset) as usize));
            let usage = budget.usage.get();
            let windows = usage.windows.checked_add(initial).ok_or(Failure::Buffer)?;
            if !budget.resize(Usage { windows, ..usage }, limit) { return Err(Failure::Buffer) }
            self.capacity = initial;
            if right <= self.offset + initial as u64 { return Ok(()) }
        }
        let new = !primary && first == past;
        if new && sparse.len() + 1 >= usize::from(limits.count) {
            return Err(Failure::Regions)
        }
        let start = if primary { self.offset } else if new { left } else { left.min(sparse[first].start) };
        let mut stop = if first == past { right } else { right.max(sparse[past - 1].end()) };
        // A new auxiliary region takes the exact segment length,
        // with one initial page as a minimum. Only consolidation
        // and growth round up to a multiple of the page size.
        let mut capacity = if new {
            let available = sparse.get(first).map_or(u64::MAX, |r| r.start - start);
            (stop - start).max(PAGE as u64).min(available)
        } else {
            (stop - start).next_multiple_of(PAGE as u64)
        };
        // Rounding a growth up to a page can touch another region.
        while let Some(r) = sparse.get(past).filter(|r| r.start < start + capacity) {
            stop = stop.max(r.end());
            capacity = (stop - start).next_multiple_of(PAGE as u64);
            past += 1;
        }
        // The region limit applies to bytes beyond the first hole.
        // Charge the unrounded span, including any intervening gap.
        // Never refuse a legal insert just because of page rounding.
        let mut ceiling = 1 << 30;
        if limits.size != 0 {
            let prefix = if primary {
                let edge = self.contiguous_end();
                if left <= edge { right.max(edge) - start } else { edge - start }
            } else { 0 };
            ceiling = ceiling.min(prefix + u64::from(limits.size));
            if stop - start > ceiling { return Err(Failure::Regions) }
            capacity = capacity.min(ceiling);
        }
        let capacity = usize::try_from(capacity).map_err(|_| Failure::Limit)?;
        let old = sparse[first..past].iter().map(Region::charge).sum::<usize>() +
            if primary { self.capacity } else { 0 };
        let size = capacity.checked_add(if primary { 0 } else { REGION_HEADER }).ok_or(Failure::Limit)?;
        let usage = budget.usage.get();
        let windows = (usage.windows - old).checked_add(size).ok_or(Failure::Buffer)?;
        // Grow a dense primary geometrically, then in 1 MiB steps.
        // Out-of-order growth uses 4 KiB pages. Merged regions have
        // already been sized exactly. Never extend into the next one.
        let mut target = capacity;
        if primary && past == 0 {
            let dense = !self.sparse() && sparse.is_empty() &&
                left <= self.spans.last().map_or(self.offset, |&(_, end)| end);
            let preferred = if dense {
                self.capacity.saturating_add(self.capacity.min(DENSE_STEP))
            } else {
                capacity.next_multiple_of(GAP_STEP)
            };
            let mut ceiling = ceiling as usize;
            if let Some(next) = sparse.first() {
                ceiling = ceiling.min((next.start - start) as usize);
            }
            target = target.max(preferred.min(ceiling / PAGE * PAGE));
        }
        if new { self.regions_mut().try_reserve(1).map_err(|_| Failure::Buffer)?; }
        // A refusal of the speculative growth does not reject the
        // segment if the minimum rounded allocation still fits.
        let grown = target > capacity && windows.checked_add(target - capacity)
            .is_some_and(|windows| budget.resize(Usage { windows, ..usage }, limit));
        if !grown && !budget.resize(Usage { windows, ..usage }, limit) { return Err(Failure::Buffer) }
        if primary {
            self.capacity = if grown { target } else { capacity };
            if past != 0 { self.regions_mut().drain(..past); }
        } else {
            self.regions_mut().splice(first..past, [Region { start, capacity }]);
        }
        Ok(())
    }

    fn slide(&mut self, edge: u32, keep: usize, budget: &Retained) {
        let Some(base) = self.base else { return };
        let step = edge.wrapping_sub(base) as i32;
        if step <= 0 || step as usize <= keep { return }
        // The buffer can advance into a segment. Its descriptor stays
        // until the entire segment is before the new left edge.
        let target = self.offset + (step as usize - keep) as u64;
        let before = self.spans.len();
        while let Some(&span) = self.spans.first().filter(|(_, end)| *end <= target) {
            self.spans.pop_first();
            if let Some(extra) = &mut self.extra { extra.saved.remove(&span); }
        }
        budget.return_slots(before - self.spans.len());
        let old = self.charge();
        let mut slide = (target - self.offset) as usize;
        if let Some(extra) = &mut self.extra {
            // A deferred slide prunes descriptors and logical blocks,
            // but the physical prefix stays put until compaction.
            if extra.deferred == 0 {
                extra.deferred_data = extra.blocks.get(&self.offset)
                    .map_or(0, |end| end.saturating_sub(self.offset) as usize);
            }
            slide += std::mem::take(&mut extra.deferred);
        }
        // On crossing a hole, promote the first surviving region.
        // Compact only the consumed part of that region, measured
        // from its own start rather than the old primary.
        if !self.regions().is_empty() && slide >= self.capacity {
            let retired = self.regions().partition_point(|r| r.end() <= target);
            self.regions_mut().drain(..retired);
            if self.regions().first().is_some_and(|r| r.start <= target) {
                let region = self.regions_mut().remove(0);
                self.capacity = region.capacity;
                slide = (target - region.start) as usize;
            } else {
                self.capacity = 0;
                slide = 0;
            }
        }
        if let Some(extra) = self.extra.as_mut().filter(|e| !e.blocks.is_empty()) {
            // Small slides release block nodes immediately. Their pages
            // remain allocated until a larger compaction is worthwhile.
            if slide < PAGE.max(self.capacity / 2) {
                extra.deferred = slide;
            } else if slide < self.capacity {
                let rest = self.capacity - slide;
                let size = if extra.live * 64 < rest as u64 {
                    // Relocating a few live blocks costs less than moving
                    // the entire allocation including intervening holes.
                    let edge = target + rest as u64;
                    extra.blocks.range(..edge).next_back().map_or(0, |(_, end)| {
                        end.saturating_sub(target) as usize
                    })
                } else { rest };
                self.capacity = self.capacity.min(size.next_multiple_of(PAGE).max(PAGE));
            }
            extra.trim_blocks(target, budget);
        } else if self.capacity > DENSE_STEP {
            let live = self.spans.last().map_or(0, |&(_, end)| end.saturating_sub(target) as usize);
            let need = live.next_multiple_of(PAGE).max(PAGE);
            if need <= self.capacity / 4 { self.capacity = 2 * need; }
        }
        if let Some(next) = self.regions().first() {
            self.capacity = self.capacity.min((next.start - target) as usize);
        }
        let charge = self.charge();
        if charge != old {
            let usage = budget.usage.get();
            budget.resize(Usage { windows: usage.windows - old + charge, ..usage }, usize::MAX);
        }
        self.base = Some(base.wrapping_add((target - self.offset) as u32));
        self.offset = target;
    }
}

struct Insert {
    failure: Option<Failure>,
    overlap: bool,
    duplicate: bool,
}

pub(crate) struct Window {
    budget: Rc<Retained>,
    sides: [Side; 2],
    pub(super) peak_regions: [u16; 2],
    dropped: [u32; 2],
}

impl Window {
    fn new(budget: &Rc<Retained>) -> Self {
        Self { budget: Rc::clone(budget), sides: Default::default(), peak_regions: [1; 2], dropped: [0; 2] }
    }

    // Clearing the streaming buffer resets its absolute offset, but
    // the sequence numbers still bound the length of a declared frame.
    pub(crate) fn retained_length(&self, dir: usize) -> u64 {
        let side = &self.sides[dir];
        side.spans.last().map_or(0, |&(_, end)| end.saturating_sub(side.offset))
    }

    pub(crate) fn sparse(&self, dir: usize) -> bool {
        self.sides[dir].sparse()
    }

    // The right edge of a completed frame can fall inside a later
    // run even though the stream still has a hole before that run.
    pub(crate) fn covered_end(&self, dir: usize, end: u64) -> bool {
        let side = &self.sides[dir];
        if let Some(extra) = side.extra.as_ref().filter(|e| !e.blocks.is_empty()) {
            extra.blocks.range(..end).next_back().is_some_and(|(_, &right)| right >= end)
        } else {
            side.contiguous_end() >= end
        }
    }

    pub(crate) fn left_edge(&self, dir: usize) -> u64 {
        self.sides[dir].offset
    }

    pub(crate) fn contiguous_end(&self, dir: usize) -> u64 {
        self.sides[dir].contiguous_end()
    }

    // Parser consumption can precede inspection and logging. The
    // descriptor window remains authoritative until post-log pruning.
    pub(crate) fn diagnostics(&self, dir: usize, release: Option<u32>) -> Option<(u32, super::Diagnostics)> {
        let side = &self.sides[dir];
        let base = side.base?;
        // A parser can already have dropped the bytes after a gap.
        // Only the run starting at the current base is contiguous.
        // The tracked length includes every disjoint run.
        let extra = side.extra.as_deref();
        let consecutive = if side.spans.is_empty() { self.dropped[dir] as usize }
            else { side.contiguous_end().saturating_sub(side.offset) as usize };
        // The second timeout sees the first direction after pruning.
        // Project the slide without changing descriptors or pool usage.
        let slide = release.map_or(0, |ack| (ack.wrapping_sub(base) as i32).max(0) as usize).min(consecutive);
        let count = if slide == 0 { side.spans.len() }
            else { side.spans.iter().filter(|(_, end)| *end > side.offset + slide as u64).count() };
        let tracked = extra.map_or(0, |e| (e.live as usize).saturating_sub(slide));
        let deferred = extra.map_or(0, |e| {
            if slide == 0 { return e.deferred }
            let pending = e.deferred + slide;
            if e.live != 0 && pending < PAGE.max(side.capacity / 2) { pending } else { 0 }
        });
        let physical = if deferred != 0 && tracked != 0 {
            extra.filter(|e| e.deferred != 0).map_or(consecutive, |e| e.deferred_data)
        } else { consecutive - slide };
        Some((base.wrapping_add(slide as u32), super::Diagnostics {
            count, capacity: side.capacity, consecutive: physical, deferred, tracked,
        }))
    }

    pub(crate) fn reported_edge(&self, dir: usize, stored: Option<u32>) -> Option<u32> {
        let refused = self.sides[dir].extra.as_ref().and_then(|s| s.refused_end);
        refused.filter(|end| stored.is_none_or(|n| end.wrapping_sub(n) as i32 > 0)).or(stored)
    }

    pub(crate) fn pending(&self) -> bool { self.sides.iter().any(|s| !s.spans.is_empty()) }

    // Convert the ordered, retained segment descriptors to offsets in
    // the payload logger's window. Either consumer may have retired
    // more of the prefix. All sequence comparisons allow TCP wrap.
    pub(super) fn spans(&self, dir: usize, origin: u32) -> impl Iterator<Item = (usize, usize)> + '_ {
        let side = &self.sides[dir];
        let left = i64::from(side.base.unwrap_or(origin).wrapping_sub(origin) as i32);
        let position = move |n: u64| (left + n.saturating_sub(side.offset) as i64).max(0) as usize;
        side.spans.iter().map(move |&(first, last)| (position(first), position(last)))
    }

    pub(crate) fn before_base(&self, dir: usize, end: u32) -> bool {
        self.sides[dir].base.is_some_and(|base| end.wrapping_sub(base) as i32 <= 0)
    }

    pub(crate) fn reverse(&mut self) { self.sides.swap(0, 1); }

    pub(crate) fn save(&mut self, dir: usize, packet: &Packet,
                       capture: impl FnOnce() -> Option<crate::pcap_log::Saved>) {
        let side = &mut self.sides[dir];
        let Some(base) = side.base else { return };
        let seq = u32::from_be_bytes(packet.header[4..8].try_into().unwrap())
            .wrapping_add(u32::from(packet.header[13] & 2 != 0));
        let start = i64::from(seq.wrapping_sub(base) as i32);
        let end = start + packet.payload.len() as i64;
        if end <= 0 { return }
        let span = (side.offset + start.max(0) as u64, side.offset + end as u64);
        if !side.spans.contains(&span) { return }
        let saved = &mut side.extra.get_or_insert_with(Default::default).saved;
        if let std::collections::btree_map::Entry::Vacant(slot) = saved.entry(span) {
            if let Some(frame) = capture() { slot.insert(frame); }
        }
    }

    pub(crate) fn saved(&self, dir: usize) -> impl Iterator<Item = (&crate::pcap_log::Saved, usize)> {
        let side = &self.sides[dir];
        side.extra.iter().flat_map(|extra| &extra.saved).map(move |(&(start, end), saved)| {
            (saved, end.saturating_sub(start.max(side.offset)) as usize)
        })
    }

    // Inline normalization can restore bytes from more than one
    // retained segment. Count each changed neighbour and the combined
    // overlap report. A duplicate has only its own comparison.
    pub(crate) fn inline_events(&self, dir: usize, seq: u32, wire: &[u8], restored: &[u8]) -> u8 {
        let side = &self.sides[dir];
        let Some(base) = side.base else { return 0 };
        let start = side.offset as i64 + i64::from(seq.wrapping_sub(base) as i32);
        let end = start + wire.len() as i64;
        if end <= 0 { return 0 }
        let span = (start.max(0) as u64, end as u64);
        if side.spans.contains(&span) { return 1 }
        // Normalization restores each byte at most once. Visit the
        // nearest predecessor first, then move through later spans in
        // order. Earlier spans cannot extend past the predecessor.
        let mut events = 0;
        let mut cursor = span.0;
        let previous = side.spans.range(..span).next_back();
        for &(left, right) in previous.into_iter().chain(side.spans.range(span..)) {
            if left >= span.1 { break }
            if right <= cursor { continue }
            let from = (left.max(cursor) as i64 - start) as usize;
            cursor = right.min(span.1);
            let to = (cursor as i64 - start) as usize;
            if wire[from..to] != restored[from..to] {
                events += 1;
                if events == 14 { break }
            }
            if cursor == span.1 { break }
        }
        if events == 0 { 0 } else { events + 1 }
    }

    fn insert(&mut self, dir: usize, first: u32, seq: u32, len: usize, limit: usize) -> Insert {
        let side = &mut self.sides[dir];
        let base = *side.base.get_or_insert(first);
        let start = i64::from(seq.wrapping_sub(base) as i32);
        let end = start + len as i64;
        if end <= 0 {
            self.budget.return_slots(1);
            return Insert { failure: None, overlap: false, duplicate: false }
        }

        // Check the immediate neighbours in TCP sequence order. An
        // exact retransmission also uses the overlap insertion path.
        let span = (side.offset + start.max(0) as u64, side.offset + end as u64);
        let next = side.spans.range(span..).next().copied();
        let duplicate = next == Some(span);
        let previous = side.spans.range(..span).next_back().copied();
        let overlap = next.is_some_and(|(left, _)| left < span.1) ||
            previous.is_some_and(|(_, right)| right > span.0);

        if let Err(failure) = side.reserve(span, &self.budget, limit)
                .and_then(|_| side.track_blocks(span, &self.budget, limit)) {
            // The descriptor entered the sequence tree before the
            // buffer insertion. Its right edge survives that failure,
            // unlike an allocation refused by the segment pool.
            if matches!(failure, Failure::Regions | Failure::Buffer) {
                let edge = seq.wrapping_add(len as u32);
                let extra = side.extra.get_or_insert_with(Default::default);
                if extra.refused_end.is_none_or(|old| edge.wrapping_sub(old) as i32 > 0) {
                    extra.refused_end = Some(edge);
                }
            }
            self.budget.return_slots(1);
            return Insert { failure: Some(failure), overlap, duplicate }
        }
        // Left and right edges must both be ordered. A nested span
        // would hide a longer segment from the next neighbour check.
        if duplicate || previous.is_some_and(|(_, right)| right > span.1) {
            self.budget.return_slots(1);
        } else {
            let mut freed = 0;
            while let Some(v) = side.spans.range(span..).next().copied().filter(|v| v.1 < span.1) {
                side.spans.remove(&v);
                if let Some(extra) = &mut side.extra { extra.saved.remove(&v); }
                freed += 1;
            }
            if freed > 0 { self.budget.return_slots(freed); }
            side.spans.insert(span);
        }
        // A protocol probe can retire before raw inspection. Track
        // the lifetime peak independently of either consumer.
        let regions = u16::try_from(side.regions().len() + 1).unwrap_or(u16::MAX);
        self.peak_regions[dir] = self.peak_regions[dir].max(regions);
        Insert { failure: None, overlap, duplicate }
    }

    // A drop on a previous packet stops further TCP inspection. The
    // session still owns its buffers until it is recycled.
    pub(crate) fn return_segments(&mut self) {
        for (dir, side) in self.sides.iter_mut().enumerate() {
            if !side.spans.is_empty() {
                // Dropping the descriptors does not fill a hole. Keep
                // only the prefix that was contiguous before the drop.
                self.dropped[dir] = side.contiguous_end().saturating_sub(side.offset) as u32;
            }
            self.budget.return_slots(side.spans.len());
            side.spans.clear();
            if let Some(extra) = &mut side.extra { extra.saved.clear(); }
        }
    }

    // The recycler has no worker cache. Once a flow leaves the final
    // inspection queue, return its outstanding descriptors to the pool.
    pub(crate) fn recycle_segments(&mut self) {
        let mut total = 0;
        for side in &mut self.sides {
            total += side.spans.len();
            side.spans.clear();
        }
        let freed = self.budget.slots.recycle(total);
        if freed > 0 { self.budget.release_fixed(freed * self.budget.slot_size.get().max(SLOT)); }
    }

    pub(crate) fn clear(&mut self, dir: usize) {
        self.dropped[dir] = 0;
        let side = std::mem::take(&mut self.sides[dir]);
        self.budget.return_slots(side.spans.len());
        if let Some(extra) = &side.extra {
            self.budget.release_fixed(extra.blocks.len() * BLOCK);
        }
        let usage = self.budget.usage.get();
        self.budget.resize(Usage { windows: usage.windows - side.charge(), ..usage }, usize::MAX);
    }
}

impl Drop for Window {
    fn drop(&mut self) {
        self.clear(0);
        self.clear(1);
    }
}

// Track-only SSH stops the parser but leaves the active raw
// directions attached to the TCP reassembly window.
pub(crate) fn track_ssh(flow: &Flow, dir: usize) -> bool {
    !flow.bypassed && !flow.session.disable_raw && flow.raw.as_ref().is_some_and(|r| r.raw_group[dir]) &&
        flow.ssh.as_ref().is_some_and(|s| s.detect_end)
}

// Prune after inspection and alert output. Retain a partial segment
// through its final byte and hold every segment during protocol pickup.
pub(crate) fn prune(flow: &mut Flow, dir: usize, replay: &Replay) {
    // Exhausted protocol probes have no more use for reassembly
    // when the raw consumer is also disabled. Prune only the side
    // being processed, after packet rules and logging have run.
    // DetectRunPostGetFirstRuleGroup can disable raw inspection on
    // just one direction even if the ruleset includes stream matches.
    if flow.session.skipped_group[dir] && !flow.session.raw_disabled_at_start &&
            !flow.progress[dir].at_depth() { return }
    if flow.action == Some(crate::rules::Action::Pass) && !flow.progress[dir].at_depth() &&
            flow.raw.as_ref().is_some_and(|r| r.retirement[dir] == super::Retirement::Pending) { return }
    let raw_done = flow.session.disable_raw || flow.raw.as_ref().is_some_and(|r|
        !r.raw_group[dir] || flow.tls.is_some() && r.masked(dir));
    // A parser error also ends frame tracking. A failed protocol
    // probe can still have a consumer for the unparsed payload.
    // A failed protocol probe never opened a frame. Enabling a
    // frame logger alone cannot keep this direction in reassembly.
    let ended = flow.detection.failed() && !flow.streams[dir].as_ref().is_some_and(|s| s.frame_enabled());
    let unused_probe = ended && !replay.check_overlap && replay.payload_limit == 0;
    // A detector with no registered parser stops at the first
    // identified direction. Release each side after its packet has
    // been logged, unless stream signatures still need that side.
    let no_parser = replay.detect_only.contains(flow.detection.current());
    if no_parser { flow.finish_probe(); }
    if raw_done && (unused_probe || no_parser || flow.app_error.is_some()) {
        super::stop_reassembly(flow, dir);
        return
    }
    // An ACK after retirement cannot deliver data discarded at depth.
    // Failed probes also release the prefix unless frames need it.
    // Raw rules retain their own stream and inspection cursor.
    let discarded = !replay.inline && flow.progress[dir].at_depth() &&
        (flow.http.is_some() || flow.tls.is_some());
    if discarded || ended {
        if let Some(stream) = &mut flow.streams[dir] { stream.stop(); }
    }
    if flow.progress[dir].at_depth() && !raw_done {
        if let Some(raw) = flow.raw.as_mut() { raw.retire_depth(dir); }
    }
    if flow.session.segments.is_none() || flow.payloads.as_ref().is_some_and(|h| h.holds_reply(dir)) { return }
    // The dropped flow can give back its descriptors on the next
    // packet. Its streaming buffer remains charged until cleanup.
    // An inline parser failure releases its frame window. Raw matching
    // can still slide up to its previous cursor on the dropping packet.
    let dropped = flow.action == Some(crate::rules::Action::Drop);
    // A parser stopped on a confirmed gap cannot advance the
    // contiguous prefix through that gap.
    let parser_drop = dropped && flow.app_error.is_some();
    if dropped && flow.reassembly_error.is_some() ||
            parser_drop && (!replay.inline || raw_done || flow.gap[dir]) {
        return
    }
    let ssh_done = flow.ssh.as_ref().is_some_and(|s| s.detect_end);
    let encrypted = flow.skip_payload && flow.tls.is_some();
    if !parser_drop && (flow.skip_payload && !encrypted && !ssh_done || ssh_done && !track_ssh(flow, dir)) {
        flow.session.segments = None;
        return
    }
    if flow.progress[dir].at_depth() || flow.session.stopped[dir] {
        flow.session.segments.as_mut().unwrap().clear(dir);
        return
    }
    // A client command can release a buffered SMTP greeting before
    // another server response resolves the directional protocol field.
    let greeting = dir == 1 && flow.smtp.is_some() && flow.detection.side_complete(0);
    // STARTTLS restarts the protocol probes. The plaintext up to
    // the parser cursor was already delivered before the switch.
    let switched = flow.detection.started_as_smtp() || flow.websocket.is_some() || flow.connect_pending;
    // An HTTP/2 server can send SETTINGS before the client preface
    // selects the parser. The first response is already consumed.
    let settings = dir == 1 && flow.http2.is_some() && flow.detection.side_complete(0) &&
        flow.streams[dir].as_ref().is_some_and(|s| s.consumed != 0);
    // A one-sided parser may consume the whole stream while passive
    // detection still awaits the peer to confirm its direction. A
    // delivered gap also ends protocol detection on this side, even
    // if the peer supplied the only protocol name.
    let consumed = (flow.session.asynchronous || flow.gap[dir]) &&
        flow.streams[dir].as_ref().is_some_and(|s| s.consumed != 0);
    // A failed parser cannot use the peer's unresolved probe.
    // Raw inspection still bounds release on each direction below.
    if !no_parser && !greeting && !switched && !settings && !consumed && flow.app_error.is_none() &&
            !flow.detection.side_complete(dir) { return }
    if flow.http2.as_ref().is_some_and(|s| s.skipped_probe(dir)) { return }
    if dir == 1 && flow.tcp_state != "closed" && flow.smtp.as_ref().is_some_and(|s| s.hold_reply()) {
        return
    }
    let peer = &flow.progress[1 - dir];
    // The server segment that establishes a one-sided SYN/ACK
    // pickup still has its ACK at the start of the payload.
    let ack = if flow.session.asynchronous && flow.session.previous != Some("syn_recv") {
        flow.async_fin_ack(dir).or_else(|| flow.progress[dir].wire_next())
    } else { peer.last_ack() };
    let Some(ack) = ack else { return };
    // The raw queue may retain history for inline retransmissions
    // beyond the raw inspection cursor. It cannot delay the application
    // when no raw inspection was requested.
    // A raw pass on buffered data after SSH inspection ends can
    // advance by the complete ACK, including FIN. The FIN alone
    // cannot move an already empty reassembly window.
    let ssh_data = ssh_done && flow.session.segments.as_ref().is_some_and(|s| s.retained_length(dir) != 0);
    let Some(mut edge) = (if ssh_data { Some(ack) } else { flow.progress[dir].prune_edge(ack) })
        else { return };
    // Encryption can start in just one direction. The peer can
    // still be waiting for a complete record before advancing.
    // A tail tracker consumes contiguous data immediately, but an
    // ACK on its own cannot advance it across uncaptured bytes.
    let tail = !replay.inline && (encrypted || flow.rdp.is_some() || flow.rfb.is_some()) ||
        encrypted && flow.tls.as_ref().is_some_and(|s| s.framing());
    let final_reset = flow.session.received_reset(1 - dir) && flow.tls.is_some() && flow.tcp_state == "closed";
    let app_disabled = no_parser || flow.app_error.is_some() || final_reset;
    if let Some(stream) = flow.streams[dir].as_ref()
        .filter(|s| !app_disabled && !ssh_done && !s.stopped && !s.reached && (tail || !s.tail_only && !encrypted)) {
        if let Some(base) = stream.base_seq() {
            // The parser can retain a copy of an unfinished message
            // while the TCP segment descriptors are already reusable.
            let parsed = if let Some(nfs) = &flow.nfs { nfs.file_progress(dir) }
                else if let Some(smb) = &flow.smb { smb.file_progress(dir, stream.consumed) as usize }
                else if let Some(tls) = &flow.tls { tls.sides[dir].partial_progress }
                else if let Some(ssh) = &flow.ssh { ssh.sides[dir].partial_progress }
                else { 0 };
            let progress = parsed.min(stream.frame_pending(flow, dir).len());
            let mut cursor = base.wrapping_add(progress as u32);
            // An open stream frame pins the last 2500 bytes of parser
            // progress even after its prefix was logged. Retransmits
            // inside that window still overlap retained descriptors.
            let frame = stream.capture.as_ref().filter(|c| c.length != 0).map(|c| c.base)
                .or_else(|| flow.http.as_ref().and_then(|s| s.oldest_frame(dir)))
                .or_else(|| flow.http2.as_ref().and_then(|s| s.oldest_frame(dir)))
                .or_else(|| flow.imap.as_ref().filter(|_| flow.tcp_state != "closed")
                    .and_then(|s| s.oldest_frame(dir)))
                .or_else(|| flow.smb.as_ref().filter(|_| flow.tcp_state != "closed")
                    .and_then(|s| s.oldest_frame(dir)))
                .or_else(|| flow.smtp.as_ref().filter(|_| flow.tcp_state != "closed")
                    .and_then(|s| s.oldest_frame(dir)))
                .or_else(|| flow.tls.as_ref().and_then(|s| s.oldest_frame(dir)));
            if let Some(start) = frame {
                let available = (stream.consumed + progress as u64).saturating_sub(start);
                cursor = cursor.wrapping_sub(available.min(super::frame::WINDOW) as u32);
            }
            // A depth notification on the peer defers this frame's
            // latest update. The previous left edge still applies.
            if let Some(limit) = flow.tls.as_ref().and_then(|s| s.deferred_edge(dir)) {
                cursor = base.wrapping_sub(stream.consumed as u32).wrapping_add(limit as u32);
            }
            if (cursor.wrapping_sub(edge) as i32) < 0 { edge = cursor; }
        }
    }
    if replay.raw_enabled && !flow.session.disable_raw && (!final_reset || replay.inline) {
        // Stream signatures can be enabled in just one direction.
        // The other side is released at the application cursor.
        if let Some(inspection) = flow.raw.as_ref().filter(|r| r.raw_group[dir] && !r.mask_done[dir]) {
            let raw = &inspection.sides[dir];
            if let Some(base) = raw.stream.base_seq() {
                let progress = if replay.inline { raw.raw_progress.saturating_sub(raw.chunk) }
                    // SMTP retains search overlap across application
                    // flushes. Those bytes have already been inspected.
                    else if flow.smtp.is_some() { raw.base + raw.scanned }
                    else if ssh_done { raw.base.max(raw.raw_progress) }
                    else if let super::Retirement::Upgrade(edge) = inspection.retirement[dir] { raw.base.min(edge) }
                    else { raw.base };
                // A protocol upgrade can leave the HTTP minimum
                // inspection depth on the stream. It constrains raw
                // progress only while a parser remains attached.
                let keep = if app_disabled { 0 } else { inspection.history(flow, dir) };
                let cursor = base.wrapping_sub(raw.base as u32).wrapping_add(progress.saturating_sub(keep) as u32);
                if (cursor.wrapping_sub(edge) as i32) < 0 { edge = cursor; }
            }
        }
    }
    let keep = if !replay.inline && replay.check_overlap {
        let size = peer.window().0;
        if size == 0 { 4096 } else { size as usize }
    } else { 0 };
    let window = flow.session.segments.as_mut().unwrap();
    window.sides[dir].slide(edge, keep, &window.budget);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_and_queues_share_capacity_but_fixed_allocations_do_not() {
        let limit = 2 * SLOT + 2048;
        let used = crate::memory::Pool::new(limit);
        let _preallocated = used.claim(2 * SLOT).unwrap();
        let a = Budget::shared(0, &used);
        let b = Budget::shared(0, &used);
        let mut counts = Stats::default();
        for budget in [&a, &b] {
            budget.preallocate(1, 1, false).unwrap();
            budget.acquire(&mut counts).unwrap();
        }
        let mut first = Window::new(&a.0);
        let mut second = Window::new(&b.0);
        assert!(first.insert(0, 1, 1, 2, limit).failure.is_none());
        assert_eq!(used.used(), limit);
        assert!(a.0.reserve(1024, limit));
        assert!(a.retain(1).is_none());
        assert!(second.insert(1, 1, 1, 2, limit).failure.is_some());
        assert_eq!(used.used(), limit);
        assert_eq!(a.acquire(&mut counts), Err(Failure::NoSegment));
        drop(first);
        assert_eq!(used.used(), limit - 1024);
        a.0.release(1024);
        b.acquire(&mut counts).unwrap();
        assert!(second.insert(1, 1, 1, 2, limit).failure.is_none());
        assert_eq!(used.used(), limit);
        second.reverse();
        second.clear(0);
        assert_eq!(used.used(), 2 * SLOT);
        assert_eq!((counts.segment_pool, counts.segment_cache, counts.segment_denied), (2, 1, 1));
    }

    #[test]
    fn payload_offsets_cross_wrap_and_clip_retired_prefixes() {
        let budget = Budget::new(0, usize::MAX);
        let mut counts = Stats::default();
        let mut window = Window::new(&budget.0);
        let start = u32::MAX - 2;
        for seq in [start, 2] {
            budget.acquire(&mut counts).unwrap();
            assert!(window.insert(0, start, seq, 5, budget.2).failure.is_none());
        }
        assert_eq!(window.spans(0, start).collect::<Vec<_>>(), [(0, 5), (5, 10)]);
        let (base, view) = window.diagnostics(0, Some(2)).unwrap();
        assert_eq!((base, view.consecutive, view.count), (2, 5, 1));
        let (base, view) = window.diagnostics(0, None).unwrap();
        assert_eq!((base, view.consecutive, view.count), (start, 10, 2));
        window.sides[0].slide(1, 0, &budget.0);
        assert_eq!(window.spans(0, start).collect::<Vec<_>>(), [(4, 5), (5, 10)]);
        assert_eq!(window.spans(0, 2).collect::<Vec<_>>(), [(0, 0), (0, 5)]);
        window.sides[0].slide(2, 0, &budget.0);
        assert_eq!(window.spans(0, 3).collect::<Vec<_>>(), [(0, 4)]);
    }

    #[test]
    fn dropped_session_reuses_slots_without_releasing_windows() {
        let b = Budget::new(0, usize::MAX);
        let mut counts = Stats::default();
        let mut window = Window::new(&b.0);
        for dir in 0..2 {
            b.acquire(&mut counts).unwrap();
            assert!(window.insert(dir, 1, 1, 20, b.2).failure.is_none());
        }
        assert!(window.pending());
        window.return_segments();
        window.return_segments();
        assert!(!window.pending());
        for dir in 0..2 {
            let (base, view) = window.diagnostics(dir, None).unwrap();
            assert_eq!((base, view.count, view.consecutive), (1, 0, 20));
        }
        assert_eq!(b.0.slots.cached(), 2);
        assert_eq!(b.0.get(), 2 * (PAGE + SLOT));
        drop(window);
        assert_eq!(b.0.get(), 2 * SLOT);
    }

    #[test]
    fn dropping_sparse_descriptors_preserves_the_actual_prefix() {
        let b = Budget::new(0, usize::MAX);
        let mut counts = Stats::default();
        let mut window = Window::new(&b.0);
        for (dir, seq) in [(0, 1), (0, 81), (1, 81)] {
            b.acquire(&mut counts).unwrap();
            assert!(window.insert(dir, 1, seq, 20, b.2).failure.is_none());
        }
        let charge = b.0.get();
        window.return_segments();
        window.return_segments();
        for (dir, prefix, tracked) in [(0, 20, 40), (1, 0, 20)] {
            let (base, view) = window.diagnostics(dir, None).unwrap();
            assert_eq!((base, view.count, view.consecutive, view.tracked),
                (1, 0, prefix, tracked));
        }
        assert_eq!(b.0.slots.cached(), 3);
        assert_eq!(b.0.get(), charge);
    }

    #[test]
    fn recycler_returns_pending_segments_outside_worker_cache() {
        let b = Budget::new(0, usize::MAX);
        b.preallocate(1, 1, false).unwrap();
        let mut counts = Stats::default();
        let mut window = Window::new(&b.0);
        for dir in 0..2 {
            b.acquire(&mut counts).unwrap();
            assert!(window.insert(dir, 1, 1, 20, b.2).failure.is_none());
        }
        window.recycle_segments();
        assert!(!window.pending());
        assert_eq!(b.0.slots.cached(), 0);
        drop(window);
        assert_eq!(b.0.get(), SLOT);
        assert!(matches!(b.0.slots.acquire(), Allocation::Pooled));
    }

    #[test]
    fn failed_initial_growth_keeps_only_the_first_page() {
        let b = Budget::new(0, PAGE);
        let mut window = Window::new(&b.0);
        let side = &mut window.sides[0];
        assert_eq!(side.reserve((0, 4096), &b.0, b.2), Err(Failure::Buffer));
        assert_eq!(side.capacity, PAGE);
        assert_eq!(b.0.get(), PAGE);
        drop(window);
        assert_eq!(b.0.get(), 0);
    }

    #[test]
    fn sparse_limit_counts_the_gap_and_exempts_in_order_bytes() {
        let b = Budget::new(0, usize::MAX);
        let mut limits = b.0.limits.get();
        limits.size = PAGE as u32;
        b.set_limits(limits);
        let mut window = Window::new(&b.0);
        let mut counts = Stats::default();
        b.acquire(&mut counts).unwrap();
        assert_eq!(window.insert(0, 1, 1, 4, b.2).failure, None);
        b.acquire(&mut counts).unwrap();
        assert_eq!(window.insert(0, 1, 1029, 1025, b.2).failure, Some(Failure::Regions));
        let (_, d) = window.diagnostics(0, None).unwrap();
        assert_eq!((d.count, d.consecutive, d.tracked), (1, 4, 0));
        assert_eq!(window.reported_edge(0, Some(5)), Some(2054));
        b.acquire(&mut counts).unwrap();
        assert_eq!(window.insert(0, 1, 1029, 1024, b.2).failure, None);
        let (_, d) = window.diagnostics(0, None).unwrap();
        assert_eq!((d.capacity, d.consecutive, d.tracked), (2052, 4, 1028));
    }

    #[test]
    fn sparse_blocks_merge_under_budget_and_defer_small_slides() {
        let b = Budget::new(0, usize::MAX);
        let mut window = Window::new(&b.0);
        let mut counts = Stats::default();
        for (seq, len) in [(1, 2048), (4097, 6144)] {
            b.acquire(&mut counts).unwrap();
            assert_eq!(window.insert(0, 1, seq, len, b.2).failure, None);
        }
        assert_eq!(b.0.get(), 2 * SLOT + 2 * BLOCK + 6 * PAGE);
        let (base, d) = window.diagnostics(0, None).unwrap();
        assert_eq!((base, d.count, d.consecutive, d.tracked), (1, 2, 2048, 8192));
        let (base, d) = window.diagnostics(0, Some(4097)).unwrap();
        // The first timeout releases the entire logical prefix. The
        // physical prefix remains in the region until compaction.
        assert_eq!((base, d.count, d.consecutive, d.deferred, d.tracked),
            (2049, 1, 2048, 2048, 6144));
        assert_eq!(d.consecutive - d.deferred, 0);
        assert_eq!(window.contiguous_end(0), 2048);
        assert_eq!(window.diagnostics(0, None).unwrap().0, 1);
        assert_eq!(b.0.get(), 2 * SLOT + 2 * BLOCK + 6 * PAGE);
        // Filling the hole needs a transient block before the three
        // nodes can be consolidated into one.
        b.acquire(&mut counts).unwrap();
        let limit = b.0.get();
        assert_eq!(window.insert(0, 1, 2049, 2048, limit).failure, Some(Failure::Buffer));
        assert_eq!(b.0.get(), limit);
        b.acquire(&mut counts).unwrap();
        assert_eq!(window.insert(0, 1, 2049, 2048, limit + BLOCK).failure, None);
        assert_eq!(b.0.get(), limit - BLOCK);
        let side = &mut window.sides[0];
        side.slide(2049, 0, &b.0);
        assert_eq!(side.capacity, 6 * PAGE);
        assert_eq!(side.extra.as_ref().unwrap().live, 8192);
        let (base, d) = window.diagnostics(0, None).unwrap();
        assert_eq!((base, d.count, d.consecutive, d.tracked, d.deferred),
            (2049, 2, 10240, 8192, 2048));
        let side = &mut window.sides[0];
        side.slide(8193, 0, &b.0);
        assert_eq!(side.capacity, 2 * PAGE);
        assert_eq!(side.extra.as_ref().unwrap().live, 2048);
        side.slide(10241, 0, &b.0);
        assert!(!side.sparse());
        assert_eq!(b.0.get(), 3 * SLOT + PAGE);
        drop(window);
        assert_eq!(b.0.get(), 3 * SLOT);
    }

    #[test]
    fn dense_growth_falls_back_to_the_minimum_reservation() {
        for (limit, expected) in [(4 * PAGE, 4 * PAGE), (3 * PAGE, 3 * PAGE), (3 * PAGE - 1, 2 * PAGE)] {
            let b = Budget::new(0, limit);
            let mut window = Window::new(&b.0);
            let side = &mut window.sides[0];
            side.reserve((0, 4096), &b.0, limit).unwrap();
            let result = side.reserve((0, 4097), &b.0, limit);
            if expected == 2 * PAGE {
                assert_eq!(result, Err(Failure::Buffer));
            } else {
                assert_eq!(result, Ok(()));
            }
            assert_eq!(side.capacity, expected);
            assert_eq!(b.0.get(), expected);
            drop(window);
            assert_eq!(b.0.get(), 0);
        }
    }

    #[test]
    fn large_dense_buffers_grow_linearly_and_return_unused_pages() {
        let b = Budget::new(0, usize::MAX);
        let mut window = Window::new(&b.0);
        let side = &mut window.sides[0];
        side.base = Some(100);
        let start = DENSE_STEP * 2;
        side.reserve((0, start as u64), &b.0, b.2).unwrap();
        side.reserve((0, start as u64 + 1), &b.0, b.2).unwrap();
        assert_eq!(b.0.get(), start + DENSE_STEP);
        side.slide(100 + start as u32 + 1, 0, &b.0);
        assert_eq!(b.0.get(), 2 * PAGE);
        assert_eq!(side.capacity, 2 * PAGE);
    }

    #[test]
    fn new_sparse_region_charges_exact_length_above_one_page() {
        let b = Budget::new(0, usize::MAX);
        let mut window = Window::new(&b.0);
        let side = &mut window.sides[0];
        let start = u64::from(b.0.limits.get().gap) + 1;
        let len = PAGE + 37;
        let span = (start, start + len as u64);
        let cost = len + REGION_HEADER;
        assert_eq!(side.reserve(span, &b.0, cost - 1), Err(Failure::Buffer));
        assert_eq!(b.0.get(), 0);
        side.reserve(span, &b.0, cost).unwrap();
        assert_eq!(b.0.get(), cost);
        drop(window);
        assert_eq!(b.0.get(), 0);
    }

    #[test]
    fn sparse_reservations_reuse_merge_and_promote() {
        let b = Budget::new(0, usize::MAX);
        let mut limits = b.0.limits.get();
        limits.gap = 100;
        limits.count = 2;
        b.set_limits(limits);
        let mut window = Window::new(&b.0);
        let side = &mut window.sides[0];
        side.base = Some(100);
        side.reserve((0, 8), &b.0, b.2).unwrap();
        let two = PAGE * 2 + REGION_HEADER;
        assert_eq!(side.reserve((4096, 4100), &b.0, two - 1), Err(Failure::Buffer));
        assert_eq!(b.0.get(), PAGE);
        assert!(side.regions().is_empty());
        side.reserve((4096, 4100), &b.0, two).unwrap();
        side.reserve((4100, 4200), &b.0, two).unwrap();
        assert_eq!(side.reserve((8192, 8200), &b.0, b.2), Err(Failure::Regions));
        assert_eq!(b.0.get(), two);
        assert_eq!(side.reserve((8, 4096), &b.0, two), Err(Failure::Buffer));
        assert_eq!(side.charge(), two);
        side.reserve((8, 4096), &b.0, b.2).unwrap();
        assert_eq!(side.capacity, 3 * PAGE);
        assert!(side.regions().is_empty());
        side.reserve((8192, 8200), &b.0, b.2).unwrap();
        side.slide(8292, 0, &b.0);
        assert!(side.regions().is_empty());
        assert_eq!(b.0.get(), PAGE);
        drop(window);
        assert_eq!(b.0.get(), 0);
    }

    #[test]
    fn inline_reports_each_changed_range_once() {
        let b = Budget::new(0, usize::MAX);
        let mut window = Window::new(&b.0);
        let mut counts = Stats::default();
        for seq in [1, 5] {
            b.acquire(&mut counts).unwrap();
            window.insert(0, 1, seq, 4, b.2);
        }
        assert_eq!(window.inline_events(0, 1, b"abcd", b"1234"), 1);
        assert_eq!(window.inline_events(0, 3, b"abcd", b"1234"), 3);
        assert_eq!(window.inline_events(0, 3, b"ab34", b"1234"), 2);
        b.acquire(&mut counts).unwrap();
        window.insert(0, 1, 3, 4, b.2);
        // The nearest predecessor has already restored both octets.
        assert_eq!(window.inline_events(0, 4, b"xy", b"12"), 2);
        assert_eq!(window.inline_events(0, 4, b"12", b"12"), 0);
    }

    #[test]
    fn nested_spans_do_not_hide_later_overlaps() {
        let b = Budget::new(0, usize::MAX);
        let mut window = Window::new(&b.0);
        let mut counts = Stats::default();
        for (seq, len, overlap) in [(10, 100, false), (20, 10, true),
                                    (70, 20, true), (100, 20, true), (1, 130, true)] {
            b.acquire(&mut counts).unwrap();
            let result = window.insert(0, 1, seq, len, b.2);
            assert!(result.failure.is_none() && !result.duplicate);
            assert_eq!(result.overlap, overlap);
        }
        assert_eq!(window.sides[0].spans.iter().copied().collect::<Vec<_>>(), [(0, 130)]);
        b.acquire(&mut counts).unwrap();
        let result = window.insert(0, 1, 1, 130, b.2);
        assert!(result.duplicate && result.overlap);
        assert_eq!(window.sides[0].spans.len(), 1);
        window.clear(0);
        assert_eq!(b.0.slots.cached(), 3);
    }

    #[test]
    fn wrapped_segments_wait_for_complete_ack_and_reuse_cache() {
        let b = Budget::new(0, usize::MAX);
        let mut window = Window::new(&b.0);
        let mut counts = Stats::default();
        let first = u32::MAX - 2;
        for (seq, overlap) in [(first, false), (5, false), (1, false), (1, true)] {
            b.acquire(&mut counts).unwrap();
            let result = window.insert(0, first, seq, 4, b.2);
            assert!(result.failure.is_none());
            assert_eq!(result.overlap, overlap);
        }
        let slots = &b.0.slots;
        assert_eq!(slots.cached(), 1);
        window.sides[0].slide(0, 0, &b.0);
        assert_eq!(slots.cached(), 1);
        window.sides[0].slide(9, 4, &b.0);
        assert_eq!(slots.cached(), 3);
        assert_eq!(window.sides[0].base, Some(5));
        drop(window);
        assert_eq!(slots.cached(), 4);
        assert_eq!(b.usage().0, 4 * SLOT);
        for _ in 0..70 { b.acquire(&mut counts).unwrap(); }
        b.0.return_slots(70);
        assert_eq!(slots.cached(), 64);
        assert_eq!(b.usage().0, 70 * SLOT);
    }

    #[test]
    fn exact_segment_reservations() {
        for headers in [false, true] {
            let limit = (SLOT + if headers { HEADER } else { 0 }) * 10;
            assert_eq!(allocation(5, 2, headers, limit).unwrap(), limit);
            assert!(allocation(5, 2, headers, limit - 1).is_err());
            assert_eq!(allocation(0, 2, headers, 1).unwrap(), 0);
            assert!(allocation(usize::MAX, 2, headers, usize::MAX).is_err());
        }
    }
}
