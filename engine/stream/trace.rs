//! EVE diagnostics for streams consumed before the packet is logged.
//!
//! A parser can free its input immediately. The stream logger, however,
//! observes segment boundaries until the *sender* has run post-logging
//! pruning. Keep only sequence numbers, never a second copy of the data.
use super::Diagnostics;
use crate::decode::Packet;
use crate::flow::Flow;
use std::collections::VecDeque;

const INITIAL_REGION: usize = 2048;

#[derive(Default)]
pub(crate) struct Side {
    base: Option<u32>,
    edge: Option<u32>,
    ends: VecDeque<u32>,
    capacity: usize,
    unavailable: bool,
    gap: Option<Gap>,
    pub(crate) trigger: bool,
    pub(crate) detected: bool,
    pub(crate) encrypted: bool,
}

// Keep the physical prefix and the logical cursor distinct until the
// streaming buffer compacts a confirmed hole. Multiple holes or data
// arriving out of order use the application's actual sparse queue.
struct Gap {
    initial: u32,
    prefix: u32,
    resume: u32,
}

impl Side {
    fn insert(&mut self, initial: u32, seq: u32, len: u32) -> bool {
        self.observe(initial, seq, len, false)
    }

    fn observe(&mut self, initial: u32, seq: u32, len: u32, confirmed_gap: bool) -> bool {
        if self.unavailable || len == 0 { return false }
        let base = *self.base.get_or_insert(initial);
        let right = self.edge.unwrap_or(base);
        let end = seq.wrapping_add(len);
        if end.wrapping_sub(right) as i32 <= 0 { return false }
        let size = end.wrapping_sub(base);
        let hole = seq.wrapping_sub(right) as i32 > 0;
        let compact = self.gap.as_ref().is_some_and(|g|
            end.wrapping_sub(g.initial) as usize > INITIAL_REGION);
        if self.ends.len() >= 4096 || size > i32::MAX as u32 || compact ||
                hole && (!confirmed_gap || self.gap.is_some() || size as usize > INITIAL_REGION) {
            self.unavailable = true;
            self.ends = VecDeque::new();
            return false
        }
        if hole {
            self.gap = Some(Gap { initial: base, prefix: right.wrapping_sub(base),
                resume: seq.wrapping_sub(base) });
        }
        self.edge = Some(end);
        self.ends.push_back(end);
        self.capacity = self.capacity.max((size as usize).next_power_of_two().max(INITIAL_REGION));
        true
    }

    fn prune(&mut self, ack: u32) {
        let (Some(base), Some(edge)) = (self.base, self.edge) else { return };
        if ack.wrapping_sub(base) as i32 <= 0 { return }
        let left = if ack.wrapping_sub(edge) as i32 > 0 { edge } else { ack };
        self.base = Some(left);
        while self.ends.front().is_some_and(|&end| left.wrapping_sub(end) as i32 >= 0) {
            self.ends.pop_front();
        }
    }

    pub(crate) fn snapshot(&self) -> Option<(u32, u32, Diagnostics)> {
        if self.unavailable { return None }
        let (base, edge) = (self.base?, self.edge?);
        let mut storage = Diagnostics {
            count: self.ends.len(), capacity: self.capacity,
            consecutive: edge.wrapping_sub(base) as usize, ..Default::default()
        };
        if let Some(gap) = &self.gap {
            let slide = base.wrapping_sub(gap.initial);
            storage.deferred = slide as usize;
            storage.tracked = (gap.prefix.saturating_sub(slide) +
                edge.wrapping_sub(gap.initial).saturating_sub(gap.resume.max(slide))) as usize;
            storage.consecutive = if storage.tracked == 0 { 0 } else { gap.prefix as usize };
        }
        Some((base, edge, storage))
    }
}

pub(crate) fn observe_http(flow: &mut Flow, dir: usize, packet: &Packet) {
    let Some(state) = &flow.http else { return };
    let Some(isn) = flow.progress[dir].isn() else { return };
    let trace = flow.session.trace_log.get_or_insert_with(Box::default);
    for (index, side) in trace.iter_mut().enumerate() {
        side.detected |= flow.detection.side_complete(index);
        side.trigger |= state.triggered(index);
    }
    let bits = packet.header[13];
    if bits & 4 != 0 || packet.payload.is_empty() { return }
    let seq = u32::from_be_bytes(packet.header[4..8].try_into().unwrap());
    let start = seq.wrapping_add(u32::from(bits & 2 != 0));
    trace[dir].observe(isn.wrapping_add(1), start, packet.payload.len() as u32, flow.gap[dir]);
}

pub(crate) fn observe_tls(flow: &mut Flow, dir: usize, packet: &Packet) {
    let Some(state) = &flow.tls else { return };
    let Some(isn) = flow.progress[dir].isn() else { return };
    let trace = flow.session.trace_log.get_or_insert_with(Box::default);
    if state.sides.iter().any(|s| s.data) {
        for side in trace.iter_mut() { side.encrypted = true; }
    }
    let bits = packet.header[13];
    if bits & 4 != 0 || packet.payload.is_empty() { return }
    let side = &mut trace[dir];
    side.detected = true;
    let seq = u32::from_be_bytes(packet.header[4..8].try_into().unwrap());
    let syn = bits & 2 != 0;
    if side.insert(isn.wrapping_add(1), seq.wrapping_add(u32::from(syn)), packet.payload.len() as u32)
            && !syn && (state.sides[dir].record_complete || side.encrypted) {
        side.trigger = true;
    }
}

pub(crate) fn prune(flow: &mut Flow, dir: usize) {
    if let Some(trace) = flow.session.trace_log.as_mut() {
        if let Some(ack) = flow.progress[1 - dir].last_ack() { trace[dir].prune(ack); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slide_after_logging_across_wrap_and_ignore_duplicates() {
        let mut side = Side::default();
        let start = u32::MAX - 9;
        assert!(side.insert(start, start, 15));
        assert!(!side.insert(start, start, 15));
        assert!(side.insert(start, 5, 3000));
        let (base, edge, snapshot) = side.snapshot().unwrap();
        assert_eq!((base, edge, snapshot.count, snapshot.capacity), (start, 3005, 2, 4096));
        side.prune(4);
        assert_eq!(side.snapshot().unwrap().2.count, 2);
        side.prune(5);
        side.prune(start);
        assert_eq!(side.snapshot().unwrap().2.count, 1);
        side.prune(3006);
        let (base, edge, snapshot) = side.snapshot().unwrap();
        assert_eq!((base, edge, snapshot.count, snapshot.capacity), (3005, 3005, 0, 4096));
        assert_eq!(snapshot.consecutive, 0);
    }

    #[test]
    fn confirmed_hole_preserves_prefix_until_post_log_pruning() {
        let mut side = Side::default();
        let start = u32::MAX - 6;
        assert!(side.insert(start, start, 4));
        assert!(side.observe(start, 2, 11, true));
        let (base, edge, before) = side.snapshot().unwrap();
        assert_eq!((base, edge, before.count, before.consecutive, before.tracked), (start, 13, 2, 4, 15));
        side.prune(2);
        let (base, _, after) = side.snapshot().unwrap();
        assert_eq!((base, after.count, after.tracked, after.deferred), (2, 1, 11, 9));
        side.prune(13);
        let (_, _, empty) = side.snapshot().unwrap();
        assert_eq!((empty.count, empty.consecutive, empty.deferred, empty.tracked), (0, 0, 20, 0));
        assert!(!side.observe(start, 20, 5, true));
        assert!(side.snapshot().is_none());
    }

    #[test]
    fn sparse_streams_use_the_reassembly_snapshot() {
        let mut side = Side::default();
        assert!(!side.insert(1, 10, 1));
        assert!(!side.insert(1, 1, 9));
        assert!(side.snapshot().is_none());
    }
}
