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
    pub(crate) uninspected: bool,
    pub(crate) detected: bool,
    pub(crate) depth_seen: bool,
    pub(crate) connect_eof: bool,
    pub(crate) change_traced: bool,
    pub(crate) failed_eof: bool,
    pub(crate) retired_before_mask: bool,
    upgrade: Option<(u32, bool)>,
    pub(crate) encrypted: bool,
    records: Option<Box<Records>>,
    pub(crate) bypass: Option<Bypass>,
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
        let size = size as usize;
        if size > self.capacity {
            let page = size.next_multiple_of(INITIAL_REGION);
            self.capacity = page.max(self.capacity + self.capacity.min(1024 * 1024));
        }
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

    pub(crate) fn raw_trigger(&self, eof: bool) -> bool {
        self.trigger || eof && self.records.as_deref().is_some_and(|r| r.pending.zip(r.seen)
            .is_some_and(|(end, seen)| seen.wrapping_sub(end) as i32 >= 0))
    }

    pub(crate) fn snapshot(&self) -> Option<(u32, u32, Diagnostics)> {
        if let Some(bypass) = &self.bypass { return bypass.window }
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

pub(crate) struct Bypass {
    pub(crate) inline: bool,
    pub(crate) raw: bool,
    window: Option<(u32, u32, Diagnostics)>,
}

// TLS releases both streams as soon as the flow is bypassed. Its
// synthetic packets and the triggering wire packet still see the
// region as it stood at the transition, in inspection order.
pub(crate) fn bypass_tls(flow: &mut Flow, inline: bool) {
    let trace = flow.session.trace_log.get_or_insert_with(Box::default);
    for (dir, side) in trace.iter_mut().enumerate() {
        let raw = !flow.session.disable_raw && flow.raw.as_ref().is_some_and(|r| r.raw_group(dir));
        let window = flow.session.segments.as_ref().and_then(|w| w.diagnostics(dir, None))
            .map(|(base, view)| (base, flow.progress[dir].stored_end.unwrap_or(0), view));
        side.bypass = Some(Bypass { inline, raw, window });
    }
}

// TCP restarts both directional probes when the first bytes after a
// protocol change become visible. The application may already have
// negotiated the new protocol for both directions.
pub(crate) fn upgrade_http(flow: &mut Flow, inline: bool, traced: bool) {
    let trace = flow.session.trace_log.get_or_insert_with(Box::default);
    for (dir, side) in trace.iter_mut().enumerate() {
        let prefix = flow.streams[dir].as_ref().map_or(0, |s| s.consumed as u32);
        *side = Side { upgrade: Some((prefix, inline)), change_traced: traced, ..Side::default() };
    }
}

pub(crate) fn upgrade_complete(flow: &Flow, dir: usize) -> Option<bool> {
    let trace = flow.session.trace_log.as_ref()?;
    let visible = |d: usize| {
        let (start, inline) = trace[d].upgrade?;
        let progress = &flow.progress[d];
        let stored = progress.stored_end.zip(progress.isn())
            .is_some_and(|(end, isn)| end.wrapping_sub(isn.wrapping_add(1)) > start);
        Some((!progress.at_depth() || stored) &&
            progress.detection_bytes(&flow.progress[1 - d], inline) > start)
    };
    if flow.detection.failed() && trace[dir].upgrade.is_some() { return Some(true) }
    if trace[dir].depth_seen && trace[dir].upgrade.is_some() { return Some(trace[dir].detected) }
    let seen = visible(dir)?;
    if !seen && !visible(1 - dir)? {
        // A rejected prefix starts a fresh pair of probes, even though
        // the previous protocol still owns the application transaction.
        return Some(!flow.progress.iter().any(|p| p.at_depth()))
    }
    // Exhausting either probe after CONNECT retires both directions.
    if flow.unidentified_tunnel() { return Some(false) }
    if flow.http.as_ref().is_some_and(|s| !s.detected()) { return Some(false) }
    Some(seen && flow.detection.side_complete(dir))
}

// Once a pass or passive drop disables detection, the parser can
// still schedule raw inspection. Pruning and logging can move the
// byte cursor but cannot consume the pending trigger.
pub(crate) fn skip_http(flow: &mut Flow, start: usize) {
    let Some(raw) = &flow.raw else { return };
    let trace = flow.session.trace_log.get_or_insert_with(Box::default);
    for (i, side) in trace.iter_mut().enumerate().skip(start) {
        side.uninspected |= raw.triggered(i);
    }
}

pub(crate) fn observe_http(flow: &mut Flow, dir: usize, packet: &Packet) {
    if flow.http.is_none() { return }
    let Some(isn) = flow.progress[dir].isn() else { return };
    let trace = flow.session.trace_log.get_or_insert_with(Box::default);
    for (index, side) in trace.iter_mut().enumerate() {
        side.detected |= flow.detection.side_complete(index);
        side.trigger |= flow.session.raw_requested[index];
    }
    let bits = packet.header[13];
    if bits & 4 != 0 || packet.payload.is_empty() ||
            flow.progress[dir].at_depth() || flow.session.stopped[dir] { return }
    let seq = u32::from_be_bytes(packet.header[4..8].try_into().unwrap());
    let start = seq.wrapping_add(u32::from(bits & 2 != 0));
    trace[dir].observe(isn.wrapping_add(1), start, packet.payload.len() as u32, flow.gap[dir]);
}

// After a payload mask, complete records still wake raw inspection.
// Track only header bytes and TCP positions. In passive mode the
// record ending at the new right edge can precede its ACK.
#[derive(Default)]
struct Records {
    next: Option<u32>,
    header: [u8; 5],
    filled: usize,
    last: Option<u32>,
    seen: Option<u32>,
    pending: Option<u32>,
    masked: bool,
}

impl Records {
    fn observe(&mut self, seq: u32, data: &[u8], masked_at: Option<u32>) {
        let mut start = *self.next.get_or_insert(seq);
        let end = seq.wrapping_add(data.len() as u32);
        if self.seen.is_none_or(|edge| end.wrapping_sub(edge) as i32 > 0) {
            self.seen = Some(end);
        }
        while (end.wrapping_sub(start) as i32) > 0 {
            let offset = start.wrapping_add(self.filled as u32).wrapping_sub(seq) as usize;
            if offset >= data.len() { break }
            let n = (5 - self.filled).min(data.len() - offset);
            self.header[self.filled..self.filled + n].copy_from_slice(&data[offset..offset + n]);
            self.filled += n;
            if self.filled < 5 { break }
            let len = if let Some((head, body)) = crate::tls::ssl2_record(&self.header) {
                head + body
            } else if matches!(self.header[0], 20..=24) {
                5 + usize::from(crate::decode::word(&self.header[3..]))
            } else { break };
            self.filled = 0;
            start = start.wrapping_add(len as u32);
            self.next = Some(start);
            self.last = Some(start);
            // More than one boundary may fall in the masking
            // segment. The first one past the ACK wakes inspection.
            if self.masked || masked_at.is_some_and(|ack| start.wrapping_sub(ack) as i32 > 0) {
                self.pending.get_or_insert(start);
            }
        }
    }

    fn delivered(&mut self, visible: u32) -> bool {
        if !self.masked {
            self.masked = true;
            if self.pending.is_none() {
                self.pending = self.last.filter(|end| end.wrapping_sub(visible) as i32 > 0);
            }
            return false
        }
        self.pending.is_some_and(|end| visible.wrapping_sub(end) as i32 >= 0)
    }
}

pub(crate) fn tls_notifications(flow: &mut Flow, dir: usize, packet: &Packet) {
    let (Some(tls), Some(raw)) = (&flow.tls, &flow.raw) else { return };
    let reset = [0, 1].map(|index| flow.session.received_reset(index));
    let trace = flow.session.trace_log.get_or_insert_with(Box::default);
    let bits = packet.header[13];
    if bits & 4 == 0 && !packet.payload.is_empty() && !trace[dir].trigger &&
            !flow.progress[dir].at_depth() && !flow.session.stopped[dir] {
        let seq = u32::from_be_bytes(packet.header[4..8].try_into().unwrap());
        let masked_at = if !raw.inline() && raw.masked(dir) {
            flow.progress[1 - dir].last_ack()
        } else { None };
        trace[dir].records.get_or_insert_with(Box::default)
            .observe(seq.wrapping_add(u32::from(bits & 2 != 0)), packet.payload, masked_at);
    }
    for (index, side) in trace.iter_mut().enumerate() {
        if !reset[index] && !side.depth_seen {
            side.detected |= flow.detection.side_complete(index);
        }
        if !tls.masked() || !raw.masked(index) || side.depth_seen || flow.session.stopped[index] {
            continue
        }
        let end = if raw.inline() { flow.progress[index].stored_end }
            else { flow.progress[1 - index].last_ack() };
        if let Some(visible) = end {
            side.trigger |= flow.gap[index] || side.records.get_or_insert_with(Box::default).delivered(visible);
        }
    }
}

pub(crate) fn observe_tls(flow: &mut Flow, dir: usize, packet: &Packet) {
    let Some(state) = &flow.tls else { return };
    let Some(isn) = flow.progress[dir].isn() else { return };
    let trace = flow.session.trace_log.get_or_insert_with(Box::default);
    for (index, side) in trace.iter_mut().enumerate() {
        if !flow.progress[index].at_depth() && !side.depth_seen {
            side.detected |= flow.detection.side_complete(index);
        }
    }
    if state.sides.iter().any(|s| s.data) {
        for side in trace.iter_mut() { side.encrypted = true; }
    }
    let bits = packet.header[13];
    if bits & 4 != 0 || packet.payload.is_empty() { return }
    if flow.progress[dir].at_depth() || flow.session.stopped[dir] { return }
    let side = &mut trace[dir];
    side.detected = true;
    let seq = u32::from_be_bytes(packet.header[4..8].try_into().unwrap());
    let syn = bits & 2 != 0;
    let advanced = side.insert(isn.wrapping_add(1), seq.wrapping_add(u32::from(syn)), packet.payload.len() as u32);
    if (advanced || side.unavailable) && !syn && (state.sides[dir].record_complete || side.encrypted) {
        side.trigger = true;
    }
}

pub(crate) fn prune(flow: &mut Flow, dir: usize) {
    let at_depth = flow.progress[dir].at_depth() && flow.session.trace_log.as_ref()
        .is_some_and(|trace| !trace[dir].depth_seen);
    let probe = if at_depth { upgrade_complete(flow, dir) } else { None };
    if let Some(trace) = flow.session.trace_log.as_mut() {
        if !trace[dir].depth_seen && flow.progress[dir].at_depth() {
            // Retirement freezes the probe and any undelivered raw
            // notification. Subsequent peer ACKs cannot consume either.
            trace[dir].depth_seen = true;
            if let Some(done) = probe { trace[dir].detected = done; }
            trace[dir].trigger |= flow.raw.as_ref().is_some_and(|r|
                (!r.inline() || flow.session.change_at.is_some()) && r.triggered(dir) && !r.masked(dir));
            trace[dir].retired_before_mask = flow.raw.as_ref().is_some_and(|r| !r.masked(dir));
        }
        if dir == 0 && flow.tcp_state != "closed" && flow.http.as_ref().is_some_and(|s| s.pending_connect()) {
            return
        }
        if let Some(mut ack) = flow.progress[1 - dir].last_ack() {
            // Inline TLS can consume a record header while retaining
            // its incomplete payload, even after the peer ACKs it.
            // Match the parser bound used when retiring TCP segments.
            let tls = flow.tls.as_ref().filter(|s| s.inline && !trace[dir].encrypted && !flow.skip_payload);
            let stream = flow.streams[dir].as_ref().filter(|s| !s.stopped);
            if let (Some(tls), Some(stream), Some(edge)) = (tls, stream, trace[dir].edge) {
                let pending = stream.pending_len(flow.raw.as_deref(), dir)
                    .saturating_sub(tls.sides[dir].partial_progress);
                let cursor = edge.wrapping_sub(pending as u32);
                if (cursor.wrapping_sub(ack) as i32) < 0 { ack = cursor; }
            }
            trace[dir].prune(ack);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upgrade_restarts_probes_only_after_new_data_is_visible() {
        let mut flow = crate::legacy::established_tcp(8080);
        flow.tunnel = true;
        let start = flow.progress[0].isn().unwrap().wrapping_add(1);
        upgrade_http(&mut flow, true, false);
        assert_eq!(upgrade_complete(&flow, 0), Some(true));
        assert_eq!(upgrade_complete(&flow, 1), Some(true));
        flow.progress[0].observe(start, false, 2);
        assert_eq!(upgrade_complete(&flow, 0), Some(false));
        assert_eq!(upgrade_complete(&flow, 1), Some(false));
        // The same two bytes are unacknowledged on a passive stream.
        upgrade_http(&mut flow, false, false);
        assert_eq!(upgrade_complete(&flow, 0), Some(true));
    }

    #[test]
    fn masked_records_wait_for_the_end_of_a_split_record() {
        let mut records = Records::default();
        let seq = u32::MAX - 2;
        records.observe(seq, &[23, 3, 3], None);
        records.observe(seq.wrapping_add(3), &[0, 3, 0], None);
        assert!(!records.delivered(seq.wrapping_add(6)));
        records.observe(seq.wrapping_add(5), &[0, 0, 0], None);
        assert!(!records.delivered(seq.wrapping_add(7)));
        assert!(records.delivered(seq.wrapping_add(8)));
    }

    #[test]
    fn masked_records_ignore_the_record_that_disabled_inspection() {
        let mut records = Records::default();
        let record = [23, 3, 3, 0, 1, 0];
        records.observe(10, &record, None);
        assert!(!records.delivered(16));
        records.observe(10, &record, None);
        assert!(!records.delivered(16));
        records.observe(16, &record, None);
        assert!(records.delivered(22));
    }

    #[test]
    fn masking_segment_can_contain_more_than_one_record() {
        let mut records = Records::default();
        let record = [23, 3, 3, 0, 1, 0];
        records.observe(10, &record.repeat(3), Some(16));
        assert!(!records.delivered(16));
        assert!(!records.delivered(21));
        assert!(records.delivered(22));
    }

    #[test]
    fn dense_trace_grows_by_the_required_pages() {
        let mut side = Side::default();
        assert!(side.insert(1, 1, 5000));
        assert_eq!(side.snapshot().unwrap().2.capacity, 6144);
        assert!(side.insert(1, 5001, 2000));
        assert_eq!(side.snapshot().unwrap().2.capacity, 12288);
    }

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
