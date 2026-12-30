// Bounded TCP byte queues shared by application and raw stream inspection.
use crate::decode::{word, Packet};
use std::cell::Cell;
use std::rc::Rc;
use std::cell::RefCell;

mod hosts;
pub(crate) mod frame;
pub(crate) mod exception;

mod storage;
pub(crate) mod segments;
pub(crate) mod trace;
pub(crate) use storage::{Failure, Limits};
pub(crate) use hosts::Policies;
mod payload;
pub use payload::History;

/// Deliver contiguous TCP bytes exactly once, including any retained partial
/// record. Passive parsers advance on the peer's ACK, inline parsers on data.
/// Keep the absolute offset for application frames across protocol changes.
pub fn application(flow: &mut crate::flow::Flow, packet: &Packet, reverse: bool,
                   replay: &crate::driver::Replay, consume: impl FnOnce(usize, u64, &[u8]) -> usize) -> bool {
    let dir = usize::from(reverse);
    let share = flow.borrow_inline(replay, dir);
    flow.streams[dir].get_or_insert_with(|| Box::new(replay.budget.stream()))
        .accept_delivery(flow.raw.as_deref(), dir, packet, share);
    let side = if replay.inline { dir } else { 1 - dir };
    if let Some(stream) = &mut flow.streams[side] {
        let ack = (!replay.inline).then(|| u32::from_be_bytes(packet.header[8..12].try_into().unwrap()));
        let offset = stream.consumed;
        stream.feed_record(flow.raw.as_deref(), side, ack, |bytes| consume(side, offset, bytes));
        if ack.is_some_and(|n| stream.acknowledged_gap(n)) {
            flow.gap[side] = true;
            return false
        }
    }
    true
}

// These parsers advance app progress by complete records and request
// raw inspection at the same boundary. A partial record must wait for
// its remaining bytes. Protocols with separate flush conditions (e.g.
// HTTP/2 SETTINGS and TLS records) signal those in their own decoder.
pub(crate) fn message_boundary(flow: &mut Flow, dir: usize, before: u64) {
    if flow.streams[dir].as_ref().is_none_or(|s| s.consumed <= before) { return }
    if flow.rfb.is_some() || flow.dcerpc.is_some() || flow.enip.is_some() ||
            flow.ldap.is_some() || flow.sip.is_some() || flow.krb.is_some() || flow.websocket.is_some() {
        flow.trigger_raw(dir);
    }
}

// A negotiated protocol change delivers a detect/log packet per
// direction. Only bytes acknowledged by the triggering packet qualify.
pub(crate) fn protocol_flush(flow: &mut Flow, reverse: bool, rules: Selection<'_>,
                             counts: &mut Stats, output: &mut impl Sink, alerts: Option<&mut AlertQueue>) -> io::Result<()> {
    if let Some(mut raw) = flow.raw.take() {
        let dir = usize::from(reverse);
        if !raw.inline && raw.sides[dir].ack.is_some() {
            if raw.pending(dir) && flow.imap.as_ref().is_some_and(|s| s.compressed()) {
                raw.mask_done[dir] = true;
            }
            // Inspection of the final acknowledged slice consumes the
            // raw cursor before SSH delivers its transaction on NEWKEYS.
            if flow.ssh.is_some() && !flow.session.disable_raw && raw.pending(dir) {
                rules.match_transaction_payload(flow, dir, raw.transaction_data(dir));
            }
            raw.inspect(flow, dir, None, rules, counts, output, alerts)?;
        }
        flow.raw = Some(raw);
    }
    Ok(())
}

pub fn finish_application(flow: &mut crate::flow::Flow, mut consume: impl FnMut(usize, u64, &[u8]) -> usize) {
    for (dir, stream) in flow.streams.iter_mut().enumerate() {
        if let Some(stream) = stream {
            let offset = stream.consumed;
            stream.feed_record(flow.raw.as_deref(), dir, None, |bytes| consume(dir, offset, bytes));
        }
    }
}

pub(crate) const MAX_BUFFERED: usize = 64 * 1024 * 1024;
pub(crate) const DEFAULT_CAP: usize = 256 * 1024 * 1024;
const MAX_WINDOW: usize = 256 * 1024;

// Keep a worker-local count for stats and reserve against the shared
// reassembly limit before retaining a segment. A single busy worker can
// use the whole pool when the other queues are idle.
// A stream can be shared by multiple consumers or represented by
// independent queues. Charge at least the stream buffer reservation,
// and always cover any additional storage retained by those queues.
// File copies, saved packets and the segment pool are independent.
#[derive(Clone, Copy, Default)]
struct Usage {
    queues: usize,
    windows: usize,
    fixed: usize,
}

impl Usage {
    fn total(self) -> Option<usize> { self.fixed.checked_add(self.queues.max(self.windows)) }
}

#[derive(Default)]
struct Retained {
    usage: Cell<Usage>,
    slots: crate::memory::TcpCache,
    slot_size: Cell<usize>,
    pool: Option<RefCell<crate::memory::Charge>>,
    limits: Cell<Limits>,
    failure: Cell<Option<Failure>>,
    trace: Cell<bool>,
    stream_frames: Cell<bool>,
}

impl Retained {
    fn get(&self) -> usize { self.usage.get().total().unwrap() }

    fn limit(&self, fallback: usize) -> usize {
        self.pool.as_ref().map_or(fallback, |pool| pool.borrow().limit())
    }

    fn resize(&self, next: Usage, limit: usize) -> bool {
        let Some(new) = next.total().filter(|v| *v <= limit) else { return false };
        let old = self.get();
        if let Some(pool) = &self.pool {
            if new < old {
                pool.borrow_mut().release(old - new);
            } else if new > old && !pool.borrow_mut().grow(new - old) {
                return false
            }
        }
        self.usage.set(next);
        true
    }

    fn reserve(&self, bytes: usize, limit: usize) -> bool {
        let usage = self.usage.get();
        usage.queues.checked_add(bytes).is_some_and(|queues| self.resize(Usage { queues, ..usage }, limit))
    }

    fn release(&self, bytes: usize) {
        let usage = self.usage.get();
        self.resize(Usage { queues: usage.queues - bytes, ..usage }, usize::MAX);
    }

    fn reserve_fixed(&self, bytes: usize, limit: usize) -> bool {
        let usage = self.usage.get();
        usage.fixed.checked_add(bytes).is_some_and(|fixed| self.resize(Usage { fixed, ..usage }, limit))
    }

    fn release_fixed(&self, bytes: usize) {
        let usage = self.usage.get();
        self.resize(Usage { fixed: usage.fixed - bytes, ..usage }, usize::MAX);
    }
}

#[derive(Clone)]
pub struct Budget(Rc<Retained>, usize, usize, Option<Policies>);

// Conditional packet logs can outlive the reassembly window. A saved
// frame holds the same worker and global limits until written or evicted.
pub(crate) struct Reservation(Rc<Retained>, usize);

impl Drop for Reservation {
    fn drop(&mut self) { self.0.release_fixed(self.1); }
}

impl Default for Budget {
    fn default() -> Self { Self::new(0, MAX_BUFFERED) }
}

impl Budget {
    pub(crate) fn reassembly_depth(&self) -> usize { self.1 }

    pub fn new(depth: usize, limit: usize) -> Self { Self(Rc::default(), depth, limit, None) }

    pub(crate) fn shared(depth: usize, pool: &crate::memory::Pool) -> Self {
        let retained = Retained { pool: Some(RefCell::new(pool.tracker())), ..Default::default() };
        // The pool enforces the live cap for this stream and its peers.
        Self(Rc::new(retained), depth, usize::MAX, None)
    }

    fn limit(&self) -> usize {
        self.0.limit(self.2)
    }

    pub(crate) fn set_limits(&self, limits: Limits) { self.0.limits.set(limits); }

    pub(crate) fn has_frame_rules(&self) -> bool { self.0.stream_frames.get() }

    pub(crate) fn frame_rules(&self, rules: &crate::rules::Compiled) {
        self.0.stream_frames.set(rules.iter().any(|r| r.stream_frame().is_some()));
    }

    pub(crate) fn trace(&self, enabled: bool) { self.0.trace.set(enabled); }

    pub(crate) fn take_failure(&self) -> Option<Failure> { self.0.failure.take() }

    pub(crate) fn with_policies(mut self, policies: Policies) -> Self {
        self.3 = (!policies.is_empty()).then_some(policies);
        self
    }

    pub(crate) fn retain(&self, size: usize) -> Option<Reservation> {
        self.0.reserve_fixed(size, self.2).then(|| Reservation(Rc::clone(&self.0), size))
    }

    // Additional file bytes outlive the TCP delivery that provided them.
    // Grow a single reservation so small chunks have constant overhead.
    pub(crate) fn retain_to(&self, held: &mut Option<Reservation>, total: usize) -> bool {
        if let Some(r) = held {
            debug_assert!(Rc::ptr_eq(&r.0, &self.0));
            if total > r.1 {
                if !self.0.reserve_fixed(total - r.1, self.2) { return false }
                r.1 = total;
            }
            true
        } else {
            *held = self.retain(total);
            held.is_some()
        }
    }

    pub fn usage(&self) -> (usize, usize) { (self.0.get(), self.limit()) }

    /// A failed application parser no longer needs a protocol-specific
    /// depth or buffered input. Raw rule inspection has separate queues.
    pub(crate) fn disable_parser(&self, flow: &mut crate::flow::Flow) {
        for stream in flow.streams.iter_mut().flatten() {
            stream.depth = self.1;
            stream.stop();
        }
    }

    pub fn stream(&self) -> Stream {
        Stream {
            window: self.2, depth: self.1, limit: self.2, reached: false, tail_only: false, source: None, budget: Rc::clone(&self.0), next: None, bytes: Default::default(), queued: Default::default(), max_regions: 1,
            segments: None, capture: None, retained: 0, consumed: 0, stopped: false, policies: self.3.clone(), policy: Default::default(),
        }
    }
}

// An application cursor can point into either TCP reader. Track
// the owner explicitly even when both are present on the same flow.
#[derive(Clone, Copy, PartialEq)]
enum Source { Inline, History }

pub struct Stream {
    policies: Option<Policies>,
    policy: hosts::Policy,
    window: usize,
    limit: usize,
    depth: usize,
    reached: bool,
    tail_only: bool,
    source: Option<Source>,
    budget: Rc<Retained>,
    next: Option<u32>,
    bytes: storage::Dense,
    queued: storage::Queue,
    max_regions: u16,
    segments: Option<Box<Segments>>,
    capture: Option<Box<frame::Capture>>,
    retained: usize,
    pub consumed: u64,
    stopped: bool,
}

// Only requested by the detailed TCP logger. Segment boundaries can
// otherwise be forgotten immediately after joining consecutive bytes.
#[derive(Default)]
struct Segments {
    ends: std::collections::VecDeque<u64>,
    sparse: bool,
}

#[derive(Clone, Copy, Default)]
pub(crate) struct Diagnostics {
    pub(crate) count: usize,
    pub(crate) capacity: usize,
    pub(crate) consecutive: usize,
    pub(crate) deferred: usize,
    pub(crate) tracked: usize,
}

/// Deliver complete TCP DNS records, skipping empty length fields. Report
/// the consumed prefix and the size of any incomplete record including its
/// length field. The frame offset always points at the DNS header itself.
pub(crate) fn length_prefixed(bytes: &[u8], base: u64,
        mut consume: impl FnMut(u64, &[u8]) -> std::io::Result<()>) -> std::io::Result<(usize, Option<usize>)> {
    let mut pos = 0;
    while pos < bytes.len() {
        let tail = &bytes[pos..];
        if tail.len() < 2 { return Ok((pos, Some(2))) }
        let size = 2 + usize::from(word(tail));
        if size > tail.len() { return Ok((pos, Some(size))) }
        if size > 2 { consume(base + pos as u64 + 2, &tail[2..size])?; }
        pos += size;
    }
    Ok((pos, None))
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.budget.release(self.retained + self.queued.len() * storage::SEGMENT_SIZE);
    }
}

impl Stream {
    // A borrowed inline view follows the raw stream's holes. A
    // parser with its own queue can use the packet ACK directly
    // in passive mode or infer a delivery edge from the peer ACK.
    pub(crate) fn delivery_gap(&mut self, raw: Option<&Inspection>, dir: usize,
                               ack: Option<u32>, last_ack: Option<u32>) -> bool {
        if let Some(source) = self.inline_source(raw, dir) {
            source.inline_edge(last_ack).is_some()
        } else {
            // Framed protocols that cannot recover after a hole
            // stop on the first ACK into it, even a partial ACK.
            ack.or_else(|| self.inline_edge(last_ack)).is_some_and(|end|
                self.acknowledged_gap(end) || self.partial_gap(end).is_some())
        }
    }

    // A frame may end beyond a confirmed hole but before the far
    // edge of the last retained segment. The logger only needs the
    // offset and never feeds bytes across the hole to the parser.
    pub(crate) fn retained_end(&self) -> u64 {
        let end = self.consumed + self.bytes.len() as u64;
        let Some((next, queued)) = self.next.zip(self.queued_end()) else { return end };
        end + u64::from(queued.wrapping_sub(next))
    }

    pub(crate) fn frame_runs(&self) -> impl Iterator<Item = (u64, &[u8])> {
        let end = self.consumed + self.bytes.len() as u64;
        let next = self.next.unwrap_or_default();
        std::iter::once((self.consumed, self.pending())).chain(self.queued.iter().map(move |(seq, data)| {
            (end + u64::from(seq.wrapping_sub(next)), data.as_slice())
        }))
    }

    pub fn acknowledged_gap(&mut self, ack: u32) -> bool {
        // An ACK may arrive ahead of captured data. Wait for a segment on
        // the far side of the hole before reporting it to the parser.
        self.gap_distance(ack).is_some()
    }

    pub(crate) fn acknowledged_data_after_gap(&self, ack: u32) -> bool {
        self.queued.front().is_some_and(|(start, _)| ack.wrapping_sub(*start) as i32 > 0)
    }

    pub(crate) fn gap_distance(&mut self, ack: u32) -> Option<usize> {
        let next = *self.next.get_or_insert(ack);
        let distance = ack.wrapping_sub(next) as i32;
        let (start, _) = self.queued.front()?;
        let gap = start.wrapping_sub(next);
        (distance > 0 && gap <= distance as u32).then_some(gap as usize)
    }

    // Inline mode delivers all contiguous bytes immediately. A peer
    // ACK confirms a hole, even when it only reaches into the hole.
    // Release the entire next run but keep later unconfirmed gaps queued.
    pub(crate) fn inline_edge(&self, ack: Option<u32>) -> Option<u32> {
        if self.queued.is_empty() || self.stopped { return None }
        let next = self.next?;
        let distance = ack?.wrapping_sub(next);
        if distance as i32 <= 0 { return None }
        let mut edge = 0;
        for (start, data) in self.queued.iter() {
            let offset = start.wrapping_sub(next);
            if offset > edge && distance <= edge { break }
            edge = edge.max(offset + data.len() as u32);
        }
        Some(next.wrapping_add(edge))
    }

    pub(crate) fn leading_gap(&self) -> bool {
        self.consumed == 0 && self.bytes.is_empty() && !self.queued.is_empty()
    }

    pub(crate) fn base_seq(&self) -> Option<u32> {
        self.next.map(|next| next.wrapping_sub(self.bytes.len() as u32))
    }

    pub fn pending(&self) -> &[u8] { &self.bytes }

    pub fn regions(&self) -> (usize, usize, usize) {
        let capacity = self.bytes.capacity() + self.queued.iter().map(|(_, b)| b.capacity()).sum::<usize>();
        (self.queued.len() + usize::from(!self.bytes.is_empty()), capacity, self.retained)
    }

    pub(crate) fn diagnostics(&self) -> Diagnostics {
        let (count, capacity, _) = self.regions();
        let tracked = if self.segments.as_ref().is_some_and(|s| s.sparse) {
            self.bytes.len() + self.queued.runs(self.next.unwrap_or(0)).map(|(_, b)| b.len()).sum::<usize>()
        } else { 0 };
        Diagnostics {
            count: self.segments.as_ref().map_or(count, |s| s.ends.len()),
            capacity, consecutive: self.bytes.len(), deferred: self.bytes.deferred(), tracked,
        }
    }

    fn release(&mut self, count: usize) {
        self.retained -= count;
        self.budget.release(count);
    }

    pub(crate) fn stop(&mut self) {
        self.source = None;
        self.stopped = true;
        self.segments = None;
        self.bytes = storage::Dense::default();
        self.budget.release(self.queued.len() * storage::SEGMENT_SIZE);
        self.queued = Default::default();
        self.release(self.retained);
    }

    pub fn expect(&mut self, next: u32) { self.next.get_or_insert(next); }

    fn conflicting_data(&self, seq: u32, data: &[u8]) -> bool {
        let Some(next) = self.next else { return false };
        let differs = |base: u32, bytes: &[u8]| {
            let delta = seq.wrapping_sub(base) as i32;
            let left = delta.max(0) as usize;
            let right = delta.min(0).unsigned_abs() as usize;
            let count = bytes.len().saturating_sub(left).min(data.len().saturating_sub(right));
            count != 0 && bytes[left..left+count] != data[right..right+count]
        };
        differs(next.wrapping_sub(self.bytes.len() as u32), &self.bytes) ||
            self.queued.iter().any(|(start, bytes)| differs(*start, bytes))
    }

    // Inline inspection normalizes a conflicting retransmission to bytes
    // already forwarded. Leave the packet untouched when the bytes agree.
    fn normalize(&self, seq: u32, input: &[u8], pruned: usize, prefix: &[u8]) -> Option<Vec<u8>> {
        let next = self.next?;
        let mut data = None;
        let mut overlap = |base: u32, retained: &[u8]| {
            let delta = seq.wrapping_sub(base) as i32;
            let left = delta.max(0) as usize;
            let right = delta.min(0).unsigned_abs() as usize;
            let len = retained.len().saturating_sub(left).min(input.len().saturating_sub(right));
            if len != 0 && input[right..right+len] != retained[left..left+len] {
                data.get_or_insert_with(|| input.to_vec())[right..right+len]
                    .copy_from_slice(&retained[left..left+len]);
            }
        };
        for (base, bytes) in self.queued.iter().rev() { overlap(*base, bytes); }
        let retained = &self.bytes[pruned..];
        let start = next.wrapping_sub(retained.len() as u32);
        if !prefix.is_empty() { overlap(start.wrapping_sub(prefix.len() as u32), prefix); }
        overlap(start, retained);
        data
    }

    pub fn retransmission(&self, p: &Packet) -> bool {
        let seq = u32::from_be_bytes(p.header[4..8].try_into().unwrap());
        let end = seq.wrapping_add(p.payload.len() as u32);
        !p.payload.is_empty() && p.header[13] & 7 == 0 &&
            self.next.is_some_and(|next| end.wrapping_sub(next) as i32 <= 0)
    }

    // A finished parser no longer constrains the reassembly left edge.
    pub(crate) fn release_cursor(&mut self) {
        self.tail_only = true;
    }

    // After protocol inspection ends an acknowledged hole still raises
    // a stream event. Advance the in-order edge without storing payload.
    // Reuse the bounded segment queue only for out-of-order segments.
    pub(crate) fn track_tail(&mut self, packet: &Packet) {
        let seq = u32::from_be_bytes(packet.header[4..8].try_into().unwrap());
        self.advance_tail(seq.wrapping_add(u32::from(packet.header[13] & 2 != 0)), packet.payload);
    }

    fn advance_tail(&mut self, seq: u32, data: &[u8]) {
        self.source = None;
        self.tail_only = true;
        if self.capture.is_none() && self.next == Some(seq) && self.bytes.is_empty() &&
                self.queued.is_empty() && !self.stopped && !self.reached {
            let end = self.consumed + data.len() as u64;
            if self.depth != 0 && end > self.depth as u64 {
                self.reached = true;
                return
            }
            self.next = Some(seq.wrapping_add(data.len() as u32));
            self.consumed = end;
        } else {
            self.push(seq, data);
            self.feed(None, |bytes| bytes.len());
        }
    }

    // The raw window already owns any segments beyond this hole.
    // Nothing can be offered to an aligned parser until the hole is
    // filled or confirmed by an ACK. Defer copying the queued run.
    pub(crate) fn wait_for_gap(&mut self, raw: Option<&Inspection>, dir: usize) -> bool {
        let Some(source) = raw.map(|r| r.side(dir)) else { return false };
        if source.queued.is_empty() || source.stopped || source.reached || self.stopped ||
                self.reached || self.capture.is_some() || self.depth != source.depth ||
                !self.bytes.is_empty() || !self.queued.is_empty() { return false }
        if self.source.is_some() { return self.source == Some(Source::Inline) }
        if self.next != source.next || self.consumed != source.consumed + source.bytes.len() as u64 {
            return false
        }
        self.source = Some(Source::Inline);
        true
    }

    pub(crate) fn delivery_stream<'a>(&'a self, raw: Option<&'a Inspection>, dir: usize) -> &'a Stream {
        self.inline_source(raw, dir).unwrap_or(self)
    }

    // Once the peer ACK confirms a gap, the bytes before it have been
    // consumed and acknowledged. Promote the next run in the same
    // window and advance the parser to its start without copying it.
    pub(crate) fn resume_delivery(&mut self, raw: Option<&mut Inspection>, dir: usize,
                                 edge: u32, discard_prefix: bool) -> Option<usize> {
        if self.source.is_none() {
            return if discard_prefix { self.resume_line_gap(edge) }
                else { self.resume_gap(edge).or_else(|| self.partial_gap(edge)) }
        }
        let side = &mut raw?.sides[dir];
        if self.next != side.stream.next { return None }
        let gap = side.stream.gap_distance(edge)?;
        let start = self.consumed + gap as u64;
        side.stream.advance_to(start);
        if side.stream.stopped { self.stop(); return None }
        side.base = start as usize;
        side.inline_end = None;
        side.scanned = 0;
        side.shared = 0;
        self.next = side.stream.base_seq();
        self.consumed = start;
        Some(gap)
    }

    // Join only a contiguous window already held for normalization.
    // Respect the parser's own depth and maximum retained record even
    // when the raw stream would allow a longer record.
    pub(crate) fn accept_delivery(&mut self, raw: Option<&Inspection>, dir: usize,
                                 packet: &Packet, share: bool) {
        let share = share && raw.is_some_and(|r| {
            let source = r.side(dir);
            let end = source.consumed + source.bytes.len() as u64;
            // When the application has a shallower limit, a future
            // segment can cross it before the raw stream reaches depth.
            // Leave the accepted prefix in application-owned storage.
            source.contiguous() && end.saturating_sub(self.consumed) <= self.window as u64 &&
                (self.depth == 0 || source.depth != 0 && source.depth <= self.depth)
        });
        self.accept_inline(raw, dir, packet, share);
    }

    pub(crate) fn feed_record(&mut self, raw: Option<&Inspection>, dir: usize,
                             ack: Option<u32>, consume: impl FnOnce(&[u8]) -> usize) {
        self.feed_from(self.inline_source(raw, dir), ack, consume);
    }

    // A parser that defers a suffix at a protocol switch
    // needs to see it from pending() even on a peer ACK or at EOF.
    pub(crate) fn feed_delivery(&mut self, raw: Option<&Inspection>, dir: usize,
                               ack: Option<u32>, consume: impl FnOnce(&[u8]) -> usize) {
        let source = self.inline_source(raw, dir);
        self.feed_from(source, ack.filter(|_| source.is_none()), consume);
        if let Some(source) = source.filter(|_| self.source.is_some() &&
                self.pending_len(raw, dir) != 0) {
            self.materialize(source);
        }
    }

    // Inline normalization runs before the application. It already
    // owns these bytes and any out-of-order segments. Join only at an
    // empty, aligned cursor so a protocol change cannot skip a prefix.
    fn borrow_from(&mut self, source: Source, raw: &Stream, packet: &Packet) -> bool {
        if let Some(owner) = self.source { return source == owner }
        let separate = self.capture.as_ref().is_some_and(|c|
            c.protocol != "smb" || !c.inline || c.inspect);
        if self.stopped || raw.stopped || raw.reached || self.reached || separate ||
                !self.bytes.is_empty() || !self.queued.is_empty() || packet.payload.is_empty() ||
                packet.header[13] & 6 != 0 { return false }
        let seq = u32::from_be_bytes(packet.header[4..8].try_into().unwrap());
        let Some(offset) = self.consumed.checked_sub(raw.consumed) else { return false };
        if offset > raw.bytes.len() as u64 || self.next.is_some_and(|n| n != seq) ||
                raw.base_seq().map(|n| n.wrapping_add(offset as u32)) != Some(seq) ||
                raw.bytes.get(offset as usize..).is_none_or(|s| !s.starts_with(packet.payload)) {
            return false
        }
        self.source = Some(source);
        self.next = Some(seq);
        true
    }

    // Passive frame inspection may borrow a contiguous view of the
    // bytes already stored for alert payloads. Materialize the suffix
    // before resuming independent reassembly across a gap.
    pub(crate) fn accept_logged(&mut self, history: &History, dir: usize, packet: &Packet) {
        let src = &history.sides[dir];
        let end = src.consumed + src.bytes.len() as u64;
        if src.contiguous() && src.consumed <= self.consumed &&
                end.saturating_sub(self.consumed) <= self.window as u64 &&
                (self.depth == 0 || src.depth != 0 && src.depth <= self.depth) &&
                self.borrow_from(Source::History, src, packet) { return }
        self.own_logged(history, dir);
        self.accept(packet);
    }

    pub(crate) fn own_logged(&mut self, history: &History, dir: usize) {
        if self.reads_history() { self.materialize(&history.sides[dir]); }
    }

    pub(crate) fn reads_history(&self) -> bool { self.source == Some(Source::History) }

    pub(crate) fn logged_source<'a>(&self, history: &'a History, dir: usize) -> Option<&'a Stream> {
        self.reads_history().then_some(&history.sides[dir])
    }

    pub(crate) fn accept_inline(&mut self, raw: Option<&Inspection>, dir: usize,
                                packet: &Packet, share: bool) {
        if let Some(raw) = raw.map(|r| r.side(dir)) {
            if share && self.borrow_from(Source::Inline, raw, packet) { return }
            // Raw inspection can stop on one side's first encrypted
            // record while the peer still has an incomplete message.
            if self.source == Some(Source::Inline) { self.materialize(raw); }
        }
        self.accept(packet);
    }

    fn materialize(&mut self, raw: &Stream) {
        self.source = None;
        let offset = self.consumed.saturating_sub(raw.consumed) as usize;
        if let Some(data) = raw.bytes.get(offset..).filter(|s| !s.is_empty()) {
            self.push(self.next.unwrap(), data);
        }
        for (seq, bytes) in raw.queued.iter() { self.push(*seq, bytes); }
    }

    pub(crate) fn inline_source<'a>(&self, raw: Option<&'a Inspection>, dir: usize) -> Option<&'a Stream> {
        raw.filter(|_| self.source == Some(Source::Inline)).map(|r| r.side(dir))
    }

    pub(crate) fn incomplete(&self) -> bool { self.source.is_some() || !self.bytes.is_empty() }

    pub(crate) fn contiguous(&self) -> bool {
        self.queued.is_empty() && !self.reached && !self.stopped
    }

    pub(crate) fn pending_data<'a>(&'a self, raw: Option<&'a Inspection>, dir: usize) -> &'a [u8] {
        let Some(source) = self.inline_source(raw, dir) else { return self.pending() };
        self.remaining(source)
    }

    fn remaining<'a>(&self, source: &'a Stream) -> &'a [u8] {
        let offset = self.consumed.saturating_sub(source.consumed) as usize;
        source.bytes.get(offset..).unwrap_or_default()
    }

    pub(crate) fn frame_pending<'a>(&'a self, flow: &'a Flow, dir: usize) -> &'a [u8] {
        self.frame_data(flow.raw.as_deref(), flow.payloads.as_deref(), dir)
    }

    pub(crate) fn frame_data<'a>(&'a self, raw: Option<&'a Inspection>,
                                history: Option<&'a History>, dir: usize) -> &'a [u8] {
        if let Some(src) = history.and_then(|h| self.logged_source(h, dir)) {
            return self.remaining(src)
        }
        self.pending_data(raw, dir)
    }

    pub(crate) fn pending_len(&self, raw: Option<&Inspection>, dir: usize) -> usize {
        self.pending_data(raw, dir).len()
    }

    pub(crate) fn feed_from(&mut self, raw: Option<&Stream>, ack: Option<u32>,
                            consume: impl FnOnce(&[u8]) -> usize) {
        let Some(raw) = raw else { return self.feed(ack, consume) };
        debug_assert!(self.source.is_some());
        if raw.stopped { self.stop(); return }
        let offset = self.consumed.saturating_sub(raw.consumed) as usize;
        let available = raw.available(ack);
        if let Some(data) = raw.bytes.get(offset..available).filter(|s| !s.is_empty()) {
            let used = consume(data).min(data.len());
            if let Some(frame) = &mut self.capture {
                frame.append_borrowed(self.consumed, &data[..used]);
            }
            self.consumed += used as u64;
            self.next = self.next.map(|n| n.wrapping_add(used as u32));
            if offset + used == raw.bytes.len() && raw.queued.is_empty() { self.source = None; }
        }
    }

    pub fn accept(&mut self, p: &Packet) {
        let seq = u32::from_be_bytes(p.header[4..8].try_into().unwrap());
        let syn = p.header[13] & 2 != 0;
        if let Some(policies) = self.policies.take() { self.policy = policies.lookup(p.dst); }
        let seq = seq.wrapping_add(u32::from(syn));
        self.push(seq, p.payload);
    }

    fn push(&mut self, seq: u32, data: &[u8]) {
        if let Err(why) = self.try_push(seq, data) {
            self.budget.failure.set(Some(why));
            if why == Failure::Memory { self.stop(); }
        }
    }

    // Calculate the new consecutive edge and the duplicate bytes and
    // descriptors retired by closing this hole. No allocation is needed
    // to discover how much space must be reserved.
    fn promotion(&self, next: u32, added: usize) -> (usize, usize, usize) {
        let mut edge = added;
        let mut retired = 0;
        let mut skipped = 0;
        for (seq, data) in self.queued.iter() {
            let pos = seq.wrapping_sub(next) as usize;
            if pos > edge { break }
            retired += storage::SEGMENT_SIZE;
            skipped += (edge - pos).min(data.len());
            edge = edge.max(pos + data.len());
        }
        (edge, retired + skipped, skipped)
    }

    fn promote(&mut self, mut next: u32) {
        while self.queued.front().is_some_and(|(s, _)| (s.wrapping_sub(next) as i32) <= 0) {
            let (seq, data) = self.queued.pop();
            let skip = (next.wrapping_sub(seq) as usize).min(data.len());
            self.retained -= skip;
            self.bytes.append(&data[skip..]);
            next = next.wrapping_add((data.len() - skip) as u32);
        }
        self.next = Some(next);
    }

    // Reserve all storage before editing retained bytes. A failed insert
    // must leave existing blocks readable until the caller applies policy.
    fn try_push(&mut self, seq: u32, data: &[u8]) -> Result<(), Failure> {
        if self.stopped || self.reached { return Ok(()) }
        let next = *self.next.get_or_insert(seq);
        if data.is_empty() { return Ok(()) }
        let skip = (seq.wrapping_sub(next) as i32).min(0).unsigned_abs() as usize;
        let added = data.len().saturating_sub(skip);
        let start = seq.wrapping_add(skip as u32);
        if added == 0 {
            self.policy.merge(next.wrapping_sub(self.bytes.len() as u32), &mut self.bytes, seq, data);
            return Ok(())
        }
        let offset = (self.consumed as usize).saturating_add(self.bytes.len())
            .saturating_add(start.wrapping_sub(next) as usize);
        if self.depth != 0 && self.depth.saturating_sub(offset) < added {
            self.reached = true;
            return Ok(())
        }

        let regions = self.budget.limits.get().check(next, self.bytes.len(), &self.queued, start, added)?;
        let range = self.queued.overlaps(next, start, added);
        let duplicate = self.queued.range(range.clone()).any(|(s, bytes)| *s == start && bytes.len() == added);
        let mut queued = None;
        if !duplicate {
            let (edge, retired, skipped) = if start == next { self.promotion(next, added) } else { (0, 0, 0) };
            let extra = added + if start == next { 0 } else { storage::SEGMENT_SIZE };
            let charge = extra.saturating_sub(retired);
            if self.retained.saturating_add(added) - skipped > self.window || !self.budget.reserve(charge, self.limit) {
                return Err(Failure::Memory)
            }
            let result = if start == next {
                self.bytes.reserve(edge, self.window.min(self.budget.limit(self.limit)))
            } else {
                self.queued.prepare(added).map(|buf| queued = Some(buf))
            };
            if let Err(why) = result {
                self.budget.release(charge);
                return Err(why)
            }
            self.budget.release(retired.saturating_sub(extra));
            self.retained += added;
            self.max_regions = self.max_regions.max(regions);
        }
        let mut payload = std::borrow::Cow::Borrowed(data);
        if skip != 0 {
            self.policy.merge(next.wrapping_sub(self.bytes.len() as u32), &mut self.bytes, seq, data);
        }
        for (base, bytes) in self.queued.range(range.clone()) {
            self.policy.protect(*base, bytes, seq, &mut payload);
        }
        for (base, bytes) in self.queued.parts_mut(range) {
            self.policy.merge(*base, bytes, seq, &payload);
        }
        if duplicate { return Ok(()) }
        if self.budget.trace.get() {
            let segments = self.segments.get_or_insert_with(Default::default);
            let end = self.consumed + self.bytes.len() as u64 +
                u64::from(start.wrapping_sub(next)) + added as u64;
            let index = segments.ends.partition_point(|&edge| edge < end);
            if segments.ends.get(index) != Some(&end) { segments.ends.insert(index, end); }
            segments.sparse |= queued.is_some();
        }
        if let Some(mut buffer) = queued {
            buffer.extend_from_slice(&payload[skip..]);
            self.queued.insert(next, start, buffer);
        } else {
            self.bytes.append(&payload[skip..]);
            self.promote(next.wrapping_add(added as u32));
        }
        Ok(())
    }

    pub(crate) fn available(&self, ack: Option<u32>) -> usize {
        let pending = match (self.next, ack) {
            (Some(next), Some(ack)) => (next.wrapping_sub(ack) as i32).max(0) as usize,
            _ => 0,
        };
        self.bytes.len().saturating_sub(pending)
    }

    // Bound an EOF drain to bytes we actually retained. Sequence numbers
    // can wrap between the current run and the last queued segment.
    pub(crate) fn queued_end(&self) -> Option<u32> {
        let next = self.next?;
        let distance = self.queued.iter().map(|(seq, bytes)|
            seq.wrapping_sub(next) + bytes.len() as u32).max()?;
        Some(next.wrapping_add(distance))
    }

    fn discard(&mut self, count: usize) {
        if count > 0 {
            let kept = self.capture.as_mut().map_or(0, |frame|
                frame.append(self.consumed, &self.bytes[..count]));
            self.consumed += count as u64;
            self.bytes.slide(count);
            if let Some(segments) = &mut self.segments {
                while segments.ends.front().is_some_and(|&end| end <= self.consumed) {
                    segments.ends.pop_front();
                }
                if segments.ends.is_empty() { self.segments = None; }
            }
            self.retained -= kept;
            self.release(count - kept);
        }
    }

    // TcpSessionSetReassemblyDepth applies a parser override only
    // when it raises the current depth or explicitly requests zero.
    pub(crate) fn parser_depth(&mut self, depth: usize) {
        if depth > self.depth || depth == 0 { self.depth = depth; }
    }

    pub fn file_depth(&mut self, depth: Option<usize>) {
        if let Some(depth) = depth { self.depth = depth; }
    }

    pub fn record_window(&mut self, size: usize) { self.window = size.max(MAX_WINDOW); }

    pub fn at_depth(&self) -> bool { self.reached }

    pub(crate) fn depth(&self) -> usize { self.depth }

    pub fn feed(&mut self, ack: Option<u32>, consume: impl FnOnce(&[u8]) -> usize) {
        let available = self.available(ack);
        if available != 0 {
            if let Some(frame) = &mut self.capture { frame.offer(self.consumed + available as u64); }
            let count = consume(&self.bytes[..available]);
            self.discard(count.min(available));
        }
    }

    // A partial line cannot be completed across a confirmed gap. Advance
    // over it before reporting the missing bytes to a line parser.
    pub fn resume_line_gap(&mut self, ack: u32) -> Option<usize> {
        if !self.acknowledged_gap(ack) { return None }
        self.discard(self.bytes.len());
        let gap = self.resume_gap(ack)?;
        if let Some(capture) = self.capture.as_mut().filter(|c| c.resumes()) {
            // The next record may remain pending until it is complete.
            // Preserve the hole before those bytes are inspected.
            capture.append(self.consumed, &[]);
        }
        Some(gap)
    }

    pub fn resume_gap(&mut self, ack: u32) -> Option<usize> {
        if !self.bytes.is_empty() || !self.acknowledged_gap(ack) { return None }
        let start = self.consumed;
        self.advance_gap(ack);
        let gap = self.consumed - start;
        (gap != 0).then_some(gap as usize)
    }

    // A parser waiting for a minimum prefix cannot join the bytes
    // on either side of an acknowledged hole. Retire a short prefix
    // once a queued run confirms the hole and the ACK enters it.
    pub(crate) fn skip_incomplete(&mut self, ack: u32, required: usize) {
        if self.bytes.len() < required && !self.queued.is_empty() &&
                self.next.is_some_and(|next| ack.wrapping_sub(next) as i32 > 0) {
            self.discard(self.bytes.len());
        }
    }

    // A peer can acknowledge only part of a hole. A segment past the
    // hole proves it exists. The ACK limits how much the parser may see.
    pub fn partial_gap(&mut self, ack: u32) -> Option<usize> {
        let next = self.next?;
        if !self.bytes.is_empty() || self.queued.is_empty() || self.stopped { return None }
        let n = ack.wrapping_sub(next);
        if (n as i32) <= 0 || self.queued.front().is_some_and(|(seq, _)| seq.wrapping_sub(next) <= n) { return None }
        self.advance_to(self.consumed + u64::from(n));
        Some(n as usize)
    }

    // Advance at most to the next queued run. A cumulative ACK may
    // end inside the gap. Raw inspection releases that prefix while
    // a parser can require the full gap before calling this method.
    fn advance_gap(&mut self, ack: u32) -> bool {
        let Some(next) = self.next else { return false };
        let Some((seq, _)) = self.queued.front() else { return false };
        let distance = ack.wrapping_sub(next) as i32;
        let gap = seq.wrapping_sub(next) as i32;
        let step = distance.min(gap);
        if step <= 0 { return false }
        self.advance_to(self.consumed + self.bytes.len() as u64 + step as u64);
        true
    }

    // Slide across captured data and confirmed gaps using one absolute
    // cursor. An existing segment retains its budget across promotion.
    fn advance_to(&mut self, target: u64) {
        while target > self.consumed {
            self.discard((target - self.consumed).min(self.bytes.len() as u64) as usize);
            if target == self.consumed { break }
            let Some(next) = self.next else { break };
            let remaining = target - self.consumed;
            let gap = self.queued.front().map_or(remaining,
                |(seq, _)| remaining.min(u64::from(seq.wrapping_sub(next))));
            let head = next.wrapping_add(gap as u32);
            self.consumed += gap;
            self.next = Some(head);
            let (edge, retired, _) = self.promotion(head, 0);
            if self.bytes.reserve(edge, self.window.min(self.budget.limit(self.limit))).is_err() {
                self.budget.failure.set(Some(Failure::Memory));
                self.stop();
                return
            }
            self.budget.release(retired);
            self.promote(head);
        }
    }

    // Deliver length-prefixed messages. After a confirmed hole an
    // incomplete prefix cannot describe the next run. Check the start
    // of each newly acknowledged run until the protocol synchronizes.
    pub fn deliver(&mut self, ack: Option<u32>, resync: &mut bool, probe: impl Fn(&[u8]) -> bool,
                   mut consume: impl FnMut(u64, &[u8]) -> std::io::Result<()>) -> std::io::Result<u32> {
        let mut gaps = 0;
        loop {
            let available = self.available(ack);
            let mut offset = 0;
            if *resync && available > 0 {
                if probe(&self.bytes[..available]) { *resync = false; }
                else { offset = available; }
            }
            if offset < available {
                (offset, _) = length_prefixed(&self.bytes[..available], self.consumed, &mut consume)?;
            }
            self.discard(offset);
            if ack.and_then(|n| self.resume_line_gap(n)).is_none() { break }
            gaps += 1;
            *resync = true;
        }
        Ok(gaps)
    }
}

impl Flow {
    // A storage rule changes TCP reassembly for the session. Both
    // the parser and raw inspection see the same new depth.
    pub(crate) fn select_file_depth(&mut self, depth: usize) {
        for stream in self.streams.iter_mut().flatten() { stream.parser_depth(depth); }
        if let Some(raw) = &mut self.raw {
            for side in &mut raw.sides { side.stream.parser_depth(depth); }
        }
    }

    // An unrecognized prefix may still belong to a parser selected
    // by the peer. Keep the unconsumed bytes in the inline window
    // while probing, even across a peer ACK.
    pub(crate) fn accept_probe(&mut self, replay: &crate::driver::Replay, dir: usize, packet: &Packet) {
        let share = self.borrow_inline(replay, dir);
        let stream = self.streams[dir].get_or_insert_with(|| Box::new(replay.budget.stream()));
        stream.accept_delivery(self.raw.as_deref(), dir, packet, share);
        self.session.borrowed_probe |= stream.source.is_some();
    }

    // A parser can inspect either stream before accepting the packet
    // that selected it. Hand off both prefixes at that boundary.
    pub(crate) fn parser_input(&mut self) -> &mut Self {
        if std::mem::take(&mut self.session.borrowed_probe) {
            for (dir, stream) in self.streams.iter_mut().enumerate() {
                let Some(stream) = stream else { continue };
                if let Some(source) = stream.inline_source(self.raw.as_deref(), dir) {
                    stream.materialize(source);
                }
            }
        }
        self
    }
}

/// A raw inspection can be triggered by a wire packet or a delayed
/// application callback. EOF has no triggering packet.
#[derive(Clone, Copy)]
pub struct Trigger<'a> {
    pub number: u64,
    pub(crate) transaction: Option<&'a crate::driver::DatagramTx>,
    pub wire: Option<crate::decoder_events::Wire<'a>>,
    pub payload: &'a [u8],
}

impl From<u64> for Trigger<'_> {
    fn from(number: u64) -> Self { Self { number, transaction: None, wire: None, payload: &[] } }
}

// Only matches overlapping the new range can alert. Bytes on either
// side may have already been inspected before a missing segment arrived.
struct RawView<'a> {
    data: &'a [u8],
    base: usize,
    new: std::ops::Range<usize>,
    inline: bool,
    chunk: usize,
}

impl RawView<'_> {
    // Keep the complete arriving range. If it connects two previously
    // separate runs, divide the extra inspection space between them.
    fn inline_range(&self) -> std::ops::Range<usize> {
        let len = self.new.len();
        let chunk = if len > self.chunk / 3 * 2 || len >= self.chunk {
            len.saturating_add(self.chunk / 3)
        } else { self.chunk };
        let size = self.data.len();
        if size <= chunk { return 0..size }
        let extra = chunk - len;
        let half = extra / 2;
        let before = self.new.start;
        let after = size - self.new.end;
        if before == 0 || before < half { return 0..chunk }
        if after == 0 || after < half { return size - chunk..size }
        before - half..self.new.end + half
    }

    fn progress(&self, previous: usize, ack: Option<usize>) -> usize {
        let range = self.inline_range();
        if let Some(ack) = ack {
            if previous >= ack { return previous }
            if self.base + range.start > ack { return ack }
        }
        previous.max(self.base + range.end)
    }

    #[allow(clippy::too_many_arguments)]
    fn scan(&self, flow: &mut Flow, dir: usize, trigger: Option<crate::stream::Trigger<'_>>, rules: Selection<'_>,
            counts: &mut Stats, output: &mut impl Sink, matched: &mut Vec<usize>,
            mut alerts: Option<&mut AlertQueue>) -> io::Result<usize> {
        let number = trigger.map(|t| t.number);
        let data = self.data;
        let mut scratch = Vec::new();
        let mut overlap = rules.overlap(counts.ips, self.inline && number.is_some() && flow.smtp.is_some());
        let mut packet = crate::variables::PacketVars::new();
        // Retained unacknowledged bytes can extend well beyond the
        // inline window. Search only the bytes the matcher will see.
        // Stream captures always bypass the literal prefilter.
        let sliding = (self.inline && number.is_some()).then(|| self.inline_range());
        let search = sliding.as_ref().map_or(data, |range| &data[range.clone()]);
        // Multiple contiguous ranges can be released on one ACK.
        // Do not run post-match or threshold actions a second time
        // when the same signature occurs on both sides of a gap.
        let prior = matched.len();
        for (index, rule) in rules.stream_candidates(search, flow.ports[1], dir == 1, counts.ips, &mut scratch) {
            let hidden = flow.transaction_passed(index);
            if matched[..prior].contains(&index) { continue }
            let Some(width) = rule.inspection_width(!counts.ips) else { continue };
            overlap = overlap.max(width - 1);
            let old = self.new.start;
            let mut values = crate::rules::ByteValues::default();
            // The passive raw callback presents each new block at offset
            // zero. Its retained overlap is for unanchored searches only.
            let bounded = rule.packet_bound();
            let (bytes, base, new) = if let Some(range) = &sliding {
                let base = if bounded { 0 } else { self.base + range.start };
                (search, base, 0..search.len())
            } else if bounded && !self.inline && !rule.app_payload {
                let block = &data[self.new.clone()];
                (block, 0, 0..block.len())
            } else {
                (data, self.base, old..self.new.end)
            };
            let start = new.start;
            if rule.stream_matches(flow, dir == 1, bytes, base, new, &mut values) &&
                    rule.application_hosts(flow, dir == 1) {
                if rule.script.as_ref().is_some_and(|s| !s.matches_with_bytes(rule, Some(flow), crate::lua::Event::Stream, Some(&values))) { continue }
                // Extract from the block that actually matched. A later
                // ACK may carry no packet payload of its own.
                if rule.disables_tx_log() {
                    flow.confirm_config(trigger.is_none().then_some(dir == 1));
                }
                rule.capture_packet(Some(&mut flow.vars), bytes, &mut packet);
                if !packet.is_empty() {
                    if let Some(queue) = alerts.as_deref_mut() { queue.stream_vars.stage(index, &mut packet); }
                }
                matched.push(index);
                // Raw stream matches can be exposed by a later ACK.
                // A suppressed drop can still affect the packet.
                let report = if hidden {
                    rule.vars.apply(&mut flow.vars);
                    false
                } else {
                    let decision = rule.application_decision(flow, dir == 1, counts);
                    if decision == crate::threshold::Decision::Skip { continue }
                    rule.vars.apply(&mut flow.vars);
                    rule.application_action(None, flow, counts, decision)
                };
                // Wire alerts consume transaction slots in the ranked
                // packet queue. EOF accounts here, including noalert,
                // even when captures defer rendering until HTTP finishes.
                if trigger.is_none() && !(flow.protocol_switching && alerts.is_some()) {
                    if flow.packet_guess.is_some() { flow.record_packet_guess(); }
                    if let Some(state) = &mut flow.tls {
                        state.packet_alerts = state.packet_alerts.saturating_add(1);
                    }
                    if let Some(http) = &mut flow.http {
                        http.record_guess((!rule.protocol_guess()).then_some(dir == 1));
                    }
                }
                if !report || rule.noalert {
                    if let Some(queue) = alerts.as_deref_mut() { queue.silent_raw(index, rule.protocol_guess()); }
                    continue
                }
                flow.alerted = true;
                flow.bypass_pending |= number.is_some() && rule.bypass;
                // Wire-triggered hits compete for the same queue and
                // keep the same signature order as packet matches.
                // Save only the alert-scoped capture fields. The stream
                // slice can be released before the packet queue drains.
                let context = rule.stream_context(bytes, start);
                if let Some(queue) = alerts.as_deref_mut() {
                    queue.raw(index, counts, context);
                    continue
                }
                counts.alerts += 1;
                output.raw(flow, rule, dir == 1, trigger, context.as_deref())?;
            }
        }
        if !packet.is_empty() {
            // A protocol flush outside normal retirement has no queue.
            output.packet_vars(flow, dir == 1, number, &packet)?;
            flow.vars.packet.get_or_insert_with(Default::default).extend(packet);
        }
        Ok(overlap)
    }
}

struct Window {
    chunk: usize,
    urgent_cursor: usize,
    stream: Stream,
    ack: Option<u32>,
    base: usize,
    scanned: usize,
    // Absolute start of the ordinary detection window. An SMTP
    // file rule may require earlier bytes in the same TCP buffer.
    payload_start: usize,
    logged: usize,
    inline_end: Option<usize>,
    raw_progress: usize,
    shared: usize,
    history_view: bool,
}

impl Window {
    fn acknowledged_edge(&self, ack: Option<u32>) -> usize {
        let distance = ack.zip(self.stream.base_seq())
            .map_or(0, |(ack, start)| (ack.wrapping_sub(start) as i32).max(0) as usize);
        self.base + distance
    }

    // An ACK can cover a hole, including a range beyond the last stored
    // byte. It can make the chunk due, but the search itself is still
    // bounded by the data retained in each contiguous run.
    fn acknowledged_len(&self) -> usize {
        self.ack.zip(self.stream.base_seq()).map_or(0, |(ack, start)|
            ((ack.wrapping_sub(start) as i32).max(0) as usize).saturating_sub(self.scanned))
    }

    // With raw detection disabled the inline window is still used to
    // normalize retransmissions. An incomplete application message can
    // hold the same bytes. Keep just one copy of the acknowledged prefix.
    fn app_offset(&self, app: &Stream) -> Option<usize> {
        if app.source.is_some() || app.stopped || self.stream.stopped { return None }
        let offset = self.stream.base_seq()?.wrapping_sub(app.base_seq()?);
        (app.consumed + u64::from(offset) == self.stream.consumed).then_some(offset as usize)
    }

    // The parser may have resumed beyond a confirmed gap. Raw
    // inspection is off, so retire acknowledged data up to the same
    // position instead of retaining every following packet as a hole.
    fn retire_processed(&mut self, app: &Stream, ack: u32) {
        if app.consumed <= self.stream.consumed || self.stream.stopped || app.stopped { return }
        let (Some(start), Some(end)) = (self.stream.base_seq(), app.base_seq()) else { return };
        let offset = end.wrapping_sub(start);
        if self.stream.consumed + u64::from(offset) != app.consumed { return }
        let step = (ack.wrapping_sub(start) as i32).max(0) as u32;
        let step = step.min(offset);
        if step == 0 { return }
        self.stream.advance_to(self.stream.consumed + u64::from(step));
        self.base = self.stream.consumed as usize;
        self.scanned = self.scanned.saturating_sub(step as usize);
        self.shared = 0;
    }

    fn share_prefix(&mut self, app: &Stream, ack: u32) {
        let count = self.scanned.min(self.stream.available(Some(ack)));
        if count == 0 { return }
        let Some(offset) = self.app_offset(app) else { return };
        if !app.bytes.get(offset..).is_some_and(|s| s.starts_with(&self.stream.bytes[..count])) {
            return
        }
        self.stream.discard(count);
        self.scanned -= count;
        self.base += count;
        self.shared += count;
    }

    fn prefix<'a>(&self, app: &'a Stream) -> Option<&'a [u8]> {
        let end = self.app_offset(app)?;
        app.bytes.get(end.saturating_sub(self.shared)..end)
    }

    // Inline inspection may see a run past a hole well before the hole is
    // filled. Use the same byte ordering as the queue, without advancing the
    // reassembly cursor or exposing a discontinuity to application parsers.
    fn queued_view<'a>(&self, bytes: &'a mut Vec<u8>) -> Option<RawView<'a>> {
        let next = self.stream.next?;
        let index = self.stream.queued.latest;
        let (seq, payload) = self.stream.queued.get(index)?;
        let start = seq.wrapping_sub(next) as usize;
        let end = start + payload.len();
        let mut from = start;
        let mut to = end;
        let segments = self.stream.queued.iter().enumerate().filter_map(|(i, (seq, data))|
            (i != index).then_some((seq.wrapping_sub(next) as usize, data)));
        for (pos, part) in segments.clone().rev() {
            if pos <= from && pos + part.len() >= from { from = pos; }
        }
        let mut new = start..end;
        for (pos, part) in segments.clone() {
            if pos > to { break }
            let until = pos + part.len();
            if until < from { continue }
            to = to.max(until);
            if pos <= new.start { new.start = new.start.max(until); }
            if until >= new.end { new.end = new.end.min(pos); }
        }
        if new.is_empty() { return None }
        bytes.resize(to - from, 0);
        bytes[start - from..end - from].copy_from_slice(payload);
        for (pos, part) in segments.rev() {
            if pos >= from && pos < to { bytes[pos - from..pos - from + part.len()].copy_from_slice(part); }
        }
        Some(RawView { base: self.base + self.stream.bytes.len() + from, data: bytes,
            new: new.start - from..new.end - from, inline: true, chunk: self.chunk })
    }

    fn log(&mut self, flow: &Flow, reverse: bool, eof: bool, output: &mut impl Sink) -> io::Result<()> {
        self.log_through(flow, reverse, self.ack, eof, output)
    }

    fn log_through(&mut self, flow: &Flow, reverse: bool, ack: Option<u32>, eof: bool,
                   output: &mut impl Sink) -> io::Result<()> {
        let available = self.stream.available(ack);
        let start = self.logged.saturating_sub(self.base);
        if available > start {
            output.chunk(flow, crate::driver::Chunk { reverse, data: &self.stream.bytes[start..available],
                open: self.logged == 0, close: false, http: None })?;
            self.logged = self.base + available;
        }
        if eof {
            output.chunk(flow, crate::driver::Chunk { reverse, data: &[], open: self.logged == 0, close: true, http: None })?;
        }
        Ok(())
    }
}

pub(crate) fn stop_reassembly(flow: &mut Flow, dir: usize) {
    flow.session.stopped[dir] = true;
    if let Some(slots) = &mut flow.session.segments { slots.clear(dir); }
    if let Some(stream) = &mut flow.streams[dir] { stream.stop(); }
    if let Some(raw) = &mut flow.raw { raw.sides[dir].stream.stop(); }
    if let Some(history) = &mut flow.payloads { history.sides[dir].stop(); }
}

// Only a live reassembly cursor can bound a cumulative ACK. If both
// inspectors retain data, the earlier cursor is the shared left edge.
pub(crate) fn ack_base(flow: &Flow, dir: usize, inline: bool) -> Option<u32> {
    if flow.session.stopped[dir] || flow.progress[dir].at_depth() { return None }
    let app = flow.streams[dir].as_deref();
    let raw = flow.raw.as_ref().map(|raw| raw.side(dir));
    // After inspection stops, the tail tracker follows the sender's
    // unacknowledged wire edge. It cannot constrain the peer's ACK.
    let base = [app, raw].into_iter().flatten().filter(|stream| !stream.stopped && !stream.reached && !stream.tail_only)
        .min_by_key(|stream| stream.consumed).and_then(Stream::base_seq)?;
    // Inline parsers can consume data before it is acknowledged, but the
    // shared reassembly region cannot slide beyond the cumulative ACK.
    if inline {
        if let Some(ack) = flow.progress[1 - dir].last_ack() {
            if base.wrapping_sub(ack) as i32 > 0 { return Some(ack) }
        }
    }
    Some(base)
}

pub(crate) fn max_regions(flow: &Flow, dir: usize) -> u16 {
    let mut peak = flow.streams[dir].as_ref().map_or(1, |s| s.max_regions);
    if let Some(window) = &flow.session.segments { peak = peak.max(window.peak_regions[dir]); }
    if let Some(raw) = &flow.raw { peak = peak.max(raw.sides[dir].stream.max_regions); }
    if let Some(history) = &flow.payloads { peak = peak.max(history.sides[dir].max_regions); }
    peak
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Retirement {
    #[default]
    Active,
    Pending,
    // HTTP upgrades continue parsing after a passive flow decision.
    // Preserve the raw cursor without retaining the consumed bytes.
    Upgrade(usize),
}

pub struct Inspection {
    // A stream hit suppresses packet fallback, including suppressed alerts.
    pub matched: Vec<usize>,
    // A wire packet can carry no data and still trigger a stream block.
    pub delivered: bool,
    triggered: [bool; 2],
    wire_ready: bool,
    raw_group: [bool; 2],
    mask_done: [bool; 2],
    retirement: [Retirement; 2],
    pub(crate) http_history: [usize; 2],
    pub(crate) size_visible: bool,
    sides: [Window; 2],
    syn: [Option<u32>; 2],
    inline: bool,
}

use crate::driver::{AlertQueue, Replay, Sink, Stats};
use crate::flow::Flow;
use crate::rules::Selection;
use std::io;

impl Inspection {
    pub(crate) fn reverse(&mut self) {
        self.sides.swap(0, 1);
        self.syn.swap(0, 1);
        self.triggered.swap(0, 1);
        self.raw_group.swap(0, 1);
        self.mask_done.swap(0, 1);
        self.retirement.swap(0, 1);
        self.http_history.swap(0, 1);
    }

    // An application buffer can be ready before the next raw chunk.
    // Borrow the current window without consuming it for other rules.
    pub(crate) fn transaction_ready(&self, dir: usize) -> bool {
        self.triggered[dir] || self.wire_ready || self.inline
    }

    pub(crate) fn transaction_data(&self, dir: usize) -> &[u8] {
        let side = &self.sides[dir];
        let end = side.stream.available(side.ack);
        let data = &side.stream.bytes[..end];
        if !self.inline { return data.get(side.payload_start.saturating_sub(side.base)..).unwrap_or_default() }
        let right = side.inline_end.unwrap_or(end).min(end);
        let view = RawView { data, base: side.base, new: side.scanned.min(right)..right,
            inline: true, chunk: side.chunk };
        &data[view.inline_range()]
    }

    // file.data requests a second pass beginning at the parser's
    // minimum inspection depth. If TCP already pruned the start, a
    // suffix is not a valid substitute for the requested window.
    pub(crate) fn smtp_file_data(&self, (progress, depth): (usize, usize)) -> &[u8] {
        if self.inline || !self.triggered[0] || depth == 0 { return self.transaction_data(0) }
        let side = &self.sides[0];
        let start = progress.saturating_sub(depth).min(side.base + side.scanned);
        let Some(from) = start.checked_sub(side.base) else { return &[] };
        let end = side.stream.available(side.ack);
        side.stream.bytes.get(from..end).unwrap_or_default()
    }

    pub(crate) fn trim_request(&mut self, depth: usize) {
        let side = &mut self.sides[0];
        let discard = side.scanned.saturating_sub(depth)
            .min(side.payload_start.saturating_sub(side.base));
        if discard > 0 {
            side.stream.discard(discard);
            side.base += discard;
            side.scanned -= discard;
        }
    }

    pub(crate) fn http_file_data(&self, dir: usize, depth: usize) -> &[u8] {
        if self.inline || !self.triggered[dir] || depth == 0 { return self.transaction_data(dir) }
        let side = &self.sides[dir];
        let end = side.stream.available(side.ack);
        let from = end.saturating_sub(depth).min(side.scanned);
        &side.stream.bytes[from..end]
    }

    pub(crate) fn inspected(&self, dir: usize) -> usize {
        let side = &self.sides[dir];
        if self.inline { side.raw_progress } else { side.base + side.scanned }
    }

    pub fn side(&self, dir: usize) -> &Stream { &self.sides[dir].stream }

    // A stream opened for raw detection can have an initial sequence
    // but no stored segment edge yet. The worker still receives an EOF
    // for that direction, including a lone SYN and an empty reset side.
    pub(crate) fn awaiting_edge(&self, flow: &Flow, dir: usize) -> bool {
        let Some(n) = flow.progress[dir].isn() else { return false };
        self.raw_group[dir] && n != u32::MAX &&
            (flow.progress[dir].stored_end.is_none() || flow.tcp_state == "syn_sent" ||
                self.retirement[dir] != Retirement::Active ||
                self.inline && flow.gap[dir] && !self.sides[dir].stream.queued.is_empty() &&
                    flow.progress[dir].stored_end.is_some_and(|end|
                        end.wrapping_sub(n.wrapping_add(1)) as usize > self.inspected(dir)))
    }

    // A later ACK cannot inspect bytes released on reaching depth.
    // Preserve the outstanding work for the final worker delivery.
    fn retire_depth(&mut self, dir: usize) {
        if self.pending(dir) && self.retirement[dir] == Retirement::Active {
            self.retirement[dir] = Retirement::Pending;
        }
    }

    // Keep the last inspected cursor for segment accounting and EOF.
    // A streaming logger can still be waiting for its packet direction.
    fn retire_upgrade(&mut self, dir: usize, available: usize, streaming: bool) {
        let side = &mut self.sides[dir];
        if self.retirement[dir] == Retirement::Active {
            self.retirement[dir] = Retirement::Upgrade(side.base + side.scanned);
        }
        let discard = if streaming { available.min(side.logged.saturating_sub(side.base)) }
            else { available };
        side.stream.discard(discard);
        side.base += discard;
        side.scanned = side.scanned.saturating_sub(discard);
        side.payload_start = side.base;
        side.shared = 0;
    }

    // The opposite direction can own buffered data for logging or a
    // parser without having any raw signature to inspect at EOF.
    pub(crate) fn pending_inspection(&self, dir: usize) -> bool {
        self.raw_group[dir] && self.pending(dir)
    }

    pub fn pending(&self, dir: usize) -> bool {
        let side = &self.sides[dir];
        // Inline inspection already saw queued segments on the wire.
        !self.inline && (side.stream.bytes.len() > side.scanned || !side.stream.queued.is_empty())
    }

    pub(crate) fn history_view(&self, dir: usize) -> bool {
        self.sides[dir].history_view
    }

    pub fn normalize(&self, flow: &Flow, dir: usize, packet: &Packet) -> Option<Vec<u8>> {
        if !self.inline || packet.proto != crate::decode::Protocol::Tcp ||
            packet.payload.is_empty() || packet.header[13] & 0x06 != 0 { return None }
        let seq = u32::from_be_bytes(packet.header[4..8].try_into().unwrap());
        // The raw window can retain an overlap for detection even after
        // both the peer and the application have advanced past its head.
        // Do not rewrite a retransmission from those pruned bytes.
        let side = &self.sides[dir];
        let source = if side.history_view { &flow.payloads.as_ref()?.sides[dir] } else { &side.stream };
        let app = flow.streams[dir].as_ref().map_or(0, |s|
            s.consumed.saturating_sub(source.consumed) as usize);
        let acked = flow.progress[1-dir].last_ack().map_or(0, |ack| source.available(Some(ack)));
        let pruned = if side.history_view { acked.min(app) } else {
            side.raw_progress.saturating_sub(side.base).saturating_sub(side.chunk).min(acked).min(app)
        };
        let prefix = if side.shared != 0 && pruned == 0 {
            flow.streams[dir].as_ref().and_then(|s| side.prefix(s)).unwrap_or_default()
        } else { &[] };
        let rewrite = |start, bytes: &[u8]| source.normalize(start, bytes, pruned, prefix);
        if let Some(urgent) = &flow.urgent {
            urgent.normalize(dir, seq, packet.payload, rewrite)
        } else {
            rewrite(seq, packet.payload)
        }
    }

    pub fn conflicting_data(&self, dir: usize, seq: u32, data: &[u8]) -> bool {
        self.sides[dir].stream.conflicting_data(seq, data)
    }

    // An ACK may finish a record on the peer's behalf. Keep the flush
    // request until a packet in that direction delivers the raw bytes.
    pub(crate) fn trigger(&mut self, dir: usize) { self.triggered[dir] = true; }

    pub(crate) fn triggered(&self, dir: usize) -> bool { self.triggered[dir] }
    pub(crate) fn acknowledge(&mut self, dir: usize, packet: &Packet) {
        if self.inline || packet.header[13] & 16 == 0 { return }
        let ack = u32::from_be_bytes(packet.header[8..12].try_into().unwrap());
        // An older ACK may follow a cumulative ACK in the capture.
        // Never move the peer's raw inspection boundary backwards.
        let peer = &mut self.sides[1 - dir];
        if peer.ack.is_none_or(|old| ack.wrapping_sub(old) as i32 > 0) {
            peer.ack = Some(ack);
        }
    }

    pub(crate) fn flush_ready(&self, dir: usize, current: Option<u32>) -> bool {
        let side = &self.sides[dir];
        let ack = current.or(side.ack);
        !self.inline && ack.is_some() && side.stream.available(ack) > side.scanned
    }

    pub(crate) fn raw_group(&self, dir: usize) -> bool { self.raw_group[dir] }
    pub(crate) fn inline(&self) -> bool { self.inline }
    pub(crate) fn masked(&self, dir: usize) -> bool { self.mask_done[dir] }

    // The TCP history requirement can outlive the parser which set it.
    fn history(&self, flow: &Flow, dir: usize) -> usize {
        if flow.tcp_state == "closed" || flow.app_error.is_some() { 0 }
        else if let Some(http) = &flow.http { http.raw_depth(dir) }
        else if let Some(smtp) = &flow.smtp { smtp.raw_depth(dir) }
        else if flow.detection.failed() { 0 }
        else { self.http_history[dir] }
    }

    // Project the request cursor after its timeout packet. EOF makes
    // all stored data available for inspection, still bounded by the
    // peer ACK, the inline chunk and any active file window.
    pub(crate) fn timeout_edge(&self, flow: &Flow, ack: u32) -> Option<u32> {
        // The timeout packet of a passed flow still runs loggers,
        // but detection cannot release the outstanding raw window.
        if flow.action == Some(crate::rules::Action::Pass) && self.retirement[0] == Retirement::Pending { return None }
        let stream = &flow.progress[0];
        let base = stream.isn()?.wrapping_add(1);
        let depth = self.history(flow, 0);
        let chunk = if self.inline { self.sides[0].chunk } else { 0 };
        let mut offset = stream.stored_end?.wrapping_sub(base).saturating_sub(chunk as u32)
            .saturating_sub(depth as u32);
        if let Retirement::Upgrade(edge) = self.retirement[0] {
            offset = offset.min(edge as u32);
        }
        Some(base.wrapping_add(offset.min(ack.wrapping_sub(base))))
    }

    fn new(budget: &Budget, inline: bool, chunk: [usize; 2]) -> Self {
        Self {
            sides: std::array::from_fn(|dir| Window { chunk: chunk[dir], urgent_cursor: 0, stream: budget.stream(), ack: None, base: 0, scanned: 0, payload_start: 0, logged: 0, inline_end: None, raw_progress: 0, shared: 0, history_view: false }),
            inline,
            syn: [None; 2],
            triggered: [false; 2],
            wire_ready: false,
            raw_group: [false; 2],
            mask_done: [false; 2],
            retirement: [Retirement::Active; 2],
            http_history: [0; 2],
            size_visible: false,
            matched: Vec::new(),
            delivered: false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn inspect(&mut self, flow: &mut Flow, dir: usize, trigger: Option<Trigger<'_>>, rules: Selection<'_>,
               counts: &mut Stats, output: &mut impl Sink, mut alerts: Option<&mut AlertQueue>) -> io::Result<()> {
        if trigger.is_none() { self.matched.clear(); }
        loop {
            self.inspect_run(flow, dir, trigger, rules, counts, output, alerts.as_deref_mut())?;
            if self.inline { break }
            let side = &mut self.sides[dir];
            let Some(next) = side.stream.next else { break };
            let ack = side.ack.unwrap_or_else(|| next.wrapping_add(i32::MAX as u32));
            // An ACK across a hole makes the next run available. Start a
            // new search so no match can cross the missing bytes.
            if !side.stream.advance_gap(ack) { break }
            side.base = side.stream.consumed as usize;
            side.scanned = 0;
            if output.streaming(false) { side.log(flow, dir == 1, false, output)?; }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn inspect_run(&mut self, flow: &mut Flow, dir: usize, trigger: Option<Trigger<'_>>,
                   rules: Selection<'_>, counts: &mut Stats, output: &mut impl Sink,
                   alerts: Option<&mut AlertQueue>) -> io::Result<()> {
        let side = &mut self.sides[dir];
        let available = side.stream.available(side.ack);
        if available <= side.scanned { return Ok(()) }
        // A pass suppresses later raw searches. Release the storage
        // normally, but keep the uninspected edge for the same worker
        // delivery as a stream retired at the reassembly depth.
        if (flow.action == Some(crate::rules::Action::Pass) || flow.passive_drop) &&
                rules.rules.is_empty() && self.raw_group[dir] && !self.mask_done[dir] {
            if !self.inline && flow.tunnel && (flow.http2.is_some() || flow.websocket.is_some()) {
                self.retire_upgrade(dir, available, output.streaming(false));
                return Ok(())
            }
            if trigger.is_some() && !flow.passive_drop { self.retirement[dir] = Retirement::Pending; }
        }
        // An HTTP body trigger changes when the raw matcher runs. Its
        // packet and stream literals still start at the last reported
        // progress. HTTP file rules have their own inspection window.
        // SMTP retains overlap across application flushes.
        let app_window = flow.smtp.is_some();
        let retain = self.inline || (self.triggered[dir] && app_window);
        self.triggered[dir] = false;
        let from = if retain { side.payload_start.saturating_sub(side.base).min(side.scanned) }
            else { side.scanned };
        let end = side.inline_end.take().unwrap_or(available);
        let view = RawView { chunk: side.chunk, data: &side.stream.bytes[from..available], base: side.base + from,
            new: side.scanned - from..end - from, inline: side.ack.is_none() };
        let overlap = if flow.session.disable_raw { 0 } else {
            self.delivered |= trigger.is_some();
            view.scan(flow, dir, trigger, rules, counts, output, &mut self.matched, alerts)?
        };
        if self.inline {
            // Even after a retransmission fills a gap, the sparse
            // buffer advances only as far as its acknowledged block.
            let ack = flow.session.segments.as_ref().filter(|s| s.sparse(dir))
                .map(|_| side.acknowledged_edge(flow.progress[1 - dir].last_ack()));
            side.raw_progress = view.progress(side.raw_progress, ack);
            // StreamReassembleRawUpdateProgress uses the application
            // cursor when inline inspection reports zero progress. A
            // packet can fill the leading hole before the peer ACKs it.
            // The parser can then consume the entire contiguous run.
            if side.raw_progress == 0 && trigger.is_some() && !flow.session.disable_raw {
                if flow.app_error.is_some() || flow.detection.failed() {
                    side.raw_progress = ack.unwrap_or(0);
                } else if let Some(stream) = &flow.streams[dir] {
                    side.raw_progress = stream.consumed as usize;
                }
            }
        }
        // Retain the inspection window and all unacknowledged bytes.
        // A single segment can exceed the window, and a retransmission
        // may still cover any part of its unacknowledged prefix.
        let history = if self.inline { overlap.max(side.chunk.max(2500)) }
            else if app_window { overlap } else { 0 };
        let mut discard = available.saturating_sub(history);
        if self.inline && !flow.session.asynchronous {
            let ack = flow.progress[1 - dir].last_ack();
            discard = discard.min(ack.map_or(0, |n| side.stream.available(Some(n))));
        }
        // A peer may ACK an incomplete record. Keep its bytes until
        // the parser has consumed them, independent of the raw chunk.
        if let Some(app) = flow.streams[dir].as_ref().filter(|s| s.source == Some(Source::Inline)) {
            discard = discard.min(app.consumed.saturating_sub(side.stream.consumed) as usize);
        }
        if output.streaming(false) {
            // Inspection can advance ahead of a logger waiting for the
            // next packet in the selected direction.
            discard = discard.min(side.logged.saturating_sub(side.base));
        }
        if !self.inline {
            // Keep the additional history out of the ordinary payload
            // prefilter, which starts at the last stream inspection.
            let depth = if let Some(http) = flow.http.as_deref().filter(|_| rules.http_raw_window()) {
                http.file_raw_depth(dir)
            } else if dir == 0 {
                flow.smtp.as_deref().map_or(0, |s| s.stream_window().1)
            } else { 0 };
            side.payload_start = side.base + discard;
            discard = discard.min(available.saturating_sub(depth));
        }
        side.stream.discard(discard);
        side.base += discard;
        side.scanned = available - discard;
        side.shared = side.shared.min(history.saturating_sub(available));
        Ok(())
    }

    /// Return the direction of the first alert on a synthetic packet.
    #[allow(clippy::too_many_arguments)]
    pub fn finish(&mut self, flow: &mut Flow, rules: Selection<'_>, counts: &mut Stats,
                  output: &mut impl Sink, guess: bool,
                  mut captures: Option<&mut crate::driver::TimeoutCaptures>,
                  directions: std::ops::Range<usize>) -> io::Result<Option<usize>> {
        if flow.midstream.is_none() && !flow.session.asynchronous &&
                (flow.tcp_state == "syn_sent" || !self.syn.iter().all(Option::is_some)) { return Ok(None) }
        let mut first = None;
        for dir in directions {
            // Each direction has its own timeout packet. A packet-scoped
            // pass on the first must not hide matches on the second.
            if dir == 1 && flow.action.is_none() && !flow.passive_drop {
                flow.packet_action = None;
            }
            let alerted = flow.alerted;
            self.sides[dir].ack = None;
            if output.streaming(false) { self.sides[dir].log(flow, dir == 1, false, output)?; }
            if !flow.skip_payload {
                if (self.pending(dir) || guess && dir == 0 && self.pending(1)) && flow.tls.is_some() {
                    crate::tls::drain(flow, dir, rules, counts);
                }
                if guess && self.pending(dir) {
                    // The final bytes can complete a message for the
                    // timeout alert even without a protocol-only rule.
                    crate::websocket::drain(flow, dir, counts);
                    flow.packet_guess.get_or_insert_with(Default::default);
                    flow.prepare_packet_guess(dir, true, true);
                }
                if !flow.session.disable_raw && self.pending(dir) {
                    rules.match_transaction_payload(flow, dir, self.transaction_data(dir));
                }
                let queue = captures.as_deref_mut().filter(|_| self.pending(dir))
                    .map(|set| set.queue(dir, usize::from(flow.alert_limit)));
                self.inspect(flow, dir, None, rules, counts, output, queue)?;
                if dir == 0 && flow.nfs.is_some() && self.pending(1) {
                    crate::nfs::finish_requests(flow, rules, counts, output)?;
                }
            }
            if !alerted && flow.alerted { first = Some(dir); }
            if output.streaming(false) { self.sides[dir].log(flow, dir == 1, true, output)?; }
        }
        Ok(first)
    }
}

// PacketCreateMask admits dsize when stream data is available, even
// after the parser stops payload inspection. Keep the wire length
// visible without feeding encrypted bytes back into content searches.
// TLS and IMAP disable raw reassembly per direction, on the first
// delivery in that direction after the parser requests it.
pub(crate) fn payload_mask(flow: &mut Flow, reverse: bool, packet: &Packet, inspect_encrypted: bool) {
    let Some(raw) = flow.raw.as_mut() else { return };
    let dir = usize::from(reverse);
    raw.size_visible = false;
    if flow.skip_payload { raw.delivered = false; }
    if !raw.raw_group[dir] || raw.mask_done[dir] || flow.session.disable_raw { return }
    let compressed = flow.imap.as_ref().is_some_and(|s| s.compressed());
    let stop = compressed || flow.tls.as_ref().is_some_and(|s| s.mask_payload(inspect_encrypted));
    if !stop && !flow.skip_payload { return }
    // An inline depth update can still inspect a stored prefix.
    // A later passive ACK has no access to the retired window.
    let data = !packet.payload.is_empty() && packet.header[13] & 4 == 0 &&
        (!flow.progress[dir].at_depth() || raw.inline && flow.progress[dir].stored_end.is_some());
    // With the application parser disabled, an inspected TCP window
    // can still progress up to the ACK without a content search.
    if flow.skip_payload && flow.ssh.as_ref().is_some_and(|s| s.detect_end) {
        let side = &mut raw.sides[dir];
        if let (Some(seq), Some(ack)) = (side.stream.base_seq(), flow.progress[1 - dir].last_ack()) {
            let acknowledged = side.base + (ack.wrapping_sub(seq) as i32).max(0) as usize;
            let ready = if raw.inline { data } else {
                raw.triggered[dir] || matches!(flow.tcp_state, "closed" | "closing" | "close_wait" | "last_ack") ||
                    acknowledged.saturating_sub(side.raw_progress.max(side.base)) >= side.chunk
            };
            if ready {
                side.raw_progress = side.raw_progress.max(acknowledged);
                raw.triggered[dir] = false;
            }
            raw.size_visible = ready;
        }
        return
    }
    let ready = if raw.inline { data } else {
        (data || raw.pending(dir) || raw.delivered) &&
            (stop || raw.triggered[dir] || matches!(flow.tcp_state, "closed" | "closing" | "close_wait" | "last_ack"))
    };
    raw.size_visible = ready;
    raw.mask_done[dir] = stop && ready;
}

// The parser may have scheduled a raw flush on the last peer
// packet. An ACK or a retransmission before the last ACK can still
// release a pending chunk. Use the prior ACK and retained data only.
pub(crate) fn pending_ack(flow: &mut Flow, packet: &Packet, dir: usize) -> bool {
    if flow.session.disable_raw || packet.header[13] & 0x17 != 0x10 { return false }
    let Some(raw) = &mut flow.raw else { return false };
    let side = &raw.sides[dir];
    let due = !packet.payload.is_empty() && side.acknowledged_len() >= side.chunk;
    raw.wire_ready = !raw.inline && (raw.triggered(dir) || due) && raw.pending_inspection(dir);
    raw.wire_ready
}

// An additional ACK, including FIN/ACK, after a close can run detection
// on the existing window. No bytes from this packet enter reassembly.
pub(crate) fn late_ack(flow: &mut Flow, packet: &Packet, dir: usize) -> bool {
    if flow.session.previous != Some("closed") || flow.tcp_state != "closed" ||
            flow.session.disable_raw || packet.header[13] & 0x16 != 0x10 || !packet.payload.is_empty() {
        return false
    }
    if let Some(raw) = &mut flow.raw {
        raw.wire_ready = raw.raw_group[dir] && raw.pending(dir);
        return raw.wire_ready
    }
    false
}

// The application can request two synthetic deliveries while parsing
// the peer's ACK (e.g. STARTTLS). Their alerts and progress precede
// detection on the wire packet that caused the transition.
pub(crate) fn deliver(flow: &mut Flow, reverse: bool, trigger: Trigger<'_>, rules: Selection<'_>,
                     counts: &mut Stats, output: &mut impl Sink, alerts: &mut AlertQueue) -> io::Result<()> {
    if flow.raw.as_ref().is_some_and(|raw| raw.wire_ready ||
            flow.app_error.is_some() && raw.triggered(usize::from(reverse))) {
        let mut raw = flow.raw.take().unwrap();
        raw.wire_ready = false;
        raw.inspect(flow, usize::from(reverse), Some(trigger), rules, counts, output, Some(alerts))?;
        flow.raw = Some(raw);
    }
    Ok(())
}

pub struct Segment<'a> {
    pub firewall: Option<&'a crate::firewall::Firewall>,
    pub packet: &'a Packet<'a>,
    pub reverse: bool,
    pub wire: crate::decoder_events::Wire<'a>,
    pub normalized: bool,
    pub out_of_window: bool,
}

// The HTTP and SMTP parsers supply their own partial message edges.
// Other TCP parsers expose the consumed prefix directly on the stream.
pub(crate) fn payload_progress(flow: &mut Flow, reverse: bool, log_frames: bool) {
    let dir = usize::from(reverse);
    // PostgreSQL releases consumed messages on a raw flush. Keeping
    // the whole prefix here would repeat earlier messages in EVE.
    if flow.http.is_some() || flow.smtp.is_some() ||
            flow.pgsql.is_none() && flow.raw.as_ref().is_some_and(|raw| raw.raw_group[dir]) { return }
    let Some(history) = &mut flow.payloads else { return };
    let Some(stream) = &flow.streams[dir] else { return };
    // TLS application records and SMB files can consume part of a
    // message while its header remains in the parser's input buffer.
    if let Some((progress, oldest)) = flow.tls.as_ref().and_then(|tls| tls.payload_progress(dir)) {
        history.frame_progress(dir, progress, oldest);
        return
    }
    if !stream.frame_enabled() && flow.ssh.as_ref().is_some_and(|s| s.awaiting_frame(dir)) {
        return
    }
    let partial = flow.smb.as_ref().map_or(0, |s| s.file_progress(dir, stream.consumed));
    let base = stream.capture.as_ref().map(|c| c.base).or_else(|| log_frames.then_some(0))
        .or_else(|| flow.http2.as_ref().and_then(|s| s.oldest_frame(dir)))
        .or_else(|| flow.imap.as_ref().and_then(|s| s.oldest_frame(dir)))
        .or_else(|| flow.smb.as_ref().and_then(|s| s.oldest_frame(dir)));
    history.frame_progress(dir, stream.consumed + u64::from(partial), base);
}

pub(crate) fn record_payload(flow: &mut Flow, packet: &Packet, reverse: bool, replay: &Replay) {
    let dir = usize::from(reverse);
    let left = flow.streams[dir].as_ref().and_then(|s| s.capture.as_ref())
        .map(|c| if c.left == 0 { 0 } else { c.base + c.left });
    let shift = flow.urgent.as_ref().map_or(0, |s| s.acknowledged[1 - dir]);
    let first_record = replay.inline && !reverse && !packet.payload.is_empty() &&
        flow.session.change_at.is_some() && (flow.detection.started_as_ftp() || flow.pop3_tls);
    let history = flow.payloads.get_or_insert_with(|| Box::new(History::new(replay.budget, replay.payload_limit)));
    if first_record { history.first_record(packet); }
    history.accept(packet, dir, left, shift as u32);
}

pub fn inspect(flow: &mut Flow, segment: Segment, replay: &Replay,
               rules: Selection<'_>, counts: &mut Stats, output: &mut impl Sink, alerts: &mut AlertQueue) -> io::Result<bool> {
    let Segment { packet, reverse, wire, normalized, firewall, out_of_window } = segment;
    let flags = packet.header[13];
    // Once both halves are closed, further packets on this tuple
    // aren't added to the old stream. They remain eligible for packet
    // inspection, including ordinary TCP content. A new session leaves
    // CLOSED before reaching this point.
    if flow.session.previous == Some("closed") && flow.tcp_state == "closed" {
        return Ok(false)
    }
    let policy = if flow.raw.is_none() || flags & 2 != 0 {
        firewall.map_or([false; 2], |fw| fw.streams.enabled(flow.ports[1]))
    } else { [false; 2] };
    if flow.raw.is_none() {
        // Streaming output needs a byte queue, but does not keep raw
        // inspection enabled once both protocol probes are finished.
        let disabled = !rules.has_stream(counts.ips) && !policy.contains(&true);
        // Configuration and --disable-detection affect both sides
        // from the SYN. Rule groups disable inspection per direction
        // once the corresponding stream has been initialized.
        flow.session.raw_disabled_at_start = !replay.raw_enabled || !replay.detection_enabled;
        flow.session.disable_raw = disabled || !replay.raw_enabled;
        if flags & 2 == 0 && flow.midstream.is_none() && replay.raw_enabled { return Ok(false) }
        if !replay.inline && !replay.check_overlap && !output.streaming(false) && flow.session.disable_raw {
            // Plain TCP content uses the stream even when its inspection
            // is switched off. Explicit packet-only rules still run.
            return Ok(!replay.raw_enabled && flags & 6 == 0)
        }
    }
    let trigger = Some(wire.trigger(packet.payload));
    let ips = counts.ips;
    let start = |flow: &Flow| {
        let mut raw = Box::new(Inspection::new(replay.budget, replay.inline, replay.chunk));
        if !flow.session.raw_disabled_at_start && !flow.session.disable_raw {
            raw.raw_group = [false, true].map(|side|
                policy[usize::from(side)] || rules.raw_group(flow.ports[1], side, ips));
        }
        raw
    };
    let mut raw = flow.raw.take().unwrap_or_else(|| start(flow));
    raw.matched.clear();
    raw.delivered = false;
    raw.wire_ready = false;
    let dir = usize::from(reverse);
    if flags & 2 != 0 {
        let seq = u32::from_be_bytes(packet.header[4..8].try_into().unwrap());
        if raw.syn[dir].is_some_and(|old| old != seq) {
            raw.finish(flow, rules, counts, output, false, None, 0..2)?;
            raw = start(flow);
        }
        raw.syn[dir] = Some(seq);
    }
    let side = &mut raw.sides[dir];
    if replay.inline && flow.session.disable_raw && !replay.check_overlap &&
            !flow.session.asynchronous && !output.streaming(false) && !packet.payload.is_empty() {
        if let (Some(app), Some(ack)) = (&flow.streams[dir], flow.progress[1-dir].last_ack()) {
            side.retire_processed(app, ack);
            side.share_prefix(app, ack);
        }
    }
    // Once an idle normalization window and the payload logger
    // agree on their next byte, one stream can service both readers.
    if replay.inline && flow.session.disable_raw && !replay.check_overlap &&
            !flow.session.asynchronous && !output.streaming(false) &&
            flow.smb.as_ref().is_some_and(|s| s.tracks_frames()) && !side.history_view && side.shared == 0 &&
            flow.streams[dir].as_ref().is_some_and(|app| app.source.is_none()) &&
            side.stream.contiguous() && side.stream.bytes.is_empty() && !packet.payload.is_empty() &&
            flags & 6 == 0 && side.stream.next == Some(u32::from_be_bytes(packet.header[4..8].try_into().unwrap())) &&
            flow.payloads.as_ref().is_some_and(|h| h.sides[dir].contiguous() &&
                h.sides[dir].next == side.stream.next.map(|seq| seq.wrapping_add(packet.payload.len() as u32))) {
        side.history_view = true;
    }
    let reached = side.stream.at_depth();
    let queued = side.stream.queued.len();
    let replay_segment = replay.inline && side.stream.retransmission(packet);
    if flags & 4 == 0 {
        if !side.history_view { side.stream.accept(packet); }
    } else if flow.tcp_state == "closed" {
        // An accepted reset releases the preceding bytes. The payload
        // of the reset itself belongs only to packet inspection.
        side.ack = Some(u32::from_be_bytes(packet.header[4..8].try_into().unwrap()));
    }
    if normalized || replay_segment {
        let seq = u32::from_be_bytes(packet.header[4..8].try_into().unwrap());
        if let Some(next) = side.stream.next {
            let distance = next.wrapping_sub(seq) as i32;
            if distance > 0 {
                let start = side.stream.bytes.len().saturating_sub(distance as usize);
                let end = seq.wrapping_add(packet.payload.len() as u32);
                side.scanned = side.scanned.min(start);
                side.inline_end = side.stream.bytes.len().checked_sub(next.wrapping_sub(end) as usize);
            }
        }
    }
    if replay.inline && queued > side.stream.queued.len() {
        let seq = u32::from_be_bytes(packet.header[4..8].try_into().unwrap());
        let end = seq.wrapping_add(packet.payload.len() as u32);
        let suffix = side.stream.next.unwrap().wrapping_sub(end) as usize;
        side.inline_end = side.stream.bytes.len().checked_sub(suffix);
    }
    // A pure ACK whose own sequence is outside the advertised
    // window can release earlier work, but its ACK number cannot
    // authorize inspection of unseen bytes on the opposite side.
    if !out_of_window { raw.acknowledge(dir, packet); }
    let asynchronous = flow.session.asynchronous;
    if asynchronous && !replay.inline && flags & 4 == 0 {
        // In one-sided capture next_seq acts as the ACK boundary.
        // This still uses passive chunk scheduling.
        raw.sides[dir].ack = flow.async_fin_ack(dir).or(raw.sides[dir].stream.next);
    }
    let established = flow.midstream.is_some() || asynchronous ||
        (flow.tcp_state != "syn_sent" && raw.syn.iter().all(Option::is_some));
    if established && output.streaming(false) {
        // The TCP data logger follows the same direction as the inline
        // packet and the opposite direction in IDS. In both modes only
        // acknowledged bytes are visible until close. Inline inspection
        // still sees the entire packet before the peer sends its ACK.
        let index = if replay.inline { dir } else { 1 - dir };
        let side = &mut raw.sides[index];
        let ack = if replay.inline { flow.progress[1 - index].last_ack() } else { side.ack };
        if flow.tcp_state == "closed" {
            side.log_through(flow, index == 1, None, false, output)?;
        } else if ack.is_some() {
            side.log_through(flow, index == 1, ack, false, output)?;
        }
    }
    if established && (replay.inline || asynchronous || raw.sides[dir].ack.is_some()) {
        let side = &mut raw.sides[dir];
        if replay.inline && !flow.session.disable_raw && side.stream.queued.len() > queued {
            let mut bytes = Vec::new();
            if let Some(run) = side.queued_view(&mut bytes) {
                run.scan(flow, dir, trigger, rules, counts, output, &mut raw.matched, Some(alerts))?;
                let ack = side.acknowledged_edge(flow.progress[1 - dir].last_ack());
                side.raw_progress = run.progress(side.raw_progress, Some(ack));
            }
        }
        let ready = side.acknowledged_len();
        // Chunk scheduling uses acknowledged wire sequence space. Urgent
        // octets have been removed from the application buffer, but the
        // ACK can still advance by a full chunk without any in-band data.
        let removed = flow.urgent.as_ref().map_or(0, |u| u.acknowledged[dir]);
        let skipped = removed.saturating_sub(side.urgent_cursor);
        if !replay.inline && skipped > 0 && skipped >= side.chunk {
            side.stream.discard(side.scanned);
            side.base += side.scanned;
            side.scanned = 0;
            side.urgent_cursor = removed;
        }
        // SYN data becomes eligible for raw inspection once the client
        // acknowledges response bytes. Packet-only rules still see the SYN.
        let fast_open = flow.session.acknowledges_response(packet, reverse, flow.syn_ack);
        // The close states after TIME_WAIT in the reference force
        // inspection. A server-to-client FTP data stream can still
        // need the peer's FIN.
        let wait_for_peer = flow.transfer.as_ref().is_some_and(|t| t.reverse);
        let closing = matches!(flow.tcp_state, "closed" | "closing" | "last_ack" | "close_wait") &&
            (!wait_for_peer || flow.gap[dir] || flow.tcp_state != "close_wait");
        // HTTP notifies raw inspection at a message boundary even
        // when only the sending half of a connection is captured.
        let http_ready = asynchronous && flow.packets[dir] > 1 && flow.http.is_some() &&
            flow.session.raw_requested[dir];
        // On the packet crossing the limit, inspect the acknowledged
        // prefix before retirement. No later ACK can retry that window.
        let depth = !reached && side.stream.at_depth();
        // An HTTP frame can cross a confirmed hole before a raw
        // chunk is due. Only the parser notification or ordinary
        // stream limits can advance the raw search on that packet.
        if replay.inline || http_ready || fast_open || closing || depth || raw.triggered[dir] ||
                ready + skipped >= replay.chunk[dir] {
            raw.wire_ready = true;
        }
    }
    flow.raw = Some(raw);
    Ok((established || flow.session.fast_open) && flags & 4 == 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smtp_file_window_uses_the_requested_prefix_only_on_flush() {
        let budget = Budget::new(0, 1024);
        let mut raw = Inspection::new(&budget, false, [16; 2]);
        let side = &mut raw.sides[0];
        side.stream.push(1, b"firstsecond");
        side.scanned = 5;
        side.payload_start = 5;
        assert_eq!(raw.smtp_file_data((11, 11)), b"second");
        raw.trigger(0);
        assert_eq!(raw.transaction_data(0), b"second");
        assert_eq!(raw.smtp_file_data((11, 11)), b"firstsecond");
        assert_eq!(raw.smtp_file_data((11, 8)), b"stsecond");
        let side = &mut raw.sides[0];
        side.stream.discard(3);
        side.base = 3;
        side.scanned = 2;
        assert_eq!(raw.smtp_file_data((11, 9)), b"");
        assert_eq!(raw.smtp_file_data((11, 8)), b"stsecond");
        assert_eq!(raw.transaction_data(0), b"second");
    }

    #[test]
    fn raw_chunk_uses_wire_ack_across_missing_and_wrapped_bytes() {
        let budget = Budget::new(0, 1024);
        let mut raw = Inspection::new(&budget, false, [16; 2]);
        let start = u32::MAX - 7;
        raw.sides[0].stream.push(start, b"abc");
        raw.sides[0].scanned = 1;
        let flow = crate::legacy::established_tcp(8080);
        for (distance, ready) in [(0u32, 0), (1, 0), (3, 2), (17, 16), (4, 16)] {
            let mut header = [0; 20];
            header[13] = 0x10;
            header[8..12].copy_from_slice(&start.wrapping_add(distance).to_be_bytes());
            let mut p = flow.endpoint_packet(true);
            p.header = &header;
            raw.acknowledge(1, &p);
            assert_eq!(raw.sides[0].acknowledged_len(), ready);
            assert_eq!(raw.sides[1].acknowledged_len(), 0);
        }
        assert_eq!(raw.sides[0].stream.available(raw.sides[0].ack), 3);
    }

    #[test]
    fn late_fin_ack_can_release_pending_raw_bytes() {
        let budget = Budget::new(0, 1024);
        let mut flow = crate::legacy::established_tcp(8080);
        let mut raw = Inspection::new(&budget, false, [16; 2]);
        raw.raw_group[0] = true;
        raw.sides[0].stream.push(1, b"abc");
        flow.raw = Some(Box::new(raw));
        flow.tcp_state = "closed";
        flow.session.previous = Some("closed");
        for (flags, ready) in [(0x11, true), (0x10, true), (0x14, false), (0x01, false)] {
            let mut header = [0; 20];
            header[13] = flags;
            let mut p = flow.endpoint_packet(false);
            p.header = &header;
            assert_eq!(late_ack(&mut flow, &p, 0), ready);
        }
    }

    #[test]
    fn http_upgrade_retains_history_and_checks_the_peer_ack() {
        let budget = Budget::new(0, 1024);
        let mut raw = Inspection::new(&budget, false, [16; 2]);
        let mut flow = crate::legacy::established_tcp(8080);
        flow.tunnel = true;
        raw.http_history = [32, 16];
        assert_eq!(raw.history(&flow, 0), 32);
        let start = flow.progress[0].isn().unwrap().wrapping_add(1);
        raw.sides[0].stream.push(start, b"abc");
        raw.sides[0].ack = Some(start);
        assert!(raw.pending(0));
        assert!(!raw.flush_ready(0, None));
        raw.sides[0].ack = Some(start.wrapping_add(2));
        assert!(raw.flush_ready(0, None));
        raw.sides[0].scanned = 2;
        assert!(!raw.flush_ready(0, None));
        raw.reverse();
        assert_eq!(raw.history(&flow, 1), 32);
        flow.tcp_state = "closed";
        assert_eq!(raw.history(&flow, 1), 0);
    }

    #[test]
    fn upgrade_retirement_preserves_cursor_and_logger_bytes_only() {
        let budget = Budget::new(0, 1024);
        let mut raw = Inspection::new(&budget, false, [16; 2]);
        raw.sides[0].stream.push(100, b"abcde");
        raw.sides[0].scanned = 2;
        raw.sides[0].logged = 3;
        raw.retire_upgrade(0, 5, true);
        assert_eq!(&raw.side(0).bytes[..], b"de");
        assert_eq!(raw.sides[0].base, 3);
        raw.sides[0].stream.push(105, b"fghi");
        raw.sides[0].logged = 8;
        raw.retire_upgrade(0, 6, true);
        assert_eq!(&raw.side(0).bytes[..], b"i");
        raw.retire_upgrade(0, 1, false);
        assert!(raw.side(0).bytes.is_empty());
        assert_eq!(raw.sides[0].base, 9);
        raw.reverse();
        assert!(matches!(raw.retirement[1], Retirement::Upgrade(2)));
    }

    #[test]
    fn inline_gap_needs_eof_only_until_the_last_run_is_inspected() {
        let budget = Budget::default();
        let mut flow = crate::legacy::established_tcp(8080);
        let mut raw = Inspection::new(&budget, true, [4; 2]);
        raw.raw_group[1] = true;
        let start = flow.progress[1].isn().unwrap().wrapping_add(1);
        raw.sides[1].stream.push(start, b"ok");
        raw.sides[1].stream.push(start.wrapping_add(5), b"end");
        flow.progress[1].retained(start.wrapping_add(5), 3);
        flow.gap[1] = true;
        for offset in [2, 7, 8] {
            raw.sides[1].raw_progress = offset;
            assert_eq!(raw.awaiting_edge(&flow, 1), offset < 8);
        }
    }

    #[test]
    fn depth_retirement_preserves_only_uninspected_bytes() {
        let budget = Budget::new(4, 64);
        let mut flow = crate::legacy::established_tcp(8080);
        let start = flow.progress[0].isn().unwrap().wrapping_add(1);
        flow.progress[0].retained(start, 3);
        let next = start.wrapping_add(3);
        assert!(flow.progress[0].crosses_depth(next, 2, 4));
        flow.progress[0].retained(next, 2);
        assert_eq!(flow.progress[0].stored_end, Some(next));
        for scanned in [0, 3] {
            let mut raw = Inspection::new(&budget, false, [4; 2]);
            raw.raw_group[0] = true;
            raw.sides[0].stream.push(start, b"abc");
            raw.sides[0].scanned = scanned;
            raw.retire_depth(0);
            raw.sides[0].stream.stop();
            raw.retire_depth(0);
            assert_eq!(raw.awaiting_edge(&flow, 0), scanned == 0);
        }
    }

    #[test]
    fn shared_inline_prefix_survives_retransmission_and_partial_consumption() {
        let budget = Budget::new(0, 10);
        let mut raw = Inspection::new(&budget, true, [16; 2]);
        let side = &mut raw.sides[0];
        let mut app = budget.stream();
        for stream in [&mut app, &mut side.stream] {
            stream.push(u32::MAX - 2, b"abcde");
        }
        side.scanned = 5;
        side.share_prefix(&app, 1);
        assert_eq!((side.base, side.scanned, budget.0.get()), (4, 1, 6));
        side.stream.push(2, b"fg");
        app.push(2, b"fg");
        assert_eq!(budget.0.get(), 10);
        assert_eq!(side.stream.pending(), b"efg");
        let prefix = side.prefix(&app).unwrap();
        assert_eq!(side.stream.normalize(0, b"12345", 0, prefix).unwrap(), b"defg5");
        app.feed(None, |_| 3);
        assert_eq!(side.prefix(&app), Some(&b"d"[..]));
        app.feed(None, |_| 2);
        assert!(side.prefix(&app).is_none());
        drop((app, raw));
        assert_eq!(budget.0.get(), 0);
    }

    #[test]
    fn inline_retirement_tracks_the_parser_across_a_gap() {
        let budget = Budget::default();
        let mut raw = Inspection::new(&budget, true, [16; 2]);
        let side = &mut raw.sides[0];
        let mut app = budget.stream();
        for stream in [&mut app, &mut side.stream] {
            stream.push(101, b"abc");
            stream.push(110, b"def");
        }
        side.scanned = 3;
        app.feed(None, |data| data.len());
        assert_eq!(app.resume_gap(110), Some(6));
        side.retire_processed(&app, 102);
        assert_eq!((side.base, side.scanned), (1, 2));
        assert_eq!(side.stream.pending(), b"bc");
        side.retire_processed(&app, 113);
        assert_eq!((side.base, side.scanned), (9, 0));
        assert_eq!(side.stream.pending(), b"def");
        assert_eq!(budget.0.get(), 6);
    }

    #[test]
    fn inline_gap_promotes_only_the_acknowledged_run() {
        let budget = Budget::new(0, 512);
        let mut raw = Inspection::new(&budget, true, [16; 2]);
        let mut app = budget.stream();
        app.expect(100);
        raw.sides[1].stream.expect(100);
        raw.sides[1].stream.push(103, b"abc");
        raw.sides[1].stream.push(110, b"def");
        let queued = budget.0.get();
        assert!(app.wait_for_gap(Some(&raw), 1));
        assert_eq!(app.delivery_stream(Some(&raw), 1).inline_edge(Some(100)), None);
        app.feed_delivery(Some(&raw), 1, None, |_| panic!("unconfirmed hole"));
        assert_eq!(budget.0.get(), queued);
        let edge = app.delivery_stream(Some(&raw), 1).inline_edge(Some(104)).unwrap();
        assert_eq!(edge, 106);
        assert_eq!(app.resume_delivery(Some(&mut raw), 1, edge, false), Some(3));
        app.feed_delivery(Some(&raw), 1, Some(edge), |bytes| {
            assert_eq!(bytes, b"abc");
            bytes.len()
        });
        assert_eq!(app.resume_delivery(Some(&mut raw), 1, edge, false), None);
        assert_eq!(app.consumed, 6);
        assert_eq!(app.resume_delivery(Some(&mut raw), 1, 113, false), Some(4));
        app.feed_delivery(Some(&raw), 1, Some(113), |bytes| {
            assert_eq!(bytes, b"def");
            bytes.len()
        });
        assert_eq!(app.consumed, 13);
        assert!(!app.incomplete());
        assert_eq!(budget.0.get(), 3);
    }

    #[test]
    fn inline_probe_hands_both_prefixes_to_the_selected_parser() {
        let frames = crate::legacy::tcp_exchange(8080, &[(false, b"abc"), (true, b"defg")]);
        for detect_only in [false, true] {
            let budget = Budget::new(0, 14);
            let mut flow = crate::legacy::established_tcp(8080);
            let mut raw = Box::new(Inspection::new(&budget, true, [16; 2]));
            for (dir, index) in [3, 5].into_iter().enumerate() {
                let packet = Packet::decode(101, &frames[index], false).unwrap();
                raw.sides[dir].stream.accept(&packet);
                let mut stream = budget.stream();
                stream.accept_delivery(Some(&raw), dir, &packet, true);
                assert_eq!(stream.pending_data(Some(&raw), dir), packet.payload);
                flow.streams[dir] = Some(Box::new(stream));
            }
            flow.raw = Some(raw);
            flow.session.borrowed_probe = true;
            assert_eq!(budget.0.get(), 7);
            if detect_only {
                flow.finish_probe();
                assert_eq!(budget.0.get(), 7);
                assert_eq!(flow.streams[0].as_ref().unwrap().consumed, 3);
                assert_eq!(flow.streams[1].as_ref().unwrap().consumed, 4);
            } else {
                let flow = flow.parser_input();
                assert_eq!(flow.streams[0].as_ref().unwrap().pending(), b"abc");
                assert_eq!(flow.streams[1].as_ref().unwrap().pending(), b"defg");
                assert_eq!(budget.0.get(), 14);
            }
            assert!(!flow.session.borrowed_probe);
            assert!(budget.take_failure().is_none());
            drop(flow);
            assert_eq!(budget.0.get(), 0);
        }
    }

    #[test]
    fn payload_reader_delivers_only_newly_acknowledged_bytes() {
        let packets = crate::legacy::tcp_exchange(445, &[(false, b"abcde"), (false, b"fg")]);
        let first = Packet::decode(101, &packets[3], false).unwrap();
        let next = Packet::decode(101, &packets[5], false).unwrap();
        let budget = Budget::new(0, 7);
        let mut log = History::new(&budget, 4096);
        let mut app = budget.stream();
        log.accept(&first, 0, None, 0);
        app.accept_logged(&log, 0, &first);
        app.feed_from(app.logged_source(&log, 0), Some(103), |data| {
            assert_eq!(data, b"ab");
            data.len()
        });
        assert!(app.incomplete());
        assert_eq!(app.frame_data(None, Some(&log), 0), b"cde");
        log.accept(&next, 0, None, 0);
        app.accept_logged(&log, 0, &next);
        app.feed_from(app.logged_source(&log, 0), Some(108), |data| {
            assert_eq!(data, b"cdefg");
            data.len()
        });
        assert_eq!(app.consumed, 7);
        assert!(!app.incomplete());
        assert_eq!(budget.0.get(), 7);
        assert!(budget.take_failure().is_none());
    }

    #[test]
    fn payload_reader_keeps_unread_bytes_when_the_next_segment_has_a_gap() {
        let packets = crate::legacy::tcp_exchange(445, &[(false, b"abcd"), (false, b"ef"), (false, b"gh")]);
        let first = Packet::decode(101, &packets[3], false).unwrap();
        let later = Packet::decode(101, &packets[7], false).unwrap();
        let budget = Budget::new(0, 1024);
        let mut log = History::new(&budget, 4096);
        let mut app = budget.stream();
        log.accept(&first, 0, None, 0);
        app.accept_logged(&log, 0, &first);
        app.feed_from(app.logged_source(&log, 0), Some(103), <[u8]>::len);
        assert!(app.reads_history());
        log.accept(&later, 0, None, 0);
        app.accept_logged(&log, 0, &later);
        assert!(!app.reads_history());
        drop(log);
        assert_eq!(app.pending(), b"cd");
        app.feed(Some(109), <[u8]>::len);
        assert_eq!(app.resume_gap(109), Some(2));
        assert_eq!(app.pending(), b"gh");
        assert_eq!(app.consumed, 6);
        drop(app);
        assert_eq!(budget.usage().0, 0);
    }

    #[test]
    fn inline_record_survives_ack_and_split_delivery() {
        let frames = crate::legacy::tcp_exchange(443, &[(false, b"abcde"), (false, b"fg")]);
        let first = Packet::decode(101, &frames[3], false).unwrap();
        let next = Packet::decode(101, &frames[5], false).unwrap();
        let budget = Budget::new(0, 7);
        let mut raw = Inspection::new(&budget, true, [16; 2]);
        let mut app = budget.stream();
        raw.sides[0].stream.accept(&first);
        app.accept_delivery(Some(&raw), 0, &first, true);
        app.feed_record(Some(&raw), 0, None, |_| 2);
        raw.sides[0].retire_processed(&app, 106);
        assert_eq!(raw.side(0).pending(), b"cde");
        raw.sides[0].stream.accept(&next);
        app.accept_delivery(Some(&raw), 0, &next, true);
        app.feed_record(Some(&raw), 0, None, |data| {
            assert_eq!(data, b"cdefg");
            data.len()
        });
        assert_eq!(app.consumed, 7);
        assert!(!app.incomplete());
        assert_eq!(budget.0.get(), 5);
        assert!(budget.take_failure().is_none());
    }

    #[test]
    fn parser_depth_is_applied_after_protocol_detection() {
        let mut stream = Budget::new(8, 32).stream();
        stream.parser_depth(4);
        assert_eq!(stream.depth(), 8);
        stream.parser_depth(16);
        assert_eq!(stream.depth(), 16);
        stream.parser_depth(0);
        assert_eq!(stream.depth(), 0);
        // A second parser can reinstate a finite limit after an upgrade.
        stream.parser_depth(8);
        assert_eq!(stream.depth(), 8);
    }

    #[test]
    fn deferred_inline_suffix_and_shorter_app_depth() {
        let frames = crate::legacy::tcp_exchange(443, &[(false, b"abcde"), (false, b"fg")]);
        let first = Packet::decode(101, &frames[3], false).unwrap();
        let next = Packet::decode(101, &frames[5], false).unwrap();
        let budget = Budget::new(7, 32);
        let mut raw = Inspection::new(&budget, true, [16; 2]);
        raw.sides[0].stream.accept(&first);
        let mut app = budget.stream();
        app.accept_delivery(Some(&raw), 0, &first, true);
        assert_eq!(budget.0.get(), 5);
        app.feed_delivery(Some(&raw), 0, None, |_| 2);
        assert_eq!(app.pending(), b"cde");
        assert_eq!(budget.0.get(), 8);
        let mut limited = budget.stream();
        limited.file_depth(Some(6));
        limited.accept_delivery(Some(&raw), 0, &first, true);
        limited.feed_record(Some(&raw), 0, None, |_| 2);
        raw.sides[0].stream.accept(&next);
        limited.accept_delivery(Some(&raw), 0, &next, true);
        assert!(!raw.side(0).at_depth());
        assert!(limited.at_depth());
        assert_eq!(limited.pending(), b"cde");
    }

    #[test]
    fn inline_application_borrows_and_resumes_unfinished_bytes() {
        let frames = crate::legacy::tcp_exchange(443, &[(false, b"abcde"), (false, b"fg")]);
        let first = Packet::decode(101, &frames[3], false).unwrap();
        let next = Packet::decode(101, &frames[5], false).unwrap();
        let budget = Budget::new(0, 10);
        let mut raw = Inspection::new(&budget, true, [16; 2]);
        let mut app = budget.stream();
        raw.sides[0].stream.accept(&first);
        app.accept_inline(Some(&raw), 0, &first, true);
        let source = app.inline_source(Some(&raw), 0).unwrap();
        app.feed_from(Some(source), None, |bytes| {
            assert_eq!(bytes, b"abcde");
            2
        });
        assert_eq!(app.consumed, 2);
        assert!(app.incomplete());
        assert_eq!(app.base_seq(), Some(103));
        assert_eq!(budget.0.get(), 5);
        // The other side ended raw inspection between these packets.
        app.accept_inline(Some(&raw), 0, &next, false);
        assert!(app.inline_source(Some(&raw), 0).is_none());
        assert_eq!(app.pending(), b"cdefg");
        assert_eq!(budget.0.get(), 10);
        drop(raw);
        app.feed(None, |bytes| bytes.len());
        assert!(!app.incomplete());
        assert_eq!(budget.0.get(), 0);
    }

    #[test]
    fn payload_mask_finishes_each_tls_direction_once() {
        let mut flow = crate::legacy::established_tcp(443);
        let mut raw = Inspection::new(&Budget::default(), true, [2560; 2]);
        raw.raw_group = [true; 2];
        flow.raw = Some(Box::new(raw));
        flow.skip_payload = true;
        flow.tls.get_or_insert_with(Default::default).sides[0].data = true;
        let frames = crate::legacy::tcp_exchange(443, &[(false, b"data")]);
        let packet = Packet::decode(101, &frames[3], false).unwrap();
        let size = crate::rules::Rule::parse("alert tcp any any -> any any (dsize:>0; sid:1;)").unwrap();
        let bytes = crate::rules::Rule::parse(r#"alert tcp any any -> any any (content:"data"; sid:2;)"#).unwrap();
        for reverse in [false, true] {
            let mut p = packet;
            if reverse {
                p.ports.reverse();
                std::mem::swap(&mut p.src, &mut p.dst);
            }
            payload_mask(&mut flow, reverse, &Packet { payload: &[], ..p }, false);
            assert!(!flow.raw.as_ref().unwrap().size_visible);
            payload_mask(&mut flow, reverse, &p, false);
            assert!(size.matches(&p, Some((&flow, reverse)), None));
            assert!(!bytes.matches(&p, Some((&flow, reverse)), None));
            payload_mask(&mut flow, reverse, &p, false);
            assert!(!size.matches(&p, Some((&flow, reverse)), None));
        }
    }

    #[test]
    fn normalize_overlaps_keeps_new_suffix_and_sequence_wrap() {
        let mut stream = Budget::default().stream();
        stream.push(u32::MAX - 1, b"abcd");
        stream.push(5, b"xy");
        assert_eq!(stream.normalize(0, b"ab123vu8", 0, &[]).unwrap(), b"cd123xy8");
        assert!(stream.normalize(0, b"cd123xy8", 0, &[]).is_none());
    }

    #[test]
    fn shared_reassembly_limit_follows_retained_segments() {
        let limit = 8 + storage::SEGMENT_SIZE;
        let pool = crate::memory::Pool::new(limit);
        let a = Budget::shared(0, &pool);
        let b = Budget::shared(0, &pool);
        let mut busy = a.stream();
        busy.push(0, b"abcdef");
        busy.push(8, b"ij");
        assert_eq!(a.usage(), (limit, limit));
        let mut other = b.stream();
        other.push(0, b"x");
        assert!(other.stopped);
        assert_eq!(b.usage(), (0, limit));
        busy.discard(4);
        let mut next = b.stream();
        next.push(0, b"1234");
        assert_eq!(next.pending(), b"1234");
        assert_eq!(pool.used(), limit);
        next.push(4, b"5");
        assert!(next.stopped);
        assert_eq!(pool.used(), limit - 4);
        drop(busy);
        assert_eq!(pool.used(), 0);
    }

    #[test]
    fn tail_tracking_releases_bytes_and_waits_for_gap_confirmation() {
        let budget = Budget::new(12, 65536);
        let mut stream = budget.stream();
        stream.expect(u32::MAX - 2);
        stream.advance_tail(u32::MAX - 2, b"end!");
        assert_eq!(stream.base_seq(), Some(1));
        assert_eq!(stream.retained, 0);
        stream.advance_tail(4, b"efg");
        assert!(!stream.acknowledged_gap(3));
        assert!(stream.acknowledged_gap(6));
        stream.advance_tail(1, b"bcd");
        assert_eq!(stream.base_seq(), Some(7));
        assert_eq!(stream.consumed, 10);
        assert_eq!(stream.retained, 0);
        stream.advance_tail(7, b"abc");
        assert!(stream.at_depth());
        assert_eq!(stream.consumed, 10);
    }

    #[test]
    fn retransmission_straddling_the_application_cursor() {
        let mut stream = Budget::default().stream();
        stream.push(1000, b"completeincomplete");
        assert_eq!(stream.normalize(1004, b"abcd1234", 8, &[]).unwrap(), b"abcdinco");
        assert!(stream.normalize(1004, b"abcd", 8, &[]).is_none());
    }

    #[test]
    fn compare_overlap_across_queued_and_contiguous_regions() {
        let mut stream = Budget::default().stream();
        stream.push(u32::MAX - 2, b"abcd");
        stream.push(5, b"xyz");
        assert!(!stream.conflicting_data(u32::MAX, b"cdefghxyz"));
        assert!(stream.conflicting_data(0, b"X"));
        assert!(stream.conflicting_data(3, b"ghxyX"));
        assert!(!stream.conflicting_data(1, b"efgh"));
        assert!(!stream.conflicting_data(u32::MAX - 4, b"ABab"));
    }

    #[test]
    fn partial_ack_and_wrap_advance_only_confirmed_bytes() {
        let mut side = Budget::default().stream();
        side.expect(u32::MAX - 3);
        assert_eq!(side.partial_gap(0), None);
        side.push(4, b"xyz");
        assert_eq!(side.partial_gap(u32::MAX - 4), None);
        assert_eq!(side.partial_gap(0), Some(4));
        assert_eq!(side.partial_gap(0), None);
        assert_eq!(side.partial_gap(7), None);
        assert_eq!(side.resume_gap(7), Some(4));
        assert_eq!(side.pending(), b"xyz");
        assert_eq!(side.consumed, 8);
    }

    #[test]
    fn queued_inspection_stops_at_holes_and_excludes_repeated_bytes() {
        let budget = Budget::default();
        let mut raw = Inspection::new(&budget, true, [2560; 2]);
        let side = &mut raw.sides[0];
        side.stream.push(u32::MAX - 5, b"ab");
        side.stream.push(7, b"tail");
        side.stream.push(0, b"abc");
        side.stream.push(4, b"def");
        let mut buf = Vec::new();
        let view = side.queued_view(&mut buf).unwrap();
        assert_eq!(view.data, b"deftail");
        assert_eq!((view.base, view.new), (10, 0..3));
        side.stream.push(1, b"bcXd");
        let view = side.queued_view(&mut buf).unwrap();
        assert_eq!(view.data, b"abcXdeftail");
        assert_eq!((view.base, view.new), (6, 3..4));
        side.stream.push(3, b"X");
        assert!(side.queued_view(&mut buf).is_none());
        drop(raw);
        assert_eq!(budget.0.get(), 0);
    }

    #[test]
    fn depth_includes_discarded_data_and_excludes_retransmits() {
        let mut stream = Budget::new(6, MAX_BUFFERED).stream();
        stream.push(10, b"abc");
        stream.discard(3);
        stream.push(15, b"f");
        stream.push(10, b"abcde");
        assert_eq!(stream.pending(), b"def");
        assert!(!stream.at_depth());
        stream.push(16, b"ghi");
        assert!(stream.at_depth());
        assert_eq!(stream.pending(), b"def");
    }

    #[test]
    fn reorder_wrap_retransmit_and_multiple_messages() {
        let budget = Budget::default();
        let mut stream = budget.stream();
        let mut messages = Vec::new();
        for (seq, bytes) in [(u32::MAX - 1, &[0][..]), (1, &[2, 0, 1, 3]), (1, &[2]), (u32::MAX, &[2, 1])] {
            stream.push(seq, bytes);
            stream.deliver(None, &mut false, |_| true, |_, data| { messages.push(data.to_vec()); Ok(()) }).unwrap();
        }
        assert_eq!(messages, [vec![1, 2], vec![3]]);
        assert_eq!(budget.0.get(), 0);
    }

    #[test]
    fn delivery_gap_starts_at_the_first_missing_byte() {
        let mut stream = Budget::default().stream();
        stream.expect(40);
        assert!(!stream.delivery_gap(None, 0, Some(41), None));
        stream.push(46, b"later");
        assert!(!stream.delivery_gap(None, 0, Some(40), None));
        assert!(stream.delivery_gap(None, 0, Some(41), None));
        assert_eq!(stream.consumed, 1);
        assert!(stream.pending().is_empty());
    }

    #[test]
    fn retained_frame_edge_includes_queued_segments_across_sequence_wrap() {
        let mut stream = Budget::default().stream();
        stream.push(u32::MAX - 2, b"abc");
        assert_eq!(stream.retained_end(), 3);
        stream.push(6, b"xyz");
        stream.push(2, b"de");
        assert_eq!(stream.retained_end(), 12);
        assert_eq!(stream.pending(), b"abc");
        stream.feed(None, |bytes| bytes.len());
        assert_eq!(stream.retained_end(), 12);
        assert!(stream.pending().is_empty());
    }

    #[test]
    fn incomplete_prefix_before_gap_waits_for_peer_ack() {
        let mut stream = Budget::default().stream();
        stream.push(u32::MAX - 2, b"abc");
        stream.skip_incomplete(1, 8);
        assert_eq!(stream.pending(), b"abc");
        stream.push(3, b"def");
        stream.skip_incomplete(0, 8);
        assert_eq!(stream.pending(), b"abc");
        stream.skip_incomplete(1, 8);
        assert!(stream.pending().is_empty());
        assert_eq!(stream.partial_gap(1), Some(1));
        assert!(stream.acknowledged_gap(3));
        assert!(!stream.acknowledged_data_after_gap(3));
        assert!(stream.acknowledged_data_after_gap(4));
    }

    #[test]
    fn raw_progress_can_stop_inside_a_confirmed_gap() {
        let mut stream = Budget::default().stream();
        stream.push(u32::MAX - 5, b"abc");
        stream.push(4, b"def");
        assert!(!stream.advance_gap(u32::MAX - 2));
        assert!(stream.advance_gap(1));
        assert_eq!(stream.base_seq(), Some(1));
        assert_eq!(stream.consumed, 7);
        assert!(stream.pending().is_empty());
        assert!(!stream.advance_gap(0));
        assert_eq!(stream.resume_gap(3), None);
        assert_eq!(stream.queued_end(), Some(7));
        assert!(stream.advance_gap(6));
        assert_eq!(stream.consumed, 10);
        assert_eq!(stream.pending(), b"def");
        assert_eq!(stream.available(Some(6)), 2);
        assert!(!stream.advance_gap(20));
    }

    #[test]
    fn partial_gap_can_drain_to_last_observed_byte() {
        let mut stream = Budget::default().stream();
        stream.push(u32::MAX - 4, b"a");
        stream.push(3, b"ef");
        stream.push(1, b"bc");
        stream.feed(None, |data| data.len());
        assert_eq!(stream.partial_gap(u32::MAX), Some(3));
        let end = stream.queued_end().unwrap();
        assert_eq!(end, 5);
        assert_eq!(stream.resume_gap(end), Some(2));
        assert_eq!(stream.pending(), b"bcef");
        assert_eq!(stream.queued_end(), None);
    }

    #[test]
    fn acknowledged_gap_resumes_framed_delivery() {
        let mut side = Budget::default().stream();
        side.push(1, b"\0\x01a");
        side.push(7, b"\0\x01b");
        let mut seen = Vec::new();
        for ack in [4, 6, 10] {
            side.deliver(Some(ack), &mut false, |_| true, |_, bytes| { seen.extend_from_slice(bytes); Ok(()) }).unwrap();
            assert_eq!(seen.len(), if ack == 10 { 2 } else { 1 });
        }
        assert_eq!(seen, b"ab");
        assert_eq!(side.retained, 0);
    }

    #[test]
    fn partial_frame_is_abandoned_once_after_a_confirmed_hole() {
        let mut side = Budget::default().stream();
        let mut resync = false;
        let mut seen = Vec::new();
        side.push(10, b"\0\x01a\0\x05x");
        side.push(20, b"zzz");
        let probe = |data: &[u8]| data.starts_with(&[0]);
        let mut consume = |offset, data: &[u8]| { seen.push((offset, data.to_vec())); Ok(()) };
        assert_eq!(side.deliver(Some(23), &mut resync, probe, &mut consume).unwrap(), 1);
        assert!(resync);
        side.push(23, b"\0\x01b");
        assert_eq!(side.deliver(Some(26), &mut resync, probe, &mut consume).unwrap(), 0);
        assert!(!resync);
        assert_eq!(seen, [(2, b"a".to_vec()), (15, b"b".to_vec())]);
        assert_eq!(side.retained, 0);
    }

    #[test]
    fn inline_release_uses_ack_for_gaps_only() {
        let mut stream = Budget::default().stream();
        stream.push(u32::MAX - 2, b"ab");
        stream.push(3, b"cd");
        stream.push(5, b"ef");
        stream.push(10, b"gh");
        assert_eq!(stream.inline_edge(None), None);
        assert_eq!(stream.inline_edge(Some(u32::MAX)), None);
        assert_eq!(stream.inline_edge(Some(0)), Some(7));
        assert_eq!(stream.inline_edge(Some(7)), Some(7));
        assert_eq!(stream.inline_edge(Some(8)), Some(12));
        stream.feed(None, |b| b.len());
        assert_eq!(stream.resume_gap(7), Some(4));
        assert_eq!(stream.pending(), b"cdef");
        assert_eq!(stream.inline_edge(Some(7)), None);
    }

    #[test]
    fn gap_length_only_after_contiguous_bytes_are_consumed() {
        let mut side = Budget::default().stream();
        side.push(u32::MAX - 2, b"ab");
        side.push(3, b"cd");
        assert_eq!(side.resume_gap(5), None);
        side.feed(Some(5), |bytes| bytes.len());
        assert_eq!(side.resume_gap(2), None);
        assert_eq!(side.resume_gap(5), Some(4));
        assert_eq!(side.pending(), b"cd");
        assert_eq!(side.consumed, 6);
        assert_eq!(side.resume_gap(5), None);
    }

    #[test]
    fn partial_ack_waits_for_complete_frame() {
        let mut stream = Budget::default().stream();
        stream.push(11, &[0, 2, 1, 2]);
        stream.deliver(Some(14), &mut false, |_| true, |_, _| panic!()).unwrap();
        let mut received = Vec::new();
        stream.deliver(Some(15), &mut false, |_| true, |_, data| { received.extend_from_slice(data); Ok(()) }).unwrap();
        assert_eq!(received, [1, 2]);
    }

    #[test]
    fn eof_releases_pending_data() {
        let budget = Budget::default();
        let mut stream = budget.stream();
        stream.push(0, &[0, 4, 1]);
        stream.push(5, &[3]);
        assert_eq!(budget.0.get(), 4 + storage::SEGMENT_SIZE);
        drop(stream);
        assert_eq!(budget.0.get(), 0);
    }
}

#[cfg(test)]
pub(crate) mod inline_tests;

#[cfg(test)]
mod overlap;

#[cfg(test)]
mod reassembly_tests;

#[cfg(test)]
mod utility;
