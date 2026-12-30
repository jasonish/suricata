//! Track TLS frame boundaries independently of handshake reassembly.
//! A passive ACK can parse records for the opposite direction. Hold them
//! for the next packet in their own direction or the final flow flush.
use super::{word, Flow, Selection, Sink, Stats};
use crate::frames::record::{Record, MAX_PENDING};
use crate::frames::Event;
use crate::stream::frame::{PREVIEW, WINDOW};
use std::io;

pub const TYPES: &[&str] = &["stream", "pdu", "hdr", "data", "alert", "heartbeat", "ssl2.hdr", "ssl2.pdu"];

#[derive(Default)]
pub(super) struct Frames {
    inline: bool,
    left: u64,
    selective: bool,
    stream: bool,
    pub(super) observe_stream: bool,
    inspect_stream: bool,
    updated: bool,
    next_update: bool,
    held: bool,
    unpinned: bool,
    pub(super) depth: bool,
    deferred: bool,
    next: u64,
    pending: Vec<Record>,
    retained: usize,
    preview: Vec<u8>,
    // Stream offsets stay relative to TCP even after STARTTLS.
    origin: u64,
    end: u64,
    // The handshake parser can return zero after delivering several
    // record headers. Keep its cursor separate from the next TLS header.
    consumed: u64,
    progress: u64,
    record: u64,
    closed: bool,
    abandoned: bool,
    failed: bool,
    retained_end: u64,
    discarded: Option<u64>,
    logged: bool,
    missing_from: Option<u64>,
}

impl Frames {
    pub fn new(log: bool, rules: Selection<'_>, origin: u64, inline: bool) -> Self {
        let inspect_stream = rules.tls_frames().any(|r| r.tls_frame == Some("stream"));
        Self { origin, inline, selective: !log, stream: log || inspect_stream, inspect_stream,
            observe_stream: inspect_stream, ..Self::default() }
    }

    pub(super) fn payload_progress(&self) -> (u64, Option<u64>) {
        // The TLS parser has consumed the header even if it needs
        // the complete handshake body before decoding the message.
        let header = self.end.min(self.record + 5);
        let progress = self.origin + self.progress.max(self.consumed).max(header);
        let oldest = if self.stream { Some(self.origin) } else {
            self.pending.iter().find(|r| r.offset + r.length > progress).map(|r| r.offset)
        };
        (progress, oldest)
    }

    // A reset can leave unacknowledged bytes available for the final
    // detection pass after the logger has lost its stream view. Keep the
    // match data separate from the missing-byte label.
    pub fn reset_tail(&mut self) { self.missing_from = Some(self.origin + self.end); }

    pub(super) fn pending_stream(&self) -> bool {
        // A depth event retires storage. A closing wire packet can
        // no longer finish the open frame. Only worker EOF can do so.
        self.stream && (!self.closed || self.depth) && !self.failed && self.end != 0
    }

    pub(super) fn oldest_frame(&self) -> Option<u64> {
        if self.closed || self.failed || self.unpinned { return None }
        self.payload_progress().1
    }

    pub(super) fn deferred_edge(&self) -> Option<u64> {
        ((self.deferred || self.held) && !self.unpinned && self.pending_stream()).then_some(self.left.max(self.origin))
    }

    // A passive ACK that parses peer data requests another delivery
    // on the sender's next packet. A flow drop clears both current
    // update flags but leaves that request. Until delivery the frames
    // still pin their previous left edge in the TCP buffer.
    pub(super) fn passive_update(&mut self, flow: &Flow, dir: usize, peer: bool) -> bool {
        let queued = std::mem::replace(&mut self.next_update, peer);
        self.held = flow.passive_drop && !queued && !self.closed;
        // The worker prunes frames after a reset only on an actual
        // application update. A rejected packet can reach the logger
        // without releasing any of the closed side's TCP descriptors.
        if !self.held && (queued || self.updated) && flow.session.previous == Some("closed") &&
                flow.session.received_reset(dir) {
            self.unpinned = true;
        }
        !self.held
    }

    pub(super) fn pending_update(&self) -> bool { self.updated && !self.deferred }

    // The depth event requests an update in the packet direction.
    // This supersedes the update requested by the passive ACK on
    // the same packet. The peer's records remain pending until its
    // next application update, a depth event of its own, or EOF.
    pub(super) fn depth_update(frames: &mut [Self; 2], dir: usize, pending: bool) {
        if frames[dir].depth { return }
        frames[dir].depth = true;
        frames[dir].updated = true;
        frames[dir].deferred = false;
        if !frames[dir].inline && !pending && frames[1 - dir].updated {
            frames[1 - dir].deferred = true;
        }
    }

    pub fn close(&mut self) { self.closed = true; }

    pub(super) fn retain_edge(&mut self, right: u64) {
        self.retained_end = self.retained_end.max(right);
    }

    // Capped EVE previews can span a hole. Record the acknowledged
    // runs before releasing TCP reassembly, never feeding the marker
    // or the later bytes to the TLS parser.
    pub(super) fn gap(&mut self, stream: &crate::stream::Stream, ack: Option<u32>) {
        self.retain_edge(stream.retained_end());
        if self.selective || self.logged || self.inspect_stream || self.end == 0 { return }
        let Some((seq, ack)) = stream.base_seq().zip(ack) else { return };
        let edge = stream.consumed.saturating_add_signed(i64::from(ack.wrapping_sub(seq) as i32));
        let mut cursor = self.origin + self.preview.len() as u64;
        for (start, data) in stream.frame_runs() {
            if start >= edge || self.preview.len() == PREVIEW { break }
            let end = edge.min(start + data.len() as u64);
            if end <= cursor { continue }
            if start > cursor {
                self.preview.extend_from_slice(format!("[{} bytes missing]", start - cursor).as_bytes());
                self.preview.truncate(PREVIEW);
                cursor = start;
            }
            let n = (end - cursor).min((PREVIEW - self.preview.len()) as u64) as usize;
            let offset = (cursor - start) as usize;
            self.preview.extend_from_slice(&data[offset..offset + n]);
            cursor = end;
        }
    }

    pub(super) fn disable(&mut self, discarded: Option<u64>) {
        self.failed = true;
        self.discarded = discarded;
    }

    pub fn fail(&mut self) {
        if self.inline { self.failed = true; }
        else { self.abandon(); }
    }

    pub fn abandon(&mut self) {
        *self = Self { abandoned: true, ..Self::default() };
    }

    fn push(&mut self, kind: &'static str, offset: u64, length: usize, rules: Selection<'_>) {
        let inspect = rules.tls_frames().any(|r| r.tls_frame == Some(kind));
        if self.selective && !inspect { return }
        let stream = !self.selective || self.stream;
        if self.pending.len() + usize::from(stream) >= MAX_PENDING { return }
        self.next += 1;
        let id = self.next + u64::from(stream);
        self.pending.push(Record::new(id, kind, self.origin + offset, length as u64, inspect));
    }

    pub fn records(&mut self, data: &[u8], consumed: usize, rules: Selection<'_>) {
        if self.abandoned { return }
        let base = self.consumed;
        self.consumed += consumed as u64;
        let received = base + data.len() as u64;
        let before = self.end;
        // A partial handshake body is redelivered with the header. Open
        // each frame once and suppress updates until that body is ready.
        while self.record >= base && self.record < received {
            let start = self.record;
            let input = &data[(start - base) as usize..];
            let seen = self.end.saturating_sub(start) as usize;
            if input.len() <= seen { break }
            if let Some((head, n)) = (input.len() >= 2).then(|| super::ssl2_record(input)).flatten() {
                let len = head + n;
                if len < head + 1 || input.len() < len { break }
                self.push("ssl2.hdr", start, head + 1, rules);
                self.push("ssl2.pdu", start, len, rules);
                self.record += len as u64;
                self.end = self.record;
                continue
            }
            if !matches!(input[0], 20..=24) { break }
            if seen == 0 { self.push("hdr", start, 5, rules); }
            if input.len() < 5 {
                self.end = received;
                break
            }
            if input[1] != 3 { break }
            let body = usize::from(word(&input[3..]));
            let len = body + 5;
            if seen < 5 {
                self.push("pdu", start + seen as u64, len - seen, rules);
            }
            if input[0] != 23 && input.len() < len {
                if seen < 5 { self.end = received; }
                break
            }
            // Application data is streamed. Each new part starts a
            // data frame carrying the original declared body length.
            let part = if input[0] == 23 { 5.max(seen) } else { 5 };
            if part < len && input.len() > part {
                let offset = start + part as u64;
                self.push("data", offset, body, rules);
                match input[0] {
                    21 => self.push("alert", offset, body, rules),
                    24 => self.push("heartbeat", offset, body, rules),
                    _ => {}
                }
            }
            self.end = received.min(start + len as u64);
            // Application data advances on each delivery, even if
            // the record cursor still points at a buffered header.
            self.progress = self.end;
            if input.len() < len { break }
            self.record = self.end;
        }
        if self.end <= before { return }
        self.updated = true;
        self.deferred = false;
        let first = before.saturating_sub(base) as usize;
        let new = &data[first..(self.end - base) as usize];
        if !self.selective && !self.inspect_stream && !self.logged {
            self.preview.extend_from_slice(&new[..new.len().min(PREVIEW - self.preview.len())]);
        }
        for report in &mut self.pending {
            report.append(self.origin + base, &data[..(self.end - base) as usize], &mut self.retained);
        }
    }

    pub fn flush(&mut self, flow: &mut Flow, reverse: bool, number: Option<u64>, rules: Selection<'_>,
                 counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
        if self.abandoned { return Ok(()) }
        let dir = usize::from(reverse);
        let retired = self.discarded.is_some() || flow.progress[dir].at_depth();
        let peer_reset = !self.inline && !retired && number.is_some() &&
            flow.session.previous == Some("closed") && flow.session.received_reset(dir);
        if peer_reset {
            // A FIN can still leave a partial record for EOF. On a
            // passive drop the queued update releases complete frames
            // now, even if there are bytes outstanding beyond them.
            let tail = !flow.passive_drop && flow.streams[dir].as_ref().is_some_and(|s| !s.pending().is_empty());
            if flow.flags[dir] & 1 != 0 && !self.inspect_stream && (!self.updated || tail) {
                return Ok(())
            }
            self.logged = true;
            self.preview.clear();
        }
        let complete = number.is_none() || self.closed && !retired;
        if self.deferred && !complete && !peer_reset { return Ok(()) }
        if let Some(stream) = flow.streams[dir].as_ref().filter(|_| complete) {
            if stream.at_depth() {
                // Reassembly has discarded the partial region at the
                // depth limit before the final frame logger runs.
                self.left = (stream.consumed + stream.pending().len() as u64).max(self.origin + self.end);
            } else if self.consumed + stream.pending().len() as u64 > self.end && !self.failed {
                // A split handshake still waiting for its declared
                // length has no further parser callback at EOF.
                let tail = stream.pending();
                let start = self.end.saturating_sub(self.consumed) as usize;
                if !self.selective && !self.inspect_stream && !self.logged {
                    self.preview.extend_from_slice(&tail[start..tail.len().min(start + PREVIEW - self.preview.len())]);
                }
                for report in &mut self.pending {
                    report.append(self.origin + self.consumed, tail, &mut self.retained);
                }
            }
        }
        let end = self.origin + self.end;
        // A partial handshake can have a header and a declared
        // length without advancing the parser past the record.
        let progress = self.origin + self.progress.max(self.consumed);
        let ready = |report: &Record| report.ready(progress, complete || self.failed);
        let updated = std::mem::take(&mut self.updated) || complete || peer_reset;
        let right = flow.streams[dir].as_ref().map_or(end, |s| {
            (s.consumed + s.pending().len() as u64).max(end)
        });
        let record_end = right.max(self.retained_end);
        let mut preview = None;
        let discarded = self.discarded.is_some() || retired && complete;
        if discarded && self.inspect_stream {
            // The last wire update already inspected the retained
            // window. Only an unlogged open frame remains at EOF.
            self.inspect_stream = false;
            if let Some(frame) = flow.streams[dir].as_mut().and_then(|s| s.take_frame()) {
                self.logged = !frame.log;
            }
        }
        if self.inspect_stream {
            if updated {
                let end = if self.failed { number.map(crate::frames::End::ParserError) }
                    else if peer_reset { Some(crate::frames::End::Partial) }
                    else { complete.then_some(crate::frames::End::Timeout) };
                preview = crate::frames::inspect_stream_end(flow, dir, "tls", end, rules.ranked_tls_frames());
            } else if let Some(stream) = &mut flow.streams[dir] {
                stream.slide_frame(flow.progress[1 - dir].last_ack());
            }
        } else if self.stream && self.end > 0 && !self.logged && (progress - self.origin >= WINDOW || complete || self.failed) {
            self.logged = true;
            // After pruning at depth the open frame has no stored
            // bytes or final length. EVE reports the unsigned distance
            // from the stream origin to the now empty buffer.
            let length = if discarded { self.discarded.unwrap_or(0).wrapping_sub(self.origin) }
                else { right - self.origin };
            let mut stream = Record::new(1, "stream", self.origin, length, false);
            if !discarded {
                stream.bytes = std::mem::take(&mut self.preview);
                stream.complete = complete && !self.failed;
            }
            self.pending.insert(0, stream);
        }
        // Alert priority precedes frame order for records in one delivery.
        let mut batch = crate::rules::FrameBatch::new(flow, reverse);
        for (index, rule) in rules.ranked_tls_frames() {
            if let Some(view) = preview.as_ref().filter(|v| v.matches.binary_search(&index).is_ok()) {
                if rule.frame_alert(flow, reverse, counts) {
                    output.application_frame(Event { flow, protocol: "tls", number, reverse,
                        frame: view.frame(), rule: Some(rule) })?;
                }
            }
            if !updated || discarded || rule.tls_frame == Some("stream") { continue }
            for report in &self.pending {
                if rule.tls_frame != Some(report.kind) { continue }
                let Some(start) = report.window(self.inline) else { continue };
                if !batch.allows(rule, report.id, &report.bytes[start..]) ||
                        !rule.matches_frame_window(flow, reverse, &report.bytes[start..], start) { continue }
                if !rule.frame_alert(flow, reverse, counts) { continue }
                let mut marked = Vec::new();
                let frame = report.view(self.left, record_end, self.missing_from, &mut marked);
                output.application_frame(Event { flow, protocol: "tls", number, reverse, frame, rule: Some(rule) })?;
            }
        }
        if !self.selective {
            if let Some(view) = preview.filter(|v| v.log) {
                output.application_frame(Event { flow, protocol: "tls", number, reverse,
                    frame: view.frame(), rule: None })?;
            }
            for report in self.pending.iter().filter(|r| ready(r)) {
                let mut marked = Vec::new();
                let frame = report.view(self.left, record_end, self.missing_from, &mut marked);
                let mut preview = Vec::new();
                let frame = if report.kind == "stream" && self.missing_from.is_none() && !flow.gap[dir] {
                    frame.acknowledged(flow, usize::from(reverse), &mut preview)
                } else { frame };
                output.application_frame(Event { flow, protocol: "tls", number, reverse, frame, rule: None })?;
            }
        }
        self.pending.retain_mut(|report| !complete && !self.failed && !peer_reset && report.keep(progress, self.inline, updated));
        crate::frames::record::slide(flow, dir, progress, &mut self.left);
        self.retained = self.pending.iter().map(|report| report.bytes.len()).sum();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn depth_overrides_only_the_current_packets_ack_update() {
        let record = [23, 3, 3, 0, 1, 1];
        for queued in [false, true] {
            let mut sides = std::array::from_fn(|_| Frames::new(true, Default::default(), 0, false));
            sides[1].records(&record, record.len(), Default::default());
            Frames::depth_update(&mut sides, 0, queued);
            assert!(sides[0].pending_update());
            assert_eq!(sides[1].pending_update(), queued);
            assert_eq!(sides[1].deferred_edge(), (!queued).then_some(0));
            sides[1].records(&record, record.len(), Default::default());
            assert!(sides[1].pending_update());
            assert_eq!(sides[1].deferred_edge(), None);
            assert_eq!(sides[1].oldest_frame(), Some(0));
            sides[1].close();
            assert_eq!(sides[1].oldest_frame(), None);
        }
    }

    #[test]
    fn partial_handshake_reuses_the_header_and_its_wire_offset() {
        let mut side = Frames::new(true, Default::default(), 31, false);
        let bytes = [22, 3, 3, 0, 4, 1, 2, 3, 4];
        side.records(&bytes[..6], 0, Default::default());
        assert_eq!(side.pending.len(), 2);
        assert!(side.pending[0].complete);
        assert!(!side.pending[1].complete);
        side.updated = false;
        for len in [6, 7, 8] { side.records(&bytes[..len], 0, Default::default()); }
        assert!(!side.updated);
        side.records(&bytes, bytes.len(), Default::default());
        assert_eq!(side.pending.len(), 3);
        assert_eq!(side.pending[1].bytes, bytes);
        assert_eq!(side.pending[2].offset, 36);
        assert_eq!(side.pending[2].bytes, [1, 2, 3, 4]);
        assert_eq!(side.preview, bytes);
    }

    #[test]
    fn continuation_frames_keep_the_original_body_length() {
        let mut side = Frames::default();
        let bytes = [23, 3, 3, 0, 4, 1, 2, 3, 4];
        side.records(&bytes[..6], 0, Default::default());
        side.records(&bytes[..6], 0, Default::default());
        side.records(&bytes, bytes.len(), Default::default());
        assert_eq!(side.pending.len(), 4);
        assert_eq!(side.pending[2].bytes, [1, 2, 3, 4]);
        let part = &side.pending[3];
        assert_eq!((part.offset, part.length, part.complete), (6, 4, false));
        assert_eq!(part.bytes, [2, 3, 4]);
        side.records(&[23, 3, 3, 0, 1, 7], 6, Default::default());
        assert!(side.pending[3].complete);
        assert_eq!(side.pending[3].bytes, [2, 3, 4, 23]);
        assert_eq!(side.pending[4].offset, 9);
    }

    #[test]
    fn receipt_and_passive_inspection_have_separate_edges() {
        let mut side = Frames::default();
        side.records(&[23, 3, 3, 0, 4, 1, 2], 0, Default::default());
        let frame = &mut side.pending[2];
        frame.inspect = true;
        assert_eq!(frame.window(false), None);
        assert_eq!(frame.window(true), Some(0));
        let mut marked = Vec::new();
        let view = frame.view(6, 9, None, &mut marked);
        assert!(view.complete);
        assert_eq!(view.bytes, b"[4 bytes missing]");
        assert_eq!(frame.bytes, [1, 2]);
        side.abandon();
        side.records(&[23, 3, 3, 0, 1, 7], 6, Default::default());
        assert!(side.pending.is_empty());
        assert_eq!(side.retained, 0);
    }

    #[test]
    fn frames_keep_wire_offsets_and_number_only_allocated_slots() {
        let mut side = Frames::default();
        side.records(&[22, 3, 3, 0, 2, 0, 1, 21, 3, 3, 0, 1, 2], 13, Default::default());
        assert_eq!(side.pending.len(), 7);
        assert_eq!(side.pending[1].id, 3);
        assert_eq!(side.pending[4].offset, 7);
        assert_eq!(side.pending[6].kind, "alert");
        assert_eq!(side.pending[6].bytes, [2]);
        for _ in 0..1024 { side.records(&[23, 3, 3, 0, 1, 1], 6, Default::default()); }
        assert_eq!(side.pending.len(), 258);
        assert_eq!(side.pending.last().unwrap().id, 259);
        side.pending.clear();
        side.records(&[23, 3, 3, 0, 1, 1], 6, Default::default());
        assert_eq!(side.pending[0].id, 260);
        assert_eq!(side.preview.len(), PREVIEW);
    }
}
