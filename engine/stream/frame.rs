//! Keep the inspected prefix of a TCP application stream until frame delivery.
//! Transfer the charge for each consumed byte from the reassembly queue to
//! the frame. Neither inspection nor logging needs a second TCP reassembler.
use super::{Retained, Stream};
use crate::{driver::Replay, rules::Rule};
use std::rc::Rc;

pub(crate) const WINDOW: u64 = 2500;
pub(crate) const PREVIEW: usize = 4095;

pub(crate) struct Capture {
    pub protocol: &'static str,
    pub log: bool,
    pub inspect: bool,
    pub inline: bool,
    updated: bool,
    offered: u64,
    pub progress: u64,
    pub left: u64,
    // A parser can inspect bytes while still retaining the current
    // record. Track the EVE window separately from released storage.
    pub preview_left: u64,
    // An application can ask raw inspection to keep an earlier edge.
    pub preview_limit: u64,
    pub data: Vec<u8>,
    pub prefix: Option<Vec<u8>>,
    pub base: u64,
    pub length: u64,
    // Inspection stops at the first hole. The logged preview can also
    // include later data with byte counts inserted for missing ranges.
    pub contiguous: u64,
    // Missing range and byte position of its marker. Only ranges
    // within the preview need metadata.
    gaps: Vec<(u64, u64, usize)>,
    limit: usize,
    budget: usize,
    retained: Rc<Retained>,
}

// Stream::discard hands the frame its existing reassembly charge.
// File and packet reservations use a separate fixed allocation counter.
impl Drop for Capture {
    fn drop(&mut self) {
        self.retained.release(self.data.len() + self.prefix.as_ref().map_or(0, Vec::len));
    }
}

impl Capture {
    // Parsers without named frame types have no child reports to
    // interleave. Their stream can be delivered by the packet driver.
    pub(crate) fn implicit(&self) -> bool {
        matches!(self.protocol, "modbus" | "dnp3" | "pgsql" | "rdp" | "ftp" | "ftp-data" | "pop3" | "template")
    }

    pub(crate) fn resumes(&self) -> bool {
        matches!(self.protocol, "nfs" | "dnp3" | "pop3" | "smb") ||
            self.protocol == "http" && self.base != 0
    }

    pub(super) fn offer(&mut self, end: u64) {
        if self.implicit() && end > self.offered {
            self.updated = true;
            self.offered = end;
        }
    }

    pub(crate) fn slide(&mut self, ack: u64) {
        let left = self.length.saturating_sub(WINDOW).min(ack).min(self.preview_limit);
        if left <= self.left { return }
        if self.contiguous != self.length {
            if self.resumes() { self.slide_blocks(left); }
            return
        }
        let discard = (left - self.left).min(self.data.len() as u64) as usize;
        // Move the charge for a pinned preview along with the bytes.
        // Keep no more than the logger can render.
        let kept = self.prefix.as_mut().map_or(0, |prefix| {
            let n = discard.min(PREVIEW - prefix.len());
            prefix.extend_from_slice(&self.data[..n]);
            n
        });
        self.data.drain(..discard);
        self.left += discard as u64;
        self.retained.release(discard - kept);
    }

    // Parsers can resume on the other side of a hole. Store only
    // actual bytes in the inspection window and keep stream coordinates
    // separately. A textual gap marker belongs solely in the EVE preview.
    pub(crate) fn blocks(&self) -> impl Iterator<Item = (u64, &[u8])> {
        let mut start = 0;
        let mut offset = self.left;
        self.gaps.iter().copied().chain(std::iter::once((self.length, self.length, self.data.len())))
            .map(move |(_, after, index)| {
                let block = (offset, &self.data[start..index]);
                start = index;
                offset = after;
                block
            })
    }

    pub(crate) fn contiguous_end(&self, left: u64, end: u64) -> u64 {
        if !self.resumes() { return self.contiguous.max(left) }
        self.gaps.iter().find(|(_, next, _)| *next > left)
            .map_or(end, |(before, _, _)| (*before).max(left))
    }

    fn slide_blocks(&mut self, left: u64) {
        let discard = self.blocks().map(|(pos, block)| {
            left.saturating_sub(pos).min(block.len() as u64) as usize
        }).sum::<usize>();
        self.gaps.retain_mut(|(before, after, index)| {
            if *after <= left { return false }
            *before = (*before).max(left);
            *index -= discard;
            true
        });
        self.contiguous = self.gaps.first().map_or(self.length, |g| g.0);
        self.data.drain(..discard);
        self.left = left;
        self.retained.release(discard);
    }

    // An ACK inside a hole (including its right edge) cannot
    // expose that hole's marker until actual data follows it.
    pub(crate) fn visible(&self, ack: u64) -> (u64, u64) {
        for &(before, after, index) in &self.gaps {
            if ack <= after {
                let edge = ack.min(before);
                return ((index as u64).saturating_sub(before - edge), edge)
            }
        }
        ((self.data.len() as u64).saturating_sub(self.length.saturating_sub(ack)), ack)
    }

    // A logging-only cursor can read the inline stream without
    // retaining its whole record. Unlike discard(), the source keeps
    // the original reassembly charge for normalization.
    pub(super) fn append_borrowed(&mut self, offset: u64, bytes: &[u8]) {
        debug_assert!(!self.inspect);
        let n = bytes.len().min(self.limit - self.data.len());
        if self.retained.reserve(n, self.budget) {
            let kept = self.append(offset, bytes);
            self.retained.release(n - kept);
        } else {
            self.retained.failure.set(Some(super::Failure::Memory));
            self.limit = self.data.len();
            self.append(offset, bytes);
        }
    }

    pub(super) fn append(&mut self, offset: u64, bytes: &[u8]) -> usize {
        self.updated |= !bytes.is_empty();
        let start = self.data.len();
        if self.protocol == "imap" && self.length == 0 { self.base = offset; }
        let offset = offset.saturating_sub(self.base);
        if offset == self.contiguous && offset == self.length {
            self.contiguous += bytes.len() as u64;
        }
        if offset != self.length {
            let gap = offset.saturating_sub(self.length);
            if gap > 0 && self.resumes() {
                if self.gaps.len() < 256 {
                    self.gaps.push((self.length, offset, start));
                } else {
                    // Never join input across a hole we cannot track.
                    self.limit = start;
                }
            } else if gap > 0 && start < self.limit {
                if start < PREVIEW && self.gaps.len() < 256 {
                    self.gaps.push((self.length, offset, start));
                }
                let marker = format!("[{gap} bytes missing]");
                let n = marker.len().min(self.limit - start);
                if self.retained.reserve(n, self.budget) {
                    self.data.extend_from_slice(&marker.as_bytes()[..n]);
                }
            }
        }
        self.length = offset + bytes.len() as u64;
        let kept = bytes.len().min(self.limit - self.data.len());
        self.data.extend_from_slice(&bytes[..kept]);
        kept
    }
}

impl Stream {
    pub(crate) fn observe(&mut self, protocol: &'static str, replay: &Replay, rules: &[Rule]) {
        if self.consumed == 0 { self.observe_from_here(protocol, replay, rules); }
    }

    pub(crate) fn observe_from_here(&mut self, protocol: &'static str, replay: &Replay, rules: &[Rule]) {
        if self.capture.is_some() { return }
        let log = replay.log_frames;
        if !log && !self.budget.stream_frames.get() { return }
        let inspect = rules.iter().any(|r| r.stream_frame() == Some(protocol) || log &&
            (r.inspects_frame(protocol, "stream") || protocol == "http2" && r.inspects_frame("doh2", "stream")));
        if !log && !inspect { return }
        let limit = if inspect { self.limit } else { 4096 };
        self.capture = Some(Box::new(Capture { protocol, log, inspect, inline: replay.inline, updated: false, offered: 0,
            progress: 0, left: 0, preview_left: 0, preview_limit: u64::MAX, limit, budget: self.limit, base: self.consumed, length: 0,
            data: Vec::new(), prefix: None, contiguous: 0, gaps: Vec::new(), retained: Rc::clone(&self.budget) }));
    }

    // Detection can open the stream after the peer response, with
    // no byte at the SYN sequence. Keep parser and TCP coordinates
    // aligned without making a stream frame for the missing request.
    pub(crate) fn skip_initial_gap(&mut self, start: u32) {
        debug_assert_eq!(self.consumed, 0);
        self.consumed = u64::from(start);
        if let Some(capture) = &mut self.capture { capture.base = self.consumed; }
    }

    pub(crate) fn keep_frame_prefix(&mut self) {
        if let Some(c) = self.capture.as_mut().filter(|c| c.inspect && c.left == 0) {
            c.prefix.get_or_insert_with(Vec::new);
        }
    }

    pub(crate) fn pending_preview(&self) -> bool {
        // Logging the prefix of a long frame does not close it. A
        // directional EOF still needs to release that parser cursor.
        self.capture.as_ref().is_some_and(|c| c.length != 0)
    }

    pub(crate) fn frame_enabled(&self) -> bool { self.capture.is_some() }

    pub(crate) fn preview(&self, closed: bool) -> Option<crate::frames::Frame<'_>> {
        let c = self.capture.as_ref()?;
        if !c.log || c.inspect || c.length == 0 || (!closed && c.length < 2500) { return None }
        Some(crate::frames::Frame { kind: "stream", id: 1, offset: c.base,
            length: c.length + self.pending().len() as u64,
            bytes: &c.data, complete: closed && c.contiguous == c.length, tx: None })
    }

    pub(crate) fn preview_logged(&mut self) {
        if let Some(c) = &mut self.capture { c.log = false; }
    }

    // ACK-only packets skip inline frame matching, but they still move
    // the left edge used for the next logged preview.
    pub(crate) fn slide_frame(&mut self, ack: Option<u32>) {
        let Some((seq, ack)) = self.base_seq().zip(ack) else { return };
        if let Some(c) = self.capture.as_mut().filter(|c| c.inspect) {
            c.slide(c.length.saturating_add_signed(i64::from(ack.wrapping_sub(seq) as i32)));
        }
    }

    // Both consumers must have released the prefix before the
    // current packet. A MIME boundary can raise the depth again.
    pub(crate) fn limit_preview(&mut self, edge: usize) {
        if let Some(c) = self.capture.as_mut() {
            c.preview_limit = if edge == usize::MAX { u64::MAX } else { c.preview_left.min(edge as u64) };
        }
    }

    // A partially delivered file can advance the frame retention
    // window even while the parser holds its original record buffer.
    pub(crate) fn slide_preview(&mut self, ack: Option<u32>, consumed: u64) {
        let Some((seq, ack)) = self.base_seq().zip(ack) else { return };
        if let Some(c) = self.capture.as_mut() {
            let edge = c.length.saturating_add_signed(i64::from(ack.wrapping_sub(seq) as i32));
            c.preview_left = c.preview_left.max(consumed.saturating_sub(WINDOW).min(edge));
            c.slide(edge);
        }
    }

    pub(crate) fn implicit_frame(&mut self) -> Option<(&'static str, bool)> {
        let c = self.capture.as_mut().filter(|c| c.implicit())?;
        Some((c.protocol, std::mem::take(&mut c.updated)))
    }

    pub(crate) fn take_inspection(&mut self) -> Option<Box<Capture>> {
        // These parsers deliver the stream preview alongside message
        // frames even with no stream signatures enabled.
        self.capture.take_if(|c| c.inspect || c.implicit() || matches!(c.protocol, "mqtt" | "ssh" | "imap" | "http" |
            "sip" | "dns" | "llmnr" | "websocket" | "enip" | "telnet" | "dcerpc" | "krb5" | "nfs" | "smb"))
    }

    pub(crate) fn restore_frame(&mut self, frame: Box<Capture>) {
        self.capture = Some(frame);
    }

    pub(crate) fn take_frame(&mut self) -> Option<Box<Capture>> { self.capture.take() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stream::Budget;

    #[test]
    fn file_reassembly_keeps_disjoint_blocks_and_releases_only_real_bytes() {
        let budget = Budget::new(0, 16384);
        let mut stream = budget.stream();
        stream.capture = Some(Box::new(Capture {
            protocol: "nfs", log: true, inspect: true, inline: true, updated: false, offered: 0, progress: 0,
            left: 0, preview_left: 0, preview_limit: u64::MAX, data: Vec::new(), prefix: None, base: 0, length: 0, contiguous: 0, gaps: Vec::new(),
            limit: stream.limit, budget: stream.limit, retained: Rc::clone(&stream.budget),
        }));
        for (pos, data) in [(0, &b"abc"[..]), (7, b"def"), (20, b"ghij")] {
            stream.consumed = pos;
            stream.bytes.append(data);
            stream.retained += data.len();
            assert!(stream.budget.reserve(data.len(), stream.limit));
            stream.discard(data.len());
        }
        let mut c = stream.take_frame().unwrap();
        assert_eq!(c.blocks().collect::<Vec<_>>(), [(0, &b"abc"[..]), (7, b"def"), (20, b"ghij")]);
        assert_eq!(budget.usage().0, 10);
        c.slide_blocks(4);
        assert_eq!(c.contiguous, 4);
        assert_eq!(budget.usage().0, 7);
        c.slide_blocks(8);
        assert_eq!(c.contiguous, 10);
        assert_eq!(c.blocks().collect::<Vec<_>>(), [(8, &b"ef"[..]), (20, b"ghij")]);
        c.slide_blocks(20);
        assert_eq!(c.contiguous, c.length);
        assert_eq!(c.data, b"ghij");
        assert_eq!(budget.usage().0, 4);
        drop(c);
        assert_eq!(budget.usage().0, 0);
    }

    #[test]
    fn sliding_window_accounts_for_pinned_preview_once() {
        for pinned in [false, true] {
            let budget = Budget::new(0, 16384);
            let mut stream = budget.stream();
            stream.capture = Some(Box::new(Capture {
                protocol: "http2", log: true, inspect: true, inline: true, updated: false, offered: 0, progress: 0,
                left: 0, preview_left: 0, preview_limit: u64::MAX, data: Vec::new(), prefix: None, base: 0, length: 0, contiguous: 0, gaps: Vec::new(),
                limit: stream.limit, budget: stream.limit, retained: Rc::clone(&stream.budget),
            }));
            if pinned { stream.keep_frame_prefix(); }
            for byte in *b"xyz" {
                stream.bytes.append(&[byte; 3500]);
                stream.retained += 3500;
                assert!(stream.budget.reserve(3500, stream.limit));
                stream.discard(3500);
                let capture = stream.capture.as_mut().unwrap();
                capture.slide(capture.length);
                assert_eq!(capture.data, [byte; WINDOW as usize]);
                let saved = if pinned { PREVIEW.min(capture.left as usize) } else { 0 };
                assert_eq!(budget.usage().0, WINDOW as usize + saved);
            }
            let capture = stream.take_frame().unwrap();
            if let Some(prefix) = &capture.prefix {
                assert_eq!(prefix.len(), PREVIEW);
                assert_eq!(&prefix[3499..3501], b"xy");
            }
            drop(capture);
            assert_eq!(budget.usage().0, 0);
        }
    }

    #[test]
    fn preview_waits_for_both_raw_and_frame_progress() {
        let budget = Budget::new(0, 8192);
        let mut stream = budget.stream();
        stream.capture = Some(Box::new(Capture {
            protocol: "smtp", log: true, inspect: true, inline: true, updated: false, offered: 0, progress: 0,
            left: 0, preview_left: 0, preview_limit: u64::MAX, data: Vec::new(), prefix: None, base: 0,
            length: 0, contiguous: 0, gaps: Vec::new(), limit: stream.limit, budget: stream.limit,
            retained: Rc::clone(&stream.budget),
        }));
        stream.bytes.append(&[0; 5000]);
        stream.retained += 5000;
        assert!(stream.budget.reserve(5000, stream.limit));
        stream.discard(5000);
        stream.capture.as_mut().unwrap().preview_left = 2000;
        for (raw, kept) in [(0, 5000), (1500, 3500), (600, 3500), (3000, 3000), (usize::MAX, 2500)] {
            stream.limit_preview(raw);
            let capture = stream.capture.as_mut().unwrap();
            capture.slide(capture.length);
            assert_eq!(capture.data.len(), kept);
            assert_eq!(budget.usage().0, kept);
        }
        drop(stream);
        assert_eq!(budget.usage().0, 0);
    }

    #[test]
    fn borrowed_preview_charges_only_the_runs_it_keeps() {
        let budget = Budget::new(0, 512);
        let mut frame = Capture {
            protocol: "smb", log: true, inspect: false, inline: true, updated: false, offered: 0, progress: 0,
            left: 0, preview_left: 0, preview_limit: u64::MAX, data: Vec::new(), prefix: None, base: 0,
            length: 0, contiguous: 0, gaps: Vec::new(), limit: 512, budget: 512,
            retained: Rc::clone(&budget.0),
        };
        // The gap list represents missing data separately. Once full
        // it cannot retain a further noncontiguous run.
        for i in 0..=257 {
            frame.append_borrowed(i * 2, b"x");
        }
        assert_eq!(frame.gaps.len(), 256);
        assert_eq!(frame.length, 515);
        assert_eq!(frame.data.len(), 257);
        assert_eq!(budget.usage().0, 257);
        drop(frame);
        assert_eq!(budget.usage().0, 0);
    }

    #[test]
    fn frame_release_preserves_independent_packet_reservations() {
        let budget = Budget::new(0, 256);
        let packet = budget.retain(19).unwrap();
        let mut stream = budget.stream();
        stream.capture = Some(Box::new(Capture {
            protocol: "http2", log: true, inspect: false, inline: false, updated: false, offered: 0, progress: 0,
            left: 0, preview_left: 0, preview_limit: u64::MAX, data: Vec::new(), prefix: None, base: 0,
            length: 0, contiguous: 0, gaps: Vec::new(), limit: 64, budget: 256,
            retained: Rc::clone(&stream.budget),
        }));
        for offset in [0, 12] {
            stream.consumed = offset;
            stream.bytes.append(b"test");
            stream.retained += 4;
            assert!(stream.budget.reserve(4, stream.limit));
            stream.discard(4);
        }
        let frame = stream.take_frame().unwrap();
        assert_eq!(frame.data, b"test[8 bytes missing]test");
        assert_eq!(frame.contiguous, 4);
        assert_eq!(frame.length, 16);
        assert_eq!(frame.visible(2), (2, 2));
        assert_eq!(frame.visible(9), (4, 4));
        assert_eq!(frame.visible(12), (4, 4));
        assert_eq!(frame.visible(13), (frame.data.len() as u64 - 3, 13));
        assert_eq!(budget.usage().0, 19 + frame.data.len());
        drop(frame);
        assert_eq!(budget.usage().0, 19);
        assert_eq!(budget.0.usage.get().queues, 0);
        drop(packet);
        assert_eq!(budget.usage().0, 0);
    }
}
