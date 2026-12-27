//! The parser can finish a literal on a later delivery, or abandon a
//! line without assigning a transaction. The frame queue therefore owns
//! its IDs and bytes independently of the transaction list.
use super::Pdu;
use crate::stream::frame::{PREVIEW, WINDOW};

const MAX_RETAINED: usize = 1024 * 1024;
// Three fixed slots and up to 256 dynamic slots per direction.
pub(super) const SLOTS: usize = 259;

#[derive(Debug)]
pub(super) struct Gap {
    first: u64,
    end: u64,
    segments: Vec<std::ops::Range<usize>>,
}

#[derive(Default)]
pub(super) struct Pdus {
    pub(super) queue: Vec<Pdu>,
    pub(super) id: u64,
    retained: usize,
}

impl Pdus {
    pub(super) fn next_id(&self, reserve_stream: bool) -> u64 {
        self.queue.last().filter(|p| !p.complete && p.gap.is_none()).map_or(
            self.id + 1 + u64::from(reserve_stream), |p| p.id)
    }

    pub(super) fn occupied(&self) -> usize {
        self.queue.len() - usize::from(self.queue.last().is_some_and(|p| !p.complete && p.gap.is_none()))
    }

    pub(super) fn push(&mut self, dir: usize, data: (u64, &[u8]), offset: u64,
            length: Option<usize>, tx: Option<u64>, reserve_stream: bool) {
        let (base, bytes) = data;
        let new = self.queue.last().is_none_or(|p| p.complete || p.offset != offset);
        if new {
            if self.queue.len() + usize::from(reserve_stream) >= SLOTS { return }
            self.id += 1;
            self.queue.push(Pdu {
                id: self.id + u64::from(reserve_stream), offset, length: 0, bytes: Vec::new(),
                reverse: dir == 1, tx, complete: false, logged: false, pruned: false, gap: None, progress: 0,
            });
        }
        let pdu = self.queue.last_mut().unwrap();
        pdu.tx = tx;
        pdu.complete = length.is_some();
        let received = (base + bytes.len() as u64).saturating_sub(offset) as usize;
        pdu.length = length.unwrap_or(received);
        // An incomplete line can be offered repeatedly at the same TCP
        // offset. A literal instead advances the parser on every fragment.
        let next = offset + pdu.bytes.len() as u64;
        if let Some(start) = next.checked_sub(base) {
            let n = pdu.length.min(received).saturating_sub(pdu.bytes.len())
                .min(MAX_RETAINED - self.retained);
            if n != 0 {
                pdu.bytes.extend_from_slice(&bytes[start as usize..][..n]);
                self.retained += n;
            }
        }
    }

    pub(super) fn interrupt(&mut self, offset: u64) {
        if let Some(p) = self.queue.last_mut().filter(|p| !p.complete && p.offset == offset) {
            let end = offset + p.length as u64;
            p.gap = Some(Gap { first: end, end, segments: std::iter::once(0..p.bytes.len()).collect() });
        }
    }

    // The parser will never close a line interrupted by a gap. Detection
    // stops at its contiguous prefix, but EVE can render later segments.
    pub(super) fn extend_gaps(&mut self, base: u64, bytes: &[u8]) {
        for p in &mut self.queue {
            let Some(gap) = &mut p.gap else { continue };
            let end = base + bytes.len() as u64;
            if gap.end >= end { continue }
            let before = p.bytes.len();
            let mut room = PREVIEW.saturating_sub(before).min(MAX_RETAINED - self.retained);
            if base > gap.end {
                if gap.first == gap.end { gap.first = base; }
                if room > 0 {
                    let marker = format!("[{} bytes missing]", base - gap.end);
                    let n = room.min(marker.len());
                    p.bytes.extend_from_slice(&marker.as_bytes()[..n]);
                    room -= n;
                }
                if room > 0 { gap.segments.push(p.bytes.len()..p.bytes.len()); }
            }
            let data = &bytes[gap.end.saturating_sub(base) as usize..];
            p.bytes.extend_from_slice(&data[..room.min(data.len())]);
            if room > 0 { gap.segments.last_mut().unwrap().end = p.bytes.len(); }
            self.retained += p.bytes.len() - before;
            gap.end = end;
        }
    }

    pub(super) fn candidates(&self, flow: &crate::flow::Flow, reverse: bool, rules: &[crate::rules::Rule])
            -> std::collections::HashMap<(u64, usize), usize> {
        let mut counts = std::collections::HashMap::new();
        let mut group = Vec::new();
        for p in &self.queue {
            let Some(gap) = &p.gap else { continue };
            if group.is_empty() {
                group.extend(rules.iter().enumerate().filter(|(_, r)|
                    r.imap_frame() && r.tcp_group(flow.ports[1], reverse)));
                if group.len() < 2 { break }
            }
            // Only adjacent duplicate candidates are coalesced. Frame
            // alerts themselves will later be delivered in rule order.
            let mut previous = None;
            let mut hits = Vec::new();
            for segment in &gap.segments {
                let data = &p.bytes[segment.clone()];
                hits.extend(group.iter().filter_map(|&(rank, r)|
                    r.frame_candidate_end(data).map(|end| (end, rank))));
                hits.sort_unstable();
                for (_, rank) in hits.drain(..) {
                    if previous.replace(rank) == Some(rank) { continue }
                    *counts.entry((p.id, rank)).or_default() += 1;
                }
            }
        }
        counts
    }

    pub(super) fn advance(&mut self, inline: bool, log: bool, ack: Option<u64>) {
        self.queue.retain_mut(|p| {
            if p.complete { return false }
            let n = p.length.min(p.bytes.len());
            if inline || n.saturating_sub(p.progress) >= WINDOW as usize {
                p.progress = if inline { n.saturating_sub(WINDOW as usize) } else { n };
            }
            p.logged |= log && n >= WINDOW as usize;
            // Sliding the TCP window past an explicit nonzero offset
            // leaves a later complete frame without a readable prefix.
            p.pruned |= p.offset != 0 && n > WINDOW as usize && ack.is_some_and(|a| a > p.offset);
            true
        });
        self.retained = self.queue.iter().map(|p| p.bytes.len()).sum();
    }
}

impl Pdu {
    pub(crate) fn view(&self, flow: &crate::flow::Flow) -> crate::frames::Frame<'_> {
        let mut length = self.length as u64;
        let mut count = self.bytes.len().min(PREVIEW);
        let dir = usize::from(self.reverse);
        if let Some(stream) = flow.streams[dir].as_ref().filter(|_| !self.complete) {
            if self.gap.is_none() {
                length = (stream.consumed + stream.pending().len() as u64).saturating_sub(self.offset);
            }
            if let Some((seq, ack)) = stream.base_seq().zip(flow.progress[1 - dir].last_ack()) {
                let edge = stream.consumed.saturating_add_signed(i64::from(ack.wrapping_sub(seq) as i32));
                if let Some(gap) = self.gap.as_ref().filter(|gap| edge > gap.first) {
                    count = count.min(self.bytes.len().saturating_sub(gap.end.saturating_sub(edge) as usize));
                } else {
                    count = count.min(edge.saturating_sub(self.offset).min(length) as usize);
                }
            }
        }
        crate::frames::Frame { kind: "pdu", id: self.id, offset: self.offset,
            length, bytes: &self.bytes[..count],
            complete: self.complete, tx: self.tx }
    }

    pub(crate) fn pruned(&self) -> bool { self.pruned }

    pub(super) fn ready(&self, closed: bool) -> bool {
        !self.logged && (self.complete || self.bytes.len().min(self.length) >= WINDOW as usize || closed)
    }

    pub(super) fn window(&self, inline: bool, closed: bool) -> Option<&[u8]> {
        let data = self.bytes.get(self.progress..self.length.min(self.bytes.len()))?;
        (self.complete || inline || closed || data.len() >= WINDOW as usize).then_some(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_literal_keeps_its_id_and_releases_the_prefix_once() {
        let mut frames = Pdus::default();
        let prefix = vec![b'x'; 3000];
        frames.push(0, (0, &prefix), 0, None, None, true);
        frames.push(0, (0, &prefix), 0, None, None, true);
        assert_eq!(frames.retained, 3000);
        assert_eq!(frames.next_id(true), 2);
        frames.advance(false, true, Some(3000));
        frames.push(0, (3000, b"end"), 0, Some(3003), Some(7), true);
        let pdu = &frames.queue[0];
        assert_eq!(pdu.id, 2);
        assert_eq!(pdu.tx, Some(7));
        assert_eq!(pdu.window(false, false), Some(&b"end"[..]));
        assert!(!pdu.ready(true));
        frames.advance(false, true, Some(3003));
        assert!(frames.queue.is_empty());
        assert_eq!(frames.retained, 0);
        assert_eq!(frames.next_id(true), 3);
    }

    #[test]
    fn gap_preview_never_joins_detection_buffers() {
        let mut frames = Pdus::default();
        frames.push(1, (0, b"before"), 0, None, None, false);
        frames.interrupt(0);
        frames.extend_gaps(10, b"after");
        frames.extend_gaps(10, b"after");
        frames.extend_gaps(15, b"!");
        let pdu = &frames.queue[0];
        assert_eq!(pdu.window(true, false), Some(&b"before"[..]));
        assert_eq!(pdu.bytes, b"before[4 bytes missing]after!");
        assert_eq!(pdu.gap.as_ref().unwrap().segments, [0..6, 23..29]);
        assert_eq!(frames.retained, pdu.bytes.len());
        assert_eq!(frames.next_id(false), 2);
    }

    #[test]
    fn queued_frames_share_slot_and_byte_limits() {
        let mut frames = Pdus::default();
        let data = vec![1; MAX_RETAINED + 1];
        frames.push(1, (0, &data), 0, Some(data.len()), None, true);
        for _ in 0..SLOTS {
            frames.push(1, (0, b"x"), 0, Some(1), None, true);
        }
        assert_eq!(frames.queue.len(), SLOTS - 1);
        assert_eq!(frames.retained, MAX_RETAINED);
        assert_eq!(frames.id, (SLOTS - 1) as u64);
        frames.advance(true, false, None);
        assert_eq!(frames.retained, 0);
    }
}
