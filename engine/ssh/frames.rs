//! A header defines three independent frames, even when the SSH
//! parser needs another delivery before it can finish the message.
use crate::frames::record::{Record, MAX_PENDING};
use crate::frames::Event;
use super::{frame_bit, Flow, Frame, Hits, Selection, Sink};
use std::io;

#[derive(Default)]
pub(super) struct Records {
    queue: Vec<Record>,
    next: u64,
    end: u64,
    left: u64,
    retained: usize,
    pub(super) updated: bool,
}

impl Records {
    pub(super) fn opened(&self) -> bool { self.next != 0 }

    pub fn open(&mut self, index: u64, offset: u64, data: &[u8], enabled: u8, inspect: u8) {
        if offset < self.next || data.len() < 6 { return }
        let length = u64::from(u32::from_be_bytes(data[..4].try_into().unwrap())) + 4;
        if length < 6 { return }
        self.next = offset + length;
        let mut id = u64::from(enabled >> 3) + index * u64::from((enabled & 7).count_ones());
        for (kind, start, size) in [("record.hdr", offset, 6), ("record.data", offset + 6, length - 6),
                                   ("record.pdu", offset, length)] {
            let bit = frame_bit(kind);
            if enabled & bit == 0 || self.queue.len() + usize::from(enabled >> 3) >= MAX_PENDING { continue }
            id += 1;
            self.queue.push(Record::new(id, kind, start, size, inspect & bit != 0));
        }
    }

    pub fn append(&mut self, base: u64, bytes: &[u8], held: bool) {
        let end = base + bytes.len() as u64;
        if end <= self.end { return }
        self.end = end;
        self.updated |= !held;
        for frame in &mut self.queue {
            frame.append(base, bytes, &mut self.retained);
        }
    }

    fn received(&self, flow: &Flow, dir: usize) -> u64 {
        flow.streams[dir].as_ref().map_or(self.end, |s| s.consumed + s.pending().len() as u64).max(self.end)
    }

    pub fn matches(&self, dir: usize, flow: &Flow, rules: Selection<'_>, inline: bool, hits: &mut Hits) {
        let right = self.received(flow, dir);
        let mut batch = crate::rules::FrameBatch::new(flow, dir == 1);
        for (_, rule) in rules.ssh() {
            let Some(kind) = rule.ssh_frame else { continue };
            for item in self.queue.iter().filter(|f| f.kind == kind) {
                let Some(start) = item.window(inline) else { continue };
                if !batch.allows(rule, item.id, &item.bytes[start..]) ||
                        !rule.ssh_record_window(&item.bytes[start..], start) { continue }
                let mut marked = Vec::new();
                let view = item.view(self.left, right, None, &mut marked);
                hits.entry((rule.gid, rule.sid)).or_default().push(Some(Frame {
                    id: view.id, name: kind, offset: view.offset, length: view.length,
                    bytes: view.bytes.to_vec(), complete: view.complete,
                }));
            }
        }
    }

    pub fn deliver(&mut self, flow: &Flow, dir: usize, number: Option<u64>, log: bool, inline: bool,
                   output: &mut impl Sink) -> io::Result<()> {
        let waiting = flow.ssh.as_ref().is_some_and(|s| s.sides[dir].waiting_kex);
        let closed = number.is_none() && !waiting || flow.tcp_state == "closed" ||
            flow.ssh.as_ref().is_some_and(|s| s.failed());
        if log {
            let right = self.received(flow, dir);
            for item in self.queue.iter().filter(|r| r.ready(self.end, closed)) {
                let mut marked = Vec::new();
                let mut frame = item.view(self.left, right, None, &mut marked);
                frame.tx = Some(0);
                output.application_frame(Event { flow, protocol: "ssh", number, frame,
                    reverse: dir == 1, rule: None })?;
            }
        }
        self.queue.retain_mut(|item| !closed && item.keep(self.end, inline, self.updated));
        self.retained = self.queue.iter().map(|r| r.bytes.len()).sum();
        self.updated = false;
        crate::frames::record::slide(flow, dir, self.end, &mut self.left);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_body_and_replayed_header_share_one_sequence() {
        let mut records = Records::default();
        let packet = [0, 0, 0, 6, 1, 2, 3, 4, 5, 6];
        records.open(0, 21, &packet[..6], 15, 4);
        records.append(21, &packet[..6], false);
        assert_eq!(records.queue.len(), 3);
        assert!(records.queue[0].complete);
        assert!(!records.queue[2].complete);
        records.updated = false;
        records.append(21, &packet[..8], true);
        assert!(!records.updated);
        records.open(0, 21, &packet, 15, 4);
        records.append(21, &packet, false);
        assert!(records.updated);
        assert_eq!(records.queue.len(), 3);
        assert_eq!(records.queue[1].bytes, packet[6..]);
        assert_eq!(records.queue[2].bytes, packet);
        assert_eq!(records.queue[2].id, 4);
        assert!(records.queue[2].complete);
    }
}
