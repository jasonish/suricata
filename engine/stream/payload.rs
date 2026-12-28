//! Reassembled bytes for EVE stream alerts. Multiple outputs can select
//! different payload formats and limits from the same retained window.
use super::{Budget, Packet, Stream, MAX_WINDOW};

pub struct History {
    pub(super) sides: [Stream; 2],
    ack: [Option<u32>; 2],
    window: usize,
    // A logger sees the prefix retained before dispatch of this
    // packet. Apply the new left edge on the next one in this direction.
    next_left: [Option<u64>; 2],
    frame_left: [u64; 2],
    pinned: [bool; 2],
    upgrade_reply: bool,
}

impl History {
    pub(crate) fn reverse(&mut self) {
        self.sides.swap(0, 1);
        self.ack.swap(0, 1);
        self.next_left.swap(0, 1);
        self.frame_left.swap(0, 1);
        self.pinned.swap(0, 1);
    }

    pub(super) fn new(budget: &Budget, limit: usize) -> Self {
        Self { sides: [budget.stream(), budget.stream()], ack: [None; 2], next_left: [None; 2], frame_left: [0; 2],
            pinned: [false; 2], upgrade_reply: false, window: limit.clamp(4096, MAX_WINDOW) }
    }

    // A protocol forced by the peer can bypass detection in this
    // direction. Preserve its prefix within the existing memory limit.
    pub(crate) fn keep_prefix(&mut self, dir: usize) {
        self.pinned[dir] = true;
    }

    pub(crate) fn begin_frames(&mut self) {
        for left in &mut self.next_left { left.get_or_insert(0); }
    }

    pub(crate) fn frame_progress(&mut self, dir: usize, progress: u64, oldest: Option<u64>) {
        if self.pinned[dir] { return }
        // Completed frames can release everything up to parser
        // progress. An open message needs the last window, starting no
        // earlier than the frame itself.
        self.frame_left[dir] = oldest.map_or(progress, |offset| offset.max(
            progress.saturating_sub(super::frame::WINDOW)).min(progress));
        self.acknowledged(dir);
    }

    pub(super) fn holds_reply(&self, dir: usize) -> bool { self.upgrade_reply && dir == 1 }

    // If the first TLS record also acknowledges the upgrade, no
    // intervening cleartext flush has released the server reply.
    pub(super) fn first_record(&mut self, packet: &Packet) {
        let ack = u32::from_be_bytes(packet.header[8..12].try_into().unwrap());
        self.upgrade_reply = self.ack[1] != Some(ack);
    }

    fn acknowledged(&mut self, dir: usize) {
        if self.holds_reply(dir) { return }
        let stream = &self.sides[dir];
        // An ACK can cover a gap and data in a later reassembly region.
        // The left edge is a stream position, not a count of stored bytes.
        let (Some(base), Some(ack)) = (stream.base_seq(), self.ack[dir]) else { return };
        let ack = stream.consumed + (ack.wrapping_sub(base) as i32).max(0) as u64;
        self.next_left[dir] = self.next_left[dir].max(Some(self.frame_left[dir].min(ack)));
    }

    pub(crate) fn retire(&mut self) {
        for dir in 0..2 {
            if let Some(left) = self.next_left[dir] { self.sides[dir].advance_to(left); }
        }
    }

    pub(crate) fn switch(&mut self, dir: usize, offset: u64) {
        self.next_left[dir] = self.next_left[dir].max(Some(offset));
    }

    pub(super) fn accept(&mut self, packet: &Packet, dir: usize, left: Option<u64>, shift: u32) {
        let flags = packet.header[13];
        if self.holds_reply(dir) && !packet.payload.is_empty() { self.upgrade_reply = false; }
        if flags & 16 != 0 {
            // Reassembly removes out-of-band bytes. The logger still
            // bounds its read with the peer's unadjusted ACK.
            let ack = u32::from_be_bytes(packet.header[8..12].try_into().unwrap());
            self.ack[1 - dir] = Some(ack.wrapping_add(shift));
        }
        let stream = &mut self.sides[dir];
        // A frame logger and raw detection read the same TCP buffer.
        // Apply the previous packet's left edge, even on a pure ACK.
        let left = if self.pinned[dir] { Some(0) } else { self.next_left[dir].max(left) };
        if let Some(left) = left { stream.advance_to(left); }
        if self.frame_left[dir] > left.unwrap_or(0) { self.acknowledged(dir); }
        if flags & 4 != 0 || (packet.payload.is_empty() && flags & 2 == 0) { return }
        let stream = &mut self.sides[dir];
        // Prune only a delivered prefix. Retention shares the reassembly
        // budget, including bytes waiting beyond a hole.
        let available = stream.available(self.ack[dir]);
        let window = if left.is_some() { MAX_WINDOW } else { self.window };
        if available > window {
            stream.discard(available - window);
        }
        stream.accept(packet);
    }

    // The debug log prints one block for each original TCP segment.
    // Passive capture selects segments by the first byte acknowledged,
    // while inline capture and synthetic packets include pending bytes.
    pub(crate) fn segments(&self, window: &super::segments::Window, reverse: bool, all: bool,
            mut show: impl FnMut(&[u8]) -> std::io::Result<bool>) -> std::io::Result<()> {
        let dir = usize::from(reverse);
        let stream = &self.sides[dir];
        let Some(next) = stream.next else { return Ok(()) };
        let base = next.wrapping_sub(stream.bytes.len() as u32);
        let edge = if all { usize::MAX } else {
            self.ack[dir].map_or(0, |ack| (ack.wrapping_sub(base) as i32).max(0) as usize)
        };
        let queued = stream.queued.runs(next).map(|(offset, data)| (stream.bytes.len() + offset, data));
        let mut blocks = std::iter::once((0, &stream.bytes[..])).chain(queued).peekable();
        for (start, end) in window.spans(dir, base) {
            if start >= edge { break }
            while blocks.peek().is_some_and(|(at, bytes)| at + bytes.len() <= start) { blocks.next(); }
            let Some(&(offset, bytes)) = blocks.peek() else { break };
            let left = start.saturating_sub(offset);
            let right = end.saturating_sub(offset).min(bytes.len());
            if right > left && !show(&bytes[left..right])? { break }
        }
        Ok(())
    }

    // The alert logger reads acknowledged bytes, including in inline
    // mode and on timeout packets. Detection may see more data.
    pub fn render(&self, reverse: bool, capacity: usize) -> Vec<u8> {
        let dir = usize::from(reverse);
        let stream = &self.sides[dir];
        let Some(next) = stream.next else { return Vec::new() };
        let Some(ack) = self.ack[dir] else { return Vec::new() };
        let mut data = stream.bytes[..stream.available(Some(ack)).min(capacity)].to_vec();
        if data.len() == capacity || data.len() < stream.bytes.len() || stream.queued.is_empty() {
            return data
        }
        let edge = (ack.wrapping_sub(next) as i32).max(0) as usize;
        let mut pos = 0;
        for (start, bytes) in stream.queued.runs(next) {
            if start >= edge || data.len() >= capacity { break }
            if start > pos {
                let marker = format!("[{} bytes missing]", start - pos);
                data.extend_from_slice(&marker.as_bytes()[..marker.len().min(capacity - data.len())]);
                pos = start;
            }
            let end = (start + bytes.len()).min(edge);
            if end <= pos { continue }
            let len = (end - pos).min(capacity - data.len());
            data.extend_from_slice(&bytes[pos - start..pos - start + len]);
            pos = end;
        }
        data
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_retirement_skips_confirmed_gaps_after_logging() {
        let budget = Budget::default();
        let mut history = History::new(&budget, 4096);
        history.sides[0].push(100, b"ab");
        history.sides[0].push(106, b"cdef");
        history.ack[0] = Some(110);
        history.begin_frames();
        history.frame_progress(0, 6, None);
        assert_eq!(history.render(false, 64), b"ab[4 bytes missing]cdef");
        history.retire();
        assert_eq!(history.render(false, 64), b"cdef");
        drop(history);
        assert_eq!(budget.0.get(), 0);
    }

    #[test]
    fn open_frame_retains_the_window_and_unacknowledged_bytes() {
        let budget = Budget::default();
        let mut history = History::new(&budget, 4096);
        history.sides[0].push(100, &[1; 4000]);
        history.ack[0] = Some(1100);
        history.frame_progress(0, 4000, Some(0));
        history.reverse();
        history.retire();
        assert_eq!(history.sides[1].consumed, 1000);
        assert!(history.render(true, 4096).is_empty());
        history.ack[1] = Some(4100);
        history.acknowledged(1);
        assert_eq!(history.render(true, 4096).len(), 3000);
        history.retire();
        assert_eq!(history.render(true, 4096).len(), 2500);
        history.frame_progress(1, 4000, Some(3950));
        history.retire();
        assert_eq!(history.render(true, 4096).len(), 50);
        drop(history);
        assert_eq!(budget.0.get(), 0);
    }

    #[test]
    fn stream_payload_clips_at_ack_and_output_limit() {
        let budget = Budget::default();
        let mut history = History::new(&budget, 4096);
        let start = u32::MAX - 3;
        history.sides[0].push(start, b"ab");
        history.sides[0].push(start.wrapping_add(6), b"ghi");
        assert!(history.render(false, 64).is_empty());
        history.ack[0] = Some(start.wrapping_add(7));
        assert_eq!(history.render(false, 64), b"ab[4 bytes missing]g");
        history.ack[0] = Some(start.wrapping_add(9));
        assert_eq!(history.render(false, 64), b"ab[4 bytes missing]ghi");
        assert_eq!(history.render(false, 5), b"ab[4 ");
        history.sides[0].push(start.wrapping_add(2), b"cdef");
        assert_eq!(history.render(false, 64), b"abcdefghi");
        drop(history);
        assert_eq!(budget.0.get(), 0);
    }
}
