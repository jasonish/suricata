//! Byte storage and progress for declared TCP record frames. Header
//! delivery, record completion and stream inspection can happen on
//! different packets. Only bytes actually received are retained.
use super::Frame;
use crate::stream::frame::{PREVIEW, WINDOW};

// Three static slots and 256 dynamic slots per direction. A stream
// frame, when enabled, occupies one of the static slots.
pub(crate) const MAX_PENDING: usize = 3 + 256;
const MAX_BYTES: usize = 1024 * 1024;

pub(crate) struct Record {
    pub(crate) id: u64,
    pub(crate) kind: &'static str,
    pub(crate) offset: u64,
    pub(crate) length: u64,
    pub(crate) bytes: Vec<u8>,
    pub(crate) complete: bool,
    pub(crate) inspect: bool,
    progress: usize,
    logged: bool,
}

impl Record {
    pub(crate) fn window(&self, inline: bool) -> Option<usize> {
        let available = self.bytes.len();
        if !self.inspect || available <= self.progress { return None }
        if !inline && !self.complete && available - self.progress < WINDOW as usize { return None }
        Some(self.progress)
    }

    pub(crate) fn view<'a>(&'a self, left: u64, right: u64, missing: Option<u64>, marked: &'a mut Vec<u8>) -> Frame<'a> {
        // EVE knows the wire length before passive inspection has
        // reached the last ACK. The inspected bytes remain ACK-limited.
        let complete = self.complete || self.kind != "stream" && right >= self.offset + self.length;
        let mut bytes = &self.bytes[..self.bytes.len().min(PREVIEW)];
        if self.offset > 0 && self.offset < left {
            if complete {
                marked.extend_from_slice(format!("[{} bytes missing]", self.length).as_bytes());
            }
            bytes = marked;
        } else if let Some(offset) = missing {
            let keep = offset.saturating_sub(self.offset);
            if keep < bytes.len() as u64 {
                marked.extend_from_slice(&bytes[..keep as usize]);
                marked.extend_from_slice(format!("[{} bytes missing]", self.length - keep).as_bytes());
                bytes = &marked[..marked.len().min(PREVIEW)];
            }
        } else if complete && !self.complete && bytes.len() < PREVIEW {
            marked.extend_from_slice(bytes);
            marked.extend_from_slice(format!("[{} bytes missing]", self.length - bytes.len() as u64).as_bytes());
            bytes = &marked[..marked.len().min(PREVIEW)];
        }
        Frame { id: self.id, kind: self.kind, offset: self.offset, length: self.length,
            bytes, complete, tx: None }
    }

    pub(crate) fn new(id: u64, kind: &'static str, offset: u64, length: u64, inspect: bool) -> Self {
        Self { id, kind, offset, length, bytes: Vec::new(), complete: false, inspect,
            progress: 0, logged: false }
    }

    pub(crate) fn append(&mut self, base: u64, input: &[u8], retained: &mut usize) {
        let end = base + input.len() as u64;
        let available = end.saturating_sub(self.offset).min(self.length);
        self.complete |= available == self.length;
        let limit = if self.inspect { MAX_BYTES } else { PREVIEW };
        let kept = self.bytes.len();
        let next = self.offset + kept as u64;
        if next < base || next >= end { return }
        let take = available.min(limit as u64) as usize;
        let take = take.saturating_sub(kept).min(MAX_BYTES.saturating_sub(*retained));
        let start = (next - base) as usize;
        self.bytes.extend_from_slice(&input[start..start + take]);
        *retained += take;
    }

    pub(crate) fn ready(&self, end: u64, closed: bool) -> bool {
        !self.logged && (closed || self.complete || end.saturating_sub(self.offset) >= WINDOW)
    }

    // Standalone logging happens once. Detection can keep scanning a
    // record that spans multiple windows, with overlap in inline mode.
    pub(crate) fn keep(&mut self, end: u64, inline: bool, updated: bool) -> bool {
        if self.complete { return false }
        if self.ready(end, false) {
            if !self.inspect { return false }
            self.logged = true;
        }
        if updated && self.window(inline).is_some() {
            self.progress = if inline { self.bytes.len().saturating_sub(WINDOW as usize) }
                else { self.bytes.len() };
        }
        true
    }
}

// ACKs can slide the preview even if this packet did not deliver
// a new parser record. Keep absolute offsets across protocol changes.
pub(crate) fn slide(flow: &super::Flow, dir: usize, end: u64, left: &mut u64) {
    let Some(stream) = &flow.streams[dir] else { return };
    if let Some((seq, ack)) = stream.base_seq().zip(flow.progress[1 - dir].last_ack()) {
        let edge = stream.consumed.saturating_add_signed(i64::from(ack.wrapping_sub(seq) as i32));
        *left = (*left).max(end.saturating_sub(WINDOW).min(edge));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_preview_but_several_inspection_windows() {
        for inline in [false, true] {
            let mut report = Record::new(1, "data", 300, 6000, true);
            let mut retained = 0;
            report.append(300, &[1; 3000], &mut retained);
            assert_eq!(report.window(inline), Some(0));
            assert!(report.ready(3300, false));
            assert!(report.keep(3300, inline, true));
            assert!(!report.ready(3300, false));
            report.append(3300, &[2; 50], &mut retained);
            assert_eq!(report.window(inline), inline.then_some(500));
            report.append(3350, &[3; 2950], &mut retained);
            assert_eq!(report.window(inline), Some(if inline { 500 } else { 3000 }));
            assert!(!report.keep(6300, inline, true));
            assert_eq!(retained, 6000);
        }
    }

    #[test]
    fn redelivery_does_not_charge_the_same_bytes_twice() {
        let mut report = Record::new(1, "pdu", 10, u32::MAX as u64 + 4, true);
        let mut retained = MAX_BYTES - 16;
        for _ in 0..3 { report.append(0, &[0; 256], &mut retained); }
        assert_eq!(retained, MAX_BYTES);
        assert_eq!(report.bytes.len(), 16);
        assert!(!report.complete);
    }
}
