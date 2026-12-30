//! RPC views in wire order. TCP keeps one sequence of frame IDs per
//! direction, including the enclosing stream. UDP has no stream frame.
use super::{Flow, Rule, Sink, Stats};
use crate::frames::{Event, Frame};
use std::io;

pub const TYPES: &[&str] = &["stream", "rpc.pdu", "rpc.hdr", "rpc.data", "rpc.creds",
    "nfs.pdu", "nfs.status", "nfs4.pdu", "nfs4.hdr", "nfs4.ops", "nfs4.status"];
const PREVIEW: usize = 4095;
const DATAGRAM_PREVIEW: usize = 256;
// Three static frame slots followed by up to 256 dynamic slots.
// The enclosing TCP stream occupies one of the static slots.
const MAX_PENDING: usize = 3 + 256;
const MAX_BYTES: usize = 1024 * 1024;

struct Report {
    kind: &'static str,
    id: u64,
    offset: u64,
    length: u64,
    bytes: Vec<u8>,
    complete: bool,
}

impl Report {
    fn frame(&self, limit: usize) -> Frame<'_> {
        Frame { kind: self.kind, id: self.id, offset: self.offset, length: self.length,
            bytes: &self.bytes[..self.bytes.len().min(limit)], complete: self.complete, tx: None }
    }
}

#[derive(Default)]
struct Side {
    count: u64,
    pending: Vec<Report>,
    retained: usize,
    updated: bool,
    repeated: bool,
    deferred: bool,
    offset: u64,
    end: u64,
    // A file transfer can retain the RPC prefix for reassembly after
    // the parser handed it off. Do not emit it again on each segment.
    through: u64,
    need: u64,
    progress: u64,
}

pub(super) struct Frames {
    tcp: bool,
    log: bool,
    sides: [Side; 2],
    inspect: Vec<&'static str>,
}

impl Frames {
    pub fn new(tcp: bool, log: bool, rules: &[Rule]) -> Option<Box<Self>> {
        let inspect: Vec<_> = TYPES.iter().copied()
            .filter(|&k| rules.iter().any(|r| r.nfs_frame == Some(k) ||
                k == "stream" && r.stream_frame() == Some("nfs"))).collect();
        (log || !inspect.is_empty()).then(|| Box::new(Self { tcp, log, sides: Default::default(), inspect }))
    }

    pub fn stream(&mut self, dir: usize, offset: u64, bytes: &[u8]) {
        let side = &mut self.sides[dir];
        side.offset = offset;
        let end = offset + bytes.len() as u64;
        side.repeated = end <= side.end || end < side.need;
        if !side.repeated {
            side.updated = true;
            side.deferred = false;
            side.progress = end;
        }
        side.end = side.end.max(end);
    }

    pub fn defer(&mut self, dir: usize) {
        let side = &mut self.sides[dir];
        side.deferred = side.updated;
    }

    pub fn accepts(&self, dir: usize, pos: usize) -> bool {
        let side = &self.sides[dir];
        !side.repeated && side.offset + pos as u64 >= side.through
    }

    pub fn partial_rpc(&mut self, dir: usize, pos: usize, data: &[u8], size: usize, accepted: bool) {
        if accepted {
            self.rpc(dir, pos, data);
            let side = &mut self.sides[dir];
            side.through = side.offset + (pos + size) as u64;
        } else {
            // A retry can be delivered on another ACK before this
            // direction is inspected. Hold both PDU ids until flush.
            self.push(dir, "rpc.pdu", pos, data);
            let side = &mut self.sides[dir];
            side.progress = side.offset + pos as u64;
            side.need = side.offset + (pos + size.min(data.len().max(1024))) as u64;
        }
    }

    fn push(&mut self, dir: usize, kind: &'static str, offset: usize, data: &[u8]) {
        let side = &mut self.sides[dir];
        if !self.log && !self.inspect.contains(&kind) { return }
        let enclosing = self.tcp && (self.log || self.inspect.contains(&"stream"));
        if side.pending.len() + usize::from(enclosing) >= MAX_PENDING { return }
        side.count += 1;
        let limit = if self.tcp { PREVIEW } else { DATAGRAM_PREVIEW };
        let n = if self.inspect.contains(&kind) { data.len() } else { data.len().min(limit) };
        if n > MAX_BYTES - side.retained { return }
        side.retained += n;
        side.pending.push(Report { kind, id: side.count + u64::from(enclosing),
            offset: side.offset + offset as u64, length: data.len() as u64,
            bytes: data[..n].to_vec(), complete: true });
    }

    // The RPC PDU spans the parser delivery. Nested NFS frames use the
    // bounded program data from the XDR parser, even for coalesced calls.
    pub fn rpc(&mut self, dir: usize, pos: usize, data: &[u8]) {
        self.sides[dir].need = 0;
        self.push(dir, "rpc.pdu", pos, data);
    }

    pub fn creds(&mut self, pos: usize, record: &[u8], len: u32) {
        let start = if self.tcp { 28 } else { 24 };
        if let Some(bytes) = record.get(start..start + 8 + len as usize) {
            self.push(0, "rpc.creds", pos + start, bytes);
        }
    }

    pub fn reply(&mut self, pos: usize, record: &[u8]) {
        let split = if self.tcp { 12 } else { 8 };
        if record.len() > split {
            self.push(1, "rpc.hdr", pos, &record[..split]);
            self.push(1, "rpc.data", pos + split, &record[split..]);
        }
    }

    pub fn program(&mut self, dir: usize, end: usize, version: u32, data: &[u8]) {
        if (dir == 1 && data.is_empty()) || data.len() > end { return }
        let offset = end - data.len();
        let v4 = version == 4;
        self.push(dir, if v4 { "nfs4.pdu" } else { "nfs.pdu" }, offset, data);
        if dir == 1 && data.len() >= 4 {
            self.push(dir, if v4 { "nfs4.status" } else { "nfs.status" }, offset, &data[..4]);
        }
        if v4 && data.len() > 8 {
            self.push(dir, "nfs4.hdr", offset, &data[..8]);
            self.push(dir, "nfs4.ops", offset + 8, &data[8..]);
        }
    }

    pub fn flush(&mut self, flow: &mut Flow, dir: usize, delivery: Option<(u64, Option<crate::frames::End>)>, rules: &[Rule],
                 counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
        let side = &mut self.sides[dir];
        let reverse = dir == 1;
        let number = delivery.map(|(n, _)| n);
        let depth = self.tcp && flow.streams[dir].as_ref().is_some_and(|s| s.at_depth());
        let end = match delivery {
            None if side.need != 0 && reverse => Some(crate::frames::End::LastPartial),
            None if side.need != 0 => Some(crate::frames::End::Partial),
            None => Some(crate::frames::End::Timeout),
            Some((_, end)) => end,
        };
        if side.deferred && end.is_none() { return Ok(()) }
        let updated = std::mem::take(&mut side.updated);
        let stream = if self.tcp && (end.is_some() || (updated || depth) && side.progress != 0) {
            crate::frames::inspect_stream_at(flow, dir, "nfs", end, Some(side.progress), rules.iter().enumerate())
        } else {
            if let Some(stream) = &mut flow.streams[dir] {
                stream.slide_frame(flow.progress[1 - dir].last_ack());
            }
            None
        };
        if depth && side.progress != 0 {
            if let Some(stream) = &mut flow.streams[dir] { stream.take_frame(); }
        }
        let limit = if self.tcp { PREVIEW } else { DATAGRAM_PREVIEW };
        let mut batch = crate::rules::FrameBatch::new(flow, reverse);
        for (rank, rule) in rules.iter().enumerate() {
            if matches!(end, Some(crate::frames::End::ParserError(_))) { break }
            if let Some(view) = stream.as_ref().filter(|v| v.matched(rank)) {
                view.alert(flow, number, rule, counts, output)?;
            }
            let Some(kind) = rule.nfs_frame else { continue };
            for report in side.pending.iter().filter(|r| r.kind == kind) {
                if self.tcp && end.is_none() && report.offset >= side.progress { continue }
                if report.bytes.len() as u64 == report.length &&
                        batch.allows(rule, report.id, &report.bytes) &&
                        rule.matches_nfs_frame(flow, reverse, report.kind, &report.bytes) &&
                        rule.frame_alert(flow, reverse, counts) {
                    output.application_frame(Event { flow, protocol: "nfs", number, reverse,
                        frame: report.frame(limit), rule: Some(rule) })?;
                }
            }
        }
        if let Some(view) = stream { view.log_frame(flow, number, output)?; }
        if self.log {
            let eof = end.is_some() && !matches!(end, Some(crate::frames::End::Partial));
            for report in &side.pending {
                if self.tcp && !eof && side.progress.saturating_sub(report.offset) <
                        report.length.min(crate::stream::frame::WINDOW) { continue }
                output.application_frame(Event { flow, protocol: "nfs", number, reverse,
                    frame: report.frame(limit), rule: None })?;
            }
        }
        side.pending.clear();
        side.retained = 0;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rpc_offsets_and_directions() {
        let mut frames = Frames::new(true, true, &[]).unwrap();
        let bytes = [0; 128];
        frames.stream(0, 15, &bytes);
        frames.rpc(0, 3, &bytes[3..]);
        frames.creds(3, &bytes[3..], 4);
        frames.program(0, 128, 4, &bytes[100..]);
        assert_eq!(frames.sides[0].pending.iter().map(|r| (r.id, r.offset, r.length)).collect::<Vec<_>>(),
            [(2, 18, 125), (3, 46, 12), (4, 115, 28), (5, 115, 8), (6, 123, 20)]);
        frames.rpc(1, 0, &bytes);
        assert_eq!(frames.sides[1].pending[0].id, 2);
    }

    #[test]
    fn coalesced_calls_stop_assigning_ids_when_the_frame_list_fills() {
        let mut frames = Frames::new(true, true, &[]).unwrap();
        for pos in 0..300 { frames.rpc(0, pos, &[0]); }
        assert_eq!(frames.sides[0].pending.len(), 258);
        assert_eq!(frames.sides[0].pending.last().unwrap().id, 259);
        frames.sides[0].pending.clear();
        frames.rpc(0, 300, &[0]);
        assert_eq!(frames.sides[0].pending[0].id, 260);
    }

    #[test]
    fn partial_rpc_retry_and_file_handoff_have_distinct_boundaries() {
        let mut frames = Frames::new(true, true, &[]).unwrap();
        frames.stream(1, 0, &[0; 36]);
        frames.partial_rpc(1, 0, &[0; 36], 72, false);
        frames.stream(1, 0, &[0; 60]);
        assert!(!frames.accepts(1, 0));
        frames.stream(1, 0, &[0; 72]);
        assert!(frames.accepts(1, 0));
        frames.rpc(1, 0, &[0; 72]);
        assert_eq!(frames.sides[1].pending[1].id, 3);
        frames.stream(1, 72, &[0; 256]);
        frames.partial_rpc(1, 0, &[0; 256], 512, true);
        frames.stream(1, 72, &[0; 600]);
        assert!(!frames.accepts(1, 0));
        assert!(frames.accepts(1, 512));
        frames.rpc(1, 512, &[0; 88]);
        assert_eq!(frames.sides[1].pending[3].offset, 584);
    }

    #[test]
    fn datagram_preview_leaves_wire_length_intact() {
        let mut frames = Frames::new(false, true, &[]).unwrap();
        frames.rpc(0, 0, &[1; 512]);
        let report = &frames.sides[0].pending[0];
        assert_eq!(report.id, 1);
        assert_eq!(report.bytes.len(), 256);
        assert_eq!(report.length, 512);
    }
}
