//! Keep frame boundaries in TCP stream coordinates, including confirmed gaps.
//! Match against borrowed wire data before releasing the stream buffer.
//! Only a preview and matching rule indices survive until packet logging.
use super::{files::Inspection, Flow, Selection, Sink};
use crate::frames::{End, Event, Frame};
use std::io;

pub const TYPES: &[&str] = &["stream", "nbss.pdu", "nbss.hdr", "nbss.data",
    "smb1.pdu", "smb1.hdr", "smb1.data", "smb2.pdu", "smb2.hdr", "smb2.data",
    "smb3.pdu", "smb3.hdr", "smb3.data"];

const PREVIEW: usize = 4095;
// FrameList allocates three static slots and up to 256 dynamic
// slots. A stream uses the first slot for its entire lifetime.
const MAX_PENDING: usize = 3 + 256;

#[derive(Clone, Copy)]
pub struct Span<'a> {
    pub head: &'a [u8],
    pub gap: usize,
    pub tail: &'a [u8],
}

impl<'a> Span<'a> {
    pub fn new(data: &'a [u8]) -> Self { Self { head: data, gap: 0, tail: &[] } }
    fn len(self) -> usize { self.head.len() + self.gap + self.tail.len() }

    fn skip(self, n: usize) -> Self {
        if n <= self.head.len() { return Self { head: &self.head[n..], ..self } }
        let n = n - self.head.len();
        if n < self.gap { return Self { head: &[], gap: self.gap - n, tail: self.tail } }
        Self::new(self.tail.get(n - self.gap..).unwrap_or_default())
    }

    fn take(self, n: usize) -> Self {
        if n <= self.head.len() { return Self::new(&self.head[..n]) }
        let n = n - self.head.len();
        Self { head: self.head, gap: self.gap.min(n), tail: &self.tail[..n.saturating_sub(self.gap).min(self.tail.len())] }
    }

    fn preview(self, data: &mut Vec<u8>) {
        data.extend_from_slice(&self.head[..self.head.len().min(PREVIEW - data.len())]);
        if self.gap != 0 && data.len() < PREVIEW {
            let marker = format!("[{} bytes missing]", self.gap);
            data.extend_from_slice(&marker.as_bytes()[..marker.len().min(PREVIEW - data.len())]);
            data.extend_from_slice(&self.tail[..self.tail.len().min(PREVIEW - data.len())]);
        }
    }
}

// Standalone file records can outlive the TCP bytes that contained
// their header. Remember their frame coordinates, a logging preview,
// and the inspection overlap. A known gap stays out of both byte runs.
#[derive(Default)]
struct FileFrames {
    frames: Vec<(u64, &'static str, u64, usize)>,
    preview: Fragment,
    overlap: Fragment,
}

#[derive(Default)]
struct Fragment {
    head: Vec<u8>,
    missing: usize,
    tail: Vec<u8>,
}

impl Fragment {
    fn view(&self) -> Span<'_> {
        Span { head: &self.head, gap: self.missing, tail: &self.tail }
    }

    fn append(&mut self, bytes: &[u8], missing: usize) {
        if self.missing == 0 { self.head.extend_from_slice(bytes); }
        else { self.tail.extend_from_slice(bytes); }
        if missing != 0 {
            // As for a second gap in a queued NBSS record, do not
            // concatenate the surviving nonadjacent runs.
            self.missing += self.tail.len() + missing;
            self.tail.clear();
        }
    }

    fn last(span: Span) -> Self {
        let tail = span.skip(span.len().saturating_sub(2500));
        Self { head: tail.head.into(), missing: tail.gap, tail: tail.tail.into() }
    }
}

impl FileFrames {
    fn extend_preview(&mut self, bytes: &[u8], missing: usize) {
        // The innermost payload starts after NBSS and the SMB2 header.
        // Missing bytes contribute only a marker, not a run of zeros.
        let held = self.preview.head.len() + self.preview.tail.len();
        let room = (PREVIEW + 4 + 64).saturating_sub(held);
        if room != 0 { self.preview.append(&bytes[..room.min(bytes.len())], missing); }
    }
}

struct FramePart<'a> {
    id: u64,
    kind: &'static str,
    offset: u64,
    length: usize,
    preview: Span<'a>,
    data: Span<'a>,
    skipped: usize,
    complete: bool,
}

struct Report {
    kind: &'static str,
    id: u64,
    offset: u64,
    length: u64,
    data: Vec<u8>,
    matches: Vec<usize>,
    complete: bool,
    log: bool,
    waiting: bool,
}

// A growing NBSS record is presented repeatedly before consumption.
// IDs are fixed by the enabled frame types and the start of the record.
#[derive(Default)]
struct Partial {
    file: Option<Box<FileFrames>>,
    start: u64,
    available: usize,
    retained_from: u64,
    first_open: Option<u64>,
    logged: std::collections::BTreeSet<u64>,
    inspected: std::collections::BTreeMap<u64, usize>,
}

#[derive(Default)]
struct Side {
    next: u64,
    pending: Vec<Report>,
    partial: Option<Partial>,
    offered: u64,
    consumed: u64,
    needed: u64,
    updated: bool,
}

pub(super) struct Frames {
    enabled: [bool; 13],
    log: bool,
    inline: bool,
    sides: [Side; 2],
}

impl Frames {
    pub fn new(log: bool, inline: bool, rules: Selection<'_>) -> Option<Box<Self>> {
        let enabled = std::array::from_fn(|i| log || if i == 0 {
            rules.rules.iter().any(|r| r.stream_frame() == Some("smb"))
        } else {
            rules.smb().any(|(_, r)| r.smb_frame() == Some(TYPES[i]))
        });
        enabled.iter().any(|&b| b).then(|| Box::new(Self {
            log, inline, enabled, sides: std::array::from_fn(|_| Side { next: u64::from(enabled[0]) + 1, ..Default::default() })
        }))
    }

    fn frame(&mut self, context: (&Flow, Selection<'_>, bool), dir: usize, kind: usize, offset: u64, span: Span) {
        if !self.enabled[kind] { return }
        let kind = TYPES[kind];
        let side = &mut self.sides[dir];
        let id = side.next;
        if side.pending.len() + usize::from(self.enabled[0]) >= MAX_PENDING &&
                (side.partial.is_none() || !side.pending.iter().any(|report| report.id == id)) { return }
        side.next += 1;
        let (flow, rules, partial) = context;
        let complete = !partial || span.gap == 0;
        if !complete {
            if let Some(open) = &mut side.partial {
                open.first_open.get_or_insert(offset);
                if let Some(file) = &mut open.file {
                    file.frames.push((id, kind, offset, span.len()));
                }
            }
        }
        let data = if partial { Span::new(span.head) } else { span };
        self.present(flow, rules, dir, FramePart {
            id, kind, offset, length: span.len(), preview: data, data, skipped: 0, complete,
        });
    }

    fn present(&mut self, flow: &Flow, rules: Selection<'_>, dir: usize, part: FramePart) {
        let FramePart { id, kind, offset, length, preview, data: span, skipped, complete } = part;
        let side = &mut self.sides[dir];
        let queued = if side.partial.is_some() {
            side.pending.iter().position(|report| report.id == id)
        } else { None };
        let available = skipped + span.len();
        // Inline inspection overlaps the previous window by 2500
        // bytes. A growing WRITE may legitimately match again. Its
        // completed header, however, has already been inspected.
        let cursor = side.partial.as_ref().and_then(|p| p.inspected.get(&id)).copied().unwrap_or(0).max(skipped);
        let mut matches = Vec::new();
        if cursor < available && (complete || self.inline || available >= cursor + 2500) {
            let window = span.skip(cursor - skipped);
            // A complete span with a hole can also match its tail.
            // Never exclude it from the separate scalar checks.
            let mut candidates = crate::rules::FrameCandidates::new(flow, dir != 0, window.head);
            matches.extend(rules.smb().filter_map(|(idx, r)| {
                if r.smb_frame() == Some(kind) && window.gap == 0 && !candidates.allows(r) { return None }
                r.matches_smb_frame(flow, dir != 0, kind, window, complete, cursor).then_some(idx)
            }));
            if let Some(open) = &mut side.partial {
                let next = if complete { length } else if self.inline {
                    available.saturating_sub(2500)
                } else { available };
                open.inspected.insert(id, next);
            }
        }
        // A declared file transfer can span many inspections. Report
        // its prefix once the logger's window fills, even while detection
        // still needs the tail for an end-anchored match.
        let log = self.log && (complete || available >= 2500) &&
            side.partial.as_mut().is_none_or(|p| p.logged.insert(id));
        let waiting = self.log && !complete && !log &&
            side.partial.as_ref().is_some_and(|p| !p.logged.contains(&id));
        if !log && !waiting && matches.is_empty() && queued.is_none() { return }
        let mut data = Vec::new();
        if offset != 0 && side.partial.as_ref().is_some_and(|p| offset < p.retained_from) {
            // StreamReassembleLog cannot read a frame whose start has
            // already slid out of the contiguous stream buffer.
            if complete { data = format!("[{length} bytes missing]").into_bytes(); }
        } else {
            preview.preview(&mut data);
        }
        if let Some(i) = queued {
            let report = &mut side.pending[i];
            report.matches.extend(matches);
            report.log |= log;
            report.complete = complete;
            report.waiting = waiting;
            report.data = data;
        } else {
            side.pending.push(Report { kind, id, offset, length: length as u64, data, matches, complete, log, waiting });
        }
    }

    pub(super) fn oldest(&self, dir: usize) -> Option<u64> {
        self.sides[dir].partial.as_ref()?.first_open
    }

    pub fn offered(&mut self, dir: usize, offset: u64, data: &[u8], consumed: usize) {
        if !self.enabled[0] { return }
        let side = &mut self.sides[dir];
        let end = offset + data.len() as u64;
        if end <= side.offered || end < side.needed { return }
        side.offered = end;
        side.consumed = side.consumed.max(offset + consumed as u64);
        side.updated = true;
        let rest = &data[consumed..];
        // Buffer through the NBSS header, then through the minimum
        // partial file inspection or the full record. File transfers
        // that already consumed the prefix get every new slice.
        let need = if rest.is_empty() || side.consumed == end {
            0
        } else if rest.len() < 4 {
            4
        } else {
            let n = (u32::from_be_bytes(rest[..4].try_into().unwrap()) & 0xffffff) as usize + 4;
            if rest.len() < 512 { n.min(512) } else { n }
        };
        side.needed = offset + (consumed + need) as u64;
    }

    pub fn partial(&mut self, flow: &Flow, rules: Selection<'_>, dir: usize, offset: u64,
                   data: &[u8], remaining: usize) {
        let side = &mut self.sides[dir];
        if side.partial.as_ref().is_none_or(|p| p.start != offset) {
            side.partial = Some(Partial { start: offset, ..Default::default() });
        }
        let open = side.partial.as_mut().unwrap();
        if data.len() <= open.available { return }
        open.available = data.len();
        open.first_open = None;
        side.consumed = offset + data.len() as u64;
        let first = side.next;
        // Use the declared lengths to slice the PDU. The missing suffix
        // is pending data, distinct from a confirmed hole in record().
        self.inspect((flow, rules, true), dir, offset, Span { head: data, gap: remaining, tail: &[] });
        self.sides[dir].next = first;
    }

    pub(super) fn start_file(&mut self, flow: &Flow, rules: Selection<'_>, dir: usize,
                             offset: u64, data: &[u8], remaining: usize) {
        let mut file = Box::<FileFrames>::default();
        file.extend_preview(data, 0);
        file.overlap = Fragment::last(Span::new(data));
        let side = &mut self.sides[dir];
        side.partial = Some(Partial { start: offset, available: data.len(), file: Some(file),
            ..Default::default() });
        self.inspect((flow, rules, true), dir, offset, Span { head: data, gap: remaining, tail: &[] });
    }

    pub(super) fn continue_file(&mut self, flow: &Flow, rules: Selection<'_>, dir: usize,
                                bytes: &[u8], missing: usize, complete: bool) {
        let Some(open) = &mut self.sides[dir].partial else { return };
        let Some(mut file) = open.file.take() else { return };
        let start = open.start;
        let base = open.available - file.overlap.view().len();
        open.available += bytes.len() + missing;
        file.extend_preview(bytes, missing);
        file.overlap.append(bytes, missing);
        for &(id, kind, offset, length) in &file.frames {
            let pos = (offset - start) as usize;
            self.present(flow, rules, dir, FramePart {
                id, kind, offset, length, complete,
                preview: file.preview.view().skip(pos),
                data: file.overlap.view().skip(pos.saturating_sub(base)),
                skipped: base.saturating_sub(pos),
            });
        }
        if complete {
            self.sides[dir].partial = None;
        } else if let Some(open) = &mut self.sides[dir].partial {
            file.overlap = Fragment::last(file.overlap.view());
            open.file = Some(file);
        }
    }

    pub fn record(&mut self, flow: &Flow, rules: Selection<'_>, dir: usize, offset: u64, span: Span) {
        let side = &mut self.sides[dir];
        if side.partial.as_ref().is_some_and(|p| p.start != offset) { side.partial = None; }
        self.inspect((flow, rules, false), dir, offset, span);
        self.sides[dir].partial = None;
    }

    fn inspect(&mut self, context: (&Flow, Selection<'_>, bool), dir: usize, offset: u64, span: Span) {
        self.frame(context, dir, 1, offset, span);
        self.frame(context, dir, 2, offset, span.take(4));
        let mut pdu = span.skip(4);
        let mut start = offset + 4;
        self.frame(context, dir, 3, start, pdu);
        while pdu.head.len() >= 4 {
            let (kind, size) = match &pdu.head[..4] {
                b"\xffSMB" => (4, 32),
                b"\xfeSMB" => (7, 64),
                b"\xfdSMB" => (10, 52),
                _ => break,
            };
            let mut len = pdu.len();
            if kind == 10 && pdu.gap == 0 {
                let Ok((rest, _)) = super::smb3::parse_smb3_transform_record(pdu.head) else { break };
                len = pdu.head.len() - rest.len();
            }
            if kind == 7 && pdu.head.len() >= 24 {
                let next = u32::from_le_bytes(pdu.head[20..24].try_into().unwrap()) as usize;
                if next >= size && next < len { len = next; }
            }
            let this = pdu.take(len);
            self.frame(context, dir, kind, start, this);
            if len >= size { self.frame(context, dir, kind + 1, start, this.take(size)); }
            if len > size { self.frame(context, dir, kind + 2, start + size as u64, this.skip(size)); }
            start += len as u64;
            pdu = pdu.skip(len);
        }
    }

    // A partial WRITE handed to a named pipe can consume the first
    // slice before the rest of the NBSS record arrives. Keep only the
    // contiguous preview needed for each outstanding frame.
    pub fn extend_previews(&mut self, dir: usize, offset: u64, data: &[u8]) {
        for report in self.sides[dir].pending.iter_mut().filter(|r| r.waiting) {
            let next = report.offset + report.data.len() as u64;
            let limit = report.length.min(PREVIEW as u64) as usize;
            if next < offset || next >= offset + data.len() as u64 || report.data.len() >= limit { continue }
            let tail = &data[(next - offset) as usize..];
            report.data.extend_from_slice(&tail[..tail.len().min(limit - report.data.len())]);
        }
    }

    pub fn flush(&mut self, dir: usize, packet: &mut Inspection<'_, impl Sink>, closed: bool, stopped: bool) -> io::Result<()> {
        let ready = self.sides.iter().any(|side| side.consumed != 0);
        let side = &mut self.sides[dir];
        let reverse = dir != 0;
        let stream = if self.enabled[0] && ((side.updated && ready) || closed || stopped) {
            side.updated = false;
            let end = if stopped { packet.number.map(End::ParserError) }
                else { closed.then(|| packet.number.map_or(End::Timeout, End::Ack)) };
            crate::frames::inspect_stream_at(packet.flow, dir, "smb", end,
                Some(side.consumed), packet.rules.rules.iter().enumerate())
        } else {
            if self.enabled[0] && self.inline {
                if let Some(stream) = &mut packet.flow.streams[dir] {
                    stream.slide_preview(packet.flow.progress[1 - dir].last_ack(), side.consumed);
                }
            }
            None
        };
        // Frame completion is based on received bytes, including
        // unacknowledged data. Only acknowledged data was inspected.
        if let Some(stream) = &packet.flow.streams[dir] {
            let end = stream.consumed + stream.frame_pending(packet.flow, dir).len() as u64;
            for report in &mut side.pending {
                if report.offset + report.length <= end {
                    report.complete = true;
                    if report.data.is_empty() && report.length > 0 {
                        report.data = format!("[{} bytes missing]", report.length).into_bytes();
                    }
                    if closed && report.waiting {
                        report.log = true;
                        report.waiting = false;
                    }
                }
            }
        }
        // Alert queues are ordered by rule, then by frame position.
        let mut alerts = Vec::new();
        if let Some(view) = &stream {
            view.log_frame(packet.flow, packet.number, packet.output)?;
            alerts.extend(view.matches.iter().map(|&rank| (rank, None)));
        }
        for (i, report) in side.pending.iter().enumerate() {
            let frame = Frame { kind: report.kind, id: report.id, offset: report.offset, length: report.length,
                complete: report.complete, tx: None, bytes: &report.data };
            if report.log {
                packet.output.application_frame(Event { flow: packet.flow, protocol: "smb", number: packet.number,
                    reverse, frame, rule: None })?;
            }
            alerts.extend(report.matches.iter().map(|&rank| (rank, Some(i))));
        }
        alerts.sort_unstable();
        // Several peer ACKs may have extended the same PDU before the
        // next inspection packet. Deliver only one match per rule and ID.
        alerts.dedup();
        for (index, i) in alerts {
            let Some(i) = i else {
                if let Some(view) = &stream {
                    view.alert(packet.flow, packet.number, &packet.rules.rules[index], packet.counts, packet.output)?;
                }
                continue
            };
            let report = &side.pending[i];
            let Some(rule) = packet.rules.rules.get(index).filter(|r|
                r.smb_frame() == Some(report.kind) || r.related_frame("smb") == Some(report.kind)) else { continue };
            if !rule.frame_alert(packet.flow, reverse, packet.counts) { continue }
            let frame = Frame { kind: report.kind, id: report.id, offset: report.offset, length: report.length,
                complete: report.complete, tx: None, bytes: &report.data };
            packet.output.application_frame(Event { flow: packet.flow, protocol: "smb", number: packet.number,
                reverse, frame, rule: Some(rule) })?;
        }
        side.pending.retain_mut(|report| {
            report.matches.clear();
            report.waiting && !closed
        });
        if let Some(open) = &mut side.partial {
            // FrameLeftEdge retains 2500 bytes of an in-progress frame
            // after inspection. The parser can still need the full PDU.
            let mut left = open.start + open.available.saturating_sub(2500) as u64;
            if let Some(stream) = &packet.flow.streams[dir] {
                if let Some((seq, ack)) = stream.base_seq().zip(packet.flow.progress[1 - dir].last_ack()) {
                    left = left.min(stream.consumed.saturating_add_signed(i64::from(ack.wrapping_sub(seq) as i32)));
                }
            }
            open.retained_from = open.retained_from.max(left);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::Rule;

    #[test]
    fn partial_write_reports_prefix_once_and_waits_for_the_end_anchor() {
        let flow = crate::legacy::tcp_flow(445);
        let rules = [
            Rule::parse(r#"alert smb any any -> any any (frame:smb2.pdu; content:"|fe|SMB"; startswith; sid:1;)"#).unwrap(),
            Rule::parse(r#"alert smb any any -> any any (frame:smb2.pdu; content:"tail"; endswith; sid:2;)"#).unwrap(),
            Rule::parse(r#"alert smb any any -> any any (frame:smb2.data; content:!"absent"; sid:3;)"#).unwrap(),
        ];
        let rules = Selection::from(&rules[..]);
        let mut frames = Frames::new(false, false, rules).unwrap();
        let mut data = vec![0; 3104];
        data[4..8].copy_from_slice(b"\xfeSMB");
        data[2500..2504].copy_from_slice(b"tail");
        data[3100..].copy_from_slice(b"tail");
        frames.partial(&flow, rules, 0, 10, &data[..512], 2592);
        assert!(frames.sides[0].pending.is_empty());
        frames.partial(&flow, rules, 0, 10, &data[..2504], 600);
        let first = &frames.sides[0].pending[0];
        assert_eq!((first.id, first.length, first.complete), (1, 3100, false));
        assert_eq!(first.matches, [0]);
        assert_eq!(first.data, data[4..2504]);
        frames.sides[0].pending.clear();
        frames.partial(&flow, rules, 0, 10, &data[..3080], 24);
        assert!(frames.sides[0].pending.is_empty());
        frames.record(&flow, rules, 0, 10, Span::new(&data));
        let side = &frames.sides[0];
        assert_eq!(side.next, 3);
        assert_eq!(side.pending[0].matches, [1]);
        assert_eq!(side.pending[1].matches, [2]);
        assert!(side.pending.iter().all(|report| report.complete));
    }

    #[test]
    fn streamed_write_keeps_the_declared_ranges_until_the_last_fragment() {
        let flow = crate::legacy::tcp_flow(445);
        let rules = [
            Rule::parse(r#"alert smb any any -> any any (frame:smb2.pdu; content:"|fe|SMB"; startswith; sid:1;)"#).unwrap(),
            Rule::parse(r#"alert smb any any -> any any (frame:smb2.data; content:"done"; endswith; sid:2;)"#).unwrap(),
        ];
        let rules = Selection::from(&rules[..]);
        for inline in [false, true] {
            let mut frames = Frames::new(false, inline, rules).unwrap();
            let mut start = [0; 3100];
            start[4..8].copy_from_slice(b"\xfeSMB");
            frames.start_file(&flow, rules, 0, 50, &start, 10004);
            assert_eq!(frames.sides[0].pending[0].matches, [0]);
            assert_eq!(frames.oldest(0), Some(54));
            frames.sides[0].pending.clear();
            frames.continue_file(&flow, rules, 0, &[0; 10000], 0, false);
            let file = frames.sides[0].partial.as_ref().unwrap().file.as_ref().unwrap();
            assert_eq!(file.overlap.view().len(), 2500);
            assert_eq!(file.preview.view().len(), PREVIEW + 68);
            assert!(frames.sides[0].pending.is_empty());
            frames.continue_file(&flow, rules, 0, b"done", 0, true);
            let report = &frames.sides[0].pending[0];
            assert_eq!((report.id, report.offset, report.length), (2, 118, 13036));
            assert_eq!(report.matches, [1]);
            assert!(report.complete);
            assert_eq!(frames.sides[0].next, 3);
            assert_eq!(frames.oldest(0), None);
        }
    }

    #[test]
    fn missing_file_bytes_never_consume_the_frame_preview() {
        let mut file = FileFrames::default();
        file.extend_preview(&[b'a'; 2800], 9000);
        file.extend_preview(b"tail", 0);
        let mut rendered = Vec::new();
        file.preview.view().preview(&mut rendered);
        assert!(rendered.ends_with(b"[9000 bytes missing]tail"));
        assert_eq!(file.preview.view().len(), 11804);
    }

    #[test]
    fn inline_overlap_keeps_the_start_anchor_until_it_slides_out() {
        let flow = crate::legacy::tcp_flow(445);
        let rules = [
            Rule::parse(r#"alert smb any any -> any any (frame:smb2.pdu; content:"|fe|SMB"; startswith; sid:1;)"#).unwrap(),
            Rule::parse(r#"alert smb any any -> any any (frame:smb2.hdr; content:"|fe|SMB"; sid:2;)"#).unwrap(),
        ];
        let rules = Selection::from(&rules[..]);
        let mut frames = Frames::new(false, true, rules).unwrap();
        let mut data = vec![0; 4000];
        data[4..8].copy_from_slice(b"\xfeSMB");
        frames.partial(&flow, rules, 0, 0, &data[..1460], 2540);
        assert_eq!(frames.sides[0].pending.len(), 2);
        frames.sides[0].pending.clear();
        frames.partial(&flow, rules, 0, 0, &data[..2920], 1080);
        assert_eq!(frames.sides[0].pending.len(), 1);
        assert_eq!(frames.sides[0].pending[0].matches, [0]);
        frames.sides[0].pending.clear();
        frames.record(&flow, rules, 0, 0, Span::new(&data));
        assert!(frames.sides[0].pending.is_empty());
    }

    #[test]
    fn pipe_write_keeps_only_the_contiguous_nbss_preview() {
        let flow = crate::legacy::tcp_flow(445);
        let mut frames = Frames::new(true, false, Default::default()).unwrap();
        let mut data = [0; 604];
        data[4..8].copy_from_slice(b"\xfeSMB");
        data[600..].copy_from_slice(b"tail");
        frames.partial(&flow, Default::default(), 0, 10, &data[..512], 92);
        frames.extend_previews(0, 590, &data[580..]);
        assert_eq!(frames.sides[0].pending[0].data.len(), 512);
        frames.extend_previews(0, 510, &data[500..590]);
        frames.extend_previews(0, 600, &data[590..]);
        frames.extend_previews(0, 614, b"more");
        let pending = &frames.sides[0].pending;
        assert_eq!(pending.len(), 6);
        assert_eq!(pending[0].data, data);
        assert_eq!(pending[1].data, data[..4]);
        assert_eq!(pending[5].data, data[68..]);
        frames.record(&flow, Default::default(), 0, 10, Span::new(&data));
        let pending = &frames.sides[0].pending;
        assert_eq!(pending.len(), 6);
        assert!(pending.iter().all(|p| p.complete && !p.waiting));
    }

    #[test]
    fn transform_frames_stop_at_each_declared_extent() {
        let flow = crate::legacy::tcp_flow(445);
        let mut frames = Frames::new(true, false, Default::default()).unwrap();
        let mut data = vec![0, 0, 0, 111];
        for n in [3, 4] {
            let mut record = [0; 52];
            record[..4].copy_from_slice(b"\xfdSMB");
            record[36] = n;
            data.extend_from_slice(&record);
            data.extend_from_slice(&[0; 4][..n as usize]);
        }
        frames.record(&flow, Default::default(), 0, 0, Span::new(&data));
        let got: Vec<_> = frames.sides[0].pending.iter().filter(|f| f.kind.starts_with("smb3."))
            .map(|f| (f.kind, f.offset, f.length)).collect();
        assert_eq!(got, [("smb3.pdu", 4, 55), ("smb3.hdr", 4, 52), ("smb3.data", 56, 3),
            ("smb3.pdu", 59, 56), ("smb3.hdr", 59, 52), ("smb3.data", 111, 4)]);
    }

    #[test]
    fn frame_slicing_counts_the_hole_but_never_matches_its_marker() {
        let input = Span { head: b"header123", gap: 9, tail: b"45" };
        let data = input.skip(6);
        let mut preview = Vec::new();
        data.preview(&mut preview);
        assert_eq!(data.len(), 14);
        assert_eq!(preview, b"123[9 bytes missing]45");
        assert_eq!(data.take(7).gap, 4);
        assert_eq!(data.skip(13).head, b"5");
    }
}
