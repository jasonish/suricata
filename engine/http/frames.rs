//! Keep HTTP transaction inspection independent of TCP frame delivery.
//! HTP owns the message bytes. A passive ACK may parse more than one
//! message before the next packet in that direction can report them.
use super::{Event, Flow, Selection, Sink, State, Stats};
use crate::frames::{End, Event as FrameEvent, Frame};
use crate::stream::frame::{PREVIEW, WINDOW};
use std::io;
use suricata_htp::native::Frame as Message;

#[derive(Clone, Copy)]
pub struct Alert<'a> {
    pub frame: Frame<'a>,
    pub first_part: usize,
}

#[derive(Default)]
pub(super) struct Delivery {
    pub(super) log: bool,
    pub(super) stream: bool,
    pub(super) sides: [Side; 2],
}

#[derive(Default)]
pub(super) struct Side {
    pub(super) updated: bool,
    pub(super) replayed: bool,
    pub(super) base: u64,
    pub(super) done: bool,
    next: usize,
    serial: u64,
    pending: std::collections::BTreeMap<usize, Pending>,
    left: u64,
    oldest: Option<u64>,
    gap_end: u64,
    awaiting_gap: bool,
    reset_limit: Option<u64>,
}

struct Pending {
    serial: u64,
    progress: usize,
    logged: bool,
}

impl Side {
    pub(super) fn pending(&self, id: usize) -> bool {
        !self.done && (self.pending.contains_key(&id) || id >= self.next && (self.base != 0 || self.replayed))
    }
}

struct Report<'a> {
    message: &'a Message,
    data: std::borrow::Cow<'a, [u8]>,
    tx: usize,
    id: u64,
    offset: u64,
    start: Option<usize>,
    log: bool,
    complete: bool,
    length: u64,
    preview: Vec<u8>,
}

impl Report<'_> {
    fn frame(&self, reverse: bool) -> Frame<'_> {
        Frame { kind: if reverse { "response" } else { "request" }, id: self.id,
            offset: self.offset, length: self.length,
            bytes: &self.preview, complete: self.complete, tx: Some(self.tx as u64) }
    }
}

// A gap longer than a body can push the next frame's end past
// its own message bytes. Use the actual stream there, without
// copying or supplying the missing bytes to a content matcher.
fn contiguous<'a>(message: &'a Message, stream: Option<&'a Message>, length: usize) -> &'a [u8] {
    if message.missing_prefix && message.gaps.is_empty() {
        if let Some(stream) = stream {
            let mut start = message.offset;
            let mut stop = stream.data.len();
            for &(at, gap) in &stream.gaps {
                if at > start { stop = at; break }
                start = start.saturating_sub(gap);
            }
            if let Some(region) = stream.data.get(start..stop) {
                if region.len() >= message.data.len() {
                    return &region[..region.len().min(length)]
                }
            }
        }
    }
    &message.data[..message.data.len().min(length)]
}

#[derive(Clone, Copy)]
struct PreviewWindow {
    left: u64,
    ack: u64,
    sparse: bool,
}

fn preview(window: PreviewWindow, data: &[u8], holes: &[(usize, usize)],
        length: usize, complete: bool, start: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    let available = (window.ack.saturating_sub(start) as usize).min(length);
    let mut holes = holes.iter().peekable();
    let mut cursor = 0;
    let mut gaps = 0;
    if window.left > start {
        // An ordinary buffer cannot seek behind its base. A sparse
        // buffer can find the next retained block instead, even for
        // a frame with a nonzero start.
        if !window.sparse && start != 0 {
            if complete { bytes.extend_from_slice(format!("[{length} bytes missing]").as_bytes()); }
            return bytes
        }
        let mut missing = (window.left - start) as usize;
        // Offsets in the HTP buffer exclude missing ranges. Coalesce
        // any holes before the first surviving byte into one marker.
        while let Some(&&(offset, gap)) = holes.peek() {
            if offset + gaps > missing { break }
            gaps += gap;
            missing = missing.max(offset + gaps);
            holes.next();
        }
        if available <= missing {
            if complete { bytes.extend_from_slice(format!("[{length} bytes missing]").as_bytes()); }
            return bytes
        }
        bytes.extend_from_slice(format!("[{missing} bytes missing]").as_bytes());
        cursor = missing - gaps;
    }
    for &(offset, gap) in holes {
        let end = offset.min(available.saturating_sub(gaps));
        if end > cursor {
            let n = (end - cursor).min(PREVIEW - bytes.len());
            bytes.extend_from_slice(&data[cursor..cursor + n]);
            cursor = end;
        }
        if bytes.len() == PREVIEW || available <= gaps + offset { break }
        if available <= gaps + offset + gap {
            if complete {
                let marker = format!("[{} bytes missing]", length - gaps - offset);
                bytes.extend_from_slice(&marker.as_bytes()[..marker.len().min(PREVIEW - bytes.len())]);
            }
            return bytes
        }
        let marker = format!("[{gap} bytes missing]");
        bytes.extend_from_slice(&marker.as_bytes()[..marker.len().min(PREVIEW - bytes.len())]);
        gaps += gap;
    }
    let end = data.len().min(available.saturating_sub(gaps));
    if cursor < end {
        let n = (end - cursor).min(PREVIEW - bytes.len());
        bytes.extend_from_slice(&data[cursor..cursor + n]);
    }
    if complete && available < length && bytes.len() < PREVIEW {
        let marker = format!("[{} bytes missing]", length - available);
        bytes.extend_from_slice(&marker.as_bytes()[..marker.len().min(PREVIEW - bytes.len())]);
    }
    bytes
}

impl State {
    pub(crate) fn oldest_frame(&self, dir: usize) -> Option<u64> {
        let side = &self.frames.as_ref()?.sides[dir];
        if side.done { None } else { side.oldest }
    }

    // A complete message can span several runs. The frame is
    // logged once but survives until the first contiguous run reaches
    // its end or TCP slides past it. A peer FIN cannot prune this side.
    pub(super) fn retained_frame(&self, flow: &Flow, dir: usize) -> bool {
        let Some(batch) = &self.frames else { return false };
        let side = &batch.sides[dir];
        !side.done && (side.awaiting_gap || side.gap_end != 0 &&
            flow.session.segments.as_ref().is_some_and(|s|
                s.retained_length(dir) != 0 && s.left_edge(dir) < side.gap_end))
    }

    // The TCP reset advances sequence tracking without supplying any
    // more acknowledged input to HTP's final completion callback.
    pub(crate) fn before_reset(&mut self, progress: &[crate::stream_size::Progress; 2]) {
        let Some(batch) = &mut self.frames else { return };
        for (dir, side) in batch.sides.iter_mut().enumerate() {
            side.reset_limit = progress[dir].isn().zip(progress[1 - dir].last_ack()).map(|(isn, ack)|
                u64::from(ack.wrapping_sub(isn).saturating_sub(1)));
        }
    }

    pub(super) fn deliver_frames(&mut self, flow: &mut Flow, dir: usize, trigger: Option<crate::stream::Trigger>,
            rules: Selection<'_>, counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
        let Some(batch) = self.frames.as_mut() else { return Ok(()) };
        let number = trigger.map(|t| t.number);
        // A passive flow drop clears both application update flags.
        // A clean FIN exchange can still flush the stream frame on
        // the final ACK. Otherwise wait for timeout delivery.
        let final_ack = self.closed && flow.session.previous != Some("closed") &&
            flow.flags.iter().all(|f| f & 5 == 1);
        if number.is_some() && flow.passive_drop && !final_ack { return Ok(()) }
        let side = &mut batch.sides[dir];
        if side.done { return Ok(()) }
        if dir == 0 && self.request_probe == super::RequestProbe::Retry &&
                flow.streams[0].as_ref().is_some_and(|s| s.consumed == 0) {
            // Detection has not released a request to HTP yet. An ACK
            // can close the peer without opening a client stream frame.
            if number.is_none() {
                if let Some(stream) = &mut flow.streams[0] { stream.take_frame(); }
                side.done = true;
            }
            return Ok(())
        }
        // The response identified HTTP after the peer had already
        // reset its closed request stream. It has no request frames.
        if dir == 0 && self.request_probe == super::RequestProbe::Exhausted &&
                (self.defer_response || self.reset_eof && self.response_prefix.is_empty()) {
            if let Some(stream) = &mut flow.streams[0] { stream.take_frame(); }
            side.done = true;
            return Ok(())
        }
        if self.inline && number.is_some() && self.closed && flow.session.previous == Some("closed") {
            return Ok(())
        }
        let reverse = dir == 1;
        let switched = number.is_none() && flow.protocol_switching;
        let end = match number {
            None if switched => Some(End::Encrypted),
            None => Some(End::Timeout),
            // A late peer reset releases the message frames. Match the
            // remaining stream bytes without claiming a final length.
            Some(_) if !self.inline && flow.session.previous == Some("closed") &&
                flow.session.received_reset(dir) => Some(End::Partial),
            Some(n) if self.closed || (self.reset_eof || flow.session.received_reset(1 - dir)) &&
                flow.tcp_state == "closed" ||
                !reverse && self.defer_response && flow.state() == "closed" => Some(End::Ack(n)),
            _ => None,
        };
        let closed = end.is_some();
        let Some(stream) = &mut flow.streams[dir] else { return Ok(()) };
        let retired = !switched && stream.at_depth() && flow.progress[dir].at_depth();
        if retired && closed && number.is_some() { return Ok(()) }
        // A parser error can leave the entire opposite direction
        // undelivered. The pending TCP bytes never opened HTTP frames.
        if self.tx_before_error.is_some() && (stream.consumed == side.base || !self.inline && !side.updated) {
            return Ok(())
        }
        // A parser failure disables new frame matches even if HTP
        // consumed the last input. Previously opened logs still flush.
        let rules = if self.tx_before_error.is_some() { Selection::default() } else { rules };
        let consumed = stream.consumed;
        if let Some(history) = flow.payloads.as_mut().filter(|_| batch.stream) {
            history.frame_progress(dir, consumed, Some(side.base));
        }
        let last = flow.progress[1 - dir].last_ack();
        // A gap before a message extends the declared frame. A
        // later ACK can release it before HTP receives more input.
        if !std::mem::take(&mut side.updated) && !closed &&
                (self.inline || !side.awaiting_gap || !self.updates.pending(dir)) {
            stream.slide_frame(last);
            return Ok(())
        }
        let ack = stream.base_seq().zip(last).map_or(stream.consumed, |(seq, ack)|
            stream.consumed.saturating_add_signed(i64::from(ack.wrapping_sub(seq) as i32)));
        let received = stream.consumed + stream.pending().len() as u64;
        let retained = flow.session.segments.as_ref().filter(|s| s.retained_length(dir) != 0);
        let left = retained.map_or(side.left, |s| s.left_edge(dir));
        let queued_end = retained.map_or(received, |s| received.max(left + s.retained_length(dir)));
        side.awaiting_gap = false;
        let contiguous_end = retained.map(|s| s.contiguous_end(dir));
        let window = PreviewWindow { left, ack, sparse: retained.is_some_and(|s| s.sparse(dir)) };
        // Prune completed frames before sliding the TCP window. A
        // slide can uncover another run, but only a later delivery
        // can use its contiguous edge to finish the frame.
        if contiguous_end.is_some_and(|end| end >= side.gap_end) { side.gap_end = 0; }
        side.left = left.max(stream.consumed.saturating_sub(WINDOW).min(ack));
        side.done = closed;
        side.replayed = false;
        let discarded = retired && closed;
        let view = if discarded && !stream.pending_preview() {
            stream.take_frame();
            None
        } else if discarded {
            crate::frames::inspect_stream_at(flow, dir, "http", Some(End::LastPartial),
                Some(0), rules.http_frame_rules())
        } else {
            crate::frames::inspect_stream_end(flow, dir, "http", end, rules.http_frame_rules())
        };
        // An inline raw search retains its window across a gap. The
        // completed frame stays available for the next delivery until
        // that window releases the first run.
        let raw_gap = self.inline && flow.gap[dir] &&
            flow.raw.as_ref().is_some_and(|r| r.raw_group(dir)) &&
            contiguous_end.is_some_and(|end| end < received);
        let mut oldest = None;
        let mut reports = Vec::new();
        let stream_message = self.parser.stream_frame(reverse);
        let active = (self.next..self.parser.count()).filter_map(|id|
            self.parser.get(id)?.frame(reverse).map(|frame| (id, frame)));
        for (id, message) in self.parser.deferred_frames(reverse).chain(active) {
            // A response can create an HTP transaction without a
            // corresponding request frame. IDs count frames per side.
            let resumed = side.pending.contains_key(&id);
            let mut pending = if let Some(pending) = side.pending.remove(&id) {
                pending
            } else {
                if id < side.next { continue }
                side.next = id + 1;
                if side.pending.len() + reports.len() + usize::from(batch.stream) >= 259 { continue }
                side.serial += 1;
                Pending { serial: side.serial, progress: 0, logged: false }
            };
            // Closing HTP can run the completion callback with no
            // further input for capture(). Inspect parser progress too.
            let finished = self.parser.get(id).is_some_and(|tx| if reverse {
                tx.progress().1 == super::HtpResponseProgress::COMPLETE
            } else { tx.progress().0 == super::HtpRequestProgress::COMPLETE });
            let offset = side.base + message.offset as u64;
            let trailing = message.ends_in_gap() || message.skipped != 0;
            if resumed && trailing && (contiguous_end.is_some_and(|end|
                    end >= offset + (message.length + message.skipped) as u64) || left >= offset + message.data.len() as u64) {
                continue
            }
            if discarded {
                // The parser can complete on EOF after TCP discarded
                // the region. EVE has only the open frame's offset.
                if batch.log && !pending.logged {
                    let length = if message.complete {
                        message.length as u64 + if message.offset == 0 { side.base } else { 0 }
                    } else { 0u64.wrapping_sub(offset) };
                    reports.push(Report { message, data: std::borrow::Cow::Borrowed(&[]), offset, tx: id,
                        id: pending.serial + u64::from(batch.stream), start: None, log: true,
                        complete: false, length, preview: Vec::new() });
                }
                continue
            }
            // The first HTP completion callback after CONNECT measures
            // from the start of the TCP stream. Later messages measure
            // from the preceding completion in this direction.
            // On a 101 handoff the request has a known end. The open
            // response frame extends to the receive edge, including
            // bytes after HTP stopped consuming the response.
            let upgrade = switched && self.parser.get(id).is_some_and(|tx|
                super::h2c(tx) || super::websocket_upgrade(tx));
            let declared = if upgrade { !reverse && message.complete }
                else { (message.complete || finished) && !(switched && !reverse) };
            let mut length = message.length;
            if declared { length += message.skipped; }
            if declared && message.offset == 0 { length += side.base as usize; }
            if !declared { length = length.max(received.saturating_sub(offset) as usize); }
            if closed && !switched && !self.inline && !message.complete && !flow.gap[dir] && side.base == 0 {
                // When the final slice closes a body, the callback's
                // consumed count is relative to the empty EOF input.
                let limit = side.reset_limit.filter(|_| flow.tcp_state == "closed").unwrap_or(ack);
                length = length.min(limit.saturating_sub(offset) as usize);
            }
            // In IDS a short message waits for the peer ACK. Once a
            // full window is acknowledged, inspection can see the
            // declared end in a later block before HTP consumes it.
            let edge = if message.skipped == 0 { received }
                else if self.inline || ack >= offset + WINDOW { queued_end }
                else { queued_end.min(ack) };
            let complete = declared && offset + length as u64 <= edge;
            if !complete {
                oldest.get_or_insert(offset);
                side.awaiting_gap |= message.skipped != 0;
            } else if flow.gap[dir] && contiguous_end.is_some_and(|end| end < offset + length as u64) {
                side.gap_end = side.gap_end.max(offset + length as u64);
            }
            let mut data = std::borrow::Cow::Borrowed(contiguous(message, stream_message, length));
            if upgrade && reverse && length > message.length && message.gaps.is_empty() {
                if let Some(stream) = flow.streams[dir].as_ref() {
                    let tail = stream.pending();
                    data.to_mut().extend_from_slice(&tail[..tail.len().min(length - message.length)]);
                }
            }
            let available = data.len();
            let progress = pending.progress;
            let updated = available > progress &&
                (complete || self.inline || available - progress >= WINDOW as usize || closed && !declared);
            let log = batch.log && !pending.logged && (closed || complete || message.length >= WINDOW as usize);
            if updated || log {
                let preview_window = if message.skipped != 0 {
                    PreviewWindow { ack: ack.min(offset + message.length as u64), ..window }
                } else { window };
                let mut preview = preview(preview_window, &data, &message.gaps, length, complete, offset);
                if !upgrade && message.skipped == 0 && length > message.length && ack > offset + message.length as u64 {
                    let extra = length.min((ack - offset) as usize) - message.length;
                    let start = message.offset + message.length;
                    if let Some(rest) = self.parser.stream_frame(reverse).filter(|s| s.gaps.is_empty())
                            .and_then(|s| s.data.get(start..)).filter(|s| !s.is_empty()) {
                        preview.extend_from_slice(&rest[..extra.min(rest.len()).min(PREVIEW - preview.len())]);
                    } else if let Some(stream) = flow.streams[dir].as_ref() {
                        preview.extend_from_slice(&stream.pending()[..extra.min(stream.pending().len())
                            .min(PREVIEW - preview.len())]);
                    }
                }
                if let Some(&(gap, _)) = message.gaps.first().filter(|_| !complete) {
                    length = gap;
                }
                // Unknown-length frames use the first contiguous edge.
                // Only the serialized length uses unsigned subtraction.
                let length = if let Some(end) = contiguous_end.filter(|_| !declared && flow.gap[dir]) {
                    end.wrapping_sub(offset)
                } else if !declared && message.missing_prefix {
                    if resumed && !batch.stream {
                        // A stream frame pins the first region. Without
                        // it the hole falls off after this delivery.
                        received.saturating_sub(offset)
                    } else {
                        stream_message.and_then(|s| s.gaps.first()).map_or(length as u64,
                            |g| (g.0 as u64).wrapping_sub(message.offset as u64))
                    }
                } else { length as u64 };
                reports.push(Report { message, data, offset, tx: id, id: pending.serial + u64::from(batch.stream),
                    start: updated.then_some(progress), log, complete, length, preview });
            }
            // An inline frame ending in a hole remains eligible for
            // inspection. It has already logged its one record.
            let end_seen = message.skipped != 0 && flow.session.segments.as_ref()
                .is_some_and(|s| s.covered_end(dir, offset + length as u64));
            if !closed && (!complete || (batch.stream && self.inline || raw_gap) && trailing && !end_seen) {
                if updated {
                    pending.progress = if self.inline { available.saturating_sub(WINDOW as usize) } else { available };
                }
                pending.logged |= log;
                side.pending.insert(id, pending);
            }
        }
        side.oldest = oldest;
        if let Some(history) = flow.payloads.as_mut().filter(|_| !batch.stream) {
            history.frame_progress(dir, consumed, oldest);
        }
        // Packet and HTTP captures are published after frame inspection.
        // Keep only the logger view until the packet variables are final.
        if rules.packet_captures() { output.defer_frames()?; }
        let mut candidates = crate::rules::FrameBatch::new(flow, reverse);
        for (rank, rule) in rules.http_frame_rules() {
            if let Some(stream) = view.as_ref().filter(|v| v.matched(rank)) {
                stream.alert(flow, number, rule, counts, output)?;
            }
            if rule.http_message_frame() != Some(reverse) { continue }
            for report in reports.iter().rev() {
                let Some(start) = report.start else { continue };
                let frame = report.message;
                let matched = if frame.gaps.is_empty() {
                    let bytes = &report.data[start..];
                    candidates.allows(rule, report.id, bytes) &&
                        rule.matches_frame_window(flow, reverse, bytes, start)
                } else {
                    rule.matches_http_regions(flow, reverse, frame, start)
                };
                if !matched || !rule.transaction_alert(flow, reverse, counts, report.tx) { continue }
                let expired = self.logged > report.tx &&
                    (self.inline && frame.ends_in_gap() || frame.missing_prefix ||
                        side.base != 0 && !report.complete && frame.complete);
                let Some(tx) = self.parser.get(report.tx).filter(|_| !expired && report.tx >= self.next) else {
                    output.application_frame(FrameEvent { flow, number, reverse, protocol: "http",
                        frame: report.frame(reverse), rule: Some(rule) })?;
                    continue
                };
                output.http(Event { flow, number, reverse, tx, id: report.tx, rule: Some(rule),
                    frame: Some(Alert { frame: report.frame(reverse),
                        first_part: self.parts.get(&report.tx).map_or(0, |parts| parts.end) }),
                    part: None, file: false, file_sids: &[], detached: None, file_expired: self.inspected_files > report.tx &&
                        self.last_file_packet != number, stored: None, whole: None,
                    payload: trigger.map(|t| t.payload), wire: trigger.and_then(|t| t.wire) })?;
            }
        }
        if let Some(stream) = view.filter(|v| v.log) {
            self.stream_logged[dir] = true;
            stream.log_frame(flow, number, output)?;
        }
        for report in reports.iter().filter(|p| p.log) {
            output.application_frame(FrameEvent { flow, number, reverse, protocol: "http",
                frame: report.frame(reverse), rule: None })?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_preview_combines_released_prefix_and_gaps() {
        let data = b"abcdEFgh";
        let holes = [(4, 3), (6, 2)];
        for (left, expected) in [
            (2, "cd[3 bytes missing]EF[2 bytes missing]gh"),
            (4, "EF[2 bytes missing]gh"),
            (5, "EF[2 bytes missing]gh"),
            (8, "F[2 bytes missing]gh"),
            (12, "h"),
        ] {
            let window = PreviewWindow { left: 10 + left, ack: 23, sparse: true };
            let prefix = if (4..7).contains(&left) { 7 } else { left };
            assert_eq!(preview(window, data, &holes, 13, true, 10),
                format!("[{prefix} bytes missing]{expected}").as_bytes());
        }
        let window = PreviewWindow { left: 11, ack: 23, sparse: false };
        assert_eq!(preview(window, data, &[], 8, true, 10), b"[8 bytes missing]");
    }
}
