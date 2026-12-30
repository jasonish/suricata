//! Absolute offsets survive stream pruning and SMTP transaction changes.
use super::{Event, Flow, Selection, Settings, Sink, State, Stats};
use std::io;

const WINDOW: usize = 2500;
const RETAIN: usize = 65536;

#[derive(Default)]
pub(crate) struct Frame {
    pub kind: &'static str,
    pub reverse: bool,
    pub id: usize,
    pub offset: usize,
    pub tx: Option<usize>,
    pub bytes: Vec<u8>,
    pub length: usize,
    pub inspected: usize,
    pub complete: bool,
    pub preview: usize,
    pub abandoned: bool,
    logged: bool,
    pub pruned: bool,
    prunable: bool,
    pub prefix: Vec<u8>,
}

impl Frame {
    pub fn acknowledged(&self, flow: &Flow) -> Option<usize> {
        let dir = usize::from(self.reverse);
        flow.progress[dir].isn().zip(flow.progress[1 - dir].last_ack())
            .map(|(start, ack)| ack.wrapping_sub(start.wrapping_add(1)))
            .filter(|n| *n < 1 << 31).map(|n| (n as usize).saturating_sub(self.offset))
    }

    fn append(&mut self, base: usize, data: &[u8], inspect: bool) {
        let skip = (self.offset + self.length).saturating_sub(base);
        if let Some(new) = data.get(skip..) {
            self.length += new.len();
            if !self.logged || inspect {
                self.prefix.extend_from_slice(&new[..new.len().min(4095 - self.prefix.len())]);
            }
            if inspect {
                self.bytes.extend_from_slice(&new[..new.len().min(RETAIN - self.bytes.len())]);
            }
        }
    }
}

#[derive(Default)]
pub(super) struct Tracker {
    pub offset: [usize; 2],
    pub active: bool,
    pub final_ack: bool,
    pub acknowledged_close: bool,
    pub server_closed_first: bool,
    pub reset: bool,
    pub after_boundary: bool,
    pub server_probe: bool,
    pub client_known: bool,
    pub disabled: bool,
    pub inspect_stream: bool,
    pub raw_history: Option<usize>,
    depth: usize,
    depth_progress: usize,
    content_inspected: bool,
    pub inspect_response: bool,
    pub first_reply: bool,
    pub request_at_eof: bool,
    pub inspect_data: bool,
    pub rejected: bool,
    pub abandoned: bool,
    pub reply_group: bool,
    stream_logged: [bool; 2],
    stream_closed: [bool; 2],
    pub payload: [bool; 2],
    pub acknowledged: [usize; 2],
    reply_held: bool,
    partial_request_seen: bool,
    ids: [usize; 2],
    reserve_stream: bool,
    pending: [Vec<Frame>; 2],
    data: Vec<Frame>,
    stream: [Frame; 2],
}

impl Tracker {
    pub fn new(reserve_stream: bool) -> Self {
        Self { reserve_stream, ..Default::default() }
    }

    pub(super) fn pending_stream(&self, dir: usize) -> bool {
        !self.disabled && !self.stream_closed[dir] && self.stream[dir].length != 0
    }

    pub fn active_body(&self, id: usize) -> bool {
        self.inspect_data && self.data.iter().any(|f| f.tx == Some(id) && !f.complete)
    }

    // Passive parsing can close a transaction on the client's ACK.
    // The server's next packet still needs its reply frame metadata.
    pub fn pending_response(&self, tx: &State) -> bool {
        self.inspect_response && !tx.response_inspected && self.pending[1].iter().any(|f| f.tx == Some(tx.id))
    }

    pub fn line(&mut self, reverse: bool, offset: usize, bytes: &[u8], tx: Option<usize>) {
        let dir = usize::from(reverse);
        self.ids[dir] += 1;
        if self.pending[dir].len() < 256 {
            self.pending[dir].push(Frame {
                kind: if reverse { "response_line" } else { "command_line" }, reverse,
                id: self.ids[dir] + usize::from(self.reserve_stream), offset, tx, bytes: bytes[..bytes.len().min(RETAIN)].to_vec(),
                length: bytes.len(), complete: true, ..Default::default()
            });
        }
    }

    // A line without its delimiter still has a wire frame when the
    // parser is disabled. Do not create a second, parsed command frame.
    fn unfinished_command(&mut self, abandoned: bool) {
        let offset = self.offset[0];
        let stream = &mut self.stream[0];
        if stream.length <= offset || self.pending[0].len() >= 256 { return }
        let empty = abandoned && self.raw_history.is_none();
        let length = if empty { 0 } else { stream.length - offset };
        if abandoned {
            if empty { stream.length = 0; }
            stream.prefix.clear();
            for frame in &mut self.pending[0] { frame.bytes.clear(); }
        }
        self.ids[0] += 1;
        self.pending[0].push(Frame { kind: "command_line", offset, abandoned: empty,
            id: self.ids[0] + usize::from(self.reserve_stream), length,
            bytes: stream.prefix.get(offset..).unwrap_or_default().iter().take(length).copied().collect(),
            ..Default::default() });
    }

    pub fn response_prefix(&mut self, offset: usize, bytes: &[u8], tx: Option<usize>) {
        let end = bytes.iter().position(|&b| b == b'\n');
        self.line(true, offset, end.map_or(bytes, |n| &bytes[..=n]), tx);
        if end.is_none() {
            if let Some(frame) = self.pending[1].last_mut().filter(|f| f.offset == offset) {
                frame.complete = false;
            }
        }
    }

    pub fn response_end(&mut self, bytes: &[u8]) {
        if let Some(frame) = self.pending[1].last_mut().filter(|f| !f.complete) {
            frame.complete = true;
            frame.length = bytes.len();
            frame.bytes.truncate(bytes.len());
        }
    }

    pub fn body(&mut self, offset: usize, tx: usize) {
        self.after_boundary = false;
        // A refused DATA command has already created a frame. Without
        // the body terminator it stays open across subsequent messages.
        if self.data.len() < 256 && self.data.last().is_none_or(|f| f.tx != Some(tx) || f.complete) {
            self.ids[0] += 1;
            let id = self.ids[0] + usize::from(self.reserve_stream);
            self.data.push(Frame { kind: "data", id, offset, tx: Some(tx), ..Default::default() });
        }
    }

    pub fn update(&mut self, dir: usize, data: &[u8], used: usize, settings: &Settings) {
        let base = self.offset[dir];
        self.offset[dir] += used;
        if settings.stream {
            let stream = &mut self.stream[dir];
            stream.id = 1;
            stream.kind = "stream";
            stream.reverse = dir == 1;
            stream.append(base, data, false);
        }
        if dir == 0 {
            for frame in self.data.iter_mut().filter(|f| !f.complete) {
                frame.append(base, data, self.inspect_data);
            }
        }
    }

    pub fn end_body(&mut self, base: usize, bytes: &[u8], in_body: bool) {
        if let Some(frame) = self.data.last_mut() {
            frame.append(base, bytes, self.inspect_data);
            // Only the body reader closes the open DATA frame. A dot
            // handled by the MIME header reader leaves an unknown length.
            frame.complete = in_body;
        }
    }
}

impl State {
    pub(super) fn has_request_frames(&self) -> bool {
        self.frames.ids[0] > 0
    }

    // The first command or DATA frame creates a shared frame list.
    // If the reply has not yet had a parser update of its own, an
    // ACK alone cannot release its prefix. Wait for server data.
    pub(super) fn update_reply_hold(&mut self, first: bool, reverse: bool, has_bytes: bool) {
        // A buffered greeting can be identified by an incomplete
        // command. Its first ACK publishes the command frame before
        // the reply list has had a chance to advance.
        if reverse && self.settings.commands && self.request_probe.is_some() &&
                !self.started && !self.partial.is_empty() && !self.frames.payload[1] {
            // Passive ACK processing revisits both probes. Inline
            // delivery still needs a packet carrying new reply bytes.
            self.frames.reply_held = self.settings.inline || !self.frames.partial_request_seen;
            self.frames.partial_request_seen = true;
        } else if reverse && has_bytes {
            self.frames.reply_held = false;
        }
        if first && self.frames.ids[1] == 0 {
            self.frames.reply_held = self.settings.inline || !self.frames.client_known &&
                (self.wait_client || !self.frames.server_probe);
        }
    }

    // Before the response parser advances the shared frame list, the
    // peer's current buffer base remains pinned, even for a long line.
    pub(crate) fn hold_reply(&self) -> bool {
        !self.frames.disabled && !self.frames.rejected &&
            (self.frames.reply_held || !self.frames.pending[1].is_empty())
    }

    pub(crate) fn oldest_frame(&self, dir: usize) -> Option<u64> {
        if self.frames.disabled || self.frames.rejected { return None }
        if self.settings.stream && self.frames.pending_stream(dir) { return Some(0) }
        // A published prefix can still belong to a response line
        // whose delimiter has not yet arrived.
        if dir == 1 && (self.hold_reply() || self.settings.frames && self.discard_command[1]) {
            return Some(0)
        }
        if dir == 0 && self.settings.data {
            return self.frames.data.iter().find(|f| !f.complete).map(|f| f.offset as u64)
        }
        None
    }

    // Until the first file inspection, each delivery at or beyond the
    // minimum content size wakes the raw matcher on the client stream.
    pub(super) fn file_ready(&self) -> bool {
        !self.frames.content_inspected &&
            self.open_file().is_some_and(|(_, size)| size >= self.settings.inspect_min)
    }

    pub(crate) fn raw_depth(&self, dir: usize) -> usize {
        if dir != 0 || !self.started { return 0 }
        if self.frames.depth_progress != 0 { self.frames.depth }
        else { self.file_end.unwrap_or(self.settings.inspect_min) }
    }

    // Raw detection follows frame detection. The current alert sees
    // the bytes kept after the preceding packet's raw and file passes.
    fn raw_left(&mut self, inspected: usize) -> usize {
        let Some(chunk) = self.frames.raw_history else { return usize::MAX };
        let left = inspected.saturating_sub(chunk).saturating_sub(self.frames.depth);
        let progress = self.frames.offset[0] + self.partial.len();
        if self.frames.depth_progress != progress {
            let minimum = self.settings.inspect_min;
            let window = self.settings.inspect_window;
            self.frames.depth_progress = progress;
            self.frames.depth = if let Some((_, size)) = self.open_file() {
                // The parser sets the depth before file inspection. Even
                // without file.data, the file tracker advances after three
                // windows. The next chunk observes that progress.
                let depth = if self.frames.content_inspected { 0 }
                    else { progress.saturating_sub(self.request_start).saturating_add(minimum) };
                self.frames.content_inspected |= self.settings.inspect_file_data && size > 0 && size >= minimum ||
                    minimum != 0 && window != 0 && size > minimum.max(window).saturating_mul(3);
                depth
            } else {
                self.frames.content_inspected = false;
                self.file_end.unwrap_or(minimum)
            };
        }
        left
    }

    fn emit_frame(&self, frame: &Frame, flow: &mut Flow, number: Option<u64>,
                  rule: &super::Rule, counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
        if !frame.bytes.is_empty() && rule.matches_smtp_frame(flow, frame) &&
                rule.inspect_application(flow, frame.reverse, counts, frame.tx) {
            output.smtp(Event { flow, state: self, number, file: None, frame: Some(frame),
                alert: Some((rule, frame.reverse)) })?;
        }
        Ok(())
    }

    pub(super) fn inspect_frames(&mut self, flow: &mut Flow, delivery: Option<(usize, u64)>,
                  rules: Selection<'_>, counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
        if self.frames.disabled { return Ok(()) }
        if rules.frame_scores() { output.defer_frames()?; }
        let number = delivery.map(|v| v.1);
        let failed = self.stopped && !self.at_depth && !self.starttls;
        let rules = if failed { Selection::default() } else { rules };
        let abandoned = self.frames.abandoned;
        if failed && self.settings.log_frames && !self.in_data {
            self.frames.unfinished_command(abandoned);
        }
        let eof = delivery.is_none() || (self.settings.inline && flow.state() == "closed") ||
            (self.settings.log_frames && self.frames.final_ack);
        if !eof && !failed && !self.frames.payload.iter().all(|v| *v) {
            let banner = self.frames.server_probe && self.frames.pending[1].first()
                .is_some_and(|f| f.offset == 0 && f.complete && super::banner(&f.bytes));
            let client = self.frames.client_known && self.request_probe == Some(true) &&
                delivery.is_some_and(|v| v.0 == 1) && !self.frames.pending[1].is_empty();
            let request = self.request_probe == Some(true) && delivery.is_some_and(|v| v.0 == 0) &&
                flow.flags[0] & 5 != 0;
            if !client && !request && !(self.settings.inline && (banner || self.request_probe == Some(true))) {
                return Ok(())
            }
        }
        for dir in 0..2 {
            if delivery.is_some_and(|v| dir != v.0) { continue }
            if dir == 1 && number.is_none() && !self.starttls {
                // A short command can remain with the request probe
                // until EOF, after the server's replies were logged.
                // Publish that transaction on the request delivery.
                if self.frames.request_at_eof && self.started && self.progress == [0, 0] &&
                        self.anomalies.is_empty() {
                    self.log_transaction(flow, None, output)?;
                }
                output.complete_packet()?;
            }
            if dir == 1 && !eof && self.frames.pending[dir].first().is_some_and(|f| {
                // A fully qualified server name allows the server probe
                // to identify SMTP before the client greeting is parsed.
                let banner = self.frames.server_probe && f.complete && super::banner(&f.bytes);
                f.offset == 0 && f.tx.is_none() && !banner &&
                    if self.settings.inline {
                        !self.frames.active || !self.frames.server_probe && !self.frames.client_known
                    } else {
                        !self.frames.client_known || self.frames.server_probe && !self.frames.active
                    }
            }) { continue }
            // If the response parser has to abandon a line that is
            // still beyond the ACK, keep the prefix for the final flush.
            if dir == 1 && !eof && self.settings.inline && !self.frames.server_probe &&
                self.frames.pending[dir].iter().any(|f| f.length >= 4096 &&
                    f.acknowledged(flow).is_some_and(|limit| limit < f.length)) { continue }
            let mut pending = std::mem::take(&mut self.frames.pending[dir]);
            // The frame logger follows creation order. Alerts are queued
            // by rule and, for a single rule, transaction (newest first).
            let mut stream = std::mem::take(&mut self.frames.stream[dir]);
            let preview_limit = if dir == 0 {
                self.raw_left(flow.raw.as_ref().map_or(0, |raw| raw.inspected(0)))
            } else { usize::MAX };
            let used = if dir == 0 && self.in_data && !self.in_headers {
                self.frames.offset[dir] + self.partial.len()
            } else { self.frames.offset[dir] } as u64;
            if let Some(history) = flow.payloads.as_mut().filter(|_| !self.frames.rejected && self.settings.tracks_frames()) {
                let oldest = if self.settings.stream { Some(0) }
                    else if dir == 0 && self.settings.data {
                        self.frames.data.iter().find(|f| !f.complete).map(|f| f.offset as u64)
                    } else { None };
                history.frame_progress(dir, used, oldest);
            }
            let mut view = None;
            if self.frames.inspect_stream && !self.frames.rejected {
                use crate::frames::End;
                if let Some(tcp) = &mut flow.streams[dir] { tcp.limit_preview(preview_limit); }
                let end = if self.at_depth && dir == 0 { Some(End::Partial) }
                    else if self.starttls { Some(End::Encrypted) }
                    else if failed { number.map(End::ParserError) }
                    else if number.is_none() || self.frames.final_ack || self.frames.reset {
                        Some(number.map_or(End::Timeout, End::Ack))
                    } else { None };
                if failed && number.is_none() || self.at_depth && dir == 0 && !self.settings.inline {
                    if let Some(tcp) = &mut flow.streams[dir] { tcp.take_frame(); }
                } else if stream.length != 0 && (stream.length > stream.inspected || end.is_some()) {
                    view = crate::frames::inspect_stream_at(flow, dir, "smtp", end, Some(used), rules.ranked_smtp());
                    stream.inspected = stream.length;
                } else if let Some(tcp) = &mut flow.streams[dir] {
                    tcp.slide_preview(flow.progress[1 - dir].last_ack(), used);
                }
            }
            if let Some(frame) = pending.last_mut().filter(|f| !f.complete && !abandoned) {
                let edge = flow.streams[dir].as_ref().map_or(0, |s| s.consumed as usize + s.pending().len());
                frame.preview = edge.saturating_sub(frame.offset + frame.length);
            }
            // The logger publishes a single prefix after 2500 bytes
            // or EOF. Inline detection can inspect shorter slices before
            // then, and uses a separate sliding window for later matches.
            let end = number.is_none() || self.frames.final_ack || self.frames.reset || self.stopped;
            // Stream rules retain their window through the final
            // delivery even when there is no separate frame logger.
            self.frames.stream_closed[dir] |= end;
            if self.settings.log_frames {
                if !self.frames.stream_logged[dir] && (stream.length > 0 || abandoned && dir == 0) && (end ||
                        self.frames.offset[dir] >= WINDOW || dir == 0 && self.in_data && stream.length >= WINDOW) {
                    let complete = stream.complete;
                    stream.complete = end && !self.starttls && (!self.stopped || number.is_none());
                    if !end {
                        let edge = flow.streams[dir].as_ref().map_or(0, |s| s.consumed as usize + s.pending().len());
                        stream.preview = edge.saturating_sub(stream.length);
                    }
                    output.smtp_frame(flow, number, &stream)?;
                    self.frames.stream_logged[dir] = true;
                    stream.complete = complete;
                }
                let mut frames: Vec<_> = pending.iter().filter(|f| !f.logged).collect();
                if dir == 0 {
                    let edge = flow.streams[dir].as_ref().map_or(0, |s| s.consumed as usize + s.pending().len());
                    for frame in self.frames.data.iter_mut().filter(|f| !f.logged) {
                        if end || frame.complete || frame.length >= WINDOW {
                            frame.preview = if frame.complete { 0 } else { edge.saturating_sub(frame.offset + frame.length) };
                            frame.logged = true;
                            frames.push(frame);
                        }
                    }
                    frames.sort_unstable_by_key(|f| f.id);
                }
                for frame in frames { output.smtp_frame(flow, number, frame)?; }
            }
            self.frames.stream[dir] = stream;
            if self.frames.rejected {
                for frame in &mut pending { frame.logged = true; }
                self.frames.pending[dir] = pending;
                continue
            }
            pending.sort_by_key(|f| std::cmp::Reverse(f.tx));
            let mut data = if dir == 0 { std::mem::take(&mut self.frames.data) } else { Vec::new() };
            let eof = number.is_none() || self.frames.final_ack || self.frames.reset;
            let mut windows = Vec::new();
            if self.frames.inspect_data && !data.is_empty() {
                let edge = flow.streams[dir].as_ref().map_or(0, |s| s.consumed as usize + s.pending().len());
                for frame in data.iter_mut().rev() {
                    let ack = frame.acknowledged(flow).unwrap_or(frame.length).min(edge.saturating_sub(frame.offset));
                    // Only the preceding packet could have released
                    // this prefix. The current ACK is visible on the next one.
                    frame.pruned |= frame.prunable && preview_limit > frame.offset;
                    frame.prunable |= frame.length > WINDOW && ack > 0;
                    if frame.complete || frame.length > frame.inspected &&
                            (self.settings.inline || eof || ack.saturating_sub(frame.inspected) >= WINDOW) ||
                            (eof || self.at_depth) && self.settings.inline && frame.length != 0 {
                        // Passive inspection consumes the acknowledged prefix. The frame
                        // length in EVE also includes contiguous bytes already received.
                        frame.preview = if !self.settings.inline && !frame.complete {
                            edge.saturating_sub(frame.offset + frame.length)
                        } else { 0 };
                        windows.push(frame);
                    }
                }
            }
            if view.is_some() || !windows.is_empty() || !pending.is_empty() {
                // Apply packet alert limits in signature order across buffer types.
                let mut batch = crate::rules::FrameBatch::new(flow, dir == 1);
                for (rank, rule) in rules.ranked_smtp() {
                    match rule.smtp_frame {
                        Some("stream") => {
                            if let Some(view) = view.as_ref().filter(|v| v.matched(rank)) {
                                view.alert(flow, number, rule, counts, output)?;
                            }
                        }
                        Some("data") => {
                            for frame in &windows {
                                if !batch.allows(rule, frame.id as u64, &frame.bytes) { continue }
                                self.emit_frame(frame, flow, number, rule, counts, output)?;
                            }
                        }
                        Some(_) => {
                            for frame in &pending {
                                if rule.smtp_frame != Some(frame.kind) ||
                                        !batch.allows(rule, frame.id as u64, &frame.bytes) { continue }
                                self.emit_frame(frame, flow, number, rule, counts, output)?;
                            }
                        }
                        None => {}
                    }
                }
            }
            if dir == 0 {
                for frame in windows {
                    let keep = if self.settings.inline { WINDOW } else { 0 };
                    frame.bytes.drain(..frame.bytes.len().saturating_sub(keep));
                    frame.inspected = frame.length;
                }
                data.retain(|frame| !frame.complete && !eof && !self.at_depth);
                self.frames.data = data;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_request_frame_waits_for_a_reply_update() {
        let mut state = State::default();
        state.settings.inline = true;
        state.settings.data = true;
        state.frames.body(45, 0);
        assert!(state.has_request_frames());
        state.update_reply_hold(true, false, true);
        assert_eq!(state.oldest_frame(0), Some(45));
        assert_eq!(state.oldest_frame(1), Some(0));
        state.update_reply_hold(false, true, false);
        assert_eq!(state.oldest_frame(1), Some(0));
        state.update_reply_hold(false, true, true);
        assert_eq!(state.oldest_frame(1), None);
        state.frames.end_body(45, b"test", true);
        assert_eq!(state.oldest_frame(0), None);
    }

    #[test]
    fn raw_depth_starts_at_the_current_envelope() {
        let mut state = State { started: true, request_start: 70, ..Default::default() };
        state.settings.inspect_min = 8;
        state.frames.raw_history = Some(0);
        state.frames.offset[0] = 100;
        state.entity.filename = Some("sample".into());
        assert_eq!(state.raw_left(100), 100);
        assert_eq!(state.raw_depth(0), 38);
        assert_eq!(state.raw_depth(1), 0);
        assert_eq!(state.raw_left(100), 62);
    }

    #[test]
    fn raw_depth_follows_completed_file_inspection() {
        for (inspect_file_data, threshold) in [(true, 8), (false, 37)] {
            let mut state = State::default();
            state.settings.inspect_min = 8;
            state.settings.inspect_window = 12;
            state.settings.inspect_file_data = inspect_file_data;
            assert_eq!(state.raw_left(40), usize::MAX);
            state.frames.raw_history = Some(4);
            state.entity.filename = Some("sample".into());
            state.partial = vec![b'x'; threshold - 1];
            assert_eq!(state.raw_left(40), 36);
            assert!(!state.frames.content_inspected);
            state.partial.push(b'x');
            assert!(state.file_ready());
            assert_eq!(state.raw_left(40), 36usize.saturating_sub(threshold + 7));
            assert!(state.frames.content_inspected);
            assert!(!state.file_ready());
            // Another inspection without new bytes must not advance the
            // depth. A new file chunk resets it for the following packet.
            assert_eq!(state.raw_left(60), 56 - threshold - 8);
            state.partial.push(b'y');
            assert_eq!(state.raw_left(61), 57 - threshold - 8);
            assert_eq!(state.raw_left(62), 58);
            state.entity.filename = None;
            state.frames.offset[0] = 64;
            state.partial.clear();
            state.file_end = Some(11);
            assert_eq!(state.raw_left(64), 60);
            assert_eq!(state.raw_left(64), 49);
            assert!(!state.frames.content_inspected);
        }
    }
}
