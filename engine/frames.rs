//! A view of a typed application frame, in wire order within one TCP stream.
use crate::{flow::Flow, rules::{FrameCandidates, Rule}};

pub(crate) mod record;

#[derive(Clone, Copy)]
pub struct Frame<'a> {
    pub kind: &'static str,
    pub id: u64,
    pub offset: u64,
    pub length: u64,
    pub bytes: &'a [u8],
    pub complete: bool,
    pub tx: Option<u64>,
}

impl<'a> Frame<'a> {
    /// Detection sees reassembled bytes immediately. At logging time
    /// only the acknowledged prefix is available in the stream preview.
    pub(crate) fn acknowledged(self, flow: &Flow, dir: usize, preview: &'a mut Vec<u8>) -> Self {
        let Some(stream) = flow.streams[dir].as_ref() else { return self };
        let Some((end, ack)) = stream.base_seq().zip(flow.progress[1 - dir].last_ack()) else { return self };
        // A parser can inspect a prefix while leaving the record in
        // the input queue. The ACK can lie on either side of that cursor.
        let edge = stream.consumed.saturating_add_signed(i64::from(ack.wrapping_sub(end) as i32));
        let available = edge.saturating_sub(self.offset).min(self.length) as usize;
        if available >= self.bytes.len().min(4096) { return self }
        preview.extend_from_slice(&self.bytes[..available]);
        if self.complete {
            preview.extend_from_slice(format!("[{} bytes missing]", self.length - available as u64).as_bytes());
        }
        Self { bytes: preview, ..self }
    }
}

#[derive(Clone, Copy)]
pub struct Event<'a> {
    pub flow: &'a Flow,
    pub protocol: &'static str,
    pub number: Option<u64>,
    pub reverse: bool,
    pub frame: Frame<'a>,
    pub rule: Option<&'a Rule>,
}

// Apply actions and the packet alert limit when a rule matches. Keep
// the accepted frame and transaction references in the same order
// until all rules have had a chance to update the packet metadata.
pub(crate) struct Alerts<'a, T> {
    protocol: &'static str,
    reverse: bool,
    pending: Vec<(&'a Rule, Target<'a, T>)>,
}

enum Target<'a, T> {
    Frame(Frame<'a>),
    Transaction(T),
}

impl<'a, T> Alerts<'a, T> {
    pub(crate) fn new(protocol: &'static str, reverse: bool) -> Self {
        Self { protocol, reverse, pending: Vec::new() }
    }

    pub(crate) fn frame(&mut self, rule: &'a Rule, frame: Frame<'a>) {
        self.pending.push((rule, Target::Frame(frame)));
    }

    pub(crate) fn transaction(&mut self, rule: &'a Rule, tx: T) {
        self.pending.push((rule, Target::Transaction(tx)));
    }

    pub(crate) fn emit<S: crate::driver::Sink>(self, flow: &Flow, number: Option<u64>, output: &mut S,
            mut transaction: impl FnMut(&mut S, &'a Rule, T) -> std::io::Result<()>) -> std::io::Result<()> {
        for (rule, target) in self.pending {
            match target {
                Target::Frame(frame) => output.application_frame(Event { flow, protocol: self.protocol,
                    number, reverse: self.reverse, frame, rule: Some(rule) })?,
                Target::Transaction(tx) => transaction(output, rule, tx)?,
            }
        }
        Ok(())
    }
}

/// The closing ACK or a reset finishes one direction on the wire.
/// Any remaining peer data is delivered on its own timeout packet.
pub(crate) fn closes(flow: &Flow, packet: &crate::decode::Packet) -> bool {
    flow.state() == "closed" && (packet.header[13] & 0x17 == 0x10 || packet.header[13] & 4 != 0)
}

/// Frame logging can run before the stream is complete. Keep the
/// capture alive for any stream rule that still needs the remaining bytes.
pub(crate) fn log_stream(flow: &mut Flow, dir: usize, protocol: &'static str, number: Option<u64>,
                         closed: bool, output: &mut impl crate::driver::Sink) -> std::io::Result<()> {
    let Some(stream) = &flow.streams[dir] else { return Ok(()) };
    let Some(mut frame) = stream.preview(closed) else { return Ok(()) };
    if flow.protocol_switching { frame.complete = false; }
    let mut preview = Vec::new();
    let frame = frame.acknowledged(flow, dir, &mut preview);
    output.application_frame(Event { flow, protocol, number, reverse: dir == 1, frame, rule: None })?;
    flow.streams[dir].as_mut().unwrap().preview_logged();
    Ok(())
}

/// A transition to encrypted traffic flushes the stream preview before
/// the final ACK. A timeout or a closing ACK can finish the frame.
#[derive(Clone, Copy)]
pub(crate) enum End {
    Timeout,
    Encrypted,
    Ack(u64),
    ParserError(u64),
    // Release visible matches without giving the logger a final
    // length, e.g. after a peer reset or an incomplete SSH exchange.
    Partial,
    // Last synthetic packet flushes the log even if the parser is
    // still waiting for input and the stream has no declared length.
    LastPartial,
}

pub(crate) fn finish_upgrade(flow: &mut Flow, dir: usize, rules: &[Rule],
        counts: &mut crate::driver::Stats, output: &mut impl crate::driver::Sink) -> std::io::Result<()> {
    if flow.streams[dir].as_mut().is_some_and(|s| s.implicit_frame().is_some()) {
        emit_stream(flow, dir, End::Encrypted, rules, counts, output)?;
    }
    Ok(())
}

pub(crate) fn implicit_packet(flow: &mut Flow, dir: usize, rules: &[Rule],
        counts: &mut crate::driver::Stats, output: &mut impl crate::driver::Sink) -> std::io::Result<()> {
    let Some(stream) = &mut flow.streams[dir] else { return Ok(()) };
    let Some((protocol, updated)) = stream.implicit_frame() else { return Ok(()) };
    // A reply can select PostgreSQL before a request has been
    // recognized. Its pending stream is inspected at flow shutdown.
    if protocol == "pgsql" && flow.pgsql.as_ref().is_some_and(|s| !s.identified(0)) { return Ok(()) }
    if !updated {
        stream.slide_frame(flow.progress[1 - dir].last_ack());
        return Ok(())
    }
    if let Some(view) = inspect_stream_end(flow, dir, protocol, None, rules.iter().enumerate()) {
        view.deliver(flow, Some(counts.packets), rules, counts, output)?;
    }
    Ok(())
}

pub(crate) fn emit_stream(flow: &mut Flow, dir: usize, end: End,
                          rules: &[Rule], counts: &mut crate::driver::Stats,
                          output: &mut impl crate::driver::Sink) -> std::io::Result<()> {
    let Some(mut capture) = flow.streams[dir].as_mut().and_then(|s| s.take_frame()) else { return Ok(()) };
    // A dropped or bypassed flow no longer gets parser EOF packets.
    // Do not publish its still-open streams in the fallback drain.
    if matches!(end, End::Timeout) && (flow.inspection_dropped(counts.ips) || flow.bypassed) {
        return Ok(())
    }
    if capture.length == 0 && !capture.implicit() { return Ok(()) }
    let end = match end {
        End::Timeout if capture.protocol == "ftp" && capture.inline &&
                flow.streams[dir].as_ref().is_some_and(|s| !s.pending().is_empty()) =>
            if dir == 0 { End::Partial } else { End::LastPartial },
        _ => end,
    };
    let protocol = if capture.protocol == "http2" && flow.http2.as_ref().is_some_and(|s| s.doh2) {
        "doh2"
    } else { capture.protocol };
    let reverse = dir != 0;
    let number = match end {
        End::Ack(n) | End::ParserError(n) => Some(n),
        End::Timeout | End::Encrypted | End::Partial | End::LastPartial => None,
    };
    if capture.implicit() || matches!(protocol, "ldap" | "rfb") || capture.inspect && matches!(protocol, "http2" | "doh2") {
        if let Some(mut view) = capture.inspect_window(flow, dir, protocol, Some(end), None, rules.iter().enumerate()) {
            if protocol == "doh2" && flow.http2.as_ref().is_some_and(|h| !h.stream_enabled()) {
                view.complete = false;
            }
            view.deliver(flow, number, rules, counts, output)?;
        }
        return Ok(())
    }
    // At EOF the parser can inspect a tail that the peer never acknowledged.
    // The frame logger only renders bytes up to the acknowledged edge.
    let missing = flow.streams[dir].as_ref().and_then(|s| s.base_seq())
        .zip(flow.progress[1 - dir].last_ack()).map_or(0, |(end, ack)|
            (end.wrapping_sub(ack) as i32).max(0) as usize).min(capture.length as usize);
    let mut preview = Vec::new();
    let bytes = if missing != 0 && capture.contiguous == capture.length &&
            capture.data.len() > capture.length as usize - missing {
        preview.extend_from_slice(&capture.data[..(capture.length as usize - missing).min(4096)]);
        if !matches!(end, End::Encrypted) {
            preview.extend_from_slice(format!("[{missing} bytes missing]").as_bytes());
        }
        &preview
    } else { &capture.data };
    let frame = Frame { kind: "stream", id: 1, offset: capture.base, length: capture.length,
        bytes, complete: capture.length <= 4096 && capture.contiguous == capture.length &&
            matches!(end, End::Timeout | End::Ack(_)), tx: None };
    if capture.contiguous == capture.length && capture.length == capture.data.len() as u64 {
        let mut candidates = FrameCandidates::new(flow, reverse, &capture.data);
        for rule in rules {
            if rule.inspects_frame(protocol, "stream") && candidates.allows(rule) &&
                    rule.matches_frame(flow, reverse, &capture.data) &&
                    rule.frame_alert(flow, reverse, counts) {
                output.application_frame(Event { flow, protocol, number, reverse, frame, rule: Some(rule) })?;
            }
        }
    }
    if capture.log {
        output.application_frame(Event { flow, protocol, number, reverse, frame, rule: None })?;
    }
    Ok(())
}

// All matching signatures refer to the same bounded preview. Keep it
// until the application has ranked the packet's alerts and applied its cap.
pub(crate) struct StreamInspection {
    protocol: &'static str,
    reverse: bool,
    pub matches: Vec<usize>,
    pub log: bool,
    bytes: Vec<u8>,
    offset: u64,
    length: u64,
    complete: bool,
}

impl StreamInspection {
    pub(crate) fn matched(&self, rank: usize) -> bool {
        self.matches.binary_search(&rank).is_ok()
    }

    // A parser with its own frames must interleave stream alerts in
    // rule order, then write the standalone stream before its children.
    pub(crate) fn alert(&self, flow: &mut Flow, number: Option<u64>, rule: &Rule,
            counts: &mut crate::driver::Stats, output: &mut impl crate::driver::Sink) -> std::io::Result<()> {
        if rule.frame_alert(flow, self.reverse, counts) {
            output.application_frame(Event { flow, protocol: self.protocol, number, reverse: self.reverse,
                frame: self.frame(), rule: Some(rule) })?;
        }
        Ok(())
    }

    pub(crate) fn log_frame(&self, flow: &Flow, number: Option<u64>,
            output: &mut impl crate::driver::Sink) -> std::io::Result<()> {
        if self.log {
            output.application_frame(Event { flow, protocol: self.protocol, number, reverse: self.reverse,
                frame: self.frame(), rule: None })?;
        }
        Ok(())
    }

    pub(crate) fn deliver(&self, flow: &mut Flow, number: Option<u64>, rules: &[Rule],
            counts: &mut crate::driver::Stats, output: &mut impl crate::driver::Sink) -> std::io::Result<()> {
        for &rank in &self.matches { self.alert(flow, number, &rules[rank], counts, output)?; }
        self.log_frame(flow, number, output)
    }

    pub fn frame(&self) -> Frame<'_> {
        Frame { kind: "stream", id: 1, offset: self.offset, length: self.length,
            bytes: &self.bytes, complete: self.complete, tx: None }
    }
}

impl crate::stream::frame::Capture {
    // The stream frame can span many parser records. Detection reads the
    // acknowledged edge in IDS and the receive edge in inline mode. Only
    // the former is visible in the EVE preview, even for an inline alert.
    fn inspect_window<'a>(&mut self, flow: &Flow, dir: usize, protocol: &'static str,
            end: Option<End>, parser_end: Option<u64>,
            rules: impl Iterator<Item = (usize, &'a Rule)>) -> Option<StreamInspection> {
        use crate::stream::frame::{PREVIEW, WINDOW};
        let stream = flow.streams[dir].as_ref()?;
        let partial = matches!(end, Some(End::Partial | End::LastPartial));
        if parser_end == Some(0) && stream.at_depth() && partial {
            // Reassembly discarded the entire pending record before
            // the parser consumed a byte. Only the open stream remains.
            return (self.log && matches!(end, Some(End::LastPartial))).then(|| StreamInspection {
                protocol, reverse: dir == 1, matches: Vec::new(), log: true,
                bytes: Vec::new(), offset: self.base, length: 0u64.wrapping_sub(self.base), complete: false,
            });
        }
        let finished = end.is_some() && !partial;
        // After a protocol switch any unconsumed bytes belong to the
        // new parser. The old stream has no peer-confirmed final length.
        let switched = matches!(end, Some(End::Encrypted));
        let invalid = matches!(end, Some(End::ParserError(_)));
        // A passive IMAP upgrade can be acknowledged on the first
        // TLS packet. SSH may likewise have queued post-NEWKEYS bytes
        // in the other direction. Bypass stops at the parsed edge.
        let pending = if switched && (flow.bypassed ||
                !(matches!(protocol, "ssh" | "http" | "ftp") || protocol == "imap" && flow.imap_tls)) {
            &[][..]
        } else if protocol == "smb" { stream.frame_pending(flow, dir) }
        else { stream.pending() };
        let length = self.length + pending.len() as u64;
        if length == 0 { return None }
        let confirmed = stream.base_seq().zip(flow.progress[1 - dir].last_ack()).map_or(self.length,
            |(seq, ack)| self.length.saturating_add_signed(i64::from(ack.wrapping_sub(seq) as i32)));
        let ack = confirmed.min(length);
        // A parser can inspect the start of a record and then request
        // more bytes before it consumes the remaining input.
        let available = if self.inline || finished { length } else { ack };
        let gap = self.contiguous != self.length;
        let resume = gap && self.resumes();
        let usable = if gap && !resume { self.contiguous.min(available) }
            else if finished || partial || matches!(protocol, "tls" | "ssh" | "krb5") { available }
            else { parser_end.unwrap_or(self.length).min(available) };
        // Raw HTTP searches can keep a longer prefix than frame
        // inspection. Honor the TCP edge before building the preview.
        let retained = flow.session.segments.as_ref().filter(|s| s.retained_length(dir) != 0);
        if protocol == "http" && flow.raw.as_ref().is_some_and(|raw| raw.raw_group(dir)) {
            self.preview_limit = retained.map_or(u64::MAX, |s| s.left_edge(dir).saturating_sub(self.base));
            self.slide(ack);
        }
        let offset = self.progress.max(self.left);
        let left = self.preview_left.min(self.preview_limit).max(self.left);
        if matches!(protocol, "tls" | "ssh" | "smtp") && !gap || self.resumes() {
            self.preview_left = self.preview_left.max(usable.saturating_sub(WINDOW).min(ack));
        }
        // A queued run beyond a hole counts towards the threshold,
        // even when only the first block is available for this search.
        let offered = if protocol == "http" && self.base != 0 && flow.gap[dir] {
            retained.map_or(available, |s| {
                let queued = (s.left_edge(dir) + s.retained_length(dir)).saturating_sub(self.base);
                available.max(confirmed.min(queued))
            })
        } else { available };
        let inspect = usable > offset && (finished || partial || self.inline || offered - offset >= WINDOW);
        // A closing ACK can expose retained SMB data without
        // completing the stream after a lost tail. Only log a preview
        // once it has reached the ordinary inspection window.
        let truncated = finished && protocol == "smb" && flow.progress[dir].missing_data_at_eof() &&
            (!pending.is_empty() || flow.session.segments.as_ref().is_some_and(|window|
                window.reported_edge(dir, None).zip(flow.progress[dir].stored_end)
                    .is_some_and(|(edge, stored)| edge.wrapping_sub(stored) as i32 > 0)));
        let last = dir == 1 && matches!(end, Some(End::Timeout));
        let log = self.log && (finished && (!truncated || last) || matches!(end, Some(End::LastPartial)) ||
                !partial && usable >= WINDOW);
        if !inspect && !log {
            self.slide(ack);
            return None
        }
        let mut matches = Vec::new();
        let reverse = dir == 1;
        if self.inspect && !invalid && inspect && resume {
            // Inspect the first block containing data at or after
            // the inspection offset. Never match through a hole.
            let segment = self.blocks().chain(std::iter::once((self.length, pending)))
                .find_map(|(start, data)| {
                    let first = offset.max(start);
                    let last = usable.min(start + data.len() as u64);
                    (last > first).then(|| (first, &data[(first - start) as usize..(last - start) as usize]))
                });
            if let Some((start, data)) = segment {
                let mut candidates = FrameCandidates::new(flow, reverse, data);
                for (rank, rule) in rules {
                    if rule.inspects_frame(protocol, "stream") && candidates.allows(rule) &&
                            rule.matches_frame_window(flow, reverse, data, start as usize) {
                        matches.push(rank);
                    }
                }
            }
            self.progress = if self.inline { usable.saturating_sub(WINDOW) } else { usable };
        } else if self.inspect && !invalid && inspect && self.data.len() as u64 >= self.contiguous - self.left {
            let mut joined = Vec::new();
            let start = (offset - self.left) as usize;
            let bytes = if usable > self.length {
                joined.extend_from_slice(&self.data[start.min(self.data.len())..]);
                let first = offset.saturating_sub(self.length) as usize;
                joined.extend_from_slice(&pending[first..(usable - self.length) as usize]);
                &joined[..]
            } else { &self.data[start..(usable - self.left) as usize] };
            let mut candidates = FrameCandidates::new(flow, reverse, bytes);
            for (rank, rule) in rules {
                if rule.inspects_frame(protocol, "stream") && candidates.allows(rule) &&
                        rule.matches_frame_window(flow, reverse, bytes, offset as usize) {
                    matches.push(rank);
                }
            }
            self.progress = if self.inline { usable.saturating_sub(WINDOW) } else { usable };
        }
        let view = if log || !matches.is_empty() {
            let mut bytes = Vec::new();
            if let Some(prefix) = &self.prefix {
                bytes.extend_from_slice(&prefix[..ack.min(prefix.len() as u64) as usize]);
            }
            // A zero offset asks for the first retained block. An
            // explicit STARTTLS offset must still be in that block.
            let pruned = self.base != 0 && left != 0 && self.prefix.is_none() && !gap;
            let (rendered, visible) = if resume {
                let mut last = 0;
                for (start, data) in self.blocks().chain(std::iter::once((self.length, pending))) {
                    let first = start.max(left);
                    let end = (start + data.len() as u64).min(ack);
                    if first >= end { continue }
                    if first > last {
                        bytes.extend_from_slice(format!("[{} bytes missing]", first - last).as_bytes());
                        bytes.truncate(PREVIEW);
                    }
                    let count = ((end - first) as usize).min(PREVIEW - bytes.len());
                    let skip = (first - start) as usize;
                    bytes.extend_from_slice(&data[skip..skip + count]);
                    last = end;
                    if bytes.len() == PREVIEW { break }
                }
                (0, last)
            } else if gap { self.visible(ack) } else { (ack.saturating_sub(left), ack) };
            if !resume && ack > left && !pruned {
                if left > 0 && self.prefix.is_none() {
                    bytes.extend_from_slice(format!("[{left} bytes missing]").as_bytes());
                }
                let available = rendered.min((PREVIEW - bytes.len()) as u64) as usize;
                let start = ((left - self.left) as usize).min(self.data.len());
                let count = available.min(self.data.len() - start);
                bytes.extend_from_slice(&self.data[start..start + count]);
                if !gap && available > count && ack > self.length {
                    let start = left.saturating_sub(self.length) as usize;
                    let end = (start + available - count).min(pending.len());
                    bytes.extend_from_slice(&pending[start..end]);
                }
            }
            let complete = finished && !switched && !invalid && !truncated;
            if complete && (pruned || visible < length) && bytes.len() < PREVIEW {
                let missing = if bytes.is_empty() { length } else { length - visible };
                bytes.extend_from_slice(format!("[{missing} bytes missing]").as_bytes());
            }
            self.log &= !log;
            let length = if let Some(s) = retained.filter(|_| protocol == "http" && !finished &&
                    self.base != 0 && flow.gap[dir]) {
                s.contiguous_end(dir).wrapping_sub(self.base)
            } else if gap && !finished {
                self.contiguous_end(left, length)
            } else { length };
            Some(StreamInspection { protocol, reverse, matches, log, bytes, offset: self.base, length, complete })
        } else { None };
        self.slide(ack);
        view
    }
}

pub(crate) fn inspect_stream<'a>(flow: &mut Flow, dir: usize, protocol: &'static str, finished: bool,
        rules: impl Iterator<Item = (usize, &'a Rule)>) -> Option<StreamInspection> {
    inspect_stream_end(flow, dir, protocol, finished.then_some(End::Timeout), rules)
}

pub(crate) fn inspect_stream_end<'a>(flow: &mut Flow, dir: usize, protocol: &'static str, end: Option<End>,
        rules: impl Iterator<Item = (usize, &'a Rule)>) -> Option<StreamInspection> {
    inspect_stream_at(flow, dir, protocol, end, None, rules)
}

// Some parsers retain a file prefix on the stream for reassembly
// after consuming it. The frame logger uses the parser's progress.
pub(crate) fn inspect_stream_at<'a>(flow: &mut Flow, dir: usize, protocol: &'static str, end: Option<End>,
        parser_end: Option<u64>, rules: impl Iterator<Item = (usize, &'a Rule)>) -> Option<StreamInspection> {
    let mut capture = flow.streams[dir].as_mut()?.take_inspection()?;
    let result = capture.inspect_window(flow, dir, protocol, end, parser_end, rules);
    if end.is_none() { flow.streams[dir].as_mut().unwrap().restore_frame(capture); }
    result
}
