// SPDX-License-Identifier: BSD-3-Clause

//! Safe, pull-based access to an HTTP/1 connection without C registration.

#[cfg(feature = "native-only")]
pub mod memory;

use crate::bstr::Bstr;
use crate::util::{FlagOperations, HtpFlags};
use crate::config::{Config, HtpServerPersonality};
use crate::connection_parser::{ConnectionParser, HtpStreamState};
use crate::transaction::{HtpRequestProgress, HtpResponseNumber, HtpResponseProgress, Transaction};
use std::net::SocketAddr;
use std::sync::LazyLock;

static CONFIG: LazyLock<Config> = LazyLock::new(|| {
    let mut cfg = Config::default();
    cfg.set_server_personality(HtpServerPersonality::IDS).expect("IDS personality");
    // Suricata disables the IDS personality's implicit case folding.
    cfg.set_convert_lowercase(false);
    cfg.set_allow_space_uri(true);
    cfg.set_request_decompression(true);
    cfg
});

/// A single HTTP/1 connection. A transaction view borrows the parser.
pub struct Session(ConnectionParser, #[cfg(feature = "native-only")] Option<Capture>, #[cfg(feature = "native-only")] u16);

#[cfg(feature = "native-only")]
#[derive(Default)]
struct Capture {
    offsets: [usize; 2],
    leading: [usize; 2],
    skipped: [usize; 2],
    deferred: [Vec<(usize, Box<Frame>)>; 2],
    streams: [Frame; 2],
    inline: bool,
    retained: usize,
}

/// Wire bytes belonging to one request or response, before normalization.
#[cfg(feature = "native-only")]
#[derive(Default, Debug)]
pub struct Frame {
    /// Position of the first byte in this direction.
    pub offset: usize,
    /// Total frame length before the capture limit.
    pub length: usize,
    /// Retained bytes in wire order, excluding gaps.
    pub data: Vec<u8>,
    /// Missing ranges as (index in retained bytes, missing length).
    pub gaps: Vec<(usize, usize)>,
    /// Bytes inspected inline before they become available to the logger.
    pub pending: usize,
    /// Whether the message has reached its parser boundary.
    pub complete: bool,
    /// The beginning of this message was inside a gap in the previous body.
    pub missing_prefix: bool,
    /// A gap before this message, after the previous completion callback.
    pub skipped: usize,
    truncated: bool,
}

#[cfg(feature = "native-only")]
impl Frame {
    fn append(&mut self, bytes: &[u8], retained: &mut usize) {
        self.length += bytes.len();
        if self.truncated { return }
        let len = bytes.len().min((1usize << 20).saturating_sub(*retained));
        self.truncated = len < bytes.len();
        self.data.extend_from_slice(&bytes[..len]);
        *retained += len;
    }

    fn gap(&mut self, length: usize) {
        self.length += length;
        if self.gaps.len() >= 256 { self.truncated = true; }
        if !self.truncated { self.gaps.push((self.data.len(), length)); }
    }

    /// Whether all available bytes and gap boundaries were retained.
    pub fn retained(&self) -> bool { !self.truncated && !self.missing_prefix }

    /// No final region reached the end of the declared body.
    pub fn ends_in_gap(&self) -> bool {
        !self.truncated && self.gaps.last().is_some_and(|g| g.0 == self.data.len())
    }
}

/// Header and trailer bytes as seen by the parser's data receivers.
/// Omit an incomplete buffer rather than matching across a missing range.
#[cfg(feature = "native-only")]
#[derive(Default, Debug)]
pub(crate) struct RawHeaders {
    bytes: Vec<u8>,
    incomplete: bool,
}

#[cfg(feature = "native-only")]
impl RawHeaders {
    fn append(tx: &mut Transaction, response: bool, data: &crate::connection_parser::ParserData) {
        let header = tx.raw_headers[usize::from(response)].get_or_insert_with(Default::default);
        if header.incomplete { return }
        if data.is_gap() || data.len() > 1024 * 1024 - header.bytes.len() ||
                tx.memory.as_ref().is_some_and(|m| m.headers_lost[usize::from(response)]) {
            header.bytes = Vec::new();
            header.incomplete = true;
            return;
        }
        header.bytes.extend_from_slice(data.as_slice());
    }
}

// The request line, nonempty raw header chunks, trailers and completion
// each report the flags set at that stage. Repeated occurrences remain
// distinct, including when no rule needs to retain the raw headers.
#[cfg(feature = "native-only")]
fn request_flags(tx: &mut Transaction) {
    tx.pending_line_flags = 0;
    use crate::log::HtpLogCode::*;
    for (flag, code) in [
        (HtpFlags::REQUEST_INVALID_T_E, INVALID_TRANSFER_ENCODING_VALUE_IN_REQUEST),
        (HtpFlags::REQUEST_INVALID_C_L, INVALID_CONTENT_LENGTH_FIELD_IN_REQUEST),
        (HtpFlags::HOST_MISSING, MISSING_HOST_HEADER),
        (HtpFlags::HOST_AMBIGUOUS, HOST_HEADER_AMBIGUOUS),
        (HtpFlags::HOSTU_INVALID, URI_HOST_INVALID),
        (HtpFlags::HOSTH_INVALID, HEADER_HOST_INVALID),
    ] {
        if tx.flags.is_set(flag) && tx.events.len() < 256 {
            tx.events.push(code);
        }
    }
}

/// An immutable HTTP policy shared by the connections that select it.
/// Storage and raw-header callbacks depend on the active consumers.
#[cfg(feature = "native-only")]
#[derive(Clone)]
pub struct Profile([std::sync::Arc<Config>; 4]);

#[cfg(feature = "native-only")]
impl Profile {
    /// Compile the two independent output flags once per configuration.
    pub fn new(config: Config) -> Self {
        Self(std::array::from_fn(|index| {
            let mut cfg = config.clone();
            cfg.store_bodies = index & 1 != 0;
            cfg.hook_request_trailer.register(|tx| { tx.trailers[0] = true; Ok(()) });
            cfg.hook_response_trailer.register(|tx| { tx.trailers[1] = true; Ok(()) });
            cfg.hook_request_line.register(|tx| {
                // The line hook attaches flags without marking the
                // transaction updated. Header data and completion do
                // both. Do not postpone a previous parser warning.
                let first = tx.events.is_empty();
                request_flags(tx);
                if first { tx.pending_line_flags = tx.events.len() as u8; }
                Ok(())
            });
            cfg.hook_request_complete.register(|tx| { request_flags(tx); Ok(()) });
            let observe: crate::hook::DataNativeCallbackFn = |tx, data| {
                if let Some(m) = &mut tx.memory { m.headers(0, data.len()); }
                if !data.is_empty() { request_flags(tx); }
                Ok(())
            };
            cfg.register_request_header_data(observe);
            cfg.register_request_trailer_data(observe);
            let account: crate::hook::DataNativeCallbackFn = |tx, data| {
                if let Some(m) = &mut tx.memory { m.headers(1, data.len()); }
                Ok(())
            };
            cfg.register_response_header_data(account);
            cfg.register_response_trailer_data(account);
            if index & 2 != 0 {
                let request: crate::hook::DataNativeCallbackFn = |tx, data| {
                    RawHeaders::append(tx, false, data);
                    Ok(())
                };
                let response: crate::hook::DataNativeCallbackFn = |tx, data| {
                    RawHeaders::append(tx, true, data);
                    Ok(())
                };
                cfg.register_request_header_data(request);
                cfg.register_request_trailer_data(request);
                cfg.register_response_header_data(response);
                cfg.register_response_trailer_data(response);
            }
            std::sync::Arc::new(cfg)
        }))
    }

    /// Open a connection that retains its policy independently of reloads.
    pub fn open(&self, client: SocketAddr, server: SocketAddr, storing: bool, headers: bool) -> Session {
        let index = usize::from(storing) | (usize::from(headers) << 1);
        let config = crate::config::ConfigRef::Shared(self.0[index].clone());
        Session::start(client, server, ConnectionParser::with_config(config))
    }
}

impl Session {
    /// Start a connection with the default IDS personality.
    pub fn new(client: SocketAddr, server: SocketAddr) -> Self {
        #[cfg(feature = "native-only")]
        { Self::with_headers(client, server, false, false, false) }
        #[cfg(not(feature = "native-only"))]
        { Self::start(client, server, ConnectionParser::new(&CONFIG)) }
    }

    /// Retain up to 1 MiB of observed bytes for file-store output.
    #[cfg(feature = "native-only")]
    pub fn with_storage(client: SocketAddr, server: SocketAddr) -> Self {
        Self::with_options(client, server, true, false)
    }

    /// Choose per-connection policy without leaking a config on each reload.
    #[cfg(feature = "native-only")]
    pub fn with_options(client: SocketAddr, server: SocketAddr, storing: bool, lowercase: bool) -> Self {
        Self::with_headers(client, server, storing, lowercase, false)
    }

    /// Enable raw header and trailer collection for rules that use these buffers.
    #[cfg(feature = "native-only")]
    pub fn with_headers(client: SocketAddr, server: SocketAddr, storing: bool, lowercase: bool, headers: bool) -> Self {
        Self::with_decoding(client, server, storing, lowercase, headers, [false; 2])
    }

    /// Apply independent path and query decoding policies to normalized URIs.
    #[cfg(feature = "native-only")]
    pub fn with_decoding(client: SocketAddr, server: SocketAddr, storing: bool, lowercase: bool,
                         headers: bool, double_decode: [bool; 2]) -> Self {
        static OPTIONS: LazyLock<[Profile; 8]> = LazyLock::new(|| std::array::from_fn(|index| {
            let mut cfg = CONFIG.clone();
            cfg.set_convert_lowercase(index & 1 != 0);
            cfg.set_double_decode_normalized_path(index & 2 != 0);
            cfg.set_double_decode_normalized_query(index & 4 != 0);
            Profile::new(cfg)
        }));
        let index = usize::from(lowercase) | (usize::from(double_decode[0]) << 1)
            | (usize::from(double_decode[1]) << 2);
        OPTIONS[index].open(client, server, storing, headers)
    }

    fn start(client: SocketAddr, server: SocketAddr, mut parser: ConnectionParser) -> Self {
        parser.open(Some(client.ip()), Some(client.port()), Some(server.ip()), Some(server.port()), None);
        Self(parser, #[cfg(feature = "native-only")] None, #[cfg(feature = "native-only")] 0)
    }

    /// Retain wire frames only for consumers that inspect them.
    #[cfg(feature = "native-only")]
    pub fn enable_frames(&mut self, inline: bool) {
        self.1.get_or_insert_with(Capture::default).inline = inline;
    }

    /// Captured data across transaction boundaries in one direction.
    #[cfg(feature = "native-only")]
    pub fn stream_frame(&self, response: bool) -> Option<&Frame> {
        self.1.as_ref().map(|capture| &capture.streams[usize::from(response)])
    }

    #[cfg(feature = "native-only")]
    fn capture(&mut self, dir: usize, first: usize, bytes: &[u8]) {
        let count = self.count();
        let Some(capture) = &mut self.1 else { return };
        capture.streams[dir].append(bytes, &mut capture.retained);
        let mut cursor = 0;
        for id in first..count {
            if cursor == bytes.len() { break }
            let Some(tx) = self.0.tx_mut(id) else { break };
            let boundary = tx.frame_end[dir].take();
            let end = boundary.unwrap_or(bytes.len()).clamp(cursor, bytes.len());
            let data = &bytes[cursor..end];
            let frame = tx.frames[dir].get_or_insert_with(|| {
                let leading = std::mem::take(&mut capture.leading[dir]);
                Box::new(Frame { offset: capture.offsets[dir] + cursor, length: leading,
                    missing_prefix: leading != 0, skipped: std::mem::take(&mut capture.skipped[dir]),
                    ..Frame::default() })
            });
            frame.complete = boundary.is_some();
            frame.pending = if capture.inline { data.len() } else { 0 };
            frame.append(data, &mut capture.retained);
            cursor = end;
        }
        capture.offsets[dir] += bytes.len();
    }

    /// Limit nested response decompression. Zero removes the layer limit.
    #[cfg(feature = "native-only")]
    pub fn set_response_layer_limit(&mut self, limit: u32) {
        self.0.response_layer_limit = (limit != 0).then_some(limit);
    }

    // Mirror HTPHandleError. Warnings are connection-scoped until a
    // parser call returns. Keep distinct codes on the active transaction.
    #[cfg(feature = "native-only")]
    fn collect_events(&mut self, response: bool, start: usize) {
        use crate::log::HtpLogCode::*;
        if !response {
            for id in start..self.count() {
                let Some(tx) = self.0.tx_mut(id) else { continue };
                if tx.request_progress < HtpRequestProgress::BODY { continue }
                if tx.is_protocol_0_9 && tx.request_method_number == crate::request::HtpMethod::Unknown &&
                        matches!(tx.request_protocol_number, crate::transaction::HtpProtocol::Invalid |
                            crate::transaction::HtpProtocol::Unknown) && !tx.events.contains(&REQUEST_LINE_INVALID) {
                    tx.events.push(REQUEST_LINE_INVALID);
                }
                if matches!(tx.request_auth_type, crate::transaction::HtpAuthType::UNRECOGNIZED) &&
                        !tx.events.contains(&AUTH_UNRECOGNIZED) {
                    tx.events.push(AUTH_UNRECOGNIZED);
                }
            }
        }
        let last = self.count().saturating_sub(1);
        let id = if response { self.0.response_index().min(last) } else { last };
        // After an unmatched response advances the request cursor,
        // HTP can already have an empty slot for the next response.
        // Keep diagnostics on the completed transaction, even if its
        // request was retired earlier by one-sided inspection.
        let id = if response && self.0.tx(id).is_some_and(|tx| !tx.is_started()) {
            id.saturating_sub(1)
        } else { id };
        while let Some(log) = self.0.conn.get_next_log() {
            // Count all messages, including repeats. Only the transaction
            // which crosses the connection-wide limit gets the diagnostic.
            self.2 = self.2.saturating_add(1);
            if let Some(tx) = self.0.tx_mut(id) {
                // Preserve separate repeated header diagnostics and every
                // acknowledged gap, with a bounded transaction history.
                if !matches!(log.msg.code, UNKNOWN | ERROR) && (!tx.events.contains(&log.msg.code) ||
                    (matches!(log.msg.code, INVALID_GAP | RESPONSE_HEADER_REPETITION | RESPONSE_BODY_UNEXPECTED |
                        UNABLE_TO_MATCH_RESPONSE_TO_REQUEST) && tx.events.len() < 256)) {
                    tx.events.push(log.msg.code);
                }
                if self.2 == 512 { tx.warning_limit = Some(tx.events.len()); }
            }
        }
    }

    /// Supply contiguous bytes. The caller retains any unconsumed suffix.
    pub fn feed(&mut self, response: bool, bytes: &[u8]) -> (HtpStreamState, usize) {
        self.feed_slice(response, bytes, false)
    }

    /// TCP delivers a whole slice when HTP waits for the peer. Capture
    /// that same range for frames, including a CONNECT line terminator.
    /// A protocol switch still returns the exact upgrade boundary.
    pub fn feed_stream(&mut self, response: bool, bytes: &[u8]) -> (HtpStreamState, usize) {
        self.feed_slice(response, bytes, true)
    }

    fn feed_slice(&mut self, response: bool, bytes: &[u8], stream: bool) -> (HtpStreamState, usize) {
        #[cfg(feature = "native-only")]
        let start = self.0.request_index();
        #[cfg(feature = "native-only")]
        let first = if response { self.0.response_index() } else { start };
        let result = if response {
            let state = self.0.response_data(bytes.into(), None);
            (state, self.0.response_data_consumed())
        } else {
            let state = self.0.request_data(bytes.into(), None);
            (state, self.0.request_data_consumed())
        };
        let result = if stream && result.0 == HtpStreamState::DATA_OTHER {
            (result.0, bytes.len())
        } else { result };
        #[cfg(feature = "native-only")]
        {
            self.capture(usize::from(response), first, &bytes[..result.1.min(bytes.len())]);
            self.collect_events(response, start);
        }
        result
    }

    /// Supply a confirmed hole without synthesizing body bytes.
    pub fn gap(&mut self, response: bool, length: usize) -> HtpStreamState {
        #[cfg(feature = "native-only")]
        let start = self.0.request_index();
        #[cfg(feature = "native-only")]
        if let Some(capture) = &mut self.1 {
            let dir = usize::from(response);
            capture.streams[dir].gap(length);
            let id = if response { self.0.response_index() } else { start };
            let left = if response { self.0.response_body_data_left }
                else { self.0.request_body_data_left };
            if let Some(frame) = self.0.tx_mut(id).and_then(|tx| tx.frames[dir].as_mut()) {
                // The body hook only sees the part inside Content-Length.
                // The unobserved prefix of the next message contributes to
                // its length but cannot be inspected as a complete frame.
                let part = left.filter(|n| *n > 0).map_or(length, |n| n.min(length as u64) as usize);
                frame.gap(part);
                capture.leading[dir] += length - part;
            } else if capture.leading[dir] > 0 {
                capture.leading[dir] += length;
            } else {
                // Completion measures the distance from the previous
                // callback even if there was no frame open in the gap.
                capture.skipped[dir] += length;
            }
            capture.offsets[dir] += length;
        }
        let state = if response { self.0.response_data(length.into(), None) }
        else { self.0.request_data(length.into(), None) };
        #[cfg(feature = "native-only")]
        self.collect_events(response, start);
        state
    }

    /// A reset after a missing response header does not complete the
    /// partial line. Retain only lines already delivered as body bytes.
    pub fn finish_reset(&mut self) {
        if self.0.response_state == crate::connection_parser::State::Line {
            self.0.response_buf = Bstr::new();
        }
        self.finish();
    }

    /// Close the request stream before delivering a response queued at EOF.
    /// In particular a request line may be delimited by the end of input.
    pub fn finish_request(&mut self) {
        self.0.request_close(None);
    }

    /// The stream ended with data queued beyond an unconfirmed hole.
    /// EOF can finalize parser progress but cannot complete this file.
    /// Do not deliver a synthetic gap or alter earlier transactions.
    #[cfg(feature = "native-only")]
    pub fn interrupt_file(&mut self, response: bool) {
        let id = if response { self.0.response_index() } else { self.0.request_index() };
        if let Some(tx) = self.0.tx_mut(id) {
            let open = if response { tx.response_progress != HtpResponseProgress::COMPLETE }
                else { tx.request_progress != HtpRequestProgress::COMPLETE };
            if open { tx.file_interrupted[usize::from(response)] = true; }
        }
    }

    /// Signal EOF in both directions before draining remaining transactions.
    pub fn finish(&mut self) {
        // The parser adapter drains warnings when data is delivered,
        // before closing the connection. EOF can finish files and
        // transactions but has no subsequent warning delivery of its own.
        self.0.close(None);
    }

    /// Number of started transactions, including those already released.
    pub fn count(&self) -> usize {
        self.0.tx_size()
    }

    /// Inspect a transaction by its zero-based connection-local ID.
    pub fn get(&self, id: usize) -> Option<View<'_>> {
        self.0.tx(id).map(|tx| View(tx, #[cfg(feature = "native-only")] None))
    }

    /// Switch from the HTTP body limit to file depth. Only the prefix
    /// retained up to this point is available to the file handler. Later
    /// callbacks append normally without changing the HTTP entity lengths.
    #[cfg(feature = "native-only")]
    pub fn select_file(&mut self, id: usize, response: bool, limit: usize, depth: usize) {
        let Some(tx) = self.0.tx_mut(id) else { return };
        let dir = usize::from(response);
        if tx.file_omitted[dir].is_some() { return }
        let size = if response { tx.response_entity_len } else { tx.request_entity_len };
        tx.file_omitted[dir] = Some(size.saturating_sub(limit as u64));
        if let Some(memory) = &mut tx.memory { memory.select_depth(dir, depth); }
        let prefix = &mut tx.body_prefix[dir];
        if limit <= prefix.len() {
            prefix.truncate(limit);
            tx.overflow[dir] = false;
        }
    }

    /// Attach the response file to a byte range spanning parser calls.
    #[cfg(feature = "native-only")]
    pub fn start_range(&mut self, id: usize, writer: Option<memory::RangeWriter>) {
        if let Some(memory) = self.0.tx_mut(id).and_then(|tx| tx.memory.as_mut()) {
            if let Some(writer) = writer {
                memory.start_range(writer);
            } else {
                memory.range_refused = true;
            }
        }
    }

    /// Release the parser reference once the range has been submitted.
    #[cfg(feature = "native-only")]
    pub fn end_range(&mut self, id: usize) {
        if let Some(memory) = self.0.tx_mut(id).and_then(|tx| tx.memory.as_mut()) {
            memory.range = None;
        }
    }

    /// Release a file buffer once the directional file logger
    /// has seen it. Keep the terminal state for other consumers.
    #[cfg(feature = "native-only")]
    pub fn release_file(&mut self, id: usize, response: bool) {
        if let Some(memory) = self.0.tx_mut(id).and_then(|tx| tx.memory.as_mut()) {
            memory.release_file(usize::from(response));
        }
    }

    /// Incomplete frames are emitted at stream close. Keep their data
    /// charged against the frame capture limit after releasing the transaction.
    #[cfg(feature = "native-only")]
    pub fn deferred_frames(&self, response: bool) -> impl Iterator<Item = (usize, &Frame)> {
        self.1.iter().flat_map(move |capture| capture.deferred[usize::from(response)].iter()
            .map(|(id, frame)| (*id, frame.as_ref())))
    }

    /// Detach a frame still awaiting TCP delivery. Its bytes continue
    /// to count against this session's capture limit after tx removal.
    #[cfg(feature = "native-only")]
    pub fn defer_frame(&mut self, id: usize, response: bool) {
        let dir = usize::from(response);
        let Some(capture) = self.1.as_mut() else { return };
        if capture.deferred[dir].len() >= 259 { return }
        let Some(tx) = self.0.tx_mut(id) else { return };
        if let Some(mut frame) = tx.frames[dir].take() {
            frame.complete |= if response { tx.response_progress == HtpResponseProgress::COMPLETE }
                else { tx.request_progress == HtpRequestProgress::COMPLETE };
            capture.deferred[dir].push((id, frame));
        }
    }

    /// Discard an already processed transaction after both directions advance.
    pub fn release(&mut self, id: usize) {
        if id < self.0.request_index() && id < self.0.response_index() {
            self.remove(id);
        }
    }

    /// A one-sided stream can retire a request before its reply arrives.
    /// Leave the response cursor in place so a later reply is unmatched.
    #[cfg(feature = "native-only")]
    pub fn release_unanswered(&mut self, id: usize) {
        if id < self.0.request_index() && self.0.tx(id).is_some_and(|tx|
                tx.response_progress == HtpResponseProgress::NOT_STARTED) {
            self.remove(id);
        }
    }

    fn remove(&mut self, id: usize) {
        #[cfg(feature = "native-only")]
        if let (Some(capture), Some(tx)) = (&mut self.1, self.0.tx_mut(id)) {
            for slot in &mut tx.frames {
                if let Some(frame) = slot.take() { capture.retained -= frame.data.len(); }
            }
        }
        self.0.remove_tx(id);
    }
}

/// Read-only HTTP fields, valid until the next mutable operation on the session.
#[derive(Clone, Copy)]
pub struct View<'a>(&'a Transaction, #[cfg(feature = "native-only")] Option<&'a [u8]>);

fn bytes(field: &Option<Bstr>) -> Option<&[u8]> {
    field.as_ref().map(|v| v.as_slice())
}

impl<'a> View<'a> {
    /// Whether HTP has finished parsing the trailing fields on this side.
    #[cfg(feature = "native-only")]
    pub fn has_trailers(self, response: bool) -> bool {
        self.0.trailers[usize::from(response)]
    }

    /// Original bytes when frame capture was enabled.
    #[cfg(feature = "native-only")]
    pub fn frame(self, response: bool) -> Option<&'a Frame> {
        self.0.frames[usize::from(response)].as_deref()
    }

    /// Unnormalized header and trailer lines, without the start line or body.
    #[cfg(feature = "native-only")]
    pub fn raw_headers(self, response: bool) -> Option<&'a [u8]> {
        let header = self.0.raw_headers[usize::from(response)].as_deref()?;
        (!header.incomplete && !header.bytes.is_empty()).then_some(header.bytes.as_slice())
    }

    /// Whether this transaction reached the connection message limit.
    #[cfg(feature = "native-only")]
    pub fn warning_limit(self) -> Option<usize> { self.0.warning_limit }

    /// Transaction warnings in parser order, including request flags.
    #[cfg(feature = "native-only")]
    pub fn events(self) -> &'a [crate::log::HtpLogCode] {
        &self.0.events
    }

    /// The line flags are available to detection immediately. A packet
    /// logger needs an update from a header, body, warning or peer first.
    #[cfg(feature = "native-only")]
    pub fn reportable_events(self) -> &'a [crate::log::HtpLogCode] {
        if self.0.events.len() == usize::from(self.0.pending_line_flags) &&
                self.0.request_progress < HtpRequestProgress::BODY &&
                self.0.response_progress == HtpResponseProgress::NOT_STARTED {
            return &[]
        }
        self.events()
    }

    /// Whether both streams have completed this transaction.
    pub fn complete(self) -> bool {
        self.0.request_progress == HtpRequestProgress::COMPLETE
            && self.0.response_progress == HtpResponseProgress::COMPLETE
    }

    /// Progress in the request and response parsers.
    pub fn progress(self) -> (HtpRequestProgress, HtpResponseProgress) {
        (self.0.request_progress, self.0.response_progress)
    }
    /// Response line without the line ending.
    pub fn response_line(self) -> Option<&'a [u8]> { bytes(&self.0.response_line) }
    /// Request line without the line ending.
    pub fn line(self) -> Option<&'a [u8]> { bytes(&self.0.request_line) }
    /// Recognized request method, distinct from the raw token returned by method().
    pub fn method_number(self) -> crate::request::HtpMethod { self.0.request_method_number }
    /// Parsed HTTP version, including HTTP/0.9 and invalid or absent versions.
    pub fn version(self, response: bool) -> crate::transaction::HtpProtocol {
        if response { self.0.response_protocol_number } else { self.0.request_protocol_number }
    }
    /// Distinguish a malformed status from a missing status line.
    pub fn status_number(self) -> HtpResponseNumber { self.0.response_status_number }
    /// Request method.
    pub fn method(self) -> Option<&'a [u8]> { bytes(&self.0.request_method) }
    /// Original request target.
    pub fn raw_uri(self) -> Option<&'a [u8]> { bytes(&self.0.request_uri) }
    /// Path used by the file logger, with the configured HTP normalization.
    pub fn path(self) -> Option<&'a [u8]> {
        bytes(&self.0.parsed_uri.as_ref()?.path)
    }
    /// HTTP/1 response files prefer Content-Disposition. An authority
    /// alone, as in CONNECT, has no path to use as a fallback.
    pub fn file_name(self, response: bool) -> Option<&'a [u8]> {
        if response {
            if let Some(name) = self.response_header(b"content-disposition").and_then(disposition_filename) {
                return Some(name)
            }
        }
        self.path()
    }

    /// Path from the original request target, without authority or query.
    pub fn raw_path(self) -> Option<&'a [u8]> {
        // A response without a request gets a synthetic path and
        // parsed_uri, but no raw request URI to parse.
        let uri = self.0.parsed_uri_raw.as_ref().or(self.0.parsed_uri.as_ref())?;
        bytes(&uri.path)
    }
    /// Normalized path and query.
    pub fn uri(self) -> Option<&'a [u8]> {
        if self.0.cfg.decoder_cfg.normalized_uri_include_all {
            bytes(&self.0.complete_normalized_uri)
        } else {
            bytes(&self.0.partial_normalized_uri)
        }
    }
    /// Host parsed from the URI or the Host header.
    pub fn host(self) -> Option<&'a [u8]> { bytes(&self.0.request_hostname) }
    /// The URI authority takes precedence over the unmodified Host header.
    pub fn raw_host(self) -> Option<&'a [u8]> {
        self.0.parsed_uri.as_ref().and_then(|uri| bytes(&uri.hostname))
            .or_else(|| self.request_header(b"host"))
    }
    /// Port explicitly supplied by the request.
    pub fn port(self) -> Option<u16> { self.0.request_port_number }
    /// Protocol version from the response line.
    pub fn response_protocol(self) -> Option<&'a [u8]> { bytes(&self.0.response_protocol) }
    /// Reason phrase from the response line.
    pub fn response_message(self) -> Option<&'a [u8]> { bytes(&self.0.response_message) }
    /// Protocol version from the request line.
    pub fn protocol(self) -> Option<&'a [u8]> { bytes(&self.0.request_protocol) }
    /// First matching request header value.
    pub fn request_header(self, name: &[u8]) -> Option<&'a [u8]> {
        self.0.request_headers.get_nocase(name).map(|h| h.value.as_slice())
    }
    /// First matching response header value.
    pub fn response_header(self, name: &[u8]) -> Option<&'a [u8]> {
        self.0.response_headers.get_nocase(name).map(|h| h.value.as_slice())
    }
    /// Numeric status, if valid.
    pub fn status(self) -> Option<u16> {
        match self.0.response_status_number {
            HtpResponseNumber::Valid(code) => Some(code),
            _ => None,
        }
    }
    /// Response status as supplied by the server.
    pub fn status_text(self) -> Option<&'a [u8]> { bytes(&self.0.response_status) }
    /// Parsed media type.
    pub fn content_type(self) -> Option<&'a [u8]> { bytes(&self.0.response_content_type) }
    /// Response body length before transfer and content decoding.
    pub fn message_length(self) -> u64 { self.0.response_message_len }

    /// Request file length. For an incomplete identity body, include holes.
    pub fn request_length(self) -> u64 {
        if self.has_gap(false) { self.0.request_message_len } else { self.0.request_entity_len }
    }

    /// Whether the parser encountered missing bytes on this side.
    pub fn has_gap(self, response: bool) -> bool {
        let side = if response { HtpFlags::RESPONSE_MISSING_BYTES }
            else { HtpFlags::REQUEST_MISSING_BYTES };
        self.0.flags.is_set(side & !HtpFlags::MISSING_BYTES)
    }

    /// Missing bytes are included in the logical file size but do not
    /// consume the configured limit for captured response body bytes.
    pub fn response_gap_bytes(self) -> u64 {
        if self.has_gap(true) { self.0.response_message_len.saturating_sub(self.0.response_entity_len) } else { 0 }
    }

    /// Missing bytes delivered to a depth-limited response file.
    pub fn response_file_gaps(self) -> u64 {
        #[cfg(feature = "native-only")]
        if let Some(memory) = &self.0.memory { return memory.response_file_gaps }
        self.response_gap_bytes()
    }

    /// Decoded response length, or logical wire length for a gapped body.
    pub fn length(self) -> u64 {
        if self.has_gap(true) { self.0.response_message_len } else { self.0.response_entity_len }
    }
}

// The HTTP/1 response handler uses its own Content-Disposition grammar.
// Unlike MIME it looks for a literal filename= parameter, keeps escapes,
// and includes a final semicolon in the last token.
fn disposition_filename(header: &[u8]) -> Option<&[u8]> {
    const KEY: &[u8] = b"filename=";
    let line = header.trim_ascii_start();
    let mut start = 0;
    let mut quoted = false;
    for (i, &byte) in line.iter().enumerate().skip(1) {
        let escaped = line[i - 1] == b'\\';
        if !escaped && byte == b'"' { quoted = !quoted; }
        let last = i + 1 == line.len();
        if quoted || (!last && (escaped || byte != b';')) { continue }
        let token = line[start..i + usize::from(last)].trim_ascii_start();
        start = i + 1;
        if token.len() > KEY.len() && token[..KEY.len()].eq_ignore_ascii_case(KEY) {
            let value = &token[KEY.len()..];
            let value = value.strip_prefix(b"\"").unwrap_or(value);
            return Some(value.strip_suffix(b"\"").unwrap_or(value))
        }
    }
    None
}

#[cfg(feature = "native-only")]
impl Transaction {
    pub(crate) fn retain_body(&mut self, dir: usize, data: &[u8]) {
        if !data.is_empty() {
            let captured = if dir == 0 { self.request_entity_len } else { self.response_entity_len };
            self.last_body_start[dir] = usize::try_from(captured).unwrap_or(usize::MAX);
        }
        // A match must never span an unknown region. The parser still
        // offers later chunks to the inspection and file buffers even
        // when no consumer needs to retain the discontiguous data.
        let gap = View(self, None).has_gap(dir != 0);
        if gap {
            self.contiguous[dir].get_or_insert(self.body_prefix[dir].len());
        }
        let view = View(self, None);
        let file = if dir == 1 {
            view.path().is_some() || view.file_name(true).is_some()
        } else {
            matches!(view.method_number(), crate::request::HtpMethod::POST | crate::request::HtpMethod::PUT)
        };
        let prefix = &mut self.body_prefix[dir];
        let admitted = if let Some(memory) = &mut self.memory {
            let offset = self.last_body_start[dir];
            if !data.is_empty() { self.last_body_start[dir] = memory.inspected[dir]; }
            let Some(len) = memory.body(dir, offset, data.len(), file) else {
                self.contiguous[dir].get_or_insert(prefix.len());
                self.overflow[dir] = true;
                return
            };
            Some(len)
        } else { None };
        if gap && !self.cfg.store_bodies { return }
        // The short view survives a lower inspection depth. Engine
        // sessions retain additional bytes only after budget admission.
        // Standalone sessions without a budget retain their original cap.
        let short = (64usize * 1024).saturating_sub(prefix.len());
        let len = if let Some(bytes) = admitted.filter(|_| self.cfg.store_bodies) {
            data.len().min(short.max(bytes))
        } else {
            let remaining = if self.cfg.store_bodies {
                (1024usize * 1024).saturating_sub(prefix.len())
            } else { short };
            self.overflow[dir] |= data.len() > remaining;
            data.len().min(remaining)
        };
        if prefix.try_reserve(len).is_err() {
            self.contiguous[dir].get_or_insert(prefix.len());
            self.overflow[dir] = true;
            return
        }
        prefix.extend_from_slice(&data[..len]);
    }
}

#[cfg(feature = "native-only")]
impl<'a> View<'a> {
    /// The file closes as truncated when a later callback delivers
    /// bytes after the depth was reached. The final chunk can be clipped
    /// without a subsequent callback, including for compressed bodies.
    pub fn past_body_limit(self, response: bool, limit: usize) -> bool {
        self.0.last_body_start[usize::from(response)] >= limit
    }

    /// The first 64 KiB of the decoded entity, excluding transfer framing.
    pub fn body(self, response: bool) -> &'a [u8] {
        self.inspection_body(response, 64 * 1024)
    }

    /// Inspect a complete ranged download in the closing response's
    /// transaction. Request fields and the HTTP message stay on the wire.
    pub fn with_response_file(self, bytes: &'a [u8]) -> Self {
        Self(self.0, Some(bytes))
    }

    /// Bound inspection by both the configured depth and the first gap.
    pub fn inspection_body(self, response: bool, limit: usize) -> &'a [u8] {
        if let Some(file) = self.1.filter(|_| response) {
            return &file[..file.len().min(limit)]
        }
        let dir = usize::from(response);
        let prefix = &self.0.body_prefix[dir];
        &prefix[..self.0.contiguous[dir].unwrap_or(prefix.len()).min(limit)]
    }

    /// Alert loggers see the current HTTP body buffer. File storage
    /// and inspection can still use the full retained prefix.
    pub fn alert_body(self, response: bool, limit: usize) -> &'a [u8] {
        let limit = self.selected_depth(response).unwrap_or(limit);
        let data = self.inspection_body(response, limit);
        let start = self.0.memory.as_deref().map_or(0, |memory| memory.alert_start(response));
        data.get(start..).unwrap_or_default()
    }

    /// HTTP response rules inspect the file buffer. A separate body
    /// allocation may have succeeded before the file open failed.
    /// A reassembled range is an independent inspection instance.
    pub fn response_file_body(self, limit: usize) -> Option<&'a [u8]> {
        if self.1.is_none() && (self.file_open_failed(true) || self.file_name(true).is_none()) {
            return None
        }
        Some(self.inspection_body(true, limit))
    }

    /// Whether the file handler switched to stream depth.
    pub fn selected_file(self, response: bool) -> bool {
        self.0.file_omitted[usize::from(response)].is_some()
    }

    /// Selected HTTP bodies follow the file depth even when the decoded
    /// data is longer than the TCP stream that carried it.
    pub fn selected_depth(self, response: bool) -> Option<usize> {
        self.selected_file(response).then(|| self.0.memory.as_ref()
            .map_or(usize::MAX, |m| m.depth(usize::from(response))))
    }

    /// Logical file size, excluding bytes discarded before a storage rule matched.
    pub fn file_length(self, response: bool) -> u64 {
        if let Some(file) = self.1.filter(|_| response) { return file.len() as u64 }
        if let Some(file) = self.file(response) {
            if file.error || self.separate_file(response) { return file.size as u64 }
        }
        let size = if response {
            // The file callback sees decoded bytes and gaps admitted
            // under the remaining depth. A gap can stop decompression,
            // leaving a wire length shorter than the decoded prefix.
            self.0.response_entity_len.saturating_add(self.response_file_gaps())
        } else { self.request_length() };
        size.saturating_sub(self.0.file_omitted[usize::from(response)].unwrap_or(0))
    }

    fn file(self, response: bool) -> Option<&'a memory::File> {
        Some(&self.0.memory.as_ref()?.files[usize::from(response)])
    }

    /// A new upload can start after a failed open. A file handler
    /// can also accept more data than body inspection under pressure.
    pub fn separate_file(self, response: bool) -> bool {
        let Some(m) = &self.0.memory else { return false };
        let dir = usize::from(response);
        let file = &m.files[dir];
        file.start != 0 || file.size > m.inspected[dir]
    }

    /// A refused file buffer or an error on the initial write.
    pub fn file_open_failed(self, response: bool) -> bool {
        self.file(response).is_some_and(|file| file.open_failed)
    }

    /// The failed upload has already reached the file logger.
    pub fn upload_reported(self) -> bool {
        self.file(false).is_some_and(memory::File::reported)
    }

    /// A file opened successfully but a later append exceeded the budget.
    pub fn file_error(self, response: bool) -> bool {
        self.file(response).is_some_and(|file| file.error)
    }

    /// An interrupted stream may have reached parser EOF with an open file.
    pub fn file_complete(self, response: bool) -> bool {
        if self.file_error(response) || self.0.file_interrupted[usize::from(response)] ||
                (response && self.range_refused()) { return false }
        if response {
            self.0.response_progress == HtpResponseProgress::COMPLETE
        } else {
            self.0.request_progress == HtpRequestProgress::COMPLETE
        }
    }

    /// The individual file opened but its range container did not.
    pub fn range_refused(self) -> bool {
        self.0.memory.as_ref().is_some_and(|m| m.range_refused)
    }

    /// Contiguous bytes admitted to this range during body callbacks.
    pub fn range_bytes(self) -> Option<usize> {
        Some(self.0.memory.as_ref()?.range.as_ref()?.accepted)
    }

    /// Capacity reached by the response file across body callbacks.
    /// An in-order range starting at zero sees the same sequence of writes.
    pub fn response_file_capacity(self) -> usize {
        self.0.memory.as_ref().map_or(0, |m| m.response_capacity())
    }

    /// Was the file stream admitted under the shared HTTP budget?
    pub fn file_available(self, response: bool) -> bool {
        !self.file(response).is_some_and(|file| file.lost)
    }

    /// Captured bytes only. Omit an object if it exceeded the retention cap.
    pub fn file_data(self, response: bool) -> Option<&'a [u8]> {
        if response && self.1.is_some() { return self.1 }
        if !self.file_available(response) || self.file_error(response) { return None }
        let dir = usize::from(response);
        let bytes = &self.0.body_prefix[dir];
        if self.separate_file(response) {
            if self.0.overflow[dir] { return None }
            let file = self.file(response)?;
            return bytes.get(file.start..file.start.checked_add(file.size)?)
        }
        let limit = self.selected_depth(response).unwrap_or(bytes.len());
        let bytes = &bytes[..bytes.len().min(limit)];
        // A wholly missing body still represents an opened file. It has
        // a logical size and gaps, but the stored object contains no bytes.
        (!self.0.overflow[dir] && (!bytes.is_empty() || self.has_gap(response))).then_some(bytes)
    }

    /// Parsed fields in wire order with the original header name spelling.
    pub fn fields(self, response: bool) -> impl Iterator<Item = (&'a [u8], &'a [u8])> {
        let headers = if response { &self.0.response_headers } else { &self.0.request_headers };
        headers.elements.iter().map(|field| (field.name.as_slice(), field.value.as_slice()))
    }

    /// Extract a validated address from a proxy header, omitting the port.
    pub fn forwarded_address(self, header: &[u8], reverse: bool) -> Option<String> {
        let mut address = [0; 46];
        if !crate::transaction::xff_ip(reverse, self.request_header(header)?, &mut address) { return None }
        let end = address.iter().position(|&b| b == 0)?;
        std::str::from_utf8(&address[..end]).ok().map(str::to_owned)
    }

    /// Render the parsed header fields in order for rule inspection.
    pub fn headers(self, response: bool) -> Vec<u8> {
        let mut result = Vec::new();
        for (name, value) in self.fields(response) {
            result.extend_from_slice(name);
            result.extend_from_slice(b": ");
            result.extend_from_slice(value);
            result.extend_from_slice(b"\r\n");
        }
        result
    }
}

#[cfg(all(test, feature = "native-only"))]
mod event_tests {
    use super::*;
    use crate::log::HtpLogCode::*;

    #[test]
    fn interrupted_file_does_not_reopen_the_previous_response() {
        let mut parser = Session::new("127.0.0.1:1234".parse().unwrap(), "127.0.0.1:80".parse().unwrap());
        for _ in 0..2 {
            parser.feed(false, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
        }
        parser.feed(true, b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\none");
        parser.feed(true, b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\ntwo");
        parser.interrupt_file(true);
        parser.finish();
        assert!(parser.get(0).unwrap().file_complete(true));
        let second = parser.get(1).unwrap();
        assert!(second.complete());
        assert!(second.file_complete(false));
        assert!(!second.file_complete(true));
        assert!(!second.has_gap(true));
        assert_eq!(second.file_data(true), Some(b"two".as_slice()));
    }

    #[test]
    fn raw_headers_preserve_spaces_and_trailers_across_feeds() {
        let mut parser = Session::with_headers("127.0.0.1:1234".parse().unwrap(),
            "127.0.0.1:80".parse().unwrap(), false, false, true);
        parser.feed(false, b"GET /abc HTTP/1.1\r\nHost:\t");
        parser.feed(false, b"example.org\r\n\r\n");
        parser.feed(true, b"HTTP/1.1 200 OK\r\nServer:   a\r\nTransfer-Encoding: chunked\r\n\r\n");
        parser.feed(true, b"4\r\nTEST\r\n0\r\nX-End: ok\r\n\r\n");
        let tx = parser.get(0).unwrap();
        assert_eq!(tx.raw_headers(false), Some(b"Host:\texample.org\r\n\r\n".as_slice()));
        assert_eq!(tx.raw_headers(true), Some(b"Server:   a\r\nTransfer-Encoding: chunked\r\n\r\nX-End: ok\r\n\r\n".as_slice()));
    }

    #[test]
    fn preserving_path_case_is_independent_of_file_storage() {
        for storing in [false, true] {
            for (lowercase, expected) in [(false, b"/ABc"), (true, b"/abc")] {
                let mut parser = Session::with_options("127.0.0.1:1234".parse().unwrap(),
                    "127.0.0.1:80".parse().unwrap(), storing, lowercase);
                parser.feed(false, b"GET /ABc HTTP/1.1\r\nHost: test\r\n\r\n");
                let tx = parser.get(0).unwrap();
                assert_eq!(tx.uri(), Some(expected.as_slice()));
                assert_eq!(tx.path(), Some(expected.as_slice()));
                assert_eq!(tx.raw_uri(), Some(b"/ABc".as_slice()));
            }
        }
    }

    #[test]
    fn file_path_uses_normalized_separators_and_escapes() {
        let mut parser = Session::new("127.0.0.1:1234".parse().unwrap(), "127.0.0.1:80".parse().unwrap());
        parser.feed(false, b"GET //Dir//file%20name?ignored HTTP/1.1\r\nHost: test\r\n\r\n");
        let tx = parser.get(0).unwrap();
        assert_eq!(tx.raw_path(), Some(b"//Dir//file%20name".as_slice()));
        assert_eq!(tx.path(), Some(b"/Dir/file name".as_slice()));
    }

    #[test]
    fn file_paths_distinguish_authorities_from_missing_requests() {
        let session = || Session::new("127.0.0.1:1234".parse().unwrap(), "127.0.0.1:80".parse().unwrap());
        let mut parser = session();
        parser.feed(false, b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\n\r\n");
        assert_eq!(parser.get(0).unwrap().raw_path(), None);
        let mut parser = session();
        parser.feed(false, b"GET http://example.com/Path?q=1 HTTP/1.1\r\nHost: example.com\r\n\r\n");
        assert_eq!(parser.get(0).unwrap().raw_path(), Some(b"/Path".as_slice()));
        let mut parser = session();
        parser.feed(true, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        assert_eq!(parser.get(0).unwrap().raw_path(), Some(b"/libhtp::request_uri_not_seen".as_slice()));
    }

    #[test]
    fn leading_gap_counts_once_and_does_not_prefix_request_bytes() {
        let mut parser = Session::new("127.0.0.1:1234".parse().unwrap(), "127.0.0.1:80".parse().unwrap());
        parser.enable_frames(false);
        parser.feed(true, b"HTTP/1.1 204 No Content\r\n\r\n");
        parser.gap(false, 37);
        let request = b"GET /a HTTP/1.1\r\nHost: example.org\r\n\r\n";
        parser.feed(false, request);
        parser.feed(false, request);
        let first = parser.get(1).unwrap().frame(false).unwrap();
        let second = parser.get(2).unwrap().frame(false).unwrap();
        assert_eq!((first.offset, first.skipped, first.length), (37, 37, request.len()));
        assert_eq!(first.data, request);
        assert!(first.gaps.is_empty());
        assert_eq!((second.offset, second.skipped), (37 + request.len(), 0));
    }

    #[test]
    fn frame_boundaries_across_feeds_and_pipelined_requests() {
        let mut parser = Session::new("127.0.0.1:1234".parse().unwrap(), "127.0.0.1:80".parse().unwrap());
        parser.enable_frames(false);
        let first = b"GET /a HTTP/1.1\r\nHost: example.org\r\n\r\n";
        let second = b"GET /b HTTP/1.0\r\n\r\n";
        parser.feed(false, &first[..12]);
        parser.feed(false, &[&first[12..], second].concat());
        let a = parser.get(0).unwrap().frame(false).unwrap();
        let b = parser.get(1).unwrap().frame(false).unwrap();
        assert_eq!(a.data, first);
        assert_eq!(b.data, second);
        assert_eq!(b.offset, first.len());
        assert_eq!(parser.stream_frame(false).unwrap().length, first.len() + second.len());
    }

    #[test]
    fn connect_stream_captures_the_delivered_slice() {
        let mut parser = Session::new("127.0.0.1:1234".parse().unwrap(), "127.0.0.1:80".parse().unwrap());
        parser.enable_frames(false);
        let request = b"CONNECT example.org:443 HTTP/1.1\r\nHost: example.org\r\n\r\n";
        let (_, accepted) = parser.feed_stream(false, request);
        assert_eq!(accepted, request.len());
        assert_eq!(parser.stream_frame(false).unwrap().data, request);
        assert_eq!(parser.get(0).unwrap().frame(false).unwrap().data, request);
    }

    #[test]
    fn accounted_bodies_follow_admitted_depth_across_one_mib() {
        let budget = memory::Budget::new(0);
        let length = 1024 * 1024 + 8192;
        for limit in [100_000, 1024 * 1024 + 1, usize::MAX] {
            let mut parser = Session::with_storage("127.0.0.1:1234".parse().unwrap(), "127.0.0.1:80".parse().unwrap());
            assert!(budget.attach(&mut parser, [limit; 2]));
            parser.feed_stream(false, b"GET /plain HTTP/1.0\r\n\r\n");
            parser.feed_stream(true, format!("HTTP/1.0 200 OK\r\nContent-Length: {length}\r\n\r\n").as_bytes());
            for _ in 0..length / 8192 {
                parser.feed_stream(true, &[b'x'; 8192]);
            }
            let tx = parser.get(0).unwrap();
            assert_eq!(tx.body(true).len(), 65536);
            assert_eq!(tx.inspection_body(true, limit).len(), length.min(limit));
            assert_eq!(tx.file_data(true).unwrap().len(), length.min(limit));
            assert_eq!(tx.length(), length as u64);
        }
        assert_eq!(budget.stats(), (0, 0, 0));
    }

    #[test]
    fn gap_after_body_limit_triggers_the_file_hook() {
        let mut parser = Session::new("127.0.0.1:1234".parse().unwrap(), "127.0.0.1:80".parse().unwrap());
        let budget = memory::Budget::new(0);
        assert!(budget.attach(&mut parser, [3; 2]));
        parser.feed_stream(false, b"GET / HTTP/1.0\r\n\r\n");
        parser.feed_stream(true, b"HTTP/1.0 200 OK\r\nContent-Length: 8\r\n\r\nabc");
        assert!(!parser.get(0).unwrap().past_body_limit(true, 3));
        parser.gap(true, 2);
        let tx = parser.get(0).unwrap();
        assert!(tx.past_body_limit(true, 3));
        assert_eq!(tx.response_file_gaps(), 0);
        assert_eq!(tx.file_length(true), 3);
        assert_eq!(tx.length(), 5);
    }

    #[test]
    fn response_gap_is_clipped_without_consuming_body_depth() {
        let mut parser = Session::new("127.0.0.1:1234".parse().unwrap(), "127.0.0.1:80".parse().unwrap());
        let budget = memory::Budget::new(0);
        assert!(budget.attach(&mut parser, [3; 2]));
        parser.feed(false, b"GET / HTTP/1.0\r\n\r\n");
        parser.feed(true, b"HTTP/1.0 200 OK\r\nContent-Length: 8\r\n\r\nab");
        parser.gap(true, 4);
        parser.feed(true, b"gh");
        let tx = parser.get(0).unwrap();
        assert_eq!(tx.length(), 8);
        assert_eq!(tx.response_gap_bytes(), 4);
        assert_eq!(tx.response_file_gaps(), 1);
        assert_eq!(tx.file_length(true), 5);
    }

    #[test]
    fn compressed_response_gap_preserves_the_decoded_file_prefix() {
        use std::io::Write;
        let mut parser = Session::new("127.0.0.1:1234".parse().unwrap(), "127.0.0.1:80".parse().unwrap());
        let budget = memory::Budget::new(0);
        assert!(budget.attach(&mut parser, [512; 2]));
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&[b'x'; 256]).unwrap();
        let encoded = encoder.finish().unwrap();
        parser.feed(false, b"GET / HTTP/1.0\r\n\r\n");
        let headers = format!("HTTP/1.0 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            encoded.len() + 4);
        parser.feed(true, headers.as_bytes());
        parser.feed(true, &encoded);
        parser.gap(true, 4);
        let tx = parser.get(0).unwrap();
        assert!(tx.has_gap(true));
        assert_eq!(tx.length(), encoded.len() as u64);
        assert_eq!(tx.response_file_gaps(), 0);
        assert_eq!(tx.file_length(true), 256);
    }

    #[test]
    fn gaps_keep_wire_offsets_without_inventing_payload() {
        let mut parser = Session::new("127.0.0.1:1234".parse().unwrap(), "127.0.0.1:80".parse().unwrap());
        parser.enable_frames(false);
        parser.feed(false, b"GET / HTTP/1.0\r\n\r\n");
        let prefix = b"HTTP/1.0 200 OK\r\nContent-Length: 8\r\n\r\nab";
        parser.feed(true, prefix);
        parser.gap(true, 4);
        parser.feed(true, b"gh");
        let tx = parser.get(0).unwrap();
        assert_eq!(tx.length(), 8);
        assert_eq!(tx.response_gap_bytes(), 4);
        assert_eq!(tx.response_file_gaps(), 4);
        assert!(tx.past_body_limit(true, 2));
        assert!(!tx.past_body_limit(true, 3));
        assert_eq!(tx.body(true), b"ab");
        let frame = tx.frame(true).unwrap();
        assert_eq!(frame.gaps, [(prefix.len(), 4)]);
        assert_eq!(frame.length, prefix.len() + 6);
        assert!(frame.data.ends_with(b"abgh"));
    }

    #[test]
    fn gap_extending_past_body_is_split_at_content_length() {
        let mut parser = Session::new("127.0.0.1:1234".parse().unwrap(), "127.0.0.1:80".parse().unwrap());
        parser.enable_frames(false);
        parser.feed(false, b"GET / HTTP/1.0\r\n\r\nGET /b HTTP/1.0\r\n\r\n");
        let prefix = b"HTTP/1.0 200 OK\r\nContent-Length: 4\r\n\r\n";
        parser.feed(true, prefix);
        parser.gap(true, 9);
        let data = b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n";
        parser.feed(true, data);
        assert_eq!(parser.get(0).unwrap().frame(true).unwrap().gaps, [(prefix.len(), 4)]);
        let next = parser.get(1).unwrap().frame(true).unwrap();
        assert_eq!(next.offset, prefix.len() + 9);
        assert_eq!(next.length, data.len() + 5);
        assert!(!next.retained());
        assert_eq!(next.data, data);
    }

    #[test]
    fn request_line_flags_wait_for_a_transaction_update() {
        let mut parser = Session::new("127.0.0.1:1234".parse().unwrap(), "127.0.0.1:80".parse().unwrap());
        parser.feed(false, b"OPTIONS sip:user@example.org SIP/2.0\r\n");
        let tx = parser.get(0).unwrap();
        assert_eq!(tx.events(), &[URI_HOST_INVALID]);
        assert!(tx.reportable_events().is_empty());
        parser.feed(false, b"H");
        let tx = parser.get(0).unwrap();
        assert_eq!(tx.reportable_events(), &[URI_HOST_INVALID, URI_HOST_INVALID]);
    }

    #[test]
    fn repeated_request_flags_follow_header_delivery() {
        for headers in [false, true] {
            let mut parser = Session::with_headers("127.0.0.1:1234".parse().unwrap(),
                "127.0.0.1:80".parse().unwrap(), false, false, headers);
            parser.feed(false, b"OPTIONS sip:user@example.org SIP/2.0\r\nHost: example.org\r\n");
            parser.feed(false, b"Content-Length: 0\r\n\r\n");
            let tx = parser.get(0).unwrap();
            assert_eq!(tx.events().iter().filter(|&&event| event == URI_HOST_INVALID).count(), 4);
            assert_eq!(tx.raw_headers(false).is_some(), headers);
        }
    }

    #[test]
    fn a_late_reply_stays_on_the_retired_request_index() {
        let mut parser = Session::new("127.0.0.1:1234".parse().unwrap(), "127.0.0.1:80".parse().unwrap());
        parser.feed(false, b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n");
        parser.release_unanswered(0);
        assert!(parser.get(0).is_none());
        parser.feed(true, b"HTTP/1.1 204 No Content\r\n\r\n");
        assert_eq!(parser.count(), 2);
        assert_eq!(parser.get(0).unwrap().events(), &[UNABLE_TO_MATCH_RESPONSE_TO_REQUEST]);
        assert!(parser.get(1).is_none_or(|tx| tx.events().is_empty()));
    }

    #[test]
    fn request_eof_before_first_response() {
        let mut parser = Session::new("127.0.0.1:1234".parse().unwrap(), "127.0.0.1:80".parse().unwrap());
        parser.feed(false, b"GET /");
        parser.finish_request();
        parser.feed(true, b"ordinary reply!");
        parser.finish();
        let tx = parser.get(0).unwrap();
        assert_eq!(tx.method(), Some(b"GET".as_slice()));
        assert_eq!(tx.length(), 15);
        assert!(!tx.events().contains(&REQUEST_LINE_INCOMPLETE));
    }

    #[test]
    fn split_headers_keep_flags_on_their_transaction() {
        let mut parser = Session::new("127.0.0.1:1234".parse().unwrap(), "127.0.0.1:80".parse().unwrap());
        parser.feed(false, b"GET / HTTP/1.1\r\nHost: example.org\r\nAuthorization: Other");
        parser.feed(false, b" value\r\n\r\nGET /next HTTP/1.1\r\nHost: example.org\r\n\r\n");
        assert_eq!(parser.get(0).unwrap().events(), &[AUTH_UNRECOGNIZED]);
        assert!(parser.get(1).unwrap().events().is_empty());
    }

    #[test]
    fn warning_survives_response_processing() {
        let mut parser = Session::new("127.0.0.1:1234".parse().unwrap(), "127.0.0.1:80".parse().unwrap());
        parser.feed(false, b"GET / HTTP/1.1\r\nHost: example.org\r\nBad Header\r\n\r\n");
        parser.feed(true, b"HTTP/1.1 204 No Content\r\n\r\n");
        assert_eq!(parser.get(0).unwrap().events(), &[REQUEST_FIELD_MISSING_COLON]);
    }
}
