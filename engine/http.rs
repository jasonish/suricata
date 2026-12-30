mod frames;
pub mod swf;
pub(crate) mod policy;
#[cfg(test)]
mod legacy;

use crate::app_proto::App;
use crate::decode::Packet;
use crate::driver::{AlertQueue, Sink, Stats};
use crate::flow::Flow;
use crate::rules::{BodyHistory, HttpBody, Rule, Selection};
use crate::driver::Replay;
use std::io;
use std::net::SocketAddr;
use suricata_htp::connection_parser::HtpStreamState;
use suricata_htp::native::{Session, View};
use suricata_htp::transaction::{HtpRequestProgress, HtpResponseProgress};

#[derive(Clone, Copy, PartialEq)]
pub enum Buffer {
    Stream, Message(bool), Upload, Filename, Extension, Frame(crate::http2::Section), Start, Names, Protocol, StatusMessage, Field(&'static [u8]),
    HeaderName, RequestHeader, ResponseHeader, Line, Method, Host, HostRaw, Uri, RawUri, UserAgent, Cookie, Referer, ResponseLine,
    Status, ContentType, Connection, Server, Headers, RawHeaders, Location, RequestBody, ResponseBody,
}

impl Buffer {
    pub(crate) fn frame_name(self) -> Option<&'static str> {
        match self {
            Self::Message(false) => Some("http1.request"),
            Self::Message(true) => Some("http1.response"),
            Self::Stream => Some("http1.stream"),
            _ => None,
        }
    }

    pub fn direction(self) -> Option<bool> {
        match self {
            Self::Message(reverse) => Some(reverse),
            Self::Field(b"accept" | b"accept-language" | b"accept-encoding") |
            Self::Upload | Self::RequestHeader | Self::Line | Self::Method | Self::Host | Self::HostRaw |
            Self::Uri | Self::RawUri | Self::UserAgent | Self::Referer | Self::RequestBody => Some(false),
            Self::Location | Self::ResponseHeader | Self::ResponseLine | Self::Status | Self::StatusMessage |
            Self::Server | Self::ResponseBody => Some(true),
            _ => None,
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "frame:http1.stream" => Self::Stream,
            "frame:http1.request" | "frame:request" => Self::Message(false),
            "frame:http1.response" | "frame:response" => Self::Message(true),
            "file.name" => Self::Filename,
            "http.accept" => Self::Field(b"accept"),
            "http.accept_enc" => Self::Field(b"accept-encoding"),
            "http.accept_lang" => Self::Field(b"accept-language"),
            "http.content_len" => Self::Field(b"content-length"),
            "http.header_names" => Self::Names,
            "http.start" | "http_start" => Self::Start,
            "http.protocol" => Self::Protocol,
            "http.stat_msg" | "http_stat_msg" => Self::StatusMessage,
            "http2.header_name" => Self::HeaderName,
            "http.request_header" => Self::RequestHeader,
            "http.response_header" => Self::ResponseHeader,
            "http.request_line" | "http_request_line" => Self::Line,
            "http.method" | "http_method" => Self::Method,
            "http.host" | "http_host" => Self::Host,
            "http.host.raw" | "http_raw_host" => Self::HostRaw,
            "http.uri" | "http_uri" => Self::Uri,
            "http.uri.raw" | "http_raw_uri" => Self::RawUri,
            "http.user_agent" | "http_user_agent" => Self::UserAgent,
            "http.cookie" | "http_cookie" => Self::Cookie,
            "http.referer" => Self::Referer,
            "http.response_line" | "http_response_line" => Self::ResponseLine,
            "http.stat_code" | "http_stat_code" => Self::Status,
            "http.content_type" => Self::ContentType,
            "http.connection" => Self::Connection,
            "http.header" | "http_header" => Self::Headers,
            "http.header.raw" | "http_raw_header" => Self::RawHeaders,
            "http.location" => Self::Location,
            "http.request_body" | "http_client_body" => Self::RequestBody,
            "http.response_body" | "http_server_body" | "file.data" | "file_data" => Self::ResponseBody,
            "http.server" => Self::Server,
            _ => return None,
        })
    }

    pub fn get(self, tx: View<'_>, reverse: bool, limits: [usize; 2]) -> Option<std::borrow::Cow<'_, [u8]>> {
        let value = match (self, reverse) {
            (Self::Filename | Self::Extension, _) => {
                if (if reverse { tx.length() } else { tx.request_length() }) == 0 ||
                        !reverse && !upload_method(tx) { return None }
                let path = inspect_filename(tx, reverse)?;
                if self == Self::Filename { return Some(path) }
                let offset = path.iter().rposition(|&b| b == b'.')?;
                return Some(std::borrow::Cow::Owned(path[offset + 1..].to_vec()));
            }
            (Self::Message(dir), _) if dir == reverse => tx.frame(reverse)
                .filter(|frame| frame.length == frame.data.len()).map(|frame| frame.data.as_slice()),
            (Self::Protocol, false) => tx.protocol(),
            (Self::Protocol, true) => tx.response_protocol(),
            (Self::RawHeaders, _) => tx.raw_headers(reverse),
            (Self::Location, true) => tx.response_header(b"location"),
            (Self::StatusMessage, true) => tx.response_message(),
            (Self::Field(key), false) => tx.request_header(key),
            (Self::Field(key), true) => tx.response_header(key),
            (Self::Start, _) => {
                let mut start = if reverse { tx.response_line()? } else { tx.line()? }.to_vec();
                start.extend_from_slice(b"\r\n");
                let headers = tx.headers(reverse);
                if !headers.is_empty() {
                    start.extend_from_slice(&headers);
                    start.extend_from_slice(b"\r\n");
                }
                return Some(std::borrow::Cow::Owned(start));
            }
            (Self::Names, _) => {
                let mut names = b"\r\n".to_vec();
                for (name, _) in tx.fields(reverse) {
                    names.extend_from_slice(name);
                    names.extend_from_slice(b"\r\n");
                }
                names.extend_from_slice(b"\r\n");
                return Some(std::borrow::Cow::Owned(names));
            }
            (Self::Headers, _) => {
                // Only the normalized http.header buffer excludes cookies.
                let cookie = if reverse { b"set-cookie".as_slice() } else { b"cookie" };
                let mut headers = Vec::new();
                for (key, value) in tx.fields(reverse) {
                    if key.eq_ignore_ascii_case(cookie) { continue }
                    headers.extend_from_slice(key);
                    headers.extend_from_slice(b": ");
                    headers.extend_from_slice(value);
                    headers.extend_from_slice(b"\r\n");
                }
                return (!headers.is_empty()).then_some(std::borrow::Cow::Owned(headers))
            }
            (Self::Upload | Self::RequestBody, false) => Some(tx.inspection_body(false, body_depth(tx, false, limits[0]))),
            (Self::ResponseBody, true) => tx.response_file_body(body_depth(tx, true, limits[1])),
            (Self::Line, false) => tx.line(),
            (Self::Method, false) => tx.method(),
            (Self::Host, false) => tx.host(),
            (Self::HostRaw, false) => tx.raw_host(),
            (Self::Uri, false) => tx.uri(),
            (Self::RawUri, false) => tx.raw_uri(),
            (Self::UserAgent, false) => tx.request_header(b"user-agent"),
            (Self::Cookie, false) => tx.request_header(b"cookie"),
            (Self::Cookie, true) => tx.response_header(b"set-cookie"),
            (Self::Referer, false) => tx.request_header(b"referer"),
            (Self::ResponseLine, true) => tx.response_line(),
            (Self::Status, true) => tx.status_text(),
            (Self::Server, true) => tx.response_header(b"server"),
            (Self::Connection, true) => tx.response_header(b"connection"),
            (Self::Connection, false) => tx.request_header(b"connection"),
            (Self::ContentType, true) => tx.response_header(b"content-type"),
            (Self::ContentType, false) => tx.request_header(b"content-type"),
            _ => None,
        };
        value.map(std::borrow::Cow::Borrowed)
    }
}

use suricata_htp::log::HtpLogCode;

const EVENTS: &[(&str, HtpLogCode)] = &[
    ("UNKNOWN_ERROR", HtpLogCode::UNKNOWN),
    ("GZIP_DECOMPRESSION_FAILED", HtpLogCode::GZIP_DECOMPRESSION_FAILED),
    ("REQUEST_FIELD_MISSING_COLON", HtpLogCode::REQUEST_FIELD_MISSING_COLON),
    ("RESPONSE_FIELD_MISSING_COLON", HtpLogCode::RESPONSE_FIELD_MISSING_COLON),
    ("INVALID_REQUEST_CHUNK_LEN", HtpLogCode::INVALID_REQUEST_CHUNK_LEN),
    ("INVALID_RESPONSE_CHUNK_LEN", HtpLogCode::INVALID_RESPONSE_CHUNK_LEN),
    ("INVALID_TRANSFER_ENCODING_VALUE_IN_REQUEST", HtpLogCode::INVALID_TRANSFER_ENCODING_VALUE_IN_REQUEST),
    ("INVALID_TRANSFER_ENCODING_VALUE_IN_RESPONSE", HtpLogCode::INVALID_TRANSFER_ENCODING_VALUE_IN_RESPONSE),
    ("INVALID_CONTENT_LENGTH_FIELD_IN_REQUEST", HtpLogCode::INVALID_CONTENT_LENGTH_FIELD_IN_REQUEST),
    ("INVALID_CONTENT_LENGTH_FIELD_IN_RESPONSE", HtpLogCode::INVALID_CONTENT_LENGTH_FIELD_IN_RESPONSE),
    ("DUPLICATE_CONTENT_LENGTH_FIELD_IN_REQUEST", HtpLogCode::DUPLICATE_CONTENT_LENGTH_FIELD_IN_REQUEST),
    ("DUPLICATE_CONTENT_LENGTH_FIELD_IN_RESPONSE", HtpLogCode::DUPLICATE_CONTENT_LENGTH_FIELD_IN_RESPONSE),
    ("100_CONTINUE_ALREADY_SEEN", HtpLogCode::CONTINUE_ALREADY_SEEN),
    ("UNABLE_TO_MATCH_RESPONSE_TO_REQUEST", HtpLogCode::UNABLE_TO_MATCH_RESPONSE_TO_REQUEST),
    ("INVALID_SERVER_PORT_IN_REQUEST", HtpLogCode::INVALID_SERVER_PORT_IN_REQUEST),
    ("INVALID_AUTHORITY_PORT", HtpLogCode::INVALID_AUTHORITY_PORT),
    ("REQUEST_HEADER_INVALID", HtpLogCode::REQUEST_HEADER_INVALID),
    ("RESPONSE_HEADER_INVALID", HtpLogCode::RESPONSE_HEADER_INVALID),
    ("MISSING_HOST_HEADER", HtpLogCode::MISSING_HOST_HEADER),
    ("HOST_HEADER_AMBIGUOUS", HtpLogCode::HOST_HEADER_AMBIGUOUS),
    ("INVALID_REQUEST_FIELD_FOLDING", HtpLogCode::INVALID_REQUEST_FIELD_FOLDING),
    ("INVALID_RESPONSE_FIELD_FOLDING", HtpLogCode::INVALID_RESPONSE_FIELD_FOLDING),
    ("REQUEST_FIELD_TOO_LONG", HtpLogCode::REQUEST_FIELD_TOO_LONG),
    ("RESPONSE_FIELD_TOO_LONG", HtpLogCode::RESPONSE_FIELD_TOO_LONG),
    ("REQUEST_LINE_INVALID", HtpLogCode::REQUEST_LINE_INVALID),
    ("REQUEST_BODY_UNEXPECTED", HtpLogCode::REQUEST_BODY_UNEXPECTED),
    ("RESPONSE_BODY_UNEXPECTED", HtpLogCode::RESPONSE_BODY_UNEXPECTED),
    ("REQUEST_SERVER_PORT_TCP_PORT_MISMATCH", HtpLogCode::REQUEST_SERVER_PORT_TCP_PORT_MISMATCH),
    ("REQUEST_URI_HOST_INVALID", HtpLogCode::URI_HOST_INVALID),
    ("REQUEST_HEADER_HOST_INVALID", HtpLogCode::HEADER_HOST_INVALID),
    ("REQUEST_AUTH_UNRECOGNIZED", HtpLogCode::AUTH_UNRECOGNIZED),
    ("REQUEST_HEADER_REPETITION", HtpLogCode::REQUEST_HEADER_REPETITION),
    ("RESPONSE_HEADER_REPETITION", HtpLogCode::RESPONSE_HEADER_REPETITION),
    ("DOUBLE_ENCODED_URI", HtpLogCode::DOUBLE_ENCODED_URI),
    ("URI_DELIM_NON_COMPLIANT", HtpLogCode::URI_DELIM_NON_COMPLIANT),
    ("METHOD_DELIM_NON_COMPLIANT", HtpLogCode::METHOD_DELIM_NON_COMPLIANT),
    ("REQUEST_LINE_LEADING_WHITESPACE", HtpLogCode::REQUEST_LINE_LEADING_WHITESPACE),
    ("TOO_MANY_ENCODING_LAYERS", HtpLogCode::TOO_MANY_ENCODING_LAYERS),
    ("REQUEST_TOO_MANY_LZMA_LAYERS", HtpLogCode::REQUEST_TOO_MANY_LZMA_LAYERS),
    ("RESPONSE_TOO_MANY_LZMA_LAYERS", HtpLogCode::RESPONSE_TOO_MANY_LZMA_LAYERS),
    ("ABNORMAL_CE_HEADER", HtpLogCode::ABNORMAL_CE_HEADER),
    ("RESPONSE_MULTIPART_BYTERANGES", HtpLogCode::RESPONSE_MULTIPART_BYTERANGES),
    ("RESPONSE_ABNORMAL_TRANSFER_ENCODING", HtpLogCode::RESPONSE_ABNORMAL_TRANSFER_ENCODING),
    ("RESPONSE_CHUNKED_OLD_PROTO", HtpLogCode::RESPONSE_CHUNKED_OLD_PROTO),
    ("RESPONSE_INVALID_PROTOCOL", HtpLogCode::RESPONSE_INVALID_PROTOCOL),
    ("RESPONSE_INVALID_STATUS", HtpLogCode::RESPONSE_INVALID_STATUS),
    ("REQUEST_LINE_INCOMPLETE", HtpLogCode::REQUEST_LINE_INCOMPLETE),
    ("PROTOCOL_CONTAINS_EXTRA_DATA", HtpLogCode::PROTOCOL_CONTAINS_EXTRA_DATA),
    ("CONTENT_LENGTH_EXTRA_DATA_START", HtpLogCode::CONTENT_LENGTH_EXTRA_DATA_START),
    ("CONTENT_LENGTH_EXTRA_DATA_END", HtpLogCode::CONTENT_LENGTH_EXTRA_DATA_END),
    ("SWITCHING_PROTO_WITH_CONTENT_LENGTH", HtpLogCode::SWITCHING_PROTO_WITH_CONTENT_LENGTH),
    ("DEFORMED_EOL", HtpLogCode::DEFORMED_EOL),
    ("PARSER_STATE_ERROR", HtpLogCode::PARSER_STATE_ERROR),
    ("MISSING_OUTBOUND_TRANSACTION_DATA", HtpLogCode::MISSING_OUTBOUND_TRANSACTION_DATA),
    ("MISSING_INBOUND_TRANSACTION_DATA", HtpLogCode::MISSING_INBOUND_TRANSACTION_DATA),
    ("ZERO_LENGTH_DATA_CHUNKS", HtpLogCode::ZERO_LENGTH_DATA_CHUNKS),
    ("REQUEST_LINE_UNKNOWN_METHOD", HtpLogCode::REQUEST_LINE_UNKNOWN_METHOD),
    ("REQUEST_LINE_UNKNOWN_METHOD_NO_PROTOCOL", HtpLogCode::REQUEST_LINE_UNKNOWN_METHOD_NO_PROTOCOL),
    ("REQUEST_LINE_UNKNOWN_METHOD_INVALID_PROTOCOL", HtpLogCode::REQUEST_LINE_UNKNOWN_METHOD_INVALID_PROTOCOL),
    ("REQUEST_LINE_MISSING_PROTOCOL", HtpLogCode::REQUEST_LINE_NO_PROTOCOL),
    ("RESPONSE_LINE_INVALID_PROTOCOL", HtpLogCode::RESPONSE_LINE_INVALID_PROTOCOL),
    ("RESPONSE_LINE_INVALID_RESPONSE_STATUS", HtpLogCode::RESPONSE_LINE_INVALID_RESPONSE_STATUS),
    ("RESPONSE_BODY_INTERNAL_ERROR", HtpLogCode::RESPONSE_BODY_INTERNAL_ERROR),
    ("REQUEST_BODY_DATA_CALLBACK_ERROR", HtpLogCode::REQUEST_BODY_DATA_CALLBACK_ERROR),
    ("RESPONSE_INVALID_EMPTY_NAME", HtpLogCode::RESPONSE_INVALID_EMPTY_NAME),
    ("REQUEST_INVALID_EMPTY_NAME", HtpLogCode::REQUEST_INVALID_EMPTY_NAME),
    ("RESPONSE_INVALID_LWS_AFTER_NAME", HtpLogCode::RESPONSE_INVALID_LWS_AFTER_NAME),
    ("RESPONSE_HEADER_NAME_NOT_TOKEN", HtpLogCode::RESPONSE_HEADER_NAME_NOT_TOKEN),
    ("REQUEST_INVALID_LWS_AFTER_NAME", HtpLogCode::REQUEST_INVALID_LWS_AFTER_NAME),
    ("LZMA_DECOMPRESSION_DISABLED", HtpLogCode::LZMA_DECOMPRESSION_DISABLED),
    ("CONNECTION_ALREADY_OPEN", HtpLogCode::CONNECTION_ALREADY_OPEN),
    ("COMPRESSION_BOMB_DOUBLE_LZMA", HtpLogCode::COMPRESSION_BOMB_DOUBLE_LZMA),
    ("INVALID_CONTENT_ENCODING", HtpLogCode::INVALID_CONTENT_ENCODING),
    ("INVALID_GAP", HtpLogCode::INVALID_GAP),
    ("REQUEST_CHUNK_EXTENSION", HtpLogCode::REQUEST_CHUNK_EXTENSION),
    ("RESPONSE_CHUNK_EXTENSION", HtpLogCode::RESPONSE_CHUNK_EXTENSION),
    ("LZMA_MEMLIMIT_REACHED", HtpLogCode::LZMA_MEMLIMIT_REACHED),
    ("COMPRESSION_BOMB", HtpLogCode::COMPRESSION_BOMB),
    ("COMPRESSION_BOMB_LIMIT_REACHED", HtpLogCode::COMPRESSION_BOMB_LIMIT_REACHED),
    ("REQUEST_TOO_MANY_HEADERS", HtpLogCode::REQUEST_TOO_MANY_HEADERS),
    ("RESPONSE_TOO_MANY_HEADERS", HtpLogCode::RESPONSE_TOO_MANY_HEADERS),
];

const FILENAME_LIMIT: usize = 4096;
const RANGE_INVALID: u8 = 4;
const FILE_NAME_TOO_LONG: u8 = 8;
const TOO_MANY_WARNINGS: u8 = 16;

// Transaction events generated by the file/MIME handlers and the
// connection message counter, outside the HTP log-code namespace.
const EXTRA_EVENTS: &[(&str, u8)] = &[
    ("MULTIPART_INVALID_HEADER", crate::mime::MIME_EVENT_FLAG_INVALID_HEADER as u8),
    ("MULTIPART_NO_FILEDATA", crate::mime::MIME_EVENT_FLAG_NO_FILEDATA as u8),
    ("RANGE_INVALID", RANGE_INVALID),
    ("FILE_NAME_TOO_LONG", FILE_NAME_TOO_LONG),
    ("TOO_MANY_WARNINGS", TOO_MANY_WARNINGS),
    // Retained in the reference table for historical rules.
    ("MULTIPART_GENERIC_ERROR", 32),
];

#[derive(Clone, Copy, Debug, Default)]
pub struct ExtraEvents(u8);

#[derive(Clone, Copy)]
pub struct Inspection<'a> {
    pub whole: Option<&'a crate::ranges::Complete>,
    pub swf: Option<swf::Settings>,
    pub body_start: usize,
    pub raw_matched: bool,
    pub extra: ExtraEvents,
    pub parts: Option<&'a [crate::multipart::Part<'a>]>,
    pub file_data: Option<&'a [crate::multipart::Part<'a>]>,
}

impl Inspection<'_> {
    // Walk a superset of the instances presented to matches_http_file.
    // Multipart cursors are per signature, so search every part here.
    // Complete range files and decoded SWF data have independent cursors.
    pub(crate) fn search_body(self, field: Buffer, tx: View<'_>, reverse: bool,
                              limits: [usize; 2], digests: &Digests,
                              search: &mut dyn FnMut(&[u8]) -> bool) -> bool {
        if !reverse && matches!(field, Buffer::Upload | Buffer::ResponseBody) {
            if let Some(parts) = self.parts {
                // An upload selector always binds a part when the multipart
                // parser is active. It cannot match the envelope as well.
                return parts.iter().all(|part| search(part.data))
            }
        }
        // file.data without an explicit direction is indexed with the
        // response body. It can also inspect a non-multipart upload.
        if field.direction() != Some(reverse) &&
                (reverse || field != Buffer::ResponseBody || !upload_method(tx)) { return true }
        let limit = body_depth(tx, reverse, limits[usize::from(reverse)]);
        let mut visit = |tx: View<'_>, digests: &Digests, start: usize| {
            if reverse {
                if let Some(bytes) = self.swf.and_then(|cfg| digests.decompressed(cfg, tx, limit)) {
                    return search(bytes)
                }
            }
            tx.inspection_body(reverse, limit).get(start..).is_none_or(&mut *search)
        };
        visit(tx, digests, self.body_start) && self.whole.filter(|_| reverse)
            .is_none_or(|file| visit(tx.with_response_file(file), digests.whole(), 0))
    }
}

impl ExtraEvents {
    pub fn collect(tx: View<'_>, warnings: u32) -> Self {
        let mut events = warnings as u8;
        if tx.length() > 0 &&
                tx.response_header(b"content-range").is_some_and(crate::ranges::invalid) {
            events |= RANGE_INVALID;
        }
        if [false, true].into_iter().any(|reverse| {
            let size = if reverse { tx.length() } else { tx.request_length() };
            size > 0 && (tx.raw_uri().is_some_and(|u| u.len() > FILENAME_LIMIT) ||
                (reverse && tx.response_header(b"content-disposition").is_some_and(|h| h.len() > FILENAME_LIMIT))) &&
                original_filename(tx, reverse).is_some_and(|n| n.len() > FILENAME_LIMIT)
        }) {
            events |= FILE_NAME_TOO_LONG;
        }
        if tx.warning_limit().is_some() { events |= TOO_MANY_WARNINGS; }
        Self(events)
    }
}

#[derive(Clone, Copy, Debug)]
pub enum EventCode {
    Htp(HtpLogCode),
    Extra(u8),
    FailedProtocolChange,
}

impl EventCode {
    pub fn matches(self, flow: &Flow, tx: View<'_>, extra: ExtraEvents) -> bool {
        match self {
            Self::Extra(mask) => extra.0 & mask != 0,
            Self::Htp(code) => tx.events().contains(&code),
            Self::FailedProtocolChange => flow.detection.failed_change.is_some() && h2c(tx),
        }
    }
}

pub fn event(name: &str) -> Option<EventCode> {
    let name = name.strip_prefix("http.")?;
    if name.eq_ignore_ascii_case("failed_protocol_change") { return Some(EventCode::FailedProtocolChange) }
    EVENTS.iter().find(|(key, _)| key.eq_ignore_ascii_case(name)).map(|(_, code)| EventCode::Htp(*code))
        .or_else(|| EXTRA_EVENTS.iter().find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, mask)| EventCode::Extra(*mask)))
}

pub fn connected(tx: View<'_>) -> bool {
    tx.method() == Some(b"CONNECT") && tx.status().is_some_and(|n| (200..300).contains(&n)) &&
        tx.progress().1 >= HtpResponseProgress::BODY
}

pub fn websocket_upgrade(tx: View<'_>) -> bool {
    tx.status() == Some(101) && tx.response_header(b"upgrade").is_some_and(|v| v.eq_ignore_ascii_case(b"websocket"))
}

pub fn h2c(tx: View<'_>) -> bool {
    tx.status() == Some(101) && tx.response_header(b"upgrade").is_some_and(|v| v.eq_ignore_ascii_case(b"h2c"))
}

pub(crate) fn upload_method(tx: View<'_>) -> bool {
    matches!(tx.method(), Some(b"POST" | b"PUT"))
}

pub fn filename(tx: View<'_>, reverse: bool) -> Option<std::borrow::Cow<'_, [u8]>> {
    // HTPFileOpenWithRange registers the file only after the initial
    // append succeeds. Ordinary transfers register a failed write too.
    if reverse && tx.file_open_failed(true) &&
            tx.response_header(b"content-range").and_then(crate::ranges::partial).is_some() {
        return None
    }
    inspect_filename(tx, reverse)
}

// An initial write can fail after the file has already been created.
// A failed range open suppresses logging, but its metadata is visible
// to the file inspection engine until the object is pruned.
pub(crate) fn inspect_filename(tx: View<'_>, reverse: bool) -> Option<std::borrow::Cow<'_, [u8]>> {
    if !tx.file_available(reverse) { return None }
    let mut name = original_filename(tx, reverse)?;
    if name.len() > FILENAME_LIMIT { name.to_mut().truncate(FILENAME_LIMIT); }
    Some(name)
}

// The HTTP depth applies to the decoded body. Its size can exceed the
// reassembled TCP data even with a finite stream depth.
pub(crate) fn body_depth(tx: View<'_>, reverse: bool, configured: usize) -> usize {
    tx.selected_depth(reverse).unwrap_or(configured)
}

/// A file that crosses its depth closes on the next callback. The
/// last chunk can be clipped without marking a completed file truncated.
pub(crate) fn file_size(tx: View<'_>, reverse: bool, limit: usize) -> Option<(u64, bool)> {
    if !tx.file_available(reverse) || tx.file_name(reverse).is_none() ||
            (!reverse && !upload_method(tx)) { return None }
    let limit = body_depth(tx, reverse, limit);
    let size = tx.file_length(reverse);
    // Only response gaps advance the tracked size past captured depth.
    let gaps = if reverse { tx.response_file_gaps() } else { 0 };
    let size = if tx.separate_file(reverse) { size }
        else { size.min((limit as u64).saturating_add(gaps)) };
    let complete = tx.file_complete(reverse) && gaps == 0 &&
        !tx.past_body_limit(reverse, limit);
    Some((size, complete))
}

fn original_filename(tx: View<'_>, reverse: bool) -> Option<std::borrow::Cow<'_, [u8]>> {
    tx.file_name(reverse).map(std::borrow::Cow::Borrowed)
}

#[derive(Clone, Copy)]
pub struct Event<'a> {
    pub flow: &'a Flow,
    pub tx: View<'a>,
    pub frame: Option<frames::Alert<'a>>,
    pub id: usize,
    pub number: Option<u64>,
    pub rule: Option<&'a Rule>,
    pub reverse: bool,
    pub part: Option<&'a crate::multipart::Part<'a>>,
    pub file: bool,
    /// A deferred timeout alert runs while the parser is detached from the flow.
    pub detached: Option<&'a State>,
    pub file_expired: bool,
    pub file_sids: &'a [u32],
    pub stored: Option<crate::ranges::Stored>,
    pub whole: Option<&'a crate::ranges::Complete>,
    pub payload: Option<&'a [u8]>,
    pub wire: Option<crate::decoder_events::Wire<'a>>,
}

#[derive(Clone, Copy)]
struct StoreSelection {
    first: usize,
    number: Option<u64>,
}

pub(crate) struct Entity<'a> {
    pub size: u64,
    pub matches: &'a [u32],
    pub complete: bool,
    pub gaps: bool,
    pub clipped: bool,
    pub truncated: bool,
}

impl<'a> Event<'a> {
    pub(crate) fn state(&self) -> Option<&'a State> {
        self.detached.or(self.flow.http.as_deref())
    }

    pub(crate) fn default_file_hashes(&self) -> bool {
        self.flow.session.skipped_group[usize::from(self.reverse)] ||
            self.reverse && self.state().is_some_and(|s| self.id < s.initial_response_hashes)
    }

    fn scope(&self) -> Option<StoreSelection> {
        self.state()?.scope(self.id, self.reverse)
    }

    // A file match marks the file immediately. Broader storage flags
    // propagate from transaction or flow to files after alert logging.
    pub(crate) fn storing(&self, sids: &[u32]) -> bool {
        self.scope().map_or(!sids.is_empty(), |scope| scope.number != self.number)
    }

    /// A peer FIN can close a file one packet before its first
    /// response-side inspection. At that point only a forced lookup
    /// can supply its type. A later alert still sees the inspected file.
    fn magic_db(&self) -> Option<&'a str> {
        let db = self.flow.magic_db(usize::from(self.reverse), self.part.is_some())?;
        if self.file && self.reverse && self.number.is_some() &&
                self.flow.http.as_ref().is_some_and(|s| s.inspected_files <= self.id &&
                    !s.hook_progress[1].is_some_and(|(id, phase, bytes)|
                        id == self.id && phase >= 3 && bytes >= 512)) {
            return None
        }
        Some(db)
    }

    pub(crate) fn file_type(&self, data: &[u8], complete: bool) -> Option<String> {
        if self.part.is_none() {
            if let Some(name) = self.state().and_then(|s| s.file_types.get(&self.id))
                    .and_then(|names| names[usize::from(self.reverse)].as_ref()) {
                return Some(name.to_string())
            }
        }
        magic(self.magic_db()?, data, complete)
    }

    /// Use the same file boundary for EVE, storage metadata and Lua.
    /// Completion of the HTTP message alone does not imply that every
    /// byte reached the file tracker.
    pub(crate) fn entity(&self) -> Entity<'a> {
        let Event { flow, tx, id, reverse, file, .. } = *self;
        let size = tx.file_length(reverse);
        let matches = self.state().map_or(&[][..], |s| s.scope_matches(id, reverse));
        let complete = tx.file_complete(reverse);
        // Only count gaps delivered to the file callback. A missing
        // response line or a gap past the body limit stays in HTP.
        let gaps = tx.has_gap(reverse) && (!reverse ||
            tx.response_protocol().is_some() && tx.response_file_gaps() != 0);
        let body_limit = body_depth(tx, reverse, flow.http_limits[usize::from(reverse)]);
        let limit = (body_limit as u64).saturating_add(if reverse { tx.response_file_gaps() } else { 0 });
        // Forced output alone cannot extend the file past the configured
        // limit. Only a storage rule can request the extra body bytes.
        let separate = tx.separate_file(reverse);
        let clipped = !separate && size > limit;
        let stopped = separate && tx.past_body_limit(reverse, body_limit);
        // Timeout alerts are emitted after the final file callback.
        // An incomplete entity can no longer receive any more data.
        let truncated = stopped || file || self.number.is_none() ||
            (clipped && (!matches.is_empty() || tx.past_body_limit(reverse, body_limit))) ||
            (gaps && (complete || tx.past_body_limit(reverse, body_limit)));
        let size = if clipped { limit } else { size };
        // A compressed entity can cross the body limit in the
        // final callback, after its entire message was delivered.
        let complete = complete && !gaps && !stopped && (!clipped ||
            !tx.past_body_limit(reverse, body_limit));
        Entity { size, matches, complete, gaps, clipped, truncated }
    }

    // A matching filestore rule switches HTP to file reassembly depth.
    // A force-filestore output alone still receives the bounded HTTP body.
    pub fn file_data(&self) -> Option<&'a [u8]> {
        if let Some(part) = self.part { return Some(part.data) }
        let data = self.tx.file_data(self.reverse)?;
        if self.tx.selected_file(self.reverse) || self.tx.separate_file(self.reverse) { return Some(data) }
        Some(&data[..data.len().min(self.flow.http_limits[usize::from(self.reverse)])])
    }

    pub fn assembled(&self) -> Option<&'a crate::ranges::Complete> {
        if !self.reverse { return None }
        self.whole.or_else(|| self.flow.http.as_ref()?.whole(self.id))
    }

    pub fn emit_file(self, output: &mut impl Sink, counts: &mut Stats) -> io::Result<()> {
        if !self.reverse {
            if let Some(parts) = crate::multipart::parts(self.tx, self.flow.http_limits[0]) {
                let range = self.flow.http.as_ref().and_then(|state| state.current_parts(self.id))
                    .unwrap_or(0..parts.len());
                for (index, part) in parts.iter().enumerate().take(range.end).skip(range.start) {
                    let sids = self.flow.http.as_ref().and_then(|state| state.part_rules(self.id, index));
                    Event { part: Some(part), file_sids: sids.unwrap_or(self.file_sids), ..self }
                        .emit_one(output, counts)?;
                }
                return Ok(())
            }
        }
        self.emit_one(output, counts)
    }

    fn emit_one(mut self, output: &mut impl Sink, counts: &mut Stats) -> io::Result<()> {
        let save = output.storing() && (output.forced() || !self.file_sids.is_empty() || self.scope().is_some());
        if save {
            self.stored = self.file_data().and_then(|data| crate::ranges::Stored::write(output, counts, data));
        }
        let whole = self.assembled().map(|file| file.publish(output, counts, save));
        output.http(Event { whole: whole.as_ref(), ..self })
    }
}

/// A digest is valid only for a complete, contiguous, retained file.
/// Reuse it across all matching rules on this side of the transaction.
#[derive(Default)]
pub struct Digests {
    whole: std::cell::OnceCell<Box<Digests>>,
    swf: std::cell::OnceCell<Option<Vec<u8>>>,
    magic: [std::cell::OnceCell<Option<std::sync::Arc<str>>>; 2],
    md5: std::cell::OnceCell<[u8; 16]>,
    sha1: std::cell::OnceCell<[u8; 20]>,
    sha256: std::cell::OnceCell<[u8; 32]>,
}

pub fn magic(database: &str, data: &[u8], complete: bool) -> Option<String> {
    if data.is_empty() || (!complete && data.len() < 512) { return None }
    suricata_magic::identify(database, data).ok().flatten()
}

impl Digests {
    pub fn whole(&self) -> &Self { self.whole.get_or_init(Box::default) }

    pub fn decompressed(&self, settings: swf::Settings, tx: View<'_>, limit: usize) -> Option<&[u8]> {
        self.swf.get_or_init(|| settings.decode(tx.response_file_body(body_depth(tx, true, limit))?)).as_deref()
    }

    pub fn magic(&self, database: &str, tx: View<'_>, reverse: bool, limit: usize) -> Option<&str> {
        self.magic[usize::from(reverse)].get_or_init(|| {
            let data = tx.file_data(reverse).unwrap_or_else(|| tx.body(reverse));
            let prefix = &data[..data.len().min(body_depth(tx, reverse, limit))];
            magic(database, prefix, tx.file_complete(reverse)).map(Into::into)
        }).as_deref()
    }

    pub(crate) fn data(tx: View<'_>, reverse: bool) -> Option<&[u8]> {
        if !tx.file_complete(reverse) || tx.has_gap(reverse) { return None }
        tx.file_data(reverse)
    }

    pub fn md5(&self, tx: View<'_>, reverse: bool) -> Option<&[u8; 16]> {
        use md5::Digest;
        let data = Self::data(tx, reverse)?;
        Some(self.md5.get_or_init(|| md5::Md5::digest(data).into()))
    }

    pub fn sha1(&self, tx: View<'_>, reverse: bool) -> Option<&[u8; 20]> {
        use sha1::Digest;
        let data = Self::data(tx, reverse)?;
        Some(self.sha1.get_or_init(|| sha1::Sha1::digest(data).into()))
    }

    pub fn sha256(&self, tx: View<'_>, reverse: bool) -> Option<&[u8; 32]> {
        use sha2::Digest;
        let data = Self::data(tx, reverse)?;
        Some(self.sha256.get_or_init(|| sha2::Sha256::digest(data).into()))
    }
}

enum Delivery<'a> {
    Packet(crate::stream::Trigger<'a>, bool),
    Upgrade(Option<crate::stream::Trigger<'a>>, &'a mut [AlertQueue; 2]),
    RequestEof,
    ResponseEof,
}

#[derive(PartialEq, Eq)]
enum RequestProbe { None, Short, Retry, Exhausted, Gap }

impl RequestProbe {
    fn pending(flow: &Flow, replay: &Replay) -> Self {
        let Some(stream) = &flow.streams[0] else { return Self::None };
        let ack = if replay.inline { None } else { flow.progress[1].last_ack() };
        let retained = stream.available(ack);
        if stream.leading_gap() { return Self::Gap }
        if retained == 0 { return Self::None }
        // The peer may acknowledge discarded or missing data. Never
        // count those sequence positions as an unrecognized request.
        if flow.progress[0].isn().is_some_and(|seq| stream.base_seq() != Some(seq.wrapping_add(1))) {
            return Self::Gap
        }
        if replay.probes.retry_request(flow) {
            Self::Retry
        } else if replay.probes.request_exhausted(flow, retained as u32) {
            Self::Exhausted
        } else { Self::Short }
    }

    fn waiting(&self) -> bool { matches!(self, Self::Short | Self::Retry) }

    fn replay(&self) -> bool { matches!(self, Self::Exhausted | Self::Gap) }
}

// A passive ACK can advance the peer's parser before the sender
// inspects its own direction. Track the two cursors independently,
// sharing the alert limit for each still-retained transaction.
#[derive(Default)]
struct Guesses {
    inspected: [usize; 2],
    packet: Option<usize>,
    alerts: std::collections::BTreeMap<usize, u16>,
}

#[derive(Clone, Copy)]
enum RuleMatch {
    Partial { progress: crate::rules::UploadProgress, raw: bool },
    Paired { raw: bool, before_download: bool },
    Complete(usize),
}

pub struct State {
    pub swf: Option<swf::Settings>,
    guesses: Option<Box<Guesses>>,
    pub(crate) connect_h2: Option<Box<crate::http2::State>>,
    previous: Option<usize>,
    alert_limit: usize,
    stream_logged: [bool; 2],
    frames: Option<Box<frames::Delivery>>,
    body_logged: std::collections::BTreeMap<usize, [Option<usize>; 2]>,
    body_config: [policy::Body; 2],
    body_inspected: std::collections::BTreeMap<usize, [usize; 2]>,
    body_history: BodyHistory,
    multipart: crate::multipart::Cache,
    // A None entry is a range already accepted by the shared assembler.
    ranged: std::collections::BTreeMap<usize, Option<crate::ranges::Complete>>,
    hook_progress: [Option<(usize, usize, u64)>; 2],
    parser: Session,
    reported: std::collections::BTreeMap<usize, (usize, u8)>,
    next: usize,
    lines: [usize; 2],
    inspected: [usize; 2],
    bodies: [usize; 2],
    raw_complete: [usize; 2],
    raw_upload: bool,
    raw_body: [(usize, u64); 2],
    logged: usize,
    // Without a transaction logger the anomaly walk advances only
    // when the flow worker can clean up the transaction.
    updates: crate::hooks::Updates,
    parsed: Option<usize>,
    cleanup: usize,
    one_sided_log: bool,
    file_logging: bool,
    initial_response_hashes: usize,
    reassembly_depth: usize,
    inspect_request: bool,
    inspect_response: bool,
    drop_progress: Option<[usize; 2]>,
    drop_log_pending: bool,
    tx_logging: bool,
    next_file: usize,
    // A capped file can be logged before a to-client packet gets to
    // inspect the final bytes. Pruning for alerts follows inspection.
    inspected_files: usize,
    file_types: std::collections::BTreeMap<usize, [Option<std::sync::Arc<str>>; 2]>,
    last_file_packet: Option<u64>,
    response_prefix: Vec<u8>,
    request_probe: RequestProbe,
    initial_request_gap: bool,
    delivered_request_gap: u32,
    counted_response_probe: bool,
    probe_dcerpc: bool,
    probe_sip: bool,
    tunnel_request: bool,
    next_upload: usize,
    // Start of file data still eligible when a new file reopens
    // filesize inspection. Request bodies are delivered in order.
    size_data: Option<(usize, usize)>,
    // Parts closed before this packet are no longer attached to its alerts.
    parts: std::collections::BTreeMap<usize, std::ops::Range<usize>>,
    // Filestore selects the attachments still present during a match.
    // Previously logged parts have already left the file container.
    part_sids: std::collections::BTreeMap<(usize, usize), Vec<u32>>,
    // A directional filestore rule may match a download and request
    // storage only for uploads. Retain the match separately from storage.
    scope_matches: std::collections::BTreeMap<(usize, bool), Vec<u32>>,
    inline: bool,
    matched: std::collections::BTreeMap<(usize, u32, u32, bool), RuleMatch>,
    log_disabled: std::collections::BTreeSet<usize>,
    download_sids: std::collections::BTreeMap<usize, Vec<u32>>,
    upload_sids: std::collections::BTreeMap<usize, Vec<u32>>,
    // A scope controls future storage without attributing a new
    // signature match to those files.
    flow_storage: [Option<StoreSelection>; 2],
    tx_storage: std::collections::BTreeMap<(usize, bool), StoreSelection>,
    defer_response: bool,
    final_inspection: crate::rules::FinalInspection,
    passive_drop: bool,
    reset_eof: bool,
    response_eof: bool,
    closed: bool,
    stopped: bool,
    // The flow can expose a transaction even when the delivery that
    // created it failed before the application counter was updated.
    tx_before_error: Option<u64>,
    pub alloc_error: bool,
}

impl State {
    pub(crate) fn parser_error(&self) -> bool { self.tx_before_error.is_some() }

    pub(crate) fn counted_transactions(&self, total: u64) -> u64 {
        self.tx_before_error.unwrap_or(total)
    }

    pub fn pending(&self, dir: usize) -> std::ops::Range<usize> {
        self.bodies[dir]..self.parser.count()
    }

    fn scope(&self, id: usize, reverse: bool) -> Option<StoreSelection> {
        // A decision on a pipelined request cannot apply retroactively
        // to a file from a preceding transaction.
        self.flow_storage[usize::from(reverse)].filter(|s| id >= s.first)
            .or_else(|| self.tx_storage.get(&(id, reverse)).copied())
    }

    pub fn scope_matches(&self, id: usize, reverse: bool) -> &[u32] {
        self.scope_matches.get(&(id, reverse)).map_or(&[], Vec::as_slice)
    }

    pub fn part_rules(&self, id: usize, index: usize) -> Option<&[u32]> {
        self.part_sids.get(&(id, index)).map(Vec::as_slice)
    }

    pub fn store_rules(&self, id: usize, reverse: bool) -> Option<&[u32]> {
        let rules = if reverse { &self.download_sids } else { &self.upload_sids };
        rules.get(&id).map(Vec::as_slice)
    }

    pub fn current_parts(&self, id: usize) -> Option<std::ops::Range<usize>> {
        self.parts.get(&id).cloned()
    }

    pub fn file_expired(&self, id: usize, number: Option<u64>) -> bool {
        self.inspected_files > id && self.last_file_packet != number
    }

    // HTP resets the raw inspection minimum for each message. Once
    // body inspection advances, the parser no longer needs that prefix.
    pub(crate) fn raw_depth(&self, dir: usize) -> usize {
        let (id, _) = self.raw_body[dir];
        // A response file reaching its capture limit advances the
        // file cursor. HTP retains the minimum TCP history until the
        // body itself has grown enough to prune its in-flight bytes.
        let config = self.body_config[dir];
        let inspected = if dir == 1 {
            // Pruning happens before appending a callback. A single
            // delivery can contain more than one HTTP chunk.
            self.parser.get(id).is_some_and(|tx|
                tx.past_body_limit(true, config.prune_after().saturating_add(1)))
        } else { self.body_inspected.get(&id).is_some_and(|p| p[dir] > 0) };
        if self.raw_complete[dir] <= id && inspected {
            0
        } else { config.minimum }
    }

    // Closing a regular upload sets the raw inspection depth to
    // the absolute request edge. The next request header restores
    // the configured minimum. Multipart closes each part separately.
    pub(crate) fn file_raw_depth(&self, dir: usize) -> usize {
        if dir == 0 && self.raw_upload { usize::MAX } else { self.raw_depth(dir) }
    }

    pub fn detected(&self) -> bool {
        self.alloc_error || self.parser.count() != 0 || self.parser.transaction_refused()
    }

    // A gap before the first response header completes the protocol
    // probe without identifying the peer. Each such delivery counts.
    pub(crate) fn flow_count(&self, flow: &Flow) -> u64 {
        if self.initial_request_gap && flow.gap[0] {
            // Each delivery of an unidentified request gap counts once.
            // Ignore duplicate observations by the detector on earlier ACKs.
            let later = flow.gap_count[0].saturating_sub(self.delivered_request_gap);
            1 + u64::from(later) + u64::from(self.counted_response_probe)
        } else if self.response_prefix.starts_with(b"HTTP/") { 1 }
        else { u64::from(flow.gap_count[1].max(1)) }
    }

    // A response may already be complete while a hole at the
    // beginning of its request has kept the client probe open.
    pub(crate) fn request_gap_eof(&self, flow: &Flow) -> bool {
        flow.gap[0] && !flow.detection.side_complete(0) &&
            !self.response_prefix.is_empty() && self.logged < self.parser.count()
    }

    pub(crate) fn pending_unmatched_request(&self) -> bool {
        self.inline && self.final_inspection.pending(0) && self.logged.checked_sub(1)
            .and_then(|id| self.parser.get(id)).is_some_and(|tx| tx.method().is_none() &&
                tx.events().contains(&HtpLogCode::UNABLE_TO_MATCH_RESPONSE_TO_REQUEST))
    }

    pub(crate) fn exhausted_request(&self) -> bool {
        self.request_probe == RequestProbe::Exhausted
    }

    pub(crate) fn pending_request_probe(&self) -> bool {
        self.request_probe == RequestProbe::Retry
    }

    // An acknowledged prefix alone cannot confirm that the peer speaks
    // HTTP. Wait for a version or for the registered probes to finish.
    pub fn response_pending(&self) -> bool {
        let prefix = &self.response_prefix;
        if self.probe_dcerpc && prefix.starts_with(&[5, 0]) { return prefix.len() < 16 }
        prefix.len() < 10 && self.reply_protocol().is_none()
    }

    // HTTP parsing is permissive about the status line. Protocol
    // detection independently requires a registered responder pattern.
    fn reply_protocol(&self) -> Option<App> {
        let prefix = &self.response_prefix;
        if prefix.starts_with(b"SSH-") { return Some(App::Ssh) }
        if self.probe_dcerpc && crate::dcerpc::tcp_probe(prefix) { return Some(App::Dcerpc) }
        crate::app_proto::patterns::tcp_response(prefix, self.probe_sip)
    }

    pub(crate) fn unfinished(&self, flow: &Flow, dir: usize) -> bool {
        if self.retained_frame(flow, dir) { return true }
        // A response-first inline pickup completes a synthetic
        // request. An empty client ACK cannot inspect that side.
        if self.inline && flow.session.reversed_detection && flow.progress[0].stored_end.is_none() &&
                self.parser.count() != 0 && (dir == 0 || !self.inspect_response) { return true }
        // A passive drop stops detection, but parsing and loggers still
        // consume later packets. A completed transaction can retire
        // when every direction with a rule group has caught up.
        if let Some(at) = self.drop_progress {
            let seen = at.map(|cursor| cursor >= self.parser.count());
            if crate::rules::FinalInspection::inline_close([self.inspect_request, self.inspect_response],
                    seen, !self.drop_log_pending)[dir] { return true }
        }
        // A disabled logger cannot advance through the first transaction
        // until both groups have caught up on the last delivery.
        if self.final_inspection.pending(dir) ||
                self.tx_logging && self.final_inspection.pending(1 - dir) && !flow.log_tx(App::Http, 0) ||
                flow.firewall.skip_app && self.parser.count() != 0 { return true }
        // A response EOF can finish HTP while the request inspection
        // cursor still trails a lost tail. Give that side its timeout.
        if dir == 0 && self.response_eof && !self.inline && flow.progress[0].missing_tail() { return true }
        // A response file may still be open when the request has
        // finished inspection. The file logger alone does not hold
        // that request cursor. A transaction logger couples the two.
        let wait_download = dir != 0 || !self.inspect_request || self.tx_logging;
        if self.file_logging && (wait_download && (self.next_file..self.parser.count()).any(|id|
                self.parser.get(id).is_some_and(|tx| tx.length() > 0 && filename(tx, true).is_some())) ||
                (self.next_upload..self.parser.count()).any(|id| self.parser.get(id).is_some_and(|tx|
                    tx.request_length() > 0 && upload_method(tx)))) {
            return true
        }
        // Body inspection may retain a fully logged transaction. It
        // does not keep the parser active. A gap in the first request
        // is different, since the two sides could not be paired.
        // Reaching stream depth also completes the affected direction,
        // even though HTP may never have received the response header.
        if (!self.closed || flow.progress.iter().any(|side| side.at_depth())) &&
                !self.parser_error() && !self.initial_request_gap && self.logged == self.parser.count() {
            return false
        }
        self.transactions().any(|tx| {
            let (request, response) = tx.progress();
            // A request-only transaction can still wait for a reply
            // after the last ACK. A request group advances its own
            // inspection cursor independently of the response.
            // A configured transaction logger also has to advance
            // past the last request. A passive EOF can do this even
            // for a missing response when earlier replies were parsed.
            if dir == 0 && self.inspect_request && request == HtpRequestProgress::COMPLETE &&
                    response < HtpResponseProgress::COMPLETE &&
                    (!self.tx_logging || self.logged == self.parser.count()) { return false }
            // A complete response can retire an absent request. An
            // interrupted upload still needs its own EOF callback.
            if response == HtpResponseProgress::COMPLETE && flow.gap[0] &&
                    request != HtpRequestProgress::BODY { return false }
            if request < HtpRequestProgress::COMPLETE && flow.session.received_reset(0) {
                // A passive reset before the first response flushes
                // only the partial request. Inline, the parser already
                // owns an active transaction in both directions.
                return self.inline || dir == 0 || response as usize != 0 || flow.reset_inspection()
            }
            request < HtpRequestProgress::COMPLETE || response < HtpResponseProgress::COMPLETE
        })
    }

    fn open_request_headers(&self) -> bool {
        !self.closed && self.parser.count().checked_sub(1).and_then(|id| self.parser.get(id))
            .is_some_and(|tx| tx.progress().0 == HtpRequestProgress::HEADERS)
    }

    pub(crate) fn inline_header_eof(&self) -> bool {
        self.inline && self.open_request_headers()
    }

    pub fn needs_eof(&self, dir: usize) -> bool {
        if !self.stream_logged[dir] && self.parser.stream_frame(dir != 0).is_some_and(|f| f.length > 0) {
            return true
        }
        !self.closed && self.transactions().any(|tx| {
            let (request, response) = tx.progress();
            if dir == 0 { request < HtpRequestProgress::COMPLETE }
            else { response < HtpResponseProgress::COMPLETE }
        })
    }

    // A denied request has already reached the HTTP parser. It can finish an
    // upload even though detection and later transaction hooks will be skipped.
    pub fn response_complete(&self) -> bool {
        self.transactions().any(|tx| tx.progress().1 == HtpResponseProgress::COMPLETE)
    }

    // Even a segment rejected by TCP can be the first response-side
    // packet after a client ACK completed a file. Only release completed
    // files here. Its ACK and payload cannot advance HTP.
    pub(crate) fn flush_responses(&mut self, queue: &mut AlertQueue) {
        while self.next_file < self.logged {
            let id = self.next_file;
            let Some(tx) = self.parser.get(id) else { break };
            if tx.progress().1 != HtpResponseProgress::COMPLETE || tx.range_refused() { break }
            if tx.length() != 0 && filename(tx, true).is_some() {
                let sids = self.download_sids.remove(&id).unwrap_or_default();
                queue.files.push((id, true, sids));
            }
            self.next_file += 1;
        }
    }

    pub fn blocked_uploads(&mut self, queue: &mut AlertQueue, limit: usize) {
        for id in self.next_upload..self.parser.count() {
            let Some(tx) = self.parser.get(id) else { continue };
            // A closing MIME boundary can precede the HTTP trailer.
            // A later policy drop must not discard already closed parts.
            let complete = tx.progress().0 == HtpRequestProgress::COMPLETE;
            if tx.request_length() == 0 || tx.upload_reported() { continue }
            if tx.request_header(b"content-type")
                    .is_some_and(|v| v.get(..10).is_some_and(|s| s.eq_ignore_ascii_case(b"multipart/"))) {
                if let Some(parts) = crate::multipart::parts(tx, limit) {
                    let start = self.parts.get(&id).map_or(0, |r| r.end);
                    let end = if complete { parts.len() } else { parts.iter().take_while(|p| p.closed).count() };
                    self.parts.insert(id, start..end);
                    if start >= end { continue }
                } else if !complete { continue }
            } else if !complete || !upload_method(tx) {
                continue
            }
            // The request parser closes ordinary POST and PUT files
            // before a policy can block the packet carrying their end.
            queue.files.push((id, false, self.upload_sids.remove(&id).unwrap_or_default()));
            if complete { self.next_upload = id + 1; }
        }
    }

    pub fn transactions(&self) -> impl Iterator<Item = View<'_>> {
        (self.next..self.parser.count()).filter_map(|id| self.parser.get(id))
    }

    pub(crate) fn closed(&self) -> bool {
        self.closed
    }

    pub(crate) fn framing(&self) -> bool { self.frames.is_some() }

    pub(crate) fn inspection_enabled(&self) -> bool { self.inspect_request || self.inspect_response }

    pub(crate) fn separate_response(&self) -> bool { self.defer_response && !self.pending_connect() }

    pub(crate) fn pending_connect(&self) -> bool {
        self.transactions().any(|tx| tx.method() == Some(b"CONNECT"))
    }

    pub(crate) fn prepare_connect_guess(&mut self, dir: usize) {
        // CONNECT keeps request headers active until the new protocol
        // takes over. Only the completed reply advances its cursor.
        self.switch_guess(dir, dir == 1);
    }

    pub(crate) fn prepare_upgrade_guess(&mut self, dir: usize) {
        // The switching response still has header progress until
        // the first message is delivered to the new parser.
        self.switch_guess(dir, dir == 0);
    }

    fn switch_guess(&mut self, dir: usize, complete: bool) {
        let Some(guesses) = &mut self.guesses else { return };
        let count = self.parser.count();
        guesses.packet = (guesses.inspected[dir] + 1 == count).then_some(guesses.inspected[dir]);
        if complete { guesses.inspected[dir] = count; }
    }

    pub(crate) fn prepare_packet_guess(&mut self, dir: usize) {
        let Some(guesses) = &mut self.guesses else { return };
        let start = guesses.inspected[dir];
        let count = self.parser.count();
        guesses.packet = (start + 1 == count).then_some(start);
        let first = start.max(self.next);
        guesses.inspected[dir] = (first..count).find(|&id| self.parser.get(id).is_some_and(|tx| {
            let (request, response) = tx.progress();
            if dir == 0 { request < HtpRequestProgress::COMPLETE }
            else { response < HtpResponseProgress::COMPLETE }
        })).unwrap_or(count);
    }

    pub(crate) fn record_guess(&mut self, stream: Option<bool>) {
        if self.guesses.is_none() { return }
        let id = match stream {
            Some(reverse) => self.guess(reverse).map(|(id, _)| id),
            None => self.guesses.as_ref().and_then(|g| g.packet),
        };
        if let (Some(id), Some(guesses)) = (id, &mut self.guesses) {
            let total = guesses.alerts.entry(id).or_default();
            *total = total.saturating_add(1);
        }
    }

    pub(crate) fn can_guess(&self, id: usize, limit: u8) -> bool {
        self.guesses.as_ref().and_then(|g| g.alerts.get(&id))
            .is_some_and(|n| *n <= u16::from(limit))
    }

    pub(crate) fn packet_drop_tx(&self) -> Option<crate::driver::DropTransaction> {
        let guesses = self.guesses.as_ref()?;
        let id = guesses.packet?;
        Some(crate::driver::DropTransaction::Packet {
            id: id as u64, ordinal: *guesses.alerts.get(&id)?,
        })
    }

    pub fn guess_packet(&self, limit: u8) -> Option<(usize, View<'_>)> {
        let id = self.guesses.as_ref()?.packet?;
        if !self.can_guess(id, limit) { return None }
        Some((id, self.parser.get(id)?))
    }

    pub fn guess(&self, reverse: bool) -> Option<(usize, View<'_>)> {
        let start = self.previous.unwrap_or(self.next);
        (start..self.parser.count()).rev().find_map(|id| {
            let tx = self.parser.get(id)?;
            let (request, response) = tx.progress();
            let progress = if reverse { response as usize } else { request as usize };
            (progress > 0).then_some((id, tx))
        })
    }

    pub fn transaction(&self, id: usize) -> Option<View<'_>> { self.parser.get(id) }

    pub fn whole(&self, id: usize) -> Option<&crate::ranges::Complete> {
        self.ranged.get(&id)?.as_ref()
    }

    fn assemble(&mut self, flow: &Flow, ranges: &crate::ranges::Shared) {
        // A clipped file can already be logged while HTP is still
        // consuming the rest of the entity. Include that transaction
        // until we can validate its decoded length.
        for id in self.logged.min(self.next_file)..self.parser.count() {
            if self.ranged.contains_key(&id) { continue }
            let Some(tx) = self.parser.get(id) else { continue };
            if tx.has_gap(true) || tx.length() == 0 || !tx.file_available(true) { continue }
            let Some(range) = tx.response_header(b"content-range") else { continue };
            let accepted = tx.range_bytes();
            if tx.progress().1 != HtpResponseProgress::COMPLETE {
                if accepted.is_none() && !tx.file_error(true) {
                    let (Some(host), Some(name)) = (tx.host(), filename(tx, true)) else { continue };
                    if crate::ranges::partial(range).is_none() { continue }
                    let writer = ranges.begin(flow, host, &name, range);
                    if writer.is_none() { self.ranged.insert(id, None); }
                    self.parser.start_range(id, writer);
                }
                continue
            }
            self.ranged.entry(id).or_insert_with(|| {
                let length = tx.length();
                let name = filename(tx, true)?;
                if tx.selected_file(true) && tx.file_length(true) != length { return None }
                let limit = body_depth(tx, true, flow.http_limits[1]);
                let retained = if let Some(n) = accepted { n } else {
                    if tx.file_error(true) || tx.file_length(true) != length { return None }
                    length.min(limit as u64) as usize
                };
                let body = tx.inspection_body(true, retained);
                if body.len() != retained { return None }
                let capacity = tx.response_file_capacity();
                let source = crate::ranges::Source::Http1 { length, capacity };
                ranges.inspect(source, flow, tx.host(), Some(&name), range, body)
            });
            if accepted.is_some() { self.parser.end_range(id); }
        }
    }

    fn new(flow: &mut Flow, replay: &Replay, storing: bool, raw_headers: bool) -> Self {
        let mut state = Self::open(flow, replay.http_profiles.select(flow.dst), storing, raw_headers,
            replay.alert_limit, replay.inline, replay.guess_tx);
        state.reassembly_depth = replay.budget.reassembly_depth();
        if !replay.ranges.budget.attach(&mut state.parser, flow.http_limits) {
            state.stopped = true;
            state.closed = true;
            state.alloc_error = true;
        } else {
            let response = state.body_config[1];
            state.parser.response_window(response.minimum, response.window);
        }
        state
    }

    fn open(flow: &mut Flow, profile: &policy::Server, storing: bool, raw_headers: bool,
            alert_limit: usize, inline: bool, guess_tx: bool) -> Self {
        flow.http_limits = profile.body.map(|b| b.limit);
        let storing = storing || flow.http_limits.iter().any(|&limit| limit > 65536);
        let parser = profile.parser.open(SocketAddr::new(flow.src, flow.ports[0]),
            SocketAddr::new(flow.dst, flow.ports[1]), storing, raw_headers);
        Self { initial_response_hashes: 0, reassembly_depth: 0, body_config: profile.body, ranged: Default::default(), body_inspected: Default::default(), body_history: Default::default(), multipart: Default::default(), swf: profile.swf, guesses: guess_tx.then(Default::default), connect_h2: None, previous: None, inline, hook_progress: [None; 2], stream_logged: [false; 2], frames: None, body_logged: Default::default(), reported: Default::default(), matched: Default::default(), log_disabled: Default::default(), alert_limit, parser, next: 0, logged: 0, updates: Default::default(), parsed: None, cleanup: 0, one_sided_log: false, file_logging: false, inspect_request: false, inspect_response: false, drop_progress: None, drop_log_pending: false, tx_logging: false, next_file: 0, inspected_files: 0, file_types: Default::default(), last_file_packet: None, response_prefix: Vec::new(), request_probe: RequestProbe::None, initial_request_gap: false, delivered_request_gap: 0, counted_response_probe: false, probe_dcerpc: false, probe_sip: false, tunnel_request: false, next_upload: 0, size_data: None, parts: Default::default(), part_sids: Default::default(), scope_matches: Default::default(), upload_sids: Default::default(), flow_storage: [None; 2], tx_storage: Default::default(), download_sids: Default::default(), defer_response: false, final_inspection: Default::default(), passive_drop: false, reset_eof: false, response_eof: false, closed: false, alloc_error: false, lines: [0; 2], inspected: [0; 2], bodies: [0; 2], raw_complete: [0; 2], raw_upload: false, raw_body: [(0, 0); 2], stopped: false, tx_before_error: None }
    }

    // A worker timeout still runs the transaction loggers if both
    // streams ran out of segments beyond their last delivered byte.
    // Neither side reaches parser EOF in that case. An unchanged,
    // incomplete transaction has no progress to log.
    fn missing_eof(flow: &Flow) -> bool {
        flow.progress.iter().enumerate().all(|(dir, progress)| progress.missing_tail() &&
            progress.stored_end.zip(flow.progress[1 - dir].last_ack())
                .is_some_and(|(end, ack)| ack.wrapping_sub(end) as i32 >= 0))
    }

    // Preserve an open file's truncation across parser EOF without
    // inventing a gap between two captured chunks.
    fn interrupt_missing_files(&mut self, flow: &Flow) {
        for (dir, progress) in flow.progress.iter().enumerate() {
            // When the final stored chunk was first released at
            // timeout, the normal body callback still closes the file.
            if progress.missing_tail() && progress.stored_end.zip(flow.progress[1 - dir].last_ack())
                    .is_some_and(|(end, ack)| ack.wrapping_sub(end) as i32 >= 0) {
                self.parser.interrupt_file(dir == 1);
            }
        }
    }

    fn drain_side(&mut self, flow: &mut Flow, dir: usize) {
        // A valid ACK can confirm only part of a hole. At EOF deliver the
        // rest of that gap and the captured run following it, even when
        // the closing packet could not acknowledge those bytes.
        // A peer reset cannot acknowledge missing data beyond the last
        // receiver ACK. Inline delivery can still release a complete run
        // following the final confirmed gap.
        let peer_reset = flow.tcp_state == "closed" && flow.flags[1 - dir] & 4 != 0;
        let end = if peer_reset && self.inline {
            let ack = flow.progress[1 - dir].last_ack().map(|n| n.wrapping_sub(1));
            flow.streams[dir].as_ref().and_then(|s|
                s.delivery_stream(flow.raw.as_deref(), dir).inline_edge(ack))
        } else if flow.gap[dir] && !peer_reset {
            flow.streams[dir].as_ref().and_then(|s|
                s.delivery_stream(flow.raw.as_deref(), dir).queued_end())
        } else if !self.inline && dir == 1 && flow.tcp_state != "closed" {
            // The peer can acknowledge a hole before the first segment
            // beyond it arrives. At timeout release that run only when
            // the ACK reaches into the gap. A queued segment alone leaves
            // the pending file truncated at the last contiguous byte.
            flow.streams[dir].as_ref().and_then(|s| s.delivery_stream(flow.raw.as_deref(), dir)
                .inline_edge(flow.progress[1 - dir].last_ack()))
        } else { None };
        self.process_stream(flow, dir, end, true);
    }

    fn process(&mut self, flow: &mut Flow, dir: usize, ack: Option<u32>) {
        self.process_stream(flow, dir, ack, false);
    }

    fn process_stream(&mut self, flow: &mut Flow, dir: usize, ack: Option<u32>, eof: bool) {
        if self.stopped || self.closed { return }
        // A short, unidentified prefix cannot start another request
        // after inline delivery has already logged an unmatched response.
        if self.inline && dir == 0 && self.request_probe == RequestProbe::Short &&
                self.logged != 0 { return }
        if let Some(stream) = &mut flow.streams[dir] {
            // If the server identified HTTP before any request arrived,
            // a missing initial request starts at the SYN sequence even
            // when no request stream existed at protocol selection.
            if dir == 0 && self.initial_request_gap && !flow.gap[0] &&
                    stream.consumed == 0 && stream.available(ack) != 0 {
                if let Some(start) = stream.base_seq().zip(flow.client_seq)
                        .map(|(base, first)| base.wrapping_sub(first)).filter(|&n| n as i32 > 0) {
                    flow.gap[0] = true;
                    flow.gap_count[0] += 1;
                    self.delivered_request_gap = flow.gap_count[0];
                    self.parsed = Some(dir);
                    stream.skip_initial_gap(start);
                    self.parser.gap(false, start as usize);
                }
            }
            loop {
                let mut wait_for_peer = false;
                stream.feed_delivery(flow.raw.as_deref(), dir, ack, |data| {
                    let before = self.parser.count();
                    let (result, consumed) = self.parser.feed_stream(dir != 0, data);
                    // In an inline response-first pickup, the parser can
                    // open a file before detection disables unused hashes.
                    // A header alone has not yet opened that file.
                    if dir == 1 && self.inline && flow.packets[1] == 1 && flow.session.reversed_detection {
                        let count = self.parser.count();
                        if count != 0 {
                            let open = self.parser.get(count - 1).is_some_and(|tx| tx.length() != 0);
                            self.initial_response_hashes = count - usize::from(!open);
                        }
                    }
                    if consumed != 0 { self.parsed = Some(dir); }
                    if let Some(batch) = &mut self.frames { batch.sides[dir].updated |= consumed != 0; }
                    wait_for_peer = result == HtpStreamState::DATA_OTHER;
                    if dir == 1 && self.response_prefix.len() < 16 {
                        // The first successful response callback counts
                        // the flow independently if replaying a request
                        // gap already completed detection on that side.
                        if self.response_prefix.is_empty() && self.delivered_request_gap != 0 &&
                                result == HtpStreamState::DATA {
                            self.counted_response_probe = true;
                        }
                        let len = consumed.min(16 - self.response_prefix.len());
                        self.response_prefix.extend_from_slice(&data[..len]);
                    }
                    if result == HtpStreamState::ERROR { self.tx_before_error.get_or_insert(before as u64); }
                    // A failed transaction creation has already stopped
                    // the parser. Do not retry it with synthetic EOF.
                    if self.parser_error() && self.parser.transaction_refused() { self.closed = true; }
                    self.stopped = matches!(result, HtpStreamState::ERROR | HtpStreamState::TUNNEL | HtpStreamState::STOP);
                    consumed
                });
                if self.stopped { break }
                // The parser can wait for a response without consuming
                // the pending request. A confirmed hole still has to
                // reach it before any subsequent contiguous delivery.
                let Some(length) = ack.and_then(|n|
                    stream.resume_delivery(flow.raw.as_deref_mut(), dir, n, wait_for_peer)) else { break };
                // The detector can report the same leading hole on
                // several ACKs before HTTP starts consuming the stream.
                if dir == 0 && self.initial_request_gap && self.delivered_request_gap == 0 {
                    self.delivered_request_gap = flow.gap_count[0] + 1;
                }
                flow.gap[dir] = true;
                flow.gap_count[dir] += 1;
                if let Some(batch) = &mut self.frames { batch.sides[dir].updated = true; }
                self.parsed = Some(dir);
                let before = self.parser.count();
                let state = self.parser.gap(dir != 0, length);
                // A gap delivered at stream EOF closes the current HTTP
                // response before the next captured run reaches HTP.
                if dir == 1 && !self.response_eof && eof && !self.inline &&
                        flow.tcp_state != "closed" {
                    self.parser.finish();
                    self.response_eof = true;
                } else if self.inline && dir == 1 && flow.tcp_state == "closed" &&
                        flow.flags[0] & 4 != 0 {
                    self.parser.finish();
                }
                // HTP can return CLOSED after completing the gapped body.
                // A subsequent segment may start the next transaction.
                if matches!(state, HtpStreamState::ERROR | HtpStreamState::STOP | HtpStreamState::TUNNEL) {
                    if state == HtpStreamState::ERROR { self.tx_before_error.get_or_insert(before as u64); }
                    self.stopped = true;
                    break;
                }
            }
        }
    }

    fn finish_delivered_request(&mut self) {
        // A delivered response leaves two EOF notifications. The
        // request-only close also runs before the connection close.
        // This matters if HTP has no next request slot after a refusal.
        if !self.closed && !self.response_eof && !self.reset_eof &&
                !self.response_prefix.is_empty() && self.parser.transaction_refused() &&
                !self.parser_error() {
            self.parser.finish_request();
        }
    }

    fn retire_inspected(&mut self, flow: &mut Flow, total: usize) {
        let ready = total.min(self.logged).min(self.next_file).min(self.bodies[0]).min(self.bodies[1]);
        for id in self.next..ready {
            if let Some(batch) = &self.frames {
                for (dir, side) in batch.sides.iter().enumerate() {
                    if side.pending(id) { self.parser.defer_frame(id, dir == 1); }
                }
            }
            // A raw stream alert can follow completion of the
            // application transaction by one or more ACKs. Retain
            // at most one completed transaction for attribution.
            if let Some(guesses) = &mut self.guesses {
                if let Some(old) = self.previous.replace(id) {
                    guesses.alerts.remove(&old);
                    self.release_transaction(old);
                }
            } else {
                self.release_transaction(id);
            }
            self.reported.remove(&id);
            self.parts.remove(&id);
            self.multipart.retire(id);
            self.scope_matches.remove(&(id, false));
            self.scope_matches.remove(&(id, true));
            self.tx_storage.remove(&(id, false));
            self.tx_storage.remove(&(id, true));
            while self.part_sids.first_key_value().is_some_and(|(&(tx, _), _)| tx <= id) {
                self.part_sids.pop_first();
            }
            self.body_logged.remove(&id);
            self.body_inspected.remove(&id);
            self.file_types.remove(&id);
            self.ranged.remove(&id);
            flow.firewall.forget_http(id);
            while self.matched.first_key_value().is_some_and(|(&(tx, ..), _)| tx <= id) {
                self.matched.pop_first();
            }
            self.next = id + 1;
        }
    }

    fn release_transaction(&mut self, id: usize) {
        // A regular file open increments files_opened even if the file
        // buffer was refused. The logger can never account for that file
        // and the transaction stays charged until the connection ends.
        // A range increments the counter only after a successful open.
        if self.file_logging && self.parser.get(id).is_some_and(|tx|
                !tx.file_available(false) || !tx.file_available(true) &&
                    tx.response_header(b"content-range").and_then(crate::ranges::partial).is_none()) {
            return
        }
        self.parser.release(id);
    }

    #[allow(clippy::too_many_arguments)]
    fn inspect(&mut self, flow: &mut Flow, delivery: Delivery<'_>, rules: Selection<'_>,
               counts: &mut Stats, output: &mut impl Sink, queue: Option<&mut AlertQueue>, hosts: &mut crate::hostbits::Table) -> io::Result<()> {
        let response_eof = matches!(delivery, Delivery::ResponseEof);
        let (trigger, reverse, upgrade, mut handoff) = match delivery {
            Delivery::Packet(trigger, reverse) => (Some(trigger), reverse, None, None),
            Delivery::RequestEof => (None, flow.packets[0] == 0, None, None),
            Delivery::ResponseEof => (None, true, None, None),
            Delivery::Upgrade(wire, queue) => (None, flow.packets[0] == 0, wire, Some(queue)),
        };
        let packet = trigger.map(|t| (t.number, reverse, t.payload));
        // A final packet from the peer can still advance inspection
        // after both FINs, without feeding the closed parser again.
        // An empty packet cannot inspect a request still awaiting
        // protocol confirmation. A late reset on a closed session
        // cannot deliver the failed request again either.
        let pending_replay = self.inline && !reverse && packet.is_some_and(|(_, _, payload)| payload.is_empty()) &&
            (self.request_probe == RequestProbe::Retry || flow.tcp_state != "closed" ||
                flow.session.previous == Some("closed") || self.pending_unmatched_request());
        if flow.passive_drop { self.drop_progress.get_or_insert(self.bodies); }
        if packet.is_some() && !pending_replay { self.final_inspection.inspect(usize::from(reverse)); }
        let mut pending = AlertQueue::new(self.alert_limit);
        let deferred = queue.is_none();
        let queue = queue.unwrap_or(&mut pending);
        let number = packet.map(|p| p.0);
        if packet.is_some() || !self.defer_response {
            if let Some((id, tx)) = (self.next..self.parser.count())
                    .find_map(|id| self.parser.get(id).map(|tx| (id, tx))) {
                // A headerless HTTP/0.9 response has no protocol signature.
                // The first response can be delivered by a synthetic EOF
                // packet, which has a direction but no capture index.
                let headerless = tx.events().contains(&HtpLogCode::REQUEST_LINE_NO_PROTOCOL) && tx.length() > 0;
                let unrecognized = id == 0 && !flow.gap[1] && !self.response_pending() &&
                    self.reply_protocol().is_none();
                if ((headerless && tx.response_protocol().is_none()) || unrecognized) &&
                        !flow.detection.failed_response() && flow.detection.fail_response() {
                    let reverse = packet.is_none_or(|p| p.1);
                    if deferred {
                        output.detection_anomaly(flow, number, reverse, "http", "APPLAYER_DETECT_PROTOCOL_ONLY_ONE_DIRECTION")?;
                    } else {
                        queue.one_direction_http = Some(reverse);
                    }
                }
            }
        }
        if number.is_some() {
            // A response can select the parser and replay the unknown
            // request. Its frame update belongs to the next delivery
            // in that direction, not the triggering ACK.
            let replayed = queue.one_direction_http.is_some() &&
                self.frames.as_ref().is_some_and(|batch| batch.sides[0].replayed);
            if !replayed || reverse {
                self.deliver_frames(flow, usize::from(reverse), trigger, rules, counts, output)?;
            }
            if replayed && self.inline {
                if let Some(batch) = &mut self.frames { batch.sides[0].updated = false; }
            }
        }
        self.file_logging = output.file_logging() || output.storing();
        // A reset can leave the response parser closed while TCP resumes.
        // The transaction logger needs EOF in both directions. A request
        // lost entirely to the segment limit has not delivered its EOF.
        let resumed = self.reset_eof && flow.session.reopened_after_reset() &&
            !(flow.progress[0].has_discarded_data() && flow.progress[0].stored_end.is_none());
        let total = self.parser.count();
        let mut candidates = Vec::new();
        flow.transactions = total as u64;
        self.retire_inspected(flow, total);
        for id in self.next..total {
            let Some(tx) = self.parser.get(id) else { continue };
            let uploads = self.multipart.report(id, tx, flow.http_limits[0]);
            let parsed = uploads.as_ref().is_some_and(|r| r.consumed != 0);
            let mut request_inspected = false;
            let extra = ExtraEvents::collect(tx, uploads.as_ref().map_or(0, |r| r.warnings));
            let events = if packet.is_none() { tx.events() } else { tx.reportable_events() };
            if !events.is_empty() || extra.0 != 0 {
                let (seen, emitted) = self.reported.entry(id).or_default();
                let mut emit = |name| queue.http_anomalies.push((id, reverse, name));
                let new = extra.0 & !*emitted;
                for &(name, mask) in EXTRA_EVENTS {
                    if mask != TOO_MANY_WARNINGS && new & mask != 0 { emit(name); }
                }
                // The warning limit follows the HTP message which reached
                // it, even if multiple messages arrived in one parser call.
                let limit = tx.warning_limit().filter(|_| new & TOO_MANY_WARNINGS != 0);
                for (i, code) in events.iter().enumerate().skip(*seen) {
                    if limit == Some(i) { emit("TOO_MANY_WARNINGS"); }
                    if *code == HtpLogCode::UNABLE_TO_MATCH_RESPONSE_TO_REQUEST && h2c(tx) { continue }
                    // A gap before the first real request can still be
                    // inspected on an unmatched response. Once its loggers
                    // have advanced, it cannot add another anomaly record.
                    // File-only logging can revisit a retained transaction.
                    if *code == HtpLogCode::INVALID_GAP && id < self.logged &&
                            (!self.file_logging || tx.length() == 0 || self.next_file > id) &&
                            (self.tx_logging || id < self.cleanup && !rules.tcp_group(flow.ports[1], reverse)) &&
                            tx.events().contains(&HtpLogCode::UNABLE_TO_MATCH_RESPONSE_TO_REQUEST) { continue }
                    if let Some((name, _)) = EVENTS.iter().find(|(_, value)| value == code) {
                        emit(name);
                    }
                }
                if limit == Some(events.len()) { emit("TOO_MANY_WARNINGS"); }
                *emitted |= extra.0;
                *seen = events.len();
            }
            let (request, response) = tx.progress();
            if !self.inline && self.raw_complete[0] <= id && rules.http_raw_window() {
                self.raw_upload = request == HtpRequestProgress::COMPLETE && upload_method(tx) &&
                    tx.request_length() > 0 && !tx.file_open_failed(false) &&
                    !tx.request_header(b"content-type").is_some_and(|name|
                        name.get(..10).is_some_and(|s| s.eq_ignore_ascii_case(b"multipart/")));
            }
            // Completing an HTTP message releases the raw stream even
            // below chunk size. The ACK parses the peer, so retain the
            // trigger until a packet in the right direction is inspected.
            for (dir, complete) in [request == HtpRequestProgress::COMPLETE,
                    response == HtpResponseProgress::COMPLETE].into_iter().enumerate() {
                // In passive mode the ACK feeds the opposite parser. A
                // growing body can trigger a raw pass before completion.
                // Track body growth separately from the file inspection
                // cursor, including callbacks after the capture limit.
                if !complete && (!self.inline || dir == 1) && self.raw_complete[dir] <= id && packet.is_some() {
                    let length = if dir == 0 { tx.request_length() } else { tx.length() };
                    let (last, previous) = self.raw_body[dir];
                    let before = if last == id { previous } else { 0 };
                    if length > before {
                        self.raw_body[dir] = (id, length);
                        if !self.inline && self.body_config[dir].release_raw(before, length) {
                            flow.trigger_raw(dir);
                        }
                    }
                }
                if complete && self.raw_complete[dir] <= id {
                    self.raw_complete[dir] = id + 1;
                    // A synthetic request has no bytes to flush. The
                    // first inline inspection also consumes its trigger
                    // before disabling raw for an unused group.
                    let synthetic = dir == 0 && (flow.session.reversed_detection ||
                        flow.session.asynchronous && flow.packets[0] == 0) &&
                        flow.progress[0].stored_end.is_none();
                    let first = self.inline && flow.session.midstream && flow.packets[dir] == 1 &&
                        !flow.session.raw_disabled_at_start && !flow.session.skipped_group[dir] &&
                        flow.session.disable_raw;
                    if !synthetic && !first { flow.trigger_raw(dir); }
                    // A passive ACK or a response selecting the parser
                    // can complete the peer's message after its last
                    // inspection pass. Only a matching signature group
                    // still needs a packet in the peer's direction.
                    if packet.is_some() && dir != usize::from(reverse) {
                        self.final_inspection = crate::rules::FinalInspection::complete(
                            rules, flow.ports[1], usize::from(reverse));
                    }
                }
            }
            // HTP supplies a synthetic request URI when a response has no
            // matching request. A headerless response can still carry a body.
            let event_only = tx.method().is_none() && tx.status_text().is_none() &&
                !(tx.length() > 0 && tx.events().contains(&HtpLogCode::UNABLE_TO_MATCH_RESPONSE_TO_REQUEST));
            let has_events = !tx.events().is_empty() || extra.0 != 0;
            if event_only {
                // At stream end the inner HTP parser can finish a
                // trailing transaction without a request or status line.
                let tunnel_end = self.closed && flow.tunnel && id > 0;
                if self.logged <= id && tunnel_end && self.inline && deferred {
                    output.http(Event { flow, tx, id, number, frame: None, rule: None, part: None, file: false,
                        reverse: false, file_sids: &[], detached: Some(self), file_expired: false, stored: None,
                        whole: None, payload: None, wire: None })?;
                    self.logged = id + 1;
                } else if !deferred && self.logged <= id && ((tunnel_end && !self.inline) || resumed) {
                    queue.http_transactions.push((id, false));
                    self.logged = id + 1;
                }
                if !has_events { continue }
            }
            if output.streaming(true) {
                let offsets = self.body_logged.entry(id).or_insert([Some(0); 2]);
                // Inline follows the packet, IDS the opposite side. At
                // shutdown the request is delivered first. The final
                // response packet can log a pending upload, but there is
                // no subsequent request to log the unacknowledged reply.
                let response_body = if self.inline { reverse } else { packet.is_some() && !reverse };
                let dir = usize::from(response_body);
                if let Some(start) = offsets[dir] {
                    let bytes = tx.inspection_body(response_body, body_depth(tx, response_body, flow.http_limits[dir]));
                    let close = packet.is_none() || if response_body { response == HtpResponseProgress::COMPLETE }
                        else { request == HtpRequestProgress::COMPLETE };
                    if bytes.len() > start || (close && start > 0) {
                        output.chunk(flow, crate::driver::Chunk { data: bytes.get(start..).unwrap_or_default(),
                            open: start == 0, close, reverse: response_body, http: Some((id, tx)) })?;
                    }
                    offsets[dir] = (!close).then_some(start.max(bytes.len()));
                }
            }
            let multipart = tx.request_header(b"content-type").is_some_and(|v|
                v.get(..10).is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"multipart/")));
            // A flow or transaction decision can save files on another
            // message. Only the matching transaction side switches from
            // the HTTP body limit to file inspection depth.
            let mut extend = [false; 2];
            let mut file_sids = [self.upload_sids.remove(&id).unwrap_or_default(), self.download_sids.remove(&id).unwrap_or_default()];
            let ready = [request >= HtpRequestProgress::HEADERS, response >= HtpResponseProgress::HEADERS];
            for (dir, ready) in ready.into_iter().enumerate() {
                // An already logged response can still be waiting for
                // its file. A passive request EOF reports its late gap
                // before the response packet runs detection and files.
                if dir == 1 && deferred && !self.inline && !reverse &&
                        id < self.logged && self.next_file <= id && !queue.http_anomalies.is_empty() {
                    queue.emit_http(flow, self, upgrade, Some((id, &file_sids)), rules.rules, output)?;
                    for (txid, side, name) in queue.http_anomalies.drain(..) {
                        output.anomaly(flow, number, side, "http", name, txid)?;
                    }
                    output.complete_packet()?;
                }
                // HTP retains progress LINE for a 100 Continue. Inspect its
                // status now and keep the line hook open for the final reply.
                let interim = dir == 1 && response == HtpResponseProgress::LINE && tx.status() == Some(100);
                // At EOF even a transaction without a response line has
                // reached response_started. Keep later hooks pending.
                let started = !ready && !interim && !event_only && packet.is_none() &&
                    rules.http_start_hook();
                if (self.defer_response && dir == 1) || self.bodies[dir] > id ||
                        (!ready && !interim && !has_events && !started) { continue }
                if packet.is_some_and(|(_, reverse, _)| usize::from(reverse) != dir) {
                    // A refused file has no response buffer. An unmatched
                    // inline response also has no real request to inspect.
                    // A group on that side still needs its next packet.
                    // Otherwise keep the ordinary delivery for file and
                    // gap events, including those without any body bytes.
                    let absent = if dir == 0 { self.inline && tx.method().is_none() }
                        else { !tx.file_available(true) };
                    if absent && tx.complete() && !rules.tcp_group(flow.ports[1], dir == 1) {
                        self.bodies[dir] = id + 1;
                    }
                    continue
                }
                // An unmatched response supplies a synthetic request.
                // Empty inline packets cannot inspect it. A response
                // first delivered on its own EOF also comes too late
                // for the request side, which has already drained.
                if dir == 0 && tx.method().is_none() &&
                        (response_eof ||
                            self.inline && packet.is_some_and(|(_, _, data)| data.is_empty())) &&
                        tx.events().contains(&HtpLogCode::UNABLE_TO_MATCH_RESPONSE_TO_REQUEST) { continue }
                if dir == 0 && id == 0 {
                    // The peer may first identify HTTP at timeout,
                    // after the request inspection pass is over. Inline
                    // replay on a server packet also requires a new
                    // client delivery before inspecting the request.
                    if !self.inline && self.request_probe == RequestProbe::Exhausted { continue }
                    if pending_replay { continue }
                }
                let progress = [request as usize, response as usize][dir];
                let line = self.lines[dir] <= id;
                let headers = self.inspected[dir] <= id &&
                    (progress >= 3 || number.is_none() || tx.method() == Some(b"CONNECT") || flow.detection.failed_change == Some(id));
                let depth = flow.streams[dir].as_ref().is_some_and(|s| s.at_depth());
                // At the start of a trailer the body is available, but
                // the last header fields may arrive on a later delivery.
                let in_trailer = if dir == 0 { request == HtpRequestProgress::TRAILER }
                    else { response == HtpResponseProgress::TRAILER };
                let trailer = self.inspected[dir] > id && tx.has_trailers(dir == 1);
                let body = progress > 3 || packet.is_none();
                // A following line commits the previous header before
                // the blank line transitions HTP to the body phase.
                let extent = if progress == 2 { tx.fields(dir == 1).count() as u64 }
                    else if dir == 0 { tx.request_length() } else { tx.length() };
                let update = (id, progress, extent);
                let advanced = self.hook_progress[dir].replace(update) != Some(update);
                if ready && !event_only { self.lines[dir] = id + 1; }
                if headers { self.inspected[dir] = id + 1; }
                if (body && !in_trailer) || packet.is_none() || depth { self.bodies[dir] = id + 1; }
                let reverse = dir == 1;
                if flow.firewall.http_td_limit.is_some_and(|limit| id >= limit) { continue }
                if self.frames.is_none() && body && self.bodies[dir] > id &&
                        !(number.is_none() && self.stream_logged[dir] && (websocket_upgrade(tx) || h2c(tx))) {
                    if let Some(frame) = tx.frame(reverse).filter(|f| !f.missing_prefix) {
                        output.http_frame(flow, number, id, reverse, frame)?;
                    }
                }
                // The configured request limit also controls when
                // inspection starts, even when a storage rule admits
                // a longer prefix for this transaction.
                let config = self.body_config[dir];
                let limit = body_depth(tx, reverse, config.limit);
                let end = tx.inspection_body(reverse, limit).len();
                let previous = self.body_inspected.get(&id).map_or(0, |cursor| cursor[dir]);
                // The final contiguous prefix can be smaller than the
                // inspection minimum even for a large, gapped upload.
                // Inspect it on stream EOF while the file is still open.
                let eof = self.reset_eof && flow.tcp_state == "closed" &&
                    flow.flags[dir] & 4 != 0 && flow.gap[dir];
                let capped = tx.past_body_limit(reverse, limit);
                let file_end = (reverse || (!multipart && upload_method(tx))) &&
                    (capped || tx.file_error(reverse));
                let start = config.start(reverse, previous, end, body || eof || (reverse && file_end));
                // The request body can be inspected as soon as it reaches
                // the limit. The file waits for the minimum or a close,
                // including truncation on the following callback.
                let file_start = if !reverse && !multipart && upload_method(tx) {
                    config.file_start(previous, end, body || eof || capped)
                } else { start };
                if start.is_some() && !body && end > 0 {
                    self.body_inspected.entry(id).or_default()[dir] = config.cursor(reverse, end);
                    if !reverse && parsed { request_inspected = rules.http_request_body(flow.ports[1]); }
                }
                // The final part may still be open. Its name is visible,
                // but its contents wait for the per-file minimum or close.
                let files = uploads.as_ref().map(|r| r.parts.as_slice());
                let first = self.parts.get(&id).map_or(0, |range| range.end);
                let closed = files.map_or(0, |items| items.partition_point(|p| p.closed));
                let available = closed + usize::from(files.and_then(|items| items.get(closed))
                    .is_some_and(|p| config.start(false, 0, p.data.len(), body).is_some()));
                let data_start = self.size_data.filter(|&(tx, _)| tx == id).map_or(0, |(_, n)| n);
                let digests = Digests::default();
                // File type, unlike the running digest, is fixed at its
                // first successful inspection. More bytes can otherwise
                // change the result of the next libmagic lookup.
                if let Some(names) = self.file_types.get(&id) {
                    for (slot, name) in digests.magic.iter().zip(names) {
                        if name.is_some() { let _ = slot.set(name.clone()); }
                    }
                }
                let earliest = start.into_iter().chain(file_start).min();
                let raw_depth = self.file_raw_depth(dir);
                let window = (earliest.is_some() || files.is_some()).then_some(HttpBody {
                    id, history: &mut self.body_history, digests: &digests,
                    view: Inspection {
                        whole: self.ranged.get(&id).and_then(Option::as_ref), swf: self.swf,
                        extra, parts: files, file_data: None, raw_matched: false, body_start: earliest.unwrap_or(0),
                    },
                });
                // After the line and headers have been inspected, only
                // later hooks and body rules can run on plain updates.
                // A trailer or parser event may reopen earlier checks.
                let after_headers = !line && !headers && !trailer && progress >= 3 && !has_events;
                let mut request_inspected_early = None;
                let mut request_body_used = None;
                for (rank, rule) in rules.http(tx, reverse, flow, after_headers, window, &mut candidates) {
                    if self.frames.is_some() && rule.http_message_frame().is_some() { continue }
                    // The switching response retires HTP at response_headers.
                    // The status line and individual headers are visible,
                    // but no complete header block is available here.
                    if reverse && handoff.is_some() && tx.status() == Some(101) &&
                            rule.response_header_block() { continue }
                    // A parser error can precede a complete request line
                    // or header block. Inspect event rules on that packet.
                    let event_ready = rule.header.http && has_events && rule.early_http_event();
                    if (event_only || (!ready && !interim)) && !event_ready &&
                            !(started && rule.http_hook() == Some(1)) { continue }
                    if rule.header.http && rules.inspects_stream(rank, true) { continue }
                    // A pass stops the alert walk. A later signature can
                    // still contribute captures to this packet.
                    let hidden = flow.transaction_passed(rank);
                    if (hidden && !rule.captures_packet()) ||
                            (rule.action == crate::rules::Action::Pass && flow.http2.is_some()) { continue }
                    // A file or request-body selector asks the stream
                    // inspector for the parser's full trigger window.
                    // A payload fast pattern must first select the
                    // signature from the ordinary raw inspection.
                    let raw_window = !self.inline && rule.http_raw_window() && !rule.payload_prefilter() &&
                        !flow.session.disable_raw &&
                        flow.raw.as_ref().is_some_and(|raw| raw.triggered(dir) &&
                            rule.payload_list_matches(raw.http_file_data(dir, raw_depth)));
                    if rule.header.paired {
                        // The two stream inspectors in a transaction share
                        // one match bit. Save the request result before the
                        // stream advances and the response becomes eligible.
                        if !reverse && !rule.response_pattern() {
                            let raw = raw_window || rule.transaction_payload() && rule.transaction_data_matches(flow, dir);
                            // Opening another file clears the shared file
                            // inspection bit, including a request filesize
                            // already recorded on this transaction.
                            let before_download = tx.length() == 0 && rule.checks_file_size(false) &&
                                (tx.request_length() > 0 || *request_inspected_early.get_or_insert_with(||
                                    rules.request_inspected(tx, flow, false)));
                            if raw || before_download {
                                let key = (id, rule.gid, rule.sid, false);
                                if let RuleMatch::Paired { raw: r, before_download: d } = self.matched.entry(key)
                                        .or_insert(RuleMatch::Paired { raw, before_download }) {
                                    *r |= raw;
                                    *d |= before_download;
                                }
                            }
                        }
                        if reverse && self.bodies[0] > id && rule.deferred_request_body() &&
                                *request_body_used.get_or_insert_with(|| rules.request_inspected(tx, flow, true)) { continue }
                        let other = match rule.http_phase(Some(!reverse)) {
                            2 => self.lines[1 - dir],
                            4.. => self.bodies[1 - dir],
                            _ => self.inspected[1 - dir],
                        };
                        let other_body = rule.http_streaming(!reverse);
                        if other <= id && !(reverse && other_body && !tx.body(!reverse).is_empty() &&
                            self.body_config[1-dir].start(!reverse, 0, tx.body(!reverse).len(), false).is_some()) { continue }
                        // Completed response files are pruned before a later
                        // request pass can fetch them again.
                        if !reverse && other_body && self.bodies[1] > id { continue }
                    }
                    let early_header = !headers && progress == 2 && advanced && extent != 0 &&
                        (rule.early_header(reverse) || (!reverse && rule.early_user_agent() &&
                            tx.request_header(b"user-agent").is_some()));
                    // A stream prefilter can match the headers before
                    // the file is available. Keep that result in the
                    // transaction and direction that produced it.
                    let file = !rule.header.paired && rule.file_selector();
                    // A later raw chunk cannot inspect a truncated
                    // file that was already released on an earlier pass.
                    let raw = rule.transaction_payload();
                    let retired = if reverse { self.next_file } else { self.next_upload };
                    if file && raw && file_end && retired > id { continue }
                    let key = (id, rule.gid, rule.sid, (file || event_ready) && reverse);
                    let previous = self.matched.get(&key).copied();
                    let raw_matched = matches!(previous, Some(RuleMatch::Partial { raw: true, .. } |
                        RuleMatch::Paired { raw: true, .. }));
                    if reverse && tx.length() > 0 && self.next_upload > id &&
                            matches!(previous, Some(RuleMatch::Paired { before_download: true, .. })) { continue }
                    if rule.header.paired && reverse && self.next_upload > id &&
                            rule.paired_request_retired(false, raw_matched) { continue }
                    let remember = previous.is_none() && file && raw &&
                        (rule.payload_prefilter() || rule.negated_payload()) && rule.group_direction(reverse) &&
                        rule.transaction_data_matches(flow, dir);
                    if remember {
                        self.matched.insert(key, RuleMatch::Partial { progress: Default::default(), raw: true });
                    }
                    let upload = !reverse && !rule.header.paired && files.is_some();
                    let property_check = upload && rule.upload_properties();
                    let data_check = upload && rule.upload_data();
                    if (property_check && closed <= first) || (data_check && available <= first) { continue }
                    // A plain filestore rule acts on the first body bytes. It
                    // must select the file before the HTTP body limit closes
                    // it, even if the inspection minimum has not been met.
                    let store_open = rule.filestore && rule.http_content_phase(None) < 4 &&
                        if reverse { tx.length() > 0 } else if multipart {
                            files.is_some_and(|items| !items.is_empty())
                        } else { tx.request_length() > 0 };
                    let start = if !reverse && !multipart && rule.upload_data() { file_start } else { start };
                    let magic_ready = rule.magic_file.is_some() && (!rule.file_data() || start.is_some()) && if upload {
                        files.is_some_and(|items| items.iter().skip(first)
                            .any(|p| p.closed || p.data.len() >= 512))
                    } else { tx.body(reverse).len() >= 512 };
                    let streaming = !body && (store_open || property_check || data_check ||
                        (reverse && start.is_some() && rule.file_data()) ||
                        (file_end && rule.checks_file_size(reverse)) || (!reverse && multipart &&
                            (rule.part_name_test() || (rule.filestore && rule.store_scope.is_none() &&
                                uploads.as_ref().is_some_and(|r| !r.parts.is_empty())))) ||
                        ((!reverse && !multipart && upload_method(tx) && tx.request_length() > 0 ||
                            reverse && tx.length() > 0) && rule.part_name_test() && rule.http_streaming(true)) ||
                        (reverse && capped &&
                            rule.store_scope.is_some_and(|scope| !scope.directions[1])) ||
                        (rule.http_streaming(reverse) && if rule.http_frame() {
                            self.inline && !tx.body(reverse).is_empty()
                        } else { start.is_some() }) ||
                        magic_ready);
                    // Raw inspection in IPS needs the actual data packet.
                    // On a 101 response, the line has already passed the
                    // negated stream prefilter on the synthetic packet.
                    if raw && self.inline && flow.protocol_switching &&
                            (!reverse || upgrade.is_none() || rule.negated_payload() && rule.http_ready() < 3) {
                        continue
                    }
                    // An empty ACK cannot start raw inspection. A stream
                    // pattern from an earlier line can still be waiting
                    // for the header block to close on this packet.
                    if raw && self.inline && packet.is_some_and(|p| p.2.is_empty()) &&
                            (line || !(rule.payload_prefilter() || rule.negated_payload())) {
                        continue
                    }
                    // HTP can publish a line or headers before the raw TCP
                    // chunk becomes available. Non-prefiltered checks keep
                    // their transaction open until a later delivery.
                    // A paired request body cannot delay a response
                    // header plus raw data until the next transaction.
                    let phase = rule.http_phase(rule.header.paired.then_some(reverse));
                    let retry = raw && after_headers && advanced && phase < 4 && !rule.negated_payload();
                    let ready = retry || match rule.http_hook() {
                        Some(1 | 2) => line,
                        Some(3) => headers || self.inline && advanced && progress == 2,
                        // Reaching stream depth triggers the remaining
                        // hooks without advancing HTP beyond its last ACK.
                        Some(4) => depth || (advanced && progress >= 3) ||
                            (self.inline && packet.is_none() && progress == 3),
                        Some(5) => depth || progress >= 4,
                        Some(6) => depth || progress >= 5,
                        _ => match phase {
                            2 => line,
                            4.. => body || streaming,
                            _ => headers || early_header || (trailer && rule.http_trailer()),
                        },
                    };
                    // The protocol switch flushes a synthetic packet for
                    // HTTP/1 before dispatching the pending bytes to HTTP/2.
                    let switching = deferred && !reverse && h2c(tx) && flow.detection.failed_change.is_none();
                    if !(ready || event_ready) || (rule.protocol_only() && (!switching ||
                            rule.action == crate::rules::Action::Alert || !rule.packet_flow_action(true))) ||
                            !rule.http_candidate(rules.rules, flow.ports[1], reverse, 1) { continue }
                    let mut parts = files;
                    if rule.filestore && !reverse && multipart && parts.is_none_or(|p| p.is_empty()) { continue }
                    // A later file in a multipart transaction can satisfy the
                    // same signature. Do not inspect the matched prefix again.
                    let select = !reverse && multipart && rule.filestore && rule.store_scope.is_none();
                    if let Some(RuleMatch::Complete(start)) = previous {
                        if !(rule.filestore || property_check) || start >= parts.map_or(0, <[_]>::len) { continue }
                        // A file-store match can remain active across a
                        // later file open. Only file properties must be
                        // checked again against the new file.
                        if !select { parts = parts.map(|p| &p[start..]); }
                    }
                    let mut file_data = None;
                    if data_check || property_check {
                        // A new file resets size and hash checks. A completed
                        // data condition can persist across later files.
                        let from = if property_check { data_start }
                            else if select && matches!(previous, Some(RuleMatch::Complete(_))) { 0 } else { first };
                        file_data = files.and_then(|items| items.get(from..available));
                        parts = files.and_then(|items| items.get(first..));
                    } else if upload && !select && rule.part_name_test() {
                        parts = files.and_then(|items| items.get(first..));
                    }
                    let inspection = Inspection { whole: self.whole(id), swf: self.swf, extra, parts, file_data, raw_matched: raw_matched || raw_window, body_start: start.unwrap_or(0) };
                    if !rule.http_bits_match(flow, id) { continue }
                    let matched = if upload {
                        let mut progress = match previous {
                            Some(RuleMatch::Partial { progress, .. }) => progress,
                            _ => Default::default(),
                        };
                        let side = crate::rules::FileSide::Request(&mut progress);
                        let matched = rule.matches_http_file(flow, tx, side, packet.map(|p| p.2),
                            &digests, inspection);
                        if !matched && progress != Default::default() && !matches!(previous, Some(RuleMatch::Complete(_))) {
                            self.matched.insert(key, RuleMatch::Partial { progress, raw: raw_matched || remember });
                        }
                        matched
                    } else {
                        rule.matches_http(flow, tx, reverse, packet.map(|p| p.2), &digests, inspection)
                    };
                    if matched {
                        if rule.script.as_ref().is_some_and(|s| !s.matches(rule, Some(flow), crate::lua::Event::Http(tx))) { continue }
                        let (src, dst) = if reverse { (flow.dst, flow.src) } else { (flow.src, flow.dst) };
                        if !hosts.evaluate_ips(&rule.hosts, src, dst, flow.end.timestamp_micros()) { continue }
                        // A split trailer exposes the combined header block
                        // again, but the last file bytes were already tested.
                        // A fresh prefilter hit on an open file can
                        // run again. A pending stream match completes once.
                        let revisit = raw && file && streaming && !file_end && !raw_matched;
                        if revisit && remember { self.matched.remove(&key); }
                        let complete = !revisit && (streaming || raw && !rule.payload_prefilter());
                        if !rule.tx_required.is_empty() || complete || interim || early_header || event_ready ||
                                rule.header.paired && (!rule.payload_prefilter() || raw_matched || file_end) ||
                                (in_trailer && !rule.http_trailer()) {
                            let count = uploads.as_ref().map_or(0, |r| r.parts.len());
                            self.matched.insert(key, RuleMatch::Complete(count));
                        }
                        if hidden {
                            rule.capture_http(flow, tx, reverse);
                            continue
                        }
                        let decision = rule.transaction_decision(flow, reverse, counts, Some(id));
                        if decision == crate::threshold::Decision::Skip { continue }
                        rule.vars.apply(&mut flow.vars);
                        rule.set_http_bits(flow, id);
                        if rule.disables_tx_log() && self.logged <= id { self.log_disabled.insert(id); }
                        rule.capture_http(flow, tx, reverse);
                        flow.bypass_pending |= number.is_some() && rule.bypass;
                        if !counts.ips && rule.action == crate::rules::Action::Drop && rule.applies_to_flow() {
                            self.passive_drop |= switching;
                        }
                        if !rule.application_action(Some(id), flow, counts, decision) { continue }
                        // One ACK can deliver several body callbacks before
                        // detection runs. A clipped chunk is still eligible
                        // for selection. A later callback at the limit has
                        // already closed the file as truncated.
                        if rule.filestore && !capped && !tx.selected_file(reverse) { extend[dir] = true; }
                        if select {
                            let start = self.parts.get(&id).map_or(0, |range| range.end);
                            let end = uploads.as_ref().map_or(0, |r| r.parts.len());
                            for index in start..end {
                                if property_check && !files.is_some_and(|parts| rule.upload_matches(&parts[index])) {
                                    continue
                                }
                                // Log each selection. A later part opening
                                // can select the still-visible file again.
                                self.part_sids.entry((id, index)).or_default().push(rule.sid);
                            }
                        } else if let Some(scope) = rule.store_scope {
                            // A flow selection reaches an existing file through
                            // the next parser update. If it already closed,
                            // retain the signature but only select later files.
                            // Transaction selections reach the logger directly.
                            let late = scope.flow && (reverse || !multipart) &&
                                (capped || tx.file_complete(reverse));
                            if !scope.directions[dir] || late {
                                let matches = self.scope_matches.entry((id, reverse)).or_default();
                                if !matches.contains(&rule.sid) { matches.push(rule.sid); }
                            }
                            for (side, requested) in scope.directions.into_iter().enumerate() {
                                if !requested { continue }
                                let first = id + usize::from(late && side == dir);
                                let selected = StoreSelection { first, number };
                                if scope.flow {
                                    self.flow_storage[side].get_or_insert(selected);
                                } else {
                                    self.tx_storage.entry((id, side == 1)).or_insert(selected);
                                }
                            }
                            if scope.directions[dir] && !late {
                                if upload {
                                    for index in first..files.map_or(0, <[_]>::len) {
                                        self.part_sids.entry((id, index)).or_default().push(rule.sid);
                                    }
                                } else if !file_sids[dir].contains(&rule.sid) {
                                    file_sids[dir].push(rule.sid);
                                }
                            }
                        } else if rule.filestore && !file_sids[dir].contains(&rule.sid) {
                            file_sids[dir].push(rule.sid);
                        }
                        if rule.noalert { continue }
                        flow.alerted = true;
                        // The retiring HTTP parser sees both directions,
                        // but each synthetic packet has its own alert cap.
                        let alerts = match handoff.as_deref_mut() {
                            Some(directions) => &mut directions[dir],
                            None => &mut *queue,
                        };
                        alerts.push(rank, false, Some((id, reverse)), counts);
                    }
                }
                if reverse && digests.whole.get().is_some_and(|w| w.magic[1].get().is_some()) {
                    if let Some(whole) = self.whole(id) { whole.magic_inspected.set(true); }
                }
                if let Some(Some(name)) = digests.magic[dir].get() {
                    self.file_types.entry(id).or_default()[dir].get_or_insert_with(|| name.clone());
                }
            }
            let (tx, uploads) = if extend.contains(&true) {
                if let Some(depth) = output.file_depth() {
                    flow.select_file_depth(depth);
                    self.reassembly_depth = depth;
                }
                for (dir, chosen) in extend.into_iter().enumerate() {
                    if chosen { self.parser.select_file(id, dir == 1, flow.http_limits[dir], self.reassembly_depth); }
                }
                let tx = self.parser.get(id).unwrap();
                (tx, crate::multipart::report(tx, flow.http_limits[0]))
            } else {
                (tx, uploads)
            };
            // On the EOF packet, a pipeline of already logged replies
            // may have one last request inspection. Sort their alerts
            // together, flushing before the next transaction output.
            if deferred && (self.logged <= id || self.next_file <= id ||
                    self.next_upload <= id && (multipart || tx.request_length() > 0) ||
                    !queue.http_anomalies.is_empty() || file_sids.iter().any(|s| !s.is_empty())) {
                queue.emit_http(flow, self, upgrade, Some((id, &file_sids)), rules.rules, output)?;
            }
            if event_only {
                if deferred {
                    for (txid, reverse, name) in queue.http_anomalies.drain(..) {
                        output.anomaly(flow, number, reverse, "http", name, txid)?;
                    }
                }
                continue
            }
            // File logging follows response inspection, or connection close
            // for bodies whose only delimiter is EOF.
            let closing = self.closed || self.parser_error() || (number.is_none() && !self.defer_response);
            let upload_depth = flow.streams[0].as_ref().is_some_and(|stream| stream.at_depth());
            // In passive mode the peer ACK feeds the parser first. Keep
            // newly closed parts until detection runs on the request side.
            let inspect_upload = closing || upload_depth || packet.is_none_or(|p| !p.1);
            // Reaching the request depth only clips the current chunk.
            // A subsequent callback truncates any still-open part.
            let upload_limit = body_depth(tx, false, flow.http_limits[0]);
            let upload_capped = tx.past_body_limit(false, upload_limit);
            let upload_error = inspect_upload && !multipart && tx.file_error(false);
            let upload_done = packet.is_none() || closing || upload_depth || upload_error ||
                (inspect_upload && (request == HtpRequestProgress::COMPLETE || upload_capped));
            if self.next_upload <= id && inspect_upload && multipart {
                if let Some(parts) = uploads.map(|r| r.parts) {
                    let start = self.parts.get(&id).map_or(0, |r| r.end);
                    let end = if upload_done { parts.len() } else { parts.iter().take_while(|p| p.closed).count() };
                    self.parts.insert(id, start..end);
                    if start < end {
                        if end < parts.len() {
                            // Another file was already open in the same
                            // inspection, so its data starts a fresh search.
                            self.size_data = Some((id, end));
                        }
                        if deferred {
                            for (index, part) in parts.iter().enumerate().take(end).skip(start) {
                                let sids = self.part_rules(id, index).unwrap_or(&file_sids[0]);
                                Event { flow, tx, id, number, frame: None, rule: None, part: Some(part), file: true,
                                    reverse: false, file_sids: sids, detached: Some(self), file_expired: false, stored: None, whole: None, payload: None, wire: None }
                                    .emit_one(output, counts)?;
                            }
                        } else {
                            queue.files.push((id, false, file_sids[0].clone()));
                        }
                    }
                    if upload_done { self.next_upload = id + 1; }
                }
            }
            let release_upload = self.next_upload <= id && upload_done &&
                tx.request_length() > 0 && upload_method(tx) && !tx.upload_reported();
            if self.next_upload <= id && upload_done {
                if release_upload {
                    if !deferred {
                        queue.files.push((id, false, std::mem::take(&mut file_sids[0])));
                    } else {
                        Event { flow, tx, id, number, frame: None, rule: None, part: None, file: true, reverse: false,
                            file_sids: &file_sids[0], detached: Some(self), file_expired: false, stored: None, whole: None, payload: None, wire: None }.emit_file(output, counts)?;
                    }
                }
                if !upload_error || !tx.file_open_failed(false) || request == HtpRequestProgress::COMPLETE || closing {
                    self.next_upload = id + 1;
                }
            } else if !file_sids[0].is_empty() {
                self.upload_sids.insert(id, std::mem::take(&mut file_sids[0]));
            }
            // A callback crossing the limit just clips the chunk. A
            // subsequent body callback closes the truncated file, which
            // becomes visible on the next packet in the file direction.
            let response_limit = body_depth(tx, true, flow.http_limits[1]);
            let capped = packet.is_some_and(|p| p.1) && tx.past_body_limit(true, response_limit) &&
                !flow.file_hashes.any();
            let download_depth = flow.streams[1].as_ref().is_some_and(|stream| stream.at_depth());
            let failed = packet.is_some_and(|p| p.1) && tx.file_error(true);
            // A refused range leaves the individual file open without
            // an HTP close callback. The stream logger truncates it at EOF.
            let ready = if tx.range_refused() {
                flow.tcp_state == "closed" && reverse
            } else {
                capped || (!flow.passive_drop && self.bodies[1] > id && response == HtpResponseProgress::COMPLETE)
            };
            if self.next_file <= id && (closing || failed || download_depth || ready) {
                if tx.length() > 0 && filename(tx, true).is_some() {
                    self.drop_log_pending |= flow.passive_drop && self.tx_logging && self.file_logging;
                    // Stream and packet rules can still set variables on
                    // this packet, including captures from noalert rules.
                    // Run the file logger after detection, as for uploads.
                    if !deferred {
                        queue.files.push((id, true, std::mem::take(&mut file_sids[1])));
                    } else {
                        Event { flow, tx, id, number, frame: None, rule: None, part: None, file: true, reverse: true,
                            file_sids: &file_sids[1], detached: Some(self), file_expired: false, stored: None, whole: self.whole(id), payload: None, wire: None }.emit_file(output, counts)?;
                    }
                }
                self.next_file = id + 1;
            } else if !file_sids[1].is_empty() {
                self.download_sids.insert(id, std::mem::take(&mut file_sids[1]));
            }
            if deferred {
                for (txid, reverse, name) in queue.http_anomalies.drain(..) {
                    // An unpaired response first parsed at EOF belongs
                    // to the response stream, even after a client reset.
                    let side = reverse || (self.inline && name == "UNABLE_TO_MATCH_RESPONSE_TO_REQUEST");
                    output.anomaly(flow, number, side, "http", name, txid)?;
                }
            }
            // A peer FIN can close HTP before the first response
            // inspection. Such a file is still visible at timeout.
            if self.next_file > id && self.inspected_files <= id && packet.is_some_and(|p| p.1) &&
                    (download_depth || (self.bodies[1] > id && response == HtpResponseProgress::COMPLETE) ||
                        tx.past_body_limit(true, response_limit)) {
                self.inspected_files = id + 1;
                self.last_file_packet = number;
            }
            // The parser cannot complete a body after that side stops
            // reassembling. Log when the other side finishes normally.
            let one_sided = flow.session.asynchronous && flow.packets[1] == 0 &&
                (self.inline || flow.packets[0] > 1);
            let done = (upload_depth || request == HtpRequestProgress::COMPLETE) &&
                (download_depth || response == HtpResponseProgress::COMPLETE || one_sided);
            // Closing the parser can manufacture progress for a missing
            // peer. A passive one-sided FIN waits for request EOF at
            // timeout. Inline inspection sees the final response now.
            let unanswered = number.is_some() && ((self.closed &&
                (self.inline || self.response_prefix.is_empty() || tx.protocol().is_none()) &&
                tx.response_protocol().is_none() && tx.status_text().is_none() && tx.length() == 0) ||
                (!self.inline && flow.session.asynchronous && flow.packets[0] == 0 && flow.flags[1] & 1 != 0));
            let log_at_eof = resumed || closing && (request == HtpRequestProgress::COMPLETE ||
                response == HtpResponseProgress::COMPLETE || !Self::missing_eof(flow));
            // A fatal parsing error sets EOF on both sides. The logger
            // must see the partial transaction even if the exception
            // policy suppresses all later packets on this connection.
            if self.logged <= id && (self.parser_error() || !unanswered && (done || log_at_eof)) {
                self.logged = id + 1;
                if done && one_sided && self.inline {
                    self.one_sided_log = true;
                    self.next_file = self.next_file.max(id + 1);
                    self.bodies.fill(id + 1);
                }
                // EOF also retires a transaction with no response file.
                // A later body on the reopened connection cannot start
                // another file logger for that transaction.
                if resumed && self.next_file == id && tx.length() == 0 { self.next_file += 1; }
                if self.log_disabled.remove(&id) || !flow.log_tx(crate::app_proto::App::Http, id as u64) { continue }
                if deferred {
                    output.http(Event { flow, tx, id, number, frame: None, rule: None, part: None, file: false, reverse: false, file_sids: &[], detached: Some(self), file_expired: false, stored: None, whole: None, payload: None, wire: None })?;
                } else {
                    queue.http_transactions.push((id, packet.is_some_and(|(_, reverse, _)| reverse)));
                }
            }
            if parsed {
                let config = self.body_config[0];
                self.parser.multipart_progress(id, config.minimum, config.window, request_inspected);
            }
            if failed { self.parser.release_file(id, true); }
            if release_upload { self.parser.release_file(id, false); }
        }
        // The new minimum applies even if a partial header did not
        // schedule a raw pass. Retire the preceding upload's history.
        if !self.inline && !self.raw_upload && rules.http_raw_window() {
            if let Some(raw) = &mut flow.raw { raw.trim_request(self.raw_depth(0)); }
        }
        if deferred { queue.emit_http(flow, self, upgrade, None, rules.rules, output)?; }
        if packet.is_some() && self.updates.packet(usize::from(reverse), self.parsed.take()).cleanup {
            self.cleanup = self.logged;
        }
        Ok(())
    }
}

pub fn looks_like_http(data: &[u8]) -> bool {
    use crate::app_proto::{patterns, App};
    patterns::text(crate::decode::Protocol::Tcp, data, false, false) == patterns::Decision::Match(App::Http)
}

// Deliver the deferred SYN payload before raw inspection so both raw
// and transaction alerts carry the detected protocol on this packet.
pub fn release_fast_open(flow: &mut Flow, packet: &Packet) {
    // The ACK may cover a response lost to the reassembly memcap.
    // Only retained data triggers peer delivery before a reset.
    let ack = u32::from_be_bytes(packet.header[8..12].try_into().unwrap());
    if packet.header[13] & 4 == 0 &&
            flow.streams[1].as_ref().is_none_or(|s| s.available(Some(ack)) == 0) {
        return
    }
    if let Some(mut state) = flow.http.take() {
        state.process(flow, 0, flow.client_seq);
        flow.http = Some(state);
    }
}

#[allow(clippy::too_many_arguments)]
pub fn packet(flow: &mut Flow, input: crate::driver::MessagePacket, wire: crate::decoder_events::Wire, replay: &Replay,
              rules: Selection<'_>, counts: &mut Stats, output: &mut impl Sink, queue: &mut AlertQueue, hosts: &mut crate::hostbits::Table) -> io::Result<()> {
    let crate::driver::MessagePacket { packet, reverse, .. } = input;
    if replay.detect_only.identify(flow, crate::app_proto::App::Http, counts) { return Ok(()) }
    // A tunnel may first be recognized as HTTP by its response. Let
    // the acknowledged server bytes establish the new parser direction
    // before replaying any buffered client data from the protocol change.
    let first_tunnel = flow.tunnel && flow.http.is_none();
    let response_first = first_tunnel && reverse;
    let failed = flow.http.as_ref().is_some_and(|s| s.alloc_error || s.parser_error());
    let mut state = flow.http.take().unwrap_or_else(|| {
        rules.http_magic(flow, 1);
        for (dir, db) in replay.firewall_magic.iter().enumerate() {
            if let Some(db) = db {
                flow.file_magic[dir] = Some(db.clone());
                flow.file_magic_prefilter[dir] = true;
            }
        }
        flow.file_hashes = rules.http_hashes();
        let mut state = State::new(flow, replay,
            output.storing() || flow.file_magic.iter().any(Option::is_some) || flow.file_hashes.any() ||
                output.file_logging() && (flow.session.skipped_group.contains(&true) ||
                    replay.inline && flow.session.reversed_detection && flow.packets[1] == 1),
            replay.firewall_headers || rules.http_raw_headers());
        state.inspect_request = rules.tcp_group(flow.ports[1], false);
        state.inspect_response = rules.tcp_group(flow.ports[1], true);
        state.tx_logging = output.transaction_logs().http;
        state.probe_dcerpc = replay.dcerpc[1].enabled();
        state.probe_sip = replay.sip[1].enabled();
        if reverse && !flow.tunnel && !flow.session.midstream {
            state.request_probe = RequestProbe::pending(flow, replay);
            state.initial_request_gap = state.request_probe == RequestProbe::Gap;
        }
        if replay.log_frames || rules.http_frames() || rules.http_payload() {
            state.parser.enable_frames(replay.inline);
        }
        if replay.log_frames || rules.http_frames() {
            if let Some(history) = &mut flow.payloads { history.begin_frames(); }
            let stream = replay.log_frames || rules.http_frame_rules().any(|(_, r)| r.stream_frame() == Some("http"));
            state.frames = Some(Box::new(frames::Delivery { log: replay.log_frames, stream, ..Default::default() }));
            for (dir, s) in flow.streams.iter_mut().enumerate() {
                if let Some(s) = s {
                    if first_tunnel {
                        state.frames.as_mut().unwrap().sides[dir].base = s.consumed;
                        s.observe_from_here("http", replay, rules.rules);
                    } else {
                        s.observe("http", replay, rules.rules);
                    }
                }
            }
        }
        Box::new(state)
    });
    let dir = usize::from(reverse);
    // A one-sided request has been logged but the response cursor
    // has not advanced. Release it before ordinary cleanup advances
    // state.next, so a returning peer starts a new transaction.
    if std::mem::take(&mut state.one_sided_log) {
        for id in state.next..state.logged {
            if state.frames.as_ref().is_some_and(|batch| batch.sides[0].pending(id)) {
                state.parser.defer_frame(id, false);
            }
            state.parser.release_unanswered(id);
        }
    }
    // The previous packet's loggers have drained. Release completed
    // work before HTP allocates for the new delivery.
    state.retire_inspected(flow, state.cleanup);
    // If only the response matched a probe, the short client prefix
    // stays in reassembly until more request bytes arrive or timeout
    // flushes that side. A pure ACK cannot make the probe conclusive.
    if state.request_probe.waiting() && !reverse && !packet.payload.is_empty() {
        state.request_probe = RequestProbe::None;
    }
    if response_first && flow.streams[0].as_ref().is_some_and(|s| !s.pending().is_empty()) {
        state.tunnel_request = true;
    } else if state.tunnel_request && !state.response_prefix.is_empty() &&
            (reverse != replay.inline || packet.header[13] & 1 != 0) {
        // The server response selected HTTP after the client probe
        // failed. Replay the acknowledged request even on a client FIN.
        state.tunnel_request = false;
        flow.detection.fail_request();
        queue.one_direction_http = Some(reverse);
        let ack = if replay.inline { None } else { flow.progress[1].last_ack() };
        state.process(flow, 0, ack);
    }
    // A reset after a client FIN or a retransmitted FIN in LAST_ACK
    // cannot acknowledge further HTTP data. Drain it at shutdown.
    let late_fin = packet.header[13] & 1 != 0 && flow.session.previous == Some("last_ack");
    let late_rst = packet.header[13] & 4 != 0 && flow.flags[dir] & 1 != 0;
    if !replay.inline && (state.defer_response || (!reverse && (late_fin || late_rst))) {
        state.defer_response = true;
        if late_rst && !reverse && flow.state() == "closed" {
            state.deliver_frames(flow, dir, Some(wire.trigger(packet.payload)), rules, counts, output)?;
        }
        flow.http = Some(state);
        return Ok(())
    }
    let share = flow.borrow_inline(replay, dir) && state.frames.is_none() &&
        state.request_probe == RequestProbe::None && !state.stopped && !state.closed;
    let stream = flow.streams[dir].get_or_insert_with(|| Box::new(replay.budget.stream()));
    if state.frames.is_some() { stream.observe("http", replay, rules.rules); }
    // A pure ACK can already carry a sequence beyond missing data.
    // Start at the SYN/ACK so a reordered first response can still arrive.
    if reverse && flow.midstream.is_none() {
        if let Some(seq) = flow.syn_ack { stream.expect(seq); }
    } else if !reverse && flow.midstream.is_none() && !flow.tunnel &&
            stream.consumed == 0 && !packet.payload.is_empty() && !state.response_prefix.is_empty() {
        let seq = u32::from_be_bytes(packet.header[4..8].try_into().unwrap());
        state.initial_request_gap |= flow.client_seq.is_some_and(|next| (seq.wrapping_sub(next) as i32) > 0);
    }
    if state.reassembly_depth != 0 { stream.parser_depth(state.reassembly_depth); }
    // A client ACK can complete an HTTP response while its file
    // still awaits a server packet, even a retransmission. The stream
    // ignores duplicate bytes independently of the logging decision.
    // Once the request side has closed, a retransmission that
    // predates its FIN cannot advance pending response inspection.
    // The tunnel probe already queued its first matching segment.
    // In inline mode this is also the first inspection of that data.
    let duplicate = !(first_tunnel && replay.inline) && stream.retransmission(packet) &&
        (!reverse || state.next_file >= state.logged || flow.flags[0] & 1 != 0);
    let reset = packet.header[13] & 4 != 0;
    let share = share && !state.initial_request_gap && !output.streaming(false);
    let crossing = !stream.at_depth() && flow.progress[dir].at_depth();
    if !reset && !(share && stream.wait_for_gap(flow.raw.as_deref(), dir)) {
        stream.accept_delivery(flow.raw.as_deref(), dir, packet, share);
    }
    if replay.firewall && replay.inline && output.tcp_trace_enabled() {
        flow.session.before_hook = Some(Box::new((dir, stream.consumed as u32, stream.diagnostics())));
    }
    let crossing = crossing && stream.at_depth();
    let defer = crossing && !replay.inline &&
        state.frames.as_ref().is_some_and(|b| !b.sides[1 - dir].updated);
    let responded = state.detected();
    if state.request_probe.replay() && (replay.inline || flow.session.asynchronous ||
            reset && reverse && state.request_probe == RequestProbe::Exhausted) {
        // When the reply identifies HTTP, deliver the acknowledged
        // request gap before passing the reply to HTP. Otherwise a
        // later ACK creates a second, unpaired transaction.
        let edge = flow.streams[0].as_ref().filter(|_| replay.inline)
            .and_then(|s| s.inline_edge(flow.progress[1].last_ack()));
        state.process(flow, 0, edge);
        if reset && reverse && state.request_probe == RequestProbe::Exhausted &&
                flow.streams[0].as_ref().is_some_and(|s| s.pending().is_empty()) {
            // The reset itself consumed the request. Only an outstanding
            // signature group can still require inspection at timeout.
            flow.session.reset_pending[0] = false;
        }
    }
    let probing_response = state.response_prefix.len() < 5;
    if replay.inline || flow.session.async_delivery() || reset {
        // Before a parser is selected, a server reset can also
        // acknowledge the start of a request. Release just that
        // contiguous prefix for detection. Do not infer gaps from a
        // reset ACK or flush outstanding bytes on an active parser.
        if reset && reverse && !replay.inline && !flow.session.asynchronous &&
                !state.detected() && !state.initial_request_gap && packet.header[13] & 16 != 0 {
            let ack = u32::from_be_bytes(packet.header[8..12].try_into().unwrap());
            if let Some(client) = &flow.streams[0] {
                let len = client.available(Some(ack));
                if looks_like_http(&client.pending()[..len]) { state.process(flow, 0, Some(ack)); }
            }
        }
        // An urgent-policy discard confirms the missing byte immediately.
        // Resume on the subsequent payload without waiting for a peer ACK.
        let end = (flow.gap[dir] && flow.urgent.is_some() && !packet.payload.is_empty()).then(||
            u32::from_be_bytes(packet.header[4..8].try_into().unwrap()).wrapping_add(packet.payload.len() as u32));
        let end = end.or_else(|| flow.streams[dir].as_ref().filter(|_| replay.inline)
            .and_then(|s| s.delivery_stream(flow.raw.as_deref(), dir)
                .inline_edge(flow.progress[1-dir].last_ack())));
        // A reset from the sender ends its own gapped stream. Deliver
        // queued data and gaps through that end before inspecting the
        // file, without treating the reset as an ACK for the peer.
        if reset && flow.tcp_state == "closed" && flow.gap[dir] && !replay.inline {
            state.drain_side(flow, dir);
        } else if reverse || state.request_probe != RequestProbe::Retry {
            // A pure ACK does not retry a registered client probe.
            let end = if replay.inline { end } else { end.or_else(|| flow.async_fin_ack(dir)) };
            state.process(flow, dir, end);
        }
        if reset && flow.tcp_state == "closed" && flow.session.previous != Some("closed") {
            // Only a parser already active at reset inherits EOF if
            // the TCP session resumes and supplies another transaction.
            state.reset_eof = state.detected();
            state.interrupt_missing_files(flow);
            // A reset on an empty response stream has no response
            // data to deliver. Closing both HTP sides here would
            // misinterpret the remaining request headers as a new tx.
            if !reverse { state.parser.finish_request(); }
            else if !state.response_prefix.is_empty() && (replay.inline || !flow.progress[1].missing_tail()) {
                state.parser.finish();
                state.response_eof = true;
                // A server reset terminates a pending retry once the
                // response was delivered on an earlier packet.
                if state.request_probe == RequestProbe::Retry && (responded || replay.inline) {
                    state.closed = true;
                }
            }
        }
    } else if packet.header[13] & 0x10 != 0 {
        let ack = u32::from_be_bytes(packet.header[8..12].try_into().unwrap());
        let peer = 1 - dir;
        // In passive Fast Open sessions the SYN/ACK alone does not
        // deliver the request. A later ACK of further client data or
        // the first acknowledged response releases the SYN payload.
        let fast_open = flow.session.fast_open && !flow.session.ignored_syn_data;
        if state.request_probe.replay() && !reverse &&
                flow.streams[1].as_ref().is_some_and(|s| s.available(Some(ack)) >= 8) {
            // The first acknowledged HTTP response selects the parser.
            // Feed the pending client bytes before its response so HTP
            // can associate both sides with the same transaction.
            state.process(flow, 0, flow.progress[1].last_ack());
        }
        let wait_for_response = reverse && state.request_probe != RequestProbe::None;
        if !response_first && !wait_for_response && (!fast_open || !reverse || flow.client_seq != Some(ack)) {
            state.process(flow, peer, Some(ack));
        }
    }
    // Protocol detection in the other direction reapplies the parser
    // depth. A zero TCP depth restores unlimited reassembly after a
    // finite filestore override on the first upload. Its own decoded
    // body keeps the file depth that was selected for that transaction.
    if probing_response && state.response_prefix.starts_with(b"HTTP/") &&
            state.reassembly_depth != 0 && replay.budget.reassembly_depth() == 0 {
        flow.select_file_depth(0);
        state.reassembly_depth = 0;
    }
    // With both FINs seen, the final ACK drains any EOF-delimited response.
    // A missing tail can defer delivery to worker timeout. A passive
    // client ACK still delivers the response EOF when only the request
    // tail is missing. HTP closes both directions on response EOF.
    let final_ack = !state.closed && flow.state() == "closed" && packet.header[13] & 0x17 == 0x10 &&
        !flow.progress[1].missing_tail() &&
        (!flow.progress[0].missing_tail() || !replay.inline && !reverse);
    if final_ack && state.request_probe == RequestProbe::Retry && (reverse || !replay.inline) {
        // An EOF-delimited response can finish on the final ACK while
        // the request is still awaiting protocol detection. A passive
        // stream can deliver those bytes at timeout after logging it.
        state.parser.finish();
        state.reset_eof = true;
        state.closed = replay.inline;
    }
    if final_ack && !state.request_probe.waiting() {
        // The last ACK can close only the request side. When the sole
        // HTTP candidate is a response that the client never acknowledged,
        // there is no confirmed protocol to drain through the parser.
        if reverse && state.request_probe == RequestProbe::Exhausted &&
                state.response_prefix.is_empty() && !state.detected() {
            return Ok(())
        }
        for side in 0..2 {
            // The final ACK confirms the peer's FIN. It cannot also
            // acknowledge data on its own side of a passive connection.
            if side == dir && !replay.inline && flow.flags[1 - dir] & 1 != 0 {
                state.process(flow, side, flow.progress[1 - dir].last_ack());
            } else {
                state.drain_side(flow, side);
            }
        }
        // An inline client ACK can close only the request side.
        // Leave a pending response body or trailer for the server's
        // stream-end delivery, including its transaction and file logs.
        if replay.inline && !reverse && (state.next..state.parser.count()).any(|id|
                state.parser.get(id).is_some_and(|tx| tx.progress().1 < HtpResponseProgress::COMPLETE)) {
            state.parser.finish_request();
            state.defer_response = true;
        } else {
            // HTP only receives the first response EOF. Another close
            // would release buffered bytes on a resumed connection and
            // incorrectly complete a partial file.
            // Inline the last ACK delivers its own EOF. A refused
            // transaction can leave the other cursor behind until
            // timeout. A completed inspection on that side needs no
            // second EOF, including after a failed file open.
            let inspected = replay.inline && state.parser.transaction_refused() &&
                rules.tcp_group(flow.ports[1], !reverse) &&
                state.bodies[1 - dir] == state.parser.count() &&
                (!state.tx_logging || state.logged == state.parser.count());
            if !reverse || !inspected { state.finish_delivered_request(); }
            if !state.response_eof && (reverse || !inspected) { state.parser.finish(); }
            state.response_eof = true;
            // HTP may complete a header block here, but an upload
            // missing its tail still needs the request-side logger.
            state.closed = !flow.progress[0].missing_tail();
        }
    }
    // Depth selects the packet side for this update. The peer's
    // acknowledged message remains pending until its next delivery.
    if let Some(batch) = &mut state.frames {
        if defer { batch.sides[1 - dir].updated = false; }
        if crossing { batch.sides[dir].updated = true; }
    }
    if state.request_probe.replay() && !state.response_pending() {
        if state.request_probe == RequestProbe::Exhausted && !flow.detection.failed_request() {
            if let Some(batch) = &mut state.frames { batch.sides[0].replayed = true; }
            flow.detection.fail_request();
            queue.one_direction_http = Some(reverse);
        }
        state.request_probe = RequestProbe::None;
    }
    if !flow.gap[1] {
        if let Some(app @ (App::Dcerpc | App::Sip)) = state.reply_protocol() {
            flow.detection.other_http_reply(app);
        }
    }
    if !failed && (state.alloc_error || state.parser_error()) {
        // The inner protocol is known even if allocation or its first
        // delivery fails. The error policy can end packet inspection
        // before the usual protocol change cleanup.
        flow.connect_http = None;
        flow.parser_failure(counts, "http");
        if state.frames.is_some() && state.parser_error() && !state.inline {
            // A delivery failure on the opposite stream still runs this
            // packet's logger before disabling application inspection.
            if let Some(view) = crate::frames::inspect_stream_end(flow, dir, "http",
                    Some(crate::frames::End::ParserError(counts.packets)), std::iter::empty()) {
                view.log_frame(flow, Some(counts.packets), output)?;
                state.stream_logged[dir] = true;
            }
            for stream in flow.streams.iter_mut().flatten() { stream.take_frame(); }
        }
    }
    // A later range may arrive over another connection, including h2c.
    state.assemble(flow, &replay.ranges);
    // A successful CONNECT starts a new protocol session on the same stream.
    let connect = (state.next..state.parser.count()).find_map(|id| state.parser.get(id).filter(|tx| connected(*tx)));
    let connected = connect.is_some();
    if replay.http2 {
        // HTTP/2 over a CONNECT tunnel inherits stream 1 from the last
        // HTTP/1 request just as h2c does. Keep the bounded headers until
        // the tunneled protocol is known, without selecting it yet.
        if let Some(tx) = connect {
            state.connect_h2 = Some(Box::new(crate::http2::State::connect(tx)));
        }
    }
    let upgraded = if replay.http2 {
        (state.next..state.parser.count()).find_map(|id| {
            let tx = state.parser.get(id)?;
            if !h2c(tx) { return None }
            // An upgrade response is sufficient even in a midstream
            // capture. A second change cannot interrupt pending detection.
            if flow.detection.upgrading() || flow.detection.failed_change == Some(id) {
                flow.detection.failed_change = Some(id);
                return None
            }
            Some(crate::http2::State::upgrade(tx))
        })
    } else { None };
    let websocket = replay.websocket.filter(|_| {
        (state.next..state.parser.count()).any(|id| state.parser.get(id).is_some_and(websocket_upgrade))
    });
    if connected || upgraded.is_some() || websocket.is_some() {
        counts.http_flows += 1;
        counts.http_tx += state.parser.count() as u64;
        // Retire HTP without feeding a TCP EOF on protocol handoff.
        // If both sides already sent FIN, the final ACK can hand
        // the stream to a tunnel without a further HTTP logger pass.
        let final_connect = connected && flow.tcp_state == "closed" && flow.flags.iter().all(|f| f & 1 != 0);
        if final_connect {
            state.logged = state.parser.count();
        }
        let firewall = input.firewall.filter(|_| websocket.is_some());
        // Logging advances the HTTP body cursors. Both the synthetic
        // and wire response policies need the original inspection range.
        let inspection = state.bodies;
        if let Some((fw, _, _)) = firewall {
            flow.detection.expect_websocket();
            flow.http = Some(state);
            fw.change_packet(flow, input, true, [], counts, output)?;
            state = flow.http.take().unwrap();
        }
        // Each synthetic packet has its own frame and TCP loggers.
        // Finish its trace with the matching HTTP direction before
        // the parser hands off its retained data to the tunnel.
        let trace_connect = connected && !final_connect && flow.tcp_state != "closed" &&
            state.frames.is_some() && !flow.protocol_change() && output.tcp_trace_enabled();
        let inspect_upgrade = (upgraded.is_some() || websocket.is_some()) &&
            flow.tcp_state != "closed" && !flow.protocol_change();
        let trace_upgrade = inspect_upgrade && output.tcp_trace_enabled();
        state = flow.with_protocol_flush(|flow| -> io::Result<_> {
            let next = if websocket.is_some() { App::Websocket }
                else if upgraded.is_some() { App::Http2 } else { App::Unknown };
            if state.frames.is_some() && next != App::Unknown {
                flow.app_alerts.rank_flush();
                let expected = flow.detection.replace_expected(next);
                state.deliver_frames(flow, 0, None, rules, counts, output)?;
                flow.detection.replace_expected(expected);
            }
            flow.configure_http_flush(rules);
            if flow.raw.is_some() && rules.rules.iter().any(|r| r.disables_tx_log() && r.stream_width().is_some()) {
                // Acknowledged request bytes can select a logging policy
                // on the retiring HTTP transaction. Preserve the expected
                // protocol on any stream alerts from that inspection.
                let expected = flow.detection.replace_expected(next);
                let flush = [false, true].into_iter().try_for_each(|dir|
                    crate::stream::protocol_flush(flow, dir, rules, counts, output, None));
                flow.detection.replace_expected(expected);
                flush?;
            }
            // Keep the synthetic packet context for every handoff,
            // including a WebSocket response with an outstanding request.
            if connected && !final_connect { state.deliver_frames(flow, 0, None, rules, counts, output)?; }
            if next != App::Unknown {
                // Log the completed HTTP transaction with the request
                // flush. Its response alerts belong to the peer flush
                // alongside the stream and message frames.
                let trigger = (replay.inline && reverse && !packet.payload.is_empty())
                    .then(|| wire.trigger(packet.payload));
                let mut alerts = std::array::from_fn(|_| AlertQueue::new(state.alert_limit));
                state.inspect(flow, Delivery::Upgrade(trigger, &mut alerts),
                    rules, counts, output, None, hosts)?;
                // Both detect/log packets use the ACK from the wire
                // packet, including when frame logging delays normal
                // stream inspection. Drain each logger group once.
                if inspect_upgrade {
                    if let Some(raw) = flow.raw.as_mut() { raw.acknowledge(usize::from(reverse), packet); }
                }
                for (dir, alerts) in alerts.iter_mut().enumerate() {
                    let reply = dir == 1;
                    let expected = flow.detection.replace_expected(next);
                    if reply {
                        if state.frames.is_some() { flow.app_alerts.rank_flush(); }
                        state.deliver_frames(flow, dir, None, rules, counts, output)?;
                    }
                    if inspect_upgrade { flow.trigger_raw(dir); }
                    if inspect_upgrade && !state.passive_drop &&
                            (!reply || !flow.passive_drop && flow.action.is_none()) {
                        if replay.guess_tx { state.prepare_upgrade_guess(dir); }
                        crate::driver::Inspection::packet(hosts, alerts, rules.rules)
                            .flush_inspection(flow, reply, rules, replay, counts, output)?;
                    }
                    if trace_upgrade {
                        crate::driver::trace_change(flow, reply, reply, flow.packet_time, output)?;
                    }
                    flow.http = Some(state);
                    alerts.emit_upgrade(flow, reply, if reply { trigger } else { None },
                        rules.rules, counts, output)?;
                    state = flow.http.take().unwrap();
                    flow.detection.replace_expected(expected);
                    if !reply {
                        output.complete_packet()?;
                        // The response flush is a separate packet. Keep
                        // flow decisions, but a packet-scoped pass on
                        // the request cannot hide the response match.
                        flow.packet_action = None;
                    }
                }
                if inspect_upgrade { flow.finish_flush_guess(); }
            } else {
                state.inspect(flow, Delivery::RequestEof, rules, counts, output, None, hosts)?;
            }
            if state.frames.is_some() {
                if connected && !final_connect {
                    if trace_connect {
                        crate::driver::trace_change(flow, false, false, flow.packet_time, output)?;
                    }
                    output.complete_packet()?;
                    state.deliver_frames(flow, 1, None, rules, counts, output)?;
                    if trace_connect {
                        crate::driver::trace_change(flow, true, true, flow.packet_time, output)?;
                    }
                }
                for s in flow.streams.iter_mut().flatten() { s.take_frame(); }
            }
            output.complete_packet()?;
            Ok(state)
        })?;
        if let Some((fw, _, _)) = firewall {
            state.bodies = inspection;
            flow.http = Some(state);
            fw.change_packet(flow, input, false, [], counts, output)?;
            state = flow.http.take().unwrap();
        }
        // HTP can leave the trailing line break of CONNECT in the input queue.
        for stream in flow.streams.iter_mut().flatten() {
            stream.feed(None, |data| data.iter().take_while(|b| matches!(b, b'\r' | b'\n')).count());
        }
        if let Some(history) = &mut flow.payloads {
            for (dir, side) in flow.streams.iter().enumerate() {
                if let Some(stream) = side {
                    if connected { history.switch(dir, stream.consumed); }
                    else { history.frame_progress(dir, stream.consumed, None); }
                }
            }
        }
        // HTTP has finished consuming the handshake. Its minimum raw
        // inspection window still belongs to the TCP stream, even if
        // the upgraded protocol never selects a new minimum.
        if let Some(raw) = flow.raw.as_mut() {
            raw.http_history = [state.raw_depth(0), state.raw_depth(1)];
        }
        if output.tcp_trace_enabled() {
            crate::stream::trace::upgrade_http(flow, replay.inline, trace_connect || trace_upgrade);
        }
        if websocket.is_some() || upgraded.is_some() {
            let protocol = if websocket.is_some() { "websocket" } else { "http2" };
            for stream in flow.streams.iter_mut().flatten() {
                stream.observe_from_here(protocol, replay, rules.rules);
            }
        }
        if let Some(settings) = websocket {
            flow.tunnel = true;
            let http_count = state.parser.count() as u64;
            flow.transactions = 0;
            let previous = (replay.guess_tx || firewall.is_some()).then_some(state);
            let mut next = crate::websocket::State::new(settings, previous);
            next.http_count = http_count;
            flow.websocket = Some(Box::new(next));
            if !replay.firewall { counts.websocket_flows += 1; }
        } else if let Some(mut next) = upgraded {
            next.passive_drop = state.passive_drop;
            if let Some(stream) = &mut flow.streams[0] {
                stream.feed(None, |data| next.preface(data));
            }
            flow.tunnel = true;
            flow.http2 = Some(Box::new(next));
        } else {
            // The sender may have reached EOF before the proxy
            // confirmed CONNECT. Mark the tunnel unidentified while
            // retaining the change for an immediate peer FIN.
            if flow.session.previous == Some("close_wait") ||
                    (flow.tcp_state == "closed" && flow.flags.iter().all(|f| f & 1 != 0)) {
                flow.tunnel = true;
                flow.transactions = 0;
            }
            flow.connect_pending = true;
            // The old HTTP connection is still charged while detection
            // invokes the first parser inside the tunnel.
            flow.connect_http = Some(state);
            if replay.guess_tx { flow.switch_connect(); }
        }
    } else {
        if replay.firewall && flow.action.is_none() {
            // The firewall must see parser progress before detection rules
            // can change the flow or enqueue transaction alerts.
            flow.transactions = state.parser.count() as u64;
            // Packet policy sees the new parts before the inspection
            // pass updates its range. Retire the previous packet's files.
            if !reverse {
                for parts in state.parts.values_mut() { parts.start = parts.end; }
            }
        } else if !duplicate && !(flow.session.fast_open && !replay.inline && !reverse &&
                packet.payload.is_empty() && packet.header[13] & 0x17 == 0x10 &&
                flow.syn_ack.is_some_and(|ack| packet.header[8..12] == ack.to_be_bytes())) {
            state.inspect(flow, Delivery::Packet(wire.trigger(packet.payload), reverse), rules, counts, output, Some(queue), hosts)?;
        }
        flow.http = Some(state);
    }
    Ok(())
}

// A rejected ACK can release frame work from the previous parser
// update without feeding the rejected segment to the parser.
pub(crate) fn pending_frames(flow: &mut Flow, dir: usize, trigger: crate::stream::Trigger,
        rules: Selection<'_>, counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
    let Some(mut state) = flow.http.take() else { return Ok(()) };
    if state.frames.as_ref().is_some_and(|batch| batch.sides[dir].updated) {
        state.deliver_frames(flow, dir, Some(trigger), rules, counts, output)?;
    }
    flow.http = Some(state);
    Ok(())
}

// An accepted reset can close the sender's stream without a delivery
// to HTP. In passive mode a reset from the other side of an already
// closed session releases pending message frames on the wire packet.
// Its stream frame gets no second EOF callback.
pub(crate) fn reset(flow: &mut Flow, dir: usize, trigger: crate::stream::Trigger,
        rules: Selection<'_>, counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
    let Some(mut state) = flow.http.take() else { return Ok(()) };
    let sender = flow.session.received_reset(1 - dir);
    let peer = flow.session.previous == Some("closed") && flow.session.received_reset(dir);
    if sender || peer {
        // The reset can close a stream without delivering anything
        // to the synthetic request. Its inspection still belongs to EOF.
        if !state.inline || flow.session.previous != Some("closed") &&
                (dir != 0 || !state.pending_unmatched_request()) {
            state.final_inspection.inspect(dir);
        }
        if sender || !state.inline {
            state.deliver_frames(flow, dir, Some(trigger), rules, counts, output)?;
        }
    }
    flow.http = Some(state);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn after_firewall(flow: &mut Flow, trigger: crate::stream::Trigger, reverse: bool, rules: Selection<'_>,
                      counts: &mut Stats, output: &mut impl Sink, queue: &mut AlertQueue, hosts: &mut crate::hostbits::Table) -> io::Result<()> {
    if let Some(mut state) = flow.http.take() {
        state.inspect(flow, Delivery::Packet(trigger, reverse), rules, counts, output, Some(queue), hosts)?;
        flow.http = Some(state);
    }
    Ok(())
}

// Parse the last unacknowledged bytes before raw timeout alerts need
// protocol metadata. Transaction logging still follows stream inspection.
pub fn drain(flow: &mut Flow, captures: bool) {
    if flow.bypassed || flow.action == Some(crate::rules::Action::Drop) { return }
    if let Some(mut state) = flow.http.take() {
        // Inspect outstanding requests before advancing the response on
        // midstream pickup and after a rejected reset following a client
        // FIN. Rejected packets never reach the HTTP packet handler.
        let late_reset = matches!(flow.tcp_state, "close_wait" | "last_ack") &&
            flow.flags[0] & 0x05 == 0x05;
        let unacknowledged = flow.midstream.is_some() &&
            flow.streams.iter().all(|s| s.as_ref().is_some_and(|s| s.consumed == 0));
        let simultaneous = flow.session.simultaneous && state.response_prefix.is_empty() &&
            flow.streams[0].as_ref().is_some_and(|s| !s.pending().is_empty());
        let pending_upload = state.file_logging && state.next_upload < state.parser.count() &&
            flow.streams[1].as_ref().is_some_and(|s| !s.pending().is_empty()) &&
            (state.next_upload..state.parser.count()).any(|id|
                state.parser.get(id).is_some_and(|tx| tx.request_length() != 0));
        let pending_frame = state.frames.as_ref().is_some_and(|batch| batch.sides[0].updated) &&
            flow.streams[1].as_ref().is_some_and(|s| !s.pending().is_empty());
        // A pending response must not fill in fields on an earlier
        // request alert. Packet captures also need the two deliveries
        // when an absent peer closes the transaction.
        // A server-only pickup has no request to inspect. Drain its
        // response now so raw timeout alerts see the detected protocol.
        let pending_inspection = state.inspect_request && flow.streams[0].as_ref()
            .is_some_and(|s| s.consumed != 0 || s.pending_len(flow.raw.as_deref(), 0) > 0) &&
            flow.streams[1].as_ref().is_some_and(|s| s.pending_len(flow.raw.as_deref(), 1) > 0);
        if !state.inline && !state.closed && (late_reset || unacknowledged || simultaneous ||
                pending_upload || pending_frame || pending_inspection || captures) {
            state.defer_response = true;
        }
        // An unresolved request is retried on a fresh delivery. If the
        // response itself is first identified at timeout, the request
        // direction has already had its last turn.
        let retry = state.request_probe == RequestProbe::Retry;
        // Deliver request alerts and frames on their own EOF packet,
        // before the response inspection and transaction logger.
        if retry || flow.detection.failed_request() && state.inspected[0] == 0 {
            state.defer_response = true;
        }
        if !retry || state.detected() && (flow.flags[0] & 5 != 0 || !state.inline && state.reset_eof) {
            state.drain_side(flow, 0);
            // If the response has already been logged, finish this
            // new request before flushing the peer's retained frames.
            if retry && !state.inline && state.logged < state.parser.count() &&
                    state.reset_eof && flow.flags[0] & 4 == 0 {
                state.parser.finish();
                state.closed = true;
                state.defer_response = true;
            }
        }
        state.finish_delivered_request();
        if !state.closed && state.request_gap_eof(flow) {
            state.parser.finish_request();
            state.defer_response = true;
        }
        if !state.closed && state.response_prefix.is_empty() && state.parser.count() > 0 {
            // A passive request line can end at EOF. Its anomalies
            // belong to the request packet, before the response EOF
            // releases any earlier transactions in the pipeline.
            let line = !state.inline && state.parser.get(state.parser.count() - 1)
                .is_some_and(|tx| tx.progress().0 == HtpRequestProgress::LINE);
            // The request EOF can also terminate a header block.
            // Close it before the request rules snapshot transaction
            // progress, even when no response bytes have arrived.
            let headers = state.defer_response && !state.inline && state.open_request_headers();
            if line || headers || flow.streams[1].as_ref().is_some_and(|s| !s.pending().is_empty()) ||
                    state.guesses.is_some() && flow.packets[1] == 0 {
                state.parser.finish_request();
                state.defer_response |= line;
            }
        }
        if !state.defer_response { state.drain_side(flow, 1); }
        flow.http = Some(state);
    }
}

pub fn finish(flow: &mut Flow, mut rules: Selection<'_>, counts: &mut Stats, output: &mut impl Sink,
              hosts: &mut crate::hostbits::Table, replay: &Replay,
              captures: &mut crate::driver::TimeoutCaptures) -> io::Result<()> {
    if flow.bypassed || flow.action == Some(crate::rules::Action::Drop) { return Ok(()) }
    if let Some(mut state) = flow.http.take() {
        let delivery = if state.defer_response { Delivery::ResponseEof } else { Delivery::RequestEof };
        if state.defer_response {
            // Timeout inspection delivers the outstanding request before
            // consuming an unacknowledged response.
            state.deliver_frames(flow, 0, None, rules, counts, output)?;
            captures.activate(flow, 0);
            // The client timeout can report a gap on an earlier
            // unmatched response. Its raw alerts precede that anomaly.
            if state.request_gap_eof(flow) {
                // EVE uses the active parser to rank raw and frame
                // alerts on the same synthetic packet.
                flow.http = Some(state);
                captures.emit_raw(flow, 0, rules.rules, counts, output)?;
                state = flow.http.take().unwrap();
            }
            state.inspect(flow, Delivery::RequestEof, rules, counts, output, None, hosts)?;
            flow.http = Some(state);
            captures.emit(flow, 0, rules.rules, counts, output)?;
            state = flow.http.take().unwrap();
            output.complete_packet()?;
            state.defer_response = false;
            state.drain_side(flow, 1);
            flow.http = Some(state);
            rules = captures.resume_http(flow, rules, counts, output, hosts, replay.guess_tx)?;
            state = flow.http.take().unwrap();
        }
        let failed_probe = state.exhausted_request() && !state.response_pending() &&
            !flow.detection.failed_request();
        if failed_probe {
            // The client's last frame delivery predates selection of
            // the parser on the response-side timeout.
            if let Some(batch) = &mut state.frames {
                if let Some(stream) = &mut flow.streams[0] { stream.take_frame(); }
                batch.sides[0].done = true;
            }
            flow.detection.fail_request();
        }
        if !state.closed {
            state.interrupt_missing_files(flow);
            for (dir, stream) in flow.streams.iter().enumerate() {
                if stream.as_ref().is_some_and(|s|
                        s.delivery_stream(flow.raw.as_deref(), dir).queued_end().is_some()) {
                    state.parser.interrupt_file(dir == 1);
                }
            }
            if flow.flags[0] & 4 != 0 && flow.gap[1] {
                state.parser.finish_reset();
            } else if !state.response_eof && !State::missing_eof(flow) {
                state.parser.finish();
            }
        }
        // An unacknowledged response can first identify the tunnel
        // during EOF delivery, after the last packet has been logged.
        let connect = (state.next..state.parser.count())
            .any(|id| state.parser.get(id).is_some_and(connected));
        if connect || (state.next..state.parser.count()).any(|id| state.parser.get(id).is_some_and(|tx|
                replay.http2 && h2c(tx) || replay.websocket.is_some() && websocket_upgrade(tx))) {
            if output.tcp_trace_enabled() && connect {
                let log = flow.session.trace_log.get_or_insert_with(Box::default);
                for side in log.iter_mut() { side.connect_eof = true; }
            }
            // The passive reply carries the successful CONNECT. Its
            // frames belong to the first of the two synthetic packets.
            if connect && state.frames.is_some() && !replay.inline {
                let pending = std::mem::replace(&mut flow.connect_pending, true);
                state.deliver_frames(flow, 1, None, rules, counts, output)?;
                flow.connect_pending = pending;
            }
            crate::driver::detect_flush(flow, !replay.inline, flow.timeout_time, counts, output)?;
            if connect {
                // Packet alerts can still name this final HTTP transaction.
                flow.http = Some(state);
                crate::driver::Inspection::finish(hosts).flush_pair(flow, !replay.inline, rules,
                    replay, counts, output)?;
                state = flow.http.take().unwrap();
            }
        }
        state.assemble(flow, &replay.ranges);
        // The stream length is known at EOF, even when the response
        // first establishes the tunnel on this final delivery.
        let pending = flow.connect_pending;
        if state.frames.is_some() {
            flow.connect_pending = connect;
        }
        for dir in 0..2 {
            state.deliver_frames(flow, dir, None, rules, counts, output)?;
            if dir == 0 && state.frames.is_some() { output.complete_packet()?; }
        }
        flow.connect_pending = pending;
        if failed_probe {
            output.detection_anomaly(flow, None, true, "http", "APPLAYER_DETECT_PROTOCOL_ONLY_ONE_DIRECTION")?;
        }
        let dir = usize::from(matches!(delivery, Delivery::ResponseEof));
        captures.activate(flow, dir);
        state.inspect(flow, delivery, rules, counts, output, None, hosts)?;
        flow.http = Some(state);
        captures.emit(flow, dir, rules.rules, counts, output)?;
        if dir == 0 {
            captures.activate(flow, 1);
            captures.emit(flow, 1, rules.rules, counts, output)?;
        }
    }
    Ok(())
}
