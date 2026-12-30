//! HTTP/2 framing and HPACK.
#[allow(clippy::needless_return)]
#[path = "../rust/src/http2/huffman.rs"]
mod huffman;

macro_rules! debug_validate_bug_on {
    ($condition:expr) => { debug_assert!(!$condition) };
}

#[allow(clippy::needless_return)]
#[path = "../rust/src/http2/parser.rs"]
pub mod wire;

fn table_limit() -> u32 { 65536 }

pub mod parser {
    use num_derive::FromPrimitive;
    use suricata_derive::{EnumStringU8, EnumStringU32};
    include!("../rust/src/http2/signature.rs");
}
pub use parser::HTTP2FrameType;

#[allow(clippy::needless_return)]
mod detect {
    use super::{parser, repeated::HTTP2RepeatedHeaders};
    include!("../rust/src/http2/headers.rs");
}

use crate::detect::EnumString;
use crate::uint::{detect_match_uint, detect_parse_array_uint, detect_parse_array_uint_enum,
    detect_parse_uint, detect_uint_match_at_index, DetectUintArrayData, DetectUintData};
use crate::decode::Packet;
use crate::driver::{Replay, Sink, Stats};
use crate::flow::Flow;
use crate::rules::{Rule, Selection};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use md5::{Digest, Md5};
use sha2::Digest as _;
use wire::{HTTP2DynTable, HTTP2FrameHeaderBlock as Block};

pub(crate) const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const MAX_BLOCK: usize = 65536;
#[allow(clippy::needless_return, clippy::single_component_path_imports)]
mod decompression {
    macro_rules! SCLogWarning {
        ($text:expr) => { eprintln!("Warning: {}", $text) };
    }
    include!("../rust/src/http2/decoder.rs");
}

mod repeated {
    use super::wire as parser;
    use std::collections::HashSet;
    use std::rc::Rc;
    include!("../rust/src/http2/repeated.rs");

    impl HTTP2RepeatedHeaders {
        pub fn over_limit(&self) -> bool { self.size > HTTP2_MAX_REPEATED_HEADERS_SIZE }
    }
}

#[derive(Clone, Copy)]
pub struct Limits {
    streams: usize,
    headers: usize,
    frames: usize,
    reassembly: usize,
    table: u32,
    brotli: usize,
    bomb: u64,
    sha1: bool,
    sha256: bool,
}

impl Default for Limits {
    fn default() -> Self {
        Self { streams: 256, headers: 1024, frames: 65536, reassembly: 102400, table: table_limit(),
            brotli: decompression::HTTP2_BROTLI_DEFAULT_MEMCAP, bomb: 1_048_576, sha1: false, sha256: false }
    }
}

impl Limits {
    pub fn load(config: &BTreeMap<String, String>) -> anyhow::Result<Self> {
        use crate::config::{protocols::count, ParserMode};
        use std::num::NonZeroUsize;

        let mut limits = Self::default();
        let mode = crate::config::transports(config, "http2")?[1];
        if !mode.enabled() { return Ok(limits) }
        limits.streams = count(config, "http2", "max-streams", limits.streams)?;
        limits.frames = count(config, "http2", "max-frames", limits.frames)?;
        limits.table = count(config, "http2", "max-table-size", limits.table)?;
        limits.reassembly = count(config, "http2", "max-reassembly-size", limits.reassembly as u32)? as usize;
        limits.headers = count(config, "http2", "max-header-count", NonZeroUsize::new(limits.headers).unwrap())?.get();
        if let Some(value) = config.get("app-layer.protocols.http2.compression-bomb-limit") {
            match crate::conf::get_memval(value) {
                Ok(n) => limits.bomb = n,
                Err(_) => crate::rules::log_load(config, "Warning: http2: Invalid value for http2.compression-bomb-limit")?,
            }
        }
        if let Some(value) = config.get("app-layer.protocols.http2.brotli-memcap") {
            match crate::conf::get_memval(value) {
                Ok(n) => match usize::try_from(n) {
                    Ok(size) => limits.brotli = size,
                    Err(_) => crate::rules::log_load(config, "Warning: http2: Too big value for http2.brotli-memcap")?,
                },
                Err(_) => crate::rules::log_load(config, "Warning: http2: Invalid value for http2.brotli-memcap")?,
            }
        }
        match crate::config::transports(config, "doh2")?[1] {
            ParserMode::Parse if mode == ParserMode::Detect =>
                crate::rules::log_load(config, "Warning: http2: DOH2 cannot be enabled if http2 is disabled")?,
            ParserMode::Detect => crate::rules::log_load(config, "Warning: http2: DOH2 is not meant to be detection-only.")?,
            ParserMode::Disabled => crate::rules::log_load(config, "Notice: http2: Protocol detector and parser disabled for DOH2.")?,
            _ => {}
        }
        let files = crate::config::outputs::FileOptions::from_config(config);
        limits.sha1 = files.hashes.sha1;
        limits.sha256 = files.hashes.sha256;
        Ok(limits)
    }
}

const EVENTS: &[&str] = &[
    "invalid_frame_header", "invalid_client_magic", "invalid_frame_data", "invalid_header",
    "invalid_frame_length", "extra_header_data", "long_frame_data", "stream_id_reuse",
    "invalid_http1_settings", "failed_decompression", "invalid_range", "header_integer_overflow",
    "too_many_streams", "authority_host_mismatch", "userinfo_in_uri", "reassembly_limit_reached",
    "dns_request_too_long", "dns_response_too_long", "data_stream_zero", "compression_bomb",
    "header_table_overflow", "continuation_without_headers", "too_long_repeated_headers",
    "different_hosts", "different_authorities", "too_many_headers", "too_many_frames",
];

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Section { Header, Data, Pdu }

// Very large frames are handed to the application once the header
// and a prefix are available. The remaining bytes arrive on later
// deliveries without a second parser transaction or a second frame ID.
struct PartialFrame {
    declared: usize,
    received: usize,
    inspected: [usize; 3],
    logged: [bool; 3],
}

const FRAME_BUDGET: usize = 256 * 1024;

pub(crate) struct Frame {
    partial: Option<Box<PartialFrame>>,
    // Each direction has its own sequence. Only enabled types take an ID.
    ids: [u64; 3],
    tx: Option<usize>,
    offset: u64,
    bytes: Vec<u8>,
}

impl Frame {
    pub fn part(&self, section: Section) -> &[u8] {
        match section {
            Section::Header => &self.bytes[..9],
            Section::Data => &self.bytes[9..],
            Section::Pdu => &self.bytes,
        }
    }

    pub fn view(&self, section: Section) -> crate::frames::Frame<'_> {
        let (kind, start) = match section {
            Section::Header => ("hdr", 0),
            Section::Data => ("data", 9),
            Section::Pdu => ("pdu", 0),
        };
        let bytes = self.part(section);
        let (length, complete) = match (&self.partial, section) {
            (Some(f), Section::Pdu | Section::Data) =>
                (f.declared as u64 - start, f.received == f.declared),
            _ => (bytes.len() as u64, true),
        };
        crate::frames::Frame { kind, id: self.ids[section as usize], offset: self.offset + start,
            length, bytes, complete, tx: self.tx.map(|n| n as u64 + 1) }
    }

    pub fn inspection(&self, section: Section) -> (&[u8], usize) {
        let bytes = self.part(section);
        let offset = self.partial.as_ref().map_or(0, |f| f.inspected[section as usize]);
        (&bytes[offset.min(bytes.len())..], offset)
    }

    fn ready(&self, section: Section, inline: bool, eof: bool) -> bool {
        if self.ids[section as usize] == 0 { return false }
        if self.partial.is_none() { return true }
        let (bytes, _) = self.inspection(section);
        !bytes.is_empty() && (inline || eof || self.view(section).complete ||
            bytes.len() >= crate::stream::frame::WINDOW as usize)
    }
}

const SECTIONS: [Section; 3] = [Section::Header, Section::Data, Section::Pdu];

#[derive(Clone, Copy, Default)]
struct FrameConfig {
    log: bool,
    stream: [bool; 2],
    enabled: [[bool; 3]; 2],
}

impl FrameConfig {
    fn new(log: bool, rules: Selection<'_>) -> Self {
        let mut config = Self { log, stream: [log; 2], enabled: [[log; 3]; 2] };
        if !log {
            for (_, rule) in rules.h2_frames() {
                if let Some(section) = rule.frame {
                    config.enabled[usize::from(rule.header.doh2)][section as usize] = true;
                }
                match rule.stream_frame() {
                    Some("http2") => config.stream[0] = true,
                    Some("doh2") => config.stream[1] = true,
                    _ => {}
                }
            }
        }
        config
    }
}

// Numeric keyword indexes count every frame, including frames where the
// requested value is absent. Keep their order independently of EVE's first value.
#[derive(Default)]
struct FrameFields {
    kind: u8,
    priority: Option<u8>,
    error: Option<u32>,
    window: Option<u32>,
}

// Preserve parser order across delivery boundaries. A frame limit can
// produce several occurrences after a single transaction update. Detection
// still needs access to the earlier events after they have been logged.
#[derive(Default)]
struct Events {
    names: Vec<&'static str>,
    reported: usize,
}

impl Events {
    fn insert(&mut self, name: &'static str) {
        if self.names.len() == usize::from(u8::MAX) { return }
        if matches!(name, "too_many_frames" | "invalid_header" | "reassembly_limit_reached") ||
                !self.contains(name) {
            self.names.push(name);
        }
    }

    fn contains(&self, name: &str) -> bool { self.names.contains(&name) }
    fn is_empty(&self) -> bool { self.names.is_empty() }
}

#[derive(Default)]
pub(crate) struct Side {
    pub headers: Vec<Block>,
    // Only needed if later header blocks arrive after the frame limit.
    discarded_names: Option<Box<[Vec<u8>; 2]>>,
    header_count: usize,
    dns_body: bool,
    pub progress: usize,
    pub length: usize,
    trailer_end: bool,
    pub(crate) file_truncated: bool,
    pub(crate) single_data: bool,
    wire_length: usize,
    pub body: Vec<u8>,
    file_bytes: Option<crate::stream::Reservation>,
    pub dns: Option<Box<crate::dns::Message>>,
    pub assembled: Option<crate::ranges::Complete>,
    pub magic_inspected: std::cell::Cell<bool>,
    ranged: bool,
    pub file_sids: Vec<u32>,
    digest: Md5,
    pub md5: Option<[u8; 16]>,
    decoder: Option<Box<decompression::HTTP2DecoderHalf>>,
    sha1_digest: Option<Box<sha1::Sha1>>,
    sha256_digest: Option<Box<sha2::Sha256>>,
    pub sha1: Option<[u8; 20]>,
    pub sha256: Option<[u8; 32]>,
    pub priority: Option<u8>,
    pub settings: Vec<wire::HTTP2FrameSettings>,
    pub error: Option<u32>,
    multiple: Option<&'static str>,
    frames: Vec<FrameFields>,
    events: Events,
    inspections: BTreeMap<(u32, u32), Inspection>,
}

// A payload condition can match before a DATA file has enough bytes
// to inspect. Keep the result on its originating stream and side.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Inspection {
    Payload,
    Done,
}

fn valid_range(input: &[u8]) -> bool {
    let Some((span, total)) = std::str::from_utf8(input).ok()
        .and_then(|s| s.strip_prefix("bytes ")).and_then(|s| s.split_once('/')) else { return false };
    let total = total.parse::<u64>().ok();
    if span == "*" { return total.is_some() }
    let Some((a, b)) = span.split_once('-') else { return false };
    let (Ok(start), Ok(end)) = (a.parse::<u64>(), b.parse::<u64>()) else { return false };
    start <= end && total.is_none_or(|n| end < n)
}

impl Side {
    pub(crate) fn pending_payload(&self, rule: &Rule) -> bool {
        self.inspections.get(&(rule.gid, rule.sid)) == Some(&Inspection::Payload)
    }

    pub(crate) fn has_headers(&self) -> bool {
        // A split block already has a HEADERS frame while its fields
        // are still waiting for the final CONTINUATION.
        !self.headers.is_empty() || self.frames.iter().any(|f| matches!(f.kind, 1 | 5 | 9))
    }

    fn validate_headers(&mut self, dir: usize, retain: bool) {
        let mut seen = BTreeMap::new();
        for block in &self.headers {
            let key = block.name();
            let value = block.value();
            if key.is_empty() { continue }
            let previous: Option<&[u8]> = seen.insert(key, value);
            if let Some(prev) = previous {
                if dir == 0 && !prev.eq_ignore_ascii_case(value) {
                    if key == b"host" { self.events.insert("different_hosts"); }
                    if key == b":authority" { self.events.insert("different_authorities"); }
                }
            }
            if key == b":authority" && value.contains(&b'@') { self.events.insert("userinfo_in_uri"); }
            if key == b"content-range" && !valid_range(value) { self.events.insert("invalid_range"); }
        }
        let mut names = self.discarded_names.take();
        let authority = seen.get(b":authority".as_slice()).copied();
        let host = seen.get(b"host".as_slice()).copied();
        let previous = |i: usize| names.as_ref().map(|v| v[i].as_slice()).filter(|s| !s.is_empty());
        if authority.or_else(|| previous(0)).zip(host.or_else(|| previous(1)))
                .is_some_and(|(a, b)| !a.eq_ignore_ascii_case(b)) {
            self.events.insert("authority_host_mismatch");
        }
        if !retain && (host.is_some() || authority.is_some()) {
            let saved = names.get_or_insert_with(Default::default);
            for (i, value) in [authority, host].into_iter().enumerate() {
                if let Some(v) = value {
                    if !saved[i].is_empty() && !saved[i].eq_ignore_ascii_case(v) {
                        self.events.insert(if i == 0 { "different_authorities" } else { "different_hosts" });
                    }
                    saved[i] = v.to_vec();
                }
            }
        }
        self.discarded_names = names;
    }

    fn data(&mut self, input: &[u8], end: bool, limits: Limits, budget: Option<&crate::stream::Budget>) -> Option<()> {
        self.wire_length = self.wire_length.checked_add(input.len())?;
        if self.decoder.is_none() {
            if let Some(encoding) = self.field(b"content-encoding") {
                let mut decoder = decompression::HTTP2DecoderHalf::new();
                decoder.http2_encoding_fromvec(encoding, limits.brotli);
                self.decoder = Some(Box::new(decoder));
            }
        }
        let mut output = Vec::new();
        let bytes = if let Some(decoder) = &mut self.decoder {
            match decoder.decompress(input, &mut output, limits.bomb) {
                Ok(bytes) => bytes,
                Err(error) => {
                    self.events.insert(if error.kind() == io::ErrorKind::OutOfMemory {
                        "compression_bomb"
                    } else { "failed_decompression" });
                    return Some(())
                }
            }
        } else { input };
        self.single_data = self.length == 0 && end;
        self.length = self.length.checked_add(bytes.len())?;
        if self.length as u64 > limits.bomb &&
                self.length as u64 > decompression::DEFAULT_BOMB_RATIO.saturating_mul(self.wire_length as u64) {
            self.events.insert("compression_bomb");
            return Some(())
        }
        self.digest.update(bytes);
        if limits.sha1 { self.sha1_digest.get_or_insert_with(Default::default).update(bytes); }
        if limits.sha256 { self.sha256_digest.get_or_insert_with(Default::default).update(bytes); }
        if end {
            self.md5 = Some(self.digest.finalize_reset().into());
            self.sha1 = self.sha1_digest.take().map(|d| d.finalize().into());
            self.sha256 = self.sha256_digest.take().map(|d| d.finalize().into());
            self.decoder = None;
        }
        // Always keep the inspection prefix. Charge further stored bytes
        // to the reassembly pool and stop at the first missed chunk.
        if self.body.len() == self.length - bytes.len() {
            let mut take = bytes.len().min(MAX_BLOCK.saturating_sub(self.body.len()));
            if let Some(budget) = budget.filter(|_| self.length > MAX_BLOCK) {
                let capacity = self.length.checked_next_power_of_two().unwrap_or(self.length);
                if budget.retain_to(&mut self.file_bytes, capacity - MAX_BLOCK) &&
                        self.body.try_reserve_exact(capacity - self.body.len()).is_ok() {
                    take = bytes.len();
                }
            }
            self.body.extend_from_slice(&bytes[..take]);
        }
        Some(())
    }

    // HTTP/2 uses the final path component, including the slash,
    // without the request query (http2_range_key_get).
    fn range_name(&self) -> Option<&[u8]> {
        let path = self.field(b":path")?.split(|&b| b == b'?').next()?;
        let start = path.iter().rposition(|&b| b == b'/').unwrap_or(0);
        Some(&path[start..])
    }

    fn body_ready(&self) -> bool { self.progress >= 3 || self.length >= 32768 }

    pub(crate) fn file_closed(&self) -> bool { self.progress >= 3 && !self.file_truncated }

    pub fn field(&self, name: &[u8]) -> Option<&[u8]> {
        self.headers.iter().find(|b| b.name().eq_ignore_ascii_case(name)).map(Block::value)
    }
}

#[derive(Default)]
pub(crate) struct Transaction {
    pub id: usize,
    pub stream: u32,
    pub sides: [Side; 2],
    pub origin: usize,
    pub next: [usize; 2],
    pub policy_accepted: bool,
    pub policy_started: Vec<usize>,
    pub policy_matched: Vec<usize>,
    pub bits: BTreeSet<String>,
    pub logged: bool,
    log_disabled: bool,
    log_seen: [bool; 2],
    // Packet numbers start at one. Zero records file logging at EOF.
    file_logged_at: [Option<u64>; 2],
    inspected: [bool; 2],
    // Paired HTTP signatures can finish after the change to DoH2.
    pub http_request: bool,
    payload_updated: [bool; 2],
    hook_seen: [bool; 2],
    new_bits: [bool; 2],
    // HTTP/1 upgrade copies the request before the new client parser
    // has consumed any bytes from this connection.
    upgraded: bool,
}

impl Transaction {
    pub(crate) fn policy_ready(&self, dir: usize) -> bool {
        (self.stream != 0 || self.origin == dir) &&
            (!self.hook_seen[dir] || self.complete())
    }

    pub(crate) fn policy_pending(&self) -> bool {
        if self.stream == 0 {
            self.next[self.origin] < crate::firewall::H2_GLOBAL[self.origin].len()
        } else {
            self.next.iter().any(|i| *i < crate::firewall::H2_STREAM[0].len())
        }
    }

    pub fn dns(&self) -> Option<&crate::dns::Message> {
        self.sides[1].dns.as_deref().or(self.sides[0].dns.as_deref())
    }

    fn pending_file(&self, dir: usize) -> bool {
        let side = &self.sides[dir];
        side.length > 0 && !side.trailer_end && self.file_logged_at[dir].is_none()
    }

    // Packet alerts are rendered after the application logger. They
    // can still see the file on the packet which closed it.
    pub(crate) fn alert_file(&self, dir: usize, number: Option<u64>) -> bool {
        // An aborted file remains attached for deferred peer alerts.
        let side = &self.sides[dir];
        side.length > 0 && (side.file_truncated || self.file_logged_at[dir].is_none_or(|n| Some(n) == number))
    }

    pub fn complete(&self) -> bool {
        self.stream == 0 || self.sides.iter().all(|s| s.progress == 4)
    }
}

#[derive(Default)]
struct Decoder {
    table: HTTP2DynTable,
    fragment: Option<(u32, bool, Vec<u8>)>,
    stopped: bool,
    skip: usize,
    // The incomplete result gives reassembly a minimum delivery size.
    // Intermediate TCP packets alone do not rerun frame signatures.
    required: usize,
    frame_update: bool,
    skipped_probe: bool,
    next_frame: Option<u64>,
    raw_ready: bool,
    pending: Vec<Frame>,
    buffered: usize,
}

#[derive(Clone, Copy)]
struct Delivery {
    packet: u64,
    dir: usize,
    can_start: bool,
    frames_ready: bool,
    frame_end: bool,
    end_ack: bool,
}

#[derive(Default)]
pub(crate) struct State {
    pub transactions: BTreeMap<usize, Transaction>,
    streams: BTreeMap<u32, usize>,
    decoders: [Decoder; 2],
    count: usize,
    pub prefaced: bool,
    pub(crate) preface_on_switch: bool,
    pub upgrade_pending: bool,
    server_probe: bool,
    frames: FrameConfig,
    pub doh2: bool,
    disable_doh2: bool,
    seen: [bool; 2],
    inspect_direction: [bool; 2],
    parser_error: bool,
    stream_gap: bool,
    limits: Limits,
    alert_limit: Option<usize>,
    final_ack: bool,
    inline: bool,
    file_logging: bool,
    tx_logging: bool,
    log_cursor: usize,
    trailer_files: [bool; 2],
    protocol_log_pending: bool,
    pub policy_cursor: [usize; 2],
    policy_active: bool,
    pending: Option<Delivery>,
    flushed: [bool; 2],
    pub passive_drop: bool,
    next_update: [bool; 2],
    missing_request: bool,
    flow_sids: [Vec<u32>; 2],
    file_budget: Option<crate::stream::Budget>,
}

#[derive(Clone, Copy)]
pub(crate) struct Event<'a> {
    pub flow: &'a Flow,
    pub tx: &'a Transaction,
    // The protocol can change part way through the current delivery.
    pub doh2: bool,
    pub number: Option<u64>,
    pub frame: Option<crate::frames::Frame<'a>>,
    pub file: Option<usize>,
    pub stored: Option<crate::ranges::Stored>,
    pub whole: Option<&'a crate::ranges::Complete>,
    pub alert: Option<(&'a Rule, bool)>,
}

impl Event<'_> {
    // On END_STREAM in the first DATA frame the parser closes the
    // range before opening the per-stream file.
    pub fn whole_first(&self) -> bool {
        self.whole.is_some() && self.tx.sides[1].single_data
    }
}

impl State {
    // Skip the contiguous prefix of completed transactions after
    // inspection. A later complete stream remains visible behind
    // an open one until the earlier stream finishes.
    pub(crate) fn advance_policy(&mut self, dir: usize) {
        self.policy_active = true;
        let mut id = self.policy_cursor[dir];
        for (_, tx) in self.transactions.range(id..) {
            id = tx.id;
            if !tx.complete() { break }
            id += 1;
        }
        self.policy_cursor[dir] = id;
    }

    fn pending_trailers(&self, flow: &Flow, dir: usize) -> bool {
        if !self.trailer_files.contains(&true) { return false }
        // A trailing HEADERS closes the stream without sending an
        // END_STREAM DATA chunk through the file tracker. With only a
        // file logger, a clean passive EOF drains both sides together.
        if !self.tx_logging {
            return !self.final_ack || flow.flags.iter().any(|flags| flags & 5 != 1)
        }
        // The transaction logger can advance its shared cursor first.
        // Each signature group still has to inspect the completed
        // transaction. Inline completion only visits the sender.
        !self.inspect_direction[dir] || self.inline && self.trailer_files[1 - dir]
    }

    pub(crate) fn unfinished(&self, flow: &Flow, dir: usize) -> bool {
        self.protocol_log_pending || self.pending_trailers(flow, dir) ||
            self.policy_active && (self.policy_cursor[dir] < self.count || self.doh2 && self.tx_logging) &&
                self.transactions.values().any(Transaction::policy_pending) ||
            self.transactions.values().any(|tx| !tx.complete() ||
            // Once the log cursor reaches the end, only the direction
            // with an unreported file still needs delivery.
            self.file_logging && (tx.pending_file(dir) ||
                (!tx.log_disabled || self.log_cursor < self.count) && tx.pending_file(1 - dir)) ||
            self.inline && tx.stream != 0 && crate::rules::FinalInspection::inline_close(
                // A response can be logged ahead of a pending stream.
                // Once the earlier stream closes, the logger skips an
                // already written record without advancing its cursor.
                self.inspect_direction, tx.inspected,
                self.tx_logging && !self.doh2 && tx.id < self.log_cursor)[dir])
    }

    pub fn connect(view: suricata_htp::native::View<'_>) -> Self {
        let mut state = Self::upgrade(view);
        state.upgrade_pending = false;
        // CONNECT seeds the header list, but the tunneled client can
        // still send HEADERS on stream 1. Only h2c closes this side.
        if let Some(tx) = state.transactions.get_mut(&0) { tx.sides[0].progress = 0; }
        state
    }

    pub fn upgrade(view: suricata_htp::native::View<'_>) -> Self {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use wire::{HTTP2HeaderValue::Dynamic, HTTP2NameValue};
        // Without the request there is no stream 1 to seed from HTTP/1.
        if view.method().is_none() { return Self { missing_request: true, upgrade_pending: true, ..Default::default() } }
        let mut state = Self { count: 1, upgrade_pending: true, ..Default::default() };
        let mut tx = Transaction { stream: 1, upgraded: true,
            payload_updated: [true, false], ..Default::default() };
        let side = &mut tx.sides[0];
        side.frames.push(FrameFields { kind: HTTP2FrameType::Headers as u8, ..Default::default() });
        side.progress = 3;
        let mut size = 0;
        let mut push = |key: &[u8], value: &[u8]| {
            size += key.len() + value.len();
            if size <= MAX_BLOCK && side.headers.len() < 256 {
                side.headers.push(Block::Value(HTTP2NameValue {
                    name: Dynamic(key.to_vec()), value: Dynamic(value.to_vec()),
                }));
            }
        };
        if let Some(method) = view.method() { push(b":method", method); }
        if let Some(path) = view.raw_uri() { push(b":path", path); }
        for line in view.headers(false).split(|b| *b == b'\n') {
            let Some(i) = line.iter().position(|b| *b == b':') else { continue };
            let name = &line[..i];
            let value = line[i + 1..].trim_ascii();
            if name == b"HTTP2-Settings" {
                if let Ok(bytes) = STANDARD.decode(value) {
                    let header = wire::HTTP2FrameHeader { stream_id: 0, ftype: 4, flags: 0,
                        reserved: 0, length: bytes.len() as u32 };
                    if bytes.len() % 6 != 0 || state.frame(header, &bytes, 0).is_none() {
                        side.events.insert("invalid_http1_settings");
                    }
                } else { side.events.insert("invalid_http1_settings"); }
            } else {
                push(if name.eq_ignore_ascii_case(b"host") { b":authority" } else { name }, value);
            }
        }
        state.streams.insert(1, tx.id);
        state.transactions.insert(tx.id, tx);
        state
    }

    pub(crate) fn packet_version(&self) -> Option<u8> {
        if self.upgrade_pending { Some(1) }
        else if self.prefaced || (self.server_probe && self.seen[1]) { Some(2) }
        else { None }
    }

    pub(crate) fn awaiting_client_delivery(&self) -> bool {
        self.preface_on_switch && !self.seen[0]
    }

    pub fn preface(&mut self, data: &[u8]) -> usize {
        if !self.prefaced && data.starts_with(PREFACE) {
            self.prefaced = true;
            self.preface_on_switch = true;
            PREFACE.len()
        } else { 0 }
    }

    fn frame(&mut self, header: wire::HTTP2FrameHeader, data: &[u8], dir: usize) -> Option<Option<usize>> {
        // Empty SETTINGS acknowledgements do not create transactions.
        if header.ftype == 4 && data.is_empty() { return Some(None) }
        let decoder = &mut self.decoders[dir];
        let mut stream = header.stream_id;
        let mut end = header.flags & 1 != 0;
        let mut blocks = Vec::new();
        let mut reassembly_full = false;
        let mut priority = None;
        let mut issues = BTreeSet::new();
        let bad_length = match header.ftype {
            2 => data.len() != 5,
            3 | 8 => data.len() != 4,
            4 => !data.len().is_multiple_of(6) || (end && !data.is_empty()),
            6 => data.len() != 8,
            7 => data.len() < 8,
            _ => false,
        };
        if bad_length { issues.insert("invalid_frame_length"); }
        if header.reserved != 0 { issues.insert("invalid_frame_header"); }
        if header.length as usize != data.len() { issues.insert("long_frame_data"); }
        if stream == 0 && header.ftype == 0 { issues.insert("data_stream_zero"); }
        if header.ftype == 1 {
            let (bytes, info) = wire::get_frame_headers_hpack(data, header.flags).ok()?;
            priority = info.priority.map(|p| p.weight);
            if header.flags & 4 == 0 {
                decoder.fragment = Some((stream, end, bytes.to_vec()));
                end = false;
            } else {
                let (rest, parsed) = wire::http2_parse_frame_continuation(bytes, &mut decoder.table, self.limits.headers).ok()?;
                if !rest.is_empty() { issues.insert("extra_header_data"); }
                blocks = parsed.blocks;
            }
        } else if header.ftype == 9 {
            // Only bytes appended by CONTINUATION are subject to this
            // limit. Keep the initial HEADERS fragment intact and parse
            // the retained prefix at END_HEADERS, even when it is full.
            end = false;
            let mut input = Some(data);
            let mut completed = None;
            if let Some((_, _, bytes)) = decoder.fragment.as_mut().filter(|(id, ..)| *id == stream) {
                let room = self.limits.reassembly.saturating_sub(bytes.len());
                reassembly_full = room != 0 && data.len() >= room;
                bytes.extend_from_slice(&data[..room.min(data.len())]);
                // Each CONTINUATION occupies one frame slot.
                if header.flags & 4 != 0 {
                    completed = decoder.fragment.take();
                }
                input = completed.as_ref().map(|(_, _, bytes)| bytes.as_slice());
            } else { issues.insert("continuation_without_headers"); }
            if let Some(bytes) = input {
                match wire::http2_parse_frame_continuation(bytes, &mut decoder.table, self.limits.headers) {
                    Ok((_, parsed)) => {
                        end = completed.is_some_and(|(_, eos, _)| eos);
                        blocks = parsed.blocks;
                    }
                    Err(_) => { issues.insert("invalid_frame_data"); }
                }
            }
        } else if header.ftype == 5 {
            let (_, promise) = wire::http2_parse_frame_push_promise(data, header.flags, &mut decoder.table, self.limits.headers).ok()?;
            stream = promise.stream_id;
            blocks = promise.blocks;
            // The pushed request metadata belongs to the sending peer.
            end = false;
        }
        let id = match self.streams.get(&stream) {
            Some(id) => *id,
            None => {
                if self.transactions.len() >= self.limits.streams {
                    for tx in self.transactions.values_mut() {
                        tx.inspected = [false; 2];
                        tx.sides[dir].events.insert("too_many_streams");
                        for side in &mut tx.sides {
                            // Forced transaction completion is not END_STREAM.
                            side.file_truncated = side.length > 0 && side.progress < 3;
                            side.progress = 4;
                        }
                    }
                    self.parser_error = true;
                    for decoder in &mut self.decoders { decoder.stopped = true; }
                    return Some(None)
                }
                let id = self.count;
                self.count += 1;
                if stream != 0 { self.streams.insert(stream, id); }
                self.transactions.insert(id, Transaction { id, stream, origin: dir, ..Default::default() });
                id
            }
        };
        let tx = self.transactions.get_mut(&id)?;
        tx.payload_updated = [true; 2];
        if self.missing_request && stream == 1 && dir == 1 && tx.sides[0].progress == 0 {
            tx.sides[0].progress = 3;
        }
        // ACK-driven delivery can change a side after it was inspected.
        tx.inspected[dir] = false;
        tx.hook_seen = [false; 2];
        tx.log_seen = [false; 2];
        // The one-byte decoder event count is shared across directions.
        let remaining = usize::from(u8::MAX).saturating_sub(tx.sides[1 - dir].events.names.len());
        let current = &mut tx.sides[dir];
        for issue in issues { current.events.insert(issue); }
        if current.progress >= 3 && header.ftype == 1 { current.events.insert("stream_id_reuse"); }
        // HPACK reports each failed index in this block, including
        // entries that the transaction header limit will discard.
        for block in &blocks {
            if matches!(block, Block::Error(_)) { current.events.insert("invalid_header"); }
        }
        if decoder.table.overflow == 2 {
            current.events.insert("header_table_overflow");
            decoder.table.overflow = 3;
        }
        // max-frames limits the retained frame fields for each direction.
        // DATA, header compression and END_STREAM still advance the parser.
        let retain = current.frames.len() < self.limits.frames;
        if retain {
            current.frames.push(FrameFields { kind: header.ftype, priority, ..Default::default() });
        } else if header.ftype == 0 {
            // File and DNS events occur after the frame storage decision.
            current.events.insert("too_many_frames");
        }
        match header.ftype {
            0 => {
                let padding = if header.flags & 8 == 0 { 0 } else { usize::from(*data.first()?) + 1 };
                let len = data.len().checked_sub(padding)?;
                let start = usize::from(padding > 0);
                current.data(&data[start..start + len], end, self.limits, self.file_budget.as_ref())?;
                if current.events.contains("compression_bomb") { decoder.stopped = true; }
                if !self.disable_doh2 && current.length > 65535 && current.dns_body {
                    current.events.insert(if dir == 0 { "dns_request_too_long" } else { "dns_response_too_long" });
                }
                current.progress = current.progress.max(2);
            }
            1 | 5 | 9 => {
                if let Some(weight) = priority.filter(|_| retain) {
                    if current.priority.is_some() { current.multiple.get_or_insert("priority"); }
                    current.priority.get_or_insert(weight);
                }
                let before = current.headers.len();
                let available = self.limits.headers.saturating_sub(current.header_count);
                let truncated = blocks.len() > available;
                current.header_count += blocks.len().min(available);
                // The shared parser represents indexed fields by reference.
                // Bound expansion before rebuilding contiguous inspection data.
                let mut repeated = repeated::HTTP2RepeatedHeaders::default();
                for block in &current.headers { repeated.add(block); }
                for block in blocks.into_iter().take(available) {
                    if repeated.add(&block) && repeated.over_limit() {
                        current.events.insert("too_long_repeated_headers");
                        continue;
                    }
                    current.headers.push(block);
                }
                if truncated { current.events.insert("too_many_headers"); }
                current.validate_headers(dir, retain);
                current.dns_body |= current.field(b"content-type") == Some(b"application/dns-message");
                if !self.disable_doh2 && dir == 0 && current.field(b"accept") == Some(b"application/dns-message") {
                    if let Some((_, query)) = current.field(b":path").and_then(|path| wire::doh_extract_request(path).ok()) {
                        current.dns = crate::dns::parse(&query, false).map(Box::new);
                    }
                }
                if !retain {
                    // Handle content coding while the frame is still available,
                    // without exposing its headers to detection or EVE.
                    if let Some(encoding) = current.field(b"content-encoding") {
                        let mut decoder = decompression::HTTP2DecoderHalf::new();
                        decoder.http2_encoding_fromvec(encoding, self.limits.brotli);
                        current.decoder = Some(Box::new(decoder));
                    }
                    current.headers.truncate(before);
                }
                current.progress = current.progress.max(1);
            }
            2 if retain => {
                let weight = wire::http2_parse_frame_priority(data).ok()?.1.weight;
                current.frames.last_mut()?.priority = Some(weight);
                if current.priority.is_some() { current.multiple.get_or_insert("priority"); }
                current.priority.get_or_insert(weight);
            }
            3 | 7 if retain => {
                if current.error.is_some() { current.multiple.get_or_insert("error_code"); }
                let code = if header.ftype == 3 { wire::http2_parse_frame_rststream(data).ok()?.1.errorcode }
                    else { wire::http2_parse_frame_goaway(data).ok()?.1.errorcode };
                current.frames.last_mut()?.error = Some(code);
                current.error.get_or_insert(code);
            }
            4 => {
                if data.len() > 6 * 256 { return None }
                let settings = wire::http2_parse_frame_settings(data).ok()?.1;
                for setting in &settings {
                    if setting.id == wire::HTTP2SettingsId::HeaderTableSize {
                        let table = &mut self.decoders[1 - dir].table;
                        table.max_size = setting.value as usize;
                        table.overflow = u8::from(setting.value > table.limit);
                    }
                }
                if retain { current.settings = settings; }
            }
            8 if retain => current.frames.last_mut()?.window = Some(wire::http2_parse_frame_windowupdate(data).ok()?.1.sizeinc),
            _ => {}
        }
        if reassembly_full { current.events.insert("reassembly_limit_reached"); }
        if !retain && header.ftype != 0 { current.events.insert("too_many_frames"); }
        current.events.names.truncate(remaining);
        if end && matches!(header.ftype, 0 | 1 | 5 | 9) {
            // File tracking observes END_STREAM on DATA (including a
            // zero-length DATA frame). Trailers close the transaction
            // without delivering another chunk to the file tracker.
            current.trailer_end = header.ftype != 0 && current.length != 0;
            // Trailer HEADERS can complete a stream without a final
            // DATA callback to the file logger. Keep the EOF obligation
            // even after the transaction's frame buffers are released.
            self.trailer_files[dir] |= self.file_logging && current.trailer_end;
            current.progress = 3;
            // A POST or response can span several DATA frames. Inspect the
            // complete decompressed message only, bounded by the DNS wire limit.
            if !self.disable_doh2 && current.dns_body &&
                    (1..=65535).contains(&current.length) && current.body.len() == current.length {
                current.dns = crate::dns::parse(&current.body, dir == 1).map(Box::new);
            }
        }
        self.doh2 |= current.dns.is_some();
        if stream == 0 || tx.sides.iter().all(|s| s.progress >= 3) {
            for s in &mut tx.sides { s.progress = if stream == 0 { 1 } else { 4 }; }
            if stream != 0 { tx.inspected = [false; 2]; }
        }
        Some(Some(id))
    }

    fn issue(&mut self, dir: usize, stream: u32, event: &'static str) {
        let target = self.streams.get(&stream).copied().or_else(|| self.transactions.keys().next_back().copied());
        let id = target.unwrap_or_else(|| {
            let id = self.count;
            self.count += 1;
            self.transactions.insert(id, Transaction { id, stream, origin: dir, ..Default::default() });
            id
        });
        let tx = self.transactions.get_mut(&id).unwrap();
        tx.sides[dir].events.insert(event);
        tx.inspected[dir] = false;
    }

    fn parse(&mut self, dir: usize, data: &[u8], base: u64, counts: &mut Stats) -> usize {
        if !data.is_empty() && !self.seen[dir] {
            // A forced DoH2 change sets both protocol labels. The peer
            // never runs a TCP probe if its first delivery comes later.
            self.decoders[dir].skipped_probe = self.doh2;
            self.seen[dir] = true;
            if self.seen[1-dir] && !self.doh2 { counts.h2_flows += 1; }
        }
        if data.len() < self.decoders[dir].required { return 0 }
        self.decoders[dir].frame_update = true;
        let before = self.count;
        let consumed = self.feed(dir, data, base);
        // Attribute the whole delivery to the protocol in effect when the
        // parser returns. A rejected delivery only increments the error count.
        if self.parser_error {
            counts.h2_errors[usize::from(self.doh2)] += 1;
        } else {
            counts.h2_tx[usize::from(self.doh2)] += (self.count - before) as u64;
        }
        consumed
    }

    fn feed(&mut self, dir: usize, data: &[u8], base: u64) -> usize {
        let decoder = &mut self.decoders[dir];
        // The stream frame is opened once per direction, before
        // parsing the first delivery. A DoH switch does not reopen it.
        decoder.next_frame.get_or_insert(u64::from(self.frames.stream[usize::from(self.doh2)]));
        decoder.required = 0;
        let mut offset = decoder.skip.min(data.len());
        decoder.skip -= offset;
        if offset != 0 {
            if let Some(frame) = decoder.pending.last_mut() {
                if let Some(partial) = &mut frame.partial {
                    partial.received += offset;
                    let keep = offset.min(FRAME_BUDGET.saturating_sub(decoder.buffered));
                    frame.bytes.extend_from_slice(&data[..keep]);
                    decoder.buffered += keep;
                }
            }
        }
        if dir == 0 && !self.prefaced {
            if data.len() < PREFACE.len() { decoder.required = PREFACE.len(); return 0 }
            if !data.starts_with(PREFACE) { self.issue(dir, 0, "invalid_client_magic"); self.decoders[dir].stopped = true; return data.len() }
            self.prefaced = true;
            if self.upgrade_pending { decoder.raw_ready = true; }
            offset = PREFACE.len();
        }
        while offset < data.len() {
            let Ok((rest, header)) = wire::http2_parse_frame_header(&data[offset..]) else {
                self.decoders[dir].required = 9;
                break
            };
            let size = header.length as usize;
            let payload = if let Some(bytes) = rest.get(..size) { bytes }
                else if size >= MAX_BLOCK && rest.len() >= 256 {
                    self.decoders[dir].skip = size - rest.len();
                    rest
                } else {
                    self.decoders[dir].required = 9 + if size >= MAX_BLOCK { 256 } else { size };
                    break
                };
            let stream = header.stream_id;
            // Selection happens before the headers can identify DNS.
            // The new protocol applies to subsequent frames, including
            // those in this same TCP delivery.
            let enabled = self.frames.enabled[usize::from(self.doh2)];
            let Some(txid) = self.frame(header, payload, dir) else {
                self.issue(dir, stream, "invalid_frame_data");
                self.decoders[dir].stopped = true;
                return data.len();
            };
            let decoder = &mut self.decoders[dir];
            // Empty SETTINGS acknowledgements and untracked frames
            // bypass the transaction callback that releases raw bytes.
            decoder.raw_ready |= txid.is_some();
            // Frame registration precedes transaction allocation. On a
            // stream limit the three wire sections exist without a tx ID.
            let len = payload.len() + 9;
            if enabled.contains(&true) {
                let ids = enabled.map(|enabled| {
                    if !enabled { return 0 }
                    let id = decoder.next_frame.as_mut().unwrap();
                    *id += 1;
                    *id
                });
                // An empty SETTINGS ACK still creates unlinked frames.
                // Keep their wire positions independent of tx retirement.
                if decoder.buffered + len <= FRAME_BUDGET && decoder.pending.len() < 4096 {
                    let partial = (payload.len() != size).then(|| Box::new(PartialFrame {
                        declared: size + 9, received: len, inspected: [0; 3], logged: [false; 3],
                    }));
                    decoder.pending.push(Frame { ids, partial, tx: txid, offset: base + offset as u64,
                        bytes: data[offset..offset + len].to_vec() });
                    decoder.buffered += len;
                }
            }
            if decoder.stopped { return data.len() }
            offset += len;
        }
        offset
    }

    pub(crate) fn forced_probe(&self, dir: usize) -> bool {
        self.doh2 && (!self.seen[dir] || self.skipped_probe(dir))
    }

    pub(crate) fn skipped_probe(&self, dir: usize) -> bool {
        self.decoders[dir].skipped_probe
    }

    // Peer SETTINGS may be parsed before a client preface selects
    // HTTP/2. Their TCP segments remain visible through the first
    // inspection in that direction, including an inline data packet.
    pub(crate) fn oldest_frame(&self, dir: usize) -> Option<u64> {
        self.decoders[dir].pending.first().map(|frame| frame.offset)
    }

    pub(crate) fn stream_enabled(&self) -> bool { self.frames.stream[usize::from(self.doh2)] }

    pub fn matches_frame(&self, rule: &Rule, dir: usize, tx: usize) -> bool {
        self.decoders[dir].pending.iter().any(|f| f.tx == Some(tx) && rule.matches_h2_frame(f))
    }

    fn assemble(&mut self, flow: &Flow, ranges: &crate::ranges::Shared) {
        for tx in self.transactions.values_mut().filter(|tx| tx.pending_file(1)) {
            let [request, response] = &mut tx.sides;
            if response.ranged || response.progress < 3 || response.body.len() != response.length {
                continue
            }
            if let Some(range) = response.field(b"content-range") {
                response.assembled = ranges.inspect(crate::ranges::Source::Http2, flow,
                    request.field(b":authority"), request.range_name(), range, &response.body);
                response.ranged = true;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn inspect(&mut self, flow: &mut Flow, delivery: Option<Delivery>, eof_dir: Option<usize>,
               rules: Selection<'_>, counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
        let failed = self.parser_error && flow.app_error.is_none();
        if failed {
            flow.parser_failure(counts, if self.doh2 { "doh2" } else { "http2" });
        }
        // The packet driver applies the exception verdict after parsing.
        // Its transaction loggers still run, but inspection of a packet
        // with a non-ignoring exception policy has already ended.
        let rules = if failed && counts.app_error_policy.is_some() { Selection::default() } else { rules };
        flow.transactions = self.count as u64;
        let number = delivery.map(|v| v.packet);
        #[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
        enum Source { Transaction, Section(usize), Stream }
        let mut alerts = Vec::new();
        let mut overflow = 0;
        let limit = self.alert_limit.unwrap_or(15);
        let mut queue = |candidate, counts: &mut Stats| {
            let index = alerts.partition_point(|item| *item <= candidate);
            if alerts.len() == limit {
                overflow += 1;
                counts.overflow += 1;
                if index == alerts.len() { return }
                alerts.pop();
            } else { counts.alerts += 1; }
            alerts.insert(index, candidate);
        };
        let mut candidates = Vec::new();
        let mut matches = Vec::new();
        for tx in self.transactions.values_mut() {
            for dir in 0..2 {
                let side = &mut tx.sides[dir];
                if delivery.is_some_and(|v| v.dir != dir) || eof_dir.is_some_and(|d| d != dir) { continue }
                // The HTTP/1 handoff can consume the preface before the
                // first call to the HTTP/2 frame parser.
                if dir == 0 && tx.upgraded && !self.prefaced && delivery.is_some() { continue }
                // After a parser stop, inline payload cannot update another
                // transaction. The peer's next inspection is at stream EOF.
                if self.inline && self.parser_error && !failed && delivery.is_some() {
                    continue
                }
                let empty = side.frames.is_empty() && side.events.is_empty();
                let hook_delivery = delivery.is_some_and(|d| d.can_start || d.frame_end ||
                    flow.state() == "closed") || eof_dir.is_some();
                let updated = hook_delivery && !std::mem::replace(&mut tx.hook_seen[dir], true);
                let changed = hook_delivery && std::mem::take(&mut tx.new_bits[dir]);
                let payload_updated = hook_delivery && std::mem::take(&mut tx.payload_updated[dir]);
                let payload_ready = delivery.map_or(eof_dir.is_some() && !tx.inspected[dir], |d| d.can_start);
                // A bare inline ACK cannot start a new inspection pass.
                // The final ACK carries EOF for the sender and can
                // advance its cursor even when there is no more data.
                if delivery.is_some_and(|d| d.can_start || flow.tcp_state == "closed") {
                    tx.inspected[dir] = !empty;
                }
                if dir == 0 && !self.doh2 && side.progress != 0 {
                    tx.http_request = true;
                }
                for (rank, rule) in rules.http2(tx, dir, flow, &mut candidates) {
                    if rule.frame.is_some() || rule.dns_frame { continue }
                    // A negated stream pattern can run again on DATA
                    // after HEADERS. Another stream sharing the same
                    // connection cannot reopen this transaction.
                    let paired = rule.header.paired && rule.header.dns.is_none();
                    if paired && dir == 0 {
                        let key = (rule.gid, rule.sid);
                        if tx.sides[0].inspections.get(&key) == Some(&Inspection::Done) { continue }
                        let request = &tx.sides[0];
                        if rule.transaction_payload() && payload_updated && tx.stream != 0 &&
                                rule.paired_stream_ready(request.length, request.progress >= 3) &&
                                rule.transaction_data_matches(flow, dir) {
                            tx.sides[0].inspections.insert(key, Inspection::Payload);
                        }
                        if rule.request_magic() && tx.sides[0].pending_payload(rule) {
                            tx.sides[0].magic_inspected.set(true);
                        }
                        // A response can make its request eligible again
                        // on the next inline segment. The final ACK and
                        // stream shutdown do not supply another payload.
                        if !self.inline || !rule.transaction_payload() || !tx.inspected[1] ||
                                !delivery.is_some_and(|d| d.can_start) { continue }
                        // A new raw prefilter hit starts too late to
                        // select a file closed on the previous reply.
                        if rule.payload_prefilter() && rule.file_selector() && tx.sides[1].file_closed() {
                            continue
                        }
                    }
                    if paired && tx.sides[0].file_closed() &&
                            rule.paired_request_retired(true, tx.sides[0].pending_payload(rule)) { continue }
                    if rule.transaction_payload() && !payload_updated { continue }
                    if rule.payload_prefilter() && !paired && (!rule.group_direction(dir == 1) ||
                            !payload_ready || tx.stream == 0 && tx.origin != dir) { continue }
                    if rule.h2_event() && (tx.stream == 0 && tx.origin != dir ||
                            delivery.is_some_and(|d| !d.can_start && !d.end_ack)) { continue }
                    let hook = rule.header.http_version == Some(2) && rule.plain_hook();
                    // A writer on the opposite side can make a previously
                    // visited hook eligible without another update to
                    // this stream. Successful readers retire below.
                    let retry = changed && !rule.tx_required.is_empty() &&
                        rule.hook() == Some(tx.sides[dir].progress);
                    if hook && ((!updated && !retry) || (tx.stream == 0 && tx.origin != dir) ||
                            (rule.header.doh2 && tx.sides[dir].dns.is_none())) { continue }
                    if self.inline && rule.h2_complete() && !hook_delivery { continue }
                    let can_start = delivery.map_or(self.inline && eof_dir.is_some() && !tx.complete(),
                        |v| v.can_start || v.end_ack);
                    if !hook && empty && !(can_start && rule.h2_started()) &&
                            (tx.sides[1 - dir].events.is_empty() || !rule.h2_event()) { continue }
                    if delivery.is_none() && !self.flushed[dir] && rule.h2_complete() { continue }
                    let key = (rule.gid, rule.sid);
                    if rule.header.paired && (tx.sides[1 - dir].progress == 0 ||
                        tx.sides[1 - dir].inspections.get(&key) == Some(&Inspection::Done)) { continue }
                    if rule.protocol_only() ||
                            !rule.http_candidate(rules.rules, flow.ports[1], dir == 1, 2) ||
                            tx.sides[dir].inspections.get(&key) == Some(&Inspection::Done) { continue }
                    // A later stream can change a variable on this flow or
                    // host. A completed side does not retry its failed
                    // state predicates on the next ACK or at EOF.
                    let final_attempt = !paired && tx.complete() && rule.payload_prefilter();
                    let file_payload = rule.transaction_payload() && rule.file_selector() && tx.stream != 0;
                    let matched = rule.matches_h2(flow, tx, dir, self.doh2);
                    if !matched || !rule.application_hosts(flow, dir == 1) {
                        if file_payload && !matched && !final_attempt {
                            let side = &tx.sides[dir];
                            let waiting = if rule.file_data() { !side.body_ready() }
                                else { side.progress < 3 && side.length < 512 };
                            if waiting && (rule.payload_prefilter() || side.length > 0) &&
                                    rule.transaction_data_matches(flow, dir) {
                                tx.sides[dir].inspections.insert(key, Inspection::Payload);
                            }
                            continue
                        }
                        if final_attempt || (rule.negated_payload() && tx.sides[dir].progress >= 2) ||
                                (tx.complete() && rule.h2_event()) ||
                                (tx.sides[dir].progress >= 3 && (matched || !rule.matches_variables(flow))) ||
                                (hook && !rule.header.doh2 && rule.missed_bit_hook(tx.sides[dir].progress)) {
                            tx.sides[dir].inspections.insert(key, Inspection::Done);
                        }
                        continue
                    }
                    // Do not invoke the same Lua hook again on every ACK
                    // after the transaction reached its inspection phase.
                    let progress = tx.sides[dir].progress;
                    let completed_file = file_payload && (progress >= 3 || tx.sides[dir].pending_payload(rule));
                    if paired && (progress >= 3 || tx.sides[0].pending_payload(rule)) ||
                            final_attempt || completed_file ||
                            !rule.payload_prefilter() && (!rule.negated_payload() || !file_payload && progress >= 2) &&
                            (!hook || !rule.tx_required.is_empty() || tx.complete() ||
                            (!rule.header.doh2 && rule.hook() != Some(progress))) {
                        tx.sides[dir].inspections.insert(key, Inspection::Done);
                    }
                    // A packet pass suppresses the lower-ranked result
                    // without deferring this match to the next packet.
                    if flow.transaction_passed(rank) { continue }
                    if rule.script.as_ref().is_some_and(|s| !s.matches(rule, Some(flow), crate::lua::Event::Http2(tx))) { continue }
                    if rule.filestore {
                        let scope = rule.store_scope;
                        for (index, side) in tx.sides.iter_mut().enumerate() {
                            if !scope.map_or(index == dir, |s| s.directions[index]) { continue }
                            if scope.is_some_and(|s| s.flow) && !self.flow_sids[index].contains(&rule.sid) {
                                self.flow_sids[index].push(rule.sid);
                            }
                            if !side.file_sids.contains(&rule.sid) { side.file_sids.push(rule.sid); }
                        }
                    }
                    tx.log_disabled |= rule.disables_tx_log();
                    rule.capture_headers(flow, &tx.sides[dir]);
                    for bit in &rule.tx_set {
                        if tx.bits.insert(bit.clone()) { tx.new_bits[1 - dir] = true; }
                    }
                    rule.vars.apply(&mut flow.vars);
                    matches.push((rank, std::cmp::Reverse(tx.id), dir));
                }
            }
        }
        // A single packet can advance several streams. Preserve parser
        // order for captures and flowbits, then apply thresholds in
        // signature order, newest transaction first, before the queue cap.
        matches.sort_unstable();
        for (rank, std::cmp::Reverse(id), dir) in matches {
            if flow.transaction_passed(rank) { continue }
            let rule = &rules.rules[rank];
            let decision = rule.transaction_decision(flow, dir != 0, counts, Some(id));
            if decision == crate::threshold::Decision::Skip ||
                    !rule.application_action(Some(id), flow, counts, decision) || rule.noalert { continue }
            flow.alerted = true;
            queue((rank, std::cmp::Reverse(id), dir, Source::Transaction), counts);
        }
        let finished = delivery.is_none_or(|d| d.frame_end);
        let frame_dir = delivery.filter(|d| d.frames_ready).map(|d| d.dir).or(eof_dir);
        if let Some(dir) = frame_dir.filter(|&d| !self.parser_error && !self.decoders[d].pending.is_empty()) {
            let empty = Transaction::default();
            let pending = &self.decoders[dir].pending;
            let mut order: Vec<_> = (0..pending.len()).collect();
            order.sort_by_key(|&i| std::cmp::Reverse(pending[i].tx));
            let mut batch = crate::rules::FrameBatch::new(flow, dir == 1);
            for (rank, rule) in rules.h2_frames() {
                let Some(section) = rule.h2_section(self.doh2) else { continue };
                if flow.transaction_passed(rank) || !rule.http_candidate(rules.rules, flow.ports[1], dir == 1, 2) { continue }
                for &index in &order {
                    if flow.transaction_passed(rank) { break }
                    let frame = &pending[index];
                    if !frame.ready(section, self.inline, finished) { continue }
                    let tx = frame.tx.and_then(|n| self.transactions.get(&n)).unwrap_or(&empty);
                    let (bytes, offset) = frame.inspection(section);
                    if bytes.is_empty() { continue }
                    if rule.frame.is_some() && rule.header.doh2 == self.doh2 {
                        if !batch.allows(rule, frame.ids[section as usize], bytes) { continue }
                        if !rule.matches_h2_frame(frame) || !rule.matches_h2(flow, tx, dir, self.doh2) { continue }
                    } else if !rule.matches_frame_window(flow, dir == 1, bytes, offset) {
                        continue
                    }
                    let id = frame.tx.map(|n| n + 1);
                    let index_id = frame.ids[section as usize] as usize;
                    if !rule.apply_indexed(flow, dir == 1, counts, id, Some(index_id)) { continue }
                    flow.alerted = true;
                    queue((rank, std::cmp::Reverse(id.unwrap_or(0)), dir, Source::Section(index)), counts);
                }
            }
        }
        let protocol = if self.doh2 { "doh2" } else { "http2" };
        let preview = frame_dir.and_then(|dir| {
            if std::mem::take(&mut self.decoders[dir].frame_update) || finished {
                let selected = if self.parser_error { Selection::default() } else { rules };
                crate::frames::inspect_stream(flow, dir, protocol, finished, selected.h2_frames())
            } else {
                if let Some(stream) = &mut flow.streams[dir] {
                    stream.slide_frame(flow.progress[1 - dir].last_ack());
                }
                None
            }
        });
        if let (Some(view), Some(dir)) = (&preview, frame_dir) {
            for &rank in &view.matches {
                if rules.rules[rank].apply_application(flow, dir == 1, counts, None) {
                    flow.alerted = true;
                    queue((rank, std::cmp::Reverse(0), dir, Source::Stream), counts);
                }
            }
        }
        if delivery.is_some() { flow.app_alerts.overflow += overflow; }
        for (rank, std::cmp::Reverse(id), dir, source) in alerts {
            if delivery.is_some() {
                // Transfer the charge from the local transaction queue
                // to the packet shared with other inspection passes.
                counts.alerts -= 1;
                if !flow.record_alert(rank, dir != 0, counts) { continue }
            }
            // The one-based ID published by the frame API is also the
            // zero-based index passed to the EVE enrichment lookup.
            let rule = &rules.rules[rank];
            let frame = match source {
                Source::Transaction => None,
                Source::Section(n) => Some(self.decoders[dir].pending[n].view(rule.h2_section(self.doh2).unwrap())),
                Source::Stream => {
                    let mut frame = preview.as_ref().unwrap().frame();
                    // An HTTP/2 stream opened before a DoH2 handoff
                    // has no end update if the new parser did not
                    // register stream frames.
                    frame.complete &= self.stream_enabled();
                    Some(frame)
                }
            };
            if let Some(frame) = frame.filter(|f| f.tx.is_none() || !self.transactions.contains_key(&id)) {
                output.application_frame(crate::frames::Event { flow, protocol, number, reverse: dir == 1,
                    frame, rule: Some(rule) })?;
                continue
            }
            let tx = &self.transactions[&id];
            output.http2(Event { flow, tx, number, doh2: self.doh2, frame, file: None, stored: None, whole: None,
                alert: Some((rule, dir != 0)) })?;
        }
        if let Some(dir) = frame_dir {
            if let Some(view) = preview.filter(|view| view.log) {
                output.application_frame(crate::frames::Event { flow, protocol, number, reverse: dir == 1,
                    frame: view.frame(), rule: None })?;
            }
            if self.frames.log {
                crate::frames::log_stream(flow, dir, protocol, number, finished, output)?;
            }
            let decoder = &mut self.decoders[dir];
            for stored in &mut decoder.pending {
                if !self.frames.log && stored.partial.is_none() { continue }
                for section in SECTIONS {
                    let i = section as usize;
                    let frame = stored.view(section);
                    let size = frame.bytes.len();
                    let complete = frame.complete;
                    let log = self.frames.log && stored.partial.as_ref().is_none_or(|f|
                        !f.logged[i] && (finished || complete || size >= crate::stream::frame::WINDOW as usize));
                    if log {
                        output.application_frame(crate::frames::Event { flow, protocol, number,
                            reverse: dir == 1, frame, rule: None })?;
                    }
                    let inspected = stored.ready(section, self.inline, finished);
                    if let Some(partial) = &mut stored.partial {
                        partial.logged[i] |= log;
                        if inspected {
                            partial.inspected[i] = if self.inline && !complete {
                                size.saturating_sub(crate::stream::frame::WINDOW as usize)
                            } else { size };
                        }
                    }
                }
            }
            decoder.pending.retain(|f| !finished && f.partial.as_ref().is_some_and(|p| p.received < p.declared));
            decoder.buffered = decoder.pending.iter().map(|f| f.bytes.len()).sum();
        }
        if self.parser_error {
            // Disabling the app layer leaves the current packet's frame
            // logger active. No peer delivery or timeout follows it.
            for decoder in &mut self.decoders {
                decoder.pending.clear();
                decoder.buffered = 0;
            }
            for stream in flow.streams.iter_mut().flatten() { stream.take_frame(); }
        }
        if eof_dir == Some(1) { return Ok(()) }
        let mut gap = false;
        for tx in self.transactions.values_mut() {
            // A later stream may have advanced the transaction log cursor
            // past a disabled stream. Even if its body was still open,
            // the file loggers no longer visit it on a future delivery.
            let app = if self.doh2 { crate::app_proto::App::Doh2 } else { crate::app_proto::App::Http2 };
            tx.log_disabled |= !flow.log_tx(app, tx.id as u64);
            if tx.log_disabled && tx.id < self.log_cursor { continue }
            // Transaction logging observes completion immediately. File
            // logging runs when that direction is inspected, or at EOF.
            for dir in 0..2 {
                let side = &tx.sides[dir];
                if !tx.pending_file(dir) || eof_dir.is_some_and(|d| dir != d) ||
                        flow.passive_drop && delivery.is_some_and(|d| !d.frames_ready && !self.final_ack) { continue }
                // The stream can reach its reassembly depth before an
                // END_STREAM frame. Publish the truncated file on this
                // packet without advancing the HTTP/2 transaction.
                if self.parser_error || flow.passive_drop && self.final_ack || delivery.is_none_or(|v| v.dir == dir && (side.progress >= 3 ||
                        flow.streams[dir].as_ref().is_some_and(|stream| stream.at_depth()))) {
                    let save = output.storing() && (output.forced() || !side.file_sids.is_empty() ||
                        !self.flow_sids[dir].is_empty());
                    let store = save && side.body.len() == side.length;
                    if save && !store {
                        counts.store_errors += 1;
                        eprintln!("Error: file-store: HTTP/2 file exceeds reassembly budget");
                    }
                    let mut stored = None;
                    if store && !side.single_data {
                        stored = crate::ranges::Stored::write(output, counts, &side.body);
                    }
                    let whole = side.assembled.as_ref().map(|file| file.publish(output, counts, save));
                    if store && side.single_data {
                        stored = crate::ranges::Stored::write(output, counts, &side.body);
                    }
                    output.http2(Event { flow, tx, number, doh2: self.doh2, frame: None, file: Some(dir),
                        stored, whole: whole.as_ref(), alert: None })?;
                    tx.file_logged_at[dir] = Some(number.unwrap_or(0));
                }
            }
            // A later control frame can update the parser while the peer
            // still needs inspection. The logger has already moved on.
            if eof_dir.is_some() || tx.id < self.log_cursor { continue }
            // Transaction anomalies follow the files. A settings error
            // from the upgrade belongs to the first HTTP/2 delivery,
            // which can also identify DNS over HTTP/2.
            for dir in [tx.origin, 1 - tx.origin] {
                let events = &mut tx.sides[dir].events;
                while let Some(&name) = events.names.get(events.reported) {
                    if !self.prefaced && number.is_some() &&
                            (name == "invalid_http1_settings" || !self.server_probe && !self.inline) { break }
                    let proto = if self.doh2 { "doh2" } else { "http2" };
                    output.anomaly(flow, number, delivery.map_or(dir != 0, |v| v.dir != 0), proto, name, tx.id)?;
                    events.reported += 1;
                }
            }
            // Passive inspection can identify a peer's SETTINGS before
            // the client preface only on a configured responder port.
            // A forced DoH2 change identifies both directions even
            // when no response bytes made it to reassembly.
            let ready = self.stream_gap || self.final_ack && (self.doh2 || self.seen == [true; 2]) ||
                tx.complete() || self.doh2 && tx.sides.iter().all(|s| s.progress >= 2);
            let connection = tx.stream == 0 && (self.server_probe || counts.ips && self.seen[1]);
            // A file can be waiting for the next inspection packet even
            // when the HTTP record has been written. In that case, and
            // while a previous stream is incomplete, subsequent updates
            // are still visible to the anomaly logger.
            // The parser resets both update flags on a new frame. Once
            // both directions have visited the update, an unfinished
            // stream holds the cursor even with a disabled logger.
            let idle = tx.log_seen == [true; 2];
            if let Some(d) = delivery { tx.log_seen[d.dir] = true; }
            if !ready && idle && delivery.is_some() { gap = true; }
            if tx.logged {
                if !tx.log_disabled && self.file_logging && (tx.pending_file(0) || tx.pending_file(1)) { gap = true; }
                continue
            }
            if tx.log_disabled {
                tx.logged = true;
                continue
            }
            if (self.prefaced && ready) || connection || delivery.is_none() {
                output.http2(Event { flow, tx, number, doh2: self.doh2, frame: None,
                    file: None, stored: None, whole: None, alert: None })?;
                tx.logged = true;
                gap |= self.file_logging && (tx.pending_file(0) || tx.pending_file(1));
                if !gap && self.tx_logging && (!self.doh2 || tx.stream == 0) {
                    self.log_cursor = tx.id + 1;
                }
            } else { gap = true; }
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn packet(flow: &mut Flow, packet: &Packet, reverse: bool, replay: &Replay,
              rules: Selection<'_>, groups: Selection<'_>, counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
    if replay.detect_only.identify(flow, crate::app_proto::App::Http2, counts) { return Ok(()) }
    if flow.http2.is_none() {
        // CONNECT has already consumed the HTTP/1 stream frames.
        // Start both tunnel frames at the current reassembly offsets.
        if flow.connect_http.is_some() {
            for stream in flow.streams.iter_mut().flatten() {
                stream.observe_from_here("http2", replay, rules.rules);
            }
        }
        rules.http_magic(flow, 2);
        flow.file_hashes = rules.http_hashes();
    }
    let mut state = flow.http2.take().or_else(|| flow.connect_http.as_mut()?.connect_h2.take()).unwrap_or_default();
    state.tx_logging = output.transaction_logs().http2;
    state.file_logging = output.file_logging() || output.storing();
    state.disable_doh2 = !replay.doh2;
    // FIN cannot release records beyond the last retained segment.
    // Leave incomplete transactions to the worker drain in that case.
    state.final_ack = !replay.inline && flow.state() == "closed" && packet.header[13] & 0x11 == 0x10 &&
        !flow.progress.iter().any(|side| side.missing_tail());
    state.server_probe = replay.probes.http2.accepts(flow);
    state.limits = replay.h2_limits;
    state.frames = FrameConfig::new(replay.log_frames, rules);
    state.inline = replay.inline;
    if output.storing() && state.file_budget.is_none() { state.file_budget = Some(replay.budget.clone()); }
    state.limits.sha1 |= flow.file_hashes.sha1;
    state.limits.sha256 |= flow.file_hashes.sha256 || output.storing();
    state.alert_limit = Some(replay.alert_limit);
    for decoder in &mut state.decoders { decoder.table.limit = state.limits.table; }
    // A direction without a matching signature group cannot hold a
    // completed stream open for inspection. A pass suppresses further
    // matching, but keeps the groups selected before that verdict.
    // The pass can precede protocol detection, e.g. on the preface.
    if state.count == 0 || flow.action != Some(crate::rules::Action::Pass) {
        state.inspect_direction = [false, true].map(|reverse| replay.detection_enabled &&
            (flow.passive_drop || groups.tcp_group(flow.ports[1], reverse)));
    }
    let rules = if state.passive_drop { Selection::default() } else { rules };
    let dir = usize::from(reverse);
    state.transactions.retain(|_, tx| {
        // With detection disabled a completed stream can retire on the
        // ACK that delivered the final response. A later WINDOW_UPDATE
        // on that ID starts a fresh transaction.
        if !tx.logged || !tx.complete() || tx.sides.iter().enumerate().any(|(i, s)|
                (state.inspect_direction[i] && (!s.frames.is_empty() || !s.events.is_empty() ||
                    (state.parser_error && tx.stream != 0)) && !tx.inspected[i]) ||
                ((state.file_logging || state.inspect_direction[i]) && tx.pending_file(i))) ||
            replay.firewall && tx.policy_pending() { return true }
        state.streams.remove(&tx.stream);
        false
    });
    // Cleanup raises both inspection floors past retired streams.
    // A completed later stream can retire first without moving those
    // floors past a still pending transaction.
    if state.policy_active {
        let first = state.transactions.keys().next().copied().unwrap_or(state.count);
        for id in &mut state.policy_cursor { *id = (*id).max(first); }
    }
    let protocol = if state.doh2 { "doh2" } else { "http2" };
    if !state.decoders[dir].stopped {
        let share = flow.borrow_inline(replay, dir);
        let stream = flow.streams[dir].get_or_insert_with(|| Box::new(replay.budget.stream()));
        stream.observe(protocol, replay, rules.rules);
        stream.accept_delivery(flow.raw.as_deref(), dir, packet, share);
    }
    // On non-standard ports an earlier server SETTINGS can be
    // pending until the client preface selects the HTTP/2 parser.
    if replay.inline && dir == 0 && state.seen == [false; 2] && !flow.tunnel {
        if let Some(peer) = &mut flow.streams[1] {
            peer.observe(protocol, replay, rules.rules);
            let base = peer.consumed;
            peer.feed_record(flow.raw.as_deref(), 1, None, |data| state.parse(1, data, base, counts));
        }
    }
    let prefaced = state.prefaced;
    let inspect = if replay.inline { dir } else { 1 - dir };
    let mut delivered = false;
    if !state.decoders[inspect].stopped && (replay.inline || packet.header[13] & 16 != 0) {
        let ack = (!replay.inline).then(|| u32::from_be_bytes(packet.header[8..12].try_into().unwrap()));
        if let Some(stream) = &mut flow.streams[inspect] {
            // A peer ACK can arrive before the first delivery. The parser
            // selects the stream frame using the protocol at delivery.
            if state.decoders[inspect].next_frame.is_none() && !state.frames.stream[usize::from(state.doh2)] {
                stream.take_frame();
            } else {
                stream.observe(protocol, replay, rules.rules);
            }
            // A request can force DNS before the first server delivery.
            // This bypasses protocol detection on the peer, preserving
            // its prefix. Passive delivery runs on the other side's ACK.
            if state.doh2 && !state.seen[inspect] {
                stream.keep_frame_prefix();
                if let Some(history) = &mut flow.payloads { history.keep_prefix(inspect); }
            }
            // An acknowledged hole invalidates framing and both
            // compression tables. End all streams on this packet,
            // leaving unfinished files marked as truncated.
            let last_ack = flow.progress[1 - inspect].last_ack();
            if stream.delivery_gap(flow.raw.as_deref(), inspect, ack, last_ack) {
                flow.gap[inspect] = true;
                counts.h2_gaps[usize::from(state.doh2)] += 1;
                state.stream_gap = true;
                state.parser_error = true;
                for decoder in &mut state.decoders { decoder.stopped = true; }
            } else {
                let base = stream.consumed;
                stream.feed_record(flow.raw.as_deref(), inspect, ack,
                    |data| state.parse(inspect, data, base, counts));
                delivered = stream.consumed > base;
                if std::mem::take(&mut state.decoders[inspect].raw_ready) && (!replay.inline ||
                        flow.raw.as_ref().is_none_or(|raw| !raw.raw_group(inspect))) {
                    flow.trigger_raw(inspect);
                }
            }
        }
    }
    // A passive ACK can force DoH2 while a SETTINGS transaction
    // still awaits request inspection. A newly registered DoH2
    // logger can see that transaction on the switching packet. If
    // the logger disappeared, the file logger can no longer advance
    // past the old transaction mask.
    if protocol == "http2" && state.doh2 && !state.inline && state.inspect_direction[0] {
        let doh2 = output.transaction_logs().doh2;
        for tx in state.transactions.values_mut().filter(|tx|
                tx.stream == 0 && tx.origin == 0 && tx.logged && !tx.inspected[0]) {
            if doh2 && !state.tx_logging { tx.logged = false; }
            state.protocol_log_pending = state.file_logging && state.tx_logging && !doh2;
        }
    }
    // A preface consumed by the HTTP/1 handoff selects HTTP/2 on
    // the next packet. Until then the old protocol owns the flush.
    if state.prefaced { state.upgrade_pending = false; }
    // Inspect completed response files on the next to-client delivery.
    // Keep the wire range and the complete object as distinct buffers.
    if reverse { state.assemble(flow, &replay.ranges); }
    // In passive mode an ACK can release peer data. Inline, a bare ACK
    // cannot begin inspection of a new transaction side.
    let can_start = !replay.inline || !packet.payload.is_empty();
    // An ACK identifying the peer's preface must first deliver the
    // newly identified direction. Hold earlier server SETTINGS until
    // its next inspection packet.
    let frame_end = state.final_ack || flow.state() == "closed" && packet.header[13] & 4 != 0;
    // The first server ACK after a tunneled preface can release
    // SETTINGS that were buffered before the protocol switch.
    let mut frames_ready = frame_end || (can_start || delivered && flow.tunnel) &&
        (dir == 0 || prefaced || !state.prefaced);
    if flow.passive_drop && !replay.inline {
        frames_ready &= std::mem::replace(&mut state.next_update[dir], delivered) || state.final_ack;
    }
    if !can_start && state.frames.stream.contains(&true) {
        if let Some(stream) = &mut flow.streams[dir] {
            stream.slide_frame(flow.progress[1 - dir].last_ack());
        }
    }
    let end_ack = flow.state() == "closed" && packet.header[13] & 0x11 == 0x10;
    state.pending = Some(Delivery { packet: counts.packets, dir, can_start, frames_ready, frame_end, end_ack });
    flow.http2 = Some(state);
    if !replay.firewall { after_firewall(flow, rules, counts, output)?; }
    Ok(())
}

// Firewall hooks need the parsed frames and range buffers before detection
// drains them. A terminal verdict still logs the transaction and its files.
pub(crate) fn after_firewall(flow: &mut Flow, rules: Selection<'_>, counts: &mut Stats,
                             output: &mut impl Sink) -> io::Result<()> {
    let Some(mut state) = flow.http2.take() else { return Ok(()) };
    if let Some(delivery) = state.pending.take() {
        state.inspect(flow, Some(delivery), None, rules, counts, output)?;
        // The assembled range belongs to file output, which may be
        // deferred to a later application update or final ACK.
        if delivery.dir == 1 || state.final_ack {
            for tx in state.transactions.values_mut() {
                if !tx.pending_file(1) { tx.sides[1].assembled = None; }
            }
        }
    }
    flow.http2 = Some(state);
    Ok(())
}

// Deliver the peer's last bytes before the synthetic packet is
// inspected. Rule and file logging remain in the ordinary EOF pass.
fn drain_side(state: &mut State, flow: &mut Flow, dir: usize,
              counts: &mut Stats, ranges: &crate::ranges::Shared) {
    if state.flushed[dir] { return }
    if !state.decoders[dir].stopped {
        if let Some(stream) = &mut flow.streams[dir] {
            let base = stream.consumed;
            stream.feed_record(flow.raw.as_deref(), dir, None,
                |data| state.parse(dir, data, base, counts));
            state.flushed[dir] = stream.consumed > base;
        }
    }
    if dir == 1 { state.assemble(flow, ranges); }
    flow.transactions = state.count as u64;
}

pub(crate) fn drain(flow: &mut Flow, dir: usize,
                    counts: &mut Stats, ranges: &crate::ranges::Shared) {
    if let Some(mut state) = flow.http2.take() {
        drain_side(&mut state, flow, dir, counts, ranges);
        flow.http2 = Some(state);
    }
}

pub(crate) fn finish(flow: &mut Flow, rules: Selection<'_>, counts: &mut Stats, output: &mut impl Sink,
                     ranges: &crate::ranges::Shared) -> io::Result<()> {
    // An inline flow drop stops the streams. Buffered requests have
    // no further delivery, including synthetic stream-end packets.
    if counts.ips && flow.action == Some(crate::rules::Action::Drop) { return Ok(()) }
    if let Some(mut state) = flow.http2.take() {
        let rules = if state.passive_drop { Selection::default() } else { rules };
        for dir in 0..2 {
            drain_side(&mut state, flow, dir, counts, ranges);
            // A request match sees only the headers and progress known
            // before the response tail is released. The final pass below
            // also handles rules which require both sides to be available.
            // The request file logger sees the response headers known
            // before the last unacknowledged server bytes are parsed.
            if !rules.rules.is_empty() || state.frames.log || dir == 0 && state.file_logging {
                state.inspect(flow, None, Some(dir), rules, counts, output)?;
                if dir == 0 { output.complete_packet()?; }
            }
        }
        // A one-sided flow is accounted when the undecided peer reaches EOF.
        if !state.doh2 && !state.parser_error && state.seen[0] != state.seen[1] &&
                flow.action != Some(crate::rules::Action::Drop) {
            counts.h2_flows += 1;
        }
        state.inspect(flow, None, None, rules, counts, output)?;
        flow.http2 = Some(state);
    }
    Ok(())
}

use anyhow::{bail, Context, Result};

pub(crate) enum Test {
    Priority(DetectUintArrayData<u8>),
    Window(DetectUintArrayData<u32>),
    Frame(DetectUintArrayData<u8>),
    Error(DetectUintArrayData<u32>),
    SizeUpdate(DetectUintData<u64>),
    Setting(parser::DetectHTTP2settingsSigCtx),
    Event(&'static str),
}

impl Test {
    pub fn parse(keyword: &str, arg: &str) -> Result<Self> {
        Ok(match keyword {
            "http2.priority" => Self::Priority(detect_parse_array_uint(arg).context("invalid HTTP/2 priority")?),
            "http2.window" => Self::Window(detect_parse_array_uint(arg).context("invalid HTTP/2 window test")?),
            "http2.errorcode" => {
                // The older spelling is accepted for the standalone equality test.
                let arg = if arg.eq_ignore_ascii_case("HTTP_1_1_REQUIRED") { "HTTP11_REQUIRED" } else { arg };
                Self::Error(detect_parse_array_uint_enum::<u32, parser::HTTP2ErrorCode>(arg)
                    .context("invalid HTTP/2 error test")?)
            }
            "http2.frametype" => Self::Frame(detect_parse_array_uint_enum::<u8, HTTP2FrameType>(arg)
                .context("invalid HTTP/2 frame test")?),
            "http2.size_update" => Self::SizeUpdate(detect_parse_uint(arg).ok()
                .context("invalid HTTP/2 size update")?.1),
            "http2.settings" => Self::Setting(parser::http2_parse_settingsctx(arg).ok()
                .context("invalid HTTP/2 settings test")?.1),
            "app-layer-event" => Self::Event(EVENTS.iter().copied().find(|name|
                arg.strip_prefix("http2.") == Some(*name)).context("unknown HTTP/2 event")?),
            _ => bail!("unsupported HTTP/2 condition {keyword}"),
        })
    }

    pub fn needs_complete(&self) -> bool {
        matches!(self, Self::Priority(_) | Self::Window(_) | Self::Error(..) | Self::Frame(..))
    }

    pub fn inspect(&self, side: &Side, complete: bool) -> bool {
        // Match the registration in detect-http2.c. The numeric size-update
        // callback is on the multi-instance header-name list. Its content
        // inspector never invokes transaction callbacks in the release build.
        !matches!(self, Self::SizeUpdate(_)) && (complete || !self.needs_complete()) &&
            self.matches(side, complete)
    }

    fn matches(&self, side: &Side, complete: bool) -> bool {
        match self {
            Self::Priority(c) => detect_uint_match_at_index(&side.frames, c, |f| f.priority, complete) == 1,
            Self::Window(c) => detect_uint_match_at_index(&side.frames, c, |f| f.window, complete) == 1,
            Self::Frame(c) => detect_uint_match_at_index(&side.frames, c, |f| Some(f.kind), complete) == 1,
            Self::Error(c) => detect_uint_match_at_index(&side.frames, c, |f| f.error, complete) == 1,
            Self::SizeUpdate(c) => side.headers.iter().any(|block|
                matches!(block, Block::SizeUpdate(size) if detect_match_uint(c, *size))),
            Self::Setting(c) => side.settings.iter().any(|s|
                s.id == c.id && c.value.as_ref().is_none_or(|cmp| detect_match_uint(cmp, s.value))),
            Self::Event(name) => side.events.contains(name),
        }
    }
}

impl Side {
    pub fn absent(&self, field: crate::http::Buffer, dir: usize, stream: u32) -> bool {
        use crate::http::Buffer::*;
        if stream == 0 || field.direction().is_some_and(|reverse| reverse != (dir == 1)) { return false }
        // Wait for the parser to finish the relevant portion before
        // deciding that a field is missing.
        let done = match field {
            RequestBody | Upload | ResponseBody => self.progress >= 3,
            // Header buffers are still mutable at HEADERS. Missing
            // values become conclusive when the parser passes that stage.
            _ => self.progress >= 2,
        };
        done && !self.matches(field, dir, stream, |_| true)
    }

    pub fn matches(&self, field: crate::http::Buffer, dir: usize, stream: u32, mut test: impl FnMut(&[u8]) -> bool) -> bool {
        use crate::http::Buffer::*;
        if field.direction().is_some_and(|reverse| reverse != (dir == 1)) { return false }
        if matches!(field, Upload | RequestBody | ResponseBody) && !self.body_ready() {
            return false;
        }
        match field {
            // HTTP/2 has a fixed protocol string and no reason phrase.
            // Both buffers exist from stream start, before the response
            // HEADERS arrive, but never on connection-level transactions.
            Protocol => return stream != 0 && test(b"HTTP/2"),
            StatusMessage => return stream != 0 && dir == 1 && test(b""),
            Line if dir == 0 => {
                if stream == 0 || self.progress < 2 { return false }
                let method = self.field(b":method").unwrap_or_default();
                let path = self.field(b":path").unwrap_or_default();
                return test(&[method, b" ", path, b" HTTP/2\r\n"].concat());
            }
            ResponseLine if dir == 1 => {
                if stream == 0 || self.progress < 2 { return false }
                let status = self.field(b":status").unwrap_or_default();
                return test(&[b"HTTP/2 ".as_slice(), status, b"\r\n"].concat());
            }
            Names | Headers | RawHeaders => {
                let names = field == Names;
                let mut data = if names { b"\r\n".to_vec() } else { Vec::new() };
                let mut repeated = repeated::HTTP2RepeatedHeaders::default();
                let cookie = if dir == 0 { b"cookie".as_slice() } else { b"set-cookie" };
                for block in &self.headers {
                    if field == Headers && block.name().eq_ignore_ascii_case(cookie) { continue }
                    if repeated.add(block) { continue }
                    data.extend_from_slice(block.name());
                    if !names {
                        data.extend_from_slice(b": ");
                        data.extend_from_slice(if field == Headers {
                            detect::http2_header_trimspaces(block.value())
                        } else {
                            block.value()
                        });
                    }
                    data.extend_from_slice(b"\r\n");
                }
                if data.is_empty() || (names && data.len() == 2) { return false }
                if names { data.extend_from_slice(b"\r\n"); }
                return test(&data);
            }
            Upload | RequestBody if dir == 0 => return !self.body.is_empty() && test(&self.body),
            ResponseBody if dir == 1 => return !self.body.is_empty() && test(&self.body),
            Host | HostRaw => {
                let host = detect::http2_join_header(&self.headers, b":authority")
                    .or_else(|| detect::http2_join_header(&self.headers, b"host"));
                let Some(host) = host else { return false };
                let value = if field == HostRaw { host } else { detect::http2_normalize_host(host) };
                return test(value.as_ref());
            }
            _ => {}
        }
        let name: Option<&[u8]> = match field {
            Field(name) => Some(name),
            UserAgent => Some(b"user-agent".as_slice()),
            Cookie if dir == 0 => Some(b"cookie"),
            Cookie => Some(b"set-cookie"),
            Server => Some(b"server"),
            Location if dir == 1 => Some(b"location"),
            Referer => Some(b"referer"),
            ContentType => Some(b"content-type"),
            Connection => Some(b"connection"),
            _ => None,
        };
        if let Some(name) = name {
            return detect::http2_join_header(&self.headers, name).is_some_and(|v| test(v.as_ref()))
        }
        self.headers.iter().any(|b| {
            let (key, val) = (b.name(), b.value());
            match field {
                HeaderName => test(key),
                RequestHeader if dir != 0 => false,
                ResponseHeader if dir != 1 => false,
                RequestHeader | ResponseHeader => test(&[key, b": ", val].concat()),
                Method if key == b":method" => test(val),
                Uri | RawUri if key == b":path" => test(val),
                Status if key == b":status" => test(val),
                _ => false,
            }
        })
    }
}

impl Transaction {
    pub fn metadata(&self) -> serde_json::Value {
        use serde_json::json;
        let mut http = json!({"version": "2", "http2": {"stream_id": self.stream}});
        for (key, side) in ["request", "response"].into_iter().zip(&self.sides) {
            if side.has_headers() {
                http[format!("{key}_headers")] = json!(side.headers.iter().map(|h| match h {
                    Block::SizeUpdate(size) => json!({"table_size_update": size}),
                    Block::Value(_) => json!({"name": String::from_utf8_lossy(h.name()), "value": String::from_utf8_lossy(h.value())}),
                    Block::Error(status) => json!({"error": status.to_string()}),
                }).collect::<Vec<_>>());
            }
            if !side.settings.is_empty() {
                http["http2"][key]["settings"] = json!(side.settings.iter().map(|s|
                    json!({"settings_id": format!("SETTINGS{:?}", s.id).to_uppercase(), "settings_value": s.value})
                ).collect::<Vec<_>>());
            }
            if let Some(code) = side.error {
                http["http2"][key]["error_code"] = match parser::HTTP2ErrorCode::from_u(code) {
                    Some(error) => json!(error.to_str()),
                    None => json!(format!("unknown-{code}")),
                };
            }
            if let Some(weight) = side.priority { http["http2"][key]["priority"] = json!(weight); }
            if let Some(field) = side.multiple { http["http2"][key]["has_multiple"] = json!(field); }
        }
        // The common log fields follow header order across request and response.
        for side in &self.sides {
            let mut authority = false;
            for block in &side.headers {
                let value = String::from_utf8_lossy(block.value());
                let key = match block.name().to_ascii_lowercase().as_slice() {
                    b":authority" => { authority = true; "hostname" }
                    b"host" if !authority => "hostname",
                    b":method" => "http_method",
                    b":path" => "url",
                    b"user-agent" => "http_user_agent",
                    b":status" => {
                        if let Ok(code) = value.parse::<u64>() { http["status"] = json!(code); }
                        continue;
                    }
                    b"content-length" => {
                        if let Ok(size) = value.parse::<u64>() { http["length"] = json!(size); }
                        continue;
                    }
                    _ => continue,
                };
                http[key] = json!(value);
            }
        }
        http
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_alerts_see_a_file_until_the_logging_packet_ends() {
        let mut tx = Transaction::default();
        tx.sides[1].length = 123;
        assert!(tx.alert_file(1, Some(7)));
        assert!(tx.pending_file(1));
        tx.file_logged_at[1] = Some(7);
        assert!(!tx.pending_file(1));
        assert!(tx.alert_file(1, Some(7)));
        assert!(!tx.alert_file(0, Some(7)));
        assert!(!tx.alert_file(1, Some(8)));
        assert!(!tx.alert_file(1, None));
    }

    #[test]
    fn line_and_missing_fields_wait_for_data_progress() {
        use crate::http::Buffer::{Cookie, Line, ResponseLine};
        let mut side = Side { progress: 1, ..Default::default() };
        assert!(!side.absent(Cookie, 1, 3));
        assert!(!side.matches(ResponseLine, 1, 3, |_| true));
        side.progress = 2;
        assert!(side.absent(Cookie, 1, 3));
        assert!(!side.absent(Cookie, 1, 0));
        assert!(!side.absent(Line, 1, 3));
        assert!(side.matches(ResponseLine, 1, 3, |data| data == b"HTTP/2 \r\n"));
        assert!(side.matches(Line, 0, 3, |data| data == b"  HTTP/2\r\n"));
    }

    #[test]
    fn stream_constants_are_available_before_response_headers() {
        use crate::http::Buffer::{Protocol, StatusMessage};
        let side = Side::default();
        for dir in 0..=1 {
            assert!(side.matches(Protocol, dir, 1, |bytes| bytes == b"HTTP/2"));
            assert!(!side.matches(Protocol, dir, 0, |_| true));
            assert_eq!(side.matches(StatusMessage, dir, 1, |bytes| bytes.is_empty()), dir == 1);
            assert!(!side.matches(StatusMessage, dir, 0, |_| true));
        }
    }

    #[test]
    fn raw_normalized_and_joined_headers_are_distinct() {
        use crate::http::Buffer::*;
        use wire::{HTTP2HeaderValue::Dynamic, HTTP2NameValue};
        let mut side = Side { progress: 1, ..Default::default() };
        for (name, value) in [("accept", " text/plain"), ("cookie", "a=3"), ("accept", "text/html\t")] {
            side.headers.push(Block::Value(HTTP2NameValue {
                name: Dynamic(name.as_bytes().to_vec()), value: Dynamic(value.as_bytes().to_vec()),
            }));
        }
        assert!(side.matches(Headers, 0, 1, |s| s == b"accept: text/plain\r\naccept: text/html\r\n"));
        assert!(side.matches(RawHeaders, 0, 1, |s| s == b"accept:  text/plain\r\ncookie: a=3\r\naccept: text/html\t\r\n"));
        assert!(side.matches(Field(b"accept"), 0, 1, |s| s == b" text/plain, text/html\t"));
        assert!(side.matches(Cookie, 0, 1, |s| s == b"a=3"));
        assert!(!side.matches(Cookie, 1, 1, |_| true));
    }

    #[test]
    fn incomplete_header_blocks_have_empty_metadata_arrays() {
        let mut tx = Transaction::default();
        assert!(tx.metadata().get("request_headers").is_none());
        tx.sides[0].frames.push(FrameFields { kind: 1, ..Default::default() });
        let metadata = tx.metadata();
        assert_eq!(metadata["request_headers"], serde_json::json!([]));
        assert!(metadata.get("response_headers").is_none());
    }

    #[test]
    fn numeric_matches_respect_registered_progress() {
        let mut side = Side::default();
        side.frames.push(FrameFields { kind: 1, ..Default::default() });
        side.headers.push(Block::SizeUpdate(12288));
        let size = Test::parse("http2.size_update", ">4096").unwrap();
        assert!(size.matches(&side, true));
        assert!(!size.inspect(&side, true));
        assert!(!Test::parse("http2.size_update", "0").unwrap().matches(&side, true));
        let headers = Test::parse("http2.frametype", "HEADERS").unwrap();
        assert!(!headers.inspect(&side, false));
        assert!(headers.inspect(&side, true));
    }

    #[test]
    fn numeric_indexes_preserve_frame_positions_and_repeated_values() {
        let side = Side {
            frames: vec![
                FrameFields { kind: 1, priority: Some(7), ..Default::default() },
                FrameFields { kind: 0, ..Default::default() },
                FrameFields { kind: 2, priority: Some(9), ..Default::default() },
                FrameFields { kind: 3, error: Some(13), ..Default::default() },
            ],
            ..Default::default()
        };
        let inspect = |key, arg| Test::parse(key, arg).unwrap().inspect(&side, true);
        assert!(inspect("http2.priority", "9,2"));
        assert!(!inspect("http2.priority", "9,1"));
        assert!(inspect("http2.priority", "count 2"));
        assert!(inspect("http2.frametype", "RSTSTREAM,-1"));
        assert!(!inspect("http2.frametype", "DATA,any,2:4"));
        assert!(inspect("http2.frametype", "!HEADERS"));
        assert!(!inspect("http2.frametype", "!HEADERS,all"));
        assert!(inspect("http2.errorcode", "HTTP_1_1_REQUIRED"));
        assert!(inspect("http2.errorcode", "http11_required,3"));
        assert!(inspect("http2.errorcode", ">12"));
        assert!(!inspect("http2.errorcode", "protocol_error"));
        assert!(inspect("http2.window", "1,or_absent"));
    }

    #[test]
    fn preface_then_partial_frame() {
        let mut state = State { frames: FrameConfig::new(true, Selection::default()), ..Default::default() };
        let bytes = [0, 0, 4, 8, 0, 0, 0, 0, 0, 0, 0, 0, 42];
        assert_eq!(state.feed(0, &PREFACE[..10], 0), 0);
        assert_eq!(state.decoders[0].required, PREFACE.len());
        assert_eq!(state.feed(0, PREFACE, 0), PREFACE.len());
        assert_eq!(state.feed(0, &bytes[..8], 24), 0);
        assert_eq!(state.decoders[0].required, 9);
        assert_eq!(state.feed(0, &bytes[..11], 24), 0);
        assert_eq!(state.decoders[0].required, bytes.len());
        assert!(state.transactions.is_empty());
        assert_eq!(state.feed(0, &bytes, 24), 13);
        assert_eq!(state.decoders[0].required, 0);
        let side = &state.transactions[&0].sides[0];
        assert_eq!(side.frames.len(), 1);
        assert_eq!(side.frames[0].window, Some(42));
        assert!(Test::parse("http2.window", "42,0").unwrap().inspect(side, true));
        let frame = &state.decoders[0].pending[0];
        assert_eq!(frame.part(Section::Header), &bytes[..9]);
        assert_eq!(frame.part(Section::Data), &bytes[9..]);
        assert_eq!(frame.view(Section::Data).offset, 33);
        assert_eq!(frame.view(Section::Header).id, 2);
        assert_eq!(frame.view(Section::Pdu).tx, Some(1));
        assert_eq!(state.feed(0, &[0,0,0,4,1,0,0,0,0], 37), 9);
        let ack = &state.decoders[0].pending[1];
        assert_eq!(ack.view(Section::Header).id, 5);
        assert_eq!(ack.view(Section::Data).length, 0);
        assert_eq!(ack.view(Section::Pdu).tx, None);
        assert_eq!(state.transactions.len(), 1);
    }

    #[test]
    fn large_frame_preserves_positions_across_deliveries() {
        let mut state = State { frames: FrameConfig::new(true, Selection::default()), ..Default::default() };
        let mut data = vec![1, 0, 0, 0, 0, 0, 0, 0, 1];
        data.resize(9 + 256, b'a');
        assert_eq!(state.feed(1, &data[..260], 0), 0);
        assert_eq!(state.decoders[1].required, data.len());
        assert_eq!(state.feed(1, &data, 0), data.len());
        let frame = &state.decoders[1].pending[0];
        assert!(frame.view(Section::Header).complete);
        let body = frame.view(Section::Data);
        assert_eq!((body.offset, body.length, body.complete), (9, 65536, false));
        assert_eq!(body.bytes.len(), 256);
        assert!(frame.ready(Section::Data, true, false));
        assert!(!frame.ready(Section::Data, false, false));
        assert!(frame.ready(Section::Pdu, false, true));
        let mut tail = vec![b'b'; MAX_BLOCK - 256];
        tail.extend_from_slice(&[0,0,0,4,1,0,0,0,0]);
        assert_eq!(state.feed(1, &tail, data.len() as u64), tail.len());
        let pending = &state.decoders[1].pending;
        assert_eq!(pending.len(), 2);
        let pdu = pending[0].view(Section::Pdu);
        assert!(pdu.complete);
        assert_eq!(pdu.bytes.len(), MAX_BLOCK + 9);
        assert_eq!(&pdu.bytes[data.len() - 1..data.len() + 1], b"ab");
        let next = pending[1].view(Section::Header);
        assert_eq!((next.offset, next.id), (65545, 5));
    }

    #[test]
    fn rejected_stream_keeps_only_the_offending_wire_frame() {
        let mut state = State { frames: FrameConfig::new(true, Selection::default()), ..Default::default() };
        state.limits.streams = 0;
        let data = [0,0,4,8,0,0,0,0,1,0,0,0,42, 0,0,0,4,1,0,0,0,0];
        assert_eq!(state.feed(1, &data, 10), data.len());
        assert!(state.parser_error);
        assert!(state.transactions.is_empty());
        let pending = &state.decoders[1].pending;
        assert_eq!(pending.len(), 1);
        let pdu = pending[0].view(Section::Pdu);
        assert_eq!((pdu.offset, pdu.length, pdu.tx), (10, 13, None));
    }

    fn frame(state: &mut State, stream: u32, kind: u8, flags: u8, bytes: &[u8]) {
        let header = wire::HTTP2FrameHeader { stream_id: stream, ftype: kind, flags,
            reserved: 0, length: bytes.len() as u32 };
        state.frame(header, bytes, 0).unwrap();
    }

    #[test]
    fn frame_limit_preserves_data_and_repeated_events() {
        let mut state = State::default();
        state.limits.frames = 1;
        frame(&mut state, 1, 1, 4, b"\x83\x84");
        frame(&mut state, 1, 0, 0, b"first ");
        frame(&mut state, 1, 0, 1, b"last");
        let side = &state.transactions[&0].sides[0];
        assert_eq!(side.frames.len(), 1);
        assert_eq!(side.frames[0].kind, 1);
        assert_eq!(side.body, b"first last");
        assert!(side.file_closed());
        assert_eq!(side.events.names, ["too_many_frames", "too_many_frames"]);
        assert!(Test::parse("app-layer-event", "http2.too_many_frames").unwrap().inspect(side, false));
    }

    #[test]
    fn continuation_budget_counts_encoded_bytes_and_signals_exact_fill() {
        for (limit, fields, full) in [(0, 1, false), (1, 1, false), (2, 2, true),
                                      (3, 3, true), (4, 3, false)] {
            let mut state = State::default();
            state.limits.reassembly = limit;
            frame(&mut state, 1, 1, 1, b"\x82");
            frame(&mut state, 1, 9, 0, b"\x84");
            frame(&mut state, 1, 9, 4, b"\x86");
            let side = &state.transactions[&0].sides[0];
            assert_eq!(side.headers.len(), fields);
            assert_eq!(side.progress, 3);
            assert_eq!(side.events.names.len(), usize::from(full));
            assert_eq!(side.events.contains("reassembly_limit_reached"), full);
            assert!(state.decoders[0].fragment.is_none());
            frame(&mut state, 3, 1, 5, b"\x82\x84\x86");
            let next = &state.transactions[&1].sides[0];
            assert_eq!(next.headers.len(), 3);
            assert!(next.events.is_empty());
        }
    }

    #[test]
    fn table_errors_preserve_header_positions_and_event_multiplicity() {
        let mut state = State::default();
        state.limits.headers = 3;
        // Index 62 is absent from the empty dynamic table.
        frame(&mut state, 1, 1, 4, b"\xbe\x84\xbe\xbe");
        let tx = &state.transactions[&0];
        assert_eq!(tx.sides[0].events.names,
            ["invalid_header", "invalid_header", "invalid_header", "too_many_headers"]);
        let headers = tx.metadata()["request_headers"].clone();
        assert_eq!(headers.as_array().unwrap().len(), 3);
        assert_eq!(headers[0]["error"], "HTTP2HeaderDecodeNotIndexed");
        assert_eq!(headers[1]["name"], ":path");
        assert_eq!(headers[2], headers[0]);
    }

    #[test]
    fn each_continuation_uses_one_slot_even_without_end_headers() {
        let mut state = State::default();
        state.limits.frames = 2;
        frame(&mut state, 1, 1, 1, b"\x82");
        frame(&mut state, 1, 9, 0, b"\x84");
        frame(&mut state, 1, 9, 4, b"\x86");
        let side = &state.transactions[&0].sides[0];
        assert_eq!(side.frames.len(), 2);
        assert_eq!(side.frames[1].kind, 9);
        assert_eq!(side.progress, 3);
        assert!(side.headers.is_empty());
        assert_eq!(side.header_count, 3);
        assert_eq!(side.events.names, ["too_many_frames"]);
    }

    #[test]
    fn excess_frames_share_one_transaction_event_limit() {
        let mut state = State::default();
        state.limits.frames = 0;
        frame(&mut state, 1, 1, 4, b"\x83\x84");
        for _ in 0..300 {
            let field = wire::HTTP2FrameHeader { stream_id: 1, ftype: 8, flags: 0,
                reserved: 0, length: 4 };
            state.frame(field, b"\0\0\0\x01", 1).unwrap();
        }
        let tx = &state.transactions[&0];
        assert!(tx.sides.iter().all(|s| s.frames.is_empty()));
        assert_eq!(tx.sides[0].events.names.len(), 1);
        assert_eq!(tx.sides[1].events.names.len(), 254);
    }

    #[test]
    fn stream_limit_aborts_open_files_before_peer_inspection() {
        let mut state = State::default();
        state.limits.streams = 1;
        frame(&mut state, 1, 1, 4, b"\x83\x84");
        frame(&mut state, 1, 0, 0, b"first");
        frame(&mut state, 3, 1, 5, b"\x82\x84");
        let tx = state.transactions.get_mut(&0).unwrap();
        assert!(tx.complete());
        assert!(tx.sides[0].file_truncated);
        assert!(!tx.sides[0].file_closed());
        tx.file_logged_at[0] = Some(17);
        assert!(!tx.pending_file(0));
        assert!(tx.alert_file(0, None));
    }

    #[test]
    fn trailing_headers_finish_inspection_without_a_final_file_chunk() {
        let mut state = State::default();
        for stream in [1, 3] {
            frame(&mut state, stream, 1, 4, b"\x83\x84");
            frame(&mut state, stream, 0, 0, b"payload");
        }
        frame(&mut state, 1, 0, 1, b"");
        frame(&mut state, 3, 1, 5, b"\x00\x01x\x01y");
        for (id, tx) in &state.transactions {
            assert_eq!(tx.sides[0].body, b"payload");
            assert_eq!(tx.sides[0].progress, 3);
            assert_eq!(tx.pending_file(0), *id == 0);
        }
    }

    #[test]
    fn trailer_file_cleanup_depends_on_eof_and_inspection_direction() {
        let mut state = State { file_logging: true, ..Default::default() };
        frame(&mut state, 1, 1, 4, b"\x83\x84");
        frame(&mut state, 1, 0, 0, b"payload");
        frame(&mut state, 1, 1, 5, b"\x00\x01x\x01y");
        let mut flow = crate::legacy::tcp_flow(80);
        let pending = |s: &State, f: &Flow| [0, 1].map(|dir| s.pending_trailers(f, dir));
        assert_eq!(pending(&state, &flow), [true, true]);
        state.final_ack = true;
        flow.flags = [1, 1];
        assert_eq!(pending(&state, &flow), [false, false]);
        flow.flags[0] |= 4;
        assert_eq!(pending(&state, &flow), [true, true]);

        state.tx_logging = true;
        state.inspect_direction = [false, true];
        assert_eq!(pending(&state, &flow), [true, false]);
        state.inspect_direction = [true; 2];
        assert_eq!(pending(&state, &flow), [false, false]);
        state.final_ack = false;
        state.inline = true;
        assert_eq!(pending(&state, &flow), [false, true]);
    }

    #[test]
    fn doh_frame_registration_changes_within_a_delivery() {
        let rules = [
            Rule::parse("alert tcp any any -> any any (frame:doh2.hdr; bsize:>1; sid:1;)").unwrap(),
            Rule::parse("alert tcp any any -> any any (frame:doh2.stream; bsize:>1; sid:2;)").unwrap(),
        ];
        let frames = FrameConfig::new(false, Selection::from(&rules[..]));
        let mut state = State { frames, ..Default::default() };
        state.feed(0, PREFACE, 0);
        frame(&mut state, 1, 1, 4, b"\x83\x0f\x10\x17application/dns-message");
        let query = b"\0\x08\x01\0\0\x01\0\0\0\0\0\0\x03www\x07example\x03org\0\0\x01\0\x01";
        let mut bytes = vec![0, 0, query.len() as u8, 0, 1, 0, 0, 0, 1];
        bytes.extend_from_slice(query);
        let ack = [0, 0, 0, 4, 1, 0, 0, 0, 0];
        bytes.extend_from_slice(&ack);
        assert_eq!(state.feed(0, &bytes, 60), bytes.len());
        assert!(state.doh2);
        // Only the following SETTINGS ACK has a selected header. The
        // already open HTTP/2 direction does not gain a stream ID.
        assert_eq!(state.decoders[0].pending.len(), 1);
        assert_eq!(state.decoders[0].pending[0].ids, [1, 0, 0]);
        assert_eq!(state.feed(1, &ack, 0), ack.len());
        assert_eq!(state.decoders[1].pending[0].ids, [2, 0, 0]);
    }

    #[test]
    fn doh_message_is_bound_to_its_stream_and_end_flag() {
        // HEADERS with a literal content-type, followed by a split DNS query.
        let headers = b"\x83\x0f\x10\x17application/dns-message";
        let query = b"\0\x08\x01\0\0\x01\0\0\0\0\0\0\x03www\x07example\x03org\0\0\x01\0\x01";
        for disabled in [false, true] {
            let mut state = State { disable_doh2: disabled, ..Default::default() };
            frame(&mut state, 1, 1, 4, headers);
            frame(&mut state, 1, 0, 0, &query[..9]);
            frame(&mut state, 3, 1, 5, b"\x82\x84");
            assert!(!state.doh2);
            frame(&mut state, 1, 0, 1, &query[9..]);
            assert_eq!(state.doh2, !disabled);
            assert!(state.transactions[&1].dns().is_none());
            if !disabled {
                let dns = state.transactions[&0].dns().unwrap();
                assert_eq!(dns.header.tx_id, 8);
                assert_eq!(dns.queries[0].name.value, b"www.example.org");
            }
        }
    }

    #[test]
    fn max_streams_closes_outstanding_transactions() {
        let mut state = State::default();
        state.limits.streams = 2;
        for id in [1, 3, 5] { frame(&mut state, id, 1, 5, b"\x82\x84"); }
        assert_eq!(state.transactions.len(), 2);
        assert!(state.decoders.iter().all(|d| d.stopped));
        assert!(state.transactions.values().all(|tx| tx.complete() &&
            tx.sides[0].events.contains("too_many_streams")));
    }

    #[test]
    fn body_digests_cover_bytes_after_the_inspection_prefix() {
        let bytes = vec![b'a'; MAX_BLOCK + 5];
        let mut side = Side::default();
        let limits = Limits { sha1: true, sha256: true, ..Limits::default() };
        side.data(&bytes[..MAX_BLOCK], false, limits, None).unwrap();
        side.data(&bytes[MAX_BLOCK..], true, limits, None).unwrap();
        assert_eq!(side.body.len(), MAX_BLOCK);
        assert_eq!(side.length, bytes.len());
        assert_eq!(side.md5, Some(Md5::digest(&bytes).into()));
        assert_eq!(side.sha1, Some(sha1::Sha1::digest(&bytes).into()));
        assert_eq!(side.sha256, Some(sha2::Sha256::digest(&bytes).into()));
    }

    #[test]
    fn file_retention_is_bounded_across_streams_and_released() {
        let budget = crate::stream::Budget::new(0, MAX_BLOCK);
        let limits = Limits::default();
        let bytes = vec![b'r'; MAX_BLOCK];
        let mut first = Side::default();
        first.data(&bytes, false, limits, Some(&budget)).unwrap();
        first.data(b"body", true, limits, Some(&budget)).unwrap();
        assert_eq!(&first.body[MAX_BLOCK..], b"body");
        assert_eq!(budget.usage().0, MAX_BLOCK);
        let mut next = Side::default();
        next.data(&bytes, false, limits, Some(&budget)).unwrap();
        next.data(b"missed", false, limits, Some(&budget)).unwrap();
        drop(first);
        assert_eq!(budget.usage().0, 0);
        next.data(b"tail", true, limits, Some(&budget)).unwrap();
        assert_eq!(next.body.len(), MAX_BLOCK);
        assert_eq!(next.length, MAX_BLOCK + 10);
    }

    #[test]
    fn partial_compressed_data_uses_the_same_decoder() {
        use std::io::Write;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(b"example body").unwrap();
        let compressed = gz.finish().unwrap();
        let mut state = State::default();
        frame(&mut state, 1, 1, 4, b"\x83\x0f\x0b\x04gzip");
        frame(&mut state, 1, 0, 0, &compressed[..12]);
        frame(&mut state, 1, 0, 1, &compressed[12..]);
        let side = &state.transactions[&0].sides[0];
        assert_eq!(side.body, b"example body");
        assert!(side.events.is_empty());
    }

    #[test]
    fn distinct_continuation_events() {
        let mut state = State::default();
        state.feed(0, PREFACE, 0);
        state.feed(0, &[0,0,1,9,4,0,0,0,1,0x82], 24);
        let tx = &state.transactions[&0];
        assert!(tx.sides[0].events.contains("continuation_without_headers"));
        assert!(tx.sides[1].events.is_empty());
        assert!(Test::parse("app-layer-event", "http2.unknown").is_err());
    }
}
