#[cfg(test)]
mod legacy;
mod direction;
mod http2;
mod frame_options;
mod inference;
mod app_events;
mod engine_events;
pub(crate) use engine_events::PacketContext;
mod requires;
pub(crate) mod flow_options;
mod ip;
mod rpc;
mod pcre;
mod catalog;
mod tenants;
pub(crate) use tenants::RuntimeLoaders;
pub(crate) use catalog::Catalog;
pub(crate) mod dataset;
pub(crate) mod analysis;
mod groups;
pub(crate) use groups::{startup as report_groups, FirewallStreams, SharedList};
mod prefilter;
mod presence;
mod registration;
use presence::Presence;
mod payload;
mod plugin;
pub(crate) use prefilter::{FrameBatch, FrameCandidates, BodyHistory, HttpBody, Compiled, FinalInspection, PacketInspection, Selection};
mod sequence;
mod uploads;
pub(crate) use uploads::{FileSide, UploadProgress};
mod settings;
pub(crate) mod config;
mod spm;
mod content;
mod bytes;
pub(crate) use bytes::Values as ByteValues;

mod encoded;
mod text;
use crate::detect::transforms::xor;
use crate::detect::transforms::subslice::{parse_subslice, subslice_apply, DetectTransformSubsliceData as Slice};

mod ordered;
use ordered::{Step, Transforms};

use crate::header::Header;
use crate::threshold::Decision;
use std::collections::BTreeMap;
use crate::decode::{Packet, Protocol};
use anyhow::{bail, ensure, Context, Result};
use std::path::Path;

pub(crate) type Comparison = crate::uint::DetectUintData<u64>;

impl<T: Into<u64>> crate::uint::DetectUintData<T> {
    pub(crate) fn widen(self) -> Comparison {
        Comparison { arg1: self.arg1.into(), arg2: self.arg2.into(), mode: self.mode }
    }
}

impl Comparison {
    pub(crate) fn equal(value: u64) -> Self {
        Self { arg1: value, arg2: 0, mode: crate::uint::DetectUintMode::DetectUintModeEqual }
    }

    pub(crate) fn parse_bound(s: &str, max: u64) -> Result<Self> {
        use crate::uint::detect_parse_uint;
        // Validation depends on the keyword's wire width, including the
        // maximum legal operand of strict comparisons and bit masks.
        let comparison = match max {
            255 => detect_parse_uint::<u8>(s).map(|(_, n)| n.widen()),
            65535 => detect_parse_uint::<u16>(s).map(|(_, n)| n.widen()),
            4294967295 => detect_parse_uint::<u32>(s).map(|(_, n)| n.widen()),
            _ => detect_parse_uint::<u64>(s).map(|(_, n)| n),
        }.ok().with_context(|| format!("invalid integer comparison {s}"))?;
        ensure!(comparison.arg1 <= max && comparison.arg2 <= max, "number too large");
        Ok(comparison)
    }

    fn parse(s: &str) -> Result<Self> {
        Self::parse_bound(s, 255)
    }

    pub(crate) fn matches(&self, n: u64) -> bool {
        crate::uint::detect_match_uint(self, n)
    }

    // A truncated or failed file gives only a lower bound on its size.
    fn matches_file(&self, size: u64, complete: bool) -> bool {
        use crate::uint::DetectUintMode::{DetectUintModeGt, DetectUintModeGte};
        (complete || matches!(self.mode, DetectUintModeGt | DetectUintModeGte)) && self.matches(size)
    }
}

pub(crate) fn window_scale(data: &[u8]) -> Option<u8> {
    tcp_option(data, 3, 3).map(|v| v[0].min(14))
}

pub(crate) use crate::decode::tcp_option;

#[derive(Clone, Copy, PartialEq)]
enum Buffer {
    PgsqlQuery,
    DceStub,
    FileMagic,
    Smb(&'static str),
    DceFrame(&'static str),
    IpHeader(bool),
    Address(bool),
    Ldap(crate::ldap::Buffer),
    EnipFrame(&'static str),
    EnipName(bool),
    RfbName,
    RfbFrame,
    Nfs,
    NfsName,
    Dnp3,
    Template,
    Imap(&'static str),
    Datagram(&'static str),
    Ftp(&'static str),
    Email(&'static str),
    Mqtt(&'static str),
    Sip(&'static str),
    Ssh(crate::ssh::Buffer),
    Tls(crate::tls::Buffer),
    Telnet(&'static str),
    Websocket(crate::websocket::Part),
    Ike(crate::ike::Buffer),
    Krb(bool),
    Quic(crate::quic::Field),
    Http(crate::http::Buffer),
    Payload,
    SctpData,
    Header(Option<Protocol>),
    Dns(crate::dns_detect::Buffer),
}

impl Buffer {
    // Transaction buffers registered by one application. A frame can
    // share the same parser enum without using a transaction engine.
    // File and cross-protocol buffers have their own registration lists.
    pub(super) fn transaction_progress(self) -> Option<u8> {
        if self.is_frame() { return None }
        Some(match self {
            Buffer::Email(name) if name.starts_with("smtp.") => 0,
            Buffer::Email("file.data" | "file.name" | "file.ext") |
            Buffer::Ftp("data" | "name" | "ext") | Buffer::Smb("data" | "filename") => return None,
            Buffer::Quic(crate::quic::Field::Ja3(..) | crate::quic::Field::Ja4) |
            Buffer::Ftp(_) | Buffer::Email(_) | Buffer::Krb(_) |
            Buffer::Ssh(_) | Buffer::Datagram(_) => 1,
            Buffer::Imap(_) | Buffer::Smb(_) | Buffer::Mqtt(_) | Buffer::Sip(_) |
            Buffer::Ldap(_) | Buffer::Quic(_) | Buffer::PgsqlQuery | Buffer::Ike(_) |
            Buffer::RfbName | Buffer::EnipName(_) | Buffer::Dnp3 | Buffer::Websocket(_) => 0,
            _ => return None,
        })
    }

    fn multi_record(self) -> bool {
        use crate::ldap::Buffer as Ldap;
        matches!(self, Self::Dns(_) | Self::Http(crate::http::Buffer::Filename) | Self::FileMagic |
            Self::Email("file.data" | "file.name" | "smtp.rcpt_to" | "received" | "url") | Self::Ftp("data" | "name") |
            Self::Smb("data" | "filename") | Self::Nfs | Self::NfsName |
            Self::Tls(crate::tls::Buffer::Certs | crate::tls::Buffer::AltName | crate::tls::Buffer::Alpn) |
            Self::Mqtt("subscribe.topic" | "unsubscribe.topic") |
            Self::Imap("request" | "response") | Self::Krb(_) | Self::Ike(crate::ike::Buffer::Vendor) |
            Self::Ldap(Ldap::ResponseDn | Ldap::Message | Ldap::RequestAttribute | Ldap::ResponseAttribute) |
            Self::Sip("sip.from" | "sip.to" | "sip.via" | "sip.user_agent" | "sip.content_type" | "sip.content_length" |
                "sdp.bandwidth" | "sdp.time" | "sdp.repeat_time" | "sdp.attribute" | "sdp.media.media" |
                "sdp.media.media_info" | "sdp.media.connection_data" | "sdp.media.encryption_key") |
            Self::Quic(crate::quic::Field::Cyu(_)))
    }

    fn fingerprint_alias(self) -> Self {
        use crate::quic::Field;
        match self {
            Self::Quic(Field::Ja3(server, hash)) => Self::Tls(crate::tls::Buffer::Ja3(server, hash)),
            Self::Quic(Field::Ja4) => Self::Tls(crate::tls::Buffer::Ja4),
            _ => self,
        }
    }

    fn transformable(self) -> bool {
        matches!(self, Self::Http(_) | Self::Sip(_) | Self::Email(_) | Self::Dns(_) |
            Self::Ssh(_) | Self::Tls(_) | Self::Ike(_) | Self::Krb(_) | Self::Websocket(_) |
            Self::Imap(_) | Self::Mqtt(_) | Self::Smb(_) | Self::Ftp(_) | Self::PgsqlQuery |
            Self::RfbName | Self::Datagram(_) | Self::Ldap(_) | Self::EnipName(_) |
            Self::Dnp3 | Self::Quic(_) | Self::Nfs | Self::NfsName | Self::FileMagic | Self::Template |
            Self::DceStub | Self::Header(_) | Self::IpHeader(_) | Self::SctpData)
    }
}

struct Extraction {
    source: Box<str>,
    pattern: suricata_pcre::Regex,
}

impl PartialEq for Extraction {
    fn eq(&self, other: &Self) -> bool { self.source == other.source }
}

// A size test bound to a repeated record has to see the exact bytes
// inspected by its contents. Keep its source position for rule analysis.
struct RecordSize {
    test: Comparison,
    position: usize,
}

impl RecordSize {
    fn matches(&self, len: u64) -> bool { self.test.matches(len) }
}

struct Content {
    shifts: Option<Box<spm::Shifts>>,
    attempts: u32,
    minimum_calls: u32,
    inspection_group: Option<usize>,
    view_order: usize,
    // A repeated file.data selector starts a separate inspection buffer.
    file_instance: usize,
    // Multi-instance fields bind consecutive tests to one value. A new
    // sticky selector can choose another value from the same transaction.
    record_instance: usize,
    replacement: Option<std::sync::Arc<[u8]>>,
    rawbytes: bool,
    supports_mpm: bool,
    fast_pattern: bool,
    fast_slice: Option<(u16, u16)>,
    explicit_prefilter: bool,
    only: bool,
    offset_set: bool,
    sizes: Box<[RecordSize]>,
    side: Option<bool>,
    modifiers: Option<Box<sequence::Modifiers>>,
    following: Vec<Content>,
    literal_pcre: bool,
    pattern: Option<Box<suricata_pcre::Regex>>,
    transforms: Transforms,
    negative: bool,
    presence: Presence,
    buffer: Buffer,
    bytes: Vec<u8>,
    offset: usize,
    depth: Option<usize>,
    nocase: bool,
    start: bool,
    end: bool,
}

fn last_literal(conditions: &mut [Condition]) -> Option<&mut Content> {
    conditions.iter_mut().rev().find_map(|condition| match condition {
        Condition::Content(c) if !c.bytes.is_empty() && !c.literal_pcre => Some(c),
        _ => None,
    })
}

impl Content {
    fn mail_field(&self) -> Option<&'static str> {
        use crate::http::Buffer as Http;
        match self.buffer {
            Buffer::Email(key) => Some(key),
            Buffer::Http(Http::Upload | Http::ResponseBody) if self.file_instance != 0 => Some("file.data"),
            Buffer::Http(Http::Filename) => Some("file.name"),
            Buffer::Http(Http::Extension) => Some("file.ext"),
            _ => None,
        }
    }

    // HTTP response bodies share the data engine, but only an explicit
    // file selector registers inspection in both directions.
    fn file_buffer(&self) -> Option<&'static str> {
        use crate::http::Buffer as Http;
        Some(match self.buffer {
            Buffer::Http(Http::Filename) | Buffer::Ftp("name") | Buffer::Email("file.name") |
            Buffer::NfsName | Buffer::Smb("filename") => "file.name",
            Buffer::Http(Http::Upload | Http::ResponseBody) if self.file_instance != 0 => "file_data",
            Buffer::Ftp("data") | Buffer::Email("file.data") | Buffer::Nfs | Buffer::Smb("data") => "file_data",
            Buffer::FileMagic => "file.magic",
            _ => return None,
        })
    }

    fn parse(value: &str, buffer: Buffer) -> Result<Self> {
        let negative = value.starts_with('!');
        let bytes = content::parse(value)?;
        Ok(Self { negative, ..Self::new(buffer, bytes) })
    }

    fn new(buffer: Buffer, bytes: Vec<u8>) -> Self {
        Self { shifts: None, attempts: settings::DEFAULT_LIMIT - 1, minimum_calls: 0, inspection_group: None, view_order: 0,
            record_instance: 0, file_instance: 0, replacement: None, rawbytes: false, supports_mpm: true, fast_pattern: false, fast_slice: None, explicit_prefilter: false, only: false, offset_set: false, sizes: Box::default(), side: None, modifiers: None, following: Vec::new(), literal_pcre: false, pattern: None, transforms: Transforms::default(),
            negative: false, presence: Presence::Required, buffer, bytes, offset: 0, depth: None, nocase: false, start: false, end: false }
    }

    fn same_list(&self, other: &Self) -> bool {
        self.buffer == other.buffer && self.side == other.side && self.file_instance == other.file_instance &&
            self.record_instance == other.record_instance && self.transforms == other.transforms
    }

    fn size_only(&self) -> bool {
        !self.sizes.is_empty() && self.bytes.is_empty() && self.pattern.is_none() &&
            self.modifiers.as_ref().is_none_or(|m| m.operation.is_none())
    }

    fn matches(&self, data: &[u8]) -> bool {
        self.matches_with_bytes(data, &mut ByteValues::default())
    }

    fn fast_bytes(&self) -> &[u8] {
        match self.fast_slice {
            Some((offset, length)) => &self.bytes[usize::from(offset)..usize::from(offset) + usize::from(length)],
            None => &self.bytes,
        }
    }

    fn matches_with_bytes(&self, data: &[u8], values: &mut ByteValues) -> bool {
        self.matches_at(data, 0, values)
    }

    fn matches_at(&self, data: &[u8], base: usize, values: &mut ByteValues) -> bool {
        sequence::window_matches(self, data, base, values)
    }

    fn matches_frame(&self, frame: &suricata_htp::native::Frame, values: &mut ByteValues) -> bool {
        self.matches_frame_from(frame, 0, values)
    }

    fn matches_frame_from(&self, frame: &suricata_htp::native::Frame, cursor: usize,
            values: &mut ByteValues) -> bool {
        if !frame.retained() { return false }
        // The inspection cursor indexes retained bytes. Absolute
        // offsets include all missing ranges before the current block.
        let mut start = cursor;
        let mut missing = 0;
        for &(end, gap) in frame.gaps.iter().chain([&(frame.data.len(), 0)]) {
            if start < end && (!self.start || start + missing == 0) &&
                    (!self.end || end == frame.data.len()) &&
                    self.matches_at(&frame.data[start..end], start + missing, values) != self.negative {
                return !self.negative
            }
            start = start.max(end);
            missing += gap;
        }
        self.negative
    }

    fn matches_window(&self, data: &[u8], base: usize, new: &std::ops::Range<usize>) -> bool {
        if self.minimum_calls >= self.attempts { return false }
        let from = self.offset.saturating_sub(base).max((new.start + 1).saturating_sub(self.bytes.len()));
        let to = self.depth.map_or(data.len(), |d| self.offset.saturating_add(d).saturating_sub(base).min(data.len()));
        let Some(slice) = data.get(from..to) else { return false };
        spm::search(slice, &self.bytes, self.nocase, self.shifts.as_deref()).take_while(|i| from + i < new.end).any(|i| {
            (!self.start || base + from + i == 0) && (!self.end || from + i + self.bytes.len() == data.len())
        })
    }
}

const PHASES: [&str; 3] = ["setup", "established", "closing"];

fn session_phases(value: &str) -> Result<u8> {
    ensure!(value.len() <= 32, "tcp.session argument too long ({} > 32)", value.len());
    let mut mask = 0;
    for phase in value.split(',') {
        let bit = 1 << PHASES.iter().position(|s| *s == phase)
            .with_context(|| format!("tcp.session: unknown token \"{phase}\""))?;
        ensure!(mask & bit == 0, "tcp.session: duplicate token \"{phase}\"");
        mask |= bit;
    }
    Ok(mask)
}

fn session_matches(mask: u8, state: &str, established: bool) -> bool {
    let phase = if established { 2 } else { 1 };
    mask & phase != 0 || (mask & 4 != 0 && matches!(state,
        "fin_wait1" | "fin_wait2" | "time_wait" | "last_ack" | "close_wait" | "closing"))
}

use crate::detect::flow::{self as counts, DetectFlowDir as FlowDirection};

impl FlowDirection {
    fn parse(v: &str) -> Result<Self> {
        counts::detect_parse_flow_direction(v.trim()).ok().filter(|(rest, _)| rest.is_empty())
            .map(|(_, dir)| dir).context("invalid flow counter direction")
    }

    fn matches(&self, flags: [bool; 2]) -> bool {
        match self {
            Self::DETECT_FLOW_TOSERVER => flags[0],
            Self::DETECT_FLOW_TOCLIENT => flags[1],
            Self::DETECT_FLOW_TOEITHER => flags[0] || flags[1],
            Self::DETECT_FLOW_TOBOTH => flags[0] && flags[1],
        }
    }

    fn name(&self) -> &'static str {
        match self {
            Self::DETECT_FLOW_TOSERVER => "toserver",
            Self::DETECT_FLOW_TOCLIENT => "toclient",
            Self::DETECT_FLOW_TOEITHER => "either",
            Self::DETECT_FLOW_TOBOTH => "both",
        }
    }
}

fn flow_count(key: &str, value: &str) -> Result<Condition> {
    let direction = key.split_once('_').map(|(_, suffix)| FlowDirection::parse(suffix)).transpose()?;
    if key.starts_with("flow.bytes") {
        let (_, test) = match direction {
            Some(dir) => counts::detect_parse_flow_bytes_dir(value, dir),
            None => counts::detect_parse_flow_bytes(value),
        }.ok().context("invalid flow byte count")?;
        Ok(Condition::FlowCount { bytes: true, dir: test.dir, count: test.byte_data })
    } else {
        let (_, test) = match direction {
            Some(dir) => counts::detect_parse_flow_pkts_dir(value, dir),
            None => counts::detect_parse_flow_pkts(value),
        }.ok().context("invalid flow packet count")?;
        Ok(Condition::FlowCount { bytes: false, dir: test.dir, count: test.pkt_data.widen() })
    }
}

#[derive(Clone, Copy, PartialEq)]
enum LengthKeyword { Buffer, Uri }

struct Entropy {
    test: crate::detect::entropy::DetectEntropyData,
    transforms: Transforms,
    name: std::sync::Arc<str>,
    record_instance: usize,
}

impl Entropy {
    fn matches(&self, flow: Option<&crate::flow::Flow>, bytes: &[u8]) -> bool {
        self.matches_at(flow, bytes, 0)
    }

    fn matches_at(&self, flow: Option<&crate::flow::Flow>, bytes: &[u8], tx: u64) -> bool {
        if bytes.is_empty() { return false }
        let Some((value, matched)) = self.test.evaluate(&self.transforms.apply(bytes)) else { return false };
        if let Some(flow) = flow { flow.vars.score(&self.name, value, tx); }
        matched
    }
}

struct Variable {
    packet: bool,
    name: String,
    bytes: Vec<u8>,
}

impl Variable {
    fn parse(packet: bool, value: &str) -> Result<Self> {
        let (name, pattern) = value.rsplit_once(',').context("expected variable name and content")?;
        ensure!(!name.is_empty() && (packet || (name.len() < 64 && pattern.len() < 64)),
            "invalid variable match");
        let quoted;
        let text = if pattern.starts_with('"') { pattern } else {
            quoted = format!("\"{pattern}\"");
            &quoted
        };
        let bytes = Content::parse(text, Buffer::Payload)?.bytes;
        Ok(Self { packet, name: name.into(), bytes })
    }

    fn matches(&self, flow: Option<&crate::flow::Flow>, packet: Option<&crate::variables::PacketVars>) -> bool {
        let vars = flow.map(|f| &f.vars);
        let data = if self.packet {
            // Transaction variables become visible after packet rules.
            packet.or_else(|| vars?.packet.as_deref()).and_then(|values|
                values.iter().find(|(k, _)| k == &self.name).map(|(_, v)| v))
        } else {
            vars.and_then(|v| v.named().strings.get(&self.name))
        };
        data.is_some_and(|d| spm::offsets(d, &self.bytes, false).next().is_some())
    }
}

enum Condition {
    Entropy(Buffer, Box<Entropy>),
    Elephant(FlowDirection, bool),
    Dataset(Buffer, dataset::Test),
    FlowStart,
    Session(u8),
    AnalysisTest(&'static str),
    Mqtt(crate::mqtt::Field),
    PgsqlEvent(String),
    SshEvent(&'static str),
    SshSize(Comparison),
    FrameSize(Buffer, Comparison),
    DceIface(crate::dcerpc::detect::DCEIfaceData),
    DceOp(crate::dcerpc::detect::DCEOpnumData),
    DceSize(Comparison),
    EnipSize(&'static str, Comparison),
    RfbEvent(&'static str),
    QuicEvent(&'static str),
    RfbType(crate::uint::DetectUintData<u32>),
    RfbResult(crate::uint::DetectUintData<u32>),
    Nfs(crate::nfs::Field),
    Pop3(&'static str),
    Websocket(crate::websocket::Field),
    Ike(crate::ike::Field),
    Krb(crate::krb::Field),
    Ldap(crate::ldap::Field),
    Enip(crate::enip::Field),
    Modbus(crate::modbus::Field),
    Dnp3(crate::dnp3::Field),
    ImapEvent(u8),
    Datagram(crate::datagram::Field),
    Dhcp(crate::dhcp::Field),
    FtpMode(bool),
    FtpReceived(bool),
    FtpPort(Comparison),
    FtpEvent(String),
    SipEvent(crate::sip::ParseEvent),
    SmtpEvent(String),
    HeaderPattern { response: bool, pattern: suricata_pcre::Regex, capture: Option<String> },
    FileHash(FileHash),
    HttpEvent(crate::http::EventCode),
    Http2(crate::http2::Test),
    Version(u16),
    SslVersion(crate::tls::Versions),
    SslState(crate::tls::HandshakeTest),
    TlsEvent(crate::tls::Diagnostic),
    TlsState(usize, usize, char),
    ChainLength(Comparison),
    CertValidity(crate::tls::Validity),
    BufferSize(crate::http::Buffer, Comparison, Transforms, LengthKeyword),
    Ip(ip::Field),
    Rpc(rpc::Call),
    EngineEvent(String),
    DecodeEvent(String),
    Variable(Variable),
    IgmpType(Comparison),
    Sctp(crate::sctp::Field),
    FileSize(Option<bool>, Comparison),
    Dns(crate::dns_detect::Field),
    Reverse(bool),
    Established(bool),
    FlowAge(crate::uint::DetectUintData<u32>),
    DetectionEvent(crate::app_proto::Event),
    FlowCount { bytes: bool, dir: FlowDirection, count: Comparison },
    Flags(crate::uint::DetectUintData<u8>),
    WindowScale(Comparison),
    Mss(crate::uint::DetectUintData<u16>),
    Window(crate::uint::DetectUintData<u16>),
    Ack(crate::uint::DetectUintData<u32>),
    Seq(crate::uint::DetectUintData<u32>),
    Size(Comparison),
    Ttl(Comparison),
    Template(crate::uint::DetectUintData<u8>),
    TemplateLimit,
    Plugin(Box<plugin::Test>),
    IpOption(Option<u8>),
    VlanCount(Comparison),
    Vlan(crate::uint::DetectUintArrayData<u16>),
    Type(Comparison),
    Code(Comparison),
    Id(crate::uint::DetectUintData<u16>),
    Sequence(crate::uint::DetectUintData<u16>),
    Content(Content),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action { Pass, Drop, Alert }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PacketHook { PreFlow, PreStream }

impl Action {
    pub fn name(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Drop => "drop",
            Self::Alert => "alert",
        }
    }
}

pub use crate::stream_events::StreamEvents;

// Fixed when the complete rule group is installed. Keep separate
// widths for passive inspection and simulated or live IPS actions.
struct StreamPlan {
    width: [Option<usize>; 2],
    compound: bool,
    bounded: bool,
}

pub struct Rule {
    stream_plan: Option<StreamPlan>,
    detection: std::sync::Arc<settings::Settings>,
    // An application name in the header can constrain a raw stream rule
    // without selecting a transaction buffer.
    pub(crate) app_payload: bool,
    payload: payload::Payload,
    // A protocol name in a packet signature does not imply a
    // transaction test. Resolve this once after parsing the options.
    http_packet: bool,
    // file.data and http.response_body can use the same inspection
    // buffer. Only the latter constrains a TCP signature to HTTP.
    http_selector: bool,
    pair_pattern: direction::Pattern,
    tls_packet: bool,
    packet_app: Option<crate::app_proto::App>,
    pub script: Option<crate::lua::Script>,
    app_phase: Option<usize>,
    h2_global: Option<bool>,
    pub tags: Vec<crate::tag::Tag>,
    pub tenant: Option<u32>,
    pub action: Action,
    pub reject: Option<crate::verdict::Reject>,
    keyword_prefilter: Option<analysis::Keyword>,
    smb_version: Option<u8>,
    tx_event_count: usize,
    tx_event_after_buffer: bool,
    explicit_pkthdr: bool,
    smb_event: Option<crate::smb::events::Set>,
    pub mark: crate::verdict::Mark,
    replaces: bool,
    pub config_action: bool,
    config: config::PostMatch,
    pub explicit_alert: bool,
    pub noalert: bool,
    pub bypass: bool,
    pub(crate) packet_hook: Option<PacketHook>,
    pub suppress: Vec<crate::threshold::Suppress>,
    pub threshold: Option<crate::threshold::Filter>,
    pub scope: Option<bool>,
    pub tx_set: Vec<String>,
    pub(crate) tx_required: Vec<String>,
    pub hosts: Vec<crate::hostbits::Operation>,
    host_table: Option<crate::hostbits::Table>,
    pub stream_events: StreamEvents,
    pub ftp_command: Option<String>,
    ftp_bounce: bool,
    pub filestore: bool,
    pub store_scope: Option<StoreScope>,
    pub tls_store: bool,
    pub magic_file: Option<std::sync::Arc<str>>,
    legacy_magic: bool,
    rawbytes_pcre: bool,
    fast_pattern_only: bool,
    pub tls_frame: Option<&'static str>,
    pub nfs_frame: Option<&'static str>,
    pub ssh_frame: Option<&'static str>,
    pub smtp_frame: Option<&'static str>,
    smtp_base64: bool,
    pub(crate) frame_rule: bool,
    frame_plan: Option<Box<prefilter::Binding>>,
    frame_filter: Option<frame_options::Selector>,
    related: frame_options::Related,
    pub dns_frame: bool,
    pub frame: Option<crate::http2::Section>,
    pub(crate) rank: usize,
    pub gid: u32,
    pub priority: i32,
    pub(crate) header: Header,
    pub sid: u32,
    pub rev: u32,
    pub message: String,
    pub category: String,
    pub vars: crate::variables::Operations,
    pub target: Option<bool>,
    pub references: Vec<String>,
    pub metadata: BTreeMap<String, Vec<String>>,
    pub(crate) source: Option<String>,
    captures: Option<Box<crate::variables::Captures>>,
    conditions: Vec<Condition>,
}

pub(crate) fn rule_options(input: &str) -> impl Iterator<Item = &str> {
    let mut escaped = false;
    input.trim_end().split_terminator(move |ch| {
        let split = ch == ';' && !escaped;
        escaped = ch == '\\';
        split
    }).map(str::trim)
}

// ByteExtractStringUint32 accepts a decimal prefix up to 23 bytes
// including the sign and trailing text. SID and rev also reject zero.
pub(crate) fn signature_number(value: &str) -> Result<u32> {
    ensure!(value.len() <= 23, "signature number too long");
    let unsigned = value.strip_prefix(['+', '-']).unwrap_or(value);
    let len = unsigned.bytes().take_while(u8::is_ascii_digit).count();
    let number = unsigned[..len].parse::<u64>()?;
    Ok(u32::try_from(if value.starts_with('-') { number.wrapping_neg() } else { number })?)
}

fn signature_priority(value: &str) -> Result<i32> {
    ensure!(!value.is_empty() && value.len() < 128 && value.bytes().all(|c| c.is_ascii_digit()),
        "invalid priority");
    // The reference stores the result of strtol in a signed int.
    Ok(value.parse::<i64>().unwrap_or(i64::MAX) as i32)
}

fn quoted_message(s: &str) -> Result<String> {
    let text = s.strip_prefix('"').and_then(|s| s.strip_suffix('"')).context("expected quoted text")?;
    let mut result = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => result.push(chars.next().context("unsupported rule escape")?),
            c => result.push(c),
        }
    }
    Ok(result)
}

impl Condition {
    fn inspection(&self) -> Option<(Buffer, &Transforms)> {
        Some(match self {
            Self::Content(c) => (c.buffer, &c.transforms),
            Self::Dataset(buffer, test) => (*buffer, &test.transforms),
            Self::Entropy(buffer, test) => (*buffer, &test.transforms),
            Self::BufferSize(field, _, transforms, _) =>
                (Buffer::Http(*field), transforms),
            _ => return None,
        })
    }

    fn buffer(&self) -> Option<Buffer> {
        match self {
            Self::Content(content) => Some(content.buffer),
            Self::Dataset(buffer, _) | Self::Entropy(buffer, _) => Some(*buffer),
            _ => None,
        }
    }

    // All three consumers see the same parser slice. Each predicate
    // applies its own transforms, including the dataset key conversion.
    fn matches_value(&self, flow: &crate::flow::Flow, data: &[u8]) -> bool {
        self.matches_value_at(flow, data, 0)
    }

    fn matches_value_at(&self, flow: &crate::flow::Flow, data: &[u8], tx: u64) -> bool {
        match self {
            Self::Content(content) => content.matches(data),
            Self::Dataset(_, test) => test.matches(data),
            Self::Entropy(_, test) => test.matches_at(Some(flow), data, tx),
            _ => false,
        }
    }

    // A protocol qualifier selects a detected flow. These conditions
    // still operate on the packet and do not require a transaction.
    fn packet_test(&self) -> bool {
        self.requires_packet() || matches!(self, Self::Reverse(_) | Self::Established(_) |
            Self::AnalysisTest("flow" | "engine-event" | "stream-event") | Self::EngineEvent(_) | Self::DecodeEvent(_) |
            Self::Content(Content { buffer: Buffer::Address(_) | Buffer::Header(_) |
                Buffer::IpHeader(_), .. }) | Self::Dataset(Buffer::Address(_), _))
    }

    fn requires_packet(&self) -> bool {
        matches!(self, Self::Size(_) | Self::Flags(_) | Self::Ttl(_) | Self::Ip(_) |
            Self::IpOption(_) | Self::Seq(_) | Self::Ack(_) | Self::Mss(_) |
            Self::Window(_) | Self::WindowScale(_) | Self::FlowAge(_) |
            Self::FlowCount { .. } | Self::Vlan(..) | Self::VlanCount(_))
    }

    fn header_instance(&self) -> Option<bool> {
        let field = match self {
            Self::Content(Content { buffer: Buffer::Http(field), .. }) |
            Self::Dataset(Buffer::Http(field), _) | Self::Entropy(Buffer::Http(field), _) |
            Self::BufferSize(field, ..) => *field,
            _ => return None,
        };
        match field {
            crate::http::Buffer::RequestHeader => Some(false),
            crate::http::Buffer::ResponseHeader => Some(true),
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
pub struct StoreScope {
    pub directions: [bool; 2],
    pub flow: bool,
}

impl StoreScope {
    fn parse(options: &str) -> Result<Option<Self>> {
        if options.is_empty() { return Ok(None) }
        // DetectFilestoreSetup accepts up to three bounded words. An
        // unrecognized word leaves the corresponding default unchanged.
        let options = options.to_ascii_lowercase();
        let mut fields = options.split(',').map(str::trim);
        ensure!(fields.clone().count() <= 3 && fields.clone().all(|v|
            (1..32).contains(&v.len()) && v.bytes().all(|b| (b'A'..=b'z').contains(&b))),
            "invalid filestore options");
        let direction = match fields.next() {
            Some("both") => Some([true, true]),
            Some("to_server" | "request") => Some([true, false]),
            Some("to_client" | "response") => Some([false, true]),
            _ => None,
        };
        let flow = match fields.next() {
            // File scope always marks the matching file by id, even
            // when the packet direction differs from the option.
            Some("file") => return Ok(None),
            Some("flow" | "ssn") => true,
            Some("tx") => false,
            _ if direction.is_some() => false,
            _ => return Ok(None),
        };
        let directions = direction.unwrap_or([true, true]);
        Ok(Some(Self { directions, flow }))
    }
}

impl Rule {
    #[cfg(test)]
    pub(crate) fn parse(line: &str) -> Result<Self> {
        Self::compile(line, &BTreeMap::new())
    }

    pub(crate) fn compile(line: &str, vars: &BTreeMap<String, String>) -> Result<Self> {
        Self::compile_at(line, vars, Path::new("."), false, &mut Catalog::load(vars, None)?)
    }

    pub(crate) fn compile_at(line: &str, vars: &BTreeMap<String, String>, dir: &Path, analysis: bool,
                             catalog: &mut Catalog) -> Result<Self> {
        Self::compile_hook(line, vars, dir, analysis, catalog, None)
    }

    pub(crate) fn compile_hook(line: &str, vars: &BTreeMap<String, String>, dir: &Path,
                               analysis: bool, catalog: &mut Catalog, firewall_request: Option<bool>) -> Result<Self> {
        let request = firewall_request.unwrap_or(false);
        let (header, options) = line.split_once('(').context("missing options")?;
        let (action, header) = header.trim().split_once(char::is_whitespace).context("missing action")?;
        let (action, scope) = match action.split_once(':') {
            Some((name, scope @ ("flow" | "packet"))) if matches!(name, "drop" | "pass") ||
                    crate::verdict::Reject::parse(name).is_some() => (name, Some(scope == "flow")),
            _ => (action, None),
        };
        let config_action = matches!(action, "config" | "config:packet");
        let reject = crate::verdict::Reject::parse(action);
        let action = match action {
            _ if reject.is_some() => Action::Drop,
            "alert" | "config" | "config:packet" => Action::Alert, "drop" => Action::Drop, "pass" => Action::Pass,
            _ => bail!("unsupported action {action}"),
        };
        let smtp_port = header.split_whitespace().next() == Some("tcp") &&
            matches!(header.split_whitespace().last(), Some("25" | "587" | "2525"));
        let mut packet_hook = None;
        let mut flow_start = false;
        let hook = header.trim_start().split_once(char::is_whitespace).and_then(|(name, rest)| {
            let (proto, stage) = name.split_once(':')?;
            if !matches!(proto, "tcp" | "ip" | "udp" | "icmp" | "icmpv6" | "sctp") { return None }
            match stage {
                "pre_flow" => packet_hook = Some(PacketHook::PreFlow),
                "pre_stream" => packet_hook = Some(PacketHook::PreStream),
                "flow_start" => flow_start = true,
                _ => return None,
            }
            Some(format!("{proto} {rest}"))
        });
        let mut app_phase = None;
        let mut h2_global = None;
        let phase = header.split_once(char::is_whitespace).and_then(|(proto, rest)| match proto {
            name if name.starts_with("http2:") || name.starts_with("doh2:") => {
                let (name, phase) = name.split_once(':')?;
                let (scope, phase) = phase.split_once(':')?;
                let global = match scope { "global" => true, "stream" => false, _ => return None };
                let (dir, index) = (0..2).find_map(|dir| {
                    let phases: &[&str] = if global { &crate::firewall::H2_GLOBAL[dir] }
                        else { &crate::firewall::H2_STREAM[dir] };
                    phases.iter().position(|p| *p == phase).map(|pos| (dir, pos))
                })?;
                h2_global = Some(global);
                app_phase = Some(index);
                Some((name, dir == 1, rest))
            }
            name if name.starts_with("http1:") => {
                let (_, phase) = name.split_once(':')?;
                let (side, stage) = phase.split_once('_')?;
                let reverse = match side { "request" => false, "response" => true, _ => return None };
                app_phase = Some(match stage {
                    "started" => 1,
                    "line" => 2,
                    "headers" => 3,
                    "body" => 4,
                    "trailer" => 5,
                    "complete" => 6,
                    _ => return None,
                });
                Some(("http1", reverse, rest))
            }
            _ => {
                let (name, phase) = proto.split_once(':')?;
                let (dir, index) = crate::inventory::hook_index(name, phase)?;
                app_phase = Some(index);
                Some((name, dir == 1, rest))
            }
        });
        let normalized = hook.or_else(|| phase.map(|(name, _, rest)| format!("{name} {rest}")));
        let header = normalized.as_deref().unwrap_or(header);
        let name = header.split_whitespace().next().unwrap_or_default().to_ascii_lowercase();
        let generic_ip = matches!(name.as_str(), "ip" | "ip4" | "ip6" | "ipv4" | "ipv6");
        let mut parsed = Header::parse(header, vars)?;
        // tcp.session requires a packet. An application header restricts
        // the flow protocol but does not select a transaction or buffer.
        if parsed.proto.is_none_or(|p| p == Protocol::Tcp) && parsed.stream.is_none() &&
                !parsed.plain_tcp && !parsed.paired && normalized.is_none() &&
                !matches!(name.as_str(), "arp" | "ether" | "pkthdr" | "mdns") &&
                rule_options(options).any(|s| s.split_once(':').is_some_and(|(key, _)|
                    key.trim().eq_ignore_ascii_case("tcp.session"))) {
            if generic_ip {
                parsed.proto = Some(Protocol::Tcp);
            } else {
                let test = crate::app_proto::Test::parse_with(&format!("{name},final"), &[], vars)?;
                let (_, endpoints) = header.trim_start().split_once(char::is_whitespace).context("missing endpoints")?;
                parsed = Header::parse(&format!("tcp {endpoints}"), vars)?;
                parsed.protocols.push(test);
            }
        }
        let (frame_filter, related) = frame_options::bind(&mut parsed, &name, header, options, vars)?;
        let mut events = app_events::resolve(&mut parsed, header, &name, options, vars, catalog.strict_events, analysis)?;
        let inferred_at = inference::infer(&mut parsed, &name, generic_ip, options, &catalog.detection.buffers)?
            .into_iter().chain(events.first).min();
        let paired_tcp = parsed.paired && name == "tcp" && inferred_at.is_none();
        let header = parsed;
        let proto = header.proto;
        // SigParseBasics removes all trailing delimiters. The loader
        // diagnoses missing parentheses, but the option list still
        // needs its final unescaped semicolon.
        let options = options.trim_end_matches(|ch: char| ch == ')' || ch.is_ascii_whitespace());
        if !options.strip_suffix(';').is_some_and(|body|
                !body.ends_with('\\')) {
            return Err(content::invalid("detect-parse", r#"no terminating ";" found"#))
        }
        let mut rule = Self { stream_plan: None, detection: catalog.detection.clone(), http_packet: false, http_selector: false, pair_pattern: direction::Pattern::Other, tls_packet: false, packet_app: None, app_payload: false, payload: Default::default(), app_phase, h2_global, script: None, tags: Vec::new(), tenant: None, stream_events: StreamEvents::default(), filestore: false, store_scope: None, tls_store: false, magic_file: None, legacy_magic: false, rawbytes_pcre: false, fast_pattern_only: false, captures: None, source: analysis.then(|| line.to_string()), ftp_command: None, ftp_bounce: false, tls_frame: None, nfs_frame: None, ssh_frame: None, smtp_frame: None, smtp_base64: false, frame_rule: false, frame_plan: None, frame_filter, related, dns_frame: false, frame: None, header, action, reject, scope, suppress: Vec::new(), threshold: None, tx_set: Vec::new(), tx_required: Vec::new(), hosts: Vec::new(), host_table: None, keyword_prefilter: None, smb_version: None, tx_event_count: 0, tx_event_after_buffer: false, explicit_pkthdr: name == "pkthdr", smb_event: events.smb, mark: Default::default(), replaces: false, config_action, config: Default::default(), explicit_alert: false, noalert: config_action, bypass: false, packet_hook, rank: 0, gid: 1, priority: 3, sid: 0, rev: 0, message: String::new(), category: String::new(), vars: Default::default(), target: None, references: Vec::new(), metadata: BTreeMap::new(), conditions: Vec::new() };
        if flow_start { rule.conditions.push(Condition::FlowStart); }
        if let Some((_, reverse, _)) = phase { rule.conditions.push(Condition::Reverse(reverse)); }
        if rule.header.pkthdr && action == Action::Pass { rule.noalert = true; }
        let mut explicit_message = false;
        let mut explicit_priority = false;
        let mut classified = false;
        let mut byte_names = Vec::new();
        let mut byte_widths = Vec::new();
        let mut dynamic_prefilter = false;
        let mut flow_seen = false;
        let mut smtp_request = false;
        let mut conflicting_hook = None;
        let mut flow_direction = phase.map(|(_, reverse, _)| reverse);
        let mut selected_at = 0;
        let mut buffer = Buffer::Payload;
        let mut file_instance = 0;
        let mut side = None;
        let mut tls_buffers = Vec::new();
        let mut transforms = Transforms::default();
        let mut pending = false;
        let mut or_absent = false;
        let mut datasets: Vec<(Buffer, dataset::Test)> = Vec::new();
        let mut decoder: Option<Content> = None;
        let mut decoded_sizes = Vec::new();
        for (position, option) in rule_options(options).enumerate() {
            if option.is_empty() { return Err(content::invalid("detect-parse", "unknown rule keyword ''.")) }
            // Keyword names are case-insensitive, their arguments are not.
            let key = option.split_once(':').map_or(option, |(key, _)| key);
            let normalized;
            let option = if key.bytes().any(|b| b.is_ascii_uppercase()) {
                normalized = format!("{}{}", key.to_ascii_lowercase(), &option[key.len()..]);
                normalized.as_str()
            } else { option };
            let option = crate::keywords::canonical(option).unwrap_or(option);
            if events.tests.front().is_some_and(|(pos, _)| *pos == position) {
                // SMB consolidates transaction events into a set. Preserve
                // their number and registration order for analysis as well.
                let (_, test) = events.tests.pop_front().unwrap();
                if !matches!(test, Some(Condition::DetectionEvent(_))) {
                    if rule.tx_event_count == 0 {
                        rule.tx_event_after_buffer = !matches!(buffer, Buffer::Payload);
                    }
                    rule.tx_event_count += 1;
                }
                if let Some(test) = test { rule.conditions.push(test); }
                continue
            }
            let shortened;
            let option = if let Some(("frame", arg)) = option.split_once(':') {
                if frame_filter.is_some() {
                    ensure!(!pending && !rule.frame_rule && rule.conditions.iter().all(|c|
                        matches!(c, Condition::Reverse(_) | Condition::Established(_))), "expected one frame selector");
                    rule.frame_rule = true;
                    buffer = Buffer::Payload;
                    pending = true;
                    continue
                }
                rule.frame_rule = true;
                let arg = arg.trim();
                let local = if rule.header.mqtt { arg.strip_prefix("mqtt.") }
                    else if rule.header.sip { arg.strip_prefix("sip.") }
                    else { None };
                if let Some(local) = local {
                    shortened = format!("frame:{local}");
                    shortened.as_str()
                } else if arg == "stream" && rule.header.http && rule.header.http_version != Some(2) {
                    "frame:http1.stream"
                } else if arg == "pdu" && rule.header.imap {
                    "frame:imap.pdu"
                } else if let Some(dns) = rule.header.dns.filter(|_| arg == "pdu") {
                    shortened = format!("frame:{}.pdu", dns.name());
                    shortened.as_str()
                } else { option }
            } else { option };
            let (option, direction) = match option.split_once(':') {
                Some((name, arg)) if arg.trim().is_empty() && !direction::selector(name.trim()) &&
                        crate::http::Buffer::parse(name.trim()).is_some() => (name.trim(), None),
                Some((name, arg)) if direction::selector(name.trim()) => {
                    if flow_seen && flow_direction.is_none() {
                        return Err(content::invalid("detect-parse", "contradictory directions"))
                    }
                    let (direction, _) = direction::setup(arg, true, rule.header.paired,
                        &mut flow_direction, &mut rule.conditions)?;
                    (name.trim(), direction)
                }
                Some((name, _)) if crate::tls::Buffer::parse(name.trim()).is_some() ||
                        crate::http::Buffer::parse(name.trim()).is_some() => {
                    return Err(content::invalid("detect-parse",
                        format!("unexpected option to {} keyword: '{}'", name.trim(), name.trim())))
                }
                _ => (option, None),
            };
            if matches!(option.split(':').next(), Some("ssh.protoversion" | "ssh.softwareversion")) {
                bail!("ssh.softwareversion is obsolete, use now ssh.software");
            }
            if matches!(option, "tls_cert_valid" | "tls_cert_expired") {
                ensure!(proto == Some(Protocol::Tcp), "certificate validity requires TLS");
                rule.header.tls = true;
                rule.conditions.push(Condition::CertValidity(
                    crate::tls::Validity::Expired(option == "tls_cert_expired")));
                continue;
            }
            if option == "file.magic" || option.starts_with("filemagic:") {
                ensure!(rule.header.smb || rule.header.http || rule.header.plain_tcp || paired_tcp ||
                    rule.header.transfer || rule.header.smtp || rule.header.nfs,
                    "file magic requires a file-capable protocol");
                if (rule.header.plain_tcp || paired_tcp) && !rule.header.smb { rule.header.http = true; }
                // The SMTP magic inspector only has an upload side.
                // An explicit client selector leaves a packet rule, as
                // with file.name. A bare selector requires an upload.
                smtp_request |= direction.is_none();
                rule.magic_file = Some(vars.get("magic-file").map_or("", String::as_str).into());
                if let Some(value) = option.strip_prefix("filemagic:") {
                    ensure!(!pending || matches!(buffer, Buffer::FileMagic), "sticky buffer without content");
                    let mut content = Content::parse(value.trim(), Buffer::FileMagic)?;
                    content.bytes.make_ascii_lowercase();
                    content.nocase = true;
                    content.side = side;
                    rule.legacy_magic = true;
                    rule.conditions.push(Condition::Content(content));
                    pending = false;
                } else {
                    ensure!(!pending, "sticky buffer without content");
                    buffer = Buffer::FileMagic;
                    transforms = Transforms::default();
                    selected_at = position + 1;
                    side = direction;
                    pending = true;
                }
                continue;
            }
            if option == "filestore" || option.starts_with("filestore:") {
                ensure!(!rule.filestore && action == Action::Alert && (rule.header.nfs || rule.header.smb ||
                    rule.header.transfer || rule.header.smtp ||
                    (proto == Some(Protocol::Tcp) && (rule.header.http || rule.header.plain_tcp))),
                    "expected a file-capable protocol for filestore");
                if let Some(options) = option.strip_prefix("filestore:") {
                    let scope = StoreScope::parse(options)?;
                    ensure!(scope.is_none() || rule.header.http || rule.header.plain_tcp || rule.header.smtp,
                        "directional filestore requires HTTP or SMTP");
                    rule.store_scope = scope;
                }
                rule.filestore = true;
                continue;
            }
            if option == "base64_decode" && rule.smtp_frame.is_some() {
                ensure!(!rule.smtp_base64, "duplicate base64_decode");
                rule.smtp_base64 = true;
                continue;
            }
            if option == "base64_data" {
                if rule.smtp_base64 { continue }
                let source = decoder.as_ref().context("base64_data requires base64_decode")?;
                buffer = source.buffer;
                side = source.side;
                file_instance = source.file_instance;
                transforms = source.transforms.clone();
                pending = true;
                continue;
            }
            let (key, args) = option.split_once(':').unwrap_or((option, ""));
            // A match on the original sticky buffer may be followed by
            // its first transformed view. Once that view has been used,
            // a new chain requires another explicit selector.
            let can_transform = pending || transforms.is_empty();
            if matches!(key, "gunzip" | "zlib_deflate") {
                ensure!(can_transform && buffer.transformable(), "expected a sticky inspection buffer");
                transforms.push(Step::Expand(encoded::Compression::parse(key, args.trim())?))?;
                pending = true;
                continue;
            }
            if matches!(key, "base64_decode" | "from_base64") {
                let legacy = key == "base64_decode";
                let settings = encoded::Settings::parse(args.trim(), legacy)?;
                if legacy && matches!(buffer, Buffer::Payload) {
                    if let Some(Condition::Content(c)) = rule.conditions.last() {
                        if matches!(c.buffer, Buffer::Http(_)) { buffer = c.buffer; side = c.side; }
                    }
                }
                ensure!(((can_transform && buffer.transformable()) || (legacy && matches!(buffer, Buffer::Http(_) | Buffer::Dns(_))) ||
                    rule.smtp_frame.is_some() ||
                    (legacy && matches!(buffer, Buffer::Payload) && (rule.header.smtp || !rule.app_protocol()))) &&
                    transforms.decode.is_none(), "unsupported Base64 buffer or transform chain");
                if legacy {
                    // base64_decode is an inspection operation. Only
                    // base64_data switches the target for later content.
                    decoder.get_or_insert_with(|| {
                        let mut source = Content::new(buffer, Vec::new());
                        source.side = side;
                        source.file_instance = file_instance;
                        source.transforms = transforms.clone();
                        source.transforms.decode = Some(settings);
                        source
                    });
                    pending = false;
                } else {
                    transforms.push(Step::Decode(settings))?;
                    pending = true;
                }
                continue;
            }
            if option == "pkt_data" && !pending {
                transforms = Transforms::default();
                buffer = Buffer::Payload;
                side = None;
                continue;
            }
            if matches!(option, "tls.store" | "tls_store") {
                ensure!(proto == Some(Protocol::Tcp) && !rule.tls_store, "expected TCP for TLS certificate storage");
                rule.header.tls = true;
                rule.tls_store = true;
                continue
            }
            if option == "alert" { rule.explicit_alert = true; rule.noalert = false; continue }
            if matches!(option, "ip.src" | "ip.dst") && (rule.header.http || rule.header.dns.is_some() || !rule.app_protocol()) {
                ensure!(!pending, "unused sticky buffer");
                buffer = Buffer::Address(option == "ip.src");
                transforms = Transforms::default();
                pending = true;
                continue;
            }
            if let Some(transform) = text::Transform::parse(option) {
                ensure!(can_transform && buffer.transformable(), "expected a text buffer");
                transforms.push(Step::Text(transform))?;
                pending = true;
                continue;
            }
            if option == "pkt_data" && rule.header.tftp { buffer = Buffer::Payload; continue }
            if option == "ftpbounce" && proto == Some(Protocol::Tcp) {
                rule.header.ftp = true;
                rule.ftp_bounce = true;
                continue;
            }
            if rule.header.transfer && matches!(option, "file.data" | "file_data" | "file.name") {
                ensure!(!pending, "missing FTP data content");
                transforms = Transforms::default();
                selected_at = position + 1;
                buffer = Buffer::Ftp(if option == "file.name" { "name" } else { "data" });
                pending = true;
                continue;
            }
            if let Some(field) = ["ftp.command", "ftp.command_data", "ftp.reply", "ftp.completion_code"]
                    .into_iter().find(|v| option == *v) {
                ensure!(rule.header.ftp && !pending, "expected FTP buffer");
                transforms = Transforms::default();
                buffer = Buffer::Ftp(field);
                pending = true;
                continue;
            }
            if matches!(option, "smtp.helo" | "smtp.mail_from" | "smtp.rcpt_to") {
                ensure!(rule.header.smtp && !pending, "expected SMTP envelope buffer");
                smtp_request = true;
                transforms = Transforms::default();
                selected_at = position + 1;
                buffer = Buffer::Email(if option == "smtp.helo" { "smtp.helo" } else if option == "smtp.mail_from" { "smtp.mail_from" } else { "smtp.rcpt_to" });
                pending = true;
                continue;
            }
            if let Some(key) = ["from", "to", "cc", "subject", "date", "message_id", "x_mailer", "received", "url", "body_md5"]
                .into_iter().find(|key| option.strip_prefix("email.") == Some(*key)) {
                ensure!(rule.header.smtp && !pending, "expected SMTP buffer");
                smtp_request = true;
                transforms = Transforms::default();
                selected_at = position + 1;
                buffer = Buffer::Email(match key { "x_mailer" => "x-mailer", "message_id" => "message-id", k => k });
                pending = true;
                continue;
            }
            if rule.header.mqtt {
                if let Some(field) = crate::mqtt::buffer(option) {
                    ensure!(!pending, "expected MQTT content");
                    transforms = Transforms::default();
                    selected_at = position + 1;
                    buffer = Buffer::Mqtt(field);
                    pending = true;
                    continue;
                }
                if let Some(field) = crate::mqtt::Field::parse(option)? {
                    rule.conditions.push(Condition::Mqtt(field));
                    continue;
                }
            }
            if rule.header.pgsql && option == "pgsql.query" {
                ensure!(!pending, "expected query content");
                transforms = Transforms::default();
                buffer = Buffer::PgsqlQuery;
                pending = true;
                continue;
            }
            let smb_field = match option {
                "file.data" | "file_data" if rule.header.smb => Some("data"),
                "file.name" if rule.header.smb => Some("filename"),
                "smb.ntlmssp_user" => Some("user"),
                "smb.ntlmssp_domain" => Some("domain"),
                "smb.share" | "smb_share" => Some("share"),
                "smb.named_pipe" | "smb_named_pipe" => Some("named_pipe"),
                _ => None,
            };
            if let Some(field) = smb_field {
                ensure!(!pending && (rule.header.smb || rule.header.plain_tcp), "expected SMB protocol");
                rule.header.smb = true;
                transforms = Transforms::default();
                selected_at = position + 1;
                buffer = Buffer::Smb(field);
                pending = true;
                continue;
            }
            if matches!(option, "dcerpc.stub_data" | "dce_stub_data") {
                ensure!(!pending && (rule.header.dcerpc || rule.header.smb || rule.header.plain_tcp), "expected DCE/RPC protocol");
                rule.header.dcerpc = true;
                transforms = Transforms::default();
                buffer = Buffer::DceStub;
                pending = true;
                continue;
            }
            if option == "websocket.payload" {
                ensure!(!pending, "unused sticky buffer");
                transforms = Transforms::default();
                pending = true;
                rule.header.websocket = true;
                buffer = Buffer::Websocket(crate::websocket::Part::Payload);
                continue;
            }
            if option.starts_with("ike.") && !option.contains(':') {
                ensure!(!pending, "unused sticky buffer");
                transforms = Transforms::default();
                pending = true;
                rule.header.ike = true;
                selected_at = position + 1;
                buffer = Buffer::Ike(crate::ike::Buffer::parse(option)?);
                continue;
            }
            if matches!(option, "krb5.cname" | "krb5.sname") {
                ensure!(!pending, "unused sticky buffer");
                transforms = Transforms::default();
                pending = true;
                rule.header.krb = true;
                selected_at = position + 1;
                buffer = Buffer::Krb(option == "krb5.cname");
                continue;
            }
            if option.starts_with("ldap.") && !option.contains(':') {
                ensure!(!pending, "unused sticky buffer");
                transforms = Transforms::default();
                pending = true;
                rule.header.ldap = true;
                selected_at = position + 1;
                buffer = Buffer::Ldap(crate::ldap::Buffer::parse(option)?);
                continue;
            }
            if rule.header.enip && (option.starts_with("frame:") || matches!(option, "enip.product_name" | "enip.service_name")) {
                ensure!(!pending, "unused sticky buffer");
                transforms = Transforms::default();
                buffer = match option {
                    "enip.product_name" | "enip.service_name" => Buffer::EnipName(option == "enip.product_name"),
                    "frame:enip.hdr" => Buffer::EnipFrame("hdr"),
                    "frame:enip.data" => Buffer::EnipFrame("data"),
                    "frame:enip.pdu" => Buffer::EnipFrame("pdu"),
                    "frame:enip.cip" => Buffer::EnipFrame("cip"),
                    "frame:enip.enip.item" => Buffer::EnipFrame("enip.item"),
                    _ => bail!("unsupported ENIP frame"),
                };
                pending = true;
                continue;
            }
            if rule.header.rfb && matches!(option, "rfb.name" | "frame:pdu" | "frame:rfb.pdu") {
                ensure!(!pending, "expected RFB content");
                transforms = Transforms::default();
                buffer = if option == "rfb.name" { Buffer::RfbName } else { Buffer::RfbFrame };
                pending = true;
                continue;
            }
            if rule.header.nfs && matches!(option, "file.data" | "file_data" | "file.name") {
                ensure!(!pending, "expected NFS content");
                transforms = Transforms::default();
                selected_at = position + 1;
                buffer = if option == "file.name" { Buffer::NfsName } else { Buffer::Nfs };
                pending = true;
                continue;
            }
            if let Some(name) = option.strip_suffix(".buffer").filter(|&name|
                    name == "template" || crate::template::registered(vars, name).is_some()) {
                ensure!(rule.header.template.as_deref() == Some(name) && !pending, "expected a {name} rule");
                transforms = Transforms::default();
                buffer = Buffer::Template;
                pending = true;
                continue;
            }
            if option == "dnp3.data" {
                ensure!(rule.header.dnp3 && !pending, "expected DNP3 rule");
                transforms = Transforms::default();
                buffer = Buffer::Dnp3;
                pending = true;
                continue;
            }
            if matches!(option, "imap.request" | "imap.response" | "frame:imap.pdu") {
                ensure!((rule.header.imap || proto == Some(Protocol::Tcp)) && !pending, "expected IMAP buffer");
                rule.header.imap = true;
                transforms = Transforms::default();
                selected_at = position + 1;
                buffer = Buffer::Imap(match option {
                    "imap.request" => "request", "imap.response" => "response", _ => "pdu",
                });
                pending = true;
                continue;
            }
            if let Some(proto) = rule.header.datagram {
                use crate::datagram::{Field, Protocol};
                if proto == Protocol::Snmp && matches!(option, "snmp.version" | "snmp.pdu_type" | "snmp.trap_type") {
                    bail!("invalid formatting or malformed option to {option} keyword: '{option}'")
                }
                if let Some(field) = Field::parse(proto, option)? {
                    rule.conditions.push(Condition::Datagram(field));
                    continue;
                }
                let field = match (proto, option) {
                    (Protocol::Ntp, "ntp.reference_id") => Some("reference_id"),
                    (Protocol::Snmp, "snmp.community") => Some("community"),
                    (Protocol::Snmp, "snmp.usm") => Some("usm"),
                    (Protocol::Snmp, "snmp.trap_oid") => Some("trap_oid"),
                    (Protocol::Snmp, "snmp.trap_address") => Some("trap_address"),
                    _ => None,
                };
                if let Some(field) = field {
                    ensure!(!pending, "missing datagram content");
                    transforms = Transforms::default();
                    buffer = Buffer::Datagram(field);
                    pending = true;
                    continue;
                }
            }
            if rule.header.dhcp {
                if let Some(field) = crate::dhcp::Field::parse(option)? {
                    rule.conditions.push(Condition::Dhcp(field));
                    continue;
                }
            }
            if rule.header.sip {
                if let Some(field) = crate::sip::field(option) {
                    ensure!(!pending, "expected SIP content");
                    transforms = Transforms::default();
                    selected_at = position + 1;
                    buffer = Buffer::Sip(field);
                    pending = true;
                    continue;
                }
            }
            if let Some(field) = crate::ssh::Buffer::parse(option) {
                ensure!((rule.header.ssh || proto == Some(Protocol::Tcp)) && !pending, "expected SSH or TCP buffer");
                ensure!(!option.starts_with("ssh.hassh") || !matches!(
                    vars.get("app-layer.protocols.ssh.hassh").map(String::as_str), Some("no" | "false")),
                    "hassh support is not enabled");
                rule.header.ssh = true;
                transforms = Transforms::default();
                buffer = Buffer::Ssh(field);
                pending = true;
                continue;
            }
            if let Some(field) = crate::quic::Field::parse(option).filter(|_| rule.header.quic || option.starts_with("quic.")) {
                ensure!(proto == Some(Protocol::Udp) && !pending, "expected QUIC or UDP buffer");
                match field {
                    crate::quic::Field::Ja3(..) => check_fingerprint(crate::config::JA3, vars)?,
                    crate::quic::Field::Ja4 => check_fingerprint(crate::config::JA4, vars)?,
                    _ => {}
                }
                rule.header.quic = true;
                transforms = Transforms::default();
                selected_at = position + 1;
                buffer = Buffer::Quic(field);
                pending = true;
                continue;
            }
            let selector = option;
            if let Some(field) = crate::tls::Buffer::parse(selector) {
                ensure!(direction.is_none() || field.direction().is_none() || field.direction() == direction,
                    "incompatible TLS buffer direction");
                side = direction;
                if matches!(field, crate::tls::Buffer::Ja4) {
                    ensure!(rule.header.tls, "rule contains conflicting protocols");
                    check_fingerprint(crate::config::JA4, vars)?;
                }
                ensure!((proto == Some(Protocol::Tcp) || (proto.is_none() && matches!(field, crate::tls::Buffer::Ja4 | crate::tls::Buffer::Ja3(..))))
                    && !pending, "expected TLS or TCP buffer");
                if matches!(field, crate::tls::Buffer::Ja3(..)) {
                    check_fingerprint(crate::config::JA3, vars)?;
                }
                if !matches!(field, crate::tls::Buffer::Certs | crate::tls::Buffer::AltName | crate::tls::Buffer::Alpn) {
                    if tls_buffers.contains(&(field, direction)) {
                        let message = format!("Warning: detect: duplicate instance for {} in '{line}'", field.name());
                        log_load(vars, &message)?;
                    } else {
                        tls_buffers.push((field, direction));
                    }
                }
                rule.header.tls = true;
                buffer = Buffer::Tls(field);
                selected_at = position + 1;
                transforms = Transforms::default();
                pending = true;
                continue;
            }
            if (rule.header.smtp || smtp_port) && matches!(option, "file.data" | "file_data" | "file.name") {
                rule.header.smtp = true;
                smtp_request |= direction.is_none();
                ensure!(!pending, "unused sticky buffer");
                transforms = Transforms::default();
                selected_at = position + 1;
                buffer = Buffer::Email(if option == "file.name" { "file.name" } else { "file.data" });
                pending = true;
                continue;
            }
            if let Some(mut field) = crate::http::Buffer::parse(selector) {
                if field == crate::http::Buffer::Start {
                    if rule.h2_global.is_some() {
                        let proto = if rule.header.doh2 { "doh2" } else { "http2" };
                        return Err(content::invalid("detect-parse", format!("can't set rule app proto to failed: already set to {proto}")))
                    }
                    ensure!(rule.header.http_version != Some(2), "http.start requires HTTP/1");
                    rule.header.http_version = Some(1);
                }
                selected_at = position + 1;
                file_instance = if matches!(selector, "file.data" | "file_data") {
                    rule.conditions.len() + 1
                } else { 0 };
                rule.http_selector |= file_instance == 0 && field != crate::http::Buffer::Filename;
                if matches!(selector, "file.data" | "file_data") &&
                        (direction == Some(false) || (direction.is_none() && request) || (direction.is_none() &&
                         rule.conditions.iter().any(|c| matches!(c, Condition::Reverse(false))))) {
                    field = crate::http::Buffer::Upload;
                }
                ensure!(direction.is_none() || field.direction().is_none() || field.direction() == direction,
                    "incompatible HTTP buffer direction");
                side = direction;
                ensure!(!pending && (rule.header.http || !rule.app_protocol()),
                    "conflicting HTTP inspection buffer");
                if matches!(field, crate::http::Buffer::Message(_) | crate::http::Buffer::Stream) {
                    ensure!(field != crate::http::Buffer::Stream || rule.action == Action::Alert,
                        "only alert actions supported on HTTP/1 stream frames");
                    ensure!(rule.header.http_version != Some(2), "expected HTTP/1 frame");
                    rule.header.http_version = Some(1);
                }
                if option.starts_with("http2.") { rule.header.http_version = Some(2); }
                rule.header.http = true;
                if matches!(option, "http_method" | "http_uri" | "http_raw_uri" | "http_host" |
                    "http_header" | "http_raw_header" | "http_stat_msg" | "http_client_body" | "http_server_body" | "http_raw_host" | "http_user_agent" | "http_stat_code" | "http_cookie") {
                    let Some(Condition::Content(content)) = rule.conditions.last_mut() else {
                        bail!("legacy HTTP modifier requires content");
                    };
                    ensure!(!content.rawbytes, "rawbytes cannot be combined with HTTP modifiers");
                    ensure!(rule.header.http_version != Some(2), "legacy HTTP modifier requires HTTP/1");
                    rule.header.http_version = Some(1);
                    content.buffer = Buffer::Http(field);
                    buffer = Buffer::Payload;
                } else {
                    transforms = Transforms::default();
                    buffer = Buffer::Http(field);
                    pending = true;
                }
                continue;
            }
            if pending && (option == "absent" || option.split_once(':').is_some_and(|(name, arg)|
                    name == "absent" && arg.trim() == "or_else")) {
                ensure!(buffer.transformable() && !buffer.is_frame() && !or_absent,
                    "absent requires an inspection buffer");
                if option == "absent" {
                    let mut test = Content::new(buffer, Vec::new());
                    if buffer.multi_record() { test.record_instance = selected_at; }
                    if matches!(buffer, Buffer::Http(_)) { test.file_instance = file_instance; }
                    if matches!(buffer, Buffer::Http(_) | Buffer::Tls(_) | Buffer::FileMagic) { test.side = side; }
                    test.transforms = transforms.clone();
                    test.presence = Presence::Absent;
                    rule.conditions.push(Condition::Content(test));
                    pending = false;
                } else {
                    or_absent = true;
                }
                continue;
            }
            if option == "bypass" {
                ensure!(matches!(proto, None | Some(Protocol::Tcp | Protocol::Udp)) &&
                    matches!(action, Action::Alert | Action::Pass) && !rule.bypass,
                    "expected TCP or UDP bypass");
                rule.bypass = true;
                continue;
            }
            if option == "sameip" {
                rule.conditions.push(Condition::Ip(ip::Field::SameIp));
                continue;
            }
            if option == "noalert" {
                rule.clear_alert();
                continue;
            }
            if option == "prefilter" {
                use analysis::Keyword;
                match rule.conditions.last() {
                    Some(Condition::Session(_)) => bail!("prefilter is not supported for tcp.session"),
                    Some(Condition::Window(_)) => bail!("prefilter is not supported for tcp.window"),
                    _ => (),
                }
                if rule.header.protocols.is_empty() && rule.header.sizes.is_empty() {
                    if flow_seen && rule.conditions.iter().all(|c| matches!(c, Condition::Reverse(_))) {
                        ensure!(rule.header.flow.required(), "no flow test to prefilter");
                        rule.keyword_prefilter = Some(Keyword::Flow);
                        continue
                    }
                    if let Some(keyword) = rule.conditions.last().and_then(Keyword::from_condition) {
                        rule.keyword_prefilter = Some(keyword);
                        continue
                    }
                }
                if let Some(Condition::Elephant(_, explicit)) = rule.conditions.last_mut() {
                    *explicit = true;
                    continue
                }
                if !rule.header.sizes.is_empty() && rule.conditions.last().is_none_or(|c| !matches!(c, Condition::Content(_))) {
                    rule.keyword_prefilter = Some(Keyword::StreamSize);
                    continue
                }
                if let Some(test) = rule.header.protocols.last() {
                    test.prefilter()?;
                    rule.keyword_prefilter = Some(Keyword::AppProtocol);
                }
            }
            if option == "prefilter" || key == "fast_pattern" {
                ensure!(key != "fast_pattern" || !transforms.decode.is_some_and(|d| d.legacy),
                    "fast_pattern cannot be used with base64_data");
                if transforms.dynamic() {
                    dynamic_prefilter = true;
                    continue;
                }
                // A size or PCRE test after the literal does not change
                // which pattern can be selected for the prefilter.
                if key == "fast_pattern" && args.trim().is_empty() {
                    ensure!(!rule.conditions.iter().any(|c| matches!(c, Condition::Content(c) if c.fast_pattern)),
                        "multiple fast_pattern modifiers");
                }
                if let Some(content) = last_literal(&mut rule.conditions) {
                    content::fast_pattern(content, args.trim(), option == "prefilter")?;
                    rule.fast_pattern_only |= content.only;
                } else {
                    ensure!(option == "prefilter" && (!rule.conditions.is_empty() || rule.keyword_prefilter.is_some() ||
                        flow_seen || rule.vars.reads_flow() || !rule.header.reputation.is_empty() ||
                        !rule.stream_events.empty() || rule.needs_decoder_events()), "prefilter requires a preceding test");
                }
                continue;
            }
            if let Some((kind, field)) = crate::dns_detect::Buffer::parse(option) {
                ensure!(!pending &&
                    ((rule.header.doh2 && kind == crate::dns::Kind::Dns) || rule.header.dns == Some(kind) || (rule.header.dns.is_none() &&
                    !rule.app_protocol() && matches!(proto, None | Some(Protocol::Tcp | Protocol::Udp)))),
                    "expected matching DNS protocol and content");
                if !rule.header.doh2 { rule.header.dns = Some(kind); }
                buffer = Buffer::Dns(field);
                selected_at = position + 1;
                transforms = Transforms::default();
                pending = true;
                continue;
            }
            if matches!(option, "ipv4.hdr" | "ipv6.hdr") {
                ensure!(!pending && !rule.app_protocol(), "expected packet header buffer");
                buffer = Buffer::IpHeader(option == "ipv6.hdr");
                pending = true;
                transforms = Transforms::default();
                continue;
            }
            if option == "sctp.chunk_data" && proto == Some(Protocol::Sctp) {
                ensure!(!pending, "expected content");
                buffer = Buffer::SctpData;
                transforms = Transforms::default();
                pending = true;
                continue;
            }
            if matches!(option, "ether.hdr" | "icmpv4.hdr" | "icmpv6.hdr" | "tcp.hdr" | "udp.hdr" | "sctp.hdr" | "igmp.hdr") {
                // The protocol qualifier may be broader than a sticky
                // buffer. Keep the buffer's own protocol through inspection.
                let kind = match option {
                    "icmpv4.hdr" => Some(Protocol::Icmp),
                    "icmpv6.hdr" => Some(Protocol::Icmp6),
                    "sctp.hdr" => Some(Protocol::Sctp),
                    "igmp.hdr" => Some(Protocol::Igmp),
                    "tcp.hdr" => Some(Protocol::Tcp),
                    "udp.hdr" => Some(Protocol::Udp),
                    _ => None,
                };
                ensure!(name != "tcp-stream" && (generic_ip || kind.is_none() || proto == kind ||
                    option == "sctp.hdr" || (name == "icmp" && kind == Some(Protocol::Icmp6))),
                    "wrong sticky buffer for protocol");
                ensure!(!pending, "expected content");
                buffer = Buffer::Header(kind);
                transforms = Transforms::default();
                pending = true;
                continue;
            }
            if matches!(option, "startswith" | "endswith" | "nocase" | "rawbytes") {
                let content = last_literal(&mut rule.conditions)
                    .with_context(|| format!("{option} requires content"))?;
                match option {
                    "rawbytes" => {
                        ensure!(matches!((buffer, content.buffer), (Buffer::Payload, Buffer::Payload)) &&
                            !content.rawbytes && content.transforms == Transforms::default(),
                            "rawbytes requires an unmodified payload buffer");
                        content.rawbytes = true;
                    }
                    "startswith" => {
                        ensure!(!(content.only || content.fast_pattern && content.negative),
                            "startswith conflicts with fast_pattern");
                        content.start = true;
                    }
                    "endswith" => content.end = true,
                    _ => content.nocase = true,
                }
                continue;
            }
            if option == "pcrexform" {
                bail!("invalid formatting or malformed option to pcrexform keyword: 'pcrexform'");
            }
            let (name, value) = option.split_once(':').with_context(|| format!("expected keyword:value for {option}"))?;
            let v = value.trim();
            match name.trim() {
                "tag" => rule.tags.push(crate::tag::Tag::parse(v)?),
                "lua" => {
                    ensure!(rule.script.is_none() && packet_hook.is_none() && !pending && action != Action::Pass,
                        "unsupported lua rule placement");
                    rule.script = Some(crate::lua::Script::detection(v, vars, dir, &mut catalog.sets,
                        &byte_names, &catalog.names)?);
                }
                "luaxform" => {
                    ensure!(pending && matches!(buffer, Buffer::Http(_) | Buffer::Dns(_) | Buffer::Address(_)),
                        "expected a supported buffer for luaxform");
                    transforms.push(Step::Lua(crate::lua::Script::transform(v, vars, dir, &mut catalog.sets)?))?;
                }
                "xor" => {
                    ensure!(matches!(buffer, Buffer::Http(_)), "expected an HTTP inspection buffer for xor");
                    transforms.push(Step::Xor(xor::Transform::parse(v, &byte_names, &byte_widths)?))?;
                    pending = true;
                }
                "pcrexform" => {
                    ensure!(can_transform && buffer.transformable(), "expected a sticky buffer for pcrexform");
                    let expr = v.strip_prefix('"').and_then(|s| s.strip_suffix('"'))
                        .context("invalid formatting to pcrexform keyword")?;
                    let pattern = pcre::compile(expr, "", true, vars)?;
                    ensure!(pattern.captures_len() == 2, "expected one pcrexform capture");
                    transforms.push(Step::Extract(std::sync::Arc::new(Extraction { source: expr.into(), pattern })))?;
                    pending = true;
                }
                "subslice" => {
                    ensure!(can_transform && buffer.transformable(), "subslice requires a sticky buffer");
                    transforms.push(Step::Slice(parse_subslice(v).map_err(anyhow::Error::msg)?))?;
                    pending = true;
                }
                "igmp.type" if proto == Some(Protocol::Igmp) =>
                    rule.conditions.push(Condition::IgmpType(Comparison::parse(v)?)),
                "sctp.chunk_type" | "sctp.chunk_cnt" | "sctp.vtag" if proto == Some(Protocol::Sctp) =>
                    rule.conditions.push(Condition::Sctp(crate::sctp::Field::parse(name.trim(), v)?)),
                "decode-event" | "engine-event" | "stream-event" => rule.add_event(name.trim(), v, catalog)?,
                "requires" => ensure!(requires::available(v, vars, &catalog.keywords)?, "unmet rule requirements"),
                "frame" if rule.header.tls || v.starts_with("tls.") => {
                    ensure!(rule.header.tls && proto == Some(Protocol::Tcp) && !pending &&
                        rule.tls_frame.is_none() && rule.conditions.iter().all(|c| matches!(c,
                            Condition::Reverse(_) | Condition::Established(_))), "expected one TLS frame selector");
                    rule.header.tls = true;
                    let kind = v.strip_prefix("tls.").unwrap_or(v);
                    rule.tls_frame = Some(crate::tls::frames::TYPES.iter().copied()
                        .find(|&s| s == kind).context("unknown TLS frame")?);
                    transforms = Transforms::default();
                    buffer = Buffer::Payload;
                    pending = true;
                }
                "frame" if rule.header.smb || v.starts_with("smb.") => {
                    ensure!(!pending && (rule.header.smb || rule.header.plain_tcp), "expected SMB frame");
                    rule.header.smb = true;
                    transforms = Transforms::default();
                    let kind = v.strip_prefix("smb.").unwrap_or(v);
                    buffer = Buffer::Smb(crate::smb::frames::TYPES.iter().copied()
                        .find(|&s| s == kind).context("unknown SMB frame")?);
                    pending = true;
                }
                "frame" if rule.header.telnet || v.starts_with("telnet.") => {
                    ensure!(!pending, "unused sticky buffer");
                    transforms = Transforms::default();
                    pending = true;
                    rule.header.telnet = true;
                    let kind = v.strip_prefix("telnet.").unwrap_or(v);
                    buffer = Buffer::Telnet(["stream", "pdu", "data", "ctl"].into_iter()
                        .find(|&s| s == kind).context("unknown Telnet frame")?);
                }
                "frame" if rule.header.websocket || v.starts_with("websocket.") => {
                    ensure!(!pending, "unused sticky buffer");
                    transforms = Transforms::default();
                    pending = true;
                    rule.header.websocket = true;
                    buffer = Buffer::Websocket(crate::websocket::Part::frame(v)?);
                }
                "frame" if rule.header.ssh => {
                    ensure!(!pending && rule.ssh_frame.is_none(), "expected one SSH frame selector");
                    rule.ssh_frame = Some(match v.strip_prefix("ssh.").unwrap_or(v) {
                        "record.hdr" => "record.hdr",
                        "record.data" => "record.data",
                        "record.pdu" => "record.pdu",
                        _ => bail!("unsupported SSH frame"),
                    });
                    pending = true;
                }
                "bsize" if rule.ssh_frame.is_some() => {
                    rule.conditions.push(Condition::SshSize(Comparison::parse_bound(v, u64::MAX)?));
                    pending = false;
                }
                "frame" if rule.header.nfs || v.starts_with("nfs.") => {
                    ensure!(!pending && rule.nfs_frame.is_none() && (rule.header.nfs || rule.header.plain_tcp ||
                        proto == Some(Protocol::Udp)), "expected one NFS frame selector");
                    let types = crate::nfs::frames::TYPES;
                    let local = v.strip_prefix("nfs.").unwrap_or(v);
                    rule.nfs_frame = Some(types.iter().copied().find(|&kind| local == kind)
                        .context("unknown NFS frame")?);
                    rule.header.nfs = true;
                    buffer = Buffer::Payload;
                    transforms = Transforms::default();
                    pending = true;
                }
                "bsize" if rule.nfs_frame.is_some() || frame_filter.is_some() || rule.tls_frame.is_some() ||
                        rule.smtp_frame.is_some() || rule.dns_frame || buffer.is_frame() => {
                    rule.conditions.push(Condition::FrameSize(buffer, Comparison::parse_bound(v, u64::MAX)?));
                    pending = false;
                }
                "frame" if rule.header.dcerpc => {
                    ensure!(!pending, "expected frame content");
                    transforms = Transforms::default();
                    buffer = Buffer::DceFrame(match v.strip_prefix("dcerpc.").unwrap_or(v) {
                        "hdr" => "hdr", "pdu" => "pdu", "data" => "data",
                        _ => bail!("unsupported DCE/RPC frame"),
                    });
                    pending = true;
                }
                "frame" if rule.header.smtp => {
                    ensure!(rule.smtp_frame.is_none(), "duplicate SMTP frame");
                    rule.smtp_frame = Some(match v {
                        "smtp.command_line" | "command_line" => "command_line",
                        "smtp.response_line" | "response_line" => "response_line",
                        "smtp.data" | "data" => "data",
                        "smtp.stream" | "stream" => "stream",
                        _ => bail!("unknown SMTP frame"),
                    });
                }
                "frame" if matches!(v, "dns.pdu" | "mdns.pdu" | "llmnr.pdu") &&
                        (rule.header.dns.is_some() || matches!(proto, Some(Protocol::Tcp | Protocol::Udp))) => {
                    let kind = crate::dns::Kind::parse(v.trim_end_matches(".pdu")).unwrap();
                    ensure!(!pending && rule.header.dns.is_none_or(|k| k == kind) &&
                        (kind != crate::dns::Kind::Mdns || proto != Some(Protocol::Tcp)), "expected DNS frame alert");
                    rule.header.dns = Some(kind);
                    rule.dns_frame = true;
                    buffer = Buffer::Payload;
                    pending = true;
                }
                "frame" if rule.header.http_version == Some(2) => {
                    use crate::http2::Section;
                    ensure!(rule.frame.is_none() && !pending, "expected one frame selector");
                    let prefix = if rule.header.doh2 { "doh2." } else { "http2." };
                    let section = match v.strip_prefix(prefix).unwrap_or(v) {
                        "hdr" => Section::Header,
                        "data" => Section::Data,
                        "pdu" => Section::Pdu,
                        _ => bail!("unsupported HTTP/2 frame"),
                    };
                    rule.frame = Some(section);
                    transforms = Transforms::default();
                    buffer = Buffer::Http(crate::http::Buffer::Frame(section));
                    pending = true;
                }
                // Capturing a flow variable from individual HTTP/2
                // headers uses the per-header callback. Ordinary PCREs
                // use the same sticky-buffer cursor as content.
                "pcre" if rule.header.http_version == Some(2) && v.contains(",flow:") &&
                        !matches!(buffer, Buffer::Dns(_)) => {
                    use crate::http::Buffer::{RequestHeader, ResponseHeader};
                    ensure!(matches!(buffer, Buffer::Http(RequestHeader | ResponseHeader)) &&
                        transforms == Transforms::default(),
                        "expected HTTP/2 header");
                    let (expr, capture) = v.rsplit_once(",flow:").map_or((v, None), |(s, name)| (s, Some(name)));
                    let expr = expr.trim_matches('"').strip_prefix('/').context("expected /pattern/")?;
                    let (expr, flags) = expr.rsplit_once('/').context("missing pattern terminator")?;
                    ensure!(flags.is_empty() || flags == "i", "unsupported regex flags");
                    let pattern = pcre::compile(expr, flags, capture.is_some(), vars)?;
                    if let Some(name) = capture {
                        ensure!(!name.is_empty() && name.len() <= 255 && pattern.captures_len() == 2,
                            "expected one named flow capture");
                        catalog.names.register(analysis::Kind::FlowVar, name);
                    }
                    rule.conditions.push(Condition::HeaderPattern {
                        response: matches!(buffer, Buffer::Http(ResponseHeader)),
                        pattern, capture: capture.map(str::to_owned),
                    });
                    pending = false;
                }
                "pcre" => {
                    let negative = v.starts_with('!');
                    let expr = v.strip_prefix('!').unwrap_or(v).trim_matches('"');
                    let expr = expr.strip_prefix('/').or_else(|| expr.strip_prefix("^/")).context("expected /pattern/")?;
                    let (expr, flags) = expr.rsplit_once('/').context("missing pattern terminator")?;
                    let (flags, targets) = flags.split_once(',').map_or((flags, None), |(f, t)| (f, Some(t)));
                    let relative = flags.contains('R');
                    let (field, legacy) = pcre::buffer(buffer, flags)?;
                    // A legacy modifier selects a field for this pattern
                    // only. Unlike a sticky buffer it provides no cursor.
                    if relative && legacy && matches!(buffer, Buffer::Payload) &&
                            !sequence::pcre_anchor(&rule.conditions, field, 0) {
                        return Err(content::invalid("detect-pcre", "pcre with /R (relative) needs preceding match in the same buffer"))
                    }
                    rule.rawbytes_pcre |= flags.contains('B');
                    if let Buffer::Http(_) = field {
                        ensure!(rule.header.http || !rule.app_protocol(), "conflicting HTTP regex");
                        rule.header.http = true;
                        if legacy { rule.header.http_version = Some(1); }
                    }
                    let pattern = pcre::compile(expr, flags, targets.is_some(), vars)?;
                    let named = pattern.capture_names().skip(1).flatten().filter_map(|name| {
                        let (scope, key) = name.split_once('_')?;
                        matches!(scope, "flow" | "pkt" | "alert").then(|| format!("{scope}:{key}"))
                    }).collect::<Vec<_>>().join(",");
                    if let Some(targets) = targets.or_else(|| (!named.is_empty()).then_some(named.as_str())) {
                        let source = match field {
                            Buffer::Payload if !relative => None,
                            Buffer::Http(f) if !relative || f == crate::http::Buffer::Headers => Some(f),
                            _ => bail!("unsupported capture buffer"),
                        };
                        ensure!((rule.header.http || (!rule.app_protocol() && source.is_none())) &&
                            !negative && rule.captures.is_none(), "unsupported capture buffer");
                        let mut captures = crate::variables::Captures::new(pattern.clone(), targets, source)?;
                        if relative {
                            let Some(Condition::Content(anchor)) = rule.conditions.last() else {
                                bail!("relative header capture needs content");
                            };
                            ensure!(!anchor.bytes.is_empty() && !anchor.negative && !anchor.nocase &&
                                matches!(anchor.buffer, Buffer::Http(crate::http::Buffer::Headers)),
                                "expected literal header anchor");
                            captures.anchor = Some(anchor.bytes.clone());
                        }
                        captures.register(&catalog.names);
                        rule.captures = Some(Box::new(captures));
                    }
                    let mut content = Content::new(field, Vec::new());
                    if field.multi_record() { content.record_instance = selected_at; }
                    content.negative = negative;
                    content.nocase = flags.contains('i');
                    if relative && (!matches!(field, Buffer::Tls(_)) ||
                            rule.conditions.iter().any(|c| matches!(c, Condition::Content(_)))) {
                        content.modifiers.get_or_insert_with(Default::default).set("distance", "0", &byte_names)?;
                    }
                    content.transforms = transforms.clone();
                    content.side = side;
                    if matches!(content.buffer, Buffer::Http(_)) { content.file_instance = file_instance; }
                    if std::mem::take(&mut or_absent) { content.presence = Presence::OrElse; }
                    // Literal stream patterns have a finite overlap, so the
                    // ordinary stream matcher can deliver them on ACK or EOF.
                    if matches!(field, Buffer::Payload) && !negative && !relative &&
                            flags.chars().all(|ch| matches!(ch, 'i' | 'O')) && !expr.is_empty() && expr.bytes().all(|b| b.is_ascii_alphanumeric()) {
                        content.literal_pcre = true;
                        content.bytes = expr.as_bytes().to_vec();
                        content.nocase = flags.contains('i');
                    } else {
                        content.pattern = Some(Box::new(pattern));
                    }
                    rule.conditions.push(Condition::Content(content));
                    pending = false;
                }
                "filesize" if rule.header.http || rule.header.plain_tcp || paired_tcp || rule.header.smb ||
                        rule.header.transfer || rule.header.smtp || rule.header.nfs => {
                    if rule.header.plain_tcp || paired_tcp { rule.header.http = true; }
                    let both = flow_seen && flow_direction.is_none();
                    let (direction, cmp) = direction::setup(v, false, rule.header.paired,
                        &mut flow_direction, &mut rule.conditions)?;
                    if both && direction.is_some() {
                        return Err(content::invalid("detect-parse", "contradictory directions"))
                    }
                    smtp_request |= direction.is_none();
                    let reverse = direction.or(flow_direction);
                    rule.conditions.push(Condition::FileSize(reverse, Comparison::parse_bound(cmp.trim(), u64::MAX)?));
                }
                "urilen" if proto.is_none_or(|p| p == Protocol::Tcp) => {
                    let (_, test) = crate::detect::uri::detect_parse_urilen(v).ok().context("invalid urilen")?;
                    let field = if test.raw_buffer { crate::http::Buffer::RawUri } else { crate::http::Buffer::Uri };
                    rule.header.http = true;
                    rule.http_selector = true;
                    rule.conditions.push(Condition::BufferSize(field, test.du16.widen(), Transforms::default(), LengthKeyword::Uri));
                }
                "ftpdata_command" if rule.header.transfer => {
                    ensure!(matches!(v, "retr" | "stor" | "stou" | "appe" | "nlst" | "list" | "mlsd"),
                        "unknown FTP transfer command");
                    rule.ftp_command = Some(v.to_ascii_uppercase());
                }
                "filename" | "fileext" if rule.header.http || rule.header.plain_tcp || rule.header.smtp => {
                    use crate::http::Buffer::{Filename, Extension};
                    let field = if name.trim() == "filename" { Filename } else { Extension };
                    let quoted;
                    let value = if v.starts_with(['"', '!']) { v } else {
                        quoted = format!("\"{v}\"");
                        &quoted
                    };
                    let target = if rule.header.smtp {
                        smtp_request = true;
                        Buffer::Email(if field == Extension { "file.ext" } else { "file.name" })
                    } else {
                        rule.header.http = true;
                        Buffer::Http(field)
                    };
                    let mut content = Content::parse(value, target)?;
                    content.nocase = true;
                    if field == Extension { content.start = true; content.end = true; }
                    rule.conditions.push(Condition::Content(content));
                }
                "filename" | "fileext" if rule.header.transfer => {
                    let mut content = Content::parse(v, Buffer::Ftp(if name.trim() == "filename" { "name" } else { "ext" }))?;
                    content.nocase = true;
                    if name.trim() == "fileext" { content.start = true; content.end = true; }
                    rule.conditions.push(Condition::Content(content));
                }
                "ftp.mode" if rule.header.ftp => rule.conditions.push(Condition::FtpMode(match v {
                    "active" => true, "passive" => false, _ => bail!("error parsing signature: invalid FTP mode"),
                })),
                "ftp.reply_received" if rule.header.ftp => rule.conditions.push(Condition::FtpReceived(match v {
                    "yes" | "on" => true, "no" | "off" => false, _ => bail!("error parsing signature: invalid FTP reply_received"),
                })),
                "ftp.dynamic_port" if rule.header.ftp =>
                    rule.conditions.push(Condition::FtpPort(Comparison::parse_bound(v, 65535)?)),
                "dcerpc.iface" | "dce_iface" | "dcerpc.opnum" | "dce_opnum" => {
                    ensure!(rule.header.dcerpc || rule.header.smb || rule.header.plain_tcp, "expected DCE/RPC protocol");
                    rule.header.dcerpc = true;
                    let condition = if name.trim().ends_with("iface") {
                        Condition::DceIface(crate::dcerpc::detect::parse_iface_data(v)
                            .map_err(|_| anyhow::anyhow!("invalid DCE/RPC interface"))?)
                    } else {
                        Condition::DceOp(crate::dcerpc::detect::parse_opnum_data(v)
                            .map_err(|_| anyhow::anyhow!("invalid DCE/RPC operation number"))?)
                    };
                    rule.conditions.push(condition);
                }
                "rfb.sectype" if rule.header.rfb =>
                    rule.conditions.push(Condition::RfbType(crate::uint::detect_parse_uint(v).ok()
                        .context("invalid RFB security type")?.1)),
                "rfb.secresult" if rule.header.rfb =>
                    rule.conditions.push(Condition::RfbResult(crate::rfb::detect::result(v)
                        .context("invalid RFB security result")?)),
                "bsize" if matches!(buffer, Buffer::DceStub) && transforms.is_empty() => {
                    rule.conditions.push(Condition::DceSize(Comparison::parse_bound(v, u64::MAX)?));
                    pending = false;
                }
                "nfs.version" | "nfs_version" | "nfs_procedure" if rule.header.nfs => {
                    rule.conditions.push(Condition::Nfs(crate::nfs::Field::parse(name, v)?));
                }
                key if key.starts_with("websocket.") => {
                    rule.header.websocket = true;
                    rule.conditions.push(Condition::Websocket(crate::websocket::Field::parse(key, v)?));
                }
                key if key.starts_with("ike.") => {
                    rule.header.ike = true;
                    rule.conditions.push(Condition::Ike(crate::ike::Field::parse(key, v)?));
                }
                key if matches!(key, "krb5_msg_type" | "krb5_err_code" | "krb5.ticket_encryption") => {
                    rule.header.krb = true;
                    rule.conditions.push(Condition::Krb(crate::krb::Field::parse(key, v)?));
                }
                key if key.starts_with("ldap.") => {
                    rule.header.ldap = true;
                    rule.conditions.push(Condition::Ldap(crate::ldap::Field::parse(key, v)?));
                }
                "bsize" if matches!(buffer, Buffer::EnipFrame(_)) => {
                    let Buffer::EnipFrame(kind) = buffer else { unreachable!() };
                    rule.conditions.push(Condition::EnipSize(kind, Comparison::parse_bound(v, u64::MAX)?));
                    pending = false;
                }
                key if key.starts_with("enip.") || matches!(key, "enip_command" | "cip_service") => {
                    ensure!(rule.header.enip || !rule.app_protocol(), "conflicting application protocols");
                    rule.header.enip = true;
                    rule.conditions.push(Condition::Enip(crate::enip::Field::parse(key, v)?));
                }
                key if rule.header.modbus && (key == "modbus" || key.starts_with("modbus.")) => {
                    rule.conditions.push(Condition::Modbus(crate::modbus::Field::parse(key, v)?));
                }
                "dnp3_func" | "dnp3.func" | "dnp3_obj" | "dnp3.obj" |
                "dnp3_ind" | "dnp3.ind" if rule.header.dnp3 => {
                    let key = crate::keywords::canonical(name).unwrap_or(name);
                    match crate::dnp3::Field::parse(key, v) {
                        Ok(test) => rule.conditions.push(Condition::Dnp3(test)),
                        // DetectDNP3ObjSetup returns success without appending
                        // a matcher on invalid group/variation. Make the
                        // resulting unfiltered object selection visible.
                        Err(error) if key == "dnp3_obj" => {
                            let warning = format!("Warning: detect-dnp3: {error}, ignoring {name}:{v} object filter");
                            eprintln!("{warning}");
                            log_load(vars, &warning)?;
                        }
                        Err(error) => return Err(error),
                    }
                }
                key @ ("filemd5" | "filesha1" | "filesha256")
                    if rule.header.smtp || rule.header.http || rule.header.transfer ||
                        proto.is_none() || rule.header.plain_tcp => {
                    if !rule.header.smtp && !rule.header.transfer { rule.header.http = true; }
                    rule.conditions.push(Condition::FileHash(FileHash::parse(dir, key, v)?));
                }
                key if key.starts_with("http2.") => {
                    ensure!(proto == Some(Protocol::Tcp), "expected HTTP/2 or TCP");
                    rule.header.http_version = Some(2);
                    rule.header.http = true;
                    rule.conditions.push(Condition::Http2(crate::http2::Test::parse(key, v)?));
                }
                "tcp.session" if proto == Some(Protocol::Tcp) => {
                    ensure!(rule.header.ip_protocols.as_ref().is_none_or(|set| set.contains(6)),
                        "tcp.session requires a TCP rule");
                    rule.conditions.push(Condition::Session(session_phases(v)?));
                }
                "tcp.mss" | "tcp.window" | "window" if proto == Some(Protocol::Tcp) => {
                    let (_, test) = crate::uint::detect_parse_uint(v)
                        .map_err(|_| anyhow::anyhow!("invalid {name}"))?;
                    rule.conditions.push(if name.trim() == "tcp.mss" { Condition::Mss(test) }
                        else { Condition::Window(test) });
                }
                "tcp.wscale" if proto == Some(Protocol::Tcp) =>
                    rule.conditions.push(Condition::WindowScale(Comparison::parse_bound(v, 255)?)),
                "tcp.flags" | "flags" if proto == Some(Protocol::Tcp) || rule.app_protocol() => {
                    rule.header.proto = Some(Protocol::Tcp);
                    ensure!(v.bytes().any(|b| b.is_ascii_alphanumeric()), "missing flags");
                    let test = crate::detect::tcp::tcp_flags_parse(v).context("invalid tcp.flags")?;
                    rule.conditions.push(Condition::Flags(test));
                }
                "l3_proto" => {
                    let ipv6 = match v.to_ascii_lowercase().as_str() {
                        "ip4" | "ipv4" => false,
                        "ip6" | "ipv6" => true,
                        _ => bail!("invalid l3 proto: {v}"),
                    };
                    ensure!(rule.header.ipv6.is_none_or(|prev| prev == ipv6), "conflicting l3 proto specified");
                    rule.header.ipv6 = Some(ipv6);
                }
                "ipv4-csum" | "icmpv4-csum" | "icmpv6-csum" | "tcpv4-csum" | "tcpv6-csum" |
                "udpv4-csum" | "udpv6-csum" | "igmp-csum" | "id" | "fragbits" | "fragoffset" |
                "tos" | "icmpv6.mtu" => rule.conditions.push(Condition::Ip(ip::Field::parse(name.trim(), v)?)),
                "dsize" if rule.h2_global.is_some() =>
                    return Err(content::invalid("detect-parse", "can't use packet keywords in an app hook rule.")),
                "dsize" if rule.app_phase.is_some() || firewall_request.is_some() => bail!("can't use packet keywords in an app hook rule."),
                "flowvar" | "pktvar" => {
                    let test = Variable::parse(name.trim() == "pktvar", v)?;
                    let kind = if test.packet { analysis::Kind::PacketVar } else { analysis::Kind::FlowVar };
                    catalog.names.register(kind, &test.name);
                    rule.conditions.push(Condition::Variable(test));
                }
                "nfq_set_mark" => rule.mark.combine(crate::verdict::Mark::parse(v)?),
                "replace" => {
                    ensure!(!v.starts_with('!'), "cannot negate replacement string");
                    if !vars.contains_key("engine.queue-mode") {
                        eprintln!("Warning: detect-replace: Can't use 'replace' keyword in non IPS mode: {line}");
                        continue;
                    }
                    let bytes = Content::parse(v, Buffer::Payload)?.bytes;
                    let content = last_literal(&mut rule.conditions).context("replace needs preceding content")?;
                    ensure!(matches!(content.buffer, Buffer::Payload) && !content.negative &&
                        content.transforms == Transforms::default() && content.replacement.is_none(),
                        "replace needs positive raw packet content");
                    ensure!(content.bytes.len() == bytes.len(), "content and replace lengths differ");
                    content.replacement = Some(bytes.into());
                    rule.replaces = true;
                }
                "config" => rule.config = rule.config.max(config::PostMatch::parse(v)?),
                "rpc" => rule.conditions.push(Condition::Rpc(rpc::Call::parse(v)?)),
                "dsize" => rule.conditions.push(Condition::Size(Comparison::parse_bound(v, 65535)?)),
                "geoip" => bail!("no GeoIP support built in, needed for geoip keyword"),
                "template" if firewall_request.is_some() =>
                    bail!("can't use packet keywords in an app hook rule."),
                "template" => rule.conditions.push(Condition::Template(
                    crate::uint::detect_parse_uint(v).ok().context("invalid template")?.1)),
                "ttl" => rule.conditions.push(Condition::Ttl(Comparison::parse_bound(v, 255)?)),
                "ipopts" => {
                    let kind = ip::OPTIONS.iter().find(|(s, _)| s.eq_ignore_ascii_case(v))
                        .with_context(|| format!("unsupported IP option {v}"))?.1;
                    rule.conditions.push(Condition::IpOption(kind));
                }
                "vlan.layers" => rule.conditions.push(Condition::VlanCount(Comparison::parse_bound(v, 3)?)),
                "vlan.id" => {
                    let test = crate::detect::vlan::detect_parse_vlan_id(v).context("invalid VLAN id or layer")?;
                    rule.conditions.push(Condition::Vlan(test));
                }
                "app-layer-protocol" => {
                    // This keyword runs on the packet before transaction
                    // inspection. It can precede a protocol buffer, but
                    // cannot be added once a specific parser was selected.
                    ensure!(!rule.header.pkthdr && (!rule.app_protocol() || rule.generic_data() ||
                        inferred_at.is_some_and(|first| position < first)),
                        "app-layer-protocol requires a packet rule");
                    let test = crate::app_proto::Test::parse_with(v, &rule.header.protocols, vars)?;
                    rule.header.protocols.push(test);
                }
                "smb.version" if rule.header.smb => {
                    ensure!(rule.smb_version.is_none(), "Can't use 2 or more smb.version declarations");
                    rule.smb_version = Some(crate::smb::version::parse_version_data(v)
                        .map_err(|_| anyhow::anyhow!("invalid SMB version"))?);
                }
                "threshold" | "detection_filter" => {
                    let filter = crate::threshold::Filter::parse(v, name.trim() == "detection_filter")?;
                    if filter.unique_ports() {
                        ensure!(rule.app_protocol() || matches!(rule.header.proto, Some(Protocol::Tcp | Protocol::Udp | Protocol::Sctp)),
                            "detection_filter unique_on requires protocol tcp/udp/sctp");
                    }
                    if let Some(current) = &mut rule.threshold {
                        ensure!(!matches!(buffer, Buffer::Payload), "multiple \"threshold\" options are not allowed in the same rule");
                        current.append(filter);
                    } else {
                        rule.threshold = Some(filter);
                    }
                }
                "hostbits" | "xbits" => {
                    use crate::hostbits::Directive;
                    match crate::hostbits::parse(v, name.trim() == "xbits")? {
                        Directive::NoAlert => rule.clear_alert(),
                        Directive::Host(op) => {
                            op.register(&catalog.names);
                            rule.hosts.push(op);
                        }
                        Directive::TxSet(key) => {
                            catalog.names.register(analysis::Kind::Transaction, &key);
                            rule.tx_set.push(key);
                        }
                        Directive::TxTest(key) => {
                            catalog.names.register(analysis::Kind::Transaction, &key);
                            ensure!(phase.is_some() || firewall_request.is_some(), "tx xbits require an explicit rule hook");
                            rule.tx_required.push(key);
                        }
                    }
                }
                "flowbits" if crate::variables::noalert(v) => rule.clear_alert(),
                "flowbits" => {
                    if let Some(warning) = rule.vars.bits(v)? {
                        let message = format!("Warning: detect-flowbits: {warning}");
                        log_load(vars, &message)?;
                        eprintln!("{message}");
                    }
                    catalog.names.bits(v);
                }
                "flowint" => {
                    rule.vars.integer(v)?;
                    if let Some((name, _)) = v.split_once(',') {
                        catalog.names.register(analysis::Kind::FlowInt, name.trim());
                    }
                }
                "ack" | "tcp.ack" if proto == Some(Protocol::Tcp) =>
                    rule.conditions.push(Condition::Ack(crate::uint::detect_parse_uint(v).ok().context("invalid tcp.ack")?.1)),
                "seq" | "tcp.seq" if proto == Some(Protocol::Tcp) =>
                    rule.conditions.push(Condition::Seq(crate::uint::detect_parse_uint(v).ok().context("invalid tcp.seq")?.1)),
                "target" => {
                    let source = match v {
                        "src_ip" => true, "dest_ip" => false,
                        _ => bail!("invalid target {v}"),
                    };
                    ensure!(rule.target.is_none_or(|old| old == source), "conflicting target");
                    rule.target = Some(source);
                }
                "metadata" => {
                    if !catalog.parse_metadata { continue }
                    for entry in v.split(',').map(str::trim) {
                        if let Some((key, value)) = entry.split_once(char::is_whitespace) {
                            rule.metadata.entry(key.to_owned()).or_default().push(value.trim().to_owned());
                        }
                    }
                }
                "reference" => rule.references.push(catalog.reference(v)?),
                "classtype" => {
                    ensure!(!classified || !catalog.strict_class, "duplicated 'classtype' keyword detected.");
                    let (description, priority) = catalog.classification(v)?;
                    let priority = priority as i32;
                    if explicit_priority || !classified || priority < rule.priority {
                        if !description.is_empty() { rule.category = description.to_owned(); }
                        if !explicit_priority { rule.priority = priority; }
                    }
                    classified = true;
                }
                "sid" => {
                    ensure!(rule.sid == 0, "duplicated 'sid' keyword detected");
                    rule.sid = signature_number(v)?;
                    ensure!(rule.sid != 0, "sid value 0 is invalid");
                }
                "gid" => rule.gid = signature_number(v)?,
                "priority" => {
                    let value = signature_priority(v)?;
                    rule.priority = if explicit_priority { rule.priority.min(value) } else { value };
                    explicit_priority = true;
                }
                "rev" => {
                    ensure!(rule.rev == 0, "duplicated 'rev' keyword detected");
                    rule.rev = signature_number(v)?;
                    ensure!(rule.rev != 0, "rev value 0 is invalid");
                }
                "msg" => {
                    ensure!(!explicit_message, "duplicated 'msg' keyword detected");
                    rule.message = quoted_message(v)?;
                    explicit_message = true;
                }
                "icmp_id" if proto == Some(Protocol::Icmp) => rule.conditions.push(Condition::Id(crate::uint::detect_parse_unquote_uint(v).ok().context("invalid icmp_id")?.1)),
                "icmp_seq" if proto == Some(Protocol::Icmp) => rule.conditions.push(Condition::Sequence(crate::uint::detect_parse_unquote_uint(v).ok().context("invalid icmp_seq")?.1)),
                "itype" if proto.is_none_or(|p| p.is_icmp()) => rule.conditions.push(Condition::Type(Comparison::parse_bound(v, 255)?)),
                "icode" if proto.is_none_or(|p| p.is_icmp()) => rule.conditions.push(Condition::Code(Comparison::parse_bound(v, 255)?)),
                "app-layer-state" if rule.header.tls => {
                    let dir = usize::from(v.trim_start_matches(['<', '>']).trim().starts_with("server_"));
                    let (index, mode) = crate::firewall::validate_state(&crate::firewall::TLS[dir], v)?;
                    rule.conditions.push(Condition::TlsState(dir, index, mode));
                }
                "ssl_state" if proto == Some(Protocol::Tcp) => {
                    rule.header.tls = true;
                    rule.conditions.push(Condition::SslState(crate::tls::HandshakeTest::parse(v)?));
                }
                "ssl_version" if proto == Some(Protocol::Tcp) => {
                    rule.header.tls = true;
                    rule.conditions.push(Condition::SslVersion(crate::tls::Versions::parse(v)?));
                }
                "tls.version" if proto == Some(Protocol::Tcp) => {
                    rule.header.tls = true;
                    let version = match v {
                        "1.0" => 0x301, "1.1" => 0x302, "1.2" => 0x303, "1.3" => 0x304,
                        hex if hex.len() == 6 && hex.starts_with("0x") =>
                            u16::from_str_radix(&hex[2..], 16)?,
                        _ => bail!("unsupported TLS version {v}"),
                    };
                    rule.conditions.push(Condition::Version(version));
                }
                "tls.cert_chain_len" if rule.header.tls =>
                    rule.conditions.push(Condition::ChainLength(Comparison::parse_bound(v, u32::MAX.into())?)),
                "tls_cert_notbefore" | "tls_cert_notafter" if proto == Some(Protocol::Tcp) => {
                    rule.header.tls = true;
                    rule.conditions.push(Condition::CertValidity(crate::tls::Validity::parse(
                        name.trim() == "tls_cert_notbefore", v)?));
                }
                "tls.subject" | "tls.issuerdn" | "tls.fingerprint" | "tls.serial" if rule.header.tls => {
                    use crate::tls::Buffer as Field;
                    let field = match name.trim() {
                        "tls.subject" => Field::Subject,
                        "tls.issuerdn" => Field::Issuer,
                        "tls.serial" => Field::Serial,
                        _ => Field::Fingerprint,
                    };
                    let mut content = Content::parse(v, Buffer::Tls(field))?;
                    content.nocase = matches!(field, Field::Fingerprint | Field::Serial);
                    rule.conditions.push(Condition::Content(content));
                }
                "uricontent" if proto == Some(Protocol::Tcp) => {
                    ensure!(rule.header.http_version != Some(2), "uricontent requires HTTP/1");
                    rule.header.http_version = Some(1);
                    rule.header.http = true;
                    rule.conditions.push(Condition::Content(Content::parse(v,
                        Buffer::Http(crate::http::Buffer::Uri))?));
                }
                "dataset" | "datarep" => {
                    ensure!((buffer.transaction_progress().is_some() ||
                        matches!(buffer, Buffer::Dns(_) | Buffer::Http(_) | Buffer::Address(_) | Buffer::Tls(_))) &&
                        transforms.decode.is_none() && !transforms.dynamic(),
                        "unsupported dataset buffer");
                    let mut test = catalog.sets.compile(name.trim(), v, dir, vars)?;
                    ensure!(test.context_key.is_none() || matches!(buffer, Buffer::Dns(_) | Buffer::Address(_)) ||
                        (rule.header.http && rule.header.http_version != Some(2)), "unsupported dataset context buffer");
                    test.position = rule.conditions.iter().filter(|item| match item {
                        Condition::Content(c) => buffer == c.buffer && c.transforms == transforms,
                        Condition::Entropy(b, t) => buffer == *b && t.transforms == transforms,
                        Condition::BufferSize(field, _, tx, _) => buffer == Buffer::Http(*field) && *tx == transforms,
                        _ => false,
                    }).count() + datasets.iter().filter(|(b, t)| buffer == *b && t.transforms == transforms).count();
                    test.transforms = transforms.clone();
                    if buffer.multi_record() { test.record_instance = selected_at; }
                    datasets.push((buffer, test));
                    pending = false;
                }
                "entropy" => {
                    let name: std::sync::Arc<str> = match buffer {
                        Buffer::Payload if !rule.app_protocol() => "content".into(),
                        Buffer::Http(field) => analysis::describe(field).0.into(),
                        field if field.transaction_progress().is_some() => analysis::buffer_name(&rule, field).into(),
                        _ => bail!("unsupported entropy buffer"),
                    };
                    ensure!(transforms.decode.is_none() && !transforms.dynamic(),
                        "unsupported entropy transform");
                    let test = crate::detect::entropy::DetectEntropyData::parse(v).context("invalid entropy arguments")?;
                    catalog.names.register(analysis::Kind::Float, &name);
                    rule.conditions.push(Condition::Entropy(buffer, Box::new(Entropy {
                        record_instance: if buffer.multi_record() { selected_at } else { 0 },
                        test, name, transforms: transforms.clone(),
                    })));
                    pending = false;
                }
                "bsize" if transforms.decode.is_some() => {
                    ensure!(pending, "expected a Base64 buffer");
                    decoded_sizes.push(RecordSize { test: Comparison::parse_bound(v, u64::MAX)?, position: 0 });
                }
                "bsize" if buffer.transformable() && (or_absent || !matches!(buffer, Buffer::Http(_)) ||
                        buffer.multi_record() || file_instance != 0 || rule.conditions.iter().any(|c|
                            matches!(c, Condition::Content(c) if c.optional() && c.buffer == buffer &&
                                c.transforms.same_registration(&transforms)))) => {
                    let mut content = Content::new(buffer, Vec::new());
                    if buffer.multi_record() { content.record_instance = selected_at; }
                    if matches!(buffer, Buffer::Http(_)) { content.file_instance = file_instance; }
                    if matches!(buffer, Buffer::Http(_) | Buffer::Tls(_) | Buffer::FileMagic) { content.side = side; }
                    content.transforms = transforms.clone();
                    if std::mem::take(&mut or_absent) { content.presence = Presence::OrElse; }
                    let position = rule.conditions.iter().filter(|item| matches!(item,
                        Condition::Content(c) if c.same_list(&content) && !c.size_only())).count();
                    content.sizes = Box::new([RecordSize {
                        test: Comparison::parse_bound(v, u64::MAX)?, position,
                    }]);
                    rule.conditions.push(Condition::Content(content));
                    pending = false;
                }
                "bsize" => {
                    let Buffer::Http(field) = buffer else { bail!("expected HTTP buffer") };
                    ensure!(!transforms.dynamic(), "unsupported transformed size");
                    rule.conditions.push(Condition::BufferSize(field, Comparison::parse_bound(v, u64::MAX)?, transforms.clone(), LengthKeyword::Buffer));
                    pending = false;
                }
                "content" => {
                    ensure!(!rule.header.dns.is_some() || matches!(buffer, Buffer::Dns(_) | Buffer::Payload), "expected DNS buffer");
                    let mut content = Content::parse(v, buffer)?;
                    if buffer.multi_record() { content.record_instance = selected_at; }
                    if matches!(buffer, Buffer::Http(_)) { content.file_instance = file_instance; }
                    if std::mem::take(&mut or_absent) { content.presence = Presence::OrElse; }
                    if matches!(buffer, Buffer::Http(_) | Buffer::Tls(_) | Buffer::FileMagic) { content.side = side; }
                    if buffer.transformable() || matches!(buffer, Buffer::Address(_)) || rule.smtp_frame.is_some() ||
                            (matches!(buffer, Buffer::Payload) && transforms.decode.is_some()) {
                        transforms.validate(&content.bytes)?;
                        content.transforms = transforms.clone();
                        content.sizes = std::mem::take(&mut decoded_sizes).into_boxed_slice();
                    }
                    rule.conditions.push(Condition::Content(content));
                    pending = false;
                }
                "dns.rcode" | "dns.opcode" | "dns.rrtype" if rule.header.dns.is_some() || rule.header.doh2 =>
                {
                    let kind = rule.header.dns.unwrap_or(crate::dns::Kind::Dns);
                    let field = name.trim();
                    ensure!(field.split_once('.').is_some_and(|(prefix, _)| prefix == kind.name()),
                        "wrong DNS protocol");
                    rule.conditions.push(Condition::Dns(crate::dns_detect::Field::parse(name.trim(), v)?));
                }
                "iprep" => {
                    rule.header.reputation.push(catalog.reputation.parse(v)?);
                }
                "flow" => {
                    ensure!(!rule.header.flow.required(), "a signature may have only one flow test");
                    let options = flow_options::Options::parse(v)?;
                    if let Some(reverse) = options.reverse {
                        // A previous directionless flow declaration selected both directions.
                        if !flow_direction.map_or(!flow_seen, |old| old == reverse) {
                            if let Some((_, hook, _)) = phase {
                                conflicting_hook = Some(hook);
                            } else {
                                return Err(content::invalid("detect-parse", "contradictory directions"))
                            }
                        }
                        if flow_direction.is_none() { rule.conditions.push(Condition::Reverse(reverse)); }
                        flow_direction = Some(reverse);
                    }
                    if let Some(want) = options.stream {
                        ensure!(rule.header.stream.is_none_or(|old| old == want), "incompatible stream conditions");
                        rule.header.stream = Some(want);
                        rule.header.stream_fallback = false;
                    }
                    if let Some(want) = options.test.established {
                        rule.conditions.push(Condition::Established(want));
                    } else if analysis && options.test.required() {
                        rule.conditions.push(Condition::AnalysisTest("flow"));
                    }
                    if options.test.stateless { rule.scope.get_or_insert(false); }
                    rule.header.flow = options.test;
                    flow_seen = true;
                }
                "ip_proto" => {
                    ensure!(generic_ip, "ip_proto requires an IP rule header");
                    rule.header.ip_protocols.get_or_insert_with(Default::default).add(v)?;
                }
                "stream_size" => {
                    let (_, test) = crate::stream_size::detect_parse_stream_size(v)
                        .map_err(|_| anyhow::anyhow!("invalid stream_size"))?;
                    rule.header.sizes.push(test);
                }
                "flow.elephant" => rule.conditions.push(Condition::Elephant(FlowDirection::parse(v)?, false)),
                "flow.age" => {
                    let (_, test) = crate::uint::detect_parse_uint(v).map_err(|_| anyhow::anyhow!("invalid flow.age"))?;
                    rule.conditions.push(Condition::FlowAge(test));
                }
                key if matches!(key, "flow.pkts" | "flow.bytes" | "flow.pkts_toserver" |
                    "flow.pkts_toclient" | "flow.bytes_toserver" | "flow.bytes_toclient") => {
                    rule.conditions.push(flow_count(key, v)?);
                }
                key @ ("asn1" | "isdataat" | "byte_math" | "byte_extract" | "byte_test" | "byte_jump") => {
                    let target = match rule.conditions.last() {
                        Some(Condition::Content(c)) if !pending && v.split(',').any(|s| s.trim() == "relative") => c.buffer,
                        _ => buffer,
                    };
                    let mut content = Content::new(target, Vec::new());
                    content.transforms = transforms.clone();
                    if target.multi_record() { content.record_instance = selected_at; }
                    if std::mem::take(&mut or_absent) { content.presence = Presence::OrElse; }
                    if matches!(target, Buffer::Http(_)) { content.file_instance = file_instance; }
                    content.side = side;
                    let op = if key == "asn1" {
                        ensure!(matches!(target, Buffer::Payload), "asn1 requires payload inspection");
                        bytes::Operation::asn1(v, vars.get("asn1-max-frames"))?
                    } else {
                        bytes::Operation::parse(key, v, &mut byte_names)?
                    };
                    if matches!(target, Buffer::Http(_)) { op.check_slots(&byte_names, &byte_widths)?; }
                    if op.ends_with() && !pending {
                        if let Some(Condition::Content(previous)) = rule.conditions.last_mut() {
                            if !previous.negative && !previous.bytes.is_empty() && previous.pattern.is_none() {
                                previous.end = true;
                                continue
                            }
                        }
                    }
                    if byte_names.len() > byte_widths.len() {
                        byte_widths.push((matches!(target, Buffer::Http(_)), op.extracted_width()));
                    }
                    if op.dce && !matches!(target, Buffer::DceStub) {
                        ensure!(matches!(target, Buffer::Payload) &&
                            (rule.header.dcerpc || rule.header.smb || rule.header.plain_tcp),
                            "dce byte order requires DCE/RPC");
                        rule.header.dcerpc = true;
                    }
                    content.rawbytes = op.rawbytes();
                    let modifiers = content.modifiers.get_or_insert_with(Default::default);
                    modifiers.extract_original = pending && op.is_extract() &&
                        !transforms.is_empty() && transforms.decode.is_none();
                    modifiers.operation = Some(op);
                    rule.conditions.push(Condition::Content(content));
                    pending = false;
                }
                key @ ("offset" | "depth" | "within" | "distance") => {
                    content::bound(&mut rule.conditions, key, v, &byte_names)?;
                }
                key if catalog.keywords.contains_key(key) => {
                    let test = plugin::Test::parse(&catalog.keywords[key], v, &rule.conditions)?;
                    rule.conditions.push(Condition::Plugin(test));
                }
                _ if firewall_request.is_some() && crate::keywords::canonical(name).is_none() =>
                    bail!("unknown rule keyword '{name}'."),
                _ => bail!("unsupported keyword {name}"),
            }
        }
        ensure!(decoded_sizes.is_empty(), "missing Base64 content");
        if let Some(mut source) = decoder {
            // Without a decoded inspection list the reference still
            // accepts the decoder, but the list cannot produce a match.
            if !rule.conditions.iter().any(|c| matches!(c, Condition::Content(c)
                    if c.transforms.decode.is_some_and(|s| s.legacy))) {
                if let Some(settings) = &mut source.transforms.decode { settings.standalone = true; }
                rule.conditions.push(Condition::Content(source));
            }
            if transforms.decode.is_some_and(|s| s.legacy) { pending = false; }
        }
        if let Some(hook) = conflicting_hook {
            let error = rule.hook_direction_error(hook);
            if firewall_request.is_some() {
                log_load(vars, &format!("Error: detect-flow: {error}"))?;
                return Err(crate::Reported(error).into())
            }
            return Err(content::invalid("detect-flow", error))
        }
        content::validate_host(&rule.conditions, rule.sid)?;
        presence::validate(&mut rule.conditions, &datasets)?;
        if flow_direction == Some(true) && rule.conditions.iter().any(|c| matches!(c,
                Condition::Content(Content { buffer: Buffer::Tls(crate::tls::Buffer::Ja4) |
                    Buffer::Quic(crate::quic::Field::Ja4), .. }))) {
            bail!("ja4.hash requires the client hello direction");
        }
        if rule.header.tls || rule.header.quic || rule.header.ssh {
            content::fingerprints(&mut rule.conditions, flow_direction, rule.header.paired)?;
        }
        if rule.header.tls { content::certificate(&mut rule.conditions)?; }
        if rule.header.smtp {
            if (smtp_request || rule.filestore) && flow_direction == Some(true) {
                return Err(content::invalid("detect-parse", "contradictory directions"))
            }
            if rule.smtp_packet() && rule.has_app_test() {
                let warning = format!("Warning: detect-smtp: sid {} has no client-bound file inspection, matching SMTP packets by direction", rule.sid);
                log_load(vars, &warning)?;
                eprintln!("{warning}");
            }
            for condition in &rule.conditions {
                if let Condition::Content(c) = condition {
                    if matches!(c.buffer, Buffer::Email("body_md5")) && c.transforms.is_empty() &&
                            !c.bytes.is_empty() && !c.literal_pcre && c.pattern.is_none() &&
                            (c.bytes.len() != 32 || !c.bytes.iter().all(u8::is_ascii_hexdigit)) {
                        return Err(content::invalid("detect-email", "expected a 32-digit hexadecimal email.body_md5"))
                    }
                }
            }
        }
        if rule.header.http && phase.is_none() && !request {
            direction::validate_http(&rule, flow_direction, flow_seen)?;
            if rule.header.http_version == Some(2) && rule.conditions.iter().any(|c|
                    matches!(c.buffer(), Some(Buffer::Http(crate::http::Buffer::Filename)))) {
                return Err(content::invalid("detect-parse", "protocol HTTP2 doesn't support file name matching"))
            }
        }
        if rule.header.transfer && rule.filestore {
            for condition in &mut rule.conditions {
                if let Condition::Content(c) = condition {
                    if matches!(c.buffer, Buffer::Payload) { c.buffer = Buffer::Ftp("data"); }
                }
            }
        }
        rule.validate_frame()?;
        if rule.detection.boyer_moore {
            for condition in &mut rule.conditions {
                if let Condition::Content(c) = condition {
                    c.shifts = spm::Shifts::new(&c.bytes, c.nocase);
                }
            }
        }
        if rule.header.tls || rule.header.dns.is_some() || rule.header.doh2 {
            for condition in &mut rule.conditions {
                if let Condition::Content(c) = condition {
                    if matches!(c.buffer, Buffer::Dns(_) | Buffer::Tls(_)) && !c.transforms.is_empty() {
                        c.view_order = catalog.view_order(c.buffer, &c.transforms);
                    }
                }
            }
        }
        sequence::compile(&mut rule.conditions)?;
        sequence::limits(&mut rule.conditions, rule.detection.recursion);
        // A set or unset must never run on a partial rule match.
        if !datasets.is_empty() {
            ensure!(!rule.header.paired && rule.hosts.is_empty() &&
                datasets[..datasets.len()-1].iter().all(|(_, test)| !test.mutable()),
                "unsupported dataset condition");
            rule.conditions.extend(datasets.into_iter().map(|(buffer, test)| Condition::Dataset(buffer, test)));
        }
        registration::validate(&mut rule)?;
        if let (Some(global), Some(index)) = (rule.h2_global, rule.app_phase) {
            rule.validate_h2_hook(vars, global, flow_direction == Some(true), index)
                .map_err(|e| content::invalid("detect-parse", e.to_string()))?;
            if rule.h2_response_body() {
                for test in &mut rule.conditions {
                    if let Condition::Reverse(dir) = test { *dir = true; }
                }
            }
        } else if !rule.header.paired && (rule.header.tls || rule.header.dns.is_some() || rule.header.doh2 ||
                rule.header.imap || rule.header.ldap || rule.header.sip || rule.header.ssh ||
                rule.header.mqtt || rule.header.smb || rule.header.pgsql || rule.header.ike ||
                rule.header.krb || rule.header.quic || rule.header.rfb) {
            let mut required = flow_direction;
            for condition in &rule.conditions {
                if let Some(side) = groups::buffer_direction(condition) {
                    ensure!(required.is_none_or(|dir| dir == side), "contradictory directions");
                    required = Some(side);
                }
            }
        }
        rule.classify_events()?;
        let http_payload = rule.header.http && rule.frame.is_none() && rule.frame_filter.is_none() &&
            rule.h2_global.is_none() && !rule.header.doh2 && firewall_request.is_none();
        let ssh_payload = rule.header.ssh && rule.ssh_frame.is_none() &&
            rule.frame_filter.is_none() && firewall_request.is_none();
        let raw = !rule.ftp_bounce && rule.ftp_command.is_none() && rule.smb_event.is_none() &&
            rule.smb_version.is_none() && rule.smtp_frame.is_none() && rule.tls_frame.is_none() &&
            !rule.tls_store && !rule.filestore && rule.app_phase.is_none() && rule.script.is_none() &&
            rule.tx_required.is_empty() && rule.tx_set.is_empty() &&
            rule.conditions.iter().any(|c| matches!(c, Condition::Content(_))) &&
            rule.conditions.iter().all(|c| matches!(c, Condition::Reverse(_) | Condition::Established(_) |
                Condition::Size(_) | Condition::Content(Content { buffer: Buffer::Payload, .. })));
        rule.app_payload = raw && (ssh_payload || rule.header.ftp || rule.header.transfer ||
            rule.header.smtp || rule.header.smb || rule.header.tls || http_payload) && !rule.header.dcerpc;
        // Firewall application hooks carry the phase separately from
        // the rule body, even for hooks with no additional predicates.
        if firewall_request.is_none() && !rule.app_payload {
            rule.select_packet_protocol(vars, raw);
            rule.app_payload = raw && rule.packet_app.is_some();
        }
        if rule.header.paired && rule.header.http && rule.header.dns.is_none() {
            rule.pair_pattern = direction::paired_pattern(&rule);
        }
        let payload_positions = if !raw && firewall_request.is_none() {
            rule.prepare_payload(analysis)
        } else {
            Vec::new()
        };
        if rule.header.transfer && !rule.app_payload {
            ensure!(rule.conditions.iter().all(|c| matches!(c,
                    Condition::Content(Content { buffer: Buffer::Ftp("name" | "ext" | "data") | Buffer::FileMagic, .. }) |
                    Condition::FileHash(_) | Condition::FileSize(..) | Condition::Reverse(_) | Condition::Established(_))),
                "unsupported FTP data rule");
        }
        if rule.header.ftp && !rule.app_payload {
            let mut direction = None;
            for condition in &rule.conditions {
                let reverse = match condition {
                    Condition::Content(Content { buffer: Buffer::Ftp(_), .. }) |
                    Condition::Dataset(Buffer::Ftp(_), _) | Condition::Entropy(Buffer::Ftp(_), _) |
                    Condition::FtpReceived(_) => groups::buffer_direction(condition).context("expected FTP control field")?,
                    Condition::Content(Content { buffer: Buffer::Payload, .. }) if rule.ftp_bounce => false,
                    Condition::Reverse(want) => *want,
                    Condition::FtpMode(_) | Condition::FtpPort(_) | Condition::Established(_) |
                    Condition::FtpEvent(_) => continue,
                    _ => bail!("unsupported FTP condition"),
                };
                ensure!(rule.header.paired || direction.replace(reverse).is_none_or(|v| v == reverse),
                    "rule {} mixes keywords with conflicting directions", rule.sid);
            }
        }
        if rule.smtp_frame.is_some() {
            ensure!(rule.tx_required.is_empty() && rule.tx_set.is_empty() &&
                rule.conditions.iter().all(|c| matches!(c,
                    Condition::FrameSize(..) | Condition::Content(Content { buffer: Buffer::Payload, .. }) |
                    Condition::Reverse(_) | Condition::Established(_))), "unsupported SMTP frame condition");
        }
        if rule.header.smtp && !rule.app_payload {
            ensure!(!rule.header.ssh && !rule.header.http && !rule.header.tls,
                "unsupported SMTP modifiers");
            ensure!(rule.conditions.iter().all(|c| matches!(c.buffer(), Some(Buffer::Email(_) | Buffer::Payload | Buffer::FileMagic)) ||
                matches!(c, Condition::FrameSize(..) | Condition::FileHash(_) | Condition::FileSize(..) | Condition::SmtpEvent(_) |
                    Condition::Reverse(_) | Condition::Established(_))), "unsupported SMTP condition");
        }
        if rule.header.ether || rule.header.arp {
            ensure!(action == Action::Alert && rule.header.wildcards() == [true; 4] &&
                rule.conditions.iter().all(|c| c.packet_event() || (rule.header.ether &&
                    matches!(c, Condition::Content(Content { buffer: Buffer::Header(_), .. })))) &&
                rule.vars.empty() && rule.hosts.is_empty() &&
                rule.threshold.is_none(), "unsupported link-layer rule");
        }
        if rule.header.mqtt {
            if let Some(kind) = rule.mqtt_frame() {
                ensure!(rule.conditions.iter().all(|c| match c {
                    Condition::Content(Content { buffer: Buffer::Mqtt(field), .. }) |
                    Condition::FrameSize(Buffer::Mqtt(field), _) => field.strip_prefix("frame:") == Some(kind),
                    Condition::Reverse(_) | Condition::Established(_) => true,
                    _ => false,
                }), "cannot mix MQTT frames and transaction conditions");
            }
            ensure!(rule.conditions.iter().all(|c| matches!(c.buffer(), Some(Buffer::Mqtt(_))) ||
                matches!(c, Condition::Mqtt(_) | Condition::FrameSize(..) | Condition::Reverse(_) |
                    Condition::Established(_))),
                "unsupported MQTT condition");
        }
        if rule.header.pgsql {
            ensure!(rule.conditions.iter().all(|c| matches!(c.buffer(), Some(Buffer::PgsqlQuery | Buffer::Payload)) ||
                matches!(c, Condition::PgsqlEvent(_) |
                    Condition::Reverse(_) | Condition::Established(_))),
                "unsupported pgsql condition");
        }
        if rule.header.dcerpc {
            ensure!(rule.conditions.iter().all(|c| matches!(c, Condition::DceIface(..) | Condition::DceOp(_) | Condition::DceSize(_) |
                    Condition::Reverse(_) | Condition::Established(_) |
                    Condition::FrameSize(..) | Condition::Content(Content { buffer: Buffer::DceStub | Buffer::DceFrame(_) | Buffer::Payload, .. }))),
                "unsupported DCE/RPC condition");
        }
        if rule.header.rfb {
            ensure!(rule.conditions.iter().all(|c| matches!(c.buffer(), Some(Buffer::RfbName | Buffer::RfbFrame)) ||
                matches!(c, Condition::RfbEvent(_) | Condition::RfbType(_) |
                    Condition::RfbResult(_) | Condition::Reverse(_) | Condition::Established(_) |
                    Condition::FrameSize(..))),
                "unsupported RFB condition");
        }
        if rule.header.nfs {
            if let Some(index) = rule.app_phase {
                rule.validate_message_hook(vars, flow_direction == Some(true), index)
                    .map_err(|e| content::invalid("detect-parse", e.to_string()))?;
            } else if flow_direction == Some(true) && rule.conditions.iter().any(|c| matches!(c,
                    Condition::Nfs(crate::nfs::Field::Version(_) | crate::nfs::Field::Procedure(_)))) {
                return Err(content::invalid("detect-parse", format!(
                    "rule {} mixes keywords with conflicting directions", rule.sid)))
            }
            ensure!(rule.conditions.iter().all(|c| match c {
                    Condition::Reverse(_) | Condition::Established(_) |
                        Condition::Content(Content { buffer: Buffer::Payload, .. }) => true,
                    Condition::FrameSize(..) => rule.nfs_frame.is_some(),
                    Condition::Nfs(_) | Condition::FileSize(..) |
                        Condition::Content(Content { buffer: Buffer::Nfs | Buffer::NfsName | Buffer::FileMagic, .. }) =>
                        rule.nfs_frame.is_none(),
                    _ => false,
                }), "unsupported NFS condition");
        }
        if rule.header.pop3 {
            ensure!(!rule.header.tls && !rule.header.http && rule.header.dns.is_none() &&
                rule.conditions.iter().all(|c| matches!(c, Condition::Reverse(_) | Condition::Pop3(_) | Condition::Established(_))),
                "unsupported POP3 condition");
        }
        if rule.header.telnet {
            ensure!(!rule.header.tls && !rule.header.http && rule.header.dns.is_none() &&
                rule.conditions.iter().all(|c| matches!(c, Condition::Reverse(_) |
                    Condition::FrameSize(..) | Condition::Content(Content { buffer: Buffer::Telnet(_), .. }) | Condition::Established(_))),
                "unsupported Telnet condition");
        }
        if rule.header.websocket {
            ensure!(!rule.header.tls && !rule.header.http && rule.header.dns.is_none() &&
                rule.conditions.iter().all(|c| matches!(c.buffer(), Some(Buffer::Websocket(_))) ||
                    matches!(c, Condition::Websocket(_) | Condition::Reverse(_) |
                    Condition::FrameSize(..) | Condition::Established(_))),
                "unsupported WebSocket condition");
        }
        if rule.header.ike {
            ensure!(!rule.header.tls && !rule.header.http && rule.header.dns.is_none() &&
                rule.conditions.iter().all(|c| matches!(c.buffer(), Some(Buffer::Ike(_))) ||
                    matches!(c, Condition::Ike(_) | Condition::Reverse(_) |
                    Condition::Established(_))),
                "unsupported IKE condition");
        }
        if rule.header.krb {
            ensure!(!rule.header.tls && !rule.header.http && rule.header.dns.is_none() &&
                rule.conditions.iter().all(|c| matches!(c.buffer(), Some(Buffer::Krb(_))) ||
                    matches!(c, Condition::Krb(_) | Condition::Reverse(_) |
                    Condition::Established(_))),
                "unsupported Kerberos condition");
        }
        if rule.header.ldap {
            ensure!(rule.header.protocols.is_empty() &&
                rule.conditions.iter().all(|c| matches!(c.buffer(), Some(Buffer::Ldap(_))) ||
                    matches!(c, Condition::Ldap(_) | Condition::Reverse(_) |
                    Condition::Established(_))), "unsupported LDAP condition");
        }
        if rule.header.enip {
            ensure!(rule.header.protocols.is_empty() &&
                rule.conditions.iter().all(|c| matches!(c.buffer(), Some(Buffer::EnipFrame(_) | Buffer::EnipName(_))) ||
                    matches!(c, Condition::Enip(_) | Condition::EnipSize(..) |
                    Condition::Reverse(_) | Condition::Established(_))), "unsupported ENIP condition");
        }
        if rule.header.modbus {
            ensure!(rule.header.protocols.is_empty() &&
                rule.conditions.iter().all(|c| matches!(c, Condition::Ldap(_) | Condition::Modbus(_) | Condition::Reverse(_) |
                    Condition::Established(_))), "unsupported Modbus condition");
        }
        if rule.header.template.is_some() {
            ensure!(rule.conditions.iter().all(|c| matches!(c, Condition::Reverse(_) |
                Condition::Established(_) | Condition::TemplateLimit | Condition::Content(Content { buffer: Buffer::Template, .. }))),
                "unsupported template condition");
        }
        if rule.header.dnp3 {
            ensure!(rule.dnp3_packet() ||
                rule.conditions.iter().all(|c| matches!(c.buffer(), Some(Buffer::Dnp3)) ||
                    matches!(c, Condition::Dnp3(_) | Condition::Reverse(_) |
                    Condition::Established(_))),
                "unsupported DNP3 condition");
        }
        if rule.header.imap {
            ensure!(rule.conditions.iter().all(|c| matches!(c.buffer(), Some(Buffer::Imap(_))) ||
                matches!(c, Condition::ImapEvent(_) | Condition::Reverse(_) |
                    Condition::FrameSize(..) | Condition::Established(_))),
                "unsupported IMAP condition");
        }
        if rule.header.quic {
            ensure!(rule.conditions.iter().all(|c| matches!(c.buffer(), Some(Buffer::Quic(_))) ||
                matches!(c,
                Condition::QuicEvent(_) |
                Condition::Reverse(_) | Condition::Established(_))), "unsupported QUIC condition");
        }
        if rule.header.datagram.is_some() {
            ensure!(rule.conditions.iter().all(|c| matches!(c.buffer(), Some(Buffer::Datagram(_))) ||
                matches!(c, Condition::Datagram(_) | Condition::Established(_) | Condition::Reverse(_))),
                "unsupported datagram condition");
        }
        if rule.header.dhcp {
            ensure!(rule.conditions.iter().all(|c| matches!(c, Condition::Dhcp(_) | Condition::Reverse(_))),
                "unsupported DHCP condition");
        }
        if rule.header.sip {
            ensure!(rule.conditions.iter().all(|c| matches!(c.buffer(), Some(Buffer::Sip(_))) ||
                matches!(c, Condition::FrameSize(..) | Condition::SipEvent(_) | Condition::Reverse(_) | Condition::Established(_))),
                "unsupported SIP condition");
        }
        if rule.packet_hook.is_some() {
            // Plain TCP content selects the stream inspection engine, even
            // with an early hook in the header. A wire predicate such as
            // dsize keeps the same content in the packet table.
            if rule.inspection_width(true).is_some() {
                rule.packet_hook = None;
            } else {
                ensure!(rule.header.protocols.is_empty() && !rule.bypass &&
                    rule.conditions.iter().all(|c| c.requires_packet() || matches!(c,
                        Condition::Established(_) | Condition::Reverse(_) |
                        Condition::Content(Content { buffer: Buffer::Payload | Buffer::IpHeader(_) |
                            Buffer::Address(_) | Buffer::Header(_), .. }))),
                    "unsupported early packet rule");
            }
        }
        if rule.bypass {
            ensure!(!rule.filestore, "filestore can't work with bypass keyword");
            ensure!(rule.conditions.iter().all(|c| matches!(c, Condition::Size(_) |
                Condition::Content(Content { buffer: Buffer::Http(_) | Buffer::Payload, .. }) |
                Condition::Reverse(_) | Condition::Established(_))) &&
                (!rule.app_protocol() || (rule.header.http && rule.header.http_version != Some(2))) &&
                !rule.header.ssh && !rule.header.tls, "unsupported bypass condition");
        }
        if rule.inspect_ssh() {
            ensure!(!rule.header.http && !rule.header.tls && (action == Action::Alert ||
                !rule.ssh_record() || rule.ssh_frame.is_some()), "unsupported SSH record action");
            let record = rule.ssh_record();
            ensure!(rule.conditions.iter().all(|c| match c {
                Condition::SshEvent(_) => !record,
                Condition::Content(Content { buffer: Buffer::Payload, .. }) | Condition::SshSize(_) => record,
                Condition::Reverse(_) | Condition::Established(_) => true,
                _ => !record && matches!(c.buffer(), Some(Buffer::Ssh(_))),
            }), "unsupported SSH condition");
        }
        rule.tls_packet = rule.classify_tls_packet();
        if rule.header.tls && !rule.app_payload {
            ensure!(!rule.header.http, "unsupported TLS action modifiers");
            if rule.tls_frame.is_some() {
                ensure!(!rule.tls_store &&
                    rule.script.is_none() && rule.conditions.iter().all(|c| matches!(c,
                        Condition::FrameSize(..) | Condition::Content(Content { buffer: Buffer::Payload, .. }) |
                        Condition::Reverse(_) | Condition::Established(_))), "unsupported TLS frame condition");
            }
            let ssl_state = rule.tls_frame.is_some() || rule.conditions.iter().any(|c| matches!(c,
                Condition::TlsEvent(_) | Condition::SslState(_) | Condition::Version(_) | Condition::SslVersion(_) |
                Condition::Content(Content { buffer: Buffer::Tls(_), .. }) | Condition::Dataset(Buffer::Tls(_), _)));
            ensure!(rule.tls_packet() || rule.conditions.iter().all(|c| (ssl_state && matches!(c,
                Condition::Content(Content { buffer: Buffer::Payload, .. }))) || matches!(c,
                Condition::Content(Content { buffer: Buffer::Tls(_), .. }) | Condition::Dataset(Buffer::Tls(_), _) |
                Condition::FrameSize(..) | Condition::SslVersion(_) | Condition::SslState(_) | Condition::TlsEvent(_) |
                Condition::TlsState(..) | Condition::Version(..) | Condition::ChainLength(_) | Condition::CertValidity(_) |
                Condition::Reverse(_) | Condition::Established(_))), "unsupported TLS condition");
        }
        if rule.header.smb && !rule.header.dcerpc && !rule.app_payload {
            ensure!(rule.conditions.iter().all(|c| matches!(c.buffer(), Some(Buffer::Smb(_) | Buffer::FileMagic)) ||
                    matches!(c, Condition::FrameSize(..) | Condition::Reverse(_) | Condition::Established(_) | Condition::FileSize(..)) ||
                    ((analysis || rule.magic_file.is_some()) && matches!(c, Condition::Content(Content { buffer: Buffer::Payload, .. })))), "unsupported SMB condition");
        }
        if rule.header.paired {
            if rule.header.http { direction::paired_http(&mut rule)?; }
            let mut seen = [false; 2];
            for c in &mut rule.conditions {
                let reverse = match c {
                    Condition::Reverse(_) => bail!("error parsing signature: rule {} means to use both directions, cannot specify a flow direction", rule.sid),
                    Condition::Content(Content { buffer: Buffer::Http(field), side, .. }) => {
                        *side = side.or(field.direction());
                        *side
                    }
                    Condition::Content(Content { buffer: Buffer::Ftp(_) | Buffer::Imap(_) | Buffer::Ldap(_) |
                        Buffer::Sip(_) | Buffer::Ssh(_), .. }) |
                    Condition::FtpReceived(_) | Condition::FtpMode(_) | Condition::FtpPort(_) |
                    Condition::FtpEvent(_) | Condition::ImapEvent(_) | Condition::Ldap(_) => groups::buffer_direction(c),
                    Condition::Content(Content { buffer: buffer @ Buffer::Quic(_), side, .. }) => {
                        if let Buffer::Tls(field) = buffer.fingerprint_alias() {
                            *side = field.direction();
                        }
                        *side
                    }
                    Condition::Content(Content { buffer: Buffer::Dns(field), side, .. }) => {
                        *side = side.or(field.direction());
                        *side
                    }
                    Condition::Content(Content { buffer: Buffer::Tls(field), side, .. }) => {
                        *side = side.or(field.direction());
                        *side
                    }
                    Condition::BufferSize(field, ..) | Condition::Entropy(Buffer::Http(field), _) => field.direction(),
                    Condition::FileSize(reverse, _) => *reverse,
                    Condition::Content(Content { buffer: Buffer::FileMagic, side, .. }) => *side,
                    Condition::Established(_) | Condition::Content(Content { buffer: Buffer::Payload, .. }) => continue,
                    _ => bail!("error parsing signature: unsupported paired condition"),
                };
                let Some(reverse) = reverse else {
                    bail!("error parsing signature: rule {} means to use both directions, cannot have keywords ambiguous about directions", rule.sid);
                };
                seen[usize::from(reverse)] = true;
            }
            ensure!(seen == [true; 2], "error parsing signature: rule {} should use both directions, but does not", rule.sid);
            ensure!(rule.header.http || !rule.conditions.iter().any(|c| matches!(c,
                Condition::Content(Content { buffer: Buffer::Payload, .. }))), "unsupported paired payload condition");
        }
        if rule.header.http && rule.captures.as_ref().is_some_and(|c| c.field.is_none()) {
            ensure!(rule.app_payload, "expected an HTTP payload capture");
        }
        if rule.replaces {
            ensure!((!rule.app_protocol() || rule.app_payload) && rule.header.stream != Some(true) &&
                proto.is_none_or(|p| matches!(p, Protocol::Tcp | Protocol::Udp | Protocol::Icmp | Protocol::Icmp6)) &&
                rule.conditions.iter().all(|c| !matches!(c, Condition::Content(content)
                    if !matches!(content.buffer, Buffer::Payload) || content.transforms != Transforms::default())),
                "replace requires raw packet inspection");
        }
        if rule.filestore && !rule.header.nfs && !rule.header.smb && !rule.header.transfer && !rule.header.smtp {
            ensure!((rule.header.http || rule.conditions.is_empty()) &&
                rule.vars.empty() && rule.threshold.is_none() && rule.hosts.is_empty(),
                "unsupported filestore condition");
            rule.header.http = true;
        }
        rule.http_packet = rule.classify_http_packet();
        if rule.header.http {
            ensure!(rule.protocol_only() || rule.conditions.iter().all(|c| matches!(c,
                Condition::Content(Content { buffer: Buffer::Http(_) | Buffer::Address(_) | Buffer::Payload | Buffer::Header(_) | Buffer::FileMagic, .. }) |
                Condition::Variable(_) | Condition::Entropy(Buffer::Http(_), _) |
                Condition::Dataset(Buffer::Http(_) | Buffer::Address(_), _) |
                Condition::Reverse(_) | Condition::Established(_) | Condition::HeaderPattern { .. } | Condition::FileHash(_) | Condition::HttpEvent(_) | Condition::Http2(_) | Condition::FileSize(..) | Condition::BufferSize(..)) ||
                (matches!(c, Condition::Size(_)) && rule.app_payload) ||
                rule.header.doh2 && matches!(c, Condition::Content(Content { buffer: Buffer::Dns(_), .. }) |
                    Condition::Dns(_) | Condition::Dataset(Buffer::Dns(_), _))),
                "unsupported condition for HTTP inspection");
        }
        if rule.script.is_some() {
            ensure!(!rule.header.ether && !rule.header.pkthdr &&
                !rule.header.smb && !rule.http_frame() &&
                rule.header.stream != Some(true) && !rule.header.paired && !rule.dns_frame &&
                ((!rule.app_protocol() && rule.header.proto != Some(Protocol::Gre)) ||
                 (rule.header.smtp && rule.smtp_frame.is_none() && rule.has_app_test()) ||
                 rule.header.dnp3 || rule.header.template.is_some() || rule.header.tls || rule.header.quic || (rule.header.ssh && !rule.ssh_record()) || rule.header.dns.is_some() || (rule.header.http && rule.header.http_version != Some(2)) ||
                 rule.header.datagram == Some(crate::datagram::Protocol::Ntp)),
                "unsupported lua rule protocol");
        }
        ensure!(rule.stream_events.empty() || rule.header.stream != Some(true),
            "stream-event requires packet inspection");
        // A protocol name alone can qualify a packet rule. A frame or
        // transaction buffer cannot be mixed with packet-only tests.
        let state = rule.inspects_app_buffer();
        if state && (rule.header.stream == Some(false) ||
                rule.conditions.iter().any(Condition::requires_packet)) {
            return Err(content::invalid("detect-parse", "Signature combines packet specific matches (like dsize, flags, ttl) with stream / state matching by matching on app layer proto (like using http_* keywords)."));
        }
        ensure!(rule.header.stream != Some(true) || (rule.header.ip_protocols.is_none() &&
            !rule.conditions.iter().any(|c| matches!(c, Condition::Size(_))) &&
            (state || rule.stream_width().is_some() || rule.stream_compatible())), "unsupported stream rule");
        ensure!(!pending && !or_absent, "sticky buffer without content");
        ensure!(rule.sid != 0, "missing or zero sid");
        if rule.priority == -1 { rule.priority = 3; }
        let max = catalog.detection.max_flowbits;
        ensure!(rule.vars.bit_count() <= usize::from(max),
            "rule {}: too many flowbits (max {max} per signature)", rule.sid);
        if dynamic_prefilter {
            let message = format!("Warning: detect: sid {}: fast_pattern or prefilter is ignored on a buffer with a variable-key transform", rule.sid);
            log_load(vars, &message)?;
            eprintln!("{message}");
        }
        if analysis {
            // The inspection report lists all eligible parsers when
            // a paired TCP rule contains only generic file selectors.
            rule.header.plain_tcp |= paired_tcp && rule.header.http;
            rule.restore_payload(payload_positions);
        }
        analysis::Keyword::register(&mut rule, &mut catalog.registered_filters);
        // The reference prepends each metadata value to its key's list.
        for values in rule.metadata.values_mut() { values.reverse(); }
        if rule.frame_rule && prefilter::pattern(&rule).is_some_and(|p| !p.negative) {
            rule.related = frame_options::Related::default();
        }
        Ok(rule)
    }

    // Clearing ACTION_ALERT still leaves a pass in the packet alert
    // queue. Its verdict counts, even when no logger sees an alert.
    pub(crate) fn clear_alert(&mut self) {
        self.explicit_alert = false;
        self.noalert = self.action != Action::Pass || self.header.pkthdr;
    }

    // At flow shutdown there is no wire packet for header or payload tests.
    pub(crate) fn dns_timeout(&self, flow: &crate::flow::Flow, reverse: bool,
                              msg: &crate::dns::Message) -> bool {
        !self.protocol_hostbits() && self.header.dns == Some(msg.kind) &&
            self.header.flow_matches(flow, reverse) &&
            self.matches_variables(flow) && self.conditions.iter().all(|condition| match condition {
                Condition::Reverse(dir) => *dir == reverse,
                Condition::FrameSize(_, size) if self.dns_frame => size.matches(msg.bytes.len() as u64),
                Condition::Dns(field) => field.matches(msg),
                Condition::Dataset(Buffer::Address(src), test) =>
                    test.address(if *src != reverse { flow.src } else { flow.dst }).is_some_and(|data| test.matches(&data)),
                Condition::Dataset(Buffer::Dns(field), test) => field.matches(msg, |data| test.matches(data)),
                Condition::Content(content) => match content.buffer {
                    Buffer::Dns(field) => content.matches_dns(field, msg),
                    Buffer::Payload if self.dns_frame => content.matches(&msg.bytes),
                    _ => false,
                },
                _ => false,
            })
    }

    pub(crate) fn dns_payload(&self) -> bool {
        self.header.dns.is_some() && self.conditions.iter().any(|c| matches!(c,
            Condition::Content(Content { buffer: Buffer::Payload, .. })))
    }

    // Only packet-only payload anchors need transaction guessing. A
    // signature with a DNS buffer already identifies the transaction.
    pub(crate) fn guess_dns_transaction(&self) -> bool {
        self.header.dns.is_some() && !self.conditions.iter().any(|c| matches!(c,
            Condition::Content(Content { buffer: Buffer::Dns(_), .. }) | Condition::Dns(_) |
            Condition::Dataset(Buffer::Dns(_), _))) && self.conditions.iter().any(|c| matches!(c,
            Condition::Content(content) if matches!(content.buffer, Buffer::Payload) &&
                (!content.bytes.is_empty() || content.pattern.is_some())))
    }

    pub(crate) fn app_protocol(&self) -> bool {
        let h = &self.header;
        self.packet_app.is_some() || self.frame_filter.is_some() || h.pgsql || h.rdp || h.rfb || h.dcerpc || h.nfs || h.ldap || h.enip || h.modbus || h.dnp3 || h.template.is_some() || h.imap || h.krb || h.websocket || h.telnet || h.pop3 || h.ike || h.quic || h.datagram.is_some() || h.tftp || h.transfer || h.ftp || h.mqtt || h.dhcp || h.sip || h.smtp || h.ssh || h.tls || h.http || h.dns.is_some()
    }

    pub(crate) fn session_names(&self) -> Option<Vec<&'static str>> {
        self.conditions.iter().find_map(|condition| {
            let Condition::Session(mask) = condition else { return None };
            Some(PHASES.iter().enumerate().filter_map(|(i, &phase)|
                (mask & (1 << i) != 0).then_some(phase)).collect())
        })
    }

    pub fn tests_protocol(&self) -> bool { !self.header.protocols.is_empty() }

    pub fn detection_only(&self) -> bool {
        self.tests_protocol() && !self.header.flow.required() && !self.vars.reads_flow() &&
            self.header.sizes.is_empty() && self.conditions.iter().all(|c| matches!(c, Condition::Reverse(_)))
    }

    pub fn protocol_hostbits(&self) -> bool {
        !self.app_payload && !self.hosts.is_empty() && (self.header.ssh || self.header.dns.is_some()) &&
            self.app_phase.is_none() && !self.has_app_test() && self.script.is_none()
    }

    fn early_hosts(&self) -> bool {
        !self.hosts.is_empty() && self.once_per_direction(Protocol::Tcp)
    }

    pub fn ip_only_hostbits(&self) -> bool {
        self.script.is_none() && !self.hosts.is_empty() && self.header.proto == Some(Protocol::Tcp) &&
            self.header.stream.is_none() && !self.header.http && self.conditions.is_empty() &&
            self.header.protocols.is_empty() && self.vars.empty()
    }

    /// The pre-flow group is shared by all transports. A bare protocol
    /// selector with no endpoint or header tests has no protocol group
    /// to narrow it, even when the packet carries no IP header.
    pub fn wildcard_pre_flow(&self) -> bool {
        self.ip_header_only() && self.header.ipv6.is_none() && self.header.ip_protocols.is_none() &&
            self.header.wildcards() == [true; 4] && self.header.reputation.is_empty()
    }

    pub fn link_matches(&self, wire: crate::decoder_events::Wire<'_>, arp: bool, events: &[&str]) -> bool {
        if self.tests_protocol() { return false }
        if self.header.arp { return arp && self.stream_events.empty() && self.conditions.is_empty() }
        self.header.ether && wire.link == 1 && wire.frame.get(..14).is_some_and(|data|
            self.conditions.iter().all(|c| match c {
                Condition::Content(content) => matches!(content.buffer, Buffer::Header(None)) && content.matches(data),
                _ => c.decoder_name().is_some_and(|name| events.contains(&name)),
            }))
    }

    pub fn once_per_direction(&self, proto: Protocol) -> bool {
        self.packet_hook.is_none() && self.config == config::PostMatch::None && !self.header.flow.required() && self.script.is_none() && self.stream_events.empty() && self.header.sizes.is_empty() && self.header.protocols.is_empty() &&
            (proto.wants_flow() || !self.header.reputation.is_empty()) &&
            !self.app_protocol() &&
            !self.header.ether && !self.header.arp && !self.header.smb && self.conditions.is_empty() &&
            !self.header.complex_addresses() && self.vars.only_bit_sets() && self.scope.is_none()
    }

    pub fn packet_flow_action(&self, stream: bool) -> bool {
        if self.packet_hook.is_some() { return self.scope.unwrap_or(false) }
        // A protocol header with wire-only predicates is still a
        // packet signature, even after detection selects its parser.
        if self.tls_packet() || (self.packet_app.is_some() && !self.app_payload) || self.protocol_only() {
            return self.scope.unwrap_or_else(|| self.protocol_timeout())
        }
        // A packet/stream signature can match the SYN payload before a
        // stream exists. Only a stateful match has implicit flow scope.
        if !stream && !self.app_protocol() && self.conditions.iter().any(|c|
                matches!(c, Condition::Content(Content { buffer: Buffer::Payload, .. }))) {
            return self.scope.unwrap_or(false)
        }
        self.applies_to_flow()
    }

    pub fn applies_to_flow(&self) -> bool {
        if self.protocol_hostbits() { return self.scope.unwrap_or(false) }
        if self.header.dns.is_some() || (self.inspect_ssh() && !self.conditions.is_empty()) {
            return self.scope.unwrap_or(true)
        }
        if self.conditions.iter().any(|c| matches!(c, Condition::Size(_) | Condition::Rpc(_))) { return self.scope.unwrap_or(false) }
        self.scope.unwrap_or_else(|| (!self.header.ssh && !self.header.flow.required() && self.stream_events.empty() && self.conditions.is_empty()) || self.header.http || self.header.tls ||
            (self.header.proto == Some(Protocol::Tcp) && self.header.stream != Some(false) &&
             self.conditions.iter().any(|c| matches!(c, Condition::Content(_)))))
    }

    pub fn decide(&self, flow: Option<(&crate::flow::Flow, bool)>, stats: &mut crate::driver::Stats)
            -> crate::threshold::Decision {
        if self.mark.active() && flow.is_none_or(|(f, _)| f.context.tunnel.is_none()) {
            stats.pending_mark.combine(self.mark);
        }
        let Some(flow) = flow else { return crate::threshold::Decision::Alert };
        self.decide_subject(crate::threshold::Subject::flow(flow), stats)
    }

    pub(crate) fn decide_untracked(&self, packet: &Packet, time: chrono::DateTime<chrono::Utc>,
                                    stats: &mut crate::driver::Stats) -> crate::threshold::Decision {
        if self.mark.active() && packet.context.tunnel.is_none() { stats.pending_mark.combine(self.mark); }
        self.decide_subject(crate::threshold::Subject::packet(packet, time), stats)
    }

    pub(crate) fn decide_subject(&self, subject: crate::threshold::Subject, stats: &mut crate::driver::Stats)
            -> crate::threshold::Decision {
        if self.suppress.iter().any(|s| s.matches(subject)) {
            stats.suppressed += 1;
            return crate::threshold::Decision::Silent
        }
        let decision = self.threshold.as_ref().map_or(Decision::Alert, |filter| filter.check(subject, stats));
        // PacketAlertFinalize counts a noalert match as suppressed,
        // including config and flowbit actions. A threshold that removes
        // the same match has already charged the counter.
        if self.noalert && self.action != Action::Pass &&
                !matches!(decision, Decision::Silent | Decision::Skip) {
            stats.suppressed += 1;
        }
        decision
    }

    // Frame inspection runs the signature header and the frame list,
    // skipping the packet match list. Defer the header's flowvar check
    // until ranked delivery as a prior match can create the first bit.
    pub(crate) fn matches_variables(&self, flow: &crate::flow::Flow) -> bool {
        self.frame_rule || self.vars.matches(&flow.vars)
    }

    pub(crate) fn frame_header(&self, flow: &crate::flow::Flow) -> bool {
        !self.frame_rule || self.vars.required_bits().next().is_none() || flow.vars.has_flowvar()
    }

    pub(crate) fn bind_hosts(&mut self, hosts: &crate::hostbits::Table) {
        if !self.hosts.is_empty() { self.host_table = Some(hosts.clone()); }
    }

    pub(crate) fn packet_hosts(&self, packet: &Packet, now: i64) -> bool {
        self.hosts.is_empty() || self.host_table.as_ref().is_some_and(|table|
            table.evaluate_ips(&self.hosts, packet.src, packet.dst, now))
    }

    pub(crate) fn test_hosts(&self, flow: &crate::flow::Flow, reverse: bool) -> bool {
        if self.hosts.is_empty() { return true }
        let (src, dst) = if reverse { (flow.dst, flow.src) } else { (flow.src, flow.dst) };
        self.host_table.as_ref().is_some_and(|table|
            table.test_pending(&self.hosts, src, dst, flow.end.timestamp_micros(), &[], &[]))
    }

    pub(crate) fn application_hosts(&self, flow: &crate::flow::Flow, reverse: bool) -> bool {
        if self.hosts.is_empty() { return true }
        let Some(table) = &self.host_table else { return false };
        let (src, dst) = if reverse { (flow.dst, flow.src) } else { (flow.src, flow.dst) };
        let now = flow.end.timestamp_micros();
        if self.frame_rule {
            if !self.frame_header(flow) { return false }
            table.apply(&self.hosts, src, dst, now);
            true
        } else {
            table.evaluate_ips(&self.hosts, src, dst, now)
        }
    }

    pub fn application_decision(&self, flow: &mut crate::flow::Flow, reverse: bool,
                                counts: &mut crate::driver::Stats) -> crate::threshold::Decision {
        self.transaction_decision(flow, reverse, counts, None)
    }

    // The tag list runs after thresholding, including accepted matches
    // that do not emit an alert. Visible signatures are handled once in
    // the final packet queue, after pass and priority resolution.
    pub(crate) fn silent_tag(&self, decision: Decision) -> bool {
        !self.tags.is_empty() && decision != Decision::Skip &&
            (self.noalert || decision == Decision::Silent ||
                decision.action(self.action) == Action::Pass && !self.explicit_alert)
    }

    pub(crate) fn transaction_decision(&self, flow: &mut crate::flow::Flow, reverse: bool,
            counts: &mut crate::driver::Stats, tx: Option<usize>) -> Decision {
        if !self.frame_header(flow) { return Decision::Skip }
        if self.threshold.as_ref().is_some_and(|filter| filter.by_flow()) {
            flow.vars.threshold = true;
        }
        let suppressed = counts.suppressed;
        let decision = self.decide(Some((flow, reverse)), counts);
        if counts.suppressed != suppressed { flow.app_alerts.suppressed(self.rank); }
        if flow.protocol_switching && !self.tags.is_empty() && decision != Decision::Skip {
            crate::tag::defer(flow, self, Some(reverse));
        } else if self.silent_tag(decision) {
            crate::tag::defer(flow, self, None);
        }
        if let Decision::Override(action) = decision { flow.app_alerts.rate(self.rank, tx, action); }
        decision
    }

    /// Keep the wire decision pending until packet rules have also
    /// run. Synthetic flushes have no later packet walk.
    pub(crate) fn stage_action(&self, tx: Option<usize>, flow: &mut crate::flow::Flow,
                                ips: bool, decision: Decision) {
        let action = decision.action(self.action);
        if action == Action::Alert { return }
        let whole = self.scope.unwrap_or(!self.protocol_hostbits());
        let actions = flow.packet_action.get_or_insert_with(Box::default);
        if action == Action::Drop {
            actions.record_drop(crate::flow::TransactionDrop { rank: self.rank, tx,
                visible: !self.noalert && decision != Decision::Silent }, whole, ips);
            flow.record_reject(self.reject);
        } else {
            actions.record_pass(self.rank, whole);
        }
        if whole && !flow.app_alerts.wire() {
            if action == Action::Drop && !ips { flow.passive_drop = true; }
            else if !flow.passive_drop { flow.action.get_or_insert(action); }
        }
    }

    pub(crate) fn application_action(&self, tx: Option<usize>, flow: &mut crate::flow::Flow,
                                     counts: &mut crate::driver::Stats, decision: Decision) -> bool {
        self.stage_action(tx, flow, counts.ips, decision);
        if decision.action(self.action) == Action::Pass && !self.explicit_alert {
            if decision != Decision::Silent && !self.noalert {
                flow.app_alerts.silent_pass(self.rank, counts);
            }
            return false
        }
        decision != Decision::Silent
    }

    // A delivery can advance several transactions at once. Publish
    // variables in parser order, then apply thresholds and alert limits
    // in signature order with the newest transaction first.
    pub(crate) fn stage_transaction(&self, flow: &mut crate::flow::Flow, reverse: bool,
                                    bits: &crate::hooks::Bits) -> bool {
        if flow.transaction_passed(self.rank) || !bits.allows(self) ||
                !self.application_hosts(flow, reverse) { return false }
        bits.record(self);
        self.vars.apply(&mut flow.vars);
        true
    }

    pub(crate) fn deliver_transaction(&self, flow: &mut crate::flow::Flow, reverse: bool,
            counts: &mut crate::driver::Stats, tx: usize) -> bool {
        if flow.transaction_passed(self.rank) { return false }
        let decision = self.application_decision(flow, reverse, counts);
        decision != Decision::Skip && self.application_action(Some(tx), flow, counts, decision) &&
            !self.noalert && flow.record_alert(self.rank, reverse, counts)
    }

    pub(crate) fn scoped_alert(&self, flow: &mut crate::flow::Flow, reverse: bool,
            counts: &mut crate::driver::Stats, tx: usize, bits: &crate::hooks::Bits) -> bool {
        self.stage_transaction(flow, reverse, bits) &&
            self.deliver_transaction(flow, reverse, counts, tx)
    }

    pub(crate) fn transaction_alert(&self, flow: &mut crate::flow::Flow, reverse: bool,
                                    counts: &mut crate::driver::Stats, tx: usize) -> bool {
        self.inspect_application(flow, reverse, counts, Some(tx))
    }

    pub(crate) fn frame_alert(&self, flow: &mut crate::flow::Flow, reverse: bool,
                              counts: &mut crate::driver::Stats) -> bool {
        self.inspect_application(flow, reverse, counts, None)
    }

    pub(crate) fn inspect_application(&self, flow: &mut crate::flow::Flow, reverse: bool,
                           counts: &mut crate::driver::Stats, tx: Option<usize>) -> bool {
        self.apply_application(flow, reverse, counts, tx) && flow.record_alert(self.rank, reverse, counts)
    }

    // Callers with a ranked alert queue account for the match on insertion.
    pub(crate) fn apply_application(&self, flow: &mut crate::flow::Flow, reverse: bool,
                           counts: &mut crate::driver::Stats, tx: Option<usize>) -> bool {
        if flow.transaction_passed(self.rank) { return false }
        self.apply_indexed(flow, reverse, counts, tx, None)
    }

    pub(crate) fn apply_indexed(&self, flow: &mut crate::flow::Flow, reverse: bool,
                               counts: &mut crate::driver::Stats, tx: Option<usize>, index: Option<usize>) -> bool {
        if !self.application_hosts(flow, reverse) { return false }
        let decision = self.transaction_decision(flow, reverse, counts, index);
        if decision == Decision::Skip { return false }
        self.vars.apply(&mut flow.vars);
        self.application_action(tx, flow, counts, decision) && !self.noalert
    }

    /// Apply a transaction or frame match, including silent decisions.
    /// Return true if the output sink should receive an alert.
    pub fn application_alert(&self, flow: &mut crate::flow::Flow, reverse: bool, counts: &mut crate::driver::Stats) -> bool {
        self.apply_packet_alert(flow, reverse, counts) && flow.record_alert(self.rank, reverse, counts)
    }

    // An upgrade can queue the packet match alongside stream and
    // transaction rules. The queue accounts for visible matches.
    pub(crate) fn apply_packet_alert(&self, flow: &mut crate::flow::Flow, reverse: bool,
                                     counts: &mut crate::driver::Stats) -> bool {
        let decision = self.application_decision(flow, reverse, counts);
        if decision == crate::threshold::Decision::Skip { return false }
        self.vars.apply(&mut flow.vars);
        let action = decision.action(self.action);
        if action == Action::Drop { flow.record_reject(self.reject); }
        if self.packet_app.is_some() || self.protocol_only() || self.tls_packet() {
            // Synthetic stream packets use the same scope as a wire
            // match, even when they are the first to select a protocol.
            if self.packet_flow_action(true) {
                match action {
                    Action::Drop if !counts.ips => flow.passive_drop = true,
                    Action::Drop | Action::Pass => flow.action = Some(action),
                    Action::Alert => {}
                }
            }
        } else if (counts.ips && action == Action::Drop) || action == Action::Pass {
            flow.action = Some(action);
        }
        self.visible_packet_alert(flow, counts, decision)
    }

    pub(crate) fn report_application_alert(&self, flow: &mut crate::flow::Flow, reverse: bool,
                                           counts: &mut crate::driver::Stats, decision: crate::threshold::Decision) -> bool {
        self.visible_packet_alert(flow, counts, decision) && flow.record_alert(self.rank, reverse, counts)
    }

    fn visible_packet_alert(&self, flow: &mut crate::flow::Flow, counts: &mut crate::driver::Stats,
                            decision: crate::threshold::Decision) -> bool {
        if self.noalert || decision == crate::threshold::Decision::Silent { return false }
        if decision.action(self.action) == Action::Pass && !self.explicit_alert {
            flow.app_alerts.silent_pass(self.rank, counts);
            return false
        }
        true
    }

    pub fn smb_frame(&self) -> Option<&'static str> {
        if !self.header.smb { return None }
        self.conditions.iter().find_map(|c| match c {
            Condition::Content(Content { buffer: Buffer::Smb(kind), .. }) |
            Condition::FrameSize(Buffer::Smb(kind), _) if kind.contains('.') => Some(*kind),
            _ => None,
        })
    }

    pub fn matches_smb_frame(&self, flow: &crate::flow::Flow, reverse: bool, kind: &str,
                             data: crate::smb::frames::Span<'_>, complete: bool, cursor: usize) -> bool {
        if self.related_frame("smb") == Some(kind) {
            return self.matches_frame_window(flow, reverse, data.head, cursor)
        }
        self.smb_frame() == Some(kind) && self.matches_variables(flow) && self.header.flow_matches(flow, reverse) &&
            self.conditions.iter().all(|c| match c {
                Condition::FrameSize(Buffer::Smb(field), size) => *field == kind &&
                    size.matches((cursor + data.head.len()) as u64),
                Condition::Content(content) if matches!(content.buffer, Buffer::Smb(field) if field == kind) => {
                    if cursor != 0 && content.start { return false }
                    if !complete {
                        // An unseen suffix can still satisfy an end anchor
                        // or disprove an unbounded negative condition.
                        if content.end || (content.negative && !(content.start &&
                                data.head.len() >= content.bytes.len())) { return false }
                        return content.matches_at(data.head, cursor, &mut ByteValues::default());
                    }
                    if data.gap == 0 { return content.matches_at(data.head, cursor, &mut ByteValues::default()) }
                    // Anchors are relative to the whole frame. A match
                    // cannot bridge a missing range or inspect its label.
                    let found = (!content.end && content.matches(data.head) != content.negative) ||
                        (!content.start && content.matches(data.tail) != content.negative);
                    found != content.negative
                }
                Condition::Reverse(want) => *want == reverse,
                Condition::Established(want) => *want == flow.established(),
                _ => false,
            })
    }

    pub(crate) fn smb_event_rule(&self) -> bool { self.smb_event.is_some() }

    pub fn smb_file(&self) -> bool {
        self.generic_magic() || self.generic_file() || (self.header.smb && (self.magic_file.is_some() || self.filestore ||
            self.conditions.iter().any(|c| matches!(c,
                Condition::FileSize(..) | Condition::Content(Content { buffer: Buffer::Smb("data" | "filename"), .. })))))
    }

    pub fn matches_smb_data(&self, flow: &crate::flow::Flow, reverse: bool, version: u8,
                            tx: &serde_json::Value, file: Option<crate::smb::FileView>,
                            event: Option<crate::smb::events::Update>) -> bool {
        let selected = match (self.smb_event, event) {
            (Some(required), Some(update)) => required.matches(update),
            (None, None) => self.smb_file(),
            _ => false,
        };
        if !selected ||
            self.header.dcerpc || !self.transaction_matches(flow, reverse) || !self.matches_variables(flow) ||
            self.smb_version.is_some_and(|v| v != version) { return false }
        self.conditions.iter().all(|c| match c {
            Condition::FileSize(dir, test) => dir.is_none_or(|d| d == reverse) &&
                file.is_some_and(|f| f.finish && test.matches(f.data.len() as u64)),
            Condition::Content(content) => match content.buffer {
                Buffer::Payload => self.transaction_payload(),
                Buffer::Http(crate::http::Buffer::Filename) => tx["filename"].as_str().is_some_and(|s| content.matches(s.as_bytes())),
                Buffer::Http(crate::http::Buffer::Extension) => tx["filename"].as_str().and_then(|s| s.rsplit_once('.'))
                    .is_some_and(|(_, ext)| content.matches(ext.as_bytes())),
                _ if content.file_buffer() == Some("file_data") => file.is_some_and(|f|
                    f.data.get(f.offset..).is_some_and(|bytes| !bytes.is_empty() &&
                        content.matches_at(bytes, f.offset, &mut ByteValues::default()))),
                Buffer::Smb(field) => tx[field].as_str().is_some_and(|s| content.matches(s.as_bytes())),
                Buffer::FileMagic => file.and_then(|f| f.magic).is_some_and(|m| content.matches(m.as_bytes())),
                _ => false,
            },
            Condition::Reverse(want) => *want == reverse,
            Condition::Established(want) => *want == flow.established(),
            _ => false,
        })
    }

    // A file name is present at open. The first content window
    // becomes available later, even if the same rule also tests magic.
    pub(crate) fn smb_waits_for_data(&self) -> bool {
        let mut wait = self.magic_file.is_none();
        for condition in &self.conditions {
            if let Condition::Content(c) = condition {
                match c.file_buffer() {
                    Some("file_data") => return true,
                    Some("file.name") => wait = false,
                    _ => {}
                }
            }
        }
        wait
    }

    pub(crate) fn smb_filename(&self) -> bool {
        self.conditions.iter().any(|c| matches!(c,
            Condition::Content(Content { buffer: Buffer::Smb("filename"), .. })))
    }

    // SMB only exposes a stub when the transaction carries non-empty
    // RPC data. Missing-list tests therefore also visit ordinary SMB
    // transactions. Named pipes are inspected by the pipe tracker.
    pub(crate) fn smb_without_stub(&self) -> bool {
        self.header.dcerpc && self.conditions.iter().any(|condition|
            matches!(condition, Condition::Content(c) if c.buffer == Buffer::DceStub && c.optional()))
    }

    pub(crate) fn smb_inspection(&self) -> bool {
        self.header.smb && (self.hook().is_some() || self.smb_metadata()) || self.smb_without_stub()
    }

    fn missing_stub_matches(&self, flow: &crate::flow::Flow, reverse: bool, version: u8) -> bool {
        self.smb_without_stub() && self.smb_version.is_none_or(|v| v == version) &&
            self.matches_variables(flow) && self.header.flow_matches(flow, reverse) &&
            self.conditions.iter().all(|condition| match condition {
                Condition::Reverse(want) => *want == reverse,
                Condition::Established(want) => flow.established() == *want,
                Condition::Content(c) => c.buffer == Buffer::DceStub && c.optional(),
                _ => false,
            })
    }

    pub(crate) fn matches_smb_policy(&self, flow: &crate::flow::Flow, reverse: bool,
            tx: crate::smb::PolicyTransaction<'_>) -> bool {
        if self.header.dcerpc {
            return match tx.call {
                Some(call) => self.matches_dcerpc(flow, call, reverse, Some(tx.version)),
                None => self.missing_stub_matches(flow, reverse, tx.version),
            }
        }
        if self.smb_event_rule() || self.smb_file() {
            if !self.smb_event_rule() && tx.file.is_none() { return false }
            let file = tx.file.filter(|f| f.finish || f.data.len() >= crate::smb::INSPECT_MIN ||
                self.magic_file.is_some() || self.smb_event_rule());
            return self.matches_smb_data(flow, reverse, tx.version, tx.tx, file,
                if self.smb_event_rule() { tx.event } else { None })
        }
        let metadata = self.conditions.iter().any(|c| matches!(c.buffer(), Some(Buffer::Smb(_))));
        self.matches_smb(flow, reverse, tx.version, tx.tx, metadata)
    }

    pub(crate) fn smb_metadata(&self) -> bool {
        self.header.smb && self.conditions.iter().any(|c| c.buffer().is_some_and(|b|
            matches!(b, Buffer::Smb(_)) && b.transaction_progress().is_some()))
    }

    pub fn matches_smb(&self, flow: &crate::flow::Flow, reverse: bool, version: u8,
                       tx: &serde_json::Value, pending: bool) -> bool {
        if self.header.dcerpc {
            return pending && tx.get("dcerpc").is_none() && self.missing_stub_matches(flow, reverse, version)
        }
        if self.smb_event.is_some() || self.smb_frame().is_some() || self.smb_file() { return false }
        let metadata = self.conditions.iter().any(|c| matches!(c.buffer(), Some(Buffer::Smb(_))));
        if (pending && !metadata) || (metadata && !pending && tx["response_done"] != true) { return false }
        // Tree names and session metadata are request buffers. A
        // passive ACK can complete a response on a client packet.
        if metadata && reverse { return false }
        self.header.smb && !self.header.dcerpc && self.smb_version.is_none_or(|v| v == version) &&
            self.matches_variables(flow) && self.transaction_matches(flow, reverse) && self.conditions.iter().all(|c| match c {
                Condition::Reverse(want) => reverse == *want,
                Condition::Established(want) => flow.established() == *want,
                _ => {
                    let Some(Buffer::Smb(field)) = c.buffer() else { return false };
                    // File logs inherit the tree name. Only TREE_CONNECT
                    // transactions publish the share and named-pipe buffers.
                    let object = if matches!(field, "user" | "domain") {
                        &tx["ntlmssp"]
                    } else if tx["command"].as_str().is_some_and(|name|
                            name.ends_with("_TREE_CONNECT") || name.ends_with("_TREE_CONNECT_ANDX")) {
                        tx
                    } else {
                        return c.optional()
                    };
                    c.values(flow, 0, false, |test| object[field].as_str().is_some_and(|value| test(value.as_bytes())))
                }
            })
    }

    pub fn http_bits_match(&self, flow: &crate::flow::Flow, id: usize) -> bool {
        self.tx_required.iter().all(|key| flow.firewall.hooks().http_bits.get(&id).is_some_and(|set| set.contains(key)))
    }

    pub fn set_http_bits(&self, flow: &mut crate::flow::Flow, id: usize) {
        if !self.tx_set.is_empty() {
            flow.firewall.hooks_mut().http_bits.entry(id).or_default().extend(self.tx_set.iter().cloned());
        }
    }

    pub fn dns_packet_script(&self) -> bool {
        self.header.dns.is_some() && self.app_phase.is_none()
    }

    // A protocol can qualify either a packet predicate or unmodified
    // payload. Remove the transaction selector once it has become a
    // detection predicate. Endpoint and transport checks still apply.
    fn select_packet_protocol(&mut self, vars: &BTreeMap<String, String>, raw: bool) {
        use crate::app_proto::App;
        if self.header.paired || self.app_phase.is_some() ||
                self.script.is_some() || self.frame_filter.is_some() || self.ftp_command.is_some() ||
                self.ftp_bounce || self.smb_event.is_some() || self.smb_version.is_some() ||
                self.ssh_frame.is_some() || self.nfs_frame.is_some() || self.smtp_frame.is_some() ||
                self.dns_frame || self.frame.is_some() || self.filestore || self.magic_file.is_some() ||
                self.bypass || !self.tx_required.is_empty() || !self.tx_set.is_empty() ||
                (!raw && (!self.hosts.is_empty() || !self.conditions.iter().all(Condition::packet_test))) {
            return
        }
        let h = &mut self.header;
        if h.doh2 && self.config != config::PostMatch::None {
            h.doh2 = false;
            h.http = false;
            self.packet_app = Some(App::Doh2);
            return
        }
        if !h.doh2 {
            if let Some(kind) = h.dns.take() {
                self.packet_app = Some(App::dns(kind));
                return
            }
        }
        if let Some(proto) = h.datagram.take() {
            self.packet_app = Some(App::datagram(proto));
            return
        }
        if let Some(name) = &h.template {
            self.packet_app = if name.as_ref() == "template" { Some(App::Template) }
                else { crate::template::registered(vars, name).map(App::Plugin) };
            if self.packet_app.is_some() { h.template = None; }
            return
        }
        for (active, app) in [
            (&mut h.ssh, App::Ssh), (&mut h.smtp, App::Smtp), (&mut h.ftp, App::Ftp),
            (&mut h.smb, App::Smb), (&mut h.dcerpc, App::Dcerpc), (&mut h.mqtt, App::Mqtt),
            (&mut h.pgsql, App::Pgsql), (&mut h.ldap, App::Ldap), (&mut h.sip, App::Sip),
            (&mut h.rdp, App::Rdp), (&mut h.rfb, App::Rfb), (&mut h.nfs, App::Nfs),
            (&mut h.enip, App::Enip), (&mut h.modbus, App::Modbus), (&mut h.dnp3, App::Dnp3),
            (&mut h.imap, App::Imap), (&mut h.pop3, App::Pop3), (&mut h.telnet, App::Telnet),
            (&mut h.krb, App::Krb), (&mut h.websocket, App::Websocket), (&mut h.transfer, App::FtpData),
            (&mut h.ike, App::Ike), (&mut h.quic, App::Quic), (&mut h.dhcp, App::Dhcp),
            (&mut h.tftp, App::Tftp),
        ] {
            if *active {
                *active = false;
                self.packet_app = Some(app);
                return
            }
        }
    }

    pub(crate) fn packet_protocol(&self) -> Option<crate::app_proto::App> { self.packet_app }

    pub(crate) fn protocol_guess(&self) -> bool {
        self.packet_app.is_some() || self.app_payload
    }

    pub(crate) fn packet_protocol_matches(&self, flow: &crate::flow::Flow) -> bool {
        use crate::app_proto::App;
        let current = flow.pending_starttls().unwrap_or_else(|| flow.detection.current());
        match self.packet_app {
            Some(App::Dcerpc) => matches!(current, App::Dcerpc | App::Smb),
            Some(app) => current == app,
            None if self.tls_packet() => current == App::Tls,
            None => self.protocol_only() && self.http_protocol(flow),
        }
    }

    pub fn protocol_only(&self) -> bool { self.http_packet }

    fn classify_http_packet(&self) -> bool {
        !self.filestore && self.header.http && !self.header.paired && !self.header.doh2 &&
            self.app_phase.is_none() && self.h2_global.is_none() && self.frame_filter.is_none() &&
            self.tx_required.is_empty() && self.tx_set.is_empty() &&
            self.conditions.iter().all(Condition::packet_test)
    }

    fn http_protocol(&self, flow: &crate::flow::Flow) -> bool {
        let version = if let Some(h2) = &flow.http2 {
            h2.packet_version()
        } else if flow.http.as_ref().is_some_and(|h| h.detected()) {
            Some(1)
        } else {
            match flow.detection.name() {
                Some("http") => Some(1),
                Some("http2") => Some(2),
                _ => None,
            }
        };
        version.is_some_and(|v| self.header.http_version.is_none_or(|want| want == v))
    }

    pub(crate) fn protocol_flush(&self) -> bool {
        let tcp = self.header.proto == Some(Protocol::Tcp) && !self.app_protocol() &&
            (!self.conditions.is_empty() || self.vars.reads_flow()) && self.stream_events.empty() && self.packet_hook.is_none() &&
            self.header.reputation.is_empty() && self.action == Action::Alert;
        (tcp || self.config_timeout() || self.packet_app.is_some() || self.tls_packet() || self.protocol_only() && self.header.http_version != Some(2)) &&
            (self.action == Action::Alert || !self.packet_flow_action(true)) &&
            self.header.stream != Some(false) && self.header.sizes.is_empty() &&
            self.script.is_none() && self.header.protocols.is_empty() &&
            self.conditions.iter().all(|c| matches!(c, Condition::Reverse(_) | Condition::Established(_)))
    }

    pub(crate) fn config_timeout(&self) -> bool {
        self.config != config::PostMatch::None && !self.app_protocol() && !self.header.smb &&
            matches!(self.header.proto, None | Some(Protocol::Tcp))
    }

    /// Bare protocol signatures can run on synthetic stream ends.
    /// Packet header, size and state predicates require wire inspection.
    pub fn protocol_timeout(&self) -> bool {
        (self.protocol_only() || self.tls_packet() || self.packet_app.is_some() || self.config_timeout()) &&
            self.header.stream != Some(false) &&
            !self.header.flow.required() && self.header.sizes.is_empty() &&
            self.header.reputation.is_empty() && self.script.is_none() && self.packet_hook.is_none() &&
            self.stream_events.empty() && self.header.protocols.is_empty() &&
            self.conditions.iter().all(|c| matches!(c, Condition::Reverse(_)))
    }

    pub fn has_app_test(&self) -> bool {
        self.conditions.iter().any(|c| !matches!(c, Condition::Reverse(_) | Condition::Established(_) | Condition::Content(Content { buffer: Buffer::Address(_), .. }) | Condition::Dataset(Buffer::Address(_), _)))
    }

    pub(crate) fn checks_file_size(&self, reverse: bool) -> bool {
        self.conditions.iter().any(|c| matches!(c, Condition::FileSize(dir, _) if dir.is_none_or(|d| d == reverse)))
    }

    pub fn http_streaming(&self, reverse: bool) -> bool {
        use crate::http::Buffer::{RequestBody, ResponseBody};
        let field = if reverse { ResponseBody } else { RequestBody };
        if reverse && (self.filestore || self.part_name_test()) {
            return self.part_name_test() &&
                !self.conditions.iter().any(|c| matches!(c, Condition::FileSize(..) | Condition::FileHash(_) | Condition::Content(Content { buffer: Buffer::Http(ResponseBody), .. })));
        }
        // HTP presents each inspection window as a buffer. Negation,
        // endswith and bsize can match that delivery, even while the
        // body is still growing. File metadata may require a close.
        !self.filestore && self.conditions.iter().any(|c| matches!(c,
            Condition::Content(Content { buffer: Buffer::Http(f), .. }) |
            Condition::BufferSize(f, ..) if *f == field || *f == crate::http::Buffer::Message(reverse) ||
                (!reverse && *f == crate::http::Buffer::Upload) ||
                (!reverse && *f == ResponseBody && matches!(c, Condition::Content(Content { file_instance: 1.., .. }))))) &&
            !self.conditions.iter().any(|c| matches!(c,
                Condition::FileSize(..) | Condition::FileHash(_) | Condition::Entropy(..)))
    }

    fn http_stream_buffer(&self) -> bool {
        self.conditions.iter().any(|c| matches!(c,
            Condition::Content(Content { buffer: Buffer::Http(crate::http::Buffer::Stream), .. }) |
            Condition::BufferSize(crate::http::Buffer::Stream, ..)))
    }

    pub(crate) fn http_message_frame(&self) -> Option<bool> {
        match self.related.kind("http") {
            Some("request") => return Some(false),
            Some("response") => return Some(true),
            _ => {}
        }
        let mut side = None;
        for condition in &self.conditions {
            match condition {
                Condition::Content(Content { buffer: Buffer::Http(crate::http::Buffer::Message(d)), .. }) |
                Condition::BufferSize(crate::http::Buffer::Message(d), ..) => side = Some(*d),
                Condition::Reverse(_) | Condition::Established(_) => (),
                _ => return None,
            }
        }
        side
    }

    pub fn http_raw_headers(&self) -> bool {
        self.http_buffer(crate::http::Buffer::RawHeaders)
    }

    // Aggregate headers require progress beyond the header phase.
    // A request buffer on a paired rule remains available on a 101.
    pub(crate) fn response_header_block(&self) -> bool {
        use crate::http::Buffer::{Headers, Names, RawHeaders, Start};
        self.conditions.iter().any(|test| match test {
            Condition::Content(Content { buffer: Buffer::Http(Headers | Names | RawHeaders | Start), side, .. }) =>
                !self.header.paired || *side != Some(false),
            Condition::Dataset(Buffer::Http(Headers | Names | RawHeaders | Start), _) |
            Condition::BufferSize(Headers | Names | RawHeaders | Start, ..) |
            Condition::Entropy(Buffer::Http(Headers | Names | RawHeaders | Start), _) => true,
            _ => false,
        })
    }

    pub fn http_trailer(&self) -> bool {
        self.http_raw_headers() || self.http_buffer(crate::http::Buffer::Headers)
    }

    fn http_buffer(&self, field: crate::http::Buffer) -> bool {
        self.conditions.iter().any(|c| matches!(c,
            Condition::Content(Content { buffer: Buffer::Http(b), .. }) |
            Condition::Dataset(Buffer::Http(b), _) |
            Condition::BufferSize(b, ..) | Condition::Entropy(Buffer::Http(b), _) if *b == field))
    }

    pub fn http_frame(&self) -> bool {
        self.conditions.iter().any(|c| matches!(c,
            Condition::Content(Content { buffer: Buffer::Http(crate::http::Buffer::Message(_) | crate::http::Buffer::Stream), .. }) |
            Condition::BufferSize(crate::http::Buffer::Message(_) | crate::http::Buffer::Stream, ..)))
    }

    pub(crate) fn hook(&self) -> Option<usize> { self.app_phase }

    // A plain hook is reconsidered while its progress is current. Once the
    // parser advances, remember its final match. Buffer inspection and Lua
    // scripts keep their own transaction state.
    pub(crate) fn plain_hook(&self) -> bool {
        self.app_phase.is_some() && self.script.is_none() && !self.filestore &&
            !self.tls_store && self.plain_conditions()
    }

    pub(crate) fn plain_conditions(&self) -> bool {
        self.smb_version.is_none() && self.smb_event.is_none() && self.conditions.iter().all(|c| matches!(c, Condition::Reverse(_) | Condition::Established(_)))
    }

    // A transaction-bit read can retry while the parser remains at the
    // requested phase. Once past it, a late writer cannot revive it.
    pub(crate) fn missed_bit_hook(&self, progress: usize) -> bool {
        !self.tx_required.is_empty() && self.hook().is_some_and(|p| progress > p)
    }

    pub(crate) fn matches_hook(&self, flow: &crate::flow::Flow, reverse: bool, progress: usize) -> bool {
        self.app_phase.is_some_and(|p| p <= progress) && self.matches_hook_conditions(flow, reverse)
    }

    pub(crate) fn matches_hook_conditions(&self, flow: &crate::flow::Flow, reverse: bool) -> bool {
        self.matches_variables(flow) &&
            self.header.flow_matches(flow, reverse) && self.conditions.iter().all(|c| match c {
                Condition::Reverse(want) => *want == reverse,
                Condition::Established(want) => *want == flow.established(),
                _ => false,
            })
    }

    pub fn http_hook(&self) -> Option<usize> {
        self.app_phase.filter(|_| self.header.http_version == Some(1))
    }

    pub fn http_ready(&self) -> usize { self.http_phase(None) }

    // At a protocol switch HTP can retire with an unfinished header
    // block. Inspect published values but do not infer missing ones.
    fn http_missing(tx: suricata_htp::native::View<'_>, reverse: bool, field: crate::http::Buffer) -> bool {
        use crate::http::Buffer::*;
        let (request, response) = tx.progress();
        let progress = if reverse { response as usize } else { request as usize };
        progress >= match field {
            Line | ResponseLine | Method | Uri | RawUri | Status | StatusMessage => 2,
            Upload | RequestBody | ResponseBody | Filename | Extension => 4,
            _ => 3,
        }
    }

    // A complete header value can be inspected while the parser is
    // waiting for the next header. Absence still requires the end of headers.
    pub fn early_header(&self, reverse: bool) -> bool {
        use crate::http::Buffer::{Names, Headers, RawHeaders};
        let mut individual = false;
        for condition in &self.conditions {
            match condition {
                Condition::Content(Content { buffer: Buffer::Payload, .. }) => continue,
                Condition::Content(c) if c.negative || c.presence == Presence::Absent => return false,
                Condition::Content(Content { buffer: Buffer::Http(Names | Headers | RawHeaders), .. }) |
                Condition::BufferSize(Names | Headers | RawHeaders, ..) => return false,
                _ if condition.header_instance() == Some(reverse) => individual = true,
                _ => {}
            }
        }
        individual
    }

    pub fn early_user_agent(&self) -> bool {
        self.conditions.iter().any(|c| matches!(c, Condition::Content(Content {
            buffer: Buffer::Http(crate::http::Buffer::UserAgent), negative: false, .. }))) &&
            !self.conditions.iter().any(|c| matches!(c, Condition::Content(c) if c.negative || c.optional()))
    }

    pub fn early_http_event(&self) -> bool {
        self.http_hook().is_none() && self.conditions.iter().all(|c|
            matches!(c, Condition::HttpEvent(_) | Condition::Reverse(_) | Condition::Established(_))) &&
            // A failed upgrade is a flow transition inspected once per
            // direction at the normal request and response hooks.
            self.conditions.iter().any(|c| matches!(c,
                Condition::HttpEvent(crate::http::EventCode::Htp(_) | crate::http::EventCode::Extra(_))))
    }

    pub fn http_phase(&self, side: Option<bool>) -> usize {
        if self.filestore { return 4 }
        self.http_content_phase(side)
    }

    pub(crate) fn http_content_phase(&self, side: Option<bool>) -> usize {
        use crate::http::Buffer as Field;
        if self.magic_file.is_some() { return 4 }
        if let Some(phase) = self.app_phase { return phase }
        self.conditions.iter().filter_map(|condition| {
            let field = match condition {
                Condition::Content(Content { buffer: Buffer::Http(field), side: dir, .. })
                    if side.is_none() || *dir == side => field,
                Condition::Dataset(Buffer::Http(field), _) => field,
                Condition::BufferSize(field, ..) | Condition::Entropy(Buffer::Http(field), _)
                    if side.is_none() || field.direction() == side => field,
                Condition::FileHash(_) => return Some(4),
                Condition::FileSize(dir, _) if side.is_none() || dir.is_none() || side == *dir => return Some(4),
                _ => return None,
            };
            Some(match field {
                Field::Line | Field::ResponseLine | Field::Method | Field::Uri |
                Field::RawUri | Field::Status | Field::StatusMessage => 2,
                Field::Message(_) | Field::Upload | Field::RequestBody | Field::ResponseBody | Field::Filename | Field::Extension => 4,
                _ => 3,
            })
        }).max().unwrap_or(0)
    }

    // Finite relative windows retain enough history to span segment boundaries.
    pub fn stream_width(&self) -> Option<usize> {
        self.inspection_width(false)
    }

    fn payload_protocol_matches(&self, flow: &crate::flow::Flow) -> bool {
        if self.packet_app.is_some() { return self.packet_protocol_matches(flow) }
        (!self.header.http || self.http_protocol(flow)) &&
            (!self.header.ftp || flow.ftp.is_some()) &&
            (!self.header.ssh || flow.ssh.is_some()) &&
            (!self.header.transfer || flow.transfer.is_some()) &&
            (!self.header.smb || flow.smb.is_some()) &&
            (!self.header.smtp || flow.smtp.is_some()) &&
            (!self.header.tls || flow.tls.is_some())
    }

    fn prepare_stream(&mut self) {
        let width = [false, true].map(|passive| self.calculate_width(passive));
        self.stream_plan = Some(StreamPlan {
            width,
            compound: width[1] == Some(65536) && self.compound_stream(),
            bounded: self.has_packet_bound(),
        });
    }

    pub fn inspection_width(&self, passive: bool) -> Option<usize> {
        if let Some(plan) = &self.stream_plan { return plan.width[usize::from(passive)] }
        self.calculate_width(passive)
    }

    fn calculate_width(&self, passive: bool) -> Option<usize> {
        // stream_size constrains flow progress at inspection time.
        // Payload content can still require the reassembled stream.
        // An explicit ip_proto mask selects packet content even if it
        // admits TCP. A generic IP header alone also admits raw streams.
        if self.frame_filter.is_some() || self.header.ip_protocols.is_some() { return None }
        if self.replaces || self.script.as_ref().is_some_and(crate::lua::Script::needs_packet) { return None }
        if !self.stream_events.empty() { return None }
        if self.smtp_frame.is_some() || self.header.pgsql || self.header.dcerpc { return None }
        if self.app_payload {
            if self.header.proto == Some(Protocol::Udp) || self.header.stream == Some(false) || self.conditions.iter().any(|c|
                    matches!(c, Condition::Size(_) | Condition::Established(false))) { return None }
            let mut width = None;
            for condition in &self.conditions {
                let Condition::Content(c) = condition else { continue };
                width = Some(if width.is_some() { 65536 } else { sequence::width(c).unwrap_or(65536) });
            }
            return width;
        }
        if (!passive && self.reject.is_some()) ||
            !(self.header.proto == Some(Protocol::Tcp) || (self.header.proto.is_none() &&
                !self.app_protocol() && !self.header.pkthdr && !self.header.arp && !self.header.ether)) ||
            self.header.stream == Some(false) || self.header.dns.is_some() || self.header.mqtt || self.header.dhcp || self.header.sip || self.header.ssh || self.header.tls || self.header.http_version == Some(2) { return None }
        let mut width = None;
        for c in &self.conditions {
            match c {
                Condition::Content(content) if matches!(content.buffer, Buffer::Payload) => {
                    if width.is_none() {
                        width = sequence::width(content);
                        if width.is_some() { continue }
                    }
                    // Unbounded relative matches, regular expressions and
                    // independent contents inspect the same delivered block.
                    // Retain at most the relative byte operation window.
                    if !self.compound_stream() { return None }
                    width = Some(65536);
                }
                Condition::Entropy(Buffer::Payload, _) => { width.get_or_insert(1); }
                Condition::Reverse(_) | Condition::Established(true) => {}
                _ => return None,
            }
        }
        width
    }

    fn compound_stream(&self) -> bool {
        (self.stream_only() || (!self.app_protocol() && !self.header.smb)) &&
            self.conditions.iter().all(|condition| match condition {
            Condition::Content(first) => matches!(first.buffer, Buffer::Payload) &&
                std::iter::once(first).chain(&first.following).all(|c|
                    c.transforms == Transforms::default() &&
                    c.modifiers.as_ref().is_none_or(|m| m.operation.is_none() && m.variables.is_empty())),
            Condition::Reverse(_) | Condition::Established(true) => true,
            _ => false,
        })
    }

    // The dsize signature mask distinguishes comparisons that require
    // payload inspection from those that only need the wire length.
    // The same distinction applies after a stream drop and when a
    // protocol disables payload inspection.
    fn size_requires_payload(size: &Comparison) -> bool {
        use crate::uint::DetectUintMode::*;
        matches!(size.mode, DetectUintModeRange | DetectUintModeGt | DetectUintModeNe | DetectUintModeGte) ||
            size.mode == DetectUintModeEqual && size.arg1 > 0
    }

    pub(crate) fn inspects_packet_payload(&self) -> bool {
        self.conditions.iter().any(|c| match c {
            Condition::Size(size) => Self::size_requires_payload(size),
            Condition::Content(Content { buffer: Buffer::Payload, .. }) |
            Condition::Dataset(Buffer::Payload, _) | Condition::Entropy(Buffer::Payload, _) => true,
            _ => false,
        })
    }

    // stream_size enables packet inspection alongside the raw stream,
    // but does not reset the offset or discard overlap between chunks.
    pub(crate) fn also_inspects_packet(&self) -> bool {
        self.packet_bound() || !self.header.sizes.is_empty() && self.header.stream.is_none()
    }

    pub fn packet_bound(&self) -> bool {
        self.stream_plan.as_ref().map_or_else(|| self.has_packet_bound(), |p| p.bounded)
    }

    fn has_packet_bound(&self) -> bool {
        self.conditions.iter().any(|c| matches!(c, Condition::Content(c)
            if c.depth.is_some() || c.offset_set || c.start ||
                (c.end && (self.app_payload || sequence::byte_operations(c)))))
    }

    fn ip_header_only(&self) -> bool {
        !self.app_protocol() && self.script.is_none() && !self.header.arp && !self.header.ether &&
            !self.header.pkthdr && self.header.sizes.is_empty() && self.header.protocols.is_empty() &&
            !self.header.flow.required() && self.stream_events.empty() &&
            self.header.wildcards()[2..] == [true, true] && self.conditions.is_empty()
    }

    fn inspects_app_buffer(&self) -> bool {
        self.frame_rule || self.app_phase.is_some() || ((self.app_protocol() || self.header.smb) &&
            !self.app_payload && self.packet_app.is_none() && !self.protocol_only() &&
            !self.tls_packet() && self.conditions.iter().any(|c| !c.packet_test() &&
                !matches!(c, Condition::Content(Content { buffer: Buffer::Payload, .. }))))
    }

    fn stream_compatible(&self) -> bool {
        self.script.is_none() && !self.header.arp && !self.header.ether && !self.header.pkthdr &&
            self.stream_events.empty() &&
            self.conditions.iter().all(|c| matches!(c, Condition::Reverse(_) | Condition::Established(_) |
                Condition::Content(Content { buffer: Buffer::Payload, .. })))
    }

    pub fn stream_only(&self) -> bool {
        // only_stream selects the payload inspection buffer. A flow-only
        // signature still runs on packets, including non-TCP protocols.
        self.header.stream == Some(true) && !self.inspects_app_buffer() && self.conditions.iter().any(|c|
            !matches!(c, Condition::Reverse(_) | Condition::Established(_)))
    }

    pub fn stream_matches(&self, flow: &crate::flow::Flow, reverse: bool,
                          bytes: &[u8], base: usize, new: std::ops::Range<usize>, values: &mut ByteValues) -> bool {
        if self.header.http && !self.app_payload && !flow.http.as_ref().is_some_and(|s| s.detected()) { return false }
        if (self.app_payload && !self.payload_protocol_matches(flow)) || !self.matches_variables(flow) {
            return false
        }
        if self.app_payload && self.header.tls && self.packet_bound() && !self.stream_only() {
            // On a TLS record flush, packet-relative offsets start at
            // the newly delivered data, after the retained overlap.
            let Some(record) = bytes.get(new) else { return false };
            return !record.is_empty() && self.header.flow_matches(flow, reverse) &&
                self.conditions.iter().all(|c| match c {
                    Condition::Content(c) => c.matches_with_bytes(record, values),
                    Condition::Reverse(want) => *want == reverse,
                    Condition::Established(true) => true,
                    _ => false,
                })
        }
        if self.app_payload || self.stream_plan.as_ref().map_or_else(
                || self.inspection_width(true) == Some(65536) && self.compound_stream(), |p| p.compound) {
            if !self.header.flow_matches(flow, reverse) { return false }
            let mut fresh = false;
            for condition in &self.conditions {
                match condition {
                    Condition::Reverse(want) if *want != reverse => return false,
                    Condition::Content(c) => {
                        // Absolute offsets must never restart at the left
                        // edge of a sliding window or after a stream gap.
                        if base != 0 && (c.start || c.depth.is_some() || c.offset_set) { return false }
                        if sequence::stream_matches(c, bytes, new.start, values) { fresh = true; }
                        else if !c.matches(bytes) { return false }
                    }
                    _ => {}
                }
            }
            return fresh
        }
        self.inspection_width(true).is_some() && (!self.header.smtp || flow.smtp.is_some()) && self.header.flow_matches(flow, reverse)
            && self.conditions.iter().all(|condition| match condition {
                Condition::Content(c) if sequence::byte_operations(c) =>
                    base == 0 && sequence::stream_matches(c, bytes, new.start, values),
                Condition::Content(c) if c.modifiers.is_some() || !c.following.is_empty() =>
                    sequence::stream_matches(c, bytes, new.start, values),
                Condition::Content(c) => c.matches_window(bytes, base, &new),
                Condition::Entropy(Buffer::Payload, test) => test.matches(Some(flow), &bytes[new.clone()]),
                Condition::Reverse(want) => reverse == *want,
                Condition::Established(true) => true,
                _ => false,
            })
    }

    fn generic_data(&self) -> bool {
        self.header.plain_tcp && self.conditions.iter().any(|c|
            matches!(c, Condition::Content(Content { file_instance: 1.., .. }))) && self.generic_file()
    }

    fn generic_file(&self) -> bool {
        let file = |c: &Condition| matches!(c, Condition::FileSize(..) |
            Condition::Content(Content { file_instance: 1.., .. }) |
            Condition::Content(Content {
                buffer: Buffer::Http(crate::http::Buffer::Filename | crate::http::Buffer::Extension), .. }));
        self.header.plain_tcp && self.header.http && self.conditions.iter().any(file) &&
            self.conditions.iter().all(|c| file(c) || matches!(c, Condition::Reverse(_) | Condition::Established(_) |
                Condition::Content(Content { buffer: Buffer::FileMagic | Buffer::Payload, .. })))
    }

    fn generic_magic(&self) -> bool {
        self.header.plain_tcp && self.magic_file.is_some() && self.conditions.iter().all(|c|
            matches!(c, Condition::Content(Content { buffer: Buffer::FileMagic | Buffer::Payload, .. }) |
                Condition::Established(_) | Condition::Reverse(_)))
    }

    fn matches_magic(&self, content: &Content, data: &[u8], complete: bool) -> bool {
        self.magic_file.as_ref().and_then(|db| crate::http::magic(db, data, complete))
            .is_some_and(|name| content.matches(name.as_bytes()))
    }

    pub(crate) fn magic_prefilter(&self) -> bool {
        prefilter::pattern(self).is_some_and(|c| c.buffer == Buffer::FileMagic)
    }

    // A signature group can request file metadata before the full
    // header and content checks decide whether the signature matches.
    pub(crate) fn file_magic_group(&self, port: u16, reverse: bool) -> Option<std::sync::Arc<str>> {
        let db = self.magic_file.as_ref()?;
        if !self.header.server_port_group(port, !self.header.paired && reverse) ||
                self.conditions.iter().any(|c| matches!(c, Condition::Reverse(want) if *want != reverse)) {
            return None
        }
        Some(db.clone())
    }

    pub fn http_magic(&self, reverse: bool) -> Option<std::sync::Arc<str>> {
        if !self.header.http ||
            self.conditions.iter().any(|c| matches!(c, Condition::Reverse(dir) if *dir != reverse)) {
            return None
        }
        self.magic_file.clone()
    }

    pub fn upload_data(&self) -> bool {
        self.conditions.iter().any(|c| matches!(c,
            Condition::Content(Content { file_instance: 1.., side: None | Some(false), .. })))
    }

    pub fn upload_properties(&self) -> bool {
        self.conditions.iter().any(|c| matches!(c,
            Condition::FileSize(None | Some(false), _) | Condition::FileHash(_)))
    }

    pub fn upload_matches(&self, part: &crate::multipart::Part<'_>) -> bool {
        part.closed && self.conditions.iter().all(|c| match c {
            Condition::FileSize(None | Some(false), cmp) => cmp.matches(part.data.len() as u64),
            Condition::FileHash(test) => test.matches(part.data),
            _ => true,
        })
    }

    pub fn part_name_test(&self) -> bool {
        self.conditions.iter().any(|c| matches!(c, Condition::Content(Content {
            buffer: Buffer::Http(crate::http::Buffer::Filename | crate::http::Buffer::Extension), .. })))
    }

    pub fn body_md5(&self) -> bool {
        self.conditions.iter().any(|c| matches!(c,
            Condition::Content(Content { buffer: Buffer::Email("body_md5"), .. })))
    }

    pub fn command_only(&self) -> bool {
        (self.ftp_command.is_some() || (self.header.transfer && self.app_phase.is_some())) &&
            !self.filestore && self.conditions.iter().all(|c|
            matches!(c, Condition::Established(_) | Condition::Reverse(_)))
    }

    pub(crate) fn deferred_request_body(&self) -> bool {
        self.response_pattern() && self.http_buffer(crate::http::Buffer::RequestBody)
    }

    pub(crate) fn request_magic(&self) -> bool {
        self.magic_file.is_some() && self.conditions.iter().any(|c| matches!(c,
            Condition::Content(Content { buffer: Buffer::FileMagic, side: Some(false), .. })))
    }

    pub(crate) fn response_pattern(&self) -> bool {
        self.pair_pattern == direction::Pattern::Response
    }

    pub(crate) fn http_raw_window(&self) -> bool {
        self.header.http && self.header.paired && self.transaction_payload() &&
            (self.file_data() || self.http_buffer(crate::http::Buffer::RequestBody))
    }

    pub(crate) fn paired_stream_ready(&self, length: usize, complete: bool) -> bool {
        match self.pair_pattern {
            direction::Pattern::Response => false,
            direction::Pattern::Body => complete || length >= 32768,
            direction::Pattern::Magic => complete || length >= 512,
            direction::Pattern::Other => true,
        }
    }

    // A rule first selected by the response cannot revisit the
    // request stream or a request file that has already been pruned.
    pub(crate) fn paired_request_retired(&self, h2: bool, raw: bool) -> bool {
        use crate::http::Buffer as Http;
        if self.pair_pattern != direction::Pattern::Response && (!self.payload_prefilter() || raw) { return false }
        self.conditions.iter().any(|c| match c {
            Condition::FileSize(Some(false), _) => true,
            Condition::Content(c) if c.side == Some(false) => c.file_buffer().is_some() ||
                h2 && c.buffer == Buffer::Http(Http::RequestBody),
            Condition::BufferSize(Http::RequestBody, ..) => h2,
            _ => false,
        })
    }

    pub(crate) fn file_selector(&self) -> bool {
        self.conditions.iter().any(|c| matches!(c, Condition::Content(content)
            if content.file_buffer().is_some()))
    }

    pub(crate) fn file_data(&self) -> bool {
        self.conditions.iter().any(|c| matches!(c, Condition::Content(content)
            if content.file_buffer() == Some("file_data")))
    }

    pub(crate) fn transfer_name_only(&self) -> bool {
        use crate::http::Buffer::{Extension, Filename};
        self.conditions.iter().any(|c| matches!(c, Condition::Content(_))) &&
            self.conditions.iter().all(|c| matches!(c,
                Condition::Established(_) | Condition::Reverse(_) |
                Condition::Content(Content { buffer: Buffer::Payload | Buffer::Ftp("name" | "ext") |
                    Buffer::Http(Filename | Extension), file_instance: 0, .. })))
    }

    pub fn matches_transfer(&self, flow: &crate::flow::Flow, tx: &crate::ftp::data::Transfer, reverse: bool) -> bool {
        if self.header.proto.is_some_and(|p| p != Protocol::Tcp) { return false }
        if self.filestore && self.conditions.is_empty() && self.header.plain_tcp {
            return self.header.flow_matches(flow, reverse);
        }
        if !(self.header.transfer || self.generic_magic() || self.generic_file()) || !self.transaction_matches(flow, reverse) ||
            !self.matches_variables(flow) ||
            self.ftp_command.as_ref().is_some_and(|c| c != tx.command) { return false }
        self.conditions.iter().all(|c| match c {
            Condition::FileSize(dir, test) => tx.filename.is_some() && tx.closed && !tx.truncated &&
                dir.is_none_or(|d| d == reverse) && test.matches(tx.size as u64),
            Condition::FileHash(test) => tx.closed && tx.filename.is_some() && !tx.truncated &&
                tx.size == tx.bytes.len() && test.matches(&tx.bytes),
            Condition::Content(content) => match content.buffer {
                Buffer::Payload => self.transaction_payload(),
                Buffer::FileMagic => tx.filename.is_some() && tx.magic.as_ref().map_or_else(||
                    self.matches_magic(content, &tx.bytes, tx.closed), |name| content.matches(name.as_bytes())),
                Buffer::Http(_) if content.file_instance != 0 => tx.filename.is_some() && content.matches(&tx.bytes),
                Buffer::Ftp("data") => tx.filename.is_some() && content.matches(&tx.bytes),
                Buffer::Ftp("name") | Buffer::Http(crate::http::Buffer::Filename) => tx.filename.as_ref().is_some_and(|v| content.matches(v.as_bytes())),
                Buffer::Ftp("ext") | Buffer::Http(crate::http::Buffer::Extension) => tx.filename.as_ref().and_then(|v| v.rsplit_once('.'))
                    .is_some_and(|(_, ext)| content.matches(ext.as_bytes())),
                _ => false,
            },
            Condition::Reverse(want) => *want == reverse,
            Condition::Established(want) => *want == flow.established(),
            _ => false,
        })
    }

    pub fn ftp_response(&self, flow: &crate::flow::Flow) -> bool {
        // Any to-client inspection group can hold the completed reply
        // through the next acknowledgement. Header-only rules run apart
        // from this group and do not hold the response transaction.
        if self.header.paired { return self.header.ftp && self.header.flow_matches(flow, false) }
        !self.ftp_bounce && self.tcp_group(flow.ports[1], true)
    }

    pub fn matches_ftp(&self, flow: &crate::flow::Flow, tx: &crate::ftp::Transaction, dir: usize) -> bool {
        if !tx.bits.allows(self) { return false }
        if self.ftp_bounce {
            let std::net::IpAddr::V4(addr) = flow.src else { return false };
            if dir != 0 || tx.command != Some("PORT") || tx.proposed_port.is_none() { return false }
            let fields = tx.argument().split(|b| *b == b',').take(4);
            if fields.zip(addr.octets()).all(|(s, octet)| std::str::from_utf8(s.trim_ascii())
                    .ok().and_then(|v| v.parse().ok()) == Some(octet)) { return false }
        }
        // A paired signature belongs to the command's endpoints. Inspect
        // both buffers on one transaction when its response is delivered.
        let paired = self.header.paired;
        if !self.header.ftp || (paired && dir == 0) || !self.matches_variables(flow) ||
                !self.transaction_matches(flow, !paired && dir == 1) { return false }
        self.conditions.iter().all(|c| match c {
            Condition::FtpPort(cmp) => tx.port.is_some_and(|v| cmp.matches(v.into())),
            Condition::FtpMode(active) => tx.mode() == Some(if *active { "active" } else { "passive" }),
            Condition::FtpReceived(want) => dir == 1 && *want == tx.finished,
            Condition::FtpEvent(name) => tx.events.contains(&name.as_str()),
            Condition::Reverse(want) => *want == (dir == 1),
            Condition::Established(want) => *want == flow.established(),
            _ => match c.buffer() {
                Some(Buffer::Ftp("ftp.command")) => (paired || dir == 0) &&
                    c.values(flow, tx.id as u64, false, |test| tx.command.is_some_and(|cmd| test(cmd.as_bytes()))),
                Some(Buffer::Ftp("ftp.command_data")) => (paired || dir == 0) &&
                    c.values(flow, tx.id as u64, false, |test| tx.command_data().is_some_and(test)),
                Some(Buffer::Payload) if self.ftp_bounce => c.matches_value_at(flow, &tx.port_payload, tx.id as u64),
                Some(Buffer::Ftp("ftp.reply")) => dir == 1 && tx.finished &&
                    c.values(flow, tx.id as u64, true, |test| tx.command.is_some() && tx.replies.iter().any(|s| test(s.as_bytes()))),
                Some(Buffer::Ftp("ftp.completion_code")) => dir == 1 && tx.finished &&
                    c.values(flow, tx.id as u64, true, |test| tx.command.is_some() && tx.codes.iter().any(|s| test(s.as_bytes()))),
                _ => false,
            },
        })
    }

    pub fn matches_smtp_frame(&self, flow: &crate::flow::Flow, frame: &crate::smtp::Frame) -> bool {
        let offset = if frame.kind == "data" { frame.length - frame.bytes.len() } else { 0 };
        self.smtp_frame == Some(frame.kind) &&
            self.matches_frame_window(flow, frame.reverse, &frame.bytes, offset)
    }

    // Evaluate the file predicates on the same MIME entity. An open
    // transfer only exposes the decoded inspection window, and has
    // neither a final size nor a digest.
    pub fn stores_mail_part(&self, name: &str, window: Option<(usize, &[u8])>,
            closed: Option<&crate::mail_part::File>, magic: Option<&str>) -> bool {
        let data = closed.and_then(crate::mail_part::File::uninspected).or(window);
        let extension = name.rsplit_once('.').map(|(_, ext)| ext.as_bytes());
        self.filestore && self.conditions.iter().all(|c| match c {
            Condition::Content(content) => match content.buffer {
                Buffer::Email("file.data") => data.is_some_and(|(offset, bytes)|
                    (closed.is_some() || !(content.negative || content.end)) &&
                    content.matches_at(bytes, offset, &mut ByteValues::default())),
                Buffer::Email("file.name") => content.matches(name.as_bytes()),
                Buffer::Email("file.ext") => extension.is_some_and(|ext| content.matches(ext)),
                Buffer::FileMagic => magic.map_or_else(||
                    closed.is_some_and(|f| self.matches_magic(content, &f.data, !f.truncated)),
                    |name| content.matches(name.as_bytes())),
                _ => true,
            },
            Condition::FileSize(side, cmp) => *side != Some(true) &&
                closed.is_some_and(|f| !f.truncated && cmp.matches(f.data.len() as u64)),
            Condition::FileHash(hash) => closed.is_some_and(|f| !f.truncated && hash.matches(&f.data)),
            _ => true,
        })
    }

    pub fn smtp_file_data(&self) -> bool {
        self.conditions.iter().any(|condition| matches!(condition,
            Condition::Content(c) if c.mail_field() == Some("file.data")))
    }

    // SMTP registers file inspection only on uploads. An explicit
    // to_client file selector binds the direction, but Suricata 9 builds
    // no transaction engine for it. Preserve the packet predicates.
    pub(crate) fn smtp_packet(&self) -> bool {
        if !self.header.smtp || self.action != Action::Alert || self.filestore ||
                self.smtp_frame.is_some() || self.script.is_some() || self.app_phase.is_some() ||
                !self.tx_required.is_empty() || !self.tx_set.is_empty() { return false }
        let client = self.conditions.iter().any(|c| matches!(c, Condition::Reverse(true)));
        self.conditions.iter().all(|c| match c {
            Condition::Reverse(_) | Condition::Established(_) => true,
            Condition::Content(Content { buffer: Buffer::Email("file.data" | "file.name"), .. }) |
            Condition::Content(Content { buffer: Buffer::FileMagic, side: Some(true), .. }) |
            Condition::FileSize(Some(true), _) => client,
            _ => false,
        })
    }

    pub fn matches_smtp(&self, flow: &crate::flow::Flow, state: &crate::smtp::State, dir: usize) -> bool {
        if self.app_phase.is_some_and(|phase| state.progress[dir] < phase) { return false }
        if self.smtp_frame.is_some() || (self.filestore && (dir != 0 || !state.has_file())) { return false }
        if !self.tx_required.iter().all(|key| state.bits.contains(key)) { return false }
        let generic = self.generic_file() || self.generic_magic();
        if !(self.header.smtp || generic) || !self.matches_variables(flow) ||
                !self.header.flow_matches(flow, dir == 1) { return false }
        // Only the upload side registers SMTP file inspection. The
        // generic TCP group can still select a positive payload match
        // on a response before DATA.
        if generic && dir == 1 {
            return self.payload_prefilter() && self.group_direction(true) && self.transaction_data_matches(flow, dir)
        }
        if self.transaction_payload() && (dir != 0 || !state.payload_hits.contains(&self.rank) &&
                !self.smtp_stream_matches(flow, state)) { return false }
        // All predicates on a repeated field must hold on the same instance.
        let matches = |key: &str| {
            if dir != 0 { return false }
            let test = |base, v: &[u8], complete| self.conditions.iter().all(|c| match c {
                Condition::Content(content) if content.mail_field() == Some(key) =>
                    (complete || !(content.negative || content.end)) &&
                        content.matches_at(v, base, &mut ByteValues::default()),
                _ => true,
            });
            if key == "file.data" {
                state.files.iter().skip(state.first_file).filter_map(crate::mail_part::File::uninspected)
                    .any(|(offset, bytes)| test(offset, bytes, true)) ||
                    state.file_window().is_some_and(|(offset, bytes)| test(offset, bytes, false))
            } else {
                let mut values = state.values(key).peekable();
                if values.peek().is_none() {
                    let progress = if key.starts_with("smtp.") { 0 } else { 1 };
                    state.progress[0] > progress && self.conditions.iter().all(|c| match c {
                        Condition::Content(content) if content.mail_field() == Some(key) => content.optional(),
                        _ => true,
                    })
                } else {
                    values.any(|v| test(0, v, true))
                }
            }
        };
        self.conditions.iter().all(|c| match c {
            Condition::SmtpEvent(name) => state.events.contains(name.as_str()),
            Condition::FileSize(side, test) => dir == 0 && *side != Some(true) &&
                state.files.iter().any(|file| !file.truncated && test.matches(file.data.len() as u64)),
            Condition::FileHash(test) => dir == 0 && state.files.iter().any(|f| !f.truncated && match test {
                FileHash::Md5(list) => list.matches(&f.md5),
                FileHash::Sha256(list) => list.matches(&f.sha256),
                FileHash::Sha1(_) => test.matches(&f.data),
            }),
            Condition::Content(content @ Content { buffer: Buffer::FileMagic, .. }) => dir == 0 &&
                self.magic_file.as_deref().is_some_and(|db|
                    state.inspect_magic(db, |name| content.matches(name.as_bytes()))),
            Condition::Content(content) => {
                if matches!(content.buffer, Buffer::Payload) {
                    return dir == 0 && state.has_file() && self.transaction_payload();
                }
                content.mail_field().is_some_and(matches)
            }
            Condition::Entropy(Buffer::Email(key), _) | Condition::Dataset(Buffer::Email(key), _) =>
                dir == 0 && state.values(key).any(|value| c.matches_value(flow, value)),
            Condition::Reverse(want) => *want == (dir == 1),
            Condition::Established(want) => flow.established() == *want,
            _ => false,
        })
    }

    pub fn sip_frame(&self) -> Option<&'static str> {
        self.conditions.iter().find_map(|c| match c {
            Condition::Content(Content { buffer: Buffer::Sip(field), .. }) |
            Condition::FrameSize(Buffer::Sip(field), _) => field.strip_prefix("frame:"),
            _ => None,
        })
    }

    pub fn mqtt_frame(&self) -> Option<&'static str> {
        self.conditions.iter().find_map(|c| match c {
            Condition::Content(Content { buffer: Buffer::Mqtt(field), .. }) |
            Condition::FrameSize(Buffer::Mqtt(field), _) => field.strip_prefix("frame:"),
            _ => None,
        })
    }

    pub fn matches_mqtt_frame(&self, flow: &crate::flow::Flow, reverse: bool, bytes: &[u8]) -> bool {
        self.matches_variables(flow) && self.header.flow_matches(flow, reverse) &&
            self.conditions.iter().all(|c| match c {
                Condition::FrameSize(_, n) => n.matches(bytes.len() as u64),
                Condition::Content(content) => content.matches(bytes),
                Condition::Reverse(want) => *want == reverse,
                Condition::Established(want) => flow.established() == *want,
                _ => false,
            })
    }

    pub fn matches_mqtt(&self, flow: &crate::flow::Flow, tx: &crate::mqtt::Transaction) -> bool {
        self.header.mqtt && self.matches_variables(flow) && self.transaction_matches(flow, tx.reverse) &&
            self.conditions.iter().all(|c| match c {
                Condition::Mqtt(field) => field.matches(tx),
                Condition::Reverse(want) => *want == tx.reverse,
                Condition::Established(want) => flow.established() == *want,
                _ => {
                    let Some(Buffer::Mqtt(field)) = c.buffer() else { return false };
                    c.values_when(flow, tx.id, tx.reverse, tx.complete, |test| tx.matches(field, test))
                }
            })
    }

    pub(crate) fn guess_pgsql_transaction(&self) -> bool {
        self.pgsql_payload() && !self.conditions.iter().any(|c|
            c.buffer() == Some(Buffer::PgsqlQuery) || matches!(c, Condition::PgsqlEvent(_)))
    }

    pub fn pgsql_payload(&self) -> bool {
        self.conditions.iter().any(|c| matches!(c, Condition::Content(Content { buffer: Buffer::Payload, .. })))
    }

    pub fn matches_pgsql(&self, flow: &crate::flow::Flow, reverse: bool,
            tx: &crate::pgsql::PgsqlTransaction, events: &[&str], data: &[u8], inspected: bool) -> bool {
        self.matches_variables(flow) && self.header.flow_matches(flow, reverse) &&
            (!inspected || !events.is_empty() || self.pgsql_payload()) &&
            self.conditions.iter().all(|c| match c {
                Condition::PgsqlEvent(name) => events.contains(&name.as_str()),
                _ if c.buffer() == Some(Buffer::PgsqlQuery) =>
                    !reverse && c.values(flow, tx.tx_id, false, |test| tx.query().is_some_and(test)),
                Condition::Content(c) => c.matches(data),
                Condition::Reverse(want) => *want == reverse,
                Condition::Established(want) => flow.established() == *want,
                _ => false,
            })
    }

    pub fn rfb_frame(&self) -> bool {
        self.header.rfb && self.conditions.iter().any(|c|
            matches!(c, Condition::FrameSize(Buffer::RfbFrame, _) |
                Condition::Content(Content { buffer: Buffer::RfbFrame, .. })))
    }

    pub fn dcerpc_payload(&self) -> bool {
        self.header.dcerpc && self.conditions.iter().any(|c|
            matches!(c, Condition::Content(Content { buffer: Buffer::Payload, .. })))
    }

    pub(crate) fn dcerpc_field(&self) -> bool {
        self.header.dcerpc && self.conditions.iter().any(|c| matches!(c, Condition::DceSize(_) |
            Condition::Content(Content { buffer: Buffer::DceStub, .. })))
    }

    pub fn dcerpc_stub(&self) -> bool {
        self.header.dcerpc && self.conditions.iter().any(|c| matches!(c, Condition::DceSize(_) |
            Condition::Content(Content { buffer: Buffer::DceStub | Buffer::Payload, .. })))
    }

    pub fn dcerpc_frame(&self) -> Option<&'static str> {
        if !self.header.dcerpc { return None }
        self.conditions.iter().find_map(|c| match c {
            Condition::Content(Content { buffer: Buffer::DceFrame(kind), .. }) |
            Condition::FrameSize(Buffer::DceFrame(kind), _) => Some(*kind),
            _ => None,
        })
    }

    pub fn matches_dcerpc_frame(&self, flow: &crate::flow::Flow, reverse: bool, bytes: &[u8]) -> bool {
        self.matches_variables(flow) && self.header.flow_matches(flow, reverse) &&
            self.conditions.iter().all(|c| match c {
                Condition::Reverse(want) => *want == reverse,
                Condition::Established(want) => *want == flow.established(),
                Condition::FrameSize(_, size) => size.matches(bytes.len() as u64),
                Condition::Content(c) => c.matches(bytes),
                _ => false,
            })
    }

    pub fn matches_dcerpc(&self, flow: &crate::flow::Flow, tx: &crate::dcerpc::Call, reverse: bool,
                          smb_version: Option<u8>) -> bool {
        self.header.dcerpc && (!self.header.smb || smb_version.is_some()) &&
            (self.app_phase.is_none() || smb_version.is_none()) &&
            self.smb_version.is_none_or(|v| Some(v) == smb_version) && self.dcerpc_frame().is_none() &&
            self.matches_variables(flow) && self.header.flow_matches(flow, reverse) &&
            self.conditions.iter().all(|c| match c {
                Condition::Reverse(want) => *want == reverse,
                Condition::Established(want) => *want == flow.established(),
                Condition::DceIface(test) => tx.opnum.is_some() &&
                    tx.interfaces.iter().any(|i| i.uuid.as_bytes() == test.if_uuid.as_slice() &&
                        (test.any_frag != 0 || i.first) && i.result == Some(0) &&
                        test.du16.as_ref().is_none_or(|v| crate::uint::detect_match_uint(v, i.major))),
                Condition::DceOp(ops) => tx.request_opnum().is_some_and(|n| ops.matches(n)),
                Condition::DceSize(size) => {
                    let data = &tx.stub[usize::from(reverse)];
                    (smb_version.is_none() || !data.is_empty()) && size.matches(data.len() as u64)
                }
                Condition::Content(c) if matches!(c.buffer, Buffer::Payload) =>
                    tx.payload(usize::from(reverse)).is_some_and(|data|
                        sequence::stub_matches(c, data, tx.little[usize::from(reverse)])),
                Condition::Content(c) => {
                    let dir = usize::from(reverse);
                    if smb_version.is_some() && tx.stub[dir].is_empty() { c.optional() }
                    else { sequence::stub_matches(c, &tx.stub[dir], tx.little[dir]) }
                }
                _ => false,
            })
    }

    pub fn rfb_event(&self) -> bool {
        self.conditions.iter().any(|c| matches!(c, Condition::RfbEvent(_)))
    }

    pub fn matches_rfb(&self, flow: &crate::flow::Flow, tx: &crate::rfb::RFBTransaction,
                       reverse: bool, pdu: &[u8]) -> bool {
        self.header.rfb && self.matches_variables(flow) && self.transaction_matches(flow, reverse) &&
            self.conditions.iter().all(|c| match c {
                Condition::RfbEvent(event) => tx.error == Some(*event),
                Condition::RfbType(test) => !reverse && tx.chosen_security_type.is_some_and(|v| crate::uint::detect_match_uint(test, v)),
                Condition::RfbResult(test) => reverse && tx.tc_security_result.as_ref().is_some_and(|v| crate::uint::detect_match_uint(test, v.status)),
                Condition::Reverse(want) => *want == reverse,
                Condition::Established(want) => flow.established() == *want,
                Condition::FrameSize(Buffer::RfbFrame, size) => size.matches(pdu.len() as u64),
                Condition::Content(content) if matches!(content.buffer, Buffer::RfbFrame) => content.matches(pdu),
                _ => c.buffer() == Some(Buffer::RfbName) && reverse &&
                    c.values(flow, 0, reverse, |test| tx.tc_server_init.as_ref().is_some_and(|v| test(&v.name))),
            })
    }

    pub fn matches_nfs_frame(&self, flow: &crate::flow::Flow, reverse: bool, kind: &str, data: &[u8]) -> bool {
        self.nfs_frame == Some(kind) && self.header.flow_matches(flow, reverse) && self.matches_variables(flow) &&
            self.conditions.iter().all(|c| match c {
                Condition::Reverse(want) => *want == reverse,
                Condition::Established(want) => *want == flow.established(),
                Condition::FrameSize(_, size) => size.matches(data.len() as u64),
                Condition::Content(content) => content.matches(data),
                _ => false,
            })
    }

    pub fn nfs_payload(&self) -> bool {
        self.header.nfs && self.magic_file.is_none() && !self.nfs_file_buffer() &&
            self.conditions.iter().any(|c| matches!(c, Condition::Content(Content { buffer: Buffer::Payload, .. })))
    }

    pub(crate) fn nfs_delayed_data(&self) -> bool {
        self.conditions.iter().any(|c| matches!(c, Condition::Content(Content { buffer: Buffer::Nfs, .. } |
            Content { file_instance: 1.., .. }))) && !self.conditions.iter().any(|c|
            matches!(c, Condition::Content(Content { buffer: Buffer::Payload, .. })))
    }

    pub fn nfs_event(&self) -> bool {
        self.conditions.iter().any(|c| matches!(c, Condition::Nfs(crate::nfs::Field::Event(_))))
    }

    pub(crate) fn nfs_file_buffer(&self) -> bool {
        self.conditions.iter().any(|c| matches!(c,
            Condition::Content(Content { buffer: Buffer::NfsName | Buffer::Nfs, .. })))
    }

    pub fn matches_nfs(&self, flow: &crate::flow::Flow, tx: &crate::nfs::Transaction, reverse: bool, payload: &[u8]) -> bool {
        self.nfs_frame.is_none() && (self.header.nfs || self.generic_file() || self.generic_magic()) && self.matches_variables(flow) &&
            (!self.filestore || (tx.data.is_some() && reverse == tx.is_read())) &&
            self.header.flow_matches(flow, reverse) &&
            self.conditions.iter().find_map(|c| match c { Condition::Reverse(r) => Some(*r), _ => None })
                .unwrap_or_else(|| tx.is_read() && (self.filestore || self.conditions.iter().any(|c| matches!(c, Condition::Content(_) | Condition::FileSize(..))))) == reverse &&
            self.conditions.iter().all(|c| match c {
                Condition::Nfs(test) => test.matches(tx),
                Condition::FileSize(_, test) => tx.last && reverse == tx.is_read() &&
                    tx.data.as_ref().is_some_and(|data| test.matches(data.len() as u64)),
                Condition::Content(content) if matches!(content.buffer, Buffer::Nfs) || content.file_instance != 0 =>
                    reverse == tx.is_read() && tx.data.as_deref().is_some_and(|data|
                        (tx.last || tx.data_ready || data.len() >= crate::nfs::INSPECT_MIN) && content.matches(data)),
                Condition::Content(content @ Content { buffer: Buffer::NfsName | Buffer::Http(crate::http::Buffer::Filename), .. }) =>
                    reverse == tx.is_read() && tx.data.is_some() && content.matches(&tx.name),
                Condition::Content(content @ Content { buffer: Buffer::Http(crate::http::Buffer::Extension), .. }) =>
                    reverse == tx.is_read() && tx.data.is_some() && tx.name.iter().rposition(|&b| b == b'.')
                        .is_some_and(|i| content.matches(&tx.name[i+1..])),
                Condition::Reverse(want) => *want == reverse,
                Condition::Established(want) => flow.established() == *want,
                Condition::Content(content) if matches!(content.buffer, Buffer::Payload) => content.matches(payload),
                Condition::Content(content @ Content { buffer: Buffer::FileMagic, .. }) =>
                    tx.magic.as_ref().is_some_and(|magic| content.matches(magic.as_bytes())),
                Condition::Content(content) => tx.data.as_deref().is_some_and(|data| content.matches(data)),
                _ => false,
            })
    }

    pub fn matches_pop3(&self, flow: &crate::flow::Flow, tx: &crate::pop3::Transaction, reverse: bool) -> bool {
        self.header.pop3 && self.matches_variables(flow) && self.header.flow_matches(flow, reverse) &&
            self.conditions.iter().all(|c| match c {
                Condition::Pop3(name) => tx.events.contains(name),
                Condition::Reverse(want) => reverse == *want,
                Condition::Established(want) => flow.established() == *want,
                _ => false,
            })
    }

    pub(crate) fn telnet_frame(&self) -> Option<&'static str> {
        self.conditions.iter().find_map(|c| match c {
            Condition::Content(Content { buffer: Buffer::Telnet(kind), .. }) |
            Condition::FrameSize(Buffer::Telnet(kind), _) => Some(*kind),
            _ => None,
        })
    }

    pub fn matches_telnet(&self, flow: &crate::flow::Flow, reverse: bool, frame: crate::frames::Frame<'_>) -> bool {
        // Telnet produces typed frames but no transactions for app hooks.
        self.header.telnet && self.app_phase.is_none() && self.matches_variables(flow) &&
            self.header.flow_matches(flow, reverse) &&
            self.conditions.iter().all(|c| match c {
                Condition::FrameSize(Buffer::Telnet(kind), size) =>
                    *kind == frame.kind && size.matches(frame.bytes.len() as u64),
                Condition::Content(content) => matches!(content.buffer, Buffer::Telnet(kind)
                    if kind == frame.kind && content.matches(frame.bytes)),
                Condition::Reverse(want) => reverse == *want,
                Condition::Established(want) => flow.established() == *want,
                _ => false,
            })
    }

    pub fn websocket_frame(&self) -> Option<crate::websocket::Part> {
        self.conditions.iter().find_map(|c| match c {
            Condition::Content(Content { buffer: Buffer::Websocket(part), .. }) |
            Condition::FrameSize(Buffer::Websocket(part), _) if *part != crate::websocket::Part::Payload => Some(*part),
            _ => None,
        })
    }

    pub fn matches_websocket(&self, flow: &crate::flow::Flow, tx: &crate::websocket::Transaction, reverse: bool) -> bool {
        self.header.websocket && self.matches_variables(flow) && self.transaction_matches(flow, reverse) &&
            self.conditions.iter().all(|c| match c {
                Condition::Websocket(test) => test.matches(tx),
                Condition::FrameSize(Buffer::Websocket(part), size) => size.matches(tx.bytes(*part).len() as u64),
                Condition::Reverse(want) => reverse == *want,
                Condition::Established(want) => flow.established() == *want,
                _ => matches!(c.buffer(), Some(Buffer::Websocket(part))
                    if c.matches_value_at(flow, tx.bytes(part), tx.id)),
            })
    }

    pub fn matches_ike(&self, flow: &crate::flow::Flow, tx: &crate::ike::Transaction, reverse: bool) -> bool {
        self.header.ike && self.matches_variables(flow) && self.transaction_matches(flow, reverse) &&
            self.conditions.iter().all(|c| match c {
                Condition::Ike(test) => test.matches(tx),
                Condition::Reverse(want) => reverse == *want,
                Condition::Established(want) => flow.established() == *want,
                _ => matches!(c.buffer(), Some(Buffer::Ike(buffer))
                    if c.values(flow, 0, reverse, |test| buffer.matches(tx, test))),
            })
    }

    pub fn matches_krb(&self, flow: &crate::flow::Flow, tx: &crate::krb::Transaction, reverse: bool) -> bool {
        self.header.krb && self.matches_variables(flow) && self.transaction_matches(flow, reverse) &&
            self.conditions.iter().all(|c| match c {
                Condition::Krb(test) => test.matches(tx),
                Condition::Reverse(want) => reverse == *want,
                Condition::Established(want) => flow.established() == *want,
                _ => matches!(c.buffer(), Some(Buffer::Krb(client))
                    if reverse && c.values(flow, tx.id, true, |test| tx.names(client).any(test))),
            })
    }

    pub fn matches_ldap(&self, flow: &crate::flow::Flow, tx: &crate::ldap::Transaction, reverse: bool) -> bool {
        let paired = self.header.paired;
        self.header.ldap && (!paired || reverse) && self.matches_variables(flow) &&
            self.transaction_matches(flow, !paired && reverse) &&
            self.conditions.iter().all(|c| match c {
                Condition::Ldap(test) => test.matches(tx, if paired { test.direction().unwrap_or(reverse) } else { reverse }),
                Condition::Reverse(want) => *want == reverse,
                Condition::Established(want) => flow.established() == *want,
                _ => matches!(c.buffer(), Some(Buffer::Ldap(buf))
                    if c.values_when(flow, tx.id as u64, if paired { buf.reverse() } else { reverse }, tx.complete,
                        |test| buf.matches(tx, if paired { buf.reverse() } else { reverse }, test))),
            })
    }

    pub fn enip_limit(&self) -> bool {
        self.conditions.iter().any(|c| matches!(c, Condition::Enip(crate::enip::Field::TooMany)))
    }

    pub fn enip_frame(&self) -> Option<&'static str> {
        if !self.header.enip { return None }
        self.conditions.iter().find_map(|c| match c {
            Condition::Content(Content { buffer: Buffer::EnipFrame(kind), .. }) |
                Condition::EnipSize(kind, _) => Some(*kind),
            _ => None,
        })
    }

    pub fn matches_enip(&self, flow: &crate::flow::Flow, tx: Option<&crate::enip::Transaction>, reverse: bool,
                        frame: Option<&crate::enip::Frame>) -> bool {
        self.matches_variables(flow) && self.transaction_matches(flow, reverse) && self.conditions.iter().all(|c| match c {
            Condition::Enip(test) => tx.is_some_and(|tx| test.matches(tx, reverse)),
            Condition::EnipSize(kind, test) => frame.is_some_and(|f| f.kind == *kind && test.matches(f.bytes().len() as u64)),
            Condition::Reverse(want) => *want == reverse,
            Condition::Established(want) => (flow.established() ||
                (flow.midstream.is_some() && flow.tcp_state == "established")) == *want,
            _ => match c.buffer() {
                Some(Buffer::EnipName(product)) => tx.is_some_and(|tx|
                    c.values(flow, 0, reverse, |test| tx.name(product).is_some_and(test))),
                Some(Buffer::EnipFrame(kind)) => frame.is_some_and(|f| f.kind == kind && c.matches_value(flow, f.bytes())),
                _ => false,
            },
        })
    }

    pub fn matches_modbus(&self, flow: &crate::flow::Flow, tx: &crate::modbus::Transaction, reverse: bool) -> bool {
        self.header.modbus && self.matches_variables(flow) && self.header.flow_matches(flow, reverse) &&
            self.conditions.iter().all(|c| match c {
                Condition::Modbus(test) => test.matches(tx, reverse),
                Condition::Reverse(want) => *want == reverse,
                Condition::Established(want) => flow.established() == *want,
                _ => false,
            })
    }

    pub fn matches_template(&self, name: &str, flow: &crate::flow::Flow, reverse: bool, over_limit: bool, data: &[u8]) -> bool {
        self.header.template.as_deref() == Some(name) && self.header.flow_matches(flow, reverse) && self.matches_variables(flow) &&
            self.conditions.iter().all(|c| match c {
                Condition::TemplateLimit => over_limit,
                Condition::Content(content) if matches!(content.buffer, Buffer::Template) => content.matches(data),
                Condition::Reverse(want) => reverse == *want,
                Condition::Established(want) => flow.established() == *want,
                _ => false,
            })
    }

    fn dnp3_packet(&self) -> bool {
        self.app_phase.is_none() && self.script.is_none() && self.conditions.iter().all(|c|
            matches!(c, Condition::Reverse(_) | Condition::Established(_) | Condition::Size(_)))
    }

    pub(crate) fn dnp3_candidate(&self, tx: &crate::dnp3::Transaction) -> bool {
        let Some(c) = prefilter::pattern(self).filter(|c| !c.negative) else { return true };
        let data = c.transforms.apply(&tx.buffer);
        let mut hits = spm::offsets(&data, c.fast_bytes(), c.nocase);
        hits.next().is_some()
    }

    pub fn matches_dnp3(&self, flow: &crate::flow::Flow, tx: &crate::dnp3::Transaction) -> bool {
        // A packet test can retire an expired bit even when the DNP3
        // function or object test subsequently fails.
        self.header.dnp3 && !self.dnp3_packet() && self.matches_variables(flow) &&
            self.transaction_matches(flow, !tx.is_request) && self.test_hosts(flow, !tx.is_request) &&
            self.conditions.iter().all(|c| match c {
                Condition::Dnp3(test) => test.matches(tx),
                Condition::Reverse(want) => *want != tx.is_request,
                Condition::Established(want) => flow.established() == *want,
                _ => c.buffer() == Some(Buffer::Dnp3) && !tx.buffer.is_empty() && c.matches_value(flow, &tx.buffer),
            })
    }

    pub fn imap_frame(&self) -> bool {
        self.header.imap && self.conditions.iter().any(|c| matches!(c,
            Condition::FrameSize(Buffer::Imap("pdu"), _) |
            Condition::Content(Content { buffer: Buffer::Imap("pdu"), .. })))
    }

    pub fn matches_imap(&self, flow: &crate::flow::Flow, tx: Option<&crate::imap::ImapTransaction>,
                        reverse: bool, frame: Option<&[u8]>) -> bool {
        self.matches_imap_frame(flow, tx, reverse, frame, 0)
    }

    pub(crate) fn matches_imap_frame(&self, flow: &crate::flow::Flow, tx: Option<&crate::imap::ImapTransaction>,
                                  reverse: bool, frame: Option<&[u8]>, offset: usize) -> bool {
        if self.app_phase.is_some_and(|phase| tx.is_none_or(|tx|
                usize::from(tx.progress()[usize::from(reverse)]) < phase)) { return false }
        let paired = self.header.paired;
        (!paired || reverse) && self.transaction_matches(flow, !paired && reverse) && self.matches_variables(flow) &&
            self.conditions.iter().all(|c| match c {
                Condition::Reverse(want) => *want == reverse,
                Condition::Established(want) => flow.established() == *want,
                Condition::FrameSize(Buffer::Imap("pdu"), size) =>
                    frame.is_some_and(|data| size.matches((offset + data.len()) as u64)),
                Condition::ImapEvent(id) => tx.is_some_and(|tx| tx.event(*id)),
                Condition::Content(content) if content.buffer == Buffer::Imap("pdu") =>
                    (!content.start || offset == 0) && frame.is_some_and(|v|
                        content.matches_at(v, offset, &mut ByteValues::default())),
                _ => match c.buffer() {
                    Some(Buffer::Imap("request")) if paired || !reverse => tx.is_some_and(|tx|
                        c.values(flow, tx.tx_id, false, |test| tx.requests.iter().any(|r| test(&r.raw_line)))),
                    Some(Buffer::Imap("response")) if reverse => tx.is_some_and(|tx|
                        c.values(flow, tx.tx_id, true, |test| tx.response_lines.iter().any(|r| test(r)))),
                    _ => false,
                },
            })
    }

    pub fn matches_quic(&self, flow: &crate::flow::Flow, tx: &crate::quic::Transaction, group: &[Rule]) -> bool {
        let paired = self.header.paired;
        let script_dir = self.script.as_ref().and_then(|s| s.ja3_side());
        let generic = self.header.proto.is_none() && !self.app_protocol() && script_dir.is_some();
        let shared_fingerprint = self.header.proto.is_none() && self.header.tls &&
            self.conditions.iter().any(|c| matches!(c, Condition::Content(Content {
                buffer: Buffer::Tls(crate::tls::Buffer::Ja4 | crate::tls::Buffer::Ja3(..)), .. })));
        // QUIC hands the detector one transaction per record. A paired
        // signature runs on a reply and cannot carry a request pattern
        // hit over from another transaction. Both JA3 accessors then
        // inspect the fingerprint of this record (see util-ja3.c).
        (self.header.quic || generic || shared_fingerprint) &&
            (!paired || tx.reverse && !prefilter::pattern(self).is_some_and(|p| !p.negative && p.side == Some(false))) &&
            self.tls_quic_candidate(group, flow) && self.matches_variables(flow) &&
            script_dir.is_none_or(|dir| dir == usize::from(tx.reverse) && tx.ja3.is_some()) &&
            self.transaction_matches(flow, !paired && tx.reverse) && self.conditions.iter().all(|c| match c {
                Condition::QuicEvent(event) => tx.anomaly == Some(*event),
                Condition::Reverse(want) => tx.reverse == *want,
                Condition::Established(want) => flow.established() == *want,
                _ => match c.buffer() {
                    Some(Buffer::Quic(crate::quic::Field::Ja3(server, hash)) |
                        Buffer::Tls(crate::tls::Buffer::Ja3(server, hash))) if self.header.quic || shared_fingerprint =>
                        c.values(flow, 0, tx.reverse, |test|
                            crate::quic::Field::Ja3(if paired { tx.reverse } else { server }, hash).matches(tx, test)),
                    Some(Buffer::Quic(field)) => c.values(flow, 0, tx.reverse, |test| field.matches(tx, test)),
                    Some(Buffer::Tls(crate::tls::Buffer::Ja4)) if shared_fingerprint =>
                        c.values(flow, 0, tx.reverse, |test| crate::quic::Field::Ja4.matches(tx, test)),
                    _ => false,
                },
            })
    }

    fn hook_direction_error(&self, reverse: bool) -> String {
        let direction = |client| if client { "to_client" } else { "to_server" };
        format!("rule {} has flow {} but a hook {}", self.sid, direction(!reverse), direction(reverse))
    }

    /// The two-stage message parsers register event tests at progress
    /// zero and decoded fields at completion. An explicit firewall hook
    /// must agree with both the progress and the buffer direction.
    pub(crate) fn bind_message_hook(&mut self, config: &BTreeMap<String, String>,
                                    reverse: bool, index: usize) -> Result<()> {
        self.validate_message_hook(config, reverse, index)?;
        if self.header.nfs || self.header.dnp3 {
            // An explicit hook fixes both the direction and the
            // transaction stage, even without an inspection buffer.
            self.app_phase = Some(index);
            if !self.conditions.iter().any(|c| matches!(c, Condition::Reverse(_))) {
                self.conditions.push(Condition::Reverse(reverse));
            }
        }
        Ok(())
    }

    fn validate_message_hook(&self, config: &BTreeMap<String, String>,
                                        reverse: bool, index: usize) -> Result<()> {
        for condition in &self.conditions {
            if let Condition::Reverse(side) = condition {
                if *side != reverse {
                    let error = self.hook_direction_error(reverse);
                    log_load(config, &format!("Error: detect-flow: {error}"))?;
                    return Err(crate::Reported(error).into())
                }
            }
            let side = match condition {
                Condition::Content(Content { buffer: Buffer::Ike(crate::ike::Buffer::Initiator |
                    crate::ike::Buffer::Vendor) | Buffer::Quic(crate::quic::Field::Sni |
                    crate::quic::Field::UserAgent | crate::quic::Field::Cyu(_)), .. }) => Some(false),
                Condition::Content(Content { buffer: Buffer::Ike(crate::ike::Buffer::Responder), .. }) => Some(true),
                Condition::Content(Content { buffer: Buffer::PgsqlQuery, .. }) |
                Condition::RfbType(_) | Condition::Modbus(crate::modbus::Field::Legacy(_)) => Some(false),
                Condition::RfbResult(_) | Condition::Content(Content { buffer: Buffer::RfbName, .. }) => Some(true),
                Condition::Nfs(crate::nfs::Field::Version(_) | crate::nfs::Field::Procedure(_)) => Some(false),
                Condition::Dnp3(crate::dnp3::Field::Indicators(_)) => Some(true),
                Condition::Content(Content { buffer: Buffer::Krb(_), .. }) |
                Condition::Krb(crate::krb::Field::Ticket(_)) => Some(true),
                Condition::Content(Content { buffer: Buffer::Smb("share" | "named_pipe" | "user" | "domain"), .. }) => Some(false),
                Condition::Mqtt(crate::mqtt::Field::SessionPresent(_)) => Some(true),
                Condition::Mqtt(crate::mqtt::Field::Version(_) | crate::mqtt::Field::Qos(_) |
                    crate::mqtt::Field::Flags(_) | crate::mqtt::Field::ConnectFlags(_)) => Some(false),
                Condition::Content(Content { buffer: Buffer::Mqtt(field), .. }) if !field.starts_with("publish.") => Some(false),
                Condition::Ike(test) => test.direction(),
                _ => groups::buffer_direction(condition),
            };
            ensure!(side.is_none_or(|side| side == reverse),
                "rule {} mixes keywords with conflicting directions", self.sid);
        }
        if self.header.smb && (self.smb_event_rule() || self.smb_version.is_some() || self.smb_file()) && index != 0 {
            if reverse { bail!("engine progress value doesn't match hook") }
            bail!("engine progress value 0 doesn't match hook {index}")
        }
        for condition in &self.conditions {
            let progress = match condition {
                Condition::Dataset(field, _) | Condition::Entropy(field, _) if field.transaction_progress().is_some() =>
                    usize::from(field.transaction_progress().unwrap()),
                Condition::Dns(crate::dns_detect::Field::Event(_)) |
                Condition::Datagram(crate::datagram::Field::Event(_)) |
                Condition::Dhcp(crate::dhcp::Field::Malformed | crate::dhcp::Field::Truncated) |
                Condition::AnalysisTest("app-layer-event") => 0,
                Condition::Ike(test) => test.progress(),
                Condition::Content(Content { buffer: Buffer::Smb(_), .. }) |
                Condition::DceIface(_) | Condition::DceOp(_) | Condition::DceSize(_) |
                Condition::Content(Content { buffer: Buffer::DceStub, .. }) |
                Condition::Mqtt(_) | Condition::Content(Content { buffer: Buffer::Mqtt(_), .. }) |
                Condition::Enip(_) | Condition::Content(Content { buffer: Buffer::EnipName(_), .. }) |
                Condition::Krb(crate::krb::Field::Malformed | crate::krb::Field::Weak) |
                Condition::Ldap(_) | Condition::Content(Content { buffer: Buffer::Ldap(_), .. }) |
                Condition::Websocket(crate::websocket::Field::Event(_)) |
                Condition::Content(Content { buffer: Buffer::Websocket(crate::websocket::Part::Payload), .. }) |
                Condition::RfbType(_) | Condition::RfbResult(_) | Condition::RfbEvent(_) |
                Condition::Content(Content { buffer: Buffer::RfbName, .. }) |
                Condition::Pop3(_) | Condition::PgsqlEvent(_) |
                Condition::Content(Content { buffer: Buffer::PgsqlQuery, .. }) |
                Condition::Modbus(_) |
                Condition::Dnp3(_) | Condition::Content(Content { buffer: Buffer::Dnp3, .. }) |
                Condition::TemplateLimit | Condition::Content(Content { buffer: Buffer::Template, .. }) |
                Condition::Nfs(_) | Condition::Content(Content { buffer: Buffer::Nfs | Buffer::NfsName, .. }) |
                Condition::QuicEvent(_) | Condition::SipEvent(_) | Condition::FrameSize(Buffer::Sip(_), _) |
                Condition::Content(Content { buffer: Buffer::Ike(_) | Buffer::Quic(_) | Buffer::Sip(_), .. }) => 0,
                Condition::Websocket(_) |
                Condition::Krb(_) | Condition::Content(Content { buffer: Buffer::Krb(_), .. }) |
                Condition::Dhcp(crate::dhcp::Field::Seconds(..)) => 1,
                Condition::Dns(_) | Condition::Datagram(_) |
                Condition::Content(Content {
                    buffer: Buffer::Dns(_) | Buffer::Datagram(_), ..
                }) | Condition::Dataset(Buffer::Dns(_), _) => 1,
                _ => continue,
            };
            if progress != index {
                if reverse { bail!("engine progress value doesn't match hook") }
                let index = if self.header.pgsql { 2 } else { index };
                bail!("engine progress value {progress} doesn't match hook {index}")
            }
        }
        Ok(())
    }

    pub fn matches_datagram(&self, flow: &crate::flow::Flow, msg: &crate::datagram::Message, reverse: bool) -> bool {
        self.header.datagram == Some(msg.protocol) && self.matches_variables(flow) &&
            self.transaction_matches(flow, reverse) && self.conditions.iter().all(|c| match c {
                Condition::Established(want) => flow.established() == *want,
                Condition::Datagram(field) => field.matches(msg),
                Condition::Reverse(want) => *want == reverse,
                _ => {
                    let Some(Buffer::Datagram(key)) = c.buffer() else { return false };
                    msg.buffer(key).map_or_else(|| c.optional(), |bytes| c.matches_value(flow, bytes))
                }
            })
    }

    pub fn matches_dhcp(&self, flow: &crate::flow::Flow, tx: &crate::dhcp::parser::DHCPMessage, reverse: bool) -> bool {
        self.header.dhcp && self.matches_variables(flow) && self.header.flow_matches(flow, reverse) &&
            self.conditions.iter().all(|c| match c {
                Condition::Dhcp(field) => field.matches(tx),
                Condition::Reverse(want) => *want == reverse,
                _ => false,
            })
    }

    pub fn matches_sip(&self, flow: &crate::flow::Flow, tx: &crate::sip::Message, reverse: bool) -> bool {
        self.header.sip && self.matches_variables(flow) && self.transaction_matches(flow, reverse) &&
            self.conditions.iter().all(|c| match c {
                Condition::FrameSize(Buffer::Sip(field), size) => tx.matches(field, |data| size.matches(data.len() as u64)),
                Condition::SipEvent(event) => tx.has_event(*event),
                Condition::Reverse(want) => *want == reverse,
                Condition::Established(want) => flow.established() == *want,
                _ => {
                    let Some(Buffer::Sip(field)) = c.buffer() else { return false };
                    c.values(flow, tx.id, reverse, |test| tx.matches(field, test))
                }
            })
    }

    pub fn hassh(&self) -> bool {
        use crate::ssh::Buffer::{Hash, Algorithms};
        self.script.as_ref().is_some_and(crate::lua::Script::hassh) ||
            self.conditions.iter().any(|c| matches!(c.buffer(), Some(Buffer::Ssh(Hash(_) | Algorithms(_)))))
    }

    // Scalar selections can visit every signature, including raw
    // content rules that already ran on the stream or packet.
    fn inspect_ssh(&self) -> bool {
        self.header.ssh && !self.app_payload
    }

    pub fn ssh_record(&self) -> bool {
        self.inspect_ssh() && self.conditions.iter().any(|c| matches!(c,
            Condition::SshSize(_) | Condition::Content(Content { buffer: Buffer::Payload, .. })))
    }

    pub fn ssh_record_matches(&self, bytes: &[u8]) -> bool {
        self.ssh_record_window(bytes, 0)
    }

    pub(crate) fn ssh_record_window(&self, bytes: &[u8], offset: usize) -> bool {
        let mut values = ByteValues::default();
        self.conditions.iter().all(|c| match c {
            Condition::Content(content) => (!content.start || offset == 0) &&
                content.matches_at(bytes, offset, &mut values),
            Condition::SshSize(test) => test.matches((offset + bytes.len()) as u64),
            _ => true,
        })
    }

    pub fn ssh_transaction_pass(&self) -> bool {
        self.action == Action::Pass && self.inspect_ssh() && !self.conditions.is_empty() && !self.ssh_record()
    }

    pub fn ssh_protocol_pass(&self) -> bool {
        self.action == Action::Pass && self.header.ssh && self.conditions.is_empty()
    }

    pub fn matches_ssh(&self, flow: &crate::flow::Flow, dir: usize) -> bool {
        let reverse = dir == 1;
        if !self.inspect_ssh() || (self.header.paired && !reverse) || !self.matches_variables(flow) ||
                !self.transaction_matches(flow, !self.header.paired && reverse) {
            return false;
        }
        let side = &flow.ssh.as_ref().unwrap().sides[dir];
        if self.app_phase.is_some_and(|phase| side.progress() < phase || (phase == 2 && !side.new_keys)) {
            return false
        }
        self.conditions.iter().all(|c| match c {
            Condition::SshEvent("long_banner") => side.long_banner,
            Condition::SshEvent("long_kex_record") => side.long_kex_seen,
            Condition::SshEvent(name) => side.failure.is_some_and(|(kind, _)| kind == *name),
            // The parser checks record bytes before discarding stream input.
            Condition::SshSize(_) | Condition::Content(Content { buffer: Buffer::Payload, .. }) => true,
            Condition::Reverse(want) => *want == reverse,
            Condition::Established(want) => flow.established() == *want,
            _ => {
                let Some(Buffer::Ssh(field)) = c.buffer() else { return false };
                let target = if self.header.paired { groups::buffer_direction(c).unwrap_or(reverse) } else { reverse };
                let data = &flow.ssh.as_ref().unwrap().sides[usize::from(target)];
                c.values_when(flow, 0, target, data.progress() > 1, |test| field.get(data, target).is_some_and(test))
            }
        })
    }

    pub fn tests_tls_version(&self) -> bool {
        self.conditions.iter().any(|c| matches!(c, Condition::Version(_) | Condition::SslVersion(_)))
    }

    // The TLS header selects the detected protocol. Without a TLS
    // inspection engine the signature still runs on each wire packet.
    pub(crate) fn tls_packet(&self) -> bool { self.tls_packet }

    fn classify_tls_packet(&self) -> bool {
        self.header.tls && !self.header.paired && self.tls_frame.is_none() && !self.tls_store &&
            self.app_phase.is_none() && self.script.as_ref().is_none_or(|s| s.ja3_side().is_none()) &&
            self.conditions.iter().all(Condition::packet_test)
    }

    pub(crate) fn tls_random_buffer(&self) -> bool {
        use crate::tls::Buffer::{Random, RandomBytes, RandomTime};
        self.conditions.iter().any(|c| matches!(c,
            Condition::Content(Content { buffer: Buffer::Tls(Random | RandomTime | RandomBytes), .. }) |
            Condition::Dataset(Buffer::Tls(Random | RandomTime | RandomBytes), _)))
    }

    pub(crate) fn tls_event_rule(&self) -> bool {
        self.header.tls && self.tx_event_count != 0
    }

    pub(crate) fn tls_event_stream(&self) -> bool {
        self.tls_event_rule() && self.conditions.iter().any(payload::payload)
    }

    pub fn per_side_tls(&self) -> bool {
        // A single TLS transaction exposes distinct buffers on each side.
        // A client ALPN or random match must not suppress the server's.
        self.tls_store || self.tx_event_count != 0 || self.tests_tls_version() || self.conditions.iter().any(|c| matches!(c,
            Condition::Content(Content { buffer: Buffer::Tls(_), .. }) |
            Condition::Dataset(Buffer::Tls(_), _)))
    }

    pub fn uses_ja3(&self) -> bool {
        self.header.tls && (self.script.as_ref().and_then(|s| s.ja3_side()).is_some() ||
            self.conditions.iter().any(|c| matches!(c, Condition::Content(Content {
                buffer: Buffer::Tls(crate::tls::Buffer::Ja3(..)), .. }) |
                Condition::Dataset(Buffer::Tls(crate::tls::Buffer::Ja3(..)), _))))
    }

    pub fn matches_tls_payload(&self, bytes: &[u8]) -> bool {
        if self.app_payload || !self.header.tls || self.tls_frame.is_some() { return false }
        let mut found = false;
        for condition in &self.conditions {
            if let Condition::Content(c @ Content { buffer: Buffer::Payload, .. }) = condition {
                if !c.matches(bytes) { return false }
                found = true;
            }
        }
        found
    }

    pub fn matches_tls(&self, flow: &crate::flow::Flow, state: &crate::tls::State, dir: usize, payload: bool) -> bool {
        if self.app_payload || !self.header.tls || self.tls_frame.is_some() || (self.header.paired && dir == 0) ||
                (self.tls_store && if dir == 0 { state.client.is_none() } else { state.cert.is_none() }) ||
                self.app_phase.is_some_and(|index| state.progress(dir, flow.state() == "closed") < index) ||
                self.script.as_ref().and_then(|s| s.ja3_side()).is_some_and(|side| dir != side) {
            return false
        }
        if self.has_app_test() && !state.sides[dir].compatible_hello && state.sides[dir].random.is_none() &&
                !self.conditions.iter().any(|c| matches!(c, Condition::ChainLength(_) | Condition::SslVersion(_) |
                    Condition::SslState(_) | Condition::TlsEvent(_) | Condition::TlsState(..))) &&
                !self.tls_random_buffer() {
            return false;
        }
        if !self.matches_variables(flow) || !self.header.flow_matches(flow, !self.header.paired && dir == 1) { return false }
        self.conditions.iter().all(|c| match c {
            Condition::Dataset(Buffer::Tls(field), test) => field.matches(state, dir, |data| test.matches(data)),
            Condition::TlsState(side, index, mode) => *side == dir && {
                let progress = state.progress(dir, flow.state() == "closed");
                match mode { '<' => progress < *index, '>' => progress > *index, _ => progress >= *index }
            },
            Condition::Version(v) => state.record_version(dir) == *v &&
                (state.sides[dir].compatible_hello || state.sides[dir].random.is_some()),
            Condition::SslVersion(versions) => versions.matches(state.record_version(dir)),
            Condition::SslState(test) => test.matches(state),
            // The TLS decoder reports anomalies on the producing side,
            // but its single transaction exposes events in both directions.
            Condition::TlsEvent(event) => state.sides.iter().any(|side| side.has_event(*event)),
            Condition::Content(Content { buffer: Buffer::Payload, .. }) => payload,
            Condition::ChainLength(cmp) => dir == 1 && state.server_chain_len().is_some_and(|n| cmp.matches(n)),
            Condition::CertValidity(test) => dir == 1 && state.cert.as_ref()
                .is_some_and(|cert| test.matches(cert, flow.end.timestamp())),
            Condition::Content(content) => {
                let Buffer::Tls(field) = content.buffer else { return false };
                let side = content.side.map_or(dir, usize::from);
                if !self.header.paired && side != dir { return false }
                let missing = content.optional() && field.direction().is_none_or(|d| d == (side == 1)) &&
                    state.progress(side, flow.state() == "closed") > field.progress();
                presence::any(missing, |test| field.matches(state, side, test), |bytes| content.matches(bytes))
            }
            Condition::Reverse(want) => *want == (dir == 1),
            Condition::Established(want) => flow.established() == *want,
            _ => false,
        })
    }

    pub fn capture_headers(&self, flow: &mut crate::flow::Flow, side: &crate::http2::Side) {
        for condition in &self.conditions {
            let Condition::HeaderPattern { pattern, capture: Some(key), .. } = condition else { continue };
            if let Some(value) = side.headers.iter().find_map(|header| {
                let line = [header.name(), b": ", header.value()].concat();
                let value = pattern.captures(&line)?.get(1)?;
                Some(value.as_bytes()[..value.len().min(4096)].to_vec())
            }) {
                if flow.vars.named().strings.len() < 64 || flow.vars.named().strings.contains_key(key) {
                    flow.vars.named_mut().strings.insert(key.clone(), value);
                }
            }
        }
    }

    pub fn matches_h2_frame(&self, frame: &crate::http2::Frame) -> bool {
        self.conditions.iter().all(|c| match c {
            Condition::Content(content) => match content.buffer {
                Buffer::Http(crate::http::Buffer::Frame(section)) => {
                    let (bytes, offset) = frame.inspection(section);
                    content.matches_at(bytes, offset, &mut ByteValues::default())
                }
                _ => true,
            },
            Condition::BufferSize(crate::http::Buffer::Frame(section), cmp, ..) => {
                let (bytes, offset) = frame.inspection(*section);
                cmp.matches(offset as u64 + bytes.len() as u64)
            },
            _ => true,
        })
    }

    pub fn h2_event(&self) -> bool {
        self.conditions.iter().any(|c| matches!(c, Condition::Http2(crate::http2::Test::Event(_))))
    }

    pub fn h2_complete(&self) -> bool {
        self.conditions.iter().any(|c| matches!(c, Condition::Http2(test) if test.needs_complete()))
    }

    pub fn h2_started(&self) -> bool {
        use crate::http::Buffer::{Protocol, StatusMessage};
        (self.h2_global == Some(false) && self.app_phase == Some(0)) ||
            self.conditions.iter().any(|condition| matches!(condition,
                Condition::Content(Content { buffer: Buffer::Http(Protocol | StatusMessage), .. }) |
                Condition::BufferSize(Protocol | StatusMessage, ..) |
                Condition::Dataset(Buffer::Http(Protocol | StatusMessage), _) |
                Condition::Entropy(Buffer::Http(Protocol | StatusMessage), _)))
    }

    // A completed ranged response exposes two file buffers. File
    // properties must all hold on one file. Body buffers are a separate
    // inspection list and may match either the range or the full file.
    fn range_properties(&self, part: &[u8], whole: &[u8]) -> bool {
        [part, whole].into_iter().any(|data| self.conditions.iter().all(|c| match c {
            Condition::FileSize(None | Some(true), cmp) => cmp.matches(data.len() as u64),
            Condition::FileHash(test) => test.matches(data),
            _ => true,
        }))
    }

    pub fn matches_h2(&self, flow: &crate::flow::Flow, tx: &crate::http2::Transaction, dir: usize, doh2: bool) -> bool {
        let side = &tx.sides[dir];
        let dns = side.dns.as_deref();
        if self.header.dns == Some(crate::dns::Kind::Dns) {
            return dns.is_some_and(|msg| self.dns_timeout(flow, dir == 1, msg));
        }
        if !self.header.http || self.header.http_version == Some(1) ||
            !self.h2_protocol(tx, dir, doh2) ||
            self.h2_global.is_some_and(|global| global != (tx.stream == 0)) ||
            self.app_phase.is_some_and(|phase| side.progress < phase) ||
            !self.tx_required.iter().all(|key| tx.bits.contains(key)) ||
            !self.matches_variables(flow) || !self.header.after_transport(flow, !self.header.paired && dir == 1) { return false }
        if !side.pending_payload(self) && !(self.header.paired && tx.sides[0].pending_payload(self)) &&
                !self.transaction_data_matches(flow, dir) { return false }
        if self.frame.is_some() && flow.http2.as_ref().is_some_and(|h2| !h2.matches_frame(self, dir, tx.id)) {
            return false
        }
        if let Some(whole) = &side.assembled {
            if !self.range_properties(&side.body, whole) { return false }
        }
        let inspect = |object: Option<&[u8]>| self.conditions.iter().all(|c| match c {
            Condition::Content(Content { buffer: Buffer::Payload, .. }) => self.transaction_payload(),
            Condition::Content(Content { buffer: Buffer::Http(_) | Buffer::FileMagic, .. }) |
            Condition::BufferSize(..)
                if self.payload_prefilter() && tx.stream == 0 && tx.origin == dir => true,
            Condition::Content(Content { buffer: Buffer::Http(crate::http::Buffer::Frame(_)), .. }) |
            Condition::BufferSize(crate::http::Buffer::Frame(_), ..) => true,
            Condition::HeaderPattern { response, pattern, .. } => *response == (dir == 1) &&
                side.headers.iter().any(|h| pattern.is_match(&[h.name(), b": ", h.value()].concat())),
            Condition::Content(content @ Content { buffer: Buffer::FileMagic, .. }) => {
                let target = content.side.map_or(dir, usize::from);
                if !self.header.paired && target != dir { return false }
                let side = &tx.sides[target];
                let object = object.filter(|_| target == dir);
                if let Some(whole) = side.assembled.as_ref().filter(|_| object.is_some()) {
                    whole.magic_inspected.set(true);
                } else {
                    side.magic_inspected.set(true);
                }
                self.matches_magic(content, object.unwrap_or(&side.body), side.progress >= 3)
            }
            Condition::Variable(test) => test.matches(Some(flow), None),
            Condition::FileHash(_) | Condition::FileSize(None | Some(true), _) if side.assembled.is_some() => true,
            Condition::FileHash(test) => match test {
                FileHash::Md5(list) => side.md5.as_ref().is_some_and(|v| list.matches(v)),
                FileHash::Sha1(list) => side.sha1.as_ref().is_some_and(|v| list.matches(v)),
                FileHash::Sha256(list) => side.sha256.as_ref().is_some_and(|v| list.matches(v)),
            },
            Condition::Http2(test @ crate::http2::Test::Event(_)) =>
                tx.sides.iter().any(|s| test.inspect(s, tx.complete())),
            Condition::Http2(test) => test.inspect(side, tx.complete()),
            Condition::Dns(field) => dns.is_some_and(|msg| field.matches(msg)),
            Condition::Dataset(Buffer::Dns(field), test) =>
                dns.is_some_and(|msg| field.matches(msg, |data| test.matches(data))),
            Condition::Content(content @ Content { buffer: Buffer::Dns(field), .. }) => {
                let target = content.side.map_or(dir, usize::from);
                (self.header.paired || dir == target) && tx.sides[target].dns.as_deref()
                    .is_some_and(|msg| content.matches_dns(*field, msg))
            }
            Condition::Content(content) => {
                let Buffer::Http(field) = content.buffer else { return false };
                let target = content.side.map_or(dir, usize::from);
                if !self.header.paired && target != dir { return false }
                // A file selector without a direction sees files on
                // both sides of the stream. The response-body keyword
                // itself stays bound to the response.
                let field = match field {
                    crate::http::Buffer::ResponseBody if content.file_instance != 0 && target == 0 =>
                        crate::http::Buffer::Upload,
                    crate::http::Buffer::ResponseBody => {
                        if let Some(data) = object { return content.matches(data) }
                        field
                    }
                    crate::http::Buffer::Filename => {
                        // HTTP/2 DATA files have an empty name. A file
                        // assembled from ranges inherits the request path.
                        if side.length == 0 { return false }
                        let name = object.and_then(|_| tx.sides[0].field(b":path"));
                        return content.matches(name.unwrap_or_default())
                    }
                    _ => field,
                };
                let mut present = false;
                let matched = tx.sides[target].matches(field, target, tx.stream, |data| {
                    present = true;
                    content.matches(data)
                });
                matched || (content.optional() && !present && tx.sides[target].absent(field, target, tx.stream))
            }
            Condition::FileSize(reverse, cmp) => {
                let target = reverse.map_or(dir, usize::from);
                let side = &tx.sides[target];
                (self.header.paired || target == dir) && ((!self.header.paired && self.h2_global.is_none()) || side.file_closed()) &&
                    side.length > 0 && cmp.matches(side.length as u64)
            }
            Condition::Dataset(Buffer::Http(crate::http::Buffer::ResponseBody), test) if object.is_some() =>
                object.is_some_and(|file| test.matches(file)),
            Condition::Dataset(Buffer::Http(field), test) =>
                tx.sides[dir].matches(*field, dir, tx.stream, |data| test.matches(data)),
            Condition::Entropy(Buffer::Http(field), test) => {
                let target = if self.header.paired { field.direction().map_or(dir, usize::from) } else { dir };
                if *field == crate::http::Buffer::ResponseBody {
                    if let Some(data) = object { return test.matches(Some(flow), data) }
                }
                tx.sides[target].matches(*field, target, tx.stream, |data| test.matches(Some(flow), data))
            }
            Condition::BufferSize(field, cmp, transforms, _) => {
                let target = if self.header.paired { field.direction().map_or(dir, usize::from) } else { dir };
                if *field == crate::http::Buffer::ResponseBody {
                    if let Some(data) = object { return cmp.matches(transforms.size(data)) }
                }
                tx.sides[target].matches(*field, target, tx.stream, |data| cmp.matches(transforms.size(data)))
            }
            Condition::Reverse(want) => *want == (dir == 1),
            Condition::Established(want) => flow.established() == *want,
            _ => false,
        });
        // Single-frame responses publish the complete range before
        // the last fragment. File selectors stop at their first match.
        if side.single_data && self.magic_file.is_some() {
            side.assembled.as_deref().is_some_and(|data| inspect(Some(data))) || inspect(None)
        } else {
            inspect(None) || side.assembled.as_deref().is_some_and(|data| inspect(Some(data)))
        }
    }

    pub fn dns_context(&self, msg: &crate::dns::Message, event: &mut serde_json::Value) {
        for condition in &self.conditions {
            let Condition::Dataset(Buffer::Dns(field), test) = condition else { continue };
            let Some(name) = test.context_key.as_ref() else { continue };
            field.matches(msg, |data| {
                let Some(value) = test.context(data) else { return false };
                event["alert"]["context"][name] = value;
                true
            });
        }
    }

    fn variable_order(&self) -> (u8, u8) {
        let (flow, packet) = self.captures.as_ref().filter(|c| c.field.is_none())
            .map_or((true, true), |c| c.order());
        let rank = |unused: bool, packet: bool| {
            let reads = self.conditions.iter().any(|c| matches!(c,
                Condition::Variable(v) if v.packet == packet));
            2 * u8::from(unused) + u8::from(unused != reads)
        };
        (rank(flow, false), rank(packet, true))
    }

    pub fn capture_packet(&self, vars: Option<&mut crate::variables::Variables>, data: &[u8],
                          packet: &mut crate::variables::PacketVars) {
        if let Some(c) = self.captures.as_ref().filter(|c| c.field.is_none()) {
            c.store(vars, data, 0, packet);
        }
    }

    pub(crate) fn stream_context(&self, data: &[u8], old: usize) -> Option<Box<serde_json::Value>> {
        self.captures.as_ref()?.alert_context(data, old).map(Box::new)
    }

    pub(crate) fn has_packet_context(&self) -> bool {
        (self.captures.as_ref().is_some_and(|c| c.field.is_none())) ||
            self.conditions.iter().any(|c| matches!(c, Condition::Dataset(Buffer::Address(_), test)
                if test.context_key.is_some()))
    }

    pub fn packet_context(&self, packet: &Packet, event: &mut serde_json::Value) {
        if let Some(c) = self.captures.as_ref().filter(|c| c.field.is_none()) {
            c.context(event, packet.payload);
        }
        for condition in &self.conditions {
            let Condition::Dataset(Buffer::Address(src), test) = condition else { continue };
            let Some(name) = test.context_key.as_ref() else { continue };
            let addr = if *src { packet.src } else { packet.dst };
            if let Some(value) = test.address(addr).and_then(|data| test.context(&data)) {
                event["alert"]["context"][name] = value;
            }
        }
    }

    pub fn http_payload(&self) -> bool {
        self.header.http && !self.app_payload && self.header.stream != Some(false) &&
            self.conditions.iter().any(|c| matches!(c, Condition::Content(Content { buffer: Buffer::Payload, .. })))
    }

    pub(crate) fn captures_packet(&self) -> bool {
        self.captures.as_ref().is_some_and(|c| !c.order().1)
    }

    pub fn capture_http(&self, flow: &mut crate::flow::Flow, tx: suricata_htp::native::View<'_>, reverse: bool) {
        if let Some(captures) = &self.captures {
            let Some(data) = captures.field.and_then(|f| f.get(tx, reverse, flow.http_limits)) else { return };
            let mut packet = flow.vars.packet.take().unwrap_or_default();
            captures.apply(&mut flow.vars, &data, 0, &mut packet);
            if !packet.is_empty() { flow.vars.packet = Some(packet); }
        }
    }

    pub(crate) fn has_application_context(&self) -> bool {
        self.captures.is_some() || self.conditions.iter().any(|c|
            matches!(c, Condition::Dataset(_, test) if test.context_key.is_some()))
    }

    pub fn http_context(&self, flow: &crate::flow::Flow, tx: suricata_htp::native::View<'_>,
                        reverse: bool, event: &mut serde_json::Value) {
        if let Some(captures) = &self.captures {
            if let Some(data) = captures.field.and_then(|f| f.get(tx, reverse, flow.http_limits)) {
                captures.context(event, &data);
            }
        }
        for condition in &self.conditions {
            let Condition::Dataset(buffer, test) = condition else { continue };
            let Some(name) = test.context_key.as_ref() else { continue };
            let value = match buffer {
                Buffer::Address(src) => test.address(if *src != reverse { flow.src } else { flow.dst })
                    .and_then(|data| test.context(&data)),
                Buffer::Http(field) => field.get(tx, reverse, flow.http_limits).and_then(|data| test.context(&data)),
                _ => None,
            };
            if let Some(value) = value { event["alert"]["context"][name] = value; }
        }
    }

    // http.request_header and http.response_header expose one buffer per
    // field. Size, content and relative PCRE tests must agree on the field.
    fn header_matches(&self, tx: suricata_htp::native::View<'_>, reverse: bool,
                      flow: &crate::flow::Flow, values: &mut ByteValues) -> bool {
        let tests = || self.conditions.iter().filter(|c| c.header_instance() == Some(reverse));
        let mut fields = tx.fields(reverse).peekable();
        if fields.peek().is_none() {
            return tests().all(|c| matches!(c, Condition::Content(content) if content.optional()))
        }
        let mut data = Vec::new();
        for (name, value) in fields {
            data.clear();
            data.extend_from_slice(name);
            data.extend_from_slice(b": ");
            data.extend_from_slice(value);
            let mut local = values.clone();
            if tests().all(|c| match c {
                Condition::Content(content) => content.matches_with_bytes(&data, &mut local),
                Condition::BufferSize(_, cmp, transforms, _) => cmp.matches(transforms.size(&data)),
                Condition::Dataset(_, test) => test.matches(&data),
                Condition::Entropy(_, test) => test.matches(Some(flow), &data),
                _ => false,
            }) {
                *values = local;
                return true
            }
        }
        false
    }

    pub fn matches_http(&self, flow: &crate::flow::Flow, tx: suricata_htp::native::View<'_>,
                        reverse: bool, payload: Option<&[u8]>, digests: &crate::http::Digests,
                        inspection: crate::http::Inspection<'_>) -> bool {
        if let Some(whole) = inspection.whole.filter(|_| reverse) {
            if !self.range_properties(tx.file_data(true).unwrap_or_default(), whole) { return false }
        }
        let mut progress = UploadProgress::default();
        let side = if reverse { FileSide::Response } else { FileSide::Request(&mut progress) };
        if self.matches_http_file(flow, tx, side, payload, digests, inspection) { return true }
        let Some(whole) = inspection.whole.filter(|_| reverse) else { return false };
        use crate::http::Buffer::ResponseBody;
        if !self.conditions.iter().any(|c| matches!(c,
                Condition::Content(Content { buffer: Buffer::Http(ResponseBody) | Buffer::FileMagic, .. }) |
                Condition::BufferSize(ResponseBody, ..) | Condition::Dataset(Buffer::Http(ResponseBody), _) |
                Condition::Entropy(Buffer::Http(ResponseBody), _))) {
            return false
        }
        // Start the complete body with a fresh cursor and transform cache.
        self.matches_http_file(flow, tx.with_response_file(whole), FileSide::Response, payload, digests.whole(),
            crate::http::Inspection { body_start: 0, ..inspection })
    }

    pub(crate) fn matches_http_file(&self, flow: &crate::flow::Flow, tx: suricata_htp::native::View<'_>,
            side: FileSide<'_>, payload: Option<&[u8]>, digests: &crate::http::Digests,
            inspection: crate::http::Inspection<'_>) -> bool {
        let reverse = matches!(side, FileSide::Response);
        let crate::http::Inspection { swf, extra, parts, file_data, body_start, .. } = inspection;
        if self.filestore && (if reverse { tx.length() } else { tx.request_length() }) == 0 { return false }
        if !self.header.http || self.header.http_version == Some(2) || !self.matches_variables(flow) || !self.header.after_transport(flow, !self.header.paired && reverse) {
            return false;
        }
        // Size and hash tests share a file. Name and data selectors
        // are separate inspection lists, just as for a ranged download.
        let multipart_properties = !reverse && parts.is_some() && self.upload_properties();
        if multipart_properties && !parts.is_some_and(|files| files.iter().any(|p| self.upload_matches(p))) {
            return false
        }
        let progress = if let (FileSide::Request(progress), Some(files)) = (side, parts) {
            if !progress.advance(self, files, file_data.unwrap_or(files)) { return false }
            *progress
        } else {
            UploadProgress::default()
        };
        use crate::http::Buffer::{Filename, Extension, Upload};
        let evaluate = |part: Option<&crate::multipart::Part<'_>>, values: &mut ByteValues, seen: &mut [bool; 2]| self.conditions.iter().all(|c| match c {
            c if c.header_instance().is_some() => {
                let response = c.header_instance().unwrap();
                if response != reverse && !self.header.paired { return false }
                std::mem::replace(&mut seen[usize::from(response)], true) ||
                    self.header_matches(tx, response, flow, values)
            }
            Condition::Content(Content { buffer: Buffer::Http(field), presence: Presence::Absent, .. }) => field.direction().is_none_or(|dir| dir == reverse) &&
                Self::http_missing(tx, reverse, *field) &&
                field.get(tx, reverse, flow.http_limits).is_none_or(|data| data.is_empty()),
            Condition::HttpEvent(code) => code.matches(flow, tx, extra),
            Condition::Content(content) => {
                if matches!(content.buffer, Buffer::Payload) {
                    if self.header.stream != Some(false) && !content.rawbytes {
                        if self.transaction_payload() {
                            let dir = usize::from(reverse);
                            if flow.session.disable_raw { return false }
                            if self.file_selector() || self.header.paired {
                                return inspection.raw_matched || self.transaction_data_matches(flow, dir)
                            }
                            // The timeout packet can consume this direction
                            // before HTP runs. The raw buffer may still be
                            // present for the peer or for stream logging.
                            if flow.payload_matches.as_ref().is_some_and(|hits| hits[dir].contains(&self.rank)) {
                                return true
                            }
                            return flow.raw.as_ref().is_some_and(|raw| {
                                let data = raw.transaction_data(dir);
                                (flow.protocol_switching || raw.transaction_ready(dir)) &&
                                    !data.is_empty() && content.matches_with_bytes(data, values)
                            })
                        }
                        if let Some(frame) = tx.frame(reverse) { return content.matches_frame(frame, values) }
                    }
                    return payload.is_some_and(|data| content.matches_with_bytes(data, values));
                }
                let target = content.side.unwrap_or(reverse);
                if matches!(content.buffer, Buffer::FileMagic) {
                    if !target && !crate::http::upload_method(tx) { return false }
                    let Some(database) = &self.magic_file else { return false };
                    if let Some(part) = part.filter(|_| !target) {
                        return crate::http::magic(database, part.data, part.closed)
                            .is_some_and(|name| content.matches(name.as_bytes()));
                    }
                    return digests.magic(database, tx, target, flow.http_limits[usize::from(target)])
                        .is_some_and(|name| content.matches(name.as_bytes()));
                }
                let Buffer::Http(mut field) = content.buffer else { return false };
                if let crate::http::Buffer::Message(dir) = field {
                    return dir == reverse && tx.frame(dir).is_some_and(|f| content.matches_frame(f, values));
                }
                if target && field == crate::http::Buffer::ResponseBody {
                    if let Some(bytes) = swf.and_then(|cfg| digests.decompressed(cfg, tx, flow.http_limits[1])) {
                        return content.matches_with_bytes(bytes, values)
                    }
                }
                if !target && progress.checked(content) { return true }
                if content.file_instance != 0 && !target &&
                        matches!(field, crate::http::Buffer::ResponseBody | Upload) {
                    if let Some(parts) = file_data.or(parts) {
                        // Each selector may match a different file. All
                        // checks on one selector must match the same file.
                        return parts.iter().any(|p| content.matches_with_bytes(p.data, values))
                    }
                    if !crate::http::upload_method(tx) { return false }
                    field = Upload;
                }
                if let Some(p) = part.filter(|_| !target) {
                    match field {
                        Filename => return content.matches(&p.name),
                        Extension => return p.name.iter().rposition(|&b| b == b'.')
                            .is_some_and(|i| content.matches(&p.name[i + 1..])),
                        Upload => return content.matches(p.data),
                        _ => (),
                    }
                }
                if !self.header.paired && target != reverse { return false }
                if content.optional() && field.direction().is_some_and(|dir| dir != target) { return false }
                match field.get(tx, target, flow.http_limits) {
                    Some(data) if data.is_empty() && matches!(field, crate::http::Buffer::RequestBody |
                        crate::http::Buffer::ResponseBody | Upload) => content.optional(),
                    Some(data) if body_start != 0 && reverse == target && matches!(field,
                            crate::http::Buffer::RequestBody | crate::http::Buffer::ResponseBody | Upload) =>
                        data.get(body_start..).is_some_and(|slice| content.matches_at(slice, body_start, values)),
                    Some(data) => content.matches_with_bytes(&data, values),
                    None => content.optional() && Self::http_missing(tx, target, field),
                }
            }
            Condition::Dataset(Buffer::Http(field), test) =>
                field.get(tx, reverse, flow.http_limits).is_some_and(|data| test.matches(&data)),
            Condition::Dataset(Buffer::Address(src), test) =>
                test.address(if *src != reverse { flow.src } else { flow.dst }).is_some_and(|data| test.matches(&data)),
            Condition::Variable(test) => test.matches(Some(flow), None),
            Condition::FileHash(_) | Condition::FileSize(None | Some(false), _)
                if multipart_properties => true,
            Condition::FileHash(_) | Condition::FileSize(None | Some(true), _)
                if reverse && inspection.whole.is_some() => true,
            Condition::FileHash(test) => match test {
                FileHash::Md5(list) => digests.md5(tx, reverse).is_some_and(|d| list.matches(d)),
                FileHash::Sha1(list) => digests.sha1(tx, reverse).is_some_and(|d| list.matches(d)),
                FileHash::Sha256(list) => digests.sha256(tx, reverse).is_some_and(|d| list.matches(d)),
            },
            Condition::FileSize(dir, cmp) => {
                let dir = dir.unwrap_or(reverse);
                if !self.header.paired && dir != reverse { return false }
                let (size, complete) = if let Some(p) = part.filter(|_| !dir) {
                    if !p.closed { return false }
                    (p.data.len() as u64, true)
                } else {
                    let limit = flow.http_limits[usize::from(dir)];
                    let Some(file) = crate::http::file_size(tx, dir, limit) else { return false };
                    file
                };
                size > 0 && cmp.matches_file(size, complete)
            }
            Condition::Entropy(Buffer::Http(field), test) => {
                let target = if self.header.paired { field.direction().unwrap_or(reverse) } else { reverse };
                field.get(tx, target, flow.http_limits).is_some_and(|data| test.matches(Some(flow), &data))
            }
            Condition::BufferSize(field, cmp, transforms, _) => {
                let target = if self.header.paired { field.direction().unwrap_or(reverse) } else { reverse };
                field.get(tx, target, flow.http_limits).is_some_and(|data| cmp.matches(transforms.size(&data)))
            }
            Condition::Reverse(want) => *want == reverse,
            Condition::Established(want) => flow.established() == *want,
            _ => false,
        });
        let inspect = |part| evaluate(part, &mut ByteValues::default(), &mut [false; 2]);
        if (!reverse || self.header.paired) && self.conditions.iter().any(|c| matches!(c,
                Condition::FileSize(None | Some(false), _) |
                Condition::Content(Content { buffer: Buffer::Http(Filename | Extension | Upload) | Buffer::FileMagic, .. }))) {
            if let Some(parts) = parts {
                return parts.iter().any(|p| inspect(Some(p))) ||
                    (multipart_properties && self.part_name_test() &&
                        file_data.is_some_and(|items| items.iter().any(|p| inspect(Some(p)))));
            }
        }
        inspect(None)
    }

    pub fn matches(&self, p: &Packet, tracked: Option<(&crate::flow::Flow, bool)>,
                   dns: Option<&crate::dns::Message>) -> bool {
        self.matches_with_bytes(p, tracked, dns, &mut ByteValues::default(), None)
    }

    pub(crate) fn matches_with_bytes(&self, p: &Packet, tracked: Option<(&crate::flow::Flow, bool)>,
                   dns: Option<&crate::dns::Message>, slots: &mut ByteValues,
                   context: Option<PacketContext<'_>>) -> bool {
        self.packet_tests::<false, false>(p, tracked, dns, slots, context)
    }

    pub(crate) fn matches_early_packet(&self, packet: &Packet, tracked: Option<(&crate::flow::Flow, bool)>) -> bool {
        // Early groups include signatures from every transport. A TCP
        // keyword still requires a decoded TCP header on this packet.
        if packet.proto != Protocol::Tcp && self.conditions.iter().any(|c| matches!(c,
                Condition::Flags(_) | Condition::Seq(_) | Condition::Ack(_) | Condition::Mss(_) |
                Condition::Window(_) | Condition::WindowScale(_))) { return false }
        self.packet_tests::<false, true>(packet, tracked, None, &mut ByteValues::default(), None)
    }

    fn packet_tests<const BEFORE_PARSE: bool, const HOOK: bool>(&self, p: &Packet, tracked: Option<(&crate::flow::Flow, bool)>,
                   dns: Option<&crate::dns::Message>, slots: &mut ByteValues,
                   context: Option<PacketContext<'_>>) -> bool {
        // A tunnel carrier still has a length and a header. Its payload
        // belongs to the decoded child, including with no prefilter.
        if p.context.carrier && (self.inspects_packet_payload() ||
                self.conditions.iter().any(|c| matches!(c, Condition::Rpc(_)))) { return false }
        // A packet has no implicit current transaction. Do not fall
        // back to the last transaction inspected on this worker.
        if self.config >= config::PostMatch::Transaction && tracked.is_none() { return false }
        if !self.tx_required.is_empty() && dns.is_none() && !self.header.tftp { return false }
        if self.header.flow.required() &&
                !tracked.is_some_and(|(flow, _)| self.header.flow.matches_reassembly(flow.reassembled)) {
            return false;
        }
        if self.frame_filter.is_some() { return false }
        // An ignored reset after the sender's FIN still has a TCP
        // header, but no transport delivery for an application match.
        if (self.packet_app.is_some() || self.tls_packet() || self.protocol_only()) &&
                tracked.is_some_and(|(flow, reverse)| flow.rejected_reset(p) &&
                    flow.flags[usize::from(reverse)] & 1 != 0) {
            return false
        }
        if !BEFORE_PARSE && self.packet_app.is_some() && !tracked.is_some_and(|(flow, _)| self.packet_protocol_matches(flow)) {
            return false
        }
        if self.packet_app.is_some() && tracked.is_some_and(|(flow, _)| flow.reset_before_command(p)) {
            return false
        }
        if p.proto == Protocol::Tcp && self.protocol_hostbits() {
            return dns.is_none() && tracked.is_some_and(|(flow, reverse)| {
                let matched = if self.header.ssh { flow.ssh.is_some() } else {
                    flow.dns.as_ref().is_some_and(|d| Some(d.kind) == self.header.dns)
                };
                matched && self.header.matches(p) && self.header.flow_matches(flow, reverse) &&
                    self.matches_variables(flow) && self.conditions.iter().all(|c| match c {
                        Condition::Reverse(want) => reverse == *want,
                        Condition::Established(want) => flow.established() == *want,
                        _ => false,
                    })
            })
        }
        if self.ssh_transaction_pass() {
            return tracked.is_some_and(|(flow, reverse)| flow.ssh.is_some() && self.matches_ssh(flow, usize::from(reverse)))
        }
        // IP fragments have no transport header or payload inspection buffer.
        // Only network and link conditions can run before reassembly.
        if matches!(p.proto, Protocol::Fragment(_)) && (self.app_protocol() || self.script.is_some() ||
                self.header.pkthdr || self.stream_only() ||
                !self.conditions.iter().all(|c| matches!(c, Condition::Reverse(false) | Condition::Ip(_) | Condition::Size(_) |
                    Condition::Ttl(_) | Condition::Template(_) | Condition::Plugin(_) | Condition::IpOption(_) |
                    Condition::VlanCount(_) | Condition::Vlan(..) |
                    Condition::Content(Content { buffer: Buffer::IpHeader(_) | Buffer::Address(_) | Buffer::Header(None), .. })))) {
            return false;
        }
        if self.header.krb || self.header.websocket || self.header.telnet || self.header.pop3 || self.header.ike || self.header.quic || (tracked.is_some_and(|(f, _)| f.quic.is_some()) &&
                self.script.as_ref().and_then(|s| s.ja3_side()).is_some()) { return false }
        if self.header.rdp && (self.app_phase.is_some() ||
                !tracked.is_some_and(|(flow, _)| flow.detection.name() == Some("rdp"))) { return false }
        if self.smtp_frame.is_some() { return false }
        if let Some((masked, _)) = tracked.filter(|(flow, _)| flow.skip_payload) {
            let stream_data = p.proto == Protocol::Tcp && masked.raw.as_ref().is_some_and(|raw| raw.size_visible);
            if self.conditions.iter().any(|c| match c {
                // The decoder still provides the wire length after payload
                // inspection stops. Respect the reference signature mask.
                Condition::Size(size) if !stream_data => Self::size_requires_payload(size),
                Condition::Rpc(_) | Condition::Content(Content { buffer: Buffer::Payload, .. }) => true,
                _ => false,
            }) { return false }
        }
        if !self.header.protocols.is_empty() && !tracked.is_some_and(|(flow, reverse)|
                self.header.protocols.iter().all(|test| test.resolve(&flow.detection, reverse, dns.map(|m| crate::app_proto::App::dns(m.kind)), false))) { return false }
        if self.vars.reads_flow() && !tracked.is_some_and(|(flow, _)| self.matches_variables(flow)) { return false }
        if !self.header.sizes.is_empty() && !tracked.is_some_and(|(f, _)| self.header.sizes_match(f)) { return false }
        // An FTP expectation can attach before a passive ACK exposes
        // the first file bytes. It does not yet identify the packet.
        if !BEFORE_PARSE && self.app_payload && !tracked.is_some_and(|(f, _)| self.payload_protocol_matches(f) &&
                f.detection.name().is_some()) { return false }
        let smtp_packet = self.smtp_packet();
        if smtp_packet {
            if !tracked.is_some_and(|(f, _)| f.detection.name() == Some("smtp")) { return false }
        } else if self.header.smtp && (!tracked.is_some_and(|(f, _)| f.smtp.is_some()) ||
                !self.conditions.iter().any(|c| matches!(c, Condition::Content(Content { buffer: Buffer::Payload, .. })))) { return false }
        // A transaction condition cannot degrade to a bare protocol
        // match simply because its signature has a drop action.
        if !self.app_payload && (self.header.dcerpc || self.header.smb) &&
                (self.action != Action::Drop || self.smb_version.is_some() || self.smb_event.is_some() ||
                self.has_app_test() || self.app_phase.is_some() ||
                !tracked.is_some_and(|(flow, _)| flow.smb.is_some() || (self.header.dcerpc && flow.dcerpc.is_some()))) {
            return false;
        }
        if self.header.pgsql || self.header.rfb || self.header.nfs || self.header.ldap || self.header.enip || self.header.modbus ||
                (self.header.dnp3 && !(self.dnp3_packet() && tracked.is_some_and(|(f, _)| f.detection.name() == Some("dnp3")))) ||
                self.header.template.is_some() || self.header.imap || self.header.datagram.is_some() || (!self.app_payload && (self.header.transfer || self.header.ftp)) || self.header.mqtt || self.header.dhcp || self.header.sip ||
                (self.inspect_ssh() && (self.ssh_record() || !(self.action == Action::Pass && tracked.is_some_and(|(f, _)| f.ssh.is_some())))) ||
                (self.header.tls && !self.app_payload && !(self.tls_packet() && (BEFORE_PARSE || tracked.is_some_and(|(f, _)| self.packet_protocol_matches(f))))) ||
                (self.header.http && !self.app_payload &&
                !(self.protocol_only() && (BEFORE_PARSE || tracked.is_some_and(|(f, _)| self.http_protocol(f))))) ||
                self.header.dns != dns.map(|m| m.kind) { return false }
        if HOOK || dns.is_some() && tracked.is_some_and(|(flow, reverse)|
                self.header.shared_search(flow, reverse)) {
            if !self.header.matches_hook(p) { return false }
        } else if !self.header.matches(p) { return false }
        self.conditions.iter().all(|c| match c {
            Condition::FileSize(..) | Condition::Content(_) if smtp_packet => true,
            Condition::Entropy(Buffer::Payload, test) => test.matches(tracked.map(|(flow, _)| flow), p.payload),
            Condition::Entropy(..) => false,
            Condition::FrameSize(_, size) if self.dns_frame => dns.is_some_and(|msg| size.matches(msg.bytes.len() as u64)),
            Condition::FtpPort(_) | Condition::FtpReceived(_) | Condition::FtpMode(_) | Condition::FtpEvent(_) |
            Condition::TemplateLimit | Condition::FrameSize(..) | Condition::Pop3(_) | Condition::Websocket(_) | Condition::Ike(_) | Condition::Krb(_) | Condition::DceIface(..) | Condition::DceOp(_) | Condition::DceSize(_) | Condition::Mqtt(_) | Condition::PgsqlEvent(_) | Condition::SshEvent(_) | Condition::SshSize(_) | Condition::RfbEvent(_) | Condition::QuicEvent(_) | Condition::RfbType(_) | Condition::RfbResult(_) | Condition::Nfs(_) | Condition::Enip(_) | Condition::EnipSize(..) | Condition::Ldap(_) | Condition::Modbus(_) | Condition::Dnp3(_) | Condition::ImapEvent(_) | Condition::Datagram(_) | Condition::Dhcp(_) | Condition::SipEvent(_) | Condition::AnalysisTest(_) | Condition::SmtpEvent(_) | Condition::SslVersion(_) | Condition::SslState(_) | Condition::TlsEvent(_) | Condition::TlsState(..) | Condition::Version(..) | Condition::ChainLength(_) | Condition::CertValidity(_) |
            Condition::HeaderPattern { .. } | Condition::FileHash(_) | Condition::HttpEvent(_) | Condition::Http2(_) | Condition::FileSize(..) | Condition::BufferSize(..) => false,
            Condition::Dataset(Buffer::Dns(field), test) =>
                dns.is_some_and(|msg| field.matches(msg, |data| test.matches(data))),
            Condition::Dataset(Buffer::Address(src), test) =>
                test.address(if *src { p.src } else { p.dst }).is_some_and(|data| test.matches(&data)),
            Condition::Dataset(..) => false,
            Condition::Dns(field) => dns.is_some_and(|msg| field.matches(msg)),
            Condition::Reverse(dir) => tracked.map_or(
                HOOK || !*dir && (!p.proto.wants_flow() || p.proto.is_icmp()),
                |(_, reverse)| reverse == *dir),
            Condition::Session(mask) => tracked.is_some_and(|(f, _)|
                session_matches(*mask, f.tcp_state, f.packet_established())),
            Condition::Established(want) => tracked.is_some_and(|(f, _)|
                (if HOOK { f.established() } else { f.packet_established() }) == *want),
            Condition::FlowStart => tracked.is_some_and(|(f, _)| f.first_in_direction),
            Condition::Elephant(dir, _) => tracked.is_some_and(|(f, _)| dir.matches(f.elephant())),
            Condition::FlowAge(test) => tracked.is_some_and(|(f, _)| {
                let seconds = f.end.timestamp() - f.start.timestamp();
                crate::uint::detect_match_uint(test, u32::try_from(seconds).unwrap_or(u32::MAX))
            }),
            Condition::DetectionEvent(event) =>
                tracked.is_some_and(|(flow, _)| flow.detection.has_event(*event)),
            Condition::FlowCount { bytes, dir, count } => tracked.is_some_and(|(f, _)| {
                let values = if *bytes { f.bytes } else { f.packets };
                dir.matches(values.map(|n| count.matches(n)))
            }),
            Condition::Ack(ack) => crate::uint::detect_match_uint(ack, u32::from_be_bytes(p.header[8..12].try_into().unwrap())),
            Condition::Seq(seq) => crate::uint::detect_match_uint(seq, u32::from_be_bytes(p.header[4..8].try_into().unwrap())),
            Condition::Mss(test) => tcp_option(&p.header[20..], 2, 4)
                .is_some_and(|data| crate::uint::detect_match_uint(test, crate::decode::word(data))),
            Condition::Window(test) => crate::uint::detect_match_uint(test, crate::decode::word(&p.header[14..])),
            Condition::WindowScale(cmp) => window_scale(&p.header[20..]).is_some_and(|v| cmp.matches(v.into())),
            Condition::Flags(test) => p.proto == Protocol::Tcp && p.header.get(13).is_some_and(|flags| crate::uint::detect_match_uint(test, *flags)),
            Condition::Sctp(test) => p.sctp.as_ref().is_some_and(|chunks| test.matches(chunks)),
            Condition::IgmpType(t) => p.proto == Protocol::Igmp && t.matches(u64::from(p.header[0])),
            Condition::Ip(test) => test.matches(p),
            Condition::Rpc(test) => test.matches(p.proto, p.payload),
            Condition::Variable(test) => test.matches(tracked.map(|(flow, _)| flow), context.map(|ctx| ctx.vars)),
            Condition::EngineEvent(name) | Condition::DecodeEvent(name) => context.is_some_and(|ctx|
                ctx.events.contains(&name.as_str())),
            Condition::Size(size) => (!p.payload.is_empty() ||
                !matches!(size.mode, crate::uint::DetectUintMode::DetectUintModeNe | crate::uint::DetectUintMode::DetectUintModeGte)) && size.matches(p.payload.len() as u64),
            Condition::Ttl(cmp) => cmp.matches(p.ttl.into()),
            Condition::Template(test) => crate::uint::detect_match_uint(test, p.ttl),
            Condition::Plugin(test) => test.matches(p),
            Condition::IpOption(kind) => p.src.is_ipv4() && crate::decoder_events::option_present(p.options, *kind),
            Condition::VlanCount(cmp) => cmp.matches(p.context.vlan().len() as u64),
            Condition::Vlan(test) => crate::uint::detect_uint_match_at_index(
                p.context.vlan(), test, |id| Some(*id), true) != 0,
            Condition::Type(t) => p.proto.is_icmp() && t.matches(p.header[0].into()),
            Condition::Code(t) => p.proto.is_icmp() && t.matches(p.header[1].into()),
            Condition::Id(id) => p.identifier().is_some_and(|n| crate::uint::detect_match_uint(id, n)),
            Condition::Sequence(seq) => p.sequence().is_some_and(|n| crate::uint::detect_match_uint(seq, n)),
            Condition::Content(content) => match content.buffer {
                Buffer::Telnet(_) | Buffer::Websocket(_) | Buffer::Ike(_) | Buffer::Krb(_) | Buffer::Quic(_) | Buffer::PgsqlQuery => false,
                Buffer::Address(src) => match if src { p.src } else { p.dst } {
                    std::net::IpAddr::V4(ip) => content.matches(&ip.octets()),
                    std::net::IpAddr::V6(ip) => content.matches(&ip.octets()),
                },
                Buffer::EnipFrame(_) | Buffer::EnipName(_) | Buffer::Ldap(_) | Buffer::RfbName | Buffer::RfbFrame | Buffer::FileMagic | Buffer::Smb(_) | Buffer::DceStub | Buffer::DceFrame(_) | Buffer::Nfs | Buffer::NfsName | Buffer::Dnp3 | Buffer::Template | Buffer::Imap(_) | Buffer::Datagram(_) | Buffer::Ftp(_) | Buffer::Mqtt(_) | Buffer::Sip(_) | Buffer::Email(_) | Buffer::Ssh(_) | Buffer::Tls(_) | Buffer::Http(_) => false,
                Buffer::SctpData => p.sctp.as_ref().is_some_and(|chunks|
                    chunks.bodies(p.header).any(|data| content.matches_with_bytes(data, slots))),
                Buffer::Header(Some(protocol)) => p.proto == protocol && !p.header.is_empty() &&
                    content.matches_with_bytes(p.transport_header(), slots),
                Buffer::Header(None) => context.is_some_and(|ctx| ctx.wire.link == 1 &&
                    ctx.wire.frame.get(..14).is_some_and(|data| content.matches_with_bytes(data, slots))),
                Buffer::IpHeader(v6) => p.src.is_ipv6() == v6 && content.matches_with_bytes(p.ip_header, slots),
                Buffer::Payload => content.matches_with_bytes(p.payload, slots),
                Buffer::Dns(field) => dns.is_some_and(|msg| content.matches_dns(field, msg)),
            },
        })
    }
}

pub fn reuse_datasets<'a, 'b>(old: impl IntoIterator<Item = &'a Rule>,
                              new: impl IntoIterator<Item = &'b mut Rule>) {
    let previous: BTreeMap<_, _> = old.into_iter().flat_map(|r| r.conditions.iter().filter_map(move |c| match c {
        Condition::Dataset(_, test) => Some(((r.tenant, test.name()), test)),
        _ => None,
    })).collect();
    for rule in new {
        for condition in &mut rule.conditions {
            if let Condition::Dataset(_, test) = condition {
                if let Some(old) = previous.get(&(rule.tenant, test.name())) { test.reuse(old); }
                else { test.rebind(); }
            }
        }
    }
}

pub fn save_datasets<'a>(rules: impl IntoIterator<Item = &'a Rule>, no_random: bool) -> Result<()> {
    save_loaded_datasets(rules, &[], no_random)
}

pub(crate) fn save_loaded_datasets<'a>(rules: impl IntoIterator<Item = &'a Rule>, reports: &[Report],
                                      no_random: bool) -> Result<()> {
    let mut written = std::collections::BTreeSet::new();
    for report in reports { report.datasets.save(&mut written, no_random)?; }
    for rule in rules {
        for condition in &rule.conditions {
            if let Condition::Dataset(_, test) = condition { test.save(&mut written, no_random)?; }
        }
    }
    Ok(())
}

pub fn order(rules: &mut [Rule], config: &BTreeMap<String, String>) -> Result<()> {
    let defaults = ["pass", "drop", "reject", "alert"];
    let mut order = defaults;
    let configured = config.keys().filter(|k| k.starts_with("action-order.")).count();
    if configured != 0 || config.contains_key("action-order") {
        ensure!(configured == order.len(), "action-order must specify all four actions");
        for (i, value) in order.iter_mut().enumerate() {
            *value = config.get(&format!("action-order.{i}")).context("invalid action-order")?;
        }
        ensure!(defaults.iter().all(|v| order.contains(v)), "invalid action-order");
    }
    rules.sort_by_key(|rule| (order.iter().position(|a| *a == if rule.reject.is_some() {
        "reject"
    } else { rule.action.name() }), rule.vars.order(),
        rule.variable_order(),
        crate::hostbits::Operation::order(&rule.hosts), rule.priority, rule.sid));
    for (rank, rule) in rules.iter_mut().enumerate() { rule.rank = rank; }
    groups::share_lists(rules);
    Ok(())
}

#[derive(Default, Clone, Copy)]
pub(crate) struct FileHashes {
    pub md5: bool,
    pub sha1: bool,
    pub sha256: bool,
}

impl FileHashes {
    pub fn for_rules<'a>(rules: impl Iterator<Item = &'a Rule>) -> Self {
        let mut enabled = Self::default();
        for condition in rules.flat_map(|rule| &rule.conditions) {
            if let Condition::FileHash(test) = condition {
                match test {
                    FileHash::Md5(_) => enabled.md5 = true,
                    FileHash::Sha1(_) => enabled.sha1 = true,
                    FileHash::Sha256(_) => enabled.sha256 = true,
                }
            }
        }
        enabled
    }

    pub fn any(self) -> bool { self.md5 || self.sha1 || self.sha256 }
}

struct HashList<const N: usize> {
    hashes: std::collections::BTreeSet<[u8; N]>,
    negated: bool,
}

impl<const N: usize> HashList<N> {
    fn matches(&self, digest: &[u8; N]) -> bool {
        self.hashes.contains(digest) != self.negated
    }
}

enum FileHash {
    Md5(HashList<16>),
    Sha1(HashList<20>),
    Sha256(HashList<32>),
}

impl FileHash {
    fn parse(dir: &Path, key: &str, value: &str) -> Result<Self> {
        let path = dir.join(value.strip_prefix('!').unwrap_or(value));
        let negated = value.starts_with('!');
        Ok(match key {
            "filemd5" => Self::Md5(hash_list(&path, negated)?),
            "filesha1" => Self::Sha1(hash_list(&path, negated)?),
            _ => Self::Sha256(hash_list(&path, negated)?),
        })
    }

    fn matches(&self, bytes: &[u8]) -> bool {
        use md5::Digest as _;
        use sha2::Digest;
        match self {
            Self::Md5(list) => list.matches(&md5::Md5::digest(bytes).into()),
            Self::Sha1(list) => list.matches(&sha1::Sha1::digest(bytes).into()),
            Self::Sha256(list) => list.matches(&sha2::Sha256::digest(bytes).into()),
        }
    }
}

fn hash_list<const N: usize>(path: &Path, negated: bool) -> Result<HashList<N>> {
    let input = std::fs::read_to_string(path).with_context(|| path.display().to_string())?;
    parse_hash_list(&input, negated)
}

fn parse_hash_list<const N: usize>(input: &str, negated: bool) -> Result<HashList<N>> {
    let mut hashes = std::collections::BTreeSet::new();
    for line in input.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let mut digest = [0; N];
        hex::decode_to_slice(line.split_whitespace().next().unwrap(), &mut digest)?;
        hashes.insert(digest);
    }
    ensure!(!hashes.is_empty(), "empty digest list");
    Ok(HashList { hashes, negated })
}

pub(crate) use crate::logging::write as log_load;

#[derive(Debug)]
struct RetiredEvent(String);

impl std::fmt::Display for RetiredEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(&self.0) }
}

impl std::error::Error for RetiredEvent {}

// An omitted build feature is a setup error. Configuration can
// instead disable an available keyword, which has different load counts.
fn check_fingerprint(feature: crate::config::TlsFeature, vars: &BTreeMap<String, String>) -> Result<()> {
    ensure!(feature.built, "no {} support built in", feature.name.to_ascii_uppercase());
    ensure!(feature.allowed(vars), DisabledFingerprint(feature.name));
    Ok(())
}

#[derive(Debug)]
struct DisabledFingerprint(&'static str);

impl std::fmt::Display for DisabledFingerprint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} support is not enabled", self.0)
    }
}

impl std::error::Error for DisabledFingerprint {}

/// Retain load-time counts even if sorting or revision selection removes
/// signatures. Only a bounded sample of diagnostics is sent to the socket.
#[derive(Clone, Debug, Default)]
pub struct Report {
    pub(crate) loaded_at: Option<chrono::DateTime<chrono::Utc>>,
    pub(crate) stub: bool,
    // Hold the complete registry for the life of the loaded generation,
    // including configured sets with no current signature or Lua user.
    pub(crate) datasets: dataset::ScriptSets,
    pub(crate) loader_id: usize,
    pub id: u32,
    pub loaded: usize,
    pub skipped: usize,
    pub failed: usize,
    pub errors: Vec<serde_json::Value>,
}

// Statistics compare load results, independent of live dataset mutations.
impl PartialEq for Report {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id && self.loaded == other.loaded && self.skipped == other.skipped &&
            self.failed == other.failed && self.errors == other.errors
    }
}

impl Report {
    // The reference walks from the current default engine to older
    // engines. New tenants are linked ahead of that entry until the
    // next successful default rule reload.
    pub(crate) fn visible(reports: &[Self]) -> &[Self] {
        &reports[reports.iter().position(|r| r.id == 0).unwrap_or(0)..]
    }

    pub fn counters(&self) -> serde_json::Value {
        serde_json::json!({"id": self.id, "rules_loaded": self.loaded,
            "rules_failed": self.failed, "rules_skipped": self.skipped})
    }
}

pub const ERROR_LIMIT: usize = 21;

// Only a strictly newer revision can supersede a loaded signature.
// Keep accepted revisions in file order for load counts and stable sorting.
// A replacement takes its new position, even across rule files.
#[derive(Default)]
struct Signatures {
    accepted: Vec<Rule>,
    latest: BTreeMap<(u32, u32), u32>,
}

#[derive(Debug, PartialEq, Eq)]
enum Revision { New, Replaced, Duplicate }

impl Signatures {
    fn append(&mut self, rule: Rule) -> Revision {
        use std::collections::btree_map::Entry;
        let status = match self.latest.entry((rule.gid, rule.sid)) {
            Entry::Vacant(entry) => {
                entry.insert(rule.rev);
                Revision::New
            }
            Entry::Occupied(mut entry) if rule.rev > *entry.get() => {
                entry.insert(rule.rev);
                Revision::Replaced
            }
            Entry::Occupied(_) => return Revision::Duplicate,
        };
        self.accepted.push(rule);
        status
    }

    fn finish(mut self) -> Vec<Rule> {
        if self.latest.len() != self.accepted.len() {
            self.accepted.retain(|rule| self.latest[&(rule.gid, rule.sid)] == rule.rev);
        }
        // The reference prepends each signature. Stable sorting keeps
        // that order for ties, including equal SIDs in distinct GIDs.
        self.accepted.reverse();
        self.accepted
    }
}

// Resolve each ordinary rule pattern at load time, including a reload.
// Firewall files are direct paths. A wildcard like "**" has
// no special recursive meaning to the reference glob(3) implementation.
fn expand_rules(path: &Path) -> Result<Vec<std::path::PathBuf>> {
    if cfg!(windows) { return Ok(vec![path.to_owned()]) }
    let Some(pattern) = path.to_str() else {
        return Ok(path.exists().then(|| path.to_owned()).into_iter().collect())
    };
    if !pattern.contains(['*', '?', '[']) {
        return Ok(path.exists().then(|| path.to_owned()).into_iter().collect())
    }
    let mut normalized = String::with_capacity(pattern.len());
    for c in pattern.chars() {
        if c != '*' || !normalized.ends_with('*') { normalized.push(c); }
    }
    let options = glob::MatchOptions {
        require_literal_leading_dot: true, require_literal_separator: true,
        ..glob::MatchOptions::new()
    };
    match glob::glob_with(&normalized, options) {
        Ok(files) => Ok(files.collect::<std::result::Result<Vec<_>, _>>()?),
        // Unbalanced brackets can be part of a literal filename.
        Err(_) => Ok(path.exists().then(|| path.to_owned()).into_iter().collect()),
    }
}

pub(crate) struct Loader<'a> {
    pub analysis: Option<&'a analysis::Files>,
    pub firewall: bool,
    pub strict: Option<&'a str>,
    pub fatal: bool,
    pub strict_thresholds: bool,
    pub config_test: bool,
    pub keywords: &'a crate::keywords::Extensions,
}

impl Loader<'_> {
    fn tenant_after(&self, id: u32, vars: &BTreeMap<String, String>, active: &[Report],
                    earlier: Option<tenants::Earlier>) -> Result<(Vec<Rule>, Report)> {
        let mut paths = crate::config::rule_paths(vars, None, None)?;
        paths.tenant = Some(id);
        let (mut rules, mut report) = load_after(&paths, vars, self, active, earlier)?;
        if paths.supplied() {
            crate::threshold::load(&mut rules, vars, self.strict_thresholds, Some(id))?;
            report_groups(&rules, vars, Some(id))?;
        }
        order(&mut rules, vars)?;
        for rule in &mut rules { rule.tenant = Some(id); }
        report.id = id;
        report.loaded_at = Some(chrono::Utc::now());
        Ok((rules, report))
    }
}

pub(crate) fn load(paths: &crate::config::RulePaths, vars: &BTreeMap<String, String>,
                   loader: &Loader<'_>, active: &[Report]) -> Result<(Vec<Rule>, Report)> {
    load_after(paths, vars, loader, active, None)
}

fn load_after(paths: &crate::config::RulePaths, vars: &BTreeMap<String, String>,
              loader: &Loader<'_>, active: &[Report], earlier: Option<tenants::Earlier>) -> Result<(Vec<Rule>, Report)> {
    let Loader { analysis, firewall, strict, fatal, keywords, .. } = *loader;
    let mut rules = Signatures::default();
    let mut failures = Vec::new();
    let mut skipped = 0;
    let mut catalog = Catalog::load_checked(vars, strict, fatal, loader.config_test)?;
    if let Some(files) = analysis { catalog.names = files.names.clone(); }
    catalog.sets.earlier = earlier;
    catalog.sets.share(active, paths.tenant.unwrap_or(0))?;
    catalog.keywords.clone_from(keywords);
    if let Some(files) = analysis.filter(|_| paths.tenant.is_none()) { files.announce(vars)?; }
    let mut processed = 0;
    let tenant = paths.tenant.map_or(String::new(), |id| format!("tenant id {id}: "));
    for (pattern, configured) in &paths.files {
        let mut before = rules.accepted.len();
        let files = expand_rules(pattern)?;
        if files.is_empty() {
            let warning = format!("Warning: detect: No rule files match the pattern {}", pattern.display());
            log_load(vars, &warning)?;
            if fatal { bail!("{warning}") }
            processed += 1;
        }
        for path in files {
            if path == Path::new("/dev/null") { continue }
            processed += 1;
            // The file reader resets its local count on every match.
            // The final match controls the per-pattern empty warning.
            before = rules.accepted.len();
            log_load(vars, &format!("Config: detect: {tenant}Loading rule file: {}", path.display()))?;
            // On Unix glob(3) also selects directories, which yield no
            // lines to the reference rule reader.
            if cfg!(unix) && path.is_dir() { continue }
            read_file(&path, vars, analysis, firewall, fatal, &mut rules, &mut failures, &mut skipped, &mut catalog)?;
        }
        if before == rules.accepted.len() && failures.is_empty() {
            let name = configured.map_or_else(|| pattern.display().to_string(), |name| format!("{name}."));
            log_load(vars, &format!("Config: detect: No rules loaded from {name}"))?;
        }
    }
    if !catalog.warnings.is_empty() { log_load(vars, &catalog.warnings.join("\n"))?; }
    let summary = format!("{} rule files processed. {} rules successfully loaded, {} rules failed, {skipped} rules skipped",
        processed, rules.accepted.len(), failures.len() + catalog.rejected);
    let message = if processed == 0 {
        "Info: detect: No signatures supplied.".to_string()
    } else if rules.accepted.is_empty() {
        format!("Warning: detect: {processed} rule files specified, but no rules were loaded!")
    } else {
        match paths.tenant {
            Some(id) => format!("Info: detect: tenant id {id}:  {summary}"),
            None => format!("Info: detect: {summary}"),
        }
    };
    if !failures.is_empty() {
        let messages = failures.join("\n");
        log_load(vars, &format!("{messages}\n{message}\nError: suricata: Loading signatures failed."))?;
        return Err(crate::Reported(format!("{messages}\n{summary}")).into());
    }
    if let Err(error) = log_load(vars, &message) {
        eprintln!("Warning: detect: cannot write rule summary: {error:#}");
    }
    let report = Report { id: 0, loaded: rules.accepted.len(), skipped, failed: catalog.rejected,
        errors: catalog.errors, datasets: catalog.sets.sets, ..Default::default() };
    Ok((rules.finish(), report))
}

#[allow(clippy::too_many_arguments)]
fn read_file(path: &Path, vars: &BTreeMap<String, String>, analysis: Option<&analysis::Files>, firewall: bool, fatal: bool, rules: &mut Signatures,
             failures: &mut Vec<String>, skipped: &mut usize, catalog: &mut Catalog) -> Result<()> {
    let input = std::fs::read_to_string(path).with_context(|| path.display().to_string())?;
    let mut pending = String::new();
    let mut start = 0;
    let raw = analysis.is_some() || vars.iter().any(|(k, v)| k.ends_with(".alert.metadata.rule.raw") &&
        crate::config::boolean(v) == Some(true));
    for (i, original) in input.lines().enumerate() {
        let line = if raw && !pending.is_empty() { original.trim_end() } else { original.trim() };
        if line.is_empty() || line.trim_start().starts_with('#') { continue }
        if pending.is_empty() { start = i + 1; }
        if let Some(part) = line.strip_suffix('\\') {
            pending.push_str(part);
            continue;
        }
        pending.push_str(line);
        if pending.ends_with(';') && pending.contains('(') {
            let message = format!("Warning: detect-parse: Rule missing closing parenthesis at {}:{}", path.display(), i + 1);
            log_load(vars, &message)?;
            eprintln!("{message}");
            pending.push(')');
        }
        // Requirements can guard syntax that this engine cannot compile.
        let options = pending.split_once('(').and_then(|(_, opts)| opts.strip_suffix(')'));
        let mut header = pending.split_ascii_whitespace();
        let action = header.next();
        let hook = header.next().and_then(|word| word.rsplit_once(':')).map(|(_, h)| h);
        let invalid = if let Some(state) = hook.filter(|h| h.starts_with('<')) {
            Some(format!("hook '{state}': the lower bound form '<' is only allowed for firewall rules"))
        } else if firewall && action == Some("config") {
            Some("action 'config' is not supported in threat detection rules with firewall mode".to_string())
        } else if firewall {
            options.and_then(|opts| rule_options(opts).find_map(|opt| {
                let key = opt.split(':').next()?.trim();
                match key {
                    "replace" => Some("keyword 'replace' is not supported in firewall mode".to_string()),
                    "bypass" | "config" => Some(format!("keyword '{key}' is not supported in threat detection rules with firewall mode")),
                    _ => None,
                }
            }))
        } else { None };
        // Always reject the entire signature. The startup policy controls
        // whether to abort the load or count and report the bad rule.
        let rejected = || -> Result<()> {
            if let Some(files) = analysis { files.rejected(&pending, path, start)?; }
            Ok(())
        };
        let mut reject = |catalog: &mut Catalog, diagnostic: String, error: Option<String>| -> Result<()> {
            rejected()?;
            if fatal {
                failures.push(diagnostic);
            } else {
                log_load(vars, &diagnostic)?;
                eprintln!("{diagnostic}");
                catalog.rejected += 1;
                if catalog.errors.len() < ERROR_LIMIT {
                    let mut entry = serde_json::json!({"rule": pending, "filename": path, "line": i + 1});
                    if let Some(text) = error { entry["error"] = text.into(); }
                    catalog.errors.push(entry);
                }
            }
            Ok(())
        };
        if let Some(message) = invalid {
            reject(catalog, format!("Error: detect: {}:{}: {message}", path.display(), i + 1), Some(message))?;
            pending.clear();
            continue;
        }
        let unmet = options.is_some_and(|opts| rule_options(opts).any(|opt| {
            opt.split_once(':').is_some_and(|(name, value)| name.trim() == "requires" &&
                matches!(requires::available(value.trim(), vars, &catalog.keywords), Ok(false)))
        }));
        if unmet {
            rejected()?;
            *skipped += 1;
            eprintln!("Skipping rule with unmet requirements at {}:{}", path.display(), i + 1);
            pending.clear();
            continue;
        }
        match Rule::compile_at(&pending, vars, path.parent().unwrap_or(Path::new(".")), analysis.is_some(), catalog) {
            Ok(mut rule) => {
                if firewall || raw { rule.source = Some(pending.clone()); }
                let status = rules.append(rule);
                if let (Some(files), Revision::New | Revision::Replaced) = (analysis, &status) {
                    files.accepted(rules.accepted.last().unwrap(), vars)?;
                }
                match status {
                    Revision::New => (),
                    Revision::Replaced => {
                        let warning = format!("Warning: detect-parse: Signature with newer revision, so the older sig replaced by this new signature \"{pending}\"");
                        log_load(vars, &warning)?;
                        eprintln!("{warning}");
                    }
                    Revision::Duplicate => {
                        let diagnostic = format!("Error: detect-parse: Duplicate signature \"{pending}\"\nError: detect: error parsing signature \"{pending}\" from file {} at line {}", path.display(), i + 1);
                        reject(catalog, diagnostic, None)?;
                    }
                }
            }
            Err(error) if error.is::<RetiredEvent>() => {
                rejected()?;
                log_load(vars, &format!("Warning: detect-app-layer-event: {error}"))?;
            }
            Err(error) if !fatal && error.downcast_ref::<DisabledFingerprint>().is_some_and(|e| e.0 == "ja3") => {
                rejected()?;
                eprintln!("Error: detect: {}:{}: {error}", path.display(), i + 1);
                *skipped += 1;
            }
            Err(error) => {
                let message = signature_diagnostic(path, i + 1, &pending, &error);
                reject(catalog, message, Some(error.to_string()))?;
            }
        }
        pending.clear();
    }
    ensure!(pending.is_empty(), "unfinished rule in {}", path.display());
    Ok(())
}

pub(crate) fn flowbits_error(error: &anyhow::Error) -> bool {
    let text = error.to_string();
    text.starts_with("invalid flowbit command combination") || text.starts_with("ERROR: flowbits action")
}

fn signature_diagnostic(path: &Path, line: usize, pending: &str, error: &anyhow::Error) -> String {
    if error.is::<sequence::SizeError>() || error.is::<content::Invalid>() ||
            error.is::<crate::config::protocols::DisabledProtocol>() {
        let module = if let Some(size) = error.downcast_ref::<sequence::SizeError>() { size.module }
            else if let Some(content) = error.downcast_ref::<content::Invalid>() { content.module }
            else { "detect-parse" };
        let level = if matches!(module, "detect-http-host" | "detect-tls-cert-serial" |
                "detect-tls-cert-fingerprint") { "Warning" } else { "Error" };
        return format!("{level}: {module}: {error}\nError: detect: error parsing signature \"{pending}\" from file {} at line {}", path.display(), line);
    }
    match error.to_string().as_str() {
        "sid value 0 is invalid" =>
            format!("Error: detect-sid: {error}\nError: detect: error parsing signature \"{pending}\" from file {} at line {}", path.display(), line),
        _ if flowbits_error(error) =>
            format!("Error: detect-flowbits: {error}\nError: detect: error parsing signature \"{pending}\" from file {} at line {}", path.display(), line),
        text if text.contains(": too many flowbits (max ") ||
                text.starts_with("invalid formatting or malformed option") =>
            format!("Error: detect-parse: {error}\nError: detect: error parsing signature \"{pending}\" from file {} at line {}", path.display(), line),
        _ if pending.contains("luaxform:") || pending.contains("lua:") => {
            let module = if pending.contains("luaxform:") { "detect-transform-luaxform" } else { "detect-lua" };
            format!("Error: {module}: {error:#}\nError: detect: error parsing signature \"{pending}\" from file {} at line {}", path.display(), line)
        }
        _ if pending.contains("ip_proto:") =>
            format!("Error: detect-ipproto: {error}\nError: detect: error parsing signature at {}:{}", path.display(), line),
        text if text.starts_with("bad base64 encoding ") =>
            format!("Error: debug: {error}"),
        _ if pending.contains("dataset:") || pending.contains("datarep:") => {
            let module = if pending.contains("dataset:") { "detect-dataset" } else { "detect-datarep" };
            format!("Error: {module}: {error:#}\nError: detect: error parsing signature \"{pending}\" from file {} at line {}", path.display(), line)
        }
        _ if error.is::<pcre::Conflict>() => {
            format!("Error: detect-pcre: {error}\nError: detect: error parsing signature at {}:{}", path.display(), line)
        }
        _ => format!("Error: detect: error parsing signature at {}:{}: {error:#}", path.display(), line),
    }
}

#[cfg(test)]
mod messages;

#[cfg(test)]
mod packet_fields;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_only_rules_follow_tracked_directions() {
        let ip = Rule::parse("alert ip any any -> any any (sid:1;)").unwrap();
        let explicit = Rule::parse("alert ip any any -> any any (flow:to_server; sid:2;)").unwrap();
        for proto in [Protocol::Icmp, Protocol::Icmp6, Protocol::Sctp, Protocol::Esp,
                Protocol::Tcp, Protocol::Udp, Protocol::IpTunnel(4)] {
            assert!(ip.once_per_direction(proto), "{proto:?}");
            assert!(!explicit.once_per_direction(proto), "{proto:?}");
        }
        for proto in [Protocol::Gre, Protocol::Igmp, Protocol::Fragment(6), Protocol::Other(99)] {
            assert!(!ip.once_per_direction(proto), "{proto:?}");
        }
    }

    #[test]
    fn transaction_stream_constraints_keep_the_application_inspector() {
        for (proto, field) in [("dns", "dns.query"), ("http", "http.uri"), ("sip", "sip.method")] {
            let parse = |prefix: &str| Rule::parse(&format!(
                "alert {proto} any any -> any any ({prefix} {field}; bsize:>0; sid:1;)"));
            for prefix in ["flow:only_stream;", "flow:established;", "stream_size:client,>,0;"] {
                let rule = parse(prefix).unwrap();
                assert!(rule.inspects_app_buffer());
                assert!(!rule.stream_only());
            }
            for prefix in ["flow:no_stream;", "dsize:>0;", "ttl:>0;"] {
                assert!(parse(prefix).is_err(), "{proto} {prefix}");
            }
        }
        let packet = Rule::parse("alert http any any -> any any (ttl:>0; sid:1;)").unwrap();
        assert!(!packet.inspects_app_buffer());
        let stream = Rule::parse(r#"alert tcp any any -> any any (flow:only_stream; stream_size:client,>,0; content:"a"; sid:1;)"#).unwrap();
        assert!(stream.stream_only());
    }

    #[test]
    fn stream_size_retains_stream_overlap_and_packet_fallback() {
        let parse = |mode: &str| Rule::parse(&format!(
            r#"alert tcp any any -> any any (flow:to_server{mode}; stream_size:client,>,0; content:"hello world"; sid:1;)"#
        )).unwrap();
        let both = parse("");
        let stream = parse(",only_stream");
        let packet = parse(",no_stream");
        for passive in [true, false] {
            assert!(both.inspection_width(passive).is_some());
            assert_eq!(both.inspection_width(passive), stream.inspection_width(passive));
            assert!(packet.inspection_width(passive).is_none());
        }
        assert!(both.also_inspects_packet());
        assert!(!both.packet_bound());
        assert!(!stream.also_inspects_packet());
    }

    #[test]
    fn signature_id_breaks_ties_after_priority() {
        let mut rules = [(10, 1), (6, 2), (1, 1)].map(|(sid, priority)| {
            Rule::parse(&format!(r#"alert smb any any -> any any (flow:to_server; frame:smb2.pdu; content:"|FE|SMB"; startswith; sid:{sid}; priority:{priority};)"#)).unwrap()
        });
        order(&mut rules, &BTreeMap::new()).unwrap();
        assert_eq!(rules.map(|r| r.sid), [1, 10, 6]);
    }

    fn dnp3_rule(text: &str) -> Rule {
        let vars = BTreeMap::from([("app-layer.protocols.dnp3.enabled".into(), "yes".into())]);
        Rule::compile(text, &vars).unwrap()
    }

    #[test]
    fn detect_dnp3_func_test01() {
        let rule = dnp3_rule(r#"alert dnp3 any any -> any any (msg:"SURICATA DNP3 Write request"; dnp3_func:2; sid:5000009; rev:1;)"#);
        let [Condition::Dnp3(crate::dnp3::Field::Function(code))] = rule.conditions.as_slice() else { panic!() };
        assert_eq!(code.arg1, 2);
    }

    #[test]
    fn detect_dnp3_obj_setup_test() {
        let rule = dnp3_rule(r#"alert dnp3 any any -> any any (msg:"SURICATA DNP3 Object Test"; dnp3_obj:99,99; sid:1; rev:1;)"#);
        assert!(matches!(rule.conditions.as_slice(), [Condition::Dnp3(crate::dnp3::Field::Object(99, 99))]));
    }

    #[test]
    fn detect_dnp3_obj_parse_test() {
        use crate::dnp3::Field;
        let parse = |value| Field::parse("dnp3_obj", value);
        assert!(matches!(parse("0,0"), Ok(Field::Object(0, 0))));
        assert!(matches!(parse("255,255"), Ok(Field::Object(255, 255))));
        assert!(matches!(parse("026,0x01"), Ok(Field::Object(22, 1))));
        for value in ["-1,-1", "256,256", "a,1", "1,a", "22 ,1", "08,09", "1,2,3", "0x+1,1"] {
            assert!(parse(value).is_err(), "{value}");
        }
    }

    #[test]
    fn counter_widths_and_comparison_modes() {
        assert!(flow_count("flow.pkts", "toserver,4294967296").is_err());
        assert!(flow_count("flow.pkts_toclient", "4294967296").is_err());
        assert!(flow_count("flow.bytes", "either,4294967296").is_ok());
        assert!(flow_count("flow.bytes_toserver", "4GiB").is_ok());
        let Condition::FlowCount { dir, count, bytes } = flow_count("flow.pkts", "both, &0x40!=0").unwrap()
            else { panic!("expected a flow packet counter") };
        assert!(!bytes);
        assert!(dir.matches([64, 65].map(|n| count.matches(n))));
        assert!(!dir.matches([64, 32].map(|n| count.matches(n))));
        assert!(Comparison::parse_bound("3-4", 255).is_err());
        assert!(Comparison::parse_bound("64KiB", 65535).is_err());
        assert!(Comparison::parse_bound("64KiB", u64::MAX).unwrap().matches(65536));
        assert!(Rule::parse("alert http any any -> any any (urilen:&0x3=1,raw; sid:1;)").is_ok());
        assert!(Rule::parse("alert http any any -> any any (http.host; bsize:>4GiB; sid:2;)").is_ok());
    }

    #[test]
    fn protocol_packet_action_scope() {
        for app in ["tls", "http", "http2", "ftp", "smtp", "dns", "ssh", "nfs", "dhcp", "sip"] {
            for (action, options, flow) in [("pass", "", true), ("pass", "flow:established;", false),
                    ("drop", "flow:to_server,established;", false), ("drop", "flow:to_client;", true),
                    ("drop:packet", "", false), ("pass:flow", "flow:established;", true)] {
                let line = format!("{action} {app} any any -> any any ({options} sid:1;)");
                let rule = Rule::parse(&line).unwrap();
                assert!(rule.protocol_only() || rule.tls_packet() || rule.packet_protocol().is_some(), "{line}");
                assert_eq!(rule.protocol_timeout(), !options.contains("established"), "{line}");
                assert_eq!(rule.packet_flow_action(false), flow, "{line}");
                assert_eq!(rule.packet_flow_action(true), flow, "{line}");
            }
        }
    }

    #[test]
    fn protocol_on_synthetic_packets() {
        for (options, eligible) in [("", true), ("flow:to_client;", true),
                ("flow:to_server,established;", false), ("dsize:0;", false),
                ("flow:no_stream;", false), ("flow:stateless;", false)] {
            for proto in ["http", "tls"] {
                let rule = Rule::parse(&format!("alert {proto} any any -> any any ({options} sid:1;)")).unwrap();
                assert_eq!(rule.protocol_timeout(), eligible, "{proto} {options}");
            }
        }
    }

    #[test]
    fn tcp_mss_options() {
        assert_eq!(tcp_option(&[1, 2, 4, 5, 180], 2, 4), Some(&[5, 180][..]));
        for options in [&[0, 2, 4, 5, 180][..], &[2, 4, 5], &[2, 1], &[3, 3, 7]] {
            assert_eq!(tcp_option(options, 2, 4), None);
        }
    }

    #[test]
    fn tcp_window_scale_options() {
        assert_eq!(window_scale(&[2, 4, 5, 180, 1, 3, 3, 7]), Some(7));
        assert_eq!(window_scale(&[3, 3, 255]), Some(14));
        for options in [&[3, 3][..], &[0, 3, 3, 7], &[2, 0, 3, 3, 8], &[2, 8, 3, 3, 9]] {
            assert_eq!(window_scale(options), None);
        }
    }

    #[test]
    fn content_modifiers_follow_the_last_literal() {
        let parse = |opts| Rule::parse(&format!("alert tcp any any -> any any ({opts} sid:1;)"));
        let rule = parse(r#"Msg:"a\w\/b"; Content:"AbC"; rawbytes; dsize:3; startswith; target:src_ip; target:src_ip;"#).unwrap();
        assert_eq!(rule.message, "aw/b");
        let Condition::Content(c) = &rule.conditions[0] else { panic!() };
        assert!(c.rawbytes && c.start);
        assert_eq!(c.bytes, b"AbC");
        assert!(parse("target:src_ip; target:dest_ip;").is_err());
        assert!(parse("rawbytes;").is_err());
        assert!(parse(r#"content:"x"; rawbytes; rawbytes;"#).is_err());
        assert!(parse(r#"http.uri; content:"x"; rawbytes;"#).is_err());
    }

    #[test]
    fn tcp_flags_required_subset() {
        let parse = |flags| Rule::parse(&format!("alert tcp any any -> any any (flags:{flags}; sid:1;)"));
        let accepts = |flags, value| {
            let rule = parse(flags).unwrap();
            let Condition::Flags(test) = &rule.conditions[0] else { panic!() };
            crate::uint::detect_match_uint(test, value)
        };
        for flags in ["F+", "+F"] {
            assert!(accepts(flags, 17));
            assert!(!accepts(flags, 16));
        }
        assert!(accepts("FA", 17));
        assert!(!accepts("FA", 1));
        assert!(accepts("S,12", 0xc2));
        assert!(accepts("S,CE", 0x42));
        assert!(!accepts("S,12", 0x12));
        assert!(accepts("!SA", 0x02));
        assert!(!accepts("!SA", 0x12));
        assert!(accepts("*SA", 0x10));
        assert!(accepts("0", 0));
        assert!(accepts(">10", 11));
        assert!(parse("+").is_err());
    }

    #[test]
    fn paired_http_requires_both_directions() {
        let parse = |options: &str| Rule::parse(&format!("alert http any any => any any ({options} sid:1;)"));
        let request = r#"http.uri; content:"/";"#;
        let both = format!(r#"{request} http.stat_code; content:"200";"#);
        assert!(parse(&both).is_ok());
        assert!(parse(request).is_err());
        assert!(parse(&format!("{both} flow:to_server;")).is_err());
        assert!(parse(&format!(r#"{both} http.connection; content:"close";"#)).is_err());
    }

    #[test]
    fn paired_fields_require_a_request_and_response_in_one_transaction() {
        for (proto, request, response) in [
            ("ftp", r#"ftp.command; content:"NOOP";"#, "ftp.reply_received:yes;"),
            ("imap", r#"imap.request; content:"NOOP";"#, r#"imap.response; content:"OK";"#),
            ("ldap", "ldap.request.operation:0;", "ldap.responses.count:1;"),
        ] {
            let parse = |arrow: &str, options: &str| Rule::parse(&format!(
                "alert {proto} any any {arrow} any any ({options} sid:1;)"));
            let pair = format!("{request} {response}");
            assert!(parse("=>", &pair).is_ok());
            assert!(parse("=>", &format!("{response} {request} flow:established;")).is_ok());
            assert!(parse("=>", request).is_err());
            assert!(parse("=>", response).is_err());
            assert!(parse("=>", &format!("{pair} flow:to_client;")).is_err());
            assert!(parse("->", &pair).is_err());
        }
    }

    #[test]
    fn http2_substate_validation_is_shared_by_request_hooks() {
        let valid = r#"alert http2:stream:request_headers any any -> any any (http.uri; content:"x"; sid:1;)"#;
        assert!(Rule::parse(valid).is_ok());
        assert!(Rule::parse(&valid.replace("stream:request_headers", "global:request_started")).is_err());
        let disabled = BTreeMap::from([("app-layer.protocols.doh2.enabled".into(), "no".into())]);
        assert!(Rule::compile(&valid.replace("http2", "doh2"), &disabled).is_err());
    }

    #[test]
    fn http2_hook_buffers_bind_to_their_progress_and_direction() {
        let accepts = |stage: &str, test: &str| Rule::parse(&format!(
            "alert {stage} any any -> any any ({test}; sid:1;)")).is_ok();
        assert!(accepts("http2:stream:response_headers", "http.stat_code; bsize:3"));
        assert!(!accepts("http2:stream:request_headers", "http.stat_code; bsize:3"));
        assert!(!accepts("http2:stream:response_complete", "http.stat_code; bsize:3"));
        assert!(accepts("http2:global:request_complete", "http2.frametype:settings"));
        assert!(!accepts("http2:global:request_started", "http2.frametype:settings"));
        assert!(accepts("doh2:stream:request_closed", "dns.opcode:0"));
        assert!(!accepts("doh2:stream:request_complete", "dns.opcode:0"));
        assert!(!accepts("doh2:global:request_complete", "dns.opcode:0"));
    }

    #[test]
    fn doh_rules_preserve_mixed_protocol_directions() {
        let parse = |fields: &str| Rule::parse(&format!("alert doh2 any any => any any ({fields} sid:1;)"));
        assert!(parse(r#"dns.query; content:"www"; http.stat_code; content:"200";"#).is_ok());
        assert!(parse(r#"dns.query; content:"www"; http.uri; content:"/dns";"#).is_err());
        assert!(parse(r#"dns.query; content:"www"; mdns.response.rrname; content:"www";"#).is_err());
        assert!(Rule::parse("alert doh2:global:request_headers any any -> any any (sid:2;)").is_err());
    }

    #[test]
    fn local_name_buffers_constrain_protocol() {
        let parse = |proto: &str| Rule::parse(&format!(
            r#"alert {proto} any any -> any any (mdns.answers.rrname; content:"host"; sid:1;)"#));
        assert_eq!(parse("ip").unwrap().header.dns, Some(crate::dns::Kind::Mdns));
        assert!(parse("dns").is_err());
        assert!(parse("llmnr").is_err());
        assert!(parse("http").is_err());
    }

    #[test]
    fn session_phase_list() {
        assert_eq!(session_phases("closing,setup").unwrap(), 5);
        assert!(Rule::parse("alert tcp any any -> any any (tcp.session: closing,setup ; sid:1;)").is_ok());
        for bad in ["", "setup,", "setup, setup", "closing, setup", "setup ,closing", "established,,closing", "closed"] {
            assert!(session_phases(bad).is_err());
        }
    }

    #[test]
    fn reject_unsupported_conditions() {
        for keyword in ["unknown:1", "depth:2", "itype:256", "icmp_seq:65536"] {
            assert!(Rule::parse(&format!("alert icmp any any -> any any ({keyword}; sid:1;)")).is_err());
        }
    }

    #[test]
    fn engine_event_names_use_decoder_or_stream_prefixes() {
        let parse = |key| Rule::parse(&format!("alert tcp any any -> any any ({key}; sid:1;)"));
        assert!(parse("engine-event:stream.est_invalid_ack").is_ok());
        assert!(parse("engine-event:est_invalid_ack").is_err());
        assert!(parse("template:257").is_err());
        assert!(parse("template:>2").is_ok());
        assert!(parse("geoip:src,US").is_err());
        assert!(Rule::parse("alert pkthdr any any -> any any (engine-event:decoder.ipv4.trunc_pkt; sid:1;)").is_err());
        assert!(parse("engine-event:decoder.TCP.opt_wscale_over_max").is_ok());
    }

    #[test]
    fn inline_replace_requires_a_matching_literal_and_equal_lengths() {
        let config = BTreeMap::from([("engine.queue-mode".into(), "yes".into())]);
        let compile = |options| Rule::compile(&format!(
            "alert udp any any -> any any ({options} sid:1;)"), &config);
        for options in [r#"replace:"one";"#, r#"content:"two"; replace:"four";"#,
                        r#"content:!"one"; replace:"two";"#] {
            assert!(compile(options).is_err());
        }
        let rule = compile(r#"content:"one"; replace:"two"; content:"."; distance:0; within:1;"#).unwrap();
        assert!(rule.inspection_width(false).is_none());
        let Condition::Content(first) = &rule.conditions[0] else { panic!() };
        let mut values = ByteValues::default();
        assert!(!first.matches_with_bytes(b"one!", &mut values));
        assert!(values.edits.is_empty());
        assert!(first.matches_with_bytes(b"one!one.", &mut values));
        assert_eq!(values.edits.len(), 1);
        assert_eq!(values.edits[0].0, 4);
        assert_eq!(&*values.edits[0].1, b"two");
    }

    #[test]
    fn packet_variable_bytes_and_scope() {
        let vars = vec![("n".into(), b"abc\x00x".to_vec()), ("n".into(), b"second".to_vec())];
        assert!(!Variable::parse(true, "n,second").unwrap().matches(None, Some(&vars)));
        assert!(Variable::parse(true, "n,\"c|00|\"").unwrap().matches(None, Some(&vars)));
        assert!(Variable::parse(true, "n,bc").unwrap().matches(None, Some(&vars)));
        assert!(!Variable::parse(false, "n,bc").unwrap().matches(None, Some(&vars)));
        assert!(!Variable::parse(true, "n,BC").unwrap().matches(None, Some(&vars)));
        assert!(Variable::parse(false, "n,\"\"").is_err());
        assert!(Variable::parse(false, "n").is_err());
    }

    #[test]
    fn file_digest_lists_use_exact_width_and_optional_negation() {
        let mut list = HashList { hashes: Default::default(), negated: false };
        list.hashes.insert([42; 20]);
        assert!(list.matches(&[42; 20]));
        assert!(!list.matches(&[0; 20]));
        list.negated = true;
        assert!(!list.matches(&[42; 20]));
        assert!(list.matches(&[0; 20]));
        assert!(FileHash::Sha1(list).matches(b"sample"));
    }

    #[test]
    fn truncated_file_can_only_satisfy_a_lower_bound() {
        for (test, matches) in [(">13", true), (">=14", true), ("<15", false),
                ("14", false), ("!15", false), ("13<>15", false)] {
            let size = Comparison::parse(test).unwrap();
            assert!(size.matches_file(14, true), "{test}");
            assert_eq!(size.matches_file(14, false), matches, "{test}");
        }
        assert!(!Comparison::parse(">14").unwrap().matches_file(14, false));
    }

    #[test]
    fn exclusive_range() {
        let range = Comparison::parse("7<>20").unwrap();
        assert!(!range.matches(7));
        assert!(range.matches(8));
        assert!(!range.matches(20));
    }
}

#[cfg(test)]
mod selectors;

#[cfg(test)]
mod headers;
