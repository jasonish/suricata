// Passive inspection of plaintext handshake records. Stop parsing at encryption.
pub(crate) mod frames;
use crate::decode::{word, Packet};
use crate::driver::{Sink, Stats};
use crate::flow::Flow;
use crate::rules::{Action, Rule, Selection};
use crate::handshake::HandshakeParams;
use crate::ja4::{JA4Impl, JA4};
use sha1::{Digest, Sha1};
use std::io;
use anyhow::{bail, ensure, Result as ParseResult};

#[path = "../rust/src/x509/timestamp.rs"]
mod timestamp;

const MAX_SAN: usize = 4096;

#[derive(Clone, Copy)]
pub struct Versions {
    allowed: u8,
    negated: bool,
}

impl Versions {
    pub fn parse(value: &str) -> ParseResult<Self> {
        let value = value.trim();
        let mut allowed = 0;
        let negated = value.starts_with('!');
        for name in value.strip_prefix('!').unwrap_or(value).split(',') {
            let index = match name.trim().to_ascii_lowercase().as_str() {
                "sslv2" => 0, "sslv3" => 1, "tls1.0" => 2,
                "tls1.1" => 3, "tls1.2" => 4, "tls1.3" => 5,
                _ => bail!("invalid SSL version {name}"),
            };
            ensure!(allowed & (1 << index) == 0, "duplicate SSL version");
            allowed |= 1 << index;
        }
        Ok(Self { allowed, negated })
    }

    pub fn matches(self, version: u16) -> bool {
        let index = match version {
            2 => 0,
            0x300..=0x304 => version - 0x300 + 1,
            0x7f00..=0x7f1c => 5,
            _ => return false,
        };
        (self.allowed & (1 << index) != 0) ^ self.negated
    }
}

// The ssl_state keyword sees the latest handshake event on either
// direction. Transaction progress is monotonic and tracked separately.
#[derive(Clone, Copy)]
pub struct HandshakeTest {
    flags: u8,
    negated: u8,
}

impl HandshakeTest {
    pub fn parse(value: &str) -> ParseResult<Self> {
        let mut test = Self { flags: 0, negated: 0 };
        for part in value.split(['|', ',']).map(str::trim) {
            let flag = match part.strip_prefix('!').unwrap_or(part).to_ascii_lowercase().as_str() {
                "client_hello" => 1, "server_hello" => 2, "client_keyx" => 4,
                "server_keyx" => 8, "unknown" => 16,
                _ => bail!("invalid SSL state {part}"),
            };
            test.flags |= flag;
            if part.starts_with('!') { test.negated |= flag; }
        }
        Ok(test)
    }

    pub fn matches(self, state: &State) -> bool {
        ((self.flags & state.current) ^ self.negated) != 0
    }
}
use tls_parser::{TlsExtension, TlsMessage, TlsMessageHandshake as Handshake};
use x509_parser::extensions::GeneralName;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Buffer {
    Certs, Ja4, Ja3(bool, bool), Sni, Alpn, Random, RandomTime, RandomBytes, Subject, Issuer, Serial, Fingerprint, AltName,
}

impl Buffer {
    pub fn parse(key: &str) -> Option<Self> {
        Some(match key {
            "tls.certs" => Self::Certs,
            "ja4.hash" => Self::Ja4,
            "ja3.hash" | "ja3_hash" => Self::Ja3(false, true),
            "ja3.string" | "ja3_string" => Self::Ja3(false, false),
            "ja3s.hash" => Self::Ja3(true, true),
            "ja3s.string" => Self::Ja3(true, false),
            "tls.sni" | "tls_sni" => Self::Sni,
            "tls.alpn" => Self::Alpn,
            "tls.random" => Self::Random,
            "tls.random_time" => Self::RandomTime,
            "tls.random_bytes" => Self::RandomBytes,
            "tls.cert_subject" | "tls_cert_subject" => Self::Subject,
            "tls.cert_issuer" | "tls_cert_issuer" => Self::Issuer,
            "tls.cert_serial" | "tls_cert_serial" => Self::Serial,
            "tls.cert_fingerprint" | "tls_cert_fingerprint" => Self::Fingerprint,
            "tls.subjectaltname" => Self::AltName,
            _ => return None,
        })
    }

    pub fn direction(self) -> Option<bool> {
        match self {
            Self::Ja3(server, _) => Some(server),
            Self::Sni | Self::Ja4 => Some(false),
            Self::AltName => Some(true),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Certs => "tls.certs",
            Self::Ja4 => "ja4.hash",
            Self::Ja3(false, true) => "ja3.hash",
            Self::Ja3(false, false) => "ja3.string",
            Self::Ja3(true, true) => "ja3s.hash",
            Self::Ja3(true, false) => "ja3s.string",
            Self::Sni => "tls.sni",
            Self::Alpn => "tls.alpn",
            Self::Random => "tls.random",
            Self::RandomTime => "tls.random_time",
            Self::RandomBytes => "tls.random_bytes",
            Self::Subject => "tls.cert_subject",
            Self::Issuer => "tls.cert_issuer",
            Self::Serial => "tls.cert_serial",
            Self::Fingerprint => "tls.cert_fingerprint",
            Self::AltName => "tls.subjectaltname",
        }
    }

    pub(crate) fn progress(self) -> usize {
        match self {
            Self::Subject | Self::Issuer | Self::Serial | Self::Fingerprint | Self::AltName | Self::Certs => 2,
            Self::Random => 0,
            _ => 1,
        }
    }

    pub fn matches(self, state: &State, dir: usize, mut test: impl FnMut(&[u8]) -> bool) -> bool {
        let side = &state.sides[dir];
        match self {
            Self::Certs => dir == 1 && state.chain.iter().any(|cert| test(cert)),
            Self::Ja4 => dir == 0 && state.ja4.as_ref().is_some_and(|fp| test(fp.as_ref().as_bytes())),
            Self::Ja3(server, hash) => server == (dir == 1) && side.ja3.as_ref().is_some_and(|fp|
                test(if hash { fp.hash.as_bytes() } else { fp.string.as_bytes() })),
            Self::Sni => dir == 0 && state.sni.as_deref().is_some_and(test),
            Self::Alpn => side.alpns.iter().any(|v| test(v)),
            // Suricata 9 gates each sender's random on the peer's hello.
            // The full buffer is registered at progress zero and initially
            // zero-filled. The slices require hello progress or an EOF
            // delivered to this side.
            Self::Random | Self::RandomTime | Self::RandomBytes
                if side.random_unavailable || state.sides[1 - dir].random.is_none() => false,
            Self::Random => test(side.random.as_deref().unwrap_or(&[0; 32])),
            Self::RandomTime | Self::RandomBytes => {
                if side.random.is_none() && !state.packet_eof[dir] { return false }
                let bytes = side.random.as_deref().unwrap_or(&[0; 32]);
                test(if self == Self::RandomTime { &bytes[..4] } else { &bytes[4..] })
            }
            _ => {
                let cert = if dir == 1 { &state.cert } else { &state.client };
                let Some(cert) = cert else { return false };
                match self {
                    Self::Subject => test(cert.subject.as_bytes()),
                    Self::Issuer => test(cert.issuerdn.as_bytes()),
                    Self::Serial => test(cert.serial.as_bytes()),
                    Self::Fingerprint => test(cert.fingerprint.as_bytes()),
                    Self::AltName => cert.subjectaltname.iter().any(|v| test(v.as_bytes())),
                    _ => false,
                }
            }
        }
    }
}

#[derive(serde::Serialize)]
pub struct Certificate {
    pub(crate) subject: String,
    pub(crate) issuerdn: String,
    pub(crate) serial: String,
    pub(crate) fingerprint: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    subjectaltname: Vec<String>,
    #[serde(skip)]
    too_many_names: bool,
    pub notbefore: String,
    pub notafter: String,
    #[serde(skip)]
    start: i64,
    #[serde(skip)]
    end: i64,
}

pub(crate) enum Validity {
    Expired(bool),
    Period { before: bool, low: i64, high: i64 },
}

fn cert_time(value: &str) -> ParseResult<i64> {
    let value = value.trim();
    ensure!((2..=19).contains(&value.len()), "invalid certificate time");
    if value.len() != 4 && value.bytes().all(|b| b.is_ascii_digit()) {
        // The reference parses numeric epochs with strtol.
        return Ok(value.parse::<u64>()?.min(i64::MAX as u64) as i64);
    }
    let field = |s: &str, min: i64, max: i64| -> ParseResult<i64> {
        ensure!((1..=2).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit()), "invalid certificate time");
        let n = s.parse()?;
        ensure!((min..=max).contains(&n), "invalid certificate time");
        Ok(n)
    };
    let (date, time) = value.split_once(['T', ' ']).map_or((value, None), |(d, t)| (d, Some(t.trim_start())));
    let mut parts = date.split('-');
    let year = parts.next().unwrap();
    ensure!((1..=4).contains(&year.len()) && year.bytes().all(|b| b.is_ascii_digit()), "invalid certificate year");
    let year: i64 = year.parse()?;
    // SCStringPatternToTime defaults tm_mon to 1 for a bare year.
    // tm_mon is zero based, so this is February rather than January.
    let month = parts.next().map(|s| field(s, 1, 12)).transpose()?.unwrap_or(2);
    let day = parts.next().map(|s| field(s, 1, 31)).transpose()?;
    ensure!(parts.next().is_none() && (day.is_some() || time.is_none()), "invalid certificate date");
    let seconds = if let Some(t) = time {
        let mut fields = t.split(':');
        let h = field(fields.next().unwrap(), 0, 23)?;
        let m = fields.next().map(|s| field(s, 0, 59)).transpose()?.unwrap_or(0);
        let s = fields.next().map(|s| field(s, 0, 61)).transpose()?.unwrap_or(0);
        ensure!(fields.next().is_none(), "invalid certificate time");
        h * 3600 + m * 60 + s
    } else { 0 };

    // Match SCMkTimeUtc, including its signed division before 1970 and
    // day-of-month overflow accepted by strptime.
    let offsets = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = (year - 1970) * 365 + (year - 1968) / 4 - (year - 1900) / 100 + (year - 1600) / 400
        - i64::from(leap && month < 3) + offsets[month as usize - 1] + day.unwrap_or(1) - 1;
    Ok(days * 86400 + seconds)
}

impl Validity {
    pub fn parse(before: bool, value: &str) -> ParseResult<Self> {
        let (low, high) = if let Some((start, end)) = value.split_once("<>") {
            let pair = (cert_time(start)?, cert_time(end)?);
            ensure!(pair.0 < pair.1, "invalid certificate time range");
            pair
        } else if let Some(start) = value.strip_prefix('>') {
            (cert_time(start)?, i64::MAX)
        } else if let Some(end) = value.strip_prefix('<') {
            (i64::MIN, cert_time(end)?)
        } else {
            let t = cert_time(value)?;
            (t, t)
        };
        Ok(Self::Period { before, low, high })
    }

    pub fn matches(&self, cert: &Certificate, now: i64) -> bool {
        // Expiration uses the flow timestamp, with the boundary second still valid.
        match *self {
            Self::Expired(expired) => cert.end != 0 && (now > cert.end) == expired,
            Self::Period { before, low, high } => {
                let epoch = if before { cert.start } else { cert.end };
                epoch != 0 && (low..=high).contains(&epoch)
            }
        }
    }
}

fn certificate(bytes: &[u8]) -> Result<Certificate, Diagnostic> {
    use x509_parser::error::X509Error;
    use x509_parser::nom::Err;
    use Diagnostic::*;
    let (_, cert) = x509_parser::parse_x509_certificate(bytes).map_err(|e| match e {
        Err::Incomplete(_) => CERTIFICATE_INVALID_LENGTH,
        Err::Error(e) | Err::Failure(e) => match e {
            X509Error::InvalidVersion => CERTIFICATE_INVALID_VERSION,
            X509Error::InvalidSerial => CERTIFICATE_INVALID_SERIAL,
            X509Error::InvalidAlgorithmIdentifier => CERTIFICATE_INVALID_ALGORITHMIDENTIFIER,
            X509Error::InvalidX509Name => CERTIFICATE_INVALID_X509NAME,
            X509Error::InvalidDate => CERTIFICATE_INVALID_DATE,
            X509Error::InvalidExtensions => CERTIFICATE_INVALID_EXTENSIONS,
            X509Error::Der(_) => CERTIFICATE_INVALID_DER,
            _ => INVALID_CERTIFICATE,
        },
    })?;
    let mut names = Vec::new();
    if let Ok(Some(ext)) = cert.subject_alternative_name() {
        for name in ext.value.general_names.iter().take(MAX_SAN) {
            if let GeneralName::DNSName(s) = name { names.push(s.to_string()); }
        }
    }
    let subject = cert.subject().to_string();
    let issuerdn = cert.issuer().to_string();
    Ok(Certificate {
        subject,
        issuerdn,
        serial: cert.raw_serial_as_string().to_ascii_uppercase(),
        fingerprint: Sha1::digest(bytes).iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":"),
        subjectaltname: names,
        too_many_names: cert.subject_alternative_name().ok().flatten()
            .is_some_and(|ext| ext.value.general_names.len() >= MAX_SAN),
        notbefore: timestamp::format_timestamp(cert.validity().not_before.timestamp()).map_err(|_| CERTIFICATE_INVALID_VALIDITY)?,
        notafter: timestamp::format_timestamp(cert.validity().not_after.timestamp()).map_err(|_| CERTIFICATE_INVALID_VALIDITY)?,
        start: cert.validity().not_before.timestamp(),
        end: cert.validity().not_after.timestamp(),
    })
}

#[derive(serde::Serialize)]
pub struct Fingerprint {
    pub(crate) hash: String,
    pub(crate) string: String,
}

fn list(values: impl Iterator<Item = u16>) -> String {
    values.filter(|v| !(v & 0x0f0f == 0x0a0a && v >> 8 == v & 255))
        .map(|v| v.to_string()).collect::<Vec<_>>().join("-")
}

fn fingerprint(version: u16, ciphers: String, mut ext: &[u8], client: bool) -> Option<Fingerprint> {
    let mut extensions = Vec::new();
    let mut groups = String::new();
    let mut formats = String::new();
    while !ext.is_empty() {
        let header = ext.get(..4)?;
        let kind = word(header);
        let end = 4 + usize::from(word(&header[2..]));
        let value = ext.get(4..end)?;
        extensions.push(kind);
        match kind {
            10 if client => groups = list(value.get(2..)?.as_chunks::<2>().0.iter().copied().map(u16::from_be_bytes)),
            11 if client => formats = list(value.get(1..)?.iter().copied().map(u16::from)),
            _ => {}
        }
        ext = &ext[end..];
    }
    let mut string = format!("{version},{ciphers},{}", list(extensions.into_iter()));
    if client { string.push_str(&format!(",{groups},{formats}")); }
    let hash = format!("{:x}", md5::Md5::digest(string.as_bytes()));
    Some(Fingerprint { hash, string })
}

// The same typed IDs drive rule parsing, per-direction matches and
// anomaly output. Keep historical names even for retired diagnostics.
macro_rules! diagnostics {
    ($($name:ident),+) => {
        #[allow(non_camel_case_types)]
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[repr(u8)]
        pub enum Diagnostic { $($name),+ }

        impl Diagnostic {
            pub fn parse(name: &str) -> Option<Self> {
                match name.to_ascii_uppercase().as_str() {
                    $(stringify!($name) => Some(Self::$name),)+
                    _ => None,
                }
            }

            fn name(self) -> &'static str {
                match self { $(Self::$name => stringify!($name),)+ }
            }
        }
    };
}

diagnostics! {
    INVALID_SSLV2_HEADER,
    INVALID_TLS_HEADER,
    INVALID_RECORD_VERSION,
    INVALID_RECORD_TYPE,
    INVALID_RECORD_LENGTH,
    INVALID_HANDSHAKE_MESSAGE,
    HEARTBEAT_MESSAGE,
    INVALID_HEARTBEAT_MESSAGE,
    OVERFLOW_HEARTBEAT_MESSAGE,
    DATALEAK_HEARTBEAT_MISMATCH,
    HANDSHAKE_INVALID_LENGTH,
    MULTIPLE_SNI_EXTENSIONS,
    INVALID_SNI_TYPE,
    INVALID_SNI_LENGTH,
    TOO_MANY_RECORDS_IN_PACKET,
    INVALID_ALERT_MESSAGE,
    INVALID_CERTIFICATE,
    CERTIFICATE_INVALID_LENGTH,
    CERTIFICATE_INVALID_VERSION,
    CERTIFICATE_INVALID_SERIAL,
    CERTIFICATE_INVALID_ALGORITHMIDENTIFIER,
    CERTIFICATE_INVALID_X509NAME,
    CERTIFICATE_INVALID_DATE,
    CERTIFICATE_INVALID_EXTENSIONS,
    CERTIFICATE_INVALID_DER,
    CERTIFICATE_INVALID_SUBJECT,
    CERTIFICATE_INVALID_ISSUER,
    CERTIFICATE_INVALID_VALIDITY,
    ERROR_MESSAGE_ENCOUNTERED,
    TOO_MANY_SUBJECT_ALTERNATIVE_NAMES,
    INVALID_SSL_RECORD
}

// The indexes are shared by transaction state rules, EVE and firewall
// hooks. Each sender advances monotonically, including across retries.
#[derive(Clone, Copy, Default, Eq, Ord, PartialEq, PartialOrd)]
enum Phase {
    #[default]
    Started,
    Hello,
    Certificate,
    Data,
    Finished,
}

#[derive(Default, PartialEq)]
enum Chain {
    #[default]
    Absent,
    Incomplete,
    Final,
}

impl Side {
    fn advance(&mut self, phase: Phase) { self.phase = self.phase.max(phase); }

    pub(crate) fn finish(&mut self) { self.advance(Phase::Finished); }

    fn enter(&mut self, dir: usize, kind: u8) {
        match (dir, kind) {
            (0, 1) | (1, 2) => self.advance(Phase::Hello),
            (_, 11) => self.advance(Phase::Certificate),
            _ => (),
        }
    }

    pub fn has_event(&self, event: Diagnostic) -> bool {
        self.events & (1 << event as u8) != 0
    }

    fn report(&mut self, event: Diagnostic) {
        if !self.has_event(event) {
            self.events |= 1 << event as u8;
            self.pending.push(event);
        }
    }
}

#[derive(Default)]
pub struct Side {
    pub ja3: Option<Fingerprint>,
    pub hello: Option<Box<HandshakeParams>>,
    pub version: u16,
    partial_version: u16,
    pub(crate) partial_progress: usize,
    pub record_complete: bool,
    pub alert: bool,
    alert_version: u16,
    phase: Phase,
    chain: Chain,
    // One message can span records. Keep only bytes already received.
    fragment: Vec<u8>,
    events: u32,
    pending: Vec<Diagnostic>,
    pub compatible_hello: bool,
    pub alpns: Vec<Vec<u8>>,
    pub random: Option<Vec<u8>>,
    random_unavailable: bool,
    pub cipher_change: bool,
    pub data: bool,
    stopped: bool,
}

#[derive(Default, PartialEq)]
enum ParserStatus {
    #[default]
    Active,
    Failed,
    InvalidRecord,
    Reported,
}

#[derive(Default)]
pub struct State {
    bits: crate::hooks::Bits,
    pub sides: [Side; 2],
    pub(crate) inline: bool,
    early_ack: Option<u64>,
    full: bool,
    fatal_alert: bool,
    data_at_close: bool,
    unacked_at_reset: bool,
    inspected_eof: [bool; 2],
    pub(crate) packet_eof: [bool; 2],
    pub(crate) retired_guess: Option<usize>,
    pending_inspection: Option<[bool; 2]>,
    no_logger: bool,
    drained: [bool; 2],
    frames: Option<Box<[frames::Frames; 2]>>,
    frame_gap: Option<u64>,
    pub cert: Option<Certificate>,
    pub chain: Vec<Vec<u8>>,
    pub client: Option<Certificate>,
    pub client_chain: Vec<Vec<u8>>,
    requested: bool,
    decided: bool,
    pub ja4: Option<JA4>,
    disable_ja3: bool,
    pub log_ja3: bool,
    current: u8,
    status: ParserStatus,
    heartbeat: Option<(usize, usize)>,
    payload_hits: [std::collections::BTreeSet<usize>; 2],
    smtp_enabled: bool,
    pub(crate) smtp_reply: bool,
    pub sni: Option<Vec<u8>>,
    pub resumed: bool,
    pub session_ticket: bool,
    early_data: bool,
    session_id: Vec<u8>,
    alerted: std::collections::BTreeSet<(usize, usize)>,
    hooks: crate::hooks::Session,
    stored: [bool; 2],
    logged: bool,
    pub decision: Option<(usize, Action)>,
    pub packet_alerts: u16,
}

pub(crate) fn hello_params(version: tls_parser::TlsVersion,
        ciphers: &[tls_parser::TlsCipherSuiteID], ext: Option<&[u8]>, client: bool) -> Option<HandshakeParams> {
    let mut params = HandshakeParams::default();
    params.set_tls_version(version);
    for &cipher in ciphers { params.add_cipher_suite(cipher); }
    let mut data = ext.unwrap_or_default();
    while !data.is_empty() {
        let header = data.get(..4)?;
        let kind = word(header);
        let end = 4 + usize::from(word(&header[2..]));
        let value = data.get(4..end)?;
        if kind == 43 && client && !value.is_empty() &&
                (value[0] < 2 || usize::from(value[0]) >= value.len()) {
            // A bad supported_versions list stops decoding this extension
            // block. Previously collected fields still feed the logger.
            break
        }
        params.add_extension(tls_parser::TlsExtensionType(kind));
        match kind {
            13 => for pair in value.get(2..)?.as_chunks::<2>().0 {
                params.add_signature_algorithm(word(pair));
            },
            16 => {
                let mut names = value.get(2..)?;
                while let Some((&len, bytes)) = names.split_first() {
                    params.add_alpn(bytes.get(..usize::from(len))?);
                    names = &bytes[usize::from(len)..];
                }
            }
            43 if !value.is_empty() => {
                let versions = if client {
                    value.get(1..=usize::from(value[0]))?
                } else { value };
                if let Some(v) = versions.as_chunks::<2>().0.iter().map(|v| word(v))
                        .find(|&v| !client || crate::tls_version::SCTlsVersion::is_valid(v)) {
                    params.set_tls_version(tls_parser::TlsVersion(v));
                }
            }
            _ => {}
        }
        data = &data[end..];
    }
    Some(params)
}

// The short SSLv2 header has a 15-bit length. The longer variant
// carries a padding length and only 14 length bits. Framing is selected
// again at every record, including after a compatible hello.
pub(crate) fn ssl2_record(input: &[u8]) -> Option<(usize, usize)> {
    if input[0] & 0x80 != 0 { Some((2, usize::from(word(input) & 0x7fff))) }
    else if input[0] & 0x40 != 0 { Some((3, usize::from(word(input) & 0x3fff))) }
    else { None }
}

// Before draft 16 the ClientHello and ServerHello version fields
// could carry 0x0304 directly. A supported_versions selection later
// in the hello is authoritative and uses the actual offered version.
fn legacy_version(version: u16) -> u16 {
    match version {
        0x304 | 0x7f01..=0x7f0f => 0x7f00,
        _ => version,
    }
}

fn handshake_len(h: &[u8]) -> usize {
    (usize::from(h[1]) << 16) | usize::from(word(&h[2..]))
}

pub(crate) fn inspect_encrypted(config: &std::collections::BTreeMap<String, String>) -> bool {
    config.get("app-layer.protocols.tls.encryption-handling").is_some_and(|mode| mode == "full")
}

impl State {
    pub(crate) fn masked(&self) -> bool { self.mask_payload(self.full) }

    pub(crate) fn mask_payload(&self, inspect_encrypted: bool) -> bool {
        !inspect_encrypted && self.sides.iter().any(|side| side.data)
    }

    pub(crate) fn guess_packet(&self, reverse: bool, limit: u8) -> bool {
        self.retired_guess != Some(usize::from(reverse)) &&
            (1..=u16::from(limit)).contains(&self.packet_alerts)
    }

    pub(crate) fn parser_failed(&self) -> bool { self.status == ParserStatus::Reported }

    pub(crate) fn reset(&mut self, unacked: bool) {
        self.unacked_at_reset = unacked;
    }

    fn incomplete_close(&self, flow: &Flow) -> bool {
        !self.inline && (self.data_at_close || flow.progress.iter().any(|s| s.missing_tail()))
    }

    fn pending_at_close(&self, flow: &Flow, rules: Selection<'_>) -> [bool; 2] {
        // A passive closing ACK can deliver data instead of EOF. An
        // unfilled tail also keeps the transaction open. Only groups
        // inspected on the wire can advance their cursors in that case.
        // The sender can still have a partial record buffered when
        // its last ACK completes the opposite stream. It has not yet
        // delivered an empty EOF to the parser.
        let buffered = !self.inline && (0..2).any(|dir| !self.sides[dir].stopped &&
            flow.streams[dir].as_ref().is_some_and(|s| s.pending_len(flow.raw.as_deref(), dir) != 0));
        let complete = if self.incomplete_close(flow) || buffered {
            [false; 2]
        } else if self.inline && self.fatal_alert && flow.flags.iter().all(|f| f & 1 != 0) {
            // A fatal alert and a clean close finish both directions.
            [true; 2]
        } else { self.packet_eof };
        // A passive drop skips the remaining detection passes. A pass
        // still marks completed transactions inspected on the packet's
        // own side, even without a signature group for that direction.
        if flow.passive_drop { return [true; 2] }
        let mut pending = rules.pending_tcp(flow.ports[1], self.inspected_eof, complete);
        if flow.action == Some(Action::Pass) {
            for (side, inspected) in pending.iter_mut().zip(self.inspected_eof) {
                *side &= !inspected;
            }
        }
        // A skipped transaction does not advance the logger cursor.
        // Both sides stay active until cleanup passes the last group.
        if !self.no_logger && (!self.bits.log_enabled() || !flow.log_tx(crate::app_proto::App::Tls, 0)) && pending.contains(&true) {
            [true; 2]
        } else { pending }
    }

    // An orderly close after the handshake or a TLS alert completes
    // inspection on the wire. An outstanding FIN holds up only its side.
    pub(crate) fn needs_eof(&self, flow: &Flow, dir: usize) -> bool {
        // Inline Fast Open can start the transaction on the SYN, even
        // when the server ignores the data and the tuple is reused.
        if flow.tcp_state != "closed" {
            return self.inline && flow.tcp_state == "syn_recv" && flow.session.ignored_syn_data
        }
        // A packet-scope firewall verdict skips the transaction pass.
        // Accepting the entire flow still advances the sender's cursor.
        if flow.firewall.skip_app && !flow.firewall.accepted { return true }
        if flow.passive_drop { return true }
        if self.frames.as_ref().is_some_and(|frames| frames[dir].pending_stream()) { return true }
        // A truncated server handshake can leave the transaction
        // logger active on both sides even after inspection reaches
        // EOF. A certificate log alone does not finish that track.
        if flow.progress[1].at_depth() && !self.no_logger {
            let inspected = self.inspected_eof != [false; 2];
            if self.sides[1].phase < Phase::Data && !self.fatal_alert &&
                    (flow.app_error.is_none() || !inspected) {
                return true
            }
            // Without detection the completed logger is the last
            // consumer once any open frames have been handled above.
            if !inspected && self.logged && self.sides[1].phase >= Phase::Data { return false }
        }
        // A retired direction needs no additional EOF after an
        // inspected close. A terminal gap ends both parser cursors.
        if !self.inline && flow.progress[dir].at_depth() &&
                (flow.app_error.is_some() && flow.gap.contains(&true) ||
                self.inspected_eof[dir] && self.packet_eof[dir] && !flow.progress[1 - dir].at_depth()) {
            return false
        }
        // The active transaction is the earlier of the inspection and
        // logging cursors. With detection enabled only the sender of a
        // closing packet advances its inspection cursor. A still-pending
        // server certificate keeps the logger active in both directions.
        if self.inspected_eof != [false; 2] {
            if !self.inline && (flow.app_error.is_some() || self.unacked_at_reset ||
                    flow.progress[dir].unacked_at_fin(&flow.progress[1 - dir])) {
                return true
            }
            // An exchange consisting only of TLS alerts has no
            // certificate to log once both EOFs have reached the parser.
            let ready = self.sides[1].phase >= Phase::Data || (!self.inline && self.logged) ||
                self.packet_eof == [true; 2] && self.sides.iter().all(|s| s.alert);
            // Without a transaction logger, a normal handshake no
            // longer has a pending certificate to hold the logger open.
            if ready || self.fatal_alert && self.inline || self.no_logger && !self.fatal_alert {
                return self.pending_inspection.map_or(!self.inspected_eof[dir], |pending| pending[dir])
            }
            if self.fatal_alert { return false }
            return true
        }
        if self.inline && !self.fatal_alert { return true }
        // A client can reach encrypted records after the server's
        // first data failed reassembly. The transaction logger still
        // needs its EOF delivery even on a fully ACKed close.
        if !self.inline && !self.no_logger && !self.logged && !self.fatal_alert &&
                flow.reassembly_error.is_some() && self.sides[1].phase < Phase::Data {
            return true
        }
        self.incomplete_close(flow) || flow.app_error.is_some() ||
            !self.sides.iter().any(|s| s.phase >= Phase::Data || s.alert) ||
            (0..2).any(|i| flow.session.received_reset(i)) ||
            flow.progress[dir].unacked_at_fin(&flow.progress[1 - dir])
    }

    pub fn framing(&self) -> bool { self.frames.is_some() }
    pub(crate) fn passive(&self) -> bool { !self.inline }

    pub(crate) fn deferred_edge(&self, dir: usize) -> Option<u64> {
        self.frames.as_ref()?[dir].deferred_edge()
    }

    pub(crate) fn oldest_frame(&self, dir: usize) -> Option<u64> {
        self.frames.as_ref()?[dir].oldest_frame()
    }

    pub(crate) fn payload_progress(&self, dir: usize) -> Option<(u64, Option<u64>)> {
        self.frames.as_ref().map(|frames| frames[dir].payload_progress())
    }

    fn timeout_guess(&mut self, flow: &Flow, dir: usize) {
        self.retired_guess = (self.inspected_eof[dir] && self.packet_eof[dir]).then_some(dir);
        // Inline detection can end without any peer bytes. A passive
        // reset releases outstanding records on the timeout delivery.
        let reset = flow.flags.iter().any(|f| f & 4 != 0);
        // A partial record can live in the shared inline window. Bytes
        // tracked after parsing stops are no longer pending parser input.
        let side = &self.sides[dir];
        let empty = side.stopped && side.data || side.partial_progress == 0 &&
            flow.streams[dir].as_ref().is_none_or(|s| s.pending().is_empty());
        if !self.inline && reset || empty && (!self.inline || flow.detection.side_complete(dir)) {
            self.packet_eof[dir] = true;
        }
    }

    pub fn progress(&self, dir: usize, closed: bool) -> usize {
        // An aborted parser never receives the normal EOF transition.
        if closed && self.status == ParserStatus::Active {
            Phase::Finished as usize
        } else {
            self.sides[dir].phase as usize
        }
    }

    // The cert hook starts at ServerHello completion. No Certificate
    // message yet is distinct from a final count of zero. An incomplete
    // chain never yields a count, even after application data or EOF.
    pub(crate) fn server_chain_len(&self) -> Option<u64> {
        let server = &self.sides[1];
        match server.chain {
            Chain::Incomplete => None,
            Chain::Absent if server.phase <= Phase::Certificate => None,
            _ => Some(self.chain.len() as u64),
        }
    }

    pub fn record_version(&self, dir: usize) -> u16 {
        let side = &self.sides[dir];
        if side.version == 0 { side.partial_version } else { side.version }
    }

    pub fn version(&self) -> String {
        // The responder's record header is available even if the first
        // message spans multiple TCP segments.
        let server = self.record_version(1);
        let version = if server != 0 { server } else { self.record_version(0) };
        if version == 0 {
            // An alert can be the only record seen after a protocol
            // switch. Its header supplies the log version without
            // advancing handshake state or satisfying a hello rule.
            if let Some(side) = self.sides.iter().rev().find(|s| s.alert) {
                return Self::version_name(side.alert_version)
            }
        }
        if version == 2 && server == 0 && self.sides[0].compatible_hello {
            // The compatibility hello carries a raw offered version.
            // Only the server confirms the SSLv2 protocol.
            return version.to_string()
        }
        Self::version_name(version)
    }

    pub(crate) fn version_name(version: u16) -> String {
        // The SSLv2 record parser keeps the short wire version. The early
        // draft negotiation sentinel is also internal to this state.
        let wire = match version {
            2 => crate::tls_version::SSL_VERSION_2,
            0x7f00 => crate::tls_version::TLS_VERSION_13_PRE_DRAFT16,
            other => other,
        };
        crate::tls_version::version_text(wire).into_owned()
    }

    fn handshake(&mut self, dir: usize, bytes: &[u8]) {
        self.sides[dir].enter(dir, bytes[0]);
        match bytes[0] {
            1 => self.current = 1, 2 => self.current = 2,
            16 => self.current = 4, 12 => self.current = 8,
            13 if dir == 1 => { self.requested = true; self.current = 0; }
            _ => {}
        }
        if matches!((dir, bytes[0]), (1, 13 | 14) | (_, 20) | (0, 11 | 16)) { self.decided = true; }
        // The first certificate message owns this sender's chain for the
        // transaction. A renegotiation cannot erase a partial decode.
        if bytes[0] == 11 && self.sides[dir].chain != Chain::Absent { return }
        // Early draft ServerHellos omit the session ID and compression fields.
        if dir == 1 && bytes.len() >= 40 && bytes[0] == 2 {
            let version = word(&bytes[4..]);
            if matches!(version, 0x304 | 0x7f01..=0x7f15) {
                self.sides[1].version = legacy_version(version);
                if !self.disable_ja3 && bytes.len() >= 42 && usize::from(word(&bytes[40..])) == bytes.len() - 42 {
                    self.sides[1].ja3 = fingerprint(version, word(&bytes[38..]).to_string(), &bytes[42..], false);
                }
                self.sides[1].advance(Phase::Certificate);
                self.sides[1].random = Some(bytes[6..38].to_vec());
                return;
            }
        }
        let message = if bytes[0] == 1 {
            // The generic parser permits a trailing incomplete extension block.
            let Ok((tail, hello)) = tls_parser::parse_tls_handshake_client_hello(&bytes[4..]) else {
                if dir == 0 && self.ja4.is_none() && (6..38).contains(&bytes.len()) {
                    // The version precedes the random bytes. The reference
                    // retains it when the rest of the hello is incomplete.
                    let mut params = HandshakeParams::default();
                    params.set_tls_version(tls_parser::TlsVersion(word(&bytes[4..])));
                    self.ja4 = JA4::try_new(&params);
                }
                self.sides[dir].report(Diagnostic::HANDSHAKE_INVALID_LENGTH);
                return
            };
            if !tail.is_empty() {
                // A truncated extension block leaves a decoded version
                // and cipher list for logging. It cannot complete the
                // hello or enable inspection of tls.version.
                if dir == 0 && self.ja4.is_none() {
                    self.sides[0].version = legacy_version(hello.version.0);
                    if let Some(params) = hello_params(hello.version, &hello.ciphers, None, true) {
                        self.ja4 = JA4::try_new(&params);
                    }
                }
                self.sides[dir].report(Diagnostic::HANDSHAKE_INVALID_LENGTH);
                return
            }
            Handshake::ClientHello(hello)
        } else {
            let Ok((_, TlsMessage::Handshake(message))) = tls_parser::parse_tls_message_handshake(bytes) else {
                if bytes[0] == 11 {
                    self.sides[dir].report(Diagnostic::INVALID_CERTIFICATE);
                }
                return
            };
            message
        };
        let side = &mut self.sides[dir];
        let (version, random, ext) = match message {
            Handshake::ClientHello(h) if dir == 0 => {
                if let Some(mut params) = hello_params(h.version, &h.ciphers, h.ext, true) {
                    // A second client hello leaves the original JA3 in
                    // place. JA4 accumulates parameters from both hellos.
                    if let Some(mut first) = side.hello.take() {
                        if let Some(v) = params.tls_version { first.set_tls_version(v); }
                        first.domain |= params.domain;
                        if first.ciphersuites.len() + params.ciphersuites.len() <= 65535 {
                            first.ciphersuites.append(&mut params.ciphersuites);
                        }
                        if first.extensions.len() + params.extensions.len() <= 65535 {
                            first.extensions.append(&mut params.extensions);
                        }
                        if first.signature_algorithms.len() + params.signature_algorithms.len() <= 65535 {
                            first.signature_algorithms.append(&mut params.signature_algorithms);
                        }
                        if first.alpns.is_empty() { first.alpns = params.alpns; }
                        params = *first;
                    }
                    self.ja4 = JA4::try_new(&params);
                    self.session_ticket = params.extensions.iter().any(|e| e.0 == 35);
                    self.early_data |= params.extensions.iter().any(|e| e.0 == 42);
                    side.hello = Some(Box::new(params));
                }
                if !self.disable_ja3 && side.ja3.is_none() {
                    side.ja3 = fingerprint(h.version.0, list(h.ciphers.iter().map(|c| c.0)), h.ext.unwrap_or_default(), true);
                }
                self.session_id = h.session_id.unwrap_or_default().to_vec();
                (h.version.0, h.random, h.ext)
            }
            Handshake::ServerHello(h) if dir == 1 => {
                if !self.disable_ja3 {
                    side.ja3 = fingerprint(h.version.0, h.cipher.0.to_string(), h.ext.unwrap_or_default(), false);
                }
                side.hello = hello_params(h.version, &[h.cipher], h.ext, false).map(Box::new);
                self.resumed = self.session_ticket || (!self.session_id.is_empty() && h.session_id == Some(&self.session_id));
                (h.version.0, h.random, h.ext)
            }
            Handshake::ServerHelloV13Draft18(h) if dir == 1 => (h.version.0, h.random, h.ext),
            Handshake::Certificate(chain) => {
                let (raw, decoded) = if dir == 0 { (&mut self.client_chain, &mut self.client) }
                                     else { (&mut self.chain, &mut self.cert) };
                // Only the first decodable certificate supplies metadata.
                // Skip failed candidates in the raw list too. A later
                // success does not make an incomplete chain final.
                side.chain = Chain::Final;
                for cert in chain.cert_chain {
                    if decoded.is_none() {
                        match certificate(cert.data) {
                            Ok(parsed) => *decoded = Some(parsed),
                            Err(event) => {
                                if side.chain == Chain::Final { side.report(event); }
                                side.chain = Chain::Incomplete;
                                continue;
                            }
                        }
                    }
                    raw.push(cert.data.to_vec());
                }
                if dir == 1 && decoded.is_some() { self.resumed = false; }
                if decoded.as_ref().is_some_and(|c| c.too_many_names) {
                    side.report(Diagnostic::TOO_MANY_SUBJECT_ALTERNATIVE_NAMES);
                }
                return;
            }
            _ => return,
        };
        if random.len() != 32 { return }
        side.advance(Phase::Certificate);
        side.random = Some(random.to_vec());
        side.version = legacy_version(version);
        let Some(data) = ext else { return };
        if dir == 0 {
            // Preserve the specific diagnostic even when the extension
            // parser cannot construct a complete server name list.
            let mut rest = data;
            while rest.len() >= 4 {
                let kind = word(rest);
                let len = usize::from(word(&rest[2..]));
                let Some(value) = rest.get(4..4 + len) else { break };
                if kind == 0 && value.len() >= 3 {
                    if value[2] != 0 { side.report(Diagnostic::INVALID_SNI_TYPE); }
                    else if value.len() >= 5 {
                        let size = usize::from(word(&value[3..]));
                        if size == 0 || size > 255 || 5 + size > value.len() {
                            side.report(Diagnostic::INVALID_SNI_LENGTH);
                        }
                    }
                }
                rest = &rest[4 + len..];
            }
            if !rest.is_empty() {
                side.report(Diagnostic::HANDSHAKE_INVALID_LENGTH);
            }
        }
        let extensions = if dir == 0 { tls_parser::parse_tls_client_hello_extensions(data) }
                         else { tls_parser::parse_tls_server_hello_extensions(data) };
        if let Ok((_, list)) = extensions {
            for extension in list {
                match extension {
                    TlsExtension::SNI(names) if dir == 0 => {
                        if self.sni.is_some() {
                            side.report(Diagnostic::MULTIPLE_SNI_EXTENSIONS);
                        } else if !side.has_event(Diagnostic::INVALID_SNI_LENGTH) &&
                                !side.has_event(Diagnostic::INVALID_SNI_TYPE) {
                            self.sni = names.iter().find(|n| n.0.0 == 0).map(|n| n.1.to_vec());
                        }
                    }
                    TlsExtension::ALPN(protocols) => side.alpns = protocols.iter().map(|p| p.to_vec()).collect(),
                    TlsExtension::SupportedVersions(v) if dir == 0 => {
                        // Preference order matters. Ignore GREASE and
                        // unrecognized versions preceding the first offer.
                        if let Some(offer) = v.iter().find(|v| crate::tls_version::SCTlsVersion::is_valid(v.0)) {
                            side.version = offer.0;
                        }
                    }
                    TlsExtension::SupportedVersions(v) if dir == 1 && v.len() == 1 => {
                        side.version = v[0].0;
                        self.resumed = false;
                    }
                    _ => {}
                }
            }
        }
    }

    // TCP can release each complete record even when a handshake
    // crosses a record boundary. Borrow complete messages directly and
    // accumulate at most one 24-bit length and its four-byte header.
    fn handshakes(&mut self, dir: usize, mut data: &[u8]) -> Result<(), std::collections::TryReserveError> {
        let mut fragment = std::mem::take(&mut self.sides[dir].fragment);
        while !data.is_empty() {
            if !fragment.is_empty() && fragment.len() < 4 {
                let n = data.len().min(4 - fragment.len());
                fragment.try_reserve(n)?;
                fragment.extend_from_slice(&data[..n]);
                data = &data[n..];
            }
            let h = if fragment.is_empty() { data } else { fragment.as_slice() };
            if h.len() < 4 {
                fragment.try_reserve(data.len())?;
                fragment.extend_from_slice(data);
                break
            }
            let kind = h[0];
            let len = 4 + handshake_len(h);
            if !matches!(kind, 0..=2 | 4 | 11..=16 | 20..=22) {
                // SSLDecode skips only bytes available in this record
                // for an unsupported type. Ignore encrypted messages.
                if !self.sides[dir].cipher_change {
                    self.sides[dir].report(Diagnostic::INVALID_HANDSHAKE_MESSAGE);
                }
                data = &data[(len - fragment.len()).min(data.len())..];
                fragment.clear();
                continue
            }
            if fragment.is_empty() && len <= data.len() {
                self.handshake(dir, &data[..len]);
                data = &data[len..];
                continue
            }
            let n = data.len().min(len - fragment.len());
            fragment.try_reserve(n)?;
            fragment.extend_from_slice(&data[..n]);
            data = &data[n..];
            if fragment.len() < len {
                self.sides[dir].enter(dir, kind);
                break
            }
            self.handshake(dir, &fragment);
            fragment.clear();
        }
        if !fragment.is_empty() { self.sides[dir].fragment = fragment; }
        Ok(())
    }

    fn records(&mut self, dir: usize, data: &[u8]) -> usize {
        let mut offset = 0;
        let mut records = 0;
        let limit = (data.len() / 6).max(1);
        self.current = 0;
        while data.len() - offset >= 5 {
            if records > limit {
                self.sides[dir].report(Diagnostic::TOO_MANY_RECORDS_IN_PACKET);
                self.sides[dir].stopped = true;
                return data.len()
            }
            records += 1;
            let header = &data[offset..];
            if let Some((head, len)) = ssl2_record(header) {
                if header.len() < head + len { break }
                let side = &mut self.sides[dir];
                let previous_hello = side.compatible_hello && side.version == 2;
                side.version = 2;
                if len == 0 {
                    side.report(Diagnostic::INVALID_SSLV2_HEADER);
                    side.stopped = true;
                    return data.len()
                }
                let kind = header[head];
                if kind == 0 {
                    side.report(if len < 3 { Diagnostic::INVALID_SSLV2_HEADER }
                        else { Diagnostic::ERROR_MESSAGE_ENCOUNTERED });
                    side.stopped = true;
                    return data.len()
                }
                if !previous_hello && kind == [1, 4][dir] {
                    if dir == 0 && len < 7 {
                        side.report(Diagnostic::INVALID_SSL_RECORD);
                        self.status = ParserStatus::Failed;
                        side.stopped = true;
                        return data.len();
                    }
                    self.current = [1, 2][dir];
                    side.advance(Phase::Hello);
                    side.compatible_hello = true;
                    // A v2-framed ClientHello can advertise a newer
                    // protocol. The server message confirms SSLv2.
                    if dir == 0 { side.version = word(&header[head + 1..]); }
                } else if dir == 0 && kind == 8 {
                    // The v2 certificate does not carry a TLS chain.
                    side.advance(Phase::Certificate);
                }
                // The SSLv2 decoder does not request a raw flush.
                offset += head + len;
                continue
            }
            let len = usize::from(word(&header[3..]));
            let version = word(&header[1..]);
            let error = if !(20..=24).contains(&header[0]) {
                Some(Diagnostic::INVALID_RECORD_TYPE)
            } else if len == 0 || len > 17408 {
                Some(Diagnostic::INVALID_RECORD_LENGTH)
            } else if !crate::tls_version::SCTlsVersion::is_valid(version) {
                Some(Diagnostic::INVALID_RECORD_VERSION)
            } else { None };
            if let Some(error) = error {
                // Only an unknown record type with a previously established
                // TLS 1.0 or 1.1 version can be consumed without failing.
                let tolerated = matches!(error, Diagnostic::INVALID_RECORD_TYPE) &&
                    matches!(self.sides[dir].version, 0x301 | 0x302);
                if !tolerated && self.status == ParserStatus::Active {
                    self.status = ParserStatus::InvalidRecord;
                }
                if self.smtp_enabled && dir == 1 && self.sides[1].version == 0 &&
                        header.starts_with(b"220") && matches!(header[3], b' ' | b'-') {
                    self.smtp_reply = true;
                    self.sides[1].version = word(&header[1..]);
                    self.sides[1].report(Diagnostic::INVALID_RECORD_TYPE);
                } else if self.sides.iter().any(|s| s.version != 0) || header[1] == 3 {
                    let side = &mut self.sides[dir];
                    if tolerated && side.has_event(error) { side.pending.push(error); }
                    else { side.report(error); }
                }
                if !tolerated {
                    for side in &mut self.sides { side.stopped = true; }
                }
                return data.len();
            }
            // The application-data header advances the handshake even
            // when the encrypted record spans multiple TCP segments.
            if header[0] == 23 && self.sides[1].random.is_some() {
                self.sides[dir].advance(Phase::Data);
                self.sides[dir].data = true;
                self.sides[dir].record_complete |= header.len() >= 5 + len;
                if dir == 0 { self.decided = true; }
                if !self.framing() && !self.full {
                    self.sides[dir].stopped = true;
                    return data.len();
                }
                if header.len() < 5 + len { break }
                // Keep framing after the handshake without passing
                // encrypted payloads to the plaintext handshake parser.
                self.sides[dir].cipher_change = true;
                self.sides[dir].fragment = Vec::new();
                offset += 5 + len;
                continue;
            }
            if header.len() < 5 + len {
                if header[0] == 22 { self.sides[dir].partial_version = word(&header[1..]); }
                break
            }
            self.sides[dir].record_complete = true;
            // ChangeCipherSpec closes plaintext parsing in both directions.
            // A TLS 1.3 client may send a compatibility record before the
            // first ServerHello. In that case the peer is still plaintext.
            let encrypted = self.sides.iter().any(|s| s.cipher_change) &&
                !(self.sides[0].version > 0x303 && self.sides[1].random.is_none());
            if header[0] != 22 || encrypted {
                match header[0] {
                    20 => {
                        if dir == 0 { self.sides[dir].advance(Phase::Data); }
                        self.sides[dir].cipher_change = true;
                        self.decided = true;
                    }
                    21 => {
                        self.sides[dir].alert = true;
                        self.sides[dir].alert_version = word(&header[1..]);
                        self.fatal_alert |= len == 2 && header[5] == 2;
                        if len < 2 { self.sides[dir].report(Diagnostic::INVALID_ALERT_MESSAGE); }
                    }
                    24 => self.heartbeat(dir, &header[5..5 + len], encrypted),
                    // Early application data does not finish the
                    // handshake before the first ServerHello.
                    23 if self.early_data && self.sides[1].random.is_none() => {}
                    23 => {
                        self.sides[dir].advance(Phase::Data);
                        self.sides[dir].data = true;
                        if dir == 0 { self.decided = true; }
                        // The opposite direction may already have hit
                        // depth. Frame consumers still need the next
                        // record even if we saw no server handshake.
                        if !self.framing() && !self.full {
                            self.sides[dir].stopped = true;
                            return data.len();
                        }
                    }
                    _ => {}
                }
                self.sides[dir].fragment = Vec::new();
                offset += 5 + len;
                continue;
            }
            if self.sides[dir].version == 0 { self.sides[dir].version = word(&header[1..]); }
            if self.handshakes(dir, &header[5..5 + len]).is_err() {
                self.status = ParserStatus::Failed;
                self.sides[dir].stopped = true;
                return data.len()
            }
            offset += 5 + len;
        }
        offset
    }

    // Only plaintext records expose a heartbeat type and length.
    // After ChangeCipherSpec the parser can compare record lengths only.
    fn heartbeat(&mut self, dir: usize, body: &[u8], encrypted: bool) {
        use Diagnostic::*;
        let side = &mut self.sides[dir];
        if body.len() < 3 { return }
        if !encrypted && !matches!(body[0], 1 | 2) {
            side.report(INVALID_HEARTBEAT_MESSAGE);
            return
        }
        if let Some((origin, length)) = self.heartbeat {
            if origin == dir {
                side.report(INVALID_HEARTBEAT_MESSAGE);
            } else {
                self.heartbeat = None;
                if encrypted && length != 0 && body.len() > length {
                    side.report(DATALEAK_HEARTBEAT_MISMATCH);
                }
            }
            return
        }
        self.heartbeat = Some((dir, if encrypted { body.len() } else { 0 }));
        if !encrypted {
            let length = usize::from(word(&body[1..])) + 3;
            if length > body.len() { side.report(OVERFLOW_HEARTBEAT_MESSAGE); }
            else if body.len() - length < 16 { side.report(INVALID_HEARTBEAT_MESSAGE); }
        }
    }

    fn gap_on_ack(&self, flow: &Flow, packet: &Packet, side: usize) -> bool {
        let reset_after_fin = !self.inline && packet.header[13] & 0x16 == 0x14 &&
            flow.flags[side] & 1 != 0 && self.sides[side].data;
        (reset_after_fin || packet.header[13] & 0x16 == 0x10 && flow.flags[side] & 1 == 0) &&
            self.can_report_gap(flow, side)
    }

    fn can_report_gap(&self, flow: &Flow, dir: usize) -> bool {
        (!self.sides[dir].stopped || self.sides[dir].data) &&
            !flow.gap.contains(&true) && !self.parser_failed()
    }

    fn deliver(&mut self, flow: &mut Flow, side: usize, ack: Option<u32>, rules: Selection<'_>) {
        self.sides[side].record_complete = false;
        if !self.sides[side].stopped {
            if let Some(stream) = &mut flow.streams[side] {
                let source = stream.inline_source(flow.raw.as_deref(), side);
                stream.feed_from(source, ack, |bytes| {
                    // On the closing ACK the peer gets a data callback
                    // before the sender receives EOF. The first callback
                    // cannot complete both sides of the TLS transaction.
                    self.data_at_close |= !self.inline && flow.tcp_state == "closed";
                    self.hooks.parsed(side);
                    self.feed(side, bytes, rules)
                });
                // Every complete record can release an acknowledged raw
                // window, including the records before a bypass transition.
                if !self.inline && self.sides[side].record_complete {
                    flow.trigger_raw(side);
                }
            }
        }
    }

    fn feed(&mut self, dir: usize, bytes: &[u8], rules: Selection<'_>) -> usize {
        let consumed = self.records(dir, bytes);
        // The record parser retains a copy of the incomplete record.
        // Reassembly can retire the header immediately. For SSLv2
        // the parser also consumes the message type after the two
        // or three length and padding bytes. TLS application data
        // streams through without waiting for the whole body.
        let partial = &bytes[consumed..];
        self.sides[dir].partial_progress = match partial.first() {
            Some(23) => partial.len(),
            Some(b) if b & 0x80 != 0 => partial.len().min(3),
            Some(b) if b & 0x40 != 0 => partial.len().min(4),
            _ => partial.len().min(5),
        };
        if let Some(frames) = &mut self.frames {
            frames[dir].records(bytes, consumed, rules);
            if self.status == ParserStatus::InvalidRecord && self.sides[dir].version == 0 {
                frames[dir].fail();
            }
        }
        // SSLDecode returns early on an incomplete record. The certificate
        // can be logged immediately, but the phase advances only on a
        // complete parser pass and must not regress on later records.
        if consumed > 0 && consumed == bytes.len() {
            if self.requested && self.client.is_some() && self.sides[0].chain == Chain::Final {
                self.sides[0].advance(Phase::Data);
                if self.sides[1].phase >= Phase::Certificate { self.sides[1].advance(Phase::Data); }
            }
            if self.cert.is_some() && self.sides[1].chain == Chain::Final {
                self.sides[1].advance(Phase::Data);
            }
        }
        if consumed > 0 {
            for (index, rule) in rules.tls_payload() {
                if rule.tls_event_rule() && !rule.payload_prefilter() { continue }
                if rule.matches_tls_payload(&bytes[..consumed]) { self.payload_hits[dir].insert(index); }
            }
        }
        consumed
    }

    fn flush_frames(&mut self, flow: &mut Flow, dir: usize, number: Option<u64>,
            rules: Selection<'_>, counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
        let Some(frames) = &mut self.frames else { return Ok(()) };
        if !self.inline && number.is_some() &&
                !frames[dir].passive_update(flow, dir, self.hooks.parsed_side() == Some(1 - dir)) {
            return Ok(())
        }
        // An inline drop ends frame delivery with the wire verdict.
        if number.is_none() && self.inline && flow.action == Some(Action::Drop) { return Ok(()) }
        if let Some(packet) = self.frame_gap {
            // A passive ACK updates the other direction. The first
            // following application update drains its frames before
            // both directions are removed from the disabled session.
            let later = number != Some(packet);
            if !self.inline && !later && !frames[dir].pending_update() { return Ok(()) }
            let discarded = (later && !flow.gap[dir]).then(|| {
                // Raw inspection may have kept TCP data beyond
                // the parser's cursor. Track-only encryption ends
                // this consumer as well.
                if flow.skip_payload { 0 }
                else { flow.session.segments.as_ref().map_or(0, |w| w.contiguous_end(dir)) }
            });
            frames[dir].disable(discarded);
        }
        frames[dir].flush(flow, dir == 1, number, rules, counts, output)?;
        if self.frame_gap.is_some() { self.frames = None; }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn inspect(&mut self, flow: &mut Flow, dir: usize, mut packet: Option<(u64, &mut crate::driver::AlertQueue)>, rules: Selection<'_>,
               counts: &mut Stats, output: &mut impl Sink, hosts: &mut crate::hostbits::Table) -> io::Result<()> {
        let number = packet.as_ref().map(|(number, _)| *number);
        self.decision = None;
        self.flush_frames(flow, dir, number, rules, counts, output)?;
        if self.smtp_reply && !self.sides[1].pending.is_empty() {
            flow.detection.smtp_reply_to_tls();
            flow.parser_failure(counts, "tls");
            // A fatal record may end packet processing before the
            // generic detector logger. Its mismatch precedes the
            // transaction diagnostic on both wire and timeout delivery.
            let name = "APPLAYER_MISMATCH_PROTOCOL_BOTH_DIRECTIONS";
            if let Some(n) = number {
                output.packet_anomaly(flow, n, true, "tls", name)?;
            } else {
                output.anomaly(flow, None, true, "tls", name, 0)?;
            }
            for diagnostic in self.sides[1].pending.drain(..) {
                output.anomaly(flow, number, true, "tls", diagnostic.name(), 0)?;
            }
        }
        if matches!(self.status, ParserStatus::Failed | ParserStatus::InvalidRecord) {
            let reset = self.status == ParserStatus::Failed;
            self.status = ParserStatus::Reported;
            counts.tls_errors += 1;
            flow.parser_failure(counts, "tls");
            // The record decoder reports the failure first. Resetting the
            // SSLv2 parser adds the same event at the protocol boundary.
            if reset { output.anomaly(flow, number, dir == 1, "tls", "INVALID_SSL_RECORD", 0)?; }
        }
        // A buffer missing after this direction has passed the hello
        // inspection cannot be selected on a later packet in the flight.
        if self.sides[dir].random.is_some() && self.sides[1 - dir].random.is_none() {
            self.sides[dir].random_unavailable = true;
        }
        // Rules on this packet all contribute to the metadata seen by EVE.
        let mut alerts = Vec::new();
        let hook_update = number.is_none() || self.hooks.deliver(dir) || flow.tcp_state == "closed";
        let progress = self.progress(dir, flow.state() == "closed");
        let active = !self.sides[dir].pending.is_empty() || self.sides[dir].version != 0 ||
            self.sides[dir].partial_version != 0 || self.current != 0;
        // A passive ACK or EOF can deliver the peer's last update even
        // if this direction never carried a record.
        let peer_random = self.sides[1 - dir].random.is_some() && (!self.inline || hook_update);
        if active || peer_random {
            let mut candidates = Vec::new();
            for (index, rule) in rules.tls_candidates(self, dir, &mut candidates) {
                // Firewall hooks invoke matches_tls at their explicit
                // phase, even when the signature has no TLS predicates.
                if !rule.header.tls || rule.tls_packet() || (!active && !rule.tls_random_buffer()) { continue }
                // The progress-zero buffer only becomes available on a
                // parser update. An inline ACK alone does not deliver it.
                if !hook_update && (rule.plain_hook() || self.inline && rule.tls_event_rule()) { continue }
                // Shutdown visits both sides after draining their pending
                // records. Only deliver a newly decoded event on its own
                // side when there is no subsequent wire update.
                if number.is_none() && rule.tls_event_rule() && self.sides[dir].events == 0 { continue }
                if self.sides[dir].random.is_none() && !peer_random && rule.tls_random_buffer() { continue }
                let key = (index, if rule.per_side_tls() { dir } else { 0 });
                let payload = if rule.tls_event_stream() {
                    // A fast pattern can match before the TLS decoder
                    // raises the event. Other stream conditions inspect
                    // the window available on this transaction update.
                    !flow.skip_payload && (self.payload_hits[dir].contains(&index) ||
                        // The empty closing ACK advances TLS progress
                        // without delivering another inline stream window.
                        !(self.inline && self.packet_eof[dir]) &&
                            flow.raw.as_ref().is_some_and(|raw| raw.transaction_ready(dir) &&
                                rule.matches_tls_payload(raw.transaction_data(dir))))
                } else if rule.payload_prefilter() {
                    let matched = self.payload_hits[dir].remove(&index);
                    !flow.skip_payload && if self.inline {
                        hook_update && flow.raw.as_ref().is_some_and(|raw|
                            rule.matches_tls_payload(raw.transaction_data(dir)))
                    } else {
                        matched
                    }
                } else {
                    self.payload_hits[dir].contains(&index)
                };
                if rule.negated_payload() && !payload && hook_update && rule.matches_tls(flow, self, dir, true) {
                    self.alerted.insert(key);
                }
                if !self.alerted.contains(&key) && rule.tls_quic_candidate(rules.rules, flow) &&
                        rule.matches_tls(flow, self, dir, payload) {
                    if !self.bits.allows(rule) {
                        if rule.missed_bit_hook(progress) { self.alerted.insert(key); }
                        continue
                    }
                    if rule.script.as_ref().is_some_and(|s| !s.matches(rule, Some(flow), crate::lua::Event::Tls(self))) { continue }
                    let (src, dst) = if dir == 0 { (flow.src, flow.dst) } else { (flow.dst, flow.src) };
                    if !hosts.evaluate_ips(&rule.hosts, src, dst, flow.end.timestamp_micros()) { continue }
                    self.bits.record(rule);
                    if (!rule.payload_prefilter() || rule.tls_event_rule()) && (!rule.plain_hook() || rule.hook() != Some(progress) ||
                            progress == Phase::Finished as usize) {
                        self.alerted.insert(key);
                    }
                    let decision = rule.application_decision(flow, dir == 1, counts);
                    if decision == crate::threshold::Decision::Skip { continue }
                    if rule.tls_store && !self.stored[dir] {
                        output.tls_store(flow, self, dir, number)?;
                        self.stored[dir] = true;
                    }
                    rule.vars.apply(&mut flow.vars);
                    let action = decision.action(rule.action);
                    let pass = action == Action::Pass;
                    let blocked = counts.ips && action == Action::Drop;
                    if !counts.ips && action == Action::Drop && rule.applies_to_flow() {
                        flow.passive_drop = true;
                    }
                    if pass || blocked {
                        self.decision.get_or_insert((index, action));
                    }
                    if !rule.noalert && decision != crate::threshold::Decision::Silent {
                        if pass && !rule.explicit_alert {
                            flow.app_alerts.silent_pass(index, counts);
                        } else {
                            flow.alerted = true;
                            if let Some((_, queue)) = &mut packet {
                                queue.tls(index, dir, blocked, counts);
                            } else if flow.record_alert(rule.rank, dir != 0, counts) {
                                alerts.push((rule, blocked));
                            }
                        }
                    }
                    if pass { break }
                }
            }
        }
        for (rule, blocked) in alerts {
            output.tls(Event { flow, state: self, number, trigger: None, alert: Some((rule, dir)), blocked })?;
        }
        for (index, side) in self.sides.iter_mut().enumerate() {
            if number.is_none() && index != dir { continue }
            for diagnostic in side.pending.drain(..) {
                output.anomaly(flow, number, dir == 1, "tls", diagnostic.name(), 0)?;
            }
        }
        // Shutdown feeds both directions before inspection. The second
        // side can still have event rules that update transaction metadata.
        if number.is_none() && !self.sides[1 - dir].pending.is_empty() { return Ok(()) }
        // A gap stops TLS parsing and releases transaction logging on
        // the packet that confirmed the missing bytes, as at EOF. A
        // ticket offer can then be logged even without a ServerHello.
        let ended = number.is_none() || flow.gap.contains(&true) ||
            self.smtp_reply && flow.parser_failed && counts.ips;
        // Bytes from an SMTP greeting do not establish a TLS version.
        let eligible = self.cert.is_some() || self.resumed ||
            (!self.smtp_reply && self.sides[1].version >= 0x304) || (ended && self.session_ticket);
        let ready = self.decided && (self.cert.is_some() || self.sides[1].data)
            && (!self.requested || self.client.is_some() || self.sides[0].data);
        // A passive final ACK can also close the peer parser. Inline
        // inspection closes only the sender. A resumed session still
        // needs the server's EOF before its log fields are final.
        let closed = flow.state() == "closed" && dir == 0 && (!self.inline || self.packet_eof[1]) &&
            flow.flags[0] & 5 != 5 &&
            flow.streams[1].as_ref().is_none_or(|s| !s.incomplete());
        // A CONNECT response can identify TLS after reassembly
        // discarded the entire client handshake.
        let missing_request = flow.tunnel && flow.progress[0].at_depth() && self.client.is_none();
        if !self.logged && !missing_request && eligible && (ready || ended || closed) {
            // Packet alerts precede the transaction log on the same packet.
            if self.bits.log_enabled() && flow.log_tx(crate::app_proto::App::Tls, 0) {
                if let Some((_, queue)) = packet {
                    queue.log_tls = true;
                } else {
                    output.tls(Event { flow, state: self, number, trigger: None, alert: None, blocked: false })?;
                }
            }
            self.logged = true;
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Event<'a> {
    pub flow: &'a Flow,
    pub state: &'a State,
    pub number: Option<u64>,
    pub trigger: Option<crate::stream::Trigger<'a>>,
    pub alert: Option<(&'a Rule, usize)>,
    pub blocked: bool,
}

// A passive ACK can deliver application data and disable reassembly
// before TCP considers the sender's payload for this same packet.
pub(crate) fn acknowledge_bypass(flow: &mut Flow, packet: &Packet, side: usize, rules: Selection<'_>) -> bool {
    if packet.header[13] & 0x16 != 0x10 || packet.payload.is_empty() || flow.session.asynchronous ||
            flow.tls.as_ref().is_none_or(|state| state.sides[side].stopped) {
        return false
    }
    let ack = u32::from_be_bytes(packet.header[8..12].try_into().unwrap());
    if flow.streams[side].as_ref().is_none_or(|s| s.available(Some(ack)) == 0) { return false }
    let mut state = flow.tls.take().unwrap();
    state.deliver(flow, side, Some(ack), rules);
    state.early_ack = Some(flow.last_packet);
    let bypass = state.sides[side].data;
    flow.tls = Some(state);
    bypass
}

pub fn detect(flow: &Flow, prefix: &[u8], reverse: bool, ports: &crate::app_proto::Probe, pickup: bool) -> bool {
    flow.tls.is_some() || (flow.http.is_none() && (prefix.starts_with(&[22, 3]) ||
        // The client alert probe is enabled with midstream pickup.
        // Otherwise an alert-only upgrade waits for the server.
        (reverse || pickup && flow.starttls_protocol().is_some()) && matches!(prefix, [21, 3, 0..=4, 0, 2, ..]) ||
        (matches!(prefix, [0x80..=0xff, _, 1, ..]) && ports.accepts(flow))))
}

#[allow(clippy::too_many_arguments)]
pub fn packet(flow: &mut Flow, packet: &Packet, reverse: bool, replay: &crate::driver::Replay,
              rules: Selection<'_>, groups: Selection<'_>, counts: &mut Stats, output: &mut impl Sink, hosts: &mut crate::hostbits::Table,
              alerts: &mut crate::driver::AlertQueue) -> io::Result<()> {
    if reverse && flow.tls.is_none() && flow.detection.name().is_none() &&
            flow.streams[0].as_ref().is_some_and(|s| matches!(s.pending(), [0x80..=0xff, _, 1, ..])) &&
            !replay.probes.tls.accepts(flow) {
        flow.detection.defer_tls_request();
    }
    if replay.detect_only.identify(flow, crate::app_proto::App::Tls, counts) { return Ok(()) }
    let mut state = flow.tls.take().unwrap_or_else(|| {
        flow.detection.defer_counter(crate::app_proto::App::Tls);
        flow.transactions = 1;
        Box::new(State { inline: replay.inline, full: replay.inspect_encrypted, no_logger: !output.transaction_logs().tls,
            smtp_enabled: replay.smtp_enabled, disable_ja3: replay.disable_ja3,
            frames: (replay.log_frames || rules.tls_frames().next().is_some())
                .then(|| Box::new(std::array::from_fn(|dir| {
                    let origin = flow.streams[dir].as_ref().map_or(0, |s| s.consumed);
                    let mut frames = frames::Frames::new(replay.log_frames, rules, origin, replay.inline);
                    frames.depth = flow.progress[dir].at_depth();
                    frames
                }))),
            log_ja3: replay.firewall_ja3 || rules.tls_ja3(), ..Default::default() })
    });
    let dir = usize::from(reverse);
    if replay.detection_enabled {
        state.retired_guess = (state.inspected_eof[dir] && state.packet_eof[dir]).then_some(dir);
        if flow.tcp_state == "closed" {
            // Only an empty EOF delivery completes a direction. A reset
            // updates its sender alone and a closing ACK can still have
            // outstanding peer data to deliver before EOF.
            if flow.session.previous != Some("closed") {
                state.packet_eof[dir] = packet.payload.is_empty();
                let peer = 1 - dir;
                if !replay.inline && packet.header[13] & 0x14 == 0x10 &&
                        flow.detection.side_complete(peer) &&
                        flow.streams[peer].as_ref().is_none_or(|s| s.pending().is_empty()) {
                    state.packet_eof[peer] = true;
                }
            }
            if flow.session.previous != Some("closed") || !replay.inline {
                state.inspected_eof[dir] = true;
            }
        } else {
            state.unacked_at_reset = false;
            if !state.fatal_alert || flow.action != Some(Action::Pass) {
                state.inspected_eof = [false; 2];
            }
            state.pending_inspection = None;
        }
    }
    if !state.sides[dir].stopped {
        let stream = flow.streams[dir].get_or_insert_with(|| Box::new(replay.budget.stream()));
        let share = replay.inline && flow.session.disable_raw && !flow.session.asynchronous &&
            state.frames.is_none() && !flow.skip_payload;
        stream.accept_inline(flow.raw.as_deref(), dir, packet, share);
    } else if state.sides[dir].data && !state.parser_failed() {
        if let Some(stream) = &mut flow.streams[dir] { stream.track_tail(packet); }
    }
    if let Some(frames) = &mut state.frames {
        // A STARTTLS upgrade can leave bytes queued in the direction
        // opposite the first TLS packet. Observe both before feeding ACKs.
        for (frame, stream) in frames.iter_mut().zip(&mut flow.streams) {
            if let Some(stream) = stream {
                if std::mem::take(&mut frame.observe_stream) {
                    stream.observe_from_here("tls", replay, rules.rules);
                }
            }
        }
        if flow.tcp_state == "closed" && crate::frames::closes(flow, packet) &&
                (!replay.inline || flow.session.previous != Some("closed")) {
            if !replay.inline && packet.header[13] & 4 == 0 &&
                    flow.progress[dir].unacked_at_fin(&flow.progress[1 - dir]) {
                // Closing ACK with outstanding data before our FIN. The
                // peer closed without consuming this direction's tail.
                frames[dir].abandon();
                if let Some(stream) = &mut flow.streams[dir] { stream.take_frame(); }
            } else {
                frames[dir].close();
            }
        }
    }
    let (side, ack) = if replay.inline { (dir, None) } else {
        (1 - dir, Some(u32::from_be_bytes(packet.header[8..12].try_into().unwrap())))
    };
    // A reset can finish the sender's own outstanding frames on the
    // wire. It does not acknowledge the peer's last handshake records.
    if !replay.inline && crate::frames::closes(flow, packet) && packet.header[13] & 4 != 0 {
        if let (Some(frames), Some(stream)) = (&mut state.frames, &flow.streams[dir]) {
            frames[dir].records(stream.pending(), 0, rules);
        }
    }
    // Validate the stream being delivered, after inserting the current
    // segment. An earlier ACK can already confirm the newly exposed gap.
    if state.gap_on_ack(flow, packet, side) {
        flow.streams[side].get_or_insert_with(|| Box::new(replay.budget.stream()));
        check_gap(&mut state, flow, side, ack, counts);
    }
    if flow.progress[dir].at_depth() {
        // Reaching depth flushes the acknowledged portion on this
        // side. A later ACK cannot start a new probe on discarded data.
        if !replay.inline && state.gap_on_ack(flow, packet, dir) {
            check_gap(&mut state, flow, dir, flow.progress[1 - dir].last_ack(), counts);
        }
        if !flow.detection.side_complete(dir) {
            flow.detection.stop_counter(crate::app_proto::App::Tls);
        }
    }
    // After encryption starts we track the stream edge without
    // retaining ciphertext. Bytes outstanding at the second FIN
    // will be delivered by the closing ACK, just like a plain record.
    if !replay.inline && packet.header[13] & 1 != 0 && matches!(flow.tcp_state, "time_wait" | "last_ack") {
        state.data_at_close |= flow.progress[dir].unacked_at_fin(&flow.progress[1 - dir]);
    }
    // Passive bypass can already have delivered the ACK before
    // attempting to store data from this packet.
    let depth_update = flow.progress[dir].at_depth() &&
        state.frames.as_ref().is_some_and(|f| !f[dir].depth) &&
        flow.streams[dir].as_ref().is_some_and(|s| s.at_depth());
    let pending = depth_update && state.frames.as_ref().is_some_and(|f| f[side].pending_update());
    if state.early_ack.take() != Some(flow.last_packet) && (replay.inline || packet.header[13] & 0x14 == 0x10) {
        state.deliver(flow, side, ack, rules);
    }
    if depth_update {
        if let (Some(frames), Some(stream)) = (&mut state.frames, &flow.streams[dir]) {
            let edge = flow.session.segments.as_ref().map_or_else(|| stream.retained_end(),
                |w| w.retained_length(dir));
            frames[dir].retain_edge(edge);
            frames::Frames::depth_update(frames, dir, pending);
        }
    }
    // A fatal alert completes both directions before TCP closes.
    // A passed flow still advances the inspection cursor on each
    // subsequent packet, without evaluating any more signatures.
    if replay.detection_enabled && state.fatal_alert && flow.action == Some(Action::Pass) {
        state.inspected_eof[dir] = true;
    }
    if replay.detection_enabled && !replay.firewall && flow.tcp_state == "closed" &&
            (flow.session.previous != Some("closed") || !replay.inline) {
        // A pass stops later rule evaluation, but does not discard
        // the signature groups selected before the flow was passed.
        state.pending_inspection = Some(state.pending_at_close(flow, groups));
    }
    if replay.bypass_tls && !replay.firewall && state.sides.iter().any(|s| s.data) {
        // Deliver the last stream and transaction updates while the flow
        // counters and timestamps still describe the bypass transition.
        flow.bypassed = true;
        if output.tcp_trace_enabled() { crate::stream::trace::bypass_tls(flow, replay.inline); }
        flow.tls = Some(state);
        if let Some(mut raw) = flow.raw.take() { raw.finish(flow, rules, counts, output, false, None, 0..2)?; }
        // The first delivery can retire the TLS metadata before packet
        // rules in the second direction are evaluated.
        crate::driver::Inspection::finish(hosts).flush_pair(flow, reverse ^ replay.inline,
            rules, replay, counts, output)?;
        flow.session.segments = None;
        flow.streams = [None, None];
        return Ok(())
    } else if !replay.firewall {
        state.inspect(flow, dir, Some((counts.packets, alerts)), rules, counts, output, hosts)?;
    } else if state.smtp_reply && !state.sides[1].pending.is_empty() {
        // Apply a protocol mismatch exception before packet policy
        // and leave rule inspection to the normal firewall pass.
        state.inspect(flow, dir, Some((counts.packets, alerts)), Default::default(), counts, output, hosts)?;
    }
    flow.tls = Some(state);
    Ok(())
}

// A rejected RST or a packet arriving from the peer after a
// reset can still log records acknowledged on a previous packet.
// Do not feed new bytes or advance the TLS transaction.
pub(crate) fn flush_deferred(flow: &mut Flow, reverse: bool, rules: Selection<'_>,
        counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
    let Some(mut state) = flow.tls.take() else { return Ok(()) };
    let dir = usize::from(reverse);
    // Logging can still run on a rejected packet. It does not
    // perform TCP pruning or retire the other direction's frames.
    if state.frame_gap.is_some() {
        if let Some(frames) = &mut state.frames {
            frames[dir].disable(None);
            frames[dir].flush(flow, reverse, Some(counts.packets), rules, counts, output)?;
        }
    } else {
        state.flush_frames(flow, dir, Some(counts.packets), rules, counts, output)?;
    }
    flow.tls = Some(state);
    Ok(())
}

pub fn inspect_pending(flow: &mut Flow, reverse: bool, rules: Selection<'_>, counts: &mut Stats,
                      output: &mut impl Sink, hosts: &mut crate::hostbits::Table,
                      alerts: Option<&mut crate::driver::AlertQueue>) -> io::Result<()> {
    let Some(mut state) = flow.tls.take() else { return Ok(()) };
    state.inspect(flow, usize::from(reverse), alerts.map(|queue| (counts.packets, queue)), rules, counts, output, hosts)?;
    flow.tls = Some(state);
    Ok(())
}

// Passive reassembly updates the peer before allocating a segment
// for the current packet. Once raw inspection has stopped, a gap
// ending TLS delivery also removes the last consumer of this payload.
pub(crate) fn track_encrypted(flow: &mut Flow, packet: &Packet, sender: usize, counts: &mut Stats) -> bool {
    if flow.bypassed || flow.app_error.is_some() { return false }
    let Some(mut state) = flow.tls.take() else { return false };
    let side = 1 - sender;
    if !state.inline && !packet.payload.is_empty() && state.gap_on_ack(flow, packet, side) {
        let ack = u32::from_be_bytes(packet.header[8..12].try_into().unwrap());
        check_gap(&mut state, flow, side, Some(ack), counts);
    }
    flow.tls = Some(state);
    flow.app_error.is_none()
}

fn check_gap(state: &mut State, flow: &mut Flow, dir: usize, ack: Option<u32>, counts: &mut Stats) {
    let Some(stream) = &mut flow.streams[dir] else { return };
    let last_ack = flow.progress[1 - dir].last_ack();
    if stream.delivery_gap(flow.raw.as_deref(), dir, ack, last_ack) {
        if let Some(frames) = &mut state.frames {
            frames[dir].gap(stream, last_ack);
            state.frame_gap = Some(flow.last_packet);
        }
        flow.gap[dir] = true;
        // AppLayerParserParse passes a side index for an unsupported
        // gap. StreamTcpReassembleTriggerRawInspection compares that
        // index with STREAM_TOSERVER (4), so both values schedule
        // the response. Ordinary record completions use their own side.
        flow.trigger_raw(1);
        counts.tls_gaps += 1;
        // A leading gap retires the peer probe. A previously
        // identified stream can now account for the TLS flow.
        if flow.detection.side_complete(1 - dir) && !flow.detection.side_complete(dir) {
            flow.detection.count_pending(counts);
        }
        flow.parser_failure(counts, "tls");
        // TLS cannot recover framing after a confirmed gap. The
        // opposite direction cannot complete its probe at EOF.
        state.status = ParserStatus::Reported;
        for side in &mut state.sides { side.stopped = true; }
        for side in flow.streams.iter_mut().flatten() { side.stop(); }
    }
}

fn drain_side(state: &mut State, flow: &mut Flow, dir: usize, rules: Selection<'_>, counts: &mut Stats) {
    if state.drained[dir] { return }
    state.drained[dir] = true;
    // A passive ACK may precede the last queued record. The worker
    // must check for an acknowledged hole before delivering EOF.
    if !state.inline && flow.flags[dir] & 1 == 0 && state.can_report_gap(flow, dir) {
        check_gap(state, flow, dir, flow.progress[1 - dir].last_ack(), counts);
    }
    if !state.sides[dir].stopped {
        if let Some(stream) = &mut flow.streams[dir] {
            stream.feed(None, |bytes| {
                if flow.flags[dir] & 4 != 0 {
                    if let Some(frames) = &mut state.frames { frames[dir].reset_tail(); }
                }
                state.feed(dir, bytes, rules)
            });
        }
    }
}

pub(crate) fn drain(flow: &mut Flow, dir: usize, rules: Selection<'_>, counts: &mut Stats) {
    if let Some(mut state) = flow.tls.take() {
        state.timeout_guess(flow, dir);
        drain_side(&mut state, flow, dir, rules, counts);
        if dir == 1 && state.smtp_reply { flow.detection.smtp_reply_to_tls(); }
        flow.tls = Some(state);
    }
}

pub fn finish(flow: &mut Flow, rules: Selection<'_>, counts: &mut Stats, output: &mut impl Sink, hosts: &mut crate::hostbits::Table) -> io::Result<()> {
    // A drop on the wire removes the flow from further inspection.
    // An EOF policy still has pending transaction output.
    if flow.firewall.blocked && flow.action == Some(Action::Drop) { return Ok(()) }
    if let Some(mut state) = flow.tls.take() {
        for dir in 0..2 {
            drain_side(&mut state, flow, dir, rules, counts);
            // A passive close drains both sides. An otherwise inactive
            // peer can also advance when the final bytes reach the
            // parser after the last protocol detection update.
            state.packet_eof[dir] |= flow.detection.side_complete(dir) ||
                state.sides[dir].phase > Phase::Started ||
                (!state.inline && flow.tcp_state == "closed");
        }
        // A passive capture can expose the server hello only at EOF.
        // As with delivery on an ACK, the SSLv2 response does not
        // satisfy the independent TLS responder probe.
        if state.sides[1].compatible_hello && !flow.detection.failed_response() {
            flow.detection.fail_response();
            output.detection_anomaly(flow, None, true, "tls", "APPLAYER_DETECT_PROTOCOL_ONLY_ONE_DIRECTION")?;
        }
        for dir in 0..2 {
            let previous = flow.app_error;
            state.inspect(flow, dir, None, rules, counts, output, hosts)?;
            if let (None, Some(policy)) = (previous, flow.app_error) {
                crate::stream::exception::flow_action(flow, policy, counts.ips);
            }
            // The two synthetic packets can share the last wire cursor.
            // Commit their verdicts independently, before draining each.
            if let Some(action) = flow.app_alerts.rate_verdict(counts.ips) {
                output.finalize_verdict(flow.public_id, flow.last_packet, action)?;
            }
            output.complete_packet()?;
        }
        flow.tls = Some(state);
    }
    Ok(())
}

#[cfg(test)]
mod legacy;

#[cfg(test)]
mod handshake_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_preference_skips_unknown_versions_and_preserves_drafts() {
        for (offers, expected) in [
            ([0x0a0a_u16, 0x7f17, 0x303], 0x7f17),
            ([0x303, 0x304, 0x7f17], 0x303),
            ([0xffff, 0x304, 0x303], 0x304),
        ] {
            let mut ext = vec![0, 43, 0, 7, 6];
            for v in offers { ext.extend_from_slice(&v.to_be_bytes()); }
            let params = hello_params(tls_parser::TlsVersion(0x303), &[], Some(&ext), true).unwrap();
            assert_eq!(params.tls_version, Some(tls_parser::TlsVersion(expected)));
        }
    }

    #[test]
    fn negotiated_version_and_draft_names() {
        assert_eq!(State::version_name(2), "SSLv2");
        assert_eq!(State::version_name(0x7f00), "TLS 1.3 draft-<16");
        assert_eq!(State::version_name(0xfb1a), "TLS 1.3 draft-26-fb");
        assert_eq!(State::version_name(0x7f1d), "32541");
    }

    #[test]
    fn responder_record_precedes_client_preference() {
        let mut state = State::default();
        state.sides[0].version = 0x7f17;
        assert_eq!(state.version(), "TLS 1.3 draft-23");
        state.sides[1].partial_version = 0x303;
        assert_eq!(state.version(), "TLS 1.2");
        state.sides[1].version = 0x304;
        assert_eq!(state.version(), "TLS 1.3");
    }

    #[test]
    fn random_and_its_slices_observe_distinct_progress() {
        let mut state = State::default();
        let any = |bytes: &[u8]| !bytes.is_empty();
        assert!(!Buffer::Random.matches(&state, 0, any));
        state.sides[0].random = Some(vec![1; 32]);
        assert!(!Buffer::Random.matches(&state, 0, any));
        assert!(Buffer::Random.matches(&state, 1, |v| v == [0; 32]));
        assert!(!Buffer::RandomTime.matches(&state, 1, any));
        assert!(!Buffer::RandomBytes.matches(&state, 1, any));
        state.packet_eof[1] = true;
        assert!(Buffer::RandomTime.matches(&state, 1, |v| v == [0; 4]));
        assert!(Buffer::RandomBytes.matches(&state, 1, |v| v == [0; 28]));
        state.sides[1].random = Some(vec![2; 32]);
        assert!(Buffer::Random.matches(&state, 0, |v| v == [1; 32]));
        assert!(Buffer::Random.matches(&state, 1, |v| v == [2; 32]));
        state.sides[0].random_unavailable = true;
        assert!(!Buffer::RandomTime.matches(&state, 0, any));
    }

    #[test]
    fn timeout_progress_and_inspection_are_directional() {
        let flow = crate::legacy::tcp_flow(443);
        let mut state = State::default();
        state.sides[1].partial_progress = 1;
        state.timeout_guess(&flow, 0);
        state.timeout_guess(&flow, 1);
        assert_eq!(state.packet_eof, [true, false]);
        assert_eq!(state.retired_guess, None);
        state.inspected_eof[0] = true;
        state.timeout_guess(&flow, 0);
        assert_eq!(state.retired_guess, Some(0));
        state.sides[1].data = true;
        state.sides[1].stopped = true;
        state.timeout_guess(&flow, 1);
        assert_eq!(state.packet_eof, [true, true]);
        assert_eq!(state.retired_guess, None);
    }

    #[test]
    fn validity_dates_and_ranges() {
        assert_eq!(cert_time("2000").unwrap(), 949363200);
        for s in ["2000-01", "2000-01-01", "2000-01-01 00",
                  "2000-01-01T00:00:00", "946684800"] {
            assert_eq!(cert_time(s).unwrap(), 946684800);
        }
        for invalid in ["2000<>1999", "2000<>2000", ">2012<>2020", "10:15", "2000-15"] {
            assert!(Validity::parse(true, invalid).is_err());
        }
        let Validity::Period { low, high, .. } = Validity::parse(false,
            "2000-02-29 00:00 <> 2000-02-29T00:00:01").unwrap() else { panic!() };
        assert_eq!(high, low + 1);
    }

    #[test]
    fn versions_negate_the_whole_set() {
        let list = Versions::parse("!TLS1.3, tls1.2").unwrap();
        assert!(list.matches(0x301));
        assert!(!list.matches(0x303));
        assert!(!list.matches(0x7f1c));
        assert!(!list.matches(0));
        for invalid in ["", "!", "tls1.0,tls1.0", "tls1.2,!tls1.3", "sslv4"] {
            assert!(Versions::parse(invalid).is_err());
        }
    }

    #[test]
    fn incomplete_hello_retains_version_and_completed_extensions() {
        let mut state = State::default();
        state.handshake(0, &[1, 0, 0, 6, 3, 3, 1, 2, 3, 4]);
        if cfg!(feature = "ja4") {
            assert!(state.ja4.as_ref().unwrap().as_ref().starts_with("t12i000000_"));
        } else {
            assert!(state.ja4.is_none());
        }
        assert!(state.sides[0].random.is_none());
        let extensions = [0, 0, 0, 0, 0, 43, 0, 3, 0, 3, 4];
        let params = hello_params(tls_parser::TlsVersion(0x303), &[], Some(&extensions), true).unwrap();
        assert!(params.domain);
        assert_eq!(params.extensions.len(), 1);
        assert_eq!(params.tls_version, Some(tls_parser::TlsVersion(0x303)));
    }

    #[test]
    fn ssl2_record_boundaries_are_per_record() {
        let mut state = State::default();
        let mut data = vec![0x80, 7, 1, 3, 1, 0, 0, 0, 0];
        let first = data.len();
        data.extend([0x40, 3, 0, 8, 0]);
        assert_eq!(state.records(0, &data), first);
        assert!(state.sides[0].compatible_hello);
        assert_eq!(state.sides[0].version, 0x301);
        data.push(0);
        assert_eq!(state.records(0, &data[first..]), 6);
        assert_eq!(state.sides[0].version, 2);
        assert!(state.sides[0].pending.is_empty());
    }

    #[test]
    fn final_ack_does_not_retire_a_partial_record() {
        let mut flow = crate::legacy::tcp_flow(443);
        flow.tcp_state = "closed";
        let mut packet = flow.endpoint_packet(false);
        packet.header = &[0; 20];
        packet.payload = b"part";
        let mut stream = crate::stream::Budget::default().stream();
        stream.accept(&packet);
        flow.streams[0] = Some(Box::new(stream));
        let state = State { packet_eof: [true; 2], inspected_eof: [true, false], ..Default::default() };
        let rules = [Rule::parse("alert tcp any any -> any any (flow:to_server; dsize:>0; sid:1;)").unwrap()];
        let group = Selection::from(&rules[..]);
        assert_eq!(state.pending_at_close(&flow, group), [false, true]);
        flow.streams[0] = None;
        assert_eq!(state.pending_at_close(&flow, group), [false; 2]);
    }

    #[test]
    fn server_depth_distinguishes_a_certificate_log_from_a_finished_track() {
        let mut flow = crate::legacy::established_tcp(443);
        flow.tcp_state = "closed";
        let start = flow.progress[1].isn().unwrap().wrapping_add(1);
        assert!(flow.progress[1].crosses_depth(start, 6, 5));
        let work = |s: &State| [0, 1].map(|dir| s.needs_eof(&flow, dir));
        let mut state = State { logged: true, ..Default::default() };
        state.sides[0].phase = Phase::Data;
        state.sides[0].data = true;
        state.sides[1].phase = Phase::Certificate;
        assert_eq!(work(&state), [true, true]);
        state.sides[1].phase = Phase::Data;
        assert_eq!(work(&state), [false, false]);
        state.inline = true;
        assert_eq!(work(&state), [false, false]);
        state.inspected_eof[1] = true;
        assert_eq!(work(&state), [true, false]);
    }

    #[test]
    fn fast_open_and_final_ack_have_directional_timeout_work() {
        let mut flow = crate::legacy::tcp_flow(443);
        flow.tcp_state = "syn_recv";
        flow.session.ignored_syn_data = true;
        let mut state = State::default();
        let work = |s: &State, flow: &Flow| [0, 1].map(|dir| s.needs_eof(flow, dir));
        assert_eq!(work(&state, &flow), [false, false]);
        state.inline = true;
        assert_eq!(work(&state, &flow), [true, true]);
        flow.tcp_state = "closed";
        flow.session.ignored_syn_data = false;
        for side in &mut state.sides { side.phase = Phase::Data; }
        assert_eq!(work(&state, &flow), [true, true]);
        state.inspected_eof[0] = true;
        assert_eq!(work(&state, &flow), [false, true]);
        state.inspected_eof = [false, true];
        assert_eq!(work(&state, &flow), [true, false]);
        state.sides[1].phase = Phase::Certificate;
        assert_eq!(work(&state, &flow), [true, true]);
        state.no_logger = true;
        assert_eq!(work(&state, &flow), [true, false]);
        state.no_logger = false;
        state.sides[1].phase = Phase::Data;
        state.inspected_eof = [false; 2];
        state.fatal_alert = true;
        assert_eq!(work(&state, &flow), [false, false]);
        state.inline = false;
        assert_eq!(work(&state, &flow), [false, false]);
        state.fatal_alert = false;
        state.sides[1].phase = Phase::Certificate;
        flow.reassembly_error = Some(crate::flow::ParserPolicy::Ignore);
        assert_eq!(work(&state, &flow), [true, true]);
        state.logged = true;
        assert_eq!(work(&state, &flow), [false, false]);
        state.data_at_close = true;
        assert_eq!(work(&state, &flow), [true, true]);
        state.inspected_eof = [false, true];
        state.packet_eof = [true; 2];
        let empty = Selection::from(&[] as &[Rule]);
        state.pending_inspection = Some(state.pending_at_close(&flow, empty));
        assert_eq!(work(&state, &flow), [true, true]);
        let rules = [Rule::parse("alert tcp any any -> any any (dsize:>0; sid:1;)").unwrap()];
        state.pending_inspection = Some(state.pending_at_close(&flow, Selection::from(&rules[..])));
        assert_eq!(work(&state, &flow), [true, false]);

        state.inline = true;
        state.fatal_alert = true;
        state.packet_eof[0] = false;
        assert_eq!(state.pending_at_close(&flow, empty), [true; 2]);
        flow.flags = [1; 2];
        assert_eq!(state.pending_at_close(&flow, empty), [false; 2]);
    }

    #[test]
    fn ssl2_compatibility_offer_is_not_the_server_version() {
        let mut state = State::default();
        let offer = [0x80, 7, 1, 3, 0, 0, 0, 0, 0];
        let reply = [0x80, 9, 4, 3, 0, 1, 0, 0, 0, 0, 0];
        assert_eq!(state.records(0, &offer), offer.len());
        assert_eq!(state.version(), "SSLv3");
        assert_eq!(state.records(1, &reply), reply.len());
        assert_eq!(state.version(), "SSLv2");
    }

    #[test]
    fn record_warning_repeats_until_fatal_error() {
        let mut state = State::default();
        let record = [25, 3, 1, 0, 1, 0];
        for version in [0x301, 0x302] {
            state.sides[1].version = version;
            assert_eq!(state.records(1, &record), record.len());
            assert!(state.sides.iter().all(|side| !side.stopped));
        }
        assert_eq!(state.sides[1].pending.len(), 2);
        assert!(state.sides[1].has_event(Diagnostic::INVALID_RECORD_TYPE));
        state.sides[1].version = 0x303;
        assert_eq!(state.records(1, &record), record.len());
        assert!(state.sides.iter().all(|side| side.stopped));
    }

    #[test]
    fn deliver_complete_handshakes_before_a_fragment() {
        let mut state = State::default();
        let record = [22, 3, 3, 0, 6, 12, 0, 0, 0, 14, 0];
        assert_eq!(state.records(1, &record), record.len());
        assert_eq!(state.current, 8);
        assert_eq!(state.sides[1].fragment, [14, 0]);
        let next = [22, 3, 3, 0, 2, 0, 0];
        assert_eq!(state.records(1, &next[..6]), 0);
        assert_eq!(state.current, 0);
        assert_eq!(state.records(1, &next), next.len());
        assert!(state.decided);
        assert!(state.sides[1].fragment.is_empty());
    }

    #[test]
    fn partial_handshake_releases_complete_records() {
        let mut state = State::default();
        for i in 0..5 {
            let mut record = vec![0; 517];
            record[..5].copy_from_slice(&[22, 3, 3, 2, 0]);
            if i == 0 { record[5..9].copy_from_slice(&[12, 0, 9, 252]); }
            assert_eq!(state.records(1, &record), record.len());
            assert_eq!(state.sides[1].fragment.len(), (i + 1) * 512 % 2560);
        }
        assert_eq!(state.current, 8);
        assert!(state.sides[1].fragment.is_empty());
    }

    #[test]
    fn handshake_test_tracks_the_most_recent_message() {
        let mut state = State::default();
        let test = HandshakeTest::parse("client_keyx | server_keyx").unwrap();
        state.handshake(0, &[1, 0, 0, 0]);
        assert!(!test.matches(&state));
        state.handshake(1, &[12, 0, 0, 0]);
        assert!(test.matches(&state));
        state.handshake(0, &[16, 0, 0, 0]);
        assert!(test.matches(&state));
        assert!(!HandshakeTest::parse("!client_keyx").unwrap().matches(&state));
        assert!(HandshakeTest::parse("client").is_err());
    }

    #[test]
    fn paired_rules_require_unambiguous_sides() {
        let parse = |body| Rule::parse(&format!("alert tls any any => any any ({body} sid:1;)"));
        assert!(parse(r#"tls.sni; content:"host"; tls.cert_serial:to_client; content:"A0:01";"#).is_ok());
        assert!(parse(r#"tls.sni; content:"host"; tls.cert_subject; content:"host";"#).is_err());
        assert!(parse(r#"tls.sni:to_client; content:"host";"#).is_err());
        assert!(parse(r#"ja3.string; content:"771"; tls.sni; content:"host";"#).is_err());
        let paired = parse(r#"tls.sni; content:"host"; ja3s.string; content:"771";"#);
        if cfg!(feature = "ja3") {
            assert!(paired.unwrap().uses_ja3());
        } else {
            assert!(paired.is_err());
        }
    }

    #[test]
    fn early_data_waits_for_the_server_hello() {
        let mut state = State { early_data: true, ..State::default() };
        let record = [23, 3, 3, 0, 1, 0];
        assert_eq!(state.records(0, &record), record.len());
        assert!(!state.decided && !state.sides[0].stopped);
        state.sides[1].random = Some(vec![0; 32]);
        assert_eq!(state.records(0, &record), record.len());
        assert!(state.decided && state.sides[0].data);
    }

    #[test]
    fn unsupported_handshakes_respect_sender_cipher_state_and_length() {
        let mut state = State::default();
        state.sides[0].version = 0x304;
        let change = [20, 3, 3, 0, 1, 1];
        let message = [22, 3, 3, 0, 9, 99, 0, 0, 1, 0, 13, 0, 0, 0];
        assert_eq!(state.records(0, &change), change.len());
        assert_eq!(state.records(0, &message), message.len());
        assert!(!state.sides[0].has_event(Diagnostic::INVALID_HANDSHAKE_MESSAGE));
        assert_eq!(state.records(1, &message), message.len());
        assert!(state.sides[1].has_event(Diagnostic::INVALID_HANDSHAKE_MESSAGE));
        assert!(state.requested);
    }

    #[test]
    fn incomplete_record_releases_only_the_header() {
        let mut state = State::default();
        let bytes = [21, 3, 3, 0, 2, 1, 0];
        for len in 1..bytes.len() {
            assert_eq!(state.feed(0, &bytes[..len], Default::default()), 0);
            assert_eq!(state.sides[0].partial_progress, len.min(5));
        }
        assert_eq!(state.feed(0, &bytes, Default::default()), bytes.len());
        assert_eq!(state.sides[0].partial_progress, 0);
    }

    #[test]
    fn partial_ssl2_progress_includes_the_message_type() {
        for (first, header) in [(0x80, 3), (0x40, 4)] {
            let mut state = State::default();
            let bytes = [first, 8, 0, 1, 0];
            for len in 1..=bytes.len() {
                assert_eq!(state.feed(0, &bytes[..len], Default::default()), 0);
                assert_eq!(state.sides[0].partial_progress, len.min(header));
            }
        }
    }

    #[test]
    fn split_encrypted_records_wait_for_the_body_in_frame_mode() {
        let mut state = State { frames: Some(Box::default()), ..State::default() };
        state.sides[1].random = Some(vec![0; 32]);
        let bytes = [23, 3, 3, 0, 2, 1, 2];
        assert_eq!(state.feed(1, &bytes[..6], Default::default()), 0);
        assert_eq!(state.sides[1].partial_progress, 6);
        assert_eq!(state.feed(1, &bytes, Default::default()), 7);
        assert_eq!(state.sides[1].partial_progress, 0);
        assert!(state.sides[1].data);
        assert!(!state.sides[1].stopped);
        assert_eq!(state.feed(1, &bytes, Default::default()), 7);
    }
}

#[cfg(test)]
mod versions;

#[cfg(test)]
mod phases;
