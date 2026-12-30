//! Native NFS request and response association over RPC.
pub mod frames;

include!("../rust/src/nfs/extent.rs");

#[allow(clippy::needless_return)]
mod detect {
    use super::types::{NfsProc2, NfsProc3, NfsProc4};
    use crate::uint::{detect_match_uint, detect_parse_uint_enum, detect_parse_uint_inclusive, DetectUintData};

    include!("../rust/src/nfs/conditions.rs");
}
use suricata_derive::EnumStringU32;

#[allow(dead_code, clippy::upper_case_acronyms, clippy::needless_return)]
mod types {
    use super::EnumStringU32;
    include!("../rust/src/nfs/types.rs");
}
#[allow(dead_code)]
#[path = "../rust/src/nfs/rpc_records.rs"]
mod rpc_records;
#[allow(dead_code)]
#[path = "../rust/src/nfs/nfs_records.rs"]
mod nfs_records;
#[allow(dead_code)]
#[path = "../rust/src/nfs/nfs2_records.rs"]
mod nfs2_records;
#[allow(dead_code)]
#[path = "../rust/src/nfs/nfs3_records.rs"]
mod nfs3_records;
#[allow(dead_code, clippy::enum_variant_names)]
#[path = "../rust/src/nfs/nfs4_records.rs"]
mod nfs4_records;

pub(crate) const INSPECT_MIN: usize = 32768;

use crate::decode::Protocol;
use crate::decoder_events::Wire;
use crate::detect::EnumString;
use crate::driver::{Replay, Sink, Stats};
use crate::filetracker::{Limits as QueueLimits, Queue};
use crate::flow::Flow;
use crate::rules::{Comparison, Rule, Selection};
use anyhow::{ensure, Context, Result};
use nfs3_records::*;
use nfs4_records::*;
use rpc_records::*;
pub(crate) use rpc_records::probe_rpc_reply;
use serde_json::{json, Value};
use std::{collections::{BTreeMap, VecDeque}, io, num::NonZeroUsize};
use types::*;

#[derive(Clone)]
pub struct Registration {
    pub ports: crate::app_proto::Probe,
    pub settings: Settings,
}

impl Registration {
    pub fn load(config: &BTreeMap<String, String>, midstream: bool) -> Result<[Option<Self>; 2]> {
        let [udp, tcp] = crate::config::transports(config, "nfs")?;
        if !udp.enabled() && !tcp.enabled() { return Ok([None, None]) }
        let shared = Settings::limits(config, udp.enabled(), tcp.enabled())?;
        let register = |mode: crate::config::ParserMode, tcp| -> Result<Option<Self>> {
            if !mode.enabled() { return Ok(None) }
            // Without midstream pickup the TCP parser registers directly
            // on 2049. UDP always consults the configured probing ports.
            let ports = if tcp && !midstream {
                crate::app_proto::Probe::load(&BTreeMap::new(), "nfs", "tcp", "2049")?
            } else {
                crate::app_proto::Probe::load(config, "nfs", if tcp { "tcp" } else { "udp" }, "2049")?
            };
            let settings = Settings { detect_only: mode == crate::config::ParserMode::Detect, ..shared };
            Ok(Some(Self { ports, settings }))
        };
        Ok([register(udp, false)?, register(tcp, true)?])
    }
}

#[derive(Clone, Copy)]
pub struct Settings {
    detect_only: bool,
    guess_tx: bool,
    limit: usize,
    requests: usize,
    names: NonZeroUsize,
    metadata: usize,
    read: u32,
    write: u32,
    queue_size: [usize; 2],
    queue_count: [usize; 2],
}

impl Settings {
    fn queue(self, dir: usize) -> QueueLimits {
        QueueLimits { bytes: self.queue_size[dir], chunks: self.queue_count[dir] }
    }

    // Compare the entire RPC record, including its four-byte marker.
    // The allowance covers the header before the metadata payload.
    fn metadata_exceeded(self, record_len: usize) -> bool {
        record_len > self.metadata.saturating_add(64)
    }

    fn body_limit(self) -> usize {
        if self.read as usize > MAX_BODY || self.write as usize > MAX_BODY {
            crate::stream::MAX_BUFFERED
        } else { MAX_BODY }
    }

    #[cfg(test)]
    fn load(config: &BTreeMap<String, String>) -> Result<Option<Self>> {
        let [_, tcp] = Registration::load(config, false)?;
        Ok(tcp.map(|r| r.settings))
    }

    fn limits(config: &BTreeMap<String, String>, udp: bool, tcp: bool) -> Result<Self> {
        let get = |key: &str| config.get(&format!("app-layer.protocols.nfs.{key}")).map(String::as_str);

        // Registration order matters. TCP sets both map capacities and
        // UDP sets the transaction limit, each shared by both parsers.
        let capacity = |key: &str| -> Result<NonZeroUsize> {
            let default = NonZeroUsize::new(512).unwrap();
            let Some(value) = get(key).filter(|_| tcp) else { return Ok(default) };
            let suffix = match value.parse::<usize>() {
                Ok(0) => ", must be >0",
                Ok(n) => return Ok(NonZeroUsize::new(n).unwrap()),
                Err(_) => "",
            };
            crate::rules::log_load(config, &format!("Error: nfs: Invalid {key} value{suffix}"))?;
            Ok(default)
        };
        let requests = capacity("max-requests")?.get();
        let names = capacity("max-names")?;

        // Each enabled transport also reads the same size and queue
        // limits. Retain defaults on error, including checked overflows.
        let mut diagnostics = String::new();
        let mut parse = |key: &str, default| {
            let Some(value) = get(key) else { return default };
            let parsed = if key.ends_with("-cnt") {
                value.parse::<u32>().ok().map(u64::from)
            } else {
                crate::conf::get_memval(value).ok()
            };
            if let Some(n) = parsed.and_then(|v| u32::try_from(v).ok()) { return n }
            let suffix = if parsed.is_some() { " (too large)" } else { "" };
            diagnostics.push_str(&format!("Error: nfs: Invalid {key} value{suffix}\n"));
            default
        };
        let read_queue = parse("max-read-queue-size", 64 << 20) as usize;
        let read_count = parse("max-read-queue-cnt", 64) as usize;
        let write_queue = parse("max-write-queue-size", 64 << 20) as usize;
        let write_count = parse("max-write-queue-cnt", 64) as usize;
        let write = parse("max-write-size", MAX_BODY as u32);
        let read = parse("max-read-size", MAX_BODY as u32);
        let metadata = parse("max-metadata-size", MAX_BODY as u32) as usize;
        if tcp && !diagnostics.is_empty() { crate::rules::log_load(config, &diagnostics)?; }
        let mut limit = 1024;
        if udp {
            if let Some(value) = get("max-tx") {
                if let Ok(n) = value.parse::<NonZeroUsize>() {
                    limit = n.get();
                } else {
                    crate::rules::log_load(config, "Error: nfs: Invalid value for nfs.max-tx")?;
                }
            }
            if !diagnostics.is_empty() { crate::rules::log_load(config, &diagnostics)?; }
        }
        Ok(Self {
            detect_only: false,
            guess_tx: crate::config::flag(config, "detect.guess-applayer-tx", false),
            limit, requests, names,
            queue_size: [write_queue, read_queue],
            queue_count: [write_count, read_count],
            metadata: if metadata == 0 { MAX_BODY } else { metadata },
            read: if read == 0 { u32::MAX } else { read },
            write: if write == 0 { u32::MAX } else { write },
        })
    }
}

pub enum Field {
    Version(Comparison),
    Procedure(detect::DetectNfsProcedureData),
    Event(String),
}

impl Field {
    pub fn parse(key: &str, value: &str) -> Result<Self> {
        if key == "app-layer-event" {
            let name = value.strip_prefix("nfs.").unwrap_or_default();
            ensure!(matches!(name, "malformed_data" | "non_existing_version" | "unsupported_version" | "too_many_transactions" | "read_queue_size_exceeded" |
                "read_queue_cnt_exceeded" | "write_queue_size_exceeded" | "write_queue_cnt_exceeded" |
                "write_request_too_large" | "read_response_too_large" | "truncated_file_data"),
                "unknown NFS event {value}");
            return Ok(Self::Event(name.to_owned()))
        }
        if key != "nfs_procedure" {
            return Ok(Self::Version(crate::uint::detect_parse_uint_inclusive::<u32>(value).ok().context("invalid NFS version")?.1.widen()))
        }
        Ok(Self::Procedure(detect::nfs_procedure_parse_aux(value).context("invalid NFS procedure")?))
    }

    pub fn matches(&self, tx: &Transaction) -> bool {
        match self {
            Self::Version(c) => c.matches(tx.version.into()),
            Self::Procedure(c) => detect::nfs_procedure_match_val(tx.proc, tx.version as u16, c),
            Self::Event(name) => tx.error == Some(name.as_str()),
        }
    }
}

#[derive(Default)]
pub struct Transaction {
    bits: crate::hooks::Bits,
    pub id: u64,
    xid: u32,
    version: u32,
    log_version: Option<u32>,
    gss: Option<(u32, u32)>,
    proc: u32,
    handle: Vec<u8>,
    pub name: Vec<u8>,
    pub stored: Option<crate::ranges::Stored>,
    reserved: Option<u64>,
    read_file_pending: bool,
    write_file_pending: bool,
    rejected_read: bool,
    logged: bool,
    pub hashes: bool,
    pub magic: Option<String>,
    offset: u64,
    replied: bool,
    pub(crate) file_logged: bool,
    file_released: bool,
    rename: Option<Vec<u8>>,
    pub rpc: Value,
    status: u32,
    pub data: Option<Vec<u8>>,
    pub last: bool,
    chunks: u32,
    queued: Queue,
    read_offsets: BTreeMap<u32, u64>,
    read_consumed: bool,
    read_closing: bool,
    last_xid: Option<u32>,
    pub truncated: bool,
    partial_terminal: bool,
    queue_closed: bool,
    error: Option<&'static str>,
    errors_logged: u8,
    repeated_errors: u8,
    inspected: bool,
    pub(crate) data_ready: bool,
    done: bool,
    hooks: crate::hooks::Transaction,
    pub(crate) policy: crate::firewall::MessageStatus,
    write_response: bool,
}

impl Transaction {
    fn inspect_rule(&self, flow: &mut Flow, reverse: bool, packet: (Option<Wire>, &[u8]),
                    rule: &Rule, counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
        let (wire, payload) = packet;
        if rule.matches_nfs(flow, self, reverse, payload) &&
                rule.scoped_alert(flow, reverse, counts, (self.id - 1) as usize, &self.bits) {
            output.nfs(Event { flow, wire, payload, tx: self, number: wire.map(|w| w.number),
                reverse, rule: Some(rule), file: false })?;
        }
        Ok(())
    }

    fn request_ready(&self) -> bool {
        self.id != 0 && !self.logged && !self.inspected && self.error.is_none() &&
            !self.write() && !self.is_read()
    }

    pub fn is_read(&self) -> bool { nfs_is_read(self.version as u16, self.proc) }

    fn write(&self) -> bool { self.version != 2 && nfs_is_write(self.version as u16, self.proc) }

    // A file transaction can span many RPC requests and replies. The
    // last read completes both sides. A stable write may finish just
    // the request, while the transaction still awaits a commit.
    pub(crate) fn progress(&self, dir: usize) -> bool {
        if self.error.is_some() && self.done { return true }
        if self.is_read() { return self.last }
        if self.write() {
            // A terminal WRITE on an open file completes the reply
            // side. Only a new or continued record closes the request.
            return if dir == 0 { self.last && (!self.write_response || self.done) }
                else { self.write_response }
        }
        dir == 0 || self.done
    }

    fn procedure(&self) -> String {
        match self.log_version.unwrap_or(self.version) {
            0 | 2 => NfsProc2::from_u(self.proc).map(|v| v.to_str()),
            3 => NfsProc3::from_u(self.proc).map(|v| v.to_str()),
            _ => NfsProc4::from_u(self.proc).map(|v| v.to_str()),
        }.map(str::to_ascii_uppercase).unwrap_or_else(|| self.proc.to_string())
    }

    pub fn metadata(&self) -> Value {
        let proc = self.procedure();
        let file = self.log_version != Some(0) && matches!(proc.as_str(), "READ" | "WRITE");
        let mut value = json!({"version":self.log_version.unwrap_or(self.version),"procedure":proc,"id":self.id,
            "filename":String::from_utf8_lossy(&self.name),"file_tx":!self.rejected_read && (self.is_read() || self.write()),"type":"response",
            "status":nfs3_status_string(self.status)});
        if !self.handle.is_empty() {
            let crc = crc::Crc::<u32>::new(&crc::CRC_32_ISO_HDLC).checksum(&self.handle);
            value["hhash"] = json!(format!("{crc:x}"));
        }
        if self.rejected_read {
            value["read"] = json!({"first":false,"last":false});
        } else if self.version == 2 && self.proc == NfsProc2::WRITE as u32 {
            value["write"] = json!({"first":false,"last":false});
        } else if file {
            let last = self.last || self.partial_terminal;
            let xid = if last {
                self.last_xid.unwrap_or(if self.error.is_none() { self.xid } else { 0 })
            } else { 0 };
            value[proc.to_ascii_lowercase()] = json!({"first":true, "last":last, "last_xid":xid, "chunks":self.chunks});
        }
        if let Some(name) = &self.rename { value["rename"] = json!({"from":String::from_utf8_lossy(&self.name),"to":String::from_utf8_lossy(name)}); }
        value
    }

    // Only contiguous data belongs in fileinfo and the file store. The
    // pending map and the contiguous prefix share the same flow budget.
    fn append(&mut self, offset: u64, bytes: &[u8], settings: Settings, retained: &mut usize)
            -> Result<(), &'static str> {
        let dir = usize::from(self.is_read());
        let pos = self.data.as_ref().map_or(0, Vec::len) as u64;
        if self.queue_closed { return Ok(()) }
        if bytes.is_empty() { return Ok(()) }
        if offset > pos {
            self.queued.check(self.is_read(), settings.queue(dir), offset, bytes.len())?;
        }
        let mut prefix = self.data.take().unwrap_or_default();
        let result = self.queued.append(&mut prefix, offset, bytes, retained, settings.body_limit());
        if !prefix.is_empty() { self.data = Some(prefix); }
        if result.is_err() { self.truncated = true; }
        result
    }

    pub(crate) fn packet_file(&self) -> Option<&[u8]> {
        if self.file_released || !self.has_file() { return None }
        Some(self.data.as_deref().unwrap_or_default())
    }

    // Opening a sparse file creates a file tracker even when no
    // contiguous prefix is available for inspection or hashing yet.
    // Transaction eviction closes the file on the request packet.
    // Its bytes remain available for inspection on the response side.
    fn evicted_read(&self) -> bool {
        self.error == Some("too_many_transactions") && self.is_read() && self.has_file()
    }

    fn has_file(&self) -> bool { self.data.is_some() || !self.queued.is_empty() }

    // Multiple RPC records in one stream delivery can each report a
    // queue rejection on the same file. Keep the decoder's event cap.
    fn queue_error(&mut self, error: &'static str) {
        if self.error == Some(error) {
            self.repeated_errors = self.repeated_errors.saturating_add(1);
        }
        self.error = Some(error);
    }

    // Keep only the acknowledged prefix of an interrupted reply. A
    // later continuation must never append to another transaction.
    fn evict_read(&mut self, xid: u32, bytes: &[u8], deliveries: u32, settings: Settings,
                  retained: &mut usize) {
        let Ok((_, reply)) = parse_rpc_reply(bytes, false) else { return };
        if reply.hdr.xid != xid { return }
        let Ok((_, read)) = parse_nfs3_reply_read(reply.prog_data, false) else { return };
        let offset = self.read_offsets.get(&xid).copied().unwrap_or(self.offset);
        if self.append(offset, read.data, settings, retained).is_ok() { self.chunks += deliveries.max(1); }
        self.last = read.eof;
        self.last_xid = Some(xid);
    }

    // An outstanding reply on an already closed file still counts at
    // header delivery. Its remaining bytes must not reopen the file.
    fn late_read(&mut self, xid: u32, eof: bool) -> bool {
        if !self.read_file_pending || !self.last { return false }
        self.chunks += 1;
        if eof { self.last_xid = Some(xid); }
        self.read_offsets.remove(&xid);
        self.read_consumed |= self.xid == xid;
        true
    }

    // RPC request tracking outlives the file. Retain outstanding XIDs
    // without a file body or a visible transaction until a reply arrives.
    fn retain_reads(&mut self) -> bool {
        if !self.read_consumed { self.read_offsets.insert(self.xid, self.offset); }
        let Some((xid, offset)) = self.read_offsets.pop_first() else { return false };
        *self = Self {
            xid, offset, version: self.version, proc: self.proc, gss: self.gss,
            handle: std::mem::take(&mut self.handle), name: std::mem::take(&mut self.name),
            read_offsets: std::mem::take(&mut self.read_offsets),
            rpc: json!({"xid":xid, "auth_type": "NULL", "status": "ACCEPTED"}),
            ..Default::default()
        };
        true
    }

    fn reject_read_size(&mut self, last_id: &mut u64) {
        // A READ can still be waiting for a transaction ID at the
        // first reply. A rejected response must be logged even when
        // no file data was accepted.
        if self.id == 0 {
            *last_id += 1;
            self.id = *last_id;
        }
        self.truncated |= self.has_file();
        self.reject("read_response_too_large");
    }

    fn reject(&mut self, error: &'static str) {
        self.error = Some(error);
        self.done = true;
        self.last = self.is_read();
        if self.version == 4 {
            self.rpc = json!({"xid":self.xid,"auth_type":"NULL","status":"ACCEPTED"});
            if error == "malformed_data" { self.handle.clear(); }
            self.name.clear();
        }
    }

    fn request(&mut self, d: &[u8], settings: Settings, complete: bool) -> Option<()> {
        match self.version {
            2 => {
                if self.proc == NfsProc2::RENAME as u32 {
                    self.rename = Some(Vec::new());
                } else if self.is_read() {
                    let (_, request) = nfs2_records::parse_nfs2_request_read(d).ok()?;
                    self.offset = request.offset.into();
                    self.handle = request.handle.value.to_vec();
                    self.rpc = json!({"xid":self.xid,"auth_type":"NULL","status":"ACCEPTED"});
                }
            }
            3 => {
                match NfsProc3::from_u(self.proc)? {
                    NfsProc3::LOOKUP => {
                        let (_, v) = parse_nfs3_request_lookup(d).ok()?;
                        self.name = v.name_vec;
                        return Some(())
                    }
                    NfsProc3::MKDIR => self.name = parse_nfs3_request_mkdir(d).ok()?.1.name_vec,
                    NfsProc3::RMDIR => self.name = parse_nfs3_request_rmdir(d).ok()?.1.name_vec,
                    NfsProc3::CREATE => {
                        let (_, v) = parse_nfs3_request_create(d).ok()?;
                        self.name = v.name_vec;
                    }
                    NfsProc3::REMOVE => self.name = parse_nfs3_request_remove(d).ok()?.1.name_vec,
                    NfsProc3::RENAME => {
                        let (_, v) = parse_nfs3_request_rename(d).ok()?;
                        self.name = v.from_name_vec;
                        self.rename = Some(v.to_name_vec);
                    }
                    NfsProc3::WRITE => {
                        let (_, v) = parse_nfs3_request_write(d, complete).ok()?;
                        if v.count > settings.write {
                            self.handle = v.handle.value.to_vec();
                            self.reject("write_request_too_large");
                            return Some(())
                        }
                        self.offset = v.offset;
                        self.data = Some(v.file_data.to_vec());
                        self.last = v.stable == 2;
                    }
                    NfsProc3::READ => self.offset = parse_nfs3_request_read(d).ok()?.1.offset,
                    NfsProc3::GETATTR | NfsProc3::ACCESS | NfsProc3::READDIRPLUS => {}
                    _ => return Some(()),
                }
                self.handle = parse_nfs3_handle(d).ok()?.1.value.to_vec();
            }
            4 if self.proc == 1 => {
                use Nfs4RequestContent::*;
                let compound = match parse_nfs4_request_compound(d) {
                    Ok((_, compound)) => compound,
                    // Assigned operations without a decoder are legal.
                    Err(nom7::Err::Error(e)) if e.code == nom7::error::ErrorKind::Tag => return Some(()),
                    Err(_) => return None,
                };
                for command in compound.commands {
                    match command {
                        PutFH(h) => self.handle = h.value.to_vec(),
                        Open(op) => self.name = op.filename.to_vec(),
                        Lookup(op) => self.name = op.filename.to_vec(),
                        Remove(name) => {
                            self.proc = NfsProc4::REMOVE as u32;
                            self.handle.clear();
                            self.name = name.to_vec();
                        }
                        Create(op) if !self.handle.is_empty() => {
                            self.proc = NfsProc4::CREATE as u32;
                            self.name = op.filename.to_vec();
                        }
                        Read(r) => {
                            self.offset = r.offset;
                            self.proc = NfsProc4::READ as u32;
                        }
                        Write(w) => {
                            self.proc = NfsProc4::WRITE as u32;
                            if w.write_len > settings.write { self.reject("write_request_too_large"); break }
                            self.offset = w.offset;
                            self.data = Some(w.data.to_vec());
                            self.last = w.stable == 2;
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
        Some(())
    }
}

#[derive(Clone, Copy)]
pub struct Event<'a> {
    pub wire: Option<Wire<'a>>,
    pub payload: &'a [u8],
    pub flow: &'a Flow,
    pub number: Option<u64>,
    pub reverse: bool,
    pub tx: &'a Transaction,
    pub rule: Option<&'a Rule>,
    pub file: bool,
}

struct Request {
    xid: u32,
    version: u32,
    procedure: u32,
    opaque: bool,
}

enum Inspection<'a> {
    Packet(crate::driver::MessagePacket<'a>, Wire<'a>, bool),
    RequestEof,
    Finish(bool, &'a [&'a Rule]),
}

#[derive(Default)]
pub struct State {
    settings: Option<Settings>,
    frames: Option<Box<frames::Frames>>,
    updates: crate::hooks::Updates,
    parsed: Option<usize>,
    established_version: u32,
    pub(crate) stopped: bool,
    parser_error: bool,
    passive: bool,
    response_probed: bool,
    closing: bool,
    release_reads: bool,
    detection_disabled: bool,
    grouped: [bool; 2],
    logging: bool,
    incomplete_at_close: [bool; 2],
    inspected_through: [u64; 2],
    retired_gap: bool,
    payload: [Vec<u8>; 2],
    pending: VecDeque<Transaction>,
    // A reply may retire the transaction before the packet queue is
    // written. Hold it only through that queue, including any file.
    retired: Option<Box<Transaction>>,
    pub(crate) active: bool,
    drained: bool,
    request_eof: bool,
    names: Option<lru::LruCache<Vec<u8>, Vec<u8>>>,
    // A file transaction can span many RPC calls. Keep the outstanding
    // XIDs independently of the first and last XID exposed in EVE.
    requests: VecDeque<Request>,
    skip: [usize; 2],
    resync: [bool; 2],
    partial: [Option<u32>; 2],
    at_depth: [bool; 2],
    partial_len: [usize; 2],
    // A partial WRITE tracks file offsets separately from the bytes
    // consumed on the TCP stream, which include RPC and XDR headers.
    partial_write_data: usize,
    // One inspection request per completed file direction. A file
    // transaction may stay open long after an individual RPC ends.
    file_raw: [bool; 2],
    deliveries: [u32; 2],
    pub detected: bool,
    id: u64,
    retained: usize,
}

// File bodies waiting for inspection share one per-flow budget.
const MAX_BODY: usize = 16 * 1024 * 1024;

impl State {
    pub(crate) fn guess(&self, id: u64) -> Option<&Transaction> {
        self.retired.as_deref().filter(|tx| tx.id == id + 1)
            .or_else(|| self.pending.iter().find(|tx| tx.id == id + 1))
    }

    // A file transaction can stay open past later, unrelated RPCs.
    // Each direction stops at its first incomplete transaction.
    pub(crate) fn inspected(&self, dir: usize) -> u64 {
        self.pending.iter().filter(|tx| tx.id != 0 && !tx.progress(dir))
            .map(|tx| tx.id - 1).min().unwrap_or(self.id)
    }

    fn uninspected(&self, dir: usize) -> bool {
        !self.at_depth[dir] && (self.incomplete_at_close[dir] ||
            self.retired_gap && self.inspected_through[dir] < self.id ||
            self.pending.iter().any(|tx| tx.id != 0 && (!tx.progress(dir) ||
                // A READ reply can create and complete a file in one
                // packet. Until the other direction actually inspects
                // it, completion alone cannot move that cursor.
                !self.detection_disabled && tx.read_file_pending && tx.id > self.inspected_through[dir])))
    }

    pub(crate) fn pending_log(&self, dir: usize) -> bool {
        self.logging && self.uninspected(1 - dir)
    }

    pub(crate) fn unfinished(&self, dir: usize) -> bool {
        // Without detection, cleanup advances both cursors together.
        // Loggers can catch up on the closing ACK even if inspection
        // stopped earlier. Packet guessing uses only inspection progress.
        let held = self.logging && self.pending.iter().any(|tx| tx.id != 0 && !tx.bits.log_enabled());
        self.uninspected(dir) || (self.detection_disabled || !self.grouped[dir] || held) && self.uninspected(1 - dir) ||
            self.logging && (self.retired_gap ||
                self.pending.iter().any(|tx| tx.id != 0 && !tx.logged && !tx.done))
    }

    fn remember(&mut self, handle: &[u8], name: &[u8], capacity: NonZeroUsize) {
        // A failed LOOKUP can still supply a zero-length handle. It
        // occupies a cache slot even though it has no hhash in EVE.
        if handle.len() > 128 || name.len() > 255 { return }
        let names = self.names.get_or_insert_with(|| {
            // Set a bound without reserving every slot up front.
            let mut cache = lru::LruCache::unbounded();
            cache.resize(capacity);
            cache
        });
        names.put(handle.to_vec(), name.to_vec());
    }

    fn filename(&mut self, handle: &[u8]) -> Option<&Vec<u8>> {
        self.names.as_mut()?.get(handle)
    }

    // The original engine tests the active list before inserting the
    // new transaction. Keep an evicted entry until detection and logging
    // have seen its final partial file and anomaly on this packet.
    fn enqueue(&mut self, tx: Transaction, settings: Settings) {
        if tx.id == 0 {
            if self.pending.iter().filter(|t| t.id == 0 && !t.done).count() >= settings.requests {
                if let Some(old) = self.pending.iter_mut().find(|t| t.id == 0 && !t.done) { old.done = true; }
            }
        } else if self.pending.len() > settings.limit &&
                self.pending.iter().filter(|t| t.id != 0).count() > settings.limit {
            // NFSState::new_tx counts every allocated transaction,
            // including closed files still awaiting peer inspection.
            // Requests that have no transaction ID use their own cap.
            if let Some(old) = self.pending.iter_mut().find(|t| t.id != 0 && !t.done) {
                old.done = true;
                old.truncated = true;
                old.error = Some("too_many_transactions");
            }
        }
        self.pending.push_back(tx);
    }

    fn call(&mut self, mut req: RpcPacket, record_len: usize, complete: bool, settings: Settings) -> bool {
        // Once RPC has selected the NFS parser, auxiliary programs on
        // the same connection also consume transaction IDs (e.g. NFS ACL).
        if req.hdr.msgtype != 0 || req.rpcver != 2 || (!self.detected && req.program != 100003) || !(2..=4).contains(&req.progver) {
            return complete
        }
        self.detected = true;
        if complete && req.progver == 3 && self.partial[0] != Some(req.hdr.xid) {
            self.established_version = 3;
        }
        if settings.detect_only || self.partial[0] != Some(req.hdr.xid) &&
                self.pending.iter().any(|tx| !tx.done && tx.xid == req.hdr.xid) {
            return complete
        }
        let mut tx = Transaction { version: req.progver, proc: req.procedure, xid: req.hdr.xid,
            rpc: json!({"xid":req.hdr.xid,"status":"ACCEPTED","auth_type":rpc_auth_type_string(req.creds_flavor)}),
            ..Default::default() };
        match req.creds {
            RpcRequestCreds::Unix(c) => {
                tx.rpc["creds"] = json!({"machine_name":String::from_utf8_lossy(c.machine_name_buf),"uid":c.uid,"gid":c.gid});
            }
            RpcRequestCreds::GssApi(c) if req.progver == 4 && req.procedure == 1 => {
                tx.gss = Some((c.procedure, c.service));
                match gss_compound_scan_data(tx.gss, req.prog_data) {
                    GssCompoundScan::Compound(data) => req.prog_data = data,
                    GssCompoundScan::Opaque => return true,
                    GssCompoundScan::EnvelopeIncomplete if !complete => return false,
                    _ => tx.reject("malformed_data"),
                }
            }
            _ => {}
        }
        // A COMMIT closes the existing write transfer, with its own XID
        // for the acknowledgement, without allocating a new transaction.
        if tx.version == 3 && tx.proc == NfsProc3::COMMIT as u32 {
            if !complete { return false }
            if let Ok((_, commit)) = parse_nfs3_request_commit(req.prog_data) {
                if let Some(file) = self.pending.iter_mut().find(|p| p.version == 3 &&
                        p.write() && !p.last && !p.done && p.handle == commit.handle.value) {
                    file.hooks.update();
                    file.chunks += 1;
                    file.last = true;
                    file.last_xid = Some(tx.xid);
                    file.truncated |= !file.queued.is_empty();
                }
            }
            return true
        }
        let mut write_complete = false;
        if tx.version == 3 && tx.write() {
            if let Ok((_, write)) = parse_nfs3_request_write(req.prog_data, false) {
                if write.count == 0 { return true }
                // A continuation can finish the file before the XDR pad
                // or other trailing bytes of this RPC record arrive.
                write_complete = self.partial[0] == Some(tx.xid) &&
                    write.file_data.len() == write.file_len as usize;
                let extent = 24u32.saturating_add(write.handle.len).saturating_add(write.file_len);
                if extent > req.prog_data_size && complete {
                    self.malformed();
                    return true
                }
                if extent > req.prog_data_size || write.count > settings.write {
                    tx.rpc = json!({"xid":tx.xid,"auth_type":"NULL","status":"ACCEPTED"});
                    tx.handle = write.handle.value.to_vec();
                    tx.reject(if extent > req.prog_data_size { "malformed_data" } else { "write_request_too_large" });
                }
            }
        }
        if tx.done {
            // A rejected chunk consumes the rest of this RPC record.
        } else if !complete && !write_complete {
            if tx.version == 3 && tx.write() {
                if req.hdr.frag_len < 508 { return false }
                let write = match parse_nfs3_request_write(req.prog_data, false) {
                    Ok((_, write)) => write,
                    Err(nom7::Err::Incomplete(_)) => return false,
                    Err(_) => { self.malformed(); return true }
                };
                if write.file_len > settings.write { return false }
                // The partial parser has accepted this entire prefix, even
                // when the only missing bytes are trailing XDR padding.
                self.partial_len[0] = record_len;
                if write.file_data.len() >= write.file_len as usize { return false }
                let continuing = self.partial[0] == Some(tx.xid);
                let seen = if continuing { self.partial_write_data } else { 0 };
                let header = req.prog_data.len() - write.file_data.len();
                let add = chunk_queue_add(record_tail(req.prog_data_size, header + seen),
                    write.file_data.len().saturating_sub(seen), record_tail(write.file_len, seen)) as usize;
                let index = self.pending.iter().position(|p| p.version == 3 &&
                    p.write() && !p.last && !p.done && p.handle == write.handle.value);
                let index = if let Some(i) = index { i } else if !continuing {
                    // Opening the file precedes the rest of the RPC record.
                    // An interrupted write still has a transaction and can
                    // close an empty sparse file at depth or shutdown.
                    self.id += 1;
                    tx.id = self.id;
                    tx.rpc = json!({"xid":tx.xid,"auth_type":"NULL","status":"ACCEPTED"});
                    tx.offset = write.offset;
                    tx.handle = write.handle.value.to_vec();
                    if let Some(name) = self.filename(&tx.handle) { tx.name.clone_from(name); }
                    tx.data = Some(Vec::new());
                    self.enqueue(tx, settings);
                    self.pending.len() - 1
                } else {
                    // The original file was retired between deliveries.
                    return false
                };
                {
                    let file = &mut self.pending[index];
                    let ahead = write.offset > file.data.as_ref().map_or(0, Vec::len) as u64;
                    if ahead {
                        if let Err(error) = file.queued.check(false, settings.queue(0), write.offset, seen + add) {
                            file.error = Some(error);
                            if continuing {
                                self.partial[0] = None;
                                file.truncated = true;
                                file.queue_closed = true;
                            }
                            return true
                        }
                    }
                    // In-order bytes are visible on the next inspection.
                    // Queue::append skips this prefix when the complete
                    // record arrives, so memory is charged only once.
                    if !ahead {
                        if let Some(prefix) = write.file_data.get(..seen + add) {
                            if let Err(error) = file.append(write.offset, prefix, settings, &mut self.retained) {
                                file.error = Some(error);
                            }
                        }
                    }
                    if !continuing && file.xid != req.hdr.xid { file.chunks += 1; }
                    if !continuing || add != 0 { file.hooks.update(); }
                    // A terminal header on an existing file releases
                    // the reply side even for an in-order extension.
                    if write.stable == 2 && file.xid != req.hdr.xid {
                        self.file_raw[1] |= !continuing;
                    }
                    if ahead && write.stable == 2 && file.xid != req.hdr.xid {
                        file.write_response = true;
                        file.partial_terminal = true;
                        file.last_xid = Some(req.hdr.xid);
                        file.truncated = true;
                    }
                }
                self.partial[0] = Some(req.hdr.xid);
                if !continuing { self.deliveries[0] = 1; }
                else if add != 0 { self.deliveries[0] += 1; }
                self.partial_write_data = seen + add;
                return false
            }
            if tx.version != 4 { return false }
            match scan_nfs4_request_compound_write_len(req.prog_data, settings.write) {
                Nfs4CompoundScan::Oversized(_) => {
                    // EVE uses the connection version, which stays zero
                    // until an RPC reply establishes it. The transaction
                    // still carries the WRITE opcode for rule inspection.
                    tx.proc = NfsProc4::WRITE as u32;
                    tx.log_version = Some(self.established_version);
                    tx.reject("write_request_too_large");
                }
                Nfs4CompoundScan::Malformed => tx.reject("malformed_data"),
                _ => return false,
            }
        } else if tx.request(req.prog_data, settings, complete).is_none() {
            if tx.version == 4 && matches!(scan_nfs4_request_compound_write_len(req.prog_data, settings.write),
                    Nfs4CompoundScan::Oversized(_)) {
                tx.proc = NfsProc4::WRITE as u32;
                tx.reject("write_request_too_large");
            } else if tx.version == 3 && tx.write() {
                // A WRITE without a usable file extent cannot create a
                // file transaction. Report it on the active RPC instead.
                self.malformed();
                return true
            } else {
                tx.reject("malformed_data");
            }
        }
        // Refresh recency on each call, including calls extending an
        // existing file. An operation without a handle has no lookup.
        if tx.name.is_empty() && !tx.handle.is_empty() {
            if let Some(name) = self.filename(&tx.handle) { tx.name.clone_from(name); }
        }
        if tx.is_read() && !tx.done {
            if let Some(file) = self.pending.iter_mut().find(|p| p.version == tx.version && p.is_read() &&
                    !p.read_closing && !p.last && !p.done && p.handle == tx.handle) {
                file.hooks.update();
                if file.read_offsets.len() < settings.requests {
                    file.read_offsets.insert(tx.xid, tx.offset);
                }
                return true
            }
        }
        if tx.write() && !tx.done {
            tx.rpc = json!({"xid":tx.xid,"auth_type":"NULL","status":"ACCEPTED"});
            let bytes = tx.data.take().unwrap_or_default();
            let split = self.partial[0].take() == Some(tx.xid);
            if let Some(file) = self.pending.iter_mut().find(|p| p.version == tx.version && p.write() &&
                    !p.last && !p.done && p.handle == tx.handle) {
                let pos = file.data.as_ref().map_or(0, Vec::len) as u64;
                let covered = tx.offset < pos && bytes.len() as u64 <= pos - tx.offset;
                file.hooks.update();
                file.partial_terminal = false;
                match file.append(tx.offset, &bytes, settings, &mut self.retained) {
                    Err(error) => {
                        file.error = Some(error);
                        if split {
                            file.truncated = true;
                            file.queue_closed = true;
                        }
                    }
                    Ok(()) => {
                        file.chunks += if split { self.deliveries[0].max(1) } else { 1 };
                        if tx.last {
                            file.last = true;
                            // NFSv3 signals the request when the final
                            // continuation arrives. A complete file
                            // extension signals the reply immediately.
                            if tx.version == 3 {
                                if split { self.file_raw[0] = true; }
                                else { self.file_raw[1] = true; }
                            }
                            file.write_response |= !split;
                            file.last_xid = Some(tx.xid);
                            file.truncated |= covered || !file.queued.is_empty();
                            file.done = split && file.xid != tx.xid;
                        }
                    }
                }
                return true
            }
            tx.chunks = if split { self.deliveries[0] } else { 0 };
            if let Err(error) = tx.append(tx.offset, &bytes, settings, &mut self.retained) {
                tx.error = Some(error);
                tx.done = !split;
                if split {
                    tx.data = Some(Vec::new());
                    tx.chunks = 0;
                    tx.queue_closed = true;
                    tx.truncated = true;
                }
            }
            self.file_raw[0] |= tx.version == 3 && tx.last;
            tx.truncated |= tx.last && !tx.queued.is_empty();
        }
        if tx.is_read() && (tx.version != 3 || self.pending.iter().any(|p| p.is_read() &&
                p.version == tx.version && (p.read_closing && !p.done || p.read_file_pending) && p.handle == tx.handle)) {
            // Only v3 allocates a READ transaction on the request.
            // A request made while the old file awaits its final bytes
            // has an RPC association, but no new tracker until the reply.
        } else if tx.version == 4 && tx.proc <= 1 && tx.error.is_none() {
            // Keep the RPC association even when no operation generated a
            // transaction. A reply can supply GETFH, READ or a parse error.
        } else {
            self.id += 1;
            tx.id = self.id;
        }
        self.enqueue(tx, settings);
        true
    }

    fn reply(&mut self, reply: RpcReplyPacket, complete: bool, settings: Settings) -> bool {
        if reply.hdr.msgtype != 1 { return complete }
        let Some(index) = self.pending.iter().position(|tx| (!tx.done || tx.read_file_pending) && ((!tx.read_consumed && tx.xid == reply.hdr.xid) ||
            tx.last_xid == Some(reply.hdr.xid) || tx.read_offsets.contains_key(&reply.hdr.xid))) else {
            // The RPC header identifies an unassociated response. There
            // is no file or metadata consumer for the remaining record.
            return true
        };
        let tx = &mut self.pending[index];
        if !tx.write() { tx.hooks.update(); }
        if complete && self.established_version == 0 { self.established_version = tx.version; }
        if tx.version == 4 && tx.proc == 0 {
            tx.done = complete;
            return complete
        }
        let d = match gss_compound_scan_data(tx.gss, reply.prog_data) {
            GssCompoundScan::Compound(data) => data,
            GssCompoundScan::Opaque => { tx.done = true; return true }
            GssCompoundScan::EnvelopeIncomplete if !complete => return false,
            _ => {
                if tx.id == 0 {
                    self.id += 1;
                    tx.id = self.id;
                    tx.proc = 1;
                    tx.reject("malformed_data");
                }
                tx.error = Some("malformed_data");
                tx.done = true;
                return true
            }
        };
        // Once the whole READ extent has arrived the file is complete.
        // XDR fill and other bytes left in the record can arrive later.
        let read3 = (tx.version == 3 && tx.is_read()).then(|| parse_nfs3_reply_read(d, complete));
        if !complete {
            if tx.version == 3 && !tx.is_read() {
                let metadata = matches!(tx.proc, 3 | 8 | 17);
                if !metadata || settings.metadata_exceeded(reply.hdr.frag_len as usize + 4) {
                    return true
                }
            }
            if let Some(parsed) = &read3 {
                if matches!(parsed, Err(nom7::Err::Error(_) | nom7::Err::Failure(_))) {
                    if tx.xid == reply.hdr.xid { tx.read_consumed = true; }
                    tx.read_offsets.remove(&reply.hdr.xid);
                    self.malformed();
                    return true
                }
                if let Ok((_, r)) = parsed {
                    let extent = 20u32.saturating_add(r.attr_blob.len() as u32).saturating_add(r.data_len);
                    if r.count == 0 {
                        if tx.xid == reply.hdr.xid { tx.read_consumed = true; }
                        tx.read_offsets.remove(&reply.hdr.xid);
                        return true
                    }
                    if extent > reply.prog_data_size {
                        // The invalid extent gets its own RPC transaction,
                        // without closing the outstanding READ file.
                        self.id += 1;
                        let xid = reply.hdr.xid;
                        self.enqueue(Transaction { id: self.id, xid, version: 3, proc: NfsProc3::READ as u32,
                            rpc: json!({"xid":xid,"auth_type":"NULL","status":"ACCEPTED"}),
                            rejected_read: true, error: Some("malformed_data"), done: true, ..Default::default()
                        }, settings);
                        return true
                    }
                    if r.count > settings.read {
                        tx.reject_read_size(&mut self.id);
                        return true
                    }
                    if tx.late_read(reply.hdr.xid, r.eof) { return true }
                    if r.data.len() < r.data_len as usize {
                        // Check the received part before waiting for the
                        // rest of the chunk. A rejected record consumes
                        // the RPC extent without buffering its tail.
                        let xid = reply.hdr.xid;
                        let offset = tx.read_offsets.get(&xid).copied().unwrap_or(tx.offset);
                        if self.partial[1] != Some(xid) && offset > tx.data.as_ref().map_or(0, Vec::len) as u64 {
                            if let Err(error) = tx.queued.check(true, settings.queue(1), offset, r.data.len()) {
                                tx.queue_error(error);
                                tx.read_offsets.remove(&xid);
                                tx.read_consumed |= tx.xid == xid;
                                return true
                            }
                        }
                        self.partial[1] = Some(reply.hdr.xid);
                        // The terminal reply ends the request before
                        // the remaining data completes the response.
                        self.file_raw[0] |= r.eof && !tx.read_closing;
                        tx.read_closing = r.eof;
                        return false
                    }
                } else {
                    return false
                }
            } else if tx.version == 4 {
                match scan_nfs4_response_compound_read_len(d, settings.read) {
                    Nfs4CompoundScan::Oversized(_) => {
                        tx.proc = NfsProc4::READ as u32;
                        tx.reject("read_response_too_large");
                    }
                    Nfs4CompoundScan::Malformed => {
                        tx.proc = NfsProc4::NULL as u32;
                        tx.reject("malformed_data");
                    }
                    _ => return false,
                }
                if tx.id == 0 { self.id += 1; tx.id = self.id; }
                return true
            } else {
                return false
            }
        }
        tx.replied = true;
        tx.done = !tx.write();
        tx.rpc["status"] = json!(rpc_status_string(reply.reply_state));
        if let Some(b) = d.get(..4) { tx.status = u32::from_be_bytes(b.try_into().unwrap()); }
        // A v3 LOOKUP can carry a parsed handle even on a failed
        // lookup. Its hash belongs on the response and associated alerts.
        if tx.status != 0 && (tx.version, tx.proc) != (3, 3) { tx.done = true; return true }
        let mut handle = None;
        let mut read = None;
        match (tx.version, tx.proc) {
            (3, 17) => {
                if let Ok((_, v)) = parse_nfs3_response_readdirplus(d) {
                    let mut data = v.data;
                    while let Ok((rest, result)) = parse_nfs3_response_readdirplus_entry_cond(data) {
                        let Some(entry) = result.entry else { break };
                        if let Some(h) = entry.handle { self.remember(h.value, &entry.name_vec, settings.names); }
                        data = rest;
                    }
                }
                return true
            }
            (3, 3) => handle = parse_nfs3_response_lookup(d).ok().map(|(_, v)| v.handle.value),
            (3, 8) => handle = parse_nfs3_response_create(d).ok().and_then(|(_, v)| v.handle.map(|h| h.value)),
            (2 | 3, 6) => {
                let result = read3.unwrap_or_else(|| nfs2_records::parse_nfs2_reply_read(d));
                if let Ok((_, r)) = result {
                    if tx.xid == reply.hdr.xid { tx.read_consumed = true; }
                    if r.count == 0 {
                        tx.read_offsets.remove(&reply.hdr.xid);
                        tx.done = false;
                        return true
                    }
                    if r.count > settings.read {
                        tx.reject_read_size(&mut self.id);
                        return true
                    }
                    let eof = if tx.version == 2 {
                        nfs2_records::parse_nfs2_attribs(r.attr_blob).is_ok_and(|(_, attr)|
                            tx.read_offsets.get(&reply.hdr.xid).copied().unwrap_or(tx.offset) + u64::from(r.data_len) == u64::from(attr.asize))
                    } else { r.eof };
                    read = Some((r.data, eof));
                } else if tx.version == 3 {
                    tx.done = false;
                    tx.read_consumed = true;
                    self.malformed();
                    return true
                }
            }
            (4, _) => {
                if let Ok((_, compound)) = parse_nfs4_response_compound(d) {
                    for op in compound.commands {
                        match op {
                            Nfs4ResponseContent::GetFH(0, Some(h)) => handle = Some(h.value),
                            Nfs4ResponseContent::Read(0, Some(r)) => {
                                tx.proc = NfsProc4::READ as u32;
                                tx.rpc = json!({"xid":tx.xid,"auth_type":"NULL","status":"ACCEPTED"});
                                read = Some((r.data, r.eof));
                            }
                            _ => {}
                        }
                    }
                } else if tx.id != 0 {
                    tx.error = Some("malformed_data");
                }
            }
            _ => {}
        }
        if let Some((data, eof)) = read {
            if tx.late_read(reply.hdr.xid, eof) { return true }
            let new_file = tx.id == 0;
            if new_file && !data.is_empty() { self.id += 1; tx.id = self.id; }
            if data.len() > settings.read as usize { tx.reject("read_response_too_large"); }
            else {
                let offset = tx.read_offsets.remove(&reply.hdr.xid).unwrap_or(tx.offset);
                tx.read_consumed |= reply.hdr.xid == tx.xid;
                tx.done = false;
                match tx.append(offset, data, settings, &mut self.retained) {
                    Err(error) => tx.queue_error(error),
                    Ok(()) => {
                        tx.chunks += u32::from((!new_file && tx.version == 3) || tx.xid != reply.hdr.xid)
                            + if self.partial[1].take() == Some(reply.hdr.xid) { self.deliveries[1] } else { 0 };
                        tx.last = eof;
                        tx.done = eof;
                        tx.read_file_pending = eof && (self.passive || self.release_reads ||
                            self.deliveries[1] != 0);
                        if eof {
                            tx.last_xid = Some(reply.hdr.xid);
                            tx.truncated |= !tx.queued.is_empty() && tx.data.is_some();
                        }
                    }
                }
            }
        }
        if let Some(h) = handle {
            if tx.version == 3 && tx.proc == 3 { tx.handle = h.to_vec(); }
            let name = tx.name.clone();
            self.remember(h, &name, settings.names);
        }
        true
    }

    // A confirmed TCP hole can cut through a READ body. Preserve only
    // bytes actually received and account for the remaining RPC extent
    // before trying to decode the next record marker.
    fn interrupt_record(&mut self, dir: usize, bytes: &[u8], settings: Settings) -> usize {
        if self.resync[dir] { return self.skip[dir] }
        let remaining = bytes.get(..4).map(|marker| {
            let length = u32::from_be_bytes(marker.try_into().unwrap()) & 0x7fff_ffff;
            record_tail(length, bytes.len() - 4) as usize
        }).unwrap_or(self.skip[dir]);
        let Some(xid) = self.partial[dir].take() else { return remaining };
        if dir != 1 { return remaining }
        let Ok((_, reply)) = parse_rpc_reply(bytes, false) else { return remaining };
        if reply.hdr.xid != xid { return remaining }
        let Ok((_, read)) = parse_nfs3_reply_read(reply.prog_data, false) else { return remaining };
        let Some(tx) = self.pending.iter_mut().find(|tx| tx.version == 3 && tx.is_read() &&
            (tx.xid == xid || tx.read_offsets.contains_key(&xid))) else { return remaining };
        let offset = tx.read_offsets.remove(&xid).unwrap_or(tx.offset);
        tx.truncated = true;
        if read.data_len <= settings.read {
            match tx.append(offset, read.data, settings, &mut self.retained) {
                // The tracker counts the initial chunk and its gap delivery.
                Ok(()) => tx.chunks += 2,
                Err(error) => tx.queue_error(error),
            }
        }
        remaining
    }

    fn remember_call(&mut self, req: &RpcPacket, settings: Settings) {
        if req.program == 100003 && (2..=4).contains(&req.progver) {
            if let Some(i) = self.requests.iter().position(|r| r.xid == req.hdr.xid) {
                self.requests.remove(i);
            }
            if self.requests.len() >= settings.requests { self.requests.pop_front(); }
            let opaque = matches!(&req.creds, RpcRequestCreds::GssApi(c) if c.procedure == 0 && c.service == 3);
            self.requests.push_back(Request { xid: req.hdr.xid, version: req.progver, procedure: req.procedure, opaque });
        }
    }

    fn capture_call(&mut self, pos: usize, record: &[u8], req: &RpcPacket, settings: Settings) {
        self.remember_call(req, settings);
        if let Some(frames) = &mut self.frames {
            frames.creds(pos, record, req.creds_len);
            if req.program == 100003 && (2..=4).contains(&req.progver) {
                frames.program(0, pos + record.len(), req.progver, req.prog_data);
            }
        }
    }

    fn capture_reply(&mut self, pos: usize, data: &[u8], size: usize, reply: &RpcReplyPacket) {
        let version = self.requests.iter().position(|r| r.xid == reply.hdr.xid)
            .and_then(|i| self.requests.remove(i)).map(|r| r.version);
        if let Some(frames) = &mut self.frames {
            frames.reply(pos, data);
            if let Some(version) = version {
                frames.program(1, pos + size, version, reply.prog_data);
            }
        }
    }

    fn partial_reply(&self, reply: &RpcReplyPacket, len: usize, offered: usize, settings: Settings) -> bool {
        let Some(request) = self.requests.iter().find(|r| r.xid == reply.hdr.xid) else { return true };
        match request.procedure {
            NFSPROC3_READ => len >= 512 && offered >= 128 &&
                !matches!(parse_nfs3_reply_read(reply.prog_data, false), Err(nom7::Err::Incomplete(_))),
            NFSPROC4_COMPOUND => request.opaque && len >= 512 && offered >= 128 && settings.read != 0,
            NFSPROC3_LOOKUP | NFSPROC3_CREATE | NFSPROC3_READDIRPLUS if request.version == 3 =>
                settings.metadata_exceeded(len),
            _ => true,
        }
    }

    pub(crate) fn tracks_frames(&self) -> bool { self.frames.is_some() }

    // A terminal READ first delivered on the response timeout
    // notifies both streams after the request timeout has run.
    pub(crate) fn read_at_eof(&self) -> bool {
        self.drained && self.pending.iter().any(|tx| tx.is_read() && tx.replied && tx.last && !tx.logged)
    }

    pub(crate) fn closed_probe(&self) -> bool { self.passive && self.detected }

    pub(crate) fn response_pending(&self) -> bool {
        !self.response_probed && self.payload[1].is_empty()
    }

    // EOF cannot complete a pending response probe if its stream
    // reached depth, or if depth cut off the very first RPC request.
    pub(crate) fn pending_at_depth(&self) -> bool {
        self.response_pending() && (self.at_depth[1] ||
            self.at_depth[0] && self.id == 0 && self.requests.is_empty())
    }

    pub(crate) fn file_progress(&self, dir: usize) -> usize {
        self.partial_len[dir]
    }

    fn stream(&mut self, dir: usize, offset: u64, data: &[u8], settings: Settings) -> usize {
        self.parsed = Some(dir);
        if let Some(frames) = &mut self.frames { frames.stream(dir, offset, data); }
        self.feed(dir, data, settings)
    }

    fn malformed(&mut self) {
        if let Some(tx) = self.pending.iter_mut().rev().find(|tx| tx.id != 0) {
            tx.error = Some("malformed_data");
        }
    }

    fn feed(&mut self, dir: usize, bytes: &[u8], settings: Settings) -> usize {
        if self.stopped { return bytes.len() }
        // With configured queue limits disabled the legacy file tracker
        // checks its fallback ceiling at the next stream delivery.
        if settings.queue_count[dir] == 0 || settings.queue_size[dir] == 0 {
            for file in &mut self.pending {
                if file.is_read() == (dir == 1) && file.queued.over_limit(settings.queue(dir)) {
                    file.error = Some("truncated_file_data");
                    file.queue_closed = true;
                    file.truncated = true;
                    self.retained -= file.queued.clear();
                }
            }
        }
        self.payload[dir].clear();
        self.payload[dir].extend_from_slice(&bytes[..bytes.len().min(65536)]);
        let mut pos = 0;
        while pos < bytes.len() {
            let skip = self.skip[dir].min(bytes.len() - pos);
            pos += skip;
            self.skip[dir] -= skip;
            // A gap may also have swallowed an entire RPC header. Once
            // the known record tail has been consumed, resume only at a
            // valid NFS boundary. Keep a split candidate for the next ACK.
            while self.resync[dir] && pos < bytes.len() {
                let probe = if dir == 0 { probe_rpc_request(&bytes[pos..]) }
                    else { probe_rpc_reply(&bytes[pos..]) };
                match probe {
                    1 => self.resync[dir] = false,
                    0 => return pos,
                    _ => pos += 1,
                }
            }
            let data = &bytes[pos..];
            if data.is_empty() { break }
            // The RPC PDU describes the slice on entry, including
            // later records. The program data has its own XDR extent.
            let capture = self.frames.as_ref().is_none_or(|f| f.accepts(dir, pos));
            let minimum = if dir == 0 { 28 } else { 12 };
            if data.len() < minimum && capture {
                if let Some(frames) = &mut self.frames {
                    frames.partial_rpc(dir, pos, data, minimum, false);
                }
            }
            let header = match parse_rpc_packet_header(data) {
                Ok((_, h)) => h,
                Err(nom7::Err::Incomplete(_)) => break,
                Err(_) => {
                    // Only a validated record header supplies a boundary
                    // for recovery. Do not scan through an unknown body.
                    self.incomplete_at_close = std::array::from_fn(|dir| self.uninspected(dir));
                    self.malformed();
                    for tx in &mut self.pending { tx.done = true; }
                    self.stopped = true;
                    self.parser_error = self.detected;
                    return bytes.len()
                }
            };
            let len = header.frag_len as usize + 4;
            let complete = len <= data.len();
            // The final retained prefix cannot be continued past stream
            // depth. Do not start tracking a new partial file chunk there.
            if !complete && self.at_depth[dir] { return bytes.len() }
            let record = &data[..data.len().min(len)];
            let capture = capture && data.len() >= minimum;
            if capture && complete {
                if let Some(frames) = &mut self.frames { frames.rpc(dir, pos, data); }
            }
            let mut transfer = false;
            let result = if dir == 0 {
                parse_rpc(record, complete).map(|(_, req)| {
                    if complete && capture { self.capture_call(pos, record, &req, settings); }
                    if capture && !complete && self.frames.is_some() && len >= 512 && record.len() >= 44 &&
                            req.procedure == NFSPROC3_WRITE &&
                            !matches!(parse_nfs3_request_write(req.prog_data, false), Err(nom7::Err::Incomplete(_))) {
                        transfer = true;
                        self.remember_call(&req, settings);
                    }
                    self.call(req, record.len(), complete, settings)
                })
            } else {
                parse_rpc_reply(record, complete).map(|(_, reply)| {
                    if complete && capture { self.capture_reply(pos, data, record.len(), &reply); }
                    if !complete && capture && self.frames.is_some() {
                        transfer = self.partial_reply(&reply, len, data.len(), settings);
                        if transfer {
                            if let Some(i) = self.requests.iter().position(|r|
                                    r.xid == reply.hdr.xid && (r.procedure == NFSPROC3_READ || r.opaque)) {
                                self.requests.remove(i);
                            }
                        }
                    }
                    self.reply(reply, complete, settings)
                })
            };
            let consumed = match result {
                Ok(consumed) => consumed,
                Err(nom7::Err::Incomplete(_)) if !complete => false,
                Err(_) => {
                    self.malformed();
                    true
                }
            };
            if !complete && capture {
                if let Some(frames) = &mut self.frames {
                    frames.partial_rpc(dir, pos, data, len, transfer || consumed);
                }
            }
            if !complete && !consumed && data.len() < settings.body_limit() {
                if dir == 1 && self.partial[dir].is_some() && record.len() > self.partial_len[dir] {
                    self.deliveries[dir] += 1;
                    self.partial_len[dir] = record.len();
                }
                break
            }
            self.deliveries[dir] = 0;
            self.partial_len[dir] = 0;
            pos += record.len();
            self.skip[dir] = record_tail(header.frag_len, record.len() - 4) as usize;
        }
        pos
    }

    fn inspect(&mut self, flow: &mut Flow, inspection: Inspection<'_>, rules: Selection<'_>,
               counts: &mut Stats, output: &mut impl Sink) -> io::Result<bool> {
        let (reverse, wire) = match inspection {
            Inspection::Packet(input, wire, _) => (input.reverse, Some(wire)),
            Inspection::RequestEof => (false, None),
            Inspection::Finish(side, _) => (side, None),
        };
        let number = wire.map(|w| w.number);
        let tcp = flow.proto == Protocol::Tcp;
        if !flow.log_tx(crate::app_proto::App::Nfs, 0) {
            if let Some(tx) = self.pending.iter().find(|tx| tx.id == 1) { tx.bits.disable_log(); }
        }
        for (dir, pending) in std::mem::take(&mut self.file_raw).into_iter().enumerate() {
            if tcp && pending { flow.trigger_raw(dir); }
        }
        if std::mem::take(&mut self.parser_error) {
            counts.nfs_errors[usize::from(tcp)] += 1;
            flow.parser_failure(counts, if tcp { "nfs_tcp" } else { "nfs_udp" });
        }
        counts.nfs_tx[usize::from(tcp)] += self.id.saturating_sub(flow.transactions);
        flow.transactions = self.id;
        let hooks = matches!(inspection, Inspection::Packet(input, _, _) if input.firewall.is_some()) ||
            rules.nfs().any(|rule| rule.header.nfs && rule.hook().is_some());
        let mut ready: [Vec<usize>; 2] = Default::default();
        let sender = usize::from(reverse);
        let delivery = number.map(|_| self.updates.packet(sender,
            if tcp { self.parsed.take() } else { Some(sender) }));
        self.active = delivery.is_none_or(|d| d.active);
        if tcp && self.active && number.is_some() && !self.detection_disabled {
            self.inspected_through[sender] = self.inspected(sender);
        }
        for (index, tx) in self.pending.iter_mut().enumerate() {
            if tx.id == 0 { continue }
            if self.established_version == 0 && (tx.write() || tx.version != 3) {
                tx.log_version = Some(0);
            } else if self.established_version == tx.version && (tx.error.is_none() || tx.version == 4) {
                tx.log_version = None;
            }
            tx.file_released = tx.file_logged;
            if !tx.file_logged && tx.data.is_some() {
                // Detection sets file flags after the first packet in
                // each direction. UDP may open a file on that very packet.
                tx.hashes = !tcp && (self.detection_disabled || flow.packets[usize::from(tx.is_read())] == 1);
                if tx.magic.is_none() {
                    let data = tx.data.as_deref().unwrap();
                    if tx.last || data.len() >= 512 {
                        let database = rules.nfs()
                            .filter(|rule| rule.header.proto.is_none_or(|p| p == flow.proto))
                            .find_map(|rule| rule.file_magic_group(flow.ports[1], tx.is_read()));
                        tx.magic = database.and_then(|db| crate::http::magic(&db, data, tx.last));
                    }
                }
            }
            if hooks && (number.is_some() || tcp) {
                for (dir, list) in ready.iter_mut().enumerate() {
                    if match inspection {
                        Inspection::Packet(..) => dir != sender,
                        Inspection::RequestEof => dir != 0,
                        Inspection::Finish(..) => dir == 0 && self.request_eof,
                    } { continue }
                    if tx.hooks.visit(dir, tx.progress(dir), delivery) { list.push(index); }
                }
            }
        }
        let mut defaults = [false; 2];
        let blocked = if let Inspection::Packet(input, _, blocked) = inspection {
            if let Some((fw, _, _)) = input.firewall {
                defaults = fw.message_groups(flow, crate::app_proto::App::Nfs).map(|active| !active);
            }
            // With no signatures the default table follows the newest
            // transaction. An older WRITE may still receive updates after
            // the newer file has closed and left the inspection list.
            let last = self.retired.as_deref().filter(|tx| self.retired_gap &&
                defaults[sender] && tx.id == self.id);
            let messages = ready[sender].iter().map(|&index| &self.pending[index])
                .chain(last).map(crate::firewall::Message::Nfs);
            blocked || !ready[sender].is_empty() && input.blocked_messages(flow, messages, counts, output)?
        } else { false };
        let rules = if blocked { Selection::from(&[][..]) } else { rules };
        let request_eof = matches!(inspection, Inspection::RequestEof);
        let eof = tcp && number.is_none();
        let inspect_hooks = |dir: usize, state: &Self, flow: &mut Flow, counts: &mut Stats,
                             output: &mut _| -> io::Result<()> {
            let list = &ready[dir];
            if list.is_empty() && !(request_eof && dir == 0) { return Ok(()) }
            let packet = (wire, state.payload[dir].as_slice());
            // Both kinds of request alerts belong to the same timeout
            // packet. Emit them in signature order before the raw response.
            for rule in rules.nfs() {
                if let Some(stage) = rule.hook() {
                    for &index in list.iter().rev() {
                        let tx = &state.pending[index];
                        if stage == 0 || tx.progress(dir) {
                            tx.inspect_rule(flow, dir == 1, packet, rule, counts, output)?;
                        }
                    }
                } else if request_eof && !rule.nfs_event() {
                    for tx in state.pending.iter().rev().filter(|tx| tx.request_ready()) {
                        tx.inspect_rule(flow, false, packet, rule, counts, output)?;
                    }
                }
            }
            Ok(())
        };
        // At EOF the first synthetic packet logs pending writes
        // before the response hooks run. Otherwise the response hooks
        // share the current packet with any raw response alerts.
        let writes = eof && !ready[1].is_empty() &&
            self.pending.iter().any(|tx| tx.write() && tx.data.is_some() && !tx.file_logged);
        inspect_hooks(0, self, flow, counts, output)?;
        if !writes { inspect_hooks(1, self, flow, counts, output)?; }
        if request_eof {
            // File and parser events still need finalization below.
            for tx in &mut self.pending {
                if tx.request_ready() { tx.inspected = true; }
            }
            self.request_eof = true;
            return Ok(false)
        }
        // Flow shutdown delivers request EOF before response EOF.
        // Keep indexes into the pending list until the response hooks
        // have run. The first timeout packet logs completed writes.
        // A short WRITE can expose its filename before file data
        // reaches the inspection threshold. Flush deferred data tests
        // on close, in signature order and then newest transaction first.
        if tcp && (self.closing || eof) {
            let mut deferred = Vec::new();
            for (index, tx) in self.pending.iter_mut().enumerate() {
                if tx.write() && tx.inspected && !tx.file_logged && !tx.last && !tx.data_ready &&
                        tx.data.as_ref().is_some_and(|data| data.len() < INSPECT_MIN) {
                    tx.data_ready = true;
                    deferred.push(index);
                }
            }
            if !deferred.is_empty() {
                for rule in rules.nfs().filter(|r| r.hook().is_none() && !r.nfs_event() && r.nfs_delayed_data()) {
                    for &index in deferred.iter().rev() {
                        self.pending[index].inspect_rule(flow, false, (wire, &[]), rule, counts, output)?;
                    }
                }
            }
        }
        let mut responses = Vec::new();
        for (index, tx) in self.pending.iter_mut().enumerate() {
            if tx.id == 0 { continue }
            if (self.at_depth[1] || tx.error == Some("too_many_transactions")) && tx.is_read() {
                if let Some(xid) = self.partial[1].filter(|x| tx.xid == *x || tx.read_offsets.contains_key(x)) {
                    if let (Some(stream), Some(settings)) = (&flow.streams[1], self.settings) {
                        let pending = stream.pending_data(flow.raw.as_deref(), 1);
                        let bytes = &pending[..self.partial_len[1].min(pending.len())];
                        tx.evict_read(xid, bytes, self.deliveries[1], settings, &mut self.retained);
                        tx.truncated |= self.at_depth[1];
                    }
                    self.partial[1] = None;
                    self.deliveries[1] = 0;
                    // Eviction ends the file, not its RPC record.
                    // Keep the accepted prefix eligible for TCP pruning
                    // until the missing tail arrives or the stream ends.
                    if self.at_depth[1] { self.partial_len[1] = 0; }
                }
            }
            if let Some(error) = tx.error.filter(|_| !tx.logged) {
                // A queue or reassembly error can arrive after the
                // original request has already been inspected.
                for rule in rules.nfs().filter(|r| r.nfs_event()) {
                    for side in [false, true] {
                        let payload = &self.payload[usize::from(side)];
                        if rule.matches_nfs(flow, tx, side, payload) && rule.scoped_alert(flow, side, counts, (tx.id - 1) as usize, &tx.bits) {
                            output.nfs(Event { flow, wire, payload, tx, number, reverse: side,
                                rule: Some(rule), file: false })?;
                        }
                    }
                }
                if !tx.done { tx.error = None; }
                for _ in 0..=std::mem::take(&mut tx.repeated_errors) {
                    if tx.errors_logged == u8::MAX { break }
                    tx.errors_logged += 1;
                    output.anomaly(flow, number, reverse, "nfs", error, tx.id as usize - 1)?;
                }
            }
            // Only passive ACKs flush the opposing direction on close.
            // After one stream reaches depth, additional RPCs on the
            // other stream still belong to the same file.
            let flush_reply = self.closing && self.passive && self.at_depth == [false; 2];
            if self.at_depth == [true; 2] ||
                    self.at_depth[1] && !tx.write() && !tx.is_read() ||
                    flush_reply && !self.payload[1].is_empty() &&
                        (tx.is_read() || tx.last || tx.queued.is_empty()) {
                tx.done = true;
            }
            let finish = number.is_none() || tx.done;
            // File IDs follow opening order even when another transfer
            // completes first. Split reads finalize on the next server packet.
            if output.forced() && tx.has_file() && tx.reserved.is_none() && !tx.file_logged {
                tx.reserved = output.reserve_file();
            }
            // In passive mode a client ACK parses the READ reply. The
            // transaction can be logged immediately, but file inspection
            // and raw detection run on the next server packet.
            if self.passive && tx.done && tx.write() && tx.has_file() && !tx.file_logged {
                tx.write_file_pending = reverse && number.is_some();
            }
            let wait_for_file = (tx.read_file_pending && !self.release_reads &&
                !reverse && number.is_some()) || tx.write_file_pending ||
                tcp && !self.passive && tx.evicted_read() && number.is_some() && !(reverse && self.active);
            // An intermediate RPC reply cannot close a WRITE file.
            if tcp && !tx.write() && tx.replied && !tx.logged && (!tx.is_read() || tx.last) {
                if tx.is_read() && tx.last && !tx.read_closing { flow.trigger_raw(0); }
                flow.trigger_raw(1);
            }
            // Depth truncates the file in the packet direction. The
            // RPC transaction can still be waiting for its reply.
            let at_depth = self.at_depth[sender] && reverse == tx.is_read();
            let file_ready = !wait_for_file && (at_depth || ((tx.last || tx.partial_terminal || tx.queue_closed) && (tx.is_read() || !reverse)) || (finish && (tcp || !tx.write())));
            tx.data_ready |= file_ready;
            if file_ready && (tcp || output.forced() || tx.last) && !tx.queued.is_empty() {
                tx.data.get_or_insert_with(Vec::new);
            }
            if file_ready && !tx.file_logged && output.storing() && (output.forced() ||
                    rules.nfs().any(|rule| rule.filestore && rule.matches_nfs(flow, tx, tx.is_read(),
                        &self.payload[usize::from(tx.is_read())]))) {
                if let Some(data) = &tx.data {
                    use sha2::Digest;
                    let digest = sha2::Sha256::digest(data).into();
                    tx.stored = output.store_reserved(tx.reserved.take(), &digest, data)?
                        .map(|id| crate::ranges::Stored { id, digest, written: true });
                }
            }
            for side in [false, true] {
                // A closed READ can remain in the request map while
                // waiting for the peer inspection cursor. The released
                // file has already gone through response detection.
                if tx.logged && (tx.file_released || !tx.read_file_pending && !tx.evicted_read()) { break }
                if side && (wait_for_file || !tx.replied && !finish) { continue }
                // The prefix opens the file, but the first WRITE can
                // still extend it. Preserve the initial request inspection
                // until the record completes or the file is truncated.
                if !side && (tx.inspected || (reverse && !finish) ||
                        self.partial[0] == Some(tx.xid) && !file_ready) { continue }
                let payload = &self.payload[usize::from(side)];
                for rule in rules.nfs().filter(|r| r.hook().is_none() && !r.nfs_event()) {
                    tx.inspect_rule(flow, side, (wire, payload), rule, counts, output)?;
                }
                if !side { tx.inspected = true; } else { tx.replied = false; }
            }
            let file = file_ready && !tx.file_logged && tx.data.is_some();
            let log = finish && !tx.logged && !(tx.log_version.unwrap_or(tx.version) <= 3 && tx.proc == 1) &&
                (tcp || !(tx.write() || tx.is_read()) || tx.is_read() && tx.last ||
                    tx.write() && tx.done || tx.error.is_some());
            if file && !(eof && tx.is_read()) {
                output.nfs(Event { flow, wire, payload: &[], tx, number, reverse: tx.is_read(), rule: None, file: true })?;
                tx.file_logged = true;
            }
            if tx.read_file_pending { tx.done = !wait_for_file; }
            if eof && (log || (file && !tx.file_logged)) {
                responses.push((file && !tx.file_logged, log, index));
            } else if log {
                if tx.bits.log_enabled() {
                    output.nfs(Event { flow, wire, payload: &[], tx, number, reverse: false, rule: None, file: false })?;
                }
                tx.logged = true;
            }
        }
        let alerts = match inspection {
            Inspection::Finish(_, alerts) => alerts,
            _ => &[][..],
        };
        if !responses.is_empty() || writes || !alerts.is_empty() {
            output.complete_packet()?;
            for rule in alerts { output.raw(flow, rule, true, None, None)?; }
            if writes { inspect_hooks(1, self, flow, counts, output)?; }
            for (file, log, index) in responses {
                let tx = &mut self.pending[index];
                if file {
                    output.nfs(Event { flow, wire, payload: &[], tx, number, reverse: true, rule: None, file: true })?;
                    tx.file_logged = true;
                }
                if log {
                    if tx.bits.log_enabled() {
                        output.nfs(Event { flow, wire, payload: &[], tx, number, reverse: false, rule: None, file: false })?;
                    }
                    tx.logged = true;
                }
            }
        }
        self.closing = flow.state() == "closed" && flow.flags.iter().all(|f| f & 5 == 1);
        if self.closing {
            self.incomplete_at_close = std::array::from_fn(|dir| self.uninspected(dir));
        }
        // Generic transport matches also consult the last transaction
        // when guessing is enabled, after parser cleanup on this packet.
        let packet = number.is_some() && (rules.packet_app(crate::app_proto::App::Nfs) ||
            self.settings.is_some_and(|s| s.guess_tx) && !rules.rules.is_empty());
        if self.retired.as_ref().is_some_and(|tx| tx.id < self.id) { self.retired = None; }
        // Logging and inspection walk transaction IDs in order. If the
        // last RPC retires behind an unfinished one, its ID no longer
        // appears in the iterator on the next packet.
        let mut earlier_pending = false;
        let mut retired_last = self.retired_gap;
        let mut request_group = None;
        self.pending.retain_mut(|tx| {
            earlier_pending |= !tx.done && tx.id != 0 && tx.id < self.id;
            if tx.id == self.id { retired_last = false; }
            if tx.write_file_pending || (hooks && number.is_some() && tx.id != 0 &&
                    tx.done && !tx.hooks.finished() && (tcp || tx.is_read())) { return true }
            if !tx.done { return true }
            if tcp && !self.passive && number.is_some() && !tx.file_logged && tx.evicted_read() { return true }
            // In inline detection, the opposite packet still has to
            // inspect the closed file. Replies in the same burst can
            // refer to a different outstanding READ of that file.
            if tx.read_file_pending && tcp && !self.passive && !self.detection_disabled &&
                    number.is_some() && (reverse || !self.active) &&
                    (tx.id == self.id || !tx.read_consumed || !tx.read_offsets.is_empty()) &&
                    *request_group.get_or_insert_with(|| rules.tcp_group(flow.ports[1], false)) {
                return true
            }
            self.retained -= tx.queued.bytes + tx.data.as_ref().map_or(0, Vec::len);
            if tx.id == self.id && tx.id != 0 { retired_last = true; }
            if self.release_reads && tx.read_file_pending && tx.last && tx.retain_reads() { return true }
            let keep_default = earlier_pending && defaults.contains(&true);
            if (packet || keep_default) && tx.id == self.id && tx.id != 0 {
                // A logged file is already closed. Only the metadata
                // can accompany a default verdict on a later packet.
                if !packet { tx.data = None; }
                self.retired = Some(Box::new(std::mem::take(tx)));
            }
            false
        });
        self.retired_gap = retired_last && (earlier_pending || self.closing && self.retired_gap);
        Ok(blocked)
    }
}

// The UDP probe accepts NFSv2/v3 calls and successful RPC replies.
// Do not create transaction or frame state for other protocols sharing
// the configured port.
pub(crate) fn probe_udp(data: &[u8], reverse: bool) -> bool {
    if reverse {
        data.len() >= 32 && parse_rpc_udp_reply(data).is_ok_and(|(_, r)|
            r.hdr.msgtype == 1 && r.reply_state == 0 && r.accept_state == 0)
    } else {
        data.len() >= 48 && parse_rpc_udp_request(data).is_ok_and(|(_, r)|
            r.hdr.msgtype == 0 && matches!(r.progver, 2 | 3) && r.program == 100003)
    }
}

#[allow(clippy::too_many_arguments)]
pub fn packet(flow: &mut Flow, input: crate::driver::MessagePacket, wire: Wire<'_>, settings: Settings,
              replay: &Replay, rules: Selection<'_>, counts: &mut Stats, output: &mut impl Sink) -> io::Result<bool> {
    let crate::driver::MessagePacket { packet, reverse, .. } = input;
    let mut state = flow.nfs.take().unwrap_or_default();
    if let Some(tx) = state.retired.as_mut() { tx.file_released = tx.file_logged; }
    if state.settings.is_none() {
        if !settings.detect_only {
            state.frames = frames::Frames::new(packet.proto == Protocol::Tcp, replay.log_frames, rules.rules);
        }
        state.detection_disabled = !replay.detection_enabled;
        state.logging = output.transaction_logs().nfs;
    }
    if flow.tcp_state == "closed" && replay.detection_enabled {
        // Only now can cleanup depend on the direction of the
        // remaining group. Use the rules active at the close.
        state.grouped = [false, true].map(|reverse| rules.tcp_group(flow.ports[1], reverse));
    }
    state.settings = Some(settings);
    state.passive = packet.proto == Protocol::Tcp && !replay.inline;
    // Inline parsing and file inspection visit the same direction.
    // Passive parsing can create a READ on a client ACK. Hold it
    // for the response group or a file logger on the next server
    // packet. Preserve pipelined XIDs even after immediate release.
    state.release_reads = packet.proto == Protocol::Tcp && (replay.inline || !replay.inspect_files ||
        !rules.tcp_group(flow.ports[1], true) && !output.file_logging() && !output.storing());
    let detected = state.detected;
    let mut truncated = None;
    if packet.proto == Protocol::Udp {
        state.payload[usize::from(reverse)] = packet.payload.to_vec();
        if !detected && (reverse || packet.payload.len() < 48) { return Ok(false) }
        if let Some(frames) = &mut state.frames { frames.rpc(usize::from(reverse), 0, packet.payload); }
        let parsed = if reverse {
            parse_rpc_udp_reply(packet.payload).is_ok_and(|(_, reply)| {
                state.capture_reply(0, packet.payload, packet.payload.len(), &reply);
                state.reply(reply, true, settings)
            })
        } else {
            parse_rpc_udp_request(packet.payload).is_ok_and(|(_, req)| {
                state.capture_call(0, packet.payload, &req, settings);
                state.call(req, packet.payload.len(), true, settings)
            })
        };
        if !parsed && state.detected {
            state.id += 1;
            state.pending.push_back(Transaction { id: state.id, version: state.established_version,
                rpc: json!({"xid":0,"auth_type":"NULL","status":"ACCEPTED"}),
                error: Some("malformed_data"), done: true, ..Default::default() });
        }
    } else {
        let dir = usize::from(reverse);
        let share = flow.borrow_inline(replay, dir) && !state.tracks_frames();
        let stream = flow.streams[dir].get_or_insert_with(|| Box::new(replay.budget.stream()));
        // RPC headers are parsed incrementally, but a file operation
        // retains its contiguous record until the XDR extent is complete.
        stream.record_window(settings.body_limit());
        if state.frames.is_some() { stream.observe("nfs", replay, rules.rules); }
        let reached = stream.at_depth();
        stream.accept_delivery(flow.raw.as_deref(), dir, packet, share);
        state.at_depth[dir] = stream.at_depth();
        let depth_flush = !reached && stream.at_depth();
        if depth_flush { truncated = Some(dir); }
        // Inline parsing is driven by new bytes in the sending
        // direction. A pure ACK must not reprocess a partial RPC
        // after its associated transaction has been evicted.
        let deliver = if replay.inline { !packet.payload.is_empty() || packet.header[13] & 5 != 0 }
            else { packet.header[13] & 16 != 0 };
        if deliver {
            let ack = if replay.inline { stream.inline_edge(flow.progress[1-dir].last_ack()) }
                else { Some(u32::from_be_bytes(packet.header[8..12].try_into().unwrap())) };
            let side = if replay.inline { dir } else { 1-dir };
            let mut failed_response = false;
            // A later ACK cannot expose more bytes after depth. In
            // inline mode keep the last accepted prefix for inspection
            // before releasing the receive buffer below.
            if let Some(stream) = flow.streams[side].as_mut().filter(|s| !s.at_depth()) {
                state.at_depth[side] = stream.at_depth();
                if side == 1 && !state.response_probed && (state.detected || state.at_depth[0]) {
                    let pending = stream.pending_data(flow.raw.as_deref(), side);
                    let prefix = ack.map_or(pending, |n| &pending[..stream.available(Some(n))]);
                    if prefix.len() >= 32 {
                        // The response probe has a smaller record-size
                        // ceiling than the parser. A recognized request
                        // still selects NFS on a failed response probe.
                        state.response_probed = true;
                        let result = probe_rpc_reply(prefix);
                        if !state.detected && result > 0 {
                            flow.detection.orphan_reply(crate::app_proto::App::Nfs);
                        }
                        failed_response = state.detected && result < 0;
                    }
                }
                let offset = stream.consumed;
                stream.feed_record(flow.raw.as_deref(), side, ack,
                    |data| state.stream(side, offset, data, settings));
                if let Some(ack) = ack {
                    while stream.acknowledged_gap(ack) {
                        let remaining = state.interrupt_record(side, stream.pending(), settings);
                        let Some(gap) = stream.resume_line_gap(ack) else { break };
                        flow.gap[side] = true;
                        flow.gap_count[side] += 1;
                        state.skip[side] = remaining.saturating_sub(gap);
                        state.resync[side] = true;
                        state.partial_len[side] = 0;
                        state.deliveries[side] = 0;
                        let offset = stream.consumed;
                        stream.feed(Some(ack), |data| state.stream(side, offset, data, settings));
                    }
                }
            }
            if depth_flush && !replay.inline && state.parsed == Some(side) {
                // This ACK can parse the other direction, but the depth
                // flush takes the packet's application update. Keep those
                // frames for the next delivery on the opposing side.
                if let Some(frames) = &mut state.frames { frames.defer(side); }
            }
            if failed_response && flow.detection.fail_response() {
                output.packet_anomaly(flow, counts.packets, reverse, "nfs", "APPLAYER_DETECT_PROTOCOL_ONLY_ONE_DIRECTION")?;
            }
        }
    }
    if !detected && state.detected {
        if packet.proto == Protocol::Tcp { flow.detection.defer_counter(crate::app_proto::App::Nfs); }
        else if flow.detection.first_datagram() { counts.nfs_flows[0] += 1; }
    }
    if let Some(frames) = state.frames.as_mut().filter(|_| state.detected) {
        let closed = packet.proto == Protocol::Tcp && crate::frames::closes(flow, packet);
        let end = if state.parser_error { Some(crate::frames::End::ParserError(wire.number)) }
            else { closed.then_some(crate::frames::End::Ack(wire.number)) };
        frames.flush(flow, usize::from(reverse), Some((wire.number, end)), rules.rules, counts, output)?;
        if state.parser_error {
            if let Some(peer) = &mut flow.streams[usize::from(!reverse)] { peer.take_frame(); }
            state.frames = None;
        }
    }
    let mut blocked = false;
    if let Some((fw, _, packet_wire)) = input.firewall.filter(|_| state.detected) {
        flow.nfs = Some(state);
        blocked = fw.filter_message(flow, packet, reverse, (replay, packet_wire), counts, output)?;
        state = flow.nfs.take().unwrap();
    }
    let blocked = state.inspect(flow, Inspection::Packet(input, wire, blocked), rules, counts, output)?;
    if let Some(stream) = truncated.and_then(|dir| flow.streams[dir].as_mut()) {
        // The prefix has now been accounted for. It must not schedule
        // another stream delivery at flow timeout.
        stream.stop();
    }
    flow.nfs = Some(state);
    Ok(blocked)
}

pub(crate) fn drain(flow: &mut Flow, counts: &mut Stats) {
    if let Some(state) = &mut flow.nfs {
        if state.drained { return }
        state.drained = true;
        if let Some(settings) = state.settings {
            let detected = state.detected;
            for (dir, stream) in flow.streams.iter_mut().enumerate() {
                if let Some(stream) = stream {
                    state.at_depth[dir] = stream.at_depth();
                    if state.at_depth[dir] { continue }
                    let offset = stream.consumed;
                    stream.feed_record(flow.raw.as_deref(), dir, None,
                        |data| state.stream(dir, offset, data, settings));
                }
            }
            if !detected && state.detected { flow.detection.defer_counter(crate::app_proto::App::Nfs); }
        }
        counts.nfs_tx[usize::from(flow.proto == Protocol::Tcp)] += state.id.saturating_sub(flow.transactions);
        flow.transactions = state.id;
        if state.established_version == 0 {
            for tx in &mut state.pending {
                if tx.write() || tx.version != 3 { tx.log_version = Some(0); }
            }
        }
    }
}

pub(crate) fn finish_requests(flow: &mut Flow, rules: Selection<'_>, counts: &mut Stats,
                              output: &mut impl Sink) -> io::Result<()> {
    if let Some(mut state) = flow.nfs.take() {
        if state.detected && state.drained {
            state.inspect(flow, Inspection::RequestEof, rules, counts, output)?;
        }
        flow.nfs = Some(state);
    }
    Ok(())
}

pub fn finish(flow: &mut Flow, rules: Selection<'_>, counts: &mut Stats, output: &mut impl Sink,
              response_alerts: &[&Rule]) -> io::Result<()> {
    if flow.firewall.blocked { return Ok(()) }
    drain(flow, counts);
    if let Some(mut state) = flow.nfs.take() {
        if let Some(frames) = state.frames.as_mut().filter(|_| state.detected) {
            frames.flush(flow, 0, None, rules.rules, counts, output)?;
            if flow.proto == Protocol::Tcp { output.complete_packet()?; }
            frames.flush(flow, 1, None, rules.rules, counts, output)?;
        }
        let reverse = state.pending.iter().any(|t| t.is_read() && t.error.is_some());
        state.inspect(flow, Inspection::Finish(reverse, response_alerts), rules, counts, output)?;
        flow.nfs = Some(state);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    include!("../rust/src/nfs/samples.rs");

    #[test]
    fn name_capacity_tracks_hits_updates_and_failed_lookups() {
        let config = BTreeMap::from([("app-layer.protocols.nfs.max-names".into(), "2".into())]);
        let cap = Settings::load(&config).unwrap().unwrap().names;
        let mut state = State::default();
        state.remember(b"a", b"first", cap);
        state.remember(b"b", b"second", cap);
        assert_eq!(state.filename(b"a").unwrap(), b"first");
        state.remember(b"c", b"third", cap);
        assert!(state.filename(b"b").is_none());
        state.remember(b"a", b"renamed", cap);
        assert_eq!(state.names.as_ref().unwrap().len(), 2);
        state.remember(b"", b"missing", cap);
        assert_eq!(state.filename(b"a").unwrap(), b"renamed");
        assert!(state.filename(b"c").is_none());
    }

    #[test]
    fn shared_limits_follow_transport_registration() {
        let mut config = BTreeMap::from([
            ("app-layer.protocols.nfs.max-requests".into(), "4".into()),
            ("app-layer.protocols.nfs.max-names".into(), "5".into()),
            ("app-layer.protocols.nfs.max-tx".into(), "6".into()),
            ("app-layer.protocols.nfs.max-metadata-size".into(), "1KiB".into()),
        ]);
        let limits = |r: Registration| {
            let s = r.settings;
            (s.requests, s.names.get(), s.limit, s.metadata)
        };
        for r in Registration::load(&config, false).unwrap() {
            assert_eq!(limits(r.unwrap()), (4, 5, 6, 1024));
        }
        config.insert("app-layer.protocols.nfs.tcp.enabled".into(), "no".into());
        let [udp, tcp] = Registration::load(&config, false).unwrap();
        assert!(tcp.is_none());
        assert_eq!(limits(udp.unwrap()), (512, 512, 6, 1024));
        config.insert("app-layer.protocols.nfs.tcp.enabled".into(), "detection-only".into());
        config.insert("app-layer.protocols.nfs.udp.enabled".into(), "no".into());
        let [udp, tcp] = Registration::load(&config, false).unwrap();
        assert!(udp.is_none());
        let tcp = tcp.unwrap();
        assert!(tcp.settings.detect_only);
        assert_eq!(limits(tcp), (4, 5, 1024, 1024));
    }

    #[test]
    fn completed_read_still_needs_request_inspection() {
        let mut state = State { id: 2, grouped: [true; 2], inspected_through: [1, 2], ..Default::default() };
        state.pending.push_back(Transaction {
            version: 3, proc: NFSPROC3_READ, id: 2, last: true, done: true,
            read_file_pending: true, ..Default::default()
        });
        // The parser has finished both sides, but the final reply
        // created a file after the last request was inspected.
        assert_eq!([state.inspected(0), state.inspected(1)], [2, 2]);
        assert!(state.unfinished(0));
        assert!(!state.unfinished(1));
        state.inspected_through[0] = state.inspected(0);
        assert!(!state.unfinished(0));
    }

    #[test]
    fn reply_holds_both_directions_for_logging_and_cleanup_only() {
        let mut state = State { id: 1, ..Default::default() };
        state.pending.push_back(Transaction { version: 3, proc: 1, id: 1, ..Default::default() });
        assert!(state.unfinished(0) && state.unfinished(1));
        state.grouped = [true; 2];
        assert!(!state.unfinished(0) && state.unfinished(1));
        state.logging = true;
        assert!(state.unfinished(0) && state.unfinished(1));
        state.pending[0].logged = true;
        assert!(!state.unfinished(0) && state.unfinished(1));
        state.detection_disabled = true;
        assert!(state.unfinished(0) && state.unfinished(1));
        assert_eq!([state.inspected(0), state.inspected(1)], [1, 0]);
        state.pending[0].done = true;
        assert!(!state.unfinished(0) && !state.unfinished(1));
    }

    fn rejected_request(bytes: &[u8], xid: u32, proc: u32, event: &str) {
        let mut state = State::default();
        let mut settings = Settings::load(&BTreeMap::new()).unwrap().unwrap();
        settings.write = 4096;
        assert_eq!(state.feed(0, bytes, settings), bytes.len());
        assert_eq!(state.pending.len(), 1);
        let tx = &state.pending[0];
        assert_eq!((tx.xid, tx.proc), (xid, proc));
        assert_eq!(tx.write(), proc == NFSPROC4_WRITE);
        assert_eq!(tx.error, Some(event));
        assert!(tx.id != 0 && tx.done && tx.data.is_none());
        assert_eq!(state.retained, 0);
        assert!(state.requests.iter().any(|r| r.xid == xid && r.version == 4 && r.procedure == NFSPROC4_COMPOUND));
        assert_eq!(state.skip[0], 0);
        assert_eq!(state.partial[0], None);
        assert_eq!(state.partial_len[0], 0);
    }

    #[test]
    fn test_v4_complete_record_write_claim_past_record() {
        let mut compound = compound_head(2);
        compound.extend_from_slice(&putfh_op());
        compound.extend_from_slice(&write_op(65536));
        let bytes = v4_compound_record(0x1234, &compound);
        rejected_request(&bytes, 0x1234, NFSPROC4_WRITE, "write_request_too_large");
    }

    #[test]
    fn test_v4_complete_record_malformed_compound() {
        let mut compound = compound_head(2);
        compound.extend_from_slice(&be32(0xffff));
        compound.extend_from_slice(&putfh_op());
        let bytes = v4_compound_record(0x4321, &compound);
        rejected_request(&bytes, 0x4321, NFSPROC4_COMPOUND, "malformed_data");
    }

    #[test]
    fn test_v4_gss_envelope_over_bound_rejected() {
        let body = gss_envelope(RPC_MAX_CREDS_SIZE, &compound_head(0));
        let bytes = gss_v4_record(0x5101, 2, &body);
        rejected_request(&bytes, 0x5101, NFSPROC4_COMPOUND, "malformed_data");
    }

    #[test]
    fn test_v4_gss_envelope_past_record_rejected() {
        let bytes = gss_v4_record(0x5102, 2, &gss_envelope(3000, &[]));
        rejected_request(&bytes, 0x5102, NFSPROC4_COMPOUND, "malformed_data");
    }

    #[test]
    fn test_v4_gss_reply_unwrap_rejects_its_own_tx() {
        let settings = Settings::load(&BTreeMap::new()).unwrap().unwrap();
        let mut state = State::default();
        for xid in [0x6100u32, 0x6101] {
            state.id += 1;
            state.enqueue(Transaction { id: state.id, xid, version: 4, proc: NFSPROC4_COMPOUND,
                gss: Some((0, 2)), ..Default::default() }, settings);
        }
        let bytes = gss_v4_reply_record(0x6100, &gss_envelope(RPC_MAX_CREDS_SIZE, &[]));
        assert_eq!(state.feed(1, &bytes, settings), bytes.len());
        assert_eq!(state.pending.len(), 2);
        assert!(state.pending[0].done);
        assert_eq!(state.pending[0].error, Some("malformed_data"));
        assert!(!state.pending[1].done);
        assert_eq!(state.pending[1].error, None);
        assert_eq!(state.skip[1], 0);
    }

    #[test]
    fn test_v4_gss_reply_unwrap_without_tx() {
        let settings = Settings::load(&BTreeMap::new()).unwrap().unwrap();
        let mut state = State::default();
        // No file or operation transaction, only an RPC request association.
        let call = gss_v4_record(0x6200, 2, &gss_envelope(12, &compound_head(0)));
        assert_eq!(state.feed(0, &call, settings), call.len());
        assert_eq!(state.id, 0);
        let bytes = gss_v4_reply_record(0x6200, &gss_envelope(8, &[]));
        assert_eq!(state.feed(1, &bytes, settings), bytes.len());
        assert_eq!(state.pending.len(), 1);
        let tx = &state.pending[0];
        assert_eq!((tx.id, tx.xid, tx.proc), (1, 0x6200, NFSPROC4_COMPOUND));
        assert!(tx.done && !tx.is_read() && !tx.write() && tx.data.is_none());
        assert_eq!(tx.error, Some("malformed_data"));
        assert_eq!(state.skip[1], 0);
    }

    fn record(words: &[u32]) -> Vec<u8> {
        let len = 0x8000_0000 | (words.len() as u32 * 4);
        std::iter::once(len).chain(words.iter().copied()).flat_map(u32::to_be_bytes).collect()
    }

    #[test]
    fn evict_oldest_open_transaction_at_capacity() {
        let mut settings = Settings::load(&BTreeMap::new()).unwrap().unwrap();
        settings.limit = 1;
        let mut state = State::default();
        for id in 1..=4 {
            state.enqueue(Transaction { id, ..Default::default() }, settings);
            assert_eq!(state.pending.iter().filter(|t| !t.done).count(), id.min(2) as usize);
        }
        for i in 0..2 {
            assert_eq!(state.pending[i].error, Some("too_many_transactions"));
            assert!(state.pending[i].truncated);
            assert_eq!(state.pending[i + 2].error, None);
        }
    }

    #[test]
    fn eviction_counts_completed_transactions_but_not_request_map_entries() {
        let mut settings = Settings::load(&BTreeMap::new()).unwrap().unwrap();
        settings.limit = 1;
        let mut state = State::default();
        state.enqueue(Transaction { id: 1, ..Default::default() }, settings);
        // READ request metadata has no transaction ID until a reply.
        state.enqueue(Transaction { xid: 12, ..Default::default() }, settings);
        state.enqueue(Transaction { id: 2, done: true, ..Default::default() }, settings);
        assert!(!state.pending[0].done);
        // The completed transaction is still allocated until cleanup.
        state.enqueue(Transaction { id: 3, ..Default::default() }, settings);
        assert_eq!(state.pending[0].error, Some("too_many_transactions"));
        assert!(!state.pending[1].done);
        assert!(!state.pending[3].done);
    }

    #[test]
    fn commit_closes_existing_write_by_handle() {
        let mut state = State::default();
        let settings = Settings::load(&BTreeMap::new()).unwrap().unwrap();
        let write = record(&[40, 0, 2, 100003, 3, 7, 0, 0, 0, 0, 4, 22, 0, 0, 4, 0, 4, 42]);
        let commit = record(&[41, 0, 2, 100003, 3, 21, 0, 0, 0, 0, 4, 22, 0, 0, 4]);
        assert_eq!(state.feed(0, &write, settings), write.len());
        assert!(!state.pending[0].last);
        assert_eq!(state.feed(0, &commit, settings), commit.len());
        assert_eq!(state.id, 1);
        assert!(state.pending[0].last);
        assert_eq!(state.pending[0].last_xid, Some(41));
        assert_eq!(state.retained, 4);
    }

    #[test]
    fn test_chunk_queue_add() {
        // record tail beyond the file data is fill/slack: it cannot grow the queue
        assert_eq!(chunk_queue_add(1880, 100, 0), 0);
        // plain continuation: all of the input is queued file data
        assert_eq!(chunk_queue_add(1000, 500, 900), 500);
        // the cap that motivated the fix: only the file bytes the chunk still
        // misses may be added, however long the record promise is
        assert_eq!(chunk_queue_add(4096, 4096, 100), 100);
    }

    #[test]
    fn test_ooo_queue_backstop_thresholds() {
        let mut settings = Settings::load(&BTreeMap::new()).unwrap().unwrap();
        let backstops = |s: Settings| [s.queue(0).backstop(), s.queue(1).backstop()];
        assert_eq!(backstops(settings).map(|l| l.bytes), [67108864; 2]);
        assert_eq!(backstops(settings).map(|l| l.chunks), [64; 2]);
        settings.queue_size = [8192, 4096];
        settings.queue_count = [32, 16];
        assert_eq!(backstops(settings).map(|l| l.bytes), [8192, 4096]);
        assert_eq!(backstops(settings).map(|l| l.chunks), [32, 16]);
        settings.queue_size = [0; 2];
        settings.queue_count = [0; 2];
        assert_eq!(backstops(settings).map(|l| l.bytes), [1 << 30; 2]);
        assert_eq!(backstops(settings).map(|l| l.chunks), [1024; 2]);
    }

    #[test]
    fn test_nfs_queue_limit_projection() {
        let mut settings = Settings::load(&BTreeMap::new()).unwrap().unwrap();
        settings.queue_size = [0, 150];
        settings.queue_count = [0; 2];
        let mut retained = 0;
        let read = || Transaction { version: 3, proc: 6, ..Default::default() };
        let mut file = read();
        let data = [0u8; 140];
        file.append(128, &data, settings, &mut retained).unwrap();
        assert_eq!(file.queued.bytes, 140);
        assert_eq!(file.append(268, &data, settings, &mut retained), Err("read_queue_size_exceeded"));
        assert!(file.queued.check_size(true, 150, 11).is_err());
        assert!(file.queued.check_size(true, 150, 10).is_ok());
        file.append(0, &data, settings, &mut retained).unwrap();
        assert_eq!(retained, 268);
        assert!(file.queued.is_empty());

        settings.queue_size = [0; 2];
        settings.queue_count = [0, 2];
        let mut second = read();
        for offset in [128, 256, 128] {
            second.append(offset, &data, settings, &mut retained).unwrap();
        }
        assert_eq!(second.queued.bytes, 280);
        assert_eq!(second.append(544, &data, settings, &mut retained), Err("read_queue_cnt_exceeded"));
    }

    #[test]
    fn queue_drains_in_file_order_and_charges_bytes_once() {
        let mut settings = Settings::load(&BTreeMap::new()).unwrap().unwrap();
        settings.queue_count = [2, 1];
        settings.queue_size = [4, 1];
        let mut retained = 0;
        let mut file = Transaction { version: 3, proc: 7, ..Default::default() };
        file.append(4, b"ef", settings, &mut retained).unwrap();
        file.append(2, b"cd", settings, &mut retained).unwrap();
        assert_eq!(file.append(6, b"g", settings, &mut retained), Err("write_queue_size_exceeded"));
        // Repeated offsets still have to pass the byte projection.
        assert_eq!(file.append(4, b"ef", settings, &mut retained), Err("write_queue_size_exceeded"));
        settings.queue_size[0] = 6;
        file.append(4, b"ef", settings, &mut retained).unwrap();
        assert_eq!(retained, 4);
        file.append(0, b"ab", settings, &mut retained).unwrap();
        assert_eq!(file.data.as_deref(), Some(b"abcdef".as_slice()));
        assert_eq!(file.queued.bytes, 0);
        assert_eq!(retained, 6);
        file.append(0, b"ab", settings, &mut retained).unwrap();
        assert_eq!(retained, 6);
    }

    #[test]
    fn zero_disables_the_configured_size_check_but_not_memory_accounting() {
        let config = [("app-layer.protocols.nfs.max-read-size".into(), "0".into())].into();
        let settings = Settings::load(&config).unwrap().unwrap();
        assert_eq!(settings.read, u32::MAX);
        assert_eq!(settings.write, 16777216);
        let mut retained = settings.body_limit();
        let mut tx = Transaction { version: 3, proc: 6, ..Default::default() };
        assert_eq!(tx.append(0, b"a", settings, &mut retained), Err("truncated_file_data"));
        assert!(tx.truncated && tx.data.is_none());
        assert_eq!(retained, settings.body_limit());
    }

    #[test]
    fn reads_use_separate_queue_limits() {
        let mut settings = Settings::load(&BTreeMap::new()).unwrap().unwrap();
        settings.queue_count = [0, 1];
        settings.queue_size = [0, 0];
        let mut file = Transaction { version: 3, proc: 6, ..Default::default() };
        let mut retained = 0;
        file.append(2, b"cd", settings, &mut retained).unwrap();
        assert_eq!(file.append(4, b"ef", settings, &mut retained), Err("read_queue_cnt_exceeded"));
        assert!(file.data.is_none());
        file.append(0, b"ab", settings, &mut retained).unwrap();
        assert_eq!(file.data.as_deref(), Some(b"abcd".as_slice()));
    }

    #[test]
    fn outstanding_reads_survive_file_cleanup_without_a_transaction_id() {
        let settings = Settings::load(&BTreeMap::new()).unwrap().unwrap();
        for first in [1, 2] {
            let mut state = State { passive: true, ..Default::default() };
            for xid in 1..=2 {
                let call = record(&[xid, 0, 2, 100003, 3, 6, 0, 0, 0, 0, 4, 42, 0, 0, 4]);
                assert_eq!(state.feed(0, &call, settings), call.len());
            }
            let reply = |id, value| record(&[id, 1, 0, 0, 0, 0, 0, 0, 4, 1, 4, value]);
            let one = reply(first, 98);
            assert_eq!(state.feed(1, &one, settings), one.len());
            let tx = &mut state.pending[0];
            assert_eq!(tx.id, 1);
            assert!(tx.retain_reads());
            assert_eq!(tx.xid, 3 - first);
            assert_eq!(tx.id, 0);
            assert!(tx.data.is_none());
            assert!(!state.unfinished(0) && !state.unfinished(1));
            let two = reply(3 - first, 99);
            assert_eq!(state.feed(1, &two, settings), two.len());
            let tx = &mut state.pending[0];
            assert_eq!(tx.id, 2);
            assert_eq!(tx.data.as_deref(), Some(99u32.to_be_bytes().as_slice()));
            assert!(!tx.retain_reads());
        }
    }

    #[test]
    fn late_read_header_accounts_once_without_reopening_closed_file() {
        let settings = Settings::load(&BTreeMap::new()).unwrap().unwrap();
        let mut state = State { passive: true, ..Default::default() };
        for xid in 1..=2 {
            let req = record(&[xid, 0, 2, 100003, 3, 6, 0, 0, 0, 0, 4, 42, 0, 0, 512]);
            assert_eq!(state.feed(0, &req, settings), req.len());
        }
        let first = record(&[1, 1, 0, 0, 0, 0, 0, 0, 4, 1, 4, 99]);
        let mut words = vec![2, 1, 0, 0, 0, 0, 0, 0, 512, 1, 512];
        words.resize(words.len() + 128, 42);
        let tail = record(&words);
        let first_delivery = [first.as_slice(), &tail[..160]].concat();
        assert_eq!(state.feed(1, &first_delivery, settings), first_delivery.len());
        assert_eq!(state.pending[0].chunks, 2);
        assert_eq!(state.pending[0].last_xid, Some(2));
        assert_eq!(state.feed(1, &tail[160..], settings), tail.len() - 160);
        assert_eq!(state.pending[0].chunks, 2);
        assert_eq!(state.pending[0].data.as_deref(), Some(99u32.to_be_bytes().as_slice()));
        assert_eq!(state.retained, 4);
    }

    #[test]
    fn interrupted_sparse_write_keeps_an_empty_file() {
        let settings = Settings::load(&BTreeMap::new()).unwrap().unwrap();
        let mut state = State::default();
        let mut words = vec![1, 0, 2, 100003, 3, 7, 0, 0, 0, 0, 4, 42, 0, 1, 512, 0, 512];
        words.extend([42; 128]);
        let write = record(&words);
        let prefix = &write[..180];
        assert_eq!(state.feed(0, prefix, settings), 0);
        assert_eq!(state.interrupt_record(0, prefix, settings), write.len() - prefix.len());
        assert_eq!(state.retained, 0);
        assert_eq!(state.pending.len(), 1);
        assert_eq!(state.pending[0].packet_file(), Some([].as_slice()));
        assert!(state.unfinished(0));
    }

    #[test]
    fn file_sync_signals_each_raw_direction_once() {
        let settings = Settings::load(&BTreeMap::new()).unwrap().unwrap();
        let mut state = State::default();
        let start = record(&[1, 0, 2, 100003, 3, 7, 0, 0, 0, 0, 4, 42, 0, 0, 4, 0, 4, 99]);
        assert_eq!(state.feed(0, &start, settings), start.len());
        assert_eq!(state.file_raw, [false; 2]);

        // The next WRITE extends the open file beyond a gap. Its FILE_SYNC
        // header ends the response before the request data is complete.
        let mut words = vec![2, 0, 2, 100003, 3, 7, 0, 0, 0, 0, 4, 42, 0, 512, 512, 2, 512];
        words.extend([42; 128]);
        let write = record(&words);
        assert_eq!(state.feed(0, &write[..100], settings), 0);
        assert_eq!(std::mem::take(&mut state.file_raw), [false, true]);
        assert_eq!(state.feed(0, &write[..180], settings), 0);
        assert_eq!(state.file_raw, [false; 2]);
        assert_eq!(state.feed(0, &write, settings), write.len());
        assert_eq!(state.file_raw, [true, false]);
    }

    #[test]
    fn split_write_finishes_before_xdr_padding() {
        let settings = Settings::load(&BTreeMap::new()).unwrap().unwrap();
        let mut state = State::default();
        let mut words = vec![1, 0, 2, 100003, 3, 7, 0, 0, 0, 0, 4, 42, 0, 0, 513, 2, 513];
        words.resize(words.len() + 129, 0x01010101);
        let write = record(&words);
        let end = write.len() - 3;
        for prefix in end..write.len() {
            let mut split = State::default();
            assert_eq!(split.feed(0, &write[..prefix], settings), 0);
            assert_eq!(split.file_progress(0), prefix);
            assert_eq!(split.feed(0, &write, settings), write.len());
            assert_eq!(split.file_progress(0), 0);
            assert_eq!(split.retained, 513);
        }
        assert_eq!(state.feed(0, &write[..180], settings), 0);
        assert_eq!(state.file_progress(0), 180);
        assert_eq!(state.id, 1);
        assert_eq!(state.pending.len(), 1);
        assert_eq!(state.pending[0].data.as_ref().unwrap().len(), 108);
        assert!(state.unfinished(0));
        assert_eq!(state.feed(0, &write[..end], settings), end);
        assert_eq!(state.id, 1);
        assert_eq!(state.pending[0].id, 1);
        assert_eq!(state.retained, 513);
        assert!(state.pending[0].last);
        assert_eq!(state.established_version, 0);
        assert_eq!(state.feed(0, &write[end..], settings), 3);
        assert_eq!(state.retained, 513);
        assert_eq!(state.skip[0], 0);
    }

    #[test]
    fn rpc_probe_distinguishes_pending_and_accepted_responses() {
        let reply = record(&[42, 1, 0, 0, 0, 0, 0]);
        assert_eq!(probe_rpc_reply(&reply[..8]), 0);
        assert_eq!(probe_rpc_reply(&reply[..12]), 1);
        assert_eq!(probe_rpc_reply(&reply), 1);
        assert_eq!(probe_rpc_reply(&record(&[42, 0, 0, 0, 0, 0, 0])), -1);
    }

    #[test]
    fn split_rpc_header_after_a_gap_is_retried_in_each_direction() {
        let settings = Settings::load(&BTreeMap::new()).unwrap().unwrap();
        let request = record(&[13, 0, 2, 100003, 3, 4, 0, 0, 0, 0, 4, 42, 1]);
        let reply = record(&[13, 1, 0, 0, 0, 0, 13]);
        let mut state = State { resync: [true; 2], skip: [2, 2], ..Default::default() };
        for (dir, rpc) in [request, reply].into_iter().enumerate() {
            // The known record tail ends two bytes into this delivery.
            // A second partial record precedes the next intact header.
            let data = [[0xff; 9].as_slice(), &rpc].concat();
            let used = state.feed(dir, &data[..17], settings);
            assert!((2..=9).contains(&used));
            assert!(state.resync[dir]);
            assert_eq!(state.feed(dir, &data[used..], settings), data.len() - used);
            assert!(!state.resync[dir]);
            assert!(!state.stopped);
        }
        assert_eq!(state.id, 1);
        assert!(state.pending[0].done);
        assert_eq!(state.pending[0].status, 13);
    }

    #[test]
    fn a_gap_during_resynchronization_discards_the_unconfirmed_marker() {
        let settings = Settings::load(&BTreeMap::new()).unwrap().unwrap();
        let mut state = State { resync: [true; 2], ..Default::default() };
        let bytes = [0x80, 0, 1, 0, 0, 0, 0, 3];
        assert_eq!(state.feed(1, &bytes, settings), 0);
        assert_eq!(state.interrupt_record(1, &bytes, settings), 0);
        state.skip[1] = 45;
        assert_eq!(state.interrupt_record(1, &[], settings), 45);
    }

    #[test]
    fn rejected_v2_read_reserves_a_transaction_but_no_file() {
        let mut settings = Settings::load(&BTreeMap::new()).unwrap().unwrap();
        settings.read = 1;
        let mut state = State::default();
        let request = record(&[1, 0, 2, 100003, 2, 6, 0, 0, 0, 0,
            1, 2, 3, 4, 5, 6, 7, 8, 0, 3, 3]);
        assert_eq!(state.feed(0, &request, settings), request.len());
        assert_eq!(state.id, 0);
        // Accepted RPC prefix, NFS status, 68 bytes of attributes,
        // three bytes of file data and one byte of XDR padding.
        let mut reply = vec![1, 1, 0, 0, 0, 0, 0];
        reply.extend([0; 17]);
        reply.extend([3, 0x61626300]);
        let response = record(&reply);
        assert_eq!(state.feed(1, &response, settings), response.len());
        let tx = &state.pending[0];
        assert_eq!((state.id, tx.id), (1, 1));
        assert_eq!(tx.error, Some("read_response_too_large"));
        assert!(tx.replied && tx.done && tx.last && !tx.has_file());
        assert_eq!(tx.metadata()["read"]["last_xid"], 0);
    }

    #[test]
    fn read_transaction_starts_at_the_version_specific_stage() {
        let settings = Settings::load(&BTreeMap::new()).unwrap().unwrap();
        let mut state = State::default();
        // NFSv2 has a fixed 32-byte file handle. Its request only
        // reserves the RPC association and must not consume a tx ID.
        let first = record(&[1, 0, 2, 100003, 2, 6, 0, 0, 0, 0,
            1, 2, 3, 4, 5, 6, 7, 8, 0, 32, 32]);
        assert_eq!(state.feed(0, &first, settings), first.len());
        assert!(state.pending[0].is_read());
        assert_eq!(state.pending[0].id, 0);
        assert_eq!(state.id, 0);

        let mut state = State::default();
        let second = record(&[1, 0, 2, 100003, 3, 6, 0, 0, 0, 0, 4, 42, 0, 0, 32]);
        assert_eq!(state.feed(0, &second, settings), second.len());
        assert!(state.pending[0].is_read());
        assert_eq!(state.pending[0].id, 1);
        assert_eq!(state.id, 1);
    }

    #[test]
    fn coalesced_calls_and_out_of_order_replies() {
        let settings = Settings::load(&BTreeMap::new()).unwrap().unwrap();
        let mut state = State::default();
        let first = record(&[1, 0, 2, 100003, 3, 1, 0, 0, 0, 0, 4, 42]);
        let second = record(&[2, 0, 2, 100003, 3, 4, 0, 0, 0, 0, 4, 43, 1]);
        for split in 0..first.len() {
            assert_eq!(state.feed(0, &first[..split], settings), 0);
            assert!(state.pending.is_empty());
        }
        let data = [first, second].concat();
        assert_eq!(state.feed(0, &data, settings), data.len());
        assert_eq!(state.id, 2);
        let reply = record(&[2, 1, 0, 0, 0, 0, 13]);
        assert_eq!(state.feed(1, &reply, settings), reply.len());
        assert!(!state.pending[0].done);
        assert!(state.pending[1].done);
        assert_eq!(state.pending[1].status, 13);
        assert_eq!(state.pending[1].metadata()["procedure"], "ACCESS");
    }

    #[test]
    fn procedure_range_includes_endpoints() {
        let field = Field::parse("nfs_procedure", "2<>4").unwrap();
        for proc in 1..=5 {
            let tx = Transaction { proc, version: 3, ..Default::default() };
            assert_eq!(field.matches(&tx), (2..=4).contains(&proc));
        }
        assert!(Field::parse("nfs_procedure", "unknown").is_err());
        let other = Field::parse("nfs_procedure", "!WRITE").unwrap();
        assert!(other.matches(&Transaction { version: 3, proc: 6, ..Default::default() }));
        let write = Field::parse("nfs_procedure", "WRITE").unwrap();
        for (version, proc) in [(3, 7), (4, 38)] {
            assert!(write.matches(&Transaction { version, proc, ..Default::default() }));
            assert!(!other.matches(&Transaction { version, proc, ..Default::default() }));
        }
    }

    #[test]
    fn rpc_program_and_detection_only() {
        let mut settings = Settings::load(&BTreeMap::new()).unwrap().unwrap();
        let mut state = State::default();
        let other = record(&[1, 0, 2, 100000, 3, 1, 0, 0, 0, 0]);
        assert_eq!(state.feed(0, &other, settings), other.len());
        assert!(!state.detected);
        settings.detect_only = true;
        let call = record(&[2, 0, 2, 100003, 3, 1, 0, 0, 0, 0, 4, 42]);
        assert_eq!(state.feed(0, &call, settings), call.len());
        assert!(state.detected);
        assert!(state.pending.is_empty());
    }
}

#[test]
fn test_record_tail() {
    // partial record: the tail is what the claim holds beyond the buffer
    assert_eq!(record_tail(1004, 500), 504);
    // an unaligned claim is not padded out: the record ends at the claim and
    // the next one starts there (issue-9196-nfs-filesync-partial-write pcap)
    assert_eq!(record_tail(897, 81), 816);
    // nothing buffered: the whole record body
    assert_eq!(record_tail(1002, 0), 1002);
    // complete record: nothing left to skip
    assert_eq!(record_tail(1002, 1002), 0);
}
