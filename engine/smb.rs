//! SMB over NetBIOS session records.
pub mod frames;
mod chunks;
mod cache;
#[allow(dead_code)]
#[path = "../rust/src/smb/dcerpc_records.rs"]
mod dcerpc_records;
pub use chunks::{Budget, Settings};
pub(crate) mod events;
mod files;
mod hooks;
mod pipes;
#[path = "../rust/src/smb/version.rs"]
pub(crate) mod version;
#[path = "../rust/src/smb/funcs.rs"]
mod funcs;

macro_rules! SCLogDebug {
    ($($args:tt)*) => { let _ = format_args!($($args)*); };
}

#[allow(dead_code)]
#[path = "../rust/src/smb/error.rs"]
mod error;
#[allow(dead_code, clippy::needless_return, clippy::let_and_return, clippy::match_like_matches_macro)]
#[path = "../rust/src/smb/nbss_records.rs"]
mod nbss_records;
#[allow(dead_code)]
#[path = "../rust/src/smb/smb_records.rs"]
mod smb_records;
#[allow(dead_code)]
#[path = "../rust/src/smb/wire.rs"]
mod wire;
#[allow(dead_code)]
#[path = "../rust/src/smb/commands1.rs"]
mod smb1;
#[allow(dead_code)]
#[path = "../rust/src/smb/commands2.rs"]
mod smb2;
#[path = "../rust/src/smb/smb3.rs"]
mod smb3;
#[allow(dead_code)]
#[allow(clippy::needless_return)]
#[path = "../rust/src/smb/smb1_records.rs"]
mod smb1_records;
#[allow(dead_code)]
#[allow(clippy::needless_return, clippy::upper_case_acronyms)]
#[path = "../rust/src/smb/smb2_records.rs"]
mod smb2_records;
#[allow(dead_code)]
#[path = "../rust/src/smb/smb_status.rs"]
mod smb_status;
#[allow(clippy::needless_return)]
#[path = "../rust/src/smb/ntlmssp_records.rs"]
mod ntlmssp_records;
#[allow(clippy::needless_return, clippy::single_match, clippy::manual_map)]
#[path = "../rust/src/smb/auth.rs"]
mod auth;

use crate::driver::{Replay, Sink, Stats};
use crate::flow::Flow;
use crate::rules::{Rule, Selection};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io;

pub(crate) const INSPECT_MIN: usize = 32768;

#[derive(Clone, Copy)]
pub(crate) struct FileView<'a> {
    pub data: &'a [u8],
    pub offset: usize,
    pub finish: bool,
    pub magic: Option<&'a str>,
}

#[derive(Clone, Copy)]
pub(crate) struct PolicyTransaction<'a> {
    pub id: u64,
    pub tx: &'a Value,
    pub version: u8,
    pub policy: &'a crate::firewall::MessageStatus,
    pub complete: bool,
    pub event: Option<events::Update>,
    pub info: Option<&'a Value>,
    pub file: Option<FileView<'a>>,
    pub call: Option<&'a crate::dcerpc::Call>,
}

#[derive(Clone, Copy)]
pub struct Event<'a> {
    pub file: Option<&'a Value>,
    pub flow: &'a Flow,
    pub number: Option<u64>,
    pub reverse: bool,
    pub tx: &'a Value,
    pub rule: Option<&'a Rule>,
}

const LOG_TYPES: [&str; 10] = ["file", "tree_connect", "negotiate", "dcerpc", "create",
    "session_setup", "ioctl", "rename", "set_file_path_info", "generic"];

#[derive(Default)]
pub struct LogTypes(u16);

impl LogTypes {
    pub fn load<'a>(types: impl Iterator<Item = &'a str>) -> Self {
        let mut mask = 0;
        for name in types {
            if let Some(index) = LOG_TYPES.iter().position(|&v| v == name) {
                mask |= 1 << index;
            } else {
                eprintln!("Warning: unknown type for smb logging: {name}");
            }
        }
        Self(mask)
    }

    pub fn accepts(&self, tx: &Value) -> bool {
        if self.0 == 0 { return true }
        let command = tx["command"].as_str().and_then(|name| name.split_once("_COMMAND_"))
            .map_or("", |(_, name)| name);
        let index = match command {
            _ if tx.get("dcerpc").is_some() => 3,
            _ if tx.get("rename").is_some() => 7,
            _ if tx.get("subcmd").is_some() || command == "SET_INFO" => 8,
            "READ" | "WRITE" | "READ_ANDX" | "WRITE_ANDX" | "WRITE_AND_CLOSE" => 0,
            "TREE_CONNECT" | "TREE_CONNECT_ANDX" => 1,
            "NEGOTIATE" | "NEGOTIATE_PROTOCOL" => 2,
            "CREATE" | "NT_CREATE_ANDX" => 4,
            "SESSION_SETUP" | "SESSION_SETUP_ANDX" => 5,
            "IOCTL" => 6,
            _ => 9,
        };
        self.0 & (1 << index) != 0
    }
}

struct Gap {
    start: u64,
    head: Vec<u8>,
    missing: usize,
    remaining: usize,
}

pub struct State {
    max_tx: usize,
    history: events::History,
    hooks: Option<Box<hooks::Hooks>>,
    pub(crate) stopped: bool,
    expired_request: bool,
    frames: Option<Box<frames::Frames>>,
    gaps: [Option<Gap>; 2],
    resync: [bool; 2],
    last_ack: [Option<u32>; 2],
    delivered: [u64; 2],
    // The file tracker consumes partial READ/WRITE records immediately.
    // Keep the NBSS prefix for decoding the completed record without
    // requiring TCP to keep the original segment descriptors alive.
    partial_file: [bool; 2],
    file_end: [Option<usize>; 2],
    file_tail: [Option<files::Tail>; 2],
    last_version: u8,
    files: files::Files,
    pipes: pipes::Pipes,
    negotiated: Option<(u32, u32)>,
    // Additional SMB1 requests can reuse the same multiplex ID, e.g.
    // the secondaries of a single NT transaction.
    outstanding: Vec<Value>,
    // A DCE/RPC pipe response parsed on the client's ACK remains
    // eligible for events through the server's next inspection pass.
    completed_pipe: Option<Value>,
    // The latest reply can receive a state event through the next
    // peer inspection. Packet guessing uses it only when enabled.
    guess_tx: bool,
    completed: Option<Value>,
    reply_pending: bool,
    updated: [bool; 2],
    delivered_reply: bool,
    // Completed transactions still occupy a slot until the opposite
    // group can inspect them. Do not keep their file buffers alive.
    pending_cleanup: [usize; 2],
    stopped_pending: [bool; 2],
    last_logged: u64,
    final_inspection: crate::rules::FinalInspection,
    pending: BTreeMap<(u64, u16), (u8, Value)>,
    inspect_request: bool,
    responses_inspected: bool,
    pending_policy: bool,
    inspected: std::collections::BTreeSet<(u64, u32, u32)>,
    dialect: Option<String>,
}

// Pattern registration probes the NBSS header and SMB signature at
// offset four on any TCP port. Additional port probes also recognize a
// preceding NetBIOS session exchange.
pub(crate) const MIN_REC_SIZE: usize = 4 + 32;

pub fn partial(data: &[u8], port: bool) -> bool {
    matches!(data.first(), Some(0)) && data.len() < MIN_REC_SIZE &&
        (data.len() < 8 || probe(data)) ||
        (port && matches!(data.first(), Some(0x81 | 0x82 | 0x85)))
}

pub fn detect(data: &[u8], port: bool) -> bool {
    (port || (data.len() >= MIN_REC_SIZE && data[0] == 0)) && probe(data)
}

fn probe(data: &[u8]) -> bool {
    use nbss_records::*;
    // A NetBIOS session can start with a request and a positive
    // response before the first SMB record. Only skip complete PDUs.
    let mut data = data;
    while let Ok((_, record)) = parse_nbss_record_partial(data) {
        match record.message_type {
            NBSS_MSGTYPE_SESSION_MESSAGE => return record.is_smb(),
            NBSS_MSGTYPE_SESSION_REQUEST | NBSS_MSGTYPE_POSITIVE_SSN_RESPONSE |
                    NBSS_MSGTYPE_KEEP_ALIVE => {
                let Some(next) = data.get(4 + record.length as usize..) else { break };
                data = next;
            }
            _ => break,
        }
    }
    false
}

#[test]
fn pipe_names_use_the_shared_service_lookup() {
    assert!(wire::pipe_service(b"\\srvsvc").1);
    assert!(wire::pipe_service(b"svcctl").1);
    assert!(!wire::pipe_service(b"\\wkssvc").1);
    assert!(!wire::pipe_service(b"mdssvc").1);
    assert!(!wire::pipe_service(b"\xff").1);
}

#[test]
fn signature_probes_are_independent_of_ports() {
    let mut message = [0; MIN_REC_SIZE];
    message[..8].copy_from_slice(b"\0\0\0\x20\xfeSMB");
    for len in 1..MIN_REC_SIZE {
        assert!(partial(&message[..len], false));
        assert!(!detect(&message[..len], false));
    }
    assert!(detect(&message, false));
    let session = [b"\x82\0\0\0".as_slice(), &message].concat();
    assert!(detect(&session, true));
    assert!(!detect(&session, false));
    message[7] = b'X';
    assert!(!detect(&message, true));
    assert!(!detect(&message, false));
}

#[test]
fn netbios_session_precedes_smb() {
    let bytes = b"\x81\0\0\x04name\x85\0\0\0\0\0\0\x40\xfeSMB";
    assert!(probe(bytes));
    for end in 0..bytes.len() { assert!(!probe(&bytes[..end])); }
    assert!(probe(b"\x82\0\0\0\0\0\0\x20\xffSMB"));
    assert!(!probe(b"\x83\0\0\0\0\0\0\x20\xffSMB"));
}

use wire::guid_to_string as guid;

fn host(os: &[u8], lm: &[u8]) -> Value {
    // Bound strings retained across request/response pairs.
    json!({"native_os": String::from_utf8_lossy(&os[..os.len().min(1024)]),
        "native_lm": String::from_utf8_lossy(&lm[..lm.len().min(1024)])})
}

// Keep only public session metadata for the logger and detectors.
struct Session {
    kind: &'static str,
    fields: Value,
    unusual_order: bool,
}

fn session(blob: &[u8]) -> Option<Session> {
    let parsed = auth::parse_secblob(blob)?;
    if let Some(ticket) = parsed.krb {
        let names: Vec<_> = ticket.sname.name_string.iter().take(64).collect();
        return Some(Session { kind: "kerberos", fields: json!({"realm":ticket.realm.0, "snames":names}),
            unusual_order: false })
    }
    let info = parsed.ntlmssp?;
    let text = |data: &[u8]| {
        let bytes: Vec<_> = data.iter().copied().filter(|&b| b != 0).take(4096).collect();
        String::from_utf8_lossy(&bytes).into_owned()
    };
    let mut fields = json!({"user": text(&info.user), "domain": text(&info.domain), "host": text(&info.host)});
    if let Some(version) = info.version { fields["version"] = json!(version.to_string()); }
    Some(Session { kind: "ntlmssp", fields, unusual_order: info.warning })
}

struct Record<'a> {
    offset: usize,
    // The header command can own an additional generic transaction
    // when a WRITE_ANDX appears later in the chain.
    write_parent: Option<u8>,
    pipe: Option<(&'a [u8], &'a [u8])>,
    create: Option<smb1_records::SmbRequestCreateAndXRecord>,
    setup: Option<Session>,
    tree_connect: Option<(String, String)>,
    host: Option<Value>,
    dos: bool,
    version: u8,
    message: u64,
    command: u16,
    session: u64,
    tree: u32,
    status: Option<u32>,
    data: &'a [u8],
}

fn parse<'a>(data: &'a [u8], chain: &mut Option<(u8, usize)>) -> Option<(&'a [u8], Record<'a>)> {
    if data.starts_with(b"\xffSMB") {
        let (_, mut r) = smb1_records::parse_smb_record(data).ok()?;
        let (command, offset) = chain.take().unwrap_or((r.command, smb1_records::SMB1_HEADER_SIZE));
        let write_parent = (r.is_request() && command == smb1::SMB1_COMMAND_WRITE_ANDX &&
            !matches!(r.command, smb1::SMB1_COMMAND_READ_ANDX | smb1::SMB1_COMMAND_WRITE_ANDX |
                smb1::SMB1_COMMAND_TRANS | smb1::SMB1_COMMAND_TRANS2)).then_some(r.command);
        r.command = command;
        // smb1_request_record_one reads CLOSE's FID at the start of
        // the parameter block, even for a chained close. Other AndX
        // parsers, including WRITE_ANDX, receive the subcommand offset.
        if command != smb1::SMB1_COMMAND_CLOSE { r.data = data.get(offset..)?; }
        if matches!(command, 0x24 | 0x2d | 0x2e | 0x2f | 0x73 | 0x74 | 0x75 | 0xa2) {
            if let Ok((_, header)) = smb1_records::smb1_parse_andx_header(r.data) {
                let next = usize::from(header.andx_offset);
                if header.andx_command != 0xff && next > offset && next < data.len() {
                    *chain = Some((header.andx_command, next));
                }
            }
        }
        let create = if command == 0xa2 && r.is_request() {
            smb1_records::parse_smb_create_andx_request_record(r.data, &r).ok().map(|(_, c)| c)
        } else { None };
        let pipe = if r.command == 0x25 && r.is_request() {
            smb1_records::parse_smb_trans_request_record(r.data, &r).ok()
                .and_then(|(_, t)| Some((t.pipe?.fid, t.data.data)))
        } else { None };
        let mut setup_info = None;
        let mut tree_connect = None;
        let native = match (r.command, r.is_request()) {
            (0x75, true) => {
                if let Ok((_, tree)) = smb1_records::parse_smb_connect_tree_andx_record(r.data, &r) {
                    let start = usize::from(tree.path.len() > 1);
                    let path: Vec<_> = tree.path.into_iter().skip(start).filter(|&b| b != 0).take(4096).collect();
                    tree_connect = Some((String::from_utf8_lossy(&path).into_owned(),
                        String::from_utf8_lossy(&tree.service[..tree.service.len().min(128)]).into_owned()));
                }
                None
            }
            (0x73, true) => smb1_records::parse_smb_setup_andx_record(r.data, &r).ok().map(|(_, setup)| {
                setup_info = session(setup.sec_blob);
                let h = setup.request_host;
                host(&h.native_os, &h.native_lm)
            }),
            (0x73, false) => smb1_records::parse_smb_response_setup_andx_record(r.data).ok().map(|(rem, _)| {
                let h = smb1_records::smb1_session_setup_response_host_info(&r, rem);
                host(&h.native_os, &h.native_lm)
            }),
            _ => None,
        };
        return Some((if chain.is_some() { data } else { &[] }, Record {
            offset, write_parent, pipe, create, setup: setup_info, tree_connect, host: native, dos: r.is_dos_error,
            version: 1, message: r.multiplex_id.into(), command: r.command.into(),
            session: r.user_id.into(), tree: r.tree_id.into(),
            status: r.is_response().then_some(r.nt_status), data: r.data,
        }))
    }
    let (rest, r) = if data.get(16)? & 1 == 0 {
        smb2_records::parse_smb2_request_record(data).ok()?
    } else {
        smb2_records::parse_smb2_response_record(data).ok()?
    };
    let setup = if r.command == 1 && r.is_request() {
        smb2_records::parse_smb2_request_session_setup(r.data).ok().and_then(|(_, setup)| session(setup.data))
    } else { None };
    Some((rest, Record {
        offset: 64, write_parent: None, pipe: None, create: None, setup, tree_connect: None, host: None, dos: false, version: 2, message: r.message_id, command: r.command, session: r.session_id,
        tree: r.tree_id, status: r.is_response().then_some(r.nt_status), data: r.data,
    }))
}

#[cfg(test)]
#[test]
fn chained_write_keeps_the_header_command_and_close_handle_origin() {
    let mut data = Vec::from(*b"\xffSMB");
    data.push(smb1::SMB1_COMMAND_LOCKING_ANDX);
    data.resize(smb1_records::SMB1_HEADER_SIZE, 0);
    data.extend_from_slice(&[2, smb1::SMB1_COMMAND_WRITE_ANDX, 0, 37, 0]);
    data.extend_from_slice(&[2, smb1::SMB1_COMMAND_CLOSE, 0, 42, 0]);
    data.extend_from_slice(&[3, 1, 2]);
    let mut chain = None;
    let (remaining, first) = parse(&data, &mut chain).unwrap();
    assert_eq!(first.write_parent, None);
    let (remaining, write) = parse(remaining, &mut chain).unwrap();
    assert_eq!(write.offset, 37);
    assert_eq!(write.write_parent, Some(smb1::SMB1_COMMAND_LOCKING_ANDX));
    let (remaining, close) = parse(remaining, &mut chain).unwrap();
    assert!(remaining.is_empty());
    assert_eq!(close.command, u16::from(smb1::SMB1_COMMAND_CLOSE));
    assert_eq!(close.data, first.data);
    assert_eq!(close.write_parent, None);
}

impl Record<'_> {
    fn name(&self) -> String {
        if self.version == 1 { smb1::smb1_command_string(self.command as u8) }
        else { smb2::smb2_command_string(self.command) }
    }

    fn request(&self, tx: &mut Value) {
        if let Some(info) = &self.setup { tx[info.kind] = info.fields.clone(); }
        if let Some((share, service)) = &self.tree_connect {
            // A tree ID is assigned by the response. The request's
            // placeholder is not the ID of the tree being created.
            tx["tree_id"] = json!(0);
            tx["share"] = json!(share);
            tx["service"] = json!({"request":service});
        }
        match (self.version, self.command) {
            (1, 0x72) => {
                tx["tree_id"] = json!(0);
                tx["session_id"] = json!(0);
                if let Ok((_, r)) = smb1_records::parse_smb1_negotiate_protocol_record(self.data) {
                    tx["client_dialects"] = json!(r.dialects.iter().take(64).map(|b|
                        String::from_utf8_lossy(b.get(1..b.len().min(65)).unwrap_or_default())).collect::<Vec<_>>());
                    tx["server_guid"] = json!("");
                }
            }
            (2, 0) => {
                if let Ok((_, r)) = smb2_records::parse_smb2_request_negotiate_protocol(self.data) {
                    tx["client_dialects"] = json!(r.dialects_vec.into_iter().take(64)
                        .map(smb2::smb2_dialect_string).collect::<Vec<_>>());
                    tx["client_guid"] = json!(guid(r.client_guid));
                    tx["server_guid"] = json!("");
                }
            }
            (2, 11) => {
                if let Ok((_, ctl)) = smb2_records::parse_smb2_request_ioctl(self.data) {
                    tx["function"] = json!(funcs::fsctl_func_to_string(ctl.function));
                }
            }
            (1, 0xa2) | (2, 5) => {
                for name in ["size", "created", "accessed", "modified", "changed"] { tx[name] = json!(0); }
                tx["fuid"] = json!("");
                let (name, disposition, options) = if let Some(create) = &self.create {
                    let name: Vec<_> = create.file_name.iter().copied().filter(|&b| b != 0).take(4096).collect();
                    (String::from_utf8_lossy(&name).into_owned(), create.disposition, create.create_options)
                } else if self.version == 2 {
                    let Ok((_, create)) = smb2_records::parse_smb2_request_create(self.data) else { return };
                    let name = create.data.as_chunks::<2>().0.iter().take(2048)
                        .map(|b| u16::from_le_bytes(*b)).collect::<Vec<_>>();
                    (String::from_utf16_lossy(&name), create.disposition, create.create_options)
                } else { return };
                let key = if options & 1 != 0 && !name.is_empty() { "directory" } else { "filename" };
                tx[key] = if name.is_empty() { json!("<share_root>") } else { json!(name) };
                tx["disposition"] = json!(["FILE_SUPERSEDE", "FILE_OPEN", "FILE_CREATE",
                    "FILE_OPEN_IF", "FILE_OVERWRITE", "FILE_OVERWRITE_IF"]
                    .get(disposition as usize).unwrap_or(&"UNKNOWN"));
                tx["access"] = json!(if options & 0x1000 != 0 { "delete on close" } else { "normal" });
            }
            (2, 3) => {
                tx["share_type"] = json!("UNKNOWN");
                if let Ok((_, r)) = smb2_records::parse_smb2_request_tree_connect(self.data) {
                    let Some(len) = r.share_name.first_chunk::<2>() else { return };
                    let Some(name) = r.share_name.get(2..2 + u16::from_le_bytes(*len) as usize) else { return };
                    let units = name.as_chunks::<2>().0.iter().take(2048)
                        .map(|b| u16::from_le_bytes(*b)).collect::<Vec<_>>();
                    tx["share"] = json!(String::from_utf16_lossy(&units).trim_end_matches('\0'));
                }
            }
            _ => {}
        }
    }

    fn response(&self, tx: &mut Value, dialect: &mut Option<String>) {
        match (self.version, self.command) {
            (1, 0x75) => {
                if let Ok((_, tree)) = smb1_records::parse_smb_connect_tree_andx_response_record(self.data) {
                    tx["service"]["response"] = json!(String::from_utf8_lossy(tree.service));
                    if tree.service == b"IPC" {
                        if let Some(name) = tx.as_object_mut().unwrap().remove("share") {
                            tx["named_pipe"] = name;
                        }
                    }
                }
            }
            (1, 0x72) => {
                if let Ok((_, r)) = smb1_records::parse_smb1_negotiate_protocol_response_record(self.data) {
                    *dialect = tx["client_dialects"][r.dialect_idx as usize].as_str().map(String::from);
                    tx["dialect"] = json!(dialect.as_deref().unwrap_or("unknown"));
                    tx["server_guid"] = json!(guid(r.server_guid));
                    tx["session_id"] = json!(0);
                    tx["tree_id"] = json!(0);
                }
            }
            (2, 0) => {
                if let Ok((_, r)) = smb2_records::parse_smb2_response_negotiate_protocol(self.data) {
                    *dialect = Some(smb2::smb2_dialect_string(r.dialect));
                    tx["dialect"] = json!(dialect);
                    tx["server_guid"] = json!(guid(r.server_guid));
                    tx["max_read_size"] = json!(r.max_read_size);
                    tx["max_write_size"] = json!(r.max_write_size);
                }
            }
            (2, 3) => {
                if let Ok((_, r)) = smb2_records::parse_smb2_response_tree_connect(self.data) {
                    if r.share_type == 2 {
                        if let Some(name) = tx.as_object_mut().unwrap().remove("share") {
                            tx["named_pipe"] = name;
                        }
                    }
                    tx["share_type"] = json!(match r.share_type {
                        1 => "FILE", 2 => "PIPE", 3 => "PRINT", _ => "UNKNOWN",
                    });
                }
            }
            _ => {}
        }
    }
}

impl State {
    pub(crate) fn guess(&self) -> Option<&Value> {
        let mut pending = self.pending.values().map(|(_, tx)| tx).chain(&self.outstanding);
        let tx = pending.next().or(self.completed.as_ref().filter(|_| self.guess_tx))?;
        pending.next().is_none().then_some(tx)
    }

    pub(crate) fn tracks_frames(&self) -> bool { self.frames.is_some() }

    pub(crate) fn oldest_frame(&self, dir: usize) -> Option<u64> {
        self.frames.as_ref()?.oldest(dir)
    }

    pub(crate) fn file_progress(&self, dir: usize, consumed: u64) -> u32 {
        if self.partial_file[dir] {
            self.delivered[dir].saturating_sub(consumed) as u32
        } else { 0 }
    }

    pub(crate) fn unfinished(&self, dir: usize) -> bool {
        if self.stopped_pending[dir] || self.pending_policy || self.files.unfinished() || self.final_inspection.pending(dir) || self.history.pending(dir) { return true }
        if dir == 1 && self.responses_inspected { return false }
        // Outstanding requests (including named pipe calls) can wait
        // for a response after their request cursor advanced.
        if dir == 0 && self.inspect_request {
            return self.pending.values().map(|(_, tx)| tx).chain(&self.outstanding)
                .chain(self.pipes.transactions()).any(|tx| tx["request_done"] != true)
        }
        !self.pending.is_empty() || !self.outstanding.is_empty() || self.pipes.active() != 0
    }

    fn new(settings: Settings, budget: Budget, log_frames: bool, inline: bool, rules: Selection<'_>) -> Self {
        Self {
            history: Default::default(),
            max_tx: settings.max_tx, stopped: false, expired_request: false,
            hooks: hooks::Hooks::new(rules, settings.max_tx),
            frames: frames::Frames::new(log_frames, inline, rules), gaps: Default::default(), last_ack: [None; 2],
            resync: [false; 2], delivered: [0; 2], partial_file: [false; 2], file_end: [None; 2],
            file_tail: [None, None], last_version: 0,
            files: files::Files::new(settings, budget),
            inspected: Default::default(), pipes: pipes::Pipes::new(settings), negotiated: None,
            outstanding: Vec::new(), completed_pipe: None, inspect_request: false, responses_inspected: false, pending_policy: false, guess_tx: false, completed: None, reply_pending: false, updated: [false; 2], delivered_reply: false, pending_cleanup: [0; 2], stopped_pending: [false; 2], last_logged: 0, final_inspection: Default::default(), pending: Default::default(), dialect: None,
        }
    }

    fn request_tx(&self, record: &Record, flow: &mut Flow, command: String, one_way: bool) -> Value {
        flow.transactions += 1;
        json!({"id":flow.transactions, "command":command,
            "dialect":self.dialect.as_deref().unwrap_or("unknown"), "session_id":record.session,
            "tree_id":record.tree, "request_done":true, "response_done":one_way})
    }

    fn update(&mut self, record: &Record, flow: &mut Flow) -> Option<(u8, Value)> {
        let key = (record.message, record.command);
        if let Some(status) = record.status {
            // A multi-protocol SMB1 negotiate request may get an SMB2 response.
            let (version, mut tx) = self.pending.remove(&key).or_else(||
                (record.version == 2 && record.command == 0).then(|| self.pending.remove(&(0, 0x72))).flatten())?;
            tx["status"] = json!(smb_status::smb_ntstatus_string(status).unwrap_or("UNKNOWN"));
            tx["status_code"] = json!(format!("0x{status:x}"));
            if record.dos {
                // SMB1 selects the status format via Flags2. Class
                // zero is still a DOS-format reply when the bit is clear.
                let code = (status >> 16) as u16;
                tx["status"] = json!(match status as u8 {
                    1 => wire::smb_dos_error_string(code),
                    2 => wire::smb_srv_error_string(code),
                    class => format!("UNKNOWN_{class:02x}_{code:04x}"),
                });
                tx["status_code"] = json!(format!("0x{code:04x}"));
            }
            if let Some(h) = &record.host { tx["response"] = h.clone(); }
            tx["response_done"] = json!(status != smb_status::SMB_NTSTATUS_PENDING);
            if record.tree != 0 { tx["tree_id"] = json!(record.tree); }
            if record.session != 0 { tx["session_id"] = json!(record.session); }
            if status == 0 { record.response(&mut tx, &mut self.dialect); }
            if record.version == 2 && status == 0 && record.command == 0 {
                if let (Some(read), Some(write)) = (tx["max_read_size"].as_u64(), tx["max_write_size"].as_u64()) {
                    self.negotiated = Some((read as u32, write as u32));
                }
            }
            if status == 0 { self.files.created(record, &mut tx); }
            return Some((version, tx))
        }
        // Ordinary requests use the same configured transaction limit
        // as files and pipes, checked before dispatch in inspect_pipe.
        if record.version == 2 && self.pending.contains_key(&key) { return None }
        if record.version == 1 && record.command == 0x25 { return None }
        if record.version == 1 && record.command == 0x32 {
            let fields = self.files.trans2(record)?;
            let mut tx = self.request_tx(record, flow, record.name(), false);
            if let Value::Object(fields) = fields { tx.as_object_mut().unwrap().extend(fields); }
            return Some((1, tx))
        }
        let set_info = if record.version == 2 && record.command == 17 {
            let (_, info) = smb2_records::parse_smb2_request_setinfo(record.data).ok()?;
            if matches!(info.data, smb2_records::Smb2SetInfoRequestData::UNHANDLED) { return None }
            Some(info)
        } else { None };
        let one_way = record.version == 1 && matches!(record.command as u8,
            smb1::SMB1_COMMAND_NT_CANCEL | smb1::SMB1_COMMAND_TRANS2_SECONDARY | smb1::SMB1_COMMAND_LOCKING_ANDX);
        let mut tx = self.request_tx(record, flow, record.name(), one_way);
        // Session setup is scoped to the connection. The response can
        // later supply the wire tree ID, including the wildcard value.
        if (record.version, record.command) == (1, 0x73) { tx["tree_id"] = json!(0); }
        if let Some(h) = &record.host { tx["request"] = h.clone(); }
        record.request(&mut tx);
        if matches!((record.version, record.command), (2, 5) | (1, 0xa2)) {
            self.files.creating(record, &tx);
        }
        if let Some(info) = set_info {
            use smb2_records::Smb2SetInfoRequestData;
            let disposition = matches!(info.data, Smb2SetInfoRequestData::DISPOSITION(_));
            let filename = self.files.filename(record, info.guid, disposition).unwrap_or("<unknown>");
            tx["fuid"] = json!(guid(info.guid));
            match info.data {
                Smb2SetInfoRequestData::RENAME(rename) => {
                    let bytes: Vec<_> = rename.name.iter().copied().filter(|&b| b != 0).take(4096).collect();
                    tx["set_info"] = json!({"class":"FILE_INFO","info_level":"SMB2_FILE_RENAME_INFO"});
                    tx["rename"] = json!({"from":filename,"to":String::from_utf8_lossy(&bytes)});
                }
                Smb2SetInfoRequestData::DISPOSITION(disposition) => {
                    tx["filename"] = json!(filename);
                    tx["access"] = json!(if disposition.delete { "delete on close" } else { "normal" });
                }
                Smb2SetInfoRequestData::UNHANDLED => unreachable!(),
            }
        }
        if record.version == 2 && record.command == 0 {
            if let Some((read, write)) = self.negotiated {
                tx["max_read_size"] = json!(read);
                tx["max_write_size"] = json!(write);
            }
        }
        Some((record.version, tx))
    }

    fn report_event(&mut self, packet: &mut files::Inspection<'_, impl Sink>, version: u8) -> io::Result<()> {
        self.files.report(packet, version, self.pending.values().map(|(_, tx)| tx)
            .chain(&self.outstanding).chain(self.pipes.transactions()).chain(&self.completed_pipe).chain(&self.completed))
    }

    // A fatal record ends both parsers. Release the unfinished
    // transactions on this packet, just as for a transaction limit.
    fn stop(&mut self, packet: &mut files::Inspection<'_, impl Sink>, version: u8,
            event: &'static str) -> io::Result<()> {
        self.stopped = true;
        packet.counts.smb_errors += 1;
        if packet.number.is_some() { packet.flow.parser_failure(packet.counts, "smb"); }
        self.outstanding.extend(std::mem::take(&mut self.pending).into_values().map(|(_, tx)| tx));
        self.pipes.finish(&mut self.outstanding);
        self.outstanding.sort_by_key(|tx| tx["id"].as_u64());
        let newest = packet.flow.transactions;
        let mut reported = false;
        for tx in self.outstanding.drain(..) {
            if tx["id"] == newest {
                packet.anomaly(version, &tx, event)?;
                reported = true;
            }
            packet.log_transaction(&tx, packet.reverse)?;
        }
        // An event on an already logged transaction does not produce
        // a second log while it waits for the other inspection group.
        if !reported && newest != 0 && newest != self.last_logged {
            packet.anomaly(version, &json!({"id":newest}), event)?;
        }
        Ok(())
    }

    fn full(&self) -> bool {
        self.pending.len() + self.outstanding.len() + self.files.active() +
            self.pipes.active() + self.pending_cleanup.iter().sum::<usize>() >= self.max_tx
    }

    fn inspect_pipe(&mut self, r: &Record, packet: &mut files::Inspection<'_, impl Sink>) -> io::Result<bool> {
        if self.stopped { return Ok(true) }
        // The parser shares a transaction limit between ordinary requests,
        // pipe calls and files. A single NBSS record can contain a chain.
        if self.full() {
            // Reaching the cap inside a compound request refuses the
            // new transaction. The parser only fails if the list is
            // still full at the start of the next stream delivery.
            if r.version == 2 && r.status.is_none() {
                // GET_INFO has no generic transaction.
                if r.command == smb2::SMB2_COMMAND_GET_INFO { return Ok(true) }
                packet.state_event = Some("too_many_transactions");
                self.report_event(packet, r.version)?;
                return Ok(true)
            }
            self.stop(packet, r.version, "too_many_transactions")?;
            return Ok(true)
        }
        if self.pipes.inspect(r, packet, self.dialect.as_deref(), &mut self.files, &mut self.outstanding)? {
            self.report_event(packet, r.version)?;
            if r.version == 2 && r.command == 9 && r.status.is_none() {
                self.files.observed_pipe(r);
            }
            return Ok(true)
        }
        Ok(false)
    }

    fn deliver_events(&mut self, packet: &mut files::Inspection<'_, impl Sink>) -> io::Result<()> {
        let dir = usize::from(packet.reverse);
        for item in self.history.collect(dir, packet.flow.transactions, packet.number.is_none()) {
            packet.inspect_events(item.version, &item.tx, item.update, item.file.as_ref())?;
        }
        Ok(())
    }

    fn transaction(&mut self, dir: usize, r: &Record, packet: &mut files::Inspection<'_, impl Sink>) -> io::Result<()> {
        if self.inspect_pipe(r, packet)? { return Ok(()) }
        let handled = self.files.record(r, packet, self.dialect.as_deref(), self.negotiated)?;
        self.report_event(packet, r.version)?;
        if handled {
            // The generic request follows the file transaction. Keep its
            // own ID even if the header command was already logged.
            if let Some(command) = r.write_parent {
                if !self.full() {
                    let tx = self.request_tx(r, packet.flow, smb1::smb1_command_string(command), false);
                    // The first generic transaction consumes the reply.
                    // Even a logged one-way parent stays in the lookup
                    // until the opposite direction's group inspects it.
                    // Inline and ACK delivery run on opposite packets.
                    packet.observe(r.version, &tx);
                    let inspect = packet.rules.tcp_group(packet.flow.ports[1], !packet.reverse);
                    match self.pending.entry((r.message, u16::from(command))) {
                        std::collections::btree_map::Entry::Vacant(entry) if !inspect => {
                            entry.insert((r.version, tx));
                        }
                        _ => self.outstanding.push(tx),
                    }
                }
            }
            return Ok(())
        }
        if (r.version, r.command, r.status) == (1, 0x72, None) {
            // SMB1 allows a single live negotiate transaction per
            // connection, even if a second request uses a new MID.
            if let Some((_, (_, tx))) = self.pending.iter().find(|((_, command), _)| *command == 0x72) {
                return packet.schedule(1, tx, &["duplicate_negotiate"], events::Origin::Transaction)
            }
        }
        let repeated = self.pending.get(&(r.message, r.command)).is_some_and(|(_, tx)| tx.get("status").is_some());
        let Some((version, tx)) = self.update(r, packet.flow) else { return Ok(()) };
        if r.version == 2 && r.command == 0 && r.status == Some(0) {
            let names = self.files.negotiated(&tx);
            packet.schedule(2, &tx, &names, events::Origin::Transaction)?;
        }
        if (dir == 1) != r.status.is_some() {
            let event = if dir == 1 { "request_to_client" } else { "response_to_server" };
            packet.anomaly(version, &tx, event)?;
        }
        if (r.version, r.command, r.status) == (1, 0x72, None) {
            match smb1_records::parse_smb1_negotiate_protocol_record(r.data) {
                Ok((_, request)) if request.dialects.iter().any(|d| d.len() <= 1) =>
                    packet.anomaly(version, &tx, "negotiate_malformed_dialects")?,
                Err(_) => packet.anomaly(version, &tx, "malformed_data")?,
                _ => {}
            }
        }
        if r.setup.as_ref().is_some_and(|info| info.unusual_order) {
            packet.anomaly(version, &tx, "unusual_ntlmssp_order")?;
        }
        let id = tx["id"].as_u64().unwrap();
        if r.status.is_some() { packet.history.response(&tx); }
        packet.observe(version, &tx);
        let mut alerts = Vec::new();
        for (_, rule) in packet.rules.smb() {
            if rule.hook().is_some() || self.inspected.remove(&(id, rule.gid, rule.sid)) || repeated ||
                !rule.matches_smb(packet.flow, packet.reverse, version, &tx, false) { continue }
            if rule.transaction_alert(packet.flow, packet.reverse, packet.counts, (id - 1) as usize) {
                alerts.push(rule);
            }
        }
        for rule in alerts {
            packet.output.smb(Event { file: None, flow: packet.flow, number: packet.number,
                reverse: packet.reverse, tx: &tx, rule: Some(rule) })?;
        }
        if tx["response_done"] == true || packet.flow.session.asynchronous || self.pipes.truncated {
            packet.log_transaction(&tx, packet.reverse)?;
            self.last_logged = self.last_logged.max(id);
            if packet.number.is_some() {
                // One-way transactions are complete as soon as the
                // request is parsed, but the other group still has
                // to inspect them. An inline ACK alone cannot do so.
                self.delivered_reply |= r.status.is_some();
                let one_way = r.status.is_none() && tx["response_done"] == true;
                if (one_way || r.status.is_some() && !packet.reverse) &&
                        packet.rules.tcp_group(packet.flow.ports[1], !packet.reverse) {
                    self.pending_cleanup[usize::from(!packet.reverse)] += 1;
                }
            }
            self.completed = Some(tx);
        } else if r.status.is_none() && self.pending.contains_key(&(r.message, r.command)) {
            self.outstanding.push(tx);
        } else {
            self.pending.insert((r.message, r.command), (version, tx));
        }
        Ok(())
    }

    // When a complete delivery follows a gap the older transactions
    // cannot keep waiting for that direction. The newest transaction
    // can still span the next message. Files track their own ranges.
    fn complete_after_gap(&mut self, dir: usize, packet: &mut files::Inspection<'_, impl Sink>)
            -> io::Result<()> {
        let newest = packet.flow.transactions;
        let mut done = Vec::new();
        let mut keep = |tx: &mut Value| {
            if tx["id"].as_u64().is_none_or(|id| id >= newest) { return true }
            tx["request_done"] = json!(true);
            if dir == 1 { tx["response_done"] = json!(true); }
            if tx["response_done"] != true { return true }
            done.push(tx.take());
            false
        };
        self.pending.retain(|_, (_, tx)| keep(tx));
        self.outstanding.retain_mut(&mut keep);
        self.pipes.complete_after_gap(keep);
        done.sort_by_key(|tx| tx["id"].as_u64());
        for tx in done {
            packet.log_transaction(&tx, packet.reverse)?;
        }
        Ok(())
    }

    fn consume(&mut self, dir: usize, start: u64, mut data: &[u8],
               packet: &mut files::Inspection<'_, impl Sink>) -> io::Result<usize> {
        if self.stopped { return Ok(data.len()) }
        // A duplicate ACK delivers no new file data, even when the
        // parser still needs the original NBSS header.
        let end = start + data.len() as u64;
        if end <= self.delivered[dir] { return Ok(0) }
        self.delivered[dir] = end;
        // Check the transaction limit on parser entry, before allocating
        // frames for a new NBSS record. A compound can also fill it.
        if self.full() {
            // A passive ACK may stop the parser before the requests
            // can be inspected. Keep the outstanding inspection cursors
            // for shutdown, without keeping the transaction list alive.
            if dir != usize::from(packet.reverse) && !packet.flow.session.asynchronous && !self.pending.is_empty() {
                self.stopped_pending = [!packet.rules.tcp_group(packet.flow.ports[1], false), true];
            }
            self.stop(packet, self.last_version, "too_many_transactions")?;
            return Ok(data.len())
        }
        self.partial_file[dir] = false;
        let initial = data.len();
        if let Some(hooks) = packet.hooks.as_mut() { hooks.parsed = Some(dir); }
        self.files.check_queue(dir != 0, packet)?;
        if let Some(gap) = &self.gaps[dir] {
            if data.len() < gap.remaining { return Ok(0) }
            let gap = self.gaps[dir].take().unwrap();
            if let Some(frames) = self.frames.as_mut().filter(|_| !gap.head.is_empty()) {
                frames.record(packet.flow, packet.rules, dir, gap.start, frames::Span {
                    head: &gap.head, gap: gap.missing, tail: &data[..gap.remaining] });
            }
            data = &data[gap.remaining..];
        }
        if let Some(mut tail) = self.file_tail[dir].take() {
            let used = self.files.continue_file(dir, &mut tail, data, packet)?;
            if let Some(frames) = &mut self.frames {
                frames.continue_file(packet.flow, packet.rules, dir, &data[..used], 0, tail.left() == 0);
            }
            self.report_event(packet, tail.version)?;
            if tail.left() > 0 {
                self.file_tail[dir] = Some(tail);
                return Ok(initial)
            }
            data = &data[used..];
        }
        // After a hole, finish any known file range before looking
        // for the next SMB message. Its four-byte NetBIOS header
        // must be present, even when the signature itself survived.
        if self.resync[dir] && !data.is_empty() {
            loop {
                let Ok((_, message)) = smb2_records::search_smb_record(data) else {
                    // Keep the possible start of a split signature.
                    return Ok(initial - data.len().min(3))
                };
                let offset = data.len() - message.len();
                if offset >= 4 {
                    data = &data[offset - 4..];
                    self.resync[dir] = false;
                    break
                }
                data = &message[4..];
                if data.is_empty() { return Ok(initial) }
            }
        }
        // A successful partial file transfer claims exactly its
        // remaining file bytes. The next NBSS header can therefore
        // precede the end advertised by the original record.
        if let Some(end) = self.file_end[dir].filter(|&end| end <= data.len()) {
            self.file_end[dir] = None;
            if let Ok((_, record)) = nbss_records::parse_nbss_record_partial(&data[..end]) {
                if let Some((_, r)) = parse(record.data, &mut None) {
                    let remaining = (record.length as usize).saturating_sub(record.data.len());
                    self.files.partial(&r, packet, self.dialect.as_deref(), self.negotiated, remaining)?;
                    self.report_event(packet, r.version)?;
                }
            }
            data = &data[end..];
        }
        let before = data.len();
        while let Ok((rest, record)) = nbss_records::parse_nbss_record(data) {
            if let Some(frames) = self.frames.as_mut().filter(|_| record.is_valid()) {
                frames.record(packet.flow, packet.rules, dir, start + (initial - data.len()) as u64,
                    frames::Span::new(&data[..data.len() - rest.len()]));
            }
            data = rest;
            if !record.is_smb() {
                if record.message_type == nbss_records::NBSS_MSGTYPE_SESSION_MESSAGE &&
                        record.data.get(1..4) != Some(b"SMB") {
                    self.stop(packet, self.last_version, "malformed_data")?;
                    return Ok(initial)
                }
                continue
            }
            if dir == 1 && std::mem::take(&mut self.expired_request) {
                packet.flow.detection.fail_request();
                packet.output.detection_anomaly(packet.flow, packet.number, packet.reverse, "smb",
                    "APPLAYER_DETECT_PROTOCOL_ONLY_ONE_DIRECTION")?;
            }
            let mut payload = record.data;
            let mut chain = None;
            while !payload.is_empty() {
                if payload.starts_with(b"\xfdSMB") {
                    // Transform records are opaque. Their declared length
                    // delimits each record inside the NetBIOS message.
                    match smb3::parse_smb3_transform_record(payload) {
                        Ok((next, _)) => payload = next,
                        Err(_) => {
                            self.stop(packet, 3, "malformed_data")?;
                            return Ok(initial)
                        }
                    }
                    continue
                }
                let Some((next, r)) = parse(payload, &mut chain) else {
                    if packet.flow.transactions != 0 && (payload.starts_with(b"\xffSMB") || payload.starts_with(b"\xfeSMB")) {
                        let version = if payload[0] == 0xff { 1 } else { 2 };
                        self.stop(packet, version, "malformed_data")?;
                        return Ok(initial)
                    }
                    break
                };
                if next.len() == payload.len() && chain.is_none() {
                    if packet.flow.transactions != 0 {
                        let tx = json!({"id": packet.flow.transactions});
                        packet.anomaly(r.version, &tx, "internal_error")?;
                    }
                    break
                }
                payload = next;
                self.last_version = r.version;
                self.transaction(dir, &r, packet)?;
                if self.stopped { return Ok(initial) }
            }
        }
        if before != 0 && data.is_empty() && packet.flow.gap[dir] {
            self.complete_after_gap(dir, packet)?;
        }
        if data.len() >= 512 {
            if let Ok((_, record)) = nbss_records::parse_nbss_record_partial(data) {
                if record.is_smb() {
                    if let Some((rest, r)) = parse(record.data, &mut None) {
                        let remaining = (record.length as usize).saturating_sub(record.data.len());
                        self.last_version = r.version;
                        let tail = self.files.partial(&r, packet, self.dialect.as_deref(), self.negotiated, remaining)?;
                        self.report_event(packet, r.version)?;
                        self.file_end[dir] = None;
                        if let Some(tail) = tail {
                            if tail.left() < remaining {
                                self.file_end[dir] = Some(data.len() + tail.left());
                            } else if tail.streamable && dir == usize::from(r.status.is_some()) &&
                                    rest.is_empty() {
                                // Each open frame ends with this file. Its
                                // offset, length and ID survive the header.
                                if let Some(frames) = &mut self.frames {
                                    frames.start_file(packet.flow, packet.rules, dir,
                                        start + (initial - data.len()) as u64, data, remaining);
                                }
                                self.file_tail[dir] = Some(tail);
                                return Ok(initial)
                            }
                        }
                        // File reads and writes expose their declared frames
                        // as soon as the parser has the partial record.
                        if remaining != 0 && matches!((r.version, r.command, dir),
                                (1, 0x2f, 0) | (2, 9, 0) | (1, 0x2e, 1) | (2, 8, 1)) {
                            self.partial_file[dir] = r.version == 2 || !self.files.pipe(&r);
                            if let Some(frames) = &mut self.frames {
                                frames.partial(packet.flow, packet.rules, dir,
                                    start + (initial - data.len()) as u64, data, remaining);
                            }
                        }
                        // RPC receives the available pipe data as a
                        // single slice. For other SMB2 pipe READs the
                        // parser simply skips to the next NBSS header.
                        if matches!((r.version, r.command, dir), (2, 9, 0) | (2, 8, 1)) && self.files.pipe(&r) {
                            if self.inspect_pipe(&r, packet)? { return Ok(initial) }
                            if dir == 1 && self.frames.is_none() && rest.is_empty() && remaining != 0 {
                                self.files.take_read(&r);
                                self.file_tail[dir] = Some(files::Tail::skip_read(remaining));
                                return Ok(initial)
                            }
                        }
                    }
                }
            }
        }
        Ok(initial - data.len())
    }

    fn inspect(&mut self, flow: &mut Flow, (dir, ack): (usize, Option<u32>), rules: Selection<'_>,
               counts: &mut Stats, output: &mut impl Sink, number: Option<u64>) -> io::Result<()> {
        let reverse = ack.map_or(dir == 1, |_| dir == 0);
        let Some(mut stream) = flow.streams[dir].take() else { return Ok(()) };
        let ack = ack.or_else(|| stream.inline_edge(flow.progress[1-dir].last_ack()));
        // The parser updates the flow and file loggers while reading
        // from the inline window. Keep its storage outside the mutable
        // flow borrow until this delivery completes.
        let history = flow.payloads.take_if(|_| stream.reads_history());
        let shared = flow.raw.take_if(|raw| history.is_none() && stream.inline_source(Some(raw), dir).is_some());
        let source = history.as_deref().and_then(|h| stream.logged_source(h, dir))
            .or_else(|| stream.inline_source(shared.as_deref(), dir));
        let mut hooks = self.hooks.take();
        let mut packet = files::Inspection { history: std::mem::take(&mut self.history), state_event: None,
            flow, rules, counts, output, number, reverse, hooks: hooks.as_deref_mut() };
        loop {
            let offset = stream.consumed;
            let mut result = Ok(());
            stream.feed_from(source, ack, |data| match self.consume(dir, offset, data, &mut packet) {
                Ok(n) => {
                    if let Some(frames) = &mut self.frames { frames.offered(dir, offset, data, n); }
                    n
                }
                Err(err) => { result = Err(err); 0 }
            });
            result?;
            // An ACK can confirm part of a hole in a file before it
            // reaches the next queued segment. Deliver just that part.
            if let Some(edge) = ack.filter(|_| self.resync[dir] || self.file_tail[dir].is_some()) {
                if self.resync[dir] && self.file_tail[dir].is_none() {
                    stream.skip_incomplete(edge, 8);
                }
                if let Some(gap) = stream.partial_gap(edge) {
                    if let Some(tail) = &mut self.file_tail[dir] {
                        let missing = gap.min(tail.left());
                        self.files.interrupt_file(dir, tail, gap);
                        if let Some(frames) = &mut self.frames {
                            frames.continue_file(packet.flow, packet.rules, dir, &[], missing, tail.left() == 0);
                        }
                        if tail.left() == 0 { self.file_tail[dir] = None; }
                    }
                    self.resync[dir] = true;
                    packet.flow.gap[dir] = true;
                    packet.flow.gap_count[dir] += 1;
                    break
                }
            }
            let Some((ack, gap_len)) = ack.and_then(|n| stream.gap_distance(n).map(|gap| (n, gap))) else { break };
            let start = stream.consumed;
            let before = stream.pending();
            self.file_end[dir] = None;
            self.partial_file[dir] = false;
            // A gap can fall between messages or interrupt a single
            // declared NBSS record. Do not feed its tail as another PDU.
            let prefix = if let Some(mut tail) = self.file_tail[dir].take() {
                let missing = gap_len.min(tail.left());
                self.files.interrupt_file(dir, &mut tail, gap_len);
                if let Some(frames) = &mut self.frames {
                    frames.continue_file(packet.flow, packet.rules, dir, &[], missing, tail.left() == 0);
                }
                if tail.left() > 0 { self.file_tail[dir] = Some(tail); }
                None
            } else if let Some(gap) = self.gaps[dir].take() {
                Some((gap.remaining.saturating_sub(before.len()), Vec::new()))
            } else if let Ok((_, record)) = nbss_records::parse_nbss_record_partial(before) {
                if let Some((_, r)) = parse(record.data, &mut None) {
                    self.files.interrupted(&mut packet, self.dialect.as_deref(), &r, record.length as usize, gap_len)?;
                    self.report_event(&mut packet, r.version)?;
                }
                let remaining = (record.length as usize + 4).saturating_sub(before.len());
                let head = if self.frames.is_some() && before.len() <= 1 << 20 { before.to_vec() } else { Vec::new() };
                Some((remaining, head))
            } else { None };
            let Some(missing) = stream.resume_line_gap(ack) else { break };
            self.resync[dir] = true;
            packet.flow.gap[dir] = true;
            packet.flow.gap_count[dir] += 1;
            if let Some((length, head)) = prefix {
                if missing >= length {
                    if let Some(frames) = self.frames.as_mut().filter(|_| !head.is_empty()) {
                        frames.record(packet.flow, packet.rules, dir, start,
                            frames::Span { head: &head, gap: length, tail: &[] });
                    }
                } else {
                    self.gaps[dir] = Some(Gap { head, missing, start, remaining: length - missing });
                }
            }
        }
        // Passive reassembly processes the peer on the packet crossing
        // the limit. The transaction logger already sees the depth flag
        // on the sender, even before its next ACK.
        let response_depth = if dir == 1 { stream.at_depth() }
            else { packet.flow.streams[1].as_ref().is_some_and(|s| s.at_depth()) };
        if response_depth && !self.pipes.truncated {
            // No further replies can reach the parser. Close outstanding
            // requests now, including calls on each named pipe, and stop
            // retaining new requests solely to match their replies.
            self.outstanding.extend(std::mem::take(&mut self.pending).into_values().map(|(_, tx)| tx));
            self.pipes.truncate_responses(&mut self.outstanding);
            self.outstanding.sort_by_key(|tx| tx["id"].as_u64());
            for mut tx in self.outstanding.drain(..) {
                tx["response_done"] = json!(true);
                packet.log_transaction(&tx, packet.reverse)?;
            }
        }
        if self.pipes.truncated && packet.flow.progress[0].at_depth() && self.pipes.active() != 0 {
            // Response-only calls cannot receive their missing request
            // once the request side also reaches the depth limit.
            let mut replies = Vec::new();
            self.pipes.finish(&mut replies);
            replies.sort_by_key(|tx| tx["id"].as_u64());
            for tx in replies { packet.log_transaction(&tx, packet.reverse)?; }
        }
        if let Some(history) = history {
            if self.partial_file[dir] { stream.own_logged(&history, dir); }
            packet.flow.payloads = Some(history);
        }
        if shared.is_some() { packet.flow.raw = shared; }
        packet.flow.streams[dir] = Some(stream);
        self.history = packet.history;
        self.hooks = hooks;
        Ok(())
    }
}

impl Flow {
    fn log_smb(&self, tx: &Value) -> bool {
        tx["id"].as_u64() != Some(1) || self.log_tx(crate::app_proto::App::Smb, 0)
    }
}

pub fn flush(flow: &mut Flow, number: u64, rules: &[Rule], output: &mut impl Sink) -> io::Result<()> {
    let Some(state) = &mut flow.smb else { return Ok(()) };
    let inspect_response = !state.pipes.completed.is_empty() && rules.iter().any(|r| r.tcp_group(flow.ports[1], true));
    for (tx, reverse) in std::mem::take(&mut state.pipes.completed) {
        if flow.log_smb(&tx) && flow.smb.as_ref().and_then(|s| s.hooks.as_ref()).is_none_or(|h| h.log_enabled(&tx)) {
            output.smb(Event { flow, number: Some(number), reverse, tx: &tx, rule: None, file: None })?;
        }
        if inspect_response && !reverse && tx["response_done"] == true {
            flow.smb.as_mut().unwrap().completed_pipe = Some(tx);
        }
    }
    if let Some(hooks) = flow.smb.as_mut().and_then(|s| s.hooks.as_mut()) { hooks.retire(); }
    Ok(())
}

impl State {
    fn inspect_pending(&mut self, packet: &mut files::Inspection<'_, impl Sink>, closed: bool) -> io::Result<()> {
        if let Some(hooks) = &mut self.hooks { hooks.inspect(packet)?; }
        if let Some(frames) = &mut self.frames {
            frames.flush(usize::from(packet.reverse), packet, closed, self.stopped)?;
            if self.stopped {
                for stream in packet.flow.streams.iter_mut().flatten() { stream.take_frame(); }
                self.frames = None;
            }
        }
        Ok(())
    }
}

// A rejected retransmission still delivers previously queued transactions
// and frames. Do not feed the rejected bytes or their ACK to the parser.
pub fn inspect_pending(flow: &mut Flow, reverse: bool, rules: Selection<'_>, counts: &mut Stats,
        output: &mut impl Sink) -> io::Result<()> {
    let Some(mut state) = flow.smb.take() else { return Ok(()) };
    let number = Some(counts.packets);
    let result = state.inspect_pending(&mut files::Inspection { history: Default::default(), state_event: None, flow, rules, counts,
        output, number, reverse, hooks: None }, false);
    flow.smb = Some(state);
    result
}

pub fn packet(flow: &mut Flow, input: crate::driver::MessagePacket, replay: &Replay,
              rules: Selection<'_>, counts: &mut Stats, output: &mut impl Sink) -> io::Result<bool> {
    let crate::driver::MessagePacket { packet: p, reverse, .. } = input;
    if replay.detect_only.identify(flow, crate::app_proto::App::Smb, counts) { return Ok(false) }
    let mut state = flow.smb.take().unwrap_or_else(|| {
        let mut state = Box::new(State::new(replay.smb_settings, replay.smb_budget.clone(),
            replay.log_frames, replay.inline, rules));
        if let Some((fw, _, _)) = input.firewall {
            state.hooks.get_or_insert_with(|| hooks::Hooks::enabled(state.max_tx));
            if fw.message_groups(flow, crate::app_proto::App::Smb).contains(&false) {
                state.pipes.logged = Some(cache::Cache::new(state.max_tx));
            }
        }
        state.guess_tx = replay.guess_tx;
        state.inspect_request = !output.transaction_logs().smb && rules.tcp_group(flow.ports[1], false);
        // A NetBIOS session request acknowledged on its own can exhaust
        // the request probe before any SMB header is visible. The short
        // positive response still allows detection on the server side.
        if let Some(stream) = &flow.streams[0] {
            let acked = flow.progress[0].detection_bytes(&flow.progress[1], replay.inline) as usize;
            let data = stream.pending();
            state.expired_request = data.first() == Some(&nbss_records::NBSS_MSGTYPE_SESSION_REQUEST)
                && acked > MIN_REC_SIZE && !probe(&data[..acked.min(data.len())]);
        }
        state
    });
    if !state.reply_pending { state.completed = None; }
    state.delivered_reply = false;
    state.final_inspection.inspect(usize::from(reverse));
    if reverse { state.pipes.inspect_responses(flow, Some(counts.packets), rules.rules, counts, output)?; }
    let dir = usize::from(reverse);
    if state.frames.is_some() {
        if let Some(peer) = flow.streams[1 - dir].as_mut() { peer.observe("smb", replay, rules.rules); }
    }
    let tcp = replay.budget.reassembly_depth();
    let mut depth = replay.smb_settings.depth;
    if depth != 0 { depth = depth.max(tcp); }
    if flow.session.file_store_match {
        // FileReassemblyDepth falls back to the TCP setting for zero
        // or absent file-store depth. A matching rule applies that value
        // even when the initial SMB parser depth was unlimited.
        let file = output.file_depth().filter(|&n| n > tcp).unwrap_or(tcp);
        if file == 0 || file > depth { depth = file; }
    }
    // SMB changes the session depth. Raw inspection must continue
    // through the same bytes or its cursor pins the segment queue at
    // the old TCP limit, even after the parser has consumed the data.
    flow.streams[dir].get_or_insert_with(|| Box::new(replay.budget.stream()));
    flow.select_file_depth(depth);
    // A single response can fill the 24-bit NBSS length, while the
    // worker budget still bounds all unconsumed stream data together.
    let stream = flow.streams[dir].as_mut().unwrap();
    stream.record_window((1 << 24) + 65536);
    if state.frames.is_some() { stream.observe("smb", replay, rules.rules); }
    // A large NBSS transfer can span several unacknowledged
    // segments. Use the inline buffer for contiguous delivery and
    // materialize the outstanding record if a hole needs recovery.
    let share = flow.session.disable_raw && !flow.session.asynchronous && !flow.skip_payload;
    if let Some(history) = flow.payloads.as_deref().filter(|_| stream.reads_history() ||
            flow.raw.as_ref().is_some_and(|raw| raw.history_view(dir)) ||
            !replay.inline && share && state.frames.is_some()) {
        stream.accept_logged(history, dir, p);
    } else {
        let contiguous = flow.raw.as_ref().is_some_and(|r| r.side(dir).contiguous());
        stream.accept_inline(flow.raw.as_deref(), dir, p, replay.inline && share && contiguous);
    }
    if let Some(frames) = &mut state.frames {
        let pending = stream.frame_data(flow.raw.as_deref(), flow.payloads.as_deref(), dir);
        frames.extend_previews(dir, stream.consumed, pending);
    }
    let number = Some(counts.packets);
    let cleanup = std::mem::take(&mut state.updated[dir]);
    let before = state.delivered;
    let transactions = flow.transactions;
    // An accepted reset delivers the sender's remaining bytes.
    // Its ACK does not release a new response on the opposite side.
    if replay.inline || flow.session.asynchronous || p.header[13] & 4 != 0 {
        state.inspect(flow, (dir, None), rules, counts, output, number)?;
    } else if p.header[13] & 0x14 == 0x10 {
        // Deliver the peer's acknowledged request first. It can close a
        // file before this segment confirms a hole in the READ response.
        // A segment starting exactly at the old ACK can confirm a
        // missing suffix for an open frame. Starting another record
        // requires acknowledged bytes on the far side of the hole.
        let gap = state.last_ack[dir].filter(|&ack| {
            if state.frames.is_some() && (state.partial_file[dir] || state.file_tail[dir].is_some()) {
                stream.acknowledged_gap(ack)
            } else { stream.acknowledged_data_after_gap(ack) }
        });
        let ack = u32::from_be_bytes(p.header[8..12].try_into().unwrap());
        state.last_ack[1 - dir] = Some(ack);
        state.inspect(flow, (1 - dir, Some(ack)), rules, counts, output, number)?;
        if let Some(ack) = gap {
            state.inspect(flow, (dir, Some(ack)), rules, counts, output, number)?;
        }
    }
    let mut blocked = false;
    if let Some((fw, _, wire)) = input.firewall.filter(|_| state.hooks.as_ref()
            .is_some_and(|hooks| hooks.messages(&state, reverse).next().is_some())) {
        flow.smb = Some(state);
        blocked = fw.filter_message(flow, p, reverse, (replay, wire), counts, output)?;
        state = flow.smb.take().unwrap();
        state.pending_policy = flow.firewall.skip_app;
        if !blocked {
            let messages = state.hooks.as_ref().unwrap().messages(&state, reverse);
            blocked = fw.messages(flow, p, reverse, messages, counts, output)?;
        }
    }
    let rules = if blocked { Selection::from(&[][..]) } else { rules };
    // A request can reach detection on the next client packet
    // before the server has assigned a tree ID or named-pipe type.
    if !reverse {
        let mut alerts = Vec::new();
        for (version, tx) in state.pending.values().filter(|(_, tx)| tx.get("share").is_some()) {
            let id = tx["id"].as_u64().unwrap();
            for (_, rule) in rules.smb() {
                if rule.hook().is_none() && rule.matches_smb(flow, false, *version, tx, true) &&
                    state.inspected.insert((id, rule.gid, rule.sid)) &&
                    rule.transaction_alert(flow, false, counts, (id - 1) as usize) {
                    alerts.push((rule, tx));
                }
            }
        }
        for (rule, tx) in alerts {
            output.smb(Event { flow, number, reverse: false, tx, rule: Some(rule), file: None })?;
        }
    }
    state.pipes.inspect_pending(flow, reverse, rules.rules, counts, output)?;
    let closed = p.header[13] & 4 != 0 || (flow.state() == "closed" && p.header[13] & 0x17 == 0x10);
    let mut packet = files::Inspection { history: Default::default(), state_event: None, flow, rules, counts, output, number, reverse, hooks: None };
    if !replay.inline || !p.payload.is_empty() {
        state.deliver_events(&mut packet)?;
    }
    state.inspect_pending(&mut packet, closed)?;
    // A pure inline ACK does not deliver an app update. A READ
    // closed by a client request still awaits a server inspection.
    if !replay.inline || !p.payload.is_empty() || packet.flow.parser_failed {
        packet.history = std::mem::take(&mut state.history);
        let pending = state.files.inspect(&mut packet)?;
        state.pending_cleanup[dir] = 0;
        if rules.tcp_group(packet.flow.ports[1], !reverse) {
            state.pending_cleanup[1 - dir] += pending;
        }
        state.history = packet.history;
    }
    // At depth, detection considers all responses complete. A
    // response-only RPC can still be waiting on its request or the
    // transaction logger. A new request needs another inspection.
    if transactions != packet.flow.transactions { state.responses_inspected = false; }
    if reverse && state.pipes.truncated && (!replay.inline || !p.payload.is_empty()) {
        state.responses_inspected = !packet.output.transaction_logs().smb &&
            rules.tcp_group(packet.flow.ports[1], true);
    }
    if reverse { state.completed_pipe = None; }
    state.history.retain(state.pending.values().map(|(_, tx)| tx).chain(&state.outstanding)
        .chain(state.pipes.transactions()).chain(&state.completed_pipe).chain(state.files.transactions()));
    // A passive ACK can complete a reply before the next packet
    // to the client. Keep its metadata for the response inspection.
    // Opposing ACK delivery schedules cleanup on the next packet
    // in each direction. Until cleanup a state event can still refer
    // to the last response, even without a peer signature group.
    if !replay.inline && before != state.delivered { state.updated = [true; 2]; }
    state.reply_pending = !replay.inline && !reverse && state.completed.is_some() &&
        (!cleanup || rules.tcp_group(packet.flow.ports[1], true));
    // Keep the inspection cursor even when no alerts requested a
    // copy of the completed transaction for metadata.
    if !replay.inline && !reverse && state.delivered_reply {
        state.final_inspection = crate::rules::FinalInspection::complete(rules, flow.ports[1], dir);
    }
    flow.smb = Some(state);
    if blocked { flush(flow, counts.packets, &[], output)?; }
    Ok(blocked)
}

pub fn finish(flow: &mut Flow, rules: Selection<'_>, counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
    let Some(mut state) = flow.smb.take() else { return Ok(()) };
    if flow.bypassed || flow.action == Some(crate::rules::Action::Drop) {
        flow.smb = Some(state);
        return Ok(())
    }
    for dir in 0..2 {
        state.inspect(flow, (dir, None), rules, counts, output, None)?;
        let mut packet = files::Inspection { history: Default::default(), state_event: None, flow, rules, counts,
            output, number: None, reverse: dir == 1, hooks: None };
        state.deliver_events(&mut packet)?;
        if let Some(hooks) = &mut state.hooks { hooks.inspect(&mut packet)?; }
        if dir == 0 {
            // The two EOF deliveries are separate packets. Flush the
            // request frames before inspecting the response so the
            // final response alerts precede its transaction log.
            if let Some(frames) = &mut state.frames {
                frames.flush(dir, &mut packet, true, state.stopped)?;
            }
            packet.history = std::mem::take(&mut state.history);
            state.files.finish_writes(&mut packet)?;
            state.history = packet.history;
            output.complete_packet()?;
        }
    }
    state.pipes.inspect_responses(flow, None, rules.rules, counts, output)?;
    let mut packet = files::Inspection { history: Default::default(), state_event: None, flow, rules, counts, output, number: None, reverse: false, hooks: None };
    if let Some(frames) = &mut state.frames {
        frames.flush(1, &mut packet, true, state.stopped)?;
    }
    packet.history = std::mem::take(&mut state.history);
    packet.hooks = state.hooks.as_deref_mut();
    state.files.inspect(&mut packet)?;
    state.outstanding.extend(std::mem::take(&mut state.pending).into_values().map(|(_, tx)| tx));
    state.pipes.finish(&mut state.outstanding);
    state.outstanding.sort_by_key(|tx| tx["id"].as_u64());
    for tx in state.outstanding.drain(..) {
        packet.log_transaction(&tx, false)?;
    }
    for (tx, reverse) in std::mem::take(&mut state.pipes.completed) {
        packet.log_transaction(&tx, reverse)?;
    }
    flow.smb = Some(state);
    Ok(())
}

#[cfg(test)]
mod legacy;
