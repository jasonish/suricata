//! Connection-oriented DCE/RPC and connectionless datagrams.
use crate::decode::Protocol;
use crate::driver::{Replay, Sink, Stats};
use crate::flow::Flow;
use crate::rules::Rule;
use nom8::number::Endianness;
use serde_json::{json, Value};
use std::{collections::{BTreeMap, BTreeSet, VecDeque}, io};

#[allow(dead_code)]
mod wire {
    include!("../rust/src/dcerpc/wire.rs");
}
mod parser {
    macro_rules! SCLogDebug { ($($arg:tt)*) => {} }
    include!("../rust/src/dcerpc/parser.rs");
}
#[allow(clippy::needless_return)]
pub(crate) mod detect {
    use crate::uint::{detect_match_uint, detect_parse_uint, DetectUintData};
    use uuid::Uuid;
    include!("../rust/src/dcerpc/conditions.rs");
}

mod interfaces {
    macro_rules! SCLogWarning { ($($arg:tt)*) => { eprintln!($($arg)*) } }
    include!("../rust/src/dcerpc/load_interfaces.rs");
}
use wire::*;

const MAX_CALLS: usize = 1024;
const MAX_CONTEXTS: usize = 64;
const MAX_STUB: usize = 1024 * 1024;
const MAX_BUFFER: usize = 4 * MAX_STUB;

#[derive(Clone, Copy)]
pub struct Settings {
    max_tx: usize,
    stub_size: usize,
}

impl Default for Settings {
    fn default() -> Self {
        Self { max_tx: MAX_CALLS, stub_size: MAX_STUB }
    }
}

impl Settings {
    pub fn load(config: &BTreeMap<String, String>, tcp: bool, log: &mut Vec<String>) -> Self {
        // The TCP registration reads the limits shared by both transports.
        let mut settings = Self::default();
        if tcp {
            if let Some(value) = config.get("app-layer.protocols.dcerpc.max-tx") {
                if let Ok(n) = value.parse::<usize>() {
                    settings.max_tx = n;
                } else {
                    // Preserve the diagnostic from SCRegisterDcerpcParser.
                    log.push("Error: dcerpc: Invalid value for smb.max-tx".into());
                }
            }
            settings.stub_size = stub_size(config, "dcerpc", log);
        }
        settings
    }
}

pub(crate) fn stub_size(config: &BTreeMap<String, String>, protocol: &str, log: &mut Vec<String>) -> usize {
    if let Some(value) = config.get(&format!("app-layer.protocols.{protocol}.max-stub-size")) {
        match crate::conf::get_memval(value) {
            Ok(size) if size > 0 => return size as u32 as usize,
            _ => {
                let module = protocol.split('.').next().unwrap();
                log.push(format!("Error: {module}: Invalid max-stub-size value"));
            }
        }
    }
    MAX_STUB
}

#[derive(Clone)]
pub struct Interface {
    pub uuid: uuid::Uuid,
    pub major: u16,
    pub first: bool,
    minor: u16,
    context: u16,
    call: u32,
    ordinal: u8,
    pub result: Option<u16>,
}

impl Interface {
    fn metadata(&self, opnum: Option<u16>) -> Value {
        let mut value = json!({"uuid":self.uuid, "version":format!("{}.{}", self.major, self.minor)});
        if let Some(result) = self.result { value["ack_result"] = json!(result); }
        if let Some(iface) = interfaces::DCERPC_INTERFACE_MAP.get(&self.uuid) {
            value["service"] = json!(iface.service);
            if let Some(name) = opnum.and_then(|n| iface.opcodes.get(&n)) {
                value["procedure"] = json!(name);
            }
        }
        value
    }
}

#[derive(Default)]
pub struct Call {
    bits: crate::hooks::Bits,
    pub id: u64,
    pub call: u32,
    minor: u8,
    activity: Option<uuid::Uuid>,
    pub opnum: Option<u16>,
    pub interfaces: Vec<Interface>,
    context: Option<u16>,
    command: [Option<u8>; 2],
    fragments: [u16; 2],
    pub stub: [Vec<u8>; 2],
    wire: [Vec<u8>; 2],
    truncated: [bool; 2],
    pub little: [bool; 2],
    pub(crate) complete: [bool; 2],
    hooks: crate::hooks::Transaction,
    dirty: [bool; 2],
    pub(crate) policy: crate::firewall::MessageStatus,
    inspected: [bool; 2],
    stub_inspected: [bool; 2],
    // A passive ACK can expose an empty response stub at progress
    // zero. Only matching rules need state before that side completes.
    early: BTreeSet<(bool, u32, u32)>,
    logged: bool,
}

impl Call {
    // The UDP activity header carries an operation number for the
    // logger. Only a parsed connection-oriented request sets the first
    // request flag used by the operation-number keyword.
    pub(crate) fn request_opnum(&self) -> Option<u16> {
        self.opnum.filter(|_| self.activity.is_none())
    }

    pub fn metadata(&self) -> Value {
        let mut value = if let Some(activity) = self.activity {
            json!({"activityuuid":activity,"seqnum":self.call,"rpc_version":"4.0"})
        } else {
            json!({"call_id":self.call,"rpc_version":format!("5.{}", self.minor)})
        };
        if let Some(req) = self.command[0] {
            value["request"] = json!(dcerpc_type_string(req));
            if req == DCERPC_TYPE_REQUEST {
                value["req"] = json!({"opnum":self.opnum,"frag_cnt":self.fragments[0],
                    "stub_data_size":self.stub[0].len()});
            }
            if matches!(req, DCERPC_TYPE_REQUEST | DCERPC_TYPE_BIND) && !self.interfaces.is_empty() && self.activity.is_none() {
                value["interfaces"] = Value::Array(self.interfaces.iter().map(|i| i.metadata(self.opnum)).collect());
            }
        } else if self.command[1].is_some_and(|n| matches!(n, 2 | 3 | 12 | 13 | 15)) {
            value["request"] = json!("REQUEST_LOST");
        }
        if let Some(resp) = self.command[1] {
            value["response"] = json!(dcerpc_type_string(resp));
            if resp == DCERPC_TYPE_RESPONSE {
                value["res"] = json!({"frag_cnt":self.fragments[1],"stub_data_size":self.stub[1].len()});
            }
        } else if self.command[0].is_some_and(|cmd| get_resp_type_for_req(cmd) != DCERPC_TYPE_UNKNOWN) {
            value["response"] = json!("UNREPLIED");
        }
        value
    }

    pub fn smb_metadata(&self, bound: &mut Vec<Interface>) -> Value {
        let mut value = self.metadata();
        // The SMB logger resolves interface names against the most
        // recent bind on the connection. Detection stays per pipe.
        if self.command[0] == Some(DCERPC_TYPE_BIND) {
            bound.clone_from(&self.interfaces);
        }
        value.as_object_mut().unwrap().remove("rpc_version");
        if let Some(opnum) = self.opnum {
            value["opnum"] = json!(opnum);
            value["req"].as_object_mut().unwrap().remove("opnum");
        }
        if let Some(items) = value.get_mut("interfaces").and_then(Value::as_array_mut) {
            for (item, iface) in items.iter_mut().zip(&self.interfaces) {
                if self.opnum.is_some() {
                    item.as_object_mut().unwrap().remove("ack_result");
                } else if iface.result.is_some() {
                    // The SMB logger copies ack_result only and emits the
                    // default reason even when the wire reason is nonzero.
                    item["ack_reason"] = json!(0);
                }
            }
        }
        self.resolve_pipe_interfaces(&mut value, bound);
        value
    }

    pub fn resolve_pipe_interfaces(&self, value: &mut Value, bound: &[Interface]) {
        if let Some(context) = self.context {
            value.as_object_mut().unwrap().remove("interfaces");
            let mut interfaces = Vec::new();
            for iface in bound.iter().filter(|i| i.context == context) {
                let mut fields = iface.metadata(self.opnum);
                fields.as_object_mut().unwrap().remove("ack_result");
                interfaces.push(fields);
            }
            if !interfaces.is_empty() { value["interfaces"] = Value::Array(interfaces); }
        }
    }

    // The interface table belongs to the association. A new bind or
    // ALTER_CONTEXT can replace a context before an earlier call is
    // inspected or logged, including unanswered calls at EOF.
    fn resolve_interfaces(&mut self, contexts: &[Interface]) {
        if self.command[0] == Some(DCERPC_TYPE_BIND) || self.context.is_some() {
            self.interfaces.clear();
            self.interfaces.extend(contexts.iter().filter(|i|
                self.context.map_or(i.call == self.call, |c| i.context == c)).cloned());
        }
    }

    fn retained(&self) -> usize {
        self.stub.iter().chain(&self.wire).map(Vec::len).sum()
    }

    pub fn payload(&self, dir: usize) -> Option<&[u8]> {
        (!self.wire[dir].is_empty()).then_some(self.wire[dir].as_slice())
    }

    // The payload buffer includes the RPC headers. Keep it separate from stub
    // data and never match a suffix at a memory limit as if it were EOF.
    fn remember(&mut self, dir: usize, bytes: &[u8], budget: &mut usize) {
        let data = &mut self.wire[dir];
        if self.truncated[dir] { return }
        if data.len() + bytes.len() > MAX_STUB || *budget + bytes.len() > MAX_BUFFER {
            *budget -= data.len();
            *data = Vec::new();
            self.truncated[dir] = true;
            return;
        }
        data.extend_from_slice(bytes);
        *budget += bytes.len();
    }

    fn append_limited(&mut self, dir: usize, bytes: &[u8], budget: &mut usize, limit: usize) {
        self.fragments[dir] = self.fragments[dir].saturating_add(1);
        let stub = &mut self.stub[dir];
        let size = bytes.len().min(limit.saturating_sub(stub.len())).min(MAX_BUFFER - *budget);
        stub.extend_from_slice(&bytes[..size]);
        *budget += size;
    }
}

#[derive(Clone, Copy)]
pub struct Event<'a> {
    pub flow: &'a Flow,
    pub tx: &'a Call,
    pub rule: Option<&'a Rule>,
    pub reverse: bool,
    pub number: Option<u64>,
}

struct Frame {
    id: u64,
    offset: u64,
    data: Vec<u8>,
}

impl Frame {
    fn views(&self, enabled: [bool; 3]) -> impl Iterator<Item = crate::frames::Frame<'_>> {
        let data = self.data.as_slice();
        let mut id = self.id;
        [("hdr", &data[..16], 0), ("pdu", data, 0), ("data", &data[16..], 16)]
            .into_iter().zip(enabled).filter_map(move |((kind, bytes, offset), on)| {
                if !on { return None }
                let frame = crate::frames::Frame { kind, bytes, id, offset: self.offset + offset,
                    length: bytes.len() as u64, complete: true, tx: None };
                id += 1;
                Some(frame)
            })
    }
}

// A passive ACK can log the call before the peer's final raw
// inspection. Retain only what the alert logger can still use.
pub(crate) struct Retired {
    pub id: u64,
    pub complete: [bool; 2],
    pub metadata: Value,
}

#[derive(Default)]
pub struct State {
    settings: Settings,
    frames: [Vec<Frame>; 2],
    updates: crate::hooks::Updates,
    parsed: Option<usize>,
    log_frames: bool,
    offset: [u64; 2],
    frame_id: [u64; 2],
    capture_frames: bool,
    stream_frames: bool,
    updated: [bool; 2],
    needed: [usize; 2],
    closing: bool,
    enabled: [bool; 3],
    pub capture_payload: bool,
    pub http_response: bool,
    calls: VecDeque<Call>,
    guess_tx: bool,
    retired: Option<Box<Retired>>,
    incomplete_at_close: [bool; 2],
    inspect_independently: [bool; 2],
    tx_logging: bool,
    final_inspection: crate::rules::FinalInspection,
    pending_inspection: bool,
    firewall: bool,
    inline: bool,
    contexts: Vec<Interface>,
    next: u64,
    retained: usize,
    errors: u64,
    stopped: bool,
}

impl State {
    pub(crate) fn guess(&self) -> Option<crate::packet_tx::Transaction<'_>> {
        use crate::packet_tx::Transaction;
        match self.calls.len() {
            0 => self.retired.as_deref().map(Transaction::DcerpcRetired),
            1 => self.calls.front().map(Transaction::Dcerpc),
            _ => None,
        }
    }

    fn retire(&mut self, index: usize, packet: bool) {
        let tx = self.calls.remove(index).unwrap();
        self.retained -= tx.retained();
        if self.guess_tx && packet {
            self.retired = Some(Box::new(Retired {
                id: tx.id, complete: tx.complete, metadata: tx.metadata(),
            }));
        }
    }

    pub(crate) fn partial_first_request(&self) -> bool {
        self.offset == [0, 0] && self.needed[0] > 0
    }

    pub(crate) fn unfinished(&self, dir: usize) -> bool {
        let pending = |side: usize| self.incomplete_at_close[side] ||
            self.calls.iter().any(|tx| !tx.complete[side] || !tx.stub_inspected[side]);
        // A pending response also holds the shared logging cursor,
        // even if request inspection completed on a passive ACK.
        self.tx_logging && self.calls.iter().any(|tx| !tx.logged) ||
            self.pending_inspection || self.final_inspection.pending(dir) || pending(dir) ||
            !self.inspect_independently[dir] && !(self.firewall && self.stopped) && pending(1 - dir)
    }

    pub fn pending(&self, id: u32) -> Option<&Call> {
        self.calls.iter().rev().find(|tx| tx.call == id && !tx.complete[1])
    }

    // A passive ACK can finish a response before inspection runs
    // in its direction. Move the call to the pipe's delivery queue
    // and keep its bytes charged until that inspection completes.
    pub(crate) fn queue_pipe_response(&mut self, id: u32) -> Option<Call> {
        let pos = self.calls.iter().rposition(|tx| tx.call == id && tx.complete[1])?;
        self.calls.remove(pos)
    }

    pub(crate) fn release_pipe_response(&mut self, tx: Call) {
        self.retained -= tx.retained();
    }

    pub(crate) fn retire_pipe_call(&mut self, id: u32) {
        if let Some(pos) = self.calls.iter().rposition(|tx| tx.call == id && !tx.complete[1]) {
            let tx = self.calls.remove(pos).unwrap();
            self.retained -= tx.retained();
        }
    }

    pub(crate) fn truncate_pipe_responses(&mut self) {
        self.calls.retain(|tx| {
            if !tx.complete[0] { return true }
            self.retained -= tx.retained();
            false
        });
    }

    // A pipe WRITE can supply the RPC header without the declared
    // request body. Keep the call ID for a possible reply, with the
    // default context and no fragments exposed to stub inspection.
    pub fn incomplete_pipe_request(&mut self, id: u32) -> Option<&Call> {
        let index = self.index(id, None, DCERPC_TYPE_REQUEST, 0, true)?;
        let tx = &mut self.calls[index];
        tx.command[0] = Some(DCERPC_TYPE_REQUEST);
        tx.complete[0] = true;
        tx.opnum = Some(0);
        tx.context = Some(0);
        Some(tx)
    }

    pub fn pipe_pdu(&mut self, data: &[u8], reply: bool, limit: usize) -> Option<&Call> {
        let (_, hdr) = parser::parse_dcerpc_header(data).ok()?;
        if hdr.rpc_vers != 5 || usize::from(hdr.frag_length) != data.len() ||
                (!matches!(hdr.hdrtype, 0 | 2) && hdr.pfc_flags & 3 != 3) ||
                (matches!(hdr.hdrtype, 0 | 2) && data.len() < 24) ||
                !matches!((reply, hdr.hdrtype), (false, 0 | 11 | 14) | (true, 2 | 3 | 12 | 13 | 15)) {
            return None;
        }
        self.calls.retain(|tx| {
            if !tx.complete[1] { return true }
            self.retained -= tx.retained();
            false
        });
        self.pdu(hdr, data, usize::from(reply), Some(limit))?;
        self.calls.iter().rev().find(|tx| tx.call == hdr.call_id)
    }

    fn index(&mut self, call: u32, activity: Option<uuid::Uuid>, cmd: u8, dir: usize, pipe: bool) -> Option<usize> {
        if let Some(i) = self.calls.iter().rposition(|tx| {
            tx.call == call && tx.activity == activity && !tx.complete[dir] &&
                (tx.command[dir] == Some(cmd) || (dir == 1 &&
                 tx.command[0].is_some_and(|req| is_resp_type_for_req(req, cmd))))
        }) { return Some(i) }
        if pipe {
            // Pipe transactions belong to the SMB session. Its parser
            // retires the corresponding call with the SMB transaction.
            if self.calls.len() >= MAX_CALLS { return None }
        } else if self.calls.len() > self.settings.max_tx {
            // Check before insertion, with the same strict comparison
            // as the TCP and UDP parsers. Let inspection and logging
            // drain the oldest unfinished pair on this delivery.
            if let Some(old) = self.calls.iter_mut().find(|tx| tx.complete != [true; 2]) {
                old.complete = [true; 2];
                old.hooks.update();
            }
        }
        self.calls.push_back(Call { call, activity, id: self.next, ..Call::default() });
        self.next += 1;
        Some(self.calls.len() - 1)
    }

    fn pdu(&mut self, hdr: DCERPCHdr, data: &[u8], dir: usize, smb_limit: Option<usize>) -> Option<()> {
        let little = hdr.packed_drep[0] & 0x10 != 0;
        let order = if little { Endianness::Little } else { Endianness::Big };
        // The reference exposes the raw remainder of the request after
        // its fixed prefix and the entire response body as stub data.
        let body = data.get(16..)?;
        let cmd = hdr.hdrtype;
        let dir = match cmd {
            DCERPC_TYPE_REQUEST | DCERPC_TYPE_BIND | DCERPC_TYPE_ALTER_CONTEXT => 0,
            DCERPC_TYPE_RESPONSE | DCERPC_TYPE_BINDACK | DCERPC_TYPE_ALTER_CONTEXT_RESP |
                DCERPC_TYPE_FAULT | DCERPC_TYPE_BINDNAK => 1,
            _ => dir,
        };
        if matches!(cmd, DCERPC_TYPE_REQUEST | DCERPC_TYPE_RESPONSE) && body.is_empty() {
            return Some(());
        }
        if cmd == DCERPC_TYPE_REQUEST && body.len() < 8 { return None }
        let i = self.index(hdr.call_id, None, cmd, dir, smb_limit.is_some())?;
        let tx = &mut self.calls[i];
        if self.capture_payload { tx.remember(dir, data, &mut self.retained); }
        tx.hooks.update();
        tx.minor = hdr.rpc_vers_minor;
        tx.dirty[dir] = true;
        tx.command[dir] = Some(cmd);
        tx.little[dir] = little;
        tx.complete[dir] = hdr.pfc_flags & 2 != 0 || !matches!(cmd, 0 | 2);
        // Header-only PDUs have no matching half. Both directions are
        // complete even though only the sender has a command.
        if !matches!(cmd, DCERPC_TYPE_REQUEST | DCERPC_TYPE_RESPONSE | DCERPC_TYPE_BIND |
                DCERPC_TYPE_BINDACK | DCERPC_TYPE_ALTER_CONTEXT | DCERPC_TYPE_ALTER_CONTEXT_RESP |
                DCERPC_TYPE_FAULT | DCERPC_TYPE_BINDNAK) {
            tx.complete = [true; 2];
        }
        match cmd {
            DCERPC_TYPE_BIND | DCERPC_TYPE_ALTER_CONTEXT => {
                let (mut rest, bind) = parser::parse_dcerpc_bind(body).ok()?;
                for ordinal in 0..bind.numctxitems {
                    let (tail, item) = parser::parse_bindctx_item(rest, order).ok()?;
                    rest = tail;
                    let interface = Interface {
                        uuid: uuid::Uuid::from_slice(&item.uuid).ok()?,
                        major: item.version, minor: item.versionminor, first: hdr.pfc_flags & 1 != 0,
                        context: item.ctxid, call: hdr.call_id, ordinal, result: None,
                    };
                    // Context IDs survive across calls. The result array in
                    // the reply uses positions within this bind, not IDs.
                    if let Some(slot) = self.contexts.iter_mut().find(|i| i.context == item.ctxid) {
                        *slot = interface;
                    } else if self.contexts.len() < MAX_CONTEXTS {
                        self.contexts.push(interface);
                    }
                }
                tx.interfaces = self.contexts.iter().filter(|i| i.call == hdr.call_id).cloned().collect();
            }
            DCERPC_TYPE_BINDACK | DCERPC_TYPE_ALTER_CONTEXT_RESP => {
                let (_, ack) = parser::parse_dcerpc_bindack(body).ok()?;
                for item in self.contexts.iter_mut().filter(|i| i.call == hdr.call_id) {
                    if let Some(result) = ack.ctxitems.get(usize::from(item.ordinal)) {
                        item.result = Some(result.ack_result);
                    }
                }
                tx.interfaces = self.contexts.iter().filter(|i| i.call == hdr.call_id).cloned().collect();
            }
            DCERPC_TYPE_REQUEST => {
                let (bytes, request) = parser::parse_dcerpc_request(body, order).ok()?;
                if tx.opnum.is_none() {
                    tx.opnum = Some(request.opnum);
                    tx.context = Some(request.ctxid);
                    tx.interfaces.extend(self.contexts.iter().filter(|i| i.context == request.ctxid).cloned());
                }
                if bytes.is_empty() && smb_limit.is_none() {
                    tx.complete[dir] = false;
                } else {
                    tx.append_limited(dir, bytes, &mut self.retained, smb_limit.unwrap_or(self.settings.stub_size));
                }
            }
            DCERPC_TYPE_RESPONSE => {
                // The SMB parser strips the allocation hint and context
                // from each fragment before applying its stub limit.
                if let Some(limit) = smb_limit {
                    tx.append_limited(dir, body.get(8..)?, &mut self.retained, limit);
                } else {
                    tx.append_limited(dir, body, &mut self.retained, self.settings.stub_size);
                }
            }
            _ => {}
        }
        Some(())
    }

    fn feed(&mut self, dir: usize, mut data: &[u8]) -> usize {
        let length = data.len();
        self.parsed = Some(dir);
        if dir == 1 && self.offset[dir] == 0 && data.starts_with(b"HTTP/1.") {
            if !self.http_response { self.errors += 1; }
            self.http_response = true;
            return length;
        }
        // A partial fragment wakes the parser once on its first
        // slice and again when the declared size has arrived.
        if length < self.needed[dir] { return 0 }
        self.updated[dir] = true;
        self.needed[dir] = 0;
        while data.len() >= 16 {
            let Ok((_, hdr)) = parser::parse_dcerpc_header(data) else { break };
            let n = usize::from(hdr.frag_length);
            if hdr.rpc_vers != 5 || n < 16 { return length }
            if n > data.len() { self.needed[dir] = n; break }
            // Header-only PDUs advance the stream and can update a call,
            // but the parser does not register any child frames for them.
            if self.capture_frames && n > 16 {
                if self.frames[dir].len() < 64 && self.retained + n <= MAX_BUFFER {
                    self.retained += n;
                    self.frames[dir].push(Frame { id: self.frame_id[dir] + 1, offset: self.offset[dir], data: data[..n].to_vec() });
                }
                self.frame_id[dir] += self.enabled.iter().filter(|&&on| on).count() as u64;
            }
            self.offset[dir] += n as u64;
            if self.pdu(hdr, &data[..n], dir, None).is_none() { self.errors += 1; }
            data = &data[n..];
        }
        if !data.is_empty() && data.len() < 16 { self.needed[dir] = 16; }
        length - data.len()
    }

    fn datagram(&mut self, data: &[u8]) -> Option<()> {
        let (body, h) = parser::parse_dcerpc_udp_header(data).ok()?;
        let fragment = body.get(..usize::from(h.fraglen))?;
        let dir = usize::from(h.pkt_type == DCERPC_TYPE_RESPONSE);
        let activity = uuid::Uuid::from_slice(&h.activityuuid).ok()?;
        let i = self.index(h.seqnum, Some(activity), h.pkt_type, dir, false)?;
        let tx = &mut self.calls[i];
        if self.capture_payload { tx.remember(dir, data, &mut self.retained); }
        tx.dirty[dir] = true;
        tx.command[dir] = Some(h.pkt_type);
        tx.complete[dir] = h.flags1 & 4 == 0 || h.flags1 & 2 != 0;
        if dir == 0 { tx.opnum = Some(h.opnum); }
        tx.append_limited(dir, fragment, &mut self.retained, self.settings.stub_size);
        Some(())
    }

    fn inspect_frames(&mut self, flow: &mut Flow, dir: usize, number: Option<u64>, rules: &[Rule],
                      counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
        use crate::frames::{End, Event as FrameEvent};
        let reverse = dir == 1;
        let end = match number {
            None => Some(End::Timeout),
            Some(n) if self.stopped || self.http_response => Some(End::ParserError(n)),
            // Reassembly stops before a segment that crosses depth.
            // Inspect the retained inline window once, without a
            // closing length or a second alert on the final ACK.
            Some(_) if flow.streams[dir].as_ref().is_some_and(|s| s.at_depth()) => Some(End::Partial),
            Some(n) if self.closing => Some(End::Ack(n)),
            _ => None,
        };
        let updated = std::mem::take(&mut self.updated[dir]);
        if !updated && end.is_none() {
            if let Some(stream) = &mut flow.streams[dir] {
                stream.slide_frame(flow.progress[1 - dir].last_ack());
            }
            return Ok(())
        }
        let stream = crate::frames::inspect_stream_end(flow, dir, "dcerpc", end, rules.iter().enumerate());
        if matches!(end, Some(End::ParserError(_))) {
            // The current packet flushes the open preview. An aborted
            // association cannot generate new frame alerts at shutdown.
            if let Some(peer) = &mut flow.streams[1 - dir] { peer.take_frame(); }
        } else {
            let mut batch = crate::rules::FrameBatch::new(flow, reverse);
            for (rank, rule) in rules.iter().enumerate() {
                if let Some(view) = stream.as_ref().filter(|v| v.matched(rank)) {
                    view.alert(flow, number, rule, counts, output)?;
                }
                let Some(kind) = rule.dcerpc_frame().or_else(|| rule.related_frame("dcerpc")) else { continue };
                for captured in &self.frames[dir] {
                    let Some(frame) = captured.views(self.enabled).find(|f| f.kind == kind) else { continue };
                    if batch.allows(rule, frame.id, frame.bytes) &&
                            rule.matches_dcerpc_frame(flow, reverse, frame.bytes) &&
                            rule.frame_alert(flow, reverse, counts) {
                        output.application_frame(FrameEvent { flow, protocol: "dcerpc", reverse,
                            number, frame, rule: Some(rule) })?;
                    }
                }
            }
        }
        if let Some(view) = stream { view.log_frame(flow, number, output)?; }
        for captured in self.frames[dir].drain(..) {
            self.retained -= captured.data.len();
            if self.log_frames {
                for frame in captured.views(self.enabled) {
                    output.application_frame(FrameEvent { flow, protocol: "dcerpc", reverse, number, frame, rule: None })?;
                }
            }
        }
        Ok(())
    }

    fn report_errors(&mut self, flow: &mut Flow, counts: &mut Stats) {
        if self.errors == 0 { return }
        let tcp = flow.proto == Protocol::Tcp;
        flow.parser_failure(counts, if tcp { "dcerpc_tcp" } else { "dcerpc_udp" });
        counts.dcerpc_errors[usize::from(tcp)] += std::mem::take(&mut self.errors);
    }

    fn inspect(&mut self, flow: &mut Flow, delivery: (Option<u64>, bool), finish: bool,
               rules: &[Rule], counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
        let (number, sender) = delivery;
        if number.is_some() { self.final_inspection.inspect(usize::from(sender)); }
        // Final logging drains both sides. The first synthetic packet
        // has already visited its own transaction hooks.
        let packet = (!finish).then_some(delivery);
        let protocol = usize::from(flow.proto == Protocol::Tcp);
        self.report_errors(flow, counts);
        counts.dcerpc_tx[protocol] += self.next.saturating_sub(flow.transactions);
        flow.transactions = self.next;
        let parsed = self.parsed.take();
        let hooks = flow.proto == Protocol::Tcp &&
            (self.firewall || rules.iter().any(|rule| rule.header.dcerpc && rule.hook().is_some()));
        if hooks {
            for dir in 0..2 {
                let reverse = dir == 1;
                if sender != reverse { continue }
                let delivery = number.map(|_| self.updates.packet(dir, parsed));
                let mut ready = Vec::new();
                for tx in self.calls.iter_mut().rev() {
                    if !tx.hooks.visit(dir, tx.complete[dir], delivery) { continue }
                    tx.resolve_interfaces(&self.contexts);
                    ready.push(&*tx);
                }
                for rule in rules.iter().filter(|r| r.header.dcerpc && r.hook().is_some()) {
                    for &tx in &ready {
                        if (rule.hook() == Some(0) || tx.complete[dir]) &&
                                rule.matches_dcerpc(flow, tx, reverse, None) &&
                                rule.scoped_alert(flow, reverse, counts, tx.id as usize, &tx.bits) {
                            output.dcerpc(Event { flow, tx, rule: Some(rule), reverse, number })?;
                        }
                    }
                }
            }
        }
        if protocol == 1 && (self.capture_frames || self.stream_frames) {
            for dir in 0..2 {
                if packet.is_some_and(|(_, rev)| rev != (dir == 1)) { continue }
                self.inspect_frames(flow, dir, number, rules, counts, output)?;
            }
        }
        // Visit the newest transaction first for ties in alert rank.
        // Finish logging in call order after inspecting the whole batch.
        for tx in self.calls.iter_mut().rev() {
            for dir in 0..2 {
                // Detection runs in the packet direction. A passive ACK
                // can make the opposite side available before its reply.
                if packet.is_some_and(|(_, rev)| usize::from(rev) != dir) ||
                    tx.request_opnum().is_none() && !tx.complete.iter().any(|v| *v) { continue }
                // Inline ACKs do not deliver the other half of a call.
                // Wait for application data or the synthetic EOF packet.
                if protocol == 1 && self.inline && number.is_some() && parsed.is_none() { continue }
                let stub_ready = tx.complete[dir] && !tx.stub_inspected[dir];
                if tx.inspected[dir] && !stub_ready { continue }
                let reverse = dir == 1;
                for rule in rules {
                    if hooks && rule.hook().is_some() { continue }
                    if rule.dcerpc_stub() {
                        if !stub_ready && (tx.inspected[dir] || !rule.dcerpc_field()) { continue }
                        if tx.early.contains(&(reverse, rule.gid, rule.sid)) { continue }
                    } else if tx.inspected[dir] { continue }
                    if !rule.matches_dcerpc(flow, tx, reverse, None) { continue }
                    if !stub_ready && rule.dcerpc_field() { tx.early.insert((reverse, rule.gid, rule.sid)); }
                    if !rule.scoped_alert(flow, reverse, counts, tx.id as usize, &tx.bits) { continue }
                    output.dcerpc(Event { flow, tx, rule: Some(rule), reverse, number })?;
                }
                tx.inspected[dir] = true;
                tx.stub_inspected[dir] |= stub_ready;
            }
        }
        let mut i = 0;
        while i < self.calls.len() {
            let tx = &mut self.calls[i];
            // A reply can precede the request or arrive after a missing
            // stream segment. Defer incomplete pairs to EOF or a parser gap.
            // Once request reassembly reaches its configured depth no
            // later input can supply a missing request for this response.
            let request_lost = flow.streams[0].as_ref().is_some_and(|s| s.at_depth());
            if (tx.complete[1] && (tx.complete[0] || request_lost || tx.command[1] == Some(DCERPC_TYPE_AUTH3))) ||
                    self.stopped || packet.is_none() ||
                    (!self.inline && request_lost && packet == Some((None, false))) ||
                    // In passive reassembly the last ACK closes either
                    // half. In inline mode the unanswered request waits
                    // for EOF, independently of the verdict mode.
                    (!self.inline && tx.complete[0] && number.is_some() &&
                        flow.tcp_state == "closed" && flow.flags.iter().all(|flags| flags & 1 != 0) &&
                        !flow.progress.iter().any(|side| side.missing_data_at_eof())) ||
                    (tx.complete[0] &&
                    tx.command[0].is_some_and(|cmd| get_resp_type_for_req(cmd) == DCERPC_TYPE_UNKNOWN)) {
                if !tx.logged {
                    tx.resolve_interfaces(&self.contexts);
                    if tx.bits.log_enabled() && flow.log_tx(crate::app_proto::App::Dcerpc, tx.id) {
                        output.dcerpc(Event { flow, tx, rule: None, reverse: false, number })?;
                    }
                    tx.logged = true;
                }
                // A passive ACK may finish the last call before its
                // sender gets to inspect the request or response stub.
                if packet.is_some() && ((hooks && !tx.hooks.finished()) ||
                        (tx.command.contains(&Some(DCERPC_TYPE_AUTH3)) && !tx.inspected.iter().all(|v| *v) &&
                            rules.iter().any(Rule::dcerpc_field)) ||
                        ((0..2).any(|dir| !tx.stub_inspected[dir] && !tx.stub[dir].is_empty()) &&
                            rules.iter().any(Rule::dcerpc_stub))) {
                    i += 1;
                    continue;
                }
                if (self.stopped || flow.tcp_state == "closed") && tx.complete != [true; 2] {
                    for dir in 0..2 {
                        // An inline delivery visits both sides before
                        // retiring a missing fragment. Passive inspection
                        // still owes the missing side a timeout packet.
                        let retired = (self.inline || self.firewall) && flow.gap[dir] &&
                            self.inspect_independently[1 - dir];
                        self.incomplete_at_close[dir] |= !tx.complete[dir] && !retired;
                    }
                }
                // An ACK can complete a reply or a one-way request
                // without running detection in its direction.
                let peer = usize::from(!sender);
                if number.is_some() && protocol == 1 && !self.inline &&
                        tx.complete[peer] && !tx.stub_inspected[peer] {
                    self.final_inspection = crate::rules::FinalInspection::complete(
                        rules.into(), flow.ports[1], usize::from(sender));
                    if (!tx.bits.log_enabled() || !flow.log_tx(crate::app_proto::App::Dcerpc, tx.id)) && output.transaction_logs().dcerpc {
                        self.final_inspection.hold_log();
                    }
                }
                self.retire(i, number.is_some());
            } else { i += 1; }
        }
        Ok(())
    }
}

pub(crate) use wire::dcerpc_type_string;

pub fn pipe_bind(data: &[u8]) -> bool {
    parser::parse_dcerpc_header(data).is_ok_and(|(body, h)| h.hdrtype == DCERPC_TYPE_BIND &&
        h.rpc_vers == 5 && h.pfc_flags & 3 == 3 && usize::from(h.frag_length) == data.len() &&
        parser::parse_dcerpc_bind(body).is_ok_and(|(_, b)| b.numctxitems > 0))
}

pub fn response(bytes: &[u8]) -> bool {
    bytes.starts_with(&[5, 0]) && parser::probe(bytes) == (true, false)
}

pub fn tcp_probe(data: &[u8]) -> bool {
    data.starts_with(&[5, 0]) && parser::probe(data).0
}

// Only requests register a UDP pattern. The two-byte prefix can
// also be a DNS transaction ID, so confirm the complete header before
// taking precedence over port-based protocol detection.
pub(crate) fn probe_udp(data: &[u8]) -> bool {
    data.starts_with(&[4, 0]) && parser::parse_dcerpc_udp_header(data).is_ok_and(|(body, h)|
        h.fragnum == 0 && body.len() >= usize::from(h.fraglen) &&
        h.flags2 & 0xfc == 0 && h.drep[0] & 0xee == 0 && h.drep[1] <= 3)
}

pub fn packet(flow: &mut Flow, input: crate::driver::MessagePacket, replay: &Replay,
              selected: crate::rules::Selection<'_>, counts: &mut Stats, output: &mut impl Sink) -> io::Result<bool> {
    let crate::driver::MessagePacket { packet, reverse, .. } = input;
    let rules = selected.rules;
    let mut state = flow.dcerpc.take().unwrap_or_else(|| {
        let tcp = packet.proto == Protocol::Tcp;
        let mode = replay.dcerpc[usize::from(tcp)];
        if tcp && mode != crate::config::ParserMode::Detect {
            flow.detection.defer_counter(crate::app_proto::App::Dcerpc);
        } else if tcp || flow.detection.first_datagram() {
            counts.dcerpc_flows[usize::from(tcp)] += 1;
        }
        let stream_frames = replay.log_frames || rules.iter().any(|r| r.stream_frame() == Some("dcerpc"));
        // A passive ACK can advance a single inspection cursor.
        // The inline logger still waits for both halves at EOF.
        let inspect_independently = [false, true].map(|rev| tcp &&
            (!replay.inline || !output.transaction_logs().dcerpc) &&
            selected.tcp_group(flow.ports[1], rev));
        Box::new(State { inspect_independently, tx_logging: output.transaction_logs().dcerpc,
            firewall: input.firewall.is_some(), settings: replay.dcerpc_settings, stopped: mode == crate::config::ParserMode::Detect,
            log_frames: replay.log_frames, inline: replay.inline, guess_tx: replay.guess_tx,
            stream_frames, frame_id: [u64::from(stream_frames); 2],
            enabled: ["hdr", "pdu", "data"].map(|k| replay.log_frames || rules.iter().any(|r| r.dcerpc_frame() == Some(k))),
            capture_frames: replay.log_frames || rules.iter().any(|r| r.dcerpc_frame().is_some()),
            capture_payload: rules.iter().any(Rule::dcerpc_payload), ..State::default() })
    });
    state.retired = None;
    if state.stopped {
        flow.dcerpc = Some(state);
        return Ok(false);
    }
    if packet.proto == Protocol::Tcp && packet.header[13] & 4 != 0 {
        // A reset flushes the sender's bytes without acknowledging more
        // data from the other direction.
        let dir = usize::from(reverse);
        if let Some(stream) = &mut flow.streams[dir] {
            stream.feed_record(flow.raw.as_deref(), dir, None, |data| state.feed(dir, data));
        }
    } else if packet.proto == Protocol::Udp {
        state.datagram(packet.payload);
    } else {
        let dir = usize::from(reverse);
        let share = flow.borrow_inline(replay, dir) && !state.capture_frames && !state.stream_frames;
        let stream = flow.streams[dir].get_or_insert_with(|| Box::new(replay.budget.stream()));
        stream.observe("dcerpc", replay, rules);
        stream.accept_delivery(flow.raw.as_deref(), dir, packet, share);
        let side = if replay.inline { dir } else { 1 - dir };
        let ack = (!replay.inline).then(|| u32::from_be_bytes(packet.header[8..12].try_into().unwrap()));
        if let Some(stream) = &mut flow.streams[side] {
            stream.feed_record(flow.raw.as_deref(), side, ack, |data| state.feed(side, data));
            // In inline mode data follows the ACK which may have
            // already confirmed a hole before this segment arrived.
            let confirmed = ack.or_else(|| flow.progress[1 - side].last_ack());
            if confirmed.is_some_and(|n| stream.acknowledged_gap(n)) {
                flow.gap[side] = true;
                state.errors += 1;
                state.stopped = true;
            }
        }
    }
    state.closing = packet.proto == Protocol::Tcp && flow.tcp_state == "closed" &&
        crate::frames::closes(flow, packet) && !(replay.inline && flow.session.previous == Some("closed"));
    let dir = usize::from(reverse);
    let mut blocked = false;
    let tcp = packet.proto == Protocol::Tcp;
    let mut updates = state.updates;
    let delivery = updates.packet(dir, state.parsed);
    let reset = tcp && packet.header[13] & 4 != 0;
    // A confirmed gap can close a response-only call before the
    // request parser ever sees the matching fragment. Its started
    // hook is still eligible unless the exception drops the flow.
    use crate::flow::ParserPolicy;
    let gap = tcp && state.stopped && flow.gap[dir] && !matches!(counts.app_error_policy,
        Some(ParserPolicy::DropFlow | ParserPolicy::Reject | ParserPolicy::RejectBoth));
    let ready = |tx: &Call| {
        if !tcp { return tx.dirty[dir] }
        let mut seen = tx.hooks;
        seen.visit(dir, tx.complete[dir], Some(delivery)) ||
            !tx.complete[dir] && (gap || reset && tx.command[dir].is_some())
    };
    if input.firewall.is_some() && state.calls.iter().any(ready) {
        if gap {
            state.report_errors(flow, counts);
            if counts.app_error_policy == Some(ParserPolicy::Bypass) { flow.bypassed = true; }
        }
        let mut calls = std::mem::take(&mut state.calls);
        for tx in calls.iter_mut().filter(|tx| ready(tx)) {
            tx.resolve_interfaces(&state.contexts);
        }
        flow.dcerpc = Some(state);
        let messages = calls.iter_mut().filter(|tx| ready(tx)).map(|tx| {
            tx.dirty[dir] = false;
            crate::firewall::Message::Dcerpc(tx)
        });
        blocked = input.blocked_messages(flow, messages, counts, output)?;
        state = flow.dcerpc.take().unwrap();
        state.calls = calls;
        state.pending_inspection = flow.firewall.skip_app;
    }
    state.inspect(flow, (Some(counts.packets), reverse), false, if blocked { &[] } else { rules }, counts, output)?;
    flow.dcerpc = Some(state);
    Ok(blocked)
}

pub fn mismatch(flow: &mut Flow, number: u64, output: &mut impl Sink) -> io::Result<()> {
    let Some(state) = &mut flow.dcerpc else { return Ok(()) };
    state.stopped = true;
    let calls = std::mem::take(&mut state.calls);
    for tx in &calls { state.retained -= tx.retained(); }
    for tx in &calls {
        if !tx.logged && tx.bits.log_enabled() && flow.log_tx(crate::app_proto::App::Dcerpc, tx.id) {
            output.dcerpc(Event { flow, tx, rule: None, reverse: false, number: Some(number) })?;
        }
    }
    Ok(())
}

pub fn finish(flow: &mut Flow, rules: &[Rule], counts: &mut Stats, output: &mut impl Sink,
              response_alerts: &[&Rule]) -> io::Result<()> {
    if flow.firewall.blocked { return Ok(()) }
    if flow.dcerpc.as_ref().is_some_and(|state| state.stopped) {
        for rule in response_alerts { output.raw(flow, rule, true, None, None)?; }
        return Ok(())
    }
    if let Some(mut state) = flow.dcerpc.take() {
        // Flush queued requests before responses so timeout alerts see
        // the transaction progress at the end of their own direction.
        let first = usize::from(flow.streams[1].as_ref().is_some_and(|s|
            parser::probe(s.pending_data(flow.raw.as_deref(), 1)) == (true, true)));
        for dir in [first, 1 - first] {
            if let Some(stream) = &mut flow.streams[dir] {
                stream.feed_record(flow.raw.as_deref(), dir, None, |data| state.feed(dir, data));
            }
            if dir == first {
                state.inspect(flow, (None, dir == 1), false, rules, counts, output)?;
                output.complete_packet()?;
            }
        }
        for rule in response_alerts { output.raw(flow, rule, true, None, None)?; }
        state.inspect(flow, (None, first == 0), true, rules, counts, output)?;
        flow.dcerpc = Some(state);
    }
    Ok(())
}

#[cfg(test)]
#[path = "../rust/src/dcerpc/samples.rs"]
mod samples;

#[cfg(test)]
mod tests {
    use super::*;

    use super::samples::*;

    fn order(header: &[u8]) -> Endianness {
        let (_, hdr) = parser::parse_dcerpc_header(header).unwrap();
        if hdr.packed_drep[0] & 0x10 != 0 { Endianness::Little } else { Endianness::Big }
    }

    fn feed(state: &mut State, bytes: &[u8], dir: usize) {
        assert_eq!(state.feed(dir, bytes), bytes.len());
        assert_eq!(state.errors, 0);
    }

    #[test]
    fn test_process_bind_pdu() {
        let (mut rest, bind) = parser::parse_dcerpc_bind(BIND_BODY).unwrap();
        assert_eq!(bind.numctxitems, 24);
        for _ in 0..bind.numctxitems {
            (rest, _) = parser::parse_bindctx_item(rest, order(REQUEST_HEADER)).unwrap();
        }
        assert_eq!(BIND_BODY.len() - rest.len(), 1068);
    }

    #[test]
    fn test_handle_bindctxitem() {
        let (rest, item) = parser::parse_bindctx_item(BIND_ITEM, order(REQUEST_HEADER)).unwrap();
        assert_eq!(BIND_ITEM.len() - rest.len(), 44);
        assert_eq!(item.ctxid, 0);
    }

    #[test]
    fn test_process_bindack_pdu() {
        let mut state = State::default();
        feed(&mut state, BIND, 0);
        assert_eq!(BIND.len() - 16, 1068);
        let (rest, _) = parser::parse_dcerpc_bindack(BINDACK_BODY).unwrap();
        assert_eq!(BINDACK_BODY.len() - rest.len(), 604);
        let mut reply = BIND[..16].to_vec();
        reply[2] = DCERPC_TYPE_BINDACK;
        reply[8..10].copy_from_slice(&620u16.to_le_bytes());
        reply.extend_from_slice(BINDACK_BODY);
        feed(&mut state, &reply, 1);
        assert_eq!(state.contexts.len(), 24);
        for (i, context) in state.contexts.iter().enumerate() {
            let result = context.result.unwrap();
            if i == 11 {
                assert_eq!(context.uuid.as_bytes(), &[57, 25, 40, 106, 177, 12, 17, 208,
                    155, 168, 0, 192, 79, 217, 46, 245]);
                assert_eq!(context.ordinal, 11);
                assert_eq!(result, 0);
            } else {
                assert_ne!(result, 0);
            }
        }
    }

    #[test]
    fn test_process_request_pdu() {
        let mut state = State::default();
        feed(&mut state, REQUEST_FRAGMENT, 0);
        assert_eq!(state.calls[0].stub[0].len() + 8, 1008);
    }

    #[test]
    fn test_parse_dcerpc() {
        let mut state = State::default();
        feed(&mut state, REQUEST, 0);
        let tx = &state.calls[0];
        assert_eq!(tx.context, Some(11));
        assert_eq!(tx.opnum, Some(9));
        assert_eq!(tx.fragments[0], 1);
        assert_eq!(tx.stub[0].len(), 1000);
        assert!(tx.complete[0]);
    }

    #[test]
    fn test_parse_bind_pdu() {
        let mut state = State::default();
        feed(&mut state, BIND_START, 0);
        feed(&mut state, BIND_END, 0);
        assert_eq!(state.contexts.len(), 2);
        assert!(state.contexts[0].first);
        assert!(!state.contexts[1].first);
    }

    #[test]
    fn test_parse_bind_pdu_ctx_id_non_zero() {
        let mut state = State::default();
        feed(&mut state, NONZERO, 0);
        assert_eq!(state.contexts.len(), 1);
        assert_eq!(state.contexts[0].context, 1);
        assert_eq!(state.contexts[0].uuid.as_bytes(), NONZERO_UUID);
    }

    fn check_context(state: &State, count: usize, index: usize, uuid: &str) {
        assert_eq!(state.contexts.len(), count);
        let context = &state.contexts[index];
        assert_eq!(usize::from(context.context), index);
        assert_eq!(context.uuid.simple().to_string(), uuid);
        assert!(context.result.is_some());
    }

    #[test]
    fn delayed_bind_uses_current_association() {
        let mut state = State::default();
        feed(&mut state, NONZERO, 0);
        let tx = state.calls.front_mut().unwrap();
        tx.resolve_interfaces(&state.contexts);
        assert_eq!(tx.interfaces.len(), 1);
        state.contexts[0].call = tx.call.wrapping_add(1);
        tx.resolve_interfaces(&state.contexts);
        assert!(tx.metadata().get("interfaces").is_none());
    }

    #[test]
    fn test_parse_bindack_internal_ids() {
        let mut state = State::default();
        feed(&mut state, MULTI1, 0);
        feed(&mut state, ACK1, 1);
        check_context(&state, 13, 12, "4b324fc8167001d312785a47bf6ee188");
        feed(&mut state, MULTI2, 0);
        feed(&mut state, ACK2, 1);
        check_context(&state, 16, 15, "4b324fc8167001d312785a47bf6ee188");
        feed(&mut state, MULTI3, 0);
        feed(&mut state, ACK3, 1);
        check_context(&state, 16, 11, "123456781234abcdef000123456789ab");
    }

    #[test]
    fn test_bind_acks_alter_contexts_internal_ids() {
        let mut state = State::default();
        feed(&mut state, ALTER_BIND, 0);
        feed(&mut state, ALTER_ACK, 1);
        check_context(&state, 1, 0, "342cfd403c6c11cea89308002b2e9c6d");
        feed(&mut state, ALTER, 0);
        feed(&mut state, ALTER_RESP, 1);
        check_context(&state, 2, 1, "57674cd0520011cea89708002b2e9c6d");
    }

    #[test]
    fn test_process_header_udp_incomplete_hdr() {
        assert!(parser::parse_dcerpc_udp_header(UDP_PARTIAL).is_err());
    }

    #[test]
    fn test_process_header_udp_perfect_hdr() {
        let (remaining, header) = parser::parse_dcerpc_udp_header(UDP_HEADER).unwrap();
        assert_eq!(header.rpc_vers, 4);
        assert_eq!(UDP_HEADER.len() - remaining.len(), 80);
    }

    #[test]
    fn test_handle_fragment_data_udp_no_body() {
        let (remaining, header) = parser::parse_dcerpc_udp_header(UDP_HEADER).unwrap();
        assert_eq!(header.rpc_vers, 4);
        assert_eq!(UDP_HEADER.len(), 80);
        assert!(remaining.is_empty());
        let mut state = State::default();
        assert!(state.datagram(UDP_HEADER).is_none());
        assert!(state.calls.is_empty());
    }

    #[test]
    fn test_handle_input_data_udp_full_body() {
        let mut state = State::default();
        state.datagram(UDP_REQUEST).unwrap();
        assert_eq!(state.calls[0].stub[0].len(), 1392);
    }

    fn request(call: u32, flags: u8, bytes: &[u8]) -> Vec<u8> {
        let mut data = vec![5, 0, 0, flags, 16, 0, 0, 0];
        data.extend_from_slice(&(24 + bytes.len() as u16).to_le_bytes());
        data.extend_from_slice(&[0, 0]);
        data.extend_from_slice(&call.to_le_bytes());
        data.extend_from_slice(&[0, 0, 0, 0, 1, 0, 7, 0]);
        data.extend_from_slice(bytes);
        data
    }

    #[test]
    fn raw_payload_includes_header_and_never_reports_truncated_suffix() {
        let mut state = State { capture_payload: true, ..Default::default() };
        let first = request(1, 1, b"abc");
        let last = request(1, 2, b"def");
        for data in [&first, &last] {
            assert_eq!(state.feed(0, data), data.len());
        }
        let Some(crate::packet_tx::Transaction::Dcerpc(tx)) = state.guess() else {
            panic!("expected an active call");
        };
        assert_eq!(tx.stub[0], b"abcdef");
        assert_eq!(tx.payload(0).unwrap(), [first, last].concat());
        let tx = &mut state.calls[0];
        assert_eq!(tx.retained(), state.retained);
        tx.remember(0, &vec![0; MAX_STUB], &mut state.retained);
        tx.remember(0, b"suffix", &mut state.retained);
        assert!(tx.payload(0).is_none());
        assert_eq!(state.retained, 6);
    }

    #[test]
    fn late_packet_guess_keeps_only_logged_call_metadata() {
        let mut state = State { guess_tx: true, capture_payload: true, ..Default::default() };
        let first = request(1, 3, b"abc");
        assert_eq!(state.feed(0, &first), first.len());
        let tx = &state.calls[0];
        let expected = (tx.id, tx.complete, tx.metadata());
        assert!(state.retained >= first.len());
        state.retire(0, true);
        assert_eq!(state.retained, 0);
        let Some(crate::packet_tx::Transaction::DcerpcRetired(tx)) = state.guess() else {
            panic!("expected a call summary");
        };
        assert_eq!((tx.id, tx.complete, &tx.metadata), (expected.0, expected.1, &expected.2));
        state.retired = None;
        assert!(state.guess().is_none());
    }

    #[test]
    fn fragment_count_saturates() {
        let mut tx = Call::default();
        tx.fragments[0] = u16::MAX;
        tx.append_limited(0, b"end", &mut 0, MAX_STUB);
        assert_eq!(tx.fragments[0], u16::MAX);
        assert_eq!(tx.stub[0], b"end");
    }

    #[test]
    fn fragmented_calls_and_partial_headers() {
        let mut state = State::default();
        let first = request(1, 1, b"abc");
        let second = request(2, 3, b"other");
        assert_eq!(state.feed(0, &first[..15]), 0);
        assert_eq!(state.feed(0, &first[..25]), 0);
        assert_eq!(state.feed(0, &[first.clone(), second.clone()].concat()), first.len() + second.len());
        state.feed(0, &request(1, 2, b"def"));
        assert_eq!(state.calls.len(), 2);
        assert_eq!(state.calls[0].stub[0], b"abcdef");
        assert_eq!(state.calls[1].stub[0], b"other");
        assert_eq!(state.retained, 11);
        assert_eq!(state.calls[0].fragments[0], 2);
    }

    #[test]
    fn configured_limits_apply_to_new_calls_and_fragment_continuations() {
        let config = BTreeMap::from([
            ("app-layer.protocols.dcerpc.max-tx".into(), "0".into()),
            ("app-layer.protocols.dcerpc.max-stub-size".into(), "4".into()),
            ("app-layer.protocols.smb.dcerpc.max-stub-size".into(), "2 KiB".into()),
        ]);
        let mut log = Vec::new();
        assert_eq!(Settings::load(&config, false, &mut log).max_tx, MAX_CALLS);
        assert_eq!(stub_size(&config, "smb.dcerpc", &mut log), 2048);
        let mut state = State { settings: Settings::load(&config, true, &mut log), ..State::default() };
        assert!(log.is_empty());
        let first = request(31, 1, b"abc");
        assert_eq!(state.feed(0, &first[..16]), 0);
        assert!(state.partial_first_request());
        state.feed(0, &first);
        assert!(!state.partial_first_request());
        state.feed(0, &request(31, 2, b"def"));
        assert_eq!(state.calls.len(), 1);
        assert_eq!(state.calls[0].stub[0], b"abcd");
        assert_eq!(state.calls[0].complete, [true, false]);
        state.feed(0, &request(32, 3, b"12345"));
        assert_eq!(state.calls[0].complete, [true, true]);
        assert_eq!(state.calls[1].stub[0], b"1234");
        assert_eq!(state.errors, 0);
    }

    #[test]
    fn named_pipe_fragments_strip_each_header_before_capping_the_stub() {
        for limit in [1, 5, 6, 7] {
            let mut state = State::default();
            for (reply, parts) in [(false, [b"abc", b"def"]), (true, [b"uvw", b"xyz"])] {
                for (flags, part) in [1, 2].into_iter().zip(parts) {
                    let mut pdu = request(31, flags, part);
                    if reply { pdu[2] = DCERPC_TYPE_RESPONSE; }
                    let tx = state.pipe_pdu(&pdu, reply, limit).unwrap();
                    assert_eq!(tx.complete[usize::from(reply)], flags == 2);
                }
            }
            assert_eq!(state.calls.len(), 1);
            assert_eq!(state.calls[0].stub[0], b"abcdef"[..limit.min(6)]);
            assert_eq!(state.calls[0].stub[1], b"uvwxyz"[..limit.min(6)]);
            assert_eq!(state.calls[0].fragments, [2, 2]);
            let response = state.queue_pipe_response(31).unwrap();
            assert!(state.calls.is_empty());
            assert_eq!(state.retained, limit.min(6) * 2);
            state.release_pipe_response(response);
            assert_eq!(state.retained, 0);
        }
    }

    #[test]
    fn stub_and_flow_limits() {
        let mut tx = Call::default();
        let mut retained = MAX_BUFFER - 2;
        tx.append_limited(0, b"abcd", &mut retained, MAX_STUB);
        tx.append_limited(1, b"efgh", &mut retained, MAX_STUB);
        assert_eq!(tx.stub[0], b"ab");
        assert!(tx.stub[1].is_empty());
        assert_eq!(retained, MAX_BUFFER);
        let mut state = State::default();
        for i in 0..=MAX_CALLS { state.feed(0, &request(i as u32, 3, b"abc")); }
        assert_eq!(state.calls.len(), MAX_CALLS + 1);
        assert_eq!(state.retained, 3 * (MAX_CALLS + 1));
        assert!(!state.calls[0].complete[1]);
        state.feed(0, &request(MAX_CALLS as u32 + 1, 3, b"xyz"));
        assert!(state.calls[0].complete[1]);
        assert!(!state.calls[1].complete[1]);
        assert_eq!(state.calls.back().unwrap().stub[0], b"xyz");
        assert_eq!(state.errors, 0);
    }
}
