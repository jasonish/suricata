//! Match SMB named-pipe requests with READ or pipe-transceive responses.
//! The RPC context belongs to the open handle, not the whole SMB session.
use super::{files::{Files, Handle, Inspection}, smb1_records::*, smb2_records::*, smb_status, Event, Flow, Record, Rule, Sink, Stats};
use super::dcerpc_records as wire;
use crate::dcerpc;
use serde_json::{json, Value};
use std::{collections::BTreeMap, io};

#[derive(Default)]
struct Pipe {
    state: dcerpc::State,
    pending: BTreeMap<u32, Pending>,
    responses: Vec<(Pending, dcerpc::Call)>,
}

impl Pipe {
    fn drain(&mut self, bound: &[dcerpc::Interface]) -> impl Iterator<Item = Value> + '_ {
        // The SMB logger uses the latest negotiated interface table at
        // delivery, even for a request that waited until flow shutdown.
        for (id, pending) in &mut self.pending {
            if let Some(call) = self.state.pending(*id) {
                call.resolve_pipe_interfaces(&mut pending.tx["dcerpc"], bound);
            }
        }
        std::mem::take(&mut self.pending).into_values().map(|p| p.tx)
    }
}

struct Pending {
    version: u8,
    message: u64,
    tx: Value,
    inspected: [bool; 2],
    stub_inspected: [bool; 2],
}

impl Pending {
    fn inspect(&mut self, call: &dcerpc::Call, flow: &mut Flow, delivery: (Option<u64>, bool),
               rules: &[Rule], counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
        let (number, reverse) = delivery;
        let dir = usize::from(reverse);
        // An ACK can make the operation number available while the
        // response stub is still missing. Inspect each buffer once.
        let ready = call.complete[dir] && !self.stub_inspected[dir];
        if self.inspected[dir] && !ready { return Ok(()) }
        for rule in rules {
            let inspect = if rule.dcerpc_stub() { ready } else { !self.inspected[dir] };
            if !inspect { continue }
            if rule.matches_dcerpc(flow, call, reverse, Some(self.version)) &&
                    rule.transaction_alert(flow, reverse, counts, (self.tx["id"].as_u64().unwrap() - 1) as usize) {
                output.smb(Event { flow, number, reverse, tx: &self.tx, rule: Some(rule), file: None })?;
            }
        }
        self.inspected[dir] = true;
        self.stub_inspected[dir] |= ready;
        Ok(())
    }
}

pub(super) struct Pipes {
    // A TRANS or READ can deliver only the start of a DCE/RPC record.
    // A subsequent READ uses the same handle with a different message ID.
    prefixes: super::cache::Cache<Handle, Vec<u8>>,
    pub(super) truncated: bool,
    // Without inspection groups in both directions the reference
    // retains even a logged transaction for call-ID lookup. Only the
    // key is needed to recognize a later reply to that first call.
    pub(super) logged: Option<super::cache::Cache<(u64, u32), ()>>,
    bound: Vec<dcerpc::Interface>,
    stub_size: usize,
    // A reply without a request has no request-side completion. It
    // remains outstanding even after the handle is closed.
    replies: BTreeMap<(u64, u32), Value>,
    pub(super) completed: Vec<(Value, bool)>,
    open: BTreeMap<Handle, Pipe>,
    messages: BTreeMap<(u64, u64, u16), Handle>,
}

impl Pipes {
    pub(super) fn new(settings: super::Settings) -> Self {
        Self { logged: None, stub_size: settings.stub_size, prefixes: super::cache::Cache::new(settings.fragment_cache),
            bound: Vec::new(), truncated: false, replies: BTreeMap::new(), completed: Vec::new(),
            open: BTreeMap::new(), messages: BTreeMap::new() }
    }

    pub(super) fn inspect(&mut self, r: &Record, packet: &mut Inspection<'_, impl Sink>,
                          dialect: Option<&str>, files: &mut Files,
                          outstanding: &mut Vec<Value>) -> io::Result<bool> {
        let known_pipe = files.pipe(r);
        let Some((handle, data)) = self.payload(r, files, outstanding) else { return Ok(false) };
        let Some(pipe) = self.open.get_mut(&handle) else { return Ok(data.is_none()) };
        let Some(data) = data else {
            // A pending IOCTL has an SMB status before the nested
            // DCE/RPC response arrives. Keep the call open for it.
            if r.status == Some(smb_status::SMB_NTSTATUS_PENDING) && (r.version, r.command) == (2, 11) {
                if let Some(call) = pipe.pending.values_mut().find(|p| p.message == r.message) {
                    call.tx["status"] = json!("STATUS_PENDING");
                    call.tx["status_code"] = json!("0x103");
                    packet.observe(call.version, &call.tx);
                }
            }
            return Ok(true)
        };
        let reply = r.status.is_some();
        let mut combined;
        let prefix = if reply { self.prefixes.remove(&handle) } else { None };
        let data = if let Some(bytes) = prefix {
            combined = bytes;
            if data.len() > usize::from(u16::MAX) - combined.len() {
                packet.state_event = Some("malformed_data");
                return Ok(true)
            }
            combined.extend_from_slice(data);
            combined.as_slice()
        } else { data };
        if r.status == Some(smb_status::SMB_NTSTATUS_BUFFER_OVERFLOW) &&
                ((r.version == 1 && r.command == 0x25) ||
                 wire::parse_dcerpc_record(data).is_ok_and(|(_, h)| data.len() < usize::from(h.frag_len))) {
            if data.len() <= usize::from(u16::MAX) { self.prefixes.insert(handle, data.to_vec()); }
            return Ok(true)
        }
        if known_pipe && reply && r.version == 1 {
            if let Ok((_, header)) = wire::parse_dcerpc_record(data) {
                let key = (r.session, header.call_id);
                // READ and TRANS match the first outstanding call in a
                // session. A response-only call remains open at the
                // request end, even across handle reuse.
                let pending = pipe.pending.get(&header.call_id);
                let first = self.replies.get(&key).is_some_and(|tx|
                    pending.is_none_or(|p| tx["id"].as_u64() < p.tx["id"].as_u64()));
                if header.packet_type != 12 && (pending.is_none() || first) {
                    let tx = self.replies.entry(key).or_insert_with(|| {
                        packet.flow.transactions += 1;
                        json!({"id":packet.flow.transactions,"command":r.name(),
                            "dialect":dialect.unwrap_or("unknown"),
                            "session_id":r.session,"tree_id":r.tree,"request_done":false,
                            "response_done":false,"status":"STATUS_SUCCESS","status_code":"0x0",
                            "dcerpc":{"request":"REQUEST_LOST","call_id":header.call_id}})
                    });
                    let kind = header.packet_type;
                    if kind == 2 {
                        let Ok((_, response)) = wire::parse_dcerpc_response_record(header.data, header.frag_len) else {
                            packet.anomaly(r.version, tx, "malformed_data")?;
                            return Ok(true)
                        };
                        let res = &mut tx["dcerpc"]["res"];
                        let count = res["frag_cnt"].as_u64().unwrap_or(0) as u16;
                        let size = res["stub_data_size"].as_u64().unwrap_or(0) as usize;
                        *res = json!({"frag_cnt":count.saturating_add(1),
                            "stub_data_size":size.saturating_add(response.data.len()).min(self.stub_size)});
                    }
                    tx["dcerpc"]["response"] = json!(dcerpc::dcerpc_type_string(kind));
                    tx["response_done"] = json!(kind != 2 || header.last_frag);
                    if kind > 20 { packet.anomaly(r.version, tx, "malformed_data")?; }
                    packet.observe(r.version, tx);
                    return Ok(true)
                }
            }
        }
        if reply && self.logged.as_ref().is_some_and(|keys|
            wire::parse_dcerpc_record(data).is_ok_and(|(_, header)|
                keys.peek(&(r.session, header.call_id)).is_some())) {
            return Ok(true)
        }
        pipe.state.capture_payload = packet.rules.rules.iter().any(Rule::dcerpc_payload);
        let short = if known_pipe && !reply && (r.version, r.command) == (2, 9) {
            wire::parse_dcerpc_record(data).ok().map(|(_, h)| h).filter(|h|
                h.packet_type == 0 && h.first_frag && usize::from(h.frag_len) > data.len())
        } else { None };
        let mut malformed = short.is_some();
        let call = if let Some(header) = short {
            pipe.state.incomplete_pipe_request(header.call_id)
        } else {
            pipe.state.pipe_pdu(data, reply, self.stub_size)
        };
        let continuation = call.is_some() && !reply && data[2] == 0 && data[3] & 1 == 0;
        let more = !malformed && call.is_some() && matches!(data[2], 0 | 2) && data[3] & 2 == 0;
        let (kind, id) = match call {
            Some(c) => (0, c.call),
            None if known_pipe && r.version == 1 => {
                if data.is_empty() && reply { return Ok(true) }
                let Ok((_, header)) = wire::parse_dcerpc_record(data) else {
                    packet.state_event = Some("malformed_data");
                    return Ok(true)
                };
                let kind = header.packet_type;
                if !reply && kind == 0 && !header.first_frag {
                    // A continuation cannot create a new transaction.
                    if wire::parse_dcerpc_request_record(header.data, header.frag_len,
                            header.little_endian).is_err() {
                        packet.state_event = Some("malformed_data");
                    }
                    return Ok(true)
                }
                malformed = kind > 20;
                (kind, header.call_id)
            }
            None => return Ok(false),
        };
        let mut pending = if continuation {
            let Some(mut pending) = pipe.pending.remove(&id) else { return Ok(true) };
            pending.tx["request_done"] = json!(!more);
            pending
        } else if reply {
            let Some(mut pending) = pipe.pending.remove(&id) else { return Ok(false) };
            pending.tx["response_done"] = json!(!more);
            pending.tx["status"] = json!("STATUS_SUCCESS");
            pending.tx["status_code"] = json!("0x0");
            pending
        } else {
            if pipe.pending.len() >= 128 { return Ok(false) }
            packet.flow.transactions += 1;
            Pending { version: r.version, message: r.message, inspected: [false; 2], stub_inspected: [false; 2], tx: json!({"id":packet.flow.transactions,
                "dialect":dialect.unwrap_or("unknown"),"command":r.name(),
                "session_id":r.session,"tree_id":r.tree,"request_done":!more,"response_done":false}) }
        };
        // SMB1 WRITE carries a status in the request, TRANS has none.
        if r.version == 1 && r.command != 0x25 && !reply {
            pending.tx["status"] = json!("STATUS_SUCCESS");
            pending.tx["status_code"] = json!("0x0");
        }
        if let Some(call) = call {
            pending.tx["dcerpc"] = call.smb_metadata(&mut self.bound);
            pending.inspect(call, packet.flow, (packet.number, packet.reverse),
                packet.rules.rules, packet.counts, packet.output)?;
        } else if reply {
            pending.tx["dcerpc"]["response"] = json!(dcerpc::dcerpc_type_string(kind));
        } else {
            pending.tx["dcerpc"] = json!({"request":dcerpc::dcerpc_type_string(kind),"response":"UNREPLIED","call_id":id});
        }
        if malformed { packet.anomaly(r.version, &pending.tx, "malformed_data")?; }
        packet.observe(pending.version, &pending.tx);
        if more {
            pipe.pending.insert(id, pending);
        } else if self.truncated {
            pending.tx["response_done"] = json!(true);
            self.completed.push((pending.tx, false));
            pipe.state.truncate_pipe_responses();
        } else if packet.flow.session.asynchronous {
            packet.output.smb(super::Event { file: None, flow: packet.flow, number: packet.number,
                reverse: packet.reverse, tx: &pending.tx, rule: None })?;
        } else if reply {
            if let Some(keys) = &mut self.logged { keys.insert((r.session, id), ()); }
            if !packet.reverse && packet.rules.rules.iter().any(Rule::dcerpc_stub) {
                if let Some(response) = pipe.state.queue_pipe_response(id) {
                    // Logging belongs to the ACK. Keep the same metadata
                    // for alerts on the following server packet.
                    self.completed.push((pending.tx.clone(), false));
                    pipe.responses.push((pending, response));
                    return Ok(true)
                }
            }
            self.completed.push((pending.tx, packet.reverse));
        } else if let Some(old) = pipe.pending.insert(id, pending) {
            outstanding.push(old.tx);
        }
        Ok(true)
    }

    pub(super) fn inspect_responses(&mut self, flow: &mut Flow, number: Option<u64>, rules: &[Rule],
                                    counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
        for pipe in self.open.values_mut() {
            for (mut pending, call) in pipe.responses.drain(..) {
                pending.inspect(&call, flow, (number, true), rules, counts, output)?;
                pipe.state.release_pipe_response(call);
            }
        }
        Ok(())
    }

    // Passive reassembly makes a WRITE visible on a server ACK. The client
    // side can inspect the request on its next packet, before a READ reply.
    pub(super) fn inspect_pending(&mut self, flow: &mut Flow, reverse: bool, rules: &[Rule],
                                  counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
        for pipe in self.open.values_mut() {
            for (id, pending) in &mut pipe.pending {
                // Pending entries have no complete response yet.
                if pending.inspected[usize::from(reverse)] && (reverse || pending.stub_inspected[0]) {
                    continue
                }
                if let Some(call) = pipe.state.pending(*id) {
                    pending.inspect(call, flow, (Some(counts.packets), reverse), rules, counts, output)?;
                }
            }
        }
        Ok(())
    }

    pub(super) fn complete_after_gap(&mut self, mut keep: impl FnMut(&mut Value) -> bool) {
        self.replies.retain(|_, tx| keep(tx));
        for pipe in self.open.values_mut() {
            pipe.pending.retain(|&id, pending| {
                if keep(&mut pending.tx) { return true }
                pipe.state.retire_pipe_call(id);
                false
            });
        }
    }

    pub(super) fn truncate_responses(&mut self, ready: &mut Vec<Value>) {
        self.truncated = true;
        self.messages.clear();
        self.prefixes.clear();
        for pipe in self.open.values_mut() {
            ready.extend(pipe.drain(&self.bound));
            pipe.state.truncate_pipe_responses();
        }
    }

    pub(super) fn call(&self, id: u64) -> Option<&dcerpc::Call> {
        self.open.values().find_map(|pipe| {
            if let Some((_, call)) = pipe.responses.iter().find(|(pending, _)| pending.tx["id"] == id) {
                return Some(call)
            }
            let (&key, _) = pipe.pending.iter().find(|(_, pending)| pending.tx["id"] == id)?;
            pipe.state.pending(key)
        })
    }

    pub(super) fn transactions(&self) -> impl Iterator<Item = &Value> {
        self.replies.values().chain(self.open.values()
            .flat_map(|pipe| pipe.pending.values().map(|p| &p.tx)))
    }

    pub(super) fn active(&self) -> usize {
        self.replies.len() + self.open.values().map(|pipe| pipe.pending.len() + pipe.responses.len()).sum::<usize>()
    }

    pub(super) fn finish(&mut self, outstanding: &mut Vec<Value>) {
        outstanding.extend(std::mem::take(&mut self.replies).into_values());
        for mut pipe in std::mem::take(&mut self.open).into_values() {
            outstanding.extend(pipe.drain(&self.bound));
        }
    }

    fn payload<'a>(&mut self, r: &Record<'a>, files: &mut Files,
                   outstanding: &mut Vec<Value>) -> Option<(Handle, Option<&'a [u8]>)> {
        let key = (r.session, r.message, r.command);
        if let Some(status) = r.status {
            if status == smb_status::SMB_NTSTATUS_PENDING {
                return self.messages.get(&key).map(|h| (*h, None));
            }
            let handle = self.messages.remove(&key)?;
            match (r.version, r.command) {
                (1, 0x2e) | (2, 8) => {
                    if files.take_read(r) != Some(handle) { return Some((handle, None)) }
                    files.use_pipe(r);
                }
                (1, 0x25) => {
                    if files.take_handle(r) != Some(handle) || !files.rpc_service(&handle) {
                        return Some((handle, None))
                    }
                }
                (2, 9) if status == 0 => { files.take_handle(r); }
                _ => (),
            }
            if status != 0 && status != smb_status::SMB_NTSTATUS_BUFFER_OVERFLOW {
                return Some((handle, None))
            }
            let data = match (r.version, r.command) {
                (1, 0x2e) => Some(parse_smb_read_andx_response_record(r.data).ok()?.1.data),
                (1, 0x25) => Some(parse_smb_trans_response_record(r.data).ok()?.1.data),
                (2, 8) => Some(parse_smb2_response_read(r.data).ok()?.1.data),
                (2, 11) => Some(parse_smb2_response_ioctl(r.data).ok()?.1.data),
                _ => None,
            };
            return Some((handle, data));
        }
        if matches!((r.version, r.command), (1, 4) | (2, 6)) {
            let id = if r.version == 1 { parse_smb1_close_request_record(r.data).ok()?.1.fid }
                else { parse_smb2_request_close(r.data).ok()?.1.guid };
            let handle = Handle::from_id(r.session, id)?;
            self.prefixes.remove(&handle);
            if let Some(mut pipe) = self.open.remove(&handle) {
                // CLOSE retires a pipe. It does not supply a response to
                // any outstanding RPC calls on that handle.
                outstanding.extend(pipe.drain(&self.bound));
                self.messages.retain(|_, h| *h != handle);
            }
            return None;
        }
        if self.messages.len() >= 128 { return None }
        let (guid, data) = match (r.version, r.command) {
            (1, 0x2f) if files.pipe(r) => {
                let write = parse_smb1_write_andx_request_record(r.data, r.offset).ok()?.1;
                (write.fid, Some(write.data))
            }
            (1, 0x2e) => (parse_smb_read_andx_request_record(r.data).ok()?.1.fid, None),
            (1, 0x25) => {
                let (fid, data) = r.pipe?;
                (fid, Some(data))
            }
            (2, 9) => {
                let write = parse_smb2_request_write(r.data).ok()?.1;
                (write.guid, Some(write.data))
            }
            (2, 8) => (parse_smb2_request_read(r.data).ok()?.1.guid, None),
            (2, 11) => {
                let ctl = parse_smb2_request_ioctl(r.data).ok()?.1;
                if !ctl.is_pipe { return None }
                (ctl.guid, Some(ctl.data))
            }
            _ => return None,
        };
        let handle = Handle::from_id(r.session, guid)?;
        // A pipe transceive is a generic IOCTL unless its handle names
        // an RPC service. A missing tree can be inferred from an SMB2
        // WRITE bind, but this does not classify other handles as RPC.
        if (r.version, r.command) == (1, 0x25) { files.remember(r, handle); }
        let known = (r.version, r.command) != (1, 0x2e) && files.rpc_service(&handle);
        let active = self.open.contains_key(&handle);
        if r.version == 1 && r.command == 0x25 && !known { return None }
        if r.version == 1 && r.command == 0x2e && !files.pipe(r) { return None }
        if !active {
            let eligible = match (r.version, r.command) {
                (1, 0x2f | 0x2e) => files.pipe(r),
                (1, 0x25) | (2, 11) => known,
                (2, 8 | 9) if files.known_share(r) => files.pipe(r) && known,
                (2, 9) => data.is_some_and(dcerpc::pipe_bind),
                _ => false,
            };
            if !eligible || self.open.len() >= 8 { return None }
            self.open.insert(handle, Pipe::default());
        }
        if !self.truncated {
            match (r.version, r.command) {
                (1, 0x2e) | (2, 8) => files.pipe_read(r, handle),
                (2, 9) => files.remember(r, handle),
                _ => (),
            }
            self.messages.insert(key, handle);
        }
        Some((handle, data))
    }
}
