//! Associate SMB creates, reads, writes and closes with their logical files.
use super::{chunks::Chunks, guid, smb1_records::*, smb2_records::*, Budget, Event, Flow, Record,
    Selection, Settings, Sink, Stats};
use super::cache::Cache;
use super::events::{History, Origin, Update};
use crate::filetracker::Chunk;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Handle(u64, [u8; 16]);

impl Handle {
    pub(super) fn from_id(session: u64, id: &[u8]) -> Option<Self> {
        let mut bytes = [0; 16];
        if !matches!(id.len(), 2 | 16) { return None }
        bytes[..id.len()].copy_from_slice(id);
        Some(Self(session, bytes))
    }

    fn display(self, version: u8) -> String {
        if version == 1 { format!("{:02x}{:02x}", self.1[1], self.1[0]) } else { guid(&self.1) }
    }
}

pub(super) struct Inspection<'a, S> {
    pub flow: &'a mut Flow,
    pub rules: Selection<'a>,
    pub counts: &'a mut Stats,
    pub output: &'a mut S,
    pub number: Option<u64>,
    // SMBState::set_event targets the newest live transaction, which
    // may be an ordinary outstanding request on this connection.
    pub state_event: Option<&'static str>,
    pub history: History,
    pub reverse: bool,
    pub hooks: Option<&'a mut super::hooks::Hooks>,
}

impl<S: Sink> Inspection<'_, S> {
    pub fn log_transaction(&mut self, tx: &Value, reverse: bool) -> io::Result<()> {
        if let Some(hooks) = self.hooks.as_mut() {
            if self.number.is_some() {
                if hooks.defer(tx, reverse) { return Ok(()) }
            } else if !hooks.log_enabled(tx) { return Ok(()) }
        }
        if !self.flow.log_smb(tx) { return Ok(()) }
        self.output.smb(Event { flow: self.flow, number: self.number, reverse, tx, rule: None, file: None })
    }

    pub fn observe(&mut self, version: u8, tx: &Value) {
        if let Some(hooks) = self.hooks.as_mut() { hooks.update(version, tx, None); }
    }

    pub fn anomaly(&mut self, version: u8, tx: &Value, name: &'static str) -> io::Result<()> {
        self.events(version, tx, &[name], true).map(|_| ())
    }

    pub fn events(&mut self, version: u8, tx: &Value, names: &[&str], inspect: bool) -> io::Result<Update> {
        let update = self.history.report(tx, names);
        if inspect { self.inspect_events(version, tx, update, None)?; }
        for name in names {
            self.output.anomaly(self.flow, self.number, self.reverse, "smb", name,
                tx["id"].as_u64().unwrap_or(1).saturating_sub(1) as usize)?;
        }
        Ok(update)
    }

    pub fn schedule(&mut self, version: u8, tx: &Value, names: &[&str], origin: Origin) -> io::Result<()> {
        if names.is_empty() { return Ok(()) }
        self.events(version, tx, names, false)?;
        if self.rules.smb().any(|(_, rule)| rule.smb_event_rule()) {
            self.history.schedule(version, tx, origin);
        }
        Ok(())
    }

    pub fn inspect_events(&mut self, version: u8, tx: &Value, update: Update,
            file: Option<&Value>) -> io::Result<()> {
        for (_, rule) in self.rules.smb() {
            if rule.matches_smb_data(self.flow, self.reverse, version, tx, None, Some(update)) &&
                    rule.transaction_alert(self.flow, self.reverse, self.counts, (tx["id"].as_u64().unwrap() - 1) as usize) {
                self.output.smb(Event { flow: self.flow, number: self.number, reverse: self.reverse,
                    tx, rule: Some(rule), file })?;
            }
        }
        Ok(())
    }
}

// An SMB2 response to an asynchronous command can omit the tree.
type Message = (u64, u32, u64);

fn message(r: &Record) -> Message {
    (r.session, if r.version == 1 { r.tree } else { 0 }, r.message)
}

// A standalone SMB file payload can outlive the NBSS header in
// reassembly. Keep its declared range even if a peer CLOSE retires
// the file before the last segment or a confirmed gap arrives.
pub(super) struct Tail {
    key: Option<Message>,
    range: Chunk,
    pub(super) streamable: bool,
    pub(super) version: u8,
}

impl Tail {
    pub(super) fn skip_read(left: usize) -> Self {
        Self { key: None, range: Chunk { offset: 0, left }, streamable: true, version: 2 }
    }

    pub(super) fn left(&self) -> usize { self.range.left }
}

struct Progress {
    key: Message,
    handle: Handle,
    offset: u64,
    seen: usize,
}

// Pending filenames and handles compete for the same session cache.
// The identifier kind separates commands that share a message number.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Request {
    Create(Message),
    Object(u64, u32, u64),
}

enum Item {
    Name(String),
    Object(Handle),
}

pub(super) struct Files {
    progress: [Option<Progress>; 2],
    // The stream may redeliver the same NBSS prefix several times.
    rejected: [Option<(u64, u64, u16)>; 2],
    settings: Settings,
    budget: Budget,
    names: Cache<Handle, String>,
    requests: Cache<Request, Item>,
    shares: Cache<(u64, u32), (String, bool)>,
    reads: Cache<Message, (Handle, u64)>,
    transfers: BTreeMap<(Handle, bool), Transfer>,
    open_at_close: bool,
    completed: Vec<Transfer>,
    stopped: bool,
}

struct Transfer {
    version: u8,
    read: bool,
    tx: Value,
    chunks: Chunks,
    closed: bool,
    active: [bool; 2],
    close_pending: bool,
    logged: bool,
    matched: BTreeSet<(u32, u32)>,
    sids: Vec<u32>,
    event: Option<Update>,
    event_count: u8,
    limits: Vec<&'static str>,
    inspected: usize,
    magic: Option<String>,
    reserved: Option<u64>,
    closed_read: Option<Message>,
    queue_full: bool,
}

impl Transfer {
    fn report(&mut self, packet: &mut Inspection<'_, impl Sink>, event: &'static str) -> io::Result<()> {
        // The legacy transaction event list uses a one-byte count.
        if self.event_count < u8::MAX {
            self.event_count += 1;
            let event = packet.events(self.version, &self.tx, &[event], true)?;
            if packet.reverse != self.read { self.event = Some(event); }
        }
        Ok(())
    }

    fn flush_limits(&mut self, packet: &mut Inspection<'_, impl Sink>) -> io::Result<()> {
        if !self.limits.is_empty() {
            let info = self.describe(if self.closed { "CLOSED" } else { "UNKNOWN" }, self.magic.as_deref());
            packet.schedule(self.version, &self.tx, &self.limits,
                Origin::File { read: self.read, info, active: self.active })?;
            self.limits.clear();
        }
        Ok(())
    }

    fn observe(&mut self, packet: &mut Inspection<'_, impl Sink>) -> io::Result<()> {
        self.active = [true; 2];
        self.flush_limits(packet)?;
        if let Some(hooks) = packet.hooks.as_mut() {
            let file = self.describe(if self.closed { "CLOSED" } else { "UNKNOWN" }, None);
            hooks.update(self.version, &self.tx, Some((self.read, file)));
        }
        Ok(())
    }

    fn describe(&self, state: &str, magic: Option<&str>) -> Value {
        let mut info = json!({"state":state, "gaps":self.chunks.gap_end.is_some(),
            "size":self.chunks.tracked(),
            "stored":false, "tx_id":self.tx["id"].as_u64().unwrap()-1});
        if self.tx["filename"] != "" { info["filename"] = self.tx["filename"].clone(); }
        if !self.sids.is_empty() { info["sid"] = json!(self.sids); }
        if let Some(name) = magic { info["magic"] = json!(name); }
        info
    }

    fn inspect(&mut self, packet: &mut Inspection<'_, impl Sink>, finish: bool) -> io::Result<()> {
        let data = self.chunks.bytes();
        if self.logged || (data.is_empty() && !self.chunks.incomplete()) { return Ok(()) }
        let done = self.closed && (self.chunks.gap_end.is_none() || self.closed_read.is_some());
        // SMB2 READ can report EOF before the handle is closed. Finish
        // the file on this inspection pass with the READ status. CLOSE
        // later logs the transaction with its own status.
        // File delivery has its own directional depth. The peer can
        // still complete the SMB transaction on a later packet.
        let finish = finish || done || packet.flow.progress[usize::from(self.read)].at_depth();
        if !finish && data.len() == self.inspected && self.event.is_none() { return Ok(()) }
        // A flush can end inspection without a CLOSE. A short file
        // is then still open during detection. Only the later file
        // logger sees it as truncated and eligible for force-magic.
        if self.magic.is_none() && (done || data.len() >= 512) {
            let database = packet.rules.smb().filter(|(_, r)| r.smb_file())
                .find_map(|(_, r)| r.file_magic_group(packet.flow.ports[1], self.read));
            let forced = packet.output.file_options().filter(|_| packet.output.storing())
                .and_then(|o| o.magic.as_deref());
            self.magic = database.as_deref().or(forced).and_then(|db| crate::http::magic(db, data, finish));
        }
        let magic = &self.magic;
        // Filename and type checks can run before the first file-data
        // inspection. After that threshold, inspect just the new bytes.
        // Keep the complete prefix for storage and file size checks.
        let offset = if self.inspected < super::INSPECT_MIN { 0 } else { self.inspected };
        let view = super::FileView { data, offset, finish, magic: magic.as_deref() };
        let event = self.event.take();
        for (_, rule) in packet.rules.smb() {
            if self.matched.contains(&(rule.gid, rule.sid)) { continue }
            let hit = event.is_some() && rule.matches_smb_data(packet.flow, self.read, self.version,
                &self.tx, Some(view), event);
            if !hit && ((!finish && data.len() < super::INSPECT_MIN && rule.smb_waits_for_data()) ||
                    !rule.matches_smb_data(packet.flow, self.read, self.version,
                        &self.tx, Some(view), None)) { continue }
            self.matched.insert((rule.gid, rule.sid));
            if rule.filestore && packet.output.storing() {
                self.sids.push(rule.sid);
                packet.flow.session.file_store_match = true;
            }
            if !rule.transaction_alert(packet.flow, self.read, packet.counts, (self.tx["id"].as_u64().unwrap() - 1) as usize) { continue }
            let info = self.describe(if done { "CLOSED" } else { "UNKNOWN" }, magic.as_deref());
            packet.output.smb(Event { flow: packet.flow, number: packet.number, reverse: self.read,
                tx: &self.tx, rule: Some(rule), file: Some(&info) })?;
        }
        self.inspected = data.len();
        // Reserve on first storage, even if another handle will close
        // first. The digest and final write still wait for completion.
        let selected = packet.output.forced() || !self.sids.is_empty();
        if selected && self.reserved.is_none() && self.chunks.gap_end.is_none() {
            self.reserved = packet.output.reserve_file();
        }
        if !finish { return Ok(()) }
        self.logged = true;
        let mut file = self.describe(if done { "CLOSED" } else { "TRUNCATED" }, magic.as_deref());
        if let Some(options) = packet.output.file_options() {
            if let Some(db) = options.magic.as_ref().filter(|_| magic.is_none()) {
                if let Some(name) = crate::http::magic(db, data, true) {
                    file["magic"] = json!(name);
                }
            }
            if done && self.chunks.gap_end.is_none() {
                use md5::Digest as _;
                if options.hashes.md5 {
                    file["md5"] = json!(hex::encode(md5::Md5::digest(data)));
                }
                if options.hashes.sha1 {
                    file["sha1"] = json!(hex::encode(sha1::Sha1::digest(data)));
                }
            }
            if done && options.hashes.sha256 && !packet.output.storing() && self.chunks.gap_end.is_none() {
                file["sha256"] = json!(hex::encode(Sha256::digest(data)));
            }
        }
        if packet.output.storing() && (selected || done) && self.chunks.gap_end.is_none() {
            let digest: [u8; 32] = Sha256::digest(data).into();
            file["sha256"] = json!(hex::encode(digest));
            if selected {
                match packet.output.store_reserved(self.reserved, &digest, data) {
                    Ok(Some(id)) => {
                        file["stored"] = json!(true);
                        file["file_id"] = json!(id);
                    }
                    Ok(None) => (),
                    Err(err) => {
                        packet.counts.store_errors += 1;
                        eprintln!("Error: file-store: {err}");
                    }
                }
            }
        }
        packet.output.smb(Event { flow: packet.flow, number: packet.number, reverse: self.read, tx: &self.tx,
            rule: None, file: Some(&file) })
    }
}

impl Files {
    pub fn new(settings: Settings, budget: Budget) -> Self {
        Self { progress: Default::default(), rejected: [None; 2], settings, budget,
            names: Cache::new(settings.guid_cache), requests: Cache::new(settings.session_cache),
            shares: Cache::new(settings.tree_cache), reads: Cache::new(settings.read_cache),
            transfers: BTreeMap::new(), completed: Vec::new(), stopped: false, open_at_close: false }
    }

    pub fn unfinished(&self) -> bool {
        self.open_at_close || self.transfers.values().any(|file| !file.closed)
    }

    pub(super) fn view(&self, id: u64) -> Option<super::FileView<'_>> {
        let file = self.transfers.values().chain(&self.completed).find(|file| file.tx["id"] == id)?;
        Some(super::FileView { data: file.chunks.bytes(), offset: 0, finish: file.closed, magic: file.magic.as_deref() })
    }

    pub fn transactions(&self) -> impl Iterator<Item = &Value> {
        self.transfers.values().chain(&self.completed).map(|file| &file.tx)
    }

    pub fn active(&self) -> usize {
        self.transfers.len() + self.completed.len()
    }

    // A capture may start after TREE_CONNECT. Once a WRITE identifies
    // a named pipe, other handles in that tree are not file transfers.
    pub fn observed_pipe(&mut self, r: &Record) {
        let key = (r.session, r.tree);
        if !self.shares.contains_key(&key) {
            self.shares.insert(key, (String::new(), true));
        }
    }

    pub fn known_share(&self, r: &Record) -> bool {
        self.shares.contains_key(&(r.session, r.tree))
    }

    pub fn rpc_service(&mut self, handle: &Handle) -> bool {
        self.names.get(handle).is_some_and(|name| super::wire::pipe_service(name.as_bytes()).1)
    }

    pub fn pipe(&self, r: &Record) -> bool {
        self.shares.peek(&(r.session, r.tree)).is_some_and(|(_, pipe)| *pipe)
    }

    pub fn use_pipe(&mut self, r: &Record) -> bool {
        self.shares.get(&(r.session, r.tree)).is_some_and(|(_, pipe)| *pipe)
    }

    pub fn remember(&mut self, r: &Record, handle: Handle) {
        self.requests.insert(Request::Object(r.session, r.tree, r.message), Item::Object(handle));
    }

    pub fn take_handle(&mut self, r: &Record) -> Option<Handle> {
        match self.requests.remove(&Request::Object(r.session, r.tree, r.message))? {
            Item::Object(handle) => Some(handle),
            _ => None,
        }
    }

    pub fn pipe_read(&mut self, r: &Record, handle: Handle) {
        self.reads.insert(message(r), (handle, 0));
    }

    pub fn take_read(&mut self, r: &Record) -> Option<Handle> {
        self.reads.remove(&message(r)).map(|(handle, _)| handle)
    }

    pub fn creating(&mut self, r: &Record, tx: &Value) {
        if let Some(name) = tx["filename"].as_str().or_else(|| tx["directory"].as_str()) {
            self.requests.insert(Request::Create(message(r)), Item::Name(name.to_owned()));
        }
    }

    pub fn filename(&mut self, r: &Record, id: &[u8], disposition: bool) -> Option<&str> {
        if let Some(name) = self.names.get(&Handle::from_id(r.session, id)?) {
            return Some(name);
        }
        // A compound disposition can follow a CREATE whose response
        // has not arrived yet, including on an asynchronous connection.
        if !disposition { return None }
        let previous = (r.session, 0, r.message.checked_sub(1)?);
        match self.requests.get(&Request::Create(previous))? {
            Item::Name(name) => Some(name),
            _ => None,
        }
    }

    pub fn trans2(&mut self, r: &Record) -> Option<Value> {
        let (_, request) = parse_smb_trans2_request_record(r.data).ok()?;
        let name = |bytes: &[u8]| {
            let bytes: Vec<_> = bytes.iter().copied().filter(|&b| b != 0).take(4096).collect();
            String::from_utf8_lossy(&bytes).into_owned()
        };
        let (level, old, id, command) = match request.subcmd {
            6 => {
                let (_, path) = parse_trans2_request_params_set_path_info(request.setup_blob).ok()?;
                (path.loi, name(&path.oldname), String::new(), "SET_PATH_INFO")
            }
            8 => {
                let (_, file) = parse_trans2_request_params_set_file_info(request.setup_blob).ok()?;
                let handle = Handle::from_id(r.session, file.fid)?;
                let old = self.names.get(&handle).cloned().unwrap_or_else(|| "<unknown>".into());
                (file.loi, old, handle.display(1), "SET_FILE_INFO")
            }
            _ => return None,
        };
        let data = request.data_blob;
        match level {
            1013 => {
                let (_, disposition) = parse_trans2_request_data_set_file_info_disposition(data).ok()?;
                Some(json!({"filename":if old.is_empty() { "<share_root>" } else { &old },
                    "access":if disposition.delete { "delete on close" } else { "normal" },
                    "fuid":id, "subcmd":command, "level_of_interest":"Set Disposition Information"}))
            }
            1010 => {
                let new = if request.subcmd == 6 {
                    parse_trans2_request_data_set_path_info_rename(data).ok()?.1.newname
                } else {
                    parse_trans2_request_data_set_file_info_rename(data).ok()?.1.newname
                };
                Some(json!({"fuid":id, "rename":{"from":old, "to":name(new)}}))
            }
            _ => None,
        }
    }

    pub fn created(&mut self, r: &Record, tx: &mut Value) {
        let (id, times, size) = match (r.version, r.command) {
            (2, 3) | (1, 0x75) => {
                if let Some(name) = tx["share"].as_str().or_else(|| tx["named_pipe"].as_str()) {
                    self.shares.insert((r.session, r.tree), (name.into(), tx.get("named_pipe").is_some()));
                }
                return
            }
            (2, 5) => {
                let Ok((_, c)) = parse_smb2_response_create(r.data) else { return };
                (c.guid, [c.create_ts, c.last_access_ts, c.last_write_ts, c.last_change_ts], c.size)
            }
            (1, 0xa2) => {
                let Ok((_, c)) = parse_smb_create_andx_response_record(r.data) else { return };
                (c.fid, [c.create_ts, c.last_access_ts, c.last_write_ts, c.last_change_ts], c.file_size)
            }
            _ => return,
        };
        let Some(handle) = Handle::from_id(r.session, id) else { return };
        for (key, time) in ["created", "accessed", "modified", "changed"].into_iter().zip(times) {
            tx[key] = json!(time.as_unix());
        }
        tx["size"] = json!(size);
        tx["fuid"] = json!(handle.display(r.version));
        if let Some(Item::Name(name)) = self.requests.remove(&Request::Create(message(r))) {
            self.names.insert(handle, name);
        }
    }

    fn close(&mut self, handle: Handle, packet: &mut Inspection<'_, impl Sink>, both: bool) -> io::Result<()> {
        self.names.remove(&handle);
        // A compound CREATE/READ/CLOSE can close the handle before
        // the first data arrives. The bounded request map is indexed
        // by message ID and the outstanding reply still consumes it.
        if both { self.end_transfer(handle, true, packet)?; }
        self.end_transfer(handle, false, packet)
    }

    fn end_transfer(&mut self, handle: Handle, read: bool,
                    packet: &mut Inspection<'_, impl Sink>) -> io::Result<()> {
        let Some(mut file) = self.transfers.remove(&(handle, read)) else { return Ok(()) };
        // A later delivery of the same partial record must not reopen
        // the transfer. Preserve other outstanding reads on this handle.
        let progress = &mut self.progress[usize::from(read)];
        if read && progress.as_ref().is_some_and(|p| p.handle == handle) {
            if let Some(p) = progress.take() {
                self.reads.remove(&p.key);
                // A CLOSE parsed on a server ACK has already had its
                // chance to consume acknowledged data on the peer.
                if !packet.reverse { file.closed_read = Some(p.key); }
            }
        }
        // An earlier READ EOF can already have completed request
        // inspection. A file waiting for its own direction remains
        // counted in completed until that packet arrives.
        file.close_pending = read == packet.reverse && (!file.closed || !read || file.active[0]);
        file.closed = true;
        file.tx["response_done"] = json!(true);
        if file.version == 2 {
            file.tx["status"] = json!("STATUS_SUCCESS");
            file.tx["status_code"] = json!("0x0");
        }
        packet.history.response(&file.tx);
        file.observe(packet)?;
        packet.log_transaction(&file.tx, read)?;
        self.completed.push(file);
        Ok(())
    }

    fn data(&mut self, r: &Record, packet: &mut Inspection<'_, impl Sink>, dialect: Option<&str>,
            handle: Handle, (offset, declared): (u64, usize), bytes: &[u8]) -> io::Result<()> {
        let read = r.status.is_some();
        if r.version == 2 && r.command == 9 && !read {
            self.remember(r, handle);
        }
        let share = self.shares.get(&(r.session, r.tree));
        let filename = self.names.get(&handle);
        if self.stopped || bytes.is_empty() { return Ok(()) }
        let key = (handle, read);
        // An asynchronous read can first arrive without a tree ID.
        // Continue a known transfer when a later reply supplies one.
        if !self.transfers.contains_key(&key) {
            if share.is_some_and(|(_, pipe)| *pipe) { return Ok(()) }
            if self.transfers.len() + self.completed.len() >= self.settings.max_tx.clamp(1, 1024) {
                self.stopped = true;
                if let Some(last) = self.transfers.values().max_by_key(|f| f.tx["id"].as_u64()) {
                    packet.anomaly(r.version, &last.tx, "too_many_transactions")?;
                }
                return Ok(())
            }
            packet.flow.transactions += 1;
            let v1 = r.version == 1;
            let command = r.name();
            let tx = json!({"id":packet.flow.transactions, "command":command,
                "session_id":if v1 { 0 } else { r.session }, "tree_id":if v1 { 0 } else { r.tree },
                "filename":filename.map_or(if v1 != read { "<unknown>" } else { "" }, String::as_str),
                "share":if read || v1 { share.map_or("", |(name, _)| name.as_str()) } else { "" },
                "fuid":handle.display(r.version), "dialect":dialect.unwrap_or("unknown"),
                "request_done":true, "response_done":false});
            self.transfers.insert(key, Transfer { tx, version: r.version, read, closed: false, active: [true; 2], close_pending: false, logged: false,
                chunks: Chunks::new(self.budget.clone()), matched: BTreeSet::new(),
                sids: Vec::new(), event: None, event_count: 0, limits: Vec::new(), inspected: 0, magic: None, reserved: None, closed_read: None, queue_full: false });
        }
        let file = self.transfers.get_mut(&key).unwrap();
        let dir = usize::from(read);
        let progress = self.progress[dir].as_ref().filter(|prev| prev.handle == handle &&
                prev.key == message(r) && prev.offset == offset);
        // Check the complete declared range once, even when the
        // first fragment only contains part of a queued chunk.
        if declared > bytes.len() && progress.is_none() && file.chunks.gap_end != Some(offset) {
            if let Some(event) = file.chunks.check(offset, declared, read, self.settings.limits[dir]) {
                file.report(packet, event)?;
                self.rejected[dir] = Some((r.session, r.message, r.command));
                return Ok(())
            }
        }
        let origin = offset;
        let (offset, bytes) = if let Some(prev) = progress {
            let skip = prev.seen.max(file.chunks.bytes().len().saturating_sub(offset as usize));
            let Some(tail) = bytes.get(skip..) else { return Ok(()) };
            let Some(start) = offset.checked_add(skip as u64) else { return Ok(()) };
            (start, tail)
        } else { (offset, bytes) };
        self.progress[dir] = None;
        self.append(packet, key, origin, offset, bytes)
    }

    fn append(&mut self, packet: &mut Inspection<'_, impl Sink>, key: (Handle, bool),
              origin: u64, offset: u64, bytes: &[u8]) -> io::Result<()> {
        let Some(file) = self.transfers.get_mut(&key) else { return Ok(()) };
        let read = key.1;
        let limit = self.settings.limits[usize::from(read)];
        if let Some(event) = file.chunks.append_part(origin, offset, crate::filetracker::Piece::Data(bytes), read, limit) {
            if event == "truncated_file_data" {
                file.queue_full = true;
                return Ok(())
            }
            if event == "file_overlap" {
                // The overlap belongs to the declared READ or WRITE,
                // even when several deliveries fall inside the prefix.
                if origin == offset { packet.state_event = Some(event); }
            } else {
                file.report(packet, event)?;
            }
            if file.chunks.bytes().is_empty() && !file.chunks.incomplete() {
                file.tx["response_done"] = json!(true);
                packet.log_transaction(&file.tx, read)?;
                file.observe(packet)?;
                self.transfers.remove(&key);
                return Ok(())
            }
        }
        file.observe(packet)?;
        Ok(())
    }

    // Check all handles when the parser next receives data in this
    // direction. A later request may belong to a different open file.
    pub fn check_queue(&mut self, read: bool, packet: &mut Inspection<'_, impl Sink>) -> io::Result<()> {
        for file in self.transfers.values_mut().filter(|f| f.read == read) {
            if std::mem::take(&mut file.queue_full) {
                packet.anomaly(file.version, &file.tx, "truncated_file_data")?;
            }
        }
        Ok(())
    }

    pub fn report<'a>(&mut self, packet: &mut Inspection<'_, impl Sink>, version: u8,
                      other: impl Iterator<Item = &'a Value>) -> io::Result<()> {
        let Some(name) = packet.state_event.take() else { return Ok(()) };
        let id = |tx: &Value| tx["id"].as_u64().unwrap_or(0);
        let other = other.max_by_key(|tx| id(tx));
        if let Some(file) = self.transfers.values_mut().max_by_key(|file| id(&file.tx)) {
            if other.is_none_or(|tx| id(tx) < id(&file.tx)) {
                if matches!(name, "read_response_too_large" | "write_request_too_large") {
                    if file.logged {
                        // READ EOF finished the file and the request.
                        // The handle can still wait for a later CLOSE.
                        return packet.schedule(file.version, &file.tx, &[name],
                            Origin::ReadEof { request_pending: file.active[0] })
                    }
                    // A size rejection does not update the open file.
                    // Its next progress change delivers these events.
                    if file.event_count < u8::MAX {
                        file.limits.push(name);
                        file.event_count += 1;
                        if file.active.contains(&true) { file.flush_limits(packet)?; }
                    }
                    return Ok(())
                }
                return file.report(packet, name)
            }
        }
        if let Some(tx) = other {
            if matches!(name, "read_response_too_large" | "write_request_too_large") {
                packet.schedule(version, tx, &[name], Origin::State)?;
            } else {
                packet.anomaly(version, tx, name)?;
            }
        }
        Ok(())
    }

    // Account for a missing portion of a READ response only if the
    // full header and the corresponding request were captured. Do not
    // hash or store a prefix as the object declared by the server.
    pub fn interrupted(&mut self, packet: &mut Inspection<'_, impl Sink>, dialect: Option<&str>,
                       r: &Record, record_length: usize, gap_len: usize) -> io::Result<()> {
        let rejected = self.rejected[usize::from(r.status.is_some())].take();
        if r.version != 2 || r.command != 8 || r.status != Some(0) { return Ok(()) }
        if rejected == Some((r.session, r.message, r.command)) {
            self.reads.remove(&message(r));
            return Ok(())
        }
        let Ok((_, read)) = parse_smb2_response_read(r.data) else { return Ok(()) };
        if read.len as usize > record_length.saturating_sub(80) { return Ok(()) }
        // An inline CLOSE can precede delivery of an acknowledged
        // gap. Only the missing part of the open chunk contributes to
        // the logical size. Do not reopen it or hash a partial object.
        if let Some(file) = self.completed.iter_mut().find(|f| f.closed_read == Some(message(r))) {
            let missing = gap_len.min((read.len as usize).saturating_sub(read.data.len()));
            if missing != 0 {
                file.chunks.gap_end = Some(file.chunks.bytes().len() as u64 + missing as u64);
            }
            return Ok(())
        }
        let Some((handle, offset)) = self.reads.remove(&message(r)) else { return Ok(()) };
        let Some(mut chunk) = Chunk::new(offset, read.len as usize) else { return Ok(()) };
        let (start, bytes) = chunk.take(read.data);
        self.data(r, packet, dialect, handle, (start, read.len as usize), bytes)?;
        chunk.gap(record_length);
        let end = chunk.offset;
        if let Some(file) = self.transfers.get_mut(&(handle, true)) {
            file.chunks.gap_end = Some(file.chunks.gap_end.unwrap_or(0).max(end));
        }
        Ok(())
    }

    pub fn negotiated(&self, tx: &Value) -> Vec<&'static str> {
        let mut events = Vec::new();
        for (dir, key, event) in [(1, "max_read_size", "negotiate_max_read_size_too_large"),
                                  (0, "max_write_size", "negotiate_max_write_size_too_large")] {
            let limit = self.settings.limits[dir].size;
            if limit != 0 && tx[key].as_u64().is_some_and(|size| size > limit as u64) {
                events.push(event);
            }
        }
        events
    }

    fn exceeds(&self, r: &Record, read: bool, size: u32, negotiated: Option<(u32, u32)>) -> bool {
        // Only SMB2 negotiates MaxReadSize and MaxWriteSize. Both
        // dialects still validate the length against the NBSS record.
        if r.version == 1 { return false }
        let max = self.settings.limits[usize::from(read)].size;
        let limit = negotiated.map_or(0, |(rd, wr)| if read { rd } else { wr });
        (max != 0 && size as usize > max) || (limit != 0 && size > limit)
    }

    // The caller can release the header of a contiguous transfer.
    // For redelivery, remember how much of the file is already stored.
    pub fn partial(&mut self, r: &Record, packet: &mut Inspection<'_, impl Sink>, dialect: Option<&str>,
                   negotiated: Option<(u32, u32)>, remaining: usize) -> io::Result<Option<Tail>> {
        let read = r.status.is_some();
        let key = message(r);
        let dir = usize::from(read);
        let id = (r.session, r.message, r.command);
        if self.pipe(r) || self.rejected[dir] == Some(id) { return Ok(None) }
        let (handle, offset, len, bytes) = match (r.version, r.command, r.status) {
            (1, 0x2f, None) => {
                let Ok((_, w)) = parse_smb1_write_andx_request_record(r.data, r.offset) else { return Ok(None) };
                let Some(h) = Handle::from_id(r.session, w.fid) else { return Ok(None) };
                (h, w.offset, w.len, w.data)
            }
            (2, 9, None) => {
                let Ok((_, w)) = parse_smb2_request_write(r.data) else { return Ok(None) };
                let Some(h) = Handle::from_id(r.session, w.guid) else { return Ok(None) };
                (h, w.wr_offset, w.wr_len, w.data)
            }
            (1, 0x2e, Some(0)) => {
                let Ok((_, c)) = parse_smb_read_andx_response_record(r.data) else { return Ok(None) };
                let Some(&(h, off)) = self.reads.get(&key) else { return Ok(None) };
                (h, off, c.len, c.data)
            }
            (2, 8, Some(0)) => {
                let Ok((_, c)) = parse_smb2_response_read(r.data) else { return Ok(None) };
                // Apply the wire limit even if the request was
                // rejected and has no entry in the offset cache.
                if self.exceeds(r, true, c.len, negotiated) || c.len as usize > c.data.len() + remaining {
                    packet.state_event = Some("read_response_too_large");
                    self.rejected[dir] = Some(id);
                    return Ok(None)
                }
                let Some(&(h, off)) = self.reads.get(&key) else {
                    // The request can be missing from the capture or
                    // evicted from the read-offset cache. Skip this
                    // response without retaining its entire payload.
                    return Ok((remaining != 0 && c.len as usize == c.data.len() + remaining)
                        .then(|| Tail::skip_read(remaining)))
                };
                (h, off, c.len, c.data)
            }
            _ => return Ok(None),
        };
        if self.exceeds(r, read, len, negotiated) || len as usize > bytes.len() + remaining {
            packet.state_event = Some(if read { "read_response_too_large" } else { "write_request_too_large" });
            self.rejected[dir] = Some(id);
            return Ok(None)
        }
        // A queued fragment owns the file transaction even if the
        // missing prefix has not yet arrived on the wire.
        let Some(mut chunk) = Chunk::new(offset, len as usize) else { return Ok(None) };
        let (offset, bytes) = chunk.take(bytes);
        self.data(r, packet, dialect, handle, (offset, len as usize), bytes)?;
        if self.rejected[dir] == Some(id) { return Ok(None) }
        if chunk.left > 0 && self.transfers.contains_key(&(handle, read)) {
            self.progress[dir] = Some(Progress { key, handle, offset, seen: bytes.len() });
            // Even after a gap in an earlier chunk, the rest of a
            // standalone message belongs to this declared file range.
            let standalone = r.version == 2 || matches!(r.command, 0x2e | 0x2f) && r.write_parent.is_none() &&
                r.offset == SMB1_HEADER_SIZE && r.data.get(1) == Some(&0xff);
            return Ok(Some(Tail { key: Some(key), range: chunk, streamable: standalone, version: r.version }))
        }
        Ok(None)
    }

    pub(super) fn continue_file(&mut self, dir: usize, tail: &mut Tail, data: &[u8],
                                packet: &mut Inspection<'_, impl Sink>) -> io::Result<usize> {
        let (offset, bytes) = tail.range.take(data);
        let Some(key) = tail.key else { return Ok(bytes.len()) };
        let read = dir == 1;
        let progress = &mut self.progress[dir];
        if let Some(p) = progress.as_mut().filter(|p| p.key == key) {
            let handle = p.handle;
            let origin = p.offset;
            p.seen += bytes.len();
            if tail.left() == 0 {
                *progress = None;
                if read { self.reads.remove(&key); }
            }
            self.append(packet, (handle, read), origin, offset, bytes)?;
        }
        Ok(bytes.len())
    }

    pub(super) fn interrupt_file(&mut self, dir: usize, tail: &mut Tail, gap: usize) {
        let start = tail.range.offset;
        let missing = tail.range.gap(gap);
        let Some(key) = tail.key else { return };
        let progress = &mut self.progress[dir];
        if let Some(p) = progress.as_mut().filter(|p| p.key == key) {
            p.seen += missing;
            if let Some(file) = self.transfers.get_mut(&(p.handle, dir == 1)) {
                if file.chunks.append_part(p.offset, start, crate::filetracker::Piece::Gap(missing),
                        dir == 1, self.settings.limits[dir]) == Some("truncated_file_data") {
                    file.queue_full = true;
                }
            }
            if tail.left() == 0 {
                *progress = None;
                if dir == 1 { self.reads.remove(&key); }
            }
        } else if let Some(file) = self.completed.iter_mut().find(|f| f.closed_read == Some(key)) {
            file.chunks.gap_end = Some(file.chunks.bytes().len() as u64 + missing as u64);
        }
    }

    pub fn record(&mut self, r: &Record, packet: &mut Inspection<'_, impl Sink>, dialect: Option<&str>,
                  negotiated: Option<(u32, u32)>) -> io::Result<bool> {
        let key = message(r);
        let read = r.status.is_some();
        if matches!((r.version, r.command), (1, 0x71) | (2, 4)) {
            self.shares.remove(&(r.session, r.tree));
        }
        if (r.version, r.command, r.status) == (2, 9, Some(0)) {
            self.take_handle(r);
        }
        if self.rejected[usize::from(read)].take() == Some((r.session, r.message, r.command)) {
            if read { self.reads.remove(&key); }
            return Ok(true)
        }
        match (r.version, r.command, r.status) {
            (1, 4, None) | (2, 6, None) => {
                let id = if r.version == 1 { parse_smb1_close_request_record(r.data).ok().map(|(_, c)| c.fid) }
                    else { parse_smb2_request_close(r.data).ok().map(|(_, c)| c.guid) };
                if let Some(handle) = id.and_then(|id| Handle::from_id(r.session, id)) {
                    // SMB1 closes a writer on the request and the reader
                    // on the matching response. SMB2 closes both here.
                    if r.version == 1 {
                        self.remember(r, handle);
                    }
                    self.close(handle, packet, r.version == 2)?;
                }
                return Ok(false)
            }
            (1, 4, Some(_)) => {
                if let Some(handle) = self.take_handle(r) {
                    self.end_transfer(handle, true, packet)?;
                }
                return Ok(false)
            }
            (1, 0x2e, None) | (2, 8, None) => {
                let req = if r.version == 1 {
                    parse_smb_read_andx_request_record(r.data).ok().map(|(_, c)| (c.fid, c.offset, c.size as u32))
                } else {
                    parse_smb2_request_read(r.data).ok().map(|(_, c)| (c.guid, c.rd_offset, c.rd_len))
                };
                if let Some((id, offset, len)) = req {
                    // SMB2 READ creates no generic request transaction.
                    // A rejected request leaves no offset for its reply.
                    if !self.exceeds(r, true, len, negotiated) {
                        if let Some(handle) = Handle::from_id(r.session, id) {
                            self.reads.insert(key, (handle, offset));
                        }
                    }
                }
            }
            (1, 0x2e, Some(status)) | (2, 8, Some(status)) => {
                if status == super::smb_status::SMB_NTSTATUS_PENDING { return Ok(true) }
                let request = self.reads.remove(&key);
                if r.version == 2 && status == super::smb_status::SMB_NTSTATUS_END_OF_FILE {
                    if let Some(file) = request.and_then(|(handle, _)| self.transfers.get_mut(&(handle, true))) {
                        file.closed = true;
                        file.tx["status"] = json!("STATUS_END_OF_FILE");
                        file.tx["status_code"] = json!(format!("0x{status:x}"));
                        file.observe(packet)?;
                    }
                }
                if status != 0 && !(r.version == 2 && status == super::smb_status::SMB_NTSTATUS_BUFFER_OVERFLOW) {
                    return Ok(true)
                }
                let res = if r.version == 1 {
                    parse_smb_read_andx_response_record(r.data).ok().map(|(_, c)| (c.data, c.len))
                } else {
                    parse_smb2_response_read(r.data).ok().map(|(_, c)| (c.data, c.len))
                };
                if let Some((bytes, len)) = res {
                    if self.exceeds(r, true, len, negotiated) || len as usize > bytes.len() {
                        packet.state_event = Some("read_response_too_large");
                    } else if let Some((handle, offset)) = request {
                        self.data(r, packet, dialect, handle, (offset, len as usize), bytes)?;
                    }
                }
            }
            (1, 0x0b | 0x2c | 0x2f, None) | (2, 9, None) => {
                let write = if r.version == 1 {
                    match r.command {
                        0x0b => parse_smb1_write_request_record(r.data),
                        0x2c => parse_smb1_write_and_close_request_record(r.data),
                        _ => parse_smb1_write_andx_request_record(r.data, r.offset),
                    }.ok().map(|(_, c)| (c.fid, c.offset, c.len, c.data))
                } else {
                    parse_smb2_request_write(r.data).ok().map(|(_, c)| (c.guid, c.wr_offset, c.wr_len, c.data))
                };
                if let Some((id, offset, len, bytes)) = write {
                    if self.exceeds(r, false, len, negotiated) || len as usize > bytes.len() {
                        packet.state_event = Some("write_request_too_large");
                    } else if let Some(handle) = Handle::from_id(r.session, id) {
                        self.data(r, packet, dialect, handle, (offset, len as usize), bytes)?;
                        if r.command == 0x2c { self.close(handle, packet, false)?; }
                    }
                }
            }
            (1, 0x0b | 0x2c | 0x2f, _) | (2, 9 | 16, _) => {}
            _ => return Ok(false),
        }
        Ok(!(r.version == 1 && matches!(r.command, 0x0b | 0x2c)))
    }

    // File logging on the first timeout packet precedes alerts on
    // the peer. Leave the SMB transaction for the final logger pass.
    pub fn finish_writes(&mut self, packet: &mut Inspection<'_, impl Sink>) -> io::Result<()> {
        self.check_queue(false, packet)?;
        for file in self.completed.iter_mut().chain(self.transfers.values_mut()).filter(|f| !f.read) {
            file.flush_limits(packet)?;
            file.inspect(packet, true)?;
        }
        Ok(())
    }

    pub fn inspect(&mut self, packet: &mut Inspection<'_, impl Sink>) -> io::Result<usize> {
        // The final ACK after both FINs flushes pending file transactions
        // even when no SMB CLOSE made it into the capture. If a
        // discarded tail prevented delivery to the end, the worker
        // still owns the final file and transaction flush.
        // Once both directions have reached the depth limit, neither
        // can supply a CLOSE. Publish the truncated file on this packet.
        let at_depth = packet.flow.progress.iter().all(|side| side.at_depth());
        let finish = at_depth || packet.number.is_none() || packet.flow.parser_failed || (packet.flow.tcp_state == "closed" &&
            packet.flow.flags.iter().all(|flags| flags & 5 == 1) &&
            !packet.flow.progress.iter().any(|side| side.missing_tail()));
        if finish {
            for read in [false, true] {
                packet.reverse = read;
                self.check_queue(read, packet)?;
            }
        }
        let mut released = 0;
        let mut pending = Vec::new();
        for mut file in self.completed.drain(..) {
            if finish || file.read == packet.reverse {
                file.inspect(packet, true)?;
                released += usize::from(file.close_pending);
            } else {
                pending.push(file);
            }
        }
        self.completed = pending;
        for transfer in self.transfers.values_mut() {
            // A passive ACK can inspect a file without adding bytes.
            // A pure inline ACK does not enter file inspection.
            transfer.active[usize::from(packet.reverse)] = false;
            if finish || transfer.read == packet.reverse {
                if finish { transfer.flush_limits(packet)?; }
                transfer.inspect(packet, finish)?;
                if finish {
                    packet.log_transaction(&transfer.tx, transfer.read)?;
                }
            }
        }
        if finish {
            // Flushing a file at TCP shutdown does not supply the
            // missing SMB CLOSE. Keep that fact after releasing its data.
            self.open_at_close = !at_depth && !packet.flow.parser_failed && self.unfinished();
            self.transfers.clear();
        }
        Ok(released)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::legacy::{tcp_flow, Alerts};

    include!("../../rust/src/smb/andx_samples.rs");
    include!("../../rust/src/smb/write_sample.rs");

    fn record(version: u8, command: u16, message: u64, data: &[u8]) -> Record<'_> {
        Record { offset: if version == 1 { SMB1_HEADER_SIZE } else { 64 },
            write_parent: None, pipe: None, create: None, setup: None, tree_connect: None, host: None, dos: false,
            version, message, command, session: 1, tree: 1, status: None, data }
    }

    fn progress(handle: Handle) -> Option<Progress> {
        Some(Progress { key: (0, 0, 0), handle, offset: 0, seen: 0x1234 })
    }

    #[test]
    fn test_smb1_pipe_records_arm_no_promise() {
        let mut files = Files::new(Settings::load(&BTreeMap::new()).unwrap(), Budget::default());
        let mut packet = Inspection { history: Default::default(), state_event: None, hooks: None, flow: &mut tcp_flow(445), rules: Default::default(), counts: &mut Stats::default(),
            output: &mut Alerts::default(), number: None, reverse: false };
        let body = hex::decode(WRITE_ANDX_BLOB).unwrap();
        let (_, w) = parse_smb1_write_andx_request_record(&body, SMB1_HEADER_SIZE).unwrap();
        assert_eq!((w.len, w.data.len()), (20, 10));
        let handle = Handle::from_id(1, w.fid).unwrap();
        let write = record(1, 0x2f, 1, &body);
        files.observed_pipe(&write);
        files.progress[0] = progress(handle);
        files.partial(&write, &mut packet, None, None, 10).unwrap();
        assert_eq!(files.progress[0].as_ref().unwrap().seen, 0x1234);

        let body = read_response_blob();
        let (_, r) = parse_smb_read_andx_response_record(&body).unwrap();
        assert_eq!((r.len, r.data.len()), (20, 18));
        let mut read = record(1, 0x2e, 1, &body);
        read.status = Some(0);
        files.reads.insert((1, 0, 1), (handle, 0));
        files.progress[1] = progress(handle);
        packet.reverse = true;
        files.partial(&read, &mut packet, None, None, 2).unwrap();
        assert_eq!(files.progress[1].as_ref().unwrap().seen, 0x1234);
        assert_eq!(files.active(), 0);
    }

    #[test]
    fn split_write_stops_before_the_next_header() {
        let mut files = Files::new(Settings::load(&BTreeMap::new()).unwrap(), Budget::default());
        let mut packet = Inspection { history: Default::default(), state_event: None, hooks: None, flow: &mut tcp_flow(445), rules: Default::default(),
            counts: &mut Stats::default(), output: &mut Alerts::default(), number: None, reverse: false };
        let guid = [1; 16];
        let handle = Handle::from_id(1, &guid).unwrap();
        let body = write_body(0, &guid, b"abc", 9);
        let mut tail = files.partial(&record(2, 9, 1, &body), &mut packet, None, None, 6).unwrap().unwrap();
        assert!(tail.streamable);
        assert_eq!(files.continue_file(0, &mut tail, b"de", &mut packet).unwrap(), 2);
        assert_eq!(tail.left(), 4);
        assert_eq!(files.continue_file(0, &mut tail, b"fghiNEXT", &mut packet).unwrap(), 4);
        assert_eq!(files.transfers[&(handle, false)].chunks.bytes(), b"abcdefghi");
        assert!(files.progress[0].is_none());
        assert_eq!(packet.flow.transactions, 1);
    }

    #[test]
    fn split_out_of_order_read_uses_one_queue_entry() {
        for max_bytes in [8, 9] {
            let mut files = Files::new(Settings::load(&BTreeMap::new()).unwrap(), Budget::default());
            files.settings.limits[1].queue.bytes = max_bytes;
            files.settings.limits[1].queue.chunks = 1;
            let mut packet = Inspection { history: Default::default(), state_event: None, hooks: None, flow: &mut tcp_flow(445), rules: Default::default(),
                counts: &mut Stats::default(), output: &mut Alerts::default(), number: Some(3), reverse: false };
            let handle = Handle::from_id(1, &[1, 0]).unwrap();
            let mut body = vec![0; 27];
            body[0] = 12;
            body[1] = 0xff;
            body[11] = 9;
            body[25] = 9;
            body.extend_from_slice(b"bcd");
            let mut read = record(1, 0x2e, 1, &body);
            read.status = Some(0);
            files.reads.insert(message(&read), (handle, 1));
            let tail = files.partial(&read, &mut packet, None, None, 6).unwrap();
            assert_eq!(packet.flow.transactions, 1);
            if max_bytes < 9 {
                assert!(tail.is_none());
                assert!(files.progress[1].is_none());
                let file = &files.transfers[&(handle, true)];
                let mut expected = crate::smb::events::Set::default();
                expected.insert("read_queue_size_exceeded").unwrap();
                assert!(expected.matches(file.event.unwrap()));
                assert!(!file.chunks.incomplete());
                continue
            }
            let mut tail = tail.unwrap();
            assert!(tail.streamable);
            assert_eq!(files.continue_file(1, &mut tail, b"ef", &mut packet).unwrap(), 2);
            assert_eq!(files.continue_file(1, &mut tail, b"ghijMORE", &mut packet).unwrap(), 4);
            assert!(files.progress[1].is_none());
            assert!(!files.reads.contains_key(&message(&read)));
            let file = &files.transfers[&(handle, true)];
            assert!(file.chunks.bytes().is_empty());
            assert_eq!(file.event_count, 0);
            files.append(&mut packet, (handle, true), 0, 0, b"a").unwrap();
            let file = &files.transfers[&(handle, true)];
            assert_eq!(file.chunks.bytes(), b"abcdefghij");
            assert!(!file.chunks.incomplete());
        }
    }

    #[test]
    fn missing_read_request_skips_only_the_declared_tail() {
        let mut files = Files::new(Settings::load(&BTreeMap::new()).unwrap(), Budget::default());
        let mut packet = Inspection { history: Default::default(), state_event: None, hooks: None, flow: &mut tcp_flow(445), rules: Default::default(),
            counts: &mut Stats::default(), output: &mut Alerts::default(), number: None, reverse: true };
        let mut body = vec![0; 16];
        body[4..8].copy_from_slice(&10u32.to_le_bytes());
        body.extend_from_slice(b"abc");
        let mut read = record(2, 8, 1, &body);
        read.status = Some(0);
        let mut tail = files.partial(&read, &mut packet, None, None, 7).unwrap().unwrap();
        assert!(tail.streamable);
        files.interrupt_file(1, &mut tail, 2);
        assert_eq!(files.continue_file(1, &mut tail, b"fghijNEXT", &mut packet).unwrap(), 5);
        assert_eq!(tail.left(), 0);
        assert_eq!(files.active(), 0);
        assert!(packet.state_event.is_none());
    }

    #[test]
    fn interrupted_read_keeps_only_the_declared_gap() {
        for closed in [false, true] {
            let mut files = Files::new(Settings::load(&BTreeMap::new()).unwrap(), Budget::default());
            let mut packet = Inspection { history: Default::default(), state_event: None, hooks: None, flow: &mut tcp_flow(445), rules: Default::default(),
                counts: &mut Stats::default(), output: &mut Alerts::default(), number: None, reverse: false };
            let handle = Handle::from_id(1, &[1; 16]).unwrap();
            let mut body = vec![0; 16];
            body[4..8].copy_from_slice(&10u32.to_le_bytes());
            body.extend_from_slice(b"abc");
            let mut read = record(2, 8, 1, &body);
            read.status = Some(0);
            files.reads.insert(message(&read), (handle, 0));
            let mut tail = files.partial(&read, &mut packet, None, None, 7).unwrap().unwrap();
            files.continue_file(1, &mut tail, b"de", &mut packet).unwrap();
            if closed { files.close(handle, &mut packet, true).unwrap(); }
            files.interrupt_file(1, &mut tail, 2);
            assert_eq!(tail.left(), 3);
            assert_eq!(files.continue_file(1, &mut tail, b"hij", &mut packet).unwrap(), 3);
            let file = if closed { &files.completed[0] } else { &files.transfers[&(handle, true)] };
            assert_eq!(file.chunks.bytes(), b"abcde");
            assert_eq!(file.chunks.gap_end, Some(if closed { 7 } else { 10 }));
            assert!(files.progress[1].is_none());
            assert!(files.reads.get(&message(&read)).is_none());
        }
    }

    #[test]
    fn test_smb2_write_rejected_partial_arms_no_promise() {
        let mut files = Files::new(Settings::load(&BTreeMap::new()).unwrap(), Budget::default());
        let mut packet = Inspection { history: Default::default(), state_event: None, hooks: None, flow: &mut tcp_flow(445), rules: Default::default(), counts: &mut Stats::default(),
            output: &mut Alerts::default(), number: None, reverse: false };
        let mut guid = [0; 16];
        guid[..4].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
        let handle = Handle::from_id(1, &guid).unwrap();
        let b1 = write_body(0, &guid, &[b'A'; 100], 200);
        files.record(&record(2, 9, 1, &b1), &mut packet, None, None).unwrap();
        assert_eq!(files.active(), 0);
        let b2 = write_body(300, &guid, &[b'B'; 100], 100);
        files.record(&record(2, 9, 2, &b2), &mut packet, None, None).unwrap();
        assert_eq!(files.active(), 1);
        files.settings.limits[0].queue.chunks = 1;
        files.settings.limits[0].queue.bytes = 0;
        let mut b3 = write_body(600, &guid, &[b'X'; 444], 700);
        files.progress[0] = progress(handle);
        for _ in 0..2 {
            files.partial(&record(2, 9, 3, &b3), &mut packet, None, None, 256).unwrap();
            assert_eq!(files.progress[0].as_ref().unwrap().seen, 0x1234);
            assert_eq!(files.transfers[&(handle, false)].event_count, 1);
        }
        b3.extend_from_slice(&[b'X'; 256]);
        files.record(&record(2, 9, 3, &b3), &mut packet, None, None).unwrap();
        assert_eq!(files.transfers[&(handle, false)].event_count, 1);
        assert!(files.rejected[0].is_none());
    }
}
