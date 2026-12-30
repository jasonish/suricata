//! FTP control connection transactions. Replies stay with their command
//! through preliminary responses and multiline server banners.
#[path = "../rust/src/ftp/parser.rs"]
mod parser;
#[path = "../rust/src/ftp/response_native.rs"]
mod response;
pub mod data;

use crate::driver::{Replay, Sink, Stats};
use crate::flow::Flow;
use crate::rules::{Rule, Selection};
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::sync::{Arc, atomic::{AtomicU64, Ordering}};

// Logical charges used by the reference FTP parser on 64-bit Linux.
// The Rust layout of a transaction does not determine these limits.
const CONTROL: usize = 72;
const TRANSACTION: usize = 128;
const RESPONSE_WRAPPER: usize = 24;
const RESPONSE_LINE: usize = 48;

#[derive(Clone)]
pub struct Config {
    settings: Settings,
    memory: crate::memory::Pool,
    pub(crate) failures: Arc<AtomicU64>,
}

impl Config {
    pub fn load(config: &BTreeMap<String, String>) -> anyhow::Result<Self> {
        Ok(Self::new(Settings::load(config)?))
    }

    fn new(settings: Settings) -> Self {
        Self { settings, memory: crate::memory::Pool::new(settings.cap), failures: Default::default() }
    }

    pub(crate) fn used(&self) -> usize { self.memory.used() }

    fn tracker(&self) -> Storage {
        Storage { charge: self.memory.tracker(), config: self.clone(), denied: 0 }
    }
}

struct Storage {
    charge: crate::memory::Charge,
    config: Config,
    denied: u64,
}

impl Storage {
    fn reserve(&mut self, bytes: usize) -> bool {
        if self.charge.grow(bytes) { return true }
        self.deny();
        false
    }

    fn deny(&mut self) {
        self.config.failures.fetch_add(1, Ordering::Relaxed);
        self.denied += 1;
    }
}

#[derive(Clone, Copy)]
pub struct Settings {
    line: usize,
    max_tx: usize,
    preliminary: usize,
    cap: usize,
}

impl Settings {
    pub fn load(config: &BTreeMap<String, String>) -> anyhow::Result<Self> {
        let mode = crate::config::transports(config, "ftp")?[1];
        let read = |key: &str, default: usize| -> anyhow::Result<usize> {
            if mode != crate::config::ParserMode::Parse { return Ok(default) }
            let Some(value) = config.get(&format!("app-layer.protocols.ftp.{key}")) else { return Ok(default) };
            let parsed = match key {
                "memcap" => crate::conf::get_memval(value).ok().and_then(|n| n.try_into().ok()),
                "max-line-length" => crate::conf::get_memval(value).ok().map(|n| n as u32 as usize),
                _ => value.parse::<u32>().ok().map(|n| n as usize),
            };
            if let Some(n) = parsed.filter(|&n| n > 0 || key != "max-preliminary-responses") { return Ok(n) }
            crate::rules::log_load(config, &format!("Warning: ftp: Invalid value {value} for ftp.{key}; defaulting to {default}"))?;
            Ok(default)
        };
        let cap = read("memcap", 67108864)?;
        Ok(Self {
            max_tx: read("max-tx", 1024)?,
            line: read("max-line-length", 4096)?,
            preliminary: read("max-preliminary-responses", 16)?,
            cap,
        })
    }
}

#[derive(Default)]
pub struct State {
    pub(crate) pending: VecDeque<Transaction>,
    discard: [bool; 2],
    raw_ready: bool,
    auth_tls: bool,
    timeout_reply: bool,
    response_eof: bool,
    pending_inspection: [bool; 2],
    client_identified: bool,
    server_identified: bool,
    deferred_banner: bool,
    pending_response: bool,
    pub(crate) pending_probe: bool,
    pub(crate) starttls: bool,
    storage: Option<Storage>,
    initialized: bool,
    port_line_size: usize,
    stopped: bool,
    wait_response_inspection: bool,
    port: Option<(u16, bool)>,
    active_request: Option<Option<u16>>,
    settings: Option<Settings>,
    keep_reply: bool,
    hold_reply: bool,
    hold_banner: bool,
    guess_tx: bool,
    release_after_packet: bool,
}

#[derive(Default)]
pub struct Transaction {
    pub id: usize,
    pub updated: bool,
    pub(crate) bits: crate::hooks::Bits,
    pub command: Option<&'static str>,
    request_line: Vec<u8>,
    pub port_payload: Vec<u8>,
    pub codes: Vec<String>,
    pub replies: Vec<String>,
    pub proposed_port: Option<u16>,
    pub port: Option<u16>,
    transfer: Option<data::Offer>,
    pub failed: bool,
    reported: usize,
    pub events: Vec<&'static str>,
    truncated: [bool; 2],
    pub finished: bool,
    logged: bool,
    inspected: [bool; 2],
    hook_pending: [bool; 2],
    preliminary: usize,
    checked_preliminary: bool,
    size: usize,
}

#[derive(Clone, Copy)]
pub struct Event<'a> {
    pub flow: &'a Flow,
    pub tx: &'a Transaction,
    pub number: Option<u64>,
    pub alert: Option<(&'a Rule, bool)>,
}

fn quit(flow: &Flow, data: &[u8], probe: &crate::app_proto::Probe) -> bool {
    probe.default_ports && flow.ports[1] == 21 && data.len() >= 5 && data.starts_with(b"QUIT")
}

fn banner(data: &[u8]) -> bool {
    matches!(data, [b'2', b'2', b'0', b' ' | b'-', ..]) && data[4..].contains(&b'\n')
}

pub(crate) fn detect(flow: &Flow, data: &[u8], reverse: bool, probe: &crate::app_proto::Probe) -> bool {
    if reverse {
        data.starts_with(b"220 (") || probe.accepts(flow) && banner(data)
    } else {
        (probe_request(data) && !flow.ports.contains(&110)) || quit(flow, data, probe)
    }
}

fn probe_request(bytes: &[u8]) -> bool {
    bytes.starts_with(b"USER ") ||
        bytes.get(..4).is_some_and(|p| p.eq_ignore_ascii_case(b"FEAT")) ||
        bytes.get(..5).is_some_and(|p| p.eq_ignore_ascii_case(b"PORT "))
}

pub fn command(line: &[u8]) -> Option<&'static str> {
    let first = line.split(u8::is_ascii_whitespace).next()?;
    ["PORT", "EPRT", "AUTH_TLS", "PASV", "EPSV", "RETR", "STOR", "ABOR", "ACCT",
     "ALLO", "APPE", "CDUP", "CHMOD", "CWD", "DELE", "HELP", "IDLE", "LIST", "MAIL",
     "MDTM", "MKD", "MLFL", "MLSD", "MODE", "MRCP", "MRSQ", "MSAM", "MSND", "MSOM",
     "NLST", "NOOP", "PASS", "PWD", "QUIT", "REIN", "REST", "RMD", "RNFR", "RNTO",
     "SITE", "SIZE", "SMNT", "STAT", "STOU", "STRU", "SYST", "TYPE", "UMASK", "USER"]
        .into_iter().find(|v| first.eq_ignore_ascii_case(v.as_bytes()))
}

impl Transaction {
    pub fn argument(&self) -> &[u8] {
        let Some(cmd) = self.command else { return &[] };
        let line = self.request_line.strip_suffix(&[0]).unwrap_or_default();
        line.get(cmd.len()..).unwrap_or_default().trim_ascii()
    }

    // The command_data rule buffer begins after one separator and
    // includes the trailing NUL. EVE and transfer names use argument().
    pub fn command_data(&self) -> Option<&[u8]> {
        self.request_line.get(self.command?.len() + 1..).filter(|v| !v.is_empty())
    }

    pub fn mode(&self) -> Option<&'static str> {
        match self.command {
            Some("PORT" | "EPRT") if self.port.is_some() => Some("active"),
            Some("PORT" | "EPRT" | "EPSV" | "PASV") => Some("passive"),
            _ => None,
        }
    }

    pub fn metadata(&self) -> Value {
        let mut data = json!({"reply_received": if self.finished { "yes" } else { "no" },
            "reply_truncated": self.truncated[1]});
        if let Some(cmd) = self.command {
            data["command"] = json!(cmd);
            if !self.argument().is_empty() {
                data["command_data"] = json!(String::from_utf8_lossy(self.argument()));
                data["command_truncated"] = json!(self.truncated[0]);
            }
        }
        if !self.codes.is_empty() { data["completion_code"] = json!(self.codes); }
        if !self.replies.is_empty() { data["reply"] = json!(self.replies); }
        if let Some(port) = self.port {
            data["dynamic_port"] = json!(port);
        }
        if let Some(mode) = self.mode() { data["mode"] = json!(mode); }
        data
    }

    fn request(&mut self, line: &[u8]) {
        self.command = command(line);
        if let Some(cmd) = self.command {
            self.request_line.reserve_exact(line.len() + 1);
            self.request_line.extend_from_slice(line);
            self.request_line.push(0);
            self.proposed_port = match cmd {
                "PORT" => parser::ftp_active_port(line).ok(),
                "EPRT" => parser::ftp_active_eprt(line).ok(),
                _ => None,
            }.map(|v| v.1);
        }
    }

    fn response(&mut self, line: &[u8], preliminary: bool, truncated: bool, storage: &mut Storage) {
        if !preliminary { self.finished = true; }
        if let Some((_, port)) = match self.command {
            Some("PASV") => parser::ftp_pasv_response(line).ok(),
            Some("EPSV") => parser::ftp_epsv_response(line).ok(),
            _ => None,
        } { self.port = Some(port); }
        let text = String::from_utf8_lossy(line);
        let Some((code, reply)) = response::parse_response_line(&text) else { return };
        // Only the wrapper is checked for admission. A parsed line is
        // charged after insertion and can push usage beyond the cap.
        if !storage.reserve(RESPONSE_WRAPPER) { return }
        let total = RESPONSE_LINE + code.len() + reply.len();
        storage.charge.account_allocated(total);
        self.size += RESPONSE_WRAPPER + total;
        if truncated {
            self.truncated[1] = true;
            self.events.push("response_command_too_long");
        }
        if preliminary { self.preliminary += 1; }
        if !code.is_empty() { self.codes.push(code.to_string()); }
        if !reply.is_empty() { self.replies.push(reply.to_string()); }
    }
}

impl State {
    pub(crate) fn unfinished(&self, dir: usize) -> bool {
        if self.response_eof { self.pending_inspection[dir] }
        else { self.pending.iter().any(|tx| !tx.finished) }
    }

    pub(crate) fn saw_request(&self) -> bool {
        self.initialized && self.client_identified && !self.stopped
    }

    fn retire(&mut self) {
        let tx = self.pending.pop_front().unwrap();
        if let Some(storage) = &mut self.storage { storage.charge.release(tx.size); }
    }

    fn account(&mut self, flow: &mut Flow, counts: &mut Stats, previous: u64) {
        if let Some(storage) = &mut self.storage {
            counts.ftp_memcap += std::mem::take(&mut storage.denied);
        }
        if self.stopped {
            if self.initialized { counts.ftp_errors += 1; }
            else { counts.ftp_alloc += 1; }
            if previous == 0 { flow.detection.stop_counter(crate::app_proto::App::Ftp); }
            flow.parser_failure(counts, "ftp");
        } else {
            counts.ftp_tx += flow.transactions - previous;
        }
    }

    fn feed(&mut self, dir: usize, data: &[u8], settings: Settings, next: &mut u64) -> usize {
        if self.stopped || data.is_empty() { return data.len() }
        let storage = self.storage.get_or_insert_with(|| Config::new(settings).tracker());
        if !self.initialized {
            if !storage.reserve(CONTROL) {
                self.stopped = true;
                return data.len()
            }
            self.initialized = true;
        }
        let mut offset = 0;
        let mut last_reply = None;
        while offset < data.len() && !self.stopped {
            let rest = &data[offset..];
            let lf = rest.iter().position(|b| *b == b'\n');
            if self.discard[dir] {
                // The first overlong slice was consumed as a truncated
                // line. Keep the tail pending until its actual delimiter.
                let Some(end) = lf else { break };
                self.discard[dir] = false;
                offset += end + 1;
                continue;
            }
            let n = lf.map_or(rest.len(), |v| v + 1);
            let truncated = n >= settings.line;
            if lf.is_none() && !truncated { break }
            self.discard[dir] = lf.is_none();
            let line = &rest[..n.min(settings.line)];
            let line = line.strip_suffix(b"\n").unwrap_or(line);
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            // Trim before accounting and parsing the active data port.
            // Keep the whitespace after a reply code for the 1xx check.
            let line = if dir == 0 { line.trim_ascii_end() } else { line };
            offset += n;
            // Consume the entire line (including an overlong tail)
            // before deciding whether it creates a transaction.
            if dir == 0 && command(line).is_none() {
                self.active_request = None;
                self.auth_tls = false;
                continue;
            }
            if dir == 0 { self.raw_ready = true; }
            let index = if dir == 1 {
                // Until the other direction has inspected a completed
                // transaction, subsequent reply lines still belong to it.
                self.pending.iter().position(|t| !t.finished).or(last_reply)
                    .or_else(|| self.keep_reply.then(|| self.pending.len().checked_sub(1)).flatten())
            } else { None };
            let index = index.unwrap_or(self.pending.len());
            let preliminary = dir == 1 && matches!(line,
                [b'1', b'0'..=b'9', b'0'..=b'9', b' ' | b'\t'..=b'\r', ..]);
            // Dropped lines must neither consume the transaction budget
            // nor prevent us from storing the eventual completion reply.
            if preliminary {
                if let Some(tx) = self.pending.get_mut(index).filter(|t| t.preliminary >= settings.preliminary) {
                    if !tx.events.contains(&"too_many_preliminary_responses") {
                        tx.events.push("too_many_preliminary_responses");
                    }
                    if truncated && !tx.events.contains(&"response_command_too_long") {
                        tx.events.push("response_command_too_long");
                    }
                    tx.updated = true;
                    tx.hook_pending[dir] = true;
                    last_reply = Some(index);
                    continue;
                }
            }
            // ftpbounce may also carry raw content checks on the PORT line.
            let port_payload = if dir == 0 && command(line) == Some("PORT") {
                &rest[..n.min(settings.line)]
            } else { &[] };
            // The reference tests the existing transaction span
            // before creating the new entry. Passive response rules
            // keep a completed reply in that span until inspection.
            if index == self.pending.len() && self.pending.len() > settings.max_tx &&
                    (self.wait_response_inspection ||
                     self.pending.iter().filter(|tx| !tx.finished).count() > settings.max_tx) {
                if let Some(first) = self.pending.iter_mut().find(|tx| !tx.finished) {
                    first.events.push("too_many_transactions");
                    first.updated = true;
                    first.hook_pending = [true; 2];
                    first.inspected = [false; 2];
                    first.finished = true;
                }
                self.stopped = true;
                break
            }
            if index == self.pending.len() {
                if !storage.reserve(TRANSACTION) {
                    self.stopped = true;
                    break
                }
                self.pending.push_back(Transaction { id: *next as usize, size: TRANSACTION, ..Default::default() });
                *next += 1;
            }
            let tx = &mut self.pending[index];
            tx.updated = true;
            tx.hook_pending[dir] = true;
            if dir == 0 {
                if truncated {
                    tx.truncated[0] = true;
                    tx.events.push("request_command_too_long");
                }
                // A missing copy leaves the command and its transaction
                // available. Only state and transaction failures stop parsing.
                if storage.reserve(line.len() + 1) {
                    tx.size += line.len() + 1;
                    tx.request(line);
                } else {
                    tx.command = command(line);
                    tx.failed = true;
                }
                self.auth_tls = tx.command == Some("AUTH_TLS");
                if matches!(tx.command, Some("PORT" | "EPRT")) {
                    let size = line.len() + 1;
                    if size > self.port_line_size {
                        if !storage.reserve(size - self.port_line_size) {
                            storage.charge.release(self.port_line_size);
                            self.port_line_size = 0;
                            self.active_request = Some(None);
                            return data.len()
                        }
                        self.port_line_size = size;
                    }
                    tx.port_payload = port_payload.to_vec();
                }
                self.active_request = matches!(tx.command, Some("PORT" | "EPRT")).then_some(tx.proposed_port);
                // RETR, STOR and APPE require at least one byte after the
                // command separator. A missing name leaves the port pending.
                if matches!(tx.command, Some("RETR" | "STOR" | "APPE")) && line.len() < 6 {
                    tx.events.push("file_without_name");
                } else if matches!(tx.command, Some("RETR" | "STOR" | "STOU" | "APPE" | "LIST" | "NLST" | "MLSD")) {
                    if let Some((port, active)) = self.port.take() {
                        let name = line.get(5..).unwrap_or_default();
                        tx.transfer = data::Offer::new(storage, tx.command.unwrap(), port, active, name);
                        if tx.transfer.is_none() {
                            self.stopped = true;
                            break
                        }
                    } else { tx.events.push("file_before_port"); }
                }
            } else {
                last_reply = Some(index);
                self.raw_ready |= !preliminary;
                // The port negotiation belongs to the most recent command,
                // even when this reply completes an older pipelined request.
                if let Some(port) = self.active_request {
                    let Some(port) = port else { tx.finished = true; continue };
                    tx.port = Some(port);
                }
                tx.response(line, preliminary, truncated, storage);
                if self.auth_tls && line.starts_with(b"234 ") {
                    self.starttls = true;
                    break
                }
                if let (Some(port), Some(mode)) = (tx.port, tx.mode()) { self.port = Some((port, mode == "active")); }
            }
        }
        if self.stopped { data.len() } else { offset }
    }

    fn emit(&mut self, flow: &mut Flow, side: Option<usize>, number: Option<u64>, rules: Selection<'_>,
            counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
        // FTP marks the updated direction explicitly. A greeting has
        // only a response, and a preliminary reply can be inspected
        // before the command receives its final completion code.
        // After a terminal parser error, a packet exception can
        // leave the alert for the EOF pass. A later wire ACK has
        // no new transactions to inspect. Logging still runs.
        let skip = self.stopped && number.is_some() && counts.ips &&
            counts.app_error_policy.is_some();
        let hooks = rules.ftp().any(|r| r.header.ftp && r.hook().is_some());
        if hooks && !skip {
            for dir in 0..2 {
                if side.is_some_and(|v| v != dir) { continue }
                for rule in rules.ftp().filter(|r| r.header.ftp && r.hook().is_some()) {
                    for tx in self.pending.iter_mut().rev().filter(|t| t.hook_pending[dir]) {
                        if dir == 1 && !tx.finished && rule.hook() != Some(0) { continue }
                        if !rule.matches_ftp(flow, tx, dir) { continue }
                        if rule.scoped_alert(flow, dir == 1, counts, tx.id, &tx.bits) {
                            output.ftp(Event { flow, tx, number, alert: Some((rule, dir == 1)) })?;
                        }
                    }
                }
                for tx in &mut self.pending { tx.hook_pending[dir] = false; }
            }
        }
        for dir in 0..2 {
            if skip || side.is_some_and(|v| v != dir) { continue }
            // One packet can complete several replies. Alert order is
            // by signature, then newest matching transaction first.
            flow.vars.begin_scores();
            let mut alerts = Vec::new();
            for rule in rules.ftp().filter(|r| r.hook().is_none()) {
                for tx in self.pending.iter().rev() {
                    if tx.inspected[dir] || tx.command.is_none() && (dir == 0 || !rule.tests_absence()) { continue }
                    if dir == 1 && !tx.finished && !tx.events.contains(&"too_many_preliminary_responses") &&
                            (tx.checked_preliminary || tx.preliminary == 0 && side.is_some()) { continue }
                    if !rule.matches_ftp(flow, tx, dir) ||
                            !rule.scoped_alert(flow, dir == 1, counts, tx.id, &tx.bits) { continue }
                    alerts.push((rule, tx));
                }
            }
            for (rule, tx) in alerts {
                output.ftp(Event { flow, tx, number, alert: Some((rule, dir == 1)) })?;
            }
            for tx in &mut self.pending {
                if dir == 1 && !tx.finished && !tx.events.contains(&"too_many_preliminary_responses") && side.is_some() {
                    tx.checked_preliminary |= tx.preliminary > 0;
                } else {
                    tx.inspected[dir] = true;
                }
            }
        }
        for tx in &mut self.pending {
            for name in &tx.events[tx.reported..] {
                output.anomaly(flow, number, side == Some(1), "ftp", name, tx.id)?;
            }
            tx.reported = tx.events.len();
            if !tx.logged && (tx.finished || side.is_none() || self.response_eof || self.stopped) {
                tx.logged = true;
                if tx.bits.log_enabled() && flow.log_tx(crate::app_proto::App::Ftp, tx.id as u64) {
                    output.ftp(Event { flow, tx, number, alert: None })?;
                }
            }
        }
        // During a protocol change the request flush logs the exchange
        // before the response flush runs its firewall and detection hooks.
        // Keep the transaction until both directions have inspected it.
        while self.pending.front().is_some_and(|t| t.logged &&
                (t.inspected == [true, true] || !self.starttls && t.inspected[0] && t.command.is_some() &&
                    !self.wait_response_inspection && !self.hold_reply && !self.keep_reply) &&
                (!hooks || t.hook_pending == [false; 2])) {
            // Packet and raw stream alerts can still name the last
            // transaction on the packet which delivered its reply.
            if self.hold_reply && number.is_some() && self.pending.len() == 1 { break }
            if self.guess_tx && number.is_some() && self.pending.len() == 1 {
                self.release_after_packet = true;
                break;
            }
            self.retire();
        }
        Ok(())
    }

    pub(crate) fn finish_packet(&mut self) {
        if std::mem::take(&mut self.release_after_packet) {
            self.retire();
        }
    }
}

pub fn packet(flow: &mut Flow, input: crate::driver::MessagePacket, replay: &Replay,
              rules: Selection<'_>, counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
    let crate::driver::MessagePacket { packet, reverse, .. } = input;
    let dir = usize::from(reverse);
    if replay.detect_only.identify(flow, crate::app_proto::App::Ftp, counts) {
        flow.finish_probe();
        return Ok(())
    }
    let state = flow.ftp.get_or_insert_with(|| {
        flow.detection.defer_counter(crate::app_proto::App::Ftp);
        Box::new(State { storage: Some(replay.ftp.tracker()), ..Default::default() })
    });
    let previous = flow.transactions;
    let mut state = std::mem::take(state.as_mut());
    state.guess_tx = replay.guess_tx;
    state.wait_response_inspection = !replay.inline && rules.tcp_group(flow.ports[1], true);
    if state.settings.is_none() {
        if let Some((fw, _, _)) = input.firewall {
            // A standalone greeting needs only response inspection.
            // A reply to a command stays available for continuation
            // lines until both detection groups can retire it.
            let groups = fw.ftp_groups(flow);
            state.hold_reply = groups != [true; 2];
            state.hold_banner = !groups[1];
        }
    }
    // A standalone response (including the greeting) skips request
    // inspection. Its packet alerts have now consumed the transaction.
    while !state.hold_banner && state.pending.front().is_some_and(|tx| tx.logged &&
            tx.command.is_none() && (tx.inspected[1] ||
                (!replay.inline && dir == 0 && !state.wait_response_inspection && !state.keep_reply))) {
        state.retire();
    }
    // A request lost to reassembly pressure cannot retire the last
    // server-only transaction. A second reply on the next ACK can
    // still belong to the same exchange.
    state.keep_reply = state.hold_reply || (!replay.inline && flow.progress[0].has_discarded_data()) ||
        flow.action == Some(crate::rules::Action::Pass) ||
        rules.rules.iter().any(|r| r.ftp_response(flow));
    if state.settings.is_none() && dir == 0 {
        // An inconclusive greeting on a non-standard port can precede
        // the first command recognized by the pattern matcher.
        if let Some(stream) = flow.streams[1].as_mut().filter(|s| banner(s.pending())) {
            stream.observe("ftp", replay, rules.rules);
            state.deferred_banner = true;
        }
    }
    state.settings = Some(replay.ftp.settings);
    let active = !state.stopped;
    let stream = flow.streams[dir].get_or_insert_with(|| Box::new(replay.budget.stream()));
    stream.observe("ftp", replay, rules.rules);
    stream.accept(packet);
    let side = if replay.inline { dir } else { 1 - dir };
    let ack = (!replay.inline).then(|| u32::from_be_bytes(packet.header[8..12].try_into().unwrap()));
    if side == 0 && !state.client_identified {
        if let Some(stream) = &flow.streams[0] {
            // A server banner can select FTP before the client probe
            // finishes. Only recognized prefixes or exhaustion of the
            // pattern depth release the request on a wire packet.
            let bytes = &stream.pending()[..stream.available(ack)];
            let known = probe_request(bytes) || quit(flow, bytes, &replay.probes.ftp);
            state.pending_probe = !known && !bytes.is_empty() && bytes.len() < 17;
            state.client_identified = known || bytes.len() >= 17;
            if state.client_identified && !known && !flow.detection.failed_request() {
                flow.detection.fail_request();
                output.packet_anomaly(flow, counts.packets, reverse, "ftp", "APPLAYER_DETECT_PROTOCOL_ONLY_ONE_DIRECTION")?;
            }
        }
    }
    if state.deferred_banner && state.client_identified {
        state.deferred_banner = false;
        state.server_identified = true;
        let edge = (!replay.inline).then(|| flow.progress[0].last_ack()).flatten();
        if let Some(stream) = &mut flow.streams[1] {
            stream.feed(edge, |bytes| state.feed(1, bytes, replay.ftp.settings, &mut flow.transactions));
        }
    }
    if side == 1 && !state.server_identified && !state.deferred_banner {
        if let Some(stream) = &flow.streams[1] {
            let bytes = &stream.pending()[..stream.available(ack)];
            let known = banner(bytes) || bytes.starts_with(b"220 (");
            state.server_identified = known || bytes.len() >= replay.probes.response_depth();
            state.pending_response = !bytes.is_empty() && !state.server_identified;
            if state.server_identified && !known && flow.detection.fail_response() {
                output.packet_anomaly(flow, counts.packets, reverse, "ftp", "APPLAYER_DETECT_PROTOCOL_ONLY_ONE_DIRECTION")?;
            }
        }
    }
    let pending = if side == 0 { state.pending_probe } else { state.pending_response || state.deferred_banner };
    if let Some(stream) = flow.streams[side].as_mut().filter(|_| !pending) {
        stream.feed(ack, |bytes| state.feed(side, bytes, replay.ftp.settings, &mut flow.transactions));
        // Unknown commands and preliminary responses keep the raw
        // window open for the next complete exchange.
        if std::mem::take(&mut state.raw_ready) {
            flow.trigger_raw(side);
        }
    }
    for tx in &mut state.pending {
        if let Some(offer) = tx.transfer.take() { replay.expectations.insert(flow, offer); }
    }
    if active { state.account(flow, counts, previous); }
    if !replay.inline && !reverse && crate::frames::closes(flow, packet) &&
            flow.streams[1].as_ref().is_some_and(|s| s.consumed > 0) {
        // The final ACK logs unanswered commands. Inspection of
        // reply_received:no still belongs to the response delivery.
        state.response_eof = true;
        if state.pending.iter().any(|tx| !tx.finished) {
            state.pending_inspection = rules.pending_tcp(flow.ports[1], [true, false], [true, false]);
        }
    }
    if state.starttls {
        // Each synthetic packet runs the packet filter before
        // inspecting its direction. The first one logs the exchange.
        for direction in 0..2 {
            if let Some((fw, _, _)) = input.firewall {
                **flow.ftp.as_mut().unwrap() = state;
                fw.change_filter(flow, input, direction != dir, counts, output, |flow, end, side, counts, output| {
                    if direction != dir { return Ok(false) }
                    fw.application(flow, end, side, counts, output)
                })?;
                state = std::mem::take(flow.ftp.as_mut().unwrap().as_mut());
            }
            flow.with_protocol_flush(|flow| -> io::Result<()> {
                crate::frames::finish_upgrade(flow, direction, rules.rules, counts, output)?;
                state.emit(flow, Some(direction), None, rules, counts, output)?;
                output.complete_packet()
            })?;
        }
        flow.ftp = None;
        flow.transactions = 0;
        flow.detection.starttls(crate::app_proto::App::Ftp, counts);
    } else {
        // A pure inline ACK carries no parser update. Do not retire
        // a delayed banner before the first response inspection.
        if !replay.firewall && !(replay.inline && reverse && packet.payload.is_empty() && packet.header[13] & 5 == 0 &&
                state.pending.front().is_some_and(|t| t.command.is_none() && t.logged && !t.inspected[1])) {
            state.emit(flow, Some(dir), Some(counts.packets), rules, counts, output)?;
        }
        **flow.ftp.as_mut().unwrap() = state;
    }
    Ok(())
}

pub fn after_firewall(flow: &mut Flow, reverse: bool, rules: Selection<'_>, counts: &mut Stats,
                      output: &mut impl Sink) -> io::Result<()> {
    let Some(mut state) = flow.ftp.take() else { return Ok(()) };
    state.emit(flow, Some(usize::from(reverse)), Some(counts.packets), rules, counts, output)?;
    for tx in &mut state.pending { tx.updated = false; }
    flow.ftp = Some(state);
    Ok(())
}

pub(crate) fn drain(flow: &mut Flow, inline: bool, rules: Selection<'_>, counts: &mut Stats,
                    output: &mut impl Sink) -> io::Result<()> {
    if flow.firewall.blocked { return Ok(()) }
    let Some(mut state) = flow.ftp.take() else { return Ok(()) };
    if let Some(settings) = state.settings {
        let previous = flow.transactions;
        let active = !state.stopped;
        for dir in 0..2 {
            if dir == 1 && inline && state.pending_response {
                // The inline detector has already seen the prefix. EOF
                // cannot deliver it a second time as cleartext.
                if let Some(stream) = &mut flow.streams[1] { stream.take_frame(); }
                continue
            }
            if dir == 1 && !inline && flow.streams[1].as_ref().is_some_and(|s| !s.pending().is_empty()) {
                state.timeout_reply = true;
                // On passive streams the client timeout packet precedes
                // delivery of any unacknowledged reply. Request rules
                // must see the transaction without that reply.
                crate::frames::emit_stream(flow, 0, crate::frames::End::Timeout, rules.rules, counts, output)?;
                state.emit(flow, Some(0), None, rules, counts, output)?;
                output.complete_packet()?;
            }
            if let Some(stream) = &mut flow.streams[dir] {
                stream.feed(None, |bytes| state.feed(dir, bytes, settings, &mut flow.transactions));
            }
        }
        if active { state.account(flow, counts, previous); }
    }
    flow.ftp = Some(state);
    Ok(())
}

pub fn finish(flow: &mut Flow, inline: bool, rules: Selection<'_>, counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
    if flow.firewall.blocked { return Ok(()) }
    if let Some(mut state) = flow.ftp.take() {
        if inline && flow.flags[1] & 5 != 0 {
            for tx in &mut state.pending { tx.hook_pending[1] |= !tx.finished; }
        }
        if state.pending_probe {
            // The timeout worker chose directions before the client
            // probe produced a transaction. A response rule can run
            // only if the peer already had stream or frame work.
            let peer = state.timeout_reply || crate::flow::needs_timeout(flow, 1, false);
            state.response_eof |= !peer;
            crate::frames::emit_stream(flow, 0, crate::frames::End::Timeout, rules.rules, counts, output)?;
            state.emit(flow, Some(0), None, rules, counts, output)?;
            output.complete_packet()?;
            if !peer {
                flow.ftp = Some(state);
                return Ok(())
            }
        }
        if state.starttls {
            // A reply first delivered at EOF triggers detect/log on
            // the timeout clock. No wire packet can start the TLS probe.
            flow.protocol_switching = true;
            let packet = (flow.packet_time, flow.packet_carry);
            flow.packet_time = flow.timeout_time;
            flow.packet_carry = flow.timeout_carry;
            crate::frames::emit_stream(flow, 1, crate::frames::End::Timeout, rules.rules, counts, output)?;
            state.emit(flow, Some(1), None, rules, counts, output)?;
            output.complete_packet()?;
            crate::driver::detect_flush(flow, true, flow.timeout_time, counts, output)?;
            (flow.packet_time, flow.packet_carry) = packet;
            flow.protocol_switching = false;
        } else {
            let unanswered = state.pending.iter().any(|tx| !tx.finished);
            if unanswered && !state.pending_probe && !state.timeout_reply {
                // An open connection can still have both frames.
                // The request timeout precedes the reply timeout that
                // logs the unfinished transaction.
                crate::frames::emit_stream(flow, 0, crate::frames::End::Timeout, rules.rules, counts, output)?;
                output.complete_packet()?;
            }
            if state.timeout_reply || state.pending_probe || unanswered {
                crate::frames::emit_stream(flow, 1, crate::frames::End::Timeout, rules.rules, counts, output)?;
            }
            state.emit(flow, None, None, rules, counts, output)?;
        }
        flow.ftp = Some(state);
    }
    Ok(())
}

#[cfg(test)]
mod legacy;

#[test]
fn transaction_limit_counts_replies_awaiting_inspection() {
    for wait_response_inspection in [false, true] {
        let config = BTreeMap::from([("app-layer.protocols.ftp.max-tx".into(), "1".into())]);
        let settings = Settings::load(&config).unwrap();
        let mut state = State { wait_response_inspection, ..State::default() };
        let mut next = 0;
        state.feed(0, b"NOOP\r\n", settings, &mut next);
        state.feed(1, b"200 OK\r\n", settings, &mut next);
        state.feed(0, b"PWD\r\nPWD\r\n", settings, &mut next);
        assert_eq!(state.stopped, wait_response_inspection);
        assert_eq!(next, if wait_response_inspection { 2 } else { 3 });
        assert_eq!(state.pending[1].events.contains(&"too_many_transactions"), wait_response_inspection);
        assert!(state.pending[0].events.is_empty());
    }
}

#[test]
fn zero_transaction_limit_admits_the_first_command() {
    let config = BTreeMap::from([("app-layer.protocols.ftp.max-tx".into(), "0".into())]);
    let settings = Settings::load(&config).unwrap();
    assert_eq!(settings.max_tx, 0);
    let mut state = State::default();
    let mut next = 0;
    state.feed(0, b"NOOP\r\nPWD\r\n", settings, &mut next);
    assert_eq!(next, 1);
    assert!(state.stopped && state.pending[0].finished);
}

#[test]
fn paired_reply_stays_with_its_command_and_uses_request_endpoints() {
    let settings = Settings::load(&BTreeMap::new()).unwrap();
    let mut state = State::default();
    let mut next = 0;
    let flow = crate::legacy::tcp_flow(21);
    let parse = |port, command| Rule::parse(&format!(
        r#"alert ftp any 4000 => any {port} (ftp.command; content:"{command}"; ftp.reply; content:"Ready"; sid:1;)"#)).unwrap();
    let rule = parse(21, "NOOP");
    state.feed(0, b"HELP sample\r\nNOOP\r\n", settings, &mut next);
    state.feed(1, b"214 Details\r\n150 Opening\r\n", settings, &mut next);
    assert!(!rule.matches_ftp(&flow, &state.pending[1], 1));
    state.feed(1, b"200 Ready\r\n", settings, &mut next);
    assert!(rule.matches_ftp(&flow, &state.pending[1], 1));
    assert!(!rule.matches_ftp(&flow, &state.pending[1], 0));
    assert!(!rule.matches_ftp(&flow, &state.pending[0], 1));
    assert!(!parse(21, "HELP").matches_ftp(&flow, &state.pending[1], 1));
    assert!(!parse(2121, "NOOP").matches_ftp(&flow, &state.pending[1], 1));
}

#[test]
fn required_file_name_precedes_port_consumption() {
    let settings = Settings::load(&BTreeMap::new()).unwrap();
    let mut state = State { port: Some((2121, true)), ..Default::default() };
    let mut next = 0;
    let commands = b"RETR\r\nSTOR \r\nAPPE\r\nRETR item.txt\r\nSTOU\r\nLIST\r\n";
    assert_eq!(state.feed(0, commands, settings, &mut next), commands.len());
    for tx in state.pending.iter().take(3) { assert_eq!(tx.events, ["file_without_name"]); }
    assert_eq!(state.pending[3].transfer.as_ref().map(|t| (t.port, t.active)), Some((2121, true)));
    for tx in state.pending.iter().skip(4) { assert_eq!(tx.events, ["file_before_port"]); }
}

#[test]
fn invalid_active_port_skips_reply_metadata_but_consumes_the_line() {
    let settings = Settings { line: 16, ..Settings::load(&BTreeMap::new()).unwrap() };
    let mut state = State::default();
    let mut next = 0;
    state.feed(0, b"PORT bad\r\n", settings, &mut next);
    let line = b"500 Invalid port argument\r\n";
    assert_eq!(state.feed(1, line, settings, &mut next), line.len());
    assert!(state.pending[0].finished);
    assert!(!state.pending[0].truncated[1]);
    assert!(state.pending[0].events.is_empty());
    state.feed(0, b"NOOP\r\n", settings, &mut next);
    state.feed(1, b"200 OK\r\n", settings, &mut next);
    assert!(state.pending[1].finished);
}

#[test]
fn blank_replies_complete_a_transaction_without_storing_a_line() {
    let settings = Settings { line: 8, ..Settings::load(&BTreeMap::new()).unwrap() };
    let mut state = State::default();
    let mut next = 0;
    state.feed(0, b"PWD\r\n", settings, &mut next);
    state.feed(1, b"        tail\r\n", settings, &mut next);
    assert!(state.pending[0].finished);
    assert!(state.pending[0].events.is_empty());
    assert!(!state.pending[0].truncated[1]);
    state.feed(1, b"\r\n", settings, &mut next);
    assert_eq!(next, 2);
    assert!(state.pending[1].finished);
    assert!(state.pending[1].codes.is_empty());
    assert!(state.pending[1].replies.is_empty());
}
