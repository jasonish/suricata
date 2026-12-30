//! Line-oriented SMTP transactions, envelope and MIME header inspection.
use crate::driver::{Replay, Sink, Stats};
use crate::flow::Flow;
use crate::rules::{Rule, Selection};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use md5::{Digest, Md5};

#[path = "../rust/src/mime/limits.rs"]
mod limits;
use limits::*;

#[derive(Clone, Default)]
pub(crate) struct Settings {
    raw: bool,
    skip_mime: bool,
    skip_base64: bool,
    skip_quoted: bool,
    max_tx: Option<u64>,
    max_rcpt: Option<u16>,
    max_rcpt_size: Option<u32>,
    header_depth: usize,
    inspect_min: usize,
    inspect_window: usize,
    inspect_file_data: bool,
    inspect_file_stream: bool,
    file_magic: Option<std::sync::Arc<str>>,
    frames: bool,
    log_frames: bool,
    response_depth: usize,
    commands: bool,
    data: bool,
    stream: bool,
    inline: bool,
    schemes: Vec<Vec<u8>>,
    keep_scheme: bool,
    body_md5: bool,
    mime_list: bool,
    request_group: bool,
    tx_logging: bool,
}

const SCHEMES: &str = "app-layer.protocols.smtp.mime.extract-urls-schemes";
const TRACKER: &str = "app-layer.protocols.smtp.inspected-tracker.";

pub(crate) fn tracker_name(path: &str) -> Option<&'static str> {
    let name = path.strip_prefix(TRACKER)?;
    ["content-limit", "content-inspect-min-size", "content-inspect-window"]
        .into_iter().find(|s| name.eq_ignore_ascii_case(s))
}

// Retain the order of invalid entries before flattening into the
// worker map. Diagnostics must wait for logging and protocol selection.
pub(crate) fn tracker_errors(values: &indexmap::IndexMap<String, Option<String>>)
        -> Vec<(&'static str, String)> {
    values.iter().filter_map(|(path, value)| {
        let key = tracker_name(path)?;
        let value = value.as_ref()?;
        crate::config::size::size_u32(value).is_err().then(|| (key, value.clone()))
    }).collect()
}

impl Settings {
    fn tracks_frames(&self) -> bool {
        self.frames || self.data || self.commands || self.stream
    }
    // Diagnose invalid limits once during startup, before creating
    // policies for the individual replay and live capture workers.
    pub fn diagnostics(config: &BTreeMap<String, String>, tracker: &[(&str, String)]) -> anyhow::Result<()> {
        let fatal = |message: String| -> anyhow::Result<()> {
            crate::config::diagnostic(config, &format!("Error: app-layer-smtp: {message}"))?;
            Err(crate::Reported(message).into())
        };
        let depth = crate::config::child_integer(config, "app-layer.protocols.smtp.",
            Some("mime"), None, "header-value-depth")?;
        if depth.is_some_and(|n| u32::try_from(n).is_err()) {
            return fatal("Invalid value for header-value-depth".into())
        }
        for (key, value) in config {
            if key.strip_prefix(SCHEMES).is_some_and(|tail| tail.starts_with('.')) &&
                    value.len() > u8::MAX as usize - b"://".len() {
                return fatal(format!("extract-urls-schemes entry '{value}' is too long"))
            }
        }
        if let Some(value) = config.get("app-layer.protocols.smtp.mime.body-md5") {
            if value != "auto" && crate::config::boolean(value).is_none() {
                crate::config::diagnostic(config, &format!("Warning: app-layer-smtp: Unknown value for body-md5: {value}"))?;
            }
        }
        for (key, value) in tracker {
            crate::config::size::diagnose(config, value)?;
            crate::config::diagnostic(config, &format!("Warning: app-layer-smtp: parsing {key} {value} failed"))?;
        }
        if crate::config::flag(config, "app-layer.protocols.smtp.raw-extraction", false) &&
                crate::config::flag(config, "app-layer.protocols.smtp.mime.decode-mime", true) {
            crate::config::diagnostic(config, "Error: app-layer-smtp: \"decode-mime\" and \"raw-extraction\" options can't be enabled at the same time, disabling raw extraction")?;
        }
        if !config.keys().any(|k| k.starts_with("app-layer.protocols.smtp.max-")) { return Ok(()) }
        let settings = Self::load(config);
        for (key, valid) in [("max-tx", config.get("app-layer.protocols.smtp.max-tx")
                    .is_none_or(|v| crate::config::size::size_u64(v).is_ok())),
                ("max-rcpt-size", settings.max_rcpt_size.is_some()),
                ("max-rcpt", settings.max_rcpt.is_some())] {
            if !valid {
                if let Some(value) = config.get(&format!("app-layer.protocols.smtp.{key}")) {
                    if key != "max-rcpt" { crate::config::size::diagnose(config, value)?; }
                    crate::config::diagnostic(config, &format!("Warning: app-layer-smtp: {key} value cannot be deduced: {value}, keeping default"))?;
                }
            }
        }
        Ok(())
    }

    pub fn load(config: &BTreeMap<String, String>) -> Self {
        let get = |k| config.get(&format!("app-layer.protocols.smtp.mime.{k}")).map(String::as_str);
        // The MIME section installs the default scheme only when
        // the list is absent. An explicit empty list selects none.
        let mut schemes = Vec::new();
        if crate::config::flag(config, "app-layer.protocols.smtp.mime.extract-urls", true) {
            let mut entries: Vec<_> = config.iter().filter_map(|(key, value)| {
                let index = key.strip_prefix(SCHEMES)?.strip_prefix('.')?;
                Some((index.parse::<usize>().unwrap_or(usize::MAX), value))
            }).collect();
            // Numeric list positions sort differently than flattened
            // keys once a list reaches its eleventh item.
            entries.sort_by_key(|(index, _)| *index);
            if entries.is_empty() && !config.contains_key(SCHEMES) &&
                    (config.contains_key("app-layer.protocols.smtp.mime") ||
                        config.keys().any(|k| k.starts_with("app-layer.protocols.smtp.mime."))) {
                schemes.push(b"http://".to_vec());
            }
            for (_, value) in entries {
                let mut scheme = value.as_bytes().to_vec();
                if !scheme.ends_with(b"/") { scheme.extend_from_slice(b"://"); }
                schemes.push(scheme);
            }
        }
        let frames = config.iter().any(|(k, v)| (k.ends_with(".frame.enabled") &&
            matches!(v.as_str(), "yes" | "true")) ||
            (v == "frame" && !config.contains_key(&format!("{k}.frame.enabled"))));
        let tracker = |name, default| config.get(&format!("{TRACKER}{name}"))
            .and_then(|s| crate::config::size::size_u32(s).ok()).map(|n| n as usize).unwrap_or(default);
        let limit = tracker("content-limit", 100000);
        let minimum = tracker("content-inspect-min-size", 32768);
        let inspect_min = if limit == 0 { minimum } else { minimum.min(limit) };
        let inspect_window = tracker("content-inspect-window", 4096);
        let header_depth = get("header-value-depth").and_then(crate::config::integer)
            .and_then(|n| u32::try_from(n).ok()).unwrap_or(2000) as usize;
        let max_tx = config.get("app-layer.protocols.smtp.max-tx")
            .map(|v| crate::config::size::size_u64(v).unwrap_or(0));
        let max_rcpt = config.get("app-layer.protocols.smtp.max-rcpt").and_then(|v| v.trim_ascii_start().parse().ok());
        let max_rcpt_size = config.get("app-layer.protocols.smtp.max-rcpt-size")
            .and_then(|v| crate::config::size::size_u32(v).ok());
        let skip_mime = !crate::config::flag(config, "app-layer.protocols.smtp.mime.decode-mime", true);
        let skip_base64 = !crate::config::flag(config, "app-layer.protocols.smtp.mime.decode-base64", true);
        let skip_quoted = !crate::config::flag(config, "app-layer.protocols.smtp.mime.decode-quoted-printable", true);
        let raw = skip_mime && crate::config::flag(config, "app-layer.protocols.smtp.raw-extraction", false);
        // When midstream pickup is enabled, detection must exhaust
        // the client patterns as well before accepting a non-banner reply.
        let response_depth = if matches!(config.get("stream.midstream").map(String::as_str),
            Some("yes" | "true")) { 17 } else { 10 };
        Self { raw, skip_mime, skip_base64, skip_quoted, response_depth, max_tx, max_rcpt, max_rcpt_size, header_depth, inspect_min, inspect_window, inspect_file_data: false, inspect_file_stream: false, frames, log_frames: frames, commands: frames, data: frames, stream: frames, inline: false, schemes, keep_scheme: get("log-url-scheme").and_then(crate::config::boolean) == Some(true),
            file_magic: crate::config::outputs::FileOptions::from_config(config).magic.map(Into::into),
            mime_list: config.iter().any(|(k, v)| k.starts_with("outputs.") && v == "lua"),
            request_group: false, tx_logging: false,
            body_md5: get("body-md5").and_then(crate::config::boolean) == Some(true) }
    }
}

use crate::mime as tokens;

// The client greeting identifies SMTP independently of the server
// port. A numeric server banner alone is ambiguous with FTP.
pub fn greeting(data: &[u8]) -> bool {
    let prefix = &data[..data.len().min(4)];
    !prefix.is_empty() && [b"EHLO", b"HELO"].iter().any(|word| prefix.eq_ignore_ascii_case(&word[..prefix.len()]))
}

pub(crate) fn request_pattern(data: &[u8], allow_quit: bool) -> bool {
    data.len() >= 4 && (greeting(data) || allow_quit && data[..4].eq_ignore_ascii_case(b"QUIT"))
}

fn banner(data: &[u8]) -> bool {
    matches!(data, [b'2', b'2', b'0', b' ' | b'-', ..]) &&
        crate::util::parse_domain(&data[4..]).is_ok()
}

pub fn probe(data: &[u8]) -> bool {
    [b"220".as_slice(), b"EHLO ", b"HELO ", b"EHLO\n", b"HELO\n", b"EHLO\r\n", b"HELO\r\n", b"QUIT", b"RSET", b"MAIL FROM:", b"STARTTLS"]
        .iter().any(|p| data.get(..p.len()).is_some_and(|v| v.eq_ignore_ascii_case(p)))
}

mod frames;
#[cfg(test)]
mod legacy;
pub(crate) use frames::Frame;

#[derive(Clone, Copy, PartialEq)]
enum Command { Other, Data, Body, Chunk, Last, Reset, Quit, StartTls }

#[derive(Default)]
pub(crate) struct State {
    // Each queued command retains its transaction ID through pipelining.
    replies: VecDeque<(usize, Command)>,
    previous: VecDeque<State>,
    frames: frames::Tracker,
    anomalies: Vec<&'static str>,
    eof_replies: Option<usize>,
    exhausted_at_eof: bool,
    drained: bool,
    pipelining: bool,
    message_data: bool,
    in_data: bool,
    raw_message: Vec<u8>,
    decoded_line: Vec<u8>,
    raw_truncated: bool,
    partial: Vec<u8>,
    // Body fragments already delivered to MIME are no longer in TCP.
    partial_owned: bool,
    remaining: usize,
    last_chunk: bool,
    settings: Settings,
    digest: Md5,
    pub progress: [usize; 2],
    pub policy_update: bool,
    policy_complete: bool,
    hooks: bool,
    hook_pending: [bool; 2],
    pub id: usize,
    pub started: bool,
    helo: Option<String>,
    discard_command: [bool; 2],
    pub bits: BTreeSet<String>,
    pub accepted: BTreeSet<(u32, u32)>,
    sender: Option<String>,
    recipients: Vec<String>,
    recipient_bytes: usize,
    recipient_limit_reached: bool,
    headers: BTreeMap<String, Vec<Vec<u8>>>,
    pub mime_fields: Vec<(Vec<u8>, Vec<u8>)>,
    mime_size: usize,
    last: Option<String>,
    header_length: usize,
    section_headers: usize,
    retained_headers: u32,
    dropped_header: bool,
    boundaries: Vec<Vec<u8>>,
    entity: crate::mail_part::Part,
    files_logged: usize,
    // Raw inspection depth is relative to the current envelope.
    request_start: usize,
    file_end: Option<usize>,
    pub open_selection: crate::mail_part::Selection,
    store_tx: bool,
    store_flow: bool,
    pub first_file: usize,
    pub file_hashes: crate::rules::FileHashes,
    pub files: Vec<crate::mail_part::File>,
    file_bytes: usize,
    file_metadata: usize,
    pub events: BTreeSet<&'static str>,
    part: bool,
    in_headers: bool,
    attachments: Vec<String>,
    pending_name: Option<String>,
    stopped: bool,
    at_depth: bool,
    response_inspected: bool,
    starttls: bool,
    greeted: bool,
    wait_client: bool,
    request_complete: bool,
    final_inspection: crate::rules::FinalInspection,
    request_probe: Option<bool>,
    client_first: bool,
    replayed_request: bool,
    truncated_banner: bool,
    // A greeting has no matching command. Only trigger raw stream
    // inspection of replies after completing the first command.
    replied: bool,
    request_inspection: [bool; 2],
    logged: bool,
    log_disabled: bool,
    pending_log: Option<(usize, u64)>,
    closed: bool,
    alerted: BTreeSet<(u32, u32, usize)>,
    pub(crate) payload_hits: BTreeSet<usize>,
}

#[derive(Clone, Copy)]
pub(crate) struct Event<'a> {
    pub flow: &'a Flow,
    pub state: &'a State,
    pub number: Option<u64>,
    pub frame: Option<&'a Frame>,
    pub file: Option<usize>,
    pub alert: Option<(&'a Rule, bool)>,
}

fn mailbox(value: &str) -> &str {
    let value = value.trim();
    if value.starts_with('<') {
        if let Some(end) = value.rfind('>') { return &value[..=end] }
    }
    value.split_whitespace().next().unwrap_or_default()
}

impl State {
    pub fn field(&self, key: &str) -> Option<&[u8]> {
        self.values(key).next()
    }

    pub fn values<'a>(&'a self, key: &str) -> impl Iterator<Item = &'a [u8]> {
        let names = key == "file.name" || key == "file.ext";
        let extension = key == "file.ext";
        let select_name = move |name: &'a str| {
            if extension { name.rsplit_once('.').map(|(_, ext)| ext.as_bytes()) }
            else { Some(name.as_bytes()) }
        };
        let files = key == "file.data";
        let helo = key == "smtp.helo";
        let sender = key == "smtp.mail_from";
        let recipients = key == "smtp.rcpt_to";
        // MIME fields become visible together when the top-level header
        // block ends. Individual fields can have folded continuations.
        let published = !self.in_headers || self.part;
        self.headers.get(key).filter(|_| published && !helo && !sender && !recipients)
            .into_iter().flatten().map(Vec::as_slice)
            .chain(self.helo.iter().filter(move |_| helo).map(String::as_bytes))
            .chain(self.sender.iter().filter(move |_| sender).map(String::as_bytes))
            .chain(self.recipients.iter().filter(move |_| recipients).map(String::as_bytes))
            .chain(self.files.iter().filter(move |_| files).map(|f| f.data.as_slice()))
            .chain(self.files.iter().filter(move |_| names).filter_map(move |f| select_name(&f.name)))
            .chain(self.entity.filename.as_deref().into_iter().filter(move |_| names).filter_map(select_name))
    }

    pub fn custom(&self, event: &mut Value, keys: &[String]) {
        for key in keys {
            if key == "subject_md5" {
                if let Some(v) = self.field("subject") {
                    event["email"][key] = json!(hex::encode(Md5::digest(v)));
                }
            } else if key == "received" && self.field(key).is_some() {
                event["email"][key] = json!(self.values(key).map(String::from_utf8_lossy).collect::<Vec<_>>());
            } else if let Some(v) = self.field(key) {
                event["email"][key.replace('-', "_")] = json!(String::from_utf8_lossy(v));
            }
        }
    }

    pub fn file_pending(&self, index: usize, force: bool) -> bool {
        index >= self.files_logged && (force || self.files[index].selection.store)
    }

    pub fn has_file(&self) -> bool {
        !self.files.is_empty() || self.entity.filename.is_some()
    }

    fn select_files(&mut self, rule: &Rule, enabled: bool) -> bool {
        let store = rule.store_scope.is_none();
        let mut hit = false;
        for part in &mut self.files[self.files_logged..] {
            if rule.stores_mail_part(&part.name, None, Some(part), part.magic.get().map(String::as_str)) {
                if enabled { part.selection.record(rule.sid, store); }
                hit = true;
            }
        }
        if self.entity.filename.as_deref().is_some_and(|name|
                rule.stores_mail_part(name, self.file_window(), None, self.open_magic())) {
            if enabled { self.open_selection.record(rule.sid, store); }
            hit = true;
        }
        if enabled && hit {
            if let Some(scope) = rule.store_scope.filter(|s| s.directions[0]) {
                self.store_tx = true;
                self.store_flow |= scope.flow;
            }
        }
        hit
    }

    pub(crate) fn stream_window(&self) -> (usize, usize) {
        let depth = if self.settings.inspect_file_stream { self.raw_depth(0) } else { 0 };
        (self.frames.offset[0], depth)
    }

    pub fn file_window(&self) -> Option<(usize, &[u8])> { self.entity.uninspected() }

    pub fn frame_transaction(&self, id: usize, frame: &Frame) -> Option<&State> {
        std::iter::once(self).chain(&self.previous)
            .find(|tx| tx.id == id && (!tx.logged || frame.reverse ||
                frame.kind == "data" && (id != self.id || tx.closed && tx.unfinished())))
    }

    pub fn frame_limit(&self, flow: &Flow, frame: &Frame) -> Option<usize> {
        let dir = usize::from(frame.reverse);
        if self.settings.inline { return Some(self.frames.acknowledged[dir].saturating_sub(frame.offset)) }
        frame.acknowledged(flow)
    }

    // A split MIME delimiter is still a candidate boundary. The file
    // tracker sees the bytes only once the parser rules that out.
    fn partial_boundary(&self) -> bool {
        self.partial.starts_with(b"-") && self.boundaries.iter().any(|b|
                b.starts_with(&self.partial) || self.partial.strip_prefix(b.as_slice())
                    .is_some_and(|suffix| b"--\r".starts_with(suffix) || suffix == b"\r"))
    }

    fn partial_data(&self) -> &[u8] {
        if self.partial_boundary() { &[] } else { &self.partial }
    }

    pub(crate) fn open_magic(&self) -> Option<&str> { self.entity.magic.get().map(String::as_str) }

    pub(crate) fn inspect_magic(&self, db: &str, matches: impl Fn(&str) -> bool) -> bool {
        if self.files.iter().skip(self.first_file).any(|file| file.identify(db).is_some_and(&matches)) {
            return true
        }
        if !self.in_data || self.entity.filename.is_none() { return false }
        self.entity.identify(db, self.partial_data());
        self.open_magic().is_some_and(matches)
    }

    pub fn open_file(&self) -> Option<(&str, usize)> {
        let partial = self.partial_data();
        Some((self.entity.filename.as_deref()?, self.entity.size(partial)))
    }

    pub fn metadata(&self, event: &mut Value) {
        let mut envelope = json!({});
        if let Some(v) = &self.helo { envelope["helo"] = json!(v); }
        if let Some(v) = &self.sender { envelope["mail_from"] = json!(v); }
        if !self.recipients.is_empty() { envelope["rcpt_to"] = json!(self.recipients); }
        event["smtp"] = envelope;
        if !self.message_data || self.settings.skip_mime { return }
        let mut email = json!({"status":"PARSE_DONE"});
        if let Some(v) = self.field("from") { email["from"] = json!(String::from_utf8_lossy(v)); }
        for name in ["to", "cc"] {
            if let Some(v) = self.field(name).filter(|v| !v.is_empty()) {
                let mut quoted = false;
                email[name] = json!(String::from_utf8_lossy(v).split(|ch| {
                    if ch == '"' { quoted = !quoted; }
                    ch == ',' && !quoted
                }).map(str::trim).collect::<Vec<_>>());
            }
        }
        if self.field("url").is_some() {
            email["url"] = json!(self.values("url").map(String::from_utf8_lossy).collect::<Vec<_>>());
        }
        if !self.attachments.is_empty() { email["attachment"] = json!(self.attachments); }
        event["email"] = email;
    }

    // Encoded wire lines need not end on a decoded newline. Keep
    // the unfinished suffix for the next delivery within this part.
    fn url_input(&mut self, input: &[u8], ending: &[u8]) {
        if self.settings.schemes.is_empty() { return }
        let mut pending = std::mem::take(&mut self.decoded_line);
        let start = pending.len();
        pending.extend_from_slice(input);
        pending.extend_from_slice(ending);
        if pending.last() == Some(&b'\n') || pending.len() > 8192 {
            self.urls(&pending);
            pending.clear();
        } else if let Some(i) = pending[start..].iter().rposition(|b| *b == b'\n') {
            self.urls(&pending[..start + i]);
            pending.drain(..start + i);
        }
        self.decoded_line = pending;
    }

    fn urls(&mut self, line: &[u8]) {
        for scheme in &self.settings.schemes {
            let mut input = line;
            while let Some(start) = input.windows(scheme.len()).position(|v| v.eq_ignore_ascii_case(scheme)) {
                let rest = &input[start + scheme.len()..];
                let len = rest.iter().position(|b| matches!(b, b' ' | b'\t' | b'"' | b'<' | b'>' | b']' | 39))
                    .unwrap_or(rest.len());
                let value = if self.settings.keep_scheme { &input[start..start + scheme.len() + len] } else { &rest[..len] };
                input = &rest[len..];
                if value.len() > 2048 { continue }
                let urls = self.headers.entry("url".into()).or_default();
                if urls.len() >= MAX_MIME_URLS {
                    self.limit_event("MIME_MAX_URLS");
                    return
                }
                urls.insert(0, value.to_vec());
            }
        }
    }

    fn finish_part(&mut self) {
        self.pending_name = None;
        let magic = self.entity.magic.take();
        let inspected = self.entity.inspected;
        let (name, data, truncated) = std::mem::take(&mut self.entity).finish();
        let selection = std::mem::take(&mut self.open_selection);
        self.decoded_line.clear();
        if let Some(name) = name {
            // The email summary limits retained names. Individually
            // inspected files have separate payload and metadata budgets.
            let size = std::mem::size_of::<crate::mail_part::File>() + name.len();
            if self.file_bytes + data.len() <= 2 * 1024 * 1024 && self.file_metadata + size <= 2 * 1024 * 1024 {
                self.file_bytes += data.len();
                self.file_metadata += size;
                let mut file = crate::mail_part::File::new(name, data, truncated);
                if let Some(name) = magic {
                    let _ = file.magic.set(name);
                } else if let Some(db) = &self.settings.file_magic {
                    file.identify(db);
                }
                file.inspected = inspected;
                file.selection = selection;
                self.files.push(file);
            }
        }
    }

    // The file logger sees an open attachment as truncated when
    // reassembly ends before the closing MIME boundary.
    fn truncate_part(&mut self) {
        if self.entity.filename.is_none() { return }
        self.entity.at_depth(&self.partial);
        let count = self.files.len();
        self.finish_part();
        if let Some(file) = self.files.get_mut(count) { file.truncated = true; }
    }

    fn header_bytes(&mut self, n: usize, processed: bool) {
        let before = self.header_length;
        self.header_length = before.saturating_add(n);
        if before <= self.settings.header_depth && self.header_length > self.settings.header_depth {
            self.anomaly("MIME_LONG_HEADER_VALUE");
        }
        // Only headers that the MIME decoder consumes have a second,
        // potentially larger limit than the value stored in email metadata.
        let limit = self.settings.header_depth.max(MIME_PROCESSED_HEADER_VALUE_MIN);
        if processed && before <= limit && self.header_length > limit {
            self.anomaly("MIME_TRUNCATED_HEADER_VALUE");
        }
    }

    // A new header ends any folded continuations. Publish the first
    // name in wire order now, but only open the file on the blank line.
    fn finish_header(&mut self) {
        if self.pending_name.is_some() ||
                !matches!(self.last.as_deref(), Some("content-type" | "content-disposition")) { return }
        if let Some((name, long)) = self.entity.header_name() {
            if long { self.anomaly("MIME_LONG_FILENAME"); }
            if self.attachments.len() < MAX_MIME_ATTACHMENTS {
                self.attachments.push(name.clone());
            } else {
                self.limit_event("MIME_MAX_ATTACHMENTS");
            }
            self.pending_name = Some(name);
        }
    }

    fn text_body(&self) -> bool {
        let content = self.entity.content_type.split(|&b| b == b';').next().unwrap_or_default();
        matches!(content, b"" | b"text/plain" | b"text/html")
    }

    fn message(&mut self, line: &[u8], ending: &[u8]) {
        if line == b"." {
            if self.settings.raw {
                self.files.push(crate::mail_part::File::new("rawmsg".to_string(),
                    std::mem::take(&mut self.raw_message), self.raw_truncated));
            } else {
                if !self.decoded_line.is_empty() { self.url_input(b"\n", &[]); }
                self.finish_part();
            }
            if self.settings.body_md5 && !self.settings.skip_mime {
                let digest = hex::encode(self.digest.finalize_reset());
                self.headers.insert("body_md5".into(), vec![digest.into_bytes()]);
            }
            self.progress[0] = 2;
            self.in_data = false;
            self.enqueue(Command::Body);
            return;
        }
        if self.settings.skip_mime { return }
        if let Some(i) = self.boundaries.iter().rposition(|b| line == b ||
                line.strip_suffix(b"--") == Some(b.as_slice())) {
            self.request_inspection[0] |= self.entity.filename.is_some();
            self.entity.boundary();
            self.finish_part();
            let closing = line.len() != self.boundaries[i].len();
            self.boundaries.truncate(i + usize::from(!closing));
            self.part = true;
            self.in_headers = !closing;
            self.frames.after_boundary = true;
            if !closing {
                self.mime_fields.clear();
                self.mime_size = 0;
                self.section_headers = 0;
                self.retained_headers = 0;
                self.dropped_header = false;
            }
            self.last = None;
            return;
        }
        if !self.in_headers {
            if self.entity.filename.is_some() {
                let mut part = std::mem::take(&mut self.entity);
                let start = part.decoded().len();
                let valid = part.append_line(line, ending);
                let base64 = part.encoding.eq_ignore_ascii_case(b"base64");
                if !valid {
                    self.anomaly(if base64 { "MIME_INVALID_BASE64" } else { "MIME_INVALID_QP" });
                }
                if base64 || part.encoding.eq_ignore_ascii_case(b"quoted-printable") {
                    self.url_input(&part.decoded()[start..], &[]);
                } else {
                    self.url_input(line, ending);
                }
                self.entity = part;
            } else if self.text_body() {
                if self.entity.encoding.eq_ignore_ascii_case(b"base64") {
                    if !self.entity.disabled {
                        if let Some(bytes) = self.entity.decode_text(line) {
                            self.url_input(&bytes, &[]);
                        } else {
                            self.anomaly("MIME_INVALID_BASE64");
                        }
                    }
                } else if !self.settings.schemes.is_empty() {
                    // Plain and quoted-printable URL extraction sees
                    // the complete wire line including the terminator.
                    self.url_input(line, ending);
                }
            }
            return;
        }
        if line.is_empty() {
            // Keep the wrapper's name in the message metadata even when
            // the nested message supplies its own attachment.
            self.finish_header();
            self.entity.filename = self.pending_name.take();
            // Disabled transfer decoders still open the named file,
            // but never deliver the encoded text to file inspection.
            self.entity.disabled = self.settings.skip_base64 && self.entity.encoding.eq_ignore_ascii_case(b"base64") ||
                self.settings.skip_quoted && self.entity.encoding.eq_ignore_ascii_case(b"quoted-printable");
            if self.entity.content_type.get(..8).is_some_and(|v| v.eq_ignore_ascii_case(b"message/")) {
                self.part = true;
                self.last = None;
                self.entity = Default::default();
                return;
            }
            self.in_headers = false;
            if let Some(v) = tokens::mime_find_header_token(&self.entity.content_type, b"boundary") {
                if v.len() > MAX_BOUNDARY_LEN {
                    self.anomaly("MIME_LONG_BOUNDARY");
                } else if self.boundaries.len() < MAX_MIME_BOUNDARIES {
                    self.boundaries.push([b"--", &v[..]].concat());
                } else {
                    self.limit_event("MIME_MAX_BOUNDARIES");
                }
            }
            return;
        }
        if matches!(line.first(), Some(b' ' | b'\t')) {
            let extra = &line[1..];
            let processed = matches!(self.last.as_deref(),
                Some("content-type" | "content-disposition" | "content-transfer-encoding"));
            self.header_bytes(extra.len(), processed);
            if let Some((_, value)) = self.mime_fields.last_mut().filter(|_| !self.dropped_header) {
                let n = extra.len().min(65536usize.saturating_sub(self.mime_size));
                value.extend_from_slice(&extra[..n]);
                self.mime_size += n;
            }
            let field = match self.last.as_deref() {
                Some("content-type") => Some(&mut self.entity.content_type),
                Some("content-disposition") => Some(&mut self.entity.disposition),
                Some("content-transfer-encoding") => Some(&mut self.entity.encoding),
                _ => None,
            };
            if let Some(v) = field {
                let limit = self.settings.header_depth.max(MIME_PROCESSED_HEADER_VALUE_MIN);
                v.extend_from_slice(&extra[..extra.len().min(limit.saturating_sub(v.len()))]);
            }
            if !self.part && !self.dropped_header {
                if let Some(v) = self.last.as_ref().and_then(|k| self.headers.get_mut(k)?.last_mut()) {
                    let extra = if self.last.as_deref() == Some("received") { extra } else { line };
                    v.extend_from_slice(&extra[..extra.len().min(self.settings.header_depth.saturating_sub(v.len()))]);
                }
            }
            return;
        }
        let Ok((value, key)) = tokens::mime_parse_header_line(line) else { return };
        self.finish_header();
        if key.len() > 75 { self.anomaly("MIME_LONG_HEADER_NAME"); }
        self.header_length = 0;
        let processed = mime_smtp_header_name_to_process(key);
        // Each section keeps the first instance of a field used by the
        // MIME decoder or email logger even after reaching the header cap.
        let slot = retained_header_slot(key).map_or(0, |i| 1u32 << i);
        self.dropped_header = false;
        if self.section_headers >= MAX_MIME_HEADERS {
            self.limit_event("MIME_MAX_HEADERS");
            self.dropped_header = slot == 0 || self.retained_headers & slot != 0;
        } else {
            self.section_headers += 1;
        }
        self.retained_headers |= slot;
        self.header_bytes(value.len(), processed);
        let limit = if processed { self.settings.header_depth.max(MIME_PROCESSED_HEADER_VALUE_MIN) } else { self.settings.header_depth };
        let value = &value[..value.len().min(limit)];
        // Lua exposes the active MIME entity in wire order, preserving
        // header spelling. Keep this separate from top-level email fields.
        if self.settings.mime_list && !self.dropped_header {
            if self.mime_size + key.len() + value.len() <= 65536 {
                self.mime_size += key.len() + value.len();
                self.mime_fields.push((key.to_vec(), value.to_vec()));
            } else {
                // After truncation a continuation must not append to the
                // last retained header.
                self.mime_size = 65536;
            }
        }
        let key = String::from_utf8_lossy(key).to_ascii_lowercase();
        match key.as_str() {
            "content-type" => self.entity.content_type = value.to_vec(),
            "content-disposition" => self.entity.disposition = value.to_vec(),
            "content-transfer-encoding" => self.entity.encoding = value.to_vec(),
            _ => {}
        }
        if self.part || self.dropped_header {
            self.last = Some(key);
        } else {
            self.last = Some(key.clone());
            if matches!(key.as_str(), "from" | "to" | "cc" | "subject" | "content-type" | "date" | "message-id" | "x-mailer" | "received") {
                let values = self.headers.entry(key.clone()).or_default();
                if values.is_empty() || key == "received" {
                    values.push(value[..value.len().min(self.settings.header_depth)].to_vec());
                } else {
                    self.last = None;
                }
            }
        }
    }

    fn limit_event(&mut self, name: &'static str) {
        if !self.events.contains(name) { self.anomaly(name); }
    }

    fn anomaly(&mut self, name: &'static str) {
        self.events.insert(name);
        if self.anomalies.len() < 64 { self.anomalies.push(name); }
    }

    fn recipient_usage(&self) -> (usize, usize) {
        // Only transactions still in the queue consume the flow budget.
        self.previous.iter().fold((self.recipients.len(), self.recipient_bytes),
            |(count, bytes), tx| (count + tx.recipients.len(), bytes + tx.recipient_bytes))
    }

    fn recipient(&mut self, param: &[u8]) {
        if self.recipient_limit_reached { return }
        let value = param.split(|&b| b == b' ').find(|s| !s.is_empty()).unwrap_or_default();
        // SMTPString charges the address, a pointer, a padded uint16_t
        // and the two TAILQ pointers. Charge the original wire length.
        let cost = 4 * std::mem::size_of::<usize>() + value.len();
        let (count, bytes) = self.recipient_usage();
        let max_count = self.settings.max_rcpt.unwrap_or(1000) as usize;
        let max_bytes = self.settings.max_rcpt_size.unwrap_or(64 * 1024) as usize;
        if max_count != 0 && count >= max_count {
            self.anomaly("TOO_MANY_RECIPIENTS");
        } else if max_bytes != 0 && cost > max_bytes.saturating_sub(bytes) {
            self.anomaly("MAX_RCPT_SIZE_EXCEEDED");
        } else {
            self.recipients.push(String::from_utf8_lossy(value).into_owned());
            self.recipient_bytes += cost;
            return;
        }
        self.recipient_limit_reached = true;
    }

    fn enqueue(&mut self, command: Command) {
        if self.replies.len() >= 4096 { self.stopped = true; return }
        if self.replies.back().is_some_and(|(_, cmd)| matches!(cmd, Command::Data | Command::StartTls)) {
            self.anomaly("INVALID_PIPELINED_SEQUENCE");
        }
        self.replies.push_back((self.id, command));
    }

    pub fn upgrading(&self) -> bool { self.starttls }

    fn reply(&mut self, line: &[u8]) {
        // A reply updates the transaction of the command at the head
        // of the pipeline, including non-final lines of a multiline reply.
        if let Some(&(id, _)) = self.replies.front() {
            if id == self.id { self.hook_pending[1] = true; }
            else if let Some(tx) = self.previous.iter_mut().find(|t| t.id == id) {
                tx.hook_pending[1] = true;
            }
        }
        if line.get(4..).is_some_and(|v| v.eq_ignore_ascii_case(b"PIPELINING")) {
            self.pipelining = true;
        }
        if !matches!(line.get(..3), Some(b"211" | b"214" | b"220" | b"221" | b"235" | b"250" |
            b"251" | b"252" | b"334" | b"354" | b"401" | b"402" | b"421" | b"435" | b"450" |
            b"451" | b"452" | b"454" | b"455" | b"500" | b"501" | b"502" | b"503" | b"504" |
            b"511" | b"521" | b"522" | b"525" | b"530" | b"534" | b"535" | b"541" | b"543" |
            b"550" | b"551" | b"552" | b"553" | b"554" | b"555")) {
            // Only a request allocates the first transaction. An invalid
            // reply before then fails the parser without a transaction
            // to receive an event or a log record.
            self.stopped = true;
            if self.started { self.anomaly("INVALID_REPLY"); }
            return;
        }
        if line.get(3) == Some(&b'-') {
            // Each line of a solicited response requests inspection.
            // Only the terminating line retires the queued command.
            self.request_inspection[1] |= !self.replies.is_empty();
            return
        }
        let Some((id, command)) = self.replies.pop_front() else {
            // The first reply without a queued command is the
            // welcome message, even on a command-first connection.
            if !self.greeted && !line.starts_with(b"220") {
                self.anomaly("INVALID_REPLY");
            }
            self.greeted = true;
            return
        };
        self.replied = true;
        self.request_inspection[1] = true;
        // A reply to the last queued BDAT ends the chunk even on early rejection.
        if id == self.id && matches!(command, Command::Chunk | Command::Last) && self.replies.is_empty() {
            self.remaining = 0;
        }
        let tx = if id == self.id { self } else {
            let Some(tx) = self.previous.iter_mut().find(|tx| tx.id == id) else { return };
            tx
        };
        match (command, &line[..3]) {
            (Command::Data, b"354") => {
                tx.progress[1] = 1;
                tx.in_data = tx.progress[0] != 2;
            }
            (Command::Data, _) => {
                tx.in_data = false;
                tx.anomaly("DATA_COMMAND_REJECTED");
            }
            (Command::Chunk, _) => tx.progress[1] = 1,
            (Command::Body | Command::Last, _) => tx.progress[1] = 2,
            (Command::Reset, b"250") | (Command::Quit, b"221") => {
                // A command-only exchange becomes complete in both
                // directions on the response. Inline inspection has
                // already visited the request at the earlier stage.
                tx.request_complete = tx.progress[0] != 2;
                tx.progress = [2, 2];
            }
            (Command::StartTls, b"220") => {
                tx.starttls = true;
                tx.stopped = true;
                tx.progress = [2, 2];
            }
            (Command::StartTls, _) => tx.anomaly("TLS_REJECTED"),
            _ => {}
        }
    }

    // A buffered greeting can be identified when the first client
    // command selects SMTP, before a new reply reaches detection.
    pub(crate) fn banner_replayed(&self) -> bool {
        self.greeted && self.request_probe.is_some()
    }

    // Losing the client's first command can leave only the banner probe.
    pub(crate) fn request_pending(&self) -> bool {
        self.request_probe.is_none() && !self.started
    }

    fn parser_error(&self, flow: &Flow) -> bool {
        self.stopped && !self.at_depth && self.progress != [2, 2] &&
            !(self.request_pending() && flow.reassembly_error.is_some() && flow.detection.name().is_none())
    }

    pub(crate) fn failed_before_request(&self) -> bool {
        // A failed transaction allocation can follow successful
        // identification in both directions without creating a tx.
        self.stopped && !self.started && self.request_probe.is_none()
    }

    pub(crate) fn awaiting_probe(&self, side: usize) -> bool {
        if side == 0 {
            self.request_probe != Some(true) && self.greeted
        } else {
            self.request_probe.is_some() && !self.greeted && self.frames.offset[1] == 0
        }
    }

    pub(crate) fn identified(&self, probe: bool) -> bool {
        self.request_probe.is_some() || probe && self.greeted && !self.wait_client
    }

    pub(crate) fn separate_frame_timeouts(&self) -> bool {
        self.settings.tracks_frames() && !self.frames.disabled && !self.starttls
    }

    pub(crate) fn pending_request(&self, dir: usize) -> bool {
        self.final_inspection.pending(dir) || self.frames.pending_stream(dir) ||
            dir == 0 && self.settings.data && !self.frames.disabled &&
                (self.in_data && self.at_depth || self.oldest_frame(0).is_some())
    }

    pub(crate) fn request_retired(&self) -> bool {
        // With a matching request group the final DATA or BDAT can
        // advance the request cursor before a reply arrives. A logger
        // holds both sides until the envelope has actually been logged.
        // A truncated stream still has a partial frame to flush when
        // stream frame inspection or logging is enabled.
        self.settings.request_group && (self.progress[0] == 2 || self.at_depth && !self.settings.stream) &&
            (!self.settings.tx_logging || self.logged)
    }

    pub(crate) fn unfinished(&self) -> bool {
        self.started && self.progress != [2, 2]
    }

    pub(crate) fn pending_transaction(&self, dir: usize) -> bool {
        self.unfinished() && (dir != 0 || !self.request_retired())
    }

    fn pending(&self) -> bool {
        // A response can have completed and been logged on an ACK
        // before a server packet delivers its final hook.
        !self.logged || self.policy_complete || (self.hooks && self.hook_pending.contains(&true))
    }

    // RSET completes the request on the response. Its final request
    // hooks share the next client packet with the new envelope.
    pub(crate) fn completed_request(&mut self) -> Option<usize> {
        let previous = self.previous.iter_mut().find(|tx| tx.policy_complete)?;
        previous.policy_complete = false;
        Some(previous.id)
    }

    pub(crate) fn transaction(&self, id: usize) -> Option<&State> {
        if id == self.id { Some(self) } else { self.previous.iter().find(|tx| tx.id == id) }
    }

    pub(crate) fn transaction_mut(&mut self, id: usize) -> Option<&mut State> {
        if id == self.id { Some(self) } else { self.previous.iter_mut().find(|tx| tx.id == id) }
    }

    fn next(&mut self) {
        let live = self.previous.len() + usize::from(self.pending());
        if live as u64 >= self.settings.max_tx.unwrap_or(256) { self.stopped = true; return }
        let mut next = State {
            hooks: self.hooks, settings: std::mem::take(&mut self.settings),
            request_probe: self.request_probe, store_flow: self.store_flow,
            id: self.id + 1, greeted: self.greeted, replied: self.replied, file_hashes: self.file_hashes, helo: self.helo.clone(), pipelining: self.pipelining,
            frames: std::mem::take(&mut self.frames), request_inspection: self.request_inspection,
            previous: std::mem::take(&mut self.previous), replies: std::mem::take(&mut self.replies),
            ..Default::default()
        };
        std::mem::swap(self, &mut next);
        if next.pending() || self.frames.pending_response(&next) || self.frames.active_body(next.id) {
            self.previous.push_back(next);
        }
    }

    fn line(&mut self, dir: usize, line: &[u8], ending: &[u8]) {
        if dir == 1 { return self.reply(line) }
        // The banner and directional probes precede allocation. A
        // zero transaction limit fails on the first client command.
        if self.settings.max_tx == Some(0) { self.stopped = true; return }
        // Each client line, including DATA, requires a prior banner.
        // A trailing QUIT after the logged message has no transaction.
        if !self.greeted && !self.logged { self.anomaly("NO_SERVER_WELCOME_MESSAGE"); }
        if self.in_data {
            self.hook_pending[0] = true;
            return self.message(line, ending);
        }
        self.request_inspection[0] = true;
        let command = String::from_utf8_lossy(line);
        let upper = command.to_ascii_uppercase();
        if self.progress[0] == 2 && !matches!(upper.as_str(), "RSET" | "QUIT") {
            self.next();
            if self.stopped { return }
        }
        self.started = true;
        self.hook_pending[0] = true;
        let mut cmd = Command::Other;
        if matches!(upper.as_str(), "EHLO" | "HELO") || upper.starts_with("EHLO ") || upper.starts_with("HELO ") {
            if self.helo.is_some() { self.anomaly("DUPLICATE_FIELDS"); }
            else { self.helo = Some(command[4..].trim_matches(' ').into()); }
            if self.sender.is_some() || !self.recipients.is_empty() || self.recipient_limit_reached || self.progress[0] != 0 {
                cmd = Command::Reset;
            }
        } else if upper.starts_with("MAIL FROM:") {
            if self.sender.is_none() { self.sender = Some(mailbox(&command[10..]).into()); }
            else { self.anomaly("DUPLICATE_FIELDS"); }
        } else if upper.starts_with("RCPT TO:") {
            self.recipient(&line[8..]);
        } else if upper == "DATA" {
            if self.message_data && self.progress[0] == 1 {
                self.anomaly("UNPARSABLE_CONTENT");
                return
            }
            self.progress[0] = 1;
            self.message_data = true;
            // Raw extraction opens the message file with FILE_NOMD5
            // and FILE_NOMAGIC. Both SHA digests remain enabled.
            if self.settings.raw {
                self.file_hashes.sha1 = true;
                self.file_hashes.sha256 = true;
            }
            self.in_data = self.pipelining;
            self.in_headers = !self.settings.skip_mime;
            cmd = Command::Data;
        } else if upper.starts_with("BDAT") {
            let mut parts = upper.split(' ').filter(|s| !s.is_empty());
            let length = match (parts.next(), parts.next()) {
                (Some("BDAT"), Some(n)) if n.bytes().all(|b| b.is_ascii_digit()) => n.parse::<u32>().ok(),
                _ => None,
            };
            let tail = parts.next();
            if let (Some(n), None | Some("LAST"), None) = (length, tail, parts.next()) {
                self.remaining = n as usize;
                self.last_chunk = tail.is_some();
                self.progress[0] = if n == 0 && self.last_chunk { 2 } else { 1 };
                cmd = if self.last_chunk { Command::Last } else { Command::Chunk };
            } else {
                self.anomaly("INVALID_BDAT");
            }
        } else if upper == "RSET" { cmd = Command::Reset; }
        else if upper == "QUIT" { cmd = Command::Quit; }
        else if upper == "STARTTLS" { cmd = Command::StartTls; }
        self.enqueue(cmd);
    }

    // DATA can pass a fragment to MIME without a final newline.
    // Exclude bytes already seen while waiting for a delimiter.
    fn body_warnings(&mut self, line: &[u8], previous: usize) {
        if self.settings.skip_mime { return }
        let length = if self.in_headers { line.len() } else { line.len().saturating_sub(previous) };
        if length > 998 { self.anomaly("MIME_LONG_LINE"); }
        if self.in_headers || line.starts_with(b"--") { return }
        if length > 76 && !self.entity.disabled &&
            (self.entity.encoding.eq_ignore_ascii_case(b"base64") && (self.entity.filename.is_some() || self.text_body()) ||
                self.entity.encoding.eq_ignore_ascii_case(b"quoted-printable") && self.entity.filename.is_some()) {
            self.anomaly("MIME_LONG_ENC_LINE");
        }
    }

    fn exhausted_response(&self, data: &[u8]) -> bool {
        self.frames.offset[1] == 0 && !self.greeted && !self.replied &&
            !data.starts_with(b"220") && data.len() >= self.settings.response_depth
    }

    // The stream detector holds an unidentified short reply. Once
    // dispatched to the SMTP parser even a three-digit line is valid input.
    fn receive(&mut self, dir: usize, data: &[u8]) -> usize {
        if dir == 1 && self.frames.offset[1] == 0 && self.request_probe.is_none() {
            // Without a matching request the server probe needs a
            // qualified domain after the 220 status code.
            // A still undecided port probe retires after its maximum
            // length. Later replies cannot retroactively finish it.
            if self.wait_client { return 0 }
            // Still pass the first delivery to the line parser so a
            // truncated banner retains its discard-until-newline state.
            self.wait_client = if data.contains(&b'\n') { !banner(data) }
                else { data.len() > 5 };
        }
        if dir == 1 && !self.greeted && !self.replied && self.frames.offset[1] == 0 &&
                !data.starts_with(b"220") && data.len() < self.settings.response_depth {
            return 0
        }
        if dir == 1 { return self.feed(dir, data) }

        // The stream retains commands, headers and possible boundaries
        // until a complete line arrives. A body prefix that no longer
        // matches a delimiter can be retained by the parser instead.
        let previous = self.partial.len();
        let prefix = if self.partial_owned { previous } else { 0 };
        let mut line = std::mem::take(&mut self.partial);
        if prefix == 0 { line.clear(); }
        let bytes = if prefix > 0 {
            line.extend_from_slice(data);
            &line[..]
        } else { data };
        let consumed = self.feed_lines(dir, bytes, previous);
        if prefix > 0 {
            line.drain(..consumed);
        } else {
            line.extend_from_slice(&data[consumed..]);
        }
        self.partial = line;
        self.partial_owned = self.in_data && !self.in_headers && !self.partial.is_empty() &&
            !self.partial_boundary() && !self.stopped;
        if self.partial_owned { data.len() } else { consumed.saturating_sub(prefix) }
    }

    fn feed(&mut self, dir: usize, data: &[u8]) -> usize {
        self.feed_lines(dir, data, self.partial.len())
    }

    fn feed_lines(&mut self, dir: usize, data: &[u8], previous: usize) -> usize {
        let mut pos = 0;
        let base = self.frames.offset[dir];
        if dir == 1 && base == 0 && !self.started && !data.is_empty() {
            self.frames.first_reply = true;
        }
        if dir == 0 && self.request_probe.is_none() && data.len() >= 4 {
            self.request_probe = Some(request_pattern(data, true));
        }
        while !self.stopped {
            let rest = &data[pos..];
            if dir == 0 && self.in_data && data.len() > previous && !rest.is_empty() {
                self.hook_pending[0] = true;
            }
            if dir == 0 && self.remaining > 0 {
                let n = self.remaining.min(rest.len());
                self.hook_pending[0] |= n != 0;
                if n != 0 && self.settings.commands {
                    self.frames.line(false, base + pos, &rest[..n], Some(self.id));
                }
                self.remaining -= n;
                pos += n;
                if self.remaining != 0 { break }
                if self.last_chunk { self.progress[0] = 2; }
                continue;
            }
            if self.discard_command[dir] {
                let Some(end) = rest.iter().position(|b| *b == b'\n') else { pos = data.len(); break };
                self.discard_command[dir] = false;
                if dir == 1 {
                    self.frames.response_end(&rest[..=end]);
                } else if self.settings.commands {
                    self.frames.line(false, base + pos, &rest[..=end], None);
                    self.frames.line(false, base + pos, &[], None);
                }
                // The first delimiter following a truncated banner
                // delivers an empty reply to the active transaction.
                if dir == 1 && std::mem::take(&mut self.truncated_banner) && self.started { self.reply(&[]); }
                pos += end + 1;
                continue;
            }
            if !(dir == 0 && self.in_data) && rest.len() >= 4096 &&
                    !rest[..4095].contains(&b'\n') {
                // With no delimiter the line buffer starts at the
                // beginning of this delivery. Validate the status code
                // before recording a successful truncation.
                let line = if dir == 1 && pos != 0 && !rest.contains(&b'\n') { data } else { rest };
                let tx = (self.started && !self.logged).then_some(self.id);
                self.line(dir, &line[..4096], &[]);
                if dir == 0 && self.settings.commands {
                    if let Some(n) = rest.iter().position(|&b| b == b'\n') {
                        self.frames.line(false, base + pos, &rest[..=n], None);
                    }
                    self.frames.line(false, base + pos, &line[..4096], Some(self.id));
                } else if dir == 1 && (self.settings.frames || self.frames.inspect_stream) {
                    self.frames.response_prefix(base + pos, rest, tx);
                }
                if self.stopped { break }
                // A greeting precedes the first SMTP transaction, so it
                // has no transaction event list to attach truncation to.
                if self.started { self.anomaly("TRUNCATED_LINE"); }
                // The line reader remembers seeing an LF anywhere in
                // this delivery. Without one it discards the next fragment
                // up to LF, even if the next segment is a new command.
                self.discard_command[dir] = !data.contains(&b'\n');
                if dir == 1 && base + pos == 0 {
                    self.truncated_banner = !rest.contains(&b'\n');
                }
                pos = data.len();
                break;
            }
            if rest.is_empty() { break }
            // DATA bodies deliver at CR, LF or the end of the current
            // chunk. Commands, MIME headers and possible boundaries
            // still go through the complete-line reader.
            let fragment = dir == 0 && self.in_data && !self.in_headers &&
                rest != b"-" && !rest.starts_with(b"--");
            let (line, used) = if fragment {
                let n = rest.iter().position(|b| matches!(b, b'\r' | b'\n')).unwrap_or(rest.len());
                let ending = if rest[n..].starts_with(b"\r\n") { 2 } else { usize::from(n != rest.len()) };
                (&rest[..n], n + ending)
            } else {
                let limit = 65536;
                let Some(end) = rest.iter().take(limit + 1).position(|b| *b == b'\n') else {
                    self.stopped = rest.len() > limit;
                    break
                };
                (rest[..end].strip_suffix(b"\r").unwrap_or(&rest[..end]), end + 1)
            };
            let warnings = self.anomalies.len();
            if dir == 0 && self.in_data { self.body_warnings(line, previous.saturating_sub(pos)); }
            if dir == 0 && self.in_data && (self.part || !self.in_headers) &&
                    self.settings.body_md5 && !self.settings.skip_mime && line != b"." {
                self.digest.update(&rest[..used]);
            }
            if self.settings.raw && dir == 0 && self.in_data && line != b"." {
                let n = (2 * 1024 * 1024 - self.raw_message.len()).min(used);
                self.raw_message.extend_from_slice(&rest[..n]);
                self.raw_truncated |= n < used;
            }
            let body = self.in_data;
            let files = self.files.len();
            let body_reader = self.settings.raw || !(self.in_headers || self.frames.after_boundary);
            let tx = if dir == 1 && self.settings.frames && (base + pos != 0 || !self.frames.first_reply) {
                match self.replies.front() {
                    Some(&(id, _)) if id != self.id => self.previous.iter().any(|tx| tx.id == id).then_some(id),
                    // A short reply held by detection can arrive after
                    // logging closed the request at the final ACK.
                    _ => (self.started && (!self.logged || self.eof_replies.is_some() &&
                        base == 0 && self.request_probe == Some(true))).then_some(self.id),
                }
            } else { None };
            let previous = self.id;
            self.line(dir, line, &rest[line.len()..used]);
            if dir == 0 && self.id != previous { self.request_start = base + pos; }
            // The parser reports a bit set per line. Transfer errors
            // precede both length warnings in the event list.
            if dir == 0 && body && self.anomalies.len() > warnings + 1 &&
                matches!(self.anomalies.last(), Some(&"MIME_INVALID_BASE64" | &"MIME_INVALID_QP")) {
                self.anomalies[warnings..].rotate_right(1);
            }
            // A MIME boundary publishes a file-close event and resets
            // raw history. A file still open at the SMTP dot is only
            // finalized during message cleanup.
            if dir == 0 && body && line != b"." && self.files.len() != files {
                self.file_end = Some((base + pos + used).saturating_sub(self.request_start));
            }
            // Stream inspection also needs the first response to
            // disambiguate the banner when frame logging is disabled.
            if dir == 1 && (self.settings.frames || self.frames.inspect_stream && base + pos == 0) {
                self.frames.line(true, base + pos, &rest[..used], tx);
            } else if dir == 0 && !body && self.settings.commands {
                self.frames.line(false, base + pos, &rest[..used], None);
                self.frames.line(false, base + pos, line, (!self.logged ||
                    (self.frames.reply_group && self.started)).then_some(self.id));
            }
            if dir == 0 && self.settings.data {
                if !body && line.eq_ignore_ascii_case(b"DATA") && self.progress[0] == 1 {
                    // The frame is created before the server accepts or rejects DATA.
                    self.frames.body(base + pos + used, self.id);
                } else if body && !self.in_data {
                    self.frames.end_body(base, &data[..pos + used], body_reader);
                } else if body && line.is_empty() {
                    self.frames.after_boundary = false;
                }
            }
            pos += used;
        }
        self.frames.update(dir, data, pos, &self.settings);
        if self.stopped && !self.starttls { data.len() } else { pos }
    }

    fn inspect(&mut self, flow: &mut Flow, delivery: Option<(usize, u64)>, rules: Selection<'_>,
               counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
        self.inspect_frames(flow, delivery, rules, counts, output)?;
        if self.exhausted_at_eof && !flow.detection.failed_response() {
            flow.detection.fail_response();
            output.detection_anomaly(flow, None, true, "smtp", "APPLAYER_DETECT_PROTOCOL_ONLY_ONE_DIRECTION")?;
        }
        self.transactions(flow, delivery, rules, counts, output)
    }

    fn transactions(&mut self, flow: &mut Flow, delivery: Option<(usize, u64)>, rules: Selection<'_>,
               counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
        if self.hooks {
            if let Some((dir, number)) = delivery {
                self.inspect_hooks(flow, dir, Some(number), rules, counts, output)?;
            } else {
                // During shutdown the request has already had its own
                // pass, before the parser saw the remaining responses.
                if !self.drained { self.inspect_hooks(flow, 0, None, rules, counts, output)?; }
                self.inspect_hooks(flow, 1, None, rules, counts, output)?;
            }
        }
        let response = delivery.is_some_and(|d| d.0 == 1);
        for previous in &mut self.previous {
            if !previous.logged { previous.inspect_one(flow, delivery, rules, counts, output)?; }
            if response { previous.inspected_response(); }
        }
        self.previous.retain(|tx| tx.pending() || self.frames.pending_response(tx));
        self.inspect_one(flow, delivery, rules, counts, output)?;
        if rules.frame_scores() { output.score_frames(flow)?; }
        if response { self.inspected_response(); }
        Ok(())
    }

    fn inspected_response(&mut self) {
        // An early BDAT reply can complete the response before the
        // request. A later reset then needs no extra inspection turn.
        self.response_inspected |= self.progress[1] == 2;
        self.hook_pending[1] = false;
    }

    // Rank the rules before selecting the newest matching
    // transaction. Stay eligible at the current, unfinished phase.
    fn inspect_hooks(&mut self, flow: &mut Flow, dir: usize, number: Option<u64>, rules: Selection<'_>,
                     counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
        for rule in rules.smtp().filter(|r| r.header.smtp && r.plain_hook()) {
            self.hook(flow, number, dir, rule, counts, output)?;
            for tx in self.previous.iter_mut().rev() {
                tx.hook(flow, number, dir, rule, counts, output)?;
            }
        }
        // A request replayed when its reply identifies SMTP is
        // still pending for inspection on the next client packet.
        if dir == 0 {
            self.hook_pending[dir] = std::mem::take(&mut self.replayed_request);
            for tx in &mut self.previous { tx.hook_pending[dir] = false; }
        }
        Ok(())
    }

    fn hook(&mut self, flow: &mut Flow, number: Option<u64>, dir: usize, rule: &Rule,
            counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
        let key = (rule.gid, rule.sid, dir);
        if !self.started || !self.hook_pending[dir] || self.alerted.contains(&key) { return Ok(()) }
        if !rule.matches_smtp(flow, self, dir) {
            if self.progress[dir] == 2 || rule.missed_bit_hook(self.progress[dir]) {
                self.alerted.insert(key);
            }
            return Ok(())
        }
        if flow.transaction_passed(rule.rank) || !rule.application_hosts(flow, dir == 1) { return Ok(()) }
        self.bits.extend(rule.tx_set.iter().cloned());
        self.log_disabled |= rule.disables_tx_log();
        rule.vars.apply(&mut flow.vars);
        if !rule.tx_required.is_empty() || self.progress[dir] == 2 || rule.hook() != Some(self.progress[dir]) {
            self.alerted.insert(key);
        }
        if rule.deliver_transaction(flow, dir == 1, counts, self.id) {
            self.first_file = self.files_logged;
            output.smtp(Event { flow, state: self, number, frame: None, file: None,
                alert: Some((rule, dir == 1)) })?;
        }
        Ok(())
    }

    fn inspect_one(&mut self, flow: &mut Flow, delivery: Option<(usize, u64)>, rules: Selection<'_>,
               counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
        if !self.started { return Ok(()) }
        flow.transactions = self.id as u64 + 1;
        // The firewall runs after transaction inspection. Earlier files
        // have already left the active file list by this packet.
        self.first_file = self.files_logged;
        // File-level marks take effect during inspection. The file
        // logger and subsequent deliveries inherit tx and flow marks.
        if self.store_tx || self.store_flow {
            self.open_selection.store = true;
            for file in &mut self.files[self.files_logged..] { file.selection.store = true; }
        }
        let number = delivery.map(|v| v.1);
        for dir in 0..2 {
            if delivery.is_some_and(|v| v.0 != dir) { continue }
            // During DATA, only a reply can update the unfinished
            // response. An ACK that delivers another request fragment
            // still runs the anomaly logger on this packet.
            if dir == 1 && self.message_data && self.progress[1] < 2 &&
                    delivery.is_some() && !self.hook_pending[1] && !self.stopped { continue }
            let mut alerts = Vec::new();
            for rule in rules.smtp() {
                // Firewall hooks call matches_smtp directly, including
                // hooks with no additional transaction predicates.
                if delivery.is_none() && dir == 1 && !self.frames.payload[dir] && rule.hook().is_some() { continue }
                if rule.plain_hook() || rule.smtp_packet() { continue }
                // Retired selectors cannot request a type lookup on the
                // next attachment. Inline ACKs have no response payload
                // and must not revisit the preceding greeting.
                if self.alerted.contains(&(rule.gid, rule.sid, dir)) ||
                        (dir == 1 && self.settings.inline && !self.frames.active &&
                            rule.transaction_payload()) { continue }
                // A raw literal can reach the inspection engine during
                // DATA before a complete message exposes the MIME field.
                if !rule.matches_smtp(flow, self, dir) {
                    if dir == 0 && self.progress[0] == 1 && rule.smtp_payload_hit(flow) {
                        self.payload_hits.insert(rule.rank);
                    }
                    if dir == 0 && self.progress[0] == 2 && rule.transaction_payload() {
                        // The next raw flush can contain another command.
                        self.alerted.insert((rule.gid, rule.sid, dir));
                    }
                    continue
                }
                if rule.script.as_ref().is_some_and(|s| !s.matches(rule, Some(flow), crate::lua::Event::Smtp(self))) { continue }
                if !rule.application_hosts(flow, dir != 0) { continue }
                if rule.filestore && !self.select_files(rule, output.storing()) { continue }
                if dir != 0 || self.progress[0] != 1 || self.payload_hits.contains(&rule.rank) ||
                        !rule.smtp_payload_hit(flow) {
                    self.alerted.insert((rule.gid, rule.sid, dir));
                }
                if flow.transaction_passed(rule.rank) { continue }
                let decision = rule.application_decision(flow, dir != 0, counts);
                if decision == crate::threshold::Decision::Skip { continue }
                self.bits.extend(rule.tx_set.iter().cloned());
                self.log_disabled |= rule.disables_tx_log();
                rule.vars.apply(&mut flow.vars);
                if !rule.application_action(Some(self.id), flow, counts, decision) || rule.noalert { continue }
                if !flow.record_alert(rule.rank, dir == 1, counts) { continue }
                alerts.push(rule);
            }
            for rule in alerts {
                output.smtp(Event { flow, state: self, number, frame: None, file: None, alert: Some((rule, dir != 0)) })?;
            }
        }
        for (i, name) in self.anomalies.drain(..).enumerate() {
            let reverse = delivery.map_or_else(|| self.eof_replies.is_some_and(|start| i >= start),
                                               |v| v.0 == 1);
            output.anomaly(flow, number, reverse, "smtp", name, self.id)?;
        }
        // The packet logger runs after rule and firewall decisions. At
        // EOF there is no further wire delivery to drain the transaction.
        if let Some(packet) = delivery {
            self.pending_log = Some(packet);
            return Ok(())
        }
        self.log_transaction(flow, None, output)
    }

    fn log_transaction(&mut self, flow: &Flow, delivery: Option<(usize, u64)>,
                       output: &mut impl Sink) -> io::Result<()> {
        let number = delivery.map(|v| v.1);
        if delivery.is_none_or(|v| v.0 == 0) || self.progress[1] == 2 || self.stopped {
            while self.files_logged < self.files.len() {
                let store = self.store_tx || self.store_flow || self.file_pending(self.files_logged, output.forced());
                let file = &mut self.files[self.files_logged];
                if store && !file.truncated {
                    file.stored = output.store_file(&file.sha256, &file.data)?;
                }
                output.smtp(Event { flow, state: self, number, frame: None, file: Some(self.files_logged), alert: None })?;
                self.files_logged += 1;
            }
        }
        if !self.logged && (self.closed || self.progress == [2, 2] || (self.stopped && !self.at_depth) || delivery.is_none()) {
            self.logged = true;
            if !self.log_disabled && flow.log_tx(crate::app_proto::App::Smtp, self.id as u64) {
                output.smtp(Event { flow, state: self, number, frame: None, file: None, alert: None })?;
            }
        }
        Ok(())
    }
}

pub(crate) fn packet(flow: &mut Flow, input: crate::driver::MessagePacket, replay: &Replay,
              rules: Selection<'_>, counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
    let crate::driver::MessagePacket { packet, reverse, .. } = input;
    if replay.detect_only.contains(crate::app_proto::App::Smtp) {
        // A bare 220 prefix also matches FTP. Hold the response
        // until a qualified greeting or a client command selects SMTP.
        let response = flow.streams[1].as_ref().map_or(packet.payload, |s| s.pending());
        if reverse && (!replay.probes.smtp.accepts(flow) ||
                !banner(response) || !response.contains(&b'\n')) {
            if flow.streams[1].is_none() { flow.accept_probe(replay, 1, packet); }
            return Ok(())
        }
        if !reverse && flow.streams[1].as_ref().is_some_and(|s|
                s.pending().starts_with(b"220") && s.pending().contains(&b'\n')) {
            flow.detection.defer_smtp_reply();
        }
        replay.detect_only.identify(flow, crate::app_proto::App::Smtp, counts);
        flow.finish_probe();
        return Ok(())
    }
    let replay_greeting = flow.smtp.is_none() && !reverse && replay.inline;
    let mut state = flow.smtp.take().unwrap_or_else(|| {
        flow.detection.defer_counter(crate::app_proto::App::Smtp);
        let mut settings = replay.mime.clone();
        settings.inline = replay.inline;
        for rule in rules.smtp() {
            match rule.smtp_frame {
                Some("command_line") => settings.commands = true,
                Some("response_line") => settings.frames = true,
                Some("data") => settings.data = true,
                Some("stream") => settings.stream = true,
                _ => {}
            }
        }
        settings.mime_list |= rules.smtp().any(|r| r.header.smtp && r.script.is_some());
        settings.request_group = replay.firewall || replay.detection_enabled &&
            rules.tcp_group(flow.ports[1], false);
        settings.tx_logging = output.transaction_logs().smtp;
        settings.body_md5 |= rules.smtp().any(Rule::body_md5);
        settings.inspect_file_data = replay.firewall || rules.smtp().any(Rule::smtp_file_data);
        settings.inspect_file_stream = !replay.inline && rules.smtp().any(|rule|
            rule.transaction_payload() && rule.smtp_file_data());
        // A file-data logger can identify an open attachment. Otherwise
        // force-magic applies at file close unless detection needs it first.
        if !output.storing() { settings.file_magic = None; }
        if settings.file_magic.is_none() {
            // A magic prefilter needs every attachment. Scalar selectors
            // populate the cache only for the files they actually visit.
            settings.file_magic = rules.smtp().find_map(|rule|
                rule.file_magic_group(flow.ports[1], false).filter(|_| rule.magic_prefilter()));
        }
        if settings.tracks_frames() {
            if let Some(history) = &mut flow.payloads { history.begin_frames(); }
        }
        let mut frames = frames::Tracker::new(settings.stream);
        if replay.raw_enabled && rules.raw_group(flow.ports[1], false, counts.ips) {
            frames.raw_history = Some(if replay.inline { replay.chunk[0] } else { 0 });
        }
        frames.inspect_data = rules.smtp().any(|r| r.smtp_frame == Some("data"));
        frames.inspect_stream = rules.smtp().any(|r| r.smtp_frame == Some("stream"));
        frames.inspect_response = rules.smtp().any(|r| r.smtp_frame == Some("response_line"));
        frames.server_probe = replay.probes.smtp.accepts(flow);
        // A response group can keep a completed transaction until the
        // next inspection in that direction. A following QUIT does not
        // allocate a new transaction and can still refer to the old one.
        frames.reply_group = (settings.frames || settings.commands) && !replay.inline &&
            rules.tcp_group(flow.ports[1], true);
        let client_first = reverse && flow.streams[0].as_ref().is_some_and(|s| !s.pending().is_empty());
        let hooks = rules.smtp().any(|r| r.header.smtp && r.plain_hook());
        Box::new(State { hooks, frames, client_first, settings,
            file_hashes: crate::rules::FileHashes::for_rules(rules.smtp().filter(|r| r.header.smtp)),
            ..Default::default() })
    });
    let dir = usize::from(reverse);
    // The first FIN advances the sender's inspection cursor. A
    // second FIN after the peer closed does not revisit the request.
    if !reverse && (!packet.payload.is_empty() || packet.header[13] & 4 != 0 ||
            packet.header[13] & 1 != 0 && flow.flags[1] & 1 == 0) {
        // A reset or new client data can inspect an outstanding
        // request hook. A FIN alone only moves the stream cursor.
        state.hook_pending[dir] |= state.final_inspection.pending(dir) && state.progress[dir] == 2 &&
            (packet.header[13] & 4 != 0 || !packet.payload.is_empty());
        state.final_inspection.inspect(dir);
    }
    if reverse && packet.header[13] & 5 != 0 && flow.flags[0] & 5 == 0 {
        state.frames.server_closed_first = true;
    }
    let [request_offset, reply_offset] = state.frames.offset;
    let had_request_frames = state.has_request_frames();
    state.frames.client_known = state.request_probe.is_some();
    let mut exhausted_response = false;
    let mut gap = false;
    let active = !state.stopped;
    if active {
        if state.frames.inspect_stream {
            flow.streams[dir].get_or_insert_with(|| Box::new(replay.budget.stream()));
            for stream in flow.streams.iter_mut().flatten() {
                stream.observe("smtp", replay, rules.rules);
            }
        }
        // A 220 banner is ambiguous until the client identifies SMTP.
        // Passive parsing consumes it on ACK. Inline parsing must first
        // replay any server bytes buffered during protocol detection.
        if replay_greeting {
            if let Some(stream) = &mut flow.streams[1] {
                if stream.pending().starts_with(b"220") {
                    stream.feed(None, |data| state.feed(1, data));
                }
            }
        }
        let share = flow.borrow_inline(replay, dir) && !state.client_first &&
            !state.settings.tracks_frames() && (dir == 1 || !state.at_depth);
        flow.streams[dir].get_or_insert_with(|| Box::new(replay.budget.stream()))
            .accept_delivery(flow.raw.as_deref(), dir, packet, share);
        if dir == 0 && !state.at_depth && state.in_data && flow.streams[dir].as_ref().is_some_and(|s| s.at_depth()) {
            // The reassembly limit applies independently to each direction.
            // Keep accepting replies while the truncated request is pending.
            state.at_depth = true;
        }
        // A reset ends the sender's stream. Its ACK does not deliver
        // a pending response through the passive detection window.
        let reset_probe = packet.header[13] & 4 != 0 && state.frames.offset[1] == 0 &&
            state.request_probe == Some(true);
        let inspect = if replay.inline || reset_probe { dir } else { 1 - dir };
        if (!state.at_depth || inspect == 1) && (replay.inline || packet.header[13] & 16 != 0) {
            let ack = (!replay.inline && !reset_probe)
                .then(|| u32::from_be_bytes(packet.header[8..12].try_into().unwrap()));
            // Replay a previously unrecognized client prefix once the
            // acknowledged banner selects the SMTP parser.
            if state.client_first && inspect == 1 && flow.streams[1].as_ref().is_some_and(|s|
                    s.pending()[..s.available(ack)].contains(&b'\n')) {
                state.client_first = false;
                if let Some(stream) = &mut flow.streams[0] {
                    stream.feed(None, |data| state.feed(0, data));
                    state.replayed_request = state.hook_pending[0];
                }
            }
            if let Some(stream) = &mut flow.streams[inspect] {
                stream.feed_delivery(flow.raw.as_deref(), inspect, ack, |data| {
                    if state.client_first && inspect == 0 { return 0 }
                    if inspect == 0 && state.request_probe.is_none() &&
                            matches!(data, [22, 3, 0..=4, _, _, 1, ..]) {
                        flow.detection.tls_request_to_smtp();
                    }
                    // Without a matching client greeting, the other
                    // request probes can still match up to byte 17.
                    if inspect == 0 && state.request_probe.is_none() && data.len() < 17 &&
                            !request_pattern(data, true) {
                        return 0
                    }
                    exhausted_response = inspect == 1 && state.exhausted_response(data);
                    state.receive(inspect, data)
                });
                // SMTP cannot reconstruct the current command or MIME
                // part across a confirmed hole. A retransmission may
                // still fill it until the peer acknowledges the gap.
                if !state.stopped && stream.delivery_gap(flow.raw.as_deref(), inspect, ack,
                        flow.progress[1 - inspect].last_ack()) {
                    flow.gap[inspect] = true;
                    gap = true;
                    state.stopped = true;
                    for side in flow.streams.iter_mut().flatten() { side.stop(); }
                    flow.trigger_raw(inspect);
                }
            }
        }
    }
    // Passive delivery on an ACK can complete the response while
    // inspecting a request packet. A reset on that same side cannot
    // release the response group. Inline completion runs on the reply.
    if !replay.inline { state.final_inspection.inspect(dir); }
    if std::mem::take(&mut state.request_complete) {
        state.policy_complete = replay.firewall && reverse;
        state.final_inspection = crate::rules::FinalInspection::complete(rules, flow.ports[1], dir);
    }
    if !replay.inline && flow.flags.iter().all(|f| f & 5 == 1) &&
            packet.header[13] & 1 == 0 && state.started && !state.in_data && state.frames.offset[1] != 0 {
        // A final TCP ACK can flush the transaction log without
        // advancing parser progress. If response detection still
        // owns the prefix, the logger waits for its timeout instead.
        state.closed = true;
    }
    if gap || active && state.parser_error(flow) {
        if gap { counts.smtp_gaps += 1; } else { counts.smtp_errors += 1; }
        // Count identification before the verdict, even if the
        // first command failed to allocate a transaction. An inline
        // drop can prevent all further parser and EOF deliveries.
        if state.started || state.request_probe == Some(true) {
            flow.detection.count_pending(counts);
        }
        if state.started { flow.transactions = state.id as u64 + 1; }
        flow.parser_failure(counts, "smtp");
    }
    if state.in_data && state.entity.filename.is_some() {
        let partial = if state.partial_boundary() { &[][..] } else { &state.partial };
        if let Some(db) = &state.settings.file_magic {
            state.entity.identify(db, partial);
        }
        if dir == 0 && state.settings.inspect_file_data {
            state.entity.inspect(partial, state.settings.inspect_min, state.settings.inspect_window);
        }
    }
    if request_offset != state.frames.offset[0] && state.file_ready() {
        state.request_inspection[0] = true;
    }
    // Passive detection scans acknowledged raw bytes on commands,
    // completed replies and file boundaries, independently of MIME parsing.
    for (side, requested) in std::mem::take(&mut state.request_inspection).into_iter().enumerate() {
        if requested {
            flow.trigger_raw(side);
        }
    }
    if replay.inline && packet.header[13] & 16 != 0 {
        if let Some(isn) = flow.progress[1 - dir].isn() {
            let ack = u32::from_be_bytes(packet.header[8..12].try_into().unwrap());
            let offset = ack.wrapping_sub(isn.wrapping_add(1));
            if offset < (1 << 31) {
                let seen = &mut state.frames.acknowledged[1 - dir];
                *seen = (*seen).max(offset as usize);
            }
        }
    }
    // Overlapping inline packets can carry bytes already delivered to
    // the response parser. They do not release the shared frame list.
    let reply_update = if replay.inline { state.frames.offset[1] != reply_offset }
        else { !packet.payload.is_empty() };
    state.update_reply_hold(!had_request_frames && state.has_request_frames(), reverse, reply_update);
    state.frames.payload[dir] |= !packet.payload.is_empty();
    state.frames.active = !packet.payload.is_empty();
    state.frames.reset = packet.header[13] & 4 != 0;
    state.frames.final_ack = !state.frames.acknowledged_close && packet.header[13] & 0x17 == 0x10 &&
        flow.flags.iter().all(|f| f & 5 == 1);
    if replay.inline && state.frames.final_ack && !reverse && state.progress[0] == 2 {
        state.hook_pending[0] = true;
    }
    state.frames.acknowledged_close |= replay.inline && state.frames.final_ack;
    if state.starttls && flow.detection.upgrading() {
        state.anomaly("FAILED_PROTOCOL_CHANGE");
        state.starttls = false;
    }
    if state.starttls {
        // Keep the failed banner probe visible to the last SMTP
        // alerts. Switching parsers resets directional detection.
        if !state.greeted { flow.detection.fail_response(); }
        state.hook_pending = [true; 2];
        for peer in [true, false] {
            if let Some((fw, _, _)) = input.firewall {
                flow.smtp = Some(state);
                fw.change_filter(flow, input, peer, counts, output, |flow, end, side, counts, output| {
                    fw.application(flow, end, side, counts, output)
                })?;
                state = flow.smtp.take().unwrap();
            }
            if peer {
                flow.with_protocol_flush(|flow| state.inspect(flow, None, rules, counts, output))?;
                output.complete_packet()?;
            }
        }
        counts.smtp_tx += flow.transactions;
        if flow.firewall.blocked {
            // The switch has closed SMTP even if the final transaction
            // policy prevents a new probe. Settle its pending counter
            // while retaining the old protocol for the flow record.
            flow.detection.count_pending(counts);
            flow.detection.expect_tls();
        } else {
            flow.transactions = 0;
            flow.detection.starttls(crate::app_proto::App::Smtp, counts);
            if !state.greeted { flow.detection.fail_request(); }
        }
        if !state.greeted && (!replay.firewall || flow.firewall.blocked) {
            output.packet_anomaly(flow, counts.packets, reverse, "smtp", "APPLAYER_DETECT_PROTOCOL_ONLY_ONE_DIRECTION")?;
        }
    } else {
        // A numeric banner needs an end of line to identify the
        // response protocol. The opposite probe can still select SMTP.
        let request = flow.progress[0].detection_bytes(&flow.progress[1], replay.inline);
        let invalid_response = state.request_probe == Some(true) && !flow.detection.failed_response() &&
            (exhausted_response || state.truncated_banner ||
             state.frames.offset[1] == 0 && flow.streams[1].as_ref().is_some_and(|s|
                s.pending().starts_with(b"220") && !s.pending().contains(&b'\n') && s.pending().len() >= 10));
        let invalid_request = state.request_probe == Some(false) && !flow.detection.failed_request() &&
            !flow.detection.smtp_mismatch() && (state.greeted || state.stopped) && request >= 17;
        if invalid_response || invalid_request {
            if invalid_response { flow.detection.fail_response(); }
            else { flow.detection.fail_request(); }
            output.packet_anomaly(flow, counts.packets, reverse, "smtp", "APPLAYER_DETECT_PROTOCOL_ONLY_ONE_DIRECTION")?;
        }
        if active && state.stopped && !replay.inline && state.replayed_request && !state.frames.payload[0] {
            // A failed greeting can replay an earlier, unacknowledged
            // request. Its frame list is published on the next packet.
            state.frames.abandoned = true;
        } else if !state.frames.abandoned || dir == 0 {
            state.inspect_frames(flow, Some((dir, counts.packets)), rules, counts, output)?;
            // A parser error disables subsequent application delivery.
            state.frames.disabled |= state.stopped && !state.at_depth;
            if state.frames.disabled && state.frames.inspect_stream {
                for stream in flow.streams.iter_mut().flatten() { stream.take_frame(); }
            }
        }
        // The last inline frame alert sees the file while it's still
        // open. Truncate it before transaction and file logging.
        if state.at_depth || gap { state.truncate_part(); }
        state.policy_update = state.hook_pending[dir];
        flow.smtp = Some(state);
    }
    Ok(())
}

// Reassembly can reject a reset after a FIN. Previously parsed frames
// are still delivered in that direction without accepting any new bytes.
pub(crate) fn reset_frames(flow: &mut Flow, reverse: bool, rules: Selection<'_>, counts: &mut Stats,
        output: &mut impl Sink) -> io::Result<()> {
    let Some(mut state) = flow.smtp.take() else { return Ok(()) };
    state.frames.reset = true;
    state.frames.rejected = true;
    let result = state.inspect_frames(flow, Some((usize::from(reverse), counts.packets)), rules, counts, output);
    state.frames.rejected = false;
    flow.smtp = Some(state);
    result
}

// Complete raw stream detection before logging files and transactions.
pub(crate) fn flush(flow: &mut Flow, output: &mut impl Sink) -> io::Result<()> {
    if let Some(mut state) = flow.smtp.take() {
        for tx in &mut state.previous {
            if let Some(delivery) = tx.pending_log.take() {
                tx.log_transaction(flow, Some(delivery), output)?;
            }
        }
        state.previous.retain(|tx| tx.pending() || state.frames.pending_response(tx));
        if let Some(delivery) = state.pending_log.take() {
            state.log_transaction(flow, Some(delivery), output)?;
        }
        flow.smtp = Some(state);
    }
    Ok(())
}

pub(crate) fn inspect_transactions(flow: &mut Flow, reverse: bool, rules: Selection<'_>,
                counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
    if let Some(mut state) = flow.smtp.take() {
        state.transactions(flow, Some((usize::from(reverse), counts.packets)), rules, counts, output)?;
        flow.smtp = Some(state);
    }
    Ok(())
}

fn drain_side(state: &mut State, flow: &mut Flow, counts: &mut Stats, dir: usize) {
    if state.stopped || dir == 0 && state.at_depth { return }
    if let Some(stream) = &mut flow.streams[dir] {
        if dir == 0 && !state.started && state.greeted && !state.settings.inline {
            state.frames.request_at_eof = true;
        }
        if dir == 1 { state.eof_replies = Some(state.anomalies.len()); }
        // An open capture or a client reset leaves a short response
        // with the probe. Inline only gets another delivery when the
        // server initiated the close.
        let response_eof = dir == 1 && flow.tcp_state == "closed" && flow.flags[1] & 5 != 0 &&
            (!state.settings.inline || state.frames.server_closed_first);
        stream.feed(None, |data| {
            if dir == 1 && state.request_probe == Some(true) && state.exhausted_response(data) {
                state.exhausted_at_eof = true;
            }
            if response_eof && state.request_probe == Some(true) {
                state.feed(dir, data)
            } else {
                state.receive(dir, data)
            }
        });
        // Retain the EOF notification for the next direction's
        // stream log, even when there is no raw rule group.
        flow.session.raw_requested[dir] |= state.request_inspection[dir];
        if state.parser_error(flow) {
            counts.smtp_errors += 1;
            flow.parser_failure(counts, "smtp");
        }
    }
    if state.started { flow.transactions = state.id as u64 + 1; }
}

pub(crate) fn drain(flow: &mut Flow, counts: &mut Stats) {
    if let Some(mut state) = flow.smtp.take() {
        drain_side(&mut state, flow, counts, 0);
        drain_side(&mut state, flow, counts, 1);
        state.drained = true;
        flow.smtp = Some(state);
    }
}

pub(crate) fn finish(flow: &mut Flow, rules: Selection<'_>, counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
    if flow.action == Some(crate::rules::Action::Drop) { return Ok(()) }
    if let Some(mut state) = flow.smtp.take() {
        if !state.drained { drain_side(&mut state, flow, counts, 0); }
        if state.hooks {
            state.hook_pending[0] = true;
            for tx in &mut state.previous { tx.hook_pending[0] = true; }
            state.inspect_hooks(flow, 0, None, rules, counts, output)?;
        }
        if !state.drained { drain_side(&mut state, flow, counts, 1); }
        state.drained = true;
        state.truncate_part();
        // At EOF the inspection engine revisits every unfinished
        // direction that had stream input, including shutdown after FIN.
        let server = state.frames.payload[1] || state.frames.offset[1] != 0 ||
            state.settings.inline && flow.flags[1] & 5 != 0;
        state.hook_pending = [false, server];
        for tx in &mut state.previous { tx.hook_pending = [false, server]; }
        state.inspect(flow, None, rules, counts, output)?;
        flow.smtp = Some(state);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mime_scheme_defaults_distinguish_empty_and_absent_lists() {
        let settings = |mime: &str| Settings::load(&crate::config::from_yaml(&format!(
            "app-layer: {{protocols: {{smtp: {{mime: {{{mime}}}}}}}}}")));
        assert!(Settings::load(&Default::default()).schemes.is_empty());
        assert_eq!(settings("").schemes, [b"http://"]);
        assert!(settings("extract-urls-schemes: []").schemes.is_empty());
        assert!(settings("extract-urls: OFF").schemes.is_empty());
        let config = settings("log-url-scheme: ON, body-md5: 1, header-value-depth: 0x10, \
            extract-urls-schemes: ['https://', b, c, d, e, f, g, h, i, j, mail]");
        assert!(config.keep_scheme && config.body_md5);
        assert_eq!(config.header_depth, 16);
        assert_eq!(config.schemes[0], b"https://");
        assert_eq!(config.schemes[10], b"mail://");
        assert_eq!(settings("header-value-depth: 010").header_depth, 8);
    }

    #[test]
    fn pending_reply_uses_the_configured_detection_depth() {
        for midstream in [false, true] {
            let settings = Settings::load(&BTreeMap::from([("stream.midstream".into(), midstream.to_string())]));
            let mut state = State { settings, ..Default::default() };
            state.receive(0, b"EHLO
RSET
STARTTLS
");
            assert_eq!(state.receive(1, b"250
250
"), 0);
            let replies = b"250
250
220
";
            assert_eq!(state.receive(1, replies), if midstream { 0 } else { replies.len() });
            assert_eq!(state.starttls, !midstream);
        }
    }

    #[test]
    fn partial_delimiter_is_not_attachment_data() {
        let mut state = State { boundaries: vec![b"--part".to_vec()], ..Default::default() };
        state.entity.filename = Some("example".into());
        state.entity.encoding = b"quoted-printable".to_vec();
        state.entity.append(b"abc");
        state.entity.append(b"");
        state.partial = b"--pa".to_vec();
        assert_eq!(state.open_file(), Some(("example", 5)));
        state.partial = b"--part--\r".to_vec();
        assert_eq!(state.open_file(), Some(("example", 5)));
        state.partial = b"--page".to_vec();
        assert_eq!(state.open_file(), Some(("example", 13)));
    }

    #[test]
    fn interrupted_attachment_closes_once_without_a_final_line_break() {
        let mut state = State::default();
        state.entity.filename = Some("report.txt".into());
        state.entity.encoding = b"quoted-printable".to_vec();
        state.entity.append(b"first");
        state.partial = b"last=20line".to_vec();
        state.truncate_part();
        state.truncate_part();
        assert_eq!(state.files.len(), 1);
        assert!(state.files[0].truncated);
        assert_eq!(state.files[0].data, b"first\r\nlast line");
    }

    #[test]
    fn truncated_attachment_keeps_complete_base64_quartets() {
        let mut state = State::default();
        state.entity.filename = Some("report.txt".into());
        state.entity.encoding = b"base64".to_vec();
        state.entity.append(b"YW");
        state.partial = b"JjZA".to_vec();
        state.truncate_part();
        assert_eq!(state.files.len(), 1);
        assert!(state.files[0].truncated);
        assert_eq!(state.files[0].data, b"abc");
    }

    #[test]
    fn mime_header_cap_preserves_first_values_and_resets_for_each_section() {
        let mut settings = Settings::load(&BTreeMap::new());
        settings.mime_list = true;
        let mut state = State { in_headers: true, settings, ..Default::default() };
        for _ in 0..MAX_MIME_HEADERS { state.message(b"X-Test: header", b"\r\n"); }
        assert_eq!(state.mime_fields.len(), MAX_MIME_HEADERS);
        assert!(state.events.is_empty());
        state.message(b"X-Dropped: extra", b"\r\n");
        state.message(b" extension", b"\r\n");
        assert_eq!(state.mime_fields.last().unwrap().1, b"header");
        state.message(b"Subject: retained", b"\r\n");
        state.message(b"SUBJECT: ignored", b"\r\n");
        state.message(b"Content-Type: multipart/mixed; boundary=b", b"\r\n");
        state.message(b"", b"\r\n");
        assert_eq!(state.headers["subject"], [b"retained"]);
        assert_eq!(state.mime_fields.len(), MAX_MIME_HEADERS + 2);
        state.message(b"--b", b"\r\n");
        state.message(b"X-Next: first", b"\r\n");
        assert_eq!(state.mime_fields.len(), 1);
        assert_eq!(state.mime_fields[0].1, b"first");
        assert_eq!(state.anomalies, ["MIME_MAX_HEADERS"]);
    }

    #[test]
    fn attachment_urls_use_decoded_content_and_leave_file_data_intact() {
        let mut state = State { settings: Settings::load(&BTreeMap::new()), ..Default::default() };
        state.settings.schemes = vec![b"http://".to_vec()];
        state.settings.keep_scheme = false;
        state.entity.filename = Some("note.txt".into());
        state.entity.encoding = b"quoted-printable".to_vec();
        state.message(b"See http=3A//example.test/fi=", b"\r\n");
        state.message(b"le now", b"\r\n");
        state.finish_part();
        assert_eq!(state.headers["url"], [b"example.test/file"]);
        assert_eq!(state.files[0].data, b"See http://example.test/file now\r\n");
    }

    #[test]
    fn urls_span_decoded_lines_but_not_parts() {
        let mut state = State { settings: Settings::load(&BTreeMap::new()), ..Default::default() };
        state.settings.schemes = vec![b"http://".to_vec()];
        state.settings.keep_scheme = false;
        state.entity.encoding = b"base64".to_vec();
        state.message(b"aHR0cDovL2V4", b"\r\n");
        assert!(!state.headers.contains_key("url"));
        state.message(b"YW1wbGUudGVzdC9hIA==", b"\r\n");
        state.message(b".", b"\r\n");
        assert_eq!(state.headers["url"], [b"example.test/a"]);
        state.url_input(b"http://split.", &[]);
        state.finish_part();
        state.url_input(b"test/ ", b"\r\n");
        assert_eq!(state.headers["url"].len(), 1);
    }

    #[test]
    fn mime_caps_raise_once_and_keep_parsing() {
        let mut state = State { in_headers: true, settings: Settings::load(&BTreeMap::new()), ..Default::default() };
        state.settings.schemes = vec![b"http://".to_vec()];
        for _ in 0..MAX_MIME_URLS { state.urls(b"http://example.test/"); }
        assert!(state.events.is_empty());
        for _ in 0..2 { state.urls(b"http://extra.test/"); }
        assert_eq!(state.headers["url"].len(), MAX_MIME_URLS);
        for _ in 0..MAX_MIME_ATTACHMENTS + 2 {
            state.message(b"Content-Disposition: attachment; filename=part.txt", b"\r\n");
            state.finish_header();
            assert_eq!(state.pending_name.take().as_deref(), Some("part.txt"));
        }
        assert_eq!(state.attachments.len(), MAX_MIME_ATTACHMENTS);
        for i in 0..MAX_MIME_BOUNDARIES + 2 {
            state.in_headers = true;
            state.message(format!("Content-Type: multipart/mixed; boundary=b{i}").as_bytes(), b"\r\n");
            state.message(b"", b"\r\n");
        }
        assert_eq!(state.boundaries.len(), MAX_MIME_BOUNDARIES);
        assert_eq!(state.anomalies.iter().filter(|n| **n == "MIME_MAX_ATTACHMENTS").count(), 1);
        assert_eq!(state.anomalies.iter().filter(|n| **n == "MIME_MAX_BOUNDARIES").count(), 1);
        assert_eq!(state.anomalies.iter().filter(|n| **n == "MIME_MAX_URLS").count(), 1);
    }

    #[test]
    fn mime_attachment_name_waits_for_last_continuation() {
        let mut state = State { in_headers: true, settings: Settings::load(&BTreeMap::new()), ..Default::default() };
        state.message(b"Content-Disposition: attachment;", b"
");
        state.message(b" filename=first.txt", b"
");
        assert!(state.attachments.is_empty());
        state.message(b"Content-Type: text/plain; name=second.txt", b"
");
        assert_eq!(state.attachments, ["first.txt"]);
        assert!(state.entity.filename.is_none());
        state.message(b"", b"
");
        assert_eq!(state.attachments, ["first.txt"]);
        assert_eq!(state.entity.filename.as_deref(), Some("first.txt"));
    }

    #[test]
    fn file_store_tracks_sids_separately_from_scope() {
        for (args, file, tx, flow) in [
            ("response,file", true, false, false),
            ("response,tx", false, false, false),
            ("request,tx", false, true, false),
            ("both,ssn", false, true, true),
        ] {
            let mut state = State::default();
            state.entity.filename = Some("report.txt".into());
            let rule = Rule::parse(&format!(r#"alert smtp any any -> any any (fileext:"txt"; filestore:{args}; sid:7;)"#)).unwrap();
            assert!(state.select_files(&rule, true));
            assert_eq!(state.open_selection.sids, [7]);
            state.finish_part();
            assert!(state.open_selection.sids.is_empty());
            assert!(state.select_files(&rule, true));
            assert_eq!(state.files[0].selection.sids, [7]);
            assert_eq!(state.file_pending(0, false), file);
            assert_eq!(state.store_tx, tx);
            assert_eq!(state.store_flow, flow);
            state.next();
            assert!(!state.store_tx);
            assert_eq!(state.store_flow, flow);
        }
    }

    #[test]
    fn file_store_applies_name_and_size_to_one_attachment() {
        let mut state = State::default();
        for (name, bytes) in [("a.txt", b"one".as_slice()), ("b.txt", b"four")] {
            state.files.push(crate::mail_part::File::new(name.into(), bytes.to_vec(), false));
        }
        let rule = Rule::parse(r#"alert smtp any any -> any any (filename:"a.txt"; filesize:4; filestore; sid:2;)"#).unwrap();
        assert!(!state.select_files(&rule, true));
        let rule = Rule::parse(r#"alert smtp any any -> any any (filename:"a.txt"; filesize:3; filestore; sid:3;)"#).unwrap();
        assert!(state.select_files(&rule, true));
        assert!(state.file_pending(0, false));
        assert!(!state.file_pending(1, false));
    }

    #[test]
    fn test_truncated_header_value_only_at_the_processing_cut() {
        let mut state = State { in_headers: true, settings: Settings::load(&BTreeMap::new()), ..Default::default() };
        let mut fold = vec![b' '; 1];
        fold.extend([b'a'; 1024]);
        state.message(b"Content-Type:", b"\r\n");
        for _ in 0..63 { state.message(&fold, b"\r\n"); }
        assert_eq!(state.anomalies, ["MIME_LONG_HEADER_VALUE"]);
        state.message(&fold, b"\r\n");
        assert_eq!(state.anomalies.len(), 1);
        assert_eq!(state.entity.content_type.len(), 65536);
        state.message(b" b", b"\r\n");
        assert_eq!(state.anomalies, ["MIME_LONG_HEADER_VALUE", "MIME_TRUNCATED_HEADER_VALUE"]);
        state.message(&fold, b"\r\n");
        assert_eq!(state.anomalies.len(), 2);
        assert_eq!(state.entity.content_type.len(), 65536);
    }

    #[test]
    fn test_truncated_header_value_not_for_stored_only_headers() {
        let mut state = State { in_headers: true, settings: Settings::load(&BTreeMap::new()), ..Default::default() };
        state.message(b"Subject:", b"\r\n");
        let mut fold = vec![b' '; 1];
        fold.extend([b'a'; 1024]);
        for _ in 0..80 { state.message(&fold, b"\r\n"); }
        assert_eq!(state.anomalies, ["MIME_LONG_HEADER_VALUE"]);
        assert_eq!(state.headers["subject"][0].len(), state.settings.header_depth);
    }

    #[test]
    fn body_warnings_only_count_new_bytes() {
        let mut state = State { in_data: true, ..Default::default() };
        let bytes = vec![b'a'; 2500];
        state.body_warnings(&bytes[..1800], 900);
        assert!(state.anomalies.is_empty());
        state.body_warnings(&bytes, 900);
        assert_eq!(state.anomalies, ["MIME_LONG_LINE"]);
        state.anomalies.clear();
        state.body_warnings(&bytes, 900);
        assert_eq!(state.anomalies, ["MIME_LONG_LINE"]);
        state.anomalies.clear();
        state.body_warnings(b"end", bytes.len());
        assert!(state.anomalies.is_empty());
    }

    #[test]
    fn mime_owns_partial_body_but_waits_for_split_delimiters() {
        let mut state = State { in_data: true, ..Default::default() };
        state.boundaries.push(b"--part".to_vec());
        state.entity.filename = Some("note.txt".into());
        assert_eq!(state.receive(0, b"--pa"), 0);
        assert_eq!(state.receive(0, b"--pass"), 6);
        assert_eq!(state.receive(0, b"ed\r"), 3);
        assert_eq!(state.partial, b"--passed\r");
        assert_eq!(state.receive(0, b"\nnext"), 5);
        // Once the possible boundary is complete, the following body
        // fragment belongs to MIME immediately.
        assert!(state.partial.is_empty());
        assert_eq!(state.frames.offset[0], 14);
        assert_eq!(state.entity.finish().1, b"--passed\r\nnext");
    }

    #[test]
    fn mime_split_soft_break_keeps_the_new_delivery_lf() {
        for (held, expected) in [(&b"abc=\r"[..], &b"abc\nxyz\r\n"[..]), (&b"abc"[..], &b"abcxyz\r\n"[..])] {
            let mut state = State { in_data: true, ..Default::default() };
            state.entity.filename = Some("note.txt".into());
            state.entity.encoding = b"quoted-printable".to_vec();
            let rest = &b"abc=\r\nxyz\r\n"[held.len()..];
            assert_eq!(state.receive(0, held), held.len());
            assert_eq!(state.receive(0, rest), rest.len());
            assert_eq!(state.entity.finish().1, expected);
        }
    }

    #[test]
    fn transfer_warnings_depend_on_the_mime_entity() {
        let mut state = State { in_headers: true, settings: Settings::load(&BTreeMap::new()), ..Default::default() };
        for len in [75, 76] { state.message(&[vec![b'X'; len], b": test".to_vec()].concat(), b"\r\n"); }
        state.message(b"Content-Transfer-Encoding: quoted-printable", b"\r\n");
        state.message(b"", b"\r\n");
        // A text body goes through URL extraction without QP decoding.
        state.message(b"bad=xy", b"\r\n");
        state.body_warnings(&[b'x'; 77], 0);
        assert_eq!(state.anomalies, ["MIME_LONG_HEADER_NAME"]);
        state.entity.filename = Some("note.txt".into());
        state.message(b"bad=xy", b"\r\n");
        assert_eq!(state.anomalies, ["MIME_LONG_HEADER_NAME", "MIME_INVALID_QP"]);
    }

    #[test]
    fn encoded_line_warnings_repeat_in_the_same_delivery() {
        let mut state = State { in_data: true, started: true, greeted: true, ..Default::default() };
        state.entity.encoding = b"quoted-printable".to_vec();
        state.entity.filename = Some("note.txt".into());
        let mut lines = vec![b'x'; 77];
        lines.extend_from_slice(b"\r\n");
        let data = lines.repeat(3);
        assert_eq!(state.feed(0, &data), data.len());
        assert_eq!(state.anomalies, ["MIME_LONG_ENC_LINE"; 3]);
    }

    #[test]
    fn file_tracker_limits_delivered_window() {
        let settings = Settings::load(&BTreeMap::from([
            ("app-layer.protocols.smtp.inspected-tracker.content-limit".into(), "1kb".into()),
            ("app-layer.protocols.smtp.inspected-tracker.content-inspect-min-size".into(), "2kb".into()),
            ("app-layer.protocols.smtp.inspected-tracker.content-inspect-window".into(), "128".into()),
        ]));
        assert_eq!((settings.inspect_min, settings.inspect_window), (1024, 128));
    }

    #[test]
    fn command_probe_distinguishes_quit_on_ftp_ports() {
        assert!(!request_pattern(b"HE", true));
        assert!(request_pattern(b"ehlo", false));
        assert!(request_pattern(b"QUIT", true));
        assert!(!request_pattern(b"QUIT", false));
    }

    #[test]
    fn server_probe_waits_for_a_complete_banner() {
        let mut state = State::default();
        assert!(!state.identified(true));
        assert_eq!(state.receive(1, b"220 m"), 0);
        assert!(!state.identified(true));
        let line = b"220 mail.example.com ready\r\n";
        assert_eq!(state.receive(1, line), line.len());
        assert!(state.identified(true));
        assert!(!state.identified(false));
        let mut invalid = State::default();
        assert_eq!(invalid.receive(1, b"220 \n"), 5);
        assert!(!invalid.identified(true));
    }

    #[test]
    fn smtp_probe_completion_is_directional() {
        let mut state = State::default();
        state.feed(1, b"220 mail.example.com ready\r\n");
        assert!(!state.awaiting_probe(1));
        assert!(state.awaiting_probe(0));
        state.feed(0, b"RSET\r\n");
        assert!(state.awaiting_probe(0));

        let mut state = State::default();
        state.feed(0, b"EHLO local\r\n");
        assert!(!state.awaiting_probe(0));
        assert!(state.awaiting_probe(1));
        state.receive(1, b"250");
        assert!(state.awaiting_probe(1));
        state.receive(1, b"250 OK\r\n");
        assert!(!state.awaiting_probe(1));
    }

    #[test]
    fn exhausted_server_probe_waits_for_client_identification() {
        let mut state = State::default();
        assert_eq!(state.receive(1, b"220 mail.example.com"), 0);
        let line = b"220 mail.example.com ready\r\n";
        assert_eq!(state.receive(1, line), 0);
        assert!(!state.identified(true));
        state.receive(0, b"EHLO local\r\n");
        assert!(state.identified(true));
        assert_eq!(state.receive(1, line), line.len());
    }

    #[test]
    fn overlong_banner_does_not_confuse_a_following_command_with_a_reply() {
        let mut state = State::default();
        let mut banner = b"220 ".to_vec();
        banner.resize(5000, b'b');
        assert_eq!(state.feed(1, &banner), 5000);
        assert_eq!(state.frames.offset[1], 5000);
        assert!(state.truncated_banner);
        state.feed(0, b"EHLO example.org\r\n");
        state.feed(1, b"250 ok\r\n");
        assert_eq!(state.anomalies, ["INVALID_REPLY"]);
    }

    #[test]
    fn transaction_limit_counts_only_live_envelopes() {
        let mut state = State::default();
        state.settings.max_tx = Some(1);
        state.feed(0, b"EHLO local\r\nMAIL FROM:<a>\r\nRCPT TO:<b>\r\nRSET\r\n");
        state.bits.insert("sender".into());
        state.feed(1, b"250 ok\r\n250 ok\r\n250 ok\r\n250 reset\r\n");
        state.logged = true;
        state.feed(0, b"MAIL FROM:<c>\r\n");
        assert_eq!(state.id, 1);
        assert!(state.bits.is_empty());
        assert_eq!(state.field("smtp.mail_from"), Some(b"<c>".as_slice()));
        assert!(state.field("smtp.rcpt_to").is_none());
        assert_eq!(state.field("smtp.helo"), Some(b"local".as_slice()));
        state.feed(0, b"BDAT 0 LAST\r\nMAIL FROM:<d>\r\n");
        assert!(state.stopped);
    }

    #[test]
    fn a_complete_request_advances_independently_of_its_reply() {
        let mut state = State::default();
        state.feed(0, b"MAIL FROM:<a>\r\nBDAT 0 LAST\r\n");
        assert!(state.pending_transaction(0));
        state.settings.request_group = true;
        assert!(!state.pending_transaction(0));
        assert!(state.pending_transaction(1));
        state.settings.tx_logging = true;
        assert!(state.pending_transaction(0));
        state.logged = true;
        assert!(!state.pending_transaction(0));
        assert!(state.pending_transaction(1));
    }

    #[test]
    fn data_frame_needs_a_timeout_even_if_the_request_is_retired() {
        let mut state = State { at_depth: true, in_data: true, ..Default::default() };
        state.settings.request_group = true;
        assert!(state.request_retired());
        assert!(!state.pending_request(0));
        state.settings.data = true;
        assert!(state.pending_request(0));
        assert!(!state.pending_request(1));
        state.frames.disabled = true;
        assert!(!state.pending_request(0));
    }

    #[test]
    fn file_close_updates_raw_depth_only_at_a_mime_boundary() {
        for (end, boundary) in [(&b".\r\n"[..], false), (&b"--part--\r\n"[..], true)] {
            let mut state = State { started: true, in_data: true, ..Default::default() };
            state.settings.inspect_min = 32;
            state.entity.filename = Some("sample".into());
            if boundary { state.boundaries.push(b"--part".to_vec()); }
            state.feed(0, b"abc\r\n");
            state.feed(0, end);
            assert_eq!(state.files.len(), 1);
            assert_eq!(state.raw_depth(0), if boundary { 5 + end.len() } else { 32 });
        }
    }

    #[test]
    fn partial_stream_frame_survives_request_depth() {
        let mut state = State::default();
        state.feed(0, b"MAIL FROM:<a>\r\nBDAT 10 LAST\r\nabc");
        state.settings.request_group = true;
        assert!(state.pending_transaction(0));
        state.at_depth = true;
        assert!(!state.pending_transaction(0));
        state.settings.stream = true;
        assert!(state.pending_transaction(0));
    }

    #[test]
    fn incomplete_chunk_ends_on_early_reply() {
        let mut state = State::default();
        state.feed(0, b"BDAT 123 LAST\r\n");
        state.feed(1, b"503 Need RCPT\r\n");
        state.feed(0, b"RSET\r\n");
        state.feed(1, b"250 Reset\r\n");
        assert_eq!(state.progress, [2, 2]);
        assert_eq!(state.remaining, 0);
    }

    #[test]
    fn chunk_boundaries_and_pipelined_replies() {
        let mut state = State::default();
        state.feed(0, b"MAIL FROM:<a>\r\nBDAT 3\r\nab");
        assert_eq!(state.remaining, 1);
        state.feed(0, b"cBDAT 0 LAST\r\nMAIL FROM:<b>\r\n");
        assert_eq!(state.previous.len(), 1);
        assert_eq!(state.previous[0].sender.as_deref(), Some("<a>"));
        assert_eq!(state.sender.as_deref(), Some("<b>"));
        state.feed(1, b"250 ok\r\n250 chunk\r\n250 final\r\n");
        assert_eq!(state.previous[0].progress, [2, 2]);
        assert_eq!(state.progress, [0, 0]);
        assert_eq!(state.replies.len(), 1);
    }

    #[test]
    fn reset_completes_before_a_queued_upgrade() {
        let mut state = State::default();
        state.feed(0, b"EHLO local\r\nRSET\r\nSTARTTLS\r\n");
        state.feed(1, b"250 OK\r\n250 OK\r\n");
        assert_eq!(state.progress, [2, 2]);
        assert!(state.request_complete);
        assert!(!state.starttls);
        state.feed(1, b"220 Ready\r\n");
        assert!(state.starttls);
    }

    #[test]
    fn zero_transaction_limit_still_allows_the_server_greeting() {
        for value in ["0", "invalid"] {
            let settings = Settings::load(&BTreeMap::from([
                ("app-layer.protocols.smtp.max-tx".into(), value.into())]));
            let mut state = State { settings, ..Default::default() };
            state.feed(1, b"220 Ready\r\n");
            assert!(state.greeted && !state.stopped);
            state.feed(0, b"HELO example.test\r\n");
            assert!(state.stopped && !state.started);
            assert!(!state.failed_before_request());
            assert_eq!(state.request_probe, Some(true));
        }
    }

    #[test]
    fn invalid_response_without_request_has_no_transaction() {
        let mut state = State::default();
        state.feed(1, b"220 Ready\r\n");
        state.feed(1, b"invalid\r\n");
        assert!(state.failed_before_request());
        assert!(state.anomalies.is_empty());
        assert!(!state.unfinished());
    }

    #[test]
    fn first_unmatched_reply_is_the_server_welcome() {
        let mut state = State::default();
        state.feed(0, b"EHLO local\r\n");
        state.feed(1, b"250 OK\r\n");
        assert!(!state.greeted);
        state.feed(1, b"250 OK\r\n");
        assert!(state.greeted);
        assert!(state.anomalies.contains(&"INVALID_REPLY"));
        assert!(!state.stopped);
        let mut normal = State::default();
        normal.feed(1, b"220 Ready\r\n");
        assert!(normal.greeted);
        assert!(normal.anomalies.is_empty());
    }

    #[test]
    fn greeting_resets_only_after_success() {
        let mut state = State::default();
        state.feed(0, b"HELO local\r\nMAIL FROM:<a>\r\nHELO other\r\n");
        state.feed(1, b"250 hi\r\n250 sender\r\n550 no\r\n");
        assert_eq!(state.progress, [0, 0]);
        assert_eq!(state.sender.as_deref(), Some("<a>"));
        state.feed(0, b"HELO local\r\n");
        state.feed(1, b"250 hi\r\n");
        assert_eq!(state.progress, [2, 2]);
    }

    #[test]
    fn folded_header_becomes_visible_only_when_complete() {
        let mut state = State { settings: Settings::load(&BTreeMap::new()), ..Default::default() };
        state.feed(0, b"EHLO local\r\nMAIL FROM:<a>\r\nRCPT TO:<b>\r\nDATA\r\n");
        state.feed(1, b"250 hello\r\n250 sender\r\n250 recipient\r\n354 Continue\r\n");
        state.feed(0, b"From: first\r\n");
        assert_eq!(state.field("from"), None);
        state.feed(0, b" continued\r\n");
        assert_eq!(state.field("from"), None);
        state.feed(0, b"To: recipient\r\n");
        assert_eq!(state.field("from"), None);
        assert_eq!(state.field("to"), None);
        state.feed(0, b"\r\nbody\r\n.\r\n");
        assert_eq!(state.field("from"), Some(b"first continued".as_slice()));
        assert_eq!(state.field("to"), Some(b"recipient".as_slice()));
    }

    #[test]
    fn multiline_reply_and_second_envelope() {
        let mut state = State { settings: Settings::load(&BTreeMap::new()), ..Default::default() };
        assert_eq!(state.feed(0, b"EHLO local\r\nMAIL"), 12);
        state.feed(0, b"MAIL FROM:<a>\r\nRCPT TO:<b>\r\nDATA\r\n");
        assert_eq!(state.progress, [1, 0]);
        state.feed(1, b"250 hello\r\n250 sender\r\n250 recipient\r\n354 Continue\r\n");
        state.feed(0, b"From: first\r\n continued\r\n\r\nbody\r\n.\r\n");
        assert_eq!(state.field("from"), Some(b"first continued".as_slice()));
        state.feed(1, b"250-queued\r\n");
        assert_eq!(state.progress, [2, 1]);
        state.feed(1, b"250 OK\r\n");
        assert_eq!(state.progress, [2, 2]);
        state.feed(0, b"MAIL FROM:<c>\r\n");
        assert_eq!(state.id, 1);
        assert_eq!(state.helo.as_deref(), Some("local"));
        assert!(state.field("from").is_none() && state.recipients.is_empty());
    }
}
