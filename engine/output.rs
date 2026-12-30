use crate::control::{Heartbeat, Log, Signals};
use crate::decode::Protocol;
use crate::driver::{Alert, DropEvent, Sink, Stats, Transaction};
use crate::flow::Flow;
use crate::rules::{Action, Rule};
use anyhow::{ensure, Context, Result};
use chrono::{DateTime, Local, Utc};
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

mod data;
mod debug;
#[cfg(unix)]
mod syslog;
use debug::Location;
mod recycle;
pub(crate) use recycle::Maintenance;

// A shared sink must finish only this thread's packet. Keep the
// identifier without acquiring and releasing a Thread handle at
// every test for pending packet, file or transaction records.
#[inline]
pub(crate) fn thread_id() -> std::thread::ThreadId {
    thread_local! {
        static ID: std::thread::ThreadId = std::thread::current().id();
    }
    ID.with(|id| *id)
}

type SharedSinks = Arc<std::sync::Mutex<Vec<Box<dyn Sink + Send>>>>;

#[derive(Clone, Default)]
pub(crate) struct Files {
    heartbeat: Arc<Heartbeat>,
    ranges: crate::ranges::Shared,
    expectations: crate::ftp::data::Shared,
    sinks: SharedSinks,
    before_pcap: (usize, usize),
    recyclers: Option<Arc<recycle::Recyclers>>,
    counters: Option<Arc<crate::flow::maintenance::Pool>>,
    pub(crate) threaded: bool,
    store: Option<Arc<Store>>,
    packet_logger: bool,
    packet_data: bool,
    thread_stats: bool,
    interface: Option<String>,
    interval: Option<std::time::Duration>,
    tcp_trace: bool,
    alert_debug: bool,
    file_logging: bool,
    file_options: crate::config::outputs::FileOptions,
    tx_logs: crate::driver::TransactionLogs,
    payload_limit: usize,
    streaming: [bool; 2],
}

#[derive(Clone, Default)]
pub struct Origin {
    pub ips: bool,
    pub omit_pcap_count: bool,
    pub live: bool,
    pub iface: Option<String>,
    pub sensor_id: Option<u64>,
}

// File-store v2 limits retained descriptors across all worker outputs.
// At the limit the writer closes a file immediately after the data write.
#[derive(Default)]
struct FileLimit {
    max: u32,
    open: AtomicU32,
}

struct Retained<'a>(&'a FileLimit);

impl Drop for Retained<'_> {
    fn drop(&mut self) {
        self.0.open.fetch_sub(1, Ordering::Relaxed);
    }
}

impl FileLimit {
    fn retain(&self, hits: &mut u64) -> Option<Retained<'_>> {
        if self.max == 0 { return None }
        let mut open = self.open.load(Ordering::Relaxed);
        while open < self.max {
            match self.open.compare_exchange_weak(open, open + 1, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => return Some(Retained(self)),
                Err(actual) => open = actual,
            }
        }
        *hits += 1;
        None
    }
}

struct Store {
    limit: FileLimit,
    depth: Option<usize>,
    force: bool,
    origin: Origin,
    metadata: bool,
    settings: BTreeMap<String, String>,
    dir: PathBuf,
    next: std::sync::atomic::AtomicU64,
}

impl Store {
    fn directory(dir: PathBuf) -> io::Result<PathBuf> {
        std::fs::create_dir_all(&dir)?;
        for index in 0..=u8::MAX {
            std::fs::create_dir_all(dir.join(format!("{index:02x}")))?;
        }
        std::fs::create_dir_all(dir.join("tmp"))?;
        Ok(dir)
    }

    fn write_file_info<const N: usize>(&self, flow: &Flow, files: [Option<crate::ranges::Stored>; N],
            render: impl FnOnce(&mut crate::eve::Writer<&mut Vec<u8>>) -> io::Result<()>) -> io::Result<()> {
        if !self.metadata || !files.iter().flatten().any(|f| f.written) { return Ok(()) }
        let mut bytes = Vec::new();
        render(&mut crate::eve::Writer::new(&mut bytes, &self.settings, "", false, self.origin.clone()))?;
        let mut lines = bytes.split_inclusive(|&b| b == b'\n');
        for file in files {
            let line = lines.next();
            if let Some(file) = file.filter(|f| f.written) {
                let line = line.ok_or_else(|| io::Error::other("missing stored file metadata"))?;
                self.write_info(&hex::encode(file.digest), flow.end.timestamp(), file.id, line)?;
            }
        }
        Ok(())
    }

    fn write_info(&self, hash: &str, timestamp: i64, id: u64, bytes: &[u8]) -> io::Result<()> {
        let dir = self.dir.join(&hash[..2]);
        let path = dir.join(format!("{hash}.{}.{id}.json", timestamp));
        let mut options = std::fs::OpenOptions::new();
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        match options.write(true).create_new(true).open(&path) {
            Ok(mut file) => file.write_all(bytes)?,
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                let info = path.symlink_metadata()?;
                if !info.is_file() || info.len() != bytes.len() as u64 || std::fs::read(path)? != bytes {
                    return Err(err);
                }
            }
            Err(err) => return Err(err),
        }
        Ok(())
    }

    fn reserve(&self) -> u64 {
        self.next.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1
    }

    fn save(&self, id: u64, digest: &[u8; 32], data: &[u8], hits: &mut u64) -> io::Result<u64> {
        let hash = hex::encode(digest);
        let dir = self.dir.join(&hash[..2]);
        std::fs::create_dir_all(&dir)?;
        let path = dir.join(&hash);
        // Only publish complete objects. Concurrent identical attachments
        // may share the same content path but retain distinct EVE file IDs.
        let temp = dir.join(format!(".{hash}.{}.{id}", std::process::id()));
        let mut options = std::fs::OpenOptions::new();
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.write(true).create_new(true).open(&temp)?;
        let retained = self.limit.retain(hits);
        let result = file.write_all(data);
        // Each object arrives as one complete buffer. Only keep the
        // descriptor through publication if a retained slot is available.
        let held = if retained.is_some() { Some(file) } else { drop(file); None };
        let result = result.and_then(|_| std::fs::hard_link(&temp, &path));
        drop(held);
        drop(retained);
        std::fs::remove_file(&temp)?;
        match result {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists &&
                path.symlink_metadata()?.is_file() && std::fs::read(path)? == data => Ok(id),
            other => other.map(|_| id),
        }
    }
}

impl Files {
    pub fn outputs(self, pcap: Option<crate::pcap_log::Worker>) -> Outputs<'static> {
        Outputs { files: self, plugins: Vec::new(), pcap: pcap.map(|worker| worker.start()),
            pending: false, store_hits: 0 }
    }
}

pub struct Outputs<'a> {
    files: Files,
    store_hits: u64,
    pending: bool,
    pcap: Option<crate::pcap_log::Logger>,
    plugins: Vec<Box<dyn Sink + 'a>>,
}

// The reference creates file identification contexts during worker
// initialization, after -T and before any input reaches detection.
fn prepare_magic(config: &BTreeMap<String, String>, path: &str, module: &str, failure: &str) -> Result<()> {
    if !path.is_empty() {
        crate::logging::single_worker(config, &format!("Config: magic: using magic-file {path}"))?;
        if let Err(error) = std::fs::File::open(path) {
            let reason = crate::logging::os_message(&error);
            crate::logging::single_worker(config, &format!("Warning: magic: Error opening file: \"{path}\": {reason}"))?;
            return crate::config::fatal(config, module, failure)
        }
    } else if config.contains_key("magic-file") {
        crate::logging::single_worker(config, "Config: magic: using system default magic-file")?;
    }
    if let Err(error) = suricata_magic::prepare(path) {
        crate::logging::single_worker(config, &format!("Error: magic: {error}"))?;
        return crate::config::fatal(config, module, failure)
    }
    Ok(())
}

pub(crate) fn prepare_rule_magic<'a>(config: &BTreeMap<String, String>,
        rules: impl Iterator<Item = &'a Rule>, firewall: Option<&'a crate::firewall::Firewall>) -> Result<()> {
    let databases = rules.filter_map(|r| r.magic_file.as_deref())
        .chain(firewall.into_iter().flat_map(|fw| fw.magic_databases()))
        .collect::<std::collections::BTreeSet<_>>();
    for path in databases {
        prepare_magic(config, path, "detect", "setting up thread local detect ctx for keyword \"filemagic\" failed")?;
    }
    Ok(())
}

impl<'a> Outputs<'a> {
    pub(crate) fn prepare_magic(&self, config: &BTreeMap<String, String>, control: &crate::control::Control) -> Result<()> {
        prepare_rule_magic(config, control.rules.iter(), control.firewall.as_deref())?;
        // A configured database is opened by each active file logger even
        // without force-magic. Keep the library optional for ordinary
        // logging when neither the database nor identification was requested.
        let Some(path) = config.get("magic-file").or(self.files.file_options.magic.as_ref()) else { return Ok(()) };
        if self.files.file_logging {
            prepare_magic(config, path, "output-tx", "failed to set up file thread data")?;
        }
        if self.files.store.is_some() {
            prepare_magic(config, path, "output-tx", "failed to set up filedata thread data")?;
        }
        Ok(())
    }

    pub(crate) fn heartbeat(&self) -> Arc<Heartbeat> { self.files.heartbeat.clone() }
    pub fn thread_stats(&self) -> bool { self.files.thread_stats }

    pub fn share(&self) -> Option<Files> {
        self.plugins.is_empty().then(|| self.files.clone())
    }

    pub fn open(config: &BTreeMap<String, String>, input: Option<same_file::Handle>,
                signals: &Signals, firewall: bool, origin: Origin,
                extensions: Option<&'a mut crate::observe::OutputPlugins>, heartbeat: Option<Arc<Heartbeat>>) -> Result<Self> {
        signals.eve_types.validate(config)?;
        let (modules, loggers) = match extensions {
            Some(plugins) => (Some(&mut plugins.destinations), plugins.loggers.as_ref()),
            None => (None, None),
        };
        let mut pcap = None;
        let mut before_pcap = (0, 0);
        let mut thread_stats = false;
        let mut threaded_files = false;
        let interval = crate::stats::interval(config);
        let mut packet_logger = false;
        let mut streaming = [false; 2];
        let mut anomaly = false;
        let mut tx_loggers = std::collections::BTreeSet::new();
        let mut dns_notices = crate::dns_eve::VersionNotices::default();
        let mut store = None;
        let mut certs_enabled = false;
        let mut sinks: Vec<Box<dyn Sink + Send>> = Vec::new();
        let mut plugins: Vec<Box<dyn Sink + 'a>> = Vec::new();
        let mut destinations: BTreeMap<_, _> = modules.into_iter().flat_map(|m| m.iter_mut())
            .map(|(prefix, dest)| (prefix.as_str(), dest)).collect();
        let dir = Path::new(config.get("default-log-dir").map_or(".", String::as_str));
        let input = input.map(Arc::new);
        let heartbeat = heartbeat.unwrap_or_else(|| Arc::new(Heartbeat::new(config.get("heartbeat.output-flush-interval"))));
        // The flattened map orders outputs.10 before outputs.2.
        // Restore YAML list order before assigning packet loggers.
        let mut outputs: Vec<_> = config.iter().filter_map(|(key, kind)| {
            let index = key.strip_prefix("outputs.")?.parse::<usize>().ok()?;
            let prefix = format!("{key}.{kind}");
            match config.get(&format!("{prefix}.enabled")).map(String::as_str) {
                Some("false" | "no" | "0") => None,
                _ => Some((index, prefix, kind)),
            }
        }).collect();
        outputs.sort_by_key(|entry| entry.0);
        // Packet headers, including file-store sidecars, share the last
        // enabled EVE sensor ID. Resolve it for this invocation only.
        // Report invalid values at the destination's normal open step.
        let mut origin = origin;
        let mut invalid_sensor = None;
        for (index, prefix, kind) in &outputs {
            if *kind != "eve-log" { continue }
            let Some(value) = config.get(&format!("{prefix}.sensor-id")) else { continue };
            match crate::config::decimal_u64(value) {
                Ok(id) => origin.sensor_id = (id <= i64::MAX as u64).then_some(id),
                Err(error) => {
                    invalid_sensor = Some((*index, value, error));
                    break
                }
            }
        }
        for (index, prefix, kind) in outputs {
            let get = |name: &str| config.get(&format!("{prefix}.{name}")).map(String::as_str);
            let target = crate::control::Target { kind, config, live: origin.live };
            crate::config::outputs::validate_module(config, kind)?;
            if kind == "tls-log" {
                if config.iter().any(|(k, v)| v == "tls-store" && k.strip_prefix("outputs.")
                        .is_some_and(|index| index.parse::<usize>().is_ok())) { continue }
                crate::config::diagnostic(config,
                    "Warning: runmodes: Please use 'tls-store' in YAML to configure TLS storage")?;
            }
            if matches!(kind.as_str(), "tls-store" | "tls-log") &&
                    get("enabled").and_then(crate::config::boolean) == Some(true) {
                ensure!(!certs_enabled, "duplicate tls-store output");
                certs_enabled = true;
                tx_loggers.insert("tls".to_owned());
                let path = dir.join(get("certs-log-dir").unwrap_or(""));
                std::fs::create_dir_all(&path).with_context(|| path.display().to_string())?;
                sinks.push(Box::new(Certificates { path, next: 0, pcap: !origin.omit_pcap_count }));
                continue
            }
            if kind == "file-store" && matches!(get("enabled"), Some("yes" | "true" | "1")) {
                tx_loggers.insert("files".to_owned());
                let version = get("version").and_then(|v| v.parse::<i64>().ok()).unwrap_or(0);
                if version < 2 {
                    crate::config::diagnostic(config, "Warning: output-filestore: File-store v1 has been removed. Please update to file-store v2.")?;
                }
                ensure!(version >= 2 && store.is_none(), "output module \"file-store\": setup failed");
                for (k, v) in config {
                    if k.starts_with(&format!("{prefix}.force-hash.")) {
                        crate::config::validate_hash(v)?;
                    }
                }
                let limit = |key: &str, value: &str| -> Result<u32> {
                    if let Ok(bytes) = crate::config::size::size_u32(value) { return Ok(bytes) }
                    crate::config::size::diagnose(config, value)?;
                    anyhow::bail!("output-filestore: Error parsing file-store.{key} from conf file - {value}.  Killing engine")
                };
                let max = get("max-open-files").map(|v| limit("max-open-files", v)).transpose()?.unwrap_or(0);
                let depth = get("stream-depth").filter(|v| *v != "no")
                    .map(|v| limit("stream-depth", v)).transpose()?.unwrap_or(0) as usize;
                let tcp = crate::flow::byte_size(config.get("stream.reassembly.depth")
                    .map_or("1 MiB", String::as_str))?;
                if depth != 0 && depth <= tcp {
                    crate::config::diagnostic(config, &format!("Warning: output-filestore: file-store.stream-depth value {depth} has no effect since it's less than stream.reassembly.depth value."))?;
                }
                let depth = (depth > tcp).then_some(depth);
                store = Some(Arc::new(Store {
                    limit: FileLimit { max, ..Default::default() },
                    depth,
                    force: get("force-filestore").and_then(crate::config::boolean) == Some(true),
                    origin: origin.clone(),
                    metadata: get("write-fileinfo").and_then(crate::config::boolean) == Some(true),
                    // The sidecar writer uses an empty prefix. Give it
                    // the file-store's own XFF configuration and capture
                    // cursor independently of all eve-log outputs.
                    settings: config.iter().filter_map(|(key, value)| {
                        let name = if key == "runmode" || crate::config::outputs::FileOptions::setting(key) {
                            key.as_str()
                        } else {
                            key.strip_prefix(&prefix).filter(|field| field.starts_with(".xff."))?
                        };
                        Some((name.to_owned(), value.clone()))
                    }).collect(),
                    dir: Store::directory(dir.join(get("dir").unwrap_or("filestore")))
                        .context("output module \"file-store\": setup failed")?,
                    next: Default::default() }));
            }
            if kind == "lua" && matches!(get("enabled"), Some("yes" | "true" | "1")) {
                for script in crate::lua::output::Logger::load(config, &prefix, dir, input.clone(),
                        &signals.output_datasets)? {
                    if let Some(name) = script.transaction_logger() { tx_loggers.insert(name.to_owned()); }
                    packet_logger |= script.packet_logger();
                    streaming[0] |= script.streaming(false);
                    streaming[1] |= script.streaming(true);
                    sinks.push(Box::new(script));
                }
                continue
            }
            if matches!(kind.as_str(), "tcp-data" | "http-body-data") {
                sinks.push(Box::new(data::Data::open(target, get, dir, input.clone(), signals, &heartbeat)?));
                streaming[usize::from(kind == "http-body-data")] = true;
                continue
            }
            if kind == "pcap-log" {
                ensure!(pcap.is_none(), "duplicate pcap-log output");
                let Some(mut logger) = crate::pcap_log::Logger::load(dir, config, index)? else { continue };
                logger.configure(dir, config, input.clone())?;
                before_pcap = (sinks.len(), plugins.len());
                pcap = Some(logger);
                continue;
            }
            if kind == "stats" && matches!(get("enabled"), Some("yes" | "true" | "1" | "on")) {
                let path = dir.join(get("filename").unwrap_or("stats.log"));
                let file = Log::open(path.clone(), input.clone(), signals, get, &heartbeat, target)
                    .with_context(|| path.display().to_string())?;
                if let Some(log) = crate::stats::Log::new(file, config, &prefix) {
                    thread_stats |= log.threads();
                    sinks.push(Box::new(log));
                }
                continue
            }
            #[cfg(unix)]
            if kind == "syslog" {
                let file = Destination::Syslog(syslog::Writer::open(config, get)?);
                sinks.push(Box::new(Text::Lines(Lines::new(file, false, &origin))));
                continue
            }
            let name = match kind.as_str() {
                "eve-log" => "eve.json",
                "fast" => "fast.log",
                "alert-debug" => "alert-debug.log",
                _ => continue,
            };
            let path = dir.join(get("filename").unwrap_or(name));
            if matches!(kind.as_str(), "fast" | "alert-debug") {
                let file = Log::open(path.clone(), input.clone(), signals, get, &heartbeat, target)
                    .with_context(|| path.display().to_string())?;
                let compress = get("ipv6-compress").and_then(crate::config::boolean) == Some(true);
                let output = if kind == "alert-debug" {
                    Text::Debug(debug::Writer::new(file, compress, !origin.omit_pcap_count, origin.ips, config))
                } else {
                    Text::Lines(Lines::new(Destination::Fast(file), compress, &origin))
                };
                sinks.push(Box::new(output));
                continue
            }
            if get("sensor-name").is_some() {
                crate::config::diagnostic(config, "Warning: output-json: Found deprecated eve-log setting \"sensor-name\". Please set sensor-name globally.")?;
            }
            let mode = crate::control::Target::eve_type(get);
            let builtin = crate::control::Target::builtin(mode);
            if mode == "redis" {
                return crate::config::fatal(config, "output-json", "redis JSON output option is not compiled")
            }
            if !builtin && !destinations.contains_key(prefix.as_str()) {
                return crate::config::fatal(config, "output-json", &format!("Invalid JSON output option: {mode}"))
            }
            if get("ipv6-compress").and_then(crate::config::boolean) == Some(true) {
                crate::config::diagnostic(config, "Config: output-json: Will compress IPv6 addresses in EVE output per RFC 5952")?;
            }
            if let Some(value) = get("prefix") {
                crate::config::diagnostic(config, &format!("Info: output-json: Using prefix '{value}' for JSON messages"))?;
            }
            let threaded = get("threaded").and_then(crate::config::boolean) == Some(true);
            if threaded {
                crate::config::diagnostic(config, "Config: output-json: Threaded EVE logging configured")?;
            }
            // EVE opens its destination before initializing the individual
            // event types, even when a type subsequently rejects a setting.
            let file = match mode {
                #[cfg(unix)]
                "syslog" => Some(crate::control::EveLog::Regular(Log::Writer(
                    Box::new(syslog::Writer::eve(config, get)?)))),
                #[cfg(unix)]
                "nullsink" => Some(crate::control::EveLog::Regular(Log::Writer(Box::new(io::sink())))),
                _ if builtin => {
                    threaded_files |= threaded;
                    Some(crate::control::EveLog::open(path.clone(), input.clone(), signals, threaded, get, &heartbeat, target)
                        .with_context(|| path.display().to_string())?)
                }
                _ => None,
            };
            {
                if let Some((_, value, error)) = invalid_sensor.filter(|(i, _, _)| *i == index) {
                    error.report(config)?;
                    return crate::config::fatal(config, "output-json",
                        &format!("Failed to initialize JSON output, invalid sensor-id: {value}"))
                }
                let types = format!("{prefix}.types.");
                signals.eve_types.report(config, &prefix, &mut dns_notices)?;
                thread_stats |= crate::stats::validate_eve(config, &types, interval.is_some())?;
                for (k, v) in config {
                    if k.strip_prefix(&types).is_some_and(|s| s.parse::<usize>().is_ok()) {
                        tx_loggers.insert(v.clone());
                    }
                    if k.starts_with(&types) && k.ends_with(".alert.payload-buffer-size") {
                        let size = crate::config::size::size_u32(v)?;
                        ensure!(size > 0, "invalid payload-buffer-size {v}");
                    }
                    if k.starts_with(&types) && v == "anomaly" &&
                            !config.get(&format!("{k}.anomaly.enabled")).is_some_and(|s| matches!(s.as_str(), "no" | "false")) {
                        ensure!(!anomaly, "only one 'anomaly' logger can be enabled");
                        anomaly = true;
                    }
                    if k.starts_with(&types) && k.contains(".files.force-hash.") {
                        crate::config::validate_hash(v)?;
                    }
                    if k.starts_with(&prefix) && k.ends_with(".mqtt.string-log-limit") {
                        crate::config::size::size_u32(v)
                            .map_err(|_| anyhow::anyhow!("invalid size argument: '{v}'"))?;
                    }
                }
            }
            if let Some(file) = file {
                if let Some(hooks) = loggers {
                    plugins.push(Box::new(crate::eve::Writer::with_hooks(file, config, &prefix, firewall, origin.clone(), hooks).file_output().ordered()));
                } else {
                    sinks.push(Box::new(crate::eve::Writer::new(file, config, &prefix, firewall, origin.clone()).file_output().ordered()));
                }
            } else {
                let module = destinations.remove(prefix.as_str()).context("missing plugin for EVE filetype")?;
                if let Some(hooks) = loggers {
                    plugins.push(Box::new(crate::eve::Writer::with_hooks(module, config, &prefix, firewall, origin.clone(), hooks).ordered()));
                } else {
                    plugins.push(Box::new(crate::eve::Writer::new(module, config, &prefix, firewall, origin.clone()).ordered()));
                }
            }
        }
        // Deliver flow close after the last EVE writer has seen its flow state.
        if let Some(hooks) = loggers { plugins.push(Box::new(hooks)); }
        ensure!(destinations.is_empty(), "no matching EVE output for plugin");
        // Keep protocol registrations separate from the wider set of
        // anomaly consumers. File output alone does not register
        // an NFS transaction logger or hold both inspection cursors.
        let tx_logs = crate::driver::TransactionLogs {
            tls: tx_loggers.contains("tls"), dcerpc: tx_loggers.contains("dcerpc"),
            enip: tx_loggers.contains("enip"), pgsql: tx_loggers.contains("pgsql"),
            nfs: tx_loggers.contains("nfs"),
            ftp_data: tx_loggers.contains("ftp_data") || tx_loggers.contains("ftp"),
            http: tx_loggers.contains("http"), http2: tx_loggers.contains("http2"),
            doh2: tx_loggers.contains("doh2"),
            smb: tx_loggers.contains("smb"), smtp: tx_loggers.contains("smtp"),
        };
        // Generic transaction loggers (anomaly) run for protocols
        // registered by any destination, independent of output order.
        if anomaly {
            if tx_loggers.contains("files") {
                tx_loggers.extend(["http", "http2", "doh2", "ftp_data", "smtp", "nfs", "smb"].map(str::to_owned));
            }
            if tx_loggers.contains("ftp") { tx_loggers.insert("ftp_data".to_owned()); }
            if tx_loggers.contains("ikev2") { tx_loggers.insert("ike".to_owned()); }
            for sink in &mut sinks { sink.transaction_loggers(&tx_loggers); }
            for sink in &mut plugins { sink.transaction_loggers(&tx_loggers); }
        }
        let file_logging = sinks.iter().any(|s| s.file_logging()) || plugins.iter().any(|s| s.file_logging());
        let alert_debug = sinks.iter().any(|s| s.alert_debug());
        let tcp_trace = sinks.iter().any(|s| s.tcp_trace_enabled()) ||
            plugins.iter().any(|s| s.tcp_trace_enabled());
        let packet_data = sinks.iter().any(|s| s.needs_packet_data()) ||
            plugins.iter().any(|s| s.needs_packet_data());
        let payload_limit = sinks.iter().map(|s| s.payload_limit())
            .chain(plugins.iter().map(|s| s.payload_limit())).max().unwrap_or(0);
        let file_options = crate::config::outputs::FileOptions::from_config(config);
        let files = Files { before_pcap, file_options, threaded: threaded_files && plugins.is_empty(), counters: None, recyclers: None, ranges: crate::ranges::Shared::load(config)?, expectations: Default::default(), heartbeat, payload_limit, tcp_trace, alert_debug, file_logging, tx_logs, thread_stats, interface: origin.iface, interval, sinks: Arc::new(std::sync::Mutex::new(sinks)), store, packet_logger, packet_data, streaming };
        Ok(Self { files, plugins, pcap, pending: false, store_hits: 0 })
    }
}

macro_rules! fanout {
    ($this:ident, $name:ident, $($param:ident),*) => {{
        let mut files = $this.files.sinks.lock().map_err(|_| io::Error::other("output worker failed"))?;
        for output in files.iter_mut() {
            output.$name($($param),*)?;
            $this.pending |= output.has_pending();
        }
        drop(files);
        for plugin in &mut $this.plugins {
            plugin.$name($($param),*)?;
            $this.pending |= plugin.has_pending();
        }
        Ok(())
    }};
}

macro_rules! dispatch {
    ($name:ident, $($param:ident: $ty:ty),*) => {
        fn $name(&mut self, $($param: $ty),*) -> io::Result<()> {
            fanout!(self, $name, $($param),*)
        }
    };
}

impl Sink for Outputs<'_> {
    fn input_file(&mut self, path: &Path, first: u64) -> io::Result<()> {
        self.files.finish_flows()?;
        fanout!(self, input_file, path, first)
    }

    dispatch!(shutdown_cursor, number: Option<u64>);
    dispatch!(defer_frames,);
    dispatch!(score_frames, flow: &Flow);
    dispatch!(order_alerts, order: &crate::driver::AlertOrder);
    fn alert_debug(&self) -> bool { self.files.alert_debug }
    fn alert_context(&mut self, packet: &crate::decode::Packet, wire: crate::decoder_events::Wire,
            current: Option<(&Flow, bool)>, vars: &crate::variables::PacketVars) -> io::Result<()> {
        if !self.pending { return Ok(()) }
        fanout!(self, alert_context, packet, wire, current, vars)
    }
    dispatch!(finalize_verdict, flow_id: u64, number: u64, action: crate::rules::Action);

    fn complete_packet(&mut self) -> io::Result<()> {
        let failed = self.pcap.as_mut().and_then(crate::pcap_log::Logger::take_failure);
        if std::mem::take(&mut self.pending) {
            let capture = self.pcap.as_ref().map(crate::pcap_log::Logger::captures);
            // An invalid capture filter stops dispatch at the configured
            // PCAP logger. Commit alerts for the preceding outputs only.
            let end = if failed.is_some() { self.files.before_pcap } else { (usize::MAX, usize::MAX) };
            let mut files = self.files.sinks.lock().map_err(|_| io::Error::other("output worker failed"))?;
            for output in files.iter_mut().take(end.0) { output.complete_capture(capture)?; }
            drop(files);
            for plugin in self.plugins.iter_mut().take(end.1) { plugin.complete_capture(capture)?; }
        }
        if let Some(error) = failed { return Err(io::Error::other(error)) }
        if let Some(log) = self.pcap.as_mut() { log.commit_capture(); }
        Ok(())
    }

    fn stats_interface(&self) -> Option<&str> { self.files.interface.as_deref() }
    fn stats_interval(&self) -> Option<std::time::Duration> { self.files.interval }
    fn payload_limit(&self) -> usize { self.files.payload_limit }
    fn tcp_trace_enabled(&self) -> bool { self.files.tcp_trace }
    dispatch!(tcp_trace, event: crate::stream_events::Trace<'_>);
    fn streaming(&self, http: bool) -> bool { self.files.streaming[usize::from(http)] }
    dispatch!(chunk, flow: &Flow, chunk: crate::driver::Chunk<'_>);

    fn packet_data(&mut self, packet: &crate::decode::Packet, wire: crate::decoder_events::Wire, reverse: bool) -> io::Result<()> {
        if !self.files.packet_data { return Ok(()) }
        fanout!(self, packet_data, packet, wire, reverse)
    }

    fn packet(&mut self, packet: &crate::decode::Packet, wire: crate::decoder_events::Wire) -> io::Result<()> {
        if self.files.packet_logger {
            let mut files = self.files.sinks.lock().map_err(|_| io::Error::other("output worker failed"))?;
            for output in files.iter_mut() { output.packet(packet, wire)?; }
        }
        for plugin in &mut self.plugins { plugin.packet(packet, wire)?; }
        Ok(())
    }

    fn tracked(&mut self, flow: &Flow, reverse: bool, wire: crate::decoder_events::Wire) -> io::Result<()> {
        for plugin in &mut self.plugins { plugin.tracked(flow, reverse, wire)?; }
        Ok(())
    }

    dispatch!(packet_vars, flow: &Flow, reverse: bool, number: Option<u64>, vars: &crate::variables::PacketVars);
    dispatch!(raw, flow: &Flow, rule: &Rule, reverse: bool, number: Option<crate::stream::Trigger<'_>>, context: Option<&serde_json::Value>);
    dispatch!(icmp_anomaly, flow: Option<&Flow>, packet: &crate::decode::Packet, wire: crate::decoder_events::Wire, name: &str);
    dispatch!(firewall_decode_drop, item: crate::firewall::LinkDrop<'_>);
    dispatch!(decoder, item: crate::decoder_events::Event<'_>);
    dispatch!(tagged_flush, flow: &Flow, reverse: bool);
    dispatch!(tagged, flow: Option<&Flow>, packet: &crate::decode::Packet, wire: crate::decoder_events::Wire);
    dispatch!(wire_anomaly, flow: &Flow, wire: crate::decoder_events::Wire, reverse: bool, kind: &str, name: &str);
    dispatch!(detection_anomaly, flow: &Flow, number: Option<u64>, reverse: bool, kind: &str, name: &str);
    dispatch!(anomaly, flow: &Flow, number: Option<u64>, reverse: bool, proto: &str, name: &str, tx: usize);
    dispatch!(mqtt, item: crate::mqtt::Event<'_>);
    dispatch!(tftp, flow: &Flow, number: u64, tx: &crate::tftp::Request, rule: Option<&Rule>);
    fn smb(&mut self, item: crate::smb::Event<'_>) -> io::Result<()> {
        if let (Some(info), Some(store)) = (item.file, self.files.store.as_ref().filter(|s| s.metadata)) {
            if let (Some(hash), Some(id)) = (info["sha256"].as_str(), info["file_id"].as_u64()) {
                let mut bytes = Vec::new();
                // A short open file can be stored before the file
                // logger marks it truncated and looks up its type.
                let mut early;
                let mut sidecar = item;
                if info["state"] == "TRUNCATED" && info["size"].as_u64().is_some_and(|n| n < 512) &&
                        info.get("magic").is_some() {
                    early = info.clone();
                    early.as_object_mut().unwrap().remove("magic");
                    sidecar.file = Some(&early);
                }
                crate::eve::Writer::new(&mut bytes, &store.settings, "", false, store.origin.clone()).smb(sidecar)?;
                store.write_info(hash, item.flow.end.timestamp(), id, &bytes)?;
            }
        }
        fanout!(self, smb, item)
    }
    dispatch!(pgsql, item: crate::pgsql::Event<'_>);
    dispatch!(rdp, flow: &Flow, reverse: bool, number: Option<u64>, tx: &crate::rdp::Transaction, rule: Option<&Rule>);
    dispatch!(rfb, item: crate::rfb::Event<'_>);
    dispatch!(dcerpc, item: crate::dcerpc::Event<'_>);
    fn nfs(&mut self, item: crate::nfs::Event<'_>) -> io::Result<()> {
        if let Some(store) = self.files.store.as_ref().filter(|_| item.file) {
            store.write_file_info(item.flow, [item.tx.stored], |out| out.nfs_sidecar(item))?;
        }
        fanout!(self, nfs, item)
    }
    dispatch!(ldap, item: crate::ldap::Event<'_>);
    dispatch!(enip, item: crate::enip::Event<'_>);
    dispatch!(modbus, item: crate::modbus::Event<'_>);
    dispatch!(template, item: crate::template::Event<'_>);
    dispatch!(dnp3, item: crate::dnp3::Event<'_>);
    dispatch!(imap, item: crate::imap::Event<'_>);
    dispatch!(link, item: crate::driver::LinkEvent<'_>);
    dispatch!(krb, item: crate::krb::Event<'_>);
    dispatch!(application_frame, item: crate::frames::Event<'_>);
    dispatch!(websocket, item: crate::websocket::Event<'_>);
    dispatch!(pop3, item: crate::pop3::Event<'_>);
    dispatch!(ike, item: crate::ike::Event<'_>);
    dispatch!(quic, item: crate::quic::Event<'_>);
    dispatch!(datagram, item: crate::datagram::Event<'_>);
    dispatch!(dhcp, item: crate::dhcp::Event<'_>);
    dispatch!(sip, item: crate::sip::Event<'_>);
    dispatch!(ssh, flow: &Flow, number: Option<u64>, alert: Option<(&Rule, bool)>, frame: Option<&crate::ssh::Frame>);
    dispatch!(tls_store, flow: &Flow, state: &crate::tls::State, dir: usize, number: Option<u64>);
    dispatch!(tls, item: crate::tls::Event<'_>);
    fn file_depth(&self) -> Option<usize> { self.files.store.as_ref().and_then(|store| store.depth) }
    fn forced(&self) -> bool { self.files.store.as_ref().is_some_and(|store| store.force) }
    fn transaction_logs(&self) -> crate::driver::TransactionLogs { self.files.tx_logs }
    fn file_logging(&self) -> bool { self.files.file_logging }
    fn file_options(&self) -> Option<&crate::config::outputs::FileOptions> { Some(&self.files.file_options) }
    fn storing(&self) -> bool { self.files.store.is_some() }

    fn store_file(&mut self, digest: &[u8; 32], data: &[u8]) -> io::Result<Option<u64>> {
        self.store_reserved(None, digest, data)
    }

    fn expectations(&self) -> crate::ftp::data::Shared { self.files.expectations.clone() }
    fn ranges(&self) -> crate::ranges::Shared { self.files.ranges.clone() }
    fn reserve_file(&self) -> Option<u64> {
        self.files.store.as_ref().map(|store| store.reserve())
    }

    fn store_reserved(&mut self, id: Option<u64>, digest: &[u8; 32], data: &[u8]) -> io::Result<Option<u64>> {
        self.files.store.as_ref().map(|store| store.save(id.unwrap_or_else(|| store.reserve()),
            digest, data, &mut self.store_hits)).transpose()
    }

    fn store_open(&self) -> u32 {
        self.files.store.as_ref().map_or(0, |s| s.limit.open.load(Ordering::Relaxed))
    }
    fn store_hits(&self) -> u64 { self.store_hits }

    fn transfer(&mut self, item: crate::ftp::data::Event<'_>) -> io::Result<()> {
        if let Some(store) = self.files.store.as_ref().filter(|_| item.file) {
            store.write_file_info(item.flow, [item.transfer.stored], |out| out.transfer(item))?;
        }
        fanout!(self, transfer, item)
    }
    dispatch!(ftp, item: crate::ftp::Event<'_>);
    dispatch!(http_frame, flow: &Flow, number: Option<u64>, id: usize, reverse: bool, frame: &suricata_htp::native::Frame);
    dispatch!(smtp_frame, flow: &Flow, number: Option<u64>, frame: &crate::smtp::Frame);
    fn smtp(&mut self, item: crate::smtp::Event<'_>) -> io::Result<()> {
        if let (Some(store), Some(index)) = (&self.files.store, item.file) {
            let file = &item.state.files[index];
            let saved = file.stored.map(|id| crate::ranges::Stored { id, digest: file.sha256, written: true });
            store.write_file_info(item.flow, [saved], |out| out.smtp(item))?;
        }
        fanout!(self, smtp, item)
    }
    fn http2(&mut self, item: crate::http2::Event<'_>) -> io::Result<()> {
        if let Some(store) = &self.files.store {
            let mut files = [item.stored, item.whole.and_then(|w| w.stored)];
            if item.whole_first() { files.swap(0, 1); }
            store.write_file_info(item.flow, files, |out| out.http2(item))?;
        }
        fanout!(self, http2, item)
    }
    fn http(&mut self, item: crate::http::Event<'_>) -> io::Result<()> {
        if let Some(store) = &self.files.store {
            let files = [item.stored, item.whole.and_then(|w| w.stored)];
            store.write_file_info(item.flow, files, |out| out.http(item))?;
        }
        fanout!(self, http, item)
    }
    dispatch!(firewall_shutdown, rule: &crate::rules::Rule, blocked: bool);
    dispatch!(firewall, item: crate::firewall::Event<'_>);
    dispatch!(dropped, item: DropEvent<'_>);
    fn dns_bytes(&self) -> bool { self.plugins.iter().any(|p| p.dns_bytes()) }
    dispatch!(dns_timeout, flow: &Flow, rule: &Rule, reverse: bool, id: u64, msg: &crate::dns::Message);
    dispatch!(dns, item: Transaction<'_>);
    dispatch!(alert, item: Alert<'_>);
    dispatch!(flow, flow: &Flow);
    fn finish_flows(&self) -> io::Result<()> { self.files.finish_flows() }
    fn recycler_count(&self) -> usize {
        self.files.recyclers.as_ref().map_or(0, |pool| pool.len())
    }
    fn recycle(&mut self, flow: &Flow) -> io::Result<Option<crate::driver::Delivery>> {
        if let Some(recyclers) = &self.files.recyclers {
            // Plugin callbacks borrow their host and must stay on the
            // owner thread. File records and recycler accounting still
            // take the same path as a run without plugins.
            let delivery = self.files.recycle(flow, recyclers)?;
            for plugin in &mut self.plugins {
                plugin.flow(flow)?;
                self.pending |= plugin.has_pending();
            }
            return Ok(Some(delivery))
        }
        self.flow(flow)?;
        Ok(None)
    }

    fn stats(&mut self, time: DateTime<Utc>, counts: &Stats) -> io::Result<()> {
        self.files.finish_flows()?;
        if let Some(counters) = &self.files.counters {
            let sinks = self.files.sinks.clone();
            let counts = counts.clone();
            return counters.run(0, move || {
                let mut files = sinks.lock().map_err(|_| io::Error::other("output worker failed"))?;
                for output in files.iter_mut() { output.stats(time, &counts)?; }
                Ok(())
            })?
        }
        fanout!(self, stats, time, counts)
    }
    fn pcap_log(&mut self) -> Option<&mut crate::pcap_log::Logger> { self.pcap.as_mut() }

    fn flush(&mut self) -> io::Result<()> {
        self.files.finish_flows()?;
        if let Some(pcap) = &mut self.pcap { pcap.flush()?; }
        let mut files = self.files.sinks.lock().map_err(|_| io::Error::other("output worker failed"))?;
        for output in files.iter_mut() { output.flush()?; }
        drop(files);
        for plugin in &mut self.plugins { plugin.flush()?; }
        Ok(())
    }
}

enum Destination {
    Fast(Log),
    #[cfg(unix)]
    Syslog(syslog::Writer),
}

impl Write for Destination {
    fn write(&mut self, line: &[u8]) -> io::Result<usize> {
        match self {
            Self::Fast(file) => file.write(line),
            #[cfg(unix)]
            Self::Syslog(writer) => {
                writer.record(line);
                Ok(line.len())
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Fast(file) => file.flush(),
            #[cfg(unix)]
            Self::Syslog(_) => Ok(()),
        }
    }
}

struct Lines {
    file: Destination,
    compress: bool,
    ips: bool,
    pcap: bool,
    delivery: crate::eve::PacketDelivery,
    spare: Vec<u8>,
}

struct Certificates {
    path: PathBuf,
    next: u64,
    pcap: bool,
}

impl Sink for Certificates {
    fn alert(&mut self, _: Alert<'_>) -> io::Result<()> { Ok(()) }
    fn flow(&mut self, _: &Flow) -> io::Result<()> { Ok(()) }
    fn stats(&mut self, _: DateTime<Utc>, _: &Stats) -> io::Result<()> { Ok(()) }
    fn flush(&mut self) -> io::Result<()> { Ok(()) }

    fn tls_store(&mut self, flow: &Flow, state: &crate::tls::State, dir: usize, number: Option<u64>) -> io::Result<()> {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let (cert, chain, prefix) = if dir == 0 { (&state.client, &state.client_chain, "client-") }
                                    else { (&state.cert, &state.chain, "") };
        let Some(cert) = cert else { return Ok(()) };
        // Never truncate a pre-existing log, symlink or capture on replay.
        let (mut pem, mut meta) = loop {
            self.next = self.next.checked_add(1).ok_or_else(|| io::Error::other("TLS file id overflow"))?;
            let stem = format!("{prefix}{}.{}-{}", flow.end.timestamp(), flow.end.timestamp_subsec_micros(), self.next);
            let metadata = self.path.join(format!("{stem}.meta"));
            if metadata.try_exists()? { continue }
            match std::fs::File::create_new(self.path.join(format!("{stem}.pem"))) {
                Ok(file) => break (io::BufWriter::new(file), std::fs::File::create_new(metadata)?),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        };
        for bytes in chain {
            writeln!(pem, "-----BEGIN CERTIFICATE-----")?;
            for line in STANDARD.encode(bytes).as_bytes().chunks(64) {
                pem.write_all(line)?;
                pem.write_all(b"\n")?;
            }
            writeln!(pem, "-----END CERTIFICATE-----")?;
        }
        pem.flush()?;
        writeln!(meta, "TIME:              {}", flow.end.with_timezone(&Local).format("%m/%d/%Y-%H:%M:%S%.6f"))?;
        if let Some(n) = number.filter(|_| self.pcap) { writeln!(meta, "PCAP PKT NUM:      {n}")?; }
        writeln!(meta, "SRC IP:            {}", crate::eve::address(flow.src))?;
        writeln!(meta, "DST IP:            {}", crate::eve::address(flow.dst))?;
        writeln!(meta, "PROTO:             6")?;
        writeln!(meta, "SRC PORT:          {}", flow.ports[0])?;
        writeln!(meta, "DST PORT:          {}", flow.ports[1])?;
        writeln!(meta, "TLS SUBJECT:       {}", cert.subject)?;
        writeln!(meta, "TLS ISSUERDN:      {}", cert.issuerdn)?;
        writeln!(meta, "TLS FINGERPRINT:   {}", cert.fingerprint)
    }
}

impl Lines {
    fn new(file: Destination, compress: bool, origin: &Origin) -> Self {
        Self { file, compress, ips: origin.ips, pcap: !origin.omit_pcap_count, delivery: Default::default(), spare: Vec::new() }
    }

    fn fast(&self) -> bool { matches!(&self.file, Destination::Fast(_)) }

    fn start(&mut self, time: DateTime<Utc>, rule: &Rule, drop: Option<bool>) -> io::Result<Vec<u8>> {
        let action = match drop {
            Some(true) => "[Drop] ",
            Some(false) => "[wDrop] ",
            None => "",
        };
        fn text(s: &str) -> &str { if s.is_empty() { "(null)" } else { s } }
        // Packet delivery takes ownership of the whole line. Leave room
        // for the usual prefix, signature fields and endpoint pair.
        let mut line = std::mem::take(&mut self.spare);
        line.reserve_exact((160 + rule.message.len() + rule.category.len()).min(2048));
        if self.fast() { write!(line, "{}  ", crate::eve::fast_time(time))?; }
        let marker = if self.fast() { "[**] " } else { "" };
        write!(&mut line, "{action}{marker}[{}:{}:{}] {} {marker}[Classification: {}] [Priority: {}]",
            rule.gid, rule.sid, rule.rev, text(&rule.message), text(&rule.category), rule.priority)?;
        Ok(line)
    }

    fn finish(&mut self, rule: &Rule, mut line: Vec<u8>) -> io::Result<()> {
        if self.fast() {
            line.push(b'\n');
            line.truncate(2047);
        }
        self.delivery.packet_record(&mut self.file, 0, 0, Some((rule.gid, rule.sid)), &mut line)
    }

    fn write(&mut self, time: DateTime<Utc>, rule: &Rule, drop: Option<bool>, proto: &str,
             addresses: [IpAddr; 2], ports: [u16; 2]) -> io::Result<()> {
        let mut line = self.start(time, rule, drop)?;
        let [src, dst] = addresses;
        let [sp, dp] = ports;
        if self.compress || src.is_ipv4() && dst.is_ipv4() {
            write!(&mut line, " {{{proto}}} {src}:{sp} -> {dst}:{dp}")?;
        } else {
            write!(&mut line, " {{{proto}}} {}:{sp} -> {}:{dp}",
                crate::eve::format_ip(src, false), crate::eve::format_ip(dst, false))?;
        }
        self.finish(rule, line)
    }

    fn packet(&mut self, time: DateTime<Utc>, rule: &Rule, drop: Option<bool>, p: &crate::decode::Packet) -> io::Result<()> {
        let ports = if p.proto.is_icmp() && p.header.len() >= 2 {
            [p.header[0].into(), p.header[1].into()]
        } else { p.ports };
        self.write(time, rule, drop, p.proto.name(), [p.src, p.dst], ports)
    }

    fn decoder(&mut self, event: crate::decoder_events::Event<'_>, rule: &Rule) -> io::Result<()> {
        let wire = event.wire;
        let drop = (rule.action == Action::Drop).then_some(event.blocked);
        if let Some(packet) = event.packet {
            return self.packet(wire.time, rule, drop, packet)
        }
        if let Some((src, dst, proto)) = event.endpoints() {
            return self.write(wire.time, rule, drop, &proto, [src, dst], [0; 2])
        }
        self.raw(wire, rule, drop)
    }

    fn raw(&mut self, wire: crate::decoder_events::Wire, rule: &Rule, drop: Option<bool>) -> io::Result<()> {
        let mut line = self.start(wire.time, rule, drop)?;
        write!(line, " [**] [Raw pkt: ")?;
        // The syslog decoder uses separate 512 and 65 byte C buffers
        // with a trailing NUL in each. Fast uses one buffer throughout.
        if !self.fast() { line.truncate(511); }
        let start = line.len();
        for byte in wire.frame.iter().take(32) { write!(line, "{byte:02X} ")?; }
        if !self.fast() { line.truncate(start + 64); }
        if self.pcap && wire.number != 0 { write!(line, "] [pcap file packet: {}", wire.number)?; }
        write!(line, "]")?;
        self.finish(rule, line)
    }

    fn flow_alert(&mut self, flow: &Flow, rule: &Rule, reverse: bool, number: Option<u64>) -> io::Result<()> {
        let mut addresses = [flow.src, flow.dst];
        let mut ports = flow.ports;
        if reverse {
            addresses.reverse();
            ports.reverse();
        }
        let time = if number.is_some() || flow.protocol_switching { flow.packet_time } else { flow.timeout_time };
        let blocked = self.ips && (flow.verdict() == Some(Action::Drop) ||
            flow.ssh.as_ref().is_some_and(|state| state.packet_drop));
        self.write(time, rule, (rule.action == Action::Drop).then_some(blocked), flow.proto.name(), addresses, ports)
    }
}

enum Text {
    Lines(Lines),
    Debug(debug::Writer),
}

impl Text {
    fn flow_alert(&mut self, flow: &Flow, rule: &Rule, reverse: bool, number: Option<u64>,
            location: Location) -> io::Result<()> {
        match self {
            Self::Lines(writer) => writer.flow_alert(flow, rule, reverse, number),
            Self::Debug(writer) => writer.application(flow, rule, reverse, number, location, false),
        }
    }
}

impl Sink for Text {
    fn has_pending(&self) -> bool {
        match self {
            Self::Lines(writer) => writer.delivery.pending(),
            Self::Debug(writer) => writer.pending(),
        }
    }

    fn alert_debug(&self) -> bool { matches!(self, Self::Debug(_)) }
    fn payload_limit(&self) -> usize { if self.alert_debug() { debug::LIMIT } else { 0 } }

    fn alert_context(&mut self, packet: &crate::decode::Packet, wire: crate::decoder_events::Wire,
            current: Option<(&Flow, bool)>, vars: &crate::variables::PacketVars) -> io::Result<()> {
        if let Self::Debug(writer) = self { writer.context(packet, wire, current, vars)?; }
        Ok(())
    }

    fn shutdown_cursor(&mut self, number: Option<u64>) -> io::Result<()> {
        if let Self::Debug(writer) = self { writer.cursor = number; }
        Ok(())
    }

    fn link(&mut self, item: crate::driver::LinkEvent<'_>) -> io::Result<()> {
        let Some(rule) = item.rule else { return Ok(()) };
        let writer = match self {
            Self::Lines(writer) => writer,
            Self::Debug(writer) if item.arp.is_none() => return writer.raw(item.wire, rule),
            Self::Debug(_) => return Ok(()),
        };
        let mut wire = item.wire;
        if item.context.tunnel.is_some() || item.context.gre.is_some() { wire.number = 0; }
        let drop = item.firewall_drop.map_or_else(|| (rule.action == Action::Drop).then_some(writer.ips),
            |blocked| blocked.then_some(true));
        writer.raw(wire, rule, drop)
    }

    fn decoder(&mut self, event: crate::decoder_events::Event<'_>) -> io::Result<()> {
        // The drop notification that follows an inline alert belongs
        // to the drop logger, not a second copy of the signature.
        let Some(rule) = event.rule.filter(|_| !event.dropped) else { return Ok(()) };
        match self {
            Self::Lines(writer) => writer.decoder(event, rule),
            Self::Debug(writer) => writer.decoder(event, rule),
        }
    }

    fn order_alerts(&mut self, order: &crate::driver::AlertOrder) -> io::Result<()> {
        match self {
            Self::Lines(writer) => writer.delivery.order_alerts(order),
            Self::Debug(writer) => writer.order(order),
        }
        Ok(())
    }

    fn complete_packet(&mut self) -> io::Result<()> {
        match self {
            Self::Lines(writer) => {
                #[cfg(unix)]
                if let Destination::Syslog(log) = &mut writer.file { log.begin_packet(); }
                writer.spare = writer.delivery.complete(&mut writer.file)?;
                Ok(())
            },
            Self::Debug(writer) => writer.complete(),
        }
    }

    fn dns_timeout(&mut self, flow: &Flow, rule: &Rule, reverse: bool, id: u64, _: &crate::dns::Message) -> io::Result<()> {
        self.flow_alert(flow, rule, reverse, None, Location::transaction(id))
    }

    fn raw(&mut self, flow: &Flow, rule: &Rule, reverse: bool, trigger: Option<crate::stream::Trigger<'_>>, _: Option<&serde_json::Value>) -> io::Result<()> {
        self.flow_alert(flow, rule, reverse, trigger.map(|t| t.number), Location::Stream(None))
    }

    fn mqtt(&mut self, item: crate::mqtt::Event<'_>) -> io::Result<()> {
        if let Some(rule) = item.rule {
            self.flow_alert(item.flow, rule, item.tx.reverse, item.number, Location::transaction(item.tx.id))?;
        }
        Ok(())
    }

    fn smb(&mut self, item: crate::smb::Event<'_>) -> io::Result<()> {
        if let Some(rule) = item.rule {
            self.flow_alert(item.flow, rule, item.reverse, item.number, Location::transaction(item.tx["id"].as_u64().unwrap_or(1).saturating_sub(1)))?;
        }
        Ok(())
    }

    fn pgsql(&mut self, item: crate::pgsql::Event<'_>) -> io::Result<()> {
        if let Some(rule) = item.rule { self.flow_alert(item.flow, rule, item.reverse, item.number, Location::transaction(item.tx.tx_id.saturating_sub(1)))?; }
        Ok(())
    }

    fn rfb(&mut self, item: crate::rfb::Event<'_>) -> io::Result<()> {
        if let Some(rule) = item.rule { self.flow_alert(item.flow, rule, item.reverse, item.number, Location::transaction(0))?; }
        Ok(())
    }

    fn dcerpc(&mut self, item: crate::dcerpc::Event<'_>) -> io::Result<()> {
        if let Some(rule) = item.rule { self.flow_alert(item.flow, rule, item.reverse, item.number, Location::transaction(item.tx.id))?; }
        Ok(())
    }

    fn nfs(&mut self, item: crate::nfs::Event<'_>) -> io::Result<()> {
        if let Some(rule) = item.rule { self.flow_alert(item.flow, rule, item.reverse, item.number, Location::transaction(item.tx.id.saturating_sub(1)))?; }
        Ok(())
    }

    fn ldap(&mut self, item: crate::ldap::Event<'_>) -> io::Result<()> {
        if let Some(rule) = item.rule { self.flow_alert(item.flow, rule, item.reverse, item.number, Location::State(item.frame.map_or(Some(item.tx.id as u64), |frame| frame.tx)))?; }
        Ok(())
    }
    fn enip(&mut self, item: crate::enip::Event<'_>) -> io::Result<()> {
        if let Some(rule) = item.rule { self.flow_alert(item.flow, rule, item.reverse, item.number, Location::transaction(item.tx.id))?; }
        Ok(())
    }
    fn modbus(&mut self, item: crate::modbus::Event<'_>) -> io::Result<()> {
        if let Some(rule) = item.rule { self.flow_alert(item.flow, rule, item.reverse, item.number, Location::transaction(item.tx.id.saturating_sub(1)))?; }
        Ok(())
    }

    fn template(&mut self, item: crate::template::Event<'_>) -> io::Result<()> {
        if let Some(rule) = item.rule { self.flow_alert(item.flow, rule, item.reverse, item.number, Location::transaction(item.tx.id))?; }
        Ok(())
    }

    fn dnp3(&mut self, item: crate::dnp3::Event<'_>) -> io::Result<()> {
        if let Some(rule) = item.rule {
            self.flow_alert(item.flow, rule, !item.tx.is_request, item.wire.map(|w| w.number), Location::transaction(item.tx.tx_num.saturating_sub(1)))?;
        }
        Ok(())
    }

    fn imap(&mut self, item: crate::imap::Event<'_>) -> io::Result<()> {
        if let Some(rule) = item.rule { self.flow_alert(item.flow, rule, item.reverse, item.number, Location::transaction(item.tx.tx_id.saturating_sub(1)))?; }
        Ok(())
    }

    fn krb(&mut self, item: crate::krb::Event<'_>) -> io::Result<()> {
        if let Some(rule) = item.rule { self.flow_alert(item.flow, rule, item.reverse, item.number, Location::transaction(item.tx.id))?; }
        Ok(())
    }

    fn rdp(&mut self, flow: &Flow, reverse: bool, number: Option<u64>,
           tx: &crate::rdp::Transaction, rule: Option<&Rule>) -> io::Result<()> {
        if let Some(rule) = rule { self.flow_alert(flow, rule, reverse, number, Location::transaction(tx.id.saturating_sub(1)))?; }
        Ok(())
    }

    fn application_frame(&mut self, item: crate::frames::Event<'_>) -> io::Result<()> {
        if let Some(rule) = item.rule { self.flow_alert(item.flow, rule, item.reverse, item.number, Location::State(item.frame.tx))?; }
        Ok(())
    }

    fn websocket(&mut self, item: crate::websocket::Event<'_>) -> io::Result<()> {
        if let Some(rule) = item.rule {
            let id = item.frame.map(|(tx, _)| tx.id + 1).or_else(|| item.tx.map(|tx| tx.id));
            self.flow_alert(item.flow, rule, item.reverse, item.number, Location::State(id))?;
        }
        Ok(())
    }

    fn pop3(&mut self, item: crate::pop3::Event<'_>) -> io::Result<()> {
        if let Some(rule) = item.rule { self.flow_alert(item.flow, rule, item.reverse, item.number, Location::transaction(item.tx.id))?; }
        Ok(())
    }

    fn ike(&mut self, item: crate::ike::Event<'_>) -> io::Result<()> {
        if let Some(rule) = item.rule { self.flow_alert(item.flow, rule, item.reverse, item.number, Location::transaction(item.tx.id))?; }
        Ok(())
    }

    fn quic(&mut self, item: crate::quic::Event<'_>) -> io::Result<()> {
        if let Some(rule) = item.rule {
            self.flow_alert(item.flow, rule, item.tx.reverse, Some(item.number), Location::transaction(item.id))?;
        }
        Ok(())
    }

    fn datagram(&mut self, item: crate::datagram::Event<'_>) -> io::Result<()> {
        if let Some(rule) = item.rule {
            self.flow_alert(item.flow, rule, item.reverse, Some(item.number), Location::transaction(item.flow.transactions.saturating_sub(1)))?;
        }
        Ok(())
    }

    fn dhcp(&mut self, item: crate::dhcp::Event<'_>) -> io::Result<()> {
        if let Some(rule) = item.rule {
            self.flow_alert(item.flow, rule, item.reverse, Some(item.number), Location::transaction(item.flow.transactions.saturating_sub(1)))?;
        }
        Ok(())
    }

    fn sip(&mut self, item: crate::sip::Event<'_>) -> io::Result<()> {
        if let Some(rule) = item.rule {
            let id = match rule.sip_frame() {
                Some(name) => item.tx.view(name).and_then(|frame| frame.tx),
                None => Some(item.tx.id),
            };
            self.flow_alert(item.flow, rule, item.reverse, item.number, Location::State(id))?;
        }
        Ok(())
    }

    fn tftp(&mut self, flow: &Flow, number: u64, _: &crate::tftp::Request, rule: Option<&Rule>) -> io::Result<()> {
        if let Some(rule) = rule { self.flow_alert(flow, rule, false, Some(number), Location::transaction(flow.transactions.saturating_sub(1)))?; }
        Ok(())
    }

    fn transfer(&mut self, item: crate::ftp::data::Event<'_>) -> io::Result<()> {
        if let Some((rule, reverse)) = item.alert {
            self.flow_alert(item.flow, rule, reverse, item.number, Location::transaction(0))?;
        }
        Ok(())
    }

    fn ftp(&mut self, item: crate::ftp::Event<'_>) -> io::Result<()> {
        if let Some((rule, reverse)) = item.alert {
            self.flow_alert(item.flow, rule, reverse, item.number, Location::transaction(item.tx.id as u64))?;
        }
        Ok(())
    }

    fn smtp(&mut self, item: crate::smtp::Event<'_>) -> io::Result<()> {
        if let Some((rule, reverse)) = item.alert {
            let id = item.frame.map_or(Some(item.state.id), |frame| frame.tx);
            self.flow_alert(item.flow, rule, reverse, item.number, Location::State(id.map(|n| n as u64)))?;
        }
        Ok(())
    }

    fn http2(&mut self, item: crate::http2::Event<'_>) -> io::Result<()> {
        if let Some((rule, reverse)) = item.alert {
            let id = item.frame.map_or(Some(item.tx.id as u64), |frame| frame.tx);
            self.flow_alert(item.flow, rule, reverse, item.number, Location::State(id))?;
        }
        Ok(())
    }

    fn ssh(&mut self, flow: &Flow, number: Option<u64>, alert: Option<(&Rule, bool)>,
           _: Option<&crate::ssh::Frame>) -> io::Result<()> {
        if let Some((rule, reverse)) = alert { self.flow_alert(flow, rule, reverse, number, Location::transaction(0))?; }
        Ok(())
    }

    fn tls(&mut self, item: crate::tls::Event<'_>) -> io::Result<()> {
        if let Some((rule, dir)) = item.alert {
            self.flow_alert(item.flow, rule, dir == 1, item.number, Location::transaction(0))?;
        }
        Ok(())
    }

    fn http(&mut self, item: crate::http::Event<'_>) -> io::Result<()> {
        if let Some(rule) = item.rule {
            let id = item.frame.map_or(Some(item.id as u64), |frame| frame.frame.tx);
            self.flow_alert(item.flow, rule, item.reverse, item.number, Location::State(id))?;
        }
        Ok(())
    }

    fn firewall_shutdown(&mut self, rule: &Rule, blocked: bool) -> io::Result<()> {
        if let Self::Lines(writer) = self {
            let mut line = writer.start(chrono::DateTime::UNIX_EPOCH, rule, blocked.then_some(true))?;
            write!(line, " [**] [Raw pkt: ]")?;
            writer.finish(rule, line)?;
        }
        Ok(())
    }

    fn firewall(&mut self, item: crate::firewall::Event<'_>) -> io::Result<()> {
        // Firewall predicates are compiled as alerts. The selected policy
        // supplies the action, independently of the final packet verdict.
        match self {
            Self::Debug(writer) => {
                // A default policy uses a synthetic packet signature
                // even when the application hook supplies a transaction.
                let location = match item.tx {
                    Some(id) if item.default => Location::PacketTx(id as u64),
                    Some(id) => Location::transaction(id as u64),
                    None => Location::Packet,
                };
                // A packet drop on the synthetic delivery does not
                // affect the wire packet. An earlier default verdict
                // or a flow action can still mark the alert group.
                let drop = item.verdict_drop && !(item.blocked && item.number.is_none() &&
                    (item.flow.protocol_switching || item.flow.firewall.timeout && item.tx.is_none() && !item.flow.firewall.blocked));
                writer.application(item.flow, item.rule, item.reverse, item.number, location, drop)
            }
            Self::Lines(writer) => {
                let time = if item.flow.firewall.timeout { item.flow.timeout_time } else { item.flow.packet_time };
                writer.packet(time, item.rule, item.blocked.then_some(true), item.packet)
            }
        }
    }

    fn alert(&mut self, item: Alert<'_>) -> io::Result<()> {
        match self {
            Self::Debug(writer) => writer.alert(item),
            Self::Lines(writer) => {
                let drop = if item.pre_flow.is_some() { item.blocked.then_some(true) }
                    else { (item.rule.action == Action::Drop).then_some(item.blocked) };
                writer.packet(item.time, item.rule, drop, item.packet)
            }
        }
    }

    fn stats(&mut self, _: DateTime<Utc>, _: &Stats) -> io::Result<()> { Ok(()) }
    fn flow(&mut self, _: &Flow) -> io::Result<()> { Ok(()) }
    fn flush(&mut self) -> io::Result<()> {
        self.complete_packet()?;
        match self {
            Self::Lines(writer) => writer.file.flush(),
            Self::Debug(writer) => writer.file.flush(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retained_file_limit_counts_only_competing_writers() {
        let mut hits = 0;
        assert!(FileLimit::default().retain(&mut hits).is_none());
        assert_eq!(hits, 0);
        let limit = FileLimit { max: 1, ..Default::default() };
        let first = limit.retain(&mut hits).unwrap();
        let mut other = 0;
        std::thread::scope(|threads| {
            threads.spawn(|| assert!(limit.retain(&mut other).is_none()));
        });
        assert_eq!((hits, other), (0, 1));
        assert_eq!(limit.open.load(Ordering::Relaxed), 1);
        drop(first);
        assert!(limit.retain(&mut other).is_some());
        assert_eq!(other, 1);
        assert_eq!(limit.open.load(Ordering::Relaxed), 0);
    }
}
