//! Local control protocol. The capture owner services bounded requests between batches.
use crate::control::Control;
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

mod memcap;
mod tenant;
pub(crate) use tenant::Tenants;

pub(crate) enum Query<'a> {
    Flow(u64),
    Interface(&'a str),
}

type Lookup<'a> = &'a mut dyn FnMut(Query<'_>) -> Option<Value>;

// iface-stat reads the live device even before the first periodic report.
// Keep these requests independent of dump-counters and its publish schedule.
#[derive(Default)]
pub(crate) struct InterfaceStats {
    packets: u64,
    dropped: u64,
    invalid: u64,
    bypassed: u64,
}

impl InterfaceStats {
    pub(crate) fn read(counts: &crate::driver::Stats, iface: &str) -> Self {
        let mut values = Self::default();
        for c in counts.capture.iter().filter(|c| c.name.as_deref() == Some(iface)) {
            values.packets += if c.packet { c.received } else { c.packets };
            values.dropped += c.dropped;
        }
        if let Some(device) = counts.devices.get(iface) {
            values.invalid = device.invalid;
            values.bypassed = device.bypassed;
        }
        values
    }

    pub(crate) fn merge(&mut self, other: Self) {
        self.packets += other.packets;
        self.dropped += other.dropped;
        self.invalid += other.invalid;
        self.bypassed += other.bypassed;
    }

    pub(crate) fn json(self) -> Value {
        json!({"pkts": self.packets, "invalid-checksums": self.invalid,
            "drop": self.dropped, "bypassed": self.bypassed})
    }
}

const COMMANDS: &[&str] = &["shutdown", "command-list", "help", "version", "uptime",
    "running-mode", "capture-mode", "conf-get", "dump-counters", "reload-rules",
    "ruleset-reload-rules", "ruleset-reload-nonblocking", "ruleset-reload-time",
    "ruleset-stats", "ruleset-failed-rules", "register-tenant-handler", "unregister-tenant-handler",
    "register-tenant", "reload-tenant", "reload-tenants", "unregister-tenant",
    "add-hostbit", "remove-hostbit", "list-hostbit", "reopen-log-files", "memcap-set",
    "memcap-show", "memcap-list", "dataset-add", "dataset-remove", "dataset-add-json",
    "get-flow-stats-by-id", "dataset-dump", "dataset-clear", "dataset-lookup"];
const INTERFACE: &[&str] = &["iface-stat", "iface-list", "iface-bypassed-stat", "ebpf-bypassed-stat"];
const QUEUE: &[&str] = &["pcap-file", "pcap-file-continuous", "pcap-file-number", "pcap-file-list",
    "pcap-last-processed", "pcap-interrupt", "pcap-current"];

struct Client {
    stream: UnixStream,
    ready: bool,
    input: Vec<u8>,
    output: Vec<u8>,
    last: Instant,
}

impl Client {
    fn send(&mut self) -> io::Result<()> {
        while !self.output.is_empty() {
            match self.stream.write(&self.output) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => { self.output.drain(..n); }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn receive(&mut self) -> io::Result<Option<Value>> {
        if self.last.elapsed() > Duration::from_secs(300) { return Err(io::ErrorKind::TimedOut.into()) }
        self.send()?;
        if !self.output.is_empty() { return Ok(None) }
        if !self.input.contains(&b'\n') {
            let mut bytes = [0; 4096];
            match self.stream.read(&mut bytes) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => self.input.extend_from_slice(&bytes[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(None),
                Err(e) => return Err(e),
            }
        }
        if self.input.len() > 65536 { return Err(io::ErrorKind::InvalidData.into()) }
        let Some(end) = self.input.iter().position(|b| *b == b'\n') else { return Ok(None) };
        self.last = Instant::now();
        let request = serde_json::from_slice(&self.input[..end])?;
        self.input.drain(..=end);
        Ok(Some(request))
    }
}

struct Job {
    path: PathBuf,
    dir: PathBuf,
    tenant: Option<u32>,
    continuous: bool,
    delete: Option<same_file::Handle>,
    delay: u32,
    poll: u32,
}

impl Job {
    fn parse(command: &str, args: &Value) -> Result<Self> {
        let path = PathBuf::from(args["filename"].as_str().context("filename is not a string")?);
        ensure!(path.is_file() || path.is_dir(), "filename does not exist");
        let dir = args.get("output-dir").context("output-dir param is mandatory")?;
        let dir = PathBuf::from(dir.as_str().context("output-dir is not a string")?);
        ensure!(dir.is_dir(), "output-dir does not exist");
        let tenant = args.get("tenant").map(|id|
            id.as_u64().and_then(|n| u32::try_from(n).ok()).context("tenant is not a number")
        ).transpose()?.filter(|&n| n > 0 && n < u32::MAX);
        let seconds = |key: &str, default| -> Result<u32> {
            let Some(value) = args.get(key) else { return Ok(default) };
            let n = value.as_i64().with_context(|| format!("{key} is not a integer"))?;
            Ok(u32::try_from(n).ok().filter(|&n| n > 0).unwrap_or(default))
        };
        let continuous = command == "pcap-file-continuous" || args["continuous"] == true;
        // Bind a destructive request to the file or directory the caller
        // actually queued. Completed also checks individual file identity.
        let delete = if args["delete-when-done"] == true {
            ensure!(!path.symlink_metadata()?.is_symlink(), "delete mode requires a regular file or directory");
            Some(same_file::Handle::from_path(&path)?)
        } else { None };
        Ok(Self { path, dir, tenant, continuous, delete,
            delay: seconds("delay", 30)?, poll: seconds("poll-interval", 5)? })
    }

    fn configure(&self, config: &mut BTreeMap<String, String>, policy: &mut crate::flow::Policy) -> Result<()> {
        if let Some(expected) = &self.delete {
            ensure!(!self.path.symlink_metadata()?.is_symlink() &&
                expected == &same_file::Handle::from_path(&self.path)?, "queued input changed before replay");
        }
        config.insert("default-log-dir".into(), self.dir.to_string_lossy().into_owned());
        config.insert("pcap-file.file".into(), self.path.to_string_lossy().into_owned());
        config.insert("pcap-file.continuous".into(), self.continuous.to_string());
        config.insert("pcap-file.delete-when-done".into(), self.delete.is_some().to_string());
        config.insert("pcap-file.delay".into(), self.delay.to_string());
        config.insert("pcap-file.poll-interval".into(), self.poll.to_string());
        if let Some(id) = self.tenant {
            config.insert("pcap-file.tenant-id".into(), id.to_string());
            policy.tunnels.set_pcap(Some(id));
        }
        Ok(())
    }
}

pub struct Server {
    tenants: Option<tenant::Tenants>,
    limits: memcap::Limits,
    listener: UnixListener,
    path: PathBuf,
    identity: (u64, u64),
    clients: Vec<Client>,
    config: BTreeMap<String, String>,
    mode: &'static str,
    interfaces: Vec<String>,
    format: crate::stats::Format,
    counters: Option<Box<crate::driver::Stats>>,
    started: Instant,
    jobs: VecDeque<Job>,
    current: Option<PathBuf>,
    last: i64,
    interrupted: bool,
    command_line_rules: bool,
}

impl Drop for Server {
    fn drop(&mut self) {
        if std::fs::symlink_metadata(&self.path).is_ok_and(|m| (m.dev(), m.ino()) == self.identity) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

pub fn enabled(value: Option<&str>, live: bool) -> bool {
    match value {
        Some("auto") => live,
        Some(s) => crate::config::boolean(s) == Some(true),
        None => false,
    }
}

pub fn path(name: Option<&str>) -> Result<PathBuf> {
    let path = crate::installation::socket(name);
    if !name.is_some_and(|n| Path::new(n).is_absolute()) {
        use std::os::unix::fs::DirBuilderExt;
        let dir = crate::installation::state_dir().join("run/suricata");
        if !dir.is_dir() {
            std::fs::DirBuilder::new().mode(0o750).create(&dir)
                .with_context(|| format!("creating {}", dir.display()))?;
        }
    }
    Ok(path)
}

impl Server {
    pub fn bind(path: &Path, config: BTreeMap<String, String>, mode: &'static str, interfaces: Vec<String>,
                policy: &crate::flow::Policy, tenants: Option<Tenants>, command_line_rules: bool) -> Result<Self> {
        let ranges = if mode == "UNIX_SOCKET" { crate::ranges::Shared::load(&config)? }
            else { Default::default() };
        let limits = memcap::Limits::new(policy, ranges);
        let listener = UnixListener::bind(path).with_context(|| path.display().to_string())?;
        let meta = std::fs::symlink_metadata(path)?;
        let server = Self { tenants, limits, listener, path: path.to_owned(), identity: (meta.dev(), meta.ino()),
            clients: Vec::new(), mode, started: Instant::now(),
            interfaces, format: crate::stats::Format::socket(&config), config,
            counters: None,
            jobs: VecDeque::new(), current: None, last: 0, interrupted: false, command_line_rules };
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        server.listener.set_nonblocking(true)?;
        Ok(server)
    }

    pub(crate) fn attach(&mut self, output: &impl crate::driver::Sink) -> Result<()> {
        self.limits.attach(output.ranges())
    }

    pub fn publish(&mut self, counts: &mut crate::driver::Stats) {
        counts.ftp_memcap = self.limits.ftp();
        // The socket reads the last synchronized sample. Never interrupt
        // packet processing to force a fresh synchronization on a request.
        if self.format.enabled { self.counters = Some(Box::new(counts.clone())); }
    }

    fn command(&mut self, request: &Value, control: &mut Control, lookup: Lookup<'_>) -> Result<Value> {
        let cmd = request["command"].as_str().context("Missing command")?;
        let args = &request["arguments"];
        let text = |key: &str| args[key].as_str().with_context(|| format!("{key} is not a string"));
        let queued = self.mode == "UNIX_SOCKET";
        ensure!(COMMANDS.contains(&cmd) || (queued && QUEUE.contains(&cmd)) ||
            (!queued && INTERFACE.contains(&cmd)), "Unknown command");
        let reports = crate::rules::Report::visible(&control.reports);
        Ok(match cmd {
            "register-tenant-handler" | "unregister-tenant-handler" | "register-tenant" |
            "reload-tenant" | "reload-tenants" | "unregister-tenant" => self.tenants.as_mut()
                .context("multi-tenant support not enabled")?.command(cmd, args, control)?,
            "command-list" | "help" => {
                let mut commands = COMMANDS.to_vec();
                if queued { commands.extend_from_slice(QUEUE); }
                else { commands.extend_from_slice(INTERFACE); }
                json!({"count":commands.len(), "commands":commands})
            }
            "get-flow-stats-by-id" => {
                let id = args["flow_id"].as_i64().context("flow_id is not an integer")?;
                lookup(Query::Flow(id as u64)).context("Not found")?
            }
            "dataset-dump" => {
                crate::rules::save_loaded_datasets(control.rules.iter(), &control.reports, control.no_random)?;
                if let Some(fw) = &control.firewall { fw.save_datasets(control.no_random)?; }
                json!("datasets dump done")
            }
            "dataset-add" | "dataset-remove" | "dataset-add-json" | "dataset-clear" | "dataset-lookup" =>
                crate::rules::dataset::control::command(&control.reports, cmd, args)?,
            "memcap-list" | "memcap-set" | "memcap-show" => self.limits.command(cmd, args, &control.hosts)?,
            "dump-counters" => {
                ensure!(self.format.enabled, "stats are disabled in the config");
                let counts = self.counters.as_deref().context("stats not yet synchronized")?;
                self.format.record(chrono::Utc::now(), counts)["stats"].take()
            }
            "ruleset-stats" => Value::Array(reports.iter().map(crate::rules::Report::counters).collect()),
            "ruleset-reload-time" => {
                Value::Array(reports.iter().map(|r| json!({"id": r.id,
                    "last_reload": r.loaded_at.or(control.last_reload).map(crate::eve::timestamp)})).collect())
            }
            "ruleset-failed-rules" => {
                let mut errors = Vec::new();
                for report in reports {
                    for error in &report.errors {
                        if errors.len() == crate::rules::ERROR_LIMIT { break }
                        let mut row = error.clone();
                        row["tenant_id"] = json!(report.id);
                        errors.push(row);
                    }
                }
                Value::Array(errors)
            }
            "iface-bypassed-stat" | "ebpf-bypassed-stat" => bail!("Bypass not enabled"),
            "iface-list" => json!({"count": self.interfaces.len(), "ifaces": &self.interfaces}),
            "iface-stat" => {
                let iface = args["iface"].as_str().context("Iface is not a string")?;
                ensure!(self.interfaces.iter().any(|s| s == iface), "Iface does not exist");
                lookup(Query::Interface(iface)).context("Interface counters unavailable")?
            }
            "version" => json!(env!("CARGO_PKG_VERSION")),
            "uptime" => json!(self.started.elapsed().as_secs()),
            "capture-mode" => json!(self.mode),
            "running-mode" => json!(control.runmode),
            "conf-get" => json!(self.config.get(text("variable")?).context("Unable to get value")?),
            "shutdown" => {
                control.signals.stop.store(true, Ordering::Relaxed);
                json!("Closing Suricata")
            }
            "reopen-log-files" => {
                control.signals.reopen.store(true, Ordering::Relaxed);
                json!("done")
            }
            "reload-rules" | "ruleset-reload-rules" | "ruleset-reload-nonblocking" => {
                ensure!(!self.command_line_rules,
                    "Live rule reload not possible if -s or -S option used at runtime.");
                if cmd == "ruleset-reload-nonblocking" {
                    ensure!(control.signals.reload.compare_exchange(false, true, Ordering::Relaxed,
                        Ordering::Relaxed).is_ok(), "Reload already in progress");
                } else {
                    ensure!(!control.signals.reload.load(Ordering::Relaxed), "Reload already in progress");
                    control.reload_and_log();
                }
                // Acknowledge the request, even when the load rolled back.
                // Only a successful activation advances ruleset-reload-time.
                json!("done")
            }
            "add-hostbit" | "remove-hostbit" | "list-hostbit" => {
                let ip = text("ipaddress")?.parse()?;
                let now = chrono::Utc::now().timestamp_micros();
                if cmd == "list-hostbit" {
                    let bits = control.hosts.list(ip, now);
                    return Ok(json!({"count": bits.len(), "hostbits": bits}));
                }
                let name = text("hostbit")?;
                ensure!(control.rules.iter().flat_map(|r| &r.hosts).any(|op| op.is_host() && op.name == name), "hostbit not found");
                if cmd == "add-hostbit" {
                    let seconds = args["expire"].as_u64().and_then(|n| u32::try_from(n).ok())
                        .context("expire is not a uint32")?;
                    ensure!(now.div_euclid(1_000_000) + i64::from(seconds) <= i64::from(u32::MAX), "couldn't set host expire");
                    ensure!(control.hosts.set(ip, name, now, seconds), "host table full");
                    json!("hostbit added")
                } else {
                    ensure!(control.hosts.remove(ip, name), "hostbit not found");
                    json!("hostbit removed")
                }
            }
            "pcap-file" | "pcap-file-continuous" => {
                ensure!(self.jobs.len() < 1024, "Unable to add file to list");
                self.jobs.push_back(Job::parse(cmd, args)?);
                json!("Successfully added file to list")
            }
            "pcap-file-number" => json!(self.jobs.len()),
            "pcap-file-list" => json!({"count": self.jobs.len(),
                "files": self.jobs.iter().map(|j| &j.path).collect::<Vec<_>>()}),
            "pcap-current" => json!(self.current.as_deref().unwrap_or(Path::new("None"))),
            "pcap-last-processed" => json!(self.last),
            "pcap-interrupt" => {
                self.interrupted = self.current.is_some();
                json!("Interrupted")
            }
            _ => bail!("Unknown command"),
        })
    }

    fn service(&mut self, client: &mut Client, control: &mut Control, lookup: Lookup<'_>) -> io::Result<()> {
        let Some(request) = client.receive()? else { return Ok(()) };
        let response = if !client.ready {
            client.ready = request["version"] == "0.2";
            json!({"return": if client.ready { "OK" } else { "NOK" }})
        } else {
            match self.command(&request, control, lookup) {
                Ok(value) => json!({"return": "OK", "message": value}),
                Err(err) => json!({"return": "NOK", "message": err.to_string()}),
            }
        };
        writeln!(client.output, "{response}")?;
        client.send()
    }

    fn poll(&mut self, control: &mut Control, lookup: Lookup<'_>) -> Result<bool> {
        while self.clients.len() < 32 {
            match self.listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(true)?;
                    self.clients.push(Client { stream, ready: false, last: Instant::now(),
                        input: Vec::new(), output: Vec::new() });
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e.into()),
            }
        }
        let mut clients = std::mem::take(&mut self.clients);
        clients.retain_mut(|client| self.service(client, control, lookup).is_ok());
        self.clients = clients;
        Ok(!self.interrupted && !control.signals.stop.load(Ordering::Relaxed))
    }
}

pub fn poll(control: &mut Control, lookup: Lookup<'_>) -> Result<bool> {
    let Some(mut server) = control.server.take() else { return Ok(true) };
    let result = server.poll(control, lookup);
    control.server = Some(server);
    result
}

pub fn run(control: &mut Control, config: &BTreeMap<String, String>, verify: bool,
           policy: crate::flow::Policy, modules: &[suricata_plugin::Module],
           initial: crate::observe::OutputPlugins, placement: &mut crate::affinity::Settings) -> Result<()> {
    // ready() can permanently set RLIMIT_NPROC to zero. Start every
    // background thread before advertising readiness, even for a queue
    // that is initially empty.
    let maintenance = crate::output::Maintenance::start(config, placement, true)?;
    let heartbeat = std::sync::Arc::new(crate::control::Heartbeat::new(config.get("heartbeat.output-flush-interval")));
    heartbeat.prepare_queue()?;
    control.ready()?;
    if let Some(binding) = placement.assign(crate::affinity::WORKER, None) { binding.apply(); }
    let mut prepared = Some(initial);
    println!("Engine started");
    while control.running()? && poll(control, &mut |_| None)? {
        let server = control.server.as_mut().unwrap();
        let Some(request) = server.jobs.pop_front() else {
            std::thread::sleep(Duration::from_millis(5));
            continue;
        };
        let path = &request.path;
        server.current = Some(path.clone());
        let result = (|| -> Result<()> {
            let mut job = config.clone();
            let mut policy = policy.clone();
            request.configure(&mut job, &mut policy)?;
            job.insert("pcap-file.file".into(), path.display().to_string());
            let filter = job.get("bpf-filter").map(String::as_str);
            let (capture, input) = crate::input_files::Files::open(path, filter, &job)?;
            let mut plugins = match prepared.take() {
                Some(plugins) => plugins,
                None => crate::observe::OutputPlugins::open(modules, &job)?,
            };
            heartbeat.begin_job()?;
            let mut output = crate::output::Outputs::open(&job, input, &control.signals,
                control.firewall.is_some(), crate::output::Origin { ips: policy.ips, ..Default::default() },
                Some(&mut plugins), Some(heartbeat.clone()))?;
            control.server.as_mut().unwrap().attach(&output)?;
            output.attach_maintenance(&mut policy, maintenance.clone(), None)?;
            output.prepare_magic(&job, control)?;
            heartbeat.start(&job)?;
            let result = crate::driver::run(capture, control, verify, policy, &mut output)
                .and(output.report_recyclers(&job));
            drop(output);
            heartbeat.finish_job(&job)?;
            result.and(plugins.finish().map_err(Into::into))
        })();
        if let Err(err) = result { eprintln!("Replay of {} failed: {err:#}", path.display()); }
        let server = control.server.as_mut().unwrap();
        server.current = None;
        server.interrupted = false;
        server.last = chrono::Utc::now().timestamp_millis();
    }
    if let Some(unused) = prepared { unused.finish()?; }
    Ok(())
}
