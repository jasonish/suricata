//! Output scripts have a dedicated interpreter. Only they get a write-only
//! file API, scoped to direct children of the configured log directory.
use super::{context, file, Event, Limits, Runtime, Script};
use crate::decoder_events::Wire;
use crate::driver::{Alert, Sink, Stats, Transaction};
use crate::flow::Flow;
use crate::rules::Rule;
use anyhow::{bail, ensure, Context, Result};
use mlua::{Function, Lua, Table, UserData, UserDataMethods, Value};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

pub(super) struct Files {
    dir: PathBuf,
    input: Option<Arc<same_file::Handle>>,
}

struct OutputKey;

struct LogFile(Option<File>);

impl Files {
    fn open(&self, path: &str, mode: &str) -> io::Result<LogFile> {
        let append = match mode {
            "w" | "wb" => false,
            "a" | "ab" => true,
            _ => return Err(io::Error::other("expected write or append mode")),
        };
        let name = Path::new(path).strip_prefix(&self.dir)
            .map_err(|_| io::Error::other("expected a path in the log directory"))?;
        let mut parts = name.components();
        let (Some(Component::Normal(filename)), None) = (parts.next(), parts.next()) else {
            return Err(io::Error::other("expected a single log filename"))
        };
        let mut options = OpenOptions::new();
        options.write(true).append(append).create(true);
        #[cfg(unix)]
        {
            use nix::fcntl::OFlag;
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags((OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK).bits());
        }
        let file = options.open(self.dir.join(filename))?;
        let metadata = file.metadata()?;
        if !metadata.is_file() { return Err(io::Error::other("expected a regular log file")) }
        #[cfg(unix)]
        if std::os::unix::fs::MetadataExt::nlink(&metadata) != 1 {
            return Err(io::Error::other("expected a single-link log file"))
        }
        if let Some(input) = &self.input {
            if same_file::Handle::from_file(file.try_clone()?)? == **input {
                return Err(io::Error::other("log file is also the input file"))
            }
        }
        if !append { file.set_len(0)?; }
        Ok(LogFile(Some(file)))
    }

    pub(super) fn install(self, lua: &Lua, env: &Table) -> mlua::Result<()> {
        let io = lua.create_table()?;
        io.set("open", lua.create_function(move |_, (path, mode): (String, String)| {
            match self.open(&path, &mode) {
                Ok(file) => Ok((Some(file), None)),
                Err(err) => Ok((None, Some(err.to_string()))),
            }
        })?)?;
        // A script can register its own values without obtaining mlua's
        // private registry, its callbacks, or other scripts' state.
        let registry = lua.create_table()?;
        registry.set(lua.create_any_userdata(OutputKey)?, io.clone())?;
        let debug = lua.create_table()?;
        debug.set("getregistry", lua.create_function(move |_, ()| Ok(registry.clone()))?)?;
        env.set("debug", debug)?;
        // Output scripts can recover from ordinary API errors. Budget
        // violations must still terminate the entire callback.
        env.set("pcall", lua.create_function(|lua, (function, args): (Function, mlua::MultiValue)| {
            match function.call::<mlua::MultiValue>(args) {
                Ok(mut values) => {
                    values.push_front(Value::Boolean(true));
                    Ok(values)
                }
                Err(error) => {
                    let mut cause = &error;
                    while let mlua::Error::CallbackError { cause: inner, .. } = cause { cause = inner; }
                    if matches!(cause, mlua::Error::MemoryError(_)) || cause.downcast_ref::<super::LimitError>().is_some() {
                        return Err(error)
                    }
                    lua.pack_multi((false, error.to_string()))
                }
            }
        })?)?;
        env.set("io", io)
    }
}

impl LogFile {
    fn file(&mut self) -> mlua::Result<&mut File> {
        self.0.as_mut().ok_or_else(|| mlua::Error::runtime("file is closed"))
    }
}

impl UserData for LogFile {
    fn add_methods<M: UserDataMethods<Self>>(m: &mut M) {
        m.add_method_mut("write", |_, log, parts: mlua::Variadic<mlua::String>| {
            let file = log.file()?;
            for data in parts { file.write_all(&data.as_bytes())?; }
            Ok(true)
        });
        m.add_method_mut("flush", |_, log, ()| {
            log.file()?.flush()?;
            Ok(true)
        });
        m.add_method_mut("close", |_, log, ()| {
            log.file()?.flush()?;
            log.0.take();
            Ok(true)
        });
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Kind { Stream(bool), File, Dns, Dnp3, Ntp, Ssh, Tls, Smtp, Http, Stats, Flow, Packet, Alert }

pub(crate) struct Logger {
    state: Runtime,
    limits: Limits,
    kind: Kind,
    name: PathBuf,
    file_options: crate::config::outputs::FileOptions,
    stats: Option<Box<crate::eve::Writer<io::Sink>>>,
}

impl Logger {
    pub(crate) fn load(config: &BTreeMap<String, String>, prefix: &str, dir: &Path,
                       input: Option<Arc<same_file::Handle>>,
                       sets: &crate::rules::dataset::ScriptSets) -> Result<Vec<Self>> {
        let base = config.get(&format!("{prefix}.scripts-dir")).map_or(Path::new("."), Path::new);
        let key = format!("{prefix}.scripts.");
        let mut scripts: Vec<_> = config.iter().filter_map(|(k, v)| {
            Some((k.strip_prefix(&key)?.parse::<usize>().ok()?, base.join(v)))
        }).collect();
        scripts.sort_by_key(|(index, _)| *index);
        let limits = Limits::parse(config)?;
        scripts.into_iter().map(|(_, path)| {
            Self::new(&path, config, limits, Files { dir: dir.to_owned(), input: input.clone() }, sets)
                .with_context(|| format!("lua: {}", path.display()))
        }).collect()
    }

    fn new(path: &Path, config: &BTreeMap<String, String>, limits: Limits, files: Files,
           sets: &crate::rules::dataset::ScriptSets) -> Result<Self> {
        let program = Script::read(path.to_owned(), Vec::new(), limits, sets.clone(), config)?;
        let mut state = Runtime::with_output(&program, Some(files))?;
        let init = state.environment.get::<Function>("init")?;
        state.reset(limits, 0)?;
        let needs = init.call::<Table>(state.lua.create_table()?)?;
        let mut protocol = None;
        let mut kind = None;
        let mut filter = None;
        let mut streaming = None;
        for pair in needs.pairs::<Value, Value>() {
            let (key, value) = pair?;
            let Value::String(key) = key else { continue };
            let key = key.to_str()?;
            let value = value.as_string().context("invalid Lua logger value")?.to_str()?.to_string();
            match key.as_ref() {
                "protocol" => protocol = Some(value),
                "type" => kind = Some(value),
                "filter" => filter = Some(value),
                "streaming" => streaming = Some(value),
                _ => bail!("unsupported Lua logger option {key}"),
            }
        }
        let kind = if let Some(source) = streaming {
            ensure!(protocol.is_none() && filter.is_none() && matches!(kind.as_deref(), None | Some("streaming")),
                "incompatible streaming logger options");
            ensure!(matches!(source.as_str(), "tcp" | "http"), "unsupported streaming argument: {source}");
            Kind::Stream(source == "http")
        } else { match (protocol.as_deref(), kind.as_deref(), filter.as_deref()) {
            (Some("dns"), None, None) => Kind::Dns,
            (Some("dnp3"), None, None) => Kind::Dnp3,
            (Some("ntp"), None, None) => Kind::Ntp,
            (Some("ssh"), None, None) => Kind::Ssh,
            (Some("tls"), None, None) => Kind::Tls,
            (Some("smtp"), None, None) => Kind::Smtp,
            // A protocol takes precedence over type=flow. In particular
            // HTTP registers a transaction callback for each request.
            (Some("http"), None | Some("flow"), None) => Kind::Http,
            (None, Some("file"), None) => Kind::File,
            (None, Some("stats"), None) => Kind::Stats,
            (None, Some("flow"), None) => Kind::Flow,
            (None, Some("packet"), None) => Kind::Packet,
            (None, Some("packet"), Some("alerts")) => Kind::Alert,
            _ => bail!("unsupported Lua logger type"),
        } };
        ensure!(matches!(state.environment.get::<Value>("log")?, Value::Function(_)), "missing log function");
        state.reset(limits, 0)?;
        if let Some(setup) = state.environment.get::<Option<Function>>("setup")? {
            setup.call::<()>(state.lua.create_table()?)?;
        }
        state.lua.gc_collect()?;
        state.baseline = state.lua.used_memory();
        let stats = (kind == Kind::Stats).then(|| Box::new(crate::eve::Writer::new(
            io::sink(), config, "", false, Default::default())));
        Ok(Self { state, limits, kind, name: path.to_owned(), file_options: crate::config::outputs::FileOptions::from_config(config), stats })
    }

    pub(crate) fn transaction_logger(&self) -> Option<&'static str> {
        match self.kind {
            Kind::Dns => Some("dns"),
            Kind::Dnp3 => Some("dnp3"),
            Kind::Ntp => Some("ntp"),
            Kind::Ssh => Some("ssh"),
            Kind::Tls => Some("tls"),
            Kind::Smtp => Some("smtp"),
            Kind::Http => Some("http"),
            Kind::File => Some("files"),
            _ => None,
        }
    }

    pub(crate) fn packet_logger(&self) -> bool { self.kind == Kind::Packet }

    fn file(&mut self, flow: &Flow, reverse: bool, number: Option<u64>, info: file::Info) -> io::Result<()> {
        let (packet, wire) = packet_metadata(flow, reverse, number);
        self.call(None, Some(flow), Some(Event::File(&info)), Some((&packet, wire)), None)
    }

    fn call(&mut self, rule: Option<&Rule>, flow: Option<&Flow>, event: Option<Event>,
            packet: Option<(&crate::decode::Packet, Wire)>, stats: Option<&serde_json::Value>) -> io::Result<()> {
        let lua = &self.state.lua;
        let chunk = if let Some(Event::Chunk(chunk)) = &event { Some(*chunk) } else { None };
        let tx_id = match &event {
            Some(Event::Chunk(chunk)) => chunk.http.map(|(id, _)| id as f64),
            Some(Event::File(f)) => Some(f.tx as f64),
            Some(Event::Dnp3(tx)) => Some((tx.tx_num - 1) as f64),
            Some(Event::Smtp(tx)) => Some(tx.id as f64),
            Some(Event::Tls(_) | Event::Ssh(_)) => Some(0.0),
            _ => None,
        };
        let run = || {
            self.state.reset(self.limits, chunk.map_or(0, |c| c.data.len()))?;
            context::log(lua, rule, flow, event, packet, || {
                let function = self.state.environment.get::<Function>("log")?;
                let args = lua.create_table()?;
                if let Some(id) = tx_id { args.set("tx_id", id)?; }
                if let Some(chunk) = chunk {
                    let stream = lua.create_table()?;
                    stream.set("data", lua.create_string(chunk.data)?)?;
                    stream.set("open", chunk.open)?;
                    stream.set("close", chunk.close)?;
                    stream.set("to_server", !chunk.reverse)?;
                    stream.set("to_client", chunk.reverse)?;
                    args.set("stream", stream)?;
                }
                if let Some(stats) = stats { counters(lua, &args, "", stats)?; }
                function.call::<()>(args)
            })
        };
        if let Err(err) = run() {
            let (flag, detail) = super::Errors::default().record(&err);
            if self.state.warned & flag == 0 {
                let line = format!("Info: output-lua: failed to run script: {}: {detail}", self.name.display());
                if let Some(log) = lua.app_data_ref::<Arc<super::Log>>() {
                    if let Err(e) = crate::rules::log_load(&log.0, &line) {
                        eprintln!("Warning: lua: cannot write log: {e:#}");
                    }
                }
                eprintln!("{line}");
                self.state.warned |= flag;
            }
        }
        Ok(())
    }
}

fn counters(lua: &Lua, args: &Table, prefix: &str, value: &serde_json::Value) -> mlua::Result<()> {
    if let Some(obj) = value.as_object() {
        for (name, child) in obj {
            let name = if prefix.is_empty() { name.clone() } else { format!("{prefix}.{name}") };
            counters(lua, args, &name, child)?;
        }
    } else if let Some(n) = value.as_u64() {
        let entry = lua.create_table()?;
        entry.set("name", prefix)?;
        entry.set("value", n)?;
        args.push(entry)?;
    }
    Ok(())
}

fn packet_metadata(flow: &Flow, reverse: bool, number: Option<u64>) -> (crate::decode::Packet<'_>, Wire<'_>) {
    let packet = flow.endpoint_packet(reverse);
    let wire = Wire { interface: None, ingress: Default::default(), link: 0, time: if number.is_some() { flow.end } else { flow.timeout_time }, frame: &[], number: number.unwrap_or(0) };
    (packet, wire)
}

impl Sink for Logger {
    fn streaming(&self, http: bool) -> bool { self.kind == Kind::Stream(http) }

    fn chunk(&mut self, flow: &Flow, chunk: crate::driver::Chunk<'_>) -> io::Result<()> {
        if !self.streaming(chunk.http.is_some()) { return Ok(()) }
        self.call(None, Some(flow), Some(Event::Chunk(chunk)), None, None)
    }

    fn dns(&mut self, item: Transaction<'_>) -> io::Result<()> {
        if self.kind != Kind::Dns || item.message.kind != crate::dns::Kind::Dns { return Ok(()) }
        self.call(None, Some(item.flow), Some(Event::Dns(item.message)), Some((item.packet, item.wire)), None)
    }

    fn smtp(&mut self, item: crate::smtp::Event<'_>) -> io::Result<()> {
        if self.kind == Kind::File {
            if let Some(file) = item.file.and_then(|i| item.state.files.get(i)) {
                let info = self.file_options.smtp(item.state, file);
                self.file(item.flow, false, item.number, info)?;
            }
            return Ok(())
        }
        if self.kind != Kind::Smtp || item.alert.is_some() || item.file.is_some() || item.frame.is_some() {
            return Ok(())
        }
        let (packet, wire) = packet_metadata(item.flow, false, item.number);
        self.call(None, Some(item.flow), Some(Event::Smtp(item.state)), Some((&packet, wire)), None)
    }

    fn tls(&mut self, item: crate::tls::Event<'_>) -> io::Result<()> {
        if self.kind != Kind::Tls || item.alert.is_some() { return Ok(()) }
        let (packet, wire) = packet_metadata(item.flow, true, item.number);
        self.call(None, Some(item.flow), Some(Event::Tls(item.state)), Some((&packet, wire)), None)
    }

    fn ssh(&mut self, flow: &Flow, number: Option<u64>, alert: Option<(&Rule, bool)>,
           _: Option<&crate::ssh::Frame>) -> io::Result<()> {
        if self.kind != Kind::Ssh || alert.is_some() { return Ok(()) }
        let Some(state) = flow.ssh.as_deref() else { return Ok(()) };
        let (packet, wire) = packet_metadata(flow, false, number);
        self.call(None, Some(flow), Some(Event::Ssh(state)), Some((&packet, wire)), None)
    }

    fn datagram(&mut self, item: crate::datagram::Event<'_>) -> io::Result<()> {
        if self.kind != Kind::Ntp || item.rule.is_some() || item.tx.protocol != crate::datagram::Protocol::Ntp {
            return Ok(())
        }
        self.call(None, Some(item.flow), Some(Event::Datagram(item.tx)), None, None)
    }

    fn http(&mut self, item: crate::http::Event<'_>) -> io::Result<()> {
        if self.kind == Kind::File && item.file {
            let info = self.file_options.http(item);
            // The HTTP/1 range and its assembled file share a tracking
            // ID in the reference. Lua resolves both callbacks to the
            // first file in that transaction's direction. HTTP/2 uses
            // distinct IDs and emits both sets of metadata.
            if item.whole.is_some() {
                self.file(item.flow, item.reverse, item.number, info.clone())?;
            }
            return self.file(item.flow, item.reverse, item.number, info)
        }
        if self.kind != Kind::Http || item.rule.is_some() || item.file { return Ok(()) }
        let (packet, wire) = packet_metadata(item.flow, item.reverse, item.number);
        self.call(None, Some(item.flow), Some(Event::Http(item.tx)), Some((&packet, wire)), None)
    }

    fn file_logging(&self) -> bool { self.kind == Kind::File }

    fn smb(&mut self, item: crate::smb::Event<'_>) -> io::Result<()> {
        if self.kind == Kind::File && item.rule.is_none() {
            if let Some(file) = item.file {
                self.file(item.flow, item.reverse, item.number, file::Info::smb(file))?;
            }
        }
        Ok(())
    }

    fn nfs(&mut self, item: crate::nfs::Event<'_>) -> io::Result<()> {
        if self.kind == Kind::File && item.file {
            if let Some(data) = &item.tx.data {
                let info = self.file_options.nfs(item.tx, data);
                self.file(item.flow, item.reverse, item.number, info)?;
            }
        }
        Ok(())
    }

    fn transfer(&mut self, item: crate::ftp::data::Event<'_>) -> io::Result<()> {
        if self.kind != Kind::File || !item.file { return Ok(()) }
        self.file(item.flow, item.transfer.reverse, item.number, self.file_options.ftp(item.transfer, item.flow))
    }

    fn http2(&mut self, item: crate::http2::Event<'_>) -> io::Result<()> {
        if self.kind != Kind::File { return Ok(()) }
        let Some(dir) = item.file else { return Ok(()) };
        let info = self.file_options.http2(item.tx, dir, item.flow, item.stored);
        let whole = item.whole.map(|w| self.file_options.whole(item.flow, item.tx, w));
        let mut files = [Some(info), whole];
        if item.whole_first() { files.swap(0, 1); }
        for info in files.into_iter().flatten() { self.file(item.flow, dir == 1, item.number, info)?; }
        Ok(())
    }

    fn dnp3(&mut self, item: crate::dnp3::Event<'_>) -> io::Result<()> {
        if self.kind != if item.rule.is_some() { Kind::Alert } else { Kind::Dnp3 } { return Ok(()) }
        let (packet, wire) = packet_metadata(item.flow, !item.tx.is_request, item.wire.map(|w| w.number));
        self.call(item.rule, Some(item.flow), Some(Event::Dnp3(item.tx)), Some((&packet, item.wire.unwrap_or(wire))), None)
    }

    fn packet(&mut self, packet: &crate::decode::Packet, wire: Wire) -> io::Result<()> {
        if self.kind != Kind::Packet { return Ok(()) }
        self.call(None, None, Some(Event::Packet(packet, wire)), None, None)
    }

    fn raw(&mut self, flow: &Flow, rule: &Rule, reverse: bool, trigger: Option<crate::stream::Trigger<'_>>, _: Option<&serde_json::Value>) -> io::Result<()> {
        let number = trigger.map(|t| t.number);
        if self.kind != Kind::Alert { return Ok(()) }
        let (packet, wire) = packet_metadata(flow, reverse, number);
        self.call(Some(rule), Some(flow), Some(Event::Packet(&packet, wire)), None, None)
    }

    fn alert(&mut self, item: Alert<'_>) -> io::Result<()> {
        if self.kind != Kind::Alert { return Ok(()) }
        let wire = Wire { interface: None, ingress: Default::default(), link: item.link, time: item.time, frame: item.frame, number: item.number };
        self.call(Some(item.rule), item.tracked.map(|(f, _)| f), item.dns.map(|(_, tx)| Event::Dns(tx)),
            Some((item.packet, wire)), None)
    }

    fn flow(&mut self, flow: &Flow) -> io::Result<()> {
        if self.kind != Kind::Flow { return Ok(()) }
        self.call(None, Some(flow), None, None, None)
    }

    fn stats(&mut self, time: chrono::DateTime<chrono::Utc>, counts: &Stats) -> io::Result<()> {
        let Some(writer) = &mut self.stats else { return Ok(()) };
        let event = writer.stats_record(time, counts);
        self.call(None, None, None, None, Some(&event["stats"]))
    }

    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}

impl Drop for Logger {
    fn drop(&mut self) {
        let shutdown = || -> mlua::Result<()> {
            // Finalize all released callback objects before deinit. A
            // surviving script handle has no access to any packet by now.
            self.state.lua.gc_collect()?;
            self.state.reset(self.limits, 0)?;
            if let Some(f) = self.state.environment.get::<Option<Function>>("deinit")? {
                f.call::<()>(self.state.lua.create_table()?)?;
            }
            Ok(())
        };
        if let Err(e) = shutdown() { eprintln!("Warning: lua: {}: {e}", self.name.display()); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_files_respect_directory_and_live_input() {
        let dir = std::env::temp_dir().join(format!("suricata-lua-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let input = dir.join("input");
        std::fs::write(&input, b"capture").unwrap();
        let files = Files { dir: dir.clone(), input: Some(Arc::new(same_file::Handle::from_path(&input).unwrap())) };
        let open = |name: &str, mode: &str| files.open(dir.join(name).to_str().unwrap(), mode);
        assert!(open("input", "w").is_err());
        assert_eq!(std::fs::read(&input).unwrap(), b"capture");
        assert!(open("log", "r").is_err());
        assert!(open("../outside", "w").is_err());
        assert!(open("subdir/file", "a").is_err());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&input, dir.join("link")).unwrap();
            assert!(open("link", "w").is_err());
            std::fs::remove_file(dir.join("link")).unwrap();
        }
        for (mode, bytes) in [("w", "old"), ("w", "new"), ("a", " tail")] {
            open("log", mode).unwrap().file().unwrap().write_all(bytes.as_bytes()).unwrap();
        }
        assert_eq!(std::fs::read(dir.join("log")).unwrap(), b"new tail");
        drop(files);
        std::fs::remove_file(dir.join("log")).unwrap();
        std::fs::remove_file(input).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }
}
