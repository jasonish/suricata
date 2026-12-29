//! Regular files, including numbered EVE files. Check for reopen between
//! records so a timestamp change cannot split one JSON event over two files.
use super::{Signals, Arc, AtomicUsize, Ordering};
use super::rotation::{Interval, Schedule};
use anyhow::{Context, Result};
use chrono::{DateTime, Local, Utc};
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy)]
pub struct Options {
    append: bool,
    #[cfg(unix)]
    mode: Option<u32>,
    buffer: usize,
    interval: Option<Interval>,
}

impl Options {
    fn load<'a>(get: impl Fn(&str) -> Option<&'a str>) -> Result<Self> {
        let interval = get("rotate-interval").map(Interval::parse).transpose()?;
        let append = get("append").is_none_or(|v| crate::config::boolean(v) == Some(true));
        #[cfg(unix)]
        let mode = get("filemode").and_then(|v| u32::from_str_radix(v, 8).ok()).filter(|v| *v != 0);
        let buffer = get("buffer-size").map(crate::config::size::size_u32)
            .transpose().context("invalid log buffer-size")?.unwrap_or(0) as usize;
        Ok(Self { append, #[cfg(unix)] mode, buffer, interval })
    }

    fn writer(&self, path: &Path, input: &Option<Arc<same_file::Handle>>, now: DateTime<Utc>,
              reopen: bool) -> io::Result<BufWriter<File>> {
        let path = filename(path, now);
        if let Some(dir) = path.parent() { std::fs::create_dir_all(dir)?; }
        let append = self.append || reopen;
        let file = OpenOptions::new().write(true).append(append).create(true).open(&path)?;
        // Check identity on the opened descriptor before applying append=no
        // or filemode, including after a hard link or symlink change.
        if let Some(input) = input {
            if **input == same_file::Handle::from_file(file.try_clone()?)? {
                return Err(io::Error::other("EVE output and input PCAP must be different files"));
            }
        }
        if !append && file.metadata()?.is_file() { file.set_len(0)?; }
        #[cfg(unix)]
        if let Some(mode) = self.mode {
            use std::os::unix::fs::PermissionsExt;
            if let Err(e) = file.set_permissions(std::fs::Permissions::from_mode(mode)) {
                eprintln!("Could not chmod {} to {mode:o}: {e}", path.display());
            }
        }
        // A formatted record may consist of hundreds of small writes.
        // Batch them even in unbuffered mode and flush the complete record.
        Ok(if self.buffer == 0 { BufWriter::new(file) } else { BufWriter::with_capacity(self.buffer, file) })
    }
}

fn filename(path: &Path, now: DateTime<Utc>) -> PathBuf {
    let Some(pattern) = path.to_str().filter(|s| s.contains('%')) else { return path.to_owned() };
    let items = chrono::format::StrftimeItems::new_lenient(pattern);
    now.with_timezone(&Local).format_with_items(items).to_string().into()
}

mod heartbeat;
pub use heartbeat::Heartbeat;

#[cfg(unix)]
mod socket;

#[derive(Clone, Copy)]
pub struct Target<'a> {
    pub kind: &'a str,
    pub config: &'a std::collections::BTreeMap<String, String>,
    pub live: bool,
}

impl Target<'_> {
    // The legacy type key selects an EVE destination. The generic
    // file opener only reads filetype when choosing socket transport.
    pub fn eve_type<'a>(get: impl Fn(&str) -> Option<&'a str>) -> &'a str {
        get("filetype").or_else(|| get("type")).unwrap_or("regular")
    }

    pub fn builtin(name: &str) -> bool {
        matches!(name, "regular" | "file" | "unix_stream" | "unix_dgram") ||
            cfg!(unix) && matches!(name, "syslog" | "nullsink")
    }

    fn report<'a>(self, path: &Path, get: impl Fn(&str) -> Option<&'a str>) -> Result<()> {
        let kind = self.kind;
        let mode = get("filetype").unwrap_or("regular");
        let filename = get("filename").or_else(|| path.file_name()?.to_str()).unwrap_or_default();
        if self.live && matches!(mode, "unix_stream" | "unix_dgram") {
            crate::logging::write(self.config, "Info: logopenfile: Setting logging socket of non-blocking in live mode.")?;
        }
        crate::logging::write(self.config, &format!(
            "Info: logopenfile: {kind} output device ({mode}) initialized: {filename}"))
    }
}

pub enum Log {
    #[cfg(unix)]
    Socket(socket::Socket),
    #[cfg(unix)]
    Writer(Box<dyn Write + Send>),
    Local(Regular),
    Shared(Arc<std::sync::Mutex<Regular>>),
}

impl Log {
    pub fn open<'a>(path: PathBuf, input: Option<Arc<same_file::Handle>>, signals: &Signals,
                    get: impl Fn(&str) -> Option<&'a str>, heartbeat: &Heartbeat, target: Target<'_>) -> Result<Self> {
        let options = Options::load(&get)?;
        let log = match get("filetype").unwrap_or("regular") {
            "regular" | "file" =>
                heartbeat.register(Regular::open(path.clone(), input, &signals.generation, options)?)?,
            #[cfg(unix)]
            mode @ ("unix_stream" | "unix_dgram") =>
                Self::Socket(socket::Socket::open(path.clone(), mode == "unix_dgram", target)),
            mode => anyhow::bail!("unsupported filetype {mode} for {}", target.kind),
        };
        if !log.socket() {
            let buffering = if options.buffer == 0 { "non-buffered".to_owned() }
                else { format!("buffered [limit {} bytes]", options.buffer) };
            crate::logging::write(target.config, &format!(
                "Config: logopenfile: Setting output to {} {buffering}", filename(&path, Utc::now()).display()))?;
        }
        target.report(&path, get)?;
        Ok(log)
    }

    pub(crate) fn socket(&self) -> bool {
        #[cfg(unix)]
        { matches!(self, Self::Socket(_)) }
        #[cfg(not(unix))]
        { false }
    }

    fn with<T>(&mut self, f: impl FnOnce(&mut dyn Write) -> io::Result<T>) -> io::Result<T> {
        match self {
            #[cfg(unix)]
            Self::Socket(socket) => f(socket),
            #[cfg(unix)]
            Self::Writer(writer) => f(writer.as_mut()),
            Self::Local(file) => f(file),
            Self::Shared(file) => {
                let mut file = file.lock().map_err(|_| io::Error::other("log writer failed"))?;
                f(&mut *file)
            }
        }
    }
}

impl Write for Log {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.with(|file| file.write(bytes))
    }

    fn write_fmt(&mut self, args: std::fmt::Arguments<'_>) -> io::Result<()> {
        self.with(|file| file.write_fmt(args))
    }

    fn flush(&mut self) -> io::Result<()> { self.with(|file| file.flush()) }
}

pub struct Regular {
    writer: BufWriter<File>,
    path: PathBuf,
    generation: Arc<AtomicUsize>,
    opened: usize,
    input: Option<Arc<same_file::Handle>>,
    options: Options,
    schedule: Option<Schedule>,
}

impl Regular {
    fn open(path: PathBuf, input: Option<Arc<same_file::Handle>>, generation: &Arc<AtomicUsize>,
               options: Options) -> io::Result<Self> {
        let opened = generation.load(Ordering::Relaxed);
        let now = Utc::now();
        let writer = options.writer(&path, &input, now, false)?;
        Ok(Self { writer, path, generation: Arc::clone(generation), opened, input, options,
            schedule: options.interval.map(|interval| Schedule::new(interval, now)) })
    }

    fn prepare(&mut self) -> io::Result<()> {
        let generation = self.generation.load(Ordering::Relaxed);
        if generation == self.opened && self.schedule.is_none() { return Ok(()) }
        self.check(generation, Utc::now())
    }

    fn check(&mut self, generation: usize, now: DateTime<Utc>) -> io::Result<()> {
        let forced = generation != self.opened;
        if let Some(schedule) = &mut self.schedule {
            if !schedule.due(now, forced, &Local) { return Ok(()) }
        } else if !forced { return Ok(()) }
        self.writer.flush()?;
        self.opened = generation;
        match self.options.writer(&self.path, &self.input, now, true) {
            Ok(writer) => {
                self.writer = writer;
                if forced { eprintln!("Reopened {}", self.path.display()); }
            }
            Err(err) => eprintln!("Reopen failed, retaining previous log: {err}"),
        }
        Ok(())
    }
}

impl Write for Regular {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.prepare()?;
        if self.options.buffer == 0 { self.writer.get_mut().write(bytes) } else { self.writer.write(bytes) }
    }

    fn write_fmt(&mut self, args: std::fmt::Arguments<'_>) -> io::Result<()> {
        self.prepare()?;
        self.writer.write_fmt(args)?;
        if self.options.buffer == 0 { self.writer.flush()?; }
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()?;
        // Honour an explicit reopen even for an idle output.
        let generation = self.generation.load(Ordering::Relaxed);
        if generation != self.opened { self.check(generation, Utc::now())?; }
        Ok(())
    }
}

/// All files share a rotation generation, but each emitting thread
/// owns a separate numbered EVE file for the lifetime of this output.
pub enum EveLog {
    Regular(Log),
    Threaded {
        path: std::path::PathBuf,
        input: Option<Arc<same_file::Handle>>,
        generation: Arc<AtomicUsize>,
        options: Options,
        heartbeat: Arc<Heartbeat>,
        files: std::collections::HashMap<std::thread::ThreadId, Log>,
    },
}

impl EveLog {
    pub fn open<'a>(path: std::path::PathBuf, input: Option<Arc<same_file::Handle>>,
                signals: &Signals, threaded: bool, get: impl Fn(&str) -> Option<&'a str>,
                heartbeat: &Arc<Heartbeat>, target: Target<'_>) -> Result<Self> {
        if !threaded { return Ok(Self::Regular(Log::open(path, input, signals, get, heartbeat, target)?)) }
        anyhow::ensure!(!matches!(get("filetype"), Some("unix_stream" | "unix_dgram")),
            "Socket file types do not support threaded output");
        anyhow::ensure!(path.file_name().and_then(|s| s.to_str()).is_some_and(|s|
            !s.ends_with('.') && (!s.starts_with('.') || s[1..].contains('.'))),
            "invalid filename for threaded mode");
        target.report(&path, &get)?;
        Ok(Self::Threaded { path, input, generation: signals.generation.clone(),
            options: Options::load(get)?, heartbeat: Arc::clone(heartbeat), files: Default::default() })
    }

    pub(crate) fn open_thread(&mut self, owner: std::thread::ThreadId) -> io::Result<()> {
        self.for_thread(owner).map(drop)
    }

    fn current(&mut self) -> io::Result<&mut Log> {
        self.for_thread(crate::output::thread_id())
    }

    fn for_thread(&mut self, owner: std::thread::ThreadId) -> io::Result<&mut Log> {
        use std::collections::hash_map::Entry;
        match self {
            Self::Regular(log) => Ok(log),
            Self::Threaded { path, input, generation, options, heartbeat, files } => {
                let id = files.len() + 1;
                match files.entry(owner) {
                    Entry::Occupied(entry) => Ok(entry.into_mut()),
                    Entry::Vacant(entry) => {
                        let name = path.file_name().unwrap().to_string_lossy();
                        let filename = match name.rsplit_once('.') {
                            Some((base, extension)) => format!("{base}.{id}.{extension}"),
                            None => format!("{name}.{id}"),
                        };
                        let file = Regular::open(path.with_file_name(filename), input.clone(), generation, *options)?;
                        Ok(entry.insert(heartbeat.register(file)?))
                    }
                }
            }
        }
    }
}

impl std::io::Write for EveLog {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.current()?.write(bytes)
    }

    fn write_fmt(&mut self, args: std::fmt::Arguments<'_>) -> std::io::Result<()> {
        self.current()?.write_fmt(args)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Regular(log) => log.flush(),
            Self::Threaded { files, .. } => files.values_mut().try_for_each(std::io::Write::flush),
        }
    }
}

#[cfg(test)]
mod tests;
