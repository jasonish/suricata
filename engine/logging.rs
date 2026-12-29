//! Startup diagnostics use the same per-destination levels on reload
//! and from the protocol and Lua loggers.
use anyhow::{ensure, Context, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::cell::RefCell;
use std::io::Write;
use std::path::Path;

type Config = BTreeMap<String, String>;
const LEVELS: [&str; 9] = ["Not set", "None", "Error", "Warning", "Notice", "Info", "Perf", "Config", "Debug"];
const NOTICE: usize = 4;
const MAX_LENGTH: usize = 12_799;
const FILE_FORMAT: &str = "[%i - %m] %z %d: %S: %M";

// Match strerror in diagnostics consumed by scripts and JSON loggers.
// Leave user-provided messages alone, even if they resemble an OS error.
pub(crate) fn os_message(error: &std::io::Error) -> String {
    let mut text = error.to_string();
    if let Some(code) = error.raw_os_error() {
        let suffix = format!(" (os error {code})");
        if text.ends_with(&suffix) { text.truncate(text.len() - suffix.len()); }
    }
    text
}

fn level(value: &str) -> Option<usize> {
    LEVELS.iter().position(|s| s.eq_ignore_ascii_case(value))
}

fn outputs(config: &Config) -> impl Iterator<Item = (usize, &str)> {
    config.iter().filter_map(|(k, v)| {
        let i = k.strip_prefix("logging.outputs.")?.parse::<usize>().ok()?;
        if config.get(&format!("{k}.{v}.enabled")).and_then(|s| crate::config::boolean(s)) == Some(false) {
            return None
        }
        Some((i, v.as_str()))
    })
}

/// Avoid building the per-rule-group statistics unless a destination
/// can consume them. Filters still apply to the completed message.
pub(crate) fn performance(config: &Config, module: &str) -> bool {
    MODULES.with_borrow(|f| f.accepts(module)) && outputs(config).any(|(index, kind)| {
        config.get(&format!("logging.outputs.{index}.{kind}.level"))
            .and_then(|s| level(s)).is_some_and(|n| n >= 6)
    })
}

const CONSOLE_FORMAT: &str = "%d: %S: %M [%n:%f:%l]";
const INFO: usize = 5;

thread_local! {
    // Reuse compiled output filters across messages without keeping old
    // configurations alive when an embedding starts another session.
    static PATTERN: RefCell<Option<(String, suricata_pcre::Regex)>> = const { RefCell::new(None) };
    static MODULES: RefCell<ModuleFilter> = const { RefCell::new(ModuleFilter::new()) };
}

pub(crate) fn modules() -> ModuleFilter { MODULES.with_borrow(Clone::clone) }

/// Keep only the destination settings needed by asynchronous loggers.
pub(crate) fn settings(config: &Config) -> Config {
    config.iter().filter(|(k, _)| k.starts_with("logging.") ||
        matches!(k.as_str(), "default-log-dir" | "runmode"))
        .map(|(k, v)| (k.clone(), v.clone())).collect()
}

fn pattern(expression: &str) -> Result<suricata_pcre::Regex> {
    PATTERN.with_borrow_mut(|last| {
        if let Some((expr, compiled)) = last.as_ref() {
            if expr == expression { return Ok(compiled.clone()) }
        }
        let compiled = suricata_pcre::Regex::compile(expression, "", false, Default::default())
            .context("Invalid log output filter")?;
        *last = Some((expression.to_owned(), compiled.clone()));
        Ok(compiled)
    })
}

/// Select diagnostics by the module names exposed in engine log records.
/// Empty include sets accept all modules. Exclusions always take precedence.
#[derive(Clone, Default)]
pub struct ModuleFilter {
    pub include: BTreeSet<String>,
    pub exclude: BTreeSet<String>,
}

impl ModuleFilter {
    pub const fn new() -> Self { Self { include: BTreeSet::new(), exclude: BTreeSet::new() } }

    pub fn accepts(&self, module: &str) -> bool {
        (self.include.is_empty() || self.include.contains(module)) && !self.exclude.contains(module)
    }

    /// Scope an embedded session's diagnostics on the calling thread, restoring
    /// the previous selection on return or unwinding.
    pub fn scope<T>(&self, run: impl FnOnce() -> T) -> T {
        struct Restore(ModuleFilter);
        impl Drop for Restore {
            fn drop(&mut self) { MODULES.replace(std::mem::take(&mut self.0)); }
        }
        let _restore = Restore(MODULES.replace(self.clone()));
        run()
    }
}

// The standalone program initializes its environment logger before it
// loads the YAML outputs. An explicit SC_LOG_FILE is relative to the process
// directory, even if the configuration sets a different default-log-dir.
pub(crate) fn bootstrap() {
    if std::env::var("SC_LOG_OP_IFACE").is_ok_and(|s| s.eq_ignore_ascii_case("file")) {
        if let Some(name) = std::env::var_os("SC_LOG_FILE") {
            if let Err(error) = std::fs::OpenOptions::new().create(true).append(true).open(&name) {
                eprintln!("Warning: logopenfile: {}: {error}", Path::new(&name).display());
            }
        }
    }
}

// Option parsing uses the environment logger, including for early
// exits such as -V. YAML destinations start later.
pub(crate) fn early_message(message: &str) -> Result<()> {
    let mut early = Config::new();
    configure(&mut early, 0, true)?;
    crate::config::diagnostic(&early, message)
}

pub(crate) fn extra_verbosity() -> Result<()> {
    early_message("Notice: suricata: extraneous verbose option(s) ignored")
}

pub(crate) fn configure(config: &mut Config, verbosity: u8, default_output: bool) -> Result<()> {
    resolve(config, verbosity, default_output, |key| std::env::var(key).ok())?;
    // A destination that cannot be opened at startup is disabled for
    // the session. Avoid replaying every diagnostic on the error path.
    let mut failed = Vec::new();
    for (i, kind) in outputs(config) {
        if kind != "file" { continue }
        let prefix = format!("logging.outputs.{i}.file");
        let dir = config.get("default-log-dir").map_or(".", String::as_str);
        let path = Path::new(dir).join(&config[&format!("{prefix}.filename")]);
        if let Err(error) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
            println!("Warning: debug: error opening file {}: {error}", path.display());
            failed.push(format!("{prefix}.enabled"));
        }
    }
    for key in failed { config.insert(key, "no".into()); }
    Ok(())
}

fn resolve(config: &mut Config, verbosity: u8, default_output: bool,
    env: impl Fn(&str) -> Option<String>) -> Result<()> {
    // SCLogLoadConfig leaves the bootstrap logger intact if the
    // outputs node is absent. An empty sequence still reinitializes it.
    let configured = config.contains_key("logging.outputs") ||
        config.keys().any(|k| k.starts_with("logging.outputs."));
    if !configured && !default_output { return Ok(()) }
    let minimum = if !configured || verbosity == 0 { 0 } else { NOTICE + usize::from(verbosity.min(4)) };
    let global = if configured {
        config.get("logging.default-log-level").map(|s|
            level(s).with_context(|| format!("Invalid default log level: {s}"))).transpose()?.unwrap_or(NOTICE)
    } else { INFO };
    let environment = env("SC_LOG_LEVEL").map(|s| level(&s).filter(|n| *n > 0).unwrap_or(INFO));
    let filter = env("SC_LOG_OP_FILTER").or_else(|| {
        if configured { config.get("logging.default-output-filter").cloned() } else { None }
    });
    if let Some(expr) = &filter { pattern(expr)?; }
    let override_format = env("SC_LOG_FORMAT");
    if default_output && outputs(config).next().is_none() {
        let interface = env("SC_LOG_OP_IFACE");
        if configured && interface.is_none() {
            println!(r#"Warning: Output_interface not supplied by user.  Falling back on default_output_interface "Console""#);
        }
        let kind = interface.unwrap_or_default().to_ascii_lowercase();
        let index = (0..).find(|i| !config.contains_key(&format!("logging.outputs.{i}"))).unwrap();
        let key = format!("logging.outputs.{index}");
        match kind.as_str() {
            "file" => {
                let filename = match env("SC_LOG_FILE") {
                    Some(name) => std::path::absolute(name)?.to_string_lossy().into_owned(),
                    None => "suricata.log".into(),
                };
                config.insert(format!("{key}.file.filename"), filename);
                config.insert(key, kind);
            }
            "syslog" => {
                if let Some(s) = env("SC_LOG_FACILITY") { config.insert(format!("{key}.syslog.facility"), s); }
                config.insert(key, kind);
            }
            _ => { config.insert(key, "console".into()); }
        }
    }
    let mut settings = Vec::new();
    for (i, kind) in outputs(config) {
        let prefix = format!("logging.outputs.{i}.{kind}");
        let key = format!("{prefix}.level");
        let requested = config.get(&key).map(|s|
            level(s).with_context(|| format!("Invalid log level: {s}"))).transpose()?.unwrap_or(global);
        let threshold = match environment {
            Some(limit) if kind == "console" || !configured => limit,
            Some(limit) => requested.max(minimum).min(limit),
            None => requested.max(minimum),
        };
        settings.push((key, LEVELS[threshold].to_owned()));
        let key = format!("{prefix}.format");
        let format = config.get(&key);
        if kind == "file" {
            ensure!(config.contains_key(&format!("{prefix}.filename")), "Logging to file requires a filename");
        }
        let default_format = config.get("logging.default-log-format").filter(|_| configured);
        let format = match kind {
            "file" if configured => format.map_or(FILE_FORMAT, String::as_str),
            "console" => override_format.as_ref().or(format).or(default_format)
                .map_or(CONSOLE_FORMAT, String::as_str),
            _ => format.or(override_format.as_ref()).or(default_format)
                .map_or(CONSOLE_FORMAT, String::as_str),
        };
        settings.push((key, format.to_owned()));
        if let Some(expr) = &filter { settings.push((format!("{prefix}.output-filter"), expr.clone())); }
    }
    // Subsystems retain only this subtree. conf-get sees the original YAML.
    config.extend(settings);
    Ok(())
}

struct Record<'a> {
    level: usize,
    module: &'a str,
    message: &'a str,
    lua: Option<(&'a str, usize)>,
}

impl<'a> Record<'a> {
    fn parse(line: &'a str) -> Self {
        let (severity, body) = line.split_once(": ").and_then(|(key, rest)| level(key).map(|n| (n, rest)))
            .unwrap_or((NOTICE, line));
        let (module, message) = body.split_once(": ").filter(|(name, _)| !name.contains(char::is_whitespace))
            .unwrap_or(("detect", body));
        Self { level: severity, module, message, lua: None }
    }

    fn json(&self, thread: &str) -> String {
        let mut entry = serde_json::json!({"timestamp":crate::eve::timestamp(chrono::Utc::now()),
            "log_level":LEVELS[self.level], "event_type":"engine", "engine":{"message":self.message,
            "module":self.module, "thread_name":thread}});
        if thread.is_empty() {
            entry["engine"].as_object_mut().unwrap().remove("thread_name");
        }
        let mut line = entry.to_string();
        // Shorten only the message, preserving UTF-8 and the JSON envelope.
        let mut end = self.message.len();
        while line.len() > MAX_LENGTH && end != 0 {
            end = end.saturating_sub(line.len() - MAX_LENGTH);
            while !self.message.is_char_boundary(end) { end -= 1; }
            entry["engine"]["message"] = serde_json::json!(&self.message[..end]);
            line = entry.to_string();
        }
        line
    }

    #[track_caller]
    fn regular(&self, thread: &str, format: &str) -> String {
        let mut line = String::new();
        let mut chars = format.chars();
        while let Some(c) = chars.next() {
            if line.len() >= MAX_LENGTH { break }
            if c != '%' { line.push(c); continue }
            match chars.next() {
                Some('i') => {
                    #[cfg(target_os = "linux")]
                    line.push_str(&nix::unistd::gettid().to_string());
                    #[cfg(not(target_os = "linux"))]
                    line.push_str(&std::process::id().to_string());
                }
                Some('p') => line.push_str(&std::process::id().to_string()),
                Some('z') => line.push_str(&chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()),
                Some('t') => line.push_str(&chrono::Local::now().format("%-d/%-m/%Y -- %H:%M:%S").to_string()),
                Some('m' | 'T') => line.push_str(thread),
                Some('d') => line.push_str(LEVELS[self.level]),
                Some('D') => line.push(match LEVELS[self.level] {
                    "Error" => 'E', "Warning" => 'W', "Debug" => 'd', _ => 'i',
                }),
                Some('n') if self.lua.is_some() => line.push_str("Lua"),
                Some('f') if self.lua.is_some() => line.push_str(self.lua.unwrap().0),
                Some('l') if self.lua.is_some() => line.push_str(&self.lua.unwrap().1.to_string()),
                Some('S' | 'n') => line.push_str(self.module),
                Some('f') => line.push_str(std::panic::Location::caller().file()),
                Some('l') => line.push_str(&std::panic::Location::caller().line().to_string()),
                Some('M') => line.push_str(self.message),
                Some(other) => { line.push('%'); line.push(other); }
                None => line.push('%'),
            }
        }
        if !format.contains("%M") { line.push_str(self.message); }
        if line.len() > MAX_LENGTH {
            let mut end = MAX_LENGTH;
            while !line.is_char_boundary(end) { end -= 1; }
            line.truncate(end);
        }
        line
    }
}

#[cfg(unix)]
pub(crate) fn syslog_facility(facility: &str) -> Option<usize> {
    ["kern","user","mail","daemon","auth","syslog","lpr","news","uucp","cron",
        "authpriv","ftp","ntp","audit","alert","clock","local0","local1","local2","local3",
        "local4","local5","local6","local7"].iter().position(|s| s.eq_ignore_ascii_case(facility))
}

#[cfg(unix)]
fn syslog_packet(facility: &str, level: usize, message: &str) -> String {
    let facility = syslog_facility(facility).unwrap_or(16);
    let priority = facility * 8 + match level { 2..=5 => level + 1, 6.. => 7, _ => 0 };
    format!("<{priority}>{} suricata: {message}", chrono::Local::now().format("%b %e %H:%M:%S"))
}

#[track_caller]
pub(crate) fn write(config: &Config, messages: &str) -> Result<()> {
    write_at(config, messages, None)
}

#[track_caller]
pub(crate) fn write_at(config: &Config, messages: &str, lua: Option<(&str, usize)>) -> Result<()> {
    let worker = std::thread::current();
    let thread = match worker.name() { None | Some("main") => "Suricata-Main", Some(name) => name };
    emit(config, messages.lines(), lua, thread)
}

// A single diagnostic can quote input that contains a newline. It must
// remain one event, including when the destination writes JSON.
#[track_caller]
pub(crate) fn write_record(config: &Config, message: &str) -> Result<()> {
    let worker = std::thread::current();
    let thread = match worker.name() { None | Some("main") => "Suricata-Main", Some(name) => name };
    emit(config, std::iter::once(message), None, thread)
}

// The maintenance thread reports startup before it receives its name.
#[track_caller]
pub(crate) fn unnamed(config: &Config, message: &str) -> Result<()> {
    emit(config, std::iter::once(message), None, "")
}

/// In ordered processing the coordinator also owns the first worker.
#[track_caller]
pub(crate) fn single_worker(config: &Config, messages: &str) -> Result<()> {
    emit(config, messages.lines(), None, "W#01")
}

/// A file reader runs on the coordinator, which has both a control
/// and an input role. Label input messages by the active capture role.
#[track_caller]
pub(crate) fn reader(config: &Config, messages: &str) -> Result<()> {
    let reader = if config.get("runmode").is_some_and(|s| s == "single") { "W#01" } else { "RX#01" };
    emit(config, messages.lines(), None, reader)
}

#[track_caller]
fn emit<'a>(config: &Config, messages: impl Iterator<Item = &'a str> + Clone,
            lua: Option<(&str, usize)>, thread: &str) -> Result<()> {
    for (i, kind) in outputs(config) {
        let prefix = format!("logging.outputs.{i}.{kind}");
        let get = |key: &str| config.get(&format!("{prefix}.{key}")).map(String::as_str);
        let threshold = get("level").and_then(level).unwrap_or(NOTICE);
        let mut file = if kind == "file" {
            let Some(filename) = get("filename") else { continue };
            let directory = config.get("default-log-dir").map_or(".", String::as_str);
            let path = Path::new(directory).join(filename);
            match std::fs::OpenOptions::new().create(true).append(true).open(&path) {
                Ok(log) => Some(log),
                Err(e) => {
                    eprintln!("Warning: logopenfile: {}: {e}", path.display());
                    for line in messages.clone() { eprintln!("{line}"); }
                    continue
                }
            }
        } else { None };
        #[cfg(unix)]
        let syslog = if kind == "syslog" {
            std::os::unix::net::UnixDatagram::unbound().ok()
        } else { None };
        let filter = get("output-filter").map(pattern).transpose()?;
        for line in messages.clone() {
            let mut record = Record::parse(line);
            record.lua = lua;
            if record.level > threshold || !MODULES.with_borrow(|f| f.accepts(record.module)) { continue }
            let text = if get("type") == Some("json") { record.json(thread) } else {
                let text = record.regular(thread, get("format").unwrap_or(FILE_FORMAT));
                if filter.as_ref().is_some_and(|f| !f.is_match(text.as_bytes())) { continue }
                text
            };
            if let Some(log) = &mut file {
                // Other loader threads can append to the same log. Submit
                // the record and its newline together.
                let mut text = text;
                text.push('\n');
                log.write_all(text.as_bytes())?;
                continue
            }
            if kind == "console" {
                if record.level == 2 {
                    writeln!(std::io::stderr().lock(), "{text}")?;
                } else {
                    crate::report(writeln!(std::io::stdout().lock(), "{text}").map_err(Into::into))?;
                }
            }
            #[cfg(unix)]
            if let Some(socket) = &syslog {
                let packet = syslog_packet(get("facility").unwrap_or("local0"), record.level, &text);
                // Like libc syslog, tolerate a missing local log daemon.
                if socket.send_to(packet.as_bytes(), "/dev/log").is_err() {
                    let _ = socket.send_to(packet.as_bytes(), "/var/run/log");
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod legacy;
