//! Lua rule programs are loaded with the rule set. Each inspecting thread owns
//! its interpreter and globals. A reload cannot reuse a previous program's VM.
use anyhow::{ensure, Context, Result};
use mlua::{ChunkMode, Function, HookTriggers, Lua, LuaOptions, StdLib, Table, Value, VmState};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};

#[cfg(test)]
mod tests;
mod modules;
mod bytevar;
mod hashlib;
mod file;
mod context;
pub(crate) mod output;
pub use context::Event;

struct Log(BTreeMap<String, String>);

#[derive(Default)]
struct Needs {
    payload: bool,
    packet: bool,
    negated: bool,
    hassh: bool,
    ja3: Option<usize>,
    bytevars: bytevar::Mapped,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, serde::Serialize)]
pub struct Errors {
    errors: u64,
    blocked_function_errors: u64,
    instruction_limit_errors: u64,
    memory_limit_errors: u64,
}

#[derive(Debug)]
enum LimitError {
    Instructions,
    Blocked(&'static str),
}

impl std::fmt::Display for LimitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Instructions => f.write_str("instruction limit exceeded"),
            Self::Blocked(name) => write!(f, "Blocked Lua function called: {name}"),
        }
    }
}

impl std::error::Error for LimitError {}

impl Errors {
    pub fn merge(&mut self, other: Self) {
        self.errors += other.errors;
        self.blocked_function_errors += other.blocked_function_errors;
        self.instruction_limit_errors += other.instruction_limit_errors;
        self.memory_limit_errors += other.memory_limit_errors;
    }

    fn record(&mut self, mut error: &mlua::Error) -> (u8, String) {
        self.errors += 1;
        while let mlua::Error::CallbackError { cause, .. } | mlua::Error::WithContext { cause, .. } = error {
            error = cause;
        }
        if let Some(limit) = error.downcast_ref::<LimitError>() {
            let flag = match limit {
                LimitError::Instructions => { self.instruction_limit_errors += 1; 2 }
                LimitError::Blocked(_) => { self.blocked_function_errors += 1; 4 }
            };
            return (flag, limit.to_string())
        }
        if matches!(error, mlua::Error::UserDataDestructed) {
            return (1, "tx no longer valid: the transaction or its flow state was freed".into())
        }
        if let mlua::Error::MemoryError(_) = error {
            self.memory_limit_errors += 1;
            return (8, "memory limit exceeded".into())
        }
        let text = error.to_string();
        (1, text.strip_prefix("runtime error: ").unwrap_or(&text).lines().next().unwrap_or("").to_owned())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Counters {
    pub transform: Errors,
    pub detect: Errors,
}

thread_local! {
    static COUNTERS: Cell<Counters> = Cell::default();
}

pub fn counters() -> Counters { COUNTERS.get() }

pub fn take_counters() -> Counters { COUNTERS.take() }

const DEFAULT_LIMIT: i64 = 500_000;

#[derive(Clone, Copy)]
struct Limits {
    bytes: usize,
    instructions: u64,
}

impl Limits {
    fn parse(config: &BTreeMap<String, String>) -> Result<Self> {
        let bytes = crate::config::integer_or(config, "security.lua.max-bytes", DEFAULT_LIMIT)?;
        let instructions = crate::config::integer_or(config, "security.lua.max-instructions", DEFAULT_LIMIT)?;
        ensure!(bytes >= 0, "security.lua.max-bytes must be non-negative (got {bytes}), use 0 for no limit");
        // The detection and transform APIs validate the allocation cap
        // separately. Their instruction counter takes an unsigned limit.
        Ok(Self { bytes: usize::try_from(bytes).unwrap_or(usize::MAX), instructions: instructions as u64 })
    }
}

struct Program {
    path: PathBuf,
    source: Vec<u8>,
    args: Vec<String>,
    limits: Limits,
    datasets: crate::rules::dataset::ScriptSets,
    needs: Option<Needs>,
    log: Arc<Log>,
    hashing: bool,
}

#[derive(Clone)]
pub struct Script(Arc<Program>);

impl PartialEq for Script {
    fn eq(&self, other: &Self) -> bool { Arc::ptr_eq(&self.0, &other.0) }
}

struct Runtime {
    lua: Lua,
    environment: Table,
    instructions: Arc<AtomicU64>,
    baseline: usize,
    match_ready: bool,
    warned: u8,
}

thread_local! {
    static STATES: RefCell<Vec<(Weak<Program>, Runtime)>> = const { RefCell::new(Vec::new()) };
}

impl Runtime {
    fn new(program: &Program) -> mlua::Result<Self> {
        Self::with_output(program, None)
    }

    fn with_output(program: &Program, files: Option<output::Files>) -> mlua::Result<Self> {
        let lua = Lua::new_with(StdLib::TABLE | StdLib::STRING | StdLib::MATH | StdLib::UTF8,
            LuaOptions::default())?;
        // Give the chunk only the rule API. Never use the package loader to
        // resolve a module from the host filesystem.
        let env = lua.create_table()?;
        for name in ["assert", "ipairs", "next", "pairs", "print", "rawequal", "rawlen",
                "select", "tonumber", "tostring", "type", "warn", "rawget", "rawset",
                "error", "string", "math", "utf8", "table"] {
            env.set(name, lua.globals().get::<Value>(name)?)?;
        }
        for name in ["pcall", "xpcall", "collectgarbage", "dofile", "load", "loadfile", "getmetatable", "setmetatable"] {
            env.set(name, lua.create_function(move |_, ()| -> mlua::Result<()> {
                Err(mlua::Error::external(LimitError::Blocked(name)))
            })?)?;
        }
        env.get::<Table>("string")?.set("dump", lua.create_function(|_, ()| -> mlua::Result<()> {
            Err(mlua::Error::external(LimitError::Blocked("dump")))
        })?)?;
        env.set("_G", env.clone())?;
        if let Some(needs) = &program.needs {
            lua.set_app_data(needs.bytevars.clone());
        }
        lua.set_app_data(program.datasets.clone());
        lua.set_app_data(program.log.clone());
        lua.set_app_data(hashlib::Enabled(program.hashing));
        env.set("require", lua.create_function(modules::require)?)?;
        if files.is_some() || program.log.0.get("security.lua.allow-restricted-functions")
                .is_some_and(|v| crate::config::boolean(v) == Some(true)) {
            // These work only on the current environment. Keep the native
            // library loader and interpreter internals inaccessible.
            for name in ["getmetatable", "collectgarbage"] {
                env.set(name, lua.globals().get::<Function>(name)?)?;
            }
        }
        if let Some(files) = files { files.install(&lua, &env)?; }
        let instructions = Arc::new(AtomicU64::new(0));
        let limit = program.limits.instructions;
        if limit > 0 {
            let counter = instructions.clone();
            lua.set_hook(HookTriggers::new().every_nth_instruction(100), move |_, _| {
                let used = counter.fetch_add(100, Ordering::Relaxed).saturating_add(100);
                if used > limit { return Err(mlua::Error::external(LimitError::Instructions)) }
                Ok(VmState::Continue)
            })?;
        }
        let mut state = Self { lua, environment: env, instructions, baseline: 0, match_ready: false, warned: 0 };
        state.baseline = state.lua.used_memory();
        state.reset(program.limits, 0)?;
        state.lua.load(&program.source).set_mode(ChunkMode::Text)
            .set_name(format!("@{}", program.path.display())).set_environment(state.environment.clone()).exec()?;
        Ok(state)
    }

    fn start(&mut self, program: &Program) -> mlua::Result<()> {
        if let Some(init) = self.environment.get::<Option<Function>>("thread_init")? {
            self.reset(program.limits, 0)?;
            init.call::<()>(())?;
        }
        self.lua.gc_collect()?;
        self.baseline = self.lua.used_memory();
        Ok(())
    }

    fn reset(&self, limits: Limits, input: usize) -> mlua::Result<()> {
        self.instructions.store(0, Ordering::Relaxed);
        if limits.bytes > 0 {
            // Only the current input is exempt. Retained user data must
            // continue to count against a stable post-setup baseline.
            let cap = self.baseline.saturating_add(limits.bytes).saturating_add(input);
            self.lua.set_memory_limit(cap)?;
        }
        Ok(())
    }

    fn transform(&mut self, program: &Program, input: &[u8]) -> mlua::Result<Option<Vec<u8>>> {
        self.reset(program.limits, input.len())?;
        let function = self.environment.get::<Function>("transform")?;
        let args = self.lua.create_sequence_from(program.args.iter().map(String::as_str))?;
        let bytes = self.lua.create_string(input)?;
        let (value, length) = function.call::<(Value, Value)>((bytes, args))?;
        let Some(result) = self.lua.coerce_string(value)? else {
            return Err(mlua::Error::runtime("returned a non-string buffer"))
        };
        let size = self.lua.coerce_integer(length)?
            .ok_or_else(|| mlua::Error::runtime("returned a non-numeric length"))?;
        if size == 0 { return Ok(None) }
        let data = result.as_bytes();
        let prefix = u32::try_from(size).ok().and_then(|n| data.get(..n as usize))
            .ok_or_else(|| mlua::Error::runtime("returned an invalid length"))?;
        Ok(Some(prefix.to_vec()))
    }
}

impl Script {
    fn load(value: &str, config: &BTreeMap<String, String>, dir: &Path,
            registry: &mut crate::rules::dataset::Registry) -> Result<Program> {
        ensure!(config.get("security.lua.allow-rules").is_none_or(|value|
            crate::config::boolean(value) == Some(true)),
            "Lua rules disabled by security configuration: security.lua.allow-rules");
        let limits = Limits::parse(config)?;
        let mut parts = value.split(',');
        let name = parts.next().unwrap_or_default().trim();
        ensure!(!name.is_empty(), "Lua script name not supplied");
        let path = config.get("default-rule-path").map_or(dir, Path::new).join(name);
        let args: Vec<_> = parts.map(str::to_owned).collect();
        ensure!(args.len() <= 9, "too many Lua transform arguments");
        Self::read(path, args, limits, registry.scripts(dir, config)?, config)
    }

    fn read(path: PathBuf, args: Vec<String>, limits: Limits, datasets: crate::rules::dataset::ScriptSets,
            config: &BTreeMap<String, String>) -> Result<Program> {
        let source = std::fs::read(&path)
            .with_context(|| format!("couldn't load file: cannot open {}", path.display()))?;
        let log = Arc::new(Log(config.iter().filter(|(key, _)| key.starts_with("logging.outputs.") ||
            matches!(key.as_str(), "default-log-dir" | "security.lua.allow-restricted-functions")).map(|(k, v)| (k.clone(), v.clone())).collect()));
        let hashing = !config.contains_key("engine.disable-hashing");
        Ok(Program { path, source, args, limits, datasets, log, hashing, needs: None })
    }

    pub fn transform(value: &str, config: &BTreeMap<String, String>, dir: &Path,
                     registry: &mut crate::rules::dataset::Registry) -> Result<Self> {
        let program = Self::load(value, config, dir, registry)?;
        let state = Runtime::new(&program).context("couldn't prime file")?;
        ensure!(matches!(state.environment.get::<Value>("transform")?, Value::Function(_)),
            "no transform function in script");
        Ok(Self(Arc::new(program)))
    }

    pub fn detection(value: &str, config: &BTreeMap<String, String>, dir: &Path,
                     registry: &mut crate::rules::dataset::Registry, names: &[String],
                     variables: &crate::rules::analysis::Names) -> Result<Self> {
        let mut program = Self::load(value.strip_prefix('!').unwrap_or(value), config, dir, registry)?;
        ensure!(program.args.is_empty(), "unexpected arguments for lua rule");
        let state = Runtime::new(&program).context("couldn't prime file")?;
        let init = state.environment.get::<Function>("init").context("no init function in script")?;
        state.reset(program.limits, 0)?;
        state.lua.set_app_data(context::Registration::new(variables));
        let (options, bytevars) = bytevar::initialize(&state.lua, init, names)
            .context("couldn't run script 'init' function")?;
        let mut registration = state.lua.remove_app_data::<context::Registration>()
            .context("missing Lua variable registration context")?;
        let mut needs = Needs { negated: value.starts_with('!'), bytevars, ..Default::default() };
        for pair in options.pairs::<Value, Value>() {
            let (key, value) = pair?;
            if matches!(key, Value::Integer(_) | Value::Number(_)) { continue }
            let Value::String(key) = key else { continue };
            if matches!(value, Value::Nil | Value::Boolean(false)) { continue }
            match key.to_str()?.as_ref() {
                "packet" => needs.packet = true,
                "payload" => needs.payload = true,
                kind @ ("flowvar" | "flowint") => {
                    let table = value.as_table().context("expected a table of flow variables")?;
                    // The table returned from init shares the registration
                    // limit and name store with calls made during init.
                    for pair in table.pairs::<Value, Value>() {
                        let (_, name) = pair?;
                        let name = state.lua.coerce_string(name)?.context("invalid flow variable name")?;
                        registration.register(kind == "flowint", &name.to_str()?)?;
                    }
                }
                "ja3" => needs.ja3 = Some(0),
                "ja3s" => needs.ja3 = Some(1),
                key => anyhow::bail!("unsupported data type {key}"),
            }
        }
        ensure!(matches!(state.environment.get::<Value>("match")?, Value::Function(_)),
            "no match function in script");
        needs.hassh = state.lua.app_data_ref::<modules::Hassh>().is_some() &&
            !matches!(config.get("app-layer.protocols.ssh.hassh").map(String::as_str), Some("no" | "false"));
        program.needs = Some(needs);
        Ok(Self(Arc::new(program)))
    }

    pub fn ja3_side(&self) -> Option<usize> { self.0.needs.as_ref()?.ja3 }

    pub fn hassh(&self) -> bool { self.0.needs.as_ref().is_some_and(|n| n.hassh) }

    pub fn needs_packet(&self) -> bool {
        self.0.needs.as_ref().is_some_and(|n| n.packet || n.payload)
    }

    pub fn matches(&self, rule: &crate::rules::Rule, flow: Option<&mut crate::flow::Flow>,
                   event: Event) -> bool {
        self.matches_with_bytes(rule, flow, event, None)
    }

    pub fn matches_with_bytes(&self, rule: &crate::rules::Rule, flow: Option<&mut crate::flow::Flow>,
                              event: Event, bytes: Option<&crate::rules::ByteValues>) -> bool {
        let Some(needs) = &self.0.needs else { return false };
        if needs.payload && !matches!(event, Event::Packet(p, _) | Event::DnsPacket(_, p, _) if !p.payload.is_empty()) { return false }
        if needs.packet && !matches!(event, Event::Packet(..) | Event::DnsPacket(..) | Event::Link(_)) { return false }
        self.run(|state| {
            if !state.match_ready {
                // mlua installs the engine's rule and flow metatables lazily.
                // Materialize them once without executing the script. No
                // data retained by match() can enter the fixed baseline.
                context::log(&state.lua, Some(rule), flow.as_deref(), None, None, || Ok(()))?;
                state.lua.gc_collect()?;
                state.baseline = state.lua.used_memory();
                state.match_ready = true;
            }
            state.reset(self.0.limits, 0)?;
            let function = state.environment.get::<Function>("match")?;
            let execute = || context::invoke(&state.lua, Some(rule), flow, event, || {
                let result = function.call::<Value>(state.lua.create_table()?)?;
                Ok(matches!(result, Value::Integer(1) | Value::Number(1.0)) != needs.negated)
            });
            if needs.bytevars.is_empty() { return execute() }
            bytevar::with_values(&state.lua, bytes, execute)
        }).unwrap_or(false)
    }

    fn run<T>(&self, execute: impl FnOnce(&mut Runtime) -> mlua::Result<T>) -> Option<T> {
        STATES.with_borrow_mut(|states| {
            states.retain(|(key, _)| key.strong_count() > 0);
            let key = Arc::downgrade(&self.0);
            let state = match states.iter().position(|(k, _)| k.ptr_eq(&key)) {
                Some(i) => &mut states[i].1,
                None => {
                    let state = Runtime::new(&self.0).and_then(|mut state| {
                        state.start(&self.0)?;
                        Ok(state)
                    });
                    let state = state.map_err(|e| eprintln!("Error: lua: {e}")).ok()?;
                    states.push((key, state));
                    &mut states.last_mut().unwrap().1
                }
            };
            match execute(state) {
                Ok(result) => Some(result),
                Err(error) => {
                    let mut stats = COUNTERS.get();
                    let detect = self.0.needs.is_some();
                    let (flag, detail) = if detect { stats.detect.record(&error) } else { stats.transform.record(&error) };
                    COUNTERS.set(stats);
                    if state.warned & flag == 0 {
                        let line = if detect {
                            format!("Warning: detect-lua: Lua script failed to run successfully: {detail}")
                        } else {
                            format!("Warning: detect-transform-luaxform: luaxform '{}' {detail}; keeping the untransformed buffer",
                                self.0.path.display())
                        };
                        if let Err(err) = crate::rules::log_load(&self.0.log.0, &line) {
                            eprintln!("Warning: lua: cannot write log: {err:#}");
                        }
                        eprintln!("{line}");
                        state.warned |= flag;
                    }
                    None
                }
            }
        })
    }

    pub fn apply(&self, input: &[u8]) -> Option<Vec<u8>> {
        self.run(|state| state.transform(&self.0, input)).flatten()
    }
}
