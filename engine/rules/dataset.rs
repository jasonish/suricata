//! Named datasets shared by rules and tenants in one engine instance.
use crate::lookup3 as order;
#[path = "dataset_json.rs"]
mod structured;
#[cfg(unix)]
pub(crate) mod control;
use structured::{Json, Kind};
use std::cmp::Ordering;
use anyhow::{bail, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock, Weak};

const LIMIT: usize = 64 << 20;
const DEFAULT_MEMCAP: usize = 32 << 20;
const DEFAULT_ROWS: usize = 4096;

pub(crate) fn limits(config: &BTreeMap<String, String>) -> Result<(usize, usize)> {
    let read = |key, default| -> Result<usize> {
        let key = format!("datasets.limits.{key}");
        config.get(&key).map_or(Ok(default), |s| crate::config::size::size_u32(s)
            .map(|n| n as usize).with_context(|| format!("failed to parse {key} value: {s}")))
    };
    let single = read("single-hashsize", 65536)?;
    let total = read("total-hashsizes", 1 << 24)?;
    ensure!(total == 0 || total >= single,
        "total-hashsizes ({total}) cannot be smaller than single-hashsize ({single})");
    Ok((if single == 0 { total } else { single }, total))
}

fn memcap(value: &str) -> usize {
    crate::flow::byte_size(value).unwrap_or_else(|_| {
        eprintln!("Warning: datasets: invalid value for memcap: {value}, resetting to default");
        0
    })
}

fn hashsize(value: &str) -> usize {
    crate::config::size::size_u32(value).unwrap_or_else(|_| {
        eprintln!("Warning: datasets: invalid value for hashsize: {value}, resetting to default");
        0
    }) as usize
}

/// A table without a hasher cannot accept entries.
/// ```compile_fail,E0599
/// use std::{collections::HashMap, sync::Arc};
/// let mut values = HashMap::<Arc<[u8]>, (u16, i64), _>::with_hasher(());
/// values.insert(Arc::from(&b"test"[..]), (0, 0));
/// ```
#[derive(Default)]
struct Values {
    map: HashMap<Arc<[u8]>, (u16, i64)>,
    order: BTreeMap<(usize, i64), Arc<[u8]>>,
    cursor: usize,
    spares: usize,
    reached: bool,
    context: HashMap<Vec<u8>, serde_json::Value>,
    next: i64,
    limit: usize,
    used: usize,
    kind: Kind,
    slot: usize,
    rows: usize,
}

impl Values {
    // Account for the 64-bit reference hash rows and 1,000 preallocated
    // entries. This is the engine quota, independent of Rust heap layout.
    fn new(kind: Kind, limit: usize, rows: usize) -> Result<Self> {
        ensure!(rows != 0, "dataset table requires at least one row");
        let slot = 72 + match kind {
            Kind::String | Kind::Ip | Kind::Md5 => 32,
            Kind::Ipv4 => 24,
            Kind::Sha256 => 48,
        };
        let used = rows.saturating_mul(64).saturating_add(1000 * slot);
        ensure!(used <= limit, "dataset too large for set memcap");
        Ok(Self { kind, slot, rows, limit, used, spares: 1000, ..Default::default() })
    }

    fn row(&self, key: &[u8]) -> usize {
        order::index(key, self.kind == Kind::String) as usize % self.rows
    }

    fn extra(&self, key: &[u8]) -> usize {
        if self.kind == Kind::String { key.len() } else { 0 }
    }

    // THash appends a new entry at the end of its row. A successful
    // lookup moves it to the front. Keep a single owned copy of each
    // key and order occupied rows only, even for very large hash sizes.
    fn touch(&mut self, key: &[u8]) -> bool {
        self.score(key).is_some()
    }

    fn score(&mut self, key: &[u8]) -> Option<u16> {
        let (owned, &(score, index)) = self.map.get_key_value(key)?;
        let row = self.row(key);
        if self.order.range((row, i64::MIN)..(row, index)).next().is_some() {
            let owned = Arc::clone(owned);
            self.order.remove(&(row, index));
            self.next += 1;
            self.map.get_mut(key).unwrap().1 = -self.next;
            self.order.insert((row, -self.next), owned);
        }
        Some(score)
    }

    fn lookup<'a>(&mut self, data: &'a [u8], subdomain: bool) -> Option<&'a [u8]> {
        if self.touch(data) { return Some(data) }
        if !subdomain { return None }
        data.windows(2).enumerate().filter(|(_, w)| w[0] != b'.' && w[1] == b'.')
            .take(126).map(|(i, _)| &data[i + 1..]).find(|key| self.touch(key))
    }

    fn remove(&mut self, key: &[u8]) -> bool {
        let Some((_, index)) = self.map.remove(key) else { return false };
        self.order.remove(&(self.row(key), index));
        self.used -= self.extra(key);
        if let Some(context) = self.context.remove(key) {
            self.used -= key.len() + context.to_string().len();
        }
        true
    }

    // The row receiving an insertion is locked during the C table
    // walk. Skip it and recycle the tail of the next occupied row.
    fn recycle(&mut self, locked: usize) -> bool {
        let next = |after| self.order.range((after, i64::MAX)..).next()
            .or_else(|| self.order.first_key_value()).map(|(&(row, _), _)| row);
        let Some(mut row) = next(self.cursor) else { return false };
        if row == locked { row = next(locked).unwrap(); }
        if row == locked { return false }
        let (_, key) = self.order.range(..=(row, i64::MAX)).next_back().unwrap();
        let key = Arc::clone(key);
        self.cursor = row;
        self.remove(&key)
    }

    fn reserve(&mut self, row: usize, size: usize, dynamic: bool) -> Result<()> {
        let full = "dataset too large for set memcap";
        let cost = size + if self.spares == 0 { self.slot } else { 0 };
        if cost > self.limit.saturating_sub(self.used) {
            self.reached = true;
            // Reject a file that cannot be loaded in full. A single
            // impossible key must also leave all existing data intact.
            ensure!(dynamic && size <= self.limit.saturating_sub(self.rows * 64 + self.slot), full);
        }
        if self.spares != 0 {
            self.spares -= 1;
        } else if self.slot <= self.limit.saturating_sub(self.used) {
            self.used += self.slot;
        } else {
            ensure!(self.recycle(row), full);
        }
        while size > self.limit.saturating_sub(self.used) {
            if self.spares > 0 {
                self.spares -= 1;
                self.used -= self.slot;
            } else if self.recycle(row) {
                self.spares += 1;
            } else {
                self.spares += 1;
                bail!(full);
            }
        }
        self.used += size;
        Ok(())
    }

    /// Empty keys have a length. Missing keys cannot be inserted.
    /// ```compile_fail,E0308
    /// use std::{collections::HashMap, sync::Arc};
    /// let mut values = HashMap::<Arc<[u8]>, (u16, i64)>::new();
    /// values.insert(None, (0, 0));
    /// ```
    fn put(&mut self, key: &[u8], score: u16, dynamic: bool) -> Result<bool> {
        self.put_context(key, score, dynamic, None)
    }

    fn put_context(&mut self, key: &[u8], score: u16, dynamic: bool,
                   context: Option<serde_json::Value>) -> Result<bool> {
        if self.touch(key) { return Ok(false) }
        let row = self.row(key);
        // Reserve the complete entry before publishing the key. Failure
        // must not leave a context-free entry visible to the next packet.
        let extra = context.as_ref().map_or(0, |v| key.len() + v.to_string().len());
        self.reserve(row, self.extra(key) + extra, dynamic)?;
        if let Some(value) = context { self.context.insert(key.to_vec(), value); }
        let key: Arc<[u8]> = key.into();
        self.next += 1;
        self.order.insert((row, self.next), Arc::clone(&key));
        self.map.insert(key, (score, self.next));
        Ok(true)
    }

    fn insert(&mut self, key: &[u8], score: u16) -> Result<bool> {
        self.put(key, score, false)
    }

    fn set(&mut self, key: &[u8]) -> Result<bool> {
        self.put(key, 0, true)
    }

    fn load(mut self, path: &Path, name: &str) -> Result<Self> {
        let kind = self.kind;
        let file = std::fs::File::open(path).with_context(|| path.display().to_string())?;
        let mut lines = BufReader::new(file);
        let mut line = String::new();
        // Both keywords use the same set. The file itself determines
        // whether records carry scores. A key without a score has score 0.
        let mut scored = None;
        loop {
            line.clear();
            if lines.by_ref().take(1 << 20).read_line(&mut line)? == 0 { break }
            ensure!(line.len() < 1 << 20, "dataset line too long");
            let line = line.trim_end();
            if line.is_empty() || line.starts_with('#') { continue }
            let fields = line.split_once(',');
            if fields.is_some_and(|(_, tail)| tail.contains(',')) { continue }
            let reputation = fields.is_some();
            ensure!(scored.get_or_insert(reputation) == &reputation,
                "Cannot mix dataset and datarep values for set {name}");
            let (encoded, score) = match fields {
                None => (line, 0),
                Some((data, value)) => (data, value.parse::<u16>()
                    .with_context(|| format!("invalid datarep value {name}"))?),
            };
            // The text datarep loader skips records that do not have
            // room for a complete hex key. Never pad a partial digest.
            if reputation && ((kind == Kind::Md5 && encoded.len() < 32) ||
                    (kind == Kind::Sha256 && encoded.len() < 64)) {
                continue
            }
            let key = if kind == Kind::String {
                STANDARD.decode(encoded).with_context(|| format!("bad base64 encoding {name}"))?
            } else { kind.decode(encoded)? };
            self.insert(&key, score)?;
        }
        Ok(self)
    }
}

struct Set {
    name: String,
    source: Option<PathBuf>,
    save: Option<Destination>,
    from_yaml: bool,
    kind: Kind,
    json: Json,
    values: Mutex<Values>,
}

type NamedSets = RwLock<BTreeMap<String, Arc<Set>>>;

#[derive(Clone, Default)]
pub(crate) struct ScriptSets(Arc<NamedSets>);

impl std::fmt::Debug for ScriptSets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Dataset keys and attached JSON do not belong in a stats dump.
        f.debug_struct("ScriptSets").field("count", &self.0.read().map_or(0, |s| s.len())).finish()
    }
}

impl ScriptSets {
    pub(crate) fn reuse(&self, prior: &Self) -> Result<()> {
        if Arc::ptr_eq(&self.0, &prior.0) { return Ok(()) }
        let old = prior.0.read().map_err(|_| anyhow::anyhow!("dataset registry poisoned"))?;
        let mut sets = self.0.write().map_err(|_| anyhow::anyhow!("dataset registry poisoned"))?;
        for (name, set) in sets.iter_mut() {
            if let Some(previous) = old.get(name).filter(|s| set.compatible(s)) {
                *set = Arc::clone(previous);
            }
        }
        Ok(())
    }

    pub(super) fn save(&self, written: &mut std::collections::BTreeSet<PathBuf>, no_random: bool) -> Result<()> {
        let sets = self.0.read().map_err(|_| anyhow::anyhow!("dataset registry poisoned"))?;
        for set in sets.values() { set.save(written, no_random)?; }
        Ok(())
    }

    // Publish a single snapshot for output scripts. Keep only references
    // to the active sets, never copies of their data. Resolve handles by
    // name again on each use so removal and replacement take effect.
    pub(crate) fn publish(&self, reports: &[super::Report]) -> Result<()> {
        let mut active = BTreeMap::new();
        for report in reports {
            let sets = report.datasets.0.read().map_err(|_| anyhow::anyhow!("dataset registry poisoned"))?;
            for (name, set) in sets.iter().filter(|(_, set)| set.kind == Kind::String) {
                active.insert(name.clone(), set.clone());
            }
        }
        *self.0.write().map_err(|_| anyhow::anyhow!("dataset registry poisoned"))? = active;
        Ok(())
    }

    pub(crate) fn string(&self, name: &str) -> Option<StringSet> {
        let sets = self.0.read().ok()?;
        let set = sets.get(name).or_else(|| sets.get(&name.to_ascii_lowercase()))?;
        (set.kind == Kind::String).then(|| StringSet(set.clone()))
    }

    pub fn has(&self, name: &str) -> bool { self.string(name).is_some() }
}

// Hold the selected set for one call, without keeping the registry lock
// over Lua argument conversions or a potentially contended insertion.
pub(crate) struct StringSet(Arc<Set>);

impl StringSet {
    pub(crate) fn add(&self, data: &[u8]) -> i32 {
        // Lua can only provide a key. Structured entries also require
        // their context, which is supplied by the loader or socket.
        if !self.0.json.format.is_empty() { return -1 }
        let Ok(mut values) = self.0.values.lock() else { return -1 };
        values.set(data).map_or(-1, i32::from)
    }
}

#[derive(Default)]
pub(crate) struct Registry {
    pub(super) sets: ScriptSets,
    shared: BTreeMap<String, Arc<Set>>,
    pub(super) earlier: Option<super::tenants::Earlier>,
    used_rows: usize,
    failed: std::collections::BTreeSet<String>,
}

#[derive(Clone, PartialEq)]
struct Destination {
    path: PathBuf,
    root: Option<PathBuf>,
    implicit_dir: bool,
    file_grant: bool,
}

impl Destination {
    // The packaged default may be absent in an uninstalled build. Keep the
    // set available in memory, and check confinement again before saving.
    fn available(&self) -> Result<bool> {
        if let Some(dir) = &self.root {
            if self.implicit_dir && !dir.try_exists()? { return Ok(false) }
            let parent = self.path.parent().context("missing dataset directory")?.canonicalize()?;
            ensure!(parent.starts_with(dir.canonicalize()?), "dataset directory outside data directory");
            ensure!(!self.path.is_symlink(), "dataset symlink unsupported");
        }
        Ok(true)
    }
}

fn destination(config: &BTreeMap<String, String>, name: &str) -> Result<Destination> {
    ensure!(!matches!(config.get("datasets.rules.allow-write").map(String::as_str),
        Some("false" | "no" | "0")), "Rules containing save/state datasets have been disabled");
    let allow = matches!(config.get("datasets.rules.allow-absolute-filenames").map(String::as_str),
        Some("true" | "yes" | "1"));
    let path = Path::new(name);
    ensure!(allow || !path.is_absolute(), "Absolute paths not allowed: {name}");
    ensure!(allow || !path.components().any(|c| c == std::path::Component::ParentDir),
        "Directory traversals not allowed: {name}");
    let dir = Path::new(config.get("default-data-dir").map_or("/var/lib/suricata/data", String::as_str));
    if path.is_absolute() {
        super::log_load(config, &format!("Notice: detect-dataset: Allowing absolute filename for dataset rule: {name}"))?;
    }
    let result = Destination { file_grant: false, path: dir.join(path), root: (!allow).then(|| dir.to_owned()),
        implicit_dir: !config.contains_key("default-data-dir") };
    result.available()?;
    Ok(result)
}

enum Op { Test(bool), Set, Unset, Compare(Ordering, u16) }

pub(super) struct Test {
    registry: Weak<NamedSets>,
    set: Arc<Set>,
    op: Op,
    subdomain: bool,
    pub context_key: Option<String>,
    pub transforms: super::Transforms,
    // Runtime evaluation is deferred until the other conditions succeed.
    pub position: usize,
    pub record_instance: usize,
}

impl Registry {
    pub(super) fn configured(config: &BTreeMap<String, String>) -> Result<Self> {
        let mut registry = Self::default();
        for key in config.keys() {
            let Some(name) = key.strip_prefix("datasets.").and_then(|k| k.strip_suffix(".type")) else { continue };
            if name.contains('.') || matches!(name, "rules" | "defaults" | "limits") { continue }
            ensure!(!name.contains(','), "invalid dataset name");
            registry.compile("dataset", &format!("isset,{name}"), Path::new("."), config)?;
        }
        Ok(registry)
    }

    // Named datasets belong to the process, just like host bits.
    // Import only definitions referenced by this rule group. Its new
    // declarations stay private until the whole load has succeeded.
    pub(super) fn share(&mut self, reports: &[super::Report], id: u32) -> Result<()> {
        for report in reports.iter().filter(|r| r.id != id) {
            if self.earlier.as_ref().is_some_and(|a| a.replaces(report.id)) { continue }
            let sets = report.datasets.0.read().map_err(|_| anyhow::anyhow!("dataset registry poisoned"))?;
            self.shared.extend(sets.iter().map(|(key, set)| (key.clone(), set.clone())));
        }
        if self.sets.0.read().map_err(|_| anyhow::anyhow!("dataset registry poisoned"))?.is_empty() {
            return Ok(())
        }
        self.import_earlier()?;
        if self.shared.is_empty() { return Ok(()) }
        let mut local = self.sets.0.write().map_err(|_| anyhow::anyhow!("dataset registry poisoned"))?;
        for (name, set) in local.iter_mut() {
            if let Some(existing) = self.shared.get(name) {
                existing.check_definition(Some(set.kind), &set.source, &set.save, &set.json)?;
                *set = existing.clone();
            }
        }
        Ok(())
    }

    // Only tenants with dataset dependencies need to wait for preceding
    // declarations. Never hold a registry lock while another loader runs.
    fn import_earlier(&mut self) -> Result<()> {
        if let Some(earlier) = self.earlier.take() {
            for prior in earlier.registries() {
                let sets = prior.0.read().map_err(|_| anyhow::anyhow!("dataset registry poisoned"))?;
                self.shared.extend(sets.iter().map(|(key, set)| (key.clone(), set.clone())));
            }
        }
        Ok(())
    }

    // Lua can name a configured set even if no dataset keyword refers to
    // it. Later signatures in the same load can also register named sets.
    pub(crate) fn scripts(&mut self, dir: &Path, config: &BTreeMap<String, String>) -> Result<ScriptSets> {
        for (key, value) in config {
            let Some(name) = key.strip_prefix("datasets.").and_then(|s| s.strip_suffix(".type")) else { continue };
            if value == "string" && !self.sets.has(name) {
                ensure!(!name.contains(','), "invalid dataset name");
                self.compile("dataset", &format!("isset,{name}"), dir, config)?;
            }
        }
        Ok(self.sets.clone())
    }

    pub(super) fn compile(&mut self, keyword: &str, input: &str, dir: &Path, config: &BTreeMap<String, String>) -> Result<Test> {
        let fields = input.split(',').map(str::trim).collect::<Vec<_>>();
        let reputation = keyword == "datarep";
        let (name, op, options) = match (reputation, fields.as_slice()) {
            (true, [name, cmp, value, options @ ..]) => {
                let order = match *cmp {
                    ">" => Ordering::Greater,
                    "<" => Ordering::Less,
                    "==" => Ordering::Equal,
                    _ => bail!("invalid datarep comparison"),
                };
                (*name, Op::Compare(order, value.parse().context("invalid datarep score")?), options)
            }
            (false, [action, name, options @ ..]) => (*name, match *action {
                "isset" => Op::Test(true), "isnotset" => Op::Test(false),
                "set" => Op::Set, "unset" => Op::Unset,
                _ => bail!("unknown dataset action"),
            }, options),
            _ => bail!("invalid {keyword} arguments"),
        };
        ensure!(!name.is_empty() && name.len() <= 63 && !name.contains(char::is_whitespace), "invalid dataset name");
        let key = name.to_ascii_lowercase();
        ensure!(!self.failed.contains(&key), "dataset {name} could not be processed");
        let mut source = None;
        let mut save = None;
        let mut state = false;
        let mut subdomain = false;
        let mut limit = 0;
        let mut rows = 0;
        let mut kind = None;
        let mut json = Json::default();
        let mut context_key = None;
        for option in options {
            if !reputation && *option == "remove_key" { json.remove = true; continue }
            let (key, value) = option.split_once(char::is_whitespace).context("missing dataset argument")?;
            let value = value.trim();
            ensure!(!value.is_empty(), "empty dataset option");
            if reputation {
                // datarep only interprets type, load and table sizing.
                // A save or state option never grants write access.
                match key {
                    "type" => kind = Some(Kind::parse(value)?),
                    "load" => source = Some(dir.join(value)),
                    "memcap" => limit = memcap(value),
                    "hashsize" => rows = hashsize(value),
                    _ => (),
                }
                continue
            }
            match key {
                "match" if !subdomain && value == "subdomain" => subdomain = true,
                "type" if kind.is_none() => kind = Some(Kind::parse(value)?),
                "format" if json.format.is_empty() => json.format = value.into(),
                "value_key" | "key" if json.key.is_empty() => json.key = value.into(),
                "context_key" if context_key.is_none() => context_key = Some(value.to_owned()),
                "array_key" if json.array.is_empty() => json.array = value.into(),
                "load" if source.is_none() => source = Some(dir.join(value)),
                "save" if save.is_none() => save = Some(destination(config, value)?),
                "state" if save.is_none() && source.is_none() => {
                    let dest = destination(config, value)?;
                    source = Some(dest.path.clone());
                    save = Some(dest);
                    state = true;
                }
                "memcap" => limit = memcap(value),
                "hashsize" => rows = hashsize(value),
                _ => bail!("unsupported or repeated dataset option {key}"),
            }
        }
        ensure!(!reputation || source.is_none() || kind.is_some(), "datarep load requires a type");
        if !json.format.is_empty() {
            ensure!(matches!(json.format.as_str(), "json" | "ndjson"), "unknown format {}", json.format);
            ensure!(matches!(op, Op::Test(_)) && save.is_none(), "expected read-only JSON dataset");
            ensure!(context_key.is_some() && !json.key.is_empty(), "JSON dataset needs context_key and value_key");
        }
        self.import_earlier()?;
        let mut sets = self.sets.0.write().map_err(|_| anyhow::anyhow!("dataset registry poisoned"))?;
        let set = if let Some(existing) = sets.get(&key).or_else(|| self.shared.get(&key)) {
            existing.check_definition(kind, &source, &save, &json)?;
            let set = existing.clone();
            sets.entry(key).or_insert_with(|| set.clone());
            set
        } else {
            let setting = |key: &str| config.get(&format!("datasets.{name}.{key}"));
            if let Some(ty) = setting("type") {
                let configured = Kind::parse(ty)?;
                ensure!(kind.is_none_or(|k| k == configured), "conflicting dataset type for {name}");
                kind = Some(configured);
                let configured_state = setting("state");
                if let Some(load) = configured_state.or_else(|| setting("load")) {
                    let base = config.get("default-data-dir").map_or("/var/lib/suricata/data", String::as_str);
                    let path = Path::new(base).join(load);
                    if configured_state.is_some() {
                        save = Some(Destination { path: path.clone(), root: None,
                            file_grant: config.get("security.landlock.enabled")
                                .and_then(|s| crate::config::boolean(s)) == Some(true),
                            implicit_dir: !config.contains_key("default-data-dir") });
                        state = true;
                    }
                    ensure!(source.as_ref().is_none_or(|s| *s == path), "conflicting dataset source for {name}");
                    source = Some(path);
                }
            }
            let kind = kind.context("missing dataset type")?;
            for size in [setting("hashsize"), config.get("datasets.defaults.hashsize")].into_iter().flatten() {
                if rows == 0 { rows = hashsize(size); }
            }
            if rows == 0 { rows = DEFAULT_ROWS; }
            let (single, total) = limits(config)?;
            ensure!(single == 0 || rows <= single,
                "hashsize {rows} in dataset '{name}' exceeds configured 'single-hashsize' limit ({single})");
            ensure!(total == 0 || rows <= total.saturating_sub(self.used_rows),
                "hashsize {rows} in dataset '{name}' exceeds configured 'total-hashsizes' limit ({total})");
            for size in [setting("memcap"), config.get("datasets.defaults.memcap")].into_iter().flatten() {
                if limit == 0 { limit = memcap(size); }
            }
            // Without a configured memcap, the loaded set defines the
            // minimum capacity. Subsequent growth defaults to 32 MiB.
            let values = Values::new(kind, if limit == 0 { usize::MAX } else { limit }, rows)?;
            if let Some(path) = &source {
                super::log_load(config, &format!("Config: datasets: dataset: {name} loading from '{}'", path.display()))?;
            }
            let mut values = match &source {
                Some(path) if !state || path.try_exists()? => {
                    self.failed.insert(key.clone());
                    let values = if json.format.is_empty() {
                        values.load(path, name)?
                    } else { json.load(path, name, values)? };
                    self.failed.remove(&key);
                    values
                }
                _ => values,
            };
            if limit == 0 { values.limit = values.used.max(DEFAULT_MEMCAP); }
            let set = Arc::new(Set { name: key.clone(), source, save, from_yaml: setting("type").is_some(),
                kind, json, values: Mutex::new(values) });
            self.used_rows = self.used_rows.saturating_add(rows);
            sets.insert(key, set.clone());
            set
        };
        ensure!(!subdomain || (set.kind == Kind::String && matches!(op, Op::Test(_))),
            "match subdomain requires isset or isnotset on a string dataset");
        Ok(Test { registry: Arc::downgrade(&self.sets.0), set, op, subdomain, context_key, transforms: Default::default(), position: 0, record_instance: 0 })
    }
}

impl Test {
    pub fn name(&self) -> &str { &self.set.name }

    pub fn reuse(&mut self, previous: &Self) {
        // Static load-only sets are reread on reload. Mutable sets keep
        // changes made by previous traffic under the same definition.
        if self.set.compatible(&previous.set) {
            self.set = Arc::clone(&previous.set);
            if let Some(registry) = self.registry.upgrade() {
                if let Ok(mut sets) = registry.write() { sets.insert(self.set.name.clone(), self.set.clone()); }
            }
        }
    }

    pub fn save(&self, written: &mut std::collections::BTreeSet<PathBuf>, no_random: bool) -> Result<()> {
        self.set.save(written, no_random)
    }

    pub(super) fn rebind(&mut self) {
        if let Some(registry) = self.registry.upgrade() {
            if let Ok(sets) = registry.read() {
                if let Some(active) = sets.get(&self.set.name) {
                    self.set = Arc::clone(active);
                }
            }
        }
    }
}

impl Set {
    // File settings belong to the definition. A test can name an
    // existing dataset without repeating the load or save options.
    fn check_definition(&self, kind: Option<Kind>, source: &Option<PathBuf>,
                        save: &Option<Destination>, json: &Json) -> Result<()> {
        ensure!(kind.is_none_or(|ty| ty == self.kind) &&
            (source.is_none() || *source == self.source && *json == self.json) &&
            (save.is_none() || *save == self.save), "conflicting dataset definitions for {}", self.name);
        Ok(())
    }

    fn compatible(&self, previous: &Self) -> bool {
        (self.from_yaml || self.source.is_none() || self.save.is_some()) &&
            self.name == previous.name && self.save == previous.save && self.json == previous.json &&
            self.kind == previous.kind && self.source == previous.source && self.from_yaml == previous.from_yaml
    }

    pub(super) fn save(&self, written: &mut std::collections::BTreeSet<PathBuf>, no_random: bool) -> Result<()> {
        let Some(dest) = &self.save else { return Ok(()) };
        let path = &dest.path;
        if !written.insert(path.clone()) { return Ok(()) }
        if !dest.available()? {
            eprintln!("Warning: datasets: default data directory missing, unable to save {}", path.display());
            return Ok(())
        }
        let values = self.values.lock().map_err(|_| anyhow::anyhow!("dataset lock poisoned"))?;
        let mut rows = values.map.iter().collect::<Vec<_>>();
        if no_random {
            rows.sort_by_cached_key(|(key, (_, index))|
                (order::index(key, self.kind == Kind::String) as usize % values.rows, *index));
        } else {
            rows.sort_unstable_by_key(|(_, (_, index))| *index);
        }
        let temp = path.with_extension(format!("tmp.{}", std::process::id()));
        let (file, atomic) = match std::fs::File::create_new(&temp) {
            Ok(file) => (file, true),
            #[cfg(target_os = "linux")]
            Err(e) if dest.file_grant && e.kind() == std::io::ErrorKind::PermissionDenied => {
                // A Landlock grant for a YAML state file can cover only
                // that file. Keep the normal atomic save everywhere else.
                use std::os::unix::fs::OpenOptionsExt;
                let file = std::fs::File::options().write(true)
                    .custom_flags(nix::libc::O_NONBLOCK | nix::libc::O_NOFOLLOW).open(path)
                    .with_context(|| path.display().to_string())?;
                ensure!(file.metadata()?.is_file(), "invalid dataset state file");
                file.set_len(0)?;
                (file, false)
            }
            Err(e) => return Err(e).with_context(|| temp.display().to_string()),
        };
        let result = (|| -> std::io::Result<()> {
            let mut out = BufWriter::new(file);
            for (key, _) in rows {
                match self.kind {
                    Kind::String => writeln!(out, "{}", STANDARD.encode(key))?,
                    Kind::Md5 | Kind::Sha256 => writeln!(out, "{}", hex::encode(key))?,
                    Kind::Ipv4 if key.len() == 4 => writeln!(out, "{}.{}.{}.{}", key[0], key[1], key[2], key[3])?,
                    Kind::Ip if key.len() == 16 => {
                        let address = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(key.as_ref()).unwrap());
                        if let Some(ip) = address.to_ipv4_mapped() { writeln!(out, "{ip}")?; }
                        else {
                            let parts = address.segments().map(|segment| format!("{segment:04x}"));
                            writeln!(out, "{}", parts.join(":"))?;
                        }
                    }
                    _ => return Err(std::io::Error::other("incorrect dataset address width")),
                }
            }
            out.flush()?;
            if atomic { std::fs::rename(&temp, path)?; }
            Ok(())
        })();
        if atomic && result.is_err() { let _ = std::fs::remove_file(&temp); }
        result.with_context(|| path.display().to_string())
    }
}

impl Test {
    pub fn address(&self, addr: std::net::IpAddr) -> Option<Vec<u8>> {
        self.set.kind.address(addr)
    }

    pub(super) fn keyword(&self) -> &'static str {
        if matches!(self.op, Op::Compare(..)) { "datarep" } else { "dataset" }
    }

    pub fn mutable(&self) -> bool { matches!(self.op, Op::Set | Op::Unset) }

    pub fn context(&self, data: &[u8]) -> Option<serde_json::Value> {
        let bytes = self.transforms.apply(data);
        let mut values = self.set.values.lock().ok()?;
        let key = values.lookup(&bytes, self.subdomain)?;
        values.context.get(key).cloned()
    }

    pub fn matches(&self, data: &[u8]) -> bool {
        let bytes = self.transforms.apply(data);
        let data = bytes.as_ref();
        let width = match self.set.kind {
            Kind::String => data.len(),
            Kind::Md5 | Kind::Ip => 16,
            Kind::Sha256 => 32,
            Kind::Ipv4 => 4,
        };
        if data.len() != width { return false }
        let Ok(mut values) = self.set.values.lock() else { return false };
        match &self.op {
            Op::Test(present) => values.lookup(data, self.subdomain).is_some() == *present,
            Op::Compare(order, threshold) => !data.is_empty() &&
                values.score(data).is_some_and(|v| v.cmp(threshold) == *order),
            Op::Set => values.set(data).unwrap_or(false),
            Op::Unset => {
                if !values.remove(data) { return false }
                values.used -= values.slot;
                true
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_default_directory_keeps_in_memory_set_only() {
        let root = std::env::temp_dir().join(format!("suricata-missing-data-{}", std::process::id()));
        let mut dest = Destination { path: root.join("state.csv"), root: Some(root), implicit_dir: true, file_grant: false };
        assert!(!dest.available().unwrap());
        dest.implicit_dir = false;
        assert!(dest.available().is_err());
        assert!(destination(&BTreeMap::new(), "../state.csv").is_err());
    }

    #[test]
    fn suffix_lookup_uses_label_boundaries_and_longest_match() {
        let mut values = Values::new(Kind::String, usize::MAX, 1).unwrap();
        values.insert(b".example.org", 0).unwrap();
        values.insert(b".org", 0).unwrap();
        assert_eq!(values.lookup(b".mail.example.org", true), Some(&b".example.org"[..]));
        assert_eq!(values.lookup(b".mail.example.org", false), None);
        assert_eq!(values.lookup(b".notexample.org", true), Some(&b".org"[..]));
        assert_eq!(values.lookup(b".example.org", true), Some(&b".example.org"[..]));
    }

    #[test]
    fn string_quota_includes_preallocation_and_key_bytes() {
        let mut values = Values::new(Kind::String, 104067, 1).unwrap();
        assert!(values.insert(b"abc", 0).unwrap());
        assert!(!values.insert(b"abc", 0).unwrap());
        assert!(values.insert(b"d", 0).is_err());
    }

    #[test]
    fn tenant_load_shares_referenced_sets_without_publishing_partial_state() {
        let dir = Path::new(".");
        let config = BTreeMap::new();
        let mut first = Registry::default();
        let set = first.compile("dataset", "set,common,type string", dir, &config).unwrap();
        first.compile("dataset", "set,unused,type string", dir, &config).unwrap();
        let reports = [crate::rules::Report { id: 1, datasets: first.sets, ..Default::default() }];
        let mut next = Registry::default();
        next.share(&reports, 2).unwrap();
        let test = next.compile("dataset", "isset,common", dir, &config).unwrap();
        assert!(!test.matches(b"one"));
        assert!(set.matches(b"one"));
        assert!(test.matches(b"one"));
        assert!(!next.sets.has("unused"));
        next.compile("dataset", "set,new,type string", dir, &config).unwrap();
        assert!(next.compile("dataset", "isset,common,type ipv4", dir, &config).is_err());
        drop(next);
        assert!(!reports[0].datasets.has("new"));
        assert!(test.matches(b"one"));
        let mut reload = Registry::default();
        reload.share(&reports, 1).unwrap();
        assert!(reload.compile("dataset", "isset,common,type ipv4", dir, &config).is_ok());
    }

    #[test]
    fn tenant_yaml_and_default_group_use_the_same_named_values() {
        let config = [("datasets.common.type".into(), "string".into())].into();
        let tenant = Registry::configured(&config).unwrap();
        let reports = [crate::rules::Report { id: 3, datasets: tenant.sets, ..Default::default() }];
        let mut default = Registry::configured(&config).unwrap();
        default.share(&reports, 0).unwrap();
        assert_eq!(default.sets.string("common").unwrap().add(b"value"), 1);
        assert_eq!(reports[0].datasets.string("common").unwrap().add(b"value"), 0);
        let mut conflict = Registry::configured(&[("datasets.common.type".into(), "ipv4".into())].into()).unwrap();
        assert!(conflict.share(&reports, 0).is_err());
    }

    #[test]
    fn reload_preserves_the_named_set() {
        let config = BTreeMap::new();
        let test = |spec| Registry::default().compile("dataset", spec, Path::new("."), &config).unwrap();
        let old = test("set,seen,type string");
        assert!(old.matches(b"name"));
        let mut next = test("isset,seen,type string");
        assert!(!next.matches(b"name"));
        next.reuse(&old);
        assert!(next.matches(b"name"));
        let mut other = test("isset,other,type string");
        other.reuse(&old);
        assert!(!other.matches(b"name"));
    }

    #[test]
    fn scripts_follow_active_sets_and_keep_reputation_on_duplicates() {
        let dir = Path::new(".");
        let config = BTreeMap::new();
        let mut first = Registry::default();
        let member = first.compile("dataset", "isset,Sample,type string", dir, &config).unwrap();
        member.set.values.lock().unwrap().insert(b"one", 42).unwrap();
        let scored = first.compile("datarep", "SAMPLE,==,42", dir, &config).unwrap();
        let unscored = first.compile("datarep", "sample,==,0", dir, &config).unwrap();
        let view = ScriptSets::default();
        let live = [crate::rules::Report { id: 2, datasets: first.sets, ..Default::default() }];
        assert!(!view.has("sample"));
        view.publish(&live).unwrap();
        let handle = view.string("sAmple").unwrap();
        assert_eq!(handle.add(b"one"), 0);
        assert!(member.matches(b"one"));
        assert!(scored.matches(b"one"));
        assert!(!unscored.matches(b"one"));
        assert_eq!(handle.add(b"two"), 1);
        assert!(unscored.matches(b"two"));
        assert!(!unscored.matches(b"missing"));
        let mut next = Registry::default();
        let replacement = next.compile("dataset", "isset,Sample,type string", dir, &config).unwrap();
        view.publish(&[crate::rules::Report { datasets: next.sets, ..Default::default() }]).unwrap();
        assert_eq!(view.string("sample").unwrap().add(b"three"), 1);
        assert!(replacement.matches(b"three"));
        assert!(!member.matches(b"three"));
        view.publish(&[]).unwrap();
        assert!(!view.has("sample"));
    }

    #[test]
    fn datarep_uses_its_own_unsigned_comparison_syntax() {
        let mut registry = Registry::default();
        let mut test = |s| registry.compile("datarep", s, Path::new("."), &BTreeMap::new());
        assert!(test("sample,==,65535,type string").is_ok());
        assert!(test("sample,>,65535").is_ok());
        assert!(test("sample,<,0").is_ok());
        for invalid in ["sample,=,42", "sample,>=,42", "sample,>,65536", "sample,<,-1"] {
            assert!(test(invalid).is_err());
        }
    }

    #[test]
    fn shared_binary_keys_and_unset() {
        let mut registry = Registry::default();
        let mut test = |s| registry.compile("dataset", s, Path::new("."), &BTreeMap::new()).unwrap();
        let set = test("set,seen,type string");
        let check = test("isset,seen");
        let unset = test("unset,seen");
        assert!(set.matches(b"a\0b"));
        assert!(!set.matches(b"a\0b"));
        assert!(check.matches(b"a\0b"));
        assert!(!check.matches(b"a"));
        assert!(unset.matches(b"a\0b"));
        assert!(!check.matches(b"a\0b"));
    }
}

#[cfg(test)]
mod legacy;

#[cfg(test)]
mod tables;
