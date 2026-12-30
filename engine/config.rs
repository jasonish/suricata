use anyhow::{bail, ensure, Context, Result};
use indexmap::IndexMap;
use crate::yaml::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub(crate) mod outputs;
pub(crate) mod size;

pub(crate) fn boolean(value: &str) -> Option<bool> {
    match value.to_ascii_lowercase().as_str() {
        "yes" | "true" | "on" | "1" => Some(true),
        "no" | "false" | "off" | "0" => Some(false),
        _ => None,
    }
}

// SCConfGetBool treats a present, unrecognized value as false. Only a
// missing value falls back to the caller's default.
pub(crate) fn flag(config: &BTreeMap<String, String>, key: &str, default: bool) -> bool {
    config.get(key).map_or(default, |v| boolean(v) == Some(true))
}

// SCConfGetInt and SCConfGetChildValueInt consume the complete scalar
// with strtoimax base zero, including octal, hexadecimal and a sign.
pub(crate) fn integer(value: &str) -> Option<i64> {
    parse_integer(value).ok()
}

fn parse_integer(value: &str) -> std::result::Result<i64, std::num::IntErrorKind> {
    use std::num::IntErrorKind;
    let text = value.trim_ascii_start();
    let magnitude = text.strip_prefix(['+', '-']).unwrap_or(text);
    let (digits, base) = if let Some(hex) = magnitude.strip_prefix("0x").or_else(|| magnitude.strip_prefix("0X")) {
        (hex, 16)
    } else if magnitude.starts_with('0') { (magnitude, 8) } else { (magnitude, 10) };
    if digits.starts_with(['+', '-']) { return Err(IntErrorKind::InvalidDigit) }
    let number = i128::from_str_radix(digits, base).map_err(|e| e.kind().to_owned())?;
    i64::try_from(if text.starts_with('-') { -number } else { number })
        .map_err(|_| IntErrorKind::PosOverflow)
}

// SCConfGetInt emits a diagnostic and leaves the caller's default
// unchanged on an invalid scalar. Some settings treat this as nonfatal.
pub(crate) fn integer_or(config: &BTreeMap<String, String>, key: &str, default: i64) -> Result<i64> {
    integer_or_with(config, key, default, diagnostic)
}

pub(crate) fn integer_or_with(config: &BTreeMap<String, String>, key: &str, default: i64,
        report: impl FnOnce(&BTreeMap<String, String>, &str) -> Result<()>) -> Result<i64> {
    use std::num::IntErrorKind;
    let Some(value) = config.get(key) else { return Ok(default) };
    let error = match parse_integer(value) {
        Ok(n) => return Ok(n),
        Err(IntErrorKind::PosOverflow | IntErrorKind::NegOverflow) =>
            format!("integer value for {key} out of range: '{value}'"),
        Err(_) => format!("malformed integer value for {key}: '{value}'"),
    };
    report(config, &format!("Error: conf: {error}"))?;
    Ok(default)
}

// SCConfGetChildValueIntWithDefault also retries the default child
// after an invalid override. Include the index of the offending entry.
pub(crate) fn child_integer(config: &BTreeMap<String, String>, prefix: &str,
        selected: Option<&str>, default: Option<&str>, key: &str) -> Result<Option<i64>> {
    use std::num::IntErrorKind;
    for index in [selected, default].into_iter().flatten() {
        let Some(value) = config.get(&format!("{prefix}{index}.{key}")) else { continue };
        let error = match parse_integer(value) {
            Ok(n) => return Ok(Some(n)),
            Err(IntErrorKind::PosOverflow | IntErrorKind::NegOverflow) =>
                format!("integer value for {key} with  base {index} out of range: '{value}'"),
            Err(_) => format!("malformed integer value for {key} with base {index}: '{value}'"),
        };
        diagnostic(config, &format!("Error: conf: {error}"))?;
    }
    Ok(None)
}

pub(crate) fn packet_size(config: &BTreeMap<String, String>) -> Result<usize> {
    let Some(value) = config.get("default-packet-size") else { return Ok(1514) };
    // ConfigGetCaptureValue uses this diagnostic for the packet size too.
    Ok(size::size_u32(value).with_context(|| format!(
        "Error parsing max-pending-packets from conf file - {value}.  Killing engine"))? as usize)
}

// The mask is process-wide. Only the standalone command sets it,
// before worker creation and opening the packet and event outputs.
#[cfg(unix)]
pub(crate) fn apply_umask(config: &BTreeMap<String, String>) -> Result<()> {
    use nix::sys::stat::{Mode, umask};
    let Some(text) = config.get("umask").filter(|s| s.len() <= 23) else { return Ok(()) };
    let text = text.trim_ascii_start();
    let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
    let n = digits.bytes().take_while(|b| matches!(b, b'0'..=b'7')).count();
    if n == 0 { return Ok(()) }
    if n != digits.len() {
        diagnostic(config, "Error: byte: Extra characters following numeric value")?;
    } else if let Ok(mask) = u16::from_str_radix(digits, 8) {
        if mask == 0 || !text.starts_with('-') {
            umask(Mode::from_bits_truncate((mask & 0o777) as _));
        }
    }
    Ok(())
}

pub(crate) fn child_value<'a>(config: &'a BTreeMap<String, String>, prefix: &str,
        selected: Option<&str>, default: Option<&str>, field: &str) -> Option<&'a str> {
    [selected, default].into_iter().flatten()
        .find_map(|i| config.get(&format!("{prefix}{i}.{field}")).map(String::as_str))
}

#[derive(Default)]
struct Node {
    value: Option<String>,
    fixed: bool,
    variable_names: bool,
    sequence: bool,
    children: IndexMap<String, Node>,
    // A deprecated spelling inserted after a canonical key produces
    // an additional dump entry. Lookup still selects the first node.
    duplicates: Vec<(usize, String, Node)>,
}

impl Node {
    fn path(&mut self, key: &str, fixed: bool) -> Result<&mut Self> {
        ensure!(key.len() < 1024, "configuration name too long");
        let mut node = self;
        for component in key.split('.') {
            node = node.children.entry(component.to_owned()).or_insert_with(|| Node {
                fixed,
                variable_names: matches!(component, "address-groups" | "port-groups"),
                ..Node::default()
            });
        }
        Ok(node)
    }

    fn set(&mut self, key: &str, value: &str) -> Result<()> {
        let node = self.path(key, true)?;
        node.value = Some(value.to_owned());
        node.fixed = true;
        Ok(())
    }

    fn clear(&mut self) {
        if self.fixed { return }
        self.value = None;
        self.sequence = false;
        self.duplicates.clear();
        self.children.retain(|_, child| {
            child.clear();
            child.fixed || !child.children.is_empty()
        });
    }

    fn read(&mut self, path: &Path, base: &Path, depth: usize) -> Result<()> {
        ensure!(depth < 32, "configuration include depth exceeded at {}", path.display());
        let data = std::fs::read_to_string(path).with_context(|| path.display().to_string())?;
        self.parse(&data, base, depth).with_context(|| path.display().to_string())
    }

    fn parse(&mut self, data: &str, base: &Path, depth: usize) -> Result<()> {
        for value in crate::yaml::documents(data, true)? {
            match value {
                Value::Scalar(None) => {}
                Value::Scalar(Some(key)) => {
                    self.merge(&Value::Mapping(vec![(key, Value::Scalar(None))]), base, depth)?;
                }
                _ => self.merge(&value, base, depth)?,
            }
        }
        Ok(())
    }

    fn merge(&mut self, value: &Value, base: &Path, depth: usize) -> Result<()> {
        match value {
            Value::Mapping(map) => {
                for (key, v) in map {
                    if key == "include" {
                        let paths = match v {
                            Value::Sequence(items) => items.as_slice(),
                            _ => std::slice::from_ref(v),
                        };
                        for path in paths {
                            let Value::Scalar(Some(path)) = path else { bail!("expected include filename") };
                            self.read(&base.join(path), base, depth + 1)?;
                        }
                    } else if key.contains('.') {
                        // Dotted overrides walk the existing tree, just
                        // like --set. Their components are literal and
                        // siblings survive a nested include.
                        self.path(key, false)?.merge(v, base, depth)?;
                    } else {
                        // The YAML loader canonicalizes legacy underscores
                        // in keys, except for user-defined group names.
                        let key = if self.variable_names || self.children.contains_key(key) {
                            key.clone()
                        } else {
                            let canonical = key.replace('_', "-");
                            if canonical != *key && self.children.contains_key(&canonical) {
                                let mut child = Node::default();
                                child.merge(v, base, depth)?;
                                self.duplicates.push((self.children.len(), canonical, child));
                                continue
                            }
                            canonical
                        };
                        let variables = matches!(key.as_str(), "address-groups" | "port-groups");
                        let child = self.children.entry(key).or_default();
                        child.variable_names = variables;
                        child.clear();
                        child.merge(v, base, depth)?;
                    }
                }
            }
            Value::Sequence(items) => {
                self.sequence = true;
                for (i, v) in items.iter().enumerate() {
                    // Move a pre-existing --set entry to its position
                    // in the file as the sequence is visited.
                    let key = i.to_string();
                    let mut child = self.children.shift_remove(&key).unwrap_or_default();
                    if child.value.is_none() {
                        if let Value::Mapping(map) = v {
                            child.value = map.first().map(|(key, _)| key.replace('_', "-"));
                        }
                    }
                    child.merge(v, base, depth)?;
                    self.children.insert(key, child);
                }
            }
            Value::Include(name) => self.read(&base.join(name), base, depth + 1)?,
            Value::Scalar(value) if !self.fixed => self.value.clone_from(value),
            Value::Scalar(_) => {}
        }
        Ok(())
    }

    fn dump(&self, prefix: &str, out: &mut impl std::io::Write) -> std::io::Result<()> {
        let mut print = |k: &str, v: &Node| {
            let name = format!("{prefix}{k}");
            writeln!(out, "{name} = {}", v.value.as_deref().unwrap_or("(null)"))?;
            v.dump(&format!("{name}."), out)
        };
        let mut extra = self.duplicates.iter().peekable();
        for (i, (key, value)) in self.children.iter().enumerate() {
            while let Some((_, k, v)) = extra.next_if(|(position, _, _)| *position == i) {
                print(k, v)?;
            }
            print(key, value)?;
        }
        for (_, key, value) in extra { print(key, value)?; }
        Ok(())
    }

    fn flatten(&self, prefix: &str, out: &mut IndexMap<String, Option<String>>) {
        for (k, v) in &self.children {
            let name = if prefix.is_empty() { k.clone() } else { format!("{prefix}.{k}") };
            out.insert(name.clone(), v.value.clone());
            v.flatten(&name, out);
        }
    }
}

pub(crate) fn directory(prefix: &Path) -> PathBuf {
    let dir = prefix.join("etc/suricata");
    if prefix == Path::new("/usr") && !dir.is_dir() { PathBuf::from("/etc/suricata") } else { dir }
}

fn read_root(path: Option<&Path>, includes: &[PathBuf], settings: &[String], log_dir: Option<&Path>)
    -> Result<Node> {
    let mut root = Node::default();
    if let Some(dir) = log_dir {
        root.set("default-log-dir", &dir.to_string_lossy())?;
    }
    for setting in settings {
        let (key, value) = setting.split_once('=').context("expected --set KEY=VALUE")?;
        // --set is trimmed during option parsing. File and path options
        // carry their literal values, including initial spaces.
        root.set(key, value)?;
    }
    let base = path.and_then(Path::parent).unwrap_or(Path::new("."));
    match path {
        Some(path) => root.read(path, base, 0)?,
        None => root.parse(include_str!("suricata.yaml"), base, 0)?,
    }
    for path in includes {
        root.read(path, base, 0)?;
    }
    Ok(root)
}

pub(crate) fn dump(path: Option<&Path>, includes: &[PathBuf], settings: &[String], log_dir: Option<&Path>)
    -> Result<()> {
    read_root(path, includes, settings, log_dir)?.dump("", &mut std::io::stdout().lock())?;
    Ok(())
}

// Tenant configuration and other callers supply raw assignments without clap.
pub fn load(path: Option<&Path>, includes: &[PathBuf], settings: &[String], log_dir: Option<&Path>)
    -> Result<IndexMap<String, Option<String>>> {
    let prepared = settings.iter().map(|s| crate::arguments::setting(s))
        .collect::<Result<Vec<_>, _>>().map_err(anyhow::Error::msg)?;
    Ok(load_prepared(path, includes, &prepared, log_dir)?.values)
}

pub(crate) struct Prepared {
    pub values: IndexMap<String, Option<String>>,
    pub output_types: outputs::EveTypes,
}

pub(crate) fn load_prepared(path: Option<&Path>, includes: &[PathBuf], settings: &[String], log_dir: Option<&Path>)
    -> Result<Prepared> {
    let root = read_root(path, includes, settings, log_dir)?;
    let output_types = outputs::EveTypes::from_root(&root);
    let mut values = IndexMap::new();
    root.flatten("", &mut values);
    Ok(Prepared { values, output_types })
}

/// The reference reloads the file under a new detection prefix. A
/// replacement rule list or variable tree can be empty. Auxiliary file
/// paths fall back to the main configuration when absent. Capture, output
/// and other process settings remain bound to the original generation.
pub(crate) fn reload(path: &Path, includes: &[PathBuf], fixed_directory: bool,
                     current: &BTreeMap<String, String>) -> Result<BTreeMap<String, String>> {
    diagnostic(current, &format!("Config: detect: Reloading {}", path.display()))?;
    let loaded = load_prepared(Some(path), includes, &[], None).map_err(|err| {
        let message = format!("failed to load yaml {}", path.display());
        let _ = diagnostic(current, &format!("Error: conf-yaml-loader: {}\nError: detect: {message}", err.root_cause()));
        err.context(message)
    })?;
    for include in includes {
        diagnostic(current, &format!("Config: detect: Reloading {}", include.display()))?;
    }
    Ok(detection_settings(current, settings(loaded.values), fixed_directory))
}

fn detection_settings(current: &BTreeMap<String, String>, loaded: BTreeMap<String, String>,
                      fixed_directory: bool) -> BTreeMap<String, String> {
    let replace = |key: &str| key == "rule-files" || key.starts_with("rule-files.") ||
        key.starts_with("vars.") || key == "detect.flowbits.max-per-signature" ||
        (key == "default-rule-path" && !fixed_directory);
    let mut next = current.clone();
    next.retain(|key, _| !replace(key));
    next.extend(loaded.into_iter().filter(|(key, _)| replace(key) ||
        matches!(key.as_str(), "threshold-file" | "classification-file" | "reference-config-file")));
    next
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParserMode { Disabled, Detect, Parse }

impl ParserMode {
    pub fn enabled(self) -> bool { self != Self::Disabled }

    pub(crate) fn read(config: &BTreeMap<String, String>, key: &str) -> Result<Option<Self>> {
        config.get(key).map(|v| match v.to_ascii_lowercase().as_str() {
            "yes" | "on" | "true" | "1" => Ok(Self::Parse),
            "no" | "off" | "false" | "0" => Ok(Self::Disabled),
            "detection-only" => Ok(Self::Detect),
            _ => bail!("Invalid value found for {key}"),
        }).transpose()
    }
}

pub(crate) mod protocols;
pub(crate) use protocols::{TlsFeature, JA3, JA4};
pub use protocols::transports;

#[track_caller]
pub fn diagnostic(config: &BTreeMap<String, String>, message: &str) -> Result<()> {
    crate::rules::log_load(config, message)
}

/// Preserve the diagnostic for embedding clients and report it once
/// through the configured loggers for the standalone command.
pub(crate) fn fatal<T>(config: &BTreeMap<String, String>, module: &str, reason: &str) -> Result<T> {
    diagnostic(config, &format!("Error: {module}: {reason}"))?;
    Err(crate::Reported(reason.to_owned()).into())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DecimalError {
    Invalid,
    Trailing,
}

impl DecimalError {
    pub(crate) fn report(self, config: &BTreeMap<String, String>) -> Result<()> {
        if self == Self::Trailing {
            diagnostic(config, "Error: byte: Extra characters following numeric value")?;
        }
        Ok(())
    }
}

/// StringParseUint64 converts a signed decimal scalar modulo 2^64
/// after checking the magnitude. Trailing bytes get an extra diagnostic.
pub(crate) fn decimal_u64(value: &str) -> Result<u64, DecimalError> {
    let text = value.trim_ascii_start();
    let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
    let len = digits.bytes().take_while(u8::is_ascii_digit).count();
    let n = digits[..len].parse::<u64>().map_err(|_| DecimalError::Invalid)?;
    if len != digits.len() { return Err(DecimalError::Trailing) }
    Ok(if text.starts_with('-') { n.wrapping_neg() } else { n })
}

pub(crate) fn decimal_u32(config: &BTreeMap<String, String>, value: &str) -> Result<Option<u32>> {
    match decimal_u64(value) {
        Ok(n) => Ok(n.try_into().ok()),
        Err(error) => {
            error.report(config)?;
            Ok(None)
        }
    }
}

pub(crate) fn settings(values: IndexMap<String, Option<String>>) -> BTreeMap<String, String> {
    values.into_iter().filter_map(|(mut key, value)| {
        // SMTP checks the names inside inspected-tracker without
        // regard to case. The original spelling stays in the dump.
        if let Some(setting) = crate::smtp::tracker_name(&key) {
            let offset = key.len() - setting.len();
            key[offset..].make_ascii_lowercase();
        }
        // Preserve missing or YAML sequence values for startup validation.
        if key == "action-order" || key.starts_with("action-order.") || key == "reputation-files" ||
                key == "threading.detect-thread-ratio" || key == "logging.outputs" ||
                (key.starts_with("threading.cpu-affinity.") && key.ends_with(".cpu")) ||
                key == "flow.rate-tracking" || key == "app-layer.protocols.tls.no-reassemble" ||
                matches!(key.as_str(), "app-layer.protocols.smtp.mime" |
                    "app-layer.protocols.smtp.mime.extract-urls-schemes") ||
                matches!(key.as_str(), "app-layer.protocols.pgsql" | "app-layer.protocols.bittorrent-dht") ||
                (key.starts_with("outputs.") && key.contains(".eve-log.types.") &&
                    [".dns", ".doh2", ".dns.types", ".dns.formats", ".doh2.types", ".doh2.formats"]
                        .iter().any(|suffix| key.ends_with(suffix))) ||
                key.starts_with("vars.address-groups.") || key.starts_with("vars.port-groups.") ||
                (key.starts_with("app-layer.protocols.") && key.ends_with(".detection-ports")) {
            Some((key, value.unwrap_or_default()))
        } else {
            value.map(|v| (key, v))
        }
    }).collect()
}

pub(crate) fn startup_mode(config: &BTreeMap<String, String>, test: bool) -> Result<()> {
    diagnostic(config, &format!("Info: cpu: CPUs/cores online: {}", crate::affinity::online()))?;
    if test {
        diagnostic(config, "Info: suricata: Running suricata under test mode")?;
    }
    Ok(())
}

pub(crate) fn host_mode(config: &BTreeMap<String, String>, ips: bool, preset: bool) -> Result<()> {
    match config.get("host-mode").map(String::as_str) {
        // A capture backend or --simulate-ips already selected router
        // or bridge. Only report defaults applied here.
        None if preset => Ok(()),
        None if ips => diagnostic(config, "Info: suricata: No 'host-mode': suricata is in IPS mode, using default setting 'router'"),
        None => diagnostic(config, "Info: suricata: No 'host-mode': suricata is in IDS mode, using default setting 'sniffer-only'"),
        Some("auto" | "sniffer-only" | "router" | "bridge") => Ok(()),
        Some(_) => diagnostic(config, "Warning: suricata: Invalid conf entry found for \"host-mode\".  Using default value of \"auto\"."),
    }
}

pub fn startup(config: &mut BTreeMap<String, String>, verbosity: u8, smtp_tracker: &[(&str, String)]) -> Result<()> {
    crate::rules::dataset::limits(config)?;
    if config.get("mpm-algo").is_some_and(|s| s == "ac-bs") {
        // Registration and initialization each select a matcher.
        diagnostic(config, r#"Warning: detect: mpm-algo "ac-bs" has been removed. See ticket #6586."#)?;
    }
    crate::header::validate_groups(config)?;
    if verbosity > 0 {
        let level = match verbosity { 1 => "Info", 2 => "Perf", 3 => "Config", _ => "Debug" };
        if verbosity > 4 {
            // Embedded callers first have a logger after loading YAML.
            diagnostic(config, "Notice: suricata: extraneous verbose option(s) ignored")?;
        }
        diagnostic(config, &format!("Info: suricata: Running with verbose level {level}"))?;
    }
    crate::overlay::startup(config)?;
    if config.contains_key("decoder.erspan.typeI.enabled") {
        diagnostic(config, "Warning: decode-erspan: ERSPAN Type I is no longer configurable and it is always enabled; ignoring configuration setting.")?;
    }
    protocols::startup(config)?;
    // SMTPConfigure also runs with protocol detection alone.
    if protocols::transports(config, "smtp")?[1].enabled() {
        crate::smtp::Settings::diagnostics(config, smtp_tracker)?;
    }
    for (key, value) in config.iter_mut() {
        if key.starts_with("outputs.") && (key.contains(".files.force-hash.") || key.contains(".file-store.force-hash.")) {
            value.make_ascii_lowercase();
        }
    }
    Ok(())
}

pub(crate) fn validate_hash(value: &str) -> Result<()> {
    ensure!(matches!(value, "md5" | "sha1" | "sha256"),
        "file: Invalid configuration: force-hash algorithm '{value}' must be one of: md5, sha1, sha256");
    Ok(())
}

/// Keep the YAML spelling alongside the expanded path. File loading
/// reports the matched name, while empty-file messages use its origin.
pub(crate) struct RulePaths<'a> {
    pub files: Vec<(PathBuf, Option<&'a str>)>,
    pub tenant: Option<u32>,
}

impl RulePaths<'_> {
    pub(crate) fn supplied(&self) -> bool {
        self.files.iter().any(|(path, _)| path != Path::new("/dev/null"))
    }
}

pub fn rule_paths(config: &BTreeMap<String, String>, exclusive: Option<PathBuf>,
                  extra: Option<PathBuf>) -> Result<RulePaths<'_>> {
    let base = config.get("default-rule-path").map_or("", String::as_str);
    let mut files = Vec::new();
    if let Some(path) = exclusive {
        files.push((path, None));
    } else {
        for (path, name) in configured_paths(config, base, "rule-files")? {
            files.push((path, Some(name)));
        }
        if let Some(path) = extra { files.push((path, None)); }
    }
    Ok(RulePaths { files, tenant: None })
}

pub fn firewall_paths(config: &BTreeMap<String, String>, exclusive: Option<PathBuf>) -> Result<Vec<PathBuf>> {
    if let Some(path) = exclusive { return Ok(vec![path]) }
    match config.get("firewall.rule-path") {
        Some(base) => Ok(configured_paths(config, base, "firewall.rule-files")?.into_iter()
            .map(|(path, _)| path).collect()),
        None => Ok(Vec::new()),
    }
}

fn configured_paths<'a>(config: &'a BTreeMap<String, String>, base: &str, list: &str)
        -> Result<Vec<(PathBuf, &'a str)>> {
    let base = Path::new(base);
    let prefix = format!("{list}.");
    let mut paths = Vec::new();
    let mut entries = Vec::new();
    for (key, name) in config {
        if let Some(index) = key.strip_prefix(&prefix) {
            entries.push((index.parse::<usize>().with_context(|| format!("expected {list} list"))?, name));
        } else if key == list && !name.is_empty() {
            diagnostic(config, &format!("Warning: detect: Invalid {list} configuration section: expected a list of filenames."))?;
            return Ok(Vec::new())
        }
    }
    entries.sort_by_key(|(index, _)| *index);
    for (_, name) in entries {
        paths.push((base.join(name), name.as_str()));
    }
    Ok(paths)
}

#[cfg(test)]
pub(crate) fn from_yaml(text: &str) -> BTreeMap<String, String> {
    settings(yaml_nodes(text))
}

#[cfg(test)]
pub(crate) fn yaml_nodes(text: &str) -> IndexMap<String, Option<String>> {
    let mut root = Node::default();
    for value in crate::yaml::documents(text, false).unwrap() {
        root.merge(&value, Path::new("."), 0).unwrap();
    }
    let mut values = IndexMap::new();
    root.flatten("", &mut values);
    values
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_switch_overrides_only_its_own_parser() {
        use ParserMode::*;
        let mut vars = BTreeMap::new();
        assert_eq!(transports(&vars, "dns").unwrap(), [Parse, Parse]);
        vars.insert("app-layer.protocols.dns.enabled".into(), "NO".into());
        vars.insert("app-layer.protocols.dns.udp.enabled".into(), "yes".into());
        assert_eq!(transports(&vars, "dns").unwrap(), [Parse, Disabled]);
        vars.insert("app-layer.protocols.dns.tcp.enabled".into(), "detection-only".into());
        assert_eq!(transports(&vars, "dns").unwrap(), [Parse, Detect]);
        vars.insert("app-layer.protocols.dns.udp.enabled".into(), "bad".into());
        assert!(transports(&vars, "dns").is_err());
    }

    #[test]
    fn hash_names_are_case_insensitive_and_validated() {
        let mut vars = BTreeMap::new();
        let key = "outputs.0.eve-log.types.3.files.force-hash.0";
        vars.insert(key.into(), "SHA256".into());
        startup(&mut vars, 0, &[]).unwrap();
        assert_eq!(vars[key], "sha256");
        validate_hash(&vars[key]).unwrap();
        assert!(validate_hash("unknown").is_err());
    }

    #[test]
    fn reload_replaces_detection_inputs_only() {
        let current = from_yaml("default-rule-path: old\nrule-files: [a, b]\nthreshold-file: old\n\
            vars: {port-groups: {ACTIVE: 42, REMOVED: 1}}\nlogging: {default-log-level: notice}\n");
        let update = from_yaml("default-rule-path: new\nrule-files: [c]\nclassification-file: new\n\
            vars: {port-groups: {ACTIVE: 80}}\nlogging: {default-log-level: debug}\n");
        let next = detection_settings(&current, update.clone(), false);
        assert_eq!(next["default-rule-path"], "new");
        assert_eq!(next["rule-files.0"], "c");
        assert!(!next.contains_key("rule-files.1"));
        assert_eq!(next["vars.port-groups.ACTIVE"], "80");
        assert!(!next.contains_key("vars.port-groups.REMOVED"));
        assert_eq!(next["threshold-file"], "old");
        assert_eq!(next["classification-file"], "new");
        assert_eq!(next["logging.default-log-level"], "notice");
        let pinned = detection_settings(&current, update, true);
        assert_eq!(pinned["default-rule-path"], "old");
        let empty = detection_settings(&current, BTreeMap::new(), false);
        assert!(!empty.contains_key("rule-files.0"));
        assert!(!empty.contains_key("default-rule-path"));
    }

    #[test]
    fn final_settings_survive_yaml_loading() {
        let values = load(None, &[], &["outputs.1.eve-log.filename=first".into(),
            "outputs.1.eve-log.filename=second".into()], None).unwrap();
        assert_eq!(values["outputs.1"].as_deref(), Some("eve-log"));
        assert_eq!(values["outputs.1.eve-log.filename"].as_deref(), Some("second"));
        assert_eq!(values["outputs.1.eve-log.types.11"].as_deref(), Some("stats"));
    }

    #[test]
    fn dotted_override_preserves_group_names_and_order() {
        let values = yaml_nodes("vars: {port-groups: {WEB_PORTS: 80, FTP_PORTS: 21}}\n\
            vars.port-groups.FTP_PORTS: '[21,2121]'\n\
            vars.port-groups.DEV_SERVER_PORTS: '[3000,4200]'\n\
            stream.raw_key: literal\n");
        assert_eq!(values["vars.port-groups.WEB_PORTS"].as_deref(), Some("80"));
        assert_eq!(values["vars.port-groups.FTP_PORTS"].as_deref(), Some("[21,2121]"));
        assert_eq!(values["vars.port-groups.DEV_SERVER_PORTS"].as_deref(), Some("[3000,4200]"));
        assert_eq!(values["stream.raw_key"].as_deref(), Some("literal"));
        assert_eq!(values.len(), 7);
    }

    #[test]
    fn repeated_keys_replace_previous_children() {
        let value = crate::yaml::documents("a: {old: 1}\na: {new: 2}", false).unwrap().remove(0);
        let mut root = Node::default();
        root.merge(&value, Path::new("."), 0).unwrap();
        assert_eq!(root.children["a"].children.len(), 1);
        assert_eq!(root.children["a"].children["new"].value.as_deref(), Some("2"));
    }

    #[test]
    fn exclusive_rules_ignore_yaml_paths() {
        let config = [("rule-files.0".into(), "missing.rules".into())].into();
        assert_eq!(rule_paths(&config, None, None).unwrap().files,
            [(PathBuf::from("missing.rules"), Some("missing.rules"))]);
        assert_eq!(rule_paths(&config, Some("only.rules".into()), None).unwrap().files,
            [(PathBuf::from("only.rules"), None)]);
    }
}

#[cfg(test)]
mod legacy;
