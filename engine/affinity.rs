//! CPU sets are resolved before threads start. The coordinator allocates
//! exclusive CPUs in launch order, independently for each interface.
use crate::config::{decimal_u32, diagnostic};
use anyhow::{Context, Result};
use std::collections::{BTreeMap, BTreeSet};

pub const WORKER: &str = "worker-cpu-set";
pub const RECEIVE: &str = "receive-cpu-set";
pub const MANAGEMENT: &str = "management-cpu-set";
pub const VERDICT: &str = "verdict-cpu-set";
const ROOT: &str = "threading.cpu-affinity";
const PRIORITIES: [(&str, i32); 3] = [("low", 2), ("medium", 0), ("high", -2)];
type Config = BTreeMap<String, String>;

#[cfg(test)]
mod tests;

pub(crate) fn online() -> usize {
    #[cfg(target_os = "linux")]
    {
        use nix::unistd::{sysconf, SysconfVar};
        if let Ok(Some(n)) = sysconf(SysconfVar::_NPROCESSORS_ONLN) {
            if n > 0 { return (n as usize).min(nix::sched::CpuSet::count()) }
        }
    }
    std::thread::available_parallelism().map_or(1, usize::from)
}

fn key(name: &str, interface: Option<&str>) -> Option<String> {
    let path = match interface {
        None => format!("{ROOT}.{name}"),
        Some(iface) => format!("{ROOT}.{name}.interface-specific-cpu-set.{iface}"),
    };
    (path.len() < 1024).then_some(path)
}

fn items<'a>(config: &'a Config, prefix: &str, suffix: &str) -> Vec<(usize, &'a str)> {
    let mut items = config.range(prefix.to_string()..).take_while(|(k, _)| k.starts_with(prefix))
        .filter_map(|(k, v)| {
            let index = k.strip_prefix(prefix)?.strip_suffix(suffix)?.parse().ok()?;
            Some((index, v.as_str()))
        }).collect::<Vec<_>>();
    items.sort_unstable_by_key(|&(i, _)| i);
    items
}

// Parse one range with the shared configuration diagnostics. Let the
// caller decide how to report a malformed item and keep log failures
// separate from range errors.
fn cpu_range(config: &Config, item: &str, count: usize, capacity: usize)
        -> Result<Result<std::ops::RangeInclusive<usize>, String>> {
    let invalid = |reason| format!("invalid cpu range ({reason}): \"{item}\"");
    let range = if let Some((a, b)) = item.split_once('-') {
        match decimal_u32(config, a)? {
            None => Err(invalid("start invalid")),
            Some(start) => match decimal_u32(config, b)? {
                None => Err(invalid("end invalid")),
                Some(end) if start > end => Err(invalid("bad order")),
                Some(end) if end as usize >= count =>
                    Err(format!("upper bound ({end}) of cpu set is too high, only {count} cpu(s)")),
                Some(end) => Ok(start as usize..=end as usize),
            }
        }
    } else {
        match decimal_u32(config, item)? {
            Some(cpu) if (cpu as usize) < capacity => Ok(cpu as usize..=cpu as usize),
            Some(cpu) => Err(format!("upper bound ({cpu}) of cpu set is too high, only {count} cpu(s)")),
            None => Err(invalid("not an integer")),
        }
    };
    Ok(range)
}

// XDP uses positions in a redirect table. Unlike an affinity mask,
// order and repeated CPU numbers are significant here. A malformed
// list leaves the active table count at zero.
#[cfg(target_os = "linux")]
pub(crate) fn xdp_cpus(config: &Config, prefix: &str, count: usize) -> Result<Vec<u32>> {
    let mut result = Vec::new();
    for (_, item) in items(config, &format!("{prefix}."), "") {
        if item == "all" {
            result.extend(0..count as u32);
            break
        }
        match cpu_range(config, item, count, nix::sched::CpuSet::count())? {
            Ok(range) => result.extend(range.map(|cpu| cpu as u32)),
            Err(reason) => {
                diagnostic(config, &format!("Error: affinity: xdp-cpu-redirect: {reason}"))?;
                diagnostic(config, "Warning: ebpf: Failed to parse XDP CPU redirect configuration")?;
                return Ok(Vec::new())
            }
        }
    }
    Ok(result)
}

fn cpus(config: &Config, prefix: &str, count: usize, set: &str, priority: Option<&str>) -> Result<Vec<usize>> {
    let mut result = BTreeSet::new();
    // The range parser checks the online count. Individual indices
    // are entries in the platform CPU mask, including offline CPUs.
    #[cfg(target_os = "linux")]
    let capacity = nix::sched::CpuSet::count();
    #[cfg(not(target_os = "linux"))]
    let capacity = count;
    let list = items(config, &format!("{prefix}."), "");
    if priority.is_none() && list.is_empty() && !config.contains_key(prefix) {
        diagnostic(config, &format!("Warning: affinity: Unable to find 'cpu' node for set {set}"))?;
    }
    for (_, item) in list {
        if item == "all" { return Ok((0..count).collect()) }
        let range = cpu_range(config, item, count, capacity)?;
        match range {
            Ok(range) => result.extend(range),
            Err(reason) => {
                // Retain the valid prefix. The other sets still load.
                diagnostic(config, &format!("Error: affinity: {set}: {reason}"))?;
                let label = priority.map_or_else(String::new, |p| format!("{p} priority "));
                diagnostic(config, &format!("Warning: affinity: Failed to parse {label}CPU set for {set}"))?;
                break
            }
        }
    }
    Ok(result.into_iter().collect())
}

#[derive(Debug)]
struct Group {
    cpus: Vec<usize>,
    priorities: [Vec<usize>; 3],
    default: i32,
    exclusive: bool,
    threads: Option<usize>,
    interfaces: BTreeMap<String, Group>,
    next: usize,
    empty_reported: bool,
}

impl Group {
    fn new(count: usize, exclusive: bool) -> Self {
        Self { cpus: (0..count).collect(), priorities: Default::default(), default: 0,
            exclusive, threads: None, interfaces: BTreeMap::new(), next: 0, empty_reported: false }
    }

    fn interface(&mut self, name: &str) -> &mut Self {
        self.interfaces.entry(name.to_owned()).or_insert_with(|| Self::new(0, true))
    }

    fn configure(&mut self, config: &Config, prefix: &str, count: usize,
                 group: &str, iface: Option<&str>, per_interface: bool) -> Result<bool> {
        let get = |field: &str| config.get(&format!("{prefix}.{field}")).map(String::as_str);
        let invalid = |field: &str, detail: String| -> Result<bool> {
            diagnostic(config, &format!("Error: affinity: {detail}"))?;
            let field = if iface.is_some() { "per-interface affinity" } else { field };
            diagnostic(config, &format!("Error: affinity: Failed to setup {field} for CPU affinity type: {group}"))?;
            Ok(false)
        };
        let set = iface.unwrap_or(group);
        self.cpus = cpus(config, &format!("{prefix}.cpu"), count, set, None)?;
        for (dest, (name, _)) in self.priorities.iter_mut().zip(PRIORITIES) {
            *dest = cpus(config, &format!("{prefix}.prio.{name}"), count, set, Some(name))?;
        }
        if let Some(priority) = get("prio.default") {
            let Some(&(_, value)) = PRIORITIES.iter().find(|(name, _)| *name == priority) else {
                return invalid("priority", format!("Unknown default CPU affinity priority: {priority}"))
            };
            self.default = value;
        }
        match get("mode") {
            Some("exclusive") => self.exclusive = true,
            Some("balanced") => self.exclusive = false,
            None => (),
            Some(mode) => return invalid("mode", format!("Unknown CPU affinity mode: {mode}")),
        }
        if let Some(threads) = get("threads") {
            self.threads = decimal_u32(config, threads)?.filter(|&n| n != 0).map(|n| n as usize);
            if self.threads.is_none() {
                return invalid("threads", format!("Invalid thread count: {threads}"))
            }
        }
        if per_interface {
            let path = format!("{prefix}.interface-specific-cpu-set.");
            for (i, name) in items(config, &path, ".interface") {
                if name.is_empty() { continue }
                if !self.interface(name).configure(config, &format!("{path}{i}"), count, group, Some(name), false)? {
                    break
                }
            }
        }
        Ok(true)
    }

    fn assign(&mut self) -> Binding {
        if !self.exclusive { return Binding { cpus: self.cpus.clone(), priority: self.default } }
        // CPUSelectDefault ends its search at CPU zero for an empty
        // mask. The next worker repeats the same search.
        let cpu = self.cpus.get(self.next).copied().unwrap_or(0);
        self.next = (self.next + 1) % self.cpus.len().max(1);
        let priority = self.priorities.iter().zip(PRIORITIES)
            .find_map(|(set, (_, value))| set.binary_search(&cpu).ok().map(|_| value))
            .unwrap_or(self.default);
        Binding { cpus: vec![cpu], priority }
    }
}

#[derive(Debug)]
pub struct Binding {
    cpus: Vec<usize>,
    priority: i32,
}

impl Binding {
    #[cfg(target_os = "linux")]
    pub fn apply(self) {
        use nix::sched::{sched_setaffinity, CpuSet};
        use nix::unistd::Pid;
        let mut mask = CpuSet::new();
        for &cpu in &self.cpus {
            if let Err(error) = mask.set(cpu) {
                eprintln!("Warning: unable to select CPU {cpu}: {error}");
                return
            }
        }
        if let Err(error) = sched_setaffinity(Pid::from_raw(0), &mask) {
            // This diagnostic comes directly from thread setup on stdout.
            println!("Warning: sched_setaffinity failed (-1): {}", error.desc());
        }
        if self.priority != 0 {
            if let Err(error) = suricata_packet::adjust_nice(self.priority) {
                eprintln!("Warning: unable to adjust thread priority by {}: {error}", self.priority);
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    pub fn apply(self) {
        eprintln!("Warning: CPU affinity {:?} and priority {} require Linux", self.cpus, self.priority);
    }
}

#[derive(Default)]
pub struct Settings {
    groups: BTreeMap<&'static str, Group>,
    log: Config,
    autopin: bool,
    ratio: Option<f32>,
    pub stack: Option<usize>,
    pub coordinator: Option<Binding>,
}

impl Settings {
    pub fn load(config: &Config) -> Result<Self> {
        let mut settings = Self::default();
        let enabled = |name: &str| config.get(name).is_some_and(|s|
            matches!(s.to_ascii_lowercase().as_str(), "yes" | "true" | "on" | "1"));
        if enabled("threading.set-cpu-affinity") {
            settings.configure(config, online())?;
            settings.log = crate::logging::settings(config);
            settings.autopin = enabled("threading.autopin");
        }
        // Validate the ratio at startup, including -T, even when the
        // worker count is supplied by the affinity group.
        if let Some(value) = config.get("threading.detect-thread-ratio") {
            let text = value.trim_ascii_start();
            let explicit = text.trim_start_matches(['-', '+']);
            settings.ratio = text.parse::<f32>().ok().filter(|r|
                !r.is_infinite() || explicit.eq_ignore_ascii_case("inf") || explicit.eq_ignore_ascii_case("infinity"));
            if settings.ratio.is_none() {
                diagnostic(config, "Warning: runmodes: Invalid conf entry found for \"threading.detect-thread-ratio\".  Using default value of \"1\".")?;
            }
        }
        if let Some(text) = config.get("threading.stack-size") {
            let size = crate::config::size::byte_size(text)
                .with_context(|| format!("Failed to initialize thread_stack_size output, invalid limit: {text}"))?;
            if size > 0 { settings.stack = Some(size); }
        }
        Ok(settings)
    }

    // Configuration testing parses the size. The platform checks the
    // stack minimum at thread creation, after the -T exit.
    pub fn validate_stack(&self) -> Result<()> {
        #[cfg(target_os = "linux")]
        if let Some(size) = self.stack {
            anyhow::ensure!(size >= nix::libc::PTHREAD_STACK_MIN, "invalid thread stack size {size}");
        }
        Ok(())
    }

    fn configure(&mut self, config: &Config, count: usize) -> Result<()> {
        let legacy = items(config, &format!("{ROOT}."), "");
        for name in [MANAGEMENT, RECEIVE, WORKER, VERDICT] {
            let mut group = Group::new(count, matches!(name, WORKER | RECEIVE));
            let path = key(name, None).unwrap();
            let alias = key("detect-cpu-set", None).unwrap();
            let exists = |path: &str| config.range(format!("{path}.")..).next()
                .is_some_and(|(k, _)| k.starts_with(&format!("{path}.")));
            if exists(&path) {
                group.configure(config, &path, count, name, None, matches!(name, WORKER | RECEIVE))?;
            } else if name == WORKER && exists(&alias) {
                group.configure(config, &alias, count, name, None, true)?;
            } else if let Some((i, old)) = legacy.iter().find(|(_, old)| *old == name ||
                        (name == WORKER && *old == "detect-cpu-set")) {
                group.configure(config, &format!("{ROOT}.{i}.{old}"), count, name, None, false)?;
            }
            self.groups.insert(name, group);
        }
        Ok(())
    }

    pub fn ratio(&self) -> f32 { self.ratio.unwrap_or(1.0) }

    pub fn workers(&self) -> Option<usize> {
        self.groups.get(WORKER)?.threads
    }

    pub fn assign(&mut self, name: &str, iface: Option<&str>) -> Option<Binding> {
        let group = self.groups.get_mut(name)?;
        let iface = iface.filter(|name| group.interfaces.contains_key(*name));
        let group = match iface {
            Some(iface) => group.interfaces.get_mut(iface)?,
            None => group,
        };
        // Report an empty set only when a thread actually uses it.
        if group.cpus.is_empty() && !std::mem::replace(&mut group.empty_reported, true) {
            if let Some(path) = key(name, iface) {
                let _ = diagnostic(&self.log, &format!("Warning: threads: No CPU affinity set for {path}"));
            }
        }
        if group.exclusive && std::mem::take(&mut self.autopin) {
            let _ = diagnostic(&self.log, "Warning: affinity: threading.autopin option is enabled but hwloc support is not compiled in. Make sure to pass --enable-hwloc to configure when building Suricata.");
        }
        Some(group.assign())
    }
}
