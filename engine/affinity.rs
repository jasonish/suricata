//! CPU sets are resolved before threads start. The coordinator allocates
//! exclusive CPUs in launch order, independently for each interface.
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

fn cpus(config: &Config, prefix: &str, count: usize) -> Vec<usize> {
    let mut result = BTreeSet::new();
    for (_, item) in items(config, &format!("{prefix}."), "") {
        if item == "all" { return (0..count).collect() }
        let (a, b) = item.split_once('-').unwrap_or((item, item));
        match (a.parse::<usize>(), b.parse::<usize>()) {
            (Ok(start), Ok(end)) if start <= end && end < count => result.extend(start..=end),
            _ => {
                eprintln!("Warning: invalid CPU selection {item} for {prefix}");
                break
            }
        }
    }
    result.into_iter().collect()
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
}

impl Group {
    fn new(count: usize, exclusive: bool) -> Self {
        Self { cpus: (0..count).collect(), priorities: Default::default(), default: 0,
            exclusive, threads: None, interfaces: BTreeMap::new(), next: 0 }
    }

    fn interface(&mut self, name: &str) -> &mut Self {
        self.interfaces.entry(name.to_owned()).or_insert_with(|| Self::new(0, true))
    }

    fn configure(&mut self, config: &Config, prefix: &str, count: usize, per_interface: bool) {
        let get = |field: &str| config.get(&format!("{prefix}.{field}")).map(String::as_str);
        self.cpus = cpus(config, &format!("{prefix}.cpu"), count);
        self.priorities = PRIORITIES.map(|(name, _)| cpus(config, &format!("{prefix}.prio.{name}"), count));
        if let Some(priority) = get("prio.default") {
            let Some(&(_, value)) = PRIORITIES.iter().find(|(name, _)| *name == priority) else {
                eprintln!("Warning: invalid default CPU priority for {prefix}");
                return
            };
            self.default = value;
        }
        match get("mode") {
            Some("exclusive") => self.exclusive = true,
            Some("balanced") => self.exclusive = false,
            None => (),
            _ => {
                eprintln!("Warning: invalid CPU mode for {prefix}");
                return
            }
        }
        if let Some(threads) = get("threads") {
            self.threads = threads.parse::<u32>().ok().filter(|&n| n != 0).map(|n| n as usize);
            if self.threads.is_none() {
                eprintln!("Warning: invalid CPU thread count for {prefix}");
                return
            }
        }
        if per_interface {
            let path = format!("{prefix}.interface-specific-cpu-set.");
            for (i, name) in items(config, &path, ".interface") {
                if name.is_empty() { continue }
                self.interface(name).configure(config, &format!("{path}{i}"), count, false);
            }
        }
    }

    fn assign(&mut self) -> Option<Binding> {
        if self.cpus.is_empty() { return None }
        if !self.exclusive { return Some(Binding { cpus: self.cpus.clone(), priority: self.default }) }
        let cpu = self.cpus[self.next];
        self.next = (self.next + 1) % self.cpus.len();
        let priority = self.priorities.iter().zip(PRIORITIES)
            .find_map(|(set, (_, value))| set.binary_search(&cpu).ok().map(|_| value))
            .unwrap_or(self.default);
        Some(Binding { cpus: vec![cpu], priority })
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
            eprintln!("Warning: unable to set CPU affinity {:?}: {error}", self.cpus);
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
    pub stack: Option<usize>,
    pub coordinator: Option<Binding>,
}

impl Settings {
    pub fn load(config: &Config) -> Result<Self> {
        let mut settings = Self::default();
        let enabled = |name: &str| config.get(name).is_some_and(|s|
            matches!(s.to_ascii_lowercase().as_str(), "yes" | "true" | "on" | "1"));
        if enabled("threading.set-cpu-affinity") {
            settings.configure(config, online());
            if enabled("threading.autopin") {
                eprintln!("Warning: threading.autopin requires hwloc support");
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

    fn configure(&mut self, config: &Config, count: usize) {
        let legacy = items(config, &format!("{ROOT}."), "");
        for name in [MANAGEMENT, RECEIVE, WORKER, VERDICT] {
            let mut group = Group::new(count, matches!(name, WORKER | RECEIVE));
            let path = key(name, None).unwrap();
            let alias = key("detect-cpu-set", None).unwrap();
            let exists = |path: &str| config.range(format!("{path}.")..).next()
                .is_some_and(|(k, _)| k.starts_with(&format!("{path}.")));
            if exists(&path) {
                group.configure(config, &path, count, matches!(name, WORKER | RECEIVE));
            } else if name == WORKER && exists(&alias) {
                group.configure(config, &alias, count, true);
            } else if let Some((i, old)) = legacy.iter().find(|(_, old)| *old == name ||
                        (name == WORKER && *old == "detect-cpu-set")) {
                group.configure(config, &format!("{ROOT}.{i}.{old}"), count, false);
            }
            self.groups.insert(name, group);
        }
    }

    pub fn workers(&self) -> Option<usize> {
        self.groups.get(WORKER)?.threads
    }

    pub fn assign(&mut self, name: &str, iface: Option<&str>) -> Option<Binding> {
        let group = self.groups.get_mut(name)?;
        if let Some(child) = iface.and_then(|iface| group.interfaces.get_mut(iface)) {
            return child.assign()
        }
        group.assign()
    }
}
