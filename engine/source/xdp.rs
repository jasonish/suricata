//! One AF_XDP receiver per configured hardware RX queue.
use super::{Interface, PacketDevice, Reader, Socket};
use anyhow::{ensure, Context, Result};
use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use suricata_packet::xdp::{self, Binding, Mode, Queue};

#[derive(Debug)]
pub(super) struct Settings {
    socket: xdp::Settings,
    busy: Option<BusyPoll>,
}

#[derive(Debug)]
struct BusyPoll {
    time: i32,
    budget: i32,
    gro: u32,
    defer: u32,
}

// The first socket configures the interface and the last releases it.
// Preserve a concurrent administrator change when closing the queues.
#[derive(Default)]
struct Tuning(Vec<(PathBuf, String, String)>);

impl Tuning {
    fn apply(&mut self, path: PathBuf, value: u32) -> std::io::Result<()> {
        let previous = std::fs::read_to_string(&path)?;
        let requested = value.to_string();
        if previous.trim() != requested {
            std::fs::write(&path, &requested)?;
            self.0.push((path, previous, requested));
        }
        Ok(())
    }
}

impl Drop for Tuning {
    fn drop(&mut self) {
        for (path, previous, requested) in self.0.iter().rev() {
            if std::fs::read_to_string(path).is_ok_and(|s| s.trim() == requested) {
                if let Err(e) = std::fs::write(path, previous) {
                    eprintln!("Warning: af-xdp: restoring {}: {e}", path.display());
                }
            }
        }
    }
}

pub(super) fn queue_count(root: &Path) -> usize {
    std::fs::read_dir(root.join("queues")).map_or(1, |entries| {
        entries.flatten().filter(|e| e.file_name().as_encoded_bytes().starts_with(b"rx-")).count().max(1)
    })
}

impl<'a> PacketDevice<'a> {
    pub(crate) fn select_xdp(names: &'a [String], config: &'a BTreeMap<String, String>,
                             single: bool) -> Result<Vec<Self>> {
        ensure!(xdp::AVAILABLE, "AF_XDP not enabled. Install libxdp development files before building.");
        let mut devices = Vec::new();
        for name in Self::capture_names(names, config, "af-xdp.")? {
            ensure!(name.len() < 16 && !matches!(name, "." | "..") && !name.contains('/'),
                "invalid AF_XDP interface name");
            ensure!(!devices.iter().any(|d: &Self| d.name == name), "duplicate AF_XDP device {name}");
            let queues = queue_count(&Path::new("/sys/class/net").join(name));
            devices.push(Self::xdp_device(name, config, single, queues)?);
        }
        Ok(devices)
    }

    fn xdp_device(name: &'a str, config: &'a BTreeMap<String, String>,
                  single: bool, queues: usize) -> Result<Self> {
        let mut selected = None;
        let mut default = None;
        for (key, value) in config {
            let Some(index) = key.strip_prefix("af-xdp.").and_then(|k| k.strip_suffix(".interface")) else { continue };
            if value == "default" { default = Some(index); }
            else if value == name {
                ensure!(selected.replace(index).is_none(), "duplicate AF_XDP configuration for {name}");
            }
        }
        let get = |key| crate::config::child_value(config, "af-xdp.", selected, default, key);
        let boolean = |key, fallback| get(key).and_then(crate::config::boolean).unwrap_or(fallback);
        let number = |key, fallback| get(key).and_then(crate::config::integer)
            .and_then(|n| u32::try_from(n).ok()).unwrap_or(fallback);
        let threads = if single || (selected.is_none() && default.is_none()) { 1 }
            else if let Some(n) = get("threads").filter(|&n| n != "auto") {
                let n: u16 = n.parse().context("invalid AF_XDP thread count")?;
                ensure!(n > 0, "expected a positive AF_XDP thread count");
                usize::from(n).min(queues)
            } else { std::thread::available_parallelism().map_or(1, usize::from).min(queues) };
        let mode = match get("force-xdp-mode").unwrap_or("none").to_ascii_lowercase().as_str() {
            "drv" => Mode::Driver,
            "skb" => Mode::Skb,
            "none" => Mode::Auto,
            _ => {
                eprintln!("Warning: af-xdp: Incorrect af-xdp xdp-mode setting, default (none) shall be applied");
                Mode::Auto
            }
        };
        let binding = match get("force-bind-mode").unwrap_or("none").to_ascii_lowercase().as_str() {
            "zero" | "zero-copy" => Binding::ZeroCopy,
            "copy" => Binding::Copy,
            "none" => Binding::Auto,
            _ => {
                eprintln!("Warning: af-xdp: Incorrect af-xdp copy-mode setting, default (none) shall be applied");
                Binding::Auto
            }
        };
        let promisc = !boolean("disable-promisc", false);
        let socket = xdp::Settings { mode, binding, promisc, unaligned: boolean("mem-unaligned", false) };
        let busy = boolean("enable-busy-poll", true).then(|| BusyPoll {
            time: number("busy-poll-time", 20) as i32,
            budget: number("busy-poll-budget", 64) as i32,
            gro: number("gro-flush-timeout", 2_000_000),
            defer: number("napi-defer-hard-irq", 2),
        });
        let filter = config.get("bpf-filter").map(String::as_str).filter(|s| !s.is_empty()).or(get("bpf-filter"));
        Ok(Self { name, buffer: None, filter, checksum: get("checksum-checks"),
            promisc, packet: true, threads, snaplen: 4096, cluster_id: None,
            distribution: suricata_packet::Distribution::Queue, ebpf: [None, None], xdp_filter: None,
            forward: None, immediate: false, ring: None, xdp: Some(Settings { socket, busy }) })
    }
}

impl Settings {
    pub(super) fn open(&self, device: &PacketDevice<'_>, readers: &mut VecDeque<Reader>,
                       count: usize, tracking: u16) -> Result<()> {
        let interface = Arc::new(Interface { name: Arc::from(device.name), link: 1, tracking,
            packet: true, forward: None, ignore_checksums: device.checksum.and_then(crate::config::boolean) == Some(false) });
        let mut tuning = Arc::new(Tuning::default());
        for n in 0..count {
            let filter = device.filter.map(|expr| {
                pcap::Capture::dead(pcap::Linktype::ETHERNET)?.compile(expr, true)
            }).transpose().context("compiling AF_XDP capture filter")?;
            let queue = Queue::open(device.name, n as u32, self.socket)
                .with_context(|| format!("opening AF_XDP queue {n} on {}", device.name))?;
            if let Some(busy) = &self.busy {
                if let Some(first) = Arc::get_mut(&mut tuning) {
                    let base = Path::new("/sys/class/net").join(device.name);
                    if let Err(e) = first.apply(base.join("gro_flush_timeout"), busy.gro)
                            .and_then(|_| first.apply(base.join("napi_defer_hard_irqs"), busy.defer)) {
                        eprintln!("Warning: af-xdp: could not tune busy polling for {}: {e}", device.name);
                    }
                }
                if let Err(e) = queue.busy_poll(busy.time, busy.budget) {
                    eprintln!("Warning: af-xdp: busy polling unavailable on {} queue {n}: {e}", device.name);
                }
            }
            let capture = Socket::Xdp(Receiver { queue, filter, _tuning: tuning.clone(), empty: 0 });
            readers.push_back(Reader { capture, index: readers.len(), number: n + 1, packets: 0,
                _xdp_filter: None, poll: Default::default(), buffered: false, final_batch: None, interface: interface.clone() });
        }
        Ok(())
    }
}

pub(super) struct Receiver {
    pub queue: Queue,
    filter: Option<pcap::BpfProgram>,
    _tuning: Arc<Tuning>,
    empty: u64,
}

impl Receiver {
    pub fn next(&mut self) -> std::io::Result<Option<&[u8]>> {
        let Some(data) = self.queue.receive()? else {
            self.empty += 1;
            return Ok(None)
        };
        Ok(self.filter.as_ref().is_none_or(|filter| filter.filter(data)).then_some(data))
    }

    pub fn sample(&self, counters: &mut crate::stats::Capture) {
        counters.xdp_empty = Some(self.empty);
        match self.queue.drops() {
            Ok(drops) => counters.dropped = drops,
            Err(_) => counters.errors += 1,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn last_queue_restores_only_unchanged_tuning() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("sc-xdp-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_nanos()));
        std::fs::create_dir(&dir)?;
        let gro = dir.join("gro_flush_timeout");
        let defer = dir.join("napi_defer_hard_irqs");
        std::fs::write(&gro, "120")?;
        std::fs::write(&defer, "1")?;
        let mut tuning = Tuning::default();
        tuning.apply(gro.clone(), 250)?;
        tuning.apply(defer.clone(), 2)?;
        let first = Arc::new(tuning);
        let last = first.clone();
        drop(first);
        assert_eq!(std::fs::read_to_string(&gro)?, "250");
        std::fs::write(&defer, "3")?;
        drop(last);
        assert_eq!(std::fs::read_to_string(&gro)?, "120");
        assert_eq!(std::fs::read_to_string(&defer)?, "3");
        std::fs::remove_file(gro)?;
        std::fs::remove_file(defer)?;
        std::fs::remove_dir(dir)?;
        Ok(())
    }

    #[test]
    fn configured_queues_and_device_options() {
        let config = BTreeMap::from([
            ("af-xdp.0.interface".into(), "default".into()),
            ("af-xdp.0.threads".into(), "8".into()),
            ("af-xdp.0.force-xdp-mode".into(), "skb".into()),
            ("af-xdp.0.force-bind-mode".into(), "copy".into()),
            ("af-xdp.1.interface".into(), "eth2".into()),
            ("af-xdp.1.force-xdp-mode".into(), "drv".into()),
            ("af-xdp.1.disable-promisc".into(), "yes".into()),
            ("af-xdp.1.mem-unaligned".into(), "yes".into()),
            ("af-xdp.1.enable-busy-poll".into(), "no".into()),
        ]);
        let first = PacketDevice::xdp_device("eth1", &config, false, 3).unwrap();
        assert_eq!(first.threads, 3);
        let x = first.xdp.unwrap();
        assert!(x.socket.promisc);
        assert_eq!(x.socket.mode, Mode::Skb);
        assert_eq!(x.busy.unwrap().time, 20);
        let second = PacketDevice::xdp_device("eth2", &config, true, 8).unwrap();
        assert_eq!(second.threads, 1);
        let x = second.xdp.unwrap();
        assert!(x.socket.unaligned && !x.socket.promisc && x.busy.is_none());
        assert_eq!(x.socket.binding, Binding::Copy);
        assert_eq!(x.socket.mode, Mode::Driver);
    }
}
