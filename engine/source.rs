//! Pull-based sources shared by offline replay and live capture.
use anyhow::{ensure, Context, Result};
use chrono::{DateTime, Utc};
use pcap::{Active, Capture, Offline};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek};
use std::path::Path;
use std::sync::Arc;

#[cfg(target_os = "linux")]
mod xdp;
#[cfg(target_os = "linux")]
mod ring;
#[cfg(target_os = "linux")]
pub(crate) mod offload;
#[cfg(target_os = "linux")]
pub(crate) mod forward;

enum Socket {
    Pcap(Capture<Active>),
    #[cfg(target_os = "linux")]
    Ring(Box<ring::Reader>),
    #[cfg(target_os = "linux")]
    Xdp(xdp::Receiver),
    #[cfg(target_os = "linux")]
    Queue(crate::nfq::Queue),
}

/// Immutable per-device metadata. The handles of a fanout group share
/// this allocation, including while packets wait in a worker queue.
#[derive(Clone, Debug)]
pub struct Interface {
    pub name: Arc<str>,
    pub link: u32,
    pub tracking: u16,
    pub ignore_checksums: bool,
    pub packet: bool,
    #[cfg(target_os = "linux")]
    pub(crate) forward: Option<forward::Pair>,
}

pub struct Reader {
    capture: Socket,
    pub interface: Arc<Interface>,
    index: usize,
    number: usize,
    packets: u64,
    #[cfg(target_os = "linux")]
    _xdp_filter: Option<Arc<suricata_packet::filter::XdpLink>>,
    poll: crate::stats::Poll,
    buffered: bool,
    final_batch: Option<(std::time::Instant, u8)>,
}

// Thread names have room for ten device bytes after "W#01-". Keep
// the full interface name for EVE, control commands and the stats table.
fn shorten_string(value: &str, capacity: usize) -> String {
    if value.len() < capacity { return value.into() }
    if capacity < 4 { return String::new() }
    let mut left = capacity / 2 - 1;
    let mut right = value.len() - (capacity - left - 2);
    while !value.is_char_boundary(left) { left -= 1; }
    while !value.is_char_boundary(right) { right += 1; }
    format!("{}~{}", &value[..left], &value[right..])
}

fn worker_name(number: usize, name: &str) -> String {
    let device = if name.len() > 10 { name.strip_prefix("0000:").unwrap_or(name) } else { name };
    format!("W#{number:02}-{}", shorten_string(device, 11))
}

// The AF_PACKET maintenance timeout in source-af-packet.c.
const RING_POLL_MS: u16 = 100;
const PCAP_TIMEOUT_MS: u32 = 50;

impl Reader {
    fn ring(&self) -> bool {
        #[cfg(target_os = "linux")]
        { matches!(self.capture, Socket::Ring(_)) }
        #[cfg(not(target_os = "linux"))]
        { false }
    }

    pub(crate) fn worker_name(&self) -> String {
        worker_name(self.number, &self.interface.name)
    }

    #[cfg(target_os = "linux")]
    fn ready(&mut self, timeout: u16) -> Result<bool> {
        use nix::poll::{poll, PollFd, PollFlags};
        use std::os::fd::AsFd;

        // A capture ring can still contain packets from the last wakeup.
        // Drain them before polling again, including on an idle device.
        if self.buffered || (!self.interface.packet && !matches!(self.capture, Socket::Queue(_))) {
            return Ok(true)
        }
        let fd = match &mut self.capture {
            Socket::Pcap(handle) => AsFd::as_fd(handle),
            Socket::Ring(receiver) => return receiver.ready(timeout, &mut self.poll),
            Socket::Xdp(receiver) => receiver.queue.as_fd(),
            Socket::Queue(queue) => AsFd::as_fd(queue),
        };
        self.poll.calls += 1;
        let mut fds = [PollFd::new(fd, PollFlags::POLLIN)];
        match poll(&mut fds, timeout) {
            Ok(0) => {
                if let Socket::Queue(queue) = &self.capture { queue.flush()?; }
                self.poll.timeouts += 1;
                Ok(false)
            }
            Ok(_) => {
                let events = fds[0].revents().unwrap_or(PollFlags::POLLERR);
                if events.intersects(PollFlags::POLLHUP | PollFlags::POLLERR | PollFlags::POLLNVAL) {
                    self.poll.signal += 1;
                    anyhow::bail!("capture on {} interrupted: {events:?}", self.interface.name)
                }
                self.poll.data += 1;
                Ok(true)
            }
            Err(nix::errno::Errno::EINTR) => Ok(false),
            Err(error) => {
                self.poll.errors += 1;
                Err(error.into())
            }
        }
    }

    // A blocking capture loop can finish its last batch after a signal.
    // In nonblocking mode libpcap may still be waiting for the kernel to
    // retire a block. Inline readers must also return verdicts for closing
    // packets still queued on either peer. Limit the final batch by both
    // time and read count, even if the interface stays busy.
    fn drain(&mut self) -> Result<Input<'_>> {
        #[cfg(target_os = "linux")]
        if matches!(self.capture, Socket::Xdp(_)) { return Ok(Input::End) }
        let (start, remaining) = self.final_batch.get_or_insert_with(|| (std::time::Instant::now(), 64));
        let limit = std::time::Duration::from_millis(2 * u64::from(PCAP_TIMEOUT_MS));
        if *remaining == 0 || start.elapsed() >= limit { return Ok(Input::End) }
        *remaining -= 1;
        self.next(5)
    }

    fn next(&mut self, _timeout: u16) -> Result<Input<'_>> {
        #[cfg(target_os = "linux")]
        if !self.ready(_timeout)? { return Ok(Input::Idle) }
        let frame = match &mut self.capture {
            Socket::Pcap(handle) => packet(handle.next_packet(), self.interface.packet)?,
            #[cfg(target_os = "linux")]
            Socket::Ring(receiver) => match receiver.receive()? {
                Some(packet) => {
                    let time = DateTime::from_timestamp(i64::from(packet.secs), packet.micros * 1000)
                        .context("capture timestamp out of range")?;
                    Input::Frame(time, packet.data, crate::decoder_events::Ingress {
                        truncated: packet.truncated, checksum_pending: packet.checksum_pending, ..Default::default()
                    })
                }
                None => Input::Idle,
            },
            #[cfg(target_os = "linux")]
            Socket::Queue(queue) => return queue.next(self.index),
            #[cfg(target_os = "linux")]
            Socket::Xdp(receiver) => match receiver.next()? {
                Some(data) => Input::Frame(Utc::now(), data, Default::default()),
                None => Input::Idle,
            },
        };
        self.buffered = matches!(frame, Input::Frame(..));
        match frame {
            Input::Frame(time, data, ingress) => {
                self.packets += 1;
                Ok(Input::Live { time, data, reader: self.index, interface: Arc::clone(&self.interface),
                    ingress })
            }
            other => Ok(other),
        }
    }
}

#[derive(Default)]
struct SocketPrograms {
    #[cfg(target_os = "linux")]
    filter: Option<suricata_packet::filter::Loaded>,
    #[cfg(target_os = "linux")]
    balance: Option<suricata_packet::filter::Loaded>,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Eq, PartialEq)]
struct XdpFilter<'a> {
    path: &'a Path,
    mode: suricata_packet::filter::XdpMode,
    cpus: Vec<u32>,
}

pub struct PacketDevice<'a> {
    pub name: &'a str,
    pub buffer: Option<i32>,
    pub filter: Option<&'a str>,
    pub checksum: Option<&'a str>,
    pub promisc: bool,
    pub packet: bool,
    pub threads: usize,
    snaplen: i32,
    #[cfg(target_os = "linux")]
    cluster_id: Option<u16>,
    #[cfg(target_os = "linux")]
    distribution: suricata_packet::Distribution,
    #[cfg(target_os = "linux")]
    ebpf: [Option<&'a Path>; 2],
    #[cfg(target_os = "linux")]
    xdp_filter: Option<XdpFilter<'a>>,
    #[cfg(target_os = "linux")]
    xdp: Option<xdp::Settings>,
    #[cfg(target_os = "linux")]
    ring: Option<ring::Config<'a>>,
    #[cfg(target_os = "linux")]
    forward: Option<forward::Settings<'a>>,
    #[cfg(target_os = "linux")]
    immediate: bool,
}

impl<'a> PacketDevice<'a> {
    pub(crate) fn uses_interface_list(names: &[String], packet: bool) -> bool {
        // AF_PACKET and AF_XDP keep the first selection. Pcap resets
        // its selection at every occurrence, including a trailing --pcap.
        let selector = if packet { names.first() } else { names.last() };
        selector.is_some_and(String::is_empty)
    }

    pub(crate) fn names(names: &'a [String], config: &'a std::collections::BTreeMap<String, String>,
                        prefix: &str) -> Result<Vec<&'a str>> {
        if names.is_empty() { return Ok(Vec::new()) }
        let packet = prefix != "pcap.";
        // The first bare option only selects a backend. A later bare
        // pcap argument also registers an empty name, rejected on open.
        let mut requested: Vec<&str> = names.iter().enumerate()
            .filter(|(i, name)| !name.is_empty() || (!packet && *i > 0))
            .map(|(_, name)| name.as_str()).collect();
        if Self::uses_interface_list(names, packet) {
            let mut listed: Vec<_> = config.iter().filter_map(|(key, value)| {
                let i = key.strip_prefix(prefix)?.strip_suffix(".interface")?.parse::<usize>().ok()?;
                (value != "default" && !value.is_empty()).then_some((i, value.as_str()))
            }).collect();
            ensure!(!listed.is_empty(), "missing capture interface");
            listed.sort_unstable_by_key(|&(i, _)| i);
            requested.extend(listed.into_iter().map(|(_, value)| value));
        }
        ensure!(requested.len() <= 1024, "too many live capture devices");
        Ok(requested)
    }

    fn capture_names(names: &'a [String], config: &'a std::collections::BTreeMap<String, String>,
                     prefix: &str) -> Result<Vec<&'a str>> {
        let requested = Self::names(names, config, prefix)?;
        // Single-device overrides are looked up in the registered
        // device list during live startup, after configuration testing.
        if let [name] = requested.as_slice() {
            let selected = if prefix == "pcap." {
                config.get("pcap.single-pcap-dev")
            } else {
                config.get(&format!("{prefix}live-interface"))
            };
            if let Some(selected) = selected {
                ensure!(selected == *name, "unable to find Live device {selected}");
            }
        }
        ensure!(!requested.contains(&""), "missing capture interface");
        Ok(requested)
    }

    pub fn select(names: &'a [String], config: &'a std::collections::BTreeMap<String, String>,
                  packet: bool, buffer: Option<i32>) -> Result<Vec<Self>> {
        let requested = Self::capture_names(names, config, if packet { "af-packet." } else { "pcap." })?;
        let filter = config.get("bpf-filter").map(String::as_str).filter(|s| !s.is_empty());
        requested.into_iter().map(|name| {
            let mut dev = if packet { Self::load(name, config)? } else { Self::pcap(name, config, buffer)? };
            dev.filter = filter.or(dev.filter);
            Ok(dev)
        }).collect()
    }

    pub fn load(requested: &'a str, config: &'a std::collections::BTreeMap<String, String>) -> Result<Self> {
        Self::device(requested, config, true, None)
    }

    pub fn pcap(requested: &'a str, config: &'a std::collections::BTreeMap<String, String>,
                buffer: Option<i32>) -> Result<Self> {
        Self::device(requested, config, false, buffer.filter(|n| *n > 0))
    }

    fn device(requested: &'a str, config: &'a std::collections::BTreeMap<String, String>,
              packet: bool, buffer: Option<i32>) -> Result<Self> {
        let prefix = if packet { "af-packet." } else { "pcap." };
        let mut selected = None;
        let mut default = None;
        let mut name = requested;
        for (key, value) in config {
            let Some(index) = key.strip_prefix(prefix).and_then(|k| k.strip_suffix(".interface")) else { continue };
            if value == "default" {
                default = Some(index);
            } else if requested.is_empty() || requested == value {
                ensure!(selected.is_none(), "expected one capture interface");
                selected = Some(index);
                name = value;
            }
        }
        ensure!(!name.is_empty(), "missing capture interface");
        let get = |field| crate::config::child_value(config, prefix, selected, default, field);
        #[cfg(target_os = "linux")]
        let forward = if packet {
            forward::Settings::parse(name, get("copy-mode"), get("copy-iface"))?
        } else { None };
        let xdp_file = get("xdp-filter-file").map(Path::new);
        let ebpf = ["ebpf-filter-file", "ebpf-lb-file"].map(|field| get(field).map(Path::new));
        if xdp_file.is_some() || ebpf.iter().any(Option::is_some) {
            ensure!(cfg!(target_os = "linux") && packet, "eBPF programs require Linux AF_PACKET");
            for path in ebpf.into_iter().flatten().chain(xdp_file) {
                ensure!(path.is_file(), "missing AF_PACKET program {}", path.display());
            }
            for key in ["pinned-maps", "bypass"] {
                ensure!(get(key).and_then(crate::config::boolean) != Some(true),
                    "AF_PACKET {key} unsupported with eBPF programs");
            }
        }
        #[cfg(target_os = "linux")]
        let xdp_filter = if let Some(path) = xdp_file {
            use suricata_packet::filter::XdpMode;
            // runmode-af-packet first looks for a scalar value (with
            // fallback), then selects the whole child node independently.
            // A list alone leaves the CPU count at zero.
            let mut cpus = Vec::new();
            if get("xdp-cpu-redirect").is_some() {
                for i in [selected, default].into_iter().flatten() {
                    let key = format!("{prefix}{i}.xdp-cpu-redirect");
                    if config.contains_key(&key) || config.contains_key(&format!("{key}.0")) {
                        cpus = crate::affinity::xdp_cpus(config, &key, crate::affinity::online())?;
                        break
                    }
                }
            }
            let mode = match get("xdp-mode").unwrap_or("soft") {
                "soft" => XdpMode::Soft,
                "driver" => XdpMode::Driver,
                "hw" => XdpMode::Hardware,
                value => {
                    eprintln!("Warning: af-packet: Invalid xdp-mode value: '{value}'");
                    XdpMode::Auto
                }
            };
            Some(XdpFilter { path, mode, cpus })
        } else { None };
        let buffer = if buffer.is_some() {
            buffer
        } else if packet {
            let n = crate::config::child_integer(config, prefix, selected, default, "buffer-size")?;
            n.map(|n| {
                ensure!(n >= 0, "negative capture buffer size");
                i32::try_from(n).context("capture buffer size exceeds 2 GB")
            }).transpose()?
        } else if let Some(value) = get("buffer-size") {
            let parsed = crate::flow::byte_size(value).and_then(|bytes| {
                if bytes == 1 << 31 { return Ok(i32::MAX) }
                i32::try_from(bytes).context("capture buffer size exceeds 2 GB")
            });
            match parsed {
                Ok(0) => None,
                Ok(n) => Some(n),
                Err(e) => {
                    eprintln!("Error: pcap: Failed to parse pcap buffer size: {value}: {e}");
                    None
                }
            }
        } else { None };
        let boolean = |key, default| get(key).and_then(crate::config::boolean).unwrap_or(default);
        let promisc = if packet { !boolean("disable-promisc", false) } else { boolean("promisc", true) };
        let snaplen = get("snaplen").and_then(crate::config::integer).and_then(|v| i32::try_from(v).ok()).filter(|n| *n > 0).unwrap_or(262144);
        let configured = if packet {
            get("threads").and_then(|s| s.parse::<u16>().ok())
        } else {
            get("threads").and_then(crate::config::integer).and_then(|v| u16::try_from(v).ok())
        };
        let threads = match configured {
            Some(n) if n > 0 => usize::from(n),
            #[cfg(target_os = "linux")]
            _ if packet && get("cluster-type") == Some("cluster_qm") =>
                xdp::queue_count(&Path::new("/sys/class/net").join(name)),
            _ if packet && matches!(get("cluster-type"), None | Some("cluster_flow" | "cluster_rollover")) =>
                std::thread::available_parallelism().map_or(1, usize::from),
            _ => 1,
        };
        #[cfg(target_os = "linux")]
        let cluster_id = match get("cluster-id").filter(|_| packet) {
            Some(text) => match text.parse::<u16>() {
                Ok(id) => Some(id),
                Err(_) => {
                    crate::logging::write(config, &format!("Warning: af-packet: {name}: invalid cluster_id, resetting to 0"))?;
                    Some(0)
                }
            }
            None => None,
        };
        #[cfg(target_os = "linux")]
        let distribution = {
            use suricata_packet::Distribution;
            match get("cluster-type").unwrap_or("cluster_flow") {
                "cluster_flow" | "cluster_rollover" => {
                    if get("cluster-type") == Some("cluster_rollover") {
                        crate::logging::write(config, &format!(
                            "Warning: af-packet: {name}: cluster_rollover deprecated; using \"cluster_flow\" instead. See ticket #6128"))?;
                    }
                    let defrag = get("defrag").map_or(forward.is_none(), |s| crate::config::boolean(s) == Some(true));
                    Distribution::Flow { defrag: packet && defrag }
                }
                "cluster_round_robin" => Distribution::RoundRobin,
                "cluster_cpu" => Distribution::Cpu,
                "cluster_qm" => Distribution::Queue,
                "cluster_random" => Distribution::Random,
                "cluster_ebpf" => {
                    ensure!(ebpf[1].is_some(), "cluster_ebpf requires ebpf-lb-file");
                    Distribution::Program
                }
                other => {
                    crate::logging::write(config, &format!("Warning: af-packet: invalid cluster-type {other}"))?;
                    Distribution::Flow { defrag: true }
                }
            }
        };
        Ok(Self { name, buffer, filter: get("bpf-filter"), checksum: get("checksum-checks"),
            promisc, packet, threads, snaplen,
            #[cfg(target_os = "linux")]
            cluster_id,
            #[cfg(target_os = "linux")]
            distribution,
            #[cfg(target_os = "linux")]
            ebpf,
            #[cfg(target_os = "linux")]
            xdp_filter,
            #[cfg(target_os = "linux")]
            xdp: None,
            #[cfg(target_os = "linux")]
            ring: (packet && forward.is_none()).then_some(ring::Config { config, selected, default }),
            #[cfg(target_os = "linux")]
            forward,
            #[cfg(target_os = "linux")]
            immediate: packet && !boolean("tpacket-v3", forward.is_none()),
        })
    }

    #[cfg(target_os = "linux")]
    fn programs(&self, readers: usize) -> Result<SocketPrograms> {
        use suricata_packet::filter::{Program, Section};
        let load = |path: &Path, section| Program::open(path, section).and_then(Program::load)
            .with_context(|| format!("loading AF_PACKET program {} on {}", path.display(), self.name));
        let balance = readers > 1 && self.distribution == suricata_packet::Distribution::Program;
        Ok(SocketPrograms {
            filter: self.ebpf[0].map(|path| load(path, Section::Filter)).transpose()?,
            balance: self.ebpf[1].filter(|_| balance).map(|path| load(path, Section::LoadBalancer)).transpose()?,
        })
    }

    fn sockets(&self, count: usize, _mode: &str, programs: SocketPrograms) -> Result<(u32, Vec<Socket>)> {
        #[cfg(target_os = "linux")]
        if let Some(ring) = &self.ring {
            return Ok((1, ring.open(self, _mode, count, programs)?))
        }
        let first = self.open(&programs).with_context(|| format!("opening capture on {}", self.name))?;
        let peers = self.peers(&first, count, &programs)?;
        Ok((link_type(first.get_datalink().0)?, std::iter::once(first).chain(peers).map(Socket::Pcap).collect()))
    }

    fn open(&self, _programs: &SocketPrograms) -> Result<Capture<Active>> {
        let name = self.name;
        let mut builder = Capture::from_device(name)?.snaplen(self.snaplen).promisc(self.promisc).timeout(PCAP_TIMEOUT_MS as i32);
        if let Some(size) = self.buffer { builder = builder.buffer_size(size); }
        #[cfg(target_os = "linux")]
        if self.immediate { builder = builder.immediate_mode(true); }
        let mut capture = builder.open()?.setnonblock()?;
        #[cfg(target_os = "linux")]
        if self.packet {
            // Require libpcap's Linux packet socket on the selected device.
            use nix::sys::socket::{getsockname, SockaddrStorage};
            use std::os::fd::AsRawFd;
            // Linux returns only the used bytes of sockaddr_ll for Ethernet.
            let storage: SockaddrStorage = getsockname(capture.as_raw_fd())?;
            let address = storage.as_link_addr().context("capture did not open an AF_PACKET socket")?;
            ensure!(address.ifindex() == nix::net::if_::if_nametoindex(name)? as usize &&
                    capture.get_datalink() == pcap::Linktype::ETHERNET,
                    "AF_PACKET requires an Ethernet capture on {name}");
            // The peer socket also transmits. Never feed its forwarded
            // packets back through inspection or the reverse copy path.
            if self.forward.is_some() { capture.direction(pcap::Direction::In)?; }
            // A socket filter takes precedence over the classic pcap
            // expression. Share the same program and maps across readers.
            if let Some(filter) = &_programs.filter {
                use std::os::fd::AsFd;
                filter.attach(capture.as_fd()).with_context(|| format!("attaching filter on {name}"))?;
                return Ok(capture)
            }
        }
        if let Some(filter) = self.filter.filter(|s| !s.is_empty()) { capture.filter(filter, true)?; }
        Ok(capture)
    }

    /// Activate all readers before advertising readiness. AF_PACKET uses
    /// kernel fanout. Plain pcap relies on the configured device to divide
    /// traffic, so distinct handles can each receive a copy.
    fn peers(&self, first: &Capture<Active>, n: usize, programs: &SocketPrograms) -> Result<Vec<Capture<Active>>> {
        if n == 1 { return Ok(Vec::new()) }
        if !self.packet { return (1..n).map(|_| self.open(programs)).collect() }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = first;
            anyhow::bail!("multiple capture sockets require Linux packet fanout")
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsFd;
            let group = self.distribution.join(first.as_fd(), self.cluster_id)
                .with_context(|| format!("starting packet fanout on {}", self.name))?;
            if let Some(balance) = &programs.balance {
                balance.attach(first.as_fd()).with_context(|| format!("setting fanout for {}", self.name))?;
            }
            let mut sockets = Vec::with_capacity(n - 1);
            for _ in 1..n {
                let socket = self.open(programs)?;
                self.distribution.join(socket.as_fd(), Some(group))
                    .with_context(|| format!("joining packet fanout group {group} on {}", self.name))?;
                sockets.push(socket);
            }
            Ok(sockets)
        }
    }
}

pub struct OfflineFile {
    capture: Capture<Offline>,
    // Unlike BufRead, libpcap cannot peek past the filter or rewind
    // without reopening. Own only the first accepted frame until use.
    first: Option<DateTime<Utc>>,
    bytes: Vec<u8>,
}

impl OfflineFile {
    fn next(&mut self) -> Result<Input<'_>> {
        if let Some(time) = self.first.take() {
            return Ok(Input::Frame(time, &self.bytes, Default::default()))
        }
        if !self.bytes.is_empty() { self.bytes = Vec::new(); }
        packet(self.capture.next_packet(), false)
    }
}

pub enum Source<R> {
    // pcap_next_ex status if no initial record can be delivered.
    Empty(i32),
    Classic(crate::pcap::Capture<R>),
    Erf(crate::erf::Capture<R>),
    Offline(OfflineFile),
    Readers(std::collections::VecDeque<Reader>),
    Direct {
        reader: Reader,
        index: usize,
        count: usize,
        commands: std::sync::mpsc::Receiver<crate::workers::Job>,
    },
    Plugin(suricata_plugin::Capture),
    Host(Box<crate::host::Worker>),
    Files(Box<crate::input_files::Files>),
    Worker(u32, std::sync::mpsc::Receiver<crate::workers::Job>),
}

pub enum Input<'a> {
    Frame(DateTime<Utc>, &'a [u8], crate::decoder_events::Ingress),
    Live { time: DateTime<Utc>, data: &'a [u8], reader: usize, interface: Arc<Interface>, ingress: crate::decoder_events::Ingress },
    #[cfg(target_os = "linux")]
    Repeated,
    #[cfg(target_os = "linux")]
    Queued { time: DateTime<Utc>, data: &'a [u8], reader: usize, ticket: crate::nfq::Ticket },
    Job(crate::workers::Job),
    File { link: u32, path: &'a std::path::Path },
    Complete(&'a crate::input_files::Completed),
    Skip,
    Idle,
    End,
}

impl Source<BufReader<File>> {
    pub fn live(devices: &[PacketDevice<'_>], mode: &str, track: bool) -> Result<Self> {
        ensure!(!devices.is_empty(), "expected -r PCAP or a capture interface");
        let single = mode == "single";
        ensure!(!single || devices.len() == 1, "Can't use the 'single' runmode with multiple devices");
        #[cfg(target_os = "linux")]
        forward::validate(devices)?;
        let mut readers = std::collections::VecDeque::new();
        for (i, device) in devices.iter().enumerate() {
            let count = if single { 1 } else { device.threads };
            ensure!(readers.len() + count <= 1024, "too many live capture sockets");
            #[cfg(target_os = "linux")]
            if let Some(settings) = &device.xdp {
                settings.open(device, &mut readers, count, if track { (i + 1) as u16 } else { 0 })?;
                continue
            }
            #[cfg(target_os = "linux")]
            let programs = device.programs(count)?;
            #[cfg(not(target_os = "linux"))]
            let programs = SocketPrograms::default();
            let (link, sockets) = device.sockets(count, mode, programs)?;
            #[cfg(target_os = "linux")]
            let xdp_filter = device.xdp_filter.as_ref().map(|filter| {
                suricata_packet::filter::XdpLink::attach(device.name, filter.path, filter.mode, &filter.cpus)
                    .map(Arc::new).with_context(|| format!("attaching XDP filter {} on {}",
                        filter.path.display(), device.name))
            }).transpose()?;
            let interface = Arc::new(Interface {
                name: Arc::from(device.name), link,
                tracking: if track { (i + 1) as u16 } else { 0 }, packet: device.packet,
                ignore_checksums: matches!(device.checksum, Some("no" | "false" | "0" | "off")),
                #[cfg(target_os = "linux")]
                forward: None,
            });
            for (n, capture) in sockets.into_iter().enumerate() {
                readers.push_back(Reader { capture, index: readers.len(), number: n + 1, packets: 0,
                    #[cfg(target_os = "linux")]
                    _xdp_filter: xdp_filter.clone(),
                    poll: Default::default(), buffered: false, final_batch: None, interface: Arc::clone(&interface) });
            }
        }
        #[cfg(target_os = "linux")]
        forward::connect(devices, &mut readers)?;
        Ok(Self::Readers(readers))
    }

    pub fn erf(path: &Path, config: &std::collections::BTreeMap<String, String>)
            -> Result<(Self, Option<same_file::Handle>)> {
        let file = match File::open(path) {
            Ok(file) => file,
            Err(error) => {
                let detail = format!("Failed to open {}: {}", path.display(), crate::logging::os_message(&error));
                crate::logging::reader(config, &format!("Error: erf-file: {detail}"))?;
                return Err(crate::Reported(detail).into())
            }
        };
        let handle = same_file::Handle::from_file(file.try_clone()?)?;
        Ok((Self::Erf(crate::erf::Capture::new(BufReader::new(file))), Some(handle)))
    }

    pub fn file(path: &Path, filter: Option<&str>, capacity: usize, packet_size: usize) -> Result<(Self, same_file::Handle)> {
        let mut file = File::open(path).with_context(|| path.display().to_string())?;
        let handle = same_file::Handle::from_file(file.try_clone()?)?;
        // Peeking a FIFO would consume bytes before libpcap opens the stream.
        let regular = file.metadata()?.is_file();
        let mut magic = [0; 4];
        if regular && filter.is_none() {
            file.read_exact(&mut magic)?;
            file.rewind()?;
        }
        let source = if !regular || filter.is_some() || magic == [10, 13, 13, 10] {
            let mut capture = Capture::from_file(path)?;
            if let Some(filter) = filter { capture.filter(filter, true)?; }
            let mut file = OfflineFile { capture, first: None, bytes: Vec::new() };
            // Leave FIFOs to the normal reader loop. Opening a named
            // pipe can precede the first packet by an arbitrary time.
            if regular {
                match packet(file.capture.next_packet(), false) {
                    Ok(Input::Frame(time, bytes, _)) => {
                        file.first = Some(time);
                        file.bytes = bytes.to_vec();
                    }
                    Ok(Input::End) => return Ok((Self::Empty(-2), handle)),
                    Err(e) if crate::pcap::incomplete_record(&e) => return Ok((Self::Empty(-1), handle)),
                    Err(e) => return Err(e),
                    _ => anyhow::bail!("unexpected input in offline capture"),
                }
            }
            Self::Offline(file)
        } else {
            let mut reader = crate::pcap::Capture::open(BufReader::with_capacity(capacity, file))?;
            match reader.prime(packet_size) {
                Ok(true) => Self::Classic(reader),
                Ok(false) => Self::Empty(-2),
                Err(e) if crate::pcap::incomplete_record(&e) => Self::Empty(-1),
                Err(e) => return Err(e),
            }
        };
        Ok((source, handle))
    }

    #[cfg(target_os = "linux")]
    pub fn queues(ids: &[u16], config: &std::collections::BTreeMap<String, String>,
                  mode: &str, pending: u64) -> Result<Self> {
        let settings = crate::nfq::Settings::load(config, mode == "workers", pending)?;
        let mut readers = std::collections::VecDeque::new();
        for (index, &id) in ids.iter().enumerate() {
            let queue = crate::nfq::Queue::open(id, settings).with_context(|| format!("opening NFQUEUE {id}"))?;
            let interface = Arc::new(Interface { name: format!("NFQ#{id}").into(), link: 101,
                tracking: 0, ignore_checksums: false, packet: false, forward: None });
            readers.push_back(Reader { capture: Socket::Queue(queue), interface, index, number: index + 1,
                packets: 0, _xdp_filter: None, poll: Default::default(), buffered: false, final_batch: None });
        }
        Ok(Self::Readers(readers))
    }

    #[cfg(not(target_os = "linux"))]
    pub fn queues(_: &[u16], _: &std::collections::BTreeMap<String, String>, _: &str, _: u64) -> Result<Self> {
        anyhow::bail!("NFQUEUE requires Linux")
    }
}

pub(crate) fn link_type(kind: i32) -> Result<u32> {
    // DLT_RAW on Linux maps to LINKTYPE_RAW in a capture file.
    let link = if kind as u32 == crate::pcap::datalink(101) { 101 } else { kind as u32 };
    ensure!(matches!(link, 0 | 1 | 9 | 101 | 104 | 108 | 113 | 228 | 229 | 276),
        "unsupported link type {kind}");
    Ok(link)
}

fn packet(result: Result<pcap::Packet<'_>, pcap::Error>, af_packet: bool) -> Result<Input<'_>> {
    match result {
        Ok(packet) => {
            let ts = packet.header.ts;
            let micros = u32::try_from(ts.tv_usec)?;
            ensure!(micros < 1_000_000, "invalid capture timestamp");
            // timeval seconds can be 32 or 64 bits, depending on the platform.
            #[allow(clippy::unnecessary_cast)]
            let time = DateTime::from_timestamp(ts.tv_sec as i64, micros * 1000)
                .context("capture timestamp out of range")?;
            let truncated = af_packet && packet.header.caplen < packet.header.len;
            Ok(Input::Frame(time, packet.data, crate::decoder_events::Ingress { truncated, ..Default::default() }))
        }
        Err(pcap::Error::NoMorePackets) => Ok(Input::End),
        Err(pcap::Error::TimeoutExpired) => Ok(Input::Idle),
        Err(err) => Err(err.into()),
    }
}

impl<R: BufRead> Source<R> {
    pub fn live_source(&self) -> bool {
        matches!(self, Self::Readers(..) | Self::Direct { .. } | Self::Plugin(_) | Self::Host(_))
    }

    // A blocking receive needs no additional sleep after a timeout.
    pub(crate) fn waits_for_input(&self) -> bool {
        match self {
            Self::Direct { reader, .. } => reader.ring(),
            Self::Readers(sockets) => !sockets.is_empty() && sockets.iter().all(Reader::ring),
            _ => false,
        }
    }

    pub fn verdict(&mut self, blocked: bool, mark: crate::verdict::Mark, data: Option<Vec<u8>>,
                   alerts: u64) -> Result<()> {
        if let Self::Host(worker) = self { worker.complete(blocked, mark, data, alerts)?; }
        Ok(())
    }

    pub fn link(&self) -> Result<u32> {
        let kind = match self {
            Self::Host(worker) => return Ok(worker.interfaces[0].link),
            Self::Empty(_) => return Ok(0),
            Self::Files(_) => return Ok(0), // Supplied by each Input::File.
            Self::Worker(link, _) => return Ok(*link),
            Self::Erf(_) => return Ok(1),
            Self::Classic(reader) => return Ok(reader.link),
            Self::Offline(file) => file.capture.get_datalink().0,
            Self::Direct { reader, .. } => return Ok(reader.interface.link),
            Self::Readers(sockets) => return Ok(sockets.front().context("empty capture group")?.interface.link),
            Self::Plugin(source) => {
                ensure!(matches!(source.link, 0 | 1 | 9 | 101 | 104 | 108 | 113 | 228 | 229 | 276),
                    "unsupported plugin link type {}", source.link);
                return Ok(source.link)
            }
        };
        link_type(kind)
    }

    pub fn sample(&mut self, counters: &mut Vec<crate::stats::Capture>) {
        let mut read = |index: usize, reader: &mut Reader| {
            #[cfg(target_os = "linux")]
            if matches!(reader.capture, Socket::Queue(_)) { return }
            if counters.len() <= index { counters.resize_with(index + 1, Default::default); }
            let counter = &mut counters[index];
            counter.packet = reader.interface.packet;
            counter.name = Some(Arc::clone(&reader.interface.name));
            counter.packets = reader.packets;
            counter.number = reader.number;
            counter.poll.clone_from(&reader.poll);
            #[cfg(target_os = "linux")]
            if let Some(pair) = &reader.interface.forward { counter.send_errors = pair.local.errors(); }
            match &mut reader.capture {
                Socket::Pcap(handle) => match handle.stats() {
                    Ok(stat) => counter.update(stat),
                    Err(_) => counter.errors += 1,
                },
                #[cfg(target_os = "linux")]
                Socket::Ring(receiver) => receiver.sample(counter),
                #[cfg(target_os = "linux")]
                Socket::Xdp(receiver) => receiver.sample(counter),
                #[cfg(target_os = "linux")]
                Socket::Queue(_) => {},
            }
        };
        match self {
            Self::Host(worker) => worker.sample(counters),
            Self::Direct { reader, .. } => read(0, reader),
            Self::Readers(sockets) => {
                for reader in sockets { read(reader.index, reader); }
            }
            _ => {}
        }
    }

    pub(crate) fn receive(&mut self, running: bool) -> Result<Input<'_>> {
        if running { return self.next() }
        let Self::Readers(sockets) = self else { return Ok(Input::End) };
        if sockets.is_empty() { return Ok(Input::End) }
        sockets.rotate_left(1);
        let mut idle = false;
        for reader in sockets {
            match reader.drain()? {
                Input::End => continue,
                Input::Idle => idle = true,
                frame => return Ok(frame),
            }
        }
        Ok(if idle { Input::Idle } else { Input::End })
    }

    pub fn next(&mut self) -> Result<Input<'_>> {
        match self {
            Self::Host(worker) => Ok(worker.next()),
            Self::Files(files) => files.next(),
            Self::Worker(_, rx) => Ok(rx.recv().map_or(Input::End, Input::Job)),
            Self::Erf(reader) => reader.next(),
            Self::Classic(reader) => Ok(match reader.next()? {
                Some(crate::pcap::Record { time, bytes, timestamp_carry }) => Input::Frame(time, bytes,
                    crate::decoder_events::Ingress { timestamp_carry, ..Default::default() }),
                None => Input::End,
            }),
            Self::Offline(file) => file.next(),
            Self::Empty(_) => Ok(Input::End),
            Self::Readers(sockets) => {
                // All sockets are nonblocking. Rotate the first poll to
                // prevent a busy reader from starving the other queues.
                if sockets.is_empty() { anyhow::bail!("empty capture group") }
                if sockets.len() == 1 && sockets[0].ring() {
                    return sockets[0].next(RING_POLL_MS)
                }
                sockets.rotate_left(1);
                #[cfg(target_os = "linux")]
                let waited = ring::wait(sockets)?;
                for reader in sockets {
                    #[cfg(target_os = "linux")]
                    if waited && !reader.buffered { continue }
                    match reader.next(0)? {
                        Input::Idle => continue,
                        ready => return Ok(ready),
                    }
                }
                Ok(Input::Idle)
            }
            Self::Direct { reader, commands, .. } => {
                use std::sync::mpsc::TryRecvError;
                let command = commands.try_recv();
                #[cfg(target_os = "linux")]
                let command = if matches!(command, Err(TryRecvError::Empty)) && reader.ring() && !reader.buffered {
                    if !reader.ready(RING_POLL_MS)? { return Ok(Input::Idle) }
                    // Apply delayed activation and reload commands queued
                    // during poll before consuming the first available frame.
                    reader.buffered = true;
                    commands.try_recv()
                } else { command };
                match command {
                    Ok(job) => Ok(Input::Job(job)),
                    Err(TryRecvError::Disconnected) => reader.drain(),
                    Err(TryRecvError::Empty) => reader.next(5),
                }
            }
            Self::Plugin(source) => {
                use suricata_plugin::Packet;
                Ok(match source.receive()? {
                    Packet::Frame(micros, data) => Input::Frame(DateTime::from_timestamp_micros(micros)
                        .context("invalid capture plugin timestamp")?, data, Default::default()),
                    Packet::Idle => Input::Idle,
                    Packet::End => Input::End,
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn util_misc_shorten_string_test01() {
        let original = "abcdefghijklmnopqrstuvwxyz";
        for (capacity, expected) in [(9, "abc~wxyz"), (10, "abcd~wxyz"), (4, "a~z"),
                (3, ""), (2, ""), (1, ""), (0, "")] {
            assert_eq!(shorten_string(original, capacity), expected);
        }
    }

    #[test]
    fn thread_names_keep_both_ends_of_long_interfaces() {
        assert_eq!(worker_name(1, "lo"), "W#01-lo");
        assert_eq!(worker_name(17, "0000:01:00.0"), "W#17-01:00.0");
        assert_eq!(worker_name(1, "rx-interface31"), "W#01-rx-i~ace31");
        assert!(worker_name(1, "abcé123é4567").len() <= 15);
    }

    #[test]
    fn packet_interface_selection_and_defaults() {
        let mut config = BTreeMap::from([
            ("af-packet.0.interface".into(), "default".into()),
            ("af-packet.0.disable-promisc".into(), "yes".into()),
            ("af-packet.0.buffer-size".into(), "4096".into()),
        ]);
        assert!(PacketDevice::load("", &config).is_err());
        config.insert("af-packet.1.interface".into(), "lo".into());
        config.insert("af-packet.1.buffer-size".into(), "8192".into());
        let dev = PacketDevice::load("", &config).unwrap();
        assert_eq!(dev.name, "lo");
        assert_eq!(dev.buffer, Some(8192));
        assert!(!dev.promisc);
        config.insert("af-packet.2.interface".into(), "eth0".into());
        assert!(PacketDevice::load("", &config).is_err());
        assert_eq!(PacketDevice::load("eth0", &config).unwrap().buffer, Some(4096));
    }

    #[test]
    fn live_selection_keeps_configuration_order_and_per_device_filters() {
        let mut cfg = BTreeMap::from([
            ("pcap.0.interface".into(), "default".into()),
            ("pcap.0.bpf-filter".into(), "udp".into()),
            ("pcap.10.interface".into(), "second".into()),
            ("pcap.10.bpf-filter".into(), "icmp".into()),
            ("pcap.10.threads".into(), "2".into()),
            ("pcap.2.interface".into(), "first".into()),
            ("pcap.2.checksum-checks".into(), "no".into()),
        ]);
        let bare = [String::new()];
        let devices = PacketDevice::select(&bare, &cfg, false, None).unwrap();
        assert_eq!(devices.len(), 2);
        assert_eq!((devices[0].name, devices[0].filter, devices[0].checksum),
            ("first", Some("udp"), Some("no")));
        assert_eq!((devices[1].name, devices[1].filter, devices[1].threads),
            ("second", Some("icmp"), 2));
        assert!(Source::live(&devices, "single", true).is_err());

        cfg.insert("bpf-filter".into(), "tcp".into());
        let names = ["second".to_owned(), "first".to_owned()];
        let devices = PacketDevice::select(&names, &cfg, false, Some(4096)).unwrap();
        assert_eq!([devices[0].name, devices[1].name], ["second", "first"]);
        assert!(devices.iter().all(|d| d.filter == Some("tcp") && d.buffer == Some(4096)));
    }

    #[test]
    fn live_device_list_selection_and_startup_overrides() {
        let mut cfg = BTreeMap::new();
        let bare = [String::new()];
        let early = [String::new(), "a".to_owned()];
        let late = ["a".to_owned(), String::new()];
        assert_eq!(PacketDevice::names(&early, &cfg, "pcap.").unwrap(), ["a"]);
        assert!(PacketDevice::names(&late, &cfg, "pcap.").is_err());
        assert!(PacketDevice::names(&early, &cfg, "af-packet.").is_err());
        assert_eq!(PacketDevice::names(&late, &cfg, "af-packet.").unwrap(), ["a"]);
        for (prefix, key) in [("pcap.", "pcap.single-pcap-dev"), ("af-packet.", "af-packet.live-interface"),
                              ("af-xdp.", "af-xdp.live-interface")] {
            cfg.insert(format!("{prefix}0.interface"), "b".into());
            cfg.insert(key.into(), "missing".into());
            assert_eq!(PacketDevice::names(&bare, &cfg, prefix).unwrap(), ["b"]);
            assert!(PacketDevice::capture_names(&bare, &cfg, prefix).is_err());
            if prefix == "pcap." {
                assert!(PacketDevice::capture_names(&late, &cfg, prefix).is_err());
            } else {
                assert_eq!(PacketDevice::capture_names(&early, &cfg, prefix).unwrap(), ["a", "b"]);
            }
            cfg.insert(key.into(), "b".into());
            assert_eq!(PacketDevice::capture_names(&bare, &cfg, prefix).unwrap(), ["b"]);
            cfg.insert(format!("{prefix}1.interface"), "c".into());
            assert_eq!(PacketDevice::capture_names(&bare, &cfg, prefix).unwrap(), ["b", "c"]);
            assert!(PacketDevice::capture_names(&[], &cfg, prefix).unwrap().is_empty());
        }
    }

    #[test]
    fn repeated_capture_arguments_preserve_trailing_filter() {
        use clap::Parser;
        let cli = crate::Cli::try_parse_from(["suricata", "--pcap=a", "--pcap=b", "udp"]).unwrap();
        assert_eq!(cli.pcap, ["a", "b"]);
        assert_eq!(cli.filter, ["udp"]);
        let cli = crate::Cli::try_parse_from(["suricata", "-i", "a", "-i", "b", "udp"]).unwrap();
        assert_eq!(cli.interface, ["a", "b"]);
        assert_eq!(cli.filter, ["udp"]);
        assert!(crate::Cli::try_parse_from(["suricata", "-i", "a", "--pcap=b"]).is_err());
        #[cfg(target_os = "linux")]
        {
            let cli = crate::Cli::try_parse_from(["suricata", "--af-packet=a", "--af-packet=b"]).unwrap();
            assert_eq!(cli.af_packet, ["a", "b"]);
        }
    }

    #[test]
    fn pcap_buffer_override_precedes_per_device_size() {
        let mut config = BTreeMap::from([("pcap.0.interface".into(), "lo".into())]);
        for (limit, expected) in [("2gb", Some(i32::MAX)), ("1 KiB", Some(1024)),
                                 ("0", None), ("-1", None), ("3gb", None)] {
            config.insert("pcap.0.buffer-size".into(), limit.into());
            let buffer = |n| PacketDevice::pcap("lo", &config, n).unwrap().buffer;
            assert_eq!(buffer(None), expected);
            assert_eq!(buffer(Some(0)), expected);
            assert_eq!(buffer(Some(16384)), Some(16384));
        }
    }

    #[test]
    fn live_device_options_apply_over_defaults() {
        let config = BTreeMap::from([
            ("pcap.0.interface".into(), "default".into()),
            ("pcap.0.promisc".into(), "no".into()),
            ("pcap.0.buffer-size".into(), "512 KiB".into()),
            ("pcap.1.interface".into(), "lo".into()),
            ("pcap.1.threads".into(), "3".into()),
            ("pcap.1.snaplen".into(), "2048".into()),
            ("pcap.1.checksum-checks".into(), "no".into()),
            ("af-packet.0.interface".into(), "lo".into()),
            ("af-packet.0.cluster-id".into(), "65535".into()),
            ("af-packet.0.defrag".into(), "no".into()),
            ("af-packet.0.threads".into(), "2".into()),
        ]);
        let dev = PacketDevice::pcap("", &config, None).unwrap();
        assert_eq!(dev.name, "lo");
        assert_eq!(dev.threads, 3);
        assert_eq!(dev.snaplen, 2048);
        assert!(!dev.promisc);
        assert_eq!(dev.checksum, Some("no"));
        assert_eq!(dev.buffer, Some(512 * 1024));
        assert_eq!(PacketDevice::pcap("lo", &config, Some(4096)).unwrap().buffer, Some(4096));
        let dev = PacketDevice::load("", &config).unwrap();
        assert_eq!(dev.threads, 2);
        #[cfg(target_os = "linux")]
        {
            assert_eq!(dev.cluster_id, Some(65535));
            assert_eq!(dev.distribution, suricata_packet::Distribution::Flow { defrag: false });
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn xdp_program_configuration_is_independent_of_socket_filters() {
        use suricata_packet::filter::XdpMode;
        let path = std::env::current_exe().unwrap();
        let mut config = BTreeMap::from([
            ("af-packet.0.interface".to_owned(), "default".to_owned()),
            ("af-packet.0.xdp-filter-file".into(), path.display().to_string()),
            ("af-packet.1.interface".into(), "lo".into()),
        ]);
        for (mode, expected) in [(None, XdpMode::Soft), (Some("driver"), XdpMode::Driver),
                (Some("hw"), XdpMode::Hardware), (Some("other"), XdpMode::Auto),
                (Some("soft"), XdpMode::Soft)] {
            if let Some(mode) = mode {
                config.insert("af-packet.1.xdp-mode".into(), mode.into());
            }
            let dev = PacketDevice::load("lo", &config).unwrap();
            assert_eq!(dev.xdp_filter, Some(XdpFilter { path: &path, mode: expected, cpus: Vec::new() }));
            assert_eq!(dev.ebpf, [None, None]);
        }
        config.insert("af-packet.1.xdp-cpu-redirect.0".into(), "1".into());
        config.insert("af-packet.1.xdp-cpu-redirect.1".into(), "0".into());
        assert!(PacketDevice::load("lo", &config).unwrap().xdp_filter.unwrap().cpus.is_empty());
        config.insert("af-packet.0.xdp-cpu-redirect".into(), "all".into());
        assert_eq!(PacketDevice::load("lo", &config).unwrap().xdp_filter.unwrap().cpus, [1, 0]);
        config.remove("af-packet.1.xdp-cpu-redirect.1");
        assert_eq!(PacketDevice::load("lo", &config).unwrap().xdp_filter.unwrap().cpus, [1]);
        for field in ["bypass", "pinned-maps", "xdp-filter-file"] {
            let key = format!("af-packet.1.{field}");
            config.insert(key.clone(), "yes".into());
            assert!(PacketDevice::load("lo", &config).is_err());
            config.remove(&key);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn socket_programs_require_matching_configuration() {
        // Configuration parsing does not load bytecode. A regular file
        // is sufficient to check selection and missing options here.
        let path = std::env::current_exe().unwrap();
        let mut config = BTreeMap::from([
            ("af-packet.0.interface".to_owned(), "default".to_owned()),
            ("af-packet.0.cluster-type".into(), "cluster_ebpf".into()),
        ]);
        assert!(PacketDevice::load("lo", &config).is_err());
        config.insert("af-packet.0.ebpf-lb-file".into(), path.display().to_string());
        config.insert("af-packet.0.ebpf-filter-file".into(), path.display().to_string());
        let dev = PacketDevice::load("lo", &config).unwrap();
        assert_eq!(dev.distribution, suricata_packet::Distribution::Program);
        assert_eq!(dev.ebpf, [Some(path.as_path()); 2]);
        for field in ["bypass", "pinned-maps"] {
            let key = format!("af-packet.0.{field}");
            config.insert(key.clone(), "yes".into());
            assert!(PacketDevice::load("lo", &config).is_err());
            config.remove(&key);
        }
    }

    #[test]
    fn packet_capture_rejects_unsupported_modes() {
        for (field, value) in [("ebpf-filter-file", "filter"), ("buffer-size", "-1")] {
            let config = BTreeMap::from([
                ("af-packet.0.interface".into(), "default".into()),
                (format!("af-packet.0.{field}"), value.into()),
            ]);
            assert!(PacketDevice::load("lo", &config).is_err());
        }
    }
}
