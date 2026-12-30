//! Translate AF_PACKET interface options into Linux receive ring requests.
use super::{PacketDevice, Socket, SocketPrograms};
use crate::config::{boolean, child_value, integer};
use anyhow::{Context, Result};
use std::collections::BTreeMap;
use std::os::fd::AsFd;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use nix::poll::{poll, PollFd, PollFlags};
use crate::stats::Poll;
use suricata_packet::ring::{page_size, Receiver, Settings, Version};
use suricata_packet::Distribution;

pub(super) struct Config<'a> {
    pub config: &'a BTreeMap<String, String>,
    pub selected: Option<&'a str>,
    pub default: Option<&'a str>,
}

impl Config<'_> {
    fn settings(&self, device: &PacketDevice<'_>, mode: &str, count: usize) -> Result<Settings> {
        let name = device.name;
        let get = |key| child_value(self.config, "af-packet.", self.selected, self.default, key);
        let flag = |key| get(key).and_then(boolean).unwrap_or(false);
        let numeric = |key| -> Result<Option<u32>> {
            let n = crate::config::child_integer(self.config, "af-packet.", self.selected, self.default, key)?;
            Ok(n.and_then(|n| u32::try_from(n).ok()))
        };
        let warn = |msg: &str| crate::logging::write(self.config, &format!("Warning: af-packet: {name}: {msg}"));
        let version = match get("tpacket-v3").map(|s| boolean(s) == Some(true)) {
            Some(true) if mode != "workers" => {
                warn("tpacket v3 is only implemented for 'workers' runmode. Switching to tpacket v2.")?;
                Version::V2
            }
            Some(false) => Version::V2,
            None if device.forward.is_some() || (self.selected.is_none() && self.default.is_none()) => Version::V2,
            _ => Version::V3,
        };
        if device.forward.is_some() && version == Version::V3 {
            warn("using tpacket-v3 in IPS or TAP mode will result in high latency")?;
        }
        let page = page_size()?;
        let block = |key| -> Result<Option<u32>> {
            let value = numeric(key)?;
            if let Some(n) = value.filter(|&n| !n.is_multiple_of(page)) {
                warn(&format!("{key} {n} must be a multiple of pagesize ({page})."))?;
                return Ok(None)
            }
            Ok(value)
        };
        let v3 = block("block-size")?;
        let v2 = block("v2-block-size")?.filter(|n| *n != 0);
        let block_size = if version == Version::V3 { v3 } else { v2 };
        let pending = self.config.get("max-pending-packets").and_then(|s| integer(s))
            .and_then(|n| u64::try_from(n).ok()).unwrap_or(1024);
        let readers = count as u64;
        let frames = match numeric("ring-size")? {
            None | Some(0) => pending.checked_mul(2).context("ring size overflow")? / readers,
            Some(n) if u64::from(n) * readers < pending => {
                let frames = pending / readers + 1;
                warn(&format!("inefficient setup: ring-size < max_pending_packets. Resetting to decent value {frames}."))?;
                frames
            }
            Some(n) => u64::from(n),
        };
        let explicit = if self.config.contains_key("default-packet-size") {
            u32::try_from(crate::config::packet_size(self.config)?)?
        } else { 0 };
        let snaplen = if explicit != 0 {
            explicit
        } else if version == Version::V2 && device.distribution == (Distribution::Flow { defrag: true }) {
            9216
        } else {
            // GetIfaceMaxHWHeaderLength reserves space for two VLAN tags.
            let header = match name {
                "eth" | "br" | "bond" | "wlan" | "tun" | "tap" | "lo" => 22,
                "ppp" => 16,
                _ => 24,
            };
            suricata_packet::interface_mtu(name).ok().filter(|&n| n > 0)
                .map_or(1514, |n| n as u32 + header)
        };
        Ok(Settings { version, frames: u32::try_from(frames).context("ring size overflow")?,
            snaplen, block_size, timeout: numeric("block-timeout")?.unwrap_or(10),
            locked: flag("mmap-locked"), emergency: flag("use-emergency-flush"),
            hardware_timestamp: flag("enable-hwtimestamp"), promisc: device.promisc,
            inbound_only: device.forward.is_some(), buffer: device.buffer })
    }

    pub(super) fn open(&self, device: &PacketDevice<'_>, mode: &str, count: usize,
                       programs: SocketPrograms) -> Result<Vec<Socket>> {
        let settings = self.settings(device, mode, count)?;
        let name = device.name;
        let filter = device.filter.filter(|s| !s.is_empty() && programs.filter.is_none());
        if let Some(peer) = device.forward {
            let mode = if peer.inline { "IPS" } else { "TAP" };
            crate::logging::write(self.config, &format!("Info: af-packet: {name}: AF_PACKET {mode} mode activated {name}->{}", peer.peer))?;
        }
        if let Some(size) = settings.buffer.filter(|n| *n > 0) {
            crate::logging::write(self.config, &format!("Perf: af-packet: {name}: setting socket buffer to {size}"))?;
        }
        let group = Arc::new(Group {
            name: name.to_string(), settings, filter: filter.map(String::from), programs,
            distribution: device.distribution, cluster: device.cluster_id,
            fanout: (count > 1).then(|| Mutex::new(Fanout { group: None, joined: vec![false; count] })),
            log: crate::logging::settings(self.config),
        });
        let mut sockets = Vec::with_capacity(count);
        for slot in 0..count {
            if settings.inbound_only && filter.is_some() {
                crate::logging::write(self.config, "Warning: af-packet: Enabling a BPF filter in IPS mode result in dropping all non matching packets.")?;
            }
            let active = match group.connect(slot) {
                Ok(active) => Some(active),
                Err(e) if e.downcast_ref::<std::io::Error>().is_some_and(|error|
                        error.kind() == std::io::ErrorKind::NetworkDown) => {
                    group.log("Warning", "failed to init socket for interface, retrying soon")?;
                    None
                }
                Err(error) => return Err(error),
            };
            let reader = Reader { group: Arc::clone(&group), slot, active, port: None, retry: Instant::now() + RETRY,
                attempts: 0, received: 0, dropped: 0, errors: 0 };
            sockets.push(Socket::Ring(Box::new(reader)));
        }
        Ok(sockets)
    }
}

const RETRY: Duration = Duration::from_millis(500);

struct Fanout {
    group: Option<u16>,
    joined: Vec<bool>,
}

impl Fanout {
    // Linux hashes a flow to a member's position in the fanout group.
    // A different join order after a link outage can move an existing
    // flow to a worker without its stream state.
    fn turn(&self, slot: usize) -> bool {
        self.joined[..slot].iter().all(|&up| up)
    }
}

// Retain the original options and loaded filters for a new socket. No
// packet or descriptor from the previous interface survives a reconnect.
struct Group {
    name: String,
    settings: Settings,
    filter: Option<String>,
    programs: SocketPrograms,
    distribution: Distribution,
    cluster: Option<u16>,
    fanout: Option<Mutex<Fanout>>,
    log: BTreeMap<String, String>,
}

impl Group {
    fn log(&self, level: &str, message: &str) -> Result<()> {
        crate::logging::write(&self.log, &format!("{level}: af-packet: {}: {message}", self.name))
    }

    fn connect(&self, slot: usize) -> Result<Receiver> {
        let name = &self.name;
        let filter = self.filter.as_deref().map(|expression|
            suricata_packet::ring::compile(expression, self.settings.snaplen))
            .transpose().with_context(|| format!("compiling capture filter on {name}"))?;
        let receiver = Receiver::open(name, self.settings, filter.as_ref(), self.programs.filter.as_ref())
            .with_context(|| format!("opening AF_PACKET receive ring on {name}"))?;
        let s = receiver.layout();
        let label = if self.settings.version == Version::V3 { "rx ring params" } else { "rx ring" };
        self.log("Perf", &format!("{label}: block_size={} block_nr={} frame_size={} frame_nr={} (mem: {})",
            s.block_size, s.blocks, s.frame_size, s.frames, s.bytes))?;
        if let Some(lock) = &self.fanout {
            let mut shared = lock.lock().unwrap_or_else(|e| e.into_inner());
            let group = self.distribution.join(receiver.as_fd(), shared.group.or(self.cluster))
                .with_context(|| format!("joining packet fanout on {name}"))?;
            if shared.group.is_none() {
                if let Some(balance) = &self.programs.balance {
                    balance.attach(receiver.as_fd()).with_context(|| format!("setting fanout for {name}"))?;
                }
            }
            shared.group = Some(group);
            shared.joined[slot] = true;
        }
        Ok(receiver)
    }

    fn close(&self, slot: usize, receiver: Receiver) {
        if let Some(lock) = &self.fanout {
            let mut shared = lock.lock().unwrap_or_else(|e| e.into_inner());
            drop(receiver);
            shared.joined[slot] = false;
            if !shared.joined.contains(&true) { shared.group = None; }
        }
    }
}

pub(super) struct Reader {
    group: Arc<Group>,
    slot: usize,
    active: Option<Receiver>,
    port: Option<Arc<super::forward::Port>>,
    retry: Instant,
    attempts: u32,
    received: u64,
    dropped: u64,
    errors: u64,
}

impl Reader {
    pub(super) fn pair(&mut self, port: Arc<super::forward::Port>) -> Result<()> {
        if let Some(receiver) = &self.active { port.publish(receiver.as_fd())?; }
        self.port = Some(port);
        Ok(())
    }

    fn collect(&mut self) {
        let Some(receiver) = &self.active else { return };
        match receiver.statistics() {
            Ok((received, dropped)) => {
                self.received += u64::from(received);
                self.dropped += u64::from(dropped);
            }
            Err(_) => self.errors += 1,
        }
    }

    pub(super) fn sample(&mut self, counters: &mut crate::stats::Capture) {
        self.collect();
        counters.received = self.received;
        counters.dropped = self.dropped;
        counters.errors = self.errors;
    }

    // Keep the normal control loop responsive while the link is down.
    fn reopen(&mut self) -> Result<()> {
        if self.active.is_some() || Instant::now() < self.retry { return Ok(()) }
        if let Some(lock) = &self.group.fanout {
            if !lock.lock().unwrap_or_else(|e| e.into_inner()).turn(self.slot) { return Ok(()) }
        }
        match self.group.connect(self.slot) {
            Ok(receiver) => {
                if let Some(port) = &self.port {
                    if let Err(error) = port.publish(receiver.as_fd()) {
                        self.group.close(self.slot, receiver);
                        self.retry = Instant::now() + RETRY;
                        self.group.log("Warning", &format!("can't reopen copy socket: {error}"))?;
                        return Ok(())
                    }
                }
                self.active = Some(receiver);
                self.attempts = 0;
                self.group.log("Info", "interface is back up")?;
            }
            Err(error) => {
                self.retry = Instant::now() + RETRY;
                self.attempts += 1;
                if self.attempts.is_multiple_of(40) {
                    self.group.log("Warning", &format!("can't reopen interface: {error:#}"))?;
                }
            }
        }
        Ok(())
    }

    fn event(&mut self, events: PollFlags, stats: &mut Poll) -> Result<bool> {
        if events.intersects(PollFlags::POLLHUP | PollFlags::POLLERR | PollFlags::POLLNVAL) {
            stats.signal += 1;
            self.collect();
            // Release the copy descriptor before leaving the fanout
            // group. A duplicate would keep the old socket registered.
            if let Some(port) = &self.port { port.withdraw(); }
            if let Some(receiver) = self.active.take() { self.group.close(self.slot, receiver); }
            self.retry = Instant::now() + RETRY;
            self.group.log("Warning", &format!("failed to poll interface: {events:?}"))?;
            return Ok(false)
        }
        let ready = events.contains(PollFlags::POLLIN);
        stats.data += u64::from(ready);
        Ok(ready)
    }

    pub(super) fn ready(&mut self, timeout: u16, stats: &mut Poll) -> Result<bool> {
        self.reopen()?;
        let Some(receiver) = &self.active else {
            if timeout > 0 { std::thread::sleep(Duration::from_millis(timeout.into())); }
            return Ok(false)
        };
        stats.calls += 1;
        let mut fds = [PollFd::new(receiver.as_fd(), PollFlags::POLLIN)];
        match poll(&mut fds, timeout) {
            Ok(0) => { stats.timeouts += 1; Ok(false) }
            Ok(_) => self.event(fds[0].revents().unwrap_or(PollFlags::POLLERR), stats),
            Err(nix::errno::Errno::EINTR) => Ok(false),
            Err(error) => {
                stats.errors += 1;
                Err(error.into())
            }
        }
    }

    pub(super) fn receive(&mut self) -> Result<Option<suricata_packet::ring::Frame<'_>>> {
        match self.active.as_mut() {
            Some(receiver) => Ok(receiver.receive()?),
            None => Ok(None),
        }
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        if let Some(receiver) = self.active.take() { self.group.close(self.slot, receiver); }
    }
}

// Wait for all AF_PACKET readers together. A separate timeout per
// socket would delay delivery and shutdown in proportion to their count.
// A buffered reader still needs a nonblocking pass in rotation order.
pub(super) fn wait(readers: &mut std::collections::VecDeque<super::Reader>) -> Result<bool> {
    if readers.iter().any(|r| r.buffered || !r.ring()) { return Ok(false) }
    let mut fds = Vec::with_capacity(readers.len());
    for r in readers.iter_mut() {
        let Socket::Ring(reader) = &mut r.capture else { unreachable!() };
        reader.reopen()?;
        if let Some(active) = &reader.active {
            r.poll.calls += 1;
            fds.push(PollFd::new(active.as_fd(), PollFlags::POLLIN));
        }
    }
    let ready = poll(&mut fds, super::RING_POLL_MS);
    let mut events = fds.into_iter().map(|fd| fd.revents().unwrap_or(PollFlags::POLLERR))
        .collect::<Vec<_>>().into_iter();
    for r in readers {
        let Socket::Ring(reader) = &mut r.capture else { unreachable!() };
        if reader.active.is_none() { continue }
        match ready {
            Ok(0) => r.poll.timeouts += 1,
            Ok(_) => r.buffered = reader.event(events.next().unwrap(), &mut r.poll)?,
            Err(nix::errno::Errno::EINTR) => {}
            Err(error) => {
                r.poll.errors += 1;
                return Err(error.into())
            }
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        let mut cfg = BTreeMap::from([
            ("af-packet.0.interface".into(), "default".into()),
            ("af-packet.1.interface".into(), "test0".into()),
            ("default-packet-size".into(), "1514".into()),
        ]);
        cfg.extend(pairs.iter().map(|(key, value)| (format!("af-packet.{key}"), value.to_string())));
        cfg
    }

    fn settings(config: &BTreeMap<String, String>, mode: &str, readers: usize) -> Settings {
        let device = PacketDevice::load("test0", config).unwrap();
        device.ring.as_ref().unwrap().settings(&device, mode, readers).unwrap()
    }

    #[test]
    fn per_device_overrides_and_version_fallback() {
        let mut cfg = options(&[
            ("0.mmap-locked", "yes"), ("0.block-timeout", "25"), ("0.block-size", "65536"),
            ("0.v2-block-size", "131072"), ("0.ring-size", "12"), ("1.ring-size", "invalid"),
            ("0.buffer-size", "0x40000"), ("1.use-emergency-flush", "yes"),
            ("1.enable-hwtimestamp", "yes"), ("1.tpacket-v3", "yes"),
        ]);
        cfg.insert("max-pending-packets".into(), "32".into());
        let v3 = settings(&cfg, "workers", 2);
        assert_eq!(v3.version, Version::V3);
        assert_eq!((v3.snaplen, v3.timeout, v3.frames), (1514, 25, 17));
        assert!(v3.locked && v3.hardware_timestamp);
        assert_eq!(v3.block_size, Some(65536));
        assert_eq!(v3.buffer, Some(262144));
        let v2 = settings(&cfg, "autofp", 4);
        assert_eq!(v2.version, Version::V2);
        assert!(v2.emergency);
        assert_eq!(v2.block_size, Some(131072));
        assert_eq!(v2.frames, 12);
        cfg.remove("af-packet.1.tpacket-v3");
        assert_eq!(settings(&cfg, "autofp", 1).version, Version::V3);
    }

    #[test]
    fn defrag_and_distributor_defaults() {
        let mut cfg = options(&[("0.tpacket-v3", "no")]);
        cfg.remove("default-packet-size");
        let v2 = settings(&cfg, "workers", 2);
        assert_eq!(v2.version, Version::V2);
        assert_eq!((v2.snaplen, v2.frames), (9216, 1024));
        assert!(!v2.locked && !v2.emergency && !v2.hardware_timestamp);
        for kind in ["cluster_round_robin", "cluster_cpu", "cluster_random"] {
            let cfg = options(&[("0.cluster-type", kind), ("1.threads", "auto")]);
            assert_eq!(PacketDevice::load("test0", &cfg).unwrap().threads, 1);
        }
    }

    #[test]
    fn copy_defaults_to_ingress_only_and_immediate_delivery() {
        for mode in ["tap", "ips"] {
            let mut cfg = options(&[("0.copy-mode", mode), ("1.copy-iface", "test1")]);
            let default = settings(&cfg, "workers", 1);
            assert_eq!(default.version, Version::V2);
            assert!(default.inbound_only);
            cfg.insert("af-packet.1.tpacket-v3".into(), "yes".into());
            let v3 = settings(&cfg, "workers", 2);
            assert_eq!(v3.version, Version::V3);
            assert!(v3.inbound_only);
            assert_eq!(settings(&cfg, "autofp", 2).version, Version::V2);
        }
        assert!(!settings(&options(&[]), "workers", 1).inbound_only);
    }

    #[test]
    fn recovery_preserves_fanout_order() {
        let mut state = Fanout { group: None, joined: vec![false; 3] };
        for n in 0..3 {
            assert!(state.turn(n));
            assert!((n + 1..3).all(|i| !state.turn(i)));
            state.joined[n] = true;
        }
        state.joined[1] = false;
        assert!(state.turn(1));
        assert!(!state.turn(2));
    }
}
