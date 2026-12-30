//! AF_PACKET tap and inline pairs. A verdict owns the original wire frame
//! until inspection has released the ring slot, including across dispatch.
use super::{PacketDevice, Reader, Socket};
use anyhow::{ensure, Context, Result};
use nix::sys::socket::{send, MsgFlags};
use std::collections::{BTreeMap, VecDeque};
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Settings<'a> {
    pub(super) peer: &'a str,
    pub(super) inline: bool,
}

impl<'a> Settings<'a> {
    pub(super) fn parse(name: &str, mode: Option<&str>, peer: Option<&'a str>) -> Result<Option<Self>> {
        let peer = peer.filter(|v| !v.is_empty());
        ensure!(peer != Some(name), "interface {name} and copy-iface cannot be the same");
        let inline = match mode {
            Some("ips") => true,
            Some("tap") => false,
            None | Some("" | "none") => return Ok(None),
            Some(other) => {
                eprintln!("Warning: af-packet: invalid copy-mode {other} on {name}");
                return Ok(None)
            }
        };
        let Some(peer) = peer else {
            eprintln!("Warning: af-packet: {name}: disabling copy mode without a destination interface");
            return Ok(None)
        };
        Ok(Some(Self { peer, inline }))
    }
}

pub(crate) fn inline(names: &[String], config: &BTreeMap<String, String>) -> Result<bool> {
    if !config.iter().any(|(k, v)| k.starts_with("af-packet.") && k.ends_with(".copy-mode") && v == "ips") {
        return Ok(false)
    }
    let devices = PacketDevice::select(names, config, true, None)?;
    let count = devices.iter().filter(|d| d.forward.is_some_and(|f| f.inline)).count();
    ensure!(count == 0 || count == devices.len(), "cannot mix AF_PACKET IPS and TAP/IDS");
    Ok(count != 0)
}

// Match reader N of one device with reader N of its peer. Reject a
// partially wired topology before opening any sockets.
pub(super) fn validate(devices: &[PacketDevice<'_>]) -> Result<()> {
    for device in devices {
        let Some(copy) = device.forward else { continue };
        let mut peers = devices.iter().filter(|d| d.name == copy.peer);
        let peer = peers.next().with_context(|| format!("missing AF_PACKET peer {}", copy.peer))?;
        ensure!(peers.next().is_none() && peer.forward == Some(Settings { peer: device.name, inline: copy.inline }),
                "AF_PACKET {} and {} need reciprocal copy interfaces and matching modes", device.name, peer.name);
        ensure!(peer.threads == device.threads, "AF_PACKET thread number not equal");
    }
    Ok(())
}

#[derive(Debug)]
pub(crate) struct Port {
    socket: Mutex<Option<OwnedFd>>,
    name: Arc<str>,
    inline: bool,
    errors: AtomicU64,
}

impl Port {
    pub(super) fn errors(&self) -> u64 { self.errors.load(Ordering::Relaxed) }

    pub(super) fn publish(&self, fd: BorrowedFd<'_>) -> std::io::Result<()> {
        let socket = fd.try_clone_to_owned()?;
        *self.socket.lock().unwrap_or_else(|e| e.into_inner()) = Some(socket);
        Ok(())
    }

    pub(super) fn withdraw(&self) {
        *self.socket.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    fn transmit(&self, bytes: &[u8]) -> std::io::Result<()> {
        let guard = self.socket.lock().unwrap_or_else(|e| e.into_inner());
        let socket = guard.as_ref().ok_or(std::io::ErrorKind::NotConnected)?;
        let n = send(socket.as_raw_fd(), bytes, MsgFlags::MSG_DONTWAIT)?;
        if n != bytes.len() { return Err(std::io::ErrorKind::WriteZero.into()) }
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Pair {
    pub local: Arc<Port>,
    pub peer: Arc<Port>,
}

// Capture has already checked AF_PACKET, Ethernet and the bound device
// index. Keep a close-on-exec reference to that exact socket so a queued
// frame can finish safely even when the peer reader has already stopped.
pub(super) fn connect(devices: &[PacketDevice<'_>], readers: &mut VecDeque<Reader>) -> Result<()> {
    let settings: BTreeMap<_, _> = devices.iter().filter_map(|d| Some((d.name, d.forward?))).collect();
    if settings.is_empty() { return Ok(()) }
    let mut ports = BTreeMap::new();
    for reader in readers.iter_mut() {
        let Some((&name, copy)) = settings.get_key_value(reader.interface.name.as_ref()) else { continue };
        let Socket::Ring(handle) = &mut reader.capture else { anyhow::bail!("expected AF_PACKET reader") };
        let port = Arc::new(Port { socket: Mutex::new(None),
            name: reader.interface.name.clone(), inline: copy.inline, errors: AtomicU64::new(0),
        });
        handle.pair(port.clone())?;
        ports.insert((name, reader.number), port);
    }
    for reader in readers {
        let Some((&name, copy)) = settings.get_key_value(reader.interface.name.as_ref()) else { continue };
        let local = ports.get(&(name, reader.number)).context("missing AF_PACKET transmit socket")?;
        let peer = ports.get(&(copy.peer, reader.number)).context("missing AF_PACKET peer socket")?;
        Arc::make_mut(&mut reader.interface).forward = Some(Pair { local: local.clone(), peer: peer.clone() });
    }
    Ok(())
}

pub(crate) struct Ticket {
    pub port: Arc<Port>,
    pub frame: Arc<[u8]>,
}

impl Ticket {
    pub fn finish(self, blocked: bool) {
        if self.port.inline && blocked { return }
        if let Err(error) = self.port.transmit(&self.frame) {
            if self.port.errors.fetch_add(1, Ordering::Relaxed) == 0 {
                eprintln!("Warning: af-packet: {}: sending packet failed: {error}", self.port.name);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> BTreeMap<String, String> {
        [
            ("af-packet.0.interface", "left"), ("af-packet.0.copy-iface", "right"),
            ("af-packet.1.interface", "right"), ("af-packet.1.copy-iface", "left"),
            ("af-packet.2.interface", "default"), ("af-packet.2.copy-mode", "ips"),
            ("af-packet.2.threads", "2"),
        ].into_iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn peer_defaults_and_validation() {
        let names = [String::new()];
        let mut cfg = config();
        let check = |cfg: &BTreeMap<String, String>| validate(&PacketDevice::select(&names, cfg, true, None)?);
        assert!(inline(&names, &cfg).unwrap());
        check(&cfg).unwrap();
        cfg.insert("af-packet.1.threads".into(), "3".into());
        assert!(check(&cfg).is_err());
        cfg.remove("af-packet.1.threads");
        cfg.insert("af-packet.1.copy-mode".into(), "tap".into());
        assert!(inline(&names, &cfg).is_err());
        assert!(check(&cfg).is_err());
        cfg.insert("af-packet.0.copy-mode".into(), "tap".into());
        assert!(!inline(&names, &cfg).unwrap());
        check(&cfg).unwrap();
        for peer in ["left", "missing", ""] {
            cfg.insert("af-packet.0.copy-iface".into(), peer.into());
            assert!(check(&cfg).is_err());
        }
    }

    #[test]
    fn withdrawal_releases_the_old_endpoint_before_reopening() {
        use std::os::fd::AsFd;
        use std::os::unix::net::UnixDatagram;
        let port = Port { socket: Mutex::new(None), name: "test".into(),
            inline: true, errors: Default::default() };
        for _ in 0..2 {
            assert_eq!(port.transmit(b"test").unwrap_err().kind(), std::io::ErrorKind::NotConnected);
            let (socket, receive) = UnixDatagram::pair().unwrap();
            receive.set_nonblocking(true).unwrap();
            port.publish(socket.as_fd()).unwrap();
            drop(socket);
            port.transmit(b"test").unwrap();
            let mut bytes = [0; 4];
            assert_eq!(receive.recv(&mut bytes).unwrap(), 4);
            assert_eq!(&bytes, b"test");
            port.withdraw();
        }
    }

    #[test]
    fn failed_transmission_is_charged_only_for_forwarded_verdicts() {
        for inline in [true, false] {
            // A non-socket must fail every attempted transmission. The
            // namespace tests cover actual delivery on paired sockets.
            let port = Arc::new(Port { socket: Mutex::new(Some(std::fs::File::open("/dev/null").unwrap().into())),
                name: "test".into(), inline, errors: Default::default() });
            let ticket = || Ticket { port: port.clone(), frame: Arc::from([0; 64]) };
            ticket().finish(true);
            assert_eq!(port.errors(), u64::from(!inline));
            ticket().finish(false);
            assert_eq!(port.errors(), 1 + u64::from(!inline));
        }
    }
}
