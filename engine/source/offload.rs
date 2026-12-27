//! Linux live capture offload policy. No per-worker changes on shared NICs.
use super::PacketDevice;
use crate::config::{boolean, diagnostic};
use anyhow::Result;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use suricata_packet::{Device, Offload::{self, *}};

type Config = BTreeMap<String, String>;
const FEATURES: [(Offload, &str); 7] = [
    (RxChecksum, "rxcsum"), (TxChecksum, "txcsum"),
    (Gro, "gro"), (Tso, "tso"), (Gso, "gso"), (ScatterGather, "sg"), (Lro, "lro"),
];

pub(crate) struct Settings<'a> {
    config: &'a Config,
    name: &'a str,
    device: Device,
    changed: Vec<(Offload, &'static str)>,
}

impl Settings<'_> {
    fn warn(&self, operation: &str, error: io::Error) -> Result<()> {
        let reason = crate::logging::os_message(&error);
        diagnostic(self.config, &format!("Warning: ioctl: {}: failed to {operation} SIOCETHTOOL ioctl: {reason}", self.name))
    }

    fn enabled(&self, feature: Offload) -> Result<bool> {
        match self.device.enabled(feature) {
            Ok(value) => Ok(value),
            Err(e) => {
                self.warn("get", e)?;
                Ok(false)
            }
        }
    }

    fn disable(&mut self, packet: bool) -> Result<()> {
        // Query each flag just before changing it. Turning off checksum
        // offload may already have disabled segmentation offload.
        for &(feature, name) in &FEATURES[if packet { 2 } else { 0 }..] {
            if !self.enabled(feature)? { continue }
            diagnostic(self.config, &format!("Perf: ioctl: {}: disabling {name} offloading", self.name))?;
            match self.device.set(feature, false) {
                Ok(()) => self.changed.push((feature, name)),
                Err(e) => self.warn("set", e)?,
            }
        }
        Ok(())
    }

    fn report(&self, packet: bool, xdp: bool) -> Result<()> {
        let dev = self.name;
        let state = |feature| -> Result<_> { Ok(if self.enabled(feature)? { "SET" } else { "unset" }) };
        let log = |enabled: bool, message: String, flags: &str| {
            let msg = if enabled {
                format!("Warning: ioctl: {dev}: NIC offloading: {message}. Run: ethtool -K {dev} {flags}")
            } else {
                format!("Perf: ioctl: {dev}: NIC offloading: {message}")
            };
            diagnostic(self.config, &msg)
        };
        if !packet {
            let (rx, tx) = (state(RxChecksum)?, state(TxChecksum)?);
            log(rx == "SET" || tx == "SET", format!("RX {rx} TX {tx}"), "rx off tx off")?;
        }
        let (gro, tso, gso, sg, lro) = (state(Gro)?, state(Tso)?, state(Gso)?, state(ScatterGather)?, state(Lro)?);
        let enabled = [gro, tso, gso, sg, lro].contains(&"SET");
        log(enabled, format!("SG: {sg}, GRO: {gro}, LRO: {lro}, TSO: {tso}, GSO: {gso}"),
            "sg off gro off lro off tso off gso off")?;
        if enabled && xdp {
            diagnostic(self.config, "Warning: af-xdp: Using AF_XDP with offloading activated leads to capture problems")?;
        } else if enabled && packet {
            diagnostic(self.config, &format!("Warning: af-packet: {dev}: using AF_PACKET with offloads enabled leads to capture problems"))?;
        }
        Ok(())
    }
}

impl Drop for Settings<'_> {
    fn drop(&mut self) {
        // Attempt every restore even when an earlier ioctl or a log failed.
        for &(feature, name) in &self.changed {
            if let Err(e) = self.device.set(feature, true) {
                let _ = self.warn("set", e);
            } else {
                let _ = diagnostic(self.config, &format!("Perf: ioctl: {}: restoring {name} offloading", self.name));
            }
        }
    }
}

pub(crate) fn configure<'a>(devices: &[PacketDevice<'a>], config: &'a Config) -> Result<Vec<Settings<'a>>> {
    let disable = config.get("capture.disable-offloading").is_none_or(|s| boolean(s) == Some(true));
    let mut seen = BTreeSet::new();
    let mut settings = Vec::new();
    for source in devices {
        let name = source.name;
        if !seen.insert(name) { continue }
        // libpcap pseudo-devices such as "any" have no interface index.
        // Let the capture backend handle unavailable or unknown devices.
        let Ok(device) = Device::open(name) else { continue };
        let xdp = source.xdp.is_some();
        if source.packet && !xdp && !device.ethernet().unwrap_or(false) { continue }
        let mut nic = Settings { config, name, device, changed: Vec::new() };
        if disable {
            nic.disable(source.packet)?;
            if !nic.changed.is_empty() { settings.push(nic); }
        } else {
            nic.report(source.packet, xdp)?;
        }
    }
    Ok(settings)
}
