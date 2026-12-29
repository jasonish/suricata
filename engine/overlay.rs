//! Decode one UDP encapsulation at a time for the driver's layer stack.
use crate::decode::{word, Packet, Protocol};
use anyhow::Result;
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind { Vxlan, Geneve, Teredo }

pub enum Payload<'a> {
    Tunnel(Layer, u32, &'a [u8]),
    Unknown(Kind),
    Arp,
}

impl Kind {
    pub fn source(self) -> &'static str {
        match self {
            Self::Vxlan => "vxlan encapsulation",
            Self::Geneve => "geneve encapsulation",
            Self::Teredo => "teredo tunnel",
        }
    }
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct Layer {
    pub kind: Kind,
    // A mapped VXLAN session follows the first VNI even through a
    // later Geneve or IP header. Ports always refer to the UDP root.
    pub vxlan_vni: Option<u32>,
    pub ports: [u16; 2],
}

#[derive(Clone, Copy)]
pub(crate) enum Ports {
    Any,
    List([Option<u16>; 4]),
}

impl Ports {
    pub(crate) fn contains(self, port: u16) -> bool {
        match self {
            Self::Any => true,
            Self::List(ports) => ports.contains(&Some(port)),
        }
    }
}

impl Kind {
    pub(crate) fn ports(self, config: &BTreeMap<String, String>, report: bool) -> Result<Ports> {
        let (name, default, warning) = match self {
            Self::Vxlan => ("vxlan", "4789", "Warning: decode-vxlan: more than 4 VXLAN ports defined"),
            Self::Geneve => ("geneve", "6081", "Warning: decode-geneve: more than 4 Geneve ports defined"),
            Self::Teredo => ("teredo", "any", "Warning: decode-teredo: only 4 Teredo ports can be defined"),
        };
        let mut ports = [None; 4];
        if !crate::config::flag(config, &format!("decoder.{name}.enabled"), true) {
            return Ok(Ports::List(ports));
        }
        let value = config.get(&format!("decoder.{name}.ports")).map_or(default, String::as_str);
        if self == Self::Teredo && value == "any" {
            return Ok(Ports::Any);
        }
        let (ranges, message) = crate::header::decoder_ports(value, config);
        if report {
            if let Some(message) = message { crate::config::diagnostic(config, &message)?; }
            if ranges.len() > ports.len() { crate::config::diagnostic(config, warning)?; }
        }
        for (slot, &(start, _)) in ports.iter_mut().zip(ranges.iter()) {
            *slot = Some(start);
        }
        Ok(Ports::List(ports))
    }
}

// Report decoder configuration once, including during -T, independently
// of how many worker tables are created later.
pub(crate) fn startup(config: &BTreeMap<String, String>) -> Result<()> {
    for kind in [Kind::Teredo, Kind::Geneve, Kind::Vxlan] {
        kind.ports(config, true)?;
    }
    if crate::config::flag(config, "decoder.vxlan.enabled", true) {
        if let Some(value) = config.get("decoder.vxlan.reserved-bits-check") {
            if !value.eq_ignore_ascii_case("strict") && !value.eq_ignore_ascii_case("permissive") {
                crate::config::diagnostic(config, &format!(
                    "Warning: decode-vxlan: Invalid VXLAN reserved-bits-check mode '{value}', using 'strict'"))?;
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub struct Settings {
    vxlan: Ports,
    geneve: Ports,
    permissive: bool,
}

impl Settings {
    pub fn load(config: &BTreeMap<String, String>) -> Result<Self> {
        Ok(Self {
            vxlan: Kind::Vxlan.ports(config, false)?,
            geneve: Kind::Geneve.ports(config, false)?,
            permissive: config.get("decoder.vxlan.reserved-bits-check")
                .is_some_and(|s| s.eq_ignore_ascii_case("permissive")) })
    }

    pub fn tunnel_port(&self, port: u16) -> bool {
        self.vxlan.contains(port) || self.geneve.contains(port)
    }

    pub fn probe<'a>(&self, outer: &Packet<'a>, teredo: &crate::decode::Teredo) -> Option<Payload<'a>> {
        // Teredo precedes both configured overlays. An origin indication
        // and a Geneve header can both start with two zero bytes.
        if let Some(data) = teredo.inner(outer) {
            if matches!(Packet::decode(229, data, false), Ok(_) | Err("unsupported.protocol" | "ipv6.fragment")) {
                let layer = Layer { kind: Kind::Teredo, vxlan_vni: None, ports: outer.ports };
                return Some(Payload::Tunnel(layer, 229, data));
            }
        }
        self.inner(outer)
    }

    pub fn inner<'a>(&self, outer: &Packet<'a>) -> Option<Payload<'a>> {
        if outer.proto != Protocol::Udp { return None }
        if outer.ports.iter().any(|port| self.geneve.contains(*port)) {
            if let Some(payload) = Self::geneve(outer) { return Some(payload) }
        }
        if !self.vxlan.contains(outer.ports[1]) { return None }
        let data = outer.payload;
        let header = data.get(..8)?;
        if header[0] & 8 == 0 || (!self.permissive && (header[..4] != [8,0,0,0] || header[7] != 0)) {
            return None
        }
        let protocol = word(data.get(20..22)?);
        if !matches!(protocol, 0x0806 | 0x0800 | 0x86dd | 0x8100 | 0x88a8 | 0x9100) {
            return Some(Payload::Unknown(Kind::Vxlan))
        }
        let vni = u32::from_be_bytes([0, header[4], header[5], header[6]]);
        let layer = Layer { kind: Kind::Vxlan, vxlan_vni: Some(vni), ports: outer.ports };
        Some(Payload::Tunnel(layer, 1, &data[8..]))
    }

    fn geneve<'a>(outer: &Packet<'a>) -> Option<Payload<'a>> {
        let data = outer.payload;
        let header = data.get(..8)?;
        if header[0] >> 6 != 0 || header[1] & 63 != 0 || header[7] != 0 { return None }
        let end = 8 + usize::from(header[0]) * 4;
        let mut options = data.get(8..end)?;
        while !options.is_empty() {
            let size = 4 + usize::from(options.get(3)? & 31) * 4;
            options = options.get(size..)?;
        }
        let link = match word(&header[2..]) {
            0x6558 => 1, 0x0800 => 228, 0x86dd => 229,
            0x0806 => return Some(Payload::Arp),
            _ => return Some(Payload::Unknown(Kind::Geneve)),
        };
        let layer = Layer { kind: Kind::Geneve, vxlan_vni: None, ports: outer.ports };
        Some(Payload::Tunnel(layer, link, &data[end..]))
    }
}

#[cfg(test)]
mod legacy;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decoder_ports_limit_after_group_expansion() {
        let config = BTreeMap::from([
            ("vars.port-groups.SERVICE".into(), "[4789:4791,3,2,2]".into()),
            ("decoder.vxlan.ports".into(), "[1,$SERVICE,6081]".into()),
            ("decoder.geneve.enabled".into(), "OFF".into()),
        ]);
        let settings = Settings::load(&config).unwrap();
        for port in [1, 2, 3, 4789] { assert!(settings.tunnel_port(port)); }
        for port in [4790, 4791, 6081] { assert!(!settings.tunnel_port(port)); }
    }

    #[test]
    fn only_teredo_treats_literal_any_as_all_ports() {
        let mut config = BTreeMap::from([("decoder.vxlan.ports".into(), "any".into())]);
        assert!(!Settings::load(&config).unwrap().tunnel_port(4789));
        assert!(Kind::Teredo.ports(&config, false).unwrap().contains(3544));
        config.insert("decoder.teredo.ports".into(), "bad".into());
        assert!(!Kind::Teredo.ports(&config, false).unwrap().contains(3544));
    }
}
