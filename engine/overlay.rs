//! Decode one UDP encapsulation at a time for the driver's layer stack.
use crate::decode::{word, Packet, Protocol};
use anyhow::{Context, Result};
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
pub struct Settings {
    vxlan: [Option<u16>; 4],
    geneve: [Option<u16>; 4],
    permissive: bool,
}

impl Settings {
    pub fn load(config: &BTreeMap<String, String>) -> Result<Self> {
        let ports = |name: &str, default: &str| -> Result<_> {
            let mut ports = [None; 4];
            if matches!(config.get(&format!("decoder.{name}.enabled")).map(String::as_str),
                    Some("false" | "no" | "0")) { return Ok(ports) }
            let mut list = config.get(&format!("decoder.{name}.ports")).map_or(default, String::as_str);
            if let Some(group) = list.strip_prefix('$') {
                list = config.get(&format!("vars.port-groups.{group}")).context("unknown tunnel port group")?;
            }
            for (slot, value) in ports.iter_mut().zip(list.trim_matches(['[', ']']).split(',')) {
                *slot = Some(value.trim().parse()?);
            }
            Ok(ports)
        };
        Ok(Self { vxlan: ports("vxlan", "4789")?, geneve: ports("geneve", "6081")?,
            permissive: config.get("decoder.vxlan.reserved-bits-check")
                .is_some_and(|s| s.eq_ignore_ascii_case("permissive")) })
    }

    pub fn tunnel_port(&self, port: u16) -> bool {
        self.vxlan.contains(&Some(port)) || self.geneve.contains(&Some(port))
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
        if outer.ports.iter().any(|port| self.geneve.contains(&Some(*port))) {
            if let Some(payload) = Self::geneve(outer) { return Some(payload) }
        }
        if !self.vxlan.contains(&Some(outer.ports[1])) { return None }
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
