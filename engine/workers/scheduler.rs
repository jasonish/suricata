//! AutoFP queue selection. Only the worker key changes, never the
//! identity of the flow or the public ID shared by event records.
use crate::decode::{Packet, Protocol};
use anyhow::Result;
use std::collections::BTreeMap;
use std::net::IpAddr;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Scheduler {
    #[default]
    Hash,
    IpPair,
    FtpHash,
}

impl Scheduler {
    pub(crate) fn load(config: &BTreeMap<String, String>) -> Result<Self> {
        let Some(name) = config.get("autofp-scheduler") else { return Ok(Self::Hash) };
        match name.to_ascii_lowercase().as_str() {
            "hash" => Ok(Self::Hash),
            "ippair" => Ok(Self::IpPair),
            "ftp-hash" => Ok(Self::FtpHash),
            alias @ ("round-robin" | "active-packets") => {
                let old = alias.replace('-', " ");
                crate::rules::log_load(config, &format!("Notice: tmqh-flow: using flow hash instead of {old}"))?;
                Ok(Self::Hash)
            }
            _ => {
                let message = format!("Invalid entry \"{name}\" for autofp-scheduler in conf.  Killing engine.");
                crate::rules::log_load(config, &format!("Error: tmqh-flow: {message}"))?;
                anyhow::bail!(message)
            }
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self { Self::Hash => "Hash", Self::IpPair => "IPPair", Self::FtpHash => "FTPHash" }
    }

    pub(crate) fn group_ftp(self, packet: &Packet) -> bool {
        self == Self::FtpHash && packet.proto == Protocol::Tcp &&
            (packet.ports.iter().all(|&p| p >= 1024) || packet.ports.iter().any(|p| matches!(p, 20 | 21)))
    }
}

// TmqhOutputFlowIPPair adds the raw address words in host byte order.
// Wrapping at 32 bits happens before reducing modulo the queue count.
pub(crate) fn pair(src: IpAddr, dst: IpAddr) -> u64 {
    fn sum(addr: IpAddr) -> u32 {
        match addr {
            IpAddr::V4(addr) => u32::from_ne_bytes(addr.octets()),
            IpAddr::V6(addr) => addr.octets().as_chunks::<4>().0.iter().fold(0, |sum, word|
                sum.wrapping_add(u32::from_ne_bytes(*word))),
        }
    }
    sum(src).wrapping_add(sum(dst)).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_words_wrap_before_selecting_the_worker() {
        let a = "ffff:ffff::1:203".parse().unwrap();
        let b = "102:304:1122:3344:5566:7788:99aa:bbcc".parse().unwrap();
        let expected = [0xffff_ffffu32, 0x0001_0203, 0x0102_0304, 0x1122_3344, 0x5566_7788, 0x99aa_bbcc]
            .into_iter().fold(0u32, |sum, word| sum.wrapping_add(word.to_be()));
        assert_eq!(pair(a, b), u64::from(expected));
        assert_eq!(pair(a, b), pair(b, a));
    }
}
