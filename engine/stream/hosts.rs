//! Select stream and fragment handling by the destination host's longest matching prefix.
use crate::radix::Tree;
use ipnet::IpNet;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(super) enum Policy {
    #[default]
    Bsd,
    Windows,
    First,
    #[cfg(test)]
    Last,
    Linux,
    OldLinux,
    Solaris,
}

// The same receiving OS can resolve TCP and IP overlaps differently.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Os {
    None, Bsd, BsdRight, OldLinux, Linux, OldSolaris, Solaris, Hpux10, Hpux11,
    Irix, Macos, Windows, Vista, Windows2k3,
}

impl Os {
    fn parse(name: &str) -> Option<Self> {
        Some(match name.to_ascii_lowercase().as_str() {
            "none" => Self::None,
            "bsd" => Self::Bsd,
            "bsd-right" => Self::BsdRight,
            "old-linux" => Self::OldLinux,
            "linux" => Self::Linux,
            "old-solaris" => Self::OldSolaris,
            "solaris" => Self::Solaris,
            "hpux10" => Self::Hpux10,
            "hpux11" => Self::Hpux11,
            "irix" => Self::Irix,
            "macos" => Self::Macos,
            "windows" => Self::Windows,
            "vista" => Self::Vista,
            "windows2k3" => Self::Windows2k3,
            _ => return None,
        })
    }

    fn tcp(self) -> Policy {
        match self {
            Self::BsdRight | Self::OldSolaris | Self::Vista => Policy::First,
            Self::Windows | Self::Windows2k3 => Policy::Windows,
            Self::Linux => Policy::Linux,
            Self::OldLinux => Policy::OldLinux,
            Self::Solaris | Self::Hpux11 => Policy::Solaris,
            Self::Bsd | Self::Irix | Self::Hpux10 | Self::Macos | Self::None => Policy::Bsd,
        }
    }
}

#[derive(Clone, Default)]
pub(crate) struct Policies(Arc<Tree<Os>>);

impl Policies {
    pub(crate) fn linux_urgent(&self, dst: IpAddr) -> bool {
        matches!(self.lookup(dst), Policy::Linux | Policy::OldLinux)
    }

    pub(crate) fn exact_reset(&self, dst: IpAddr) -> bool {
        matches!(self.lookup(dst), Policy::Bsd | Policy::Windows | Policy::First)
    }

    pub(crate) fn linux(&self, dst: IpAddr) -> bool { self.lookup(dst) == Policy::Linux }

    pub(super) fn is_empty(&self) -> bool { self.0.is_empty() }

    pub fn load(config: &BTreeMap<String, String>) -> anyhow::Result<Self> {
        let mut networks = Tree::default();
        for (key, value) in config {
            let Some(rest) = key.strip_prefix("host-os-policy.") else { continue };
            // Host entries are children of an OS node. A scalar is not
            // a list of addresses in the reference configuration tree.
            let Some((name, _)) = rest.split_once('.') else { continue };
            if value.is_empty() { continue }
            let os = Os::parse(name).ok_or_else(|| anyhow::anyhow!("invalid host OS policy '{name}'"))?;
            let ipv6 = value.contains(':');
            for (i, address) in value.split(',').enumerate() {
                if let Err(err) = Self::add(&mut networks, os, address, ipv6) {
                    // The first address controls startup. A failure later
                    // in a comma-separated value ends just this entry.
                    if i == 0 { return Err(err) }
                    eprintln!("Error: host-os-info: {err}");
                    break;
                }
            }
        }
        Ok(Self(Arc::new(networks)))
    }

    fn add(networks: &mut Tree<Os>, os: Os, address: &str, ipv6: bool) -> anyhow::Result<()> {
        let family = if ipv6 { "ipv6" } else { "ipv4" };
        let value = if address.eq_ignore_ascii_case("default") {
            if ipv6 { "::/0" } else { "0.0.0.0/0" }
        } else { address };
        let net = value.parse::<IpNet>().ok().or_else(|| value.parse::<IpAddr>().ok().map(IpNet::from))
            .filter(|net| net.addr().is_ipv6() == ipv6)
            .ok_or_else(|| anyhow::anyhow!("invalid {family} address '{address}'"))?;
        anyhow::ensure!(networks.insert(net, os), "duplicate {family} address '{address}'");
        Ok(())
    }

    pub(crate) fn fragments(&self, dst: IpAddr) -> crate::fragment::Policy {
        use crate::fragment::Policy as Frag;
        match self.0.longest(dst).copied().unwrap_or(Os::Bsd) {
            Os::OldLinux | Os::Linux => Frag::Linux,
            Os::OldSolaris | Os::Macos | Os::Hpux11 => Frag::First,
            Os::Windows | Os::Vista | Os::Windows2k3 => Frag::Windows,
            Os::Solaris => Frag::Solaris,
            Os::BsdRight => Frag::BsdRight,
            Os::Bsd | Os::Hpux10 | Os::Irix | Os::None => Frag::Bsd,
        }
    }

    pub(super) fn lookup(&self, dst: IpAddr) -> Policy {
        self.0.longest(dst).copied().map_or(Policy::Bsd, Os::tcp)
    }
}

impl Policy {
    // Both offsets are relative to the previous segment, before trimming.
    fn replace(self, start: i64, end: i64) -> bool {
        match self {
            Self::First => false,
            #[cfg(test)]
            Self::Last => true,
            Self::Bsd | Self::Windows => start < 0,
            Self::Linux => start < 0 || (start == 0 && end > 0),
            Self::OldLinux => start < 0 || (start == 0 && end >= 0),
            Self::Solaris => end > 0 || (start <= 0 && end == 0),
        }
    }

    // Preserve winning bytes in the incoming segment as well. Otherwise
    // the order in which a gap closes could later undo this choice.
    pub(super) fn protect(self, base: u32, retained: &[u8], seq: u32, data: &mut std::borrow::Cow<'_, [u8]>) {
        let start = i64::from(seq.wrapping_sub(base) as i32);
        let end = start + data.len() as i64 - retained.len() as i64;
        if self.replace(start, end) { return }
        let left = start.max(0) as usize;
        let right = (-start).max(0) as usize;
        let count = retained.len().saturating_sub(left).min(data.len().saturating_sub(right));
        if count > 0 && data[right..right+count] != retained[left..left+count] {
            data.to_mut()[right..right+count].copy_from_slice(&retained[left..left+count]);
        }
    }

    /// Resolve an overlap in the retained contiguous prefix. Consumed
    /// bytes are never presented to the application parser a second time.
    pub(super) fn merge(self, base: u32, retained: &mut [u8], seq: u32, data: &[u8]) {
        let start = i64::from(seq.wrapping_sub(base) as i32);
        let end = start + data.len() as i64 - retained.len() as i64;
        if !self.replace(start, end) { return }
        let left = start.max(0) as usize;
        let right = (-start).max(0) as usize;
        let count = retained.len().saturating_sub(left).min(data.len().saturating_sub(right));
        if count > 0 { retained[left..left+count].copy_from_slice(&data[right..right+count]); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn longest_prefix_and_segment_boundaries() {
        let config = BTreeMap::from([
            ("host-os-policy.vista.0".into(), "192.0.2.0/24".into()),
            ("host-os-policy.old-linux.0".into(), "192.0.2.4".into()),
        ]);
        let policies = Policies::load(&config).unwrap();
        assert_eq!(policies.lookup("192.0.2.3".parse().unwrap()), Policy::First);
        let selected = policies.lookup("192.0.2.4".parse().unwrap());
        assert_eq!(selected, Policy::OldLinux);
        assert!(policies.exact_reset("192.0.2.3".parse().unwrap()));
        assert!(!policies.exact_reset("192.0.2.4".parse().unwrap()));
        assert!(policies.exact_reset("2001:db8::1".parse().unwrap()));
        let mut data = *b"abcd";
        selected.merge(u32::MAX, &mut data, 0, b"123");
        assert_eq!(&data, b"abcd");
        selected.merge(u32::MAX, &mut data, u32::MAX, b"1234");
        assert_eq!(&data, b"1234");
    }
}

#[cfg(test)]
mod legacy;

#[cfg(test)]
mod networks;
