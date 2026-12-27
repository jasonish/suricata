//! Per-destination defrag timeouts are resolved when the tracker is created.
use crate::radix::Tree;
use chrono::TimeDelta;
use ipnet::IpNet;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;

#[derive(Default)]
pub(crate) struct Timeouts {
    hosts: Tree<i32>,
    pub(super) messages: Vec<String>,
}

impl Timeouts {
    // Read the ordered YAML before converting the rest of the configuration
    // to a map. Each address uses the timeout already seen in its group.
    pub(crate) fn load<'a>(settings: impl Iterator<Item = (&'a str, &'a str)>) -> Option<Arc<Self>> {
        let mut table = Self::default();
        let mut groups = BTreeMap::new();
        for (key, value) in settings {
            let Some(rest) = key.strip_prefix("defrag.host-config.") else { continue };
            let Some((parent, child)) = rest.rsplit_once('.') else { continue };
            if child.eq_ignore_ascii_case("timeout") && parent.contains('.') {
                match crate::config::size::byte_size(value) {
                    // The reference stores a size and reads the timeout
                    // as an int. Non-positive values select the default.
                    Ok(n) => { groups.insert(parent, n as i32); }
                    Err(_) => table.messages.push("Error: defrag-config: Error parsing timeout from conf file".into()),
                }
                continue
            }
            let Some((group, field)) = parent.rsplit_once('.') else { continue };
            if !field.eq_ignore_ascii_case("address") || !group.contains('.') { continue }
            let net = value.parse::<IpNet>().ok().or_else(|| value.parse::<IpAddr>().ok().map(IpNet::from));
            if let Some(net) = net {
                // A repeated prefix keeps the first mapping.
                table.hosts.insert(net, groups.get(group).copied().unwrap_or(0));
            } else {
                let family = if value.contains(':') { "ipv6" } else { "ipv4" };
                table.messages.push(format!("Warning: defrag-config: failed to add {family} host {value}"));
            }
        }
        (!table.hosts.is_empty() || !table.messages.is_empty()).then(|| Arc::new(table))
    }

    pub(super) fn lookup(&self, dst: IpAddr) -> Option<TimeDelta> {
        self.hosts.longest(dst).copied().filter(|n| *n > 0)
            .map(|n| TimeDelta::seconds(i64::from(n)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordered_profiles_select_the_longest_network_in_each_family() {
        let table = Timeouts::load([
            ("defrag.host-config.0.lan.timeout", "45"),
            ("defrag.host-config.0.lan.address.0", "198.51.100.0/24"),
            ("defrag.host-config.0.lan.address.1", "2001:db8::/32"),
            ("defrag.host-config.1.dmz.timeout", "2"),
            ("defrag.host-config.1.dmz.address.0", "198.51.100.1"),
            ("defrag.host-config.1.dmz.address.1", "2001:db8:1::/48"),
            ("defrag.host-config.1.dmz.address.2", "198.51.100.0/24"),
            ("defrag.host-config.2.late.address.0", "2001:db8:1::1"),
            ("defrag.host-config.2.late.timeout", "30"),
            ("defrag.host-config.3.other.timeout", "0"),
            ("defrag.host-config.3.other.address.0", "198.51.100.9"),
        ].into_iter()).unwrap();
        assert!(table.messages.is_empty());
        for (dst, seconds) in [
            ("198.51.100.1", Some(2)), ("198.51.100.2", Some(45)), ("198.51.100.9", None),
            ("192.0.2.1", None), ("2001:db8:1::1", None), ("2001:db8:1::2", Some(2)),
            ("2001:db8:2::1", Some(45)), ("::1", None),
        ] {
            assert_eq!(table.lookup(dst.parse().unwrap()), seconds.map(TimeDelta::seconds), "{dst}");
        }
    }
}
