use crate::decode::{Packet, Protocol};
use anyhow::{bail, ensure, Context, Result};
use std::collections::BTreeMap;
use std::net::IpAddr;

mod ranges;
pub(crate) use ranges::decoder_ports;

pub(crate) fn singleton_ports(input: &str, vars: &Variables) -> Result<Option<std::collections::BTreeSet<u16>>> {
    Ok(ranges::ports(input, vars)?.iter()
        .map(|&(first, last)| (first == last).then_some(first)).collect())
}

pub(crate) fn validate_groups(vars: &Variables) -> Result<()> {
    ranges::validate(vars, true)?;
    ranges::validate(vars, false)
}

type Variables = BTreeMap<String, String>;

// Exact union of inclusive endpoint port intervals. Protocol probes
// and signature groups have different rules for parsing port zero,
// so populate the mask only after resolving the endpoint.
pub(crate) struct PortMask(Box<[u64]>);

impl PortMask {
    pub(crate) fn new() -> Self { Self(vec![0; 1024].into_boxed_slice()) }

    pub(crate) fn include(&mut self, endpoint: &Endpoint) {
        for &(lo, hi) in endpoint.port_ranges() {
            let first = usize::from(lo / 64);
            let last = usize::from(hi / 64);
            let left = u64::MAX << (lo % 64);
            let right = u64::MAX >> (63 - hi % 64);
            if first == last {
                self.0[first] |= left & right;
            } else {
                self.0[first] |= left;
                self.0[first + 1..last].fill(u64::MAX);
                self.0[last] |= right;
            }
        }
    }

    pub(crate) fn contains(&self, port: u16) -> bool {
        self.0[usize::from(port / 64)] & (1 << (port % 64)) != 0
    }
}

#[derive(Eq, PartialEq, Hash)]
pub(crate) struct Endpoint {
    addresses: Option<Box<ranges::Networks>>,
    ports: Option<ranges::Intervals<u16>>,
}

impl Endpoint {
    pub(crate) fn parse(addr: &str, port: &str, vars: &Variables) -> Result<Self> {
        let addresses = if addr.eq_ignore_ascii_case("any") {
            None
        } else {
            Some(Box::new(ranges::Networks::parse(addr, vars)?))
        };
        let ports = if port.eq_ignore_ascii_case("any") {
            None
        } else {
            Some(ranges::ports(port, vars)?)
        };
        Ok(Self { addresses, ports })
    }

    // Probing parser registrations reserve a singleton port zero
    // for all ports. A range starting at zero starts at one instead.
    // Signature matching continues to treat zero as an ordinary port.
    pub(crate) fn probe(ports: &str, vars: &Variables) -> Result<Self> {
        let mut endpoint = Self::parse("any", ports, vars)?;
        if let Some((start, end)) = endpoint.ports.as_mut().and_then(|ranges| ranges.first_mut()) {
            if *end == 0 { endpoint.ports = None; }
            else if *start == 0 { *start = 1; }
        }
        Ok(endpoint)
    }

    pub(crate) fn port_ranges(&self) -> &[(u16, u16)] {
        self.ports.as_deref().unwrap_or(&[(0, u16::MAX)])
    }

    pub(crate) fn matches(&self, ip: IpAddr, port: u16) -> bool {
        self.ports.as_ref().is_none_or(|ranges| ranges::contains(ranges, port)) &&
            self.addresses.as_ref().is_none_or(|group| group.matches(ip))
    }
}

pub struct Header {
    pub reputation: Vec<crate::reputation::Test>,
    pub ipv6: Option<bool>,
    pub plain_tcp: bool,
    pub paired: bool,
    pub proto: Option<Protocol>,
    // A shared application buffer can select a different parser transport.
    // Keep the original TCP/UDP group for fast pattern selection.
    pub(crate) group_proto: Option<Protocol>,
    pub(crate) shared_list: Option<std::sync::Arc<crate::rules::SharedList>>,
    pub(crate) ip_protocols: Option<Box<crate::ip_protocol::Set>>,
    pub dns: Option<crate::dns::Kind>,
    pub http: bool,
    pub doh2: bool,
    pub http_version: Option<u8>,
    pub stream: Option<bool>,
    pub(crate) stream_fallback: bool,
    pub(crate) flow: crate::rules::flow_options::Test,
    pub(crate) protocols: Vec<crate::app_proto::Test>,
    pub sizes: Vec<crate::stream_size::DetectStreamSizeData>,
    pub pgsql: bool,
    pub rdp: bool,
    pub rfb: bool,
    pub dcerpc: bool,
    pub nfs: bool,
    pub ldap: bool,
    pub enip: bool,
    pub modbus: bool,
    pub dnp3: bool,
    pub template: Option<Box<str>>,
    pub imap: bool,
    pub smtp: bool,
    pub tftp: bool,
    pub ftp: bool,
    pub transfer: bool,
    pub arp: bool,
    pub ether: bool,
    pub pkthdr: bool,
    pub mqtt: bool,
    pub smb: bool,
    pub datagram: Option<crate::datagram::Protocol>,
    pub dhcp: bool,
    pub sip: bool,
    pub ssh: bool,
    pub tls: bool,
    pub krb: bool,
    pub websocket: bool,
    pub telnet: bool,
    pub pop3: bool,
    pub ike: bool,
    pub quic: bool,
    src: Endpoint,
    dst: Endpoint,
    pub(crate) both: bool,
}

impl Header {
    pub fn parse(text: &str, vars: &Variables) -> Result<Self> {
        let mut fields = Vec::new();
        let mut depth = 0usize;
        let mut start = 0;
        for (i, c) in text.char_indices() {
            match c {
                '[' => depth += 1,
                ']' => depth = depth.checked_sub(1).context("unexpected ]")?,
                c if c.is_whitespace() && depth == 0 => {
                    if i > start { fields.push(&text[start..i]); }
                    start = i + c.len_utf8();
                }
                _ => {}
            }
        }
        if start < text.len() { fields.push(&text[start..]); }
        let [protocol, src, sport, dir, dst, dport] = fields.as_slice() else {
            bail!("unsupported rule header {text}");
        };
        let lowercase = protocol.to_ascii_lowercase();
        let protocol = &lowercase.as_str();
        let extension = crate::template::registered(vars, protocol).is_some();
        if !extension { crate::config::protocols::validate(vars, protocol)?; }
        let proto = match *protocol {
            "icmp" | "icmpv4" => Some(Protocol::Icmp),
            "icmpv6" => Some(Protocol::Icmp6),
            "igmp" => Some(Protocol::Igmp),
            "sctp" => Some(Protocol::Sctp),
            "tcp" | "tcp:all" | "pop3" | "telnet" | "websocket" | "pgsql" | "rdp" | "rfb" | "modbus" | "dnp3" | "template" | "smb" | "mqtt" | "ftp-data" | "ftp" | "imap" | "smtp" | "ssh" | "tcp-pkt" | "tcp-stream" | "tls" | "http" | "http1" | "http2" | "doh2" => Some(Protocol::Tcp),
            "udp" | "ike" | "ikev2" | "quic" | "tftp" | "dhcp" | "ntp" | "snmp" | "bittorrent-dht" => Some(Protocol::Udp),
            "arp" | "ether" | "ip" | "ip4" | "ip6" | "ipv4" | "ipv6" | "pkthdr" | "krb5" | "enip" | "ldap" | "dcerpc" | "nfs" | "dns" | "llmnr" | "mdns" | "sip" => None,
            _ if extension => Some(Protocol::Tcp),
            _ => bail!("unsupported protocol {protocol}"),
        };
        let paired = *dir == "=>" && matches!(*protocol,
            "ip" | "ip4" | "ip6" | "ipv4" | "ipv6" | "tcp" | "tcp-stream" | "udp" |
            "dns" | "ftp" | "imap" | "ldap" | "sip" | "ssh" | "tls" | "quic" | "http" | "http1" | "http2" | "doh2");
        ensure!(paired || matches!(*dir, "->" | "<>"), "invalid direction");
        if !matches!(*protocol, "pkthdr" | "ip" | "ip4" | "ip6" | "ipv4" | "ipv6" | "enip" | "ldap" | "dcerpc" | "nfs" | "dns" | "llmnr" | "mdns" | "sip") && !matches!(proto, Some(Protocol::Tcp | Protocol::Udp | Protocol::Sctp)) {
            ensure!(sport.eq_ignore_ascii_case("any") && dport.eq_ignore_ascii_case("any"), "unsupported ports for {protocol}");
        }
        let src = Endpoint::parse(src, sport, vars)?;
        let dst = Endpoint::parse(dst, dport, vars)?;
        // A second orientation is redundant if the compiled address and
        // port ranges are identical, including reordered or negated lists.
        let both = *dir == "<>" && (src.ports != dst.ports ||
            match (&src.addresses, &dst.addresses) {
                (None, None) => false,
                (Some(a), Some(b)) => a.v4 != b.v4 || a.v6 != b.v6,
                _ => true,
            });
        Ok(Self {
            reputation: Vec::new(),
            ip_protocols: None,
            flow: Default::default(),
            protocols: Vec::new(),
            paired,
            plain_tcp: *protocol == "tcp",
            ipv6: match *protocol {
                "ip4" | "ipv4" | "icmpv4" => Some(false), "ip6" | "ipv6" => Some(true), _ => None,
            },
            sizes: Vec::new(),
            stream_fallback: *protocol == "tcp-stream",
            stream: match *protocol { "tcp-pkt" => Some(false), "tcp-stream" => Some(true), _ => None },
            doh2: *protocol == "doh2",
            http_version: match *protocol { "http1" => Some(1), "http2" | "doh2" => Some(2), _ => None },
            pgsql: *protocol == "pgsql",
            rdp: *protocol == "rdp",
            rfb: *protocol == "rfb",
            dcerpc: *protocol == "dcerpc",
            nfs: *protocol == "nfs",
            ldap: *protocol == "ldap",
            enip: *protocol == "enip",
            modbus: *protocol == "modbus",
            dnp3: *protocol == "dnp3",
            template: (*protocol == "template" || extension).then(|| (*protocol).into()),
            datagram: match *protocol {
                "ntp" => Some(crate::datagram::Protocol::Ntp),
                "bittorrent-dht" => Some(crate::datagram::Protocol::Dht),
                "snmp" => Some(crate::datagram::Protocol::Snmp),
                _ => None,
            },
            arp: *protocol == "arp", ether: *protocol == "ether",
            shared_list: None, group_proto: None, proto, smb: *protocol == "smb", pkthdr: *protocol == "pkthdr", mqtt: *protocol == "mqtt", dhcp: *protocol == "dhcp", sip: *protocol == "sip", transfer: *protocol == "ftp-data", tftp: *protocol == "tftp", ftp: *protocol == "ftp", imap: *protocol == "imap", smtp: *protocol == "smtp", ssh: *protocol == "ssh", tls: *protocol == "tls", krb: *protocol == "krb5", websocket: *protocol == "websocket", telnet: *protocol == "telnet", pop3: *protocol == "pop3", ike: matches!(*protocol, "ike" | "ikev2"), quic: *protocol == "quic", http: matches!(*protocol, "http" | "http1" | "http2" | "doh2"), dns: crate::dns::Kind::parse(protocol), src, dst,
            both,
        })
    }

    pub fn complex_addresses(&self) -> bool {
        self.src.addresses.as_ref().is_some_and(|group| group.complex) ||
            self.dst.addresses.as_ref().is_some_and(|group| group.complex)
    }

    pub fn wildcards(&self) -> [bool; 4] {
        [self.src.addresses.is_none(), self.dst.addresses.is_none(),
         self.src.ports.is_none(), self.dst.ports.is_none()]
    }

    // Adjacent intervals selected by the same expression form one group.
    pub fn intervals(&self, reverse: bool) -> Vec<(u16, u16)> {
        let ports = if reverse { &self.src.ports } else { &self.dst.ports };
        let Some(ports) = ports else { return vec![(0, u16::MAX)] };
        let mut result: Vec<(u16, u16)> = Vec::with_capacity(ports.len());
        for &(start, end) in ports.iter() {
            if let Some(last) = result.last_mut().filter(|v| v.1.checked_add(1) == Some(start)) {
                last.1 = end;
            } else {
                result.push((start, end));
            }
        }
        result
    }

    pub fn sizes_match(&self, flow: &crate::flow::Flow) -> bool {
        self.sizes.is_empty() || (flow.tcp_state != "none" && self.sizes.iter().all(|s| s.matches(&flow.progress)))
    }

    pub(crate) fn group_protocol(&self) -> Option<Protocol> {
        self.group_proto.or(self.proto)
    }

    pub(crate) fn server_port_group(&self, port: u16, reverse: bool) -> bool {
        let includes = |endpoint: &Endpoint| endpoint.ports.as_ref()
            .is_none_or(|ranges| ranges::contains(ranges, port));
        if self.both { includes(&self.src) || includes(&self.dst) }
        else if reverse { includes(&self.src) } else { includes(&self.dst) }
    }

    pub(crate) fn endpoints(&self) -> (&Endpoint, &Endpoint, bool) {
        (&self.src, &self.dst, self.both)
    }

    pub(crate) fn endpoints_match(&self, src: IpAddr, dst: IpAddr, ports: [u16; 2]) -> bool {
        (self.src.matches(src, ports[0]) && self.dst.matches(dst, ports[1])) ||
            (self.both && self.src.matches(dst, ports[1]) && self.dst.matches(src, ports[0]))
    }

    pub(crate) fn shared_search(&self, f: &crate::flow::Flow, reverse: bool) -> bool {
        matches!((self.proto, f.proto), (Some(Protocol::Tcp), Protocol::Udp) |
            (Some(Protocol::Udp), Protocol::Tcp)) &&
            self.shared_list.as_ref().is_some_and(|s| s.searches(f.ports[1], reverse))
    }

    pub fn flow_matches(&self, f: &crate::flow::Flow, reverse: bool) -> bool {
        (self.proto.is_none_or(|p| p == f.proto) || self.shared_search(f, reverse)) &&
            self.after_transport(f, reverse)
    }

    // HTTP's shared pattern group makes its transport decision in
    // Rule::http_candidate. Still enforce all address and state tests.
    pub(crate) fn after_transport(&self, f: &crate::flow::Flow, reverse: bool) -> bool {
        let (src, dst) = if reverse { (f.dst, f.src) } else { (f.src, f.dst) };
        if !self.reputation.iter().all(|test| test.matches(src, dst)) { return false }
        if self.ip_protocols.as_ref().is_some_and(|s| !s.contains(f.proto.number())) { return false }
        if !self.flow.matches_reassembly(f.reassembled) || !self.sizes_match(f) { return false }
        let active = f.quic.as_ref().map(|_| crate::app_proto::App::Quic);
        if !self.protocols.iter().all(|test| test.resolve(&f.detection, reverse, active, true)) { return false }
        if self.ipv6.is_some_and(|v| v != f.src.is_ipv6()) { return false }
        self.endpoints_match(src, dst, if reverse { [f.ports[1], f.ports[0]] } else { f.ports })
    }

    pub fn matches(&self, p: &Packet) -> bool {
        self.matches_tuple(p.src, p.dst, p.proto, p.ports)
    }

    pub fn matches_tuple(&self, src: IpAddr, dst: IpAddr, proto: Protocol, ports: [u16; 2]) -> bool {
        self.proto.is_none_or(|p| p.number() == proto.number() ||
                (p == Protocol::Icmp && proto == Protocol::Icmp6 && self.ipv6.is_none())) &&
            self.matches_endpoints(src, dst, proto, ports)
    }

    // The early groups are shared across transport headers. The normal
    // group lookup still checks the transport on the second inspection.
    pub(crate) fn matches_hook(&self, packet: &Packet) -> bool {
        self.matches_endpoints(packet.src, packet.dst, packet.proto, packet.ports)
    }

    fn matches_endpoints(&self, src: IpAddr, dst: IpAddr, proto: Protocol, ports: [u16; 2]) -> bool {
        self.reputation.iter().all(|test| test.matches(src, dst)) &&
            self.ip_protocols.as_ref().is_none_or(|s| s.contains(proto.number())) &&
            !self.arp && !self.ether && self.ipv6.is_none_or(|v| v == src.is_ipv6()) &&
            self.endpoints_match(src, dst, ports)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn dotted_netmasks_require_contiguous_bits() {
        let vars = super::Variables::new();
        let subnet = super::Endpoint::parse("203.0.113.17/255.255.255.0", "any", &vars).unwrap();
        assert!(subnet.matches("203.0.113.1".parse().unwrap(), 80));
        assert!(!subnet.matches("203.0.112.1".parse().unwrap(), 80));
        assert!(super::Endpoint::parse("203.0.113.0/255.0.255.0", "any", &vars).is_err());
    }

    use super::*;

    #[test]
    fn nested_groups_and_exclusions() {
        let vars = [("vars.address-groups.HOME_NET".into(), "[192.0.2.0/24,!192.0.2.1]".into()),
            ("vars.port-groups.SERVICE".into(), "[53, 8000:8080, !8079]".into())].into();
        let h = Header::parse("udp $HOME_NET any <> [::1, 203.0.113.1] $SERVICE", &vars).unwrap();
        assert!(h.src.matches("192.0.2.2".parse().unwrap(), 0));
        assert!(!h.src.matches("192.0.2.1".parse().unwrap(), 0));
        assert!(h.dst.matches("::1".parse().unwrap(), 8080));
        assert!(!h.dst.matches("::1".parse().unwrap(), 8079));
        assert!(!h.dst.matches("::1".parse().unwrap(), 8081));
    }

    #[test]
    fn icmp_covers_both_address_families() {
        let v4 = "192.0.2.1".parse().unwrap();
        let v6 = "2001:db8::1".parse().unwrap();
        for (name, ipv4, ipv6) in [("icmp", true, true), ("icmpv4", true, false), ("icmpv6", false, true)] {
            let h = Header::parse(&format!("{name} any any -> any any"), &Variables::new()).unwrap();
            assert_eq!(h.matches_tuple(v4, v4, Protocol::Icmp, [0; 2]), ipv4);
            assert_eq!(h.matches_tuple(v6, v6, Protocol::Icmp6, [0; 2]), ipv6);
            assert!(!h.matches_tuple(v6, v6, Protocol::Udp, [0; 2]));
        }
    }

    #[test]
    fn invalid_headers() {
        let vars = [("vars.port-groups.LOOP".into(), "$LOOP".into())].into();
        for port in ["65536", "50:20", "$LOOP", "$MISSING", "[1,,2]", "[]"] {
            assert!(Header::parse(&format!("tcp any any -> any {port}"), &vars).is_err());
        }
    }
}
