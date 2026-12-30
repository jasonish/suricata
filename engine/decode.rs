use crate::icmp;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub enum Protocol {
    // A fragment has an IP protocol number, but no decoded transport header.
    Fragment(u8),
    // A network header with no registered transport decoder. Its protocol
    // number remains available to IP rules, with no application payload.
    Other(u8),
    IpTunnel(u8),
    Icmp,
    Igmp,
    Sctp,
    Tcp,
    Udp,
    Icmp6,
    Gre,
    Esp,
}

impl Protocol {
    pub(crate) fn wants_flow(self) -> bool {
        !matches!(self, Self::Fragment(_) | Self::Other(_) | Self::Gre | Self::Igmp)
    }

    pub fn is_icmp(self) -> bool {
        matches!(self, Self::Icmp | Self::Icmp6)
    }

    pub fn number(self) -> u8 {
        match self { Self::Fragment(proto) | Self::IpTunnel(proto) | Self::Other(proto) => proto, Self::Igmp => 2, Self::Sctp => 132, Self::Tcp => 6, Self::Udp => 17, Self::Icmp => 1, Self::Icmp6 => 58, Self::Esp => 50, Self::Gre => 47 }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Other(n) => crate::ip_protocol::name(n),
            Self::IpTunnel(4) => "IP-in-IP",
            Self::IpTunnel(_) => "IPv6",
            Self::Fragment(n) => match n {
                1 => "ICMP", 2 => "IGMP", 6 => "TCP", 17 => "UDP", 44 => "IPv6-Frag",
                47 => "GRE", 50 => "ESP", 132 => "SCTP", _ => "UNKNOWN",
            },
            Self::Sctp => "SCTP",
            Self::Igmp => "IGMP",
            Self::Esp => "ESP",
            Self::Gre => "GRE",
            Self::Icmp => "ICMP",
            Self::Icmp6 => "IPv6-ICMP",
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct Context {
    pub device: u16,
    tags: [u16; 3],
    depth: usize,
    pub tunnel: Option<(IpAddr, IpAddr)>,
    // Keep the root tuple separate from the immediate encapsulation.
    // GRE can add one more level within the link decoder.
    pub tunnel_depth: u8,
    pub root_proto: u8,
    pub carrier: bool,
    // The wire verdict can differ from the carrier's own rule actions.
    pub child_dropped: bool,
    pub ip_parent_v6: Option<bool>,
    pub gre: Option<Gre>,
    pub tunnel_id: Option<u32>,
    pub tenant_id: Option<u32>,
    pub overlay: Option<crate::overlay::Layer>,
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct Gre {
    pub link: u32,
    pub key: Option<u32>,
    pub erspan: Option<(u8, u16)>,
    pub size: usize,
    // A captured GRE child retains its ERSPAN prefix for packet logging.
    pub link_offset: u8,
}

impl Context {
    pub(crate) fn ethernet<'a>(&self, link: u32, frame: &'a [u8]) -> Option<&'a [u8; 14]> {
        if link != 1 { return None }
        let start = self.gre.map_or(0, |g| usize::from(g.link_offset));
        frame.get(start..)?.first_chunk()
    }

    pub fn recursion(&self) -> u8 {
        self.tunnel_depth.saturating_add(u8::from(self.gre.is_some()))
    }

    pub(crate) fn child(self, src: IpAddr, dst: IpAddr, proto: Protocol,
                        overlay: Option<crate::overlay::Layer>) -> Self {
        let mut child = self;
        if self.tunnel.is_none() {
            child.tunnel = Some((src, dst));
            child.root_proto = proto.number();
        }
        child.tunnel_depth = self.recursion() + 1;
        child.gre = None;
        child.ip_parent_v6 = overlay.is_none().then_some(src.is_ipv6());
        if let Some(mut layer) = overlay {
            if let Some(root) = self.overlay {
                layer.ports = root.ports;
                layer.vxlan_vni = root.vxlan_vni.or(layer.vxlan_vni);
            }
            child.overlay = Some(layer);
            child = child.without_vlan();
        }
        child
    }

    pub(crate) fn inherit(&mut self, mut parent: Self) {
        if parent.ip_parent_v6.is_none() || self.gre.is_some() {
            // A decoded Ethernet header belongs to this packet.
            parent.tags = self.tags;
            parent.depth = self.depth;
        }
        parent.gre = self.gre;
        *self = parent;
    }

    pub fn vlan(&self) -> &[u16] {
        &self.tags[..self.depth]
    }

    pub(crate) fn vlan_key(&self) -> ([u16; 3], u8) {
        (self.tags, self.depth as u8)
    }

    pub fn without_vlan(self) -> Self {
        Self { tags: [0; 3], depth: 0, ..self }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Packet<'a> {
    pub context: Context,
    pub src: IpAddr,
    pub dst: IpAddr,
    pub proto: Protocol,
    pub ports: [u16; 2],
    pub ttl: u8,
    pub sctp: Option<crate::sctp::Chunks>,
    pub ignore_checksum: bool,
    pub ip_header: &'a [u8],
    pub options: &'a [u8],
    // ICMPv6 keeps the complete message here. Its inspection window
    // can end before the last bytes covered by the wire checksum.
    pub header: &'a [u8],
    pub payload: &'a [u8],
}

pub fn word(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([bytes[0], bytes[1]])
}

type Result<T> = std::result::Result<T, &'static str>;

fn split<'a>(data: &'a [u8], n: usize, error: &'static str) -> Result<(&'a [u8], &'a [u8])> {
    data.split_at_checked(n).ok_or(error)
}

mod link;
pub(crate) mod ppp;
pub(crate) use link::Counters as LinkCounters;

pub(crate) fn link_layer(link: u32, frame: &[u8]) -> Result<(Context, u16, &[u8])> {
    link::Layers::new(u8::MAX, &mut LinkCounters::default()).decode(link, frame)
}

pub(crate) fn sum(bytes: &[u8]) -> u32 {
    bytes.chunks(2).map(|p| u32::from(p[0]) * 256 + u32::from(*p.get(1).unwrap_or(&0))).sum()
}

fn valid(total: u32) -> bool { checksum(total) == 0 }

fn option_with_len(mut data: &[u8], code: u8, valid: impl Fn(usize) -> bool) -> Option<&[u8]> {
    while let Some(&kind) = data.first() {
        match kind {
            0 => break,
            1 => data = &data[1..],
            _ => {
                let len = usize::from(*data.get(1)?);
                if len < 2 { return None }
                if kind == code && valid(len) { return data.get(2..len) }
                data = data.get(len..)?;
            }
        }
    }
    None
}

pub(crate) fn tcp_option(data: &[u8], code: u8, size: usize) -> Option<&[u8]> {
    option_with_len(data, code, |len| len == size)
}

/// Return the first nonempty, well-formed SACK option as wire-order pairs.
pub(crate) fn sack_blocks(data: &[u8]) -> &[u8] {
    option_with_len(data, 5, |len| matches!(len, 10 | 18 | 26 | 34)).unwrap_or_default()
}

pub(crate) fn checksum(mut total: u32) -> u16 {
    while total > 0xffff {
        total = (total & 0xffff) + (total >> 16);
    }
    !(total as u16)
}

struct Network<'a> {
    src: IpAddr,
    dst: IpAddr,
    next: u8,
    ttl: u8,
    ip_header: &'a [u8],
    options: &'a [u8],
    data: &'a [u8],
}

fn ipv4(ip: &[u8], verify: bool, quoted: bool) -> Result<Network<'_>> {
    let (base, _) = split(ip, 20, "ipv4.pkt_too_small")?;
    if base[0] >> 4 != 4 {
        return Err("ipv4.wrong_ip_version");
    }
    let offset = usize::from(base[0] & 15) * 4;
    let len = usize::from(word(&base[2..]));
    if offset < 20 { return Err("ipv4.hlen_too_small") }
    if len < offset { return Err("ipv4.iplen_smaller_than_hlen") }
    let (header, _) = split(ip, offset, "ipv4.trunc_pkt")?;
    if word(&base[6..]) & (if quoted { 0x1fff } else { 0x3fff }) != 0 {
        return Err("ipv4.fragment");
    }
    if verify && !valid(sum(header)) {
        return Err("ipv4.invalid_checksum");
    }
    let end = if quoted { len.min(ip.len()) } else { len };
    Ok(Network {
        src: Ipv4Addr::from(<[u8; 4]>::try_from(&base[12..16]).unwrap()).into(),
        dst: Ipv4Addr::from(<[u8; 4]>::try_from(&base[16..20]).unwrap()).into(),
        next: base[9], ip_header: header, ttl: base[8], options: &header[20..],
        data: ip.get(offset..end).ok_or("ipv4.trunc_pkt")?,
    })
}

// ICMP errors can carry only the original base header. Validate its
// addresses and next-header field without requiring the original payload.
pub(crate) fn ipv6_base(ip: &[u8]) -> Result<(IpAddr, IpAddr, u8)> {
    let (h, _) = split(ip, 40, "ipv6.pkt_too_small")?;
    if h[0] >> 4 != 6 { return Err("ipv6.wrong_ip_version") }
    Ok((Ipv6Addr::from(<[u8; 16]>::try_from(&h[8..24]).unwrap()).into(),
        Ipv6Addr::from(<[u8; 16]>::try_from(&h[24..40]).unwrap()).into(), h[6]))
}

fn ipv6(ip: &[u8]) -> Result<Network<'_>> {
    let (src, dst, mut next) = ipv6_base(ip)?;
    let (h, rest) = ip.split_at(40);
    let (mut data, _) = split(rest, usize::from(word(&h[4..])), "ipv6.trunc_pkt")?;
    let mut header_len = h.len();
    while matches!(next, 0 | 43 | 44 | 51 | 60) {
        let (base, _) = split(data, 8, "ipv6.trunc_exthdr")?;
        let len = match next {
            44 if word(&base[2..]) & 0xfff9 != 0 => return Err("ipv6.fragment"),
            44 => 8,
            51 => (usize::from(base[1]) + 2) * 4,
            _ => (usize::from(base[1]) + 1) * 8,
        };
        let (ext, rest) = split(data, len, "ipv6.trunc_exthdr")?;
        // A malformed option is local to this extension. When the next
        // header exists, preserve it for normal transport inspection.
        if matches!(next, 0 | 60) && rest.is_empty() &&
                crate::decoder_events::options(&ext[2..], next == 0, |_| {}) {
            return Err("ipv6.exthdr_invalid_optlen");
        }
        next = base[0];
        header_len += len;
        data = rest;
        // The extension decoder checks the next header prefix before
        // dispatching to the terminal transport.
        if next != 59 && data.len() < 2 { return Err("ipv6.trunc_exthdr") }
    }
    Ok(Network {
        src, dst, next, data, ip_header: &ip[..header_len], ttl: h[7], options: &[],
    })
}

#[derive(Clone, Copy)]
pub struct Teredo {
    ports: crate::overlay::Ports,
}

impl Teredo {
    pub fn load(config: &std::collections::BTreeMap<String, String>) -> anyhow::Result<Self> {
        Ok(Self { ports: crate::overlay::Kind::Teredo.ports(config, false)? })
    }

    // A Teredo client can receive the reply to a tunneled request
    // through a different relay. Keep the service's control traffic
    // with its data even when an indication carries no decodable child.
    pub(crate) fn shared_owner(&self, outer: &Packet) -> bool {
        if outer.proto != Protocol::Udp { return false }
        if !matches!(self.ports, crate::overlay::Ports::Any) {
            return outer.ports.iter().any(|p| self.ports.contains(*p));
        }
        outer.ports.contains(&3544) || Self::datagram(outer).is_some()
    }

    pub fn inner<'a>(&self, outer: &Packet<'a>) -> Option<&'a [u8]> {
        if outer.proto != Protocol::Udp ||
            !outer.ports.iter().any(|p| self.ports.contains(*p)) {
            return None;
        }
        Self::datagram(outer).filter(|ip| ip[7] != 0)
    }

    // A zero-hop indication is part of the relay conversation but
    // does not produce a child packet for inspection.
    fn datagram<'a>(outer: &Packet<'a>) -> Option<&'a [u8]> {
        let mut ip = outer.payload;
        if ip.starts_with(&[0, 0]) { ip = ip.get(8..)?; }
        if ip.len() < 40 || ip[0] >> 4 != 6 { return None }
        let len = usize::from(word(&ip[4..]));
        (ip.len() == len + 40 && (ip[6] != 0 || len >= 8)).then_some(ip)
    }
}

// Validate the complete header before dispatching the tunnel. PPTP stores
// its payload length and call ID in the mandatory key word.
fn gre_fields(data: &[u8]) -> Result<(usize, Option<u32>)> {
    let (base, _) = split(data, 4, "gre.pkt_too_small")?;
    let flags = base[0];
    let version = base[1] & 7;
    let mut len = 4;
    if version == 0 {
        if flags & 7 != 0 { return Err("gre.version0_recur") }
        if base[1] & 0x78 != 0 { return Err("gre.version0_flags") }
        if flags & 0xc0 != 0 { len += 4; }
    } else if version == 1 {
        if flags & 0x80 != 0 { return Err("gre.version1_chksum") }
        if flags & 0x40 != 0 { return Err("gre.version1_route") }
        if flags & 8 != 0 { return Err("gre.version1_ssr") }
        if flags & 7 != 0 { return Err("gre.version1_recur") }
        if base[1] & 0x78 != 0 { return Err("gre.version1_flags") }
        if word(&base[2..]) != 0x880b { return Err("gre.version1_wrong_protocol") }
        if flags & 0x20 == 0 { return Err("gre.version1_no_key") }
    } else { return Err("gre.wrong_version") }

    let key_offset = len;
    if flags & 0x20 != 0 { len += 4; }
    if flags & 0x10 != 0 { len += 4; }
    if version == 1 && base[1] & 0x80 != 0 { len += 4; }
    if len > data.len() {
        return Err(if version == 0 { "gre.version0_hdr_too_big" } else { "gre.version1_hdr_too_big" });
    }
    if flags & 0x40 != 0 {
        loop {
            let entry = data.get(len..len+4).ok_or("gre.version0_malformed_sre_hdr")?;
            len += 4 + usize::from(entry[3]);
            if word(entry) == 0 && entry[3] == 0 { break }
        }
    }
    let key = (flags & 0x20 != 0).then(|| u32::from_be_bytes(data[key_offset..key_offset+4].try_into().unwrap()));
    Ok((len, key))
}

fn gre<'a>(mut context: Context, net: Network<'a>, layers: &mut link::Layers<'_>) -> Result<(Context, u16, &'a [u8], &'a [u8])> {
    layers.counters.gre += 1;
    layers.advance()?;
    let (len, key) = gre_fields(net.data)?;
    let (base, mut inner) = net.data.split_at(len);
    let flags = word(base);
    if flags & 7 == 1 && word(&base[4..]) == 0 { return Err("unsupported.inner_ethertype") }
    let size = inner.len();
    // VLAN tags on the carrier do not belong to a GRE child. ERSPAN
    // and transparent Ethernet may supply their own inner tags below.
    context = context.without_vlan();
    if matches!(word(&base[2..]), 0x88be | 0x22eb) {
        layers.counters.erspan += 1;
        layers.advance()?;
    }
    let erspan = match word(&base[2..]) {
        0x88be if flags & 0x1000 == 0 => Some((1, 0)),
        proto @ (0x88be | 0x22eb) => {
            let version = if proto == 0x88be { 1 } else { 2 };
            let (header, payload) = split(inner, if version == 1 { 8 } else { 12 }, "erspan.header_too_small")?;
            if header[0] >> 4 != version { return Err("erspan.unsupported_version"); }
            let vlan = word(header) & 0xfff;
            if vlan != 0 {
                context.tags[0] = vlan;
                context.depth = 1;
            }
            inner = payload;
            if version == 2 {
                if header[10] & 0x7c != 0 { return Err("erspan.unsupported_encapsulation"); }
                if header[11] & 1 != 0 { inner = split(inner, 8, "erspan.header_too_small")?.1; }
            }
            Some((version + 1, word(&header[2..]) & 0x3ff))
        }
        _ => None,
    };
    let link = match word(&base[2..]) { 0x6558 | 0x88be | 0x22eb => 1, 0x880b => 9, _ => 101 };
    let (kind, ip) = match word(&base[2..]) {
        0x6558 | 0x880b | 0x88be | 0x22eb => {
            if erspan.is_some() && inner.len() < 14 { return Err("erspan.header_too_small") }
            let (tags, kind, ip) = layers.decode(link, inner)?;
            if tags.depth > 0 {
                for &tag in tags.vlan() {
                    *context.tags.get_mut(context.depth).ok_or("vlan.too_many_layers")? = tag;
                    context.depth += 1;
                }
            }
            (kind, ip)
        }
        kind => (kind, inner),
    };
    context.tunnel = Some((net.src, net.dst));
    context.root_proto = 47;
    let link_offset = (size - inner.len()) as u8;
    context.gre = Some(Gre { link, key, size, erspan, link_offset });
    Ok((context, kind, ip, inner))
}

/// If the outer IP packet was complete, reassemble only the encapsulated
/// datagram. A rebuilt maximum-sized IP packet cannot fit back into GRE.
pub(crate) fn fragment_layer(link: u32, frame: &[u8]) -> Result<(Context, u16, &[u8], &[u8])> {
    let (context, kind, ip) = link_layer(crate::pcap::decoder_link(link), frame)?;
    let network = match kind {
        0x0800 => ipv4(ip, false, false),
        0x86dd => ipv6(ip),
        0x0806 => return Ok((context, kind, ip, frame)),
        _ => return Err("defrag.invalid"),
    };
    match network {
        Ok(net) if net.next == 47 => gre(context, net, &mut link::Layers::new(u8::MAX, &mut LinkCounters::default())),
        Err("ipv4.fragment" | "ipv6.fragment") => Ok((context, kind, ip, frame)),
        _ => Err("defrag.invalid"),
    }
}

impl<'a> Packet<'a> {
    pub fn gre_header(link: u32, frame: &'a [u8]) -> Option<Self> {
        let (context, kind, ip) = link_layer(crate::pcap::decoder_link(link), frame).ok()?;
        let net = match kind { 0x0800 => ipv4(ip, false, false), 0x86dd => ipv6(ip), _ => return None }.ok()?;
        if net.next != 47 { return None }
        Some(Self { sctp: None, context, src: net.src, dst: net.dst, proto: Protocol::Gre,
            ignore_checksum: false, ports: [0; 2], ttl: net.ttl, options: net.options, ip_header: net.ip_header,
            header: &[], payload: net.data })
    }

    pub fn decode(link: u32, frame: &'a [u8], verify: bool) -> Result<Self> {
        Self::decode_counted(link, frame, verify, u8::MAX, &mut LinkCounters::default())
    }

    pub fn decode_counted(link: u32, frame: &'a [u8], verify: bool, max_layers: u8, counters: &mut LinkCounters) -> Result<Self> {
        Self::decode_inner(link, frame, verify, &mut link::Layers::new(max_layers, counters), false, false)
    }

    /// Return the IP tunnel envelope to the driver. The child and any
    /// rebuilt datagram share the original frame's remaining layer budget.
    pub fn decode_level(link: u32, frame: &'a [u8], verify: bool, remaining: &mut u8,
            counters: &mut LinkCounters, rebuilt: bool) -> Result<Self> {
        let mut layers = link::Layers::new(*remaining, counters);
        let result = Self::decode_inner(link, frame, verify, &mut layers, true, rebuilt);
        *remaining = layers.remaining;
        result
    }

    fn decode_inner(link: u32, frame: &'a [u8], verify: bool, layers: &mut link::Layers,
            envelope: bool, rebuilt: bool) -> Result<Self> {
        let (mut context, kind, ip) = if rebuilt {
            link_layer(link, frame)?
        } else { layers.decode(link, frame)? };
        layers.advance()?;
        let mut net = match kind {
            0x0800 => ipv4(ip, verify, false)?,
            0x86dd => ipv6(ip)?,
            0x0806 | 0x8863 | 0x8864 => return Err("unsupported.ethertype"),
            _ => return Err("ethernet.unknown_ethertype"),
        };
        if net.next == 47 {
            let outer_is_v4 = net.src.is_ipv4();
            let (tunnel, kind, ip, _) = gre(context, net, layers)?;
            layers.advance()?;
            match kind {
                0x0800 | 0x86dd => {}
                _ if tunnel.gre.is_some_and(|g| g.link == 1) => return Err("ethernet.unknown_ethertype"),
                _ => return Err("unsupported.inner_ethertype"),
            }
            if outer_is_v4 { layers.counters.ipv4 += 1; } else { layers.counters.ipv6 += 1; }
            context = tunnel;
            net = match kind {
                0x0800 => ipv4(ip, verify, false)?,
                0x86dd => ipv6(ip)?,
                _ => return Err("ipv4.unknown_protocol"),
            };
        } else if !envelope && matches!(net.next, 4 | 41) {
            context.tunnel = Some((net.src.min(net.dst), net.src.max(net.dst)));
            net = if net.next == 4 { ipv4(net.data, verify, false)? } else { ipv6(net.data)? };
        }
        if envelope && matches!(net.next, 4 | 41) {
            if net.src.is_ipv6() {
                if let Some(event) = crate::decoder_events::ipv6_tunnel_error(net.next, net.data) {
                    return Err(event)
                }
            }
            return Ok(Self { sctp: None, context, src: net.src, dst: net.dst,
                proto: Protocol::IpTunnel(net.next), ignore_checksum: false, ports: [0; 2],
                ttl: net.ttl, options: net.options, ip_header: net.ip_header,
                header: &[], payload: net.data });
        }
        // TCP, UDP and ICMP do not consume a decoder layer. ESP does.
        if net.next == 50 { layers.advance()?; }
        let Network { src, dst, next, mut data, ttl, options, ip_header } = net;
        let mut sctp = None;
        let (proto, len) = match next {
            2 if src.is_ipv4() => (Protocol::Igmp, crate::igmp::header_len(data)?),
            132 => {
                sctp = Some(crate::sctp::Chunks::decode(data)?);
                (Protocol::Sctp, data.len())
            }
            1 if src.is_ipv4() => (Protocol::Icmp, icmp::header_len(data).ok_or(
                if data.len() < 8 { "icmpv4.pkt_too_small" } else { "icmpv4.ipv4_trunc_pkt" })?),
            58 if src.is_ipv6() => {
                split(data, 8, "icmpv6.pkt_too_small")?;
                (Protocol::Icmp6, 8)
            }
            6 => {
                let (tcp, _) = split(data, 20, "tcp.pkt_too_small")?;
                let len = usize::from(tcp[12] >> 4) * 4;
                if len > data.len() { return Err("tcp.hlen_too_small") }
                if len < 20 { return Err("tcp.invalid_optlen") }
                (Protocol::Tcp, len)
            }
            17 => {
                let (udp, _) = split(data, 8, "udp.hlen_too_small")?;
                let size = usize::from(word(&udp[4..]));
                if size < 8 { return Err("udp.len_invalid") }
                data = data.get(..size).ok_or("udp.pkt_too_small")?;
                (Protocol::Udp, 8)
            }
            50 => {
                split(data, 8, "esp.pkt_too_small")?;
                (Protocol::Esp, 8)
            }
            1 => return Err("ipv6.icmpv4"),
            58 => return Err("ipv4.icmpv6"),
            0 | 2 | 47 => return Err("unsupported.protocol"),
            // No Next Header leaves the IP tuple with protocol 0.
            // Trailing bytes belong to the decoder, not the payload.
            59 if src.is_ipv6() => {
                data = &[];
                (Protocol::Other(0), 0)
            }
            n => {
                data = &[];
                (Protocol::Other(n), 0)
            }
        };
        let ports = if proto.is_icmp() || matches!(proto, Protocol::Esp | Protocol::Igmp | Protocol::Other(_)) { [0; 2] } else { [word(data), word(&data[2..])] };
        let (header, payload) = if proto == Protocol::Icmp6 {
            (data, crate::icmp::v6_payload(data))
        } else { data.split_at(len) };
        let payload = sctp.as_ref().and_then(|chunks| chunks.bodies(header).next()).unwrap_or(payload);
        let packet = Self { ignore_checksum: false, context, src, dst, proto, ports, ttl, options, ip_header, header, payload, sctp };
        if verify && !matches!(proto, Protocol::Esp | Protocol::Sctp | Protocol::Igmp | Protocol::Other(_)) {
            let omitted = proto == Protocol::Udp && word(&header[6..]) == 0;
            if (omitted && src.is_ipv6()) || (!omitted && !packet.transport_checksum()) {
                return Err("transport.invalid_checksum");
            }
        }
        Ok(packet)
    }

    pub(crate) fn transport_header(&self) -> &'a [u8] {
        if self.proto == Protocol::Icmp6 { &self.header[..8] } else { self.header }
    }

    pub fn ipv4_checksum(&self) -> bool {
        valid(sum(self.ip_header))
    }

    fn transport_sum(&self, payload: &[u8]) -> Option<u32> {
        let pseudo = match (self.src, self.dst) {
            _ if matches!(self.proto, Protocol::Icmp | Protocol::Igmp) => 0,
            (IpAddr::V4(src), IpAddr::V4(dst)) => sum(&src.octets()) + sum(&dst.octets()),
            (IpAddr::V6(src), IpAddr::V6(dst)) => sum(&src.octets()) + sum(&dst.octets()),
            _ => return None,
        };
        if self.proto == Protocol::Icmp6 {
            // The old and new windows are even-aligned and equal in
            // length, so a trailing odd byte keeps its unseen neighbor.
            let mut data = sum(self.header);
            let old = crate::icmp::v6_payload(self.header);
            if !std::ptr::eq(old, payload) { data = data - sum(old) + sum(payload); }
            return Some(data + pseudo + self.header.len() as u32 + u32::from(self.proto.number()))
        }
        let extra = if matches!(self.proto, Protocol::Icmp | Protocol::Igmp) { 0 } else {
            (self.header.len() + self.payload.len()) as u32 + u32::from(self.proto.number())
        };
        Some(sum(self.header) + sum(payload) + pseudo + extra)
    }

    // Only TCP stream admission contributes to pcap's invalid checksum
    // count. Header and other transport checksums are separate rule tests.
    pub(crate) fn invalid_tcp_checksum(&self) -> bool {
        self.proto == Protocol::Tcp && !self.transport_checksum()
    }

    pub fn transport_checksum(&self) -> bool {
        self.transport_sum(self.payload).is_some_and(valid)
    }

    pub(crate) fn replacement_checksum(&self, payload: &[u8], offset: usize) -> Option<u16> {
        let old = u16::from_be_bytes(self.header.get(offset..offset + 2)?.try_into().ok()?);
        let checksum = checksum(self.transport_sum(payload)? - u32::from(old));
        Some(if self.proto == Protocol::Udp && checksum == 0 { 0xffff } else { checksum })
    }

    pub fn invalid_option_length(&self) -> bool {
        !self.options.is_empty() && crate::decoder_events::ipv4_options(self.options, |_| {})
    }

    pub fn spi(&self) -> Option<u32> {
        (self.proto == Protocol::Esp).then(|| u32::from_be_bytes(self.header[..4].try_into().unwrap()))
    }

    pub fn is_ipv4_error(&self) -> bool {
        self.proto == Protocol::Icmp && matches!(self.header[0], 3..=5 | 11 | 12)
    }

    pub fn is_error(&self) -> bool {
        self.is_ipv4_error() || (self.proto == Protocol::Icmp6 && self.header[0] < 128)
    }

    // Other ICMPv4 errors can contain a valid quoted transport header
    // for decoder diagnostics without belonging to that flow.
    pub(crate) fn flow_quote(&self) -> Result<Option<Self>> {
        if self.proto == Protocol::Icmp && self.header[0] == 3 {
            self.quoted_transport()
        } else {
            Ok(None)
        }
    }

    pub fn quoted_transport(&self) -> Result<Option<Self>> {
        if !self.is_ipv4_error() {
            return Ok(None);
        }
        let Ok(net) = ipv4(self.payload, false, true) else { return Ok(None) };
        if self.dst != net.src {
            return Err("icmpv4.ipv4_emb_addr_mismatch");
        }
        let proto = match net.next {
            6 => Protocol::Tcp,
            17 => Protocol::Udp,
            _ => return Ok(None),
        };
        let Some(header) = net.data.get(..4) else { return Ok(None) };
        Ok(Some(Self {
            sctp: None, ignore_checksum: self.ignore_checksum, context: self.context, src: net.src, dst: net.dst, proto, ip_header: net.ip_header, ttl: net.ttl, options: net.options,
            ports: [word(header), word(&header[2..])], header, payload: &[],
        }))
    }
}

pub(crate) const CHECKSUM_SAMPLE: u64 = 1000;

// The file reader makes one decision before decoding packet 1,000.
// Use the capture count as denominator, including undecodable records.
pub(crate) struct ChecksumSample {
    active: bool,
    failures: u64,
}

impl ChecksumSample {
    pub fn new(active: bool) -> Self { Self { active, failures: 0 } }

    pub fn active(&self) -> bool { self.active }

    pub fn failures(&self) -> u64 { self.failures }

    pub fn validate(&mut self, number: u64, previous: bool) -> bool {
        if !self.active || number != CHECKSUM_SAMPLE { return previous }
        self.active = false;
        previous && self.failures <= 100
    }

    pub fn record_failure(&mut self) {
        if self.active { self.failures += 1; }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_decision_is_once_per_capture() {
        for count in [0, 100, 101, 999] {
            let mut sample = ChecksumSample::new(true);
            for _ in 0..count { sample.record_failure(); }
            assert!(sample.validate(999, true));
            let decision = sample.validate(1000, true);
            assert_eq!(decision, count <= 100);
            assert_eq!(sample.validate(1001, decision), decision);
            assert!(!sample.active());
        }
    }

    #[test]
    fn teredo_origin_length_and_port_filter() {
        let mut data = [0; 96];
        data[0] = 0x60;
        data[5] = 56;
        data[6] = 17;
        data[40..48].copy_from_slice(&[0, 53, 0, 1, 0, 56, 0, 0]);
        data[56] = 0x60;
        data[62] = 59;
        data[63] = 1;
        let decoder = Teredo::load(&[("decoder.teredo.ports".into(), "[3544, 53]".into())].into()).unwrap();
        fn decode(data: &[u8]) -> Packet<'_> { Packet::decode(229, data, false).unwrap() }
        assert_eq!(decoder.inner(&decode(&data)), Some(&data[56..]));
        data[61] = 1;
        assert!(decoder.inner(&decode(&data)).is_none());
        assert!(decoder.shared_owner(&decode(&data)));
        let any = Teredo::load(&Default::default()).unwrap();
        assert!(!any.shared_owner(&decode(&data)));
        data[40..42].copy_from_slice(&3544u16.to_be_bytes());
        assert!(any.shared_owner(&decode(&data)));
        data[40..42].copy_from_slice(&53u16.to_be_bytes());
        data[61] = 0;
        data[63] = 0;
        assert!(decoder.inner(&decode(&data)).is_none());
        assert!(any.shared_owner(&decode(&data)));
        assert!(any.inner(&decode(&data)).is_none());
        data[63] = 1;
        data[41] = 54;
        assert!(decoder.inner(&decode(&data)).is_none());
        assert!(!decoder.shared_owner(&decode(&data)));
        assert!(any.shared_owner(&decode(&data)));
    }

    #[test]
    fn gre_header_variants() {
        assert_eq!(gre_fields(&[0; 3]), Err("gre.pkt_too_small"));
        assert_eq!(gre_fields(&[0, 2, 8, 0]), Err("gre.wrong_version"));
        assert_eq!(gre_fields(&[0x40, 0, 8, 0, 0, 0, 0, 0, 0, 1, 0, 4]),
            Err("gre.version0_malformed_sre_hdr"));
        assert_eq!(gre_fields(&[0x40, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0]), Ok((12, None)));
        assert_eq!(gre_fields(&[0xc0, 1, 0, 0]), Err("gre.version1_chksum"));
        assert_eq!(gre_fields(&[0, 1, 0x88, 0x0b]), Err("gre.version1_no_key"));
        assert_eq!(gre_fields(&[0x20, 0x81, 0x88, 0x0b, 0, 1, 0, 7]), Err("gre.version1_hdr_too_big"));
        assert_eq!(gre_fields(&[0x20, 0x81, 0x88, 0x0b, 0, 1, 0, 7, 0, 0, 0, 0]), Ok((12, Some(65543))));
    }

    #[test]
    fn ipv6_no_next_header_ends_inspection() {
        let mut ip = [0; 48];
        ip[0] = 0x60;
        ip[5] = 8;
        ip[6] = 59;
        ip[40] = 17;
        let p = Packet::decode(229, &ip, false).unwrap();
        assert_eq!(p.proto, Protocol::Other(0));
        assert!(p.header.is_empty() && p.payload.is_empty());
    }

    #[test]
    fn ipv6_udp_with_destination_options() {
        let mut ip = [0; 57];
        ip[0] = 0x60;
        ip[5] = 17;
        ip[6] = 60;
        ip[40] = 17;
        ip[48..].copy_from_slice(&[0x12, 0x34, 0, 53, 0, 9, 0, 0, 42]);
        assert!(Packet::decode(229, &ip, true).is_err());
        let checksum = !(sum(&ip[48..]) + 9 + 17) as u16;
        ip[54..56].copy_from_slice(&checksum.to_be_bytes());
        let p = Packet::decode(229, &ip, true).unwrap();
        assert_eq!(p.ports, [0x1234, 53]);
        assert_eq!(p.payload, [42]);
        for end in 0..ip.len() {
            assert!(Packet::decode(101, &ip[..end], false).is_err());
        }
        ip[56] ^= 1;
        assert!(Packet::decode(229, &ip, true).is_err());
    }

    #[test]
    fn keyed_gre_with_sequence_and_vlan() {
        let mut ip = [0u8; 78];
        ip[0] = 0x45;
        ip[3] = 78;
        ip[9] = 47;
        ip[20] = 0x30;
        ip[22..24].copy_from_slice(&0x6558u16.to_be_bytes());
        ip[27] = 17;
        ip[44..50].copy_from_slice(&[0x81, 0, 0, 4, 8, 0]);
        ip[50] = 0x45;
        ip[53] = 28;
        ip[59] = 17;
        ip[75] = 8;
        let p = Packet::decode(228, &ip, false).unwrap();
        assert_eq!(p.context.vlan(), &[4]);
        assert_eq!(p.context.gre, Some(Gre { link: 1, erspan: None, key: Some(17), size: 46, link_offset: 0 }));
        assert_eq!(p.proto, Protocol::Udp);
        ip[3] = 27;
        assert_eq!(Packet::decode(228, &ip, false).unwrap_err(), "gre.version0_hdr_too_big");
    }

    #[test]
    fn ip_tunnel_preserves_outer_endpoints() {
        let mut ip = [0; 48];
        ip[0] = 0x45;
        ip[3] = 48;
        ip[9] = 4;
        ip[15] = 1;
        ip[19] = 2;
        ip[20] = 0x45;
        ip[23] = 28;
        ip[29] = 17;
        ip[45] = 8;
        let p = Packet::decode(228, &ip, false).unwrap();
        assert_eq!(p.context.tunnel, Some(([0, 0, 0, 1].into(), [0, 0, 0, 2].into())));
        assert_eq!(p.proto, Protocol::Udp);
    }
}

#[cfg(test)]
mod legacy;
