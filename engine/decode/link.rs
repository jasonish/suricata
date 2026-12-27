//! Bounded, iterative link-layer decoding. Nested Ethernet and service
//! headers consume the same layer budget as the initial link header.
use super::{split, word, Context, Result};

#[derive(Clone, Debug, Default, PartialEq, serde::Serialize)]
pub(crate) struct Counters {
    #[serde(skip)]
    pub nested_ethernet: u64,
    pub raw: u64,
    pub null: u64,
    pub ppp: u64,
    pub ieee8021ah: u64,
    pub vlan: u64,
    pub vlan_qinq: u64,
    pub vlan_qinqinq: u64,
    pub chdlc: u64,
    pub pppoe: u64,
    pub sll: u64,
    pub sll2: u64,
    pub etag: u64,
    pub vntag: u64,
    pub mpls: u64,
    pub nsh: u64,
    pub gre: u64,
    pub erspan: u64,
    pub ipv4: u64,
    pub ipv6: u64,
    #[serde(skip)]
    pub ip_tunnels: [u64; 4],
    pub unknown_ethertype: u64,
    pub too_many_layers: u64,
}

impl Counters {
    pub fn merge(&mut self, other: Self) {
        self.nested_ethernet += other.nested_ethernet;
        self.raw += other.raw;
        self.null += other.null;
        self.ppp += other.ppp;
        self.ieee8021ah += other.ieee8021ah;
        self.vlan += other.vlan;
        self.vlan_qinq += other.vlan_qinq;
        self.vlan_qinqinq += other.vlan_qinqinq;
        self.chdlc += other.chdlc;
        self.pppoe += other.pppoe;
        self.sll += other.sll;
        self.sll2 += other.sll2;
        self.etag += other.etag;
        self.vntag += other.vntag;
        self.mpls += other.mpls;
        self.nsh += other.nsh;
        self.gre += other.gre;
        self.erspan += other.erspan;
        self.ipv4 += other.ipv4;
        self.ipv6 += other.ipv6;
        for (total, n) in self.ip_tunnels.iter_mut().zip(other.ip_tunnels) { *total += n; }
        self.unknown_ethertype += other.unknown_ethertype;
        self.too_many_layers += other.too_many_layers;
    }
}

pub(super) struct Layers<'a> {
    pub counters: &'a mut Counters,
    pub(super) remaining: u8,
    initial: bool,
}

fn header(link: u32, frame: &[u8]) -> Result<(u16, &[u8])> {
    let header = match link {
        0 | 108 => {
            let (h, rest) = split(frame, 4, "ltnull.pkt_too_small")?;
            let family = u32::from_be_bytes(h.try_into().unwrap());
            let family = if link == 0 && family > 255 { family.swap_bytes() } else { family };
            match family {
                2 => (0x0800, rest),
                10 | 23 | 24 | 26 | 28 | 30 => (0x86dd, rest),
                _ => return Err("ltnull.unsupported_type"),
            }
        }
        1 => {
            let (h, d) = split(frame, 14, "ethernet.pkt_too_small")?;
            (word(&h[12..]), d)
        }
        9 => super::ppp::raw(frame)?,
        104 => {
            let (h, d) = split(frame, 4, "chdlc.pkt_too_small")?;
            (word(&h[2..]), d)
        }
        113 => {
            let (h, d) = split(frame, 16, "sll.pkt_too_small")?;
            (word(&h[14..]), d)
        }
        276 => {
            let (h, d) = split(frame, 20, "sll2.pkt_too_small")?;
            (word(h), d)
        }
        228 => (0x0800, frame),
        229 => (0x86dd, frame),
        101 => match frame.first().map(|v| v >> 4) {
            Some(4) => (0x0800, frame),
            Some(6) => (0x86dd, frame),
            _ => return Err("ipraw.invalid_ip_version"),
        },
        _ => return Err("unsupported.link"),
    };
    Ok(header)
}

impl<'a> Layers<'a> {
    pub fn new(limit: u8, counters: &'a mut Counters) -> Self {
        Self { counters, remaining: limit, initial: true }
    }

    pub fn advance(&mut self) -> Result<()> {
        self.remaining = self.remaining.saturating_sub(1);
        if self.remaining == 0 {
            self.counters.too_many_layers += 1;
            return Err("too_many_layers");
        }
        Ok(())
    }

    fn ethernet<'b>(&mut self, frame: &'b [u8]) -> Result<(u16, &'b [u8])> {
        self.counters.nested_ethernet += 1;
        self.advance()?;
        header(1, frame)
    }

    pub fn decode<'b>(&mut self, link: u32, frame: &'b [u8]) -> Result<(Context, u16, &'b [u8])> {
        match link {
            1 if !self.initial => self.counters.nested_ethernet += 1,
            0 | 108 => self.counters.null += 1,
            9 => self.counters.ppp += 1,
            101 if self.initial => self.counters.raw += 1,
            104 => self.counters.chdlc += 1,
            113 => self.counters.sll += 1,
            276 => self.counters.sll2 += 1,
            _ => {}
        }
        self.initial = false;
        if !matches!(link, 101 | 228 | 229) { self.advance()?; }
        let (mut kind, mut data) = header(link, frame)?;
        let mut unknown = None;
        let mut context = Context::default();
        loop {
            (kind, data) = match kind {
                0x8100 | 0x88a8 | 0x9100 | 0x9200 | 0x9300 => {
                    unknown = Some("vlan.unknown_type");
                    match context.depth {
                        0 => self.counters.vlan += 1,
                        1 => self.counters.vlan_qinq += 1,
                        2 => self.counters.vlan_qinqinq += 1,
                        _ => {}
                    }
                    self.advance()?;
                    let (tag, rest) = split(data, 4, "vlan.header_too_small")?;
                    *context.tags.get_mut(context.depth).ok_or("vlan.too_many_layers")? = word(tag) & 0xfff;
                    context.depth += 1;
                    (word(&tag[2..]), rest)
                }
                0x88e7 => {
                    self.counters.ieee8021ah += 1;
                    self.advance()?;
                    let (tag, rest) = split(data, 18, "ieee8021ah.header_too_small")?;
                    unknown = None;
                    (word(&tag[16..]), rest)
                }
                0x8903 => {
                    unknown = None;
                    if data.len() < 16 { return Err("dce.pkt_too_small") }
                    self.ethernet(&data[2..])?
                }
                0x893f | 0x8926 => {
                    let (len, error) = if kind == 0x893f {
                        unknown = Some("etag.unknown_type");
                        self.counters.etag += 1;
                        (8, "etag.header_too_small")
                    } else {
                        unknown = Some("vntag.unknown_type");
                        self.counters.vntag += 1;
                        (6, "vntag.header_too_small")
                    };
                    self.advance()?;
                    let (tag, rest) = split(data, len, error)?;
                    (word(&tag[len - 2..]), rest)
                }
                0x8847 | 0x8848 => self.mpls(data)?,
                0x894f => self.nsh(data)?,
                0x0800 | 0x86dd | 0x0806 => break,
                0x8863 | 0x8864 => {
                    self.counters.pppoe += 1;
                    // Leave diagnostics on the original envelope for
                    // Wire::events, even when the payload has no IP tuple.
                    let Ok(Some((ip_type, ip))) = super::ppp::ethernet(kind, data) else { break };
                    self.advance()?;
                    self.advance()?;
                    (ip_type, ip)
                }
                _ => {
                    if let Some(name) = unknown { return Err(name) }
                    self.counters.unknown_ethertype += 1;
                    break
                }
            };
        }
        Ok((context, kind, data))
    }

    fn mpls<'b>(&mut self, mut data: &'b [u8]) -> Result<(u16, &'b [u8])> {
        self.counters.mpls += 1;
        self.advance()?;
        let label = loop {
            let (tag, rest) = split(data, 4, "mpls.header_too_small")?;
            data = rest;
            if tag[2] & 1 != 0 { break u32::from_be_bytes(tag.try_into().unwrap()) >> 12 }
        };
        match label {
            0 => return Ok((0x0800, data)),
            1 => return Err("mpls.bad_label_router_alert"),
            2 => return Ok((0x86dd, data)),
            3 => return Err("mpls.bad_label_implicit_null"),
            4..=14 => return Err("mpls.bad_label_reserved"),
            _ => {}
        }
        if data.len() < 4 { return Err("mpls.pkt_too_small") }
        match data[0] >> 4 {
            4 => Ok((0x0800, data)),
            6 => Ok((0x86dd, data)),
            0 => self.ethernet(&data[4..]),
            _ => Err("mpls.unknown_payload_type"),
        }
    }

    fn nsh<'b>(&mut self, data: &'b [u8]) -> Result<(u16, &'b [u8])> {
        self.counters.nsh += 1;
        self.advance()?;
        let (header, _) = split(data, 8, "nsh.header_too_small")?;
        if header[0] >> 6 != 0 { return Err("nsh.unsupported_version") }
        let size = usize::from(header[1] & 63) * 4;
        if size < 8 || size >= data.len() { return Err("nsh.bad_header_length") }
        match header[2] {
            0 | 15 => return Err("nsh.reserved_type"),
            1 if size != 24 => return Err("nsh.bad_header_length"),
            1 | 2 => {}
            _ => return Err("nsh.unsupported_type"),
        }
        let inner = &data[size..];
        match header[3] {
            1 => Ok((0x0800, inner)),
            2 => Ok((0x86dd, inner)),
            3 => self.ethernet(inner),
            4 => Ok((0x894f, inner)),
            5 => Ok((0x8847, inner)),
            _ => Err("nsh.unknown_payload"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ethernet(kind: u16) -> Vec<u8> {
        let mut frame = vec![0; 12];
        frame.extend(kind.to_be_bytes());
        frame
    }

    #[test]
    fn nested_service_headers_use_one_budget() {
        let mut frame = ethernet(0x894f);
        frame.extend([0, 2, 2, 3, 0, 0, 0, 1]);
        frame.extend(ethernet(0x8847));
        frame.extend([0, 1, 0, 1, 0, 1, 1, 1, 0x45, 0, 0, 20]);
        let mut counts = Counters::default();
        let (_, kind, ip) = Layers::new(5, &mut counts).decode(1, &frame).unwrap();
        assert_eq!((kind, ip), (0x0800, &[0x45, 0, 0, 20][..]));
        assert_eq!(counts, Counters { nested_ethernet: 1, nsh: 1, mpls: 1, ..Default::default() });
        let mut counts = Counters::default();
        assert_eq!(Layers::new(4, &mut counts).decode(1, &frame).unwrap_err(), "too_many_layers");
        assert_eq!(counts.too_many_layers, 1);
    }

    #[test]
    fn service_header_truncation_and_protocol_selection() {
        for (kind, size, error) in [
            (0x8903, 16, "dce.pkt_too_small"), (0x8926, 6, "vntag.header_too_small"),
            (0x893f, 8, "etag.header_too_small"), (0x894f, 8, "nsh.header_too_small"),
            (0x8848, 4, "mpls.header_too_small"),
        ] {
            let mut frame = ethernet(kind);
            frame.resize(14 + size, 0);
            for len in 14..frame.len() {
                let result = Layers::new(16, &mut Counters::default()).decode(1, &frame[..len]);
                assert_eq!(result.unwrap_err(), error);
            }
        }
        let mut frame = ethernet(0x894f);
        frame.extend([0, 2, 1, 1, 0, 0, 0, 1, 0x45]);
        let mut stats = Counters::default();
        assert_eq!(Layers::new(16, &mut stats).decode(1, &frame).unwrap_err(), "nsh.bad_header_length");
        frame[16] = 2;
        assert_eq!(Layers::new(16, &mut stats).decode(1, &frame).unwrap().1, 0x0800);
        assert_eq!(stats.nsh, 2);
    }

    #[test]
    fn outer_and_inner_tags_retain_wire_order() {
        let mut frame = ethernet(0x88a8);
        frame.extend([0, 42, 0x89, 0x26, 0, 0, 0, 1, 0x81, 0, 0, 12, 8, 0]);
        let mut counts = Counters::default();
        let (context, kind, _) = Layers::new(16, &mut counts).decode(1, &frame).unwrap();
        assert_eq!(context.vlan(), &[42, 12]);
        assert_eq!(context.vlan_key(), ([42, 12, 0], 2));
        assert_eq!(context.without_vlan().vlan_key(), ([0; 3], 0));
        assert_eq!(kind, 0x0800);
        assert_eq!(counts.vlan, 1);
        assert_eq!(counts.vlan_qinq, 1);
        assert_eq!(counts.vlan_qinqinq, 0);
        assert_eq!(counts.vntag, 1);
    }
}

#[cfg(test)]
mod legacy;
