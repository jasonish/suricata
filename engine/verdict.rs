//! Pending changes for a single inline packet. Detection sees normalized TCP
//! bytes before any rule replacements. Commit successful content edits in reverse priority order.
use crate::decode::{Packet, Protocol};
use anyhow::{ensure, Context, Result};

/// Direction selected by an active reject action, relative to the
/// matching packet. A later packet on a dropped flow has no new reject.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Reject { Source, Destination, Both }

impl Reject {
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "reject" | "rejectsrc" => Some(Self::Source),
            "rejectdst" => Some(Self::Destination),
            "rejectboth" => Some(Self::Both),
            _ => None,
        }
    }

    pub fn analysis(self) -> &'static str {
        match self {
            Self::Source => "reject",
            Self::Destination => "reject_dst",
            Self::Both => "reject_both",
        }
    }

    pub fn event(self, proto: Protocol, inline: bool) -> serde_json::Value {
        let target = match self {
            Self::Source => "to_client",
            Self::Destination => "to_server",
            Self::Both => "both",
        };
        let response: &[&str] = if proto == Protocol::Tcp { &["tcp-reset"] }
            else if proto == Protocol::Udp || proto.is_icmp() { &["icmp-prohib"] } else { &[] };
        serde_json::json!({"action":if inline { "drop" } else { "alert" },
            "reject_target":target, "reject":response})
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Mark {
    value: u32,
    mask: u32,
}

impl Mark {
    pub fn parse(arg: &str) -> Result<Self> {
        fn number(raw: &str) -> Result<u32> {
            let (s, radix) = match raw.strip_prefix("0x") {
                Some(s) => (s, 16),
                None if raw.starts_with('0') => (raw, 8),
                None => (raw, 10),
            };
            ensure!(!s.starts_with('+'), "invalid mark");
            Ok(u32::from_str_radix(s, radix)?)
        }
        let (value, mask) = arg.split_once('/').context("expected a packet mark and mask")?;
        Ok(Self { value: number(value)?, mask: number(mask)? })
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn new(value: u32, mask: u32) -> Self { Self { value, mask } }

    pub fn bits(self) -> (u32, u32) { (self.value, self.mask) }

    pub fn apply(self, old: u32) -> u32 {
        (self.value & self.mask) | (old & !self.mask)
    }

    pub fn combine(&mut self, next: Self) {
        self.value = next.apply(self.value);
        self.mask |= next.mask;
    }

    pub fn active(self) -> bool { self.mask != 0 }
}

/// The dispatcher can inspect fragments before passing a reassembled
/// packet to a flow owner. Combine their actions into one queue verdict.
#[derive(Default)]
pub struct Pending {
    #[cfg(target_os = "linux")]
    pub queue: Option<crate::nfq::Ticket>,
    #[cfg(target_os = "linux")]
    pub copy: Option<crate::source::forward::Ticket>,
    pub blocked: bool,
    pub mark: Mark,
    pub bypass: bool,
}

impl Pending {
    #[cfg(target_os = "linux")]
    pub fn capture(&mut self, interface: &crate::source::Interface, frame: &[u8], truncated: bool) {
        // Never put a partial link frame on the other wire.
        if truncated || frame.len() < 14 { return }
        if let Some(pair) = &interface.forward {
            self.copy = Some(crate::source::forward::Ticket { port: pair.peer.clone(), frame: frame.into() });
        }
    }

    pub fn finish(&mut self, blocked: bool, mark: Mark, data: Option<&[u8]>) -> Result<()> {
        #[cfg(target_os = "linux")]
        if let Some(ticket) = self.copy.take() { ticket.finish(self.blocked || blocked); }
        #[cfg(target_os = "linux")]
        if let Some(mut ticket) = self.queue.take() {
            self.mark.combine(mark);
            ticket.bypass = self.bypass;
            ticket.finish(self.blocked || blocked, self.mark, data)?;
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (blocked, mark, data);
        *self = Self::default();
        Ok(())
    }
}

pub(crate) type Edit = (usize, std::sync::Arc<[u8]>);

pub(crate) fn replace(frame: &[u8], packet: &Packet, edits: &[Edit]) -> Option<Vec<u8>> {
    // NFQUEUE supplies one network-layer packet. Do not use offsets from
    // reassembled payloads or from the inner packet of a tunnel.
    if edits.is_empty() || frame.len() > usize::from(u16::MAX) - 4 ||
        frame.as_ptr() != packet.ip_header.as_ptr() { return None }
    patched(frame, packet, edits)
}

// EVE can also contain capture framing ahead of the network-layer bytes.
pub(crate) fn patched(frame: &[u8], packet: &Packet, edits: &[Edit]) -> Option<Vec<u8>> {
    let check = match packet.proto {
        Protocol::Tcp => 16,
        Protocol::Udp => 6,
        Protocol::Icmp | Protocol::Icmp6 => 2,
        _ => return None,
    };
    let start = (packet.payload.as_ptr() as usize).checked_sub(frame.as_ptr() as usize)?;
    let at = (packet.header.as_ptr() as usize).checked_sub(frame.as_ptr() as usize)?.checked_add(check)?;
    let mut updated = frame.to_vec();
    let payload = updated.get_mut(start..start.checked_add(packet.payload.len())?)?;
    for (offset, data) in edits.iter().rev() {
        payload.get_mut(*offset..offset.checked_add(data.len())?)?.copy_from_slice(data);
    }
    let digest = packet.replacement_checksum(payload, check)?;
    updated.get_mut(at..at + 2)?.copy_from_slice(&digest.to_be_bytes());
    Some(updated)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_verdict_tracks_target_protocol_and_mode() {
        assert_eq!(Reject::parse("reject"), Reject::parse("rejectsrc"));
        assert_eq!(Reject::parse("drop"), None);
        for (name, direction, field) in [("rejectsrc", Reject::Source, "to_client"),
                ("rejectdst", Reject::Destination, "to_server"), ("rejectboth", Reject::Both, "both")] {
            assert_eq!(Reject::parse(name), Some(direction));
            let event = direction.event(Protocol::Tcp, false);
            assert_eq!(event["action"], "alert");
            assert_eq!(event["reject_target"], field);
            assert_eq!(event["reject"][0], "tcp-reset");
            for proto in [Protocol::Udp, Protocol::Icmp, Protocol::Icmp6] {
                let event = direction.event(proto, true);
                assert_eq!(event["action"], "drop");
                assert_eq!(event["reject_target"], field);
                assert_eq!(event["reject"][0], "icmp-prohib");
            }
        }
        assert_eq!(Reject::Both.min(Reject::Destination), Reject::Destination);
        assert_eq!(Reject::Destination.min(Reject::Source), Reject::Source);
    }

    #[test]
    fn masked_changes_preserve_unrelated_bits() {
        let mut mark = Mark::parse("1/1").unwrap();
        assert_eq!(mark.apply(4), 5);
        mark.combine(Mark::parse("0x10/0xff").unwrap());
        assert_eq!(mark.apply(0x1234), 0x1210);
        assert!(Mark::parse("4").is_err());
        assert!(Mark::parse("0x1g/0xff").is_err());
        assert!(Mark::parse("1/4294967296").is_err());
        assert!(!Mark::parse("7/0").unwrap().active());
    }

    #[test]
    fn tcp_edits_recompute_ipv6_transport_checksum() {
        let mut frame = vec![0; 64];
        frame[0] = 0x60;
        frame[5] = 24;
        frame[6] = 6;
        frame[7] = 64;
        frame[23] = 1;
        frame[39] = 1;
        frame[52] = 0x50;
        frame[56] = 0x12;
        frame[57] = 0x34;
        frame[60..].copy_from_slice(b"blue");
        let packet = Packet::decode(229, &frame, false).unwrap();
        let edited = replace(&frame, &packet, &[(0, b"****".as_slice().into())]).unwrap();
        assert_eq!(&edited[60..], b"****");
        assert!(Packet::decode(229, &edited, true).unwrap().transport_checksum());
    }

    #[test]
    fn datagram_edits_preserve_length_priority_and_checksum() {
        let mut frame = vec![0; 33];
        frame[0] = 0x45;
        frame[3] = 33;
        frame[8] = 64;
        frame[9] = 17;
        frame[12..20].copy_from_slice(&[127,0,0,1,127,0,0,1]);
        frame[25] = 13;
        frame[28..].copy_from_slice(b"start");
        let packet = Packet::decode(228, &frame, false).unwrap();
        let changes = [(1, b"***".as_slice().into()), (0, b"abcde".as_slice().into())];
        let edited = replace(&frame, &packet, &changes).unwrap();
        let checked = Packet::decode(228, &edited, false).unwrap();
        assert_eq!(checked.payload, b"a***e");
        assert!(checked.transport_checksum());
        assert_eq!(packet.payload, b"start");
        assert!(replace(&frame, &packet, &[(4, b"xx".as_slice().into())]).is_none());
    }
}
