//! Synthetic TCP packets for flow expiry and protocol changes. The flow
//! timeout worker keeps the capture datalink metadata. A detect/log flush
//! uses DLT_RAW with the parent packet timestamp and an ACK header.
use super::{packet_info, Flow};
use crate::decode::{checksum, sum};
use std::net::IpAddr;

pub(super) fn log(event: &mut serde_json::Value, flow: &Flow, reverse: bool) {
    let mut buf = [0; 60];
    if let Some(bytes) = frame(&mut buf, flow, reverse, false) {
        let len = bytes.len();
        packet_info(event, flow.link, logged(&mut buf[..len], false));
    }
}

pub(super) fn flush(event: &mut serde_json::Value, flow: &Flow, reverse: bool) {
    let mut buf = [0; 60];
    if let Some(bytes) = frame(&mut buf, flow, reverse, true) {
        let len = bytes.len();
        packet_info(event, 101, logged(&mut buf[..len], true));
    }
}

// Both workers clear the IPv6 flow word. FlowPseudoPacketSetup
// also uses the IPv4 checksum helper. Keep the synthetic packet
// decodable until only its log representation is needed.
pub(crate) fn logged(buf: &mut [u8], change: bool) -> &[u8] {
    if buf.len() == 60 {
        buf[0] = 0;
        if !change {
            buf[56..58].fill(0);
            let digest = checksum(sum(&buf[8..16]) + 6 + 20 + sum(&buf[40..]));
            buf[56..58].copy_from_slice(&digest.to_be_bytes());
        }
    }
    buf
}

pub(crate) fn frame<'a>(buf: &'a mut [u8; 60], flow: &Flow, reverse: bool, change: bool) -> Option<&'a [u8]> {
    let dir = usize::from(reverse);
    // Both flush paths index ports on the original flow tuple. The
    // timeout worker uses the reoriented IP pair after a server-first
    // pickup, while a detect/log flush also uses the original IP pair.
    let ports = dir ^ usize::from(flow.session.reversed_tuple);
    let ip_reverse = if change { ports != 0 } else { reverse };
    let (src, dst) = if ip_reverse { (flow.dst, flow.src) } else { (flow.src, flow.dst) };
    let (seq, ack) = if change {
        let (seq, ack) = flush_numbers(flow, dir);
        (seq, Some(ack))
    } else {
        // A pure ACK can carry a sender position beyond the
        // captured data. Preserve that position independently of
        // how far the other side has acknowledged the missing data.
        let sender = &flow.progress[dir];
        let mut seq = sender.sender_position().unwrap_or_default();
        if sender.wire_next() == Some(seq) {
            if let Some(ack) = flow.progress[1 - dir].last_ack() {
                if ack.wrapping_sub(seq) as i32 > 0 { seq = ack; }
            }
        }
        (seq, None)
    };
    encode(buf, src, dst, flow.ports[ports], flow.ports[1 - ports], seq, ack)
}

pub(super) fn flush_numbers(flow: &Flow, dir: usize) -> (u32, u32) {
    let mut seq = flow.progress[dir].sender_position().unwrap_or_default();
    // Sequence accounting for stream_size excludes the FIN. Its
    // acknowledgement advances the next sequence by one.
    if flow.flags[dir] & 1 != 0 && flow.progress[1 - dir].last_ack() == Some(seq.wrapping_add(1)) {
        seq = seq.wrapping_add(1);
    }
    (seq, flow.progress[dir].last_ack().unwrap_or_default())
}

fn encode(buf: &mut [u8; 60], src: IpAddr, dst: IpAddr, sport: u16, dport: u16,
    seq: u32, flush_ack: Option<u32>) -> Option<&[u8]> {
    let (len, addresses) = match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            buf[0] = 0x45;
            buf[3] = 40;
            buf[8] = 64;
            buf[9] = 6;
            buf[12..16].copy_from_slice(&src.octets());
            buf[16..20].copy_from_slice(&dst.octets());
            if flush_ack.is_none() {
                let digest = checksum(sum(&buf[..20]));
                buf[10..12].copy_from_slice(&digest.to_be_bytes());
            }
            (20, 12)
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            buf[0] = 0x60;
            buf[5] = 20;
            buf[6] = 6;
            buf[7] = 64;
            buf[8..24].copy_from_slice(&src.octets());
            buf[24..40].copy_from_slice(&dst.octets());
            (40, 8)
        }
        _ => return None,
    };
    let pseudo = sum(&buf[addresses..len]) + 6 + 20;
    let tcp = &mut buf[len..len + 20];
    tcp[..2].copy_from_slice(&sport.to_be_bytes());
    tcp[2..4].copy_from_slice(&dport.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[12] = 0x50;
    // FlowPseudoPacketSetup writes the synthetic window in host byte order.
    tcp[14..16].copy_from_slice(&10u16.to_ne_bytes());
    if let Some(ack) = flush_ack {
        tcp[8..12].copy_from_slice(&ack.to_be_bytes());
        tcp[13] = 0x10;
    } else {
        let digest = checksum(pseudo + sum(tcp));
        tcp[16..18].copy_from_slice(&digest.to_be_bytes());
    }
    Some(&buf[..len + 20])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_change_uses_ack_and_empty_checksums() {
        let mut buf = [0; 60];
        let frame = encode(&mut buf, "192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap(),
            12345, 80, 3, Some(9)).unwrap();
        assert_eq!(&frame[10..12], &[0; 2]);
        assert_eq!(&frame[28..32], &9u32.to_be_bytes());
        assert_eq!(frame[33], 0x10);
        assert_eq!(&frame[36..38], &[0; 2]);
    }

    #[test]
    fn ipv6_flush_keeps_the_version_until_logging() {
        let mut buf = [0; 60];
        let raw = encode(&mut buf, "2001:db8::1".parse().unwrap(), "2001:db8::2".parse().unwrap(),
            12345, 389, 3, Some(9)).unwrap();
        assert_eq!(raw[0], 0x60);
        let logged = logged(&mut buf, true);
        assert_eq!(&logged[..4], &[0; 4]);
        assert_eq!(&logged[48..52], &9u32.to_be_bytes());
        assert_eq!(logged[53], 0x10);
    }

    #[test]
    fn ipv6_timeout_packet_representation_is_local_to_loggers() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let mut flow = crate::legacy::tcp_flow(443);
        flow.src = "2001:db8:1::1".parse().unwrap();
        flow.dst = "2001:db8:2::2".parse().unwrap();
        let mut event = serde_json::json!({});
        log(&mut event, &flow, false);
        let bytes = STANDARD.decode(event["packet"].as_str().unwrap()).unwrap();
        assert_eq!(&bytes[..4], &[0; 4]);
        assert_eq!(checksum(sum(&bytes[8..16]) + 6 + 20 + sum(&bytes[40..])), 0);

        let mut buf = [0; 60];
        let packet = frame(&mut buf, &flow, false, false).unwrap();
        assert_eq!(packet[0] >> 4, 6);
        assert!(crate::decode::Packet::decode(101, packet, true).unwrap().transport_checksum());
    }

    #[test]
    fn timeout_uses_sender_position_after_missing_data() {
        let mut flow = crate::legacy::tcp_flow(22);
        flow.progress[0].observe_ack_seq(103);
        let mut buf = [0; 60];
        let raw = frame(&mut buf, &flow, false, false).unwrap();
        let packet = crate::decode::Packet::decode(101, raw, true).unwrap();
        assert_eq!(&packet.header[4..8], &103u32.to_be_bytes());
        assert_eq!(flow.progress[0].next_seq(), Some(1));
        assert!(packet.transport_checksum());
    }

    #[test]
    fn timeout_headers_are_self_consistent() {
        for (src, dst, len) in [("1.1.1.1", "2.2.2.2", 40), ("2001:db8::1", "::1", 60)] {
            let mut buf = [0; 60];
            let frame = encode(&mut buf, src.parse().unwrap(), dst.parse().unwrap(),
                12345, 8080, 6, None).unwrap();
            assert_eq!(frame.len(), len);
            let packet = crate::decode::Packet::decode(101, frame, true).unwrap();
            assert_eq!(packet.ports, [12345, 8080]);
            assert_eq!(&packet.header[4..8], &6u32.to_be_bytes());
            assert!(packet.transport_checksum());
            assert!(packet.payload.is_empty());
        }
    }
}
