//! IGMPv1/v2 and variable-length IGMPv3 headers on IPv4.
use crate::decode::{word, Packet};
use serde_json::{json, Value};
use std::net::Ipv4Addr;

pub const EVENTS: &[&str] = &["igmp.pkt_too_small", "igmp.v3_pkt_too_small", "igmp.malformed"];

pub fn header_len(data: &[u8]) -> Result<usize, &'static str> {
    if data.len() < 8 { return Err(EVENTS[0]) }
    let mut len = 8;
    match data[0] {
        0x11 if data.len() >= 12 => {
            let sources = usize::from(word(&data[10..]));
            if sources > (65535 - 24 - 12) / 4 { return Err(EVENTS[2]) }
            len = 12 + 4 * sources;
            if len > data.len() { return Err(EVENTS[1]) }
        }
        0x22 => {
            for _ in 0..word(&data[6..]) {
                let record = data.get(len..len + 8).ok_or(EVENTS[1])?;
                len += 8 + 4 * (usize::from(record[1]) + usize::from(word(&record[2..])));
                if len > data.len() { return Err(EVENTS[2]) }
            }
        }
        _ => (),
    }
    if len >= usize::from(u16::MAX) { return Err(EVENTS[2]) }
    Ok(len)
}

pub fn metadata(packet: &Packet, event: &mut Value) {
    let kind = packet.header[0];
    if packet.ttl == 1 && packet.header.len() == 8 && packet.payload.is_empty() &&
            packet.dst == Ipv4Addr::new(224, 0, 0, 25) {
        event["rgmp"] = json!({"type":kind});
    } else {
        let version = match kind {
            0x11 if packet.header.len() >= 12 => 3,
            0x11 if packet.header[1] == 0 => 1,
            0x12 => 1,
            0x11 | 0x16 | 0x17 => 2,
            0x22 => 3,
            _ => 255,
        };
        event["igmp"] = json!({"type":kind,"version":version});
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_and_auxiliary_words_belong_to_the_header() {
        let mut report = [0; 32];
        report[0] = 0x22;
        report[7] = 1;
        report[9] = 1;
        report[11] = 2;
        assert_eq!(header_len(&report), Ok(28));
        report[0] = 0x11;
        assert_eq!(header_len(&report), Ok(20));
    }
}
