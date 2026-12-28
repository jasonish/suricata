use crate::decode::{word, Packet, Protocol};

pub fn header_len(icmp: &[u8]) -> Option<usize> {
    icmp.get(..8)?;
    let len = match icmp[0] {
        9 => 8 + usize::from(icmp[4]) * usize::from(icmp[5]) * 4,
        13 | 14 => 20,
        _ => 8,
    };
    icmp.get(..len).map(<[u8]>::len)
}

// DecodeICMPV6 starts with an eight-byte header. Messages without
// a valid error or echo header expose bytes from offset four and
// shorten the initial payload by another four bytes.
pub(crate) fn v6_payload(data: &[u8]) -> &[u8] {
    match (data[0], data[1]) {
        (1, 0..=6) | (2 | 128 | 129, 0) | (3, 0..=1) | (4, 0..=2) => &data[8..],
        _ => &data[4..4 + data.len().saturating_sub(12)],
    }
}

impl Packet<'_> {
    pub fn identifier(&self) -> Option<u16> {
        matches!((self.proto, *self.header.first()?), (Protocol::Icmp, 0 | 8 | 13..=18)
            | (Protocol::Icmp6, 128 | 129)).then(|| word(&self.header[4..]))
    }

    pub fn sequence(&self) -> Option<u16> {
        self.identifier().map(|_| word(&self.header[6..]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v6_information_payload_stays_inside_the_message() {
        let mut data = [0u8; 15];
        data[0] = 135;
        for len in 8..=12 { assert!(v6_payload(&data[..len]).is_empty()); }
        data[4..7].copy_from_slice(&[1, 2, 3]);
        assert_eq!(v6_payload(&data), &[1, 2, 3]);
        data[0] = 128;
        assert_eq!(v6_payload(&data), &data[8..]);
        data[1] = 1;
        assert_eq!(v6_payload(&data), &[1, 2, 3]);
    }

    #[test]
    fn verify_checksums_and_lengths() {
        let mut frame = vec![0; 12];
        frame.extend([
            8, 0, 0x45, 0, 0, 28, 0, 1, 0, 0, 64, 1, 0xf7, 0x89,
            192, 168, 1, 5, 192, 168, 1, 1, 8, 0, 0xa2, 0xea, 0x55, 0x15, 0, 0,
        ]);
        for n in 0..frame.len() {
            assert!(Packet::decode(1, &frame[..n], false).is_err());
        }
        assert_eq!(Packet::decode(1, &frame, true).unwrap().identifier(), Some(21781));
        frame[41] = 1;
        assert!(Packet::decode(1, &frame, true).is_err());
        assert_eq!(Packet::decode(1, &frame, false).unwrap().sequence(), Some(1));
        frame[14] = 0x4f;
        assert!(Packet::decode(1, &frame, false).is_err());
    }
}
