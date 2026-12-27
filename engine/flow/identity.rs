//! FlowGetHash uses a common row for related traffic, independently of
//! the full flow comparison. The same low word drives public IDs and
//! worker selection. Deterministic replay uses seed zero.

use super::{DateTime, IpAddr, Key, Protocol, Utc};

impl Key {
    pub(super) fn tuple_hash(&self, seed: u32) -> u32 {
        // FlowHashKey4 and FlowHashKey6 consist of 6 and 12 native
        // words. Order raw addresses and host-order ports separately.
        let [(a, x), (b, y)] = self.endpoints;
        let mut data = [0u8; 48];
        let offset = match (a, b) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                let (a, b) = (u32::from_ne_bytes(a.octets()), u32::from_ne_bytes(b.octets()));
                data[..4].copy_from_slice(&a.max(b).to_ne_bytes());
                data[4..8].copy_from_slice(&a.min(b).to_ne_bytes());
                8
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                let words = |addr: std::net::Ipv6Addr| std::array::from_fn::<_, 4, _>(|i|
                    u32::from_ne_bytes(addr.octets().as_chunks::<4>().0[i]));
                let (first, last) = if words(a) >= words(b) { (a, b) } else { (b, a) };
                data[..16].copy_from_slice(&first.octets());
                data[16..32].copy_from_slice(&last.octets());
                32
            }
            _ => return 0, // No packet has endpoints of different families.
        };
        let tail = &mut data[offset..offset + 16];
        if let Some(spi) = self.spi {
            tail[..4].copy_from_slice(&spi.to_ne_bytes());
        } else {
            let (first, last) = if offset == 8 && !matches!(self.proto, Protocol::Tcp | Protocol::Udp) {
                (0xfeed, 0xbeef)
            } else { (x.max(y), x.min(y)) };
            tail[..2].copy_from_slice(&first.to_ne_bytes());
            tail[2..4].copy_from_slice(&last.to_ne_bytes());
        }
        tail[4] = self.proto.number();
        tail[5] = self.context.ip_depth;
        tail[6..8].copy_from_slice(&self.context.device.to_ne_bytes());
        for (dst, tag) in tail[8..14].as_chunks_mut::<2>().0.iter_mut().zip(self.context.tags) {
            dst.copy_from_slice(&tag.to_ne_bytes());
        }
        tail[14..].copy_from_slice(&(self.context.tunnel_id.unwrap_or(0) as u16).to_ne_bytes());
        crate::lookup3::seeded(&data[..offset + 16], false, seed)
    }

    // The 51-bit JSON label can wrap or be shared by distinct flows.
    // Always use the full key for live lookup.
    pub(super) fn public_id(&self, time: DateTime<Utc>, seed: u32) -> u64 {
        label(time, false, self.tuple_hash(seed))
    }
}

fn label(time: DateTime<Utc>, carry: bool, hash: u32) -> u64 {
    let seconds = time.timestamp() - i64::from(carry);
    let micros = time.timestamp_subsec_micros() + u32::from(carry) * 1_000_000;
    ((seconds as u64 & 7) << 48) | (u64::from(micros & 0xffff) << 32) | u64::from(hash)
}

impl super::Flow {
    // PCAP can store a 20-bit microsecond field. Use the original
    // seconds and fraction for the ID as well as the EVE start time.
    pub(crate) fn capture_start_carry(&mut self) {
        self.start_carry = true;
        self.public_id = label(self.start, true, self.public_id as u32);
    }
}

#[test]
fn original_capture_fraction_is_used_before_truncation() {
    let time = DateTime::from_timestamp(12, 11_041_000).unwrap();
    let id = label(time, true, 42);
    assert_eq!(id >> 48, 3);
    assert_eq!((id >> 32) & 0xffff, 1_011_041 & 0xffff);
    assert_eq!(id as u32, 42);
}
