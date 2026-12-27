//! Packet builder checks from util-unittest-helper.c and flow admission
//! cases from flow.c. Decode the resulting wire bytes with the real decoder.
use super::*;
use std::net::Ipv4Addr;

const ADDRESSES: [Ipv4Addr; 2] = [Ipv4Addr::new(192, 168, 1, 5), Ipv4Addr::new(192, 168, 1, 1)];
const PORTS: [u16; 2] = [41424, 80];

fn frame(proto: Protocol, addresses: Option<[Ipv4Addr; 2]>, ports: Option<[u16; 2]>) -> Vec<u8> {
    let [src, dst] = addresses.unwrap_or(ADDRESSES);
    let [sport, dport] = ports.unwrap_or(PORTS);
    let payload = b"Payload\0";
    let mut bytes = crate::legacy::tcp_frame(dport, 0, 0, 0, 0x10, payload);
    bytes[12..16].copy_from_slice(&src.octets());
    bytes[16..20].copy_from_slice(&dst.octets());
    bytes[20..22].copy_from_slice(&sport.to_be_bytes());
    if proto == Protocol::Udp {
        bytes.truncate(24);
        let len = 8 + payload.len() as u16;
        bytes[2..4].copy_from_slice(&(20 + len).to_be_bytes());
        bytes[9] = 17;
        bytes.extend(len.to_be_bytes());
        bytes.extend([0; 2]);
        bytes.extend(payload);
    }
    bytes
}

fn check_packet(proto: Protocol, bytes: Vec<u8>) {
    let packet = Packet::decode(101, &bytes, false).unwrap();
    assert_eq!([packet.src, packet.dst], ADDRESSES.map(IpAddr::V4));
    assert_eq!(packet.proto, proto);
    assert_eq!(packet.payload, b"Payload\0");
    assert_eq!(packet.ports, PORTS);
    assert_eq!(crate::decode::word(packet.header), PORTS[0]);
    assert_eq!(crate::decode::word(&packet.header[2..]), PORTS[1]);
}

fn fill(table: &mut Table, n: u32) {
    for id in 0..n {
        let bytes = frame(Protocol::Tcp, Some([id.into(), (id + 1).into()]), None);
        let packet = Packet::decode(101, &bytes, false).unwrap();
        let now = DateTime::UNIX_EPOCH;
        assert!(table.reserve(&packet, now).unwrap().is_none());
        table.track(&packet, now, u64::from(id) + 1, bytes.len()).unwrap().unwrap();
    }
}

fn pressure(elapsed: i64) {
    // Charge actual expanded TCP slots. A literal C byte budget would
    // exercise a different number of flows as the native Flow evolves.
    let slots = (10_000 - 64) / memory::BASE;
    // The packet lookup holds one bucket. Give the admission scan
    // a second bucket from which it can reclaim an existing flow.
    let cap = 128 + slots * SLOT;
    let config = [("flow.hash-size".into(), "2".into()), ("flow.prealloc".into(), "100".into()),
        ("flow.memcap".into(), cap.to_string())].into();
    let mut table = Table::new(Policy::from_config(&config).unwrap());
    fill(&mut table, slots as u32);
    assert!(table.full());
    assert_eq!(table.usage(), (cap, cap));
    let bytes = frame(Protocol::Tcp, None, None);
    let packet = Packet::decode(101, &bytes, false).unwrap();
    let now = DateTime::UNIX_EPOCH + TimeDelta::seconds(elapsed);
    let victim = table.reserve(&packet, now).unwrap().unwrap();
    assert_eq!(victim.reason, "forced");
    assert_eq!(table.emergencies().0, 1);
    table.track(&packet, now, 100, bytes.len()).unwrap().unwrap();
    assert_eq!(table.len(), slots);
    assert_eq!(table.usage(), (cap, cap));
}

pub(super) fn flow(proto: Protocol) -> Flow {
    let [src, dst] = ADDRESSES.map(IpAddr::V4);
    let key = Key { proto, endpoints: [(src, PORTS[0]), (dst, PORTS[1])],
        context: KeyContext::default(), request: 0, identifier: None, spi: None };
    let time = DateTime::UNIX_EPOCH;
    Flow::init(1, key.public_id(time, 0), time, Context::default(), proto, [src, dst], PORTS)
}

#[test]
fn protocol_timeouts() {
    let policy = Policy::from_config(&Default::default()).unwrap();
    for proto in [Protocol::Tcp, Protocol::Udp, Protocol::Icmp, Protocol::Icmp6, Protocol::Other(33)] {
        let mut f = flow(proto);
        for (new, established, emergency) in [(30, 300, false), (10, 100, true)] {
            f.seen = [true, false];
            assert_eq!(policy.deadline(&f, emergency) - f.end, TimeDelta::seconds(new));
            f.seen = [true; 2];
            f.flags = [0x10; 2];
            assert_eq!(policy.deadline(&f, emergency) - f.end, TimeDelta::seconds(established));
        }
    }
}

#[test]
fn protocol_cleanup() {
    // A typed owner releases its attachments for each protocol, including
    // the generic mapping used by DCCP. There is no global free callback.
    let pool = crate::memory::Pool::new(1024);
    for proto in [Protocol::Other(33), Protocol::Tcp, Protocol::Udp, Protocol::Icmp] {
        let mut f = flow(proto);
        let mut pair = macs::Observation { addresses: [[1; 6], [2; 6]], added: [0; 2] };
        f.observe_macs(&mut pair, false, &pool, 1024);
        assert_ne!(pool.used(), 0);
        drop(f);
        assert_eq!(pool.used(), 0);
    }
}

#[test]
fn pressure_after_2000s() {
    pressure(2000);
}

#[test]
fn pressure_after_20s() {
    pressure(20);
}

#[test]
fn pressure_after_5s() {
    pressure(5);
}

#[test]
fn explicit_tcp_packet() {
    let bytes = frame(Protocol::Tcp, Some(ADDRESSES), Some(PORTS));
    check_packet(Protocol::Tcp, bytes);
}

#[test]
fn explicit_udp_packet() {
    let bytes = frame(Protocol::Udp, Some(ADDRESSES), Some(PORTS));
    check_packet(Protocol::Udp, bytes);
}

#[test]
fn default_tcp_packet() {
    let bytes = frame(Protocol::Tcp, None, None);
    check_packet(Protocol::Tcp, bytes);
}

#[test]
fn default_udp_packet() {
    let bytes = frame(Protocol::Udp, None, None);
    check_packet(Protocol::Udp, bytes);
}

#[test]
fn addresses_tcp_packet() {
    let bytes = frame(Protocol::Tcp, Some(ADDRESSES), None);
    check_packet(Protocol::Tcp, bytes);
}

#[test]
fn addresses_udp_packet() {
    let bytes = frame(Protocol::Udp, Some(ADDRESSES), None);
    check_packet(Protocol::Udp, bytes);
}

#[test]
fn ports_tcp_packet() {
    let bytes = frame(Protocol::Tcp, None, Some(PORTS));
    check_packet(Protocol::Tcp, bytes);
}

#[test]
fn ports_udp_packet() {
    let bytes = frame(Protocol::Udp, None, Some(PORTS));
    check_packet(Protocol::Udp, bytes);
}

#[test]
fn hundred_flow_allocations() {
    let mut table = Table::new(Policy::from_config(&Default::default()).unwrap());
    let (before, _) = table.usage();
    fill(&mut table, 100);
    assert_eq!(table.len(), 100);
    assert_eq!(table.deadlines.len(), 100);
    assert!(table.usage().0 >= before);
    assert_eq!(table.into_flows().count(), 100);
}
