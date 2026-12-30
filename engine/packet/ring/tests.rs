use super::*;

fn settings(version: Version) -> Settings {
    Settings { version, frames: 3, snaplen: 1400, block_size: None, timeout: 10, locked: false,
        emergency: false, hardware_timestamp: false, promisc: false, inbound_only: false, buffer: None }
}

fn slots(shape: Layout, bytes: &[u8], v3: bool) -> Slots {
    Slots { map: Mapping::from_bytes(bytes), shape, v3, index: 0, block: None, retire: false }
}

fn word(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
}

#[test]
fn sizing_adds_a_block_even_on_exact_division() {
    let mut conf = settings(Version::V3);
    assert_eq!(conf.layout(4096).unwrap(), Layout {
        block_size: 4096, blocks: 2, frame_size: 1488, frames: 4, bytes: 8192,
    });
    conf.frames = 4;
    assert_eq!(conf.layout(4096).unwrap().blocks, 3);
    assert!(conf.layout(1024).is_err());
    conf.frames = u32::MAX;
    assert!(conf.layout(4096).is_err());
    conf.snaplen = u32::MAX;
    assert!(conf.layout(4096).is_err());
}

fn v2(bytes: &mut [u8], flags: u32, value: u8) {
    use libc::tpacket2_hdr as Header;
    word(bytes, offset_of!(Header, tp_status), flags | libc::TP_STATUS_USER);
    word(bytes, offset_of!(Header, tp_len), 100);
    word(bytes, offset_of!(Header, tp_snaplen), 64);
    let mac = offset_of!(Header, tp_mac);
    bytes[mac..mac + 2].copy_from_slice(&66u16.to_ne_bytes());
    bytes[66..130].fill(value);
}

#[test]
fn v2_release_wrap_and_padding() {
    let shape = settings(Version::V2).layout(4096).unwrap();
    let mut bytes = vec![0; shape.bytes];
    let frame = shape.frame_size as usize;
    let offsets = [0, frame, 4096, 4096 + frame];
    for (index, at) in offsets.into_iter().enumerate() {
        v2(&mut bytes[at..], 0, index as u8);
    }
    let mut ring = slots(shape, &bytes, false);
    for (index, at) in offsets.into_iter().enumerate() {
        let packet = ring.pull(false, false).unwrap().unwrap();
        assert_eq!(packet.start, at + 66);
        let data = ring.map.owned(packet.start, packet.captured);
        assert_eq!(data, &[index as u8; 64]);
        assert!(packet.frame(data, &mut Vec::new()).truncated);
        assert_eq!(ring.map.status(at).load(Ordering::Acquire), libc::TP_STATUS_USER);
    }
    assert!(ring.pull(false, false).unwrap().is_none());
    assert_eq!(ring.index, 0);
    for at in offsets { assert_eq!(ring.map.status(at).load(Ordering::Acquire), 0); }
}

#[test]
fn v2_emergency_drains_to_the_first_kernel_frame() {
    let shape = settings(Version::V2).layout(4096).unwrap();
    let mut bytes = vec![0; shape.bytes];
    v2(&mut bytes, libc::TP_STATUS_LOSING, 1);
    v2(&mut bytes[shape.frame_size as usize..], 0, 2);
    let mut keep = slots(shape, &bytes, false);
    assert!(keep.pull(false, false).unwrap().is_some());
    let mut flush = slots(shape, &bytes, false);
    assert!(flush.pull(false, true).unwrap().is_none());
    assert_eq!(flush.index, 2);
    assert_eq!(flush.map.status(0).load(Ordering::Acquire), 0);
}

fn v3(bytes: &mut [u8], outgoing: bool, next: u32) {
    use libc::tpacket3_hdr as Header;
    word(bytes, offset_of!(Header, tp_next_offset), next);
    word(bytes, offset_of!(Header, tp_nsec), 123_456_789);
    word(bytes, offset_of!(Header, tp_sec), 1234);
    word(bytes, offset_of!(Header, tp_len), 16);
    word(bytes, offset_of!(Header, tp_snaplen), 16);
    word(bytes, offset_of!(Header, tp_status), libc::TP_STATUS_CSUMNOTREADY | libc::TP_STATUS_VLAN_VALID);
    let mac = offset_of!(Header, tp_mac);
    bytes[mac..mac + 2].copy_from_slice(&82u16.to_ne_bytes());
    if outgoing { bytes[48 + offset_of!(libc::sockaddr_ll, sll_pkttype)] = libc::PACKET_OUTGOING; }
    bytes[82..98].fill(7);
}

#[test]
fn v3_block_ownership_loopback_vlan_and_timestamps() {
    use libc::tpacket_hdr_v1 as Header;
    let shape = settings(Version::V3).layout(4096).unwrap();
    let mut bytes = vec![0; shape.bytes];
    let descriptor = &mut bytes[BLOCK_HEADER..];
    word(descriptor, offset_of!(Header, block_status), libc::TP_STATUS_USER);
    word(descriptor, offset_of!(Header, num_pkts), 3);
    word(descriptor, offset_of!(Header, offset_to_first_pkt), 48);
    word(descriptor, offset_of!(Header, blk_len), 48 + 3 * 104);
    v3(&mut bytes[48..], true, 104);
    v3(&mut bytes[152..], false, 104);
    v3(&mut bytes[256..], false, 0);
    let mut ring = slots(shape, &bytes, true);
    let mut vlan = Vec::new();
    for at in [152, 256] {
        let packet = ring.pull(true, false).unwrap().unwrap();
        assert_eq!(packet.start, at + 82);
        let data = ring.map.owned(packet.start, packet.captured);
        let frame = packet.frame(data, &mut vlan);
        assert_eq!(&frame.data[12..], &[0x81, 0, 0, 0, 7, 7, 7, 7]);
        assert_eq!((frame.secs, frame.micros), (1234, 123456));
        assert!(frame.checksum_pending && !frame.truncated);
        assert_eq!(data, &[7; 16]);
        assert_eq!(ring.map.status(BLOCK_HEADER).load(Ordering::Acquire), libc::TP_STATUS_USER);
    }
    assert!(ring.pull(true, false).unwrap().is_none());
    assert_eq!(ring.map.status(BLOCK_HEADER).load(Ordering::Acquire), 0);
}

#[test]
fn packet_bounds_are_local_to_the_record() {
    let mut bytes = [0; 256];
    v3(&mut bytes, false, 104);
    assert!(Packet::parse(&bytes[..96], true).is_err());
    v3(&mut bytes, false, 88);
    assert!(Packet::parse(&bytes, true).is_err());
    v2(&mut bytes, 0, 0);
    assert!(Packet::parse(&bytes[..129], false).is_err());
}

#[test]
fn compiler_uses_the_interface_snapshot() {
    let program = compile("ip", 2048).unwrap();
    let mut frame = [0u8; 64];
    assert!(!program.filter(&frame));
    frame[12] = 8;
    assert!(program.filter(&frame));
    assert!(program.get_instructions().iter().any(|op| op.to_string().ends_with(" 2048")));
    assert!(compile("udp and", 1514).is_err());
}
