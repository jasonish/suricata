//! IP reassembly cases from src/defrag.c. Offsets are in payload bytes.
use super::*;

#[derive(Clone, Copy)]
enum Family { V4, V6 }
use Family::{V4, V6};

impl Family {
    fn link(self) -> u32 { match self { V4 => 228, V6 => 229 } }

    fn frame(self, offset: u16, more: bool, payload: &[u8]) -> Vec<u8> {
        let mut buf = match self {
            V4 => {
                let mut ip = vec![0; 20];
                ip[0] = 0x45;
                ip[2..4].copy_from_slice(&(20 + payload.len() as u16).to_be_bytes());
                ip[4..6].copy_from_slice(&12_u16.to_be_bytes());
                let bits = (offset / 8) | if more { 0x2000 } else { 0 };
                ip[6..8].copy_from_slice(&bits.to_be_bytes());
                ip[8..10].copy_from_slice(&[64, 1]);
                ip[12..].copy_from_slice(&[192, 0, 2, 1, 198, 51, 100, 1]);
                ip
            }
            V6 => {
                let mut ip = vec![0; 48];
                ip[0] = 0x60;
                ip[4..6].copy_from_slice(&(8 + payload.len() as u16).to_be_bytes());
                ip[6..8].copy_from_slice(&[44, 64]);
                ip[23] = 1;
                ip[39] = 2;
                ip[40] = 58;
                ip[42..44].copy_from_slice(&(offset | u16::from(more)).to_be_bytes());
                ip[44..48].copy_from_slice(&12_u32.to_be_bytes());
                ip
            }
        };
        buf.extend_from_slice(payload);
        buf
    }
}

fn tracker() -> Fragments {
    Fragments::new(Settings::load(&BTreeMap::new()).unwrap())
}

fn feed(table: &mut Fragments, link: u32, bytes: &[u8]) -> Result<Outcome> {
    table.push(Piece::parse(link, bytes)?, DateTime::UNIX_EPOCH)
}

fn check(family: Family, policy: Policy, sequence: &[(u16, bool, &[u8])],
         expected: Option<&[u8]>, overlaps: &[usize]) -> Vec<usize> {
    let name = match policy {
        Policy::Bsd => "bsd",
        Policy::BsdRight => "bsd-right",
        Policy::Windows => "windows",
        Policy::Linux => "linux",
        Policy::Solaris => "solaris",
        Policy::First => "macos",
        Policy::Last => "bsd",
    };
    let address = match family { V4 => "198.51.100.1", V6 => "::2" };
    let config = BTreeMap::from([(format!("host-os-policy.{name}.0"), address.into())]);
    let mut table = tracker().with_policies(crate::stream::Policies::load(&config).unwrap());
    let link = family.link();
    let mut observed = Vec::new();
    for (n, &(offset, more, payload)) in sequence.iter().enumerate() {
        let bytes = family.frame(offset, more, payload);
        let piece = Piece::parse(link, &bytes).unwrap();
        let result = feed(&mut table, link, &bytes).unwrap();
        if n == 0 {
            let track = &mut table.pending.get_mut(&piece.key).unwrap().1;
            // Last is internal to the reference tests.
            if policy == Policy::Last { track.policy = Policy::Last; }
            assert_eq!(track.policy, policy);
        }
        if overlaps.contains(&n) {
            let name = match family { V4 => "ipv4.frag_overlap", V6 => "ipv6.frag_overlap" };
            assert_eq!(result.overlap, Some(name), "piece {n}");
        }
        if result.overlap.is_some() { observed.push(n); }
        assert_eq!(result.complete.is_some(), n + 1 == sequence.len() && expected.is_some(), "piece {n}");
        if let Some((output, context, rebuilt_link)) = result.complete {
            let expected = expected.unwrap();
            assert_eq!(context, piece.key.context);
            assert_eq!(rebuilt_link, link);
            let header = match family {
                V4 => {
                    assert_eq!(output[0], 0x45);
                    assert_eq!(word(&output[2..]) as usize, expected.len() + 20);
                    assert_eq!(word(&output[6..]), 0);
                    20
                }
                V6 => {
                    assert_eq!(word(&output[4..]) as usize, expected.len());
                    assert_eq!(output[6], 58);
                    40
                }
            };
            assert_eq!(&output[header..], expected);
            assert!(table.pending.is_empty() && table.deadlines.is_empty());
            assert_eq!((table.pending.len(), table.pieces), (0, 0));
        }
    }
    observed
}

fn sturges(family: Family, policy: Policy, blocks: &[u8; 24]) {
    let expected: Vec<_> = blocks.iter().flat_map(|&b| [b; 8]).collect();
    let observed = check(family, policy, &[
        (0, true, &[b'A'; 24]), (32, true, &[b'B'; 16]), (48, true, &[b'C'; 24]),
        (80, true, &[b'D'; 8]), (104, true, &[b'E'; 16]), (120, true, &[b'F'; 24]),
        (144, true, &[b'G'; 16]), (160, true, &[b'H'; 16]), (176, true, &[b'I'; 8]),
        (8, true, &[b'J'; 32]), (48, true, &[b'K'; 24]), (72, true, &[b'L'; 24]),
        (96, true, &[b'M'; 24]), (128, true, &[b'N'; 8]), (152, true, &[b'O'; 8]),
        (160, true, &[b'P'; 8]), (176, false, &[b'Q'; 16]),
    ], Some(&expected), &[]);
    assert_eq!(observed, (9..17).collect::<Vec<_>>());
}

fn separate_vlans(first: &[u16], last: &[u16]) {
    fn vlan(tags: &[u16], offset: u16, more: bool) -> Vec<u8> {
        let mut frame = vec![0; 12];
        for id in tags {
            frame.extend_from_slice(&[0x81, 0]);
            frame.extend_from_slice(&id.to_be_bytes());
        }
        frame.extend_from_slice(&[8, 0]);
        frame.extend(V4.frame(offset, more, b"abcdefgh"));
        frame
    }
    let mut table = tracker();
    assert!(feed(&mut table, 1, &vlan(&[], 0, true)).unwrap().complete.is_none());
    assert!(feed(&mut table, 1, &vlan(&[], 8, false)).unwrap().complete.is_some());
    assert!(feed(&mut table, 1, &vlan(first, 0, true)).unwrap().complete.is_none());
    assert!(feed(&mut table, 1, &vlan(last, 8, false)).unwrap().complete.is_none());
    assert_eq!(table.pending.len(), 2);
}

#[test]
fn in_order_simple() {
    check(V4, Policy::Bsd, &[
        (0, true, b"AAAAAAAA"),
        (8, true, b"BBBBBBBB"),
        (16, false, b"CCC"),
    ], Some(b"AAAAAAAABBBBBBBBCCC"), &[]);
}

#[test]
fn reverse_simple() {
    check(V4, Policy::Bsd, &[
        (16, false, b"CCC"),
        (8, true, b"BBBBBBBB"),
        (0, true, b"AAAAAAAA"),
    ], Some(b"AAAAAAAABBBBBBBBCCC"), &[]);
}

#[test]
fn sturges_novak_bsd() {
    sturges(V4, Policy::Bsd, b"AAAJJBCCCLLLMMMFFFGGHHIQ");
}

#[test]
fn sturges_novak_linux_v4() {
    sturges(V4, Policy::Linux, b"AAAJJBKKKLLLMMMFFFGGPHQQ");
}

#[test]
fn sturges_novak_windows_v4() {
    sturges(V4, Policy::Windows, b"AAAJBBCCCLLLMEEFFFGGHHIQ");
}

#[test]
fn sturges_novak_solaris() {
    sturges(V4, Policy::Solaris, b"AAAJBBCCCLLLMMMFFFGGHHIQ");
}

#[test]
fn sturges_novak_first() {
    sturges(V4, Policy::First, b"AAAJBBCCCLDLMEEFFFGGHHIQ");
}

#[test]
fn sturges_novak_last() {
    sturges(V4, Policy::Last, b"AJJJJBKKKLLLMMMFNFGOPHQQ");
}

#[test]
fn no_data_v4() {
    let mut table = tracker();
    let packet = V4.frame(8, false, &[b'A'; 0]);
    assert!(matches!(feed(&mut table, V4.link(), &packet), Err("defrag.invalid")));
    assert!(table.pending.is_empty());
    assert_eq!((table.pending.len(), table.pieces), (0, 0));
}

#[test]
fn too_large_v4() {
    let mut table = tracker();
    let packet = V4.frame(65464, false, &[b'A'; 71]);
    assert!(matches!(feed(&mut table, V4.link(), &packet), Err("ipv4.frag_pkt_too_large")));
    assert!(table.pending.is_empty());
    assert_eq!((table.pending.len(), table.pieces), (0, 0));
}

#[test]
fn in_order_simple_v6() {
    check(V6, Policy::Bsd, &[
        (0, true, b"AAAAAAAA"),
        (8, true, b"BBBBBBBB"),
        (16, false, b"CCC"),
    ], Some(b"AAAAAAAABBBBBBBBCCC"), &[]);
}

#[test]
fn reverse_simple_v6() {
    check(V6, Policy::Bsd, &[
        (16, false, b"CCC"),
        (8, true, b"BBBBBBBB"),
        (0, true, b"AAAAAAAA"),
    ], Some(b"AAAAAAAABBBBBBBBCCC"), &[]);
}

#[test]
fn sturges_novak_bsd_v6() {
    sturges(V6, Policy::Bsd, b"AAAJJBCCCLLLMMMFFFGGHHIQ");
}

#[test]
fn sturges_novak_linux_v6() {
    sturges(V6, Policy::Linux, b"AAAJJBKKKLLLMMMFFFGGPHQQ");
}

#[test]
fn sturges_novak_windows_v6() {
    sturges(V6, Policy::Windows, b"AAAJBBCCCLLLMEEFFFGGHHIQ");
}

#[test]
fn sturges_novak_solaris_v6() {
    sturges(V6, Policy::Solaris, b"AAAJBBCCCLLLMMMFFFGGHHIQ");
}

#[test]
fn sturges_novak_first_v6() {
    sturges(V6, Policy::First, b"AAAJBBCCCLDLMEEFFFGGHHIQ");
}

#[test]
fn sturges_novak_last_v6() {
    sturges(V6, Policy::Last, b"AJJJJBKKKLLLMMMFNFGOPHQQ");
}

#[test]
fn mf_v4() {
    check(V4, Policy::Bsd, &[
        (16, true, b"CCCCCCCC"),
        (0, true, b"AAAAAAAA"),
        (8, false, b"BBBBBBBB"),
    ], Some(b"AAAAAAAABBBBBBBB"), &[]);
}

#[test]
fn mf_v6() {
    check(V6, Policy::Bsd, &[
        (16, true, b"CCCCCCCC"),
        (0, true, b"AAAAAAAA"),
        (8, false, b"BBBBBBBB"),
    ], Some(b"AAAAAAAABBBBBBBB"), &[]);
}

#[test]
fn jeremy_linux() {
    check(V4, Policy::Linux, &[
        (0, true, b"AAAAAAAAAAAAAAAAAAAAAAAA"),
        (40, true, b"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"),
        (24, true, b"CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"),
        (88, false, b"DDDDDDDDDDDDDD"),
    ], Some(b"AAAAAAAAAAAAAAAAAAAAAAAACCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCBBBBBBBBBBBBBBBBDDDDDDDDDDDDDD"), &[]);
}

#[test]
fn bsd_fragment_after_no_mf_v4() {
    check(V4, Policy::Bsd, &[
        (24, false, b"AAAAAAAAAAAAAAAA"),
        (8, true, b"BBBBBBBBBBBBBBBB"),
        (16, true, b"CCCCCCCCCCCCCCCC"),
        (0, true, b"DDDDDDDD"),
    ], Some(b"DDDDDDDDBBBBBBBBBBBBBBBBCCCCCCCCAAAAAAAA"), &[]);
}

#[test]
fn bsd_fragment_after_no_mf_v6() {
    check(V6, Policy::Bsd, &[
        (24, false, b"AAAAAAAAAAAAAAAA"),
        (8, true, b"BBBBBBBBBBBBBBBB"),
        (16, true, b"CCCCCCCCCCCCCCCC"),
        (0, true, b"DDDDDDDD"),
    ], Some(b"DDDDDDDDBBBBBBBBBBBBBBBBCCCCCCCCAAAAAAAA"), &[]);
}

#[test]
fn bsd_subsequent_overlaps_start_of_original_v4() {
    check(V4, Policy::Bsd, &[
        (8, false, b"EEEEEEEEEEEEEEEEEEEEEEEE"),
        (0, true, b"MMMMMMMMMMMMMMMMMMMMMMMM"),
    ], Some(b"MMMMMMMMMMMMMMMMMMMMMMMMEEEEEEEE"), &[]);
}

#[test]
fn bsd_subsequent_overlaps_start_of_original_v6() {
    check(V6, Policy::Bsd, &[
        (8, false, b"EEEEEEEEEEEEEEEEEEEEEEEE"),
        (0, true, b"MMMMMMMMMMMMMMMMMMMMMMMM"),
    ], Some(b"MMMMMMMMMMMMMMMMMMMMMMMMEEEEEEEE"), &[]);
}

#[test]
fn bsd_subsequent_overlaps_start_of_original_v4_2() {
    check(V4, Policy::Bsd, &[
        (16, true, b"AABBCCDDAABBDDCC"),
        (8, true, b"AACCBBDDAACCDDBB"),
        (0, true, b"ZZZZZZZZ"),
        (32, false, b"DDCCBBAA"),
    ], Some(b"ZZZZZZZZAACCBBDDAACCDDBBAABBDDCCDDCCBBAA"), &[]);
}

#[test]
fn bsd_subsequent_overlaps_start_of_original_v6_2() {
    check(V6, Policy::Bsd, &[
        (16, true, b"AABBCCDDAABBDDCC"),
        (8, true, b"AACCBBDDAACCDDBB"),
        (0, true, b"ZZZZZZZZ"),
        (32, false, b"DDCCBBAA"),
    ], Some(b"ZZZZZZZZAACCBBDDAACCDDBBAABBDDCCDDCCBBAA"), &[]);
}

#[test]
fn bsd_missing_fragment_v4() {
    check(V4, Policy::Bsd, &[
        (16, true, b"AABBCCDDAABBDDCC"),
        (40, true, b"AACCBBDD"),
        (8, true, b"AACCDDBBAADDBBCC"),
        (0, true, b"ZZZZZZZZ"),
        (48, false, b"DDCCBBAA"),
    ], None, &[]);
}

#[test]
fn bsd_missing_fragment_v6() {
    check(V6, Policy::Bsd, &[
        (16, true, b"AABBCCDDAABBDDCC"),
        (40, true, b"AACCBBDD"),
        (8, true, b"AACCDDBBAADDBBCC"),
        (0, true, b"ZZZZZZZZ"),
        (48, false, b"DDCCBBAA"),
    ], None, &[]);
}

#[test]
fn bsd_overlap_after_covered_starts_inside_prev_v4() {
    check(V4, Policy::Bsd, &[
        (0, true, b"AAAAAAAAAAAAAAAA"),
        (24, true, b"BBBBBBBBBBBBBBBB"),
        (48, false, b"CCCCCCCC"),
        (8, true, b"DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD"),
        (32, true, b"EEEEEEEEEEEEEEEE"),
    ], Some(b"AAAAAAAAAAAAAAAADDDDDDDDDDDDDDDDDDDDDDDDEEEEEEEECCCCCCCC"), &[3, 4]);
}

#[test]
fn bsd_overlap_after_covered_starts_inside_prev_v6() {
    check(V6, Policy::Bsd, &[
        (0, true, b"AAAAAAAAAAAAAAAA"),
        (24, true, b"BBBBBBBBBBBBBBBB"),
        (48, false, b"CCCCCCCC"),
        (8, true, b"DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD"),
        (32, true, b"EEEEEEEEEEEEEEEE"),
    ], Some(b"AAAAAAAAAAAAAAAADDDDDDDDDDDDDDDDDDDDDDDDEEEEEEEECCCCCCCC"), &[3, 4]);
}

#[test]
fn bsd_overlap_after_covered_starts_before_v4() {
    check(V4, Policy::Bsd, &[
        (0, true, b"AAAAAAAAAAAAAAAA"),
        (24, true, b"BBBBBBBB"),
        (40, true, b"CCCCCCCCCCCCCCCC"),
        (64, false, b"DDDDDDDD"),
        (16, true, b"EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE"),
        (48, true, b"FFFFFFFFFFFFFFFF"),
    ], Some(b"AAAAAAAAAAAAAAAAEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEFFFFFFFFDDDDDDDD"), &[4, 5]);
}

#[test]
fn bsd_overlap_after_covered_starts_before_v6() {
    check(V6, Policy::Bsd, &[
        (0, true, b"AAAAAAAAAAAAAAAA"),
        (24, true, b"BBBBBBBB"),
        (40, true, b"CCCCCCCCCCCCCCCC"),
        (64, false, b"DDDDDDDD"),
        (16, true, b"EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE"),
        (48, true, b"FFFFFFFFFFFFFFFF"),
    ], Some(b"AAAAAAAAAAAAAAAAEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEFFFFFFFFDDDDDDDD"), &[4, 5]);
}

#[test]
fn bsd_following_starts_before_new_v4() {
    check(V4, Policy::Bsd, &[
        (0, true, b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
        (16, true, b"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"),
        (24, true, b"CCCCCCCCCCCCCCCC"),
        (0, true, b"DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD"),
        (40, true, b"EEEEEEEEEEEEEEEE"),
        (56, false, b"FFFFFFFF"),
    ], Some(b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADDDDDDDDBBBBBBBBBBBBBBBBFFFFFFFF"), &[4]);
}

#[test]
fn bsd_following_starts_before_new_v6() {
    check(V6, Policy::Bsd, &[
        (0, true, b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
        (16, true, b"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"),
        (24, true, b"CCCCCCCCCCCCCCCC"),
        (0, true, b"DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD"),
        (40, true, b"EEEEEEEEEEEEEEEE"),
        (56, false, b"FFFFFFFF"),
    ], Some(b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADDDDDDDDBBBBBBBBBBBBBBBBFFFFFFFF"), &[4]);
}

#[test]
fn bsd_next_ltrim_not_lowered_v4() {
    check(V4, Policy::Bsd, &[
        (24, true, b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
        (16, true, b"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"),
        (0, true, b"CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"),
        (56, false, b"DDDDDDDD"),
    ], Some(b"CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCBBBBBBBBAAAAAAAADDDDDDDD"), &[]);
}

#[test]
fn bsd_next_ltrim_not_lowered_v6() {
    check(V6, Policy::Bsd, &[
        (24, true, b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
        (16, true, b"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"),
        (0, true, b"CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"),
        (56, false, b"DDDDDDDD"),
    ], Some(b"CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCBBBBBBBBAAAAAAAADDDDDDDD"), &[]);
}

#[test]
fn bsd_trim_all_overlapped_starts_inside_prev_v4() {
    check(V4, Policy::Bsd, &[
        (0, true, b"AAAAAAAAAAAAAAAA"),
        (16, true, b"BBBBBBBBBBBBBBBB"),
        (32, true, b"CCCCCCCCCCCCCCCC"),
        (8, true, b"DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD"),
        (48, false, b"EEEEEEEE"),
    ], Some(b"AAAAAAAAAAAAAAAADDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDEEEEEEEE"), &[]);
}

#[test]
fn bsd_trim_all_overlapped_starts_inside_prev_v6() {
    check(V6, Policy::Bsd, &[
        (0, true, b"AAAAAAAAAAAAAAAA"),
        (16, true, b"BBBBBBBBBBBBBBBB"),
        (32, true, b"CCCCCCCCCCCCCCCC"),
        (8, true, b"DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD"),
        (48, false, b"EEEEEEEE"),
    ], Some(b"AAAAAAAAAAAAAAAADDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDEEEEEEEE"), &[]);
}

#[test]
fn bsd_trim_all_overlapped_starts_before_v4() {
    check(V4, Policy::Bsd, &[
        (8, true, b"AAAAAAAAAAAAAAAA"),
        (24, true, b"BBBBBBBBBBBBBBBB"),
        (40, true, b"CCCCCCCCCCCCCCCC"),
        (0, true, b"DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD"),
        (56, false, b"EEEEEEEE"),
    ], Some(b"DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDEEEEEEEE"), &[]);
}

#[test]
fn bsd_trim_all_overlapped_starts_before_v6() {
    check(V6, Policy::Bsd, &[
        (8, true, b"AAAAAAAAAAAAAAAA"),
        (24, true, b"BBBBBBBBBBBBBBBB"),
        (40, true, b"CCCCCCCCCCCCCCCC"),
        (0, true, b"DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD"),
        (56, false, b"EEEEEEEE"),
    ], Some(b"DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDEEEEEEEE"), &[]);
}

#[test]
fn fully_covered_final_piece_does_not_seal_the_datagram() {
    for family in [V4, V6] {
        check(family, Policy::Bsd, &[
            (0, true, b"AAAAAAAABBBBBBBB"),
            (16, true, b"CCCCCCCC"),
            (8, false, b"x"),
            (24, false, b"DDDDDDDD"),
        ], Some(b"AAAAAAAABBBBBBBBCCCCCCCCDDDDDDDD"), &[2]);
    }
}

#[test]
fn out_of_order_first_fragment() {
    check(V4, Policy::Bsd, &[
        (24, false, b"DDDDDDDD"),
        (8, true, b"BBBBBBBB"),
        (16, true, b"CCCCCCCC"),
        (0, true, b"AAAAAAAA"),
    ], Some(b"AAAAAAAABBBBBBBBCCCCCCCCDDDDDDDD"), &[]);
}

#[test]
fn same_offset_preceding_overlap() {
    check(V4, Policy::Bsd, &[
        (8, true, b"BBBBBBBBBBBBBBBB"),
        (0, true, b"AAAAAAAAAAAAAAAA"),
        (24, true, b"CCCCCCCC"),
        (8, true, b"DDDDDDDDDDDDDDDD"),
        (32, false, b"EEEEEEEE"),
    ], Some(b"AAAAAAAAAAAAAAAADDDDDDDDCCCCCCCCEEEEEEEE"), &[]);
}

#[test]
fn vlan() {
    separate_vlans(&[1], &[2]);
}

#[test]
fn q_in_q() {
    separate_vlans(&[1, 1], &[1, 2]);
}

#[test]
fn q_in_q_in_q() {
    separate_vlans(&[1, 2, 3], &[1, 2, 4]);
}

#[test]
fn tracker_reuse() {
    let mut table = tracker();
    let first = V4.frame(0, true, b"AAAAAAAA");
    let last = V4.frame(8, false, b"BBBBBBBB");
    let key = Piece::parse(V4.link(), &first).unwrap().key;
    assert!(feed(&mut table, V4.link(), &last).unwrap().complete.is_none());
    assert_eq!(table.pending[&key].1.end, Some(16));
    assert!(feed(&mut table, V4.link(), &first).unwrap().complete.is_some());
    assert!(!table.pending.contains_key(&key));
    assert!(feed(&mut table, V4.link(), &first).unwrap().complete.is_none());
    assert_eq!(table.pending[&key].1.end, None);
    assert_eq!(table.pending[&key].1.received, 8);
}

#[test]
fn expire_trackers() {
    let config = BTreeMap::from([("defrag.trackers".into(), "16".into())]);
    let settings = Settings::load(&config).unwrap();
    let mut table = Fragments::new(settings.clone());
    let mut bytes = V4.frame(0, true, &[b'A'; 16]);
    for i in 0..16 {
        bytes[5] = i;
        assert!(feed(&mut table, V4.link(), &bytes).unwrap().complete.is_none());
    }
    assert_eq!(table.pending.len(), 16);
    bytes[5] = 99;
    let piece = Piece::parse(V4.link(), &bytes).unwrap();
    let now = DateTime::UNIX_EPOCH + settings.timeout + TimeDelta::seconds(1);
    table.sweep(now);
    assert!(table.push(piece, now).unwrap().complete.is_none());
    assert_eq!(table.counters.manager_timeouts, 16);
    assert_eq!(table.pending.len(), 1);
    assert!(table.pending.contains_key(&piece.key));
}

#[test]
fn separate_protocols() {
    let mut table = tracker();
    let first = V4.frame(0, true, b"AAAAAAAA");
    let mut second = V4.frame(8, true, b"BBBBBBBB");
    let last = V4.frame(16, false, b"CCC");
    second[9] = 17;
    for packet in [&first, &second, &last] {
        assert!(feed(&mut table, V4.link(), packet).unwrap().complete.is_none());
    }
    assert_eq!(table.pending.len(), 2);
}
