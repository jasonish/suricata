//! Per-segment snapshots from the host policy tests in stream-tcp-list.c.
use super::*;
use hosts::Policy;

fn run(isn: u32, policy: Policy, steps: &[(u32, &[u8], &[u8])]) {
    let mut stream = Budget::default().stream();
    stream.expect(isn.wrapping_add(1));
    stream.policy = policy;
    let frames = crate::legacy::tcp_exchange(80, &[]);
    let packet = Packet::decode(101, &frames[2], false).unwrap();
    for &(offset, data, expected) in steps {
        let mut header = packet.header.to_vec();
        header[4..8].copy_from_slice(&isn.wrapping_add(offset).to_be_bytes());
        stream.accept(&Packet { header: &header, payload: data, ..packet });
        let mut snapshot = stream.pending().to_vec();
        for (seq, part) in stream.queued.iter().rev() {
            let start = seq.wrapping_sub(isn).wrapping_sub(1) as usize;
            snapshot.resize(snapshot.len().max(start + part.len()), 0);
            snapshot[start..start+part.len()].copy_from_slice(part);
        }
        assert_eq!(snapshot, expected, "offset {offset}, input {data:?}, policy {policy:?}");
    }
}

#[test]
fn overlap_01() {
    for isn in [0, 1, u32::MAX, u32::MAX - 10] {
        run(isn, Policy::Bsd, &[
            (2, b"AAA", b"\0AAA"),
            (6, b"BB", b"\0AAA\0BB"),
            (8, b"CCC", b"\0AAA\0BBCCC"),
            (12, b"D", b"\0AAA\0BBCCC\0D"),
            (15, b"EE", b"\0AAA\0BBCCC\0D\0\0EE"),
            (17, b"FFF", b"\0AAA\0BBCCC\0D\0\0EEFFF"),
            (20, b"GG", b"\0AAA\0BBCCC\0D\0\0EEFFFGG"),
            (22, b"HH", b"\0AAA\0BBCCC\0D\0\0EEFFFGGHH"),
            (24, b"I", b"\0AAA\0BBCCC\0D\0\0EEFFFGGHHI"),
            (3, b"JJJJ", b"\0AAAJJBCCC\0D\0\0EEFFFGGHHI"),
            (8, b"KKK", b"\0AAAJJBCCC\0D\0\0EEFFFGGHHI"),
            (11, b"LLL", b"\0AAAJJBCCCLLL\0EEFFFGGHHI"),
            (14, b"MMM", b"\0AAAJJBCCCLLLMMMFFFGGHHI"),
            (18, b"N", b"\0AAAJJBCCCLLLMMMFFFGGHHI"),
            (21, b"O", b"\0AAAJJBCCCLLLMMMFFFGGHHI"),
            (22, b"P", b"\0AAAJJBCCCLLLMMMFFFGGHHI"),
            (24, b"QQ", b"\0AAAJJBCCCLLLMMMFFFGGHHIQ"),
            (1, b"0", b"0AAAJJBCCCLLLMMMFFFGGHHIQ"),
        ]);
        run(isn, Policy::Bsd, &[
            (3, b"B", b"\0\0B"),
            (9, b"D", b"\0\0B\0\0\0\0\0D"),
            (12, b"EE", b"\0\0B\0\0\0\0\0D\0\0EE"),
            (2, b"AA", b"\0AA\0\0\0\0\0D\0\0EE"),
            (1, b"JJJJ", b"JJJJ\0\0\0\0D\0\0EE"),
            (8, b"LLL", b"JJJJ\0\0\0LLL\0EE"),
            (11, b"MMM", b"JJJJ\0\0\0LLLMMM"),
        ]);
        run(isn, Policy::Bsd, &[
            (1, b"CCC", b"CCC"),
            (15, b"HH", b"CCC\0\0\0\0\0\0\0\0\0\0\0HH"),
            (17, b"II", b"CCC\0\0\0\0\0\0\0\0\0\0\0HHII"),
            (1, b"KKK", b"CCC\0\0\0\0\0\0\0\0\0\0\0HHII"),
            (1, b"LLLL", b"CCCL\0\0\0\0\0\0\0\0\0\0HHII"),
            (15, b"P", b"CCCL\0\0\0\0\0\0\0\0\0\0HHII"),
            (15, b"QQ", b"CCCL\0\0\0\0\0\0\0\0\0\0HHII"),
        ]);
        run(isn, Policy::Bsd, &[
            (1, b"AA", b"AA"),
            (16, b"FFF", b"AA\0\0\0\0\0\0\0\0\0\0\0\0\0FFF"),
            (19, b"GG", b"AA\0\0\0\0\0\0\0\0\0\0\0\0\0FFFGG"),
            (2, b"JJ", b"AAJ\0\0\0\0\0\0\0\0\0\0\0\0FFFGG"),
            (20, b"O", b"AAJ\0\0\0\0\0\0\0\0\0\0\0\0FFFGG"),
            (17, b"N", b"AAJ\0\0\0\0\0\0\0\0\0\0\0\0FFFGG"),
        ]);
    }
}

#[test]
fn overlap_02() {
    for isn in [0, 1, u32::MAX, u32::MAX - 10] {
        run(isn, Policy::First, &[
            (2, b"AAA", b"\0AAA"),
            (6, b"BB", b"\0AAA\0BB"),
            (8, b"CCC", b"\0AAA\0BBCCC"),
            (12, b"D", b"\0AAA\0BBCCC\0D"),
            (15, b"EE", b"\0AAA\0BBCCC\0D\0\0EE"),
            (17, b"FFF", b"\0AAA\0BBCCC\0D\0\0EEFFF"),
            (20, b"GG", b"\0AAA\0BBCCC\0D\0\0EEFFFGG"),
            (22, b"HH", b"\0AAA\0BBCCC\0D\0\0EEFFFGGHH"),
            (24, b"I", b"\0AAA\0BBCCC\0D\0\0EEFFFGGHHI"),
            (3, b"JJJJ", b"\0AAAJBBCCC\0D\0\0EEFFFGGHHI"),
            (8, b"KKK", b"\0AAAJBBCCC\0D\0\0EEFFFGGHHI"),
            (11, b"LLL", b"\0AAAJBBCCCLDL\0EEFFFGGHHI"),
            (14, b"MMM", b"\0AAAJBBCCCLDLMEEFFFGGHHI"),
            (18, b"N", b"\0AAAJBBCCCLDLMEEFFFGGHHI"),
            (21, b"O", b"\0AAAJBBCCCLDLMEEFFFGGHHI"),
            (22, b"P", b"\0AAAJBBCCCLDLMEEFFFGGHHI"),
            (24, b"QQ", b"\0AAAJBBCCCLDLMEEFFFGGHHIQ"),
            (1, b"0", b"0AAAJBBCCCLDLMEEFFFGGHHIQ"),
        ]);
        run(isn, Policy::First, &[
            (3, b"B", b"\0\0B"),
            (9, b"D", b"\0\0B\0\0\0\0\0D"),
            (12, b"EE", b"\0\0B\0\0\0\0\0D\0\0EE"),
            (2, b"AA", b"\0AB\0\0\0\0\0D\0\0EE"),
            (1, b"JJJJ", b"JABJ\0\0\0\0D\0\0EE"),
            (8, b"LLL", b"JABJ\0\0\0LDL\0EE"),
            (11, b"MMM", b"JABJ\0\0\0LDLMEE"),
        ]);
        run(isn, Policy::First, &[
            (1, b"CCC", b"CCC"),
            (15, b"HH", b"CCC\0\0\0\0\0\0\0\0\0\0\0HH"),
            (17, b"II", b"CCC\0\0\0\0\0\0\0\0\0\0\0HHII"),
            (1, b"KKK", b"CCC\0\0\0\0\0\0\0\0\0\0\0HHII"),
            (1, b"LLLL", b"CCCL\0\0\0\0\0\0\0\0\0\0HHII"),
            (15, b"P", b"CCCL\0\0\0\0\0\0\0\0\0\0HHII"),
            (15, b"QQ", b"CCCL\0\0\0\0\0\0\0\0\0\0HHII"),
        ]);
        run(isn, Policy::First, &[
            (1, b"AA", b"AA"),
            (16, b"FFF", b"AA\0\0\0\0\0\0\0\0\0\0\0\0\0FFF"),
            (19, b"GG", b"AA\0\0\0\0\0\0\0\0\0\0\0\0\0FFFGG"),
            (2, b"JJ", b"AAJ\0\0\0\0\0\0\0\0\0\0\0\0FFFGG"),
            (20, b"O", b"AAJ\0\0\0\0\0\0\0\0\0\0\0\0FFFGG"),
            (17, b"N", b"AAJ\0\0\0\0\0\0\0\0\0\0\0\0FFFGG"),
        ]);
    }
}

#[test]
fn overlap_03() {
    for isn in [0, 1, u32::MAX, u32::MAX - 10] {
        run(isn, Policy::Linux, &[
            (2, b"AAA", b"\0AAA"),
            (6, b"BB", b"\0AAA\0BB"),
            (8, b"CCC", b"\0AAA\0BBCCC"),
            (12, b"D", b"\0AAA\0BBCCC\0D"),
            (15, b"EE", b"\0AAA\0BBCCC\0D\0\0EE"),
            (17, b"FFF", b"\0AAA\0BBCCC\0D\0\0EEFFF"),
            (20, b"GG", b"\0AAA\0BBCCC\0D\0\0EEFFFGG"),
            (22, b"HH", b"\0AAA\0BBCCC\0D\0\0EEFFFGGHH"),
            (24, b"I", b"\0AAA\0BBCCC\0D\0\0EEFFFGGHHI"),
            (3, b"JJJJ", b"\0AAAJJBCCC\0D\0\0EEFFFGGHHI"),
            (8, b"KKK", b"\0AAAJJBCCC\0D\0\0EEFFFGGHHI"),
            (11, b"LLL", b"\0AAAJJBCCCLLL\0EEFFFGGHHI"),
            (14, b"MMM", b"\0AAAJJBCCCLLLMMMFFFGGHHI"),
            (18, b"N", b"\0AAAJJBCCCLLLMMMFFFGGHHI"),
            (21, b"O", b"\0AAAJJBCCCLLLMMMFFFGGHHI"),
            (22, b"P", b"\0AAAJJBCCCLLLMMMFFFGGHHI"),
            (24, b"QQ", b"\0AAAJJBCCCLLLMMMFFFGGHHQQ"),
            (1, b"0", b"0AAAJJBCCCLLLMMMFFFGGHHQQ"),
        ]);
        run(isn, Policy::Linux, &[
            (3, b"B", b"\0\0B"),
            (9, b"D", b"\0\0B\0\0\0\0\0D"),
            (12, b"EE", b"\0\0B\0\0\0\0\0D\0\0EE"),
            (2, b"AA", b"\0AA\0\0\0\0\0D\0\0EE"),
            (1, b"JJJJ", b"JJJJ\0\0\0\0D\0\0EE"),
            (8, b"LLL", b"JJJJ\0\0\0LLL\0EE"),
            (11, b"MMM", b"JJJJ\0\0\0LLLMMM"),
        ]);
        run(isn, Policy::Linux, &[
            (1, b"CCC", b"CCC"),
            (15, b"HH", b"CCC\0\0\0\0\0\0\0\0\0\0\0HH"),
            (17, b"II", b"CCC\0\0\0\0\0\0\0\0\0\0\0HHII"),
            (1, b"KKK", b"CCC\0\0\0\0\0\0\0\0\0\0\0HHII"),
            (1, b"LLLL", b"LLLL\0\0\0\0\0\0\0\0\0\0HHII"),
            (15, b"P", b"LLLL\0\0\0\0\0\0\0\0\0\0HHII"),
            (15, b"QQ", b"LLLL\0\0\0\0\0\0\0\0\0\0HHII"),
        ]);
        run(isn, Policy::Linux, &[
            (1, b"AA", b"AA"),
            (16, b"FFF", b"AA\0\0\0\0\0\0\0\0\0\0\0\0\0FFF"),
            (19, b"GG", b"AA\0\0\0\0\0\0\0\0\0\0\0\0\0FFFGG"),
            (2, b"JJ", b"AAJ\0\0\0\0\0\0\0\0\0\0\0\0FFFGG"),
            (20, b"O", b"AAJ\0\0\0\0\0\0\0\0\0\0\0\0FFFGG"),
            (17, b"N", b"AAJ\0\0\0\0\0\0\0\0\0\0\0\0FFFGG"),
        ]);
    }
}

#[test]
fn overlap_04() {
    for isn in [0, 1, u32::MAX, u32::MAX - 10] {
        run(isn, Policy::OldLinux, &[
            (2, b"AAA", b"\0AAA"),
            (6, b"BB", b"\0AAA\0BB"),
            (8, b"CCC", b"\0AAA\0BBCCC"),
            (12, b"D", b"\0AAA\0BBCCC\0D"),
            (15, b"EE", b"\0AAA\0BBCCC\0D\0\0EE"),
            (17, b"FFF", b"\0AAA\0BBCCC\0D\0\0EEFFF"),
            (20, b"GG", b"\0AAA\0BBCCC\0D\0\0EEFFFGG"),
            (22, b"HH", b"\0AAA\0BBCCC\0D\0\0EEFFFGGHH"),
            (24, b"I", b"\0AAA\0BBCCC\0D\0\0EEFFFGGHHI"),
            (3, b"JJJJ", b"\0AAAJJBCCC\0D\0\0EEFFFGGHHI"),
            (8, b"KKK", b"\0AAAJJBKKK\0D\0\0EEFFFGGHHI"),
            (11, b"LLL", b"\0AAAJJBKKKLLL\0EEFFFGGHHI"),
            (14, b"MMM", b"\0AAAJJBKKKLLLMMMFFFGGHHI"),
            (18, b"N", b"\0AAAJJBKKKLLLMMMFFFGGHHI"),
            (21, b"O", b"\0AAAJJBKKKLLLMMMFFFGGHHI"),
            (22, b"P", b"\0AAAJJBKKKLLLMMMFFFGGHHI"),
            (24, b"QQ", b"\0AAAJJBKKKLLLMMMFFFGGHHQQ"),
            (1, b"0", b"0AAAJJBKKKLLLMMMFFFGGHHQQ"),
        ]);
        run(isn, Policy::OldLinux, &[
            (3, b"B", b"\0\0B"),
            (9, b"D", b"\0\0B\0\0\0\0\0D"),
            (12, b"EE", b"\0\0B\0\0\0\0\0D\0\0EE"),
            (2, b"AA", b"\0AA\0\0\0\0\0D\0\0EE"),
            (1, b"JJJJ", b"JJJJ\0\0\0\0D\0\0EE"),
            (8, b"LLL", b"JJJJ\0\0\0LLL\0EE"),
            (11, b"MMM", b"JJJJ\0\0\0LLLMMM"),
        ]);
        run(isn, Policy::OldLinux, &[
            (1, b"CCC", b"CCC"),
            (15, b"HH", b"CCC\0\0\0\0\0\0\0\0\0\0\0HH"),
            (17, b"II", b"CCC\0\0\0\0\0\0\0\0\0\0\0HHII"),
            (1, b"KKK", b"KKK\0\0\0\0\0\0\0\0\0\0\0HHII"),
            (1, b"LLLL", b"LLLL\0\0\0\0\0\0\0\0\0\0HHII"),
            (15, b"P", b"LLLL\0\0\0\0\0\0\0\0\0\0HHII"),
            (15, b"QQ", b"LLLL\0\0\0\0\0\0\0\0\0\0QQII"),
        ]);
        run(isn, Policy::OldLinux, &[
            (1, b"AA", b"AA"),
            (16, b"FFF", b"AA\0\0\0\0\0\0\0\0\0\0\0\0\0FFF"),
            (19, b"GG", b"AA\0\0\0\0\0\0\0\0\0\0\0\0\0FFFGG"),
            (2, b"JJ", b"AAJ\0\0\0\0\0\0\0\0\0\0\0\0FFFGG"),
            (20, b"O", b"AAJ\0\0\0\0\0\0\0\0\0\0\0\0FFFGG"),
            (17, b"N", b"AAJ\0\0\0\0\0\0\0\0\0\0\0\0FFFGG"),
        ]);
    }
}

#[test]
fn overlap_05() {
    for isn in [0, 1, u32::MAX, u32::MAX - 10] {
        run(isn, Policy::Solaris, &[
            (2, b"AAA", b"\0AAA"),
            (6, b"BB", b"\0AAA\0BB"),
            (8, b"CCC", b"\0AAA\0BBCCC"),
            (12, b"D", b"\0AAA\0BBCCC\0D"),
            (15, b"EE", b"\0AAA\0BBCCC\0D\0\0EE"),
            (17, b"FFF", b"\0AAA\0BBCCC\0D\0\0EEFFF"),
            (20, b"GG", b"\0AAA\0BBCCC\0D\0\0EEFFFGG"),
            (22, b"HH", b"\0AAA\0BBCCC\0D\0\0EEFFFGGHH"),
            (24, b"I", b"\0AAA\0BBCCC\0D\0\0EEFFFGGHHI"),
            (3, b"JJJJ", b"\0AJJJBBCCC\0D\0\0EEFFFGGHHI"),
            (8, b"KKK", b"\0AJJJBBKKK\0D\0\0EEFFFGGHHI"),
            (11, b"LLL", b"\0AJJJBBKKKLLL\0EEFFFGGHHI"),
            (14, b"MMM", b"\0AJJJBBKKKLLLMMMFFFGGHHI"),
            (18, b"N", b"\0AJJJBBKKKLLLMMMFFFGGHHI"),
            (21, b"O", b"\0AJJJBBKKKLLLMMMFFFGGHHI"),
            (22, b"P", b"\0AJJJBBKKKLLLMMMFFFGGHHI"),
            (24, b"QQ", b"\0AJJJBBKKKLLLMMMFFFGGHHQQ"),
            (1, b"0", b"0AJJJBBKKKLLLMMMFFFGGHHQQ"),
        ]);
        run(isn, Policy::Solaris, &[
            (3, b"B", b"\0\0B"),
            (9, b"D", b"\0\0B\0\0\0\0\0D"),
            (12, b"EE", b"\0\0B\0\0\0\0\0D\0\0EE"),
            (2, b"AA", b"\0AA\0\0\0\0\0D\0\0EE"),
            (1, b"JJJJ", b"JJJJ\0\0\0\0D\0\0EE"),
            (8, b"LLL", b"JJJJ\0\0\0LLL\0EE"),
            (11, b"MMM", b"JJJJ\0\0\0LLLMMM"),
        ]);
        run(isn, Policy::Solaris, &[
            (1, b"CCC", b"CCC"),
            (15, b"HH", b"CCC\0\0\0\0\0\0\0\0\0\0\0HH"),
            (17, b"II", b"CCC\0\0\0\0\0\0\0\0\0\0\0HHII"),
            (1, b"KKK", b"KKK\0\0\0\0\0\0\0\0\0\0\0HHII"),
            (1, b"LLLL", b"LLLL\0\0\0\0\0\0\0\0\0\0HHII"),
            (15, b"P", b"LLLL\0\0\0\0\0\0\0\0\0\0HHII"),
            (15, b"QQ", b"LLLL\0\0\0\0\0\0\0\0\0\0QQII"),
        ]);
        run(isn, Policy::Solaris, &[
            (1, b"AA", b"AA"),
            (16, b"FFF", b"AA\0\0\0\0\0\0\0\0\0\0\0\0\0FFF"),
            (19, b"GG", b"AA\0\0\0\0\0\0\0\0\0\0\0\0\0FFFGG"),
            (2, b"JJ", b"AJJ\0\0\0\0\0\0\0\0\0\0\0\0FFFGG"),
            (20, b"O", b"AJJ\0\0\0\0\0\0\0\0\0\0\0\0FFFGG"),
            (17, b"N", b"AJJ\0\0\0\0\0\0\0\0\0\0\0\0FFFGG"),
        ]);
    }
}

#[test]
fn overlap_06() {
    for isn in [0, 1, u32::MAX, u32::MAX - 10] {
        run(isn, Policy::Last, &[
            (2, b"AAA", b"\0AAA"),
            (6, b"BB", b"\0AAA\0BB"),
            (8, b"CCC", b"\0AAA\0BBCCC"),
            (12, b"D", b"\0AAA\0BBCCC\0D"),
            (15, b"EE", b"\0AAA\0BBCCC\0D\0\0EE"),
            (17, b"FFF", b"\0AAA\0BBCCC\0D\0\0EEFFF"),
            (20, b"GG", b"\0AAA\0BBCCC\0D\0\0EEFFFGG"),
            (22, b"HH", b"\0AAA\0BBCCC\0D\0\0EEFFFGGHH"),
            (24, b"I", b"\0AAA\0BBCCC\0D\0\0EEFFFGGHHI"),
            (3, b"JJJJ", b"\0AJJJJBCCC\0D\0\0EEFFFGGHHI"),
            (8, b"KKK", b"\0AJJJJBKKK\0D\0\0EEFFFGGHHI"),
            (11, b"LLL", b"\0AJJJJBKKKLLL\0EEFFFGGHHI"),
            (14, b"MMM", b"\0AJJJJBKKKLLLMMMFFFGGHHI"),
            (18, b"N", b"\0AJJJJBKKKLLLMMMFNFGGHHI"),
            (21, b"O", b"\0AJJJJBKKKLLLMMMFNFGOHHI"),
            (22, b"P", b"\0AJJJJBKKKLLLMMMFNFGOPHI"),
            (24, b"QQ", b"\0AJJJJBKKKLLLMMMFNFGOPHQQ"),
            (1, b"0", b"0AJJJJBKKKLLLMMMFNFGOPHQQ"),
        ]);
        run(isn, Policy::Last, &[
            (3, b"B", b"\0\0B"),
            (9, b"D", b"\0\0B\0\0\0\0\0D"),
            (12, b"EE", b"\0\0B\0\0\0\0\0D\0\0EE"),
            (2, b"AA", b"\0AA\0\0\0\0\0D\0\0EE"),
            (1, b"JJJJ", b"JJJJ\0\0\0\0D\0\0EE"),
            (8, b"LLL", b"JJJJ\0\0\0LLL\0EE"),
            (11, b"MMM", b"JJJJ\0\0\0LLLMMM"),
        ]);
        run(isn, Policy::Last, &[
            (1, b"CCC", b"CCC"),
            (15, b"HH", b"CCC\0\0\0\0\0\0\0\0\0\0\0HH"),
            (17, b"II", b"CCC\0\0\0\0\0\0\0\0\0\0\0HHII"),
            (1, b"KKK", b"KKK\0\0\0\0\0\0\0\0\0\0\0HHII"),
            (1, b"LLLL", b"LLLL\0\0\0\0\0\0\0\0\0\0HHII"),
            (15, b"P", b"LLLL\0\0\0\0\0\0\0\0\0\0PHII"),
            (15, b"QQ", b"LLLL\0\0\0\0\0\0\0\0\0\0QQII"),
        ]);
        run(isn, Policy::Last, &[
            (1, b"AA", b"AA"),
            (16, b"FFF", b"AA\0\0\0\0\0\0\0\0\0\0\0\0\0FFF"),
            (19, b"GG", b"AA\0\0\0\0\0\0\0\0\0\0\0\0\0FFFGG"),
            (2, b"JJ", b"AJJ\0\0\0\0\0\0\0\0\0\0\0\0FFFGG"),
            (20, b"O", b"AJJ\0\0\0\0\0\0\0\0\0\0\0\0FFFGO"),
            (17, b"N", b"AJJ\0\0\0\0\0\0\0\0\0\0\0\0FNFGO"),
        ]);
    }
}

#[test]
fn overlap_30() {
    let isn = 9;
    run(isn, Policy::Bsd, &[
        (3, b"BBB", b"\0\0BBB"),
        (1, b"AA", b"AABBB"),
    ]);
}

#[test]
fn overlap_31() {
    let isn = 9;
    run(isn, Policy::Bsd, &[
        (1, b"AA", b"AA"),
        (3, b"BBB", b"AABBB"),
    ]);
}

#[test]
fn overlap_32() {
    let isn = 0;
    run(isn, Policy::Bsd, &[
        (11, b"AAAAAAAAAA", b"\0\0\0\0\0\0\0\0\0\0AAAAAAAAAA"),
        (21, b"BBBBBBBBBB", b"\0\0\0\0\0\0\0\0\0\0AAAAAAAAAABBBBBBBBBB"),
        (41, b"CCCCCCCCCC", b"\0\0\0\0\0\0\0\0\0\0AAAAAAAAAABBBBBBBBBB\0\0\0\0\0\0\0\0\0\0CCCCCCCCCC"),
        (6, b"aaaaaaaaaaaaaaaaaaaa", b"\0\0\0\0\0aaaaaaaaaaaaaaaaaaaaBBBBB\0\0\0\0\0\0\0\0\0\0CCCCCCCCCC"),
        (1, b"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", b"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"),
    ]);
}
