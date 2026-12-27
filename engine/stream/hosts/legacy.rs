//! Destination OS selection for TCP reassembly, including host exceptions.
use super::*;
use crate::stream::Budget;
use crate::stream_size::Progress;

fn policies(exact: bool) -> Policies {
    let (windows, linux) = if exact {
        ("192.168.0.1", "192.168.0.2")
    } else {
        ("192.168.0.0/24,192.168.1.1", "192.168.1.0/24,192.168.0.1")
    };
    Policies::load(&BTreeMap::from([
        ("host-os-policy.windows.0".into(), windows.into()),
        ("host-os-policy.linux.0".into(), linux.into()),
    ])).unwrap()
}

fn pair(exact: bool, destinations: [(&str, Policy); 2]) {
    let budget = Budget::default().with_policies(policies(exact));
    for (dir, (dst, expected)) in destinations.into_iter().enumerate() {
        let mut stream = budget.stream();
        let mut progress = Progress::default();
        let base = 10 * (dir as u32 + 1);
        for (at, data) in [(base, b"AAA"), (base + 5, b"CCC"), (base + 4, b"CCC")] {
            let frame = crate::legacy::tcp_frame(80, dir, at, 20, 24, data);
            let mut packet = crate::decode::Packet::decode(101, &frame, false).unwrap();
            packet.dst = dst.parse().unwrap();
            stream.accept(&packet);
            progress.observe(at, false, 3);
            assert_eq!(stream.policy, expected);
        }
        assert_eq!(progress.next_seq(), Some(base + 3));
        assert_eq!(progress.wire_next(), Some(base + 8));
        assert_eq!(stream.pending(), b"AAA");
    }
    assert_eq!(budget.usage().0, 0);
}

#[test]
fn tcp_14() {
    pair(true, [("192.168.0.1", Policy::Windows), ("192.168.0.2", Policy::Linux)]);
}

#[test]
fn tcp_15() {
    pair(false, [("192.168.0.20", Policy::Windows), ("192.168.1.20", Policy::Linux)]);
}

#[test]
fn tcp_16() {
    pair(false, [("192.168.0.1", Policy::Linux), ("192.168.1.1", Policy::Windows)]);
}

#[test]
fn tcp_17() {
    pair(false, [("192.168.0.1", Policy::Linux), ("10.1.1.1", Policy::Bsd)]);
}

#[test]
fn tcp_18() {
    assert_eq!(policies(false).lookup("192.168.1.1".parse().unwrap()), Policy::Windows);
}

#[test]
fn tcp_19() {
    assert_eq!(policies(false).lookup("192.168.0.30".parse().unwrap()), Policy::Windows);
}

#[test]
fn tcp_20() {
    assert_eq!(policies(false).lookup("192.168.0.1".parse().unwrap()), Policy::Linux);
}

#[test]
fn tcp_21() {
    assert_eq!(policies(false).lookup("192.168.1.30".parse().unwrap()), Policy::Linux);
}

#[test]
fn tcp_22() {
    assert_eq!(policies(false).lookup("123.231.2.1".parse().unwrap()), Policy::Bsd);
}
