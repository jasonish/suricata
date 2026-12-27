//! CIDR ordering and mask cases from detect-engine-iponly.c.
use super::*;

#[test]
fn sig04() {
    // The native equivalent of the sorted CIDR list is a sorted sweep
    // of intervals. Check every prefix of the original insertion order.
    let prefixes = ["3.0.0.0/10", "0.0.0.0/11", "0.0.0.0/9", "1.0.0.0/10", "2.0.0.0/10"];
    for count in 0..=prefixes.len() {
        let mut ranges = Ranges::<u32>::default();
        for prefix in &prefixes[..count] {
            let net = prefix.parse::<ipnet::Ipv4Net>().unwrap();
            ranges.push(false, (net.network().into(), net.broadcast().into()));
        }
        let intervals = ranges.compile(false).unwrap();
        assert!(intervals.windows(2).all(|pair| pair[0].1 < pair[1].0));
        for start in [0, 0x200000, 0x800000, 1 << 24, 2 << 24, 3 << 24, 4 << 24] {
            let ip = std::net::Ipv4Addr::from(start);
            let expected = prefixes[..count].iter().any(|s| s.parse::<ipnet::Ipv4Net>().unwrap().contains(&ip));
            assert_eq!(contains(&intervals, start), expected, "after {count} insertions, {ip}");
        }
    }
}

#[test]
fn bug5066v2() {
    let (network, last) = address("1.2.3.4/24").unwrap();
    assert_eq!(network, "1.2.3.0".parse::<IpAddr>().unwrap());
    assert_eq!(last, "1.2.3.255".parse::<IpAddr>().unwrap());
}

#[test]
fn bug5066v3() {
    let (network, last) = address("1.2.3.64/26").unwrap();
    assert_eq!(network, "1.2.3.64".parse::<IpAddr>().unwrap());
    assert_eq!(last, "1.2.3.127".parse::<IpAddr>().unwrap());
}

#[test]
fn bug5066v4() {
    let (network, last) = address("2000::1:1/122").unwrap();
    assert_eq!(network, "2000:0000:0000:0000:0000:0000:0001:0000".parse::<IpAddr>().unwrap());
    assert_eq!(last, "2000::1:3f".parse::<IpAddr>().unwrap());
}

#[test]
fn bug5066v5() {
    let (network, last) = address("2000::1:40/122").unwrap();
    assert_eq!(network, "2000:0000:0000:0000:0000:0000:0001:0040".parse::<IpAddr>().unwrap());
    assert_eq!(last, "2000::1:7f".parse::<IpAddr>().unwrap());
}

#[test]
fn bug5168v1() {
    let (network, last) = address("1.2.3.64/0.0.0.0").unwrap();
    assert_eq!(network, "0.0.0.0".parse::<IpAddr>().unwrap());
    assert_eq!(last, "255.255.255.255".parse::<IpAddr>().unwrap());
}

#[test]
fn bug5168v2() {
    assert!(address("0.0.0.5/0.0.0.5").is_err());
}

fn ipv4(address: &str) -> u32 {
    address.parse::<std::net::Ipv4Addr>().unwrap().into()
}

fn complement(ranges: &[(u32, u32)]) -> Intervals<u32> {
    let mut exclusions = Ranges::default();
    for &pair in ranges {
        exclusions.push(true, pair);
    }
    exclusions.compile(false).unwrap()
}

#[test]
fn ipv4testaddresscmp01() {
    // Compare both compiled differences. A strict subset has no
    // addresses outside the other range, a superset has the converse.
    let difference = |a, b| {
        let mut ranges = Ranges::<u32>::default();
        ranges.push(false, a);
        ranges.push(true, b);
        ranges.compile(false).unwrap()
    };
    for (a, b, relation, expected) in [
        (("1.2.3.4", "192.168.1.1"), ("1.2.3.4", "192.168.1.1"), "EQ", true),
        (("1.2.3.4", "192.168.1.1"), ("1.2.3.3", "192.168.1.1"), "ES", true),
        (("1.2.3.4", "192.168.1.1"), ("1.2.3.4", "192.168.1.2"), "ES", true),
        (("1.2.3.4", "192.168.1.2"), ("1.2.3.3", "192.168.1.2"), "ES", true),
        (("1.2.3.4", "192.168.1.1"), ("1.2.3.3", "192.168.1.2"), "ES", true),
        (("1.2.3.4", "192.168.1.2"), ("1.2.3.4", "192.168.1.1"), "ES", false),
        (("1.2.3.4", "192.168.1.2"), ("1.2.3.4", "192.168.1.1"), "EB", true),
        (("1.2.3.3", "192.168.1.1"), ("1.2.3.4", "192.168.1.1"), "EB", true),
        (("1.2.3.3", "192.168.1.2"), ("1.2.3.4", "192.168.1.1"), "EB", true),
        (("1.2.3.5", "192.168.1.2"), ("1.2.3.4", "192.168.1.1"), "EB", false),
        (("1.2.3.3", "128.128.128.128"), ("128.128.128.128", "192.168.1.1"), "LE", true),
        (("1.2.3.3", "170.170.170.170"), ("128.128.128.128", "192.168.1.1"), "LE", true),
        (("170.170.170.170", "180.180.180.180"), ("170.170.170.170", "192.168.1.1"), "LE", false),
        (("170.170.170.169", "180.180.180.180"), ("170.170.170.170", "192.168.1.1"), "LE", true),
        (("170.170.170.169", "192.168.1.1"), ("170.170.170.170", "192.168.1.1"), "LE", false),
        (("1.2.3.4", "170.170.170.170"), ("180.180.180.180", "192.168.1.1"), "LT", true),
        (("1.2.3.4", "185.185.185.185"), ("180.180.180.180", "192.168.1.1"), "LT", false),
        (("1.2.3.4", "180.180.180.180"), ("180.180.180.180", "192.168.1.1"), "LT", false),
        (("1.2.3.4", "192.168.1.2"), ("180.180.180.180", "192.168.1.1"), "LT", false),
        (("1.2.3.4", "192.168.1.1"), ("180.180.180.180", "192.168.1.1"), "LT", false),
        (("1.2.3.4", "170.170.170.170"), ("1.2.3.4", "192.168.1.1"), "LT", false),
        (("128.128.128.128", "192.168.1.1"), ("1.2.3.3", "128.128.128.128"), "GE", true),
        (("128.128.128.128", "192.168.1.1"), ("1.2.3.3", "170.170.170.170"), "GE", true),
        (("170.170.170.170", "192.168.1.1"), ("170.170.170.170", "180.180.180.180"), "GE", false),
        (("170.170.170.170", "192.168.1.1"), ("170.170.170.169", "180.180.180.180"), "GE", true),
        (("170.170.170.169", "192.168.1.2"), ("170.170.170.170", "192.168.1.1"), "GE", false),
        (("170.170.170.170", "192.168.1.1"), ("170.170.169.170", "192.168.1.1"), "GE", false),
        (("192.168.1.2", "200.200.200.200"), ("170.170.170.170", "185.185.185.185"), "GT", true),
        (("192.168.1.2", "200.200.200.200"), ("170.170.170.170", "192.168.1.2"), "GT", false),
        (("182.168.1.2", "200.200.200.200"), ("170.170.170.170", "192.168.1.2"), "GT", false),
    ] {
        let (a, b) = ((ipv4(a.0), ipv4(a.1)), (ipv4(b.0), ipv4(b.1)));
        let left = difference(a, b);
        let right = difference(b, a);
        let actual = match (left.is_empty(), right.is_empty()) {
            (true, true) => "EQ",
            (true, false) => "ES",
            (false, true) => "EB",
            (false, false) if left.as_ref() == [a] && a.1 < b.0 => "LT",
            (false, false) if left.as_ref() == [a] => "GT",
            (false, false) if left[0].0 < right[0].0 => "LE",
            (false, false) => "GE",
        };
        assert_eq!(relation == actual, expected, "{a:?}, {b:?}, {relation}, {actual}");
    }
}

#[test]
fn ipv4iscompleteipspace02() {
    let mut ranges = Vec::new();
    ranges.push((ipv4("0.0.0.0"), ipv4("255.255.255.255")));
    assert!(complement(&ranges).is_empty());
    ranges.clear();
    ranges.push((ipv4("0.0.0.1"), ipv4("255.255.255.255")));
    assert!(!complement(&ranges).is_empty());
    ranges.clear();
    ranges.push((ipv4("0.0.0.0"), ipv4("255.255.255.254")));
    assert!(!complement(&ranges).is_empty());
}

#[test]
fn ipv4iscompleteipspace03() {
    let mut ranges = Vec::new();
    ranges.push((ipv4("0.0.0.0"), ipv4("1.2.3.4")));
    assert!(!complement(&ranges).is_empty());
    ranges.push((ipv4("1.2.3.5"), ipv4("126.36.62.61")));
    assert!(!complement(&ranges).is_empty());
    ranges.push((ipv4("126.36.62.62"), ipv4("222.52.21.62")));
    assert!(!complement(&ranges).is_empty());
    ranges.push((ipv4("222.52.21.63"), ipv4("255.255.255.254")));
    assert!(!complement(&ranges).is_empty());
    ranges.push((ipv4("255.255.255.255"), ipv4("255.255.255.255")));
    assert!(complement(&ranges).is_empty());
}

#[test]
fn ipv4iscompleteipspace04() {
    let mut ranges = Vec::new();
    ranges.push((ipv4("0.0.0.0"), ipv4("1.2.3.4")));
    assert!(!complement(&ranges).is_empty());
    ranges.push((ipv4("1.2.3.5"), ipv4("126.36.62.61")));
    assert!(!complement(&ranges).is_empty());
    ranges.push((ipv4("126.36.62.62"), ipv4("222.52.21.62")));
    assert!(!complement(&ranges).is_empty());
    ranges.push((ipv4("222.52.21.64"), ipv4("255.255.255.254")));
    assert!(!complement(&ranges).is_empty());
    ranges.push((ipv4("255.255.255.255"), ipv4("255.255.255.255")));
    assert!(!complement(&ranges).is_empty());
}

#[test]
fn ipv4cutnot05() {
    let ranges = Networks::parse("!0.0.0.0-255.255.255.255", &Default::default());
    assert!(ranges.is_err());
}

#[test]
fn ipv4cutnot06() {
    let ranges = Networks::parse("!0.0.0.0-1.2.3.4", &Default::default());
    assert_eq!(&*ranges.unwrap().v4, &[
        (ipv4("1.2.3.5"), ipv4("255.255.255.255")),
    ]);
}

#[test]
fn ipv4cutnot07() {
    let ranges = Networks::parse("!1.2.3.4-255.255.255.255", &Default::default());
    assert_eq!(&*ranges.unwrap().v4, &[
        (ipv4("0.0.0.0"), ipv4("1.2.3.3")),
    ]);
}

#[test]
fn ipv4cutnot08() {
    let ranges = Networks::parse("!1.2.3.4-1.2.3.4", &Default::default());
    assert_eq!(&*ranges.unwrap().v4, &[
        (ipv4("0.0.0.0"), ipv4("1.2.3.3")),
        (ipv4("1.2.3.5"), ipv4("255.255.255.255")),
    ]);
}

#[test]
fn ipv4cutnot09() {
    let ranges = Networks::parse("!1.2.3.4-192.168.1.2", &Default::default());
    assert_eq!(&*ranges.unwrap().v4, &[
        (ipv4("0.0.0.0"), ipv4("1.2.3.3")),
        (ipv4("192.168.1.3"), ipv4("255.255.255.255")),
    ]);
}
