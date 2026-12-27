//! DetectAddressParseSingle, DetectAddressMatch and range operations.
//! Expectations are inclusive, in network byte order, including /0 and
//! both ends of the address space.
use super::*;
use std::net::{Ipv4Addr, Ipv6Addr};

fn as_ips(networks: &Networks) -> Vec<(IpAddr, IpAddr)> {
    let v4 = networks.v4.iter().map(|&(a, b)| (Ipv4Addr::from(a).into(), Ipv4Addr::from(b).into()));
    let v6 = networks.v6.iter().map(|&(a, b)| (Ipv6Addr::from(a).into(), Ipv6Addr::from(b).into()));
    v4.chain(v6).collect()
}

fn check(input: &str, expected: &[&str]) {
    let group = Networks::parse(input, &Variables::new()).unwrap();
    let bounds: Vec<_> = expected.iter().map(|s| {
        let (a, b) = s.split_once('-').unwrap_or((s, s));
        (a.parse().unwrap(), b.parse().unwrap())
    }).collect();
    assert_eq!(as_ips(&group), bounds);
    for (a, b) in bounds {
        assert!(group.matches(a));
        assert!(group.matches(b));
    }
}

fn single(input: &str, first: &str, last: &str) {
    let mut group = AddressGroups::default();
    group.add(input, &mut Expression::new(&Variables::new()), 0).unwrap();
    if input.starts_with('!') {
        assert!(group.v4.positive.is_empty() && group.v6.positive.is_empty());
        group.v4.positive = std::mem::take(&mut group.v4.negative);
        group.v6.positive = std::mem::take(&mut group.v6.negative);
    }
    let bounds = as_ips(&group.compile().unwrap());
    assert_eq!(bounds, [(first.parse().unwrap(), last.parse().unwrap())]);
}

macro_rules! parse_tests {
    ($($name:ident, $input:literal, $first:literal, $last:literal;)+) => {$(
        #[test]
        fn $name() { single($input, $first, $last); }
    )+};
}

parse_tests! {
    parse01, "1.2.3.4", "1.2.3.4", "1.2.3.4";
    parse02, "1.2.3.4", "1.2.3.4", "1.2.3.4";
    parse03, "1.2.3.4/255.255.255.0", "1.2.3.0", "1.2.3.255";
    parse04, "1.2.3.4/255.255.255.0", "1.2.3.0", "1.2.3.255";
    parse04bug5081, "1.2.3.64/26", "1.2.3.64", "1.2.3.127";
    parse05, "1.2.3.4/24", "1.2.3.0", "1.2.3.255";
    parse06, "1.2.3.4/24", "1.2.3.0", "1.2.3.255";
    parse07, "2001::/3", "2000::", "3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff";
    parse08, "2001::/3", "2000::", "3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff";
    parse09, "2001::1/128", "2001::1", "2001::1";
    parse10, "2001::/128", "2001::", "2001::";
    parse11, "2001::/48", "2001::", "2001::ffff:ffff:ffff:ffff:ffff";
    parse12, "2001::/48", "2001::", "2001::ffff:ffff:ffff:ffff:ffff";
    parse13, "2001::/16", "2001::", "2001:ffff:ffff:ffff:ffff:ffff:ffff:ffff";
    parse14, "2001::/16", "2001::", "2001:ffff:ffff:ffff:ffff:ffff:ffff:ffff";
    parse15, "2001::/0", "::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff";
    parse16, "2001::/0", "::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff";
    parse17, "1.2.3.4-1.2.3.6", "1.2.3.4", "1.2.3.6";
    parse18, "1.2.3.4-1.2.3.6", "1.2.3.4", "1.2.3.6";
    parse20, "2001::1-2001::4", "2001::1", "2001::4";
    parse21, "2001::1-2001::4", "2001::1", "2001::4";
    parse27, "!192.168.0.1", "192.168.0.1", "192.168.0.1";
    parse28, "!1.2.3.4", "1.2.3.4", "1.2.3.4";
    parse29, "!1.2.3.0/24", "1.2.3.0", "1.2.3.255";
    parse30, "!1.2.3.4/24", "1.2.3.0", "1.2.3.255";
    parse32, "!2001::1", "2001::1", "2001::1";
    parse33, "!2001::1", "2001::1", "2001::1";
    parse34, "!2001::/16", "2001::", "2001:ffff:ffff:ffff:ffff:ffff:ffff:ffff";
    parse35, "!2001::/16", "2001::", "2001:ffff:ffff:ffff:ffff:ffff:ffff:ffff";
    parse36, "ffff::/16", "ffff::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff";
    parse37, "::/0", "::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff";
}

#[test]
fn parse19() {
    assert!(Networks::parse("1.2.3.6-1.2.3.4", &Variables::new()).is_err());
}

#[test]
fn parse22() {
    assert!(Networks::parse("2001::4-2001::1", &Variables::new()).is_err());
}

#[test]
fn parse23() {
    check("any", &["0.0.0.0-255.255.255.255", "::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"]);
}

#[test]
fn parse24() {
    check("Any", &["0.0.0.0-255.255.255.255", "::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"]);
}

#[test]
fn parse25() {
    check("ANY", &["0.0.0.0-255.255.255.255", "::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"]);
}

#[test]
fn parse26() {
    let group = |n| format!("{}1.2.3.4{}", "[".repeat(n), "]".repeat(n));
    check(&group(63), &["1.2.3.4"]);
    assert!(Networks::parse(&group(64), &Variables::new()).is_err());
}

#[test]
fn parse31() {
    assert!(Networks::parse("!any", &Variables::new()).is_err());
}

#[test]
fn parseinvalidmask01() {
    assert!(Networks::parse("192.168.2.0/33", &Variables::new()).is_err());
}

#[test]
fn parseinvalidmask02() {
    assert!(Networks::parse("192.168.2.0/255.255.257.0", &Variables::new()).is_err());
}

#[test]
fn parseinvalidmask03() {
    assert!(Networks::parse("192.168.2.0/blue", &Variables::new()).is_err());
}

macro_rules! address_matches {
    ($($name:ident, $network:literal, $ip:literal, $result:literal;)+) => {$(
        #[test]
        fn $name() {
            let networks = Networks::parse($network, &Variables::new()).unwrap();
            assert_eq!(networks.matches($ip.parse().unwrap()), $result);
        }
    )+};
}

address_matches! {
    match01, "1.2.3.4/24", "1.2.3.4", true;
    match02, "1.2.3.4/25", "1.2.3.127", true;
    match03, "1.2.3.4/25", "1.2.3.128", false;
    match04, "1.2.3.4/25", "1.2.2.255", false;
    match05, "1.2.3.4/32", "1.2.3.4", true;
    match06, "0.0.0.0/0.0.0.0", "1.2.3.4", true;
    match07, "2001::/3", "2001::1", true;
    match08, "2001::/3", "1999:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false;
    match09, "2001::1/128", "2001::2", false;
    match10, "2001::1/126", "2001::2", true;
    match11, "2001::1/127", "2001::3", false;
}

#[test]
fn cut01() {
    check("1.2.3.0/255.255.255.0,1.2.2.0-1.2.3.4", &["1.2.2.0-1.2.2.255", "1.2.3.0-1.2.3.4", "1.2.3.5-1.2.3.255"]);
}

#[test]
fn cut02() {
    check("1.2.3.0/255.255.255.0,1.2.2.0-1.2.3.4", &["1.2.2.0-1.2.2.255", "1.2.3.0-1.2.3.4", "1.2.3.5-1.2.3.255"]);
}

#[test]
fn cut03() {
    check("1.2.3.0/255.255.255.0,1.2.2.0-1.2.3.4", &["1.2.2.0-1.2.2.255", "1.2.3.0-1.2.3.4", "1.2.3.5-1.2.3.255"]);
}

#[test]
fn cut04() {
    check("1.2.3.3-1.2.3.6,1.2.3.0-1.2.3.5", &["1.2.3.0-1.2.3.2", "1.2.3.3-1.2.3.5", "1.2.3.6"]);
}

#[test]
fn cut05() {
    check("1.2.3.3-1.2.3.6,1.2.3.0-1.2.3.9", &["1.2.3.0-1.2.3.2", "1.2.3.3-1.2.3.6", "1.2.3.7-1.2.3.9"]);
}

#[test]
fn cut06() {
    check("1.2.3.0-1.2.3.9,1.2.3.3-1.2.3.6", &["1.2.3.0-1.2.3.2", "1.2.3.3-1.2.3.6", "1.2.3.7-1.2.3.9"]);
}

#[test]
fn cut07() {
    check("1.2.3.0-1.2.3.6,1.2.3.0-1.2.3.9", &["1.2.3.0-1.2.3.6", "1.2.3.7-1.2.3.9"]);
}

#[test]
fn cut08() {
    check("1.2.3.3-1.2.3.9,1.2.3.0-1.2.3.9", &["1.2.3.0-1.2.3.2", "1.2.3.3-1.2.3.9"]);
}

#[test]
fn cut09() {
    check("1.2.3.0-1.2.3.9,1.2.3.0-1.2.3.6", &["1.2.3.0-1.2.3.6", "1.2.3.7-1.2.3.9"]);
}

#[test]
fn cut10() {
    check("1.2.3.0-1.2.3.9,1.2.3.3-1.2.3.9", &["1.2.3.0-1.2.3.2", "1.2.3.3-1.2.3.9"]);
}

#[test]
fn cut_not01() {
    assert!(Networks::parse("!::-FFFF:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF", &Variables::new()).is_err());
}

#[test]
fn cut_not02() {
    check("!::-2000::0", &["2000::1-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"]);
}

#[test]
fn cut_not03() {
    check("!2000::1-FFFF:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF", &["::-2000::"]);
}

#[test]
fn cut_not04() {
    check("!2000::1-2000::1", &["::-2000::", "2000::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"]);
}

#[test]
fn cut_not05() {
    check("!2000::1-2000::20", &["::-2000::", "2000::21-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"]);
}

// The native engine tests range relations by looking up the endpoints.
// SC's ES/EB are subset and superset, LE/GE are partial overlaps.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum Relation { Equal, Inside, Contains, Before, After, Left, Right }

use Relation::*;

fn relation(a: &str, b: &str) -> Relation {
    let first = Networks::parse(a, &Variables::new()).unwrap();
    let second = Networks::parse(b, &Variables::new()).unwrap();
    let (a0, a1) = as_ips(&first)[0];
    let (b0, b1) = as_ips(&second)[0];
    match (second.matches(a0), second.matches(a1), first.matches(b0), first.matches(b1)) {
        (true, true, true, true) => Equal,
        (true, true, _, _) => Inside,
        (_, _, true, true) => Contains,
        (false, true, true, false) => Left,
        (true, false, false, true) => Right,
        _ if a1 < b0 => Before,
        _ => After,
    }
}

macro_rules! comparisons {
    ($($name:ident, $a:literal, $b:literal, $relation:ident;)+) => {$(
        #[test]
        fn $name() { assert_eq!(relation($a, $b), $relation); }
    )+};
}

comparisons! {
    cmp01, "192.168.0.0/255.255.255.0", "192.168.0.0/255.255.255.0", Equal;
    cmp02, "192.168.0.0/255.255.0.0", "192.168.0.0/255.255.255.0", Contains;
    cmp03, "192.168.0.0/255.255.255.0", "192.168.0.0/255.255.0.0", Inside;
    cmp04, "192.168.0.0/255.255.255.0", "192.168.1.0/255.255.255.0", Before;
    cmp05, "192.168.1.0/255.255.255.0", "192.168.0.0/255.255.255.0", After;
    cmp06, "192.168.1.0/255.255.0.0", "192.168.0.0/255.255.0.0", Equal;
    cmpipv407, "192.168.1.0/255.255.255.0", "192.168.1.128-192.168.2.128", Left;
    cmpipv408, "192.168.1.128-192.168.2.128", "192.168.1.0/255.255.255.0", Right;
    cmp07, "2001::/3", "2001::1/3", Equal;
    cmp08, "2001::/3", "2001::/8", Contains;
    cmp09, "2001::/8", "2001::/3", Inside;
    cmp10, "2001:1:2:3:0:0:0:0/64", "2001:1:2:4:0:0:0:0/64", Before;
    cmp11, "2001:1:2:4:0:0:0:0/64", "2001:1:2:3:0:0:0:0/64", After;
    cmp12, "2001:1:2:3:1:0:0:0/64", "2001:1:2:3:2:0:0:0/64", Equal;
}

#[test]
fn ipv6_compare() {
    assert_eq!(relation("2000::1-2000::10", "2000::1-2000::10"), Equal);
    assert_eq!(relation("2000::1-2000::10", "2000::0-2000::10"), Inside);
    assert_eq!(relation("2000::1-2000::10", "2000::1-2000::11"), Inside);
    assert_eq!(relation("2000::1-2000::10", "2000::0-2000::10"), Inside);
    assert_eq!(relation("2000::1-2000::10", "2000::0-2000::11"), Inside);
    assert_ne!(relation("2000::1-2000::11", "2000::1-2000::10"), Inside);
    assert_eq!(relation("2000::1-2000::11", "2000::1-2000::10"), Contains);
    assert_eq!(relation("2000::0-2000::10", "2000::1-2000::10"), Contains);
    assert_eq!(relation("2000::0-2000::11", "2000::1-2000::10"), Contains);
    assert_ne!(relation("2000::1-2000::11", "2000::0-2000::10"), Contains);
    assert_eq!(relation("2000::0-2000::10", "2000::10-2000::20"), Left);
    assert_eq!(relation("2000::1-2000::15", "2000::10-2000::20"), Left);
    assert_ne!(relation("2000::1-2000::10", "2000::1-2000::20"), Left);
    assert_eq!(relation("2000::0-2000::10", "2000::1-2000::20"), Left);
    assert_ne!(relation("2000::0-2000::10", "2000::1-2000::10"), Left);
    assert_eq!(relation("2000::1-2000::10", "2000::15-2000::20"), Before);
    assert_ne!(relation("2000::1-2000::15", "2000::10-2000::20"), Before);
    assert_ne!(relation("2000::1-2000::10", "2000::10-2000::20"), Before);
    assert_ne!(relation("2000::1-2000::19", "2000::10-2000::20"), Before);
    assert_ne!(relation("2000::1-2000::20", "2000::10-2000::20"), Before);
    assert_ne!(relation("2000::1-2000::10", "2000::1-2000::20"), Before);
    assert_eq!(relation("2000::10-2000::20", "2000::1-2000::10"), Right);
    assert_eq!(relation("2000::10-2000::20", "2000::1-2000::15"), Right);
    assert_ne!(relation("2000::1-2000::20", "2000::1-2000::15"), Right);
    assert_eq!(relation("2000::1-2000::20", "2000::0-2000::10"), Right);
    assert_ne!(relation("2000::0-2000::20", "2000::1-2000::19"), Right);
    assert_ne!(relation("2000::1-2000::20", "2000::0-2000::20"), Right);
    assert_eq!(relation("2000::15-2000::20", "2000::1-2000::10"), After);
    assert_ne!(relation("2000::15-2000::20", "2000::1-2000::15"), After);
    assert_ne!(relation("2000::10-2000::20", "2000::1-2000::10"), After);
}

// The IPv6 interval operations use a single native u128. Exercise each
// ordering through the same endpoint comparisons as packet lookup.
fn v6(text: &str) -> u128 {
    let nets = Networks::parse(text, &Variables::new()).unwrap();
    assert_eq!(nets.v6.len(), 1);
    nets.v6[0].0
}

macro_rules! ipv6_order {
    ($($name:ident, $a:literal, $b:literal, $op:ident, $want:literal;)+) => {$(
        #[test]
        fn $name() {
            let a = v6($a);
            let b = v6($b);
            let le = contains(&[(0, b)], a);
            let ge = contains(&[(b, u128::MAX)], a);
            let result = match stringify!($op) {
                "gt" => !le,
                "lt" => !ge,
                "eq" => le && ge,
                "le" => le,
                "ge" => ge,
                _ => unreachable!(),
            };
            assert_eq!(result, $want);
        }
    )+};
}

ipv6_order! {
    gt01, "0:1:0:2:0:3:0:4", "::2:0:3:0:4", gt, true;
    gt02, "::2:0:3:0:4", "0:1:0:2:0:3:0:4", gt, false;
    gt03, "0:1:0:2:0:3:0:4", "0:1:0:2:0:3:0:4", gt, false;
    gt04, "0:1:0:2:0:3:0:5", "0:1:0:2:0:3:0:4", gt, true;
    lt01, "::2:0:3:0:4", "0:1:0:2:0:3:0:4", lt, true;
    lt02, "0:1:0:2:0:3:0:4", "::2:0:3:0:4", lt, false;
    lt03, "0:1:0:2:0:3:0:4", "0:1:0:2:0:3:0:4", lt, false;
    lt04, "0:1:0:2:0:3:0:4", "0:1:0:2:0:3:0:5", lt, true;
    eq01, "::2:0:3:0:4", "0:1:0:2:0:3:0:4", eq, false;
    eq02, "0:1:0:2:0:3:0:4", "::2:0:3:0:4", eq, false;
    eq03, "0:1:0:2:0:3:0:4", "0:1:0:2:0:3:0:4", eq, true;
    eq04, "0:1:0:2:0:3:0:4", "0:1:0:2:0:3:0:5", eq, false;
    le01, "::2:0:3:0:4", "0:1:0:2:0:3:0:4", le, true;
    le02, "0:1:0:2:0:3:0:4", "::2:0:3:0:4", le, false;
    le03, "0:1:0:2:0:3:0:4", "0:1:0:2:0:3:0:4", le, true;
    le04, "0:1:0:2:0:3:0:4", "0:1:0:2:0:3:0:5", le, true;
    le05, "1999:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "2000::0", le, true;
    ge01, "::2:0:3:0:4", "0:1:0:2:0:3:0:4", ge, false;
    ge02, "0:1:0:2:0:3:0:4", "::2:0:3:0:4", ge, true;
    ge03, "0:1:0:2:0:3:0:4", "0:1:0:2:0:3:0:4", ge, true;
    ge04, "0:1:0:2:0:3:0:4", "0:1:0:2:0:3:0:5", ge, false;
    ge05, "1999:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "2000::0", ge, false;
}

#[test]
fn sub_one01() {
    let ranges = Networks::parse("!2000::1-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", &Variables::new()).unwrap();
    assert_eq!(ranges.v6[0].1, v6("2000::0"));
}

#[test]
fn sub_one02() {
    let ranges = Networks::parse("!2000::0-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", &Variables::new()).unwrap();
    assert_eq!(ranges.v6[0].1, v6("1FFF:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF"));
}

#[test]
fn add_one01() {
    let ranges = Networks::parse("!::-2000::0", &Variables::new()).unwrap();
    assert_eq!(ranges.v6[0].0, v6("2000::1"));
}

#[test]
fn add_one02() {
    let ranges = Networks::parse("!::-1FFF:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF", &Variables::new()).unwrap();
    assert_eq!(ranges.v6[0].0, v6("2000::0"));
}

// Repeated insertions share the same groups as a comma-separated list.
// Retain every cut boundary so insertion order and overlap are observable.
macro_rules! groups {
    ($($name:ident, $input:literal, $expected:expr;)+) => {$(
        #[test]
        fn $name() { check($input, &$expected); }
    )+};
}

groups! {
    group01, "1.2.3.4", ["1.2.3.4"];
    group02, "1.2.3.4", ["1.2.3.4"];
    group03, "1.2.3.4,1.2.3.3", ["1.2.3.3", "1.2.3.4"];
    group04, "1.2.3.4,1.2.3.3,1.2.3.2", ["1.2.3.2", "1.2.3.3", "1.2.3.4"];
    group05, "1.2.3.2,1.2.3.3,1.2.3.4", ["1.2.3.2", "1.2.3.3", "1.2.3.4"];
    group06, "1.2.3.2,1.2.3.2", ["1.2.3.2"];
    group07, "10.0.0.0/8,10.10.10.10", ["10.0.0.0-10.10.10.9", "10.10.10.10",
        "10.10.10.11-10.255.255.255"];
    group08, "10.10.10.10,10.0.0.0/8", ["10.0.0.0-10.10.10.9", "10.10.10.10",
        "10.10.10.11-10.255.255.255"];
    group09, "10.10.10.0/24,10.10.10.10-10.10.11.1", ["10.10.10.0-10.10.10.9",
        "10.10.10.10-10.10.10.255", "10.10.11.0-10.10.11.1"];
    group10, "10.10.10.10-10.10.11.1,10.10.10.0/24", ["10.10.10.0-10.10.10.9",
        "10.10.10.10-10.10.10.255", "10.10.11.0-10.10.11.1"];
    group11, "10.10.10.10-10.10.11.1,10.10.10.0/24,0.0.0.0/0", ["0.0.0.0-10.10.9.255",
        "10.10.10.0-10.10.10.9", "10.10.10.10-10.10.10.255", "10.10.11.0-10.10.11.1",
        "10.10.11.2-255.255.255.255"];
    group12, "10.10.10.10-10.10.11.1,0.0.0.0/0,10.10.10.0/24", ["0.0.0.0-10.10.9.255",
        "10.10.10.0-10.10.10.9", "10.10.10.10-10.10.10.255", "10.10.11.0-10.10.11.1",
        "10.10.11.2-255.255.255.255"];
    group13, "0.0.0.0/0,10.10.10.10-10.10.11.1,10.10.10.0/24", ["0.0.0.0-10.10.9.255",
        "10.10.10.0-10.10.10.9", "10.10.10.10-10.10.10.255", "10.10.11.0-10.10.11.1",
        "10.10.11.2-255.255.255.255"];
    groupipv414, "!1.2.3.4", ["0.0.0.0-1.2.3.3", "1.2.3.5-255.255.255.255"];
    groupipv415, "!0.0.0.0", ["0.0.0.1-255.255.255.255"];
    groupipv416, "!255.255.255.255", ["0.0.0.0-255.255.255.254"];
    group14, "2001::1", ["2001::1"];
    group15, "2001::1", ["2001::1"];
    group16, "2001::4,2001::3", ["2001::3", "2001::4"];
    group17, "2001::4,2001::3,2001::2", ["2001::2", "2001::3", "2001::4"];
    group18, "2001::2,2001::3,2001::4", ["2001::2", "2001::3", "2001::4"];
    group19, "2001::2,2001::2", ["2001::2"];
    group20, "2000::/3,2001::4", ["2000::-2001::3", "2001::4",
        "2001::5-3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"];
    group21, "2001::4,2000::/3", ["2000::-2001::3", "2001::4",
        "2001::5-3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"];
    group22, "2000::/3,2001::4-2001::6", ["2000::-2001::3", "2001::4-2001::6",
        "2001::7-3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"];
    group23, "2001::4-2001::6,2000::/3", ["2000::-2001::3", "2001::4-2001::6",
        "2001::7-3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"];
    group24, "2001::4-2001::6,2001::/3,::/0", ["::-1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        "2000::-2001::3", "2001::4-2001::6", "2001::7-3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        "4000::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"];
    group25, "2001::4-2001::6,::/0,2001::/3", ["::-1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        "2000::-2001::3", "2001::4-2001::6", "2001::7-3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        "4000::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"];
    group26, "::/0,2001::4-2001::6,2001::/3", ["::-1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        "2000::-2001::3", "2001::4-2001::6", "2001::7-3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        "4000::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"];
    group27, "[1.2.3.4]", ["1.2.3.4"];
    group28, "[1.2.3.4,4.3.2.1]", ["1.2.3.4", "4.3.2.1"];
    group29, "[1.2.3.4,4.3.2.1,10.10.10.10]", ["1.2.3.4", "4.3.2.1", "10.10.10.10"];
    group30, "[[1.2.3.4,2.3.4.5],4.3.2.1,[10.10.10.10,11.11.11.11]]", ["1.2.3.4", "2.3.4.5", "4.3.2.1",
        "10.10.10.10", "11.11.11.11"];
    group31, "[[1.2.3.4,[2.3.4.5,3.4.5.6]],4.3.2.1,[10.10.10.10,[11.11.11.11,12.12.12.12]]]",
        ["1.2.3.4", "2.3.4.5", "3.4.5.6", "4.3.2.1", "10.10.10.10", "11.11.11.11", "12.12.12.12"];
    group32,
        "[[1.2.3.4,[2.3.4.5,[3.4.5.6,4.5.6.7]]],4.3.2.1,[10.10.10.10,[11.11.11.11,[12.12.12.12,13.13.13.13]]]]",
        ["1.2.3.4", "2.3.4.5", "3.4.5.6", "4.3.2.1", "4.5.6.7", "10.10.10.10", "11.11.11.11",
        "12.12.12.12", "13.13.13.13"];
    group33, "![1.1.1.1,[2.2.2.2,[3.3.3.3,4.4.4.4]]]", ["0.0.0.0-1.1.1.0", "1.1.1.2-2.2.2.1",
        "2.2.2.3-3.3.3.2", "3.3.3.4-4.4.4.3", "4.4.4.5-255.255.255.255"];
    group34, "[1.0.0.0/8,![1.1.1.1,[1.2.1.1,1.3.1.1]]]", ["1.0.0.0-1.1.1.0", "1.1.1.2-1.2.1.0",
        "1.2.1.2-1.3.1.0", "1.3.1.2-1.255.255.255"];
    group35, "[1.0.0.0/8,[2.0.0.0/8,![1.1.1.1,2.2.2.2]]]", ["1.0.0.0-1.1.1.0", "1.1.1.2-1.255.255.255",
        "2.0.0.0-2.2.2.1", "2.2.2.3-2.255.255.255"];
    group36, "[1.0.0.0/8,[2.0.0.0/8,[3.0.0.0/8,!1.1.1.1]]]", ["1.0.0.0-1.1.1.0",
        "1.1.1.2-1.255.255.255", "2.0.0.0-2.255.255.255", "3.0.0.0-3.255.255.255"];
    group37, "[0.0.0.0/0,::/0]", ["0.0.0.0-255.255.255.255",
        "::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"];
    group38, "![192.168.0.0/16,!192.168.14.0/24]", ["0.0.0.0-192.167.255.255",
        "192.168.14.0-192.168.14.255", "192.169.0.0-255.255.255.255"];
    group39, "[![192.168.0.0/16,!192.168.14.0/24]]", ["0.0.0.0-192.167.255.255",
        "192.168.14.0-192.168.14.255", "192.169.0.0-255.255.255.255"];
    group40, "[![192.168.0.0/16,[!192.168.14.0/24]]]", ["0.0.0.0-192.167.255.255",
        "192.168.14.0-192.168.14.255", "192.169.0.0-255.255.255.255"];
    group41, "[![192.168.0.0/16,![192.168.14.0/24]]]", ["0.0.0.0-192.167.255.255",
        "192.168.14.0-192.168.14.255", "192.169.0.0-255.255.255.255"];
    group42, "[2001::/3]", ["2000::-3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"];
    group43, "[2001::/3,!3000::/5]", ["2000::-2fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        "3800::-3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"];
    group44, "3ffe:ffff:7654:feda:1245:ba98:3210:4562/96",
        ["3ffe:ffff:7654:feda:1245:ba98::-3ffe:ffff:7654:feda:1245:ba98:ffff:ffff"];
    group46, "[![192.168.0.0/16,![192.168.1.0/24,192.168.3.0/24]]]", ["0.0.0.0-192.167.255.255",
        "192.168.1.0-192.168.1.255", "192.168.3.0-192.168.3.255", "192.169.0.0-255.255.255.255"];
    group47, "[![192.168.0.0/16,![192.168.1.0/24,192.168.3.0/24],!192.168.5.0/24]]",
        ["0.0.0.0-192.167.255.255", "192.168.1.0-192.168.1.255", "192.168.3.0-192.168.3.255",
        "192.168.5.0-192.168.5.255", "192.169.0.0-255.255.255.255"];
    group48, "[192.168.0.0/16,![192.168.1.0/24,192.168.3.0/24],!192.168.5.0/24]",
        ["192.168.0.0-192.168.0.255", "192.168.2.0-192.168.2.255", "192.168.4.0-192.168.4.255",
        "192.168.6.0-192.168.255.255"];
}

#[test]
fn group45() {
    assert!(Networks::parse("[192.168.1.3,!192.168.0.0/16]", &Variables::new()).is_err());
}
