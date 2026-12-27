//! Threshold and detection_filter cases from the reference engine.
use super::*;

#[test]
fn threshold_parse_01() {
    let f = Filter::parse("type limit,track by_dst,count 10,seconds 60", false).unwrap();
    assert!(f.mode == Mode::Limit && f.track == Track::Destination);
    assert_eq!((f.count, f.seconds, f.multiplier, f.unique), (10, 60, 0, None));
}

#[test]
fn threshold_parse_byflow01() {
    let f = Filter::parse("type limit,track by_flow,count 1,seconds 60", false).unwrap();
    assert!(f.mode == Mode::Limit && f.track == Track::Flow);
    assert_eq!((f.count, f.seconds, f.multiplier, f.unique), (1, 60, 0, None));
}

#[test]
fn threshold_parse_02() {
    assert!(Filter::parse("type any,track by_dst,count 10,seconds 60", false).is_err());
}

#[test]
fn threshold_parse_03() {
    let f = Filter::parse("track by_dst, type limit, seconds 60, count 10", false).unwrap();
    assert!(f.mode == Mode::Limit && f.track == Track::Destination);
    assert_eq!((f.count, f.seconds, f.multiplier, f.unique), (10, 60, 0, None));
}

#[test]
fn threshold_parse_04() {
    assert!(Filter::parse("count 10, track by_dst, seconds 60, type both, count 10", false).is_err());
}

#[test]
fn threshold_parse_05() {
    let f = Filter::parse("count 10, track by_dst, seconds 60, type both", false).unwrap();
    assert!(f.mode == Mode::Both && f.track == Track::Destination);
    assert_eq!((f.count, f.seconds, f.multiplier, f.unique), (10, 60, 0, None));
}

#[test]
fn threshold_parse_06() {
    let f = Filter::parse("count 10, track by_both, seconds 60, type limit", false).unwrap();
    assert!(f.mode == Mode::Limit && f.track == Track::Pair);
    assert_eq!((f.count, f.seconds, f.multiplier, f.unique), (10, 60, 0, None));
}

#[test]
fn threshold_parse_07() {
    let f = Filter::parse("count 10, track by_rule, seconds 60, type limit", false).unwrap();
    assert!(f.mode == Mode::Limit && f.track == Track::Rule);
    assert_eq!((f.count, f.seconds, f.multiplier, f.unique), (10, 60, 0, None));
}

#[test]
fn threshold_parse_08() {
    let f = Filter::parse("count 10, track by_flow, multiplier 2, type backoff", false).unwrap();
    assert!(f.mode == Mode::Backoff && f.track == Track::Flow);
    assert_eq!((f.count, f.seconds, f.multiplier, f.unique), (10, 0, 2, None));
}

#[test]
fn detection_parse_01() {
    let f = Filter::parse("track by_dst,count 10,seconds 60", true).unwrap();
    assert!(f.mode == Mode::Detection && f.track == Track::Destination);
    assert_eq!((f.count, f.seconds, f.multiplier, f.unique), (10, 60, 0, None));
}

#[test]
fn detection_parse_02() {
    assert!(Filter::parse("track both,count 10,seconds 60", true).is_err());
}

#[test]
fn detection_parse_03() {
    let f = Filter::parse("track by_dst, seconds 60, count 10", true).unwrap();
    assert!(f.mode == Mode::Detection && f.track == Track::Destination);
    assert_eq!((f.count, f.seconds, f.multiplier, f.unique), (10, 60, 0, None));
}

#[test]
fn detection_parse_04() {
    assert!(Filter::parse("count 10, track by_dst, seconds 60, count 10", true).is_err());
}

#[test]
fn detection_parse_05() {
    let f = Filter::parse("count 10, track by_dst, seconds 60", true).unwrap();
    assert!(f.mode == Mode::Detection && f.track == Track::Destination);
    assert_eq!((f.count, f.seconds, f.multiplier, f.unique), (10, 60, 0, None));
}

#[test]
fn detection_parse_06() {
    assert!(Filter::parse("count 10, track by_dst, seconds 0", true).is_err());
}

#[test]
fn detection_parse_unique01() {
    let f = Filter::parse("track by_dst, count 10, seconds 60, unique_on dst_port", true).unwrap();
    assert!(f.mode == Mode::Detection && f.track == Track::Destination);
    assert_eq!((f.count, f.seconds, f.multiplier, f.unique), (10, 60, 0, Some(1)));
}

// External threshold files include continuations, wildcard ids and invalid
// lines between valid directives. Keep the order when matching rule ids.
fn configured(lines: &str, signatures: &[&str], errors: usize) -> Vec<Rule> {
    let mut rules: Vec<_> = signatures.iter().map(|s| Rule::parse(s).unwrap()).collect();
    let vars = BTreeMap::new();
    let failed = joined_lines(lines).lines().filter(|line| directive(line, &mut rules, &vars).is_err()).count();
    assert_eq!(failed, errors);
    rules
}

fn address(src: &str, dst: &str) -> crate::decode::Packet<'static> {
    crate::decode::Packet {
        src: src.parse().unwrap(), dst: dst.parse().unwrap(), proto: crate::decode::Protocol::Tcp,
        context: Default::default(), header: &[0; 20], ip_header: &[], options: &[], ttl: 64,
        payload: b"lalala", ports: [12345, 80], sctp: None, ignore_checksum: false,
    }
}

fn decide(rule: &Rule, packet: &crate::decode::Packet, millis: i64) -> Decision {
    let now = DateTime::from_timestamp_millis(1_700_000_000_000 + millis).unwrap();
    rule.decide_untracked(packet, now, &mut Stats::default())
}

const CONFIG_01: &str = "event_filter gen_id 1, sig_id 10, type limit, track by_src, count 1, seconds 60\nthreshold gen_id 1, sig_id 100, type both, track by_dst, count 10, seconds 60\nevent_filter gen_id 1, sig_id 1000, type threshold, track by_src, count 100, seconds 60\n";

const CONFIG_04: &str = "event_filter gen_id 1 \\\n, sig_id 10, type limit, track by_src, \\\ncount 1, seconds 60\nthreshold gen_id 1, \\\nsig_id 100, type both\\\n, track by_dst, count 10, \\\n seconds 60\nevent_filter gen_id 1, sig_id 1000, \\\ntype threshold, track \\\nby_src, count 100, seconds 60\n";

const CONFIG_11: &str = "suppress gen_id 1, sig_id 10000\nsuppress gen_id 1, sig_id 1000, track by_src, ip 192.168.1.1\n";

const CONFIG_20: &str = "suppress gen_id 1, sig_id 1000, track by_src, ip 2.2.3.4\nsuppress gen_id 1, sig_id 1000, track by_src, ip 1.2.3.4\nsuppress gen_id 1, sig_id 1000, track by_src, ip 192.168.1.1\n";

#[test]
fn config_01() {
    let rules = configured(CONFIG_01, &[
        r#"alert tcp any any -> any any (msg:"Threshold limit"; gid:1; sid:10;)"#,
    ], 0);
    for rule in &rules {
        let f = rule.threshold.as_ref().unwrap();
        assert!(f.mode == Mode::Limit && f.track == Track::Source);
        assert_eq!((f.count, f.seconds), (1, 60));
    }
}

#[test]
fn config_02() {
    let rules = configured(CONFIG_01, &[
        r#"alert tcp any any -> any any (msg:"Threshold limit"; gid:1; sid:100;)"#,
    ], 0);
    for rule in &rules {
        let f = rule.threshold.as_ref().unwrap();
        assert!(f.mode == Mode::Both && f.track == Track::Destination);
        assert_eq!((f.count, f.seconds), (10, 60));
    }
}

#[test]
fn config_03() {
    let rules = configured(CONFIG_01, &[
        r#"alert tcp any any -> any any (msg:"Threshold limit"; gid:1; sid:1000;)"#,
    ], 0);
    for rule in &rules {
        let f = rule.threshold.as_ref().unwrap();
        assert!(f.mode == Mode::Every && f.track == Track::Source);
        assert_eq!((f.count, f.seconds), (100, 60));
    }
}

#[test]
fn config_04() {
    let rules = configured(
        "event_filter gen_id 1, sig_id 1000, type invalid, track by_src, count 100, seconds 60\n", &[
        r#"alert tcp any any -> any any (msg:"Threshold limit"; gid:1; sid:1000;)"#,
    ], 1);
    assert!(rules[0].threshold.is_none());
}

#[test]
fn config_05() {
    let rules = configured(
        "event_filter gen_id 0, sig_id 0, type threshold, track by_src, count 100, seconds 60\n", &[
        r#"alert tcp any any -> any any (msg:"Threshold limit"; gid:1; sid:1;)"#,
        r#"alert tcp any any -> any 80 (msg:"Threshold limit"; gid:1; sid:10;)"#,
        r#"alert tcp any any -> any 80 (msg:"Threshold limit"; gid:1; sid:100;)"#,
    ], 0);
    for rule in &rules {
        let f = rule.threshold.as_ref().unwrap();
        assert!(f.mode == Mode::Every && f.track == Track::Source);
        assert_eq!((f.count, f.seconds), (100, 60));
    }
}

#[test]
fn config_06() {
    let rules = configured(CONFIG_04, &[
        r#"alert tcp any any -> any any (msg:"Threshold limit"; gid:1; sid:10;)"#,
    ], 0);
    for rule in &rules {
        let f = rule.threshold.as_ref().unwrap();
        assert!(f.mode == Mode::Limit && f.track == Track::Source);
        assert_eq!((f.count, f.seconds), (1, 60));
    }
}

#[test]
fn config_07() {
    let rules = configured(
        "rate_filter gen_id 1, sig_id 10, track by_src, count 1, seconds 60, new_action drop, timeout 10\nrate_filter gen_id 1, sig_id 100, track by_dst, count 10, seconds 60, new_action pass, timeout 5\nrate_filter gen_id 1, sig_id 1000, track by_rule, count 100, seconds 60, new_action alert, timeout 30\nrate_filter gen_id 1, sig_id 10000, track by_both, count 1000, seconds 60, new_action reject, timeout 21\n", &[
        r#"alert tcp any any -> any any (msg:"Threshold limit"; gid:1; sid:10;)"#,
    ], 0);
    for rule in &rules {
        let f = rule.threshold.as_ref().unwrap();
        assert!(f.mode == Mode::Rate(Some(Action::Drop), 10) && f.track == Track::Source);
        assert_eq!((f.count, f.seconds), (1, 60));
    }
}

#[test]
fn config_08() {
    let rules = configured(
        "rate_filter \\\ngen_id 1, sig_id 10, track by_src, count 1, seconds 60\\\n, new_action drop, timeout 10\nrate_filter gen_id 1, \\\nsig_id 100, track by_dst, \\\ncount 10, seconds 60, new_action pass, timeout 5\nrate_filter gen_id 1, sig_id 1000, \\\ntrack by_rule, count 100, seconds 60, new_action alert, timeout 30\nrate_filter gen_id 1, sig_id 10000, track by_both, count 1000, \\\nseconds 60, new_action reject, timeout 21\n", &[
        r#"alert tcp any any -> any any (msg:"Threshold limit"; gid:1; sid:10;)"#,
    ], 0);
    for rule in &rules {
        let f = rule.threshold.as_ref().unwrap();
        assert!(f.mode == Mode::Rate(Some(Action::Drop), 10) && f.track == Track::Source);
        assert_eq!((f.count, f.seconds), (1, 60));
    }
}

#[test]
fn config_09() {
    let rules = configured(
        "rate_filter gen_id 1, sig_id 10, track by_src, count 3, seconds 3, new_action drop, timeout 10\nrate_filter gen_id 1, sig_id 11, track by_src, count 3, seconds 1, new_action drop, timeout 5\n", &[
        r#"alert tcp any any -> any any (msg:"ratefilter test"; gid:1; sid:10;)"#,
    ], 0);
    let p1 = address("192.0.2.1", "192.0.2.2");
    for (packet, second, drop) in [
        (&p1, 0, false),
        (&p1, 0, false),
        (&p1, 0, false),
        (&p1, 2, true),
        (&p1, 5, true),
        (&p1, 15, false),
        (&p1, 15, false),
    ] {
        let expected = if drop { Decision::Override(Action::Drop) } else { Decision::Alert };
        assert_eq!(decide(&rules[0], packet, second * 1000), expected);
    }
}

#[test]
fn config_10() {
    let rules = configured(
        "rate_filter gen_id 1, sig_id 10, track by_rule, count 3, seconds 3, new_action drop, timeout 10\n", &[
        r#"alert tcp any any -> any any (msg:"ratefilter test"; gid:1; sid:10;)"#,
    ], 0);
    let p1 = address("172.26.0.2", "172.26.0.11");
    let p2 = address("172.26.0.1", "172.26.0.10");
    for (packet, second, drop) in [
        (&p1, 0, false),
        (&p2, 0, false),
        (&p1, 0, false),
        (&p2, 0, true),
        (&p1, 2, true),
        (&p1, 12, false),
    ] {
        let expected = if drop { Decision::Override(Action::Drop) } else { Decision::Alert };
        assert_eq!(decide(&rules[0], packet, second * 1000), expected);
    }
}

#[test]
fn config_11() {
    let rules = configured(
        "event_filter gen_id 1 \\\n, sig_id 10, type limit, track by_src, \\\ncount 2, seconds 60\nthreshold gen_id 1, \\\nsig_id 11, type threshold\\\n, track by_dst, count 3, \\\n seconds 60\nevent_filter gen_id 1, sig_id 12, \\\ntype both, track \\\nby_src, count 2, seconds 60\n", &[
        r#"alert tcp any any -> any any (msg:"event_filter test limit"; gid:1; sid:10;)"#,
        r#"alert tcp any any -> any any (msg:"event_filter test threshold"; gid:1; sid:11;)"#,
        r#"alert tcp any any -> any any (msg:"event_filter test both"; gid:1; sid:12;)"#,
    ], 0);
    let pkt = address("192.0.2.1", "192.0.2.2");
    let mut totals = [0; 3];
    for time in [0, 0, 0, 0, 0, 100, 110, 110, 110, 110] {
        for (rule, count) in rules.iter().zip(&mut totals) {
            *count += usize::from(decide(rule, &pkt, time * 1000) == Decision::Alert);
        }
    }
    assert_eq!(totals, [4, 2, 2]);
}

#[test]
fn config_12() {
    let rules = configured(
        "event_filter gen_id 1 \\\n, sig_id 10, type limit, track by_src, \\\ncount 5, seconds 2\nthreshold gen_id 1, \\\nsig_id 11, type threshold\\\n, track by_dst, count 5, \\\n seconds 2\nevent_filter gen_id 1, sig_id 12, \\\ntype both, track \\\nby_src, count 5, seconds 2\n", &[
        r#"alert tcp any any -> any any (msg:"event_filter test limit"; gid:1; sid:10;)"#,
        r#"alert tcp any any -> any any (msg:"event_filter test threshold"; gid:1; sid:11;)"#,
        r#"alert tcp any any -> any any (msg:"event_filter test both"; gid:1; sid:12;)"#,
    ], 0);
    let pkt = address("192.0.2.1", "192.0.2.2");
    let mut totals = [0; 3];
    for time in [0, 0, 0, 0, 0, 100, 110, 110, 110, 110] {
        for (rule, count) in rules.iter().zip(&mut totals) {
            *count += usize::from(decide(rule, &pkt, time * 1000) == Decision::Alert);
        }
    }
    assert_eq!(totals, [10, 1, 1]);
}

#[test]
fn config_13() {
    let rules = configured(CONFIG_11, &[
        r#"alert tcp any any -> any any (msg:"Threshold limit"; gid:1; sid:1000;)"#,
    ], 0);
    let rule = &rules[0];
    assert_eq!(rule.suppress.len(), 1);
    assert!(rule.suppress.iter().all(|s| s.track == Track::Source));
}

#[test]
fn config_14() {
    let rules = configured(CONFIG_11, &[
        r#"alert tcp any any -> any any (msg:"suppress test"; gid:1; sid:10000;)"#,
        r#"alert tcp any any -> any any (msg:"suppress test 2"; gid:1; sid:10;)"#,
        r#"alert tcp any any -> any any (msg:"suppress test 3"; gid:1; sid:1000;)"#,
    ], 0);
    let first = address("192.168.0.10", "192.168.0.100");
    let other = address("192.168.1.1", "192.168.0.100");
    assert!(rules[0].noalert);
    assert_eq!(decide(&rules[0], &first, 0), Decision::Alert);
    assert_eq!(decide(&rules[1], &first, 0), Decision::Alert);
    assert_eq!(decide(&rules[2], &first, 0), Decision::Alert);
    assert_eq!(decide(&rules[2], &other, 0), Decision::Silent);
}

#[test]
fn config_15() {
    let rules = configured(CONFIG_11, &[
        r#"drop tcp any any -> any any (msg:"suppress test"; content:"lalala"; gid:1; sid:10000;)"#,
    ], 0);
    let packet = address("192.168.0.10", "192.168.0.100");
    assert!(rules[0].noalert);
    assert_eq!(decide(&rules[0], &packet, 0), Decision::Alert);
    assert!(rules[0].action == Action::Drop);
}

#[test]
fn config_16() {
    let rules = configured(CONFIG_11, &[
        r#"drop tcp any any -> any any (msg:"suppress test"; gid:1; sid:1000;)"#,
    ], 0);
    let packet = address("192.168.1.1", "192.168.0.100");
    assert_eq!(decide(&rules[0], &packet, 0), Decision::Silent);
    assert!(rules[0].action == Action::Drop);
}

#[test]
fn config_17() {
    let rules = configured(CONFIG_11, &[
        r#"drop tcp 192.168.0.10 any -> 192.168.0.100 any (msg:"suppress test"; gid:1; sid:10000;)"#,
    ], 0);
    let packet = address("192.168.0.10", "192.168.0.100");
    assert!(rules[0].noalert);
    assert_eq!(decide(&rules[0], &packet, 0), Decision::Alert);
    assert!(rules[0].action == Action::Drop);
}

#[test]
fn config_18() {
    let rules = configured(
        "suppress gen_id 1, sig_id 2200029, track by_dst, ip fe80::/16\nsuppress gen_id 1, sig_id 2200029, track by_stc, ip fe80::/16\n", &[
        r#"alert tcp 192.168.0.10 any -> 192.168.0.100 any (msg:"suppress test"; gid:1; sid:2200029;)"#,
    ], 1);
    let rule = &rules[0];
    assert_eq!(rule.suppress.len(), 1);
    assert!(rule.suppress.iter().all(|s| s.track == Track::Destination));
    assert_eq!(decide(rule, &address("::1", "fe80::4"), 0), Decision::Silent);
}

#[test]
fn config_19() {
    let rules = configured(
        "suppress gen_id 1, sig_id 2200029, track by_stc, ip fe80::/16\nsuppress gen_id 1, sig_id 2200029, track by_dst, ip fe80::/16\n", &[
        r#"alert tcp 192.168.0.10 any -> 192.168.0.100 any (msg:"suppress test"; gid:1; sid:2200029;)"#,
    ], 1);
    let rule = &rules[0];
    assert_eq!(rule.suppress.len(), 1);
    assert!(rule.suppress.iter().all(|s| s.track == Track::Destination));
    assert_eq!(decide(rule, &address("::1", "fe80::4"), 0), Decision::Silent);
}

#[test]
fn config_20() {
    let rules = configured(CONFIG_20, &[
        r#"alert tcp any any -> any any (msg:"Threshold limit"; content:"abc"; sid:1000;)"#,
    ], 0);
    let rule = &rules[0];
    assert_eq!(rule.suppress.len(), 3);
    assert!(rule.suppress.iter().all(|s| s.track == Track::Source));
    for src in ["2.2.3.4", "1.2.3.4", "192.168.1.1"] {
        assert_eq!(decide(rule, &address(src, "198.51.100.1"), 0), Decision::Silent);
    }
}

#[test]
fn config_21() {
    let rules = configured(CONFIG_20, &[
        r#"alert tcp any any -> any any (msg:"Threshold limit"; content:"abc"; threshold: type limit, track by_dst, count 5, seconds 60; sid:1000;)"#,
    ], 0);
    let rule = &rules[0];
    assert_eq!(rule.suppress.len(), 3);
    assert!(rule.suppress.iter().all(|s| s.track == Track::Source));
    for src in ["2.2.3.4", "1.2.3.4", "192.168.1.1"] {
        assert_eq!(decide(rule, &address(src, "198.51.100.1"), 0), Decision::Silent);
    }
    assert_eq!(rule.threshold.as_ref().unwrap().count, 5);
}

#[test]
fn config_22() {
    let rules = configured(
        "rate_filter gen_id 1, sig_id 10, track by_both, count 2, seconds 5, new_action drop, timeout 6\n", &[
        r#"alert tcp any any -> any any (msg:"ratefilter by_both test"; gid:1; sid:10;)"#,
    ], 0);
    let p1 = address("172.26.0.1", "172.26.0.10");
    let p2 = address("172.26.0.1", "172.26.0.2");
    let p3 = address("172.26.0.1", "172.26.0.1");
    for (packet, second, drop) in [
        (&p1, 0, false),
        (&p2, 0, false),
        (&p3, 0, false),
        (&p1, 2, false),
        (&p1, 4, true),
        (&p2, 4, false),
        (&p3, 4, false),
        (&p1, 11, false),
        (&p2, 11, false),
        (&p3, 11, false),
    ] {
        let expected = if drop { Decision::Override(Action::Drop) } else { Decision::Alert };
        assert_eq!(decide(&rules[0], packet, second * 1000), expected);
    }
}

#[test]
fn config_23() {
    let rules = configured(
        "rate_filter gen_id 1, sig_id 10, track by_both, count 1, seconds 5, new_action drop, timeout 6\n", &[
        r#"alert tcp any any -> any any (msg:"ratefilter by_both test"; gid:1; sid:10;)"#,
    ], 0);
    let p1 = address("172.26.0.1", "172.26.0.10");
    let p2 = address("172.26.0.10", "172.26.0.1");
    for (packet, second, drop) in [
        (&p1, 0, false),
        (&p2, 2, true),
    ] {
        let expected = if drop { Decision::Override(Action::Drop) } else { Decision::Alert };
        assert_eq!(decide(&rules[0], packet, second * 1000), expected);
    }
}

#[test]
fn config_24() {
    let rules = configured(
        "rate_filter gen_id 1, sig_id 10, track by_src, count 3, seconds 1, new_action drop, timeout 10\n", &[
        r#"alert tcp any any -> any any (msg:"ratefilter timeout test"; gid:1; sid:10;)"#,
    ], 0);
    let pkt = address("192.0.2.1", "192.0.2.2");
    let f = rules[0].threshold.as_ref().unwrap();
    let drop = Decision::Override(Action::Drop);
    for expected in [Decision::Alert, Decision::Alert, Decision::Alert, Decision::Override(Action::Drop)] {
        assert_eq!(decide(&rules[0], &pkt, 0), expected);
    }
    let now = DateTime::from_timestamp_millis(1_700_000_000_000 + 5000).unwrap();
    assert!(f.windows.lock().unwrap().entries.values().all(|w| !f.expired(w, now)));
    assert_eq!(decide(&rules[0], &pkt, 5000), drop);
}

#[test]
fn config_25() {
    let rules = configured(
        "rate_filter gen_id 1, sig_id 10, track by_src, count 3, seconds 60, new_action drop, timeout 5\n", &[
        r#"alert tcp any any -> any any (msg:"ratefilter timeout test"; gid:1; sid:10;)"#,
    ], 0);
    let pkt = address("192.0.2.1", "192.0.2.2");
    let f = rules[0].threshold.as_ref().unwrap();
    let drop = Decision::Override(Action::Drop);
    for expected in [Decision::Alert, Decision::Alert, Decision::Alert, Decision::Override(Action::Drop)] {
        assert_eq!(decide(&rules[0], &pkt, 0), expected);
    }
    let now = DateTime::from_timestamp_millis(1_700_000_000_000 + 6000).unwrap();
    assert!(f.windows.lock().unwrap().entries.values().all(|w| !f.expired(w, now)));
    assert_eq!(decide(&rules[0], &pkt, 6000), Decision::Alert);
    assert_eq!(decide(&rules[0], &pkt, 6000), drop);
}

#[test]
fn config_26() {
    let rules = configured(
        "rate_filter gen_id 1, sig_id 10, track by_src, count 3, seconds 1, new_action drop, timeout 5\n", &[
        r#"alert tcp any any -> any any (msg:"ratefilter timeout test"; gid:1; sid:10;)"#,
    ], 0);
    let pkt = address("192.0.2.1", "192.0.2.2");
    let f = rules[0].threshold.as_ref().unwrap();
    let drop = Decision::Override(Action::Drop);
    for expected in [Decision::Alert, Decision::Alert, Decision::Alert, Decision::Override(Action::Drop)] {
        assert_eq!(decide(&rules[0], &pkt, 900), expected);
    }
    let now = DateTime::from_timestamp_millis(1_700_000_000_000 + 5950).unwrap();
    assert!(f.windows.lock().unwrap().entries.values().all(|w| !f.expired(w, now)));
    assert_eq!(decide(&rules[0], &pkt, 5970), drop);
}

// Inline thresholds suppress an alert (Silent) or the whole match (Skip).
// Check the two decisions separately on rules that also drop packets.
fn inline(signatures: &[&str], cases: &[(i64, &str)], expected: (usize, usize)) {
    let rules: Vec<_> = signatures.iter().map(|s| Rule::parse(s).unwrap()).collect();
    let mut packet = address("1.1.1.1", "2.2.2.2");
    packet.payload = b"A";
    packet.ports = [1024, 80];
    let (mut alerts, mut drops) = (0, 0);
    for &(second, outcomes) in cases {
        for code in outcomes.chars() {
            let expected = match code {
                'a' => Decision::Alert,
                's' => Decision::Silent,
                '-' => Decision::Skip,
                _ => panic!("unknown decision"),
            };
            for rule in &rules {
                assert!(rule.matches(&packet, None, None));
                let decision = decide(rule, &packet, second * 1000);
                assert_eq!(decision, expected);
                alerts += usize::from(decision == Decision::Alert);
                drops += usize::from(decision != Decision::Skip && rule.action == Action::Drop);
            }
        }
    }
    assert_eq!((alerts, drops), expected);
}

#[test]
fn threshold_sig_01() {
    inline(&[
        r#"alert tcp any any -> any 80 (msg:"Threshold limit"; content:"A"; threshold: type limit, track by_dst, count 5, seconds 60; sid:1;)"#,
    ], &[(0, "aaaaasss")], (5, 0));
}

#[test]
fn threshold_sig_02() {
    inline(&[
        r#"alert tcp any any -> any 80 (msg:"Threshold"; threshold: type threshold, track by_dst, count 5, seconds 60; sid:1;)"#,
    ], &[(0, "----a----a")], (2, 0));
}

#[test]
fn threshold_sig_03() {
    inline(&[
        r#"alert tcp any any -> any 80 (msg:"Threshold limit"; threshold: type limit, track by_dst, count 5, seconds 60; sid:10;)"#,
    ], &[(0, "aaa"), (200, "aaa")], (6, 0));
}

#[test]
fn threshold_sig_04() {
    inline(&[
        r#"alert tcp any any -> any 80 (msg:"Threshold both"; threshold: type both, track by_dst, count 2, seconds 60; sid:10;)"#,
    ], &[(0, "-as"), (200, "-as")], (2, 0));
}

#[test]
fn threshold_sig_05() {
    inline(&[
        r#"alert tcp any any -> any 80 (msg:"Threshold limit sid 1"; threshold: type limit, track by_dst, count 5, seconds 60; sid:1;)"#,
        r#"alert tcp any any -> any 80 (msg:"Threshold limit sid 1000"; threshold: type limit, track by_dst, count 5, seconds 60; sid:1000;)"#,
    ], &[(0, "aaaaasss")], (10, 0));
}

#[test]
fn threshold_sig_06() {
    let start = std::time::Instant::now();
    inline(&[
        r#"alert tcp any any -> any 80 (msg:"Threshold limit sid 1"; threshold: type limit, track by_dst, count 5, seconds 60; sid:1;)"#,
        r#"alert tcp any any -> any 80 (msg:"Threshold limit sid 1000"; threshold: type limit, track by_dst, count 5, seconds 60; sid:1000;)"#,
    ], &[(0, "aaaaasss")], (10, 0));
    eprintln!("two threshold signatures took {:?}", start.elapsed());
}

#[test]
fn threshold_sig_07() {
    inline(&[
        "drop tcp any any -> any 80 (threshold: type limit, track by_src, count 1, seconds 300; sid:10;)",
    ], &[(0, "ass"), (200, "sss")], (1, 6));
}

#[test]
fn threshold_sig_08() {
    inline(&[
        "drop tcp any any -> any 80 (threshold: type limit, track by_src, count 2, seconds 300; sid:10;)",
    ], &[(0, "aas"), (200, "sss")], (2, 6));
}

#[test]
fn threshold_sig_09() {
    inline(&[
        "drop tcp any any -> any 80 (threshold: type threshold, track by_src, count 3, seconds 100; sid:10;)",
    ], &[(0, "--a"), (200, "--a")], (2, 2));
}

#[test]
fn threshold_sig_10() {
    inline(&[
        "drop tcp any any -> any 80 (threshold: type threshold, track by_src, count 5, seconds 300; sid:10;)",
    ], &[(0, "---"), (200, "-a-")], (1, 1));
}

#[test]
fn threshold_sig_11() {
    inline(&[
        "drop tcp any any -> any 80 (threshold: type both, track by_src, count 3, seconds 300; sid:10;)",
    ], &[(0, "--a"), (200, "sss")], (1, 4));
}

#[test]
fn threshold_sig_12() {
    inline(&[
        "drop tcp any any -> any 80 (threshold: type both, track by_src, count 5, seconds 300; sid:10;)",
    ], &[(0, "---"), (200, "-as")], (1, 2));
}

#[test]
fn threshold_sig_13() {
    inline(&[
        r#"alert tcp any any -> any 80 (msg:"Threshold limit sid 1"; threshold: type limit, track by_rule, count 2, seconds 60; sid:1;)"#,
    ], &[(0, "aass"), (70, "aass")], (4, 0));
}

#[test]
fn threshold_sig_14() {
    let rule = Rule::parse(r#"alert tcp any any -> any 80 (msg:"Threshold limit sid 1"; threshold: type limit, track by_both, count 2, seconds 60; sid:1;)"#).unwrap();
    let packets = [address("1.1.1.1", "2.2.2.2"), address("1.1.1.1", "3.3.3.3")];
    for packet in &packets {
        for expected in [Decision::Alert, Decision::Alert, Decision::Silent, Decision::Silent] {
            assert_eq!(decide(&rule, packet, 0), expected);
        }
    }
    for packet in &packets {
        assert_eq!(decide(&rule, packet, 70_000), Decision::Alert);
    }
}

#[test]
fn detection_sig_01() {
    inline(&[
        r#"alert tcp any any -> any 80 (msg:"detection_filter Test"; detection_filter: track by_dst, count 4, seconds 60; sid:1;)"#,
    ], &[(0, "----aaaa")], (4, 0));
}

#[test]
fn detection_sig_02() {
    inline(&[
        r#"alert tcp any any -> any 80 (msg:"detection_filter Test 2"; detection_filter: track by_dst, count 4, seconds 60; sid:10;)"#,
    ], &[(0, "---"), (200, "----")], (0, 0));
}

#[test]
fn detection_sig_03() {
    inline(&[
        r#"drop tcp any any -> any 80 (msg:"detection_filter Test 2"; detection_filter: track by_dst, count 2, seconds 60; sid:10;)"#,
    ], &[(0, "--a"), (200, "--a")], (2, 2));
}

// Distinct destination ports are counted per tracker, per time window.
fn port(rule: &Rule, dest: &str, second: i64, port: u16, stats: &mut Stats) -> Decision {
    let mut pkt = address("1.1.1.1", dest);
    pkt.ports = [1024, port];
    rule.decide_untracked(&pkt, DateTime::from_timestamp(second, 0).unwrap(), stats)
}

#[test]
fn distinct_boundary_no_alert() {
    let rule = Rule::parse(r#"alert tcp any any -> any any (msg:"DF distinct boundary no alert"; detection_filter: track by_dst, count 2, seconds 60, unique_on dst_port; sid:24;)"#).unwrap();
    let mut stats = Stats::default();
    for second in [0] {
        for p in [80, 81] {
            assert_eq!(port(&rule, "2.2.2.2", second, p, &mut stats), Decision::Skip);
        }
    }
    assert_eq!(stats.bitmap_memuse, 8192);
}

#[test]
fn distinct_window_reset() {
    let rule = Rule::parse(r#"alert tcp any any -> any any (msg:"DF distinct window reset"; detection_filter: track by_dst, count 2, seconds 2, unique_on dst_port; sid:25;)"#).unwrap();
    let mut stats = Stats::default();
    for second in [0, 3] {
        for p in [80, 81] {
            assert_eq!(port(&rule, "2.2.2.2", second, p, &mut stats), Decision::Skip);
        }
        assert_eq!(port(&rule, "2.2.2.2", second, 82, &mut stats), Decision::Alert);
    }
    assert_eq!(stats.bitmap_memuse, 8192);
}

#[test]
fn distinct_alloc_fail_fallback() {
    let rule = Rule::parse(r#"alert tcp any any -> any any (msg:"DF alloc fail fallback"; detection_filter: track by_dst, count 2, seconds 60, unique_on dst_port; sid:27;)"#).unwrap();
    let mut stats = Stats { bitmap_memuse: BITMAP_BUDGET, ..Stats::default() };
    let before = stats.bitmap_memuse;
    assert_eq!(port(&rule, "2.2.2.2", 0, 80, &mut stats), Decision::Skip);
    assert_eq!(port(&rule, "2.2.2.2", 0, 80, &mut stats), Decision::Skip);
    assert_eq!(port(&rule, "2.2.2.2", 0, 80, &mut stats), Decision::Alert);
    assert_eq!(stats.bitmap_alloc_fail, 1);
    assert_eq!(stats.bitmap_memuse, before);
}

#[test]
fn unique_on_proto_validation_fail() {
    assert!(Rule::parse(r#"alert ip any any -> any any (msg:"DF proto validation"; detection_filter: track by_dst, count 2, seconds 60, unique_on dst_port; sid:29;)"#).is_err());
}

#[test]
fn distinct_bitmap_memuse_tracking() {
    let rule = Rule::parse(r#"alert tcp any any -> any any (msg:"DF memuse tracking"; detection_filter: track by_dst, count 2, seconds 60, unique_on dst_port; sid:30;)"#).unwrap();
    let mut stats = Stats::default();
    assert_eq!(port(&rule, "2.2.2.2", 1, 80, &mut stats), Decision::Skip);
    assert_eq!(stats.bitmap_memuse, 8192);
    let filter = rule.threshold.as_ref().unwrap();
    filter.clear(&mut stats);
    assert_eq!(stats.bitmap_memuse, 0);
}

#[test]
fn distinct_alloc_fail_counter() {
    let rule = Rule::parse(r#"alert tcp any any -> any any (msg:"DF alloc fail counter"; detection_filter: track by_dst, count 2, seconds 60, unique_on dst_port; sid:31;)"#).unwrap();
    let mut stats = Stats { bitmap_memuse: BITMAP_BUDGET, ..Stats::default() };
    let before = stats.bitmap_memuse;
    assert_eq!(port(&rule, "2.2.2.2", 0, 80, &mut stats), Decision::Skip);
    assert_eq!(stats.bitmap_alloc_fail, 1);
    assert_eq!(stats.bitmap_memuse, before);
}

#[test]
fn distinct_multiple_trackers() {
    let rule = Rule::parse(r#"alert tcp any any -> any any (msg:"DF multi tracker"; detection_filter: track by_dst, count 2, seconds 60, unique_on dst_port; sid:32;)"#).unwrap();
    let mut stats = Stats::default();
    assert_eq!(port(&rule, "2.2.2.2", 1, 80, &mut stats), Decision::Skip);
    assert_eq!(port(&rule, "3.3.3.3", 1, 80, &mut stats), Decision::Skip);
    assert_eq!(port(&rule, "4.4.4.4", 1, 80, &mut stats), Decision::Skip);
    assert_eq!(stats.bitmap_memuse, 24576);
    let filter = rule.threshold.as_ref().unwrap();
    filter.clear(&mut stats);
    assert_eq!(stats.bitmap_memuse, 0);
}

#[test]
fn distinct_bitmap_expiry() {
    let rule = Rule::parse(r#"alert tcp any any -> any any (msg:"DF bitmap expiry"; detection_filter: track by_dst, count 2, seconds 2, unique_on dst_port; sid:33;)"#).unwrap();
    let mut stats = Stats::default();
    assert_eq!(port(&rule, "2.2.2.2", 1, 80, &mut stats), Decision::Skip);
    assert_eq!(stats.bitmap_memuse, 8192);
    let filter = rule.threshold.as_ref().unwrap();
    filter.expire_bitmaps(DateTime::from_timestamp(3, 0).unwrap(), &mut stats);
    assert_eq!(stats.bitmap_memuse, 8192);
    filter.expire_bitmaps(DateTime::from_timestamp(6, 0).unwrap(), &mut stats);
    assert_eq!(stats.bitmap_memuse, 0);
}
