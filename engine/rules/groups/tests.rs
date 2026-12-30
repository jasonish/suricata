//! Membership, clearing, copying and match order from detect-engine-siggroup.c.
use super::*;
use crate::decode::Packet;
use crate::rules::Compiled;
use std::sync::Arc;

fn signatures() -> Vec<Rule> {
    vec![
        Rule::parse(r#"alert tcp any any -> any any (msg:"SigGroupHead tests"; content:"test1"; content:"test2"; content:"test3"; sid:1;)"#).unwrap(),
        Rule::parse(r#"alert tcp any any -> any any (msg:"SigGroupHead tests"; content:"test1"; content:"test2"; content:"test3"; sid:2;)"#).unwrap(),
        Rule::parse(r#"alert tcp any any -> any any (msg:"SigGroupHead tests"; content:"test1"; content:"test2"; content:"test3"; sid:3;)"#).unwrap(),
        Rule::parse(r#"alert tcp any any -> any any (msg:"SigGroupHead tests"; content:"test1"; content:"test2"; content:"test3"; sid:4;)"#).unwrap(),
        Rule::parse(r#"alert tcp any any -> any any (msg:"SigGroupHead tests"; content:"test1"; content:"test2"; content:"test3"; sid:5;)"#).unwrap(),
    ]
}

fn odd_signatures() -> Mask {
    let mut mask = Mask::new(5);
    // The C list prepends the most recently appended signature.
    for rank in [4, 2, 0] { mask.set(rank, true); }
    mask
}

#[test]
fn registration_lifetime() {
    let mut rules = signatures();
    rules.extend(signatures());
    let generation = Compiled::new(rules);
    let owner = Arc::downgrade(&generation);
    let settings = Arc::downgrade(&generation.select(None).rules[0].detection);
    let bytes = crate::legacy::tcp_frame(80, 0, 1, 1, 16, b"test1test2test3");
    let packet = Packet::decode(101, &bytes, false).unwrap();
    assert_eq!(generation.select(None).packet_candidates(&packet, false, crate::rules::PacketInspection::All, &mut Vec::new()).count(), 10);
    drop(generation);
    assert!(owner.upgrade().is_none() && settings.upgrade().is_none());
}

#[test]
fn signature_membership() {
    let group = odd_signatures();
    let ids = signatures();
    for id in 1..=5 {
        assert_eq!(group.ranks().any(|i| ids[i].sid == id), id % 2 == 1);
    }
}

#[test]
fn clear_signature_group() {
    let mut group = odd_signatures();
    assert_eq!(group.ranks().collect::<Vec<_>>(), [0, 2, 4]);
    for rank in 0..5 { group.set(rank, false); }
    assert_eq!(group.ranks().count(), 0);
}

#[test]
fn copy_signature_group() {
    let mut source = odd_signatures();
    let mut target = Mask::new(5);
    target.union(&source);
    source.set(2, false);
    assert_eq!(target.ranks().collect::<Vec<_>>(), [0, 2, 4]);
    assert_eq!(source.ranks().collect::<Vec<_>>(), [0, 4]);
}

#[test]
fn ranked_match_array() {
    let ids = signatures();
    let matched: Vec<_> = odd_signatures().ranks().map(|i| ids[i].sid).collect();
    assert_eq!(matched, [1, 3, 5]);
}

#[test]
fn icmp_redirect_group() {
    let rules = vec![
        Rule::parse("alert icmp 192.168.0.0/16 any -> any any (icode:>1; itype:11; sid:1; rev:1;)").unwrap(),
        Rule::parse("alert icmp any any -> 192.168.0.0/16 any (icode:1; itype:5; sid:2; rev:1;)").unwrap(),
    ];
    let frame = [
        0x45, 0, 0, 28, 0, 0, 0, 0, 64, 1, 0, 0, 192, 168, 1, 1, 1, 2, 3, 4,
        5, 1, 0, 0, 0, 0, 0, 0,
    ];
    let packet = Packet::decode(101, &frame, false).unwrap();
    assert_eq!(packet.proto, Protocol::Icmp);
    let rules = Compiled::new(rules);
    let matched: Vec<_> = rules.select(None).packet_candidates(&packet, false, crate::rules::PacketInspection::All, &mut Vec::new())
        .map(|(_, rule)| rule.sid).collect();
    assert_eq!(matched, [1, 2]);
}

#[test]
fn priority_group_and_union() {
    let mut rules = Vec::new();
    for (i, port) in ["1", "1", "2", "4:7", "5", "80", "65535"].iter().enumerate() {
        rules.push(Rule::parse(&format!("alert tcp any 25 -> any {port} (sid:{};)", i + 1)).unwrap());
    }
    let mut settings = Settings { groups: [1, 0], ..Settings::default() };
    for priority in [true, false] {
        if !priority { settings.priority[0].clear(); }
        let table = Ports::build(&rules, Protocol::Tcp, false, &settings).unwrap();
        assert_eq!(table.groups.len(), 2);
        assert_eq!(table.find(0), [0]);
        assert_eq!(table.find(3), [0]);
        assert_eq!(table.find(8), [0]);
        assert_eq!(table.find(80), [if priority { 32 } else { 124 }]);
        let merged = if priority { 95 } else { 124 };
        assert_eq!(table.find(1), [if priority { merged } else { 3 }]);
        for port in [2, 4, 5, 6, 7, 65535] { assert_eq!(table.find(port), [merged]); }
        let reverse = Ports::build(&rules, Protocol::Tcp, true, &settings).unwrap();
        assert_eq!(reverse.groups.len(), 1);
        assert_eq!(reverse.find(25), [127]);
        assert_eq!(reverse.find(80), [0]);
    }
}

#[test]
fn profiles_match_full_scan_across_tenants_and_directions() {
    let mut scratch = Vec::new();
    let flow = crate::legacy::established_tcp(80);
    for limit in [0, 1, 3, 40] {
        let mut rules = Vec::new();
        for tenant in [None, Some(9)] {
            let settings = Arc::new(Settings { groups: [limit, limit], ..Settings::default() });
            for i in 0..145 {
                let proto = ["tcp", "udp", "tcp", "udp", "ip"][i % 5];
                let side = ["flow:to_server;", "flow:to_client;", ""][i % 3];
                let port = ["0:79", "80", "!443", "65535", "443", "[53,80:82,443]", "any",
                    "1:53", "81:444", "10000:", "2"][i % 11];
                let (src, dst) = if proto == "ip" { ("any", "any") }
                    else if (i / 2) % 2 == 0 { ("any", port) } else { (port, "any") };
                let arrow = if i % 17 == 0 { "<>" } else { "->" };
                let option = ["", "content:\"a\";", "content:\"ab\";", "content:\"Z\";",
                    "content:!\"q\";", "content:\"B\"; nocase;", "content:\"bc\";"][i % 7];
                let sid = i + 1 + if tenant.is_some() { 1000 } else { 0 };
                let line = format!("alert {proto} any {src} {arrow} any {dst} ({side} {option} sid:{sid};)");
                let mut rule = Rule::parse(&line).unwrap_or_else(|e| panic!("{line}: {e}"));
                rule.detection = settings.clone();
                rule.tenant = tenant;
                rules.push(rule);
            }
        }
        let rules = Compiled::new(rules);
        for proto in [Protocol::Tcp, Protocol::Udp] {
            for reverse in [false, true] {
                let data = crate::legacy::tcp_frame(80, usize::from(reverse), 1, 1, 16, b"abcdef");
                let mut packet = Packet::decode(101, &data, false).unwrap();
                packet.proto = proto;
                for tenant in [None, Some(7), Some(9)] {
                    let group = rules.select(tenant);
                    for port in [0, 1, 2, 52, 53, 54, 79, 80, 81, 82, 83, 443, 444, 445, 10000, 65535] {
                        packet.ports[usize::from(!reverse)] = port;
                        let hit = |rule: &Rule| rule.matches(&packet, Some((&flow, reverse)), None);
                        let expected: Vec<_> = group.rules.iter().filter(|r| hit(r)).map(|r| r.sid).collect();
                        let found: Vec<_> = group.packet_candidates(&packet, reverse, crate::rules::PacketInspection::All, &mut scratch)
                            .filter(|(_, r)| hit(r)).map(|(_, r)| r.sid).collect();
                        assert_eq!(found, expected, "{limit} {proto:?} {tenant:?} {reverse} {port}");
                    }
                }
            }
        }
    }
}

#[test]
fn profile_scores_and_optional_rule_lists() {
    let rules: Vec<_> = [
        r#"alert tcp any any -> any 9001 (flow:to_server; content:"x"; sid:1;)"#,
        r#"alert tcp any any -> any 9002 (flow:to_server; content:!"word"; sid:2;)"#,
        r#"alert tcp any any -> any 9003 (flow:to_server; pcre:"/hello/"; sid:3;)"#,
        r#"alert tcp any any -> any 9004 (flow:to_server; content:"long"; sid:4;)"#,
    ].into_iter().map(|s| Rule::parse(s).unwrap()).collect();
    let config = BTreeMap::from([
        ("detect.profile".into(), "custom".into()),
        ("detect.custom-values.toserver-groups".into(), "1".into()),
    ]);
    let report = serde_json::to_value(grouping(&rules, &config).unwrap()).unwrap();
    let rows = report["tcp"]["toserver"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["port"], 9003);
    assert_eq!(rows[0]["rulegroup"]["score"], 99);
    assert_eq!(rows[0]["rulegroup"]["stats"]["types"]["payload_but_no_mpm"], 1);
    assert_eq!(rows[1]["rulegroup"]["score"], 77);
    assert_eq!(rows[1]["rulegroup"]["stats"]["types"]["negated_mpm"], 1);
    for row in rows {
        assert_eq!(row["rulegroup"]["rules"], serde_json::json!([]));
        assert!(row["rulegroup"]["stats"].get("mpm").is_none());
    }
}

#[test]
fn group_report_keeps_each_transformed_list() {
    let rules: Vec<_> = [
        r#"alert dns any any -> any any (dns.query; content:"one"; sid:1;)"#,
        r#"alert dns any any -> any any (dns.query; to_lowercase; content:"example"; sid:2;)"#,
    ].into_iter().map(|s| Rule::parse(s).unwrap()).collect();
    let config = BTreeMap::from([("detect.profiling.grouping.include-mpm-stats".into(), "yes".into())]);
    let report = serde_json::to_string(&grouping(&rules, &config).unwrap()).unwrap();
    // One untransformed and one transformed list, over TCP and UDP.
    assert_eq!(report.matches(r#""dns_query":1"#).count(), 4);
    assert_eq!(report.matches(r#""dns_query":["#).count(), 4);
}
