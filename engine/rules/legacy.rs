//! Signature parser cases from src/detect-parse.c.
use super::*;

mod http;
mod pcre;
mod signatures;
mod checksum;
mod actions;
mod iponly;
mod memcmp;
mod packet;

fn revisions(sequence: &[(u32, u32)], statuses: &[Revision], expected: &[(u32, u32)]) {
    let mut rules = Signatures::default();
    let actual: Vec<_> = sequence.iter().map(|(sid, rev)| {
        let text = format!(r#"alert tcp any any -> any any (msg:"boo"; sid:{sid}; rev:{rev};)"#);
        rules.append(Rule::parse(&text).unwrap())
    }).collect();
    assert_eq!(actual, statuses);
    let order: Vec<_> = rules.finish().iter().map(|r| (r.sid, r.rev)).collect();
    assert_eq!(order, expected);
}

fn requirements(text: &str, packet: bool, stream: bool) {
    let rule = Rule::parse(text).unwrap();
    let report = analysis::rule_json(&rule);
    let flags = report["flags"].as_array().unwrap();
    assert_eq!(flags.iter().any(|flag| flag == "need_packet"), packet);
    assert_eq!(flags.iter().any(|flag| flag == "need_stream"), stream);
}

#[test]
fn parse01() {
    Rule::parse(r#"alert tcp 1.2.3.4 any -> !1.2.3.4 any (msg:"SigParseTest01"; sid:1;)"#).unwrap();
}

#[test]
fn parse02() {
    let rule = Rule::parse(r#"alert tcp any !21:902 -> any any (msg:"ET MALWARE Suspicious 220 Banner on Local Port"; content:"220"; offset:0; depth:4; pcre:"/220[- ]/"; sid:2003055; rev:4;)"#).unwrap();
    let src = "192.0.2.1".parse().unwrap();
    let dst = "192.0.2.2".parse().unwrap();
    for port in [0, 20, 21, 902, 903, 65535] {
        assert_eq!(rule.header.matches_tuple(src, dst, Protocol::Tcp, [port, 80]),
            !(21..=902).contains(&port), "source port {port}");
    }
}

#[test]
fn parse03() {
    assert!(Rule::parse(r#"alert tcp 1.2.3.4 any <- !1.2.3.4 any (msg:"SigParseTest03"; sid:1;)"#).is_err());
}

#[test]
fn parse04() {
    Rule::parse(r#"alert tcp 1.2.3.4 1024: -> !1.2.3.4 1024: (msg:"SigParseTest04"; sid:1;)"#).unwrap();
}

#[test]
fn parse05() {
    assert!(Rule::parse(r#"alert tcp 1.2.3.4 1024:65536 -> !1.2.3.4 any (msg:"SigParseTest05"; sid:1;)"#).is_err());
}

#[test]
fn parse06() {
    Rule::parse(r#"alert tcp any any -> any any (flow:to_server; content:"GET"; nocase; http_method; uricontent:"/uri/"; nocase; content:"Host|3A| abc"; nocase; sid:1; rev:1;)"#).unwrap();
}

#[test]
fn parse07() {
    use Revision::*;
    revisions(&[(1, 1), (1, 1)],
        &[New, Duplicate], &[(1, 1)]);
}

#[test]
fn parse08() {
    use Revision::*;
    revisions(&[(1, 1), (1, 2)],
        &[New, Replaced], &[(1, 2)]);
}

#[test]
fn parse09() {
    use Revision::*;
    let sequence = [(1, 1), (1, 2), (1, 6), (1, 4), (2, 2), (2, 1), (2, 4)];
    let statuses = [New, Replaced, Replaced, Duplicate, New, Duplicate, Replaced];
    for n in [5, 6] {
        revisions(&sequence[..n], &statuses[..n], &[(2, 2), (1, 6)]);
    }
    revisions(&sequence, &statuses, &[(2, 4), (1, 6)]);
}

#[test]
fn parse10() {
    use Revision::*;
    revisions(&[(1, 1), (2, 1), (3, 1), (4, 1), (5, 1), (3, 2), (2, 2)],
        &[New, New, New, New, New, Replaced, Replaced], &[(2, 2), (3, 2), (5, 1), (4, 1), (1, 1)]);
}

#[test]
fn parse11() {
    Rule::parse(r#"drop tcp any any -> any 80 (msg:"Snort_Inline is blocking the http link"; sid:1;) "#).unwrap();
    Rule::parse(r#"drop tcp any any -> any 80 (msg:"Snort_Inline is blocking the http link"; sid:2;)            "#).unwrap();
}

#[test]
fn parse12() {
    assert!(Rule::parse(r#"alert tcp any any -> any any (file_data; content:"abc"; rawbytes; sid:1;)"#).is_err());
}

#[test]
fn parse13() {
    requirements(r#"alert tcp any any -> any any (content:"abc"; sid:1;)"#, false, true);
}

#[test]
fn parse14() {
    requirements(r#"alert tcp any any -> any any (content:"abc"; dsize:>0; sid:1;)"#, true, false);
}

#[test]
fn parse15() {
    requirements(r#"alert tcp any any -> any any (content:"abc"; offset:5; sid:1;)"#, true, true);
}

#[test]
fn parse16() {
    requirements(r#"alert tcp any any -> any any (content:"abc"; depth:5; sid:1;)"#, true, true);
}

#[test]
fn parse17() {
    requirements(r#"alert tcp any any -> any any (content:"abc"; offset:1; depth:5; sid:1;)"#, true, true);
}

#[test]
fn parse18() {
    assert!(Rule::parse(r#"alert tcp 1.2.3.4 any -> !1.2.3.4 any (msg:"SigParseTest01"; sid:99999999999999999999;)"#).is_err());
}

#[test]
fn parse19() {
    assert!(Rule::parse(r#"alert tcp 1.2.3.4 any -> !1.2.3.4 any (msg:"SigParseTest01"; sid:1; gid:99999999999999999999;)"#).is_err());
}

#[test]
fn parse20() {
    assert!(Rule::parse(r#"alert tcp 1.2.3.4 any -> !1.2.3.4 any (msg:"SigParseTest01"; sid:1; rev:99999999999999999999;)"#).is_err());
}

#[test]
fn parse21() {
    Rule::parse("alert tcp [1.2.3.4, 1.2.3.5] any -> !1.2.3.4 any (sid:1;)").unwrap();
}

#[test]
fn parse22() {
    Rule::parse("alert tcp [10.10.10.0/24, !10.10.10.247] any -> [10.10.10.0/24, !10.10.10.247] any (sid:1;)").unwrap();
}

#[test]
fn parse23() {
    Rule::parse("alert tcp any any -> any any (content:\"abc\"; offset:1; depth:5; sid:1;)\r").unwrap();
}

#[test]
fn revision_keys_include_generator() {
    let mut rules = Signatures::default();
    for gid in [1, 2] {
        let text = format!("alert tcp any any -> any any (sid:1; gid:{gid};)");
        assert_eq!(rules.append(Rule::parse(&text).unwrap()), Revision::New);
    }
    let gids: Vec<_> = rules.finish().iter().map(|r| r.gid).collect();
    assert_eq!(gids, [2, 1]);
}

#[test]
fn bidirectional_parse06() {
    assert!(Rule::parse(r#"alert tcp 192.168.1.1 any - 192.168.1.5 any (msg:"SigParseBidirecTest05"; sid:1;)"#).is_err());
}

#[test]
fn bidirectional_parse07() {
    assert!(Rule::parse(r#"alert tcp 192.168.1.1 any <- 192.168.1.5 any (msg:"SigParseBidirecTest05"; sid:1;)"#).is_err());
}

#[test]
fn bidirectional_parse08() {
    assert!(Rule::parse(r#"alert tcp 192.168.1.1 any < 192.168.1.5 any (msg:"SigParseBidirecTest05"; sid:1;)"#).is_err());
}

#[test]
fn bidirectional_parse09() {
    assert!(Rule::parse(r#"alert tcp 192.168.1.1 any > 192.168.1.5 any (msg:"SigParseBidirecTest05"; sid:1;)"#).is_err());
}

#[test]
fn bidirectional_parse10() {
    assert!(Rule::parse(r#"alert tcp 192.168.1.1 any -< 192.168.1.5 any (msg:"SigParseBidirecTest05"; sid:1;)"#).is_err());
}

#[test]
fn bidirectional_parse11() {
    assert!(Rule::parse(r#"alert tcp 192.168.1.1 any >- 192.168.1.5 any (msg:"SigParseBidirecTest05"; sid:1;)"#).is_err());
}

#[test]
fn bidirectional_parse12() {
    assert!(Rule::parse(r#"alert tcp 192.168.1.1 any >< 192.168.1.5 any (msg:"SigParseBidirecTest05"; sid:1;)"#).is_err());
}

#[test]
fn bidirectional_parse13() {
    let rule = Rule::parse(r#"alert tcp 192.168.1.1 any <> 192.168.1.5 any (msg:"SigParseBidirecTest05"; sid:1;)"#).unwrap();
    assert!(rule.header.both);
}

#[test]
fn bidirectional_parse14() {
    let rule = Rule::parse(r#"alert tcp 192.168.1.1 any -> 192.168.1.5 any (msg:"SigParseBidirecTest05"; sid:1;)"#).unwrap();
    assert!(!rule.header.both);
}

#[test]
fn bidirectional01() {
    let rule = Rule::parse(r#"alert tcp 1.2.3.4 1024:65535 -> !1.2.3.4 any (msg:"SigTestBidirec01"; sid:1;)"#).unwrap();
    assert!(!rule.header.both);
    let a = "1.2.3.4".parse().unwrap();
    let b = "192.0.2.1".parse().unwrap();
    assert!(rule.header.matches_tuple(a, b, Protocol::Tcp, [1234, 80]));
    assert!(!rule.header.matches_tuple(b, a, Protocol::Tcp, [80, 1234]));
}

#[test]
fn bidirectional02() {
    let rule = Rule::parse(r#"alert tcp 1.2.3.4 1024:65535 <> !1.2.3.4 any (msg:"SigTestBidirec02"; sid:1;)"#).unwrap();
    assert!(rule.header.both);
    let a = "1.2.3.4".parse().unwrap();
    let b = "192.0.2.1".parse().unwrap();
    assert!(rule.header.matches_tuple(a, b, Protocol::Tcp, [1234, 80]));
    assert!(rule.header.matches_tuple(b, a, Protocol::Tcp, [80, 1234]));
}

#[test]
fn bidirectional03() {
    let signatures = [
        r#"alert tcp any any -> 192.168.1.1 any (msg:"SigTestBidirec03 sid 1"; sid:1;)"#,
        r#"alert tcp any any <> 192.168.1.1 any (msg:"SigTestBidirec03 sid 2 bidirectional"; sid:2;)"#,
        r#"alert tcp any any -> 192.168.1.1 any (msg:"SigTestBidirec03 sid 3"; sid:3;)"#,
    ];
    let orientations = signatures.map(|line| Rule::parse(line).unwrap().header.both);
    assert_eq!(orientations, [false, true, false]);
    let mut hits = crate::legacy::replay(1, &[crate::legacy::GET.to_vec()], &signatures);
    hits.sort_unstable();
    assert_eq!(hits, [1, 2, 3]);
}

#[test]
fn bidirectional04() {
    let signatures = [
        r#"alert tcp 192.168.1.1 any -> any any (msg:"SigTestBidirec03 sid 1"; sid:1;)"#,
        r#"alert tcp 192.168.1.1 any <> any any (msg:"SigTestBidirec03 sid 2 bidirectional"; sid:2;)"#,
        r#"alert tcp 192.168.1.1 any -> any any (msg:"SigTestBidirec03 sid 3"; sid:3;)"#,
    ];
    let orientations = signatures.map(|line| Rule::parse(line).unwrap().header.both);
    assert_eq!(orientations, [false, true, false]);
    let mut hits = crate::legacy::replay(1, &[crate::legacy::GET.to_vec()], &signatures);
    hits.sort_unstable();
    assert_eq!(hits, [2]);
}

#[test]
fn same_endpoints01() {
    for (line, both) in [
        ("alert tcp any any <> any any (sid:1;)", false),
        ("alert tcp any [80, 81] <> any [81, 80] (sid:2;)", false),
        ("alert tcp [1.2.3.4, 5.6.7.8] [80, 81] <> [5.6.7.8, 1.2.3.4] [81, 80] (sid:3;)", false),
    ] {
        let rule = Rule::parse(line).unwrap();
        assert_eq!(rule.header.both, both, "{line}");
    }
}

#[test]
fn same_endpoints02() {
    for (line, both) in [
        ("alert tcp 1.2.3.4 any <> [1.2.3.4, 5.6.7.8, ::1] any (sid:1;)", true),
        ("alert tcp [1.2.3.4, ::1] [80, 81, 82] <> [1.2.3.4, ::1] [80, 81] (sid:2;)", true),
        ("alert tcp [1.2.3.4, ::1, ABCD:AAAA::1] [80] <> [1.2.3.4, ::1] [80, 81] (sid:3;)", true),
        ("alert tcp [!1.2.3.4, 1.2.3.0/24] any <> [1.2.3.0/24, !1.2.3.4] any (sid:4;)", false),
        ("alert tcp [1.2.3.4, 1.2.3.0/24] any <> [1.2.3.0/24, !1.2.3.4] any (sid:5;)", true),
    ] {
        let rule = Rule::parse(line).unwrap();
        assert_eq!(rule.header.both, both, "{line}");
    }
}

#[test]
fn negation01() {
    assert!(Rule::parse("alert tcp !any any -> any any (sid:1;)").is_err());
}

#[test]
fn negation02() {
    assert!(Rule::parse(r#"alert tcp any !any -> any any (msg:"SigTest41-02 src ip is !any "; classtype:misc-activity; sid:410002; rev:1;)"#).is_err());
}

#[test]
fn negation03() {
    assert!(Rule::parse(r#"alert tcp any any -> any [80:!80] (msg:"SigTest41-03 dst port [80:!80] "; classtype:misc-activity; sid:410003; rev:1;)"#).is_err());
}

#[test]
fn negation04() {
    assert!(Rule::parse(r#"alert tcp any any -> any [80,!80] (msg:"SigTest41-03 dst port [80:!80] "; classtype:misc-activity; sid:410003; rev:1;)"#).is_err());
}

#[test]
fn negation05() {
    assert!(Rule::parse(r#"alert tcp any any -> [192.168.0.2,!192.168.0.2] any (msg:"SigTest41-04 dst ip [192.168.0.2,!192.168.0.2] "; classtype:misc-activity; sid:410004; rev:1;)"#).is_err());
}

#[test]
fn negation06() {
    assert!(Rule::parse(r#"alert tcp any any -> any [100:1000,!1:20000] (msg:"SigTest41-05 dst port [100:1000,!1:20000] "; classtype:misc-activity; sid:410005; rev:1;)"#).is_err());
}

#[test]
fn negation07() {
    assert!(Rule::parse("alert tcp any any -> [192.168.0.2,!192.168.0.0/24] any (sid:410006;)").is_err());
}

#[test]
fn negation08() {
    let rule = Rule::parse("alert tcp any any -> [192.168.0.0/16,!192.168.0.0/24] any (sid:410006; rev:1;)").unwrap();
    let src = "192.0.2.1".parse().unwrap();
    let matches = |addr: &str| rule.header.matches_tuple(src, addr.parse().unwrap(), Protocol::Tcp, [1234, 80]);
    assert!(matches("192.168.1.1"));
    assert!(!matches("192.168.0.2"));
    assert!(!matches("192.169.1.1"));
}

#[test]
fn mpm01() {
    let rule = Rule::parse(r#"alert tcp any any -> any any (msg:"mpm test"; content:"abcd"; sid:1;)"#).unwrap();
    assert_eq!(rule.conditions.iter().filter(|part| matches!(part,
        Condition::Content(Content { buffer: Buffer::Payload, .. }))).count(), 1);
}

#[test]
fn mpm02() {
    let rule = Rule::parse(r#"alert tcp any any -> any any (msg:"mpm test"; content:"abcd"; content:"abcdef"; sid:1;)"#).unwrap();
    assert_eq!(rule.conditions.iter().filter(|part| matches!(part,
        Condition::Content(Content { buffer: Buffer::Payload, .. }))).count(), 2);
}

#[test]
fn tls01() {
    assert!(Rule::parse(r#"alert tls any any -> any any (msg:"SigParseTestAppLayerTLS01 "; sid:410006; rev:1;)"#).unwrap().header.tls);
}

#[test]
fn tls02() {
    assert!(Rule::parse(r#"alert tls any any -> any any (msg:"SigParseTestAppLayerTLS02 "; tls.version:1.0; sid:410006; rev:1;)"#).unwrap().header.tls);
}

#[test]
fn tls03() {
    assert!(Rule::parse(r#"alert tls any any -> any any (msg:"SigParseTestAppLayerTLS03 "; tls.version:2.5; sid:410006; rev:1;)"#).is_err());
}

#[test]
fn action_reject() {
    let rule = Rule::parse(r#"reject tcp 1.2.3.4 any -> !1.2.3.4 any (msg:"SigParseTest01"; sid:1;)"#).unwrap();
    assert!(rule.action == Action::Drop);
    assert!(rule.reject.is_some());
}

#[test]
fn action_drop() {
    let rule = Rule::parse(r#"drop tcp 1.2.3.4 any -> !1.2.3.4 any (msg:"SigParseTest01"; sid:1;)"#).unwrap();
    assert!(rule.action == Action::Drop);
    assert!(rule.reject.is_none());
}

#[test]
fn unbalanced_quotes01() {
    assert!(Rule::parse(r#"alert http any any -> any any (msg:"SigParseTestUnbalancedQuotes01"; pcre:"/\/[a-z]+\.php\?[a-z]+?=\d{7}&[a-z]+?=\d{7,8}$/U" flowbits:set,et.exploitkitlanding; classtype:trojan-activity; sid:2017078; rev:5;)"#).is_err());
}

#[test]
fn default_revision() {
    let mut signatures = Signatures::default();
    for text in [
        r#"alert http any any -> any any (msg:"sid 1 version 0"; content:"dummy1"; sid:1;)"#,
        r#"alert http any any -> any any (msg:"sid 2 version 0"; content:"dummy2"; sid:2;)"#,
        r#"alert http any any -> any any (msg:"sid 1 version 1"; content:"dummy1.1"; sid:1; rev:1;)"#,
        r#"alert http any any -> any any (msg:"sid 2 version 2"; content:"dummy2.1"; sid:2; rev:1;)"#,
    ] {
        assert_ne!(signatures.append(Rule::parse(text).unwrap()), Revision::Duplicate);
    }
    let active: Vec<_> = signatures.finish().iter().map(|r| (r.sid, r.rev)).collect();
    assert_eq!(active, [(2, 1), (1, 1)]);
}

#[test]
fn no_option_argument() {
    assert!(Rule::parse(r#"alert http any any -> any any (msg:"sid 1 version 0"; content:"dummy1"; endswith: reference: ref; sid:1;)"#).is_err());
}

#[test]
fn no_space() {
    let rule = Rule::parse(r#"alert http any [30:50,!45] -> any [30:50,!45] (msg:"sid 2 version 0"; content:"dummy2"; sid:2;)"#).unwrap();
    for reverse in [false, true] {
        assert_eq!(rule.header.intervals(reverse), [(30, 44), (46, 50)]);
    }
}

#[test]
fn one_space() {
    let rule = Rule::parse(r#"alert http any [30:50, !45] -> any [30:50,!45] (msg:"sid 2 version 0"; content:"dummy2"; sid:2;)"#).unwrap();
    for reverse in [false, true] {
        assert_eq!(rule.header.intervals(reverse), [(30, 44), (46, 50)]);
    }
}

#[test]
fn fourteen_spaces() {
    let rule = Rule::parse(r#"alert http any [30:50,              !45] -> any [30:50,!45] (msg:"sid 2 version 0"; content:"dummy2"; sid:2;)"#).unwrap();
    for reverse in [false, true] {
        assert_eq!(rule.header.intervals(reverse), [(30, 44), (46, 50)]);
    }
}

#[test]
fn many_spaces() {
    let rule = Rule::parse(r#"alert http any [30:50,                          !45] -> any [30:50,!45] (msg:"sid 2 version 0"; content:"dummy2"; sid:2;)"#).unwrap();
    for reverse in [false, true] {
        assert_eq!(rule.header.intervals(reverse), [(30, 44), (46, 50)]);
    }
}

#[test]
fn tls_certs01() {
    let rule = Rule::parse(r#"alert tls any any -> any any (msg:"Testing tls.certs"; tls.certs; content:"|01 02 03 04 05|"; sid:1;)"#).unwrap();
    assert!(matches!(rule.conditions.as_slice(),
        [Condition::Content(Content { buffer: Buffer::Tls(crate::tls::Buffer::Certs), .. })]));
}

#[test]
fn tls_fingerprint01() {
    let rule = Rule::parse(r#"alert tls any any -> any any (msg:"Testing tls.cert_fingerprint"; tls.cert_fingerprint; content:"11:22:33:44:55:66:77:88:99:00:11:22:33:44:55:66:77:88:99:00"; sid:1;)"#).unwrap();
    assert!(matches!(rule.conditions.as_slice(),
        [Condition::Content(Content { buffer: Buffer::Tls(crate::tls::Buffer::Fingerprint), .. })]));
}

#[test]
fn tls_issuer01() {
    let rule = Rule::parse(r#"alert tls any any -> any any (msg:"Testing tls.cert_issuer"; tls.cert_issuer; content:"test"; sid:1;)"#).unwrap();
    assert!(matches!(rule.conditions.as_slice(),
        [Condition::Content(Content { buffer: Buffer::Tls(crate::tls::Buffer::Issuer), .. })]));
}

#[test]
fn tls_serial01() {
    let rule = Rule::parse(r#"alert tls any any -> any any (msg:"Testing tls.cert_serial"; tls.cert_serial; content:"XX:XX:XX"; sid:1;)"#).unwrap();
    assert!(matches!(rule.conditions.as_slice(),
        [Condition::Content(Content { buffer: Buffer::Tls(crate::tls::Buffer::Serial), .. })]));
}

#[test]
fn tls_subject01() {
    let rule = Rule::parse(r#"alert tls any any -> any any (msg:"Testing tls.cert_subject"; tls.cert_subject; content:"test"; sid:1;)"#).unwrap();
    assert!(matches!(rule.conditions.as_slice(),
        [Condition::Content(Content { buffer: Buffer::Tls(crate::tls::Buffer::Subject), .. })]));
}

#[test]
fn tls_version01() {
    let rule = Rule::parse("alert tls any any -> any any (tls.version:1.0; sid:1;)").unwrap();
    assert!(matches!(rule.conditions.as_slice(), [Condition::Version(0x0301)]));
}

#[test]
fn tls_version02() {
    assert!(Rule::parse("alert tls any any -> any any (tls.version:2.5; sid:1;)").is_err());
}
