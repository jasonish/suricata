//! DetectAppLayerProtocolTest01..33 from src/detect-app-layer-protocol.c.
use super::{App::*, Test};
use crate::rules::Rule;

fn parse(s: &str) -> Test { Test::parse(s, &[]).unwrap() }

fn signature(protocol: &str, options: &str) -> anyhow::Result<Rule> {
    Rule::parse(&format!("alert {protocol} any any -> any any ({options} sid:1;)"))
}

fn packet(options: &str) -> Rule {
    let rule = signature("tcp", options).unwrap();
    assert!(!rule.app_protocol());
    assert!(rule.tests_protocol());
    rule
}

#[test]
fn test01() {
    let test = parse("http");
    assert!(!test.negated && test.protocols.contains(&HttpAny));
}

#[test]
fn test02() {
    let test = parse("!http");
    assert!(test.negated && test.protocols.contains(&HttpAny));
}

#[test]
fn test03() {
    let rule = packet("app-layer-protocol:http;");
    let test = &rule.header.protocols[0];
    assert!(!test.negated && test.protocols.contains(&HttpAny));
}

#[test]
fn test04() {
    let rule = packet("app-layer-protocol:!http;");
    let test = &rule.header.protocols[0];
    assert!(test.negated && test.protocols.contains(&HttpAny));
}

#[test]
fn test05() {
    let rule = packet("app-layer-protocol:!http; app-layer-protocol:!smtp;");
    let tests = &rule.header.protocols;
    assert_eq!(tests.len(), 2);
    assert!(tests[0].negated && tests[0].protocols.contains(&HttpAny));
    assert!(tests[1].negated && tests[1].protocols.contains(&Smtp));
}

macro_rules! reject {
    ($name:ident, $proto:literal, $options:literal) => {
        #[test]
        fn $name() { assert!(signature($proto, $options).is_err()); }
    }
}

reject!(test06, "http", "app-layer-protocol:smtp;");
reject!(test07, "http", "app-layer-protocol:!smtp;");
reject!(test08, "tcp", "app-layer-protocol:!smtp; app-layer-protocol:http;");
reject!(test09, "tcp", "app-layer-protocol:http; app-layer-protocol:!smtp;");
reject!(test10, "tcp", "app-layer-protocol:smtp; app-layer-protocol:!http;");

#[test]
fn test11() {
    let test = parse("failed");
    assert!(!test.negated && test.protocols.contains(&Failed));
}

#[test]
fn test12() {
    let test = parse("!failed");
    assert!(test.negated && test.protocols.contains(&Failed));
}

#[test]
fn test13() {
    let rule = packet("app-layer-protocol:failed;");
    let test = &rule.header.protocols[0];
    assert!(!test.negated && test.protocols.contains(&Failed));
}

#[test]
fn test14() {
    for (extra, only) in [("flowbits:set,blah;", true), ("flow:to_client;", true),
                          ("flow:to_client,established;", false)] {
        let rule = packet(&format!("app-layer-protocol:http; {extra}"));
        let test = &rule.header.protocols[0];
        assert!(!test.negated && test.protocols.contains(&HttpAny));
        assert_eq!(rule.detection_only(), only);
    }
}

#[test]
fn test15() {
    let test = parse("http,final");
    assert!(!test.list && !test.negated && test.protocols.contains(&HttpAny));
    assert_eq!(test.mode, "final");
}

fn list(s: &str, mode: &str, negated: bool) {
    let test = parse(s);
    assert!(test.list && test.protocols.contains(&Tls) && test.protocols.contains(&HttpAny));
    assert_eq!(test.mode, mode);
    assert_eq!(test.negated, negated);
}

#[test]
fn test16() { list("tls|http", "direction", false); }
#[test]
fn test17() { list("tls|http,either", "either", false); }
#[test]
fn test18() { assert!(Test::parse("final", &[]).is_err()); }
#[test]
fn test19() { list("tls|http,direction", "direction", false); }
#[test]
fn test20() { assert!(Test::parse("", &[]).is_err()); }
#[test]
fn test21() { assert!(Test::parse("!unknown", &[]).is_err()); }

#[test]
fn test22() {
    assert!(Test::parse(&"a".repeat(1029), &[]).is_err());
    // Exercise the length bound independently of token validity.
    let valid = "tls|".repeat(255) + "http";
    assert_eq!(valid.len(), 1024);
    assert!(Test::parse(&valid, &[]).is_ok());
    assert!(Test::parse(&(valid + "1"), &[]).is_err());
}

#[test]
fn test23() { assert!(Test::parse("tls||http", &[]).is_err()); }
#[test]
fn test24() { list("!tls|http", "direction", true); }
#[test]
fn test25() { assert!(Test::parse("tls|bogus_proto_xyz", &[]).is_err()); }

#[test]
fn test26() {
    let rule = packet("app-layer-protocol:!tls;");
    let test = &rule.header.protocols[0];
    assert!(test.negated && test.protocols.contains(&Tls));
}

#[test]
fn test27() {
    let rule = packet("app-layer-protocol:tls|dns;");
    let test = &rule.header.protocols[0];
    assert!(rule.detection_only() && test.list && test.prefilter().is_err());
}

reject!(test28, "tcp", r#"tls.sni; content:"example.com"; app-layer-protocol:tls|dns;"#);

#[test]
fn test29() {
    let test = parse("dns");
    assert!(test.protocols.contains(&Dns) && test.protocols.contains(&Doh2));
}

#[test]
fn test30() { assert_eq!(parse("dns,exact").protocols, [Dns]); }
#[test]
fn test31() { assert!(Test::parse("http,exact", &[]).is_err()); }

#[test]
fn test32() {
    let test = parse("tls|dns,either,exact");
    assert!(test.list && test.protocols.contains(&Tls) && test.protocols.contains(&Dns));
    assert!(!test.protocols.contains(&Doh2));
    assert_eq!(test.mode, "either");
}

#[test]
fn test33() {
    let rule = packet("app-layer-protocol:tls;");
    let test = &rule.header.protocols[0];
    assert!(rule.detection_only() && !test.list && test.prefilter().is_ok());
}

#[test]
fn probe_ports_15() {
    use super::Probe;
    use crate::legacy::tcp_flow;

    // Use the actual registrations in AppLayerProtoDetectTest15. The C
    // comparison table predates some of the registrations and the C test
    // sets its success flag before walking that table.
    let registrations = [
        ("tcp", "80", "http1", 5, 8, "dp"),
        ("tcp", "80", "smb", 5, 6, "dp"),
        ("tcp", "80", "ftp", 7, 10, "dp"),
        ("tcp", "81", "dcerpc", 9, 10, "dp"),
        ("tcp", "81", "ftp", 7, 15, "dp"),
        ("tcp", "0", "smtp", 12, 0, "dp"),
        ("tcp", "0", "tls", 12, 18, "dp"),
        ("tcp", "85", "dcerpc", 9, 10, "dp"),
        ("tcp", "85", "ftp", 7, 15, "dp"),
        ("udp", "85", "imap", 12, 23, "dp"),
        ("tcp", "0", "jabber", 12, 23, "sp"),
        ("tcp", "0", "irc", 12, 14, "sp"),
        ("tcp", "85", "dcerpc", 9, 10, "sp"),
        ("tcp", "81", "ftp", 7, 15, "sp"),
        ("tcp", "0", "tls", 12, 18, "sp"),
        ("tcp", "80", "http1", 5, 8, "sp"),
        ("tcp", "81", "dcerpc", 9, 10, "sp"),
        ("tcp", "90", "ftp", 7, 15, "sp"),
        ("tcp", "80", "smb", 5, 6, "sp"),
        ("udp", "85", "imap", 12, 23, "sp"),
        ("tcp", "0", "smtp", 12, 17, "sp"),
        ("tcp", "80", "ftp", 7, 10, "sp"),
    ];
    let probes = registrations.map(|(transport, port, name, min, max, field)| {
        let key = format!("app-layer.protocols.{name}.{transport}.detection-ports.{field}");
        let config = [(key, port.to_string())].into_iter().collect();
        let probe = Probe::load(&config, name, transport, "7000").unwrap();
        (probe, transport, field, name, min, max)
    });
    let candidates = |transport, port, side, size| {
        let mut flow = tcp_flow(port);
        if side == "sp" { flow.ports = [port, 4000]; }
        probes.iter().filter_map(|(p, proto, direction, name, min, max)| {
            (*proto == transport && *direction == side && size >= *min &&
                p.pending(&flow, size, *max)).then_some(*name)
        }).collect::<Vec<_>>()
    };
    assert_eq!(candidates("tcp", 80, "dp", 5), ["http1", "smb"]);
    assert_eq!(candidates("tcp", 80, "dp", 8), ["http1", "ftp"]);
    assert_eq!(candidates("tcp", 80, "dp", 10), ["ftp"]);
    assert_eq!(candidates("tcp", 81, "dp", 9), ["dcerpc", "ftp"]);
    assert_eq!(candidates("tcp", 81, "dp", 15), ["ftp", "smtp", "tls"]);
    assert_eq!(candidates("tcp", 85, "dp", 15), ["smtp", "tls", "ftp"]);
    assert_eq!(candidates("tcp", 90, "dp", 23), ["smtp"]);
    assert_eq!(candidates("tcp", 80, "sp", 5), ["http1", "smb"]);
    assert_eq!(candidates("tcp", 80, "sp", 8), ["http1", "ftp"]);
    assert_eq!(candidates("tcp", 81, "sp", 9), ["ftp", "dcerpc"]);
    assert_eq!(candidates("tcp", 85, "sp", 9), ["dcerpc"]);
    assert_eq!(candidates("tcp", 90, "sp", 12), ["jabber", "irc", "tls", "ftp", "smtp"]);
    assert_eq!(candidates("tcp", 90, "sp", 18), ["jabber", "tls"]);
    assert_eq!(candidates("tcp", 90, "sp", 23), ["jabber"]);
    assert!(candidates("tcp", 90, "sp", 24).is_empty());
    for side in ["dp", "sp"] {
        assert!(candidates("udp", 80, side, 15).is_empty());
        assert!(candidates("udp", 85, side, 11).is_empty());
        assert_eq!(candidates("udp", 85, side, 23), ["imap"]);
        assert!(candidates("udp", 85, side, 24).is_empty());
    }
}
