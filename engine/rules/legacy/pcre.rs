//! Legacy PCRE modifier, capture and payload tests from detect-pcre.c.
use super::*;

fn parse(expr: &str) -> Result<Rule> {
    Rule::parse(&format!(r#"alert tcp any any -> any any (pcre:"{expr}"; sid:1;)"#))
}

#[test]
fn parse01() {
    assert!(parse("/blah/7").is_err());
}

#[test]
fn parse02() {
    assert!(parse("/blah/Ui$").is_err());
    assert_eq!(parse("/blah/Ui").unwrap().header.http_version, Some(1));
}

#[test]
fn parse03() {
    assert!(parse("/blah/UNi").is_err());
}

#[test]
fn parse04() {
    let rule = parse(r#"/b\"lah/i"#).unwrap();
    assert!(!rule.app_protocol());
}

#[test]
fn parse05() {
    let rule = parse("/b(l|a)h/").unwrap();
    assert!(!rule.app_protocol());
}

#[test]
fn parse06() {
    let rule = parse("/b(l|a)h/smi").unwrap();
    assert!(!rule.app_protocol());
}

#[test]
fn parse07() {
    let rule = parse("/blah/Ui").unwrap();
    assert_eq!(rule.header.http_version, Some(1));
}

#[test]
fn parse08() {
    let rule = parse("/b(l|a)h/O").unwrap();
    assert!(!rule.app_protocol());
}

#[test]
fn parse09() {
    let rule = parse("/lala\\\\/").unwrap();
    assert!(!rule.app_protocol());
}

#[test]
fn parse10() {
    for proto in ["dcerpc", "tcp"] {
        let rule = Rule::parse(&format!(r#"alert {proto} any any -> any any (pcre:"/bamboo/"; sid:1;)"#)).unwrap();
        let [Condition::Content(c)] = rule.conditions.as_slice() else { panic!() };
        assert!(matches!(c.buffer, Buffer::Payload) && c.matches(b"bamboo"));
    }
}

#[test]
fn parse15() {
    assert!(Rule::parse(r#"alert tcp any any -> any any (msg:"Testing pcre relative http_method"; content:"GET"; http_method; pcre:"/abc/RM"; sid:1;)"#).is_ok());
}

#[test]
fn parse16() {
    assert!(Rule::parse(r#"alert tcp any any -> any any (msg:"Testing pcre relative http_cookie"; content:"test"; http_cookie; pcre:"/abc/RC"; sid:1;)"#).is_ok());
}

#[test]
fn parse17() {
    assert!(Rule::parse(r#"alert tcp any any -> any any (msg:"Testing pcre relative http_raw_header"; flow:to_server; content:"test"; http_raw_header; pcre:"/abc/RD"; sid:1;)"#).is_ok());
}

#[test]
fn parse18() {
    assert!(Rule::parse(r#"alert tcp any any -> any any (msg:"Testing pcre relative http_header"; content:"test"; http_header; pcre:"/abc/RH"; sid:1;)"#).is_ok());
}

#[test]
fn parse19() {
    assert!(Rule::parse(r#"alert tcp any any -> any any (msg:"Testing pcre relative http_client_body"; content:"test"; http_client_body; pcre:"/abc/RP"; sid:1;)"#).is_ok());
}

#[test]
fn parse20() {
    assert!(Rule::parse(r#"alert tcp any any -> any any (msg:"Testing http_raw_uri"; content:"test"; http_raw_uri; pcre:"/abc/RI"; sid:1;)"#).is_ok());
}

#[test]
fn parse21() {
    assert!(Rule::parse(r#"alert tcp any any -> any any (msg:"Testing pcre relative uricontent"; uricontent:"test"; pcre:"/abc/RU"; sid:1;)"#).is_ok());
}

#[test]
fn parse22() {
    assert!(Rule::parse(r#"alert tcp any any -> any any (msg:"Testing pcre relative http_uri"; content:"test"; http_uri; pcre:"/abc/RU"; sid:1;)"#).is_ok());
}

#[test]
fn parse23() {
    assert!(Rule::parse(r#"alert tcp any any -> any any (msg:"Testing inconsistent pcre relative"; content:"GET"; http_cookie; pcre:"/abc/RM"; sid:1;)"#).is_err());
}

#[test]
fn parse24() {
    assert!(Rule::parse(r#"alert tcp any any -> any any (msg:"Testing inconsistent pcre modifiers"; pcre:"/abc/UI"; sid:1;)"#).is_err());
}

#[test]
fn parse25() {
    assert!(Rule::parse(r#"alert tcp any any -> any any (msg:"Testing inconsistent pcre modifiers"; pcre:"/abc/DH"; sid:1;)"#).is_err());
}

#[test]
fn parse26() {
    assert!(Rule::parse(r#"alert http any any -> any any (msg:"Testing inconsistent pcre modifiers"; pcre:"/abc/F"; sid:1;)"#).is_err());
}

#[test]
fn parse27() {
    assert!(Rule::parse(r#"alert tcp any any -> any 80 (content:"baduricontent"; http_raw_uri; pcre:"/^[a-z]{5}\.html/R"; sid:2; rev:2;)"#).is_err());
}

#[test]
fn parse28() {
    assert!(Rule::parse(r#"alert tcp any any -> any 80 (content:"|2E|suricata"; http_host; pcre:"/\x2Esuricata$/W"; sid:2; rev:2;)"#).is_ok());
}

#[test]
fn parse29() {
    assert!(Rule::parse(r#"alert tcp any any -> any any (msg:"byte_jump"; byte_jump:4,0; pcre:"/abc/R"; sid:1; rev:1;)"#).is_ok());
    assert!(Rule::parse(r#"alert tcp any any -> any any (msg:"relative byte_jump"; byte_jump:4,0,relative; pcre:"/abc/R"; sid:1; rev:1;)"#).is_ok());
    assert!(Rule::parse(r#"alert tcp any any -> any any (msg:"byte_extract"; byte_extract:4,0,len; pcre:"/abc/R"; sid:1; rev:1;)"#).is_ok());
    assert!(Rule::parse(r#"alert tcp any any -> any any (msg:"byte_math"; byte_math: bytes 4, offset 0, oper +, rvalue 0, result len; pcre:"/abc/R"; sid:1; rev:1;)"#).is_ok());
    assert!(Rule::parse(r#"alert tcp any any -> any any (msg:"byte_test"; byte_test:4,=,0,0; pcre:"/abc/R"; sid:1; rev:1;)"#).is_err());
    assert!(Rule::parse(r#"alert tcp any any -> any any (msg:"isdataat"; isdataat:10; pcre:"/abc/R"; sid:1; rev:1;)"#).is_err());
    assert!(Rule::parse(r#"alert tcp any any -> any any (msg:"no match"; pcre:"/abc/R"; sid:1; rev:1;)"#).is_err());
}

#[test]
fn packet01() {
    let frames = crate::legacy::tcp_exchange(80, &[(false, b"lalala lalala\\ lala\n")]);
    let packet = Packet::decode(101, &frames[3], false).unwrap();
    let rule = Rule::parse(r#"alert tcp any any -> any any (msg:"pcre with an ending slash"; pcre:"/ lalala\\/"; sid:1;)"#).unwrap();
    assert!(rule.matches(&packet, None, None));
}

#[test]
fn packet02() {
    let frames = crate::legacy::tcp_exchange(80, &[(false, b"lalala\n")]);
    let packet = Packet::decode(101, &frames[3], false).unwrap();
    let rule = Rule::parse(r#"alert tcp any any -> any any (msg:"pcre with an ending slash"; pcre:"/^(la)+$/"; sid:1;)"#).unwrap();
    assert!(rule.matches(&packet, None, None));
}

#[test]
fn packet03() {
    let frames = crate::legacy::tcp_exchange(80, &[(false, b"lalala")]);
    let packet = Packet::decode(101, &frames[3], false).unwrap();
    let rule = Rule::parse(r#"alert tcp any any -> any any (msg:"pcre with an ending slash"; pcre:"/^(la)+$/"; sid:1;)"#).unwrap();
    assert!(rule.matches(&packet, None, None));
}

#[test]
fn transform01() {
    assert!(Rule::parse(r#"alert tcp any any <> any 1 pcrexform:"[";"#).is_err());
}

#[test]
fn transform02() {
    assert!(Rule::parse(r#"alert http any any -> any any (msg:"HTTP with pcrexform"; http.request_line; pcrexform:"[a-zA-Z]+\s+(.*)\s+HTTP"; content:"/z4d4kWk.jpg"; sid:1;)"#).is_ok());
}

#[test]
fn transform03() {
    assert!(Rule::parse(r#"alert http any any -> any any (msg:"HTTP with pcrexform"; http.request_line; pcrexform:"No-match"; content:"/no-match.jpg"; sid:1;)"#).is_err());
}

#[test]
fn host() {
    assert!(parse("/domain\\.com/W").is_ok());
    assert!(parse("/dOmain\\.com/W").is_err());
    assert!(parse("/domain\\D+\\.com/W").is_ok());
    assert!(parse("/\\\\Ddomain\\.com/W").is_err());
}

#[test]
fn capture() {
    let first = Rule::parse(r#"alert http any any -> any any (content:"Server: "; http_header; pcre:"/(.*)\r\n/HR, flow:somecapture"; content:"xyz"; http_header; sid:1;)"#).unwrap();
    assert_eq!(first.captures.unwrap().order(), (false, true));
    let literal = Rule::parse(r#"alert http any any -> any any (content:"Server: "; http_header; pcre:"/(flow:.*)\r\n/HR"; content:"xyz"; http_header; sid:2;)"#).unwrap();
    assert!(literal.captures.is_none());
    let rule = Rule::parse(r#"alert http any any -> any any (content:"Server: "; http_header; pcre:"/([a-z]+)([0-9]+)\r\n/HR, flow:somecapture, pkt:anothercap"; content:"xyz"; http_header; sid:3;)"#).unwrap();
    let capture = rule.captures.unwrap();
    let mut flow = crate::variables::Variables::default();
    let mut packet = crate::variables::PacketVars::new();
    capture.apply(&mut flow, b"Server: name123\r\n", 0, &mut packet);
    assert_eq!(flow.named().strings["somecapture"], b"name");
    assert_eq!(packet, [("anothercap".into(), b"123".to_vec())]);
    assert!(Rule::parse(r#"alert http any any -> any any (content:"Server: "; http_header; pcre:"/([a-z]+)\r\n/HR, flow:somecapture, pkt:anothercap"; content:"xyz"; http_header; sid:3;)"#).is_err());
}
