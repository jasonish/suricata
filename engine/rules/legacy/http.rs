//! HTTP rule parsing and buffer placement from src/tests/detect-http-*.c.
use super::*;
use crate::http::Buffer as Http;

fn parses(signature: &str, expected: bool) {
    assert_eq!(Rule::parse(signature).is_ok(), expected, "{signature}");
}

fn isdataat(signature: &str, field: Http) {
    let rule = Rule::parse(signature).unwrap();
    let contents: Vec<_> = rule.conditions.iter().filter_map(|c| match c {
        Condition::Content(c) => Some(c),
        _ => None,
    }).collect();
    let [content] = contents.as_slice() else { panic!() };
    assert!(matches!(content.buffer, Buffer::Http(buffer) if buffer == field));
    let [check] = content.following.as_slice() else { panic!() };
    let op = check.modifiers.as_ref().unwrap().operation.as_ref().unwrap();
    assert_eq!(op.name(), "isdataat");
    assert!(op.relative() && !op.rawbytes());
    assert!(content.matches(b"one123"));
    assert!(!content.matches(b"one1234"));
}

// Each inner list starts a fresh cursor. Subsequent entries must be
// relative to the preceding check in that same inspection buffer.
#[derive(Debug, Default, PartialEq)]
struct Term<'a> {
    pattern: &'a str,
    offset: Option<usize>,
    depth: Option<usize>,
    distance: Option<isize>,
    within: Option<usize>,
    mpm: bool,
}

fn terms(rule: &Rule, body: bool) -> Vec<Vec<Term<'_>>> {
    let selected = prefilter::pattern(rule);
    rule.conditions.iter().filter_map(|condition| {
        let Condition::Content(first) = condition else { return None };
        let in_body = matches!(first.buffer, Buffer::Http(Http::RequestBody));
        assert!(in_body || matches!(first.buffer, Buffer::Payload));
        if in_body != body { return None }
        Some(std::iter::once(first).chain(&first.following).map(|content| {
            let modifiers = content.modifiers.as_deref();
            Term {
                pattern: if content.pattern.is_some() || content.literal_pcre { "pcre" }
                    else { std::str::from_utf8(&content.bytes).unwrap() },
                offset: content.offset_set.then_some(content.offset),
                depth: content.depth,
                distance: modifiers.and_then(|m| m.distance),
                within: modifiers.and_then(|m| m.within),
                mpm: selected.is_some_and(|c| std::ptr::eq(c, content)),
            }
        }).collect())
    }).collect()
}

#[test]
fn header_parser01() {
    parses(r#"alert http any any -> any any (content:"abc"; http_header; sid:1;)"#, true);
    parses(r#"alert http any any -> any any (content:"abc"; nocase; http_header; sid:1;)"#, true);
    parses(r#"alert http any any -> any any (content:"abc"; endswith; http_header; sid:1;)"#, true);
    parses(r#"alert http any any -> any any (content:"abc"; startswith; http_header; sid:1;)"#, true);
    parses(r#"alert http any any -> any any (content:"abc"; startswith; endswith; http_header; sid:1;)"#, true);
    parses(r#"alert http any any -> any any (content:"abc"; rawbytes; http_header; sid:1;)"#, false);
    parses("alert tcp any any -> any any (http_header; sid:1;)", false);
    parses(r#"alert tls any any -> any any (content:"abc"; http_header; sid:1;)"#, false);
}

#[test]
fn header_parser02() {
    parses(r#"alert http any any -> any any (http.header; content:"abc"; sid:1;)"#, true);
    parses(r#"alert http any any -> any any (http.header; content:"abc"; nocase; sid:1;)"#, true);
    parses(r#"alert http any any -> any any (http.header; content:"abc"; endswith; sid:1;)"#, true);
    parses(r#"alert http any any -> any any (http.header; content:"abc"; startswith; sid:1;)"#, true);
    parses(r#"alert http any any -> any any (http.header; content:"abc"; startswith; endswith; sid:1;)"#, true);
    parses("alert http any any -> any any (http.header; bsize:10; sid:1;)", true);
    parses(r#"alert http any any -> any any (http.header; content:"abc"; rawbytes; sid:1;)"#, false);
    parses("alert tcp any any -> any any (http.header; sid:1;)", false);
    parses(r#"alert tls any any -> any any (http.header; content:"abc"; sid:1;)"#, false);
}

#[test]
fn header_isdataat() {
    isdataat(r#"alert tcp any any -> any any (flow:to_server; content:"one"; http_header; isdataat:!4,relative; sid:1;)"#, Http::Headers);
}

#[test]
fn cookie01() {
    parses(r#"alert tcp any any -> any any (msg:"Testing http_cookie"; http_cookie;sid:1;)"#, false);
}

#[test]
fn cookie02() {
    parses(r#"alert tcp any any -> any any (msg:"Testing http_cookie"; content:"me"; http_cookie:woo; sid:1;)"#, false);
}

#[test]
fn client_body_parser01() {
    parses(r#"alert http any any -> any any (flow:to_server; content:"abc"; http_client_body; sid:1;)"#, true);
    parses(r#"alert http any any -> any any (flow:to_server; content:"abc"; nocase; http_client_body; sid:1;)"#, true);
    parses(r#"alert http any any -> any any (flow:to_server; content:"abc"; endswith; http_client_body; sid:1;)"#, true);
    parses(r#"alert http any any -> any any (flow:to_server; content:"abc"; startswith; http_client_body; sid:1;)"#, true);
    parses(r#"alert http any any -> any any (flow:to_server; content:"abc"; startswith; endswith; http_client_body; sid:1;)"#, true);
    parses(r#"alert http any any -> any any (flow:to_server; content:"abc"; rawbytes; http_client_body; sid:1;)"#, false);
    parses("alert tcp any any -> any any (flow:to_server; http_client_body; sid:1;)", false);
    parses(r#"alert tls any any -> any any (flow:to_server; content:"abc"; http_client_body; sid:1;)"#, false);
}

#[test]
fn client_body_parser02() {
    parses(r#"alert http any any -> any any (flow:to_server; http.request_body; content:"abc"; sid:1;)"#, true);
    parses(r#"alert http any any -> any any (flow:to_server; http.request_body; content:"abc"; nocase; sid:1;)"#, true);
    parses(r#"alert http any any -> any any (flow:to_server; http.request_body; content:"abc"; endswith; sid:1;)"#, true);
    parses(r#"alert http any any -> any any (flow:to_server; http.request_body; content:"abc"; startswith; sid:1;)"#, true);
    parses(r#"alert http any any -> any any (flow:to_server; http.request_body; content:"abc"; startswith; endswith; sid:1;)"#, true);
    parses("alert http any any -> any any (flow:to_server; http.request_body; bsize:10; sid:1;)", true);
    parses(r#"alert http any any -> any any (flow:to_server; http.request_body; content:"abc"; rawbytes; sid:1;)"#, false);
    parses("alert tcp any any -> any any (flow:to_server; http.request_body; sid:1;)", false);
    parses(r#"alert tls any any -> any any (flow:to_server; http.request_body; content:"abc"; sid:1;)"#, false);
}

#[test]
fn client_body01() {
    let rule = Rule::parse(r#"alert tcp any any -> any any (msg:"Testing http_client_body"; content:"one"; http_client_body; sid:1;)"#).unwrap();
    assert!(terms(&rule, false).is_empty());
    assert_eq!(terms(&rule, true), vec![
        vec![Term { pattern: "one", mpm: true, ..Term::default() }],
    ]);
}

#[test]
fn client_body02() {
    parses(r#"alert tcp any any -> any any (msg:"Testing http_client_body"; content:"one"; http_client_body:; sid:1;)"#, true);
}

#[test]
fn client_body03() {
    parses("alert tcp any any -> any any (http_client_body; sid:1;)", false);
    parses(r#"alert tcp any any -> any any (msg:"Testing http_client_body"; content:"one"; rawbytes; http_client_body; sid:2;)"#, false);
}

#[test]
fn client_body05() {
    parses(r#"alert tcp any any -> any any (content:"one"; http_client_body; nocase; sid:1;)"#, true);
}

#[test]
fn client_body22() {
    let rule = Rule::parse(r#"alert icmp any any -> any any (content:"one"; content:"two"; http_client_body; content:"three"; distance:10; http_client_body; content:"four"; sid:1;)"#).unwrap();
    assert_eq!(terms(&rule, false), vec![
        vec![Term { pattern: "one", ..Term::default() }],
        vec![Term { pattern: "four", ..Term::default() }],
    ]);
    assert_eq!(terms(&rule, true), vec![
        vec![Term { pattern: "two", ..Term::default() },
             Term { pattern: "three", distance: Some(10), mpm: true, ..Term::default() }],
    ]);
}

#[test]
fn client_body23() {
    let rule = Rule::parse(r#"alert icmp any any -> any any (content:"one"; http_client_body; pcre:/two/; content:"three"; distance:10; http_client_body; content:"four"; sid:1;)"#).unwrap();
    assert_eq!(terms(&rule, false), vec![
        vec![Term { pattern: "pcre", ..Term::default() }],
        vec![Term { pattern: "four", ..Term::default() }],
    ]);
    assert_eq!(terms(&rule, true), vec![
        vec![Term { pattern: "one", ..Term::default() },
             Term { pattern: "three", distance: Some(10), mpm: true, ..Term::default() }],
    ]);
}

#[test]
fn client_body24() {
    let rule = Rule::parse(r#"alert icmp any any -> any any (content:"one"; http_client_body; pcre:/two/; content:"three"; distance:10; within:15; http_client_body; content:"four"; sid:1;)"#).unwrap();
    assert_eq!(terms(&rule, false), vec![
        vec![Term { pattern: "pcre", ..Term::default() }],
        vec![Term { pattern: "four", ..Term::default() }],
    ]);
    assert_eq!(terms(&rule, true), vec![
        vec![Term { pattern: "one", ..Term::default() },
             Term { pattern: "three", distance: Some(10), mpm: true, within: Some(15), ..Term::default() }],
    ]);
}

#[test]
fn client_body25() {
    let rule = Rule::parse(r#"alert icmp any any -> any any (content:"one"; http_client_body; pcre:/two/; content:"three"; distance:10; http_client_body; content:"four"; distance:10; sid:1;)"#).unwrap();
    assert_eq!(terms(&rule, false), vec![
        vec![Term { pattern: "pcre", ..Term::default() },
             Term { pattern: "four", distance: Some(10), ..Term::default() }],
    ]);
    assert_eq!(terms(&rule, true), vec![
        vec![Term { pattern: "one", ..Term::default() },
             Term { pattern: "three", distance: Some(10), mpm: true, ..Term::default() }],
    ]);
}

#[test]
fn client_body26() {
    let rule = Rule::parse(r#"alert icmp any any -> any any (content:"one"; offset:10; http_client_body; pcre:/two/; content:"three"; distance:10; http_client_body; within:10; content:"four"; distance:10; sid:1;)"#).unwrap();
    assert_eq!(terms(&rule, false), vec![
        vec![Term { pattern: "pcre", ..Term::default() },
             Term { pattern: "four", distance: Some(10), ..Term::default() }],
    ]);
    assert_eq!(terms(&rule, true), vec![
        vec![Term { pattern: "one", offset: Some(10), ..Term::default() },
             Term { pattern: "three", distance: Some(10), mpm: true, within: Some(10), ..Term::default() }],
    ]);
}

#[test]
fn client_body27() {
    parses(r#"alert icmp any any -> any any (content:"one"; offset:10; http_client_body; pcre:/two/; content:"three"; distance:10; http_client_body; within:10; content:"four"; distance:10; sid:1;)"#, true);
}

#[test]
fn client_body28() {
    let rule = Rule::parse(r#"alert icmp any any -> any any (content:"one"; http_client_body; pcre:/two/; content:"three"; http_client_body; depth:10; content:"four"; distance:10; sid:1;)"#).unwrap();
    assert_eq!(terms(&rule, false), vec![
        vec![Term { pattern: "pcre", ..Term::default() },
             Term { pattern: "four", distance: Some(10), ..Term::default() }],
    ]);
    assert_eq!(terms(&rule, true), vec![
        vec![Term { pattern: "one", ..Term::default() }],
        vec![Term { pattern: "three", mpm: true, depth: Some(10), ..Term::default() }],
    ]);
}

#[test]
fn client_body29() {
    let rule = Rule::parse(r#"alert icmp any any -> any any (content:"one"; http_client_body; content:"two"; distance:0; http_client_body; sid:1;)"#).unwrap();
    assert!(terms(&rule, false).is_empty());
    assert_eq!(terms(&rule, true), vec![
        vec![Term { pattern: "one", mpm: true, ..Term::default() },
             Term { pattern: "two", distance: Some(0), ..Term::default() }],
    ]);
}

#[test]
fn client_body30() {
    let rule = Rule::parse(r#"alert icmp any any -> any any (content:"one"; http_client_body; content:"two"; within:5; http_client_body; sid:1;)"#).unwrap();
    assert!(terms(&rule, false).is_empty());
    assert_eq!(terms(&rule, true), vec![
        vec![Term { pattern: "one", mpm: true, ..Term::default() },
             Term { pattern: "two", within: Some(5), ..Term::default() }],
    ]);
}

#[test]
fn client_body31() {
    parses(r#"alert icmp any any -> any any (content:"one"; within:5; http_client_body; sid:1;)"#, true);
}

#[test]
fn client_body32() {
    parses(r#"alert icmp any any -> any any (content:"one"; http_client_body; within:5; sid:1;)"#, true);
}

#[test]
fn client_body33() {
    parses(r#"alert icmp any any -> any any (content:"one"; within:5; sid:1;)"#, true);
}

#[test]
fn client_body34() {
    let rule = Rule::parse(r#"alert icmp any any -> any any (pcre:/one/P; content:"two"; within:5; http_client_body; sid:1;)"#).unwrap();
    assert!(terms(&rule, false).is_empty());
    assert_eq!(terms(&rule, true), vec![
        vec![Term { pattern: "pcre", ..Term::default() },
             Term { pattern: "two", within: Some(5), mpm: true, ..Term::default() }],
    ]);
}

#[test]
fn client_body35() {
    let rule = Rule::parse(r#"alert icmp any any -> any any (content:"two"; http_client_body; pcre:/one/PR; sid:1;)"#).unwrap();
    assert!(terms(&rule, false).is_empty());
    assert_eq!(terms(&rule, true), vec![
        vec![Term { pattern: "two", mpm: true, ..Term::default() },
             Term { pattern: "pcre", distance: Some(0), ..Term::default() }],
    ]);
}

#[test]
fn client_body36() {
    let rule = Rule::parse(r#"alert icmp any any -> any any (pcre:/one/P; content:"two"; distance:5; http_client_body; sid:1;)"#).unwrap();
    assert!(terms(&rule, false).is_empty());
    assert_eq!(terms(&rule, true), vec![
        vec![Term { pattern: "pcre", ..Term::default() },
             Term { pattern: "two", distance: Some(5), mpm: true, ..Term::default() }],
    ]);
}

#[test]
fn client_body_isdataat() {
    isdataat(r#"alert tcp any any -> any any (content:"one"; http_client_body; isdataat:!4,relative; sid:1;)"#, Http::RequestBody);
}

#[test]
fn server_body_parser01() {
    parses(r#"alert http any any -> any any (flow:to_client; content:"abc"; http_server_body; sid:1;)"#, true);
    parses(r#"alert http any any -> any any (flow:to_client; content:"abc"; nocase; http_server_body; sid:1;)"#, true);
    parses(r#"alert http any any -> any any (flow:to_client; content:"abc"; endswith; http_server_body; sid:1;)"#, true);
    parses(r#"alert http any any -> any any (flow:to_client; content:"abc"; startswith; http_server_body; sid:1;)"#, true);
    parses(r#"alert http any any -> any any (flow:to_client; content:"abc"; startswith; endswith; http_server_body; sid:1;)"#, true);
    parses(r#"alert http any any -> any any (flow:to_client; content:"abc"; rawbytes; http_server_body; sid:1;)"#, false);
    parses("alert tcp any any -> any any (flow:to_client; http_server_body; sid:1;)", false);
    parses(r#"alert tls any any -> any any (flow:to_client; content:"abc"; http_server_body; sid:1;)"#, false);
}

#[test]
fn server_body_parser02() {
    parses(r#"alert http any any -> any any (flow:to_client; http.response_body; content:"abc"; sid:1;)"#, true);
    parses(r#"alert http any any -> any any (flow:to_client; http.response_body; content:"abc"; nocase; sid:1;)"#, true);
    parses(r#"alert http any any -> any any (flow:to_client; http.response_body; content:"abc"; endswith; sid:1;)"#, true);
    parses(r#"alert http any any -> any any (flow:to_client; http.response_body; content:"abc"; startswith; sid:1;)"#, true);
    parses(r#"alert http any any -> any any (flow:to_client; http.response_body; content:"abc"; startswith; endswith; sid:1;)"#, true);
    parses("alert http any any -> any any (flow:to_client; http.response_body; bsize:10; sid:1;)", true);
    parses(r#"alert http any any -> any any (flow:to_client; http.response_body; content:"abc"; rawbytes; sid:1;)"#, false);
    parses("alert tcp any any -> any any (flow:to_client; http.response_body; sid:1;)", false);
    parses(r#"alert tls any any -> any any (flow:to_client; http.response_body; content:"abc"; sid:1;)"#, false);
}

#[test]
fn host01() {
    parses(r#"alert tcp any any -> any any (content:"one"; http_host; sid:1;)"#, true);
}

#[test]
fn host03() {
    parses("alert tcp any any -> any any (http_host; sid:1;)", false);
}

#[test]
fn host04() {
    parses(r#"alert tcp any any -> any any (content:"one"; rawbytes; http_host; sid:1;)"#, false);
}

#[test]
fn host05() {
    parses(r#"alert tcp any any -> any any (content:"one"; http_host; nocase; sid:1;)"#, false);
}

#[test]
fn host05a() {
    parses(r#"alert tcp any any -> any any (content:"ABC"; http_host; sid:1;)"#, false);
}

#[test]
fn user_agent01() {
    parses(r#"alert tcp any any -> any any (msg:"Testing http_user_agent"; content:"one"; http_user_agent; sid:1;)"#, true);
}

#[test]
fn user_agent02() {
    parses(r#"alert tcp any any -> any any (msg:"Testing http_user_agent"; content:"one"; http_user_agent:; sid:1;)"#, true);
}

#[test]
fn user_agent03() {
    parses(r#"alert tcp any any -> any any (msg:"Testing http_user_agent"; http_user_agent; sid:1;)"#, false);
}

#[test]
fn user_agent04() {
    parses(r#"alert tcp any any -> any any (msg:"Testing http_user_agent"; content:"one"; rawbytes; http_user_agent; sid:1;)"#, false);
}

#[test]
fn user_agent05() {
    parses(r#"alert tcp any any -> any any (msg:"Testing http_user_agent"; content:"one"; http_user_agent; nocase; sid:1;)"#, true);
}

#[test]
fn method01() {
    parses(r#"alert tcp any any -> any any (msg:"Testing http_method"; content:"GET"; http_method; sid:1;)"#, true);
}

#[test]
fn method02() {
    parses(r#"alert tcp any any -> any any (msg:"Testing http_method"; http_method; sid:1;)"#, false);
}

#[test]
fn method03() {
    parses(r#"alert tcp any any -> any any (msg:"Testing http_method"; content:"foobar"; http_method:"GET"; sid:1;)"#, false);
}

#[test]
fn method04() {
    parses(r#"alert tcp any any -> any any (msg:"Testing http_method"; content:"GET"; fast_pattern; http_method; sid:1;)"#, true);
}

#[test]
fn method05() {
    parses(r#"alert tcp any any -> any any (msg:"Testing http_method"; content:"GET"; rawbytes; http_method; sid:1;)"#, false);
}

#[test]
fn method_isdataat() {
    isdataat(r#"alert tcp any any -> any any (content:"one"; http_method; isdataat:!4,relative; sid:1;)"#, Http::Method);
}

#[test]
fn raw_header_parser01() {
    parses(r#"alert http any any -> any any (flow:to_server; content:"abc"; http_raw_header; sid:1;)"#, true);
    parses(r#"alert http any any -> any any (flow:to_server; content:"abc"; nocase; http_raw_header; sid:1;)"#, true);
    parses(r#"alert http any any -> any any (flow:to_server; content:"abc"; endswith; http_raw_header; sid:1;)"#, true);
    parses(r#"alert http any any -> any any (flow:to_server; content:"abc"; startswith; http_raw_header; sid:1;)"#, true);
    parses(r#"alert http any any -> any any (flow:to_server; content:"abc"; startswith; endswith; http_raw_header; sid:1;)"#, true);
    parses(r#"alert http any any -> any any (flow:to_server; content:"abc"; rawbytes; http_raw_header; sid:1;)"#, false);
    parses("alert tcp any any -> any any (flow:to_server; http_raw_header; sid:1;)", false);
    parses(r#"alert tls any any -> any any (flow:to_server; content:"abc"; http_raw_header; sid:1;)"#, false);
}

#[test]
fn raw_header_parser02() {
    parses(r#"alert http any any -> any any (flow:to_server; http.header.raw; content:"abc"; sid:1;)"#, true);
    parses(r#"alert http any any -> any any (flow:to_server; http.header.raw; content:"abc"; nocase; sid:1;)"#, true);
    parses(r#"alert http any any -> any any (flow:to_server; http.header.raw; content:"abc"; endswith; sid:1;)"#, true);
    parses(r#"alert http any any -> any any (flow:to_server; http.header.raw; content:"abc"; startswith; sid:1;)"#, true);
    parses(r#"alert http any any -> any any (flow:to_server; http.header.raw; content:"abc"; startswith; endswith; sid:1;)"#, true);
    parses("alert http any any -> any any (flow:to_server; http.header.raw; bsize:10; sid:1;)", true);
    parses(r#"alert http any any -> any any (flow:to_server; http.header.raw; content:"abc"; rawbytes; sid:1;)"#, false);
    parses("alert tcp any any -> any any (flow:to_server; http.header.raw; sid:1;)", false);
    parses(r#"alert tls any any -> any any (flow:to_server; http.header.raw; content:"abc"; sid:1;)"#, false);
}

#[test]
fn uri_isdataat() {
    isdataat(r#"alert tcp any any -> any any (content:"one"; http_uri; isdataat:!4,relative; sid:1;)"#, Http::Uri);
}

#[test]
fn request_line() {
    parses(r#"alert tcp any any -> any any (http_request_line; content:"GET /"; sid:1;)"#, true);
}

#[test]
fn response_line() {
    parses(r#"alert tcp any any -> any any (http_response_line; content:"200 OK"; sid:1;)"#, true);
}

#[test]
fn http2_frame_type() {
    parses("alert http2 any any -> any any (http2.frametype:GOAWAY; sid:1; rev:1;)", true);
}

#[test]
fn http2_error_code() {
    parses("alert http2 any any -> any any (http2.errorcode:NO_ERROR; sid:1; rev:1;)", true);
}

#[test]
fn http2_priority() {
    parses("alert http2 any any -> any any (http2.priority:>100; sid:1; rev:1;)", true);
}

#[test]
fn http2_window() {
    parses("alert http2 any any -> any any (http2.window:<42; sid:1; rev:1;)", true);
}

#[test]
fn http2_settings() {
    parses("alert http2 any any -> any any (http2.settings:SETTINGS_MAX_HEADER_LIST_SIZE >1024; sid:1; rev:1;)", true);
}

#[test]
fn http2_size_update() {
    parses("alert http2 any any -> any any (http2.size_update:>4096; sid:1; rev:1;)", true);
}

#[test]
fn smtp_file() {
    let rule = Rule::parse(r#"alert smtp any any -> any any (msg:"file_data smtp test"; file_data; content:"message"; sid:1;)"#).unwrap();
    let flow = crate::legacy::established_tcp(25);
    let mut state = crate::smtp::State::default();
    state.files.push(crate::mail_part::File::new("note.txt".into(), b"message".to_vec(), false));
    assert!(rule.matches_smtp(&flow, &state, 0));
    assert!(!rule.matches_smtp(&flow, &state, 1));
}

#[test]
fn filestore_bypass() {
    parses(r#"alert http any any -> any any (bypass; filestore; content:"message"; http_host; sid:1;)"#, false);
}

#[test]
fn smtp_file_direction() {
    parses(r#"alert smtp any any -> any any (msg:"test"; flow:to_client,established; file_data; content:"abc"; sid:1;)"#, false);
}

#[test]
fn filename() {
    parses(r#"alert http any any -> any any (flow:to_client; file.name; content:"abc"; sid:1;)"#, true);
    parses(r#"alert http any any -> any any (flow:to_client; file.name; content:"abc"; nocase; sid:1;)"#, true);
    parses(r#"alert http any any -> any any (flow:to_client; file.name; content:"abc"; endswith; sid:1;)"#, true);
    parses(r#"alert http any any -> any any (flow:to_client; file.name; content:"abc"; startswith; sid:1;)"#, true);
    parses(r#"alert http any any -> any any (flow:to_client; file.name; content:"abc"; startswith; endswith; sid:1;)"#, true);
    parses("alert http any any -> any any (flow:to_client; file.name; bsize:10; sid:1;)", true);
    parses(r#"alert http any any -> any any (flow:to_client; file.name; content:"abc"; rawbytes; sid:1;)"#, false);
    parses("alert tcp any any -> any any (flow:to_client; file.name; sid:1;)", false);
}

#[test]
fn filesize01() {
    let size = Comparison::parse_bound("10", u64::MAX).unwrap();
    assert_eq!(size.mode, crate::uint::DetectUintMode::DetectUintModeEqual);
    assert_eq!(size.arg1, 10);
}

#[test]
fn filesize02() {
    let size = Comparison::parse_bound(" < 10  ", u64::MAX).unwrap();
    assert_eq!(size.mode, crate::uint::DetectUintMode::DetectUintModeLt);
    assert_eq!(size.arg1, 10);
}

#[test]
fn filesize03() {
    let size = Comparison::parse_bound(" > 10 ", u64::MAX).unwrap();
    assert_eq!(size.mode, crate::uint::DetectUintMode::DetectUintModeGt);
    assert_eq!(size.arg1, 10);
}

#[test]
fn filesize04() {
    let size = Comparison::parse_bound(" 5 <> 10 ", u64::MAX).unwrap();
    assert_eq!(size.mode, crate::uint::DetectUintMode::DetectUintModeRange);
    assert_eq!((size.arg1, size.arg2), (5, 10));
}

#[test]
fn filesize05() {
    let size = Comparison::parse_bound("5<>10", u64::MAX).unwrap();
    assert_eq!(size.mode, crate::uint::DetectUintMode::DetectUintModeRange);
    assert_eq!((size.arg1, size.arg2), (5, 10));
}

#[test]
fn filesize_setup() {
    let rule = Rule::parse(r#"alert http any any -> any any (msg:"Filesize test"; filesize:1 <> 3; sid:1;)"#).unwrap();
    let [Condition::FileSize(_, size)] = rule.conditions.as_slice() else { panic!() };
    assert_eq!(size.mode, crate::uint::DetectUintMode::DetectUintModeRange);
    assert_eq!((size.arg1, size.arg2), (1, 3));
}
