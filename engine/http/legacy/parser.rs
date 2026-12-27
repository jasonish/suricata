//! HTTP/1 parser and transaction tests from src/app-layer-htp.c.
use super::{inspect, State, Request, Response};
use super::super::{HtpLogCode, HtpStreamState, View};
use suricata_htp::request::HtpMethod;
use suricata_htp::transaction::{HtpProtocol, HtpResponseNumber};

fn request(input: &[u8], split: bool, settings: &[(&str, &str)]) -> State {
    let mut state = inspect(&[], &[], settings);
    for data in input.chunks(if split { 1 } else { input.len() }) {
        let (status, consumed) = state.parser.feed(false, data);
        assert_ne!(status, HtpStreamState::ERROR);
        assert_eq!(consumed, data.len());
    }
    state.parser.finish();
    state
}

fn check(tx: View<'_>, method: HtpMethod, version: HtpProtocol) {
    assert_eq!(tx.method_number(), method);
    assert_eq!(tx.version(false), version);
}

#[test]
fn parser_01() {
    let state = request(b"POST / HTTP/1.0\r\nUser-Agent: Victor/1.0\r\n\r\nPost Data is c0oL!", true, &[]);
    let tx = state.transaction(0).unwrap();
    check(tx, HtpMethod::POST, HtpProtocol::V1_0);
    assert_eq!(tx.fields(false).next().unwrap().1, b"Victor/1.0");
}

#[test]
fn parser_01a() {
    let state = request(b" POST  /  HTTP/1.0\r\nUser-Agent: Victor/1.0\r\n\r\nPost Data is c0oL!", true, &[]);
    let tx = state.transaction(0).unwrap();
    check(tx, HtpMethod::POST, HtpProtocol::V1_0);
    assert_eq!(tx.fields(false).next().unwrap().1, b"Victor/1.0");
}

#[test]
fn parser_01b() {
    let state = request(b"POST / HTTP/1.0\r\nUser-Agent:\r\n Victor/1.0\r\n\r\nPost Data is c0oL!", false, &[]);
    let tx = state.transaction(0).unwrap();
    check(tx, HtpMethod::POST, HtpProtocol::V1_0);
    assert_eq!(tx.fields(false).next().unwrap().1, b"Victor/1.0");
}

#[test]
fn parser_01c() {
    let state = request(b"POST / HTTP/1.0\r\nUser-Agent:\r\n Victor/1.0\r\n\r\nPost Data is c0oL!", true, &[]);
    let tx = state.transaction(0).unwrap();
    check(tx, HtpMethod::POST, HtpProtocol::V1_0);
    assert_eq!(tx.fields(false).next().unwrap().1, b"Victor/1.0");
}

#[test]
fn parser_02() {
    let state = request(b"POST", false, &[]);
    let tx = state.transaction(0).unwrap();
    assert_eq!(tx.fields(false).count(), 0);
    assert_eq!(tx.method().unwrap(), b"POST");
}

#[test]
fn parser_03() {
    let state = request(b"HELLO / HTTP/1.0\r\n", true, &[]);
    let tx = state.transaction(0).unwrap();
    assert_eq!(tx.fields(false).count(), 0);
    check(tx, HtpMethod::Unknown, HtpProtocol::V1_0);
}

#[test]
fn parser_04() {
    let state = request(b"World!\r\n", false, &[]);
    let tx = state.transaction(0).unwrap();
    assert_eq!(tx.fields(false).count(), 0);
    check(tx, HtpMethod::Unknown, HtpProtocol::V0_9);
}

#[test]
fn parser_07() {
    let state = request(b"GET /awstats.pl?/migratemigrate%20=%20| HTTP/1.0\r\n\r\n", true, &[]);
    let tx = state.transaction(0).unwrap();
    assert_eq!(tx.uri().unwrap(), b"/awstats.pl?/migratemigrate = |");
}

#[test]
fn parser_08() {
    let state = request(b"GET /secondhouse/image/js/%ce%de%ce%fd_RentCity.js?v=2011.05.02 HTTP/1.0\r\n\r\n", false, &[("personality", "IDS")]);
    let tx = state.transaction(0).unwrap();
    assert!(tx.uri().unwrap().ends_with(b"_RentCity.js?v=2011.05.02"));
}

#[test]
fn parser_09() {
    let state = request(b"GET /secondhouse/image/js/%ce%de%ce%fd_RentCity.js?v=2011.05.02 HTTP/1.0\r\n\r\n", false, &[("personality", "Apache_2_2")]);
    let tx = state.transaction(0).unwrap();
    assert!(tx.uri().unwrap().ends_with(b"_RentCity.js?v=2011.05.02"));
}

#[test]
fn parser_10() {
    let state = request(b"GET / HTTP/1.0\r\nHost:www.google.com\r\n\r\n", true, &[]);
    let tx = state.transaction(0).unwrap();
    let (name, value) = tx.fields(false).next().unwrap();
    assert_eq!(name, b"Host");
    assert_eq!(value, b"www.google.com");
}

#[test]
fn parser_11() {
    let state = request(b"GET /%2500 HTTP/1.0\r\n\r\n", true, &[]);
    let tx = state.transaction(0).unwrap();
    assert_eq!(tx.uri().unwrap(), b"/%00");
}

#[test]
fn parser_12() {
    let state = request(b"GET /?a=%2500 HTTP/1.0\r\n\r\n", true, &[]);
    let tx = state.transaction(0).unwrap();
    assert_eq!(tx.uri().unwrap(), b"/?a=%00");
}

#[test]
fn parser_13() {
    let state = request(b"GET / HTTP/1.0\r\nHost:www.google.com\rName: Value\r\n\r\n", true, &[]);
    let tx = state.transaction(0).unwrap();
    let (name, value) = tx.fields(false).next().unwrap();
    assert_eq!(name, b"Host");
    assert_eq!(value, b"www.google.com\rName: Value");
}

#[test]
fn parser_16() {
    let state = request(b"GET\x0c/blah/\x0cHTTP/1.1\r\nHost: myhost.lan\r\nConnection: keep-alive\r\nAccept: */*\r\nUser-Agent: Mozilla/5.0 (Windows N\
            T 6.1; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/29.0.1547.76 Safari/537.36\r\nReferer: http://blah.l\
            an/\r\nAccept-Encoding: gzip,deflate,sdch\r\nAccept-Language: en-US,en;q=0.8\r\nCookie: blah\r\n\r\n", false, &[]);
    let tx = state.transaction(0).unwrap();
    check(tx, HtpMethod::GET, HtpProtocol::V1_1);
    assert!(tx.events().starts_with(&[
        HtpLogCode::METHOD_DELIM_NON_COMPLIANT, HtpLogCode::URI_DELIM_NON_COMPLIANT,
    ]));
}

#[test]
fn parser_05() {
    let state = inspect(&[], &[
        (Request, b"POST / HTTP/1.0\r\nUser-Agent: Victor/1.0\r\nContent-Length: 17\r\n\r\n", &[]),
        (Response, b"HTTP/1.0 200 OK\r\nServer: VictorServer/1.0\r\n\r\n", &[]),
        (Response, b"post R", &[]),
        (Request, b"Post D", &[]),
        (Request, b"ata is c0oL!", &[]),
        (Response, b"esults are tha bomb!", &[]),
    ], &[]);
    let tx = state.transaction(0).unwrap();
    check(tx, HtpMethod::POST, HtpProtocol::V1_0);
    assert_eq!(tx.status(), Some(200));
}

#[test]
fn parser_06() {
    let state = inspect(&[], &[
        (Request, b"GET /ld/index.php?id=412784631&cid=0064&version=4&name=try HTTP/1.1\r\nAccept: */*\r\nUser-Agent: LD-agent\r\nHost: \
            209.205.196.16\r\n\r\n", &[]),
        (Response, b"HTTP/1.1 200 OK\r\nDate: Sat, 03 Oct 2009 10:16:02 GMT\r\nServer: Apache/1.3.37 (Unix) mod_ssl/2.8.28 OpenSSL/0.9.\
            7a PHP/4.4.7 mod_perl/1.29 FrontPage/5.0.2.2510\r\nX-Powered-By: PHP/4.4.7\r\nTransfer-Encoding: chunked\r\nContent-\
            Type: text/html\r\n\r\n580\r\nW2dyb3VwMV0NCnBob25lMT1wMDB3ODgyMTMxMzAyMTINCmxvZ2luMT0NCnBhc3N3b3JkMT0NCnBob25lMj1wMD\
            B3ODgyMTMxMzAyMTINCmxvZ2luMj0NCnBhc3N3b3JkMj0NCnBob25lMz0NCmxvZ2luMz0NCnBhc3N3b3JkMz0NCnBob25lND0NCmxvZ2luND0N\
            CnBhc3N3b3JkND0NCnBob25lNT0NCmxvZ2luNT0NCnBhc3N3b3JkNT0NCnBob25lNj0NCmxvZ2luNj0NCnBhc3N3b3JkNj0NCmNhbGxfdGltZT\
            E9MzINCmNhbGxfdGltZTI9MjMyDQpkYXlfbGltaXQ9NQ0KbW9udGhfbGltaXQ9MTUNCltncm91cDJdDQpwaG9uZTE9DQpsb2dpbjE9DQpwYXNz\
            d29yZDE9DQpwaG9uZTI9DQpsb2dpbjI9DQpwYXNzd29yZDI9DQpwaG9uZTM9DQpsb2dpbjM9DQpwYXNzd29yZDM9DQpwaG9uZTQ9DQpsb2dpbj\
            Q9DQpwYXNzd29yZDQ9DQpwaG9uZTU9DQpsb2dpbjU9DQpwYXNzd29yZDU9DQpwaG9uZTY9DQpsb2dpbjY9DQpwYXNzd29yZDY9DQpjYWxsX3Rp\
            bWUxPQ0KY2FsbF90aW1lMj0NCmRheV9saW1pdD0NCm1vbnRoX2xpbWl0PQ0KW2dyb3VwM10NCnBob25lMT0NCmxvZ2luMT0NCnBhc3N3b3JkMT\
            0NCnBob25lMj0NCmxvZ2luMj0NCnBhc3N3b3JkMj0NCnBob25lMz0NCmxvZ2luMz0NCnBhc3N3b3JkMz0NCnBob25lND0NCmxvZ2luND0NCnBh\
            c3N3b3JkND0NCnBob25lNT0NCmxvZ2luNT0NCnBhc3N3b3JkNT0NCnBob25lNj0NCmxvZ2luNj0NCnBhc3N3b3JkNj0NCmNhbGxfdGltZTE9DQ\
            pjYWxsX3RpbWUyPQ0KZGF5X2xpbWl0PQ0KbW9udGhfbGltaXQ9DQpbZ3JvdXA0XQ0KcGhvbmUxPQ0KbG9naW4xPQ0KcGFzc3dvcmQxPQ0KcGhv\
            bmUyPQ0KbG9naW4yPQ0KcGFzc3dvcmQyPQ0KcGhvbmUzPQ0KbG9naW4zPQ0KcGFzc3dvcmQzPQ0KcGhvbmU0PQ0KbG9naW40PQ0KcGFzc3dvcm\
            Q0PQ0KcGhvbmU1PQ0KbG9naW41PQ0KcGFzc3dvcmQ1PQ0KcGhvbmU2PQ0KbG9naW42PQ0KcGFzc3dvcmQ2PQ0KY2FsbF90aW1lMT0NCmNhbGxf\
            dGltZTI9DQpkYXlfbGltaXQ9DQptb250aF9saW1pdD0NCltmaWxlc10NCmxpbms9aHR0cDovLzIwOS4yMDUuMTk2LjE2L2xkL2dldGJvdC5waH\
            A=\r\n0\r\n\r\n", &[]),
    ], &[]);
    let tx = state.transaction(0).unwrap();
    check(tx, HtpMethod::GET, HtpProtocol::V1_1);
    assert!(tx.fields(false).next().is_some());
    assert_eq!(tx.status(), Some(200));
}

#[test]
fn parser_20() {
    let state = inspect(&[], &[
        (Request, b"GET /ld/index.php?id=412784631&cid=0064&version=4&name=try HTTP/1.1\r\nAccept: */*\r\nUser-Agent: LD-agent\r\nHost: \
            209.205.196.16\r\n\r\n", &[]),
        (Response, b"NOTHTTP\r\nSOMEOTHERDATA", &[]),
        (Response, b"STILLNOTHTTP\r\nSOMEMOREOTHERDATA", &[]),
    ], &[]);
    let tx = state.transaction(0).unwrap();
    check(tx, HtpMethod::GET, HtpProtocol::V1_1);
    assert_eq!(tx.status_number(), HtpResponseNumber::Unknown);
    assert_eq!(tx.version(true), HtpProtocol::Unknown);
}

#[test]
fn parser_21() {
    let state = inspect(&[], &[
        (Request, b"GET /ld/index.php?id=412784631&cid=0064&version=4&name=try HTTP/1.1\r\nAccept: */*\r\nUser-Agent: LD-agent\r\nHost: \
            209.205.196.16\r\n\r\n", &[]),
        (Response, b"999 NOTHTTP REALLY\r\nSOMEOTHERDATA\r\n", &[]),
        (Response, b"STILLNOTHTTP\r\nSOMEMOREOTHERDATA", &[]),
    ], &[]);
    let tx = state.transaction(0).unwrap();
    check(tx, HtpMethod::GET, HtpProtocol::V1_1);
    assert_eq!(tx.status_number(), HtpResponseNumber::Unknown);
    assert_eq!(tx.version(true), HtpProtocol::Unknown);
}

#[test]
fn parser_22() {
    let state = inspect(&[], &[
        (Request, b"GET /ld/index.php?id=412784631&cid=0064&version=4&name=try HTTP/1.1\r\nAccept: */*\r\nUser-Agent: LD-agent\r\nHost: \
            209.205.196.16\r\n\r\n", &[]),
        (Response, b"\r\n0000=0000000/ASDF3_31.zip, 456723\r\nAAAAAA_0000=0000000/AAAAAAAA.zip,46725\r\n", &[]),
    ], &[]);
    let tx = state.transaction(0).unwrap();
    check(tx, HtpMethod::GET, HtpProtocol::V1_1);
    assert_eq!(tx.status_number(), HtpResponseNumber::Unknown);
    assert_eq!(tx.version(true), HtpProtocol::Unknown);
}

#[test]
fn parser_23() {
    let state = inspect(&[], &[
        (Request, b"GET /ld/index.php?id=412784631&cid=0064&version=4&name=try HTTP/1.1\r\nAccept: */*\r\nUser-Agent: LD-agent\r\nHost: \
            209.205.196.16\r\n\r\n", &[]),
        (Response, b"HTTP0000=0000000/ASDF3_31.zip, 456723\r\nAAAAAA_0000=0000000/AAAAAAAA.zip,46725\r\n", &[]),
    ], &[]);
    let tx = state.transaction(0).unwrap();
    check(tx, HtpMethod::GET, HtpProtocol::V1_1);
    assert_eq!(tx.status_number(), HtpResponseNumber::Invalid);
    assert_eq!(tx.version(true), HtpProtocol::Invalid);
}

#[test]
fn parser_24() {
    let state = inspect(&[], &[
        (Request, b"GET /ld/index.php?id=412784631&cid=0064&version=4&name=try HTTP/1.1\r\nAccept: */*\r\nUser-Agent: LD-agent\r\nHost: \
            209.205.196.16\r\n\r\n", &[]),
        (Response, b"HTTP/1.0 0000=0000000/ASDF3_31.zip, 456723\r\nAAAAAA_0000=0000000/AAAAAAAA.zip,46725\r\n", &[]),
    ], &[]);
    let tx = state.transaction(0).unwrap();
    check(tx, HtpMethod::GET, HtpProtocol::V1_1);
    assert_eq!(tx.status_number(), HtpResponseNumber::Invalid);
    assert_eq!(tx.version(true), HtpProtocol::V1_0);
}

fn long_cookie(settings: &[(&str, &str)]) -> State {
    let mut input = b"GET /blah/ HTTP/1.1\r\nHost: myhost.lan\r\nConnection: keep-alive\r\nAccept: */*\r\nUser-Agent: Mozilla/5.0 (Windows N\
        T 6.1; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/29.0.1547.76 Safari/537.36\r\nReferer: http://blah.l\
        an/\r\nAccept-Encoding: gzip,deflate,sdch\r\nAccept-Language: en-US,en;q=0.8\r\nCookie: ".to_vec();
    input.resize(18887 - 4, b'A');
    input.extend_from_slice(b"\r\n\r\n");
    let mut state = inspect(&[], &[], settings);
    for data in input.chunks(1) {
        if state.parser.feed(false, data).0 == HtpStreamState::ERROR { break }
    }
    state.parser.finish();
    state
}

#[test]
fn parser_14() {
    let state = long_cookie(&[
        ("personality", "IDS"),
        ("double-decode-path", "no"),
        ("double-decode-query", "no"),
        ("request-body-limit", "0"),
        ("response-body-limit", "0"),
    ]);
    let tx = state.transaction(0).unwrap();
    check(tx, HtpMethod::GET, HtpProtocol::V1_1);
    assert_eq!(tx.events().first(), Some(&HtpLogCode::REQUEST_FIELD_TOO_LONG));
}

#[test]
fn parser_15() {
    let state = long_cookie(&[
        ("personality", "IDS"),
        ("double-decode-path", "no"),
        ("double-decode-query", "no"),
        ("request-body-limit", "0"),
        ("response-body-limit", "0"),
        ("meta-field-limit", "20000"),
    ]);
    let tx = state.transaction(0).unwrap();
    check(tx, HtpMethod::GET, HtpProtocol::V1_1);
    assert!(tx.events().is_empty());
}

#[test]
fn decoding_01() {
    let state = request(b"GET /abc%2fdef HTTP/1.1\r\nHost: www.domain.ltd\r\n\r\nGET /abc/def?ghi%2fjkl HTTP/1.1\r\nHost: www.domain.ltd\r\n\r\nGET \
            /abc/def?ghi%252fjkl HTTP/1.1\r\nHost: www.domain.ltd\r\n\r\n", true, &[
        ("personality", "Apache_2"),
    ]);
    assert_eq!(state.transaction(0).unwrap().uri().unwrap(), b"/abc%2fdef");
    assert_eq!(state.transaction(1).unwrap().uri().unwrap(), b"/abc/def?ghi/jkl");
    assert_eq!(state.transaction(2).unwrap().uri().unwrap(), b"/abc/def?ghi%2fjkl");
}

#[test]
fn decoding_01a() {
    let state = request(b"GET /abc%2fdef HTTP/1.1\r\nHost: www.domain.ltd\r\n\r\nGET /abc/def?ghi%2fjkl HTTP/1.1\r\nHost: www.domain.ltd\r\n\r\nGET \
            /abc/def?ghi%252fjkl HTTP/1.1\r\nHost: www.domain.ltd\r\n\r\n", false, &[
        ("personality", "Apache_2"),
    ]);
    assert_eq!(state.transaction(0).unwrap().uri().unwrap(), b"/abc%2fdef");
    assert_eq!(state.transaction(1).unwrap().uri().unwrap(), b"/abc/def?ghi/jkl");
    assert_eq!(state.transaction(2).unwrap().uri().unwrap(), b"/abc/def?ghi%2fjkl");
}

#[test]
fn decoding_02() {
    let state = request(b"GET /abc%2fdef HTTP/1.1\r\nHost: www.domain.ltd\r\n\r\nGET /abc/def?ghi%2fjkl HTTP/1.1\r\nHost: www.domain.ltd\r\n\r\nGET \
            /abc/def?ghi%252fjkl HTTP/1.1\r\nHost: www.domain.ltd\r\n\r\n", true, &[
        ("personality", "IDS"),
        ("double-decode-path", "no"),
        ("double-decode-query", "no"),
    ]);
    assert_eq!(state.transaction(0).unwrap().uri().unwrap(), b"/abc/def");
    assert_eq!(state.transaction(1).unwrap().uri().unwrap(), b"/abc/def?ghi/jkl");
    assert_eq!(state.transaction(2).unwrap().uri().unwrap(), b"/abc/def?ghi%2fjkl");
}

#[test]
fn decoding_03() {
    let state = request(b"GET /abc%252fdef HTTP/1.1\r\nHost: www.domain.ltd\r\n\r\nGET /abc/def?ghi%252fjkl HTTP/1.1\r\nHost: www.domain.ltd\r\n\r\n", true, &[
        ("personality", "IDS"),
        ("double-decode-path", "yes"),
        ("double-decode-query", "yes"),
    ]);
    assert_eq!(state.transaction(0).unwrap().uri().unwrap(), b"/abc/def");
    assert_eq!(state.transaction(1).unwrap().uri().unwrap(), b"/abc/def?ghi/jkl");
}

#[test]
fn decoding_04() {
    let state = request(b"GET /abc/def?a=http://www.abc.com/ HTTP/1.1\r\nHost: www.domain.ltd\r\n\r\n", true, &[
        ("personality", "IDS"),
        ("double-decode-path", "yes"),
        ("double-decode-query", "yes"),
    ]);
    assert_eq!(state.transaction(0).unwrap().uri().unwrap(), b"/abc/def?a=http://www.abc.com/");
}

#[test]
fn decoding_05() {
    let state = request(b"GET /index?id=\\\"<script>alert(document.cookie)</script> HTTP/1.1\r\nHost: www.domain.ltd\r\n\r\n", true, &[
        ("personality", "IDS"),
        ("double-decode-path", "yes"),
        ("double-decode-query", "yes"),
    ]);
    assert_eq!(state.transaction(0).unwrap().uri().unwrap(), b"/index?id=\\\"<script>alert(document.cookie)</script>");
}

#[test]
fn decoding_06() {
    let state = request(b"GET /put.php?ip=1.2.3.4&port=+6000 HTTP/1.1\r\nHost: www.domain.ltd\r\n\r\n", true, &[
        ("personality", "IDS"),
        ("double-decode-path", "yes"),
        ("double-decode-query", "yes"),
    ]);
    assert_eq!(state.transaction(0).unwrap().uri().unwrap(), b"/put.php?ip=1.2.3.4&port=+6000");
}

#[test]
fn decoding_07() {
    let state = request(b"GET /put.php?ip=1.2.3.4&port=+6000 HTTP/1.1\r\nHost: www.domain.ltd\r\n\r\n", true, &[
        ("personality", "IDS"),
        ("double-decode-path", "yes"),
        ("double-decode-query", "yes"),
        ("query-plusspace-decode", "yes"),
    ]);
    assert_eq!(state.transaction(0).unwrap().uri().unwrap(), b"/put.php?ip=1.2.3.4&port= 6000");
}

#[test]
fn decoding_08() {
    let state = request(b"GET http://suricata-ids.org/blah/ HTTP/1.1\r\nHost: suricata-ids.org\r\n\r\n", true, &[
        ("personality", "IDS"),
    ]);
    assert_eq!(state.transaction(0).unwrap().uri().unwrap(), b"/blah/");
}

#[test]
fn decoding_09() {
    let state = request(b"GET http://suricata-ids.org/blah/ HTTP/1.1\r\nHost: suricata-ids.org\r\n\r\n", true, &[
        ("personality", "IDS"),
        ("uri-include-all", "true"),
    ]);
    assert_eq!(state.transaction(0).unwrap().uri().unwrap(), b"http://suricata-ids.org/blah/");
}

const CONFIG: &str = r#"%YAML 1.1
---
libhtp:

  default-config:
    personality: IDS

  server-config:

    - apache-tomcat:
        address: [192.168.1.0/24, 127.0.0.0/8, "::1"]
        personality: Tomcat_6_0

    - iis7:
        address:
          - 192.168.0.0/24
          - 192.168.10.0/24
        personality: IIS_7_0
"#;

#[test]
fn config_01() {
    let values = crate::config::from_yaml(CONFIG);
    assert_eq!(values["libhtp.default-config.personality"], "IDS");
    for (index, name, personality, ips) in [
        (0, "apache-tomcat", "Tomcat_6_0", &["192.168.1.0/24", "127.0.0.0/8", "::1"][..]),
        (1, "iis7", "IIS_7_0", &["192.168.0.0/24", "192.168.10.0/24"][..]),
    ] {
        let entry = format!("libhtp.server-config.{index}");
        assert_eq!(values[&entry], name);
        assert_eq!(values[&format!("{entry}.{name}.personality")], personality);
        for (i, ip) in ips.iter().enumerate() {
            assert_eq!(values[&format!("{entry}.{name}.address.{i}")], *ip);
        }
    }
}

#[test]
fn config_02() {
    let policy = super::Policy::from_config(&crate::config::from_yaml(CONFIG)).unwrap();
    let get = |ip: &str| policy.http_profiles.select(ip.parse().unwrap());
    let iis = get("192.168.10.42");
    let tomcat = get("::1");
    assert!(!std::ptr::eq(iis, tomcat));
    assert!(std::ptr::eq(iis, get("192.168.0.1")));
    assert!(std::ptr::eq(tomcat, get("127.0.0.1")));
    assert!(!std::ptr::eq(get("192.0.2.1"), iis));
    assert!(!std::ptr::eq(get("192.0.2.1"), tomcat));
}

#[test]
fn config_03() {
    let policy = super::Policy::from_config(&crate::config::from_yaml(CONFIG)).unwrap();
    let mut flow = super::established_tcp(80);
    flow.dst = "192.168.10.42".parse().unwrap();
    let profile = policy.http_profiles.select(flow.dst);
    let mut state = State::open(&mut flow, profile, true, true, 15, false, true);
    let message = b"POST / HTTP/1.0\r\nUser-Agent: Victor/1.0\r\n\r\nPost Data is c0oL!";
    for data in message.chunks(1) {
        assert_ne!(state.parser.feed(false, data).0, HtpStreamState::ERROR);
    }
    state.parser.finish();
    assert_eq!(state.parser.count(), 2);
    for id in 0..2 { assert!(state.transaction(id).is_some()); }
}

#[test]
fn reassembly_01() {
    let header = b"POST / HTTP/1.1\r\nHost: host\r\nContent-Length: 669\r\nContent-Type: multipart/form-data; boundary=toto\r\n\r\n";
    let state = inspect(&[], &[
        (Request, header, &[]),
        (Request, b"--e5a320f21416a02493a0a6f561b1c494\r\nContent-Disposition: form-data; name=\"uploadfile\"; filename=\"D2GUef.jpg\"\r", &[]),
        (Request, b"POST /uri HTTP/1.1\r\nHost: hostname.com\r\nKeep-Alive: 115\r\nAccept-Charset: utf-8\r\nUser-Agent: Mozilla/5.0 (X11; \
            Linux i686; rv:9.0.1) Gecko/20100101 Firefox/9.0.1\r\nAccept: text/html,application/xhtml+xml,application/xml;q=\
            0.9,*/*;q=0.8\r\nConnection: keep-alive\r\nContent-length: 68102\r\nReferer: http://otherhost.com\r\nAccept-Encoding: \
            gzip\r\nContent-Type: multipart/form-data; boundary=e5a320f21416a02493a0a6f561b1c494\r\nCookie: blah\r\nAccept-Langu\
            age: us\r\n\r\n--e5a320f21416a02493a0a6f561b1c494\r\nContent-Disposition: form-data; name=\"uploadfile\"; filename=\"D2\
            GUef.jpg\"\r", &[]),
    ], &[("request-body-limit", "0")]);
    let tx = state.transaction(0).unwrap();
    assert_eq!(tx.body(false).len(), 669);
    assert!(crate::multipart::parts(tx, usize::MAX).unwrap().is_empty());
}

#[test]
fn repeated_start() {
    let chunk = b"POST /uri HTTP/1.1\r\nHost: hostname.com\r\nKeep-Alive: 115\r\nAccept-Charset: utf-8\r\nUser-Agent: Mozilla/5.0 (X11; \
            Linux i686; rv:9.0.1) Gecko/20100101 Firefox/9.0.1\r\nAccept: text/html,application/xhtml+xml,application/xml;q=\
            0.9,*/*;q=0.8\r\nConnection: keep-alive\r\nContent-length: 68102\r\nReferer: http://otherhost.com\r\nAccept-Encoding: \
            gzip\r\nContent-Type: multipart/form-data; boundary=e5a320f21416a02493a0a6f561b1c494\r\nCookie: blah\r\nAccept-Langu\
            age: us\r\n\r\n--e5a320f21416a02493a0a6f561b1c494\r\nContent-Disposition: form-data; name=\"uploadfile\"; filename=\"D2\
            GUef.jpg\"\r";
    let state = inspect(&[], &[(Request, chunk, &[]), (Request, chunk, &[])],
        &[("request-body-limit", "0"), ("response-body-limit", "0")]);
    let tx = state.transaction(0).unwrap();
    assert!(tx.body(false).ends_with(chunk));
    assert!(crate::multipart::parts(tx, usize::MAX).is_some());
}

#[test]
fn parser_25() {
    let mut flow = super::established_tcp(80);
    let mut state = inspect(&[], &[], &[]);
    state.guesses = None;
    let request = b"GET / HTTP/1.1\r\nHost: www.google.com\r\nUser-Agent: Suricata/1.0\r\n\r\n";
    let response = b"HTTP 1.1 200 OK\r\nServer: Suricata/1.0\r\nContent-Length: 8\r\n\r\nSuricata";
    for _ in 0..8 { assert_eq!(state.parser.feed(false, request).1, request.len()); }
    for _ in 0..8 { assert_eq!(state.parser.feed(true, response).1, response.len()); }
    let mut cleanup = |state: &mut State, dir: bool, count| {
        // The next pass frees transactions once log consumers are done.
        for reverse in [!dir, dir, dir] {
            state.inspect(&mut flow, super::super::Delivery::Packet(1.into(), reverse), Default::default(), &mut super::Stats::default(),
                &mut super::Alerts::default(), None, &mut Default::default()).unwrap();
        }
        assert_eq!(state.logged, count);
        assert_eq!(state.next, count);
        assert!(state.bodies.iter().all(|&id| id >= count));
        assert!(state.transaction(count - 1).is_none());
    };
    cleanup(&mut state, true, 8);
    // The test sends the same line as both halves of the final exchange.
    assert_eq!(state.parser.feed(false, response).1, response.len());
    cleanup(&mut state, false, 8);
    assert!(state.transaction(8).is_some());
    assert_eq!(state.parser.feed(true, response).1, response.len());
    state.parser.finish();
    cleanup(&mut state, true, 9);
}

#[test]
fn parser_26() {
    let mut state = inspect(&["alert http any any -> any any (filestore; sid:1; rev:1;)"], &[
        (Request, b"GET /alice.txt HTTP/1.1\r\n\r\n", &[(1, false)]),
        (Request, b"", &[(1, false)]),
        (Response, b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 228\r\n\r\nAlice was beginning to get very tired of sit\
            ting by her sister on the bank.Alice was beginning to get very tired of sitting by her sister on the bank.", &[(1, true)]),
    ], &[("request-body-limit", "1"), ("response-body-limit", "1")]);
    let last = b"Alice was beginning to get very tired of sitting by her sister on the bank.\r\n\r\n";
    assert_eq!(state.parser.feed(true, last).1, last.len());
    let tx = state.transaction(0).unwrap();
    assert!(tx.complete());
    assert!(tx.selected_file(true));
    // The first callback was clipped before the match, subsequent
    // callbacks keep all bytes, including the trailing line ending.
    assert_eq!(tx.file_data(true).unwrap(), [&b"A"[..], last].concat());
    assert_eq!(tx.file_length(true), 80);
    assert_eq!(tx.length(), 229);
}

#[test]
fn parser_27() {
    let mut state = inspect(&[], &[
        (Request, b"POST / HTTP/1.1\r\nContent-Length: 3500\r\n\r\n", &[]),
        (Request, &[b'a'; 2500], &[]),
    ], &[("request-body-limit", "1500")]);
    let chunk = [b'b'; 1000];
    let (_, consumed) = state.parser.feed(false, &chunk);
    let tx = state.transaction(0).unwrap();
    assert!(tx.past_body_limit(false, 2000));
    assert_eq!(consumed, chunk.len());
    assert_eq!(tx.inspection_body(false, 2000).len(), 2000);
    assert_eq!(tx.request_length(), 3500);
}
