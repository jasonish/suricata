//! HTTP inspection cases from src/tests/detect-http-*.c. The C unit tests
//! feed the parser directly on an established flow and detect after each chunk.
use super::{HtpStreamState, Rule, State, Stats};
use crate::flow::Policy;
use crate::legacy::{established_tcp, Alerts};
use Side::{Request, Response, ResponseEof};

#[derive(Clone, Copy)]
enum Side { Request, Response, ResponseEof }

mod packets;
mod parser;
mod files;
mod state;

// An empty check list feeds the parser without calling detection. Other
// steps list each SID checked by PacketAlertCheck and its expected result.
type Step<'a> = (Side, &'a [u8], &'a [(u32, bool)]);

fn inspect(signatures: &[&str], steps: &[Step<'_>], settings: &[(&str, &str)]) -> State {
    let config = settings.iter().map(|(k, v)|
        (format!("app-layer.protocols.http.libhtp.default-config.{k}"), v.to_string())).collect();
    let policy = Policy::from_config(&config).unwrap();
    let mut flow = established_tcp(80);
    let profile = policy.http_profiles.select(flow.dst);
    let mut state = State::open(&mut flow, profile, true, true, 15, false, true);
    let rules: Vec<_> = signatures.iter().map(|sig| Rule::parse(sig).unwrap()).collect();
    let mut stats = Stats::default();
    let mut hosts = Default::default();
    for (i, &(side, data, expected)) in steps.iter().enumerate() {
        let reverse = !matches!(side, Request);
        let (status, consumed) = state.parser.feed(reverse, data);
        assert_ne!(status, HtpStreamState::ERROR);
        assert_eq!(consumed, data.len());
        if matches!(side, ResponseEof) { state.parser.finish(); }
        if expected.is_empty() { continue }
        let mut alerts = Alerts::default();
        state.inspect(&mut flow, super::Delivery::Packet((i as u64 + 1).into(), reverse), rules.as_slice().into(),
            &mut stats, &mut alerts, None, &mut hosts).unwrap();
        for &(sid, matched) in expected {
            assert_eq!(alerts.sids.contains(&sid), matched, "delivery {}, SID {sid} of {signatures:?}", i + 1);
        }
    }
    state
}

macro_rules! request {
    ($test:ident, $data:expr, $sig:expr, $expected:expr) => {
        #[test]
        fn $test() {
            inspect(&[$sig], &[(Request, $data, &[(1, $expected)])], &[]);
        }
    };
}


const USER_AGENT_01: &[u8] = b"GET /index.html HTTP/1.0\r\nUser-Agent: CONNECT\r\nHost: www.onetwothreefourfivesixseven.org\r\n\r\n";

request!(user_agent01, USER_AGENT_01,
    r#"alert http any any -> any any (msg:"http user agent test"; content:"CONNECT"; http_user_agent; sid:1;)"#, true);
request!(user_agent02, USER_AGENT_01,
    r#"alert http any any -> any any (msg:"http user agent test"; content:"CO"; depth:4; http_user_agent; sid:1;)"#, true);

const USER_AGENT_03: &[u8] = b"CONNECT /index.html HTTP/1.0\r\nUser-Agent: CONNECT\r\nHost: www.onetwothreefourfivesixseven.org\r\n\r\n";

request!(user_agent03, USER_AGENT_03,
    r#"alert http any any -> any any (msg:"http_user_agent test"; content:!"ECT"; depth:4; http_user_agent; sid:1;)"#, true);
request!(user_agent04, USER_AGENT_03,
    r#"alert http any any -> any any (msg:"http user agent test"; content:"ECT"; depth:4; http_user_agent; sid:1;)"#, false);
request!(user_agent05, USER_AGENT_03,
    r#"alert http any any -> any any (msg:"http user agent test"; content:!"CON"; depth:4; http_user_agent; sid:1;)"#, false);
request!(user_agent06, USER_AGENT_03,
    r#"alert http any any -> any any (msg:"http user agent test"; content:"ECT"; offset:3; http_user_agent; sid:1;)"#, true);
request!(user_agent07, USER_AGENT_03,
    r#"alert http any any -> any any (msg:"http user agent test"; content:!"CO"; offset:3; http_user_agent; sid:1;)"#, true);
request!(user_agent08, USER_AGENT_03,
    r#"alert http any any -> any any (msg:"http user agent test"; content:!"ECT"; offset:3; http_user_agent; sid:1;)"#, false);
request!(user_agent09, USER_AGENT_03,
    r#"alert http any any -> any any (msg:"http user agent test"; content:"CON"; offset:3; http_user_agent; sid:1;)"#, false);
request!(user_agent10, USER_AGENT_03,
    r#"alert http any any -> any any (msg:"http_user_agent test"; content:"CO"; http_user_agent; content:"EC"; within:4; http_user_agent; sid:1;)"#, true);
request!(user_agent11, USER_AGENT_03,
    r#"alert http any any -> any any (msg:"http user agent test"; content:"CO"; http_user_agent; content:!"EC"; within:3; http_user_agent; sid:1;)"#, true);
request!(user_agent12, USER_AGENT_03,
    r#"alert http any any -> any any (msg:"http_user_agent test"; content:"CO"; http_user_agent; content:"EC"; within:3; http_user_agent; sid:1;)"#, false);
request!(user_agent13, USER_AGENT_03,
    r#"alert http any any -> any any (msg:"http user agent test"; content:"CO"; http_user_agent; content:!"EC"; within:4; http_user_agent; sid:1;)"#, false);
request!(user_agent14, USER_AGENT_03,
    r#"alert http any any -> any any (msg:"http_user_agent test"; content:"CO"; http_user_agent; content:"EC"; distance:2; http_user_agent; sid:1;)"#, true);
request!(user_agent15, USER_AGENT_03,
    r#"alert http any any -> any any (msg:"http user agent test"; content:"CO"; http_user_agent; content:!"EC"; distance:3; http_user_agent; sid:1;)"#, true);
request!(user_agent16, USER_AGENT_03,
    r#"alert http any any -> any any (msg:"http user agent test"; content:"CO"; http_user_agent; content:"EC"; distance:3; http_user_agent; sid:1;)"#, false);
request!(user_agent17, USER_AGENT_03,
    r#"alert http any any -> any any (msg:"http_user_agent test"; content:"CO"; http_user_agent; content:!"EC"; distance:2; http_user_agent; sid:1;)"#, false);

const HOST_01: &[u8] = b"GET /index.html HTTP/1.0\r\nHost: CONNECT\r\nUser-Agent: www.onetwothreefourfivesixseven.org\r\n\r\n";

request!(host01, HOST_01,
    r#"alert http any any -> any any (msg:"http host header test"; content:"connect"; http_host;  sid:1;)"#, true);
request!(host02, HOST_01,
    r#"alert http any any -> any any (msg:"http host header test"; content:"co"; depth:4; http_host;  sid:1;)"#, true);
request!(host03, HOST_01,
    r#"alert http any any -> any any (msg:"http_host header test"; content:!"ect"; depth:4; http_host;  sid:1;)"#, true);
request!(host04, HOST_01,
    r#"alert http any any -> any any (msg:"http host header test"; content:"ect"; depth:4; http_host;  sid:1;)"#, false);
request!(host05, HOST_01,
    r#"alert http any any -> any any (msg:"http host header test"; content:!"con"; depth:4; http_host;  sid:1;)"#, false);
request!(host06, HOST_01,
    r#"alert http any any -> any any (msg:"http host header test"; content:"ect"; offset:3; http_host;  sid:1;)"#, true);
request!(host07, HOST_01,
    r#"alert http any any -> any any (msg:"http host header test"; content:!"co"; offset:3; http_host;  sid:1;)"#, true);
request!(host08, HOST_01,
    r#"alert http any any -> any any (msg:"http host header test"; content:!"ect"; offset:3; http_host;  sid:1;)"#, false);
request!(host09, HOST_01,
    r#"alert http any any -> any any (msg:"http host header test"; content:"con"; offset:3; http_host;  sid:1;)"#, false);
request!(host10, HOST_01,
    r#"alert http any any -> any any (msg:"http_host header test"; content:"co"; http_host;  content:"ec"; within:4; http_host;  sid:1;)"#, true);
request!(host11, HOST_01,
    r#"alert http any any -> any any (msg:"http_host header test"; content:"co"; http_host;  content:!"ec"; within:3; http_host;  sid:1;)"#, true);
request!(host12, HOST_01,
    r#"alert http any any -> any any (msg:"http_host header test"; content:"co"; http_host;  content:"ec"; within:3; http_host;  sid:1;)"#, false);
request!(host13, HOST_01,
    r#"alert http any any -> any any (msg:"http_host header test"; content:"co"; http_host;  content:!"ec"; within:4; http_host;  sid:1;)"#, false);
request!(host14, HOST_01,
    r#"alert http any any -> any any (msg:"http_host header test"; content:"co"; http_host;  content:"ec"; distance:2; http_host;  sid:1;)"#, true);
request!(host15, HOST_01,
    r#"alert http any any -> any any (msg:"http_host header test"; content:"co"; http_host;  content:!"ec"; distance:3; http_host;  sid:1;)"#, true);
request!(host16, HOST_01,
    r#"alert http any any -> any any (msg:"http_host header test"; content:"co"; http_host;  content:"ec"; distance:3; http_host;  sid:1;)"#, false);
request!(host17, HOST_01,
    r#"alert http any any -> any any (msg:"http_host header test"; content:"co"; http_host;  content:!"ec"; distance:2; http_host;  sid:1;)"#, false);

const HOST_18: &[u8] = b"GET /index.html HTTP/1.0\r\nHost: www.kaboom.com\r\nUser-Agent: www.onetwothreefourfivesixseven.org\r\n\r\n";

request!(host18, HOST_18,
    r#"alert http any any -> any any (msg:"http_host header test"; content:"kaboom"; http_host;  sid:1;)"#, true);

const HOST_19: &[u8] = b"GET /index.html HTTP/1.0\r\nHost: www.kaboom.com:8080\r\nUser-Agent: www.onetwothreefourfivesixseven.org\r\n\r\n";

request!(host19, HOST_19,
    r#"alert http any any -> any any (msg:"http_host header test"; content:"kaboom"; http_host;  sid:1;)"#, true);
request!(host20, HOST_19,
    r#"alert http any any -> any any (msg:"http_host header test"; content:"8080"; http_host;  sid:1;)"#, false);

const HOST_21: &[u8] = b"GET http://www.kaboom.com/index.html HTTP/1.0\r\nUser-Agent: www.onetwothreefourfivesixseven.org\r\n\r\n";

request!(host21, HOST_21,
    r#"alert http any any -> any any (msg:"http_host header test"; content:"kaboom"; http_host;  sid:1;)"#, true);

const HOST_22: &[u8] = b"GET http://www.kaboom.com:8080/index.html HTTP/1.0\r\nUser-Agent: www.onetwothreefourfivesixseven.org\r\n\r\n";

request!(host22, HOST_22,
    r#"alert http any any -> any any (msg:"http_host header test"; content:"kaboom"; http_host;  sid:1;)"#, true);
request!(host23, HOST_22,
    r#"alert http any any -> any any (msg:"http_host header test"; content:"8080"; http_host;  sid:1;)"#, false);

const HOST_24: &[u8] = b"GET http://www.kaboom.com:8080/index.html HTTP/1.0\r\nHost: www.rabbit.com\r\nUser-Agent: www.onetwothreefourfivesixseven.org\r\n\r\n";

request!(host24, HOST_24,
    r#"alert http any any -> any any (msg:"http_host header test"; content:"kaboom"; http_host;  sid:1;)"#, true);
request!(host25, HOST_24,
    r#"alert http any any -> any any (msg:"http_host header test"; content:"rabbit"; http_host; sid:1;)"#, false);
request!(raw_host01, HOST_01,
    r#"alert http any any -> any any (msg:"http host header test"; content:"CONNECT"; http_raw_host;  sid:1;)"#, true);
request!(raw_host02, HOST_01,
    r#"alert http any any -> any any (msg:"http host header test"; content:"CO"; depth:4; http_raw_host;  sid:1;)"#, true);
request!(raw_host03, HOST_01,
    r#"alert http any any -> any any (msg:"http_raw_host header test"; content:!"ECT"; depth:4; http_raw_host;  sid:1;)"#, true);
request!(raw_host04, HOST_01,
    r#"alert http any any -> any any (msg:"http host header test"; content:"ECT"; depth:4; http_raw_host;  sid:1;)"#, false);
request!(raw_host05, HOST_01,
    r#"alert http any any -> any any (msg:"http host header test"; content:!"CON"; depth:4; http_raw_host;  sid:1;)"#, false);
request!(raw_host06, HOST_01,
    r#"alert http any any -> any any (msg:"http host header test"; content:"ECT"; offset:3; http_raw_host;  sid:1;)"#, true);
request!(raw_host07, HOST_01,
    r#"alert http any any -> any any (msg:"http host header test"; content:!"CO"; offset:3; http_raw_host;  sid:1;)"#, true);
request!(raw_host08, HOST_01,
    r#"alert http any any -> any any (msg:"http host header test"; content:!"ECT"; offset:3; http_raw_host;  sid:1;)"#, false);
request!(raw_host09, HOST_01,
    r#"alert http any any -> any any (msg:"http host header test"; content:"CON"; offset:3; http_raw_host;  sid:1;)"#, false);
request!(raw_host10, HOST_01,
    r#"alert http any any -> any any (msg:"http_raw_host header test"; content:"CO"; http_raw_host;  content:"EC"; within:4; http_raw_host;  sid:1;)"#, true);
request!(raw_host11, HOST_01,
    r#"alert http any any -> any any (msg:"http_raw_host header test"; content:"CO"; http_raw_host;  content:!"EC"; within:3; http_raw_host;  sid:1;)"#, true);
request!(raw_host12, HOST_01,
    r#"alert http any any -> any any (msg:"http_raw_host header test"; content:"CO"; http_raw_host;  content:"EC"; within:3; http_raw_host;  sid:1;)"#, false);
request!(raw_host13, HOST_01,
    r#"alert http any any -> any any (msg:"http_raw_host header test"; content:"CO"; http_raw_host;  content:!"EC"; within:4; http_raw_host;  sid:1;)"#, false);
request!(raw_host14, HOST_01,
    r#"alert http any any -> any any (msg:"http_raw_host header test"; content:"CO"; http_raw_host;  content:"EC"; distance:2; http_raw_host;  sid:1;)"#, true);
request!(raw_host15, HOST_01,
    r#"alert http any any -> any any (msg:"http_raw_host header test"; content:"CO"; http_raw_host;  content:!"EC"; distance:3; http_raw_host;  sid:1;)"#, true);
request!(raw_host16, HOST_01,
    r#"alert http any any -> any any (msg:"http_raw_host header test"; content:"CO"; http_raw_host;  content:"EC"; distance:3; http_raw_host;  sid:1;)"#, false);
request!(raw_host17, HOST_01,
    r#"alert http any any -> any any (msg:"http_raw_host header test"; content:"CO"; http_raw_host;  content:!"EC"; distance:2; http_raw_host;  sid:1;)"#, false);
request!(raw_host18, HOST_19,
    r#"alert http any any -> any any (msg:"http_raw_host header test"; content:"kaboom"; http_raw_host; nocase; sid:1;)"#, true);
request!(raw_host19, HOST_19,
    r#"alert http any any -> any any (msg:"http_raw_host header test"; content:"kaboom"; http_raw_host; nocase; sid:1;)"#, true);
request!(raw_host20, HOST_19,
    r#"alert http any any -> any any (msg:"http_raw_host header test"; content:"8080"; http_raw_host; nocase; sid:1;)"#, true);
request!(raw_host21, HOST_21,
    r#"alert http any any -> any any (msg:"http_raw_host header test"; content:"kaboom"; http_raw_host; nocase; sid:1;)"#, true);
request!(raw_host22, HOST_22,
    r#"alert http any any -> any any (msg:"http_raw_host header test"; content:"kaboom"; http_raw_host; nocase; sid:1;)"#, true);
request!(raw_host23, HOST_22,
    r#"alert http any any -> any any (msg:"http_raw_host header test"; content:"8080"; http_raw_host; nocase; sid:1;)"#, false);
request!(raw_host24, HOST_24,
    r#"alert http any any -> any any (msg:"http_raw_host header test"; content:"kaboom"; http_raw_host; nocase; sid:1;)"#, true);
request!(raw_host25, HOST_24,
    r#"alert http any any -> any any (msg:"http_raw_host header test"; content:"rabbit"; http_raw_host; nocase; sid:1;)"#, false);

macro_rules! exchange {
    ($test:ident, $sig:expr, $settings:expr, $(($side:expr, $data:expr, $expected:expr)),+ $(,)?) => {
        #[test]
        fn $test() {
            inspect(&[$sig], &[$(($side, $data, &[(1, $expected)])),+], $settings);
        }
    };
}

const INDEX: &[u8] = b"GET /index.html HTTP/1.0\r\nHost: www.openinfosecfoundation.org\r\nUser-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) Gecko/20091221 Firefox/3.5.7\r\n\r\n";
const BODY_START: &[u8] = b"GET /index.html HTTP/1.1\r\nHost: www.openinfosecfoundation.org\r\nContent-Type: text/html\r\nContent-Length: 46\r\n\r\nThis is dummy body1";
const BODY_END: &[u8] = b"This is dummy message body2";
const CONNECT: &[u8] = b"CONNECT /index.html HTTP/1.0\r\nHost: www.onetwothreefourfivesixseven.org\r\n\r\n";
const ABCDEF: &[u8] = b"HTTP/1.0 200 ok\r\nContent-Type: text/html\r\nContent-Length: 6\r\n\r\nabcdef";
const GET_FLASH: &[u8] = b"GET /file.swf HTTP/1.0\r\nHost: www.openinfosecfoundation.org\r\nUser-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) Gecko/20091221 Firefox/3.5.7\r\n\r\n";
const MESSAGE_HEAD: &[u8] = b"HTTP/1.0 200 ok\r\nContent-Type: text/html\r\nContent-Length: 14\r\n\r\n";
const MESSAGE_START: &[u8] = b"HTTP/1.0 200 ok\r\nContent-Type: text/html\r\nContent-Length: 14\r\n\r\nbigmes";
const BODY_SHORT: &[u8] = b"GET /index.html HTTP/1.1\r\nHost: www.openinfosecfoundation.org\r\nContent-Type: text/html\r\nContent-Length: 19\r\n\r\nThis is dummy body1";
const SWF_LZMA: &[u8] = b"HTTP/1.1 200ok\r\nContent-Length: 103\r\nContent-Type: application/octet-stream\r\n\r\nZWS\x17\\$\x00\x00\xb7!\x00\x00]\x00\x00 \x00\x00;\xff\xfc\x8e\x19\xfa\xdf\xe7f\x08\xa0=>\x85\xf5uo\xd0~a5\x1b\x1a\x8b\x16M\xdf\x052\xfe\xa4LFI\xb7{ku\xf9+\\7)\x0b\x917\x017\x0e\xe9\xf2\xe1\xfc\x9ed\xdal\x11!3\xed\xa0\x0evp\xa0\xcd\x98.v\x80\xf0\xe0YV\x06\x08\xe9\xca\xeb\xa2\xc6\xdbZ\x86";
const SWF_DEFLATE: &[u8] = b"HTTP/1.1 200ok\r\nContent-Length: 80\r\nContent-Type: application/x-shockwave-flash\r\n\r\nCWS\n\xcbl\x00\x00x\xda\xad\xbd\x07\x98UU\x9e\xee\xbdO\xd8\xb5N\x15\xc1\xc2\x80(\x86\xd2.Z\xdbF\xd998\xddN\x1b\xa8V[\xc5k\xe8v\xfa\x0e\xc2\x8ePvQ\xc5T\x15\x88s\xc3\xd0\x889\x81\x98c\x91\x93\x8a\x82\x89`\x00\xcc\xb1\x00\x01s\xce9";

const UNLIMITED: &[(&str, &str)] = &[
    ("personality", "IDS"),
    ("request-body-limit", "0"),
    ("response-body-limit", "0"),
    ("request-body-inspect-window", "0"),
    ("response-body-inspect-window", "0"),
    ("request-body-minimal-inspect-size", "0"),
    ("response-body-minimal-inspect-size", "0"),
];

const INLINE_6_3: &[(&str, &str)] = &[
    ("http-body-inline", "yes"),
    ("response-body-minimal-inspect-size", "6"),
    ("response-body-inspect-window", "3"),
];

const INLINE_9_12: &[(&str, &str)] = &[
    ("http-body-inline", "yes"),
    ("response-body-minimal-inspect-size", "9"),
    ("response-body-inspect-window", "12"),
];

const INLINE_8_4: &[(&str, &str)] = &[
    ("http-body-inline", "yes"),
    ("response-body-minimal-inspect-size", "8"),
    ("response-body-inspect-window", "4"),
];

const FLASH_BOTH: &[(&str, &str)] = &[
    ("swf-decompression.enabled", "yes"),
    ("swf-decompression.type", "both"),
    ("swf-decompression.compress-depth", "0"),
    ("swf-decompression.decompress-depth", "0"),
];

const FLASH_OFF: &[(&str, &str)] = &[
    ("swf-decompression.enabled", "no"),
    ("swf-decompression.type", "both"),
    ("swf-decompression.compress-depth", "0"),
    ("swf-decompression.decompress-depth", "0"),
];

const FLASH_DEFLATE: &[(&str, &str)] = &[
    ("swf-decompression.enabled", "yes"),
    ("swf-decompression.type", "deflate"),
    ("swf-decompression.compress-depth", "0"),
    ("swf-decompression.decompress-depth", "0"),
];

const FLASH_LZMA: &[(&str, &str)] = &[
    ("swf-decompression.enabled", "yes"),
    ("swf-decompression.type", "lzma"),
    ("swf-decompression.compress-depth", "0"),
    ("swf-decompression.decompress-depth", "0"),
];

const FLASH_LIMIT: &[(&str, &str)] = &[
    ("swf-decompression.enabled", "yes"),
    ("swf-decompression.type", "both"),
    ("swf-decompression.compress-depth", "1000"),
    ("swf-decompression.decompress-depth", "0"),
];

exchange!(client_body01,
    r#"alert http any any -> any any (content:"body1This"; http_client_body; sid:1;)"#, &[],
    (Request, BODY_START, false),
    (Request, BODY_END, true),
);

exchange!(client_body02,
    r#"alert http any any -> any any (content:"body1"; http_client_body; offset:5; sid:1;)"#, &[],
    (Request, BODY_SHORT, true),
);

exchange!(client_body03,
    r#"alert http any any -> any any (content:"body1"; http_client_body; offset:16; sid:1;)"#, &[],
    (Request, BODY_START, false),
    (Request, BODY_END, false),
);

exchange!(client_body04,
    r#"alert http any any -> any any (content:!"body1"; http_client_body; offset:16; sid:1;)"#, &[],
    (Request, BODY_START, false),
    (Request, BODY_END, true),
);

exchange!(client_body05,
    r#"alert http any any -> any any (content:"body1"; http_client_body; depth:25; sid:1;)"#, &[],
    (Request, BODY_START, false),
    (Request, BODY_END, true),
);

exchange!(client_body06,
    r#"alert http any any -> any any (content:!"body1"; http_client_body; depth:25; sid:1;)"#, &[],
    (Request, BODY_START, false),
    (Request, BODY_END, false),
);

exchange!(client_body07,
    r#"alert http any any -> any any (content:!"body1"; http_client_body; depth:15; sid:1;)"#, &[],
    (Request, BODY_START, false),
    (Request, BODY_END, true),
);

exchange!(client_body08,
    r#"alert http any any -> any any (content:"This is dummy body1This is dummy message body2"; http_client_body; sid:1;)"#, &[],
    (Request, BODY_START, false),
    (Request, BODY_END, true),
);

exchange!(client_body09,
    r#"alert http any any -> any any (content:"body1"; http_client_body; content:"This"; http_client_body; within:5; sid:1;)"#, &[],
    (Request, BODY_START, false),
    (Request, BODY_END, true),
);

exchange!(client_body10,
    r#"alert http any any -> any any (content:"body1"; http_client_body; content:!"boom"; http_client_body; within:5; sid:1;)"#, &[],
    (Request, BODY_START, false),
    (Request, BODY_END, true),
);

exchange!(client_body11,
    r#"alert http any any -> any any (content:"body1"; http_client_body; content:"boom"; http_client_body; within:5; sid:1;)"#, &[],
    (Request, BODY_START, false),
    (Request, BODY_END, false),
);

exchange!(client_body12,
    r#"alert http any any -> any any (content:"body1"; http_client_body; content:!"This"; http_client_body; within:5; sid:1;)"#, &[],
    (Request, BODY_START, false),
    (Request, BODY_END, false),
);

exchange!(client_body13,
    r#"alert http any any -> any any (content:"body1"; http_client_body; content:"dummy"; http_client_body; distance:5; sid:1;)"#, &[],
    (Request, BODY_START, false),
    (Request, BODY_END, true),
);

exchange!(client_body14,
    r#"alert http any any -> any any (content:"body1"; http_client_body; content:!"dummy"; http_client_body; distance:10; sid:1;)"#, &[],
    (Request, BODY_START, false),
    (Request, BODY_END, true),
);

exchange!(client_body15,
    r#"alert http any any -> any any (content:"body1"; http_client_body; content:"dummy"; http_client_body; distance:10; sid:1;)"#, &[],
    (Request, BODY_START, false),
    (Request, BODY_END, false),
);

exchange!(client_body16,
    r#"alert http any any -> any any (content:"body1"; http_client_body; content:!"dummy"; http_client_body; distance:5; sid:1;)"#, &[],
    (Request, BODY_START, false),
    (Request, BODY_END, false),
);

exchange!(client_body17,
    r#"alert http any any -> any any (content:"body1"; http_client_body; content:"bambu"; http_client_body; sid:1;)"#, &[],
    (Request, BODY_SHORT, false),
);

exchange!(client_body18,
    r#"alert http any any -> any any (content:"body1"; http_client_body; content:"bambu"; http_client_body; fast_pattern; sid:1;)"#, &[],
    (Request, BODY_SHORT, false),
);

exchange!(client_body19,
    r#"alert http any any -> any any (content:"bambu"; http_client_body; content:"is"; http_client_body; sid:1;)"#, &[],
    (Request, BODY_SHORT, false),
);

exchange!(client_body20,
    r#"alert http any any -> any any (content:"is"; http_client_body; fast_pattern; sid:1;)"#, &[],
    (Request, BODY_SHORT, true),
);

exchange!(client_body21,
    r#"alert http any any -> any any (pcre:/body1/P; content:!"dummy"; http_client_body; within:7; sid:1;)"#, &[],
    (Request, BODY_START, false),
    (Request, BODY_END, true),
);

exchange!(client_body22,
    r#"alert http any any -> any any (pcre:/body1/P; content:!"dummy"; within:7; http_client_body; sid:1;)"#, &[],
    (Request, BODY_START, false),
    (Request, BODY_END, true),
);

exchange!(client_body23,
    r#"alert http any any -> any any (pcre:/body1/P; content:!"dummy"; distance:3; http_client_body; sid:1;)"#, &[],
    (Request, BODY_START, false),
    (Request, BODY_END, false),
);

exchange!(client_body24,
    r#"alert http any any -> any any (pcre:/body1/P; content:!"dummy"; distance:13; http_client_body; sid:1;)"#, &[],
    (Request, BODY_START, false),
    (Request, BODY_END, true),
);

exchange!(client_body25,
    r#"alert http any any -> any any (pcre:/body1/P; content:"dummy"; within:15; http_client_body; sid:1;)"#, &[],
    (Request, BODY_START, false),
    (Request, BODY_END, true),
);

exchange!(client_body26,
    r#"alert http any any -> any any (pcre:/body1/P; content:"dummy"; within:10; http_client_body; sid:1;)"#, &[],
    (Request, BODY_START, false),
    (Request, BODY_END, false),
);

exchange!(client_body27,
    r#"alert http any any -> any any (pcre:/body1/P; content:"dummy"; distance:8; http_client_body; sid:1;)"#, &[],
    (Request, BODY_START, false),
    (Request, BODY_END, true),
);

exchange!(client_body28,
    r#"alert http any any -> any any (pcre:/body1/P; content:"dummy"; distance:14; http_client_body; sid:1;)"#, &[],
    (Request, BODY_START, false),
    (Request, BODY_END, false),
);

exchange!(client_body29,
    r#"alert http any any -> any any (content:"dummyone"; fast_pattern:0,3; http_server_body; sid:1;)"#, &[],
    (Request, &b"GET /one HTTP/1.0\r\nHost: localhost\r\n\r\n".repeat(45), false),
    (Response, b"HTTP/1.0 200 ok\r\nContent-Type: text/html\r\nContent-Length: 5\r\n\r\ndummy", false),
);

exchange!(client_body30,
    r#"alert http any any -> any any (content:"bags"; within:4; http_client_body; sid:1;)"#, UNLIMITED,
    (Request, BODY_START, false),
    (Request, BODY_END, false),
);

exchange!(client_body31,
    r#"alert http any any -> any any (content:"bags"; depth:4; http_client_body; sid:1;)"#, UNLIMITED,
    (Request, BODY_START, false),
    (Request, BODY_END, false),
);

exchange!(response06,
    r#"alert http any any -> any any (msg:"http server body test"; content:"message"; http_server_body; sid:1;)"#, &[],
    (Request, INDEX, false),
    (Response, b"HTTP/1.0 200 ok\r\nContent-Type: text/html\r\nContent-Length: 7\r\n\r\nmessage", true),
);

exchange!(response07,
    r#"alert http any any -> any any (msg:"http server body test"; content:"message"; http_server_body; sid:1;)"#, &[],
    (Request, INDEX, false),
    (Response, MESSAGE_HEAD, false),
    (ResponseEof, b"message", true),
);

exchange!(response08,
    r#"alert http any any -> any any (msg:"http client body test"; content:"message"; http_server_body; sid:1;)"#, &[],
    (Request, INDEX, false),
    (Response, MESSAGE_START, false),
    (Response, b"sage4u!!", true),
);

exchange!(response09,
    r#"alert http any any -> any any (msg:"http client body test"; content:"message"; http_server_body; sid:1;)"#, &[],
    (Request, INDEX, false),
    (Response, MESSAGE_START, false),
    (Response, b"sag", false),
    (Response, b"e4u!!", true),
);

exchange!(response10,
    r#"alert http any any -> any any (msg:"http client body test"; content:"MeSSaGE"; http_server_body; nocase; sid:1;)"#, &[],
    (Request, INDEX, false),
    (Response, MESSAGE_START, false),
    (Response, b"sag", false),
    (Response, b"e4u!!", true),
);

exchange!(response11,
    r#"alert http any any -> any any (msg:"http client body test"; content:!"MaSSaGE"; http_server_body; nocase; sid:1;)"#, &[],
    (Request, INDEX, false),
    (Response, MESSAGE_HEAD, false),
    (Response, b"bigmessage4u!!", true),
);

exchange!(response12,
    r#"alert http any any -> any any (msg:"http client body test"; content:!"MeSSaGE"; http_server_body; nocase; sid:1;)"#, &[],
    (Request, INDEX, false),
    (Response, MESSAGE_HEAD, false),
    (Response, b"bigmessage4u!!", false),
);

exchange!(response13,
    r#"alert http any any -> any any (msg:"http server body test"; content:"longbufferabcdefghijklmnopqrstuvwxyz0123456789bufferend"; http_server_body; sid:1;)"#, &[],
    (Request, INDEX, false),
    (Response, b"HTTP/1.0 200 ok\r\nContent-Type: text/html\r\nContent-Length: 55\r\n\r\nlongbufferabcdefghijklmnopqrstuvwxyz0123456789bufferend", true),
);

exchange!(file_data01,
    r#"alert http any any -> any any (msg:"http server body test"; file_data; content:"message"; sid:1;)"#, &[],
    (Request, INDEX, false),
    (Response, b"HTTP/1.0 200 ok\r\nContent-Type: text/html\r\nContent-Length: 7\r\n\r\nmessage", true),
);

exchange!(file_data02,
    r#"alert http any any -> any any (msg:"http server body test"; file_data; content:"message"; sid:1;)"#, &[],
    (Request, INDEX, false),
    (Response, MESSAGE_HEAD, false),
    (ResponseEof, b"message", true),
);

exchange!(file_data03,
    r#"alert http any any -> any any (msg:"http server body test"; file_data; content:"message"; sid:1;)"#, &[],
    (Request, INDEX, false),
    (Response, MESSAGE_START, false),
    (Response, b"sage4u!!", true),
);

exchange!(file_data04,
    r#"alert http any any -> any any (msg:"http server body test"; file_data; content:"message"; sid:1;)"#, &[],
    (Request, INDEX, false),
    (Response, MESSAGE_START, false),
    (Response, b"sag", false),
    (Response, b"e4u!!", true),
);

exchange!(file_data05,
    r#"alert http any any -> any any (msg:"http client body test"; file_data; content:"MeSSaGE"; nocase; sid:1;)"#, &[],
    (Request, INDEX, false),
    (Response, MESSAGE_START, false),
    (Response, b"sag", false),
    (Response, b"e4u!!", true),
);

exchange!(file_data06,
    r#"alert http any any -> any any (msg:"http file_data test"; file_data; content:!"MaSSaGE"; nocase; sid:1;)"#, &[],
    (Request, INDEX, false),
    (Response, MESSAGE_HEAD, false),
    (Response, b"bigmessage4u!!", true),
);

exchange!(file_data07,
    r#"alert http any any -> any any (msg:"http file_data test"; file_data; content:!"MeSSaGE"; nocase; sid:1;)"#, &[],
    (Request, INDEX, false),
    (Response, MESSAGE_HEAD, false),
    (Response, b"bigmessage4u!!", false),
);

exchange!(file_data08,
    r#"alert http any any -> any any (msg:"http server body test"; file_data; content:"longbufferabcdefghijklmnopqrstuvwxyz0123456789bufferend"; sid:1;)"#, &[],
    (Request, INDEX, false),
    (Response, b"HTTP/1.0 200 ok\r\nContent-Type: text/html\r\nContent-Length: 55\r\n\r\nlongbufferabcdefghijklmnopqrstuvwxyz0123456789bufferend", true),
);

exchange!(server_body01,
    r#"alert http any any -> any any (msg:"http server body test"; content:"message"; http_server_body; sid:1;)"#, &[],
    (Request, INDEX, false),
    (Response, b"HTTP/1.0 200 ok\r\nContent-Type: text/html\r\nContent-Length: 7\r\n\r\nmessage", true),
);

exchange!(server_body02,
    r#"alert http any any -> any any (msg:"http server body test"; content:"ABC"; http_server_body; offset:4; sid:1;)"#, &[],
    (Request, INDEX, false),
    (Response, b"HTTP/1.0 200 ok\r\nContent-Type: text/html\r\nContent-Length: 7\r\n\r\nxxxxABC", true),
);

exchange!(server_body03,
    r#"alert http any any -> any any (msg:"http server body test"; content:"ABC"; http_server_body; offset:14; sid:1;)"#, &[],
    (Request, INDEX, false),
    (Response, b"HTTP/1.0 200 ok\r\nContent-Type: text/html\r\nContent-Length: 17\r\n\r\n1234567", false),
    (Response, b"8901234ABC", true),
);

exchange!(server_body04,
    r#"alert http any any -> any any (msg:"http server body test"; content:!"abc"; http_server_body; offset:3; sid:1;)"#, &[],
    (Request, INDEX, false),
    (Response, ABCDEF, true),
);

exchange!(server_body05,
    r#"alert http any any -> any any (msg:"http server body test"; content:"abc"; http_server_body; depth:3; sid:1;)"#, &[],
    (Request, INDEX, false),
    (Response, ABCDEF, true),
);

exchange!(server_body06,
    r#"alert http any any -> any any (msg:"http server body test"; content:!"def"; http_server_body; depth:3; sid:1;)"#, &[],
    (Request, INDEX, false),
    (Response, ABCDEF, true),
);

exchange!(server_body07,
    r#"alert http any any -> any any (msg:"http server body test"; content:!"def"; http_server_body; offset:3; sid:1;)"#, &[],
    (Request, INDEX, false),
    (Response, ABCDEF, false),
);

exchange!(server_body08,
    r#"alert http any any -> any any (msg:"http server body test"; content:!"abc"; http_server_body; depth:3; sid:1;)"#, &[],
    (Request, INDEX, false),
    (Response, ABCDEF, false),
);

exchange!(server_body09,
    r#"alert http any any -> any any (msg:"http server body test"; content:"abc"; http_server_body; depth:3; content:"def"; http_server_body; within:3; sid:1;)"#, &[],
    (Request, INDEX, false),
    (Response, ABCDEF, true),
);

exchange!(server_body10,
    r#"alert http any any -> any any (msg:"http server body test"; content:"abc"; http_server_body; depth:3; content:!"xyz"; http_server_body; within:3; sid:1;)"#, &[],
    (Request, INDEX, false),
    (Response, ABCDEF, true),
);

exchange!(server_body11,
    r#"alert http any any -> any any (msg:"http server body test"; content:"abc"; http_server_body; depth:3; content:"xyz"; http_server_body; within:3; sid:1;)"#, &[],
    (Request, INDEX, false),
    (Response, ABCDEF, false),
);

exchange!(server_body12,
    r#"alert http any any -> any any (msg:"http server body test"; content:"ab"; http_server_body; depth:2; content:"ef"; http_server_body; distance:2; sid:1;)"#, &[],
    (Request, INDEX, false),
    (Response, ABCDEF, true),
);

exchange!(server_body13,
    r#"alert http any any -> any any (msg:"http server body test"; content:"ab"; http_server_body; depth:3; content:!"yz"; http_server_body; distance:2; sid:1;)"#, &[],
    (Request, INDEX, false),
    (Response, ABCDEF, true),
);

exchange!(server_body14,
    r#"alert http any any -> any any (msg:"http server body test"; pcre:/ab/Q; content:"ef"; http_server_body; distance:2; sid:1;)"#, &[],
    (Request, INDEX, false),
    (Response, ABCDEF, true),
);

exchange!(server_body15,
    r#"alert http any any -> any any (msg:"http server body test"; pcre:/abc/Q; content:!"xyz"; http_server_body; distance:0; within:3; sid:1;)"#, &[],
    (Request, INDEX, false),
    (Response, ABCDEF, true),
);

exchange!(server_body16,
    r#"alert http any any -> any any (content:"890"; within:3; http_server_body; sid:1;)"#, UNLIMITED,
    (Request, INDEX, false),
    (Response, b"HTTP/1.0 200 ok\r\nContent-Type: text/html\r\nContent-Length: 17\r\n\r\n1234567", false),
    (Response, b"8901234ABC", false),
);

exchange!(server_body17,
    r#"alert http any any -> any any (content:"890"; depth:3; http_server_body; sid:1;)"#, UNLIMITED,
    (Request, INDEX, false),
    (Response, b"HTTP/1.0 200 ok\r\nContent-Type: text/html\r\nContent-Length: 17\r\n\r\n1234567", false),
    (Response, b"8901234ABC", false),
);

exchange!(server_body18,
    r#"alert http any any -> any any (msg:"http server body test"; content:"file"; http_server_body; sid:1;)"#, &[],
    (Request, INDEX, false),
    (Response, b"HTTP/1.1 200ok\r\nContent-Length: 51\r\nContent-Encoding: gzip\r\n\r\n\x1f\x8b\x08\x08'\x1e\xe5Q\x00\x03test.txt\x00+\xc9\xc8,V\x00\xa2D\x85\xb4\xcc\x9cT\x85\xcc< +)\xbfB\x8f\x0b\x00\xb2}\xac\x9b\x19\x00\x00\x00", true),
);

exchange!(server_body19,
    r#"alert http any any -> any any (msg:"http server body test"; content:"file"; http_server_body; sid:1;)"#, &[],
    (Request, INDEX, false),
    (Response, b"HTTP/1.1 200ok\r\nContent-Length: 24\r\nContent-Encoding: deflate\r\n\r\n+\xc9\xc8,V\x00\xa2D\x85\xb4\xcc\x9cT\x85\xcc< +)\xbfB\x8f\x0b\x00", true),
);

exchange!(server_body20,
    r#"alert http any any -> any any (msg:"http server body test"; content:"file"; http_server_body; sid:1;)"#, &[],
    (Request, INDEX, false),
    (Response, b"HTTP/1.1 200ok\r\nContent-Length: 24\r\nContent-Encoding: gzip\r\n\r\n+\xc9\xc8,V\x00\xa2D\x85\xb4\xcc\x9cT\x85\xcc< +)\xbfB\x8f\x0b\x00", true),
);

exchange!(server_body21,
    r#"alert http any any -> any any (msg:"http server body test"; content:"file"; http_server_body; sid:1;)"#, &[],
    (Request, INDEX, false),
    (Response, b"HTTP/1.1 200ok\r\nContent-Length: 51\r\nContent-Encoding: deflate\r\n\r\n\x1f\x8b\x08\x08'\x1e\xe5Q\x00\x03test.txt\x00+\xc9\xc8,V\x00\xa2D\x85\xb4\xcc\x9cT\x85\xcc< +)\xbfB\x8f\x0b\x00\xb2}\xac\x9b\x19\x00\x00\x00", true),
);

exchange!(server_body22,
    r#"alert http any any -> any any (msg:"http server body test"; content:"file"; http_server_body; sid:1;)"#, &[],
    (Request, INDEX, false),
    (Response, b"HTTP/1.1 200ok\r\nContent-Length: 51\r\nContent-Encoding: gzip\r\nContent-Encoding: deflate\r\n\r\n\x1f\x8b\x08\x08'\x1e\xe5Q\x00\x03test.txt\x00+\xc9\xc8,V\x00\xa2D\x85\xb4\xcc\x9cT\x85\xcc< +)\xbfB\x8f\x0b\x00\xb2}\xac\x9b\x19\x00\x00\x00", true),
);

exchange!(server_file01,
    r#"alert http any any -> any any (msg:"http server body test"; file_data; pcre:/ab/; content:"ef"; distance:2; sid:1;)"#, &[],
    (Request, INDEX, false),
    (Response, ABCDEF, true),
);

exchange!(server_file02,
    r#"alert http any any -> any any (msg:"http server body test"; file_data; pcre:/abc/; content:!"xyz"; distance:0; within:3; sid:1;)"#, &[],
    (Request, INDEX, false),
    (Response, ABCDEF, true),
);

exchange!(server_file04,
    r#"alert http any any -> any any (file_data; content:"abcd"; sid:1;)"#, INLINE_6_3,
    (Request, INDEX, false),
    (Response, b"HTTP/1.0 200 ok\r\nContent-Type: text/html\r\nContent-Length: 6\r\n\r\nab", false),
    (Response, b"cd", true),
    (Response, b"ef", false),
);

exchange!(server_file05,
    r#"alert http any any -> any any (file_data; content:"abcdef"; sid:1;)"#, INLINE_6_3,
    (Request, INDEX, false),
    (Response, b"HTTP/1.0 200 ok\r\nContent-Type: text/html\r\nContent-Length: 6\r\n\r\nab", false),
    (Response, b"cd", false),
    (Response, b"ef", true),
);

exchange!(server_file06,
    r#"alert http any any -> any any (file_data; content:"bcdef"; offset:1; sid:1;)"#, INLINE_6_3,
    (Request, INDEX, false),
    (Response, b"HTTP/1.0 200 ok\r\nContent-Type: text/html\r\nContent-Length: 6\r\n\r\nab", false),
    (Response, b"cd", false),
    (Response, b"ef", true),
);

exchange!(server_file07,
    r#"alert http any any -> any any (file_data; content:"bc"; offset:1; depth:2; sid:1;)"#, INLINE_6_3,
    (Request, INDEX, false),
    (Response, b"HTTP/1.0 200 ok\r\nContent-Type: text/html\r\nContent-Length: 13\r\n\r\nab", false),
    (Response, b"cd", true),
    (Response, b"123456789", false),
);

exchange!(server_file08,
    r#"alert http any any -> any any (file_data; content:"d123456789"; offset:3; sid:1;)"#, INLINE_6_3,
    (Request, INDEX, false),
    (Response, b"HTTP/1.0 200 ok\r\nContent-Type: text/html\r\nContent-Length: 14\r\n\r\nab", false),
    (Response, b"cd", false),
    (Response, b"1234567890", true),
);

exchange!(server_file09,
    r#"alert http any any -> any any (file_data; content:"abcd12"; depth:6; sid:1;)"#, INLINE_6_3,
    (Request, INDEX, false),
    (Response, b"HTTP/1.0 200 ok\r\nContent-Type: text/html\r\nContent-Length: 13\r\n\r\nab", false),
    (Response, b"cd", false),
    (Response, b"123456789", true),
);

exchange!(server_file10,
    r#"alert http any any -> any any (file_data; content:"abc"; depth:3; sid:1;)"#, INLINE_6_3,
    (Request, INDEX, false),
    (Response, b"HTTP/1.0 200 ok\r\nContent-Type: text/html\r\nContent-Length: 5\r\n\r\nab", false),
    (Response, b"c", true),
    (Response, b"de", false),
);

exchange!(server_file11,
    r#"alert http any any -> any any (file_data; content:"bcde"; offset:1; depth:4; sid:1;)"#, INLINE_6_3,
    (Request, INDEX, false),
    (Response, b"HTTP/1.0 200 ok\r\nContent-Type: text/html\r\nContent-Length: 5\r\n\r\nab", false),
    (Response, b"c", false),
    (Response, b"de", true),
);

exchange!(server_file12,
    r#"alert http any any -> any any (file_data; content:"abcd"; sid:1;)"#, INLINE_6_3,
    (Request, INDEX, false),
    (Response, b"HTTP/1.0 200 ok\r\nContent-Type: text/html\r\nContent-Length: 13\r\n\r\na", false),
    (Response, b"b", false),
    (Response, b"c", false),
    (Response, b"d", true),
    (Response, b"efghijklm", false),
);

exchange!(server_file13,
    r#"alert http any any -> any any (file_data; content:"abcdefghijklm"; sid:1;)"#, INLINE_9_12,
    (Request, INDEX, false),
    (Response, b"HTTP/1.0 200 ok\r\nContent-Type: text/html\r\nContent-Length: 13\r\n\r\na", false),
    (Response, b"b", false),
    (Response, b"c", false),
    (Response, b"d", false),
    (Response, b"efghijklm", true),
);

exchange!(server_file14,
    r#"alert http any any -> any any (file_data; content:"890abcdefghi"; sid:1;)"#, INLINE_9_12,
    (Request, INDEX, false),
    (Response, b"HTTP/1.0 200 ok\r\nContent-Type: text/html\r\nContent-Length: 20\r\n\r\n1234567890", false),
    (Response, b"abcdefghi", true),
);

exchange!(server_file15,
    r#"alert http any any -> any any (file_data; content:"7890ab"; depth:6; sid:1;)"#, INLINE_9_12,
    (Request, INDEX, false),
    (Response, b"HTTP/1.0 200 ok\r\nContent-Type: text/html\r\nContent-Length: 20\r\n\r\n1234567890", false),
    (Response, b"abcdefghi", false),
);

exchange!(server_file16,
    r#"alert http any any -> any any (file_data; content:"aabb"; depth:4; sid:1;)"#, INLINE_9_12,
    (Request, INDEX, false),
    (Response, b"HTTP/1.0 200 ok\r\nContent-Type: text/html\r\nContent-Length: 20\r\n\r\naaaab", false),
    (Response, b"bbbbc", false),
    (Response, b"ccccd", false),
    (Response, b"dddde", false),
);

exchange!(server_file17,
    r#"alert http any any -> any any (file_data; content:"bbbc"; depth:4; sid:1;)"#, INLINE_8_4,
    (Request, INDEX, false),
    (Response, b"HTTP/1.0 200 ok\r\nContent-Type: text/html\r\nContent-Length: 20\r\n\r\naaaab", false),
    (Response, b"bbbbc", false),
    (Response, b"ccccd", false),
    (Response, b"dddde", false),
);

exchange!(server_file18,
    r#"alert http any any -> any any (file_data; content:"bccd"; depth:4; sid:1;)"#, INLINE_8_4,
    (Request, INDEX, false),
    (Response, b"HTTP/1.0 200 ok\r\nContent-Type: text/html\r\nContent-Length: 20\r\n\r\naaaab", false),
    (Response, b"bbbbc", false),
    (Response, b"ccccd", false),
    (Response, b"dddde", false),
);

exchange!(server_file19,
    r#"alert tcp any any -> any any (flow:established,from_server; file_data; content:"FWS"; sid:1;)"#, FLASH_BOTH,
    (Request, GET_FLASH, false),
    (Response, SWF_LZMA, true),
);

exchange!(server_file20,
    r#"alert tcp any any -> any any (flow:established,from_server; file_data; content:"CWS"; sid:1;)"#, FLASH_OFF,
    (Request, GET_FLASH, false),
    (Response, SWF_DEFLATE, true),
);

exchange!(server_file21,
    r#"alert tcp any any -> any any (flow:established,from_server; file_data; content:"FWS"; sid:1;)"#, FLASH_DEFLATE,
    (Request, GET_FLASH, false),
    (Response, SWF_DEFLATE, true),
);

exchange!(server_file22,
    r#"alert tcp any any -> any any (flow:established,from_server; file_data; content:"CWS"; sid:1;)"#, FLASH_LZMA,
    (Request, GET_FLASH, false),
    (Response, SWF_DEFLATE, true),
);

exchange!(server_file23,
    r#"alert tcp any any -> any any (flow:established,from_server; file_data; content:"CWS"; sid:1;)"#, FLASH_BOTH,
    (Request, GET_FLASH, false),
    (Response, b"HTTP/1.1 200ok\r\nContent-Length: 80\r\nContent-Type: application/x-shockwave-flash\r\n\r\nCWS\x01\xcbl\x00\x00x\xda\xad\xbd\x07\x98UU\x9e\xee\xbdO\xd8\xb5N\x15\xc1\xc2\x80(\x86\xd2.Z\xdbF\xd998\xddN\x1b\xa8V[\xc5k\xe8v\xfa\x0e\xc2\x8ePvQ\xc5T\x15\x88s\xc3\xd0\x889\x81\x98c\x91\x93\x8a\x82\x89`\x00\xcc\xb1\x00\x01s\xce9", true),
);

exchange!(server_file24,
    r#"alert tcp any any -> any any (flow:established,from_server; file_data; content:"FWS"; sid:1;)"#, FLASH_BOTH,
    (Request, GET_FLASH, false),
    (Response, SWF_LZMA, true),
);

exchange!(server_file25,
    r#"alert tcp any any -> any any (flow:established,from_server; file_data; content:"ZWS"; sid:1;)"#, FLASH_OFF,
    (Request, GET_FLASH, false),
    (Response, SWF_LZMA, true),
);

exchange!(server_file26,
    r#"alert tcp any any -> any any (flow:established,from_server; file_data; content:"FWS"; sid:1;)"#, FLASH_LZMA,
    (Request, GET_FLASH, false),
    (Response, SWF_LZMA, true),
);

exchange!(server_file27,
    r#"alert tcp any any -> any any (flow:established,from_server; file_data; content:"ZWS"; sid:1;)"#, FLASH_DEFLATE,
    (Request, GET_FLASH, false),
    (Response, b"HTTP/1.1 200ok\r\nContent-Length: 80\r\nContent-Type: application/octet-stream\r\n\r\nZWS\x17\\$\x00\x00\xb7!\x00\x00]\x00\x00 \x00\x00;\xff\xfc\x8e\x19\xfa\xdf\xe7f\x08\xa0=>\x85\x19\xfa\xdf\xe7f\x08\xa0=>\x85\xf5uo\xd0~a5\x1b\x1a\x8b\x16M\xdf\x052\xfe\xa4LFI\xb7{ku\xf9+\\7)\x0b\x917\x017\x0e\xe9\xf2\xe1", true),
);

exchange!(server_file28,
    r#"alert tcp any any -> any any (flow:established,from_server; file_data; content:"ZWS"; sid:1;)"#, FLASH_BOTH,
    (Request, GET_FLASH, false),
    (Response, b"HTTP/1.1 200ok\r\nContent-Length: 80\r\nContent-Type: application/octet-stream\r\n\r\nZWS\x01\\$\x00\x00\xb7!\x00\x00]\x00\x00 \x00\x00;\xff\xfc\x8e\x19\xfa\xdf\xe7f\x08\xa0=>\x85\x19\xfa\xdf\xe7f\x08\xa0=>\x85\xf5uo\xd0~a5\x1b\x1a\x8b\x16M\xdf\x052\xfe\xa4LFI\xb7{ku\xf9+\\7)\x0b\x917\x017\x0e\xe9\xf2\xe1", true),
);

exchange!(server_file29,
    r#"alert tcp any any -> any any (flow:established,from_server; file_data; content:"FWS"; sid:1;)"#, FLASH_LIMIT,
    (Request, GET_FLASH, false),
    (Response, SWF_DEFLATE, true),
);

exchange!(method01,
    r#"alert http any any -> any any (content:"GET"; http_method; sid:1;)"#, &[],
    (Request, b"GET /index.html HTTP/1.1\r\nHost: www.openinfosecfoundation.org\r\n\r\n", true),
);

exchange!(method02,
    r#"alert http any any -> any any (content:"CO"; depth:4; http_method; sid:1;)"#, &[],
    (Request, CONNECT, true),
);

exchange!(method03,
    r#"alert http any any -> any any (content:!"ECT";  depth:4; http_method; sid:1;)"#, &[],
    (Request, CONNECT, true),
);

exchange!(method04,
    r#"alert http any any -> any any (content:"ECT";  depth:4; http_method; sid:1;)"#, &[],
    (Request, CONNECT, false),
);

exchange!(method05,
    r#"alert http any any -> any any (content:!"CON";  depth:4; http_method; sid:1;)"#, &[],
    (Request, CONNECT, false),
);

exchange!(method06,
    r#"alert http any any -> any any (content:"ECT"; offset:3; http_method; sid:1;)"#, &[],
    (Request, CONNECT, true),
);

exchange!(method07,
    r#"alert http any any -> any any (content:!"CO"; offset:3; http_method; sid:1;)"#, &[],
    (Request, CONNECT, true),
);

exchange!(method08,
    r#"alert http any any -> any any (content:!"ECT"; offset:3; http_method; sid:1;)"#, &[],
    (Request, CONNECT, false),
);

exchange!(method09,
    r#"alert http any any -> any any (content:"CON"; offset:3; http_method; sid:1;)"#, &[],
    (Request, CONNECT, false),
);

exchange!(method10,
    r#"alert http any any -> any any (content:"CO"; http_method; content:"EC"; within:4; http_method;  sid:1;)"#, &[],
    (Request, CONNECT, true),
);

exchange!(method11,
    r#"alert http any any -> any any (content:"CO"; http_method; content:!"EC"; within:3; http_method;  sid:1;)"#, &[],
    (Request, CONNECT, true),
);

exchange!(method12,
    r#"alert http any any -> any any (content:"CO"; http_method; content:"EC"; within:3; http_method;  sid:1;)"#, &[],
    (Request, CONNECT, false),
);

exchange!(method13,
    r#"alert http any any -> any any (content:"CO"; http_method; content:!"EC"; within:4; http_method;  sid:1;)"#, &[],
    (Request, CONNECT, false),
);

exchange!(method14,
    r#"alert http any any -> any any (content:"CO"; http_method; content:"EC"; distance:2; http_method;  sid:1;)"#, &[],
    (Request, CONNECT, true),
);

exchange!(method15,
    r#"alert http any any -> any any (content:"CO"; http_method; content:!"EC"; distance:3; http_method;  sid:1;)"#, &[],
    (Request, CONNECT, true),
);

exchange!(method16,
    r#"alert http any any -> any any (content:"CO"; http_method; content:"EC"; distance:3; http_method; sid:1;)"#, &[],
    (Request, CONNECT, false),
);

exchange!(method17,
    r#"alert http any any -> any any (content:"CO"; http_method; content:!"EC"; distance:2; http_method;  sid:1;)"#, &[],
    (Request, CONNECT, false),
);

request!(host06_content, b"GET /index.html HTTP/1.0\r\nUser-Agent: www.openinfosecfoundation.org\r\nHost: This is dummy message body\r\nContent-Type: text/html\r\n\r\n",
    r#"alert http any any -> any any (msg:"http host test"; content:"message"; http_host; sid:1;)"#, true);

request!(host11_content, b"GET /index.html HTTP/1.0\r\nUser-Agent: www.openinfosecfoundation.org\r\nHost: This is dummy message body\r\nContent-Type: text/html\r\n\r\n",
    r#"alert http any any -> any any (msg:"http host test"; content:!"message"; http_host; sid:1;)"#, false);

request!(host12_content, b"GET /index.html HTTP/1.0\r\nUser-Agent: www.openinfosecfoundation.org\r\nHost: This is dummy body\r\n\r\n",
    r#"alert http any any -> any any (msg:"http host test"; content:!"message"; http_host; sid:1;)"#, true);

request!(host13_content, b"GET /index.html HTTP/1.0\r\nUser-Agent: www.openinfosecfoundation.org\r\nHost: longbufferabcdefghijklmnopqrstuvwxyz0123456789bufferend\r\nContent-Type: text/html\r\n\r\n",
    r#"alert http any any -> any any (msg:"http host test"; content:"abcdefghijklmnopqrstuvwxyz0123456789"; http_host; sid:1;)"#, true);

request!(raw_host06_content, b"GET /index.html HTTP/1.0\r\nUser-Agent: www.openinfosecfoundation.org\r\nHost: This is dummy message body\r\nContent-Type: text/html\r\n\r\n",
    r#"alert http any any -> any any (msg:"http host test"; content:"message"; http_raw_host;  sid:1;)"#, true);

request!(raw_host11_content, b"GET /index.html HTTP/1.0\r\nUser-Agent: www.openinfosecfoundation.org\r\nHost: This is dummy message body\r\nContent-Type: text/html\r\n\r\n",
    r#"alert http any any -> any any (msg:"http host test"; content:!"message"; http_raw_host;  sid:1;)"#, false);

request!(raw_host12_content, b"GET /index.html HTTP/1.0\r\nUser-Agent: www.openinfosecfoundation.org\r\nHost: This is dummy body\r\n\r\n",
    r#"alert http any any -> any any (msg:"http host test"; content:!"message"; http_raw_host;  sid:1;)"#, true);

request!(raw_host13_content, b"GET /index.html HTTP/1.0\r\nUser-Agent: www.openinfosecfoundation.org\r\nHost: longbufferabcdefghijklmnopqrstuvwxyz0123456789bufferend\r\nContent-Type: text/html\r\n\r\n",
    r#"alert http any any -> any any (msg:"http host test"; content:"abcdefghijklmnopqrstuvwxyz0123456789"; http_raw_host;  sid:1;)"#, true);

// Per-transaction body checks from src/detect-pcre.c. The final
// delivery includes both headers and the complete second body.
fn pcre_chunks(first: &[u8], rules: &[&str]) -> State {
    inspect(rules, &[
        (Request, first, if rules.is_empty() { &[] } else { &[(1, false)] }),
        (Request, b"User-Agent: Mozilla/1.0\r\nContent-Length: 10\r\n", if rules.is_empty() { &[] } else { &[(1, false)] }),
        (Request, b"Cookie: dummy\r\n\r\n", if rules.is_empty() { &[] } else { &[(1, false)] }),
        (Request, b"Body one!!", if rules.is_empty() { &[] } else { &[(1, true)] }),
        (Request, b"GET /?var=val HTTP/1.1\r\n", if rules.is_empty() { &[] } else { &[(1, false)] }),
        (Request, b"User-Agent: Firefox/1.0\r\n", if rules.is_empty() { &[] } else { &[(1, false), (2, false)] }),
        (Request, b"Cookie: dummy2\r\nContent-Length: 10\r\n\r\nBody two!!", if rules.is_empty() { &[] } else { &[(2, true)] }),
    ], &[])
}

const PCRE_RULES: &[&str] = &[
    r#"alert tcp any any -> any any (content:"POST"; http_method; content:"Mozilla"; http_header; content:"dummy"; http_cookie; pcre:"/one/P"; sid:1; rev:1;)"#,
    r#"alert tcp any any -> any any (content:"GET"; http_method; content:"Firefox"; http_header; content:"dummy2"; http_cookie; pcre:"/two/P"; sid:2; rev:1;)"#,
];

fn verify_chunks(state: State) {
    assert_eq!(state.parser.count(), 2);
    assert_eq!(state.parser.get(0).unwrap().body(false), b"Body one!!");
    assert_eq!(state.parser.get(1).unwrap().body(false), b"Body two!!");
}

#[test]
fn pcre_chunks01() {
    verify_chunks(pcre_chunks(b"GET / HTTP/1.1\r\n", &[]));
}

#[test]
fn pcre_chunks02() {
    verify_chunks(pcre_chunks(b"POST / HTTP/1.1\r\n", PCRE_RULES));
}

#[test]
fn pcre_chunks03() {
    let state = pcre_chunks(b"POST / HTTP/1.1\r\n", PCRE_RULES);
    assert_eq!(state.parser.count(), 2);
}
