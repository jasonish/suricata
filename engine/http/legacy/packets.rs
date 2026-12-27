//! HTTP request, response and split-header tests with per-packet assertions.
use super::{inspect, Request, Response, ResponseEof, ABCDEF, INDEX};

macro_rules! packets {
    ($test:ident, [$($sig:expr),+], $(($side:expr, $data:expr, $checks:expr)),+ $(,)?) => {
        #[test]
        fn $test() {
            inspect(&[$($sig),+], &[$(($side, $data, $checks)),+], &[]);
        }
    };
}

const LONG_HOST: &[u8] = b"GET /index.html HTTP/1.0\r\nHost: www.onetwothreefourfivesixseven.org\r\n\r\n";
const HEADER_START: &[u8] = b"GET /index.html HTTP/1.0\r\nHost: This_is_dummy_body1";
const HEADER_END: &[u8] = b"This_is_dummy_message_body2\r\n\r\n";
const COOKIE: &[u8] = b"CONNECT /index.html HTTP/1.0\r\nCookie: CONNECT\r\nHost: www.onetwothreefourfivesixseven.org\r\n\r\n";
const LONG_STATUS: &[u8] = b"HTTP/1.0 200123 abcdef\r\nContent-Type: text/html\r\nContent-Length: 6\r\n\r\nabcdef";
const STATUS: &[u8] = b"HTTP/1.0 200 abcdef\r\nContent-Type: text/html\r\nContent-Length: 6\r\n\r\nabcdef";
const POST: &[u8] = b"POST / HTTP/1.0\r\nUser-Agent: Mozilla/1.0\r\n\r\n";
const INDEX_BODY: &[u8] = b"GET /index.html HTTP/1.0\r\nHost: www.openinfosecfoundation.org\r\nUser-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) Gecko/20091221 Firefox/3.5.7\r\nContent-Type: text/html\r\nContent-Length: 26\r\n\r\nThis is dummy message body\r\n";
const OK: &[u8] = b"HTTP/1.0 200 OK\r\n\r\n";
const POST_LINE: &[u8] = b"POST / HTTP/1.1\r\n";
const GET_LINE: &[u8] = b"GET /?var=val HTTP/1.1\r\n";
const PARTIAL_HEADER: &[u8] = b"GET /index.html HTTP/1.0\r\nHost: www.openinfosecfoundation.org\r\nUser-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) Gecko/20091221 Firefox/3.5.7\r\n";
const SECOND_BODY: &[u8] = b"This is dummy message body2";
const MOZILLA: &[u8] = b"GET /index1.html HTTP/1.1\r\nUser-Agent: Mozilla/1.0\r\nHost: www.openinfosecfoundation.org\r\nConnection: keep-alive\r\nCookie: dummy1\r\n\r\n";
const RESPONSE_ONE: &[u8] = b"HTTP/1.1 200 ok\r\nContent-Type: text/html\r\nContent-Length: 3\r\n\r\none";
const FIREFOX: &[u8] = b"GET /index2.html HTTP/1.1\r\nUser-Agent: Firefox/1.0\r\nHost: www.openinfosecfoundation.org\r\nConnection: keep-alive\r\nCookie: dummy2\r\n\r\n";
const RESPONSE_TWO: &[u8] = b"HTTP/1.1 200 ok\r\nContent-Type: text/html\r\nContent-Length: 3\r\n\r\ntwo";
const REQUEST_START: &[u8] = b"This is dummy message body2\r\nContent-Type: text/html\r\nContent-Length: 46\r\n\r\nThis is dummy bodY1";

packets!(header06, [
        r#"alert http any any -> any any (msg:"http header test"; content:"Content-Type: text/html"; http_header; sid:1;)"#
    ],
    (Request, INDEX_BODY, &[(1, true)]),
);

packets!(header07, [
        r#"alert http any any -> any any (msg:"http header test"; content:"Mozilla"; http_header; sid:1;)"#
    ],
    (Request, b"GET /index.html HTTP/1.0\r\nHost: www.openinfosecfoundation.org\r\nUser-Agent: Mozi", &[(1, false)]),
    (Request, b"lla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) Gecko/20091221 Firefox/3.5.7\r\nContent-Type: text/html\r\nContent-Length: 67\r\n\r\nThis is dummy message body1", &[(1, true)]),
);

packets!(header08, [
        r#"alert http any any -> any any (msg:"http header test"; content:"Gecko/20091221 Firefox/3.5.7"; http_header; sid:1;)"#
    ],
    (Request, b"GET /index.html HTTP/1.0\r\nHost: www.openinfosecfoundation.org\r\n", &[(1, false)]),
    (Request, b"User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) Gecko/20091221 Firefox/3.5.7\r\nContent-Type: text/html\r\nContent-Length: 67\r\n\r\n", &[(1, true)]),
);

packets!(header09, [
        r#"alert http any any -> any any (msg:"http header test"; content:"Firefox/3.5.7|0D 0A|Content"; http_header; sid:1;)"#
    ],
    (Request, PARTIAL_HEADER, &[(1, false)]),
    (Request, b"Content-Type: text/html\r\nContent-Length: 67\r\n\r\nThis is dummy body\r\n", &[(1, true)]),
);

packets!(header10, [
        r#"alert http any any -> any any (msg:"http header test"; content:"firefox/3.5.7|0D 0A|content"; nocase; http_header;sid:1;)"#
    ],
    (Request, PARTIAL_HEADER, &[(1, false)]),
    (Request, b"Content-Type: text/html\r\nContent-Length: 67\r\n\r\nThis is dummy body", &[(1, true)]),
);

packets!(header11, [
        r#"alert http any any -> any any (msg:"http header test"; content:!"lalalalala"; http_header; sid:1;)"#
    ],
    (Request, INDEX_BODY, &[(1, true)]),
);

packets!(header12, [
        r#"alert http any any -> any any (msg:"http header test"; content:!"User-Agent: Mozilla/5.0 "; http_header; sid:1;)"#
    ],
    (Request, INDEX_BODY, &[(1, false)]),
);

packets!(header13, [
        r#"alert http any any -> any any (msg:"http header test"; content:"Host: www.openinfosecfoundation.org"; http_header; sid:1;)"#
    ],
    (Request, b"GET /index.html HTTP/1.0\r\nHost: www.openinfosecfoundation.org\r\nUser-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) Gecko/20091221 Firefox/3.5.7\r\nContent-Type: text/html\r\nContent-Length: 100\r\n\r\nlongbufferabcdefghijklmnopqrstuvwxyz0123456789bufferend\r\n", &[(1, true)]),
);

packets!(header28, [
        "alert http any any -> any any (app-layer-event:http.host_header_ambiguous; sid:1;)"
    ],
    (Request, b"POST http://xxx.intranet.local:8000/xxx HTTP/1.1\r\nUser-Agent: Mozilla/4.0 (Windows XP 5.1) Java/1.6.0_29\r\nHost: xxx.intranet.local:8000\r\n\r\n", &[(1, false)]),
);

packets!(header29, [
        "alert http any any -> any any (app-layer-event:http.host_header_ambiguous; sid:1;)"
    ],
    (Request, b"POST http://xxx.intranet.local:8001/xxx HTTP/1.1\r\nUser-Agent: Mozilla/4.0 (Windows XP 5.1) Java/1.6.0_29\r\nHost: xxx.intranet.local:8000\r\n\r\n", &[(1, true)]),
);

packets!(header30, [
        "alert http any any -> any any (app-layer-event:http.host_header_ambiguous; sid:1;)"
    ],
    (Request, b"POST http://xxx.intranet.local:8000/xxx HTTP/1.1\r\nUser-Agent: Mozilla/4.0 (Windows XP 5.1) Java/1.6.0_29\r\nHost: xyz.intranet.local:8000\r\n\r\n", &[(1, true)]),
);

packets!(engine_header01, [
        r#"alert http any any -> any any (msg:"http header test"; content:"one"; http_header; sid:1;)"#
    ],
    (Request, LONG_HOST, &[(1, true)]),
);

packets!(engine_header02, [
        r#"alert http any any -> any any (msg:"http header test"; content:"one"; depth:15; http_header; sid:1;)"#
    ],
    (Request, LONG_HOST, &[(1, true)]),
);

packets!(engine_header03, [
        r#"alert http any any -> any any (msg:"http header test"; content:!"one"; depth:5; http_header; sid:1;)"#
    ],
    (Request, LONG_HOST, &[(1, true)]),
);

packets!(engine_header04, [
        r#"alert http any any -> any any (msg:"http header test"; content:"one"; depth:5; http_header; sid:1;)"#
    ],
    (Request, LONG_HOST, &[(1, false)]),
);

packets!(engine_header05, [
        r#"alert http any any -> any any (msg:"http header test"; content:!"one"; depth:15; http_header; sid:1;)"#
    ],
    (Request, LONG_HOST, &[(1, false)]),
);

packets!(engine_header06, [
        r#"alert http any any -> any any (msg:"http header test"; content:"one"; offset:10; http_header; sid:1;)"#
    ],
    (Request, LONG_HOST, &[(1, true)]),
);

packets!(engine_header07, [
        r#"alert http any any -> any any (msg:"http header test"; content:!"one"; offset:15; http_header; sid:1;)"#
    ],
    (Request, LONG_HOST, &[(1, true)]),
);

packets!(engine_header08, [
        r#"alert http any any -> any any (msg:"http header test"; content:"one"; offset:15; http_header; sid:1;)"#
    ],
    (Request, LONG_HOST, &[(1, false)]),
);

packets!(engine_header09, [
        r#"alert http any any -> any any (msg:"http header test"; content:!"one"; offset:10; http_header; sid:1;)"#
    ],
    (Request, LONG_HOST, &[(1, false)]),
);

packets!(engine_header10, [
        r#"alert http any any -> any any (msg:"http header test"; content:"one"; http_header; content:"three"; http_header; within:10; sid:1;)"#
    ],
    (Request, LONG_HOST, &[(1, true)]),
);

packets!(engine_header11, [
        r#"alert http any any -> any any (msg:"http header test"; content:"one"; http_header; content:!"three"; http_header; within:5; sid:1;)"#
    ],
    (Request, LONG_HOST, &[(1, true)]),
);

packets!(engine_header12, [
        r#"alert http any any -> any any (msg:"http header test"; content:"one"; http_header; content:!"three"; http_header; within:10; sid:1;)"#
    ],
    (Request, LONG_HOST, &[(1, false)]),
);

packets!(engine_header13, [
        r#"alert http any any -> any any (msg:"http header test"; content:"one"; http_header; content:"three"; http_header; within:5; sid:1;)"#
    ],
    (Request, LONG_HOST, &[(1, false)]),
);

packets!(engine_header14, [
        r#"alert http any any -> any any (msg:"http header test"; content:"one"; http_header; content:"five"; http_header; distance:7; sid:1;)"#
    ],
    (Request, LONG_HOST, &[(1, true)]),
);

packets!(engine_header15, [
        r#"alert http any any -> any any (msg:"http header test"; content:"one"; http_header; content:!"five"; http_header; distance:15; sid:1;)"#
    ],
    (Request, LONG_HOST, &[(1, true)]),
);

packets!(engine_header16, [
        r#"alert http any any -> any any (msg:"http header test"; content:"one"; http_header; content:!"five"; http_header; distance:7; sid:1;)"#
    ],
    (Request, LONG_HOST, &[(1, false)]),
);

packets!(engine_header17, [
        r#"alert http any any -> any any (msg:"http header test"; content:"one"; http_header; content:"five"; http_header; distance:15; sid:1;)"#
    ],
    (Request, LONG_HOST, &[(1, false)]),
);

packets!(engine_header20, [
        r#"alert http any any -> any any (msg:"http client body test"; pcre:/body1/H; content:!"dummy"; http_header; within:7; sid:1;)"#
    ],
    (Request, HEADER_START, &[(1, false)]),
    (Request, HEADER_END, &[(1, true)]),
);

packets!(engine_header21, [
        r#"alert http any any -> any any (msg:"http client body test"; pcre:/body1/H; content:!"dummy"; within:7; http_header; sid:1;)"#
    ],
    (Request, HEADER_START, &[(1, false)]),
    (Request, HEADER_END, &[(1, true)]),
);

packets!(engine_header22, [
        r#"alert http any any -> any any (msg:"http client body test"; pcre:/body1/H; content:!"dummy"; distance:3; http_header; sid:1;)"#
    ],
    (Request, HEADER_START, &[(1, false)]),
    (Request, HEADER_END, &[(1, false)]),
);

packets!(engine_header23, [
        r#"alert http any any -> any any (msg:"http client body test"; pcre:/body1/H; content:!"dummy"; distance:13; http_header; sid:1;)"#
    ],
    (Request, HEADER_START, &[(1, false)]),
    (Request, HEADER_END, &[(1, true)]),
);

packets!(engine_header24, [
        r#"alert http any any -> any any (msg:"http client body test"; pcre:/body1/H; content:"dummy"; within:15; http_header; sid:1;)"#
    ],
    (Request, HEADER_START, &[(1, false)]),
    (Request, HEADER_END, &[(1, true)]),
);

packets!(engine_header25, [
        r#"alert http any any -> any any (msg:"http client body test"; pcre:/body1/H; content:"dummy"; within:10; http_header; sid:1;)"#
    ],
    (Request, HEADER_START, &[(1, false)]),
    (Request, HEADER_END, &[(1, false)]),
);

packets!(engine_header26, [
        r#"alert http any any -> any any (msg:"http client body test"; pcre:/body1/H; content:"dummy"; distance:8; http_header; sid:1;)"#
    ],
    (Request, HEADER_START, &[(1, false)]),
    (Request, HEADER_END, &[(1, true)]),
);

packets!(engine_header27, [
        r#"alert http any any -> any any (msg:"http client body test"; pcre:/body1/H; content:"dummy"; distance:14; http_header; sid:1;)"#
    ],
    (Request, HEADER_START, &[(1, false)]),
    (Request, HEADER_END, &[(1, false)]),
);

packets!(engine_header28, [
        r#"alert http any any -> any any (msg:"http header test"; content:"Content-Length: 6"; http_header; sid:1;)"#
    ],
    (Request, INDEX, &[(1, false)]),
    (Response, ABCDEF, &[(1, true)]),
);

packets!(engine_header29, [
        r#"alert http any any -> any any (msg:"http header test"; content:"Content-Length: 7"; http_header; sid:1;)"#
    ],
    (Request, INDEX, &[(1, false)]),
    (Response, ABCDEF, &[(1, false)]),
);

packets!(engine_header30, [
        r#"alert http any any -> any any (msg:"http header test"; content:"dummycookieset"; http_header; sid:1;)"#
    ],
    (Request, INDEX, &[(1, false)]),
    (Response, b"HTTP/1.0 200 ok\r\nSet-Cookie: dummycookieset\r\nContent-Type: text/html\r\nContent-Length: 6\r\n\r\nabcdef", &[(1, false)]),
);

packets!(engine_header31, [
        r#"alert http any any -> any any (content:"Accept|3a|"; http_header; content:!"Cookie|3a|"; http_header; content:"Crazy6|3a|"; http_header; content:"SixZix|3a|"; http_header; sid:1;)"#
    ],
    (Request, b"GET /index.html HTTP/1.0\r\nAccept: blah\r\nCookie: blah\r\nCrazy6: blah\r\nSixZix: blah\r\n\r\n", &[(1, true)]),
);

packets!(engine_header32, [
        r#"alert http any any -> any any (content:"Dummy"; http_header; sid:1;)"#
    ],
    (Request, b"GET /index.html HTTP/1.0\r\nhost: boom\r\nTransfer-Encoding: chunked\r\n\r\n13\r\nThis is dummy body1\r\n0\r\nDummy-Header: kaboom\r\n\r\n", &[(1, true)]),
);

packets!(engine_header33, [
        r#"alert http any any -> any any (content:"Dummy"; http_header; sid:1;)"#
    ],
    (Request, b"GET /index.html HTTP/1.0\r\nhost: boom\r\nTransfer-Encoding: chunked\r\n\r\n13\r\nThis is dummy body1\r\n0\r\n", &[(1, false)]),
    (Request, b"Dummy-Header: kaboom\r\n\r\n", &[(1, true)]),
);

packets!(engine_header34, [
        r#"alert http any any -> any any (content:"Dummy"; http_header; content:"Header2"; http_header; within:8; sid:1;)"#
    ],
    (Request, b"GET /index.html HTTP/1.0\r\nhost: boom\r\nDummy-Header1: blah\r\nTransfer-Encoding: chunked\r\n\r\n", &[(1, false)]),
    (Request, b"13\r\nThis is dummy body1\r\n0\r\n", &[(1, false)]),
    (Request, b"Dummy-Header2: kaboom\r\n\r\n", &[(1, true)]),
);

packets!(engine_header35, [
        r#"alert http any any -> any any (content:"Dummy"; http_header; fast_pattern; content:"Header2"; http_header; within:8; sid:1;)"#
    ],
    (Request, b"GET /index.html HTTP/1.0\r\nhost: boom\r\nDummy-Header1: blah\r\nTransfer-Encoding: chunked\r\n\r\n", &[(1, false)]),
    (Request, b"13\r\nThis is dummy body1\r\n0\r\n", &[(1, false)]),
    (Request, b"Dummy-Header2: kaboom\r\n\r\n", &[(1, true)]),
);

packets!(cookie_sig01, [
        r#"alert http any any -> any any (msg:"HTTP cookie"; content:"me"; http_cookie; sid:1;)"#,
        r#"alert http any any -> any any (msg:"HTTP cookie"; content:"go"; http_cookie; sid:2;)"#
    ],
    (Request, b"POST / HTTP/1.0\r\nUser-Agent: Mozilla/1.0\r\nCookie: hellocatchme\r\n\r\n", &[(1, true), (2, false)]),
);

packets!(cookie_sig02, [
        r#"alert http any any -> any any (msg:"HTTP cookie"; content:"me"; http_cookie; sid:1;)"#
    ],
    (Request, POST, &[(1, false)]),
);

packets!(cookie_sig03, [
        r#"alert http any any -> any any (msg:"HTTP cookie"; content:"boo"; http_cookie; sid:1;)"#
    ],
    (Request, b"POST / HTTP/1.0\r\nUser-Agent: Mozilla/1.0\r\nCookie: dummy\r\n\r\n", &[(1, false)]),
);

packets!(cookie_sig04, [
        r#"alert http any any -> any any (msg:"HTTP cookie"; content:!"boo"; http_cookie; sid:1;)"#
    ],
    (Request, b"POST / HTTP/1.0\r\nUser-Agent: Mozilla/1.0\r\nCookie: dummy\r\n\r\n", &[(1, true)]),
);

packets!(cookie_sig05, [
        r#"alert http any any -> any any (msg:"HTTP cookie"; content:"dummy"; nocase; http_cookie; sid:1;)"#
    ],
    (Request, b"POST / HTTP/1.0\r\nUser-Agent: Mozilla/1.0\r\nCookie: DuMmY\r\n\r\n", &[(1, true)]),
);

packets!(cookie_sig06, [
        r#"alert http any any -> any any (msg:"HTTP cookie"; content:"dummy"; http_cookie; nocase; sid:1;)"#
    ],
    (Request, b"POST / HTTP/1.0\r\nUser-Agent: Mozilla/1.0\r\nCookie: DuMmY\r\n\r\n", &[(1, true)]),
);

packets!(cookie_sig07, [
        r#"alert http any any -> any any (msg:"HTTP cookie"; content:!"dummy"; http_cookie; sid:1;)"#
    ],
    (Request, b"POST / HTTP/1.0\r\nUser-Agent: Mozilla/1.0\r\nCookie: dummy\r\n\r\n", &[(1, false)]),
);

packets!(cookie_sig08, [
        r#"alert http any any -> any any (flow:to_client; content:"response_user_agent"; http_cookie; sid:1;)"#
    ],
    (Request, b"GET / HTTP/1.1\r\nUser-Agent: Mozilla/1.0\r\n\r\n", &[(1, false)]),
    (Response, b"HTTP/1.1 200 OK\r\nSet-Cookie: response_user_agent\r\n\r\n", &[(1, true)]),
);

packets!(cookie_sig09, [
        r#"alert http any any -> any any (flow:to_server; content:"request_user_agent"; http_cookie; sid:1;)"#,
        r#"alert http any any -> any any (flow:to_client; content:"response_user_agent"; http_cookie; sid:2;)"#
    ],
    (Request, b"GET / HTTP/1.1\r\nCookie: request_user_agent\r\nUser-Agent: Mozilla/1.0\r\n\r\n", &[(1, true), (2, false)]),
    (Response, b"HTTP/1.1 200 OK\r\nSet-Cookie: response_user_agent\r\n\r\n", &[(1, false), (2, true)]),
);

packets!(cookie01, [
        r#"alert http any any -> any any (msg:"http header test"; content:"CONNECT"; http_cookie; sid:1;)"#
    ],
    (Request, b"GET /index.html HTTP/1.0\r\nCookie: CONNECT\r\nHost: www.onetwothreefourfivesixseven.org\r\n\r\n", &[(1, true)]),
);

packets!(cookie02, [
        r#"alert http any any -> any any (msg:"http header test"; content:"CO"; depth:4; http_cookie; sid:1;)"#
    ],
    (Request, COOKIE, &[(1, true)]),
);

packets!(cookie03, [
        r#"alert http any any -> any any (msg:"http header test"; content:!"ECT"; depth:4; http_cookie; sid:1;)"#
    ],
    (Request, COOKIE, &[(1, true)]),
);

packets!(cookie04, [
        r#"alert http any any -> any any (msg:"http header test"; content:"ECT"; depth:4; http_cookie; sid:1;)"#
    ],
    (Request, COOKIE, &[(1, false)]),
);

packets!(cookie05, [
        r#"alert http any any -> any any (msg:"http header test"; content:!"CON"; depth:4; http_cookie; sid:1;)"#
    ],
    (Request, COOKIE, &[(1, false)]),
);

packets!(cookie06, [
        r#"alert http any any -> any any (msg:"http header test"; content:"ECT"; offset:3; http_cookie; sid:1;)"#
    ],
    (Request, COOKIE, &[(1, true)]),
);

packets!(cookie07, [
        r#"alert http any any -> any any (msg:"http header test"; content:!"CO"; offset:3; http_cookie; sid:1;)"#
    ],
    (Request, COOKIE, &[(1, true)]),
);

packets!(cookie08, [
        r#"alert http any any -> any any (msg:"http header test"; content:!"ECT"; offset:3; http_cookie; sid:1;)"#
    ],
    (Request, COOKIE, &[(1, false)]),
);

packets!(cookie09, [
        r#"alert http any any -> any any (msg:"http header test"; content:"CON"; offset:3; http_cookie; sid:1;)"#
    ],
    (Request, COOKIE, &[(1, false)]),
);

packets!(cookie10, [
        r#"alert http any any -> any any (msg:"http header test"; content:"CO"; http_cookie; content:"EC"; within:4; http_cookie; sid:1;)"#
    ],
    (Request, COOKIE, &[(1, true)]),
);

packets!(cookie11, [
        r#"alert http any any -> any any (msg:"http header test"; content:"CO"; http_cookie; content:!"EC"; within:3; http_cookie; sid:1;)"#
    ],
    (Request, COOKIE, &[(1, true)]),
);

packets!(cookie12, [
        r#"alert http any any -> any any (msg:"http header test"; content:"CO"; http_cookie; content:"EC"; within:3; http_cookie; sid:1;)"#
    ],
    (Request, COOKIE, &[(1, false)]),
);

packets!(cookie13, [
        r#"alert http any any -> any any (msg:"http header test"; content:"CO"; http_cookie; content:!"EC"; within:4; http_cookie; sid:1;)"#
    ],
    (Request, COOKIE, &[(1, false)]),
);

packets!(cookie14, [
        r#"alert http any any -> any any (msg:"http header test"; content:"CO"; http_cookie; content:"EC"; distance:2; http_cookie; sid:1;)"#
    ],
    (Request, COOKIE, &[(1, true)]),
);

packets!(cookie15, [
        r#"alert http any any -> any any (msg:"http header test"; content:"CO"; http_cookie; content:!"EC"; distance:3; http_cookie; sid:1;)"#
    ],
    (Request, COOKIE, &[(1, true)]),
);

packets!(cookie16, [
        r#"alert http any any -> any any (msg:"http header test"; content:"CO"; http_cookie; content:"EC"; distance:3; http_cookie; sid:1;)"#
    ],
    (Request, COOKIE, &[(1, false)]),
);

packets!(cookie17, [
        r#"alert http any any -> any any (msg:"http header test"; content:"CO"; http_cookie; content:!"EC"; distance:2; http_cookie; sid:1;)"#
    ],
    (Request, COOKIE, &[(1, false)]),
);

packets!(client_data06, [
        r#"alert http any any -> any any (msg:"http client body test"; content:"message"; http_client_body; sid:1;)"#
    ],
    (Request, b"GET /index.html HTTP/1.0\r\nHost: www.openinfosecfoundation.org\r\nUser-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) Gecko/20091221 Firefox/3.5.7\r\nContent-Type: text/html\r\nContent-Length: 26\r\n\r\nThis is dummy message body", &[(1, true)]),
);

packets!(client_data07, [
        r#"alert http any any -> any any (msg:"http client body test"; content:"message"; http_client_body; sid:1;)"#
    ],
    (Request, b"GET /index.html HTTP/1.0\r\nHost: www.openinfosecfoundation.org\r\nUser-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) Gecko/20091221 Firefox/3.5.7\r\nContent-Type: text/html\r\nContent-Length: 54\r\n\r\nThis is dummy message body1", &[(1, false)]),
    (Request, SECOND_BODY, &[(1, true)]),
);

packets!(client_data08, [
        r#"alert http any any -> any any (msg:"http client body test"; content:"message"; http_client_body; sid:1;)"#
    ],
    (Request, b"GET /index.html HTTP/1.0\r\nHost: www.openinfosecfoundation.org\r\nUser-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) Gecko/20091221 Firefox/3.5.7\r\nContent-Type: text/html\r\nContent-Length: 46\r\n\r\nThis is dummy body1", &[(1, false)]),
    (Request, SECOND_BODY, &[(1, true)]),
);

packets!(client_data09, [
        r#"alert http any any -> any any (msg:"http client body test"; content:"body1This"; http_client_body; sid:1;)"#
    ],
    (Request, b"GET /index.html HTTP/1.0\r\nHost: www.openinfosecfoundation.org\r\nUser-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) Gecko/20091221 Firefox/3.5.7\r\nContent-Type: text/html\r\nContent-Length: 46\r\n\r\nThis is dummy body1", &[(1, false)]),
    (Request, SECOND_BODY, &[(1, true)]),
);

packets!(client_data10, [
        r#"alert http any any -> any any (msg:"http client body test"; content:"body1This"; http_client_body; nocase;sid:1;)"#
    ],
    (Request, b"GET /index.html HTTP/1.0\r\nHost: www.openinfosecfoundation.org\r\nUser-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) Gecko/20091221 Firefox/3.5.7\r\nContent-Type: text/html\r\nContent-Length: 46\r\n\r\nThis is dummy bodY1", &[(1, false)]),
    (Request, SECOND_BODY, &[(1, true)]),
);

packets!(client_data11, [
        r#"alert http any any -> any any (msg:"http client body test"; content:!"message1"; http_client_body; sid:1;)"#
    ],
    (Request, b"GET /index.html HTTP/1.0\r\nHost: www.openinfosecfoundation.org\r\nUser-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) Gecko/20091221 Firefox/3.5.7\r\nContent-Type: text/html\r\nContent-Length: 26\r\n\r\nThis is dummy message body", &[(1, true)]),
);

packets!(client_data12, [
        r#"alert http any any -> any any (msg:"http client body test"; content:!"message"; http_client_body; sid:1;)"#
    ],
    (Request, b"GET /index.html HTTP/1.0\r\nHost: www.openinfosecfoundation.org\r\nUser-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) Gecko/20091221 Firefox/3.5.7\r\nContent-Type: text/html\r\nContent-Length: 26\r\n\r\nThis is dummy message body", &[(1, false)]),
);

packets!(client_data13, [
        r#"alert http any any -> any any (msg:"http client body test"; content:"abcdefghijklmnopqrstuvwxyz0123456789"; http_client_body; sid:1;)"#
    ],
    (Request, b"GET /index.html HTTP/1.0\r\nHost: www.openinfosecfoundation.org\r\nUser-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) Gecko/20091221 Firefox/3.5.7\r\nContent-Type: text/html\r\nContent-Length: 55\r\n\r\nlongbufferabcdefghijklmnopqrstuvwxyz0123456789bufferend", &[(1, true)]),
);

packets!(client_data14, [
        r#"alert tcp any any -> any any (content:"POST"; http_method; content:"Mozilla"; http_header; content:"dummy"; http_cookie; content:"one"; http_client_body; sid:1; rev:1;)"#,
        r#"alert tcp any any -> any any (content:"GET"; http_method; content:"Firefox"; http_header; content:"dummy2"; http_cookie; content:"two"; http_client_body; sid:2; rev:1;)"#
    ],
    (Request, POST_LINE, &[(1, false)]),
    (Request, b"User-Agent: Mozilla/1.0\r\nContent-Length: 10\r\n", &[(1, false)]),
    (Request, b"Cookie: dummy\r\n\r\n", &[(1, false)]),
    (Request, b"Body one!!", &[(1, true)]),
    (Request, GET_LINE, &[(1, false)]),
    (Request, b"User-Agent: Firefox/1.0\r\n", &[(1, false), (2, false)]),
    (Request, b"Cookie: dummy2\r\nContent-Length: 10\r\n\r\nBody two!!", &[(2, true)]),
);

packets!(client_data15, [
        r#"alert tcp any any -> any any (content:"POST"; http_method; content:"Mozilla"; http_header; content:"dummy"; http_cookie; content:"one"; http_client_body; sid:1; rev:1;)"#,
        r#"alert tcp any any -> any any (content:"GET"; http_method; content:"Firefox"; http_header; content:"dummy2"; http_cookie; content:"two"; http_client_body; sid:2; rev:1;)"#
    ],
    (Request, POST_LINE, &[(1, false)]),
    (Request, b"User-Agent: Mozilla/1.0\r\nContent-Length: 10\r\n", &[(1, false)]),
    (Request, b"Cookie: dummy\r\n\r\n", &[(1, false)]),
    (Request, b"Body one!!", &[(1, true)]),
    (Request, GET_LINE, &[(1, false)]),
    (Request, b"User-Agent: Firefox/1.0\r\n", &[(1, false), (2, false)]),
    (Request, b"Cookie: dummy2\r\nContent-Length: 10\r\n\r\nBody two!!", &[(2, true)]),
);

packets!(response14, [
        r#"alert tcp any any -> any any (flow:established,to_client; content:"one"; http_server_body; sid:1; rev:1;)"#,
        r#"alert tcp any any -> any any (flow:established,to_client; content:"two"; http_server_body; sid:2; rev:1;)"#
    ],
    (Request, MOZILLA, &[]),
    (Response, RESPONSE_ONE, &[(1, true)]),
    (Request, FIREFOX, &[]),
    (ResponseEof, RESPONSE_TWO, &[(1, false), (2, true)]),
);

packets!(response15, [
        r#"alert tcp any any -> any any (flow:established,to_client; content:"one"; http_server_body; sid:1; rev:1;)"#,
        r#"alert tcp any any -> any any (flow:established,to_client; content:"two"; http_server_body; sid:2; rev:1;)"#
    ],
    (Request, MOZILLA, &[]),
    (Response, RESPONSE_ONE, &[(1, true), (2, false)]),
    (Request, FIREFOX, &[]),
    (ResponseEof, RESPONSE_TWO, &[(1, false), (2, true)]),
);

packets!(file_data09, [
        r#"alert tcp any any -> any any (flow:established,to_client; file_data; content:"one"; sid:1; rev:1;)"#,
        r#"alert tcp any any -> any any (flow:established,to_client; file_data; content:"two"; sid:2; rev:1;)"#
    ],
    (Request, MOZILLA, &[]),
    (Response, RESPONSE_ONE, &[(1, true)]),
    (Request, FIREFOX, &[]),
    (ResponseEof, RESPONSE_TWO, &[(1, false), (2, true)]),
);

packets!(file_data10, [
        r#"alert tcp any any -> any any (flow:established,to_client; file_data; content:"one";  sid:1; rev:1;)"#,
        r#"alert tcp any any -> any any (flow:established,to_client; file_data; content:"two"; sid:2; rev:1;)"#
    ],
    (Request, MOZILLA, &[]),
    (Response, RESPONSE_ONE, &[(1, true)]),
    (Request, FIREFOX, &[]),
    (ResponseEof, RESPONSE_TWO, &[(1, false), (2, true)]),
);

packets!(server_file03, [
        r#"alert http any any -> any any (msg:"match on 1st"; file_data; content:"XYZ"; content:"_klm_"; distance:0; content:"abcd"; distance:4; byte_test:4,=,1234,-8,relative,string;sid:1;)"#,
        r#"alert http any any -> any any (msg:"match on 2nd"; file_data; content:"XYZ"; content:"_klm_"; distance:0; content:"abcd"; distance:4; byte_test:4,=,5678,-8,relative,string;sid:2;)"#
    ],
    (Request, INDEX, &[(1, false)]),
    (Response, b"HTTP/1.0 200 ok\r\nContent-Type: text/html\r\nContent-Length: 33\r\n\r\nXYZ_klm_1234abcd_XYZ_klm_5678abcd", &[(1, true), (2, true)]),
);

packets!(host_sig07, [
        r#"alert http any any -> any any (msg:"http host test"; content:"message"; http_host; sid:1;)"#
    ],
    (Request, b"GET /index.html HTTP/1.0\r\nUser-Agent: www.openinfosecfoundation.org\r\nHost: This is dummy message", &[(1, false)]),
    (Request, b"body1\r\n\r\n", &[(1, true)]),
);

packets!(host_sig08, [
        r#"alert http any any -> any any (msg:"http host test"; content:"message"; http_host; sid:1;)"#
    ],
    (Request, b"GET /index.html HTTP/1.0\r\nUser-Agent: www.openinfosecfoundation.org\r\nhost: This is dummy mess", &[(1, false)]),
    (Request, b"age body\r\n\r\n", &[(1, true)]),
);

packets!(host_sig09, [
        r#"alert http any any -> any any (msg:"http host test"; content:"body1this"; http_host; sid:1;)"#
    ],
    (Request, b"GET /index.html HTTP/1.0\r\nUser-Agent: www.openinfosecfoundation.org\r\nHost: This is dummy body1", &[(1, false)]),
    (Request, b"This is dummy message body2\r\nContent-Type: text/html\r\nContent-Length: 46\r\n\r\nThis is dummy body1", &[(1, true)]),
);

packets!(host_sig10, [
        r#"alert http any any -> any any (msg:"http host test"; content:"body1this"; http_host; sid:1;)"#
    ],
    (Request, b"GET /index.html HTTP/1.0\r\nUser-Agent: www.openinfosecfoundation.org\r\nHost: This is dummy bodY1", &[(1, false)]),
    (Request, REQUEST_START, &[(1, true)]),
);

packets!(host_sig14, [
        r#"alert tcp any any -> any any (content:"POST"; http_method; content:"dummy1"; http_cookie; content:"body one"; http_host; sid:1; rev:1;)"#,
        r#"alert tcp any any -> any any (content:"GET"; http_method; content:"dummy2"; http_cookie; content:"body two"; http_host; sid:2; rev:1;)"#
    ],
    (Request, POST_LINE, &[(1, false)]),
    (Request, b"Cookie: dummy1\r\n", &[(1, false)]),
    (Request, b"Host: Body one!!\r\n\r\n", &[(1, true)]),
    (Request, GET_LINE, &[(1, false), (2, false)]),
    (Request, b"Cookie: dummy2\r\n", &[(1, false), (2, false)]),
    (Request, b"Host: Body two\r\n\r\n", &[(1, false), (2, true)]),
);

packets!(raw_host_sig07, [
        r#"alert http any any -> any any (msg:"http host test"; content:"message"; http_raw_host;  sid:1;)"#
    ],
    (Request, b"GET /index.html HTTP/1.0\r\nUser-Agent: www.openinfosecfoundation.org\r\nHost: This is dummy message", &[(1, false)]),
    (Request, b"body1\r\n\r\n", &[(1, true)]),
);

packets!(raw_host_sig08, [
        r#"alert http any any -> any any (msg:"http host test"; content:"message"; http_raw_host;  sid:1;)"#
    ],
    (Request, b"GET /index.html HTTP/1.0\r\nUser-Agent: www.openinfosecfoundation.org\r\nhost: This is dummy mess", &[(1, false)]),
    (Request, b"age body\r\n\r\n", &[(1, true)]),
);

packets!(raw_host_sig09, [
        r#"alert http any any -> any any (msg:"http host test"; content:"body1This"; http_raw_host;  sid:1;)"#
    ],
    (Request, b"GET /index.html HTTP/1.0\r\nUser-Agent: www.openinfosecfoundation.org\r\nHost: This is dummy body1", &[(1, false)]),
    (Request, b"This is dummy message body2\r\nContent-Type: text/html\r\nContent-Length: 46\r\n\r\nThis is dummy body1", &[(1, true)]),
);

packets!(raw_host_sig10, [
        r#"alert http any any -> any any (msg:"http host test"; content:"bodY1This"; http_raw_host; sid:1;)"#
    ],
    (Request, b"GET /index.html HTTP/1.0\r\nUser-Agent: www.openinfosecfoundation.org\r\nHost: This is dummy bodY1", &[(1, false)]),
    (Request, REQUEST_START, &[(1, true)]),
);

packets!(raw_host_sig14, [
        r#"alert tcp any any -> any any (content:"POST"; http_method; content:"dummy1"; http_cookie; content:"Body one"; http_raw_host;  sid:1; rev:1;)"#,
        r#"alert tcp any any -> any any (content:"GET"; http_method; content:"dummy2"; http_cookie; content:"Body two"; http_raw_host;  sid:2; rev:1;)"#
    ],
    (Request, POST_LINE, &[(1, false)]),
    (Request, b"Cookie: dummy1\r\n", &[(1, false)]),
    (Request, b"Host: Body one!!\r\n\r\n", &[(1, true)]),
    (Request, GET_LINE, &[(1, false), (2, false)]),
    (Request, b"Cookie: dummy2\r\n", &[(1, false), (2, false)]),
    (Request, b"Host: Body two\r\n\r\n", &[(1, false), (2, true)]),
);

packets!(raw_host_sig37, [
        r#"alert http any any -> any any (msg:"http host test"; content:"body1this"; http_raw_host; nocase; sid:1;)"#
    ],
    (Request, b"GET /index.html HTTP/1.0\r\nUser-Agent: www.openinfosecfoundation.org\r\nHost: This is dummy bodY1", &[(1, false)]),
    (Request, REQUEST_START, &[(1, true)]),
);

packets!(user_agent_sig06, [
        r#"alert http any any -> any any (msg:"http user agent test"; content:"message"; http_user_agent; sid:1;)"#
    ],
    (Request, b"GET /index.html HTTP/1.0\r\nHost: www.openinfosecfoundation.org\r\nUser-Agent: This is dummy message body\r\nContent-Type: text/html\r\n\r\n", &[(1, true)]),
);

packets!(user_agent_sig07, [
        r#"alert http any any -> any any (msg:"http user agent test"; content:"message"; http_user_agent; sid:1;)"#
    ],
    (Request, b"GET /index.html HTTP/1.0\r\nHost: www.openinfosecfoundation.org\r\nUser-Agent: This is dummy message", &[(1, false)]),
    (Request, b"body1\r\n\r\n", &[(1, true)]),
);

packets!(user_agent_sig08, [
        r#"alert http any any -> any any (msg:"http user agent test"; content:"message"; http_user_agent; sid:1;)"#
    ],
    (Request, b"GET /index.html HTTP/1.0\r\nHost: www.openinfosecfoundation.org\r\nUser-Agent: This is dummy mess", &[(1, false)]),
    (Request, b"age body\r\n\r\n", &[(1, true)]),
);

packets!(user_agent_sig09, [
        r#"alert http any any -> any any (msg:"http user agent test"; content:"body1This"; http_user_agent; sid:1;)"#
    ],
    (Request, b"GET /index.html HTTP/1.0\r\nHost: www.openinfosecfoundation.org\r\nUser-Agent: This is dummy body1", &[(1, false)]),
    (Request, b"This is dummy message body2\r\nContent-Type: text/html\r\nContent-Length: 46\r\n\r\nThis is dummy body1", &[(1, true)]),
);

packets!(user_agent_sig10, [
        r#"alert http any any -> any any (msg:"http user agent test"; content:"body1this"; http_user_agent; nocase;sid:1;)"#
    ],
    (Request, b"GET /index.html HTTP/1.0\r\nHost: www.openinfosecfoundation.org\r\nUser-Agent: This is dummy bodY1", &[(1, false)]),
    (Request, REQUEST_START, &[(1, true)]),
);

packets!(user_agent_sig11, [
        r#"alert http any any -> any any (msg:"http user agent test"; content:!"message"; http_user_agent; sid:1;)"#
    ],
    (Request, b"GET /index.html HTTP/1.0\r\nHost: www.openinfosecfoundation.org\r\nUser-Agent: This is dummy message body\r\nContent-Type: text/html\r\n\r\n", &[(1, false)]),
);

packets!(user_agent_sig12, [
        r#"alert http any any -> any any (msg:"http user agent test"; content:!"message"; http_user_agent; sid:1;)"#
    ],
    (Request, b"GET /index.html HTTP/1.0\r\nHost: www.openinfosecfoundation.org\r\nUser-Agent: This is dummy body\r\n\r\n", &[(1, true)]),
);

packets!(user_agent_sig13, [
        r#"alert http any any -> any any (msg:"http user agent test"; content:"abcdefghijklmnopqrstuvwxyz0123456789"; http_user_agent; sid:1;)"#
    ],
    (Request, b"GET /index.html HTTP/1.0\r\nHost: www.openinfosecfoundation.org\r\nUser-Agent: longbufferabcdefghijklmnopqrstuvwxyz0123456789bufferend\r\nContent-Type: text/html\r\n\r\n", &[(1, true)]),
);

packets!(user_agent_sig14, [
        r#"alert tcp any any -> any any (content:"POST"; http_method; content:"dummy1"; http_cookie; content:"Body one"; http_user_agent; sid:1; rev:1;)"#,
        r#"alert tcp any any -> any any (content:"GET"; http_method; content:"dummy2"; http_cookie; content:"Body two"; http_user_agent; sid:2; rev:1;)"#
    ],
    (Request, POST_LINE, &[(1, false)]),
    (Request, b"Cookie: dummy1\r\n", &[(1, false)]),
    (Request, b"User-Agent: Body one!!\r\n\r\n", &[(1, true)]),
    (Request, GET_LINE, &[(1, false), (2, false)]),
    (Request, b"Cookie: dummy2\r\n", &[(1, false), (2, false)]),
    (Request, b"User-Agent: Body two\r\n\r\n", &[(1, false), (2, true)]),
);

packets!(method_sig01, [
        r#"alert tcp any any -> any any (msg:"Testing http_method"; content:"GET"; http_method; sid:1;)"#,
        r#"alert tcp any any -> any any (msg:"Testing http_method"; content:"POST"; http_method; sid:2;)"#
    ],
    (Request, b"GET / HTTP/1.0\r\nHost: foo.bar.tld\r\n\r\n", &[(1, true), (2, false)]),
);

packets!(method_sig02, [
        r#"alert tcp any any -> any any (msg:"Testing http_method"; content:"FOO"; http_method; sid:1;)"#,
        r#"alert tcp any any -> any any (msg:"Testing http_method"; content:"BAR"; http_method; sid:2;)"#
    ],
    (Request, b"FOO / HTTP/1.0\r\nHost: foo.bar.tld\r\n\r\n", &[(1, true), (2, false)]),
);

packets!(method_sig03, [
        r#"alert tcp any any -> any any (msg:"Testing http_method"; content:"GET"; http_method; sid:1;)"#
    ],
    (Request, b" ", &[(1, false)]),
);

packets!(method_sig04, [
        r#"alert tcp any any -> any any (msg:"Testing http_method"; content:"GET"; http_method; sid:1;)"#,
        r#"alert tcp any any -> any any (msg:"Testing http_method"; content:!"GET"; http_method; sid:2;)"#
    ],
    (Request, b"GET / HTTP/1.0\r\nHost: foo.bar.tld\r\n\r\n", &[(1, true), (2, false)]),
);

packets!(engine_raw_header01, [
        r#"alert http any any -> any any (msg:"http header test"; flow:to_server; content:"one"; http_raw_header; sid:1;)"#
    ],
    (Request, LONG_HOST, &[(1, true)]),
);

packets!(engine_raw_header02, [
        r#"alert http any any -> any any (msg:"http header test"; flow:to_server; content:"one"; depth:15; http_raw_header; sid:1;)"#
    ],
    (Request, LONG_HOST, &[(1, true)]),
);

packets!(engine_raw_header03, [
        r#"alert http any any -> any any (msg:"http header test"; flow:to_server; content:!"one"; depth:5; http_raw_header; sid:1;)"#
    ],
    (Request, LONG_HOST, &[(1, true)]),
);

packets!(engine_raw_header04, [
        r#"alert http any any -> any any (msg:"http header test"; flow:to_server; content:"one"; depth:5; http_raw_header; sid:1;)"#
    ],
    (Request, LONG_HOST, &[(1, false)]),
);

packets!(engine_raw_header05, [
        r#"alert http any any -> any any (msg:"http header test"; flow:to_server; content:!"one"; depth:15; http_raw_header; sid:1;)"#
    ],
    (Request, LONG_HOST, &[(1, false)]),
);

packets!(engine_raw_header06, [
        r#"alert http any any -> any any (msg:"http header test"; flow:to_server; content:"one"; offset:10; http_raw_header; sid:1;)"#
    ],
    (Request, LONG_HOST, &[(1, true)]),
);

packets!(engine_raw_header07, [
        r#"alert http any any -> any any (msg:"http header test"; flow:to_server; content:!"one"; offset:15; http_raw_header; sid:1;)"#
    ],
    (Request, LONG_HOST, &[(1, true)]),
);

packets!(engine_raw_header08, [
        r#"alert http any any -> any any (msg:"http header test"; flow:to_server; content:"one"; offset:15; http_raw_header; sid:1;)"#
    ],
    (Request, LONG_HOST, &[(1, false)]),
);

packets!(engine_raw_header09, [
        r#"alert http any any -> any any (msg:"http header test"; flow:to_server; content:!"one"; offset:10; http_raw_header; sid:1;)"#
    ],
    (Request, LONG_HOST, &[(1, false)]),
);

packets!(engine_raw_header10, [
        r#"alert http any any -> any any (msg:"http header test"; flow:to_server; content:"one"; http_raw_header; content:"three"; http_raw_header; within:10; sid:1;)"#
    ],
    (Request, LONG_HOST, &[(1, true)]),
);

packets!(engine_raw_header11, [
        r#"alert http any any -> any any (msg:"http header test"; flow:to_server; content:"one"; http_raw_header; content:!"three"; http_raw_header; within:5; sid:1;)"#
    ],
    (Request, LONG_HOST, &[(1, true)]),
);

packets!(engine_raw_header12, [
        r#"alert http any any -> any any (msg:"http header test"; flow:to_server; content:"one"; http_raw_header; content:!"three"; http_raw_header; within:10; sid:1;)"#
    ],
    (Request, LONG_HOST, &[(1, false)]),
);

packets!(engine_raw_header13, [
        r#"alert http any any -> any any (msg:"http header test"; flow:to_server; content:"one"; http_raw_header; content:"three"; http_raw_header; within:5; sid:1;)"#
    ],
    (Request, LONG_HOST, &[(1, false)]),
);

packets!(engine_raw_header14, [
        r#"alert http any any -> any any (msg:"http header test"; flow:to_server; content:"one"; http_raw_header; content:"five"; http_raw_header; distance:7; sid:1;)"#
    ],
    (Request, LONG_HOST, &[(1, true)]),
);

packets!(engine_raw_header15, [
        r#"alert http any any -> any any (msg:"http header test"; flow:to_server; content:"one"; http_raw_header; content:!"five"; http_raw_header; distance:15; sid:1;)"#
    ],
    (Request, LONG_HOST, &[(1, true)]),
);

packets!(engine_raw_header16, [
        r#"alert http any any -> any any (msg:"http header test"; flow:to_server; content:"one"; http_raw_header; content:!"five"; http_raw_header; distance:7; sid:1;)"#
    ],
    (Request, LONG_HOST, &[(1, false)]),
);

packets!(engine_raw_header17, [
        r#"alert http any any -> any any (msg:"http header test"; flow:to_server; content:"one"; http_raw_header; content:"five"; http_raw_header; distance:15; sid:1;)"#
    ],
    (Request, LONG_HOST, &[(1, false)]),
);

packets!(engine_raw_header20, [
        r#"alert http any any -> any any (flow:to_server; pcre:/body1/D; content:!"dummy"; http_raw_header; within:7; sid:1;)"#
    ],
    (Request, HEADER_START, &[(1, false)]),
    (Request, HEADER_END, &[(1, true)]),
);

packets!(engine_raw_header21, [
        r#"alert http any any -> any any (msg:"http client body test"; flow:to_server; pcre:/body1/D; content:!"dummy"; within:7; http_raw_header; sid:1;)"#
    ],
    (Request, HEADER_START, &[(1, false)]),
    (Request, HEADER_END, &[(1, true)]),
);

packets!(engine_raw_header22, [
        r#"alert http any any -> any any (msg:"http client body test"; flow:to_server; pcre:/body1/D; content:!"dummy"; distance:3; http_raw_header; sid:1;)"#
    ],
    (Request, HEADER_START, &[(1, false)]),
    (Request, HEADER_END, &[(1, false)]),
);

packets!(engine_raw_header23, [
        r#"alert http any any -> any any (msg:"http client body test"; flow:to_server; pcre:/body1/D; content:!"dummy"; distance:13; http_raw_header; sid:1;)"#
    ],
    (Request, HEADER_START, &[(1, false)]),
    (Request, HEADER_END, &[(1, true)]),
);

packets!(engine_raw_header24, [
        r#"alert http any any -> any any (msg:"http client body test"; flow:to_server; pcre:/body1/D; content:"dummy"; within:15; http_raw_header; sid:1;)"#
    ],
    (Request, HEADER_START, &[(1, false)]),
    (Request, HEADER_END, &[(1, true)]),
);

packets!(engine_raw_header25, [
        r#"alert http any any -> any any (msg:"http client body test"; flow:to_server; pcre:/body1/D; content:"dummy"; within:10; http_raw_header; sid:1;)"#
    ],
    (Request, HEADER_START, &[(1, false)]),
    (Request, HEADER_END, &[(1, false)]),
);

packets!(engine_raw_header26, [
        r#"alert http any any -> any any (msg:"http client body test"; flow:to_server; pcre:/body1/D; content:"dummy"; distance:8; http_raw_header; sid:1;)"#
    ],
    (Request, HEADER_START, &[(1, false)]),
    (Request, HEADER_END, &[(1, true)]),
);

packets!(engine_raw_header27, [
        r#"alert http any any -> any any (msg:"http client body test"; flow:to_server; pcre:/body1/D; content:"dummy"; distance:14; http_raw_header; sid:1;)"#
    ],
    (Request, HEADER_START, &[(1, false)]),
    (Request, HEADER_END, &[(1, false)]),
);

packets!(engine_raw_header28, [
        r#"alert http any any -> any any (msg:"http header test"; flow:to_client; content:"Content-Length: 6"; http_raw_header; sid:1;)"#
    ],
    (Request, INDEX, &[(1, false)]),
    (Response, ABCDEF, &[(1, true)]),
);

packets!(engine_raw_header29, [
        r#"alert http any any -> any any (msg:"http header test"; flow:to_client; content:"Content-Length: 7"; http_raw_header; sid:1;)"#
    ],
    (Request, INDEX, &[(1, false)]),
    (Response, ABCDEF, &[(1, false)]),
);

packets!(engine_raw_header31, [
        r#"alert http any any -> any any (flow:to_server; content:"Dummy"; http_raw_header; sid:1;)"#
    ],
    (Request, b"GET /index.html HTTP/1.0\r\nhost: boom\r\nTransfer-Encoding: chunked\r\n\r\n13\r\nThis is dummy body1\r\n0\r\nDummy-Header: kaboom\r\n\r\n", &[(1, true)]),
);

packets!(engine_raw_header32, [
        r#"alert http any any -> any any (flow:to_server; content:"Dummy"; http_raw_header; sid:1;)"#
    ],
    (Request, b"GET /index.html HTTP/1.0\r\nhost: boom\r\nTransfer-Encoding: chunked\r\n\r\n13\r\nThis is dummy body1\r\n0\r\n", &[(1, false)]),
    (Request, b"Dummy-Header: kaboom\r\n\r\n", &[(1, true)]),
);

packets!(raw_header06, [
        r#"alert http any any -> any any (msg:"http header test"; flow:to_server; content:"Content-Type: text/html"; http_raw_header; sid:1;)"#
    ],
    (Request, INDEX_BODY, &[(1, true)]),
);

packets!(raw_header07, [
        r#"alert http any any -> any any (msg:"http header test"; flow:to_server; content:"Mozilla"; http_raw_header; sid:1;)"#
    ],
    (Request, b"GET /index.html HTTP/1.0\r\nHost: www.openinfosecfoundation.org\r\nUser-Agent: Mozi", &[(1, false)]),
    (Request, b"lla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) Gecko/20091221 Firefox/3.5.7\r\nContent-Type: text/html\r\nContent-Length: 67\r\n\r\nThis is dummy message body1", &[(1, true)]),
);

packets!(raw_header08, [
        r#"alert http any any -> any any (msg:"http header test"; flow:to_server; content:"Gecko/20091221 Firefox/3.5.7"; http_raw_header; sid:1;)"#
    ],
    (Request, b"GET /index.html HTTP/1.0\r\nHost: www.openinfosecfoundation.org\r\n", &[(1, false)]),
    (Request, b"User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) Gecko/20091221 Firefox/3.5.7\r\nContent-Type: text/html\r\nContent-Length: 67\r\n\r\n", &[(1, true)]),
);

packets!(raw_header09, [
        r#"alert http any any -> any any (msg:"http header test"; flow:to_server; content:"Firefox/3.5.7|0D 0A|Content"; http_raw_header; sid:1;)"#
    ],
    (Request, PARTIAL_HEADER, &[(1, false)]),
    (Request, b"Content-Type: text/html\r\nContent-Length: 67\r\n\r\nThis is dummy body\r\n", &[(1, true)]),
);

packets!(raw_header10, [
        r#"alert http any any -> any any (msg:"http header test"; flow:to_server; content:"firefox/3.5.7|0D 0A|content"; nocase; http_raw_header;sid:1;)"#
    ],
    (Request, PARTIAL_HEADER, &[(1, false)]),
    (Request, b"Content-Type: text/html\r\nContent-Length: 67\r\n\r\nThis is dummy body", &[(1, true)]),
);

packets!(raw_header11, [
        r#"alert http any any -> any any (msg:"http header test"; flow:to_server; content:!"lalalalala"; http_raw_header; sid:1;)"#
    ],
    (Request, INDEX_BODY, &[(1, true)]),
);

packets!(raw_header12, [
        r#"alert http any any -> any any (msg:"http header test"; flow:to_server; content:!"User-Agent: Mozilla/5.0 "; http_raw_header; sid:1;)"#
    ],
    (Request, INDEX_BODY, &[(1, false)]),
);

packets!(raw_header13, [
        r#"alert http any any -> any any (msg:"http header test"; flow:to_server; content:"Host: www.openinfosecfoundation.org"; http_raw_header; sid:1;)"#
    ],
    (Request, b"GET /index.html HTTP/1.0\r\nHost: www.openinfosecfoundation.org\r\nUser-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) Gecko/20091221 Firefox/3.5.7\r\nContent-Type: text/html\r\nContent-Length: 100\r\n\r\nlongbufferabcdefghijklmnopqrstuvwxyz0123456789bufferend\r\n", &[(1, true)]),
);

packets!(status_code01, [
        r#"alert http any any -> any any (msg:"http stat code test"; content:"200"; http_stat_code; sid:1;)"#
    ],
    (Request, INDEX, &[(1, false)]),
    (Response, b"HTTP/1.0 200 message\r\nContent-Type: text/html\r\nContent-Length: 7\r\n\r\nmessage", &[(1, true)]),
);

packets!(status_code02, [
        r#"alert http any any -> any any (msg:"http stat code test"; content:"123"; http_stat_code; offset:4; sid:1;)"#
    ],
    (Request, INDEX, &[]),
    (Response, b"HTTP/1.0 2000123 xxxxABC\r\nContent-Type: text/html\r\nContent-Length: 7\r\n\r\nxxxxABC", &[(1, true)]),
);

packets!(status_code03, [
        r#"alert http any any -> any any (msg:"http stat code test"; content:"789"; http_stat_code; offset:5; sid:1;)"#
    ],
    (Request, INDEX, &[(1, false)]),
    (Response, b"HTTP/1.0 123", &[]),
    (Response, b"456789\r\nContent-Type: text/html\r\nContent-Length: 17\r\n\r\n12345678901234ABC", &[(1, true)]),
);

packets!(status_code04, [
        r#"alert http any any -> any any (msg:"http stat code test"; content:!"200"; http_stat_code; offset:3; sid:1;)"#
    ],
    (Request, INDEX, &[(1, false)]),
    (Response, LONG_STATUS, &[(1, true)]),
);

packets!(status_code05, [
        r#"alert http any any -> any any (msg:"http stat code test"; content:"200"; http_stat_code; depth:3; sid:1;)"#
    ],
    (Request, INDEX, &[(1, false)]),
    (Response, LONG_STATUS, &[(1, true)]),
);

packets!(status_code06, [
        r#"alert http any any -> any any (msg:"http stat code test"; content:!"123"; http_stat_code; depth:3; sid:1;)"#
    ],
    (Request, INDEX, &[(1, false)]),
    (Response, LONG_STATUS, &[(1, true)]),
);

packets!(status_code07, [
        r#"alert http any any -> any any (msg:"http stat code test"; content:!"123"; http_stat_code; offset:3; sid:1;)"#
    ],
    (Request, INDEX, &[(1, false)]),
    (Response, LONG_STATUS, &[(1, false)]),
);

packets!(status_code08, [
        r#"alert http any any -> any any (msg:"http stat code test"; content:!"200"; http_stat_code; depth:3; sid:1;)"#
    ],
    (Request, INDEX, &[(1, false)]),
    (Response, LONG_STATUS, &[(1, false)]),
);

packets!(status_code09, [
        r#"alert http any any -> any any (msg:"http stat code test"; content:"200"; http_stat_code; depth:3; content:"123"; http_stat_code; within:3; sid:1;)"#
    ],
    (Request, INDEX, &[(1, false)]),
    (Response, LONG_STATUS, &[(1, true)]),
);

packets!(status_code10, [
        r#"alert http any any -> any any (msg:"http stat code test"; content:"200"; http_stat_code; depth:3; content:!"124"; http_stat_code; within:3; sid:1;)"#
    ],
    (Request, INDEX, &[(1, false)]),
    (Response, LONG_STATUS, &[(1, true)]),
);

packets!(status_code11, [
        r#"alert http any any -> any any (msg:"http stat code test"; content:"200"; http_stat_code; depth:3; content:"124"; http_stat_code; within:3; sid:1;)"#
    ],
    (Request, INDEX, &[(1, false)]),
    (Response, LONG_STATUS, &[(1, false)]),
);

packets!(status_code12, [
        r#"alert http any any -> any any (msg:"http stat code test"; content:"20"; http_stat_code; depth:2; content:"23"; http_stat_code; distance:2; sid:1;)"#
    ],
    (Request, INDEX, &[(1, false)]),
    (Response, LONG_STATUS, &[(1, true)]),
);

packets!(status_code13, [
        r#"alert http any any -> any any (msg:"http stat code test"; content:"20"; http_stat_code; depth:3; content:!"25"; http_stat_code; distance:2; sid:1;)"#
    ],
    (Request, INDEX, &[(1, false)]),
    (Response, LONG_STATUS, &[(1, true)]),
);

packets!(status_code14, [
        r#"alert http any any -> any any (msg:"http stat code test"; pcre:/20/S; content:"23"; http_stat_code; distance:2; sid:1;)"#
    ],
    (Request, INDEX, &[(1, false)]),
    (Response, LONG_STATUS, &[(1, true)]),
);

packets!(status_code15, [
        r#"alert http any any -> any any (msg:"http stat code test"; pcre:/200/S; content:!"124"; http_stat_code; distance:0; within:3; sid:1;)"#
    ],
    (Request, INDEX, &[(1, false)]),
    (Response, LONG_STATUS, &[(1, true)]),
);

packets!(code_sig01, [
        r#"alert http any any -> any any (msg:"HTTP status code"; content:"200"; http_stat_code; sid:1;)"#
    ],
    (Request, POST, &[]),
    (Response, OK, &[(1, true)]),
);

packets!(code_sig02, [
        r#"alert http any any -> any any (msg:"HTTP status code"; content:"no"; http_stat_code; sid:1;)"#,
        r#"alert http any any -> any any (msg:"HTTP Status code"; content:"100";http_stat_code; sid:2;)"#
    ],
    (Request, POST, &[]),
    (Response, OK, &[(1, false), (2, false)]),
);

packets!(code_sig03, [
        r#"alert http any any -> any any (msg:"HTTP status code"; content:"FAIL"; http_stat_code; sid:1;)"#,
        r#"alert http any any -> any any (msg:"HTTP Status code nocase"; content:"fail"; nocase; http_stat_code; sid:2;)"#
    ],
    (Request, POST, &[]),
    (Response, b"HTTP/1.0 FAIL OK\r\n\r\n", &[(1, true), (2, true)]),
);

packets!(code_sig04, [
        r#"alert http any any -> any any (msg:"HTTP status code"; content:"200"; http_stat_code; sid:1;)"#,
        r#"alert http any any -> any any (msg:"HTTP Status code negation"; content:!"100"; nocase; http_stat_code; sid:2;)"#
    ],
    (Request, POST, &[]),
    (Response, OK, &[(1, true), (2, true)]),
);

packets!(message_sig01, [
        r#"alert http any any -> any any (msg:"HTTP status message"; content:"OK"; http_stat_msg; sid:1;)"#,
        r#"alert http any any -> any any (msg:"HTTP Status message nocase"; content:"ok"; nocase; http_stat_msg; sid:2;)"#
    ],
    (Request, POST, &[]),
    (Response, OK, &[(1, true), (2, true)]),
);

packets!(message_sig02, [
        r#"alert http any any -> any any (msg:"HTTP status message"; content:"no"; http_stat_msg; sid:1;)"#
    ],
    (Request, POST, &[]),
    (Response, OK, &[(1, false)]),
);

packets!(message_sig03, [
        r#"alert http any any -> any any (msg:"HTTP status message"; content:"ok"; nocase; http_stat_msg; sid:1;)"#,
        r#"alert http any any -> any any (msg:"HTTP Status message nocase"; content:!"Not"; http_stat_msg; sid:2;)"#
    ],
    (Request, POST, &[]),
    (Response, OK, &[(1, true), (2, true)]),
);

packets!(status_msg01, [
        r#"alert http any any -> any any (msg:"http stat msg test"; content:"message"; http_stat_msg; sid:1;)"#
    ],
    (Request, INDEX, &[(1, false)]),
    (Response, b"HTTP/1.0 200 message\r\nContent-Type: text/html\r\nContent-Length: 7\r\n\r\nmessage", &[(1, true)]),
);

packets!(status_msg02, [
        r#"alert http any any -> any any (msg:"http stat msg test"; content:"ABC"; http_stat_msg; offset:4; sid:1;)"#
    ],
    (Request, INDEX, &[]),
    (Response, b"HTTP/1.0 200 xxxxABC\r\nContent-Type: text/html\r\nContent-Length: 7\r\n\r\nxxxxABC", &[(1, true)]),
);

packets!(status_msg03, [
        r#"alert http any any -> any any (msg:"http stat msg test"; content:"ABC"; http_stat_msg; offset:14; sid:1;)"#
    ],
    (Request, INDEX, &[(1, false)]),
    (Response, b"HTTP/1.0 200 1234567", &[]),
    (Response, b"8901234ABC\r\nContent-Type: text/html\r\nContent-Length: 17\r\n\r\n12345678901234ABC", &[(1, true)]),
);

packets!(status_msg04, [
        r#"alert http any any -> any any (msg:"http stat msg test"; content:!"abc"; http_stat_msg; offset:3; sid:1;)"#
    ],
    (Request, INDEX, &[(1, false)]),
    (Response, STATUS, &[(1, true)]),
);

packets!(status_msg05, [
        r#"alert http any any -> any any (msg:"http stat msg test"; content:"abc"; http_stat_msg; depth:3; sid:1;)"#
    ],
    (Request, INDEX, &[(1, false)]),
    (Response, STATUS, &[(1, true)]),
);

packets!(status_msg06, [
        r#"alert http any any -> any any (msg:"http stat msg test"; content:!"def"; http_stat_msg; depth:3; sid:1;)"#
    ],
    (Request, INDEX, &[(1, false)]),
    (Response, STATUS, &[(1, true)]),
);

packets!(status_msg07, [
        r#"alert http any any -> any any (msg:"http stat msg test"; content:!"def"; http_stat_msg; offset:3; sid:1;)"#
    ],
    (Request, INDEX, &[(1, false)]),
    (Response, STATUS, &[(1, false)]),
);

packets!(status_msg08, [
        r#"alert http any any -> any any (msg:"http stat msg test"; content:!"abc"; http_stat_msg; depth:3; sid:1;)"#
    ],
    (Request, INDEX, &[(1, false)]),
    (Response, STATUS, &[(1, false)]),
);

packets!(status_msg09, [
        r#"alert http any any -> any any (msg:"http stat msg test"; content:"abc"; http_stat_msg; depth:3; content:"def"; http_stat_msg; within:3; sid:1;)"#
    ],
    (Request, INDEX, &[(1, false)]),
    (Response, STATUS, &[(1, true)]),
);

packets!(status_msg10, [
        r#"alert http any any -> any any (msg:"http stat msg test"; content:"abc"; http_stat_msg; depth:3; content:!"xyz"; http_stat_msg; within:3; sid:1;)"#
    ],
    (Request, INDEX, &[(1, false)]),
    (Response, STATUS, &[(1, true)]),
);

packets!(status_msg11, [
        r#"alert http any any -> any any (msg:"http stat msg test"; content:"abc"; http_stat_msg; depth:3; content:"xyz"; http_stat_msg; within:3; sid:1;)"#
    ],
    (Request, INDEX, &[(1, false)]),
    (Response, STATUS, &[(1, false)]),
);

packets!(status_msg12, [
        r#"alert http any any -> any any (msg:"http stat msg test"; content:"ab"; http_stat_msg; depth:2; content:"ef"; http_stat_msg; distance:2; sid:1;)"#
    ],
    (Request, INDEX, &[(1, false)]),
    (Response, STATUS, &[(1, true)]),
);

packets!(status_msg13, [
        r#"alert http any any -> any any (msg:"http stat msg test"; content:"ab"; http_stat_msg; depth:3; content:!"yz"; http_stat_msg; distance:2; sid:1;)"#
    ],
    (Request, INDEX, &[(1, false)]),
    (Response, STATUS, &[(1, true)]),
);

packets!(status_msg14, [
        r#"alert http any any -> any any (msg:"http stat msg test"; pcre:/ab/Y; content:"ef"; http_stat_msg; distance:2; sid:1;)"#
    ],
    (Request, INDEX, &[(1, false)]),
    (Response, STATUS, &[(1, true)]),
);

packets!(status_msg15, [
        r#"alert http any any -> any any (msg:"http stat msg test"; pcre:/abc/Y; content:!"xyz"; http_stat_msg; distance:0; within:3; sid:1;)"#
    ],
    (Request, INDEX, &[(1, false)]),
    (Response, STATUS, &[(1, true)]),
);

#[test]
fn multipart_closed_file() {
    fn chunk(parts: &[&[u8]]) -> Vec<u8> {
        let body = parts.concat();
        [format!("{:x}\r\n", body.len()).as_bytes(), &body, b"\r\n"].concat()
    }

    let post = b"POST /upload HTTP/1.1\r\nHost: www.example.com\r\nContent-Type: multipart/form-data; boundary=AaB03x\r\nTransfer-Encoding: chunked\r\n\r\n";
    let a = chunk(&[
        b"--AaB03x\r\nContent-Disposition: form-data; name=\"a\"; filename=\"a.bin\"\r\n",
        b"Content-Type: application/octet-stream\r\n\r\nMZ", &[b'a'; 58], b"\r\n--AaB03x\r\n",
    ]);
    let b1 = chunk(&[
        b"Content-Disposition: form-data; name=\"b\"; filename=\"b.bin\"\r\n",
        b"Content-Type: application/octet-stream\r\n\r\n", &[b'B'; 100],
    ]);
    let b2 = chunk(&[&[b'B'; 100], b"\r\n--AaB03x--\r\n"]);
    inspect(&[
        r#"alert http any any -> any any (msg:"file closed early"; file.data; content:"MZ"; startswith; filesize:<1000; sid:1; rev:1;)"#,
        r#"alert http any any -> any any (msg:"second file"; file.data; content:"BBBB"; startswith; filesize:<1000; sid:2; rev:1;)"#,
    ], &[
        (Request, post, &[(1, false), (2, false)]),
        (Request, &a, &[(1, true), (2, false)]),
        (Request, &b1, &[(2, false)]),
        (Request, &b2, &[(2, true)]),
        (Request, b"0\r\n\r\n", &[(1, false), (2, false)]),
        (Response, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK", &[(1, false), (2, false)]),
    ], &[("http-body-inline", "no"), ("request-body-minimal-inspect-size", "1 mb")]);
}
