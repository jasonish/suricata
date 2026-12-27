//! Pattern preparation, stream probe precedence and rule dispatch from
//! src/app-layer-detect-proto.c.
use super::*;
use crate::legacy::{replay, tcp_exchange};
use Decision::{Match, NoMatch, Pending};
use Protocol::{Tcp, Udp};

fn response(patterns: &[(App, &[u8], usize, usize)]) -> Patterns {
    let mut registry = Builder::default();
    for &(app, bytes, depth, offset) in patterns {
        let mut entry = Pattern::new(app, bytes, depth);
        entry.offset = offset;
        registry.tcp[1].push(entry);
    }
    let compiled = registry.compile();
    assert!(compiled.tcp[0].entries.is_empty());
    assert_eq!(compiled.tcp[1].entries.len(), patterns.len());
    for (rule, &(app, _, _, _)) in compiled.tcp[1].entries.iter().zip(patterns.iter().rev()) {
        assert_eq!(rule.app, app);
    }
    compiled
}

#[test]
fn pattern_01() {
    let mut builder = Builder::default();
    builder.tcp[1].push(Pattern::new(App::Http, b"HTTP", 4));
    builder.tcp[0].push(Pattern::new(App::Http, b"GET", 4));
    let compiled = builder.compile();
    assert_eq!(compiled.tcp[0].entries.len(), 1);
    assert_eq!(compiled.tcp[1].entries.len(), 1);
}

#[test]
fn pattern_02() {
    let compiled = response(&[(App::Http, b"HTTP", 4, 0), (App::Ftp, b"ftp", 4, 0)]);
    assert_eq!(compiled.tcp[1].entries[0].app, App::Ftp);
    assert_eq!(compiled.tcp[1].entries[1].app, App::Http);
}

#[test]
fn pattern_03() {
    let table = response(&[(App::Http, b"HTTP", 4, 0), (App::Ftp, b"220 ", 4, 0)]);
    let input = b"HTTP/1.1 200 OK\r\nServer: Apache/1.0\r\n\r\n";
    assert_eq!(table.lookup(Tcp, true, input, false, true), Match(App::Http));
}

#[test]
fn pattern_04() {
    let table = response(&[(App::Http, b"200 ", 13, 0)]);
    let input = b"HTTP/1.1 200 OK\r\nServer: Apache/1.0\r\n\r\n";
    assert_eq!(table.lookup(Tcp, true, input, false, true), Match(App::Http));
}

#[test]
fn pattern_05() {
    let table = response(&[(App::Http, b"HTTP", 4, 0), (App::Ftp, b"220 ", 4, 0)]);
    let input = b"HTTP/1.1 200 OK\r\nServer: Apache/1.0\r\n\r\n<HTML><BODY>Blahblah</BODY></HTML>";
    assert_eq!(table.lookup(Tcp, true, input, false, true), Match(App::Http));
}

#[test]
fn pattern_06() {
    let table = response(&[(App::Http, b"HTTP", 4, 0), (App::Ftp, b"220 ", 4, 0)]);
    let input = b"220 Welcome to the OISF FTP server\r\n";
    assert_eq!(table.lookup(Tcp, true, input, false, true), Match(App::Ftp));
}

#[test]
fn pattern_07() {
    let table = response(&[(App::Http, b"HTTP", 4, 0)]);
    let input = b"220 Welcome to the OISF HTTP/FTP server\r\n";
    assert_eq!(table.lookup(Tcp, true, input, false, true), NoMatch);
}

#[test]
fn pattern_08() {
    let table = response(&[(App::Smb, b"\xffSMB", 8, 4)]);
    let input = b"\x00\x00\x00\x85\xffSMBr\x00\x00\x00\x00\x18S\xc8\x00\x00\x00\x00\x00\x00\x00\x00\
            \x00\x00\x00\x00\x00\x00\xff\xfe\x00\x00\x00\x00\x00b\x00\x02PC\x20NETWO\
            RK\x20PROGRAM\x201.0\x00\x02LANMAN1.\
            0\x00\x02Windows\x20for\x20Workgroup\
            s\x203.1a\x00\x02LM1.2X002\x00\x02LANMA\
            N2.1\x00\x02NT\x20LM\x200.12\x00";
    assert_eq!(table.lookup(Tcp, true, input, false, true), Match(App::Smb));
}

#[test]
fn pattern_09() {
    let table = response(&[(App::Smb, b"\xfeSMB", 8, 4)]);
    let input = b"\x00\x00\x00f\xfeSMB@\x00\x00\x00\x00\x00\x00\x00\x00\x00?\x00\x00\x00\x00\x00\
            \x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\
            \x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00$\x00\x01\x00\
            \x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\
            \x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x02";
    assert_eq!(table.lookup(Tcp, true, input, false, true), Match(App::Smb));
}

#[test]
fn pattern_10() {
    let table = response(&[(App::Dcerpc, b"\x05\x00", 4, 0)]);
    let input = b"\x05\x00\x0b\x03\x10\x00\x00\x00H\x00\x00\x00\x00\x00\x00\x00\xd0\x16\xd0\x16\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x01\x00\xb8J\x9fM\x1c}\xcf\x11\x86\x1e\x00 \xafn|W\x00\x00\x00\x00\x04]\x88\x8a\xeb\x1c\xc9\x11\x9f\xe8\x08\x00+\x10H`\x02\x00\x00\x00";
    assert_eq!(table.lookup(Tcp, true, input, false, true), Match(App::Dcerpc));
}

fn tunnel(udp: bool) -> Patterns {
    let mut registry = Builder::default();
    let slots = if udp { &mut registry.udp } else { &mut registry.tcp };
    for method in ["HTTP", "GET", "PUT", "POST", "TRACE", "OPTIONS", "CONNECT"] {
        slots[0].push(Pattern::new(App::Http, method.as_bytes(), method.len()));
    }
    slots[1].push(Pattern::new(App::Http, b"HTTP", 4));
    let table = registry.compile();
    let groups = if udp { &table.udp } else { &table.tcp };
    assert_eq!(groups[0].entries.len(), 7);
    assert_eq!(groups[1].entries.len(), 1);
    assert!(groups.iter().flat_map(|g| &g.entries).all(|p| p.app == App::Http));
    table
}

#[test]
fn pattern_11() {
    let table = tunnel(false);
    let request = b"CONNECT www.ssllabs.com:443 HTTP/1.0\r\n";
    let response = b"HTTP/1.1 405 Method Not Allowed\r\n";
    assert_eq!(table.lookup(Tcp, false, request, false, true), Match(App::Http));
    assert_eq!(table.lookup(Tcp, true, response, false, true), Match(App::Http));
}

#[test]
fn pattern_13() {
    let table = tunnel(true);
    let request = b"CONNECT www.ssllabs.com:443 HTTP/1.0\r\n";
    let response = b"HTTP/1.1 405 Method Not Allowed\r\n";
    assert_eq!(table.lookup(Tcp, false, request, false, true), NoMatch);
    assert_eq!(table.lookup(Tcp, true, response, false, true), NoMatch);
}

#[test]
fn pattern_14() {
    let table = tunnel(true);
    let request = b"CONNECT www.ssllabs.com:443 HTTP/1.0\r\n";
    let response = b"HTTP/1.1 405 Method Not Allowed\r\n";
    assert_eq!(table.lookup(Udp, false, request, false, true), Match(App::Http));
    assert_eq!(table.lookup(Udp, true, response, false, true), Match(App::Http));
}

#[test]
fn pattern_12() {
    let mut builder = Builder::default();
    builder.tcp[0].push(Pattern::new(App::Http, b"HTTP", 4));
    assert_eq!(builder.tcp[0].len(), 1);
    let table = builder.compile();
    let group = &table.tcp[0];
    assert_eq!(group.entries.len(), 1);
    assert_eq!(group.entries[0].app, App::Http);
    assert_eq!(group.buckets[b'H' as usize], [0]);
    assert!(group.scan.is_empty());
}

#[test]
fn pattern_16() {
    let packets = tcp_exchange(80, &[(false, b"POST /one HTTP/1.0\r\nUser-Agent: Mozilla/1.0\r\nCookie: hellocatch\r\n\r\n")]);
    let hits = replay(101, &packets, &[r#"alert http any any -> any any (msg:"Test content option"; sid:1;)"#]);
    assert!(hits.contains(&1));
}

#[test]
fn pattern_17() {
    let packets = tcp_exchange(88, &[(false, b"POST /one HTTP/1.0\r\nUser-Agent: Mozilla/1.0\r\nCookie: hellocatch\r\n\r\n")]);
    let hits = replay(101, &packets, &[r#"alert http any !80 -> any any (msg:"http over non standar port"; sid:1;)"#]);
    assert!(hits.contains(&1));
}

#[test]
fn pattern_18() {
    let packets = tcp_exchange(80, &[(false, b"POST /one HTTP/1.0\r\nUser-Agent: Mozilla/1.0\r\nCookie: hellocatch\r\n\r\n")]);
    let hits = replay(101, &packets, &[r#"alert ftp any any -> any any (msg:"Test content option"; sid:1;)"#]);
    assert!(!hits.contains(&1));
}

#[test]
fn pattern_19() {
    let packets = tcp_exchange(88, &[(false, b"MPUT one\r\n")]);
    let hits = replay(101, &packets, &[r#"alert http any !80 -> any any (msg:"http over non standar port"; sid:1;)"#]);
    assert!(!hits.contains(&1));
}

fn options(udp: bool, http_response: bool, depth: usize) -> Patterns {
    let mut builder = Builder::default();
    let sides = if udp { &mut builder.udp } else { &mut builder.tcp };
    let mut http = Pattern::new(App::Http, b"OPTIONS ", 8);
    http.nocase = true;
    sides[usize::from(http_response)].push(http);
    let mut sip = Pattern::new(App::Sip, b"OPTIONS", depth);
    sip.confirm = Some(|input| match input.get(8) {
        None => Confirmation::Pending,
        Some(b's') => Confirmation::Yes,
        _ => Confirmation::No,
    });
    sides[0].push(sip);
    builder.compile()
}

#[test]
fn pattern_20() {
    let table = options(false, false, 7);
    let sip = b"OPTIONS sip:a@b SIP/2.0\r\n";
    assert_eq!(table.lookup(Tcp, false, &sip[..8], false, true), Pending);
    assert_eq!(table.lookup(Tcp, false, &sip[..8], true, true), Match(App::Http));
    assert_eq!(table.lookup(Tcp, false, sip, false, true), Match(App::Sip));
    assert_eq!(table.lookup(Tcp, false, b"OPTIONS / HTTP/1.1\r\n", false, true), Match(App::Http));
}

#[test]
fn pattern_21() {
    let table = options(false, true, 7);
    assert_eq!(table.lookup(Tcp, false, b"OPTIONS ", false, true), Pending);
    assert_eq!(table.lookup(Tcp, true, b"OPTIONS ", false, true), Match(App::Http));
}

#[test]
fn pattern_22() {
    let table = options(false, false, 12);
    assert_eq!(table.lookup(Tcp, false, b"OPTIONS sip", false, true), Pending);
    assert_eq!(table.lookup(Tcp, false, b"OPTIONS sip:", false, true), Match(App::Sip));
}

#[test]
fn pattern_23() {
    let table = options(true, false, 7);
    assert_eq!(table.lookup(Udp, false, b"OPTIONS ", false, true), Match(App::Http));
}

#[test]
fn shared_methods_require_the_request_uri_scheme() {
    for method in ["OPTIONS", "UPDATE"] {
        let prefix = format!("{method} ");
        assert_eq!(text(Tcp, prefix.as_bytes(), false, true), Pending);
        assert_eq!(text(Tcp, prefix.as_bytes(), false, false), Match(App::Http));
        assert_eq!(text(Tcp, prefix.as_bytes(), true, true), Match(App::Http));
        assert_eq!(text(Tcp, format!("{prefix}sips:a@b").as_bytes(), false, true), Match(App::Sip));
        assert_eq!(text(Tcp, format!("{prefix}/ HTTP/1.1").as_bytes(), false, true), Match(App::Http));
    }
}
