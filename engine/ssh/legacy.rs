//! Original banner and record deliveries from src/app-layer-ssh.c.
use super::*;

#[derive(Default)]
struct Parser {
    state: State,
    buffered: [Vec<u8>; 2],
    records: [Vec<u64>; 2],
}

impl Parser {
    fn feed(&mut self, dir: usize, chunk: &[u8]) -> usize {
        let input = &mut self.buffered[dir];
        input.extend_from_slice(chunk);
        let consumed = self.state.sides[dir].feed(input, dir != 0, false, |id, _, _| {
            self.records[dir].push(id);
        });
        input.drain(..consumed);
        consumed
    }
}

fn check(dir: usize, chunks: &[&[u8]], phase: usize, software: Option<&[u8]>) {
    let mut parser = Parser::default();
    for chunk in chunks {
        parser.feed(dir, chunk);
    }
    let side = &parser.state.sides[dir];
    assert_eq!(side.progress(), phase);
    if phase == 0 {
        assert_eq!(side.failure, Some(("invalid_banner", "banner")));
        assert!(side.protocol.is_empty() && side.software.is_empty());
    } else {
        assert!(side.failure.is_none());
        assert_eq!(side.protocol, b"2.0");
        if let Some(sw) = software { assert_eq!(side.software, sw); }
    }
    assert_eq!(parser.state.sides[1 - dir].progress(), 0);
}

#[test]
fn parser01() {
    check(0, &[
        b"SSH-2.0-MySSHClient-0.5.1\n",
    ], 1, Some(b"MySSHClient-0.5.1"));
}

#[test]
fn parser02() {
    check(0, &[
        b"SSH-2.0-MySSHClient-0.5.1 some comments...\n",
    ], 1, Some(b"MySSHClient-0.5.1"));
}

#[test]
fn parser03() {
    check(0, &[
        b"SSH-2.0 some comments...\n",
    ], 0, None);
}

#[test]
fn parser04() {
    check(1, &[
        b"SSH-2.0-MySSHClient-0.5.1\n",
    ], 1, Some(b"MySSHClient-0.5.1"));
}

#[test]
fn parser05() {
    check(1, &[
        b"SSH-2.0-MySSHClient-0.5.1 some comments...\n",
    ], 1, Some(b"MySSHClient-0.5.1"));
}

#[test]
fn parser06() {
    check(1, &[
        b"SSH-2.0 some comments...\n",
    ], 0, None);
}

#[test]
fn parser07() {
    check(0, &[
        b"SSH-2.",
        b"0-MySSHClient-0.5.1\r\n",
    ], 1, Some(b"MySSHClient-0.5.1"));
}

#[test]
fn parser08() {
    check(0, &[
        b"SSH-",
        b"2.",
        b"0-MySSHClient-0.5.1\r\n",
    ], 1, Some(b"MySSHClient-0.5.1"));
}

#[test]
fn parser09() {
    check(1, &[
        b"SSH-2.",
        b"0-MySSHClient-0.5.1\r\n",
    ], 1, Some(b"MySSHClient-0.5.1"));
}

#[test]
fn parser10() {
    check(1, &[
        b"SSH-",
        b"2.",
        b"0-MySSHClient-0.5.1\r\n",
    ], 1, Some(b"MySSHClient-0.5.1"));
}

#[test]
fn parser11() {
    check(0, &[
        b"SSH-2.0-MySSHClient-0.5.1\r\n",
        b"\x00\x00\x00\x03\x01\x15\x00",
    ], 2, Some(b"MySSHClient-0.5.1"));
}

#[test]
fn parser12() {
    check(0, &[
        b"SSH-2.0-MySSHClient-0.5.1\r\n",
        b"\x00\x00\x00\x03\x01\x11\x00",
        b"\x00\x00\x00\x03\x01\x15\x00",
    ], 2, Some(b"MySSHClient-0.5.1"));
}

#[test]
fn parser13() {
    check(0, &[
        b"SSH-2.0-MySSHClient-0.5.1\r\n",
        b"\x00\x00\x00\x02\x01\x11",
        b"\x00\x00\x00\x02\x01\x15",
    ], 2, Some(b"MySSHClient-0.5.1"));
}

#[test]
fn parser14() {
    check(0, &[
        b"SSH-2.0-MySSHClient-0.5.1\r\n",
        b"\x00\x00\x00\x10\x01\x11\x00",
        b"\x01\x02\x03\x04\x05\x06\x07\x08",
        b"\t\x10\x11\x12\x13\x00",
        b"\x00\x00\x02\x01\x15",
    ], 2, Some(b"MySSHClient-0.5.1"));
}

#[test]
fn parser15() {
    check(0, &[
        b"SSH-2.0-MySSHClient-0.5.1\r\n",
        b"\x00\x00\x00\x10\x01\x11\x00",
        b"\x01\x02\x03\x04\x05\x06\x07\x08",
        b"\t\x10\x11\x12\x13\x00",
        b"\x00\x00\x02\x01\x14\x00\x00\x00\x02\x01\x15",
    ], 2, Some(b"MySSHClient-0.5.1"));
}

#[test]
fn parser16() {
    check(1, &[
        b"SSH-",
        b"2.0-MySSHClient-0.5.1\r\n",
        b"\x00\x00\x00\x03\x01\x15\x00",
    ], 2, Some(b"MySSHClient-0.5.1"));
}

#[test]
fn parser17() {
    check(1, &[
        b"SSH-",
        b"2.0-MySSHClient-0.5.1\r\n",
        b"\x00\x00\x00\x03\x01\x11\x00",
        b"\x00\x00\x00\x03\x01\x15\x00",
    ], 2, Some(b"MySSHClient-0.5.1"));
}

#[test]
fn parser18() {
    let mut parser = Parser::default();
    parser.feed(1, b"SSH-2.0-OpenSSH_4.7p1 Debian-8ubuntu3\r\n");
    parser.feed(0, b"SSH-");
    parser.feed(0, b"2.0-MySSHClient-0.5.1\r\n");
    parser.feed(1, b"\x00\x00\x00\x03\x01\x15");
    parser.feed(0, b"\x00\x00\x00\x03\x01\x15\x00");
    assert_eq!(parser.state.sides[1].progress(), 2);
    assert!(parser.state.encrypted());
}

#[test]
fn parser19() {
    let software = b"abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijkl";
    check(1, &[
        b"SSH-",
        b"2.0-",
        b"abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijkl\r",
        b"\x00\x00\x00\x03\x01\x15\x00",
    ], 2, Some(software));
}

#[test]
fn parser20() {
    check(1, &[
        b"SSH-",
        b"2.0-",
        b"abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklm\r",
        b"abcdef\r\x00\x00\x00\x06\x01\x15\x00\x00",
    ], 2, None);
}

#[test]
fn parser21() {
    check(1, &[
        b"SSH-",
        b"2.0-",
        b"abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxy",
        b"libssh\r\x00\x00\x00\x06\x01\x15\x00\x00\x00",
    ], 2, None);
}

#[test]
fn parser22() {
    check(1, &[
        b"SSH-",
        b"2.0-",
        b"libssh\r\x00\x00\x00\x06\x01\x11\x00\x00\x00\x00\x00\x00\x00\x06\x01\x11\x00\x00\x00\x00\x00\x00\x00\x06\x01\x11\x00\x00\x00\x00\x00\x00\x00\x06\x01\x11\x00\x00\x00\x00\x00\x00\x00\x06\x01\x11\x00\x00\x00\x00\x00\x00\x00\x06\x01\x11\x00\x00\x00\x00\x00\x00\x00\x06\x01\x11\x00\x00\x00\x00\x00\x00\x00\x06\x01\x11\x00\x00\x00\x00\x00\x00\x00\x06\x01\x11\x00\x00\x00\x00\x00\x00\x00\x06\x01\x11\x00\x00\x00\x00\x00\x00\x00\x06\x01\x11\x00\x00\x00\x00\x00\x00\x00\x06\x01\x11\x00\x00\x00\x00\x00\x00\x00\x06\x01\x11\x00\x00\x00\x00\x00\x00\x00\x06\x01\x11\x00\x00\x00\x00\x00\x00\x00\x06\x01\x11\x00\x00\x00\x00\x00\x00\x00\x06\x01\x11\x00\x00\x00\x00\x00\x00\x00\x06\x01\x11\x00\x00\x00\x00\x00\x00\x00\x06\x01\x11\x00\x00\x00\x00\x00\x00\x00\x06\x01\x11\x00\x00\x00\x00\x00\x00\x00\x06\x01\x11\x00\x00\x00\x00\x00\x00\x00\x06\x01\x11\x00\x00\x00\x00\x00\x00\x00\x06\x01\x11\x00\x00\x00\x00\x00\x00\x00\x06\x01\x11\x00\x00\x00\x00\x00\x00\x00\x06\x01\x11\x00\x00\x00\x00\x00\x00\x00\x06\x01\x11\x00\x00\x00\x00\x00\x00\x00\x06\x01\x11\x00\x00\x00\x00\x00\x00\x00\x06\x01\x11\x00\x00\x00\x00\x00\x00\x00\x06\x01\x11\x00\x00\x00\x00\x00\x00\x00\x06\x01\x11\x00\x00\x00\x00\x00\x00\x00\x06\x01\x15\x00\x00\x00",
    ], 2, Some(b"libssh"));
}

#[test]
fn parser23() {
    check(0, &[
        b"SSH-2.0\r-MySSHClient-0.5.1\n",
    ], 0, None);
}

#[test]
fn parser24() {
    check(0, &[
        b"SSH-2.0-\rMySSHClient-0.5.1\n",
    ], 1, None);
}

#[test]
fn parser25() {
    check(0, &[
        b"\n",
    ], 0, None);
}

#[test]
fn parser26() {
    let [client, server] = crate::firewall::SSH;
    assert_eq!(client, ["request_banner", "request_kex", "request_session"]);
    assert_eq!(server, ["response_banner", "response_kex", "response_session"]);
    for name in [
        "request_in_progress", "request_banner_done", "request_finished", "response_finished",
        "request_done", "response_done", "request_nosuchstate", "request_banner_wait_eol",
    ] {
        assert!(!client.contains(&name) && !server.contains(&name));
    }
    assert!(!client.contains(&"response_banner"));
    assert!(client.get(3).is_none() && server.get(3).is_none());
}

#[test]
fn parser27() {
    check(0, &[
        b"SSH-2.0-MySSHClient-0.5.1\r\n",
        b"\x00\x00\x00\x03\x01\x15\x00",
    ], 2, None);
}

#[test]
fn parser28() {
    let mut parser = Parser::default();
    parser.feed(0, b"SSH-bogus\r\n");
    assert!(parser.state.sides[0].updated);
    assert_eq!(parser.state.sides[0].failure, Some(("invalid_banner", "banner")));
    assert_eq!(parser.state.sides[0].progress(), 0);
    assert_eq!(parser.state.sides[1].progress(), 0);
    let mut parser = Parser::default();
    parser.feed(0, b"SSH-2.0-TestClient-1.0\r\n");
    parser.state.sides[0].updated = false;
    parser.feed(0, b"\x00\x00\x00\x00\x08!\x00\x00");
    assert!(parser.state.sides[0].updated);
    assert_eq!(parser.state.sides[0].failure, Some(("invalid_record", "kex")));
    assert_eq!(parser.state.sides[0].progress(), 1);
    parser.feed(0, b"\x00\x00\x00\x03\x01\x15\x00");
    assert_eq!(parser.state.sides[0].progress(), 1);
    assert!(!parser.state.sides[0].new_keys);
}

#[test]
fn parser29() {
    let mut parser = Parser::default();
    for chunk in [
        b"SSH-2.0-Client-1.0\r\n".as_slice(),
        b"\x00\x00\x00\x1d\x002abcdefghij", b"klmn",
        b"opqrstuvwxyz{", b"|}~",
    ] {
        parser.state.sides[0].updated = false;
        parser.feed(0, chunk);
        assert!(parser.state.sides[0].updated);
        assert_eq!(parser.state.sides[0].progress(), 1);
    }
    assert_eq!(parser.records[0], [0]);
    assert_eq!(parser.buffered[0], b"|}~");
}

#[test]
fn parser30() {
    let mut parser = Parser::default();
    let mut line = [b'A'; 300];
    line[..8].copy_from_slice(b"SSH-2.0-");
    parser.feed(0, &line);
    assert_eq!(parser.state.sides[0].progress(), 0);
    assert!(parser.state.sides[0].long_banner);
    parser.feed(0, b"\r\n");
    assert_eq!(parser.state.sides[0].progress(), 1);
    parser.feed(0, b"\x00\x00\x00\x00\x08!\x00\x00");
    assert!(parser.state.failed());
    assert_eq!(parser.state.sides[0].progress(), 1);
    assert_eq!(parser.state.sides[1].progress(), 0);
    let mut parser = Parser::default();
    parser.feed(0, &[b'X'; 300]);
    assert!(parser.state.failed());
    assert_eq!(parser.state.sides[0].progress(), 0);
    assert_eq!(parser.state.sides[1].progress(), 0);
}

#[test]
fn parser31() {
    let mut parser = Parser::default();
    parser.feed(0, b"SSH-bogus\r\n");
    assert!(parser.state.failed());
    let mut parser = Parser::default();
    parser.feed(0, b"SSH-2.0-TestClient-1.0\r\n");
    assert!(!parser.state.failed());
    parser.feed(1, b"SSH-2.0-TestClient-1.0\r\n");
    assert!(!parser.state.failed());
    parser.feed(1, b"\x00\x00\x00\x00\x00\x00");
    assert!(parser.state.failed());
}

#[test]
fn parser32() {
    let mut parser = Parser::default();
    assert_eq!(parser.feed(0, b"SSH-2.0-TestClient-1.0"), 0);
    assert!(parser.state.sides[0].updated);
    assert!(parser.state.sides[0].protocol.is_empty());
    parser.state.sides[0].updated = false;
    parser.feed(0, b"\r\n");
    assert!(parser.state.sides[0].updated);
    assert_eq!(parser.state.sides[0].progress(), 1);
}

#[test]
fn parser33() {
    let mut parser = Parser::default();
    parser.feed(0, b"SSH-bogus\r\n");
    parser.feed(1, b"SSH-2.0-TestClient-1.0\r\n");
    parser.feed(1, b"\x00\x00\x00\x03\x01\x15\x00");
    assert_eq!(parser.state.sides[0].progress(), 0);
    assert_eq!(parser.state.sides[1].progress(), 2);
    assert!(!parser.state.encrypted());
}

#[test]
fn parser34() {
    let mut flow = crate::legacy::established_tcp(22);
    flow.ssh = Some(Default::default());
    let mut sink = crate::legacy::Alerts::default();
    let mut counts = Stats::default();
    let frames = crate::legacy::tcp_exchange(22, &[
        (true, b"SSH-2.0-TestServer-1.0\r\n"),
        (false, b"SSH-2.0-TestClient-1.0\r\n"),
        (false, b"\x00\x00\x00\x00\x00\x00"),
        (false, b"\x00\x00\x00\x03\x01\x15\x00"),
    ]);
    let budget = crate::stream::Budget::default();
    let mut hosts = crate::hostbits::Table::default();
    let mut inspection = crate::driver::Inspection::finish(&mut hosts);
    for (n, dir) in [(3, 1), (5, 0), (7, 0), (9, 0)] {
        let packet = Packet::decode(101, &frames[n], false).unwrap();
        flow.streams[dir].get_or_insert_with(|| Box::new(budget.stream())).accept(&packet);
        if dir != 0 { continue }
        process(&mut flow, (dir, None, Some(n as u64)), Default::default(), None, &mut counts, &mut sink, &mut inspection).unwrap();
        let state = flow.ssh.as_ref().unwrap();
        assert_eq!(state.sides[0].progress(), 1);
        assert_eq!(state.failed(), n >= 7);
        if n == 7 { assert!(state.sides[0].updated); }
    }
    process(&mut flow, (1, None, None), Default::default(), None, &mut counts, &mut sink, &mut inspection).unwrap();
    let state = flow.ssh.as_ref().unwrap();
    assert_eq!(state.sides[1].progress(), 0);
    assert_eq!(counts.ssh_errors, 1);
}

#[test]
fn parser35() {
    let mut parser = Parser::default();
    parser.feed(0, b"SSH-2.0-TestClient-1.0\r\n");
    parser.feed(1, b"SSH-2.0-TestClient-1.0\r\n");
    parser.feed(1, b"\x00\x00\x00\x03\x01\x15\x00");
    assert!(!parser.state.encrypted());
    parser.feed(0, b"\x00\x00\x00\x03\x01\x15");
    assert!(parser.state.encrypted());
    assert_eq!(parser.state.sides[0].progress(), 2);
    parser.feed(0, b"\x00");
    assert!(parser.state.encrypted());
    assert!(!parser.state.failed());
}
