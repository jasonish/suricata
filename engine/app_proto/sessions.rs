//! Packet-by-packet protocol assignments from src/app-layer.c.
use super::App::{self, Unknown as U, Failed as F, Http as H, Dcerpc as D};
use crate::legacy::{replay_with, tcp_frame};

type Step<'a> = (usize, u32, u32, u8, &'a [u8], [App; 3]);

fn check(steps: &[Step<'_>]) {
    // The original fixtures have no registered destination port.
    const PORT: u16 = 0;
    let mut frames = vec![
        tcp_frame(PORT, 0, 0, 0, 2, &[]),
        tcp_frame(PORT, 1, 0, 1, 18, &[]),
        tcp_frame(PORT, 0, 1, 1, 16, &[]),
    ];
    for &(dir, seq, ack, flags, bytes, _) in steps {
        frames.push(tcp_frame(PORT, dir, seq, ack, flags, bytes));
    }
    let policy = crate::flow::Policy::from_config(&Default::default()).unwrap();
    let trace = replay_with(101, &frames, &[], policy, true);
    assert_eq!(trace.protocols.len(), frames.len());
    for (i, states) in trace.protocols.iter().enumerate() {
        let expected = if i < 3 { [U; 3] } else { steps[i-3].5 };
        assert_eq!(states[..3], expected.map(App::name), "packet {}", i + 1);
    }
}

const REQUEST: &[u8] = b"GET /index.html HTTP/1.0\r\nHost: localhost\r\nUser-Agent: ApacheBench/2.3\r\nAccept: */*\r\n\r\n";
const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nDate: Fri, 23 Sep 2011 06:29:39 GMT\r\nServer: Apache/2.2.15 (Unix) DAV/2\r\nLast-Modified: Thu, 04 Nov 2010 15:04:46 GMT\r\nETag: \"ab8965-2c-4943b7a7f7f80\"\r\nAccept-Ranges: bytes\r\nContent-Length: 44\r\nConnection: close\r\nContent-Type: text/html\r\nX-Pad: avoid browser bug\r\n\r\n<html><body><h1>It works!</h1></body></html>";

#[test]
fn layer_01() {
    check(&[
        (0, 1, 1, 24, REQUEST, [U, U, U]),
        (1, 1, 88, 24, RESPONSE, [H, H, U]),
        (0, 88, 328, 16, &[], [H, H, H]),
    ]);
}

#[test]
fn layer_02() {
    check(&[
        (0, 1, 1, 24, b"GE", [U, U, U]),
        (1, 1, 3, 16, &[], [U, U, U]),
        (0, 3, 1, 24, &REQUEST[2..], [U, U, U]),
        (1, 1, 88, 24, RESPONSE, [H, H, U]),
        (0, 88, 328, 16, &[], [H, H, H]),
    ]);
}

#[test]
fn layer_03() {
    let mut response = RESPONSE.to_vec();
    response[..1].copy_from_slice(b"X");
    check(&[
        (0, 1, 1, 24, REQUEST, [U, U, U]),
        (1, 1, 88, 24, &response, [H, H, U]),
        (0, 88, 328, 16, &[], [H, H, F]),
    ]);
}

#[test]
fn layer_04() {
    check(&[
        (0, 1, 1, 24, REQUEST, [U, U, U]),
        (1, 1, 88, 24, b"XTTP", [H, H, U]),
        (0, 88, 5, 16, &[], [H, H, U]),
        (1, 5, 88, 24, &RESPONSE[4..], [H, H, U]),
        (0, 88, 328, 16, &[], [H, H, F]),
    ]);
}

#[test]
fn layer_05() {
    let mut request = REQUEST.to_vec();
    request[..1].copy_from_slice(b"H");
    check(&[
        (0, 1, 1, 24, &request, [U, U, U]),
        (1, 1, 88, 24, RESPONSE, [U, U, U]),
        (0, 88, 328, 16, &[], [H, F, H]),
    ]);
}

#[test]
fn layer_06() {
    check(&[
        (1, 1, 1, 24, RESPONSE, [U, U, U]),
        (0, 1, 328, 24, REQUEST, [H, U, H]),
        (1, 328, 88, 24, &[], [H, H, H]),
    ]);
}

#[test]
fn layer_07() {
    let mut response = RESPONSE.to_vec();
    response[..6].copy_from_slice(b"\x05\x00MB\x00\x01");
    check(&[
        (0, 1, 1, 24, REQUEST, [U, U, U]),
        (1, 1, 88, 24, &response, [H, H, U]),
        (0, 88, 328, 16, &[], [H, H, D]),
    ]);
}

#[test]
fn layer_09() {
    let mut response = RESPONSE.to_vec();
    response[..2].copy_from_slice(b"Ut");
    check(&[
        (0, 1, 1, 24, b"GGI /ind", [U, U, U]),
        (1, 1, 9, 24, &[], [U, U, U]),
        (0, 9, 1, 24, b"DDE /ind\xff", [U, U, U]),
        (1, 1, 18, 24, &response, [U, U, U]),
        (0, 18, 328, 16, &[], [F, F, F]),
    ]);
}

#[test]
fn layer_10() {
    let mut response = RESPONSE.to_vec();
    response[..2].copy_from_slice(b"Ut");
    check(&[
        (0, 1, 1, 24, b"GGI /indGGI /ind\xff", [U, U, U]),
        (1, 1, 18, 24, &[], [U, U, U]),
        (1, 1, 18, 24, &response, [U, U, U]),
        (0, 18, 328, 16, &[], [F, F, F]),
    ]);
}

#[test]
fn layer_11() {
    check(&[
        (0, 1, 1, 24, b"GGI /indGGI /ind\xff", [U, U, U]),
        (1, 1, 18, 24, &[], [U, U, U]),
        (1, 1, 18, 24, b"UtTP", [U, U, U]),
        (0, 18, 5, 16, &[], [U, U, U]),
        (1, 5, 18, 24, &RESPONSE[4..], [U, U, U]),
        (0, 18, 328, 16, &[], [F, F, F]),
    ]);
}
