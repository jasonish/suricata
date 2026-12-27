//! ssl_state argument tests from src/tests/detect-ssl-state.c.
use super::HandshakeTest;

#[test]
fn ssl_state01() {
    let test = HandshakeTest::parse("client_hello").unwrap();
    assert_eq!((test.flags, test.negated), (1, 0));
}

#[test]
fn ssl_state02() {
    let test = HandshakeTest::parse("server_hello , client_hello").unwrap();
    assert_eq!((test.flags, test.negated), (3, 0));
}

#[test]
fn ssl_state03() {
    let test = HandshakeTest::parse("server_hello , client_keyx , client_hello").unwrap();
    assert_eq!((test.flags, test.negated), (7, 0));
}

#[test]
fn ssl_state04() {
    let test = HandshakeTest::parse("server_hello , client_keyx , client_hello , server_keyx , unknown").unwrap();
    assert_eq!((test.flags, test.negated), (31, 0));
}

#[test]
fn ssl_state05() {
    assert!(HandshakeTest::parse(", server_hello , client_keyx , client_hello , server_keyx , unknown").is_err());
}

#[test]
fn ssl_state06() {
    assert!(HandshakeTest::parse("server_hello , client_keyx , client_hello , server_keyx , unknown , ").is_err());
}

#[test]
fn ssl_state08() {
    let test = HandshakeTest::parse("server_hello|client_hello").unwrap();
    assert_eq!((test.flags, test.negated), (3, 0));
}

#[test]
fn ssl_state_parse_negate() {
    let test = HandshakeTest::parse("!client_hello").unwrap();
    assert_eq!((test.flags, test.negated), (1, 1));
    let test = HandshakeTest::parse("!client_hello,!server_hello").unwrap();
    assert_eq!((test.flags, test.negated), (3, 3));
}
