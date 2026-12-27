//! RPC program, version and procedure masks from src/detect-rpc.c.
use super::Call;

#[test]
fn rpc_parse01() {
    let call = Call::parse("123,444,555").unwrap();
    assert_eq!((call.program, call.version, call.procedure), (123, Some(444), Some(555)));
}

#[test]
fn rpc_parse02() {
    let call = Call::parse("111,222,333").unwrap();
    assert_eq!((call.program, call.version, call.procedure), (111, Some(222), Some(333)));
}

#[test]
fn rpc_parse03() {
    let call = Call::parse("111,*,333").unwrap();
    assert_eq!((call.program, call.version, call.procedure), (111, None, Some(333)));
    let call = Call::parse("111,222,*").unwrap();
    assert_eq!((call.program, call.version, call.procedure), (111, Some(222), None));
    let call = Call::parse("111,*,*").unwrap();
    assert_eq!((call.program, call.version, call.procedure), (111, None, None));
    let call = Call::parse("111,222").unwrap();
    assert_eq!((call.program, call.version, call.procedure), (111, Some(222), None));
    let call = Call::parse("111").unwrap();
    assert_eq!((call.program, call.version, call.procedure), (111, None, None));
}

#[test]
fn rpc_parse04() {
    assert!(Call::parse("").is_err());
}

#[test]
fn rpc_parse05() {
    assert!(Call::parse("111,aaa,*").is_err());
}
