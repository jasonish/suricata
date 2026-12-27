//! Rule text and expected decoded messages from detect-msg.c.
use super::Rule;

#[test]
fn parse01() {
    let rule = Rule::parse(r#"alert tcp any any -> any any (msg:"flow stateless to_server"; flow:stateless,to_server; content:"flowstatelesscheck"; classtype:bad-unknown; sid: 40000002; rev: 1;)"#).unwrap();
    assert_eq!(rule.message, "flow stateless to_server");
}

#[test]
fn parse02() {
    let rule = Rule::parse(r#"alert tcp any any -> any any (msg:"msg escape tests \w\x\y\'\"\\;\:"; flow:to_server,established; content:"blah"; uricontent:"/blah/"; sid: 100;)"#).unwrap();
    assert_eq!(rule.message, r#"msg escape tests wxy'"\;:"#);
}

#[test]
fn parse03() {
    let rule = Rule::parse(r#"alert tcp any any -> any any (msg: "flow stateless to_server"; flow:stateless,to_server; content:"flowstatelesscheck"; classtype:bad-unknown; sid: 40000002; rev: 1;)"#).unwrap();
    assert_eq!(rule.message, "flow stateless to_server");
}
