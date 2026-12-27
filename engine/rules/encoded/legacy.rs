//! Option parsing and the payloads from the two legacy Base64 lists.
use super::{legacy_options, Settings};
use crate::rules::{Buffer, Condition, Content, Rule};

fn matcher(rule: &Rule) -> &Content {
    rule.conditions.iter().find_map(|c| match c {
        Condition::Content(content) => Some(content),
        _ => None,
    }).unwrap()
}

fn decoder(content: &Content) -> Settings {
    let settings = content.transforms.decode.unwrap();
    assert!(settings.legacy);
    settings
}

#[test]
fn option_order_and_spelling() {
    for (input, expected) in [
        ("bytes 1", (1, 0, false)),
        ("offset 9", (0, 9, false)),
        ("relative", (0, 0, true)),
        ("bytes 1, offset 2", (1, 2, false)),
        ("bytes 1, offset 2, relative", (1, 2, true)),
        ("offset 2, relative", (0, 2, true)),
    ] {
        assert_eq!(legacy_options(input).unwrap(), expected);
    }
    for input in ["bytes 1, offset 2, relatve", "byts 1, offset 2, relatve",
                  "bytes 1, offst 2, relatve", ""] {
        assert!(legacy_options(input).is_err(), "{input}");
    }
}

#[test]
fn decode_and_raw_content() {
    let rule = Rule::parse(r#"alert tcp any any -> any any (base64_decode; content:"content"; sid:1; rev:1;)"#).unwrap();
    assert!(matches!(matcher(&rule).buffer, Buffer::Payload));
    assert!(rule.conditions.iter().any(|c| matches!(c, Condition::Content(c)
        if c.transforms.decode.is_some_and(|s| s.standalone))));
    assert!(!matcher(&rule).matches(b"Y29udGVudA=="));
}

#[test]
fn whole_payload() {
    let rule = Rule::parse(r#"alert tcp any any -> any any (msg:"base64 test"; base64_decode; sid:1; rev:1;)"#).unwrap();
    let data = b"SGVsbG8gV29ybGQ=";
    let source = matcher(&rule);
    let setting = decoder(source);
    let input = data;
    assert!(setting.standalone);
    assert!(!source.matches(data));
    assert_eq!(setting.decode(input).unwrap(), b"Hello World");
}

#[test]
fn fixed_offset() {
    let rule = Rule::parse(r#"alert tcp any any -> any any (msg:"base64 test"; base64_decode: offset 8; sid:1; rev:1;)"#).unwrap();
    let data = b"aaaaaaaaSGVsbG8gV29ybGQ=";
    let source = matcher(&rule);
    let setting = decoder(source);
    let input = data;
    assert!(setting.standalone);
    assert!(!source.matches(data));
    assert_eq!(setting.decode(input).unwrap(), b"Hello World");
}

#[test]
fn past_end() {
    let rule = Rule::parse(r#"alert tcp any any -> any any (msg:"base64 test"; base64_decode: bytes 16, offset 32; sid:1; rev:1;)"#).unwrap();
    let data = b"SGVsbG8gV29ybGQ=";
    let source = matcher(&rule);
    let setting = decoder(source);
    let input = data;
    assert!(setting.standalone);
    assert!(!source.matches(data));
    assert!(setting.decode(input).is_none());
}

#[test]
fn after_raw_content() {
    let rule = Rule::parse(r#"alert tcp any any -> any any (msg:"base64 test"; content:"aaaaaaaa"; base64_decode: relative; sid:1; rev:1;)"#).unwrap();
    let data = b"aaaaaaaaSGVsbG8gV29ybGQ=";
    let source = matcher(&rule);
    let setting = decoder(&source.following[0]);
    assert!(setting.relative);
    let input = &data[source.bytes.len()..];
    assert!(setting.standalone);
    assert!(!source.matches(data));
    assert_eq!(setting.decode(input).unwrap(), b"Hello World");
}

#[test]
fn smtp_decoded_content() {
    let rule = Rule::parse(r#"alert smtp any any -> any any (msg:"DetectBase64DataSetupTest"; base64_decode; base64_data; content:"content"; sid:1; rev:1;)"#).unwrap();
    let content = matcher(&rule);
    assert!(matches!(content.buffer, Buffer::Payload));
    assert!(!decoder(content).standalone);
    assert!(content.matches(b"Y29udGVudA=="));
    assert!(!content.matches(b"content"));
}

#[test]
fn tag_after_decoded_file_content() {
    let rule = Rule::parse(r#"alert tcp any any -> any any (msg:"some b64thing"; flow:established,from_server; file_data; content:"sometext"; fast_pattern; base64_decode:relative; base64_data; content:"foobar"; nocase; tag:session,120,seconds; sid:1111111; rev:1;)"#).unwrap();
    assert_eq!(rule.tags.len(), 1);
    let file = matcher(&rule);
    assert!(decoder(&file.following[0]).relative);
    assert!(file.matches(b"sometextRk9PQkFS"));
}
