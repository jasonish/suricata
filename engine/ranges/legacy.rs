use super::*;

#[test]
fn concrete_range() {
    let (rest, range) = parser::http2_parse_check_content_range(b"bytes 12-25/100").unwrap();
    assert!(rest.is_empty());
    assert_eq!((range.start, range.end, range.size), (12, 25, 100));
}

#[test]
fn missing_size() {
    assert!(invalid(b"bytes 15335424-27514354/"));
}

#[test]
fn missing_end() {
    assert!(invalid(b"bytes 15335424-"));
}

#[test]
fn unknown_total() {
    let (rest, range) = parser::http2_parse_check_content_range(b"bytes 24-42/*").unwrap();
    assert!(rest.is_empty());
    assert_eq!((range.start, range.end, range.size), (24, 42, -1));
}
