//! Bounded string comparison cases from util-memcmp.c.
use super::*;

fn prefix(pattern: &[u8], data: &[u8], nocase: bool) -> bool {
    let mut content = Content::new(Buffer::Payload, pattern.to_vec());
    content.nocase = nocase;
    content.start = true;
    content.matches(data)
}

#[test]
fn memcmp01() {
    assert!(prefix(b"abcd", b"abcd", false));
}

#[test]
fn memcmp02() {
    assert!(prefix(b"abcdabcdabcdabcd", b"abcdabcdabcdabcd", false));
}

#[test]
fn memcmp03() {
    assert!(prefix(b"abcdabcd", b"abcdabcd", false));
}

#[test]
fn memcmp04() {
    assert!(!prefix(b"abcd", b"abcD", false));
}

#[test]
fn memcmp05() {
    assert!(!prefix(b"abcdabcdabcdabcd", b"abcDabcdabcdabcd", false));
}

#[test]
fn memcmp06() {
    assert!(!prefix(b"abcdabcd", b"abcDabcd", false));
}

#[test]
fn memcmp07() {
    assert!(prefix(b"abcd", b"abcde", false));
}

#[test]
fn memcmp08() {
    assert!(prefix(b"abcdabcdabcdabcd", b"abcdabcdabcdabcde", false));
}

#[test]
fn memcmp09() {
    assert!(prefix(b"abcdabcd", b"abcdabcde", false));
}

#[test]
fn memcmp10() {
    assert!(!prefix(b"abcd", b"Zbcde", false));
}

#[test]
fn memcmp11() {
    assert!(!prefix(b"abcdabcdabcdabcd", b"Zbcdabcdabcdabcde", false));
}

#[test]
fn memcmp12() {
    assert!(!prefix(b"abcdabcd", b"Zbcdabcde", false));
}

#[test]
fn memcmp13() {
    assert!(prefix(b"abcdefgh", b"AbCdEfGhIjK", true));
}

// The four profiling cases check the same 64 comparisons per
// iteration. Run the matrix once in unit tests and verify the total.
const LEFT: &[&[u8]] = &[
    b"0123456789012345",
    b"abc",
    b"abcdefghij",
    b"suricata",
    b"test",
    b"xyz",
    b"rrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrr",
    b"abcdefghijklmnopqrstuvwxyz",
];
const RIGHT: &[&[u8]] = &[
    b"1234567890123456",
    b"abc",
    b"abcdefghik",
    b"suricatb",
    b"test",
    b"xyz",
    b"rrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrr",
    b"abcdefghijklmnopqrstuvwxyz",
];

fn matrix(equal: impl Fn(&[u8], &[u8]) -> bool) {
    let mut mismatches = 0;
    for left in LEFT {
        for right in RIGHT {
            let len = left.len().min(right.len()) - 1;
            mismatches += usize::from(!equal(&left[..len], &right[..len]));
        }
    }
    assert_eq!(mismatches, 51);
}

#[test]
fn memcmp14() {
    matrix(|a, b| a == b);
}

#[test]
fn memcmp15() {
    matrix(|a, b| a.eq_ignore_ascii_case(b));
}

#[test]
fn memcmp16() {
    matrix(|a, b| prefix(a, b, false));
}

#[test]
fn memcmp17() {
    matrix(|a, b| prefix(a, b, true));
}

#[test]
fn memcmp18() {
    let pairs: &[(&[u8], &[u8], bool)] = &[
        (b"abcdefgh", b"!bcdefgh", false),
        (b"?bcdefgh", b"!bcdefgh", false),
        (b"!bcdefgh", b"abcdefgh", false),
        (b"!bcdefgh", b"?bcdefgh", false),
        (b"zbcdefgh", b"bbcdefgh", false),
        (b"abcdefgh12345678", b"!bcdefgh12345678", false),
        (b"?bcdefgh12345678", b"!bcdefgh12345678", false),
        (b"!bcdefgh12345678", b"abcdefgh12345678", false),
        (b"!bcdefgh12345678", b"?bcdefgh12345678", false),
        (b"bbcdefgh12345678", b"zbcdefgh12345678", false),
        (b"abcdefgh", b"abcdefgh", true),
        (b"abcdefgh", b"Abcdefgh", true),
        (b"abcdefgh12345678", b"Abcdefgh12345678", true),
    ];
    for &(a, b, equal) in pairs {
        assert_eq!(prefix(&a[..a.len()-1], b, true), equal);
    }
}
