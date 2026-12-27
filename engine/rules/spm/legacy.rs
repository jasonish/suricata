//! util-spm.c used three interchangeable implementations. Exercise
//! the same inputs against the common literal matcher, checking the
//! actual offset as well as membership.
use super::offsets;

#[test]
fn basic_search_test01() {
    let text = b"aBcDeFgHiJkLmNoPqRsTuVwXyZ";
    let needle = b"oPqRsT";
    assert_eq!(offsets(text, needle, false).next(), Some(14));
}

#[test]
fn basic_search_nocase_test01() {
    let text = b"aBcDeFgHiJkLmNoPqRsTuVwXyZ";
    let needle = b"OpQrSt";
    assert_eq!(offsets(text, needle, true).next(), Some(14));
}

#[test]
fn bs2bm_search_test01() {
    let text = b"aBcDeFgHiJkLmNoPqRsTuVwXyZ";
    let needle = b"oPqRsT";
    assert_eq!(offsets(text, needle, false).next(), Some(14));
}

#[test]
fn bs2bm_search_nocase_test01() {
    let text = b"aBcDeFgHiJkLmNoPqRsTuVwXyZ";
    let needle = b"OpQrSt";
    assert_eq!(offsets(text, needle, true).next(), Some(14));
}

#[test]
fn boyer_moore_search_test01() {
    let text = b"aBcDeFgHiJkLmNoPqRsTuVwXyZ";
    let needle = b"oPqRsT";
    assert_eq!(offsets(text, needle, false).next(), Some(14));
}

#[test]
fn boyer_moore_search_nocase_test01() {
    let text = b"aBcDeFgHiJkLmNoPqRsTuVwXyZ";
    let needle = b"OpQrSt";
    assert_eq!(offsets(text, needle, true).next(), Some(14));
}

#[test]
fn boyer_moore_search_nocase_test_issue130() {
    let text = b"Date: Mon, 23 Feb 2009 13:31:49 GMTServer: Apache\r\nWww-authenticate: Basic realm=\"Authentification user password\"\r\nVary: accept-language,accept-charset\r\nAccept-ranges: bytes\r\nConnection: close\r\nContent-type: text/html; charset=iso-8859-1\r\nContent-language: fr\r\nExpires: Mon, 23 Feb 2009 13:31:49 GMT\r\n\r\n";
    let needle = b"WWW-Authenticate: ";
    assert_eq!(offsets(text, needle, true).next(), Some(51));
}

#[test]
fn bs2bm_search_test02() {
    let text = b"aBcDeFgHiJkLmNoPqRsTuVwXyZ";
    let needle = b"oPQRsT";
    assert_eq!(offsets(text, needle, false).next(), None);
}

#[test]
fn bs2bm_search_nocase_test02() {
    let text = b"aBcDeFgHiJkLmNoPqRsTuVwXyZ";
    let needle = b"OpZrSt";
    assert_eq!(offsets(text, needle, true).next(), None);
}

#[test]
fn basic_search_test02() {
    let text = b"aBcDeFgHiJkLmNoPqRsTuVwXyZ";
    let needle = b"oPQRsT";
    assert_eq!(offsets(text, needle, false).next(), None);
}

#[test]
fn basic_search_nocase_test02() {
    let text = b"aBcDeFgHiJkLmNoPqRsTuVwXyZ";
    let needle = b"OpZrSt";
    assert_eq!(offsets(text, needle, true).next(), None);
}

#[test]
fn boyer_moore_search_test02() {
    let text = b"aBcDeFgHiJkLmNoPqRsTuVwXyZ";
    let needle = b"oPQRsT";
    assert_eq!(offsets(text, needle, false).next(), None);
}

#[test]
fn boyer_moore_search_nocase_test02() {
    let text = b"aBcDeFgHiJkLmNoPqRsTuVwXyZ";
    let needle = b"OpZrSt";
    assert_eq!(offsets(text, needle, true).next(), None);
}

#[test]
fn search_offsets_test01() {
    let needle = b"aBcDeFgHiJkLmNoPqRsTuVwXyZ";
    let mixed = b"aBcDeFgHiJkLmNoPqRsTuVwXyZ";
    for size in 1..=26 {
        for start in 0..=27-size {
            let mut text = [b'z'; 27];
            text[start..start + size].copy_from_slice(&mixed[..size]);
            assert_eq!(offsets(&text, &needle[..size], false).next(), Some(start));
        }
    }
}

#[test]
fn search_offsets_nocase_test01() {
    let needle = b"AbCdEfGhIjKlMnOpQrStUvWxYZ";
    let mixed = b"aBcDeFgHiJkLmNoPqRsTuVwXyZ";
    for size in 1..=26 {
        for start in 0..=27-size {
            let mut text = [b'z'; 27];
            text[start..start + size].copy_from_slice(&mixed[..size]);
            assert_eq!(offsets(&text, &needle[..size], true).next(), Some(start));
        }
    }
}

#[test]
fn spm_search_test01() {
    type Case = (&'static [u8], &'static [u8], bool, Option<usize>);
    let cases: &[Case] = &[
        (b"a", b"a", false, Some(0)),
        (b"a", b"A", true, Some(0)),
        (b"A", b"A", false, Some(0)),
        (b"A", b"a", true, Some(0)),
        (b"a", b"A", false, None),
        (b"A", b"a", false, None),
        (b"\x00", b"test\x00test", false, Some(4)),
        (b"\x00", b"testtest", false, None),
        (b"\n", b"new line\n", false, Some(8)),
        (b"\n", b"new line\x00\n", false, Some(9)),
        (b"\xff", b"abcdef\xff", false, Some(6)),
        (b"\xff", b"abcdef\xff", true, Some(6)),
        (b"$", b"dollar$", false, Some(6)),
        (b"^", b"caret^", false, Some(5)),
        (b"Suricata", b"This is a Suricata test", false, Some(10)),
        (b"Suricata", b"This is a suricata test", true, Some(10)),
        (b"Suricata", b"This is a suriCATA test", true, Some(10)),
        (b"suricata", b"This is a Suricata test", false, None),
        (b"Suricata", b"This is a Suricat_ test", false, None),
        (b"Suricata", b"This is a _uricata test", false, None),
        (b"foo", b"foofoofoo", false, Some(0)),
        (b"foo", b"_foofoofo", false, Some(1)),
        (b"FOO", b"foofoofoo", true, Some(0)),
        (b"FOO", b"_foofoofo", true, Some(1)),
        (b"FOO", b"foo Foo FOo fOo foO FOO", false, Some(20)),
        (b"foo", b"Foo FOo fOo foO FOO foo", false, Some(20)),
    ];
    for &(needle, text, nocase, expected) in cases {
        assert_eq!(offsets(text, needle, nocase).next(), expected, "{text:?} {needle:?}");
    }
}

#[test]
fn spm_search_test02() {
    let needles: &[&[u8]] = &[
        b"a", b"b", b"c", b":", b"/", b"\x7f",
        b"\xff", b"aa", b"aaa", b"aaaaaaaaaaaaaaaaaaaaaaa", b"suricata", b"meerkat",
        b"aardvark", b"raptor", b"marmot", b"lemming", b"Suricata", b"CAPS LOCK",
        b"mIxEd cAsE",
    ];
    for &needle in needles {
        for prefix in 0..32 {
            let mut text = vec![b' '; prefix];
            text.extend_from_slice(needle);
            assert_eq!(offsets(&text, needle, false).next(), Some(prefix));
            text.make_ascii_uppercase();
            assert_eq!(offsets(&text, needle, true).next(), Some(prefix));
        }
    }
}
