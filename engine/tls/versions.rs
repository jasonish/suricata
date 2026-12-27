use super::*;

#[test]
fn case_insensitive() {
    let versions = Versions::parse("SSlv3").unwrap();
    assert!(versions.matches(0x300));
    assert!(!versions.matches(0x301));
}

#[test]
fn invalid_lists() {
    for input in ["2.5", "tls1.0, !", "tls1.0, !tls1.0", "tls1.1, tls1.1", "tls1.1, !tls1.2"] {
        assert!(Versions::parse(input).is_err(), "{input}");
    }
}

#[test]
fn list_and_negated() {
    let pair = Versions::parse("SSlv3 , tls1.0").unwrap();
    assert!(pair.matches(0x300) && pair.matches(0x301));
    let inverse = Versions::parse(" !tls1.2").unwrap();
    assert!(inverse.negated);
    assert!(!inverse.matches(0x303));
    assert!(inverse.matches(0x302));
}
