//! Action order and defaults from src/util-action.c.
use crate::config::from_yaml;
use crate::rules::{order, Rule};

fn rules() -> Vec<Rule> {
    ["alert", "reject", "drop", "pass"].into_iter().enumerate().map(|(i, action)|
        Rule::parse(&format!("{action} tcp any any -> any any (sid:{};)", i + 1)).unwrap()).collect()
}

fn ids(group: &[Rule]) -> Vec<u32> {
    group.iter().map(|r| r.sid).collect()
}

fn check(text: &str, valid: bool, expected: [u32; 4]) {
    let mut group = rules();
    order(&mut group, &Default::default()).unwrap();
    let config = from_yaml(text);
    assert_eq!(order(&mut group, &config).is_ok(), valid);
    assert_eq!(ids(&group), expected);
}

#[test]
fn action01() {
    check("%YAML 1.1\n---\naction-order:\n  - alert\n  - drop\n  - reject\n  - alert\n",
        false, [4, 3, 2, 1]);
}

#[test]
fn action02() {
    check("%YAML 1.1\n---\naction-order:\n  - alert\n  - drop\n  - reject\n  - ftw\n",
        false, [4, 3, 2, 1]);
}

// The same source case is registered a second time. Recheck the
// invalid keyword after a non-default order is already installed.
#[test]
fn action02_reload() {
    let mut group = rules();
    order(&mut group, &from_yaml("action-order: [alert, drop, reject, pass]")).unwrap();
    assert!(order(&mut group, &from_yaml("%YAML 1.1\n---\naction-order:\n  - alert\n  - drop\n  - reject\n  - ftw\n")).is_err());
    assert_eq!(ids(&group), [1, 3, 2, 4]);
}

#[test]
fn action03() {
    check("%YAML 1.1\n---\naction-order:\n  - alert\n  - drop\n  - reject\n",
        false, [4, 3, 2, 1]);
}

#[test]
fn action04() {
    check("%YAML 1.1\n---\naction-order:\n",
        false, [4, 3, 2, 1]);
}

#[test]
fn action05() {
    check("%YAML 1.1\n---\naction-order:\n  - alert\n  - drop\n  - reject\n  - pass\n  - whatever\n",
        false, [4, 3, 2, 1]);
}

#[test]
fn action06() {
    check("%YAML 1.1\n---\naction-order:\n  - alert\n  - drop\n  - reject\n  - pass\n",
        true, [1, 3, 2, 4]);
}

#[test]
fn action07() {
    check("%YAML 1.1\n---\naction-order:\n  - pass\n  - alert\n  - drop\n  - reject\n",
        true, [4, 1, 3, 2]);
}

#[test]
fn action08() {
    check("%YAML 1.1\n---\n",
        true, [4, 3, 2, 1]);
}

#[test]
fn partial_prefix_does_not_inherit_the_default_tail() {
    for text in ["action-order: []", "action-order: [pass, drop, reject]"] {
        check(text, false, [4, 3, 2, 1]);
    }
}

#[test]
fn apply_reject() {
    let mut frame = super::tcp_frame(80, 0, 1, 1, 24, b"Hi all!");
    frame[12..20].copy_from_slice(&[192, 168, 1, 5, 192, 168, 1, 1]);
    frame[20..22].copy_from_slice(&41424u16.to_be_bytes());
    let result = super::replay_stats(101, &[frame], &[r#"reject tcp any any -> any 80 (content:"Hi all"; sid:1; rev:1;)"#], true);
    assert_eq!(result.sids, [1]);
    assert_eq!(result.rule_actions, (1, 1));
    assert_eq!(result.packet_actions, [(true, Some(crate::verdict::Reject::Source))]);
}

#[test]
fn apply_drop() {
    let mut frame = super::tcp_frame(80, 0, 1, 1, 24, b"Hi all!");
    frame[12..20].copy_from_slice(&[192, 168, 1, 5, 192, 168, 1, 1]);
    frame[20..22].copy_from_slice(&41424u16.to_be_bytes());
    let result = super::replay_stats(101, &[frame], &[r#"drop tcp any any -> any any (msg:"sig 1"; content:"Hi all"; sid:1;)"#], true);
    assert_eq!(result.sids, [1]);
    assert_eq!(result.rule_actions, (1, 0));
    assert_eq!(result.packet_actions, [(true, None)]);
}

#[test]
fn raw_application_actions_respect_scope_and_suppression() {
    let frames = super::tcp_exchange(21, &[
        (true, b"220 FTP ready\r\n"), (false, b"QUIT\r\n"), (true, b"221 Bye\r\n"),
    ]);
    for (action, option, verdict, visible) in [
        ("drop", "", Some(crate::rules::Action::Drop), true),
        ("drop:packet", "", None, true),
        ("drop", "noalert;", Some(crate::rules::Action::Drop), false),
        ("pass", "", Some(crate::rules::Action::Pass), false),
    ] {
        let rule = format!(r#"{action} ftp any any -> any any (content:"QUIT"; {option} sid:1;)"#);
        let result = super::replay_stats(101, &frames, &[&rule], true);
        assert_eq!(result.actions, [verdict], "{rule}");
        assert_eq!(result.sids, if visible { vec![1] } else { vec![] }, "{rule}");
    }
}
