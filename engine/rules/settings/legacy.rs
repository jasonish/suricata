use super::*;

fn settings(yaml: &str) -> Settings { Settings::load(&crate::config::from_yaml(yaml)).unwrap() }

const MEDIUM: &str = r#"%YAML 1.1
---
detect-engine:
  - profile: medium
  - custom-values:
      toclient_src_groups: 2
      toclient_dst_groups: 2
      toclient_sp_groups: 2
      toclient_dp_groups: 3
      toserver_src_groups: 2
      toserver_dst_groups: 4
      toserver_sp_groups: 2
      toserver_dp_groups: 25
"#;

#[test]
fn modern_settings_override_legacy() {
    let yaml = format!("{MEDIUM}  - inspection-recursion-limit: 19\ndetect:\n  profile: lowest\n  inspection-recursion-limit: 010\n");
    let current = settings(&yaml);
    assert_eq!(current.groups, [25, 15]);
    assert_eq!(current.recursion, 8);
    assert_eq!(settings("detect: {profile: highest}").groups, [75, 75]);
    assert!(Settings::load(&crate::config::from_yaml("detect: {profile: huge}")).is_err());
}

#[test]
fn unlimited() {
    let settings = settings(&format!("{MEDIUM}  - inspection-recursion-limit: 0\n"));
    assert_eq!(settings.recursion, 0);
}

#[test]
fn null_default() {
    let settings = settings(&format!("{MEDIUM}  - inspection-recursion-limit:\n"));
    assert_eq!(settings.recursion, 3000);
}

#[test]
fn absent_default() {
    let settings = settings(MEDIUM);
    assert_eq!(settings.recursion, 3000);
}

#[test]
fn explicit_recursion() {
    let settings = settings(&format!("{MEDIUM}  - inspection-recursion-limit: 10\n"));
    assert_eq!(settings.recursion, 10);
}

#[test]
fn custom_groups() {
    let settings = settings("%YAML 1.1\n---\ndetect-engine:\n  - profile: custom\n  - custom-values:\n      toclient-groups: 23\n      toserver-groups: 27\n");
    assert_eq!(settings.groups, [27, 23]);
}

#[test]
fn invalid_groups() {
    let settings = settings("%YAML 1.1\n---\ndetect-engine:\n  - profile: custom\n  - custom-values:\n      toclient-groups: BA\n      toserver-groups: BA\n  - inspection-recursion-limit: 10\n");
    assert_eq!(settings.groups, [40, 20]);
}
