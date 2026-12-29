//! CPU affinity and priority cases from src/util-affinity.c.
use super::*;

// Use a fixed topology so ranges are independent of the build host.
const ALL: [usize; 8] = [0, 1, 2, 3, 4, 5, 6, 7];

fn parse(yaml: &str) -> Settings {
    let mut settings = Settings::default();
    settings.configure(&crate::config::from_yaml(yaml), ALL.len()).unwrap();
    settings
}

#[test]
fn threading_01() {
    let sets = parse(r#"%YAML 1.1
---
threading:
  cpu-affinity:
    management-cpu-set:
      cpu: [ 0 ]
    worker-cpu-set:
      cpu: [ 1, 2, 3 ]
"#);
    assert_eq!(sets.groups[MANAGEMENT].cpus, [0]);
    assert_eq!(sets.groups[WORKER].cpus, [1, 2, 3]);
}

#[test]
fn threading_02() {
    let sets = parse(r#"%YAML 1.1
---
threading:
  cpu-affinity:
    - worker-cpu-set:
        cpu: [ 1, 2 ]
"#);
    assert_eq!(sets.groups[WORKER].cpus, [1, 2]);
}

#[test]
fn threading_03() {
    let sets = parse(r#"%YAML 1.1
---
threading:
  cpu-affinity:
    worker-cpu-set:
      cpu: [ "0-3" ]
"#);
    assert_eq!(sets.groups[WORKER].cpus, [0, 1, 2, 3]);
}

#[test]
fn threading_04() {
    let sets = parse(r#"%YAML 1.1
---
threading:
  cpu-affinity:
    worker-cpu-set:
      cpu: [ 1, 3, 5 ]
"#);
    assert_eq!(sets.groups[WORKER].cpus, [1, 3, 5]);
}

#[test]
fn threading_05() {
    let sets = parse(r#"%YAML 1.1
---
threading:
  cpu-affinity:
    worker-cpu-set:
      cpu: [ "all" ]
"#);
    assert_eq!(sets.groups[WORKER].cpus, ALL);
}

#[test]
fn threading_06() {
    let mut sets = parse(r#"%YAML 1.1
---
threading:
  cpu-affinity:
    worker-cpu-set:
      cpu: [ 0, 1, 2, 3 ]
      prio:
        low: [ 0 ]
        medium: [ "1-2" ]
        high: [ 3 ]
        default: "medium"
"#);
    let worker = &sets.groups[WORKER];
    assert_eq!(worker.priorities, [vec![0], vec![1, 2], vec![3]]);
    assert_eq!(worker.default, 0);
    let actual = (0..5).map(|_| sets.assign(WORKER, None).unwrap().priority).collect::<Vec<_>>();
    assert_eq!(actual, [2, 0, 0, -2, 2]);
}

#[test]
fn threading_07() {
    let sets = parse(r#"%YAML 1.1
---
threading:
  cpu-affinity:
    worker-cpu-set:
      cpu: [ 0, 1 ]
      mode: "exclusive"
"#);
    assert!(sets.groups[WORKER].exclusive);
}

#[test]
fn threading_08() {
    let sets = parse(r#"%YAML 1.1
---
threading:
  cpu-affinity:
    worker-cpu-set:
      cpu: [ 0, 1, 2 ]
      threads: 4
"#);
    assert_eq!(sets.workers(), Some(4));
}

#[test]
fn threading_09() {
    let mut sets = parse(r#"%YAML 1.1
---
threading:
  cpu-affinity:
    worker-cpu-set:
      cpu: [ 0, 1 ]
      interface-specific-cpu-set:
        - interface: "eth0"
          cpu: [ 2, 3 ]
          mode: "exclusive"
"#);
    let children = &sets.groups[WORKER].interfaces;
    assert_eq!(children.len(), 1);
    assert_eq!(children["eth0"].cpus, [2, 3]);
    assert!(children["eth0"].exclusive);
    assert_eq!(sets.assign(WORKER, Some("eth0")).unwrap().cpus, [2]);
    assert_eq!(sets.assign(WORKER, Some("eth1")).unwrap().cpus, [0]);
    assert_eq!(sets.assign(WORKER, Some("eth0")).unwrap().cpus, [3]);
}

#[test]
fn threading_10() {
    let sets = parse(r#"%YAML 1.1
---
threading:
  cpu-affinity:
    receive-cpu-set:
      cpu: [ 0 ]
      interface-specific-cpu-set:
        - interface: "eth0"
          cpu: [ 1, 2 ]
        - interface: "eth1"
          cpu: [ 3, 4 ]
"#);
    let children = &sets.groups[RECEIVE].interfaces;
    assert_eq!(children.len(), 2);
    assert_eq!(children["eth0"].cpus, [1, 2]);
    assert_eq!(children["eth1"].cpus, [3, 4]);
}

#[test]
fn threading_11() {
    let sets = parse(r#"%YAML 1.1
---
threading:
  cpu-affinity:
    worker-cpu-set:
      cpu: [ 0 ]
      interface-specific-cpu-set:
        - interface: "eth0"
          cpu: [ 1, 2, 3 ]
          prio:
            high: [ "all" ]
            default: "high"
"#);
    let children = &sets.groups[WORKER].interfaces;
    assert_eq!(children.len(), 1);
    assert_eq!(children["eth0"].priorities[2], ALL);
    assert_eq!(children["eth0"].default, -2);
}

#[test]
fn threading_12() {
    let sets = parse(r#"%YAML 1.1
---
threading:
  cpu-affinity:
    management-cpu-set:
      cpu: [ 0 ]
    receive-cpu-set:
      cpu: [ 1 ]
    worker-cpu-set:
      cpu: [ 2, 3 ]
      interface-specific-cpu-set:
        - interface: "eth0"
          cpu: [ "5-7" ]
          prio:
            high: [ "all" ]
            default: "high"
    verdict-cpu-set:
      cpu: [ 4 ]
"#);
    assert_eq!(sets.groups[MANAGEMENT].cpus, [0]);
    assert_eq!(sets.groups[RECEIVE].cpus, [1]);
    assert_eq!(sets.groups[WORKER].cpus, [2, 3]);
    assert_eq!(sets.groups[VERDICT].cpus, [4]);
    let iface = &sets.groups[WORKER].interfaces["eth0"];
    assert_eq!(iface.cpus, [5, 6, 7]);
    assert_eq!(iface.priorities[2], ALL);
    assert_eq!(iface.default, -2);
}

#[test]
fn threading_13() {
    let sets = parse(r#"%YAML 1.1
---
threading:
  cpu-affinity:
    worker-cpu-set:
      cpu: [ "invalid-cpu" ]
"#);
    assert!(sets.groups[WORKER].cpus.is_empty());
}

#[test]
fn threading_14() {
    let sets = parse(r#"%YAML 1.1
---
threading:
  cpu-affinity:
"#);
    assert_eq!(sets.groups[WORKER].cpus, ALL);
}

#[test]
fn threading_15() {
    let sets = parse(r#"%YAML 1.1
---
threading:
  cpu-affinity:
    - management-cpu-set:
        cpu: [ "3-1" ]
"#);
    assert!(sets.groups[MANAGEMENT].cpus.is_empty());
}

#[test]
fn threading_16() {
    let sets = parse(r#"%YAML 1.1
---
threading:
  cpu-affinity:
    - management-cpu-set:
        prio:
          default: invalid_priority
"#);
    assert_eq!(sets.groups[MANAGEMENT].default, 0);
}

#[test]
fn threading_17() {
    let sets = parse(r#"%YAML 1.1
---
threading:
  cpu-affinity:
    - management-cpu-set:
        mode: invalid_mode
"#);
    assert!(!sets.groups[MANAGEMENT].exclusive);
}

#[test]
fn threading_18() {
    let sets = parse(r#"%YAML 1.1
---
threading:
  cpu-affinity:
    - management-cpu-set:
        threads: 0
"#);
    assert_eq!(sets.groups[MANAGEMENT].threads, None);
}

#[test]
fn threading_19() {
    let sets = parse(r#"%YAML 1.1
---
threading:
  cpu-affinity:
    - management-cpu-set:
        cpu: [ -1 ]
"#);
    assert!(sets.groups[MANAGEMENT].cpus.is_empty());
}

#[test]
fn threading_20() {
    let sets = parse(r#"%YAML 1.1
---
threading:
  cpu-affinity:
    - management-cpu-set:
        threads: invalid_number
"#);
    assert_eq!(sets.groups[MANAGEMENT].threads, None);
}

#[test]
fn threading_21() {
    let sets = parse(r#"%YAML 1.1
---
threading:
  cpu-affinity:
    - management-cpu-set:
        cpu: [ 0-99999 ]
"#);
    assert!(sets.groups[MANAGEMENT].cpus.is_empty());
}

#[test]
fn threading_22() {
    let sets = parse(r#"%YAML 1.1
---
threading:
  cpu-affinity:
    worker-cpu-set:
      interface-specific-cpu-set:
        - interface: eth0
          cpu: [ 1 ]
          interface-specific-cpu-set:
            - interface: eth1
              cpu: [ 2 ]
"#);
    let children = &sets.groups[WORKER].interfaces;
    assert_eq!(children.len(), 1);
    assert_eq!(children["eth0"].cpus, [1]);
    assert!(children["eth0"].interfaces.is_empty());
}

#[test]
fn threading_23() {
    let mut sets = parse(r#"%YAML 1.1
---
threading:
  cpu-affinity:
    worker-cpu-set:
      cpu: [ 1, 2, 3 ]
"#);
    assert!(sets.assign("", Some("eth0")).is_none());
    assert!(sets.assign("unknown", None).is_none());
    assert_eq!(sets.groups[WORKER].cpus, [1, 2, 3]);
    assert!(!sets.groups[WORKER].interfaces.contains_key(""));
}

#[test]
fn threading_24() {
    let sets = parse(r#"%YAML 1.1
---
threading:
  cpu-affinity:
    - worker-cpu-set:
        interface-specific-cpu-set:
          - cpu: [ 1 ]
            mode: exclusive
          - interface_name: eth0
            cpu: [ 2 ]
"#);
    assert!(sets.groups[WORKER].interfaces.is_empty());
}

#[test]
fn threading_25() {
    let mut worker = Group::new(8, true);
    for name in ["iface1", "iface2", "iface3", "iface4"] {
        worker.interface(name).threads = Some(2);
    }
    assert_eq!(worker.interfaces.len(), 4);
    assert_eq!(worker.interfaces["iface2"].threads, Some(2));
    worker.interface("iface2").next = 1;
    assert_eq!(worker.interfaces.len(), 4);
    assert_eq!(worker.interfaces["iface2"].next, 1);
    assert_eq!(worker.interfaces["iface2"].threads, Some(2));
}

#[test]
fn threading_26() {
    assert_eq!(key(&"a".repeat(1023), None), None);
    assert_eq!(ROOT, "threading.cpu-affinity");
    assert_eq!(key(WORKER, Some("eth0")).as_deref(),
        Some("threading.cpu-affinity.worker-cpu-set.interface-specific-cpu-set.eth0"));
}

#[test]
fn threading_27() {
    let yaml = r#"%YAML 1.1
---
threading:
  cpu-affinity:
    management-cpu-set:
      cpu: [ 0 ]
    - worker-cpu-set:
        cpu: [ 1, 2 ]
"#;
    // The C configuration test loads the first mapping before the YAML
    // reader encounters a sequence item in a mapping. Rust rejects the
    // mixed document. Check the same valid prefix independently.
    assert!(crate::yaml::documents(yaml, true).is_err());
    let sets = parse(yaml.split("    - worker-cpu-set").next().unwrap());
    assert_eq!(sets.groups[MANAGEMENT].cpus, [0]);
    assert_eq!(sets.groups[WORKER].cpus, ALL);
}

#[test]
fn balanced_and_alias() {
    let mut sets = parse("threading:\n  cpu-affinity:\n    detect-cpu-set:\n      mode: balanced\n      cpu: [0, 3, 2, 0]\n      prio:\n        low: [0]\n        default: high\n");
    for _ in 0..2 {
        let binding = sets.assign(WORKER, None).unwrap();
        assert_eq!(binding.cpus, [0, 2, 3]);
        assert_eq!(binding.priority, -2);
    }
}

#[test]
fn worker_stack() {
    let load = |size: &str| Settings::load(&Config::from([("threading.stack-size".into(), size.into())]));
    assert_eq!(load("8 MiB").unwrap().stack, Some(8 * 1024 * 1024));
    assert_eq!(load("0").unwrap().stack, None);
    assert!(load("invalid").is_err());
    #[cfg(target_os = "linux")]
    assert!(load("1 KiB").unwrap().validate_stack().is_err());
}

#[test]
fn invalid_range_preserves_valid_prefix_and_empty_sets_fall_back() {
    let mut sets = parse("threading:
  cpu-affinity:
    receive-cpu-set:
      cpu: []
    worker-cpu-set:
      cpu: [2-3, 5-4, 6]
");
    assert_eq!(sets.groups[WORKER].cpus, [2, 3]);
    assert_eq!(sets.assign(WORKER, None).unwrap().cpus, [2]);
    assert_eq!(sets.assign(WORKER, None).unwrap().cpus, [3]);
    for _ in 0..2 {
        assert_eq!(sets.assign(RECEIVE, None).unwrap().cpus, [0]);
    }
}

#[test]
fn ratio_is_validated_without_creating_workers() {
    for (text, ratio) in [(" 0.5", 0.5), ("0.5 ", 1.0), ("1e999", 1.0), ("0", 0.0)] {
        let config = [("threading.detect-thread-ratio".into(), text.into())].into();
        assert_eq!(Settings::load(&config).unwrap().ratio(), ratio);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn redirect_table_preserves_order_and_weights() {
    let parse = |values: &[&str]| {
        let config = values.iter().enumerate()
            .map(|(i, v)| (format!("cpus.{i}"), (*v).to_owned())).collect();
        super::xdp_cpus(&config, "cpus", 4).unwrap()
    };
    assert_eq!(parse(&["3", "1-2", "1"]), [3, 1, 2, 1]);
    assert_eq!(parse(&["2", "all", "bad"]), [2, 0, 1, 2, 3]);
    assert!(parse(&["0", "1-4"]).is_empty());
    assert!(parse(&["2-0"]).is_empty());
}
