//! Configuration cases from conf.c and conf-yaml-loader.c.
use super::*;

fn sample() -> Node {
    let mut root = Node::default();
    for key in ["one", "two", "three"] {
        root.path(&format!("parent.{key}"), false).unwrap().value = Some(key.into());
    }
    root
}

#[test]
fn missing_scalar() {
    let root = yaml_nodes("known: data");
    assert!(!root.contains_key("not-a-variable"));
}

#[test]
fn separate_child_settings() {
    let mut root = Node::default();
    root.set("one.two", "three").unwrap();
    root.set("one.three", "four").unwrap();
    let mut values = IndexMap::new();
    root.flatten("", &mut values);
    assert_eq!(values["one.two"].as_deref(), Some("three"));
    assert_eq!(values["one.three"].as_deref(), Some("four"));
    assert!(!values.contains_key("three"));
}

#[test]
fn scalar_round_trip() {
    let config = yaml_nodes("some-name: some-value");
    assert_eq!(config["some-name"].as_deref(), Some("some-value"));
}

#[test]
fn ordinary_value_is_replaceable() {
    let config = yaml_nodes("some-name: some-value\nsome-name: new-value\n");
    assert_eq!(config["some-name"].as_deref(), Some("new-value"));
}

#[test]
fn final_value_resists_replacement() {
    let mut root = Node::default();
    root.set("some-name", "some-value").unwrap();
    root.parse("%YAML 1.1\n---\nsome-name: new-value", Path::new("."), 0).unwrap();
    assert_eq!(root.children["some-name"].value.as_deref(), Some("some-value"));
}

#[test]
fn signed_integer_bases() {
    for (text, expected) in [("0", Some(0)), ("-1", Some(-1)), ("0xffff", Some(65535)),
            ("not-an-int", None), ("-0x8000000000000000", Some(i64::MIN)), ("0777", Some(511)),
            (" +5", Some(5)), ("-+7", None), ("08", None), ("7 ", None),
            ("9223372036854775808", None), ("-9223372036854775809", None)] {
        let cfg = from_yaml(&format!("some-int: '{text}'"));
        assert_eq!(integer(&cfg["some-int"]), expected, "{text}");
    }
}

#[test]
fn boolean_values() {
    for word in ["1", "on", "ON", "yes", "YeS", "true", "TRUE"] {
        assert_eq!(boolean(word), Some(true), "{word}");
    }
    for word in ["0", "something", "off", "OFF", "false", "FalSE", "no", "NO"] {
        assert!(!boolean(word).unwrap_or(false), "{word}");
    }
}

#[test]
fn named_children() {
    let root = sample();
    let parent = &root.children["parent"];
    assert_eq!(parent.children.keys().map(String::as_str).collect::<Vec<_>>(), ["one", "two", "three"]);
    assert!(!parent.children.contains_key("four"));
}

#[test]
fn lookup_child_value() {
    let root = sample();
    for name in ["one", "two", "three"] {
        assert_eq!(root.children["parent"].children[name].value.as_deref(), Some(name));
    }
    assert!(!root.children.contains_key("one"));
}

#[test]
fn remove_nested_parameter() {
    let mut root = Node::default();
    root.parse("%YAML 1.1\n---\nsome.nested.parameter: blah", Path::new("."), 0).unwrap();
    let nested = root.path("some.nested", false).unwrap();
    assert_eq!(nested.children["parameter"].value.as_deref(), Some("blah"));
    nested.clear();
    assert!(!nested.children.contains_key("parameter"));
    assert!(root.children.contains_key("some"));
}

#[test]
fn device_cluster_type_fallback() {
    let mut cfg = from_yaml("af-packet: [{interface: eth0}, {interface: default, cluster-type: cluster_cpu}]");
    let value = |cfg: &BTreeMap<String, String>| child_value(cfg, "af-packet.", Some("0"), Some("1"),
        "cluster-type").map(String::from);
    assert_eq!(value(&cfg).as_deref(), Some("cluster_cpu"));
    cfg.insert("af-packet.0.cluster-type".into(), "cluster_flow".into());
    assert_eq!(value(&cfg).as_deref(), Some("cluster_flow"));
}

#[test]
fn device_threads_fallback() {
    let mut cfg = from_yaml("af-packet: [{interface: eth0}, {interface: default, threads: 2}]");
    let value = |cfg: &BTreeMap<String, String>| child_value(cfg, "af-packet.", Some("0"), Some("1"),
        "threads").and_then(integer);
    assert_eq!(value(&cfg), Some(2));
    cfg.insert("af-packet.0.threads".into(), "1".into());
    assert_eq!(value(&cfg), Some(1));
}

#[test]
fn device_use_mmap_fallback() {
    let mut cfg = from_yaml("af-packet: [{interface: eth0}, {interface: default, use-mmap: yes}]");
    let value = |cfg: &BTreeMap<String, String>| child_value(cfg, "af-packet.", Some("0"), Some("1"),
        "use-mmap").and_then(boolean);
    assert_eq!(value(&cfg), Some(true));
    cfg.insert("af-packet.0.use-mmap".into(), "no".into());
    assert_eq!(value(&cfg), Some(false));
}

#[test]
fn repeated_paths_keep_siblings() {
    let mut root = Node::default();
    for path in ["node0", "parent.child.grandchild", "parent.kids.child1", "parent.kids.child2"] {
        assert!(root.path(path, false).unwrap().value.is_none());
        root.path(path, false).unwrap().value = Some(path.into());
    }
    assert_eq!(root.children.len(), 2);
    assert_eq!(root.children["parent"].children["kids"].children.len(), 2);
    assert_eq!(root.path("parent.child.grandchild", false).unwrap().value.as_deref(),
        Some("parent.child.grandchild"));
    assert!(root.path(&"x".repeat(1024), false).is_err());
}

#[test]
fn pruning_preserves_final_subtree() {
    let mut root = Node::default();
    root.path("node.notfinal", false).unwrap().value = Some("notfinal".into());
    root.set("node.final", "final").unwrap();
    let parent = root.path("node", false).unwrap();
    parent.clear();
    assert!(!parent.children.contains_key("notfinal"));
    for key in ["one", "two"] {
        parent.path(&format!("final.{key}"), false).unwrap().value = Some(key.into());
    }
    parent.clear();
    assert_eq!(parent.children["final"].children.len(), 2);
    assert_eq!(parent.children["final"].value.as_deref(), Some("final"));
}

#[test]
fn sequence_and_mapping_have_distinct_types() {
    let values = crate::yaml::documents("a: {0: one}\nb: [one]", false).unwrap();
    let Value::Mapping(map) = &values[0] else { panic!() };
    assert!(matches!(map[0].1, Value::Mapping(_)));
    assert!(matches!(map[1].1, Value::Sequence(_)));
}

#[test]
fn assignment_whitespace() {
    for (arg, expected) in [("stream.midstream=true", "true"), ("stream.midstream =false", "false"),
            ("stream.midstream= true", "true"), ("stream.midstream = false", "false")] {
        let vars = load(None, &[], &[arg.into()], None).unwrap();
        assert_eq!(vars["stream.midstream"].as_deref(), Some(expected));
    }
    assert!(load(None, &[], &["malformed".into()], None).is_err());
}

#[test]
fn leaves_and_branches() {
    let mut root = Node::default();
    root.set("no-children", "value").unwrap();
    root.set("parent.child", "value").unwrap();
    assert!(root.children["no-children"].children.is_empty());
    assert_eq!(root.children["parent"].children.len(), 1);
}

#[test]
fn rule_file_sequence() {
    let config = yaml_nodes(r#"%YAML 1.1
---
rule-files:
  - netbios.rules
  - x11.rules

default-log-dir: /tmp
"#);
    assert_eq!(config["rule-files"], None);
    assert_eq!(config["rule-files.0"].as_deref(), Some("netbios.rules"));
    assert_eq!(config["rule-files.1"].as_deref(), Some("x11.rules"));
    assert_eq!(config["default-log-dir"].as_deref(), Some("/tmp"));
}

#[test]
fn logging_output() {
    let config = yaml_nodes(r#"%YAML 1.1
---
logging:
  output:
    - interface: console
      log-level: error
    - interface: syslog
      facility: local4
      log-level: info
"#);
    for (i, interface, level) in [(0, "console", "error"), (1, "syslog", "info")] {
        let key = format!("logging.output.{i}");
        assert_eq!(config[&key].as_deref(), Some("interface"));
        assert_eq!(config[&format!("{key}.interface")].as_deref(), Some(interface));
        assert_eq!(config[&format!("{key}.log-level")].as_deref(), Some(level));
    }
    assert_eq!(config["logging.output.1.facility"].as_deref(), Some("local4"));
}

#[test]
fn reject_non_yaml_file() {
    let mut root = Node::default();
    assert!(root.parse("not:suricata:config\n", Path::new("."), 0).is_err());
    assert!(root.parse("value: missing-header\n", Path::new("."), 0).is_err());
    root.parse("# empty file\n", Path::new("."), 0).unwrap();
    assert!(root.children.is_empty());
}

#[test]
fn reject_bad_yaml_version() {
    let text = r#"%YAML 9.9
---
logging:
  output:
    - interface: console
      log-level: error
    - interface: syslog
      facility: local4
      log-level: info
"#;
    assert!(crate::yaml::documents(text, true).is_err());
    assert!(crate::yaml::documents(&text.replace("9.9", "1.2"), true).is_err());
    assert!(crate::yaml::documents(&text.replace("9.9", "1.1"), true).is_ok());
}

#[test]
fn nested_profiles() {
    let config = yaml_nodes(r#"%YAML 1.1
---
libhtp:
  server-config:
    - apache-php:
        address: ["192.168.1.0/24"]
        personality: ["Apache_2_2", "PHP_5_3"]
        path-parsing: ["compress_separators", "lowercase"]
    - iis-php:
        address:
          - 192.168.0.0/24

        personality:
          - IIS_7_0
          - PHP_5_3

        path-parsing:
          - compress_separators
"#);
    for (i, name, web, address) in [(0, "apache-php", "Apache_2_2", "192.168.1.0/24"),
            (1, "iis-php", "IIS_7_0", "192.168.0.0/24")] {
        let item = format!("libhtp.server-config.{i}");
        assert_eq!(config[&item].as_deref(), Some(name));
        let prefix = format!("{item}.{name}");
        assert_eq!(config[&format!("{prefix}.address.0")].as_deref(), Some(address));
        assert_eq!(config[&format!("{prefix}.personality.0")].as_deref(), Some(web));
        assert_eq!(config[&format!("{prefix}.personality.1")].as_deref(), Some("PHP_5_3"));
        assert_eq!(config[&format!("{prefix}.path-parsing.0")].as_deref(), Some("compress_separators"));
    }
    assert_eq!(config["libhtp.server-config.0.apache-php.path-parsing.1"].as_deref(), Some("lowercase"));
}

#[test]
fn root_and_nested_include() {
    let path = std::env::temp_dir().join(format!("sc-config-{}", std::process::id()));
    std::fs::create_dir(&path).unwrap();
    let main = path.join("ConfYamlFileIncludeTest-config.yaml");
    let include = path.join("ConfYamlFileIncludeTest-include.yaml");
    std::fs::write(&main, r#"%YAML 1.1
---
# Include something at the root level.
include: ConfYamlFileIncludeTest-include.yaml
# Test including under a mapping.
mapping: !include ConfYamlFileIncludeTest-include.yaml
"#).unwrap();
    std::fs::write(&include, r#"%YAML 1.1
---
host-mode: auto
unix-command:
  enabled: no
"#).unwrap();
    let result = load(Some(&main), &[], &[], None);
    std::fs::remove_file(&main).unwrap();
    std::fs::remove_file(&include).unwrap();
    std::fs::remove_dir(&path).unwrap();
    let config = result.unwrap();
    for prefix in ["", "mapping."] {
        assert_eq!(config[&format!("{prefix}host-mode")].as_deref(), Some("auto"));
        assert_eq!(config[&format!("{prefix}unix-command.enabled")].as_deref(), Some("no"));
    }
}

#[test]
fn whole_subtrees_and_dotted_override() {
    let config = yaml_nodes(r#"%YAML 1.1
---
some-log-dir: /var/log
some-log-dir: /tmp

parent:
  child0:
    key: value
parent:
  child1:
    key: value
vars:
  address-groups:
    HOME_NET: "[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]"
    EXTERNAL_NET: any
vars.address-groups.HOME_NET: "10.10.10.10/32"
"#);
    assert_eq!(config["some-log-dir"].as_deref(), Some("/tmp"));
    assert!(!config.contains_key("parent.child0.key"));
    assert_eq!(config["parent.child1.key"].as_deref(), Some("value"));
    assert_eq!(config["vars.address-groups.HOME_NET"].as_deref(), Some("10.10.10.10/32"));
    assert_eq!(config["vars.address-groups.EXTERNAL_NET"].as_deref(), Some("any"));
}

#[test]
fn log_dir_is_final() {
    let mut root = Node::default();
    root.set("default-log-dir", "/tmp").unwrap();
    root.parse(r#"%YAML 1.1
---
default-log-dir: /var/log
"#, Path::new("."), 0).unwrap();
    assert_eq!(root.children["default-log-dir"].value.as_deref(), Some("/tmp"));
}

#[test]
fn quoted_and_unquoted_null() {
    let config = yaml_nodes(r#"%YAML 1.1
---
quoted-tilde: "~"
unquoted-tilde: ~
quoted-null: "null"
unquoted-null: null
quoted-Null: "Null"
unquoted-Null: Null
quoted-NULL: "NULL"
unquoted-NULL: NULL
empty-quoted: ""
empty-unquoted: 
list: ["null", null, "Null", Null, "NULL", NULL, "~", ~]
"#);
    for (i, value) in ["null", "Null", "NULL", "~"].into_iter().enumerate() {
        let name = if value == "~" { "tilde" } else { value };
        assert_eq!(config[&format!("quoted-{name}")].as_deref(), Some(value));
        assert_eq!(config[&format!("unquoted-{name}")], None);
        assert_eq!(config[&format!("list.{}", 2 * i)].as_deref(), Some(value));
        assert_eq!(config[&format!("list.{}", 2 * i + 1)], None);
    }
    assert_eq!(config["empty-quoted"].as_deref(), Some(""));
    assert_eq!(config["empty-unquoted"], None);
}
