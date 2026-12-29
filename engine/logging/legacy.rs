use super::*;

#[test]
fn bootstrap_and_empty_outputs() {
    let mut cfg = crate::config::from_yaml(r#"
    logging:
      default-log-format: "test %M"
    "#);
    resolve(&mut cfg, 3, true, |_| None).unwrap();
    assert_eq!(cfg["logging.outputs.0.console.level"], "Info");
    assert_eq!(cfg["logging.outputs.0.console.format"], CONSOLE_FORMAT);

    let mut cfg = crate::config::from_yaml(r#"
    logging:
      default-log-format: "test %M"
      outputs: []
    "#);
    resolve(&mut cfg, 3, true, |_| None).unwrap();
    assert_eq!(cfg["logging.outputs.0.console.level"], "Config");
    assert_eq!(cfg["logging.outputs.0.console.format"], "test %M");
}

#[test]
fn defaults_and_environment() {
    let mut cfg = Config::new();
    resolve(&mut cfg, 0, true, |_| None).unwrap();
    assert_eq!(outputs(&cfg).collect::<Vec<_>>(), [(0, "console")]);
    assert_eq!(cfg["logging.outputs.0.console.level"], "Info");
    assert_eq!(cfg["logging.outputs.0.console.format"], CONSOLE_FORMAT);
    let mut cfg = Config::new();
    resolve(&mut cfg, 0, true, |key| Some(match key {
        "SC_LOG_LEVEL" => "Debug",
        "SC_LOG_OP_IFACE" => "Console",
        "SC_LOG_FORMAT" => "%n- %l",
        _ => return None,
    }.into())).unwrap();
    assert_eq!(outputs(&cfg).collect::<Vec<_>>(), [(0, "console")]);
    assert_eq!(cfg["logging.outputs.0.console.level"], "Debug");
    assert_eq!(cfg["logging.outputs.0.console.format"], "%n- %l");
}

#[test]
fn independent_output_settings() {
    let mut cfg = crate::config::from_yaml(r#"
    logging:
      default-log-level: Debug
      default-output-filter: boo
      outputs:
        - file:
            format: "%m - %d"
            level: Warning
            filename: boo.txt
        - console:
            level: Error
    "#);
    resolve(&mut cfg, 0, true, |_| None).unwrap();
    assert_eq!(outputs(&cfg).collect::<Vec<_>>(), [(0, "file"), (1, "console")]);
    assert_eq!(cfg["logging.outputs.0.file.filename"], "boo.txt");
    assert_eq!(cfg["logging.outputs.0.file.format"], "%m - %d");
    assert_eq!(cfg["logging.outputs.0.file.level"], "Warning");
    assert_eq!(cfg["logging.outputs.1.console.level"], "Error");
    assert_eq!(cfg["logging.outputs.1.console.format"], CONSOLE_FORMAT);
    assert!(pattern(&cfg["logging.outputs.0.file.output-filter"]).unwrap().is_match(b"boo"));
    let mut cfg = crate::config::from_yaml(r#"
    logging:
      default-log-level: Debug
      default-output-filter: boo
      default-log-format: kaboo
      outputs:
        - file:
            enabled: no
    "#);
    resolve(&mut cfg, 0, true, |_| None).unwrap();
    assert_eq!(outputs(&cfg).collect::<Vec<_>>(), [(1, "console")]);
    assert_eq!(cfg["logging.outputs.1.console.level"], "Debug");
    assert_eq!(cfg["logging.outputs.1.console.format"], "kaboo");
}

#[test]
fn exclude_log_sources() {
    let mut selection = ModuleFilter::new();
    selection.exclude.extend(["bamboo", "soo", "dummy"].map(String::from));
    assert_eq!(selection.exclude.len(), 3);
    selection.exclude.extend(["dummy1", "dummy2"].map(String::from));
    assert_eq!(selection.exclude.len(), 5);
    selection.scope(|| {
        assert!(!MODULES.with_borrow(|f| f.accepts("dummy1")));
        assert!(MODULES.with_borrow(|f| f.accepts("suricata")));
    });
    assert!(MODULES.with_borrow(|f| f.accepts("dummy1")));
}

#[test]
fn include_log_sources() {
    let mut selection = ModuleFilter::new();
    selection.include.extend(["bamboo", "soo", "foo", "roo"].map(String::from));
    assert_eq!(selection.include.len(), 4);
    selection.include.extend(["loo", "soo"].map(String::from));
    assert_eq!(selection.include.len(), 5);
    for name in ["bamboo", "soo", "foo", "noo"] { selection.include.remove(name); }
    assert_eq!(selection.include.len(), 2);
    assert!(selection.accepts("loo") && selection.accepts("roo"));
    assert!(!selection.accepts("soo"));
}

#[test]
fn large_message() {
    let message = "A".repeat(4095);
    let line = format!("Info: test: {message}");
    let record = Record::parse(&line);
    assert_eq!(record.regular("main", "%M"), message);
    assert_eq!(record.regular("main", "%d "), format!("Info {message}"));
    let json: serde_json::Value = serde_json::from_str(&record.json("main")).unwrap();
    assert_eq!(json["engine"]["message"], message);
    let long = "ä".repeat(MAX_LENGTH);
    let record = Record::parse(&long);
    assert_eq!(record.regular("main", "%M").len(), MAX_LENGTH - 1);
    let json = record.json("main");
    assert!(json.len() <= MAX_LENGTH && serde_json::from_str::<serde_json::Value>(&json).is_ok());
}

#[cfg(unix)]
#[test]
fn syslog_priorities() {
    for (facility, severity, priority) in [("local0", "Error", 131), ("DAEMON", "Info", 30),
            ("local7", "Perf", 191), ("bad", "Warning", 132)] {
        let packet = syslog_packet(facility, level(severity).unwrap(), "test");
        assert!(packet.starts_with(&format!("<{priority}>")) && packet.ends_with(" suricata: test"));
    }
}
