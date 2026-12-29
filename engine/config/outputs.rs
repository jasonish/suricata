//! Output registration in the private runtime configuration. Dump and
//! conf-get keep the original settings, including all disabled outputs.
use std::collections::{BTreeMap, BTreeSet};

// FileForce* in the reference enables metadata on a file, regardless of
// which logger requested it. Read the runtime tree after select() so a
// disabled destination cannot affect any of the other consumers.
#[derive(Clone, Default)]
pub(crate) struct FileOptions {
    pub magic: Option<String>,
    pub hashes: crate::rules::FileHashes,
    pub hashing: bool,
    pub store: bool,
    pub forced: bool,
}

impl FileOptions {
    pub(crate) fn setting(key: &str) -> bool {
        key == "magic-file" || key == "engine.disable-hashing" || key.ends_with(".file-store.enabled") ||
            ((key.contains(".files.") || key.contains(".file-store.")) &&
             (key.ends_with(".force-magic") || key.contains(".force-hash.")))
    }

    pub(crate) fn from_config(config: &BTreeMap<String, String>) -> Self {
        let mut magic = false;
        let mut store = false;
        let mut forced = false;
        let mut hashes = crate::rules::FileHashes::default();
        for (key, value) in config {
            if !Self::setting(key) { continue }
            if key.ends_with(".file-store.enabled") {
                if super::boolean(value) == Some(true) {
                    store = true;
                    let prefix = key.trim_end_matches(".enabled");
                    forced |= super::flag(config, &format!("{prefix}.force-filestore"), false);
                }
            } else if key.ends_with(".force-magic") {
                magic |= super::boolean(value) == Some(true);
            } else if key.contains(".force-hash.") {
                match value.as_str() {
                    "md5" => hashes.md5 = true,
                    "sha1" => hashes.sha1 = true,
                    "sha256" => hashes.sha256 = true,
                    _ => {}
                }
            }
        }
        Self { hashes, store, forced, hashing: !config.contains_key("engine.disable-hashing"),
            magic: magic.then(|| config.get("magic-file").cloned().unwrap_or_default()) }
    }
}

#[derive(Default)]
pub(crate) struct EveTypes {
    names: BTreeMap<String, BTreeMap<usize, String>>,
    missing_child: Option<String>,
    invalid_lists: BTreeSet<String>,
}

// Some loggers are installed by protocol detection. Others only need a
// configuration node, even when it has no children or disables parsing.
fn registered(config: &BTreeMap<String, String>, name: &str) -> anyhow::Result<bool> {
    Ok(match name {
        "ntp" | "snmp" => super::transports(config, name)?[0].enabled(),
        "pgsql" | "bittorrent-dht" => {
            let key = format!("app-layer.protocols.{name}");
            let prefix = format!("{key}.");
            config.contains_key(&key) || config.range(prefix.clone()..).next()
                .is_some_and(|(entry, _)| entry.starts_with(&prefix))
        }
        "alert" | "anomaly" | "arp" | "dcerpc" | "dhcp" | "dnp3" | "dns" | "doh2" |
        "drop" | "enip" | "files" | "flow" | "frame" | "ftp" | "http" | "http2" |
        "ike" | "ikev2" | "imap" | "krb5" | "ldap" | "llmnr" | "mdns" | "metadata" |
        "modbus" | "mqtt" | "netflow" | "nfs" | "pop3" | "quic" | "rdp" | "rfb" |
        "sip" | "smb" | "smtp" | "ssh" | "stats" | "stream" | "template" | "tftp" |
        "tls" | "vars" | "websocket" => true,
        _ => crate::template::names(config).any(|registered| registered == name),
    })
}

fn fatal(config: &BTreeMap<String, String>, message: &str) -> anyhow::Result<()> {
    super::fatal(config, "runmodes", message)
}

fn missing(config: &BTreeMap<String, String>, name: &str) -> anyhow::Result<()> {
    init_failure(config, &format!("No output module named {name}"))
}

pub(crate) fn init_failure(config: &BTreeMap<String, String>, message: &str) -> anyhow::Result<()> {
    if super::flag(config, "engine.init-failure-fatal", false) {
        return fatal(config, message)
    }
    super::diagnostic(config, &format!("Warning: runmodes: {message}"))
}

pub(crate) fn validate_module(config: &BTreeMap<String, String>, name: &str) -> anyhow::Result<()> {
    let notice = match name {
        #[cfg(unix)]
        "syslog" => return Ok(()),
        "fast" | "eve-log" | "alert-debug" | "tls-store" | "file-store" |
        "stats" | "lua" | "tcp-data" | "http-body-data" | "pcap-log" => return Ok(()),
        "file-log" => "file-log is no longer supported, use eve.files instead (see ticket #2376 for an explanation)",
        "dns-log" => "dns-log is not longer available as of Suricata 5.0",
        _ if name.starts_with("unified-") =>
            "Unified1 is no longer supported, use Unified2 instead (see ticket #353 for an explanation)",
        _ if name.starts_with("unified2-") => "Unified2 is no longer supported.",
        _ => {
            if let Some(sub) = name.strip_prefix("eve-log.") {
                if registered(config, sub)? { return Ok(()) }
            }
            return missing(config, name)
        }
    };
    super::diagnostic(config, &format!("Warning: runmodes: {notice}"))
}

impl EveTypes {
    // Flattening loses the distinction between an empty YAML sequence
    // and an empty mapping. Keep it until the destination is opened.
    pub(super) fn from_root(root: &super::Node) -> Self {
        let mut types = Self::default();
        let Some(outputs) = root.children.get("outputs") else { return types };
        for (index, item) in &outputs.children {
            let Some(name) = &item.value else { continue };
            let Some(module) = item.children.get(name) else {
                types.missing_child.get_or_insert_with(|| name.clone());
                continue
            };
            if name == "eve-log" && module.children.get("types").is_some_and(|node| !node.sequence) {
                types.invalid_lists.insert(format!("outputs.{index}.eve-log"));
            }
        }
        types
    }

    pub(crate) fn validate(&self, config: &BTreeMap<String, String>) -> anyhow::Result<()> {
        if let Some(name) = &self.missing_child {
            return fatal(config, &format!("Failed to lookup configuration child node: {name}"))
        }
        Ok(())
    }

    pub(crate) fn report(&self, config: &BTreeMap<String, String>, prefix: &str,
                         dns: &mut crate::dns_eve::VersionNotices) -> anyhow::Result<()> {
        let get = |name: &str| config.get(&format!("{prefix}.{name}")).map(String::as_str);
        for (option, value, notice) in [
            ("metadata", false, "Disabling eve metadata logging."),
            ("ethernet", true, "Enabling Ethernet MAC address logging."),
            ("suricata-version", true, "Enabling Suricata version logging."),
            ("community-id", true, "Enabling eve community_id logging."),
        ] {
            if get(option).and_then(super::boolean) == Some(value) {
                super::diagnostic(config, &format!("Config: output-json: {notice}"))?;
            }
        }
        // The seed is checked even if the community ID itself is off.
        if let Some(value) = get("community-id-seed") {
            if super::decimal_u32(config, value)?.is_none_or(|n| n > u16::MAX.into()) {
                return super::fatal(config, "output-json",
                    &format!("Failed to initialize JSON output, invalid community-id-seed: {value}"))
            }
        }
        // The registration diagnostic precedes the enabled check.
        // Nested options and disabled loggers never become event types.
        if self.invalid_lists.contains(prefix) {
            return fatal(config, "output types should be a sequence")
        }
        let Some(types) = self.names.get(prefix) else { return Ok(()) };
        for (index, name) in types {
            if name == "ikev2" {
                super::diagnostic(config, "Warning: runmodes: eve module 'ikev2' has been replaced by 'ike'")?;
            }
            super::diagnostic(config, &format!("Config: runmodes: enabling 'eve-log' module '{name}'"))?;
            if !config.contains_key(&format!("{prefix}.types.{index}")) { continue }
            if !registered(config, name)? {
                missing(config, &format!("eve-log.{name}"))?;
                continue
            }
            if matches!(name.as_str(), "dns" | "doh2") {
                // DoH2 registers a stream and a connection logger, each
                // with its own format and version checks.
                let base = format!("{prefix}.types.{index}.{name}");
                dns.report(config, &base)?;
                if name == "doh2" { dns.report(config, &base)?; }
            }
        }
        Ok(())
    }
}

pub(crate) fn select(config: &mut BTreeMap<String, String>, types: &mut EveTypes) {
    let mut disabled = BTreeSet::new();
    for (key, name) in config.iter() {
        let Some(rest) = key.strip_prefix("outputs.") else { continue };
        // Outputs must opt in. An EVE type opts in by appearing in the
        // list, unless its own enabled setting explicitly disables it.
        let sub = match rest.split_once(".eve-log.types.") {
            Some((index, item)) if index.parse::<usize>().is_ok() => {
                let Ok(i) = item.parse::<usize>() else { continue };
                types.names.entry(format!("outputs.{index}.eve-log")).or_default().insert(i, name.clone());
                true
            }
            // A disabled stats.log can supply the legacy global stats
            // flag. Even a disabled tls-store suppresses the old tls-log
            // fallback. These modules check their own enable flags.
            _ if matches!(name.as_str(), "stats" | "tls-store") => continue,
            _ if rest.parse::<usize>().is_ok() => false,
            _ => continue,
        };
        if !super::flag(config, &format!("{key}.{name}.enabled"), sub) {
            disabled.insert(key.clone());
        }
    }
    // Skip the entire subtree before validation, metadata selection,
    // frame capture, forced hashes, and construction of any destinations.
    // Retain the numeric indices for logger ordering and --set overrides.
    config.retain(|key, value| {
        if !key.starts_with("outputs.") { return true }
        let mut parent = key.as_str();
        loop {
            if disabled.contains(parent) { return false }
            let Some((next, _)) = parent.rsplit_once('.') else { break };
            parent = next;
        }
        if key.ends_with(".enabled") && super::boolean(value) == Some(true) {
            *value = "yes".into();
        }
        true
    });
}

#[test]
fn preserve_eve_list_shape_and_parser_registration() {
    let mut root = super::Node::default();
    root.parse(r#"%YAML 1.1
---
outputs:
  - eve-log: {enabled: yes, types: []}
  - eve-log: {enabled: yes, types: {}}
  - eve-log: {enabled: no, types: alert}
  - fast
"#, std::path::Path::new("."), 0).unwrap();
    let types = EveTypes::from_root(&root);
    assert_eq!(types.missing_child.as_deref(), Some("fast"));
    assert!(!types.invalid_lists.contains("outputs.0.eve-log"));
    assert!(types.invalid_lists.contains("outputs.1.eve-log"));
    assert!(types.invalid_lists.contains("outputs.2.eve-log"));
    let mut config = BTreeMap::new();
    assert!(registered(&config, "snmp").unwrap());
    assert!(!registered(&config, "pgsql").unwrap());
    config.insert("app-layer.protocols.snmp.udp.enabled".into(), "no".into());
    config.insert("app-layer.protocols.pgsql".into(), String::new());
    assert!(!registered(&config, "snmp").unwrap());
    assert!(registered(&config, "pgsql").unwrap());
    assert!(!registered(&config, "missing").unwrap());
}

#[test]
fn only_active_file_consumers_contribute_identification_and_hashes() {
    let mut config = super::from_yaml(r#"%YAML 1.1
---
magic-file: test.db
outputs:
  - eve-log: {enabled: yes, types: [{files: {force-hash: [md5]}}]}
  - eve-log: {enabled: yes, types: [{files: {enabled: off, force-hash: [sha256], force-magic: yes}}]}
  - file-store: {enabled: yes, version: 2, force-hash: [sha1], force-magic: no}
"#);
    select(&mut config, &mut EveTypes::default());
    let first = FileOptions::from_config(&config);
    assert!(first.hashes.md5 && first.hashes.sha1 && !first.hashes.sha256);
    assert!(first.magic.is_none() && first.store && !first.forced);
    config.insert("outputs.2.file-store.force-filestore".into(), "TRUE".into());
    config.insert("outputs.2.file-store.force-magic".into(), "On".into());
    let next = FileOptions::from_config(&config);
    assert_eq!(next.magic.as_deref(), Some("test.db"));
    assert!(next.forced);
}

#[test]
fn enabled_output_and_type_defaults_differ() {
    let mut config = super::from_yaml(r#"%YAML 1.1
---
outputs:
  - eve-log:
      enabled: On
      types: [alert, {alert: {enabled: off, payload: yes}}, flow, {frame: {enabled: 0}}]
  - eve-log:
      types: [dns]
  - eve-log: {enabled: no, types: [http]}
  - fast: {enabled: unknown}
  - eve-log: {enabled: 1, types: [{dns: {enabled: TRUE}}]}
  - tls-store: {enabled: no}
  - stats: {enabled: no}
"#);
    select(&mut config, &mut EveTypes::default());
    assert_eq!(config["outputs.0.eve-log.types.0"], "alert");
    assert_eq!(config["outputs.0.eve-log.types.2"], "flow");
    for off in ["outputs.0.eve-log.types.1", "outputs.0.eve-log.types.3",
                "outputs.1", "outputs.2", "outputs.3"] {
        assert!(!config.keys().any(|k| k.starts_with(off)));
    }
    assert_eq!(config["outputs.4.eve-log.types.0.dns.enabled"], "yes");
    assert_eq!(config["outputs.5"], "tls-store");
    assert_eq!(config["outputs.6.stats.enabled"], "no");
}
