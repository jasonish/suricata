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
pub(crate) struct EveTypes(BTreeMap<String, BTreeMap<usize, String>>);

impl EveTypes {
    pub(crate) fn report(&self, config: &BTreeMap<String, String>, prefix: &str,
                         dns: &mut crate::dns_eve::VersionNotices) -> anyhow::Result<()> {
        // The registration diagnostic precedes the enabled check.
        // Nested options and disabled loggers never become event types.
        let Some(types) = self.0.get(prefix) else { return Ok(()) };
        for (index, name) in types {
            if name == "ikev2" {
                super::diagnostic(config, "Warning: runmodes: eve module 'ikev2' has been replaced by 'ike'")?;
            }
            super::diagnostic(config, &format!("Config: runmodes: enabling 'eve-log' module '{name}'"))?;
            if matches!(name.as_str(), "dns" | "doh2") {
                dns.report(config, &format!("{prefix}.types.{index}.{name}"))?;
            }
        }
        Ok(())
    }
}

pub(crate) fn select(config: &mut BTreeMap<String, String>) -> EveTypes {
    let mut types = EveTypes::default();
    let mut disabled = BTreeSet::new();
    for (key, name) in config.iter() {
        let Some(rest) = key.strip_prefix("outputs.") else { continue };
        // Outputs must opt in. An EVE type opts in by appearing in the
        // list, unless its own enabled setting explicitly disables it.
        let sub = match rest.split_once(".eve-log.types.") {
            Some((index, item)) if index.parse::<usize>().is_ok() => {
                let Ok(i) = item.parse::<usize>() else { continue };
                types.0.entry(format!("outputs.{index}.eve-log")).or_default().insert(i, name.clone());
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
    types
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
    select(&mut config);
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
    select(&mut config);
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
