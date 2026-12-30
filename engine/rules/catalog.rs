//! Rule metadata tables shared by all signatures in a load.
use super::dataset;
use anyhow::{ensure, Context, Result};
use std::collections::BTreeMap;
use std::sync::LazyLock;

#[derive(Default)]
pub(crate) struct Catalog {
    pub(super) names: super::analysis::Names,
    pub(super) registered_filters: u64,
    pub(super) detection: std::sync::Arc<super::settings::Settings>,
    pub(crate) keywords: crate::keywords::Extensions,
    pub(super) reputation: crate::reputation::Database,
    pub(super) sets: dataset::Registry,
    // A transformed inspection list gets one registration per load,
    // shared by later rules on the same buffer with the same arguments.
    views: Vec<(super::Buffer, super::Transforms)>,
    classes: BTreeMap<String, (String, u32)>,
    references: BTreeMap<String, String>,
    pub(super) rejected: usize,
    pub(super) errors: Vec<serde_json::Value>,
    pub(super) warnings: Vec<String>,
    pub(super) parse_metadata: bool,
    strict_reference: bool,
    pub(super) strict_events: bool,
    pub(super) strict_decoder: bool,
    pub(super) strict_class: bool,
}

impl Catalog {
    pub(super) fn view_order(&mut self, field: super::Buffer, transforms: &super::Transforms) -> usize {
        self.views.iter().position(|(b, t)| *b == field && t == transforms)
            .unwrap_or_else(|| {
                self.views.push((field, transforms.clone()));
                self.views.len() - 1
            })
    }

    pub(crate) fn load(config: &BTreeMap<String, String>, strict: Option<&str>) -> Result<Self> {
        Self::load_checked(config, strict, false, false)
    }

    pub(super) fn load_checked(config: &BTreeMap<String, String>, strict: Option<&str>,
                               fatal: bool, config_test: bool) -> Result<Self> {
        let enabled = |name| strict.is_some_and(|s| s == "all" || s.split(',').any(|item| item.eq_ignore_ascii_case(name)));
        let mut catalog = Self { detection: std::sync::Arc::new(super::settings::Settings::startup(config)?),
            reputation: crate::reputation::Database::load(config, fatal)?,
            parse_metadata: crate::eve::needs_rule_metadata(config),
            sets: dataset::Registry::configured(config)?, strict_events: enabled("app-layer-event"), strict_decoder: enabled("decode-event"),
            strict_reference: enabled("reference"), strict_class: enabled("classtype"),
            ..Default::default() };
        // RUNMODE_CONF_TEST checks both catalogs independently of
        // engine.init-failure-fatal. Replay keeps valid entries on error.
        let check = || -> Result<()> {
            if config_test {
                let message = "Error: suricata: initializing detection engine failed.";
                super::log_load(config, message)?;
                return Err(crate::Reported(message.into()).into())
            }
            Ok(())
        };
        let read = |key: &str, fallback: &[u8]| -> Result<Vec<u8>> {
            let Some(path) = config.get(key) else { return Ok(fallback.to_vec()) };
            match std::fs::read(path) {
                Ok(data) => Ok(data),
                // On Unix fopen succeeds on a directory but fgets yields
                // no entries. Distinguish this from failure to open.
                #[cfg(unix)]
                Err(err) if err.kind() == std::io::ErrorKind::IsADirectory => Ok(Vec::new()),
                Err(err) => {
                    let (level, module, detail) = if key == "classification-file" {
                        ("Warning", "classification-config", "could not open")
                    } else {
                        ("Error", "reference-config", "Error opening file")
                    };
                    let err = crate::logging::os_message(&err);
                    crate::logging::write_record(config,
                        &format!("{level}: {module}: {detail}: \"{path}\": {err}"))?;
                    super::log_load(config,
                        &format!("Error: {module}: please check the \"{key}\" option in your suricata.yaml file"))?;
                    check()?;
                    Ok(Vec::new())
                }
            }
        };
        static CLASS: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(
            r"^\s*config\s*classification\s*:\s*([A-Za-z][A-Za-z0-9_-]*)\s*,\s*(.+)\s*,\s*(\d+)\s*$").unwrap());
        static REFERENCE: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(
            r"^\s*config\s+reference\s*:\s*([A-Za-z][A-Za-z0-9_-]*)\s+(.+)\s*$").unwrap());
        // The text file reader delivers at most 1023 bytes per call and
        // includes the newline in a malformed classification diagnostic.
        fn entries(data: &[u8]) -> impl Iterator<Item = std::borrow::Cow<'_, str>> {
            data.split_inclusive(|b| *b == b'\n').flat_map(|line| line.chunks(1023))
                .map(|s| String::from_utf8_lossy(s.split(|b| *b == 0).next().unwrap_or_default()))
                .filter(|s| !s.trim().is_empty() && !s.trim_start().starts_with('#'))
        }
        let file = config.get("classification-file").map_or("classification.config", String::as_str);
        let mut invalid = false;
        for line in entries(&read("classification-file", include_bytes!("../../etc/classification.config"))?) {
            let Some(fields) = CLASS.captures(&line) else {
                crate::logging::write_record(config,
                    &format!("Error: classification-config: Invalid Classtype in classification.config file {file}: \"{line}\""))?;
                invalid = true;
                continue
            };
            if fields[1].len() >= 64 || fields[2].len() >= 512 || fields[3].len() >= 16 {
                super::log_load(config, "Info: classification-config: pcre2_substring_copy_bynumber() failed")?;
                invalid = true;
                continue
            }
            let Ok(priority) = fields[3].parse::<u32>() else { invalid = true; continue };
            catalog.classes.entry(fields[1].to_ascii_lowercase())
                .or_insert_with(|| (fields[2].trim().to_owned(), priority));
        }
        if invalid {
            crate::logging::write_record(config,
                &format!("Warning: classification-config: Error loading classification configuration from {file}"))?;
            check()?;
        }
        for line in entries(&read("reference-config-file", include_bytes!("../../etc/reference.config"))?) {
            let Some(fields) = REFERENCE.captures(&line) else {
                super::log_load(config, "Error: reference-config: Invalid Reference Config in reference.config file")?;
                check()?;
                continue
            };
            if fields[1].len() >= 64 || fields[2].len() >= 1024 {
                super::log_load(config, "Error: reference-config: pcre2_substring_copy_bynumber() failed")?;
                check()?;
                continue
            }
            catalog.references.entry(fields[1].to_ascii_lowercase()).or_insert_with(|| fields[2].trim().to_owned());
        }
        Ok(catalog)
    }

    pub(super) fn classification(&self, name: &str) -> Result<(&str, u32)> {
        if let Some((desc, priority)) = self.classes.get(&name.to_ascii_lowercase()) {
            return Ok((desc, *priority))
        }
        ensure!(!self.strict_class, "unknown classtype '{name}'");
        Ok(("", 3))
    }

    pub(super) fn reference(&mut self, value: &str) -> Result<String> {
        static RE: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(
            r#"^\s*([A-Za-z0-9]+)\s*,"?\s*"?\s*([a-zA-Z]+://)?([a-zA-Z0-9_./?=-]+)"#).unwrap());
        let fields = RE.captures(value).context("Unable to parse 'reference' keyword argument")?;
        let key = &fields[1];
        ensure!(key.len() < 64, "pcre2_substring_copy_bynumber key failed");
        ensure!(fields[3].len() < 1024, "pcre2_substring_copy_bynumber uri failed");
        let prefix = if let Some(scheme) = fields.get(2) {
            ensure!(scheme.len() < 64, "pcre2_substring_copy_bynumber scheme failed");
            scheme.as_str()
        } else {
            self.reference_prefix(key)?
        };
        Ok(format!("{prefix}{}", &fields[3]))
    }

    fn reference_prefix(&mut self, key: &str) -> Result<&str> {
        let name = key.to_ascii_lowercase();
        if !self.references.contains_key(&name) {
            ensure!(!self.strict_reference, "unknown reference key \"{key}\"");
            let warning = format!("Warning: detect-reference: unknown reference key \"{key}\"");
            eprintln!("{warning}");
            self.warnings.push(warning);
            self.references.insert(name.clone(), "undefined".to_owned());
        }
        Ok(&self.references[&name])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_keywords_are_independent() {
        let vars = BTreeMap::new();
        let mut refs = Catalog::load(&vars, Some("content,reference")).unwrap();
        assert!(refs.reference("cve,2024-1234").is_ok());
        assert!(refs.reference("other,https://example.org/").is_ok());
        assert!(refs.reference("other,123").is_err());
        assert_eq!(refs.classification("unlisted").unwrap(), ("", 3));
        let all = Catalog::load(&vars, Some("all")).unwrap();
        assert!(all.classification("unlisted").is_err());
        assert_eq!(all.classification("bad-unknown").unwrap().1, 2);
    }

    #[test]
    fn references_expand_including_custom_schemes_and_unknown_keys() {
        let mut refs = Catalog::load(&BTreeMap::new(), None).unwrap();
        assert_eq!(refs.reference("URL,example.org/").unwrap(), "https://example.org/");
        assert_eq!(refs.reference("url,http://example.org").unwrap(), "http://example.org");
        assert_eq!(refs.reference("custom,1").unwrap(), "undefined1");
        assert_eq!(refs.reference("custom,2").unwrap(), "undefined2");
    }

    #[test]
    fn malformed_references_fail_without_strict_mode() {
        let mut catalog = Catalog::default();
        for arg in ["cve,", "cve", "bad key,123", &format!("{},123", "x".repeat(64))] {
            assert!(catalog.reference(arg).is_err());
        }
    }
}

#[cfg(test)]
mod legacy;
