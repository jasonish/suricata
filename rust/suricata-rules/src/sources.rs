// SPDX-FileCopyrightText: Copyright 2026 Open Information Security Foundation
// SPDX-License-Identifier: GPL-2.0-only

//! The source index, and the sources that are enabled.

use std::path::PathBuf;

use crate::bail;
use crate::config::Config;
use crate::error::Error;
use crate::error::Result;
use crate::log;
use crate::util;
use crate::yaml;
use crate::yaml::Yaml;

pub const DEFAULT_SOURCE: &str = "et/open";

const DEFAULT_INDEX_URL: &str = "https://www.openinfosecfoundation.org/rules/index.yaml";
const DEFAULT_ETOPEN_URL: &str =
    "https://rules.emergingthreats.net/open/suricata-%(__version__)s/emerging.rules.tar.gz";

/// A copy of <https://github.com/OISF/suricata-intel-index>, used if the
/// index was not downloaded yet. The versions are removed, as they would be
/// out of date.
const BUNDLED_INDEX: &str = include_str!("data/index.yaml");

fn env_or(name: &str, default: &str) -> String {
    match std::env::var(name) {
        Ok(value) if !value.is_empty() => value,
        _ => default.to_string(),
    }
}

pub fn index_url() -> String {
    env_or("SOURCE_INDEX_URL", DEFAULT_INDEX_URL)
}

pub fn etopen_url() -> String {
    env_or("ETOPEN_URL", DEFAULT_ETOPEN_URL)
}

pub fn index_filename(config: &Config) -> PathBuf {
    config.cache_directory().join("index.yaml")
}

/// How to check if a source was changed since it was last downloaded.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Checksum {
    None,
    /// The URL of the source with `.md5` added.
    Default,
    Url(String),
}

impl Checksum {
    fn from_yaml(yaml: &Yaml) -> Self {
        match (yaml.as_bool(), yaml.as_str()) {
            (Some(false), _) => Checksum::None,
            (None, Some(url)) if url.contains("://") => Checksum::Url(url.to_string()),
            _ => Checksum::Default,
        }
    }
}

/// The source index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Index(Yaml);

impl Index {
    pub fn parse(buf: &str) -> Result<Index> {
        let yaml = Yaml::parse(buf)?;
        if !matches!(yaml.get("sources"), Some(Yaml::Mapping(_))) {
            bail!("not a source index");
        }
        Ok(Index(yaml))
    }

    /// Load the downloaded index, or the bundled one if there is none.
    pub fn load(config: &Config) -> Result<Index> {
        let filename = index_filename(config);
        if !filename.exists() {
            crate::warning!("Source index does not exist, will use bundled one.");
            crate::warning!("Please run suricata-rules update-sources.");
            return Self::parse(BUNDLED_INDEX);
        }
        util::read_text(&filename)
            .and_then(|buf| Self::parse(&buf))
            .map_err(|err| Error::new(format!("Failed to load {}: {}", filename.display(), err)))
    }

    /// All sources by name, in the order of the index.
    pub fn sources(&self) -> &[(String, Yaml)] {
        self.0.get("sources").map_or(&[], |s| s.entries())
    }

    pub fn get(&self, name: &str) -> Option<&Yaml> {
        self.sources()
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, source)| source)
    }

    /// The versions of Suricata, not available in the bundled index.
    pub fn versions(&self) -> Option<&Yaml> {
        self.0.get("versions")?.get("suricata")
    }
}

/// The checksum setting of a source from the index.
pub fn index_checksum(source: &Yaml) -> Checksum {
    source
        .get("checksum")
        .map_or(Checksum::Default, Checksum::from_yaml)
}

/// An enabled or disabled source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    pub name: String,
    /// The URL of a source that is not from the index.
    pub url: Option<String>,
    pub params: Vec<(String, String)>,
    pub http_header: Option<String>,
    pub checksum: Checksum,
}

impl Source {
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_string(),
            url: None,
            params: vec![],
            http_header: None,
            checksum: Checksum::Default,
        }
    }

    fn from_yaml(yaml: &Yaml) -> Result<Source> {
        let Some(name) = yaml.get_str("source") else {
            bail!("missing field \"source\"");
        };
        let mut params = vec![];
        for (param, value) in yaml.get("params").map_or(&[][..], |p| p.entries()) {
            let Some(value) = value.as_str() else {
                bail!("invalid value for parameter {}", param);
            };
            if param.starts_with("secret") {
                log::add_secret(value, param);
            }
            params.push((param.clone(), value.to_string()));
        }
        let string = |key| yaml.get_str(key).map(|v| v.to_string());
        Ok(Source {
            name: name.to_string(),
            url: string("url"),
            params,
            http_header: string("http-header"),
            // Only set if there is one.
            checksum: yaml
                .get("checksum")
                .map_or(Checksum::None, Checksum::from_yaml),
        })
    }

    fn to_yaml(&self) -> String {
        let mut out = String::new();
        let mut add = |key: &str, value: String| out.push_str(&format!("{key}: {value}\n"));
        match &self.checksum {
            Checksum::None => {}
            Checksum::Default => add("checksum", "true".to_string()),
            Checksum::Url(url) => add("checksum", yaml::quote(url)),
        }
        if let Some(header) = &self.http_header {
            add("http-header", yaml::quote(header));
        }
        if !self.params.is_empty() {
            let params: String = self
                .params
                .iter()
                .map(|(k, v)| format!("\n  {}: {}", yaml::quote(k), yaml::quote(v)))
                .collect();
            add("params", params);
        }
        add("source", yaml::quote(&self.name));
        if let Some(url) = &self.url {
            add("url", yaml::quote(url));
        }
        out.replace("params: \n", "params:\n")
    }

    pub fn set_param(&mut self, name: &str, value: &str) {
        match self.params.iter_mut().find(|(n, _)| n == name) {
            Some(param) => param.1 = value.to_string(),
            None => self.params.push((name.to_string(), value.to_string())),
        }
    }

    pub fn param(&self, name: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    /// Save as an enabled source.
    pub fn save(&self, config: &Config) -> Result<()> {
        let filename = enabled_filename(config, &self.name);
        util::create_dir(&config.source_directory())?;
        crate::debug!("Writing {}", filename.display());
        util::write_file(&filename, self.to_yaml().as_bytes())
    }

    /// Load an enabled source. Returns None if it is not enabled, or if the
    /// file is not for a source.
    pub fn load(config: &Config, name: &str) -> Result<Option<Source>> {
        let filename = enabled_filename(config, name);
        if !filename.exists() {
            return Ok(None);
        }
        Self::load_file(&filename)
    }

    fn load_file(filename: &std::path::Path) -> Result<Option<Source>> {
        crate::debug!("Loading source specification file {}", filename.display());
        let yaml = Yaml::load(filename)?;
        if yaml.get("source").is_none() {
            crate::error!(
                "Source specification file missing field \"source\": {}",
                filename.display()
            );
            return Ok(None);
        }
        Self::from_yaml(&yaml)
            .map(Some)
            .map_err(|err| Error::new(format!("Invalid source {}: {}", filename.display(), err)))
    }
}

/// Make a source name safe to use as a filename.
fn safe_filename(name: &str) -> String {
    name.replace(['/', '\\'], "-")
}

pub fn enabled_filename(config: &Config, name: &str) -> PathBuf {
    config
        .source_directory()
        .join(format!("{}.yaml", safe_filename(name)))
}

pub fn disabled_filename(config: &Config, name: &str) -> PathBuf {
    config
        .source_directory()
        .join(format!("{}.yaml.disabled", safe_filename(name)))
}

/// Get the enabled sources, sorted by filename.
pub fn enabled_sources(config: &Config) -> Result<Vec<Source>> {
    let dir = config.source_directory();
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(err) => bail!("Failed to read {}: {}", dir.display(), err),
    };
    let mut filenames: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.extension().is_some_and(|ext| ext == "yaml"))
        .collect();
    filenames.sort();
    let mut sources: Vec<Source> = vec![];
    for filename in filenames {
        let Some(source) = Source::load_file(&filename)? else {
            continue;
        };
        if !sources.iter().any(|s| s.name == source.name) {
            sources.push(source);
        }
    }
    Ok(sources)
}

/// Replace the parameters in a URL, like `%(__version__)s`.
pub fn resolve_url(url: &str, params: &[(String, String)]) -> Result<String> {
    let mut out = String::new();
    let mut rest = url;
    while let Some(i) = rest.find('%') {
        out.push_str(&rest[..i]);
        rest = &rest[i + 1..];
        if let Some(r) = rest.strip_prefix('%') {
            out.push('%');
            rest = r;
        } else if let Some((name, r)) = rest.strip_prefix('(').and_then(|r| r.split_once(")s")) {
            match params.iter().find(|(n, _)| n == name) {
                Some((_, value)) => out.push_str(value),
                None => bail!("Missing URL parameter: {}", name),
            }
            rest = r;
        } else {
            out.push('%');
        }
    }
    out.push_str(rest);
    Ok(out)
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_bundled_index() {
        let index = Index::parse(BUNDLED_INDEX).unwrap();
        assert!(index.get(DEFAULT_SOURCE).is_some());
        let etpro = index.get("et/pro").unwrap();
        assert_eq!(index_checksum(etpro), Checksum::None);
        // Would be out of date.
        assert_eq!(index.versions(), None);
        for (name, source) in index.sources() {
            for field in ["url", "vendor", "summary", "license"] {
                assert!(source.get_str(field).is_some(), "{name}: {field}");
            }
        }
    }

    #[test]
    fn test_index_errors() {
        assert!(Index::parse("").is_err());
        assert!(Index::parse("<html></html>").is_err());
        assert!(Index::parse("sources: a").is_err());
    }

    #[test]
    fn test_source_yaml() {
        let mut source = Source::new("et/pro");
        assert_eq!(source.to_yaml(), "checksum: true\nsource: et/pro\n");
        source.set_param("secret-code", "a");
        source.set_param("secret-code", "0123");
        source.url = Some("https://example.com/%(secret-code)s".to_string());
        source.http_header = Some("Authorization: Basic abc".to_string());
        source.checksum = Checksum::None;
        assert_eq!(
            source.to_yaml(),
            "http-header: 'Authorization: Basic abc'\nparams:\n  secret-code: '0123'\n\
             source: et/pro\nurl: 'https://example.com/%(secret-code)s'\n"
        );
        let yaml = Yaml::parse(&source.to_yaml()).unwrap();
        assert_eq!(Source::from_yaml(&yaml), Ok(source));
        assert!(Source::from_yaml(&Yaml::parse("url: a").unwrap()).is_err());
    }

    #[test]
    fn test_checksum() {
        let parse =
            |buf: &str| Checksum::from_yaml(Yaml::parse(buf).unwrap().get("checksum").unwrap());
        assert_eq!(parse("checksum: no"), Checksum::None);
        assert_eq!(parse("checksum: true"), Checksum::Default);
        assert_eq!(
            parse("checksum: https://example.com/md5"),
            Checksum::Url("https://example.com/md5".to_string())
        );
    }

    #[test]
    fn test_resolve_url() {
        let params = [("__version__".to_string(), "9.0.0".to_string())];
        let resolve = |url| resolve_url(url, &params);
        assert_eq!(
            resolve("a/%(__version__)s/b%20c%%/%(__version__)s").unwrap(),
            "a/9.0.0/b%20c%/9.0.0"
        );
        assert!(resolve("%(secret-code)s").is_err());
    }

    #[test]
    fn test_safe_filename() {
        assert_eq!(safe_filename("et/open"), "et-open");
        assert_eq!(safe_filename("../../a"), "..-..-a");
    }
}
