// SPDX-FileCopyrightText: Copyright 2026 Open Information Security Foundation
// SPDX-License-Identifier: GPL-2.0-only

//! Commands to add, enable, disable and remove sources.

use std::path::Path;

use crate::cli::AddSourceArgs;
use crate::cli::EnableSourceArgs;
use crate::config::Config;
use crate::error::Error;
use crate::error::Result;
use crate::log;
use crate::net;
use crate::sources;
use crate::sources::Checksum;
use crate::sources::Index;
use crate::sources::Source;
use crate::sources::DEFAULT_SOURCE;
use crate::util;

fn remove_file(path: &Path) -> Result<()> {
    crate::debug!("Deleting {}", path.display());
    std::fs::remove_file(path)
        .map_err(|err| Error::new(format!("Failed to delete {}: {}", path.display(), err)))
}

fn rename(from: &Path, to: &Path) -> Result<()> {
    crate::debug!("Renaming {} to {}", from.display(), to.display());
    std::fs::rename(from, to)
        .map_err(|err| Error::new(format!("Failed to rename {}: {}", from.display(), err)))
}

/// Add a source that is not from the index.
pub fn add_source(config: &Config, args: &AddSourceArgs) -> Result<bool> {
    let name = match &args.name {
        Some(name) => name.clone(),
        None => util::prompt("Name of source")?,
    };
    if sources::enabled_filename(config, &name).exists()
        || sources::disabled_filename(config, &name).exists()
    {
        crate::error!("A source with name {} already exists.", name);
        return Ok(false);
    }
    if let Some(header) = &args.http_header {
        net::parse_header(header)?;
    }
    let mut source = Source::new(&name);
    source.url = Some(match &args.url {
        Some(url) => url.clone(),
        None => util::prompt("URL")?,
    });
    source.http_header.clone_from(&args.http_header);
    if args.no_checksum {
        source.checksum = Checksum::None;
    }
    source.save(config)?;
    crate::info!("Source {} added", name);
    Ok(true)
}

/// Enable a source from the index, or a source that was disabled. If the
/// source is already enabled its parameters are updated.
pub fn enable_source(config: &Config, args: &EnableSourceArgs) -> Result<bool> {
    let name = &args.name;
    let index = Index::load(config)?;
    let index_source = index.get(name);

    let enabled_filename = sources::enabled_filename(config, name);
    let disabled_filename = sources::disabled_filename(config, name);
    if enabled_filename.exists() {
        crate::warning!("The source {} is already enabled.", name);
    } else if disabled_filename.exists() {
        crate::info!("Re-enabling previously disabled source for {}.", name);
        rename(&disabled_filename, &enabled_filename)?;
    } else if index_source.is_none() {
        crate::error!("Unknown source: {}", name);
        return Ok(false);
    }

    let existing = Source::load(config, name)?;
    let is_new = existing.is_none();
    let mut source = existing.unwrap_or_else(|| Source::new(name));
    if let (true, Some(index_source)) = (is_new, index_source) {
        source.checksum = sources::index_checksum(index_source);
        if let Some(url) = index_source.get_str("subscribe-url") {
            util::output(&format!(
                "The source {name} requires a subscription. Subscribe here:"
            ));
            util::output(&format!("  {url}"));
        }
    }

    let parameters = index_source
        .and_then(|s| s.get("parameters"))
        .map_or(&[][..], |p| p.entries());
    for (param, value) in &args.params {
        if param.starts_with("secret") {
            log::add_secret(value, param);
        }
        let known = source.param(param).is_some() || parameters.iter().any(|(p, _)| p == param);
        if !known {
            crate::warning!("Source {} has no parameter {}, ignoring.", name, param);
            continue;
        }
        if source.param(param).is_some_and(|old| old != value) {
            crate::info!("Updating source parameter '{}'.", param);
        }
        source.set_param(param, value);
    }
    for (param, info) in parameters {
        if source.param(param).is_none() {
            let prompt = info.get_str("prompt").unwrap_or("Value");
            let value = util::prompt(&format!("{prompt} ({param})"))?;
            source.set_param(param, &value);
        }
    }

    let replaces = index_source
        .and_then(|s| s.get("replaces"))
        .and_then(|r| r.strings())
        .unwrap_or_default();

    // Without any sources the default source is used. Keep using it if this
    // is the first source to be enabled, unless it is replaced.
    if !config.source_directory().exists()
        && name != DEFAULT_SOURCE
        && !replaces.iter().any(|r| r == DEFAULT_SOURCE)
    {
        crate::info!("Enabling default source {}", DEFAULT_SOURCE);
        match index.get(DEFAULT_SOURCE) {
            Some(_) => Source::new(DEFAULT_SOURCE).save(config)?,
            None => crate::error!("Default source {} not in index", DEFAULT_SOURCE),
        }
    }

    source.save(config)?;
    crate::info!("Source {} enabled", name);

    for replaced in replaces {
        let filename = sources::enabled_filename(config, &replaced);
        if filename.exists() {
            crate::info!("Removing source {} as its replaced by {}", replaced, name);
            remove_file(&filename)?;
        }
    }
    Ok(true)
}

pub fn disable_source(config: &Config, name: &str) -> Result<bool> {
    let filename = sources::enabled_filename(config, name);
    if !filename.exists() {
        crate::warning!("Source {} is not enabled.", name);
        return Ok(true);
    }
    rename(&filename, &sources::disabled_filename(config, name))?;
    crate::info!("Source {} has been disabled", name);
    Ok(true)
}

pub fn remove_source(config: &Config, name: &str) -> Result<bool> {
    for (filename, state) in [
        (sources::enabled_filename(config, name), "enabled"),
        (sources::disabled_filename(config, name), "disabled"),
    ] {
        if filename.exists() {
            remove_file(&filename)?;
            crate::info!("Source {} removed, previously {}.", name, state);
            return Ok(true);
        }
    }
    crate::warning!("Source {} does not exist.", name);
    Ok(false)
}

#[cfg(test)]
mod test {
    use super::*;

    fn enable(config: &Config, name: &str, params: &[(&str, &str)]) -> bool {
        let args = EnableSourceArgs {
            name: name.to_string(),
            params: params
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        };
        enable_source(config, &args).unwrap()
    }

    fn enabled(config: &Config) -> Vec<String> {
        sources::enabled_sources(config)
            .unwrap()
            .into_iter()
            .map(|s| s.name)
            .collect()
    }

    fn config(dir: &tempfile::TempDir) -> Config {
        Config {
            data_directory: dir.path().into(),
            ..Default::default()
        }
    }

    #[test]
    fn test_enable_disable_remove() {
        let dir = tempfile::tempdir().unwrap();
        let config = config(&dir);
        assert!(!enable(&config, "unknown", &[]));
        assert!(!config.source_directory().exists());

        // The default source is also enabled for the first source.
        assert!(enable(&config, "oisf/trafficid", &[]));
        assert_eq!(enabled(&config), ["et/open", "oisf/trafficid"]);

        assert!(disable_source(&config, "oisf/trafficid").unwrap());
        assert_eq!(enabled(&config), ["et/open"]);
        assert!(disable_source(&config, "oisf/trafficid").unwrap());
        assert!(enable(&config, "oisf/trafficid", &[]));
        assert_eq!(enabled(&config), ["et/open", "oisf/trafficid"]);

        assert!(remove_source(&config, "oisf/trafficid").unwrap());
        assert!(!remove_source(&config, "oisf/trafficid").unwrap());
        assert!(disable_source(&config, "et/open").unwrap());
        assert!(remove_source(&config, "et/open").unwrap());
        assert!(enabled(&config).is_empty());
        // Not the first source anymore.
        assert!(enable(&config, "oisf/trafficid", &[]));
        assert_eq!(enabled(&config), ["oisf/trafficid"]);
    }

    #[test]
    fn test_enable_params() {
        let dir = tempfile::tempdir().unwrap();
        let config = config(&dir);
        assert!(enable(&config, "et/open", &[]));
        assert!(enable(
            &config,
            "et/pro",
            &[("secret-code", "1"), ("a", "b")]
        ));
        // Replaces et/open.
        assert_eq!(enabled(&config), ["et/pro"]);
        let source = Source::load(&config, "et/pro").unwrap().unwrap();
        assert_eq!(source.params, [("secret-code".into(), "1".into())]);

        assert!(enable(&config, "et/pro", &[("secret-code", "2")]));
        let source = Source::load(&config, "et/pro").unwrap().unwrap();
        assert_eq!(source.param("secret-code"), Some("2"));
    }

    #[test]
    fn test_custom_source() {
        let dir = tempfile::tempdir().unwrap();
        let config = config(&dir);
        let mut args = AddSourceArgs {
            name: Some("my/source".to_string()),
            url: Some("https://example.com/my.rules".to_string()),
            http_header: Some("Authorization: Basic dXNlcjE6cGFzc3dvcmQx".to_string()),
            no_checksum: true,
        };
        assert!(add_source(&config, &args).unwrap());
        assert!(!add_source(&config, &args).unwrap());
        let source = Source::load(&config, "my/source").unwrap().unwrap();
        assert_eq!(source.url, args.url);
        assert_eq!(source.http_header, args.http_header);
        assert_eq!(source.checksum, Checksum::None);

        // The URL is not lost if disabled and enabled again.
        assert!(disable_source(&config, "my/source").unwrap());
        assert!(!add_source(&config, &args).unwrap());
        assert!(enable(&config, "my/source", &[]));
        assert_eq!(Source::load(&config, "my/source").unwrap(), Some(source));

        args.name = Some("other".to_string());
        args.http_header = Some("bad".to_string());
        assert!(add_source(&config, &args).is_err());
    }
}
