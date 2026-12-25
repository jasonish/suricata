// SPDX-FileCopyrightText: Copyright 2026 Open Information Security Foundation
// SPDX-License-Identifier: GPL-2.0-only

use crate::cli::ListSourcesArgs;
use crate::config::Config;
use crate::error::Result;
use crate::sources;
use crate::sources::Index;
use crate::util::color;
use crate::util::output;
use crate::util::Color;
use crate::yaml::Yaml;

/// List the sources from the index.
pub fn list_sources(config: &Config, args: &ListSourcesArgs) -> Result<bool> {
    if args.enabled {
        return list_enabled_sources(config);
    }
    let index = Index::load(config)?;
    for (name, source) in index.sources() {
        if args.free && source.get("subscribe-url").is_some() {
            continue;
        }
        if !args.all && (source.get("deprecated").is_some() || source.get("obsolete").is_some()) {
            continue;
        }
        output(&format!(
            "{}: {}",
            color(Color::BrightCyan, "Name"),
            color(Color::BrightMagenta, name)
        ));
        for (key, label) in [
            ("vendor", "Vendor"),
            ("summary", "Summary"),
            ("license", "License"),
            ("tags", "Tags"),
            ("replaces", "Replaces"),
            ("parameters", "Parameters"),
            ("subscribe-url", "Subscription"),
            ("deprecated", "Deprecated"),
            ("obsolete", "Obsolete"),
        ] {
            let Some(value) = source.get(key) else {
                continue;
            };
            let value = match value {
                // The names of the parameters.
                Yaml::Mapping(entries) => entries.iter().map(|(name, _)| name.clone()).collect(),
                value => value.strings().unwrap_or_default(),
            };
            let label_color = match key {
                "deprecated" | "obsolete" => Color::Orange,
                _ => Color::BrightCyan,
            };
            output(&format!(
                "  {}: {}",
                color(label_color, label),
                color(Color::BrightMagenta, &value.join(", "))
            ));
        }
    }
    Ok(true)
}

/// List the sources that are enabled, or are in the configuration file.
pub fn list_enabled_sources(config: &Config) -> Result<bool> {
    let enabled: Vec<String> = sources::enabled_sources(config)?
        .into_iter()
        .map(|source| source.name)
        .collect();
    let filename = config.filename.as_deref().unwrap_or("-".as_ref());
    let mut found = false;
    for (title, names) in [
        (format!("From {}:", filename.display()), &config.sources),
        ("Local files/directories:".to_string(), &config.local),
        ("Enabled sources:".to_string(), &enabled),
    ] {
        if names.is_empty() {
            continue;
        }
        found = true;
        output(&title);
        for name in names {
            output(&format!("  - {name}"));
        }
    }
    if !found {
        crate::warning!("No enabled sources.");
    }
    Ok(true)
}
