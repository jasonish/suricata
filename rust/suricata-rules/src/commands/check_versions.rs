// SPDX-FileCopyrightText: Copyright 2026 Open Information Security Foundation
// SPDX-License-Identifier: GPL-2.0-only

use crate::config::Config;
use crate::engine::Version;
use crate::error::Result;
use crate::sources::Index;

/// Check if the version of Suricata is the latest, using the versions from
/// the source index.
pub fn check_versions(config: &Config) -> Result<bool> {
    let version = config.suricata_version()?;
    if version.full.contains("dev") {
        crate::warning!(
            "Development version of Suricata found: {}. Skipping version check.",
            version
        );
        return Ok(true);
    }
    let index = Index::load(config)?;
    let Some(versions) = index.versions() else {
        crate::error!(
            "Version information not in index. Please update with suricata-rules update-sources."
        );
        return Ok(false);
    };
    let Some(recommended) = versions.get_str("recommended").and_then(Version::parse) else {
        crate::error!("Recommended version was not parsed properly");
        return Ok(false);
    };
    let series = format!("{}.{}", version.major, version.minor);
    match check(&version, &recommended, versions.get_str(&series)) {
        Status::Current => crate::info!("Suricata version {} is up to date", version),
        Status::Eol => crate::warning!(
            "Suricata version {} has reached EOL. Please upgrade to {}.",
            version,
            recommended
        ),
        Status::Outdated(latest) if latest == recommended.full => crate::warning!(
            "Suricata version {} is outdated. Please upgrade to {}.",
            version,
            recommended
        ),
        Status::Outdated(latest) => crate::warning!(
            "Suricata version {} is outdated. Please upgrade to {} or {}.",
            version,
            latest,
            recommended
        ),
    }
    Ok(true)
}

#[derive(Debug, PartialEq, Eq)]
enum Status<'a> {
    Current,
    Eol,
    Outdated(&'a str),
}

fn check<'a>(version: &Version, recommended: &Version, latest: Option<&'a str>) -> Status<'a> {
    let number = |v: &Version| (v.major, v.minor, v.patch);
    // The index may be out of date.
    if number(version) > number(recommended) {
        return Status::Current;
    }
    match latest {
        None => Status::Eol,
        Some(latest) if latest == version.full => Status::Current,
        Some(latest) => Status::Outdated(latest),
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_check() {
        let version = |v| Version::parse(v).unwrap();
        let recommended = version("8.0.9");
        let check = |v, latest| check(&version(v), &recommended, latest);
        assert_eq!(check("8.0.10", Some("8.0.9")), Status::Current);
        assert_eq!(check("8.0.9", Some("8.0.9")), Status::Current);
        assert_eq!(check("8.0.8", Some("8.0.9")), Status::Outdated("8.0.9"));
        assert_eq!(check("7.0.1", Some("7.0.17")), Status::Outdated("7.0.17"));
        assert_eq!(check("6.0.1", None), Status::Eol);
    }
}
