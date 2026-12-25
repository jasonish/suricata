// SPDX-FileCopyrightText: Copyright 2026 Open Information Security Foundation
// SPDX-License-Identifier: GPL-2.0-only

use crate::config::Config;
use crate::error::Error;
use crate::error::Result;
use crate::sources;
use crate::sources::Index;
use crate::util;

/// Download the source index.
pub fn update_sources(config: &Config) -> Result<bool> {
    let client = config.client(&config.suricata_version()?);
    let url = sources::index_url();
    let filename = sources::index_filename(config);
    // Only used to log the changes, so it doesn't matter if its not valid.
    let before = util::read_text(&filename)
        .ok()
        .and_then(|buf| Index::parse(&buf).ok());

    crate::info!("Downloading {}", url);
    let failed = |err: Error| Error::new(format!("Failed to download index: {url}: {err}"));
    let contents = client.get_bytes(&url, None).map_err(failed)?;
    let after = std::str::from_utf8(&contents)
        .map_err(|err| Error::new(err.to_string()))
        .and_then(Index::parse)
        .map_err(failed)?;

    util::create_dir(&config.cache_directory())?;
    util::write_file(&filename, &contents)?;
    log_changes(before.as_ref(), &after);
    crate::info!("Saved {}", filename.display());
    Ok(true)
}

fn log_changes(before: Option<&Index>, after: &Index) {
    let Some(before) = before else {
        crate::info!("Adding all sources");
        return;
    };
    if before == after {
        crate::info!("No change in sources");
        return;
    }
    for (name, source) in after.sources() {
        match before.get(name) {
            None => crate::info!("Source {} was added", name),
            Some(old) if old != source => crate::info!("Source {} was changed", name),
            Some(_) => {}
        }
    }
    for (name, _) in before.sources() {
        if after.get(name).is_none() {
            crate::info!("Source {} was removed", name);
        }
    }
}
