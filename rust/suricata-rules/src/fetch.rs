// SPDX-FileCopyrightText: Copyright 2026 Open Information Security Foundation
// SPDX-License-Identifier: GPL-2.0-only

//! Fetching of rule files from their sources.

use std::io::IsTerminal;
use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;
use std::time::SystemTime;

use crate::bail;
use crate::config::Config;
use crate::error::Error;
use crate::error::Result;
use crate::extract;
use crate::extract::Files;
use crate::log;
use crate::net::Client;
use crate::sources::Checksum;
use crate::util;

/// Don't download a source again within this time.
const MIN_INTERVAL: Duration = Duration::from_secs(15 * 60);

/// The location of a source, with all parameters resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Location {
    pub url: String,
    pub http_header: Option<String>,
    pub checksum: Checksum,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct FetchOptions {
    /// Always download.
    pub force: bool,
    /// Download even if the last download was just done.
    pub now: bool,
    /// Only use files already downloaded.
    pub offline: bool,
    /// Return an error if a download fails, even if there is a cached file.
    pub fail: bool,
}

pub struct Fetcher<'a> {
    config: &'a Config,
    client: Client,
    options: FetchOptions,
}

impl<'a> Fetcher<'a> {
    pub fn new(config: &'a Config, client: Client, options: FetchOptions) -> Self {
        Self {
            config,
            client,
            options,
        }
    }

    fn cache_filename(&self, url: &str) -> PathBuf {
        self.config.cache_directory().join(format!(
            "{}-{}",
            util::md5_hex(url.as_bytes()),
            url_basename(url)
        ))
    }

    /// Get the files of a source, either from the cache or by downloading.
    pub fn fetch(&self, location: &Location) -> Result<Files> {
        let url = &location.url;
        let filename = self.cache_filename(url);
        let cached = || {
            util::read_file(&filename)
                .and_then(|contents| extract_files(url, contents))
                .map_err(|err| Error::new(format!("Failed to load cached version: {err}")))
        };

        if self.options.offline {
            if self.options.force {
                crate::warning!("Running offline, skipping download of {}", url);
            }
            if !filename.exists() {
                bail!(
                    "Can't proceed offline, source {} has not yet been downloaded.",
                    url
                );
            }
            crate::info!("Using latest cached version of rule file: {}", url);
            return cached();
        }

        if !self.options.force && filename.exists() && self.is_current(location, &filename) {
            match cached() {
                Ok(files) => return Ok(files),
                Err(err) => crate::warning!("{}", err),
            }
        }

        crate::info!("Fetching {}.", url);
        match self.download(location) {
            Ok((contents, files)) => {
                util::create_dir(&self.config.cache_directory())?;
                util::write_file(&filename, &contents)?;
                crate::info!("Done.");
                Ok(files)
            }
            Err(err) => {
                if self.options.fail || !filename.exists() {
                    return Err(err);
                }
                crate::error!(
                    "Failed to fetch {}, will use latest cached version: {}",
                    url,
                    err
                );
                cached()
            }
        }
    }

    /// Check if the cached file does not have to be downloaded again.
    fn is_current(&self, location: &Location, filename: &std::path::Path) -> bool {
        let age = filename
            .metadata()
            .and_then(|metadata| metadata.modified())
            .ok()
            .and_then(|modified| SystemTime::now().duration_since(modified).ok());
        if !self.options.now && age.is_some_and(|age| age < MIN_INTERVAL) {
            crate::info!(
                "Last download less than 15 minutes ago. Not downloading {}.",
                location.url
            );
            return true;
        }
        let checksum_url = match &location.checksum {
            Checksum::None => return false,
            Checksum::Default => format!("{}.md5", location.url),
            Checksum::Url(url) => url.clone(),
        };
        crate::info!("Checking {}.", checksum_url);
        // Don't send the header, which may have credentials, to another
        // host.
        let header = match &location.checksum {
            Checksum::Url(url) if url_origin(url) != url_origin(&location.url) => None,
            _ => location.http_header.as_deref(),
        };
        let remote = match self.client.get_bytes(&checksum_url, header) {
            Ok(remote) => String::from_utf8_lossy(&remote).into_owned(),
            Err(err) => {
                crate::warning!("Failed to check remote checksum: {}", err);
                return false;
            }
        };
        let Ok(local) = util::read_file(filename).map(|contents| util::md5_hex(&contents)) else {
            return false;
        };
        let remote = remote.split_whitespace().next().unwrap_or_default();
        crate::debug!("Local checksum={}; remote checksum={}", local, remote);
        if !remote.eq_ignore_ascii_case(&local) {
            return false;
        }
        crate::info!("Remote checksum has not changed. Not fetching.");
        // The file is as good as just downloaded.
        let touched = std::fs::File::options()
            .append(true)
            .open(filename)
            .and_then(|file| file.set_modified(SystemTime::now()));
        if let Err(err) = touched {
            crate::debug!("Failed to update time of {}: {}", filename.display(), err);
        }
        true
    }

    fn download(&self, location: &Location) -> Result<(Vec<u8>, Files)> {
        let show_progress = log::enabled(log::Level::Info) && std::io::stdout().is_terminal();
        let mut contents = vec![];
        let result = self.client.get(
            &location.url,
            location.http_header.as_deref(),
            &mut contents,
            &mut |len, bytes| {
                if show_progress {
                    print_progress(len, bytes);
                }
            },
        );
        if show_progress && !contents.is_empty() {
            util::output("");
        }
        result?;
        // Check that the file is good before replacing the cached one.
        let files = extract_files(&location.url, contents.clone())?;
        Ok((contents, files))
    }
}

fn print_progress(len: Option<u64>, bytes: u64) {
    let percent = match len {
        Some(len) if len > 0 => bytes.saturating_mul(100) / len,
        _ => 0,
    };
    let progress = format!("{}/{}", bytes, len.unwrap_or(0));
    let mut out = std::io::stdout();
    let _ = write!(out, "\r {percent:3}% - {progress:<30}");
    let _ = out.flush();
}

/// The scheme, host and port of a URL.
fn url_origin(url: &str) -> &str {
    let start = url.find("://").map_or(0, |i| i + 3);
    let end = url[start..]
        .find(['/', '?', '#'])
        .map_or(url.len(), |i| start + i);
    &url[..end]
}

/// The filename of a URL.
fn url_basename(url: &str) -> String {
    let path = url.split(['?', '#']).next().unwrap_or_default();
    let name = path.rsplit('/').next().unwrap_or_default();
    // Characters like a colon can't be in a filename on Windows.
    name.replace(|c: char| "\\:*\"<>|".contains(c) || c.is_control(), "_")
}

/// Extract the files if an archive, otherwise its a single rule file.
fn extract_files(url: &str, contents: Vec<u8>) -> Result<Files> {
    if let Some(files) = extract::extract(&contents)? {
        if files.is_empty() {
            crate::warning!("No files found in {}", url);
        }
        return Ok(files);
    }
    let mut name = url_basename(url);
    if !name.ends_with(".rules") {
        name.push_str(".rules");
    }
    Ok(Files::from([(name, contents)]))
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_url_basename() {
        assert_eq!(url_basename("https://a/b/c.rules?d=/e"), "c.rules");
        assert_eq!(url_basename("https://a/b/"), "");
    }

    #[test]
    fn test_url_origin() {
        assert_eq!(url_origin("https://a:1/b://c"), "https://a:1");
        assert_eq!(url_origin("https://a?b"), "https://a");
        assert_ne!(url_origin("https://a/"), url_origin("https://a.b/"));
    }

    #[test]
    fn test_extract_files() {
        let files = extract_files("https://a/b", b"# rules".to_vec()).unwrap();
        assert_eq!(files.keys().collect::<Vec<_>>(), ["b.rules"]);
    }

    #[test]
    #[cfg(unix)]
    fn test_fetch() {
        let dir = tempfile::tempdir().unwrap();
        let config = Config {
            data_directory: dir.path().join("data"),
            ..Default::default()
        };
        let source = dir.path().join("test.rules");
        let checksum = dir.path().join("test.rules.md5");
        let location = Location {
            url: format!("file://{}", source.display()),
            http_header: None,
            checksum: Checksum::Default,
        };
        let fetch = |options| {
            Fetcher::new(&config, Client::new(None, true), options)
                .fetch(&location)
                .map(|files| String::from_utf8(files["test.rules"].clone()).unwrap())
        };
        let default = FetchOptions::default();
        let now = FetchOptions {
            now: true,
            ..default
        };
        let offline = FetchOptions {
            offline: true,
            ..default
        };
        assert!(fetch(default).is_err());
        assert!(fetch(offline).is_err());

        std::fs::write(&source, "one").unwrap();
        assert_eq!(fetch(default).unwrap(), "one");
        // Not downloaded again.
        std::fs::write(&source, "two").unwrap();
        assert_eq!(fetch(default).unwrap(), "one");
        assert_eq!(fetch(offline).unwrap(), "one");
        // The checksum is the one of the cached file.
        std::fs::write(&checksum, util::md5_hex(b"one") + "  test.rules\n").unwrap();
        assert_eq!(fetch(now).unwrap(), "one");
        std::fs::write(&checksum, util::md5_hex(b"two")).unwrap();
        assert_eq!(fetch(now).unwrap(), "two");
        std::fs::write(&source, "three").unwrap();
        let force = FetchOptions {
            force: true,
            ..default
        };
        assert_eq!(fetch(force).unwrap(), "three");

        // A bad archive does not replace the cached file.
        std::fs::write(&source, b"\x1f\x8bbad").unwrap();
        assert_eq!(fetch(force).unwrap(), "three");
        std::fs::remove_file(&source).unwrap();
        assert_eq!(fetch(force).unwrap(), "three");
        assert!(fetch(FetchOptions {
            fail: true,
            ..force
        })
        .is_err());
    }
}
