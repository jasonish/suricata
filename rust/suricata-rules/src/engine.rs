// SPDX-FileCopyrightText: Copyright 2026 Open Information Security Foundation
// SPDX-License-Identifier: GPL-2.0-only

//! Interaction with the Suricata program.

use std::collections::HashMap;
use std::fmt;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Output;

use crate::bail;
use crate::error::Error;
use crate::error::Result;
use crate::log;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
    /// The version as found, like `9.0.0-dev`.
    pub full: String,
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.full)
    }
}

impl Version {
    /// Find a version number like `8.0.1` in a string.
    pub fn parse(buf: &str) -> Option<Version> {
        let mut start = 0;
        while let Some(i) = buf[start..].find(|c: char| c.is_ascii_digit()) {
            let rest = &buf[start + i..];
            if let Some(version) = Self::parse_at(rest) {
                return Some(version);
            }
            let digits = rest
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(rest.len());
            start += i + digits;
        }
        None
    }

    fn parse_at(buf: &str) -> Option<Version> {
        fn number(buf: &str) -> Option<(u32, &str)> {
            let end = buf.find(|c: char| !c.is_ascii_digit()).unwrap_or(buf.len());
            Some((buf[..end].parse().ok()?, &buf[end..]))
        }
        let (major, rest) = number(buf)?;
        let (minor, rest) = number(rest.strip_prefix('.')?)?;
        let (patch, rest) = rest.strip_prefix('.').and_then(number).unwrap_or((0, rest));
        let suffix = rest
            .find(|c: char| !c.is_alphanumeric() && c != '-' && c != '_')
            .unwrap_or(rest.len());
        Some(Version {
            major,
            minor,
            patch,
            full: buf[..buf.len() - rest.len() + suffix].to_string(),
        })
    }

    /// The version without any suffix, like `9.0.0`.
    pub fn number(&self) -> String {
        format!("{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// Information from `suricata --build-info`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BuildInfo {
    pub features: Vec<String>,
    pub version: Option<Version>,
    pub sysconfdir: Option<PathBuf>,
    pub localstatedir: Option<PathBuf>,
    pub datarootdir: Option<PathBuf>,
}

impl BuildInfo {
    fn parse(buf: &str) -> Self {
        let mut info = BuildInfo::default();
        for line in buf.lines().map(|line| line.trim()) {
            // The value may contain spaces.
            let dir = |name: &str| {
                let value = line.strip_prefix(name)?;
                value
                    .starts_with(char::is_whitespace)
                    .then(|| PathBuf::from(value.trim()))
            };
            if let Some(dir) = dir("--sysconfdir") {
                info.sysconfdir = Some(dir);
            } else if let Some(dir) = dir("--localstatedir") {
                info.localstatedir = Some(dir);
            } else if let Some(dir) = dir("--datarootdir") {
                info.datarootdir = Some(dir);
            } else if let Some(features) = line.strip_prefix("Features:") {
                info.features = features.split_whitespace().map(|f| f.to_string()).collect();
            } else if let Some(version) = line.strip_prefix("This is Suricata version") {
                info.version = Version::parse(version);
            }
        }
        info
    }

    pub fn load(suricata: &Path) -> Result<Self> {
        let output = run(command(suricata).arg("--build-info"))?;
        let info = Self::parse(&String::from_utf8_lossy(&output.stdout));
        if info.sysconfdir.is_none() {
            crate::warning!("--sysconfdir not found in build-info.");
        }
        if info.localstatedir.is_none() {
            crate::warning!("--localstatedir not found in build-info.");
        }
        Ok(info)
    }

    pub fn has_feature(&self, name: &str) -> bool {
        self.features.iter().any(|f| f == name)
    }
}

/// The configuration of Suricata, as output by `suricata --dump-config`.
#[derive(Debug, Clone, Default)]
pub struct SuricataConfig {
    values: HashMap<String, String>,
}

impl SuricataConfig {
    pub fn parse(buf: &str) -> Self {
        let mut values = HashMap::new();
        for line in buf.lines() {
            match line.split_once(" = ") {
                Some((key, value)) => {
                    values.insert(key.to_string(), value.to_string());
                }
                None => crate::debug!("Failed to parse configuration: {}", line),
            }
        }
        Self { values }
    }

    pub fn load(suricata: &Path, config: &Path) -> Result<Self> {
        let mut command = command(suricata);
        if std::env::var_os("SC_LOG_LEVEL").is_none() {
            command.env("SC_LOG_LEVEL", "Error");
        }
        let output = run(command.arg("-c").arg(config).arg("--dump-config"))?;
        Ok(Self::parse(&String::from_utf8_lossy(&output.stdout)))
    }

    pub fn has_key(&self, key: &str) -> bool {
        self.values.contains_key(key)
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.values.get(key).map(|v| v.as_str())
    }

    /// The names of the application layer protocols that are disabled.
    pub fn disabled_protocols(&self) -> Vec<&str> {
        let mut protocols: Vec<&str> = self
            .values
            .iter()
            .filter_map(|(key, value)| {
                let proto = key
                    .strip_prefix("app-layer.protocols.")?
                    .strip_suffix(".enabled")?;
                let enabled = matches!(
                    value.to_lowercase().as_str(),
                    "1" | "yes" | "true" | "detection-only"
                );
                (!proto.contains('.') && !enabled).then_some(proto)
            })
            .collect();
        protocols.sort_unstable();
        protocols
    }
}

fn command(suricata: &Path) -> Command {
    let mut command = Command::new(suricata);
    command
        .env("SC_LOG_FORMAT", "%t - <%d> -- ")
        .env("ASAN_OPTIONS", "detect_leaks=0");
    command
}

fn run(command: &mut Command) -> Result<Output> {
    let output = command.stderr(std::process::Stdio::inherit()).output();
    let program = command.get_program().to_string_lossy().into_owned();
    match output {
        Ok(output) if output.status.success() => Ok(output),
        Ok(output) => bail!("Failed to run {}: {}", program, output.status),
        Err(err) => bail!("Failed to run {}: {}", program, err),
    }
}

/// Find the Suricata program, first next to this program and then in the
/// path.
pub fn find_suricata() -> Option<PathBuf> {
    let name = format!("suricata{}", std::env::consts::EXE_SUFFIX);
    let sibling = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join(&name)));
    let path = std::env::var_os("PATH").unwrap_or_default();
    let found = sibling
        .into_iter()
        .chain(
            std::env::split_paths(&path)
                .filter(|dir| !dir.as_os_str().is_empty())
                .map(|dir| dir.join(&name)),
        )
        .find(|path| path.is_file());
    if let Some(path) = &found {
        crate::debug!("Found {}", path.display());
    }
    found
}

/// Get the version of a Suricata program.
pub fn get_version(suricata: &Path) -> Result<Version> {
    let output = run(command(suricata).arg("-V"))?;
    Version::parse(&String::from_utf8_lossy(&output.stdout))
        .ok_or_else(|| Error::new("Failed to get Suricata version."))
}

/// Test the Suricata configuration with `suricata -T`.
pub fn test_configuration(
    suricata: &Path, config: Option<&Path>, rules: Option<&Path>,
) -> Result<bool> {
    let logdir = tempfile::tempdir()
        .map_err(|err| Error::new(format!("Failed to create temporary directory: {err}")))?;
    let mut command = command(suricata);
    if std::env::var_os("SC_LOG_LEVEL").is_none() {
        // Suricata logs a lot of info, so its only useful in verbose mode.
        let level = if log::enabled(log::Level::Debug) {
            "Info"
        } else if log::enabled(log::Level::Info) {
            "Warning"
        } else {
            "Error"
        };
        command.env("SC_LOG_LEVEL", level);
    }
    command.arg("-T").arg("-l").arg(logdir.path());
    if let Some(config) = config {
        command.arg("-c").arg(config);
    }
    if let Some(rules) = rules {
        command.arg("-S").arg(rules);
    }
    crate::debug!("Running {:?}", command);
    match command.status() {
        Ok(status) => Ok(status.success()),
        Err(err) => bail!("Failed to run {}: {}", suricata.display(), err),
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_parse_version() {
        let parse = |buf| Version::parse(buf).unwrap();
        let version = parse("This is Suricata version 9.0.0-dev (1699232e2e 2026-12-15)");
        assert_eq!((version.major, version.minor, version.patch), (9, 0, 0));
        assert_eq!(version.full, "9.0.0-dev");
        assert_eq!(version.number(), "9.0.0");
        assert_eq!(parse("8.0.10").full, "8.0.10");
        assert_eq!(parse("7.1").number(), "7.1.0");
        assert_eq!(parse("a1 10.2.3rc1 RELEASE").full, "10.2.3rc1");
        assert_eq!(Version::parse("8"), None);
        assert_eq!(Version::parse("unknown"), None);
        assert_eq!(Version::parse(""), None);
    }

    #[test]
    fn test_parse_build_info() {
        let info = BuildInfo::parse(
            "This is Suricata version 9.0.0-dev\nFeatures: UNITTESTS HAVE_JA3 RUST \n\
             Generic build parameters:\n  Installation prefix:   /usr\n\
             \n  --prefix                                 /usr\n\
             \x20 --sysconfdir                             /etc\n\
             \x20 --localstatedir                          /var/my files\n\
             \x20 --datarootdir                            /usr/share\n",
        );
        assert_eq!(info.version.as_ref().unwrap().major, 9);
        assert!(info.has_feature("HAVE_JA3"));
        assert!(!info.has_feature("HAVE_JA4"));
        assert_eq!(info.sysconfdir, Some("/etc".into()));
        assert_eq!(info.localstatedir, Some("/var/my files".into()));
        assert_eq!(info.datarootdir, Some("/usr/share".into()));
    }

    #[test]
    fn test_suricata_config() {
        let config = SuricataConfig::parse(
            "vars = (null)\nvars.address-groups.HOME_NET = [10.0.0.0/8] = x\n\
             app-layer.protocols.tls.enabled = yes\n\
             app-layer.protocols.smb.enabled = no\n\
             app-layer.protocols.dcerpc.enabled = detection-only\n\
             app-layer.protocols.a.b.enabled = no\n\
             app-layer.protocols.modbus.enabled = no\n",
        );
        assert!(config.has_key("vars.address-groups.HOME_NET"));
        assert_eq!(
            config.get("vars.address-groups.HOME_NET"),
            Some("[10.0.0.0/8] = x")
        );
        assert_eq!(config.disabled_protocols(), ["modbus", "smb"]);
    }
}
