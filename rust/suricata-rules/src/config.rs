// SPDX-FileCopyrightText: Copyright 2026 Open Information Security Foundation
// SPDX-License-Identifier: GPL-2.0-only

//! The configuration, from the configuration file and the command line.
//!
//! The configuration file and the data directory are shared with
//! Suricata-Update, so the sources and filters set up for it are used.

use std::path::Path;
use std::path::PathBuf;

use crate::bail;
use crate::cli::GlobalArgs;
use crate::cli::UpdateArgs;
use crate::engine;
use crate::engine::BuildInfo;
use crate::engine::Version;
use crate::error::Error;
use crate::error::Result;
use crate::net;
use crate::yaml::Yaml;

const DEFAULT_DATA_DIRECTORY: &str = "/var/lib/suricata";

/// The Suricata version if this was not built as part of Suricata.
const DEFAULT_SURICATA_VERSION: &str = "9.0.0";
const CONFIG_FILENAME: &str = "update.yaml";

/// The Suricata configuration directory, normally `/etc/suricata`.
fn default_config_dir() -> &'static Path {
    Path::new(option_env!("SURICATA_CONFIG_DIR").unwrap_or("/etc/suricata"))
}

/// Override a value if there is an argument for it.
fn set<T: Clone>(value: &mut Option<T>, arg: &Option<T>) {
    if arg.is_some() {
        value.clone_from(arg);
    }
}

#[derive(Debug, Clone, Default)]
pub struct Config {
    /// The configuration file, if there is one.
    pub filename: Option<PathBuf>,
    pub data_directory: PathBuf,
    pub cache_directory: Option<PathBuf>,
    pub output: Option<PathBuf>,
    pub dist_rule_directory: Option<PathBuf>,
    /// The Suricata program, if found.
    pub suricata: Option<PathBuf>,
    pub suricata_conf: Option<PathBuf>,
    pub build_info: BuildInfo,
    pub disable_conf: Option<PathBuf>,
    pub enable_conf: Option<PathBuf>,
    pub drop_conf: Option<PathBuf>,
    pub modify_conf: Option<PathBuf>,
    pub ignore: Vec<String>,
    /// Source URLs from the configuration file.
    pub sources: Vec<String>,
    pub local: Vec<String>,
    pub reload_command: Option<String>,
    pub test_command: Option<String>,
    pub no_test: bool,
    pub no_check_certificate: bool,
    /// A custom user agent.
    pub user_agent: Option<String>,
    /// The configured version of Suricata.
    pub suricata_version: Option<String>,
}

impl Config {
    pub fn load(args: &GlobalArgs) -> Result<Config> {
        let default_filename = default_config_dir().join(CONFIG_FILENAME);
        let filename = args
            .config
            .clone()
            .or_else(|| default_filename.exists().then_some(default_filename));
        let yaml = match &filename {
            Some(filename) => {
                crate::info!("Loading {}", filename.display());
                Yaml::load(filename)?
            }
            None => Yaml::Null,
        };
        let mut config = Self::from_yaml(&yaml)?;
        config.filename = filename;
        config.apply_args(args);
        config.find_suricata()?;
        config.find_files();
        Ok(config)
    }

    fn from_yaml(yaml: &Yaml) -> Result<Config> {
        if !matches!(yaml, Yaml::Null | Yaml::Mapping(_)) {
            bail!("The configuration file is not valid, it must be a mapping");
        }
        let string = |key: &str| match yaml.get(key) {
            None => Ok(None),
            Some(value) => match value.as_str() {
                Some(value) => Ok(Some(value.to_string())),
                None => bail!("Invalid configuration value for {}", key),
            },
        };
        let path = |key: &str| string(key).map(|v| v.map(PathBuf::from));
        let boolean = |key: &str| match yaml.get(key) {
            None => Ok(false),
            Some(value) => value
                .as_bool()
                .ok_or_else(|| Error::new(format!("Invalid configuration value for {key}"))),
        };
        let strings = |key: &str| match yaml.get(key) {
            None => Ok(None),
            Some(value) => match value.strings() {
                Some(values) => Ok(Some(values)),
                None => bail!("Invalid configuration value for {}", key),
            },
        };
        let has_key = |key: &str| yaml.entries().iter().any(|(k, _)| k == key);
        Ok(Config {
            data_directory: path("data-directory")?.unwrap_or_default(),
            cache_directory: path("cache-directory")?,
            output: path("output")?,
            dist_rule_directory: path("dist-rule-directory")?,
            suricata: path("suricata")?,
            suricata_conf: path("suricata-conf")?,
            disable_conf: path("disable-conf")?,
            enable_conf: path("enable-conf")?,
            drop_conf: path("drop-conf")?,
            modify_conf: path("modify-conf")?,
            // An empty value disables the default.
            ignore: strings("ignore")?.unwrap_or_else(|| {
                if has_key("ignore") {
                    vec![]
                } else {
                    vec!["*deleted.rules".to_string()]
                }
            }),
            sources: strings("sources")?.unwrap_or_default(),
            local: strings("local")?.unwrap_or_default(),
            reload_command: string("reload-command")?,
            test_command: string("test-command")?,
            no_test: boolean("no-test")?,
            no_check_certificate: boolean("no-check-certificate")?,
            user_agent: if has_key("user-agent") {
                Some(string("user-agent")?.unwrap_or_default())
            } else {
                None
            },
            suricata_version: string("suricata-version")?,
            filename: None,
            build_info: BuildInfo::default(),
        })
    }

    fn apply_args(&mut self, args: &GlobalArgs) {
        set(&mut self.suricata, &args.suricata);
        set(&mut self.suricata_conf, &args.suricata_conf);
        set(&mut self.suricata_version, &args.suricata_version);
        set(&mut self.user_agent, &args.user_agent);
        self.no_check_certificate |= args.no_check_certificate;
        if let Some(dir) = &args.data_dir {
            self.data_directory.clone_from(dir);
        }
        if let Some(dir) = std::env::var_os("DATA_DIRECTORY").filter(|dir| !dir.is_empty()) {
            self.data_directory = dir.into();
        }
    }

    /// Apply the arguments of the update command.
    pub fn apply_update_args(&mut self, args: &UpdateArgs) {
        set(&mut self.output, &args.output);
        set(&mut self.disable_conf, &args.disable_conf);
        set(&mut self.enable_conf, &args.enable_conf);
        set(&mut self.modify_conf, &args.modify_conf);
        set(&mut self.drop_conf, &args.drop_conf);
        set(&mut self.reload_command, &args.reload_command);
        set(&mut self.test_command, &args.test_command);
        self.no_test |= args.no_test;
        // In addition to those configured.
        self.local.extend_from_slice(&args.local);
        if args.no_ignore {
            self.ignore.clear();
        } else if !args.ignore.is_empty() {
            self.ignore.clone_from(&args.ignore);
        }
    }

    fn find_suricata(&mut self) -> Result<()> {
        match &self.suricata {
            Some(suricata) if !suricata.exists() => {
                bail!(
                    "Configured path to suricata does not exist: {}",
                    suricata.display()
                );
            }
            Some(_) => {}
            None => self.suricata = engine::find_suricata(),
        }
        match &self.suricata {
            Some(suricata) => self.build_info = BuildInfo::load(suricata)?,
            None => crate::warning!("No suricata application binary found on path."),
        }
        Ok(())
    }

    fn default_data_directory(&self) -> PathBuf {
        // On Windows the localstatedir of Suricata is that of the build
        // environment, so use a directory of the user.
        if cfg!(windows) {
            if let Some(dir) = std::env::var_os("LOCALAPPDATA").filter(|dir| !dir.is_empty()) {
                return Path::new(&dir).join("suricata");
            }
        }
        match &self.build_info.localstatedir {
            Some(dir) => dir.join("lib").join("suricata"),
            None => DEFAULT_DATA_DIRECTORY.into(),
        }
    }

    /// Find the files and directories that are not configured, using the
    /// build information of Suricata if available.
    fn find_files(&mut self) {
        let sysconfdir = self.build_info.sysconfdir.clone();
        let config_dirs: Vec<PathBuf> = sysconfdir
            .map(|dir| dir.join("suricata"))
            .into_iter()
            .chain([default_config_dir().into(), "/etc/suricata".into()])
            .collect();
        let find = |name: &str| {
            config_dirs
                .iter()
                .map(|dir| dir.join(name))
                .find(|path| path.exists())
        };

        if self.data_directory.as_os_str().is_empty() {
            self.data_directory = self.default_data_directory();
            crate::info!("Using data-directory {}.", self.data_directory.display());
        }

        for (path, name) in [
            (&mut self.disable_conf, "disable.conf"),
            (&mut self.enable_conf, "enable.conf"),
            (&mut self.drop_conf, "drop.conf"),
            (&mut self.modify_conf, "modify.conf"),
        ] {
            if path.is_none() {
                *path = find(name);
            }
        }

        if self.suricata_conf.is_none() {
            self.suricata_conf = find("suricata.yaml").or_else(|| {
                [
                    "/usr/local/etc/suricata/suricata.yaml",
                    "/etc/suricata/suricata-debian.yaml",
                ]
                .map(PathBuf::from)
                .into_iter()
                .find(|path| path.exists())
            });
            if let Some(path) = &self.suricata_conf {
                crate::info!("Using Suricata configuration {}", path.display());
            }
        }

        if self.dist_rule_directory.is_none() {
            let datarootdir = self.build_info.datarootdir.as_ref();
            self.dist_rule_directory = datarootdir
                .map(|dir| dir.join("suricata").join("rules"))
                .into_iter()
                .chain(option_env!("SURICATA_DATA_RULES_DIR").map(PathBuf::from))
                .find(|path| path.exists())
                .or_else(|| find("rules"));
            if let Some(path) = &self.dist_rule_directory {
                crate::info!("Using {} for Suricata provided rules.", path.display());
            }
        }
    }

    pub fn cache_directory(&self) -> PathBuf {
        match &self.cache_directory {
            Some(dir) => dir.clone(),
            None => self.data_directory.join("update").join("cache"),
        }
    }

    pub fn source_directory(&self) -> PathBuf {
        self.data_directory.join("update").join("sources")
    }

    pub fn output_directory(&self) -> PathBuf {
        match &self.output {
            Some(dir) => dir.clone(),
            None => self.data_directory.join("rules"),
        }
    }

    /// The version of Suricata: as configured, from the Suricata program, or
    /// the version this program was built with.
    pub fn suricata_version(&self) -> Result<Version> {
        if let Some(version) = &self.suricata_version {
            let Some(version) = Version::parse(version) else {
                bail!("Failed to parse provided Suricata version: {}", version);
            };
            crate::info!("Forcing Suricata version to {}.", version);
            return Ok(version);
        }
        if let Some(suricata) = &self.suricata {
            let version = match &self.build_info.version {
                Some(version) => version.clone(),
                None => engine::get_version(suricata)?,
            };
            crate::info!(
                "Found Suricata version {} at {}.",
                version,
                suricata.display()
            );
            return Ok(version);
        }
        let version = option_env!("SURICATA_VERSION").unwrap_or(DEFAULT_SURICATA_VERSION);
        crate::info!("Using default Suricata version of {}", version);
        Version::parse(version).ok_or_else(|| Error::new("Failed to parse default version"))
    }

    /// Create a client to download files.
    pub fn client(&self, suricata_version: &Version) -> net::Client {
        let user_agent = match &self.user_agent {
            Some(user_agent) if user_agent.trim().is_empty() => None,
            Some(user_agent) => Some(user_agent.clone()),
            None => Some(net::build_user_agent(&suricata_version.full)),
        };
        net::Client::new(user_agent, !self.no_check_certificate)
    }
}

#[cfg(test)]
mod test {
    use super::*;

    fn from_yaml(buf: &str) -> Result<Config> {
        Config::from_yaml(&Yaml::parse(buf).unwrap())
    }

    #[test]
    fn test_from_yaml() {
        let config = from_yaml("").unwrap();
        assert_eq!(config.ignore, ["*deleted.rules"]);
        assert!(config.sources.is_empty());
        assert!(!config.no_test);
        assert_eq!(config.user_agent, None);

        let config = from_yaml(
            "ignore:\nlocal: /a\nsources:\n  - b\n  - c\nno-test: yes\nuser-agent: ''\n\
             disable-conf: /etc/disable.conf\nunknown: {a: b}\n",
        )
        .unwrap();
        assert!(config.ignore.is_empty());
        assert_eq!(config.local, ["/a"]);
        assert_eq!(config.sources, ["b", "c"]);
        assert!(config.no_test);
        assert_eq!(config.user_agent.as_deref(), Some(""));
        assert_eq!(config.disable_conf, Some("/etc/disable.conf".into()));
    }

    #[test]
    fn test_from_yaml_errors() {
        for buf in ["- a", "sources: {a: b}", "no-test: maybe", "output: [a]"] {
            assert!(from_yaml(buf).is_err(), "{buf}");
        }
    }

    #[test]
    fn test_sample_config() {
        assert!(from_yaml(include_str!("data/update.yaml")).is_ok());
    }

    #[test]
    fn test_update_args() {
        let mut config = from_yaml("local: a\nignore: b\noutput: c\n").unwrap();
        config.apply_update_args(&UpdateArgs::default());
        assert_eq!(config.local, ["a"]);
        assert_eq!(config.ignore, ["b"]);
        config.apply_update_args(&UpdateArgs {
            local: vec!["d".to_string()],
            ignore: vec!["e".to_string()],
            ..Default::default()
        });
        assert_eq!(config.local, ["a", "d"]);
        assert_eq!(config.ignore, ["e"]);
        assert_eq!(config.output, Some("c".into()));
    }

    #[test]
    fn test_default_data_directory() {
        let mut config = Config::default();
        config.build_info.localstatedir = Some("var".into());
        let expected = match std::env::var_os("LOCALAPPDATA") {
            Some(dir) if cfg!(windows) => Path::new(&dir).join("suricata"),
            _ => "var/lib/suricata".into(),
        };
        assert_eq!(config.default_data_directory(), expected);
    }

    #[test]
    fn test_directories() {
        let mut config = from_yaml("data-directory: data\n").unwrap();
        assert_eq!(config.cache_directory(), Path::new("data/update/cache"));
        assert_eq!(config.source_directory(), Path::new("data/update/sources"));
        assert_eq!(config.output_directory(), Path::new("data/rules"));
        config.apply_args(&GlobalArgs {
            data_dir: Some("other".into()),
            ..Default::default()
        });
        assert_eq!(config.output_directory(), Path::new("other/rules"));
    }
}
