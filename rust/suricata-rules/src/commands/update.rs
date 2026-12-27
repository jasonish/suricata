// SPDX-FileCopyrightText: Copyright 2026 Open Information Security Foundation
// SPDX-License-Identifier: GPL-2.0-only

//! The update command: fetch the rules, apply the filters, and write them
//! out for Suricata.

use std::collections::BTreeSet;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use crate::bail;
use crate::classification::Classifications;
use crate::cli::UpdateArgs;
use crate::config::Config;
use crate::engine;
use crate::engine::SuricataConfig;
use crate::engine::Version;
use crate::error::Error;
use crate::error::Result;
use crate::extract::Files;
use crate::fetch::FetchOptions;
use crate::fetch::Fetcher;
use crate::fetch::Location;
use crate::log;
use crate::matchers;
use crate::matchers::Matcher;
use crate::matchers::ModifyFilter;
use crate::output::Output;
use crate::pyre::fnmatch;
use crate::rule;
use crate::rule::Rule;
use crate::rule::RuleLines;
use crate::rule::RuleMap;
use crate::rulefiles::write_rule_files;
use crate::sources;
use crate::sources::Checksum;
use crate::sources::Index;
use crate::threshold;
use crate::util;

const OUTPUT_FILENAME: &str = "suricata.rules";
const CLASSIFICATION_FILENAME: &str = "classification.config";

/// Warn if the index is older than this.
const INDEX_EXPIRATION_TIME: Duration = Duration::from_secs(60 * 60 * 24 * 14);

/// The rule files provided by Suricata that are used.
const DIST_RULE_FILENAMES: &[&str] = &[
    "app-layer-events.rules",
    "decoder-events.rules",
    "dhcp-events.rules",
    "dnp3-events.rules",
    "dns-events.rules",
    "files.rules",
    "http2-events.rules",
    "http-events.rules",
    "ipsec-events.rules",
    "kerberos-events.rules",
    "modbus-events.rules",
    "mqtt-events.rules",
    "nfs-events.rules",
    "ntp-events.rules",
    "quic-events.rules",
    "rfb-events.rules",
    "smb-events.rules",
    "smtp-events.rules",
    "ssh-events.rules",
    "stream-events.rules",
    "tls-events.rules",
];

const SAMPLE_CONFIGS: &[(&str, &str)] = &[
    ("update.yaml", include_str!("../data/update.yaml")),
    ("enable.conf", include_str!("../data/enable.conf")),
    ("disable.conf", include_str!("../data/disable.conf")),
    ("modify.conf", include_str!("../data/modify.conf")),
    ("drop.conf", include_str!("../data/drop.conf")),
    ("threshold.in", include_str!("../data/threshold.in")),
];

/// Write the sample configuration files to the current directory.
pub fn dump_sample_configs() -> Result<bool> {
    for (filename, contents) in SAMPLE_CONFIGS {
        if Path::new(filename).exists() {
            crate::info!("File already exists, not dumping {}.", filename);
        } else {
            crate::info!("Creating {}.", filename);
            util::write_file(Path::new(filename), contents.as_bytes())?;
        }
    }
    Ok(true)
}

pub fn update(mut config: Config, args: &UpdateArgs) -> Result<bool> {
    config.apply_update_args(args);
    let config = &config;
    let version = config.suricata_version()?;

    let mut filters = Filters::load(config)?;
    let suricata_config = match (&config.suricata, &config.suricata_conf) {
        (Some(suricata), Some(conf)) if conf.exists() => {
            crate::info!("Loading {}", conf.display());
            Some(SuricataConfig::load(suricata, conf)?)
        }
        _ => None,
    };
    if let Some(suricata_config) = &suricata_config {
        for proto in suricata_config.disabled_protocols() {
            crate::info!("Disabling rules for protocol {}", proto);
            filters.disable.push(Matcher::Proto(proto.to_string()));
        }
    }

    let mut files = load_sources(config, args, &version)?;
    load_dist_rules(config, &mut files)?;

    let mut rules = load_rules(config, &files);
    filters.apply(&mut rules);
    let mut notes = Notes::default();
    if let Some(suricata_config) = &suricata_config {
        disable_ja3(config, suricata_config, &version, &mut rules);
        check_vars(suricata_config, &mut rules, &mut notes);
    }
    crate::info!(
        "Enabled {} rules for flowbit dependencies.",
        rule::resolve_flowbits(&mut rules)
    );

    let mut output = Output::default();
    let result = write_output(
        config,
        args,
        suricata_config.is_some(),
        &files,
        &mut rules,
        &mut output,
    );
    if let Err(err) = result {
        output.restore();
        return Err(err);
    }
    // Free the memory, as testing may use a lot of it.
    drop(rules);
    drop(files);

    if !args.force && !output.changed() {
        crate::info!("No changes detected, exiting.");
        notes.print();
        return Ok(true);
    }

    let tested = test_rules(config, args);
    if !matches!(tested, Ok(true)) {
        crate::error!("Suricata test failed, aborting.");
        crate::error!("Restoring previous rules.");
        output.restore();
        return tested;
    }

    let reloaded = args.no_reload || reload(config);
    crate::info!("Done.");
    notes.print();
    Ok(reloaded || !args.fail)
}

/// Log an error, or return it if errors are to be strict.
fn strict_error(args: &UpdateArgs, err: Error) -> Result<()> {
    if args.fail {
        return Err(err);
    }
    crate::error!("{}", err);
    Ok(())
}

/// The filters set up by the user.
#[derive(Default)]
struct Filters {
    disable: Vec<Matcher>,
    enable: Vec<Matcher>,
    drop: Vec<Matcher>,
    modify: Vec<ModifyFilter>,
}

impl Filters {
    fn load(config: &Config) -> Result<Self> {
        let load = |path: &Option<PathBuf>, name: &str| {
            let Some(path) = path else {
                return Ok(String::new());
            };
            if !path.exists() {
                crate::warning!("{} file does not exist: {}", name, path.display());
                return Ok(String::new());
            }
            crate::info!("Loading {}.", path.display());
            util::read_text(path)
        };
        Ok(Self {
            disable: matchers::parse_matchers(&load(&config.disable_conf, "disable-conf")?),
            enable: matchers::parse_matchers(&load(&config.enable_conf, "enable-conf")?),
            modify: matchers::parse_modify_filters(&load(&config.modify_conf, "modify-conf")?)
                .map_err(Error::new)?,
            drop: matchers::parse_matchers(&load(&config.drop_conf, "drop-conf")?),
        })
    }

    fn apply(&self, rules: &mut RuleMap) {
        let (mut disabled, mut enabled, mut modified, mut dropped) = (0, 0, 0, 0);
        for rule in rules.iter_mut() {
            if rule.enabled && self.disable.iter().any(|m| m.is_match(rule)) {
                crate::debug!("Disabling: {}", rule.brief());
                rule.enabled = false;
                disabled += 1;
            }
            if !rule.enabled && self.enable.iter().any(|m| m.is_match(rule)) {
                crate::debug!("Enabling: {}", rule.brief());
                rule.enabled = true;
                enabled += 1;
            }
            if self.drop.iter().any(|m| m.is_match(rule)) {
                if let Some(new) = matchers::convert_to_drop(rule) {
                    *rule = new;
                    dropped += 1;
                }
            }
            let mut is_modified = false;
            for filter in &self.modify {
                if let Some(new) = filter.apply(rule) {
                    *rule = new;
                    is_modified = true;
                }
            }
            modified += usize::from(is_modified);
        }
        crate::info!("Disabled {} rules.", disabled);
        crate::info!("Enabled {} rules.", enabled);
        crate::info!("Modified {} rules.", modified);
        crate::info!("Dropped {} rules.", dropped);
    }
}

/// Get the locations of all sources to use.
fn source_locations(
    config: &Config, args: &UpdateArgs, version: &Version,
) -> Result<Vec<Location>> {
    let internal_params = vec![("__version__".to_string(), version.number())];
    let mut locations: Vec<Location> = vec![];
    let mut add = |url: &str, params: &[_], http_header: Option<String>, checksum| {
        let url = sources::resolve_url(url, params)?;
        if !locations.iter().any(|location| location.url == url) {
            locations.push(Location {
                url,
                http_header,
                checksum,
            });
        }
        Ok(())
    };

    for url in &args.url {
        add(url, &internal_params, None, Checksum::Default)?;
    }

    let enabled = sources::enabled_sources(config)?;
    if !enabled.is_empty() {
        let index = Index::load(config)?;
        let age = sources::index_filename(config)
            .metadata()
            .and_then(|metadata| metadata.modified())
            .ok()
            .and_then(|modified| modified.elapsed().ok());
        if age.is_some_and(|age| age > INDEX_EXPIRATION_TIME) {
            crate::warning!(
                "Source index is older than 2 weeks. \
                 Please update with suricata-rules update-sources."
            );
        }
        for source in enabled {
            let mut params = source.params;
            params.retain(|(name, _)| name != "__version__");
            params.extend_from_slice(&internal_params);
            let name = &source.name;
            let context = |err| Error::new(format!("Source {name}: {err}"));
            if let Some(url) = &source.url {
                add(url, &params, source.http_header, source.checksum).map_err(context)?;
                continue;
            }
            let Some(index_source) = index.get(name) else {
                crate::warning!(
                    "Source no longer exists in index and will not be fetched: {}",
                    name
                );
                continue;
            };
            if let Some(reason) = index_source.get_str("obsolete") {
                crate::warning!(
                    "Source is obsolete and will not be fetched: {}: {}",
                    name,
                    reason
                );
                continue;
            }
            if let Some(reason) = index_source.get_str("deprecated") {
                crate::warning!("Source has been deprecated: {}: {}", name, reason);
            }
            let Some(url) = index_source.get_str("url") else {
                crate::warning!("Source has no URL in the index: {}", name);
                continue;
            };
            let checksum = sources::index_checksum(index_source);
            add(url, &params, source.http_header, checksum).map_err(context)?;
        }
    }

    for url in &config.sources {
        add(url, &internal_params, None, Checksum::Default)?;
    }

    let etopen = sources::etopen_url();
    if args.etopen {
        add(&etopen, &internal_params, None, Checksum::Default)?;
    }
    if locations.is_empty() {
        crate::info!("No sources configured, will use Emerging Threats Open");
        locations.push(Location {
            url: sources::resolve_url(&etopen, &internal_params)?,
            http_header: None,
            checksum: Checksum::Default,
        });
    }
    Ok(locations)
}

/// Load the files of all sources, and the local files.
///
/// Files from a source have the hash of the URL as the first part of their
/// name. Local files have an absolute path as their name.
fn load_sources(config: &Config, args: &UpdateArgs, version: &Version) -> Result<Files> {
    let options = FetchOptions {
        force: args.force,
        now: args.now,
        offline: args.offline,
        fail: args.fail,
    };
    let fetcher = Fetcher::new(config, config.client(version), options);
    let mut files = Files::new();
    for location in source_locations(config, args, version)? {
        match fetcher.fetch(&location) {
            Ok(fetched) => {
                let prefix = util::md5_hex(location.url.as_bytes());
                for (name, contents) in fetched {
                    files.insert(format!("{prefix}/{name}"), contents);
                }
            }
            Err(err) if args.offline => return Err(err),
            Err(err) => strict_error(
                args,
                Error::new(format!("Failed to fetch {}: {}", location.url, err)),
            )?,
        }
    }
    for local in &config.local {
        load_local(args, local, &mut files)?;
    }
    Ok(files)
}

/// Load a local file, the rule files of a directory, or the files matching a
/// pattern.
fn load_local(args: &UpdateArgs, local: &str, files: &mut Files) -> Result<()> {
    let mut paths = vec![];
    if Path::new(local).is_dir() {
        find_rule_files(Path::new(local), &mut paths);
    } else if !Path::new(local).exists() {
        if let Ok(found) = glob::glob(local) {
            paths.extend(found.flatten().filter(|path| path.is_file()));
        }
    }
    if paths.is_empty() && !Path::new(local).is_dir() {
        if !local.ends_with(".rules") {
            crate::warning!(
                "Rules will not be loaded from {}, its name must end with .rules",
                local
            );
        }
        paths.push(local.into());
    }
    for path in paths {
        let loaded = path
            .canonicalize()
            .map_err(|err| Error::new(err.to_string()))
            .and_then(|path| {
                crate::info!("Loading local file {}", path.display());
                Ok((path.to_string_lossy().into_owned(), util::read_file(&path)?))
            });
        match loaded {
            Ok((name, contents)) => {
                files.insert(name, contents);
            }
            Err(err) => strict_error(
                args,
                Error::new(format!("Failed to open {}: {}", path.display(), err)),
            )?,
        }
    }
    Ok(())
}

fn find_rule_files(directory: &Path, paths: &mut Vec<PathBuf>) {
    let entries = match std::fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(err) => {
            crate::error!("Failed to read {}: {}", directory.display(), err);
            return;
        }
    };
    for entry in entries.flatten() {
        let path = entry.path();
        // Don't follow links to directories, they may be recursive.
        if entry.file_type().is_ok_and(|file_type| file_type.is_dir()) {
            find_rule_files(&path, paths);
        } else if path.extension().is_some_and(|ext| ext == "rules") {
            paths.push(path);
        }
    }
}

/// Load the rule files provided by Suricata.
fn load_dist_rules(config: &Config, files: &mut Files) -> Result<()> {
    let Some(directory) = &config.dist_rule_directory else {
        crate::warning!("No distribution rule directory found.");
        return Ok(());
    };
    let Ok(directory) = directory.canonicalize() else {
        crate::warning!(
            "Distribution rule directory not found: {}",
            directory.display()
        );
        return Ok(());
    };
    for filename in DIST_RULE_FILENAMES {
        let path = directory.join(filename);
        if !path.exists() {
            continue;
        }
        crate::info!("Loading distribution rule file {}", path.display());
        match util::read_file(&path) {
            Ok(contents) => {
                files.insert(path.to_string_lossy().into_owned(), contents);
            }
            Err(err) => crate::warning!("Failed to load distribution rule file {}", err),
        }
    }
    Ok(())
}

fn basename(name: &str) -> &str {
    Path::new(name)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default()
}

fn is_classification(name: &str) -> bool {
    basename(name).contains(CLASSIFICATION_FILENAME)
}

fn load_rules(config: &Config, files: &Files) -> RuleMap {
    let mut rules = vec![];
    for (name, contents) in files {
        if !name.ends_with(".rules") {
            continue;
        }
        if config.ignore.iter().any(|p| fnmatch(basename(name), p)) {
            crate::info!("Ignoring file {}", name);
            continue;
        }
        crate::debug!("Parsing {}", name);
        rules.extend(rule::parse_rules(contents, Some(name)));
    }
    let count = rules.len();
    let rules = RuleMap::new(rules);
    crate::info!("Loaded {} rules.", count);
    rules
}

/// Disable the rules using JA3 if its not available, or explicitly disabled.
fn disable_ja3(
    config: &Config, suricata_config: &SuricataConfig, version: &Version, rules: &mut RuleMap,
) {
    let setting = suricata_config
        .get("app-layer.protocols.tls.ja3-fingerprints")
        .unwrap_or("auto")
        .to_lowercase();
    // Suricata only has this feature listed since version 8.
    let reason = if version.major >= 8 && !config.build_info.has_feature("HAVE_JA3") {
        "Disabling ja3 rules as Suricata is built without ja3 support."
    } else if !matches!(setting.as_str(), "1" | "yes" | "true" | "auto") {
        "Disabling ja3 rules as ja3 fingerprints are not enabled."
    } else {
        return;
    };
    let mut count = 0;
    for rule in rules.iter_mut().filter(|rule| rule.ja3 && rule.enabled) {
        rule.enabled = false;
        count += 1;
    }
    if count > 0 {
        crate::warning!("{}", reason);
        crate::info!("{} ja3 rules disabled.", count);
    }
}

/// Disable the rules using variables that are not in the configuration.
fn check_vars(suricata_config: &SuricataConfig, rules: &mut RuleMap, notes: &mut Notes) {
    for rule in rules.iter_mut() {
        let mut unknown = false;
        for (value, kind, group) in [
            (&rule.source_addr, "source address", "address"),
            (&rule.dest_addr, "dest address", "address"),
            (&rule.source_port, "source port", "port"),
            (&rule.dest_port, "dest port", "port"),
        ] {
            for var in rule::parse_var_names(value.as_deref()) {
                if suricata_config.has_key(&format!("vars.{group}-groups.{var}")) {
                    continue;
                }
                crate::warning!(
                    "Rule has unknown {} var and will be disabled: {}: {}",
                    kind,
                    var,
                    rule.brief()
                );
                notes.0.insert((group, var.to_string()));
                unknown = true;
            }
        }
        if unknown {
            rule.enabled = false;
        }
    }
}

/// Unknown variables, to be brought up at the end.
#[derive(Default)]
struct Notes(BTreeSet<(&'static str, String)>);

impl Notes {
    fn print(&self) {
        if self.0.is_empty() || !log::enabled(log::Level::Info) {
            return;
        }
        util::output("\nNotes:\n");
        for (group, var) in &self.0 {
            util::output(&format!(
                "* A rule has been disabled due to the unknown {group}-group variable\n  \
                 {var} being used. You may want to add this variable to your Suricata\n  \
                 configuration file.\n"
            ));
        }
    }
}

fn write_output(
    config: &Config, args: &UpdateArgs, have_suricata_config: bool, files: &Files,
    rules: &mut RuleMap, output: &mut Output,
) -> Result<()> {
    let directory = config.output_directory();
    util::create_dir(&directory)?;
    for rule in rules.iter_mut() {
        write_rule_files(rule, files, &directory, output)?;
    }
    if args.no_merge {
        write_to_directory(&directory, files, rules, output)?;
    } else {
        write_merged(&directory.join(OUTPUT_FILENAME), rules, output)?;
    }
    if have_suricata_config {
        write_classification(config, &directory, files, output)?;
    }
    if let (Some(template), Some(filename)) = (&args.threshold_in, &args.threshold_out) {
        let (thresholds, count) = threshold::process(&util::read_text(template)?, rules)?;
        output.write(filename, thresholds.as_bytes())?;
        crate::info!("Generated {} thresholds to {}.", count, filename.display());
    }
    Ok(())
}

/// Log a summary of the rules, compared to the files that will be replaced.
fn log_summary(message: &str, existing: &[PathBuf], rules: &RuleMap) {
    if !log::enabled(log::Level::Info) {
        return;
    }
    let mut existing_ids = BTreeSet::new();
    let (mut removed, mut modified) = (0, 0);
    for path in existing.iter().filter(|path| path.is_file()) {
        let Ok(contents) = util::read_file(path) else {
            continue;
        };
        for line in RuleLines::new(&contents) {
            let text = line.text.unwrap_or_default();
            let Ok(Some(old)) = Rule::parse(&text, None) else {
                continue;
            };
            if !existing_ids.insert(old.id()) {
                continue;
            }
            match rules.get(old.id()) {
                None => removed += 1,
                Some(new) if new.raw != old.raw || new.enabled != old.enabled => modified += 1,
                Some(_) => {}
            }
        }
    }
    let added = rules.ids().filter(|id| !existing_ids.contains(id)).count();
    crate::info!(
        "{}: total: {}; enabled: {}; added: {}; removed {}; modified: {}",
        message,
        rules.len(),
        rules.enabled_count(),
        added,
        removed,
        modified
    );
}

/// Write all rules to a single file.
fn write_merged(filename: &Path, rules: &RuleMap, output: &mut Output) -> Result<()> {
    log_summary(
        &format!("Writing rules to {}", filename.display()),
        &[filename.to_path_buf()],
        rules,
    );
    let contents: String = rules.iter().map(|rule| format!("{rule}\n")).collect();
    output.write(filename, contents.as_bytes())
}

/// Write each file to the output directory, with the rules in it updated.
fn write_to_directory(
    directory: &Path, files: &Files, rules: &RuleMap, output: &mut Output,
) -> Result<()> {
    let files: Vec<(&String, &Vec<u8>, PathBuf)> = files
        .iter()
        .filter(|(name, _)| !basename(name).is_empty())
        .map(|(name, contents)| (name, contents, directory.join(basename(name))))
        .collect();
    let paths: Vec<PathBuf> = files.iter().map(|(_, _, path)| path.clone()).collect();
    log_summary(
        &format!("Writing rule files to directory {}", directory.display()),
        &paths,
        rules,
    );
    for (name, contents, path) in files {
        if !name.ends_with(".rules") {
            output.write(&path, contents)?;
            continue;
        }
        let mut out: Vec<u8> = vec![];
        for line in RuleLines::new(contents) {
            let rule = line
                .text
                .and_then(|text| Rule::parse(&text, Some(name)).ok().flatten())
                .and_then(|rule| rules.get(rule.id()));
            match rule {
                Some(rule) => out.extend_from_slice(format!("{rule}\n").as_bytes()),
                None => {
                    out.extend_from_slice(line.source.trim_ascii());
                    out.push(b'\n');
                }
            }
        }
        output.write(&path, &out)?;
    }
    Ok(())
}

/// Merge the classification files of Suricata and the sources.
fn write_classification(
    config: &Config, directory: &Path, files: &Files, output: &mut Output,
) -> Result<()> {
    let mut classifications = Classifications::default();
    let build_info = &config.build_info;
    for dir in [&build_info.sysconfdir, &build_info.datarootdir]
        .into_iter()
        .flatten()
    {
        let path = dir.join("suricata").join(CLASSIFICATION_FILENAME);
        if path.exists() {
            crate::debug!("Loading {}", path.display());
            classifications.add(&path.to_string_lossy(), &util::read_file(&path)?);
        }
    }
    for (name, contents) in files.iter().filter(|(name, _)| is_classification(name)) {
        crate::debug!("Loading {}", name);
        classifications.add(name, contents);
    }
    if classifications.is_empty() {
        return Ok(());
    }
    let path = directory.join(CLASSIFICATION_FILENAME);
    crate::info!("Writing {}", path.display());
    output.write(&path, classifications.to_string().as_bytes())
}

#[cfg(not(windows))]
fn shell(command: &str) -> Command {
    let mut shell = Command::new("/bin/sh");
    shell.arg("-c").arg(command);
    shell
}

#[cfg(windows)]
fn shell(command: &str) -> Command {
    use std::os::windows::process::CommandExt;
    let mut shell = Command::new("cmd");
    // With /S only the outer quotes are removed, and the command is used as is.
    // The quotes in it must not be escaped, as done by arg().
    shell.args(["/S", "/C"]).raw_arg(format!("\"{command}\""));
    shell
}

/// Test the new rules. Returns true if the test was successful, or skipped.
fn test_rules(config: &Config, args: &UpdateArgs) -> Result<bool> {
    let Some(suricata) = &config.suricata else {
        crate::info!("No suricata application binary found, skipping test.");
        return Ok(true);
    };
    if config.no_test {
        crate::info!("Skipping test, disabled by configuration.");
        return Ok(true);
    }
    let directory = config.output_directory();
    let filename = (!args.no_merge).then(|| directory.join(OUTPUT_FILENAME));
    let Some(test_command) = &config.test_command else {
        crate::info!("Testing with suricata -T.");
        return engine::test_configuration(
            suricata,
            config.suricata_conf.as_deref(),
            filename.as_deref(),
        );
    };
    crate::info!("Testing Suricata configuration with: {}", test_command);
    let mut command = shell(test_command);
    command
        .env("SURICATA_PATH", suricata)
        .env("OUTPUT_DIR", &directory);
    if let Some(filename) = filename {
        command.env("OUTPUT_FILENAME", filename);
    }
    match command.status() {
        Ok(status) => Ok(status.success()),
        Err(err) => bail!("Failed to run test command: {}", err),
    }
}

/// Run the reload command, if there is one. Returns false if it failed.
fn reload(config: &Config) -> bool {
    let Some(reload_command) = &config.reload_command else {
        return true;
    };
    crate::info!("Running {}.", reload_command);
    let output = match shell(reload_command).output() {
        Ok(output) => output,
        Err(err) => {
            crate::error!("Reload command failed: {}", err);
            return false;
        }
    };
    let text = [output.stdout, output.stderr].concat();
    let text = String::from_utf8_lossy(&text);
    let text = text.trim();
    if !output.status.success() {
        crate::error!("Reload command failed: {}: {}", output.status, text);
        return false;
    }
    // suricatasc is successful even if the command it sent failed.
    if reload_command.contains("suricatasc") && text.contains("NOK") {
        crate::error!("Reload command was not successful: {}", text);
        return false;
    }
    crate::info!("Reload command returned: {}", text);
    true
}

#[cfg(test)]
#[cfg(windows)]
mod test {
    use super::*;

    #[test]
    fn test_shell_quotes() {
        let output = shell(r#""%COMSPEC%" /C echo "a b"& echo c"#)
            .output()
            .unwrap();
        assert!(output.status.success());
        let output = String::from_utf8(output.stdout).unwrap();
        assert_eq!(output.trim(), "\"a b\"\r\nc");
    }
}
