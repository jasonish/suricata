// SPDX-FileCopyrightText: Copyright 2026 Open Information Security Foundation
// SPDX-License-Identifier: GPL-2.0-only

//! Command line arguments.

use std::path::PathBuf;

use clap::Args;
use clap::Parser;
use clap::Subcommand;

#[derive(Parser, Debug)]
#[command(
    name = "suricata-rules",
    version,
    about = "Suricata rule download and management tool",
    arg_required_else_help = true
)]
pub struct Cli {
    #[command(flatten)]
    pub global: GlobalArgs,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Args, Debug, Default)]
pub struct GlobalArgs {
    /// Be more verbose
    #[arg(long, short, global = true)]
    pub verbose: bool,

    /// Be quiet, warning and error messages only
    #[arg(long, short, global = true)]
    pub quiet: bool,

    /// Data directory [default: /var/lib/suricata]
    #[arg(long, short = 'D', global = true, value_name = "DIRECTORY")]
    pub data_dir: Option<PathBuf>,

    /// Configuration file [default: /etc/suricata/update.yaml]
    #[arg(long, short, global = true, value_name = "FILENAME")]
    pub config: Option<PathBuf>,

    /// Suricata configuration file [default: /etc/suricata/suricata.yaml]
    #[arg(long, global = true, value_name = "FILENAME")]
    pub suricata_conf: Option<PathBuf>,

    /// Path to the Suricata program
    #[arg(long, global = true, value_name = "PATH")]
    pub suricata: Option<PathBuf>,

    /// Override the Suricata version
    #[arg(long, global = true, value_name = "VERSION")]
    pub suricata_version: Option<String>,

    /// Set a custom user agent, or none if empty
    #[arg(long, global = true, value_name = "USER-AGENT", hide_short_help = true)]
    pub user_agent: Option<String>,

    /// Disable TLS certificate verification
    #[arg(long, global = true, hide_short_help = true)]
    pub no_check_certificate: bool,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Update the source index
    UpdateSources,
    /// List available sources
    ListSources(ListSourcesArgs),
    /// List enabled sources
    ListEnabledSources,
    /// Enable a source from the index
    EnableSource(EnableSourceArgs),
    /// Disable an enabled source
    DisableSource(SourceNameArgs),
    /// Remove an enabled or disabled source
    RemoveSource(SourceNameArgs),
    /// Add a new source by URL
    AddSource(AddSourceArgs),
    /// Check if the version of Suricata is up to date
    CheckVersions,
}

#[derive(Args, Debug, Default)]
pub struct ListSourcesArgs {
    /// List only freely available sources
    #[arg(long)]
    pub free: bool,

    /// List enabled sources
    #[arg(long)]
    pub enabled: bool,

    /// List all sources, including deprecated and obsolete
    #[arg(long)]
    pub all: bool,
}

#[derive(Args, Debug)]
pub struct SourceNameArgs {
    /// Name of the source
    pub name: String,
}

#[derive(Args, Debug)]
pub struct EnableSourceArgs {
    /// Name of the source
    pub name: String,

    /// Parameters of the source, will be prompted for if required
    #[arg(value_name = "PARAM=VALUE", value_parser = parse_param)]
    pub params: Vec<(String, String)>,
}

fn parse_param(param: &str) -> Result<(String, String), String> {
    match param.split_once('=') {
        Some((name, value)) if !name.is_empty() => Ok((name.to_string(), value.to_string())),
        _ => Err("must be formatted like param=value".to_string()),
    }
}

#[derive(Args, Debug)]
pub struct AddSourceArgs {
    /// Name of the source, will be prompted for if not provided
    pub name: Option<String>,

    /// URL of the source, will be prompted for if not provided
    pub url: Option<String>,

    /// Additional HTTP header to add to requests, like "Name: value"
    #[arg(long, value_name = "HEADER")]
    pub http_header: Option<String>,

    /// Don't use a checksum to check for changes
    #[arg(long)]
    pub no_checksum: bool,
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_cli() {
        use clap::CommandFactory;
        Cli::command().debug_assert();

        // Nothing is done by default.
        assert!(Cli::try_parse_from(["suricata-rules"]).is_err());

        // Global arguments can come before or after the command.
        for args in [
            ["suricata-rules", "-D", "dir", "list-sources"],
            ["suricata-rules", "list-sources", "-D", "dir"],
        ] {
            let cli = Cli::try_parse_from(args).unwrap();
            assert_eq!(cli.global.data_dir, Some("dir".into()));
        }

        let cli =
            Cli::try_parse_from(["suricata-rules", "enable-source", "et/pro", "a=b=c"]).unwrap();
        let Command::EnableSource(args) = cli.command else {
            panic!("wrong command");
        };
        assert_eq!(args.params, [("a".to_string(), "b=c".to_string())]);
        assert!(Cli::try_parse_from(["suricata-rules", "enable-source", "et/pro", "a"]).is_err());
    }
}
