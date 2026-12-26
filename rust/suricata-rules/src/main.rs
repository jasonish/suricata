// SPDX-FileCopyrightText: Copyright 2026 Open Information Security Foundation
// SPDX-License-Identifier: GPL-2.0-only

// Allow these patterns as its a style we like.
#![allow(clippy::needless_return)]
#![allow(clippy::let_and_return)]
#![allow(clippy::uninlined_format_args)]

use std::process::ExitCode;

use suricata_rules_cli::cli::Cli;
use suricata_rules_cli::cli::Command;
use suricata_rules_cli::commands::check_versions::check_versions;
use suricata_rules_cli::commands::list_sources::list_enabled_sources;
use suricata_rules_cli::commands::list_sources::list_sources;
use suricata_rules_cli::commands::manage_sources::add_source;
use suricata_rules_cli::commands::manage_sources::disable_source;
use suricata_rules_cli::commands::manage_sources::enable_source;
use suricata_rules_cli::commands::manage_sources::remove_source;
use suricata_rules_cli::commands::update::dump_sample_configs;
use suricata_rules_cli::commands::update::update;
use suricata_rules_cli::commands::update_sources::update_sources;
use suricata_rules_cli::compat;
use suricata_rules_cli::config::Config;
use suricata_rules_cli::error::Result;
use suricata_rules_cli::log;

fn run(cli: &Cli) -> Result<bool> {
    if let Command::Update(args) = &cli.command {
        if args.dump_sample_configs {
            return dump_sample_configs();
        }
    }
    let config = Config::load(&cli.global)?;
    match &cli.command {
        Command::Update(args) => update(config, args),
        Command::UpdateSources => update_sources(&config),
        Command::ListSources(args) => list_sources(&config, args),
        Command::ListEnabledSources => list_enabled_sources(&config),
        Command::EnableSource(args) => enable_source(&config, args),
        Command::DisableSource(args) => disable_source(&config, &args.name),
        Command::RemoveSource(args) => remove_source(&config, &args.name),
        Command::AddSource(args) => add_source(&config, args),
        Command::CheckVersions => check_versions(&config),
    }
}

fn main() -> ExitCode {
    let cli = compat::parse_args(std::env::args_os().collect()).unwrap_or_else(|err| err.exit());
    if cli.global.quiet {
        log::set_level(log::Level::Warning);
    } else if cli.global.verbose {
        log::set_level(log::Level::Debug);
    }
    suricata_rules_cli::debug!(
        "This is suricata-rules version {}",
        env!("CARGO_PKG_VERSION")
    );
    match run(&cli) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(err) => {
            suricata_rules_cli::error!("{}", err);
            ExitCode::FAILURE
        }
    }
}
