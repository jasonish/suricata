// SPDX-FileCopyrightText: Copyright 2026 Open Information Security Foundation
// SPDX-License-Identifier: GPL-2.0-only

//! Compatibility with the command line of Suricata-Update.
//!
//! This is used if the program is called as suricata-update, which is
//! installed as a link to suricata-rules. The differences are:
//!
//! - The rules are updated if there is no command.
//! - Long options can be abbreviated.
//! - The version option can be used after a command.

use std::ffi::OsStr;
use std::ffi::OsString;
use std::path::Path;

use clap::Arg;
use clap::Command;
use clap::CommandFactory;
use clap::FromArgMatches;

use crate::cli::Cli;

const NAME: &str = "suricata-update";

/// Options reserved by Suricata-Update, so they are not taken as an
/// abbreviation of --disable-conf and so on.
const RESERVED: [&str; 4] = ["disable", "enable", "modify", "drop"];

/// Parse the command line, where the first argument is the program name.
pub fn parse_args(mut args: Vec<OsString>) -> clap::error::Result<Cli> {
    let compat = args
        .first()
        .is_some_and(|program| is_suricata_update(program));
    let mut command = Cli::command();
    if compat {
        command = compat_command(command);
        if !has_command(&command, &args[1..]) {
            args.insert(1, "update".into());
        }
    }
    let matches = command.try_get_matches_from_mut(args)?;
    return Cli::from_arg_matches(&matches).map_err(|err| err.format(&mut command));
}

fn is_suricata_update(program: &OsStr) -> bool {
    Path::new(program).file_stem() == Some(OsStr::new(NAME))
}

fn compat_command(command: Command) -> Command {
    // The help is that of the update command if there is no command, so
    // add the other commands to it.
    let mut others = "Other commands:".to_string();
    for other in command.get_subcommands() {
        if other.get_name() != "update" {
            let about = other.get_about().map(|s| s.to_string()).unwrap_or_default();
            others.push_str(&format!("\n  {:<22}{}", other.get_name(), about));
        }
    }

    command
        .name(NAME)
        .version(concat!(
            "version ",
            env!("CARGO_PKG_VERSION"),
            " (suricata-rules)"
        ))
        .propagate_version(true)
        .infer_long_args(true)
        .mut_subcommands(|command| command.display_name(NAME))
        .mut_subcommand("update", |command| {
            command
                .after_help(others)
                .args(RESERVED.map(reserved_option))
        })
}

fn reserved_option(name: &'static str) -> Arg {
    let not_implemented = |_: &str| Err::<String, _>("not implemented");
    Arg::new(name)
        .long(name)
        .hide(true)
        .value_parser(not_implemented)
}

/// Check if there is a command after any global options.
///
/// Like Suricata-Update, an option that is not global means there is no
/// command, as it is then an option of the update command.
fn has_command(command: &Command, args: &[OsString]) -> bool {
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let arg = arg.to_string_lossy();
        let has_value = if let Some(long) = arg.strip_prefix("--") {
            let (name, value) = match long.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (long, None),
            };
            match find_long(command, name) {
                Some(option) => takes_value(option) && value.is_none(),
                None => return false,
            }
        } else if let Some(shorts) = arg.strip_prefix('-') {
            match next_is_value(command, shorts) {
                Some(next_is_value) => next_is_value,
                None => return false,
            }
        } else {
            return true;
        };
        if has_value {
            args.next();
        }
    }
    return false;
}

/// Find a global option by its name, or an abbreviation of it.
fn find_long<'a>(command: &'a Command, name: &str) -> Option<&'a Arg> {
    if name.is_empty() {
        return None;
    }
    let find = |matches: &dyn Fn(&str) -> bool| {
        command
            .get_arguments()
            .find(|arg| arg.get_long().is_some_and(matches))
    };
    return find(&|long| long == name).or_else(|| find(&|long| long.starts_with(name)));
}

/// Check if the argument after one or more short options is the value of the
/// last one. None if there is an option that is not global.
fn next_is_value(command: &Command, shorts: &str) -> Option<bool> {
    if shorts.is_empty() {
        return None;
    }
    for (i, short) in shorts.char_indices() {
        let option = command
            .get_arguments()
            .find(|arg| arg.get_short() == Some(short))?;
        if takes_value(option) {
            return Some(i + short.len_utf8() == shorts.len());
        }
    }
    return Some(false);
}

fn takes_value(arg: &Arg) -> bool {
    arg.get_action().takes_values()
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::cli;

    fn parse(args: &[&str]) -> clap::error::Result<Cli> {
        parse_args(args.iter().map(OsString::from).collect())
    }

    fn update_args(args: &[&str]) -> (cli::GlobalArgs, cli::UpdateArgs) {
        let args = [&["suricata-update"], args].concat();
        let cli = parse(&args).unwrap();
        let cli::Command::Update(update) = cli.command else {
            panic!("not an update: {args:?}");
        };
        return (cli.global, *update);
    }

    #[test]
    fn test_command_is_valid() {
        compat_command(Cli::command()).debug_assert();
    }

    #[test]
    fn test_program_name() {
        for name in [
            "suricata-update",
            "/usr/bin/suricata-update",
            "./suricata-update",
            "suricata-update.exe",
        ] {
            assert!(is_suricata_update(OsStr::new(name)), "{name}");
            assert!(parse(&[name]).is_ok(), "{name}");
        }
        for name in ["suricata-rules", "/opt/suricata-update/bin/suricata-rules"] {
            assert!(!is_suricata_update(OsStr::new(name)), "{name}");
            assert!(parse(&[name]).is_err(), "{name}");
            assert!(parse(&[name, "--no-test"]).is_err(), "{name}");
            assert!(parse(&[name, "update", "--no-te"]).is_err(), "{name}");
        }
        assert!(parse(&[]).is_err());
    }

    #[test]
    fn test_default_to_update() {
        update_args(&[]);
        assert!(update_args(&["--no-test", "-f"]).1.force);
        assert!(update_args(&["update", "-f"]).1.force);
        assert!(update_args(&["-q", "update", "-f"]).1.force);
        assert!(update_args(&["-vf"]).1.force);

        // Values that are the name of a command.
        for args in [
            &["-D", "list-sources"][..],
            &["-Dlist-sources"],
            &["-vD", "list-sources"],
            &["--data-dir", "list-sources"],
            &["--data-dir=list-sources"],
            &["--data", "list-sources"],
            &["--no-test", "-D", "list-sources"],
        ] {
            let global = update_args(args).0;
            assert_eq!(global.data_dir, Some("list-sources".into()), "{args:?}");
        }
        let update = update_args(&["-o", "list-sources"]).1;
        assert_eq!(update.output, Some("list-sources".into()));

        // --suricata is an option, but also the start of others.
        let global = update_args(&["--suricata", "a", "--suricata-v", "9.0.0"]).0;
        assert_eq!(global.suricata, Some("a".into()));
        assert_eq!(global.suricata_version, Some("9.0.0".into()));
    }

    #[test]
    fn test_other_commands() {
        for args in [
            &["list-sources"][..],
            &["-q", "list-sources"],
            &["-D", "dir", "list-sources"],
            &["-vDdir", "list-sources"],
            &["--data-dir=dir", "--verbose", "list-sources", "--free"],
            &["--suricata", "update", "list-sources"],
        ] {
            let cli = parse(&[&["suricata-update"], args].concat()).unwrap();
            assert!(
                matches!(cli.command, cli::Command::ListSources(_)),
                "{args:?}"
            );
        }
    }

    #[test]
    fn test_version() {
        use clap::error::ErrorKind;
        for args in [
            &["-V"][..],
            &["--no-test", "--version"],
            &["list-sources", "-V"],
        ] {
            let err = parse(&[&["suricata-update"], args].concat()).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::DisplayVersion, "{args:?}");
            let version = concat!(
                "suricata-update version ",
                env!("CARGO_PKG_VERSION"),
                " (suricata-rules)\n"
            );
            assert_eq!(err.to_string(), version, "{args:?}");
        }
    }

    #[test]
    fn test_errors() {
        for args in [
            &["unknown"][..],
            &["-"],
            &["-D"],
            &["--sid-msg-map", "file"],
            &["--yaml-fragment", "file"],
            &["-s"],
            &["--show-advanced"],
            &["list-sources", "--no-test"],
        ] {
            let args = [&["suricata-update"], args].concat();
            assert!(parse(&args).is_err(), "{args:?}");
        }

        // Reserved, not an abbreviation of --disable-conf and so on.
        for name in RESERVED {
            let option = format!("--{name}");
            let err = parse(&["suricata-update", &option, "file"]).unwrap_err();
            assert!(err.to_string().contains("not implemented"), "{err}");
            assert!(parse(&["suricata-update", &option]).is_err(), "{name}");
            let conf = format!("--{name}-c");
            assert!(parse(&["suricata-update", &conf, "file"]).is_ok(), "{name}");
        }

        // The error has the name of the option.
        let err = parse(&["suricata-update", "--sid-msg-map", "file"]).unwrap_err();
        assert!(err.to_string().contains("'--sid-msg-map'"), "{err}");
    }
}
