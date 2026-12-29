//! Command-line overrides retain their original order relative to --set.
use crate::Cli;
use clap::builder::{PathBufValueParser, TypedValueParser};
use std::path::PathBuf;

// Help, version, build information and run mode listings stop parsing.
// Preserve values joined to short options (e.g. -cVERSION) and never
// interpret the trailing packet filter after -- as command options.
pub(super) fn cli_args<I, T>(argv: I) -> Vec<std::ffi::OsString>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString>,
{
    let mut args: Vec<_> = argv.into_iter().map(Into::into).collect();
    for i in 1..args.len() {
        let Some(token) = args[i].to_str() else { continue };
        if token == "--" { break }
        if let Some(name) = token.strip_prefix("--") {
            if "build-info".starts_with(name) || "help".starts_with(name) ||
                    (name.starts_with("list-run") && "list-runmodes".starts_with(name)) {
                args.truncate(i + 1);
                break
            }
            // The registered but unavailable DAG input precedes data-dir.
            if name.split('=').next() == Some("da") {
                args[i] = token.replacen("--da", "--dag", 1).into();
            }
        } else if let Some(flags) = token.strip_prefix('-') {
            let flags = flags.trim_start_matches(['v', 'T', 'D']);
            if flags.starts_with(['V', 'h']) {
                args[i] = token[..token.len() - flags.len() + 1].into();
                args.truncate(i + 1);
                break
            }
        }
    }
    args
}

// Early exits have no ArgMatches. Only count flags before the report
// or error. The remainder of an argument-taking short option is its value.
pub(super) fn early_verbosity(argv: &[std::ffi::OsString]) -> usize {
    argv.iter().skip(1).filter_map(|s| s.to_str()?.strip_prefix('-')).map(|flags| {
        flags.chars().take_while(|c| matches!(c, 'v' | 'T' | 'D')).filter(|&c| c == 'v').count()
    }).sum()
}

// These switches are registered even where the backend is unavailable.
// Retaining their argument forms also keeps --n and --p ambiguous.
pub(super) fn release_options(mut cmd: clap::Command, standalone: bool) -> clap::Command {
    use clap::{Arg, ArgAction};
    if standalone {
        // Report each explicit switch in argv order, including before -h.
        cmd = cmd.mut_arg("simulate_ips", |arg| arg.value_parser(
            clap::builder::BoolValueParser::new().try_map(|value| {
                if value {
                    crate::logging::early_message("Info: suricata: Setting IPS mode")
                        .map_err(|e| e.to_string())?;
                }
                Ok::<_, String>(value)
            })));
    }
    let unavailable = |arg: Arg, reason: &'static str| {
        arg.hide(true).value_parser(move |_: &str| Err::<String, _>(crate::Reported(reason.into())))
    };
    let flag = |id: &'static str| Arg::new(id).long(id).action(ArgAction::Append)
        .num_args(0).default_missing_value("");
    let optional = |id: &'static str| Arg::new(id).long(id).require_equals(true)
        .num_args(0..=1).default_missing_value("");
    cmd.args([
        unavailable(flag("fatal-unittests"), "unit tests not enabled."),
        unavailable(flag("list-unittests").short('u'), "unit tests not enabled."),
        unavailable(Arg::new("ipfw").short('d'), "IPFW not enabled."),
        unavailable(Arg::new("dag").long("dag"),
            "libdag and a DAG card are required to receive packets using --dag."),
        unavailable(optional("netmap"), "NETMAP not enabled."),
        unavailable(optional("pfring"), "PF_RING not enabled."),
        unavailable(Arg::new("pfring-int").long("pfring-int")
            .aliases(["pfring-cluster-id", "pfring-cluster-type"]), "PF_RING not enabled."),
    ])
}

pub(super) fn reject_device(name: &str) -> Result<String, String> {
    #[cfg(target_os = "linux")]
    crate::pcap::report_mtu(name).map_err(|e| e.to_string())?;
    Ok(name.to_owned())
}

pub(super) fn existing(label: &'static str) -> impl TypedValueParser<Value = PathBuf> {
    PathBufValueParser::new().try_map(move |path| {
        if let Err(error) = path.metadata() {
            let name = path.display();
            let message = match label {
                "logging directory" | "data directory" if error.kind() == std::io::ErrorKind::NotFound => {
                    let option = if label == "data directory" { 'd' } else { 'l' };
                    format!(r#"The {label} "{name}" supplied at the command-line (-{option} {name}) doesn't exist. Shutting down the engine."#)
                }
                _ => {
                    let reason = error.to_string();
                    let text = reason.split(" (os error ").next().unwrap_or(&reason);
                    format!("{label} '{name}': {text}")
                }
            };
            return Err(crate::Reported(message))
        }
        Ok(path)
    })
}

pub(super) fn setting(value: &str) -> Result<String, crate::Reported> {
    let (name, value) = value.split_once('=')
        .ok_or_else(|| crate::Reported("Invalid argument for --set, must be key=val.".into()))?;
    Ok(format!("{}={}", name.trim_ascii_end(), value.trim_ascii_start()))
}

pub(super) fn filter_file() -> impl TypedValueParser<Value = String> {
    PathBufValueParser::new().try_map(|path| {
        let data = std::fs::read(&path)
            .map_err(|_| crate::Reported(format!("Failed to open file {}", path.display())))?;
        filter(data).map_err(crate::Reported)
    })
}

fn filter(mut bytes: Vec<u8>) -> Result<String, String> {
    // SetBpfStringFromFile blanks comments and line endings byte by byte.
    // Both the leading and interior spaces are visible in --dump-config.
    let mut comment = false;
    if let Some(n) = bytes.iter().position(|b| *b == 0) { bytes.truncate(n); }
    for b in &mut bytes {
        if *b == b'#' { comment = true; }
        if matches!(*b, b'\r' | b'\n') {
            comment = false;
            *b = b' ';
        } else if comment {
            *b = b' ';
        }
    }
    while bytes.last() == Some(&b' ') { bytes.pop(); }
    String::from_utf8(bytes).map_err(|_| "non-UTF-8 packet filter".into())
}

pub(super) fn settings(args: &mut Cli, matches: &clap::ArgMatches) -> anyhow::Result<Vec<String>> {
    let indices = |id| matches.indices_of(id).into_iter().flatten();
    let mut settings: Vec<_> = indices("set").zip(std::mem::take(&mut args.set)).collect();
    for (index, dir) in indices("log_dir").zip(&args.log_dir) {
        settings.push((index, format!("default-log-dir={}", dir.display())));
    }
    for (index, dir) in indices("data_dir").zip(&args.data_dir) {
        let text = dir.to_str().ok_or_else(|| anyhow::anyhow!("invalid data directory"))?;
        let text = if text == "/" { text } else { text.strip_suffix('/').unwrap_or(text) };
        settings.push((index, format!("default-data-dir={text}")));
    }
    for (index, value) in indices("filter_file").zip(&args.filter_file) {
        if !value.is_empty() { settings.push((index, format!("bpf-filter={value}"))); }
    }
    for (name, path) in [("erf_in", &args.erf_in), ("read", &args.read)] {
        if let Some(path) = path {
            let key = if name == "read" { "pcap-file" } else { "erf-file" };
            settings.push((matches.index_of(name).unwrap(), format!("{key}.file={}", path.display())));
        }
    }
    for (name, key, values) in [
        ("pcap_buffer_size", "pcap.buffer-size", &args.pcap_buffer_size),
        ("pcap_file_buffer_size", "pcap-file.buffer-size", &args.pcap_file_buffer_size),
        ("pcap_file_continuous", "pcap-file.continuous", &args.pcap_file_continuous),
        ("pcap_file_delete", "pcap-file.delete-when-done", &args.pcap_file_delete),
        ("pcap_file_recursive", "pcap-file.recursive", &args.pcap_file_recursive),
        ("init_errors_fatal", "engine.init-failure-fatal", &args.init_errors_fatal),
    ] {
        for (index, value) in indices(name).zip(values) {
            settings.push((index, format!("{key}={value}")));
        }
    }
    if args.test {
        settings.push((matches.index_of("test").unwrap(), "engine.init-failure-fatal=1".into()));
    }
    #[cfg(unix)]
    if let Some(Some(name)) = &args.unix_socket {
        settings.push((matches.index_of("unix_socket").unwrap(), format!("unix-command.filename={name}")));
    }
    settings.sort_by_key(|(index, _)| *index);
    let mut settings = settings.into_iter().map(|(_, value)| value).collect::<Vec<_>>();
    if !args.filter.is_empty() { settings.push(format!("bpf-filter={}", args.filter.join(" "))); }
    Ok(settings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::{CommandFactory, FromArgMatches};

    fn overrides(argv: &[&str]) -> Vec<String> {
        let parsed = Cli::command().try_get_matches_from(cli_args(argv.iter().copied())).unwrap();
        settings(&mut Cli::from_arg_matches(&parsed).unwrap(), &parsed).unwrap()
    }

    #[test]
    fn filter_preserves_byte_offsets_and_internal_spaces() {
        assert_eq!(filter(b"#x\r\nudp #y\nand port 53 \n".to_vec()).unwrap(), "    udp    and port 53");
        assert_eq!(filter(b"udp\t  \n".to_vec()).unwrap(), "udp\t");
        assert_eq!(filter(b"udp\0tcp".to_vec()).unwrap(), "udp");
        assert_eq!(filter(vec![b'#', 255, b'\n']).unwrap(), "");
    }

    #[test]
    fn options_and_final_settings_keep_their_positions() {
        let values = overrides(&["suricata", "--pcap-file-continuous", "--set", "x = 1",
            "--pcap-buffer-size=4", "--set=pcap.buffer-size=9", "--pcap-buffer-size", "23",
            "--pcap-file-continuous", "--init-errors-fatal", "--set", "engine.init-failure-fatal=no",
            "--", "udp", "-V", "--build-info", "or", "tcp"]);
        assert_eq!(values, ["pcap-file.continuous=true", "x=1", "pcap.buffer-size=4",
            "pcap.buffer-size=9", "pcap.buffer-size=23", "pcap-file.continuous=true",
            "engine.init-failure-fatal=1", "engine.init-failure-fatal=no",
            "bpf-filter=udp -V --build-info or tcp"]);
    }

    #[test]
    fn early_reports_leave_attached_values_intact() {
        assert_eq!(cli_args(["suricata", "-cVERSION", "-vVh", "--bad"]),
                   ["suricata", "-cVERSION", "-vV"]);
        assert_eq!(cli_args(["suricata", "--build-i", "--bad"]), ["suricata", "--build-i"]);
    }
}
