//! The command's short usage report is also consumed by operator tools.
//! Keep the release option order and render only the available backends.
use std::ffi::OsStr;
use std::io::{self, Write};

pub(super) fn usage(name: &OsStr) -> io::Result<()> {
    let out = &mut io::stdout().lock();
    writeln!(out, "Suricata {}", env!("SC_PROGRAM_VERSION"))?;
    write!(out, "USAGE: ")?;
    out.write_all(name.as_encoded_bytes())?;
    writeln!(out, " [OPTIONS] [BPF FILTER]\n")?;

    macro_rules! option {
        ($flag:literal, $detail:literal) => {
            writeln!(out, "\t{:<37}: {}", $flag, $detail)?
        };
    }

    writeln!(out, "\n  General:")?;
    option!("-v", "be more verbose (use multiple times to increase verbosity)");
    option!("-c <path>", "path to configuration file");
    option!("-l <dir>", "default log directory");
    option!("--include <path>", "additional configuration file");
    option!("--set name=value", "set a configuration value");
    option!("--pidfile <file>", "write pid to this file");
    option!("-T", "test configuration file (use with -c)");
    option!("--init-errors-fatal", "enable fatal failure on signature init error");
    #[cfg(unix)]
    option!("-D", "run as daemon");
    #[cfg(unix)]
    option!("--user <user>", "run suricata as this user after init");
    #[cfg(unix)]
    option!("--group <group>", "run suricata as this group after init");
    #[cfg(unix)]
    option!("--unix-socket[=<file>]", "use unix socket to control suricata work");
    option!("--runmode <runmode_id>", "specific runmode modification the engine should run.  The argument");
    writeln!(out, "\t                                       supplied should be the id for the runmode obtained by running")?;
    writeln!(out, "\t                                       --list-runmodes")?;
    option!("--plugin <path>", "load plugin in addition to config");

    writeln!(out, "\n  Capture and IPS:")?;
    option!("-F <bpf filter file>", "bpf filter file");
    option!("-k [all|none]", "force checksum check (all) or disabled it (none)");
    option!("-i <dev or ip>", "run in pcap live mode");
    option!("--pcap[=<dev>]", "run in pcap mode, no value select interfaces from suricata.yaml");
    option!("--pcap-buffer-size", "size of the pcap buffer value from 0 - 2147483647");
    #[cfg(target_os = "linux")]
    option!("-q <qid[:qid]>", "run in inline nfqueue mode (use colon to specify a range of queues)");
    #[cfg(target_os = "linux")]
    option!("--af-packet[=<dev>]", "run in af-packet mode, no value select interfaces from suricata.yaml");
    #[cfg(target_os = "linux")]
    if suricata_packet::xdp::AVAILABLE {
        option!("--af-xdp[=<dev>]", "run in af-xdp mode, no value select interfaces from suricata.yaml");
    }
    #[cfg(target_os = "linux")]
    option!("--reject-dev <dev>", "check the reject interface MTU (transmission unavailable)");

    writeln!(out, "\n  Capture Files:")?;
    option!("-r <path>", "run in pcap file/offline mode");
    option!("--pcap-file-continuous", "when running in pcap mode with a directory, continue checking directory for pcaps until interrupted");
    option!("--pcap-file-delete", "when running in replay mode (-r with directory or file), will delete pcap files that have been processed when done");
    option!("--pcap-file-recursive", "check replay mode compatibility (scans top-level files only)");
    option!("--pcap-file-buffer-size", "set read buffer size (setvbuf)");
    option!("--erf-in <path>", "process an ERF file");

    writeln!(out, "\n  Detection:")?;
    option!("-s <path>", "path to signature file loaded in addition to suricata.yaml settings (optional)");
    option!("-S <path>", "path to signature file loaded exclusively (optional)");
    option!("--disable-detection", "disable detection engine");
    option!("--engine-analysis", "print reports on analysis of different sections in the engine and exit.");
    writeln!(out, "\t                                       Please have a look at the conf parameter engine-analysis on what reports")?;
    writeln!(out, "\t                                       can be printed")?;

    writeln!(out, "\n  Firewall:")?;
    option!("--firewall", "enable firewall mode");
    option!("--firewall-rules-exclusive=<path>", "path to firewall rule file loaded exclusively");

    writeln!(out, "\n  Info:")?;
    option!("-V", "display Suricata version");
    option!("--list-keywords", "list keywords implemented by the engine");
    writeln!(out, "\t  [=all|json|csv|<kword>]")?;
    option!("--list-runmodes", "list supported runmodes");
    option!("--list-app-layer-protos", "list supported app layer protocols");
    option!("--list-rule-protos", "list supported rule protocols");
    option!("--list-app-layer-hooks", "list supported app layer hooks for use in rules");
    option!("--list-app-layer-frames", "list supported app layer frames for use with 'frame' keyword");
    option!("--dump-config", "show the running configuration");
    option!("--dump-features", "display provided features");
    option!("--build-info", "display build information");

    writeln!(out, "\n  Testing:")?;
    option!("--simulate-ips", "force engine into IPS mode. Useful for QA");
    writeln!(out, "\n\nTo run Suricata with default configuration on interface eth0 with signature file \"signatures.rules\", run the command as:\n")?;
    out.write_all(name.as_encoded_bytes())?;
    writeln!(out, " -c suricata.yaml -s signatures.rules -i eth0 \n")
}

// getopt_long prints alternatives in registration order. Entries using the
// same argument type and action as the first match don't count as distinct
// alternatives. This only formats rejected options. Clap owns parsing.
fn alternatives(name: &str) -> Option<String> {
    #[derive(PartialEq)]
    enum Action { Flag, Required, Optional, Separate }
    use Action::*;
    let options = [
        ("dump-config", Separate), ("dump-features", Separate),
        ("pfring", Optional), ("pfring-int", Required), ("pfring-cluster-id", Required),
        ("pfring-cluster-type", Required), ("netmap", Optional), ("pcap", Optional),
        ("pcap-file-continuous", Flag), ("pcap-file-delete", Flag), ("pcap-file-recursive", Flag),
        ("pcap-file-buffer-size", Required), ("simulate-ips", Flag), ("no-random", Separate),
        ("strict-rule-keywords", Optional), ("plugin", Required),
        #[cfg(unix)]
        ("unix-socket", Optional),
        ("pcap-buffer-size", Required), ("unittest-filter", Separate),
        ("list-app-layer-protos", Separate), ("list-rule-protos", Separate),
        ("list-app-layer-hooks", Separate), ("list-app-layer-frames", Separate),
        ("list-unittests", Separate), ("list-runmodes", Separate), ("list-keywords", Separate),
        ("engine-analysis", Separate), ("pidfile", Required), ("init-errors-fatal", Flag),
        ("disable-detection", Flag), ("disable-hashing", Flag), ("fatal-unittests", Flag),
        ("unittests-coverage", Separate), ("user", Required), ("erf-in", Required),
        ("dag", Required), ("data-dir", Required), ("set", Required),
        ("simulate-packet-flow-memcap", Required), ("simulate-applayer-error-at-offset-ts", Required),
        ("simulate-applayer-error-at-offset-tc", Required), ("simulate-packet-loss", Required),
        ("simulate-packet-tcp-reassembly-memcap", Required),
        ("simulate-packet-tcp-ssn-memcap", Required), ("simulate-packet-defrag-memcap", Required),
        ("simulate-alert-queue-realloc-failure", Flag), ("firewall", Separate),
        ("firewall-rules-exclusive", Required), ("include", Required),
    ];
    let mut matches = options.iter().filter(|(key, _)| key.starts_with(name));
    let (first, action) = matches.next()?;
    let mut others = matches.filter(|(_, a)| a != action || *a == Separate).peekable();
    others.peek()?;
    let mut text = format!("'--{first}'");
    for (key, _) in others {
        text.push_str(&format!(" '--{key}'"));
    }
    Some(text)
}

pub(super) fn validation(error: &clap::Error) -> Option<(String, bool)> {
    use clap::error::{ContextKind, ContextValue, ErrorKind};
    use std::error::Error;
    if let Some(message) = error.source().and_then(|e| e.downcast_ref::<crate::Reported>()) {
        return Some((message.to_string(), false))
    }
    let ContextValue::String(arg) = error.get(ContextKind::InvalidArg)? else { return None };
    let flag = arg.split([' ', '[']).next()?;
    match error.kind() {
        ErrorKind::ArgumentConflict if matches!(flag, "-S" | "-s" | "-r" | "--firewall-rules-exclusive" | "--unix-socket") => {
            let same = match error.get(ContextKind::PriorArg)? {
                ContextValue::String(s) => s == arg,
                ContextValue::Strings(s) => s.iter().any(|v| v == arg),
                _ => false,
            };
            if !same { return None }
            match flag {
                "-r" | "--unix-socket" => Some(("more than one run mode has been specified".into(), true)),
                "--firewall-rules-exclusive" => Some((format!("can't have multiple {flag} options"), false)),
                _ => Some((format!("can't have multiple {flag} options or mix -s and -S."), false)),
            }
        }
        ErrorKind::InvalidValue if flag == "-k" => {
            let ContextValue::String(s) = error.get(ContextKind::InvalidValue)? else { return None };
            (!s.is_empty()).then(|| (format!("option '{s}' invalid for -k"), false))
        }
        _ => None,
    }
}

pub(super) fn diagnostic(error: &clap::Error, argv: &[std::ffi::OsString]) -> Option<String> {
    use clap::error::{ContextKind, ContextValue, ErrorKind};
    let ContextValue::String(arg) = error.get(ContextKind::InvalidArg)? else { return None };
    let flag = arg.split_ascii_whitespace().next()?.trim_end_matches(',');
    match error.kind() {
        ErrorKind::UnknownArgument if flag.starts_with("--") => {
            let name = flag.trim_start_matches("--").split('=').next()?;
            let original = argv.iter().skip(1).filter_map(|s| s.to_str()).find(|s| {
                s.strip_prefix("--").and_then(|s| s.split('=').next()) == Some(name)
            })?;
            if let Some(choices) = alternatives(name) {
                Some(format!("option '{original}' is ambiguous; possibilities: {choices}"))
            } else {
                Some(format!("unrecognized option '{original}'"))
            }
        }
        ErrorKind::UnknownArgument => {
            let letter = flag.strip_prefix('-')?.chars().next()?;
            Some(format!("invalid option -- '{letter}'"))
        }
        ErrorKind::TooManyValues if flag.starts_with("--") => {
            Some(format!("option '{flag}' doesn't allow an argument"))
        }
        ErrorKind::InvalidValue if matches!(error.get(ContextKind::InvalidValue),
                Some(ContextValue::String(v)) if v.is_empty()) => {
            let last = argv.last()?.to_str()?;
            if last.starts_with("--") && !last.contains('=') {
                let long = arg.split_ascii_whitespace().find(|s| s.starts_with("--"))?;
                Some(format!("option '{long}' requires an argument"))
            } else if last.starts_with('-') && last.len() >= 2 && !last.starts_with("--") {
                Some(format!("option requires an argument -- '{}'", last.chars().next_back()?))
            } else {
                None
            }
        }
        _ => None,
    }
}

pub(super) fn print_error(name: &OsStr, message: &str) -> io::Result<()> {
    let mut err = io::stderr().lock();
    err.write_all(name.as_encoded_bytes())?;
    writeln!(err, ": {message}")
}
