#![forbid(unsafe_code)]

macro_rules! debug_validate_fail {
    ($message:literal) => {
        if cfg!(feature = "debug-validate") {
            panic!($message);
        }
    };
}

macro_rules! debug_validate_bug_on {
    ($condition:expr) => {
        if cfg!(feature = "debug-validate") && $condition {
            panic!("Condition check failed");
        }
    };
}

#[test]
#[cfg_attr(feature = "debug-validate", should_panic(expected = "Condition check failed"))]
fn validation_uses_the_feature_independently_of_debug_assertions() {
    debug_validate_bug_on!(false);
    debug_validate_bug_on!(true);
}

#[cfg(test)]
mod legacy;
mod memory;
mod lookup3;
pub mod pool;
mod app_proto;
mod arguments;
mod usage;
mod lua;
mod tag;
#[path = "../rust/src/conf_native.rs"]
mod conf;
mod config;
#[cfg(all(unix, not(any(target_os = "redox", target_os = "fuchsia", target_os = "solaris", target_os = "haiku"))))]
mod coredump;
pub mod logging;
mod control;
pub mod counters;
#[cfg(unix)]
mod socket;
mod input_files;
mod inventory;
mod installation;
mod build_info;
#[cfg(target_os = "linux")]
mod sandbox;
mod keywords;
mod pidfile;
#[cfg(unix)]
mod daemon;
mod source;
mod observe;
pub mod host;
mod verdict;
#[cfg(target_os = "linux")]
mod nfq;
mod workers;
mod affinity;
mod decode;
mod sctp;
mod igmp;
mod overlay;
mod tunnels;
mod decoder_events;
pub mod dns;
pub(crate) use dns::detect as dns_detect;
mod dns_eve;
mod driver;
mod eve;
mod firewall;
mod filetracker;
mod flow;
mod packet_tx;
mod frames;
mod hooks;
mod smb;
mod midstream;
mod fragment;
mod icmp;
mod ip_protocol;
#[path = "../rust/src/handshake/params.rs"]
mod handshake;
#[path = "../rust/src/ja4/native.rs"]
mod ja4;
mod header;
mod radix;
mod reputation;
mod hostbits;
mod http;
#[path = "../rust/src/common_nom.rs"]
pub mod common;
pub mod http2;
mod pcap;
mod pcap_log;
mod erf;
mod output;
mod ranges;
#[path = "../rust/src/asn1/native.rs"]
mod asn1;
mod rules;
macro_rules! SCLogError {
    ($($arg:tt)*) => { eprintln!($($arg)*) };
}
#[path = "../rust/src/detect/uint_native.rs"]
#[allow(clippy::needless_return)]
pub mod uint;
mod stats;
mod stream;
mod urgent;
mod enip;
mod modbus;
mod ldap;
mod rdp;
mod stream_size;
mod stream_events;
#[path = "../rust/src/encryption.rs"]
pub mod encryption;
#[path = "../rust/src/ssh/parser.rs"]
pub mod ssh_parser;
mod ssh;
pub mod sdp;
#[path = "../rust/ffi/src/direction/value.rs"]
mod direction;
mod imap;
mod arp;
#[path = "../rust/src/ntp/native.rs"]
mod ntp;
mod datagram;
mod bittorrent_dht;
mod dnp3;
mod template;
pub mod detect;
mod nfs;
mod dcerpc;
mod rfb;
pub mod dhcp;
#[path = "../rust/src/jsonbuilder_native.rs"]
#[allow(clippy::needless_return, clippy::items_after_test_module)]
pub mod jsonbuilder;
pub mod mqtt;
mod sip;
#[allow(clippy::needless_return, clippy::match_like_matches_macro)]
#[allow(clippy::enum_variant_names)]
#[path = "../rust/src/mime/http.rs"]
mod mime;
#[allow(clippy::needless_return, clippy::match_like_matches_macro)]
mod pgsql;
mod multipart;
mod mail_part;

#[allow(clippy::needless_return)]
#[path = "../rust/src/utils/domain.rs"]
mod util;
mod smtp;
mod ftp;
#[path = "../rust/src/tftp/parser.rs"]
mod tftp;
#[allow(clippy::needless_return)]
#[path = "../rust/src/url_decode.rs"]
mod url_decode;
#[allow(clippy::needless_return, dead_code)]
#[path = "../rust/src/utils/base64.rs"]
mod base64_codec;
mod threshold;
#[path = "../rust/src/tls_version_native.rs"]
pub mod tls_version;
mod tls;
mod quic;
mod ike;
mod pop3;
mod telnet;
mod websocket;
mod krb;
#[allow(dead_code, clippy::needless_return, clippy::single_component_path_imports)]
#[path = "../rust/src/kerberos.rs"]
mod kerberos;
mod variables;
mod yaml;

use anyhow::{ensure, Context, Result};
use clap::{CommandFactory, FromArgMatches, Parser, ValueEnum};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Clone, Copy, ValueEnum)]
enum Checksums {
    All,
    None,
}

#[derive(Parser)]
#[command(infer_long_args = true)]
struct Cli {
    #[arg(short = 'V')]
    version: bool,
    #[arg(overrides_with = "build_info", long)]
    build_info: bool,
    /// List compiled feature providers
    #[arg(overrides_with = "dump_features", long)]
    dump_features: bool,
    /// List available capture and replay modes
    #[arg(overrides_with = "list_runmodes", long)]
    list_runmodes: bool,
    /// List registered keywords, or show all, csv, json or one keyword
    #[arg(overrides_with = "list_keywords", long, require_equals = true, num_args = 0..=1)]
    list_keywords: Option<Option<String>>,
    #[arg(overrides_with = "list_app_layer_protos", long)]
    list_app_layer_protos: bool,
    #[arg(overrides_with = "list_rule_protos", long)]
    list_rule_protos: bool,
    #[arg(overrides_with = "list_app_layer_frames", long)]
    list_app_layer_frames: bool,
    #[arg(overrides_with = "list_app_layer_hooks", long)]
    list_app_layer_hooks: bool,
    /// Use deterministic processing (already the default)
    #[arg(long, overrides_with = "no_random")]
    no_random: bool,
    /// Override default-data-dir
    #[arg(long, value_parser = arguments::existing("data directory"))]
    data_dir: Vec<PathBuf>,
    /// Read YAML configuration
    #[arg(short = 'c', overrides_with = "config")]
    config: Option<PathBuf>,
    /// Load additional configuration after the primary YAML
    #[arg(long)]
    include: Vec<PathBuf>,
    /// Load an additional trusted plugin module
    #[arg(long, value_name = "PATH")]
    plugin: Vec<PathBuf>,
    /// Select a named source from a loaded capture plugin
    // GNU getopt_long selects the first registration for prefixes
    // shared by entries with identical argument and return conventions.
    #[arg(overrides_with = "capture_plugin", long,
          aliases = ["c", "ca", "cap", "capt", "captu", "captur", "capture", "capture-",
                    "capture-p", "capture-pl", "capture-plu", "capture-plug", "capture-plugi"],
          conflicts_with_all = ["read", "interface", "pcap", "erf_in"])]
    #[cfg_attr(unix, arg(conflicts_with = "unix_socket"))]
    capture_plugin: Option<String>,
    /// Pass an argument string to the capture plugin
    #[arg(overrides_with = "capture_plugin_args", long, requires = "capture_plugin")]
    capture_plugin_args: Option<String>,
    /// Override a configuration setting
    #[arg(long, value_name = "KEY=VALUE", value_parser = arguments::setting)]
    set: Vec<String>,
    #[arg(overrides_with = "dump_config", long)]
    dump_config: bool,
    /// Run as this operating system user
    #[arg(overrides_with = "user", long)]
    user: Option<String>,
    /// Override the primary group of the requested user
    #[arg(overrides_with = "group", long)]
    group: Option<String>,
    /// Write rule analysis reports and exit
    #[arg(overrides_with = "engine_analysis", long)]
    engine_analysis: bool,
    /// Increase diagnostic verbosity
    #[arg(short = 'v', action = clap::ArgAction::Count)]
    verbosity: u8,
    /// Check configuration and rules, then exit
    #[arg(short = 'T', overrides_with = "test")]
    test: bool,
    /// Inspect Linux Netfilter queue ID or inclusive START:END range (repeatable)
    #[cfg(target_os = "linux")]
    #[arg(short = 'q', value_parser = nfq::range, allow_hyphen_values = true,
          conflicts_with_all = ["read", "erf_in", "capture_plugin", "interface", "pcap", "unix_socket"])]
    queue: Vec<std::ops::RangeInclusive<u16>>,
    /// Apply inline rule decisions during offline replay
    #[arg(long, overrides_with = "simulate_ips")]
    simulate_ips: bool,
    /// Evaluate every rule without the fast pattern and packet indexes
    #[arg(long, overrides_with = "qa_skip_prefilter")]
    qa_skip_prefilter: bool,
    // The release accepts the unit filter and simulation options even
    // with unit and QA simulation support compiled out.
    #[arg(short = 'U', long, hide = true, allow_hyphen_values = true, overrides_with = "unittest_filter")]
    unittest_filter: Option<String>,
    #[arg(long, hide = true, overrides_with = "unittests_coverage")]
    unittests_coverage: bool,
    #[arg(long, hide = true, overrides_with = "simulate_alert_queue_realloc_failure")]
    simulate_alert_queue_realloc_failure: bool,
    #[arg(long = "simulate-packet-flow-memcap", hide = true, allow_hyphen_values = true,
          aliases = ["simulate-applayer-error-at-offset-tc", "simulate-applayer-error-at-offset-ts",
            "simulate-packet-loss", "simulate-packet-tcp-reassembly-memcap",
            "simulate-packet-tcp-ssn-memcap", "simulate-packet-defrag-memcap"])]
    qa_parameters: Vec<String>,
    /// Interface selected for reject responses
    #[arg(long, overrides_with = "reject_dev", value_parser = arguments::reject_device)]
    reject_dev: Option<String>,
    /// Select single, autofp or per-socket live workers
    #[arg(long, alias = "r", overrides_with = "runmode")]
    runmode: Option<String>,
    /// Process queued PCAPs via the local control socket
    #[cfg(unix)]
    #[arg(long, num_args = 0..=1, require_equals = true,
          conflicts_with_all = ["read", "interface", "pcap"])]
    unix_socket: Option<Option<String>>,
    /// Capture on Linux packet sockets in passive mode
    #[cfg(target_os = "linux")]
    #[arg(long, aliases = ["a", "af", "af-"], num_args = 0..=1, require_equals = true, default_missing_value = "",
          conflicts_with_all = ["read", "pcap", "erf_in", "capture_plugin", "unix_socket", "queue"])]
    af_packet: Vec<String>,
    /// Capture on Linux AF_XDP queues
    #[cfg(target_os = "linux")]
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "",
          conflicts_with_all = ["read", "interface", "pcap", "erf_in", "capture_plugin", "unix_socket", "queue", "af_packet"])]
    af_xdp: Vec<String>,
    /// Capture traffic on an interface
    #[arg(short = 'i', conflicts_with_all = ["read", "pcap"])]
    interface: Vec<String>,
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "",
          value_parser = pcap::device_name, conflicts_with = "read")]
    pcap: Vec<String>,
    #[arg(long, allow_negative_numbers = true)]
    pcap_buffer_size: Vec<String>,
    /// Revisit the capture directory for new files
    #[arg(long, action = clap::ArgAction::Append, num_args = 0, default_missing_value = "true")]
    pcap_file_continuous: Vec<String>,
    /// Request recursive replay (incompatible with continuous mode)
    #[arg(long, action = clap::ArgAction::Append, num_args = 0, default_missing_value = "true")]
    pcap_file_recursive: Vec<String>,
    /// Delete completed input captures
    #[arg(long, action = clap::ArgAction::Append, num_args = 0, default_missing_value = "true")]
    pcap_file_delete: Vec<String>,
    /// Set the classic PCAP read buffer size
    #[arg(long)]
    pcap_file_buffer_size: Vec<String>,
    /// Run as a daemon
    #[arg(overrides_with = "daemon", short = 'D')]
    daemon: bool,
    /// Write the standalone process ID until shutdown
    #[arg(overrides_with = "pidfile", long)]
    pidfile: Option<PathBuf>,
    /// Read a BPF expression from a file
    #[arg(short = 'F', value_parser = arguments::filter_file())]
    filter_file: Vec<String>,
    /// BPF expression. Later options can follow positional filter terms.
    #[arg(num_args = 0..)]
    filter: Vec<String>,
    /// Read Ethernet packets from an ERF file
    #[arg(overrides_with = "erf_in", long, conflicts_with_all = ["read", "interface", "pcap"])]
    #[cfg_attr(unix, arg(conflicts_with = "unix_socket"))]
    erf_in: Option<PathBuf>,
    /// Read a PCAP or PCAPNG file
    #[arg(short = 'r', value_parser = arguments::existing("pcap file"))]
    read: Option<PathBuf>,
    /// Load signatures in addition to configured rule files
    #[arg(short = 's', conflicts_with_all = ["rules", "disable_detection"])]
    extra_rules: Option<PathBuf>,
    /// Load only these signatures
    #[arg(short = 'S', conflicts_with = "disable_detection")]
    rules: Option<PathBuf>,
    #[arg(long, overrides_with = "disable_detection",
          aliases = ["di", "dis", "disa", "disab", "disabl", "disable", "disable-"])]
    disable_detection: bool,
    /// Disable optional file and email hashing and JA3 fingerprints
    #[arg(long, overrides_with = "disable_hashing")]
    disable_hashing: bool,
    #[arg(long, conflicts_with = "disable_detection")]
    firewall_rules_exclusive: Option<PathBuf>,
    /// Enable firewall mode with the configured rule files
    #[arg(overrides_with = "firewall", long)]
    firewall: bool,
    /// Treat initialization errors as fatal
    #[arg(long, action = clap::ArgAction::Append, num_args = 0, default_missing_value = "1")]
    init_errors_fatal: Vec<String>,
    /// Reject invalid rule keywords, optionally restricted to a comma-separated list
    #[arg(overrides_with = "strict_rule_keywords", long, require_equals = true, num_args = 0..=1, default_missing_value = "all")]
    strict_rule_keywords: Option<String>,
    /// Output directory
    #[arg(short = 'l', value_parser = arguments::existing("logging directory"))]
    log_dir: Vec<PathBuf>,
    /// Check packet checksums
    #[arg(short = 'k', value_enum, overrides_with = "checksums")]
    checksums: Option<Checksums>,
}

/// Parse a complete argv (including the program name) and run one session.
/// All per-run state is released before returning to the host.
pub fn run_from<I, T>(argv: I) -> Result<()>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    execute(argv, false, None)
}

// A failed startup still returns details to the host. The command
// has already written these diagnostics to the configured destinations.
#[derive(Debug)]
struct Reported(String);

impl std::fmt::Display for Reported {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Reported {}

/// Exit status for the standalone command, reporting each failure once.
pub fn command_exit() -> std::process::ExitCode {
    use std::process::{ExitCode, Termination};
    match main_entry() {
        Err(error) if error.is::<Reported>() || error.downcast_ref::<std::io::Error>()
            .and_then(|e| e.get_ref()).is_some_and(|e| e.is::<Reported>()) => ExitCode::FAILURE,
        result => result.report(),
    }
}

/// Run the standalone command with process signal handling.
pub fn main_entry() -> Result<()> {
    logging::bootstrap();
    let result = execute(std::env::args_os(), true, None);
    #[cfg(unix)]
    if result.as_ref().is_err_and(|e| e.is::<ClosedStdout>()) {
        signal_hook::low_level::emulate_default_handler(signal_hook::consts::SIGPIPE)?;
    }
    result
}

#[cfg(unix)]
fn run_as(user: &str, group: Option<&str>, standalone: bool) -> Result<()> {
    use nix::unistd::{self, Group, User};
    let account = User::from_name(user)?.context("unable to get the user ID, check if user exist!!")?;
    let gid = match group {
        Some(name) => Group::from_name(name)?.context("unable to get group ID")?.gid,
        None => account.gid,
    };
    if unistd::getuid() == account.uid && unistd::geteuid() == account.uid &&
            unistd::getgid() == gid && unistd::getegid() == gid { return Ok(()) }
    ensure!(standalone, "cannot change the identity of an embedding process");
    // Change supplementary groups before giving up the ability to do so.
    #[cfg(target_os = "linux")]
    {
        unistd::initgroups(&std::ffi::CString::new(user)?, gid)?;
        unistd::setgid(gid)?;
        unistd::setuid(account.uid)?;
        ensure!(unistd::geteuid() == account.uid && unistd::getegid() == gid, "run-as failed");
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    anyhow::bail!("changing process identity is available only on Linux")
}

#[cfg(not(unix))]
fn run_as(_: &str, _: Option<&str>, _: bool) -> Result<()> {
    anyhow::bail!("run-as requires Unix")
}

// Match the Unix command's SIGPIPE exit for early consumers (e.g. head).
// Limit this to reports on stdout. Library hosts retain their own signal
// dispositions and receive the original I/O error.
#[derive(Debug)]
struct ClosedStdout;

impl std::fmt::Display for ClosedStdout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("standard output closed")
    }
}

fn report(result: Result<()>) -> Result<()> {
    if result.as_ref().is_err_and(|e| e.downcast_ref::<std::io::Error>()
            .is_some_and(|e| e.kind() == std::io::ErrorKind::BrokenPipe)) {
        return result.context(ClosedStdout)
    }
    result
}

#[cfg(test)]
#[test]
fn embedding_keeps_pipe_errors_without_signalling_the_host() {
    let error = report(Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe).into())).unwrap_err();
    assert!(error.is::<ClosedStdout>());
    assert_eq!(error.downcast_ref::<std::io::Error>().unwrap().kind(), std::io::ErrorKind::BrokenPipe);
    let error = report(Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied).into())).unwrap_err();
    assert!(!error.is::<ClosedStdout>());
}

fn execute<I, T>(argv: I, standalone: bool, host: Option<host::Worker>) -> Result<()>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let argv = arguments::cli_args(argv);
    let program = argv.first().map_or(std::ffi::OsStr::new("suricata"), |s| s.as_os_str());
    if argv.len() <= 1 {
        if standalone { report(usage::usage(program).map_err(Into::into))?; }
        return Err(Reported("missing command-line arguments".into()).into())
    }
    let matches = match arguments::release_options(Cli::command(), standalone).try_get_matches_from(&argv) {
        Ok(args) => args,
        Err(error) if error.use_stderr() => {
            if standalone {
                if let Some((message, help)) = usage::validation(&error) {
                    logging::early_message(&format!("Error: suricata: {message}"))?;
                    if help { report(usage::usage(program).map_err(Into::into))?; }
                    return Err(Reported(message).into())
                }
                if let Some(message) = usage::diagnostic(&error, &argv) {
                    if arguments::early_verbosity(&argv) > 4 { logging::extra_verbosity()?; }
                    usage::print_error(program, &message)?;
                    report(usage::usage(program).map_err(Into::into))?;
                    return Err(Reported(message).into())
                }
            }
            return Err(error.into())
        }
        Err(_) => {
            // Clap reports help before checking requirements and conflicts.
            if standalone && arguments::early_verbosity(&argv) > 4 {
                logging::extra_verbosity()?;
            }
            return report(usage::usage(program).map_err(Into::into))
        }
    };
    let mut args = Cli::from_arg_matches(&matches)?;
    if standalone && args.verbosity > 4 {
        logging::extra_verbosity()?;
        args.verbosity = 4;
    }
    // The final run mode is selected in a fixed order, independently
    // of the order of the command-line options.
    if args.engine_analysis { args.test = false; }
    if args.engine_analysis || args.test { args.dump_features = false; }
    if args.engine_analysis || args.test || args.dump_features { args.dump_config = false; }
    if args.list_runmodes {
        return report(inventory::show(&args, &BTreeMap::new()))
    }
    if args.version || args.build_info {
        use std::io::Write;
        let mut out = std::io::stdout().lock();
        let version = writeln!(out, "This is Suricata version {}", env!("SC_PROGRAM_VERSION"));
        report(version.map_err(Into::into))?;
        if args.build_info { return report(build_info::show(&mut out).map_err(Into::into)) }
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    let queues = nfq::ids(&args.queue)?;
    #[cfg(not(target_os = "linux"))]
    let queues: Option<Vec<u16>> = None;
    let queue = queues.as_deref();
    let listing = args.list_keywords.is_some() || args.list_app_layer_frames ||
        args.list_app_layer_hooks || args.list_rule_protos || args.list_app_layer_protos;
    if let Some(mode) = &args.list_keywords {
        if args.plugin.is_empty() && args.config.is_none() && args.include.is_empty() && args.set.is_empty() {
            return report(keywords::show(mode.as_deref(), &BTreeMap::new(), &Default::default()));
        }
    }
    if standalone && args.config.is_none() {
        args.config = installation::prefix().map(|base| config::directory(&base).join("suricata.yaml"));
    }
    #[cfg(target_os = "linux")]
    if !args.af_packet.is_empty() && !args.interface.is_empty() {
        let indices = |id| matches.indices_of(id).into_iter().flatten();
        // On Linux -i and --af-packet register devices in argv order.
        // Only the first occurrence decides whether to load the YAML list.
        let mut devices: Vec<_> = indices("af_packet").zip(args.af_packet)
            .chain(indices("interface").zip(std::mem::take(&mut args.interface))).collect();
        devices.sort_unstable_by_key(|(index, _)| *index);
        args.af_packet = devices.into_iter().map(|(_, name)| name).collect();
    }
    // Directory options and --set share the same final configuration
    // nodes. Apply them in argument order, including repeated paths.
    let settings = arguments::settings(&mut args, &matches)?;
    if args.dump_config && !(args.dump_features || args.test || args.engine_analysis) {
        return report(config::dump(args.config.as_deref(), &args.include, &settings, None));
    }
    let config::Prepared { values, mut output_types } =
        config::load_prepared(args.config.as_deref(), &args.include, &settings, None)?;
    #[cfg(unix)]
    let queued = args.unix_socket.is_some();
    #[cfg(not(unix))]
    let queued = false;
    if !(args.dump_config || args.dump_features || args.test || args.engine_analysis) {
        #[cfg(target_os = "linux")]
        let linux_mode = queue.is_some() || !args.af_packet.is_empty() || !args.af_xdp.is_empty();
        #[cfg(not(target_os = "linux"))]
        let linux_mode = false;
        if host.is_some() {
            ensure!(!queued && !linux_mode && args.read.is_none() && args.interface.is_empty() &&
                    args.pcap.is_empty() && args.erf_in.is_none() && args.capture_plugin.is_none(),
                "host packets cannot be combined with another capture source");
        }
        ensure!(listing || host.is_some() || queued || linux_mode || args.read.is_some() || !args.interface.is_empty() ||
                !args.pcap.is_empty() || args.erf_in.is_some() || args.capture_plugin.is_some(),
                "Please specify a runmode or capture option. Use --list-runmodes to see available runmodes.");
    }
    #[cfg(not(unix))]
    ensure!(!args.daemon, "daemon mode requires Unix");
    #[cfg(unix)]
    let startup = if args.daemon && !listing && !(args.test || args.engine_analysis || args.dump_features) {
        ensure!(standalone, "daemon mode requires the standalone command");
        ensure!(args.read.is_none(), "ERROR: pcap offline mode cannot run as daemon");
        if !daemon::child()? { return daemon::launch() }
        Some(daemon::Startup::begin()?)
    } else { None };
    if args.user.is_some() || args.group.is_some() || values.contains_key("run-as.user") || values.contains_key("run-as.group") {
        let user = args.user.as_deref().or_else(|| values.get("run-as.user")?.as_deref())
            .filter(|v| !v.is_empty()).context("no user name was provided - ensure it is specified either in the configuration file (run-as.user) or in command-line arguments (--user)")?;
        let group = args.group.as_deref().or_else(|| values.get("run-as.group")?.as_deref());
        run_as(user, group, standalone)?;
    }
    let defrag_timeouts = fragment::Timeouts::load(values.iter()
        .filter_map(|(k, v)| Some((k.as_str(), v.as_deref()?))));
    let mut http_settings = http::policy::settings(values.iter().map(|(k, v)| (k, v.as_ref())));
    #[cfg(all(unix, not(any(target_os = "redox", target_os = "fuchsia", target_os = "solaris", target_os = "haiku"))))]
    let core_null = values.get("coredump.max-dump").is_some_and(Option::is_none);
    let has_analysis = values.contains_key("engine-analysis");
    let smtp_tracker = smtp::tracker_errors(&values);
    let mut config = config::settings(values);
    // A later --set can override the capture. Preserve the original OS
    // path when it was only converted to text for the configuration dump.
    for (key, input) in [("pcap-file.file", &mut args.read), ("erf-file.file", &mut args.erf_in)] {
        if let (Some(path), Some(value)) = (input, config.get(key)) {
            if path.to_string_lossy() != value.as_str() { *path = value.into(); }
        }
    }
    let init_errors_fatal = config.get("engine.init-failure-fatal")
        .and_then(|v| config::boolean(v)) == Some(true);
    // SetupUserMode runs after configuration loading and dumping. Only
    // the dedicated directory options override its working directory.
    let user_mode = !args.test && (args.read.is_some() || args.erf_in.is_some() || args.engine_analysis);
    if user_mode {
        if args.log_dir.is_empty() { config.insert("default-log-dir".into(), ".".into()); }
        if args.data_dir.is_empty() { config.insert("default-data-dir".into(), ".".into()); }
    }
    if let Some(prefix) = installation::prefix().filter(|_| standalone) {
        let state = installation::state_dir();
        config.entry("default-data-dir".into()).or_insert_with(||
            state.join("lib/suricata/data").display().to_string());
        config.entry("default-log-dir".into()).or_insert_with(||
            state.join("log/suricata").display().to_string());
        let dir = config::directory(&prefix);
        for (key, file) in [("classification-file", "classification.config"),
                            ("reference-config-file", "reference.config"),
                            ("threshold-file", "threshold.config")] {
            let path = dir.join(file);
            if path.is_file() { config.entry(key.into()).or_insert_with(|| path.display().to_string()); }
        }
    }
    // Reputation paths are relative to the working directory. Only
    // reputation-files entries use default-reputation-path.
    let mut configured: Vec<_> = config.iter().filter_map(|(k, path)| {
        Some((k.strip_prefix("plugins.")?.parse::<usize>().ok()?, PathBuf::from(path)))
    }).collect();
    configured.sort_by_key(|(index, _)| *index);
    let paths = configured.into_iter().map(|(_, path)| path).chain(args.plugin.iter().cloned());
    let mut modules = Vec::new();
    for path in paths {
        modules.push(suricata_plugin::Module::load(&path).with_context(|| path.display().to_string())?);
    }
    let extensions = template::register(&modules, &mut config)?;
    let packet_keywords = keywords::register(&modules, &config)?;
    if let Some(mode) = &args.list_keywords { return report(keywords::show(mode.as_deref(), &config, &packet_keywords)); }
    if listing && !(args.dump_config || args.dump_features || args.test || args.engine_analysis) {
        return report(inventory::show(&args, &config));
    }
    if let Some(mode) = &args.runmode { config.insert("runmode".into(), mode.clone()); }
    #[cfg(target_os = "linux")]
    let xdp = !args.af_xdp.is_empty();
    #[cfg(not(target_os = "linux"))]
    let xdp = false;
    #[cfg(target_os = "linux")]
    let (live_names, packet_backend) = if xdp {
        ensure!(suricata_packet::xdp::AVAILABLE, "AF_XDP not enabled");
        (&args.af_xdp, true)
    } else if !args.af_packet.is_empty() {
        (&args.af_packet, true)
    } else if !args.interface.is_empty() {
        (&args.interface, true)
    } else {
        (&args.pcap, false)
    };
    #[cfg(not(target_os = "linux"))]
    let (live_names, packet_backend) = (if args.interface.is_empty() { &args.pcap } else { &args.interface }, false);
    let backend = if xdp { "af-xdp" } else if packet_backend { "af-packet" } else { "pcap" };
    if source::PacketDevice::uses_interface_list(live_names, packet_backend) {
        source::PacketDevice::names(live_names, &config, &format!("{backend}."))
            .with_context(|| format!("No interface found in config for {backend}"))?;
    }
    if packet_backend {
        if let Some(name) = live_names.first().filter(|s| !s.is_empty()) {
            config.insert(format!("{backend}.live-interface"), name.clone());
        }
    }
    // Keep operator configuration available to conf-get. Runtime overrides
    // are private to this invocation, including reloads and queued jobs.
    #[cfg(unix)]
    let original = (queued || socket::enabled(
        config.get("unix-command.enabled").map(String::as_str),
        standalone && args.read.is_none() && args.erf_in.is_none() && !args.test && !args.engine_analysis,
    )).then(|| config.clone());
    config.remove("engine.queue-mode");
    if host.is_some() && args.simulate_ips {
        config.insert("engine.queue-mode".into(), "yes".into());
    }
    #[cfg(target_os = "linux")]
    if queue.is_some() { config.insert("engine.queue-mode".into(), "nfq".into()); }
    logging::configure(&mut config, args.verbosity, standalone && !args.dump_features && !args.dump_config)?;
    let mode = if user_mode { "USER" } else { "SYSTEM" };
    rules::log_load(&config, &format!("Notice: suricata: This is Suricata version {} running in {mode} mode",
        env!("SC_PROGRAM_VERSION")))?;
    let report_mode = !args.dump_features && !args.dump_config;
    if report_mode { config::startup_mode(&config, args.test)?; }
    let legacy_worker = args.runmode.is_none() && config.get("runmode").is_some_and(|s| s == "worker");
    const RENAMED: &str = "Warning: runmodes: 'worker' mode have been renamed to 'workers', please modify your setup.";
    // Mode discovery runs during IPS setup, including -T. Dispatch
    // looks up the configured mode again after validation succeeds.
    if legacy_worker && report_mode { config::diagnostic(&config, RENAMED)?; }
    #[cfg(unix)]
    if standalone && report_mode { config::apply_umask(&config)?; }
    let mut signals = control::Signals::default();
    config::outputs::select(&mut config, &mut output_types);
    signals.eve_types = output_types;
    config::startup(&mut config, args.verbosity, &smtp_tracker)?;
    #[cfg(all(unix, not(any(target_os = "redox", target_os = "fuchsia", target_os = "solaris", target_os = "haiku"))))]
    if standalone && !args.dump_features && !args.dump_config { coredump::configure(&config, core_null)?; }
    if args.disable_hashing {
        config.insert("engine.disable-hashing".into(), "yes".into());
        config.retain(|k, _| !k.contains(".files.force-hash.") && !k.contains(".smtp.md5."));
        config.insert("app-layer.protocols.smtp.mime.body-md5".into(), "no".into());
        config.insert("app-layer.protocols.tls.ja3-fingerprints".into(), "no".into());
    }
    if let Some(name) = &args.reject_dev {
        eprintln!("Warning: reject: active packet transmission is unavailable on {name}");
    }
    let requested = args.firewall || args.firewall_rules_exclusive.is_some();
    let firewall_enabled = config.get("firewall.enabled").map_or(requested, |value|
        ["1", "yes", "true", "on"].iter().any(|s| value.eq_ignore_ascii_case(s)));
    ensure!(!requested || firewall_enabled, "firewall mode enabled through commandline, but disabled in config");
    let load_regular = !args.disable_detection && (args.firewall_rules_exclusive.is_none() || args.rules.is_some());
    // The reference still logs JA4 on a handshake with hashing disabled,
    // but ceases to advertise it as a feature to rules.
    let features = args.disable_hashing.then(|| {
        let mut settings = config.clone();
        settings.insert("app-layer.protocols.tls.ja4-fingerprints".into(), "no".into());
        settings
    });
    #[cfg(target_os = "linux")]
    let packet_ips = packet_backend && !xdp && source::forward::inline(live_names, &config)?;
    #[cfg(not(target_os = "linux"))]
    let packet_ips = false;
    let ips = args.simulate_ips || queue.is_some() || firewall_enabled || packet_ips;
    if report_mode && !ips {
        config::diagnostic(&config, "Info: suricata: Setting engine mode to IDS mode by default")?;
    }
    // Runtime checksum switches override the file, while a --set
    // assignment has already finalized that key.
    if !settings.iter().any(|s| s.starts_with("stream.checksum-validation=")) {
        let checksum = args.checksums.or_else(|| match config.get("capture.checksum-validation").map(String::as_str) {
            Some("all") => Some(Checksums::All),
            Some("none") => Some(Checksums::None),
            _ => None,
        });
        if let Some(v) = checksum {
            let value = match v { Checksums::All => "1", Checksums::None => "0" };
            config.insert("stream.checksum-validation".into(), value.into());
        }
    }
    let mut policy_warnings = flow::PolicyWarnings::validate(&mut config, init_errors_fatal)?;
    if config::transports(&config, "http")?[1] != config::ParserMode::Parse {
        http_settings.clear();
    }
    let profiles = http::policy::Profiles::load(&http_settings, &config, ips, !args.no_random)?;
    if args.disable_detection {
        config.insert("engine.disable-detection".into(), "yes".into());
    }
    let mut policy = flow::Policy::with_http(&config, profiles, !args.no_random, ips)?;
    let mut placement = affinity::Settings::load(&config)?;
    if args.disable_detection { policy.thresholds.disable_cache(); }
    policy.template.extensions = extensions;
    policy.defrag.timeouts = defrag_timeouts;
    policy.defrag.initialize(ips, !args.no_random);
    policy.midstream_policy = midstream::Policy::load(&config, policy.midstream, policy.ips,
        |message| policy_warnings.problem(&config, "stream.midstream-policy", message))?;
    if policy.ips && config.get("stream.inline").is_none_or(|s| s == "auto") {
        policy.inline = true;
    }
    let startup_report = report_mode.then(|| policy.report(&config, policy_warnings)).transpose()?;
    if let Some(report) = &startup_report {
        config::diagnostic(&config, &report.protocols)?;
        if args.engine_analysis {
            config::diagnostic(&config, "Info: suricata: == Carrying out Engine Analysis ==")?;
            if !has_analysis {
                let detail = "no engine-analysis parameter(s) defined in conf file.  Please define/enable them in the conf to use this feature.";
                config::diagnostic(&config, &format!("Info: suricata: {detail}"))?;
                return Err(Reported(detail.into()).into())
            }
        }
    }
    // The guard outlives all workers, including on early startup errors.
    // Library clients retain their process signal dispositions.
    #[cfg(target_os = "linux")]
    let _traces = if standalone && report_mode && config::flag(&config, "logging.stacktrace-on-signal", true) {
        let traces = suricata_packet::trace::install()?;
        if traces.is_some() {
            config::diagnostic(&config, "Info: suricata: Preparing unexpected signal handling")?;
        }
        traces
    } else { None };
    let hosts = hostbits::Table::load(&config, args.no_random)?;
    if let Some(report) = startup_report {
        config::host_mode(&config, ips, args.simulate_ips || queue.is_some() || packet_ips)?;
        config::diagnostic(&config, &report.memory)?;
        stats::startup(&config)?;
    }
    signals.diagnostics = logging::settings(&config);
    // The reference initializes loggers before compiling signatures.
    // Open regular input files first to preserve the capture identity
    // check. Live sources, FIFOs and plugin destinations require their
    // runtime context and are opened after validation.
    let analysis = args.test || args.engine_analysis;
    let early = modules.is_empty() && !args.dump_features;
    let replay = args.read.clone();
    let single_file = replay.as_ref().is_some_and(|p| p.is_file());
    let mut file = None;
    let prepared = if early && analysis {
        Some(output::Outputs::open(&config, None, &signals, firewall_enabled,
            output::Origin { ips, ..Default::default() }, None, None)?)
    } else if let Some(path) = args.read.as_deref().filter(|p| early && p.is_file()) {
        let filter = config.get("bpf-filter").map(String::as_str).filter(|s| !s.is_empty());
        let (capture, id) = input_files::Files::open(path, filter, &config)?;
        file = Some(capture);
        Some(output::Outputs::open(&config, id, &signals, firewall_enabled,
            output::Origin { ips, ..Default::default() }, None, None)?)
    } else { None };
    if !args.dump_features && stats::missing_logger(&config) {
        rules::log_load(&config, "Warning: counters: stats are enabled but no loggers are active")?;
    }
    #[cfg(unix)]
    let daemonized = startup.is_some();
    #[cfg(unix)]
    if daemonized && args.pidfile.is_none() {
        args.pidfile = Some(config.get("pid-file").map(PathBuf::from).unwrap_or_else(daemon::default_pid));
    }
    // Connect to the service manager before applying path restrictions.
    #[cfg(unix)]
    let readiness = standalone.then(|| daemon::Readiness::new(startup,
        config.get("security.limit-noproc").and_then(|s| config::boolean(s)) == Some(true)));
    #[cfg(target_os = "linux")]
    if standalone && !args.dump_features {
        sandbox::apply(&config, &args, original.is_some()).context("applying Landlock rules")?;
    }
    let offline_detection = analysis || args.read.is_some() || args.erf_in.is_some() || queued;
    let delayed = control::delayed::enabled(&config, offline_detection, args.disable_detection || args.dump_features)?;
    // Tenant selection is part of detection setup, after output initialization.
    let devices = if config.get("multi-detect.selector").is_some_and(|v| v == "device") {
        source::PacketDevice::names(live_names, &config, &format!("{backend}."))?
    } else { Vec::new() };
    let (routes, initial_tenants) = tunnels::Settings::load(&config, init_errors_fatal, queued, &devices)?;
    routes.validate_mode(&config, ips, load_regular && !analysis && !queued && !args.dump_features)?;
    let loaders = routes.loaders;
    policy.tunnels = routes;
    keywords::check_strict(&config, args.strict_rule_keywords.as_deref(), &packet_keywords)?;
    let analysis_files = args.engine_analysis.then(|| rules::analysis::Files::open(&config)).transpose()?;
    // Delayed detection can need tenant loaders after the process limit
    // has been applied, even when there is no command socket.
    #[cfg(unix)]
    let command_socket = original.is_some();
    #[cfg(not(unix))]
    let command_socket = false;
    let tenant_pool = (loaders != 0 && !analysis && (delayed || command_socket)).then(||
        rules::RuntimeLoaders::new(loaders, args.strict_rule_keywords.as_deref(), firewall_enabled,
            &packet_keywords).map(std::sync::Arc::new)).transpose()?;
    let load_rules = |reload: bool, active: &[rules::Report]| -> Result<(Vec<rules::Rule>, Vec<rules::Report>)> {
        // -T sets engine.init-failure-fatal at its position on the command
        // line. Reload must still retain the previous generation on error.
        let fatal = reload || init_errors_fatal;
        let strict_thresholds = reload || (args.test && init_errors_fatal);
        let loader = rules::Loader { analysis: analysis_files.as_ref(), firewall: firewall_enabled,
            strict: args.strict_rule_keywords.as_deref(), fatal, strict_thresholds,
            config_test: args.test && !args.engine_analysis, keywords: &packet_keywords };
        let mut reports = vec![rules::Report::default()];
        let mut rules = Vec::new();
        let mut supplied = false;
        if load_regular && (args.test || tunnels::use_default(&config)) {
            let base = features.as_ref().unwrap_or(&config);
            let replacement = args.config.as_deref().filter(|_| reload).map(|path| {
                let fixed = settings.iter().any(|s| s.starts_with("default-rule-path="));
                config::reload(path, &args.include, fixed, base)
            }).transpose()?;
            let vars = replacement.as_ref().unwrap_or(base);
            let mut paths = config::rule_paths(vars, args.rules.clone(), args.extra_rules.clone())?;
            if replacement.is_some() { paths.tenant = Some(0); }
            (rules, reports[0]) = rules::load(&paths, vars, &loader, active)?;
            supplied = paths.supplied();
            if supplied {
                threshold::load(&mut rules, vars, strict_thresholds, paths.tenant)?;
                rules::report_groups(&rules, vars, paths.tenant)?;
            }
        }
        rules::order(&mut rules, &config)?;
        if supplied { rules::analysis::write_groups(&rules, &config)?; }
        // Ordinary rule reloads replace only the default engine. The
        // tenant commands own their paths, including any runtime changes.
        if load_regular && !reload {
            reports[0].stub = !tunnels::use_default(&config);
            let mut groups = std::collections::BTreeMap::new();
            for (group, report) in loader.initial(&config, &initial_tenants, loaders, &reports, tenant_pool.as_deref())? {
                groups.insert(report.id, group);
                reports.push(report);
            }
            reports[1..].reverse();
            for group in groups.into_values() { rules.extend(group); }
        }
        if !reload && rules.iter().any(|r| r.filestore) && !config.iter().any(|(k, v)|
                k.ends_with(".file-store.enabled") && matches!(v.as_str(), "true" | "yes")) {
            config::diagnostic(&config, r#"Warning: detect-filestore: One or more rule(s) depends on the file-store output log which is not enabled. Enable the output "file-store"."#)?;
        }
        Ok((rules, reports))
    };
    let (rules, mut reports) = if delayed {
        (Vec::new(), vec![rules::Report::default()])
    } else { load_rules(false, &[])? };
    if !delayed { policy.tunnels.loaded(&reports); }
    ensure!(!firewall_enabled || args.test || args.engine_analysis || args.read.is_some() || queue.is_some() || packet_ips,
        "firewall hooks require offline replay or inline capture");
    let load_firewall = || firewall_enabled.then(|| {
        let paths = config::firewall_paths(&config, args.firewall_rules_exclusive.clone())?;
        firewall::Firewall::load(&paths, &config, args.engine_analysis, args.strict_rule_keywords.as_deref(),
            &packet_keywords, &hosts)
    }).transpose();
    let load = |active: &[rules::Report]| {
        let (rules, reports) = load_rules(true, active)?;
        let firewall = load_firewall()?;
        output::prepare_rule_magic(&config, rules.iter(), firewall.as_ref())?;
        Ok((rules, reports, firewall))
    };
    let firewall = load_firewall()?;
    if let Some(fw) = &firewall {
        reports[0].loaded += fw.len();
        fw.report(&config, &rules)?;
    }
    if args.dump_features && !args.test {
        if !args.disable_hashing {
            use std::io::Write;
            let mut out = std::io::stdout().lock();
            for feature in [config::JA3, config::JA4] {
                if feature.provided(&config) {
                    report(writeln!(out, "provided feature name: {}", feature.name).map_err(Into::into))?;
                }
            }
        }
        return Ok(());
    }
    let mut plugins = observe::OutputPlugins::open(&modules, &config)?;
    if args.test || args.engine_analysis {
        // Both modes initialize outputs and save state on shutdown,
        // even though no packets are delivered.
        if prepared.is_none() {
            drop(output::Outputs::open(&config, None, &signals, firewall.is_some(),
                output::Origin { ips, ..Default::default() }, Some(&mut plugins), None)?);
        }
        drop(prepared);
        plugins.finish()?;
        rules::save_loaded_datasets(rules.iter(), &reports, args.no_random)?;
        if let Some(fw) = &firewall { fw.save_datasets(args.no_random)?; }
        if let Some(files) = analysis_files {
            rules::analysis::write(files, &rules, &config, firewall.as_ref())?;
        } else {
            rules::log_load(&config, "Notice: suricata: Configuration provided was successfully loaded. Exiting.")?;
        }
        return hosts.report_host(&config);
    }
    // PacketPoolPostRunmodes reserves ten packets for workers and
    // flow shutdown. The reference checks this only on actual startup.
    if policy.max_pending_packets < 10 {
        let message = "'max-pending-packets' setting must be at least 10";
        config::diagnostic(&config, &format!("Error: tmqh-packetpool: {message}"))?;
        return Err(Reported(message.into()).into())
    }
    placement.validate_stack()?;
    let get = |key: &str| config.get(key).map(String::as_str);
    let filter = get("bpf-filter").filter(|s| !s.is_empty());
    if standalone { signals.install()?; }
    let capture_mode = if queued { "UNIX_SOCKET" } else if args.capture_plugin.is_some() { "PLUGIN" }
        else if args.erf_in.is_some() { "ERF_FILE" } else if args.read.is_some() { "PCAP_FILE" }
        else if queue.is_some() { "NFQ" } else if xdp { "AF_XDP_DEV" }
        else if packet_backend { "AF_PACKET_DEV" } else { "PCAP_DEV" };
    // Only a configuration lookup interprets "auto" and the legacy
    // spelling. An explicit --runmode names a registration literally.
    let mode = match get("runmode") {
        Some("worker") if legacy_worker => {
            config::diagnostic(&config, RENAMED)?;
            "workers"
        }
        Some(value) if args.runmode.is_some() || value != "auto" => value,
        _ if packet_backend => "workers",
        _ if host.is_some() || args.capture_plugin.is_some() => "single",
        _ => "autofp",
    };
    if host.is_some() || args.capture_plugin.is_some() {
        ensure!(matches!(mode, "single" | "workers" | "autofp"), "unknown runmode {mode}");
    } else if !inventory::supports_runmode(capture_mode, mode) {
        return config::fatal(&config, "runmodes", &format!(
            "The custom type \"{mode}\" doesn't exist for this runmode type \"{capture_mode}\".  Please use --list-runmodes to see available custom types for this runmode"))
    }
    let pcap_buffer = get("pcap.buffer-size").and_then(config::integer)
        .and_then(|n| i32::try_from(n).ok()).filter(|&n| n > 0);
    let pcap_devices = || source::PacketDevice::select(live_names, &config, packet_backend, pcap_buffer);
    #[cfg(target_os = "linux")]
    let devices = if xdp {
        source::PacketDevice::select_xdp(live_names, &config, mode == "single")?
    } else { pcap_devices()? };
    #[cfg(not(target_os = "linux"))]
    let devices = pcap_devices()?;
    let offline = host.is_none() && devices.is_empty() && queue.is_none() && args.capture_plugin.is_none();
    let check = if offline && args.erf_in.is_none() { get("pcap-file.checksum-checks") } else { None };
    let track_device = !packet_ips && !matches!(get("livedev.use-for-tracking"), Some("no" | "false" | "off" | "0"));
    let verify = config::flag(&config, "stream.checksum-validation", true) &&
        check.and_then(config::boolean) != Some(false);
    // -k and stream.checksum-validation affect stream admission. Capture
    // checksum suppression also makes checksum signatures assume validity.
    policy.ignore_checksums = check.and_then(config::boolean) == Some(false);
    // The reader reports auto mode even when the stream validator is
    // disabled. In that case it cannot observe any bad TCP segments.
    let sampling = offline && args.erf_in.is_none() && matches!(check, None | Some("auto"));
    policy.sample_checksums = sampling;
    #[cfg(unix)]
    if daemonized {
        std::env::set_current_dir(get("daemon-directory").unwrap_or("/"))
            .context("changing daemon directory")?;
    }
    let _pid = if let Some(path) = args.pidfile {
        ensure!(standalone, "pidfile requires the standalone command");
        Some(pidfile::PidFile::create(&path)?)
    } else { None };
    let mut control = control::Control {
        delayed: None, keywords: &packet_keywords,
        no_random: args.no_random, runmode: "single", last_reload: (!delayed).then(chrono::Utc::now),
        #[cfg(unix)]
        server: None,
        #[cfg(unix)]
        readiness,
        rules: rules::Compiled::with_hosts(rules, args.qa_skip_prefilter, hosts.clone()),
        hosts: hosts.clone(), firewall: firewall.map(std::sync::Arc::new), reports: reports.into(), load: &load, signals,
    };
    #[cfg(unix)]
    if let Some(original) = original {
        ensure!(standalone, "control socket requires standalone mode");
        let name = get("unix-command.filename");
        let bind = socket::path(name).and_then(|path| {
            let tenants = socket::Tenants::new(&config, &policy.tunnels, tenant_pool.clone())?;
            socket::Server::bind(&path, original, capture_mode, match queue {
                Some(ids) => ids.iter().map(|id| format!("NFQ#{id}")).collect(),
                None => devices.iter().map(|d| d.name.to_owned()).collect(),
            }, &policy, tenants, args.rules.is_some() || args.extra_rules.is_some())
        });
        match bind {
            Ok(server) => control.server = Some(server),
            Err(e) if queued => return Err(e),
            Err(e) => eprintln!("Warning: unix-manager: unable to open command socket: {e:#}"),
        }
        if queued {
            return socket::run(&mut control, &config, verify, policy, &modules, plugins, &mut placement);
        }
    }
    let mut iface = devices.first().filter(|_| devices.len() == 1).map(|d| d.name.to_owned());
    // The main thread owns device settings across all capture readers.
    // Drop them after the readers, also on a subsequent startup error.
    #[cfg(target_os = "linux")]
    let _offloads;
    let (capture, source_id) = if let Some(mut worker) = host {
        ensure!(filter.is_none(), "apply BPF filters in the host before submitting packets");
        if worker.interfaces.len() == 1 { iface = Some(worker.interfaces[0].name.to_string()); }
        worker.configure(track_device);
        (source::Source::Host(Box::new(worker)), None)
    } else if let Some(name) = &args.capture_plugin {
        ensure!(filter.is_none(), "capture plugins do not support engine BPF filters");
        let params = args.capture_plugin_args.as_deref().unwrap_or_default();
        let source = modules.iter().find_map(|module| module.capture(name, params))
            .context("no capture plugin accepted the requested name and arguments")?;
        (source::Source::Plugin(source), None)
    } else if let Some(path) = &args.erf_in {
        source::Source::erf(path, &config)?
    } else if let Some(capture) = file {
        (capture, None)
    } else if let Some(path) = args.read {
        input_files::Files::open(&path, filter, &config)?
    } else if let Some(ids) = queue {
        ensure!(standalone && filter.is_none(), "NFQUEUE requires standalone operation without BPF");
        (source::Source::queues(ids, &config, mode, policy.max_pending_packets)?, None)
    } else {
        ensure!(standalone, "live capture requires the standalone command");
        #[cfg(target_os = "linux")]
        { _offloads = source::offload::configure(&devices, &config)?; }
        (source::Source::live(&devices, mode, track_device)?, None)
    };
    let mut output = match prepared {
        Some(output) => output,
        None => output::Outputs::open(&config, source_id, &control.signals, control.firewall.is_some(),
            output::Origin { ips, live: capture.live_source(), omit_pcap_count: capture.live_source() || args.erf_in.is_some(),
                iface, ..Default::default() },
            Some(&mut plugins), None)?,
    };
    output.prepare_magic(&config, &control)?;
    #[cfg(unix)]
    if let Some(server) = &mut control.server { server.attach(&output)?; }
    let empty_file = matches!(&capture, source::Source::Empty(_)) ||
        matches!(&capture, source::Source::Files(files) if files.empty_input());
    // A single-mode file reader cannot start without an initial packet.
    // AutoFP can finish normally, reporting zero accepted packets.
    if empty_file && mode == "single" {
        // The reference publishes initialized counters while waiting
        // for the reader. Publish a zero-packet snapshot before the
        // same failure exit, without waiting for a startup timeout.
        driver::process(capture, &mut control, verify, policy, &mut output, None)?;
        drop(output);
        plugins.finish()?;
        anyhow::bail!("pcap file reader thread failed to initialize")
    }
    // Without recursion tracking, a tunnel child can share state with
    // an unrelated carrier's child or a directly captured packet.
    let parallel = policy.recursion && workers::eligible(&output);
    let plan = match (mode, &capture) {
        // A packet socket can own state when the kernel distributes
        // each tracked tuple to just one reader. If multiple interfaces
        // share flow keys, dispatch all observations to a common owner.
        ("workers", source::Source::Readers(readers)) if parallel &&
                (queue.is_none() || readers.len() <= policy.slots()) => {
            let separate = queue.is_some() || track_device || devices.len() == 1;
            let direct = readers.len() <= policy.slots() && separate &&
                (packet_backend || devices.iter().all(|d| d.threads == 1));
            Some(if direct { workers::Plan::Sockets }
                else { workers::Plan::Shared(readers.len().min(policy.slots())) })
        }
        ("workers", source::Source::Empty(_) | source::Source::Classic(_) | source::Source::Offline(_) |
            source::Source::Erf(_) | source::Source::Files(_)) => anyhow::bail!("workers require live capture"),
        ("autofp", source::Source::Empty(_) | source::Source::Classic(_) | source::Source::Offline(_) |
            source::Source::Erf(_) | source::Source::Files(_) | source::Source::Readers(..)) if parallel =>
            Some(workers::Plan::Dispatch(workers::count(&policy, &placement))),
        _ => None,
    };
    if mode == "autofp" && plan.is_none() && !capture.live_source() {
        policy.replay_queues = workers::count(&policy, &placement);
    }
    // A library call must leave its caller's scheduling policy alone.
    // The coordinator binds after spawning so workers do not inherit its nice level.
    if standalone {
        let interface = devices.first().filter(|_| devices.len() == 1).map(|d| d.name);
        match &plan {
            Some(workers::Plan::Dispatch(_)) =>
                placement.coordinator = placement.assign(affinity::RECEIVE, interface),
            Some(_) => placement.coordinator = placement.assign(affinity::MANAGEMENT, None),
            None => {
                let device = if mode == "workers" { interface } else { None };
                if let Some(binding) = placement.assign(affinity::WORKER, device) { binding.apply(); }
            }
        }
    }
    let queues = match &plan {
        Some(workers::Plan::Dispatch(n)) => {
            rules::log_load(&config, &format!("Config: tmqh-flow: AutoFP mode using \"{}\" flow load balancer",
                policy.scheduler.name()))?;
            Some(*n)
        }
        _ => None,
    };
    let maintenance = output::Maintenance::start(&config, &mut placement, output.needs_counters())?;
    let (managers, recyclers) = output.attach_maintenance(&mut policy, maintenance, plan.as_ref())?;
    let heartbeat = output.heartbeat();
    heartbeat.start(&config)?;
    if let Some(path) = &replay {
        if single_file && !empty_file {
            logging::reader(&config, &format!("Info: pcap: Starting file run for {}", input_files::name(path)))?;
        }
    }
    if replay.is_some() || capture.live_source() {
        let readers = match &capture {
            source::Source::Readers(readers) => readers.len(),
            _ => 1,
        };
        let threads = match &plan {
            Some(workers::Plan::Dispatch(n)) => format!("RX: {readers} W: {n}"),
            Some(workers::Plan::Shared(n)) => format!("W: {n}"),
            Some(workers::Plan::Sockets) => format!("W: {readers}"),
            None => "W: 1".to_owned(),
        };
        let notice = format!("Notice: threads: Threads created -> {threads} FM: {managers} FR: {recyclers}   Engine started.");
        if capture.live_source() {
            // Live clients use this notice to start sending traffic.
            // Only the coordinator publishes it after worker startup.
            control.signals.startup_notice = Some(notice);
        } else {
            rules::log_load(&config, &notice)?;
        }
    }
    let started = std::time::Instant::now();
    let (counts, control) = std::thread::scope(|scope| -> Result<_> {
        // Keep the activation sender inside the scope. Early setup failures
        // drop it before joining the loader, even before capture is ready.
        let mut control = control;
        if delayed {
            control.delayed = Some(control::delayed::Pending::launch(scope, &config,
                args.qa_skip_prefilter, control.hosts.clone(), || {
                    let (rules, reports) = load_rules(false, &[])?;
                    output::prepare_rule_magic(&config, rules.iter(), None)?;
                    Ok((rules, reports))
                })?);
        }
        let counts = if let Some(plan) = plan {
            workers::run(capture, &mut control, verify, policy, &mut output, plan, placement)?
        } else {
            if matches!(mode, "autofp" | "workers") { eprintln!("Using single worker for ordered processing"); }
            driver::process(capture, &mut control, verify, policy, &mut output, None)?
        };
        control.delayed = None;
        Ok((counts, control))
    })?;
    if let Some(path) = &replay {
        if let Some(error) = &counts.pcap_error {
            input_files::read_error(&config, path, error)?;
        } else if single_file && !empty_file && !control.signals.stop.load(std::sync::atomic::Ordering::Relaxed) {
            input_files::end(&config, path)?;
        }
        if sampling && counts.packets < input_files::CHECKSUM_SAMPLE {
            if let Some(message) = input_files::checksum_diagnostic(counts.packets, counts.checksum_failures) {
                logging::reader(&config, &message)?;
            }
        }
        rules::log_load(&config, &format!("Notice: suricata: Signal Received.  Stopping engine.\n\
            Info: suricata: time elapsed {:.3}s", started.elapsed().as_secs_f64()))?;
    }
    output.report_recyclers(&config)?;
    drop(output);
    heartbeat.shutdown(Some(&config))?;
    if replay.is_some() {
        let files = if single_file { u64::from(counts.pcap_error.is_none()) } else { counts.pcap_files };
        let suffix = if files == 1 { "" } else { "s" };
        if !empty_file {
            logging::reader(&config, &format!("Notice: pcap: read {files} file{suffix}, {} packets, {} bytes",
                counts.packets, counts.bytes))?;
        }
    }
    if let Some(n) = queues {
        rules::log_load(&config, &format!("Perf: tmqh-flow: AutoFP - Total flow handler queues - {n}"))?;
    }
    counts.thresholds.report(&config)?;
    if stats::summary_enabled(&config) {
        rules::log_load(&config, &format!("Info: counters: Alerts: {}", counts.alerts))?;
    }
    control.hosts.report(&config)?;
    plugins.finish()?;
    Ok(())
}
