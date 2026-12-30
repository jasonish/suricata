//! CLI inventories for the features implemented by this build.
use crate::{config::{transports, ParserMode}, firewall, Cli};
use std::collections::BTreeMap;
use std::io::{self, Write};

pub(crate) const APPS: &[&str] = &["http", "ftp", "smtp", "tls", "ssh", "imap", "smb", "dcerpc", "dns", "modbus", "enip", "dnp3", "nfs", "ntp",
    "ftp-data", "tftp", "ike", "krb5", "quic", "dhcp", "sip", "rfb", "mqtt", "pgsql", "telnet", "websocket", "ldap", "doh2", "template", "rdp", "http2", "bittorrent-dht", "pop3", "mdns", "llmnr", "snmp"];
pub(crate) const PACKET: &[&str] = &["tcp", "tcp-pkt", "tcp-stream", "udp", "icmpv4",
    "icmpv6", "icmp", "igmp", "sctp", "ipv4", "ip4", "ipv6", "ip6", "ip", "pkthdr", "ether", "arp"];

pub fn reserved(name: &str) -> bool {
    APPS.contains(&name) || PACKET.contains(&name) ||
        matches!(name, "alert" | "stats" | "flow" | "drop" | "anomaly" | "fileinfo" | "event_type" |
            "frame" | "timestamp" | "tx_id" | "flow_id" | "app_proto" | "src_ip" | "dest_ip" |
            "src_port" | "dest_port" | "proto" | "packet" | "metadata" | "payload" | "ethernet" |
            "http1" | "ikev2" | "unknown" | "failed")
}

// Registration order follows the application protocol IDs. TCP has a
// stream frame in addition to a parser's message frames. A dual-transport
// parser shares the message names between UDP and TCP.
pub(crate) fn frame_protocol(name: &str) -> Option<&'static str> {
    APPS.iter().copied().find(|&s| s == name && !frame_types(s).is_empty())
}

pub(crate) fn frame_types(app: &str) -> &'static [&'static str] {
    match app {
        "http" => &["stream", "request", "response"],
        "smtp" => &["stream", "command_line", "data", "response_line"],
        "tls" => crate::tls::frames::TYPES,
        "ssh" => &["stream", "record.hdr", "record.data", "record.pdu"],
        // A TCP-qualified rule can select the built-in stream even
        // when the parser has no named frames in the CLI inventory.
        "krb5" | "modbus" | "pgsql" | "rdp" | "ftp" | "ftp-data" | "pop3" | "template" |
        "dnp3" | "ntp" | "tftp" | "ike" | "quic" | "dhcp" | "snmp" | "bittorrent-dht" => &["stream"],
        "imap" | "dns" | "ldap" | "rfb" | "llmnr" | "mdns" => &["stream", "pdu"],
        "smb" => crate::smb::frames::TYPES,
        "dcerpc" => &["stream", "pdu", "hdr", "data"],
        "enip" => &["stream", "hdr", "data", "pdu", "cip", "enip.item"],
        "nfs" => crate::nfs::frames::TYPES,
        "sip" => &["stream", "pdu", "request.line", "response.line", "request.headers",
            "response.headers", "request.body", "response.body"],
        "mqtt" => &["stream", "pdu", "header", "data"],
        "telnet" => &["stream", "pdu", "ctl", "data"],
        "websocket" => &["stream", "header", "pdu", "data"],
        "http2" | "doh2" => &["stream", "hdr", "data", "pdu"],
        _ => &[],
    }
}

/// Resolve transaction progress using the same names as the CLI and firewall.
/// Start and completion aliases bracket the parser's named phases. SSH's
/// registered completion sentinel is past the final attainable session state.
pub(crate) fn hook_index(name: &str, phase: &str) -> Option<(usize, usize)> {
    if !APPS.contains(&name) || matches!(name, "http" | "http2" | "doh2") { return None }
    for dir in 0..2 {
        let fields: &[&str] = match name {
            "smtp" => &firewall::SMTP[dir],
            "tls" => &firewall::TLS[dir],
            "ssh" => &firewall::SSH[dir],
            "imap" => &firewall::IMAP[dir],
            _ => &firewall::H2_GLOBAL[dir],
        };
        if let Some(index) = fields.iter().position(|&s| s == phase) { return Some((dir, index)) }
        let [start, end] = firewall::H2_GLOBAL[dir];
        if phase == start { return Some((dir, 0)) }
        if phase == end { return Some((dir, fields.len() - usize::from(name != "ssh"))) }
    }
    None
}

fn named_hooks(name: &str, dir: usize) -> &'static [&'static str] {
    match name {
        "tls" => &firewall::TLS[dir],
        "ssh" => &firewall::SSH[dir],
        "imap" => &firewall::IMAP[dir][..1],
        "smtp" => &firewall::SMTP[dir][1..2],
        "http1" => &firewall::HTTP[dir][1..5],
        _ => &[],
    }
}

// The reference allocates inspection lists for transaction hooks before
// registering sticky buffers. Built-in protocols keep four generic hooks
// even with detection disabled. Only additional progress states disappear.
pub(crate) fn omitted_hook_lists(config: &BTreeMap<String, String>) -> usize {
    let tcp = |name| registered(config, name).map_or(ParserMode::Parse, |modes| modes[1]);
    let mut omitted = 0;
    for name in ["http", "smtp", "imap", "tls", "ssh"] {
        if tcp(name) == ParserMode::Parse { continue }
        let app = if name == "http" { "http1" } else { name };
        omitted += named_hooks(app, 0).len() + named_hooks(app, 1).len();
    }
    // HTTP/2 and DoH2 normally each have stream and global hooks. If
    // sub-states are configured but the parser is off, neither sub-state
    // has names. With the whole detector off both revert to generic hooks.
    let global = firewall::H2_GLOBAL.iter().map(|side| side.len()).sum::<usize>();
    let stream = firewall::H2_STREAM.iter().map(|side| side.len()).sum::<usize>();
    omitted + match tcp("http2") {
        ParserMode::Disabled => 2 * stream,
        ParserMode::Detect => 2 * (global + stream),
        ParserMode::Parse if tcp("doh2") != ParserMode::Parse => global + stream,
        ParserMode::Parse => 0,
    }
}

fn hooks(out: &mut impl Write, name: &str, parse: bool) -> io::Result<()> {
    if matches!(name, "http2" | "doh2") {
        if !parse { return Ok(()) }
        for fields in firewall::H2_STREAM {
            for field in fields { writeln!(out, "{name}:stream:{field}")?; }
        }
        for fields in firewall::H2_GLOBAL {
            for field in fields { writeln!(out, "{name}:global:{field}")?; }
        }
        return Ok(())
    }
    for dir in 0..2 {
        let [start, end] = firewall::H2_GLOBAL[dir];
        let fields = if parse { named_hooks(name, dir) } else { &[] };
        writeln!(out, "{name}:{start}")?;
        for field in fields { writeln!(out, "{name}:{field}")?; }
        writeln!(out, "{name}:{end}")?;
    }
    Ok(())
}

pub(crate) fn registered(config: &BTreeMap<String, String>, app: &str) -> anyhow::Result<[ParserMode; 2]> {
    let mut modes = transports(config, if app == "ftp-data" { "ftp" } else { app })?;
    if app == "doh2" {
        let carrier = transports(config, "http2")?[1];
        if carrier != ParserMode::Parse && modes[1].enabled() { modes[1] = carrier; }
    }
    Ok(modes)
}

pub fn show(args: &Cli, config: &BTreeMap<String, String>) -> anyhow::Result<()> {
    let mut out = io::stdout().lock();
    if args.list_runmodes {
        runmodes(&mut out)?;
        return Ok(())
    }
    let title = if args.list_app_layer_frames { "App Layer Frames" }
        else if args.list_app_layer_hooks { "App Layer Hooks" }
        else if args.list_rule_protos { "Rule Protocols" }
        else { "App Layer Protocols" };
    writeln!(out, "=========Supported {title}=========")?;
    let rules = args.list_rule_protos && !(args.list_app_layer_frames || args.list_app_layer_hooks);
    if rules { for name in PACKET { writeln!(out, "{name}")?; } }
    for &app in APPS {
        let modes = registered(config, app)?;
        let name = if app == "http" { "http1" } else { app };
        let enabled = modes.iter().any(|m| m.enabled());
        if rules && app == "http" && (enabled || registered(config, "http2")?[1].enabled()) {
            writeln!(out, "http")?;
        }
        if !enabled { continue }
        if args.list_app_layer_frames {
            // The TCP stream selector also works for parsers without
            // named child frames. The inventory only walks registrations
            // that provide a frame-name callback.
            if frame_types(app) == ["stream"] { continue }
            for (dir, transport) in [(1, "tcp"), (0, "udp")] {
                // Connectionless DCE/RPC does not register message frames.
                if modes[dir] != ParserMode::Parse || (app == "dcerpc" && dir == 0) { continue }
                for &frame in frame_types(app) {
                    if dir == 0 && frame == "stream" { continue }
                    writeln!(out, "{transport}: {name}.{frame}")?;
                }
            }
        } else if args.list_app_layer_hooks {
            hooks(&mut out, name, modes.contains(&ParserMode::Parse))?;
        } else {
            writeln!(out, "{}", if rules { name } else { app })?;
        }
    }
    if !args.list_app_layer_frames {
        for name in crate::template::names(config) {
            if args.list_app_layer_hooks { hooks(&mut out, name, true)?; }
            else { writeln!(out, "{name}")?; }
        }
    }
    Ok(())
}

// RunModeListRunmodes prints the registration table. NFLOG, IPFW
// and DAG register their names even in a build without those backends.
// Use --build-info to check which capture libraries are available.
fn runmodes(out: &mut impl Write) -> io::Result<()> {
    let line = format!("|{}", "-".repeat(88));
    let divider = format!("|{:19}{}", "", "-".repeat(69));
    writeln!(out, "------------------------------------- Runmodes ------------------------------------------")?;
    writeln!(out, "| RunMode Type      | Custom Mode       | Description ")?;
    writeln!(out, "{line}")?;
    for &(name, modes) in RUNMODES {
        for (index, (mode, description)) in modes.iter().enumerate() {
            if index != 0 { writeln!(out, "{divider}")?; }
            let label = if index == 0 { name } else { "" };
            writeln!(out, "| {label:<17} | {mode:<17} | {description:<27} ")?;
        }
        writeln!(out, "{line}")?;
    }
    Ok(())
}

// Dispatch and --list-runmodes must agree on the modes of each backend.
type RunModeGroup = (&'static str, &'static [(&'static str, &'static str)]);

pub(crate) fn supports_runmode(backend: &str, mode: &str) -> bool {
    RUNMODES.iter().any(|&(name, modes)|
        name == backend && modes.iter().any(|&(registered, _)| registered == mode))
}

const RUNMODES: &[RunModeGroup] = &[
    ("PCAP_DEV", &[
        ("single", "Single threaded pcap live mode"),
        ("autofp", "Multi-threaded pcap live mode. Packets from each flow are assigned to a consistent detection thread"),
        ("workers", "Workers pcap live mode, each thread does all tasks from acquisition to logging"),
    ]),
    ("PCAP_FILE", &[
        ("single", "Single threaded pcap file mode"),
        ("autofp", "Multi-threaded pcap file mode. Packets from each flow are assigned to a consistent detection thread"),
    ]),
    ("NFQ", &[
        ("autofp", "Multi threaded NFQ IPS mode with respect to flow"),
        ("workers", "Multi queue NFQ IPS mode with one thread per queue"),
    ]),
    ("NFLOG", &[
        ("autofp", "Multi threaded nflog mode"),
        ("single", "Single threaded nflog mode"),
        ("workers", "Workers nflog mode"),
    ]),
    ("IPFW", &[
        ("autofp", "Multi threaded IPFW IPS mode with respect to flow"),
        ("workers", "Multi queue IPFW IPS mode with one thread per queue"),
    ]),
    ("ERF_FILE", &[
        ("single", "Single threaded ERF file mode"),
        ("autofp", "Multi threaded ERF file mode.  Packets from each flow are assigned to a single detect thread"),
    ]),
    ("ERF_DAG", &[
        ("autofp", "Multi threaded DAG mode.  Packets from each flow are assigned to a single detect thread, unlike \"dag_auto\" where packets from the same flow can be processed by any detect thread"),
        ("single", "Singled threaded DAG mode"),
        ("workers", "Workers DAG mode, each thread does all  tasks from acquisition to logging"),
    ]),
    ("AF_PACKET_DEV", &[
        ("single", "Single threaded af-packet mode"),
        ("workers", "Workers af-packet mode, each thread does all tasks from acquisition to logging"),
        ("autofp", "Multi socket AF_PACKET mode.  Packets from each flow are assigned to a single detect thread."),
    ]),
    ("AF_XDP_DEV", &[
        ("single", "Single threaded af-xdp mode"),
        ("workers", "Workers af-xdp mode, each thread does all tasks from acquisition to logging"),
    ]),
    ("NETMAP(DISABLED)", &[
        ("single", "Single threaded netmap mode"),
        ("workers", "Workers netmap mode, each thread does all tasks from acquisition to logging"),
        ("autofp", "Multi-threaded netmap mode.  Packets from each flow are assigned to a single detect thread."),
    ]),
    ("DPDK(DISABLED)", &[("workers", "Workers DPDK mode, each thread does all tasks from acquisition to logging")]),
    ("UNIX_SOCKET", &[("single", "Unix socket mode"), ("autofp", "Unix socket mode")]),
    ("WINDIVERT(DISABLED)", &[("autofp", "Multi-threaded WinDivert IPS mode load-balanced by flow")]),
];
