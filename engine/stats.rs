use crate::decode::Protocol;
use crate::driver::{Alert, Sink, Stats};
use crate::flow::Flow;
use anyhow::{ensure, Result};
use chrono::{DateTime, Local, Utc};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::time::{Duration, Instant};

pub(crate) mod flows;

type Config = BTreeMap<String, String>;

#[derive(Clone, Copy, Debug, Default, PartialEq, serde::Serialize)]
pub(crate) struct Allocation {
    pub(crate) memuse: u64,
    pub(crate) memcap: u64,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Capture {
    pub packet: bool,
    pub xdp_empty: Option<u64>,
    pub name: Option<std::sync::Arc<str>>,
    pub packets: u64,
    pub number: usize,
    pub poll: Poll,
    pub received: u64,
    pub dropped: u64,
    pub if_dropped: u64,
    pub send_errors: u64,
    pub errors: u64,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Poll {
    pub calls: u64,
    pub signal: u64,
    pub timeouts: u64,
    pub data: u64,
    pub errors: u64,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Device {
    pub invalid: u64,
    pub bypassed: u64,
}

impl Capture {
    pub fn update(&mut self, stat: pcap::Stat) {
        // libpcap exposes cumulative unsigned 32-bit counters per handle.
        // Extend each source first, before summing across the fanout group.
        fn extend(value: &mut u64, sample: u32) {
            *value = value.wrapping_add(u64::from(sample.wrapping_sub(*value as u32)));
        }
        extend(&mut self.received, stat.received);
        extend(&mut self.dropped, stat.dropped);
        extend(&mut self.if_dropped, stat.if_dropped);
    }

    fn values(sources: &[Self]) -> Value {
        if sources.first().is_some_and(|c| c.xdp_empty.is_some()) {
            return json!({
                "afxdp_packets": sources.iter().map(|s| s.packets).sum::<u64>(),
                "kernel_drops": sources.iter().map(|s| s.dropped).sum::<u64>(),
                "afxdp": {
                    "poll": sources.iter().map(|s| s.poll.calls).sum::<u64>(),
                    "poll_timeout": sources.iter().map(|s| s.poll.timeouts).sum::<u64>(),
                    "poll_failed": sources.iter().map(|s| s.poll.errors + s.poll.signal).sum::<u64>(),
                    "empty_reads": sources.iter().filter_map(|s| s.xdp_empty).sum::<u64>(),
                    "failed_reads": sources.iter().map(|s| s.errors).sum::<u64>(),
                    "acquire_pkt_failed": 0,
                }
            })
        }
        let mut totals = json!({
            "kernel_packets": sources.iter().map(|s| s.received).sum::<u64>(),
            "kernel_drops": sources.iter().map(|s| s.dropped).sum::<u64>(),
        });
        if sources.first().is_some_and(|c| c.packet) {
            totals["errors"] = json!(sources.iter().map(|s| s.errors).sum::<u64>());
            totals["afpacket"] = json!({
                "busy_loop_avg": 0,
                "polls": sources.iter().map(|s| s.poll.calls).sum::<u64>(),
                "poll_signal": sources.iter().map(|s| s.poll.signal).sum::<u64>(),
                "poll_timeout": sources.iter().map(|s| s.poll.timeouts).sum::<u64>(),
                "poll_data": sources.iter().map(|s| s.poll.data).sum::<u64>(),
                "poll_errors": sources.iter().map(|s| s.poll.errors).sum::<u64>(),
                "send_errors": sources.iter().map(|s| s.send_errors).sum::<u64>(),
            });
        } else {
            totals["kernel_ifdrops"] = json!(sources.iter().map(|s| s.if_dropped).sum::<u64>());
        }
        totals
    }
}

// Count allocations, including flows that are still active when sampled.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct Flows {
    tcp: u64,
    udp: u64,
    icmpv4: u64,
    icmpv6: u64,
}

impl Flows {
    pub fn add(&mut self, protocol: Protocol) {
        match protocol {
            Protocol::Tcp => self.tcp += 1,
            Protocol::Udp => self.udp += 1,
            Protocol::Icmp => self.icmpv4 += 1,
            Protocol::Icmp6 => self.icmpv6 += 1,
            _ => {}
        }
    }

    pub fn merge(&mut self, other: Self) {
        self.tcp += other.tcp;
        self.udp += other.udp;
        self.icmpv4 += other.icmpv4;
        self.icmpv6 += other.icmpv6;
    }
}

fn boolean(value: Option<&str>) -> Option<bool> {
    value.and_then(crate::config::boolean)
}

// Older configurations put the interval and enable flag on the first
// stats.log instance. A global stats section takes precedence as a whole.
fn global(config: &Config) -> String {
    if !config.keys().any(|k| k == "stats" || k.starts_with("stats.")) {
        if let Some(index) = config.iter().filter(|(_, v)| *v == "stats")
                .filter_map(|(k, _)| k.strip_prefix("outputs.")?.parse::<usize>().ok()).min() {
            return format!("outputs.{index}.stats")
        }
    }
    "stats".to_string()
}

pub(crate) fn startup(config: &Config) -> Result<()> {
    let prefix = global(config);
    if boolean(config.get(&format!("{prefix}.enabled")).map(String::as_str)) == Some(false) {
        return Ok(())
    }
    if prefix != "stats" {
        crate::logging::write(config, "Warning: counters: global stats config is missing. Stats enabled through legacy stats.log. See https://docs.suricata.io/en/latest/configuration/suricata-yaml.html#stats")?;
    }
    if let Some(value) = config.get(&format!("{prefix}.interval")).filter(|s| s.parse::<u32>().is_err()) {
        crate::logging::write(config, &format!("Warning: counters: Invalid value for interval: \"{value}\". Resetting to 8."))?;
    }
    Ok(())
}

pub(crate) fn interval(config: &Config) -> Option<Duration> {
    let prefix = global(config);
    let get = |key: &str| config.get(&format!("{prefix}.{key}")).map(String::as_str);
    if boolean(get("enabled")) == Some(false) { return None }
    let seconds = get("interval").and_then(|value| value.parse::<u32>().ok()).unwrap_or(8);
    Some(Duration::from_secs(u64::from(seconds.max(1))))
}

fn eve_prefix(config: &Config, types: &str) -> Option<String> {
    config.iter().find_map(|(k, v)| {
        let rest = k.strip_prefix(types)?;
        let index = rest.split('.').next()?;
        if (rest == index && v == "stats") || rest.split('.').nth(1) == Some("stats") {
            Some(format!("{types}{index}.stats"))
        } else { None }
    })
}

pub(crate) fn summary_enabled(config: &Config) -> bool {
    boolean(config.get(&format!("{}.enabled", global(config))).map(String::as_str)) != Some(false) &&
        !missing_logger(config)
}

pub(crate) fn missing_logger(config: &Config) -> bool {
    let enabled = |prefix: &str| boolean(config.get(&format!("{prefix}.enabled")).map(String::as_str));
    if enabled(&global(config)) == Some(false) || enabled("unix-command") == Some(true) { return false }
    !config.iter().any(|(key, kind)| {
        if !key.strip_prefix("outputs.").is_some_and(|s| s.parse::<usize>().is_ok()) { return false }
        let prefix = format!("{key}.{kind}");
        match kind.as_str() {
            "stats" => enabled(&prefix) == Some(true),
            "eve-log" if enabled(&prefix) != Some(false) =>
                eve_prefix(config, &format!("{prefix}.types.")).is_some_and(|p| enabled(&p) != Some(false)),
            _ => false,
        }
    })
}

fn validate(config: &Config, prefix: &str) -> Result<bool> {
    let option = |k: &str| boolean(config.get(&format!("{prefix}.{k}")).map(String::as_str));
    let threads = option("threads");
    ensure!(option("totals") != Some(false) || threads != Some(false),
        "Cannot disable both totals and threads in stats logging");
    Ok(threads == Some(true))
}

fn decoder_events(config: &Config, section: &str) -> bool {
    // SCConfGetChildValueBool keeps the default only for an absent
    // or null value. An unrecognized scalar is false.
    config.get(&format!("{section}.decoder-events")).is_none_or(|v| crate::config::boolean(v) == Some(true))
}

pub(crate) fn validate_eve(config: &Config, types: &str, enabled: bool) -> Result<bool> {
    let Some(prefix) = eve_prefix(config, types) else { return Ok(false) };
    if boolean(config.get(&format!("{prefix}.enabled")).map(String::as_str)) == Some(false) {
        return Ok(false)
    }
    ensure!(enabled, "eve.stats: stats are disabled globally: set stats.enabled to true");
    if config.get("stats.decoder-events-prefix").is_some_and(|s| s == "decoder") &&
            decoder_events(config, &global(config)) {
        crate::logging::write(config, "Warning: output-json-stats: eve.stats will not display all decoder events correctly. See ticket #2225. Set a prefix in stats.decoder-events-prefix.")?;
    }
    validate(config, &prefix)
}

// Stats intervals use elapsed wall time even during offline processing.
// A capture timestamp jump should not cause a burst of periodic reports.
pub(crate) struct Schedule {
    interval: Option<Duration>,
    last: Instant,
}

impl Schedule {
    pub fn new(output: &impl Sink) -> Self {
        Self { interval: output.stats_interval(), last: Instant::now() }
    }

    pub fn due(&mut self) -> bool {
        let Some(interval) = self.interval else { return false };
        let now = Instant::now();
        if now.duration_since(self.last) < interval { return false }
        self.last = now;
        true
    }
}

pub(crate) struct Format {
    pub enabled: bool,
    totals: bool,
    threads: bool,
    omit_zero_stats: bool,
    deltas: bool,
    previous: Value,
    detection: bool,
    decoder_events: bool,
    event_prefix: String,
    stream_events: bool,
    protocols: Vec<(String, bool, crate::config::ParserMode)>,
    shared_counters: Vec<&'static str>,
    per_proto_errors: bool,
    file_store: bool,
    nfqueue: bool,
    started: Instant,
}

// Register every action valid in this mode, including zero-valued
// counters. The destination's null-values setting applies afterwards.
fn policy_counters(ips: bool, policy: crate::flow::ParserPolicy, hits: u64) -> Value {
    let mut counters = json!({"pass_packet":0, "pass_flow":0, "bypass":0});
    if ips {
        counters["drop_packet"] = json!(0);
        counters["drop_flow"] = json!(0);
    }
    counters["reject"] = json!(0);
    counters["reject_both"] = json!(0);
    if let Some(value) = counters.get_mut(policy.name()) { *value = json!(hits); }
    counters
}

impl Format {
    #[cfg(unix)]
    pub fn socket(config: &Config) -> Self {
        let mut format = Self::new(config, "", true);
        format.threads = true;
        format
    }

    pub fn eve(config: &Config, types: &str) -> Self {
        let prefix = eve_prefix(config, types).unwrap_or_default();
        Self::new(config, &prefix, true)
    }

    fn new(config: &Config, prefix: &str, eve: bool) -> Self {
        let section = global(config);
        let value = |k: &str| config.get(k).map(String::as_str);
        let flag = |name: &str| boolean(value(&format!("{prefix}.{name}")));
        let setting = |name: &str| boolean(value(&format!("{section}.{name}")));
        Self {
            enabled: setting("enabled") != Some(false) && flag("enabled") != Some(false),
            totals: flag("totals") != Some(false),
            threads: flag("threads") == Some(true),
            omit_zero_stats: !flag("null-values").unwrap_or(eve),
            deltas: eve && flag("deltas") == Some(true),
            previous: Value::Null,
            detection: value("engine.disable-detection") != Some("yes"),
            decoder_events: decoder_events(config, &section),
            // A quoted empty string or --set key= names the empty
            // object key. Missing and YAML null use the default.
            event_prefix: value("stats.decoder-events-prefix").unwrap_or("decoder.event").to_owned(),
            stream_events: setting("stream-events") == Some(true),
            protocols: crate::config::protocols::counter_modes(config),
            shared_counters: crate::config::protocols::shared_counters(config),
            per_proto_errors: boolean(value("stats.exception-policy.per-app-proto-errors")) == Some(true),
            nfqueue: value("engine.queue-mode") == Some("nfq"),
            file_store: config.iter().any(|(k, v)| k.ends_with(".file-store.enabled") &&
                boolean(Some(v)) == Some(true)),
            started: Instant::now(),
        }
    }

    fn counters(&self, counts: &Stats) -> Value {
        let mut decoder = json!(counts.link);
        // NFQUEUE supplies L3 data directly. Only the raw capture decoder
        // counts DLT_RAW, even though both use the same IP decoder here.
        if self.nfqueue { decoder["raw"] = json!(0); }
        for (name, count) in [
            ("sctp", counts.sctp), ("igmp", counts.igmp), ("arp", counts.arp),
            ("ethernet", counts.ethernet + counts.link.nested_ethernet),
            ("vxlan", counts.vxlan), ("geneve", counts.geneve), ("teredo", counts.teredo),
            ("gre", counts.gre + counts.link.gre), ("esp", counts.esp), ("invalid", counts.invalid),
            ("pkts", counts.packets), ("bytes", counts.bytes),
            ("avg_pkt_size", counts.bytes.checked_div(counts.packets).unwrap_or_default()),
            ("max_pkt_size", counts.max_pkt_size as u64),
            ("max_mac_addrs_src", counts.max_mac_addrs[0]),
            ("max_mac_addrs_dst", counts.max_mac_addrs[1]),
            ("icmpv4", counts.icmpv4), ("icmpv6", counts.icmpv6),
            ("ipv4_in_ipv4", counts.link.ip_tunnels[0]), ("ipv6_in_ipv4", counts.link.ip_tunnels[1]),
            ("ipv4_in_ipv6", counts.link.ip_tunnels[2]), ("ipv6_in_ipv6", counts.link.ip_tunnels[3]),
            ("ipv4", counts.ipv4 + counts.link.ipv4 + counts.fragments[0]),
            ("ipv6", counts.ipv6 + counts.link.ipv6 + counts.fragments[1]),
            ("tcp", counts.tcp), ("udp", counts.udp),
        ] {
            decoder[name] = json!(count);
        }
        let mut app_layer = json!({"flow": {"krb5_udp":counts.krb_flows[0],"krb5_tcp":counts.krb_flows[1],"ike":counts.ike_flows,"pop3":counts.pop3_flows,"telnet":counts.telnet_flows,"websocket":counts.websocket_flows,"quic":counts.quic_flows,"pgsql":counts.pgsql_flows, "rdp":counts.rdp_flows, "rfb":counts.rfb_flows, "dcerpc_udp":counts.dcerpc_flows[0],"dcerpc_tcp":counts.dcerpc_flows[1],"nfs_udp":counts.nfs_flows[0],"nfs_tcp":counts.nfs_flows[1], "ldap_udp":counts.ldap_flows[0], "ldap_tcp":counts.ldap_flows[1], "enip_udp":counts.enip_flows[0], "enip_tcp":counts.enip_flows[1], "modbus": counts.modbus_flows, "dnp3": counts.dnp3_flows, "tls": counts.tls, "http": counts.http_flows, "http2": counts.h2_flows, "doh2": 0,
                    "smb": counts.smb_flows, "mqtt": counts.mqtt_flows, "imap":counts.imap_flows, "ntp":counts.datagram_flows[0], "snmp":counts.datagram_flows[1], "bittorrent_dht":counts.datagram_flows[2], "dhcp": counts.dhcp_flows, "sip_udp": counts.sip_flows[0], "sip_tcp": counts.sip_flows[1]},
                    "tx": {"http":counts.http_tx, "http2":counts.h2_tx[0], "doh2":counts.h2_tx[1],"krb5_udp":counts.krb_tx[0],"krb5_tcp":counts.krb_tx[1],"ike":counts.ike_tx,"pop3":counts.pop3_tx,"websocket":counts.websocket_tx,"quic":counts.quic_tx,"pgsql":counts.pgsql_tx, "rdp":counts.rdp_tx, "rfb":counts.rfb_tx, "dcerpc_udp":counts.dcerpc_tx[0],"dcerpc_tcp":counts.dcerpc_tx[1],"nfs_udp":counts.nfs_tx[0],"nfs_tcp":counts.nfs_tx[1], "ldap_udp":counts.ldap_tx[0], "ldap_tcp":counts.ldap_tx[1], "enip_udp":counts.enip_tx[0], "enip_tcp":counts.enip_tx[1], "modbus":counts.modbus_tx, "dnp3":counts.dnp3_tx, "smb": counts.smb_tx, "mqtt": counts.mqtt_tx, "imap":counts.imap_tx, "ntp":counts.datagram_tx[0], "snmp":counts.datagram_tx[1], "bittorrent_dht":counts.datagram_tx[2], "dhcp": counts.dhcp_tx, "tls": 0, "smtp": counts.smtp_tx, "sip_udp": counts.sip_tx[0], "sip_tcp": counts.sip_tx[1]},
                    "error": {"nfs_udp":{"parser":counts.nfs_errors[0]},"nfs_tcp":{"parser":counts.nfs_errors[1]},
                        "tls":{"parser":counts.tls_errors,"gap":counts.tls_gaps},"rfb":{"gap":counts.rfb_gaps},"http":{"parser":counts.http_errors,"alloc":counts.http_alloc}, "http2":{"parser":counts.h2_errors[0],"gap":counts.h2_gaps[0]}, "doh2":{"parser":counts.h2_errors[1],"gap":counts.h2_gaps[1]},"krb5_udp":{"parser":counts.krb_errors[0]},"krb5_tcp":{"parser":counts.krb_errors[1]},"ike":{"parser":counts.ike_errors},"pop3":{"parser":counts.pop3_errors},"websocket":{"parser":counts.websocket_errors},"quic":{"parser":counts.quic_errors},"snmp":{"parser":counts.datagram_errors[1]}, "ntp":{"parser":counts.datagram_errors[0]}, "bittorrent_dht":{"parser":counts.datagram_errors[2]},
                        "enip_udp":{"parser":counts.enip_errors[0]}, "enip_tcp":{"parser":counts.enip_errors[1]}, "rdp":{"parser":counts.rdp_errors,"gap":counts.rdp_gaps}, "ldap_tcp":{"parser":counts.ldap_errors[1]}, "ldap_udp":{"parser":counts.ldap_errors[0]}, "dcerpc_tcp":{"parser":counts.dcerpc_errors[1]}, "dcerpc_udp":{"parser":counts.dcerpc_errors[0]}, "dnp3":{"parser":counts.dnp3_errors,"gap":counts.dnp3_gaps}, "imap":{"parser":0}, "smb":{"parser":counts.smb_errors}, "smtp":{"parser":counts.smtp_errors,"gap":counts.smtp_gaps},
                        "sip_udp": {"parser": counts.sip_errors[0]}, "sip_tcp": {"parser": counts.sip_errors[1]}}});
        for (index, name) in crate::dns::COUNTERS.iter().enumerate() {
            app_layer["flow"][*name] = json!(counts.dns_flows[index]);
            app_layer["tx"][*name] = json!(counts.dns_tx[index]);
            app_layer["error"][*name]["parser"] = json!(counts.dns_errors[index]);
        }
        app_layer["error"]["mqtt"] = json!({"parser":counts.mqtt_errors, "gap":counts.mqtt_gaps});
        app_layer["error"]["modbus"] = json!({"parser":counts.modbus_errors, "gap":counts.modbus_gaps,
            "alloc":0, "internal":0});
        app_layer["flow"]["smtp"] = json!(counts.smtp_flows);
        app_layer["flow"]["ftp"] = json!(counts.ftp_flows);
        app_layer["flow"]["ftp_data"] = json!(counts.ftp_data_flows);
        app_layer["error"]["ftp_data"]["alloc"] = json!(counts.ftp_data_alloc);
        app_layer["error"]["ftp_data"]["parser"] = json!(counts.ftp_data_errors);
        app_layer["tx"]["ftp"] = json!(counts.ftp_tx);
        app_layer["error"]["ftp"]["parser"] = json!(counts.ftp_errors);
        app_layer["error"]["ftp"]["alloc"] = json!(counts.ftp_alloc);
        app_layer["flow"]["tftp"] = json!(counts.tftp_flows);
        app_layer["tx"]["tftp"] = json!(counts.tftp_tx);
        app_layer["error"]["failed_tcp"]["gap"] = json!(0);
        app_layer["flow"]["ssh"] = json!(counts.ssh_flows);
        app_layer["tx"]["ssh"] = json!(0);
        app_layer["error"]["ssh"] = json!({"parser":counts.ssh_errors,"gap":0,"alloc":0,"internal":0});
        app_layer["flow"]["failed_udp"] = json!(counts.failed_udp);
        app_layer["flow"]["failed_tcp"] = json!(counts.failed_tcp);
        for (name, counters) in &counts.message_protocols {
            app_layer["flow"][name.as_ref()] = json!(counters.flows);
            app_layer["tx"][name.as_ref()] = json!(counters.tx);
            app_layer["error"][name.as_ref()] = json!({"parser":counters.errors});
        }
        // Only registered parsers own transaction and error counters.
        // Detection-only protocols still report matched flows.
        for (name, tcp, mode) in &self.protocols {
            let flows = app_layer["flow"].as_object_mut().unwrap();
            if mode.enabled() {
                flows.entry(name.as_str()).or_insert(json!(0));
            } else {
                flows.remove(name);
            }
            if *mode != crate::config::ParserMode::Parse {
                for group in ["tx", "error"] {
                    app_layer[group].as_object_mut().unwrap().remove(name);
                }
                continue
            }
            app_layer["tx"].as_object_mut().unwrap().entry(name.as_str()).or_insert(json!(0));
            let error = &mut app_layer["error"][name];
            if error.is_null() { *error = json!({}); }
            let error = error.as_object_mut().unwrap();
            for kind in ["parser", "alloc", "internal"] { error.entry(kind).or_insert(json!(0)); }
            if *tcp { error.entry("gap").or_insert(json!(0)); }
            if let Some(policy) = counts.app_error_policy.filter(|_| self.per_proto_errors) {
                let hits = counts.app_errors.get(name.as_str()).copied().unwrap_or_default();
                error.insert("exception_policy".into(), policy_counters(counts.ips, policy, hits));
            }
        }
        for &name in &self.shared_counters {
            for transport in ["tcp", "udp"] {
                let key = format!("{name}_{transport}");
                for group in ["flow", "tx", "error"] {
                    if let Some(value) = app_layer[group].as_object_mut().unwrap().remove(&key) {
                        merge_counters(&mut app_layer[group][name], value);
                    }
                }
            }
        }
        let tcp = counts.protocols.tcp;
        let retired = &counts.retired;
        let admission = &counts.admission;
        let end = retired.total();
        let closed = end.sessions();
        let ended = end.flows();
        let mut stats = json!({
                "defrag": {"max_frags_reached":counts.defrag.max_frags,
                           "max_trackers_reached":counts.defrag.max_trackers,
                           "tracker_soft_reuse":counts.defrag.soft_reuse,
                           "tracker_hard_reuse":counts.defrag.hard_reuse,
                           "memuse":counts.defrag.memuse,
                           "mgr":{"tracker_timeout":counts.defrag.manager_timeouts},
                           "wrk":{"tracker_timeout":counts.defrag.timeouts},
                           "ipv4":{"fragments":counts.fragments[0],"reassembled":counts.reassembled[0]},
                           "ipv6":{"fragments":counts.fragments[1],"reassembled":counts.reassembled[1]}},
                "sctp": counts.chunks,
                "decoder": decoder,
                "host": counts.host_memory[0], "ippair": counts.host_memory[1],
                "http": {"byterange": counts.range_memory, "memuse": counts.http_memory.memuse,
                         "memcap": counts.http_memory.memcap},
                "ftp": {"memcap": counts.ftp_memcap, "memuse": counts.ftp_memuse},
                "app_layer": app_layer,
                "memcap": {"pressure":counts.memory.pressure, "pressure_max":counts.memory.peak},
                "tcp": {"reassembly_memuse":counts.memory.reassembly, "memuse":counts.sessions.bytes,
                    "sessions": counts.sessions.total, "active_sessions": counts.sessions.total.saturating_sub(closed),
                    "segment_memcap_drop":counts.segment_denied, "segment_from_pool":counts.segment_pool,
                    "segment_from_cache":counts.segment_cache,
                    "overlap": counts.segment_overlap, "overlap_diff_data": counts.overlap_diff,
                    "insert_data_normal_fail": counts.insert_failed, "insert_data_overlap_fail": counts.overlap_failed,
                    "ack_unseen_data": counts.ack_unseen, "pseudo": counts.tcp_pseudo,
                    "ssn_memcap_drop":counts.sessions.denied, "ssn_from_cache":counts.sessions.reused,
                    "ssn_from_pool":counts.sessions.total - counts.sessions.reused, "urg":counts.urgent_packets, "urgent_oob_data":counts.urgent_oob, "stream_depth_reached": counts.stream_depth, "reassembly_gap": counts.stream_gaps,
                    "syn": counts.syn, "synack": counts.synack, "rst": counts.rst, "midstream_pickups": counts.midstream_pickups,
                    "invalid_checksum": counts.tcp_invalid, "pkt_on_wrong_thread": 0, "asymmetric_sessions": counts.asymmetric},
                "transform": {"lua": counts.lua.transform},
                "detect": {"lua": counts.lua.detect, "alert": counts.alerts, "alert_queue_overflow": counts.overflow, "alerts_suppressed": counts.suppressed,
                    "thresholds": counts.thresholds.counters(counts),
                    }, "flow": {"total": counts.flows, "memuse": counts.memory.flow,
                    "memcap": counts.flow_memcap, "get_used": counts.flow_forced, "get_used_failed": counts.flow_memcap,
                    "get_used_eval": admission.evaluated, "get_used_eval_reject": admission.rejected,
                    "get_used_eval_busy": admission.busy, "spare": admission.spare() * counts.managers.len().max(1) as u64,
                    "emerg_mode_entered": counts.emerg_entered, "emerg_mode_over": counts.emerg_over,
                    "active": (counts.flows as u64).saturating_sub(ended),
                    "recycler": retired.recycling(),
                    "tcp_reuse": retired.reuse,
                    "wrk": {"spare_sync": admission.sync, "spare_sync_avg": admission.average(),
                        "spare_sync_incomplete": admission.incomplete, "spare_sync_empty": admission.empty,
                        "flows_evicted": retired.evicted, "flows_evicted_needs_work": retired.pending,
                        "flows_evicted_pkt_inject": retired.packets, "flows_injected": retired.injected,
                        "flows_injected_max": retired.injected_max},
                    "mgr": flows::Manager::sum(&counts.managers, retired).fields(),
                    "tcp": tcp, "udp": counts.protocols.udp,
                    "icmpv4": counts.protocols.icmpv4, "icmpv6": counts.protocols.icmpv6,
                    "elephant":counts.elephant[0], "elephant_toserver":counts.elephant[1],
                    "elephant_toclient":counts.elephant[2], "end": end.fields()}
        });
        if !counts.capture.is_empty() { stats["capture"] = Capture::values(&counts.capture); }
        let midstream_rejects = counts.midstream_rejects + counts.midstream_reject_both;
        if counts.midstream_stats {
            // With pickup enabled only pass-flow can be configured
            // directly. Inherited actions do not register extra counters.
            let mut counters = json!({"pass_flow":counts.midstream_pass});
            if !counts.midstream_enabled {
                counters["bypass"] = json!(counts.midstream_bypass);
                if counts.ips {
                    counters["drop_flow"] = json!(counts.midstream_drops.saturating_sub(midstream_rejects + counts.midstream_packet_drops));
                }
                counters["reject"] = json!(counts.midstream_rejects);
                counters["reject_both"] = json!(counts.midstream_reject_both);
            }
            stats["exception_policy"]["tcp"]["midstream"] = counters;
        }
        stats["flow_bypassed"] = json!({"local_pkts":counts.bypass_packets,
            "local_bytes":counts.bypass_bytes, "local_capture_pkts":0, "local_capture_bytes":0,
            "closed":0, "pkts":0, "bytes":0});
        stats["tcp"]["reassembly_region_cap"] = json!(counts.events
            .get("stream.reassembly_region_limit").unwrap_or_default());
        use crate::flow::ParserPolicy;
        if let Some(policy) = counts.session_policy {
            stats["exception_policy"]["tcp"]["ssn_memcap"] = policy_counters(counts.ips, policy, counts.sessions.denied);
        }
        if let Some(policy) = counts.reassembly_policy {
            stats["exception_policy"]["tcp"]["reassembly"] =
                policy_counters(counts.ips, policy, counts.reassembly_failures);
        }
        if let Some(policy) = counts.app_error_policy {
            stats["exception_policy"]["app_layer"]["error"] =
                policy_counters(counts.ips, policy, counts.app_errors.values().sum());
        }
        if let Some(policy) = counts.defrag.policy {
            let mut counters = json!({"pass_packet": 0, "bypass": 0, "reject": 0, "reject_both": 0});
            if counts.ips { counters["drop_packet"] = json!(0); }
            if let Some(value) = counters.get_mut(policy.name()) {
                *value = json!(counts.defrag.policy_hits);
            }
            stats["exception_policy"]["defrag"]["memcap"] = counters;
        }
        let memory_policy = counts.flow_memcap_policy.unwrap_or(ParserPolicy::Ignore);
        if memory_policy != ParserPolicy::Ignore {
            let mut counters = json!({"pass_packet": 0, "bypass": 0, "reject": 0, "reject_both": 0});
            if counts.ips { counters["drop_packet"] = json!(0); }
            if let Some(value) = counters.get_mut(memory_policy.name()) {
                *value = json!(counts.flow_memcap);
            }
            stats["exception_policy"]["flow"]["memcap"] = counters;
        }
        if counts.ips {
            let memory_reject = if matches!(memory_policy, ParserPolicy::Reject | ParserPolicy::RejectBoth) {
                counts.flow_memcap
            } else { 0 };
            let memory_drop = if matches!(memory_policy, ParserPolicy::DropPacket | ParserPolicy::DropFlow) { counts.flow_memcap } else { memory_reject };
            let blocked = memory_drop + counts.tunnel_filter_drops + counts.defrag.drops + counts.reassembly_drops + counts.flow_drops + counts.rule_drops + counts.rate_drops + counts.urgent_drops + counts.stream_drops + counts.midstream_drops + counts.exception_drops + counts.app_error_drops + counts.session_drops;
            // IPS accepts local bypass traffic. Only packets bypassed
            // at the firewall level are excluded from IPS accounting.
            let bypassed = if counts.firewall != Default::default() {
                counts.bypass_starts + counts.bypass_packets - counts.accepted_bypass
            } else { 0 };
            // A second trip through a repeat queue accepts the marked packet
            // before decoding, with no additional alert or decoder count.
            stats["ips"] = json!({"accepted": counts.repeated + counts.packets.saturating_sub(counts.firewall.blocked()).saturating_sub(blocked).saturating_sub(counts.replaced)
                    .saturating_sub(bypassed),
                "blocked": blocked - counts.rule_rejects - memory_reject - counts.reassembly_rejects - midstream_rejects - counts.app_error_rejects - counts.session_rejects,
                "rejected": memory_reject + counts.reassembly_rejects + midstream_rejects + counts.app_error_rejects + counts.session_rejects + counts.rule_rejects, "replaced": counts.replaced, "drop_reason": {"flow_memcap": memory_drop, "rules": counts.rule_drops, "flow_drop": counts.flow_drops,
                "stream_midstream": counts.midstream_drops - counts.tunnel_midstream_drops,
                "exception_policy_flow_drop": counts.exception_drops - counts.tunnel_exception_drops, "applayer_error": counts.app_error_drops,
                "decode_error": 0, "defrag_memcap": counts.defrag.drops, "nfq_error": 0, "applayer_memcap": 0,
                "defrag_error": 0, "capture_error": 0, "tunnel_packet_drop": counts.tunnel_filter_drops + counts.tunnel_stream_drops + counts.tunnel_midstream_drops + counts.tunnel_exception_drops + counts.tunnel_reassembly_drops,
                "stream_memcap": counts.session_drops,
                "stream_urgent":counts.urgent_drops, "stream_reassembly": counts.reassembly_drops - counts.tunnel_reassembly_drops, "stream_error": counts.stream_drops - counts.tunnel_stream_drops, "threshold_detection_filter": counts.rate_drops}});
        }
        if counts.firewall != Default::default() {
            stats["firewall"] = json!(counts.firewall);
        }
        if counts.pcap_enabled {
            stats["pcap_log"] = json!({"written":counts.pcap_written, "filtered_bpf":counts.pcap_filtered});
        }
        if !self.detection {
            // Threshold storage is registered globally even if packet
            // detection and its per-engine counters are disabled.
            stats.as_object_mut().unwrap().remove("transform");
            let thresholds = stats["detect"]["thresholds"].take();
            stats["detect"] = json!({"thresholds": thresholds});
        }
        // Stored files are opened for each write and closed before the
        // next packet, so no descriptor is held over a sampling point.
        stats["file_store"]["open_files"] = json!(counts.store_open);
        if self.file_store {
            stats["file_store"]["fs_errors"] = json!(counts.store_errors);
            stats["file_store"]["open_files_max_hit"] = json!(counts.store_hits);
        }
        if self.stream_events {
            let mut streams = serde_json::Map::new();
            for &name in crate::stream_events::StreamEvents::NAMES {
                let value = match name {
                    "stream.reassembly_depth_reached" => counts.stream_depth,
                    "stream.reassembly_seq_gap" => counts.stream_gaps,
                    _ => counts.events.get(name).unwrap_or_default(),
                };
                streams.insert(name.trim_start_matches("stream.").to_owned(), json!(value));
            }
            stats["stream"] = serde_json::Value::Object(streams);
        }
        if self.decoder_events {
            let mut key = self.event_prefix.clone();
            key.push('.');
            let start = key.len();
            let mut event_counter = |name: &str, count| {
                key.truncate(start);
                key.push_str(name);
                insert(&mut stats, &key, count);
            };
            if !self.omit_zero_stats {
                for name in crate::decoder_events::EVENTS.iter().chain(crate::igmp::EVENTS).chain(crate::sctp::EVENTS) {
                    event_counter(name, 0);
                }
            }
            for (event, count) in counts.events.iter() {
                // Internal decode failures, checksum counters and stream
                // events have separate meanings from EVE decoder.event.
                if !crate::decoder_events::supported(event) && !matches!(event, "ethernet.pkt_too_small" | "icmpv4.ipv4_emb_addr_mismatch" |
                    "icmpv4.pkt_too_small" | "icmpv6.pkt_too_small" | "ipv4.hlen_too_small" |
                    "ipv4.opt_invalid_len" | "ipv4.opt_pad_required" | "ipv4.pkt_too_small" |
                    "ipv4.trunc_pkt" | "ipv6.exthdr_useless_fh" | "ipv6.pkt_too_small" |
                    "ipv6.trunc_exthdr" | "ipv6.trunc_pkt" | "ppp.pkt_too_small" | "sll.pkt_too_small" |
                    "sll2.pkt_too_small" | "tcp.hlen_too_small" | "tcp.pkt_too_small" | "udp.hlen_invalid" |
                    "udp.pkt_too_small" | "vlan.header_too_small" | "vlan.too_many_layers") { continue }
                if event.contains('.') { event_counter(event, count); }
            }
        }
        stats
    }

    fn tables(&self, counts: &Stats) -> Vec<(String, Value)> {
        let mut tables = Vec::new();
        if !self.totals && !self.threads { return tables }
        let mut total = self.counters(counts);
        total["app_layer"]["expectations"] = json!(counts.expectations);
        if !self.threads {
            tables.push(("Total".to_owned(), total));
        } else {
            if self.totals { tables.push(("Total".to_owned(), total.clone())); }
            let number = |i: usize| counts.capture.get(i).map_or(i + 1, |c| c.number);
            let device = |i: usize| counts.capture.get(i).and_then(|c| c.name.as_deref())
                .or(counts.interface.as_deref()).map_or_else(String::new, |name| format!("-{name}"));
            if counts.receiver {
                let readers = if counts.readers.is_empty() {
                    std::slice::from_ref(counts)
                } else { counts.readers.as_slice() };
                for (i, reader) in readers.iter().enumerate() {
                    let mut receiver = json!({});
                    let mut sample = self.counters(reader);
                    for key in ["decoder", "sctp", "defrag"] {
                        receiver[key] = sample[key].take();
                    }
                    for key in ["syn", "synack", "rst", "urg"] {
                        receiver["tcp"][key] = sample["tcp"][key].take();
                    }
                    receiver["defrag"]["mgr"].take();
                    receiver["defrag"]["memuse"].take();
                    if let Some(source) = counts.capture.get(i) {
                        receiver["capture"] = Capture::values(std::slice::from_ref(source));
                    }
                    let suffix = if counts.pcap_readers || counts.interface.is_none() { device(i) } else { String::new() };
                    tables.push((format!("RX#{:02}{suffix}", number(i)), receiver));
                }
            }
            let workers = if counts.workers.is_empty() {
                std::slice::from_ref(counts)
            } else {
                counts.workers.as_slice()
            };
            for (i, worker) in workers.iter().enumerate() {
                let mut part = self.counters(worker);
                if counts.receiver {
                    for key in ["decoder", "sctp", "defrag", "capture"] { part[key].take(); }
                    for key in ["syn", "synack", "rst", "urg"] { part["tcp"][key].take(); }
                } else if counts.readers.len() == workers.len() {
                    // Independent pcap handles can see the same packet.
                    // Decoder stats belong to the reader, flow stats to the owner.
                    if let Some(source) = counts.capture.get(i) {
                        part["capture"] = Capture::values(std::slice::from_ref(source));
                    }
                    let mut sample = self.counters(&counts.readers[i]);
                    for key in ["decoder", "sctp", "defrag"] {
                        part[key] = sample[key].take();
                    }
                    for key in ["syn", "synack", "rst", "urg"] {
                        part["tcp"][key] = sample["tcp"][key].take();
                    }
                }
                let ended = &worker.retired.worker;
                part["flow"]["active"] = json!(worker.flows as i64 - ended.flows() as i64);
                part["tcp"]["active_sessions"] = json!(worker.sessions.total as i64 - ended.sessions() as i64);
                part["flow"]["end"] = ended.fields();
                part["flow"]["mgr"].take();
                part["flow"]["spare"].take();
                part["flow"]["emerg_mode_entered"].take();
                part["flow"]["emerg_mode_over"].take();
                if !counts.receiver {
                    part["defrag"]["mgr"].take();
                    part["defrag"]["memuse"].take();
                }
                part["flow"]["recycler"].take();
                part["flow"]["memuse"].take();
                for name in ["memcap", "host", "ippair", "ftp", "http"] { part[name].take(); }
                part["file_store"]["open_files"].take();
                part["tcp"]["reassembly_memuse"].take();
                part["tcp"]["memuse"].take();
                part["detect"]["thresholds"].take();
                let suffix = if counts.receiver { String::new() } else { device(i) };
                let n = if counts.receiver { i + 1 } else { number(i) };
                tables.push((format!("W#{n:02}{suffix}"), part));
            }
            // Each manager samples the shared spare gauge. The total
            // sums those samples, while pressure belongs to manager one.
            for i in 0..counts.managers.len().max(1) {
                let mgr = counts.managers.get(i).map_or_else(|| total["flow"]["mgr"].clone(), flows::Manager::fields);
                let first = i == 0;
                tables.push((format!("FM#{:02}", i + 1), json!({
                    "memcap": if first { total["memcap"].clone() } else { json!({"pressure":0, "pressure_max":0}) },
                    "defrag": {"mgr":{"tracker_timeout": if first { counts.defrag.manager_timeouts } else { 0 }},
                        "memuse": if first { counts.defrag.memuse } else { 0 }},
                    "flow": {"mgr": mgr, "spare": counts.admission.spare(),
                        "emerg_mode_entered": if first { counts.emerg_entered } else { 0 },
                        "emerg_mode_over": if first { counts.emerg_over } else { 0 }}})));
            }
            // A worker decrements its own active gauge for flows it
            // finishes. The recycler publishes a separate signed adjustment.
            let mut recycler = |n, recycled: &flows::End, depth| {
                tables.push((format!("FR#{n:02}"), json!({
                    "tcp": {"active_sessions": -(recycled.sessions() as i64)},
                    "flow": {"active": -(recycled.flows() as i64), "end": recycled.fields(),
                             "recycler": depth}})));
            };
            if counts.retired.queues.is_empty() {
                recycler(1, &counts.retired.recycler, counts.retired.recycling());
            } else {
                for (index, queue) in counts.retired.queues.iter().enumerate() {
                    recycler(index + 1, &queue.end, queue.fields());
                }
            }
            tables.push(("Global".to_owned(), json!({"flow": {"memuse": counts.memory.flow},
                "host": total["host"], "ippair": total["ippair"], "ftp": total["ftp"], "http": total["http"],
                "file_store": {"open_files": total["file_store"]["open_files"]},
                "tcp": {"reassembly_memuse": counts.memory.reassembly, "memuse": counts.sessions.bytes},
                "detect": {"thresholds": total["detect"]["thresholds"]}})));
        }
        for (_, table) in &mut tables { prune(table, self.omit_zero_stats); }
        if self.omit_zero_stats { tables.retain(|(_, t)| t.as_object().is_some_and(|m| !m.is_empty())); }
        tables
    }

    pub fn record(&mut self, time: DateTime<Utc>, counts: &Stats) -> Value {
        let mut value = json_tables(self.tables(counts));
        if self.deltas {
            let previous = std::mem::replace(&mut self.previous, value.clone());
            append_deltas(&mut value, &previous);
        }
        value["uptime"] = json!(self.started.elapsed().as_secs());
        if self.totals && self.detection {
            value["detect"]["engines"] = Value::Array(crate::rules::Report::visible(&counts.reports).iter().map(|report| {
                let mut engine = report.counters();
                if let Some(last) = report.loaded_at.or(counts.last_reload) {
                    engine["last_reload"] = json!(crate::eve::timestamp(last));
                }
                engine
            }).collect());
        }
        json!({"timestamp": crate::eve::timestamp(time), "event_type": "stats", "stats": value})
    }
}

// The error tree can include TCP-only gap counters and nested policy
// statistics. Preserve all fields when two parsers share a counter.
fn merge_counters(target: &mut Value, source: Value) {
    match (target, source) {
        (Value::Object(a), Value::Object(b)) => {
            for (key, v) in b { merge_counters(a.entry(key).or_insert(Value::Null), v); }
        }
        (Value::Number(a), Value::Number(b)) => {
            *a = a.as_u64().unwrap().saturating_add(b.as_u64().unwrap()).into();
        }
        (a, b) => *a = b,
    }
}

fn json_tables(tables: Vec<(String, Value)>) -> Value {
    let mut value = json!({});
    for (name, table) in tables {
        if name == "Total" { value = table; }
        else { value["threads"][name] = table; }
    }
    value
}

// Split dotted counter paths, never a thread or interface name. A
// custom prefix can collide with a scalar, which must be preserved.
fn insert(mut slot: &mut Value, mut name: &str, count: u64) {
    // EVE treats a pair of dots as part of the same field. The pair
    // can straddle the configured prefix and a decoder event name.
    while let Some(mut dot) = name.find('.') {
        if name[dot..].starts_with("..") {
            let Some(next) = name[dot + 2..].find('.') else { break };
            dot += 2 + next;
        }
        if !slot.is_null() && !slot.is_object() { return }
        slot = &mut slot[&name[..dot]];
        name = &name[dot + 1..];
    }
    if (slot.is_null() || slot.is_object()) && !slot[name].is_object() { slot[name] = json!(count); }
}

fn prune(value: &mut Value, omit_zero: bool) -> bool {
    if let Some(map) = value.as_object_mut() {
        map.retain(|_, child| prune(child, omit_zero));
        !map.is_empty()
    } else {
        !value.is_null() && !(omit_zero && value.as_u64() == Some(0))
    }
}

fn append_deltas(value: &mut Value, previous: &Value) {
    let Some(map) = value.as_object_mut() else { return };
    let mut deltas = Vec::new();
    for (key, child) in map.iter_mut() {
        let before = &previous[key];
        if let Some(n) = child.as_i64() {
            deltas.push((format!("{key}_delta"), json!(n.wrapping_sub(before.as_i64().unwrap_or(0)))));
        } else {
            append_deltas(child, before);
        }
    }
    map.extend(deltas);
}

pub(crate) struct Log {
    out: crate::control::Log,
    format: Format,
}

impl Log {
    pub fn new(out: crate::control::Log, config: &Config, prefix: &str) -> Option<Self> {
        if let Err(e) = validate(config, prefix) {
            eprintln!("Error: log-stats: {e}");
            return None
        }
        let format = Format::new(config, prefix, false);
        format.enabled.then_some(Self { out, format })
    }

    pub fn threads(&self) -> bool { self.format.threads }
}

impl Sink for Log {
    fn alert(&mut self, _: Alert<'_>) -> io::Result<()> { Ok(()) }
    fn flow(&mut self, _: &Flow) -> io::Result<()> { Ok(()) }
    fn stats(&mut self, _: DateTime<Utc>, counts: &Stats) -> io::Result<()> {
        let elapsed = self.format.started.elapsed().as_secs();
        let tables = self.format.tables(counts);
        if self.out.socket() {
            // Keep all lines in a stats snapshot in one datagram.
            let mut record = Vec::new();
            write_log(&mut record, Local::now(), elapsed, tables)?;
            self.out.write_all(&record)
        } else {
            write_log(&mut self.out, Local::now(), elapsed, tables)
        }
    }
    fn flush(&mut self) -> io::Result<()> { self.out.flush() }
}

fn write_log(out: &mut impl Write, now: DateTime<Local>, elapsed: u64,
             tables: Vec<(String, Value)>) -> io::Result<()> {
    let line = "-".repeat(99);
    writeln!(out, "{line}")?;
    writeln!(out, "Date: {} (uptime: {}d, {:02}h {:02}m {:02}s)",
        now.format("%-m/%-d/%Y -- %H:%M:%S"), elapsed / 86400,
        elapsed / 3600 % 24, elapsed / 60 % 60, elapsed % 60)?;
    writeln!(out, "{line}\n{:<60} | {:<25} | Value\n{line}", "Counter", "TM Name")?;
    for (name, table) in tables {
        let width = if name == "Total" { 60 } else { 45 };
        let mut rows = Vec::new();
        collect_rows(&table, None, &mut rows);
        rows.sort_by_cached_key(|(key, _)| order(key));
        for (counter, value) in rows {
            writeln!(out, "{counter:<width$} | {name:<25} | {value}")?;
        }
    }
    Ok(())
}

fn collect_rows<'a>(value: &'a Value, prefix: Option<String>, rows: &mut Vec<(String, &'a Value)>) {
    if let Some(map) = value.as_object() {
        for (k, v) in map {
            let next = match &prefix {
                Some(name) => format!("{name}.{k}"),
                None => k.to_owned(),
            };
            collect_rows(v, Some(next), rows);
        }
    } else if let Some(name) = prefix.filter(|_| value.is_number()) {
        rows.push((name, value));
    }
}

// Register the common decoder and flow counters in the same order as
// the text logger. Keep related protocol and optional counters together.
fn order(key: &str) -> usize {
    const FIRST: &[&str] = &[
        "capture.kernel_packets", "capture.kernel_drops", "capture.kernel_ifdrops", "capture.errors",
        "capture.afpacket.busy_loop_avg", "capture.afpacket.polls", "capture.afpacket.poll_signal",
        "capture.afpacket.poll_timeout", "capture.afpacket.poll_data", "capture.afpacket.poll_errors",
        "capture.afpacket.send_errors",
        "capture.afxdp_packets", "capture.afxdp.poll", "capture.afxdp.poll_timeout",
        "capture.afxdp.poll_failed", "capture.afxdp.empty_reads", "capture.afxdp.failed_reads",
        "capture.afxdp.acquire_pkt_failed",
        "decoder.pkts", "decoder.bytes", "decoder.invalid", "decoder.ipv4", "decoder.ipv6",
        "decoder.ethernet", "decoder.arp", "decoder.unknown_ethertype", "decoder.chdlc",
        "decoder.raw", "decoder.null", "decoder.sll", "decoder.sll2", "decoder.tcp",
        "tcp.syn", "tcp.synack", "tcp.rst", "tcp.urg", "decoder.udp", "decoder.sctp",
        "decoder.esp", "decoder.icmpv4", "decoder.icmpv6", "decoder.igmp", "decoder.ppp",
        "decoder.pppoe", "decoder.geneve", "decoder.gre", "decoder.vlan",
        "decoder.vlan_qinq", "decoder.vlan_qinqinq", "decoder.vxlan",
        "decoder.vntag", "decoder.etag", "decoder.ieee8021ah", "decoder.teredo", "decoder.ipv4_in_ipv4",
        "decoder.ipv6_in_ipv4", "decoder.ipv4_in_ipv6", "decoder.ipv6_in_ipv6", "decoder.mpls",
        "decoder.avg_pkt_size", "decoder.max_pkt_size", "decoder.erspan", "decoder.nsh",
        "flow.total", "flow.active", "flow.tcp", "flow.udp", "flow.icmpv4", "flow.icmpv6",
    ];
    const GROUPS: &[&str] = &["decoder.", "defrag.", "flow.wrk.", "tcp.", "detect.alert",
        "app_layer.flow.", "app_layer.tx.", "app_layer.error.", "flow.end.", "memcap.",
        "flow.recycler.", "detect.", "flow.memuse"];
    FIRST.iter().position(|&k| k == key).unwrap_or_else(|| FIRST.len() +
        GROUPS.iter().position(|&prefix| key.starts_with(prefix)).unwrap_or(GROUPS.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(values: &[(&str, &str)]) -> Config {
        values.iter().map(|(key, value)| (key.to_string(), value.to_string())).collect()
    }

    #[test]
    fn xdp_poll_and_drop_counters_are_per_queue() {
        let values = Capture::values(&[
            Capture { packets: 30, dropped: 2, xdp_empty: Some(1),
                poll: Poll { calls: 5, signal: 1, ..Poll::default() }, ..Capture::default() },
            Capture { packets: 17, dropped: 3, xdp_empty: Some(2),
                poll: Poll { calls: 3, errors: 1, ..Poll::default() }, ..Capture::default() },
        ]);
        assert_eq!(values["afxdp_packets"], 47);
        assert_eq!(values["kernel_drops"], 5);
        assert_eq!(values["afxdp"]["poll"], 8);
        assert_eq!(values["afxdp"]["poll_failed"], 2);
        assert_eq!(values["afxdp"]["empty_reads"], 3);
        assert!(values.get("afpacket").is_none());
    }

    #[test]
    fn kernel_counters_wrap_independently_per_socket() {
        let mut a = Capture::default();
        let mut b = Capture::default();
        a.update(pcap::Stat { received: u32::MAX, dropped: 2, if_dropped: 3 });
        b.update(pcap::Stat { received: 4, dropped: 1, if_dropped: 0 });
        a.update(pcap::Stat { received: 1, dropped: 3, if_dropped: 3 });
        let value = Capture::values(&[a, b]);
        assert_eq!(value["kernel_packets"], (1u64 << 32) + 5);
        assert_eq!(value["kernel_drops"], 4);
        assert_eq!(value["kernel_ifdrops"], 3);
    }

    #[test]
    fn global_settings_replace_legacy_section() {
        let mut options = config(&[("outputs.3", "stats"), ("outputs.3.stats.enabled", "no"),
            ("outputs.3.stats.interval", "12")]);
        assert_eq!(interval(&options), None);
        options.insert("outputs.3.stats.enabled".into(), "yes".into());
        assert_eq!(interval(&options), Some(Duration::from_secs(12)));
        options.insert("stats.enabled".into(), "yes".into());
        assert_eq!(interval(&options), Some(Duration::from_secs(8)));
        options.insert("stats.interval".into(), "bad".into());
        assert_eq!(interval(&options), Some(Duration::from_secs(8)));
    }

    #[test]
    fn protocol_counters_follow_registered_transports() {
        let options = config(&[("app-layer.protocols.ldap.tcp.enabled", "no"),
            ("app-layer.protocols.enip.tcp.detection-ports.dp.0", "44818"),
            ("app-layer.protocols.nfs.tcp.detection-ports.dp.0", "2049"),
            ("app-layer.protocols.dns.udp.enabled", "detection-only")]);
        let stats = Stats { ldap_flows: [2, 0], enip_tx: [3, 0], enip_errors: [1, 0],
            ..Stats::default() };
        let tree = Format::eve(&options, "types.").counters(&stats);
        let apps = &tree["app_layer"];
        assert_eq!(apps["flow"]["ldap"], 2);
        assert!(apps["flow"].get("ldap_udp").is_none());
        assert!(apps["error"]["ldap"].get("gap").is_none());
        assert_eq!(apps["tx"]["enip"], 3);
        assert_eq!(apps["error"]["enip"]["parser"], 1);
        assert_eq!(apps["error"]["enip"]["gap"], 0);
        assert_eq!(apps["flow"]["nfs_tcp"], 0);
        assert_eq!(apps["flow"]["dns_udp"], 0);
        assert!(apps["tx"].get("dns_udp").is_none());
    }

    #[test]
    fn deltas_are_per_logger_and_include_decreasing_gauges() {
        let options = config(&[("types.4", "stats"), ("types.4.stats.deltas", "yes"),
            ("types.4.stats.null-values", "no"), ("types.4.stats.threads", "yes")]);
        let mut a = Format::eve(&options, "types.");
        let mut b = Format::eve(&options, "types.");
        let now = Utc::now();
        let mut counts = Stats { packets: 3, flows: 2, ..Stats::default() };
        let first = a.record(now, &counts);
        assert_eq!(first["stats"]["decoder"]["pkts_delta"], 3);
        assert!(first["stats"]["decoder"].get("tcp").is_none());
        assert!(first["stats"].get("uptime_delta").is_none());
        counts.packets += 4;
        counts.retired = flows::Retired::new_datagram();
        let second = a.record(now, &counts);
        assert_eq!(second["stats"]["flow"]["active_delta"], -1);
        assert_eq!(second["stats"]["threads"]["W#01"]["decoder"]["pkts_delta"], 4);
        assert_eq!(second["stats"]["threads"]["FR#01"]["flow"]["active"], -1);
        assert_eq!(b.record(now, &counts)["stats"]["decoder"]["pkts_delta"], 7);
    }

    #[test]
    fn event_prefix_preserves_numeric_counters() {
        let mut counts = Stats { tcp: 3, ..Stats::default() };
        counts.events.increment("tcp.pkt_too_small");
        for prefix in ["custom.events", "decoder", "decoder.tcp"] {
            let options = config(&[("stats.decoder-events-prefix", prefix)]);
            let mut format = Format::eve(&options, "types.");
            let event = format.record(Utc::now(), &counts);
            assert_eq!(event["stats"]["decoder"]["tcp"], 3);
            if prefix == "custom.events" {
                assert_eq!(event["stats"]["custom"]["events"]["tcp"]["pkt_too_small"], 1);
            }
        }
    }

    #[test]
    fn empty_prefix_is_a_component_in_both_log_formats() {
        let mut counts = Stats::default();
        counts.events.increment("tcp.pkt_too_small");
        for (setting, path) in [("null", "decoder.event"), ("", "decoder.event"), ("''", ""), ("\"\"", "")] {
            let options = crate::config::from_yaml(&format!("stats:\n  decoder-events-prefix: {setting}\n"));
            let mut format = Format::eve(&options, "types.");
            let event = format.record(Utc::now(), &counts);
            let mut node = &event["stats"];
            for key in path.split('.') { node = &node[key]; }
            assert_eq!(node["tcp"]["pkt_too_small"], 1);
            let mut rows = Vec::new();
            collect_rows(&event["stats"], None, &mut rows);
            assert!(rows.iter().any(|(name, value)| name == &format!("{path}.tcp.pkt_too_small") && **value == 1));
        }
    }

    #[test]
    fn text_uptime_and_column_widths() {
        let time = DateTime::from_timestamp(0, 0).unwrap().with_timezone(&Local);
        let mut out = Vec::new();
        let tables = vec![("Total".into(), json!({"decoder":{"pkts":5}})),
            ("FR#01".into(), json!({"flow":{"active":-1}}))];
        write_log(&mut out, time, 93784, tables).unwrap();
        let text = String::from_utf8(out).unwrap();
        let rows: Vec<_> = text.lines().collect();
        assert_eq!(rows[0], "-".repeat(99));
        assert!(rows[1].ends_with("(uptime: 1d, 02h 03m 04s)"));
        assert_eq!(rows[5].find('|'), Some(61));
        assert_eq!(rows[6].find('|'), Some(46));
        assert!(rows[6].ends_with("| -1"));
    }
}

#[cfg(test)]
mod legacy;

#[cfg(test)]
mod records;
