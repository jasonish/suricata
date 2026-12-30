mod packet_hooks;

use crate::rules::Action;
use crate::workers::PacketTime;
use crate::threshold::Decision;
use crate::flow::{Flow, ParserPolicy, Policy, Table};
use crate::{decode::{Packet, Protocol}, source::{Input, Source}, rules::Rule};
use crate::app_proto::{patterns, patterns::Decision as ProbeResult, App as Application};
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use std::io::{self, BufRead};

#[derive(Clone, Copy)]
pub struct Alert<'a> {
    pub interface: Option<&'a str>,
    pub timestamp_carry: bool,
    pub reject: Option<crate::verdict::Reject>,
    pub pre_flow: Option<(&'a str, &'a str)>,
    // An alert queued before normal detection inherits the final
    // packet action independently of its signature's own action.
    pub packet_verdict: Option<Action>,
    pub packet_vars: Option<&'a crate::variables::PacketVars>,
    pub time: DateTime<Utc>,
    pub reassembled: bool,
    pub frame: &'a [u8],
    pub link: u32,
    pub packet: &'a Packet<'a>,
    pub number: u64,
    pub dns: Option<(u64, &'a crate::dns::Message)>,
    pub(crate) datagram: Option<&'a DatagramTx>,
    pub blocked: bool,
    pub rule: &'a Rule,
    pub tracked: Option<(&'a Flow, bool)>,
}

/// Logical memory charged to the flow table and TCP reassembly. Sample
/// after each wire packet and again when shutdown drains stream storage.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Memory {
    pub flow: usize,
    pub reassembly: usize,
    pub pressure: u32,
    pub peak: u32,
}

impl Memory {
    pub(crate) fn sample(&mut self, flow: (usize, usize), stream: (usize, usize)) {
        self.flow = flow.0;
        self.reassembly = stream.0;
        self.pressure = 0;
        self.include(flow.0, flow.1);
        self.include(stream.0, stream.1);
    }

    pub(crate) fn include(&mut self, used: usize, cap: usize) {
        // MemcapsGetPressure rounds each ratio to a float before the
        // manager truncates the largest percentage to an integer.
        if cap == 0 { return }
        let ratio = (used as f64 / cap as f64) as f32;
        self.pressure = self.pressure.max((ratio * 100.0) as u32);
        self.peak = self.peak.max(self.pressure);
    }

    pub fn merge(&mut self, other: &Self) {
        self.flow = self.flow.saturating_add(other.flow);
        self.reassembly = self.reassembly.saturating_add(other.reassembly);
        self.pressure = self.pressure.max(other.pressure);
        self.peak = self.peak.max(other.peak);
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Stats {
    pub protocols: crate::stats::Flows,
    pub failed_udp: u64,
    pub failed_tcp: u64,
    pub last_reload: Option<DateTime<Utc>>,
    pub workers: Vec<Stats>,
    pub capture: Vec<crate::stats::Capture>,
    pub devices: std::collections::BTreeMap<std::sync::Arc<str>, crate::stats::Device>,
    pub receiver: bool,
    pub readers: Vec<Stats>,
    pub pcap_readers: bool,
    pub interface: Option<String>,
    pub memory: Memory,
    pub pending_mark: crate::verdict::Mark,
    pub replaced: u64,
    pub lua: crate::lua::Counters,
    pub pcap_enabled: bool,
    pub pcap_filtered: u64,
    pub pcap_written: u64,
    pub ips: bool,
    pub store_errors: u64,
    pub store_open: u32,
    pub store_hits: u64,
    pub rule_drops: u64,
    pub rate_drops: u64,
    pub flow_drops: u64,
    pub flow_memcap: u64,
    pub flow_memcap_policy: Option<crate::flow::ParserPolicy>,
    pub flow_forced: u64,
    pub(crate) admission: crate::stats::flows::Admission,
    pub(crate) managers: Vec<crate::stats::flows::Manager>,
    pub emerg_entered: u64,
    pub emerg_over: u64,
    pub stream_depth: u64,
    pub stream_gaps: u64,
    pub stream_drops: u64,
    // A drop on a decapsulated TCP packet has its own stream event,
    // but the captured frame inherits a tunnel verdict.
    pub tunnel_stream_drops: u64,
    pub tunnel_filter_drops: u64,
    pub tunnel_midstream_drops: u64,
    pub tunnel_exception_drops: u64,
    pub tunnel_reassembly_drops: u64,
    pub urgent_packets: u64,
    pub urgent_oob: u64,
    pub urgent_drops: u64,
    pub midstream_drops: u64,
    pub midstream_packet_drops: u64,
    pub midstream_rejects: u64,
    pub midstream_reject_both: u64,
    pub rule_rejects: u64,
    pub midstream_pass: u64,
    pub midstream_bypass: u64,
    pub bypass_starts: u64,
    pub accepted_bypass: u64,
    pub repeated: u64,
    pub bypass_packets: u64,
    pub bypass_bytes: u64,
    pub exception_drops: u64,
    pub app_error_drops: u64,
    pub app_error_rejects: u64,
    pub app_error_policy: Option<ParserPolicy>,
    pub app_errors: std::collections::BTreeMap<&'static str, u64>,
    pub midstream_stats: bool,
    pub midstream_enabled: bool,
    pub session_policy: Option<ParserPolicy>,
    pub(crate) sessions: crate::flow::sessions::Counters,
    pub session_drops: u64,
    pub session_rejects: u64,
    pub reassembly_policy: Option<crate::flow::ParserPolicy>,
    pub segment_denied: u64,
    pub segment_pool: u64,
    pub segment_cache: u64,
    pub segment_overlap: u64,
    pub overlap_diff: u64,
    pub insert_failed: u64,
    pub overlap_failed: u64,
    pub ack_unseen: u64,
    pub tcp_pseudo: u64,
    pub reassembly_failures: u64,
    pub reassembly_drops: u64,
    pub reassembly_rejects: u64,
    pub reports: std::sync::Arc<[crate::rules::Report]>,
    pub suppressed: u64,
    pub overflow: u64,
    pub(crate) thresholds: crate::threshold::Usage,
    pub bitmap_memuse: usize,
    pub bitmap_alloc_fail: u64,
    pub firewall: crate::firewall::Counters,
    pub(crate) retired: crate::stats::flows::Retired,
    pub(crate) host_memory: [crate::stats::Allocation; 2],
    pub(crate) http_memory: crate::stats::Allocation,
    pub(crate) range_memory: crate::stats::Allocation,
    pub smb_flows: u64,
    pub smb_tx: u64,
    pub smb_errors: u64,
    pub mqtt_flows: u64,
    pub mqtt_tx: u64,
    pub mqtt_errors: u64,
    pub mqtt_gaps: u64,
    pub pgsql_flows: u64,
    pub pgsql_tx: u64,
    pub rdp_flows: u64,
    pub rdp_errors: u64,
    pub rdp_gaps: u64,
    pub rdp_tx: u64,
    pub rfb_flows: u64,
    pub rfb_tx: u64,
    pub dcerpc_errors: [u64; 2],
    pub dcerpc_flows: [u64; 2],
    pub dcerpc_tx: [u64; 2],
    pub nfs_flows: [u64; 2],
    pub nfs_tx: [u64; 2],
    pub nfs_errors: [u64; 2],
    pub ldap_flows: [u64; 2],
    pub ldap_errors: [u64; 2],
    pub ldap_tx: [u64; 2],
    pub enip_flows: [u64; 2],
    pub enip_tx: [u64; 2],
    pub enip_errors: [u64; 2],
    pub modbus_flows: u64,
    pub modbus_tx: u64,
    pub modbus_errors: u64,
    pub modbus_gaps: u64,
    pub message_protocols: std::collections::BTreeMap<std::sync::Arc<str>, crate::template::Counters>,
    pub dnp3_flows: u64,
    pub dnp3_tx: u64,
    pub dnp3_errors: u64,
    pub dnp3_gaps: u64,
    pub imap_flows: u64,
    pub ssh_flows: u64,
    pub ssh_errors: u64,
    pub imap_tx: u64,
    pub krb_flows: [u64; 2],
    pub krb_tx: [u64; 2],
    pub krb_errors: [u64; 2],
    pub ike_flows: u64,
    pub ike_tx: u64,
    pub ike_errors: u64,
    pub pop3_flows: u64,
    pub pop3_tx: u64,
    pub pop3_errors: u64,
    pub telnet_flows: u64,
    pub websocket_flows: u64,
    pub websocket_tx: u64,
    pub websocket_errors: u64,
    pub quic_flows: u64,
    pub quic_tx: u64,
    pub quic_errors: u64,
    pub datagram_flows: [u64; 3],
    pub datagram_tx: [u64; 3],
    pub datagram_errors: [u64; 3],
    pub dhcp_flows: u64,
    pub dhcp_tx: u64,
    pub sip_flows: [u64; 2],
    pub sip_tx: [u64; 2],
    pub dns_errors: [u64; crate::dns::COUNTERS.len()],
    pub dns_flows: [u64; crate::dns::COUNTERS.len()],
    pub dns_tx: [u64; crate::dns::COUNTERS.len()],
    pub sip_errors: [u64; 2],
    pub http_flows: u64,
    pub http_errors: u64,
    pub http_alloc: u64,
    pub h2_flows: u64,
    pub h2_tx: [u64; 2],
    pub h2_errors: [u64; 2],
    pub h2_gaps: [u64; 2],
    pub http_tx: u64,
    pub smtp_flows: u64,
    pub smtp_tx: u64,
    pub ftp_flows: u64,
    pub ftp_data_flows: u64,
    pub ftp_data_alloc: u64,
    pub ftp_data_errors: u64,
    pub expectations: usize,
    pub ftp_tx: u64,
    pub ftp_errors: u64,
    pub ftp_alloc: u64,
    pub ftp_memuse: usize,
    pub tftp_flows: u64,
    pub tftp_tx: u64,
    pub ftp_memcap: u64,
    pub smtp_errors: u64,
    pub smtp_gaps: u64,
    pub esp: u64,
    pub igmp: u64,
    pub sctp: u64,
    pub chunks: crate::sctp::Counters,
    pub gre: u64,
    pub link: crate::decode::LinkCounters,
    pub fragments: [u64; 2],
    pub defrag: crate::fragment::Counters,
    pub reassembled: [u64; 2],
    pub invalid: u64,
    pub pcap_files: u64,
    pub pcap_error: Option<String>,
    pub checksum_failures: u64,
    pub packets: u64,
    pub bytes: u64,
    pub max_pkt_size: usize,
    pub max_mac_addrs: [u64; 2],
    pub icmpv4: u64,
    pub icmpv6: u64,
    pub ethernet: u64,
    pub arp: u64,
    pub vxlan: u64,
    pub geneve: u64,
    pub teredo: u64,
    pub tcp: u64,
    pub tcp_invalid: u64,
    pub asymmetric: u64,
    pub syn: u64,
    pub synack: u64,
    pub rst: u64,
    pub midstream_pickups: u64,
    pub udp: u64,
    pub ipv4: u64,
    pub ipv6: u64,
    pub events: crate::counters::Counters,
    pub alerts: u64,
    pub silent_pass: u64,
    pub flows: usize,
    pub elephant: [u64; 3],
    pub tls: usize,
    pub tls_errors: usize,
    pub tls_gaps: u64,
    pub rfb_gaps: u64,
}

impl Stats {
    // detect.alert includes silent passes and alerts counted again
    // at the next hook. Capture retention counts actual output once.
    pub(crate) fn file_alerts(&self) -> u64 { self.alerts - self.silent_pass }
}

#[derive(Clone, Copy)]
pub struct Transaction<'a> {
    pub flow: &'a Flow,
    pub wire: crate::decoder_events::Wire<'a>,
    pub time: DateTime<Utc>,
    pub packet: &'a Packet<'a>,
    pub number: u64,
    pub flow_id: u64,
    pub id: u64,
    pub message: &'a crate::dns::Message,
}

#[derive(Clone, Copy)]
pub enum DropTransaction {
    Matched(usize),
    // Save the ordinal when this signature matched. Later signatures
    // on the same packet may exhaust the logger's per-transaction limit.
    Packet { id: u64, ordinal: u16 },
}

#[derive(Clone, Copy)]
pub struct LinkEvent<'a> {
    pub wire: crate::decoder_events::Wire<'a>,
    pub context: crate::decode::Context,
    pub rule: Option<&'a Rule>,
    pub firewall_drop: Option<bool>,
    pub arp: Option<crate::arp::Message<'a>>,
}

#[derive(Clone, Copy)]
pub struct DropEvent<'a> {
    pub interface: Option<&'a str>,
    pub timestamp_carry: bool,
    pub reject: Option<crate::verdict::Reject>,
    pub time: DateTime<Utc>,
    pub number: u64,
    pub packet: &'a Packet<'a>,
    pub tracked: Option<(&'a Flow, bool)>,
    pub rule: Option<&'a Rule>,
    pub first: bool,
    pub tx: Option<DropTransaction>,
    pub reason: Option<&'static str>,
}

#[derive(Clone, Copy)]
pub struct Chunk<'a> {
    pub data: &'a [u8],
    pub reverse: bool,
    pub open: bool,
    pub close: bool,
    pub http: Option<(usize, suricata_htp::native::View<'a>)>,
}

impl Stats {
    pub(crate) fn observe_protocol(&mut self, packet: &Packet) {
        if packet.proto != Protocol::Gre {
            if packet.src.is_ipv4() { self.ipv4 += 1 } else { self.ipv6 += 1 }
        }
        match packet.proto {
            Protocol::Icmp => self.icmpv4 += 1,
            Protocol::Icmp6 => self.icmpv6 += 1,
            Protocol::Esp => self.esp += 1,
            Protocol::Sctp => self.sctp += 1,
            Protocol::Igmp => self.igmp += 1,
            Protocol::Udp => self.udp += 1,
            Protocol::Tcp => {
                self.tcp += 1;
                self.rst += u64::from(packet.header[13] & 4 != 0);
                self.urgent_packets += u64::from(packet.header[13] & 32 != 0);
                match packet.header[13] & 0x12 {
                    2 => self.syn += 1,
                    0x12 => self.synack += 1,
                    _ => {}
                }
            }
            _ => {}
        }
    }
}

#[derive(Clone, Copy)]
pub enum LogThread {
    Counters,
    Worker(std::thread::ThreadId),
    Receiver,
    Recycler,
}

/// The owner selects one recycler for the whole shutdown batch.
pub struct Delivery {
    pub thread: usize,
    /// Outstanding flows, including those still in the private batch.
    pub depth: u64,
    /// Previously published flows still waiting on this thread.
    pub waiting: u64,
}

// Recycler workers own the entire record. Enrichment still runs on
// the output thread when the sink requires a mutable object.
pub enum FlowRecord {
    Fields(serde_json::Value),
    Encoded(Vec<u8>),
}

// When a transaction logger is registered its shared cursor can
// keep both directions active after one side finishes inspection.
#[derive(Clone, Copy, Default)]
pub struct TransactionLogs {
    pub pgsql: bool,
    pub tls: bool,
    pub nfs: bool,
    pub enip: bool,
    pub http: bool,
    pub smb: bool,
    pub dcerpc: bool,
    pub http2: bool,
    pub doh2: bool,
    pub ftp_data: bool,
    pub smtp: bool,
}

pub trait Sink {
    fn open_thread(&mut self, _: LogThread) -> io::Result<()> { Ok(()) }
    fn input_file(&mut self, _: &std::path::Path, _: u64) -> io::Result<()> { Ok(()) }
    fn shutdown_cursor(&mut self, _: Option<u64>) -> io::Result<()> { Ok(()) }
    fn has_pending(&self) -> bool { false }
    fn alert_debug(&self) -> bool { false }
    fn alert_context(&mut self, _: &Packet, _: crate::decoder_events::Wire,
            _: Option<(&Flow, bool)>, _: &crate::variables::PacketVars) -> io::Result<()> { Ok(()) }
    fn finalize_verdict(&mut self, _: u64, _: u64, _: Action) -> io::Result<()> { Ok(()) }
    fn defer_frames(&mut self) -> io::Result<()> { Ok(()) }
    fn score_frames(&mut self, _: &Flow) -> io::Result<()> { Ok(()) }
    fn order_alerts(&mut self, _: &AlertOrder) -> io::Result<()> { Ok(()) }
    fn complete_packet(&mut self) -> io::Result<()> { Ok(()) }
    fn complete_capture(&mut self, _: Option<crate::pcap_log::CaptureFiles<'_>>) -> io::Result<()> {
        self.complete_packet()
    }
    #[cfg(test)]
    fn replacement(&mut self, _: &[u8]) {}
    fn stats_interface(&self) -> Option<&str> { None }
    fn stats_interval(&self) -> Option<std::time::Duration> { None }
    fn payload_limit(&self) -> usize { 0 }
    fn needs_packet_data(&self) -> bool { false }
    fn packet_data(&mut self, _: &Packet, _: crate::decoder_events::Wire, _: bool) -> io::Result<()> { Ok(()) }
    /// Called once after the last output module is initialized.
    fn transaction_loggers(&mut self, _: &std::collections::BTreeSet<String>) {}
    fn tcp_trace_enabled(&self) -> bool { false }
    fn tcp_trace(&mut self, _: crate::stream_events::Trace<'_>) -> io::Result<()> { Ok(()) }
    fn streaming(&self, _http: bool) -> bool { false }
    fn chunk(&mut self, _: &Flow, _: Chunk<'_>) -> io::Result<()> { Ok(()) }
    fn packet(&mut self, _: &Packet, _: crate::decoder_events::Wire) -> io::Result<()> { Ok(()) }
    fn tracked(&mut self, _: &Flow, _: bool, _: crate::decoder_events::Wire) -> io::Result<()> { Ok(()) }
    fn pcap_log(&mut self) -> Option<&mut crate::pcap_log::Logger> { None }
    fn icmp_anomaly(&mut self, _: Option<&Flow>, _: &Packet, _: crate::decoder_events::Wire, _: &str) -> io::Result<()> { Ok(()) }
    fn firewall_decode_drop(&mut self, _: crate::firewall::LinkDrop<'_>) -> io::Result<()> { Ok(()) }
    fn decoder(&mut self, _: crate::decoder_events::Event<'_>) -> io::Result<()> { Ok(()) }
    fn tagged_flush(&mut self, _: &Flow, _: bool) -> io::Result<()> { Ok(()) }
    fn tagged(&mut self, _: Option<&Flow>, _: &Packet, _: crate::decoder_events::Wire) -> io::Result<()> { Ok(()) }
    fn wire_anomaly(&mut self, flow: &Flow, wire: crate::decoder_events::Wire, reverse: bool, kind: &str, name: &str) -> io::Result<()> {
        self.packet_anomaly(flow, wire.number, reverse, kind, name)
    }
    fn packet_anomaly(&mut self, flow: &Flow, number: u64, reverse: bool, kind: &str, name: &str) -> io::Result<()> {
        self.detection_anomaly(flow, Some(number), reverse, kind, name)
    }
    fn detection_anomaly(&mut self, _: &Flow, _: Option<u64>, _: bool, _: &str, _: &str) -> io::Result<()> { Ok(()) }
    fn anomaly(&mut self, _: &Flow, _: Option<u64>, _: bool, _: &str, _: &str, _: usize) -> io::Result<()> { Ok(()) }
    fn mqtt(&mut self, _: crate::mqtt::Event<'_>) -> io::Result<()> { Ok(()) }
    fn smb(&mut self, _: crate::smb::Event<'_>) -> io::Result<()> { Ok(()) }
    fn tftp(&mut self, _: &Flow, _: u64, _: &crate::tftp::Request, _: Option<&Rule>) -> io::Result<()> { Ok(()) }
    fn pgsql(&mut self, _: crate::pgsql::Event<'_>) -> io::Result<()> { Ok(()) }
    fn rdp(&mut self, _: &Flow, _: bool, _: Option<u64>, _: &crate::rdp::Transaction, _: Option<&Rule>) -> io::Result<()> { Ok(()) }
    fn rfb(&mut self, _: crate::rfb::Event<'_>) -> io::Result<()> { Ok(()) }
    fn dcerpc(&mut self, _: crate::dcerpc::Event<'_>) -> io::Result<()> { Ok(()) }
    fn nfs(&mut self, _: crate::nfs::Event<'_>) -> io::Result<()> { Ok(()) }
    fn ldap(&mut self, _: crate::ldap::Event<'_>) -> io::Result<()> { Ok(()) }
    fn enip(&mut self, _: crate::enip::Event<'_>) -> io::Result<()> { Ok(()) }
    fn modbus(&mut self, _: crate::modbus::Event<'_>) -> io::Result<()> { Ok(()) }
    fn template(&mut self, _: crate::template::Event<'_>) -> io::Result<()> { Ok(()) }
    fn dnp3(&mut self, _: crate::dnp3::Event<'_>) -> io::Result<()> { Ok(()) }
    fn imap(&mut self, _: crate::imap::Event<'_>) -> io::Result<()> { Ok(()) }
    fn link(&mut self, _: LinkEvent<'_>) -> io::Result<()> { Ok(()) }
    fn krb(&mut self, _: crate::krb::Event<'_>) -> io::Result<()> { Ok(()) }
    fn application_frame(&mut self, _: crate::frames::Event<'_>) -> io::Result<()> { Ok(()) }
    fn websocket(&mut self, _: crate::websocket::Event<'_>) -> io::Result<()> { Ok(()) }
    fn pop3(&mut self, _: crate::pop3::Event<'_>) -> io::Result<()> { Ok(()) }
    fn ike(&mut self, _: crate::ike::Event<'_>) -> io::Result<()> { Ok(()) }
    fn quic(&mut self, _: crate::quic::Event<'_>) -> io::Result<()> { Ok(()) }
    fn datagram(&mut self, _: crate::datagram::Event<'_>) -> io::Result<()> { Ok(()) }
    fn dhcp(&mut self, _: crate::dhcp::Event<'_>) -> io::Result<()> { Ok(()) }
    fn sip(&mut self, _: crate::sip::Event<'_>) -> io::Result<()> { Ok(()) }
    fn ssh(&mut self, _: &Flow, _: Option<u64>, _: Option<(&Rule, bool)>, _: Option<&crate::ssh::Frame>) -> io::Result<()> { Ok(()) }
    fn firewall_shutdown(&mut self, _: &Rule, _: bool) -> io::Result<()> { Ok(()) }
    fn firewall(&mut self, _: crate::firewall::Event<'_>) -> io::Result<()> { Ok(()) }
    fn packet_vars(&mut self, _: &Flow, _: bool, _: Option<u64>, _: &crate::variables::PacketVars) -> io::Result<()> { Ok(()) }
    fn raw(&mut self, _: &Flow, _: &Rule, _: bool, _: Option<crate::stream::Trigger<'_>>, _: Option<&serde_json::Value>) -> io::Result<()> { Ok(()) }
    fn tls_store(&mut self, _: &Flow, _: &crate::tls::State, _: usize, _: Option<u64>) -> io::Result<()> { Ok(()) }
    fn tls(&mut self, _: crate::tls::Event<'_>) -> io::Result<()> { Ok(()) }
    fn file_depth(&self) -> Option<usize> { None }
    fn forced(&self) -> bool { false }
    fn transaction_logs(&self) -> TransactionLogs { TransactionLogs::default() }
    fn file_logging(&self) -> bool { false }
    fn file_options(&self) -> Option<&crate::config::outputs::FileOptions> { None }
    fn storing(&self) -> bool { false }
    fn store_open(&self) -> u32 { 0 }
    fn store_hits(&self) -> u64 { 0 }
    fn expectations(&self) -> crate::ftp::data::Shared { Default::default() }
    fn ranges(&self) -> crate::ranges::Shared { Default::default() }
    fn reserve_file(&self) -> Option<u64> { None }
    fn store_reserved(&mut self, _: Option<u64>, digest: &[u8; 32], data: &[u8]) -> io::Result<Option<u64>> {
        self.store_file(digest, data)
    }
    fn store_file(&mut self, _: &[u8; 32], _: &[u8]) -> io::Result<Option<u64>> { Ok(None) }
    fn transfer(&mut self, _: crate::ftp::data::Event<'_>) -> io::Result<()> { Ok(()) }
    fn ftp(&mut self, _: crate::ftp::Event<'_>) -> io::Result<()> { Ok(()) }
    fn http_frame(&mut self, _: &Flow, _: Option<u64>, _: usize, _: bool, _: &suricata_htp::native::Frame) -> io::Result<()> { Ok(()) }
    fn smtp_frame(&mut self, _: &Flow, _: Option<u64>, _: &crate::smtp::Frame) -> io::Result<()> { Ok(()) }
    fn smtp(&mut self, _: crate::smtp::Event<'_>) -> io::Result<()> { Ok(()) }
    fn http2(&mut self, _: crate::http2::Event<'_>) -> io::Result<()> { Ok(()) }
    fn http(&mut self, _: crate::http::Event<'_>) -> io::Result<()> { Ok(()) }
    fn dropped(&mut self, _: DropEvent<'_>) -> io::Result<()> { Ok(()) }
    fn dns_bytes(&self) -> bool { false }
    fn dns_timeout(&mut self, _: &Flow, _: &Rule, _: bool, _: u64, _: &crate::dns::Message) -> io::Result<()> { Ok(()) }
    fn dns(&mut self, _: Transaction<'_>) -> io::Result<()> { Ok(()) }
    fn alert(&mut self, alert: Alert<'_>) -> io::Result<()>;
    fn flow(&mut self, flow: &Flow) -> io::Result<()>;
    // Borrowed callbacks run on the packet thread. File writers can
    // separately prepare owned records and dispatch them for recycling.
    fn recycler_count(&self) -> usize { 0 }
    fn recycle(&mut self, flow: &Flow) -> io::Result<Option<Delivery>> {
        self.flow(flow)?;
        Ok(None)
    }
    fn finish_flows(&self) -> io::Result<()> { Ok(()) }
    fn prepare_flow(&mut self, flow: &Flow, _: &mut Vec<FlowRecord>) -> io::Result<()> {
        self.flow(flow)
    }
    fn write_flow(&mut self, _: &mut FlowRecord) -> io::Result<()> {
        Err(io::Error::other("unexpected deferred flow record"))
    }
    fn stats(&mut self, time: DateTime<Utc>, counts: &Stats) -> io::Result<()>;
    fn flush(&mut self) -> io::Result<()>;
}

// Keep only the best N alerts in detection order. A discarded alert
// must never undo its action or a variable write.
#[derive(PartialEq)]
enum AlertSource {
    Rendered,
    Silent,
    SilentRaw,
    Packet,
    Dns,
    Raw(Option<Box<serde_json::Value>>),
    Http(usize, bool),
    Tls(usize),
}

/// Final packet order for loggers that buffered transaction alerts.
/// The same signature can match several transactions. Retain the first
/// N of its already ranked records at the queue boundary.
#[derive(Default)]
pub struct AlertOrder {
    signatures: std::collections::BTreeMap<(u32, u32), (usize, usize)>,
}

impl AlertOrder {
    pub(crate) fn apply<T>(&self, records: &mut Vec<T>,
            mut entry: impl FnMut(&mut T) -> Option<((u32, u32), &mut usize)>) {
        let mut remaining = self.signatures.clone();
        records.retain_mut(|item| {
            let Some((key, position)) = entry(item) else { return true };
            let Some((rank, count)) = remaining.get_mut(&key) else { return true };
            if *count == 0 { return false }
            *count -= 1;
            *position = *rank;
            true
        });
    }
}

struct QueuedAlert {
    rank: usize,
    blocked: bool,
    source: AlertSource,
}

/// Host state and the current packet's verdict, shared by transaction
/// inspection on the wire and final inspection during flow cleanup.
pub(crate) struct Inspection<'a> {
    hosts: &'a mut crate::hostbits::Table,
    queue: Option<&'a mut AlertQueue>,
    rules: &'a [Rule],
}

impl<'a> Inspection<'a> {
    pub(crate) fn packet(hosts: &'a mut crate::hostbits::Table, queue: &'a mut AlertQueue, rules: &'a [Rule]) -> Self {
        Self { hosts, queue: Some(queue), rules }
    }

    pub fn finish(hosts: &'a mut crate::hostbits::Table) -> Self {
        Self { hosts, queue: None, rules: &[] }
    }

    pub fn host_test(&mut self, rule: &Rule, flow: &Flow, reverse: bool) -> bool {
        let (src, dst) = if reverse { (flow.dst, flow.src) } else { (flow.src, flow.dst) };
        let pending = self.queue.as_deref().map_or(&[][..], |q| q.host_updates.as_slice());
        self.hosts.test_pending(&rule.hosts, src, dst, flow.end.timestamp_micros(), pending, self.rules)
    }

    pub fn host_match(&mut self, rule: &Rule, flow: &Flow, reverse: bool) -> bool {
        let (src, dst) = if reverse { (flow.dst, flow.src) } else { (flow.src, flow.dst) };
        self.hosts.evaluate_ips(&rule.hosts, src, dst, flow.end.timestamp_micros())
    }

    pub(crate) fn flush_pair(&mut self, flow: &mut Flow, first: bool, selected: crate::rules::Selection<'_>,
                             replay: &Replay, counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
        // The two synthetic packets have separate alert limits
        // and rate decisions. Only flow actions survive across
        // deliveries or affect later wire packets.
        let tls_bypass = flow.bypassed && flow.tls.is_some();
        if tls_bypass { account_flush(flow, first, flow.end, counts, output)?; }
        let trace_pair = tls_bypass || flow.changing_from_http() &&
            (flow.http2.is_some() || flow.websocket.is_some());
        for direction in [first, !first] {
            // The trace belongs to this packet's logger queue. Even
            // when a pass suppresses inspection of the second packet,
            // the worker still delivers its trace.
            if trace_pair && output.tcp_trace_enabled() {
                trace_change(flow, direction, direction != first, flow.end, output)?;
            }
            if direction != first && (flow.passive_drop || flow.action.is_some()) {
                if trace_pair { output.complete_packet()?; }
                break
            }
            flow.with_protocol_flush(|flow| -> io::Result<()> {
                if !flow.bypassed && (flow.pgsql_tls || flow.pop3_tls) {
                    crate::frames::finish_upgrade(flow, usize::from(direction), selected.rules, counts, output)?;
                }
                self.flush_inspection(flow, direction, selected, replay, counts, output)?;
                output.complete_packet()
            })?;
        }
        flow.finish_flush_guess();
        Ok(())
    }

    pub(crate) fn flush_inspection(&mut self, flow: &mut Flow, direction: bool,
            selected: crate::rules::Selection<'_>, replay: &Replay, counts: &mut Stats,
            output: &mut impl Sink) -> io::Result<()> {
        if let Some(queue) = &mut self.queue { queue.guess_tx = replay.guess_tx; }
        crate::stream::protocol_flush(flow, direction, selected, counts, output, self.queue.as_deref_mut())?;
        self.protocol_flush(flow, direction, selected.rules, replay.guess_tx, counts, output)?;
        if flow.bypassed && flow.tls.is_some() {
            crate::tls::inspect_pending(flow, direction, selected, counts, output, self.hosts, None)?;
        }
        if !flow.passive_drop && flow.action.is_none() &&
                replay.tags.borrow_mut().flush(flow, direction) {
            output.tagged_flush(flow, direction)?;
        }
        Ok(())
    }

    /// Inspect one direction of a synthetic detect/log pair. A logger
    /// may retire a transaction between the two packets (e.g. SSH NEWKEYS).
    pub(crate) fn protocol_flush(&mut self, flow: &mut Flow, direction: bool, rules: &[Rule],
                                 guess_tx: bool, counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
        flow.prepare_flush_guess(usize::from(direction));
        let packet = flow.endpoint_packet(direction);
        for rule in rules.iter().filter(|r| r.protocol_flush()) {
            if !rule.matches(&packet, Some((flow, direction)), None) ||
                    !self.host_match(rule, flow, direction) { continue }
            if let Some(queue) = self.queue.as_deref_mut().filter(|_| flow.detection.http_upgrade()) {
                if flow.transaction_passed(rule.rank) { continue }
                if rule.apply_packet_alert(flow, direction, counts) {
                    flow.alerted = true;
                    queue.raw(rule.rank, counts, None);
                }
            } else if rule.application_alert(flow, direction, counts) {
                if guess_tx { flow.record_packet_guess(); }
                output.raw(flow, rule, direction, None, None)?;
            }
        }
        Ok(())
    }

    pub fn datagram(&mut self, tx: DatagramTx) {
        if let Some(queue) = &mut self.queue { queue.datagram = Some(tx); }
    }

    pub fn defer_dns_alert(&mut self, rank: usize, blocked: bool, counts: &mut Stats) -> bool {
        let Some(queue) = self.queue.as_deref_mut() else { return false };
        // matched() has charged the application alert already. The
        // shared queue accounts for its final position and any overflow.
        counts.alerts -= 1;
        queue.insert(QueuedAlert { rank, blocked, source: AlertSource::Dns }, counts);
        true
    }

    pub fn deferred_dns(&mut self, mixed: bool) -> Option<&mut Vec<(u64, crate::dns::Message, bool)>> {
        let queue = self.queue.as_deref_mut()?;
        if !mixed && queue.app_drop.is_none() { return None }
        Some(&mut queue.dns_logs)
    }

    pub fn passed(&self, rank: usize) -> bool {
        self.queue.as_ref().and_then(|q| q.app_pass).is_some_and(|limit| rank >= limit)
    }

    // Check every predicate before publishing either kind of bit.
    // Alert suppression and queue limits apply after the state update.
    pub fn publish(&mut self, rule: &Rule, rank: usize, flow: &Flow, reverse: bool,
                   bits: Option<&crate::hooks::Bits>) -> bool {
        if bits.is_some_and(|b| !b.allows(rule)) { return false }
        if !rule.hosts.is_empty() {
            // Packet predicates precede transaction post-match writes.
            // Later transactions on this packet can see the queued bits.
            if self.queue.is_some() {
                if rule.frame_rule {
                    if !rule.frame_header(flow) { return false }
                } else if !self.host_test(rule, flow, reverse) { return false }
                if let Some(queue) = self.queue.as_deref_mut() {
                    let (src, dst) = if reverse { (flow.dst, flow.src) } else { (flow.src, flow.dst) };
                    queue.host_updates.push((rank, src, dst, flow.end.timestamp_micros()));
                }
            } else if !rule.application_hosts(flow, reverse) { return false }
        }
        if let Some(bits) = bits { bits.record(rule); }
        true
    }

    pub fn matched(&mut self, rule: &Rule, rank: usize, tx: usize, flow: &mut Flow,
                   reverse: bool, counts: &mut Stats) -> bool {
        let decision = rule.application_decision(flow, reverse, counts);
        if decision == Decision::Skip { return false }
        rule.vars.apply(&mut flow.vars);
        let action = decision.action(rule.action);
        if let Some(queue) = self.queue.as_deref_mut() {
            rule.stage_action(Some(tx), flow, counts.ips, decision);
            if action == Action::Drop && counts.ips {
                queue.app_drop.get_or_insert((rank, Some(tx)));
                if let Some(ssh) = &mut flow.ssh { ssh.packet_drop = true; }
            } else if action == Action::Pass {
                queue.app_pass = Some(rank);
            }
        } else if action != Action::Alert && rule.applies_to_flow() {
            flow.action = Some(action);
        }
        rule.report_application_alert(flow, reverse, counts, decision)
    }
}

/// Message parsers hand off each transaction while its fields are
/// available. The packet filter runs once, before the first handoff.
#[derive(Clone, Copy)]
pub(crate) struct MessagePacket<'a> {
    pub packet: &'a Packet<'a>,
    pub reverse: bool,
    pub firewall: Option<(&'a crate::firewall::Firewall, &'a Replay<'a>, &'a crate::decoder_events::Wire<'a>)>,
}

impl MessagePacket<'_> {
    pub fn blocked(self, flow: &mut Flow, message: crate::firewall::Message,
                   counts: &mut Stats, output: &mut impl Sink) -> io::Result<bool> {
        self.blocked_messages(flow, [message], counts, output)
    }

    pub fn blocked_messages<'a>(self, flow: &mut Flow,
            messages: impl IntoIterator<Item = crate::firewall::Message<'a>>,
            counts: &mut Stats, output: &mut impl Sink) -> io::Result<bool> {
        let Some((fw, replay, wire)) = self.firewall else { return Ok(false) };
        if fw.filter_message(flow, self.packet, self.reverse, (replay, wire), counts, output)? {
            return Ok(true)
        }
        fw.messages(flow, self.packet, self.reverse, messages, counts, output)
    }
}

/// Parsers can release a message before the packet signature pass.
/// Build its metadata for application packet rules or transaction guessing.
pub(crate) struct PacketRules<'a> {
    pub selected: crate::rules::Selection<'a>,
    queue: &'a mut AlertQueue,
}

impl<'a> PacketRules<'a> {
    pub(crate) fn new(selected: crate::rules::Selection<'a>, queue: &'a mut AlertQueue) -> Self {
        Self { selected, queue }
    }

    pub(crate) fn capture(&mut self, app: Application, id: u64,
                          log: impl FnOnce() -> io::Result<serde_json::Value>) -> io::Result<()> {
        if self.selected.packet_app(app) || self.queue.guess_tx && !self.selected.rules.is_empty() {
            self.queue.datagram = Some(DatagramTx::new(app, id, log()?));
        }
        Ok(())
    }
}

/// Keep alert metadata until the ranked packet queue has been written.
pub(crate) struct DatagramTx {
    pub app: Application,
    pub id: u64,
    pub log: serde_json::Value,
    pub alerts: u16,
}

impl DatagramTx {
    pub(crate) fn visible(&self, proto: Protocol, guess: bool, limit: u8) -> bool {
        self.alerts <= u16::from(limit) && (proto == Protocol::Udp || guess)
    }

    pub(crate) fn new(app: Application, id: u64, log: serde_json::Value) -> Self {
        Self { app, id, log, alerts: 0 }
    }
}

pub(crate) fn tftp_metadata(tx: &crate::tftp::Request) -> serde_json::Value {
    serde_json::json!({"packet": match tx.opcode { 1 => "read", 2 => "write", _ => "error" },
        "file":tx.filename, "mode":tx.mode})
}

pub struct AlertQueue {
    pub(crate) stream_vars: crate::variables::StreamCaptures,
    pub(crate) datagram: Option<DatagramTx>,
    guess_tx: bool,
    limit: usize,
    items: Vec<QueuedAlert>,
    silent: Vec<QueuedAlert>,
    overflow: u64,
    pub one_direction_http: Option<bool>,
    pub http_anomalies: Vec<(usize, bool, &'static str)>,
    pub http_transactions: Vec<(usize, bool)>,
    pub log_tls: bool,
    pub files: Vec<(usize, bool, Vec<u32>)>,
    pub app_drop: Option<(usize, Option<usize>)>,
    pub app_pass: Option<usize>,
    passive_drop: bool,
    dns_logs: Vec<(u64, crate::dns::Message, bool)>,
    host_updates: Vec<crate::hostbits::Pending>,
}

// Reassembly and the HTTP parser finish independently. A timeout
// packet can receive captures from both, but never from its peer.
#[derive(Default)]
pub(crate) struct TimeoutCaptures {
    alerts: [Option<Box<AlertQueue>>; 2],
    // Protocol rules decide on the packet header. A later stream or
    // transaction match can still contribute packet variables.
    protocol: [Vec<usize>; 2],
    trace: [Option<bool>; 2],
    response: Option<PendingHttpResponse>,
    request_unalerted: bool,
}

struct PendingHttpResponse {
    headers: bool,
    guess_raw: bool,
}

fn timeout_matches<'a>(flow: &mut Flow, dir: usize, selected: crate::rules::Selection<'a>,
                       counts: &mut Stats, hosts: &mut crate::hostbits::Table,
                       packet_actions: bool) -> Vec<&'a Rule> {
    let reverse = dir == 1;
    let packet = flow.endpoint_packet(reverse);
    let mut matches = Vec::new();
    for rule in selected.timeout_rules() {
        if !rule.matches(&packet, Some((flow, reverse)), None) ||
                !hosts.evaluate(&rule.hosts, &packet, flow.timeout_time.timestamp_micros()) { continue }
        if rule.disables_tx_log() { flow.confirm_config(Some(reverse)); }
        if rule.application_alert(flow, reverse, counts) {
            matches.push(rule);
        }
        if flow.action.is_some() || flow.passive_drop {
            if packet_actions {
                let actions = flow.packet_action.get_or_insert_with(Box::default);
                if flow.action == Some(Action::Pass) {
                    actions.record_pass(rule.rank, true);
                } else {
                    actions.record_drop(crate::flow::TransactionDrop { rank: rule.rank, tx: None,
                        visible: !rule.noalert }, true, counts.ips);
                }
            }
            break
        }
    }
    matches
}

impl TimeoutCaptures {
    // Finish the second timeout packet only after the request has
    // committed its flow decision. A pass still publishes captures
    // from its own packet, but suppresses inspection on later packets.
    pub(crate) fn resume_http<'a>(&mut self, flow: &mut Flow, mut rules: crate::rules::Selection<'a>,
                               counts: &mut Stats, output: &mut impl Sink,
                               hosts: &mut crate::hostbits::Table, guess_tx: bool)
                               -> io::Result<crate::rules::Selection<'a>> {
        let Some(response) = self.response.take() else { return Ok(rules) };
        self.request_unalerted = !flow.alerted;
        flow.packet_action = None;
        if flow.action.is_some() || flow.passive_drop {
            if output.tcp_trace_enabled() { crate::stream::trace::skip_http(flow, 1); }
            rules = crate::rules::Selection::from(&[][..]);
        } else if response.headers {
            if guess_tx { flow.prepare_packet_guess(1, true, true); }
            for rule in timeout_matches(flow, 1, rules, counts, hosts, true) {
                if guess_tx { flow.record_packet_guess(); }
                self.protocol[1].push(rule.rank);
            }
        }
        if let Some(mut raw) = flow.raw.take() {
            raw.finish(flow, rules, counts, output, response.guess_raw, Some(self), 1..2)?;
            flow.raw = Some(raw);
        }
        Ok(rules)
    }

    pub(crate) fn queue(&mut self, dir: usize, limit: usize) -> &mut AlertQueue {
        self.alerts[dir].get_or_insert_with(|| Box::new(AlertQueue::new(limit)))
    }

    pub(crate) fn activate(&mut self, flow: &mut Flow, dir: usize) {
        if let Some(queue) = &mut self.alerts[dir] {
            let mut vars = Vec::new();
            queue.stream_vars.publish(usize::MAX, &mut vars);
            if !vars.is_empty() { flow.vars.prepend_packet_vars(vars); }
        }
    }

    // Header and raw matches were counted when they entered the
    // queue. A later inspection may have found a higher priority pass.
    // An explicit alert on the pass itself still occupies its slot.
    fn visible(flow: &Flow, rank: usize, counts: &mut Stats) -> bool {
        if flow.packet_action.as_ref().and_then(|a| a.pass).is_some_and(|stop| rank > stop) {
            counts.alerts -= 1;
            return false
        }
        true
    }

    pub(crate) fn emit_raw(&mut self, flow: &Flow, dir: usize, rules: &[Rule], counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
        if let Some(queue) = self.alerts[dir].take() {
            for item in queue.items {
                if !Self::visible(flow, item.rank, counts) { continue }
                if let AlertSource::Raw(context) = item.source {
                    output.raw(flow, &rules[item.rank], dir == 1, None, context.as_deref())?;
                }
            }
        }
        Ok(())
    }

    pub(crate) fn emit(&mut self, flow: &mut Flow, dir: usize, rules: &[Rule], counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
        self.emit_raw(flow, dir, rules, counts, output)?;
        for rank in self.protocol[dir].drain(..) {
            if !Self::visible(flow, rank, counts) { continue }
            // The guess limit counts individual alerts. A later match
            // on the same packet cannot use up an earlier alert's slot.
            if let Some(state) = &mut flow.http { state.record_guess(None); }
            output.raw(flow, &rules[rank], dir == 1, None, None)?;
        }
        if let Some(after_first) = self.trace[dir].take() {
            trace_timeout(flow, dir, after_first, output)?;
        }
        if let Some(vars) = flow.vars.packet.take() {
            output.packet_vars(flow, dir == 1, None, &vars)?;
        }
        Ok(())
    }
}

impl AlertQueue {
    pub fn new(limit: usize) -> Self {
        Self { stream_vars: Default::default(), datagram: None, guess_tx: false, limit, items: Vec::new(), silent: Vec::new(), overflow: 0, one_direction_http: None, http_anomalies: Vec::new(), http_transactions: Vec::new(), log_tls: false, files: Vec::new(), app_drop: None, app_pass: None, passive_drop: false, dns_logs: Vec::new(), host_updates: Vec::new() }
    }

    fn emit_app_logs(&mut self, flow: &mut Flow, rules: &[Rule], output: &mut impl Sink, counts: &mut Stats) -> io::Result<()> {
        crate::smb::flush(flow, counts.packets, rules, output)?;
        crate::imap::flush(flow, counts.packets, output)?;
        crate::websocket::flush(flow, counts.packets, output)?;
        crate::smtp::flush(flow, output)?;
        if let Some(state) = &mut flow.ftp { state.finish_packet(); }
        if std::mem::take(&mut self.log_tls) {
            if let Some(state) = &flow.tls {
                output.tls(crate::tls::Event { flow, state, number: Some(counts.packets), trigger: None, alert: None, blocked: false })?;
            }
        }
        if let Some(reverse) = self.one_direction_http.take() {
            output.packet_anomaly(flow, counts.packets, reverse, "http",
                "APPLAYER_DETECT_PROTOCOL_ONLY_ONE_DIRECTION")?;
        }
        if self.files.is_empty() && self.http_anomalies.is_empty() && self.http_transactions.is_empty() {
            return Ok(())
        }
        // Each transaction runs the file, anomaly and protocol loggers
        // in that order. A pipeline can release several transactions
        // and files from an earlier ACK in a single packet.
        self.files.sort_by_key(|e| e.0);
        let mut files = self.files.drain(..).peekable();
        let mut anomalies = self.http_anomalies.drain(..).peekable();
        let mut transactions = self.http_transactions.drain(..).peekable();
        while let Some(id) = [files.peek().map(|e| e.0), anomalies.peek().map(|e| e.0),
                transactions.peek().map(|e| e.0)].into_iter().flatten().min() {
            let tx = flow.http.as_ref().and_then(|s| s.transaction(id));
            while let Some((_, reverse, file_sids)) = files.next_if(|e| e.0 == id) {
                if let Some(tx) = tx {
                    crate::http::Event { frame: None, flow, id, reverse, tx, number: Some(counts.packets),
                        rule: None, part: None, file: true, file_sids: &file_sids, detached: None, file_expired: false, stored: None, whole: None, payload: None, wire: None }
                        .emit_file(output, counts)?;
                }
            }
            while let Some((_, side, name)) = anomalies.next_if(|e| e.0 == id) {
                output.anomaly(flow, Some(counts.packets), side, "http", name, id)?;
            }
            if let (Some((_, reverse)), Some(tx)) = (transactions.next_if(|e| e.0 == id), tx) {
                output.http(crate::http::Event { frame: None, flow, id, tx, reverse, number: Some(counts.packets),
                    rule: None, part: None, file: false, file_sids: &[], detached: None, file_expired: false, stored: None, whole: None, payload: None, wire: None })?;
            }
        }
        Ok(())
    }

    pub(crate) fn emit_upgrade(&mut self, flow: &mut Flow, reverse: bool,
            trigger: Option<crate::stream::Trigger<'_>>, rules: &[Rule], counts: &mut Stats,
            output: &mut impl Sink) -> io::Result<()> {
        let rendered = flow.app_alerts.rendered.take();
        let order = self.merge_rendered(rendered.as_deref(), rules, counts, None);
        // Packet and stream matches share the transaction log limit.
        // Assign slots after sorting and applying packet-alert-max.
        self.include_silent();
        for item in &self.items {
            match &item.source {
                AlertSource::Raw(context) => {
                    if self.guess_tx { flow.record_packet_guess(); }
                    output.raw(flow, &rules[item.rank], reverse, None, context.as_deref())?;
                }
                AlertSource::SilentRaw if self.guess_tx => flow.record_packet_guess(),
                _ => {}
            }
        }
        self.items.retain(|item| matches!(item.source, AlertSource::Http(..)));
        self.emit_http(flow, flow.http.as_ref().unwrap(), trigger, None, rules, output)?;
        if let Some(order) = order { output.order_alerts(&order)?; }
        Ok(())
    }

    pub fn emit_http(&mut self, flow: &Flow, state: &crate::http::State,
                     upgrade: Option<crate::stream::Trigger<'_>>, files: Option<(usize, &[Vec<u32>; 2])>,
                     rules: &[Rule], output: &mut impl Sink) -> io::Result<()> {
        self.limit -= self.items.len();
        for item in self.items.drain(..) {
            if let AlertSource::Http(id, reverse) = item.source {
                let tx = state.transaction(id).ok_or_else(|| io::Error::other("missing HTTP alert transaction"))?;
                let file_sids = files.filter(|(txid, _)| *txid == id)
                    .map_or(&[][..], |(_, sids)| sids[usize::from(reverse)].as_slice());
                let rule = &rules[item.rank];
                let trigger = upgrade.filter(|_| reverse && rule.transaction_payload());
                output.http(crate::http::Event { frame: None, flow, tx, id, reverse, rule: Some(rule),
                    number: trigger.map(|t| t.number), part: None, file: false, detached: Some(state), file_expired: state.file_expired(id, None),
                    file_sids, stored: None, whole: state.whole(id), payload: trigger.map(|t| t.payload),
                    wire: trigger.and_then(|t| t.wire) })?;
            }
        }
        Ok(())
    }

    pub fn push(&mut self, rank: usize, blocked: bool, http: Option<(usize, bool)>, stats: &mut Stats) {
        let source = http.map_or(AlertSource::Packet, |(id, reverse)| AlertSource::Http(id, reverse));
        self.insert(QueuedAlert { rank, blocked, source }, stats);
    }

    pub fn tls(&mut self, rank: usize, dir: usize, blocked: bool, stats: &mut Stats) {
        self.insert(QueuedAlert { rank, blocked, source: AlertSource::Tls(dir) }, stats);
    }

    pub(crate) fn silent(&mut self, rank: usize) {
        self.silent.push(QueuedAlert { rank, blocked: false, source: AlertSource::Silent });
    }

    pub(crate) fn silent_raw(&mut self, rank: usize, app_header: bool) {
        if self.guess_tx || app_header {
            self.silent.push(QueuedAlert { rank, blocked: false, source: AlertSource::SilentRaw });
        }
    }

    // A silent match can consume a transaction metadata slot. Order
    // these after applying the alert limit, without charging the queue.
    fn include_silent(&mut self) {
        if self.silent.is_empty() { return }
        self.items.append(&mut self.silent);
        self.items.sort_by_key(|item| item.rank);
    }

    pub fn raw(&mut self, rank: usize, stats: &mut Stats, context: Option<Box<serde_json::Value>>) {
        self.insert(QueuedAlert { rank, blocked: false, source: AlertSource::Raw(context) }, stats);
    }

    fn merge_rendered(&mut self, rendered: Option<&crate::hooks::Rendered>, rules: &[Rule], stats: &mut Stats,
                      pass: Option<usize>) -> Option<AlertOrder> {
        if let Some(rank) = pass {
            let before = self.items.len();
            self.items.retain(|item| item.rank <= rank);
            stats.alerts -= (before - self.items.len()) as u64;
        }
        let rendered = rendered?;
        if rendered.displaced.is_empty() && (rendered.ranks.is_empty() ||
                pass.is_none() && self.items.is_empty() && rendered.ranks.len() == 1 &&
                rules[rendered.ranks[0]].tags.is_empty()) {
            return None
        }
        // The parser already charged each rendered alert. Reinsert it
        // into the packet queue without repeating actions or side effects.
        let mut order = AlertOrder::default();
        for &rank in &rendered.displaced {
            let rule = &rules[rank];
            order.signatures.insert((rule.gid, rule.sid), (rank, 0));
        }
        stats.alerts -= rendered.ranks.len() as u64;
        for &rank in &rendered.ranks {
            let rule = &rules[rank];
            order.signatures.insert((rule.gid, rule.sid), (rank, 0));
            if pass.is_none_or(|end| rank <= end) {
                self.insert(QueuedAlert { rank, blocked: false, source: AlertSource::Rendered }, stats);
            }
        }
        for item in &self.items {
            let rule = &rules[item.rank];
            order.signatures.entry((rule.gid, rule.sid)).or_insert((item.rank, 0)).1 += 1;
        }
        Some(order)
    }

    fn insert(&mut self, alert: QueuedAlert, stats: &mut Stats) {
        // A signature can match several pipelined transactions on one
        // packet. AlertQueueSortHelper presents the newest one first.
        let key = |item: &QueuedAlert| {
            let tx = if let AlertSource::Http(id, _) = item.source { Some(id) } else { None };
            (item.rank, std::cmp::Reverse(tx))
        };
        let index = self.items.partition_point(|item| key(item) <= key(&alert));
        if self.items.len() == self.limit {
            self.overflow += 1;
            stats.overflow += 1;
            if index == self.limit { return }
            self.items.pop();
        } else {
            stats.alerts += 1;
        }
        self.items.insert(index, alert);
    }
}

pub struct Replay<'a> {
    pub payload_limit: usize,
    pub(crate) detect_only: crate::app_proto::DetectionOnly,
    pub dcerpc: [crate::config::ParserMode; 2],
    pub dcerpc_settings: crate::dcerpc::Settings,
    pub sip: [crate::config::ParserMode; 2],
    pub smb_settings: crate::smb::Settings,
    pub log_frames: bool,
    pub smb_budget: crate::smb::Budget,
    pub alert_limit: usize,
    pub websocket: Option<crate::websocket::Settings>,
    pub http2: bool,
    pub probes: crate::app_proto::TcpProbes,
    pub doh2: bool,
    pub h2_limits: crate::http2::Limits,
    pub guess_tx: bool,
    pub http_profiles: std::sync::Arc<crate::http::policy::Profiles>,
    pub tags: std::cell::RefCell<crate::tag::Table>,
    pub ranges: crate::ranges::Shared,
    pub expectations: crate::ftp::data::Shared,
    pub ftp: crate::ftp::Config,
    pub mime: &'a crate::smtp::Settings,
    pub firewall: bool,
    pub firewall_headers: bool,
    pub firewall_magic: [Option<std::sync::Arc<str>>; 2],
    pub inline: bool,
    pub check_overlap: bool,
    pub raw_enabled: bool,
    pub detection_enabled: bool,
    pub inspect_files: bool,
    pub chunk: [usize; 2],
    pub ssh_handling: crate::encryption::EncryptionHandling,
    pub bypass_tls: bool,
    pub inspect_encrypted: bool,
    pub hassh: bool,
    pub smtp_enabled: bool,
    pub disable_ja3: bool,
    pub firewall_ja3: bool,
    pub budget: &'a crate::stream::Budget,
}

// None resumes inspection. Some stops this packet and carries its
// inline verdict, independently of the next packet on the same flow.
#[allow(clippy::too_many_arguments)]
fn handle_parser_failure(flow: &mut Flow, packet: &Packet, reverse: bool, inner: bool,
                         wire: crate::decoder_events::Wire, events: crate::stream_events::StreamEvents,
                         counts: &mut Stats, output: &mut impl Sink) -> io::Result<Option<bool>> {
    use crate::stream::exception::{decide, Decision};
    let policy = counts.app_error_policy.unwrap_or(ParserPolicy::Ignore);
    if !inner && policy != ParserPolicy::Ignore {
        if let Some(log) = output.pcap_log() { log.no_inspection(); }
    }
    match decide(flow, policy, counts.ips) {
        Decision::Inspect => Ok(None),
        Decision::Skip => {
            trace_wire(output, flow, packet, wire.number, reverse, events, None)?;
            Ok(Some(false))
        }
        Decision::Block(reject) => {
            trace_wire(output, flow, packet, wire.number, reverse, events, Some("applayer error"))?;
            counts.app_error_drops += 1;
            counts.app_error_rejects += u64::from(reject.is_some());
            output.dropped(DropEvent { interface: wire.interface, timestamp_carry: wire.ingress.timestamp_carry, reject,
                time: wire.time, number: wire.number, packet, tracked: Some((flow, reverse)),
                rule: None, first: true, tx: None, reason: Some("applayer error") })?;
            Ok(Some(true))
        }
    }
}

// Ordered offline processing shares inspection state across flows, while
// EVE still uses the least recent active queue in the requested runmode.
// Real workers get the same clock directly from the dispatch coordinator.
#[derive(Default)]
struct ReplayClock {
    ordered: Option<Box<crate::workers::Timeline>>,
    current: Option<PacketTime>,
    sampled: std::cell::Cell<Option<PacketTime>>,
    first_in_file: bool,
}

impl ReplayClock {
    fn new(queues: usize) -> Self {
        Self {
            ordered: (queues != 0).then(|| Box::new(crate::workers::Timeline::new(queues))),
            ..Default::default()
        }
    }

    fn observe(&mut self, stamp: impl Into<PacketTime>) {
        let time = stamp.into();
        if self.current.is_none() || self.first_in_file {
            self.first_in_file = false;
            self.sampled.set(Some(time));
            if let Some(state) = self.ordered.as_mut() { state.initialize(time); }
        }
        self.current = Some(time);
    }

    fn record(&mut self, packet: Option<&Packet>, flows: &Table) {
        if let (Some(times), Some(time)) = (self.ordered.as_deref_mut(), self.current) {
            let index = times.route(packet.and_then(|p| flows.replay_queue_key(p)));
            times.record(index, time, std::time::Instant::now());
        }
    }

    fn timestamp(&self) -> Option<PacketTime> {
        self.timestamp_at(self.current)
    }

    fn timestamp_at(&self, stamp: Option<PacketTime>) -> Option<PacketTime> {
        let now = stamp?;
        let current = self.ordered.as_ref().map_or(now, |state| state.timestamp(now, std::time::Instant::now()));
        // The all-zero timestamp marks an unset packet clock. Reuse
        // the last sampled minimum for synthetic output only. Wire
        // events and flow endpoints keep their actual packet times.
        if current.time != DateTime::UNIX_EPOCH { self.sampled.set(Some(current)); }
        self.sampled.get().or(Some(current))
    }
}

// A pass skips later detection. Logging still observes every TCP
// state transition and the same pre-prune windows as inspected traffic.
fn trace_packet(flow: &mut Flow, packet: &Packet, number: u64, reverse: bool,
                transport: Option<&Replay>, (events, reason): (crate::rules::StreamEvents, Option<&str>),
                output: &mut impl Sink) -> io::Result<()> {
    if packet.proto != Protocol::Tcp || !output.tcp_trace_enabled() { return Ok(()) }
    let dir = usize::from(reverse);
    if let Some(replay) = transport.filter(|r| !r.firewall) {
        if flow.http.is_some() && flow.session.disable_raw {
            crate::stream::trace::observe_http(flow, dir, packet);
        } else if replay.inline && flow.session.disable_raw {
            crate::stream::trace::observe_tls(flow, dir, packet);
        } else if !flow.session.disable_raw && flow.tls.is_some() {
            crate::stream::trace::tls_notifications(flow, dir, packet);
        }
    }
    trace_wire(output, flow, packet, number, reverse, events, reason)?;
    if !flow.rejected_reset(packet) && !events.rejected_close_wait() {
        crate::stream::trace::prune(flow, dir);
    }
    Ok(())
}

fn trace_wire(output: &mut impl Sink, flow: &Flow, packet: &Packet, number: u64,
              reverse: bool, events: crate::rules::StreamEvents, reason: Option<&str>) -> io::Result<()> {
    if packet.proto == Protocol::Tcp && output.tcp_trace_enabled() {
        output.tcp_trace(crate::stream_events::Trace {
            flush_time: None, after_first: false,
            flow, packet: Some(packet), number: Some(number), reverse, events, reason,
        })?;
    }
    Ok(())
}

/// A shutdown flush is injected only when a worker still owns flows
/// requiring a final round of stream or application inspection.
fn trace_timeout(flow: &mut Flow, dir: usize, after_first: bool, output: &mut impl Sink) -> io::Result<()> {
    // Inline EOF closes the header block after the last payload
    // inspection. Its raw trigger remains set for the peer trace.
    if dir == 0 && flow.http.as_ref().is_some_and(|s| s.inline_header_eof()) {
        flow.session.trace_log.get_or_insert_with(Box::default)[0].uninspected = true;
    }
    if let Some(trace) = flow.session.trace_log.as_mut() {
        if !trace[dir].depth_seen && (dir == 1 || !trace[1].failed_eof || trace[0].failed_eof) {
            trace[dir].detected = true;
        }
    }
    output.tcp_trace(crate::stream_events::Trace {
        flush_time: None, after_first,
        flow, packet: None, number: None, reverse: dir != 0,
        events: Default::default(),
        reason: flow.packet_action.as_ref().and_then(|a| a.active_drop()).map(|_| "rules"),
    })?;
    crate::stream::trace::prune(flow, dir);
    Ok(())
}

pub(crate) fn trace_change(flow: &Flow, reverse: bool, after_first: bool, time: DateTime<Utc>,
                           output: &mut impl Sink) -> io::Result<()> {
    output.tcp_trace(crate::stream_events::Trace {
        flush_time: Some(time), after_first, flow, packet: None, number: None, reverse,
        events: Default::default(),
        reason: flow.packet_action.as_ref().filter(|_| flow.protocol_switching && flow.detection.http_upgrade())
            .and_then(|a| a.active_drop()).map(|_| "rules"),
    })
}

// Protocol changes and encrypted streams flush detection and logging
// in both directions, before the packet that caused the transition.
pub(crate) fn detect_flush(flow: &Flow, first: bool, time: DateTime<Utc>,
                           counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
    if output.tcp_trace_enabled() {
        for reverse in [first, !first] {
            trace_change(flow, reverse, reverse != first, time, output)?;
        }
    }
    account_flush(flow, first, time, counts, output)
}

pub(crate) fn account_flush(flow: &Flow, first: bool, time: DateTime<Utc>,
                 counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
    counts.tcp_pseudo += 2;
    if let Some(log) = output.pcap_log() { log.change(flow, first, time, counts)?; }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn sweep(time: DateTime<Utc>, cursor: Option<u64>, flows: &mut Table, clock: &ReplayClock,
         replay: &Replay, control: &mut crate::control::Control, counts: &mut Stats, output: &mut impl Sink) -> io::Result<u64> {
    let pending = drain_timeouts(|| flows.sweep(time), cursor, clock, replay, control, counts, output)?;
    flows.maintain(time, counts.memory.pressure);
    Ok(pending)
}

// Finish the startup allocation even on a short file. A new unit of
// manager work can then be due on the last observed packet clock. This
// applies both at EOF and while waiting for the next file in a directory.
#[allow(clippy::too_many_arguments)]
fn replay_boundary(time: DateTime<Utc>, cursor: Option<u64>, flows: &mut Table, clock: &ReplayClock,
                   replay: &Replay, control: &mut crate::control::Control, counts: &mut Stats,
                   output: &mut impl Sink) -> io::Result<()> {
    let initial = flows.finish_initial();
    for _ in 0..=usize::from(initial) {
        if !flows.work_due(time) { break }
        let mut batch = flows.manager_pass(time, counts.memory.pressure)?;
        drain_timeouts(|| Ok(batch.next()), cursor, clock, replay, control, counts, output)?;
    }
    Ok(())
}

fn drain_timeouts(mut next: impl FnMut() -> io::Result<Option<Flow>>, cursor: Option<u64>, clock: &ReplayClock,
                  replay: &Replay, control: &mut crate::control::Control, counts: &mut Stats, output: &mut impl Sink) -> io::Result<u64> {
    let (mut expired, mut pending) = (0, 0);
    while let Some(mut flow) = next()? {
        if let Some(number) = cursor { flow.last_packet = number; }
        expired += 1;
        pending += u64::from(!flow.recycle);
        finish(flow, clock.timestamp(), replay, control.firewall.as_deref(), &mut control.hosts, &control.rules, counts, output)?;
    }
    // The next packet may reuse an expired tuple and its public ID.
    if expired > 0 { counts.retired.sweep(expired, pending); }
    if expired > pending { output.finish_flows()?; }
    Ok(pending)
}

#[allow(clippy::too_many_arguments)]
fn finish(mut flow: Flow, timestamp: Option<PacketTime>, replay: &Replay, firewall: Option<&crate::firewall::Firewall>, hosts: &mut crate::hostbits::Table, compiled: &crate::rules::Compiled, counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
    flow.clear_config();
    flow.payload_matches = None;
    counts.retired.start(&flow, counts.ips);
    if let Some(history) = &mut flow.payloads { history.retire(); }
    flow.app_alerts = Default::default();
    let stamp = timestamp.unwrap_or(PacketTime { time: flow.end, carry: flow.end_carry });
    flow.timeout_time = stamp.time;
    flow.timeout_carry = stamp.carry;
    if let Some(name) = flow.first_interface.take() { flow.interface = Some(name); }
    if flow.detection.upgrading() {
        for name in ["APPLAYER_UNEXPECTED_PROTOCOL", "APPLAYER_NO_TLS_AFTER_STARTTLS"] {
            output.anomaly(&flow, None, false, "unknown", name, 0)?;
        }
    }
    let stopped = flow.action == Some(Action::Drop) || flow.firewall.blocked || flow.bypassed;
    // A passive SMB response can identify the flow at EOF, before
    // either parser or detection-only rules see another packet. The
    // first delivery reverses the inferred orientation. Both pending
    // deliveries then face the client.
    let smb_pickup = !stopped && !replay.inline && flow.session.reversed_detection &&
        flow.detection.current() == Application::Unknown &&
        (flow.smb.is_some() || flow.detection.probing(Application::Smb));
    if smb_pickup { flow.detection.identify_at_eof(Application::Smb); }
    flow.detection.finish_upgrade(replay.inline);
    // A reset or inline inspection can retire the last transaction
    // before the final ACK. With no EOF work, the silent peer never
    // resolves the pending protocol counter.
    let one_sided = (replay.inline || flow.flags.iter().any(|flags| flags & 4 != 0)) &&
        (flow.ldap.is_some() || flow.rdp.is_some() || flow.rfb.is_some() || flow.pgsql.is_some() ||
         flow.dns.is_some() || flow.mqtt.is_some() || flow.sip.is_some() || flow.telnet.is_some());
    let missing_peer = (one_sided || replay.inline && (flow.krb.is_some() || flow.dnp3.is_some() ||
        flow.enip.as_ref().is_some_and(|s| s.requests_only()))) &&
        !flow.needs_reassembly();
    flow.vars.packet = None;
    flow.packet_action = None;
    flow.packet_reject = None;
    let selected = if flow.action == Some(Action::Pass) || flow.inspection_dropped(counts.ips) ||
            flow.passive_drop || flow.firewall.pass_flow {
        crate::rules::Selection::from(&[][..])
    } else { compiled.select(flow.context.tenant_id) };
    let rules = selected.rules;
    // A parser first selected on the synthetic EOF packet contributes
    // transactions, but no protocol-detection counter on a wire packet.
    let reset_inspection = flow.reset_inspection();
    // A passive raw group on the missing side supplies an EOF packet
    // even after the peer reset. That probe still counts the flow.
    let reset_probe = !replay.inline && flow.session.received_reset(0) &&
        flow.raw.as_ref().is_some_and(|raw| (0..2).any(|dir|
            flow.progress[dir].stored_end.is_none() && raw.awaiting_edge(&flow, dir)));
    let reset_before_parse = !replay.inline && flow.session.reset_before_parse &&
        (flow.session.received_reset(0) || flow.session.received_reset(1));
    let late_response = flow.session.asymmetric && flow.packets[0] == 0 &&
        flow.http.as_ref().is_some_and(|http| !http.detected());
    // A reset before the first command leaves the peer unresolved.
    // Passive detection can complete on the server timeout packet even
    // when the raw byte cursor has already reached the end of the reply.
    let reset_command = flow.transactions == 0 &&
        ((flow.ftp.as_ref().is_some_and(|s| !replay.inline || !s.saw_request()) || flow.smtp.is_some()) &&
            flow.flags[1] & 4 != 0 && (replay.inline || !crate::flow::needs_timeout(&flow, 1, false)) ||
         flow.dcerpc.as_ref().is_some_and(|s| s.partial_first_request()) &&
            flow.flags[0] & 4 != 0 && !flow.detection.side_complete(1));
    if (flow.action == Some(Action::Pass) || flow.passive_drop) && flow.http.is_some() &&
            output.tcp_trace_enabled() {
        crate::stream::trace::skip_http(&mut flow, 0);
    }
    let mut timeout_packets = [false; 2];
    let mut smtp_reply_trace = None;
    let mut connect_reply_trace = None;
    let mut upgrade_reply_trace = None;
    let mut tls_reply_trace = None;
    let mut ssh_reply_trace = false;
    let was_alerted = flow.alerted;
    let visible_before = counts.file_alerts();
    let http = flow.http.is_some() || flow.http2.is_some();
    if flow.proto == Protocol::Tcp && !stopped && flow.nfs.is_some() &&
            (output.tcp_trace_enabled() || selected.packet_app(Application::Nfs) ||
                flow.raw.as_ref().is_some_and(|raw| raw.pending(0) || raw.pending(1))) {
        crate::nfs::drain(&mut flow, counts);
        if flow.nfs.as_ref().is_some_and(|state| state.detected) {
            flow.detection.identify_at_eof(Application::Nfs);
        }
    }
    if !stopped && flow.imap.is_some() && flow.detection.current() == Application::Unknown &&
            selected.packet_app(Application::Imap) {
        crate::imap::drain(&mut flow, 0, rules, counts);
    }
    // A CONNECT flow can still be probing the new stream at EOF.
    // Inline detection reports this change on the first timeout
    // packet. A passive probe would notify a later wire packet.
    let tunnel_eof = replay.inline && flow.unidentified_tunnel() && !flow.connect_at_depth(true) &&
        !flow.connect_pending &&
        flow.detection.current() == Application::Http && flow.tcp_state != "closed" &&
        flow.action.is_none() && !stopped;
    let mut traced_request = false;
    if flow.connect_at_depth(replay.inline) && !stopped {
        for dir in 0..2 {
            if crate::flow::needs_timeout(&flow, dir, false) {
                if dir == 1 && output.tcp_trace_enabled() && crate::flow::needs_timeout(&flow, 0, false) {
                    trace_timeout(&mut flow, 0, false, output)?;
                    traced_request = true;
                }
                let first = (dir == 1) ^ replay.inline;
                detect_flush(&flow, first, flow.timeout_time, counts, output)?;
                Inspection::finish(hosts).flush_pair(&mut flow, first, selected,
                    replay, counts, output)?;
            }
        }
    }
    // A STARTTLS exchange ending before any encrypted bytes has
    // the same inline notification on the first timeout packet.
    // An IMAP client stream stopped at its depth has no EOF
    // delivery for a replacement parser. Preserve the expected TLS
    // protocol on the last completed exchange.
    let starttls_eof = flow.pending_starttls().filter(|_| replay.inline && flow.tls.is_none() &&
        !(flow.imap_tls && flow.progress[0].at_depth()) &&
        flow.tcp_state != "closed" && flow.action.is_none() && !stopped &&
        !flow.detection.identified_without_parser());
    if tunnel_eof || starttls_eof.is_some() {
        if let Some(app) = starttls_eof { flow.detection.starttls_eof(app); }
        else { flow.detection.fail_tunnel(true); }
        flow.session.change_at = None;
        let packet = flow.endpoint_packet(false);
        for rule in rules.iter().filter(|r| r.detection_only()) {
            if rule.matches(&packet, Some((&flow, false)), None) &&
                    hosts.evaluate(&rule.hosts, &packet, flow.timeout_time.timestamp_micros()) &&
                    rule.application_alert(&mut flow, false, counts) {
                output.raw(&flow, rule, false, None, None)?;
            }
            if flow.action.is_some() || flow.passive_drop { break }
        }
    }
    let http_packets = http && selected.timeout_rules().any(Rule::protocol_only);
    let protocol_packets = flow.proto == Protocol::Tcp && flow.action.is_none() &&
        flow.pending_starttls().is_none() &&
        !flow.http2.as_ref().is_some_and(|s| s.passive_drop) &&
        selected.timeout_rules().any(|r| r.config_timeout() || (http && r.protocol_only()) || r.packet_protocol_matches(&flow));
    let mut captures = TimeoutCaptures::default();
    let collect = selected.timeout_captures(&flow);
    // A stream or transaction rule can decide either timeout packet.
    // Keep those packets separate even with no packet variables.
    let split_http = !replay.inline && !stopped && !flow.protocol_switching && !flow.tunnel &&
        flow.http.as_ref().is_some_and(|s| !s.pending_connect() &&
            (collect || http_packets && protocol_packets || !rules.is_empty() && s.inspection_enabled() ||
             output.tcp_trace_enabled()));
    if !flow.inspection_dropped(counts.ips) &&
            (protocol_packets || output.tcp_trace_enabled() || output.pcap_log().is_some()) {
        // Worker traces precede final protocol accounting. Project the
        // outcome of exhausted probes without exposing it to packet rules.
        if output.tcp_trace_enabled() && !stopped && flow.transactions == 0 &&
                (flow.unidentified_tunnel() && !flow.connect_at_depth(replay.inline) ||
                replay.probes.exhausted_at_eof(&flow) || flow.detection.name().is_none() &&
                    !flow.protocol_change() && matches!(flow.tcp_state, "established" | "fin_wait1") &&
                    (0..2).any(|d| replay.probes.after_gap(&flow, d, true))) {
            // The reset can leave the response for the second timeout.
            let response = flow.session.received_reset(1) && flow.session.reset_pending[1];
            let log = flow.session.trace_log.get_or_insert_with(Box::default);
            log[0].failed_eof = !response;
            log[1].failed_eof = true;
        }
        let mut after_first = false;
        for (dir, timeout) in timeout_packets.iter_mut().enumerate() {
            if crate::flow::needs_timeout(&flow, dir, http_packets && protocol_packets) {
                *timeout = true;
                if !output.tcp_trace_enabled() { continue }
                if dir == 0 && traced_request {
                    after_first = true;
                    continue
                }
                if split_http {
                    // The request trace also shows the response trigger
                    // that was pending before the first delivery.
                    if dir == 0 && flow.raw.as_ref().is_some_and(|raw| raw.triggered(1)) {
                        flow.session.trace_log.get_or_insert_with(Box::default)[1].trigger = true;
                    }
                    captures.trace[dir] = Some(after_first);
                    after_first = true;
                    continue
                }
                // An already closed SSH response lets the request
                // timeout publish the transaction on its own packet.
                if dir == 1 && after_first && flow.ssh.as_ref().is_some_and(|s| s.request_closes()) {
                    ssh_reply_trace = true;
                    continue
                }
                if dir == 1 && flow.tls.as_ref().is_some_and(|s| s.framing()) {
                    tls_reply_trace = Some(after_first);
                    continue
                }
                // A successful tunnel response can first arrive at EOF.
                // Its protocol-change flush precedes this timeout record.
                if dir == 1 && flow.http.as_ref().is_some_and(|s| s.pending_connect() || s.framing() ||
                        flow.action == Some(Action::Pass) || flow.passive_drop) {
                    connect_reply_trace = Some(after_first);
                    continue
                }
                // HTTP/2 and WebSocket finish their request loggers
                // before delivering a pending response frame.
                if dir == 1 && (flow.http2.is_some() || flow.websocket.is_some()) {
                    upgrade_reply_trace = Some(after_first);
                    continue
                }
                // SMTP frame inspection closes the request group
                // before logging reply alerts, even if only the
                // response stream needs a timeout.
                if dir == 1 && flow.smtp.as_ref().is_some_and(|s| s.separate_frame_timeouts() ||
                        flow.streams[1].as_ref().is_some_and(|stream| stream.pending_len(flow.raw.as_deref(), 1) > 0)) {
                    smtp_reply_trace = Some(after_first);
                    continue
                }
                trace_timeout(&mut flow, dir, after_first, output)?;
                after_first = true;
            }
        }
    }
    // A SYN without a valid peer handshake can retain speculative
    // request bytes. It never reaches stream EOF delivery.
    if flow.tcp_state == "syn_sent" && !flow.session.asynchronous &&
            flow.http.as_ref().is_some_and(|h| !h.detected()) {
        flow.http = None;
    }
    crate::http::drain(&mut flow, collect || split_http);
    if split_http && flow.http.as_ref().is_some_and(|h| h.separate_response()) {
        captures.response = Some(PendingHttpResponse {
            headers: protocol_packets && timeout_packets[1],
            guess_raw: replay.guess_tx && !protocol_packets,
        });
    }
    let mut http_finished = false;
    // A stream policy can end an inline flow before a transaction
    // completes. The worker still owns it, but there is no timeout
    // inspection to deliver unfinished transactions to the loggers.
    let reassembly_drop = flow.action == Some(Action::Drop) && matches!(flow.reassembly_error,
        Some(ParserPolicy::DropFlow | ParserPolicy::Reject | ParserPolicy::RejectBoth));
    let ftp_guess = !reassembly_drop && replay.guess_tx && flow.ftp.is_some() &&
        (protocol_packets || flow.raw.as_ref().is_some_and(|raw| raw.pending(0) || raw.pending(1)));
    if ftp_guess { crate::ftp::drain(&mut flow, replay.inline, selected, counts, output)?; }
    // A drained request may finish an RPC or a file. Log that group
    // before emitting alerts on the synthetic response packet.
    let mut response_alerts = Vec::new();
    if protocol_packets {
        if replay.guess_tx { crate::smtp::drain(&mut flow, counts); }
        // Flow timeout packets go through protocol-only detection too.
        // They have endpoints and direction, but no capture number or payload.
        for (dir, process) in timeout_packets.into_iter().enumerate() {
            if !process || dir == 1 && captures.response.is_some() { continue }
            // A peer first delivered at EOF contributes its protocol
            // before packet signatures inspect that direction.
            if flow.tls.is_some() {
                crate::tls::drain(&mut flow, dir, selected, counts);
            }
            // A CONNECT accepted on the server timeout packet flushes
            // its two detect/log packets before that packet's alerts.
            if dir == 1 && flow.http.as_ref().is_some_and(|s| s.pending_connect()) {
                output.complete_packet()?;
                crate::http::finish(&mut flow, selected, counts, output, hosts, replay, &mut captures)?;
                http_finished = true;
            }
            if replay.guess_tx {
                crate::http2::drain(&mut flow, dir, counts, &replay.ranges);
                crate::websocket::drain(&mut flow, dir, counts);
                crate::krb::drain(&mut flow, dir, counts);
                crate::rdp::drain(&mut flow, dir, counts);
                crate::rfb::drain(&mut flow, dir);
                crate::pop3::drain(&mut flow, dir, counts);
                crate::imap::drain(&mut flow, dir, rules, counts);
                crate::template::drain(&mut flow, dir, counts);
                crate::modbus::drain(&mut flow, dir, counts);
                crate::enip::drain(&mut flow, dir, counts);
                crate::dnp3::drain(&mut flow, dir, counts);
                flow.prepare_packet_guess(dir, true, true);
            }
            let reverse = dir == 1 || smb_pickup;
            let matches = timeout_matches(&mut flow, usize::from(reverse), selected, counts, hosts, captures.response.is_some());
            for rule in matches {
                let defer = (split_http || reverse && connect_reply_trace.is_some()) &&
                    !http_finished && rule.protocol_only() && flow.action.is_none();
                if replay.guess_tx {
                    flow.record_packet_guess();
                    if let Some(state) = flow.http.as_mut().filter(|_| !defer) {
                        state.record_guess(None);
                    }
                    if let Some(state) = &mut flow.tls {
                        state.packet_alerts = state.packet_alerts.saturating_add(1);
                    }
                    if let Some(state) = &mut flow.dns {
                        if let [(_, msg)] = state.pending[dir].as_mut_slice() {
                            msg.packet_alerts = msg.packet_alerts.saturating_add(1);
                        }
                    }
                }
                if reverse && !replay.guess_tx && !reassembly_drop && !flow.firewall.blocked &&
                        (flow.nfs.is_some() || flow.dcerpc.is_some()) {
                    response_alerts.push(rule);
                } else if defer {
                    captures.protocol[dir].push(rule.rank);
                } else {
                    output.raw(&flow, rule, reverse, None, None)?;
                }
            }
            if flow.ssh.is_some() { crate::ssh::timeout(&mut flow, dir, selected, counts, output, &mut Inspection::finish(hosts))?; }
            if flow.action.is_some() || flow.passive_drop { break }
        }
    }
    if ssh_reply_trace {
        if !protocol_packets { crate::ssh::timeout(&mut flow, 0, selected, counts, output, &mut Inspection::finish(hosts))?; }
        trace_timeout(&mut flow, 1, true, output)?;
    }
    if let Some(fw) = firewall { fw.finish(&mut flow, counts, output)?; }
    if let Some(mut raw) = flow.raw.take() {
        // The last ACK can be the first to expose encrypted data.
        // Apply the payload mask to the timeout packet as on the wire.
        flow.skip_payload |= flow.tls.as_ref().is_some_and(|s| s.mask_payload(replay.inspect_encrypted));
        let raw_guess = replay.guess_tx && !protocol_packets;
        if raw_guess && selected.packet_app(Application::Pgsql) && (raw.pending(0) || raw.pending(1)) {
            crate::pgsql::drain(&mut flow, counts);
        }
        // A frame matched on the synthetic packet is emitted
        // before raw content alerts on the same side.
        let ordered_http = !http_finished && flow.http.as_ref().is_some_and(|http|
            http.request_gap_eof(&flow) || http.framing() && selected.http_frame_rules().next().is_some());
        let end = if captures.response.is_some() { 1 } else { 2 };
        let first = raw.finish(&mut flow, selected, counts, output, raw_guess,
            (collect || ordered_http || end == 1).then_some(&mut captures), 0..end)?;
        if flow.http.is_none() || http_finished || flow.bypassed || flow.action == Some(Action::Drop) {
            for dir in 0..2 {
                captures.activate(&mut flow, dir);
                captures.emit(&mut flow, dir, rules, counts, output)?;
            }
        }
        if first == Some(1) && timeout_packets[0] && output.pcap_log().is_some() {
            // The request timeout already ran before the response
            // raised its alert. Retire its acknowledged segments and
            // omit that earlier packet from the conditional capture.
            timeout_packets[0] = false;
            flow.raw = Some(raw);
            crate::stream::segments::prune(&mut flow, 0, replay);
            flow.raw = None;
        } else if ordered_http || split_http || upgrade_reply_trace.is_some() ||
                smtp_reply_trace.is_some() || connect_reply_trace.is_some() || tls_reply_trace.is_some() ||
                flow.streams.iter().enumerate().any(|(dir, s)|
                s.as_ref().is_some_and(|s| s.inline_source(Some(&raw), dir).is_some())) {
            // An incomplete application record still refers to the raw
            // buffer during the protocol-specific EOF delivery. Pending
            // reply traces also need their inspection cursors.
            flow.raw = Some(raw);
        }
    }
    if flow.smb.is_some() {
        crate::smb::finish(&mut flow, selected, counts, output)?;
        // The sender probe can complete on an asynchronous stream
        // even when detection is disabled. Without a peer probe or
        // pending EOF work there is no inspection to charge the flow to.
        let uninspected = flow.session.asynchronous && !replay.detection_enabled &&
            !flow.needs_reassembly();
        if smb_pickup || flow.detection.side_complete(1) ||
                (!reassembly_drop && !reset_before_parse && !uninspected && !flow.firewall.blocked &&
                 !flow.smb.as_ref().is_some_and(|s| s.stopped)) {
            counts.smb_flows += 1;
        }
        counts.smb_tx += flow.transactions;
    }
    crate::dns::finish(&mut flow, selected, counts, output, &mut Inspection::finish(hosts))?;
    if !reassembly_drop {
        crate::tls::finish(&mut flow, selected, counts, output, hosts)?;
        if !stopped && flow.proto == Protocol::Tcp { replay.expectations.timeout(&mut flow); }
        crate::ftp::data::finish(&mut flow, replay.inline, selected, counts, output)?;
        if !ftp_guess { crate::ftp::drain(&mut flow, replay.inline, selected, counts, output)?; }
        crate::ftp::finish(&mut flow, replay.inline, selected, counts, output)?;
    } else if flow.transactions == 0 {
        // The expectation reserved the port but no data reached the parser.
        // A dropped flow cannot start a transfer during timeout inspection.
        flow.transfer = None;
    }
    if flow.ftp.is_some() || flow.detection.started_as_ftp() { replay.expectations.clean(&flow); }
    if let Some(after_first) = tls_reply_trace {
        trace_timeout(&mut flow, 1, after_first, output)?;
    }
    crate::smtp::finish(&mut flow, selected, counts, output)?;
    if let Some(after_first) = smtp_reply_trace {
        trace_timeout(&mut flow, 1, after_first, output)?;
    }
    if flow.smtp.is_some() { counts.smtp_tx += flow.transactions; }
    if replay.firewall && !flow.firewall.blocked && flow.websocket.as_ref().is_some_and(|s| !s.both_sides()) {
        counts.websocket_flows += 1;
    }
    crate::websocket::finish(&mut flow, rules, counts, output)?;
    crate::http2::finish(&mut flow, selected, counts, output, &replay.ranges)?;
    if let Some(after_first) = upgrade_reply_trace {
        trace_timeout(&mut flow, 1, after_first, output)?;
    }
    if !http_finished { crate::http::finish(&mut flow, selected, counts, output, hosts, replay, &mut captures)?; }
    // A final unacknowledged request can reach the parser for the
    // first time on a timeout packet. Record the same exception policy.
    if flow.app_error.is_none() && flow.http.as_ref().is_some_and(|s| s.parser_error()) {
        flow.parser_failure(counts, "http");
    }
    if split_http && flow.action == Some(Action::Pass) {
        flow.alerted = was_alerted || counts.file_alerts() > visible_before;
    }
    if let Some(after_first) = connect_reply_trace {
        trace_timeout(&mut flow, 1, after_first, output)?;
    }
    // An inline STARTTLS exchange can instead deliver an h2c upgrade.
    // The new HTTP/2 probe ends unresolved after the HTTP logger flush.
    if replay.inline && flow.detection.failed_change.is_some() {
        output.complete_packet()?;
        output.anomaly(&flow, None, false, "unknown", "APPLAYER_UNEXPECTED_PROTOCOL", 0)?;
    }
    if let Some(http) = &flow.http {
        // A server closing a response-only connection delivers its
        // final ACK to its own side inline. There is no client probe
        // on that packet and no later EOF inspection on a drained flow.
        let server_close = replay.inline && flow.tcp_state == "closed" &&
            flow.session.previous == Some("time_wait") && flow.progress[0].stored_end.is_none();
        // A response identifying HTTP on reset can release an earlier
        // request probe. A reset merely acknowledging the request
        // without any response data cannot do so.
        let paired_probe = flow.progress.iter().all(|p| p.stored_end.is_some()) &&
            (flow.detection.failed_request() || http.pending_request_probe());
        // A final inspection of an unmatched response can still
        // complete protocol detection on the absent request side.
        let reset_response = (flow.session.received_reset(0) || server_close) &&
            !paired_probe && !reset_probe && !http.pending_unmatched_request() &&
            (!flow.detection.side_complete(0) || reset_before_parse && !reset_inspection);
        let failed_change = flow.detection.failed_change.is_some() && flow.detection.failed();
        // Either side can identify HTTP first. A reassembly drop
        // prevents an unresolved peer probe from reaching EOF.
        // CONNECT leaves both proxy probes complete. An allocation
        // failure before the inner parser can start a transaction does
        // not count a second HTTP flow on those old probes.
        let detected = flow.detection.side_complete(1) &&
            (!reassembly_drop || flow.detection.side_complete(0)) &&
            !(flow.tunnel && http.parser_error() && flow.transactions == 0);
        // Hitting stream depth ends reassembly before an unresolved
        // response probe can reach the protocol counter on EOF.
        let lost_response = !flow.detection.side_complete(1) && flow.progress[1].at_depth();
        let lost_request = flow.tunnel && !flow.detection.side_complete(0) && flow.progress[0].at_depth();
        if http.alloc_error {
            counts.http_alloc += 1;
        } else if !failed_change && !late_response && !reset_response && !lost_response && !lost_request &&
                (detected || !(stopped || http.parser_error())) {
            counts.http_flows += http.flow_count(&flow);
        }
        counts.http_tx += http.counted_transactions(flow.transactions);
        // When depth retires both inline streams before HTP closes,
        // the unresolved transaction contributes to stats but is no
        // longer attached to the flow logger.
        if failed_change || replay.inline && lost_response && flow.progress[0].at_depth() && !http.closed() {
            flow.transactions = 0;
        }
        counts.http_errors += u64::from(http.parser_error());
    }
    if !reassembly_drop {
        crate::mqtt::finish(&mut flow, selected, counts, output)?;
        crate::pgsql::drain(&mut flow, counts);
        crate::rdp::finish(&mut flow, rules, counts, output)?;
        crate::rfb::finish(&mut flow, rules, counts, output)?;
        crate::dcerpc::finish(&mut flow, rules, counts, output, &response_alerts)?;
        crate::nfs::finish(&mut flow, selected, counts, output, &response_alerts)?;
        crate::pop3::finish(&mut flow, rules, counts, output)?;
        crate::telnet::finish(&mut flow, rules, counts, output)?;
        crate::krb::finish(&mut flow, rules, counts, output)?;
        crate::ldap::finish(&mut flow, rules, counts, output)?;
        crate::enip::finish(&mut flow, rules, counts, output)?;
        crate::modbus::finish(&mut flow, rules, counts, output)?;
    }
    crate::dnp3::finish(&mut flow, rules, counts, output)?;
    crate::template::finish(&mut flow, rules, counts, output)?;
    if !reassembly_drop { crate::imap::finish(&mut flow, rules, counts, output)?; }
    crate::sip::finish(&mut flow, selected, counts, output)?;
    crate::ssh::finish(&mut flow, selected, counts, output, &mut Inspection::finish(hosts), replay.inline)?;
    for dir in 0..2 {
        crate::frames::emit_stream(&mut flow, dir, crate::frames::End::Timeout, rules, counts, output)?;
        if dir == 0 && (replay.log_frames || replay.budget.has_frame_rules()) {
            output.complete_packet()?;
        }
    }
    if !reassembly_drop { crate::pgsql::finish(&mut flow, rules, counts, output)?; }
    // An unresolved leading hole has no parser cursor to advance.
    // A normal EOF revisits it once after the last ACK, or for the
    // first time in inline mode where the ACK carried no payload.
    if !stopped && flow.proto == Protocol::Tcp && matches!(flow.tcp_state, "established" | "fin_wait1") &&
            flow.transactions == 0 && flow.detection.name().is_none() {
        if !flow.protocol_change() && (0..2).any(|dir| replay.probes.after_gap(&flow, dir, true)) {
            flow.detection.finish_unknown(false);
        } else {
            for dir in 0..2 {
                if !flow.progress[dir].at_depth() && flow.streams[dir].as_ref().is_some_and(|s| s.leading_gap()) {
                    flow.gap_count[dir] = flow.gap_count[dir].max(u32::from(flow.gap[dir])) + 1;
                    flow.gap[dir] = true;
                }
            }
        }
    }
    for (gap, count) in flow.gap.into_iter().zip(flow.gap_count) {
        counts.stream_gaps += u64::from(count.max(u32::from(gap)));
    }
    let [server, client] = flow.elephant();
    for (count, marked) in counts.elephant.iter_mut().zip([server || client, server, client]) {
        *count += u64::from(marked);
    }
    if flow.proto == Protocol::Tcp {
        // A protocol change may still be unresolved when the stream
        // closes. CONNECT has already accounted the HTTP transaction.
        // A short tunnel prefix can be retired before either probe
        // succeeds. The last completed CONNECT still owns the flow.
        if flow.unidentified_tunnel() && flow.connect_at_depth(replay.inline) {
            flow.tunnel = false;
            flow.connect_pending = true;
            flow.transactions = flow.session.connect_transactions;
        } else if flow.connect_pending && !flow.connect_at_depth(replay.inline) {
            flow.tunnel = true;
            flow.transactions = 0;
        }
        // The timeout flush releases unacknowledged data. Either the
        // request or the response may only now exhaust the probes.
        // An accepted reset can flush an unacknowledged peer at EOF.
        // Once that peer has sent FIN, its normal ACK still bounds
        // delivery. A later reset cannot expose more of the stream.
        if !stopped && replay.probes.exhausted_at_eof(&flow) {
            flow.detection.finish_unknown(false);
        }
        let failed_upgrade = (flow.ldap_tls && flow.tls.is_none() && !flow.firewall.blocked &&
            !flow.detection.identified_without_parser()) ||
            flow.unidentified_tunnel();
        flow.detection.account_failure(failed_upgrade, counts);
        let late_probe = reset_before_parse && flow.imap.is_some() ||
            !replay.inline && flow.enip.is_some() && flow.transactions == 0 &&
                flow.streams[1].as_ref().is_some_and(|s| !s.pending().is_empty()) ||
            flow.smtp.as_ref().is_some_and(|s| s.failed_before_request() ||
                flow.reassembly_error.is_some() && (flow.detection.name().is_none() ||
                    s.request_pending() && flow.progress[0].at_depth())) ||
            !replay.inline && flow.tcp_state == "syn_recv" && flow.session.ignored_syn_data;
        if !stopped && !missing_peer && !late_probe && !reset_command &&
                !flow.nfs.as_ref().is_some_and(|n| n.stopped || n.pending_at_depth()) &&
                !flow.tls.as_ref().is_some_and(|t| t.parser_failed()) &&
                !(flow.app_error.is_some() && (flow.rdp.is_some() || flow.ldap.is_some() || flow.pop3.is_some())) &&
                !flow.mqtt.as_ref().is_some_and(|s| s.stopped()) {
            flow.detection.count_pending(counts);
        }
        // FlowSwap swaps the directional protocol fields in place.
        // The reversing probe itself sees a known peer and contributes
        // a counter in addition to subsequent detection or EOF.
        if flow.session.reversed_detection {
            if flow.http.is_some() { counts.http_flows += 1; }
            if flow.smb.is_some() && !smb_pickup { counts.smb_flows += 1; }
            if flow.ldap.is_some() { counts.ldap_flows[1] += 1; }
            if flow.dcerpc.is_some() { counts.dcerpc_flows[1] += 1; }
            if flow.sip.is_some() { counts.sip_flows[1] += 1; }
            if flow.dnp3.is_some() { counts.dnp3_flows += 1; }
        }
        counts.asymmetric += u64::from(flow.session.asymmetric);
        counts.midstream_pickups += u64::from(flow.session.midstream);
    }
    if let Some(log) = output.pcap_log() {
        // With separate HTTP timeout deliveries the first alert can
        // arrive after raw request inspection has returned. Exclude
        // the already completed packet and its acknowledged history.
        if captures.request_unalerted && flow.alerted && timeout_packets[0] {
            timeout_packets[0] = false;
            crate::stream::segments::prune(&mut flow, 0, replay);
        }
        log.finish(&flow, was_alerted, timeout_packets, counts)?;
    }
    if flow.firewall.blocked { flow.action = Some(Action::Drop); }
    output.complete_packet()?;
    let queued = if flow.recycle { output.recycle(&flow)? } else { output.flow(&flow)?; None };
    counts.retired.finish(&flow, queued);
    if flow.recycle {
        if let Some(window) = &mut flow.session.segments { window.recycle_segments(); }
    }
    Ok(())
}

#[derive(Default)]
struct Layer<'a> {
    link: u32,
    data: Option<std::borrow::Cow<'a, [u8]>>,
    rebuilt: Option<crate::decode::Context>,
    parent: Option<crate::decode::Context>,
    envelope: bool,
    final_fragment: bool,
}

impl<'a> Layer<'a> {
    // Borrow children directly from a captured frame. Only a reassembled
    // datagram owns storage that cannot be borrowed past this iteration.
    fn child(&self, root: &'a [u8], data: &[u8], link: u32, context: crate::decode::Context) -> Self {
        use std::borrow::Cow;
        let bytes = if matches!(self.data, Some(Cow::Owned(_))) {
            Cow::Owned(data.to_vec())
        } else {
            let start = data.as_ptr() as usize - root.as_ptr() as usize;
            Cow::Borrowed(&root[start..start + data.len()])
        };
        Self { link, data: Some(bytes), parent: Some(context), ..Self::default() }
    }
}

// A non-tunnel packet takes the next slot and never allocates a stack.
#[derive(Default)]
struct Layers<'a> {
    next: Option<Layer<'a>>,
    outer: Vec<Layer<'a>>,
}

impl<'a> Layers<'a> {
    fn take(&mut self) -> Option<Layer<'a>> { self.next.take().or_else(|| self.outer.pop()) }
}

// A flow verdict also applies to the packet which triggered a
// protocol change when detection already ran on the old protocol.
fn flow_drop(output: &mut impl Sink, flow: &mut Flow, packet: &Packet, reverse: bool,
             wire: crate::decoder_events::Wire, counts: &mut Stats, events: crate::rules::StreamEvents) -> io::Result<()> {
    if flow.firewall.blocked { counts.firewall.block("flow_drop"); }
    else if flow.reassembled || packet.context.recursion() > 0 { counts.tunnel_filter_drops += 1; }
    else { counts.flow_drops += 1; }
    let first = !std::mem::replace(&mut flow.drop_logged[usize::from(reverse)], true);
    let reason = flow.firewall.blocked.then_some("firewall flow drop");
    output.dropped(DropEvent { interface: wire.interface, timestamp_carry: wire.ingress.timestamp_carry, reject: None,
        time: wire.time, number: counts.packets, packet, tracked: Some((flow, reverse)),
        rule: None, first, tx: None, reason })?;
    trace_wire(output, flow, packet, counts.packets, reverse, events, reason.or(Some("flow drop")))
}

// A filter can finish inspection before the regular alert queue is
// visited. Supply the debug logger with the same wire image and final
// flow state it would receive at normal packet completion.
// Packet anomalies belong to the packet that raised them, including
// when a firewall policy stops inspection before the normal log pass.
fn log_protocol_events(flow: &mut Flow, packet: &Packet, reverse: bool, replay: &Replay,
                       number: u64, ignore_app_errors: bool, output: &mut impl Sink) -> io::Result<()> {
    if flow.detection.has_events() {
        use crate::app_proto::Event;
        if flow.detection.failed() && flow.detection.has_event(Event::WrongDirection) {
            output.anomaly(flow, Some(number), reverse, "unknown",
                "APPLAYER_WRONG_DIRECTION_FIRST_DATA", 0)?;
        }
        if replay.firewall && flow.detection.upgrading() && flow.detection.started_as_smtp() &&
                flow.detection.has_event(Event::OneDirection) {
            output.packet_anomaly(flow, number, reverse, "smtp",
                "APPLAYER_DETECT_PROTOCOL_ONLY_ONE_DIRECTION")?;
        }
        if flow.tls.is_some() && flow.detection.has_event(Event::OneDirection) {
            output.packet_anomaly(flow, number, reverse, "tls",
                "APPLAYER_DETECT_PROTOCOL_ONLY_ONE_DIRECTION")?;
        }
        // A passive FIN can drive both directions of a
        // pending upgrade. Each delivery logs its own pair
        // of anomalies. Packet rules still run only once.
        let both = !replay.inline && flow.detection.started_as_ftp() && packet.header[13] & 1 != 0 &&
            flow.session.change_at.is_some_and(|at| (0..2).all(|i|
                flow.progress[i].detection_bytes(&flow.progress[1 - i], false) > at[i]));
        let events = [
            (Event::Mismatch, "APPLAYER_MISMATCH_PROTOCOL_BOTH_DIRECTIONS"),
            (Event::Unexpected, "APPLAYER_UNEXPECTED_PROTOCOL"),
            (Event::NoTls, "APPLAYER_NO_TLS_AFTER_STARTTLS"),
        ];
        for (event, name) in std::iter::repeat_n(events, if both { 2 } else { 1 }).flatten() {
            if flow.detection.has_event(event) {
                if event == Event::Mismatch && flow.tls.as_ref().is_some_and(|s| s.smtp_reply) {
                    continue
                }
                if flow.detection.started_as_ftp() && matches!(event, Event::Unexpected | Event::NoTls) &&
                        flow.tcp_state == "closed" {
                    output.anomaly(flow, Some(number), reverse, "unknown", name, 0)?;
                } else {
                    let app = if flow.detection.started_as_ftp() && flow.detection.upgrading() {
                        "ftp"
                    } else { flow.detection.name().unwrap_or("failed") };
                    output.packet_anomaly(flow, number, reverse, app, name)?;
                }
                if event == Event::Mismatch && flow.dcerpc.is_some() {
                    if ignore_app_errors { flow.app_error = Some(ParserPolicy::Ignore); }
                    crate::dcerpc::mismatch(flow, number, output)?;
                }
            }
        }
    }
    if flow.detection.has_event(crate::app_proto::Event::Unexpected) {
        if let Some(id) = flow.detection.failed_change {
            output.anomaly(flow, Some(number), reverse, "http", "FAILED_PROTOCOL_CHANGE", id)?;
        }
    }
    Ok(())
}

// Logging can finish early after a pass or a firewall decision. The
// stream still releases acknowledged data on every established packet.
// A rejected TCP state transition does not reach this step.
fn prune_packet(flow: &mut Flow, packet: &Packet, reverse: bool, events: crate::rules::StreamEvents,
                replay: &Replay) {
    use crate::rules::StreamEvents;
    if packet.proto == Protocol::Tcp && !flow.invalid_fin && !flow.invalid_handshake &&
            !events.contains(StreamEvents::FIN_INVALID_ACK) &&
            !events.contains(StreamEvents::FIN_OUT_OF_WINDOW) && !flow.invalid_reset(packet, reverse) {
        crate::stream::segments::prune(flow, usize::from(reverse), replay);
    }
}

fn finish_filtered_alerts(output: &mut impl Sink, packet: &Packet, wire: crate::decoder_events::Wire,
                          flow: &Flow, reverse: bool) -> io::Result<()> {
    if output.alert_debug() {
        output.alert_context(packet, wire, Some((flow, reverse)), &Default::default())?;
    }
    Ok(())
}

// Wire packets without a flow (including individual IP fragments) still
// participate in packet inspection and contribute to the inline verdict.
pub(crate) fn untracked(packet: &Packet, wire: crate::decoder_events::Wire, rules: crate::rules::Selection<'_>,
                        scratch: &mut Vec<u64>, tags: &mut crate::tag::Table,
                        counts: &mut Stats, output: &mut impl Sink) -> io::Result<bool> {
    let mut dropped = None;
    for (_, rule) in rules.untracked_candidates(packet, scratch) {
        if !rule.stream_events.empty() { continue }
        let mut values = crate::rules::ByteValues::default();
        if !rule.matches_with_bytes(packet, None, None, &mut values, None) ||
                rule.script.as_ref().is_some_and(|s| !s.matches_with_bytes(rule, None, crate::lua::Event::Packet(packet, wire), Some(&values))) { continue }
        let decision = rule.decide_untracked(packet, wire.time, counts);
        if decision == Decision::Skip { continue }
        let action = decision.action(rule.action);
        if !rule.tags.is_empty() { tags.install(rule, None, packet); }
        if action == Action::Pass { break }
        let blocked = counts.ips && action == Action::Drop;
        if blocked { dropped.get_or_insert(rule); }
        if rule.noalert || decision == Decision::Silent { continue }
        counts.alerts += 1;
        output.alert(Alert { interface: wire.interface, datagram: None, timestamp_carry: wire.ingress.timestamp_carry, reject: None, pre_flow: None, packet_verdict: None, packet_vars: None, time: wire.time, blocked, dns: None, reassembled: false,
            frame: wire.frame, link: wire.link, packet, number: wire.number, rule, tracked: None })?;
    }
    if tags.charge(None, packet, wire.frame.len(), wire.time.timestamp()) {
        output.tagged(None, packet, wire)?;
    }
    // Untracked packets have no flow to coalesce drops by direction.
    // Record the first blocking rule once, even if alerts were suppressed.
    if let Some(rule) = dropped {
        counts.rule_drops += 1;
        output.dropped(DropEvent { interface: wire.interface, timestamp_carry: wire.ingress.timestamp_carry,
            reject: rule.reject, time: wire.time, number: wire.number, packet, tracked: None,
            rule: Some(rule), first: true, tx: None, reason: Some("rules") })?;
    }
    Ok(dropped.is_some())
}

fn snapshot(counts: &Stats, received: u64, flows: &Table, replay: &Replay,
            fragments: &crate::fragment::Fragments, control: &crate::control::Control) -> Stats {
    let mut sample = counts.clone();
    sample.packets = received;
    sample.protocols = flows.protocols;
    sample.sessions = flows.session_counts();
    sample.expectations = replay.expectations.len();
    sample.ftp_memuse = replay.ftp.used();
    sample.flows = flows.total;
    sample.admission = flows.admission();
    sample.managers = flows.manager_counts(counts.memory.pressure);
    sample.defrag.merge(&fragments.counters);
    sample.lua = crate::lua::counters();
    sample.reports = control.reports.clone();
    sample.last_reload = control.last_reload;
    sample
}

#[cfg(any(unix, test))]
pub fn run(capture: Source<impl BufRead>, control: &mut crate::control::Control, verify: bool,
           policy: Policy, output: &mut impl Sink) -> Result<()> {
    process(capture, control, verify, policy, output, None).map(drop)
}

pub(crate) fn process(mut capture: Source<impl BufRead>, control: &mut crate::control::Control, verify: bool,
           policy: Policy, output: &mut impl Sink, usage: Option<&crate::workers::Usage>) -> Result<Stats> {
    // Parallel workers have already initialized before the startup barrier.
    let _keywords = usage.is_none().then(|| crate::keywords::Worker::start(control.keywords)).transpose()?;
    if usage.is_none() {
        if let Some(log) = output.pcap_log() { log.initialize()?; }
    }
    let (ignore_checksums, auto_checksums) = (policy.ignore_checksums, policy.sample_checksums);
    let sample_checksums = auto_checksums && verify;
    let mut sample = crate::decode::ChecksumSample::new(sample_checksums);
    let mut verify = verify;
    let max_layers = policy.max_layers;
    let single = policy.single;
    let max_pending_packets = policy.max_pending_packets;
    let asynchronous = policy.asynchronous;
    let ips = policy.ips;
    let pickup = policy.midstream;
    let udp_probes = crate::app_proto::udp::Probes::new(&policy);
    let inline = policy.inline;
    let drop_invalid = inline && policy.drop_invalid;
    let raw_enabled = policy.raw_enabled;
    let detection_enabled = policy.detection_enabled;
    let inspect_files = detection_enabled || output.file_logging() || output.storing();
    let check_overlap = policy.check_overlap;
    let (dns, llmnr) = (policy.dns.clone(), policy.llmnr.clone());
    let bypass_tls = policy.bypass_tls;
    let inspect_encrypted = policy.inspect_encrypted;
    let ftp = policy.ftp.clone();
    let ftp_enabled = policy.ftp_enabled;
    let smb = policy.smb_enabled;
    let smb_settings = policy.smb_settings;
    let smtp = policy.smtp;
    let mime = policy.mime.clone();
    let websocket = policy.websocket;
    let http2 = policy.http2;
    let probes = policy.probes.clone();
    let doh2 = policy.doh2;
    let h2_limits = policy.h2_limits;
    let http_profiles = policy.http_profiles.clone();
    let guess_tx = policy.guess_tx;
    let (http, tls) = (policy.http, policy.tls);
    let log_frames = policy.log_frames;
    let mqtt_limit = policy.mqtt_limit;
    let pgsql = policy.pgsql;
    let rdp = policy.rdp.clone();
    let rfb = policy.rfb.clone();
    let detect_only = policy.detect_only.clone();
    let dcerpc = policy.dcerpc;
    let dcerpc_settings = policy.dcerpc_settings;
    let memcap_policy = policy.memcap_action();
    let midstream_stats = policy.midstream_policy != crate::midstream::Policy::Ignore;
    let session_policy = policy.session_action();
    let reassembly_policy = policy.reassembly_action();
    let parser_policy = policy.parser_action();
    let ignore_app_errors = parser_policy == ParserPolicy::Ignore;
    let nfs = policy.nfs.clone();
    let ldap = policy.ldap.clone();
    let enip = policy.enip.clone();
    let modbus = policy.modbus.clone();
    let dnp3 = policy.dnp3.clone();
    let template = policy.template.clone();
    let imap = policy.imap;
    let pop3 = policy.pop3.clone();
    let telnet = policy.telnet.clone();
    let krb = policy.krb.clone();
    let sip = policy.sip;
    let (ssh, hassh, ssh_handling) = (policy.ssh, policy.hassh, policy.ssh_handling);
    let chunk = policy.chunk;
    let disable_ja3 = policy.disable_ja3;
    let firewall_magic = [false, true].map(|reverse|
        control.firewall.as_deref().and_then(|fw| fw.http_magic(reverse)));
    let firewall_ja3 = control.firewall.as_deref().is_some_and(crate::firewall::Firewall::uses_ja3);
    let depth = policy.depth;
    let urgent = policy.urgent;
    let stream_memory = policy.stream_memory.clone();
    let hosts = policy.host_policies.clone();
    let bypass_depth = policy.bypass_depth;
    let mut budget = crate::stream::Budget::shared(policy.depth, &policy.reassembly_memory);
    let headers = output.pcap_log().is_some_and(|pcap| pcap.saves_headers());
    budget.preallocate(policy.segment_prealloc, policy.replay_queues.max(1), headers)?;
    let _segments = if usage.is_none() {
        Some(policy.reassembly_memory.claim(budget.usage().0)
            .context("failed to setup/expand stream segment pool. Expand stream.reassembly.memcap?")?)
    } else { None };
    budget.set_limits(policy.stream_limits);
    budget.trace(output.tcp_trace_enabled());
    if !inline { budget = budget.with_policies(policy.host_policies.clone()); }
    let alert_limit = policy.alert_limit;
    let tunnels = policy.tunnels.clone();
    let overlay = policy.overlay;
    let teredo = policy.teredo;
    let mut fragments = crate::fragment::Fragments::new(policy.defrag.clone())
        .with_memory(&policy.defrag_memory)
        .with_policies(policy.host_policies.clone());
    let ethernet = policy.ethernet;
    let queues = policy.replay_queues.max(1);
    let thresholds = policy.thresholds.ordered(queues);
    let _slots = usage.is_none().then(|| policy.reserve_sessions(queues)).transpose()?;
    let mut clock = ReplayClock::new(policy.replay_queues);
    let mut flows = Table::worker(policy);
    let mut link = capture.link()?;
    let rate_filter = match &capture {
        Source::Host(worker) => Some(worker.filter()),
        _ => None,
    };
    let mut payload_candidates = Vec::new();
    let mut packet_scripts = control.rules.iter().any(|r| r.script.is_some() && r.protocol_only());
    let mut has_packet_hooks = control.rules.iter().any(|r| r.packet_hook.is_some());
    budget.frame_rules(&control.rules);
    let mut smtp_frames = smtp && control.rules.iter().any(|r| r.smtp_frame.is_some());
    let mut decode_rules = control.rules.iter().any(|r| r.needs_decoder_events());
    let mut generation = std::sync::Arc::downgrade(&control.rules);
    let mut initial_alerts = 0;
    let series = matches!(capture, Source::Files(_));
    let live = capture.live_source();
    let waits = capture.waits_for_input();
    let tags = usage.map_or_else(crate::tag::Table::default, |shared| crate::tag::Table::new(shared.tags.clone()));
    let mut replay = Replay { probes, detect_only, dcerpc, dcerpc_settings, sip, payload_limit: output.payload_limit(), check_overlap, raw_enabled, detection_enabled, inspect_files, log_frames, smb_settings, smb_budget: Default::default(), websocket, smtp_enabled: smtp, alert_limit, tags: tags.into(), ranges: output.ranges(), expectations: output.expectations(), ftp, http2, doh2, h2_limits, http_profiles, guess_tx, mime: &mime, firewall: control.firewall.is_some(), firewall_headers: control.firewall.as_deref().is_some_and(crate::firewall::Firewall::http_raw_headers), inline, hassh, disable_ja3, firewall_ja3, firewall_magic, ssh_handling, bypass_tls, inspect_encrypted, chunk, budget: &budget };
    let worker = usage.is_some();
    // A live socket and a capture file can both feed queued workers.
    // The dispatcher selects the replay clock before its first frame.
    let mut replay_fragments = !live && !worker;
    // A worker receives explicit clock barriers from the dispatcher.
    // One packet's timestamp can jump ahead of the other queues. Only
    // expire its matching flow until the next shared clock update.
    let batch_timeouts = !live && (single || worker);
    // Independent sockets cannot derive unique IDs from a shared capture
    // index. Interleave their counters below the reserved tunnel bits.
    let (owner, stride) = match &capture {
        Source::Direct { index, count, .. } => (*index as u64, *count as u64),
        _ => (0, 1),
    };
    let mut counts = Stats { ips, thresholds, pcap_enabled: output.pcap_log().is_some(), interface: output.stats_interface().map(str::to_owned),
        midstream_stats,
        midstream_enabled: pickup,
        session_policy: (session_policy != ParserPolicy::Ignore).then_some(session_policy),
        app_error_policy: (parser_policy != ParserPolicy::Ignore).then_some(parser_policy),
        reassembly_policy: (reassembly_policy != ParserPolicy::Ignore).then_some(reassembly_policy),
        flow_memcap_policy: (memcap_policy != ParserPolicy::Ignore).then_some(memcap_policy),
        ..Stats::default() };
    for rule in control.rules.iter().filter(|_| !worker) {
        if let Some(filter) = &rule.threshold { filter.clear(&mut counts); }
    }
    let mut bitmap_epoch = None;
    crate::lua::take_counters();
    let mut last = None;
    let mut resume_replay = false;
    let mut resumed_clock = None;
    let mut received = 0;
    let mut alerts = AlertQueue::new(alert_limit);
    let mut hooks = packet_hooks::PacketHooks::default();
    alerts.guess_tx = guess_tx;
    control.ready()?;
    let mut schedule = crate::stats::Schedule::new(output);
    let mut flush_at = std::time::Instant::now() + std::time::Duration::from_secs(1);
    let mut pending = crate::verdict::Pending::default();
    let mut blocked_frame = false;
    let mut replacement: Option<Vec<u8>> = None;
    loop {
        // Commit before polling control, including early exits from decoding.
        // All packets nested in a frame contribute to the same verdict.
        if !blocked_frame && replacement.is_some() {
            // In firewall mode an accepted packet counts as an IPS
            // accept even if TCP normalization changed its bytes.
            if !replay.firewall { counts.replaced += 1; }
            #[cfg(test)]
            if let Some(data) = &replacement { output.replacement(data); }
        }
        pending.finish(blocked_frame, counts.pending_mark, replacement.as_deref())?;
        capture.verdict(std::mem::take(&mut blocked_frame),
            std::mem::take(&mut counts.pending_mark), replacement.take(), counts.alerts)?;
        if let Some(time) = resumed_clock.take() {
            // A resumed worker publishes its clock after processing
            // the packet. A row scan must see any refreshed deadline.
            replay_boundary(time, single.then_some(counts.packets), &mut flows, &clock, &replay,
                control, &mut counts, output)?;
        }
        (counts.emerg_entered, counts.emerg_over) = flows.emergencies();
        if let Some(usage) = usage {
            usage.sample(&mut counts.memory, flows.usage().0, budget.usage().0);
        } else {
            counts.memory.sample(flows.usage(), budget.usage());
        }
        counts.memory.include(stream_memory.used(), stream_memory.limit());
        let running = control.running()?;
        #[cfg(unix)]
        let running = running && (!(live || series || counts.packets.is_multiple_of(64)) ||
                crate::socket::poll(control, &mut |query| match query {
                    crate::socket::Query::Flow(id) => flows.lookup_id(id),
                    crate::socket::Query::Interface(iface) => {
                        capture.sample(&mut counts.capture);
                        Some(crate::socket::InterfaceStats::read(&counts, iface).json())
                    }
                })?);
        if !running && !live { break }
        if running && !worker && (live || series || received % 64 == 0) && schedule.due() {
            capture.sample(&mut counts.capture);
            let mut current = snapshot(&counts, received, &flows, &replay, &fragments, control);
            current.store_hits = output.store_hits();
            let time = if live { Utc::now() } else { last.unwrap_or_else(Utc::now) };
            publish(control, time, &mut current, output)?;
            output.flush()?;
        }
        if control.signals.rotate() ||
                (live && !worker && std::time::Instant::now() >= flush_at) {
            output.flush()?;
            flush_at = std::time::Instant::now() + std::time::Duration::from_secs(1);
        }
        if !std::ptr::eq(generation.as_ptr(), std::sync::Arc::as_ptr(&control.rules)) {
            control.rules.thresholds.sample(&mut counts);
            counts.thresholds.reset_cache();
            packet_scripts = control.rules.iter().any(|r| r.script.is_some() && r.protocol_only());
            has_packet_hooks = control.rules.iter().any(|r| r.packet_hook.is_some());
            budget.frame_rules(&control.rules);
            smtp_frames = smtp && control.rules.iter().any(|r| r.smtp_frame.is_some());
            decode_rules = control.rules.iter().any(|r| r.needs_decoder_events());
            if let Some(fw) = &control.firewall {
                replay.firewall_headers = fw.http_raw_headers();
                replay.firewall_magic = [false, true].map(|reverse| fw.http_magic(reverse));
                replay.firewall_ja3 = fw.uses_ja3();
            }
            generation = std::sync::Arc::downgrade(&control.rules);
        }
        let input = match capture.receive(running) {
            Ok(input) => input,
            // Offline dispatch logs a bad trailing record and drains earlier flows.
            Err(e) if counts.packets > 0 && crate::pcap::incomplete_record(&e) => {
                counts.pcap_error = Some(crate::pcap::read_error(&e));
                break;
            }
            Err(e) => return Err(e),
        };
        let mut completing = None;
        let (time, frame, interface, mut ingress) = match input {
            Input::Job(crate::workers::Job::Frame { time, number, ref bytes, reassembled, validate, ingress: flags, ref interface, verdict }) => {
                pending = verdict;
                verify = validate;
                counts.packets = number - 1;
                completing = reassembled;
                (time, bytes.as_slice(), interface.as_deref(), flags)
            }
            Input::Job(crate::workers::Job::Link(kind)) => {
                link = kind;
                continue
            }
            #[cfg(unix)]
            Input::Job(crate::workers::Job::Lookup(id, reply)) => {
                if let Some(stats) = flows.lookup_id(id) { let _ = reply.send(stats); }
                continue
            }
            #[cfg(unix)]
            Input::Job(crate::workers::Job::Interface(iface, reply)) => {
                capture.sample(&mut counts.capture);
                let _ = reply.send(crate::socket::InterfaceStats::read(&counts, &iface));
                continue
            }
            Input::Job(crate::workers::Job::Fence(reply)) => {
                reply.send(counts.file_alerts()).map_err(|_| anyhow::anyhow!("packet dispatcher stopped"))?;
                continue
            }
            Input::Job(crate::workers::Job::Sample(reply)) => {
                capture.sample(&mut counts.capture);
                let mut current = snapshot(&counts, received, &flows, &replay, &fragments, control);
                current.store_hits = output.store_hits();
                reply.send(current).map_err(|_| anyhow::anyhow!("stats coordinator stopped"))?;
                continue
            }
            Input::Job(crate::workers::Job::Clock(stamp, expiry)) => {
                clock.current = Some(stamp);
                let time = stamp.time;
                replay.ranges.tick(time);
                replay_fragments = matches!(expiry, crate::workers::Expiry::Replay(_));
                if !replay_fragments { fragments.tick(time); }
                match expiry {
                    crate::workers::Expiry::Replay(pressure) if flows.managed() => {
                        let Some(pressure) = pressure else { continue };
                        // A jump in the offline clock schedules just one
                        // work unit. Other rows wait for a later pass.
                        let mut batch = flows.manager_pass(time, pressure)?;
                        drain_timeouts(|| Ok(batch.next()), None, &clock, &replay, control, &mut counts, output)?;
                    }
                    _ => {
                        sweep(time, None, &mut flows, &clock, &replay, control, &mut counts, output)?;
                    }
                }
                continue;
            }
            Input::Job(crate::workers::Job::Rules(updated, firewall)) => {
                // Only a successful activation enqueues this job. All earlier
                // packets have now finished with the old classification data.
                suricata_magic::reset();
                control.rules = updated;
                control.firewall = firewall;
                continue;
            }
            Input::File { link: kind, path } => {
                clock.first_in_file = true;
                output.input_file(path, counts.packets + 1)?;
                link = kind;
                initial_alerts = counts.file_alerts();
                continue;
            }
            Input::Complete(file) => {
                output.flush()?;
                file.finish(counts.file_alerts() != initial_alerts)?;
                continue;
            }
            Input::Skip => continue,
            Input::End => break,
            Input::Idle if series => {
                // Never use wall time to expire offline flows. No packet
                // arrives to trigger a batch while the directory is empty.
                if let Some(time) = last {
                    if batch_timeouts {
                        replay_boundary(time, single.then_some(counts.packets), &mut flows, &clock, &replay,
                            control, &mut counts, output)?;
                        // A fresh file may advance replay time again before
                        // the next packet batch. Sample its first clock too.
                        resume_replay = true;
                    }
                    fragments.replay_tick(clock.timestamp().map_or(time, |stamp| stamp.time));
                }
                output.flush()?;
                std::thread::sleep(std::time::Duration::from_millis(50));
                continue;
            }
            Input::Idle if worker => {
                // Expiry, rotation and shutdown commands come from the
                // coordinator even when this socket receives no traffic.
                if !waits { std::thread::sleep(std::time::Duration::from_millis(5)); }
                continue
            }
            Input::Idle => {
                let now = Utc::now();
                fragments.tick(now);
                replay.ranges.tick(now);
                sweep(now, None, &mut flows, &clock, &replay, control, &mut counts, output)?;
                output.flush()?;
                if !waits { std::thread::sleep(std::time::Duration::from_millis(5)); }
                continue;
            }
            #[cfg(target_os = "linux")]
            Input::Repeated => {
                counts.repeated += 1;
                continue
            }
            #[cfg(target_os = "linux")]
            Input::Queued { time, data, ticket, .. } => {
                pending.queue = Some(ticket);
                (time, data, None, crate::decoder_events::Ingress::default())
            }
            Input::Live { time, data, ref interface, ingress, .. } => {
                #[cfg(target_os = "linux")]
                pending.capture(interface, data, ingress.truncated);
                if ingress.truncated {
                    counts.invalid += 1;
                    counts.events.increment("afpacket.trunc_pkt");
                }
                (time, data, Some(interface.as_ref()), ingress)
            }
            Input::Frame(time, frame, flags) => (time, frame, None, flags),
        };
        if !worker && last.is_none_or(|prev| time.timestamp() > prev.timestamp()) {
            replay.ranges.tick(time);
        }
        if !replay_fragments {
            fragments.tick(time);
        } else if fragments.replay_due(received, max_pending_packets) {
            if let Some(previous) = clock.timestamp() { fragments.replay_tick(previous.time); }
        }
        last = Some(time);
        if counts.bitmap_memuse != 0 && bitmap_epoch != Some(time.timestamp()) {
            bitmap_epoch = Some(time.timestamp());
            for filter in control.rules.iter().filter_map(|r| r.threshold.as_ref()) {
                filter.expire_bitmaps(time, &mut counts);
            }
        }
        let before_pre_flow = clock.current;
        let before_lookup = if clock.first_in_file { None } else { before_pre_flow };
        if !live && !worker { clock.observe(PacketTime { time, carry: ingress.timestamp_carry }); }
        counts.packets += 1;
        received += 1;
        let link = interface.map_or(link, |d| d.link);
        let device = interface.map_or(0, |d| d.tracking);
        let assembled = completing.as_ref().map(|r| r.context);
        counts.ethernet += u64::from(assembled.is_none() && link == 1);
        counts.bytes += frame.len() as u64;
        counts.max_pkt_size = counts.max_pkt_size.max(frame.len());
        // In ordered replay the manager sweeps idle flows separately
        // from the packet worker. A full managed table still performs
        // the bounded row search before the next scheduled sweep.
        if !batch_timeouts || (worker && flows.full()) ||
                (!worker && !flows.managed() && (flows.full() || counts.packets.is_multiple_of(max_pending_packets))) {
            let cursor = (batch_timeouts && single).then_some(counts.packets);
            let pending = sweep(time, cursor, &mut flows, &clock, &replay, control, &mut counts, output)?;
            counts.retired.wire_batch(pending);
        } else if std::mem::take(&mut resume_replay) {
            resumed_clock = Some(time);
        } else if !worker && flows.manager_boundary(received) && flows.work_due(time) {
            // Use capture progress to keep replay independent of host load.
            let mut batch = flows.manager_pass(time, counts.memory.pressure)?;
            let pending = drain_timeouts(|| Ok(batch.next()), Some(counts.packets), &clock, &replay,
                control, &mut counts, output)?;
            counts.retired.wire_batch(pending);
        }
        let all_rules = control.rules.as_ref();
        // Decoder and link-layer rules can run before a transport
        // tuple exists. Select their tenant from the available headers.
        let early_rules = |mut context: crate::decode::Context| {
            tunnels.apply(&mut context, interface.map(|d| d.name.as_ref()), all_rules.routes.as_deref());
            all_rules.select(context.tenant_id).rules
        };
        let link = assembled.and_then(|c| c.gre).map_or(link, |g| g.link);
        let wire = crate::decoder_events::Wire { ingress, interface: interface.map(|d| d.name.as_ref()),
            time, frame, link, number: counts.packets };
        if let Some(log) = output.pcap_log() { log.begin(wire); }
        if !worker && auto_checksums {
            verify = crate::input_files::sample_checksums(&mut sample, counts.packets, verify, &control.signals.diagnostics)?;
        }
        let suppress = ingress.checksum_pending || interface.is_some_and(|d| d.ignore_checksums);
        let verify = verify && !suppress;
        let ignore_checksum = ignore_checksums || suppress || (sample_checksums && !verify);
        let mut last_fragment = false;
        let mut inherited_drop = false;
        let mut child_reject = None;
        let mut remaining = max_layers;
        // Tunnel children are inspected before the carrier packet. Only
        // the captured frame contributes a PCAP record and a final verdict.
        let root_frame = wire.frame;
        let mut layers = Layers { next: Some(Layer { link, rebuilt: assembled, ..Default::default() }),
            outer: Vec::new() };
        'layers: while let Some(level) = layers.take() {
        let link = level.link;
        let decoder = if level.parent.is_none() { crate::pcap::decoder_link(link) } else { link };
        let frame = level.data.as_deref().unwrap_or(wire.frame);
        let wire = if level.parent.is_some() {
            crate::decoder_events::Wire { link, frame, ingress: crate::decoder_events::Ingress {
                timestamp_carry: ingress.timestamp_carry, ..Default::default() }, ..wire }
        } else { wire };
        let reassembled = level.rebuilt.is_some();
        if level.envelope || level.final_fragment {
            // Finish the child's log queue before inspecting the enclosing header.
            output.complete_packet()?;
        }
        if level.final_fragment {
            let piece = crate::fragment::Piece::parse(link, frame).unwrap().on_device(device);
            let mut ip = piece.packet(false);
            if let Some(parent) = level.parent { ip.context.inherit(parent); }
            tunnels.apply(&mut ip.context, interface.map(|d| d.name.as_ref()), all_rules.routes.as_deref());
            blocked_frame |= untracked(&ip, wire, all_rules.select(ip.context.tenant_id), &mut payload_candidates,
                &mut replay.tags.borrow_mut(), &mut counts, output)?;
            continue;
        }
        let decoded = if level.envelope {
            // Decode the saved outer header without counting or validating
            // it twice. No layer is ever pushed back more than once.
            let mut budget = u8::MAX;
            Packet::decode_level(decoder, frame, false, &mut budget, &mut Default::default(), reassembled)
        } else {
            Packet::decode_level(decoder, frame, false, &mut remaining, &mut counts.link, reassembled)
        };
        if !level.envelope { clock.record(decoded.as_ref().ok(), &flows); }
        let error_rules = || {
            let context = level.parent.or(level.rebuilt).or_else(||
                crate::decode::link_layer(decoder, frame).ok().map(|(ctx, _, _)| ctx));
            early_rules(context.unwrap_or_default())
        };
        let decoded = match decoded {
            Err(name @ ("ipv4.fragment" | "ipv6.fragment")) => {
                let rules = error_rules();
                let index = usize::from(name == "ipv6.fragment");
                counts.fragments[index] += 1;
                let piece = crate::fragment::Piece::parse(link, frame)
                    .map(|p| p.on_device(device).on_tunnel(level.parent.and_then(|ctx| ctx.tunnel_id)));
                let result = piece.and_then(|piece| fragments.push(piece, time));
                blocked_frame |= result.as_ref().is_ok_and(|r| r.blocked);
                if let Some(name) = result.as_ref().ok().and_then(|r| r.overlap) {
                    counts.events.increment(name);
                    blocked_frame |= wire.inspect(Some(name), None, rules, alert_limit, &mut counts, output)?;
                }
                let result = result.map(|r| r.complete);
                if let Ok(piece) = piece {
                    let mut ip = piece.packet(ignore_checksum && level.data.is_none());
                    if let Some(parent) = level.parent { ip.context.inherit(parent); }
                    if !ip.options.is_empty() {
                        crate::decoder_events::ipv4_options(ip.options, |name| counts.events.increment(name));
                    }
                    tunnels.apply(&mut ip.context, interface.map(|d| d.name.as_ref()), all_rules.routes.as_deref());
                    if matches!(result, Ok(Some(_))) {
                        last_fragment = level.data.is_none();
                    } else {
                        let selected = all_rules.select(ip.context.tenant_id);
                        blocked_frame |= untracked(&ip, wire, selected, &mut payload_candidates,
                            &mut replay.tags.borrow_mut(), &mut counts, output)?;
                    }
                }
                // Extension diagnostics belong to the captured fragments,
                // including the one that completes the datagram.
                if result.is_ok() && (index == 1 || decode_rules) {
                    blocked_frame |= wire.inspect(None, None, rules, alert_limit, &mut counts, output)?;
                }
                match result {
                    Ok(None) => continue,
                    Ok(Some((bytes, context, rebuilt_link))) => {
                        counts.reassembled[index] += 1;
                        layers.next = Some(Layer { data: Some(bytes.into()), link: rebuilt_link,
                            rebuilt: Some(context), parent: level.parent, ..Default::default() });
                        if level.data.is_some() {
                            // Reassembly enters the decoder queue before its completing fragment.
                            layers.outer.push(Layer { final_fragment: true, ..level });
                        }
                        continue;
                    }
                    Err(event) => Err(event),
                }
            }
            result => result,
        };
        // A failed checksum prevents stream processing, but does not erase
        // the IP header, packet rule matches or flow accounting.
        let packet = match decoded {
            Ok(mut packet) => {
                packet.context.device = device;
                if let Some(ctx) = level.rebuilt.filter(|c| c.gre.is_some()) { packet.context = ctx; }
                if let Some(ctx) = level.parent { packet.context.inherit(ctx); }
                packet
            }
            Err(event) => 'decode_error: {
                // A GRE packet still reaches the ordinary IP rules if its
                // child has no IP tuple. Inspect the carrier after the child.
                let parent = Packet::gre_header(link, frame).filter(|_| !reassembled).map(|mut outer| {
                    if let Some(ctx) = level.parent { outer.context.inherit(ctx); }
                    outer
                });
                if let Ok((mut context, 0x0806, data, inner)) = crate::decode::fragment_layer(link, frame) {
                    if let Some(ctx) = level.parent { context.inherit(ctx); }
                    if let Some(outer) = parent {
                        if outer.src.is_ipv4() { counts.ipv4 += 1 } else { counts.ipv6 += 1 }
                    }
                    let child = context.gre.map_or(wire, |gre| crate::decoder_events::Wire {
                        frame: inner, link: gre.link, ingress: Default::default(), ..wire
                    });
                    let blocked = crate::arp::inspect(child, context, data, early_rules(context),
                        control.firewall.as_deref(), alert_limit, &mut counts, output)?;
                    blocked_frame |= blocked;
                    inherited_drop |= blocked && parent.is_some();
                    if counts.firewall.pre_flow_drop(counts.packets) {
                        clock.current = before_pre_flow;
                    }
                    // A blocked ARP child already decided the verdict.
                    // Finish the wire drop once below, including any
                    // pre-flow hook. Only accepted children reach the
                    // ordinary carrier filter.
                    if !blocked {
                        if let Some(outer) = parent { break 'decode_error outer; }
                    }
                    continue 'layers;
                }
                // A valid Ethernet header still participates in link
                // inspection when its payload has no network decoder.
                if event == "ethernet.unknown_ethertype" && link == 1 {
                    if let (Some(fw), Ok((context, _, _))) = (&control.firewall, crate::decode::link_layer(link, frame)) {
                        let item = LinkEvent { wire, context, arp: None, rule: None, firewall_drop: None };
                        let (blocked, pass) = fw.link(item, &["ethernet.unknown_ethertype"], &mut counts, output)?;
                        blocked_frame |= blocked;
                        if counts.firewall.pre_flow_drop(counts.packets) {
                            clock.current = before_pre_flow;
                        } else {
                            counts.events.increment(event);
                            if !blocked && !pass {
                                blocked_frame |= wire.inspect(Some(event), None, early_rules(context), alert_limit, &mut counts, output)?;
                            }
                        }
                        continue 'layers
                    }
                }
                if event.starts_with("sctp.") { counts.sctp += 1; }
                if event.starts_with("igmp.") { counts.igmp += 1; }
                if event.starts_with("tcp.") { counts.tcp += 1; }
                if event.starts_with("udp.") { counts.udp += 1; }
                if !event.starts_with("ipv6.frag") && !event.starts_with("ipv4.frag") && event != "defrag.invalid" {
                    if let Ok((_, kind, _)) = crate::decode::link_layer(link, frame) {
                        if kind == 0x0800 { counts.ipv4 += 1; }
                        if kind == 0x86dd { counts.ipv6 += 1; }
                    }
                }
                if !reassembled && !wire.ingress.truncated && !crate::decoder_events::advisory(event) &&
                        !(event == "too_many_layers" && level.parent.is_some()) && !matches!(event, "ipv4.unknown_protocol" | "ipv6.unknown_next_header" | "unsupported.protocol" | "unsupported.ethertype" | "ethernet.unknown_ethertype" |
                        "unsupported.inner_ethertype" | "unsupported.ppp" | "ppp.unsup_proto" | "nsh.unsupported_version" | "nsh.unsupported_type" |
                        "nsh.reserved_type" | "nsh.unknown_payload" | "mpls.bad_label_router_alert" |
                        "mpls.bad_label_implicit_null" | "mpls.bad_label_reserved") {
                    counts.invalid += 1;
                }
                // A short IP datagram still reaches the pre-flow hook before
                // decoder events are delivered, even without a usable tuple.
                if matches!(event, "ipv4.trunc_pkt" | "ipv6.trunc_pkt" | "ipv4.pkt_too_small" | "ipv6.pkt_too_small") {
                    if let Some(fw) = control.firewall.as_deref().filter(|fw| fw.has_pre_flow) {
                        let context = crate::decode::link_layer(link, frame).map(|t| t.0).unwrap_or_default();
                        let item = LinkEvent { wire, context, arp: None, rule: None, firewall_drop: None };
                        if fw.pre_flow_drop_link(item, &[event], &mut counts, output)? {
                            blocked_frame = true;
                            clock.current = before_pre_flow;
                            continue 'layers;
                        }
                    }
                }
                counts.events.increment(event);
                if decode_rules || matches!(event, "unsupported.ethertype" | "unsupported.protocol" |
                        "defrag.invalid" | "icmpv6.pkt_too_small") || event.starts_with("ipv6.") ||
                        event.starts_with("tcp.") || event.starts_with("udp.") {
                    blocked_frame |= wire.inspect(Some(event), None, error_rules(), alert_limit, &mut counts, output)?;
                } else if crate::decoder_events::supported(event) {
                    output.decoder(crate::decoder_events::Event { packet: None, wire, rule: None, name: event,
                        blocked: false, dropped: false })?;
                }
                if let Some(outer) = parent { break 'decode_error outer; }
                // A short IP packet may not have a flow or transport tuple.
                // It still needs a verdict under the default packet policy.
                if let Some(fw) = control.firewall.as_deref().filter(|_| !blocked_frame) {
                    counts.firewall.start(counts.packets);
                    if fw.default_packet_drop() {
                        counts.firewall.block("default_packet_policy");
                        output.firewall_decode_drop(crate::firewall::LinkDrop { wire, context: Default::default(),
                            reason: "firewall default packet policy", rule: None })?;
                        blocked_frame = true;
                    }
                }
                continue 'layers;
            }
        };
        use crate::overlay::{Kind, Payload};
        let payload = if level.envelope { None } else { overlay.probe(&packet, &teredo) };
        let tunnel = match (packet.proto, payload) {
            (Protocol::IpTunnel(proto), _) if !level.envelope =>
                Some((None, if proto == 4 { 228 } else { 229 }, packet.payload)),
            (_, Some(Payload::Tunnel(layer, link, data))) => Some((Some(layer), link, data)),
            (_, Some(Payload::Unknown(kind))) => {
                let name = match kind {
                    Kind::Vxlan => { counts.vxlan += 1; "vxlan.unknown_payload_type" }
                    Kind::Geneve => { counts.geneve += 1; "geneve.unknown_payload_type" }
                    Kind::Teredo => "teredo.invalid_header",
                };
                ingress.overlay_error = Some(name);
                counts.invalid += 1;
                counts.events.increment(name);
                None
            }
            (_, Some(Payload::Arp)) => { counts.geneve += 1; None }
            _ => None,
        };
        if let Some((layer, link, data)) = tunnel {
            // VXLAN and Geneve each charge a header. All children use one
            // layer for the tunnel itself and at least one for the first
            // decoder. A failed first decoder discards the child.
            let header = layer.is_some_and(|layer| layer.kind != Kind::Teredo);
            let can_decode = !header || remaining > 1;
            if can_decode {
                match layer.map(|layer| layer.kind) {
                    Some(Kind::Vxlan) => counts.vxlan += 1,
                    Some(Kind::Geneve) => counts.geneve += 1,
                    _ => {}
                }
                remaining -= u8::from(header);
            }
            if remaining <= 1 {
                counts.link.too_many_layers += 1;
                counts.invalid += u64::from(can_decode && level.parent.is_none());
                counts.events.increment("too_many_layers");
                if decode_rules {
                    blocked_frame |= wire.inspect(Some("too_many_layers"), Some(&packet), early_rules(packet.context),
                        alert_limit, &mut counts, output)?;
                }
            } else if remaining == 2 {
                match link {
                    1 => counts.ethernet += 1,
                    228 => counts.ipv4 += 1,
                    _ => counts.ipv6 += 1,
                }
            } else {
                remaining -= 1;
                counts.ethernet += u64::from(link == 1);
                if let Protocol::IpTunnel(proto) = packet.proto {
                    let kind = usize::from(packet.src.is_ipv6()) * 2 + usize::from(proto == 41);
                    counts.link.ip_tunnels[kind] += 1;
                } else if layer.is_some_and(|layer| layer.kind == Kind::Teredo) {
                    counts.teredo += 1;
                }
                let mut context = packet.context.child(packet.src, packet.dst, packet.proto, layer);
                tunnels.apply(&mut context, interface.map(|d| d.name.as_ref()), all_rules.routes.as_deref());
                layers.next = Some(level.child(root_frame, data, link, context));
                layers.outer.push(Layer { envelope: true, ..level });
                continue;
            }
        }
        let overlay_level = packet.context.overlay.is_some();
        let outer = if !reassembled && packet.context.gre.is_some() {
            Packet::gre_header(link, frame).map(|mut ip| {
                if let Some(ctx) = level.parent { ip.context.inherit(ctx); }
                (ip, frame, link, overlay_level)
            })
        } else { None };
        // Decode metadata and log the same child. Its recorded packet
        // starts after the GRE header, before any ERSPAN prefix. Keep
        // the full wire frame in outer for the carrier and PCAP logger.
        let (decoded_frame, decoded_link) = match (packet.context.gre, outer.as_ref()) {
            (Some(gre), Some((parent, ..))) => {
                let start = parent.payload.len().saturating_sub(gre.size);
                (&parent.payload[start..], gre.link)
            }
            _ => (frame, link),
        };
        let carrier = packet;
        let udp_carrier = level.envelope && packet.proto == Protocol::Udp;
        let carrier_drop = blocked_frame && ips && level.envelope;
        let mut children = outer.into_iter();
        let mut processed = false;
        loop {
            // FlowWorkerProcessLocalFlows runs after packet logging,
            // including when a policy ended inspection early. Drain at
            // most two local timeouts per packet, the rest at shutdown.
            if processed && flows.has_local_timeouts() {
                for _ in 0..2 {
                    let Some(mut flow) = flows.local_timeout() else { break };
                    if single { flow.last_packet = counts.packets; }
                    finish(flow, clock.timestamp(), &replay, control.firewall.as_deref(), &mut control.hosts, all_rules, &mut counts, output)?;
                }
            }
            // The common single-packet path needs no iterator slot
            // for the packet we already decoded. Keep the final drain
            // above even when the carrier has no additional layers.
            let (mut packet, frame, link, inner) = if processed {
                let Some(layer) = children.next() else { break };
                layer
            } else {
                processed = true;
                (carrier, decoded_frame, decoded_link, overlay_level)
            };
            // A child can be a rebuilt datagram, GRE payload or a packet
            // carried over UDP. Only the root contributes an IPS verdict.
            let child = reassembled || inner || packet.context.gre.is_some();
            packet.context.carrier = level.envelope || matches!(packet.proto, Protocol::IpTunnel(_));
            packet.context.child_dropped = carrier_drop;
            // Decapsulation and reassembly create separate packets. Only
            // the captured frame inherits the device's checksum override.
            packet.ignore_checksum = ignore_checksum && !reassembled && packet.context.tunnel.is_none();
            packet.context.device = device;
            tunnels.apply(&mut packet.context, interface.map(|d| d.name.as_ref()), all_rules.routes.as_deref());
            let selected = all_rules.select(packet.context.tenant_id);
            let rules = selected.rules;
            let checksum_ok = !verify || !packet.invalid_tcp_checksum();
            let mut valid_transport = checksum_ok;
            if !valid_transport {
                counts.tcp_invalid += 1;
                if let Some(d) = interface { counts.devices.entry(d.name.clone()).or_default().invalid += 1; }
                if !worker && !inner && !reassembled && level.data.is_none() && !level.envelope {
                    sample.record_failure();
                }
            }
            // Reserve a separate flow ID for a child created on the same frame.
            let frame_number = (counts.packets - 1).wrapping_mul(stride).wrapping_add(owner + 1);
            let flow_number = frame_number | (u64::from(packet.context.recursion()) << 44);
            let wire = crate::decoder_events::Wire {
                ingress: if inner || reassembled {
                    crate::decoder_events::Ingress { timestamp_carry: ingress.timestamp_carry, ..Default::default() }
                } else { ingress },
                time, frame, link, number: counts.packets, interface: wire.interface,
            };
            output.packet(&packet, wire)?;
            if packet.invalid_option_length() {
                counts.ipv4 += 1;
                counts.invalid += 1;
                blocked_frame |= wire.inspect(None, Some(&packet), rules, alert_limit, &mut counts, output)?;
                continue;
            }
            counts.observe_protocol(&packet);
            let mut tcp_events = Vec::new();
            match packet.proto {
                Protocol::Sctp => {
                    if let Some(chunks) = &packet.sctp {
                        counts.chunks.observe(chunks);
                        for name in chunks.events() {
                            counts.events.increment(name);
                            output.decoder(crate::decoder_events::Event { packet: None, wire, rule: None, name,
                                blocked: false, dropped: false })?;
                        }
                    }
                }
                Protocol::Fragment(_) | Protocol::Gre | Protocol::Igmp | Protocol::Other(_) => {
                    // Match the tracked path. An early drop ends inspection
                    // before decoder events are charged to the worker.
                    if let Some(fw) = &control.firewall {
                        if let Some(blocked) = fw.pre_flow(&packet, &wire, reassembled, &mut counts, output,
                                rules, &mut replay.tags.borrow_mut())? {
                            blocked_frame |= blocked;
                            if blocked { clock.current = before_pre_flow; }
                            continue
                        }
                    }
                    if packet.proto == Protocol::Other(0) {
                        // No transport was decoded. Keep extension events
                        // on the decoder path before inspecting the tuple.
                        blocked_frame |= wire.inspect(None, None, rules, alert_limit, &mut counts, output)?;
                    } else {
                        crate::decoder_events::ip_events(&packet, reassembled, &mut counts);
                    }
                    if matches!(packet.proto, Protocol::Other(1..)) {
                        let event = if packet.src.is_ipv4() { "ipv4.unknown_protocol" } else { "ipv6.unknown_next_header" };
                        counts.events.increment(event);
                        blocked_frame |= wire.inspect(Some(event), Some(&packet), rules, alert_limit, &mut counts, output)?;
                    }
                    if inner && packet.proto == Protocol::Gre && inherited_drop {
                        // An intermediate GRE header inherits the disposition,
                        // but only the wire carrier receives a drop reason.
                        output.dropped(DropEvent { interface: wire.interface, timestamp_carry: wire.ingress.timestamp_carry, reject: None,
                            time, number: counts.packets, packet: &packet, tracked: None,
                            rule: None, first: true, tx: None, reason: None })?;
                    }
                    let mut tags = replay.tags.borrow_mut();
                    blocked_frame |= if let Some(fw) = &control.firewall {
                        fw.untracked(&packet, &wire, reassembled, &mut counts, output, rules, &mut tags)?
                    } else {
                        untracked(&packet, wire, selected, &mut payload_candidates, &mut tags, &mut counts, output)?
                    };
                    continue
                }
                Protocol::Tcp if packet.header.len() > 20 && !reassembled => {
                    if crate::decoder_events::tcp_options(&packet.header[20..], &mut tcp_events) {
                        counts.invalid += 1;
                    }
                    for &event in &tcp_events { counts.events.increment(event); }
                }
                _ => {}
            }
            if let Some(fw) = &control.firewall {
                if let Some(blocked) = fw.pre_flow(&packet, &wire, reassembled, &mut counts, output,
                        rules, &mut replay.tags.borrow_mut())? {
                    blocked_frame |= blocked;
                    // The worker publishes packet time only after the
                    // pre-flow hook. A drop preserves its previous clock.
                    if blocked { clock.current = before_pre_flow; }
                    continue
                }
            }
            hooks.clear();
            let (pre_flow_rules, pre_stream_rules) = if has_packet_hooks {
                all_rules.packet_hooks(packet.context.tenant_id)
            } else { Default::default() };
            if !pre_flow_rules.is_empty() {
                let group = pre_flow_rules.iter().map(|&rank| (rank, &rules[rank]));
                hooks.inspect(group, &packet, None, time, &mut counts, alert_limit);
                if let Some(rank) = hooks.drop {
                    // A drop here precedes flow admission and does not
                    // advance the worker's flow clock, even in IDS.
                    clock.current = before_pre_flow;
                    hooks.emit(rules, wire, &packet, reassembled, None, output)?;
                    if ips {
                        let rule = &rules[rank];
                        counts.rule_drops += 1;
                        counts.rule_rejects += u64::from(rule.reject.is_some());
                        blocked_frame = true;
                        output.dropped(DropEvent { interface: wire.interface, timestamp_carry: wire.ingress.timestamp_carry,
                            reject: rule.reject, time, number: counts.packets, packet: &packet,
                            tracked: None, rule: Some(rule), first: true, tx: None, reason: Some("rules") })?;
                    }
                    if output.alert_debug() {
                        output.alert_context(&packet, wire, None, &Default::default())?;
                    }
                    continue
                }
            }
            let ip_events = crate::decoder_events::ip_events(&packet, reassembled, &mut counts);
            if batch_timeouts { flows.expire_row(&packet, time); }
            let reused = flows.defer_reuse(&packet);
            let admission = flows.reserve(&packet, time);
            let admitted = admission.is_ok();
            if let Ok(Some(evicted)) = admission {
                counts.flow_forced += 1;
                // FlowGetUsedFlow logs the victim during lookup, before
                // the single packet thread publishes this frame's time.
                // Queued workers receive an independent shared clock.
                let stamp = if single && !live && !worker {
                    clock.timestamp_at(before_lookup.or(clock.current))
                } else {
                    clock.timestamp()
                };
                finish(evicted, stamp, &replay, control.firewall.as_deref(), &mut control.hosts, all_rules, &mut counts, output)?;
            }
            let mut reject = None;
            if !admitted {
                counts.flow_memcap += 1;
                reject = match memcap_policy {
                    ParserPolicy::Reject => Some(crate::verdict::Reject::Source),
                    ParserPolicy::RejectBoth => Some(crate::verdict::Reject::Both),
                    _ => None,
                };
                let drop = matches!(memcap_policy, ParserPolicy::DropPacket | ParserPolicy::DropFlow) || (ips && reject.is_some());
                if drop || memcap_policy == ParserPolicy::PassPacket {
                    if let Some(log) = output.pcap_log() { log.no_inspection(); }
                    if ips && drop {
                        blocked_frame = true;
                        output.dropped(DropEvent { interface: wire.interface, timestamp_carry: wire.ingress.timestamp_carry, reject, time, number: counts.packets, packet: &packet,
                            tracked: None, rule: None, first: true, tx: None, reason: Some("flow memcap") })?;
                    }
                    continue
                }
            }
            let firewall = control.firewall.as_deref();
            let mut pre_stream = None;
            let mut addresses = if ethernet && !reassembled {
                packet.context.ethernet(link, frame).map(crate::flow::macs::Observation::from_header)
            } else { None };
            let mut tracked = admitted.then(|| flows.track_filtered(&packet, time, flow_number, frame.len(), addresses.as_mut(), |flow, reverse| {
                pre_stream = firewall.and_then(|fw| fw.before_stream(flow, &packet, reverse));
                if packet.proto == Protocol::Tcp && !pre_stream_rules.is_empty() {
                    let group = pre_stream_rules.iter().map(|&rank| (rank, &rules[rank]));
                    hooks.inspect(group, &packet, Some((flow, reverse)), time, &mut counts, alert_limit);
                }
                // A pre-stream table sees an existing flow drop before
                // TCP accounts the current packet flags.
                let stopped = packet.proto == Protocol::Tcp &&
                    ((flow.firewall.blocked && firewall.is_some_and(crate::firewall::Firewall::has_pre_stream)) ||
                     (!pre_stream_rules.is_empty() && (flow.action == Some(Action::Drop) || flow.passive_drop)));
                valid_transport && !stopped && hooks.drop.is_none() &&
                    pre_stream.as_ref().is_none_or(|d| !d.stops_stream())
            }).unwrap_or_else(|event| {
                counts.events.increment(event);
                None
            })).flatten();
            let alerted_before = tracked.as_ref().is_some_and(|(flow, _)| flow.alerted);
            if let Some((flow, _)) = &mut tracked {
                flow.packet_carry = ingress.timestamp_carry;
                flow.timeout_carry = flow.packet_carry;
                if flow.packet_carry && flow.packets.iter().sum::<u64>() == 1 { flow.capture_start_carry(); }
                if flow.end == time { flow.end_carry = flow.packet_carry; }
            }
            if let (Some(d), Some((flow, _))) = (interface, &mut tracked) {
                // With device tracking disabled, one flow can traverse
                // several devices. Wire events use the current one, while
                // timeout packets inherit the original device.
                if flow.interface.as_ref().is_none_or(|v| !std::sync::Arc::ptr_eq(v, &d.name)) {
                    if flow.first_interface.is_none() { flow.first_interface = flow.interface.take(); }
                    flow.interface = Some(d.name.clone());
                }
            }
            if let Some((flow, reverse)) = &tracked { output.tracked(flow, *reverse, wire)?; }
            if packet.context.recursion() != 0 {
                if let Some((flow, _)) = &mut tracked { flow.last_packet = counts.packets; }
            }
            if packet.proto == Protocol::Icmp {
                if let Some(name) = crate::decoder_events::icmp_event(packet.header[0], packet.header[1]) {
                    counts.events.increment(name.trim_start_matches("decoder."));
                    output.icmp_anomaly(tracked.as_ref().map(|(flow, _)| &**flow), &packet, wire, name)?;
                }
            }
            alerts.items.clear();
            alerts.stream_vars.clear();
            alerts.limit = alert_limit - hooks.len();
            alerts.overflow = 0;
            let visible_before = counts.file_alerts();
            alerts.one_direction_http = None;
            alerts.http_anomalies.clear();
            alerts.http_transactions.clear();
            alerts.log_tls = false;
            alerts.files.clear();
            alerts.app_drop = None;
            alerts.app_pass = None;
            alerts.passive_drop = false;
            alerts.dns_logs.clear();
            alerts.datagram = None;
            alerts.silent.clear();
            alerts.host_updates.clear();
            use crate::rules::StreamEvents;
            let mut early_results = Vec::new();
            budget.take_failure();
            let mut reassembly_anomaly = None;
            let mut stream_events = StreamEvents::default();
            let mut stream_drop = false;
            let mut deferred_events = StreamEvents::default();
            let mut inspected = false;
            let original = packet;
            let normalized = tracked.as_ref().and_then(|(flow, reverse)|
                flow.raw.as_ref()?.normalize(flow, usize::from(*reverse), &packet));
            let mut edits = Vec::new();
            if let Some(data) = &normalized { edits.push((0, std::sync::Arc::from(data.as_slice()))); }
            let original_frame = frame;
            let adjusted = normalized.as_ref().and_then(|_|
                crate::verdict::patched(frame, &original, &edits));
            let frame = adjusted.as_deref().unwrap_or(frame);
            let wire = crate::decoder_events::Wire { frame, ..wire };
            let mut packet = original;
            if let Some(data) = &normalized {
                packet.payload = data;
                if let Some(frame) = &adjusted {
                    // patched() checked that this payload belongs to the original capture.
                    let start = original.payload.as_ptr() as usize - original_frame.as_ptr() as usize;
                    packet.header = &frame[start - original.header.len()..start];
                }
            }
            if let Some((flow, reverse)) = &mut tracked {
                flow.link = link;
                // Defrag preserves the recorded link type and packet bytes,
                // but the resulting packet has no decoded Ethernet header.
                output.packet_data(&packet, wire, *reverse)?;
                flow.session.reused = reused;
                let previous_gaps = (flow.gap, flow.gap_count);
                stream_events = std::mem::take(&mut flow.session.events);
                flow.session.overlap_events = 0;
                if let (Some(restored), Some(window)) = (&normalized, &flow.session.segments) {
                    let seq = u32::from_be_bytes(original.header[4..8].try_into().unwrap());
                    let events = window.inline_events(usize::from(*reverse), seq, original.payload, restored);
                    if events != 0 {
                        flow.session.overlap_events = events;
                        stream_events.insert(StreamEvents::REASSEMBLY_OVERLAP_DIFFERENT_DATA);
                    }
                }
                for name in tcp_events {
                    output.wire_anomaly(flow, wire, *reverse, "decode", &format!("decoder.{name}"))?;
                }
                if ips && drop_invalid && (flow.invalid_fin || flow.invalid_handshake) {
                    // A failed handshake logs the drop before diagnostics.
                    deferred_events = stream_events;
                }
                for name in stream_events.packet_names(flow.session.overlap_events) {
                    counts.events.increment(name);
                    if deferred_events.empty() {
                        output.wire_anomaly(flow, wire, *reverse, "stream", name)?;
                    }
                }
                flow.vars.packet = None;
                flow.pending_tags.clear();
                flow.detection.clear_events();
                flow.reassembled = reassembled;
                #[cfg(target_os = "linux")]
                if let Some(ticket) = &pending.queue {
                    flow.capture_bypass = ticket.capture_bypass();
                }
                flow.firewall.pass_packet = false;
                flow.firewall.td_drop_reason = None;
                flow.firewall.hook_drop_reason = None;
                if !flow.firewall.blocked { flow.session.before_hook = None; }
                if let Some(observation) = addresses {
                    for (max, count) in counts.max_mac_addrs.iter_mut().zip(observation.added) {
                        *max = (*max).max(count);
                    }
                }
                if !inner {
                    if let Some(log) = output.pcap_log() {
                        if flow.bypassed { log.bypass(); }
                        if flow.progress.iter().any(|side| side.at_depth()) { log.depth_reached(); }
                    }
                }
                if flow.bypassed {
                    pending.bypass = true;
                    if flow.firewall.blocked {
                        counts.firewall.start(counts.packets);
                        counts.firewall.block("flow_drop");
                        counts.accepted_bypass += 1;
                        blocked_frame = true;
                    } else if firewall.is_some_and(|fw| fw.has_pre_flow || packet.context.gre.is_some()) {
                        counts.firewall.start(counts.packets);
                        counts.accepted_bypass += 1;
                    } else if flow.session.slot.policy == Some(ParserPolicy::Bypass) ||
                            flow.reassembly_error == Some(ParserPolicy::Bypass) ||
                            firewall.is_none() && flow.app_error == Some(ParserPolicy::Bypass) ||
                            flow.midstream == Some(crate::midstream::Policy::Bypass) {
                        counts.accepted_bypass += 1;
                    }
                    counts.bypass_packets += 1;
                    if let Some(d) = interface { counts.devices.entry(d.name.clone()).or_default().bypassed += 1; }
                    // Charge the child, including after reassembly.
                    counts.bypass_bytes += packet.context.gre.map_or(frame.len() as u64, |gre| gre.size as u64);
                    continue
                }
                // A one-octet keepalive or payload on a repeated FIN
                // can reach packet rules, but cannot enter reassembly
                // or bypass the segment pool through a parser buffer.
                let repeated_fin_data = packet.proto == Protocol::Tcp && !packet.payload.is_empty() &&
                    flow.session.repeated_fin(packet.header[13]);
                if repeated_fin_data || flow.session.keepalive_octet || stream_events.contains(StreamEvents::PKT_INVALID_TIMESTAMP) ||
                        flow.session.held_handshake || flow.session.before_base || flow.rejected_reset(&packet) || flow.early_peer_ack(&packet, *reverse) ||
                        (flow.session.previous == Some("closed") && flow.tcp_state == "closed" &&
                            flow.session.received_reset(usize::from(*reverse))) ||
                        stream_events.rejected_handshake() ||
                        // A rejected retransmission must not fill an
                        // acknowledged hole in the application stream.
                        stream_events.contains(StreamEvents::EST_PKT_BEFORE_LAST_ACK) && !packet.payload.is_empty() ||
                        stream_events.contains(StreamEvents::CLOSEWAIT_PKT_BEFORE_LAST_ACK) ||
                        stream_events.contains(StreamEvents::PKT_BAD_WINDOW_UPDATE) ||
                        packet.proto == Protocol::Tcp && stream_events.rejected_ack(packet.header[13]) ||
                        (matches!(flow.tcp_state, "established" | "syn_recv") && stream_events.contains(StreamEvents::FIN_OUT_OF_WINDOW)) ||
                        stream_events.contains(StreamEvents::THREE_ASYNC_WRONG_SEQ) ||
                        (flow.tcp_state == "syn_sent" && packet.proto == Protocol::Tcp &&
                            packet.header[13] & 0x12 == 0x10 && !asynchronous &&
                            (flow.session.asymmetric || inline)) {
                    valid_transport = false;
                }
                for event in ip_events {
                    output.wire_anomaly(flow, wire, *reverse, "decode", &format!("decoder.{event}"))?;
                }
                // NEWKEYS itself still carries inspectable payload. Apply
                // the packet mask starting with the following packet.
                if flow.imap.as_ref().is_some_and(|s| s.compressed()) ||
                        flow.ssh.as_ref().is_some_and(|s| s.detect_end) ||
                        flow.tls.as_ref().is_some_and(|s| s.mask_payload(inspect_encrypted)) {
                    flow.skip_payload = true;
                }
                if firewall.is_some() { counts.firewall.start(counts.packets); }
                if let Some(decision) = pre_stream {
                    if let Some(fw) = firewall.filter(|fw| fw.has_pre_flow) {
                        fw.pre_flow_alert(flow, &packet, *reverse, &wire, &mut counts, output)?;
                    }
                    if decision.alerts() { counts.firewall.stream_alert = Some(wire.number); }
                    if decision.apply(flow, &packet, *reverse, &mut counts, output)? {
                        blocked_frame = true;
                        trace_wire(output, flow, &packet, counts.packets, *reverse, stream_events,
                            flow.firewall.hook_drop_reason)?;
                        finish_filtered_alerts(output, &original, wire, flow, *reverse)?;
                        continue
                    }
                    if flow.bypassed {
                        pending.bypass = true;
                        finish_filtered_alerts(output, &original, wire, flow, *reverse)?;
                        continue
                    }
                }
                if hooks.pass_flow && flow.action.is_none() { flow.action = Some(Action::Pass); }
                if hooks.drop.is_some() { valid_transport = false; }
                let inherited = flow.action == Some(Action::Drop) || flow.passive_drop;
                let early_drop = if inherited { hooks.drop_candidate } else { hooks.drop };
                if let Some(rule) = early_drop.map(|index| &rules[index]).filter(|r|
                        inherited || r.packet_flow_action(false)) {
                    hooks.emit(rules, wire, &packet, reassembled, Some((flow, *reverse)), output)?;
                    // The flow verdict precedes stream processing in both
                    // modes. Only inline mode counts a blocked packet.
                    if ips {
                        let dropped = flow.action == Some(Action::Drop);
                        flow.action = Some(Action::Drop);
                        if flow.packet_reject.is_some() { counts.rule_rejects += 1; }
                        crate::ssh::flush(flow, Some(counts.packets), output)?;
                        let reason = if dropped && flow.midstream.is_some() {
                            counts.exception_drops += 1;
                            Some("exception policy flow drop")
                        } else if dropped {
                            counts.flow_drops += 1;
                            Some("flow drop")
                        } else {
                            counts.rule_drops += 1;
                            None
                        };
                        blocked_frame = true;
                        let first = !std::mem::replace(&mut flow.drop_logged[usize::from(*reverse)], true);
                        output.dropped(DropEvent { interface: wire.interface, timestamp_carry: wire.ingress.timestamp_carry, reject: None, time, number: counts.packets, packet: &packet,
                            tracked: Some((flow, *reverse)), rule: Some(rule), first, tx: None,
                            reason })?;
                    } else {
                        // Passive EOF can still drain bytes accepted before the hook.
                        flow.passive_drop = true;
                    }
                    finish_filtered_alerts(output, &original, wire, flow, *reverse)?;
                    continue
                }
                if has_packet_hooks && (flow.action == Some(Action::Drop) ||
                        flow.passive_drop && packet.proto == Protocol::Tcp && !pre_stream_rules.is_empty()) {
                    hooks.emit(rules, wire, &packet, reassembled, Some((flow, *reverse)), output)?;
                    if flow.passive_drop { continue }
                }
                if flow.inspection_dropped(ips) && packet.proto == Protocol::Tcp && checksum_ok {
                    // Stream cleanup returns descriptors on a previously
                    // dropped flow. Its buffers stay until flow recycling.
                    if let Some(window) = &mut flow.session.segments { window.return_segments(); }
                }
                use crate::midstream::Policy as Midstream;
                let pass_midstream = flow.session.slot.midstream_check && flow.midstream == Some(Midstream::Pass);
                if pass_midstream {
                    // The session policy may supersede this pass, even
                    // on the same packet. Count both policy decisions.
                    counts.midstream_pass += 1;
                    flow.action = Some(Action::Pass);
                }
                if flow.session.slot.denied {
                    use crate::stream::exception::{decide, Decision};
                    if !inner && session_policy != ParserPolicy::Ignore {
                        if let Some(log) = output.pcap_log() { log.no_inspection(); }
                    }
                    let decision = decide(flow, session_policy, ips);
                    if ips && (drop_invalid || matches!(decision, Decision::Block(_))) {
                        // Failure to create TCP state is itself a stream
                        // error, even if the policy did not drop the packet.
                        let (reason, reject) = if let Decision::Block(reject) = decision {
                            counts.session_drops += 1;
                            counts.session_rejects += u64::from(reject.is_some());
                            ("stream memcap", reject)
                        } else {
                            counts.stream_drops += 1;
                            ("stream error", None)
                        };
                        blocked_frame = true;
                        output.dropped(DropEvent { interface: wire.interface, timestamp_carry: wire.ingress.timestamp_carry, reject,
                            time, number: counts.packets, packet: &packet, tracked: Some((flow, *reverse)),
                            rule: None, first: true, tx: None, reason: Some(reason) })?;
                        trace_wire(output, flow, &packet, counts.packets, *reverse, stream_events, Some(reason))?;
                        continue
                    }
                    if !matches!(decision, Decision::Inspect) { continue }
                    valid_transport = false;
                }
                let first_midstream = flow.midstream.is_some() && (flow.action.is_none() ||
                    (flow.session.slot.policy.is_some() && flow.action != Some(Action::Drop)));
                if !inner && (first_midstream && flow.midstream != Some(Midstream::Ignore) || pass_midstream) {
                    if let Some(log) = output.pcap_log() { log.no_inspection(); }
                }
                // IDS records the requested rejection without installing
                // an inline flow drop. Only the first IPS decision rejects.
                let reject = match flow.midstream.filter(|_| first_midstream) {
                    Some(Midstream::Reject) => {
                        counts.midstream_rejects += 1;
                        Some(crate::verdict::Reject::Source)
                    }
                    Some(Midstream::RejectBoth) => {
                        counts.midstream_reject_both += 1;
                        Some(crate::verdict::Reject::Both)
                    }
                    _ => None,
                };
                if !ips && flow.midstream == Some(Midstream::Drop) {
                    flow.action = Some(Action::Drop);
                }
                if ips && matches!(flow.midstream, Some(Midstream::Drop | Midstream::DropPacket |
                        Midstream::Reject | Midstream::RejectBoth)) {
                    inherited_drop |= child;
                    let reason = if first_midstream {
                        counts.tunnel_midstream_drops += u64::from(child);
                        if flow.midstream == Some(Midstream::DropPacket) {
                            counts.midstream_packet_drops += 1;
                        } else {
                            flow.action = Some(Action::Drop);
                        }
                        counts.midstream_drops += 1;
                        "stream midstream"
                    } else {
                        counts.tunnel_exception_drops += u64::from(child);
                        counts.exception_drops += 1;
                        "exception policy flow drop"
                    };
                    blocked_frame = true;
                    // Flow-start drop logging is per direction. The first
                    // reply inherits the verdict without a new pickup.
                    let first = flow.action == Some(Action::Drop) &&
                        !std::mem::replace(&mut flow.drop_logged[usize::from(*reverse)], true);
                    output.dropped(DropEvent { interface: wire.interface, timestamp_carry: wire.ingress.timestamp_carry, reject, time, number: counts.packets, packet: &packet,
                        tracked: Some((flow, *reverse)), rule: None, first, tx: None, reason: Some(reason) })?;
                    trace_wire(output, flow, &packet, counts.packets, *reverse, stream_events, Some(reason))?;
                    continue;
                }
                if flow.midstream == Some(Midstream::Bypass) {
                    pending.bypass = true;
                    counts.midstream_bypass += 1;
                    flow.action = Some(Action::Pass);
                    flow.bypassed = true;
                    continue
                }
                let no_stream = flow.midstream.is_some_and(|policy|
                    !policy.permits_pickup() || !flow.session.midstream);
                // An invalid pickup still permits header inspection.
                // Apply the stream verdict with the other TCP errors.
                if no_stream { valid_transport = false; }
                if flow.midstream == Some(Midstream::PassPacket) {
                    // Suppress detection, but the stream engine can still
                    // reject a FIN or RST without an established session.
                    if ips && drop_invalid &&
                            (flow.invalid_fin || stream_events.contains(StreamEvents::RST_BUT_NO_SESSION)) {
                        inherited_drop |= child;
                        counts.tunnel_stream_drops += u64::from(child);
                        counts.stream_drops += 1;
                        if firewall.is_some() { counts.firewall.stream_error(); }
                        blocked_frame = true;
                        output.dropped(DropEvent { interface: wire.interface, timestamp_carry: wire.ingress.timestamp_carry, reject: None,
                            time, number: counts.packets, packet: &packet, tracked: Some((flow, *reverse)),
                            rule: None, first: true, tx: None, reason: Some("stream error") })?;
                    }
                    continue
                }
                let passive_parser_drop = !ips && flow.app_error == Some(ParserPolicy::DropFlow);
                if !ips {
                    if passive_parser_drop && packet.proto != Protocol::Tcp { continue }
                    match flow.reassembly_error {
                        Some(ParserPolicy::DropFlow) => continue,
                        Some(ParserPolicy::Reject | ParserPolicy::RejectBoth) => valid_transport = false,
                        _ => (),
                    }
                }
                match flow.action {
                    Some(Action::Pass) if flow.reassembly_error == Some(ParserPolicy::PassFlow) && flow.skip_payload => continue,
                    Some(Action::Drop) if flow.firewall.app_error => {
                        inherited_drop |= child;
                        counts.tunnel_exception_drops += u64::from(child);
                        counts.exception_drops += 1;
                        blocked_frame = true;
                        output.dropped(DropEvent { interface: wire.interface, timestamp_carry: wire.ingress.timestamp_carry, reject: None, time, number: counts.packets, packet: &packet,
                            tracked: Some((flow, *reverse)), rule: None, first: false, tx: None,
                            reason: Some("exception policy flow drop") })?;
                        trace_wire(output, flow, &packet, counts.packets, *reverse, stream_events,
                            Some("exception policy flow drop"))?;
                        continue;
                    }
                    Some(Action::Drop) => {
                        if !ips { continue }
                        if let Some(fw) = firewall.filter(|fw| fw.has_pre_flow) {
                            fw.pre_flow_alert(flow, &packet, *reverse, &wire, &mut counts, output)?;
                        }
                        blocked_frame = true;
                        inherited_drop |= reassembled;
                        flow_drop(output, flow, &packet, *reverse, wire, &mut counts, stream_events)?;
                        if firewall.is_some_and(|fw| fw.has_pre_flow || fw.has_pre_stream()) {
                            finish_filtered_alerts(output, &original, wire, flow, *reverse)?;
                        }
                        continue;
                    }
                    _ => {}
                }
                if packet.proto == Protocol::Tcp && urgent.early_drop(packet.header[13], inline) {
                    // The discarded bytes only become a gap if a later
                    // segment leaves a hole confirmed by a peer ACK.
                    if ips {
                        counts.urgent_drops += 1;
                        blocked_frame = true;
                        output.dropped(DropEvent { interface: wire.interface, timestamp_carry: wire.ingress.timestamp_carry, reject: None,
                            time, number: counts.packets, packet: &packet, tracked: Some((flow, *reverse)),
                            rule: None, first: false, tx: None, reason: Some("stream urgent") })?;
                    }
                    trace_wire(output, flow, &packet, counts.packets, *reverse, stream_events, Some("stream urgent"))?;
                    continue;
                }
                // A pass suppresses detection for later packets. Continue
                // through the same stream and application path so parsers
                // can log transactions and release their bounded state.
                let mut passed = flow.action == Some(Action::Pass) || flow.passive_drop;
                if passed && flow.http.is_some() && output.tcp_trace_enabled() {
                    crate::stream::trace::skip_http(flow, 0);
                }
                if passed && flow.first_in_direction && packet.proto == Protocol::Tcp && replay.detection_enabled {
                    // A pass on the first SYN prevents selection of the
                    // peer's initial rule group, leaving both its raw
                    // inspection and file flags at their initial values.
                    flow.session.skipped_group[usize::from(*reverse)] = true;
                }
                let groups = selected;
                let selected = if passed { crate::rules::Selection::from(&[][..]) } else { selected };
                let rules = selected.rules;
                let udp = !udp_carrier && valid_transport && packet.proto == Protocol::Udp &&
                    flow.detection.inspect_datagram(usize::from(*reverse));
                // Keep delivering to the parser selected for the flow.
                // A payload signature can only select a new parser while
                // neither direction has identified a protocol.
                let udp_probe = udp && matches!(flow.detection.current(), Application::Unknown | Application::Failed);
                use crate::app_proto::udp::Choice;
                let choice = if udp_probe {
                    udp_probes.select(flow, &packet, *reverse)
                } else { Choice::Unknown };
                let candidate = if udp {
                    match choice {
                        Choice::Datagram(proto) => Some(proto),
                        _ => flow.datagram,
                    }.map(|proto| (proto, udp_probes.datagram.parse(proto)))
                } else { None };
                let mut parsed_datagram = None;
                // Track windows with the original wire sequence numbers.
                // Filtering a packet at the firewall hook or stopping
                // application inspection does not stop stream accounting.
                if valid_transport && !flow.invalid_fin && !flow.invalid_handshake && packet.proto == Protocol::Tcp &&
                        !flow.session.repeated_fin(packet.header[13]) &&
                        !flow.finished_close() &&
                        !stream_events.contains(StreamEvents::EST_PKT_BEFORE_LAST_ACK) &&
                        !stream_events.rejected_close_wait() {
                    let established = !flow.session.asynchronous && flow.midstream.is_none() &&
                        flow.window_established();
                    let base = crate::stream::ack_base(flow, usize::from(!*reverse), replay.inline);
                    // Closing acknowledgments update the advertised size,
                    // but do not open new space for data after both FINs.
                    let closing = match (flow.session.previous, flow.tcp_state) {
                        (Some("last_ack" | "time_wait"), "closed") => packet.header[13] & 0x17 == 0x10,
                        (Some("fin_wait1" | "fin_wait2"), "time_wait") => packet.header[13] & 0x17 == 0x11,
                        _ => false,
                    };
                    if flow.session.previous == Some("syn_sent") && flow.session.asynchronous &&
                            flow.tcp_state == "established" {
                        crate::stream_size::async_ack(&mut flow.progress, &packet);
                    } else if *reverse && flow.session.previous == Some("syn_recv") &&
                            flow.session.asynchronous && flow.session.midstream && flow.tcp_state == "established" {
                        crate::stream_size::async_synack(&mut flow.progress, &packet);
                    } else if closing {
                        flow.progress[usize::from(*reverse)].final_ack(&packet);
                    } else if let Some(event) = flow.update_window(*reverse, &packet, established, base, &stream_memory) {
                        // A segment outside the advertised window can
                        // still match packet rules but cannot enter the
                        // stream or advance an application transaction.
                        if event == "stream.est_packet_out_of_window" && !packet.payload.is_empty() {
                            valid_transport = false;
                        }
                        if let Some(flag) = StreamEvents::parse(event.trim_start_matches("stream.")) {
                            if !stream_events.contains(flag) {
                                stream_events.insert(flag);
                                counts.events.increment(event);
                            }
                        }
                    } else if flow.session.asynchronous && flow.session.previous == Some("established") &&
                            packet.header[13] & 0x17 == 0x10 {
                        crate::stream_size::async_progress(&mut flow.progress, usize::from(*reverse));
                    } else if !inline && flow.session.reversed_detection && !*reverse &&
                            flow.packets[0] == 1 && flow.session.previous == Some("established") &&
                            packet.header[13] & 0x17 == 0x10 {
                        // The first ACK is still the server ACK when
                        // passive inspection recognizes the response.
                        flow.session.confirmed = true;
                    } else if inline && flow.session.reversed_detection && flow.packets == [0, 1] {
                        flow.progress[1].reverse_inline_pickup();
                    } else if flow.session.previous == Some("established") && !flow.session.asynchronous &&
                            (!flow.session.reverse_pickup || flow.session.reversed_tuple) &&
                            !stream_events.contains(StreamEvents::EST_PKT_BEFORE_LAST_ACK) &&
                            packet.header[13] & 0x17 == 0x10 {
                        // The last cumulative ACK can still be past all
                        // observed bytes on a duplicate ACK.
                        let dir = usize::from(*reverse);
                        if flow.progress[dir].last_ack().zip(flow.progress[1 - dir].sender_position())
                                .is_some_and(|(ack, end)| ack.wrapping_sub(end) as i32 > 0) {
                            counts.ack_unseen += 1;
                            flow.session.ack_unseen = true;
                        }
                    }
                }
                // A parser verdict stops application delivery. TCP
                // still accounts for ACKs and closes the connection.
                if passive_parser_drop { continue }
                if packet.proto == Protocol::Tcp && flow.action == Some(Action::Pass) &&
                        flow.app_error == Some(ParserPolicy::PassFlow) {
                    // A pass-flow exception still reaches the packet table.
                    if let Some(fw) = firewall {
                        blocked_frame |= fw.packet(flow, &packet, *reverse, Some(&wire), &mut counts, output)?;
                        finish_filtered_alerts(output, &original, wire, flow, *reverse)?;
                    }
                    continue
                }
                let firewall = firewall.filter(|_| !passed);
                if udp_carrier {
                    if !carrier_drop { flow.firewall.skipped_udp_probe = false; }
                    else if flow.packets.iter().sum::<u64>() == 1 { flow.firewall.skipped_udp_probe = true; }
                    if let Some(action) = child_reject { flow.packet_reject = Some(action); }
                }
                if let Some(fw) = firewall {
                    if carrier_drop && udp_carrier {
                        // The child already decided the frame. The carrier
                        // still reaches the packet rules without a UDP probe.
                        flow.firewall.filter = crate::firewall::Filter::Carrier;
                        if !fw.packet(flow, &packet, *reverse, Some(&wire), &mut counts, output)? {
                            output.dropped(DropEvent { interface: wire.interface, timestamp_carry: wire.ingress.timestamp_carry, reject: None,
                                time, number: counts.packets, packet: &packet, tracked: Some((flow, *reverse)),
                                rule: None, first: true, tx: None, reason: Some("tunnel packet drop") })?;
                        }
                        finish_filtered_alerts(output, &original, wire, flow, *reverse)?;
                        continue;
                    }
                    flow.firewall.skipped_udp_probe = false;
                    // A parser error on an established UDP protocol is
                    // handled before the packet filter evaluates its rules.
                    if valid_transport && packet.proto == Protocol::Udp {
                        if let Some((proto, true)) = candidate.filter(|(p, _)| *p != crate::datagram::Protocol::Dht) {
                            parsed_datagram = crate::datagram::Message::parse(proto, packet.payload);
                            if parsed_datagram.is_some() && flow.datagram.is_none() {
                                flow.datagram = Some(proto);
                                if flow.detection.first_datagram() {
                                    counts.datagram_flows[proto as usize] += 1;
                                }
                            } else if parsed_datagram.is_none() && flow.datagram.is_some() {
                                counts.datagram_errors[proto as usize] += 1;
                                flow.parser_failure(&mut counts, proto.eve_name());
                                if let Some(blocked) = handle_parser_failure(flow, &packet, *reverse,
                                        inner, wire, stream_events, &mut counts, output)? {
                                    blocked_frame |= blocked;
                                    continue;
                                }
                            }
                        }
                    }
                    // Packet filter alerts carry the final packet verdict. Preview
                    // stateless packet actions without applying counters or writes.
                    flow.firewall.td_packet_drop = ips && !flow.firewall.pass_flow &&
                        (flow.tls.is_some() || packet.payload.starts_with(&[22, 3])) &&
                        rules.iter().filter(|rule| rule.action != Action::Alert && !rule.stream_only() &&
                            rule.threshold.is_none() && rule.vars.empty() && rule.hosts.is_empty() &&
                            rule.stream_events.empty())
                        .find(|rule| rule.matches(&packet, Some((flow, *reverse)), None))
                        .is_some_and(|rule| rule.action == Action::Drop);
                    use crate::firewall::Filter;
                    let late = fw.after_detection || packet.proto == Protocol::Udp ||
                        packet.proto == Protocol::Tcp && (dns[1].accepts_midstream(flow, pickup) ||
                            llmnr[1].accepts_midstream(flow, pickup));
                    flow.firewall.filter = if late { Filter::Pending } else { Filter::Early };
                    let denied = !late && fw.packet(flow, &packet, *reverse, Some(&wire), &mut counts, output)?;
                    if denied || (!late && flow.bypassed) {
                        blocked_frame |= denied;
                        pending.bypass |= flow.bypassed;
                        // Filtering suppresses further detection hooks. Protocol
                        // state and completed transactions still reach loggers.
                        let transport = usize::from(packet.proto == Protocol::Tcp);
                        if !flow.bypassed && valid_transport && matches!(packet.proto, Protocol::Tcp | Protocol::Udp) &&
                                dns[transport].parse && (packet.proto == Protocol::Tcp ||
                                    matches!(choice, Choice::Dns(crate::dns::Kind::Dns, _))) &&
                                dns[transport].accepts_midstream(flow, pickup) &&
                                !(http && packet.proto == Protocol::Tcp &&
                                  (flow.http.is_some() || crate::http::looks_like_http(packet.payload))) {
                            let input = crate::dns::Input { firewall: None, kind: crate::dns::Kind::Dns,
                                packet, wire, reassembled };
                            crate::dns::packet(flow, input, *reverse, &replay, Default::default(), &mut counts, output,
                                &mut Inspection::packet(&mut control.hosts, &mut alerts, rules))?;
                            crate::app_proto::update(flow, &packet, *reverse, &replay, depth);
                        }
                        if flow.bypassed && valid_transport && http && packet.proto == Protocol::Tcp &&
                                !flow.skip_payload && (flow.http.is_some() || crate::http::looks_like_http(packet.payload)) {
                            // A bypass takes effect on the next packet. The
                            // current request still starts a transaction.
                            let input = MessagePacket { packet: &packet, reverse: *reverse, firewall: None };
                            crate::http::packet(flow, input, wire, &replay, Default::default(), &mut counts, output,
                                &mut alerts, &mut control.hosts)?;
                            crate::app_proto::update(flow, &packet, *reverse, &replay, depth);
                        }
                        if denied && !flow.bypassed && valid_transport && tls && packet.proto == Protocol::Tcp &&
                                !flow.skip_payload && crate::tls::detect(flow, packet.payload, *reverse, &replay.probes.tls, pickup) {
                            crate::tls::packet(flow, &packet, *reverse, &replay, Default::default(), groups, &mut counts, output,
                                &mut control.hosts, &mut alerts)?;
                            crate::app_proto::update(flow, &packet, *reverse, &replay, depth);
                            crate::tls::inspect_pending(flow, *reverse, Default::default(), &mut counts, output,
                                &mut control.hosts, Some(&mut alerts))?;
                            alerts.emit_app_logs(flow, rules, output, &mut counts)?;
                        }
                        if denied {
                            trace_wire(output, flow, &packet, counts.packets, *reverse, stream_events,
                                flow.firewall.hook_drop_reason)?;
                        }
                        // IP-only side effects survive packet filtering even
                        // when the resulting alerts are discarded.
                        if flow.first_in_direction {
                            for rule in rules.iter().filter(|rule| rule.ip_only_hostbits()) {
                                if rule.matches(&packet, Some((flow, *reverse)), None) {
                                    control.hosts.evaluate(&rule.hosts, &packet, time.timestamp_micros());
                                }
                            }
                        }
                        finish_filtered_alerts(output, &original, wire, flow, *reverse)?;
                        continue
                    }
                }
                if packet.proto == Protocol::Tcp {
                    let invalid = flow.invalid_fin || flow.invalid_handshake;
                    stream_drop = ips && drop_invalid &&
                        (invalid || flow.invalid_reset(&packet, *reverse) || stream_events.stream_error());
                    if invalid || stream_drop { valid_transport = false; }
                    if stream_drop {
                        // The verdict is packet-local. Header and stream-event
                        // rules can still match, but no payload is inspected.
                        inherited_drop |= child;
                        counts.tunnel_stream_drops += u64::from(child);
                        counts.stream_drops += 1;
                        if firewall.is_some() { counts.firewall.stream_error(); }
                        blocked_frame = true;
                    }
                }
                // IP-only rules inspect each direction once, before
                // payload matches on the same packet change host bits.
                if flow.first_in_direction &&
                        matches!(packet.proto, Protocol::Tcp | Protocol::Udp) {
                    for (rank, rule) in selected.early_hosts() {
                        let hit = rule.matches(&packet, Some((flow, *reverse)), None) &&
                            control.hosts.evaluate(&rule.hosts, &packet, time.timestamp_micros());
                        early_results.push((rank, hit));
                    }
                }
                // Packet-phase HTTP scripts see flow state before this packet's
                // transaction callbacks. Keep their results for alert ordering.
                if packet_scripts && (flow.http.as_ref().is_some_and(|h| h.detected()) || flow.http2.is_some()) {
                    for (rank, rule) in rules.iter().enumerate() {
                        let Some(script) = rule.script.as_ref().filter(|_| rule.protocol_only()) else { continue };
                        let hit = rule.matches(&packet, Some((flow, *reverse)), None) &&
                            script.matches(rule, Some(flow), crate::lua::Event::Packet(&packet, wire));
                        early_results.push((rank, hit));
                    }
                }
                flow.prepare_config(selected, &packet, *reverse);
                // Sequence translation is local to reassembly. Firewall
                // decisions and drop logs must retain the captured headers.
                let captured = packet;
                let mut scratch = crate::urgent::Scratch::default();
                let packet = if valid_transport && packet.proto == Protocol::Tcp &&
                        !flow.session.stopped[usize::from(*reverse)] &&
                        (packet.header[13] & 32 != 0 || flow.urgent.is_some()) {
                    let dir = usize::from(*reverse);
                    let base = flow.raw.as_ref().and_then(|raw| raw.side(dir).base_seq());
                    let app = flow.streams[dir].as_ref().and_then(|stream| stream.base_seq());
                    let receiver = crate::urgent::Receiver {
                        linux: hosts.linux_urgent(packet.dst),
                        last_ack: flow.progress[1-dir].last_ack(),
                        stored: flow.progress[dir].stored_end,
                        base: match (base, app) {
                            (Some(a), Some(b)) if a.wrapping_sub(b) as i32 > 0 => Some(b),
                            _ => base.or(app),
                        },
                        memory: &stream_memory,
                    };
                    let (adjusted, outcome) = flow.urgent.get_or_insert_with(Default::default)
                        .translate(packet, dir, urgent, receiver, &mut scratch);
                    counts.urgent_oob += u64::from(outcome.oob);
                    if outcome.reached || outcome.refused {
                        let mut urgent_events = StreamEvents::default();
                        if outcome.refused { urgent_events.insert(StreamEvents::REASSEMBLY_URGENT_OOB_NOT_KEPT); }
                        if outcome.reached { urgent_events.insert(StreamEvents::REASSEMBLY_URGENT_OOB_LIMIT_REACHED); }
                        stream_events.insert(urgent_events);
                        for name in urgent_events.names() {
                            counts.events.increment(name);
                            output.wire_anomaly(flow, wire, *reverse, "stream", name)?;
                        }
                    }
                    if outcome.gap || (outcome.drop && ips && !packet.payload.is_empty()) {
                        flow.gap[dir] = true;
                    }
                    if outcome.drop && ips {
                        counts.urgent_drops += 1;
                        blocked_frame = true;
                        output.dropped(DropEvent { interface: wire.interface, timestamp_carry: wire.ingress.timestamp_carry, reject: None, time, number: counts.packets, packet: &packet,
                            tracked: Some((flow, *reverse)), rule: None, first: false, tx: None, reason: Some("stream urgent") })?;
                        continue
                    }
                    adjusted
                } else { packet };
                let mut after_frames = None;
                let mut smtp_parsed = false;
                // Apply the depth selected by the parser to both the
                // descriptor pool and the wire depth event. An unlimited
                // parser depth (zero) is distinct from an absent parser.
                let sender = usize::from(*reverse);
                // After a fatal parser error the protocol-specific depth
                // no longer applies, even when the policy permits traffic.
                let limit = if flow.app_error.is_some() { depth } else {
                    flow.streams[sender].as_ref().or(flow.streams[1 - sender].as_ref())
                        .map_or(depth, |stream| stream.depth())
                };
                // Failure to retain this payload does not invalidate its
                // ACK of the peer's data or hide bytes from packet rules.
                let received = packet;
                // TLS track-only disables raw inspection but continues
                // tracking the encrypted record stream and its ACKs.
                let tracking = valid_transport && packet.proto == Protocol::Tcp && !flow.session.stopped[sender] &&
                    (!flow.skip_payload || crate::stream::segments::track_ssh(flow, sender) ||
                        crate::tls::track_encrypted(flow, &packet, sender, &mut counts));
                let compressed = tracking && !replay.inline && !*reverse && flow.imap.is_some() &&
                    crate::imap::acknowledge_compress(flow, &packet, &replay, rules);
                // In passive mode the peer ACK is processed before the
                // new segment. A sender already in the SSH session can
                // acknowledge the peer's transition and stop reassembly
                // before this packet needs a descriptor.
                let ssh_ack = tracking && !replay.inline && !packet.payload.is_empty() &&
                    replay.ssh_handling == crate::encryption::EncryptionHandling::ENCRYPTION_HANDLING_BYPASS &&
                    packet.header[13] & 0x14 == 0x10 &&
                    flow.ssh.as_ref().is_some_and(|s| !s.detect_end && s.sides[sender].new_keys);
                if ssh_ack {
                    crate::ssh::packet(flow.parser_input(), &packet, *reverse, &replay, selected, firewall, &mut counts, output,
                        &mut Inspection::packet(&mut control.hosts, &mut alerts, rules))?;
                }
                let ssh_bypass = ssh_ack && flow.ssh.as_ref().is_some_and(|s| s.detect_end);
                let tls_bypass = tracking && replay.bypass_tls && !replay.firewall && !replay.inline &&
                    flow.tls.is_some() && crate::tls::acknowledge_bypass(flow, &packet, 1 - sender, selected);
                let tracking = tracking && !compressed && !ssh_bypass && !tls_bypass;
                let different = normalized.is_some() ||
                    stream_events.contains(StreamEvents::REASSEMBLY_OVERLAP_DIFFERENT_DATA);
                let last_byte = tracking && flow.progress[sender].last_depth_byte(&packet, limit);
                let insert_failed = tracking && !last_byte && !budget.track_segment(flow, sender,
                    &packet, limit, different, &mut counts);
                if insert_failed { flow.progress[sender].discarded(); }
                let before_open = tracking && flow.tcp_state == "syn_sent" &&
                    (*reverse || !flow.session.fast_open || packet.header[13] & 2 == 0);
                let packet = if before_open || insert_failed || last_byte || compressed || ssh_bypass || tls_bypass {
                    Packet { payload: &[], ..received }
                } else { received };
                if headers && tracking && !alerted_before && !inner && !packet.payload.is_empty() {
                    if let Some(window) = &mut flow.session.segments {
                        window.save(sender, &packet, || output.pcap_log()?.save(wire, packet.payload, &budget));
                    }
                }
                if tracking {
                    let flags = packet.header[13];
                    let seq = u32::from_be_bytes(packet.header[4..8].try_into().unwrap())
                        .wrapping_add(u32::from(flags & 2 != 0));
                    if flags & 4 == 0 {
                        let dir = usize::from(*reverse);
                        // Start the parser at the sequence learned during
                        // the handshake. The first observed segment can be
                        // on the far side of a hole, even without a FIN.
                        let handshake = !flow.session.midstream && !flow.session.asynchronous &&
                            !flow.session.ignored_syn_data && flow.session.previous == Some("established");
                        if (handshake || flags & 1 != 0 && flow.session.previous == Some("syn_recv")) &&
                                !packet.payload.is_empty() && flow.streams[dir].is_none() &&
                                flow.progress[dir].stored_end.is_none() {
                            if let Some(first) = flow.progress[dir].isn().map(|n| n.wrapping_add(1))
                                    .filter(|&first| seq.wrapping_sub(first) as i32 > 0) {
                                let mut stream = Box::new(budget.stream());
                                stream.expect(first);
                                flow.streams[dir] = Some(stream);
                            }
                        }
                        // Without the peer handshake a non-SYN segment
                        // in SYN_SENT cannot advance reassembly depth.
                        if (flow.tcp_state != "syn_sent" || flags & 2 != 0) &&
                                flow.progress[sender].crosses_depth(seq, packet.payload.len(), limit) {
                            if !inner {
                                if let Some(log) = output.pcap_log() { log.depth_reached(); }
                            }
                            stream_events.insert(StreamEvents::REASSEMBLY_DEPTH_REACHED);
                            counts.stream_depth += 1;
                        }
                        // Check depth first. A segment crossing the limit
                        // never enters reassembly, even its leading bytes.
                        flow.progress[sender].retained(seq, packet.payload.len());
                    }
                }
                // Keep EVE up to date before any parser can flush an
                // alert, including TLS record tracking after raw inspection.
                if replay.payload_limit > 0 && tracking {
                    crate::stream::record_payload(flow, &packet, *reverse, &replay);
                }
                if valid_transport && !flow.skip_payload && packet.proto == Protocol::Tcp {
                    if !replay.inline && !flow.session.ignored_syn_data &&
                            flow.session.acknowledges_response(&packet, *reverse, flow.syn_ack) {
                        crate::http::release_fast_open(flow, &packet);
                    }
                    let segment = crate::stream::Segment { packet: &packet, reverse: *reverse, wire,
                        firewall, normalized: normalized.is_some(),
                        out_of_window: stream_events.contains(StreamEvents::EST_PACKET_OUT_OF_WINDOW) };
                    // HTTP frame loggers run before detection emits a raw
                    // alert on the same packet. Preserve the borrowed frame.
                    let final_ack = flow.state() == "closed" && packet.header[13] & 0x17 == 0x10;
                    // Inline HTTP rules combining raw content with a
                    // parsed field need this segment in the raw window
                    // during parser inspection. The alert queue still
                    // emits the raw matches after frame delivery.
                    let defer_frames = replay.log_frames && !(replay.inline && selected.http_payload());
                    if ((defer_frames || final_ack) && flow.http.is_some()) || flow.session.asynchronous ||
                            flow.nfs.as_ref().is_some_and(|nfs| nfs.tracks_frames() ||
                                !flow.borrow_inline(&replay, usize::from(*reverse))) ||
                            flow.smtp.is_some() && smtp_frames {
                        after_frames = Some(segment);
                    } else {
                        inspected = crate::stream::inspect(flow, segment, &replay, selected, &mut counts, output, &mut alerts)?;
                    }
                }
                if !udp_carrier && valid_transport && !flow.skip_payload && packet.proto == Protocol::Udp {
                    selected.match_transaction_payload(flow, usize::from(*reverse), packet.payload);
                }
                let mut parser_error = None;
                let input = MessagePacket { packet: &packet, reverse: *reverse,
                    firewall: firewall.map(|fw| (fw, &replay, &wire)) };
                let mut blocked_message = false;
                // Test the packet protocol, not the flow's. An ICMP
                // error can be associated with a UDP or TCP flow.
                let transport = usize::from(packet.proto == Protocol::Tcp);
                let nfs = nfs[transport].as_ref();
                let enip = enip[transport].as_ref();
                let dcerpc = dcerpc[transport].enabled();
                let sip = sip[transport].enabled();
                let kind = if packet.proto == Protocol::Udp {
                    match choice {
                        Choice::Dns(kind, parse) => Some((kind, parse)),
                        _ if udp && !udp_probe => flow.dns.as_ref().map(|s| (s.kind, !s.detect_only)),
                        _ => None,
                    }
                } else if dns[transport].accepts_midstream(flow, pickup) {
                    Some((crate::dns::Kind::Dns, dns[transport].parse))
                } else if llmnr[transport].accepts_midstream(flow, pickup) {
                    Some((crate::dns::Kind::Llmnr, llmnr[transport].parse))
                } else { None };
                // A port hint cannot override a recognized HTTP message.
                // A TCP handshake may have allocated empty DNS state.
                let is_http = http && packet.proto == Protocol::Tcp && kind.is_some() &&
                    (flow.http.is_some() || (flow.transactions == 0 && crate::http::looks_like_http(packet.payload)));
                if is_http { flow.dns = None; }
                if flow.detection.probe_only() {
                    // Retain packet and raw stream inspection after protocol
                    // identification, without dispatching another parser.
                    // A passive STARTTLS probe can see the first TLS
                    // segment before the ACK finishes the transition.
                    if flow.pending_starttls().is_some() {
                        let visible = std::array::from_fn(|i|
                            flow.progress[i].detection_bytes(&flow.progress[1 - i], inline));
                        if flow.change_complete(visible, usize::from(*reverse), inline) {
                            flow.session.change_at = None;
                        }
                    }
                } else if let Some((kind, parse)) = kind.filter(|_| !is_http && valid_transport &&
                        matches!(packet.proto, Protocol::Tcp | Protocol::Udp)) {
                    let input = crate::dns::Input { firewall, kind, packet, wire, reassembled };
                    if !parse {
                        let (valid, _, _) = if transport == 1 { crate::dns::probe::probe_tcp(packet.payload) }
                            else { crate::dns::probe::probe(packet.payload, packet.payload.len()) };
                        if valid && flow.dns.is_none() {
                            if transport == 1 || flow.detection.first_datagram() {
                                counts.dns_flows[kind.counter(transport)] += 1;
                            }
                            let state = flow.dns.get_or_insert_with(Default::default);
                            state.kind = kind;
                            state.detect_only = true;
                        }
                    } else {
                        blocked_message = crate::dns::packet(flow, input, *reverse, &replay, selected, &mut counts, output,
                            &mut Inspection::packet(&mut control.hosts, &mut alerts, rules))?;
                    }
                } else if let Some(settings) = enip.filter(|_| udp &&
                        (flow.enip.is_some() || matches!(choice, Choice::Enip))) {
                    blocked_message = crate::enip::packet(flow, input, settings, &replay, selected, &mut counts, output)?;
                } else if udp && (flow.ldap.is_some() || matches!(choice, Choice::Ldap(_))) {
                    if matches!(choice, Choice::Ldap(response) if response != *reverse) {
                        flow.reverse_datagram();
                        *reverse = !*reverse;
                    }
                    let input = MessagePacket { reverse: *reverse, ..input };
                    let tx = (guess_tx || selected.packet_app(Application::Ldap)).then_some(&mut alerts);
                    blocked_message = crate::ldap::packet(flow, input, &ldap, &replay, selected, &mut counts, output, tx)?;
                } else if udp &&
                        (flow.ike.is_some() || matches!(choice, Choice::Ike)) {
                    blocked_message = crate::ike::packet(flow, input, udp_probes.ike.parse,
                        PacketRules::new(selected, &mut alerts), &mut counts, output)?;
                } else if udp &&
                        (flow.krb.is_some() || matches!(choice, Choice::Krb)) {
                    blocked_message = crate::krb::packet(flow, input, krb[0].parse, &replay,
                        PacketRules::new(selected, &mut alerts), &mut counts, output)?;
                } else if dcerpc && udp &&
                        (flow.dcerpc.is_some() || matches!(choice, Choice::Dcerpc)) {
                    blocked_message = crate::dcerpc::packet(flow, input, &replay, selected, &mut counts, output)?;
                } else if udp && !*reverse && (flow.tftp || matches!(choice, Choice::Tftp)) {
                    if let Some(tx) = crate::tftp::parse_tftp_request(packet.payload).filter(|_|
                            !replay.detect_only.identify(flow, crate::app_proto::App::Tftp, &mut counts)) {
                        if flow.detection.first_datagram() { counts.tftp_flows += 1; }
                        counts.tftp_tx += 1;
                        flow.tftp = true;
                        flow.transactions += 1;
                        blocked_message = input.blocked(flow, crate::firewall::Message::Tftp(&tx), &mut counts, output)?;
                        let bits = crate::hooks::Bits::default();
                        if !blocked_message {
                            PacketRules::new(selected, &mut alerts).capture(Application::Tftp,
                                flow.transactions - 1, || Ok(tftp_metadata(&tx)))?;
                            for rule in rules {
                                if rule.header.tftp && rule.matches(&packet, Some((flow, false)), None) &&
                                        rule.scoped_alert(flow, false, &mut counts, (flow.transactions - 1) as usize, &bits) {
                                    output.tftp(flow, counts.packets, &tx, Some(rule))?;
                                }
                            }
                        }
                        if bits.log_enabled() && flow.log_tx(Application::Tftp, flow.transactions - 1) {
                            output.tftp(flow, counts.packets, &tx, None)?;
                        }
                    }
                } else if let Some(parser) = nfs.filter(|_| udp &&
                        (flow.detection.current() == Application::Nfs || matches!(choice, Choice::Nfs))) {
                    blocked_message = crate::nfs::packet(flow, input, wire, parser.settings, &replay, selected, &mut counts, output)?;
                } else if udp &&
                        (flow.quic.is_some() || matches!(choice, Choice::Quic)) {
                    blocked_message = crate::quic::packet(flow, input, &udp_probes.quic,
                        PacketRules::new(selected, &mut alerts), &mut counts, output)?;
                } else if let Some(candidate) = candidate {
                    blocked_message = crate::datagram::packet(flow, input, PacketRules::new(selected, &mut alerts),
                        &mut counts, output, candidate, parsed_datagram)?;
                } else if udp && (flow.dhcp || matches!(choice, Choice::Dhcp)) {
                    blocked_message = crate::dhcp::packet(flow, input, &replay.detect_only,
                        PacketRules::new(selected, &mut alerts), &mut counts, output)?;
                } else if udp && sip &&
                        (flow.sip.is_some() || matches!(choice, Choice::Sip)) {
                    let tx = (guess_tx || selected.packet_app(Application::Sip)).then_some(&mut alerts);
                    match crate::sip::packet(flow, input, &replay, selected, &mut counts, output, tx)? {
                        crate::sip::Outcome::Invalid => parser_error = Some("sip_udp"),
                        crate::sip::Outcome::Blocked => blocked_message = true,
                        crate::sip::Outcome::Inspected => {}
                    }
                // A rejected inline segment cannot release an older
                // queued run. In passive mode its ACK can still deliver
                // data to the parser in the opposite direction.
                } else if valid_transport && packet.proto == Protocol::Tcp &&
                        !(insert_failed && replay.inline) {
                    let tunneled = flow.tunnel;
                    let upgrading = flow.protocol_change();
                    let flushed = flow.inspection_finished();
                    let dir = usize::from(*reverse);
                    if flow.connect_pending && !packet.payload.is_empty() && !flow.progress[dir].at_depth() {
                        flow.session.connect_transactions = flow.transactions;
                        flow.connect_pending = false;
                        flow.tunnel = true;
                        flow.transactions = 0;
                    }
                    // Retain short method prefixes until a split request target
                    // distinguishes OPTIONS and UPDATE from their HTTP forms.
                    let request_discarded = *reverse && flow.progress[0].at_depth();
                    let delivery_dir = if inline { dir } else { 1 - dir };
                    let before_delivery = flow.streams[delivery_dir].as_ref().map_or(0, |s| s.consumed);
                    // Pattern detection precedes an FTP expectation. Only a
                    // match on the sending side can take this data stream.
                    let offered = ftp_enabled && !packet.payload.is_empty() && replay.expectations.offered(flow, *reverse);
                    let side = offered.then(|| patterns::tcp_side(packet.payload, *reverse, sip));
                    let matched = offered && (http && side == Some(ProbeResult::Match(Application::Http)) ||
                        sip && side == Some(ProbeResult::Match(Application::Sip)) ||
                        ssh && packet.payload.starts_with(b"SSH-") ||
                        smtp && !*reverse && crate::smtp::request_pattern(packet.payload, !replay.probes.ftp.accepts(flow)));
                    let transfer = ftp_enabled && !matched && replay.expectations.packet(flow, &packet, *reverse, inline);
                    let probing = !transfer && flow.mqtt.is_none() && flow.pop3.is_none() && flow.telnet.is_none() && flow.websocket.is_none() && flow.krb.is_none() && flow.dcerpc.is_none() && flow.pgsql.is_none() && flow.rdp.is_none() && flow.rfb.is_none() && flow.nfs.is_none() && flow.ldap.is_none() && flow.enip.is_none() && flow.modbus.is_none() && flow.dnp3.is_none() && flow.template.is_none() && flow.imap.is_none() && flow.smb.is_none() && flow.ftp.is_none() && flow.sip.is_none() && flow.http2.is_none() && flow.http.is_none() &&
                        flow.ssh.is_none() && flow.tls.is_none() && flow.smtp.is_none() &&
                        (flow.streams[dir].is_some() ||
                         (smtp && !*reverse && (matches!(flow.ports[1], 25 | 465 | 587 | 2525) ||
                             packet.payload.len() < 4 && crate::smtp::greeting(packet.payload))) ||
                         (smtp && *reverse && flow.ftp.is_none() && packet.payload.starts_with(b"220")) ||
                         (smb && flow.transactions == 0 && !packet.payload.is_empty() &&
                            crate::smb::partial(packet.payload, replay.probes.smb.accepts(flow))) ||
                         template.interested(flow, packet.payload) ||
                         (dnp3.as_ref().is_some_and(|s| s.ports.accepts(flow)) && packet.payload.len() < 10 &&
                            matches!(packet.payload.first(), Some(5 | b'D'))) ||
                         (dcerpc && packet.payload.len() < 16 && packet.payload.first() == Some(&5)) ||
                         pop3.accepts(flow) || telnet.accepts_midstream(flow, pickup) || krb[1].accepts(flow) || ldap.accepts(true, flow) || enip.is_some_and(|s| s.ports.accepts(flow)) ||
                         modbus.as_ref().is_some_and(|s| s.ports.accepts(flow)) ||
                         (packet.payload.len() < 32 &&
                         packet.payload.first().is_some_and(u8::is_ascii_alphabetic) &&
                         patterns::text(Protocol::Tcp, packet.payload, false, sip) == ProbeResult::Pending));
                    if (probing || flow.tunnel) && flow.websocket.is_none() && flow.http2.is_none() && flow.http.is_none() && flow.tls.is_none() && flow.ssh.is_none() &&
                            !packet.payload.is_empty() {
                        // The first in-order packet is already a complete
                        // probe prefix. Give the selected parser a chance
                        // to borrow the inline bytes before buffering it.
                        if flow.session.borrowed_probe {
                            flow.accept_probe(&replay, dir, &packet);
                        } else if flow.streams[dir].is_some() || flow.tunnel || !flow.borrow_inline(&replay, dir) {
                            flow.streams[dir].get_or_insert_with(|| Box::new(budget.stream())).accept(&packet);
                        }
                    }
                    if mqtt_limit.is_some() && replay.probes.mqtt.accepts_midstream(flow, pickup) && packet.header[13] & 2 != 0 {
                        flow.streams[dir].get_or_insert_with(|| Box::new(budget.stream())).accept(&packet);
                    }
                    let prefix = if flow.progress[dir].at_depth() { &[][..] } else if probing || flow.tunnel {
                        flow.streams[dir].as_ref().map_or(packet.payload, |s| s.pending_data(flow.raw.as_deref(), dir))
                    } else { packet.payload };
                    let text = if (http || sip) && flow.http.is_none() && flow.sip.is_none() &&
                            flow.ssh.is_none() && flow.tls.is_none() && flow.http2.is_none() && flow.smtp.is_none() {
                        side.unwrap_or_else(|| patterns::text(Protocol::Tcp, prefix, packet.header[13] & 5 != 0, sip))
                    } else { ProbeResult::NoMatch };
                    if transfer {
                        crate::ftp::data::packet(flow.parser_input(), &packet, *reverse, &replay, selected, &mut counts, output)?;
                    } else if dcerpc && (flow.dcerpc.is_some() ||
                            (flow.transactions == 0 && flow.smb.is_none() && flow.http.is_none() &&
                             flow.tls.is_none() && crate::dcerpc::tcp_probe(prefix))) {
                        blocked_message = crate::dcerpc::packet(flow.parser_input(), input, &replay, selected, &mut counts, output)?;
                    } else if let Some(settings) = pgsql.filter(|_| !flow.pgsql_tls && (flow.pgsql.is_some() ||
                            (!prefix.is_empty() && replay.probes.pgsql.accepts(flow)))) {
                        blocked_message = crate::pgsql::packet(flow.parser_input(), input, settings, &replay, rules, &mut counts, output)?;
                    } else if let Some(settings) = rdp.as_ref().filter(|s| flow.rdp.is_some() ||
                            (flow.tls.is_none() && flow.http.is_none() && s.detect(flow, prefix))) {
                        if crate::rdp::packet(flow.parser_input(), &packet, *reverse, settings, &replay, rules, &mut counts) {
                            parser_error = Some("rdp");
                        }
                        blocked_message = crate::rdp::inspect(flow, input, rules, &mut counts, output)?;
                    } else if let Some(settings) = rfb.as_ref().filter(|_| flow.rfb.is_some() ||
                            crate::rfb::probe(prefix)) {
                        blocked_message = crate::rfb::packet(flow.parser_input(), input, settings, &replay, rules, &mut counts, output)?;
                    } else if let Some(parser) = nfs.filter(|s| s.ports.accepts(flow)) {
                        blocked_message = crate::nfs::packet(flow.parser_input(), input, wire, parser.settings, &replay, selected, &mut counts, output)?;
                    } else if let Some(settings) = enip.filter(|s| flow.enip.is_some() || s.detect(flow, prefix)) {
                        blocked_message = crate::enip::packet(flow.parser_input(), input, settings, &replay, selected, &mut counts, output)?;
                    } else if let Some(settings) = modbus.as_ref().filter(|s| flow.modbus.is_some() || s.detect(flow, prefix)) {
                        match crate::modbus::packet(flow.parser_input(), input, settings, &replay, rules, &mut counts, output)? {
                            crate::modbus::Outcome::Blocked => blocked_message = true,
                            crate::modbus::Outcome::Failed => parser_error = Some("modbus"),
                            crate::modbus::Outcome::Continue => {}
                        }
                    } else if let Some(selected) = template.select(flow, prefix) {
                        blocked_message = crate::template::packet(flow.parser_input(), input, &template, selected, &replay, rules, &mut counts, output)?;
                    } else if let Some(settings) = dnp3.as_ref().filter(|s| flow.dnp3.is_some() || s.detect(flow, prefix)) {
                        blocked_message = crate::dnp3::packet(flow.parser_input(), &packet, *reverse, wire,
                            settings, &replay, firewall, rules, &mut counts, output)?;
                    } else if flow.telnet.is_some() || (probing && prefix.len() >= 2 && telnet.accepts_midstream(flow, pickup)
                            && !prefix.starts_with(b"SSH-") && !crate::http::looks_like_http(prefix)) {
                        crate::telnet::packet(flow.parser_input(), &packet, *reverse, telnet.parse, &replay, rules, &mut counts, output)?;
                    } else if flow.websocket.is_some() {
                        blocked_message = crate::websocket::packet(flow.parser_input(), input, &replay, rules, &mut counts, output)?;
                    } else if flow.krb.is_some() || (krb[1].accepts(flow) && crate::krb::probe(prefix, true)) {
                        blocked_message = crate::krb::packet(flow.parser_input(), input, krb[1].parse, &replay,
                            PacketRules::new(selected, &mut alerts), &mut counts, output)?;
                    } else if !flow.ldap_tls && (flow.ldap.is_some() || ldap.detect(true, flow, prefix, *reverse)) {
                        blocked_message = crate::ldap::packet(flow.parser_input(), input, &ldap, &replay, selected, &mut counts, output, None)?;
                        // Only passive parsing can accept the LDAP reply
                        // on the ACK carrying the client's next protocol.
                        if !blocked_message && tls && !inline && flow.ldap_tls && !packet.payload.is_empty() {
                            crate::tls::packet(flow.parser_input(), &packet, *reverse, &replay, selected, groups, &mut counts, output, &mut control.hosts, &mut alerts)?;
                        }
                    } else if flow.detection.started_as_ftp() {
                        // An ACK of the FTP reply may have carried the
                        // beginning of the encrypted stream itself.
                        if tls && (crate::tls::detect(flow, prefix, *reverse, &replay.probes.tls, pickup) ||
                                flow.streams[1 - dir].as_ref().is_some_and(|stream|
                                    crate::tls::detect(flow, stream.pending(), !*reverse, &replay.probes.tls, pickup))) {
                            crate::tls::packet(flow.parser_input(), &packet, *reverse, &replay, selected, groups, &mut counts, output,
                                &mut control.hosts, &mut alerts)?;
                        }
                    } else if flow.pop3_tls || flow.imap_tls || flow.pgsql_tls || flow.ldap_tls {
                        // The STARTTLS response can be delivered by the
                        // first segment to exceed depth. Only switch if
                        // the new parser has bytes to inspect.
                        let switching = flow.imap_tls && flow.tls.is_none();
                        let discarded = switching && flow.progress[dir].at_depth() &&
                            flow.streams[1 - dir].as_ref().is_none_or(|s| s.pending().is_empty());
                        if tls && !discarded && (flow.tls.is_some() || !packet.payload.is_empty() &&
                                (pickup || *reverse || !packet.payload.starts_with(&[21, 3])) ||
                                !inline && !flow.ldap_tls) {
                            crate::tls::packet(flow.parser_input(), &packet, *reverse, &replay, selected, groups,
                                &mut counts, output, &mut control.hosts, &mut alerts)?;
                            if switching && flow.tls.is_some() {
                                for stream in flow.streams.iter_mut().flatten() {
                                    stream.parser_depth(depth);
                                }
                            }
                        }
                    } else if (probing || flow.pop3.is_some()) && pop3.detect(flow, prefix, *reverse) {
                        blocked_message = crate::pop3::packet(flow.parser_input(), input, &pop3, &replay, rules, &mut counts, output)?;
                    } else if imap.enabled && crate::imap::detect(flow, prefix, *reverse,
                            replay.probes.imap.accepts_midstream(flow, pickup)) {
                        crate::imap::packet(flow.parser_input(), input, imap, &replay, selected, &mut counts, output)?;
                    } else if smb && (flow.smb.is_some() || (flow.http.is_none() && flow.tls.is_none() &&
                            flow.transactions == 0 && crate::smb::detect(prefix, replay.probes.smb.accepts(flow)))) {
                        blocked_message = crate::smb::packet(flow.parser_input(), input, &replay, selected, &mut counts, output)?;
                    } else if ftp_enabled && (flow.ftp.is_some() ||
                            (flow.http.is_none() && flow.smtp.is_none() && flow.tls.is_none() &&
                            crate::ftp::detect(flow, prefix, *reverse, &replay.probes.ftp))) {
                        crate::ftp::packet(flow.parser_input(), input, &replay, selected, &mut counts, output)?;
                    } else if let Some(limit) = mqtt_limit.filter(|_| flow.mqtt.is_some() ||
                            (flow.sip.is_none() && flow.http.is_none() && flow.http2.is_none() && flow.tls.is_none() &&
                            flow.ssh.is_none() && flow.smtp.is_none() && !prefix.is_empty() &&
                            replay.probes.mqtt.accepts_midstream(flow, pickup) && crate::mqtt::probe(prefix))) {
                        if replay.detect_only.identify(flow, crate::app_proto::App::Mqtt, &mut counts) {
                            flow.finish_probe();
                        } else {
                            if flow.mqtt.is_none() {
                                flow.mqtt = Some(Box::new(crate::mqtt::State::new(limit, log_frames, rules)));
                                flow.detection.defer_counter(crate::app_proto::App::Mqtt);
                            }
                            blocked_message = crate::mqtt::packet(flow.parser_input(), input, &replay, selected, &mut counts, output)?;
                        }
                    } else if sip && (flow.sip.is_some() || (flow.http.is_none() && flow.http2.is_none() &&
                            flow.ssh.is_none() && flow.tls.is_none() && flow.smtp.is_none() &&
                            text == ProbeResult::Match(Application::Sip))) {
                        blocked_message = matches!(crate::sip::packet(flow.parser_input(), input, &replay,
                            selected, &mut counts, output, None)?, crate::sip::Outcome::Blocked);
                    } else if probing && text == ProbeResult::Pending {
                        // Await the rest of the method or URI scheme.
                        if flow.streams[dir].is_none() && !packet.payload.is_empty() && !flow.progress[dir].at_depth() {
                            flow.accept_probe(&replay, dir, &packet);
                        }
                    } else if smtp && (flow.smtp.is_some() || (flow.http.is_none() && flow.http2.is_none() &&
                            flow.ssh.is_none() && flow.tls.is_none() &&
                            ((!*reverse && crate::smtp::request_pattern(prefix, !replay.probes.ftp.accepts(flow))) ||
                             ((packet.ports.iter().any(|p| matches!(p, 25 | 465 | 587 | 2525)) ||
                                replay.probes.smtp.accepts(flow)) && crate::smtp::probe(prefix))))) {
                        crate::smtp::packet(flow.parser_input(), input, &replay, selected, &mut counts, output)?;
                        smtp_parsed = true;
                    } else if http2 && (flow.http2.is_some() || (flow.http.is_none() && flow.ssh.is_none() &&
                            flow.tls.is_none() && (prefix.starts_with(b"PRI * HTTP/2.0") || (*reverse &&
                                replay.probes.http2.accepts(flow) && prefix.len() >= 9 && prefix[3] == 4 && prefix[5..9] == [0; 4] && prefix[0] == 0)))) {
                        crate::http2::packet(flow.parser_input(), &packet, *reverse, &replay, selected, groups, &mut counts, output)?;
                    } else if ssh && (flow.ssh.is_some() || (flow.http.is_none() && flow.tls.is_none() && (prefix.starts_with(b"SSH-") || (packet.ports.contains(&22) && !packet.payload.is_empty() && !crate::http::looks_like_http(prefix))))) {
                        if !ssh_ack {
                            crate::ssh::packet(flow.parser_input(), &packet, *reverse, &replay, selected, firewall, &mut counts, output,
                                &mut Inspection::packet(&mut control.hosts, &mut alerts, rules))?;
                        }
                        if let Some(ssh) = &mut flow.ssh {
                            if std::mem::take(&mut ssh.parser_error) { parser_error = Some("ssh"); }
                        }
                    } else if tls && crate::tls::detect(flow, prefix, *reverse, &replay.probes.tls, pickup) {
                        if !request_discarded || flow.tls.is_some() ||
                                !flow.detection.response_without_request(Application::Tls) {
                            crate::tls::packet(flow.parser_input(), &packet, *reverse, &replay, selected, groups, &mut counts, output, &mut control.hosts, &mut alerts)?;
                        }
                    } else if http && (flow.http.is_some() || text == ProbeResult::Match(Application::Http)) {
                        if !request_discarded || flow.http.is_some() ||
                                !flow.detection.response_without_request(Application::Http) {
                            crate::http::packet(flow.parser_input(), input, wire, &replay, selected, &mut counts, output, &mut alerts, &mut control.hosts)?;
                        }
                    } else if !transfer && flow.detection.name().is_none() &&
                            !packet.payload.is_empty() && flow.streams[dir].is_none() && !flow.progress[dir].at_depth() {
                        // An unrecognized prefix is still stream data. A peer
                        // may identify the parser that will need these bytes.
                        flow.accept_probe(&replay, dir, &packet);
                    }
                    let changed = !upgrading && flow.protocol_change();
                    // The HTTP upgrade consumed response headers, not
                    // a WebSocket message. Its raw flush already ran.
                    if !(changed && flow.websocket.is_some()) {
                        crate::stream::message_boundary(flow, delivery_dir, before_delivery);
                    }
                    if changed || flow.session.change_at.is_some() {
                        let visible = std::array::from_fn(|i|
                            flow.progress[i].detection_bytes(&flow.progress[1 - i], inline));
                        if changed {
                            flow.session.change_at = Some(visible);
                            // Retire the negotiation bytes after their
                            // synthetic alerts and before TLS delivery.
                            if flow.ldap_tls || flow.pgsql_tls || flow.detection.started_as_ftp() {
                                if let Some(history) = &mut flow.payloads {
                                    for (side, stream) in flow.streams.iter().enumerate() {
                                        if side == 1 && flow.detection.started_as_ftp() { continue }
                                        if let Some(stream) = stream { history.switch(side, stream.consumed); }
                                    }
                                }
                            }
                        } else if flow.change_complete(visible, dir, inline) {
                            flow.session.change_at = None;
                        }
                    }
                    // A pending protocol change and the first packet to
                    // stop inspection both flush once per direction.
                    let flushing = flow.session.change_at.is_some() && (flow.tcp_state != "closed" || flow.connect_at_depth(inline)) ||
                            (!flushed && flow.inspection_finished());
                    let http_switch = flushing && flow.changing_from_http();
                    let upgrade = http_switch && (flow.websocket.is_some() || flow.http2.is_some());
                    // A flow action in a synthetic detect/log packet
                    // precedes detection on the triggering wire packet.
                    if upgrade && changed {
                        passed |= flow.action == Some(Action::Pass) || flow.passive_drop;
                    }
                    if http_switch && !(upgrade && changed) {
                        // The frame logger delays wire inspection, but the
                        // upgrade pair already sees this packet's ACK.
                        if after_frames.is_some() {
                            if let Some(raw) = flow.raw.as_mut() { raw.acknowledge(dir, &packet); }
                        }
                        for dir in 0..2 { flow.trigger_raw(dir); }
                    }
                    // The ACK for the first undetected tunnel data
                    // releases the old protocol's raw inspection window
                    // before the peer can select a different protocol.
                    if tunneled && !inline && flow.unidentified_tunnel() && flow.session.change_at.is_some() &&
                            packet.header[13] & 0x10 != 0 && flow.streams[1 - dir].as_ref()
                            .is_some_and(|s| !s.pending().is_empty()) {
                        if let Some(mut raw) = flow.raw.take() {
                            flow.protocol_switching = true;
                            raw.inspect(flow, 1 - dir, None, selected, &mut counts, output, None)?;
                            flow.protocol_switching = false;
                            flow.raw = Some(raw);
                        }
                    }
                    if flushing {
                        let tls_bypass = !flushed && flow.bypassed && flow.tls.is_some();
                        // TLS bypass emitted both flushes before draining
                        // its pending packet and transaction loggers.
                        if !tls_bypass {
                            // HTTP upgrades trace each synthetic packet
                            // during inspection. CONNECT does so on its
                            // first pair when frames are enabled.
                            if upgrade || http_switch && changed && flow.session.trace_log.as_ref()
                                    .is_some_and(|trace| trace[0].change_traced) {
                                account_flush(flow, *reverse ^ inline, time, &mut counts, output)?;
                            } else {
                                detect_flush(flow, *reverse ^ inline, time, &mut counts, output)?;
                            }
                        }
                        if flow.pending_starttls().is_some() || flow.websocket.is_some() ||
                                (flow.connect_pending || flow.tunnel && flow.detection.current() == Application::Http) ||
                                flow.imap.as_ref().is_some_and(|s| s.compressed()) ||
                                flow.http2.as_ref().is_some_and(|s| s.upgrade_pending && !s.passive_drop) {
                            if let Some(fw) = firewall.filter(|_| !changed && flow.pending_starttls().is_some() && flow.tls.is_none()) {
                                fw.change_packet(flow, input, true, [], &mut counts, output)?;
                                fw.change_packet(flow, input, false, [], &mut counts, output)?;
                            }
                            if !(changed && upgrade) {
                                Inspection::finish(&mut control.hosts).flush_pair(flow, *reverse ^ inline,
                                    selected, &replay, &mut counts, output)?;
                            }
                            if http_switch {
                                // Both synthetic packets have finished logging
                                // before the triggering wire packet is logged.
                                for dir in 0..2 { crate::stream::segments::prune(flow, dir, &replay); }
                            } else if flow.pending_starttls().is_some() {
                                // The upgrade also delivered a synthetic
                                // packet in the opposite direction.
                                crate::stream::segments::prune(flow, usize::from(!*reverse), &replay);
                            }
                        }
                        if tls_bypass {
                            // The final packet is still inspected, after the
                            // two synthetic deliveries have drained.
                            flow.bypassed = false;
                            flow.bypass_pending = true;
                        }
                        // A client can send the HTTP/2 preface on the ACK
                        // delivering the upgrade response. The first flush
                        // then completes protocol detection immediately.
                        // Don't wait for a later ACK of the preface itself.
                        if changed && flow.http2.as_ref().is_some_and(|s| s.prefaced) {
                            flow.session.change_at = None;
                        }
                    }
                } else if flow.connect_at_depth(inline) {
                    // Even a rejected segment visits the pending
                    // transition in the worker's detect/log pass.
                    detect_flush(flow, *reverse ^ inline, time, &mut counts, output)?;
                    Inspection::finish(&mut control.hosts).flush_pair(flow, *reverse ^ inline,
                        selected, &replay, &mut counts, output)?;
                }
                if let Some(name) = parser_error { flow.parser_failure(&mut counts, name); }
                if flow.parser_failed {
                    // Report a conflicting DCE/RPC response before a
                    // verdict ends inspection. A passive reject still
                    // reaches the regular detector logger below.
                    let passive_reject = !ips && matches!(parser_policy, ParserPolicy::Reject | ParserPolicy::RejectBoth);
                    let rpc_mismatch = !ignore_app_errors && !passive_reject && !flow.detection.side_complete(1) &&
                        flow.dcerpc.as_ref().is_some_and(|s| s.http_response);
                    if rpc_mismatch {
                        output.packet_anomaly(flow, counts.packets, *reverse, "dcerpc",
                            "APPLAYER_MISMATCH_PROTOCOL_BOTH_DIRECTIONS")?;
                    }
                    // An exception can end inspection before the normal
                    // stream logger observes a gap delivered to the parser.
                    let mut events = stream_events;
                    if previous_gaps != (flow.gap, flow.gap_count) {
                        events.insert(StreamEvents::REASSEMBLY_SEQ_GAP);
                    }
                    if let Some(blocked) = handle_parser_failure(flow, &packet, *reverse,
                            inner, wire, events, &mut counts, output)? {
                        // The extractor may have identified the peer
                        // on the very packet which stopped inspection.
                        crate::app_proto::update(flow, &packet, *reverse, &replay, depth);
                        if packet.proto == Protocol::Tcp { flow.detection.account_tcp(&mut counts, &replay.detect_only); }
                        // Only an exception that drops the flow skips
                        // firewall inspection of this parser update.
                        if let Some(fw) = firewall.filter(|_| !flow.firewall.app_error) {
                            blocked_frame |= (flow.firewall.filter == crate::firewall::Filter::Pending &&
                                fw.packet(flow, &captured, *reverse, Some(&wire), &mut counts, output)?) ||
                                fw.application(flow, &captured, *reverse, &mut counts, output)?;
                        }
                        // The policy can end inspection before detection,
                        // but the parser's completed logs still belong to
                        // this packet, after the verdict.
                        if rpc_mismatch {
                            crate::dcerpc::mismatch(flow, counts.packets, output)?;
                        }
                        if flow.smtp.is_some() {
                            crate::smtp::inspect_transactions(flow, *reverse, Default::default(), &mut counts, output)?;
                        }
                        alerts.emit_app_logs(flow, &[], output, &mut counts)?;
                        // A firewall alert can still reference the
                        // segment that triggered an exception.
                        finish_filtered_alerts(output, &original, wire, flow, *reverse)?;
                        if packet.proto == Protocol::Tcp {
                            crate::stream::segments::prune(flow, usize::from(*reverse), &replay);
                        }
                        blocked_frame |= blocked;
                        continue;
                    }
                }
                if replay.payload_limit > 0 && tracking {
                    crate::stream::payload_progress(flow, *reverse, replay.log_frames);
                }
                if let Some(segment) = after_frames {
                    inspected = crate::stream::inspect(flow, segment, &replay, selected, &mut counts, output, &mut alerts)?;
                }
                // Only a rejected TCP segment can trigger inspection of
                // transactions parsed earlier in the opposite direction.
                // An ICMP error can reference this flow without carrying
                // a TCP header or advancing its session.
                if packet.proto == Protocol::Tcp && !valid_transport && !stream_drop {
                    // The established ACK handler can reject an update
                    // while the packet still reaches transaction logging.
                    // Failed FIN and RST validation exits before that step.
                    let log_ack = flow.tcp_state == "established" &&
                        (flow.session.before_base || stream_events.contains(StreamEvents::EST_INVALID_ACK) ||
                         stream_events.contains(StreamEvents::EST_PKT_BEFORE_LAST_ACK) ||
                         stream_events.contains(StreamEvents::PKT_BAD_WINDOW_UPDATE));
                    let log_reset = packet.header[13] & 4 != 0 && flow.tcp_state == "closed";
                    if *reverse && !inline && (log_ack || log_reset) {
                        if log_ack && !flow.skip_payload && flow.http.is_some() {
                            crate::http::pending_frames(flow, 1, wire.trigger(packet.payload),
                                selected, &mut counts, output)?;
                        }
                        if let Some(state) = &mut flow.http { state.flush_responses(&mut alerts); }
                    }
                    if flow.smtp.is_some() && packet.header[13] & 4 != 0 {
                        crate::smtp::reset_frames(flow, *reverse, selected, &mut counts, output)?;
                    }
                    if flow.smb.is_some() {
                        crate::smb::inspect_pending(flow, *reverse, selected, &mut counts, output)?;
                    }
                    if firewall.is_none() && flow.tls.as_ref().is_some_and(|s| s.framing()) &&
                            (!checksum_ok || packet.header[13] & 4 != 0 ||
                             packet.payload.is_empty() && flow.session.previous == Some("closed") &&
                             flow.session.received_reset(usize::from(*reverse))) {
                        crate::tls::flush_deferred(flow, *reverse, selected, &mut counts, output)?;
                    }
                    if flow.tls.is_some() && firewall.is_none() &&
                            (flow.session.before_base || stream_events.contains(StreamEvents::EST_PKT_BEFORE_LAST_ACK)) {
                        crate::tls::inspect_pending(flow, *reverse, selected, &mut counts, output,
                            &mut control.hosts, Some(&mut alerts))?;
                    }
                }
                if smtp_parsed {
                    crate::smtp::inspect_transactions(flow, *reverse, selected, &mut counts, output)?;
                }
                // A failed insertion still reaches packet rules. Only
                // retained data can complete a directional probe.
                let app_packet = packet;
                let packet = received;
                if let Some(why) = budget.take_failure() {
                    use crate::stream::Failure;
                    let event = match why {
                        Failure::Memory => Some((StreamEvents::REASSEMBLY_INSERT_MEMCAP, "stream.reassembly_insert_memcap")),
                        Failure::Regions => Some((StreamEvents::REASSEMBLY_REGION_LIMIT, "stream.reassembly_region_limit")),
                        Failure::Limit => Some((StreamEvents::REASSEMBLY_INSERT_LIMIT, "stream.reassembly_insert_limit")),
                        Failure::NoSegment => Some((StreamEvents::REASSEMBLY_NO_SEGMENT, "stream.reassembly_no_segment")),
                        Failure::Buffer => None,
                    };
                    if matches!(why, Failure::Regions | Failure::Limit | Failure::Memory) {
                        if flow.session.overlap { counts.overlap_failed += 1; }
                        else { counts.insert_failed += 1; }
                    }
                    let name = event.map(|(event, name)| {
                        stream_events.insert(event);
                        counts.events.increment(name);
                        name
                    });
                    counts.reassembly_failures += 1;
                    use crate::stream::exception::{apply, Decision};
                    match apply(flow, reassembly_policy, ips, why) {
                        Decision::Inspect => reassembly_anomaly = name,
                        Decision::Skip => {
                            if output.tcp_trace_enabled() {
                                output.tcp_trace(crate::stream_events::Trace {
                                    flush_time: None, after_first: false,
                                    flow, packet: Some(&packet), number: Some(counts.packets), reverse: *reverse,
                                    events: stream_events, reason: None,
                                })?;
                            }
                            if let Some(name) = name {
                                output.wire_anomaly(flow, wire, *reverse, "stream", name)?;
                            }
                            continue
                        }
                        Decision::Block(reject) => {
                            inherited_drop |= child;
                            counts.tunnel_reassembly_drops += u64::from(child);
                            counts.reassembly_drops += 1;
                            counts.reassembly_rejects += u64::from(reject.is_some());
                            blocked_frame = true;
                            output.dropped(DropEvent { interface: wire.interface, timestamp_carry: wire.ingress.timestamp_carry, reject, time, number: counts.packets, packet: &captured,
                                tracked: Some((flow, *reverse)), rule: None, first: true, tx: None,
                                reason: Some("stream reassembly") })?;
                            if output.tcp_trace_enabled() {
                                output.tcp_trace(crate::stream_events::Trace {
                                    flush_time: None, after_first: false,
                                    flow, packet: Some(&packet), number: Some(counts.packets), reverse: *reverse,
                                    events: stream_events, reason: Some("stream reassembly"),
                                })?;
                            }
                            if flow.action == Some(Action::Drop) {
                                // The drop ends this SSH exchange on the wire packet.
                                // No timeout inspection can complete the missing side.
                                crate::ssh::flush(flow, Some(counts.packets), output)?;
                                crate::stream::stop_reassembly(flow, usize::from(*reverse));
                            }
                            if let Some(name) = name {
                                output.wire_anomaly(flow, wire, *reverse, "stream", name)?;
                            }
                            continue
                        }
                    }
                }
                // A policy on a synthetic packet can block the flow
                // before the wire packet reaches its packet filter.
                if !blocked_message && flow.firewall.blocked && (flow.websocket.is_some() || flow.detection.expecting_tls() || flow.pending_starttls().is_some()) {
                    flow_drop(output, flow, &packet, *reverse, wire, &mut counts, stream_events)?;
                    blocked_message = true;
                }
                if blocked_message {
                    blocked_frame = true;
                    finish_filtered_alerts(output, &original, wire, flow, *reverse)?;
                    continue;
                }
                if !replay.guess_tx && flow.session.change_at.is_none() {
                    flow.connect_http = None;
                }
                if valid_transport && packet.proto == Protocol::Tcp && packet.header[13] & 0x14 == 0x10 &&
                        flow.transactions == 0 && flow.detection.name().is_none() {
                    let sender = usize::from(if inline { *reverse } else { !*reverse });
                    let ack = u32::from_be_bytes(packet.header[8..12].try_into().unwrap());
                    // A FIN completing the handshake flushes the sender's
                    // stream inline. A further packet in FIN_WAIT1 can
                    // retry the same undelivered gap before a peer ACK.
                    let inline_flush = inline && (packet.header[13] & 1 != 0 && flow.session.previous == Some("syn_recv") ||
                        flow.tcp_state == "fin_wait1" && flow.gap[sender]);
                    // Until a parser consumes the hole, each passive
                    // ACK reaching into it delivers the same gap again.
                    if !flow.progress[sender].at_depth() && flow.streams[sender].as_ref().is_some_and(|s|
                            s.leading_gap() && (inline_flush || s.inline_edge(if inline {
                                flow.progress[1 - sender].last_ack()
                            } else { Some(ack) }).is_some())) {
                        flow.gap[sender] = true;
                        flow.gap_count[sender] += 1;
                    }
                    // Reaching depth also delivers a final acknowledged
                    // prefix on the sending side. Later ACKs cannot retry it.
                    if !inline && stream_events.contains(StreamEvents::REASSEMBLY_DEPTH_REACHED) &&
                            flow.streams[1 - sender].as_ref().is_some_and(|s| s.leading_gap() &&
                                s.inline_edge(flow.progress[sender].last_ack()).is_some()) {
                        flow.gap[1 - sender] = true;
                        flow.gap_count[1 - sender] += 1;
                    }
                }
                if previous_gaps != (flow.gap, flow.gap_count) {
                    stream_events.insert(StreamEvents::REASSEMBLY_SEQ_GAP);
                    // PACKET_ENGINE_EVENT_MAX limits repeated decoder
                    // events, while the bitset is for rule matching.
                    let gaps = flow.gap_count.iter().zip(previous_gaps.1)
                        .map(|(now, before)| now.saturating_sub(before)).sum::<u32>();
                    for _ in 0..gaps.clamp(1, 15) {
                        output.wire_anomaly(flow, wire, *reverse, "stream", "stream.reassembly_seq_gap")?;
                    }
                    if !inline && packet.proto == Protocol::Tcp && packet.header[13] & 16 != 0 {
                        let sender = usize::from(!*reverse);
                        let ack = u32::from_be_bytes(packet.header[8..12].try_into().unwrap());
                        // A repeated gap can still have an ACK beyond
                        // every segment that survived checksum validation.
                        flow.progress[sender].acknowledge_seen(ack);
                    }
                }
                if firewall.is_none() || flow.firewall.filter != crate::firewall::Filter::Inspected {
                    if !valid_transport && packet.proto == Protocol::Tcp {
                        // Invalid segments can carry a pending protocol
                        // notification but do not advance either probe.
                        flow.detection.deliver_pending(usize::from(*reverse));
                    } else {
                        crate::app_proto::update(flow, &app_packet, *reverse, &replay, depth);
                        if flow.imap_tls && flow.tls.is_none() &&
                                stream_events.contains(StreamEvents::REASSEMBLY_DEPTH_REACHED) {
                            flow.detection.failed_starttls();
                        }
                    }
                }
                // The bytes exposed on this delivery can identify the
                // application for a raw signature on the same packet.
                if !flow.skip_payload && packet.proto == Protocol::Tcp && checksum_ok && !stream_drop &&
                        (crate::stream::late_ack(flow, &packet, usize::from(*reverse)) || valid_transport ||
                            (stream_events.contains(StreamEvents::EST_PKT_BEFORE_LAST_ACK) ||
                             packet.payload.is_empty() && stream_events.contains(StreamEvents::EST_INVALID_ACK)) &&
                            crate::stream::pending_ack(flow, &packet, usize::from(*reverse))) {
                    let trigger = wire.trigger(app_packet.payload);
                    crate::stream::deliver(flow, *reverse, trigger, selected, &mut counts, output, &mut alerts)?;
                }
                if valid_transport && packet.proto == Protocol::Tcp {
                    crate::stream::payload_mask(flow, *reverse, &app_packet, replay.inspect_encrypted);
                }
                if replay.guess_tx && packet.proto == Protocol::Tcp ||
                        packet.proto == Protocol::Udp && (flow.nfs.is_some() && selected.packet_app(Application::Nfs) ||
                            flow.enip.is_some() && selected.packet_app(Application::Enip) ||
                            flow.dcerpc.is_some() && selected.packet_app(Application::Dcerpc)) {
                    flow.prepare_packet_guess(usize::from(*reverse), false, !inline || !packet.payload.is_empty());
                }
                if flow.http.is_some() && packet.proto == Protocol::Tcp && packet.header[13] & 4 != 0 &&
                        flow.tcp_state == "closed" {
                    crate::http::reset(flow, usize::from(*reverse), wire.trigger(packet.payload),
                        selected, &mut counts, output)?;
                }
                if packet.proto == Protocol::Tcp && (replay.log_frames || budget.has_frame_rules()) &&
                        flow.tls.is_none() && flow.mqtt.is_none() && flow.http.is_none() && flow.sip.is_none() &&
                        flow.telnet.is_none() && flow.dcerpc.is_none() && flow.smtp.is_none() &&
                        !flow.ftp.as_ref().is_some_and(|ftp| (inline && flow.session.previous == Some("closed")) ||
                            (!*reverse && ftp.pending_probe)) &&
                        flow.pgsql.as_ref().is_none_or(|s| flow.tcp_state == "closed" && s.identified(0)) &&
                        crate::frames::closes(flow, &packet) &&
                        !(flow.session.previous == Some("closed") && flow.ssh.as_ref().is_some_and(|s| s.full_frames())) {
                    crate::frames::emit_stream(flow, usize::from(*reverse), crate::frames::End::Ack(counts.packets),
                        rules, &mut counts, output)?;
                    if !inline && packet.header[13] & 4 != 0 && flow.ssh.as_ref().is_some_and(|s| s.full_frames()) {
                        crate::ssh::log_records(flow, usize::from(*reverse), Some(counts.packets), output)?;
                    }
                } else if packet.proto == Protocol::Tcp && (replay.log_frames || budget.has_frame_rules()) {
                    crate::frames::implicit_packet(flow, usize::from(*reverse), rules, &mut counts, output)?;
                }
                if flow.pgsql.is_some() && !inline && !*reverse && packet.header[13] & 4 == 0 &&
                        crate::frames::closes(flow, &packet) {
                    crate::pgsql::response_eof(flow, counts.packets, output)?;
                }
                // UDP registers the first probe result even if the reply
                // later identifies a protocol. TCP waits for probe exhaustion.
                if packet.proto == Protocol::Udp && !flow.firewall.skipped_udp_probe &&
                        flow.packets.iter().sum::<u64>() == 1 &&
                        matches!(flow.detection.current(), Application::Unknown | Application::Failed) {
                    counts.failed_udp += 1;
                } else if packet.proto == Protocol::Tcp {
                    flow.detection.account_tcp(&mut counts, &replay.detect_only);
                }
                if passed && !stream_drop {
                    // A passed flow still reaches the TLS or SSH
                    // transition, but skips later packet rules.
                    if std::mem::take(&mut flow.bypass_pending) {
                        pending.bypass = true;
                        flow.bypassed = true;
                        counts.bypass_starts += 1;
                    }
                    hooks.emit(groups.rules, wire, &captured, reassembled, Some((flow, *reverse)), output)?;
                    if replay.firewall && flow.http2.is_some() {
                        crate::http2::after_firewall(flow, selected, &mut counts, output)?;
                    }
                    trace_packet(flow, &packet, counts.packets, *reverse, valid_transport.then_some(&replay),
                        (stream_events, flow.passive_drop.then_some("flow drop")), output)?;
                    alerts.emit_app_logs(flow, rules, output, &mut counts)?;
                    // Even a segment ignored in CLOSED can release
                    // previously acknowledged data after logging.
                    if checksum_ok { prune_packet(flow, &packet, *reverse, stream_events, &replay); }
                    continue;
                }
                if ignore_app_errors && flow.http.as_ref().is_some_and(|s| s.parser_error()) {
                    flow.app_error = Some(ParserPolicy::Ignore);
                }
                if let Some(fw) = firewall {
                    if fw.ssh_end(flow, &captured, *reverse, &mut counts, output)? ||
                        (flow.firewall.filter == crate::firewall::Filter::Pending &&
                            fw.packet(flow, &captured, *reverse, Some(&wire), &mut counts, output)?) ||
                        fw.application(flow, &captured, *reverse, &mut counts, output)? {
                        blocked_frame = true;
                        if flow.http2.is_some() {
                            crate::http2::after_firewall(flow, Default::default(), &mut counts, output)?;
                        }
                        if flow.imap.is_some() {
                            crate::imap::after_firewall(flow, *reverse, &[], &mut counts, output)?;
                        }
                        if flow.ftp.is_some() {
                            crate::ftp::after_firewall(flow, *reverse, Default::default(), &mut counts, output)?;
                        }
                        if flow.tls.is_some() {
                            crate::tls::inspect_pending(flow, *reverse, Default::default(), &mut counts, output,
                                &mut control.hosts, Some(&mut alerts))?;
                        }
                        if let Some(http) = flow.http.as_mut() {
                            // The response parser can finish a transaction on
                            // the same packet that a body hook then denies.
                            if http.response_complete() {
                                crate::http::after_firewall(flow, wire.trigger(packet.payload), *reverse, Default::default(), &mut counts,
                                    output, &mut alerts, &mut control.hosts)?;
                            } else {
                                http.blocked_uploads(&mut alerts, flow.http_limits[0]);
                            }
                        }
                        log_protocol_events(flow, &packet, *reverse, &replay, counts.packets, ignore_app_errors, output)?;
                        alerts.emit_app_logs(flow, rules, output, &mut counts)?;
                        trace_wire(output, flow, &captured, counts.packets, *reverse, stream_events,
                            flow.firewall.hook_drop_reason)?;
                        finish_filtered_alerts(output, &original, wire, flow, *reverse)?;
                        if valid_transport && !stream_drop {
                            prune_packet(flow, &packet, *reverse, stream_events, &replay);
                        }
                        continue;
                    }
                    if flow.http2.is_some() {
                        let td_http = if flow.firewall.pass_flow || flow.firewall.pass_packet {
                            Default::default()
                        } else { selected };
                        crate::http2::after_firewall(flow, td_http, &mut counts, output)?;
                    }
                    if flow.imap.is_some() {
                        let td = if flow.firewall.pass_flow || flow.firewall.pass_packet { &[][..] } else { rules };
                        crate::imap::after_firewall(flow, *reverse, td, &mut counts, output)?;
                    }
                    if flow.tls.is_some() && !flow.firewall.td_packet_drop {
                        let td = if flow.firewall.pass_flow || flow.firewall.pass_packet { Default::default() } else { selected };
                        crate::tls::inspect_pending(flow, *reverse, td, &mut counts, output, &mut control.hosts, Some(&mut alerts))?;
                    }
                    let td = if flow.firewall.pass_flow || flow.firewall.pass_packet {
                        Default::default()
                    } else { selected };
                    if flow.ftp.is_some() {
                        crate::ftp::after_firewall(flow, *reverse, td, &mut counts, output)?;
                    }
                    if valid_transport && !flow.skip_payload && flow.http.is_some() && (!flow.bypassed || flow.firewall.http_td_limit.is_some()) {
                        crate::http::after_firewall(flow, wire.trigger(packet.payload), *reverse, td, &mut counts, output, &mut alerts, &mut control.hosts)?;
                    }
                }
            }
            if let Some((flow, reverse)) = tracked.as_mut().filter(|(flow, _)| flow.bypassed) {
                pending.bypass = true;
                // A firewall bypass discards earlier queued IPS alerts
                // on this packet, while retaining their side effects.
                counts.alerts -= alerts.items.len() as u64;
                alerts.emit_app_logs(flow, rules, output, &mut counts)?;
                finish_filtered_alerts(output, &original, wire, flow, *reverse)?;
                continue
            }
            if let Some((flow, _)) = &mut tracked {
                // A passive datagram drop finishes detection on this
                // packet, then stops parsing subsequent datagrams.
                if packet.proto != Protocol::Tcp && std::mem::take(&mut flow.passive_drop) {
                    alerts.passive_drop = true;
                }
                if let Some(decision) = &flow.packet_action {
                    if ips {
                        alerts.app_drop = decision.active_drop().map(|d| (d.rank, d.tx));
                    }
                    if let Some(rank) = decision.pass { alerts.app_pass = Some(rank); }
                }
                if let Some((rank, action)) = flow.tls.as_mut().and_then(|state| state.decision.take()) {
                    if action == Action::Drop { alerts.app_drop = Some((rank, Some(0))); }
                    else { alerts.app_pass = Some(rank); }
                    if rules[rank].applies_to_flow() {
                        if action == Action::Pass && firewall.is_some() { flow.firewall.pass_flow = true; }
                        else { flow.action = Some(action); }
                    }
                }
                if flow.firewall.pass_flow || flow.firewall.pass_packet { alerts.app_pass = Some(0); }
            }
            if alerts.passive_drop {
                if let Some((flow, _)) = &mut tracked {
                    if packet.proto == Protocol::Tcp { flow.passive_drop = true; }
                    else { flow.action = Some(Action::Drop); }
                }
            }
            let app_drop = !alerts.passive_drop && tracked.as_ref().is_some_and(|(flow, _)| flow.action == Some(Action::Drop));
            let mut bypass = tracked.as_mut().is_some_and(|(flow, _)|
                std::mem::take(&mut flow.bypass_pending));
            // Decode a wire event once per packet. On a complete tuple,
            // queue matching signatures with the other packet alerts so
            // priority, pass, thresholds and the alert limit apply together.
            let decoder_events = if decode_rules && !reassembled {
                wire.events(None, Some(&packet))
            } else { Vec::new() };
            let mut packet_vars = crate::variables::PacketVars::new();
            hooks.recount(&mut counts);
            let mut drop_rule = hooks.drop.filter(|_| ips).map(|rank| &rules[rank])
                .or_else(|| alerts.app_drop.map(|(rank, _)| &rules[rank]));
            let mut reason = stream_drop.then_some("stream error");
            if let (Some(rule), Some((flow, _))) = (drop_rule, &tracked) {
                if flow.app_alerts.rate_drop(rule.rank) { reason = Some("threshold detection_filter"); }
            }
            let reverse = tracked.as_ref().is_some_and(|(flow, reverse)| *reverse && !flow.pending_orientation(&packet));
            let raw = tracked.as_ref().filter(|_| inspected).and_then(|(f, _)| f.raw.as_deref());
            let empty = packet.payload.is_empty();
            let stream_data = raw.is_some_and(|s| s.delivered);
            let inspection = if packet.context.carrier || stream_drop || (empty && !stream_data) {
                crate::rules::PacketInspection::Headers
            } else if inspected && !empty {
                crate::rules::PacketInspection::AfterStream { ips }
            } else {
                crate::rules::PacketInspection::All
            };
            // A pass can be discovered after another parser has
            // finished its alert records. Apply it to those records too.
            let mut packet_pass = alerts.app_pass.filter(|_| firewall.is_none());
            let mut packet_drop = false;
            let account_pass = firewall.is_none() && tracked.is_some();
            for (index, rule) in selected.packet_candidates(&packet, reverse, inspection, &mut payload_candidates) {
                alerts.stream_vars.publish(index, &mut packet_vars);
                // Evaluate later matches before applying pass to the
                // alert queue. Their flow variables remain visible and
                // they can still spend a transaction metadata slot.
                let hidden = packet_pass.is_some_and(|rank| index > rank);
                if alerts.app_pass.is_some_and(|rank| index >= rank) {
                    if !account_pass { break }
                    if !hidden { continue }
                }
                if tracked.as_ref().is_some_and(|(flow, _)| flow.http2.as_ref().is_some_and(|state| state.passive_drop)) { break }
                // A rejected stream packet still has a TCP header and
                // stream events, but no application inspection buffer.
                if stream_drop && (rule.inspects_packet_payload() || rule.protocol_only() ||
                        tracked.as_ref().is_some_and(|(flow, _)| flow.action == Some(Action::Pass))) { continue }
                if !stream_events.contains(rule.stream_events) ||
                        decoder_events.is_empty() && rule.header.pkthdr { continue }
                // tcp-stream uses a segment as its stream buffer when
                // it was never admitted to reassembly. An explicit
                // flow:only_stream condition still requires a stream.
                if rule.stream_only() && !(rule.header.stream_fallback &&
                        !inspected && !empty && !ips && packet.proto == Protocol::Tcp) { continue }
                // The request transaction ends immediately. A reply on the
                // same tuple retains the protocol, without request metadata.
                if rule.header.tftp && !tracked.as_ref().is_some_and(|(f, reverse)| f.tftp && *reverse) { continue }
                let state = tracked.as_ref().map(|(flow, _)| (&**flow, reverse));
                // The payload mask admits an empty packet only when the same
                // dispatch supplied reassembled bytes. A stream miss can
                // then fall back to a packet that contributed no segment.
                if empty && !stream_data && rule.inspects_packet_payload() { continue }
                if inspected && selected.inspects_stream(index, ips) && ((!empty && !rule.also_inspects_packet()) ||
                        state.and_then(|(flow, _)| flow.raw.as_ref()).is_some_and(|raw| raw.matched.contains(&index))) {
                    continue
                }
                if rule.detection_only() && !state.is_some_and(|(flow, _)| flow.detection.done) { continue }
                if rule.once_per_direction(packet.proto) && state.is_some_and(|(flow, _)| !flow.first_in_direction) {
                    continue
                }
                let mut values = crate::rules::ByteValues::default();
                let prior = early_results.iter().find(|(rank, _)| *rank == index);
                if let Some((_, hit)) = prior {
                    if !hit { continue }
                } else {
                    let context = crate::rules::PacketContext { wire: &wire, vars: &packet_vars, events: &decoder_events };
                    if !(rule.matches_with_bytes(&packet, state, None, &mut values, Some(context)) ||
                            rule.link_matches(wire, false, &decoder_events)) { continue }
                    if let Some(script) = &rule.script {
                        if !script.matches_with_bytes(rule, tracked.as_mut().map(|(f, _)| &mut **f),
                                crate::lua::Event::Packet(&packet, wire), Some(&values)) { continue }
                    }
                }
                if (prior.is_none() || rule.script.is_some()) &&
                        !control.hosts.evaluate(&rule.hosts, &packet, time.timestamp_micros()) { continue }
                if rule.disables_tx_log() {
                    if let Some((flow, _)) = &mut tracked { flow.confirm_config(None); }
                }
                rule.capture_packet(tracked.as_mut().map(|(f, _)| &mut f.vars), packet.payload, &mut packet_vars);
                if hidden {
                    if let Some((flow, _)) = &mut tracked { rule.vars.apply(&mut flow.vars); }
                    if replay.guess_tx || packet.proto == Protocol::Udp && rule.protocol_guess() { alerts.silent(index); }
                    continue
                }
                if !values.edits.is_empty() { edits.extend(values.edits); }
                let state = tracked.as_ref().map(|(flow, reverse)| (&**flow, *reverse));
                let stream = state.is_some_and(|(flow, _)| packet.proto == Protocol::Tcp && flow.packet_established());
                let decision = if state.is_some() { rule.decide(state, &mut counts) }
                    else { rule.decide_untracked(&packet, time, &mut counts) };
                if rule.threshold.as_ref().is_some_and(|filter| filter.by_flow()) {
                    if let Some((flow, _)) = &mut tracked { flow.vars.threshold = true; }
                }
                if decision == Decision::Skip { continue }
                bypass |= rule.bypass;
                if let Some((flow, _)) = &mut tracked {
                    rule.vars.apply(&mut flow.vars);
                    if rule.silent_tag(decision) { crate::tag::defer(flow, rule, None); }
                } else if rule.silent_tag(decision) {
                    replay.tags.borrow_mut().install(rule, None, &packet);
                }
                let action = match decision {
                    Decision::Override(action) => match &rate_filter {
                        Some(filter) => filter.resolve(rule, action)?,
                        None => action,
                    },
                    _ => rule.action,
                };
                if let Decision::Override(_) = decision {
                    if let Some((flow, _)) = &mut tracked {
                        flow.app_alerts.rate(index, None, action);
                    }
                }
                let blocked = ips && action == Action::Drop;
                packet_drop |= action == Action::Drop;
                if let Some(reject) = rule.reject.filter(|_| action == Action::Drop) {
                    if let Some((flow, _)) = &mut tracked {
                        flow.record_reject(Some(reject));
                    }
                }
                // A passive flow drop suppresses later detection. The
                // stream can still deliver application data to loggers.
                if !ips && action == Action::Drop && rule.reject.is_none() &&
                        (rule.scope == Some(true) || rule.once_per_direction(packet.proto) ||
                         rule.packet_protocol().is_some() || rule.tls_packet() || rule.protocol_only()) &&
                        rule.packet_flow_action(stream) {
                    if let Some((flow, _)) = &mut tracked {
                        if packet.proto == Protocol::Tcp { flow.passive_drop = true; }
                        else { flow.action = Some(action); }
                    }
                }
                // A pass ahead of a parser match suppresses its drop.
                // An earlier packet or pre-stream drop still wins.
                if action == Action::Pass && alerts.app_drop.is_some_and(|(rank, _)| index < rank) &&
                        hooks.drop.is_none() && !packet_drop {
                    alerts.app_drop = None;
                    drop_rule = None;
                    if let Some((flow, _)) = &mut tracked { flow.packet_reject = None; }
                }
                // Passive packet drops do not block forwarding. They
                // still stop a subsequent pass from taking flow scope.
                let pass_flow = action == Action::Pass && !packet_drop && drop_rule.is_none() &&
                    !tracked.as_ref().is_some_and(|(flow, _)| flow.packet_action.as_ref()
                        .and_then(|a| a.active_drop()).is_some_and(|d| d.rank < index));
                if (pass_flow || blocked ||
                        (rule.reject.is_some() && action == Action::Drop)) && rule.packet_flow_action(stream) {
                    if let Some((flow, _)) = &mut tracked {
                        if action == Action::Pass && firewall.is_some() { flow.firewall.pass_flow = true; }
                        else if flow.action.is_none() { flow.action = Some(action); }
                    }
                }
                if action == Action::Pass {
                    // A suppressed pass has no slot in the packet alert
                    // queue, so later alerts remain eligible for output.
                    if decision == Decision::Silent { continue }
                    packet_pass = Some(index);
                    if rule.protocol_guess() && (!rule.explicit_alert || rule.noalert) {
                        alerts.silent(index);
                    }
                    if !rule.noalert && decision != Decision::Silent {
                        if rule.explicit_alert {
                            alerts.push(index, false, None, &mut counts);
                            if let Some((flow, _)) = &mut tracked { flow.alerted = true; }
                        } else {
                            counts.alerts += 1;
                            counts.silent_pass += 1;
                        }
                    }
                    if account_pass { continue }
                    break;
                }
                if !rule.noalert && decision != Decision::Silent {
                    if let Some((flow, _)) = &mut tracked { flow.alerted = true; }
                    alerts.push(index, blocked, None, &mut counts);
                }
                if rule.noalert && rule.protocol_guess() {
                    alerts.silent(index);
                }
                if blocked && drop_rule.is_none() {
                    drop_rule = Some(rule);
                    if matches!(decision, Decision::Override(_)) { reason = Some("threshold detection_filter"); }
                }
            }
            if let Some((flow, _)) = &mut tracked {
                match flow.packet_action.as_ref().and_then(|a| a.flow_action(packet_pass, packet_drop)) {
                    Some(Action::Drop) if !ips && packet.proto == Protocol::Tcp => flow.passive_drop = true,
                    Some(Action::Drop) => flow.action = Some(Action::Drop),
                    Some(Action::Pass) => { flow.action.get_or_insert(Action::Pass); }
                    _ => {}
                }
                flow.clear_config();
            }
            for (rank, src, dst, now) in alerts.host_updates.drain(..) {
                control.hosts.apply(&rules[rank].hosts, src, dst, now);
            }
            if !edits.is_empty() && !inner && !reassembled && packet.context.tunnel.is_none() {
                // Offline IPS also normalizes captures with a link-layer
                // header. A live queue still accepts network packets only.
                replacement = if ips && !live && normalized.is_some() {
                    if edits.len() == 1 && !tracked.as_ref().is_some_and(|(f, _)| f.session.overlap) {
                        None
                    } else if edits.len() == 1 { adjusted.clone() }
                    else { crate::verdict::patched(original_frame, &original, &edits) }
                } else {
                    crate::verdict::replace(original_frame, &original, &edits)
                };
            }
            let bypass = bypass && !app_drop && drop_rule.is_none();
            if bypass {
                pending.bypass = true;
                if let Some((flow, _)) = &mut tracked {
                    flow.bypassed = true;
                    counts.bypass_starts += 1;
                }
            }
            alerts.stream_vars.publish(usize::MAX, &mut packet_vars);
            // Publish one set of captures to every queued alert, the
            // application loggers and the standalone metadata logger.
            if !packet_vars.is_empty() {
                if let Some((flow, _)) = &mut tracked {
                    flow.vars.prepend_packet_vars(std::mem::take(&mut packet_vars));
                }
            }
            let mut tagged = tracked.as_mut().is_some_and(|(flow, _)|
                !flow.pending_tags.is_empty() && replay.tags.borrow_mut().deferred(flow, &packet, None));
            let order = tracked.as_mut().and_then(|(flow, _)| {
                let rendered = flow.app_alerts.rendered.take();
                let order = alerts.merge_rendered(rendered.as_deref(), rules, &mut counts, packet_pass);
                if let Some(rank) = packet_pass {
                    flow.app_alerts.finish_pass(rank, &mut counts);
                    // A pass ends the alert walk before lower priority
                    // matches can count toward the packet's alert limit.
                    // A protocol switch can flush its own synthetic
                    // packets before the wire signature pass.
                    flow.alerted = alerted_before || counts.file_alerts() > visible_before;
                    if alerts.items.len() < alerts.limit {
                        counts.overflow -= alerts.overflow + flow.app_alerts.overflow;
                    }
                }
                order
            });
            // Resolve the packet once. A later pass can suppress lower
            // priority alerts without replacing an earlier inline drop.
            let packet_verdict = if ips && (app_drop || drop_rule.is_some()) {
                Some(Action::Drop)
            } else {
                packet_pass.map(|_| Action::Pass)
            };
            let mut drop_tx = alerts.app_drop.and_then(|(_, id)| id).map(DropTransaction::Matched);
            if hooks.len() != 0 {
                hooks.finalize(&alerts, packet_pass.filter(|&i| !rules[i].noalert), ips && drop_rule.is_some());
                hooks.emit(rules, wire, &packet, reassembled,
                    tracked.as_ref().map(|(flow, reverse)| (&**flow, *reverse)), output)?;
            }
            alerts.include_silent();
            for QueuedAlert { rank: index, blocked, source } in alerts.items.drain(..) {
                let rule = &rules[index];
                if !rule.tags.is_empty() && !matches!(source, AlertSource::Silent | AlertSource::SilentRaw) {
                    tagged = true;
                    replay.tags.borrow_mut().install(rule, tracked.as_ref().map(|(flow, _)| &**flow), &packet);
                }
                if source == AlertSource::Rendered { continue }
                let protocol = rule.packet_protocol();
                let mut datagram = None;
                let raw = matches!(source, AlertSource::Raw(_) | AlertSource::SilentRaw);
                if raw || matches!(source, AlertSource::Packet | AlertSource::Silent) {
                    // An IP-only alert was decided before the parser
                    // identified this packet's application transaction.
                    let eligible = replay.guess_tx && !rule.once_per_direction(packet.proto);
                    let guess = eligible || packet.proto == Protocol::Udp &&
                        matches!(protocol, Some(Application::Nfs | Application::Enip | Application::Dcerpc));
                    if guess {
                        if let Some((flow, _)) = &mut tracked { flow.record_packet_guess(); }
                    }
                    if packet.proto == Protocol::Udp && alerts.datagram.is_none() {
                        if let [(id, msg, _)] = alerts.dns_logs.as_slice() {
                            if eligible || protocol == Some(Application::dns(msg.kind)) {
                                alerts.datagram = Some(msg.packet_tx(*id));
                            }
                        }
                    }
                    datagram = alerts.datagram.as_mut().filter(|tx| eligible || protocol == Some(tx.app)).map(|tx| {
                        tx.alerts = tx.alerts.saturating_add(1);
                        &*tx
                    });
                    if let Some((flow, reverse)) = &mut tracked {
                        if let Some(state) = &mut flow.http {
                            state.record_guess((raw && !rule.protocol_guess()).then_some(*reverse));
                        }
                    }
                    if let Some(state) = tracked.as_mut().and_then(|(flow, _)| flow.tls.as_mut())
                            .filter(|s| s.record_version(0) != 0 || s.record_version(1) != 0) {
                        state.packet_alerts = state.packet_alerts.saturating_add(1);
                    }
                    if rule.protocol_guess() && drop_tx.is_none() && drop_rule.is_some_and(|r| r.rank == index) {
                        drop_tx = datagram.map(|tx| DropTransaction::Packet { id: tx.id, ordinal: tx.alerts })
                            .or_else(|| tracked.as_ref().and_then(|(flow, _)| flow.packet_drop_tx()));
                    }
                    if matches!(source, AlertSource::Silent | AlertSource::SilentRaw) { continue }
                }
                if let AlertSource::Tls(dir) = source {
                    if let Some((flow, _)) = &tracked {
                        if let Some(state) = &flow.tls {
                            let trigger = wire.trigger(packet.payload);
                            output.tls(crate::tls::Event { flow, state, number: Some(counts.packets), trigger: Some(trigger),
                                alert: Some((rule, dir)), blocked })?;
                        }
                    }
                    continue
                }
                if let AlertSource::Raw(context) = source {
                    if let Some((flow, reverse)) = &mut tracked {
                        let mut trigger = wire.trigger(packet.payload);
                        trigger.transaction = datagram;
                        output.raw(flow, rule, *reverse, Some(trigger), context.as_deref())?;
                    }
                    continue
                }
                let tracked = tracked.as_ref().map(|(flow, reverse)| (&**flow, *reverse));
                if let (&AlertSource::Http(id, reverse), Some((flow, _))) = (&source, tracked) {
                    if let Some(tx) = flow.http.as_ref().and_then(|s| s.transaction(id)) {
                        let sids = alerts.files.iter().find(|(i, dir, _)| *i == id && *dir == reverse)
                            .map(|(_, _, sids)| sids.as_slice())
                            .or_else(|| flow.http.as_ref()?.store_rules(id, reverse))
                            .unwrap_or_default();
                        output.http(crate::http::Event { frame: None, flow, id, reverse, tx, number: Some(counts.packets),
                            rule: Some(rule), part: None, file: false, file_sids: sids, detached: None, file_expired: false, stored: None, whole: None, payload: Some(packet.payload), wire: Some(wire) })?;
                    }
                } else {
                    // A UDP DNS packet carries at most one message. Queue
                    // its transaction and packet matches in signature order.
                    let dns = alerts.dns_logs.first().filter(|_| source == AlertSource::Dns)
                        .map(|(id, message, _)| (*id, message));
                    output.alert(Alert { interface: wire.interface, datagram, timestamp_carry: wire.ingress.timestamp_carry, reject, pre_flow: None, packet_verdict, time, reassembled, frame, link, packet: &packet, number: counts.packets,
                        rule, tracked, dns, blocked, packet_vars: Some(tracked.and_then(|(flow, _)|
                            flow.vars.packet.as_deref()).unwrap_or(&packet_vars)) })?;
                }
            }
            if let Some((flow, reverse)) = &tracked {
                if let Some(vars) = flow.vars.packet.as_deref() {
                    output.packet_vars(flow, *reverse, Some(counts.packets), vars)?;
                }
            }
            if let Some(order) = order { output.order_alerts(&order)?; }
            // Debug output groups the final, ranked alerts under one wire
            // header. Borrow the packet and the post-inspection flow here.
            if output.alert_debug() {
                let current = tracked.as_ref().map(|(flow, reverse)| (&**flow, *reverse));
                output.alert_context(&packet, wire, current, &packet_vars)?;
            }
            if let (Some(tx), Some((flow, _))) = (alerts.datagram.take(), &mut tracked) {
                if let Some(state) = &mut flow.ldap {
                    state.record_packet_alerts(tx.id, tx.alerts);
                }
                if let Some(state) = &mut flow.dns {
                    state.record_packet_alerts(tx.id, tx.alerts);
                }
            }
            if let Some((flow, _)) = &tracked {
                if replay.tags.borrow_mut().check(flow, &packet, frame.len()) {
                    tagged = true;
                    output.tagged(Some(flow), &packet, wire)?;
                }
                if !inner {
                    if let Some(log) = output.pcap_log() {
                        log.conditional(wire, flow, !alerted_before && flow.alerted, tagged, &mut counts)?;
                    }
                }
            } else if replay.tags.borrow_mut().charge(None, &packet, frame.len(), time.timestamp()) {
                // Memcap policy can keep inspection active even though
                // a flow allocation failed. Host tags still apply.
                output.tagged(None, &packet, wire)?;
            }
            if bypass {
                if let Some((flow, _)) = &mut tracked {
                    crate::ssh::flush(flow, Some(counts.packets), output)?;
                }
            }
            if let (Some(name), Some((flow, reverse))) = (reassembly_anomaly, &mut tracked) {
                output.wire_anomaly(flow, wire, *reverse, "stream", name)?;
            }
            if stream_events.contains(StreamEvents::REASSEMBLY_DEPTH_REACHED) {
                if let Some((flow, reverse)) = &mut tracked {
                    output.wire_anomaly(flow, wire, *reverse, "stream", "stream.reassembly_depth_reached")?;
                    if bypass_depth && !bypass && !app_drop && drop_rule.is_none() {
                        pending.bypass = true;
                        flow.bypassed = true;
                        counts.bypass_starts += 1;
                    }
                }
            }
            // An inherited verdict is logged by each carrier, even when
            // the inner flow was already blocked on an earlier packet.
            // It does not drop the carrier flow or charge a second rule.
            if carrier_drop && !app_drop && drop_rule.is_none() && !stream_drop {
                output.dropped(DropEvent { interface: wire.interface, timestamp_carry: wire.ingress.timestamp_carry,
                    reject: child_reject, time, number: counts.packets, packet: &packet,
                    tracked: tracked.as_ref().map(|(f, r)| (&**f, *r)), rule: None,
                    first: false, tx: None, reason: Some("tunnel packet drop"),
                })?;
            }
            if app_drop || drop_rule.is_some() {
                blocked_frame = true;
                if let Some((flow, _)) = &tracked {
                    reason = flow.firewall.td_drop_reason.or(reason);
                }
                if !stream_drop && !tracked.as_ref().is_some_and(|(flow, _)| flow.firewall.td_drop_reason.is_some()) {
                    if reassembled || packet.context.recursion() > 0 {
                        // The dispatcher can have already charged a drop
                        // to the final fragment before it sent this job.
                        if !pending.blocked {
                            inherited_drop |= reassembled;
                            counts.tunnel_filter_drops += 1;
                        }
                    } else if reason == Some("threshold detection_filter") {
                        counts.rate_drops += 1;
                    } else {
                        counts.rule_drops += 1;
                    }
                    if tracked.as_ref().is_some_and(|(flow, _)| flow.packet_reject.is_some()) ||
                            drop_rule.is_some_and(|r| r.reject.is_some()) {
                        counts.rule_rejects += 1;
                    }
                }
            }
            if stream_drop && drop_rule.is_none() {
                output.dropped(DropEvent { interface: wire.interface, timestamp_carry: wire.ingress.timestamp_carry, reject: None,
                    time, number: counts.packets, packet: &packet,
                    tracked: tracked.as_ref().map(|(f, r)| (&**f, *r)), rule: None,
                    first: false, tx: None, reason,
                })?;
            }
            if let Some(rule) = drop_rule {
                if let Some((flow, reverse)) = &mut tracked {
                    flow.drop_logged[usize::from(*reverse)] = true;
                    if !rule.header.ssh { crate::ssh::flush(flow, Some(counts.packets), output)?; }
                }
                blocked_frame = true;
                output.dropped(DropEvent { interface: wire.interface, timestamp_carry: wire.ingress.timestamp_carry, reject: None,
                    time, number: counts.packets, packet: &packet,
                    tracked: tracked.as_ref().map(|(f, r)| (&**f, *r)), rule: Some(rule), first: true,
                    tx: drop_tx, reason,
                })?;
                if let Some((flow, _)) = &mut tracked {
                    if rule.header.ssh && rule.applies_to_flow() {
                        crate::ssh::flush(flow, Some(counts.packets), output)?;
                    }
                }
            }
            if let Some((flow, reverse)) = &mut tracked {
                for (id, message, log) in alerts.dns_logs.drain(..) {
                    if log { crate::dns::log(flow, &packet, wire, id, &message, output)?; }
                }
                for name in deferred_events.names() {
                    output.wire_anomaly(flow, wire, *reverse, "stream", name)?;
                }
                // A passive drop also sets a packet reason. It has no
                // inline verdict or drop record in IDS mode.
                let rule_drop = packet_drop || drop_rule.is_some() || flow.passive_drop ||
                    flow.packet_action.as_ref().is_some_and(|a| a.active_drop().is_some());
                trace_packet(flow, &packet, counts.packets, *reverse, valid_transport.then_some(&replay),
                    (stream_events, reason.or(rule_drop.then_some("rules"))), output)?;
                log_protocol_events(flow, &packet, *reverse, &replay, counts.packets, ignore_app_errors, output)?;
                // DNS and datagram events have already been delivered. The
                // remaining deferred loggers all belong to TCP streams.
                if flow.proto == Protocol::Tcp {
                    crate::rdp::flush(flow, *reverse, Some(counts.packets), rules, output)?;
                    alerts.emit_app_logs(flow, rules, output, &mut counts)?;
                }
                let verdict = packet_verdict.or_else(|| flow.app_alerts.rate_verdict(ips));
                if let Some(action) = verdict {
                    output.finalize_verdict(flow.public_id, counts.packets, action)?;
                }
                if checksum_ok && !stream_drop {
                    prune_packet(flow, &packet, *reverse, stream_events, &replay);
                }
            }
            if ips && inner && !udp_carrier {
                child_reject = tracked.as_ref().and_then(|(flow, _)| flow.packet_reject);
            }
            // Early exits and packets that changed storage class still
            // go through the table's normal settle step on the next lookup.
            if tracked.is_some_and(|(flow, _)| flow.stays_cached()) {
                flows.finish_cached();
            }
        }
        }
        if let Some(log) = output.pcap_log() { log.record(wire, &mut counts)?; }
        let wire = match completing.as_ref().and_then(|r| r.fragment.as_ref()) {
            Some((fragment, link)) => crate::decoder_events::Wire { frame: fragment, link: *link, ..wire },
            None => wire,
        };
        if last_fragment || inherited_drop { output.complete_packet()?; }
        if let Some(piece) = (last_fragment && !inherited_drop)
                .then(|| crate::fragment::Piece::parse(wire.link, wire.frame).ok()).flatten() {
            let mut ip = piece.packet(ignore_checksum);
            tunnels.apply(&mut ip.context, interface.map(|d| d.name.as_ref()), all_rules.routes.as_deref());
            let selected = all_rules.select(ip.context.tenant_id);
            blocked_frame |= untracked(&ip, wire, selected, &mut payload_candidates,
                &mut replay.tags.borrow_mut(), &mut counts, output)?;
        }
        if inherited_drop {
            let parent = Packet::gre_header(wire.link, wire.frame).or_else(||
                crate::fragment::Piece::parse(wire.link, wire.frame).ok().map(|p| p.packet(ignore_checksum)));
            if let Some(packet) = parent {
                if let Some(fw) = control.firewall.as_deref().filter(|fw| fw.has_pre_flow && packet.proto == Protocol::Gre) {
                    if fw.pre_flow(&packet, &wire, false, &mut counts, output,
                            early_rules(packet.context), &mut replay.tags.borrow_mut())?.is_some() {
                        output.complete_packet()?;
                        continue
                    }
                }
                output.dropped(DropEvent { interface: wire.interface, timestamp_carry: wire.ingress.timestamp_carry, reject: None,
                    time, number: counts.packets, packet: &packet, tracked: None,
                    rule: None, first: true, tx: None, reason: Some("tunnel packet drop") })?;
            }
        }
        output.complete_packet()?;
    }
    capture.sample(&mut counts.capture);
    if let Source::Plugin(source) = &mut capture { source.shutdown()?; }
    while let Some(mut flow) = flows.local_timeout() {
        if single { flow.last_packet = counts.packets; }
        finish(flow, clock.timestamp(), &replay, control.firewall.as_deref(), &mut control.hosts, &control.rules, &mut counts, output)?;
    }
    counts.reports = control.reports.clone();
    counts.last_reload = control.last_reload;
    if let Some(time) = last {
        if !replay_fragments { fragments.sweep(time); }
        else { fragments.finish_replay(clock.timestamp().map_or(time, |stamp| stamp.time)); }
    }
    counts.defrag.merge(&fragments.counters);
    counts.flows = flows.total;
    if single { output.shutdown_cursor(Some(counts.packets))?; }
    // Workers already received the dispatcher's final minimum clock.
    // A worker's last packet can be well ahead of this clock.
    if let Some(time) = last.filter(|_| !worker) {
        if batch_timeouts {
            replay_boundary(time, single.then_some(counts.packets), &mut flows, &clock, &replay, control,
                &mut counts, output)?;
        } else {
            flows.maintain(time, counts.memory.pressure);
        }
    }
    let rules = control.rules.as_ref();
    (counts.emerg_entered, counts.emerg_over) = flows.emergencies();
    counts.managers = flows.manager_counts(counts.memory.pressure);
    counts.admission = flows.admission();
    let flow_usage = flows.usage();
    let slots = flows.slot_usage();
    counts.protocols = flows.protocols;
    let mut flush = control.firewall.as_deref();
    let (remaining, sessions) = flows.shutdown(Flow::needs_reassembly)?;
    counts.sessions = sessions;
    for mut flow in remaining {
        if let Some(fw) = flush {
            if !flow.recycle {
                fw.shutdown(&mut counts, output)?;
                flush = None;
            }
        }
        if single { flow.last_packet = counts.packets; }
        finish(flow, clock.timestamp(), &replay, control.firewall.as_deref(), &mut control.hosts, rules, &mut counts, output)?;
    }
    if single { output.shutdown_cursor(None)?; }
    // Preserve the last flow-table allocation and high-water mark, but
    // report only reassembly storage still owned after the final drain.
    if let Some(usage) = usage {
        usage.sample(&mut counts.memory, flow_usage.0, budget.usage().0);
    } else {
        counts.memory.sample(flow_usage, budget.usage());
    }
    counts.memory.flow = slots;
    counts.memory.include(counts.sessions.bytes, stream_memory.limit());
    counts.lua = crate::lua::take_counters();
    counts.store_hits = output.store_hits();
    if worker {
        // Packet numbers on dispatched jobs belong to the whole capture.
        // Per-thread stats count only the frames processed by this worker.
        counts.packets = received;
        return Ok(counts)
    }
    crate::rules::save_loaded_datasets(rules.iter(), &control.reports, control.no_random)?;
    if let Some(fw) = &control.firewall { fw.save_datasets(control.no_random)?; }
    report(control, last.unwrap_or_else(Utc::now), &mut counts, output)?;
    counts.checksum_failures = sample.failures();
    if let Source::Files(files) = &capture {
        counts.pcap_files = files.completed;
        files.finish_last(counts.file_alerts() != initial_alerts)?;
    }
    Ok(counts)
}

pub(crate) fn publish(control: &mut crate::control::Control, time: DateTime<Utc>,
                     counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
    counts.store_open = output.store_open();
    counts.retired.ensure_recyclers(output.recycler_count());
    counts.host_memory = control.hosts.memory();
    let ranges = output.ranges();
    counts.range_memory = ranges.memory();
    let (used, limit, failures) = ranges.budget.stats();
    counts.memory.include(used, limit);
    counts.http_memory = crate::stats::Allocation { memuse: used as u64, memcap: failures as u64 };
    #[cfg(unix)]
    if let Some(server) = &mut control.server { server.publish(counts); }
    output.stats(time, counts)
}

pub(crate) fn report(control: &mut crate::control::Control, time: DateTime<Utc>,
                     counts: &mut Stats, output: &mut impl Sink) -> Result<()> {
    if let Some(log) = output.pcap_log() { log.shutdown()?; }
    publish(control, time, counts, output)?;
    output.flush()?;
    eprintln!("Read {} frames, decoded {} packets, emitted {} alerts",
        counts.packets, counts.ipv4 + counts.ipv6, counts.alerts);
    Ok(())
}

#[cfg(test)]
pub(crate) fn test_run(capture: crate::pcap::Capture<impl BufRead>, rules: Vec<Rule>, verify: bool,
            policy: Policy, output: &mut impl Sink) -> Result<()> {
    test_run_source(Source::Classic(capture), rules, verify, policy, output)
}

#[cfg(test)]
pub(crate) fn test_control(rules: Vec<Rule>) -> crate::control::Control<'static> {
    static EMPTY: crate::keywords::Extensions = crate::keywords::Extensions::new();
    crate::control::Control { delayed: None, keywords: &EMPTY, no_random: false, runmode: "single", last_reload: None, #[cfg(unix)] server: None, #[cfg(unix)] readiness: None, hosts: Default::default(), firewall: None, signals: Default::default(), reports: vec![crate::rules::Report { loaded: rules.len(), ..Default::default() }].into(), rules: crate::rules::Compiled::new(rules), load: &|_| Ok((Vec::new(), Vec::new(), None)) }
}

#[cfg(test)]
pub(crate) fn test_run_source(capture: Source<impl BufRead>, rules: Vec<Rule>, verify: bool,
            policy: Policy, output: &mut impl Sink) -> Result<()> {
    let mut control = test_control(rules);
    run(capture, &mut control, verify, policy, output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn competing_packet_alert_preserves_first_transaction_at_limit() {
        let rules = [1, 2].map(|sid| Rule::parse(&format!(
            "alert tcp any any -> any any (dsize:>0; sid:{sid};)")).unwrap());
        let mut queue = AlertQueue::new(2);
        let mut stats = Stats { alerts: 2, ..Default::default() };
        queue.push(0, false, None, &mut stats);
        let rendered = crate::hooks::Rendered { ranks: vec![1, 1], ..Default::default() };
        let plan = queue.merge_rendered(Some(&rendered), &rules, &mut stats, None).unwrap();
        assert_eq!((stats.alerts, stats.overflow), (2, 1));
        // Both outputs use the same selection. A non-alert record is
        // never counted against the limit.
        for _ in 0..2 {
            let mut logs = vec![(2, 0, "new"), (2, 0, "old"), (0, 9, "frame"), (1, 0, "packet")];
            plan.apply(&mut logs, |(sid, rank, _)| (*sid != 0).then_some(((1, *sid), rank)));
            logs.sort_by_key(|entry| entry.1);
            assert_eq!(logs, [(1, 0, "packet"), (2, 1, "new"), (0, 9, "frame")]);
        }
    }

    #[test]
    fn later_frame_replaces_one_of_two_rendered_matches() {
        let rules = [1, 2].map(|sid| Rule::parse(&format!(
            "alert tcp any any -> any any (dsize:>0; sid:{sid};)")).unwrap());
        let mut stats = Stats::default();
        let mut packet = crate::hooks::Alerts::default();
        packet.reset();
        for rank in [1, 1, 0] {
            assert!(packet.render(rank, false, 2, &mut stats));
        }
        let mut queue = AlertQueue::new(2);
        let plan = queue.merge_rendered(packet.rendered.as_deref(), &rules, &mut stats, None).unwrap();
        assert_eq!((stats.alerts, stats.overflow), (2, 1));
        let mut logs = vec![(2, 0, 2), (2, 0, 1), (1, 0, 0)];
        plan.apply(&mut logs, |(sid, rank, _)| Some(((1, *sid), rank)));
        logs.sort_by_key(|entry| entry.1);
        assert_eq!(logs, [(1, 0, 0), (2, 1, 2)]);
    }

    #[test]
    fn packet_pass_stops_lower_ranked_buffered_alerts() {
        let rules = [1, 2, 3].map(|sid| Rule::parse(&format!(
            "alert tcp any any -> any any (dsize:>0; sid:{sid};)")).unwrap());
        let mut queue = AlertQueue::new(3);
        let mut stats = Stats { alerts: 1, ..Default::default() };
        queue.push(0, false, None, &mut stats);
        queue.raw(2, &mut stats, None);
        let rendered = crate::hooks::Rendered { ranks: vec![2], ..Default::default() };
        let plan = queue.merge_rendered(Some(&rendered), &rules, &mut stats, Some(1)).unwrap();
        assert_eq!((stats.alerts, stats.overflow), (1, 0));
        let mut logs = vec![(3, 0), (1, 0)];
        plan.apply(&mut logs, |(sid, rank)| Some(((1, *sid), rank)));
        assert_eq!(logs, [(1, 0)]);
    }

    #[test]
    fn transactions_with_equal_rank_use_descending_ids() {
        let mut queue = AlertQueue::new(5);
        let mut stats = Stats::default();
        queue.push(2, false, None, &mut stats);
        for id in [1, 0, 2] { queue.push(2, false, Some((id, true)), &mut stats); }
        queue.raw(1, &mut stats, None);
        assert!(queue.items[0].source == AlertSource::Raw(None));
        for (index, id) in [2, 1, 0].into_iter().enumerate() {
            assert!(queue.items[index + 1].source == AlertSource::Http(id, true));
        }
        assert!(queue.items[4].source == AlertSource::Packet);
    }

    #[test]
    fn silent_metadata_positions_do_not_replace_visible_alerts() {
        let mut queue = AlertQueue::new(1);
        let mut stats = Stats::default();
        queue.silent(3);
        queue.raw(2, &mut stats, None);
        queue.silent(1);
        queue.include_silent();
        assert_eq!(queue.items.iter().map(|item| item.rank).collect::<Vec<_>>(), [1, 2, 3]);
        assert!(queue.items[1].source == AlertSource::Raw(None));
        assert_eq!((stats.alerts, stats.overflow), (1, 0));
        assert!(queue.silent.is_empty());
    }

    #[test]
    fn raw_and_packet_alerts_share_the_ranked_limit() {
        let mut queue = AlertQueue::new(2);
        let mut stats = Stats::default();
        queue.push(3, false, None, &mut stats);
        queue.raw(2, &mut stats, None);
        queue.push(1, true, None, &mut stats);
        queue.raw(4, &mut stats, None);
        assert_eq!((stats.alerts, stats.overflow), (2, 2));
        assert_eq!(queue.items.len(), 2);
        assert!(queue.items[0].blocked && queue.items[0].source == AlertSource::Packet);
        assert_eq!(queue.items[0].rank, 1);
        assert!(queue.items[1].source == AlertSource::Raw(None));
        assert_eq!(queue.items[1].rank, 2);
        queue.tls(0, 1, false, &mut stats);
        assert_eq!((stats.alerts, stats.overflow), (2, 3));
        assert!(queue.items[0].source == AlertSource::Tls(1));
        assert_eq!(queue.items[1].rank, 1);
    }

    #[test]
    fn memory_pressure_tracks_owners_and_peak_after_release() {
        let mut memory = Memory::default();
        memory.sample((2, 10), (75, 100));
        assert_eq!((memory.pressure, memory.peak), (75, 75));
        memory.sample((3, 10), (0, 100));
        assert_eq!((memory.pressure, memory.peak), (30, 75));
        let mut second = Memory::default();
        second.sample((2, 5), (1, 100));
        memory.merge(&second);
        assert_eq!((memory.flow, memory.reassembly, memory.pressure, memory.peak), (5, 1, 40, 75));
    }

    #[test]
    fn unset_clock_reuses_this_files_last_sample() {
        let epoch = DateTime::UNIX_EPOCH;
        let tick = |us| epoch + chrono::TimeDelta::microseconds(us);
        let mut clock = ReplayClock::new(0);
        clock.observe(tick(200));
        clock.observe(tick(400));
        clock.observe(epoch);
        assert_eq!(clock.timestamp().map(|s| s.time), Some(tick(200)));
        clock.observe(tick(600));
        assert_eq!(clock.timestamp().map(|s| s.time), Some(tick(600)));
        clock.observe(epoch);
        assert_eq!(clock.timestamp().map(|s| s.time), Some(tick(600)));
        clock.first_in_file = true;
        clock.observe(epoch);
        assert_eq!(clock.timestamp().map(|s| s.time), Some(epoch));
        clock.first_in_file = true;
        clock.observe(tick(800));
        clock.observe(epoch);
        assert_eq!(clock.timestamp().map(|s| s.time), Some(tick(800)));
    }

    #[test]
    fn timeout_at_epoch_reuses_the_raw_fraction_of_the_sample() {
        let mut clock = ReplayClock::new(0);
        let sample = PacketTime { time: DateTime::from_timestamp(3, 15_000).unwrap(), carry: true };
        clock.observe(sample);
        clock.observe(DateTime::UNIX_EPOCH);
        assert_eq!(clock.timestamp(), Some(sample));
        clock.observe(sample.time);
        assert!(!clock.timestamp().unwrap().carry);
    }

    #[test]
    fn offline_clock_excludes_idle_workers_after_five_seconds() {
        let mut clock = ReplayClock::new(3);
        let table = Table::new(Policy::from_config(&Default::default()).unwrap());
        let start = DateTime::UNIX_EPOCH + chrono::TimeDelta::seconds(1);
        clock.observe(start);
        clock.observe(start + chrono::TimeDelta::seconds(5));
        clock.record(None, &table);
        assert_eq!(clock.timestamp().map(|s| s.time), Some(start));
        let next = start + chrono::TimeDelta::microseconds(5_000_001);
        clock.observe(next);
        clock.record(None, &table);
        assert_eq!(clock.timestamp().map(|s| s.time), Some(start + chrono::TimeDelta::seconds(5)));
        let mut single = ReplayClock::new(0);
        single.observe(start);
        single.observe(next);
        assert_eq!(single.timestamp(), Some(next.into()));
    }

    #[derive(Default)]
    struct Recorder {
        events: Vec<&'static str>,
        fail: Option<&'static str>,
        counts: Option<Stats>,
    }

    impl Recorder {
        fn record(&mut self, name: &'static str) -> io::Result<()> {
            self.events.push(name);
            if self.fail == Some(name) {
                return Err(io::Error::other(name));
            }
            Ok(())
        }
    }

    impl Sink for Recorder {
        fn alert(&mut self, alert: Alert<'_>) -> io::Result<()> {
            assert_eq!(alert.number, 1);
            assert!(alert.tracked.unwrap().0.alerted);
            self.record("alert")
        }

        fn flow(&mut self, flow: &Flow) -> io::Result<()> {
            assert!(flow.alerted);
            self.record("flow")
        }

        fn stats(&mut self, time: DateTime<Utc>, counts: &Stats) -> io::Result<()> {
            if counts.packets > 0 {
                assert_eq!(time.timestamp(), 2);
            }
            self.counts = Some(counts.clone());
            self.record("stats")
        }

        fn flush(&mut self) -> io::Result<()> {
            self.record("flush")
        }
    }

    fn replay(records: bool, sink: &mut Recorder) -> Result<()> {
        let mut data: Vec<_> = [0xa1b2c3d4, 0x20004, 0, 0, 64, 1]
            .into_iter().flat_map(u32::to_be_bytes).collect();
        if records {
            data.extend([1, 0, 42, 42].into_iter().flat_map(u32::to_be_bytes));
            let mut frame = [0; 42];
            frame[12] = 8;
            frame[14] = 0x45;
            frame[17] = 28;
            frame[23] = 1;
            frame[34] = 8;
            data.extend(frame);
            // A skipped frame still contributes to input totals and the last timestamp.
            data.extend([2, 0, 4, 4, 0].into_iter().flat_map(u32::to_be_bytes));
        }
        let rule = Rule::parse("alert icmp any any -> any any (sid:1;)")?;
        test_run(crate::pcap::Capture::open(data.as_slice())?, vec![rule], false, Policy::from_config(&Default::default())?, sink)
    }

    #[test]
    fn shutdown_order_and_counts() {
        let mut sink = Recorder::default();
        replay(true, &mut sink).unwrap();
        assert_eq!(sink.events, ["alert", "flow", "stats", "flush"]);
        let mut protocols = crate::stats::Flows::default();
        protocols.add(Protocol::Icmp);
        assert_eq!(sink.counts.unwrap(), Stats {
            protocols,
            admission: crate::stats::flows::Admission { initial: 10000, borrowed: 100, sync: 1, ..Default::default() },
            defrag: crate::fragment::Counters {
                memuse: 4096 * if cfg!(target_pointer_width = "64") { 48 } else { 28 },
                ..Default::default()
            },
            memory: Memory { flow: 7154304, reassembly: 2048 * crate::stream::segments::SLOT,
                pressure: 21, peak: 21 },
            sessions: crate::flow::sessions::Counters {
                bytes: 2048 * crate::flow::sessions::SLOT,
                ..Default::default()
            },
            reports: vec![crate::rules::Report { loaded: 1, ..Default::default() }].into(),
            packets: 2, ethernet: 2, invalid: 1, bytes: 46, max_pkt_size: 42, icmpv4: 1, ipv4: 1, alerts: 1, flows: 1,
            range_memory: crate::ranges::Shared::default().memory(),
            host_memory: crate::hostbits::Table::default().memory(),
            retired: crate::stats::flows::Retired::new_datagram(), events: [("ethernet.pkt_too_small", 1)].into(), ..Stats::default()
        });
    }

    #[test]
    fn empty_capture() {
        let mut sink = Recorder::default();
        replay(false, &mut sink).unwrap();
        assert_eq!(sink.events, ["stats", "flush"]);
        assert_eq!(sink.counts.unwrap(), Stats {
            admission: crate::stats::flows::Admission { initial: 10000, ..Default::default() },
            range_memory: crate::ranges::Shared::default().memory(),
            host_memory: crate::hostbits::Table::default().memory(),
            defrag: crate::fragment::Counters {
                memuse: 4096 * if cfg!(target_pointer_width = "64") { 48 } else { 28 },
                ..Default::default()
            },
            memory: Memory { flow: 7154304, reassembly: 2048 * crate::stream::segments::SLOT,
                pressure: 21, peak: 21 },
            sessions: crate::flow::sessions::Counters {
                bytes: 2048 * crate::flow::sessions::SLOT,
                ..Default::default()
            },
            reports: vec![crate::rules::Report { loaded: 1, ..Default::default() }].into(), ..Stats::default()
        });
    }

    #[test]
    fn stop_at_first_output_error() {
        let order = ["alert", "flow", "stats", "flush"];
        for (index, name) in order.into_iter().enumerate() {
            let mut sink = Recorder { fail: Some(name), ..Recorder::default() };
            assert_eq!(replay(true, &mut sink).unwrap_err().to_string(), name);
            assert_eq!(sink.events, order[..=index]);
        }
    }
}

#[cfg(test)]
mod mixed {
    use super::*;

    #[derive(Default)]
    struct Summary {
        flows: Vec<(Protocol, [u64; 2], [u64; 2], &'static str)>,
        counts: Stats,
    }

    impl Sink for Summary {
        fn alert(&mut self, _: Alert<'_>) -> io::Result<()> {
            panic!("unexpected alert")
        }

        fn flow(&mut self, flow: &Flow) -> io::Result<()> {
            self.flows.push((flow.proto, flow.packets, flow.bytes, flow.reason));
            Ok(())
        }

        fn stats(&mut self, _: DateTime<Utc>, counts: &Stats) -> io::Result<()> {
            self.counts = counts.clone();
            Ok(())
        }

        fn flush(&mut self) -> io::Result<()> { Ok(()) }
    }

    fn record(data: &mut Vec<u8>, second: u32, protocol: u8, reverse: bool) {
        let len = if protocol == 6 { 40 } else { 28 };
        data.extend([second, 0, len, len].into_iter().flat_map(u32::to_be_bytes));
        let mut ip = vec![0; len as usize];
        ip[0] = 0x45;
        ip[3] = len as u8;
        ip[9] = protocol;
        ip[15] = if reverse { 2 } else { 1 };
        ip[19] = if reverse { 1 } else { 2 };
        ip[21] = ip[15];
        ip[23] = ip[19];
        match protocol {
            1 => ip[20] = 8,
            6 => ip[32] = 0x50,
            17 => ip[25] = 8,
            _ => {}
        }
        data.extend(ip);
    }

    #[test]
    fn mixed_capture_expires_on_skipped_input() {
        let mut data: Vec<_> = [0xa1b2c3d4, 0x20004, 0, 0, 64, 101]
            .into_iter().flat_map(u32::to_be_bytes).collect();
        record(&mut data, 1, 17, false);
        record(&mut data, 2, 17, true);
        record(&mut data, 3, 1, false);
        record(&mut data, 4, 6, false);
        record(&mut data, 5, 255, false);
        let config = [("flow-timeouts.udp.established".into(), "3".into())].into();
        let mut summary = Summary::default();
        test_run(crate::pcap::Capture::open(data.as_slice()).unwrap(), vec![], false,
            Policy::from_config(&config).unwrap(), &mut summary).unwrap();
        assert_eq!(summary.flows, [
            (Protocol::Udp, [1, 1], [28, 28], "timeout"),
            (Protocol::Icmp, [1, 0], [28, 0], "shutdown"),
            (Protocol::Tcp, [1, 0], [40, 0], "shutdown"),
        ]);
        assert_eq!(summary.counts.packets, 5);
        assert_eq!(summary.counts.flows, 3);
        assert_eq!(summary.counts.events.get("ipv4.unknown_protocol"), Some(1));
        assert_eq!(summary.counts.ipv4, 5);
    }
}
