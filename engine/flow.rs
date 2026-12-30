use crate::decode::{Context, Packet, Protocol};
use anyhow::{ensure, Result};
use chrono::{DateTime, TimeDelta, Utc};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

mod rate;
mod compact;
mod identity;
pub(crate) mod maintenance;
mod chunks;
mod report;
pub(crate) use report::PolicyWarnings;
mod memory;
pub(crate) mod sessions;
pub(crate) mod macs;

// Keep only the discriminators used by FlowCompare in both the table
// and its deadline index. The original packet context, including outer
// endpoints and tunnel headers, stays on Flow for the loggers.
#[derive(Clone, Copy, Debug, Default, Hash, PartialEq, Eq, PartialOrd, Ord)]
struct KeyContext {
    device: u16,
    tags: [u16; 3],
    depth: u8,
    ip_depth: u8,
    tunnel_id: Option<u32>,
    tenant_id: Option<u32>,
}

impl KeyContext {
    fn new(ctx: &Context, vlan: bool, recursion: bool) -> Self {
        let (tags, depth) = if vlan { ctx.vlan_key() } else { Default::default() };
        let ip_depth = if recursion { ctx.recursion() } else { 0 };
        Self { device: ctx.device, tags, depth, ip_depth,
            tunnel_id: ctx.tunnel_id, tenant_id: ctx.tenant_id }
    }
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    // Compare transport endpoints before the larger encapsulation and
    // VLAN context. Most tree probes differ at the first endpoint.
    proto: Protocol,
    endpoints: [(IpAddr, u16); 2],
    context: KeyContext,
    request: u8,
    identifier: Option<u16>,
    spi: Option<u32>,
}

impl Key {
    fn new(p: &Packet, vlan: bool, recursion: bool) -> Self {
        let mut endpoints = [(p.src, p.ports[0]), (p.dst, p.ports[1])];
        let mut request = 0;
        if p.proto.is_icmp() {
            let kind = p.header[0];
            request = match (p.proto, kind) {
                (Protocol::Icmp, 0) => 8,
                (Protocol::Icmp, 14 | 16 | 18) | (Protocol::Icmp6, 129 | 136) => kind - 1,
                _ => kind,
            };
            if p.proto == Protocol::Icmp6 {
                let other = match kind {
                    128 | 130 | 133 | 135 | 139 | 144 | 146 | 148 | 151 | 157 => kind + 1,
                    129 | 131 | 134 | 136 | 140 | 145 | 147 | 149 | 152 | 158 => kind - 1,
                    _ => 0,
                };
                endpoints[0].1 = u16::from_ne_bytes([kind, p.header[1]]);
                endpoints[1].1 = u16::from_ne_bytes([other, 0]);
                if other != 0 { request = kind.min(other); }
            }
            if request != kind {
                endpoints.swap(0, 1);
            }
        } else if p.proto != Protocol::Esp {
            endpoints.sort_unstable();
        }
        Self {
            context: KeyContext::new(&p.context, vlan, recursion),
            proto: p.proto, endpoints, request, identifier: p.identifier(), spi: p.spi(),
        }
    }
}

/// Packet, frame and transaction matches arrive in different orders.
/// Only a pass ends the alert walk. A higher priority drop still wins
/// the packet, even if that drop has no flow scope.
#[derive(Default)]
pub(crate) struct TransactionActions {
    pub pass: Option<usize>,
    pass_flow: bool,
    drop: Option<TransactionDrop>,
    flow_drop: Option<usize>,
    inline: bool,
}

impl TransactionActions {
    pub(crate) fn record_drop(&mut self, next: TransactionDrop, whole: bool, inline: bool) {
        self.inline = inline;
        if whole && self.flow_drop.is_none_or(|rank| next.rank < rank) {
            self.flow_drop = Some(next.rank);
        }
        if self.drop.as_ref().is_none_or(|old| next.precedes(old)) {
            self.drop = Some(next);
        }
    }

    pub(crate) fn record_pass(&mut self, rank: usize, whole: bool) {
        if self.pass.is_none_or(|old| rank < old) {
            self.pass = Some(rank);
            self.pass_flow = whole;
        }
    }

    pub(crate) fn active_drop(&self) -> Option<&TransactionDrop> {
        self.drop.as_ref().filter(|d| self.pass.is_none_or(|pass| d.rank < pass))
    }

    // A packet-scoped drop prevents a later flow pass, but has no
    // persistent action of its own. The converse applies when a
    // packet pass precedes a flow drop.
    pub(crate) fn flow_action(&self, cutoff: Option<usize>, packet_drop: bool) -> Option<crate::rules::Action> {
        if self.flow_drop.is_some_and(|rank| cutoff.is_none_or(|pass| rank < pass)) {
            Some(crate::rules::Action::Drop)
        } else if self.pass_flow && !packet_drop && self.active_drop().is_none() &&
                self.pass.is_some_and(|rank| cutoff.is_none_or(|pass| rank <= pass)) {
            Some(crate::rules::Action::Pass)
        } else {
            None
        }
    }

    fn verdict(&self) -> Option<crate::rules::Action> {
        if self.inline && self.active_drop().is_some() { Some(crate::rules::Action::Drop) }
        else { self.pass.map(|_| crate::rules::Action::Pass) }
    }
}

pub(crate) struct TransactionDrop {
    pub rank: usize,
    pub tx: Option<usize>,
    pub visible: bool,
}

impl TransactionDrop {
    // The logger takes a visible drop from the sorted alert list. If
    // every drop is silent, its fallback is the first inspected match.
    fn precedes(&self, old: &Self) -> bool {
        if self.visible != old.visible { return self.visible }
        if self.rank != old.rank { return self.rank < old.rank }
        if self.visible { self.tx > old.tx } else { self.tx < old.tx }
    }
}

pub struct Flow {
    // Unique internal handle for session tags, thresholds and queued packets.
    pub id: u64,
    pub public_id: u64,
    pub interface: Option<std::sync::Arc<str>>,
    pub first_interface: Option<std::sync::Arc<str>>,
    pub last_packet: u64,
    // Rule indices from stream and transaction alerts on the current packet.
    pub(crate) pending_tags: Vec<crate::tag::Deferred>,
    pub(crate) alert_limit: u8,
    pub(crate) app_alerts: crate::hooks::Alerts,
    // A datagram or a TCP EOF can retire its data before the last
    // transaction inspector runs. Keep just the matching rule ranks.
    pub(crate) payload_matches: Option<Box<[Vec<usize>; 2]>>,
    pub(crate) packet_policy: Option<Box<crate::rules::config::Policy>>,
    pub(crate) packet_guess: Option<Box<crate::packet_tx::Cursor>>,
    pub reassembled: bool,
    pub detection: crate::app_proto::Detection,
    pub src: IpAddr,
    pub dst: IpAddr,
    pub context: Context,
    pub proto: Protocol,
    pub ports: [u16; 2],
    pub kind: u8,
    pub code: u8,
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub link: u32,
    pub packet_time: DateTime<Utc>,
    pub packet_carry: bool,
    pub packet_vlan: Option<Box<[u16]>>,
    pub start_carry: bool,
    pub end_carry: bool,
    pub timeout_time: DateTime<Utc>,
    pub timeout_carry: bool,
    pub spi: Option<u32>,
    macs: Option<Box<macs::Set>>,
    pub ttl: [[u8; 2]; 2],
    pub packets: [u64; 2],
    rate: Option<Box<rate::Tracker>>,
    pub bytes: [u64; 2],
    pub response: Option<(u8, u8)>,
    pub alerted: bool,
    pub vars: crate::variables::Variables,
    pub firewall: crate::firewall::State,
    pub action: Option<crate::rules::Action>,
    pub passive_drop: bool,
    // Per-packet actions can differ from the policy for later packets.
    pub(crate) packet_action: Option<Box<TransactionActions>>,
    pub packet_reject: Option<crate::verdict::Reject>,
    pub drop_logged: [bool; 2],
    pub urgent: Option<Box<crate::urgent::State>>,
    pub invalid_fin: bool,
    pub invalid_handshake: bool,
    pub syn_ack: Option<u32>,
    pub(crate) client_seq: Option<u32>,
    pub session: crate::stream_events::Session,
    pub progress: [crate::stream_size::Progress; 2],
    pub first_stream_packet: bool,
    awaiting_payload: bool,
    pub midstream: Option<crate::midstream::Policy>,
    packet_setup: bool,
    pub tcp_state: &'static str,
    pub flags: [u8; 2],
    pub gap: [bool; 2],
    pub gap_count: [u32; 2],
    pub skip_payload: bool,
    pub bypassed: bool,
    // The queue verdict can delegate a bypassed flow to the kernel.
    pub capture_bypass: bool,
    pub bypass_pending: bool,
    pub timestamps: [Option<u32>; 2],
    pub transfer: Option<Box<crate::ftp::data::Transfer>>,
    pub ftp: Option<Box<crate::ftp::State>>,
    pub smtp: Option<Box<crate::smtp::State>>,
    pub dns: Option<Box<crate::dns::State>>,
    pub smb: Option<Box<crate::smb::State>>,
    pub mqtt: Option<Box<crate::mqtt::State>>,
    pub tftp: bool,
    pub pgsql: Option<Box<crate::pgsql::PgsqlState>>,
    pub rdp: Option<Box<crate::rdp::State>>,
    pub rfb: Option<Box<crate::rfb::State>>,
    pub dcerpc: Option<Box<crate::dcerpc::State>>,
    pub nfs: Option<Box<crate::nfs::State>>,
    pub ldap: Option<Box<crate::ldap::State>>,
    pub enip: Option<Box<crate::enip::State>>,
    pub modbus: Option<Box<crate::modbus::State>>,
    pub dnp3: Option<Box<crate::dnp3::State>>,
    pub template: Option<Box<crate::template::State>>,
    pub pgsql_tls: bool,
    pub ldap_tls: bool,
    pub pop3_tls: bool,
    pub imap_tls: bool,
    pub imap: Option<Box<crate::imap::ImapState>>,
    pub datagram: Option<crate::datagram::Protocol>,
    pub snmp_version: Option<u8>,
    pub krb: Option<Box<crate::krb::State>>,
    pub websocket: Option<Box<crate::websocket::State>>,
    pub telnet: Option<Box<crate::telnet::State>>,
    pub pop3: Option<Box<crate::pop3::State>>,
    pub ike: Option<Box<crate::ike::State>>,
    pub quic: Option<Box<crate::quic::State>>,
    pub app_error: Option<ParserPolicy>,
    pub(crate) parser_failed: bool,
    pub reassembly_error: Option<ParserPolicy>,
    pub dhcp: bool,
    pub sip: Option<Box<crate::sip::State>>,
    pub ssh: Option<Box<crate::ssh::State>>,
    pub tls: Option<Box<crate::tls::State>>,
    pub tunnel: bool,
    pub connect_pending: bool,
    pub connect_http: Option<Box<crate::http::State>>,
    pub protocol_switching: bool,
    pub http2: Option<Box<crate::http2::State>>,
    pub http_limits: [usize; 2],
    pub file_magic: [Option<std::sync::Arc<str>>; 2],
    pub file_magic_prefilter: [bool; 2],
    pub file_hashes: crate::rules::FileHashes,
    pub http: Option<Box<crate::http::State>>,
    pub transactions: u64,
    pub raw: Option<Box<crate::stream::Inspection>>,
    pub payloads: Option<Box<crate::stream::History>>,
    pub streams: [Option<Box<crate::stream::Stream>>; 2],
    pub reason: &'static str,
    // Decide before EOF processing consumes any pending stream data.
    pub(crate) recycle: bool,
    deadline: DateTime<Utc>,
    // The one entry for this flow in Table::deadlines. While a flow
    // stays active we can defer moving it later until the next sweep.
    scheduled: DateTime<Utc>,
    // Protocol detection may orient a response-only capture to the
    // client. Seeing that direction alone does not establish a flow.
    seen: [bool; 2],
    direction_seen: [bool; 2],
    pub(crate) first_in_direction: bool,
    cached: bool,
    pub(crate) had_payload: bool,
}

pub(crate) fn needs_timeout(flow: &Flow, dir: usize, http_packets: bool) -> bool {
    // A firewall verdict suppresses further inspection on the worker.
    // It does not change ownership of a session with pending TCP work.
    if flow.proto != Protocol::Tcp || flow.bypassed || flow.tcp_state == "none" { return false }
    if flow.raw.as_ref().is_some_and(|raw| raw.awaiting_edge(flow, dir)) { return true }
    // A one-sided pickup initializes both sequence spaces. The unseen
    // side has not run a packet to disable its raw inspection group.
    // A pass before the peer's first packet skips rule-group
    // selection. Its raw cursor stays at the initial position.
    if (flow.packets[dir] == 0 || flow.session.skipped_group[dir]) && !flow.session.raw_disabled_at_start &&
            flow.progress[dir].isn().is_some_and(|isn| isn != u32::MAX) { return true }
    if flow.tcp_state == "syn_sent" && !flow.session.asynchronous {
        // A Fast Open SYN may fail allocation before the first
        // packet selects a raw inspection group.
        return dir == 0 && flow.session.fast_open && !flow.session.raw_disabled_at_start &&
            flow.session.stopped[dir] && flow.progress[dir].has_discarded_data()
    }
    let side = flow.streams[dir].as_ref();
    // Retained frames belong to the worker even when the parser and
    // raw stream have both reached the final ACK.
    if side.is_some_and(|s| s.pending_preview()) || dir == 1 && flow.detection.response_eof { return true }
    // A reset may itself carry data. Only outstanding bytes from
    // before the reset belong to application reassembly.
    // A failed parser leaves its last input behind if raw inspection
    // still owns the window. Only the raw cursor can request another
    // delivery of those bytes. Incomplete transactions remain separate.
    let parsing = flow.app_error.is_none() && !flow.detection.failed() && !flow.unidentified_tunnel() &&
        !flow.rdp.as_ref().is_some_and(|s| s.stopped) &&
        !flow.mqtt.as_ref().is_some_and(|s| s.stopped());
    let unread = side.is_some_and(|s| !s.frame_pending(flow, dir).is_empty()) &&
        // SMB can leave a partial record at its final depth. The
        // worker has already retired those segments. Pending frames
        // and transactions still request their own delivery.
        !(flow.progress[dir].at_depth() && (flow.smb.is_some() ||
            dir == 0 && flow.smtp.as_ref().is_some_and(|s| s.request_retired()))) &&
        (!flow.session.received_reset(1 - dir) || flow.session.reset_pending[dir]);
    // SMTP buffers a tentative server greeting before the port or
    // client probe confirms it. Its bytes still belong to the worker
    // even when the line reader has consumed its private copy.
    // Detection-only may also have released an unacknowledged
    // command without publishing its protocol yet.
    let pending_probe = (dir == 1 && flow.smtp.is_some() || flow.detection.probe_only()) &&
        flow.detection.name().is_none() && side.is_some_and(|s| s.consumed != 0);
    let first_delivery = flow.session.received_reset(dir) && flow.session.reset_before_parse &&
        flow.session.reset_pending[dir];
    // Track-only TLS has disabled raw inspection at the encryption
    // transition. The last plaintext window is no longer a reason to
    // schedule another timeout packet.
    let raw_enabled = !(flow.skip_payload && flow.tls.is_some());
    let pending = raw_enabled && flow.raw.as_ref().is_some_and(|raw| raw.pending_inspection(dir)) ||
        parsing && !flow.gap[dir] && (unread || first_delivery || pending_probe);
    let active = !matches!(flow.tcp_state, "syn_sent" | "syn_recv" | "closed");
    // A transaction that has not been retired by both parsers needs
    // inspection even if FIN or RST already closed the TCP session.
    let transaction = flow.tcp_state == "closed" && (flow.unfinished(dir) ||
            flow.pgsql.as_ref().is_some_and(|s| s.pending_terminal(dir)) ||
            flow.imap.as_ref().is_some_and(|s| s.pending_terminal(dir)) ||
            flow.dns.as_ref().is_some_and(|s| s.final_inspection.pending(dir)) ||
            flow.smtp.as_ref().is_some_and(|s| s.pending_request(dir))) ||
        flow.tls.as_ref().is_some_and(|t| t.needs_eof(flow, dir)) ||
        http_packets && (flow.http.as_ref().is_some_and(|s| s.needs_eof(dir)) ||
            flow.flags[1 - dir] & 4 != 0 && side.is_some_and(|s| s.consumed != 0));
    active || pending || transaction
}

impl Flow {
    /// A fast pattern requests type detection on each file in the
    /// group. Scalar rules can stop after the first matching file.
    pub(crate) fn magic_db(&self, dir: usize, inspected: bool) -> Option<&str> {
        if inspected || self.file_magic_prefilter[dir] { self.file_magic[dir].as_deref() } else { None }
    }

    // Protocols signal record boundaries even with no raw signatures
    // in this direction. A stream logger can observe that request until
    // a raw inspection pass consumes it.
    // A FIN advances next_seq without acknowledging the payload on
    // that segment. A one-sided passive parser must wait for EOF.
    pub(crate) fn async_fin_ack(&self, dir: usize) -> Option<u32> {
        if self.session.asynchronous && self.flags[dir] & 1 != 0 && self.tcp_state != "closed" {
            self.progress[1 - dir].last_ack()
        } else { None }
    }

    pub(crate) fn trigger_raw(&mut self, dir: usize) {
        if self.packet_action.is_none() && (self.action == Some(crate::rules::Action::Pass) || self.passive_drop) {
            if let Some(trace) = &mut self.session.trace_log { trace[dir].uninspected = true; }
        }
        self.session.trigger_raw(self.raw.as_deref_mut(), dir);
    }

    pub(crate) fn borrow_inline(&self, replay: &crate::driver::Replay, dir: usize) -> bool {
        replay.inline && !replay.firewall && self.session.disable_raw &&
            !self.session.asynchronous && !self.session.stopped[dir] && !self.skip_payload &&
            self.urgent.is_none() && !self.tunnel && !replay.log_frames
    }

    pub(crate) fn lossy(&self) -> bool {
        self.session.segment_loss || self.gap.contains(&true) || self.gap_count.iter().any(|&n| n > 0)
    }

    pub(crate) fn reset_inspection(&self) -> bool {
        self.session.reset_before_parse && self.session.received_reset(0) &&
            self.raw.as_ref().is_some_and(|raw| raw.pending(0))
    }

    fn unfinished(&self, dir: usize) -> bool {
        // SSH never reports the terminal transaction state. Encrypted
        // sessions stop at NEWKEYS until the final inspection.
        let reset_before_parse = self.session.reset_before_parse &&
            (self.session.received_reset(0) || self.session.received_reset(1));
        self.ssh.is_some() && !reset_before_parse ||
            self.http.as_ref().is_some_and(|s| s.unfinished(self, dir)) ||
            self.http2.as_ref().is_some_and(|s| s.unfinished(self, dir)) ||
            self.mqtt.as_ref().is_some_and(|s| s.unfinished(dir)) ||
            self.pgsql.as_ref().is_some_and(|s| s.unfinished()) ||
            self.enip.as_ref().is_some_and(|s| s.unfinished(dir)) ||
            self.krb.as_ref().is_some_and(|s| s.unfinished(dir)) ||
            self.rdp.as_ref().is_some_and(|s| s.pending_inspection[dir]) ||
            self.websocket.as_ref().is_some_and(|s| s.pending_inspection[dir]) ||
            self.rfb.as_ref().is_some_and(|s| s.unfinished(dir)) ||
            self.modbus.as_ref().is_some_and(|s| s.unfinished()) ||
            self.template.is_some() && self.firewall.skip_app ||
            self.dnp3.as_ref().is_some_and(|s| s.unfinished(dir)) ||
            self.nfs.as_ref().is_some_and(|s| s.unfinished(dir) ||
                !self.log_tx(crate::app_proto::App::Nfs, 0) && s.pending_log(dir)) ||
            self.smb.as_ref().is_some_and(|s| s.unfinished(dir)) ||
            self.ftp.as_ref().is_some_and(|s| s.unfinished(dir)) ||
            self.transfer.as_ref().is_some_and(|t| t.pending_inspection[dir] ||
                usize::from(t.reverse) == dir && t.awaits_eof(self)) ||
            self.imap.as_ref().is_some_and(|s| s.unfinished()) ||
            self.ldap.as_ref().is_some_and(|s| s.unfinished()) ||
            self.pop3.as_ref().is_some_and(|s| s.unfinished()) ||
            self.smtp.as_ref().is_some_and(|s| s.pending_transaction(dir)) ||
            self.dcerpc.as_ref().is_some_and(|s| s.unfinished(dir))
    }

    // AppLayerParserGetStateProgress returns the end state for a
    // direction cut short by TCP depth. The other side still has to
    // finish before logging and retiring the transaction.
    pub(crate) fn complete_at_depth(&self, ready: [bool; 2]) -> bool {
        (0..2).all(|dir| ready[dir] || self.progress[dir].at_depth())
    }

    // A truncated prefix may never identify a new protocol. The worker
    // continues flushing the original HTTP exchange until retirement.
    pub(crate) fn connect_at_depth(&self, inline: bool) -> bool {
        self.progress[0].at_depth() && (inline || self.progress[1].at_depth()) &&
            (self.connect_pending || self.session.change_at.is_some() && self.unidentified_tunnel())
    }

    // The visible offsets are the acknowledged prefixes in passive
    // mode and the received prefixes inline. A single packet can
    // acknowledge CONNECT and carry the first bytes of the tunnel.
    pub(crate) fn change_complete(&self, visible: [u32; 2], dir: usize, inline: bool) -> bool {
        let Some(at) = self.session.change_at else { return false };
        if visible == at { return false }
        if self.connect_pending && self.progress[0].at_depth() { return false }
        if self.unidentified_tunnel() {
            // The replacement protocol gets a separate probe limit
            // per direction, starting after the HTTP exchange.
            let side = if inline { dir } else { 1 - dir };
            return !self.connect_pending && visible[side].saturating_sub(at[side]) >= 4096
        }
        if (self.detection.started_as_ftp() || self.pop3_tls || self.imap_tls) &&
                self.tls.is_none() && !self.detection.probe_only() { return false }
        // Server SETTINGS can arrive before the HTTP/2 client preface.
        if self.http2.is_some() && visible[0] == at[0] { return false }
        if !self.tunnel { return true }
        if self.tls.is_some() {
            // If the client data was discarded, only an ACK of
            // the server stream can complete passive detection.
            return inline || !self.progress[0].at_depth() || visible[1] != at[1]
        }
        self.http.as_ref().is_some_and(|s| s.detected()) || self.http2.is_some() ||
            self.websocket.is_some() || self.ssh.is_some()
    }

    pub(crate) fn unidentified_tunnel(&self) -> bool {
        // An upgraded detection-only stream can have neither a
        // transaction nor a parser, even after a successful probe.
        self.tunnel && self.transactions == 0 && !self.detection.identified_without_parser() &&
            self.http.is_none() &&
            self.http2.is_none() && self.websocket.is_none() && self.ssh.is_none() && self.tls.is_none()
    }

    // During a negotiated upgrade the old parser has already finished.
    // Wire packets and detect/log flushes still see the old protocol
    // until the first bytes of the next stream become inspectable.
    pub(crate) fn pending_starttls(&self) -> Option<crate::app_proto::App> {
        self.session.change_at?;
        self.starttls_protocol()
    }

    pub(crate) fn starttls_protocol(&self) -> Option<crate::app_proto::App> {
        use crate::app_proto::App;
        if self.ldap_tls { Some(App::Ldap) }
        else if self.pgsql_tls { Some(App::Pgsql) }
        else if self.imap_tls { Some(App::Imap) }
        else if self.pop3_tls { Some(App::Pop3) }
        else if self.detection.started_as_ftp() || self.ftp.as_ref().is_some_and(|s| s.starttls) { Some(App::Ftp) }
        else if self.detection.started_as_smtp() || self.smtp.as_ref().is_some_and(|state| state.upgrading()) { Some(App::Smtp) }
        else { None }
    }

    pub(crate) fn failed_tls_gap(&self) -> bool {
        self.gap.contains(&true) && self.tls.is_some() && self.app_error.is_some()
    }

    pub(crate) fn changing_from_http(&self) -> bool {
        self.connect_pending || self.tunnel && self.session.change_at.is_some()
    }

    pub(crate) fn protocol_change(&self) -> bool {
        self.connect_pending || self.tunnel || self.imap_tls || self.ldap_tls ||
            self.pgsql_tls || self.pop3_tls || self.detection.upgrading()
    }

    pub(crate) fn inspection_finished(&self) -> bool {
        self.imap.as_ref().is_some_and(|s| s.compressed()) || self.bypassed && self.tls.is_some()
    }

    pub(crate) fn inspection_dropped(&self, ips: bool) -> bool {
        ips && (self.action == Some(crate::rules::Action::Drop) || self.firewall.blocked)
    }

    // Detection-only registration has no parser to consume the probe
    // prefix. Release it once the session has been identified so it
    // cannot cause a second delivery on a closed connection.
    pub(crate) fn finish_probe(&mut self) {
        self.session.borrowed_probe = false;
        for (dir, stream) in self.streams.iter_mut().enumerate() {
            let Some(stream) = stream else { continue };
            stream.feed_record(self.raw.as_deref(), dir, None, <[u8]>::len);
            stream.release_cursor();
        }
    }

    pub(crate) fn needs_reassembly(&self) -> bool {
        (0..2).any(|dir| needs_timeout(self, dir, false))
    }

    #[inline(always)]
    fn init(id: u64, public_id: u64, time: DateTime<Utc>, context: Context,
            proto: Protocol, [src, dst]: [IpAddr; 2], ports: [u16; 2]) -> Self {
        Flow {
            public_id,
            rate: None, cached: false, had_payload: false,
            id, interface: None, first_interface: None, last_packet: id, pending_tags: Vec::new(), detection: Default::default(), src, dst, context, proto, ports,
            kind: 0, code: 0, alert_limit: 15, app_alerts: Default::default(), payload_matches: None, packet_policy: None, packet_guess: None,
            start: time, end: time, link: 0, packet_time: time, timeout_time: time,
            packet_carry: false, timeout_carry: false, packet_vlan: None, start_carry: false, end_carry: false,
            spi: None, macs: None, ttl: [[255, 0]; 2], packets: [0; 2], bytes: [0; 2], response: None, alerted: false,
            firewall: Default::default(), vars: Default::default(), action: None, passive_drop: false, packet_action: None, packet_reject: None, drop_logged: [false; 2], tcp_state: "none", urgent: None, invalid_fin: false, invalid_handshake: false, syn_ack: None, client_seq: None, session: Default::default(), progress: Default::default(), packet_setup: true, first_stream_packet: true,
            awaiting_payload: false, reassembled: false, midstream: None,
            flags: [0; 2], gap: [false; 2], gap_count: [0; 2], skip_payload: false, bypassed: false, capture_bypass: false, bypass_pending: false, timestamps: [None; 2], transfer: None, ftp: None, smtp: None, dns: None, smb: None, mqtt: None, tftp: false, pgsql: None, rdp: None, rfb: None, dcerpc: None, nfs: None, ldap: None, enip: None, modbus: None, dnp3: None, template: None, pgsql_tls: false, ldap_tls: false, pop3_tls: false, imap_tls: false, imap: None, datagram: None, snmp_version: None, krb: None, websocket: None, telnet: None, pop3: None, ike: None, quic: None, app_error: None, parser_failed: false, reassembly_error: None, dhcp: false, sip: None, ssh: None, tls: None, http2: None, http_limits: [0; 2], file_magic: [None, None], file_magic_prefilter: [false; 2], file_hashes: Default::default(), http: None, tunnel: false, connect_pending: false, connect_http: None, protocol_switching: false, transactions: 0, raw: None, payloads: None, streams: [None, None], deadline: time, scheduled: time, reason: "shutdown", recycle: false, seen: [false; 2],
            direction_seen: [false; 2], first_in_direction: false,
        }
    }

    // A midstream ACK gives us a sequence space but no indication of
    // which endpoint initiated the connection. Reverse the accounting and
    // both reassemblers before admitting the first application segment.
    fn reverse_pickup(&mut self) {
        self.session.reversed_detection = !self.session.reversed_detection;
        self.session.reversed_tuple = !self.session.reversed_tuple;
        self.swap_endpoints();
    }

    // A datagram can establish the orientation after a failed probe
    // from the other endpoint. Keep its counters and probe result on
    // that endpoint, including the packet already accounted for here.
    pub(crate) fn reverse_datagram(&mut self) {
        self.swap_endpoints();
        self.detection.reverse_datagram();
        if let Some(matches) = &mut self.payload_matches { matches.swap(0, 1); }
    }

    fn swap_endpoints(&mut self) {
        std::mem::swap(&mut self.src, &mut self.dst);
        self.ports.swap(0, 1);
        self.ttl.swap(0, 1);
        self.packets.swap(0, 1);
        self.bytes.swap(0, 1);
        self.drop_logged.swap(0, 1);
        self.progress.swap(0, 1);
        if let Some(trace) = self.session.trace_log.as_mut() { trace.swap(0, 1); }
        if let Some(window) = &mut self.session.segments { window.reverse(); }
        self.session.stopped.swap(0, 1);
        self.session.probes.swap(0, 1);
        self.session.raw_requested.swap(0, 1);
        self.session.skipped_group.swap(0, 1);
        self.flags.swap(0, 1);
        self.timestamps.swap(0, 1);
        self.streams.swap(0, 1);
        if let Some(macs) = &mut self.macs { macs.swap(); }
        if let Some(rate) = &mut self.rate { rate.reverse(); }
        if let Some(raw) = &mut self.raw { raw.reverse(); }
        if let Some(urgent) = &mut self.urgent { urgent.reverse(); }
        if let Some(payloads) = &mut self.payloads { payloads.reverse(); }
        self.seen.swap(0, 1);
        self.direction_seen.swap(0, 1);
    }

    pub fn elephant(&self) -> [bool; 2] {
        self.rate.as_ref().map_or([false; 2], |tracker| tracker.marked)
    }

    // Buffered application bytes keep their session context through TCP FIN.
    // Datagram protocols are established once both directions have been seen.
    pub fn established(&self) -> bool {
        if self.proto != Protocol::Tcp { return matches!(self.flow_state(), FlowState::Established) }
        (self.session.asymmetric && !matches!(self.tcp_state, "none" | "syn_sent" | "syn_recv")) ||
            (self.seen == [true; 2] && self.flags.iter().all(|flags| flags & 0x10 != 0) && self.tcp_state != "syn_sent")
    }

    /// Tuple metadata for a callback that has no captured packet.
    pub fn endpoint_packet(&self, reverse: bool) -> Packet<'static> {
        let mut packet = Packet { context: self.context, src: self.src, dst: self.dst,
            proto: self.proto, ports: self.ports, ttl: 0, sctp: None, ignore_checksum: false,
            ip_header: &[], options: &[], header: &[], payload: &[] };
        if reverse {
            std::mem::swap(&mut packet.src, &mut packet.dst);
            packet.ports.reverse();
        }
        packet
    }

    // The reassembler must orient a server-first pickup immediately.
    // Before detection gets its first delivery, a wire signature still
    // sees the original tuple, including the initial packet direction.
    pub(crate) fn pending_orientation(&self, packet: &Packet) -> bool {
        self.session.reversed_detection && self.packets[0] == 0 &&
            self.detection.name().is_none() && !packet.payload.is_empty()
    }

    // Keep rejected resets in packet counts and traces. They cannot
    // acknowledge data or deliver the outstanding application records.
    pub(crate) fn rejected_reset(&self, packet: &Packet) -> bool {
        packet.proto == Protocol::Tcp && packet.header.get(13).is_some_and(|flags| flags & 4 != 0) &&
            !matches!(self.tcp_state, "closed" | "none")
    }

    // A reset can discard the only unacknowledged command before the
    // detector sees it. The synthetic EOF packet may still parse it.
    pub(crate) fn reset_before_command(&self, packet: &Packet) -> bool {
        self.session.reset_before_parse && self.transactions == 0 &&
            (self.ftp.is_some() || self.smtp.is_some()) && packet.proto == Protocol::Tcp &&
            packet.header.get(13).is_some_and(|flags| flags & 4 != 0)
    }

    pub(crate) fn invalid_reset(&self, packet: &Packet, reverse: bool) -> bool {
        if !self.rejected_reset(packet) { return false }
        // A valid client reset in SYN_SENT need not close the session.
        // A stale segment ignored before dispatch is not an invalid reset.
        !self.session.held_handshake && (self.tcp_state != "syn_sent" || reverse ||
            self.client_seq.is_none_or(|seq| packet.header[4..8] != seq.to_be_bytes()))
    }

    // An ACK from an earlier connection can arrive between a SYN and
    // the retry. It does not establish the peer's sequence or window.
    pub(crate) fn early_peer_ack(&self, packet: &Packet, reverse: bool) -> bool {
        reverse && self.tcp_state == "syn_sent" && packet.proto == Protocol::Tcp &&
            packet.header[13] & 0x17 == 0x10
    }

    // Keep the last policy on the flow, but apply the decision only
    // to packets which actually failed parser delivery.
    pub(crate) fn parser_failure(&mut self, counts: &mut crate::driver::Stats, proto: &'static str) {
        self.app_error = Some(counts.app_error_policy.unwrap_or(ParserPolicy::Ignore));
        if counts.ips && self.app_error == Some(ParserPolicy::DropPacket) {
            counts.firewall.parser_error(counts.packets);
        }
        if !self.parser_failed && counts.app_error_policy.is_some() {
            *counts.app_errors.entry(proto).or_default() += 1;
        }
        self.parser_failed = true;
    }

    /// Retiring a parser runs detection on synthetic packets for the
    /// two directions. Resume the triggering packet's queue and verdict
    /// after both deliveries, keeping changes to the flow itself.
    pub(crate) fn with_protocol_flush<T>(&mut self, inspect: impl FnOnce(&mut Self) -> T) -> T {
        let alerts = std::mem::take(&mut self.app_alerts);
        let action = self.packet_action.take();
        let switching = std::mem::replace(&mut self.protocol_switching, true);
        // The synthetic packets run before the current wire signature.
        // Preserve confirmed postmatches but isolate wire predicates.
        let pending = self.packet_policy.as_mut().map(|p| std::mem::take(&mut p.pending));
        let result = inspect(self);
        if let (Some(policy), Some(saved)) = (&mut self.packet_policy, pending) {
            policy.pending = saved;
        }
        self.protocol_switching = switching;
        self.packet_action = action;
        self.app_alerts = alerts;
        result
    }

    pub(crate) fn verdict(&self) -> Option<crate::rules::Action> {
        self.packet_action.as_ref().and_then(|d| d.verdict()).or(self.action)
    }

    pub(crate) fn transaction_passed(&self, rank: usize) -> bool {
        self.packet_action.as_ref().and_then(|d| d.pass).is_some_and(|stop| rank >= stop)
    }

    // All alerts on the matching packet share the resolved target.
    // It expires at the next packet even when the drop applies to a flow.
    pub(crate) fn record_reject(&mut self, target: Option<crate::verdict::Reject>) {
        if let Some(target) = target {
            self.packet_reject = Some(self.packet_reject.map_or(target, |current| current.min(target)));
        }
    }

    pub(crate) fn record_alert(&mut self, rank: usize, reverse: bool, counts: &mut crate::driver::Stats) -> bool {
        if !self.app_alerts.render(rank, reverse, self.alert_limit, counts) { return false }
        self.alerted = true;
        true
    }

    // A duplicate ACK after an orderly close cannot extend the
    // receive window. A session reopened after a reset can still do so.
    pub(crate) fn finished_close(&self) -> bool {
        self.session.previous == Some("closed") && self.tcp_state == "closed" &&
            self.flags.iter().all(|flags| flags & 1 != 0)
    }

    pub fn packet_established(&self) -> bool {
        if self.proto != Protocol::Tcp { return self.established() }
        // The packet's flow flag normally uses the state on entry.
        // A third ACK carrying in-order data clears packet_setup early.
        // A repeated SYN/RST on a closed tuple has passed setup even
        // when the peer reset the first SYN without a full handshake.
        !self.packet_setup && (self.established() || self.session.previous == Some("closed"))
    }

    // A payload on the final ACK can already match established rules,
    // but receive-window validation still uses the handshake state.
    pub(crate) fn window_established(&self) -> bool {
        self.tcp_state == "established" && self.session.previous != Some("syn_recv") &&
            self.packet_established()
    }

    pub(crate) fn update_window(&mut self, reverse: bool, packet: &Packet, established: bool,
                                base: Option<u32>, memory: &crate::memory::Pool) -> Option<&'static str> {
        // During a simultaneous open the second SYN updates the same
        // receive window as the first. Only a SYN/ACK can establish
        // the opposing window.
        let dir = if self.tcp_state == "syn_sent" && self.session.simultaneous {
            if packet.header[13] & 2 == 0 { return None }
            0
        } else { usize::from(reverse) };
        crate::stream_size::window_event(&mut self.progress, dir, packet, established, base, memory)
    }

    fn flow_state(&self) -> FlowState {
        if self.bypassed { return FlowState::Bypassed }
        if self.midstream.is_some() && self.tcp_state == "none" { return FlowState::New }
        let [a, b] = self.flags;
        if self.proto == Protocol::Tcp {
            if matches!(self.tcp_state, "syn_sent" | "syn_recv") { return FlowState::New }
            if matches!(self.tcp_state, "closed" | "last_ack" | "time_wait") {
                return FlowState::Closed;
            }
            if self.session.asymmetric && self.tcp_state != "none" { return FlowState::Established }
            if a & 0x10 == 0 || b & 0x10 == 0 {
                return FlowState::New;
            }
        }
        if self.seen == [true; 2] { FlowState::Established } else { FlowState::New }
    }

    pub fn state(&self) -> &'static str {
        match self.flow_state() {
            FlowState::New => "new",
            FlowState::Established => "established",
            FlowState::Closed => "closed",
            FlowState::Bypassed => "bypassed",
        }
    }
}

// Order matches the per-protocol timeout settings. Forced reuse has
// separate idle thresholds and always leaves the exact boundary live.
#[derive(Clone, Copy, PartialEq)]
enum FlowState { New, Established, Closed, Bypassed }

impl FlowState {
    fn evictable(self, end: DateTime<Utc>, now: DateTime<Utc>) -> bool {
        let seconds = match self {
            Self::New => 1,
            Self::Established => 5,
            Self::Closed => 3,
            Self::Bypassed => 29,
        };
        now.timestamp() - end.timestamp() > seconds
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParserPolicy { Ignore, DropPacket, PassPacket, DropFlow, PassFlow, Bypass, Reject, RejectBoth }

// Fragment and flow allocation failures occur before a flow is
// available. Explicit policies select packet actions. The built-in
// IPS fallback retains its flow action, which blocks the packet but
// has no matching per-packet exception counter.
#[derive(Clone, Copy)]
pub(crate) enum PacketPolicy {
    BuiltIn,
    Master(Option<ParserPolicy>),
    Local(Option<ParserPolicy>),
}

impl PacketPolicy {
    pub(crate) fn load(config: &BTreeMap<String, String>, key: &str) -> Result<Self> {
        if let Some(value) = config.get(key) {
            Ok(Self::Local(ParserPolicy::parse(Some(value))?))
        } else if let Some(master) = config.get("exception-policy") {
            Ok(Self::Master(ParserPolicy::parse(Some(master))?))
        } else { Ok(Self::BuiltIn) }
    }

    pub(crate) fn action(self, ips: bool) -> ParserPolicy {
        use ParserPolicy::*;
        match self {
            Self::BuiltIn => if ips { DropFlow } else { Ignore },
            Self::Master(Some(DropPacket | DropFlow)) if !ips => Ignore,
            Self::Local(value) | Self::Master(value) => match value {
                None if ips => DropPacket,
                None | Some(Bypass) => Ignore,
                Some(DropFlow) => DropPacket,
                Some(PassFlow) => PassPacket,
                Some(policy) => policy,
            },
        }
    }
}

impl ParserPolicy {
    fn load(config: &BTreeMap<String, String>, key: &str, ips: bool) -> Result<Option<Self>> {
        if let Some(direct) = config.get(key) { return Self::parse(Some(direct)) }
        // The master switch discards inherited drop policies in IDS.
        // An explicit per-resource setting retains its own semantics.
        match Self::parse(config.get("exception-policy"))? {
            Some(Self::DropFlow | Self::DropPacket) if !ips => Ok(Some(Self::Ignore)),
            value => Ok(value),
        }
    }

    pub(crate) fn parse(value: Option<&String>) -> Result<Option<Self>> {
        Ok(Some(match value.map(String::as_str) {
            Some("ignore") => Self::Ignore,
            Some("drop-packet") => Self::DropPacket,
            Some("pass-packet") => Self::PassPacket,
            Some("drop-flow") => Self::DropFlow,
            Some("pass-flow") => Self::PassFlow,
            Some("bypass") => Self::Bypass,
            Some("reject") => Self::Reject,
            Some("rejectboth") => Self::RejectBoth,
            Some("auto") | None => return Ok(None),
            Some(value) => anyhow::bail!("invalid exception policy {value}"),
        }))
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Ignore => "ignore",
            Self::DropPacket => "drop_packet",
            Self::PassPacket => "pass_packet",
            Self::DropFlow => "drop_flow",
            Self::PassFlow => "pass_flow",
            Self::Bypass => "bypass",
            Self::Reject => "reject",
            Self::RejectBoth => "reject_both",
        }
    }
}

#[derive(Clone)]
pub struct Policy {
    managers: maintenance::Managers,
    hash_seed: u32,
    spares: std::sync::Arc<memory::Spares>,
    rate: Option<rate::Policy>,
    pub urgent: crate::urgent::Policy,
    pub teredo: crate::decode::Teredo,
    pub tunnels: crate::tunnels::Settings,
    pub overlay: crate::overlay::Settings,
    pub alert_limit: usize,
    pub sample_checksums: bool,
    pub ignore_checksums: bool,
    pub ips: bool,
    pub midstream_policy: crate::midstream::Policy,
    pub inline: bool,
    pub(crate) detect_only: crate::app_proto::DetectionOnly,
    pub dns: [crate::app_proto::Probe; 2],
    pub llmnr: [crate::app_proto::Probe; 2],
    pub mdns: crate::app_proto::Probe,
    pub depth: usize,
    pub stream_cap: usize,
    pub(crate) reassembly_memory: crate::memory::Pool,
    pub(crate) flow_memory: crate::memory::Pool,
    pub(crate) defrag_memory: crate::memory::Pool,
    partition: Option<(usize, usize)>,
    pub(crate) stream_limits: crate::stream::Limits,
    pub(crate) stream_memory: crate::memory::Pool,
    session_prealloc: usize,
    pub(crate) segment_prealloc: usize,
    pub ftp: crate::ftp::Config,
    pub smb_enabled: bool,
    rpc_diagnostics: Vec<String>,
    pub smb_settings: crate::smb::Settings,
    pub ftp_enabled: bool,
    pub tftp: crate::app_proto::Probe,
    pub smtp: bool,
    pub mime: crate::smtp::Settings,
    pub log_frames: bool,
    pub mqtt_limit: Option<crate::mqtt::Limits>,
    pub dhcp: crate::app_proto::Probe,
    pub pgsql: Option<crate::pgsql::Settings>,
    pub rdp: Option<crate::rdp::Settings>,
    pub rfb: Option<crate::rfb::Settings>,
    pub dcerpc: [crate::config::ParserMode; 2],
    pub dcerpc_settings: crate::dcerpc::Settings,
    pub parser_policy: Option<ParserPolicy>,
    pub session_policy: Option<ParserPolicy>,
    pub reassembly_policy: Option<ParserPolicy>,
    memcap_policy: PacketPolicy,
    pub nfs: [Option<crate::nfs::Registration>; 2],
    pub ldap: crate::ldap::Settings,
    pub enip: [Option<crate::enip::Settings>; 2],
    pub modbus: Option<crate::modbus::Settings>,
    pub dnp3: Option<crate::dnp3::Settings>,
    pub template: crate::template::Settings,
    pub imap: crate::imap::Settings,
    pub datagram: crate::datagram::Registration,
    pub ike: crate::app_proto::Probe,
    pub pop3: crate::pop3::Settings,
    pub telnet: crate::app_proto::Probe,
    pub krb: [crate::app_proto::Probe; 2],
    pub quic: crate::quic::Settings,
    pub sip: [crate::config::ParserMode; 2],
    pub ssh: bool,
    pub chunk: [usize; 2],
    pub(crate) thresholds: crate::threshold::Limits,
    pub inspect_encrypted: bool,
    pub bypass_depth: bool,
    pub ssh_handling: crate::encryption::EncryptionHandling,
    pub bypass_tls: bool,
    pub hassh: bool,
    pub tls: bool,
    pub disable_ja3: bool,
    pub http: bool,
    pub max_layers: u8,
    pub defrag: crate::fragment::Settings,
    pub single: bool,
    pub(crate) replay_queues: usize,
    pub(crate) scheduler: crate::workers::scheduler::Scheduler,
    pub max_pending_packets: u64,
    pub packet_size: usize,
    pub guess_tx: bool,
    pub http_profiles: std::sync::Arc<crate::http::policy::Profiles>,
    pub websocket: Option<crate::websocket::Settings>,
    pub http2: bool,
    pub probes: crate::app_proto::TcpProbes,
    pub doh2: bool,
    pub h2_limits: crate::http2::Limits,
    pub midstream: bool,
    pub asynchronous: bool,
    pub max_syn: u8,
    pub max_synack: u8,
    pub check_overlap: bool,
    pub raw_enabled: bool,
    pub detection_enabled: bool,
    pub drop_invalid: bool,
    pub(crate) host_policies: crate::stream::Policies,
    pub liberal_timestamps: bool,
    capacity: memory::Capacity,
    pub(crate) ethernet: bool,
    vlan: bool,
    pub(crate) recursion: bool,
    timeouts: [[[u32; 4]; 4]; 2],
}

// Size the optional hot tuple cache from the Rust record, both index
// entries and space for tree nodes. Admission uses the release slot size.
const EXPANDED: usize = size_of::<Flow>() + 2 * size_of::<Key>() + size_of::<DateTime<Utc>>() + 128;

pub(crate) use crate::config::size::byte_size;

impl Policy {
    // One-sided tracking permits pickup at a SYN/ACK. An ordinary
    // ACK or a FIN with payload still needs midstream pickup enabled.
    pub(crate) fn pickup_enabled(&self, flags: u8) -> bool {
        self.midstream || self.asynchronous && flags & 0x13 == 0x12
    }

    fn default_action(&self) -> ParserPolicy {
        if self.ips { ParserPolicy::DropFlow } else { ParserPolicy::Ignore }
    }

    pub(crate) fn session_action(&self) -> ParserPolicy {
        self.session_policy.unwrap_or_else(|| self.default_action())
    }

    pub(crate) fn reassembly_action(&self) -> ParserPolicy {
        self.reassembly_policy.unwrap_or_else(|| self.default_action())
    }

    pub(crate) fn parser_action(&self) -> ParserPolicy {
        self.parser_policy.unwrap_or_else(|| self.default_action())
    }

    // Reserve all workers before the first packet. Otherwise a busy
    // worker can consume the memory needed by one still starting up.
    pub(crate) fn reserve_sessions(&self, workers: usize) -> Result<crate::memory::Charge> {
        self.session_prealloc.checked_mul(workers)
            .and_then(|n| n.checked_mul(sessions::SLOT))
            .and_then(|bytes| self.stream_memory.claim(bytes))
            .ok_or_else(|| anyhow::anyhow!("failed to setup/expand stream session pool. Expand stream.memcap?"))
    }

    pub fn memcap_action(&self) -> ParserPolicy {
        self.memcap_policy.action(self.ips)
    }

    fn current_capacity(&self) -> memory::Capacity {
        let mut cap = self.capacity;
        cap.bytes = self.flow_memory.limit();
        match self.partition {
            Some((i, n)) => cap.partition(i, n),
            None => cap,
        }
    }

    pub fn slots(&self) -> usize { self.current_capacity().slots() }

    #[cfg(unix)]
    pub(crate) fn flow_initial(&self) -> usize { self.capacity.initial() }

    // Sample once per dispatch clock. All owners walk the same hash
    // range, even before each has published its first reservation.
    pub(crate) fn manager_pressure(&self) -> u32 {
        let mut memory = crate::driver::Memory::default();
        memory.include(self.flow_memory.used().max(self.capacity.initial()), self.flow_memory.limit());
        memory.include(self.reassembly_memory.used(), self.reassembly_memory.limit());
        memory.include(self.stream_memory.used(), self.stream_memory.limit());
        memory.pressure
    }

    pub fn flow_cap(&self) -> usize { self.current_capacity().bytes }

    pub fn partition(&self, i: usize, n: usize) -> Self {
        let mut policy = self.clone();
        policy.partition = Some((i, n));
        policy
    }

    pub fn affinity(&self, packet: &Packet) -> u64 {
        if self.scheduler == crate::workers::scheduler::Scheduler::IpPair {
            return crate::workers::scheduler::pair(packet.src, packet.dst)
        }
        let embedded = packet.flow_quote().ok().flatten();
        let packet = embedded.as_ref().unwrap_or(packet);
        // Keep the envelopes of IP tunnels and configured overlays with
        // their children, even if the UDP source port changes or a
        // different Teredo relay carries the reply.
        if matches!(packet.proto, Protocol::IpTunnel(_)) || self.teredo.shared_owner(packet) ||
                (packet.proto == Protocol::Udp && packet.ports.iter().any(|&p| self.overlay.tunnel_port(p))) {
            return 0;
        }
        let mut key = Key::new(packet, self.vlan, self.recursion);
        if self.scheduler.group_ftp(packet) {
            key.endpoints[0].1 = 0xfedc;
            key.endpoints[1].1 = 0xba98;
        }
        u64::from(key.tuple_hash(self.hash_seed))
    }

    #[cfg(test)]
    pub fn from_config(config: &BTreeMap<String, String>) -> Result<Self> {
        let settings = crate::http::policy::settings(config.iter().map(|(k, v)| (k, Some(v))));
        let mut policy = Self::with_http(config, crate::http::policy::Profiles::load(&settings, config, false, false)?, false, false)?;
        policy.tunnels = crate::tunnels::Settings::load(config, true, false, &[])?.0;
        Ok(policy)
    }

    pub(crate) fn with_http(config: &BTreeMap<String, String>,
            http_profiles: std::sync::Arc<crate::http::policy::Profiles>, random: bool, ips: bool) -> Result<Self> {
        let scheduler = crate::workers::scheduler::Scheduler::load(config)?;
        let cap = config.get("flow.memcap").map_or("32 MiB", String::as_str).trim();
        let bytes = byte_size(cap)?;
        let depth = crate::config::size::size_u32(config.get("stream.reassembly.depth")
            .map_or("1 MiB", String::as_str))? as usize;
        let rate = rate::Policy::parse(config)?;
        let ethernet = config.iter().any(|(k, v)| k.starts_with("outputs.") &&
            k.strip_suffix(".eve-log.ethernet").is_some_and(|prefix|
                crate::config::boolean(v) == Some(true) && config.get(&format!("{prefix}.eve-log.enabled"))
                    .and_then(|s| crate::config::boolean(s)) != Some(false)));
        let extensions = usize::from(ethernet) + usize::from(rate.is_some());
        let capacity = memory::Capacity::load(config, bytes, extensions)?;
        let hash_seed = if random {
            use std::hash::{BuildHasher, RandomState};
            RandomState::new().hash_one("flow") as u32
        } else { 0 };
        let vlan = match config.get("vlan.use-for-tracking").map(String::as_str) {
            Some("false" | "no" | "0") => false,
            None | Some("true" | "yes" | "1") => true,
            _ => anyhow::bail!("invalid vlan.use-for-tracking"),
        };
        let recursion = match config.get("decoder.recursion-level.use-for-tracking").map(String::as_str) {
            Some("false" | "no" | "0") => false,
            None | Some("true" | "yes" | "1") => true,
            _ => anyhow::bail!("invalid decoder.recursion-level.use-for-tracking"),
        };
        let mut timeouts = [[[30, 300, 0, 100]; 4], [[10, 100, 0, 50]; 4]];
        timeouts[0][1][2] = 10;
        timeouts[1][1][2] = 5;
        for (table, prefix) in timeouts.iter_mut().zip(["", "emergency-"]) {
            for (row, proto) in table.iter_mut().zip(["default", "tcp", "udp", "icmp"]) {
                for (value, state) in row.iter_mut().zip(["new", "established", "closed", "bypassed"]) {
                    if let Some(s) = config.get(&format!("flow-timeouts.{proto}.{prefix}{state}")) {
                        *value = s.parse()?;
                    }
                }
            }
        }
        use crate::config::{flag, integer_or};
        let inline = flag(config, "stream.inline", false);
        let probes = |name, port| -> Result<_> {
            Ok([crate::app_proto::Probe::load(config, name, "udp", port)?,
                crate::app_proto::Probe::load(config, name, "tcp", port)?])
        };
        let detect_only = crate::app_proto::DetectionOnly::load(config)?;
        let dns = probes("dns", "53")?;
        let llmnr = probes("llmnr", "5355")?;
        let mdns = crate::app_proto::Probe::load(config, "mdns", "udp", "5353")?;
        let enabled = |name| !matches!(config.get(&format!("app-layer.protocols.{name}.enabled")).map(String::as_str), Some("false" | "no"));
        let log_frames = config.iter().any(|(k,v)| k.contains(".eve-log.types.") &&
            ((k.ends_with(".frame.enabled") && matches!(v.as_str(), "yes" | "true")) ||
                (v == "frame" && !config.contains_key(&format!("{k}.frame.enabled")))));
        let mqtt_limit = crate::mqtt::Limits::load(config)?;
        let midstream = flag(config, "stream.midstream", false);
        let probes = crate::app_proto::TcpProbes::load(config, &dns[1], midstream)?;
        let asynchronous = flag(config, "stream.async-oneside", false);
        let hassh = flag(config, "app-layer.protocols.ssh.hassh", false);
        let bypass_depth = flag(config, "stream.bypass", false);
        let ssh_handling = config.get("app-layer.protocols.ssh.encryption-handling")
            .and_then(|v| v.parse().ok())
            .unwrap_or(crate::encryption::EncryptionHandling::ENCRYPTION_HANDLING_TRACK_ONLY);
        let chunk = chunks::load(config, random)?;
        let thresholds = crate::threshold::Limits::load(config)?;
        let pending = integer_or(config, "max-pending-packets", 1024)?;
        ensure!((1..=2_147_483_648).contains(&pending),
            "Maximum max-pending-packets setting is 2147483648 and must be greater than 0.");
        let max_pending_packets = pending as u64;
        let packet_size = crate::config::packet_size(config)?;
        let single = config.get("runmode").is_some_and(|value| value == "single");
        let max_layers = config.get("decoder.max-layers").map_or(16, |value| value.parse().unwrap_or_else(|_| {
            eprintln!("Warning: Invalid value for decoder.max-layers");
            16
        }));
        let guess_tx = flag(config, "detect.guess-applayer-tx", false);
        // Explicit handling wins even when its value selects the
        // tracking default. Older configurations used a boolean.
        let handling = config.get("app-layer.protocols.tls.encryption-handling").map(String::as_str);
        let bypass_tls = match handling {
            Some(mode) => mode == "bypass",
            None => flag(config, "app-layer.protocols.tls.no-reassemble", flag(config, "tls.no-reassemble", false)),
        };
        let inspect_encrypted = crate::tls::inspect_encrypted(config);
        let session_policy = ParserPolicy::load(config, "stream.memcap-policy", ips)?;
        let reassembly_policy = ParserPolicy::load(config, "stream.reassembly.memcap-policy", ips)?;
        let session_prealloc = integer_or(config, "stream.prealloc-sessions", 2048)? as u32 as usize;
        let segment_prealloc = crate::stream::segments::load(config)?;
        let stream_memory = crate::memory::Pool::new(
            config.get("stream.memcap").map(|v| byte_size(v)).transpose()?.unwrap_or(64 * 1024 * 1024));
        let stream_cap = config.get("stream.reassembly.memcap").map(|v| byte_size(v)).transpose()?
            .unwrap_or(crate::stream::DEFAULT_CAP);
        let stream_cap = if stream_cap == 0 { usize::MAX } else { stream_cap };
        let alert_limit = config.get("packet-alert-max").and_then(|v| v.parse::<u8>().ok())
            .filter(|&v| v > 0).unwrap_or(15).into();
        let datagram = crate::datagram::Registration::load(config)?;
        let dhcp = crate::app_proto::Probe::load(config, "dhcp", "udp", "67,68")?;
        let tftp = crate::app_proto::Probe::load(config, "tftp", "udp", "69")?;
        let krb = [crate::app_proto::Probe::load(config, "krb5", "udp", "88")?,
            crate::app_proto::Probe::load(config, "krb5", "tcp", "88")?];
        let websocket = enabled("websocket").then(|| crate::websocket::Settings::load(config)).transpose()?;
        let telnet = crate::app_proto::Probe::load(config, "telnet", "tcp", "23")?;
        let pop3 = crate::pop3::Settings::load(config)?;
        let ike = crate::app_proto::Probe::load(config, "ike", "udp", "500")?;
        let parser_policy = ParserPolicy::load(config, "app-layer.error-policy", ips)?;
        let memcap_policy = PacketPolicy::load(config, "flow.memcap-policy")?;
        let max_syn = u8::try_from(integer_or(config, "stream.max-syn-queued", 10)?).unwrap_or(10);
        let max_synack = u8::try_from(integer_or(config, "stream.max-synack-queued", 5)?).unwrap_or(5);
        let check_overlap = flag(config, "stream.reassembly.check-overlap-different-data", false);
        let liberal_timestamps = flag(config, "stream.liberal-timestamps", true);
        let raw_enabled = flag(config, "stream.reassembly.raw", true);
        let drop_invalid = flag(config, "stream.drop-invalid", true);
        let defrag = crate::fragment::Settings::load(config)?;
        let dcerpc = crate::config::transports(config, "dcerpc")?;
        let mut rpc_diagnostics = Vec::new();
        let dcerpc_settings = crate::dcerpc::Settings::load(config, dcerpc[1].enabled(), &mut rpc_diagnostics);
        let smb_settings = crate::smb::Settings::register(config, &mut rpc_diagnostics)?;
        Ok(Self {
            reassembly_memory: crate::memory::Pool::new(stream_cap),
            flow_memory: crate::memory::Pool::new(bytes), partition: None,
            defrag_memory: crate::memory::Pool::new(defrag.limit()),
            hash_seed, managers: Default::default(), spares: capacity.spares(), ethernet, session_policy, reassembly_policy, stream_limits: crate::stream::Limits::load(config)?, stream_memory, session_prealloc, segment_prealloc, detect_only, max_pending_packets, packet_size, max_syn, max_synack, check_overlap, raw_enabled, detection_enabled: !flag(config, "engine.disable-detection", false), drop_invalid, host_policies: crate::stream::Policies::load(config)?, liberal_timestamps, parser_policy, memcap_policy, ike, pop3, telnet, websocket, krb, quic: crate::quic::Settings::load(config)?, urgent: crate::urgent::Policy::load(config)?, tunnels: Default::default(), pgsql: crate::pgsql::Settings::load(config)?, rdp: crate::rdp::Settings::load(config)?, rfb: crate::rfb::Settings::load(config)?, dcerpc, dcerpc_settings, nfs: crate::nfs::Registration::load(config, midstream)?, ldap: crate::ldap::Settings::load(config)?, enip: crate::enip::Settings::load(config)?, modbus: crate::modbus::Settings::load(config)?, dnp3: crate::dnp3::Settings::load(config)?, template: crate::template::Settings::load(config)?, imap: crate::imap::Settings::load(config)?, datagram, llmnr, mdns, teredo: crate::decode::Teredo::load(config)?, overlay: crate::overlay::Settings::load(config)?, alert_limit, depth, stream_cap, midstream_policy: Default::default(), sample_checksums: false, ignore_checksums: false, ips, inspect_encrypted, bypass_tls, http_profiles, max_layers, defrag, single, replay_queues: 0, scheduler, guess_tx, chunk, thresholds, bypass_depth, ssh_handling, ftp: crate::ftp::Config::load(config)?, smb_enabled: enabled("smb"), smb_settings, rpc_diagnostics, ftp_enabled: enabled("ftp"), tftp, mime: crate::smtp::Settings::load(config), smtp: enabled("smtp"), log_frames, mqtt_limit, dhcp, sip: crate::config::transports(config, "sip")?, ssh: enabled("ssh"), hassh, midstream, asynchronous, tls: enabled("tls"),
            disable_ja3: matches!(config.get("app-layer.protocols.tls.ja3-fingerprints").map(String::as_str), Some("no" | "false" | "0")), http: enabled("http"), http2: enabled("http2"), probes, doh2: enabled("doh2"), h2_limits: crate::http2::Limits::load(config)?, rate, capacity, vlan, recursion, timeouts, inline, dns })
    }

    fn deadline(&self, flow: &Flow, emergency: bool) -> DateTime<Utc> {
        self.expires(flow.proto, flow.flow_state(), flow.end, emergency)
    }

    fn expires(&self, proto: Protocol, state: FlowState, end: DateTime<Utc>, emergency: bool) -> DateTime<Utc> {
        let row = match proto {
            // FlowGetProtoMapping only assigns IP protocol 1 to
            // the ICMP row. ICMPv6 follows the default timeouts.
            Protocol::IpTunnel(_) | Protocol::Fragment(_) | Protocol::Other(_) | Protocol::Gre |
                Protocol::Esp | Protocol::Igmp | Protocol::Sctp | Protocol::Icmp6 => 0,
            Protocol::Tcp => 1,
            Protocol::Udp => 2,
            Protocol::Icmp => 3,
        };
        let seconds = self.timeouts[usize::from(emergency)][row][state as usize];
        end + TimeDelta::seconds(seconds.into())
    }
}

pub struct Table {
    retiring: std::collections::VecDeque<Key>,
    local: std::collections::VecDeque<compact::Timeout>,
    policy: Policy,
    sessions: sessions::Sessions,
    pressure: memory::Pressure,
    rows: maintenance::Rows,
    reservation: crate::memory::Charge,
    storage: Option<crate::memory::Pool>,
    active: Option<Key>,
    // New IPv4 UDP tuples and borrowed compact records use the active
    // key until we know which index needs to keep the inspected flow.
    pending: Option<Flow>,
    cached: usize,
    compact: compact::Index,
    // Flow includes the per-protocol state. Keep it out of the index
    // nodes so rebalancing and lookup touch only keys and pointers.
    flows: BTreeMap<Key, Box<Flow>>,
    deadlines: BTreeSet<(DateTime<Utc>, Key)>,
    pub total: usize,
    pub protocols: crate::stats::Flows,
}

enum Removal {
    Manager,
    Worker(&'static str),
}

#[cfg(unix)]
fn flow_stats(packets: [u64; 2], bytes: [u64; 2], start: DateTime<Utc>, end: DateTime<Utc>) -> serde_json::Value {
    serde_json::json!({
        "pkts_toserver": packets[0], "pkts_toclient": packets[1],
        "bytes_toserver": bytes[0], "bytes_toclient": bytes[1],
        "age": end.timestamp() - start.timestamp(),
    })
}

impl Table {
    pub(crate) fn replay_queue_key(&self, packet: &Packet) -> Option<u64> {
        (packet.proto.wants_flow() || self.policy.scheduler == crate::workers::scheduler::Scheduler::IpPair)
            .then(|| self.policy.affinity(packet))
    }

    pub fn new(policy: Policy) -> Self {
        let storage = (policy.ethernet || policy.rate.is_some()).then(|| crate::memory::Pool::new(policy.flow_cap()));
        let reservation = policy.flow_memory.tracker();
        let sessions = sessions::Sessions::new(&policy.stream_memory);
        Self { local: Default::default(),
            rows: maintenance::Rows::for_policy(&policy), retiring: Default::default(), policy, reservation, sessions, storage, pressure: Default::default(), active: None, pending: None, cached: 0, compact: Default::default(), flows: BTreeMap::new(), deadlines: BTreeSet::new(), total: 0, protocols: Default::default() }
    }

    // Administrative lookups are infrequent. Read the owning table
    // directly without adding a second flow index to the packet path.
    #[cfg(unix)]
    pub(crate) fn lookup_id(&self, id: u64) -> Option<serde_json::Value> {
        self.pending.iter().chain(self.flows.values().map(Box::as_ref)).find(|f| f.public_id == id)
            .map(|f| flow_stats(f.packets, f.bytes, f.start, f.end))
            .or_else(|| self.compact.lookup_id(id))
    }

    pub(crate) fn worker(policy: Policy) -> Self {
        let mut table = Self::new(policy);
        // An ordered AutoFP replay still holds the session reservation
        // for every configured queue. reserve_sessions validated the size.
        table.sessions.preallocated(table.policy.session_prealloc * table.policy.replay_queues.max(1));
        table
    }

    pub(crate) fn session_counts(&self) -> sessions::Counters { self.sessions.counters }

    #[cfg(test)]
    pub fn into_flows(self) -> impl Iterator<Item = Flow> {
        self.shutdown(|_| false).unwrap().0
    }

    pub(crate) fn shutdown(mut self, pending: impl Fn(&Flow) -> bool)
            -> std::io::Result<(impl Iterator<Item = Flow>, sessions::Counters)> {
        self.index_pending();
        // FlowRemoveHash delivers pending TCP work before FlowCleanupHash
        // hands the rest to the recycler. Use the existing sparse index
        // for both passes, including compact and full entries in one row.
        self.deadlines.clear();
        enum Work {
            Full(Box<Flow>),
            Compact(usize),
        }
        let mut worker = 0;
        let mut recycler = 0;
        let mut compact = self.compact.drain();
        let mut work = self.rows.extract(|key| {
            if let Some(flow) = self.flows.get(key) {
                let flush = pending(flow);
                if flow.session.slot.allocated {
                    if flush || flow.session.segments.as_ref().is_some_and(|w| w.pending()) {
                        worker += 1;
                    } else {
                        recycler += 1;
                    }
                }
                return flush.then(|| Work::Full(self.flows.remove(key).unwrap()))
            }
            if key.proto != Protocol::Tcp { return None }
            // An established session needs worker EOF even without data.
            if let Some(index) = compact.pending(key) {
                worker += 1;
                Some(Work::Compact(index))
            } else {
                recycler += 1;
                None
            }
        }).into_iter();
        self.sessions.drain(worker, recycler);
        let mut keys = self.rows.into_keys();
        let records = std::iter::from_fn(move || {
            if let Some(job) = work.next() {
                return Some(match job {
                    Work::Full(flow) => *flow,
                    Work::Compact(index) => compact.take(index),
                })
            }
            let key = keys.next()?;
            let mut flow = match self.flows.remove(&key) {
                Some(flow) => *flow,
                None => compact.recycle(&key),
            };
            flow.recycle = true;
            Some(flow)
        });
        Ok((records, self.sessions.counters))
    }

    fn len(&self) -> usize {
        self.flows.len() + self.compact.len() + usize::from(self.pending.is_some())
    }

    fn due(&mut self, time: DateTime<Utc>) -> bool {
        self.index_pending();
        let compact_due = self.compact.due(time);
        // Each index entry is a lower bound. Restore the true minimum
        // before merging the two indexes, including after a clock jump.
        while let Some(&(at, key)) = self.deadlines.first() {
            if at > time { break }
            let flow = self.flows.get_mut(&key).unwrap();
            if flow.deadline == at { return true }
            debug_assert!(at < flow.deadline);
            self.deadlines.pop_first();
            flow.scheduled = flow.deadline;
            self.deadlines.insert((flow.scheduled, key));
        }
        compact_due
    }

    fn first(&mut self) -> Option<(DateTime<Utc>, Key)> {
        self.index_pending();
        self.deadlines.first().copied().into_iter().chain(self.compact.first()).min()
    }

    fn detach_full(&mut self, key: &Key) -> Option<Box<Flow>> {
        if self.active == Some(*key) { self.active = None; }
        let flow = self.flows.remove(key)?;
        self.cached -= usize::from(flow.cached);
        self.deadlines.remove(&(flow.scheduled, *key));
        Some(flow)
    }

    fn remove_key(&mut self, key: &Key, removal: Removal) -> Option<Flow> {
        let mut flow = if let Some(f) = self.detach_full(key) {
            *f
        } else {
            self.compact.remove(key)?
        };
        // A lookup can expire its own flow between manager sweeps. It
        // uses the worker cache even if there is no pending reassembly.
        match removal {
            Removal::Manager => {
                flow.reason = "timeout";
                // The manager sends dropped IPS flows straight to
                // recycling. Shutdown has a separate ownership pass.
                flow.recycle = flow.inspection_dropped(self.policy.ips) || !flow.needs_reassembly();
            }
            Removal::Worker(reason) => flow.reason = reason,
        }
        self.rows.remove(flow.public_id, key, matches!(removal, Removal::Manager), !flow.recycle);
        self.pressure.release(&self.policy.spares, flow.recycle);
        if flow.recycle && !flow.session.segments.as_ref().is_some_and(|w| w.pending()) {
            if flow.session.slot.allocated { self.sessions.drain(0, 1); }
        } else {
            self.sessions.release(&flow.session.slot);
        }
        Some(flow)
    }

    pub fn expire(&mut self, time: DateTime<Utc>) -> Option<Flow> {
        if self.due(time) {
            let (_, key) = self.first()?;
            return self.remove_key(&key, Removal::Manager);
        }
        self.recover();
        None
    }

    // A lookup walks the row until it finds a live matching flow.
    // Timed-out entries visited on the way belong to the worker even
    // when the incoming packet is for another tuple.
    pub(crate) fn expire_row(&mut self, packet: &Packet, time: DateTime<Utc>) {
        if !self.due(time) { return }
        let quote = packet.flow_quote().ok().flatten();
        let key = Key::new(quote.as_ref().unwrap_or(packet), self.policy.vlan, self.policy.recursion);
        let hash = key.tuple_hash(self.policy.hash_seed);
        self.rows.expire(hash, &key, |member| {
            let waiting = if let Some(flow) = self.flows.get(member) {
                if flow.deadline > time { return false }
                let flow = self.flows.remove(member).unwrap();
                self.cached -= usize::from(flow.cached);
                self.deadlines.remove(&(flow.scheduled, *member));
                compact::Timeout::from_full(member, flow)
            } else {
                let Some(timeout) = self.compact.detach(member, time) else { return false };
                timeout
            };
            if self.active == Some(*member) { self.active = None; }
            self.local.push_back(waiting);
            true
        });
    }

    #[cfg(test)]
    fn expire_matching(&mut self, packet: &Packet, time: DateTime<Utc>) -> Option<Flow> {
        self.expire_row(packet, time);
        self.local_timeout()
    }

    pub(crate) fn has_local_timeouts(&self) -> bool { !self.local.is_empty() }

    pub(crate) fn local_timeout(&mut self) -> Option<Flow> {
        let waiting = self.local.pop_front()?;
        let flow = waiting.finish();
        self.pressure.release(&self.policy.spares, false);
        self.sessions.release(&flow.session.slot);
        Some(flow)
    }

    pub fn defer_reuse(&mut self, p: &Packet) -> bool {
        if p.proto != Protocol::Tcp || p.header[13] & 0x17 != 2 { return false }
        let key = Key::new(p, self.policy.vlan, self.policy.recursion);
        if self.compact.tcp != 0 { self.prepare(&key); }
        let Some(prior) = self.flows.get(&key) else { return false };
        let same_dir = (prior.src, prior.ports[0]) == (p.src, p.ports[0]);
        let seq = u32::from_be_bytes(p.header[4..8].try_into().unwrap());
        if !(same_dir && prior.session.ignored_syn_data) &&
                (!matches!(prior.tcp_state, "last_ack" | "time_wait" | "closed") ||
                (same_dir && prior.progress[0].isn() == Some(seq))) {
            return false
        }
        // Keep the old session and its reservations until the worker
        // has processed the packet that replaces this tuple.
        let old = self.detach_full(&key).unwrap();
        self.rows.remove(old.public_id, &key, false, true);
        self.local.push_back(compact::Timeout::reused(old));
        true
    }

    /// Look up a packet without counting it or advancing its state twice.
    #[cfg(test)]
    fn carrier(&mut self, packet: &Packet) -> Option<(&mut Flow, bool)> {
        let key = Key::new(packet, self.policy.vlan, self.policy.recursion);
        self.prepare(&key);
        let flow = self.flows.get_mut(&key)?;
        let reverse = (flow.src, flow.ports[0]) != (packet.src, packet.ports[0]);
        Some((flow, reverse))
    }

    #[cfg(test)]
    pub fn track(&mut self, packet: &Packet, time: DateTime<Utc>, id: u64, size: usize)
        -> Result<Option<(&mut Flow, bool)>, &'static str> {
        self.track_filtered(packet, time, id, size, None, |_, _| true)
    }

    pub fn track_filtered(&mut self, packet: &Packet, time: DateTime<Utc>, id: u64, size: usize,
                          ethernet: Option<&mut macs::Observation>,
                          inspect: impl FnOnce(&mut Flow, bool) -> bool)
        -> Result<Option<(&mut Flow, bool)>, &'static str> {
        // Only ICMPv4 destination unreachable is attributed to the quoted flow. ICMPv6
        // messages, including Packet Too Big, get their own flow.
        let embedded = packet.flow_quote()?;
        if packet.is_ipv4_error() && embedded.is_none() {
            return Ok(None);
        }
        let p = embedded.as_ref().unwrap_or(packet);
        let key = Key::new(p, self.policy.vlan, self.policy.recursion);
        self.prepare_packet(&key);
        let storage = self.storage.as_ref().map(|pool| (pool, self.storage_room(&key)));
        #[derive(PartialEq)]
        enum Location { Pending, New, Indexed }
        let (flow, location) = match &mut self.pending {
            Some(flow) => (flow, Location::Pending),
            slot @ None => match self.flows.entry(key) {
            std::collections::btree_map::Entry::Occupied(entry) => (entry.into_mut().as_mut(), Location::Indexed),
            std::collections::btree_map::Entry::Vacant(_) if packet.is_ipv4_error() => return Ok(None),
            std::collections::btree_map::Entry::Vacant(entry) => {
                self.pressure.acquire(&self.policy.spares, time.timestamp());
                self.total += 1;
                self.protocols.add(p.proto);
                let dns = &self.policy.dns[usize::from(p.proto == Protocol::Tcp)];
                let local_response = p.proto == Protocol::Udp && p.ports[0] != p.ports[1] &&
                    p.payload.get(2).is_some_and(|flags| flags & 0x80 != 0) &&
                    (self.policy.llmnr[0].response(p, self.policy.midstream) || dns.response(p, self.policy.midstream));
                let response = local_response ||
                    (self.policy.asynchronous && self.policy.midstream_policy.permits_pickup() &&
                        p.proto == Protocol::Tcp && p.header[13] & 0x12 == 0x12) ||
                    self.policy.midstream &&
                    // A SYN establishes the initiator even when its source
                    // port is a configured service port. Port-based pickup
                    // applies only when the opening SYN was not observed.
                    (p.proto != Protocol::Tcp || p.header[13] & 0x12 != 2 &&
                        self.policy.midstream_policy.permits_pickup()) &&
                    ((dns.response(p, true) &&
                    matches!(p.proto, Protocol::Udp | Protocol::Tcp) && p.ports[0] != p.ports[1] &&
                    (p.payload.is_empty() || if p.proto == Protocol::Udp {
                        // A valid query can originate from a configured service
                        // port. Its direction takes precedence over the port hint.
                        let (valid, request, _) = crate::dns::probe::probe(p.payload, p.payload.len());
                        !(valid && request)
                    } else {
                        let (valid, request, partial) = crate::dns::probe::probe_tcp(p.payload);
                        (valid && !request) || partial
                    })) || (p.proto == Protocol::Tcp &&
                    (p.header[13] & 0x12 == 0x12 ||
                     (self.policy.dcerpc[1].enabled() && p.header[13] & 2 == 0 && crate::dcerpc::response(p.payload)) ||
                     (self.policy.probes.pgsql.response(p, true) && p.ports[0] != p.ports[1]) ||
                     (self.policy.rfb.is_some() && crate::rfb::probe(p.payload)) ||
                     self.policy.nfs[1].as_ref().is_some_and(|s| s.ports.response(p, true) && p.ports[0] != p.ports[1] &&
                         crate::nfs::probe_rpc_reply(p.payload) >= 0) ||
                     self.policy.ldap.response(p) ||
                     self.policy.enip[1].as_ref().is_some_and(|s| s.response(p)) ||
                     self.policy.modbus.as_ref().is_some_and(|s| s.ports.response(p, true) && p.ports[0] != p.ports[1]) ||
                     self.policy.dnp3.as_ref().is_some_and(|s| s.ports.response(p, true) && p.ports[0] != p.ports[1]) ||
                     (self.policy.smb_enabled && self.policy.probes.smb.response(p, true) && p.ports[0] != p.ports[1] &&
                         (p.payload.is_empty() || crate::smb::partial(p.payload, true) || crate::smb::detect(p.payload, true))) || p.payload.starts_with(b"HTTP/1.") ||
                     (self.policy.sip[1].enabled() && p.ports[0] == 5060 && p.header[13] == 16 && p.payload.is_empty()))) ||
                    (self.policy.sip[usize::from(p.proto == Protocol::Tcp)].enabled() && matches!(p.proto, Protocol::Udp | Protocol::Tcp) && p.payload.starts_with(b"SIP/")));
                let (src, dst, ports) = if response {
                    (p.dst, p.src, [p.ports[1], p.ports[0]])
                } else {
                    (p.src, p.dst, p.ports)
                };
                let public_id = key.public_id(time, self.policy.hash_seed);
                let mut flow = Flow::init(id, public_id, time, p.context, key.proto, [src, dst], ports);
                self.rows.insert(flow.public_id, key);
                // A midstream server-first probe reverses the flow during
                // detection in the reference, before its peer is checked.
                flow.session.reversed_tuple = response && p.proto == Protocol::Tcp;
                flow.session.reversed_detection = flow.session.reversed_tuple && p.header[13] & 2 == 0;
                flow.alert_limit = self.policy.alert_limit as u8;
                flow.kind = p.header.first().copied().unwrap_or_default();
                flow.code = p.header.get(1).copied().unwrap_or_default();
                flow.spi = p.spi();
                // FlowInit tries each extension once. If either allocation
                // fails the base flow still participates in inspection.
                if let Some((pool, mut room)) = storage {
                    if self.policy.ethernet {
                        flow.macs = macs::Set::new(pool, room);
                        if flow.macs.is_some() { room -= macs::BASE; }
                    }
                    flow.rate = self.policy.rate.and_then(|rate| rate.tracker(pool, room));
                }
                flow.awaiting_payload = self.policy.midstream && self.policy.midstream_policy.permits_pickup() &&
                    p.proto == Protocol::Tcp &&
                    p.header[13] == 0x10 && p.payload.is_empty();
                // Ordinary datagrams can enter the compact table directly
                // after inspection. Skip a short-lived allocation and both
                // tree insertions, even if the packet is the flow's last.
                if p.proto == Protocol::Udp && self.active.is_some() {
                    (slot.insert(flow), Location::Pending)
                } else {
                    (entry.insert(Box::new(flow)).as_mut(), Location::New)
                }
            }
            },
        };
        let previous_state = flow.flow_state();
        if flow.awaiting_payload && !packet.is_ipv4_error() && (p.header[13] != 0x10 || !p.payload.is_empty()) {
            flow.awaiting_payload = false;
            if !flow.bypassed && self.policy.http && p.header[13] & 6 == 0 &&
                    crate::http::looks_like_http(p.payload) {
                let reverse = (flow.src, flow.ports[0]) != (p.src, p.ports[0]);
                if p.payload.starts_with(b"HTTP/1.") != reverse { flow.reverse_pickup(); }
            }
        }
        let reverse = !matches!(p.proto, Protocol::IpTunnel(_)) &&
            (((flow.src, flow.ports[0]) != (p.src, p.ports[0])) ^ packet.is_ipv4_error());
        if let (Some((_, room)), Some(packet)) = (storage, ethernet) {
            flow.observe_macs(packet, reverse, room);
        }
        let dir = usize::from(reverse);
        if p.context.overlay.is_some() { flow.context = p.context; }
        // Capture timestamps can move backwards, including across a handshake.
        // Base expiry on the latest timestamp seen for this flow.
        flow.end = flow.end.max(time);
        flow.packet_time = time;
        // With VLAN tracking disabled both tagged and untagged packets
        // can share a flow. Preserve the initial tags for the flow log.
        if flow.packet_vlan.as_deref().unwrap_or_else(|| flow.context.vlan()) != p.context.vlan() {
            flow.packet_vlan = (flow.context.vlan() != p.context.vlan()).then(|| p.context.vlan().into());
        }
        // A detect/log flush during a protocol change uses the triggering
        // packet time. The driver replaces it for a later timeout or drain.
        flow.timeout_time = time;
        flow.last_packet = id;
        flow.app_alerts.reset();
        if let Some(matches) = &mut flow.payload_matches { matches.iter_mut().for_each(Vec::clear); }
        if p.proto == Protocol::Tcp && !p.payload.is_empty() {
            flow.had_payload = true;
        }
        if location != Location::Pending && flow.had_payload { self.active = None; }
        // Count a quoted ICMP error on the associated flow without
        // consuming the first actual packet in that direction. Admission
        // precedes transport validation, which updates seen separately.
        flow.first_in_direction = !packet.is_ipv4_error() && !flow.direction_seen[dir];
        flow.direction_seen[dir] |= flow.first_in_direction;
        flow.packets[dir] += 1;
        if let (Some(policy), Some(rate)) = (self.policy.rate, &mut flow.rate) {
            rate.update(policy, dir, time.timestamp(), size as u64);
        }
        flow.ttl[dir][0] = flow.ttl[dir][0].min(p.ttl);
        flow.ttl[dir][1] = flow.ttl[dir][1].max(p.ttl);
        if let Some(gre) = p.context.gre {
            flow.context = p.context;
            flow.bytes[dir] += gre.size as u64;
        } else {
            flow.bytes[dir] += size as u64;
        }
        flow.packet_action = None;
        flow.packet_reject = None;
        if let Some(raw) = &mut flow.raw { raw.size_visible = false; }
        flow.parser_failed = false;
        flow.session.slot.denied = false;
        flow.session.slot.midstream_check = false;
        flow.session.previous = Some(flow.tcp_state);
        flow.session.reused = false;
        flow.session.held_handshake = false;
        flow.session.before_base = false;
        flow.session.keepalive_octet = false;
        flow.session.ack_unseen = false;
        flow.session.packet_flags = Default::default();
        flow.session.events = Default::default();
        // An ICMP error looks up the quoted flow but does not advance
        // TCP. Read the current state, not the packet flag of the ACK
        // that completed the handshake.
        if embedded.is_some() && flow.proto == Protocol::Tcp {
            flow.packet_setup = matches!(flow.tcp_state, "none" | "syn_sent" | "syn_recv");
        }
        if !flow.bypassed && inspect(flow, reverse) && !packet.is_ipv4_error() {
            flow.seen[dir] = true;
            if p.proto == Protocol::Tcp && self.policy.urgent.early_drop(p.header[13], self.policy.inline) {
                // Keep the wire flags and counters but do not advance
                // next_seq, update windows or fill a hole in the stream.
                flow.flags[dir] |= p.header[13];
            } else if p.proto == Protocol::Tcp && self.sessions.admit(flow, p, &self.policy) {
                let flags = p.header[13];
                // TCP marks the application parser disabled when
                // processing a packet on an already dropped flow.
                if flow.firewall.blocked { flow.firewall.stream_stopped = true; }
                // Flow packet totals include invalid checksums. Only TCP
                // flags accepted by the stream tracker establish a peer.
                if flags != 0 && flow.flags[1-dir] != 0 {
                    flow.session.asymmetric = false;
                    flow.session.asynchronous = false;
                }
                let mut session = std::mem::take(&mut flow.session);
                if flow.action != Some(crate::rules::Action::Drop) &&
                        !(self.policy.ips && matches!(flow.midstream, Some(crate::midstream::Policy::Drop |
                            crate::midstream::Policy::Reject | crate::midstream::Policy::RejectBoth))) {
                    session.observe(flow, dir, p, &self.policy);
                } else if flags & 0x10 == 0 && p.header[8..12] != [0; 4] {
                    // StreamTcpPacket reports a broken ACK before
                    // short-circuiting an inherited inline drop.
                    session.events.insert(crate::stream_events::StreamEvents::PKT_BROKEN_ACK);
                }
                flow.session = session;
                flow.packet_setup = matches!(flow.tcp_state, "none" | "syn_sent" | "syn_recv");
                let rejected_syn = flow.session.events.rejected_handshake();
                // A SYN consumes one sequence number. Only a Fast
                // Open request also delivers its payload to the stream.
                let syn_without_data = flags & 0x12 == 2 && (reverse || !flow.session.fast_open);
                let len = if syn_without_data { 0 } else { p.payload.len() as u32 };
                if flags & 0x12 == 2 && !reverse && !rejected_syn {
                    flow.client_seq = Some(u32::from_be_bytes(p.header[4..8].try_into().unwrap())
                        .wrapping_add(1).wrapping_add(len));
                }
                flow.flags[dir] |= flags;
                flow.invalid_fin = (flags & 0x17 == 1 && !flow.session.held_handshake &&
                    !matches!(flow.tcp_state, "none" | "closed")) ||
                    (flow.session.asynchronous && flow.session.events.contains(crate::stream_events::StreamEvents::FIN_OUT_OF_WINDOW));
                // Inline traffic needs the third handshake packet in the
                // client direction. Passive captures may miss that ACK.
                if flags & 0x12 == 0x12 && !rejected_syn && !flow.session.held_handshake {
                    // During a simultaneous open the client can send the
                    // SYN/ACK. Its ACK identifies the server's first byte.
                    if reverse {
                        flow.syn_ack = Some(u32::from_be_bytes(p.header[4..8].try_into().unwrap()).wrapping_add(1));
                    } else if flow.session.simultaneous {
                        flow.syn_ack = Some(u32::from_be_bytes(p.header[8..12].try_into().unwrap()));
                    }
                }
                flow.invalid_handshake = self.policy.ips && flow.tcp_state == "syn_recv" &&
                    flags & 0x17 == 0x10 &&
                    !flow.session.events.contains(crate::stream_events::StreamEvents::PKT_SPURIOUS_RETRANSMISSION) &&
                    if reverse && flow.session.asynchronous && flow.session.midstream {
                        // The SYN/ACK established the server sequence.
                        // Its peer's acknowledgement can advance unseen.
                        flow.syn_ack.is_some_and(|seq| p.header[4..8] != seq.to_be_bytes())
                    } else if reverse {
                        // Either endpoint can complete a simultaneous open.
                        // A Fast Open peer can also acknowledge data on the SYN.
                        !(flow.session.simultaneous || flow.session.fast_open) ||
                            flow.syn_ack.is_some_and(|seq| p.header[4..8] != seq.to_be_bytes()) ||
                            flow.progress[1].last_ack().is_some_and(|ack| p.header[8..12] != ack.to_be_bytes())
                    } else {
                        flow.syn_ack.is_some_and(|ack| p.header[8..12] != ack.to_be_bytes()) ||
                            flow.client_seq.is_some_and(|seq| p.header[4..8] != seq.to_be_bytes())
                    };
                // An unsolicited reset belongs to the flow for accounting
                // but does not create a TCP session or consume its first SYN.
                let orphan_reset = flags & 4 != 0 && flow.tcp_state == "none";
                let orphan_fin = flags & 1 != 0 && flow.tcp_state == "none" &&
                    (p.payload.is_empty() || flags & 16 == 0);
                let first = !orphan_reset && std::mem::take(&mut flow.first_stream_packet);
                if orphan_fin { flow.first_stream_packet = true; }
                if first && flags & 4 == 0 &&
                        (flags & 0x10 != 0 || flags & 1 != 0) {
                    flow.midstream = Some(self.policy.midstream_policy);
                    if self.policy.pickup_enabled(flags) &&
                            (flags & 1 == 0 || (!p.payload.is_empty() && flags & 16 != 0)) {
                        flow.session.midstream = true;
                        crate::stream_size::midstream(&mut flow.progress, dir, p);
                        flow.session.reverse_pickup = reverse && flags & 0x12 == 16 && p.payload.is_empty();
                        flow.session.asymmetric = flow.flags[1-dir] == 0;
                        flow.session.asynchronous = flow.session.asymmetric && self.policy.asynchronous;
                    }
                }
                use crate::stream_events::StreamEvents;
                let rejected = rejected_syn || flow.session.before_base || flow.early_peer_ack(p, reverse) ||
                    flow.session.events.contains(StreamEvents::PKT_BAD_WINDOW_UPDATE) ||
                    flow.session.events.rejected_ack(flags) ||
                    flow.session.events.contains(StreamEvents::CLOSEWAIT_FIN_OUT_OF_WINDOW) ||
                    flow.session.events.contains(StreamEvents::CLOSEWAIT_ACK_OUT_OF_WINDOW) ||
                    (matches!(flow.tcp_state, "established" | "syn_recv") &&
                        flow.session.events.contains(StreamEvents::FIN_OUT_OF_WINDOW) &&
                        !flow.session.asynchronous);
                if rejected || flow.session.keepalive_octet ||
                        flow.session.events.contains(StreamEvents::PKT_INVALID_TIMESTAMP) {
                    flow.invalid_fin = false;
                    flow.invalid_handshake = false;
                } else if orphan_reset || orphan_fin || (flow.midstream.is_some() && !flow.session.midstream) {
                    flow.invalid_handshake = false;
                    flow.invalid_fin = flags & 1 != 0;
                    flow.tcp_state = "none";
                    flow.flags = [0; 2];
                } else if flow.action != Some(crate::rules::Action::Drop) && !flow.invalid_fin &&
                        !flow.invalid_handshake && !flow.session.held_handshake {
                    if flags & 4 == 0 && flow.tcp_state != "closed" && !flow.session.repeated_fin(flags) {
                        let seq = u32::from_be_bytes(p.header[4..8].try_into().unwrap());
                        // An in-sequence third ACK with data makes the
                        // payload eligible for established packet rules
                        // immediately. A pure ACK retains its setup flag.
                        if flow.tcp_state == "syn_recv" && !reverse && flags & 0x17 == 0x10 &&
                                !p.payload.is_empty() && !flow.session.simultaneous &&
                                flow.progress[0].wire_next() == Some(seq) &&
                                flow.progress[1].wire_next().is_some_and(|n| n.to_be_bytes() == p.header[8..12]) {
                            flow.packet_setup = false;
                        }
                        if flags & 0x12 == 0x10 && flow.tcp_state == "established" {
                            let ack = u32::from_be_bytes(p.header[8..12].try_into().unwrap());
                            if flow.progress[dir].accepts_ack(ack) {
                                flow.progress[1-dir].acknowledge_seen(ack);
                                // A FIN also updates the peer's next wire
                                // sequence when part of its data was lost.
                                if flags & 1 != 0 { flow.progress[1-dir].observe_edge(ack); }
                            }
                        }
                        if flags & 0x12 == 0x10 && matches!(flow.tcp_state, "close_wait" | "last_ack" | "time_wait") &&
                                flow.flags[1-dir] & 1 != 0 {
                            let ack = u32::from_be_bytes(p.header[8..12].try_into().unwrap());
                            if flow.progress[1-dir].wire_next() == Some(ack.wrapping_sub(1)) {
                                flow.progress[1-dir].observe_edge(ack);
                            }
                        }
                        // The first server FIN advances next_seq through the FIN
                        // itself. FIN retransmissions retain this boundary.
                        let server_fin = reverse && flags & 1 != 0 &&
                            matches!(flow.tcp_state, "established" | "syn_recv");
                        if flags & 1 != 0 {
                            flow.progress[dir].observe_fin(seq, p.payload.len() as u32);
                        }
                        // The server can acknowledge a final client
                        // sequence after sending its own FIN. Preserve
                        // the parser cursor if that data was not seen.
                        if flow.tcp_state == "fin_wait1" && reverse && flags & 0x12 == 0x10 {
                            let ack = u32::from_be_bytes(p.header[8..12].try_into().unwrap());
                            if flow.progress[1].accepts_ack(ack) {
                                flow.progress[0].observe_edge(ack);
                            }
                        }
                        if flow.tcp_state != "syn_sent" || flags & 2 != 0 || flow.session.asynchronous {
                            flow.progress[dir].observe(seq, flags & 2 != 0, len);
                        }
                        if p.payload.is_empty() && flags & 0x17 == 0x10 && flow.tcp_state == "established" {
                            // A pure ACK can establish a later wire edge
                            // without filling holes in the parser input.
                            flow.progress[dir].observe_ack_seq(seq);
                        }
                        if server_fin || first && flags & 1 != 0 && flow.session.midstream {
                            flow.progress[dir].observe_edge(seq.wrapping_add(p.payload.len() as u32 + 1));
                        }
                    }
                    if !p.payload.is_empty() { flow.session.reverse_pickup = false; }
                    let before = flow.tcp_state;
                    flow.tcp_state = match flags {
                        _ if flow.tcp_state == "closed" => "closed",
                        // Before the SYN/ACK the peer's next sequence is
                        // zero. An unrelated reverse reset must not split
                        // the subsequent SYN retry into a new connection.
                        _ if flags & 4 != 0 && flow.tcp_state == "syn_sent" && reverse &&
                            !flow.session.asynchronous && flow.progress[1].wire_next().unwrap_or(0)
                                .to_be_bytes() != p.header[4..8] => "syn_sent",
                        _ if flags & 4 != 0 && flow.tcp_state == "syn_sent" && !reverse &&
                            !(flow.progress[0].isn() == Some(u32::from_be_bytes(p.header[4..8].try_into().unwrap())) &&
                                p.header[14..16] == [0, 0] && flow.client_seq.is_some_and(|ack|
                                    p.header[8..12] == ack.to_be_bytes())) => "syn_sent",
                        _ if flags & 4 != 0 && flow.lossy() => "closed",
                        _ if flags & 4 != 0 && !matches!(flow.tcp_state, "none" | "syn_sent" | "syn_recv") &&
                            !flow.session.asynchronous && self.policy.host_policies.linux(p.dst) &&
                            !flow.progress[dir].linux_reset(&flow.progress[1-dir],
                                u32::from_be_bytes(p.header[4..8].try_into().unwrap())) => flow.tcp_state,
                        // The default policy accepts a reset at the latest wire edge.
                        _ if flags & 4 != 0 && matches!(flow.tcp_state, "syn_recv" | "established") &&
                            !flow.session.asynchronous && !flow.session.midstream &&
                            self.policy.host_policies.exact_reset(p.dst) &&
                            flow.progress[dir].wire_next().is_some_and(|seq| p.header[4..8] != seq.to_be_bytes()) => flow.tcp_state,
                        _ if flags & 4 != 0 && !self.policy.host_policies.linux(p.dst) &&
                            matches!(flow.tcp_state, "close_wait" | "last_ack" | "time_wait") &&
                            flow.progress[dir].reset_seq(&flow.progress[1 - dir], !reverse &&
                                matches!(flow.tcp_state, "close_wait" | "last_ack"))
                                .is_some_and(|next| p.header[4..8] != next.to_be_bytes()) => flow.tcp_state,
                        // A midstream pickup oriented by a peer ACK after an
                        // orphan FIN has no established sequence for the sender.
                        // Resets cannot close it until that side has progressed.
                        _ if flags & 5 != 0 && flow.session.reverse_pickup => flow.tcp_state,
                        _ if flags & 4 != 0 => "closed",
                        _ if first && flow.session.midstream && flags & 1 != 0 => "fin_wait1",
                        _ if flow.tcp_state == "syn_sent" && flags & 0x12 == 0x10 =>
                            if flow.session.asynchronous { "established" } else { "syn_sent" },
                        _ if flow.tcp_state == "syn_recv" && flags & 0x12 == 2 => "syn_recv",
                        _ if flow.tcp_state == "established" && flags & 2 != 0 => "established",
                        _ if flags & 1 != 0 => match (flow.tcp_state, reverse) {
                            ("close_wait", true) => "last_ack",
                            ("fin_wait1", true) if flow.progress[0].wire_next().is_some_and(|next|
                                p.header[8..12] == next.to_be_bytes() &&
                                flow.progress[0].next_seq() == Some(next.wrapping_sub(1))) => "time_wait",
                            ("fin_wait1" | "fin_wait2", false) if flags & 16 != 0 => "time_wait",
                            ("fin_wait1", false) => "closing",
                            ("last_ack" | "time_wait" | "closing" | "closed" | "fin_wait2", _) => flow.tcp_state,
                            (_, true) => "fin_wait1",
                            (_, false) => "close_wait",
                        },
                        _ if flow.tcp_state == "last_ack" &&
                                flow.session.events.contains(StreamEvents::LASTACK_ACK_WRONG_SEQ) => "last_ack",
                        _ if flags & 16 != 0 && matches!(flow.tcp_state, "last_ack" | "time_wait") &&
                                (flow.tcp_state == "time_wait" || !reverse) => "closed",
                        // An ACK of earlier data does not cover the FIN.
                        _ if flags & 16 != 0 && flow.tcp_state == "fin_wait1" && !reverse &&
                            flow.progress[1].wire_next().is_some_and(|n| p.header[8..12] == n.to_be_bytes()) &&
                            !flow.session.events.contains(StreamEvents::FIN1_ACK_WRONG_SEQ) => "fin_wait2",
                        _ if flags & 16 != 0 && flow.tcp_state == "closing" => "time_wait",
                        _ if flags & 0x12 == 0x12 => "syn_recv",
                        _ if flags & 2 != 0 => "syn_sent",
                        _ if flags & 16 != 0 && (flow.tcp_state == "syn_recv" ||
                            (self.policy.midstream && flow.tcp_state == "none")) => "established",
                        _ => flow.tcp_state,
                    };
                    if flags & 4 != 0 && flow.tcp_state == "closed" && before != "closed" {
                        let pending = [0, 1].map(|d| flow.streams[d].as_ref()
                            .is_some_and(|s| !s.frame_pending(flow, d).is_empty()));
                        // The accepted reset advances the peer's ACK
                        // edge below. Save outstanding TLS data first,
                        // including bytes tracked without buffering.
                        if let Some(tls) = flow.tls.as_mut() {
                            let unacked = flow.progress[dir].stored_end.zip(flow.progress[1 - dir].last_ack())
                                .is_some_and(|(end, ack)| end.wrapping_sub(ack) as i32 > 0);
                            tls.reset(unacked);
                        }
                        if let Some(http) = flow.http.as_mut() {
                            http.before_reset(&flow.progress);
                        }
                        flow.session.record_reset(dir, before, pending, flow.transactions == 0);
                        if !matches!(before, "syn_sent" | "syn_recv" | "none") {
                            let seq = u32::from_be_bytes(p.header[4..8].try_into().unwrap());
                            let ack = u32::from_be_bytes(p.header[8..12].try_into().unwrap());
                            flow.progress[1 - dir].reset_edge(seq);
                            if before == "established" {
                                flow.progress[1 - dir].reset_window(crate::decode::word(&p.header[14..]));
                                // In ESTABLISHED the reference counts one extra
                                // sequence number on a server reset only. It
                                // advances stream_size but delivers no new byte.
                                let end = seq.wrapping_add(p.payload.len() as u32).wrapping_add(u32::from(reverse));
                                flow.progress[dir].observe_edge(end);
                            }
                            if flags & 16 != 0 && flow.progress[dir].accepts_ack(ack) {
                                flow.progress[dir].reset_edge(ack);
                                if before == "established" {
                                    flow.progress[1 - dir].observe_edge(ack);
                                }
                            }
                        }
                    }
                }
            } else if reverse && p.proto.is_icmp() {
                flow.response = Some((p.header[0], p.header[1]));
            }
        }
        // A failed server-first pickup never installed the TCP state
        // that would have reversed this tuple.
        let reverse = if flow.session.slot.denied && reverse && flow.packets == [0, 1] {
            flow.reverse_pickup();
            flow.session.reversed_detection = false;
            flow.awaiting_payload = false;
            false
        } else { reverse };
        let state = flow.flow_state();
        if state != previous_state { self.rows.invalidate(flow.public_id); }
        flow.deadline = self.policy.expires(flow.proto, state, flow.end, self.pressure.emergency);
        // Shorter timeouts take effect immediately. Keep the exact
        // deadline while the table is using emergency timeouts.
        if location != Location::Pending && (location == Location::New || flow.deadline < flow.scheduled ||
                (self.pressure.emergency && flow.scheduled != flow.deadline)) {
            if location == Location::Indexed { self.deadlines.remove(&(flow.scheduled, key)); }
            flow.scheduled = flow.deadline;
            self.deadlines.insert((flow.scheduled, key));
        }
        Ok(Some((flow, reverse)))
    }
}

#[cfg(test)]
mod tcp_tests;

#[cfg(test)]
mod tests {
    #[test]
    fn a_packet_decision_can_stop_an_application_flow_action() {
        use crate::rules::Action;
        let mut actions = super::TransactionActions::default();
        actions.record_pass(3, true);
        assert_eq!(actions.flow_action(Some(3), false), Some(Action::Pass));
        assert_eq!(actions.flow_action(Some(1), false), None);
        assert_eq!(actions.flow_action(Some(3), true), None);
        actions.record_drop(super::TransactionDrop { rank: 2, tx: None, visible: true }, true, true);
        assert_eq!(actions.flow_action(Some(1), false), None);
        assert_eq!(actions.flow_action(Some(3), false), Some(Action::Drop));
        assert_eq!(actions.verdict(), Some(Action::Drop));
        actions.record_pass(1, false);
        assert_eq!(actions.flow_action(Some(1), false), None);
        assert_eq!(actions.verdict(), Some(Action::Pass));
    }

    #[test]
    fn a_late_pass_preserves_the_drop_without_extending_its_scope() {
        use crate::rules::Action;
        for inline in [false, true] {
            let mut actions = super::TransactionActions::default();
            actions.record_drop(super::TransactionDrop { rank: 1, tx: Some(7), visible: true }, false, inline);
            actions.record_pass(2, true);
            assert_eq!(actions.flow_action(Some(2), false), None);
            assert_eq!(actions.active_drop().unwrap().tx, Some(7));
            assert_eq!(actions.verdict(), Some(if inline { Action::Drop } else { Action::Pass }));
        }
    }

    #[test]
    fn connect_ack_and_depth_control_probe_retirement() {
        let mut flow = crate::legacy::tcp_flow(8080);
        flow.connect_pending = true;
        flow.session.change_at = Some([210, 39]);
        assert!(!flow.change_complete([210, 39], 1, false));
        assert!(flow.change_complete([420, 39], 1, false));

        flow.progress[0].observe(0, true, 0);
        assert!(flow.progress[0].crosses_depth(211, 210, 256));
        assert!(!flow.change_complete([420, 39], 1, false));
        assert!(flow.connect_at_depth(true));
        assert!(!flow.connect_at_depth(false));
        flow.progress[1].observe(0, true, 0);
        assert!(flow.progress[1].crosses_depth(40, 260, 256));
        assert!(flow.connect_at_depth(false));
    }

    #[test]
    fn truncated_tunnel_prefix_keeps_the_pending_change() {
        let mut flow = crate::legacy::tcp_flow(8080);
        flow.tunnel = true;
        flow.session.change_at = Some([52, 45]);
        for side in &mut flow.progress {
            side.observe(0, true, 0);
            assert!(side.crosses_depth(55, 40, 64));
        }
        assert!(flow.connect_at_depth(false));
        assert!(flow.connect_at_depth(true));
        assert!(!flow.change_complete([54, 45], 1, false));
        flow.session.change_at = None;
        assert!(!flow.connect_at_depth(false));
        assert!(!flow.connect_at_depth(true));
    }

    #[test]
    fn tunnel_probe_budget_starts_after_each_http_prefix() {
        let mut flow = crate::legacy::tcp_flow(8080);
        flow.tunnel = true;
        flow.session.change_at = Some([210, 39]);
        assert!(!flow.change_complete([4305, 4134], 1, false));
        assert!(flow.change_complete([4306, 39], 1, false));
        assert!(!flow.change_complete([4306, 39], 1, true));
        assert!(flow.change_complete([210, 4135], 1, true));
    }

    #[test]
    fn urgent_05() {
        use crate::stream::inline_tests::Harness;
        let mut run = Harness::new(false);
        run.start(3);
        let mut flow = crate::legacy::tcp_flow(80);
        run.accept(3, b"ABCX", Some(4));
        assert_eq!(run.state.offsets(), [1, 0]);
        flow.urgent = Some(Box::new(run.state));
        flow.reverse_pickup();
        run.state = *flow.urgent.unwrap();
        run.dir = 1;
        assert_eq!(run.state.offsets(), [0, 1]);
        run.accept(7, b"DEFG", None);
        assert_eq!(run.stream.pending(), b"ABCDEFG");
        run.accept(3, b"ABCD", None);
        assert_eq!(run.stream.pending(), b"ABCDEFG");
    }

    use super::*;

    pub(super) fn packet() -> Packet<'static> {
        Packet {
            src: "192.0.2.1".parse().unwrap(), dst: "192.0.2.2".parse().unwrap(),
            ttl: 64, sctp: None, ignore_checksum: false, ip_header: &[], options: &[], ports: [4000, 53], context: Context::default(), proto: Protocol::Udp,
            header: &[0; 8], payload: &[],
        }
    }

    #[test]
    fn lost_fast_open_data_waits_for_raw_inspection() {
        let mut flow = crate::legacy::tcp_flow(80);
        flow.tcp_state = "syn_sent";
        flow.session.fast_open = true;
        flow.session.stopped[0] = true;
        let pending = |f: &Flow| [0, 1].map(|d| needs_timeout(f, d, false));
        assert_eq!(pending(&flow), [false; 2]);
        flow.progress[0].discarded();
        assert_eq!(pending(&flow), [true, false]);
        flow.session.raw_disabled_at_start = true;
        assert_eq!(pending(&flow), [false; 2]);
    }

    #[test]
    fn icmpv6_uses_default_flow_timeouts() {
        let policy = Policy::from_config(&BTreeMap::from([
            ("flow-timeouts.default.new".into(), "47".into()),
            ("flow-timeouts.icmp.new".into(), "13".into()),
            ("flow-timeouts.default.emergency-established".into(), "37".into()),
            ("flow-timeouts.icmp.emergency-established".into(), "11".into()),
        ])).unwrap();
        let start = DateTime::UNIX_EPOCH;
        for (proto, new, emergency) in [(Protocol::Icmp, 13, 11), (Protocol::Icmp6, 47, 37)] {
            let p = packet();
            let mut flow = Flow::init(1, 1, start, p.context, proto, [p.src, p.dst], [0; 2]);
            assert_eq!(policy.deadline(&flow, false), start + TimeDelta::seconds(new));
            flow.seen = [true; 2];
            assert_eq!(policy.deadline(&flow, true), start + TimeDelta::seconds(emergency));
        }
    }

    #[test]
    fn manager_batches_match_local_expiry_across_extended_deadlines() {
        let at = |t| DateTime::UNIX_EPOCH + TimeDelta::seconds(t);
        let config = BTreeMap::from([("flow-timeouts.tcp.new".into(), "30".into())]);
        let mut policy = Policy::from_config(&config).unwrap();
        let mut direct = Table::new(policy.clone());
        let pool = maintenance::Pool::start("FM", 2, 1, &mut crate::affinity::Settings::default()).unwrap();
        policy.use_managers(&std::sync::Arc::new(pool));
        let mut managed = Table::new(policy);
        let make = |i| {
            let mut p = packet();
            p.ports[0] += i;
            if i % 3 == 0 {
                p.proto = Protocol::Tcp;
                p.header = &[0; 20];
            }
            p
        };
        for table in [&mut direct, &mut managed] {
            for i in 0u16..960 {
                table.track(&make(i), at(100 + i64::from(i / 320)), u64::from(i) + 1, 60).unwrap();
            }
            // Some extended deadlines are still in the same batch, some
            // move to a later batch and some go beyond the sweep time.
            // Extend both TCP and compact UDP timers.
            for i in (6..960).step_by(2) {
                table.track(&make(i), at(102 + i64::from(i / 480) * 10), 961, 60).unwrap();
            }
            table.settle();
            assert_eq!((table.flows.len(), table.compact.len()), (320, 640));
        }
        // Compute the expected order without either of the two timeout
        // indexes. Both protocols have a 30-second new-flow timeout.
        let mut times: Vec<_> = (0u16..960).map(|i| {
            let last = if i >= 6 && i % 2 == 0 { 102 + i64::from(i / 480) * 10 }
                else { 100 + i64::from(i / 320) };
            let key = Key::new(&make(i), direct.policy.vlan, direct.policy.recursion);
            (last, key, u64::from(i) + 1)
        }).collect();
        times.sort_unstable();
        let mut times = times.into_iter().peekable();
        for now in [129, 130, 132, 141, 142, 500] {
            let mut expected = Vec::new();
            let mut observed = Vec::new();
            while let Some(f) = direct.expire(at(now)) { expected.push((f.id, f.end, f.reason)); }
            while let Some(f) = managed.sweep(at(now)).unwrap() { observed.push((f.id, f.end, f.reason)); }
            let mut ordered = Vec::new();
            while let Some((t, _, id)) = times.next_if(|(t, _, _)| *t + 30 <= now) {
                ordered.push((id, at(t), "timeout"));
            }
            assert_eq!(expected, ordered);
            assert_eq!(observed, expected);
            assert_eq!(managed.len(), direct.len());
            assert!(managed.retiring.is_empty());
            assert_eq!(managed.deadlines, direct.deadlines);
            assert_eq!(managed.compact.len(), direct.compact.len());
            assert!(managed.compact.deadlines == direct.compact.deadlines);
            assert_eq!(managed.compact.deadlines.len(), managed.compact.len());
        }
        assert_eq!(managed.len(), 0);
    }

    #[test]
    fn manager_work_units_visit_owned_rows_and_keep_live_entries() {
        let config = BTreeMap::from([("flow.hash-size".into(), "8".into())]);
        let mut policy = Policy::from_config(&config).unwrap();
        let pool = maintenance::Pool::start("FM", 2, 1, &mut crate::affinity::Settings::default()).unwrap();
        policy.use_managers(&std::sync::Arc::new(pool));
        let mut table = Table::new(policy);
        let at = |t| DateTime::UNIX_EPOCH + TimeDelta::seconds(t);
        let mut p = packet();
        let mut expected = [Vec::new(), Vec::new()];
        for id in 1..=96 {
            p.ports[0] += 1;
            let live = id > 80;
            let (flow, _) = table.track(&p, at(if live { 120 } else { 100 }), id, 42).unwrap().unwrap();
            // Alternate full and compact members of each manager's rows.
            if id % 2 == 0 { flow.vars.named_mut().bits.insert("hold".into()); }
            if !live {
                let row = flow.public_id as u32 % 8;
                expected[(row % 4 / 2) as usize].push((row, std::cmp::Reverse(id)));
            }
        }
        table.settle();
        assert_eq!(table.compact.len(), 48);
        for (pass, mut wanted) in expected.into_iter().enumerate() {
            wanted.sort_unstable();
            let time = at(130 + pass as i64);
            let actual: Vec<_> = table.manager_pass(time, 50).unwrap().map(|flow| {
                assert_eq!(flow.reason, "timeout");
                (flow.public_id as u32 % 8, std::cmp::Reverse(flow.id))
            }).collect();
            assert_eq!(actual, wanted);
            // The same clock tick cannot start another work unit.
            assert_eq!(table.manager_pass(time, 50).unwrap().count(), 0);
        }
        let counts = table.manager_counts(50);
        assert!(counts.iter().all(|s| s.passes == 1));
        assert_eq!(counts.iter().map(|s| s.expired).sum::<u64>(), 80);
        assert_eq!(counts.iter().map(|s| s.active).sum::<u64>(), 16);
        assert_eq!(table.len(), 16);
        assert!(table.into_flows().all(|f| f.id > 80 && f.reason == "shutdown"));
    }

    #[test]
    fn shutdown_interleaves_compact_and_full_flows_in_row_order() {
        let config = BTreeMap::from([("flow.hash-size".into(), "5".into())]);
        let mut table = Table::new(Policy::from_config(&config).unwrap());
        let mut p = packet();
        let mut expected = Vec::new();
        for id in 1..=30 {
            p.ports[0] += 1;
            let (flow, _) = table.track(&p, DateTime::UNIX_EPOCH, id, 42).unwrap().unwrap();
            if id % 2 == 0 { flow.vars.named_mut().bits.insert("hold".into()); }
            expected.push((flow.public_id as u32 % 5, std::cmp::Reverse(id)));
        }
        expected.sort_unstable();
        assert_eq!(table.compact.len(), 15);
        let actual: Vec<_> = table.into_flows().map(|f| {
            assert!(f.recycle);
            assert_eq!(f.vars.named().bits.contains("hold"), f.id % 2 == 0);
            (f.public_id as u32 % 5, std::cmp::Reverse(f.id))
        }).collect();
        assert_eq!(actual, expected);
    }

    #[test]
    fn pending_shutdown_work_precedes_recycling() {
        let config = BTreeMap::from([("flow.hash-size".into(), "1".into())]);
        let mut table = Table::new(Policy::from_config(&config).unwrap());
        let now = DateTime::from_timestamp(100, 0).unwrap();
        let mut p = packet();
        p.proto = Protocol::Tcp;
        p.header = &[0; 20];
        for (id, ports) in [(1, [1234, 80]), (2, [80, 1234]), (3, [1235, 80]), (4, [80, 1235])] {
            p.ports = ports;
            table.track(&p, now, id, 40).unwrap();
        }
        let result: Vec<_> = table.shutdown(|flow| flow.id == 1).unwrap().0.map(|f| (f.id, f.public_id)).collect();
        assert_eq!(result.iter().map(|f| f.0).collect::<Vec<_>>(), [1, 4, 3, 2]);
        assert_eq!(result[0].1, result[3].1);
        assert_eq!(result[1].1, result[2].1);
    }

    #[test]
    fn reassembly_policy_and_tcp_loss_are_independent() {
        use crate::stream::{exception, Failure};
        let mut table = Table::new(Policy::from_config(&Default::default()).unwrap());
        let mut p = packet();
        p.proto = Protocol::Tcp;
        p.header = &[0; 20];
        let (flow, _) = table.track(&p, DateTime::UNIX_EPOCH, 1, 40).unwrap().unwrap();
        exception::apply(flow, ParserPolicy::Ignore, false, Failure::Buffer);
        assert_eq!(flow.reassembly_error, Some(ParserPolicy::Ignore));
        assert!(!flow.lossy());
        exception::apply(flow, ParserPolicy::Ignore, false, Failure::NoSegment);
        assert!(flow.lossy());
        exception::apply(flow, ParserPolicy::Ignore, false, Failure::Buffer);
        assert!(flow.lossy());
    }

    #[test]
    fn blocked_established_session_still_retires_on_worker() {
        let mut table = Table::new(Policy::from_config(&Default::default()).unwrap());
        let mut p = packet();
        p.proto = Protocol::Tcp;
        p.header = &[0; 20];
        let (flow, _) = table.track(&p, DateTime::UNIX_EPOCH, 1, 40).unwrap().unwrap();
        flow.tcp_state = "established";
        flow.action = Some(crate::rules::Action::Drop);
        flow.reassembly_error = Some(ParserPolicy::DropFlow);
        assert!(flow.needs_reassembly());
        flow.action = None;
        flow.reassembly_error = None;
        flow.firewall.blocked = true;
        let flow = table.shutdown(Flow::needs_reassembly).unwrap().0.next().unwrap();
        assert!(!flow.recycle);
        assert!(flow.inspection_dropped(true));
    }

    #[test]
    fn public_flow_labels_match_in_both_directions_and_wrap() {
        let time = DateTime::from_timestamp(11, 100_135_000).unwrap();
        let mut p = packet();
        let first = Key::new(&p, true, true).public_id(time, 0);
        assert_eq!(first >> 48, 3);
        assert_eq!((first >> 32) & 0xffff, 100_135 & 0xffff);
        std::mem::swap(&mut p.src, &mut p.dst);
        p.ports.reverse();
        let reverse = Key::new(&p, true, true);
        assert_eq!(reverse.public_id(time, 0), first);
        assert_eq!(reverse.public_id(time + TimeDelta::seconds(8), 0), first);
        assert_ne!(reverse.public_id(time + TimeDelta::microseconds(1), 0), first);
        p.proto = Protocol::Icmp;
        p.header = &[8, 0, 0, 0, 0, 1, 0, 0];
        let echo = Key::new(&p, true, true);
        p.header = &[0, 0, 0, 0, 0, 1, 0, 0];
        let reply = Key::new(&p, true, true);
        assert_ne!(echo, reply);
        assert_eq!(echo.public_id(time, 0), reply.public_id(time, 0));
        let policy = Policy::from_config(&BTreeMap::new()).unwrap();
        let owner = policy.affinity(&p);
        p.header = &[8, 0, 0, 0, 0, 2, 0, 0];
        assert_eq!(owner, policy.affinity(&p));
    }

    #[test]
    fn midstream_probe_does_not_reverse_a_syn_from_a_service_port() {
        let config = BTreeMap::from([("stream.midstream".into(), "yes".into()),
            ("app-layer.protocols.modbus.enabled".into(), "yes".into())]);
        for port in [502, 5432, 445] {
            let mut flows = Table::new(Policy::from_config(&config).unwrap());
            let mut p = packet();
            p.proto = Protocol::Tcp;
            p.ports = [port, 32100];
            let mut header = [0; 20];
            header[13] = 2;
            p.header = &header;
            let (flow, reverse) = flows.track(&p, DateTime::UNIX_EPOCH, 1, 54).unwrap().unwrap();
            assert!(!reverse);
            assert_eq!(flow.ports, p.ports);
            assert_eq!(flow.tcp_state, "syn_sent");
        }
    }

    #[test]
    fn server_first_alert_uses_the_tuple_visible_at_detection() {
        let mut flow = crate::legacy::tcp_flow(135);
        flow.session.reversed_detection = true;
        flow.packets = [0, 1];
        let mut packet = flow.endpoint_packet(true);
        assert!(!flow.pending_orientation(&packet));
        packet.payload = b"reply";
        assert!(flow.pending_orientation(&packet));
        flow.packets[1] += 1;
        assert!(flow.pending_orientation(&packet));
        flow.packets[0] = 1;
        assert!(!flow.pending_orientation(&packet));
        flow.packets[0] = 0;
        flow.detection.identify_at_eof(crate::app_proto::App::Dcerpc);
        assert!(!flow.pending_orientation(&packet));
    }

    #[test]
    fn timeout_packet_on_server_first_pickup() {
        let mut p = packet();
        p.proto = Protocol::Tcp;
        let mut header = [0; 20];
        header[13] = 0x12;
        p.header = &header;
        let config = BTreeMap::from([("stream.midstream".into(), "yes".into())]);
        let mut flows = Table::new(Policy::from_config(&config).unwrap());
        let (flow, reverse) = flows.track(&p, DateTime::UNIX_EPOCH, 1, 54).unwrap().unwrap();
        assert!(reverse);
        let mut bytes = [0; 60];
        let data = crate::eve::timeout::frame(&mut bytes, flow, reverse, false).unwrap();
        let decoded = crate::decode::Packet::decode(101, data, true).unwrap();
        assert_eq!((decoded.src, decoded.dst), (p.src, p.dst));
        assert_eq!(decoded.ports, [p.ports[1], p.ports[0]]);
        assert!(decoded.transport_checksum());
    }

    #[test]
    fn half_close_tracks_direction_through_the_final_ack() {
        for server_first in [false, true] {
            let mut flows = Table::new(Policy::from_config(&BTreeMap::new()).unwrap());
            let mut header = [0; 20];
            let mut send = |reverse, flags, seq: u32, ack: u32| {
                let mut p = packet();
                p.proto = Protocol::Tcp;
                if reverse {
                    std::mem::swap(&mut p.src, &mut p.dst);
                    p.ports.reverse();
                }
                header[4..8].copy_from_slice(&seq.to_be_bytes());
                header[8..12].copy_from_slice(&ack.to_be_bytes());
                header[13] = flags;
                p.header = &header;
                let (flow, _) = flows.track(&p, DateTime::UNIX_EPOCH, 1, 54).unwrap().unwrap();
                (flow.state(), flow.tcp_state)
            };
            send(false, 2, 0, 0);
            send(true, 18, 0, 1);
            send(false, 16, 1, 1);
            let half = if server_first { "fin_wait1" } else { "close_wait" };
            assert_eq!(send(server_first, 17, 1, 1), ("established", half));
            assert_eq!(send(!server_first, 16, 1, 1), ("established", half));
            let ack = if server_first { "fin_wait2" } else { "close_wait" };
            assert_eq!(send(!server_first, 16, 1, 2), ("established", ack));
            let last = if server_first { "time_wait" } else { "last_ack" };
            assert_eq!(send(!server_first, 17, 1, 2), ("closed", last));
            assert_eq!(send(!server_first, 17, 1, 2), ("closed", last));
            assert_eq!(send(server_first, 16, 2, 2), ("closed", "closed"));
        }
    }

    #[test]
    fn packet_response_does_not_carry_over_to_the_next_hook() {
        let mut flows = Table::new(Policy::from_config(&BTreeMap::new()).unwrap());
        let now = DateTime::UNIX_EPOCH;
        let (flow, _) = flows.track(&packet(), now, 1, 42).unwrap().unwrap();
        use crate::verdict::Reject;
        flow.record_reject(Some(Reject::Both));
        flow.record_reject(Some(Reject::Source));
        flow.record_reject(Some(Reject::Destination));
        flow.record_reject(None);
        assert_eq!(flow.packet_reject, Some(Reject::Source));
        let (flow, _) = flows.track_filtered(&packet(), now, 2, 42, None, |flow, _| {
            assert_eq!(flow.packet_reject, None);
            true
        }).unwrap().unwrap();
        assert_eq!(flow.packet_reject, None);
    }

    #[test]
    fn initial_reset_has_no_stream_state() {
        let mut flows = Table::new(Policy::from_config(&BTreeMap::new()).unwrap());
        let mut header = [0; 20];
        header[13] = 0x14;
        let p = Packet { proto: Protocol::Tcp, header: &header, ..packet() };
        flows.track(&p, DateTime::UNIX_EPOCH, 1, 54).unwrap();
        let flow = flows.into_flows().next().unwrap();
        assert_eq!(flow.state(), "new");
        assert_eq!(flow.flags, [0; 2]);
        assert_eq!(flow.packets, [1, 0]);
        assert!(flow.first_stream_packet);
    }

    #[test]
    fn reordered_timestamps_keep_flow_alive() {
        let mut flows = Table::new(Policy::from_config(&BTreeMap::new()).unwrap());
        let start = DateTime::UNIX_EPOCH + TimeDelta::seconds(600);
        flows.track(&packet(), start, 1, 42).unwrap();
        flows.track(&packet(), DateTime::UNIX_EPOCH, 2, 42).unwrap();
        assert!(flows.expire(start).is_none());
        let flow = flows.into_flows().next().unwrap();
        assert_eq!(flow.end, start);
        assert_eq!(flow.packet_time, DateTime::UNIX_EPOCH);
    }

    #[test]
    fn async_client_fin_uses_the_first_ack_window() {
        for (window, expected) in [(3u16, "established"), (4, "close_wait")] {
            let config = BTreeMap::from([("stream.async-oneside".into(), "yes".into())]);
            let mut flows = Table::new(Policy::from_config(&config).unwrap());
            let mut segment = |flags, seq: u32, payload: &[u8]| {
                let mut header = [0; 20];
                header[4..8].copy_from_slice(&seq.to_be_bytes());
                header[8..12].copy_from_slice(&123u32.to_be_bytes());
                header[13] = flags;
                header[14..16].copy_from_slice(&window.to_be_bytes());
                let p = Packet { proto: Protocol::Tcp, header: &header, payload, ..packet() };
                let (flow, _) = flows.track(&p, DateTime::UNIX_EPOCH, 1, 54 + payload.len()).unwrap().unwrap();
                flow.tcp_state
            };
            segment(2, u32::MAX - 3, b"");
            segment(16, u32::MAX - 2, b"");
            segment(24, u32::MAX - 2, b"abcd");
            assert_eq!(segment(17, 1, b""), expected);
        }
    }

    #[test]
    fn peer_ack_before_syn_ack_does_not_set_initial_sequence() {
        let mut flows = Table::new(Policy::from_config(&BTreeMap::new()).unwrap());
        let mut segment = |reverse, flags, seq: u32, ack: u32| {
            let mut header = [0; 20];
            header[4..8].copy_from_slice(&seq.to_be_bytes());
            header[8..12].copy_from_slice(&ack.to_be_bytes());
            header[13] = flags;
            let mut p = Packet { proto: Protocol::Tcp, header: &header, ..packet() };
            if reverse {
                std::mem::swap(&mut p.src, &mut p.dst);
                p.ports.reverse();
            }
            let (flow, _) = flows.track(&p, DateTime::UNIX_EPOCH, 1, 54).unwrap().unwrap();
            (flow.tcp_state, flow.progress[1].next_seq(), flow.early_peer_ack(&p, reverse))
        };
        segment(false, 2, 100, 0);
        assert_eq!(segment(true, 16, 500, 900), ("syn_sent", None, true));
        assert_eq!(segment(false, 4, 900, 0), ("syn_sent", None, false));
        segment(false, 2, 100, 0);
        assert_eq!(segment(true, 18, 200, 101), ("syn_recv", Some(201), false));
        assert_eq!(segment(false, 16, 101, 201), ("established", Some(201), false));
    }

    #[test]
    fn invalid_fin_does_not_advance_state_or_window() {
        use crate::stream_events::StreamEvents;
        let mut flows = Table::new(Policy::from_config(&BTreeMap::new()).unwrap());
        let mut segment = |reverse, flags, seq: u32, ack: u32| {
            let mut header = [0; 20];
            header[4..8].copy_from_slice(&seq.to_be_bytes());
            header[8..12].copy_from_slice(&ack.to_be_bytes());
            header[13] = flags;
            header[14..16].copy_from_slice(&64u16.to_be_bytes());
            let mut p = Packet { proto: Protocol::Tcp, header: &header, ..packet() };
            if reverse {
                std::mem::swap(&mut p.src, &mut p.dst);
                p.ports.reverse();
            }
            let (flow, _) = flows.track(&p, DateTime::UNIX_EPOCH, 1, 54).unwrap().unwrap();
            if flow.session.events == StreamEvents::default() {
                flow.update_window(reverse, &p, false, None, &crate::memory::Pool::new(0));
            }
            (flow.tcp_state, flow.session.events, flow.progress[1].next_seq())
        };
        segment(false, 2, 100, 0);
        segment(true, 18, 200, 101);
        segment(false, 16, 101, 201);
        let (state, events, next) = segment(true, 17, 201, 500);
        assert_eq!((state, next), ("established", Some(201)));
        assert!(events.contains(StreamEvents::FIN_INVALID_ACK));
        let (state, events, _) = segment(true, 17, 200, 101);
        assert_eq!(state, "established");
        assert!(events.contains(StreamEvents::FIN_OUT_OF_WINDOW));
        assert_eq!(segment(true, 17, 201, 101).0, "fin_wait1");
    }

    #[test]
    fn established_reset_uses_the_sequence_before_its_payload() {
        let mut flows = Table::new(Policy::from_config(&BTreeMap::new()).unwrap());
        let mut segment = |reverse, flags, seq: u32, ack: u32, payload: &[u8]| {
            let mut header = [0; 20];
            header[4..8].copy_from_slice(&seq.to_be_bytes());
            header[8..12].copy_from_slice(&ack.to_be_bytes());
            header[13] = flags;
            let mut p = Packet { proto: Protocol::Tcp, header: &header, payload, ..packet() };
            if reverse {
                std::mem::swap(&mut p.src, &mut p.dst);
                p.ports.reverse();
            }
            let (flow, _) = flows.track(&p, DateTime::UNIX_EPOCH, 1, 54 + payload.len()).unwrap().unwrap();
            (flow.tcp_state, flow.progress[usize::from(reverse)].wire_next())
        };
        segment(false, 2, 100, 0, b"");
        segment(true, 18, 200, 101, b"");
        segment(false, 16, 101, 201, b"hello");
        assert_eq!(segment(false, 20, 101, 201, b"stale"), ("established", Some(106)));
        assert_eq!(segment(false, 20, 106, 201, b"close"), ("closed", Some(111)));
    }

    #[test]
    fn earlier_reset_does_not_shorten_established_timeout() {
        let mut flows = Table::new(Policy::from_config(&BTreeMap::new()).unwrap());
        let mut p = packet();
        p.proto = Protocol::Tcp;
        let mut header = [0; 20];
        for (index, flags) in [2, 4, 2, 18, 16].into_iter().enumerate() {
            let mut segment = p;
            if flags == 18 {
                std::mem::swap(&mut segment.src, &mut segment.dst);
                segment.ports.reverse();
            }
            header[4..8].copy_from_slice(&u32::from(flags & 2 == 0).to_be_bytes());
            header[8..12].copy_from_slice(&u32::from(flags & 16 != 0).to_be_bytes());
            header[13] = flags;
            segment.header = &header;
            flows.track(&segment, DateTime::UNIX_EPOCH, index as u64, 54).unwrap();
        }
        assert!(flows.expire(DateTime::UNIX_EPOCH + TimeDelta::seconds(80)).is_none());
        let flow = flows.into_flows().next().unwrap();
        assert_eq!(flow.state(), "established");
        assert_eq!(flow.flags[0] & 4, 4);
    }

    #[test]
    fn redirect_does_not_start_a_flow() {
        let mut flows = Table::new(Policy::from_config(&BTreeMap::new()).unwrap());
        let redirect = Packet {
            proto: Protocol::Icmp, ports: [0; 2], header: &[5, 1, 0, 0, 10, 123, 0, 3],
            ..packet()
        };
        assert!(flows.track(&redirect, Utc::now(), 1, 70).unwrap().is_none());
        assert!(flows.flows.is_empty());
    }

    #[test]
    fn flow_key_keeps_logical_tunnel_and_tenant_identity() {
        let mut p = packet();
        let base = Key::new(&p, true, true);
        p.context.tunnel = Some((p.src, p.dst));
        p.context.root_proto = 4;
        p.context.ip_parent_v6 = Some(true);
        assert_eq!(Key::new(&p, true, true), base);
        p.context.gre = Some(crate::decode::Gre { link: 1, key: Some(42), erspan: None, size: 8, link_offset: 0 });
        assert_ne!(Key::new(&p, true, true), base);
        assert_eq!(Key::new(&p, true, false), base);
        p.context.tunnel_id = Some(42);
        let mapped = Key::new(&p, true, false);
        assert_ne!(mapped, base);
        p.context.tenant_id = Some(1);
        assert_ne!(Key::new(&p, true, false), mapped);
        p.context.tenant_id = None;
        p.context.gre = None;
        p.context.tunnel_depth = 1;
        assert_eq!(Key::new(&p, true, false), mapped);
        assert_ne!(Key::new(&p, true, true), mapped);
    }

    #[test]
    fn live_device_partitions_bidirectional_flow_keys() {
        let mut p = packet();
        let time = DateTime::UNIX_EPOCH;
        let mut table = Table::new(Policy::from_config(&BTreeMap::new()).unwrap());
        for device in [1, 2] {
            p.context.device = device;
            table.track(&p, time, device.into(), 54).unwrap();
        }
        std::mem::swap(&mut p.src, &mut p.dst);
        p.ports.reverse();
        p.context.device = 1;
        let (f, reverse) = table.track(&p, time, 3, 54).unwrap().unwrap();
        assert!(reverse);
        assert_eq!(f.id, 1);
        assert_eq!(f.packets, [1, 1]);
        assert_eq!(table.total, 2);
    }

    #[test]
    fn lookup_between_sweeps_leaves_other_rows_alone() {
        let mut policy = Policy::from_config(&BTreeMap::new()).unwrap();
        policy.hash_seed = 0;
        let mut flows = Table::new(policy);
        let time = DateTime::UNIX_EPOCH;
        let mut p = packet();
        flows.track(&p, time, 1, 42).unwrap();
        p.ports[0] += 1;
        flows.track(&p, time, 2, 42).unwrap();
        assert!(flows.expire_matching(&p, time).is_none());
        std::mem::swap(&mut p.src, &mut p.dst);
        p.ports.reverse();
        let later = time + TimeDelta::seconds(600);
        let expired = flows.expire_matching(&p, later).unwrap();
        assert_eq!((expired.id, expired.reason), (2, "timeout"));
        assert!(flows.expire_matching(&p, later).is_none());
        assert_eq!(flows.expire(later).unwrap().id, 1);
        assert!(flows.deadlines.is_empty() && flows.flows.is_empty());
    }

    #[test]
    fn worker_visits_only_the_row_prefix_through_the_first_live_match() {
        let config = BTreeMap::from([("flow.hash-size".into(), "1".into())]);
        let mut table = Table::new(Policy::from_config(&config).unwrap());
        let time = DateTime::UNIX_EPOCH;
        let mut p = packet();
        let mut retained = p;
        retained.ports[0] += 1;
        let mut last = retained;
        last.ports[0] += 1;
        table.track(&p, time, 1, 42).unwrap();
        table.track(&retained, time, 2, 42).unwrap();
        table.track(&last, time, 3, 42).unwrap();
        // Revisit the middle entry without changing the order of the row.
        table.track(&retained, time + TimeDelta::seconds(20), 4, 42).unwrap();
        let now = time + TimeDelta::seconds(31);
        assert_eq!(table.expire_matching(&retained, now).unwrap().id, 3);
        assert!(table.expire_matching(&retained, now).is_none());
        assert_eq!(table.len(), 2);
        p.ports[0] += 3;
        let older = table.expire_matching(&p, now).unwrap();
        assert_eq!((older.id, older.reason, older.recycle), (1, "timeout", false));
        assert!(table.expire_matching(&p, now).is_none());
        assert_eq!(table.expire(time + TimeDelta::seconds(50)).unwrap().id, 2);
        assert_eq!(table.len(), 0);
    }

    #[test]
    fn queued_worker_timeouts_keep_their_admission_charge() {
        let config = BTreeMap::from([("flow.hash-size".into(), "1".into()),
            ("flow.prealloc".into(), "0".into()), ("flow.memcap".into(), (64 + 3 * memory::BASE).to_string())]);
        let mut table = Table::new(Policy::from_config(&config).unwrap());
        let time = DateTime::UNIX_EPOCH;
        let mut next = packet();
        for id in 1..=3 {
            table.track(&next, time, id, 42).unwrap();
            next.ports[0] += 1;
        }
        let later = time + TimeDelta::seconds(31);
        table.expire_row(&next, later);
        assert_eq!(table.local.iter().filter(|t| t.compact()).count(), 3);
        assert!(table.full());
        assert!(table.reserve(&next, later).is_err());
        let first = table.local_timeout().unwrap();
        assert_eq!((first.reason, first.id, first.ports[0]), ("timeout", 3, 4002));
        assert!(!table.full());
        assert!(matches!(table.reserve(&next, later), Ok(None)));
        assert_eq!(table.local_timeout().unwrap().id, 2);
        assert_eq!(table.local_timeout().unwrap().id, 1);
        assert!(!table.has_local_timeouts());
    }

    #[test]
    fn plain_ipv6_worker_timeout_keeps_the_full_endpoints() {
        let mut table = Table::new(Policy::from_config(&BTreeMap::new()).unwrap());
        let p = Packet { src: "2001:db8::1".parse().unwrap(),
            dst: "2001:db8::2".parse().unwrap(), ..packet() };
        let time = DateTime::UNIX_EPOCH;
        table.track(&p, time, 1, 62).unwrap();
        table.expire_row(&p, time + TimeDelta::seconds(30));
        assert_eq!(table.local.iter().filter(|t| t.compact()).count(), 0);
        let f = table.local_timeout().unwrap();
        assert_eq!((f.src, f.dst, f.ports, f.reason), (p.src, p.dst, p.ports, "timeout"));
        assert!(!table.has_local_timeouts());
    }

    #[test]
    fn mixed_timeout_queue_preserves_state_and_order() {
        let config = BTreeMap::from([("flow.hash-size".into(), "1".into()),
            ("flow.prealloc".into(), "0".into()), ("flow.memcap".into(), (64 + 2 * memory::BASE).to_string())]);
        let mut table = Table::new(Policy::from_config(&config).unwrap());
        let time = DateTime::UNIX_EPOCH;
        let mut p = packet();
        table.track(&p, time, 1, 42).unwrap().unwrap().0.vars.named_mut().bits.insert("old".into());
        p.ports[0] += 1;
        table.track(&p, time, 2, 56).unwrap();
        table.expire_row(&p, time + TimeDelta::seconds(31));
        assert_eq!(table.local.iter().filter(|t| t.compact()).count(), 1);
        assert!(table.full());
        let first = table.local_timeout().unwrap();
        assert_eq!((first.id, first.bytes), (2, [56, 0]));
        assert!(!table.full());
        let last = table.local_timeout().unwrap();
        assert!(last.vars.named().bits.contains("old"));
        assert_eq!((last.id, last.reason), (1, "timeout"));
        assert!(!table.has_local_timeouts());
    }

    #[test]
    fn response_only_udp_keeps_new_timeout_across_compaction() {
        let config = [("stream.midstream".into(), "true".into())].into();
        let mut table = Table::new(Policy::from_config(&config).unwrap());
        let at = |s| DateTime::UNIX_EPOCH + TimeDelta::seconds(s);
        let mut p = Packet { ports: [53, 4000], payload: &[1, 2, 0x80, 0], ..packet() };
        for i in 0..2 {
            let (f, reverse) = table.track(&p, at(i), 1, 42).unwrap().unwrap();
            assert!(reverse);
            assert_eq!(f.state(), "new");
            assert_eq!(f.deadline, at(30 + i));
            table.usage();
            assert_eq!(table.compact.len(), 1);
        }
        p.ports.reverse();
        std::mem::swap(&mut p.src, &mut p.dst);
        let (f, reverse) = table.track(&p, at(2), 2, 42).unwrap().unwrap();
        assert!(!reverse);
        assert_eq!(f.state(), "established");
        assert!(table.expire(at(301)).is_none());
        assert_eq!(table.expire(at(302)).unwrap().packets, [1, 2]);
    }

    #[test]
    fn reverse_udp_refreshes_expiry_without_growing_index() {
        let mut flows = Table::new(Policy::from_config(&BTreeMap::new()).unwrap());
        let time = DateTime::UNIX_EPOCH;
        let mut p = packet();
        flows.track(&p, time, 1, 42).unwrap();
        std::mem::swap(&mut p.src, &mut p.dst);
        p.ports.reverse();
        let (flow, reverse) = flows.track(&p, time + TimeDelta::seconds(10), 2, 64).unwrap().unwrap();
        assert!(reverse);
        assert_eq!(flow.bytes, [42, 64]);
        assert_eq!(flow.state(), "established");
        // The first query indexes the pending flow at the updated
        // deadline, without leaving an older timer for the request.
        assert_eq!(flows.first().unwrap().0, time + TimeDelta::seconds(310));
        assert_eq!(flows.deadlines.len(), 1);
        assert!(flows.expire(time + TimeDelta::seconds(309)).is_none());
        assert_eq!(flows.expire(time + TimeDelta::seconds(310)).unwrap().reason, "timeout");
        assert!(flows.deadlines.is_empty());
    }

    #[test]
    fn deferred_expiry_keeps_the_order_of_full_and_compact_flows() {
        let at = |s| DateTime::UNIX_EPOCH + TimeDelta::seconds(s);
        for sweep in [false, true] {
            let mut table = Table::new(Policy::from_config(&BTreeMap::new()).unwrap());
            let first = packet();
            let second = Packet { ports: [4001, 53], ..packet() };
            table.track(&first, at(0), 1, 42).unwrap().unwrap().0.vars.named_mut().bits.insert("keep".into());
            table.track(&second, at(5), 2, 42).unwrap();
            for i in 6..=10 {
                table.track(&first, at(i), 3, 42).unwrap();
            }
            assert_eq!((table.compact.len(), table.deadlines.len()), (1, 1));
            assert_eq!(table.deadlines.first().unwrap().0, at(30));
            if sweep {
                assert!(table.expire_matching(&first, at(30)).is_none());
                assert!(table.expire(at(34)).is_none());
                assert_eq!(table.deadlines.first().unwrap().0, at(40));
            }
            assert_eq!(table.expire(at(60)).unwrap().id, 2);
            assert_eq!(table.expire(at(60)).unwrap().id, 1);
            assert!(table.expire(at(60)).is_none());
            assert!(table.deadlines.is_empty());
        }
    }

    #[test]
    fn shorter_timeout_supersedes_deferred_expiry() {
        let config = [("flow-timeouts.udp.established".into(), "3".into())].into();
        let mut table = Table::new(Policy::from_config(&config).unwrap());
        let time = DateTime::UNIX_EPOCH;
        let mut p = packet();
        table.track(&p, time, 1, 42).unwrap();
        table.track(&p, time + TimeDelta::seconds(4), 2, 42).unwrap();
        std::mem::swap(&mut p.src, &mut p.dst);
        p.ports.reverse();
        table.track(&p, time + TimeDelta::seconds(2), 3, 42).unwrap();
        assert!(table.expire(time + TimeDelta::seconds(6)).is_none());
        assert_eq!(table.expire_matching(&p, time + TimeDelta::seconds(7)).unwrap().id, 1);
        assert!(table.deadlines.is_empty());
    }

    fn next_row_packet(port: &mut u16, row: u32) -> Packet<'static> {
        loop {
            *port += 1;
            let p = Packet { ports: [*port, 53], ..packet() };
            if Key::new(&p, true, true).tuple_hash(0) % 2 == row { return p }
        }
    }

    #[test]
    fn emergency_eviction_checks_only_the_latest_insertion_in_a_row() {
        let config = [("flow.hash-size".into(), "2".into()), ("flow.prealloc".into(), "0".into()),
            ("flow.memcap".into(), (128 + 2 * memory::BASE).to_string())].into();
        let mut table = Table::new(Policy::from_config(&config).unwrap());
        let at = |s| DateTime::UNIX_EPOCH + TimeDelta::seconds(s);
        let mut port = 4000;
        let first = next_row_packet(&mut port, 1);
        let second = next_row_packet(&mut port, 1);
        let third = next_row_packet(&mut port, 0);
        for (p, id) in [(&first, 1), (&second, 2)] {
            table.reserve(p, at(id)).unwrap();
            table.track(p, at(id), id as u64, 42).unwrap().unwrap().0.vars.named_mut().bits.insert("keep".into());
        }
        table.track(&first, at(3), 3, 42).unwrap();
        assert!(table.reserve(&third, at(3)).is_err());
        assert_eq!(table.emergencies(), (1, 0));
        table.track(&second, at(4), 4, 42).unwrap();
        // At 5 the older flow could be recycled but the head is fresh.
        assert!(table.reserve(&third, at(5)).is_err());
        let stats = table.admission();
        assert_eq!((stats.evaluated, stats.busy, stats.rejected), (14, 6, 6));
        assert_eq!(table.reserve(&third, at(7)).unwrap().unwrap().id, 2);
        assert_eq!(table.admission().evaluated, 15);
        assert_eq!(table.deadlines.len(), 1);
    }

    #[test]
    fn alternating_datagrams_keep_state_after_promotion() {
        let mut table = Table::new(Policy::from_config(&BTreeMap::new()).unwrap());
        let start = DateTime::UNIX_EPOCH;
        let mut first = packet();
        std::mem::swap(&mut first.src, &mut first.dst);
        let mut second = first;
        second.ports[0] += 1;
        let later = start + TimeDelta::seconds(5);
        let (f, _) = table.track(&first, start, 11, 42).unwrap().unwrap();
        f.alerted = true;
        f.alert_limit = 7;
        f.start_carry = true;
        f.end_carry = true;
        f.packet_carry = true;
        f.packet_vlan = Some(Box::new([23]));
        let mut ethernet = macs::Observation { addresses: [[1; 6], [2; 6]], added: [0; 2] };
        f.macs = macs::Set::new(&crate::memory::Pool::new(128), 128);
        f.observe_macs(&mut ethernet, false, 128 - macs::BASE);
        table.track(&second, start, 12, 43).unwrap();
        assert_eq!(table.compact.len(), 1);
        let (stored, _) = table.carrier(&first).unwrap();
        assert!(stored.start_carry && stored.end_carry && stored.packet_carry);
        assert_eq!(stored.packet_vlan.as_deref(), Some(&[23][..]));
        assert_eq!(stored.alert_limit, 7);
        table.usage();
        let mut reply = first;
        reply.ports.reverse();
        std::mem::swap(&mut reply.src, &mut reply.dst);
        reply.ttl = 57;
        let (f, reverse) = table.track(&reply, later, 13, 51).unwrap().unwrap();
        assert!(reverse && f.alerted);
        assert_eq!(f.macs(), Some([[1; 6], [2; 6]]));
        assert_eq!((f.id, f.last_packet, f.start, f.end), (11, 13, start, later));
        assert_eq!(f.bytes, [42, 51]);
        assert_eq!(f.packets, [1, 1]);
        assert_eq!(f.ttl, [[64, 64], [57, 57]]);
        assert_eq!(f.state(), "established");
        f.vars.named_mut().bits.insert("kept".into());
        table.track(&second, later, 14, 42).unwrap();
        assert_eq!(table.compact.len(), 0);
        let (f, reverse) = table.carrier(&first).unwrap();
        assert!(!reverse && f.vars.named().bits.contains("kept"));
        assert_eq!(f.packets, [1, 1]);
        assert_eq!(table.total, 2);
        assert_eq!(table.compact.len(), 1);
        let mut ids = table.into_flows().map(|f| f.id).collect::<Vec<_>>();
        ids.sort_unstable();
        assert_eq!(ids, [11, 12]);
    }

    #[test]
    fn compact_slot_remains_linked_across_promotion_and_expiry() {
        let mut table = Table::new(Policy::from_config(&BTreeMap::from([
            ("flow.hash-size".into(), "1".into()), ("flow.prealloc".into(), "0".into()),
            ("flow-timeouts.udp.new".into(), "30".into()),
        ])).unwrap());
        let at = |t| DateTime::UNIX_EPOCH + TimeDelta::seconds(t);
        let packets = [4001, 4002, 4003, 4004].map(|port| Packet { ports: [port, 9000], ..packet() });
        for (i, p) in packets.iter().enumerate() {
            table.track(p, at(0), i as u64 + 1, 41 + i).unwrap().unwrap();
        }
        table.usage();
        assert_eq!(table.compact.len(), 4);
        // Promoting an interior slot moves another pair into its place.
        let (f, _) = table.track(&packets[1], at(3), 5, 55).unwrap().unwrap();
        f.vars.named_mut().bits.insert("held".into());
        for i in [3, 2, 3] {
            let (f, _) = table.track(&packets[i], at(7), 6, 61).unwrap().unwrap();
            assert_eq!((f.id, f.ports), (i as u64 + 1, packets[i].ports));
            assert!(!f.vars.named().bits.contains("held"));
        }
        table.usage();
        assert_eq!((table.len(), table.compact.len(), table.compact.deadlines.len()), (4, 3, 3));
        assert_eq!(table.expire(at(30)).unwrap().id, 1);
        assert!(table.expire(at(31)).is_none());
        let promoted = table.expire(at(33)).unwrap();
        assert!(promoted.vars.named().bits.contains("held"));
        assert_eq!((promoted.id, promoted.bytes[0]), (2, 97));
        let remaining = table.into_flows().map(|f| (f.id, f.bytes[0])).collect::<Vec<_>>();
        // Both survivors occupy the same row, newest entry first.
        assert_eq!(remaining, [(4, 166), (3, 104)]);
    }

    #[test]
    fn first_datagram_is_visible_before_settlement() {
        let start = DateTime::UNIX_EPOCH;
        let deadline = start + TimeDelta::seconds(30);
        let config = BTreeMap::from([("flow-timeouts.udp.new".into(), "30".into())]);
        let p = packet();
        for end in ["shutdown", "expiry", "carrier", "sample", "promotion"] {
            let mut table = Table::new(Policy::from_config(&config).unwrap());
            let id = table.track(&p, start, 1, 48).unwrap().unwrap().0.public_id;
            assert_eq!((table.len(), table.flows.len(), table.compact.len()), (1, 0, 0));
            assert!(table.pending.is_some());
            #[cfg(unix)]
            assert_eq!(table.lookup_id(id).unwrap()["bytes_toserver"], 48);
            let flow = match end {
                "shutdown" => table.into_flows().next().unwrap(),
                "expiry" => table.expire_matching(&p, deadline).unwrap(),
                "carrier" => {
                    assert_eq!(table.carrier(&p).unwrap().0.public_id, id);
                    table.expire(deadline).unwrap()
                }
                _ => {
                    if end == "promotion" {
                        table.pending.as_mut().unwrap().vars.named_mut().bits.insert("held".into());
                    }
                    table.usage();
                    assert_eq!(table.compact.len(), usize::from(end == "sample"));
                    assert_eq!(table.deadlines.len(), usize::from(end == "promotion"));
                    let f = table.expire(deadline).unwrap();
                    assert_eq!(f.vars.named().bits.contains("held"), end == "promotion");
                    assert_eq!(table.len(), 0);
                    f
                }
            };
            assert_eq!((flow.public_id, flow.bytes, flow.packets), (id, [48, 0], [1, 0]));
        }
    }

    #[test]
    fn compact_updates_are_visible_before_the_next_memory_sample() {
        let at = |t| DateTime::UNIX_EPOCH + TimeDelta::seconds(t);
        let config = BTreeMap::from([("flow-timeouts.udp.new".into(), "30".into()),
            ("flow.hash-size".into(), "1".into()), ("flow.prealloc".into(), "0".into())]);
        let p = packet();
        for end in ["shutdown", "matching", "sweep", "carrier", "sample", "promote"] {
            let mut table = Table::new(Policy::from_config(&config).unwrap());
            let id = table.track(&p, at(0), 1, 44).unwrap().unwrap().0.public_id;
            let base = table.usage().0;
            let (flow, _) = table.track(&p, at(5), 2, 45).unwrap().unwrap();
            assert_eq!((flow.public_id, flow.id, flow.packets), (id, 1, [2, 0]));
            assert!(table.pending.is_some());
            assert_eq!(table.len(), 1);
            #[cfg(unix)]
            assert_eq!(table.lookup_id(id).unwrap()["bytes_toserver"], 89);
            let final_flow = match end {
                "shutdown" => table.into_flows().next().unwrap(),
                "matching" => {
                    assert!(table.expire_matching(&p, at(30)).is_none());
                    table.expire_matching(&p, at(35)).unwrap()
                }
                "sweep" => {
                    assert!(table.sweep(at(30)).unwrap().is_none());
                    table.sweep(at(35)).unwrap().unwrap()
                }
                "carrier" => {
                    let (outer, _) = table.carrier(&p).unwrap();
                    assert_eq!(outer.last_packet, 2);
                    table.expire(at(35)).unwrap()
                }
                "sample" => {
                    assert_eq!(table.usage().0, base);
                    assert!(table.expire(at(30)).is_none());
                    table.expire(at(35)).unwrap()
                }
                _ => {
                    let (flow, _) = table.track(&p, at(5), 3, 0).unwrap().unwrap();
                    flow.vars.named_mut().bits.insert("held".into());
                    assert_eq!(table.usage().0, base);
                    assert_eq!((table.flows.len(), table.compact.len()), (1, 0));
                    let flow = table.expire(at(35)).unwrap();
                    assert!(flow.vars.named().bits.contains("held"));
                    flow
                }
            };
            assert_eq!((final_flow.bytes, final_flow.end), ([89, 0], at(5)));
            assert_eq!(final_flow.public_id, id);
        }
    }

    #[test]
    fn repeated_datagrams_use_only_reserved_space_and_promote_on_state() {
        let mut table = Table::new(Policy::from_config(&BTreeMap::new()).unwrap());
        let time = DateTime::UNIX_EPOCH;
        let packets = [packet(), Packet { ports: [4001, 53], ..packet() }];
        let baseline = table.usage();
        for i in 0..10 {
            let p = &packets[i % 2];
            assert!(table.reserve(p, time).unwrap().is_none());
            let (flow, _) = table.track(p, time, i as u64, 42).unwrap().unwrap();
            if flow.stays_cached() {
                table.finish_cached();
                assert!(table.active.is_none());
            }
            assert_eq!(table.usage(), baseline);
        }
        assert_eq!((table.cached, table.compact.len(), table.deadlines.len()), (2, 0, 2));
        let (flow, _) = table.carrier(&packets[0]).unwrap();
        assert!(flow.stays_cached());
        flow.vars.named_mut().bits.insert("active".into());
        assert!(!flow.stays_cached());
        table.carrier(&packets[1]).unwrap();
        assert_eq!(table.cached, 1);
        assert!(table.carrier(&packets[0]).unwrap().0.vars.named().bits.contains("active"));
        let later = time + TimeDelta::seconds(600);
        for _ in 0..2 {
            let expired = table.expire(later).unwrap();
            assert_eq!(expired.packets, [5, 0]);
            assert_eq!(expired.bytes, [210, 0]);
        }
        assert_eq!((table.cached, table.len()), (0, 0));
    }

    #[test]
    fn small_hash_reservations_keep_interleaved_datagrams_compact() {
        let settings = [("flow.hash-size".into(), "1".into()),
            ("flow.prealloc".into(), "0".into()),
            ("flow.memcap".into(), (64 + 2 * memory::BASE).to_string())].into();
        let mut table = Table::new(Policy::from_config(&settings).unwrap());
        let time = DateTime::UNIX_EPOCH;
        for i in 0..16 {
            let p = Packet { ports: [4000 + (i % 2), 53], ..packet() };
            assert!(table.reserve(&p, time).unwrap().is_none());
            table.track(&p, time, i.into(), 42).unwrap().unwrap();
        }
        assert_eq!((table.cached, table.compact.len(), table.deadlines.len()), (0, 1, 1));
        assert!(table.full());
        assert!(table.into_flows().all(|f| f.packets == [8, 0]));
    }

    #[test]
    fn quoted_udp_tuple_survives_compaction() {
        let mut table = Table::new(Policy::from_config(&BTreeMap::new()).unwrap());
        let start = DateTime::UNIX_EPOCH;
        let p = packet();
        let other = Packet { ports: [4001, 53], ..p };
        table.track(&p, start, 1, 42).unwrap();
        table.track(&other, start, 2, 42).unwrap();
        assert_eq!(table.compact.len(), 1);
        let error = Packet {
            proto: Protocol::Icmp, ports: [0; 2], src: p.dst, dst: p.src,
            header: &[3, 3, 0, 0, 0, 0, 0, 0],
            payload: &[69, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1,
                192, 0, 2, 2, 15, 160, 0, 53, 0, 8, 0, 0],
            ..p
        };
        for kind in [4, 5, 11, 12] {
            let header = [kind, 0, 0, 0, 0, 0, 0, 0];
            let other_error = Packet { header: &header, ..error };
            assert!(other_error.quoted_transport().unwrap().is_some());
            assert!(table.track(&other_error, start, 3, 70).unwrap().is_none());
        }
        let (f, reverse) = table.track(&error, start, 4, 70).unwrap().unwrap();
        assert!(reverse);
        assert_eq!((f.id, f.state(), f.bytes), (1, "new", [42, 70]));
        assert!(!f.first_in_direction);
        table.track(&other, start, 5, 42).unwrap();
        let reply = Packet { src: p.dst, dst: p.src, ports: [53, 4000], ..p };
        for number in 6..=7 {
            let (f, reverse) = table.track(&reply, start, number, 42).unwrap().unwrap();
            assert!(reverse);
            assert_eq!(f.id, 1);
            assert_eq!(f.first_in_direction, number == 6);
        }
        assert_eq!(table.total, 2);
    }

    #[test]
    fn transition_keeps_directional_and_wire_alert_limits_independent() {
        let mut flow = crate::legacy::tcp_flow(143);
        flow.alert_limit = 1;
        flow.app_alerts.reset();
        let mut counts = crate::driver::Stats::default();
        assert!(flow.record_alert(3, false, &mut counts));
        flow.with_protocol_flush(|flow| {
            assert!(flow.protocol_switching);
            for reverse in [false, true] {
                assert!(flow.record_alert(4, reverse, &mut counts));
                assert!(!flow.record_alert(5, reverse, &mut counts));
            }
        });
        assert!(!flow.protocol_switching);
        assert!(!flow.record_alert(6, true, &mut counts));
        assert_eq!(flow.app_alerts.rendered.as_ref().unwrap().ranks, [3]);
        assert_eq!((counts.alerts, counts.overflow, flow.app_alerts.overflow), (3, 3, 1));
    }

    #[test]
    fn extensions_use_remaining_space_once_and_release_on_cleanup() {
        // Two storage pointers, a MacSet, two two-second rings and
        // their direction descriptors. There is room for two base
        // flows but only one set of extensions.
        let slots = 64 + 2 * (memory::BASE + 16);
        let bytes = slots + 56 + 112;
        let config = [
            ("flow.hash-size".into(), "1".into()),
            ("flow.prealloc".into(), "0".into()),
            ("flow.memcap".into(), bytes.to_string()),
            ("flow.rate-tracking.interval".into(), "2".into()),
            ("flow.rate-tracking.bytes".into(), "100".into()),
            ("outputs.0.eve-log.ethernet".into(), "yes".into()),
        ].into();
        let mut table = Table::new(Policy::from_config(&config).unwrap());
        let at = |s| DateTime::UNIX_EPOCH + TimeDelta::seconds(s);
        let mut p = packet();
        let first = table.track(&p, at(0), 1, 44).unwrap().unwrap().0;
        assert!(first.rate.is_some() && first.macs.is_some() && first.macs().is_none());
        p.ports[0] += 1;
        assert!(table.reserve(&p, at(8)).unwrap().is_none());
        let second = table.track(&p, at(8), 2, 44).unwrap().unwrap().0;
        assert!(second.rate.is_none() && second.macs.is_none());
        assert_eq!(table.usage(), (bytes, bytes));
        assert_eq!(table.policy.flow_memory.used(), bytes);
        let expired = table.expire(at(31)).unwrap();
        assert_eq!(expired.id, 1);
        assert_eq!(table.usage(), (bytes, bytes));
        drop(expired);
        assert_eq!(table.usage(), (slots, bytes));
        assert_eq!(table.policy.flow_memory.used(), slots);
        let mut link = macs::Observation { addresses: [[1; 6], [2; 6]], added: [0; 2] };
        let second = table.track_filtered(&p, at(32), 3, 44, Some(&mut link), |_, _| true).unwrap().unwrap().0;
        assert_eq!(second.id, 2);
        assert!(second.rate.is_none() && second.macs.is_none());
        p.ports[0] += 1;
        let next = table.track(&p, at(33), 4, 44).unwrap().unwrap().0;
        assert!(next.rate.is_some() && next.macs.is_some());
        assert_eq!(table.usage(), (bytes, bytes));
    }

    #[test]
    fn hash_size_prealloc_and_pressure_recovery() {
        for bad in ["0", "4294967296", "oops", "-1"] {
            assert!(Policy::from_config(&[("flow.hash-size".into(), bad.into())].into()).is_err());
        }
        assert!(Policy::from_config(&[("flow.memcap".into(), "1 MiB".into())].into()).is_err());
        let bytes = 64 + 2 * memory::BASE;
        let config = [("flow.hash-size".into(), "1".into()), ("flow.prealloc".into(), "1".into()),
            ("flow.memcap".into(), bytes.to_string()), ("flow-timeouts.udp.emergency-new".into(), "4".into())].into();
        let mut table = Table::new(Policy::from_config(&config).unwrap());
        assert_eq!(table.usage(), (64 + memory::BASE, bytes));
        let time = DateTime::UNIX_EPOCH;
        let mut p = packet();
        for id in 1..=2 {
            p.ports[0] = id;
            table.reserve(&p, time).unwrap();
            table.track(&p, time, id.into(), 42).unwrap();
        }
        assert_eq!(table.usage(), (bytes, bytes));
        p.ports[0] = 3;
        assert!(table.reserve(&p, time).is_err());
        assert!(table.reserve(&p, time + TimeDelta::seconds(1)).is_err());
        assert_eq!(table.emergencies(), (1, 0));
        // With a single bucket the caller owns all possible victims.
        assert!(table.reserve(&p, time + TimeDelta::seconds(3)).is_err());
        let stats = table.admission();
        assert_eq!((stats.evaluated, stats.busy, stats.rejected), (21, 18, 0));
        p.ports[0] = 1;
        assert!(table.reserve(&p, time).unwrap().is_none());
        assert_eq!(table.track(&p, time, 4, 42).unwrap().unwrap().0.id, 1);
        assert!(table.expire(time + TimeDelta::seconds(3)).is_none());
        let end = time + TimeDelta::seconds(4);
        assert_eq!(table.expire(end).unwrap().id, 1);
        assert_eq!(table.expire(end).unwrap().id, 2);
        assert!(table.expire(end).is_none());
        assert_eq!(table.emergencies(), (1, 1));
        assert_eq!(table.usage(), (bytes, bytes));
        table.track(&p, end, 5, 42).unwrap();
        assert!(table.expire(end + TimeDelta::seconds(29)).is_none());
        assert_eq!(table.expire(end + TimeDelta::seconds(30)).unwrap().id, 5);
    }

    #[test]
    fn bounded_table_and_index() {
        let config = [("flow.hash-size".into(), "2".into()), ("flow.prealloc".into(), "0".into()),
            ("flow.memcap".into(), (128 + 2 * memory::BASE).to_string())].into();
        let mut flows = Table::new(Policy::from_config(&config).unwrap());
        let mut port = 0;
        for i in 1u16..=1000 {
            let p = next_row_packet(&mut port, u32::from(i % 2));
            let now = DateTime::UNIX_EPOCH + TimeDelta::seconds(2 * i64::from(i));
            if let Some(old) = flows.reserve(&p, now).unwrap() {
                assert_eq!(old.reason, "forced");
                assert_eq!(old.id, u64::from(i - 1));
            }
            flows.track(&p, now, i.into(), 42).unwrap();
            assert_eq!(flows.deadlines.len(), flows.flows.len());
            assert!(flows.len() <= 2);
            assert!(flows.reserve(&p, now).unwrap().is_none());
        }
        assert_eq!(flows.total, 1000);
    }
}

#[cfg(test)]
mod legacy;
