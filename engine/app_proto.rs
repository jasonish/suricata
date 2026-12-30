//! Protocol detection progress is directional. Rules can inspect both
//! directions, including after an HTTP upgrade.
use crate::decode::{Packet, Protocol};
use crate::flow::Flow;
use anyhow::{bail, ensure, Result};
use serde_json::json;

pub(crate) mod patterns;
pub(crate) mod udp;
#[cfg(test)]
mod sessions;

/// Protocol detection ports use the same group, list and range syntax as
/// signature ports. A transport can override the parser mode. For port
/// registration the common detection-ports node takes precedence as a unit.
#[derive(Clone, Default)]
pub struct Probe {
    destination: Option<std::sync::Arc<crate::header::Endpoint>>,
    source: Option<std::sync::Arc<crate::header::Endpoint>>,
    pub parse: bool,
    pub default_ports: bool,
}

/// Union of registered UDP probe ports. A miss on both endpoints
/// excludes even midstream and inverse probes. Leave established
/// sessions, payload signatures and direction checks to their parsers.
pub(crate) struct UdpPorts(crate::header::PortMask);

impl UdpPorts {
    pub fn new(policy: &crate::flow::Policy) -> Self {
        let mut ports = crate::header::PortMask::new();
        let probes = [&policy.dns[0], &policy.llmnr[0], &policy.mdns,
            &policy.datagram.ntp, &policy.datagram.snmp, &policy.ldap.ports[0],
            &policy.ike, &policy.krb[0], &policy.tftp, &policy.dhcp, &policy.quic.probe];
        for probe in probes.into_iter().chain(policy.nfs[0].as_ref().map(|n| &n.ports))
                .chain(policy.enip[0].as_ref().map(|e| &e.ports)) {
            for endpoint in probe.destination.iter().chain(&probe.source) {
                ports.include(endpoint);
            }
        }
        Self(ports)
    }

    pub fn possible(&self, ports: [u16; 2]) -> bool {
        ports.into_iter().any(|p| self.0.contains(p))
    }
}

impl Probe {
    pub(crate) fn port_node(config: &std::collections::BTreeMap<String, String>,
                            app: &str, transport: &str) -> Option<String> {
        let key = format!("app-layer.protocols.{app}");
        let common = format!("{key}.detection-ports");
        let local = format!("{key}.{transport}.detection-ports");
        [common, local].into_iter().find(|prefix| {
            config.contains_key(prefix) || config.range(format!("{prefix}.")..)
                .next().is_some_and(|(name, _)| name.starts_with(&format!("{prefix}.")))
        })
    }

    fn expressions<'a>(config: &'a std::collections::BTreeMap<String, String>, node: &str)
            -> (Option<&'a str>, Option<&'a str>) {
        let value = |field| config.get(&format!("{node}.{field}")).map(String::as_str);
        (value("dp").or_else(|| value("toserver")), value("sp").or_else(|| value("toclient")))
    }

    pub(crate) fn registers(config: &std::collections::BTreeMap<String, String>,
                            app: &str, transport: &str) -> bool {
        // Protocols with default ports only lose the detector when
        // an explicit node contains no scalar registration.
        Self::port_node(config, app, transport).is_none_or(|node| {
            let (destination, source) = Self::expressions(config, &node);
            destination.is_some() || source.is_some()
        })
    }

    pub fn load(config: &std::collections::BTreeMap<String, String>, app: &str,
                transport: &str, defaults: &str) -> Result<Self> {
        // Dynamically loaded protocol names do not appear in the built-in
        // transport registry. A registered probe defaults to parsing.
        let key = format!("app-layer.protocols.{app}");
        let mode = crate::config::ParserMode::read(config, &format!("{key}.{transport}.enabled"))?
            .or(crate::config::ParserMode::read(config, &format!("{key}.enabled"))?)
            .unwrap_or(crate::config::ParserMode::Parse);
        if !mode.enabled() { return Ok(Self::default()) }
        // SCAppLayerProtoDetectPPParseConfPorts chooses one node.
        // An explicit node, including one with a YAML sequence rather
        // than a scalar port expression, suppresses the default ports.
        let node = Self::port_node(config, app, transport);
        let endpoint = |ports: &str| -> Result<_> {
            let list;
            let ports = if ports.contains(',') && !ports.trim_start().starts_with('[') {
                list = format!("[{ports}]");
                &list
            } else { ports };
            Ok(std::sync::Arc::new(crate::header::Endpoint::probe(ports, config)?))
        };
        let (dp, sp) = match &node {
            Some(node) => Self::expressions(config, node),
            None => ((!defaults.is_empty()).then_some(defaults), None),
        };
        let source = sp.map(endpoint).transpose()?;
        Ok(Self { destination: dp.map(endpoint).transpose()?, source,
            parse: mode == crate::config::ParserMode::Parse, default_ports: node.is_none() && !defaults.is_empty() })
    }

    pub fn enabled(&self) -> bool { self.destination.is_some() || self.source.is_some() }

    fn direction(&self, src: std::net::IpAddr, dst: std::net::IpAddr, ports: [u16; 2]) -> bool {
        self.destination.as_ref().is_some_and(|p| p.matches(dst, ports[1])) ||
            self.source.as_ref().is_some_and(|p| p.matches(src, ports[0]))
    }

    pub fn accepts(&self, flow: &Flow) -> bool {
        self.direction(flow.src, flow.dst, flow.ports)
    }

    fn pending(&self, flow: &Flow, bytes: u32, max_depth: u16) -> bool {
        (max_depth == 0 || bytes <= u32::from(max_depth)) && self.accepts(flow)
    }

    pub fn response(&self, packet: &Packet, midstream: bool) -> bool {
        self.source.as_ref().is_some_and(|p| p.matches(packet.src, packet.ports[0])) ||
            (midstream && self.destination.as_ref().is_some_and(|p| p.matches(packet.src, packet.ports[0])))
    }

    pub fn accepts_midstream(&self, flow: &Flow, midstream: bool) -> bool {
        if self.accepts(flow) { return true }
        // Midstream detection tries the inverse tuple as well, including
        // the first TCP segment when neither direction has been confirmed.
        if midstream && (flow.proto == Protocol::Udp || flow.session.midstream) {
            return self.direction(flow.dst, flow.src, [flow.ports[1], flow.ports[0]])
        }
        flow.proto == Protocol::Udp && flow.packets[0] == 0 && self.source.as_ref().is_some_and(|p| p.matches(flow.dst, flow.ports[1]))
    }
}


#[derive(Clone, Copy, Default, PartialEq, Eq, Debug, PartialOrd, Ord)]
pub(crate) enum App {
    #[default]
    Unknown, Failed, Dcerpc, Pgsql, Rdp, Rfb, Nfs, Ldap, Enip, Modbus, Dnp3, Template, Plugin(u16), Http, Ftp, FtpData, Imap, Smtp, Tls, Ssh, Smb, Dns, Llmnr, Mdns, Ntp, Snmp, Krb, Websocket, Telnet, Pop3, Ike, Quic, Dht, Dhcp, Tftp, Sip, Mqtt, Http2, HttpAny, Doh2,
}

impl App {
    pub(crate) fn dns(kind: crate::dns::Kind) -> Self {
        match kind {
            crate::dns::Kind::Dns => Self::Dns,
            crate::dns::Kind::Llmnr => Self::Llmnr,
            crate::dns::Kind::Mdns => Self::Mdns,
        }
    }

    pub(crate) fn datagram(proto: crate::datagram::Protocol) -> Self {
        use crate::datagram::Protocol;
        match proto {
            Protocol::Ntp => Self::Ntp,
            Protocol::Snmp => Self::Snmp,
            Protocol::Dht => Self::Dht,
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Plugin(_) => "plugin",
            Self::Unknown => "unknown", Self::Failed => "failed", Self::Http => "http", Self::Http2 => "http2",
            Self::HttpAny => "http_any", Self::Doh2 => "doh2", Self::Ftp => "ftp", Self::FtpData => "ftp-data",
            Self::Dcerpc => "dcerpc", Self::Pgsql => "pgsql", Self::Rdp => "rdp", Self::Rfb => "rfb", Self::Nfs => "nfs", Self::Ldap => "ldap", Self::Enip => "enip", Self::Modbus => "modbus", Self::Dnp3 => "dnp3", Self::Template => "template", Self::Imap => "imap", Self::Smtp => "smtp", Self::Tls => "tls", Self::Ssh => "ssh", Self::Smb => "smb",
            Self::Llmnr => "llmnr", Self::Mdns => "mdns", Self::Dns => "dns", Self::Ntp => "ntp", Self::Snmp => "snmp", Self::Krb => "krb5", Self::Websocket => "websocket", Self::Telnet => "telnet", Self::Pop3 => "pop3", Self::Ike => "ike", Self::Quic => "quic", Self::Dht => "bittorrent-dht", Self::Dhcp => "dhcp", Self::Tftp => "tftp",
            Self::Sip => "sip", Self::Mqtt => "mqtt",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Event { Mismatch, OneDirection, WrongDirection, Skipped, Unexpected, NoTls }

#[derive(Default)]
pub struct Detection {
    sides: [App; 2],
    plugin: Option<std::sync::Arc<str>>,
    original: App,
    expected: App,
    pub failed_change: Option<usize>,
    counted_failure: bool,
    pending_counter: App,
    current: App,
    probe_only: Option<App>,
    retiring: bool,
    tunnel_http: bool,
    deferred_tls_request: bool,
    deferred_smtp_reply: bool,
    tls_reset: bool,
    pub(crate) response_eof: bool,
    pending: [bool; 2],
    data: [bool; 2],
    pub done: bool,
    seen: u8,
    events: u8,
}

/// Protocols which can identify a stream without allocating a parser.
/// Keep the result until flow teardown, including across stream flushes.
#[derive(Clone, Default)]
pub(crate) struct DetectionOnly(Vec<App>);

impl DetectionOnly {
    pub fn load(config: &std::collections::BTreeMap<String, String>) -> Result<Self> {
        use App::*;
        let mut enabled = Vec::new();
        for app in [Http, Http2, Ssh, Tls, Smtp, Smb, Mqtt, Dhcp, Tftp,
                Dcerpc, Pgsql, Rdp, Rfb, Nfs, Ldap, Enip, Modbus, Dnp3, Template, Ftp,
                Imap, Dns, Llmnr, Krb, Websocket, Telnet, Pop3, Sip] {
            let tcp = !matches!(app, Dhcp | Tftp);
            let mode = crate::config::transports(config, app.name())?[usize::from(tcp)];
            if mode == crate::config::ParserMode::Detect { enabled.push(app); }
        }
        Ok(Self(enabled))
    }

    pub(crate) fn contains(&self, app: App) -> bool { self.0.contains(&app) }

    pub fn identify(&self, flow: &mut Flow, app: App, counts: &mut crate::driver::Stats) -> bool {
        if !self.contains(app) { return false }
        if flow.detection.probe_only.is_none() {
            flow.detection.probe_only = Some(app);
            match app {
                App::Http => counts.http_flows += 1,
                App::Http2 => counts.h2_flows += 1,
                App::Ssh => counts.ssh_flows += 1,
                App::Tls => counts.tls += 1,
                App::Smb => counts.smb_flows += 1,
                App::Mqtt => counts.mqtt_flows += 1,
                App::Dhcp if flow.detection.first_datagram() => counts.dhcp_flows += 1,
                App::Smtp => counts.smtp_flows += 1,
                App::Ftp => counts.ftp_flows += 1,
                App::Tftp if flow.detection.first_datagram() => counts.tftp_flows += 1,
                _ => (),
            }
        }
        true
    }
}

impl Detection {
    pub fn probe_only(&self) -> bool { self.probe_only.is_some() }

    pub(crate) fn probing(&self, app: App) -> bool { self.probe_only == Some(app) }

    pub(crate) fn identified_without_parser(&self) -> bool {
        self.probe_only == Some(self.current)
    }

    // When depth rejected the entire request, the response can still
    // identify its own direction. A request-first parser cannot start.
    pub(crate) fn response_without_request(&mut self, app: App) -> bool {
        if self.current != App::Unknown || self.data[0] { return false }
        self.probe_only = Some(app);
        true
    }

    pub(crate) fn request_without_greeting(&mut self, app: App) -> bool {
        if self.data[1] || self.current != App::Unknown { return false }
        self.probe_only = Some(app);
        true
    }

    fn finish_response_only(&mut self, app: App, inline: bool, reset: bool) {
        self.finish_unknown(inline);
        self.sides[1] = app;
        // A passive reset ends the probe without scheduling packet
        // notifications for the next segment in either direction.
        if !inline && reset { self.pending = [false; 2]; }
    }

    fn raise(&mut self, event: Event) {
        let bit = 1 << event as u8;
        if self.seen & bit == 0 {
            self.seen |= bit;
            self.events |= bit;
        }
    }

    pub(crate) fn failed_starttls(&mut self) {
        self.events |= (1 << Event::Unexpected as u8) | (1 << Event::NoTls as u8);
    }

    pub fn clear_events(&mut self) { self.events = 0; }
    pub fn has_events(&self) -> bool { self.events != 0 }
    pub fn has_event(&self, event: Event) -> bool { self.events & (1 << event as u8) != 0 }

    pub fn starttls(&mut self, original: App, counts: &mut crate::driver::Stats) {
        self.count_pending(counts);
        *self = Self { original, expected: App::Tls, ..Default::default() };
    }

    pub(crate) fn expect_tls(&mut self) { self.expected = App::Tls; }

    pub(crate) fn expecting_tls(&self) -> bool { self.expected == App::Tls }

    pub fn started_as_ftp(&self) -> bool { self.original == App::Ftp }
    pub fn started_as_smtp(&self) -> bool { self.original == App::Smtp }
    pub fn started_as_http(&self) -> bool { self.original == App::Http }

    pub(crate) fn expecting_websocket(&self) -> bool {
        self.current == App::Http && self.expected == App::Websocket
    }

    pub(crate) fn http_upgrade(&self) -> bool {
        self.current == App::Http && matches!(self.expected, App::Websocket | App::Http2)
    }

    pub(crate) fn replace_expected(&mut self, next: App) -> App {
        std::mem::replace(&mut self.expected, next)
    }

    pub(crate) fn expect_websocket(&mut self) {
        if self.current == App::Http { self.expected = App::Websocket; }
    }

    // A parser switch can finish the original protocol's response
    // probe on the same packet as its last cleartext transaction.
    fn retire_response(&mut self, immediate: bool) {
        self.retiring = true;
        if self.sides[1] == App::Unknown {
            self.sides[1] = self.current;
            self.pending[1] = true;
            self.done |= immediate;
        }
    }

    pub fn smtp_mismatch(&self) -> bool { self.sides == [App::Tls, App::Smtp] }

    pub fn upgrading(&self) -> bool {
        self.current == App::Unknown && self.expected != App::Unknown
    }

    pub fn finish_upgrade(&mut self, inline: bool) {
        // EOF can identify unacknowledged data without producing a
        // detection alert on any of the previously seen packets.
        if self.current == App::Unknown {
            if let Some(app) = self.probe_only {
                if self.response_eof { self.finish_response_only(app, inline, true); }
                else { self.current = app; }
            }
        }
        if self.failed_change.is_some() {
            self.expected = App::Http2;
            // Inline delivery has already exposed the complete upgrade
            // to the parser. Only the new protocol is unresolved at EOF.
            if inline {
                self.original = App::Http;
                self.finish_unknown(false);
            } else {
                self.original = App::Unknown;
            }
        }
        if self.expected == App::Tls && self.current == App::Unknown {
            self.finish_unknown(false);
        }
    }

    pub fn tls_request_to_smtp(&mut self) {
        self.current = App::Smtp;
        self.sides = [App::Tls, App::Smtp];
        self.raise(Event::Mismatch);
    }

    pub fn smtp_reply_to_tls(&mut self) {
        self.current = App::Tls;
        self.sides = [App::Tls, App::Smtp];
        self.raise(Event::Mismatch);
    }

    fn label(&self, app: App) -> &str {
        match app {
            App::Plugin(_) => self.plugin.as_deref().unwrap_or("unknown"),
            _ => app.name(),
        }
    }

    pub fn protocols(&self) -> [std::borrow::Cow<'static, str>; 5] {
        let expected = if self.original == App::Http && self.current == App::Http2 {
            App::Http2
        } else { self.expected };
        [self.current, self.sides[0], self.sides[1], self.original, expected].map(|app| match app {
            App::Plugin(_) => std::borrow::Cow::Owned(self.label(app).to_owned()),
            _ => std::borrow::Cow::Borrowed(app.name()),
        })
    }

    pub(crate) fn deliver_pending(&mut self, dir: usize) {
        self.done = std::mem::take(&mut self.pending[dir]);
    }

    pub fn failed(&self) -> bool { self.current == App::Failed }

    pub fn account_failure(&mut self, failed_upgrade: bool, counts: &mut crate::driver::Stats) {
        if !self.counted_failure && (self.failed() || failed_upgrade) {
            counts.failed_tcp += 1;
            self.counted_failure = true;
        }
    }

    // Creating a parser can precede protocol detection on the other
    // stream by several packets. Only charge the flow once that stream
    // has resolved, or when the parser receives a normal EOF.
    pub(crate) fn identify_at_eof(&mut self, app: App) {
        if self.current == App::Unknown { self.current = app; }
    }

    pub(crate) fn defer_counter(&mut self, app: App) {
        self.pending_counter = app;
    }

    pub(crate) fn stop_counter(&mut self, app: App) {
        if self.pending_counter == app { self.pending_counter = App::Unknown; }
    }

    pub(crate) fn count_pending(&mut self, counts: &mut crate::driver::Stats) {
        match std::mem::take(&mut self.pending_counter) {
            App::Tls => counts.tls += 1,
            App::Pgsql => counts.pgsql_flows += 1,
            App::Rdp => counts.rdp_flows += 1,
            App::Ldap => counts.ldap_flows[1] += 1,
            App::Rfb => counts.rfb_flows += 1,
            App::Imap => counts.imap_flows += 1,
            App::Mqtt => counts.mqtt_flows += 1,
            App::Ssh => counts.ssh_flows += 1,
            App::Dcerpc => counts.dcerpc_flows[1] += 1,
            App::Enip => counts.enip_flows[1] += 1,
            App::Modbus => counts.modbus_flows += 1,
            App::Pop3 => counts.pop3_flows += 1,
            App::Template => counts.message_protocols.entry("template".into()).or_default().flows += 1,
            App::Krb => counts.krb_flows[1] += 1,
            App::Dns => counts.dns_flows[crate::dns::Kind::Dns.counter(1)] += 1,
            App::Llmnr => counts.dns_flows[crate::dns::Kind::Llmnr.counter(1)] += 1,
            App::Sip => counts.sip_flows[1] += 1,
            App::Telnet => counts.telnet_flows += 1,
            App::Ftp => counts.ftp_flows += 1,
            App::Smtp => counts.smtp_flows += 1,
            App::Dnp3 => counts.dnp3_flows += 1,
            App::Nfs => counts.nfs_flows[1] += 1,
            App::Unknown => (),
            _ => unreachable!(),
        }
    }

    pub(crate) fn account_tcp(&mut self, counts: &mut crate::driver::Stats, modes: &DetectionOnly) {
        self.account_failure(false, counts);
        // Without a parser, identifying one side ends probing on
        // both. The other directional label remains unknown.
        if self.pending_counter != App::Unknown && self.current == self.pending_counter &&
                (!self.sides.contains(&App::Unknown) || modes.contains(self.current) ||
                    self.current == App::Tls && self.tls_reset) {
            self.count_pending(counts);
        }
    }

    // A reply to a request lost before detection can identify the
    // server protocol without establishing a usable parser.
    pub(crate) fn orphan_reply(&mut self, app: App) {
        if self.current == App::Unknown {
            self.current = App::Failed;
            self.sides[1] = app;
        }
    }

    pub(crate) fn empty_transfer(&mut self) {
        self.current = App::Failed;
        self.sides = [App::FtpData; 2];
        self.raise(Event::WrongDirection);
    }

    pub(crate) fn starttls_eof(&mut self, original: App) {
        self.retiring = false;
        self.original = original;
        self.expected = App::Tls;
        self.finish_unknown(true);
    }

    pub(crate) fn fail_tunnel(&mut self, inline: bool) {
        self.original = App::Http;
        self.finish_unknown(inline);
    }

    pub(crate) fn finish_unknown(&mut self, inline: bool) {
        self.current = App::Failed;
        self.sides = [App::Failed; 2];
        self.pending = [true; 2];
        self.done = inline;
    }

    pub fn different_response(&self) -> bool {
        matches!(self.sides, [App::Http, App::Ssh | App::Dcerpc | App::Sip])
    }

    fn alien_response(&self) -> bool {
        self.sides == [App::Http, App::Ssh]
    }

    pub(crate) fn side_complete(&self, dir: usize) -> bool { self.sides[dir] != App::Unknown }

    pub fn failed_request(&self) -> bool { self.sides[0] == App::Failed }

    pub fn failed_response(&self) -> bool { self.sides[1] == App::Failed }

    // Count the first UDP probe even when only the reply identifies a
    // parser. That parser can create transactions without another flow.
    pub(crate) fn first_datagram(&self) -> bool {
        self.sides == [App::Unknown; 2]
    }

    pub(crate) fn reverse_datagram(&mut self) {
        self.sides.swap(0, 1);
        self.data.swap(0, 1);
        self.pending.swap(0, 1);
    }

    // Each direction gets one datagram to identify the protocol. If the
    // peer succeeds later, resume delivery in both directions.
    pub(crate) fn inspect_datagram(&self, dir: usize) -> bool {
        match self.current {
            App::Unknown | App::Failed => !self.side_complete(dir),
            _ => true,
        }
    }

    // Some datagram parsers emit alerts before the packet detection
    // pass. Publish the selected protocol now so that a failed peer
    // remains distinguishable from the final protocol on these alerts.
    // The packet pass still owns directional notifications.
    pub(crate) fn select_datagram(&mut self, app: App) {
        if matches!(self.current, App::Unknown | App::Failed) { self.current = app; }
    }

    // A UDP probe failure is directional. The peer may subsequently
    // identify the protocol without a stream detection anomaly.
    pub fn fail_datagram(&mut self, dir: usize) {
        self.sides[dir] = App::Failed;
        self.current = App::Failed;
        self.done = true;
        self.pending = [true; 2];
    }

    pub fn other_http_reply(&mut self, app: App) {
        if self.sides[0] == App::Http && self.sides[1] == App::Unknown {
            self.raise(Event::Mismatch);
            self.sides[1] = app;
            self.pending[1] = true;
        }
    }

    pub fn fail_response(&mut self) -> bool {
        self.raise(Event::OneDirection);
        self.pending[1] = true;
        std::mem::replace(&mut self.sides[1], App::Failed) != App::Failed
    }

    pub(crate) fn defer_smtp_reply(&mut self) {
        self.deferred_smtp_reply = true;
    }

    pub(crate) fn defer_tls_request(&mut self) {
        self.deferred_tls_request = true;
    }

    pub fn fail_request(&mut self) { self.raise(Event::OneDirection); self.sides[0] = App::Failed; }

    pub fn metadata(&self, event: &mut serde_json::Value) {
        if let Some(name) = self.name() { event["app_proto"] = json!(name); }
        if self.expected != App::Unknown && self.expected != self.current {
            event["app_proto_expected"] = json!(self.label(self.expected));
        }
        if self.original != App::Unknown { event["app_proto_orig"] = json!(self.label(self.original)); }
        for (side, key) in self.sides.iter().zip(["app_proto_ts", "app_proto_tc"]) {
            if *side != App::Unknown && *side != self.current {
                event[key] = json!(self.label(*side));
            }
        }
    }

    pub(crate) fn current(&self) -> App { self.current }

    pub fn name(&self) -> Option<&str> {
        (self.current != App::Unknown).then(|| self.label(self.current))
    }
}

/// Port probes whose lifetime can extend beyond pattern detection.
#[derive(Clone)]
pub struct TcpProbes {
    pub http2: Probe,
    pub ftp: Probe,
    pub tls: Probe,
    pub smb: Probe,
    pub mqtt: Probe,
    pub imap: Probe,
    pub smtp: Probe,
    pub pgsql: Probe,
    pub dns: Probe,
    others: Vec<Probe>,
    midstream: bool,
}

impl TcpProbes {
    pub fn load(config: &std::collections::BTreeMap<String, String>, dns: &Probe, midstream: bool) -> Result<Self> {
        let mut others = Vec::new();
        if midstream {
            // Even a short probe in the inverse direction matters on
            // pickup. PP_DONE is only updated by probes in the original
            // direction, or if neither tuple has a registered parser.
            for (name, default) in [
                ("krb5", "88"), ("pop3", "110"), ("ldap", "389,3268"), ("telnet", "23"),
                ("nfs", "2049"), ("rdp", "3389"), ("enip", "44818"),
                ("modbus", ""), ("dnp3", ""),
            ] {
                let ports = Probe::load(config, name, "tcp", default)?;
                if ports.enabled() { others.push(ports); }
            }
        }
        Ok(Self {
            http2: Probe::load(config, "http2", "tcp", "80")?,
            ftp: Probe::load(config, "ftp", "tcp", "21")?,
            tls: Probe::load(config, "tls", "tcp", "443")?,
            smb: Probe::load(config, "smb", "tcp", "445")?,
            mqtt: Probe::load(config, "mqtt", "tcp", "1883")?,
            imap: Probe::load(config, "imap", "tcp", "143")?,
            smtp: Probe::load(config, "smtp", "tcp", "25,465")?,
            pgsql: if crate::config::transports(config, "pgsql")?[1].enabled() {
                Probe::load(config, "pgsql", "tcp", "5432")?
            } else { Probe::default() },
            dns: dns.clone(), others, midstream,
        })
    }

    // A gap at the start of an unknown stream ends that direction's
    // probes. The next delivery on the opposite side can then finish
    // detection with the bytes it held, including at EOF.
    pub(crate) fn after_gap(&self, flow: &Flow, side: usize, flush: bool) -> bool {
        if !flow.gap[1 - side] || flow.progress[side].has_discarded_data() ||
                !flow.streams[1 - side].as_ref().is_some_and(|s| s.leading_gap()) {
            return false
        }
        let bytes = flow.progress[side].detection_bytes(&flow.progress[1 - side], flush);
        if side == 0 { self.request_exhausted(flow, bytes) }
        else { self.response_exhausted(flow, bytes) }
    }

    pub(crate) fn exhausted_at_eof(&self, flow: &Flow) -> bool {
        (flow.tcp_state != "closed" || flow.session.midstream || flow.session.reset_before_peer_fin()) &&
            flow.detection.name().is_none() && flow.transactions == 0 &&
            !flow.protocol_change() && flow.telnet.is_none() && flow.mqtt.is_none() &&
            flow.http.is_none() && flow.transfer.is_none() && flow.dcerpc.is_none() &&
            flow.enip.is_none() && self.exhausted(flow, true)
    }

    pub(crate) fn exhausted(&self, flow: &Flow, inline: bool) -> bool {
        let [client, server] = &flow.progress;
        // A retained span after a missing prefix contributes to the
        // sequence space, but supplies no bytes to a pattern probe.
        if client.at_depth() || server.at_depth() ||
                flow.streams.iter().flatten().any(|stream| stream.leading_gap()) { return false }
        let request = client.detection_bytes(server, inline);
        let response = server.detection_bytes(client, inline);
        let midstream = flow.session.midstream && flow.syn_ack.is_none();
        self.request_exhausted(flow, request) &&
            (midstream || self.response_exhausted(flow, response))
    }

    fn response_exhausted(&self, flow: &Flow, bytes: u32) -> bool {
        bytes >= self.response_depth() as u32 && !self.dns.pending(flow, bytes, 14)
    }

    fn registered(&self) -> impl Iterator<Item = &Probe> {
        [&self.http2, &self.ftp, &self.dns, &self.smb, &self.mqtt, &self.imap, &self.tls,
            &self.pgsql, &self.smtp].into_iter().chain(&self.others)
    }

    // A response pattern match reopens the unknown request's probing
    // parsers. With midstream detection enabled they also try the peer
    // direction before releasing the original stream to the parser.
    pub(crate) fn retry_request(&self, flow: &Flow) -> bool {
        self.midstream && self.registered().any(|probe| probe.accepts(flow))
    }

    // With midstream pickup, response detection also tries the
    // request patterns before releasing an unrecognized prefix.
    pub(crate) fn response_depth(&self) -> usize {
        if self.midstream { 17 } else { 10 }
    }

    pub(crate) fn request_exhausted(&self, flow: &Flow, bytes: u32) -> bool {
        if bytes < 17 || self.http2.pending(flow, bytes, 24) ||
                (bytes < crate::smb::MIN_REC_SIZE as u32 && self.smb.accepts(flow)) {
            return false
        }
        if !flow.session.midstream || flow.syn_ack.is_some() { return true }
        let mut inverse = false;
        for probe in self.registered() {
            if probe.accepts(flow) { return true }
            inverse |= probe.direction(flow.dst, flow.src, [flow.ports[1], flow.ports[0]]);
        }
        !inverse
    }
}

pub fn update(flow: &mut Flow, packet: &Packet, reverse: bool, replay: &crate::driver::Replay, depth: usize) {
    let inline = replay.inline;
    use App::*;
    let dir = usize::from(reverse);
    let data = packet.payload;
    let established = packet.proto == Protocol::Tcp && flow.packet_established();
    let starttls = flow.pending_starttls();
    let discarded = flow.connect_at_depth(inline);
    let tunnel_eof = !discarded && (flow.connect_pending || flow.unidentified_tunnel()) &&
        packet.proto == Protocol::Tcp && flow.tcp_state == "closed" && crate::frames::closes(flow, packet);
    let tunnel_limit = flow.session.change_at.is_none() && !flow.connect_pending && flow.unidentified_tunnel();
    let detection = &mut flow.detection;
    let immediate = inline || packet.proto != Protocol::Tcp;
    detection.deliver_pending(dir);
    // A response can select HTTP before the tunneled request probe
    // fails. Schedule its notification after delivering older probes.
    if flow.tunnel && detection.failed_request() && detection.has_event(Event::OneDirection) {
        detection.pending[0] = true;
        detection.done |= inline;
    }
    if detection.failed() {
        if packet.proto != Protocol::Udp || detection.side_complete(dir) { return }
        // The first datagram failed. A reply may still select a parser.
        detection.current = Unknown;
    }
    detection.data[dir] |= !data.is_empty() && !flow.progress[dir].at_depth();
    if flow.progress[dir].at_depth() && !detection.side_complete(dir) &&
            matches!(detection.pending_counter, Imap | Pgsql | Pop3) {
        detection.pending_counter = Unknown;
    }
    // An asynchronous TCP session advances the sender, but keeps
    // passive detection notifications on the next packet in that
    // direction. Only inline inspection notifies the current packet.
    let side = if immediate || flow.session.async_delivery() { dir } else { 1 - dir };
    if (tunnel_eof || tunnel_limit) && detection.current == Http {
        // The new probe ended before a protocol could take over.
        // Retain the original HTTP label for both alerts and flows.
        detection.fail_tunnel(inline);
        return
    }
    if flow.connect_pending && detection.current == Http {
        // The successful CONNECT response retired the HTTP parser. Publish
        // the response probe on its delivery packet, then use only new
        // stream data to detect the protocol inside the tunnel.
        if detection.sides[1] == Unknown {
            detection.sides[1] = Http;
            detection.pending[1] = true;
            detection.done |= immediate;
            detection.data = [!immediate && !reverse && !data.is_empty(), false];
        }
        return
    }
    // A client command can still identify IMAP when the entire
    // greeting was discarded. In passive mode the peer ACK delivers
    // that command, so raw inspection stays active until then.
    if detection.probe_only == Some(Imap) && flow.progress[1].at_depth() && !detection.data[1] {
        if side == 0 && flow.progress[0].detection_bytes(&flow.progress[1], inline) != 0 {
            detection.finish_unknown(inline);
            detection.sides[0] = Imap;
        }
        return
    }
    if flow.progress[0].at_depth() && !detection.data[0] && detection.current == Unknown &&
            side == 1 && detection.data[1] {
        if let Some(app @ (Tls | Http)) = detection.probe_only {
            let reset = packet.header[13] & 4 != 0;
            if !inline && (reset || flow.progress[1].detection_bytes(&flow.progress[0], false) == 0) {
                // An accepted reset handles the sender's stream. Even
                // when it carries the first response ACK, the peer probe
                // must wait for a normal delivery or worker EOF.
                detection.response_eof |= reset;
                return
            }
            detection.response_eof = false;
            detection.finish_response_only(app, inline, reset);
            return
        }
    }
    let ssh = flow.http.is_some() && data.starts_with(b"SSH-");
    let app = if let Some(identified) = detection.probe_only { identified }
    else if let Some(h2) = &flow.http2 {
        if h2.doh2 { Doh2 } else { Http2 }
    } else if let Some(http) = &flow.http {
        // The first acknowledged response can also release the Fast
        // Open request. Publish both probes on the delivery packet.
        if !immediate && side == 1 && flow.session.fast_open && !flow.session.ignored_syn_data &&
                detection.current == Unknown && http.detected() &&
                flow.streams[0].as_ref().is_some_and(|s| s.consumed != 0) {
            detection.sides[0] = Http;
            detection.current = Http;
            detection.pending[0] = true;
        }
        if ssh { Ssh }
        else if side == 1 && !flow.gap[1] && http.response_pending() { Unknown }
        else if http.detected() { Http } else { Unknown }
    } else if flow.tls.is_some() { Tls }
    else if flow.ssh.as_ref().is_some_and(|s| s.sides[side].identified) { Ssh }
    else if let Some(state) = &flow.dns {
        // Port selection allocates TCP DNS state during the handshake.
        // Wait for a valid header or a parsed message before marking
        // detection complete. A partial length prefix is not a match.
        if packet.proto != Protocol::Tcp || state.detect_only || state.frames[side] != 0 ||
                flow.streams[side].as_ref().is_some_and(|stream| {
                    let ack = if inline { None } else { flow.progress[1 - side].last_ack() };
                    let available = stream.available(ack);
                    available >= 14 && crate::dns::probe::probe_tcp(&stream.pending()[..available]).0
                }) {
            App::dns(state.kind)
        } else { Unknown }
    }
    else if flow.transfer.is_some() && (flow.transactions != 0 || flow.parser_failed) { FtpData }
    else if flow.ftp.is_some() { Ftp }
    else if flow.pgsql.as_ref().is_some_and(|s| s.identified(side)) { Pgsql }
    else if flow.rdp.as_ref().is_some_and(|s| s.detected) { Rdp }
    else if flow.rfb.is_some() { Rfb }
    else if let Some(nfs) = flow.nfs.as_ref().filter(|state| state.detected) {
        // A wire packet reaching stream depth does not itself supply
        // the missing bytes of an NFS response probe.
        if side == 1 && packet.proto == Protocol::Tcp && nfs.response_pending() { return }
        Nfs
    }
    else if flow.ldap.is_some() { Ldap }
    else if flow.enip.is_some() { Enip }
    else if flow.modbus.as_ref().is_some_and(|state| state.identified[side]) { Modbus }
    else if let Some(state) = &flow.dnp3 {
        if !state.identified(side) { return }
        Dnp3
    }
    else if let Some(state) = &flow.template {
        if let Some(ext) = state.registration() {
            detection.plugin.get_or_insert_with(|| ext.name.clone());
            Plugin(ext.id)
        } else { Template }
    }
    else if flow.imap.is_some() { Imap }
    // The port probe checks the flow's byte count, including the
    // handshake, even when the client has not sent a command yet.
    // A closing ACK may expose HELO, EHLO or QUIT to the detector
    // before the line parser gets its first client delivery.
    else if flow.smtp.as_ref().is_some_and(|s| s.identified(flow.bytes[0] > 4 &&
        replay.probes.smtp.direction(flow.src, flow.dst, flow.ports)) ||
        side == 0 && flow.streams[0].as_ref().is_some_and(|stream|
            crate::smtp::request_pattern(stream.pending(),
                !replay.probes.ftp.direction(flow.src, flow.dst, flow.ports)))) { Smtp }
    else if flow.krb.is_some() { Krb }
    else if flow.websocket.is_some() { Websocket }
    else if flow.telnet.is_some() { Telnet }
    else if flow.pop3.is_some() { Pop3 }
    else if flow.ike.is_some() { Ike }
    else if flow.quic.is_some() { Quic }
    else if flow.tftp { Tftp }
    else if let Some(proto) = flow.datagram {
        App::datagram(proto)
    }
    else if flow.dhcp { Dhcp }
    else if flow.smb.is_some() { Smb }
    else if flow.dcerpc.is_some() {
        if side == 1 && detection.current == Dcerpc && detection.sides[side] == Unknown &&
                flow.dcerpc.as_ref().is_some_and(|s| s.http_response) {
            detection.raise(Event::Mismatch);
            Http
        } else { Dcerpc }
    }
    else if flow.sip.is_some() { Sip }
    else if flow.mqtt.is_some() { Mqtt }
    else { Unknown };
    if (detection.started_as_ftp() && detection.upgrading() || flow.pop3_tls && starttls.is_some()) && app == Unknown {
        // The first cleartext exchange has been flushed. Only bytes
        // following the upgrade can resolve the new protocol.
        let visible = std::array::from_fn(|i|
            flow.progress[i].detection_bytes(&flow.progress[1 - i], inline));
        if flow.session.change_at != Some(visible) || flow.tcp_state == "closed" {
            // An alert that cannot start the client probe still
            // completes this delivery. A pure ACK has no new prefix.
            if inline && data.starts_with(&[21, 3]) { flow.session.change_at = Some(visible); }
            // While TLS recognition is unresolved, every inspection
            // of the pending bytes reports a fresh protocol mismatch.
            detection.failed_starttls();
            if flow.tcp_state == "closed" {
                detection.finish_unknown(inline);
                flow.session.change_at = None;
            }
        }
        return
    }
    if let Some(prior) = starttls {
        if prior == Smtp && detection.failed_request() && !detection.retiring {
            // The server probe failed on the last SMTP response.
            // Publish that failure before the pending TLS transition.
            detection.retiring = true;
            detection.done |= immediate;
        }
        if !detection.retiring && detection.current == prior && matches!(prior, Ldap | Pgsql | Imap | Pop3) {
            detection.retire_response(immediate);
        }
        return
    }
    if app == Unknown {
        if packet.proto == Protocol::Udp && !flow.firewall.skipped_udp_probe &&
                detection.current == Unknown {
            detection.fail_datagram(side);
            return
        }
        // Progress includes the cleartext exchange before STARTTLS. Those
        // bytes cannot exhaust the probes for the next protocol.
        if detection.upgrading() { return }
        if established && detection.current == Unknown && flow.transactions == 0 &&
                flow.dcerpc.is_none() && flow.transfer.is_none() && flow.http.is_none() {
            let [client, server] = &flow.progress;
            // The longest default TCP patterns end at 17 request bytes
            // (IMAP CAPABILITY) and 10 response bytes. With midstream
            // enabled, the response also runs the request patterns
            // even if the TCP handshake was captured.
            // A direction cut short by the stream depth cannot prove
            // that all application probes exhausted their input.
            if client.at_depth() || server.at_depth() { return }
            // PPGetProto retires a still undecided port probe only
            // *past* its registered maximum. The HTTP/2 registration
            // has no request callback, and TCP DNS includes its length.
            // Without a SYN/ACK, a midstream session must identify its
            // request protocol before it can trust a response probe.
            let exhausted = replay.probes.exhausted(flow, inline) ||
                replay.probes.after_gap(flow, side, inline);
            if !exhausted && (0..2).any(|i|
                    flow.progress[i].detection_limit_exceeded(&flow.progress[1 - i], depth)) {
                flow.detection.raise(Event::Skipped);
            } else if !exhausted {
                return
            }
            flow.detection.finish_unknown(inline);
        }
        return
    }
    // An ACK cannot complete an HTTP probe on a retired prefix.
    if app == Http && (!inline || flow.tunnel) && flow.progress[side].at_depth() &&
            detection.sides[side] == Unknown { return }
    // Reaching the client depth without delivering a command does
    // not supply a request probe for the earlier SMTP banner.
    if app == Smtp && side == 0 && flow.progress[0].at_depth() &&
            flow.smtp.as_ref().is_some_and(|s| s.request_pending()) { return }
    // A compatibility ClientHello is recognized only by a port
    // probe. If TLS was picked up from the reply, publish both sides
    // when that reply becomes visible to the detector.
    if app == Tls && detection.deferred_tls_request {
        if side == 0 { return }
        detection.deferred_tls_request = false;
        if replay.probes.tls.enabled() {
            detection.sides[0] = Tls;
            detection.pending[0] = true;
        } else {
            detection.fail_request();
        }
    }
    if detection.current == app && (app == Tls && flow.tls.as_ref().is_some_and(|s| s.parser_failed()) ||
            packet.proto == Protocol::Tcp && matches!(app, Rdp | Ldap | Pop3) && flow.app_error.is_some() ||
            app == Mqtt && flow.mqtt.as_ref().is_some_and(|s| s.stopped()) ||
            app == Smtp && flow.smtp.as_ref().is_some_and(|s| s.failed_before_request())) {
        // A fatal first record disables detection on subsequent packets.
        return
    }
    if app == Smtp {
        // The parser can process a command or a partial response that
        // is not sufficient to identify the protocol in that direction.
        if flow.smtp.as_ref().is_some_and(|s| s.awaiting_probe(side)) { return }
        if detection.current == Unknown && detection.sides[1] == Unknown &&
                (detection.deferred_smtp_reply || flow.smtp.as_ref().is_some_and(|s| s.banner_replayed())) {
            // Replay the buffered reply with the first client command.
            // Never overwrite a response that already failed its probe.
            if side != 0 { return }
            detection.deferred_smtp_reply = false;
            detection.sides[1] = Smtp;
            detection.pending[1] = true;
        }
    }
    // An accepted passive reset cannot acknowledge the peer's
    // pending command. An inline probe may already have seen it.
    if !immediate && packet.header[13] & 4 != 0 && app == Smb && flow.session.reversed_detection &&
            detection.current == Unknown {
        detection.response_eof = true;
        return
    }
    if !immediate && packet.header[13] & 4 != 0 && matches!(app, Smtp | Ftp) &&
            detection.probe_only == Some(app) { return }
    if app == Tls && detection.current == Unknown && detection.data == [false, true] {
        detection.raise(Event::WrongDirection);
    }
    if detection.done && detection.alien_response() { detection.raise(Event::Mismatch); }
    // A TCP detector without a registered parser stops after the first
    // direction. The pending notification for that direction still fires.
    if packet.proto == Protocol::Tcp && detection.current == app && replay.detect_only.contains(app) {
        return
    }
    if matches!(app, Websocket | Http2) && detection.current == Http && !detection.retiring &&
            (app == Websocket || flow.http2.as_ref().is_some_and(|s| s.upgrade_pending)) {
        // The response ACK still reports HTTP. Wait for the new protocol
        // before changing either directional label. The HTTP probe can
        // notify on both the switch packet and the next data delivery.
        detection.retire_response(immediate);
        detection.expected = app;
        detection.data = [false; 2];
        // The first client data can travel with the response ACK.
        detection.data[dir] = !immediate && !data.is_empty();
        return
    }
    if !inline && app == Http2 && flow.http2.as_ref().is_some_and(|s| s.preface_on_switch) {
        // If the response ACK carried the preface the HTTP flush
        // already selected HTTP/2 in the response direction. Keep
        // that notification, and wait for a real client delivery
        // before arming the opposite direction.
        if detection.retiring && detection.current == Http {
            detection.current = Http2;
            detection.original = Http;
            detection.retiring = false;
            detection.sides = [Unknown, Http2];
            if detection.probe_only == Some(Http2) {
                flow.http2 = None;
                flow.transactions = 0;
                return
            }
        }
        if side == 0 && flow.http2.as_ref().is_some_and(|s| s.awaiting_client_delivery()) { return }
    }
    if app == Http2 && detection.current == Http && detection.retiring && side == 1 &&
            flow.http2.as_ref().is_some_and(|s| s.upgrade_pending) {
        return
    }
    let side = if ssh { dir } else { side };
    if !immediate && !detection.data[side] { return }
    if immediate && (data.is_empty() || (app == Tls && flow.progress[side].at_depth())) { return }
    if app == Tls && detection.current == Tls && !immediate && packet.header[13] & 4 != 0 {
        // The accepted reset ends detection and charges this TLS flow,
        // but cannot acknowledge the peer for directional rules.
        detection.tls_reset = true;
        return
    }
    if flow.tunnel && detection.current == Http && app == Http && !detection.tunnel_http {
        // A CONNECT tunnel can carry another HTTP connection. Its probes
        // complete independently, even when the protocol label is unchanged.
        detection.sides = [Unknown; 2];
        detection.tunnel_http = true;
    }
    let upgraded = (flow.tunnel && detection.current == Http && app == Tls) ||
        matches!((detection.current, app), (Ldap | Pgsql | Imap | Pop3, Tls) | (Http, Http2 | Doh2 | Websocket) | (Http2, Doh2));
    if upgraded { detection.retiring = false; }
    if upgraded && matches!(app, Websocket | Http2) {
        // Each direction needs its own bytes to identify the new
        // protocol. The old HTTP notification can still fire.
        detection.sides = [Unknown; 2];
    }
    if upgraded && app == Http2 && detection.probe_only == Some(Http2) {
        // The h2c handshake kept the old HTTP transaction alive
        // through the switch. A detector has no HTTP/2 parser to
        // drain, or transactions of its own to report at shutdown.
        flow.http2 = None;
        flow.transactions = 0;
    }
    if upgraded && app == Tls {
        // CONNECT and STARTTLS restart probes. No old direction identifies
        // the TLS peer or completes the new flow counter.
        detection.sides = [Unknown; 2];
        if flow.progress[1 - side].at_depth() { detection.stop_counter(Tls); }
    }
    if app == Http2 && detection.current == Unknown &&
            !replay.probes.http2.direction(flow.src, flow.dst, flow.ports) {
        // Off the registered ports the server SETTINGS cannot select
        // HTTP/2. Deliver the buffered server probe with the client preface.
        if side == 1 { return }
        if flow.progress[1].detection_bytes(&flow.progress[0], inline) != 0 {
            detection.sides[1] = Http2;
            detection.pending[1] = true;
        }
    }
    if detection.sides[side] == Unknown || upgraded {
        if detection.current == Unknown || upgraded {
            if app == Doh2 {
                // The first acknowledged h2c request can already be
                // DNS. Keep the HTTP origin even when no packet ever
                // carried an intermediate HTTP/2 notification.
                if detection.original == Unknown {
                    detection.original = if detection.current == Http { Http } else { Http2 };
                }
                if detection.expected == Http2 { detection.expected = Unknown; }
            } else if detection.current != Unknown {
                detection.original = detection.current;
            }
            detection.current = app;
            if detection.expected == Tls && app != Tls {
                detection.raise(Event::Unexpected);
                detection.raise(Event::NoTls);
            }
        }
        // An SSLv2 server hello can be parsed after the client
        // selected TLS. It fails the responder probe regardless of
        // the version offered by a compatibility ClientHello.
        detection.sides[side] = if app == Tls && side == 1 && flow.tls.as_ref()
                .is_some_and(|s| s.sides[1].compatible_hello) {
            detection.raise(Event::OneDirection);
            Failed
        } else { app };
        // A negotiated FTP data channel is identified by its expectation
        // in both directions, even for a unidirectional file transfer.
        if matches!(app, Doh2 | FtpData) { detection.sides = [app; 2]; }
        if immediate {
            detection.done = true;
            if detection.alien_response() { detection.raise(Event::Mismatch); }
            // UDP notifies both directions after each new probe.
            // Inline TCP only notifies the direction that was detected.
            if packet.proto == Protocol::Udp { detection.pending = [true; 2]; }
            else { detection.pending[dir] = true; }
        } else if app != Tls || packet.header[13] & 4 == 0 {
            // A passive reset can end protocol detection and count the
            // flow. It does not acknowledge the peer's last TLS data or
            // arm a packet notification for a later segment.
            detection.pending[side] = true;
        }
    }
}

pub struct Test {
    protocols: Vec<App>,
    extensions: Vec<(u16, String)>,
    mode: &'static str,
    negated: bool,
    list: bool,
}

impl Test {
    #[cfg(test)]
    pub fn parse(value: &str, previous: &[Self]) -> Result<Self> {
        Self::parse_with(value, previous, &Default::default())
    }

    pub fn parse_with(value: &str, previous: &[Self],
                      vars: &std::collections::BTreeMap<String, String>) -> Result<Self> {
        use App::*;
        let negated = value.starts_with('!');
        let value = value.strip_prefix('!').unwrap_or(value).trim_start();
        let value = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')).unwrap_or(value);
        ensure!(!value.is_empty() && value.len() <= 1024, "invalid app-layer-protocol argument length");
        let mut parts = value.split_terminator(',');
        let names = parts.next().unwrap_or_default();
        let mut mode = None;
        let mut exact = false;
        for part in parts {
            if part == "exact" { exact = true; continue }
            ensure!(mode.is_none(), "multiple app-layer-protocol modes");
            mode = Some(["direction", "to_server", "to_client", "original", "final", "either"]
                .into_iter().find(|&s| s == part).ok_or_else(|| anyhow::anyhow!("invalid app-layer-protocol mode"))?);
        }
        let mode = mode.unwrap_or("direction");
        let mut protocols = Vec::new();
        let mut extensions = Vec::new();
        for name in names.split('|') {
            ensure!(!name.is_empty() && name.len() < 50, "invalid app-layer-protocol name length");
            crate::config::protocols::validate(vars, name)?;
            match name {
                "failed" => protocols.push(Failed),
                "unknown" if !negated => protocols.push(Unknown),
                "http" if exact => bail!("app-layer-protocol keyword: 'http' with 'exact' never matches"),
                "http" => protocols.extend([Http, Http2, HttpAny]),
                "http1" => protocols.push(Http),
                "http2" | "dns" => {
                    protocols.push(if name == "dns" { Dns } else { Http2 });
                    if !exact { protocols.push(Doh2); }
                }
                "doh2" => {
                    protocols.push(Doh2);
                    if !exact { protocols.extend([HttpAny, Http2, Dns]); }
                }
                "dcerpc" => {
                    protocols.push(Dcerpc);
                    if !exact { protocols.push(Smb); }
                }
                "llmnr" => protocols.push(Llmnr), "mdns" => protocols.push(Mdns),
                "tls" => protocols.push(Tls), "ssh" => protocols.push(Ssh),
                "smb" => protocols.push(Smb), "smtp" => protocols.push(Smtp), "imap" => protocols.push(Imap), "pgsql" => protocols.push(Pgsql), "rdp" => protocols.push(Rdp),"rfb" => protocols.push(Rfb), "nfs" => protocols.push(Nfs), "ldap" => protocols.push(Ldap),"enip" => protocols.push(Enip),"modbus" => protocols.push(Modbus),"dnp3" => protocols.push(Dnp3), "template" => protocols.push(Template),
                "krb5" => protocols.push(Krb), "websocket" => protocols.push(Websocket), "telnet" => protocols.push(Telnet), "pop3" => protocols.push(Pop3), "ike" | "ikev2" => protocols.push(Ike), "quic" => protocols.push(Quic), "ntp" => protocols.push(Ntp), "snmp" => protocols.push(Snmp), "bittorrent-dht" => protocols.push(Dht),
                "sip" => protocols.push(Sip), "dhcp" => protocols.push(Dhcp),
                "mqtt" => protocols.push(Mqtt), "tftp" => protocols.push(Tftp),
                "ftp" => protocols.push(Ftp), "ftp-data" => protocols.push(FtpData),
                name => {
                    let Some(id) = crate::template::registered(vars, name) else {
                        bail!("unsupported app-layer-protocol {name}");
                    };
                    protocols.push(Plugin(id));
                    extensions.push((id, name.to_owned()));
                }
            }
        }
        protocols.sort_unstable();
        protocols.dedup();
        for earlier in previous.iter().filter(|e| e.mode == mode) {
            ensure!(negated && earlier.negated, "conflicting app-layer-protocol rules");
            ensure!(!protocols.iter().any(|p| earlier.protocols.contains(p)),
                "duplicate or overlapping negated entries under the same mode");
        }
        Ok(Self { protocols, extensions, mode, negated, list: names.contains('|') })
    }

    pub fn prefilter(&self) -> Result<()> {
        ensure!(!self.list, "prefilter is not supported for multi-value app-layer-protocol");
        Ok(())
    }

    #[cfg(test)]
    fn matches(&self, d: &Detection, reverse: bool) -> bool {
        self.resolve(d, reverse, None, false)
    }

    pub fn resolve(&self, d: &Detection, reverse: bool, active: Option<App>, inspecting: bool) -> bool {
        let mut sides = d.sides;
        let mut current = d.current;
        let dir = usize::from(reverse);
        // Transactions and raw stream windows run before update publishes
        // this packet's probe result. Resolve the active parser locally so
        // detection-only notifications retain their own dispatch timing.
        if let Some(app) = active {
            if sides[dir] == App::Unknown { sides[dir] = app; }
            if current == App::Unknown { current = app; }
        } else if inspecting && matches!(current, App::Http | App::Tls) &&
                sides[1 - dir] == App::Unknown && d.data[1 - dir] && d.probe_only.is_none() {
            sides[1 - dir] = current;
        }
        if d.retiring && d.started_as_smtp() && d.upgrading() && d.failed_request() {
            current = App::Smtp;
            sides = [App::Smtp, App::Failed];
        }
        let original = if d.retiring && d.current != App::Unknown { d.current } else { d.original };
        let values = match self.mode {
            "either" => &sides[..],
            "to_server" => &sides[..1],
            "to_client" => &sides[1..],
            "original" => std::slice::from_ref(&original),
            "final" => std::slice::from_ref(&current),
            _ => std::slice::from_ref(&sides[dir]),
        };
        if self.negated && values.iter().all(|&p| p == App::Unknown) { return false }
        values.iter().any(|v| self.protocols.contains(v)) != self.negated
    }

    pub fn describe(&self) -> serde_json::Value {
        json!({"name":"app-layer-protocol","app_layer_protocol":{"mode":self.mode, "negated":self.negated,
            "protocols":self.protocols.iter().map(|p| match p {
                App::Plugin(id) => self.extensions.iter().find(|(n, _)| n == id).map_or("unknown", |(_, name)| name.as_str()),
                _ => p.name(),
            }).collect::<Vec<_>>()}})
    }
}

#[cfg(test)]
mod legacy;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_depth_includes_inverse_patterns_and_dns_probe() {
        let config = Default::default();
        let dns = Probe::load(&config, "dns", "tcp", "53").unwrap();
        let ordinary = crate::legacy::tcp_flow(5432);
        let resolver = crate::legacy::tcp_flow(53);
        for (midstream, response, port) in [(false, 10, 15), (true, 17, 17)] {
            let probes = TcpProbes::load(&config, &dns, midstream).unwrap();
            for (flow, end) in [(&ordinary, response), (&resolver, port)] {
                assert!(!probes.response_exhausted(flow, end - 1));
                assert!(probes.response_exhausted(flow, end));
            }
        }
    }

    #[test]
    fn udp_port_filter_includes_aliases_inverse_probes_and_zero() {
        let mut config = std::collections::BTreeMap::new();
        let load = |cfg: &_| UdpPorts::new(&crate::flow::Policy::from_config(cfg).unwrap());
        let default = load(&config);
        for port in [53, 67, 68, 69, 80, 88, 123, 161, 162, 389, 443, 500, 3268, 5353, 5355] {
            assert!(default.possible([port, 45000]));
            assert!(default.possible([45000, port]));
        }
        assert!(!default.possible([45000, 45001]));
        config.insert("app-layer.protocols.dhcp.detection-ports.dp".into(), "19007".into());
        let dhcp = load(&config);
        assert!(dhcp.possible([45000, 19007]));
        assert!(!dhcp.possible([67, 68]));
        config.insert("app-layer.protocols.dns.udp.detection-ports.toserver".into(), "[63:65,65535]".into());
        config.insert("app-layer.protocols.dns.udp.detection-ports.toclient".into(), "45001".into());
        let changed = load(&config);
        assert!(!changed.possible([53, 45000]));
        for port in [63, 64, 65, 65535, 45001] {
            assert!(changed.possible([port, 45000]));
        }
        config.insert("app-layer.protocols.dns.detection-ports.dp".into(), "0".into());
        let any = load(&config);
        assert!((0..=u16::MAX).all(|port| any.possible([port, port])));
    }

    #[test]
    fn custom_protocol_transport_and_port_precedence() {
        let mut config = std::collections::BTreeMap::new();
        let src = "192.0.2.1".parse().unwrap();
        let dst = "192.0.2.2".parse().unwrap();
        let load = |config: &std::collections::BTreeMap<String, String>| Probe::load(config, "example", "tcp", "7000").unwrap();
        assert!(load(&config).direction(src, dst, [40000, 7000]));
        config.insert("app-layer.protocols.example.enabled".into(), "off".into());
        assert!(!load(&config).enabled());
        config.insert("app-layer.protocols.example.tcp.enabled".into(), "detection-only".into());
        config.insert("app-layer.protocols.example.tcp.detection-ports.sp".into(), "53,7000:7004".into());
        let probe = load(&config);
        assert!(probe.enabled() && !probe.parse);
        assert!(probe.direction(src, dst, [7004, 40000]));
        assert!(!probe.direction(src, dst, [40000, 7000]));
        config.insert("app-layer.protocols.example.detection-ports.dp".into(), "8080".into());
        assert!(load(&config).direction(src, dst, [40000, 8080]));
        assert!(!load(&config).direction(src, dst, [7004, 40000]));
    }

    #[test]
    fn detection_port_aliases_and_non_scalar_nodes() {
        let src = "192.0.2.1".parse().unwrap();
        let dst = "192.0.2.2".parse().unwrap();
        let load = |suffix: &str| {
            let key = format!("app-layer.protocols.example.detection-ports{suffix}");
            Probe::load(&[(key, "1502".into())].into_iter().collect(), "example", "tcp", "502").unwrap()
        };
        assert!(load(".toserver").direction(src, dst, [4000, 1502]));
        assert!(load(".toclient").direction(src, dst, [1502, 4000]));
        assert!(!load(".dp.0").enabled());
        assert!(!load("").enabled());
    }

    #[test]
    fn response_only_keeps_the_server_label_and_honors_passive_reset() {
        for app in [App::Http, App::Tls] {
            let mut d = Detection { data: [true, false], ..Default::default() };
            assert!(!d.response_without_request(app));
            assert!(!d.probe_only());
            for (inline, reset) in [(false, false), (false, true), (true, true)] {
                let mut d = Detection::default();
                assert!(d.response_without_request(app));
                assert!(d.probe_only());
                assert!(!d.failed());
                d.finish_response_only(app, inline, reset);
                assert!(d.failed());
                assert_eq!(d.sides, [App::Failed, app]);
                assert_eq!(d.done, inline);
                for dir in 0..2 {
                    d.deliver_pending(dir);
                    assert_eq!(d.done, inline || !reset);
                    d.deliver_pending(dir);
                    assert!(!d.done);
                }
                assert!(!d.response_without_request(app));
            }
        }
    }

    #[test]
    fn unacknowledged_response_at_reset_waits_for_eof() {
        for app in [App::Http, App::Tls] {
            let mut d = Detection::default();
            assert!(d.response_without_request(app));
            d.response_eof = true;
            assert_eq!(d.current(), App::Unknown);
            d.finish_upgrade(false);
            assert!(d.response_eof);
            assert!(d.failed());
            assert_eq!(d.sides, [App::Failed, app]);
            assert_eq!(d.pending, [false; 2]);
        }
    }

    #[test]
    fn ftp_probe_counts_one_flow_without_a_transaction_parser() {
        let modes = DetectionOnly::load(&std::collections::BTreeMap::from([
            ("app-layer.protocols.ftp.enabled".into(), "detection-only".into()),
        ])).unwrap();
        let mut flow = crate::legacy::established_tcp(21);
        let mut counts = crate::driver::Stats::default();
        assert!(!modes.identify(&mut flow, App::Smtp, &mut counts));
        assert!(modes.identify(&mut flow, App::Ftp, &mut counts));
        assert!(modes.identify(&mut flow, App::Ftp, &mut counts));
        flow.detection.count_pending(&mut counts);
        assert!(flow.ftp.is_none());
        assert_eq!(counts.ftp_flows, 1);
        assert_eq!(counts.smtp_flows, 0);
    }

    #[test]
    fn depth_only_cancels_the_counter_of_the_current_probe() {
        let mut d = Detection::default();
        let mut counts = crate::driver::Stats::default();
        d.defer_counter(App::Tls);
        d.stop_counter(App::Tls);
        d.count_pending(&mut counts);
        assert_eq!(counts.tls, 0);
        d.defer_counter(App::Smtp);
        d.stop_counter(App::Tls);
        d.count_pending(&mut counts);
        assert_eq!(counts.smtp_flows, 1);
    }

    #[test]
    fn tls_reset_counts_the_flow_without_identifying_the_peer() {
        let mut counts = crate::driver::Stats::default();
        let mut d = Detection { current: App::Tls, sides: [App::Tls, App::Unknown],
            tls_reset: true, ..Default::default() };
        d.defer_counter(App::Tls);
        d.account_tcp(&mut counts, &Default::default());
        assert_eq!(counts.tls, 1);
        assert!(!d.side_complete(1));
        assert_eq!(d.pending, [false; 2]);
        d.account_tcp(&mut counts, &Default::default());
        d.count_pending(&mut counts);
        assert_eq!(counts.tls, 1);
    }

    #[test]
    fn detection_only_counts_once_without_publishing_the_peer_direction() {
        let mut counts = crate::driver::Stats::default();
        let modes = DetectionOnly(vec![App::Dnp3]);
        let mut d = Detection { current: App::Dnp3, sides: [App::Dnp3, App::Unknown],
            ..Default::default() };
        d.defer_counter(App::Dnp3);
        d.account_tcp(&mut counts, &modes);
        assert_eq!(counts.dnp3_flows, 1);
        assert!(!d.side_complete(1));
        d.account_tcp(&mut counts, &modes);
        d.count_pending(&mut counts);
        assert_eq!(counts.dnp3_flows, 1);
    }

    #[test]
    fn directional_counter_commits_once_at_detection_or_eof() {
        let mut counts = crate::driver::Stats::default();
        let mut d = Detection { current: App::Tls, sides: [App::Tls, App::Unknown], ..Default::default() };
        d.defer_counter(App::Tls);
        d.account_tcp(&mut counts, &Default::default());
        assert_eq!(counts.tls, 0);
        d.fail_response();
        d.account_tcp(&mut counts, &Default::default());
        assert_eq!(counts.tls, 1);
        d.count_pending(&mut counts);
        assert_eq!(counts.tls, 1);

        for app in [App::Rdp, App::Rfb, App::Ldap, App::Pgsql, App::Dcerpc, App::Enip,
                App::Modbus, App::Pop3] {
            let mut d = Detection { current: app, sides: [app, App::Unknown], ..Default::default() };
            d.defer_counter(app);
            d.account_tcp(&mut counts, &Default::default());
            d.count_pending(&mut counts);
            d.count_pending(&mut counts);
        }
        assert_eq!((counts.rdp_flows, counts.rfb_flows), (1, 1));
        assert_eq!((counts.dcerpc_flows, counts.enip_flows), ([0, 1], [0, 1]));
        assert_eq!((counts.modbus_flows, counts.pop3_flows), (1, 1));
        assert_eq!((counts.ldap_flows, counts.pgsql_flows), ([0, 1], 1));

        let mut d = Detection::default();
        d.defer_counter(App::Smtp);
        d.starttls(App::Smtp, &mut counts);
        d.defer_counter(App::Tls);
        d.count_pending(&mut counts);
        d.count_pending(&mut counts);
        assert_eq!((counts.smtp_flows, counts.tls), (1, 2));
        d.empty_transfer();
        d.account_tcp(&mut counts, &Default::default());
        d.account_failure(true, &mut counts);
        assert_eq!(counts.failed_tcp, 1);
    }

    #[test]
    fn event_lifetime() {
        let mut detection = Detection::default();
        detection.raise(Event::Mismatch);
        assert!(detection.has_event(Event::Mismatch));
        detection.clear_events();
        detection.raise(Event::Mismatch);
        assert!(!detection.has_events());
        detection.fail_request();
        assert!(detection.has_event(Event::OneDirection));
    }

    #[test]
    fn directional_tests_require_known_values_for_negation() {
        let d = Detection { sides: [App::Http, App::Unknown], ..Default::default() };
        let test = Test::parse("!tls", &[]).unwrap();
        assert!(test.matches(&d, false));
        assert!(!test.matches(&d, true));
        assert!(!Test::parse("!http,either", &[]).unwrap().matches(&d, true));
        assert!(Test::parse("unknown|tls,to_client", &[]).unwrap().matches(&d, false));
    }

    #[test]
    fn first_datagram_failure_preserves_peer_detection() {
        let mut detection = Detection::default();
        detection.fail_datagram(0);
        assert!(detection.failed_request());
        assert!(!detection.failed_response());
        assert!(!detection.has_events());
        assert_eq!(detection.name(), Some("failed"));
        assert!(detection.done);
        assert!(!detection.inspect_datagram(0));
        assert!(detection.inspect_datagram(1));
        detection.fail_datagram(1);
        assert!(!detection.inspect_datagram(0));
        assert!(!detection.inspect_datagram(1));
        assert!(detection.failed());
        assert!(detection.done);
    }

    #[test]
    fn protocol_families_keep_exact_and_directional_matching_distinct() {
        for (name, alias) in [("doh2", App::Http2), ("doh2", App::Dns), ("dcerpc", App::Smb)] {
            let d = Detection { current: alias, sides: [alias, App::Unknown], ..Default::default() };
            assert!(Test::parse(name, &[]).unwrap().matches(&d, false));
            assert!(!Test::parse(name, &[]).unwrap().matches(&d, true));
            assert!(!Test::parse(&format!("{name},exact"), &[]).unwrap().matches(&d, false));
            assert!(Test::parse(&format!("{name},either"), &[]).unwrap().matches(&d, true));
        }
        let d = Detection { current: App::Dcerpc, ..Default::default() };
        assert!(!Test::parse("smb,final", &[]).unwrap().matches(&d, false));
    }

    #[test]
    fn doh2_aliases_and_conflicts() {
        let d = Detection { original: App::Http2, current: App::Doh2, ..Default::default() };
        assert!(Test::parse("dns,final", &[]).unwrap().matches(&d, false));
        assert!(!Test::parse("dns,exact,final", &[]).unwrap().matches(&d, false));
        assert!(Test::parse("http2,original,exact", &[]).unwrap().matches(&d, false));
        let previous = Test::parse("!dns", &[]).unwrap();
        assert!(Test::parse("!doh2", &[previous]).is_err());
    }
}
