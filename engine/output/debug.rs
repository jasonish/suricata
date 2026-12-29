//! The debug log groups alerts by packet. Preserve signature order across
//! parser callbacks, then borrow the final packet and flow for the dump.
use super::{Action, Alert, Flow, Log, Protocol, Rule};
use crate::app_proto::App;
use crate::flow::ParserPolicy;
use crate::decode::Packet;
use crate::decoder_events::{Event, Wire};
use crate::variables::PacketVars;
use chrono::{DateTime, Utc};
use std::collections::HashMap;
use std::io::{self, Write};
use std::thread::ThreadId;

pub(super) const LIMIT: usize = 1024 * 1024;

#[derive(Clone, Copy)]
pub(super) enum Location {
    Packet,
    PacketTx(u64),
    Stream(Option<u64>),
    State(Option<u64>),
}

impl Location {
    pub(super) fn transaction(id: u64) -> Self { Self::State(Some(id)) }

    fn stream(self) -> bool { matches!(self, Self::Stream(_) | Self::State(_)) }
}

// Numeric values in the debug format are the public AppProtoEnum
// identifiers, independent of the Rust detector's declaration order.
fn protocol(app: App) -> u16 {
    match app {
        App::Unknown => 0, App::Failed => 1, App::Http => 2, App::Ftp => 3,
        App::Smtp => 4, App::Tls => 5, App::Ssh => 6, App::Imap => 7,
        App::Smb => 9, App::Dcerpc => 10, App::Dns => 12, App::Modbus => 13,
        App::Enip => 14, App::Dnp3 => 15, App::Nfs => 16, App::Ntp => 17,
        App::FtpData => 18, App::Tftp => 19, App::Ike => 20, App::Krb => 21,
        App::Quic => 22, App::Dhcp => 23, App::Sip => 24, App::Rfb => 25,
        App::Mqtt => 26, App::Pgsql => 27, App::Telnet => 28, App::Websocket => 29,
        App::Ldap => 30, App::Doh2 => 31, App::Template => 32, App::Rdp => 33,
        App::Http2 => 34, App::Dht => 35, App::Pop3 => 36, App::Mdns => 37,
        App::Llmnr => 38, App::HttpAny => 39, App::Snmp => 40,
        App::Plugin(id) => id,
    }
}

fn yes(b: bool) -> &'static str { if b { "TRUE" } else { "FALSE" } }

#[derive(Default)]
struct Dump(Vec<u8>);

impl Write for Dump {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let room = LIMIT - 1 - self.0.len();
        self.0.extend_from_slice(&bytes[..bytes.len().min(room)]);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}

impl Dump {
    fn full(&self) -> bool { self.0.len() == LIMIT - 1 }

    fn hex(&mut self, bytes: &[u8]) -> io::Result<()> {
        for (row, chunk) in bytes.chunks(16).enumerate() {
            if self.full() { break }
            write!(self, " {:04X}  ", row * 16)?;
            for (i, byte) in chunk.iter().enumerate() {
                write!(self, "{byte:02X} ")?;
                if i == 7 { self.write_all(b" ")?; }
            }
            let spaces = (16 - chunk.len()) * 3 + 2 + usize::from(chunk.len() < 8);
            self.write_all(&[b' '; 48][..spaces])?;
            for (i, &b) in chunk.iter().enumerate() {
                self.write_all(&[if (32..=126).contains(&b) { b } else { b'.' }])?;
                if i == 7 { self.write_all(b" ")?; }
            }
            self.write_all(b"\n")?;
        }
        Ok(())
    }

    fn header(&mut self, time: DateTime<Utc>, number: Option<u64>, source: &str) -> io::Result<()> {
        writeln!(self, "+================\nTIME:              {}", crate::eve::fast_time(time))?;
        if let Some(n) = number.filter(|&n| n != 0) { writeln!(self, "PCAP PKT NUM:      {n}")?; }
        writeln!(self, "PKT SRC:           {source}")
    }

    fn network(&mut self, p: &Packet, compress: bool, inspect_encrypted: bool, tracked: Option<(&Flow, bool)>, drop: bool) -> io::Result<()> {
        writeln!(self, "SRC IP:            {}", crate::eve::format_ip(p.src, compress))?;
        writeln!(self, "DST IP:            {}", crate::eve::format_ip(p.dst, compress))?;
        writeln!(self, "PROTO:             {}", p.proto.number())?;
        if matches!(p.proto, Protocol::Tcp | Protocol::Udp) {
            writeln!(self, "SRC PORT:          {}", p.ports[0])?;
            writeln!(self, "DST PORT:          {}", p.ports[1])?;
        }
        if p.proto == Protocol::Tcp && p.header.len() >= 12 {
            writeln!(self, "TCP SEQ:           {}", u32::from_be_bytes(p.header[4..8].try_into().unwrap()))?;
            writeln!(self, "TCP ACK:           {}", u32::from_be_bytes(p.header[8..12].try_into().unwrap()))?;
        }
        writeln!(self, "FLOW:              to_server: {}, to_client: {}",
            yes(tracked.is_some_and(|(_, dir)| !dir)), yes(tracked.is_some_and(|(_, dir)| dir)))?;
        let Some((flow, _)) = tracked else { return Ok(()) };
        writeln!(self, "FLOW Start TS:     {}", crate::eve::fast_time(flow.start))?;
        writeln!(self, "FLOW PKTS TODST:   {}", flow.packets[0])?;
        writeln!(self, "FLOW PKTS TOSRC:   {}", flow.packets[1])?;
        writeln!(self, "FLOW Total Bytes:  {}", flow.bytes.iter().sum::<u64>())?;
        writeln!(self, "FLOW ACTION:       DROP: {}", yes(drop || flow.action == Some(Action::Drop) || flow.passive_drop))?;
        let compressed = flow.imap.as_ref().is_some_and(|state| state.compressed()) ||
            flow.protocol_switching && flow.detection.current() == App::Imap && !flow.imap_tls;
        let encrypted = flow.ssh.as_ref().is_some_and(|ssh| ssh.detect_end);
        let disabled = compressed || encrypted || flow.proto == Protocol::Tcp &&
            (flow.firewall.stream_stopped || flow.app_error.is_some() || flow.detection.failed());
        // Inspection uses the mask on the next packet. The debug
        // logger already sees the new flow flags on this packet.
        // A pass or bypass exception stops parser delivery without
        // setting the payload inspection flag on the flow.
        let stopped = flow.skip_payload && !matches!(flow.app_error, Some(ParserPolicy::PassFlow | ParserPolicy::Bypass));
        let skipped = compressed || encrypted || stopped || flow.quic.as_ref().is_some_and(|q| q.skip_payload) ||
            flow.tls.as_ref().is_some_and(|s| s.mask_payload(inspect_encrypted));
        writeln!(self, "FLOW PAYLOAD: {}, APP_LAYER: {}", yes(skipped), yes(disabled))?;
        let id = protocol(match flow.detection.current() {
            App::Unknown if flow.detection.upgrading() => flow.starttls_protocol().unwrap_or(App::Unknown),
            App::Unknown if flow.proto == Protocol::Udp && !flow.firewall.skipped_udp_probe => {
                // Even a zero-length datagram completes the first probe.
                // UDP DNS can already have a parsed transaction before
                // the directional detector publishes its result.
                flow.dns.as_ref().filter(|s| flow.transactions > 0 || s.detect_only)
                    .map_or(App::Failed, |s| App::dns(s.kind))
            }
            app => app,
        });
        writeln!(self, "FLOW APP_LAYER:    DETECTED: {}, PROTO {id}", yes(id != 0))?;
        for bit in &flow.vars.named().bits { writeln!(self, "FLOWBIT:           {bit}")?; }
        for (key, value) in &flow.vars.named().integers {
            writeln!(self, "FLOWINT:           \"{key}\" => {value}")?;
        }
        for (name, string) in &flow.vars.named().strings {
            write!(self, "FLOWVAR:           \"{name}\" => \"")?;
            for b in string {
                if self.full() { return Ok(()) }
                if (32..=126).contains(b) { self.write_all(&[*b])?; }
                else { write!(self, "\\{b:02X}")?; }
            }
            writeln!(self, "\"")?;
        }
        Ok(())
    }

    fn variables(&mut self, vars: &PacketVars) -> io::Result<()> {
        for (name, bytes) in vars {
            writeln!(self, "PKTVAR:            {name}")?;
            self.hex(bytes)?;
        }
        Ok(())
    }

    fn packet(&mut self, bytes: &[u8]) -> io::Result<()> {
        writeln!(self, "PACKET LEN:        {}\nPACKET:", bytes.len())?;
        self.hex(bytes)
    }

    fn segments(&mut self, flow: &Flow, reverse: bool, all: bool) -> io::Result<()> {
        if let (Some(history), Some(window)) = (&flow.payloads, &flow.session.segments) {
            history.segments(window, reverse, all, |bytes| {
                writeln!(self, "STREAM DATA LEN:     {}\nSTREAM DATA:", bytes.len())?;
                self.hex(bytes)?;
                Ok(!self.full())
            })?;
        }
        Ok(())
    }
}

struct Match {
    key: (u32, u32),
    rank: usize,
    message: String,
    category: String,
    rev: u32,
    priority: i32,
    drop: bool,
    location: Location,
}

impl Match {
    fn new(rule: &Rule, location: Location) -> Self {
        Self { key: (rule.gid, rule.sid), rank: 0, rev: rule.rev, priority: rule.priority,
            drop: rule.action == Action::Drop && rule.packet_flow_action(location.stream()),
            message: rule.message.clone(), category: rule.category.clone(), location }
    }

    fn write(&self, out: &mut Dump, i: usize, decoder: bool) -> io::Result<()> {
        let pad = if decoder { "" } else { "  " };
        let message = if self.message.is_empty() { "(null)" } else { &self.message };
        let category = if !self.category.is_empty() { &self.category }
                       else if decoder { "(null)" } else { "<none>" };
        writeln!(out, "ALERT MSG [{i:02}]:    {pad}{message}")?;
        writeln!(out, "ALERT GID [{i:02}]:    {pad}{}", self.key.0)?;
        writeln!(out, "ALERT SID [{i:02}]:    {pad}{}", self.key.1)?;
        writeln!(out, "ALERT REV [{i:02}]:    {pad}{}", self.rev)?;
        writeln!(out, "ALERT CLASS [{i:02}]:  {pad}{category}")?;
        writeln!(out, "ALERT PRIO [{i:02}]:   {pad}{}", self.priority)?;
        if !decoder {
            let location = match self.location {
                Location::Stream(_) => "STREAM", Location::State(_) => "STATE", Location::Packet | Location::PacketTx(_) => "PACKET",
            };
            writeln!(out, "ALERT FOUND IN [{i:02}]: {location}")?;
            match self.location {
                Location::State(Some(id)) | Location::Stream(Some(id)) | Location::PacketTx(id) => writeln!(out, "ALERT IN TX [{i:02}]:    {id}")?,
                Location::State(None) | Location::Packet | Location::Stream(None) => writeln!(out, "ALERT IN TX [{i:02}]:    N/A")?,
            }
        }
        Ok(())
    }
}

// Hold only rule details on the usual wire path. Decoder events and
// shutdown packets do not have a later wire context, so they retain
// their header and data once per group.
#[derive(Default)]
struct Group {
    alerts: Vec<Match>,
    header: Dump,
    data: Dump,
    stream: Dump,
    decoder: bool,
    synthetic: Option<(u64, bool)>,
    reassembled: bool,
}

impl Group {
    fn payload(&mut self, bytes: &[u8]) -> io::Result<()> {
        if !bytes.is_empty() {
            writeln!(self.data, "PAYLOAD LEN:         {}\nPAYLOAD:", bytes.len())?;
            self.data.hex(bytes)?;
        }
        Ok(())
    }

    fn write(mut self, file: &mut Log) -> io::Result<()> {
        if self.alerts.is_empty() { return Ok(()) }
        let out = &mut self.header;
        let pad = if self.decoder { "" } else { "  " };
        writeln!(out, "ALERT CNT:         {pad}{}", self.alerts.len())?;
        for (i, entry) in self.alerts.iter().enumerate() {
            if out.full() { break }
            entry.write(out, i, self.decoder)?;
            if !self.decoder {
                out.write_all(&self.data.0)?;
                if entry.location.stream() { out.write_all(&self.stream.0)?; }
            }
        }
        if self.decoder { out.write_all(&self.data.0)?; }
        file.write_all(&out.0)
    }
}

pub(super) struct Writer {
    pub(super) file: Log,
    pub(super) cursor: Option<u64>,
    groups: HashMap<ThreadId, Group>,
    compress: bool,
    inspect_encrypted: bool,
    pcap: bool,
    inline: bool,
    guess_tx: bool,
    guess_limit: u8,
}

impl Writer {
    pub(super) fn new(file: Log, compress: bool, pcap: bool, inline: bool,
            config: &std::collections::BTreeMap<String, String>) -> Self {
        let guess_tx = crate::config::flag(config, "detect.guess-applayer-tx", false);
        let guess_limit = crate::packet_tx::log_limit(config);
        let inspect_encrypted = crate::tls::inspect_encrypted(config);
        Self { file, cursor: None, groups: HashMap::new(), compress, inspect_encrypted, pcap, inline, guess_tx, guess_limit }
    }

    pub(super) fn pending(&self) -> bool { self.groups.contains_key(&super::thread_id()) }

    pub(super) fn order(&mut self, order: &crate::driver::AlertOrder) {
        if let Some(group) = self.groups.get_mut(&super::thread_id()) {
            order.apply(&mut group.alerts, |entry| Some((entry.key, &mut entry.rank)));
            group.alerts.sort_by_key(|entry| entry.rank);
        }
    }

    pub(super) fn complete(&mut self) -> io::Result<()> {
        if let Some(group) = self.groups.remove(&super::thread_id()) { group.write(&mut self.file)?; }
        Ok(())
    }

    fn packet_id(&self, flow: &Flow, rule: &Rule, reverse: bool) -> Option<u64> {
        if flow.proto == Protocol::Udp {
            if !matches!(rule.packet_protocol(), Some(App::Nfs | App::Enip)) { return None }
        } else if !self.guess_tx { return None }
        if let Some(state) = flow.http_guess() {
            return state.guess_packet(self.guess_limit).map(|(id, _)| id as u64)
        }
        if let Some(state) = &flow.tls {
            return state.guess_packet(reverse, self.guess_limit).then_some(0)
        }
        if let Some(state) = &flow.dns {
            if let [(id, msg)] = state.pending[usize::from(reverse)].as_slice() {
                if (1..=u16::from(self.guess_limit)).contains(&msg.packet_alerts) { return Some(*id) }
            }
        }
        flow.guessed(self.guess_limit).map(|tx| tx.id())
    }

    pub(super) fn alert(&mut self, item: Alert<'_>) -> io::Result<()> {
        let packet_id = item.tracked.and_then(|(flow, reverse)| self.packet_id(flow, item.rule, reverse));
        let group = self.groups.entry(super::thread_id()).or_default();
        group.reassembled = item.reassembled;
        if group.header.0.is_empty() && item.packet_vars.is_none() && item.dns.is_none() {
            group.header.header(item.time, self.pcap.then_some(item.number), "wire/pcap")?;
            group.header.network(item.packet, self.compress, self.inspect_encrypted, item.tracked, false)?;
            group.header.packet(item.frame)?;
            if item.packet.proto != crate::decode::Protocol::Gre { group.payload(item.packet.payload)?; }
        }
        let location = match item.dns {
            Some((id, _)) if item.rule.dns_pdu() => Location::transaction(id + 1),
            Some((id, _)) if item.rule.guess_dns_transaction() => Location::PacketTx(id),
            Some((id, _)) => Location::transaction(id),
            // A packet rule can name the parser transaction while
            // retaining the PACKET location and payload in this log.
            None => item.datagram.filter(|tx| tx.visible(item.packet.proto, self.guess_tx, self.guess_limit))
                .map(|tx| tx.id).or(packet_id).map_or(Location::Packet, Location::PacketTx),
        };
        group.alerts.push(Match::new(item.rule, location));
        Ok(())
    }

    pub(super) fn decoder(&mut self, item: Event<'_>, rule: &Rule) -> io::Result<()> {
        self.decoded(item.wire, item.packet, rule)
    }

    pub(super) fn raw(&mut self, wire: crate::decoder_events::Wire, rule: &Rule) -> io::Result<()> {
        self.decoded(wire, None, rule)
    }

    fn decoded(&mut self, wire: crate::decoder_events::Wire, packet: Option<&crate::decode::Packet>,
               rule: &Rule) -> io::Result<()> {
        let group = self.groups.entry(super::thread_id()).or_default();
        if group.alerts.is_empty() {
            group.header.header(wire.time, self.pcap.then_some(wire.number), "wire/pcap")?;
            if let Some(packet) = packet {
                group.header.network(packet, self.compress, self.inspect_encrypted, None, false)?;
                group.header.packet(wire.frame)?;
                group.payload(packet.payload)?;
            } else {
                group.decoder = true;
                group.data.packet(wire.frame)?;
            }
        }
        group.alerts.push(Match::new(rule, Location::Packet));
        Ok(())
    }

    pub(super) fn application(&mut self, flow: &Flow, rule: &Rule, reverse: bool,
            number: Option<u64>, location: Location, verdict_drop: bool) -> io::Result<()> {
        let location = if matches!(location, Location::Stream(_)) {
            // Protocol and header rules on timeout or protocol change
            // still inspect a packet. Only a raw data match dumps segments.
            let packet = number.is_none() && (rule.protocol_timeout() || rule.protocol_flush());
            let id = if !packet && !rule.protocol_guess() && flow.http_guess().is_some() {
                flow.http_guess().filter(|_| self.guess_tx).and_then(|state|
                    state.guess(reverse).filter(|(id, _)| state.can_guess(*id, self.guess_limit)))
                    .map(|(id, _)| id as u64)
            } else {
                self.packet_id(flow, rule, reverse)
            };
            if packet { id.map_or(Location::Packet, Location::PacketTx) } else { Location::Stream(id) }
        } else { location };
        let key = number.is_none().then_some((flow.id, reverse));
        if self.groups.get(&super::thread_id()).is_some_and(|group| group.synthetic != key) {
            self.complete()?;
        }
        let group = self.groups.entry(super::thread_id()).or_default();
        if key.is_some() && (group.synthetic.is_none() || flow.action == Some(Action::Drop)) {
            // A later application rule can block the flow after a
            // packet alert has already supplied a provisional header.
            group.header.0.clear();
            group.stream.0.clear();
            group.synthetic = key;
            let change = flow.protocol_switching || flow.starttls_protocol().is_some() && flow.tls.is_none() ||
                !flow.firewall.timeout && flow.ssh.as_ref().is_some_and(|state| state.detect_end && !state.hook_eof);
            let (time, source) = if change { (flow.packet_time, "stream (detect/log)") }
                                 else { (flow.timeout_time, "stream (flow timeout)") };
            group.header.header(time, self.cursor.filter(|_| self.pcap), source)?;
            let mut storage = [0; 60];
            let bytes = crate::eve::timeout::frame(&mut storage, flow, reverse, change).unwrap_or_default();
            let packet = Packet::decode(101, bytes, false).unwrap_or_else(|_| flow.endpoint_packet(reverse));
            group.header.network(&packet, self.compress, self.inspect_encrypted, Some((flow, reverse)),
                verdict_drop || rule.action == Action::Drop && rule.applies_to_flow())?;
            if let Some(vars) = &flow.vars.packet { group.header.variables(vars)?; }
            let len = bytes.len();
            group.header.packet(crate::eve::timeout::logged(&mut storage[..len], change))?;
            group.stream.segments(flow, reverse, true)?;
        }
        group.alerts.push(Match::new(rule, location));
        Ok(())
    }

    pub(super) fn context(&mut self, packet: &Packet, wire: Wire, tracked: Option<(&Flow, bool)>,
            vars: &PacketVars) -> io::Result<()> {
        let Some(mut group) = self.groups.remove(&super::thread_id()) else { return Ok(()) };
        if group.alerts.is_empty() { return Ok(()) }
        if !group.decoder && group.synthetic.is_none() {
            // A packet with an early alert may still have been admitted
            // to a flow. Refresh its provisional header after inspection.
            group.header.0.clear();
            group.data.0.clear();
            let source = if group.reassembled { "defrag" } else { "wire/pcap" };
            group.header.header(wire.time, self.pcap.then_some(wire.number), source)?;
            group.header.network(packet, self.compress, self.inspect_encrypted, tracked, group.alerts.iter().any(|m| m.drop))?;
            group.header.variables(vars)?;
            if let Some((flow, reverse)) = tracked {
                if let Some(captured) = &flow.vars.packet { group.header.variables(captured)?; }
                if group.alerts.iter().any(|m| m.location.stream()) {
                    group.stream.segments(flow, reverse, self.inline)?;
                }
            }
            group.header.packet(wire.frame)?;
            group.payload(packet.payload)?;
        }
        group.write(&mut self.file)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_columns_and_limit() {
        let mut dump = Dump::default();
        dump.hex(b"1234567 \x00").unwrap();
        assert_eq!(dump.0, b" 0000  31 32 33 34 35 36 37 20  00                        1234567  .\n");
        dump.0.resize(LIMIT - 4, 0);
        dump.hex(b"example").unwrap();
        assert!(dump.full());
        assert_eq!(&dump.0[LIMIT - 4..], b" 00");
        dump.write_all(b"ignored").unwrap();
        assert_eq!(dump.0.len(), LIMIT - 1);
    }

    #[test]
    fn packet_alert_can_identify_a_transaction_without_stream_data() {
        let rule = Rule::parse("alert udp any any -> any any (sid:1;)").unwrap();
        let entry = Match::new(&rule, Location::PacketTx(5));
        assert!(!entry.location.stream());
        let mut dump = Dump::default();
        entry.write(&mut dump, 3, false).unwrap();
        let text = String::from_utf8(dump.0).unwrap();
        assert!(text.contains("ALERT CLASS [03]:    <none>\n"));
        assert!(text.ends_with("ALERT FOUND IN [03]: PACKET\nALERT IN TX [03]:    5\n"));
    }
}
