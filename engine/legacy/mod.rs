//! Ports of registered engine unit tests. Keep the source registration
//! mapping in check_legacy_tests.py and the fixtures independent of C builds.
use crate::driver::{Alert, Sink, Stats};
use crate::flow::{Flow, Policy};
use crate::rules::Rule;
use chrono::{DateTime, Utc};
use std::io;

mod lengths;
pub(crate) mod bytes;
mod ports;
pub(crate) use ports::GET;
mod ip_protocol;
mod flow;
mod variables;
mod ordering;
mod actions;
mod replace;

#[derive(Default)]
pub(crate) struct Alerts {
    trace: bool,
    pub(crate) stream_depths: Vec<[Option<usize>; 2]>,
    pub(crate) protocols: Vec<[std::borrow::Cow<'static, str>; 5]>,
    pub(crate) sids: Vec<u32>,
    rule_actions: (u64, u64),
    pub(crate) completed: Vec<u64>,
    packet_actions: Vec<(bool, Option<crate::verdict::Reject>)>,
    pub(crate) actions: Vec<Option<crate::rules::Action>>,
    pub(crate) count: u64,
    pub(crate) reports: Vec<u64>,
    pub(crate) dhcp_tx: u64,
    pub(crate) bypassed: u64,
    pub(crate) dropped: u64,
    pub(crate) replacements: Vec<Vec<u8>>,
}

impl Sink for Alerts {
    fn replacement(&mut self, bytes: &[u8]) { self.replacements.push(bytes.to_vec()); }

    fn tcp_trace_enabled(&self) -> bool { self.trace }

    fn tcp_trace(&mut self, trace: crate::stream_events::Trace<'_>) -> io::Result<()> {
        if trace.packet.is_some() {
            self.protocols.push(trace.flow.detection.protocols());
            self.stream_depths.push(trace.flow.streams.each_ref().map(|s| s.as_ref().map(|s| s.depth())));
        }
        Ok(())
    }

    fn alert(&mut self, alert: Alert<'_>) -> io::Result<()> {
        let reject = alert.tracked.and_then(|(flow, _)| flow.packet_reject).or(alert.reject);
        self.packet_actions.push((alert.blocked, reject));
        self.sids.push(alert.rule.sid);
        Ok(())
    }

    fn raw(&mut self, _: &Flow, rule: &Rule, _: bool, _: Option<crate::stream::Trigger<'_>>, _: Option<&serde_json::Value>) -> io::Result<()> {
        self.sids.push(rule.sid);
        Ok(())
    }

    fn ike(&mut self, event: crate::ike::Event<'_>) -> io::Result<()> {
        if event.rule.is_none() { self.completed.push(event.tx.id); }
        Ok(())
    }

    fn smb(&mut self, event: crate::smb::Event<'_>) -> io::Result<()> {
        if event.rule.is_none() && event.file.is_none() {
            self.completed.push(event.tx["id"].as_u64().unwrap());
        }
        Ok(())
    }

    fn modbus(&mut self, event: crate::modbus::Event<'_>) -> io::Result<()> {
        if let Some(rule) = event.rule { self.sids.push(rule.sid); }
        Ok(())
    }

    fn dhcp(&mut self, event: crate::dhcp::Event<'_>) -> io::Result<()> {
        if let Some(rule) = event.rule { self.sids.push(rule.sid); }
        Ok(())
    }

    fn http(&mut self, event: crate::http::Event<'_>) -> io::Result<()> {
        if let Some(rule) = event.rule { self.sids.push(rule.sid); }
        Ok(())
    }

    fn flow(&mut self, flow: &Flow) -> io::Result<()> {
        self.actions.push(flow.action);
        Ok(())
    }

    fn stats(&mut self, _: DateTime<Utc>, counts: &Stats) -> io::Result<()> {
        self.reports.push(counts.packets);
        self.dhcp_tx = counts.dhcp_tx;
        self.count = counts.alerts;
        self.bypassed = counts.bypass_packets;
        self.dropped = counts.flow_drops;
        self.rule_actions = (counts.rule_drops, counts.rule_rejects);
        Ok(())
    }
    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}

pub(crate) fn tcp_flow(port: u16) -> Flow {
    use crate::decode::{Context, Packet, Protocol};
    let mut table = crate::flow::Table::new(Policy::from_config(&Default::default()).unwrap());
    let mut header = [0u8; 20];
    header[12] = 0x50;
    header[13] = 2;
    let packet = Packet {
        src: "192.0.2.1".parse().unwrap(), dst: "192.0.2.2".parse().unwrap(),
        ttl: 64, sctp: None, ignore_checksum: false, ip_header: &[], options: &[],
        ports: [4000, port], context: Context::default(), proto: Protocol::Tcp,
        header: &header, payload: &[],
    };
    table.track(&packet, DateTime::UNIX_EPOCH, 1, 54).unwrap().unwrap();
    table.into_flows().next().unwrap()
}

pub(crate) fn established_tcp(port: u16) -> Flow {
    let mut table = crate::flow::Table::new(Policy::from_config(&Default::default()).unwrap());
    for (i, frame) in tcp_exchange(port, &[]).iter().take(3).enumerate() {
        let packet = crate::decode::Packet::decode(101, frame, false).unwrap();
        table.track(&packet, DateTime::UNIX_EPOCH, i as u64 + 1, frame.len()).unwrap().unwrap();
    }
    let flow = table.into_flows().next().unwrap();
    assert!(flow.established());
    flow
}

pub(crate) fn replay(link: u32, frames: &[Vec<u8>], signatures: &[&str]) -> Vec<u32> {
    replay_stats(link, frames, signatures, false).sids
}

pub(crate) fn replay_stats(link: u32, frames: &[Vec<u8>], signatures: &[&str], ips: bool) -> Alerts {
    let mut policy = Policy::from_config(&Default::default()).unwrap();
    policy.ips = ips;
    replay_with(link, frames, signatures, policy, false)
}

pub(crate) fn replay_with(link: u32, frames: &[Vec<u8>], signatures: &[&str], policy: Policy, trace: bool) -> Alerts {
    replay_configured(link, frames, signatures, &Default::default(), policy, trace)
}

pub(crate) fn replay_configured(link: u32, frames: &[Vec<u8>], signatures: &[&str],
                               config: &std::collections::BTreeMap<String, String>, policy: Policy, trace: bool) -> Alerts {
    let rules = signatures.iter().map(|s| Rule::compile(s, config).unwrap()).collect();
    let mut data: Vec<_> = [0xa1b2c3d4, 0x20004, 0, 0, 65535, link]
        .into_iter().flat_map(u32::to_be_bytes).collect();
    for (index, frame) in frames.iter().enumerate() {
        let len = frame.len() as u32;
        data.extend([1, index as u32, len, len].into_iter().flat_map(u32::to_be_bytes));
        data.extend_from_slice(frame);
    }
    let mut sink = Alerts { trace, ..Default::default() };
    let capture = crate::pcap::Capture::open(data.as_slice()).unwrap();
    crate::driver::test_run(capture, rules, false, policy, &mut sink).unwrap();
    sink
}

// DLT_RAW with real TCP sequence numbers and acknowledgments. Every
// delivery reaches the regular stream, protocol, detection and output paths.
pub(crate) fn tcp_exchange(port: u16, messages: &[(bool, &[u8])]) -> Vec<Vec<u8>> {
    let mut frames = Vec::new();
    let mut seq = [100u32, 400];
    let mut send = |dir: usize, flags: u8, payload: &[u8]| {
        let ack = if flags & 16 != 0 { seq[1 - dir] } else { 0 };
        frames.push(tcp_frame(port, dir, seq[dir], ack, flags, payload));
        seq[dir] += payload.len() as u32 + u32::from(flags & 3 != 0);
    };
    send(0, 2, &[]);
    send(1, 18, &[]);
    send(0, 16, &[]);
    for &(reverse, message) in messages {
        let dir = usize::from(reverse);
        send(dir, 24, message);
        send(1 - dir, 16, &[]);
    }
    send(0, 17, &[]);
    send(1, 17, &[]);
    send(0, 16, &[]);
    frames
}

pub(crate) fn tcp_frame(port: u16, dir: usize, seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let endpoints = [([192, 0, 2, 1], 12345u16), ([198, 51, 100, 1], port)];
    let mut ip = vec![0x45, 0, 0, 0, 0, 1, 0, 0, 64, 6, 0, 0];
    ip[2..4].copy_from_slice(&u16::try_from(payload.len() + 40).unwrap().to_be_bytes());
    ip.extend(endpoints[dir].0);
    ip.extend(endpoints[1 - dir].0);
    ip.extend(endpoints[dir].1.to_be_bytes());
    ip.extend(endpoints[1 - dir].1.to_be_bytes());
    ip.extend(seq.to_be_bytes());
    ip.extend(ack.to_be_bytes());
    ip.extend([0x50, flags, 0x80, 0, 0, 0, 0, 0]);
    ip.extend_from_slice(payload);
    ip
}
