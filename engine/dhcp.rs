//! One DHCP transaction per UDP datagram, as in the original application layer.
#[allow(clippy::module_inception)]
pub mod dhcp {
    include!("../rust/src/dhcp/types.rs");
}
#[path = "../rust/src/dhcp/parser.rs"]
pub mod parser;

use crate::driver::{Sink, Stats};
use crate::flow::Flow;
use crate::rules::{Comparison, Rule};
use dhcp::*;
use parser::{DHCPMessage, DHCPOptionWrapper as OptionValue};
use serde_json::{json, Value};
use std::io;
use std::net::Ipv4Addr;

pub(crate) enum Field {
    Malformed,
    Truncated,
    Seconds(u8, Comparison),
}

impl Field {
    pub fn parse(option: &str) -> anyhow::Result<Option<Self>> {
        let Some((key, value)) = option.split_once(':') else { return Ok(None) };
        let code = match key {
            "app-layer-event" if value == "dhcp.malformed_options" => return Ok(Some(Self::Malformed)),
            "app-layer-event" if value == "dhcp.truncated_options" => return Ok(Some(Self::Truncated)),
            "dhcp.leasetime" => DHCP_OPT_ADDRESS_TIME,
            "dhcp.renewal_time" => DHCP_OPT_RENEWAL_TIME,
            "dhcp.rebinding_time" => DHCP_OPT_REBINDING_TIME,
            _ => return Ok(None),
        };
        Ok(Some(Self::Seconds(code, Comparison::parse_bound(value.trim(), u32::MAX.into())?)))
    }

    pub fn matches(&self, tx: &DHCPMessage) -> bool {
        match self {
            Self::Malformed => tx.malformed_options,
            Self::Truncated => tx.truncated_options,
            Self::Seconds(code, test) => tx.options.iter().any(|opt| opt.code == *code &&
                matches!(&opt.option, OptionValue::TimeValue(t) if test.matches(t.seconds.into()))),
        }
    }
}

pub(crate) fn ack(tx: &DHCPMessage) -> bool {
    tx.options.iter().find_map(|opt| match &opt.option {
        OptionValue::Generic(v) if opt.code == DHCP_OPT_TYPE => v.data.first(),
        _ => None,
    }) == Some(&DHCP_TYPE_ACK)
}

fn addr(data: &[u8]) -> String {
    match <[u8; 4]>::try_from(data) {
        Ok(bytes) => Ipv4Addr::from(bytes).to_string(),
        Err(_) => String::new(),
    }
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|v| format!("{v:02x}")).collect::<Vec<_>>().join(":")
}

fn parameter(code: &u8) -> Option<&'static str> {
    Some(match *code {
        DHCP_PARAM_SUBNET_MASK => "subnet_mask",
        DHCP_PARAM_ROUTER => "router",
        DHCP_PARAM_DNS_SERVER => "dns_server",
        DHCP_PARAM_DOMAIN => "domain",
        DHCP_PARAM_ARP_TIMEOUT => "arp_timeout",
        DHCP_PARAM_NTP_SERVER => "ntp_server",
        DHCP_PARAM_TFTP_SERVER_NAME => "tftp_server_name",
        DHCP_PARAM_TFTP_SERVER_IP => "tftp_server_ip",
        _ => return None,
    })
}

pub(crate) fn log(tx: &DHCPMessage, extended: bool) -> Value {
    let h = &tx.header;
    let kind = match h.opcode { BOOTP_REQUEST => "request", BOOTP_REPLY => "reply", _ => "<unknown>" };
    let mut log = json!({"type":kind, "id":h.txid, "client_mac":hex(&h.clienthw), "assigned_ip":addr(&h.yourip)});
    if extended {
        log["client_ip"] = json!(addr(&h.clientip));
        if h.opcode == BOOTP_REPLY {
            log["relay_ip"] = json!(addr(&h.giaddr));
            log["next_server_ip"] = json!(addr(&h.serverip));
        }
    }
    for opt in &tx.options {
        let data = match &opt.option {
            OptionValue::ClientId(v) => { log["client_id"] = json!(hex(&v.data)); continue }
            OptionValue::TimeValue(v) => {
                let key = match opt.code {
                    DHCP_OPT_RENEWAL_TIME => "renewal_time",
                    DHCP_OPT_REBINDING_TIME if extended => "rebinding_time",
                    DHCP_OPT_ADDRESS_TIME if extended => "lease_time",
                    _ => continue,
                };
                log[key] = json!(v.seconds);
                continue;
            }
            OptionValue::Generic(v) => &v.data,
            _ => continue,
        };
        match opt.code {
            DHCP_OPT_TYPE if !data.is_empty() => log["dhcp_type"] = json!(match data[0] {
                DHCP_TYPE_DISCOVER => "discover",
                DHCP_TYPE_OFFER => "offer",
                DHCP_TYPE_REQUEST => "request",
                DHCP_TYPE_DECLINE => "decline",
                DHCP_TYPE_ACK => "ack",
                DHCP_TYPE_NAK => "nak",
                DHCP_TYPE_RELEASE => "release",
                DHCP_TYPE_INFORM => "inform",
                _ => "unknown",
            }),
            DHCP_OPT_HOSTNAME if !data.is_empty() => log["hostname"] = json!(String::from_utf8_lossy(data)),
            DHCP_OPT_VENDOR_CLASS_ID if extended && !data.is_empty() =>
                log["vendor_class_identifier"] = json!(String::from_utf8_lossy(data)),
            DHCP_OPT_SUBNET_MASK if extended => log["subnet_mask"] = json!(addr(data)),
            DHCP_OPT_REQUESTED_IP if extended => log["requested_ip"] = json!(addr(data)),
            DHCP_OPT_PARAMETER_LIST if extended => log["params"] = json!(data.iter().filter_map(parameter).collect::<Vec<_>>()),
            DHCP_OPT_DNS_SERVER | DHCP_OPT_ROUTERS if extended => {
                let key = if opt.code == DHCP_OPT_ROUTERS { "routers" } else { "dns_servers" };
                log[key] = json!(data.as_chunks::<4>().0.iter().map(|a| addr(a)).collect::<Vec<_>>());
            }
            _ => {}
        }
    }
    log
}

#[derive(Clone, Copy)]
pub(crate) struct Event<'a> {
    pub flow: &'a Flow,
    pub number: u64,
    pub reverse: bool,
    pub tx: &'a DHCPMessage,
    pub rule: Option<&'a Rule>,
}

pub(crate) fn probe(data: &[u8]) -> bool {
    data.len() >= 232 && parser::parse_header(data).is_ok()
}

pub(crate) fn packet(flow: &mut Flow, input: crate::driver::MessagePacket,
                     detect_only: &crate::app_proto::DetectionOnly, mut rules: crate::driver::PacketRules<'_>,
                     counts: &mut Stats, output: &mut impl Sink) -> io::Result<bool> {
    let crate::driver::MessagePacket { packet, reverse, .. } = input;
    let Ok((_, tx)) = parser::parse_dhcp(packet.payload) else { return Ok(false) };
    if detect_only.identify(flow, crate::app_proto::App::Dhcp, counts) { return Ok(false) }
    if !flow.dhcp {
        if flow.detection.first_datagram() { counts.dhcp_flows += 1; }
        flow.dhcp = true;
    }
    let id = flow.transactions as usize;
    flow.transactions += 1;
    counts.dhcp_tx += 1;
    let number = counts.packets;
    let blocked = input.blocked(flow, crate::firewall::Message::Dhcp(&tx), counts, output)?;
    if !blocked { rules.capture(crate::app_proto::App::Dhcp, id as u64, || Ok(log(&tx, true)))?; }
    let bits = crate::hooks::Bits::default();
    for rule in if blocked { &[] } else { rules.selected.rules } {
        if !rule.matches_dhcp(flow, &tx, reverse) { continue }
        if !rule.scoped_alert(flow, reverse, counts, id, &bits) { continue }
        output.dhcp(Event { flow, number, reverse, tx: &tx, rule: Some(rule) })?;
    }
    for (flag, name) in [(tx.malformed_options, "malformed_options"), (tx.truncated_options, "truncated_options")] {
        if flag { output.anomaly(flow, Some(number), reverse, "dhcp", name, id)?; }
    }
    if bits.log_enabled() && flow.log_tx(crate::app_proto::App::Dhcp, id as u64) {
        output.dhcp(Event { flow, number, reverse, tx: &tx, rule: None })?;
    }
    Ok(blocked)
}

#[cfg(test)]
mod tests {
    #[test]
    fn test_tx_skip_inspect_direction() {
        let pcap = include_bytes!("../rust/src/dhcp/discover.pcap");
        let forward = pcap[24 + 16..].to_vec();
        let mut reverse = forward.clone();
        // Swap the IPv4 endpoints and UDP ports while preserving the
        // discover payload. Both packets share a flow and each must
        // match only its own direction in the packet signature pass.
        reverse[26..34].rotate_left(4);
        reverse[34..38].rotate_left(2);
        let sink = crate::legacy::replay_stats(1, &[forward, reverse], &[
            "alert dhcp any any -> any any (flow:to_server; sid:1;)",
            "alert dhcp any any -> any any (flow:to_client; sid:2;)",
        ], false);
        assert_eq!(sink.dhcp_tx, 2);
        assert_eq!(sink.sids, [1, 2]);
    }
}
