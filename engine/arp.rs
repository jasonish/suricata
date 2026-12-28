//! Ethernet/IPv4 ARP has no transport flow. Preserve the capture or
//! encapsulation source when emitting link-layer events.
use crate::decode::{Context, word};
use crate::decoder_events::Wire;
use crate::driver::{Sink, Stats};
use crate::rules::Rule;
use std::io;
use std::net::Ipv4Addr;

#[derive(Clone, Copy)]
pub struct Event<'a> {
    pub wire: Wire<'a>,
    pub context: Context,
    pub rule: Option<&'a Rule>,
    pub firewall_drop: Option<bool>,
    pub opcode: &'static str,
    pub source: Ipv4Addr,
    pub target: Ipv4Addr,
    pub source_mac: &'a [u8],
    pub target_mac: &'a [u8],
}

pub const EVENTS: &[&str] = &[
    "arp.pkt_too_small", "arp.unsupported_hardware", "arp.unsupported_protocol",
    "arp.invalid_pkt", "arp.invalid_hardware_size", "arp.invalid_protocol_size",
    "arp.unsupported_opcode",
];

fn opcode(data: &[u8]) -> Result<&'static str, &'static str> {
    if data.len() < 8 { return Err("arp.pkt_too_small") }
    if word(data) != 1 { return Err("arp.unsupported_hardware") }
    if word(&data[2..]) != 0x0800 { return Err("arp.unsupported_protocol") }
    if data.len() < 28 { return Err("arp.invalid_pkt") }
    if data[4] != 6 { return Err("arp.invalid_hardware_size") }
    if data[5] != 4 { return Err("arp.invalid_protocol_size") }
    match word(&data[6..]) {
        1 => Ok("request"), 2 => Ok("reply"), 3 => Ok("request_reverse"), 4 => Ok("reply_reverse"),
        _ => Err("arp.unsupported_opcode"),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn inspect(wire: Wire<'_>, context: Context, data: &[u8], rules: &[Rule], firewall: Option<&crate::firewall::Firewall>,
               alert_limit: usize, counts: &mut Stats, output: &mut impl Sink) -> io::Result<bool> {
    counts.arp += 1;
    let opcode = match opcode(data) {
        Ok(opcode) => opcode,
        Err(name) => {
            counts.invalid += 1;
            counts.events.increment(name);
            return wire.inspect(Some(name), None, rules, alert_limit, counts, output)
        }
    };
    let event = Event {
        wire, context, opcode, rule: None, firewall_drop: None,
        source_mac: &data[8..14], target_mac: &data[18..24],
        source: Ipv4Addr::from(<[u8; 4]>::try_from(&data[14..18]).unwrap()),
        target: Ipv4Addr::from(<[u8; 4]>::try_from(&data[24..28]).unwrap()),
    };
    if let Some(fw) = firewall {
        let (blocked, pass) = fw.arp(event, counts, output)?;
        if blocked || pass {
            output.arp(event)?;
            return Ok(blocked)
        }
    }
    for rule in rules {
        if !rule.link_matches(wire, true, &[]) || rule.script.as_ref().is_some_and(|s|
            !s.matches(rule, None, crate::lua::Event::Link(wire))) || rule.noalert { continue }
        counts.alerts += 1;
        output.arp(Event { rule: Some(rule), ..event })?;
    }
    output.arp(event)?;
    if wire.ingress.truncated { wire.inspect(None, None, rules, alert_limit, counts, output) } else { Ok(false) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordered_validation_and_reverse_opcodes() {
        let mut data = [0; 28];
        assert_eq!(opcode(&data[..7]), Err("arp.pkt_too_small"));
        assert_eq!(opcode(&data), Err("arp.unsupported_hardware"));
        data[1] = 1;
        assert_eq!(opcode(&data), Err("arp.unsupported_protocol"));
        data[2] = 8;
        assert_eq!(opcode(&data[..27]), Err("arp.invalid_pkt"));
        assert_eq!(opcode(&data), Err("arp.invalid_hardware_size"));
        data[4] = 6;
        assert_eq!(opcode(&data), Err("arp.invalid_protocol_size"));
        data[5] = 4;
        assert_eq!(opcode(&data), Err("arp.unsupported_opcode"));
        data[7] = 4;
        assert_eq!(opcode(&data), Ok("reply_reverse"));
    }
}
