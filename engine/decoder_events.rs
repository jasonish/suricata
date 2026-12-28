//! Packet diagnostics can be raised before a transport tuple or flow exists.
use crate::decode::{link_layer, word, Packet, Protocol};
use crate::driver::{Sink, Stats};
use crate::rules::{Action, Rule};
use chrono::{DateTime, Utc};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Clone, Copy)]
pub struct Wire<'a> {
    pub ingress: Ingress,
    // A decoder event can precede flow admission on a multi-device reader.
    pub interface: Option<&'a str>,
    pub link: u32,
    pub time: DateTime<Utc>,
    pub frame: &'a [u8],
    pub number: u64,
}

impl<'a> Wire<'a> {
    pub(crate) fn trigger(self, payload: &'a [u8]) -> crate::stream::Trigger<'a> {
        crate::stream::Trigger { number: self.number, transaction: None, wire: Some(self), payload }
    }
}

#[derive(Clone, Copy, Default)]
pub struct Ingress {
    pub truncated: bool,
    // Linux reports transmit checksum offload on the captured frame.
    pub checksum_pending: bool,
    // A classic pcap can contain a seven-digit microsecond field.
    // The engine clock is normalized but EVE retains the carry.
    pub timestamp_carry: bool,
    pub overlay_error: Option<&'static str>,
}

#[derive(Clone, Copy)]
pub struct Event<'a> {
    pub packet: Option<&'a Packet<'a>>,
    pub wire: Wire<'a>,
    pub rule: Option<&'a Rule>,
    pub name: &'static str,
    pub blocked: bool,
    pub dropped: bool,
}

pub fn icmp_event(kind: u8, code: u8) -> Option<&'static str> {
    let max = match kind {
        0 | 4 | 8 | 12..=18 => 0,
        3 => 15,
        5 => 3,
        9 => return None,
        11 => 1,
        _ => return Some("decoder.icmpv4.unknown_type"),
    };
    (code > max).then_some("decoder.icmpv4.unknown_code")
}

// The registry retains retired event IDs for old rule sets. In
// particular there is no GREv1 source routing, no second ESP header,
// and ERSPAN no longer sets its own VLAN limit event.
// Registered names are also the zero-valued counters in EVE. Keep
// keyword matching a literal match on the hot path.
macro_rules! decoder_events {
    ($($name:literal)|+) => {
        pub(crate) const EVENTS: &[&str] = &[$($name),+];

        pub fn supported(name: &str) -> bool {
            matches!(name, "too_many_layers" | $($name)|+) || crate::arp::EVENTS.contains(&name) ||
                crate::sctp::EVENTS.contains(&name) || crate::igmp::EVENTS.contains(&name)
        }
    }
}

decoder_events! {
        "gre.version1_malformed_sre_hdr" | "ipv6.exthdr_dupl_eh" |
        "erspan.too_many_vlan_layers" | "ipv4.opt_unknown" | "udp.hlen_invalid" |
        "gre.wrong_version" | "gre.version0_recur" | "gre.version0_flags" |
        "gre.version0_hdr_too_big" | "gre.version0_malformed_sre_hdr" |
        "gre.version1_chksum" | "gre.version1_route" | "gre.version1_ssr" |
        "gre.version1_recur" | "gre.version1_flags" | "gre.version1_no_key" |
        "gre.version1_wrong_protocol" | "gre.version1_hdr_too_big" |
        "vlan.unknown_type" | "vntag.unknown_type" | "etag.unknown_type" |
        "ieee8021ah.header_too_small" | "ipraw.invalid_ip_version" | "esp.pkt_too_small" |
        "ltnull.pkt_too_small" | "ltnull.unsupported_type" |
        "ipv4.opt_invalid" | "ipv4.opt_malformed" | "ipv4.opt_eol_required" |
        "ipv4.opt_duplicate" | "ipv4.wrong_ip_version" | "ipv4.icmpv6" |
        "icmpv4.pkt_too_small" | "icmpv4.unknown_type" | "icmpv4.unknown_code" |
        "icmpv4.ipv4_trunc_pkt" | "icmpv4.ipv4_unknown_ver" | "icmpv4.ipv4_emb_addr_mismatch" |
        "icmpv6.unknown_type" | "icmpv6.unknown_code" | "icmpv6.pkt_too_small" |
        "icmpv6.ipv6_unknown_version" | "icmpv6.ipv6_trunc_pkt" |
        "icmpv6.mld_message_with_invalid_hl" | "icmpv6.unassigned_type" | "icmpv6.experimentation_type" |
        "ipv6.exthdr_dupl_rh" | "ipv6.exthdr_dupl_ah" | "ipv6.wrong_ip_version" |
        "ipv6.exthdr_ah_res_not_null" | "ipv6.rh_type_0" | "ipv6.fh_non_zero_reserved_field" |
        "ipv6.data_after_none_header" | "ipv6.icmpv4" |
        "ipv6.ipv4_in_ipv6_too_small" | "ipv6.ipv6_in_ipv6_too_small" |
        "ipv4.frag_ignored" | "ipv6.frag_ignored" | "afpacket.trunc_pkt" |
        "geneve.unknown_payload_type" | "vxlan.unknown_payload_type" |
        "chdlc.pkt_too_small" | "dce.pkt_too_small" |
        "ethernet.pkt_too_small" | "ethernet.unknown_ethertype" | "sll.pkt_too_small" | "sll2.pkt_too_small" |
        "vlan.header_too_small" | "vlan.too_many_layers" | "etag.header_too_small" | "vntag.header_too_small" |
        "mpls.pkt_too_small" | "mpls.header_too_small" | "mpls.unknown_payload_type" |
        "mpls.bad_label_router_alert" | "mpls.bad_label_implicit_null" | "mpls.bad_label_reserved" |
        "nsh.header_too_small" | "nsh.bad_header_length" | "nsh.unsupported_version" | "nsh.reserved_type" |
        "nsh.unsupported_type" | "nsh.unknown_payload" | "gre.pkt_too_small" | "udp.hlen_too_small" |
        "ipv6.exthdr_invalid_optlen" | "ipv6.zero_len_padn" | "ipv6.unknown_next_header" | "ipv4.iplen_smaller_than_hlen" | "ipv4.unknown_protocol" | "ipv4.frag_pkt_too_large" | "ipv4.frag_overlap" | "ipv4.trunc_pkt" |
        "ipv4.opt_invalid_len" | "ipv4.opt_pad_required" | "ipv4.hlen_too_small" | "ipv4.pkt_too_small" |
        "ipv6.exthdr_useless_fh" | "ipv6.exthdr_dupl_fh" | "ipv6.exthdr_dupl_dh" | "ipv6.exthdr_dupl_hh" |
        "ipv6.hopopts_unknown_opt" | "ipv6.dstopts_unknown_opt" | "ipv6.dstopts_only_padding" |
        "ipv6.hopopts_only_padding" | "ipv6.frag_overlap" | "ipv6.frag_pkt_too_large" |
        "ipv6.frag_invalid_length" | "ipv6.trunc_exthdr" | "ipv6.ipv4_in_ipv6_wrong_version" |
        "ipv6.ipv6_in_ipv6_wrong_version" | "ipv6.pkt_too_small" | "ipv6.trunc_pkt" |
        "udp.len_invalid" | "udp.pkt_too_small" | "tcp.hlen_too_small" | "tcp.pkt_too_small" |
        "tcp.opt_duplicate" | "tcp.opt_invalid_len" | "tcp.invalid_optlen" | "tcp.opt_wscale_over_max" |
        "ppp.pkt_too_small" | "ppp.vju_pkt_too_small" | "ppp.ip4_pkt_too_small" |
        "ppp.ip6_pkt_too_small" | "ppp.unsup_proto" | "ppp.wrong_type" | "pppoe.pkt_too_small" |
        "pppoe.wrong_code" | "pppoe.malformed_tags" | "erspan.header_too_small" | "erspan.unsupported_version" | "erspan.unsupported_encapsulation"
}

type Events = Vec<&'static str>;

// These diagnostics belong to the IP decoder, including for protocols
// without a flow, rejected packets and packets ignored after a bypass.
pub(crate) fn ip_events(packet: &Packet, rebuilt: bool, counts: &mut Stats) -> Events {
    let mut events = Vec::new();
    if !packet.options.is_empty() {
        ipv4_options(packet.options, |name| events.push(name));
        if events.iter().any(|&name| matches!(name, "ipv4.opt_invalid_len" | "ipv4.opt_malformed")) {
            counts.invalid += 1;
        }
    } else if packet.src.is_ipv6() && packet.ip_header.len() > 40 {
        let (_, invalid) = extensions(packet.ip_header, &mut events);
        counts.invalid += u64::from(invalid && !rebuilt);
        events.retain(|&name| name != "ipv6.trunc_exthdr");
    }
    for &event in &events { counts.events.increment(event); }
    events
}

// Fragment policy and ERSPAN diagnostics do not mark a wire packet invalid.
pub(crate) fn advisory(name: &str) -> bool {
    name.starts_with("erspan.") || matches!(name, "defrag.invalid" |
        "ipv4.frag_pkt_too_large" | "ipv6.frag_pkt_too_large" | "ipv4.frag_ignored" | "ipv6.frag_ignored")
}

fn valid_cipso(mut tags: &[u8]) -> bool {
    while !tags.is_empty() {
        let Some(&size) = tags.get(1) else { return false };
        if size < 4 || usize::from(size) > tags.len() || !matches!(tags[0], 1 | 2 | 5..=7)
            || (tags[0] != 7 && tags[2] != 0) { return false }
        tags = &tags[usize::from(size)..];
    }
    true
}

// "any" tests the option count, while a named ipopts rule tests the
// flags set by the decoder after validation of that individual option.
pub(crate) fn option_present(data: &[u8], kind: Option<u8>) -> bool {
    let Some(wanted) = kind else { return !data.is_empty() };
    let mut found = false;
    walk_options(data, |_| {}, |kind| found |= wanted == kind);
    found
}

pub(crate) fn ipv4_options(data: &[u8], report: impl FnMut(&'static str)) -> bool {
    walk_options(data, report, |_| {})
}

// Only a length that prevents advancing to the next option aborts the
// entire header. Field errors within an option are local to that option.
fn walk_options(mut data: &[u8], mut report: impl FnMut(&'static str), mut accept: impl FnMut(u8)) -> bool {
    if !data.len().is_multiple_of(8) { report("ipv4.opt_pad_required"); }
    let mut seen = [false; 256];
    while let Some(&kind) = data.first() {
        if kind == 0 { accept(0); break }
        if kind == 1 { accept(1); data = &data[1..]; continue }
        let Some(&size) = data.get(1) else { report("ipv4.opt_eol_required"); break };
        let len = usize::from(size);
        if len < 2 || len > data.len() { report("ipv4.opt_invalid_len"); return true }
        let option = &data[..len];
        data = &data[len..];
        if seen[usize::from(kind)] { report("ipv4.opt_duplicate"); continue }
        let valid_length = match kind {
            7 | 0x82 | 0x83 | 0x85 | 0x89 => len >= 3,
            0x19 => len >= 8,
            0x44 => len >= 5,
            0x86 => len >= 10,
            0x88 | 0x94 => len == 4,
            _ => { report("ipv4.opt_invalid"); continue }
        };
        if !valid_length { report("ipv4.opt_invalid_len"); continue }
        let pointer = usize::from(option[2]);
        let valid = match kind {
            7 | 0x83 | 0x89 => pointer >= 4 && pointer % 4 == 0 && pointer <= len + 1,
            0x44 => {
                let stride = if matches!(option[3] & 15, 1 | 3) { 8 } else { 4 };
                pointer >= 5 && (pointer - 5) % stride == 0 && pointer <= len + 1
            }
            0x86 => valid_cipso(&option[6..]),
            _ => true,
        };
        if valid { seen[usize::from(kind)] = true; accept(kind); }
        else { report("ipv4.opt_malformed"); }
    }
    false
}

fn icmpv4(kind: u8, code: u8, quoted: &[u8], dst: IpAddr, events: &mut Events) {
    if let Some(name) = icmp_event(kind, code) {
        events.push(name.trim_start_matches("decoder."));
    } else if matches!(kind, 3..=5 | 11 | 12) && (kind == 4 || !quoted.is_empty()) {
        if quoted.len() < 20 { events.push("icmpv4.ipv4_trunc_pkt"); }
        else if quoted[0] >> 4 != 4 { events.push("icmpv4.ipv4_unknown_ver"); }
        else {
            if dst != Ipv4Addr::new(quoted[12], quoted[13], quoted[14], quoted[15]) {
                events.push("icmpv4.ipv4_emb_addr_mismatch");
            }
            let len = usize::from(quoted[0] & 15) * 4;
            if len < 20 || len > quoted.len() { events.push("icmpv4.ipv4_trunc_pkt"); }
        }
    }
}

fn icmpv6(kind: u8, code: u8, hop_limit: u8, quoted: &[u8], events: &mut Events) {
    let valid_code = match kind {
        1 => code <= 6,
        3 => code <= 1,
        4 | 139 | 140 => code <= 2,
        138 => code <= 2 || code == 255,
        150..=153 => true,
        155 => code <= 3 || (128..=132).contains(&code),
        2 | 128..=137 | 141..=149 | 154 | 156..=159 => code == 0,
        _ => {
            events.push(match kind {
                100 | 101 | 200 | 201 => "icmpv6.experimentation_type",
                0 | 127 => "icmpv6.unknown_type",
                _ => "icmpv6.unassigned_type",
            });
            return
        }
    };
    if !valid_code { events.push("icmpv6.unknown_code"); }
    else if (1..=4).contains(&kind) {
        if let Err(error) = crate::decode::ipv6_base(quoted) {
            events.push(if error == "ipv6.wrong_ip_version" { "icmpv6.ipv6_unknown_version" }
                else { "icmpv6.ipv6_trunc_pkt" });
        }
    }
    if (130..=132).contains(&kind) && hop_limit != 1 {
        events.push("icmpv6.mld_message_with_invalid_hl");
    }
}

pub(crate) fn options(mut data: &[u8], hop: bool, mut report: impl FnMut(&'static str)) -> bool {
    let mut padn = false;
    let mut other = false;
    let mut invalid = false;
    while let Some((&kind, body)) = data.split_first() {
        if kind == 0 { padn = true; data = body; continue }
        let Some((&size, payload)) = body.split_first() else { invalid = true; break };
        let Some(rest) = payload.get(usize::from(size)..) else { invalid = true; break };
        let minimum = match kind { 5 => 2, 0xc2 => 4, 0xc9 => 16, _ => 0 };
        if size < minimum { invalid = true; break }
        match kind {
            1 => {
                padn = true;
                if size == 0 { report("ipv6.zero_len_padn"); }
            }
            5 | 0xc9 => other = true,
            0xc2 => {}
            _ => {
                other = true;
                report(if hop { "ipv6.hopopts_unknown_opt" } else { "ipv6.dstopts_unknown_opt" });
            }
        }
        data = rest;
    }
    if invalid { report("ipv6.exthdr_invalid_optlen"); }
    if padn && !other { report(if hop { "ipv6.hopopts_only_padding" } else { "ipv6.dstopts_only_padding" }); }
    invalid
}

pub(crate) fn extensions(ip: &[u8], events: &mut Events) -> (u8, bool) {
    let mut invalid = false;
    let mut next = ip[6];
    let mut data = &ip[40..ip.len().min(40 + word(&ip[4..]) as usize)];
    let (mut fragments, mut dest, mut hop) = (0, 0, 0);
    let (mut routing, mut auth) = (false, false);
    while matches!(next, 0 | 43 | 44 | 51 | 60) && events.len() < 15 {
        let Some(base) = data.get(..8) else { break };
        let size = match next {
            44 => 8,
            51 => (base[1] as usize + 2) * 4,
            _ => (base[1] as usize + 1) * 8,
        };
        let Some(ext) = data.get(..size) else { break };
        match next {
            43 => {
                if routing { events.push("ipv6.exthdr_dupl_rh"); }
                else if ext[2] == 0 { events.push("ipv6.rh_type_0"); }
                routing = true;
            }
            51 => {
                if word(&ext[2..]) != 0 { events.push("ipv6.exthdr_ah_res_not_null"); }
                if auth { events.push("ipv6.exthdr_dupl_ah"); }
                auth = true;
            }
            44 => {
                if ext[1] != 0 { events.push("ipv6.fh_non_zero_reserved_field"); }
                fragments += 1;
                if fragments > 1 {
                    events.push("ipv6.exthdr_dupl_fh");
                } else if word(&ext[2..]) & 0xfff9 == 0 {
                    events.push("ipv6.exthdr_useless_fh");
                } else {
                    if ext[3] & 1 != 0 && !data.len().is_multiple_of(8) { events.push("ipv6.frag_invalid_length"); }
                    return (44, invalid);
                }
            }
            0 => {
                hop += 1;
                if hop > 1 { events.push("ipv6.exthdr_dupl_hh"); }
                else { invalid |= options(&ext[2..], true, |name| {
                    if events.len() < 15 { events.push(name); }
                }); }
            }
            60 => {
                dest += 1;
                if dest > 2 { events.push("ipv6.exthdr_dupl_dh"); }
                else { invalid |= options(&ext[2..], false, |name| {
                    if events.len() < 15 { events.push(name); }
                }); }
            }
            _ => {}
        }
        data = &data[size..];
        next = base[0];
    }
    if next != 59 && data.len() < 2 && matches!(ip[6], 0 | 43 | 44 | 51 | 60) {
        events.push("ipv6.trunc_exthdr");
    }
    if next == 59 && ip[6] != 59 && !data.is_empty() {
        events.push("ipv6.data_after_none_header");
    } else if let Some(event) = ipv6_tunnel_error(next, data) {
        if !events.contains(&event) { events.push(event); }
    }
    (next, invalid)
}

pub(crate) fn ipv6_tunnel_error(next: u8, data: &[u8]) -> Option<&'static str> {
    match next {
        4 if data.len() < 20 => Some("ipv6.ipv4_in_ipv6_too_small"),
        41 if data.len() < 40 => Some("ipv6.ipv6_in_ipv6_too_small"),
        4 if data[0] >> 4 != 4 => Some("ipv6.ipv4_in_ipv6_wrong_version"),
        41 if data[0] >> 4 != 6 => Some("ipv6.ipv6_in_ipv6_wrong_version"),
        _ => None,
    }
}

pub(crate) fn tcp_options(mut data: &[u8], events: &mut Events) -> bool {
    let mut seen = [false; 35];
    let mut invalid = false;
    while let Some(&code) = data.first() {
        if code == 0 { break }
        if code == 1 { data = &data[1..]; continue }
        let Some(&size) = data.get(1) else { break };
        let len = usize::from(size);
        if len < 2 || len > data.len() { events.push("tcp.opt_invalid_len"); return true }
        let valid = match code {
            2 => len == 4, 3 => len == 3, 4 => len == 2,
            5 => len <= 34 && len % 8 == 2, 8 => len == 10,
            19 => len == 18, 29 => len >= 4,
            34 => len <= 18 && len % 2 == 0,
            253 | 254 => matches!(len, 4 | 12),
            _ => true,
        };
        if !valid {
            invalid |= matches!(code, 19 | 29);
            events.push("tcp.opt_invalid_len");
        } else {
            // Experimental TFO uses the same duplicate marker as option 34.
            let slot = match code {
                253 | 254 if word(&data[2..]) == 0xf989 => Some(34),
                5 if len == 2 => None,
                2..=5 | 8 | 34 => Some(usize::from(code)),
                _ => None,
            };
            if slot.is_some_and(|s| std::mem::replace(&mut seen[s], true)) {
                events.push("tcp.opt_duplicate");
            } else if code == 3 && data[2] > 14 {
                events.push("tcp.opt_wscale_over_max");
            }
        }
        data = &data[len..];
    }
    invalid
}

fn erspan(gre: &[u8], events: &mut Events) {
    if gre.len() < 4 { return }
    let proto = word(&gre[2..]);
    let len = 4 + (gre[0] & 0xb0).count_ones() as usize * 4;
    let Some(data) = gre.get(len..) else { return };
    let short = "erspan.header_too_small";
    let version = "erspan.unsupported_version";
    match proto {
        0x88be if gre[0] & 0x10 == 0 => if data.len() < 14 { events.push(short); },
        0x88be => {
            if data.len() < 8 { events.push(short); }
            else if data[0] >> 4 != 1 { events.push(version); }
            else if data.len() < 22 { events.push(short); }
        }
        0x22eb => {
            if data.len() < 12 { events.push(short); }
            else if data[0] >> 4 != 2 { events.push(version); }
            else if data[10] & 0x7c != 0 { events.push("erspan.unsupported_encapsulation"); }
            else if data.len() < 26 + (data[11] & 1) as usize * 8 { events.push(short); }
        }
        _ => {}
    }
}

impl Wire<'_> {
    pub fn events(&self, error: Option<&'static str>, packet: Option<&Packet>) -> Events {
        let mut events = Vec::new();
        if self.ingress.truncated { events.push("afpacket.trunc_pkt"); }
        if let Some(name) = self.ingress.overlay_error { events.push(name); }
        if let Some(name) = error {
            if supported(name) && name != "ipv6.exthdr_invalid_optlen" { events.push(name); }
        }
        if let Some(p) = packet {
            if let Some(chunks) = &p.sctp { events.extend(chunks.events()); }
            if !p.options.is_empty() { ipv4_options(p.options, |name| events.push(name)); }
            match p.proto {
                Protocol::Tcp => { tcp_options(&p.header[20..], &mut events); }
                Protocol::Icmp => icmpv4(p.header[0], p.header[1], p.payload, p.dst, &mut events),
                Protocol::Icmp6 => icmpv6(p.header[0], p.header[1], p.ttl, p.payload, &mut events),
                _ => {}
            }
        }
        if let Ok((_, kind, ip)) = link_layer(self.link, self.frame) {
            if matches!(kind, 0x8863 | 0x8864) {
                if let Err(name) = crate::decode::ppp::ethernet(kind, ip) { events.push(name); }
            } else if kind == 0x86dd && ip.len() >= 40 {
                let before = events.len();
                extensions(ip, &mut events);
                if error == Some("ipv6.trunc_exthdr") && events[before..].contains(&"ipv6.trunc_exthdr") {
                    events.remove(before - 1);
                }
            } else if kind == 0x0800 && ip.len() >= 20 && ip[9] == 47 && !error.is_some_and(|v| v.starts_with("erspan.")) {
                if let Some(gre) = ip.get(usize::from(ip[0] & 15) * 4..) { erspan(gre, &mut events); }
            }
        }
        events
    }

    pub fn inspect(&self, error: Option<&'static str>, packet: Option<&Packet>, rules: &[Rule],
                   alert_limit: usize, counts: &mut Stats, output: &mut impl Sink) -> io::Result<bool> {
        let events = self.events(error, packet);
        if error == Some("unsupported.ethertype") && events.iter().any(|name|
                name.starts_with("pppoe.") || (name.starts_with("ppp.") && *name != "ppp.unsup_proto")) {
            counts.invalid += 1;
        }
        // A rejected transport header can still leave a valid network
        // tuple. Run IP-only rules without constructing a partial Packet.
        let partial = error.filter(|e| e.starts_with("tcp.") || e.starts_with("udp."))
            .and_then(|name| {
                let event = Event { packet, wire: *self, name, rule: None, blocked: false, dropped: false };
                let (src, dst, _) = event.endpoints()?;
                let proto = if name.starts_with("tcp.") { Protocol::Tcp } else { Protocol::Udp };
                Some((src, dst, proto, name))
            });
        if events.is_empty() && partial.is_none() { return Ok(false) }
        // A rejected IPv4 option list invalidates the IP header even
        // when the capture still contains a complete transport header.
        let decoded = packet.filter(|p| !p.invalid_option_length());
        let mut drop = None;
        let mut remaining = alert_limit;
        for rule in rules {
            let name = if rule.decoder_rule() {
                let Some(name) = rule.decoder_match(&events) else { continue };
                let event = Event { packet, wire: *self, name, rule: Some(rule), blocked: false, dropped: false };
                if !rule.decoder_header(decoded, event.network_tuple(), self.link == 1) { continue }
                name
            } else if let Some((src, dst, proto, name)) = partial {
                if rule.header.pkthdr || rule.header.proto.is_some() || !rule.once_per_direction(proto) ||
                        !rule.header.matches_tuple(src, dst, proto, [0; 2]) { continue }
                if rule.action == Action::Pass { break }
                name
            } else { continue };
            // A decoder alert can precede transport decoding and flow
            // admission. The reference skips threshold evaluation on
            // frames with no IP tuple, even for a by-rule threshold.
            use crate::threshold::{Decision, Subject};
            let event = Event { packet, wire: *self, rule: Some(rule), name, blocked: false, dropped: false };
            let subject = packet.map(|p| Subject::packet(p, self.time)).or_else(||
                event.endpoints().map(|(src, dst, _)| Subject::decoder(src, dst, self.time)));
            let decision = subject.map_or(Decision::Alert, |s| rule.decide_subject(s, counts));
            if decision == Decision::Skip { continue }
            let action = if let Decision::Override(action) = decision { action } else { rule.action };
            let blocked = counts.ips && action == Action::Drop;
            if blocked && drop.is_none() { drop = Some((rule, name)); }
            if !rule.noalert && decision != Decision::Silent {
                // Rules are already ordered by rank. An overflow still
                // contributes its action to the final packet verdict.
                if remaining == 0 {
                    counts.overflow += 1;
                } else {
                    remaining -= 1;
                    counts.alerts += 1;
                    output.decoder(Event { blocked, ..event })?;
                }
            }
            if action == Action::Pass { break }
        }

        for name in events {
            // The capture reader already counted a truncated frame,
            // including when AutoFP handed it to another worker.
            if Some(name) != error && name != "afpacket.trunc_pkt" { counts.events.increment(name); }
            output.decoder(Event { packet, wire: *self, rule: None, name, blocked: false, dropped: false })?;
        }
        if let Some((rule, name)) = drop {
            counts.rule_drops += 1;
            output.decoder(Event { packet, wire: *self, rule: Some(rule), name, blocked: true, dropped: true })?;
        }
        Ok(drop.is_some())
    }
}

impl Event<'_> {
    fn network_tuple(&self) -> Option<(IpAddr, IpAddr, u8)> {
        let (_, kind, ip) = link_layer(self.wire.link, self.wire.frame).ok()?;
        // When the network datagram does not fit the snapshot, its
        // addresses never reached the decoded packet.
        if self.wire.ingress.truncated && match kind {
            0x0800 if ip.len() >= 20 => usize::from(word(&ip[2..])) > ip.len(),
            0x86dd if ip.len() >= 40 => usize::from(word(&ip[4..])) + 40 > ip.len(),
            _ => false,
        } { return None }
        let (src, dst, next): (IpAddr, IpAddr, u8) = match kind {
            0x0800 if ip.len() >= 20 && !self.name.starts_with("ipv4.opt") && self.name != "ipv4.trunc_pkt" =>
                (Ipv4Addr::from(<[u8; 4]>::try_from(&ip[12..16]).ok()?).into(),
                 Ipv4Addr::from(<[u8; 4]>::try_from(&ip[16..20]).ok()?).into(), ip[9]),
            0x86dd if ip.len() >= 40 =>
                (Ipv6Addr::from(<[u8; 16]>::try_from(&ip[8..24]).ok()?).into(),
                 Ipv6Addr::from(<[u8; 16]>::try_from(&ip[24..40]).ok()?).into(),
                 if matches!(self.name, "ipv6.trunc_exthdr" | "ipv6.exthdr_useless_fh" | "ipv6.exthdr_invalid_optlen") { ip[6] }
                 else { extensions(ip, &mut Vec::new()).0 }),
            _ => return None,
        };
        Some((src, dst, next))
    }

    pub fn endpoints(&self) -> Option<(IpAddr, IpAddr, std::borrow::Cow<'static, str>)> {
        let (src, dst, next) = self.network_tuple()?;
        let proto = match next {
            _ if matches!(self.name, "ipv4.unknown_protocol" | "ipv6.unknown_next_header") =>
                crate::ip_protocol::name(next),
            0 => "HOPOPT", 1 => "ICMP", 2 => "IGMP", 132 => "SCTP", 4 => "IP-in-IP", 6 => "TCP", 17 => "UDP", 41 => "IPv6", 44 => "IPv6-Frag",
            47 => "GRE", 58 => "IPv6-ICMP", 60 => "IPv6-Opts",
            _ => return None,
        };
        Some((src, dst, proto.into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_option_lengths_and_duplicate_slots() {
        let mut events = Vec::new();
        assert!(!tcp_options(&[2, 2, 2, 4, 0, 1, 3], &mut events));
        assert!(tcp_options(&[2, 7, 0, 0], &mut events));
        assert_eq!(events, ["tcp.opt_invalid_len", "tcp.opt_invalid_len"]);
        events.clear();
        assert!(!tcp_options(&[34, 2, 253, 4, 0xf9, 0x89], &mut events));
        assert_eq!(events, ["tcp.opt_duplicate"]);
    }

    #[test]
    fn ipv4_option_validation() {
        let mut seen = Vec::new();
        assert!(!ipv4_options(&[7, 3, 4, 7, 3, 4, 1, 7], |e| seen.push(e)));
        assert_eq!(seen, ["ipv4.opt_duplicate", "ipv4.opt_eol_required"]);
        seen.clear();
        assert!(ipv4_options(&[7, 3, 3, 0x88, 2, 8, 2, 1, 2, 9], |e| seen.push(e)));
        assert_eq!(seen, ["ipv4.opt_pad_required", "ipv4.opt_malformed", "ipv4.opt_invalid_len",
            "ipv4.opt_invalid", "ipv4.opt_invalid_len"]);
        assert!(valid_cipso(&[1, 4, 0, 0, 7, 4, 1, 2]));
        assert!(!valid_cipso(&[1, 4, 1, 0]));
    }

    #[test]
    fn icmp_diagnostics() {
        let mut seen = Vec::new();
        icmpv4(3, 1, &[0; 19], Ipv4Addr::LOCALHOST.into(), &mut seen);
        icmpv4(3, 16, &[], Ipv4Addr::LOCALHOST.into(), &mut seen);
        icmpv6(100, 0, 1, &[], &mut seen);
        icmpv6(1, 6, 1, &[0; 40], &mut seen);
        icmpv6(130, 1, 2, &[], &mut seen);
        assert_eq!(seen, ["icmpv4.ipv4_trunc_pkt", "icmpv4.unknown_code", "icmpv6.experimentation_type",
            "icmpv6.ipv6_unknown_version", "icmpv6.unknown_code", "icmpv6.mld_message_with_invalid_hl"]);
    }

    #[test]
    fn ipv6_option_extent_and_padding() {
        let mut seen = Vec::new();
        assert!(!options(&[0, 1, 0, 0], false, |e| seen.push(e)));
        assert_eq!(seen, ["ipv6.zero_len_padn", "ipv6.dstopts_only_padding"]);
        seen.clear();
        assert!(options(&[5, 2, 0, 0, 1, 5], true, |e| seen.push(e)));
        assert_eq!(seen, ["ipv6.exthdr_invalid_optlen"]);
        seen.clear();
        assert!(!options(&[42, 0, 43, 0, 0, 0], false, |e| seen.push(e)));
        assert_eq!(seen, ["ipv6.dstopts_unknown_opt"; 2]);
    }
}

#[cfg(test)]
mod legacy;
