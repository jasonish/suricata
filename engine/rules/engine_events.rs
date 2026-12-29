//! The three packet event keywords share one ID registry. Only the short
//! decoder spelling can select the decoder-only group before IP decoding.
use super::{content, Catalog, Condition, Rule, StreamEvents};
use crate::decode::{Packet, Protocol};
use anyhow::Result;
use std::net::IpAddr;
use std::sync::LazyLock;

#[derive(Clone, Copy)]
pub(crate) struct PacketContext<'a> {
    pub wire: &'a crate::decoder_events::Wire<'a>,
    pub vars: &'a crate::variables::PacketVars,
    pub events: &'a [&'static str],
}

impl Condition {
    pub(super) fn packet_event(&self) -> bool {
        self.decoder_name().is_some() || matches!(self, Self::AnalysisTest("stream-event" | "engine-event"))
    }

    pub(super) fn decoder_name(&self) -> Option<&str> {
        match self {
            Self::DecodeEvent(name) | Self::EngineEvent(name) => Some(name),
            _ => None,
        }
    }
}

impl Rule {
    fn add_stream_event(&mut self, flag: StreamEvents, key: &'static str) {
        self.stream_events.insert(flag);
        // A bitset cannot preserve duplicates, declaration order or the
        // spelling requested in rules.json. Keep these in analysis mode.
        if self.source.is_some() { self.conditions.push(Condition::AnalysisTest(key)); }
    }

    pub(super) fn add_event(&mut self, key: &str, value: &str, catalog: &mut Catalog) -> Result<()> {
        // The two short forms expand into a 64-byte C buffer. The
        // compatibility aliases are literal, before case folding.
        let mut raw = match key {
            "decode-event" => format!("decoder.{value}"),
            "stream-event" => {
                if let Some(flag) = StreamEvents::parse(value) {
                    self.add_stream_event(flag, "stream-event");
                    return Ok(())
                }
                format!("stream.{value}")
            }
            _ => value.to_owned(),
        };
        if key != "engine-event" && raw.len() > 63 {
            let mut end = 63;
            while !raw.is_char_boundary(end) { end -= 1; }
            raw.truncate(end);
        }
        // The reference searches for a suffix and copies the match
        // into a separate 128-byte buffer before looking up the ID.
        static EVENT: LazyLock<regex::Regex> = LazyLock::new(||
            regex::Regex::new(r"\S[0-9A-z_]+[.][A-z0-9_+.]+$").unwrap());
        let Some(found) = EVENT.find(&raw) else {
            return Err(content::invalid("detect", format!("pcre_exec parse error, ret -1, string {raw}")))
        };
        if found.len() >= 128 {
            return Err(content::invalid("detect", "pcre2_substring_copy_bynumber failed"))
        }
        let name = found.as_str().to_ascii_lowercase();
        if let Some(event) = name.strip_prefix("decoder.").filter(|s| crate::decoder_events::supported(s)) {
            if raw == "decoder.udp.hlen_invalid" {
                let message = format!("decode-event keyword no longer supports event \"{raw}\"");
                if catalog.strict_decoder { return Err(content::invalid("detect", message)) }
                catalog.warnings.push(format!("Warning: detect: {message}"));
            }
            self.conditions.push(if key == "decode-event" { Condition::DecodeEvent(event.into()) }
                else { Condition::EngineEvent(event.into()) });
        } else if let Some(flag) = name.strip_prefix("stream.").and_then(StreamEvents::registered) {
            self.add_stream_event(flag, if key == "stream-event" { "stream-event" } else { "engine-event" });
        } else {
            return Err(content::invalid("detect", format!("unknown decode event \"{}\"", found.as_str())))
        }
        Ok(())
    }

    pub(super) fn decoder_only(&self) -> bool {
        !self.header.ether && !self.header.arp && self.packet_hook.is_none() &&
            self.conditions.iter().any(|c| matches!(c, Condition::DecodeEvent(_))) &&
            self.stream_events.empty() && self.script.is_none() &&
            !self.app_protocol() && !self.header.smb && self.header.protocols.is_empty() &&
            self.hosts.is_empty() && self.header.ip_protocols.is_none() &&
            self.conditions.iter().all(|c| matches!(c, Condition::DecodeEvent(_) | Condition::Reverse(_)))
    }

    pub(super) fn classify_events(&mut self) -> Result<()> {
        let only = self.decoder_only();
        if self.header.pkthdr && !only {
            return Err(content::invalid("detect-parse", "protocol 'pkthdr' is for decoder-events only"))
        }
        self.header.pkthdr = only && self.vars.empty() && !self.header.flow.required() &&
            self.conditions.iter().all(|c| matches!(c, Condition::DecodeEvent(_)));
        // A bare tcp-stream event is a packet condition, even when
        // there was no payload available for stream inspection.
        if self.header.stream_fallback && self.packet_events_only() {
            self.header.stream = None;
        }
        Ok(())
    }

    fn packet_events_only(&self) -> bool {
        (!self.conditions.is_empty() || !self.stream_events.empty()) &&
            self.conditions.iter().all(Condition::packet_event)
    }

    pub(crate) fn needs_decoder_events(&self) -> bool {
        self.conditions.iter().any(|c| c.decoder_name().is_some())
    }

    pub(crate) fn decoder_rule(&self) -> bool {
        self.header.pkthdr || (self.stream_events.empty() && self.packet_events_only() &&
            !self.app_protocol() && !self.header.smb && self.vars.empty() && self.hosts.is_empty() &&
            self.script.is_none() && self.header.protocols.is_empty() && !self.header.flow.required() &&
            self.header.sizes.is_empty())
    }

    pub(crate) fn decoder_match(&self, events: &[&'static str]) -> Option<&'static str> {
        let mut matched = None;
        for condition in &self.conditions {
            let name = condition.decoder_name()?;
            matched = Some(*events.iter().find(|&&s| s == name)?);
        }
        matched
    }

    pub(crate) fn decoder_header(&self, packet: Option<&Packet>, tuple: Option<(IpAddr, IpAddr, u8)>,
                                 ethernet: bool) -> bool {
        let h = &self.header;
        // Ethernet signatures join the non-IP group and the TCP and
        // UDP port groups. Other IP protocols use their own group.
        if h.ether {
            let proto = packet.map(|p| p.proto.number()).or_else(|| tuple.map(|(_, _, n)| n));
            return ethernet && matches!(proto, None | Some(6 | 17))
        }
        if h.arp { return false }
        let [_, _, sport, dport] = h.wildcards();
        let ports = sport && dport;
        if let Some(p) = packet {
            return (ports || matches!(p.proto, Protocol::Tcp | Protocol::Udp | Protocol::Sctp)) &&
                h.matches(p)
        }
        if let Some((src, dst, next)) = tuple {
            let proto = match next {
                1 => Protocol::Icmp, 58 => Protocol::Icmp6, 6 => Protocol::Tcp,
                17 => Protocol::Udp, 132 => Protocol::Sctp, _ => Protocol::Other(next),
            };
            return (ports || matches!(next, 6 | 17 | 132)) && h.matches_tuple(src, dst, proto, [0; 2])
        }
        // Without IP, there are no addresses to compare. Only the
        // decoder group participates and a port constraint cannot match.
        h.pkthdr && ports && h.ipv6.is_none() &&
            matches!(h.proto, None | Some(Protocol::Tcp | Protocol::Udp))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(header: &str, options: &str) -> Result<Rule> {
        Rule::parse(&format!("alert {header} any any -> any any ({options}; sid:1;)"))
    }

    #[test]
    fn stream_aliases_precede_case_insensitive_lookup() {
        let packet = parse("ip", "stream-event:EST_SYNACK_RESEND_WITH_DIFF_ACK").unwrap();
        let stream = parse("tcp-stream", "engine-event:STREAM.est_synack_resend_with_diff_ack").unwrap();
        let alias = parse("tcp", "stream-event:est_synack_resend_with_different_ack").unwrap();
        assert!(!stream.stream_only());
        assert!(!packet.stream_events.empty());
        assert_eq!(stream.stream_events, alias.stream_events);
        assert_eq!(packet.stream_events, alias.stream_events);
        assert!(parse("tcp", "engine-event:stream.est_synack_resend_with_different_ack").is_err());
        assert!(parse("tcp", "stream-event:EST_SYNACK_RESEND_WITH_DIFFERENT_ACK").is_err());
    }

    #[test]
    fn require_all_events_in_one_packet() {
        let options = "decode-event:TCP.opt_duplicate; decode-event:TCP.OPT_INVALID_LEN";
        let rule = parse("pkthdr", options).unwrap();
        assert!(rule.header.pkthdr);
        assert!(rule.decoder_match(&["tcp.opt_duplicate"]).is_none());
        assert!(rule.decoder_match(&["tcp.opt_invalid_len", "tcp.opt_duplicate"]).is_some());
        for key in ["ttl:10", "stream-event:pkt_invalid_timestamp", "engine-event:decoder.tcp.opt_duplicate"] {
            let mixed = format!("{options}; {key}");
            assert!(parse("pkthdr", &mixed).is_err());
            assert!(!parse("ip", &mixed).unwrap().header.pkthdr);
        }
    }

    #[test]
    fn decoder_group_preserves_header_selection() {
        let short = "decode-event:tcp.pkt_too_small";
        let long = "engine-event:decoder.tcp.pkt_too_small";
        let src = "192.0.2.1".parse().unwrap();
        let dst = "192.0.2.2".parse().unwrap();
        for key in [short, long] {
            let rule = parse("tcp", key).unwrap();
            assert!(rule.decoder_header(None, Some((src, dst, 6)), true));
            assert!(!rule.decoder_header(None, Some((src, dst, 17)), true));
            assert_eq!(rule.decoder_header(None, None, true), key == short);
            assert!(!parse("ipv6", key).unwrap().decoder_header(None, Some((src, dst, 6)), true));
            assert!(!parse("http", key).unwrap().decoder_rule());
        }
    }

    #[test]
    fn retired_decoder_event_uses_decoder_strictness() {
        let vars = Default::default();
        for spelling in ["engine-event:decoder.", "decode-event:"] {
            let line = format!("alert udp any any -> any any ({spelling}udp.hlen_invalid; sid:1;)");
            let mut catalog = Catalog::load(&vars, Some("engine-event")).unwrap();
            Rule::compile_at(&line, &vars, std::path::Path::new("."), false, &mut catalog).unwrap();
            assert_eq!(catalog.warnings.len(), 1);
            let mut strict = Catalog::load(&vars, Some("decode-event")).unwrap();
            assert!(Rule::compile_at(&line, &vars, std::path::Path::new("."), false, &mut strict).is_err());
            let upper = line.replace("udp.hlen_invalid", "UDP.HLEN_INVALID");
            Rule::compile_at(&upper, &vars, std::path::Path::new("."), false, &mut strict).unwrap();
            assert!(strict.warnings.is_empty());
        }
    }
}
