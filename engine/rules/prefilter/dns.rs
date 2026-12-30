//! Keep DNS, LLMNR and mDNS transaction lookup local to the selected
//! tenant. Each PDU can contain several instances of the same field.
use super::{field_literal, Buffer, Fields, Rule, Selection};
use crate::dns::{detect::Buffer as Field, Kind, Message};

#[derive(Clone, Copy, Default)]
pub(crate) struct Requirements {
    frames: bool,
    dns_pdu: bool,
    related: bool,
    pub(crate) payload: bool,
    pub(crate) history: bool,
    kinds: [bool; 3],
    streams: [bool; 3],
}

impl Requirements {
    fn for_rules(rules: &[Rule]) -> Self {
        let mut result = Self::default();
        for rule in rules {
            result.frames |= rule.dns_frame;
            result.dns_pdu |= rule.dns_frame && rule.header.dns == Some(Kind::Dns);
            result.related |= rule.related_frame("dns") == Some("pdu");
            match rule.stream_frame() {
                Some("dns") => result.streams[Kind::Dns as usize] = true,
                Some("llmnr") => result.streams[Kind::Llmnr as usize] = true,
                _ => {}
            }
            // Frame size and transforms need the original message even
            // with neither content nor a frame logger enabled.
            if rule.dns_frame || rule.dns_payload() {
                result.payload = true;
                result.history |= !rule.dns_frame;
            }
            if let Some(kind) = rule.header.dns { result.kinds[kind as usize] = true; }
        }
        result
    }

    pub(crate) fn related(self, kind: Kind, log: bool) -> bool {
        self.related && kind == Kind::Dns && (self.dns_pdu || log)
    }

    pub(crate) fn frames(self, kind: Kind, log: bool) -> bool {
        self.frames || self.related(kind, log)
    }

    pub(crate) fn stream(self, kind: Kind) -> bool { self.streams[kind as usize] }
    pub(crate) fn inspects(self, kind: Kind) -> bool { self.kinds[kind as usize] || self.stream(kind) }
}

#[derive(Clone, Copy, PartialEq)]
enum Source {
    Name(Field),
    Frame,
    Payload,
}

pub(super) struct Index {
    requirements: Requirements,
    always: Vec<u64>,
    frames: Vec<usize>,
    fields: Fields<Source>,
}

impl Index {
    pub(super) fn build(rules: &[Rule]) -> Self {
        let mut always = vec![0; rules.len().div_ceil(64)];
        let mut frames = Vec::new();
        for (rank, rule) in rules.iter().enumerate() {
            if rule.dns_frame && rule.frame_plan.is_some() { frames.push(rank); }
            if rule.header.dns.is_some() || rule.dns_pdu() {
                always[rank / 64] |= 1 << (rank % 64);
            }
        }
        let fields = Fields::build(rules, std::slice::from_mut(&mut always), |rule| {
            if rule.frame_plan.is_some() { return None }
            field_literal(rule, |buffer| match buffer {
                Buffer::Dns(field) => Some(Source::Name(*field)),
                Buffer::Payload if rule.dns_frame => Some(Source::Frame),
                Buffer::Payload => Some(Source::Payload),
                _ => None,
            })
        });
        Self { requirements: Requirements::for_rules(rules), always, frames, fields }
    }

    fn search<'s>(&'s self, rules: &'s [Rule], msg: &Message, history: &[u8],
            mut frames: super::FrameCandidates<'_, 's>, scratch: &'s mut Vec<u64>) -> Option<&'s [u64]> {
        if self.fields.is_empty() && self.frames.is_empty() { return Some(&self.always) }
        scratch.clear();
        scratch.extend_from_slice(&self.always);
        for &rank in &self.frames {
            let rule = &rules[rank];
            if rule.header.dns == Some(msg.kind) && !frames.allows(rule) {
                scratch[rank / 64] &= !(1 << (rank % 64));
            }
        }
        // matches() stops at the first true callback. Continue across
        // all names unless the search requests a scalar retry.
        self.fields.search(scratch, |source, search| match source {
            Source::Name(field) => !field.matches(msg, |data| !search(data)),
            Source::Payload if !history.is_empty() => search(history),
            Source::Frame | Source::Payload => search(&msg.bytes),
        }).then_some(scratch)
    }
}

impl<'a> Selection<'a> {
    pub(crate) fn dns_requirements(self) -> Requirements {
        self.lookup.map_or_else(|| Requirements::for_rules(self.rules), |i| i.scopes.dns.requirements)
    }

    pub(crate) fn dns<'s>(self, flow: &crate::flow::Flow, reverse: bool,
            msg: &Message, history: &[u8], scratch: &'s mut Vec<u64>)
            -> impl Iterator<Item = (usize, &'a Rule)> + 's where 'a: 's {
        let frames = super::FrameCandidates::new(flow, reverse, &msg.bytes);
        let mask = self.lookup.and_then(|index|
            index.scopes.dns.search(self.rules, msg, history, frames, scratch));
        self.matching(mask)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::Compiled;

    fn queries() -> Message {
        let mut bytes = vec![0; 12];
        bytes[5] = 2;
        for label in [b"item00", b"ITEM69"] {
            bytes.push(label.len() as u8);
            bytes.extend_from_slice(label);
            bytes.extend_from_slice(b"\x07example\x00\x00\x01\x00\x01");
        }
        crate::dns::parse(&bytes, false).unwrap()
    }

    fn signatures(suffix: &str) -> Vec<Rule> {
        let mut rules = (0..70).map(|rank| Rule::parse(&format!(
            r#"alert dns any any -> any any (dns.queries.rrname; content:"item{rank:02}.{suffix}"; nocase; sid:{};)"#,
            rank + 1)).unwrap()).collect::<Vec<_>>();
        for options in [r#"dns.query; content:!"absent";"#,
                        r#"dns.query; to_lowercase; content:"item69";"#,
                        r#"dns.query; content:"ITEM69"; endswith;"#] {
            rules.push(Rule::parse(&format!("alert dns any any -> any any ({options} sid:{};)",
                rules.len() + 1)).unwrap());
        }
        rules
    }

    #[test]
    fn later_queries_and_scalar_fallbacks_keep_rule_order_across_reload() {
        let first = Compiled::new(signatures("example"));
        let second = first.reload(signatures("invalid"));
        let flow = crate::legacy::tcp_flow(53);
        let msg = queries();
        let mut scratch = Vec::new();
        for (generation, wanted) in [(first, vec![0, 69, 70, 71]), (second, vec![70, 71])] {
            let selected = generation.select(None);
            let scalar = Selection::from(selected.rules);
            let hits = |rules: Selection<'_>, scratch: &mut Vec<u64>| rules.dns(&flow, false, &msg, &[], scratch)
                .filter(|(_, r)| r.dns_timeout(&flow, false, &msg)).map(|(rank, _)| rank).collect::<Vec<_>>();
            assert_eq!(hits(scalar, &mut scratch), wanted);
            assert_eq!(hits(selected, &mut scratch), wanted);
            assert!(selected.dns(&flow, false, &msg, &[], &mut scratch).count() <= 5);
            let requirements = selected.dns_requirements();
            assert!(requirements.inspects(Kind::Dns));
            assert!(!requirements.inspects(Kind::Mdns));
            assert!(!requirements.frames && !requirements.history && !requirements.payload);
        }
    }

    #[test]
    fn size_only_frames_need_the_message_without_raw_inspection() {
        for transport in ["udp", "tcp"] {
            let rule = Rule::parse(&format!(
                "alert {transport} any any -> any any (frame:dns.pdu; bsize:>1; sid:1;)")).unwrap();
            let compiled = Compiled::new(vec![rule]);
            let req = compiled.select(None).dns_requirements();
            assert!(req.frames && req.payload && !req.history);
            assert!(req.inspects(Kind::Dns));
        }
    }

    #[test]
    fn transformed_names_use_the_same_instance_and_view_as_the_full_matcher() {
        let mut rules = Vec::new();
        for transform in ["dotprefix;", "", "to_lowercase;", "dotprefix; to_lowercase;"] {
            for n in 0..10 {
                let prefix = if transform.starts_with("dot") { "." } else { "" };
                let item = if n == 9 { 69 } else { n };
                rules.push(Rule::parse(&format!(
                    r#"alert dns any any -> any any (dns.queries.rrname; {transform} content:"{prefix}item{item:02}.example"; startswith; sid:{};)"#,
                    rules.len() + 1)).unwrap());
            }
        }
        let compiled = Compiled::new(rules);
        let selected = compiled.select(None);
        let msg = queries();
        let flow = crate::legacy::tcp_flow(53);
        let mut scratch = Vec::new();
        let matches = |s: Selection<'_>, v: &mut Vec<u64>| s.dns(&flow, false, &msg, &[], v)
            .filter(|(_, rule)| rule.dns_timeout(&flow, false, &msg))
            .map(|(rank, _)| rank).collect::<Vec<_>>();
        let expected = matches(Selection::from(selected.rules), &mut scratch);
        assert_eq!(expected, [0, 10, 20, 29, 30, 39]);
        assert_eq!(matches(selected, &mut scratch), expected);
        // Chained transforms use the scalar path.
        assert_eq!(selected.dns(&flow, false, &msg, &[], &mut scratch).count(), 14);
    }

    #[test]
    fn a_relative_literal_can_narrow_a_common_prefix() {
        let rules = (0..70).map(|n| Rule::parse(&format!(
            r#"alert dns any any -> any any (dns.queries.rrname; content:"item"; nocase; content:"{n:02}.example"; distance:0; within:10; sid:{};)"#,
            n + 1)).unwrap()).collect();
        let compiled = Compiled::new(rules);
        let msg = queries();
        let selected = compiled.select(None);
        let mut scratch = Vec::new();
        let flow = crate::legacy::tcp_flow(53);
        let scalar = selected.rules.iter().enumerate()
            .filter(|(_, rule)| rule.dns_timeout(&flow, false, &msg))
            .map(|(rank, _)| rank).collect::<Vec<_>>();
        let hits = selected.dns(&flow, false, &msg, &[], &mut scratch).map(|(rank, _)| rank).collect::<Vec<_>>();
        assert_eq!(scalar, [0, 69]);
        assert_eq!(hits, scalar);
    }

    #[test]
    fn inline_history_and_current_pdu_are_searched_separately() {
        let rules = [("", ""), ("frame:dns.pdu;", ""), ("", "dns.query; bsize:>0;")].into_iter()
            .flat_map(|(prefix, suffix)| (0..8).map(move |n| (prefix, suffix, n))).enumerate()
            .map(|(rank, (prefix, suffix, n))|
                Rule::parse(&format!(r#"alert dns any any -> any any ({prefix} content:"item{n}"; {suffix} sid:{};)"#,
                    rank + 1)).unwrap()).collect();
        let compiled = Compiled::new(rules);
        let mut msg = queries();
        msg.bytes = b"item4".to_vec();
        let mut scratch = Vec::new();
        let selected = compiled.select(None);
        let flow = crate::legacy::tcp_flow(53);
        let mut ranks = |history: &[u8]| {
            // Raw content uses the stream prefilter. Mixed payload and
            // DNS predicates still search the history in the DNS index.
            let data = if history.is_empty() { &msg.bytes[..] } else { history };
            let mut hits = selected.stream_candidates(data, 53, false, true, &mut scratch)
                .map(|(i, _)| i).collect::<Vec<_>>();
            hits.extend(selected.dns(&flow, false, &msg, history, &mut scratch).map(|(i, _)| i));
            hits
        };
        assert_eq!(ranks(&[]), [4, 12, 20]);
        assert_eq!(ranks(b"item3 item4"), [3, 4, 12, 19, 20]);
        assert_eq!(ranks(b"em4"), [12]);
    }

    #[test]
    fn query_and_response_buffers_are_independent() {
        let rules = ["dns.query", "dns.response.rrname", "dns.queries.rrname"].into_iter()
            .flat_map(|field| (0..8).map(move |n| (field, n))).enumerate().map(|(rank, (field, n))|
                Rule::parse(&format!(r#"alert dns any any -> any any ({field}; content:"item{n:02}"; sid:{};)"#,
                    rank + 1)).unwrap()).collect();
        let compiled = Compiled::new(rules);
        let mut scratch = Vec::new();
        let flow = crate::legacy::tcp_flow(53);
        for response in [false, true] {
            let mut bytes = vec![0; 12];
            if response { bytes[2] = 0x80; }
            bytes[5] = 1;
            bytes.extend_from_slice(b"\x06item04\x00\x00\x01\x00\x01");
            let msg = crate::dns::parse(&bytes, response).unwrap();
            let ranks = compiled.select(None).dns(&flow, response, &msg, &[], &mut scratch).map(|(i, _)| i).collect::<Vec<_>>();
            assert_eq!(ranks, if response { [12, 20] } else { [4, 20] });
        }
    }
}
