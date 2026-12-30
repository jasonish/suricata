//! Raw contents paired with an application buffer. They constrain the
//! transaction, without becoming a separate packet or stream signature.
use super::{prefilter, Buffer, ByteValues, Condition, Content, Protocol, Rule};
use crate::flow::Flow;

#[derive(Default, PartialEq)]
enum Pattern {
    #[default]
    None,
    Positive,
    Negated,
}

#[derive(Default)]
pub(super) struct Payload {
    tests: Box<[Content]>,
    // Keep the raw tests in the HTTP/1 cursor chain. Generic HTTP
    // signatures also need the same list when dispatched to HTTP/2.
    shared_http: bool,
    pattern: Pattern,
}

pub(super) fn payload(condition: &Condition) -> bool {
    matches!(condition, Condition::Content(Content { buffer: Buffer::Payload, .. }))
}

fn transaction_field(condition: &Condition) -> bool {
    let Some(buffer) = condition.buffer() else { return false };
    matches!(buffer,
        Buffer::Mqtt(_) | Buffer::RfbName | Buffer::Datagram(_) | Buffer::Sip(_) |
        Buffer::Imap(_) | Buffer::Ftp(_) | Buffer::Ssh(_) | Buffer::Websocket(_) |
        Buffer::Ldap(_) | Buffer::EnipName(_) | Buffer::Dnp3 | Buffer::Smb(_) |
        Buffer::Quic(_) | Buffer::Email(_) | Buffer::Krb(_) | Buffer::Ike(_))
}

impl Rule {
    pub(super) fn prepare_payload(&mut self, analysis: bool) -> Vec<usize> {
        let mut positions = Vec::new();
        if self.frame_rule || self.tls_frame.is_some() ||
                !self.conditions.iter().any(payload) { return positions }
        let split = self.header.transfer || self.header.http_version == Some(2) ||
            (self.header.smb || self.header.smtp) && self.magic_file.is_some() ||
            self.conditions.iter().any(transaction_field);
        self.payload.shared_http = self.header.http && self.header.http_version != Some(2) &&
            self.conditions.iter().any(|c| matches!(c,
                Condition::Content(Content { buffer: Buffer::Http(_) | Buffer::FileMagic, .. }) |
                Condition::BufferSize(..) | Condition::HttpAbsent(_)));
        if !split && !self.header.tls && !self.payload.shared_http { return positions }

        // Choose the fast pattern with all lists visible. TLS already
        // supplies its own payload list from the record decoder.
        if let Some(pattern) = prefilter::pattern(self).filter(|c| matches!(c.buffer, Buffer::Payload)) {
            self.payload.pattern = if pattern.negative { Pattern::Negated } else { Pattern::Positive };
        }
        if split {
            let mut index = 0;
            self.payload.tests = self.conditions.extract_if(.., |condition| {
                let take = payload(condition);
                if take && analysis { positions.push(index); }
                index += 1;
                take
            }).map(|c| match c { Condition::Content(content) => content, _ => unreachable!() }).collect();
        }
        positions
    }

    // Analysis runs the same validators as detection. Its reports and
    // pattern lists still walk the signature in declaration order.
    pub(super) fn restore_payload(&mut self, positions: Vec<usize>) {
        for (index, content) in positions.into_iter().zip(std::mem::take(&mut self.payload.tests).into_vec()) {
            self.conditions.insert(index, Condition::Content(content));
        }
    }

    pub(crate) fn payload_prefilter(&self) -> bool { self.payload.pattern == Pattern::Positive }
    pub(crate) fn negated_payload(&self) -> bool { self.payload.pattern == Pattern::Negated }
    pub(crate) fn transaction_payload(&self) -> bool {
        self.payload.shared_http || !self.payload.tests.is_empty()
    }

    pub(super) fn transaction_stream(&self) -> bool {
        (self.transaction_payload() || self.payload_prefilter() || self.tls_event_stream()) &&
            matches!(self.header.group_protocol(), None | Some(Protocol::Tcp))
    }

    pub(super) fn transaction_datagram(&self) -> bool {
        self.transaction_payload() && matches!(self.header.group_protocol(), None | Some(Protocol::Udp))
    }

    pub(crate) fn payload_list_matches(&self, data: &[u8]) -> bool {
        let mut values = ByteValues::default();
        if data.is_empty() { return false }
        if self.payload.shared_http {
            return self.conditions.iter().all(|condition| match condition {
                Condition::Content(content) if matches!(content.buffer, Buffer::Payload) =>
                    content.matches_with_bytes(data, &mut values),
                _ => true,
            });
        }
        self.payload.tests.iter().all(|content| content.matches_with_bytes(data, &mut values))
    }

    pub(super) fn transaction_matches(&self, flow: &Flow, reverse: bool) -> bool {
        self.header.flow_matches(flow, reverse) && self.transaction_data_matches(flow, usize::from(reverse))
    }

    pub(crate) fn transaction_data_matches(&self, flow: &Flow, dir: usize) -> bool {
        if !self.transaction_payload() { return true }
        flow.payload_matches.as_ref().is_some_and(|matches| matches[dir].contains(&self.rank)) ||
            flow.proto == Protocol::Tcp && !flow.session.disable_raw &&
            flow.raw.as_ref().is_some_and(|raw| raw.transaction_ready(dir) &&
                self.payload_list_matches(raw.transaction_data(dir)))
    }

    pub(super) fn smtp_stream_matches(&self, flow: &Flow, state: &crate::smtp::State) -> bool {
        let window = state.stream_window();
        if window.1 == 0 || !self.smtp_file_data() { return self.transaction_data_matches(flow, 0) }
        // A fast pattern selects the rule from the current raw chunk.
        // Its full file check can then use the earlier application bytes.
        if self.payload_prefilter() && !self.transaction_data_matches(flow, 0) { return false }
        !flow.session.disable_raw && flow.raw.as_ref().is_some_and(|raw|
            raw.transaction_ready(0) && self.payload_list_matches(raw.smtp_file_data(window)))
    }

    pub(crate) fn smtp_payload_hit(&self, flow: &Flow) -> bool {
        self.payload.pattern != Pattern::None && self.transaction_data_matches(flow, 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{Catalog, Compiled};

    #[test]
    fn analyses_preserve_payload_and_field_order() {
        for (text, field_first) in [
            (r#"content:"marker"; sip.method; content:"INVITE";"#, false),
            (r#"sip.method; content:"INVITE"; pkt_data; content:"marker";"#, true),
        ] {
            let line = format!("alert sip any any -> any any ({text} sid:1;)");
            let rule = Rule::parse(&line).unwrap();
            assert!(rule.transaction_payload());
            assert!(rule.payload_list_matches(b"some marker"));
            assert!(!rule.payload_list_matches(b"INVITE"));
            assert!(!rule.app_payload);
            assert!(!rule.stream_only());

            let vars = Default::default();
            let mut catalog = Catalog::load(&vars, None).unwrap();
            let analysis = Rule::compile_at(&line, &vars, std::path::Path::new("."), true,
                &mut catalog).unwrap();
            let lists: Vec<_> = analysis.conditions.iter().filter_map(|c| match c {
                Condition::Content(_) => Some(payload(c)),
                _ => None,
            }).collect();
            assert_eq!(lists, [!field_first, field_first]);
        }
    }

    #[test]
    fn generic_http_uses_the_stream_for_http2() {
        for proto in ["http", "http2"] {
            let rule = Rule::parse(&format!(
                r#"alert {proto} any any -> any any (content:"prefix"; http.uri; bsize:>0; sid:1;)"#,
            )).unwrap();
            assert!(rule.payload_prefilter());
            assert!(rule.transaction_payload());
            assert!(!rule.payload_list_matches(b""));
            assert!(!rule.payload_list_matches(b"unrelated"));
            assert!(rule.payload_list_matches(b"prefix"));
            // Generic rules retain their list for HTTP/1 too.
            assert_eq!(rule.conditions.iter().any(payload), proto == "http");
        }
    }

    #[test]
    fn mixed_rules_keep_payload_hits_directional_and_separate_from_raw_alerts() {
        for scalar in [true, false] {
            let rules = (0..12).map(|rank| {
                let mut rule = Rule::parse(&format!(
                    r#"alert sip any any -> any any (content:"raw-{rank}!"; sip.method; bsize:>0; sid:{};)"#,
                    rank + 1)).unwrap();
                rule.rank = rank;
                rule
            }).collect();
            let compiled = Compiled::compile(rules, scalar);
            let selected = compiled.select(None);
            assert!(selected.has_stream(false));
            assert!(selected.raw_group(5060, false, true));
            let mut flow = crate::legacy::tcp_flow(5060);
            flow.proto = Protocol::Udp;
            selected.match_transaction_payload(&mut flow, 0, b"raw-8!");
            for (rank, rule) in selected.rules.iter().enumerate() {
                assert!(!selected.inspects_stream(rank, false));
                assert_eq!(rule.transaction_data_matches(&flow, 0), rank == 8);
                assert!(!rule.transaction_data_matches(&flow, 1));
            }
        }
    }
}
