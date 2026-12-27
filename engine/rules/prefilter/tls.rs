//! Keep transaction, raw payload and frame rules in tenant-local order.
//! Use the exact field bytes exposed by the TLS matcher, including every
//! instance of ALPN, certificate chains and subject alternative names.
use super::{field_literal, Buffer, Condition, Content, Fields, Rule, Selection};
use crate::tls::{Buffer as Field, State};

pub(super) struct Index {
    always: Vec<u64>,
    fields: Fields<Field>,
    payload: Vec<usize>,
    frames: Vec<usize>,
    ja3: bool,
}

fn literal(rule: &Rule) -> Option<(Field, &Content)> {
    field_literal(rule, |buffer| match buffer {
        Buffer::Tls(field) => Some(*field),
        _ => None,
    })
}

impl Index {
    pub(super) fn build(rules: &[Rule]) -> Self {
        let mut always = vec![0; rules.len().div_ceil(64)];
        let mut payload = Vec::new();
        let mut frames = Vec::new();
        let mut ja3 = false;
        for (rank, rule) in rules.iter().enumerate() {
            if rule.tls_frame.is_some() { frames.push(rank); }
            if !rule.header.tls { continue }
            ja3 |= rule.uses_ja3();
            if rule.app_payload || rule.tls_frame.is_some() { continue }
            if rule.conditions.iter().any(|c| matches!(c,
                    Condition::Content(Content { buffer: Buffer::Payload, .. }))) {
                payload.push(rank);
            }
            if !rule.tls_packet() { always[rank / 64] |= 1 << (rank % 64); }
        }
        let fields = Fields::build(rules, std::slice::from_mut(&mut always), literal);
        Self { always, fields, payload, frames, ja3 }
    }

    fn search<'s>(&'s self, state: &State, dir: usize, scratch: &'s mut Vec<u64>) -> Option<&'s [u64]> {
        if self.fields.is_empty() { return Some(&self.always) }
        scratch.clear();
        scratch.extend_from_slice(&self.always);
        // Field::matches stops at the first true result. Keep visiting
        // until every instance was searched, or retry the full matcher.
        self.fields.search(scratch, |field, search|
            !field.matches(state, dir, |data| !search(data))).then_some(scratch)
    }
}

impl<'a> Selection<'a> {
    pub(crate) fn tls_candidates<'s>(self, state: &State, dir: usize, scratch: &'s mut Vec<u64>)
            -> impl Iterator<Item = (usize, &'a Rule)> + 's where 'a: 's {
        let mask = self.lookup.and_then(|i| i.scopes.tls.search(state, dir, scratch));
        self.matching(mask)
    }

    pub(crate) fn tls_payload(self) -> impl Iterator<Item = (usize, &'a Rule)> {
        self.ranked(self.lookup.map(|i| i.scopes.tls.payload.as_slice()))
    }

    pub(crate) fn ranked_tls_frames(self) -> impl Iterator<Item = (usize, &'a Rule)> {
        self.ranked(self.lookup.map(|i| i.scopes.tls.frames.as_slice()))
            .filter(|(_, r)| r.tls_frame.is_some())
    }

    pub(crate) fn tls_frames(self) -> impl Iterator<Item = &'a Rule> {
        self.ranked_tls_frames().map(|(_, rule)| rule)
    }

    pub(crate) fn tls_ja3(self) -> bool {
        self.lookup.map_or_else(|| self.rules.iter().any(Rule::uses_ja3), |i| i.scopes.tls.ja3)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::legacy::tcp_flow;
    use crate::rules::Compiled;

    fn signatures(prefix: &str) -> Vec<Rule> {
        let mut tests = Vec::new();
        for field in ["tls.sni", "tls.alpn", "tls.certs"] {
            tests.extend((0..70).map(|i| format!(r#"{field}; content:"{prefix}{i:02}";"#)));
        }
        for body in [
            r#"tls.sni; content:"EXAMPLE"; nocase;"#,
            r#"tls.sni; content:"example01"; fast_pattern:2,5;"#,
            r#"tls.sni; content:!"absent";"#,
            r#"tls.sni; to_lowercase; content:"example";"#,
            r#"tls.alpn; content:"example01";"#,
            r#"tls.sni; pcre:"/example[0-9]/";"#,
            r#"tls.sni; content:"example"; content:"01"; distance:0; within:2;"#,
        ] { tests.push(body.into()); }
        tests.into_iter().enumerate().map(|(i, body)| {
            Rule::parse(&format!("alert tls any any -> any any ({body} sid:{};)", i + 1)).unwrap()
        }).collect()
    }

    #[test]
    fn field_search_preserves_every_instance_and_original_rank_across_reload() {
        let flow = tcp_flow(443);
        let mut state = State::default();
        state.sni = Some(b"example01.example".to_vec());
        state.sides[0].compatible_hello = true;
        state.sides[1].compatible_hello = true;
        state.sides[0].alpns = vec![b"first".to_vec(), b"example69".to_vec(), b"example01".to_vec()];
        state.chain = vec![b"leaf-example69".to_vec(), b"issuer-example01".to_vec()];
        let mut scratch = Vec::new();
        for prefix in ["example", "replacement"] {
            let compiled = Compiled::compile(signatures(prefix), false);
            let selected = compiled.select(None);
            for dir in 0..2 {
                let candidates: Vec<_> = selected.tls_candidates(&state, dir, &mut scratch).collect();
                assert!(candidates.len() < 16);
                let full: Vec<_> = selected.rules.iter().enumerate()
                    .filter(|(_, r)| r.matches_tls(&flow, &state, dir, false)).map(|(rank, _)| rank).collect();
                let indexed: Vec<_> = candidates.into_iter().filter(|(_, r)|
                    r.matches_tls(&flow, &state, dir, false)).map(|(rank, _)| rank).collect();
                assert_eq!(indexed, full);
                if prefix == "example" {
                    let range = if dir == 0 { 70..140 } else { 140..210 };
                    assert_eq!(full.iter().filter(|i| range.contains(*i)).count(), 2);
                }
            }
        }
    }
}
