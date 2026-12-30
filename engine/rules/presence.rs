//! Buffer availability is separate from the result of inspecting its bytes.
use super::{groups, Condition, Content, Rule};
use crate::flow::Flow;
use anyhow::{ensure, Result};
use std::cell::Cell;

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Presence {
    Required,
    Absent,
    OrElse,
}

impl Content {
    pub(super) fn optional(&self) -> bool { self.presence != Presence::Required }

    pub(super) fn matches_dns(&self, field: crate::dns_detect::Buffer, msg: &crate::dns::DNSMessage) -> bool {
        use crate::dns_detect::Buffer;
        let response = msg.header.flags & 0x8000 != 0;
        let available = match field {
            Buffer::Query => !response,
            Buffer::Response | Buffer::MdnsResponse => response,
            _ => true,
        };
        available && any(self.optional(), |test| field.matches(msg, test), |bytes| self.matches(bytes))
    }
}

// A missing list has no instances. An empty byte slice still constitutes
// an instance, as does a record that fails all its predicates.
pub(super) fn any(allow_absent: bool, visit: impl FnOnce(&dyn Fn(&[u8]) -> bool) -> bool,
        test: impl Fn(&[u8]) -> bool) -> bool {
    let seen = Cell::new(false);
    visit(&|data| {
        seen.set(true);
        test(data)
    }) || (allow_absent && !seen.get())
}

impl Rule {
    pub(crate) fn tests_absence(&self) -> bool {
        self.conditions.iter().any(Condition::optional)
    }
}

impl Condition {
    pub(super) fn values(&self, flow: &Flow, tx: u64, reverse: bool,
            visit: impl FnOnce(&dyn Fn(&[u8]) -> bool) -> bool) -> bool {
        self.values_when(flow, tx, reverse, true, visit)
    }

    pub(super) fn values_when(&self, flow: &Flow, tx: u64, reverse: bool, complete: bool,
            visit: impl FnOnce(&dyn Fn(&[u8]) -> bool) -> bool) -> bool {
        let missing = complete && self.optional() && groups::buffer_direction(self).is_none_or(|d| d == reverse);
        any(missing, visit, |bytes| self.matches_value_at(flow, bytes, tx))
    }

    pub(super) fn optional(&self) -> bool {
        matches!(self, Self::Content(c) if c.optional())
    }
}

// Apply or_else to every predicate in one inspection list. The sequence
// compiler may subsequently combine relative tests or move size checks.
pub(super) fn validate(conditions: &mut [Condition], datasets: &[(super::Buffer, super::dataset::Test)]) -> Result<()> {
    for i in 0..conditions.len() {
        let (previous, rest) = conditions.split_at_mut(i);
        let (first, next) = rest.split_first_mut().unwrap();
        let Condition::Content(head) = first else { continue };
        if !head.optional() { continue }
        ensure!(!head.fast_pattern, "absent cannot share a buffer with fast_pattern");
        if let Some(prior) = previous.iter().find(|c| matches!(c, Condition::Content(c) if head.same_list(c))) {
            ensure!(prior.optional(), "absent must come first on the buffer");
            continue
        }
        if head.presence == Presence::Absent {
            let same = |buffer, transforms: &super::Transforms, record| head.buffer == buffer &&
                head.transforms.same_registration(transforms) && head.record_instance == record;
            ensure!(!datasets.iter().any(|(b, t)| same(*b, &t.transforms, t.record_instance)) &&
                !previous.iter().chain(next.iter()).any(|c| match c {
                    Condition::Entropy(b, t) => same(*b, &t.transforms, t.record_instance),
                    Condition::BufferSize(field, _, t, _) => same(super::Buffer::Http(*field), t, 0),
                    _ => false,
                }), "absent requires an empty inspection buffer");
        }
        for c in next {
            let Condition::Content(c) = c else { continue };
            if !head.same_list(c) { continue }
            ensure!(head.presence == Presence::OrElse && !c.optional(),
                "absent requires an empty inspection buffer");
            c.presence = Presence::OrElse;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_is_distinct_from_an_empty_value_or_an_unsuccessful_search() {
        let inspect = |done, inputs: &[&[u8]]| {
            any(done, |test| inputs.iter().any(|data| test(data)), |data| data == b"match")
        };
        assert!(!inspect(false, &[]));
        assert!(inspect(true, &[]));
        assert!(!inspect(true, &[b""]));
        assert!(!inspect(true, &[b"no", b"miss"]));
        assert!(inspect(false, &[b"no", b"match"]));
    }

    #[test]
    fn optional_list_does_not_select_a_fast_pattern() {
        let parse = |opts: &str| Rule::parse(&format!("alert http any any -> any any ({opts} sid:1;)"));
        for invalid in [
            "absent;", "http.host; absent:or_else;", "http.host; absent; bsize:1;",
            r#"http.host; absent; content:"abc";"#,
            r#"http.host; content:"abc"; absent;"#,
            r#"http.host; absent:or_else; content:"abc"; fast_pattern;"#,
            r#"http.host; absent:or_else; bsize:>0; content:"abc"; fast_pattern;"#,
        ] {
            assert!(parse(invalid).is_err(), "{invalid}");
        }
        let rule = parse(r#"http.host; absent:or_else; bsize:>1; content:"example"; http.uri; content:"/";"#).unwrap();
        assert_eq!(super::super::prefilter::pattern(&rule).unwrap().bytes, b"/");
    }
}
