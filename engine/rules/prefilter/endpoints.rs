//! Group identical, fully expanded address and port tests. A failed
//! group removes only its own ranks. Dynamic state and header keywords
//! remain part of the full match, even after a successful lookup.
use super::{Rule, MIN_PATTERNS};
use std::collections::HashMap;
use std::net::IpAddr;

pub(super) struct Table(Vec<Group>);

struct Group {
    example: usize,
    words: Vec<(usize, u64)>,
}

impl Table {
    pub(super) fn build(rules: &[Rule], eligible: impl Fn(&Rule) -> bool) -> Self {
        if rules.len() < 64 { return Self(Vec::new()) }
        // The temporary keys borrow parsed endpoints. Retain only
        // indices in the immutable rule generation. Small or highly
        // diverse groups are cheaper to leave to the full matcher.
        let mut entries = HashMap::new();
        for (rank, rule) in rules.iter().enumerate() {
            if !eligible(rule) { continue }
            let key = rule.header.endpoints();
            if entries.len() >= 4096 && !entries.contains_key(&key) { continue }
            entries.entry(key).or_insert_with(Vec::new).push(rank);
        }
        let mut groups = Vec::new();
        for ranks in entries.into_values().filter(|v| v.len() >= MIN_PATTERNS) {
            let example = ranks[0];
            let mut words: Vec<(usize, u64)> = Vec::new();
            for rank in ranks {
                let index = rank / 64;
                let bit = 1u64 << (rank % 64);
                if let Some((_, bits)) = words.last_mut().filter(|(i, _)| *i == index) {
                    *bits |= bit;
                } else {
                    words.push((index, bit));
                }
            }
            groups.push(Group { example, words });
        }
        groups.sort_unstable_by_key(|g| g.example);
        Self(groups)
    }

    pub(super) fn is_empty(&self) -> bool { self.0.is_empty() }

    pub(super) fn filter(&self, rules: &[Rule], src: IpAddr, dst: IpAddr, ports: [u16; 2],
                         mask: &mut [u64]) {
        for group in &self.0 {
            // A sparse payload or protocol mask can reject the entire
            // group before any address lists need to be consulted.
            if !group.words.iter().any(|&(i, bits)| mask[i] & bits != 0) { continue }
            if rules[group.example].header.endpoints_match(src, dst, ports) { continue }
            for &(i, bits) in &group.words { mask[i] &= !bits; }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode::Packet;
    use crate::rules::Compiled;

    fn rules(port: u16) -> Vec<Rule> {
        let specific = format!("192.0.2.0/24 [12344:12346] -> 198.51.100.1 {port}");
        let headers = [
            specific.as_str(), "192.0.2.1 any -> !198.51.100.1 any",
            "any 80 <> 192.0.2.1 12345", "2001:db8::/32 any -> any any",
            "198.51.100.1 80 -> !192.0.2.2 any", "any any -> any any",
        ];
        (0..145).map(|rank| Rule::parse(&format!("alert tcp {} (sid:{};)",
            headers[rank % headers.len()], rank + 1)).unwrap()).collect()
    }

    #[test]
    fn grouped_endpoints_preserve_scalar_matches_in_both_directions_after_reload() {
        let initial = Compiled::new(rules(80));
        let updated = initial.reload(rules(8080));
        let mut scratch = Vec::new();
        for compiled in [initial, updated] {
            let selected = compiled.select(None);
            for port in [80, 8080] {
                for dir in [0, 1] {
                    let data = crate::legacy::tcp_frame(port, dir, 1, 1, 16, b"");
                    let packet = Packet::decode(101, &data, false).unwrap();
                    let expected = selected.rules.iter().enumerate()
                        .filter(|(_, r)| r.header.matches(&packet)).map(|(i, _)| i).collect::<Vec<_>>();
                    let actual = selected.packet_candidates(&packet, dir != 0, crate::rules::PacketInspection::All, &mut scratch)
                        .map(|(i, _)| i).collect::<Vec<_>>();
                    assert!(!expected.is_empty() && expected.len() < selected.rules.len());
                    assert_eq!(actual, expected);
                }
            }
        }
    }

    #[test]
    fn sparse_masks_leave_ineligible_ranks_and_prior_rejections_untouched() {
        let rules = rules(80);
        let table = Table::build(&rules, |r| r.sid % 5 != 0);
        let mut mask = vec![u64::MAX; rules.len().div_ceil(64)];
        mask[0] &= !1;
        let src = "2001:db8::1".parse().unwrap();
        let dst = "2001:db8::2".parse().unwrap();
        table.filter(&rules, src, dst, [12345, 80], &mut mask);
        for (rank, rule) in rules.iter().enumerate() {
            let selected = mask[rank / 64] & (1 << (rank % 64)) != 0;
            assert_eq!(selected, rank != 0 && (rule.sid % 5 == 0 ||
                rule.header.endpoints_match(src, dst, [12345, 80])));
        }
    }
}
