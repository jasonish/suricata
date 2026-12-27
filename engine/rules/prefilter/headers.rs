//! Fixed-width packet keyword prefilters for detect.prefilter.default=auto.
//! Bits are cleared only on a necessary header condition. Full matching
//! still runs on every surviving rank, in its original position.
use super::{Condition, Rule};
use crate::decode::{Packet, Protocol};

const MAX_BYTES: usize = 4 << 20;

#[derive(Clone, Copy, PartialEq)]
enum Field { Ttl, Flags, IcmpType, IcmpCode }

pub(super) struct Table {
    field: Field,
    width: usize,
    bits: Vec<u64>,
}

impl Table {
    pub(super) fn build(rules: &[Rule]) -> Vec<Self> {
        let width = rules.len().div_ceil(64);
        let mut tables: Vec<Self> = Vec::new();
        if width == 0 { return tables }
        for (rank, rule) in rules.iter().enumerate() {
            if !rule.detection.auto_prefilter || rule.script.is_some() || rule.header.pkthdr { continue }
            for condition in &rule.conditions {
                let field = match condition {
                    Condition::Ttl(_) => Field::Ttl,
                    Condition::Flags(_) => Field::Flags,
                    Condition::Type(_) => Field::IcmpType,
                    Condition::Code(_) => Field::IcmpCode,
                    _ => continue,
                };
                let idx = tables.iter().position(|t| t.field == field)
                    .unwrap_or(tables.len());
                if idx == tables.len() {
                    if width > MAX_BYTES / (256 * size_of::<u64>() * (idx + 1)) { continue }
                    tables.push(Self { field, width, bits: vec![u64::MAX; width * 256] });
                }
                let table = &mut tables[idx];
                for value in 0..=u8::MAX {
                    let hit = match condition {
                        Condition::Flags(flags) => crate::uint::detect_match_uint(flags, value),
                        Condition::Ttl(test) | Condition::Type(test) | Condition::Code(test) =>
                            test.matches(u64::from(value)),
                        _ => unreachable!(),
                    };
                    if !hit {
                        table.bits[usize::from(value) * width + rank / 64] &= !(1 << (rank % 64));
                    }
                }
            }
        }
        tables
    }

    pub(super) fn mask(&self, packet: &Packet) -> Option<&[u64]> {
        let byte = match self.field {
            Field::Ttl => packet.ttl,
            Field::Flags if packet.proto == Protocol::Tcp => *packet.header.get(13)?,
            Field::IcmpType if packet.proto.is_icmp() => *packet.header.first()?,
            Field::IcmpCode if packet.proto.is_icmp() => *packet.header.get(1)?,
            _ => return None,
        };
        let offset = usize::from(byte) * self.width;
        Some(&self.bits[offset..offset + self.width])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::Compiled;
    use std::collections::BTreeMap;

    #[test]
    fn automatic_header_selection_intersects_groups_and_follows_reload() {
        let rules = |value: &str| {
            let vars = BTreeMap::from([("detect.prefilter.default".into(), value.to_owned())]);
            ["ttl:64;", "ttl:63;", "tcp.flags:A;", "tcp.flags:S;", "ttl:64; tcp.flags:S;"]
                .into_iter().enumerate().map(|(i, opts)| Rule::compile(
                    &format!("alert tcp any any -> any 80 ({opts} sid:{};)", i + 1), &vars).unwrap()).collect()
        };
        let mut data = crate::legacy::tcp_frame(80, 0, 1, 1, 16, b"");
        data[8] = 64;
        let packet = Packet::decode(101, &data, false).unwrap();
        let ids = |compiled: &Compiled| compiled.select(None)
            .packet_candidates(&packet, false, crate::rules::PacketInspection::All, &mut Vec::new()).map(|(_, r)| r.sid).collect::<Vec<_>>();
        let plain = Compiled::new(rules("mpm"));
        assert_eq!(ids(&plain), [1, 2, 3, 4, 5]);
        let auto = plain.reload(rules("AUTO"));
        assert_eq!(ids(&auto), [1, 3]);
        let simple = Compiled::compile(rules("auto"), true);
        assert_eq!(ids(&simple), ids(&plain));
    }
}
