//! Keyword prefilters in the reference registration priority order.
use super::{Condition, Content, Rule};

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub(in crate::rules) enum Keyword {
    AppProtocol, Ack, Seq, Flags, Ttl, Type, Code, Id, Sequence, IgmpType,
    Size, Flow, StreamSize, FlowAge, Mss, WindowScale,
}

impl Keyword {
    pub(in crate::rules) fn from_condition(condition: &Condition) -> Option<Self> {
        Some(match condition {
            Condition::Ack(_) => Self::Ack,
            Condition::Seq(_) => Self::Seq,
            Condition::Flags(_) => Self::Flags,
            Condition::Ttl(_) => Self::Ttl,
            Condition::Type(_) => Self::Type,
            Condition::Code(_) => Self::Code,
            Condition::Id(_) => Self::Id,
            Condition::Sequence(_) => Self::Sequence,
            Condition::IgmpType(_) => Self::IgmpType,
            Condition::Size(_) => Self::Size,
            Condition::Established(_) | Condition::AnalysisTest("flow") => Self::Flow,
            Condition::FlowAge(_) => Self::FlowAge,
            Condition::Mss(_) => Self::Mss,
            Condition::WindowScale(_) => Self::WindowScale,
            _ => return None,
        })
    }

    // The loader only considers automatic selection after encountering
    // a keyword whose explicit prefilter was registered earlier in the
    // same load. It then chooses the highest priority supported keyword.
    pub(in crate::rules) fn register(rule: &mut Rule, registered: &mut u64) {
        if !rule.detection.auto_prefilter { return }
        if let Some(keyword) = rule.keyword_prefilter {
            *registered |= 1 << keyword as u8;
            return
        }
        if *registered == 0 { return }
        let mut eligible = false;
        let choice = rule.conditions.iter().filter_map(Self::from_condition)
            .chain(rule.header.flow.required().then_some(Self::Flow))
            .chain((!rule.header.sizes.is_empty()).then_some(Self::StreamSize))
            .chain(rule.header.protocols.iter().filter(|test| test.prefilter().is_ok()).map(|_| Self::AppProtocol))
            .inspect(|&keyword| eligible |= *registered & (1 << keyword as u8) != 0)
            .min();
        if eligible && super::pattern(rule).is_none() { rule.keyword_prefilter = choice; }
    }

    pub(super) fn select(rule: &Rule, selected: Option<&Content>) -> Option<Self> {
        if selected.is_some() { None } else { rule.keyword_prefilter }
    }

    pub(super) fn name(self) -> &'static str {
        match self {
            Self::AppProtocol => "app-layer-protocol",
            Self::Ack => "tcp.ack",
            Self::Seq => "tcp.seq",
            Self::Flags => "tcp.flags",
            Self::Ttl => "ttl",
            Self::Type => "itype",
            Self::Code => "icode",
            Self::Id => "icmp_id",
            Self::Sequence => "icmp_seq",
            Self::IgmpType => "igmp.type",
            Self::Size => "dsize",
            Self::Flow => "flow",
            Self::StreamSize => "stream_size",
            Self::FlowAge => "flow.age",
            Self::Mss => "tcp.mss",
            Self::WindowScale => "tcp.wscale",
        }
    }
}
