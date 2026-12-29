//! Translate a failed stream insertion into the configured packet or
//! flow decision. An IDS still records who requested the decision.
use crate::flow::{Flow, ParserPolicy};
use crate::rules::Action;
use crate::verdict::Reject;

pub(crate) enum Decision {
    Inspect,
    Skip,
    Block(Option<Reject>),
}

pub(crate) fn apply(flow: &mut Flow, policy: ParserPolicy, ips: bool, why: super::Failure) -> Decision {
    // Only failure to acquire a segment or an explicit out-of-memory
    // result relaxes TCP validation. A failed buffer insertion still
    // invokes the exception policy, independently of that session flag.
    if matches!(why, super::Failure::NoSegment | super::Failure::Memory) {
        flow.session.segment_loss = true;
    }
    // A real allocation failure tags the flow even when the selected
    // action is "ignore". A configured region limit only tags actions.
    if policy != ParserPolicy::Ignore || why != super::Failure::Regions {
        flow.reassembly_error = Some(policy);
    }
    // A region-size violation explicitly stops reassembly. A pool
    // miss with pass-flow still allows subsequent segment delivery.
    if policy == ParserPolicy::PassFlow && matches!(why,
            super::Failure::NoSegment | super::Failure::Buffer | super::Failure::Memory) {
        flow.action = Some(Action::Pass);
        return Decision::Skip
    }
    decide(flow, policy, ips)
}

// EOF delivery can still set the final flow action. It has no wire
// packet to block and cannot transfer the flow to capture bypass.
pub(crate) fn flow_action(flow: &mut Flow, policy: ParserPolicy, ips: bool) {
    use ParserPolicy as P;
    match policy {
        P::PassFlow | P::Bypass => flow.action = Some(Action::Pass),
        P::DropFlow | P::Reject | P::RejectBoth if ips => flow.action = Some(Action::Drop),
        P::DropFlow => flow.passive_drop = true,
        _ => (),
    }
}

// Parser delivery failures share the packet/flow verdict semantics of
// reassembly failures, but are accounted under a separate policy.
pub(crate) fn decide(flow: &mut Flow, policy: ParserPolicy, ips: bool) -> Decision {
    use ParserPolicy as P;
    flow_action(flow, policy, ips);
    if matches!(policy, P::PassFlow | P::DropFlow | P::Bypass) ||
            (ips && matches!(policy, P::Reject | P::RejectBoth)) {
        flow.skip_payload = true;
    }
    match policy {
        P::PassPacket => Decision::Skip,
        P::PassFlow | P::Bypass => {
            flow.bypassed = policy == P::Bypass;
            Decision::Skip
        }
        P::DropPacket | P::DropFlow | P::Reject | P::RejectBoth if ips => {
            if policy != P::DropPacket {
                flow.firewall.app_error = true;
            }
            let reject = match policy {
                P::Reject => Some(Reject::Source),
                P::RejectBoth => Some(Reject::Both),
                _ => None,
            };
            flow.packet_reject = reject;
            Decision::Block(reject)
        }
        P::DropPacket | P::DropFlow => Decision::Skip,
        _ => Decision::Inspect,
    }
}
