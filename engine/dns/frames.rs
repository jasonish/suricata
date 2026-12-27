//! A DNS message frame excludes the TCP length prefix. The enclosing
//! stream frame includes it, including split prefixes and pipelined PDUs.
use super::{Flow, Kind, Message, Sink};
use crate::frames::{Event, Frame};
use std::io;

// DNS frame transaction IDs start at one. If the engine has already
// parsed the next message, that zero-based transaction supplies the
// metadata for the preceding frame alert.
pub(super) fn link<'a>(ready: &'a mut [(u64, Message)], mut next: Option<&'a (u64, Message)>) {
    for item in ready.iter_mut().rev() {
        if let Some((id, msg)) = next.filter(|(id, _)| *id == item.0 + 1) {
            item.1.next_log = if msg.kind == Kind::Dns { crate::dns_eve::Settings::alert(msg, *id) }
                else { Some(crate::dns_eve::local(msg)) };
        }
        next = Some(item);
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn deliver(flow: &mut Flow, dir: usize, kind: Kind, ready: &[(u64, Message)],
        mut hits: Vec<(usize, Option<usize>)>,
        wire: Option<(&super::Packet, crate::decoder_events::Wire, bool, &super::Replay)>,
        rules: &[crate::rules::Rule], inspection: &mut crate::driver::Inspection,
        counts: &mut super::Stats, output: &mut impl Sink) -> io::Result<()> {
    use crate::frames::{closes, inspect_stream_end, End};
    let reverse = dir == 1;
    let protocol = kind.name();
    let number = wire.map(|_| counts.packets);
    let end = match wire {
        None => Some(End::Timeout),
        Some((packet, ..)) => closes(flow, packet).then_some(End::Ack(counts.packets)),
    };
    let stream = inspect_stream_end(flow, dir, protocol, end, rules.iter().enumerate());
    if let Some(view) = &stream {
        hits.extend(view.matches.iter().map(|&rank| (rank, None)));
    }
    // Alert limits apply in rule order, newest frame first within
    // one rule. Standalone frame logging retains parser order.
    hits.sort_unstable_by_key(|&(rank, index)| (rank, std::cmp::Reverse(index)));
    for (rank, index) in hits {
        if inspection.passed(rank) { break }
        let rule = &rules[rank];
        let Some(index) = index else {
            stream.as_ref().unwrap().alert(flow, number, rule, counts, output)?;
            continue
        };
        let (id, message) = &ready[index];
        if !inspection.publish(rule, rank, flow, reverse, None) { continue }
        if !inspection.matched(rule, rank, *id as usize + 1, flow, reverse, counts) { continue }
        if let Some((packet, wire, reassembled, replay)) = wire {
            if !rule.tags.is_empty() { replay.tags.borrow_mut().install(rule, flow, packet); }
            let action = flow.app_alerts.rate_action(rank, None).unwrap_or(rule.action);
            output.alert(super::Alert { datagram: None, timestamp_carry: flow.packet_carry,
                reject: None, pre_flow: None, packet_vars: None, time: wire.time,
                frame: wire.frame, link: wire.link, reassembled, packet, number: counts.packets,
                rule, blocked: counts.ips && action == crate::rules::Action::Drop,
                tracked: Some((flow, reverse)), dns: Some((*id, message)) })?;
        } else {
            output.dns_timeout(flow, rule, reverse, *id, message)?;
        }
    }
    if let Some(view) = stream {
        view.log_frame(flow, number, output)?;
    }
    Ok(())
}

impl Message {
    pub(super) fn log_frame(&self, flow: &Flow, reverse: bool, number: Option<u64>,
                            id: u64, output: &mut impl Sink) -> io::Result<()> {
        let limit = if flow.proto == crate::decode::Protocol::Udp { 256 } else { 4096 };
        let frame = Frame { kind: "pdu", id: self.frame, offset: self.offset,
            length: self.wire_len as u64, tx: Some(id + 1), bytes: &self.bytes[..self.bytes.len().min(limit)],
            // Completion describes the wire message, even when
            // only a prefix fits in the EVE preview.
            complete: self.bytes.len() == self.wire_len };
        output.application_frame(Event { flow, protocol: self.kind.name(), number, reverse, frame, rule: None })
    }
}
