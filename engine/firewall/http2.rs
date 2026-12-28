//! The connection and each multiplexed stream advance independently.
//! DNS hooks share a stream with the outer HTTP/2 hooks.
use super::{Decision, Entry, Firewall, Hook, Protocol, Scope, order_transactions};
use crate::decode::Packet;
use crate::driver::{Sink, Stats};
use crate::flow::Flow;
use crate::http2::Transaction;
use std::io;

#[derive(Clone, Copy)]
struct Candidate<'a> {
    entry: &'a Entry,
    rank: usize,
    protocol: Protocol,
    level: usize,
    prior: bool,
}

impl Firewall {
    pub(super) fn http2(&self, flow: &mut Flow, packet: &Packet, reverse: bool,
                        counts: &mut Stats, output: &mut impl Sink) -> io::Result<bool> {
        let eof = flow.state() == "closed" && packet.header.get(13).is_some_and(|flags| flags & 0x11 == 0x10);
        if packet.payload.is_empty() && !eof { return Ok(false) }
        let dir = usize::from(reverse);
        let mut state = flow.http2.take().unwrap();
        let last = state.transactions.keys().next_back().copied();
        let start = state.policy_cursor[dir];
        state.advance_policy(dir);
        let mut queue = Vec::new();
        let mut packet_default = false;
        for (_, tx) in state.transactions.range_mut(start..) {
            if !tx.policy_ready(dir) { continue }
            let last = last == Some(tx.id);
            let protocol = match (state.doh2, tx.stream == 0) {
                (false, true) => Protocol::H2Global, (true, true) => Protocol::DohGlobal,
                (false, false) => Protocol::H2Stream, (true, false) => Protocol::DohStream,
            };
            if self.h2_transaction(flow, tx, protocol, dir, last, &mut queue) && last {
                packet_default = true;
            }
            if queue.last().is_some_and(|d| d.1.default && d.1.policy.block) { break }
        }
        // Loggers need the transaction again to attach its progress
        // and DNS fields to the winning alerts.
        flow.http2 = Some(state);
        if let Some(drop) = queue.last().filter(|d| d.1.default && d.1.policy.block) {
            return drop.1.apply(flow, packet, reverse, counts, output)
        }
        order_transactions(&mut queue, last.filter(|_| !packet_default));
        let drop = queue.iter().any(|(_, d)| d.policy.block) || packet_default && self.packet.block;
        for (_, decision) in queue {
            if decision.apply_verdict(flow, packet, reverse, counts, output, drop)? { return Ok(true) }
            if flow.firewall.accepted || decision.policy.scope == Scope::Tx { return Ok(false) }
        }
        if packet_default && !flow.firewall.stream_end {
            let default = Decision { applied: false, policy: &self.packet, rule: &self.packet_alert,
                message: None, imap: None, hook: "packet:filter".into(), tx: None, default: true };
            return default.apply(flow, packet, reverse, counts, output);
        }
        Ok(false)
    }

    // True when the last matched hook did not deliver a packet verdict.
    fn h2_transaction<'a>(&'a self, flow: &mut Flow, tx: &mut Transaction, protocol: Protocol,
                          dir: usize, last: bool, queue: &mut Vec<(usize, Decision<'a>)>) -> bool {
        let states = protocol.names(dir);
        let progress = tx.sides[dir].progress;
        let start = tx.next[dir];
        if start > progress { return false }
        let complete = progress + 1 == states.len();
        let doh2 = matches!(protocol, Protocol::DohStream | Protocol::DohGlobal);
        let mut candidates = Vec::new();
        let mut resume = start;
        let mut covered = [None; super::H2_STREAM[0].len()];
        for (rank, &id) in self.h2_order.iter().enumerate() {
            let entry = &self.entries[id];
            let Hook::App { protocol: proto, dir: side, index: level, prior } = entry.hook else { continue };
            let outer = matches!((protocol, proto), (Protocol::DohStream, Protocol::H2Stream) |
                (Protocol::DohGlobal, Protocol::H2Global));
            if (proto != protocol && !outer) || dir != side { continue }
            if proto == Protocol::DohGlobal || proto == Protocol::DohStream && tx.sides[dir].dns.is_none() { continue }
            // A failed auto-accept uses the default at the declared
            // hook. Keep its name even when an address test rejects
            // the rule before we inspect any content.
            if prior {
                for hook in &mut covered[..=level] {
                    if hook.is_none() { *hook = Some(level); }
                }
            }
            if !entry.rule.header.flow_matches(flow, dir != 0) { continue }
            // An auto-accept hook has prefilters on the preceding
            // stages. A partially inspected rule resumes from stored
            // state even after the prefilter advanced past it.
            let early = prior && level != 0 && !entry.rule.has_app_test();
            let end = if early { level - 1 } else { level };
            if !tx.policy_started.contains(&rank) && (end < start || !prior && level > progress) { continue }
            if (outer || protocol != Protocol::DohStream) && (early || level < progress) {
                // Inner DNS progress never advances the outer stream.
                resume = resume.max((end + 1).min(progress));
            }
            candidates.push(Candidate { entry, rank, protocol: proto, level, prior });
        }

        // Accepted traffic can complete inspection without applying
        // the same action again.
        if flow.firewall.accepted || tx.policy_accepted {
            if !candidates.is_empty() { tx.next[dir] = if complete { states.len() } else { resume }; }
            return false
        }

        // A default verdict on the final transaction returns before
        // marking it inspected. Revisit it on the next parser update.
        tx.next[dir] = if complete && (!last || !candidates.is_empty()) { states.len() } else { resume };
        let mut previous = None;
        for candidate in &candidates {
            if candidate.prior && candidate.level > progress && !tx.policy_started.contains(&candidate.rank) {
                tx.policy_started.push(candidate.rank);
            }
        }
        let mut default_protocol = candidates.first().map_or(protocol, |c| c.protocol);
        for (index, &fallback) in covered.iter().enumerate().take(progress + 1).skip(start) {
            let mut pending = false;
            let mut matched = None;
            let mut prior = false;
            for &candidate in &candidates {
                if candidate.level != index { continue }
                // A higher priority inner auto-accept covers all
                // earlier outer stages until its own hook is reached.
                if candidate.protocol != protocol && candidates.iter().any(|other|
                        other.protocol == protocol && other.prior && other.level > index &&
                        !other.entry.rule.has_app_test()) { continue }
                if tx.policy_matched.contains(&candidate.rank) {
                    previous = Some(index);
                    continue
                }
                let rule = &candidate.entry.rule;
                if rule.matches_h2(flow, tx, dir, doh2) {
                    if candidate.prior && tx.policy_started.contains(&candidate.rank) {
                        tx.policy_matched.push(candidate.rank);
                    }
                    matched = Some(candidate);
                    break
                }
                prior |= candidate.prior;
                pending |= rule.has_app_test() && index + 1 < states.len() &&
                    (progress == index || index < 2 && progress == 3);
            }
            if matched.is_none() {
                if pending {
                    tx.next[dir] = resume.min(index);
                    return false
                }
                if candidates.iter().any(|c| c.prior && c.level > index) { continue }
                if let Some(level) = previous { return level != progress }
                if prior { default_protocol = protocol; }
            }
            if let Some(c) = matched { default_protocol = c.protocol; }
            let level = if matched.is_some() { index } else { fallback.unwrap_or(index) };
            let hook = format!("{}:{}", default_protocol.name(), states[level]);
            let (rank, policy, rule) = matched.map_or((usize::MAX, &self.defaults[&hook], &self.app_alert),
                |c| (c.rank + 1, &c.entry.policy, &c.entry.rule));
            tx.policy_accepted = policy.scope == Scope::Tx;
            rule.vars.apply(&mut flow.vars);
            tx.bits.extend(rule.tx_set.iter().cloned());
            queue.push((rank, Decision { applied: true, policy, rule, message: None, imap: None,
                hook, tx: Some(tx.id), default: matched.is_none() }));
            if policy.block || policy.scope != Scope::Hook { return false }
            if let Some(c) = matched.filter(|_| progress > index) {
                // Only the final candidate at a hook can sweep later
                // defaults. A match skips its remaining siblings.
                if candidates.iter().any(|other| other.rank > c.rank && other.level == index) &&
                        !candidates.iter().any(|other| other.level > index) {
                    return true
                }
            }
        }
        false
    }
}
