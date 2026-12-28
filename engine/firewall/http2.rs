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
    auto: bool,
}

fn transaction_protocol(doh2: bool, global: bool) -> Protocol {
    match (doh2, global) {
        (false, true) => Protocol::H2Global, (true, true) => Protocol::DohGlobal,
        (false, false) => Protocol::H2Stream, (true, false) => Protocol::DohStream,
    }
}

enum Outcome {
    Continue,
    PacketDefault,
    MissingPolicy { stop: bool },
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
        let mut missing_policy = None;
        for (_, tx) in state.transactions.range_mut(start..) {
            if !tx.policy_ready(dir) { continue }
            let last = last == Some(tx.id);
            let protocol = transaction_protocol(state.doh2, tx.stream == 0);
            match self.h2_transaction(flow, tx, protocol, dir, last, &mut queue) {
                Outcome::Continue => {}
                Outcome::PacketDefault => packet_default = last,
                Outcome::MissingPolicy { stop } => {
                    missing_policy = Some(tx.id);
                    if stop { break }
                }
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
        let drop = missing_policy.is_some() || queue.iter().any(|(_, d)| d.policy.block) ||
            packet_default && self.packet.block;
        for (_, decision) in queue {
            if decision.apply_verdict(flow, packet, reverse, counts, output, drop)? { return Ok(true) }
            if flow.firewall.accepted || decision.policy.scope == Scope::Tx { return Ok(false) }
        }
        if let Some(id) = missing_policy {
            let policy = super::Policy::parse("drop:flow", false).unwrap();
            return Decision { applied: false, policy: &policy, rule: &self.app_alert, message: None,
                imap: None, hook: String::new(), tx: Some(id), default: true }
                .apply(flow, packet, reverse, counts, output)
        }
        if packet_default && !flow.firewall.stream_end {
            let default = Decision { applied: false, policy: &self.packet, rule: &self.packet_alert,
                message: None, imap: None, hook: "packet:filter".into(), tx: None, default: true };
            return default.apply(flow, packet, reverse, counts, output);
        }
        Ok(false)
    }

    fn h2_transaction<'a>(&'a self, flow: &mut Flow, tx: &mut Transaction, protocol: Protocol,
                          dir: usize, last: bool, queue: &mut Vec<(usize, Decision<'a>)>) -> Outcome {
        let states = protocol.names(dir);
        let progress = tx.sides[dir].progress;
        let start = tx.next[dir];
        if start > progress { return Outcome::Continue }
        let complete = progress + 1 == states.len();
        let doh2 = matches!(protocol, Protocol::DohStream | Protocol::DohGlobal);
        let mut candidates = Vec::new();
        let mut resume = start;
        let mut covered = [None; super::H2_STREAM[0].len()];
        for (rank, &id) in self.h2_order.iter().enumerate() {
            let entry = &self.entries[id];
            let Hook::App { protocol: proto, dir: side, index: level, prior } = entry.hook else { continue };
            let global = matches!(proto, Protocol::H2Global | Protocol::DohGlobal);
            let cross = global != (tx.stream == 0);
            if dir != side { continue }
            // A DoH2 rule can inspect an outer HTTP field before
            // the DNS message is available. Only the DNS engines
            // and the plain DoH2 hook use the inner transaction.
            let inner = matches!(proto, Protocol::DohStream | Protocol::DohGlobal);
            let field = inner && entry.rule.h2_outer_buffer();
            let stage = if cross {
                let Some(stage) = entry.rule.h2_shared_stage(states.len() - 1) else { continue };
                stage
            } else { level };
            let inner_ready = !inner || doh2 && tx.sides[dir].dns.is_some();
            if !inner_ready && !field { continue }
            let auto = prior && !cross && inner_ready;
            // A failed auto-accept uses the default at the declared
            // hook. Keep its name even when an address test rejects
            // the rule before we inspect any content.
            if auto {
                for hook in &mut covered[..=level] {
                    if hook.is_none() { *hook = Some(level); }
                }
            }
            if !entry.rule.header.flow_matches(flow, dir != 0) { continue }
            // An auto-accept hook has prefilters on the preceding
            // stages. A partially inspected rule resumes from stored
            // state even after the prefilter advanced past it.
            let early = prior && level != 0 && !entry.rule.has_app_test();
            let stored = tx.policy_started.contains(&rank);
            let end = if early { level - 1 } else { stage };
            if !stored && (end < start || !auto && stage > progress) { continue }
            if (!inner || field) && (early || stage < progress) {
                // Inner DNS progress never advances the outer stream.
                resume = resume.max((end + 1).min(progress));
            }
            if !prior && !stored && entry.rule.h2_pattern(tx, dir) == Some(false) {
                continue
            }
            candidates.push(Candidate { entry, rank, protocol: proto, level, prior, auto });
        }

        // Accepted traffic can complete inspection without applying
        // the same action again.
        if flow.firewall.accepted || tx.policy_accepted {
            if !candidates.is_empty() { tx.next[dir] = if complete { states.len() } else { resume }; }
            return Outcome::Continue
        }

        // A default verdict on the final transaction returns before
        // marking it inspected. Revisit it on the next parser update.
        tx.next[dir] = if last && candidates.is_empty() { start } else if complete { states.len() } else { resume };
        let mut previous = candidates.iter().find(|c| c.level < start && tx.policy_matched.contains(&c.rank))
            .map(|c| c.level);
        for candidate in &candidates {
            if candidate.prior && candidate.level >= states.len() {
                return Outcome::MissingPolicy { stop: true }
            }
            if candidate.prior && candidate.level > progress && !tx.policy_started.contains(&candidate.rank) {
                tx.policy_started.push(candidate.rank);
            }
        }
        let mut default_protocol = candidates.first().map_or(protocol, |c|
            transaction_protocol(matches!(c.protocol, Protocol::DohGlobal | Protocol::DohStream), tx.stream == 0));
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
                if (!rule.h2_file_properties() || tx.sides[dir].file_closed()) &&
                        rule.matches_h2(flow, tx, dir, doh2) && rule.application_hosts(flow, dir != 0) {
                    let active = tx.policy_started.contains(&candidate.rank);
                    if active || rule.has_app_test() && (!candidate.auto || index == 0) &&
                            (candidate.prior || progress == index || rule.h2_pattern(tx, dir).is_none()) {
                        if !active { tx.policy_started.push(candidate.rank); }
                        tx.policy_matched.push(candidate.rank);
                    }
                    matched = Some(candidate);
                    break
                }
                if candidate.auto && rule.has_app_test() && !tx.policy_started.contains(&candidate.rank) {
                    tx.policy_started.push(candidate.rank);
                }
                prior |= candidate.auto;
                pending |= candidate.auto && index != 0 && rule.h2_outer_buffer() && !complete &&
                    (progress == index || rule.h2_header_names());
            }
            if matched.is_none() {
                if pending {
                    tx.next[dir] = resume.min(index);
                    return Outcome::Continue
                }
                if candidates.iter().any(|c| c.prior && c.level > index) { continue }
                if let Some(level) = previous {
                    return if level != progress { Outcome::PacketDefault } else { Outcome::Continue }
                }
                if prior && index != 0 {
                    for c in candidates.iter().filter(|c| c.prior && c.level == index) {
                        if tx.policy_started.contains(&c.rank) { tx.policy_matched.push(c.rank); }
                    }
                }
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
            if policy.block || policy.scope != Scope::Hook { return Outcome::Continue }
            if let Some(c) = matched.filter(|_| progress > index) {
                // An inner match also skips an outer candidate at this
                // stage. A sibling with an unmatched address is still
                // on the same protocol's prefilter list.
                let mixed = candidates.iter().any(|other| other.rank > c.rank && other.level == index);
                if !candidates.iter().any(|other| other.level > index) &&
                        (mixed || self.skips_defaults(self.h2_order[c.rank], progress)) {
                    return Outcome::PacketDefault
                }
            }
        }
        // A stream rule on a shared list can prefilter a global
        // transaction. A default sweep stops at the last packet
        // verdict, otherwise an unregistered hook fails closed.
        if !last && candidates.iter().any(|c| c.level >= states.len()) {
            return Outcome::MissingPolicy { stop: false }
        }
        Outcome::Continue
    }
}
