//! Ordinary packet signatures can run before flow lookup, before TCP
//! and again during normal detection. Each delivery is counted, but
//! alert metadata always reflects the final packet state.
use super::{Action, Alert, Decision, Flow, Packet, Rule, Sink, Stats};
use crate::decoder_events::Wire;
use std::io;

#[derive(Default)]
pub(super) struct PacketHooks {
    alerts: Vec<(usize, bool)>,
    silent: u64,
    last_pass: bool,
    blocked: bool,
    suppressed: u64,
    discarded: u64,
    // The drop logger selects its signature before thresholding.
    // Only an effective drop stops processing at the hook.
    pub(super) drop_candidate: Option<usize>,
    pub(super) drop: Option<usize>,
    pub(super) pass_flow: bool,
}

impl PacketHooks {
    pub(super) fn clear(&mut self) {
        self.alerts.clear();
        self.silent = 0;
        self.last_pass = false;
        self.blocked = false;
        self.suppressed = 0;
        self.discarded = 0;
        self.drop_candidate = None;
        self.drop = None;
        self.pass_flow = false;
    }

    pub(super) fn inspect<'a>(&mut self, rules: impl Iterator<Item = (usize, &'a Rule)>,
                              packet: &Packet, mut tracked: Option<(&mut Flow, bool)>,
                              time: chrono::DateTime<chrono::Utc>, stats: &mut Stats, limit: usize) {
        self.recount(stats);
        let before = stats.suppressed;
        for (rank, rule) in rules {
            let state = tracked.as_ref().map(|(flow, reverse)| (&**flow, *reverse));
            // Host and IP-pair conditions use the wire addresses even
            // before flow lookup. Apply writes before thresholding so
            // later rules and inspection stages see the updated bits.
            if !rule.matches_early_packet(packet, state) ||
                    !rule.packet_hosts(packet, time.timestamp_micros()) { continue }
            if rule.action == Action::Drop { self.drop_candidate.get_or_insert(rank); }
            let decision = match state {
                Some(_) => rule.decide(state, stats),
                None => rule.decide_untracked(packet, time, stats),
            };
            if decision == Decision::Skip { continue }
            if let Some((flow, _)) = &mut tracked {
                rule.vars.apply(&mut flow.vars);
                flow.record_reject(rule.reject);
            }
            if rule.action == Action::Drop {
                self.drop.get_or_insert(rank);
                self.blocked = stats.ips;
            }
            if !rule.noalert && decision != Decision::Silent {
                if self.len() == limit {
                    self.discarded += 1;
                    stats.overflow += 1;
                } else {
                    stats.alerts += 1;
                    self.last_pass = rule.action == Action::Pass;
                    if rule.action == Action::Pass && !rule.explicit_alert {
                        self.silent += 1;
                        stats.silent_pass += 1;
                    } else {
                        self.alerts.push((rank, stats.ips && rule.action == Action::Drop));
                        if let Some((flow, _)) = &mut tracked { flow.alerted = true; }
                    }
                }
            }
            if rule.action == Action::Pass {
                self.pass_flow |= tracked.is_some() && rule.packet_flow_action(false);
                if decision != Decision::Silent { break }
            }
        }
        self.suppressed += stats.suppressed - before;
    }

    pub(super) fn len(&self) -> usize {
        self.alerts.len() + self.silent as usize
    }

    // Each detection pass counts the alerts already on the packet.
    // Only the first pass adds them to the output.
    pub(super) fn recount(&self, stats: &mut Stats) {
        stats.alerts += self.len() as u64;
        stats.silent_pass += self.len() as u64;
        stats.suppressed += self.suppressed;
        stats.overflow += self.discarded;
    }

    // The last queued alert, including a silent pass, determines the
    // pass verdict for every alert. A previous flow pass does not.
    pub(super) fn finalize(&mut self, queue: &super::AlertQueue, pass: Option<usize>, blocked: bool) {
        self.blocked |= blocked;
        if pass.is_some() || !queue.items.is_empty() { self.last_pass = pass.is_some(); }
    }

    pub(super) fn emit(&self, rules: &[Rule], wire: Wire, packet: &Packet, reassembled: bool,
                      tracked: Option<(&Flow, bool)>, output: &mut impl Sink) -> io::Result<()> {
        let verdict = if self.blocked || tracked.is_some_and(|(flow, _)| flow.action == Some(Action::Drop)) {
            Action::Drop
        } else if self.last_pass { Action::Pass } else { Action::Alert };
        for &(rank, blocked) in &self.alerts {
            let rule = &rules[rank];
            output.alert(Alert { interface: wire.interface, datagram: None, timestamp_carry: wire.ingress.timestamp_carry,
                reject: rule.reject, pre_flow: None, packet_verdict: Some(verdict),
                packet_vars: None, time: wire.time, reassembled,
                frame: wire.frame, link: wire.link, packet, number: wire.number, rule, tracked,
                dns: None, blocked })?;
        }
        Ok(())
    }
}
