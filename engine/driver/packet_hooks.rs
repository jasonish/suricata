//! Ordinary packet signatures can run before TCP and again during
//! normal detection. Preserve both deliveries. The first alert belongs
//! to the packet, so its metadata reflects the final packet state.
use super::{Action, Alert, Decision, Flow, Packet, Rule, Sink, Stats};
use crate::decoder_events::Wire;
use std::io;

#[derive(Default)]
pub(super) struct PacketHooks {
    alerts: Vec<(usize, bool)>,
    silent: u64,
    suppressed: u64,
    discarded: u64,
    pub(super) drop: Option<usize>,
    pub(super) pass_flow: bool,
}

impl PacketHooks {
    pub(super) fn clear(&mut self) {
        self.alerts.clear();
        self.silent = 0;
        self.suppressed = 0;
        self.discarded = 0;
        self.drop = None;
        self.pass_flow = false;
    }

    pub(super) fn before_stream<'a>(&mut self, rules: impl Iterator<Item = (usize, &'a Rule)>,
                                    packet: &Packet, flow: &mut Flow, reverse: bool,
                                    stats: &mut Stats, limit: usize) {
        let before = stats.suppressed;
        for (rank, rule) in rules {
            if !rule.matches_early_packet(packet, Some((flow, reverse))) { continue }
            let decision = rule.decide(Some((flow, reverse)), stats);
            if decision == Decision::Skip { continue }
            rule.vars.apply(&mut flow.vars);
            if rule.action == Action::Drop {
                self.drop.get_or_insert(rank);
                flow.record_reject(rule.reject);
            }
            if !rule.noalert && decision != Decision::Silent {
                if self.len() == limit {
                    self.discarded += 1;
                    stats.overflow += 1;
                } else {
                    stats.alerts += 1;
                    if rule.action == Action::Pass && !rule.explicit_alert {
                        self.silent += 1;
                        stats.silent_pass += 1;
                    } else {
                        self.alerts.push((rank, stats.ips && rule.action == Action::Drop));
                        flow.alerted = true;
                    }
                }
            }
            if rule.action == Action::Pass {
                self.pass_flow = rule.packet_flow_action(false);
                break
            }
        }
        self.suppressed = stats.suppressed - before;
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

    pub(super) fn emit(&self, rules: &[Rule], wire: Wire, packet: &Packet, reassembled: bool,
                      tracked: Option<(&Flow, bool)>, output: &mut impl Sink) -> io::Result<()> {
        for &(rank, blocked) in &self.alerts {
            let rule = &rules[rank];
            output.alert(Alert { datagram: None, timestamp_carry: wire.ingress.timestamp_carry,
                reject: rule.reject, pre_flow: None, packet_vars: None, time: wire.time, reassembled,
                frame: wire.frame, link: wire.link, packet, number: wire.number, rule, tracked,
                dns: None, blocked })?;
        }
        Ok(())
    }
}
