//! Transaction scheduling for stream parsers. A passive ACK can advance
//! the opposite stream. Its new transactions are visible on this packet,
//! but cleanup of a direction waits for an update in that direction.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Updates {
    pending: [bool; 2],
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Delivery {
    pub active: bool,
    pub cleanup: bool,
}

impl Delivery {
    pub(crate) const EOF: Self = Self { active: true, cleanup: true };
}

impl Updates {
    pub(crate) fn pending(&self, dir: usize) -> bool { self.pending[dir] }

    pub(crate) fn packet(&mut self, dir: usize, parsed: Option<usize>) -> Delivery {
        let queued = std::mem::take(&mut self.pending[dir]);
        if parsed == Some(1 - dir) {
            // The parsed side is ready. The sender gets another inspection
            // on its next packet, even if that packet carries no new ACK.
            self.pending = [true; 2];
        }
        Delivery { active: queued || parsed.is_some(), cleanup: queued || parsed == Some(dir) }
    }
}

// A successful transaction-bit condition completes its inspection
// list. A writer without a read can run again at the same hook. Keep
// both the names and completed readers until this transaction retires.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Bits(std::cell::RefCell<Option<Box<BitState>>>);

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct BitState {
    log_disabled: bool,
    names: std::collections::BTreeSet<String>,
    readers: std::collections::BTreeSet<(u32, u32)>,
}

impl Bits {
    pub(crate) fn allows(&self, rule: &crate::rules::Rule) -> bool {
        rule.tx_required.is_empty() || self.0.borrow().as_ref().is_some_and(|state|
            !state.readers.contains(&(rule.gid, rule.sid)) &&
            rule.tx_required.iter().all(|name| state.names.contains(name)))
    }

    // Logging policy shares the transaction lifetime with the bit names.
    // Record it at match time, including for a silent config action. Only
    // the transaction logger consults it. Files and alerts are independent.
    pub(crate) fn log_enabled(&self) -> bool {
        !self.0.borrow().as_ref().is_some_and(|state| state.log_disabled)
    }

    pub(crate) fn disable_log(&self) {
        self.0.borrow_mut().get_or_insert_with(Default::default).log_disabled = true;
    }

    pub(crate) fn record(&self, rule: &crate::rules::Rule) {
        if !rule.disables_tx_log() && rule.tx_set.is_empty() && rule.tx_required.is_empty() { return }
        let mut inner = self.0.borrow_mut();
        let state = inner.get_or_insert_with(Default::default);
        state.log_disabled |= rule.disables_tx_log();
        state.names.extend(rule.tx_set.iter().cloned());
        if !rule.tx_required.is_empty() { state.readers.insert((rule.gid, rule.sid)); }
    }
}

/// A single transaction shared by both directions. Parser updates and
/// packet delivery can occur on different sides of a passive connection.
#[derive(Default)]
pub(crate) struct Session {
    updates: Updates,
    clean: [bool; 2],
    parsed: Option<usize>,
}

impl Session {
    pub(crate) fn parsed(&mut self, side: usize) {
        self.parsed = Some(side);
        self.clean[side] = false;
    }

    pub(crate) fn parsed_side(&self) -> Option<usize> { self.parsed }

    pub(crate) fn deliver(&mut self, dir: usize) -> bool {
        let delivery = self.updates.packet(dir, self.parsed.take());
        let inspect = !self.clean[dir] && delivery.active;
        self.clean[dir] |= delivery.cleanup;
        inspect
    }
}

/// An unfinished direction can be revisited after a parser update. Once its
/// completion hook has been visited, later ACKs must not repeat it.
#[derive(Default, Debug, Clone, Copy)]
pub(crate) struct Transaction {
    clean: [bool; 2],
    done: [bool; 2],
}

impl Transaction {
    pub(crate) fn update(&mut self) { self.clean = [false; 2]; }

    pub(crate) fn visit(&mut self, dir: usize, complete: bool, wire: Option<Delivery>) -> bool {
        let delivery = wire.unwrap_or(Delivery::EOF);
        if !delivery.active || self.done[dir] || (wire.is_some() && self.clean[dir] && !complete) {
            return false
        }
        self.done[dir] = complete;
        self.clean[dir] |= delivery.cleanup;
        true
    }

    pub(crate) fn finished(&self) -> bool { self.done == [true; 2] }
}

/// Some parsers release their transactions before packet inspection
/// finishes. Keep at most packet-alert-max ranks and remember which
/// signatures have records to discard when a later pass displaces them.
#[derive(Default)]
pub(crate) struct Rendered {
    pub ranks: Vec<usize>,
    pub displaced: std::collections::BTreeSet<usize>,
}

impl Rendered {
    fn insert(&mut self, rank: usize, limit: usize, counts: &mut crate::driver::Stats) -> bool {
        let pos = self.ranks.partition_point(|&prior| prior <= rank);
        if self.ranks.len() == limit {
            counts.overflow += 1;
            if pos == limit { return false }
            self.displaced.insert(self.ranks.pop().unwrap());
        } else {
            counts.alerts += 1;
        }
        self.ranks.insert(pos, rank);
        true
    }
}

// These decisions do not necessarily have an EVE record to rank in
// the visible queue. Keep them on the same packet as its rate changes.
enum Effect {
    Rate(usize, Option<usize>, crate::rules::Action),
    Suppressed(usize),
    SilentPass(usize),
}

/// Frame and transaction inspection can finish in different orders.
/// Merge their wire matches before logging. EOF has separate synthetic
/// packets for the two directions. Rule side effects precede selection.
#[derive(Default)]
pub(crate) struct Alerts {
    used: [u8; 2],
    wire: bool,
    pub(crate) rendered: Option<Box<Rendered>>,
    pub(crate) overflow: u64,
    // Rate filters change the action on a match without modifying the
    // shared signature. Deferred HTTP records also need the transaction.
    effects: Vec<Effect>,
}

impl Alerts {
    pub(crate) fn wire(&self) -> bool { self.wire }

    pub(crate) fn reset(&mut self) {
        self.wire = true;
        self.used = [0; 2];
        self.rendered = None;
        self.overflow = 0;
        self.effects.clear();
    }

    pub(crate) fn rate(&mut self, rank: usize, tx: Option<usize>, action: crate::rules::Action) {
        self.effects.push(Effect::Rate(rank, tx, action));
    }

    fn rates(&self) -> impl DoubleEndedIterator<Item = (usize, Option<usize>, crate::rules::Action)> + '_ {
        self.effects.iter().filter_map(|e| match *e {
            Effect::Rate(i, tx, action) => Some((i, tx, action)),
            _ => None,
        })
    }

    pub(crate) fn suppressed(&mut self, rank: usize) {
        if self.wire { self.effects.push(Effect::Suppressed(rank)); }
    }

    pub(crate) fn silent_pass(&mut self, rank: usize, counts: &mut crate::driver::Stats) {
        counts.alerts += 1;
        counts.silent_pass += 1;
        if self.wire { self.effects.push(Effect::SilentPass(rank)); }
    }

    // A frame, stream or transaction can finish before an earlier pass.
    // Only the first accepted pass consumes a slot. Later matches still
    // publish their variables but never reach suppression accounting.
    pub(crate) fn finish_pass(&self, rank: usize, counts: &mut crate::driver::Stats) {
        let mut accepted = false;
        for effect in &self.effects {
            match *effect {
                Effect::Suppressed(i) if i > rank => counts.suppressed -= 1,
                Effect::SilentPass(i) if i == rank && !accepted => accepted = true,
                Effect::SilentPass(_) => {
                    counts.alerts -= 1;
                    counts.silent_pass -= 1;
                }
                _ => {}
            }
        }
    }

    pub(crate) fn rate_action(&self, rank: usize, tx: Option<usize>) -> Option<crate::rules::Action> {
        self.rates().rev().find(|(i, id, _)| rank == *i && tx == *id).map(|v| v.2)
    }

    pub(crate) fn rate_verdict(&self, ips: bool) -> Option<crate::rules::Action> {
        use crate::rules::Action;
        self.rates().map(|v| v.2).find(|action|
            *action == Action::Pass || ips && *action == Action::Drop)
    }

    pub(crate) fn rate_drop(&self, rank: usize) -> bool {
        self.rates().any(|(i, _, action)| i == rank && action == crate::rules::Action::Drop)
    }

    // A protocol change can merge frame and transaction matches
    // for one synthetic direction, without enabling wire predicates.
    pub(crate) fn rank_flush(&mut self) {
        self.rendered = Some(Default::default());
    }

    pub(crate) fn render(&mut self, rank: usize, reverse: bool, limit: u8,
                         counts: &mut crate::driver::Stats) -> bool {
        if !self.wire && self.rendered.is_none() { return self.record(reverse, limit, counts) }
        let queue = self.rendered.get_or_insert_with(Default::default);
        let before = counts.overflow;
        let accepted = queue.insert(rank, limit.into(), counts);
        self.overflow += counts.overflow - before;
        accepted
    }

    pub(crate) fn defer(&mut self, rank: usize) {
        if let Some(queue) = &mut self.rendered {
            let index = queue.ranks.binary_search(&rank).expect("just rendered");
            queue.ranks.remove(index);
        }
    }

    fn record(&mut self, reverse: bool, limit: u8, counts: &mut crate::driver::Stats) -> bool {
        let used = &mut self.used[usize::from(reverse)];
        if *used >= limit {
            counts.overflow += 1;
            return false
        }
        *used += 1;
        counts.alerts += 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logging_policy_belongs_to_the_matched_transaction() {
        let rule = |text| crate::rules::Rule::compile(text, &Default::default()).unwrap();
        let silent = rule("config mqtt any any -> any any (mqtt.type:CONNECT; config:logging disable, type tx, scope tx; sid:1;)");
        let ordinary = rule("alert mqtt any any -> any any (mqtt.type:CONNECT; sid:2;)");
        let alert = rule("alert mqtt any any -> any any (mqtt.type:CONNECT; config:logging disable, type tx, scope tx; sid:3;)");
        let first = Bits::default();
        let second = Bits::default();
        assert!(silent.noalert && !alert.noalert);
        first.record(&silent);
        first.record(&ordinary);
        assert!(!first.log_enabled());
        assert!(first.allows(&ordinary));
        second.record(&ordinary);
        assert!(second.log_enabled());
        second.record(&alert);
        assert!(!second.log_enabled());
    }

    #[test]
    fn passive_delivery_and_cleanup_are_directional() {
        let mut updates = Updates::default();
        let ack = updates.packet(1, Some(0));
        assert!(ack.active && !ack.cleanup);
        assert!(updates.packet(1, None).cleanup);
        assert!(!updates.packet(1, None).active);
        assert!(updates.packet(0, None).cleanup);
        assert!(!updates.packet(0, None).active);
    }

    #[test]
    fn completed_hook_is_not_repeated_at_eof() {
        let mut tx = Transaction::default();
        assert!(!tx.visit(0, true, Some(Delivery::default())));
        assert!(tx.visit(0, false, Some(Delivery::EOF)));
        assert!(!tx.visit(0, false, Some(Delivery::EOF)));
        tx.update();
        assert!(tx.visit(0, true, Some(Delivery::EOF)));
        tx.update();
        assert!(!tx.visit(0, true, None));
        assert!(!tx.finished());
        assert!(tx.visit(1, true, None));
        assert!(tx.finished());
    }

    #[test]
    fn session_waits_for_direction_after_passive_parse() {
        let mut session = Session::default();
        session.parsed(0);
        assert!(session.deliver(1));
        assert!(session.deliver(0));
        assert!(!session.deliver(0));
        assert!(session.deliver(1));
        assert!(!session.deliver(1));
        session.parsed(1);
        assert!(session.deliver(1));
        assert!(!session.deliver(0));
    }

    #[test]
    fn earlier_pass_retires_only_later_packet_counts() {
        let mut packet = Alerts::default();
        let mut counts = crate::driver::Stats::default();
        // Separate synthetic delivery and the previous wire packet.
        packet.silent_pass(9, &mut counts);
        packet.reset();
        packet.silent_pass(7, &mut counts);
        packet.reset();
        packet.silent_pass(6, &mut counts);
        packet.rate(5, Some(1), crate::rules::Action::Drop);
        for rank in [8, 2, 9] {
            counts.suppressed += 1;
            packet.suppressed(rank);
        }
        packet.silent_pass(4, &mut counts);
        packet.silent_pass(4, &mut counts);
        packet.finish_pass(4, &mut counts);
        assert_eq!((counts.alerts, counts.silent_pass, counts.suppressed), (3, 3, 1));
        assert_eq!(packet.rate_action(5, Some(1)), Some(crate::rules::Action::Drop));
        packet.reset();
        packet.silent_pass(6, &mut counts);
        packet.finish_pass(3, &mut counts);
        assert_eq!((counts.alerts, counts.silent_pass, counts.suppressed), (3, 3, 1));
        assert!(packet.rate_action(5, Some(1)).is_none());
    }

    #[test]
    fn frame_pass_can_displace_transaction_matches_on_the_wire() {
        let mut packet = Alerts::default();
        let mut counts = crate::driver::Stats::default();
        packet.reset();
        for rank in [7, 7, 8, 5, 6, 1] {
            assert_eq!(packet.render(rank, rank % 2 == 0, 2, &mut counts), rank != 8);
            assert!(packet.rendered.as_ref().unwrap().ranks.len() <= 2);
        }
        let queue = packet.rendered.as_ref().unwrap();
        assert_eq!(queue.ranks, [1, 5]);
        assert_eq!(queue.displaced.iter().copied().collect::<Vec<_>>(), [6, 7]);
        assert_eq!((counts.alerts, counts.overflow, packet.overflow), (2, 4, 4));
        packet.reset();
        assert!(packet.rendered.is_none());
        assert_eq!(packet.overflow, 0);
    }

    #[test]
    fn pseudo_packet_limits_and_overflow_are_directional() {
        let mut counts = crate::driver::Stats::default();
        let mut packet = Alerts::default();
        assert!(packet.record(true, 1, &mut counts));
        assert!(!packet.record(true, 1, &mut counts));
        assert!(packet.record(false, 1, &mut counts));
        assert_eq!((counts.alerts, counts.overflow), (2, 1));
        let mut next = Alerts::default();
        for _ in 0..u8::MAX { assert!(next.record(false, u8::MAX, &mut counts)); }
        assert!(!next.record(false, u8::MAX, &mut counts));
        assert_eq!((counts.alerts, counts.overflow), (257, 2));
    }

    #[test]
    fn inline_delivery_is_consumed_on_its_own_packet() {
        let mut updates = Updates::default();
        let packet = updates.packet(0, Some(0));
        assert!(packet.active && packet.cleanup);
        assert!(!updates.packet(0, None).active);
        assert!(!updates.packet(1, None).active);
    }
}
