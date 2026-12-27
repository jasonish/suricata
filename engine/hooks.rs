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
    names: std::collections::BTreeSet<String>,
    readers: std::collections::BTreeSet<(u32, u32)>,
}

impl Bits {
    pub(crate) fn allows(&self, rule: &crate::rules::Rule) -> bool {
        rule.tx_required.is_empty() || self.0.borrow().as_ref().is_some_and(|state|
            !state.readers.contains(&(rule.gid, rule.sid)) &&
            rule.tx_required.iter().all(|name| state.names.contains(name)))
    }

    pub(crate) fn record(&self, rule: &crate::rules::Rule) {
        if rule.tx_set.is_empty() && rule.tx_required.is_empty() { return }
        let mut inner = self.0.borrow_mut();
        let state = inner.get_or_insert_with(Default::default);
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

/// Dedicated transaction loggers emit in rule order. Track slots on the
/// current packet, including separate pseudo packets for the two EOF
/// directions. Rule actions and side effects run before this check.
#[derive(Default)]
pub(crate) struct Alerts {
    used: [u8; 2],
    // Some application loggers borrow a transaction that the parser
    // retires before packet rules run. Keep its rank, not the transaction.
    pub(crate) rendered: Vec<usize>,
    // Rate filters change the action on a match without modifying the
    // shared signature. Deferred HTTP records also need the transaction.
    rates: Vec<(usize, Option<usize>, crate::rules::Action)>,
}

impl Alerts {
    pub(crate) fn reset(&mut self) {
        self.used = [0; 2];
        self.rendered.clear();
        self.rates.clear();
    }

    pub(crate) fn rate(&mut self, rank: usize, tx: Option<usize>, action: crate::rules::Action) {
        self.rates.push((rank, tx, action));
    }

    pub(crate) fn rate_action(&self, rank: usize, tx: Option<usize>) -> Option<crate::rules::Action> {
        self.rates.iter().rev().find(|(i, id, _)| rank == *i && tx == *id).map(|v| v.2)
    }

    pub(crate) fn rate_verdict(&self, ips: bool) -> Option<crate::rules::Action> {
        use crate::rules::Action;
        self.rates.iter().map(|v| v.2).find(|action|
            *action == Action::Pass || ips && *action == Action::Drop)
    }

    pub(crate) fn rate_drop(&self, rank: usize) -> bool {
        self.rates.iter().any(|&(i, _, action)| i == rank && action == crate::rules::Action::Drop)
    }

    pub(crate) fn record(&mut self, reverse: bool, limit: u8, counts: &mut crate::driver::Stats) -> bool {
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
