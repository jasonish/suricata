//! Keep plain IPv4 datagrams in a smaller record between deliveries.
//! Promote on lookup so the packet, rule and output paths always see a
//! normal flow. A flow with parser, variable or firewall state stays live
//! in the full table. The compact key sorts in the same order as Key.
use super::*;
use std::net::Ipv4Addr;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct Pair([(Ipv4Addr, u16); 2]);

impl Pair {
    fn from_key(key: &Key) -> Option<Self> {
        if key.proto != Protocol::Udp || key.context != KeyContext::default() ||
                key.identifier.is_some() || key.spi.is_some() { return None }
        let [(IpAddr::V4(a), first), (IpAddr::V4(b), second)] = key.endpoints else { return None };
        Some(Self([(a, first), (b, second)]))
    }

    pub(super) fn key(self) -> Key {
        Key {
            context: KeyContext::default(), proto: Protocol::Udp,
            endpoints: self.0.map(|(ip, port)| (IpAddr::V4(ip), port)),
            request: 0, identifier: None, spi: None,
        }
    }
}

struct Datagram {
    id: u64,
    public_id: u64,
    last_packet: u64,
    reverse: bool,
    alerted: bool,
    alert_limit: u8,
    start_carry: bool,
    end_carry: bool,
    packet_carry: bool,
    packet_vlan: Option<Box<[u16]>>,
    seen: [bool; 2],
    kind: u8,
    code: u8,
    link: u32,
    macs: Option<Box<macs::Set>>,
    ttl: [[u8; 2]; 2],
    packets: [u64; 2],
    bytes: [u64; 2],
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    packet_time: DateTime<Utc>,
    deadline: DateTime<Utc>,
    scheduled: DateTime<Utc>,
    detection: crate::app_proto::Detection,
}

impl Datagram {
    fn pack(pair: Pair, f: &mut Flow) -> Self {
        Self {
            id: f.id, public_id: f.public_id, last_packet: f.last_packet,
            reverse: (IpAddr::V4(pair.0[0].0), pair.0[0].1) != (f.src, f.ports[0]),
            alerted: f.alerted, alert_limit: f.alert_limit, seen: f.seen, kind: f.kind, code: f.code,
            start_carry: f.start_carry, end_carry: f.end_carry, packet_carry: f.packet_carry,
            packet_vlan: f.packet_vlan.take(),
            link: f.link, macs: f.macs.take(), ttl: f.ttl, packets: f.packets, bytes: f.bytes,
            start: f.start, end: f.end, packet_time: f.packet_time, deadline: f.deadline,
            scheduled: f.scheduled, detection: std::mem::take(&mut f.detection),
        }
    }

    #[inline]
    fn expand(self, pair: Pair) -> Flow {
        let mut endpoints = pair.0;
        if self.reverse { endpoints.swap(0, 1); }
        let [(src, sp), (dst, dp)] = endpoints;
        let mut f = Flow::init(self.id, self.public_id, self.start, Context::default(),
            Protocol::Udp, [src.into(), dst.into()], [sp, dp]);
        f.last_packet = self.last_packet;
        f.alerted = self.alerted;
        f.alert_limit = self.alert_limit;
        f.start_carry = self.start_carry;
        f.end_carry = self.end_carry;
        f.packet_carry = self.packet_carry;
        f.packet_vlan = self.packet_vlan;
        f.seen = self.seen;
        f.kind = self.kind;
        f.code = self.code;
        f.link = self.link;
        f.macs = self.macs;
        f.ttl = self.ttl;
        f.packets = self.packets;
        f.bytes = self.bytes;
        f.end = self.end;
        f.packet_time = self.packet_time;
        f.deadline = self.deadline;
        f.scheduled = self.scheduled;
        f.detection = self.detection;
        f
    }
}

pub(super) fn eligible(f: &Flow) -> bool {
    f.proto == Protocol::Udp && f.context == Context::default() &&
        f.interface.is_none() && f.first_interface.is_none() &&
        f.rate.is_none() && f.action.is_none() && !f.passive_drop && f.packet_reject.is_none() &&
        f.drop_logged == [false; 2] && !f.skip_payload && !f.bypassed && !f.bypass_pending &&
        f.pending_tags.is_empty() && !f.reassembled && f.response.is_none() &&
        f.transactions == 0 && f.app_error.is_none() && f.datagram.is_none() &&
        f.dns.is_none() && !f.tftp && !f.dhcp && f.sip.is_none() && f.ike.is_none() &&
        f.krb.is_none() && f.quic.is_none() && f.dcerpc.is_none() && f.nfs.is_none() &&
        f.enip.is_none() && f.ldap.is_none() && f.template.is_none() && f.transfer.is_none() &&
        f.raw.is_none() && f.payloads.is_none() && f.streams.iter().all(Option::is_none) &&
        f.vars.is_empty() && f.firewall == Default::default()
}

// Timeouts can outnumber the packet's logging budget. Keep the
// original representation in the local queue until its turn arrives.
pub(super) struct Timeout(Stored);

enum Stored {
    Full(Box<Flow>),
    Compact(Box<(Pair, Datagram)>),
}

impl Timeout {
    pub(super) fn from_full(key: &Key, mut flow: Box<Flow>) -> Self {
        // The full table also holds plain IPv6 datagrams. Only the
        // IPv4 key can be reconstructed from a compact pair.
        if let Some(pair) = Pair::from_key(key).filter(|_| eligible(&flow)) {
            Self(Stored::Compact(Box::new((pair, Datagram::pack(pair, &mut flow)))))
        } else {
            flow.reason = "timeout";
            Self(Stored::Full(flow))
        }
    }

    pub(super) fn reused(mut flow: Box<Flow>) -> Self {
        flow.reason = "tcp_reuse";
        Self(Stored::Full(flow))
    }

    #[cfg(test)]
    pub(super) fn compact(&self) -> bool { matches!(self.0, Stored::Compact(_)) }

    pub(super) fn finish(self) -> Flow {
        match self.0 {
            Stored::Full(flow) => *flow,
            Stored::Compact(entry) => {
                let (pair, datagram) = *entry;
                let mut flow = datagram.expand(pair);
                flow.reason = "timeout";
                flow
            }
        }
    }
}

pub(super) type Deadlines = BTreeSet<(DateTime<Utc>, Pair)>;

#[derive(Default)]
pub(super) struct Datagrams {
    // A delivery can borrow one value without removing its key or
    // changing its timer. No insertion or removal may move that slot
    // until settle returns it or promote transfers it to the full table.
    flows: indexmap::IndexMap<Pair, Option<Datagram>>,
    borrowed: Option<usize>,
    pub(super) deadlines: Deadlines,
}

impl Datagrams {
    #[cfg(unix)]
    pub(super) fn lookup_id(&self, id: u64) -> Option<serde_json::Value> {
        self.flows.iter().filter_map(|(pair, f)| Some((pair, f.as_ref()?)))
            .filter(|(_, f)| f.public_id == id).min_by_key(|(pair, _)| *pair)
            .map(|(_, f)| flow_stats(f.packets, f.bytes, f.start, f.end))
    }

    pub(super) fn len(&self) -> usize { self.flows.len() - usize::from(self.borrowed.is_some()) }

    pub(super) fn expired(&self, key: &Key, now: DateTime<Utc>) -> bool {
        let pair = Pair::from_key(key).expect("indexed datagram key");
        self.flows[&pair].as_ref().unwrap().deadline <= now
    }

    pub(super) fn detach(&mut self, key: &Key, now: DateTime<Utc>) -> Option<Timeout> {
        debug_assert!(self.borrowed.is_none());
        let pair = Pair::from_key(key).expect("indexed datagram key");
        let (index, _, slot) = self.flows.get_full(&pair).expect("indexed datagram");
        if slot.as_ref().unwrap().deadline > now { return None }
        let (_, slot) = self.flows.swap_remove_index(index).unwrap();
        let datagram = slot.unwrap();
        self.deadlines.remove(&(datagram.scheduled, pair));
        Some(Timeout(Stored::Compact(Box::new((pair, datagram)))))
    }

    pub(super) fn due(&mut self, time: DateTime<Utc>) -> bool {
        while let Some(&(at, pair)) = self.deadlines.first() {
            if at > time { break }
            let flow = self.flows[&pair].as_mut().unwrap();
            if at == flow.deadline { return true }
            debug_assert!(at < flow.deadline);
            self.deadlines.pop_first();
            flow.scheduled = flow.deadline;
            self.deadlines.insert((flow.scheduled, pair));
        }
        false
    }

    // A manager batch has removed this timer. Update its sort key and
    // reinsert only if it actually belongs to a later batch.
    pub(super) fn reconcile(&mut self, item: &mut (DateTime<Utc>, Key), last: (DateTime<Utc>, Key)) {
        let pair = Pair::from_key(&item.1).unwrap();
        let flow = self.flows[&pair].as_mut().unwrap();
        flow.scheduled = flow.deadline;
        item.0 = flow.deadline;
        if *item > last { self.deadlines.insert((item.0, pair)); }
    }

    pub(super) fn first(&self) -> Option<(DateTime<Utc>, Key)> {
        self.deadlines.first().map(|(deadline, pair)| (*deadline, pair.key()))
    }

    pub(super) fn refresh(&mut self, policy: &Policy, emergency: bool) {
        let timeouts = policy.timeouts[usize::from(emergency)][2];
        self.deadlines.clear();
        for (&pair, value) in &mut self.flows {
            let f = value.as_mut().unwrap();
            let seconds = timeouts[usize::from(f.seen == [true; 2])];
            f.deadline = f.end + TimeDelta::seconds(seconds.into());
            f.scheduled = f.deadline;
            self.deadlines.insert((f.scheduled, pair));
        }
    }

    pub(super) fn evictable(&self, key: &Key, now: DateTime<Utc>) -> bool {
        let pair = Pair::from_key(key).expect("indexed datagram key");
        let flow = self.flows[&pair].as_ref().unwrap();
        now.timestamp() - flow.end.timestamp() > if flow.seen == [true; 2] { 5 } else { 1 }
    }

    fn insert(&mut self, key: Key, flow: &mut Flow, returning: bool, emergency: bool) {
        let pair = Pair::from_key(&key).unwrap();
        // Keep the lower bound already in the tree on an ordinary
        // extension. Under pressure the eviction scan needs exact dates.
        if !returning || flow.deadline < flow.scheduled || (emergency && flow.deadline != flow.scheduled) {
            if returning { self.deadlines.remove(&(flow.scheduled, pair)); }
            flow.scheduled = flow.deadline;
            self.deadlines.insert((flow.scheduled, pair));
        }
        let stored = Some(Datagram::pack(pair, flow));
        if returning {
            let (key, slot) = self.flows.get_index_mut(self.borrowed.take().unwrap()).unwrap();
            debug_assert!(*key == pair && slot.is_none());
            *slot = stored;
        } else {
            debug_assert!(self.borrowed.is_none());
            self.flows.insert(pair, stored);
        }
    }

    #[inline]
    fn take(&mut self, key: &Key) -> Option<Flow> {
        if self.flows.is_empty() { return None }
        let pair = Pair::from_key(key)?;
        let (index, _, slot) = self.flows.get_full_mut(&pair)?;
        debug_assert!(self.borrowed.is_none());
        self.borrowed = Some(index);
        Some(slot.take().unwrap().expand(pair))
    }

    pub(super) fn remove(&mut self, key: &Key) -> Option<Flow> {
        if self.flows.is_empty() { return None }
        let pair = Pair::from_key(key)?;
        debug_assert!(self.borrowed.is_none());
        let datagram = self.flows.swap_remove(&pair)?.unwrap();
        self.deadlines.remove(&(datagram.scheduled, pair));
        Some(datagram.expand(pair))
    }

}

impl Flow {
    // Check this while the packet worker still holds the flow. The
    // common case needs neither a second index probe nor a cache change.
    pub(crate) fn stays_cached(&self) -> bool {
        self.cached && eligible(self)
    }
}

impl Table {
    pub(crate) fn finish_cached(&mut self) {
        debug_assert!(self.active.as_ref().and_then(|k| self.flows.get(k))
            .is_some_and(|flow| flow.stays_cached()));
        self.active = None;
    }

    // Inspect every tuple in its full representation. Compact one-shot
    // traffic after delivery, but avoid rebuilding both trees on every
    // packet of an interleaved conversation. Only retain entries after
    // more than a request and reply, within the hash reservation.
    pub(super) fn settle(&mut self) {
        let Some(last) = self.active.take() else { return };
        let limit = self.policy.current_capacity().cache_limit();
        let mut retain = |flow: &mut Flow| {
            if !eligible(flow) {
                self.cached -= usize::from(std::mem::take(&mut flow.cached));
                return true
            }
            if flow.cached { return true }
            if flow.packets.iter().sum::<u64>() <= 2 || self.cached >= limit { return false }
            flow.cached = true;
            self.cached += 1;
            true
        };
        if let Some(flow) = self.pending.as_mut() {
            if retain(flow) {
                let flow = self.pending.take().unwrap();
                self.promote(last, flow);
            } else {
                self.datagrams.insert(last, flow, true, self.pressure.emergency);
                self.pending = None;
            }
        } else if let std::collections::btree_map::Entry::Occupied(mut entry) = self.flows.entry(last) {
            if !retain(entry.get_mut()) {
                let mut flow = entry.remove();
                self.deadlines.remove(&(flow.scheduled, last));
                self.datagrams.insert(last, &mut flow, false, self.pressure.emergency);
            }
        }
    }

    fn promote(&mut self, key: Key, mut flow: Flow) {
        let pair = Pair::from_key(&key).unwrap();
        let index = self.datagrams.borrowed.take().unwrap();
        let (old, slot) = self.datagrams.flows.swap_remove_index(index).unwrap();
        debug_assert!(old == pair && slot.is_none());
        self.datagrams.deadlines.remove(&(flow.scheduled, pair));
        flow.scheduled = flow.deadline;
        self.deadlines.insert((flow.scheduled, key));
        self.flows.insert(key, Box::new(flow));
    }

    // During inspection the borrowed tuple still has its compact timer.
    // Transfer it before a sweep, pressure check, carrier lookup or drain.
    pub(super) fn index_pending(&mut self) {
        if let Some(flow) = self.pending.take() {
            let key = self.active.expect("temporary flow has an active key");
            self.promote(key, flow);
        }
    }

    pub(super) fn prepare(&mut self, key: &Key) {
        self.prepare_packet(key);
        self.index_pending();
    }

    pub(super) fn prepare_packet(&mut self, key: &Key) {
        if self.active.as_ref() == Some(key) { return }
        self.settle();
        self.pending = self.datagrams.take(key);
        if Pair::from_key(key).is_some() { self.active = Some(*key); }
    }
}
