//! Keep plain IPv4 UDP and data-free TCP in smaller records between deliveries.
//! Promote on lookup so the packet, rule and output paths always see a
//! normal flow. A flow with parser, variable or firewall state stays live
//! in the full table. The compact key sorts in the same order as Key.
use super::*;
use std::net::Ipv4Addr;

// Two ordered words put the transport and the first address/port
// ahead of the second endpoint, matching Key. Hash and equality
// each use both words without walking the expanded enum and tuples.
#[derive(Clone, Copy, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Pair(u64, u64);

impl Pair {
    fn from_key(key: &Key) -> Option<Self> {
        if !matches!(key.proto, Protocol::Udp | Protocol::Tcp) || key.context != KeyContext::default() ||
                key.identifier.is_some() || key.spi.is_some() { return None }
        let [(IpAddr::V4(a), first), (IpAddr::V4(b), second)] = key.endpoints else { return None };
        let endpoint = |addr: Ipv4Addr, port: u16| u64::from(addr.to_bits()) << 16 | u64::from(port);
        let proto = u64::from(key.proto.number()) << 48;
        Some(Self(proto | endpoint(a, first), endpoint(b, second)))
    }

    fn protocol(self) -> Protocol {
        if self.0 >> 48 == u64::from(Protocol::Tcp.number()) { Protocol::Tcp } else { Protocol::Udp }
    }

    fn endpoints(self) -> [(Ipv4Addr, u16); 2] {
        [self.0, self.1].map(|addr| (Ipv4Addr::from_bits((addr >> 16) as u32), addr as u16))
    }

    pub(super) fn key(self) -> Key {
        Key {
            context: KeyContext::default(), proto: self.protocol(),
            endpoints: self.endpoints().map(|(ip, port)| (IpAddr::V4(ip), port)),
            request: 0, identifier: None, spi: None,
        }
    }
}

// Data-free TCP connections still need exact sequence and window
// state for the first data packet, retransmits and tuple reuse.
struct Tcp {
    session: crate::stream_events::Session,
    progress: [crate::stream_size::Progress; 2],
    state: &'static str,
    flags: [u8; 2],
    timestamps: [Option<u32>; 2],
    client_seq: Option<u32>,
    syn_ack: Option<u32>,
    invalid_fin: bool,
    invalid_handshake: bool,
    first: bool,
    setup: bool,
    flush: bool,
}

impl Tcp {
    fn pack(f: &mut Flow) -> Box<Self> {
        Box::new(Self {
            flush: f.needs_reassembly(),
            session: std::mem::take(&mut f.session), progress: std::mem::take(&mut f.progress),
            state: f.tcp_state, flags: f.flags, timestamps: f.timestamps, client_seq: f.client_seq,
            syn_ack: f.syn_ack, invalid_fin: f.invalid_fin, invalid_handshake: f.invalid_handshake,
            first: f.first_stream_packet, setup: f.packet_setup,
        })
    }

    fn restore(self, f: &mut Flow) {
        f.session = self.session;
        f.progress = self.progress;
        f.tcp_state = self.state;
        f.flags = self.flags;
        f.timestamps = self.timestamps;
        f.client_seq = self.client_seq;
        f.syn_ack = self.syn_ack;
        f.invalid_fin = self.invalid_fin;
        f.invalid_handshake = self.invalid_handshake;
        f.first_stream_packet = self.first;
        f.packet_setup = self.setup;
    }
}

struct Record {
    state: FlowState,
    tcp: Option<Box<Tcp>>,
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
    direction_seen: [bool; 2],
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

impl Record {
    fn pack(pair: Pair, f: &mut Flow) -> Self {
        Self {
            state: f.flow_state(),
            tcp: (f.proto == Protocol::Tcp).then(|| Tcp::pack(f)),
            id: f.id, public_id: f.public_id, last_packet: f.last_packet,
            reverse: (IpAddr::V4(pair.endpoints()[0].0), pair.endpoints()[0].1) != (f.src, f.ports[0]),
            alerted: f.alerted, alert_limit: f.alert_limit, seen: f.seen, direction_seen: f.direction_seen, kind: f.kind, code: f.code,
            start_carry: f.start_carry, end_carry: f.end_carry, packet_carry: f.packet_carry,
            packet_vlan: f.packet_vlan.take(),
            link: f.link, macs: f.macs.take(), ttl: f.ttl, packets: f.packets, bytes: f.bytes,
            start: f.start, end: f.end, packet_time: f.packet_time, deadline: f.deadline,
            scheduled: f.scheduled, detection: std::mem::take(&mut f.detection),
        }
    }

    #[inline(always)]
    fn init(&self, pair: Pair) -> Flow {
        let mut endpoints = pair.endpoints();
        if self.reverse { endpoints.swap(0, 1); }
        let [(src, sp), (dst, dp)] = endpoints;
        Flow::init(self.id, self.public_id, self.start, Context::default(),
            pair.protocol(), [src.into(), dst.into()], [sp, dp])
    }

    fn restore(self, f: &mut Flow) {
        if let Some(tcp) = self.tcp { tcp.restore(f); }
        f.last_packet = self.last_packet;
        f.alerted = self.alerted;
        f.alert_limit = self.alert_limit;
        f.start_carry = self.start_carry;
        f.end_carry = self.end_carry;
        f.packet_carry = self.packet_carry;
        f.packet_vlan = self.packet_vlan;
        f.seen = self.seen;
        f.direction_seen = self.direction_seen;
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
    }

    fn expand(self, pair: Pair) -> Flow {
        let mut f = self.init(pair);
        self.restore(&mut f);
        f
    }
}

pub(super) fn eligible(f: &Flow) -> bool {
    if f.proto == Protocol::Tcp {
        if f.had_payload || !f.session.slot.allocated || f.tcp_state == "none" ||
                f.session.segments.is_some() || f.midstream.is_some() || f.awaiting_payload ||
                f.gap != [false; 2] || f.gap_count != [0; 2] || f.urgent.is_some() ||
                f.reassembly_error.is_some() || f.parser_failed || f.packet_guess.is_some() ||
                f.packet_action.is_some() || f.ftp.is_some() || f.smtp.is_some() || f.smb.is_some() ||
                f.mqtt.is_some() || f.pgsql.is_some() || f.rdp.is_some() || f.rfb.is_some() ||
                f.modbus.is_some() || f.dnp3.is_some() || f.imap.is_some() || f.websocket.is_some() ||
                f.telnet.is_some() || f.pop3.is_some() || f.ssh.is_some() || f.tls.is_some() ||
                f.http.is_some() || f.http2.is_some() || f.connect_http.is_some() || f.tunnel ||
                f.connect_pending || f.protocol_switching || f.pgsql_tls || f.pop3_tls ||
                f.ldap_tls || f.imap_tls { return false }
    } else if f.proto != Protocol::Udp { return false }
    f.context == Context::default() &&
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
    Compact(Box<(Pair, Record)>),
}

impl Timeout {
    pub(super) fn from_full(key: &Key, mut flow: Box<Flow>) -> Self {
        // The full table also holds plain IPv6 flows. Only the
        // IPv4 key can be reconstructed from a compact pair.
        if let Some(pair) = Pair::from_key(key).filter(|_| eligible(&flow)) {
            Self(Stored::Compact(Box::new((pair, Record::pack(pair, &mut flow)))))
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
                let (pair, record) = *entry;
                let mut flow = record.expand(pair);
                flow.reason = "timeout";
                flow
            }
        }
    }
}

pub(super) type Deadlines = BTreeSet<(DateTime<Utc>, Pair)>;

#[derive(Default)]
pub(super) struct Index {
    // A delivery can borrow one value without removing its key or
    // changing its timer. No insertion or removal may move that slot
    // until settle returns it or promote transfers it to the full table.
    flows: indexmap::IndexMap<Pair, Option<Record>>,
    borrowed: Option<usize>,
    pub(super) tcp: usize,
    pub(super) deadlines: Deadlines,
}

impl Index {
    #[cfg(unix)]
    pub(super) fn lookup_id(&self, id: u64) -> Option<serde_json::Value> {
        self.flows.iter().filter_map(|(pair, f)| Some((pair, f.as_ref()?)))
            .filter(|(_, f)| f.public_id == id).min_by_key(|(pair, _)| *pair)
            .map(|(_, f)| flow_stats(f.packets, f.bytes, f.start, f.end))
    }

    pub(super) fn len(&self) -> usize { self.flows.len() - usize::from(self.borrowed.is_some()) }

    pub(super) fn drain(self) -> Drain {
        debug_assert!(self.borrowed.is_none());
        Drain(self.flows)
    }

    pub(super) fn deadline(&self, key: &Key) -> DateTime<Utc> {
        let pair = Pair::from_key(key).expect("indexed compact key");
        self.flows[&pair].as_ref().unwrap().deadline
    }

    pub(super) fn detach(&mut self, key: &Key, now: DateTime<Utc>) -> Option<Timeout> {
        debug_assert!(self.borrowed.is_none());
        let pair = Pair::from_key(key).expect("indexed compact key");
        let (index, _, slot) = self.flows.get_full(&pair).expect("indexed compact flow");
        if slot.as_ref().unwrap().deadline > now { return None }
        let (_, slot) = self.flows.swap_remove_index(index).unwrap();
        let record = slot.unwrap();
        self.tcp -= usize::from(record.tcp.is_some());
        self.deadlines.remove(&(record.scheduled, pair));
        Some(Timeout(Stored::Compact(Box::new((pair, record)))))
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
        self.deadlines.clear();
        for (&pair, value) in &mut self.flows {
            let f = value.as_mut().unwrap();
            f.deadline = policy.expires(pair.protocol(), f.state, f.end, emergency);
            f.scheduled = f.deadline;
            self.deadlines.insert((f.scheduled, pair));
        }
    }

    pub(super) fn evictable(&self, key: &Key, now: DateTime<Utc>) -> bool {
        let pair = Pair::from_key(key).expect("indexed compact key");
        let flow = self.flows[&pair].as_ref().unwrap();
        flow.state.evictable(flow.end, now)
    }

    fn insert(&mut self, key: Key, flow: &mut Flow, emergency: bool) {
        let returning = self.borrowed.is_some();
        let pair = Pair::from_key(&key).unwrap();
        // Keep the lower bound already in the tree on an ordinary
        // extension. Under pressure the eviction scan needs exact dates.
        if !returning || flow.deadline < flow.scheduled || (emergency && flow.deadline != flow.scheduled) {
            if returning { self.deadlines.remove(&(flow.scheduled, pair)); }
            flow.scheduled = flow.deadline;
            self.deadlines.insert((flow.scheduled, pair));
        }
        let stored = Some(Record::pack(pair, flow));
        if returning {
            let (key, slot) = self.flows.get_index_mut(self.borrowed.take().unwrap()).unwrap();
            debug_assert!(*key == pair && slot.is_none());
            *slot = stored;
        } else {
            debug_assert!(self.borrowed.is_none());
            self.tcp += usize::from(pair.protocol() == Protocol::Tcp);
            self.flows.insert(pair, stored);
        }
    }

    #[inline]
    fn borrow_slot(&mut self, pair: Pair) -> Option<&mut Option<Record>> {
        if self.flows.is_empty() || (pair.protocol() == Protocol::Tcp && self.tcp == 0) { return None }
        let (index, _, slot) = self.flows.get_full_mut(&pair)?;
        debug_assert!(self.borrowed.is_none());
        self.borrowed = Some(index);
        Some(slot)
    }

    pub(super) fn remove(&mut self, key: &Key) -> Option<Flow> {
        if self.flows.is_empty() { return None }
        let pair = Pair::from_key(key)?;
        debug_assert!(self.borrowed.is_none());
        let record = self.flows.swap_remove(&pair)?.unwrap();
        self.tcp -= usize::from(record.tcp.is_some());
        self.deadlines.remove(&(record.scheduled, pair));
        Some(record.expand(pair))
    }
}

// After shutdown starts every key has one owner and no key moves.
// Pending work can refer to a slot by index. Leave the empty key in
// place until both the worker and recycler walks have finished.
pub(super) struct Drain(indexmap::IndexMap<Pair, Option<Record>>);

impl Drain {
    pub(super) fn pending(&self, key: &Key) -> Option<usize> {
        let pair = Pair::from_key(key).expect("indexed TCP key");
        let (index, _, record) = self.0.get_full(&pair).unwrap();
        record.as_ref().unwrap().tcp.as_ref().unwrap().flush.then_some(index)
    }

    pub(super) fn take(&mut self, index: usize) -> Flow {
        let (pair, record) = self.0.get_index_mut(index).unwrap();
        record.take().unwrap().expand(*pair)
    }

    pub(super) fn recycle(&mut self, key: &Key) -> Flow {
        let pair = Pair::from_key(key).expect("indexed compact key");
        self.take(self.0.get_index_of(&pair).unwrap())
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
            if flow.proto == Protocol::Tcp { return false }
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
                self.compact.insert(last, flow, self.pressure.emergency);
                self.pending = None;
            }
        } else if let std::collections::btree_map::Entry::Occupied(mut entry) = self.flows.entry(last) {
            if !retain(entry.get_mut()) {
                let mut flow = entry.remove();
                self.deadlines.remove(&(flow.scheduled, last));
                self.compact.insert(last, &mut flow, self.pressure.emergency);
            }
        }
    }

    fn promote(&mut self, key: Key, mut flow: Flow) {
        if let Some(index) = self.compact.borrowed.take() {
            let (pair, slot) = self.compact.flows.swap_remove_index(index).unwrap();
            self.compact.tcp -= usize::from(pair.protocol() == Protocol::Tcp);
            debug_assert!(Some(pair) == Pair::from_key(&key) && slot.is_none());
            self.compact.deadlines.remove(&(flow.scheduled, pair));
        }
        flow.scheduled = flow.deadline;
        self.deadlines.insert((flow.scheduled, key));
        self.flows.insert(key, Box::new(flow));
    }

    // A new tuple has no timer yet. A borrowed one still has its compact
    // timer. Index both before a sweep, pressure check, lookup or drain.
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
        if let Some(pair) = Pair::from_key(key) {
            debug_assert!(self.pending.is_none());
            if let Some(slot) = self.compact.borrow_slot(pair) {
                let record = slot.take().unwrap();
                // Materialize directly in the worker slot. Returning a whole
                // Flow here would copy the expanded TCP and parser state.
                let flow = self.pending.get_or_insert_with(|| record.init(pair));
                record.restore(flow);
            }
            self.active = Some(*key);
        }
    }
}

#[test]
fn compact_key_preserves_endpoints_and_deadline_ties() {
    let mut keys = Vec::new();
    for proto in [Protocol::Udp, Protocol::Tcp] {
        for (a, sport, b, dport) in [
            (0, 0, u32::MAX, u16::MAX),
            (0, u16::MAX, 1, 0),
            (0x01000000, 255, 0x02000000, 256),
            (0x00010000, 256, 0x02000000, 255),
            (u32::MAX, 0, u32::MAX, 1),
            (u32::MAX, 0, u32::MAX, 0),
        ] {
            let key = Key {
                proto, context: KeyContext::default(), request: 0, identifier: None, spi: None,
                endpoints: [(Ipv4Addr::from_bits(a).into(), sport), (Ipv4Addr::from_bits(b).into(), dport)],
            };
            let pair = Pair::from_key(&key).unwrap();
            assert_eq!(pair.key(), key);
            for (other, compact) in &keys {
                assert_eq!(pair.cmp(compact), key.cmp(other));
            }
            keys.push((key, pair));
        }
    }
}
