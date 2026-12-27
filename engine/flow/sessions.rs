//! Logical TCP session slots in the stream memory budget. A worker
//! recycles slots locally and returns overflow in batches. The
//! session data itself lives in the flow, so reserving slots does not
//! require allocating another vector of TCP states.
use super::ParserPolicy;
use crate::memory::{Allocation, Charge, Pool, TcpCache};

// Release TcpSession layout (two streams, handshake fields and the
// exception pointer). Track the wire engine's accounting independently
// of Rust field packing and optional instrumentation.
pub(crate) const SLOT: usize = if size_of::<usize>() == 8 {
    304
} else if align_of::<u64>() == 8 {
    288
} else {
    260
};

#[derive(Default)]
pub(crate) struct Slot {
    pub(crate) allocated: bool,
    pub(crate) denied: bool,
    pub(crate) midstream_check: bool,
    pub(crate) policy: Option<ParserPolicy>,
}

#[derive(Default, Clone, Copy, Debug, PartialEq)]
pub(crate) struct Counters {
    pub(crate) total: u64,
    pub(crate) reused: u64,
    pub(crate) denied: u64,
    pub(crate) bytes: usize,
}

impl Counters {
    pub(crate) fn merge(&mut self, other: &Self) {
        self.total += other.total;
        self.reused += other.reused;
        self.denied += other.denied;
        self.bytes += other.bytes;
    }
}

pub(super) struct Sessions {
    memory: Charge,
    slots: TcpCache,
    pub(super) counters: Counters,
}

impl Sessions {
    pub(super) fn new(pool: &Pool) -> Self {
        Self { memory: pool.tracker(), slots: TcpCache::default(), counters: Counters::default() }
    }

    // Already charged by Policy::reserve_sessions for the run mode.
    pub(super) fn preallocated(&mut self, slots: usize) {
        self.slots.preallocate(slots);
        self.counters.bytes = slots * SLOT;
    }

    fn reserve(&mut self, slots: usize) -> bool {
        let Some(bytes) = slots.checked_mul(SLOT) else { return false };
        if !self.memory.grow(bytes) { return false }
        self.counters.bytes += bytes;
        true
    }

    fn acquire(&mut self) -> bool {
        match self.slots.acquire() {
            Allocation::Cached => self.counters.reused += 1,
            Allocation::New if !self.reserve(1) => {
                self.counters.denied += 1;
                return false
            }
            _ => (),
        }
        self.counters.total += 1;
        true
    }

    pub(super) fn release(&mut self, slot: &Slot) {
        if slot.allocated { self.drain(1, 0); }
    }

    pub(super) fn drain(&mut self, pending: usize, finished: usize) {
        // Pending sessions return through the packet worker. The flow
        // recycler drains its own cache before the final stats sample.
        let returned = self.slots.release(pending) + self.slots.recycle(finished);
        if returned > 0 {
            self.memory.release(returned * SLOT);
            self.counters.bytes -= returned * SLOT;
        }
    }

    pub(super) fn admit(&mut self, flow: &mut super::Flow, p: &super::Packet,
                        policy: &super::Policy) -> bool {
        let slot = &mut flow.session.slot;
        if slot.allocated { return true }
        if flow.action == Some(crate::rules::Action::Drop) { return false }
        flow.invalid_fin = false;
        let flags = p.header[13];
        let start = flags & 0x17 == 2;
        // A reset has no session to close. FIN and ACK (including
        // SYN/ACK) run the midstream policy before any allocation.
        slot.midstream_check = flags & 4 == 0 && flags & 0x11 != 0;
        // Midstream policy is applied before session allocation. Bypass,
        // drop and reject still account for the packet, without installing
        // a sequence space, TCP flags or reassembly regions.
        let pickup = (policy.midstream || policy.asynchronous) && flags & 0x14 == 0x10 &&
            (flags & 1 == 0 || !p.payload.is_empty());
        if pickup && !policy.midstream_policy.permits_pickup() {
            flow.midstream = Some(policy.midstream_policy);
            return false
        }
        if !start && !pickup {
            // No TCP state was created on a previous allocation failure.
            // A later ACK is a separate midstream exception.
            if slot.policy.is_none() { return true }
            use crate::stream_events::StreamEvents;
            if flags & 4 != 0 {
                flow.session.events.insert(StreamEvents::RST_BUT_NO_SESSION);
            } else if flags & 1 != 0 {
                flow.invalid_fin = true;
                flow.session.events.insert(StreamEvents::FIN_BUT_NO_SESSION);
            }
            if slot.midstream_check {
                flow.midstream = Some(policy.midstream_policy);
            }
            return false
        }
        if self.acquire() {
            slot.allocated = true;
            return true
        }
        if pickup { flow.midstream = Some(policy.midstream_policy); }
        slot.denied = true;
        slot.policy = Some(policy.session_action());
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preallocation_and_dynamic_slots_compete_with_other_stream_state() {
        let pool = Pool::new(3 * SLOT);
        let mut a = Sessions::new(&pool);
        let mut b = Sessions::new(&pool);
        assert!(!a.reserve(usize::MAX));
        assert!(a.acquire());
        assert!(!b.reserve(3));
        assert_eq!(pool.used(), SLOT);
        let other = pool.claim(1).unwrap();
        assert!(b.acquire());
        assert!(!a.acquire());
        assert_eq!(a.counters.denied, 1);
        a.release(&Slot { allocated: true, ..Slot::default() });
        assert!(!b.acquire());
        assert!(a.acquire());
        assert_eq!(a.counters.reused, 1);
        drop(other);
        assert!(b.acquire());
        assert_eq!(pool.used(), 3 * SLOT);
        drop(a);
        drop(b);
        assert_eq!(pool.used(), 0);
    }
}
