//! Packet-local TCP diagnostics. Names are also used by counters and
//! engine-event. Keep the historical rule aliases out of emitted records.
use crate::decode::Packet;
use crate::flow::{Flow, Policy};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct StreamEvents(u128);

macro_rules! events {
    ($($flag:ident => $name:literal),+ $(,)?) => {
        #[allow(non_camel_case_types)]
        #[repr(u8)]
        enum Index { $($flag),+ }
        impl StreamEvents {
            $(pub const $flag: Self = Self(1 << Index::$flag as u8);)+
            pub const NAMES: &'static [&'static str] = &[$(concat!("stream.", $name)),+];

            pub fn parse(name: &str) -> Option<Self> {
                match name {
                    "3whs_synack_resend_with_different_ack" => Some(Self::THREE_SYNACK_RESEND_WITH_DIFF_ACK),
                    "est_synack_resend_with_different_ack" => Some(Self::EST_SYNACK_RESEND_WITH_DIFF_ACK),
                    _ => Self::registered(name),
                }
            }

            pub(crate) fn registered(name: &str) -> Option<Self> {
                match name {
                    $($name => Some(Self::$flag),)+
                    _ => None,
                }
            }
        }
    }
}

events! {
    THREE_ACK_IN_WRONG_DIR => "3whs_ack_in_wrong_dir",
    THREE_ASYNC_WRONG_SEQ => "3whs_async_wrong_seq",
    THREE_RIGHT_SEQ_WRONG_ACK_EVASION => "3whs_right_seq_wrong_ack_evasion",
    THREE_SYNACK_IN_WRONG_DIRECTION => "3whs_synack_in_wrong_direction",
    THREE_SYNACK_RESEND_WITH_DIFF_ACK => "3whs_synack_resend_with_diff_ack",
    THREE_SYNACK_RESEND_WITH_DIFF_SEQ => "3whs_synack_resend_with_diff_seq",
    THREE_SYNACK_TOSERVER_ON_SYN_RECV => "3whs_synack_toserver_on_syn_recv",
    THREE_SYNACK_WITH_WRONG_ACK => "3whs_synack_with_wrong_ack",
    THREE_SYNACK_FLOOD => "3whs_synack_flood",
    THREE_SYNACK_TFO_DATA_IGNORED => "3whs_synack_tfo_data_ignored",
    THREE_SYN_RESEND_DIFF_SEQ_ON_SYN_RECV => "3whs_syn_resend_diff_seq_on_syn_recv",
    THREE_SYN_TOCLIENT_ON_SYN_RECV => "3whs_syn_toclient_on_syn_recv",
    THREE_SYN_FLOOD => "3whs_syn_flood",
    THREE_WRONG_SEQ_WRONG_ACK => "3whs_wrong_seq_wrong_ack",
    THREE_ACK_DATA_INJECT => "3whs_ack_data_inject",
    FOUR_SYNACK_WITH_WRONG_ACK => "4whs_synack_with_wrong_ack",
    FOUR_SYNACK_WITH_WRONG_SYN => "4whs_synack_with_wrong_syn",
    FOUR_WRONG_SEQ => "4whs_wrong_seq",
    FOUR_INVALID_ACK => "4whs_invalid_ack",
    CLOSEWAIT_ACK_OUT_OF_WINDOW => "closewait_ack_out_of_window",
    CLOSEWAIT_FIN_OUT_OF_WINDOW => "closewait_fin_out_of_window",
    CLOSEWAIT_PKT_BEFORE_LAST_ACK => "closewait_pkt_before_last_ack",
    CLOSEWAIT_INVALID_ACK => "closewait_invalid_ack",
    CLOSING_ACK_WRONG_SEQ => "closing_ack_wrong_seq",
    CLOSING_INVALID_ACK => "closing_invalid_ack",
    EST_PACKET_OUT_OF_WINDOW => "est_packet_out_of_window",
    EST_PKT_BEFORE_LAST_ACK => "est_pkt_before_last_ack",
    EST_SYNACK_RESEND => "est_synack_resend",
    EST_SYNACK_RESEND_WITH_DIFF_ACK => "est_synack_resend_with_diff_ack",
    EST_SYNACK_RESEND_WITH_DIFF_SEQ => "est_synack_resend_with_diff_seq",
    EST_SYNACK_TOSERVER => "est_synack_toserver",
    EST_SYN_RESEND => "est_syn_resend",
    EST_SYN_RESEND_DIFF_SEQ => "est_syn_resend_diff_seq",
    EST_SYN_TOCLIENT => "est_syn_toclient",
    EST_INVALID_ACK => "est_invalid_ack",
    EST_ACK_ZWP_DATA => "est_ack_zwp_data",
    FIN_INVALID_ACK => "fin_invalid_ack",
    FIN1_ACK_WRONG_SEQ => "fin1_ack_wrong_seq",
    FIN1_FIN_WRONG_SEQ => "fin1_fin_wrong_seq",
    FIN1_INVALID_ACK => "fin1_invalid_ack",
    FIN2_ACK_WRONG_SEQ => "fin2_ack_wrong_seq",
    FIN2_FIN_WRONG_SEQ => "fin2_fin_wrong_seq",
    FIN2_INVALID_ACK => "fin2_invalid_ack",
    FIN_BUT_NO_SESSION => "fin_but_no_session",
    FIN_OUT_OF_WINDOW => "fin_out_of_window",
    FIN_SYN => "fin_syn",
    LASTACK_ACK_WRONG_SEQ => "lastack_ack_wrong_seq",
    LASTACK_INVALID_ACK => "lastack_invalid_ack",
    RST_BUT_NO_SESSION => "rst_but_no_session",
    TIMEWAIT_ACK_WRONG_SEQ => "timewait_ack_wrong_seq",
    TIMEWAIT_INVALID_ACK => "timewait_invalid_ack",
    SHUTDOWN_SYN_RESEND => "shutdown_syn_resend",
    PKT_INVALID_TIMESTAMP => "pkt_invalid_timestamp",
    PKT_INVALID_ACK => "pkt_invalid_ack",
    PKT_BROKEN_ACK => "pkt_broken_ack",
    RST_INVALID_ACK => "rst_invalid_ack",
    RST_WITH_DATA => "rst_with_data",
    PKT_RETRANSMISSION => "pkt_retransmission",
    PKT_SPURIOUS_RETRANSMISSION => "pkt_spurious_retransmission",
    PKT_BAD_WINDOW_UPDATE => "pkt_bad_window_update",
    SUSPECTED_RST_INJECT => "suspected_rst_inject",
    WRONG_THREAD => "wrong_thread",
    REASSEMBLY_SEGMENT_BEFORE_BASE_SEQ => "reassembly_segment_before_base_seq",
    REASSEMBLY_NO_SEGMENT => "reassembly_no_segment",
    REASSEMBLY_SEQ_GAP => "reassembly_seq_gap",
    REASSEMBLY_OVERLAP_DIFFERENT_DATA => "reassembly_overlap_different_data",
    REASSEMBLY_DEPTH_REACHED => "reassembly_depth_reached",
    REASSEMBLY_INSERT_MEMCAP => "reassembly_insert_memcap",
    REASSEMBLY_INSERT_LIMIT => "reassembly_insert_limit",
    REASSEMBLY_REGION_LIMIT => "reassembly_region_limit",
    REASSEMBLY_INSERT_INVALID => "reassembly_insert_invalid",
    REASSEMBLY_URGENT_OOB_LIMIT_REACHED => "reassembly_urgent_oob_limit_reached",
    REASSEMBLY_URGENT_OOB_NOT_KEPT => "reassembly_urgent_oob_not_kept",
}

impl StreamEvents {
    pub fn insert(&mut self, event: Self) { self.0 |= event.0; }
    pub fn empty(self) -> bool { self.0 == 0 }
    pub fn contains(self, required: Self) -> bool { self.0 & required.0 == required.0 }

    // RST with a zero ACK can raise the generic event and still
    // release previously acknowledged data before the stream closes.
    pub(crate) fn rejected_ack(self, flags: u8) -> bool {
        self.contains(Self::PKT_INVALID_ACK) &&
            (flags & 4 == 0 || self.contains(Self::RST_INVALID_ACK))
    }

    // Only errors returned by TCP state processing cause an inline
    // stream drop. Diagnostics such as a stale ACK can skip delivery
    // without rejecting the packet.
    pub(crate) fn stream_error(self) -> bool {
        let mask = Self::PKT_INVALID_TIMESTAMP.0 | Self::RST_BUT_NO_SESSION.0 |
            Self::FIN_INVALID_ACK.0 | Self::FIN_OUT_OF_WINDOW.0 |
            Self::CLOSEWAIT_FIN_OUT_OF_WINDOW.0 | Self::CLOSEWAIT_PKT_BEFORE_LAST_ACK.0 |
            Self::CLOSEWAIT_INVALID_ACK.0 | Self::CLOSEWAIT_ACK_OUT_OF_WINDOW.0 |
            Self::LASTACK_ACK_WRONG_SEQ.0 |
            Self::THREE_WRONG_SEQ_WRONG_ACK.0 | Self::THREE_ASYNC_WRONG_SEQ.0;
        self.rejected_handshake() || self.0 & mask != 0
    }

    pub(crate) fn rejected_close_wait(self) -> bool {
        self.contains(Self::CLOSEWAIT_INVALID_ACK) || self.contains(Self::CLOSEWAIT_ACK_OUT_OF_WINDOW)
    }

    // A duplicate handshake on an established tuple keeps the
    // original byte queues and windows.
    pub(crate) fn rejected_handshake(self) -> bool {
        let mask = Self::THREE_SYNACK_WITH_WRONG_ACK.0 | Self::EST_SYN_RESEND.0 | Self::EST_SYN_RESEND_DIFF_SEQ.0 |
            Self::EST_SYN_TOCLIENT.0 | Self::EST_SYNACK_RESEND.0 | Self::EST_SYNACK_TOSERVER.0 |
            Self::EST_SYNACK_RESEND_WITH_DIFF_ACK.0 | Self::EST_SYNACK_RESEND_WITH_DIFF_SEQ.0 |
            Self::SHUTDOWN_SYN_RESEND.0;
        self.0 & mask != 0
    }

    pub(crate) fn packet_names(self, overlaps: u8) -> impl Iterator<Item = &'static str> {
        // A rule tests an event bit once, but packet diagnostics and
        // counters retain repeated reports up to PACKET_ENGINE_EVENT_MAX.
        // ACK validation reports the packet error before the more
        // specific FIN or CLOSE_WAIT error. The bitset retains each event only once.
        let early_ack = (self.contains(Self::FIN_INVALID_ACK) || self.contains(Self::CLOSEWAIT_INVALID_ACK)) &&
            self.contains(Self::PKT_INVALID_ACK);
        let rest = if early_ack { Self(self.0 & !Self::PKT_INVALID_ACK.0) } else { self };
        early_ack.then_some("stream.pkt_invalid_ack").into_iter().chain(rest.names()).flat_map(move |name| {
            let count = if name == "stream.reassembly_overlap_different_data" { overlaps.max(1) } else { 1 };
            std::iter::repeat_n(name, usize::from(count))
        }).take(15)
    }

    pub fn names(mut self) -> impl Iterator<Item = &'static str> {
        std::iter::from_fn(move || {
            if self.empty() { return None }
            let next = self.0.trailing_zeros();
            self.0 &= self.0 - 1;
            Some(Self::NAMES[next as usize])
        })
    }
}

#[derive(Clone, Copy)]
pub struct Trace<'a> {
    /// A synthetic ACK that flushes inspection has the timestamp
    /// of its triggering packet and no capture number.
    pub flush_time: Option<chrono::DateTime<chrono::Utc>>,
    /// The other direction has already had its flush or timeout packet.
    pub after_first: bool,
    pub flow: &'a Flow,
    pub packet: Option<&'a Packet<'a>>,
    pub number: Option<u64>,
    pub reverse: bool,
    pub events: StreamEvents,
    pub reason: Option<&'a str>,
}

bitflags::bitflags! {
    // TCP packet diagnostics are separate from stream events. They
    // must not set event_set or affect stream-event rule matches.
    #[derive(Clone, Copy, Default, PartialEq, Eq)]
    pub(crate) struct PacketFlags: u8 {
        const KEEPALIVE = 1;
        const KEEPALIVE_ACK = 2;
        const WINDOW_UPDATE = 4;
        const DUP_ACK = 8;
        const ZERO_PROBE = 16;
        const ZERO_PROBE_ACK = 32;
        const REPEAT_FIN = 64;
        const DSACK = 128;
    }
}

impl PacketFlags {
    // RFC 2883 reports a duplicate range below the ACK or a first
    // range covered by the second SACK block. Sequence numbers wrap.
    fn dsack(data: &[u8], ack: u32) -> bool {
        let mut first = None;
        for (index, block) in data.as_chunks::<8>().0.iter().enumerate() {
            let left = u32::from_be_bytes(block[..4].try_into().unwrap());
            let right = u32::from_be_bytes(block[4..].try_into().unwrap());
            if (left.wrapping_sub(ack) as i32) < 0 { return true }
            let (start, end) = *first.get_or_insert((left, right));
            if index == 1 && start.wrapping_sub(left) as i32 >= 0 &&
                    right.wrapping_sub(end) as i32 >= 0 { return true }
        }
        false
    }

    // Classify against the window in force before this packet.
    fn observe(probes: &mut [Self; 2], flow: &Flow, dir: usize, p: &Packet, seq: u32, ack: u32) -> Self {
        let us = &flow.progress[dir];
        let peer = &flow.progress[1 - dir];
        let bits = p.header[13];
        if p.payload.len() <= 1 && bits & 7 == 0 && us.last_ack() == Some(ack) &&
                us.wire_next() == Some(seq.wrapping_add(1)) {
            probes[dir] = Self::KEEPALIVE;
            return Self::KEEPALIVE
        }
        probes[dir].remove(Self::KEEPALIVE);
        let zero = probes[1 - dir].contains(Self::ZERO_PROBE);
        probes[1 - dir].remove(Self::ZERO_PROBE);
        if bits & 0x17 == 0x11 && dir == 1 && flow.tcp_state == "fin_wait1" &&
                us.wire_next() == Some(seq.wrapping_add(1)) && us.last_ack() == Some(ack) {
            return Self::REPEAT_FIN
        }
        if bits & 7 != 0 || us.wire_next() != Some(seq) { return Self::empty() }
        if p.payload.len() == 1 && peer.window().0 == 0 && flow.tcp_state == "established" {
            probes[dir] = Self::ZERO_PROBE;
            return Self::ZERO_PROBE
        }
        if !p.payload.is_empty() || us.last_ack() != Some(ack) { return Self::empty() }
        let (old, _, scale) = us.window();
        let window = u32::from(crate::decode::word(&p.header[14..]));
        if window == 0 {
            return if zero && bits & 16 != 0 && old == 0 { Self::ZERO_PROBE_ACK } else { Self::empty() }
        }
        if probes[1 - dir].contains(Self::KEEPALIVE) && (window << scale) == old {
            probes[1 - dir].remove(Self::KEEPALIVE);
            return Self::KEEPALIVE_ACK
        }
        let mut flags = Self::empty();
        // Duplicate ACK classification uses the sender's scale in
        // the reference. Window updates use the advertised scale.
        flags.set(Self::DUP_ACK, bits & 16 != 0 && (window << peer.window().2) == old);
        flags.set(Self::WINDOW_UPDATE, (window << scale) != old);
        flags
    }
}

#[derive(Default)]
pub struct Session {
    pub(crate) slot: crate::flow::sessions::Slot,
    pub(crate) segments: Option<Box<crate::stream::segments::Window>>,
    pub events: StreamEvents,
    // The inline parser can consume the same bytes that trigger a
    // firewall verdict. Keep the pre-inspection cursor for drop traces.
    pub(crate) before_hook: Option<Box<(usize, u32, crate::stream::Diagnostics)>>,
    pub(crate) trace_log: Option<Box<[crate::stream::trace::Side; 2]>>,
    // The common three-packet handshake uses no separate allocation.
    alternatives: Option<Box<Alternatives>>,
    missing_synack: bool,
    pub(crate) held_handshake: bool,
    reset: Option<(usize, &'static str)>,
    reset_reported: bool,
    // A reset does not acknowledge earlier application bytes. Remember
    // the outstanding sides before packet processing can flush a parser.
    pub(crate) reset_pending: [bool; 2],
    pub(crate) reset_before_parse: bool,
    pub simultaneous: bool,
    pub confirmed: bool,
    pub(crate) handshake_anomaly: bool,
    pub fast_open: bool,
    pub ignored_syn_data: bool,
    pub disable_raw: bool,
    pub(crate) borrowed_probe: bool,
    pub(crate) raw_disabled_at_start: bool,
    pub(crate) skipped_group: [bool; 2],
    pub(crate) ack_unseen: bool,
    pub(crate) keepalive_octet: bool,
    pub(crate) packet_flags: PacketFlags,
    pub(crate) probes: [PacketFlags; 2],
    pub(crate) raw_requested: [bool; 2],
    pub(crate) overlap: bool,
    pub(crate) segment_loss: bool,
    pub(crate) overlap_events: u8,
    pub(crate) before_base: bool,
    // Bytes visible to detection at the switch. A protocol change
    // remains pending until new stream data reaches a parser.
    pub(crate) change_at: Option<[u32; 2]>,
    pub(crate) connect_transactions: u64,
    pub stopped: [bool; 2],
    pub previous: Option<&'static str>,
    pub reused: bool,
    pub client_sack: bool,
    pub asynchronous: bool,
    // Without a SYN/ACK, the client ACK bootstraps next_win.
    // A later FIN must still fit the recorded unscaled window.
    async_window_end: Option<u32>,
    pub(crate) async_timestamp: bool,
    pub asymmetric: bool,
    pub midstream: bool,
    pub reverse_pickup: bool,
    pub reversed_detection: bool,
    pub reversed_tuple: bool,
    pub file_store_match: bool,
}

#[derive(Default)]
struct Alternatives {
    syn: std::collections::VecDeque<(u32, Option<u32>)>,
    synack: std::collections::VecDeque<SynAck>,
    charge: Option<crate::memory::Charge>,
}

#[derive(Clone, Copy, Default)]
struct SynAck {
    seq: u32,
    ack: u32,
    window: u16,
    scale: Option<u8>,
    timestamp: Option<u32>,
}

impl PartialEq for SynAck {
    fn eq(&self, other: &Self) -> bool { (self.seq, self.ack) == (other.seq, other.ack) }
}

impl SynAck {
    fn select(self, flow: &mut Flow) {
        flow.syn_ack = Some(self.seq.wrapping_add(1));
        flow.progress[1].select_synack(self.seq, self.ack, self.window, self.scale);
        flow.timestamps[1] = self.timestamp;
    }
}

impl Alternatives {
    fn reserve<T: PartialEq>(charge: &mut Option<crate::memory::Charge>,
            entries: &mut std::collections::VecDeque<T>, item: &T, limit: u8, policy: &Policy) -> bool {
        if entries.len() >= limit as usize || entries.contains(item) { return true }
        let amount = std::mem::size_of::<T>();
        if let Some(reserved) = charge {
            if !reserved.grow(amount) { return false }
        } else {
            *charge = policy.stream_memory.claim(amount);
            if charge.is_none() { return false }
        }
        if entries.try_reserve_exact(1).is_err() {
            charge.as_mut().unwrap().release(amount);
            return false
        }
        true
    }
}

fn queue<T: PartialEq>(entries: &mut std::collections::VecDeque<T>, item: T, limit: u8) -> bool {
    if limit == 0 || entries.contains(&item) { return false }
    let full = entries.len() >= usize::from(limit);
    if full { entries.pop_front(); }
    entries.push_back(item);
    full
}

fn fast_open(mut data: &[u8]) -> bool {
    while let Some(&kind) = data.first() {
        if kind == 0 { break }
        if kind == 1 { data = &data[1..]; continue }
        let Some(&size) = data.get(1) else { break };
        if size < 2 || usize::from(size) > data.len() { break }
        if kind == 34 && size <= 18 && size % 2 == 0 { return true }
        if matches!(kind, 253 | 254) && matches!(size, 4 | 12) && data[2..4] == [0xf9, 0x89] {
            return true
        }
        data = &data[usize::from(size)..];
    }
    false
}

impl Session {
    // With only one side visible, passive reassembly advances the
    // sender without a peer ACK. A midstream start and the first
    // segment after a picked-up SYN/ACK still wait for an update.
    pub(crate) fn async_delivery(&self) -> bool {
        self.asynchronous && !matches!(self.previous, Some("none" | "syn_recv"))
    }

    pub(crate) fn trigger_raw(&mut self, raw: Option<&mut crate::stream::Inspection>, dir: usize) {
        self.raw_requested[dir] = true;
        if let Some(raw) = raw { raw.trigger(dir); }
    }

    // In LAST_ACK and TIME_WAIT the FIN has already been handled.
    // A repeat neither queues payload nor advertises a new ACK.
    pub(crate) fn repeated_fin(&self, flags: u8) -> bool {
        flags & 5 == 1 && matches!(self.previous, Some("last_ack" | "time_wait" | "closed"))
    }

    pub(crate) fn record_reset(&mut self, dir: usize, previous: &'static str,
                               pending: [bool; 2], before_parse: bool) {
        self.reset_pending = pending;
        self.reset_before_parse = before_parse;
        self.reset = Some((dir, previous));
        self.reset_reported = false;
    }

    pub(crate) fn reopened_after_reset(&self) -> bool {
        self.reset_reported && self.reset.is_none()
    }

    pub(crate) fn reset_before_peer_fin(&self) -> bool {
        matches!(self.reset, Some((0, "close_wait") | (1, "fin_wait1" | "fin_wait2") | (_, "established")))
    }

    pub(crate) fn received_reset(&self, dir: usize) -> bool {
        self.reset.is_some_and(|(sender, _)| sender != dir)
    }

    pub fn acknowledges_response(&self, packet: &Packet, reverse: bool, syn_ack: Option<u32>) -> bool {
        self.fast_open && !reverse && packet.header[13] & 16 != 0 &&
            syn_ack.is_some_and(|start| (u32::from_be_bytes(packet.header[8..12].try_into().unwrap())
                .wrapping_sub(start) as i32) > 0)
    }

    pub fn observe(&mut self, flow: &mut Flow, dir: usize, packet: &Packet, policy: &Policy) {
        use StreamEvents as E;
        self.overlap = false;
        self.before_base = false;
        let seq = u32::from_be_bytes(packet.header[4..8].try_into().unwrap());
        let ack = u32::from_be_bytes(packet.header[8..12].try_into().unwrap());
        let flags = packet.header[13];
        let syn = flags & 2 != 0;
        let fin = flags & 1 != 0;
        let rst = flags & 4 != 0;
        let has_ack = flags & 16 != 0;
        let reverse = dir != 0;
        let mut state = flow.tcp_state;
        if syn && !has_ack && !reverse {
            self.fast_open = !packet.payload.is_empty() && fast_open(&packet.header[20..]);
            self.client_sack = crate::rules::tcp_option(&packet.header[20..], 4, 2).is_some();
        }
        let events = &mut self.events;
        // A segment entirely before the reassembly base is skipped
        // before state-specific timestamp and flag validation. During
        // setup the peer's base remains zero until its SYN is accepted.
        if matches!(state, "syn_sent" | "syn_recv") && !syn && !packet.payload.is_empty() {
            let base = flow.progress[dir].isn().map_or(0, |seq| seq.wrapping_add(1));
            let end = seq.wrapping_add(packet.payload.len() as u32);
            if end.wrapping_sub(base) as i32 <= 0 {
                if !has_ack && ack != 0 { events.insert(E::PKT_BROKEN_ACK); }
                events.insert(E::PKT_SPURIOUS_RETRANSMISSION);
                self.held_handshake = true;
                return
            }
            // Before a valid SYN/ACK the peer's last_ack is still zero.
            // The sequence comparison wraps, so this can flag an old
            // segment without putting it before the reassembly base.
            if state == "syn_sent" && end as i32 <= 0 {
                events.insert(E::PKT_SPURIOUS_RETRANSMISSION);
            }
        }
        let ts = crate::rules::tcp_option(&packet.header[20..], 8, 10).map(|data| (
            u32::from_be_bytes(data[..4].try_into().unwrap()),
            u32::from_be_bytes(data[4..8].try_into().unwrap()),
        ));
        let prior = flow.timestamps[dir];
        if let Some((value, echo)) = ts {
            if state == "syn_sent" && reverse && !(syn && has_ack && policy.liberal_timestamps) && echo != 0 &&
                    !flow.timestamps[0].is_some_and(|client| client == 0 || client == echo) &&
                    !self.alternatives.as_ref().is_some_and(|q|
                        q.syn.contains(&(ack.wrapping_sub(1), Some(echo)))) {
                events.insert(E::PKT_INVALID_TIMESTAMP);
                return
            }
            if state == "none" && has_ack && policy.pickup_enabled(packet.header[13]) {
                flow.timestamps[dir] = Some(value);
                flow.timestamps[1-dir] = Some(echo);
            } else if syn {
                if state != "syn_recv" { flow.timestamps[dir] = Some(value); }
            } else if let Some(previous) = prior.filter(|_| flow.timestamps[1-dir].is_some()) {
                // Serial comparison, allowing the one-tick tolerance of the
                // default Linux receiver policy.
                if (value.wrapping_sub(previous) as i32) < -i32::from(
                        policy.liberal_timestamps || policy.host_policies.linux(packet.dst)) {
                    events.insert(E::PKT_INVALID_TIMESTAMP);
                    return
                }
                if has_ack && flow.progress[dir].updates_timestamp(
                        &flow.progress[1-dir], seq, packet.payload.len() as u32, ack) {
                    flow.timestamps[dir] = Some(value);
                }
            }
        }
        if policy.check_overlap && !policy.inline && !packet.payload.is_empty() && !rst &&
                flow.raw.as_ref().is_some_and(|raw|
                    raw.conflicting_data(dir, seq.wrapping_add(u32::from(syn)), packet.payload)) {
            events.insert(E::REASSEMBLY_OVERLAP_DIFFERENT_DATA);
        }
        if !has_ack && ack != 0 { events.insert(E::PKT_BROKEN_ACK); }
        if rst {
            if !packet.payload.is_empty() { events.insert(E::RST_WITH_DATA); }
            if state == "none" { events.insert(E::RST_BUT_NO_SESSION); }
            else if state != "closed" && !flow.lossy() && has_ack && !self.asynchronous {
                let invalid = if state == "syn_sent" {
                    // Before setup, only the server can acknowledge
                    // the SYN. A reset with no ACK value omits this test.
                    (ack as i32) > 0 && !(reverse && flow.client_seq == Some(ack))
                } else { !flow.progress[dir].accepts_ack(ack) };
                if invalid {
                    events.insert(E::PKT_INVALID_ACK);
                    if ack != 0 { events.insert(E::RST_INVALID_ACK); }
                }
            }
            return
        }
        if state == "closed" && (!syn || fin) {
            if let Some((origin, previous)) = self.reset {
                // A keep-alive can report the condition but bypasses
                // state dispatch. An ordinary ACK resumes the session
                // just as a data segment from the reset sender does.
                let keep_alive = packet.payload.len() <= 1 && !fin &&
                    flow.progress[dir].wire_next().is_some_and(|n| seq == n.wrapping_sub(1)) &&
                    flow.progress[1 - dir].wire_next().is_some_and(|n| ack == n);
                // A segment after a reset in SYN_RECV must still pass
                // the third handshake check before it can reopen TCP.
                let invalid_handshake = previous == "syn_recv" && !reverse &&
                    flow.client_seq.is_some_and(|expected| seq != expected);
                if origin == dir && invalid_handshake && !keep_alive {
                    events.insert(if fin && !has_ack { E::FIN_INVALID_ACK }
                                  else { E::THREE_WRONG_SEQ_WRONG_ACK });
                    return
                }
                if origin == dir && !self.reset_reported {
                    self.reset_reported = true;
                    events.insert(E::SUSPECTED_RST_INJECT);
                }
                if origin == dir && !keep_alive {
                    state = previous;
                    flow.tcp_state = previous;
                    self.reset = None;
                }
            }
        }
        if fin && syn { events.insert(E::FIN_SYN); }
        if state == "none" {
            if fin && (!policy.midstream || !has_ack || packet.payload.is_empty()) {
                events.insert(E::FIN_BUT_NO_SESSION);
            }
            return
        }
        if !matches!(state, "syn_sent" | "syn_recv") {
            self.packet_flags = PacketFlags::observe(&mut self.probes, flow, dir, packet, seq, ack);
            if has_ack && packet.header.len() > 20 &&
                    PacketFlags::dsack(crate::decode::sack_blocks(&packet.header[20..]), ack) {
                self.packet_flags.insert(PacketFlags::DSACK);
            }
        }
        let us = &flow.progress[dir];
        let peer = &flow.progress[1 - dir];
        let different_seq = us.isn().is_some_and(|n| n != seq);
        let wrong_ack = peer.wire_next().is_some_and(|n| n != ack);
        let wrong_seq = us.wire_next().is_some_and(|n| n != seq);
        if state == "syn_sent" {
            if syn && !has_ack {
                if reverse { self.simultaneous = true; }
                else if different_seq || prior != ts.map(|v| v.0) {
                    if let Some(isn) = us.isn().filter(|_| policy.max_syn != 0) {
                        let q = self.alternatives.get_or_insert_with(Box::default);
                        let item = (isn, prior);
                        if Alternatives::reserve(&mut q.charge, &mut q.syn, &item, policy.max_syn, policy) &&
                                queue(&mut q.syn, item, policy.max_syn) {
                            events.insert(E::THREE_SYN_FLOOD);
                        }
                    }
                    flow.progress[0].restart(seq);
                    flow.timestamps[0] = ts.map(|v| v.0);
                }
            } else if syn && self.simultaneous && !reverse {
                if wrong_ack { events.insert(E::FOUR_SYNACK_WITH_WRONG_ACK); }
                else if different_seq { events.insert(E::FOUR_SYNACK_WITH_WRONG_SYN); }
            } else if syn && self.simultaneous && reverse && !wrong_ack {
                // A regular SYN/ACK supersedes the opposite SYN seen
                // during a possible simultaneous open.
                self.simultaneous = false;
                flow.progress[dir].restart(seq);
            } else if syn && !reverse {
                events.insert(E::THREE_SYNACK_IN_WRONG_DIRECTION);
            } else if syn && wrong_ack {
                if self.fast_open && peer.isn().is_some_and(|n| n.wrapping_add(1) == ack) {
                    events.insert(E::THREE_SYNACK_TFO_DATA_IGNORED);
                    self.ignored_syn_data = true;
                    flow.client_seq = Some(ack);
                    flow.progress[0].restart(ack.wrapping_sub(1));
                } else if self.alternatives.as_ref().is_some_and(|q|
                        q.syn.iter().any(|&(seq, _)| seq == ack.wrapping_sub(1))) {
                    flow.client_seq = Some(ack);
                    flow.progress[0].restart(ack.wrapping_sub(1));
                } else { events.insert(E::THREE_SYNACK_WITH_WRONG_ACK); }
            } else if !syn && has_ack {
                if policy.asynchronous && flow.progress[0].wire_next().is_some_and(|expected| seq != expected) {
                    events.insert(E::THREE_ASYNC_WRONG_SEQ);
                } else if !reverse && flow.flags[1] == 0 {
                    self.asymmetric = true;
                    self.asynchronous = policy.asynchronous;
                    if self.asynchronous {
                        let window = u16::from_be_bytes(packet.header[14..16].try_into().unwrap());
                        self.async_window_end = Some(seq.wrapping_add(u32::from(window)));
                        self.async_timestamp = ts.is_some() && flow.timestamps[0].is_some();
                        if !flow.progress[1].initialized() {
                            flow.progress[1].restart(ack.wrapping_sub(1));
                        }
                    }
                }
            }
            return
        }
        if state == "syn_recv" {
            if syn && has_ack {
                if !reverse && !self.simultaneous { events.insert(E::THREE_SYNACK_TOSERVER_ON_SYN_RECV); }
                else if wrong_ack { events.insert(E::THREE_SYNACK_RESEND_WITH_DIFF_ACK); }
                else if different_seq {
                    // Preserve the first reply's sequence and options until
                    // the client ACK identifies the reply it actually saw.
                    self.held_handshake = true;
                    let reply = SynAck {
                        seq, ack, window: crate::decode::word(&packet.header[14..]),
                        scale: crate::rules::window_scale(&packet.header[20..])
                            .filter(|_| peer.offered_scale().is_some()),
                        timestamp: ts.map(|v| v.0),
                    };
                    let q = self.alternatives.get_or_insert_with(Box::default);
                    if !Alternatives::reserve(&mut q.charge, &mut q.synack, &reply, policy.max_synack, policy) {
                        self.missing_synack = true;
                    } else if policy.max_synack == 0 || queue(&mut q.synack, reply, policy.max_synack) {
                        self.missing_synack = true;
                        events.insert(E::THREE_SYNACK_FLOOD);
                    }
                }
            } else if syn {
                if reverse { events.insert(E::THREE_SYN_TOCLIENT_ON_SYN_RECV); }
                else if different_seq { events.insert(E::THREE_SYN_RESEND_DIFF_SEQ_ON_SYN_RECV); }
            } else if !packet.payload.is_empty() && peer.last_ack().is_some_and(|last|
                    seq.wrapping_add(packet.payload.len() as u32).wrapping_sub(last) as i32 <= 0) {
                // An old segment cannot confirm the selected SYN/ACK.
                events.insert(E::PKT_SPURIOUS_RETRANSMISSION);
                self.held_handshake = true;
            } else if fin {
                // A FIN can finish setup, but must still acknowledge
                // the peer and fit the window announced in its SYN.
                // A SYN/ACK pickup has a peer sequence but no peer
                // window yet. Validate an advancing ACK against the
                // initial zero right edge using TCP serial arithmetic.
                let pickup = reverse && self.midstream && !self.asynchronous;
                let outside = pickup && us.last_ack().is_some_and(|last|
                    ack.wrapping_sub(last) as i32 > 0 && ack as i32 > 0);
                if !has_ack || outside || !us.accepts_ack(ack) {
                    if has_ack { events.insert(E::PKT_INVALID_ACK); }
                    events.insert(E::FIN_INVALID_ACK);
                } else if !peer.accepts_data(seq, packet.payload.len() as u32) ||
                        peer.last_ack().is_some_and(|last| (seq.wrapping_sub(last) as i32) < 0) {
                    events.insert(E::FIN_OUT_OF_WINDOW);
                }
            } else if has_ack && self.simultaneous {
                if wrong_seq { events.insert(E::FOUR_WRONG_SEQ); }
                else if wrong_ack { events.insert(E::FOUR_INVALID_ACK); }
            } else if has_ack {
                if reverse && !policy.asynchronous && !policy.inline &&
                        !self.fast_open && (self.midstream || wrong_seq || wrong_ack) {
                    // A passive capture can miss the third ACK. Require
                    // a corresponding advance on both sides before using
                    // server data to infer that the handshake completed.
                    let advances = peer.wire_next().is_some_and(|n| seq.wrapping_sub(n) as i32 > 0)
                        && us.last_ack().is_some_and(|n| ack.wrapping_sub(n) as i32 > 0);
                    if !advances {
                        events.insert(E::THREE_WRONG_SEQ_WRONG_ACK);
                        self.held_handshake = true;
                        return
                    }
                } else if reverse && self.fast_open && !wrong_seq && us.last_ack() == Some(ack) {
                    // Fast Open can deliver the first reply before a client ACK.
                } else if reverse && policy.inline && !policy.asynchronous && !policy.midstream {
                    if !packet.payload.is_empty() && !wrong_seq && us.last_ack() == Some(ack) {
                        events.insert(E::THREE_ACK_DATA_INJECT);
                    } else { events.insert(E::THREE_ACK_IN_WRONG_DIR); }
                } else if wrong_ack && !wrong_seq && !reverse {
                    let reply = self.alternatives.as_ref().and_then(|q| q.synack.iter().find(
                        |reply| reply.seq.wrapping_add(1) == ack && reply.ack == seq)).copied();
                    if let Some(reply) = reply {
                        reply.select(flow);
                    } else {
                        self.handshake_anomaly = true;
                        events.insert(E::THREE_RIGHT_SEQ_WRONG_ACK_EVASION);
                        if !policy.inline && !policy.ips && self.missing_synack {
                            // In passive mode only, a refused or evicted
                            // SYN/ACK can be inferred after validating PAWS.
                            SynAck { seq: ack.wrapping_sub(1), ack: seq, window: u16::MAX,
                                scale: us.offered_scale().map(|_| 14), timestamp: ts.map(|v| v.1) }.select(flow);
                        } else {
                            self.held_handshake = true;
                            return
                        }
                    }
                } else if wrong_seq && !reverse && (wrong_ack || !peer.accepts_data(seq, 0) ||
                        us.wire_next().is_some_and(|n| (seq.wrapping_sub(n) as i32) < 0)) {
                    // A forward jump can cover missing data only through
                    // the right edge advertised in the SYN/ACK.
                    events.insert(E::THREE_WRONG_SEQ_WRONG_ACK);
                    self.held_handshake = true;
                    return
                }
                self.missing_synack = false;
                self.alternatives = None;
            }
            return
        }
        if syn {
            if state == "closed" { return }
            let event = match (state, has_ack, reverse) {
                ("established", true, false) => E::EST_SYNACK_TOSERVER,
                ("established", true, true) if us.last_ack().or_else(|| peer.wire_next()) != Some(ack) =>
                    E::EST_SYNACK_RESEND_WITH_DIFF_ACK,
                ("established", true, true) if different_seq => E::EST_SYNACK_RESEND_WITH_DIFF_SEQ,
                ("established", true, true) if !self.confirmed => {
                    // A matching retransmission does not replace the
                    // windows already selected for an established flow.
                    self.held_handshake = true;
                    return
                }
                ("established", true, true) => E::EST_SYNACK_RESEND,
                ("established", false, true) => E::EST_SYN_TOCLIENT,
                // The established-state handler compares the SYN's ACK
                // field to the original client ISN for this diagnostic.
                ("established", false, false) if us.isn().is_some_and(|n| n != ack) => E::EST_SYN_RESEND_DIFF_SEQ,
                ("established", false, false) => E::EST_SYN_RESEND,
                _ => E::SHUTDOWN_SYN_RESEND,
            };
            events.insert(event);
            return
        }
        if state == "established" && reverse && has_ack && !fin { self.confirmed = true; }
        let size = packet.payload.len() as u32;
        if has_ack && !fin && state != "closed" && us.bad_window_update(peer, packet, seq, ack) {
            events.insert(E::PKT_BAD_WINDOW_UPDATE);
            return
        }
        if has_ack && !us.accepts_ack(ack) && !self.asynchronous {
            events.insert(E::PKT_INVALID_ACK);
            let event = match state {
                "close_wait" => E::CLOSEWAIT_INVALID_ACK,
                "closing" => E::CLOSING_INVALID_ACK,
                "fin_wait1" => E::FIN1_INVALID_ACK,
                "fin_wait2" => E::FIN2_INVALID_ACK,
                "last_ack" => E::LASTACK_INVALID_ACK,
                "time_wait" => E::TIMEWAIT_INVALID_ACK,
                _ if fin => E::FIN_INVALID_ACK,
                _ => E::EST_INVALID_ACK,
            };
            events.insert(event);
            return
        }
        if fin && !has_ack { events.insert(E::FIN_INVALID_ACK); }
        if self.asynchronous && !reverse && fin && self.async_window_end
                .is_some_and(|end| seq.wrapping_add(size).wrapping_sub(end) as i32 > 0) {
            events.insert(E::FIN_OUT_OF_WINDOW);
        }
        // A FIN must start at or after the last acknowledged byte.
        // A retransmitted data segment may start before it.
        let stale_fin = fin && state == "established" &&
            peer.last_ack().is_some_and(|last| (seq.wrapping_sub(last) as i32) < 0);
        // A bare peer ACK after an orphan FIN started the session in
        // reverse. Until more data arrives the sender has only the
        // inferred ACK boundary and no available send window.
        let unconfirmed_fin = fin && state == "established" && reverse &&
            self.reverse_pickup && !self.reversed_tuple &&
            us.last_ack().is_some_and(|last| seq != last || size != 0);
        let stale_close = fin && state == "close_wait" && size == 0 &&
            us.wire_next().is_some_and(|next| (seq.wrapping_sub(next) as i32) < 0);
        if !self.asynchronous && (stale_fin || unconfirmed_fin || stale_close || !peer.accepts_data(seq, size)) {
            if state == "close_wait" {
                events.insert(if fin { E::CLOSEWAIT_FIN_OUT_OF_WINDOW } else { E::CLOSEWAIT_ACK_OUT_OF_WINDOW });
            } else if fin { events.insert(E::FIN_OUT_OF_WINDOW); }
        }
        if size == 0 && !fin && !self.asynchronous && state == "established" &&
                us.sender_position().is_some_and(|n| (seq.wrapping_sub(n) as i32) < -1) &&
                peer.last_ack().is_some_and(|last| (seq.wrapping_sub(last) as i32) < 0) {
            events.insert(E::EST_PKT_BEFORE_LAST_ACK);
        }
        if size != 0 {
            let end = seq.wrapping_add(size);
            // The keep-alive probe can include one octet. It is identified
            // before checking whether the segment has been acknowledged.
            if size == 1 && !fin && us.wire_next() == Some(seq.wrapping_add(1)) &&
                    us.last_ack() == Some(ack) {
                self.keepalive_octet = true;
                return
            }
            // A late segment can end inside a previously acknowledged
            // hole even when it starts at next_seq. Only segments before
            // the retained window skip state dispatch altogether.
            if self.segments.as_ref().is_some_and(|s| s.before_base(dir, end)) &&
                    !self.stopped[dir] && !us.at_depth() {
                events.insert(E::PKT_SPURIOUS_RETRANSMISSION);
                self.before_base = true;
                return
            }
            let last_ack = if self.asynchronous { us.wire_next() } else { peer.last_ack() };
            if last_ack.is_some_and(|last| end.wrapping_sub(last) as i32 <= 0) {
                events.insert(E::PKT_SPURIOUS_RETRANSMISSION);
            } else if state != "established" && state != "closed" &&
                    !(fin && matches!(state, "last_ack" | "time_wait")) &&
                    us.wire_next().is_some_and(|next| end.wrapping_sub(next) as i32 <= 0) {
                events.insert(E::PKT_RETRANSMISSION);
            }
            if state == "close_wait" && events.contains(E::PKT_SPURIOUS_RETRANSMISSION) {
                events.insert(E::PKT_RETRANSMISSION);
                events.insert(E::CLOSEWAIT_PKT_BEFORE_LAST_ACK);
            }
            // An ACK may cover missing bytes. If this segment extends
            // past next_seq, it still contributes new data to the stream.
            if state == "established" && !fin && !self.asynchronous &&
                    us.wire_next().is_some_and(|next| end.wrapping_sub(next) as i32 <= 0) &&
                    peer.last_ack().is_some_and(|last| (end.wrapping_sub(last) as i32) < 0) {
                events.insert(E::EST_PKT_BEFORE_LAST_ACK);
            }
        }
        if events.contains(E::PKT_RETRANSMISSION) { return }
        if state == "fin_wait1" {
            // The initial FIN advanced next_seq by one. A repeated FIN
            // at the previous position is still inside the window.
            if fin {
                if us.wire_next().is_some_and(|next| (seq.wrapping_sub(next) as i32) < -1) ||
                        !peer.accepts_data(seq, 0) {
                    events.insert(E::FIN1_FIN_WRONG_SEQ);
                }
            } else if has_ack && !(self.midstream || self.asynchronous) && !peer.accepts_data(seq, size) {
                events.insert(E::FIN1_ACK_WRONG_SEQ);
            }
            return
        }
        if wrong_seq && has_ack && us.wire_next().is_some_and(|n| seq != n.wrapping_add(1)) {
            let event = match state {
                "closing" => E::CLOSING_ACK_WRONG_SEQ,
                "fin_wait2" if fin => E::FIN2_FIN_WRONG_SEQ,
                "fin_wait2" => E::FIN2_ACK_WRONG_SEQ,
                // A peer can acknowledge data absent from the capture.
                // The sender's FIN then lies beyond the retained prefix.
                "last_ack" if fin || peer.last_ack() == Some(seq) => return,
                "last_ack" => E::LASTACK_ACK_WRONG_SEQ,
                "time_wait" if !fin => E::TIMEWAIT_ACK_WRONG_SEQ,
                _ => return,
            };
            events.insert(event);
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn duplicate_sack_ranges_follow_tcp_order() {
        let blocks = |values: &[u32]| values.iter().flat_map(|n| n.to_be_bytes()).collect::<Vec<_>>();
        assert!(!PacketFlags::dsack(&[], 12));
        assert!(!PacketFlags::dsack(&blocks(&[12, 18, 21, 24]), 12));
        assert!(PacketFlags::dsack(&blocks(&[11, 12]), 12));
        assert!(PacketFlags::dsack(&blocks(&[14, 18, 13, 23]), 12));
        assert!(!PacketFlags::dsack(&blocks(&[14, 23, 13, 18]), 12));
        assert!(PacketFlags::dsack(&blocks(&[u32::MAX - 8, u32::MAX]), 3));
        assert!(!PacketFlags::dsack(&blocks(&[1, 8]), u32::MAX - 2));
    }

    #[test]
    fn urgent_04() {
        use crate::stream::inline_tests::Harness;
        let mut flow = crate::legacy::tcp_flow(80);
        let mut run = Harness::new(false);
        run.start(3);
        let q = flow.session.alternatives.get_or_insert_with(Box::default);
        assert!(!queue(&mut q.synack, SynAck { seq: 1000, ack: 2000, ..Default::default() }, 2));
        run.accept(3, b"ABCX", Some(4));
        assert_eq!(run.stream.pending(), b"ABC");
        run.accept(3, b"ABCD", None);
        assert_eq!(run.stream.pending(), b"ABC");
        flow.urgent = Some(Box::new(run.state));
        assert_eq!(flow.session.alternatives.as_ref().unwrap().synack.len(), 1);
        assert_eq!(flow.urgent.as_ref().unwrap().offsets(), [1, 0]);
        flow.tcp_state = "syn_recv";
        let frames = crate::legacy::tcp_exchange(80, &[]);
        let packet = crate::decode::Packet::decode(101, &frames[2], false).unwrap();
        let mut session = std::mem::take(&mut flow.session);
        let policy = crate::flow::Policy::from_config(&Default::default()).unwrap();
        session.observe(&mut flow, 0, &packet, &policy);
        assert!(session.alternatives.is_none());
        run.state = *flow.urgent.take().unwrap();
        run.accept(7, b"DEFG", None);
        assert_eq!(run.stream.pending(), b"ABCDEFG");
    }

    use super::*;

    #[test]
    fn close_wait_errors_keep_packet_ack_first() {
        let mut events = StreamEvents::CLOSEWAIT_INVALID_ACK;
        events.insert(StreamEvents::PKT_INVALID_ACK);
        assert!(events.stream_error());
        assert_eq!(events.packet_names(0).collect::<Vec<_>>(),
            ["stream.pkt_invalid_ack", "stream.closewait_invalid_ack"]);
        assert!(StreamEvents::CLOSEWAIT_ACK_OUT_OF_WINDOW.stream_error());
        assert!(!StreamEvents::PKT_INVALID_ACK.stream_error());
    }

    #[test]
    fn rejected_handshakes_are_inline_stream_errors() {
        for event in [StreamEvents::EST_SYN_RESEND, StreamEvents::EST_SYN_RESEND_DIFF_SEQ,
                StreamEvents::EST_SYNACK_RESEND, StreamEvents::EST_SYNACK_TOSERVER,
                StreamEvents::EST_SYN_TOCLIENT, StreamEvents::SHUTDOWN_SYN_RESEND] {
            assert!(event.rejected_handshake());
            assert!(event.stream_error());
        }
        assert!(StreamEvents::THREE_ASYNC_WRONG_SEQ.stream_error());
        assert!(!StreamEvents::PKT_BAD_WINDOW_UPDATE.stream_error());
    }

    #[test]
    fn event_names_include_legacy_aliases_without_duplicating_counters() {
        let mut events = StreamEvents::default();
        for name in StreamEvents::NAMES {
            let flag = StreamEvents::parse(name.strip_prefix("stream.").unwrap()).unwrap();
            assert!(!events.contains(flag));
            events.insert(flag);
        }
        assert!(events.names().eq(StreamEvents::NAMES.iter().copied()));
        assert_eq!(StreamEvents::parse("3whs_synack_resend_with_different_ack"),
            Some(StreamEvents::THREE_SYNACK_RESEND_WITH_DIFF_ACK));
        assert!(StreamEvents::parse("3whs_invalid").is_none());
    }

    #[test]
    fn standard_and_experimental_fast_open() {
        assert!(fast_open(&[1, 34, 4, 1, 2]));
        assert!(fast_open(&[254, 4, 0xf9, 0x89]));
        assert!(!fast_open(&[253, 4, 0xf9, 0x88]));
        assert!(!fast_open(&[34, 8, 0]));
        assert!(!fast_open(&[34, 3, 0]));
    }

    #[test]
    fn handshake_queues_rotate_only_distinct_entries() {
        let mut entries = Default::default();
        assert!(!queue(&mut entries, 1, 0));
        assert!(entries.is_empty());
        assert!(!queue(&mut entries, 1, 2));
        assert!(!queue(&mut entries, 2, 2));
        assert!(!queue(&mut entries, 1, 2));
        assert!(queue(&mut entries, 3, 2));
        assert_eq!(entries, [2, 3]);
    }
}
