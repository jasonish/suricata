//! Track TCP sequence space even after payload reassembly hits its depth limit.
use num_derive::FromPrimitive;

mod sack;
include!("../rust/src/detect/stream_size_native.rs");

#[derive(Default)]
pub struct Progress {
    initial: Option<u32>,
    next: u32,
    reached: bool,
    scale: Option<u8>,
    syn_window: u32,
    saw_syn: bool,
    // A midstream capture has one inferred boundary before the first
    // packet in the other direction. Keep it separate from received ACKs.
    inferred_ack: Option<u32>,
    pickup: bool,
    advertised: Option<Window>,
    sacked: sack::Tracker,
    pub(crate) stored_end: Option<u32>,
    discarded: bool,
    observed_end: Option<u32>,
    ack_seq: Option<u32>,
    fin: Option<u32>,
}

/// Last window advertised by an endpoint, covering the peer's sequence space.
#[derive(Clone, Copy)]
struct Window {
    ack: u32,
    size: u32,
    end: u32,
}

impl Window {
    fn accepts_ack(self, ack: u32) -> bool {
        let delta = ack.wrapping_sub(self.ack) as i32;
        if delta < 0 { self.size == 0 || delta.unsigned_abs() <= self.size }
        else { ack.wrapping_sub(self.end) as i32 <= 0 }
    }

    fn accepts_data(self, seq: u32, len: u32) -> bool {
        (self.size == 0 && len == 1 && seq == self.ack) ||
            seq.wrapping_add(len).wrapping_sub(self.end) as i32 <= 0
    }
}

// The initial SYN options are absent on a midstream pickup. Use the
// maximum window scale until an observed handshake supplies a value. A
// SYN/ACK without the option rules out scaling on both sides.
pub(crate) fn midstream(pair: &mut [Progress; 2], dir: usize, packet: &crate::decode::Packet) {
    if packet.header[13] & 16 != 0 {
        let ack = u32::from_be_bytes(packet.header[8..12].try_into().unwrap());
        pair[1-dir].restart(ack.wrapping_sub(1));
    }
    if packet.header[13] & 2 == 0 {
        for side in pair.iter_mut() { side.scale = Some(14); }
        // With no handshake the first observed sequence and window
        // initialize the sending stream. The peer has an ACK boundary
        // but no window until another advertisement is seen.
        let seq = u32::from_be_bytes(packet.header[4..8].try_into().unwrap());
        let size = u32::from(crate::decode::word(&packet.header[14..])) << 14;
        pair[1 - dir].inferred_ack = Some(seq);
        pair[1 - dir].syn_window = size;
        pair[dir].pickup = true;
    } else {
        // SYN/ACK pickup attributes the unscaled window to the server.
        // Both sequence spaces are known, but neither direction has an
        // established receive window yet.
        pair[dir].inferred_ack = Some(u32::from_be_bytes(packet.header[8..12].try_into().unwrap()));
        pair[1 - dir].inferred_ack = Some(u32::from_be_bytes(packet.header[4..8].try_into().unwrap()));
        pair[1 - dir].syn_window = u32::from(crate::decode::word(&packet.header[14..]));
        if let Some(scale) = crate::rules::window_scale(&packet.header[20..]) {
            pair[dir].scale = Some(scale);
            pair[1 - dir].scale = Some(14);
        }
    }
}

// On a client-only handshake the ACK identifies the absent peer's
// first byte. Keep its right edge there until a window is observed.
// The local window uses the unscaled size from this ACK.
pub(crate) fn async_ack(pair: &mut [Progress; 2], packet: &crate::decode::Packet) {
    let seq = u32::from_be_bytes(packet.header[4..8].try_into().unwrap());
    let ack = u32::from_be_bytes(packet.header[8..12].try_into().unwrap());
    let size = u32::from(crate::decode::word(&packet.header[14..]));
    // A scaling offer on the SYN is the only negotiation visible.
    if pair[0].scale.is_some() { pair[1].scale = Some(14); }
    pair[1].advertised = Some(Window { ack: seq, size, end: seq.wrapping_add(size) });
    pair[0].advertised = Some(Window { ack, size: pair[0].syn_window, end: ack });
}

// A server-only handshake starts with a SYN/ACK. Its next segment
// supplies the missing receive window. Apply the offered scale to
// that packet and use the maximum scale for subsequent updates.
pub(crate) fn async_synack(pair: &mut [Progress; 2], packet: &crate::decode::Packet) {
    let seq = u32::from_be_bytes(packet.header[4..8].try_into().unwrap());
    let ack = u32::from_be_bytes(packet.header[8..12].try_into().unwrap());
    let size = u32::from(crate::decode::word(&packet.header[14..]));
    let offered = size << pair[1].scale.unwrap_or(0);
    pair[1].advertised = Some(Window { ack, size: offered, end: 0 });
    pair[0].advertised = Some(Window { ack: seq, size, end: seq.wrapping_add(size) });
    for side in pair { side.scale = Some(14); }
}

// Without a visible peer, the sender's sequence supplies the ACK
// cursor. This does not extend the right edge of its receive window.
pub(crate) fn async_progress(pair: &mut [Progress; 2], dir: usize) {
    if let Some(next) = pair[dir].sender_position() {
        if let Some(window) = &mut pair[1 - dir].advertised {
            window.ack = advance_ack(window.ack, next, None);
        }
    }
}

fn advance_ack(previous: u32, ack: u32, base: Option<u32>) -> u32 {
    if ack.wrapping_sub(previous) as i32 > 0 && base.is_none_or(|n| ack.wrapping_sub(n) as i32 > 0) {
        ack
    } else { previous }
}

pub fn window_event(pair: &mut [Progress; 2], dir: usize, packet: &crate::decode::Packet,
                    established: bool, base: Option<u32>, memory: &crate::memory::Pool) -> Option<&'static str> {
    let header = packet.header;
    let syn = header[13] & 2 != 0;
    if syn {
        // Preserve the scale from the original SYN. A SYN/ACK
        // can only supply the other scale if the client offered it.
        let scale = crate::rules::window_scale(&header[20..]).filter(|_| {
            dir == 0 || !pair[0].saw_syn || pair[0].scale.is_some()
        });
        if scale.is_some() || pair[dir].advertised.is_none() && pair[dir].syn_window == 0 {
            pair[dir].scale = scale;
        }
        pair[dir].saw_syn = true;
        if pair[dir].inferred_ack.is_some() && pair[dir].advertised.is_none() { return None }
        pair[dir].syn_window = u32::from(crate::decode::word(&header[14..]));
    }
    if header[13] & 0x14 != 0x10 { return None }
    let seq = u32::from_be_bytes(header[4..8].try_into().unwrap());
    let ack = u32::from_be_bytes(header[8..12].try_into().unwrap());
    // Midstream SYN/ACK pickup infers the sequence but has no observed
    // peer window. A synthetic zero would reject the response and FIN.
    if syn && dir == 1 && pair[0].advertised.is_none() && pair[0].saw_syn {
        let initial = seq.wrapping_add(1);
        let size = pair[0].syn_window;
        pair[0].advertised = Some(Window { ack: initial, size, end: initial.wrapping_add(size) });
    }
    let old = pair[dir].advertised;
    if pair[1 - dir].pickup && !syn && header[13] & 1 == 0 {
        // The first server ACK establishes the previously unknown
        // window for that direction too. Later updates can shrink the
        // size but the right edge is cumulative.
        let scale_for_pickup = pair[1 - dir].scale.unwrap_or(0);
        if let Some(w) = pair[1 - dir].advertised.as_mut().filter(|w| w.size > 0) {
            w.size = u32::from(crate::decode::word(&header[14..])) << scale_for_pickup;
            w.end = w.ack.wrapping_add(w.size);
        }
    }
    if old.is_some() { pair[dir].pickup = false; }
    pair[1 - dir].pickup = false;
    if established && !syn {
        if old.is_some_and(|window| !window.accepts_ack(ack)) {
            return Some("stream.est_invalid_ack");
        }
        if pair[1 - dir].advertised.is_some_and(|w| !w.accepts_data(seq, packet.payload.len() as u32)) {
            return Some("stream.est_packet_out_of_window");
        }
    }
    let scale = if syn { 0 } else { pair[dir].scale.unwrap_or(0) };
    // In FIN_WAIT1 an ACK of earlier server data advances the
    // cumulative edge without replacing the advertised window.
    let before_fin = dir == 0 && header[13] & 3 == 0 && pair[1].fin.is_some() &&
        pair[1].wire_next().is_some_and(|seq| (ack.wrapping_sub(seq) as i32) < 0);
    let advertised = u32::from(crate::decode::word(&header[14..])) << scale;
    let size = old.filter(|_| before_fin).map_or(advertised, |window| window.size);
    let pickup = pair[dir].inferred_ack.filter(|_| !syn && pair[1 - dir].saw_syn);
    if pickup.is_some() && old.is_none() {
        // The final handshake ACK supplies both scaled windows. Leave
        // the server ACK at its ISN until the peer covers actual data.
        let peer = &mut pair[1 - dir];
        if let Some(ack) = peer.inferred_ack {
            let size = u32::from(crate::decode::word(&header[14..])) << peer.scale.unwrap_or(0);
            peer.advertised = Some(Window { ack, size, end: ack.wrapping_add(size) });
        }
    }
    let latest = if let Some(initial) = pickup {
        let base = (!pair[1 - dir].at_depth()).then(|| {
            let first = initial.wrapping_add(1);
            base.filter(|seq| seq.wrapping_sub(first) as i32 > 0).unwrap_or(first)
        });
        advance_ack(old.map_or(initial, |w| w.ack), ack, base)
    } else { old.map_or(ack, |w| advance_ack(w.ack, ack, base)) };
    let side = &mut pair[dir];
    if !syn {
        if let Some(previous) = old {
            side.sacked.update(memory, latest, size, previous.end, ack,
                crate::decode::sack_blocks(&header[20..]));
        }
    }
    let edge = latest.wrapping_add(size).wrapping_add(side.sacked.bytes());
    // An inferred data window has an existing right edge. On a
    // SYN/ACK pickup the final handshake ACK sets it from scratch.
    let previous = old.map(|w| w.end).or_else(||
        side.inferred_ack.filter(|_| !side.saw_syn && pickup.is_none())
            .map(|n| n.wrapping_add(side.syn_window)));
    let end = previous.filter(|n| n.wrapping_sub(edge) as i32 > 0).unwrap_or(edge);
    side.advertised = Some(Window { ack: latest, size, end });
    None
}

impl Progress {
    pub fn isn(&self) -> Option<u32> { self.initial }
    pub fn next_seq(&self) -> Option<u32> { self.initial.map(|_| self.next) }

    // Rules and the TCP state machine use the highest observed edge.
    // Protocol detection separately needs the contiguous prefix.
    pub(crate) fn wire_next(&self) -> Option<u32> {
        let next = self.next_seq()?;
        Some(self.observed_end.filter(|&end| end.wrapping_sub(next) as i32 > 0).unwrap_or(next))
    }

    pub(crate) fn sender_position(&self) -> Option<u32> {
        let data = self.wire_next()?;
        Some(self.ack_seq.filter(|&seq| seq.wrapping_sub(data) as i32 > 0).unwrap_or(data))
    }

    // A reported sender position is useful for window checks, but
    // cannot be promoted to data by a later cumulative ACK.
    pub(crate) fn observe_ack_seq(&mut self, seq: u32) {
        if self.sender_position().is_some_and(|n| seq.wrapping_sub(n) as i32 > 0) {
            self.ack_seq = Some(seq);
        }
    }
    // A FIN consumes one wire sequence number, never a byte of data.
    pub(crate) fn observe_edge(&mut self, end: u32) {
        if self.ack_seq.is_some_and(|seq| end.wrapping_sub(seq) as i32 >= 0) {
            self.ack_seq = None;
        }
        if self.observed_end.is_none_or(|prev| end.wrapping_sub(prev) as i32 > 0) {
            self.observed_end = Some(end);
        }
    }

    pub(crate) fn observe_fin(&mut self, seq: u32, len: u32) {
        // Data beyond a hole has not reached the receiver's FIN boundary.
        if self.fin.is_none() && self.wire_next().is_some_and(|n| seq.wrapping_sub(n) as i32 <= 0) {
            self.fin = Some(seq.wrapping_add(len));
        }
    }

    pub(crate) fn unacked_at_fin(&self, peer: &Self) -> bool {
        // An unacknowledged FIN by itself carries no stream data.
        self.fin.zip(peer.last_ack()).is_some_and(|(end, ack)| end.wrapping_sub(ack) as i32 > 0)
    }

    pub(crate) fn linux_reset(&self, peer: &Self, seq: u32) -> bool {
        let Some(fin) = self.fin else { return self.wire_next() == Some(seq) };
        // A peer may still reset at its FIN while our FIN is unacknowledged.
        let peer_closed = peer.fin.zip(self.last_ack()).is_some_and(|(last, ack)|
            ack.wrapping_sub(last) as i32 > 0);
        seq == fin.wrapping_add(1) || (seq == fin && !peer_closed)
    }

    // A client FIN does not immediately advance the byte count. In
    // CLOSE_WAIT its peer may subsequently acknowledge the FIN (or
    // previously unseen bytes). Keep that boundary through LAST_ACK.
    pub fn reset_seq(&self, peer: &Self, client_fin: bool) -> Option<u32> {
        let next = self.wire_next()?;
        if client_fin {
            if let Some(ack) = peer.last_ack().filter(|ack| (ack.wrapping_sub(next) as i32) > 0) {
                return Some(ack)
            }
        }
        Some(next)
    }

    // Reassembly confirmed a hole by observing data beyond it and
    // its acknowledgement. A subsequent FIN follows that new boundary.
    pub fn confirm_gap(&mut self, ack: u32) {
        if self.initial.is_some() && (ack.wrapping_sub(self.next) as i32) > 0 { self.next = ack; }
    }

    // A cumulative ACK can cover previously out-of-order data. Only
    // count a captured right edge here. The parser independently decides
    // whether the acknowledged range contains a capture gap.
    pub(crate) fn acknowledge_seen(&mut self, ack: u32) {
        if self.observed_end.is_some_and(|end| end.wrapping_sub(ack) as i32 >= 0) {
            self.confirm_gap(ack);
        }
    }

    // An accepted reset records sequence progress without advertising
    // more receive space or delivering unacknowledged bytes to parsers.
    pub(crate) fn reset_edge(&mut self, seq: u32) {
        if let Some(window) = &mut self.advertised {
            if seq.wrapping_sub(window.ack) as i32 > 0 { window.ack = seq; }
        }
    }

    // In ESTABLISHED a reset updates the sender's recorded window
    // without opening it for additional data.
    pub(crate) fn reset_window(&mut self, size: u16) {
        if let Some(window) = &mut self.advertised {
            window.size = u32::from(size) << self.scale.unwrap_or(0);
        }
    }

    // A closing ACK validates the ACK and updates the advertised size but
    // does not open a new receive window after the session closes.
    pub(crate) fn final_ack(&mut self, packet: &crate::decode::Packet) {
        let Some(window) = &mut self.advertised else { return };
        let ack = u32::from_be_bytes(packet.header[8..12].try_into().unwrap());
        if !window.accepts_ack(ack) { return }
        if ack.wrapping_sub(window.ack) as i32 > 0 { window.ack = ack; }
        window.size = u32::from(crate::decode::word(&packet.header[14..])) << self.scale.unwrap_or(0);
    }

    // On a data-first pickup the initial window belongs to the sender.
    // If inline detection swaps the streams on that very packet, the
    // peer's ACK boundary moves with it, without an advertised window.
    pub(crate) fn reverse_inline_pickup(&mut self) {
        if self.pickup {
            if let Some(w) = &mut self.advertised {
                w.size = 0;
                w.end = w.ack;
            }
        }
    }

    pub(crate) fn offered_scale(&self) -> Option<u8> { self.scale }

    pub(crate) fn select_synack(&mut self, seq: u32, ack: u32, window: u16, scale: Option<u8>) {
        self.restart(seq);
        self.scale = scale;
        self.syn_window = u32::from(window);
        self.advertised = Some(Window { ack, size: self.syn_window, end: ack.wrapping_add(self.syn_window) });
    }

    pub(crate) fn bad_window_update(&self, peer: &Self, packet: &crate::decode::Packet,
                                    seq: u32, ack: u32) -> bool {
        let Some(old) = self.advertised else { return false };
        let scale = self.scale.unwrap_or(0);
        let size = u32::from(crate::decode::word(&packet.header[14..])) << scale;
        let shrink = old.size.saturating_sub(size);
        // A genuine shrink must exceed the payload and the advance
        // of the ACK. Allow 32 bytes of slack on larger windows.
        shrink > packet.payload.len() as u32 &&
            self.sender_position().is_some_and(|v| seq.wrapping_sub(v) as i32 > 0) &&
            peer.sender_position().is_some_and(|v| ack.wrapping_sub(v) as i32 > 0) &&
            shrink > ack.wrapping_sub(old.ack).saturating_add(if size > 1024 { 32 } else { 0 })
    }

    pub fn last_ack(&self) -> Option<u32> { self.advertised.map(|w| w.ack).or(self.inferred_ack) }
    pub fn window(&self) -> (u32, u32, u8) {
        let scale = self.scale.unwrap_or(0);
        match self.advertised {
            // Reserve the scaled receive window for ACK validation.
            // Until another packet arrives there is no peer window to log.
            Some(w) if self.pickup => (0, w.ack, scale),
            Some(w) => (w.size, w.end, scale),
            None if self.saw_syn && self.inferred_ack.is_some() => (0, 0, scale),
            None => (self.syn_window, self.inferred_ack.map_or(0, |n| n.wrapping_add(self.syn_window)), scale),
        }
    }
    pub fn accepts_ack(&self, ack: u32) -> bool { self.advertised.is_none_or(|w| w.accepts_ack(ack)) }
    pub fn accepts_data(&self, seq: u32, size: u32) -> bool {
        self.advertised.is_none_or(|w| w.accepts_data(seq, size))
    }

    pub(crate) fn discarded(&mut self) { self.discarded = true; }
    pub(crate) fn has_discarded_data(&self) -> bool { self.discarded }

    pub(crate) fn missing_tail(&self) -> bool {
        // Reassembly depth supplies a deliberate EOF. A past allocation
        // failure must not classify the rest of the wire stream as lost.
        !self.reached && self.discarded && self.observed_end.zip(self.stored_end).is_some_and(|(end, stored)| {
            // The wire cursor may include the FIN acknowledged by the
            // peer. Only payload beyond the retained edge is missing.
            let fin = u32::from(self.fin == Some(end.wrapping_sub(1)));
            end.wrapping_sub(fin).wrapping_sub(stored) as i32 > 0
        })
    }

    // No FIN can deliver application EOF for an unretained tail,
    // including a direction whose first payload could not be stored.
    pub(crate) fn missing_data_at_eof(&self) -> bool {
        self.missing_tail() || self.discarded && self.stored_end.is_none()
    }

    // A TCP ACK can cover data the reassembly window never stored.
    // Only the retained prefix can release bytes from that window.
    pub(crate) fn prune_edge(&self, ack: u32) -> Option<u32> {
        // The ACK for the FIN advances sequence space, not the
        // storage offset. Keep the buffer at the final byte.
        let ack = self.fin.filter(|&fin| ack == fin.wrapping_add(1)).unwrap_or(ack);
        if !self.discarded { return Some(ack) }
        let end = self.stored_end?;
        Some(if ack.wrapping_sub(end) as i32 > 0 { end } else { ack })
    }

    pub(crate) fn retained(&mut self, seq: u32, len: usize) {
        if self.reached { return }
        let end = seq.wrapping_add(len as u32);
        if len != 0 && self.stored_end.is_none_or(|prev| end.wrapping_sub(prev) as i32 > 0) {
            self.stored_end = Some(end);
        }
    }

    pub fn restart(&mut self, isn: u32) {
        self.fin = None;
        self.stored_end = None;
        self.discarded = false;
        self.observed_end = None;
        self.ack_seq = None;
        self.initial = Some(isn);
        self.next = isn.wrapping_add(1);
    }

    pub fn updates_timestamp(&self, peer: &Self, seq: u32, len: u32, ack: u32) -> bool {
        // RFC 7323 section 5.3. A retransmit entirely before the ACK edge
        // cannot advance TS.Recent, nor can a segment beyond a gap.
        peer.advertised.is_some_and(|w| w.ack.wrapping_sub(seq) <= len) &&
            self.advertised.is_none_or(|w| ack.wrapping_sub(w.ack) as i32 >= 0)
    }

    // Sequence tracking advances even if segment allocation failed.
    // An ACK by itself never supplies the missing payload to a probe.
    fn probe_size(&self) -> u32 {
        let bytes = self.size().saturating_sub(1);
        if !self.discarded { return bytes }
        let Some((end, isn)) = self.stored_end.zip(self.initial) else { return 0 };
        let stored = end.wrapping_sub(isn.wrapping_add(1)) as i32;
        bytes.min(stored.max(0) as u32)
    }

    /// Protocol detection consumes only the contiguous prefix available
    /// to the parser. Passive inspection waits for the peer's ACK.
    pub fn detection_bytes(&self, peer: &Self, inline: bool) -> u32 {
        let bytes = self.probe_size();
        if inline { return bytes }
        let (Some(isn), Some(window)) = (self.initial, peer.advertised) else { return 0 };
        let acked = window.ack.wrapping_sub(isn.wrapping_add(1)) as i32;
        bytes.min(acked.max(0) as u32)
    }

    pub fn detection_limit_exceeded(&self, peer: &Self, depth: usize) -> bool {
        let limit = peer.advertised.map_or(0, |w| w.size as usize).min(depth).max(100000);
        let bytes = self.probe_size() as usize;
        bytes > limit * 2 || (bytes > limit && peer.probe_size() == 0)
    }

    pub fn initialized(&self) -> bool { self.initial.is_some() }

    pub fn at_depth(&self) -> bool { self.reached }

    pub fn observe(&mut self, seq: u32, syn: bool, len: u32) {
        // A midstream pickup uses a synthetic ISN immediately before the data.
        let first = *self.initial.get_or_insert_with(|| {
            self.next = seq;
            if syn { seq } else { seq.wrapping_sub(1) }
        });
        if syn && seq != first { return }
        let end = seq.wrapping_add(u32::from(syn)).wrapping_add(len);
        if len > 0 { self.observe_edge(end); }
        if seq.wrapping_sub(self.next) as i32 <= 0 && end.wrapping_sub(self.next) as i32 > 0 {
            self.next = end;
        }
    }

    // A segment crossing the limit stops reassembly for this direction,
    // but sequence accounting continues for stream_size and later ACKs.
    pub(crate) fn past_depth(&self, seq: u32, len: usize, depth: usize) -> bool {
        if depth == 0 || len == 0 { return false }
        let Some(first) = self.initial else { return false };
        let offset = seq.wrapping_sub(first.wrapping_add(1)) as i32;
        (i64::from(offset) + len as i64).max(0) as u64 > depth as u64
    }

    // StreamTcpReassembleCheckDepth also requires the segment to
    // start strictly below ISN + depth. A single byte at that point
    // fails the start check without crossing the end of the window.
    pub(crate) fn last_depth_byte(&self, packet: &crate::decode::Packet, depth: usize) -> bool {
        if packet.payload.len() != 1 || depth == 0 { return false }
        let seq = u32::from_be_bytes(packet.header[4..8].try_into().unwrap())
            .wrapping_add(u32::from(packet.header[13] & 2 != 0));
        self.initial.is_some_and(|isn| seq == isn.wrapping_add(depth as u32))
    }

    pub fn crosses_depth(&mut self, seq: u32, len: usize, depth: usize) -> bool {
        if self.reached { return false }
        self.reached = self.past_depth(seq, len, depth);
        self.reached
    }

    fn size(&self) -> u32 {
        self.initial.map_or(0, |start| self.next.wrapping_sub(start))
    }
}

impl DetectStreamSizeData {
    pub fn matches(&self, streams: &[Progress; 2]) -> bool {
        use DetectStreamSizeDataFlags::*;
        let test = |s: &Progress| {
            let size = s.isn().zip(s.wire_next()).map_or(0, |(isn, end)| end.wrapping_sub(isn));
            detect_match_uint(&self.du32, size)
        };
        match self.flags {
            StreamSizeServer => test(&streams[1]),
            StreamSizeClient => test(&streams[0]),
            StreamSizeBoth => streams.iter().all(test),
            StreamSizeEither => streams.iter().any(test),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // DetectStreamSizeParseTest01..04 in src/detect-stream_size.c.
    #[test]
    fn parse01() {
        let test = detect_parse_stream_size("server,<,6").unwrap().1;
        assert_eq!(test.flags, DetectStreamSizeDataFlags::StreamSizeServer);
        assert_eq!(test.du32.mode, DetectUintMode::DetectUintModeLt);
        assert_eq!(test.du32.arg1, 6);
    }

    #[test]
    fn parse02() { assert!(detect_parse_stream_size("invalidoption,<,6").is_err()); }

    fn client_size(text: &str, initial: u32) -> bool {
        let test = detect_parse_stream_size(text).unwrap().1;
        assert_eq!(test.flags, DetectStreamSizeDataFlags::StreamSizeClient);
        assert_eq!(test.du32.mode, DetectUintMode::DetectUintModeGt);
        assert_eq!(test.du32.arg1, 8);
        let client = Progress { initial: Some(initial), next: 20, ..Default::default() };
        test.matches(&[client, Progress::default()])
    }

    #[test]
    fn parse03() { assert!(client_size("client,>,8", 10)); }

    #[test]
    fn parse04() { assert!(!client_size(" client , > , 8 ", 12)); }

    #[test]
    fn probes_ignore_unstored_bytes_after_a_pool_miss() {
        let mut side = Progress::default();
        let peer = Progress { advertised: Some(Window { ack: 220_001, size: 4000, end: 224_001 }),
            ..Default::default() };
        side.observe(0, true, 0);
        side.observe(1, false, 4);
        side.retained(1, 4);
        side.observe(5, false, 210_000);
        side.discarded();
        assert_eq!(side.size(), 210_005);
        assert_eq!(side.prune_edge(3), Some(3));
        assert_eq!(side.prune_edge(210_005), Some(5));
        assert_eq!(side.detection_bytes(&peer, false), 4);
        assert_eq!(side.detection_bytes(&peer, true), 4);
        assert!(!side.detection_limit_exceeded(&peer, 0));
        side.retained(5, 16);
        assert_eq!(side.detection_bytes(&peer, true), 20);
        side.restart(12);
        assert_eq!(side.prune_edge(22), Some(22));
        side.discarded();
        assert_eq!(side.prune_edge(22), None);
        assert_eq!(side.detection_bytes(&peer, true), 0);
    }

    #[test]
    fn missing_tail_can_be_filled_by_retransmission() {
        let mut side = Progress::default();
        side.observe(u32::MAX - 5, false, 8);
        side.discarded();
        assert!(side.missing_data_at_eof());
        side.retained(u32::MAX - 5, 4);
        assert!(side.missing_data_at_eof());
        side.retained(u32::MAX - 1, 4);
        assert!(!side.missing_data_at_eof());
        assert!(side.has_discarded_data());
    }

    #[test]
    fn fin_ack_does_not_create_a_new_missing_tail() {
        for initial in [10, u32::MAX - 3] {
            let mut side = Progress::default();
            side.observe(initial, false, 4);
            side.discarded();
            let fin = initial.wrapping_add(4);
            side.observe_fin(fin, 0);
            side.observe_edge(fin.wrapping_add(1));
            side.retained(initial, 3);
            assert!(side.missing_tail());
            side.retained(initial, 4);
            assert!(!side.missing_tail());
        }
    }

    #[test]
    fn probe_bytes_follow_ack_across_wrap() {
        let mut side = Progress::default();
        let mut peer = Progress::default();
        side.observe(u32::MAX - 1, true, 0);
        side.observe(u32::MAX, false, 20);
        assert_eq!(side.detection_bytes(&peer, false), 0);
        assert_eq!(side.detection_bytes(&peer, true), 20);
        peer.advertised = Some(Window { ack: 15, size: 100, end: 115 });
        assert_eq!(side.detection_bytes(&peer, false), 16);
        peer.advertised.as_mut().unwrap().ack = 35;
        assert_eq!(side.detection_bytes(&peer, false), 20);
        peer.advertised.as_mut().unwrap().ack = u32::MAX - 1;
        assert_eq!(side.detection_bytes(&peer, false), 0);
    }

    #[test]
    fn timestamp_ack_edge() {
        let peer = Progress { advertised: Some(Window { ack: 1, size: 10, end: 11 }), ..Default::default() };
        let side = Progress { advertised: Some(Window { ack: 10, size: 10, end: 20 }), ..Default::default() };
        assert!(side.updates_timestamp(&peer, u32::MAX, 2, 10));
        assert!(side.updates_timestamp(&peer, 1, 0, 11));
        assert!(!side.updates_timestamp(&peer, 1, 0, 9));
        assert!(!side.updates_timestamp(&peer, 2, 1, 10));
        assert!(!side.updates_timestamp(&peer, u32::MAX, 1, 10));
    }

    #[test]
    fn reset_after_client_fin_follows_acknowledged_sequence() {
        let mut client = Progress::default();
        client.observe(u32::MAX - 1, true, 0);
        let mut server = Progress::default();
        assert_eq!(client.reset_seq(&server, true), Some(u32::MAX));
        server.advertised = Some(Window { ack: 0, size: 16, end: 16 });
        assert_eq!(client.reset_seq(&server, true), Some(0));
        assert_eq!(client.reset_seq(&server, false), Some(u32::MAX));
        assert_eq!(client.next_seq(), Some(u32::MAX));
    }

    #[test]
    fn ack_can_confirm_a_captured_out_of_order_suffix() {
        let mut side = Progress::default();
        side.observe(u32::MAX - 4, true, 0);
        side.observe(0, false, 4);
        side.observe(u32::MAX - 3, false, 4);
        assert_eq!(side.next_seq(), Some(0));
        side.acknowledge_seen(10);
        assert_eq!(side.next_seq(), Some(0));
        side.acknowledge_seen(4);
        assert_eq!(side.next_seq(), Some(4));
    }

    #[test]
    fn size_counts_an_out_of_order_segment_without_delivering_the_gap() {
        let mut pair = [Progress::default(), Progress::default()];
        pair[0].observe(100, true, 0);
        pair[0].observe(101, false, 4);
        pair[0].observe(1305, false, 1200);
        assert_eq!(pair[0].wire_next(), Some(2505));
        assert_eq!(pair[0].detection_bytes(&pair[1], true), 4);
        assert!(detect_parse_stream_size("client,=,2405").unwrap().1.matches(&pair));
        pair[0].observe(105, false, 1200);
        assert_eq!(pair[0].wire_next(), Some(2505));
        pair[0].acknowledge_seen(2505);
        assert_eq!(pair[0].detection_bytes(&pair[1], true), 2404);
    }

    #[test]
    fn acknowledged_fin_does_not_extend_detection_payload() {
        let frames = crate::legacy::tcp_exchange(12345, &[
            (false, b"0123456789abcdef"), (true, b"fedcba9876543210"),
        ]);
        let mut policy = crate::flow::Policy::from_config(&Default::default()).unwrap();
        policy.ips = true;
        let out = crate::legacy::replay_with(101, &frames,
            &["alert tcp any any -> any any (stream_size:client,=,18; sid:1;)"], policy, true);
        assert!(out.protocols.iter().all(|p| p[0] == "unknown"));
        assert!(!out.sids.is_empty());
    }

    #[test]
    fn advertised_window_wrap_and_probe() {
        let window = Window { ack: u32::MAX - 2, size: 10, end: 7 };
        assert!(window.accepts_ack(7));
        assert!(!window.accepts_ack(8));
        assert!(!window.accepts_ack(u32::MAX - 13));
        assert!(window.accepts_data(u32::MAX, 8));
        assert!(!window.accepts_data(u32::MAX, 9));
        let closed = Window { ack: 9, size: 0, end: 9 };
        assert!(closed.accepts_data(9, 1));
        assert!(!closed.accepts_data(9, 2));
    }

    #[test]
    fn selective_ack_extends_the_window_until_cumulative_ack() {
        let pool = crate::memory::Pool::new(64);
        use crate::decode::Packet;
        let frames = crate::legacy::tcp_exchange(80, &[(false, b"test")]);
        let mut packet = Packet::decode(101, &frames[3], false).unwrap();
        let mut pair = [Progress::default(), Progress::default()];
        let mut header = packet.header[..20].to_vec();
        header[8..12].copy_from_slice(&100u32.to_be_bytes());
        header[14..16].copy_from_slice(&50u16.to_be_bytes());
        packet.header = &header;
        assert_eq!(window_event(&mut pair, 0, &packet, true, None, &pool), None);
        assert_eq!(pair[0].window(), (50, 150, 0));
        let mut selective = header.clone();
        selective[12] = 8 << 4;
        selective.extend_from_slice(&[1, 1, 5, 10, 0, 0, 0, 110, 0, 0, 0, 130]);
        packet.header = &selective;
        for _ in 0..2 {
            assert_eq!(window_event(&mut pair, 0, &packet, true, None, &pool), None);
            assert_eq!(pair[0].window(), (50, 170, 0));
        }
        assert!(pair[0].accepts_ack(170));
        assert!(!pair[0].accepts_ack(171));
        let mut header = header.clone();
        header[8..12].copy_from_slice(&120u32.to_be_bytes());
        packet.header = &header;
        assert_eq!(window_event(&mut pair, 0, &packet, true, None, &pool), None);
        assert_eq!(pair[0].window(), (50, 180, 0));
        assert_eq!(pair[0].sacked.bytes(), 10);
        assert_eq!(pair[1].sacked.bytes(), 0);
    }

    #[test]
    fn pickup_synack_seeds_both_windows_at_the_final_ack() {
        let mut pair = [Progress::default(), Progress::default()];
        let mut frames = crate::legacy::tcp_exchange(80, &[]);
        frames[2][34..36].copy_from_slice(&180u16.to_be_bytes());
        let synack = crate::decode::Packet::decode(101, &frames[1], false).unwrap();
        let ack = crate::decode::Packet::decode(101, &frames[2], false).unwrap();
        let memory = crate::memory::Pool::new(0);
        midstream(&mut pair, 1, &synack);
        assert_eq!(window_event(&mut pair, 1, &synack, false, None, &memory), None);
        assert_eq!(pair[0].last_ack(), Some(400));
        assert_eq!(pair[1].last_ack(), Some(101));
        assert_eq!(pair[0].window(), (32768, 33168, 0));
        assert_eq!(pair[1].window(), (0, 0, 0));
        assert_eq!(window_event(&mut pair, 0, &ack, false, None, &memory), None);
        assert_eq!(pair[0].window(), (180, 580, 0));
        assert_eq!(pair[1].window(), (180, 281, 0));
    }

    #[test]
    fn a_missing_syn_does_not_advertise_a_zero_window() {
        let mut pair = [Progress::default(), Progress::default()];
        let frames = crate::legacy::tcp_exchange(80, &[]);
        let synack = crate::decode::Packet::decode(101, &frames[1], false).unwrap();
        midstream(&mut pair, 1, &synack);
        window_event(&mut pair, 1, &synack, false, None, &crate::memory::Pool::new(0));
        assert_eq!(pair[0].wire_next(), Some(101));
        assert!(pair[0].accepts_data(401, 259));
        assert!(pair[0].accepts_data(660, 0));
    }

    #[test]
    fn inline_pickup_keeps_the_unadvertised_peer_boundary_after_reversal() {
        let frames = crate::legacy::tcp_exchange(80, &[(true, b"test")]);
        let packet = crate::decode::Packet::decode(101, &frames[3], false).unwrap();
        let ack = u32::from_be_bytes(packet.header[8..12].try_into().unwrap());
        let mut pair = [Progress::default(), Progress::default()];
        midstream(&mut pair, 1, &packet);
        let memory = crate::memory::Pool::new(0);
        assert_eq!(window_event(&mut pair, 1, &packet, false, None, &memory), None);
        pair[1].reverse_inline_pickup();
        assert!(pair[1].accepts_ack(ack));
        assert!(!pair[1].accepts_ack(ack + 1));
        assert_eq!(pair[1].window(), (0, ack, 14));
        assert_eq!(window_event(&mut pair, 1, &packet, false, None, &memory), None);
        assert!(pair[1].accepts_ack(ack + 1));
    }

    #[test]
    fn midstream_peer_ack_exceeds_unscaled_window() {
        use crate::decode::Packet;
        let frames = crate::legacy::tcp_exchange(80, &[(false, b"test")]);
        let mut packet = Packet::decode(101, &frames[3], false).unwrap();
        let mut header = packet.header.to_vec();
        header[14..16].copy_from_slice(&251u16.to_be_bytes());
        packet.header = &header;
        let mut pair = [Progress::default(), Progress::default()];
        midstream(&mut pair, 0, &packet);
        assert_eq!(window_event(&mut pair, 0, &packet, false, None, &crate::memory::Pool::new(0)), None);
        let ack = u32::from_be_bytes(header[8..12].try_into().unwrap());
        assert!(pair[0].accepts_ack(ack + 276));
        assert!(!pair[0].accepts_ack(ack + (251 << 14) + 1));
        let synack = Packet::decode(101, &frames[1], false).unwrap();
        let mut pair = [Progress::default(), Progress::default()];
        midstream(&mut pair, 1, &synack);
        assert!(pair.iter().all(|side| side.scale.is_none()));
    }

    #[test]
    fn depth_after_an_allocation_failure_delivers_eof() {
        let mut side = Progress::default();
        side.observe(0, true, 0);
        side.observe(1, false, 4);
        side.retained(1, 4);
        side.observe(5, false, 2);
        side.discarded();
        assert!(side.missing_tail());
        side.retained(5, 2);
        assert!(!side.missing_tail());
        side.observe(7, false, 4);
        assert!(side.crosses_depth(7, 4, 8));
        side.retained(7, 4);
        assert_eq!(side.stored_end, Some(7));
        assert!(!side.missing_data_at_eof());
    }

    #[test]
    fn last_byte_at_depth_is_skipped_without_a_depth_event() {
        let frames = crate::legacy::tcp_exchange(80, &[(false, b"x")]);
        let mut packet = crate::decode::Packet::decode(101, &frames[3], false).unwrap();
        let mut header = packet.header.to_vec();
        header[4..8].copy_from_slice(&1u32.to_be_bytes());
        packet.header = &header;
        let mut side = Progress::default();
        side.observe(u32::MAX - 2, true, 0);
        assert!(side.last_depth_byte(&packet, 4));
        assert!(!side.crosses_depth(1, 1, 4));
        assert!(!side.last_depth_byte(&packet, 0));
        assert!(!side.last_depth_byte(&packet, 5));
        packet.payload = b"xy";
        assert!(!side.last_depth_byte(&packet, 4));
        assert!(side.crosses_depth(1, 2, 4));
    }

    #[test]
    fn depth_wrap_retransmission_and_progress() {
        let mut side = Progress::default();
        side.observe(u32::MAX - 2, true, 0);
        side.observe(u32::MAX - 1, false, 4);
        assert!(!side.crosses_depth(u32::MAX - 1, 4, 4));
        assert!(!side.crosses_depth(u32::MAX - 1, 2, 4));
        assert!(side.crosses_depth(2, 2, 4));
        assert!(!side.crosses_depth(2, 2, 4));
        side.observe(2, false, 2);
        assert_eq!(side.size(), 7);
    }

    #[test]
    fn stream_size_wrap_and_retransmission() {
        let mut pair = [Progress::default(), Progress::default()];
        pair[0].observe(u32::MAX - 1, true, 0);
        pair[0].observe(u32::MAX, false, 12);
        pair[0].observe(0, false, 8);
        pair[1].observe(100, true, 0);
        for expr in ["client,=,13", "server,=,1", "both,>,0", "either, >=, 13"] {
            assert!(detect_parse_stream_size(expr).unwrap().1.matches(&pair));
        }
        assert!(!detect_parse_stream_size("both,>,1").unwrap().1.matches(&pair));
        assert!(detect_parse_stream_size("both,>,4294967296").is_err());
    }

    #[test]
    fn tcp_46() {
        let base = 1001u32 + 4096;
        let previous = base + i32::MAX as u32 - 1;
        let ack = previous + 1 + 8192;
        let mut flow = crate::legacy::tcp_flow(80);
        flow.session.stopped[0] = true;
        assert!(flow.progress[0].crosses_depth(base, 20, 4096));
        let mut stream = crate::stream::Budget::default().stream();
        stream.expect(base);
        flow.streams[0] = Some(Box::new(stream));
        let active = crate::stream::ack_base(&flow, 0, false);
        assert_eq!(active, None);
        assert_eq!(advance_ack(previous, ack, active), ack);
    }

    #[test]
    fn tcp_47() {
        let base = 1001u32 + 4096;
        let previous = base + i32::MAX as u32 - 1;
        let ack = previous + 1 + 8192;
        let mut flow = crate::legacy::tcp_flow(80);
        let mut stream = crate::stream::Budget::default().stream();
        stream.expect(base);
        flow.streams[0] = Some(Box::new(stream));
        let active = crate::stream::ack_base(&flow, 0, false);
        assert_eq!(active, Some(base));
        assert_eq!(advance_ack(previous, ack, active), previous);
    }

    #[test]
    fn inline_ack_accepts_bytes_already_consumed_by_the_parser() {
        let mut flow = crate::legacy::tcp_flow(443);
        flow.progress[1].select_synack(500, 1001, 65535, None);
        let mut stream = crate::stream::Budget::default().stream();
        stream.expect(1518);
        flow.streams[0] = Some(Box::new(stream));
        let base = crate::stream::ack_base(&flow, 0, true);
        assert_eq!(base, Some(1001));
        assert_eq!(advance_ack(1001, 1518, base), 1518);
        assert_eq!(advance_ack(1001, 1000, base), 1001);
    }

    #[test]
    fn tcp_48() {
        let base = 1001u32 + 4096;
        let previous = base.wrapping_sub(8192);
        let ack = base.wrapping_sub(4096);
        assert!(ack.wrapping_sub(previous) as i32 > 0);
        assert!((ack.wrapping_sub(base) as i32) < 0);
        assert_eq!(advance_ack(previous, ack, None), ack);
        assert_eq!(advance_ack(ack, previous, None), ack);
    }
}
