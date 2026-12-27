//! TCP urgent-data policy. Keep packet headers in wire sequence space for
//! packet rules and translate both directions together for stream consumers.
use crate::decode::{Packet, word};
use anyhow::{Result, bail};
use std::collections::BTreeMap;

#[derive(Clone, Copy, PartialEq)]
enum Mode { Inline, Drop, Gap, Oob }

#[derive(Clone, Copy)]
pub struct Policy {
    mode: Mode,
    limit: Mode,
}

impl Mode {
    fn name(self) -> &'static str {
        match self {
            Self::Inline => "inline",
            Self::Drop => "drop",
            Self::Gap => "gap",
            Self::Oob => "oob",
        }
    }
}

impl Policy {
    // The stream's inline setting controls rejection before TCP state
    // processing. The IPS run mode separately controls the wire verdict.
    pub(crate) fn early_drop(self, flags: u8, inline: bool) -> bool {
        inline && self.mode == Mode::Drop && flags & 32 != 0
    }

    pub(crate) fn names(self) -> (&'static str, Option<&'static str>) {
        (self.mode.name(), (self.mode == Mode::Oob).then(|| self.limit.name()))
    }

    pub fn load(config: &BTreeMap<String, String>) -> Result<Self> {
        let parse = |key: &str, default| Ok(match config.get(key).map(String::as_str) {
            None => default,
            Some("inline") => Mode::Inline,
            Some("drop") => Mode::Drop,
            Some("gap") => Mode::Gap,
            Some("oob") if default == Mode::Oob => Mode::Oob,
            Some(other) => bail!("{key}: invalid value '{other}'"),
        });
        let mode = parse("stream.reassembly.urgent.policy", Mode::Oob)?;
        let limit = if mode == Mode::Oob {
            parse("stream.reassembly.urgent.oob-limit-policy", Mode::Drop)?
        } else { Mode::Drop };
        Ok(Self { mode, limit })
    }
}

// Positions are wire sequence numbers. The running total survives
// compaction of old positions once the stream has slid past them.
const MAX_MOVED: usize = 256;
const STEP: usize = 8;
const LIMIT: usize = u16::MAX as usize;

#[derive(Default)]
struct Holes {
    points: Vec<u32>,
    total: usize,
    pending: Option<u32>,
    charge: Option<crate::memory::Charge>,
}

#[derive(Default)]
pub struct State {
    sides: [Holes; 2],
    pub acknowledged: [usize; 2],
}

#[derive(Default)]
pub struct Scratch {
    header: Vec<u8>,
    bytes: Vec<u8>,
}

#[derive(Default)]
pub struct Outcome {
    pub drop: bool,
    pub gap: bool,
    pub reached: bool,
    pub refused: bool,
    pub oob: bool,
}

#[derive(Clone, Copy)]
pub(crate) struct Receiver<'a> {
    pub linux: bool,
    pub last_ack: Option<u32>,
    pub stored: Option<u32>,
    pub base: Option<u32>,
    pub memory: &'a crate::memory::Pool,
}

fn earlier(a: u32, b: u32) -> bool { (a.wrapping_sub(b) as i32) < 0 }

fn before(points: &[u32], seq: u32) -> usize {
    points.partition_point(|&pos| earlier(pos, seq))
}

impl Holes {
    fn shift(&self, seq: u32) -> usize {
        self.total - self.points.len() + before(&self.points, seq)
    }

    fn stored(&self, seq: u32, edge: Option<u32>) -> bool {
        edge.is_some_and(|end| earlier(seq.wrapping_sub(self.shift(seq) as u32), end))
    }

    fn fold(&mut self, base: u32) {
        if self.pending.is_some_and(|pos| earlier(pos, base)) { self.pending = None; }
        let n = before(&self.points, base);
        if n == 0 { return }
        self.points.drain(..n);
        if self.points.is_empty() && self.points.capacity() > STEP {
            if let Some(charge) = &mut self.charge {
                charge.release(self.points.capacity() * size_of::<u32>());
            }
            self.points = Vec::new();
        }
    }

    fn window(&self, seq: u32, len: usize) -> &[u32] {
        let start = before(&self.points, seq);
        let end = before(&self.points, seq.wrapping_add(len as u32));
        if end <= start || end - start > len { return &[] }
        let positions = &self.points[start..end];
        let mut last = None;
        for &pos in positions {
            let offset = pos.wrapping_sub(seq) as usize;
            if offset >= len || last.is_some_and(|prev| prev >= offset) { return &[] }
            last = Some(offset);
        }
        positions
    }

    fn claim(&mut self, receiver: Receiver) -> bool {
        if self.charge.is_none() { self.charge = receiver.memory.claim(size_of::<Self>()); }
        self.charge.is_some()
    }

    fn insert(&mut self, at: usize, seq: u32, receiver: Receiver) -> bool {
        if !self.claim(receiver) { return false }
        if self.points.len() == self.points.capacity() {
            let add = self.points.len().max(STEP);
            let charge = self.charge.as_mut().unwrap();
            if !charge.grow(add * size_of::<u32>()) { return false }
            if self.points.try_reserve_exact(add).is_err() {
                charge.release(add * size_of::<u32>());
                return false
            }
        }
        self.points.insert(at, seq);
        self.total += 1;
        true
    }

    fn observe(&mut self, packet: &Packet, seq: u32, receiver: Receiver,
               policy: Policy, outcome: &mut Outcome) {
        if let Some(base) = receiver.base { self.fold(base); }
        let urgent = packet.header[13] & 32 != 0;
        if matches!(policy.mode, Mode::Drop | Mode::Inline) { return }
        let len = packet.payload.len();
        if len == 0 && receiver.last_ack.is_some_and(|ack| earlier(seq, ack)) { return }
        let ptr = usize::from(word(&packet.header[18..]));
        // Linux interprets a zero pointer as the first byte and can
        // announce a future urgent byte even on an empty ACK.
        let pos = seq.wrapping_add(ptr.saturating_sub(1) as u32);
        let replaces = urgent && (receiver.linux || (ptr > 0 && ptr <= len)) &&
            self.pending.is_none_or(|previous| earlier(previous, pos));
        if replaces {
            self.pending = None;
            if ptr > len || len == 0 {
                if policy.mode == Mode::Oob && self.total < LIMIT {
                    if self.stored(pos, receiver.stored) { outcome.refused = true; }
                    else if self.claim(receiver) { self.pending = Some(pos); }
                }
                return
            }
            if policy.mode == Mode::Gap { outcome.gap = true; return }
        }
        let pos = if replaces { pos } else {
            let Some(pending) = self.pending else { return };
            if len == 0 || !earlier(pending, seq.wrapping_add(len as u32)) { return }
            self.pending = None;
            pending
        };
        let at = before(&self.points, pos);
        if self.points.get(at) == Some(&pos) { return }
        outcome.oob = replaces;
        if self.total == LIMIT || self.points.len() - at > MAX_MOVED {
            outcome.reached = self.total != LIMIT;
            if replaces {
                outcome.drop = policy.limit == Mode::Drop;
                // A packet refused by the out-of-band limit leaves a
                // reassembly gap in IDS too, without an inline verdict.
                outcome.gap = outcome.drop || policy.limit == Mode::Gap;
                if outcome.drop { outcome.oob = false; }
            }
        } else if self.stored(pos, receiver.stored) {
            outcome.refused = true;
        } else if self.insert(at, pos, receiver) {
            outcome.oob = true;
            outcome.reached = self.total == LIMIT;
        } else if replaces {
            outcome.reached = true;
        } else {
            outcome.refused = true;
        }
    }
}

fn copy_between_holes(bytes: &mut Vec<u8>, seq: u32, input: &[u8], positions: &[u32]) {
    let mut start = 0;
    for &position in positions {
        let i = position.wrapping_sub(seq) as usize;
        bytes.extend_from_slice(&input[start..i]);
        start = i + 1;
    }
    bytes.extend_from_slice(&input[start..]);
}

impl State {
    pub fn offsets(&self) -> [usize; 2] {
        [self.sides[0].total, self.sides[1].total]
    }

    pub(crate) fn reverse(&mut self) {
        self.sides.swap(0, 1);
        self.acknowledged.swap(0, 1);
    }

    // Apply stream edits back to the captured byte positions. A late
    // retransmission still contains the original out-of-band bytes.
    pub(crate) fn normalize(&self, dir: usize, seq: u32, data: &[u8],
            rewrite: impl FnOnce(u32, &[u8]) -> Option<Vec<u8>>) -> Option<Vec<u8>> {
        let side = &self.sides[dir];
        let adjusted = seq.wrapping_sub(side.shift(seq) as u32);
        let skipped = side.window(seq, data.len());
        if skipped.is_empty() { return rewrite(adjusted, data) }
        let mut bytes = Vec::with_capacity(data.len() - skipped.len());
        copy_between_holes(&mut bytes, seq, data, skipped);
        let edited = rewrite(adjusted, &bytes)?;
        let mut result = data.to_vec();
        let mut start = 0;
        for (index, end) in skipped.iter().map(|&p| p.wrapping_sub(seq) as usize)
                .chain([data.len()]).enumerate() {
            result[start..end].copy_from_slice(&edited[start - index..end - index]);
            start = end + 1;
        }
        Some(result)
    }

    pub(crate) fn translate<'a>(&mut self, mut packet: Packet<'a>, dir: usize, policy: Policy,
                         receiver: Receiver, scratch: &'a mut Scratch) -> (Packet<'a>, Outcome) {
        let mut outcome = Outcome::default();
        let seq = u32::from_be_bytes(packet.header[4..8].try_into().unwrap());
        let ack = u32::from_be_bytes(packet.header[8..12].try_into().unwrap());
        let peer_shift = self.sides[1 - dir].shift(ack);
        if packet.header[13] & 16 != 0 {
            self.acknowledged[1-dir] = self.acknowledged[1-dir].max(peer_shift);
        }
        let side = &mut self.sides[dir];
        side.observe(&packet, seq, receiver, policy, &mut outcome);
        let start = side.shift(seq);
        if start != 0 || peer_shift != 0 {
            scratch.header.clear();
            scratch.header.extend_from_slice(packet.header);
            scratch.header[4..8].copy_from_slice(&seq.wrapping_sub(start as u32).to_be_bytes());
            scratch.header[8..12].copy_from_slice(&ack.wrapping_sub(peer_shift as u32).to_be_bytes());
            packet.header = &scratch.header;
        }
        // Gap policy holds the tail byte, leaving sequence space open.
        let kept = if outcome.drop && outcome.gap { 0 }
            else { packet.payload.len() - usize::from(outcome.gap) };
        let positions = side.window(seq, kept);
        if !positions.is_empty() {
            scratch.bytes.clear();
            copy_between_holes(&mut scratch.bytes, seq, &packet.payload[..kept], positions);
            packet.payload = &scratch.bytes;
        } else {
            packet.payload = &packet.payload[..kept];
        }
        (packet, outcome)
    }
}

#[test]
fn wrapping_sequence_counts_only_prior_octets() {
    let points = [u32::MAX - 1, u32::MAX, 1];
    assert_eq!(before(&points, u32::MAX), 1);
    assert_eq!(before(&points, 0), 2);
    assert_eq!(before(&points, 1), 2);
    assert_eq!(before(&points, 2), 3);
}

#[test]
fn retransmit_and_peer_ack_share_the_same_removed_octet() {
    use crate::decode::{Context, Protocol};
    let mut header = [0; 20];
    header[4..8].copy_from_slice(&100u32.to_be_bytes());
    header[13] = 32;
    header[19] = 2;
    let packet = Packet {
        src: "192.0.2.1".parse().unwrap(), dst: "192.0.2.2".parse().unwrap(),
        ttl: 64, sctp: None, ignore_checksum: false, ip_header: &[], options: &[], ports: [4000, 80], context: Context::default(),
        proto: Protocol::Tcp, header: &header, payload: b"aXb",
    };
    let policy = Policy::load(&BTreeMap::new()).unwrap();
    let mut state = State::default();
    let pool = crate::memory::Pool::new(4096);
    let receiver = Receiver { linux: false, stored: None, last_ack: None, base: None, memory: &pool };
    for first in [true, false] {
        let mut scratch = Scratch::default();
        let (segment, outcome) = state.translate(packet, 0, policy, receiver, &mut scratch);
        assert_eq!(segment.payload, b"ab");
        assert_eq!(outcome.oob, first);
    }
    let mut reply = [0; 20];
    reply[8..12].copy_from_slice(&103u32.to_be_bytes());
    reply[13] = 16;
    let mut scratch = Scratch::default();
    let (segment, _) = state.translate(Packet { header: &reply, payload: &[], ..packet }, 1, policy, receiver, &mut scratch);
    assert_eq!(&segment.header[8..12], &102u32.to_be_bytes());
    assert_eq!(&reply[8..12], &103u32.to_be_bytes());
    let mut next = [0; 20];
    next[4..8].copy_from_slice(&103u32.to_be_bytes());
    let mut scratch = Scratch::default();
    let (segment, _) = state.translate(Packet { header: &next, ..packet }, 0, policy, receiver, &mut scratch);
    assert_eq!(&segment.header[4..8], &102u32.to_be_bytes());
    assert_eq!(segment.payload, packet.payload);
}

#[cfg(test)]
mod legacy;
