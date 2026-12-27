//! Decoder to inline normalization and reassembly, using the packet
//! sequences and expected packet edits from stream-tcp-inline.c.
use super::*;
use crate::memory;
use crate::urgent::{Outcome, Policy, Receiver, Scratch, State};
use crate::stream_size::Progress;

pub(crate) struct Harness {
    pub stream: Stream,
    pub progress: Progress,
    pub state: State,
    pub policy: Policy,
    pub memory: memory::Pool,
    pub linux: bool,
    pub dir: usize,
    pub last_ack: Option<u32>,
    pub outcome: Outcome,
    modified: bool,
    wire: Vec<u8>,
    inline: bool,
}

impl Harness {
    pub fn new(inline: bool) -> Self {
        let mut stream = Budget::default().stream();
        stream.expect(1);
        if !inline { stream.policy = hosts::Policy::Last; }
        Self { stream, progress: Progress::default(), state: State::default(),
            policy: Policy::load(&Default::default()).unwrap(), memory: memory::Pool::new(0),
            linux: false, dir: 0, last_ack: None, outcome: Outcome::default(), modified: false,
            wire: Vec::new(), inline }
    }

    pub fn start(&mut self, seq: u32) { self.stream.next = Some(seq); }

    pub fn has_range(&self, seq: u32, len: usize) -> bool {
        let offset = seq.wrapping_sub(self.stream.base_seq().unwrap()) as usize;
        offset + len <= self.stream.pending().len() ||
            self.stream.queued.iter().any(|(at, bytes)| *at == seq && bytes.len() == len)
    }

    pub fn accept(&mut self, seq: u32, data: &[u8], ptr: Option<u16>) {
        let mut header = [0; 20];
        header[4..8].copy_from_slice(&seq.to_be_bytes());
        header[8..12].copy_from_slice(&31u32.to_be_bytes());
        header[12] = 5 << 4;
        header[13] = 16;
        if let Some(ptr) = ptr {
            header[13] |= 32;
            header[18..20].copy_from_slice(&ptr.to_be_bytes());
        }
        let edit = if self.inline {
            self.state.normalize(self.dir, seq, data, |start, payload| self.stream.normalize(start, payload, 0, &[]))
        } else { None };
        self.modified = edit.is_some();
        self.wire = edit.unwrap_or_else(|| data.to_vec());
        let packet = Packet {
            src: "1.1.1.1".parse().unwrap(), dst: "2.2.2.2".parse().unwrap(),
            ttl: 64, sctp: None, ignore_checksum: false, ip_header: &[], options: &[],
            ports: [1024, 80], context: Default::default(), proto: crate::decode::Protocol::Tcp,
            header: &header, payload: &self.wire,
        };
        let mut scratch = Scratch::default();
        let receiver = Receiver { linux: self.linux, last_ack: self.last_ack,
            stored: self.progress.stored_end, base: self.stream.base_seq(), memory: &self.memory };
        let (adjusted, result) = self.state.translate(packet, self.dir, self.policy, receiver, &mut scratch);
        self.outcome = result;
        if !self.outcome.drop {
            let start = u32::from_be_bytes(adjusted.header[4..8].try_into().unwrap());
            self.progress.retained(start, adjusted.payload.len());
            self.stream.accept(&adjusted);
        }
    }

    fn data(&self, offset: usize, bytes: &[u8]) {
        if offset == 0 {
            assert_eq!(self.stream.pending(), bytes);
        } else {
            assert!(self.stream.queued.iter().any(|(seq, part)|
                *seq == offset as u32 + 1 && bytes == part));
        }
    }

    fn gap(&self, offset: usize, len: usize) {
        assert!(self.stream.pending().len() <= offset);
        for (seq, bytes) in self.stream.queued.iter() {
            let start = *seq as usize - 1;
            assert!(start >= offset + len || start + bytes.len() <= offset);
        }
    }
}

#[test]
fn inline_01() {
    let mut run = Harness::new(true);
    run.accept(1, b"AAC", None);
    assert_eq!(run.wire, b"AAC");
    assert_eq!(run.stream.pending(), b"AAC");
    run.accept(1, b"ABC", None);
    assert_eq!(run.wire, b"AAC");
    assert_eq!(run.stream.pending(), b"AAC");
}

#[test]
fn inline_02() {
    let mut run = Harness::new(true);
    run.accept(1, b"ABCDE", None);
    assert_eq!(run.wire, b"ABCDE");
    assert_eq!(run.stream.pending(), b"ABCDE");
    run.accept(2, b"xxx", None);
    assert_eq!(run.wire, b"BCD");
    assert_eq!(run.stream.pending(), b"ABCDE");
}

#[test]
fn inline_03() {
    let mut run = Harness::new(true);
    run.accept(1, b"ABCDE", None);
    assert_eq!(run.wire, b"ABCDE");
    assert_eq!(run.stream.pending(), b"ABCDE");
    run.accept(3, b"xxxxx", None);
    assert_eq!(run.wire, b"CDExx");
    assert_eq!(run.stream.pending(), b"ABCDExx");
}

#[test]
fn inline_04() {
    let mut run = Harness::new(true);
    run.accept(3, b"ABCDE", None);
    assert_eq!(run.wire, b"ABCDE");
    run.gap(0, 2);
    run.data(2, b"ABCDE");
    run.accept(1, b"xxxxx", None);
    assert_eq!(run.wire, b"xxABC");
    assert_eq!(run.stream.pending(), b"xxABCDE");
}

#[test]
fn inline_05() {
    let mut run = Harness::new(true);
    run.accept(8, b"ABCDE", None);
    assert_eq!(run.wire, b"ABCDE");
    run.gap(0, 7);
    run.data(7, b"ABCDE");
    run.accept(1, b"xxxxx", None);
    assert_eq!(run.wire, b"xxxxx");
    run.data(0, b"xxxxx");
    run.gap(5, 2);
    run.data(7, b"ABCDE");
}

#[test]
fn inline_06() {
    let mut run = Harness::new(true);
    run.accept(2, b"A", None);
    assert_eq!(run.wire, b"A");
    run.gap(0, 1);
    run.data(1, b"A");
    run.accept(4, b"A", None);
    assert_eq!(run.wire, b"A");
    run.gap(0, 1);
    run.data(1, b"A");
    run.gap(2, 1);
    run.data(3, b"A");
    run.accept(6, b"A", None);
    assert_eq!(run.wire, b"A");
    run.gap(0, 1);
    run.data(1, b"A");
    run.gap(2, 1);
    run.data(3, b"A");
    run.gap(4, 1);
    run.data(5, b"A");
    run.accept(8, b"A", None);
    assert_eq!(run.wire, b"A");
    run.gap(0, 1);
    run.data(1, b"A");
    run.gap(2, 1);
    run.data(3, b"A");
    run.gap(4, 1);
    run.data(5, b"A");
    run.gap(6, 1);
    run.data(7, b"A");
    run.accept(1, b"xxxxxxxxx", None);
    assert_eq!(run.wire, b"xAxAxAxAx");
    assert_eq!(run.stream.pending(), b"xAxAxAxAx");
}

#[test]
fn inline_07() {
    let mut run = Harness::new(true);
    run.accept(3, b"ABCDE", None);
    assert_eq!(run.wire, b"ABCDE");
    run.gap(0, 2);
    run.data(2, b"ABCDE");
    run.accept(1, b"XXABC", None);
    assert_eq!(run.wire, b"XXABC");
    assert_eq!(run.stream.pending(), b"XXABCDE");
}

#[test]
fn inline_08() {
    let mut run = Harness::new(true);
    run.accept(1, b"AAAAA", None);
    assert_eq!(run.wire, b"AAAAA");
    assert_eq!(run.stream.pending(), b"AAAAA");
    run.accept(1, b"BBBBB", None);
    assert_eq!(run.wire, b"AAAAA");
    assert_eq!(run.stream.pending(), b"AAAAA");
    run.accept(1, b"CCCCCCCCCC", None);
    assert_eq!(run.wire, b"AAAAACCCCC");
    assert_eq!(run.stream.pending(), b"AAAAACCCCC");
    run.accept(10, b"X", None);
    assert_eq!(run.wire, b"C");
    assert_eq!(run.stream.pending(), b"AAAAACCCCC");
    run.accept(11, b"X", None);
    assert_eq!(run.wire, b"X");
    assert_eq!(run.stream.pending(), b"AAAAACCCCCX");
}

#[test]
fn inline_09() {
    let mut run = Harness::new(true);
    run.stream.next = Some(3);
    run.stream.consumed = 2;
    run.accept(1, b"ABCDEFGHIJ", None);
    assert_eq!(run.wire, b"ABCDEFGHIJ");
    run.accept(4, b"xy", None);
    assert_eq!(run.wire, b"DE");
    assert!(run.modified);
    run.accept(2, b"XYYY", None);
    assert_eq!(run.wire, b"XCDE");
    assert!(run.modified);
    run.accept(1, b"ZZZ", None);
    assert_eq!(run.wire, b"ZZC");
}

#[test]
fn inline_10() {
    let mut run = Harness::new(true);
    run.stream.next = Some(3);
    run.stream.consumed = 2;
    run.accept(1, b"ABCDE", None);
    assert_eq!(run.wire, b"ABCDE");
    run.accept(1, b"Z", None);
    assert_eq!(run.wire, b"Z");
    assert!(!run.modified);
}

#[test]
fn inline_11() {
    let mut run = Harness::new(true);
    run.stream.next = Some(3);
    run.stream.consumed = 2;
    run.accept(1, b"ABCDEFGHIJ", None);
    assert_eq!(run.wire, b"ABCDEFGHIJ");
    run.accept(10, b"zz", None);
    assert_eq!(run.wire, b"Jz");
    assert!(run.modified);
}

#[test]
fn inline_12() {
    let mut run = Harness::new(true);
    run.accept(1, b"U", Some(1));
    run.accept(2, b"V", Some(1));
    run.accept(3, b"W", Some(1));
    run.accept(4, b"Y", Some(1));
    assert_eq!(run.state.offsets()[0], 4);
    run.accept(5, b"ABCDEFGH", None);
    assert_eq!(run.stream.pending(), b"ABCDEFGH");
    run.accept(5, b"XXXXXXXX", None);
    assert_eq!(run.wire, b"ABCDEFGH");
}

#[test]
fn inline_13() {
    let mut run = Harness::new(true);
    run.accept(1, b"ABXDE", Some(3));
    assert_eq!(run.state.offsets()[0], 1);
    run.accept(6, b"FG", None);
    assert_eq!(run.stream.pending(), b"ABDEFG");
    run.accept(2, b"ZQWE", None);
    assert_eq!(run.wire, b"BQDE");
}

#[test]
fn inline_14() {
    let mut run = Harness::new(true);
    run.accept(1, b"AB", None);
    run.accept(3, b"CDYEFG", Some(3));
    assert_eq!(run.stream.pending(), b"ABCDEFG");
    run.accept(3, b"XXYXXX", Some(3));
    assert_eq!(run.wire, b"CDYEFG");
    assert_eq!(run.stream.pending(), b"ABCDEFG");
}

#[test]
fn inline_15() {
    let mut run = Harness::new(true);
    run.accept(1, b"ABCDEFGH", None);
    assert_eq!(run.stream.pending(), b"ABCDEFGH");
    run.accept(9, b"u", Some(1));
    assert_eq!(run.state.offsets()[0], 1);
    run.accept(1, b"ABCDEFGH", None);
    assert_eq!(run.wire, b"ABCDEFGH");
    assert!(!run.modified);
}

#[test]
fn inline_16() {
    let mut run = Harness::new(true);
    run.accept(1, b"U", Some(1));
    run.accept(2, b"ABCD", None);
    assert_eq!(run.stream.pending(), b"ABCD");
    run.accept(6, b"V", Some(1));
    assert_eq!(run.state.offsets()[0], 2);
    run.accept(2, b"ZZZZ", None);
    assert_eq!(run.wire, b"ABCD");
    assert!(run.modified);
    assert_eq!(run.stream.pending(), b"ABCD");
    run.accept(7, b"EF", None);
    assert_eq!(run.stream.pending(), b"ABCDEF");
}

#[test]
fn inline_17() {
    let mut run = Harness::new(true);
    run.accept(1, b"ABCDEFGH", None);
    run.accept(9, b"u", Some(1));
    run.accept(10, b"IJKL", None);
    run.accept(14, b"v", Some(1));
    assert_eq!(run.state.offsets()[0], 2);
    assert_eq!(run.stream.pending(), b"ABCDEFGHIJKL");
    run.accept(1, b"ABCDEFGHuIJKLv", Some(14));
    assert!(!run.modified);
    assert_eq!(run.stream.pending(), b"ABCDEFGHIJKL");
    assert_eq!(run.state.offsets()[0], 2);
}

#[test]
fn inline_18() {
    let mut run = Harness::new(true);
    run.accept(1, b"GOOD", None);
    run.accept(5, b"u", Some(1));
    run.accept(6, b"DATA", None);
    run.accept(10, b"v", Some(1));
    assert_eq!(run.stream.pending(), b"GOODDATA");
    run.accept(6, b"EVIL", None);
    assert_eq!(run.wire, b"DATA");
    assert!(run.modified);
}

#[test]
fn inline_19() {
    let mut run = Harness::new(true);
    run.accept(1, b"ABCDEFGH", None);
    run.accept(3, b"XXYXXX", Some(3));
    assert_eq!(run.wire, b"CDEFGH");
    assert!(run.outcome.refused);
    assert_eq!(run.state.offsets()[0], 0);
    assert_eq!(run.stream.pending(), b"ABCDEFGH");
}
