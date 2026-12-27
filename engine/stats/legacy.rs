//! Per-handle pcap statistics. The sample contains only the low 32 bits.
use super::Capture;

fn sample(last: u64, current: u32, expected: u64) {
    let mut counters = Capture { received: last, ..Capture::default() };
    counters.update(pcap::Stat { received: current, dropped: 0, if_dropped: 0 });
    assert_eq!(counters.received, expected);
}

const NEXT: u64 = 1 << 32;
const MAX: u64 = u32::MAX as u64;

#[test]
fn unchanged_low_word() {
    sample(0, 0, 0);
    sample(12345, 12345, 12345);
    sample(MAX, u32::MAX, MAX);
}

#[test]
fn unchanged_after_rollover() {
    sample(2 * NEXT, 0, 2 * NEXT);
    sample(3 * NEXT + 12345, 12345, 3 * NEXT + 12345);
    sample(3 * NEXT + MAX, u32::MAX, 3 * NEXT + MAX);
    sample(u64::MAX, u32::MAX, u64::MAX);
}

#[test]
fn increasing_low_word() {
    sample(0, 1, 1);
    sample(12345, 34567, 34567);
    sample(MAX - 1, u32::MAX, MAX);
}

#[test]
fn increasing_after_rollover() {
    sample(2 * NEXT, 1, 2 * NEXT + 1);
    sample(3 * NEXT + 12345, 34567, 3 * NEXT + 34567);
    sample(u64::MAX - 1, u32::MAX, u64::MAX);
}

#[test]
fn first_rollover() {
    sample(1, 0, NEXT);
    sample(12345, 22, NEXT + 22);
    sample(12345, 12344, NEXT + 12344);
    sample(MAX, u32::MAX - 1, NEXT + MAX - 1);
}

#[test]
fn repeated_rollover() {
    sample(2 * NEXT + 1, 0, 3 * NEXT);
    sample(3 * NEXT + 12345, 22, 4 * NEXT + 22);
    sample(3 * NEXT + 12345, 12344, 4 * NEXT + 12344);
    sample(u64::MAX, u32::MAX - 1, MAX - 1);
}

#[test]
fn extended_counter_wrap() {
    sample(u64::MAX, 0, 0);
    sample(u64::MAX, 3333, 3333);
}

#[test]
fn independent_capture_counters() {
    let mut counters = Capture { dropped: 1234, if_dropped: 8765, ..Capture::default() };
    counters.update(pcap::Stat { received: 12, dropped: 2345, if_dropped: 9876 });
    assert_eq!((counters.received, counters.dropped, counters.if_dropped), (12, 2345, 9876));
}
