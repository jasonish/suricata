//! Urgent pointer and reassembly cases from stream-tcp-reassemble.c.
use super::*;
use crate::stream::inline_tests::Harness;
use crate::memory::Pool;

#[test]
fn urgent_01() {
    let mut run = Harness::new(false);
    run.accept(1, b"ABXDE", Some(3));
    assert_eq!(run.stream.pending(), b"ABDE");
    run.accept(6, b"FG", None);
    assert_eq!(run.stream.pending(), b"ABDEFG");
    assert_eq!(run.state.offsets()[0], 1);
}

#[test]
fn urgent_02() {
    let mut run = Harness::new(false);
    run.accept(1, b"ABXDE", Some(5));
    assert_eq!(run.stream.pending(), b"ABXD");
    assert_eq!(run.state.offsets()[0], 1);
}

#[test]
fn urgent_03() {
    let mut run = Harness::new(false);
    run.start(3);
    run.policy.limit = Mode::Gap;
    run.accept(3, b"ABCX", Some(4));
    assert_eq!(run.stream.pending(), b"ABC");
    run.state.sides[0].total = LIMIT;
    run.accept(3, b"ABCD", Some(1));
    assert_eq!(run.stream.pending(), b"ABC");
    assert!(run.outcome.gap);
}

#[test]
fn urgent_insert_bound() {
    let mut run = Harness::new(false);
    let count = MAX_MOVED + 1;
    let top = 1000 + count as u32;
    for i in 0..count as u32 {
        run.accept(top - i, b"X", Some(1));
        assert!(!run.outcome.drop && !run.outcome.reached);
    }
    assert_eq!(run.state.sides[0].points.len(), count);
    assert_eq!(run.state.offsets()[0], count);
    run.accept(1000, b"X", Some(1));
    assert!(run.outcome.drop && run.outcome.reached);
    assert_eq!(run.state.sides[0].points.len(), count);
    assert_eq!(run.state.offsets()[0], count);
    run.accept(top + 1, b"X", Some(1));
    assert!(!run.outcome.drop);
    assert_eq!(run.state.sides[0].points.len(), count + 1);
    assert_eq!(run.state.offsets()[0], count + 1);
}

#[test]
fn urgent_hole_window() {
    let b = 0x1000_0000;
    let mut holes = Holes { points: vec![b + 4, b + 0x4000_0002], total: 2, ..Default::default() };
    assert_eq!(holes.window(b, 8), &[b + 4]);
    assert!(holes.window(b + 0xbfff_fff8, 1325).is_empty());
    holes.points = vec![b + 5, b + 3];
    assert!(holes.window(b, 10).is_empty());
}

#[test]
fn urgent_memcap() {
    let mut run = Harness::new(false);
    run.memory = Pool::new(1);
    run.accept(1000, b"X", Some(1));
    assert!(run.outcome.reached);
    assert_eq!(run.memory.used(), 0);
    assert_eq!(run.state.offsets()[0], 0);
    let capacity = size_of::<Holes>() + 2 * STEP * size_of::<u32>();
    run.memory = Pool::new(capacity);
    for i in 0..=2 * STEP {
        run.accept(2000 + i as u32, b"X", Some(1));
        assert_eq!(run.outcome.reached, i == 2 * STEP);
    }
    assert_eq!(run.state.sides[0].points.len(), 2 * STEP);
    assert_eq!(run.state.offsets()[0], 2 * STEP);
    assert_eq!(run.memory.used(), capacity);
    drop(run.state);
    assert_eq!(run.memory.used(), 0);
}

#[test]
fn urgent_06() {
    let mut run = Harness::new(false);
    run.linux = true;
    run.accept(1, b"GET /XX", Some(0));
    assert_eq!(run.state.offsets()[0], 1);
    assert_eq!(run.stream.pending(), b"ET /XX");
}

#[test]
fn urgent_zero_bsd() {
    let mut run = Harness::new(false);
    run.accept(1, b"GET /XX", Some(0));
    assert_eq!(run.state.offsets()[0], 0);
    assert_eq!(run.stream.pending(), b"GET /XX");
}

#[test]
fn urgent_07() {
    let mut run = Harness::new(false);
    run.linux = true;
    run.accept(1, b"GET /", Some(6));
    assert_eq!(run.stream.pending(), b"GET /");
    assert_eq!(run.state.offsets()[0], 0);
    assert!(run.state.sides[0].pending.is_some());
    assert_eq!(run.state.sides[0].pending, Some(6));
    run.accept(6, b"Xattack HTTP/1.1", None);
    assert_eq!(run.stream.pending(), b"GET /attack HTTP/1.1");
    assert_eq!(run.state.offsets()[0], 1);
    assert!(run.state.sides[0].pending.is_none());
}

#[test]
fn urgent_08() {
    let mut run = Harness::new(false);
    run.linux = true;
    run.accept(1, b"GET /", Some(6));
    run.accept(6, b"Xattack", Some(2));
    assert_eq!(run.stream.pending(), b"GET /Xttack");
    assert_eq!(run.state.offsets()[0], 1);
    assert!(run.state.sides[0].pending.is_none());
    run.accept(13, b" HTTP/1.1", None);
    assert_eq!(run.stream.pending(), b"GET /Xttack HTTP/1.1");
}

#[test]
fn replace_pending() {
    let mut run = Harness::new(false);
    run.linux = true;
    run.accept(1, b"GET /", Some(6));
    run.accept(6, b"Xattack", Some(9));
    assert_eq!(run.state.offsets()[0], 0);
    assert_eq!(run.state.sides[0].pending, Some(14));
    run.accept(13, b"!Z?", None);
    assert_eq!(run.stream.pending(), b"GET /Xattack!?");
    assert_eq!(run.state.offsets()[0], 1);
    assert!(run.state.sides[0].pending.is_none());
}

#[test]
fn urgent_no_data() {
    let mut run = Harness::new(false);
    run.linux = true;
    run.last_ack = Some(0);
    run.accept(1, b"GET /at", None);
    run.accept(8, b"", Some(2));
    assert_eq!(run.state.sides[0].pending, Some(9));
    run.accept(8, b"tXack HTTP/1.1", None);
    assert_eq!(run.state.offsets()[0], 1);
    assert_eq!(run.stream.pending(), b"GET /attack HTTP/1.1");
}

#[test]
fn urgent_no_data_bsd() {
    let mut run = Harness::new(false);
    run.last_ack = Some(0);
    run.accept(1, b"GET /at", None);
    run.accept(8, b"", Some(2));
    assert_eq!(run.state.sides[0].pending, None);
    run.accept(8, b"tXack HTTP/1.1", None);
    assert_eq!(run.state.offsets()[0], 0);
    assert_eq!(run.stream.pending(), b"GET /attXack HTTP/1.1");
}

#[test]
fn urgent_keep_alive() {
    let mut run = Harness::new(false);
    run.linux = true;
    run.last_ack = Some(8);
    run.accept(1, b"GET /at", None);
    run.accept(7, b"", Some(3));
    assert_eq!(run.state.sides[0].pending, None);
    run.accept(8, b"tXack HTTP/1.1", None);
    assert_eq!(run.state.offsets()[0], 0);
    assert_eq!(run.stream.pending(), b"GET /attXack HTTP/1.1");
}

#[test]
fn urgent_09() {
    let mut run = Harness::new(false);
    run.linux = true;
    run.accept(1, b"GET /", Some(6));
    assert_eq!(run.state.offsets()[0], 0);
    run.accept(8, b"HTT", None);
    assert_eq!(run.state.offsets()[0], 1);
    assert!(run.state.sides[0].pending.is_none());
    assert!(run.has_range(7, 3));
    run.accept(6, b"Xa", None);
    assert_eq!(run.stream.pending(), b"GET /aHTT");
    assert_eq!(run.state.offsets()[0], 1);
}

#[test]
fn urgent_10() {
    let mut run = Harness::new(false);
    run.linux = true;
    run.accept(1, b"ABC", None);
    run.accept(8, b"XYZ", None);
    run.accept(4, b"QQ", Some(6));
    assert!(run.outcome.refused);
    assert!(run.state.sides[0].pending.is_none());
    assert_eq!(run.state.offsets()[0], 0);
    assert!(run.stream.pending().starts_with(b"ABC"));
    assert!(run.has_range(8, 3));
}

#[test]
fn urgent_11() {
    let mut run = Harness::new(false);
    run.linux = true;
    run.accept(1, b"GET /", Some(10));
    assert_eq!(run.state.sides[0].pending, Some(10));
    run.accept(6, b"abcdefgh", Some(4));
    assert!(run.state.sides[0].pending.is_none());
    assert_eq!(run.state.offsets()[0], 1);
    assert_eq!(run.stream.pending(), b"GET /abcdfgh");
}

#[test]
fn urgent_12() {
    let mut run = Harness::new(false);
    run.linux = true;
    run.accept(1, b"GET /", Some(6));
    assert_eq!(run.state.sides[0].pending, Some(6));
    run.accept(6, b"XPOST", Some(1));
    assert!(run.state.sides[0].pending.is_none());
    assert_eq!(run.state.offsets()[0], 1);
    assert_eq!(run.stream.pending(), b"GET /POST");
}

#[test]
fn urgent_13() {
    let mut run = Harness::new(false);
    run.linux = true;
    run.accept(1, b"ABCDEF", None);
    run.accept(10, b"XYZ", None);
    assert!(run.has_range(10, 3));
    run.accept(7, b"GH", Some(3));
    assert!(run.state.sides[0].pending.is_none());
    assert!(run.outcome.refused);
    assert!(run.has_range(10, 3));
    run.accept(9, b"i", None);
    assert_eq!(run.state.offsets()[0], 0);
    assert_eq!(run.stream.pending(), b"ABCDEFGHiXYZ");
}

#[test]
fn urgent_14() {
    let mut run = Harness::new(false);
    run.accept(1, b"ABCDEF", None);
    run.accept(11, b"XYZ", None);
    assert!(run.has_range(11, 3));
    run.accept(7, b"GHIJ", Some(4));
    assert!(run.outcome.refused);
    assert_eq!(run.state.offsets()[0], 0);
    assert!(run.has_range(11, 3));
    assert_eq!(run.stream.pending(), b"ABCDEFGHIJXYZ");
}

#[test]
fn urgent_15() {
    let mut run = Harness::new(false);
    run.linux = true;
    run.accept(1, b"ABC", None);
    run.accept(8, b"XYZ", None);
    run.accept(4, b"QQ", Some(7));
    assert!(run.outcome.refused);
    assert!(run.state.sides[0].pending.is_none());
    assert_eq!(run.state.offsets()[0], 0);
    assert!(run.stream.pending().starts_with(b"ABC"));
    assert!(run.has_range(8, 3));
}

#[test]
fn urgent_delivered() {
    let mut run = Harness::new(false);
    run.linux = true;
    run.accept(1, b"GET /ev", None);
    run.accept(1, b"GET /evil HTTP", Some(3));
    assert!(run.outcome.refused);
    assert_eq!(run.state.offsets()[0], 0);
    assert_eq!(run.stream.pending(), b"GET /evil HTTP");
}

#[test]
fn urgent_beyond_bsd() {
    let mut run = Harness::new(false);
    run.accept(1, b"GET /", Some(6));
    assert!(run.state.sides[0].pending.is_none());
    run.accept(6, b"Xattack HTTP/1.1", None);
    assert_eq!(run.state.offsets()[0], 0);
    assert_eq!(run.stream.pending(), b"GET /Xattack HTTP/1.1");
}
