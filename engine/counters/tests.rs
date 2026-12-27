//! Counter registration and publication from counters.c.
use super::Counters;

#[test]
fn different_worker_registration_order() {
    let mut total = Counters::from([("ipv4.trunc_pkt", 4), ("tcp.pkt_too_small", 7)]);
    let worker = Counters::from([("tcp.pkt_too_small", 3), ("ipv4.trunc_pkt", 2)]);
    total.merge(&worker);
    assert_eq!(total.snapshot(), [0, 6, 10]);
}

#[test]
fn first_id() {
    let mut c = Counters::default();
    assert_eq!(c.register("t1").index(), 1);
}

#[test]
fn duplicates_keep_id() {
    let mut c = Counters::default();
    let id = c.register("t1");
    assert_eq!(id.index(), 1);
    assert_eq!(c.register("t2").index(), 2);
    assert_eq!(c.register("t3").index(), 3);
    assert_eq!(c.register("t1"), id);
}

#[test]
fn initialized_table() {
    let mut c = Counters::default();
    let id = c.register("t1");
    assert_eq!(id.index(), 1);
    assert_eq!(c.snapshot()[id.index()], 0);
}

#[test]
fn reserved_zero_slot() {
    let mut c = Counters::default();
    c.register("t1");
    c.register("t2");
    assert_eq!(c.snapshot(), [0, 0, 0]);
}

#[test]
fn increment_and_add() {
    let mut c = Counters::default();
    let id = c.register("t1");
    c.increment("t1");
    c.add(id, 100);
    assert_eq!(c.get("t1"), Some(101));
}

#[test]
fn independent_slots() {
    let mut c = Counters::default();
    let a = c.register("t1");
    let b = c.register("t5");
    c.increment("t5");
    c.add(b, 100);
    let values = c.snapshot();
    assert_eq!((values[a.index()], values[b.index()]), (0, 101));
}

#[test]
fn publish_worker_values() {
    let mut worker = Counters::default();
    worker.register("t1");
    let b = worker.register("t2");
    let c = worker.register("t3");
    worker.increment("t1");
    worker.add(b, 100);
    worker.increment("t3");
    worker.add(c, 100);
    let mut total = Counters::default();
    total.merge(&worker);
    let published = total.snapshot();
    worker.increment("t1");
    assert_eq!(published, [0, 1, 100, 101]);
    assert_eq!(total.get("t1"), Some(1));
}

#[test]
fn counter_width() {
    let mut c = Counters::default();
    c.increment("t1");
    for (key, value) in [("t2", 256), ("t3", 257), ("t4", 16_843_024)] {
        let id = c.register(key);
        c.add(id, value);
    }
    assert_eq!(c.snapshot(), [0, 1, 256, 257, 16_843_024]);
}
