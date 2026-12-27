use super::*;

fn addr(side: u8, index: u8) -> Address { [side, 0, 0, 0, 0, index] }

fn pair(set: &mut Set, first: u8, second: u8) {
    let mut available = usize::MAX;
    set.insert(0, addr(0, first), &mut available);
    set.insert(1, addr(1, second), &mut available);
}

fn entries(set: &Set) -> Vec<Address> {
    set.addresses(0).chain(set.addresses(1)).copied().collect()
}

#[test]
fn membership() {
    let pool = Pool::new(10000);
    let mut set = Set::new(&pool, 10000).unwrap();
    assert!(entries(&set).is_empty());
    pair(&mut set, 1, 2);
    assert_eq!(entries(&set), [addr(0, 1), addr(1, 2)]);
    pair(&mut set, 1, 3);
    assert_eq!(entries(&set), [addr(0, 1), addr(1, 2), addr(1, 3)]);
    assert_eq!(pool.used(), BASE + HISTORY);
    drop(set);
    assert_eq!(pool.used(), 0);
}

#[test]
fn duplicates() {
    let pool = Pool::new(10000);
    let mut set = Set::new(&pool, 10000).unwrap();
    for _ in 1..100 { pair(&mut set, 1, 2); }
    assert_eq!(entries(&set), [addr(0, 1), addr(1, 2)]);
    assert_eq!(pool.used(), BASE);
}

#[test]
fn ten_per_endpoint() {
    let pool = Pool::new(10000);
    let mut set = Set::new(&pool, 10000).unwrap();
    for i in 1..100 { pair(&mut set, i, i); }
    assert_eq!(entries(&set).len(), 20);
    assert_eq!(entries(&set), (0..2).flat_map(|side| (1..=10).map(move |i| addr(side, i))).collect::<Vec<_>>());
    assert_eq!(pool.used(), BASE + 2 * HISTORY);
    set.swap();
    assert_eq!(set.addresses(0).last(), Some(&addr(1, 10)));
    drop(set);
    assert_eq!(pool.used(), 0);
}

#[test]
fn base_limit() {
    let pool = Pool::new(2);
    assert!(Set::new(&pool, 2).is_none());
    assert_eq!(pool.used(), 0);
}

#[test]
fn extension_limit() {
    let pool = Pool::new(64);
    let mut set = Set::new(&pool, 64).unwrap();
    for i in 1..100 { pair(&mut set, i, i); }
    assert_eq!(entries(&set), [addr(0, 1), addr(1, 1)]);
    assert_eq!(pool.used(), BASE);
}

#[test]
fn first_pair() {
    let pool = Pool::new(128);
    let mut set = Set::new(&pool, 128).unwrap();
    assert!(set.addresses(0).next().is_none() && set.addresses(1).next().is_none());
    pair(&mut set, 1, 2);
    let first = [addr(0, 1), addr(1, 2)];
    assert_eq!(set.first, first);
    pair(&mut set, 3, 4);
    assert_eq!(set.first, first);
    assert_eq!(entries(&set), [first[0], addr(0, 3), first[1]]);
    assert_eq!(pool.used(), BASE + HISTORY);
}

#[test]
fn flow_room_and_reverse_updates() {
    let mut flow = crate::legacy::tcp_flow(80);
    let pool = Pool::new(1000);
    let mut observation = Observation { addresses: [addr(0, 1), addr(1, 2)], added: [0; 2] };
    flow.observe_macs(&mut observation, true, &pool, BASE - 1);
    assert!(flow.macs().is_none());
    flow.observe_macs(&mut observation, true, &pool, BASE);
    assert_eq!(flow.macs().unwrap(), [addr(1, 2), addr(0, 1)]);
    let mut next = Observation { addresses: [addr(0, 3), addr(1, 4)], added: [0; 2] };
    flow.observe_macs(&mut next, true, &pool, HISTORY);
    assert_eq!(next.added, [0, 2]);
    assert_eq!(pool.used(), BASE + HISTORY);
    flow.observe_macs(&mut next, true, &pool, HISTORY);
    assert_eq!(pool.used(), BASE + HISTORY * 2);
    drop(flow);
    assert_eq!(pool.used(), 0);
}
