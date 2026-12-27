use super::*;
use std::sync::Arc;

// Each index is one independently allocated slot of the test fixture.
// The registry is the Rust type itself. It is fixed before the first row.
#[derive(Default)]
struct Row {
    slots: [Option<Vec<u8>>; 3],
    owner: Option<Arc<()>>,
}

type State = Storage<Row, Row, Row, Row>;

fn allocate(row: &mut Row, sizes: &[usize]) -> Arc<()> {
    assert!(row.slots.iter().all(Option::is_none));
    let owner = Arc::new(());
    row.owner = Some(Arc::clone(&owner));
    let mut addresses = Vec::new();
    for (slot, &size) in row.slots.iter_mut().zip(sizes) {
        let item = vec![size as u8; size];
        addresses.push(item.as_ptr());
        *slot = Some(item);
    }
    for (i, (&size, address)) in sizes.iter().zip(addresses).enumerate() {
        let item = row.slots[i].as_ref().unwrap();
        assert_eq!(item.as_ptr(), address);
        assert_eq!(item.len(), size);
        assert!(item.iter().all(|&byte| byte == size as u8));
    }
    assert!(row.slots[sizes.len()..].iter().all(Option::is_none));
    owner
}

fn event(kind: u32, id: u64) -> Observation {
    Observation { kind, flow_id: id, ..Default::default() }
}

fn flow(sizes: &[usize]) {
    let mut state = State::default();
    let marker = state.on_flow(&event(FLOW_START, 7), Row::default, |r| allocate(r, sizes)).unwrap();
    assert_eq!(Arc::strong_count(&marker), 2);
    for kind in [FLOW_UPDATE, DNS, FLOW_END] {
        state.on_flow(&event(kind, 7), || panic!(), |r| {
            assert!(Arc::ptr_eq(&marker, r.owner.as_ref().unwrap()));
        }).unwrap();
    }
    assert!(state.flows.is_empty());
    assert_eq!(Arc::strong_count(&marker), 1);
}

fn host(sizes: &[usize]) {
    let mut state = State::default();
    let addr = IpAddr::from([192, 0, 2, 1]);
    let marker = allocate(state.hosts.entry(addr).or_default(), sizes);
    assert!(Arc::ptr_eq(&marker, state.hosts[&addr].owner.as_ref().unwrap()));
    state.hosts.remove(&addr);
    assert_eq!(Arc::strong_count(&marker), 1);
}

fn pair(sizes: &[usize]) {
    let mut state = State::default();
    let a = IpAddr::from([192, 0, 2, 1]);
    let b = IpAddr::from([192, 0, 2, 2]);
    let marker = allocate(state.pairs.entry(IpPair::new(a, b)).or_default(), sizes);
    let reverse = IpPair::new(b, a);
    assert!(Arc::ptr_eq(&marker, state.pairs[&reverse].owner.as_ref().unwrap()));
    state.pairs.remove(&reverse);
    assert_eq!(Arc::strong_count(&marker), 1);
}

fn worker(sizes: &[usize]) {
    let mut state = State::default();
    let marker = allocate(&mut state.worker, sizes);
    let other = State::default();
    assert!(other.worker.owner.is_none());
    assert_eq!(Arc::strong_count(&marker), 2);
    drop(state);
    assert_eq!(Arc::strong_count(&marker), 1);
}

#[test]
fn missing_and_reused_flow_ids() {
    let mut state = Storage::<u32>::default();
    for kind in [crate::api::PACKET, DNS, FLOW_UPDATE, FLOW_END] {
        assert_eq!(state.on_flow(&event(kind, 1), || panic!(), |_| ()), None);
    }
    for id in [1, 2, 1] {
        state.on_flow(&event(FLOW_START, id), || 0, |seen| {
            assert_eq!(*seen, 0);
            *seen += 1;
        }).unwrap();
    }
    assert_eq!(state.flows.len(), 2);
    assert_eq!(state.on_flow(&event(FLOW_END, 1), || panic!(), |n| *n), Some(1));
    assert_eq!(state.flows[&2], 1);
}

#[test]
fn flow_many() {
    flow(&[8, 24, 16]);
}

#[test]
fn flow_one() {
    flow(&[128]);
}

#[test]
fn flow_mixed() {
    flow(&[128, 256, 32]);
}

#[test]
fn host_many() {
    host(&[8, 24, 16]);
}

#[test]
fn host_one() {
    host(&[128]);
}

#[test]
fn host_mixed() {
    host(&[128, 256, 32]);
}

#[test]
fn pair_many() {
    pair(&[8, 24, 16]);
}

#[test]
fn pair_one() {
    pair(&[128]);
}

#[test]
fn pair_mixed() {
    pair(&[128, 256, 32]);
}

#[test]
fn worker_many() {
    worker(&[8, 24, 16]);
}

#[test]
fn worker_one() {
    worker(&[128]);
}

#[test]
fn worker_mixed() {
    worker(&[128, 256, 32]);
}
