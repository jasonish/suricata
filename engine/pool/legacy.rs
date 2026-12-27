use super::*;

fn fixed() -> Pools<[u8; 10]> { Pools::new(1, 10, 5, |_| [0; 10]).unwrap() }

fn size<T>(pool: &Pools<T>, available: usize, outstanding: usize, remaining: usize) {
    let counts = pool.counts(0).unwrap();
    assert_eq!(counts.available, available);
    assert_eq!(counts.outstanding, outstanding);
    assert_eq!(counts.allocated, available + outstanding);
    assert_eq!(counts.limit.unwrap() - counts.available, remaining);
}

#[derive(Default)]
struct Record(usize);

thread_local! {
    static CLEANED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl Drop for Record {
    fn drop(&mut self) { CLEANED.set(CLEANED.get() + 1); }
}

fn records() -> Pools<Record> { Pools::new(4, 10, 5, Record).unwrap() }

#[test]
fn initialize() {
    size(&fixed(), 5, 0, 5);
}

#[test]
fn allocation_and_cleanup() {
    let before = CLEANED.get();
    let pools = Pools::new(1, 10, 5, Record).unwrap();
    size(&pools, 5, 0, 5);
    let item = pools.get(0).unwrap();
    drop(pools);
    assert_eq!(CLEANED.get(), before);
    drop(item);
    assert_eq!(CLEANED.get(), before + 5);
}

#[test]
fn take_from_reserve() {
    let pool = fixed();
    let data = pool.get(0).unwrap();
    assert_eq!(*data, [0; 10]);
    size(&pool, 4, 1, 6);
}

#[test]
fn default_initializer() {
    let pool = Pools::new(1, 10, 5, |_| [0; 5]).unwrap();
    let mut item = pool.get(0).unwrap();
    item.copy_from_slice(b"test\0");
    size(&pool, 4, 1, 6);
    drop(item);
    assert_eq!(*pool.get(0).unwrap(), *b"test\0");
}

#[test]
fn put_back() {
    let pool = fixed();
    let item = pool.get(0).unwrap();
    size(&pool, 4, 1, 6);
    drop(item);
    size(&pool, 5, 0, 5);
}

#[test]
fn one_at_a_time() {
    let pool = Pools::new(1, 1, 0, |_| [0; 10]).unwrap();
    size(&pool, 0, 0, 1);
    let first = pool.get(0).unwrap();
    size(&pool, 0, 1, 1);
    assert!(pool.get(0).is_none());
    drop(first);
    size(&pool, 1, 0, 0);
}

#[test]
fn unbounded_allocation() {
    let pool = Pools::new(1, 0, 1, |_| [0; 10]).unwrap();
    let counts = || pool.counts(0).unwrap();
    assert_eq!(counts(), Counts { available: 1, outstanding: 0, allocated: 1, limit: None });
    let first = pool.get(0).unwrap();
    assert_eq!(counts().allocated, 1);
    let second = pool.get(0).unwrap();
    assert_eq!(counts().allocated, 2);
    drop(first);
    assert_eq!((counts().allocated, counts().available), (2, 1));
    drop(second);
    assert_eq!((counts().allocated, counts().available), (1, 1));
}

#[test]
fn four_workers() {
    let pools = Pools::new(4, 10, 5, |i| i).unwrap();
    for i in 0..4 { assert_eq!(pools.counts(i).unwrap().available, 5); }
    assert!(pools.get(4).is_none());
}

#[test]
fn four_workers_with_cleanup() {
    let before = CLEANED.get();
    drop(records());
    assert_eq!(CLEANED.get(), before + 20);
}

#[test]
fn get_by_worker() {
    let pools = Pools::new(4, 10, 5, |i| i).unwrap();
    let item = pools.get(3).unwrap();
    assert_eq!((item.worker(), *item), (3, 3));
}

#[test]
fn get_with_cleanup() {
    let pool = records();
    let item = pool.get(3).unwrap();
    assert_eq!((item.worker(), item.0), (3, 3));
}

#[test]
fn cross_thread_return() {
    let pool = records();
    let item = pool.get(3).unwrap();
    assert_eq!(item.0, 3);
    assert_eq!(pool.counts(3).unwrap().outstanding, 1);
    std::thread::spawn(move || drop(item)).join().unwrap();
    assert_eq!(pool.counts(3).unwrap().outstanding, 0);
    assert_eq!(pool.counts(3).unwrap().available, 5);
}

#[test]
fn expand() {
    let mut pools = Pools::new(4, 10, 5, |i| i).unwrap();
    assert_eq!(pools.expand().unwrap(), 4);
    assert_eq!(pools.counts(4).unwrap().allocated, 5);
}

#[test]
fn expand_with_cleanup() {
    let before = CLEANED.get();
    let mut pools = records();
    assert_eq!(pools.expand().unwrap(), 4);
    drop(pools);
    assert_eq!(CLEANED.get(), before + 25);
}

#[test]
fn expanded_worker() {
    let mut pools = records();
    let held = pools.get(2).unwrap();
    let worker = pools.expand().unwrap();
    let item = pools.get(worker).unwrap();
    assert_eq!((item.worker(), item.0), (4, 4));
    assert_eq!(pools.counts(4).unwrap().outstanding, 1);
    drop(item);
    assert_eq!(pools.counts(4).unwrap().outstanding, 0);
    assert_eq!(held.worker(), 2);
    assert_eq!(pools.counts(2).unwrap().outstanding, 1);
}

#[test]
fn mutex_busy() {
    let pools = fixed();
    let worker = &pools.workers[0];
    let guard = worker.lock().unwrap();
    assert!(matches!(worker.try_lock(), Err(std::sync::TryLockError::WouldBlock)));
    drop(guard);
    assert!(worker.try_lock().is_ok());
}

#[test]
fn nonblocking_exclusion() {
    // A Rust try_lock can implement the same nonblocking ownership check
    // without holding a busy loop while the worker owns the lock.
    let pools = fixed();
    let owner = pools.workers[0].clone();
    let guard = owner.try_lock().unwrap();
    std::thread::scope(|s| {
        s.spawn(|| assert!(matches!(owner.try_lock(), Err(std::sync::TryLockError::WouldBlock))));
    });
    drop(guard);
    assert!(owner.try_lock().is_ok());
}

#[test]
fn writer_exclusion() {
    let pools = std::sync::RwLock::new(fixed());
    let mut writer = pools.write().unwrap();
    writer.expand().unwrap();
    assert!(matches!(pools.try_write(), Err(std::sync::TryLockError::WouldBlock)));
    drop(writer);
    assert!(pools.try_write().is_ok());
}

#[test]
fn reader_exclusion() {
    let pools = std::sync::RwLock::new(fixed());
    let reader = pools.read().unwrap();
    assert!(reader.get(0).is_some());
    assert!(matches!(pools.try_write(), Err(std::sync::TryLockError::WouldBlock)));
    drop(reader);
    assert!(pools.try_write().is_ok());
}

#[test]
fn invalid_capacity_and_failed_factory() {
    assert!(Pools::new(1, 2, 3, |_| 0).is_err());
    let pool = Pools::new(1, 1, 0, |_| -> u8 { panic!("factory failed") }).unwrap();
    assert!(std::panic::catch_unwind(|| pool.get(0)).is_err());
    assert_eq!(pool.counts(0).unwrap().outstanding, 0);
}
