//! The native dispatcher connects jobs directly by worker index. A send
//! to a selected worker must reach only its corresponding receiver.
use super::*;

fn deliver(queues: &[SyncSender<Job>], readers: &[mpsc::Receiver<Job>]) {
    assert_eq!(queues.len(), readers.len());
    for (index, q) in queues.iter().enumerate() {
        send(q, Job::Clock(DateTime::from_timestamp(index as i64, 0).unwrap().into(), Expiry::Replay(Some(21)))).unwrap();
    }
    for (index, reader) in readers.iter().enumerate().rev() {
        let Job::Clock(time, Expiry::Replay(Some(21))) = reader.try_recv().unwrap() else { panic!() };
        assert_eq!(time.time.timestamp(), index as i64);
        assert!(matches!(reader.try_recv(), Err(mpsc::TryRecvError::Empty)));
    }
}

#[test]
fn existing_queues() {
    let (queues, readers): (Vec<_>, Vec<_>) = worker_queues(4).unzip();
    assert_eq!(queues.len(), 4);
    let selected = queues.clone();
    drop(queues);
    deliver(&selected, &readers);
}

#[test]
fn single_queue() {
    let (queues, readers): (Vec<_>, Vec<_>) = worker_queues(1).unzip();
    assert_eq!(queues.len(), 1);
    let selected = queues.clone();
    drop(queues);
    deliver(&selected, &readers);
}

#[test]
fn new_queues() {
    let (queues, readers): (Vec<_>, Vec<_>) = worker_queues(4).unzip();
    assert_eq!(queues.len(), 4);
    deliver(&queues, &readers);
    drop(readers);
    for q in &queues {
        assert!(send(q, Job::Clock(DateTime::UNIX_EPOCH.into(), Expiry::Live)).is_err());
    }
}

#[test]
fn publish_pointer() {
    use std::sync::atomic::AtomicPtr;
    let pointer = AtomicPtr::<i32>::default();
    assert!(pointer.load(Ordering::Acquire).is_null());
    let mut a = 10;
    let mut b = 20;
    for value in [&mut a, &mut b] {
        pointer.store(value, Ordering::Release);
        assert!(std::ptr::eq(pointer.load(Ordering::Acquire), value));
    }
}
