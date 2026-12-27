//! One-second byte buckets from util-flow-rate.c. Each step supplies
//! elapsed seconds, packet length, expected sum and start of the ring.
use super::*;

fn replay(interval: usize, rows: &[(i64, u64, u64, i64)]) -> Window {
    let mut window = Window::default();
    assert_eq!(window.sum, 0);
    for &(time, bytes, total, start) in rows {
        window.update(100 + time, bytes, interval);
        assert_eq!(window.sum, total);
        assert_eq!(window.start, Some(100 + start));
        assert_eq!(window.buckets.len(), interval);
        assert_eq!(window.buckets.iter().sum::<u64>(), total);
        let index = (time - start) as usize;
        assert_eq!(window.last, index);
        assert_eq!(window.buckets[index], if time == 0 { total } else { bytes });
    }
    window
}

#[test]
fn rate_01() {
    replay(10, &[
        (0, 48, 48, 0),
        (0, 44, 92, 0),
        (0, 47, 139, 0),
    ]);
}

#[test]
fn rate_02() {
    replay(4, &[
        (0, 48, 48, 0),
        (1, 44, 92, 0),
        (2, 47, 139, 0),
        (3, 46, 185, 0),
    ]);
}

#[test]
fn rate_03() {
    replay(4, &[
        (0, 48, 48, 0),
        (1, 44, 92, 0),
        (2, 47, 139, 0),
        (3, 46, 185, 0),
        (4, 43, 180, 4),
        (5, 47, 183, 4),
    ]);
}

#[test]
fn rate_04() {
    let result = replay(4, &[
        (0, 48, 48, 0),
        (1, 44, 92, 0),
        (2, 47, 139, 0),
        (6, 43, 43, 6),
        (8, 46, 89, 6),
    ]);
    assert_eq!(result.buckets, [43, 0, 46, 0]);
}

#[test]
fn rate_05() {
    replay(4, &[
        (0, 48, 48, 0),
        (1, 44, 92, 0),
        (2, 47, 139, 0),
        (3, 46, 185, 0),
        (6, 43, 89, 6),
    ]);
}

#[test]
fn rate_06() {
    let result = replay(4, &[
        (0, 48, 48, 0),
        (1, 44, 92, 0),
        (2, 47, 139, 0),
        (3, 46, 185, 0),
        (4, 43, 180, 4),
        (7, 48, 91, 4),
    ]);
    assert_eq!(result.buckets, [43, 0, 0, 48]);
}

#[test]
fn rate_07() {
    let result = replay(4, &[
        (0, 48, 48, 0),
        (1, 44, 92, 0),
        (2, 47, 139, 0),
        (3, 46, 185, 0),
        (5, 43, 136, 5),
        (8, 48, 91, 5),
    ]);
    assert_eq!(result.buckets, [43, 0, 0, 48]);
}
