//! StreamingBuffer cases exercised through the native reassembly store.
//! Sparse storage keeps runs, so capacity assertions concern retained bytes
//! and bounds on movement rather than the C allocator's alignment.
use super::*;
use crate::stream::{hosts, Budget, Stream};

fn buffer() -> Stream {
    let mut stream = Budget::default().stream();
    stream.expect(0);
    stream.policy = hosts::Policy::Last;
    stream
}

fn configured(size: u32, gap: u32) -> Stream {
    let stream = buffer();
    stream.budget.limits.set(Limits { size, gap, count: 4 });
    stream
}

fn put(stream: &mut Stream, at: u32, bytes: &[u8]) {
    stream.try_push(at, bytes).unwrap();
}

fn check(stream: &Stream, expected: &[(u64, &[u8])]) {
    let mut blocks = vec![];
    if !stream.bytes.is_empty() {
        blocks.push((stream.consumed, stream.pending().to_vec()));
    }
    let base = stream.consumed + stream.bytes.len() as u64;
    for (pos, bytes) in stream.queued.runs(stream.next.unwrap()) {
        let offset = base + pos as u64;
        if let Some((start, prior)) = blocks.last_mut() {
            if *start + prior.len() as u64 == offset {
                prior.extend_from_slice(bytes);
                continue
            }
        }
        blocks.push((offset, bytes.to_vec()));
    }
    let actual: Vec<_> = blocks.iter().map(|(k, b)| (*k, b.as_slice())).collect();
    assert_eq!(actual, expected);
    assert_eq!(stream.retained, expected.iter().map(|(_, b)| b.len()).sum::<usize>());
    assert_eq!(stream.budget.get(), stream.retained + stream.queued.len() * SEGMENT_SIZE);
}

fn straddle(at: u32, slide: u64, gap: u32) {
    let mut stream = configured(0, gap);
    let data: Vec<_> = (0..100).collect();
    put(&mut stream, 0, &data);
    put(&mut stream, at, &[b'x'; 16]);
    stream.advance_to(slide);
    assert_eq!(stream.consumed, slide);
    assert_eq!(stream.pending()[0], slide as u8);
    check(&stream, &[(slide, &data[slide as usize..]), (at as u64, &[b'x'; 16])]);
}

fn bridge() -> Stream {
    let mut stream = buffer();
    put(&mut stream, 0, b"ABCDEFGH");
    put(&mut stream, 14, b"01234567");
    check(&stream, &[(0, b"ABCDEFGH"), (14, b"01234567")]);
    put(&mut stream, 8, b"QWERTY");
    check(&stream, &[(0, b"ABCDEFGHQWERTY01234567")]);
    assert!(stream.queued.is_empty());
    stream
}

fn coalesce(order: &[u32], append: bool) {
    let mut stream = buffer();
    for (i, &at) in order.iter().enumerate() {
        put(&mut stream, at, &[b'A' + at as u8]);
        assert_eq!(stream.retained, i + 1);
    }
    put(&mut stream, 0, b"ABCDEFGHIJ");
    check(&stream, &[(0, b"ABCDEFGHIJ")]);
    put(&mut stream, if append { 10 } else { 0 }, b"abcdefghij");
    if append {
        check(&stream, &[(0, b"ABCDEFGHIJabcdefghij")]);
    } else {
        check(&stream, &[(0, b"abcdefghij")]);
    }
}

fn sparse() -> Stream {
    let mut stream = buffer();
    put(&mut stream, 0, b"AAAAAA");
    put(&mut stream, 5000, b"CCCCCC");
    stream
}

#[test]
fn straddle_after_slide() {
    straddle(200, 50, 262144);
}

#[test]
fn streaming_buffer_42() {
    straddle(1000, 60, 64);
}

#[test]
fn streaming_buffer_02() {
    let mut stream = buffer();
    put(&mut stream, 0, b"ABCDEFGH");
    put(&mut stream, 8, b"01234567");
    check(&stream, &[(0, b"ABCDEFGH01234567")]);
    stream.advance_to(6);
    assert_eq!(stream.base_seq(), Some(6));
    put(&mut stream, 16, b"QWERTY");
    check(&stream, &[(6, b"GH01234567QWERTY")]);
    stream.advance_to(12);
    assert_eq!(stream.base_seq(), Some(12));
    check(&stream, &[(12, b"4567QWERTY")]);
}

#[test]
fn streaming_buffer_03() {
    let mut stream = bridge();
    stream.advance_to(10);
    check(&stream, &[(10, b"ERTY01234567")]);
}

#[test]
fn streaming_buffer_04() {
    let mut stream = bridge();
    put(&mut stream, 124, b"XYZ");
    assert_eq!(stream.next, Some(22));
    check(&stream, &[(0, b"ABCDEFGHQWERTY01234567"), (124, b"XYZ")]);
}

#[test]
fn streaming_buffer_06() {
    coalesce(&[0, 2, 5, 7], false);
}

#[test]
fn streaming_buffer_07() {
    coalesce(&[1, 3, 5, 7], false);
}

#[test]
fn streaming_buffer_08() {
    coalesce(&[1, 3, 5, 7], true);
}

#[test]
fn streaming_buffer_09() {
    coalesce(&[1, 3, 7, 5], false);
}

#[test]
fn streaming_buffer_10() {
    coalesce(&[0, 3, 7, 1, 2, 6], false);
}

#[test]
fn streaming_buffer_11() {
    let mut stream = buffer();
    put(&mut stream, 0, b"ABCDEFGH");
    for at in [8, 100000] {
        assert_eq!(stream.budget.limits.get().check(8, 8, &stream.queued, at, u32::MAX as usize),
            Err(Failure::Limit));
    }
    assert_eq!(stream.budget.limits.get().check(8, 8, &stream.queued, 8, 1 << 30), Err(Failure::Limit));
    check(&stream, &[(0, b"ABCDEFGH")]);
}

#[test]
fn streaming_buffer_12() {
    // The caller's arena also holds the buffer header.
    let budget = Budget::new(0, 88);
    let header = std::mem::size_of::<(Dense, u64)>();
    assert!(budget.0.reserve(header, 88));
    let mut stream = budget.stream();
    put(&mut stream, 0, b"ABCDEFGHIJKLMNOP");
    assert_eq!(stream.try_push(16, b"ABCDEFGHIJKLMNOPQRSTUVWXYZABCDEFGHIJKLMNOPQRSTUVWXYZ"),
        Err(Failure::Memory));
    assert_eq!(stream.pending(), b"ABCDEFGHIJKLMNOP");
    drop(stream);
    budget.0.release(header);
    assert_eq!(budget.usage(), (0, 88));
}

#[test]
fn streaming_buffer_13() {
    let mut stream = buffer();
    for (i, c) in b"ABCD".iter().enumerate() {
        put(&mut stream, i as u32 * 5000, &[*c; 6]);
    }
    assert_eq!(stream.retained, 24);
    stream.advance_to(9000);
    assert_eq!(stream.base_seq(), Some(9000));
    assert!(stream.regions().1 < 7000);
    check(&stream, &[(10000, b"CCCCCC"), (15000, b"DDDDDD")]);
    stream.advance_to(15003);
    check(&stream, &[(15003, b"DDD")]);
    stream.advance_to(15006);
    check(&stream, &[]);
}

#[test]
fn streaming_buffer_14() {
    let mut stream = buffer();
    put(&mut stream, 0, b"ABCDEFGHIJ");
    put(&mut stream, 100000, b"0123456789");
    assert_eq!(stream.retained, 20);
    let before = stream.bytes.as_ptr();
    stream.advance_to(5);
    assert_eq!(stream.bytes.head, 5);
    assert_eq!(stream.bytes.as_ptr(), before.wrapping_add(5));
    check(&stream, &[(5, b"FGHIJ"), (100000, b"0123456789")]);
}

#[test]
fn streaming_buffer_15() {
    let mut stream = buffer();
    let blocks: Vec<_> = (0..8).map(|i| format!("{i:03}")).collect();
    let expected: Vec<_> = blocks.iter().enumerate().map(|(i, b)| (i as u64 * 2000, b.as_bytes())).collect();
    for &(at, bytes) in &expected { put(&mut stream, at as u32, bytes); }
    for i in 1..8 {
        stream.advance_to(expected[i].0);
        assert_eq!(stream.consumed, expected[i].0);
        check(&stream, &expected[i..]);
    }
}

#[test]
fn streaming_buffer_16() {
    let mut stream = buffer();
    put(&mut stream, 0, b"ABCDEFGHIJ");
    stream.advance_to(4);
    check(&stream, &[(4, b"EFGHIJ")]);
    put(&mut stream, 10, &[1; 20]);
    put(&mut stream, 30, &[2; 20]);
    stream.advance_to(48);
    check(&stream, &[(48, &[2; 2])]);
    let big = vec![b'Z'; 2 << 20];
    let len = big.len() as u64;
    put(&mut stream, 50, &big);
    let capacity = stream.bytes.capacity();
    assert!(capacity >= big.len() + 2);
    stream.advance_to(50 + len / 2);
    assert_eq!(stream.bytes.capacity(), capacity);
    stream.advance_to(50 + len - 100);
    assert!(stream.bytes.capacity() <= 4096);
    check(&stream, &[(50 + len - 100, &big[..100])]);
    put(&mut stream, 50 + len as u32, &big);
    stream.advance_to(50 + 2 * len);
    check(&stream, &[]);
    assert_eq!(stream.bytes.capacity(), 0);
}

#[test]
fn streaming_buffer_17() {
    let mut stream = buffer();
    put(&mut stream, 0, b"AAAAAA");
    put(&mut stream, 10000, b"CCCCCC");
    put(&mut stream, 400000, b"XXXXXX");
    assert_eq!(stream.max_regions, 2);
    stream.advance_to(9000);
    check(&stream, &[(10000, b"CCCCCC"), (400000, b"XXXXXX")]);
}

#[test]
fn streaming_buffer_19() {
    let mut stream = sparse();
    let original = stream.queued[0].1.as_ptr();
    for offset in [1000, 4500] {
        stream.advance_to(offset);
        assert_eq!(stream.consumed, offset);
        assert_eq!(stream.queued[0].1.as_ptr(), original);
        check(&stream, &[(5000, b"CCCCCC")]);
    }
    stream.advance_to(5003);
    check(&stream, &[(5003, b"CCC")]);
}

#[test]
fn streaming_buffer_20() {
    let mut stream = configured(1024, 262144);
    put(&mut stream, 0, b"AAAAAA");
    put(&mut stream, 1000, b"BBBBBB");
    assert_eq!(stream.try_push(1116, b"CCCCCC"), Err(Failure::Regions));
    check(&stream, &[(0, b"AAAAAA"), (1000, b"BBBBBB")]);
    stream.budget.limits.set(Limits { size: 0, ..Limits::default() });
    put(&mut stream, 1116, b"CCCCCC");
    check(&stream, &[(0, b"AAAAAA"), (1000, b"BBBBBB"), (1116, b"CCCCCC")]);
}

#[test]
fn streaming_buffer_21() {
    let mut stream = sparse();
    stream.advance_to(1000);
    check(&stream, &[(5000, b"CCCCCC")]);
    stream.advance_to(5003);
    check(&stream, &[(5003, b"CCC")]);
    for offset in [5006, 5010] {
        stream.advance_to(offset);
        assert_eq!(stream.consumed, offset);
        check(&stream, &[]);
    }
}

#[test]
fn streaming_buffer_22() {
    let mut stream = configured(1024, 262144);
    put(&mut stream, 0, b"AAAAAA");
    put(&mut stream, 400000, b"XXXXXX");
    assert_eq!(stream.max_regions, 2);
    assert_eq!(stream.try_push(2000, b"BBBBBB"), Err(Failure::Regions));
    check(&stream, &[(0, b"AAAAAA"), (400000, b"XXXXXX")]);
}

#[test]
fn streaming_buffer_23() {
    let mut stream = sparse();
    stream.advance_to(1000);
    assert_eq!(stream.queued[0].0, 5000);
    stream.advance_to(5003);
    assert_eq!(stream.base_seq(), Some(5003));
    assert!(stream.queued.is_empty());
    check(&stream, &[(5003, b"CCC")]);
}

#[test]
fn streaming_buffer_24() {
    use std::mem::size_of;
    assert_eq!(size_of::<Dense>(), size_of::<Vec<u8>>() + size_of::<usize>());
    assert_eq!(size_of::<Queue>(), size_of::<std::collections::VecDeque<Segment>>() + 2 * size_of::<usize>());
    assert_eq!(SEGMENT_SIZE, size_of::<Vec<u8>>() + size_of::<usize>());
}

#[test]
fn streaming_buffer_25() {
    let mut stream = configured(1000, 262144);
    put(&mut stream, 0, b"AAAAAA");
    put(&mut stream, 1000, b"BBBBBB");
    assert_eq!(stream.try_push(1006, b"C"), Err(Failure::Regions));
    put(&mut stream, 400000, b"DDDDDD");
    put(&mut stream, 400994, b"EEEEEE");
    assert_eq!(stream.try_push(401000, b"F"), Err(Failure::Regions));
    check(&stream, &[(0, b"AAAAAA"), (1000, b"BBBBBB"), (400000, b"DDDDDD"), (400994, b"EEEEEE")]);
}

#[test]
fn streaming_buffer_26() {
    let mut stream = configured(100, 262144);
    put(&mut stream, 0, b"AAAAAA");
    assert_eq!(stream.try_push(400000, &[1; 200]), Err(Failure::Regions));
    assert_eq!(stream.max_regions, 1);
    assert!(stream.queued.is_empty());
    stream.budget.limits.set(Limits { size: 200, ..Limits::default() });
    put(&mut stream, 400000, &[1; 200]);
    assert_eq!(stream.max_regions, 2);
    check(&stream, &[(0, b"AAAAAA"), (400000, &[1; 200])]);
}

#[test]
fn streaming_buffer_27() {
    let mut stream = buffer();
    let bytes: Vec<_> = (0..100).collect();
    put(&mut stream, 0, &bytes);
    put(&mut stream, 50000, b"BBBBBB");
    stream.advance_to(50);
    assert_eq!(stream.bytes.head, 50);
    put(&mut stream, 200, b"CCCCCC");
    check(&stream, &[(50, &bytes[50..]), (200, b"CCCCCC"), (50000, b"BBBBBB")]);
}

#[test]
fn streaming_buffer_28() {
    let mut stream = configured(0, 0);
    put(&mut stream, 0, &[b'A'; 400]);
    put(&mut stream, 400000, b"BBBBBB");
    stream.advance_to(350);
    // A block moved behind the head cannot be published at an earlier offset.
    put(&mut stream, 300, b"BBBBBB");
    assert_eq!(stream.base_seq(), Some(350));
    check(&stream, &[(350, &[b'A'; 50]), (400000, b"BBBBBB")]);
}

#[test]
fn streaming_buffer_29() {
    let mut stream = configured(0, 0);
    put(&mut stream, 0, b"AAAAAA");
    put(&mut stream, 100, b"BBBBBB");
    put(&mut stream, 120, &[b'C'; 400]);
    assert_eq!(stream.max_regions, 3);
    stream.advance_to(110);
    assert_eq!(stream.base_seq(), Some(110));
    check(&stream, &[(120, &[b'C'; 400])]);
}

#[test]
fn streaming_buffer_30() {
    let mut stream = configured(0, 0);
    put(&mut stream, 0, &[b'A'; 400]);
    put(&mut stream, 410, &[b'B'; 16]);
    assert_eq!(stream.max_regions, 2);
    stream.advance_to(10);
    check(&stream, &[(10, &[b'A'; 390]), (410, &[b'B'; 16])]);
    put(&mut stream, 400, &[b'C'; 10]);
    assert!(stream.queued.is_empty());
    assert_eq!(stream.pending().len(), 416);
    assert_eq!(&stream.pending()[400..], &[b'B'; 16]);
}

#[test]
fn streaming_buffer_31() {
    let mut stream = buffer();
    put(&mut stream, 0, b"AAAAAA");
    put(&mut stream, 59990, b"abcdefghijklmnopqrst");
    put(&mut stream, 100000, b"BBBBBB");
    assert_eq!(stream.max_regions, 1);
    stream.advance_to(60000);
    check(&stream, &[(60000, b"klmnopqrst"), (100000, b"BBBBBB")]);
}

#[test]
fn streaming_buffer_32() {
    let mut stream = configured(400, 0);
    put(&mut stream, 0, &[b'A'; 400]);
    put(&mut stream, 410, &[b'B'; 16]);
    stream.advance_to(10);
    stream.window = 406;
    assert_eq!(stream.try_push(400, &[b'C'; 10]), Err(Failure::Memory));
    assert_eq!(stream.max_regions, 2);
    check(&stream, &[(10, &[b'A'; 390]), (410, &[b'B'; 16])]);
}

#[test]
fn streaming_buffer_38() {
    for len in [1500, 4] {
        let mut stream = configured(0, 64);
        put(&mut stream, 0, &vec![b'A'; len]);
        put(&mut stream, 3000, b"BBBB");
        stream.advance_to(1000);
        if len == 1500 {
            check(&stream, &[(1000, &[b'A'; 500]), (3000, b"BBBB")]);
        } else {
            check(&stream, &[(3000, b"BBBB")]);
        }
        assert_eq!(stream.pending().len(), len.saturating_sub(1000));
    }
}

#[test]
fn streaming_buffer_39() {
    let flow = crate::legacy::tcp_flow(80);
    assert!(flow.streams[0].is_none());
    assert!(flow.streams[0].as_deref().map(Stream::pending).unwrap_or_default().is_empty());
    let stream = buffer();
    assert_eq!(stream.available(None), 0);
    assert!(stream.pending().is_empty());
}

#[test]
fn streaming_buffer_40() {
    let mut stream = Budget::new(0, 80).stream();
    let data: Vec<_> = (0..80).collect();
    put(&mut stream, 0, &data[..10]);
    put(&mut stream, 10, &data[10..50]);
    put(&mut stream, 50, &data[50..]);
    assert_eq!(stream.bytes.capacity(), 80);
    check(&stream, &[(0, &data)]);
}

#[test]
fn streaming_buffer_41() {
    let mut stream = buffer();
    let data = vec![b'Z'; 16384];
    for (at, len) in [(0, 2048), (2048, 2048), (4096, 1), (8292, 100)] {
        put(&mut stream, at, &data[..len]);
    }
    check(&stream, &[(0, &data[..4097]), (8292, &data[..100])]);
    put(&mut stream, 4097, &data[..8300]);
    check(&stream, &[(0, &data[..12397])]);
    let mut stream = buffer();
    let big = vec![b'X'; 1 << 20];
    for offset in [0, 1 << 20] { put(&mut stream, offset, &big); }
    put(&mut stream, 2 << 20, b"Z");
    put(&mut stream, (2 << 20) + 1, &big);
    assert_eq!(stream.pending().len(), (3 << 20) + 1);
    assert_eq!(&stream.pending()[2 << 20..(2 << 20) + 2], b"ZX");
    assert!(stream.queued.is_empty());
    let mut stream = configured(9000, 262144);
    put(&mut stream, 0, &data[..2048]);
    put(&mut stream, 8292, &data[..100]);
    check(&stream, &[(0, &data[..2048]), (8292, &data[..100])]);
    let mut stream = configured(0, 64);
    for at in [0, 1000, 40] { put(&mut stream, at, &data[..10]); }
    assert_eq!(stream.max_regions, 2);
    check(&stream, &[(0, &data[..10]), (40, &data[..10]), (1000, &data[..10])]);
}

#[test]
fn streaming_buffer_43() {
    let mut stream = buffer();
    let byte = |i: u32| b'a' + (i % 26) as u8;
    for i in 0..2000 { put(&mut stream, i * 2, &[byte(i)]); }
    assert_eq!(stream.retained, 2000);
    stream.advance_to(1000);
    put(&mut stream, 4000, b"Z");
    assert_eq!(stream.consumed, 1000);
    assert_eq!(stream.retained, 1501);
    assert_eq!(stream.pending(), &[byte(500)]);
    for (i, &(seq, ref data)) in (501..2000).zip(stream.queued.iter()) {
        assert_eq!(seq, 2 * i);
        assert_eq!(data, &[byte(i)]);
    }
    assert_eq!(stream.queued.back().unwrap().1, b"Z");
}

#[test]
fn streaming_buffer_44() {
    let mut stream = configured(1024, 262144);
    put(&mut stream, 0, &[1; 1000]);
    put(&mut stream, 1000, &[1; 1000]);
    put(&mut stream, 2010, &[1; 10]);
    put(&mut stream, 3000, &[2; 10]);
    assert_eq!(stream.try_push(3100, &[2; 10]), Err(Failure::Regions));
    put(&mut stream, 2000, &[1; 10]);
    put(&mut stream, 2020, &[1; 1500]);
    check(&stream, &[(0, &[1; 3520])]);
    let mut stream = configured(1024, 64);
    put(&mut stream, 0, &[1; 900]);
    put(&mut stream, 1100, &[1; 600]);
    assert_eq!(stream.max_regions, 2);
    put(&mut stream, 900, &[1; 200]);
    check(&stream, &[(0, &[1; 1700])]);
    let mut stream = configured(1024, 64);
    put(&mut stream, 0, &[1; 1000]);
    put(&mut stream, 1000, &[1; 1000]);
    put(&mut stream, 2100, &[1; 10]);
    assert_eq!(stream.max_regions, 2);
    put(&mut stream, 2050, &[2; 40]);
    check(&stream, &[(0, &[1; 2000]), (2050, &[2; 40]), (2100, &[1; 10])]);
}

#[test]
fn streaming_buffer_45() {
    for policy in [hosts::Policy::First, hosts::Policy::Last] {
        let mut stream = configured(0, 16);
        stream.policy = policy;
        put(&mut stream, 0, b"ab");
        put(&mut stream, 4, b"ef");
        stream.window = 5;
        assert_eq!(stream.try_push(2, b"cd"), Err(Failure::Memory));
        assert_eq!(stream.next, Some(2));
        check(&stream, &[(0, b"ab"), (4, b"ef")]);
        stream.window = 6;
        put(&mut stream, 2, b"cd");
        check(&stream, &[(0, b"abcdef")]);
    }
}

#[test]
fn streaming_buffer_46() {
    let mut stream = configured(0, 16);
    let mut data = [b'A'; 192];
    data[..2].copy_from_slice(b"ab");
    data[2..128].fill(b'B');
    put(&mut stream, 0, &data[..2]);
    put(&mut stream, 128, &data[128..]);
    assert_eq!(stream.max_regions, 2);
    stream.limit = 191;
    assert_eq!(stream.try_push(2, &data[2..128]), Err(Failure::Memory));
    assert_eq!(stream.next, Some(2));
    check(&stream, &[(0, b"ab"), (128, &data[128..])]);
    stream.limit = 192;
    put(&mut stream, 2, &data[2..128]);
    check(&stream, &[(0, &data)]);
}
