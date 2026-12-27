//! Raw inspection windows and gaps from the TCP reassembly tests.
use super::*;

struct Inline {
    window: Window,
    start: u32,
}

impl Inline {
    fn new(isn: u32) -> Self {
        let raw = Inspection::new(&Budget::default(), true, [9; 2]);
        let [mut window, _] = raw.sides;
        let start = isn.wrapping_add(1);
        window.stream.expect(start);
        Self { window, start }
    }

    fn step(&mut self, seq: u32, data: &[u8], expected: &[u8], ack: u32) {
        let side = &mut self.window;
        let edit = side.stream.normalize(seq, data, 0, &[]);
        side.stream.push(seq, edit.as_deref().unwrap_or(data));
        let mut buffer = Vec::new();
        let offset = seq.wrapping_sub(self.start) as usize;
        let (view, edge) = if offset + data.len() <= side.stream.bytes.len() {
            (RawView { data: side.stream.pending(), base: 0, new: offset..offset + data.len(),
                inline: true, chunk: side.chunk }, None)
        } else {
            (side.queued_view(&mut buffer).unwrap(), Some(ack.wrapping_sub(self.start) as usize))
        };
        assert_eq!(&view.data[view.inline_range()], expected);
        side.raw_progress = view.progress(side.raw_progress, edge);
    }
}

fn gap_snapshot(stream: &Stream, expected: &[Option<u8>]) {
    let base = stream.base_seq().unwrap();
    let mut got: Vec<_> = stream.pending().iter().copied().map(Some).collect();
    for (seq, data) in stream.queued.iter() {
        let start = seq.wrapping_sub(base) as usize;
        got.resize(got.len().max(start + data.len()), None);
        for (slot, &byte) in got[start..].iter_mut().zip(data) { *slot = Some(byte); }
    }
    assert_eq!(got, expected);
}

#[test]
fn gap_25() {
    let mut stream = Budget::default().stream();
    stream.expect(7);
    stream.push(10, b"BB");
    gap_snapshot(&stream, &[None, None, None, Some(b'B'), Some(b'B')]);
    stream.push(12, b"CC");
    gap_snapshot(&stream, &[None, None, None, Some(b'B'), Some(b'B'), Some(b'C'), Some(b'C')]);
    stream.push(7, b"AAA");
    assert_eq!(stream.pending(), b"AAABBCC");
}

#[test]
fn gap_26() {
    let mut stream = Budget::default().stream();
    stream.expect(10);
    stream.push(10, b"AAA");
    assert_eq!(stream.pending(), b"AAA");
    stream.push(15, b"CC");
    gap_snapshot(&stream, &[Some(b'A'), Some(b'A'), Some(b'A'), None, None, Some(b'C'), Some(b'C')]);
    stream.push(13, b"BB");
    assert_eq!(stream.pending(), b"AAABBCC");
}

#[test]
fn gap_27() {
    let mut stream = Budget::default().stream();
    stream.expect(10);
    stream.push(10, b"AAA");
    assert_eq!(stream.pending(), b"AAA");
    stream.push(13, b"BB");
    assert_eq!(stream.pending(), b"AAABB");
    stream.push(15, b"CC");
    assert_eq!(stream.pending(), b"AAABBCC");
}

#[test]
fn gap_28() {
    let mut stream = Budget::default().stream();
    stream.expect(7);
    stream.push(10, b"AAA");
    gap_snapshot(&stream, &[None, None, None, Some(b'A'), Some(b'A'), Some(b'A')]);
    stream.push(13, b"BB");
    gap_snapshot(&stream, &[None, None, None, Some(b'A'), Some(b'A'), Some(b'A'), Some(b'B'), Some(b'B')]);
    stream.push(15, b"CC");
    gap_snapshot(&stream, &[None, None, None, Some(b'A'), Some(b'A'), Some(b'A'), Some(b'B'), Some(b'B'), Some(b'C'), Some(b'C')]);
}

#[test]
fn gap_29() {
    let mut stream = Budget::default().stream();
    stream.expect(10);
    stream.push(10, b"AAA");
    assert_eq!(stream.pending(), b"AAA");
    stream.push(15, b"CC");
    gap_snapshot(&stream, &[Some(b'A'), Some(b'A'), Some(b'A'), None, None, Some(b'C'), Some(b'C')]);
}

#[test]
fn raw_01() {
    let mut run = Inline::new(1);
    run.step(2, b"AAA", b"AAA", 2);
    run.step(5, b"BBB", b"AAABBB", 2);
    run.step(8, b"CCC", b"AAABBBCCC", 2);
}

#[test]
fn raw_02() {
    let mut run = Inline::new(1);
    run.step(2, b"AAA", b"AAA", 2);
    run.step(5, b"BBB", b"AAABBB", 2);
    run.step(11, b"DDD", b"DDD", 2);
    run.step(8, b"CCC", b"BBBCCCDDD", 2);
}

#[test]
fn raw_03() {
    let mut run = Inline::new(1);
    run.step(2, b"AAA", b"AAA", 2);
    run.step(11, b"DDD", b"DDD", 2);
    run.step(8, b"CCC", b"CCCDDD", 2);
}

#[test]
fn raw_04() {
    let mut run = Inline::new(1);
    run.step(2, b"AAAAA", b"AAAAA", 2);
    run.step(10, b"CCCCC", b"CCCCC", 2);
    run.step(7, b"BBB", b"AAABBBCCC", 2);
}

#[test]
fn raw_05() {
    let mut run = Inline::new(1);
    run.step(2, b"AAAAA", b"AAAAA", 2);
    run.step(10, b"CCCCC", b"CCCCC", 2);
    run.step(2, b"EEEEEEEEEEEEE", b"AAAAAEEECCCCC", 2);
}

#[test]
fn raw_06() {
    let mut run = Inline::new(1);
    run.step(2, b"AAAAA", b"AAAAA", 2);
    run.step(16, b"CCCCC", b"CCCCC", 2);
    run.step(7, b"BBBBBBBBB", b"ABBBBBBBBBC", 2);
    run.step(21, b"DDDDDDDDDD", b"CCCDDDDDDDDDD", 2);
}

#[test]
fn raw_07() {
    let mut run = Inline::new(1);
    run.step(2, b"AAAAAAA", b"AAAAAAA", 2);
    run.step(9, b"BBBBBBB", b"AAABBBBBBB", 2);
    run.step(16, b"C", b"ABBBBBBBC", 2);
    run.step(17, b"DDDDDDDD", b"BBCDDDDDDDD", 2);
}

#[test]
fn raw_08() {
    let mut run = Inline::new(1);
    run.step(2, b"AAA", b"AAA", 3);
    assert_eq!(run.window.raw_progress, 3);
    run.step(8, b"CCC", b"CCC", 3);
    assert_eq!(run.window.raw_progress, 3);
    run.step(11, b"DDD", b"CCCDDD", 8);
    assert_eq!(run.window.raw_progress, 12);
}

fn acknowledged(stream: &mut Stream, ack: u32) -> Vec<(u64, usize)> {
    let mut runs = Vec::new();
    loop {
        let offset = stream.consumed;
        stream.feed(Some(ack), |bytes| {
            runs.push((offset, bytes.len()));
            bytes.len()
        });
        if stream.resume_gap(ack).is_none() {
            stream.partial_gap(ack);
            break
        }
    }
    runs
}

fn raw_gap() -> Stream {
    let mut stream = Budget::default().stream();
    stream.push(2, b"ABCD");
    stream.push(106, &[b'X'; 3000]);
    stream
}

#[test]
fn reassembly_test33() {
    let budget = Budget::default();
    let mut stream = budget.stream();
    stream.expect(1);
    stream.push(10, &[0; 10]);
    assert_eq!(budget.take_failure(), None);
    stream.push(20, &[0; 10]);
    assert_eq!(budget.take_failure(), None);
    stream.push(40, &[0; 10]);
    assert_eq!(budget.take_failure(), None);
    stream.push(5, &[0; 30]);
    assert_eq!(budget.take_failure(), None);
    assert_eq!(stream.queued_end(), Some(50));
}

#[test]
fn reassembly_test34() {
    let budget = Budget::default();
    let mut stream = budget.stream();
    stream.expect(857961231);
    stream.push(857961230, &[0; 304]);
    assert_eq!(budget.take_failure(), None);
    stream.push(857961534, &[0; 1460]);
    assert_eq!(budget.take_failure(), None);
    stream.push(857963582, &[0; 1460]);
    assert_eq!(budget.take_failure(), None);
    stream.push(857960946, &[0; 1460]);
    assert_eq!(budget.take_failure(), None);
    assert_eq!(stream.queued_end(), Some(857965042));
}

#[test]
fn reassembly_test44() {
    let budget = Budget::new(0, 1024);
    let mut stream = budget.stream();
    stream.push(1, &[1; 500]);
    assert_eq!(budget.usage(), (500, 1024));
    stream.discard(500);
    assert_eq!(budget.usage(), (0, 1024));
    assert!(budget.0.reserve(500, 1024));
    assert!(!budget.0.reserve(1025, 1024));
    budget.0.release(500);
    drop(stream);
    assert_eq!(budget.usage(), (0, 1024));
}

#[test]
fn reassembly_test45() {
    let mut stream = Budget::new(100, MAX_BUFFERED).stream();
    stream.expect(101);
    stream.push(101, &[0; 100]);
    assert!(!stream.at_depth());
    stream.push(201, &[0; 100]);
    assert!(stream.at_depth());
    assert_eq!(stream.pending().len(), 100);
    assert!(!stream.stopped);
}

#[test]
fn reassembly_test46() {
    let mut stream = Budget::new(0, MAX_BUFFERED).stream();
    stream.expect(101);
    stream.push(101, &[0; 100]);
    assert!(!stream.at_depth());
    stream.push(201, &[0; 100]);
    assert!(!stream.at_depth());
    assert_eq!(stream.pending().len(), 200);
    assert!(!stream.stopped);
}

#[test]
fn reassembly_test47() {
    let request = b"GET /EVILSUFF HTTP/1.1\r\n\r\n";
    let parts: Vec<_> = request.chunks(1).map(|byte| (false, byte)).collect();
    let mut frames = crate::legacy::tcp_exchange(80, &parts);
    let shift = [4294967289u32 - 100, 572799781 - 400];
    for frame in &mut frames {
        let dir = usize::from(frame[12] == 198);
        let seq = u32::from_be_bytes(frame[24..28].try_into().unwrap());
        let ack = u32::from_be_bytes(frame[28..32].try_into().unwrap());
        frame[24..28].copy_from_slice(&seq.wrapping_add(shift[dir]).to_be_bytes());
        if frame[33] & 16 != 0 {
            frame[28..32].copy_from_slice(&ack.wrapping_add(shift[1-dir]).to_be_bytes());
        }
    }
    let rule = r#"alert http any any -> any any (http.uri; content:"/EVILSUFF"; sid:47;)"#;
    assert_eq!(crate::legacy::replay(101, &frames, &[rule]), [47]);
}

#[test]
fn reassembly_test48() {
    let budget = Budget::new(0, 1);
    let mut stream = budget.stream();
    stream.expect(1);
    stream.push(10, &[0; 10]);
    assert_eq!(budget.take_failure(), Some(Failure::Memory));
    assert!(stream.stopped);
    assert!(stream.queued.is_empty());
    assert_eq!(budget.usage().0, 0);
}

#[test]
fn reassembly_test49() {
    for (requested, expected) in [(0, 256), (1, 1), (8, 8), (256, 256), (257, 256), (u16::MAX, 256)] {
        let limits = Limits::load(&std::collections::BTreeMap::from([
            ("stream.reassembly.max-regions".into(), requested.to_string())])).unwrap();
        assert_eq!(limits.count, expected);
    }
}

#[test]
fn reassembly_test50() {
    let mut stream = raw_gap();
    assert_eq!(acknowledged(&mut stream, 2 + 50), [(0, 4)]);
    assert_eq!(stream.consumed, 50);
    assert_eq!(acknowledged(&mut stream, 2 + 3104), [(104, 3000)]);
    assert_eq!(stream.consumed, 3104);
}

#[test]
fn reassembly_test51() {
    let mut stream = raw_gap();
    assert_eq!(acknowledged(&mut stream, 2 + 1104), [(0, 4), (104, 1000)]);
    assert_eq!(stream.consumed, 1104);
    assert_eq!(stream.pending().len(), 2000);
}

#[test]
fn reassembly_inline_test01() {
    let mut run = Inline::new(1);
    run.window.chunk = 2560;
    run.window.stream.push(2, &[b'A'; 5]);
    run.window.stream.push(7, &[b'B'; 5]);
    run.window.stream.push(12, &[b'C'; 5]);
    let side = &run.window;
    assert_eq!(side.stream.base_seq(), Some(2));
    assert!(side.stream.queued.is_empty());
    assert_eq!(side.stream.pending(), b"AAAAABBBBBCCCCC");
    let view = RawView { data: side.stream.pending(), base: 0, new: 10..15,
        inline: true, chunk: side.chunk };
    assert_eq!(&view.data[view.inline_range()], b"AAAAABBBBBCCCCC");
}

#[test]
fn reassembly_inline_test02() {
    let mut run = Inline::new(1);
    run.window.chunk = 2560;
    run.window.stream.push(2, &[b'A'; 5]);
    run.window.stream.push(7, &[b'B'; 5]);
    run.window.stream.push(12, &[b'C'; 5]);
    run.window.stream.push(17, &[b'D'; 5]);
    let side = &run.window;
    assert_eq!(side.stream.base_seq(), Some(2));
    assert!(side.stream.queued.is_empty());
    assert_eq!(side.stream.pending(), b"AAAAABBBBBCCCCCDDDDD");
    let view = RawView { data: side.stream.pending(), base: 0, new: 10..15,
        inline: true, chunk: side.chunk };
    assert_eq!(&view.data[view.inline_range()], b"AAAAABBBBBCCCCCDDDDD");
}

#[test]
fn reassembly_inline_test03() {
    let mut run = Inline::new(1);
    run.window.chunk = 15;
    run.window.stream.push(2, &[b'A'; 5]);
    run.window.stream.push(7, &[b'B'; 5]);
    run.window.stream.push(12, &[b'C'; 5]);
    run.window.stream.push(17, &[b'D'; 5]);
    let side = &run.window;
    assert_eq!(side.stream.base_seq(), Some(2));
    assert!(side.stream.queued.is_empty());
    assert_eq!(side.stream.pending(), b"AAAAABBBBBCCCCCDDDDD");
    let view = RawView { data: side.stream.pending(), base: 0, new: 15..20,
        inline: true, chunk: side.chunk };
    assert_eq!(&view.data[view.inline_range()], b"BBBBBCCCCCDDDDD");
}

#[test]
fn reassembly_inline_test04() {
    let mut run = Inline::new(1);
    run.window.chunk = 16;
    run.window.stream.push(2, &[b'A'; 5]);
    run.window.stream.push(7, &[b'B'; 5]);
    run.window.stream.push(12, &[b'C'; 5]);
    run.window.stream.push(17, &[b'D'; 5]);
    let side = &run.window;
    assert_eq!(side.stream.base_seq(), Some(2));
    assert!(side.stream.queued.is_empty());
    assert_eq!(side.stream.pending(), b"AAAAABBBBBCCCCCDDDDD");
    let view = RawView { data: side.stream.pending(), base: 0, new: 15..20,
        inline: true, chunk: side.chunk };
    assert_eq!(&view.data[view.inline_range()], b"ABBBBBCCCCCDDDDD");
}

#[test]
fn reassembly_inline_test08() {
    let mut run = Inline::new(1);
    run.window.chunk = 15;
    run.window.stream.push(2, &[b'A'; 5]);
    run.window.stream.push(7, &[b'B'; 5]);
    run.window.stream.push(12, &[b'C'; 5]);
    run.window.stream.push(17, &[b'D'; 5]);
    let side = &run.window;
    assert_eq!(side.stream.base_seq(), Some(2));
    assert!(side.stream.queued.is_empty());
    assert_eq!(side.stream.pending(), b"AAAAABBBBBCCCCCDDDDD");
    let view = RawView { data: side.stream.pending(), base: 0, new: 15..20,
        inline: true, chunk: side.chunk };
    assert_eq!(&view.data[view.inline_range()], b"BBBBBCCCCCDDDDD");
}

#[test]
fn reassembly_inline_test09() {
    let mut run = Inline::new(1);
    run.window.chunk = 20;
    run.window.stream.push(2, &[b'A'; 5]);
    run.window.stream.push(7, &[b'B'; 5]);
    run.window.stream.push(17, &[b'D'; 5]);
    run.window.stream.push(12, &[b'C'; 5]);
    let side = &run.window;
    assert_eq!(side.stream.base_seq(), Some(2));
    assert!(side.stream.queued.is_empty());
    assert_eq!(side.stream.pending(), b"AAAAABBBBBCCCCCDDDDD");
    let view = RawView { data: side.stream.pending(), base: 0, new: 10..15,
        inline: true, chunk: side.chunk };
    assert_eq!(&view.data[view.inline_range()], b"AAAAABBBBBCCCCCDDDDD");
}

#[test]
fn reassembly_inline_test10() {
    let mut stream = Budget::default().stream();
    stream.push(2, b"GE");
    stream.feed(None, |_| 0);
    assert_eq!(stream.base_seq(), Some(2));
    stream.push(4, b"T /");
    stream.push(7, b"HTTP/1.0\r\n\r\n");
    stream.feed(None, |message| {
        assert_eq!(message, b"GET /HTTP/1.0\r\n\r\n");
        message.len()
    });
    assert_eq!(stream.consumed, 17);
}

#[test]
fn reassembly_insert_test01() {
    let mut run = Inline::new(1);
    run.window.chunk = 2560;
    run.window.stream.push(2, &[b'A'; 5]);
    run.window.stream.push(7, &[b'B'; 5]);
    run.window.stream.push(14, &[b'D'; 2]);
    run.window.stream.push(16, &[b'D'; 6]);
    run.window.stream.push(12, &[b'C'; 5]);
    let side = &run.window;
    assert_eq!(side.stream.base_seq(), Some(2));
    assert!(side.stream.queued.is_empty());
    assert_eq!(side.stream.pending(), b"AAAAABBBBBCCCCCDDDDD");
}

#[test]
fn reassembly_insert_test02() {
    let mut stream = Budget::default().stream();
    stream.expect(2);
    for i in 2..10 {
        stream.push(i * 10, b"A");
    }
    stream.push(2, &[b'B'; 1024]);
    assert_eq!(stream.pending(), &[b'B'; 1024]);
    assert!(stream.queued.is_empty());
}

#[test]
fn reassembly_insert_test03() {
    let mut stream = Budget::default().stream();
    stream.expect(2);
    stream.push(2, &[b'A'; 1024]);
    for i in 2..10 {
        stream.push(i * 10, b"B");
    }
    assert_eq!(stream.pending(), &[b'A'; 1024]);
    assert!(stream.queued.is_empty());
}

fn http_protocols(segments: &[(usize, u32, u32, u8, &[u8])]) -> Vec<[std::borrow::Cow<'static, str>; 5]> {
    let packets: Vec<_> = segments.iter().map(|&(dir, seq, ack, flags, bytes)|
        crate::legacy::tcp_frame(80, dir, seq, ack, flags, bytes)).collect();
    let policy = crate::flow::Policy::from_config(&Default::default()).unwrap();
    crate::legacy::replay_with(101, &packets, &[], policy, true).protocols
}

#[test]
fn reassembly_test39() {
    let request1 = b"GE";
    let request2 = b"T /index.html HTTP/1.0\r\nHost: localhost\r\nUser-Agent: ApacheBench/2.3\r\nAccept: */*\r\n\r\n";
    let response = b"HTTP/1.1 200 OK\r\nDate: Fri, 23 Sep 2011 06:29:39 GMT\r\nServer: Apache/2.2.15 (Unix) DAV/2\r\nLast-Modified: Thu, 04 Nov 2010 15:04:46 GMT\r\nETag: \"ab8965-2c-4943b7a7f7f80\"\r\nAccept-Ranges: bytes\r\nContent-Length: 44\r\nConnection: close\r\nContent-Type: text/html\r\nX-Pad: avoid browser bug\r\n\r\n<html><body><h1>It works!</h1></body></html>";
    let trace = http_protocols(&[
        (0, 0, 0, 2, b""),
        (1, 0, 1, 18, b""),
        (0, 1, 1, 16, b""),
        (0, 1, 1, 24, request1),
        (1, 1, 3, 16, b""),
        (0, 3, 1, 24, request2),
        (1, 1, 88, 24, response),
        (0, 88, 328, 16, b""),
        (1, 328, 88, 24, b""),
        (0, 88, 328, 16, b""),
        (1, 328, 88, 24, b""),
        (0, 88, 328, 24, request1),
        (1, 328, 90, 16, b""),
        (1, 328, 90, 16, b""),
        (0, 90, 328, 24, request2),
        (1, 328, 175, 16, b""),
        (1, 328, 175, 16, b""),
        (0, 175, 328, 16, b""),
    ]);
    assert_eq!(trace.len(), 18);
    for protocols in &trace[..6] {
        assert_eq!(&protocols[..3], &["unknown", "unknown", "unknown"]);
    }
    assert_eq!(&trace[6][..3], &["http", "http", "unknown"]);
    for protocols in &trace[7..] {
        assert_eq!(&protocols[..3], &["http", "http", "http"]);
    }
}

#[test]
fn reassembly_test40() {
    let response = b"HTTP/1.0 200 OK\r\nServer: VictorServer/1.0\r\n\r\n";
    let trace = http_protocols(&[
        (0, 9, 0, 2, b""), (1, 9, 10, 18, b""), (0, 10, 10, 16, b""),
        (0, 10, 10, 24, b"P"), (1, 10, 11, 24, response),
        (0, 11, 55, 24, b"O"), (1, 55, 12, 24, response),
        (0, 12, 100, 24, b"S"), (1, 100, 13, 24, response),
        (0, 13, 145, 24, b"T \r\n"), (1, 145, 16, 24, response),
    ]);
    assert_eq!(trace.len(), 11);
    assert_eq!(trace.last().unwrap()[0], "http");
}

#[test]
fn tcp_23() {
    let budget = Budget::default();
    let mut stream = budget.stream();
    stream.expect(3184324453);
    for (seq, len) in [(3184324453, 2), (3184324455, 2), (3184324453, 6)] {
        stream.push(seq, &[0; 1460][..len]);
    }
    assert_eq!(stream.pending().len(), 6);
    drop(stream);
    assert_eq!(budget.usage().0, 0);
}

#[test]
fn tcp_24() {
    let budget = Budget::default();
    let mut stream = budget.stream();
    stream.expect(3184324454);
    for (seq, len) in [(3184324455, 4), (3184324459, 2), (3184324459, 4)] {
        stream.push(seq, &[0; 1460][..len]);
    }
    assert_eq!(stream.queued.back().unwrap().1.len(), 4);
    assert_eq!(stream.queued_end(), Some(3184324463));
    drop(stream);
    assert_eq!(budget.usage().0, 0);
}
