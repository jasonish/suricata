use super::*;

fn segments(input: [(u32, u8); 3]) {
    let budget = Budget::default();
    budget.trace(true);
    let mut stream = budget.stream();
    stream.expect(2);
    for (seq, byte) in input {
        stream.try_push(seq, &[byte; 5]).unwrap();
    }
    assert_eq!(stream.pending(), b"AAAAABBBBBCCCCC");
    // The native tree retains offsets relative to the first data byte.
    let starts: Vec<_> = stream.segments.as_ref().unwrap().ends.iter()
        .map(|end| 2 + *end - 5).collect();
    assert_eq!(starts, [2, 7, 12]);
    stream.discard(15);
    assert!(stream.segments.is_none());
    assert_eq!(budget.usage().0, 0);
}

#[test]
fn reassembly_context_lifecycle() {
    let budget = Budget::default();
    assert_eq!(budget.usage().0, 0);
    let mut stream = budget.stream();
    stream.expect(2);
    stream.push(2, b"one");
    assert!(budget.usage().0 >= 3);
    drop(stream);
    assert_eq!(budget.usage().0, 0);
}

#[test]
fn ordered_segments() {
    segments([(2, b'A'), (7, b'B'), (12, b'C')]);
}

#[test]
fn reordered_segments() {
    segments([(7, b'B'), (12, b'C'), (2, b'A')]);
}
