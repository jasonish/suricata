use super::*;

#[test]
fn large_file_inspection_window() {
    // A large overlap must keep the first byte of the file available.
    // Appending does not move the cursor until the actual inspection.
    let mut part = Part { filename: Some("f".into()), ..Default::default() };
    let data = [b'A'; 64];
    part.append(&data);
    assert_eq!(part.inspected, 0);
    part.inspect(b"", 1, 0xaaaa_aaab);
    let (start, first) = part.window().unwrap();
    assert_eq!(start, 0);
    assert!(first.starts_with(&data));
    part.inspect(b"x", 1, 0xaaaa_aaab);
    let (start, second) = part.window().unwrap();
    assert_eq!(start, 0);
    assert!(second.starts_with(&data));
    assert!(second.ends_with(b"x"));
}
