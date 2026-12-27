fn write_body(offset: u64, guid: &[u8], data: &[u8], declared: u32) -> Vec<u8> {
    let mut b = vec![0u8; 4];
    b.extend(declared.to_le_bytes());
    b.extend(offset.to_le_bytes());
    b.extend(guid);
    b.extend([0u8; 16]); // channel + remaining + write_flags + skip
    b.extend(data);
    b
}
