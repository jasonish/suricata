// WRITE_ANDX payload: declares 20 bytes, carries 10 (the 51-byte shape
// with 20 carried is pinned by the layout test in smb1_records).
const WRITE_ANDX_BLOB: &str =
    "0eff000000014000000000ff00000008001400000014003f000000000014004142434445464748494a";

// READ_ANDX response payload: declares 20, carries 18, no padding
// (data_offset 54 == 36 + 2 * wct, bcc == data_len_low).
fn read_response_blob() -> Vec<u8> {
    let mut b = vec![9u8, 0xfe, 0x00, 0x00, 0x00];
    b.extend_from_slice(&[0u8; 6]);
    b.extend_from_slice(&20u16.to_le_bytes());
    b.extend_from_slice(&54u16.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&[0u8; 6]);
    b.extend_from_slice(&20u16.to_le_bytes());
    b.extend_from_slice(b"ABCDEFGHIJKLMNOPQR");
    b
}
