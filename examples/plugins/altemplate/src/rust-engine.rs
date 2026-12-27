//! Stateless parser example for the Rust engine. Host code owns streams,
//! partial records, request/reply pairing, inspection and EVE output.
mod parser;

use std::ffi::c_int;
use suricata_plugin::api::{Message, Registration};

/// # Safety
/// The host supplies a writable registration slot.
#[no_mangle]
pub unsafe extern "C" fn sc_protocol_register_v1(info: *mut Registration) -> c_int {
    let mut protocol = Registration { port: 7000, ..Default::default() };
    protocol.name[..10].copy_from_slice(b"altemplate");
    unsafe { info.write(protocol); }
    0
}

fn probe(bytes: &[u8]) -> bool {
    let prefix = &bytes[..bytes.len().min(10)];
    let size = prefix.iter().take_while(|b| b.is_ascii_digit()).count();
    size > 0 && prefix.get(size) == Some(&b':')
}

/// # Safety
/// Input is borrowed and readable for length bytes.
#[no_mangle]
pub unsafe extern "C" fn sc_protocol_probe_v1(data: *const u8, length: usize) -> c_int {
    c_int::from(probe(unsafe { std::slice::from_raw_parts(data, length) }))
}

fn parse(bytes: &[u8], result: &mut Message) -> c_int {
    match parser::parse_message(bytes) {
        Ok((rest, message)) => {
            result.consumed = bytes.len() - rest.len();
            result.offset = result.consumed - message.len();
            result.length = message.len();
            1
        }
        Err(nom7::Err::Incomplete(needed)) => {
            let more = match needed {
                nom7::Needed::Size(n) => n.get(),
                nom7::Needed::Unknown => 1,
            };
            let Some(total) = bytes.len().checked_add(more) else { return -1 };
            result.needed = total;
            0
        }
        Err(_) => -1,
    }
}

/// # Safety
/// Input is readable for length bytes. The host lends a separate initialized
/// result slot. No pointers are retained by the plugin.
#[no_mangle]
pub unsafe extern "C" fn sc_protocol_parse_v1(_reverse: u8, data: *const u8, length: usize,
                                              result: *mut Message) -> c_int {
    let bytes = unsafe { std::slice::from_raw_parts(data, length) };
    parse(bytes, unsafe { &mut *result })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_and_pipelined() {
        let mut result = Message::default();
        assert!(!probe(b"11"));
        assert!(probe(b"11:Hello"));
        assert!(!probe(b"1234567890:"));
        assert_eq!(parse(b"11:Hello", &mut result), 0);
        assert_eq!(result.needed, 14);
        assert_eq!(parse(b"11:Hello World3:Bye", &mut result), 1);
        assert_eq!((result.offset, result.length, result.consumed), (3, 11, 14));
        assert_eq!(parse(b"bad:message", &mut result), -1);
    }
}
