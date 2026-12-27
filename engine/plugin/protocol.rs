//! Versioned, stateless TCP message parser. The engine owns stream and
//! transaction state. A shared library must support concurrent probe/parse.
use crate::api::{Message, Registration};
use libloading::Library;
use std::ffi::c_int;
use std::io;
use std::sync::Arc;

type Register = unsafe extern "C" fn(*mut Registration) -> c_int;
type Probe = unsafe extern "C" fn(*const u8, usize) -> c_int;
type Parse = unsafe extern "C" fn(u8, *const u8, usize, *mut Message) -> c_int;

#[derive(Clone)]
pub struct Protocol {
    _library: Arc<Library>,
    pub name: Arc<str>,
    pub port: u16,
    probe: Probe,
    parse: Parse,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Parsed<'a> {
    Complete { consumed: usize, message: &'a str },
    Incomplete(usize),
    Invalid,
}

fn unpack(bytes: &[u8], status: c_int, result: Message) -> io::Result<Parsed<'_>> {
    match status {
        -1 => Ok(Parsed::Invalid),
        0 if result.needed > bytes.len() => Ok(Parsed::Incomplete(result.needed)),
        1 if result.consumed > 0 && result.consumed <= bytes.len() => {
            let Some(body) = bytes[..result.consumed].get(result.offset..)
                    .and_then(|data| data.get(..result.length)) else {
                return Err(io::Error::other("plugin message outside consumed data"));
            };
            Ok(match std::str::from_utf8(body) {
                Ok(message) => Parsed::Complete { consumed: result.consumed, message },
                Err(_) => Parsed::Invalid,
            })
        }
        _ => Err(io::Error::other("invalid plugin parser result")),
    }
}

impl Protocol {
    pub(crate) fn load(library: &Arc<Library>) -> io::Result<Option<Self>> {
        // SAFETY: the trusted module implements the v1 registration contract.
        // Copy the descriptor and retain the library for all parser calls.
        unsafe {
            let Ok(register) = library.get::<Register>(b"sc_protocol_register_v1") else {
                return Ok(None);
            };
            let probe = *library.get::<Probe>(b"sc_protocol_probe_v1").map_err(io::Error::other)?;
            let parse = *library.get::<Parse>(b"sc_protocol_parse_v1").map_err(io::Error::other)?;
            let mut info = Registration::default();
            if register(&mut info) != 0 {
                return Err(io::Error::other("protocol registration failed"));
            }
            let name = info.name.split(|&b| b == 0).next().unwrap_or_default();
            if info.port == 0 || name.len() >= info.name.len() ||
                    !name.first().is_some_and(u8::is_ascii_lowercase) ||
                    !name.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_')) {
                return Err(io::Error::other("invalid protocol name or default port"));
            }
            let name = std::str::from_utf8(name).map_err(io::Error::other)?.into();
            Ok(Some(Self { _library: library.clone(), name, port: info.port, probe, parse }))
        }
    }

    pub fn probe(&self, data: &[u8]) -> bool {
        // Input is borrowed for one synchronous call.
        unsafe { (self.probe)(data.as_ptr(), data.len()) == 1 }
    }

    pub fn parse<'a>(&self, reverse: bool, data: &'a [u8]) -> io::Result<Parsed<'a>> {
        let mut result = Message::default();
        // Offsets are validated before indexing the borrowed data.
        let status = unsafe { (self.parse)(reverse.into(), data.as_ptr(), data.len(), &mut result) };
        unpack(data, status, result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_and_complete_records() {
        let bytes = b"3:abc2:de";
        let parsed = Message { consumed: 5, offset: 2, length: 3, needed: 0 };
        assert_eq!(unpack(bytes, 1, parsed).unwrap(), Parsed::Complete { consumed: 5, message: "abc" });
        let partial = Message { needed: 5, ..Default::default() };
        assert_eq!(unpack(&bytes[..3], 0, partial).unwrap(), Parsed::Incomplete(5));
        assert_eq!(unpack(bytes, -1, parsed).unwrap(), Parsed::Invalid);
    }

    #[test]
    fn requires_progress_and_checks_message_boundaries() {
        let input = b"3:abc2:de";
        let valid = Message { consumed: 5, offset: 2, length: 3, needed: 0 };
        for record in [Message::default(), Message { offset: usize::MAX, ..valid },
                       Message { length: usize::MAX, ..valid }, Message { consumed: 10, ..valid },
                       Message { length: 4, ..valid }] {
            assert!(unpack(input, 1, record).is_err());
        }
        assert!(unpack(input, 0, valid).is_err());
        assert!(unpack(input, 2, valid).is_err());
    }
}
