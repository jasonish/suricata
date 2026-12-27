//! Endace ERF Ethernet input, following src/source-erf-file.c.
use crate::source::Input;
use anyhow::{ensure, Context, Result};
use chrono::DateTime;
use std::io::BufRead;

pub struct Capture<R> {
    input: R,
    record: Vec<u8>,
}

impl<R: BufRead> Capture<R> {
    pub fn new(input: R) -> Self { Self { input, record: Vec::new() } }

    pub fn next(&mut self) -> Result<Input<'_>> {
        if self.input.fill_buf()?.is_empty() { return Ok(Input::End) }
        let mut header = [0; 16];
        self.input.read_exact(&mut header)?;
        let length = usize::from(u16::from_be_bytes([header[10], header[11]]));
        ensure!(length >= header.len(), "invalid ERF record length");
        self.record.resize(length - header.len(), 0);
        self.input.read_exact(&mut self.record)?;
        let mut data = self.record.as_slice();
        let mut kind = header[8];
        while kind & 0x80 != 0 {
            let (ext, rest) = data.split_at_checked(8).context("short ERF extension header")?;
            kind = ext[0];
            data = rest;
        }
        // Capture length includes the two-byte Ethernet pad. Wire length
        // may be larger for a truncated capture.
        let frame = data.get(2..).context("missing ERF Ethernet padding")?;
        if !matches!(header[8] & 0x7f, 2 | 11 | 16 | 20) { return Ok(Input::Skip) }
        ensure!(!frame.is_empty(), "empty ERF Ethernet frame");
        // The timestamp is little-endian 32.32 fixed point. Rounding
        // the fraction can carry into the following second.
        let ts = u64::from_le_bytes(header[..8].try_into()?);
        let fraction = ((ts & 0xffff_ffff) * 1_000_000 + 0x8000_0000) >> 32;
        let micros = (ts >> 32) * 1_000_000 + fraction;
        let time = DateTime::from_timestamp_micros(micros as i64).context("invalid ERF timestamp")?;
        Ok(Input::Frame(time, frame, Default::default()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(kind: u8, fraction: u32, data: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0; 16];
        bytes[..4].copy_from_slice(&fraction.to_le_bytes());
        bytes[4] = 1;
        bytes[8] = kind;
        bytes[10..12].copy_from_slice(&(16 + data.len() as u16).to_be_bytes());
        bytes.extend_from_slice(data);
        bytes
    }

    #[test]
    fn extensions_rounding_and_skip() {
        let mut data = record(1, 0, &[0; 4]);
        for kind in [2, 11, 16, 20] {
            let mut ext = [0; 19];
            ext[0] = 0x80;
            ext[18] = kind;
            data.extend(record(kind | 128, u32::MAX, &ext));
        }
        data.extend(record(2, 0x8000_0000, &[0, 0, 9]));
        let mut input = Capture::new(data.as_slice());
        assert!(matches!(input.next().unwrap(), Input::Skip));
        for kind in [2, 11, 16, 20] {
            let Input::Frame(time, bytes, _) = input.next().unwrap() else { panic!() };
            assert_eq!(time.timestamp_micros(), 2_000_000);
            assert_eq!(bytes, [kind]);
        }
        let Input::Frame(time, _, _) = input.next().unwrap() else { panic!() };
        assert_eq!(time.timestamp_micros(), 1_500_000);
        assert!(matches!(input.next().unwrap(), Input::End));
    }

    #[test]
    fn incomplete_record() {
        let bytes = record(2, 0, &[0, 0, 1]);
        for end in 1..bytes.len() { assert!(Capture::new(&bytes[..end]).next().is_err()); }
        assert!(Capture::new(&record(0x82, 0, &[0; 7])[..]).next().is_err());
        assert!(Capture::new(&record(2, 0, &[0])[..]).next().is_err());
    }
}
