//! SCTP packet metadata. Count every chunk but retain only the bounded
//! type and DATA indexes used by the inspection and logging interfaces.
use crate::decode::word;
use crate::detect::EnumString;
use crate::uint::{detect_match_uint, detect_parse_uint, detect_parse_uint_enum, DetectUintData};
#[cfg(test)]
use crate::uint::DetectUintMode;
use anyhow::{Context, Result};
use serde_json::{json, Value};
use suricata_derive::EnumStringU8;

include!("../rust/src/sctp/chunks.rs");

pub const EVENTS: &[&str] = &[
    "sctp.pkt_too_small", "sctp.chunk_too_small", "sctp.chunk_len_invalid",
    "sctp.init_chunk_bundled", "sctp.init_with_non_zero_vtag", "sctp.data_with_zero_vtag",
    "sctp.too_many_chunks", "sctp.too_many_data_chunks",
];
const MAX_TRACKED: usize = 16;

#[derive(Clone, Copy, Debug, Default)]
pub struct Chunks {
    count: u16,
    types: [u8; MAX_TRACKED],
    data_count: u8,
    data_offsets: [u16; MAX_TRACKED],
    tag: u32,
    events: u8,
    init: bool,
    init_ack: bool,
    data: bool,
    abort: bool,
}

impl Chunks {
    pub fn decode(packet: &[u8]) -> Result<Self, &'static str> {
        let Some(header) = packet.get(..12) else { return Err(EVENTS[0]) };
        let mut result = Self { tag: u32::from_be_bytes(header[4..8].try_into().unwrap()),
            ..Self::default() };
        let mut offset = 12;
        while offset < packet.len() {
            let chunk = &packet[offset..];
            if chunk.len() < 4 { return Err(EVENTS[1]) }
            let n = usize::from(word(&chunk[2..]));
            if n < 4 || n > chunk.len() { return Err(EVENTS[2]) }
            if let Some(slot) = result.types.get_mut(usize::from(result.count)) {
                *slot = chunk[0];
            } else { result.events |= 1 << 6; }
            result.count += 1;
            match chunk[0] {
                0 => {
                    result.data = true;
                    if result.tag == 0 { result.events |= 1 << 5; }
                    if n >= 16 {
                        if let Some(slot) = result.data_offsets.get_mut(usize::from(result.data_count)) {
                            *slot = u16::try_from(offset).map_err(|_| EVENTS[2])?;
                            result.data_count += 1;
                        } else { result.events |= 1 << 7; }
                    }
                }
                1 => {
                    result.init = true;
                    if result.tag != 0 { result.events |= 1 << 4; }
                }
                2 => result.init_ack = true,
                6 => result.abort = true,
                _ => (),
            }
            offset += (n + 3) & !3;
        }
        if result.count > 1 && (result.init || result.init_ack) { result.events |= 1 << 3; }
        Ok(result)
    }

    fn types(&self) -> &[u8] { &self.types[..usize::from(self.count).min(MAX_TRACKED)] }

    pub fn events(&self) -> impl Iterator<Item = &'static str> + '_ {
        EVENTS.iter().enumerate().filter_map(|(i, &name)| (self.events & (1 << i) != 0).then_some(name))
    }

    pub fn bodies<'a, 'b: 'a>(&'a self, header: &'b [u8]) -> impl Iterator<Item = &'b [u8]> + 'a {
        self.data_offsets[..usize::from(self.data_count)].iter().filter_map(move |&offset| {
            let chunk = header.get(usize::from(offset)..)?;
            chunk.get(16..usize::from(word(chunk.get(2..4)?)))
        })
    }

    pub fn metadata(&self) -> Value {
        let types: Vec<_> = self.types().iter().map(|&value| SctpChunkType::from_u(value)
            .map_or_else(|| format!("unknown({value})"), |t| t.to_str().to_owned())).collect();
        json!({"vtag":self.tag, "chunk_cnt":self.count, "chunk_types":types,
               "has_init":self.init, "has_init_ack":self.init_ack, "has_data":self.data, "has_abort":self.abort})
    }
}

#[derive(Clone, Debug, Default, PartialEq, serde::Serialize)]
pub struct Counters {
    init: u64,
    init_ack: u64,
    data: u64,
    abort: u64,
    shutdown: u64,
}

impl Counters {
    pub fn merge(&mut self, other: Self) {
        self.init += other.init;
        self.init_ack += other.init_ack;
        self.data += other.data;
        self.abort += other.abort;
        self.shutdown += other.shutdown;
    }

    pub fn observe(&mut self, chunks: &Chunks) {
        self.init += u64::from(chunks.init);
        self.init_ack += u64::from(chunks.init_ack);
        self.data += u64::from(chunks.data);
        self.abort += u64::from(chunks.abort);
        self.shutdown += u64::from(chunks.types().contains(&7));
    }
}

pub enum Field {
    Type(DetectUintData<u8>),
    Count(DetectUintData<u16>),
    Tag(DetectUintData<u32>),
}

impl Field {
    pub fn parse(name: &str, arg: &str) -> Result<Self> {
        Ok(match name {
            "sctp.chunk_type" => Self::Type(detect_parse_uint_enum::<u8, SctpChunkType>(arg).context("invalid SCTP chunk type")?),
            "sctp.chunk_cnt" => Self::Count(detect_parse_uint(arg).ok().context("invalid SCTP chunk count")?.1),
            "sctp.vtag" => Self::Tag(detect_parse_uint(arg).ok().context("invalid SCTP verification tag")?.1),
            _ => anyhow::bail!("unknown SCTP field {name}"),
        })
    }

    pub fn matches(&self, chunks: &Chunks) -> bool {
        match self {
            Self::Type(test) => chunks.types().iter().any(|&v| detect_match_uint(test, v)),
            Self::Count(test) => detect_match_uint(test, chunks.count),
            Self::Tag(test) => detect_match_uint(test, chunks.tag),
        }
    }
}

#[cfg(test)]
mod chunk_tests {
    use super::*;

    #[test]
    fn body_boundaries_and_word_padding() {
        let mut bytes = vec![0; 12];
        for value in [1, 2] {
            bytes.extend_from_slice(&[0, 3, 0, 17]);
            bytes.extend_from_slice(&[0; 12]);
            bytes.extend_from_slice(&[value, 0, 0, 0]);
        }
        let chunks = Chunks::decode(&bytes).unwrap();
        assert_eq!(chunks.bodies(&bytes).collect::<Vec<_>>(), [b"\x01", b"\x02"]);
        assert_eq!(chunks.events().collect::<Vec<_>>(), ["sctp.data_with_zero_vtag"]);
        assert!(Field::parse("sctp.chunk_cnt", "2").unwrap().matches(&chunks));
    }

    #[test]
    fn count_outlives_bounded_chunk_index() {
        let mut bytes = vec![0; 12];
        bytes.extend_from_slice(&[1, 0, 0, 4]);
        for _ in 0..18 { bytes.extend_from_slice(&[6, 0, 0, 4]); }
        let chunks = Chunks::decode(&bytes).unwrap();
        assert_eq!(chunks.types().len(), 16);
        assert_eq!(chunks.count, 19);
        assert_eq!(chunks.events().collect::<Vec<_>>(), ["sctp.init_chunk_bundled", "sctp.too_many_chunks"]);
    }
}

#[cfg(test)]
mod legacy;
