//! PPP protocol fields on raw links and Ethernet sessions.
use super::{split, word, Result};

#[derive(Debug, PartialEq, Eq)]
struct Header {
    version: u8,
    kind: u8,
    code: u8,
    session: u16,
    length: usize,
}

impl Header {
    fn read(data: &[u8]) -> Result<(Self, &[u8])> {
        let (header, payload) = split(data, 6, "pppoe.pkt_too_small")?;
        Ok((Self {
            version: header[0] >> 4, kind: header[0] & 15, code: header[1],
            session: word(&header[2..]), length: usize::from(word(&header[4..])),
        }, payload))
    }
}

pub(super) fn raw(frame: &[u8]) -> Result<(u16, &[u8])> {
    let data = if frame.first() == Some(&0xff) {
        split(frame, 2, "ppp.pkt_too_small")?.1
    } else { frame };
    protocol(data, false)?.ok_or("unsupported.ppp")
}

pub(crate) fn ethernet(kind: u16, data: &[u8]) -> Result<Option<(u16, &[u8])>> {
    let (header, payload) = Header::read(data)?;
    if kind == 0x8863 {
        if !matches!(header.code, 0x09 | 0x07 | 0x19 | 0x65 | 0xa7) {
            return Err("pppoe.wrong_code")
        }
        if header.length > payload.len() { return Err("pppoe.malformed_tags") }
        return Ok(None)
    }
    if payload.is_empty() { return Err("pppoe.pkt_too_small") }
    if header.length == 0 { return Ok(None) }
    // The session decoder passes the captured remainder to the IP
    // decoder. The inner IP length then excludes any Ethernet padding.
    protocol(payload, true)
}

fn protocol(data: &[u8], session: bool) -> Result<Option<(u16, &[u8])>> {
    let short = if session { "pppoe.pkt_too_small" } else { "ppp.pkt_too_small" };
    let compressed = data.first().ok_or(short)? & 1 != 0;
    let (id, payload) = if compressed {
        (u16::from(data[0]), &data[1..])
    } else {
        let (id, payload) = split(data, 2, short)?;
        (word(id), payload)
    };
    let kind = match id {
        0x21 if payload.len() < 20 => return Err(if compressed && !session {
            "ppp.vju_pkt_too_small"
        } else { "ppp.ip4_pkt_too_small" }),
        0x21 => 0x0800,
        0x57 if payload.len() < 40 => return Err("ppp.ip6_pkt_too_small"),
        0x57 => 0x86dd,
        0x2f if payload.len() < 20 => return Err("ppp.vju_pkt_too_small"),
        0x2f if payload[0] >> 4 == 4 => 0x0800,
        0x2f => return Ok(None),
        _ if compressed && !session => return Err("ppp.unsup_proto"),
        0x8021 | 0x8057 | 0xc021 | 0xc023 | 0xc223 | 0x80fd | 0xc025 | 0xc029 |
        0xfd | 0x8207 => return Ok(None),
        0x23 | 0x25 | 0x27 | 0x29 | 0x2b | 0x2d | 0x31 | 0x33 | 0x35 | 0x201 |
        0x231 | 0x233 | 0x281 | 0x283 | 0x8023 | 0x8025 | 0x8027 | 0x8029 | 0x802b |
        0x8033 | 0x8035 | 0x8281 => return Err("ppp.unsup_proto"),
        _ => return Err("ppp.wrong_type"),
    };
    Ok(Some((kind, payload)))
}

#[cfg(test)]
mod legacy;
