//! Share BEP 5 decoding and EVE fields with the existing parser.
#[path = "../rust/src/bittorrent_dht/parser.rs"]
mod parser;
#[path = "../rust/src/bittorrent_dht/log.rs"]
mod log;

use crate::jsonbuilder::JsonBuilder;
use serde_json::Value;
use std::io;

pub fn parse(data: &[u8]) -> io::Result<Option<(Value, bool)>> {
    if !parser::is_dht(data) { return Ok(None) }
    let mut packet = parser::Packet::default();
    let malformed = parser::parse_bittorrent_dht_packet(data, &mut packet).is_err();
    // Log parser errors with whatever fields have been decoded. Even an
    // incomplete packet has a (possibly empty) transaction_id in EVE.
    if !packet.complete() && !malformed { return Ok(None) }
    let mut builder = JsonBuilder::try_new_object().map_err(io::Error::other)?;
    log::log_bittorrent_dht(&packet, &mut builder).map_err(io::Error::other)?;
    builder.close().map_err(io::Error::other)?;
    let mut event: Value = serde_json::from_str(builder.as_str())?;
    Ok(Some((event["bittorrent_dht"].take(), malformed)))
}
