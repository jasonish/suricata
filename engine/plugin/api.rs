//! Layout shared by logger plugins and the engine. See suricata-rust.h.
pub const PACKET: u32 = 1;
pub const FLOW_START: u32 = 2;
pub const FLOW_UPDATE: u32 = 3;
pub const FLOW_END: u32 = 4;
pub const DNS: u32 = 5;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Observation {
    pub kind: u32,
    pub ip_version: u8,
    pub ip_proto: u8,
    pub direction: u8,
    pub reserved: u8,
    pub timestamp_us: i64,
    pub flow_id: u64,
    pub tx_id: u64,
    pub packet_number: u64,
    pub packets: [u64; 2],
    pub bytes: [u64; 2],
    pub src_ip: [u8; 16],
    pub dest_ip: [u8; 16],
    pub src_port: u16,
    pub dest_port: u16,
    pub app_proto: [u8; 32],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Registration {
    pub name: [u8; 32],
    pub port: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Message {
    pub consumed: usize,
    pub offset: usize,
    pub length: usize,
    pub needed: usize,
}

/// A read-only view of a tracked observation. Counters are ordered by
/// direction, first to server and then to client.
pub struct FlowView<'a> {
    pub id: u64,
    pub source: std::net::SocketAddr,
    pub destination: std::net::SocketAddr,
    pub packets: &'a [u64; 2],
    pub bytes: &'a [u64; 2],
    pub app_proto: &'a str,
}

impl Observation {
    /// Raw packet callbacks run before flow lookup. Flow and transaction
    /// callbacks can borrow a snapshot. Keep mutable plugin data in the
    /// worker context keyed by the flow ID.
    ///
    /// ```compile_fail,E0594
    /// use suricata_plugin::api::Observation;
    ///
    /// fn on_flow_update(packet: &Observation) {
    ///     let flow = packet.flow().unwrap();
    ///     flow.packets[0] += 1;
    /// }
    /// ```
    pub fn flow(&self) -> Option<FlowView<'_>> {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        if !matches!(self.kind, FLOW_START | FLOW_UPDATE | FLOW_END | DNS) { return None }
        let ip = |a: [u8; 16]| match self.ip_version {
            4 => Some(IpAddr::V4(Ipv4Addr::new(a[0], a[1], a[2], a[3]))),
            6 => Some(IpAddr::from(a)),
            _ => None,
        };
        let name = self.app_proto.split(|&c| c == 0).next()?;
        Some(FlowView {
            id: self.flow_id,
            source: SocketAddr::new(ip(self.src_ip)?, self.src_port),
            destination: SocketAddr::new(ip(self.dest_ip)?, self.dest_port),
            packets: &self.packets,
            bytes: &self.bytes,
            app_proto: std::str::from_utf8(name).ok()?,
        })
    }
}

/// Prepare additional fields for an EVE callback. The input is borrowed
/// during this invocation. An error discards every addition. The host
/// receives only the new fields, never a replacement for the original.
///
/// ```
/// use serde_json::json;
/// use suricata_plugin::api::enrich;
///
/// let event = br#"{"event_type":"flow"}"#;
/// let output = enrich(event, |record, fields| {
///     if record["event_type"] == "flow" {
///         fields.insert("my_plugin".into(), json!({"key": "value"}));
///     }
///     Ok(())
/// }).unwrap();
/// assert_eq!(output, br#"{"my_plugin":{"key":"value"}}"#);
/// ```
pub fn enrich<F>(event: &[u8], callback: F) -> std::io::Result<Vec<u8>>
where F: FnOnce(&serde_json::Value, &mut serde_json::Map<String, serde_json::Value>) -> std::io::Result<()> {
    let record: serde_json::Value = serde_json::from_slice(event)?;
    if !record.is_object() { return Err(std::io::Error::other("expected EVE object")) }
    let mut fields = serde_json::Map::new();
    callback(&record, &mut fields)?;
    // The host checks collisions across all plugins at merge time, so a
    // second writer is reported consistently for Rust and C callbacks.
    Ok(serde_json::to_vec(&fields)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracked_observation_borrows_counters_and_decodes_both_address_families() {
        let mut packet = Observation { kind: PACKET, ip_version: 4, flow_id: 17,
            src_port: 51200, dest_port: 53, packets: [2, 1], bytes: [140, 88], ..Default::default() };
        packet.src_ip[..4].copy_from_slice(&[192, 0, 2, 5]);
        packet.app_proto[..3].copy_from_slice(b"dns");
        assert!(packet.flow().is_none());
        packet.kind = FLOW_UPDATE;
        let flow = packet.flow().unwrap();
        assert_eq!(flow.id, 17);
        assert_eq!(flow.source.to_string(), "192.0.2.5:51200");
        assert_eq!(flow.app_proto, "dns");
        assert_eq!(flow.packets, &[2, 1]);
        packet.kind = DNS;
        packet.ip_version = 6;
        packet.dest_ip[15] = 1;
        let flow = packet.flow().unwrap();
        assert_eq!(flow.destination.to_string(), "[::1]:53");
        assert_eq!(flow.bytes, &[140, 88]);
    }

    #[test]
    fn callback_failure_and_invalid_records_return_no_json() {
        let event = br#"{"event_type":"alert"}"#;
        assert!(enrich(event, |_, fields| {
            fields.insert("extra".into(), 1.into());
            Err(std::io::Error::other("callback failed"))
        }).is_err());
        assert!(enrich(b"[]", |_, _| panic!("not a record")).is_err());
    }
}
