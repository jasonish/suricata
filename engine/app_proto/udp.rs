//! UDP protocol detection for the first datagram in each direction.
//! Payload patterns precede port probes. A port can have several probes
//! and their registration order breaks ties between successful probes.
use super::{patterns, Probe, UdpPorts};
use crate::datagram::{Protocol, Registration};
use crate::decode::Packet;
use crate::dns::Kind;
use crate::flow::{Flow, Policy};

#[derive(Clone, Copy)]
pub(crate) enum Choice {
    Unknown,
    Dcerpc,
    Sip,
    Datagram(Protocol),
    Dns(Kind, bool),
    Enip,
    Nfs,
    Tftp,
    Ike,
    Krb,
    Dhcp,
    Quic,
    Ldap(bool),
}

pub(crate) struct Probes {
    ports: UdpPorts,
    pickup: bool,
    dcerpc: bool,
    sip: bool,
    dns: Probe,
    llmnr: Probe,
    mdns: Probe,
    enip: Option<crate::enip::Settings>,
    nfs: Option<crate::nfs::Registration>,
    tftp: Probe,
    dhcp: bool,
    krb: Probe,
    ldap: crate::ldap::Settings,
    pub datagram: Registration,
    pub ike: Probe,
    pub quic: crate::quic::Settings,
}

impl Probes {
    pub fn new(policy: &Policy) -> Self {
        Self {
            ports: UdpPorts::new(policy),
            pickup: policy.midstream,
            dcerpc: policy.dcerpc[0].enabled(),
            sip: policy.sip[0].enabled(),
            dns: policy.dns[0].clone(),
            llmnr: policy.llmnr[0].clone(),
            mdns: policy.mdns.clone(),
            enip: policy.enip[0].clone(),
            nfs: policy.nfs[0].clone(),
            tftp: policy.tftp.clone(),
            dhcp: policy.dhcp,
            krb: policy.krb[0].clone(),
            ldap: policy.ldap.clone(),
            datagram: policy.datagram.clone(),
            ike: policy.ike.clone(),
            quic: policy.quic.clone(),
        }
    }

    pub fn select(&self, flow: &Flow, packet: &Packet, reverse: bool) -> Choice {
        let data = packet.payload;
        if self.dcerpc && crate::dcerpc::probe(packet) { return Choice::Dcerpc }
        if self.datagram.dht(data) { return Choice::Datagram(Protocol::Dht) }
        if self.sip && patterns::sip_datagram(data, reverse) { return Choice::Sip }

        let dhcp = self.dhcp && packet.ports.iter().any(|p| matches!(p, 67 | 68));
        if !dhcp && !self.ports.possible(flow.ports) { return Choice::Unknown }
        let dns = |p: &Probe| p.accepts_midstream(flow, self.pickup) &&
            crate::dns::probe::probe(data, data.len()).0;
        if dns(&self.dns) {
            Choice::Dns(Kind::Dns, self.dns.parse)
        } else if self.enip.as_ref().is_some_and(|s| s.detect(flow, data)) {
            Choice::Enip
        } else if self.nfs.as_ref().is_some_and(|n| n.ports.accepts(flow)) &&
                crate::nfs::probe_udp(data, reverse) {
            Choice::Nfs
        } else if self.datagram.ntp.accepts(flow) && crate::ntp::ntp::parse(data).is_ok() {
            Choice::Datagram(Protocol::Ntp)
        } else if !reverse && self.tftp.accepts(flow) && data.len() >= 4 && data[0] == 0 {
            Choice::Tftp
        } else if self.ike.accepts(flow) && crate::ike::probe(data) {
            Choice::Ike
        } else if self.krb.accepts(flow) && crate::krb::probe(data, false) {
            Choice::Krb
        } else if dhcp && data.len() >= 232 && crate::dhcp::parser::parse_header(data).is_ok() {
            Choice::Dhcp
        } else if self.datagram.snmp.accepts(flow) && crate::datagram::probe_snmp(data) {
            Choice::Datagram(Protocol::Snmp)
        } else if self.quic.accepts(flow, data) {
            Choice::Quic
        } else if let Some(response) = self.ldap.datagram_direction(flow, data) {
            Choice::Ldap(response)
        } else if dns(&self.mdns) {
            Choice::Dns(Kind::Mdns, self.mdns.parse)
        } else if dns(&self.llmnr) {
            Choice::Dns(Kind::Llmnr, self.llmnr.parse)
        } else {
            Choice::Unknown
        }
    }
}
