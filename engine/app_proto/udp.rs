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
    dhcp: Probe,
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
            dhcp: policy.dhcp.clone(),
            krb: policy.krb[0].clone(),
            ldap: policy.ldap.clone(),
            datagram: policy.datagram.clone(),
            ike: policy.ike.clone(),
            quic: policy.quic.clone(),
        }
    }

    pub fn select(&self, flow: &Flow, packet: &Packet, reverse: bool) -> Choice {
        let data = packet.payload;
        if self.dcerpc && crate::dcerpc::probe_udp(data) { return Choice::Dcerpc }
        if self.datagram.dht(data) { return Choice::Datagram(Protocol::Dht) }
        if self.sip && patterns::sip_datagram(data, reverse) { return Choice::Sip }

        if !self.ports.possible(flow.ports) { return Choice::Unknown }
        // Midstream pickup also tries the inverse port registration.
        // Only a successful directional parser can reverse the flow.
        let accepts = |p: &Probe| p.accepts_midstream(flow, self.pickup);
        let dns = |p: &Probe| accepts(p) && crate::dns::probe::probe(data, data.len()).0;
        if dns(&self.dns) {
            Choice::Dns(Kind::Dns, self.dns.parse)
        } else if self.enip.as_ref().is_some_and(|s| s.detect_udp(flow, data, self.pickup)) {
            Choice::Enip
        } else if self.nfs.as_ref().is_some_and(|n| accepts(&n.ports)) &&
                crate::nfs::probe_udp(data, reverse) {
            Choice::Nfs
        } else if accepts(&self.datagram.ntp) && crate::ntp::ntp::parse(data).is_ok() {
            Choice::Datagram(Protocol::Ntp)
        } else if !reverse && accepts(&self.tftp) && data.len() >= 4 && data[0] == 0 {
            Choice::Tftp
        } else if accepts(&self.ike) && crate::ike::probe(data) {
            Choice::Ike
        } else if accepts(&self.krb) && crate::krb::probe(data, false) {
            Choice::Krb
        } else if accepts(&self.dhcp) && crate::dhcp::probe(data) {
            Choice::Dhcp
        } else if accepts(&self.datagram.snmp) && crate::datagram::probe_snmp(data) {
            Choice::Datagram(Protocol::Snmp)
        } else if self.quic.accepts(flow, data, self.pickup) {
            Choice::Quic
        } else if let Some(response) = self.ldap.datagram_direction(flow, data, self.pickup) {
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
