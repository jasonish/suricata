//! Resolve parser choices across generic IP and transport rule headers.
use super::{content, registration::Parsers, rule_options, Header, Protocol};
use crate::app_proto::App;
use anyhow::{ensure, Result};

/// Each keyword narrows the previous choices, retaining the most recent
/// keyword's preference order. Empty means no constraint has been supplied.
#[derive(Default)]
struct Candidates(Vec<App>);

impl Candidates {
    fn restrict(&mut self, allowed: &[App]) -> Result<()> {
        if self.0.as_slice() == allowed { return Ok(()) }
        let remaining = allowed.iter().copied().filter(|p| self.0.is_empty() || self.0.contains(p))
            .collect::<Vec<_>>();
        ensure!(!remaining.is_empty(), "rule contains conflicting protocols");
        self.0 = remaining;
        Ok(())
    }
}

/// Return the first parser-specific option for ordering checks. A shared
/// fingerprint buffer alone never prevents a later app-layer-protocol.
pub(super) fn infer(parsed: &mut Header, name: &str, generic_ip: bool, options: &str,
        parsers: &Parsers) -> Result<Option<usize>> {
    use App::{Dcerpc, Dnp3, Enip, Ftp, FtpData, Imap, Ldap, Modbus, Mqtt, Nfs, Ntp, Pgsql,
        Quic, Rfb, Sip, Smb, Smtp, Snmp, Ssh, Tls, Websocket};
    if !generic_ip && !matches!(name, "tcp" | "tcp-stream" | "tcp-pkt" | "udp") { return Ok(None) }
    let mut selected = Candidates::default();
    let mut first = None;
    let mut buffer = false;
    for (index, option) in rule_options(options).enumerate() {
        let (key, arg) = option.split_once(':').unwrap_or((option, ""));
        let key = key.trim();
        if ["ja4.hash", "ja3.hash", "ja3.string", "ja3_hash", "ja3_string", "ja3s.hash", "ja3s.string"]
                .iter().any(|s| key.eq_ignore_ascii_case(s)) {
            selected.restrict(&[Tls, Quic])?;
            buffer = true;
            continue
        } else if let Some(app) = match key.split_once('.').map_or(key, |(app, _)| app) {
            "mqtt" => Some(Mqtt),
            "websocket" => Some(Websocket),
            "smtp" | "email" => Some(Smtp),
            "pgsql" => Some(Pgsql),
            "dnp3" | "dnp3_func" | "dnp3_obj" | "dnp3_ind" => Some(Dnp3),
            "rfb" => Some(Rfb),
            "enip" | "enip_command" | "cip_service" => Some(Enip),
            "snmp" => Some(Snmp),
            "ntp" => Some(Ntp),
            "modbus" => Some(Modbus),
            "smb" | "smb_named_pipe" | "smb_share" => Some(Smb),
            _ => None,
        } {
            selected.restrict(&[app])?;
            buffer = true;
        } else if matches!(key, "dcerpc.stub_data" | "dce_stub_data" | "dcerpc.opnum" | "dce_opnum" |
                "dcerpc.iface" | "dce_iface") {
            selected.restrict(&[Dcerpc, Smb])?;
            buffer = true;
        } else if key.starts_with("ftp.") {
            selected.restrict(&[Ftp])?;
            buffer = true;
        } else if matches!(key, "imap.request" | "imap.response") {
            selected.restrict(&[Imap])?;
            buffer = true;
        } else if key.starts_with("ldap.") {
            selected.restrict(&[Ldap])?;
            buffer = true;
        } else if ["nfs.version", "nfs_version", "nfs_procedure"].iter().any(|s| key.eq_ignore_ascii_case(s)) {
            selected.restrict(&[Nfs])?;
            buffer = true;
        } else if key.starts_with("sip.") || key.starts_with("sdp.") {
            selected.restrict(&[Sip])?;
            buffer = true;
        } else if key.starts_with("ssh.") && crate::ssh::Buffer::parse(key).is_some() {
            selected.restrict(&[Ssh])?;
            buffer = true;
        } else if key.eq_ignore_ascii_case("ftpdata_command") {
            selected.restrict(&[FtpData])?;
        } else if key.get(..5).is_some_and(|k| k.eq_ignore_ascii_case("quic.")) {
            selected.restrict(&[Quic])?;
            buffer = true;
        } else if key.get(..4).is_some_and(|k| k.eq_ignore_ascii_case("tls.")) {
            selected.restrict(&[Tls])?;
            buffer = true;
        } else if key.eq_ignore_ascii_case("frame") && arg.trim().starts_with("tls.") {
            selected.restrict(&[Tls])?;
        } else { continue }
        first.get_or_insert(index);
    }
    if parsed.paired {
        // A generic transport header can select application buffers
        // later in parsing, including the HTTP and DNS families.
        parsed.plain_tcp = false;
        parsed.stream = None;
    }
    if selected.0.is_empty() { return Ok(None) }
    ensure!(name != "tcp-pkt", "packet rule selects an application buffer");
    if buffer {
        parsed.plain_tcp = false;
        parsed.stream = None;
    }
    // The rule header did not name an application. A keyword that
    // narrowed the candidates to one protocol needs its detector even
    // when it inspects a numeric field without a sticky buffer.
    if let [app] | [app, Smb] = selected.0.as_slice() {
        if !parsers.detected(app.name()) {
            return Err(content::invalid("detect-parse",
                format!("disabled alproto {}, rule can never match", app.name())))
        }
    }
    let transport = parsed.proto;
    match selected.0.as_slice() {
        // Keep the declared transport. Application keywords on an
        // incompatible transport can load but cannot match that flow.
        [Dcerpc, Smb] => parsed.dcerpc = true,
        [Smb] => parsed.smb = true,
        [Smtp] => parsed.smtp = true,
        [Dnp3] => parsed.dnp3 = true,
        [Rfb] => parsed.rfb = true,
        [Enip] => parsed.enip = true,
        [Pgsql] => parsed.pgsql = true,
        [Mqtt] => parsed.mqtt = true,
        [Websocket] => parsed.websocket = true,
        [Modbus] => parsed.modbus = true,
        [Snmp] => parsed.datagram = Some(crate::datagram::Protocol::Snmp),
        [Ntp] => parsed.datagram = Some(crate::datagram::Protocol::Ntp),
        [Ftp] => parsed.ftp = true,
        [Imap] => parsed.imap = true,
        [Ldap] => parsed.ldap = true,
        [Nfs] => parsed.nfs = true,
        [Sip] => parsed.sip = true,
        [Ssh] => parsed.ssh = true,
        [FtpData] => parsed.transfer = true,
        [Tls] => {
            ensure!(buffer || parsed.proto.is_none_or(|p| p == Protocol::Tcp), "TLS frame requires TCP");
            parsed.proto = Some(Protocol::Tcp);
            parsed.tls = true;
        }
        [Quic] => {
            parsed.proto = Some(Protocol::Udp);
            parsed.quic = true;
        }
        [Tls, Quic] => {
            // TLS and QUIC inspect the same fingerprint content. Preserve
            // the shared transport until the packet selects the parser.
            parsed.proto = None;
            parsed.tls = true;
        }
        _ => unreachable!(),
    }
    if parsed.proto != transport {
        parsed.group_proto = transport;
    }
    Ok(Some(first.unwrap_or(usize::MAX)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intersect_protocols() {
        use App::{Dns, Ftp, Http, Quic, Tls};
        let multiple = || {
            let mut choices = Candidates::default();
            choices.restrict(&[Http, Tls, Quic]).unwrap();
            choices
        };
        let mut choices = multiple();
        choices.restrict(&[Quic, Tls]).unwrap();
        assert_eq!(choices.0, [Quic, Tls]);
        choices.restrict(&[Quic]).unwrap();
        assert_eq!(choices.0, [Quic]);
        choices.restrict(&[Dns, Quic]).unwrap();
        assert_eq!(choices.0, [Quic]);
        assert!(multiple().restrict(&[Dns]).is_err());
        assert!(multiple().restrict(&[Dns, Ftp]).is_err());
        let mut choices = multiple();
        choices.restrict(&[Quic, Dns, Ftp]).unwrap();
        assert_eq!(choices.0, [Quic]);
        assert!(choices.restrict(&[Ftp, Dns]).is_err());
    }
}
