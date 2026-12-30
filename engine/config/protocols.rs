//! Protocol registration for detection, parser setup and signature headers.
use super::{diagnostic, ParserMode};
use anyhow::Result;
use std::collections::BTreeMap;

type Config = BTreeMap<String, String>;

#[derive(Clone, Copy)]
pub(crate) struct TlsFeature {
    pub(crate) name: &'static str,
    pub(crate) built: bool,
    setting: &'static str,
}

pub(crate) const JA3: TlsFeature = TlsFeature {
    name: "ja3", built: cfg!(feature = "ja3"), setting: "app-layer.protocols.tls.ja3-fingerprints",
};
pub(crate) const JA4: TlsFeature = TlsFeature {
    name: "ja4", built: cfg!(feature = "ja4"), setting: "app-layer.protocols.tls.ja4-fingerprints",
};

impl TlsFeature {
    // Auto permits a rule to request the feature. Only an explicit
    // false value disables it. The TLS parser advertises the feature
    // when registered, independently of any QUIC logger.
    pub(crate) fn allowed(self, config: &Config) -> bool {
        self.built && config.get(self.setting).and_then(|v| super::boolean(v)) != Some(false)
    }

    pub(crate) fn provided(self, config: &Config) -> bool {
        self.allowed(config) &&
            transports(config, "tls").is_ok_and(|modes| modes[1] == ParserMode::Parse)
    }
}

const TCP: &[&str] = &["pop3", "telnet", "websocket", "pgsql", "rdp", "rfb", "modbus", "dnp3",
    "template", "smb", "mqtt", "ftp", "imap", "smtp", "ssh", "tls", "http", "http2", "doh2"];
const UDP: &[&str] = &["ike", "quic", "tftp", "dhcp", "ntp", "snmp", "bittorrent-dht", "mdns"];
const BOTH: &[&str] = &["krb5", "enip", "ldap", "dcerpc", "nfs", "dns", "llmnr", "sip"];

fn uses(name: &str, tcp: bool) -> bool {
    BOTH.contains(&name) || (if tcp { TCP } else { UDP }).contains(&name)
}

fn default_mode(config: &Config, name: &str) -> ParserMode {
    match name {
        "dnp3" | "pgsql" | "modbus" => ParserMode::Disabled,
        // The template parser registers only when its configuration exists.
        "template" if !config.keys().any(|k| k.starts_with("app-layer.protocols.template.")) =>
            ParserMode::Disabled,
        _ => ParserMode::Parse,
    }
}

/// A malformed numeric setting leaves the parser default in effect.
/// Use a nonzero target type when zero is invalid for this option.
pub(crate) fn count<T: std::str::FromStr>(config: &Config, name: &str, key: &str, default: T) -> Result<T> {
    let Some(value) = config.get(&format!("app-layer.protocols.{name}.{key}")) else {
        return Ok(default)
    };
    if let Ok(n) = value.parse::<T>() { return Ok(n) }
    crate::rules::log_load(config, &format!("Error: {name}: Invalid value for {name}.{key}"))?;
    Ok(default)
}

pub(crate) fn max_transactions(config: &Config, name: &str, default: usize) -> Result<usize> {
    count(config, name, "max-tx", default)
}

/// Transport switches take precedence over the global value. Validate
/// both, including the global value when both transports override it.
pub fn transports(config: &Config, name: &str) -> Result<[ParserMode; 2]> {
    let key = format!("app-layer.protocols.{name}");
    let default = ParserMode::read(config, &format!("{key}.enabled"))?
        .unwrap_or_else(|| default_mode(config, name));
    let mut modes = [ParserMode::Disabled; 2];
    for (i, transport) in ["udp", "tcp"].iter().enumerate() {
        if uses(name, i == 1) {
            modes[i] = ParserMode::read(config, &format!("{key}.{transport}.enabled"))?.unwrap_or(default);
        }
    }
    Ok(modes)
}

/// AppLayerSetupCounters only adds transport suffixes if both TCP
/// and UDP detectors registered. Parser registration is independent:
/// an empty port node can leave a parser with counters but no probe.
pub(crate) fn shared_counters(config: &Config) -> Vec<&'static str> {
    let mut names = Vec::new();
    for &name in BOTH {
        let Ok(modes) = transports(config, name) else { continue };
        if !modes.iter().any(|mode| mode.enabled()) { continue }
        let registered = |tcp: bool| {
            modes[usize::from(tcp)].enabled() && (matches!(name, "dcerpc" | "sip") ||
                name == "nfs" && tcp && !super::flag(config, "stream.midstream", false) ||
                crate::app_proto::Probe::registers(config, name, if tcp { "tcp" } else { "udp" }))
        };
        if !registered(false) || !registered(true) { names.push(name); }
    }
    names
}

/// Use the same registration and transport overrides for EVE and stats.log.
/// The FTP data parser shares the control connection's configuration.
pub(crate) fn counter_modes(config: &Config) -> Vec<(String, bool, ParserMode)> {
    let mut entries = Vec::new();
    for &name in TCP.iter().chain(UDP).chain(BOTH) {
        let Ok(modes) = transports(config, name) else { continue };
        for (index, mode) in modes.into_iter().enumerate() {
            let tcp = index == 1;
            if !uses(name, tcp) { continue }
            let key = if BOTH.contains(&name) {
                format!("{name}_{}", if tcp { "tcp" } else { "udp" })
            } else { name.replace('-', "_") };
            // A detection-ports node registers DNP3 parser counters
            // even when it contains no scalar port expression.
            let mode = if name == "dnp3" && mode == ParserMode::Parse &&
                    crate::app_proto::Probe::port_node(config, name, "tcp").is_none() {
                ParserMode::Detect
            } else { mode };
            // DoH2 has a separate switch, but shares its detector
            // and parser implementation with HTTP/2.
            let mode = if name == "doh2" && mode.enabled() {
                let Ok(parent) = transports(config, "http2") else { continue };
                let parent = parent[index];
                if parent == ParserMode::Parse { mode } else { parent }
            } else { mode };
            entries.push((key, tcp, mode));
            if name == "ftp" { entries.push(("ftp_data".into(), tcp, mode)); }
        }
    }
    // Extension protocols are registered before output setup. The
    // counter tree must exist before their first matching packet.
    for name in crate::template::names(config) {
        let key = format!("app-layer.protocols.{name}");
        let mode = ParserMode::read(config, &format!("{key}.tcp.enabled")).ok().flatten()
            .or_else(|| ParserMode::read(config, &format!("{key}.enabled")).ok().flatten())
            .unwrap_or(ParserMode::Parse);
        entries.push((name.to_owned(), true, mode));
    }
    entries
}

impl ParserMode {
    fn value(self) -> &'static str {
        match self {
            Self::Parse => "yes",
            Self::Disabled => "no",
            Self::Detect => "detection-only",
        }
    }
}

/// Normalize the working configuration after --dump-config. Single-transport
/// parsers can read their resolved mode from the protocol key.
pub(super) fn startup(config: &mut Config) -> Result<()> {
    for &name in TCP.iter().chain(UDP).chain(BOTH) {
        let key = format!("app-layer.protocols.{name}");
        let global_key = format!("{key}.enabled");
        let global = ParserMode::read(config, &global_key)?;
        let modes = transports(config, name)?;
        let single = !BOTH.contains(&name);
        for (i, transport) in ["udp", "tcp"].iter().enumerate() {
            if !uses(name, i == 1) { continue }
            let local = format!("{key}.{transport}.enabled");
            let mode = modes[i];
            if let Some(parent) = global.filter(|g| g.enabled() != mode.enabled()) {
                let status = |v: ParserMode| if v.enabled() { "TRUE" } else { "FALSE" };
                diagnostic(config, &format!("Warning: app-layer-detect-proto: Inconsistent global ({}) and respective ipproto ({}) settings found for alproto {name} and ipproto {transport}",
                    status(parent), status(mode)))?;
            }
            if let Some(value) = config.get_mut(&local) { *value = mode.value().into(); }
            if single && (global.is_some() || config.contains_key(&local) ||
                    (name == "template" && mode.enabled())) {
                config.insert(global_key.clone(), mode.value().into());
            }
        }
        if let Some(mode) = global.filter(|_| !single) {
            config.insert(global_key, mode.value().into());
        }
    }
    Ok(())
}

#[derive(Debug)]
pub(crate) struct DisabledProtocol(String);

impl std::fmt::Display for DisabledProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "protocol \"{}\" cannot be used in a signature.  Either detection for this protocol is not yet supported OR detection has been disabled for protocol through the yaml option app-layer.protocols.{}.detection-enabled", self.0, self.0)
    }
}

impl std::error::Error for DisabledProtocol {}

/// Header reachability follows AppProtoEquals. A disabled direct detector
/// can still have a carrier, for example DCE/RPC inside SMB.
pub(crate) fn validate(config: &Config, protocol: &str) -> Result<()> {
    let enabled = |name| -> Result<bool> {
        Ok(transports(config, name)?.iter().any(|v| v.enabled()))
    };
    let registered = match protocol {
        "http" => enabled("http")? || enabled("http2")?,
        "http1" => enabled("http")?,
        "http_any" => false,
        "ftp-data" => enabled("ftp")?,
        "ikev2" => enabled("ike")?,
        "dns" => enabled("dns")? || (enabled("http2")? && enabled("doh2")?),
        "doh2" => enabled("dns")? || enabled("http2")?,
        "dcerpc" => enabled("dcerpc")? || enabled("smb")?,
        name if uses(name, false) || uses(name, true) => enabled(name)?,
        _ => return Ok(()),
    };
    if !registered { return Err(DisabledProtocol(protocol.into()).into()) }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ParserMode::*;

    #[test]
    fn tls_feature_registration_follows_the_tcp_parser() {
        for (feature, built) in [(JA3, cfg!(feature = "ja3")), (JA4, cfg!(feature = "ja4"))] {
            let mut config = Config::new();
            assert_eq!(feature.provided(&config), built);
            config.insert(feature.setting.into(), "Off".into());
            assert!(!feature.allowed(&config));
            config.insert(feature.setting.into(), "auto".into());
            assert_eq!(feature.provided(&config), built);
            config.insert("app-layer.protocols.tls.enabled".into(), "detection-only".into());
            assert!(!feature.provided(&config));
            config.insert("app-layer.protocols.tls.tcp.enabled".into(), "yes".into());
            assert_eq!(feature.provided(&config), built);
        }
    }

    #[test]
    fn protocol_defaults_and_transport_override() {
        let mut config = Config::new();
        for protocol in ["dnp3", "modbus", "pgsql", "template"] {
            assert!(validate(&config, protocol).is_err());
        }
        config.insert("app-layer.protocols.dnp3.tcp.enabled".into(), "DeTeCtiOn-OnLy".into());
        config.insert("app-layer.protocols.dnp3.udp.enabled".into(), "ignored".into());
        config.insert("app-layer.protocols.nfs.enabled".into(), "off".into());
        config.insert("app-layer.protocols.nfs.udp.enabled".into(), "ON".into());
        startup(&mut config).unwrap();
        assert_eq!(transports(&config, "dnp3").unwrap(), [Disabled, Detect]);
        assert_eq!(config["app-layer.protocols.dnp3.enabled"], "detection-only");
        assert_eq!(transports(&config, "nfs").unwrap(), [Parse, Disabled]);
        assert!(validate(&config, "nfs").is_ok());
        assert!(validate(&config, "dnp3").is_ok());
        config.insert("app-layer.protocols.dnp3.enabled".into(), "invalid".into());
        assert!(startup(&mut config).is_err());
    }

    #[test]
    fn dnp3_parser_counters_require_a_probing_port() {
        let mut config = Config::new();
        let mode = |cfg: &Config| counter_modes(cfg).into_iter()
            .find(|(name, _, _)| name == "dnp3").unwrap().2;
        assert_eq!(mode(&config), Disabled);
        config.insert("app-layer.protocols.dnp3.enabled".into(), "yes".into());
        assert_eq!(mode(&config), Detect);
        config.insert("app-layer.protocols.dnp3.tcp.detection-ports.dp.0".into(), "20000".into());
        assert_eq!(mode(&config), Parse);
        assert!(!crate::app_proto::Probe::load(&config, "dnp3", "tcp", "").unwrap().enabled());
        config.insert("app-layer.protocols.dnp3.detection-ports.dp".into(), "20000".into());
        assert_eq!(mode(&config), Parse);
        config.insert("app-layer.protocols.dnp3.tcp.enabled".into(), "detection-only".into());
        assert_eq!(mode(&config), Detect);
    }

    #[test]
    fn doh2_counters_require_http2_registration() {
        let mut config = Config::new();
        let mode = |cfg: &Config| counter_modes(cfg).into_iter()
            .find(|(name, _, _)| name == "doh2").unwrap().2;
        config.insert("app-layer.protocols.doh2.enabled".into(), "yes".into());
        config.insert("app-layer.protocols.http2.enabled".into(), "no".into());
        assert_eq!(mode(&config), Disabled);
        config.insert("app-layer.protocols.http2.tcp.enabled".into(), "detection-only".into());
        assert_eq!(mode(&config), Detect);
        config.insert("app-layer.protocols.doh2.enabled".into(), "no".into());
        assert_eq!(mode(&config), Disabled);
        config.insert("app-layer.protocols.http2.tcp.enabled".into(), "yes".into());
        config.insert("app-layer.protocols.doh2.enabled".into(), "detection-only".into());
        assert_eq!(mode(&config), Detect);
    }

    #[test]
    fn related_protocols_keep_headers_available() {
        let mut config = Config::new();
        for name in ["dcerpc", "http", "dns", "ftp", "ike"] {
            config.insert(format!("app-layer.protocols.{name}.enabled"), "no".into());
        }
        for name in ["dcerpc", "http", "dns", "doh2"] { assert!(validate(&config, name).is_ok()); }
        config.insert("app-layer.protocols.smb.enabled".into(), "no".into());
        config.insert("app-layer.protocols.http2.enabled".into(), "no".into());
        for name in ["dcerpc", "http", "http1", "dns", "doh2", "ftp-data", "ikev2"] {
            assert!(validate(&config, name).is_err(), "{name}");
        }
    }
}
