//! A protocol detector can operate without a parser. In that case the
//! rule loader still knows its lists, but multi-pattern matching and
//! transforms need at least one registered parser for the list.
use super::{analysis, content, Buffer, Condition, Rule};
use crate::config::ParserMode;
use anyhow::Result;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
pub(super) struct Parsers {
    detectors: BTreeSet<&'static str>,
    active: BTreeSet<&'static str>,
}

impl Parsers {
    pub(super) fn new(config: &BTreeMap<String, String>) -> Self {
        let mut parsers = Self::default();
        for &name in crate::inventory::APPS {
            let Ok(modes) = crate::inventory::registered(config, name) else { continue };
            if modes.iter().any(|v| v.enabled()) { parsers.detectors.insert(name); }
            if name == "dnp3" && crate::app_proto::Probe::port_node(config, name, "tcp").is_none() { continue }
            if modes.contains(&ParserMode::Parse) { parsers.active.insert(name); }
        }
        parsers
    }

    pub(super) fn detected(&self, proto: &str) -> bool {
        self.detectors.contains(proto)
    }

    // A transport or carrier can admit the rule header even when a
    // specific keyword needs a disabled protocol. DNS resource record
    // lists support DoH2 directly. The older DNS name lists need the
    // DNS detector even when inspecting DoH2.
    fn validate(&self, rule: &Rule, field: Buffer, proto: &str) -> Result<()> {
        use crate::{dns_detect::Buffer as Dns, http::Buffer as Http, tls::Buffer as Tls};
        match field {
            Buffer::Dns(Dns::Query | Dns::QueryName | Dns::AnswerName) if !self.detected("dns") => {
                return Err(content::invalid("detect-parse", "invalid alproto 0"))
            }
            Buffer::DceStub if !self.detected("dcerpc") => {
                return Err(content::invalid("detect-parse", "invalid alproto 0"))
            }
            Buffer::Tls(Tls::Ja3(..) | Tls::Ja4) if rule.header.proto.is_none() => return Ok(()),
            _ => (),
        }
        let name = match field {
            Buffer::Http(Http::Start) => "http",
            _ if proto == "http" && rule.header.http_version.is_none() => "http_any",
            _ => proto,
        };
        if name == "unknown" || self.detected(name) ||
                name == "http_any" && (self.detected("http") || self.detected("http2")) {
            return Ok(())
        }
        Err(content::invalid("detect-parse", format!("disabled alproto {name}, rule can never match")))
    }

    fn files(&self) -> bool {
        ["http", "http2", "ftp", "smb", "nfs", "smtp"].iter().any(|name| self.active.contains(name))
    }

    fn file_protocol(&self, rule: &Rule, proto: &str) -> bool {
        if proto == "unknown" { return true }
        if proto == "http" && rule.header.http_version.is_none() {
            return self.active.contains("http") || self.active.contains("http2")
        }
        self.active.contains(proto)
    }

    fn available(&self, rule: &Rule, field: Buffer) -> bool {
        use crate::{http::Buffer as Http, quic::Field as Quic, tls::Buffer as Tls};
        let active = |name: &str| self.active.contains(name);
        match field {
            Buffer::Http(Http::Start) => active("http"),
            Buffer::Http(Http::HeaderName) => active("http2"),
            Buffer::Http(Http::Upload | Http::ResponseBody | Http::Filename | Http::Extension) |
            Buffer::Smb("filename" | "data") | Buffer::Email("file.name" | "file.data" | "file.ext") |
            Buffer::Ftp("name" | "data" | "ext") | Buffer::FileMagic | Buffer::Nfs | Buffer::NfsName => self.files(),
            Buffer::Http(f) if f.frame_name().is_none() => active("http") || active("http2"),
            Buffer::Tls(Tls::Ja3(..) | Tls::Ja4) | Buffer::Quic(Quic::Ja3(..) | Quic::Ja4) =>
                active("tls") || active("quic"),
            Buffer::Tls(_) => active("tls"),
            Buffer::DceStub => active("dcerpc") || active("smb"),
            Buffer::Dns(_) => match rule.header.dns.unwrap_or_default() {
                crate::dns::Kind::Dns => active("dns") || active("doh2"),
                kind => active(kind.name()),
            },
            Buffer::Template => active("template"),
            _ if field.transaction_progress().is_some() => active(analysis::protocol(rule)),
            _ => true,
        }
    }
}

pub(super) fn validate(rule: &mut Rule) -> Result<()> {
    let parsers = &rule.detection.buffers;
    let proto = analysis::protocol(rule);
    for i in 0..rule.conditions.len() {
        let condition = &rule.conditions[i];
        let Some((buffer, transforms)) = condition.inspection() else { continue };
        parsers.validate(rule, buffer, proto)?;
        if let Condition::Content(c) = condition {
            if matches!(c.file_buffer(), Some("file.name" | "file_data")) && !parsers.file_protocol(rule, proto) {
                let name = if proto == "http" { "http1" } else { proto };
                return Err(content::invalid("detect-parse", format!("protocol {name} doesn't support file matching")))
            }
        }
        if parsers.available(rule, buffer) { continue }
        if !transforms.is_empty() {
            let name = analysis::buffer_name(rule, buffer);
            return Err(content::invalid("detect", format!("buffer '{name}' does not support transformations")))
        }
        if let Condition::Content(c) = &mut rule.conditions[i] { c.supports_mpm = false; }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn accepts(config: &BTreeMap<String, String>, proto: &str, field: &str) -> bool {
        Rule::compile(&format!(r#"alert {proto} any any -> any any ({field}; content:"abc"; sid:1;)"#),
            config).is_ok()
    }

    #[test]
    fn shared_parser_transform_support() {
        let mut config = BTreeMap::from([
            ("app-layer.protocols.http.enabled".into(), "detection-only".into()),
        ]);
        assert!(accepts(&config, "http", "http.uri; to_lowercase"));
        assert!(!accepts(&config, "http", "http.start; to_lowercase"));
        config.insert("app-layer.protocols.http2.enabled".into(), "no".into());
        assert!(!accepts(&config, "http", "http.uri; to_lowercase"));
        assert!(accepts(&config, "http", "http.uri"));
        config.insert("app-layer.protocols.http.enabled".into(), "no".into());
        assert!(!accepts(&config, "tcp", "http.uri"));
    }

    #[test]
    fn carrier_and_keyword_registration_are_independent() {
        let config = BTreeMap::from([
            ("app-layer.protocols.dns.enabled".into(), "no".into()),
            ("app-layer.protocols.dcerpc.enabled".into(), "no".into()),
        ]);
        assert!(accepts(&config, "doh2", "dns.queries.rrname"));
        assert!(!accepts(&config, "doh2", "dns.query"));
        assert!(!accepts(&config, "dns", "dns.queries.rrname"));
        assert!(accepts(&config, "smb", "smb.share"));
        assert!(!accepts(&config, "smb", "dce_stub_data"));
    }
}
