//! Resolve transaction event names against the active parser and transport.
//! Packet events are independent of protocol registration.
use super::{content, rule_options, Condition, Header, Protocol, RetiredEvent};
use crate::config::ParserMode;
use anyhow::{ensure, Context, Result};
use std::collections::{BTreeMap, VecDeque};

#[derive(Default)]
pub(super) struct Events {
    pub first: Option<usize>,
    pub tests: VecDeque<(usize, Option<Condition>)>,
    pub smb: Option<String>,
}

fn invalid(message: impl Into<String>) -> anyhow::Error {
    content::invalid("detect-app-layer-event", message)
}

fn unregistered(strict: bool, message: String) -> anyhow::Error {
    if strict { invalid(message) } else { RetiredEvent(message).into() }
}

fn packet_event(name: &str, vars: &BTreeMap<String, String>) -> Result<Condition> {
    use crate::app_proto::Event;
    let event = match name.to_ascii_lowercase().as_str() {
        "applayer_mismatch_protocol_both_directions" => Event::Mismatch,
        "applayer_wrong_direction_first_data" => Event::WrongDirection,
        "applayer_detect_protocol_only_one_direction" => Event::OneDirection,
        "applayer_proto_detection_skipped" => Event::Skipped,
        "applayer_unexpected_protocol" => Event::Unexpected,
        "applayer_no_tls_after_starttls" => Event::NoTls,
        _ => {
            enum_error(vars, name)?;
            return Err(invalid(format!(
                "app-layer-event keyword supplied with packet based event - \"{name}\" that isn't supported yet.")))
        }
    };
    Ok(Condition::DetectionEvent(event))
}

// The enum table reader also diagnoses a missing name before
// the keyword parser decides whether the rule should fail.
fn enum_error(vars: &BTreeMap<String, String>, name: &str) -> Result<()> {
    super::log_load(vars, &format!("Error: app-layer-events: event \"{name}\" not present in enum table."))
}

fn parser(name: &str) -> &str {
    match name {
        "http1" => "http",
        "ikev2" => "ike",
        _ => name,
    }
}

fn compatible(header: &str, protocol: &str) -> bool {
    parser(header) == protocol || matches!((header, protocol),
        ("http", "http2") | ("doh2", "http2" | "dns"))
}

pub(super) fn resolve(parsed: &mut Header, header: &str, name: &str, options: &str,
        vars: &BTreeMap<String, String>, strict: bool, analysis: bool) -> Result<Events> {
    let mut events = Events::default();
    let generic = matches!(name, "ip" | "ip4" | "ip6" | "ipv4" | "ipv6" |
        "tcp" | "tcp-pkt" | "tcp-stream" | "tcp:all" | "udp");
    // A rule covering both transports uses the TCP event registry.
    // Its address family and transport restrictions still apply at run time.
    let wire = parsed.proto;
    let tcp = wire != Some(Protocol::Udp) && name != "mdns";
    let mut selected = None;
    for (index, option) in rule_options(options).enumerate() {
        let Some((key, value)) = option.split_once(':') else { continue };
        if !key.trim().eq_ignore_ascii_case("app-layer-event") { continue }
        let value = value.trim();
        let Some((prefix, suffix)) = value.split_once('.') else {
            events.tests.push_back((index, Some(packet_event(value, vars)?)));
            continue
        };
        if value.len() > 50 { return Err(invalid("app-layer-event keyword is too long or malformed")) }
        let protocol = parser(prefix);
        let modes = crate::inventory::registered(vars, protocol)?;
        if protocol != "file" && !modes.iter().any(|m| m.enabled()) {
            return Err(invalid(format!("app-layer-event keyword supplied with unknown protocol \"{prefix}\"")))
        }
        if matches!(value, "tls.certificate_missing_element" | "tls.certificate_unknown_element" |
                "tls.certificate_invalid_string") {
            return Err(unregistered(strict, format!("app-layer-event keyword no longer supports event \"{value}\"")))
        }
        if wire.is_some_and(|p| !matches!(p, Protocol::Tcp | Protocol::Udp)) ||
                parsed.arp || parsed.ether || parsed.pkthdr {
            return Err(invalid(format!("protocol {prefix} is disabled")))
        }
        let missing = || unregistered(strict,
            format!("app-layer-event keyword's protocol \"{prefix}\" doesn't have event \"{suffix}\" registered"));
        if protocol != "file" && modes[usize::from(tcp)] != ParserMode::Parse { return Err(missing()) }
        let test = if protocol == "smb" {
            if !smb_event(suffix) { return Err(missing()) }
            ensure!(events.smb.is_none(), "multiple SMB events");
            events.smb = Some(suffix.to_owned());
            None
        } else if protocol == "file" && file_event(suffix) {
            return Err(content::invalid("detect-parse", "invalid alproto 0"))
        } else if let Some(test) = condition(protocol, suffix, analysis) {
            Some(test)
        } else {
            if matches!(protocol, "http" | "tls" | "smtp" | "dnp3" | "file") {
                enum_error(vars, suffix)?;
            }
            return Err(missing())
        };
        events.tests.push_back((index, test));
        ensure!(name != "tcp-pkt", "packet rule selects an application event");
        ensure!((generic || compatible(name, protocol)) &&
            selected.is_none_or(|previous| previous == protocol), "rule contains conflicting protocols");
        if selected.is_none() {
            selected = Some(protocol);
            if generic {
                events.first = Some(index);
                let (_, endpoints) = header.trim_start().split_once(char::is_whitespace).context("missing endpoints")?;
                let mut app = Header::parse(&format!("{protocol} {endpoints}"), vars)?;
                app.ipv6 = parsed.ipv6;
                app.proto = wire.or(app.proto);
                *parsed = app;
            }
            if matches!(protocol, "http" | "http2") {
                parsed.http_version = Some(if protocol == "http" { 1 } else { 2 });
            }
        }
    }
    Ok(events)
}

// These names exist in the detection context. A transaction event
// still requires a parser ID, which the file namespace does not have.
fn file_event(name: &str) -> bool {
    matches!(name.to_ascii_uppercase().as_str(), "NO_MEMORY" | "INVALID_SWF_LENGTH" |
        "INVALID_SWF_VERSION" | "Z_DATA_ERROR" | "Z_STREAM_ERROR" | "Z_BUF_ERROR" |
        "Z_UNKNOWN_ERROR" | "LZMA_IO_ERROR" | "LZMA_HEADER_TOO_SHORT_ERROR" |
        "LZMA_DECODER_ERROR" | "LZMA_MEMLIMIT_ERROR" | "LZMA_XZ_ERROR" |
        "LZMA_UNKNOWN_ERROR" | "TOO_MANY_BUFFERS" | "POST_MATCH_QUEUE_FAILED")
}

fn smb_event(name: &str) -> bool {
    matches!(name, "file_overlap" | "truncated_file_data" | "record_overflow" |
        "write_queue_cnt_exceeded" | "write_queue_size_exceeded" | "read_queue_cnt_exceeded" |
        "read_queue_size_exceeded" | "write_request_too_large" | "read_request_too_large" |
        "read_response_too_large" | "too_many_transactions" | "unusual_ntlmssp_order" |
        "negotiate_max_read_size_too_large" | "negotiate_max_write_size_too_large" |
        "internal_error" | "malformed_data" | "malformed_ntlmssp_request" |
        "malformed_ntlmssp_response" | "duplicate_negotiate" |
        "negotiate_malformed_dialects" | "response_to_server" | "request_to_client")
}

fn smtp_event(name: &str) -> Option<Condition> {
    let name = name.to_ascii_uppercase();
    matches!(name.as_str(), "BDAT_CHUNK_LEN_EXCEEDED" | "INVALID_BDAT" |
        "DATA_COMMAND_REJECTED" | "INVALID_PIPELINED_SEQUENCE" | "MIME_LONG_FILENAME" |
        "INVALID_REPLY" | "DUPLICATE_FIELDS" | "NO_SERVER_WELCOME_MESSAGE" |
        "UNABLE_TO_MATCH_REPLY_WITH_REQUEST" | "MAX_COMMAND_LINE_LEN_EXCEEDED" |
        "MAX_REPLY_LINE_LEN_EXCEEDED" | "TLS_REJECTED" | "UNPARSABLE_CONTENT" |
        "FAILED_PROTOCOL_CHANGE" | "MIME_LONG_BOUNDARY" | "MIME_LONG_LINE" |
        "MIME_PARSE_FAILED" | "MIME_INVALID_BASE64" | "MIME_INVALID_QP" | "MIME_LONG_HEADER_NAME" |
        "MIME_LONG_ENC_LINE" | "MIME_LONG_HEADER_VALUE" | "MIME_TRUNCATED_HEADER_VALUE" |
        "MIME_MAX_HEADERS" | "MIME_MAX_URLS" | "MIME_MAX_BOUNDARIES" | "MIME_MAX_ATTACHMENTS" |
        "TOO_MANY_RECIPIENTS" | "MAX_RCPT_SIZE_EXCEEDED" | "TRUNCATED_LINE")
        .then_some(Condition::SmtpEvent(name))
}

fn condition(protocol: &str, name: &str, analysis: bool) -> Option<Condition> {
    use crate::datagram::Protocol as Datagram;
    const KEY: &str = "app-layer-event";
    let value = format!("{protocol}.{name}");
    let v = value.as_str();
    Some(match protocol {
        "smtp" => return smtp_event(name),
        "http" => Condition::HttpEvent(crate::http::event(v)?),
        "http2" => Condition::Http2(crate::http2::Test::parse(KEY, v).ok()?),
        "tls" => Condition::TlsEvent(crate::tls::Diagnostic::parse(name)?),
        "dnp3" => Condition::Dnp3(crate::dnp3::Field::parse(KEY, v).ok()?),
        "dns" if analysis && name == "malformed_data" => Condition::AnalysisTest(KEY),
        "dns" | "mdns" | "llmnr" => Condition::Dns(crate::dns_detect::Field::parse(KEY, v).ok()?),
        "imap" => Condition::ImapEvent(crate::imap::event_id(name)?),
        "pop3" => Condition::Pop3(crate::pop3::event(name)?),
        "sip" => Condition::SipEvent(crate::sip::ParseEvent::parse(name)?),
        "websocket" => Condition::Websocket(crate::websocket::Field::parse(KEY, v).ok()?),
        "ldap" => Condition::Ldap(crate::ldap::Field::parse(KEY, v).ok()?),
        "modbus" => Condition::Modbus(crate::modbus::Field::parse(KEY, v).ok()?),
        "enip" => Condition::Enip(crate::enip::Field::parse(KEY, v).ok()?),
        "krb5" => Condition::Krb(crate::krb::Field::parse(KEY, v).ok()?),
        "nfs" => Condition::Nfs(crate::nfs::Field::parse(KEY, v).ok()?),
        "ike" if !name.bytes().any(|b| b.is_ascii_uppercase()) =>
            Condition::Ike(crate::ike::Field::parse(KEY, v).ok()?),
        "dhcp" => Condition::Dhcp(crate::dhcp::Field::parse(&format!("{KEY}:{v}")).ok()??),
        "mqtt" => Condition::Mqtt(crate::mqtt::Field::parse(&format!("{KEY}:{v}")).ok()??),
        "ntp" | "snmp" | "bittorrent-dht" => {
            let kind = match protocol {
                "ntp" => Datagram::Ntp,
                "snmp" => Datagram::Snmp,
                _ => Datagram::Dht,
            };
            Condition::Datagram(crate::datagram::Field::parse(kind, &format!("{KEY}:{v}")).ok()??)
        }
        "ftp" if matches!(name, "too_many_preliminary_responses" | "request_command_too_long" |
            "response_command_too_long" | "file_before_port" | "file_without_name" |
            "too_many_transactions") => Condition::FtpEvent(name.into()),
        "pgsql" if matches!(name, "invalid_length" | "too_many_transactions" |
            "too_many_responses" | "malformed_request" | "malformed_response") =>
            Condition::PgsqlEvent(name.into()),
        "ssh" => Condition::SshEvent(["long_banner", "invalid_banner", "invalid_record",
            "long_kex_record"].into_iter().find(|s| *s == name)?),
        "rfb" => Condition::RfbEvent(["malformed_message", "unimplemented_security_type",
            "unknown_security_result", "confused_state", "too_long_string"]
            .into_iter().find(|s| *s == name)?),
        "quic" => Condition::QuicEvent(match name {
            "failed_decrypt" => "FAILED_DECRYPT",
            "error_on_data" => "ERROR_ON_DATA",
            "error_on_header" => "ERROR_ON_HEADER",
            "crypto_frag_too_long" => "CRYPTO_FRAG_TOO_LONG",
            _ => return None,
        }),
        "template" if name == "too_many_transactions" => Condition::TemplateLimit,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{Catalog, Rule};

    fn parse(header: &str, event: &str) -> Result<Rule> {
        Rule::parse(&format!("alert {header} any any -> any any (app-layer-event:{event}; sid:1;)"))
    }

    #[test]
    fn event_keeps_the_header_transport_and_address_family() {
        for (header, proto, family) in [
            ("udp", Some(Protocol::Udp), None), ("tcp", Some(Protocol::Tcp), None),
            ("ip4", None, Some(false)), ("ipv6", None, Some(true)),
        ] {
            let rule = parse(header, "dns.malformed_data").unwrap();
            assert_eq!(rule.header.proto, proto);
            assert_eq!(rule.header.ipv6, family);
            assert_eq!(rule.header.dns, Some(crate::dns::Kind::Dns));
            assert!(matches!(rule.conditions.as_slice(), [Condition::Dns(_)]));
        }
        let rule = parse("tcp-stream", "smtp.INVALID_REPLY").unwrap();
        assert!(rule.header.smtp);
        assert!(parse("tcp-pkt", "smtp.invalid_reply").is_err());
        assert!(parse("smtp", "dns.malformed_data").is_err());
    }

    #[test]
    fn unregistered_event_is_skipped_only_outside_strict_mode() {
        for (header, event) in [("udp", "smtp.invalid_reply"), ("smtp", "smtp.no_such_name"),
                ("tcp", "tls.certificate_invalid_string"), ("ip", "ntp.malformed_data")] {
            let err = parse(header, event).err().unwrap();
            assert!(err.is::<RetiredEvent>(), "{header} {event}: {err}");
            let vars = BTreeMap::new();
            let mut catalog = Catalog::load(&vars, Some("APP-LAYER-EVENT")).unwrap();
            let line = format!("alert {header} any any -> any any (app-layer-event:{event}; sid:1;)");
            let err = Rule::compile_at(&line, &vars, std::path::Path::new("."), false, &mut catalog)
                .err().unwrap();
            assert!(!err.is::<RetiredEvent>());
        }
        let err = parse("tcp", "unknown.name").err().unwrap();
        assert!(!err.is::<RetiredEvent>());
    }
}
