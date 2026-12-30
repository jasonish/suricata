//! Per-output HTTP/1 settings and transaction metadata.
use super::{json, printable_ascii, Engine, Value, STANDARD};
use std::collections::BTreeMap;
use suricata_htp::native::View;

type Config = BTreeMap<String, String>;

fn enabled(value: &str) -> bool {
    crate::config::boolean(value) == Some(true)
}

struct Xff {
    header: String,
    reverse: bool,
    overwrite: bool,
}

impl Xff {
    fn load(config: &Config, prefix: &str, kind: &str) -> Option<Self> {
        let types = format!("{prefix}.types.");
        let suffix = format!(".{kind}.xff.");
        let local = config.keys().filter(|k| k.starts_with(&types))
            .find_map(|k| k.split_once(&suffix).map(|(start, _)| format!("{start}{suffix}")));
        let root = local.unwrap_or_else(|| format!("{prefix}.xff."));
        let get = |name| config.get(&format!("{root}{name}")).map(String::as_str);
        if !get("enabled").is_some_and(enabled) { return None }
        Some(Self {
            header: get("header").unwrap_or("X-Forwarded-For").into(),
            reverse: get("deployment") != Some("forward"),
            overwrite: get("mode") == Some("overwrite"),
        })
    }

    fn apply(&self, event: &mut Value, tx: View<'_>, reverse: bool, alert: bool) -> bool {
        let Some(ip) = tx.forwarded_address(self.header.as_bytes(), self.reverse) else { return false };
        if self.overwrite {
            let (addr, port) = if reverse { ("dest_ip", "dest_port") } else { ("src_ip", "src_port") };
            if alert {
                // Flow orientation is stable. Rule targets are expressed
                // in packet order, which can be reversed for a response.
                if let Some(flow) = event.get_mut("flow").filter(|f| f.get("src_ip").is_some()) {
                    flow["src_ip"] = json!(ip);
                }
                for key in ["source", "target"] {
                    let endpoint = &event["alert"][key];
                    if endpoint.get("ip") == event.get(addr) && endpoint.get("port") == event.get(port)
                        && endpoint.is_object() {
                        event["alert"][key]["ip"] = json!(ip);
                    }
                }
            }
            event[addr] = json!(ip);
        }
        // The alert object retains the chosen address in both modes.
        if alert { event["alert"]["xff"] = json!(ip); }
        else if !self.overwrite { event["xff"] = json!(ip); }
        true
    }
}

// Names recognized by the HTTP custom header selector. Both the config
// spelling with underscores and the case-insensitive wire name are accepted.
const CUSTOM: &[&str] = &[
    "accept", "accept-charset", "accept-encoding", "accept-language", "accept-datetime",
    "authorization", "cache-control", "cookie", "from", "max-forwards",
    "origin", "pragma", "proxy-authorization", "range", "te",
    "via", "x-requested-with", "dnt", "x-forwarded-proto", "x-authenticated-user",
    "x-flash-version", "accept-range", "age", "allow", "connection",
    "content-encoding", "content-language", "content-length", "content-location", "content-md5",
    "content-range", "content-type", "date", "etags", "expires",
    "last-modified", "link", "location", "proxy-authenticate", "referer",
    "refresh", "retry-after", "server", "set-cookie", "trailer",
    "transfer-encoding", "upgrade", "vary", "warning", "www-authenticate",
    "true-client-ip", "org-src-ip", "x-bluecoat-via",
];

pub(super) struct Settings {
    all: [bool; 2],
    custom: Vec<&'static str>,
    extended: bool,
    alert_xff: Option<Xff>,
    http_xff: Option<Xff>,
    file_xff: Option<Xff>,
    body: bool,
    printable: bool,
}

// The header-array logger passes two bounded, NUL-terminated strings
// to the JSON builder. Invalid UTF-8 omits only the affected field.
fn field(bytes: &[u8], cap: usize) -> Option<&str> {
    let data = &bytes[..cap.min(bytes.len())];
    std::str::from_utf8(data.split(|b| *b == 0).next().unwrap_or_default()).ok()
}

fn header(name: &[u8], value: &[u8]) -> Value {
    let mut row = json!({});
    if let Some(name) = field(name, 255) { row["name"] = json!(name); }
    if let Some(value) = field(value, 2047) { row["value"] = json!(value); }
    row
}

impl Settings {
    pub(super) fn load(config: &Config, prefix: &str) -> Self {
        let types = format!("{prefix}.types.");
        let get = |suffix: &str| config.iter()
            .find(|(k, _)| k.starts_with(&types) && k.ends_with(suffix)).map(|(_, v)| v.as_str());
        let all = match get(".http.dump-all-headers") {
            Some("both") => [true, true],
            Some("request") => [true, false],
            Some("response") => [false, true],
            _ => [false, false],
        };
        let extended = get(".http.extended").is_some_and(enabled);
        let custom = config.iter().filter(|(k, _)| k.starts_with(&types) && k.contains(".http.custom."))
            .filter_map(|(_, v)| {
                let name = if v == "etag" { "etags".to_string() } else { v.replace('_', "-") };
                CUSTOM.iter().copied().find(|key| key.eq_ignore_ascii_case(&name) &&
                    !(extended && *key == "referer"))
            }).collect();
        Self { all, custom, extended,
            alert_xff: Xff::load(config, prefix, "alert"),
            http_xff: Xff::load(config, prefix, "http"),
            file_xff: Xff::load(config, prefix, "files"),
            body: get(".alert.http-body").is_some_and(enabled),
            printable: get(".alert.http-body-printable").is_some_and(enabled),
        }
    }

    pub(super) fn file(&self, event: &mut Value, tx: View<'_>, reverse: bool) {
        if let Some(cfg) = &self.file_xff { cfg.apply(event, tx, reverse, false); }
    }

    pub(super) fn log(&self, event: &mut Value, tx: View<'_>, reverse: bool) {
        let mut http = metadata(tx, self.extended);
        for (dir, key) in ["request_headers", "response_headers"].into_iter().enumerate() {
            if !self.all[dir] && self.custom.is_empty() { continue }
            let fields: Vec<_> = tx.fields(dir == 1).filter(|(name, _)| self.all[dir] ||
                self.custom.iter().any(|custom| name.eq_ignore_ascii_case(custom.as_bytes())))
                .map(|(name, value)| header(name, value)).collect();
            if !fields.is_empty() { http[key] = Value::Array(fields); }
        }
        event["http"] = http;
        if let Some(cfg) = &self.http_xff { cfg.apply(event, tx, reverse, false); }
    }

    pub(super) fn alert(&self, event: &mut Value, tx: View<'_>, reverse: bool, limits: [usize; 2]) {
        let mut http = metadata(tx, true);
        if self.body || self.printable {
            for (dir, key) in ["http_request_body", "http_response_body"].into_iter().enumerate() {
                let data = tx.alert_body(dir == 1, limits[dir]);
                if data.is_empty() { continue }
                if self.printable { http[format!("{key}_printable")] = json!(printable_ascii(data)); }
                if self.body { http[key] = json!(STANDARD.encode(data)); }
            }
        }
        event["http"] = http;
        if let Some(cfg) = &self.alert_xff { cfg.apply(event, tx, reverse, true); }
    }

    pub(super) fn packet(&self, event: &mut Value, state: &crate::http::State, reverse: bool) {
        if let Some(cfg) = &self.alert_xff {
            for tx in state.transactions() {
                if cfg.apply(event, tx, reverse, true) { break }
            }
        }
    }
}

// Share the field order and string conversion between the streaming
// logger and consumers that need to edit the HTTP object.
struct Metadata<'a> {
    tx: View<'a>,
    extended: bool,
}

fn text(bytes: &[u8]) -> std::borrow::Cow<'_, str> {
    match std::str::from_utf8(bytes) {
        Ok(value) => value.into(),
        Err(_) => super::text(bytes).into(),
    }
}

impl serde::Serialize for Metadata<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let tx = self.tx;
        let mut map = serializer.serialize_map(None)?;
        if let Some(raw) = tx.response_header(b"content-range") {
            if let Some((start, end, size)) = crate::ranges::parse(raw) {
                map.serialize_entry("content_range", &json!({
                    "raw": String::from_utf8_lossy(raw), "start": start, "end": end, "size": size
                }))?;
            }
        }
        for (key, value) in [
            ("hostname", tx.host()), ("url", tx.raw_uri()), ("http_user_agent", tx.request_header(b"user-agent")),
            ("http_content_type",
                tx.response_header(b"content-type").and_then(|raw| raw.split(|&c| c == b';').next())),
        ] {
            if let Some(bytes) = value.filter(|bytes| !bytes.is_empty()) {
                map.serialize_entry(key, &text(bytes))?;
            }
        }
        if let Some(port) = tx.port() { map.serialize_entry("http_port", &port)?; }
        if let Some(xff) = tx.request_header(b"x-forwarded-for") {
            map.serialize_entry("xff", &text(xff))?;
        }
        if self.extended {
            map.serialize_entry("length", &tx.message_length())?;
            for (key, value) in [
                ("http_method", tx.method()), ("protocol", tx.protocol()),
                ("http_refer", tx.request_header(b"referer")), ("redirect", tx.response_header(b"location")),
            ] {
                if let Some(bytes) = value.filter(|bytes| !bytes.is_empty()) {
                    map.serialize_entry(key, &text(bytes))?;
                }
            }
            if let Some(status) = tx.status() {
                map.serialize_entry("status", &status)?;
            } else if let Some(bytes) = tx.status_text() {
                map.serialize_entry("status_string", &text(bytes))?;
            }
        }
        map.end()
    }
}

pub(super) fn metadata(tx: View<'_>, extended: bool) -> Value {
    serde_json::to_value(Metadata { tx, extended }).expect("HTTP metadata uses string keys")
}

#[derive(serde::Serialize)]
struct Record<'a> {
    timestamp: String,
    flow_id: u64,
    event_type: &'static str,
    src_ip: String,
    dest_ip: String,
    proto: &'static str,
    ip_v: u8,
    // Removing the flow summary from the ordered map moves the last
    // field (dest_port) ahead of src_port on transaction records.
    dest_port: u16,
    src_port: u16,
    pcap_cnt: u64,
    pkt_src: &'static str,
    http: Metadata<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tx_id: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    fileinfo: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    app_proto: Option<&'static str>,
}

#[derive(serde::Serialize)]
struct Alert<'a> {
    timestamp: String,
    flow_id: u64,
    event_type: &'static str,
    src_ip: &'a str,
    dest_ip: &'a str,
    proto: &'static str,
    ip_v: u8,
    flow: super::transport::Summary<'a>,
    src_port: u16,
    dest_port: u16,
    alert: super::transport::Signature<'a>,
    app_proto: &'static str,
    direction: &'static str,
    pcap_cnt: u64,
    pkt_src: &'static str,
    http: Metadata<'a>,
    tx_id: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    ts_progress: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tc_progress: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    files: Option<Value>,
}

pub(super) fn protocol_metadata(item: crate::http::Event<'_>) -> bool {
    let detection = &item.flow.detection;
    detection.failed_request() || detection.failed_response() ||
        detection.different_response() || detection.started_as_smtp() ||
        item.tx.events().contains(&suricata_htp::log::HtpLogCode::REQUEST_LINE_NO_PROTOCOL)
}

impl<W: std::io::Write, H: crate::observe::Enrich> super::Writer<W, H> {
    fn http_alert_record(&mut self, item: crate::http::Event<'_>,
                         rule: &crate::rules::Rule, pcap_cnt: u64) -> std::io::Result<bool> {
        use crate::rules::Action;
        let crate::http::Event { flow, tx, id, reverse, .. } = item;
        if !self.plain_signature(rule) || self.http_log.body || self.http_log.printable ||
                self.http_log.alert_xff.is_some() || item.file || item.frame.is_some() ||
                rule.action != Action::Alert || rule.http_frame() || rule.has_application_context() ||
                flow.protocol_switching || protocol_metadata(item) {
            return Ok(false)
        }
        let client = super::format_ip(flow.src, self.compress_ipv6);
        let server = super::format_ip(flow.dst, self.compress_ipv6);
        let side = usize::from(reverse);
        let [ts_progress, tc_progress] = super::http_progress_labels(tx);
        let blocked = flow.app_alerts.rate_action(rule.rank, None) == Some(Action::Drop) ||
            flow.app_alerts.rate_action(rule.rank, Some(id)) == Some(Action::Drop);
        let event = Alert {
            timestamp: super::capture_time(flow.packet_time, flow.packet_carry),
            flow_id: flow.public_id, event_type: "alert",
            src_ip: if reverse { &server } else { &client },
            dest_ip: if reverse { &client } else { &server },
            proto: flow.proto.name(), ip_v: if flow.src.is_ipv4() { 4 } else { 6 },
            flow: super::transport::Summary::new(flow, &client, &server),
            src_port: flow.ports[side], dest_port: flow.ports[1 - side],
            alert: super::transport::Signature::new(rule, blocked), app_proto: "http",
            direction: if reverse { "to_client" } else { "to_server" },
            pcap_cnt, pkt_src: "wire/pcap", http: Metadata { tx, extended: true },
            tx_id: id, ts_progress, tc_progress,
            files: if self.alert_rule { self.http_file_list(item) } else { None },
        };
        Self::encode(&mut self.record, &self.prefix, &event)?;
        self.deliver_alert(None, Some((rule.gid, rule.sid)), false)?;
        Ok(true)
    }

    pub(super) fn http_record(&mut self, item: crate::http::Event<'_>) -> std::io::Result<bool> {
        let crate::http::Event { flow, tx, file, number, reverse, .. } = item;
        let Some(pcap_cnt) = number else { return Ok(false) };
        let settings = &self.http_log;
        if self.origin.omit_pcap_count || flow.packet_vlan.is_some() ||
                !self.plain_transport(flow) || self.ethernet || flow.proto != super::Protocol::Tcp {
            return Ok(false)
        }
        if let Some(rule) = item.rule {
            return self.http_alert_record(item, rule, pcap_cnt)
        }
        let fileinfo = if file {
            if item.part.is_some() || item.whole.is_some() || item.stored.is_some() ||
                    !item.file_sids.is_empty() || settings.file_xff.is_some() {
                return Ok(false)
            }
            let Some((info, _)) = self.http_entity(item) else { return Ok(true) };
            Some(info)
        } else {
            if settings.http_xff.is_some() || settings.all.contains(&true) || !settings.custom.is_empty() {
                return Ok(false)
            }
            None
        };
        let server = usize::from(file && reverse);
        let ips = [flow.src, flow.dst];
        let event = Record {
            timestamp: super::capture_time(flow.packet_time, flow.packet_carry),
            flow_id: flow.public_id, event_type: if file { "fileinfo" } else { "http" },
            src_ip: super::format_ip(ips[server], self.compress_ipv6),
            dest_ip: super::format_ip(ips[1 - server], self.compress_ipv6),
            proto: flow.proto.name(), ip_v: if flow.src.is_ipv4() { 4 } else { 6 },
            dest_port: flow.ports[1 - server], src_port: flow.ports[server],
            pcap_cnt, pkt_src: "wire/pcap", http: Metadata { tx, extended: file || settings.extended },
            tx_id: (!file).then_some(item.id), fileinfo, app_proto: file.then_some("http"),
        };
        Self::encode(&mut self.record, &self.prefix, &event)?;
        self.deliver_transaction()?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use suricata_htp::native::Session;

    struct Inspect;

    impl crate::observe::Enrich for Inspect {
        fn enrich(&self, event: &mut Value) -> std::io::Result<()> {
            assert!(event["http"].is_object());
            Ok(())
        }
    }

    #[test]
    fn direct_http_output_matches_enriched_events() {
        use super::super::Writer;
        use crate::driver::Sink;
        let mut download = Session::new("127.0.0.1:2048".parse().unwrap(), "127.0.0.1:80".parse().unwrap());
        download.feed(false, b"GET /a?q=\"1\" HTTP/1.1\r\nHost: localhost:8000\r\nUser-Agent: test\xff\r\n\r\n");
        download.feed(true, b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nabc");
        for (parser, reverse) in [(parse(), false), (download, true)] {
            let mut flow = crate::legacy::tcp_flow(80);
            flow.http_limits = [4096; 2];
            if reverse {
                flow.src = "2001:db8::5".parse().unwrap();
                flow.dst = "2001:db8::6".parse().unwrap();
            }
            let tx = parser.get(0).unwrap();
            let alert = crate::rules::Rule::parse("alert http any any -> any any (sid:14;)").unwrap();
            for (file, rule) in [(false, None), (true, None), (false, Some(&alert))] {
                let item = crate::http::Event {
                    flow: &flow, tx, id: 0, number: Some(7), frame: None, rule,
                    reverse, file, part: None, file_sids: &[], detached: None, file_expired: false,
                    stored: None, whole: None, payload: None, wire: None,
                };
                let cfg = Config::from([
                    ("eve.types.0".into(), "http".into()),
                    ("eve.types.0.http.extended".into(), if reverse { "yes" } else { "no" }.into()),
                    ("eve.types.1".into(), "files".into()),
                    ("eve.types.2".into(), "alert".into()),
                    ("eve.prefix".into(), "test ".into()),
                ]);
                let mut fast = Writer::new(Vec::new(), &cfg, "eve", false, Default::default()).ordered();
                let mut full = Writer::with_hooks(Vec::new(), &cfg, "eve", false, Default::default(), Inspect).ordered();
                assert!(fast.http_record(item).unwrap());
                assert!(!full.http_record(item).unwrap());
                full.http(item).unwrap();
                fast.complete_packet().unwrap();
                full.complete_packet().unwrap();
                assert!(!fast.out.is_empty());
                fast.origin.omit_pcap_count = true;
                assert!(!fast.http_record(item).unwrap());
                assert_eq!(String::from_utf8(fast.out).unwrap(), String::from_utf8(full.out).unwrap());
            }
        }
    }

    fn parse() -> Session {
        let mut parser = Session::new("127.0.0.1:2048".parse().unwrap(), "127.0.0.1:80".parse().unwrap());
        parser.feed(false, b"POST / HTTP/1.1\r\nHost: localhost\r\nX-Client: 192.0.2.1:443, [2001:db8::5]:80\r\nContent-Length: 3\r\n\r\na\x00c");
        parser.feed(true, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        parser
    }

    #[test]
    fn alert_override_and_parent_select_different_proxy_addresses() {
        let config = Config::from([
            ("eve.xff.enabled".into(), "yes".into()),
            ("eve.xff.header".into(), "X-Client".into()),
            ("eve.types.0.alert.xff.enabled".into(), "yes".into()),
            ("eve.types.0.alert.xff.header".into(), "x-client".into()),
            ("eve.types.0.alert.xff.mode".into(), "overwrite".into()),
            ("eve.types.0.alert.xff.deployment".into(), "forward".into()),
        ]);
        let settings = Settings::load(&config, "eve");
        let parser = parse();
        let tx = parser.get(0).unwrap();
        let mut event = json!({});
        settings.log(&mut event, tx, true);
        assert_eq!(event["xff"], "2001:db8::5");
        assert!(event.get("dest_ip").is_none());
        settings.alert(&mut event, tx, true, [128; 2]);
        assert_eq!(event["dest_ip"], "192.0.2.1");
        assert_eq!(event["alert"]["xff"], "192.0.2.1");
    }

    #[test]
    fn invalid_header_fields_are_omitted_independently_after_truncation() {
        assert_eq!(header(b"\xff", b"ok\0\xff"), json!({"value":"ok"}));
        assert_eq!(header(b"x", b"\xff"), json!({"name":"x"}));
        assert_eq!(field("xé".as_bytes(), 2), None);
        assert_eq!(field("xé".as_bytes(), 3), Some("xé"));
    }

    #[test]
    fn selective_headers_and_bounded_body() {
        let config = Config::from([
            ("eve.types.0.alert.http-body".into(), "yes".into()),
            ("eve.types.0.alert.http-body-printable".into(), "yes".into()),
            ("eve.types.1.http.custom.0".into(), "content_length".into()),
            ("eve.types.1.http.dump-all-headers".into(), "request".into()),
        ]);
        let settings = Settings::load(&config, "eve");
        let parser = parse();
        let tx = parser.get(0).unwrap();
        let mut event = json!({});
        settings.log(&mut event, tx, true);
        assert_eq!(event["http"]["request_headers"][0]["name"], "Host");
        assert_eq!(event["http"]["response_headers"][0]["value"], "0");
        assert!(event["http"].get("status").is_none());
        settings.alert(&mut event, tx, false, [2, 128]);
        assert_eq!(event["http"]["http_request_body_printable"], "a.");
        assert_eq!(event["http"]["http_request_body"], "YQA=");
        assert_eq!(event["http"]["status"], 200);
        assert!(event["http"].get("request_headers").is_none());
    }
}
