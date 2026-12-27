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
                let data = tx.inspection_body(dir == 1, limits[dir]);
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

pub(super) fn metadata(tx: View<'_>, extended: bool) -> Value {
    let mut http = json!({});
    if let Some(raw) = tx.response_header(b"content-range") {
        if let Some((start, end, size)) = crate::ranges::parse(raw) {
            http["content_range"] = json!({"raw": String::from_utf8_lossy(raw), "start": start, "end": end, "size": size});
        }
    }
    for (key, value) in [
        ("hostname", tx.host()), ("url", tx.raw_uri()), ("http_user_agent", tx.request_header(b"user-agent")),
        ("http_content_type",
            tx.response_header(b"content-type").and_then(|raw| raw.split(|&c| c == b';').next())),
    ] {
        if let Some(bytes) = value.filter(|bytes| !bytes.is_empty()) { http[key] = json!(super::text(bytes)); }
    }
    if let Some(port) = tx.port() { http["http_port"] = json!(port); }
    if let Some(xff) = tx.request_header(b"x-forwarded-for") {
        http["xff"] = json!(super::text(xff));
    }
    if !extended { return http }
    http["length"] = json!(tx.message_length());
    for (key, value) in [
        ("http_method", tx.method()), ("protocol", tx.protocol()),
        ("http_refer", tx.request_header(b"referer")), ("redirect", tx.response_header(b"location")),
    ] {
        if let Some(bytes) = value.filter(|bytes| !bytes.is_empty()) { http[key] = json!(super::text(bytes)); }
    }
    if let Some(status) = tx.status() {
        http["status"] = json!(status);
    } else if let Some(text) = tx.status_text() {
        http["status_string"] = json!(super::text(text));
    }
    http
}

#[cfg(test)]
mod tests {
    use super::*;
    use suricata_htp::native::Session;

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
