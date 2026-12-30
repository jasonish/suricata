//! Stage and direction checks for explicit HTTP/2 and DoH2 hooks.
use super::{Buffer, Condition, Content, Rule};
use crate::dns_detect::Field as Dns;
use crate::http::Buffer as Http;
use crate::http2::Test;
use anyhow::{bail, ensure, Result};
use std::collections::BTreeMap;

// A global rule cannot inspect stream-only buffers. Diagnostics
// report how many inspection engines were skipped for other
// protocols and for other transaction types, respectively.
enum Lists {
    Shared,
    Http,
    Http2,
    File,
}

struct Registration {
    name: &'static str,
    direction: Option<bool>,
    progress: usize,
    lists: Lists,
}

impl Registration {
    fn stream(name: &'static str, direction: Option<bool>, progress: usize) -> Self {
        Self { name, direction, progress, lists: Lists::Http }
    }

    fn shared(progress: usize) -> Self {
        Self { name: "", direction: None, progress, lists: Lists::Shared }
    }

    fn file(name: &'static str) -> Self {
        Self { name, direction: None, progress: 2, lists: Lists::File }
    }

    fn http(field: Http) -> Option<Self> {
        let name = match field {
            Http::Protocol => "http_protocol",
            Http::StatusMessage => "http_stat_msg",
            Http::Line => "http_request_line",
            Http::ResponseLine => "http_response_line",
            Http::RequestBody => "http_client_body",
            Http::ResponseBody => return Some(Self {
                direction: Some(true), ..Self::file("file_data")
            }),
            Http::Upload => return Some(Self::file("file_data")),
            Http::Filename => return Some(Self::file("file.name")),
            Http::Extension => return Some(Self::file("fileext")),
            Http::HeaderName => return Some(Self {
                name: "http2:header_name", direction: None, progress: 1, lists: Lists::Http2,
            }),
            Http::RequestHeader => "http_request_header",
            Http::ResponseHeader => "http_response_header",
            Http::Method => "http_method",
            Http::Host => "http_host",
            Http::HostRaw => "http_raw_host",
            Http::Uri => "http_uri",
            Http::RawUri => "http_raw_uri",
            Http::UserAgent => "http_user_agent",
            Http::Cookie => "http_cookie",
            Http::Referer => "http_referer",
            Http::Status => "http_stat_code",
            Http::ContentType => "http_content_type",
            Http::Connection => "http_connection",
            Http::Server => "http.server",
            Http::Headers => "http_header",
            Http::RawHeaders => "http_raw_header",
            Http::Names => "http_header_names",
            Http::Location => "http.location",
            Http::Field(b"accept") => "http_accept",
            Http::Field(b"accept-encoding") => "http_accept_enc",
            Http::Field(b"accept-language") => "http_accept_lang",
            Http::Field(b"content-length") => "http_content_len",
            _ => return None,
        };
        let progress = match field {
            Http::Protocol | Http::StatusMessage => 0,
            Http::Line | Http::ResponseLine | Http::RequestBody => 2,
            _ => 1,
        };
        Some(Self::stream(name, field.direction(), progress))
    }

    fn condition(test: &Condition, end: usize) -> Option<Self> {
        Some(match test {
            Condition::Content(Content { buffer: Buffer::Http(field), .. }) |
            Condition::BufferSize(field, ..) | Condition::HttpAbsent(field) |
            Condition::Dataset(Buffer::Http(field), _) | Condition::Entropy(Buffer::Http(field), _) =>
                return Self::http(*field),
            Condition::HeaderPattern { response, .. } => Self::stream("http_header", Some(*response), 1),
            Condition::FileSize(..) | Condition::FileHash(_) => Self::file("files"),
            Condition::Http2(Test::SizeUpdate(_)) => return Self::http(Http::HeaderName),
            Condition::Http2(Test::Event(_) | Test::Setting(_)) |
            Condition::Dns(Dns::Event(_)) | Condition::AnalysisTest("app-layer-event") => Self::shared(0),
            Condition::Http2(_) => Self::shared(end),
            Condition::Content(Content { buffer: Buffer::Dns(field), .. }) |
            Condition::DnsAbsent(field) | Condition::Dataset(Buffer::Dns(field), _) =>
                Self::stream(field.name(), field.direction(), 3),
            Condition::Dns(Dns::Rcode(_)) => Self::stream("dns.rcode", None, 3),
            Condition::Dns(Dns::Opcode(_)) => Self::stream("dns.opcode", None, 3),
            Condition::Dns(Dns::Rrtype(_)) => Self::stream("dns.rrtype", None, 3),
            _ => return None,
        })
    }

    fn skipped(&self) -> Option<(usize, usize)> {
        let directions = if self.direction.is_some() { 1 } else { 2 };
        match self.lists {
            Lists::Shared => None,
            Lists::Http => Some((directions, directions)),
            Lists::Http2 => Some((0, 2)),
            // The file list has two directions each for NFS, SMB,
            // FTP, FTP data and HTTP/1, and one for SMTP.
            Lists::File => Some((11, 2)),
        }
    }
}

impl Rule {
    // The response body selector switches the bound file list to
    // the response. A request-side file.data selector uses Upload.
    pub(crate) fn h2_response_body(&self) -> bool {
        self.conditions.iter().any(|test| matches!(test,
            Condition::Content(Content { buffer: Buffer::Http(Http::ResponseBody), .. }) |
            Condition::BufferSize(Http::ResponseBody, ..) | Condition::HttpAbsent(Http::ResponseBody) |
            Condition::Dataset(Buffer::Http(Http::ResponseBody), _) |
            Condition::Entropy(Buffer::Http(Http::ResponseBody), _)))
    }

    pub(super) fn h2_protocol(&self, tx: &crate::http2::Transaction, dir: usize, doh2: bool) -> bool {
        // A frame belongs to the active connection protocol even
        // when its stream has no parsed DNS message.
        if self.frame.is_some() { return self.header.doh2 == doh2 }
        if self.header.doh2 {
            // Explicit DoH2 outer fields are registered on HTTP/2 too.
            // Only the inner buffers depend on a decoded DNS message.
            if self.header.paired && self.conditions.iter().any(|test| matches!(test,
                    Condition::Content(Content { buffer: Buffer::Dns(_), .. }) |
                    Condition::Dataset(Buffer::Dns(_), _) | Condition::Dns(_) | Condition::DnsAbsent(_))) {
                // A DNS query paired with an HTTP status still waits
                // for the DNS response before attaching alert metadata.
                return dir == 1 && tx.sides[dir].dns.is_some()
            }
            return self.h2_outer_buffer() || doh2 && (tx.stream == 0 || tx.dns().is_some())
        }
        // Generic HTTP cannot start on DoH2. Preserve a request
        // inspected before the switch, and protocol-neutral TCP files.
        !doh2 || self.header.http_version == Some(2) ||
            self.header.paired && tx.http_request ||
            self.header.plain_tcp && !self.http_selector || !self.h2_outer_buffer()
    }

    pub(crate) fn h2_outer_buffer(&self) -> bool {
        self.conditions.iter().any(|test| matches!(test,
            Condition::Content(Content { buffer: Buffer::Http(_), .. }) |
            Condition::BufferSize(..) | Condition::HttpAbsent(_) | Condition::HeaderPattern { .. } |
            Condition::Dataset(Buffer::Http(_), _) | Condition::Entropy(Buffer::Http(_), _) |
            Condition::Http2(Test::Error(..) | Test::Frame(..) | Test::Priority(_) | Test::Window(_) |
                Test::Setting(_) | Test::SizeUpdate(_)) | Condition::FileSize(..) | Condition::FileHash(_)))
    }

    // The same numeric list is registered on both transaction
    // types, at their respective completion stages. SETTINGS
    // is registered at the first stage on both.
    pub(crate) fn h2_shared_stage(&self, end: usize) -> Option<usize> {
        if self.h2_complete() { return Some(end) }
        self.conditions.iter().any(|test| matches!(test, Condition::Http2(Test::Setting(_)))).then_some(0)
    }

    pub(crate) fn h2_header_names(&self) -> bool {
        self.conditions.iter().any(|test| matches!(test, Condition::Content(Content {
            buffer: Buffer::Http(Http::HeaderName), .. })))
    }

    pub(super) fn h2_request_buffer(&self) -> Option<Http> {
        if !self.header.http || self.header.http_version == Some(1) || self.app_payload { return None }
        self.conditions.iter().find_map(|test| match test {
            Condition::Content(Content { buffer: Buffer::Http(Http::ResponseBody), file_instance: 1.., side, .. })
                if *side != Some(true) && self.group_direction(false) => Some(Http::Upload),
            Condition::Content(Content { buffer: Buffer::Http(field), .. }) |
            Condition::BufferSize(field, ..) | Condition::HttpAbsent(field) |
            Condition::Dataset(Buffer::Http(field), _) | Condition::Entropy(Buffer::Http(field), _)
                if matches!(field, Http::RequestBody | Http::Upload) => Some(*field),
            _ => None,
        })
    }

    pub(crate) fn h2_file_properties(&self) -> bool {
        self.conditions.iter().any(|test| matches!(test, Condition::FileSize(..) | Condition::FileHash(_)))
    }

    pub(crate) fn h2_pattern(&self, tx: &crate::http2::Transaction, dir: usize) -> Option<bool> {
        let side = &tx.sides[dir];
        self.conditions.iter().find_map(|test| {
            let Condition::Content(c) = test else { return None };
            if c.negative || c.or_absent || c.bytes.is_empty() || c.pattern.is_some() { return None }
            match c.buffer {
                Buffer::Http(field) => Some(side.matches(field, dir, tx.stream, |data| c.matches(data))),
                Buffer::Dns(field) => Some(side.dns.as_ref().is_some_and(|msg|
                    field.matches(msg, |data| c.matches(data)))),
                _ => None,
            }
        })
    }

    pub(super) fn validate_h2_hook(&self, vars: &BTreeMap<String, String>, global: bool,
                                   reverse: bool, index: usize) -> Result<()> {
        let name = if self.header.doh2 { "doh2" } else { "http2" };
        let enabled = vars.get(&format!("app-layer.protocols.{name}.enabled")).map(String::as_str);
        ensure!(!matches!(enabled, Some("no" | "false" | "detection-only")),
            "protocol \"{name}\" does not support hook when its parser is disabled");
        let end = if global { 1 } else { 4 };
        for test in &self.conditions {
            let Some(reg) = Registration::condition(test, end) else { continue };
            if global {
                if let Some((app, sub)) = reg.skipped() {
                    bail!("incompatible rule conditions, skipped buffer {}, reasons: app proto {app} sub state {sub}", reg.name)
                }
            }
            // The response body selector binds the response file
            // engine even on a request hook. Its progress diagnostic
            // follows that engine, while file.data uses the hook side.
            if !matches!(reg.lists, Lists::File) && reg.direction.is_some_and(|side| side != reverse) {
                bail!("rule {} mixes keywords with conflicting directions", self.sid)
            }
            if reg.progress != index {
                if reg.direction.unwrap_or(reverse) { bail!("engine progress value doesn't match hook") }
                bail!("engine progress value {} doesn't match hook {index}", reg.progress)
            }
            if reg.name == "file.name" {
                bail!("protocol {} doesn't support file name matching", name.to_ascii_uppercase())
            }
        }
        Ok(())
    }
}
