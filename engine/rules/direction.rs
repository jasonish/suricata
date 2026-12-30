//! The direction prefix accepted by selected buffer and file keywords.
use super::{content::invalid, Condition};
use anyhow::Result;

pub(super) fn selector(name: &str) -> bool {
    matches!(name, "file.data" | "file_data" | "file.name" | "file.magic" |
        "http.connection" | "http.content_len" | "http.content_type" |
        "tls.cert_serial" | "tls_cert_serial")
}

/// A paired signature can select a different side for each buffer. A
/// regular signature must inspect all its buffers in one direction.
pub(super) fn setup<'a>(value: &'a str, only: bool, paired: bool,
        bound: &mut Option<bool>, conditions: &mut Vec<Condition>) -> Result<(Option<bool>, &'a str)> {
    let (name, tail) = value.split_once(',').map_or((value, None), |(n, t)| (n, Some(t)));
    let reverse = match name.trim() {
        "to_server" if !only || tail.is_none() => false,
        "to_client" if !only || tail.is_none() => true,
        _ if !only => return Ok((None, value)),
        _ => return Err(invalid("detect-parse", "unknown option: only accepts to_server or to_client")),
    };
    if !paired {
        if bound.is_some_and(|previous| previous != reverse) {
            return Err(invalid("detect-parse", "contradictory directions"))
        }
        if bound.is_none() {
            *bound = Some(reverse);
            conditions.push(Condition::Reverse(reverse));
        }
    }
    Ok((Some(reverse), tail.unwrap_or_default().trim_start()))
}

pub(super) fn validate_http(rule: &super::Rule, bound: Option<bool>, flow_seen: bool) -> Result<()> {
    use super::{Buffer, Content};
    use crate::http::Buffer as Http;
    let mut response = false;
    for condition in &rule.conditions {
        let field = match condition {
            // file.data can inspect either side. Only the HTTP response
            // selector itself forces the response direction.
            Condition::Content(Content { buffer: Buffer::Http(Http::ResponseBody | Http::Upload),
                file_instance, .. }) if *file_instance != 0 => continue,
            Condition::Content(Content { buffer: Buffer::Http(field), .. }) |
            Condition::BufferSize(field, ..) |
            Condition::Dataset(Buffer::Http(field), _) | Condition::Entropy(Buffer::Http(field), _) => field,
            _ => continue,
        };
        if matches!(field, Http::Message(_)) { continue }
        if *field == Http::ResponseBody {
            response = true;
            if flow_seen { continue }
        }
        if !rule.header.paired && bound.zip(field.direction()).is_some_and(|(a, b)| a != b) {
            return Err(invalid("detect-parse", "contradictory directions"))
        }
    }
    // The raw-header direction check is attached to the original
    // inspection list. A transformed view has its own list.
    if bound.is_none() && !response && rule.conditions.iter().any(|c|
            matches!(c.inspection(), Some((Buffer::Http(Http::RawHeaders), t)) if t.is_empty())) {
        return Err(invalid("detect-http-raw-header", "http_raw_header signature without a flow direction. Use flow:to_server for inspecting request headers or flow:to_client for inspecting response headers."))
    }
    Ok(())
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Pattern {
    Other,
    Body,
    Magic,
    Response,
}

pub(super) fn paired_pattern(rule: &super::Rule) -> Pattern {
    use super::{Buffer, prefilter};
    use crate::http::Buffer as Http;
    let Some(c) = prefilter::pattern(rule) else { return Pattern::Other };
    if c.side == Some(true) || matches!(c.buffer, Buffer::Http(field) if field.direction() == Some(true)) {
        // A shared file list can select the rule on either side when
        // the same pattern is present on the request.
        if !rule.conditions.iter().any(|test| matches!(test,
                Condition::Content(other) if other.side == Some(false) && c.file_buffer().is_some() &&
                    other.file_buffer() == c.file_buffer() && other.bytes == c.bytes &&
                    other.transforms == c.transforms)) {
            return Pattern::Response
        }
    }
    match c.buffer {
        Buffer::Http(Http::RequestBody | Http::Upload | Http::ResponseBody) => Pattern::Body,
        Buffer::FileMagic => Pattern::Magic,
        _ => Pattern::Other,
    }
}

pub(super) fn paired_http(rule: &mut super::Rule) -> Result<()> {
    use super::{Buffer, Content};
    use crate::http::Buffer as Http;
    let mut file_side = None;
    let mut streaming = false;
    let mut fast_response = false;
    for condition in &mut rule.conditions {
        match condition {
            // All filesize tests share the single file inspection list.
            Condition::FileSize(dir, _) => *dir = *file_side.get_or_insert(*dir),
            // http.response_body aliases the bidirectional file.data
            // list. Only an explicit direction disambiguates this list.
            Condition::Content(Content { buffer: Buffer::Http(Http::ResponseBody), side: None, .. }) |
            Condition::BufferSize(Http::ResponseBody, ..) => {
                return Err(invalid("detect-parse", format!("rule {} means to use both directions, cannot have keywords ambiguous about directions", rule.sid)))
            }
            Condition::Content(Content { buffer: Buffer::Http(field), fast_pattern, .. }) => {
                streaming |= matches!(field, Http::RequestBody | Http::Upload);
                fast_response |= *fast_pattern && field.direction() == Some(true) && *field != Http::ResponseBody;
            }
            Condition::BufferSize(Http::RequestBody | Http::Upload, ..) => streaming = true,
            _ => (),
        }
    }
    if streaming && fast_response {
        return Err(invalid("detect-fast-pattern", format!("fast_pattern cannot be used on to_client keyword for transactional rule with a streaming buffer to server {}", rule.sid)))
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paired_request_stream_and_response_pattern() {
        let parse = |opts: &str| super::super::Rule::parse(&format!(
            "alert http any any => any any ({opts} sid:1;)"));
        let method = r#"http.method; content:"POST";"#;
        let status = r#"http.stat_code; content:"200";"#;
        let body = r#"file.data:to_server; content:"value";"#;
        assert!(parse(&format!("{body} {status}")).is_ok());
        assert!(parse(&format!("{body} {status} fast_pattern;")).is_err());
        assert!(parse(&format!("{status} fast_pattern; {body}")).is_err());
        assert!(parse(&format!("{body} {status} prefilter;")).is_err());
        assert!(parse(&format!("{method} {status} http.response_body; bsize:5;")).is_err());
        assert!(parse(&format!("{method} {status} file.data:to_client; bsize:5;")).is_ok());
        assert!(parse("filesize:to_server,5; filesize:to_client,6;").is_err());
        let rule = parse(&format!(r#"content:"stream"; {method} {status}"#)).unwrap();
        assert!(rule.transaction_payload() && rule.payload_prefilter());
        let rule = parse(&format!(r#"content:"stream"; {method} {status} fast_pattern;"#)).unwrap();
        assert!(rule.response_pattern() && !rule.payload_prefilter());
    }

    #[test]
    fn setup01() {
        let (mut bound, mut conditions) = (None, Vec::new());
        assert_eq!(setup("to_client", true, false, &mut bound, &mut conditions).unwrap(), (Some(true), ""));
        assert!(matches!(conditions.as_slice(), [Condition::Reverse(true)]));
    }

    #[test]
    fn setup02() {
        let (mut bound, mut conditions) = (None, Vec::new());
        setup("to_server", true, false, &mut bound, &mut conditions).unwrap();
        assert!(setup("to_client", true, false, &mut bound, &mut conditions).is_err());
        assert_eq!(bound, Some(false));
    }

    #[test]
    fn setup03() {
        let (mut bound, mut conditions) = (None, Vec::new());
        for text in ["to_client , something", "to_client,something"] {
            assert_eq!(setup(text, false, false, &mut bound, &mut conditions).unwrap(), (Some(true), "something"));
        }
        assert_eq!(conditions.len(), 1);
    }

    #[test]
    fn setup04() {
        let (mut bound, mut conditions) = (None, Vec::new());
        let text = "to_client_toto";
        assert!(setup(text, true, false, &mut bound, &mut conditions).is_err());
        assert_eq!(setup(text, false, false, &mut bound, &mut conditions).unwrap(), (None, text));
        assert!(setup("to_client,something", true, false, &mut bound, &mut conditions).is_err());
        assert!(conditions.is_empty());
    }
}
