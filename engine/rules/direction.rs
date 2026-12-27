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
            Condition::BufferSize(field, ..) | Condition::HttpAbsent(field) |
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
    if rule.http_raw_headers() && bound.is_none() && !response {
        return Err(invalid("detect-http-raw-header", "http_raw_header signature without a flow direction. Use flow:to_server for inspecting request headers or flow:to_client for inspecting response headers."))
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
