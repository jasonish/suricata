//! HTTP detection state from src/detect-engine-state.c. Rust keeps
//! per-transaction and per-file decisions instead of C state chunks.
use super::{inspect, Request, Response, State};

const UPLOAD: &[u8] = b"POST /upload.cgi HTTP/1.1\r\nHost: www.server.lan\r\nContent-Type: multipart/form-data; boundary=---------------------------277531038314945\r\nContent-Length: 215\r\n\r\n-----------------------------277531038314945\r\nContent-Disposition: form-data; name=\"uploadfile_0\"; filename=\"somepicture1.jpg\"\r\nContent-Type: image/jpeg\r\n\r\nfilecontent\r\n-----------------------------277531038314945--";

#[test]
fn empty_detection_state() {
    let state = inspect(&[], &[], &[]);
    assert!(state.matched.is_empty());
    assert!(state.part_sids.is_empty());
    assert!(state.scope_matches.is_empty());
    assert!(state.parts.is_empty());
    eprintln!("HTTP state {} bytes, transaction key {} bytes",
        std::mem::size_of::<State>(), std::mem::size_of::<(usize, u32, u32)>());
}

#[test]
fn signature_storage_and_retirement() {
    // The original appends internal IDs 0, 11, ... 166 twice across
    // a state reset. Use positive SIDs for rules loaded from text.
    let ids = [0, 11, 22, 33, 44, 55, 66, 77, 88, 99, 100, 111, 122, 133, 144, 155, 166]
        .map(|n| n + 1);
    let rules = ids.map(|id| format!(
        r#"alert http any any -> any any (flow:to_server; http.method; content:"POST"; filestore; sid:{id};)"#));
    let refs = rules.each_ref().map(String::as_str);
    let req = (Request, UPLOAD, &[(1, true)][..]);
    let first = inspect(&refs, &[req], &[]);
    assert_eq!(first.part_rules(0, 0), Some(ids.as_slice()));
    let next = inspect(&refs, &[
        req,
        (Response, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", &[(1, false)]),
        req,
    ], &[]);
    assert!(next.part_rules(0, 0).is_none());
    assert_eq!(next.part_rules(1, 0), Some(ids.as_slice()));
}

#[test]
fn independent_signature_flags() {
    let state = inspect(&[
        r#"alert http any any -> any any (http.method; content:"POST"; sid:11;)"#,
        r#"alert http any any -> any any (http.method; content:"POST"; filestore; sid:22;)"#,
    ], &[(Request, UPLOAD, &[(11, true), (22, true)])], &[]);
    assert_eq!(state.part_rules(0, 0), Some([22].as_slice()));
}

#[test]
fn signature_01() {
    let state = inspect(&[
        r#"alert tcp any any -> any any (content:"POST"; http_method; content:"dummy"; http_cookie; sid:1; rev:1;)"#,
    ], &[
        (Request, b"POST / HTTP/1.0\r\n", &[(1, false)]),
        (Request, b"User-Agent: Mozilla/1.0\r\n", &[(1, false)]),
        (Request, b"Cookie: dummy\r\nContent-Length: 10\r\n\r\n", &[(1, true)]),
        (Request, b"Http Body!", &[(1, false)]),
    ], &[]);
    assert_eq!(state.parser.count(), 1);
}

#[test]
fn signature_02() {
    let state = inspect(&[
        r#"alert tcp any any -> any any (flow:to_server; content:"POST"; http_method; content:"/"; http_uri; content:"Mozilla"; http_header; content:"dummy"; http_cookie; content:"body"; nocase; http_client_body; sid:1; rev:1;)"#,
        r#"alert tcp any any -> any any (flow:to_server; content:"GET"; http_method; content:"Firefox"; http_header; content:"dummy2"; http_cookie; sid:2; rev:1;)"#,
    ], &[
        (Request, b"POST / HTTP/1.1\r\n", &[(1, false)]),
        (Request, b"User-Agent: Mozilla/1.0\r\nContent-Length: 10\r\n", &[(1, false)]),
        (Request, b"Cookie: dummy\r\n\r\n", &[(1, false)]),
        (Request, b"Http Body!", &[(1, true)]),
        (Request, b"GET /?var=val HTTP/1.1\r\n", &[(1, false)]),
        (Request, b"User-Agent: Firefox/1.0\r\n", &[(1, false), (2, false)]),
        (Request, b"Cookie: dummy2\r\nContent-Length: 10\r\n\r\nHttp Body!", &[(2, true)]),
    ], &[]);
    assert_eq!(state.parser.count(), 2);
}

#[test]
fn signature_03() {
    let state = inspect(&[
        r#"alert http any any -> any any (flow:to_server; content:"POST"; http_method; content:"upload.cgi"; http_uri; filestore; sid:1; rev:1;)"#,
    ], &[
        (Request, UPLOAD, &[(1, true)]),
    ], &[]);
    assert_eq!(state.part_rules(0, 0).unwrap_or_default(), &[1]);
    assert!(state.store_rules(0, true).is_none_or(<[_]>::is_empty));
}

#[test]
fn signature_04() {
    let state = inspect(&[
        r#"alert http any any -> any any (content:"GET"; http_method; content:"upload.cgi"; http_uri; filestore; sid:1; rev:1;)"#,
    ], &[
        (Request, UPLOAD, &[(1, false)]),
    ], &[]);
    assert!(state.part_rules(0, 0).unwrap_or_default().is_empty());
    assert!(state.store_rules(0, true).is_none_or(<[_]>::is_empty));
}

#[test]
fn signature_05() {
    let state = inspect(&[
        r#"alert http any any -> any any (content:"GET"; http_method; content:"upload.cgi"; http_uri; filename:"nomatch"; sid:1; rev:1;)"#,
    ], &[
        (Request, UPLOAD, &[(1, false)]),
    ], &[]);
    assert!(state.part_rules(0, 0).unwrap_or_default().is_empty());
    assert!(state.store_rules(0, true).is_none_or(<[_]>::is_empty));
}

#[test]
fn signature_06() {
    let state = inspect(&[
        r#"alert http any any -> any any (content:"POST"; http_method; content:"upload.cgi"; http_uri; filename:"nomatch"; filestore; sid:1; rev:1;)"#,
    ], &[
        (Request, UPLOAD, &[(1, false)]),
    ], &[]);
    assert!(state.part_rules(0, 0).unwrap_or_default().is_empty());
    assert!(state.store_rules(0, true).is_none_or(<[_]>::is_empty));
}

#[test]
fn signature_07() {
    let state = inspect(&[
        r#"alert http any any -> any any (content:"GET"; http_method; content:"upload.cgi"; http_uri; filestore; sid:1; rev:1;)"#,
    ], &[
        (Request, b"POST /upload.cgi HTTP/1.1\r\nHost: www.server.lan\r\nContent-Type: multipart/form-data; boundary=---------------------------277531038314945\r\nContent-Length: 215\r\n\r\n-----------------------------277531038314945\r\nContent-Disposition: form-data; name=\"uploadfile_0\"; filename=\"somepicture1.jpg\"\r\nContent-Type: image/jpeg\r\n\r\n", &[(1, false)]),
        (Request, b"filecontent\r\n-----------------------------277531038314945--", &[(1, false)]),
    ], &[]);
    assert!(state.part_rules(0, 0).unwrap_or_default().is_empty());
    assert!(state.store_rules(0, true).is_none_or(<[_]>::is_empty));
}

#[test]
fn signature_08() {
    let state = inspect(&[
        r#"alert http any any -> any any (content:"POST"; http_method; content:"upload.cgi"; http_uri; filename:"BBBBpicture"; filestore; sid:1; rev:1;)"#,
    ], &[
        (Request, b"POST /upload.cgi HTTP/1.1\r\nHost: www.server.lan\r\nContent-Type: multipart/form-data; boundary=---------------------------277531038314945\r\nContent-Length: 440\r\n\r\n-----------------------------277531038314945\r\nContent-Disposition: form-data; name=\"uploadfile_0\"; filename=\"AAAApicture1.jpg\"\r\nContent-Type: image/jpeg\r\n\r\n", &[(1, false)]),
        (Request, b"file", &[(1, false)]),
        (Request, b"content\r\n-----------------------------277531038314945\r\n", &[(1, false)]),
        (Request, b"Content-Disposition: form-data; name=\"uploadfile_1\"; filename=\"BBBBpicture2.jpg\"\r\nContent-Type: image/jpeg\r\n\r\nfilecontent2\r\n-----------------------------277531038314945--", &[(1, true)]),
    ], &[]);
    assert!(state.part_rules(0, 0).unwrap_or_default().is_empty());
    assert_eq!(state.part_rules(0, 1).unwrap_or_default(), &[1]);
    assert!(state.store_rules(0, true).is_none_or(<[_]>::is_empty));
}

#[test]
fn signature_09() {
    let state = inspect(&[
        r#"alert http any any -> any any (content:"POST"; http_method; content:"upload.cgi"; http_uri; filename:"somepicture"; filestore; sid:1; rev:1;)"#,
    ], &[
        (Request, b"POST /upload.cgi HTTP/1.1\r\nHost: www.server.lan\r\nContent-Type: multipart/form-data; boundary=---------------------------277531038314945\r\nContent-Length: 440\r\n\r\n-----------------------------277531038314945\r\nContent-Disposition: form-data; name=\"uploadfile_0\"; filename=\"somepicture1.jpg\"\r\nContent-Type: image/jpeg\r\n\r\n", &[(1, true)]),
        (Request, b"file", &[(1, false)]),
        (Request, b"content\r\n-----------------------------277531038314945\r\n", &[(1, false)]),
        (Request, b"Content-Disposition: form-data; name=\"uploadfile_1\"; filename=\"somepicture2.jpg\"\r\nContent-Type: image/jpeg\r\n\r\nfilecontent2\r\n-----------------------------277531038314945--", &[(1, true)]),
    ], &[]);
    assert_eq!(state.part_rules(0, 0).unwrap_or_default(), &[1]);
    assert_eq!(state.part_rules(0, 1).unwrap_or_default(), &[1]);
    assert!(state.store_rules(0, true).is_none_or(<[_]>::is_empty));
}

#[test]
fn signature_10() {
    let state = inspect(&[
        r#"alert http any any -> any any (filename:"somepicture"; filestore; sid:1; rev:1;)"#,
    ], &[
        (Request, b"POST /upload.cgi HTTP/1.1\r\nHost: www.server.lan\r\nContent-Type: multipart/form-data; boundary=---------------------------277531038314945\r\nContent-Length: 440\r\n\r\n-----------------------------277531038314945\r\nContent-Disposition: form-data; name=\"uploadfile_0\"; filename=\"somepicture1.jpg\"\r\nContent-Type: image/jpeg\r\n\r\n", &[(1, true)]),
        (Request, b"file", &[(1, false)]),
        (Request, b"content\r\n-----------------------------277531038314945\r\n", &[(1, false)]),
        (Request, b"Content-Disposition: form-data; name=\"uploadfile_1\"; filename=\"somepicture2.jpg\"\r\nContent-Type: image/jpeg\r\n\r\nfilecontent2\r\n-----------------------------277531038314945--", &[(1, true)]),
    ], &[]);
    assert_eq!(state.part_rules(0, 0).unwrap_or_default(), &[1]);
    assert_eq!(state.part_rules(0, 1).unwrap_or_default(), &[1]);
    assert!(state.store_rules(0, true).is_none_or(<[_]>::is_empty));
}
