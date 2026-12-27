//! Rule-specific PCRE modifiers. Keep buffer selection separate from
//! expression compilation so the native adapter never interprets rule syntax.
use super::{Buffer, Content};
use anyhow::{bail, ensure, Result};
use std::collections::BTreeMap;
use suricata_pcre::{Limits, Regex};

const FLAGS: &str = "AEGimsx";

// DetectPcreHasUpperCase checks the source before compilation. An
// escaped pair is ignored. For a hex escape it skips the two digits
// before resuming the check for the escaped character.
fn uppercase_host(expr: &str) -> bool {
    let mut escaped = false;
    let mut digits = 0;
    for byte in expr.bytes() {
        if digits != 0 {
            digits -= 1;
        } else if escaped {
            if byte == b'x' { digits = 2; }
            else { escaped = false; }
        } else if byte == b'\\' {
            escaped = true;
        } else if byte.is_ascii_uppercase() {
            return true;
        }
    }
    false
}

pub(super) fn compile(expr: &str, flags: &str, captures: bool, vars: &BTreeMap<String, String>) -> Result<Regex> {
    if flags.contains('W') {
        if flags.contains('i') {
            let message = r#"Warning: detect-pcre: http host pcre("W") specified along with "i(caseless)" modifier.  Since the hostname buffer we match against is actually lowercase, having a nocase is redundant."#;
            eprintln!("{message}");
            super::log_load(vars, message)?;
        } else if uppercase_host(expr) {
            return Err(super::content::invalid("detect-pcre", r#"pcre host("W") specified has an uppercase char.  Since the hostname buffer we match against is actually lowercase, please specify an all lowercase based pcre."#))
        }
    }
    let mut limits = Limits::default();
    if flags.contains('O') {
        let value = |name: &str, default: u32| -> Result<u32> {
            match vars.get(name).map(String::as_str) {
                None => Ok(default),
                Some("-1") => Ok(u32::MAX),
                Some(n) => Ok(n.parse()?),
            }
        };
        limits.steps = value("pcre.match-limit", limits.steps)?;
        limits.depth = value("pcre.match-limit-recursion", limits.depth)?;
    }
    let options = flags.chars().filter(|&c| FLAGS.contains(c)).collect::<String>();
    Ok(Regex::compile(expr, &options, captures, limits)?)
}

#[derive(Debug)]
pub(super) struct Conflict(&'static str);

impl std::fmt::Display for Conflict {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "Expression seen with a sticky buffer still set; either (1) reset sticky buffer with pkt_data or (2) use a sticky buffer providing \"{}\".", self.0)
    }
}

impl std::error::Error for Conflict {}

pub(super) fn buffer(current: Buffer, flags: &str) -> Result<(Buffer, bool)> {
    use crate::http::Buffer::*;
    let mut selected = None;
    for flag in flags.chars() {
        if FLAGS.contains(flag) || matches!(flag, 'R' | 'O' | 'B') { continue }
        let (field, name) = match flag {
            'M' => (Method, "http request method"),
            'H' => (Headers, "http headers"),
            'D' => (RawHeaders, "raw http headers"),
            'C' => (Cookie, "http cookie header"),
            'P' => (RequestBody, "http request body"),
            'Q' => (ResponseBody, "data from tracked files"),
            'V' => (UserAgent, "http user agent"),
            'S' => (Status, "http response status code"),
            'Y' => (StatusMessage, "http response status message"),
            'U' => (Uri, "http uri"),
            'I' => (RawUri, "raw http uri"),
            'W' => (Host, "http host"),
            'Z' => (HostRaw, "raw http host"),
            _ => bail!("unsupported regex flag {flag}"),
        };
        ensure!(!flags.contains('B') && selected.is_none(), "conflicting PCRE buffer modifiers");
        match current {
            Buffer::Payload => {}
            Buffer::Http(active) if active == field => {}
            _ => return Err(Conflict(name).into()),
        }
        selected = Some(field);
    }
    Ok(match selected {
        Some(field) => (Buffer::Http(field), true),
        None => (current, false),
    })
}

pub(super) fn cluster(c: &Content) -> bool {
    c.pattern.as_ref().is_some_and(|r| r.has_unicode_cluster())
}
