//! Content parsing and modifier validation shared by rule buffers.
use super::{Buffer, Condition};
use anyhow::{ensure, Result};

#[cfg(test)]
mod legacy;

/// These diagnostics identify invalid signatures. An unimplemented
/// feature must still stop loading instead of silently losing a rule.
#[derive(Debug)]
pub(super) struct Invalid {
    pub module: &'static str,
    message: String,
}

impl std::fmt::Display for Invalid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(&self.message) }
}

impl std::error::Error for Invalid {}

pub(super) fn invalid(module: &'static str, message: impl Into<String>) -> anyhow::Error {
    Invalid { module, message: message.into() }.into()
}

pub(super) fn parse(option: &str) -> Result<Vec<u8>> {
    let value = option.strip_prefix('!').unwrap_or(option).trim_start();
    if !value.starts_with('"') {
        return Err(invalid("detect-parse", "invalid formatting to content keyword: value must be double quoted 'content'"))
    }
    if value.len() < 2 || !value.ends_with('"') {
        return Err(invalid("detect-parse", format!("bad option value formatting (possible missing semicolon) for keyword content: '{option}'")))
    }
    decode(&value[1..value.len() - 1])
}

fn decode(text: &str) -> Result<Vec<u8>> {
    if text.is_empty() { return Err(invalid("detect-content", "invalid pattern")) }
    // Decode into a private copy, as DetectContentDataParse does. The
    // reference shortens this buffer only after a byte or escape was
    // converted, including when a block consists entirely of separators.
    let mut pattern = text.as_bytes().to_vec();
    let mut len = 0;
    let mut hex = false;
    let mut escape = false;
    let mut high = None;
    let mut converted = false;
    for byte in text.bytes() {
        let value = match byte {
            b'|' => {
                if high.is_some() {
                    return Err(invalid("detect-content", format!("Incomplete hex code in content - {text}. Invalidating signature.")))
                }
                hex = !hex;
                continue;
            }
            b'\\' if !escape => {
                escape = true;
                continue;
            }
            b' ' | b',' if hex => continue,
            b if hex => {
                let Some(digit) = char::from(b).to_digit(16) else {
                    return Err(invalid("detect-content", format!("Invalid hex code in content - {text}, hex {}. Invalidating signature.", char::from(b))))
                };
                let digit = digit as u8;
                let Some(prefix) = high.take() else {
                    high = Some(digit << 4);
                    continue;
                };
                converted = true;
                prefix | digit
            }
            b if escape => {
                if !matches!(b, b':' | b';' | b'\\' | b'"') {
                    return Err(invalid("detect-content", "'\\' has to be escaped"))
                }
                escape = false;
                converted = true;
                b
            }
            b'"' => return Err(invalid("detect-content", "Invalid unescaped double quote within content section.")),
            b => b,
        };
        pattern[len] = value;
        len += 1;
    }
    if hex {
        return Err(invalid("detect-content", format!("Invalid hex code assembly in content - {text}.  Invalidating signature.")))
    }
    if converted { pattern.truncate(len); }
    Ok(pattern)
}

pub(super) fn fast_pattern(c: &mut super::Content, arg: &str, prefilter: bool) -> Result<()> {
    use anyhow::{ensure, Context};
    let bounded = c.offset_set || c.depth.is_some() || c.start || c.modifiers.as_ref().is_some_and(|m|
        m.distance.is_some() || m.within.is_some() || !m.variables.is_empty());
    ensure!(!c.negative || !bounded, "negated fast_pattern cannot be bounded");
    // The legacy parser accepts an initial "only" or a decimal pair
    // anchored at the end. An empty slice still needs a full scalar test.
    if arg.starts_with("only") {
        ensure!(!c.negative && !bounded, "fast_pattern:only requires positive unrestricted content");
        c.only = true;
    } else if !arg.is_empty() {
        let (prefix, len) = arg.rsplit_once(',').context("expected fast_pattern:only or offset,length")?;
        let offset = prefix.trim_end().rsplit(|c: char| !c.is_ascii_digit()).next().unwrap().parse::<u16>()?;
        ensure!(len.trim().bytes().all(|b| b.is_ascii_digit()), "invalid fast_pattern length");
        let len = len.trim().parse::<u16>()?;
        ensure!(offset.checked_add(len).is_some_and(|end| usize::from(end) <= c.bytes.len()),
            "invalid fast_pattern slice");
        c.fast_slice = Some((offset, len));
    }
    c.fast_pattern = true;
    c.explicit_prefilter = prefilter;
    Ok(())
}

// Absolute content bounds consume the entire unsigned scalar. The
// reference parser for relative bounds uses the signed numeric prefix,
// including a leading zero for octal and 0x for hexadecimal.
fn numeric_bound(value: &str, relative: bool) -> Option<i64> {
    if !relative {
        return crate::config::integer(value).filter(|&n| u16::try_from(n).is_ok())
    }
    let digits = value.strip_prefix(['+', '-']).unwrap_or(value);
    let skip = value.len() - digits.len();
    let len = if (digits.starts_with("0x") || digits.starts_with("0X")) &&
            digits.as_bytes().get(2).is_some_and(u8::is_ascii_hexdigit) {
        2 + digits[2..].bytes().take_while(u8::is_ascii_hexdigit).count()
    } else if digits.starts_with('0') {
        digits.bytes().take_while(|b| matches!(b, b'0'..=b'7')).count()
    } else {
        digits.bytes().take_while(u8::is_ascii_digit).count()
    };
    crate::config::integer(&value[..skip + len]).filter(|n| n.unsigned_abs() <= 1_048_576)
}

pub(super) fn bound(conditions: &mut [Condition], key: &str, value: &str, names: &[String]) -> Result<()> {
    let module = match key {
        "depth" => "detect-depth", "offset" => "detect-offset",
        "distance" => "detect-distance", "within" => "detect-within",
        _ => unreachable!(),
    };
    let Some(c) = super::last_literal(conditions) else {
        return Err(invalid(module, format!("{key} needs preceding content, uricontent option, http_client_body, http_server_body, http_header option, http_raw_header option, http_method option, http_cookie, http_raw_uri, http_stat_msg, http_stat_code, http_user_agent, http_host, http_raw_host or file_data/dce_stub_data sticky buffer options.")))
    };
    let has = |name: &str| c.modifiers.as_ref().is_some_and(|m| m.variables.iter().any(|(k, _)| k == name));
    let offset = c.offset_set || has("offset");
    let depth = c.depth.is_some() || has("depth");
    let within = c.modifiers.as_ref().is_some_and(|m| m.within.is_some()) || has("within");
    let distance = c.modifiers.as_ref().is_some_and(|m| m.distance.is_some()) || has("distance");
    let duplicate = match key { "offset" => offset, "depth" => depth, "within" => within, _ => distance };
    if duplicate {
        return Err(invalid(module, format!("can't use multiple {key}s for the same content.")))
    }
    let relative = matches!(key, "within" | "distance");
    if (relative && (offset || depth)) || (!relative && (within || distance)) {
        return Err(invalid(module, "can't use a relative keyword like within/distance with a absolute relative keyword like depth/offset for the same content."))
    }
    if c.fast_pattern && c.negative {
        return Err(invalid(module, "can't have a relative negated keyword set along with 'fast_pattern'."))
    }
    if c.only {
        return Err(invalid(module, "can't have a relative keyword set along with 'fast_pattern:only;'."))
    }
    if !value.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) {
        let Some(n) = numeric_bound(value, relative) else {
            let end = if relative { "" } else { "." };
            return Err(invalid(module, format!("invalid value for {key}: {value}{end}")))
        };
        if key == "within" && n < c.bytes.len() as i64 {
            return Err(invalid(module, format!("within argument \"{n}\" is less than the content length \"{}\" which is invalid, since this will never match.  Invalidating signature", c.bytes.len())))
        }
        match key {
            "distance" => c.modifiers.get_or_insert_with(Default::default).distance = Some(n as isize),
            "within" => c.modifiers.get_or_insert_with(Default::default).within = Some(n as usize),
            "offset" => {
                c.offset_set = true;
                c.offset = n as usize;
            }
            "depth" => {
                if n < c.bytes.len() as i64 {
                    return Err(invalid(module, format!("depth:{n} smaller than content of len {}.", c.bytes.len())))
                }
                c.depth = Some(n as usize);
            }
            _ => unreachable!(),
        }
        return Ok(())
    }
    if !names.iter().any(|s| s == value) {
        return Err(invalid(module, format!("unknown byte_ keyword var seen in {key} - {value}.")))
    }
    c.modifiers.get_or_insert_with(Default::default).set(key, value, names)
}

pub(super) fn fingerprints(conditions: &mut [Condition], direction: Option<bool>, paired: bool) -> Result<()> {
    let mut side = direction;
    for condition in conditions {
        let Condition::Content(c) = condition else { continue };
        let (server, hash) = match c.buffer {
            Buffer::Ssh(crate::ssh::Buffer::Hash(_)) | Buffer::Quic(crate::quic::Field::Cyu(true)) => {
                fingerprint_hex(c)?;
                continue
            }
            Buffer::Tls(crate::tls::Buffer::Ja3(server, hash)) |
            Buffer::Quic(crate::quic::Field::Ja3(server, hash)) => (server, hash),
            Buffer::Tls(crate::tls::Buffer::Ja4) | Buffer::Quic(crate::quic::Field::Ja4) => (false, false),
            Buffer::Tls(buffer) => {
                if !paired {
                    if let Some(dir) = buffer.direction() {
                        ensure!(side.is_none_or(|s| s == dir), "incompatible TLS direction");
                        side = Some(dir);
                    }
                }
                continue
            }
            _ => continue,
        };
        if !paired {
            ensure!(side.is_none_or(|s| s == server), "incompatible fingerprint direction");
            side = Some(server);
        }
        if hash { fingerprint_hex(c)?; }
    }
    Ok(())
}

fn fingerprint_hex(c: &mut super::Content) -> Result<()> {
    if !c.transforms.is_empty() || c.pattern.is_some() || c.literal_pcre || c.bytes.is_empty() { return Ok(()) }
    if c.bytes.len() != 32 {
        return Err(invalid("detect-engine", "Invalid length for md5-like keyword (should be 32 characters long). This rule will therefore never match."));
    }
    if !c.bytes.iter().all(u8::is_ascii_hexdigit) {
        return Err(invalid("detect-engine", "Invalid md5-like string (should be string of hexadecimal characters).This rule will therefore never match."));
    }
    c.bytes.make_ascii_lowercase();
    Ok(())
}

// Match the certificate buffers as emitted by the TLS parser. The serial
// validator examines the first literal, while each fingerprint is a full
// colon-separated digest. PCRE and byte tests are not literals.
pub(super) fn certificate(conditions: &mut [Condition]) -> Result<()> {
    let mut seen_serial = false;
    for condition in conditions {
        let Condition::Content(c) = condition else { continue };
        if !c.transforms.is_empty() || c.pattern.is_some() || c.literal_pcre || c.bytes.is_empty() { continue }
        match c.buffer {
            Buffer::Tls(crate::tls::Buffer::Serial) => {
                if !seen_serial && c.bytes.len() > 2 && !c.bytes.contains(&b':') {
                    return Err(invalid("detect-tls-cert-serial", "No colon delimiters ':' detected in content after tls.cert_serial. This rule will therefore never match."))
                }
                seen_serial = true;
                c.bytes.make_ascii_uppercase();
            }
            Buffer::Tls(crate::tls::Buffer::Fingerprint) => {
                if c.bytes.len() != 59 {
                    return Err(invalid("detect-tls-cert-fingerprint", "Invalid length of the specified fingerprint. This rule will therefore never match."))
                }
                if !c.bytes.contains(&b':') {
                    return Err(invalid("detect-tls-cert-fingerprint", "No colon delimiters ':' detected in content after tls.cert_fingerprint. This rule will therefore never match."))
                }
                c.bytes.make_ascii_lowercase();
            }
            _ => (),
        }
    }
    Ok(())
}

pub(super) fn validate_host(conditions: &[Condition], sid: u32) -> Result<()> {
    for condition in conditions {
        let Condition::Content(c) = condition else { continue };
        if !matches!(c.buffer, Buffer::Http(crate::http::Buffer::Host)) ||
                !c.transforms.is_empty() || c.pattern.is_some() { continue }
        if c.nocase {
            return Err(invalid("detect-http-host", format!("rule {sid}: http.host keyword specified along with \"nocase\". The hostname buffer is normalized to lowercase, specifying nocase is redundant.")))
        }
        if c.bytes.iter().any(u8::is_ascii_uppercase) {
            return Err(invalid("detect-http-host", format!("rule {sid}: A pattern with uppercase characters detected for http.host. The hostname buffer is normalized to lowercase, please specify a lowercase pattern.")))
        }
    }
    Ok(())
}
