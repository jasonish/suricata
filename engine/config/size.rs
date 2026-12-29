//! The core ParseSizeString API and the protocol parsers use different
//! grammars, unit spellings and error handling.
use anyhow::{ensure, Context, Result};
use std::collections::BTreeMap;
use std::sync::LazyLock;

// Mirror util-misc.c. Its separator matches any single character,
// and strtod reads the numeric prefix of that capture.
static SIZE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"(?-u)^\s*([0-9]+(?:[\x00-\x09\x0b-\x7f][0-9]+)?)\s*([a-zA-Z]{2,3})?\s*$").unwrap()
});

/// Bad syntax raises a parser error before the setting's own warning.
/// An unknown unit or an oversized result only raises the latter.
pub(crate) fn diagnose(config: &BTreeMap<String, String>, value: &str) -> Result<()> {
    match SIZE.captures(value) {
        None => super::diagnostic(config, &format!("Error: misc: invalid size argument: '{value}'. Valid input is <number><unit>. Unit can be kb/KiB, mb/MiB or gb/GiB")),
        Some(fields) if fields[1].len() >= 128 =>
            super::diagnostic(config, "Error: misc: pcre2_substring_copy_bynumber failed"),
        _ => Ok(()),
    }
}

fn parse_size(value: &str) -> Result<f64> {
    let fields = SIZE.captures(value).context("invalid size argument")?;
    let digits = &fields[1];
    ensure!(digits.len() < 128, "size argument too long");
    // The single separator in the capture can also be the x in
    // a hexadecimal integer. strtod recognizes that prefix.
    let number = if let Some(hex) = digits.strip_prefix("0x").or_else(|| digits.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16)? as f64
    } else {
        digits.parse::<f64>().or_else(|_| {
            let n = digits.bytes().take_while(u8::is_ascii_digit).count();
            digits[..n].parse()
        })?
    };
    let unit = fields.get(2).map_or("", |m| m.as_str());
    let scale = match unit {
        "" => 1,
        u if u == "KiB" || u.eq_ignore_ascii_case("kb") => 1024,
        u if u == "MiB" || u.eq_ignore_ascii_case("mb") => 1024 * 1024,
        u if u == "GiB" || u.eq_ignore_ascii_case("gb") => 1024 * 1024 * 1024,
        _ => anyhow::bail!("invalid byte size unit"),
    };
    ensure!(number.is_finite(), "numeric value out of range");
    Ok(number * f64::from(scale))
}

pub(crate) fn size_u64(value: &str) -> Result<u64> {
    let bytes = parse_size(value)?;
    ensure!(bytes < u64::MAX as f64, "byte size overflow");
    Ok(bytes as u64)
}

pub(crate) fn byte_size(value: &str) -> Result<usize> {
    let bytes = parse_size(value)?;
    ensure!(bytes < (usize::MAX as f64 + 1.0), "byte size overflow");
    Ok(bytes as usize)
}

pub(crate) fn size_u8(value: &str) -> Result<u8> {
    let bytes = parse_size(value)?;
    ensure!(bytes <= f64::from(u8::MAX), "byte size overflow");
    Ok(bytes as u8)
}

pub(crate) fn size_u16(value: &str) -> Result<u16> {
    let bytes = parse_size(value)?;
    ensure!(bytes <= f64::from(u16::MAX), "byte size overflow");
    Ok(bytes as u16)
}

pub(crate) fn size_u32(value: &str) -> Result<u32> {
    let bytes = parse_size(value)?;
    ensure!(bytes <= u32::MAX as f64, "byte size overflow");
    Ok(bytes as u32)
}

/// Several legacy parsers assign the parsed size directly to a u32.
/// In particular, an absent POP3 depth leaves the stream default intact.
pub(crate) fn parser_depth(config: &BTreeMap<String, String>, name: &str) -> Result<Option<usize>> {
    let key = format!("app-layer.protocols.{name}.stream-depth");
    let Some(value) = config.get(&key) else { return Ok(None) };
    if let Ok(n) = crate::conf::get_memval(value) {
        return Ok(Some(n as u32 as usize))
    }
    crate::rules::log_load(config, &format!("Error: {name}: Invalid depth value"))?;
    Ok(None)
}

/// Parser limits with a checked u32 conversion keep their default on error.
pub(crate) fn protocol_limit(config: &BTreeMap<String, String>, key: &str, default: u32) -> Result<u32> {
    let Some(value) = config.get(&format!("app-layer.protocols.{key}")) else { return Ok(default) };
    let parsed = crate::conf::get_memval(value);
    if let Some(n) = parsed.ok().and_then(|v| v.try_into().ok()) { return Ok(n) }
    let message = match (key, parsed.is_ok()) {
        ("rfb.max-string-length", true) => format!("Warning: rfb: {key} max is {}", u32::MAX),
        ("rfb.max-string-length", false) => format!("Warning: rfb: Invalid value for {key}: {value}"),
        ("websocket.max-payload-size", true) =>
            format!("Error: websocket: Too big value for {key}: max is {}.", u32::MAX),
        _ => {
            let protocol = key.split('.').next().unwrap();
            format!("Error: {protocol}: Invalid value for {key}")
        }
    };
    crate::rules::log_load(config, &message)?;
    Ok(default)
}

#[cfg(test)]
mod tests {
    use super::*;

    // UtilMiscParseSizeStringTest01 exercises each combination of spaces,
    // capitalization, fractional sizes and units.
    #[test]
    fn util_misc_parse_size_string_test01() {
        for (n, input) in [(10.0, "10"), (10.5, "10.5")] {
            for (unit, multiplier) in [("", 1), ("kb", 1024), ("Kb", 1024), ("KB", 1024),
                    ("mb", 1 << 20), ("gb", 1 << 30)] {
                for first in ["", " "] {
                    for sep in ["", " "] {
                        for last in ["", " "] {
                            let s = format!("{first}{input}{sep}{unit}{last}");
                            assert_eq!(parse_size(&s).unwrap(), n * f64::from(multiplier), "{s}");
                        }
                    }
                }
            }
        }
        assert!(parse_size("32eb").is_err());
    }

    #[test]
    fn util_misc_parse_size_string_test02() {
        for invalid in ["10kib", "10Kib", "10mib", "10gib"] {
            assert!(parse_size(invalid).is_err());
        }
        assert_eq!(parse_size("10KiB").unwrap(), 10240.0);
        for (unit, multiplier) in [("KiB", 1024), ("MiB", 1 << 20), ("GiB", 1 << 30)] {
            assert_eq!(parse_size(&format!(" 10.5 {unit} ")).unwrap(), 10.5 * f64::from(multiplier));
        }
    }

    #[test]
    fn size_capture_uses_the_numeric_prefix() {
        assert_eq!(size_u8("0x10").unwrap(), 16);
        assert_eq!(size_u16("0X10kb").unwrap(), 16384);
        assert_eq!(size_u16("1e2").unwrap(), 100);
        assert_eq!(size_u16("1x10").unwrap(), 1);
        assert_eq!(size_u8("255").unwrap(), 255);
        assert!(size_u8("255.01").is_err());
    }

    #[test]
    fn byte_limits_check_range_before_truncation() {
        assert_eq!(size_u32("1.25 MiB").unwrap(), 1310720);
        assert_eq!(size_u32("0.1kb").unwrap(), 102);
        assert_eq!(size_u32("4294967295").unwrap(), u32::MAX);
        for invalid in ["4294967295.1", "4gb", "-2", "10B", "2.", ".5mb", ""] {
            assert!(size_u32(invalid).is_err(), "{invalid}");
        }
        assert!(byte_size("18446744073709551616").is_err());
        assert!(byte_size(&"0".repeat(128)).is_err());
    }

    #[test]
    fn parser_limits_accept_fractional_case_insensitive_units() {
        let config = BTreeMap::from([
            ("app-layer.protocols.imap.stream-depth".into(), "1.5 kib".into()),
            ("app-layer.protocols.nfs.max-read-size".into(), "4GiB".into()),
        ]);
        assert_eq!(protocol_limit(&config, "imap.stream-depth", 0).unwrap(), 1536);
        assert_eq!(protocol_limit(&config, "nfs.max-read-size", 1234).unwrap(), 1234);
        assert_eq!(protocol_limit(&config, "nfs.max-write-size", 99).unwrap(), 99);
    }
}
