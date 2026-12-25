// SPDX-FileCopyrightText: Copyright 2026 Open Information Security Foundation
// SPDX-License-Identifier: GPL-2.0-only

//! Downloading of files.

use std::fs::File;
use std::io::Read;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::OnceLock;
use std::time::Duration;

use ureq::tls::Certificate;
use ureq::tls::RootCerts;
use ureq::tls::TlsConfig;
use ureq::tls::TlsProvider;

use crate::bail;
use crate::error::Error;
use crate::error::Result;

const TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Default)]
pub struct Client {
    user_agent: Option<String>,
    verify_certificates: bool,
    agent: OnceLock<ureq::Agent>,
}

impl Client {
    /// Create a client. No user agent is sent if its None.
    pub fn new(user_agent: Option<String>, verify_certificates: bool) -> Self {
        Self {
            user_agent,
            verify_certificates,
            agent: OnceLock::new(),
        }
    }

    // Created when first used, as loading the certificates takes time.
    fn agent(&self) -> &ureq::Agent {
        self.agent.get_or_init(|| {
            let mut tls = TlsConfig::builder()
                .provider(TlsProvider::Rustls)
                .unversioned_rustls_crypto_provider(Arc::new(rustls_rustcrypto::provider()));
            if self.verify_certificates {
                tls = tls.root_certs(load_root_certs());
            } else {
                crate::debug!("Disabling TLS certificate verification.");
                tls = tls.disable_verification(true);
            }
            crate::debug!("Setting HTTP User-Agent to {:?}", self.user_agent);
            ureq::Agent::config_builder()
                .tls_config(tls.build())
                // An empty user agent is not sent.
                .user_agent(self.user_agent.as_deref().unwrap_or_default())
                .timeout_resolve(Some(TIMEOUT))
                .timeout_connect(Some(TIMEOUT))
                .timeout_recv_response(Some(TIMEOUT))
                .timeout_per_read(Some(TIMEOUT))
                .build()
                .into()
        })
    }

    /// Get a URL, writing the contents to `out`. The `progress` function is
    /// called with the length, if known, and the number of bytes read.
    pub fn get(
        &self, url: &str, header: Option<&str>, out: &mut dyn Write,
        progress: &mut dyn FnMut(Option<u64>, u64),
    ) -> Result<()> {
        if let Some(path) = file_url_path(url) {
            let file = File::open(&path)
                .map_err(|err| Error::new(format!("{}: {}", path.display(), err)))?;
            let len = file.metadata().ok().map(|m| m.len());
            return copy(file, out, len, progress);
        }
        let mut request = self.agent().get(url);
        if let Some(header) = header {
            let (name, value) = parse_header(header)?;
            request = request.header(name, value);
        }
        let mut response = request.call().map_err(|err| Error::new(err.to_string()))?;
        let len = response.body().content_length();
        copy(response.body_mut().as_reader(), out, len, progress)
    }

    /// Get the contents of a small file.
    pub fn get_bytes(&self, url: &str, header: Option<&str>) -> Result<Vec<u8>> {
        let mut out = vec![];
        self.get(url, header, &mut out, &mut |_, _| {})?;
        Ok(out)
    }
}

fn load_root_certs() -> RootCerts {
    let native = rustls_native_certs::load_native_certs();
    for err in &native.errors {
        crate::warning!("Failed to load system certificates: {}", err);
    }
    if native.certs.is_empty() {
        crate::warning!("No system certificates found, HTTPS downloads will fail.");
    }
    let certs: Vec<Certificate<'static>> = native
        .certs
        .iter()
        .map(|cert| Certificate::from_der(cert).to_owned())
        .collect();
    RootCerts::Specific(Arc::new(certs))
}

fn copy(
    mut reader: impl Read, out: &mut dyn Write, len: Option<u64>,
    progress: &mut dyn FnMut(Option<u64>, u64),
) -> Result<()> {
    let mut buf = vec![0; 64 * 1024];
    let mut total = 0;
    loop {
        let n = match reader.read(&mut buf) {
            Ok(n) => n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => bail!("{}", err),
        };
        if n == 0 {
            return Ok(());
        }
        out.write_all(&buf[..n])
            .map_err(|err| Error::new(format!("failed to write: {err}")))?;
        total += n as u64;
        progress(len, total);
    }
}

/// Parse a header like `Authorization: Basic abcd`.
pub fn parse_header(header: &str) -> Result<(&str, &str)> {
    let valid_name = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    match header.split_once(':') {
        Some((name, value))
            if valid_name(name.trim())
                && !value.trim().is_empty()
                && value.trim().bytes().all(|b| (b' '..=b'~').contains(&b)) =>
        {
            Ok((name.trim(), value.trim()))
        }
        _ => bail!("Invalid HTTP header, it must be formatted like \"Name: value\""),
    }
}

/// The path of a `file://` URL.
fn file_url_path(url: &str) -> Option<PathBuf> {
    let path = url.strip_prefix("file://")?;
    let bytes = path.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = (bytes[i] == b'%')
            .then(|| bytes.get(i + 1..i + 3))
            .flatten()
            .filter(|hex| hex.iter().all(|b| b.is_ascii_hexdigit()))
            .and_then(|hex| u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok());
        match hex {
            Some(b) => {
                out.push(b);
                i += 3;
            }
            None => {
                out.push(bytes[i]);
                i += 1;
            }
        }
    }
    let path = String::from_utf8_lossy(&out).into_owned();
    // On Windows the URL is like file:///C:/rules.
    if cfg!(windows) {
        return Some(PathBuf::from(path.trim_start_matches('/')));
    }
    Some(PathBuf::from(path))
}

/// The default user agent.
pub fn build_user_agent(suricata_version: &str) -> String {
    let os = std::env::consts::OS;
    format!(
        "Suricata-Rules/{} (OS: {}{}; CPU: {}; Dist: {}; Suricata: {})",
        env!("CARGO_PKG_VERSION"),
        os[..1].to_uppercase(),
        &os[1..],
        std::env::consts::ARCH,
        distribution(),
        suricata_version
    )
}

/// The name and version of the distribution.
fn distribution() -> String {
    let unknown = "Unknown".to_string();
    let Ok(release) = std::fs::read_to_string("/etc/os-release") else {
        return unknown;
    };
    let get = |key: &str| {
        release.lines().find_map(|line| {
            let value = line.trim().strip_prefix(key)?.strip_prefix('=')?;
            Some(value.trim_matches(|c| c == '"' || c == '\''))
        })
    };
    // The user agent has to be a valid header value.
    let clean = |value: String| value.replace(|c: char| !(' '..='~').contains(&c), "?");
    match (get("NAME"), get("VERSION_ID").or_else(|| get("BUILD_ID"))) {
        (Some(name), Some(version)) => clean(format!("{name}/{version}")),
        (Some(name), None) => clean(name.to_string()),
        _ => unknown,
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_parse_header() {
        assert_eq!(
            parse_header("Authorization: Basic dXNlcjE6cGFzc3dvcmQx"),
            Ok(("Authorization", "Basic dXNlcjE6cGFzc3dvcmQx"))
        );
        assert_eq!(parse_header("X-Key:a:b"), Ok(("X-Key", "a:b")));
        for header in ["", "a", "a:", ": b", "a b: c", "a: b\r\nc: d"] {
            assert!(parse_header(header).is_err(), "{header}");
        }
    }

    #[test]
    #[cfg(unix)]
    fn test_file_url() {
        assert_eq!(file_url_path("https://example.com/"), None);
        assert_eq!(
            file_url_path("file:///tmp/a%20b%zz"),
            Some("/tmp/a b%zz".into())
        );
        let client = Client::new(None, true);
        assert!(client.get_bytes("file:///does/not/exist", None).is_err());
    }

    #[test]
    fn test_user_agent() {
        let user_agent = build_user_agent("9.0.0");
        assert!(user_agent.starts_with("Suricata-Rules/"));
        assert!(user_agent.ends_with("Suricata: 9.0.0)"));
        assert!(user_agent.bytes().all(|b| (b' '..=b'~').contains(&b)));
    }
}
