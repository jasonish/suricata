//! libhtp configurations are built once. A server entry uses libhtp's
//! initial defaults, independent of the fallback profile.
use anyhow::{ensure, Context, Result};
use crate::radix::Tree;
use ipnet::IpNet;
use indexmap::IndexMap;
use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::sync::Arc;
use suricata_htp::config::{Config, HtpServerPersonality as Personality, HtpUrlEncodingHandling};
use suricata_htp::native::Profile;

pub(crate) type Settings = IndexMap<String, String>;
type Flag = fn(&mut Config, bool);

/// Keep YAML order. A personality resets some decoder flags at the point
/// where it appears, and the two request body limit keys are aliases.
pub(crate) fn settings<'a>(entries: impl Iterator<Item = (&'a String, Option<&'a String>)>) -> Settings {
    entries.filter(|(k, _)| [CURRENT, LEGACY].iter().any(|&root|
        *k == root || k.strip_prefix(root).is_some_and(|s| s.starts_with('.'))))
        .filter_map(|(k, v)| {
            if let Some(v) = v { Some((k.clone(), v.clone())) }
            else if k == CURRENT || k == &format!("{CURRENT}.server-config") { Some((k.clone(), String::new())) }
            else { None }
        }).collect()
}

#[derive(Clone, Copy)]
pub(super) struct Body {
    pub(super) limit: usize,
    pub(super) minimum: usize,
    window: usize,
    inline: bool,
}

impl Body {
    // HTP's body callback can release the raw TCP stream below its
    // normal chunk size. The callback continues after the configured
    // capture limit. Only retained bytes count towards the minimum.
    pub(super) fn release_raw(self, previous: u64, end: u64) -> bool {
        let pruning = self.minimum.max(self.window).saturating_mul(3);
        previous < end && end.min(self.limit as u64) >= self.minimum as u64 &&
            previous.min(self.limit as u64) <= pruning as u64
    }

    pub(super) fn cursor(self, response: bool, end: usize) -> usize {
        if response && self.inline && end < self.minimum { 0 } else { end }
    }

    pub(super) fn file_start(self, previous: usize, end: usize, done: bool) -> Option<usize> {
        // The request body cursor can advance to the limit before the
        // first file inspection, so that cursor can still be ahead of us.
        let previous = if !self.inline && previous < self.minimum { 0 } else { previous };
        self.start(true, previous, end, done)
    }

    /// Return the start of the interval exposed by this inspection. The
    /// request buffer keeps its initial prefix up to the first minimum.
    pub(super) fn start(self, response: bool, previous: usize, end: usize, done: bool) -> Option<usize> {
        if !done && (previous >= end || (!self.inline && end < self.minimum &&
            (response || end < self.limit))) {
            return None
        }
        if !response && previous <= self.minimum { return Some(0) }
        let added = end.saturating_sub(previous);
        let overlap = if added < self.window { self.window - added } else { self.window / 4 };
        Some(previous.saturating_sub(overlap))
    }
}

fn yes(s: &str) -> bool {
    matches!(s.to_ascii_lowercase().as_str(), "true" | "yes" | "1" | "on")
}

const CURRENT: &str = "app-layer.protocols.http.libhtp";
const LEGACY: &str = "libhtp";

pub(crate) struct Profiles {
    fallback: Server,
    servers: Vec<Server>,
    networks: Tree<usize>,
    startup: Vec<String>,
}

pub(super) struct Server {
    pub(super) parser: Profile,
    pub(super) swf: Option<super::swf::Settings>,
    pub(super) body: [Body; 2],
}

impl Profiles {
    pub(crate) fn load(config: &Settings, ips: bool, random: bool) -> Result<Arc<Self>> {
        let has = |key: &str| config.keys().any(|k| k == key ||
            k.strip_prefix(key).is_some_and(|s| s.starts_with('.')));
        let root = if has(CURRENT) { CURRENT } else { LEGACY };
        let mut startup = Vec::new();
        let fallback = Server::load(config, &format!("{root}.default-config"), ips, random, "default", &mut startup)?;
        let root = if has(&format!("{CURRENT}.server-config")) { CURRENT } else { LEGACY };
        let section = format!("{root}.server-config.");
        let mut servers = Vec::new();
        let mut networks = Tree::default();
        let mut entries = Vec::new();
        for (key, name) in config {
            let Some(index) = key.strip_prefix(&section).and_then(|s| s.parse::<usize>().ok()) else {
                continue
            };
            entries.push((index, format!("{key}.{name}"), name));
        }
        entries.sort_unstable();
        for (_, prefix, name) in entries {
            let server = Server::load(config, &prefix, ips, random, name, &mut startup)?;
            let addresses = format!("{prefix}.address.");
            for (_, addr) in config.iter().filter(|(k, _)| k.get(..addresses.len()).is_some_and(|s| s.eq_ignore_ascii_case(&addresses))) {
                if let Ok(net) = addr.parse::<IpNet>().or_else(|_| addr.parse::<IpAddr>().map(IpNet::from)) {
                    networks.insert(net, servers.len());
                } else {
                    eprintln!("Warning: LIBHTP failed to add server {addr}, ignoring");
                }
            }
            servers.push(server);
        }
        Ok(Arc::new(Self { fallback, servers, networks, startup }))
    }

    pub(crate) fn report(&self, log: &mut Vec<String>) {
        log.extend_from_slice(&self.startup);
    }

    pub(super) fn select(&self, address: IpAddr) -> &Server {
        self.networks.longest(address).map_or(&self.fallback, |index| &self.servers[*index])
    }

}

fn personality(name: &str) -> Option<Personality> {
    Some(match name.to_ascii_uppercase().as_str() {
        "MINIMAL" => Personality::MINIMAL,
        "GENERIC" => Personality::GENERIC,
        "IDS" => Personality::IDS,
        "IIS_4_0" => Personality::IIS_4_0,
        "IIS_5_0" => Personality::IIS_5_0,
        "IIS_5_1" => Personality::IIS_5_1,
        "IIS_6_0" => Personality::IIS_6_0,
        "IIS_7_0" => Personality::IIS_7_0,
        "IIS_7_5" => Personality::IIS_7_5,
        "APACHE_2" | "APACHE_2_2" | "APACHE" => Personality::APACHE_2,
        _ => return None,
    })
}

impl Server {
    fn load(entries: &Settings, prefix: &str, ips: bool, random: bool, name: &str,
            startup: &mut Vec<String>) -> Result<Self> {
        let scope = format!("{prefix}.");
        let config: Settings = entries.iter().filter_map(|(key, value)| {
            let key = key.strip_prefix(&scope)?.to_ascii_lowercase();
            let key = if key == "request_body_limit" { "request-body-limit" } else { &key };
            Some((format!("{scope}{key}"), value.clone()))
        }).collect();
        let get = |key: &str| config.get(&format!("{prefix}.{key}")).map(String::as_str);
        let size = |key: &str, default: u32| -> Result<u32> {
            let Some(value) = get(key) else { return Ok(default) };
            let bytes = crate::flow::byte_size(value)
                .with_context(|| format!("failed to parse '{key}' from conf file - {value}"))?;
            bytes.try_into().with_context(|| format!("failed to parse '{key}' from conf file - {value}"))
        };
        let positive = |key, default| -> Result<u32> {
            let value = size(key, default)?;
            ensure!(value > 0, "Error {key} from conf file cannot be 0");
            Ok(value)
        };
        let mut cfg = Config::default();
        cfg.set_allow_space_uri(true);
        cfg.set_plusspace_decode(false);
        cfg.set_request_decompression(true);
        let flags: &[(&str, Flag)] = &[
            ("double-decode-query", Config::set_double_decode_normalized_query),
            ("double-decode-path", Config::set_double_decode_normalized_path),
            ("path-convert-backslash-separators", Config::set_backslash_convert_slashes),
            ("path-convert-lowercase", Config::set_convert_lowercase),
            ("path-nul-encoded-terminates", Config::set_nul_encoded_terminates),
            ("path-nul-raw-terminates", Config::set_nul_raw_terminates),
            ("path-separators-compress", Config::set_path_separators_compress),
            ("path-separators-decode", Config::set_path_separators_decode),
            ("path-u-encoding-decode", Config::set_u_encoding_decode),
            ("path-utf8-convert-bestfit", Config::set_utf8_convert_bestfit),
            ("uri-include-all", Config::set_normalized_uri_include_all),
            ("query-plusspace-decode", Config::set_plusspace_decode),
        ];
        for (name, value) in &config {
            let key = &name[scope.len()..];
            if key == "personality" {
                if !personality(value).is_some_and(|p| cfg.set_server_personality(p).is_ok()) {
                    eprintln!("Warning: LIBHTP unknown or unsupported personality {value}, ignoring");
                }
                cfg.set_convert_lowercase(false);
            } else if let Some((_, apply)) = flags.iter().find(|(k, _)| *k == key) {
                apply(&mut cfg, yes(value));
            }
        }
        if let Some(value) = get("path-bestfit-replacement-char") {
            if let [byte] = value.as_bytes() {
                cfg.set_bestfit_replacement_byte(*byte);
            } else {
                eprintln!("Error: Invalid entry for libhtp param path-bestfit-replacement-char");
            }
        }
        if let Some(value) = get("path-url-encoding-invalid-handling") {
            use HtpUrlEncodingHandling::*;
            match value.to_ascii_lowercase().as_str() {
                "preserve_percent" => cfg.set_url_encoding_invalid_handling(PRESERVE_PERCENT),
                "remove_percent" => cfg.set_url_encoding_invalid_handling(REMOVE_PERCENT),
                "decode_invalid" => cfg.set_url_encoding_invalid_handling(PROCESS_INVALID),
                _ => eprintln!("Error: Invalid entry for libhtp param path-url-encoding-invalid-handling"),
            }
        }
        let range = get("randomize-inspection-range").unwrap_or("10").parse::<u8>()
            .context("invalid randomize-inspection-range")?;
        ensure!(range <= 100, "randomize-inspection-range must be between 0 and 100");
        let randomize = random && get("randomize-inspection-sizes").is_none_or(yes);
        let seed = (randomize && range != 0).then(RandomState::new);
        let inspect_size = |key: &str, default| -> Result<usize> {
            let bytes = size(key, default)?;
            let Some(seed) = &seed else { return Ok(bytes as usize) };
            let scale = (seed.hash_one(key) as f64 / u64::MAX as f64 - 0.5) * f64::from(range) / 100.0;
            Ok(bytes.saturating_add_signed((f64::from(bytes) * scale) as i32) as usize)
        };
        let inline = match get("http-body-inline").map(str::to_ascii_lowercase).as_deref() {
            Some(s) if yes(s) => true,
            Some("no" | "false" | "0" | "off") | None => false,
            Some("auto") => ips,
            Some(s) => {
                eprintln!("Warning: Invalid entry for libhtp param http-body-inline: {s}, using auto");
                ips
            }
        };
        let body = |dir: &str| -> Result<Body> {
            let limit = size(&format!("{dir}-body-limit"), 4096)?;
            Ok(Body {
                limit: if limit == 0 { usize::MAX } else { limit as usize },
                minimum: inspect_size(&format!("{dir}-body-minimal-inspect-size"), 32768)?,
                window: inspect_size(&format!("{dir}-body-inspect-window"), 4096)?,
                inline,
            })
        };
        let body = [body("request")?, body("response")?];
        cfg.set_field_limit(positive("meta-field-limit", 18000)? as usize);
        let transactions = size("max-tx", 512)?;
        let headers = size("headers-limit", 1024)?;
        cfg.set_transaction_limits(transactions, headers);
        let layers = size("response-body-decompress-layer-limit", 2)?;
        cfg.set_decompression_layer_limit((layers != 0).then_some(layers));
        let lzma = match get("lzma-enabled").map(str::to_ascii_lowercase).as_deref() {
            None | Some("no" | "off" | "false" | "0") => 0,
            Some("yes" | "on" | "true" | "1") => 1,
            Some(s) => s.parse::<i8>().context("invalid lzma-enabled")?.max(0) as u32,
        };
        let memory = positive("lzma-memlimit", 1 << 20)?;
        cfg.set_lzma_limits(memory as usize, lzma);
        let micros = get("decompression-time-limit").map_or(Ok(100000), str::parse::<u32>)
            .context("invalid decompression-time-limit")?;
        ensure!((1..=1_000_000).contains(&micros), "invalid decompression-time-limit");
        let count = positive("compression-bomb-count", 3)?.try_into()
            .context("invalid compression-bomb-count")?;
        let bomb = positive("compression-bomb-limit", 1 << 20)?;
        cfg.set_decompression_limits(u64::from(bomb), count, micros);
        // Preserve YAML order and use the values installed on the parser.
        for (key, value) in &config {
            let message = match &key[scope.len()..] {
                "lzma-memlimit" => format!("LZMA memory limit to {memory} bytes"),
                "lzma-enabled" if crate::config::boolean(value).is_none() =>
                    format!("LZMA decompression layers to {}", value.parse::<i8>()? as u32),
                "compression-bomb-count" => format!("compression bomb count limit to {count}"),
                "compression-bomb-limit" => format!("compression bomb limit to {bomb} bytes"),
                "decompression-time-limit" => format!("decompression time limit to {micros} usec"),
                "max-tx" => format!("max-tx limit to {transactions} bytes"),
                "headers-limit" => format!("headers limit to {headers}"),
                _ => continue,
            };
            startup.push(format!("Config: app-layer-htp: Setting HTTP {message}"));
        }
        if randomize {
            for (dir, entry) in ["request", "response"].into_iter().zip(&body) {
                startup.push(format!("Config: app-layer-htp: '{name}' server has '{dir}-body-minimal-inspect-size' set to {} and '{dir}-body-inspect-window' set to {} after randomization.", entry.minimum, entry.window));
            }
        }
        let swf = super::swf::Settings::load(&config, prefix)?;
        Ok(Self { parser: Profile::new(cfg), swf, body })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    fn options(values: &[(&str, &str)]) -> Settings {
        values.iter().map(|(k, v)| (format!("{CURRENT}.{k}"), v.to_string())).collect()
    }

    #[test]
    fn server_profiles_retain_their_own_decoder_and_body_limits() {
        let settings = options(&[
            ("default-config.personality", "IDS"),
            ("default-config.path-convert-lowercase", "YES"),
            ("default-config.request_body_limit", "1 KiB"),
            ("server-config.0", "network"),
            ("server-config.0.network.address.0", "2001:db8::/32"),
            ("server-config.0.network.address.1", "192.0.2.0/24"),
            ("server-config.0.network.personality", "APACHE"),
            ("server-config.0.network.response-body-limit", "0"),
            ("server-config.1", "host"),
            ("server-config.1.host.address.0", "2001:db8::10"),
            ("server-config.1.host.path-convert-lowercase", "yes"),
            ("server-config.1.host.personality", "IDS"),
            ("server-config.1.host.query-plusspace-decode", "on"),
        ]);
        let profiles = Profiles::load(&settings, false, false).unwrap();
        let mut sessions = Vec::new();
        for (dst, expected, limits) in [
            ("203.0.113.3:80", "/a/b?a+b", [1024, 4096]),
            ("[2001:db8::9]:80", "/A%2FB?a+b", [4096, usize::MAX]),
            ("192.0.2.1:80", "/A%2FB?a+b", [4096, usize::MAX]),
            ("[2001:db8::10]:80", "/A/B?a b", [4096, 4096]),
        ] {
            let addr: SocketAddr = dst.parse().unwrap();
            let server = profiles.select(addr.ip());
            assert_eq!(server.body.map(|b| b.limit), limits);
            let client = if addr.is_ipv4() { "198.51.100.1:42" } else { "[2001:db8:1::9]:42" };
            sessions.push((server.parser.open(client.parse().unwrap(), addr, false, true), expected));
        }
        drop(profiles);
        for (mut session, expected) in sessions {
            session.feed(false, b"GET /A%2FB?a+b HTTP/1.1\r\nHost: site.example\r\n\r\n");
            let tx = session.get(0).unwrap();
            assert_eq!(tx.uri(), Some(expected.as_bytes()));
            assert_eq!(tx.raw_uri(), Some(&b"/A%2FB?a+b"[..]));
        }
    }

    #[test]
    fn body_inspection_tracks_minimum_and_overlap_independently() {
        let body = Body { limit: 4096, minimum: 32, window: 16, inline: false };
        assert_eq!(body.start(false, 0, 31, false), None);
        assert_eq!(body.start(false, 0, 31, true), Some(0));
        assert_eq!(body.start(false, 0, 32, false), Some(0));
        assert_eq!(body.start(false, 32, 36, false), Some(0));
        assert_eq!(body.start(true, 32, 36, false), Some(20));
        assert_eq!(body.start(false, 36, 40, false), Some(24));
        assert_eq!(body.start(false, 40, 60, false), Some(36));
        assert_eq!(body.start(false, 60, 60, false), None);
        let capped = Body { limit: 8, ..body };
        assert_eq!(capped.start(false, 0, 8, false), Some(0));
        assert_eq!(capped.start(true, 0, 8, false), None);
    }

    #[test]
    fn capped_request_can_precede_its_file() {
        let request = Body { limit: 8, minimum: 32, window: 4, inline: false };
        assert_eq!(request.start(false, 0, 8, false), Some(0));
        assert_eq!(request.file_start(0, 8, false), None);
        assert_eq!(request.file_start(8, 8, true), Some(0));

        let streamed = Body { limit: 128, ..request };
        assert_eq!(streamed.file_start(0, 32, false), Some(0));
        assert_eq!(streamed.file_start(32, 33, false), Some(29));
        let inline = Body { inline: true, ..request };
        assert_eq!(inline.file_start(0, 5, false), Some(0));
        assert_eq!(inline.file_start(5, 6, false), Some(2));
    }

    #[test]
    fn inline_and_randomization_controls() {
        let settings = options(&[
            ("default-config.http-body-inline", "auto"),
            ("default-config.request-body-minimal-inspect-size", "10000"),
            ("default-config.request-body-inspect-window", "1000"),
            ("default-config.randomize-inspection-range", "20"),
        ]);
        let ids = Profiles::load(&settings, false, false).unwrap();
        let body = ids.fallback.body[0];
        assert_eq!((body.minimum, body.window), (10000, 1000));
        assert_eq!(body.start(false, 0, 1, false), None);
        let ips = Profiles::load(&settings, true, true).unwrap();
        let body = ips.fallback.body[0];
        assert!((9000..=11000).contains(&body.minimum));
        assert!((900..=1100).contains(&body.window));
        assert_eq!(body.start(false, 0, 1, false), Some(0));
        assert_eq!(body.cursor(true, 1), 0);
        assert_eq!(body.cursor(false, 1), 1);
    }

    #[test]
    fn reject_invalid_limits_even_when_randomness_is_disabled() {
        for (name, value) in [
            ("request-body-limit", "4294967296"), ("max-tx", "-1"),
            ("headers-limit", "NaN"), ("meta-field-limit", "0"),
            ("lzma-memlimit", "0"), ("decompression-time-limit", "1000001"),
            ("compression-bomb-count", "256"), ("randomize-inspection-range", "101"),
        ] {
            let settings = options(&[(&format!("default-config.{name}"), value)]);
            assert!(Profiles::load(&settings, false, false).is_err(), "{name}");
        }
    }
}
