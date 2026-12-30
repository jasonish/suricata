//! Detection settings shared by rule compilation, grouping and analysis.
use anyhow::{bail, Result};
use std::collections::{BTreeMap, BTreeSet};

type Config = BTreeMap<String, String>;

pub(super) const DEFAULT_LIMIT: u32 = 3000;

#[derive(Clone, Copy, PartialEq)]
pub(super) enum MultiPattern { Auto, Ac, Compact }

pub(super) struct Settings {
    pub(super) buffers: super::registration::Parsers,
    pub(super) recursion: u32,
    pub(super) max_flowbits: u8,
    pub(super) boyer_moore: bool,
    pub(super) multi_pattern: MultiPattern,
    pub(super) auto_prefilter: bool,
    pub(super) default_shared: bool,
    pub(super) shared: BTreeMap<String, bool>,
    pub(super) groups: [usize; 2],
    pub(super) priority: [BTreeSet<u16>; 2],
}

// Older configurations store a sequence of single-key mappings under
// detect-engine. Select the first matching entry in sequence order.
fn legacy<'a>(config: &'a Config, key: &str) -> Option<&'a str> {
    let parent = key.split('.').next()?;
    let index = config.range("detect-engine.".to_owned()..)
        .take_while(|(k, _)| k.starts_with("detect-engine."))
        .filter_map(|(k, v)| (v == parent).then(|| k["detect-engine.".len()..].parse::<usize>().ok()).flatten())
        .min()?;
    config.get(&format!("detect-engine.{index}.{key}")).map(String::as_str)
}

fn priority(config: &Config, protocol: &str, defaults: &str, log: &mut Vec<String>) -> BTreeSet<u16> {
    let key = format!("{protocol}-priority-ports");
    let (ports, source) = if let Some(value) = config.get(&format!("detect.grouping.{key}")) {
        (value.as_str(), String::new())
    } else if let Some(value) = config.get(&format!("detect.grouping.{protocol}-whitelist")) {
        (value.as_str(), format!(" from legacy '{protocol}-whitelist' setting:"))
    } else {
        (defaults, " (default)".into())
    };
    log.push(format!("Config: detect: grouping: {key}{source} {ports}"));
    match crate::header::singleton_ports(ports, config) {
        Ok(Some(values)) => return values,
        Ok(None) => log.push(format!("Warning: detect: '{ports}' is not a valid value for detect.grouping.{key}: only single ports allowed")),
        Err(error) => {
            log.push(format!("Error: detect:  {error}"));
            log.push(format!("Warning: detect: '{ports}' is not a valid value for detect.grouping.{key}"));
        }
    }
    BTreeSet::new()
}

fn flowbits(config: &Config, log: &mut Vec<String>) -> u8 {
    let Some(value) = config.get("detect.flowbits.max-per-signature") else { return 8 };
    let suffix = match value.trim_start().parse::<u8>() {
        Ok(0) => " 0",
        Ok(limit) => return limit,
        Err(_) => "",
    };
    log.push(format!("Warning: detect: Invalid setting for flowbits.max-per-signature{suffix}, resetting to the default"));
    8
}

impl Default for Settings {
    fn default() -> Self { Self::load(&Config::new()).expect("default detection settings") }
}

impl Settings {
    // Use registered buffer names. These are not always the keyword
    // spelling, and a name such as ja3.string may itself contain dots.
    pub(super) fn shared(&self, buffer: &str) -> bool {
        self.shared.get(buffer).copied().unwrap_or(self.default_shared)
    }

    pub(super) fn load(config: &Config) -> Result<Self> {
        Self::parse(config, &mut Vec::new())
    }

    pub(super) fn startup(config: &Config) -> Result<Self> {
        let mut log = Vec::new();
        let settings = Self::parse(config, &mut log)?;
        crate::config::diagnostic(config, &log.join("\n"))?;
        Ok(settings)
    }

    fn parse(config: &Config, log: &mut Vec<String>) -> Result<Self> {
        let get = |key: &str| config.get(&format!("detect.{key}")).map(String::as_str)
            .or_else(|| legacy(config, key));
        let multi_pattern = match config.get("mpm-algo").map(String::as_str).unwrap_or("auto") {
            "auto" => MultiPattern::Auto,
            "ac" => MultiPattern::Ac,
            "ac-ks" if cfg!(target_endian = "little") => MultiPattern::Compact,
            "ac-bs" => {
                log.push("Warning: detect: mpm-algo \"ac-bs\" has been removed. See ticket #6586.".into());
                MultiPattern::Auto
            }
            "hs" => bail!("Hyperscan (hs) support for mpm-algo is not compiled into Suricata."),
            other => bail!("Invalid mpm algo supplied in the yaml conf file: \"{other}\""),
        };
        let boyer_moore = match config.get("spm-algo").map(String::as_str).unwrap_or("auto") {
            "auto" => !cfg!(unix),
            "mm" if cfg!(unix) => false,
            "bm" => true,
            "hs" => bail!("Hyperscan (hs) support for spm-algo is not compiled into Suricata."),
            other => bail!("Invalid spm algo supplied in the yaml conf file: \"{other}\""),
        };
        let mpm = if multi_pattern == MultiPattern::Compact { "ac-ks" } else { "ac" };
        let spm = if boyer_moore { "bm" } else { "mm" };
        log.push(format!("Config: detect: pattern matchers: MPM: {mpm}, SPM: {spm}"));
        let full_context = match get("sgh-mpm-context").unwrap_or("auto") {
            "single" | "auto" => false,
            "full" => true,
            other => bail!("invalid conf value for detect-engine.sgh-mpm-context-{other}"),
        };
        let shared = config.iter().filter_map(|(key, value)| {
            let name = key.strip_prefix("detect.mpm.")?.strip_suffix(".shared")?;
            Some((name.to_owned(), crate::config::boolean(value) == Some(true)))
        }).collect();
        let custom = |side: &str, fallback| get(&format!("custom-values.{side}-groups"))
            .and_then(|s| s.trim_start().parse::<u16>().ok()).map_or(fallback, usize::from);
        // Indexed by packet direction, to server first.
        let groups = match get("profile").unwrap_or("medium") {
            "low" | "lowest" => [25, 15],
            "medium" => [40, 20],
            "high" | "highest" => [75, 75],
            "custom" => {
                let groups = [custom("toserver", 40), custom("toclient", 20)];
                log.push(format!("Config: detect: toclient-groups {}", groups[1]));
                log.push(format!("Config: detect: toserver-groups {}", groups[0]));
                groups
            }
            other => bail!("invalid value for detect.profile: '{other}'. Valid options: low, medium, high and custom."),
        };
        let limit = config.get("detect.inspection-recursion-limit").and_then(|s| crate::config::integer(s));
        let recursion = match limit {
            Some(n) if (0..=i64::from(i32::MAX)).contains(&n) => n as u32,
            Some(_) => DEFAULT_LIMIT,
            None => legacy(config, "inspection-recursion-limit")
                .and_then(|value| value.trim_start().parse::<i32>().ok())
                .map_or(DEFAULT_LIMIT, |v| v as u32),
        };
        let tcp = priority(config, "tcp", "53, 80, 139, 443, 445, 1433, 3306, 3389, 6666, 6667, 8080", log);
        let udp = priority(config, "udp", "53, 135, 5060", log);
        let max_flowbits = flowbits(config, log);
        log.push(format!("Config: detect: Setting flowbits.max-per-signature to {max_flowbits}"));
        let auto_prefilter = config.get("detect.prefilter.default")
            .is_some_and(|v| v.eq_ignore_ascii_case("auto"));
        let engines = if auto_prefilter { "MPM and keywords" } else { "MPM" };
        log.push(format!("Config: detect: prefilter engines: {engines}"));
        Ok(Self { buffers: super::registration::Parsers::new(config), recursion, max_flowbits, groups, priority: [tcp, udp], multi_pattern, boyer_moore,
            default_shared: !full_context, shared, auto_prefilter })
    }
}

#[cfg(test)]
mod legacy;
