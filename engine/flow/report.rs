//! Startup reporting uses the resolved policy and the same limits as
//! packet processing. The origin of a setting is part of the log format.
use super::{memory, ParserPolicy, Policy};
use crate::config::{diagnostic, flag};
use anyhow::Result;
use std::collections::BTreeMap;

type Config = BTreeMap<String, String>;

pub(crate) struct PolicyWarnings {
    fatal: bool,
    messages: BTreeMap<&'static str, Vec<String>>,
}

impl PolicyWarnings {
    pub(crate) fn problem(&mut self, config: &Config, key: &'static str, message: String) -> Result<()> {
        if self.fatal {
            diagnostic(config, &format!("Error: exception-policy: {message}"))?;
            return Err(crate::Reported(message).into())
        }
        self.messages.entry(key).or_default().push(format!("Warning: exception-policy: {message}"));
        Ok(())
    }

    pub(crate) fn validate(config: &mut Config, fatal: bool) -> Result<Self> {
        let mut warnings = Self { fatal, messages: BTreeMap::new() };
        for key in ["exception-policy", "app-layer.error-policy", "defrag.memcap-policy",
                    "flow.memcap-policy", "stream.memcap-policy", "stream.reassembly.memcap-policy",
                    "stream.midstream-policy"] {
            let Some(value) = config.get(key) else { continue };
            if ParserPolicy::parse(Some(value)).is_ok() { continue }
            let message = format!("\"{value}\" is not a valid exception policy value. Valid options are drop-flow, pass-flow, bypass, reject, drop-packet, pass-packet, ignore or auto.");
            warnings.problem(config, key, message)?;
            config.insert(key.into(), "ignore".into());
        }
        Ok(warnings)
    }

    fn emit(&mut self, log: &mut Vec<String>, key: &str) {
        if let Some(messages) = self.messages.remove(key) { log.extend(messages); }
    }
}

fn action(name: &str) -> &str {
    match name {
        "pass_flow" => "pass-flow",
        "pass_packet" => "pass-packet",
        "drop_flow" => "drop-flow",
        "drop_packet" => "drop-packet",
        other => other,
    }
}

fn enabled(value: bool) -> &'static str { if value { "enabled" } else { "disabled" } }
fn limit(value: usize) -> usize { if value == usize::MAX { 0 } else { value } }

pub(crate) struct StartupReport {
    pub protocols: String,
    pub memory: String,
}

impl Policy {
    pub(crate) fn report(&self, config: &Config, mut warnings: PolicyWarnings) -> Result<StartupReport> {
        let mut log = Vec::new();
        let master = match config.get("exception-policy").map(String::as_str) {
            Some("drop-flow" | "drop-packet") if !self.ips => Some("ignore"),
            Some("rejectboth") => Some("reject_both"),
            value => value,
        };
        let mode = if self.ips { "IPS" } else { "IDS" };
        let default = format!(" (defined via 'built-in default' for {mode}-mode)");
        warnings.emit(&mut log, "exception-policy");
        let mut exception = |log: &mut Vec<String>, key: &str, selected: &str| {
            if key != "stream.midstream-policy" { warnings.emit(log, key); }
            let direct = config.get(key).map(String::as_str);
            let source = if direct.is_some() { "" } else if master.is_some() {
                " (defined via 'exception-policy' master switch)"
            } else { &default };
            let policy = action(selected);
            if matches!(key, "defrag.memcap-policy" | "flow.memcap-policy") &&
                    matches!(direct.or(master), Some("pass-flow" | "drop-flow" | "bypass")) {
                log.push(format!("Warning: exception-policy: flow actions not supported for {key}, defaulting to \"{policy}\""));
            }
            log.push(format!("Config: exception-policy: {key}: {policy}{source}"));
        };
        if let Some(value) = master {
            log.push(format!("Info: exception-policy: master exception-policy set to: {value}"));
        } else {
            exception(&mut log, "exception-policy", self.default_action().name());
        }
        exception(&mut log, "app-layer.error-policy", self.parser_action().name());
        use crate::config::ParserMode;
        match crate::config::transports(config, "http")?[1] {
            ParserMode::Disabled => log.push("Info: app-layer-htp: Protocol detection and parser disabled for http protocol".into()),
            ParserMode::Detect => log.push("Info: app-layer-htp: Parser disabled for http protocol. Protocol detection still on.".into()),
            ParserMode::Parse => self.http_profiles.report(&mut log),
        }
        if self.tls {
            if self.probes.tls.default_ports {
                log.push("Config: app-layer-ssl: no TLS config found, enabling TLS detection on port 443.".into());
            }
            if !self.probes.tls.parse {
                log.push("Config: app-layer-ssl: Parser disabled for tls protocol. Protocol detection still on.".into());
            } else if config.get("app-layer.protocols.tls.encryption-handling").is_some_and(|v| v == "default") {
                log.push(r#"Warning: app-layer-ssl: app-layer.protocols.tls.encryption-handling = default is deprecated and will be removed in Suricata 9, use "track-only" instead, (see ticket #7642)"#.into());
            }
        } else {
            log.push("Config: app-layer-ssl: Protocol detection and parser disabled for tls protocol".into());
        }
        log.extend_from_slice(&self.rpc_diagnostics);
        if self.smb_enabled { self.smb_settings.report(&mut log); }
        if let Some(dnp3) = &self.dnp3 {
            log.push(if dnp3.ports.parse {
                "Config: app-layer-dnp3: Registering DNP3/tcp parsers."
            } else {
                "Config: app-layer-dnp3: Parser disabled for protocol dnp3. Protocol detection still on."
            }.into());
        } else if !crate::config::transports(config, "dnp3")?[1].enabled() {
            log.push("Config: app-layer-dnp3: Protocol detection and parser disabled for DNP3.".into());
        }
        let protocols = log.join("\n");
        log.clear();
        self.defrag.report_hosts(&mut log);
        exception(&mut log, "defrag.memcap-policy", self.defrag.action().name());
        self.defrag.report(&mut log, flag(config, "defrag.prealloc", false));
        exception(&mut log, "flow.memcap-policy", self.memcap_action().name());

        // This diagnostic projects the configured byte limit before
        // reserving the hash. The built-in fallback has no explicit value.
        let size = memory::BASE;
        let slots = if config.contains_key("flow.memcap") { self.capacity.bytes / size } else { 0 };
        log.push(format!("Config: flow: flow size {size}, memcap allows for {slots} flows. Per hash row in perfect conditions {}", slots / self.capacity.rows()));

        if config.get("stream.max-sessions").and_then(|s| crate::config::integer(s)).is_some() {
            log.push("Warning: stream-tcp: max-sessions is obsolete. Number of concurrent sessions is now only limited by Flow and TCP stream engine memcaps.".into());
        }
        log.push(format!("Config: stream-tcp: stream \"prealloc-sessions\": {} (per thread)", self.session_prealloc));
        log.push(format!("Config: stream-tcp: stream \"memcap\": {}", limit(self.stream_memory.limit())));
        log.push(format!("Config: stream-tcp: stream \"midstream\" session pickups: {}", enabled(self.midstream)));
        log.push(format!("Config: stream-tcp: stream \"async-oneside\": {}", enabled(self.asynchronous)));
        log.push(format!("Config: stream-tcp: stream \"checksum-validation\": {}", enabled(flag(config, "stream.checksum-validation", true))));
        exception(&mut log, "stream.memcap-policy", self.session_action().name());
        exception(&mut log, "stream.reassembly.memcap-policy", self.reassembly_action().name());
        if !config.contains_key("stream.midstream-policy") {
            exception(&mut log, "stream.midstream-policy", self.midstream_policy.name());
        }

        warnings.emit(&mut log, "stream.midstream-policy");
        log.push(format!("Config: stream-tcp: stream.\"inline\": {}", enabled(self.inline)));
        log.push(format!("Config: stream-tcp: stream \"bypass\": {}", enabled(self.bypass_depth)));
        let (urgent, overflow) = self.urgent.names();
        log.push(format!("Config: stream-tcp: stream.reassembly.urgent.policy\": {urgent}"));
        if let Some(value) = overflow {
            log.push(format!("Config: stream-tcp: stream.reassembly.urgent.oob-limit-policy\": {value}"));
        }
        log.push(format!("Config: stream-tcp: stream \"max-syn-queued\": {}", self.max_syn));
        log.push(format!("Config: stream-tcp: stream \"max-synack-queued\": {}", self.max_synack));
        for (key, value) in [("memcap", limit(self.stream_cap)), ("depth", self.depth),
                ("toserver-chunk-size", self.chunk[0]), ("toclient-chunk-size", self.chunk[1])] {
            log.push(format!("Config: stream-tcp: stream.reassembly \"{key}\": {value}"));
        }
        log.push(format!("Config: stream-tcp: stream.reassembly.raw: {}", enabled(self.raw_enabled)));
        // The C diagnostic reports the presence of an affirmative setting.
        // An absent setting still permits liberal timestamps at runtime.
        let liberal = config.contains_key("stream.liberal-timestamps") && self.liberal_timestamps;
        log.push(format!("Config: stream-tcp: stream.liberal-timestamps: {}", enabled(liberal)));
        log.push(format!("Config: stream-tcp-reassemble: stream.reassembly \"segment-prealloc\": {}", self.segment_prealloc));
        self.stream_limits.report(&mut log, config, limit(self.stream_cap));
        Ok(StartupReport { protocols, memory: log.join("\n") })
    }
}
