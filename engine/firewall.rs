//! Ordered packet and application hooks for offline firewall simulation.
use crate::decode::Packet;
use crate::app_proto::App;
use crate::driver::{DropEvent, Sink, Stats};
use crate::flow::Flow;
use crate::rules::{Action, Rule};
use anyhow::{bail, ensure, Context, Result};
use std::{collections::BTreeMap, io, path::Path};
use suricata_htp::native::View;

mod analysis;
mod http2;
#[cfg(test)]
mod legacy;

type Config = BTreeMap<String, String>;

pub(crate) const HTTP: [[&str; 6]; 2] = [
    ["request_started", "request_line", "request_headers", "request_body", "request_trailer", "request_complete"],
    ["response_started", "response_line", "response_headers", "response_body", "response_trailer", "response_complete"],
];
pub(crate) const TLS: [[&str; 5]; 2] = [
    ["client_started", "client_hello", "client_cert", "client_data", "client_finished"],
    ["server_started", "server_hello", "server_cert", "server_data", "server_finished"],
];

#[derive(Clone, Copy, PartialEq)]
enum Protocol {
    Ftp, Transfer, Message(App), Smtp, Imap, Http, HttpAny, Tls, Ssh,
    H2Stream, H2Global, DohStream, DohGlobal,
}

pub(crate) const SSH: [[&str; 3]; 2] = [
    ["request_banner", "request_kex", "request_session"],
    ["response_banner", "response_kex", "response_session"],
];

pub(crate) const SMTP: [[&str; 3]; 2] = [
    ["request_started", "request_data", "request_complete"],
    ["response_started", "response_data", "response_complete"],
];

pub(crate) const IMAP: [[&str; 2]; 2] = [
    ["request_in_progress", "request_complete"], ["response_in_progress", "response_complete"],
];

pub(crate) const H2_STREAM: [[&str; 5]; 2] = [
    ["request_started", "request_headers", "request_data", "request_closed", "request_complete"],
    ["response_started", "response_headers", "response_data", "response_closed", "response_complete"],
];
pub(crate) const H2_GLOBAL: [[&str; 2]; 2] = [
    ["request_started", "request_complete"], ["response_started", "response_complete"],
];

// PostgreSQL passes through Received between Init and Done. It has
// a policy table but no named application hook.
const PGSQL: [[&str; 3]; 2] = [
    ["request_started", "unknown", "request_complete"],
    ["response_started", "unknown", "response_complete"],
];

pub(crate) fn validate_state(names: &[&str], value: &str) -> Result<(usize, char)> {
    let (mode, state) = match value.chars().next() {
        Some(mode @ ('<' | '>')) => (mode, value[1..].trim()),
        _ => ('=', value),
    };
    let index = names.iter().position(|s| *s == state).context("unknown app-layer-state")?;
    ensure!(mode != '>' || index + 1 < names.len(),
        "app-layer-state: state '{state}' is not below the completion state for mode '>'");
    ensure!(mode != '<' || index != 0,
        "app-layer-state: state '{state}' is the starting state, it can never match for mode '<'");
    Ok((index, mode))
}

#[test]
fn state_bounds() {
    assert_eq!(validate_state(&TLS[0], "<client_hello").unwrap(), (1, '<'));
    assert_eq!(validate_state(&TLS[1], "server_cert").unwrap(), (2, '='));
    assert!(validate_state(&TLS[1], "client_cert").is_err());
    assert!(validate_state(&HTTP[0], ">request_complete").is_err());
    assert!(validate_state(&SMTP[1], "<response_started").is_err());
}

impl Protocol {
    // Use the same set for parsing rule headers, loading policies and
    // describing the hooks in the firewall analysis report.
    const ALL: &'static [Self] = &[
        Self::Ftp, Self::Transfer, Self::Message(App::Dns), Self::Message(App::Mdns),
        Self::Message(App::Llmnr), Self::Message(App::Dnp3), Self::Message(App::Snmp),
        Self::Message(App::Ntp), Self::Message(App::Dht), Self::Message(App::Dhcp),
        Self::Message(App::Tftp), Self::Message(App::Ike), Self::Message(App::Quic), Self::Message(App::Sip),
        Self::Message(App::Krb), Self::Message(App::Enip),
        Self::Message(App::Mqtt), Self::Message(App::Dcerpc), Self::Message(App::Smb),
        Self::Message(App::Nfs), Self::Message(App::Modbus),
        Self::Message(App::Pgsql),
        Self::Message(App::Rdp),
        // The Telnet parser registers transaction hooks but only produces frames.
        Self::Message(App::Telnet),
        Self::Message(App::Pop3),
        Self::Message(App::Rfb),
        Self::Message(App::Websocket),
        Self::Message(App::Ldap),
        Self::Message(App::Template), Self::Smtp, Self::Imap,
        Self::Http, Self::HttpAny, Self::Tls, Self::Ssh, Self::H2Stream, Self::H2Global, Self::DohStream, Self::DohGlobal,
    ];

    // These parsers can supply the application protocol on the same
    // TCP packet that triggered a packet rule.
    fn tcp_message(app: App) -> bool {
        matches!(app, App::Sip | App::Krb | App::Enip | App::Mqtt | App::Dcerpc |
            App::Smb | App::Nfs | App::Modbus | App::Dnp3 | App::Pgsql | App::Rdp | App::Telnet |
            App::Pop3 | App::Rfb | App::Websocket | App::Ldap | App::Template)
    }

    fn parse(name: &str) -> Result<Self> {
        if name == "http1" { return Ok(Self::Http) }
        if name == "http" { return Ok(Self::HttpAny) }
        Self::ALL.iter().copied().find(|protocol| protocol.name() == name)
            .with_context(|| format!("unsupported firewall application {name}"))
    }

    fn names(self, dir: usize) -> &'static [&'static str] {
        match self { Self::Imap => &IMAP[dir], Self::Smtp => &SMTP[dir], Self::Http => &HTTP[dir], Self::Tls => &TLS[dir], Self::Ssh => &SSH[dir],
            Self::HttpAny => &H2_GLOBAL[dir][..1],
            Self::Message(App::Pgsql) => &PGSQL[dir],
            Self::H2Stream | Self::DohStream => &H2_STREAM[dir], Self::Ftp | Self::Transfer | Self::Message(_) | Self::H2Global | Self::DohGlobal => &H2_GLOBAL[dir] }
    }

    // SSH registers completion one past its final attainable phase.
    // It has a policy table but ordinary session updates never reach it.
    fn registered(self, dir: usize) -> impl Iterator<Item = &'static str> {
        self.names(dir).iter().copied().chain((self == Self::Ssh).then_some(H2_GLOBAL[dir][1]))
    }

    fn name(self) -> &'static str {
        match self { Self::Ftp => "ftp", Self::Transfer => "ftp-data", Self::Message(app) => app.name(), Self::Smtp => "smtp", Self::Imap => "imap", Self::Http => "http", Self::HttpAny => "http_any", Self::Tls => "tls", Self::Ssh => "ssh",
            Self::H2Stream => "http2:stream", Self::H2Global => "http2:global",
            Self::DohStream => "doh2:stream", Self::DohGlobal => "doh2:global" }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Scope { Packet, Hook, Flow, Tx }

#[derive(Clone)]
struct Policy {
    pass: Option<Scope>,
    bypass: bool,
    block: bool,
    reject: Option<crate::verdict::Reject>,
    scope: Scope,
    alert: bool,
    text: String,
}

impl Policy {
    fn parse(text: &str, alert: bool) -> Result<Self> {
        let mut parts = text.split(',');
        let primary = parts.next().unwrap();
        let mut alert = alert;
        let mut pass = None;
        if primary.starts_with("config:") { bail!("'config' is not a valid default policy action") }
        let (name, scope) = primary.split_once(':').context("expected firewall action:scope")?;
        let reject = crate::verdict::Reject::parse(name);
        let block = match name {
            _ if reject.is_some() => true,
            "accept" => false, "drop" => true,
            _ => bail!("unsupported firewall action {name}"),
        };
        for part in parts {
            if part == "alert" { alert = true; continue }
            let secondary = part.split_once(':').unwrap_or((part, scope));
            ensure!(secondary.0 == "pass" && pass.is_none(), "unsupported firewall action {part}");
            ensure!(!block, "'pass' is only supported as a secondary action for 'accept'");
            ensure!(matches!(secondary.1, "packet" | "flow"), "invalid action scope '{}' in action 'pass'", secondary.1);
            pass = Some(if secondary.1 == "flow" { Scope::Flow } else { Scope::Packet });
        }
        let scope = match scope {
            "tx" if !block => Scope::Tx,
            "packet" => Scope::Packet,
            "flow" => Scope::Flow,
            "hook" if !block => Scope::Hook,
            _ => bail!("unsupported firewall scope {scope}"),
        };
        Ok(Self { pass, bypass: false, block, reject, scope, alert, text: format!("{text}{}", if alert && !text.split(',').any(|p| p == "alert") { ",alert" } else { "" }) })
    }

    fn load(config: &Config, paths: &[&str], fallback: &str) -> Result<Self> {
        for path in paths {
            let key = format!("firewall.policies.{path}");
            if let Some(action) = config.get(&format!("{key}.0")) {
                let mut text = action.clone();
                for i in 1..=3 {
                    let Some(next) = config.get(&format!("{key}.{i}")) else { break };
                    text.push(',');
                    text.push_str(next);
                }
                let policy = Self::parse(&text, false)?;
                ensure!(policy.scope != Scope::Packet || !paths[0].starts_with("app."),
                    "{key}: action scope (\"packet\") is not valid. Valid scopes: flow/tx/hook");
                ensure!(policy.scope != Scope::Tx || path.starts_with("app."),
                    "{key}: action scope (\"tx\") is not valid. Valid scopes: packet/hook/flow");
                return Ok(policy);
            }
        }
        Self::parse(fallback, false)
    }
}

enum Hook {
    PreFlow,
    PreStream,
    Packet { first: bool },
    App { protocol: Protocol, dir: usize, index: usize, prior: bool },
}

impl Hook {
    // The native walk visits each firewall entry once per state. A
    // lower-bound hook covers its own state and every prior state. After
    // checking the current state, only later hooks can defer its default.
    fn covers(&self, state: usize) -> bool {
        matches!(self, Hook::App { prior: true, index, .. } if state <= *index)
    }
}

struct Entry {
    source: String,
    hook: Hook,
    policy: Policy,
    rule: Rule,
}

// Packet hooks and transaction progress names occupy different
// namespaces. In particular, packet:filter is a policy name in the
// configuration and in logs, not an explicit hook in rule syntax.
fn hook_selector<'a>(selector: &'a str, tail: &str) -> Result<(&'a str, &'a str)> {
    let Some((proto, hook)) = selector.split_once(':') else {
        let sid = tail.split_once('(').and_then(|(_, opts)| crate::rules::rule_options(opts)
            .filter_map(|o| o.split_once(':')).find(|(k, _)| k.trim() == "sid"))
            .and_then(|(_, v)| crate::rules::signature_number(v.trim()).ok()).unwrap_or(0);
        bail!("rule {sid} is loaded as a firewall rule, but does not specify an explicit hook");
    };
    let unsupported = |why: &str| anyhow::anyhow!(
        "{why}\nError: detect-parse: protocol \"{proto}\" does not support hook \"{hook}\"");
    if crate::inventory::PACKET.iter().any(|p| p.eq_ignore_ascii_case(proto)) {
        if !matches!(hook, "pre_stream" | "pre_flow" | "flow_start" | "all") {
            return Err(unsupported(&format!("unknown pkt hook {hook}")))
        }
        return Ok((proto, hook))
    }
    ensure!(!hook.is_empty(), "invalid protocol specification '{proto}'");
    let substate = matches!(proto, "http2" | "doh2");
    let (name, progress) = if let Some((kind, state)) = hook.split_once(':') {
        if state.is_empty() {
            return Err(unsupported(&format!("invalid hook specification '{kind}'")))
        }
        if !substate {
            return Err(unsupported("sub states currently only supported for http2 and doh2"))
        }
        if !matches!(kind, "stream" | "global") {
            return Err(unsupported(&format!(
                "unknown {proto} tx type specification '{kind}': valid values are 'stream' and 'global'")))
        }
        (&selector[..proto.len() + 1 + kind.len()], state)
    } else if substate {
        return Err(unsupported(&format!(
            "protocol {proto} requires a substate specification: {proto}:<sub_state>:{hook}")))
    } else { (proto, hook) };
    ensure!(!matches!(progress, "pre_stream" | "pre_flow" | "flow_start" | "all"),
        "protocol \"{proto}\" does not support hook \"{hook}\"");
    Ok((name, progress))
}

#[test]
fn packet_filter_policy_is_not_a_rule_hook() {
    let opts = r#"any any -> any any (msg:"ignore sid:8;"; sid:42;)"#;
    assert!(hook_selector("tcp", opts).unwrap_err().to_string().contains("rule 42 "));
    assert_eq!(hook_selector("TCP:all", opts).unwrap(), ("TCP", "all"));
    assert_eq!(hook_selector("http2:stream:<request_headers", opts).unwrap(),
        ("http2:stream", "<request_headers"));
    for invalid in ["tcp:filter", "tcp:request_started", "tls:all", "http2:stream:flow_start"] {
        assert!(hook_selector(invalid, opts).is_err(), "{invalid}");
    }
}

impl Entry {
    fn parse(line: &str, config: &Config, analysis: bool, dir: &Path, catalog: &mut crate::rules::Catalog) -> Result<Self> {
        let (action, rest) = line.split_once(char::is_whitespace).context("missing firewall action")?;
        let (selector, tail) = rest.trim_start().split_once(char::is_whitespace).context("missing rule header")?;
        let (name, hook) = hook_selector(selector, tail)?;
        let (action, alert) = if let Some(action) = action.strip_suffix(",alert") {
            (action, true)
        } else {
            (action, tail.split_once('(').is_some_and(|(_, opts)| opts.split(';').any(|v| v.trim() == "alert")))
        };
        if matches!(action, "config" | "config:packet") && hook == "pre_flow" {
            let (header, options) = tail.split_once('(').context("missing config options")?;
            let options = options.strip_suffix(')').context("missing closing parenthesis")?;
            let mut disabled = false;
            let mut kept = Vec::new();
            for option in crate::rules::rule_options(options) {
                if let Some(value) = option.strip_prefix("config:") {
                    let terms = value.split(',').flat_map(str::split_whitespace).collect::<Vec<_>>();
                    ensure!(!disabled && terms == ["tracking", "disable", "type", "flow", "scope", "packet"],
                        "unsupported pre_flow configuration");
                    disabled = true;
                } else { kept.push(option); }
            }
            ensure!(disabled, "missing pre_flow tracking configuration");
            let text = format!("alert {name} {header}({};)", kept.join("; "));
            let mut rule = Rule::compile_hook(&text, config, dir, analysis, catalog, None)?;
            rule.config_action = true;
            rule.noalert = !alert;
            let policy = Policy { pass: None, bypass: false, block: false, reject: None, scope: Scope::Packet, alert,
                text: action.to_string() };
            return Ok(Self { hook: Hook::PreFlow, rule, policy, source: line.to_string() })
        }
        if hook == "pre_flow" {
            let rule = Rule::compile(&format!("alert {name} {tail}"), config)?;
            ensure!(!rule.vars.reads_bits(),
                r#"rule {} uses hook "pre_flow", but keyword "flowbits" doesn't support this hook"#, rule.sid);
            let scope = action.split_once(':').context("missing action scope")?.1;
            ensure!(matches!(scope, "packet" | "hook"),
                "rule {}: action scope (\"{scope}\") is not valid for the \"pre_flow\" hook. Valid scopes: packet/hook", rule.sid);
        }
        if let Some((_, opts)) = tail.split_once('(') {
            for opt in crate::rules::rule_options(opts) {
                let key = opt.split(':').next().unwrap().trim();
                match key {
                    "http2.frametype" | "http2.errorcode" | "http2.priority" | "http2.window" |
                    "http2.settings" | "http2.size_update" | "filesize" | "hostbits" |
                    "app-layer-event" | "app-layer-state" | "dns.rrtype" | "dns.rcode" |
                    "dhcp.leasetime" | "dhcp.renewal_time" | "dhcp.rebinding_time" |
                    "ike.exchtype" | "ike.nonce_payload_length" | "ike.key_exchange_payload_length" |
                    "ike.chosen_sa_attribute" | "krb5_msg_type" | "krb5_err_code" |
                    "krb5.ticket_encryption" | "enip_command" | "cip_service" |
                    "enip.status" | "enip.cip_status" | "enip.cip_extendedstatus" |
                    "enip.cip_class" | "enip.cip_instance" | "enip.cip_attribute" |
                    "enip.protocol_version" | "enip.capabilities" | "enip.device_type" |
                    "enip.identity_status" | "enip.product_code" | "enip.revision" |
                    "enip.vendor_id" | "enip.state" | "enip.serial" |
                    "mqtt.type" | "mqtt.reason_code" | "mqtt.protocol_version" | "mqtt.qos" |
                    "mqtt.flags" | "mqtt.connect.flags" | "mqtt.connack.session_present" |
                    "dcerpc.opnum" | "dce_opnum" | "dcerpc.iface" | "dce_iface" |
                    "dnp3_func" | "dnp3_obj" | "dnp3.ind" | "dnp3_ind" |
                    "modbus" | "modbus.function" | "modbus.subfunction" | "modbus.exception_code" |
                    "modbus.unit_id" | "modbus.transaction_id" | "modbus.protocol_id" |
                    "modbus.read.address" | "modbus.read.quantity" | "modbus.write.address" |
                    "modbus.write.value" | "modbus.write.quantity" |
                    "websocket.flags" | "websocket.mask" | "websocket.opcode" |
                    "ldap.request.operation" | "ldap.bind_request.version" | "ldap.bind_request.authentication" |
                    "ldap.responses.count" | "ldap.responses.operation" | "ldap.responses.result_code" |
                    "rfb.sectype" | "rfb.secresult" |
                    "template" | "smb.version" | "nfs_version" | "nfs.version" | "nfs_procedure" => {
                        crate::rules::log_load(config, &format!(
                            "Warning: detect-parse: keyword '{key}' has not been tested for firewall rules"))?;
                    }
                    "replace" => bail!("keyword 'replace' is not supported in firewall mode"),
                    "detection_filter" | "threshold" => bail!("keyword '{key}' is not supported with firewall rules"),
                    _ => {}
                }
            }
        }
        let parts = tail.split_once('(').and_then(|(header, opts)| opts.strip_suffix(')').map(|s| (header, s)));
        let cleaned;
        let mut bypass = false;
        let tail = if let Some((header, opts)) = parts.filter(|(_, opts)| crate::rules::rule_options(opts).any(|v| v == "bypass")) {
            ensure!(action.split(',').next() == Some("accept:flow"),
                "keyword 'bypass' is only supported in firewall rules with 'accept:flow'");
            bypass = true;
            let options = crate::rules::rule_options(opts).filter(|v| *v != "bypass").collect::<Vec<_>>();
            cleaned = format!("{header}({};)", options.join("; "));
            &cleaned
        } else { tail };
        let mut policy = Policy::parse(action, alert)?;
        if let Some(suffix) = policy.text.strip_prefix("reject:") {
            policy.text = format!("rejectsrc:{suffix}");
        }
        policy.bypass = bypass;
        let mut hook = match hook {
            "pre_flow" => Hook::PreFlow,
            "pre_stream" => Hook::PreStream,
            "flow_start" | "all" => Hook::Packet { first: hook == "flow_start" },
            state => {
                if name == "http_any" { crate::config::protocols::validate(config, name)?; }
                let protocol = Protocol::parse(name)?;
                let prior = state.starts_with('<');
                let state = state.strip_prefix('<').unwrap_or(state);
                // Every protocol accepts the generic start and completion
                // names, even when the parser names its phases differently.
                let (dir, index) = (0..2).find_map(|dir| {
                    if state == H2_GLOBAL[dir][0] { return Some((dir, 0)) }
                    if state == H2_GLOBAL[dir][1] { return Some((dir, protocol.registered(dir).count() - 1)) }
                    protocol.names(dir).iter().position(|s| *s != "unknown" && *s == state).map(|i| (dir, i))
                }).with_context(|| {
                    let (proto, hook) = selector.split_once(':').unwrap();
                    format!("protocol \"{proto}\" does not support hook \"{hook}\"")
                })?;
                if let Some((_, opts)) = parts {
                    for value in crate::rules::rule_options(opts).filter_map(|o| o.strip_prefix("app-layer-state:")) {
                        // These parsers provide generic hook names but
                        // no named state lookup for app-layer-state. The
                        // reference only reports the signature rejection.
                        if matches!(protocol, Protocol::Message(_) | Protocol::H2Stream | Protocol::H2Global |
                                Protocol::DohStream | Protocol::DohGlobal) {
                            return Err(crate::Reported("unknown app-layer-state".into()).into())
                        }
                        validate_state(protocol.names(dir), value.trim())?;
                    }
                }
                Hook::App { protocol, dir, index, prior }
            }
        };
        ensure!(policy.scope != Scope::Tx || matches!(hook, Hook::App { .. }),
            "transaction scope requires an application hook");
        let name = name.split(':').next().unwrap();
        let request = matches!(hook, Hook::App { protocol: Protocol::Http | Protocol::HttpAny | Protocol::H2Stream | Protocol::DohStream, dir: 0, .. });
        // A Lua predicate on an explicit TLS phase must run with the
        // transaction rather than as an unrestricted packet script.
        let header = if matches!(hook, Hook::App { protocol: Protocol::H2Global | Protocol::H2Stream |
                Protocol::DohGlobal | Protocol::DohStream, .. }) {
            // Bind the inspection direction and progress at compile
            // time. The firewall retains the early-accept modifier.
            selector.replace(":<", ":")
        } else if matches!(hook, Hook::App { protocol: Protocol::Tls, .. }) &&
                parts.is_some_and(|(_, opts)| crate::rules::rule_options(opts).any(|o| o.starts_with("lua:"))) {
            selector.strip_prefix("tls:<").map(|s| format!("tls:{s}")).unwrap_or_else(|| selector.to_string())
        } else { name.to_string() };
        let mut rule = Rule::compile_hook(&format!("alert {header} {tail}"), config, dir, analysis, catalog,
            matches!(hook, Hook::App { .. }).then_some(request))?;
        if let Hook::App { protocol, dir, index, .. } = hook {
            ensure!(rule.enip_frame().is_none(), "unsupported ENIP frame in application policy");
            ensure!(policy.scope != Scope::Packet || crate::config::transports(config, name)?[0].enabled(),
                "rule {} uses action scope \"packet\" for an non-UDP app hook", rule.sid);
            if matches!(protocol, Protocol::Message(_)) {
                rule.bind_message_hook(config, dir != 0, index)?;
            }
        }
        if let Hook::App { protocol: Protocol::H2Stream | Protocol::DohStream, dir, .. } = &mut hook {
            if rule.h2_response_body() { *dir = 1; }
        }
        if analysis { rule.noalert = !policy.alert; }
        ensure!(rule.script.is_none() || matches!(hook, Hook::App { protocol: Protocol::Tls, .. }),
            "unsupported firewall lua script");
        ensure!(rule.threshold.is_none(), "unsupported firewall threshold");
        Ok(Self { hook, policy, rule, source: line.to_string() })
    }
}

pub struct Firewall {
    pub after_detection: bool,
    pub has_pre_flow: bool,
    pre_stream: Option<Policy>,
    entries: Vec<Entry>,
    h2_order: Vec<usize>,
    missing_hooks: [Vec<usize>; 2],
    pub(crate) imap_groups: [bool; 2],
    pub(crate) streams: crate::rules::FirewallStreams,
    packet: Policy,
    defaults: BTreeMap<String, Policy>,
    app_alert: Rule,
    packet_alert: Rule,
}

#[derive(Default, Clone, Debug, PartialEq, serde::Serialize)]
pub struct Counters {
    accepted: u64,
    blocked: u64,
    rejected: u64,
    discarded_alerts: u64,
    #[serde(skip)]
    logged: u8,
    #[serde(skip)]
    preempted: u64,
    drop_reason: BTreeMap<&'static str, u64>,
    #[serde(skip)]
    frame: Option<(u64, Option<&'static str>)>,
    #[serde(skip)]
    pre_flow_match: Option<(u64, usize)>,
    #[serde(skip)]
    pub(crate) stream_alert: Option<u64>,
}

#[derive(Default, PartialEq)]
pub(crate) enum Filter {
    #[default]
    Early,
    Pending,
    Inspected,
    Carrier,
}

#[derive(Default, PartialEq)]
pub struct State {
    pub app_error: bool,
    pub pass_flow: bool,
    pub pass_packet: bool,
    pub td_packet_drop: bool,
    pub td_drop_reason: Option<&'static str>,
    pub hook_drop_reason: Option<&'static str>,
    pub accepted: bool,
    pub blocked: bool,
    pub(crate) stream_stopped: bool,
    pub http_td_limit: Option<usize>,
    pub(crate) skip_app: bool,
    pub(crate) filter: Filter,
    pub(crate) skipped_udp_probe: bool,
    stream_end: bool,
    pub timeout: bool,
    ssh_flushed: bool,
    hooks: Option<Box<Hooks>>,
}

// Keep packet disposition inline. Only application firewall hooks and
// rules that set transaction bits need per-transaction bookkeeping.
#[derive(Default, PartialEq)]
pub(crate) struct Hooks {
    ssh_kex: [bool; 2],
    ssh_resume: [usize; 2],
    tls_pending: [bool; 2],
    tls_resume: [usize; 2],
    pub http_accepted: std::collections::BTreeSet<usize>,
    pub http_bits: BTreeMap<usize, std::collections::BTreeSet<String>>,
    accepted_tx: Option<(Protocol, usize)>,
    next: [usize; 2],
    tx: [Option<(Protocol, usize)>; 2],
}

impl State {
    pub(crate) fn hooks(&self) -> &Hooks {
        static EMPTY: std::sync::LazyLock<Hooks> = std::sync::LazyLock::new(Hooks::default);
        match &self.hooks { Some(value) => value, None => &EMPTY }
    }

    pub(crate) fn hooks_mut(&mut self) -> &mut Hooks {
        self.hooks.get_or_insert_with(Box::default)
    }

    pub(crate) fn forget_http(&mut self, id: usize) {
        if let Some(hooks) = &mut self.hooks {
            hooks.http_accepted.remove(&id);
            hooks.http_bits.remove(&id);
        }
    }
}

#[test]
fn http_hook_storage_is_private_and_lazy() {
    let mut state = State::default();
    state.forget_http(3);
    assert!(state.hooks().http_bits.is_empty() && state.hooks.is_none());
    state.hooks_mut().http_accepted.insert(3);
    state.hooks_mut().http_bits.entry(3).or_default().insert("bit".into());
    state.hooks_mut().http_accepted.insert(4);
    assert!(State::default().hooks().http_accepted.is_empty());
    state.forget_http(3);
    assert!(state.hooks().http_bits.is_empty());
    assert_eq!(state.hooks().http_accepted.iter().copied().collect::<Vec<_>>(), [4]);
}

#[derive(Clone, Copy)]
pub enum Message<'a> {
    Dns(u64, &'a crate::dns::Message),
    Dnp3(&'a crate::dnp3::Transaction),
    Datagram(&'a crate::datagram::Message),
    Dhcp(&'a crate::dhcp::parser::DHCPMessage),
    Tftp(&'a crate::tftp::Request),
    Ike(&'a crate::ike::Transaction),
    Quic(u64, &'a crate::quic::Transaction),
    Sip(&'a crate::sip::Message),
    Krb(&'a crate::krb::Transaction),
    Enip(&'a crate::enip::Transaction),
    Mqtt(&'a crate::mqtt::Transaction),
    Dcerpc(&'a crate::dcerpc::Call),
    Smb(crate::smb::PolicyTransaction<'a>),
    Nfs(&'a crate::nfs::Transaction),
    Modbus(&'a crate::modbus::Transaction),
    Pgsql(&'a crate::pgsql::PgsqlTransaction),
    Rdp(&'a crate::rdp::Transaction),
    Pop3(&'a crate::pop3::Transaction),
    Rfb(&'a crate::rfb::RFBTransaction, bool),
    Websocket(&'a crate::websocket::Transaction),
    Ldap(&'a crate::ldap::Transaction),
    Template(&'a crate::template::Transaction),
}

struct MessageInspection<'a> {
    protocol: Protocol,
    id: u64,
    complete: bool,
    status: Option<&'a MessageStatus>,
}

impl<'a> Message<'a> {
    // Keep the zero-based ID, progress and policy state together.
    // One-shot messages do not need storage for a later update.
    fn inspection(self, flow: &Flow, dir: usize) -> MessageInspection<'a> {
        let (app, id, complete, status) = match self {
            Self::Dns(id, msg) => (App::dns(msg.kind), id, true, None),
            Self::Dnp3(tx) => (App::Dnp3, tx.tx_num - 1, tx.done || tx.flood_done, Some(&tx.policy)),
            Self::Datagram(tx) => (App::datagram(tx.protocol), flow.transactions - 1, true, None),
            Self::Dhcp(_) => (App::Dhcp, flow.transactions - 1, true, None),
            Self::Tftp(_) => (App::Tftp, flow.transactions - 1, true, None),
            Self::Ike(tx) => (App::Ike, tx.id, true, None),
            Self::Quic(id, _) => (App::Quic, id, true, None),
            Self::Sip(tx) => (App::Sip, tx.id, true, None),
            Self::Krb(tx) => (App::Krb, tx.id, true, None),
            Self::Enip(tx) => (App::Enip, tx.id, true, Some(&tx.policy)),
            Self::Mqtt(tx) => (App::Mqtt, tx.id, tx.complete, Some(&tx.policy)),
            Self::Dcerpc(tx) => (App::Dcerpc, tx.id, tx.complete[dir], Some(&tx.policy)),
            Self::Smb(tx) => (App::Smb, tx.id, tx.complete, Some(tx.policy)),
            Self::Nfs(tx) => (App::Nfs, tx.id - 1, tx.progress(dir), Some(&tx.policy)),
            Self::Modbus(tx) => (App::Modbus, tx.id - 1, tx.response.is_some(), Some(&tx.policy)),
            Self::Pgsql(tx) => (App::Pgsql, tx.tx_id - 1, tx.complete(dir), Some(&tx.policy)),
            Self::Rdp(tx) => (App::Rdp, tx.id - 1, true, None),
            Self::Pop3(tx) => (App::Pop3, tx.id, tx.ready(dir), Some(&tx.policy)),
            Self::Rfb(tx, complete) => (App::Rfb, 0, complete, Some(&tx.policy)),
            Self::Websocket(tx) => (App::Websocket, tx.id, true, None),
            Self::Ldap(tx) => (App::Ldap, tx.id as u64, tx.complete, Some(&tx.policy)),
            Self::Template(tx) => (App::Template, tx.id, tx.response.is_some(), Some(&tx.policy)),
        };
        MessageInspection { protocol: Protocol::Message(app), id, complete, status }
    }
}

#[derive(Clone, Copy)]
pub struct Event<'a> {
    pub flow: &'a Flow,
    pub packet: &'a Packet<'a>,
    pub reverse: bool,
    pub number: Option<u64>,
    pub rule: &'a Rule,
    pub hook: &'a str,
    pub policy: &'a str,
    pub blocked: bool,
    pub verdict_drop: bool,
    pub default: bool,
    pub protocol: Option<&'static str>,
    pub message: Option<Message<'a>>,
    pub imap: Option<crate::imap::Inspection<'a>>,
    pub tx: Option<usize>,
}

/// A frame without a decoded IP tuple can still hit a firewall policy.
#[derive(Clone, Copy)]
pub struct LinkDrop<'a> {
    pub wire: crate::decoder_events::Wire<'a>,
    pub context: crate::decode::Context,
    pub reason: &'static str,
    pub rule: Option<&'a Rule>,
}

pub struct Decision<'a> {
    policy: &'a Policy,
    rule: &'a Rule,
    hook: String,
    tx: Option<usize>,
    default: bool,
    applied: bool,
    message: Option<Message<'a>>,
    imap: Option<crate::imap::Inspection<'a>>,
}

fn order_transactions(queue: &mut Vec<(usize, Decision<'_>)>, end: Option<usize>) {
    // Sort only after applying rule side effects in parser order.
    // The alerting default has the first signature ID. For equal
    // IDs the newest transaction is visited first. The final
    // action of the last transaction closes this packet table.
    let last = queue.last().filter(|(_, d)| d.tx == end && (!d.default || d.policy.alert))
        .map(|(rank, d)| (*rank, d.tx));
    queue.sort_by_key(|(rank, d)| (if d.default && d.policy.alert { 0 } else { *rank },
        std::cmp::Reverse(d.tx)));
    if let Some(last) = last {
        if let Some(index) = queue.iter().rposition(|(rank, d)| (*rank, d.tx) == last) {
            queue.truncate(index + 1);
        }
    }
}

/// Owned by each outstanding transaction. Alerts borrow the decoded
/// transaction until the whole packet has its verdict. Only these bits
/// change while the queue holds those borrows.
#[derive(Debug, Default)]
pub(crate) struct MessageStatus {
    accepted: std::cell::Cell<bool>,
    start: [std::cell::Cell<StartInspection>; 2],
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
enum StartInspection {
    #[default]
    Pending,
    Matched,
    Advanced,
    Exhausted,
}

#[derive(Default)]
struct MessageQueue<'a> {
    decisions: Vec<(usize, Decision<'a>)>,
    fallback: Option<Decision<'a>>,
    end: Option<usize>,
}

impl MessageQueue<'_> {
    pub fn apply(mut self, flow: &mut Flow, packet: &Packet, reverse: bool,
                 counts: &mut Stats, output: &mut impl Sink) -> io::Result<bool> {
        // A default drop is immediate. Closing the alert table on a
        // later accept must not erase that verdict for an earlier tx.
        let silent_drop = self.decisions.iter().position(|(_, d)|
            d.default && d.policy.block && !d.policy.alert).map(|i| self.decisions.remove(i));
        order_transactions(&mut self.decisions, self.end.filter(|_| self.fallback.is_none()));
        if let Some(drop) = silent_drop { self.decisions.push(drop); }
        if let Some(fallback) = self.fallback { self.decisions.push((usize::MAX, fallback)); }
        // A parser-change flush is detached from the wire packet.
        // Only immediate defaults and flow actions set its DROP flag.
        let drop = self.decisions.iter().any(|(_, decision)| decision.policy.block &&
            (!flow.protocol_switching || decision.default || decision.policy.scope == Scope::Flow));
        for (_, decision) in self.decisions {
            if decision.apply_verdict(flow, packet, reverse, counts, output, drop)? { return Ok(true) }
            if flow.firewall.accepted || decision.policy.scope == Scope::Packet { break }
        }
        Ok(false)
    }
}

impl Decision<'_> {
    // A pre-stream bypass skips detection after the current packet has
    // updated TCP. Subsequent packets skip both through flow.bypassed.
    pub fn stops_stream(&self) -> bool { self.policy.block }
    pub(crate) fn alerts(&self) -> bool { self.policy.alert }

    pub fn apply(&self, flow: &mut Flow, packet: &Packet, reverse: bool, counts: &mut Stats,
             output: &mut impl Sink) -> io::Result<bool> {
        self.apply_verdict(flow, packet, reverse, counts, output, self.policy.block)
    }

    fn log(&self, flow: &mut Flow, packet: &Packet, reverse: bool, counts: &mut Stats,
           output: &mut impl Sink, verdict_drop: bool) -> io::Result<()> {
        let blocked = self.policy.block;
        if self.policy.alert {
            if !flow.firewall.stream_end {
                if counts.firewall.logged >= flow.alert_limit {
                    counts.firewall.discarded_alerts += 1;
                    return Ok(())
                }
                counts.firewall.logged += 1;
            }
            // A pre-stream packet drop leaves the alert on the packet
            // for the regular firewall detection pass. Both passes
            // account the queue, but the output stage runs once.
            counts.alerts += if self.hook == "packet:pre_stream" && blocked &&
                self.policy.scope == Scope::Packet { 2 } else { 1 };
            flow.alerted = true;
            output.firewall(Event { flow, packet, reverse, number: (!flow.firewall.stream_end).then_some(counts.packets), rule: self.rule,
                default: self.default, hook: &self.hook, message: self.message, imap: self.imap, policy: &self.policy.text, blocked, verdict_drop, tx: self.tx,
                protocol: if let Some(app) = flow.starttls_protocol().filter(|_| flow.tls.is_none()) { Some(app.name()) }
                else if self.imap.is_some() || flow.imap.is_some() { Some("imap") }
                else if flow.smtp.is_some() { Some("smtp") }
                else if flow.ftp.is_some() { Some("ftp") }
                else if packet.proto == crate::decode::Protocol::Udp || flow.dns.is_some() ||
                        Protocol::tcp_message(flow.detection.current()) {
                    match flow.detection.current() {
                        App::Unknown if packet.proto == crate::decode::Protocol::Udp &&
                            !flow.firewall.skipped_udp_probe => Some(App::Failed.name()),
                        App::Unknown => None,
                        app => Some(app.name()),
                    }
                }
                else if flow.ssh.is_some() || packet.payload.starts_with(b"SSH-") { Some("ssh") }
                else if flow.tls.is_some() { Some("tls") }
                else if flow.http2.is_some() { Some("http2") }
                else if flow.http.is_some() || flow.detection.expecting_websocket() { Some("http") }
                else if !blocked && packet.proto == crate::decode::Protocol::Tcp {
                    if packet.payload.starts_with(&[22, 3]) { Some("tls") }
                    else if crate::http::looks_like_http(packet.payload) { Some("http") }
                    else { None }
                } else { None } })?;
        }
        Ok(())
    }

    fn apply_verdict(&self, flow: &mut Flow, packet: &Packet, reverse: bool, counts: &mut Stats,
                     output: &mut impl Sink, verdict_drop: bool) -> io::Result<bool> {
        let blocked = self.policy.block;
        if let Some(reject) = self.policy.reject { flow.packet_reject = Some(reject); }
        match self.policy.pass {
            Some(Scope::Flow) => flow.firewall.pass_flow = true,
            Some(Scope::Packet) => flow.firewall.pass_packet = true,
            _ => {}
        }
        if self.policy.scope == Scope::Flow {
            if blocked {
                flow.firewall.blocked = true;
                // EOF decisions apply to the flow summary after pending
                // transactions have been delivered to the loggers.
                if !flow.firewall.timeout { flow.action = Some(Action::Drop); }
            } else if !counts.firewall.parser_drop(counts.packets) {
                flow.firewall.accepted = true;
            }
        }
        if self.policy.bypass && !packet.is_error() {
            flow.bypassed = true;
            if packet.context.gre.is_none() { counts.bypass_starts += 1; }
        }
        if !self.applied { self.rule.vars.apply(&mut flow.vars); }
        self.log(flow, packet, reverse, counts, output, verdict_drop)?;
        if blocked && !flow.firewall.timeout && !flow.protocol_switching {
            if self.policy.scope == Scope::Flow {
                crate::ssh::flush(flow, Some(counts.packets), output)?;
            }
            let (reason, counter) = if self.hook == "packet:pre_stream" && !self.default {
                ("firewall pre stream hook", "pre_stream_hook")
            } else { match (self.default, self.tx) {
                (false, _) => ("firewall rules", "rules"),
                (true, None) => ("firewall default packet policy", "default_packet_policy"),
                (true, Some(_)) => ("firewall default app policy", "default_app_policy"),
            }};
            let reason = if flow.firewall.filter == Filter::Carrier { "tunnel packet drop" } else { reason };
            flow.firewall.hook_drop_reason = Some(reason);
            counts.firewall.decide(counter, self.policy.reject.is_some());
            let first = self.policy.scope == Scope::Flow && !std::mem::replace(&mut flow.drop_logged[usize::from(reverse)], true);
            output.dropped(DropEvent { interface: None, timestamp_carry: flow.end_carry, reject: None, time: flow.end, number: counts.packets, packet,
                tracked: Some((flow, reverse)), rule: self.policy.alert.then_some(self.rule),
                first: first || !self.default, tx: self.tx.map(crate::driver::DropTransaction::Matched), reason: Some(reason) })?;
        }
        Ok(blocked)
    }
}

impl Counters {
    // Worker frames have independent packet cursors. Only verdict
    // totals and their reasons belong in a combined sample.
    pub(crate) fn merge(&mut self, part: &Self) {
        self.accepted += part.accepted;
        self.blocked += part.blocked;
        self.rejected += part.rejected;
        self.preempted += part.preempted;
        self.discarded_alerts += part.discarded_alerts;
        for (&reason, count) in &part.drop_reason {
            *self.drop_reason.entry(reason).or_default() += count;
        }
    }

    pub fn blocked(&self) -> u64 { self.blocked + self.rejected + self.preempted }

    // A synthetic flow drop prevents dispatch of the wire packet.
    // Neither packet receives an independent firewall verdict.
    fn preempt(&mut self) {
        if self.mark_blocked("synthetic") {
            self.accepted -= 1;
            self.preempted += 1;
        }
    }

    pub fn block(&mut self, reason: &'static str) { self.decide(reason, false); }

    fn mark_blocked(&mut self, reason: &'static str) -> bool {
        let Some((_, blocked)) = &mut self.frame else { return false };
        if blocked.is_some() { return false }
        *blocked = Some(reason);
        true
    }

    // A later filter can still alert, but the stream error already
    // owns the IPS verdict. Do not also charge it as a firewall drop.
    pub fn stream_error(&mut self) {
        self.mark_blocked("stream_error");
    }

    // Parser and firewall actions share the same wire verdict.
    // An application error can drop a packet before a later hook
    // accepts or blocks the flow.
    pub(crate) fn parser_error(&mut self, number: u64) {
        if self.frame == Some((number, None)) { self.mark_blocked("app_error"); }
    }

    fn parser_drop(&self, number: u64) -> bool {
        self.frame == Some((number, Some("app_error")))
    }

    pub fn pre_flow_drop(&self, number: u64) -> bool {
        self.frame == Some((number, Some("pre_flow_hook")))
    }

    pub fn decide(&mut self, reason: &'static str, reject: bool) {
        if !self.mark_blocked(reason) { return }
        self.accepted -= 1;
        if reject { self.rejected += 1; } else { self.blocked += 1; }
        *self.drop_reason.entry(reason).or_default() += 1;
    }

    pub fn start(&mut self, number: u64) {
        // Tunnels can evaluate both the child and its carrier. Capture
        // statistics have one final verdict per wire packet.
        if self.frame.is_some_and(|(previous, _)| previous == number) { return }
        self.frame = Some((number, None));
        self.logged = 0;
        if self.drop_reason.is_empty() {
            for name in ["rules", "flow_drop", "pre_stream_hook", "pre_flow_hook", "default_packet_policy", "default_app_policy"] {
                self.drop_reason.insert(name, 0);
            }
        }
        self.accepted += 1;
    }
}

enum Application<'a> {
    Ftp(&'a crate::ftp::Transaction),
    Transfer(&'a crate::ftp::data::Transfer),
    Http(View<'a>, Option<&'a crate::ranges::Complete>),
    Smtp(&'a crate::smtp::State),
    Tls(&'a crate::tls::State),
    Ssh(&'a crate::ssh::State),
}

impl<'a> Application<'a> {
    fn for_tx(flow: &'a Flow, tx: usize) -> Option<Self> {
        Some(if let Some(state) = &flow.ftp {
            let tx = state.pending.iter().find(|t| t.id == tx)?;
            Application::Ftp(tx)
        } else if let Some(transfer) = &flow.transfer {
            Application::Transfer(transfer)
        } else if let Some(state) = &flow.smtp {
            Application::Smtp(state.transaction(tx)?)
        } else if let Some(state) = &flow.http {
            let view = state.transaction(tx)?;
            Application::Http(view, state.whole(tx))
        } else if let Some(state) = &flow.ssh {
            Application::Ssh(state)
        } else {
            Application::Tls(flow.tls.as_deref()?)
        })
    }

    fn progress(&self, dir: usize, flow: &Flow) -> usize {
        match self {
            Self::Ftp(tx) => usize::from(dir == 0 || tx.finished),
            Self::Transfer(tx) => usize::from(tx.closed || tx.reverse != (dir == 1)),
            Self::Smtp(state) => state.progress[dir],
            Self::Http(tx, _) => {
                let (req, resp) = tx.progress();
                if dir == 0 { req as usize }
                else if flow.detection.expecting_websocket() && crate::http::websocket_upgrade(*tx) {
                    // Finishing HTP for the logger did not deliver a
                    // response body or trailers to protocol inspection.
                    suricata_htp::transaction::HtpResponseProgress::HEADERS as usize
                } else { resp as usize }
            }
            Self::Tls(state) => state.progress(dir, flow.state() == "closed"),
            Self::Ssh(state) => state.sides[dir].progress(),
        }
    }

    fn matches(&self, rule: &Rule, flow: &Flow, dir: usize) -> bool {
        if rule.header.proto.is_some_and(|p| p != flow.proto) { return false }
        match self {
            Self::Ftp(tx) => rule.matches_ftp(flow, tx, dir),
            Self::Transfer(tx) => rule.matches_transfer(flow, tx, dir == 1),
            Self::Smtp(state) => rule.matches_smtp(flow, state, dir),
            Self::Http(tx, whole) => {
                let uploads = crate::multipart::report(*tx, flow.http_limits[0]);
                let extra = crate::http::ExtraEvents::collect(*tx, uploads.as_ref().map_or(0, |r| r.warnings));
                let parts = uploads.as_ref().map(|r| r.parts.as_slice());
                let swf = flow.http.as_ref().and_then(|s| s.swf);
                rule.matches_http(flow, *tx, dir != 0, None, &Default::default(), crate::http::Inspection { whole: *whole, swf, extra, parts, file_data: None, raw_matched: false, body_start: 0 })
            }
            Self::Ssh(_) => !rule.ssh_record() && rule.matches_ssh(flow, dir),
            Self::Tls(state) => rule.matches_tls(flow, state, dir, false),
        }
    }
}

fn check_policy_names(config: &Config, errors: &mut Vec<String>) {
    let mut seen = std::collections::BTreeSet::new();
    for path in config.keys() {
        let Some((proto, rest)) = path.strip_prefix("firewall.policies.app.").and_then(|s| s.split_once('.')) else { continue };
        let key = rest.split('.').next().unwrap();
        if key == "default-policy" || !seen.insert((proto, key)) { continue }
        let hint = match (proto, key) {
            ("tls", "client-in-progress") => "client-started",
            ("tls", "client-hello-done") => "client-hello",
            ("tls", "client-cert-done") => "client-cert",
            ("tls", "client-handshake-done") => "client-data",
            ("tls", "server-in-progress") => "server-started",
            ("tls", "server-hello-done" | "server-handshake-done") => "server-data",
            ("tls", "server-cert-done") => "server-cert",
            ("ssh", "request-in-progress" | "request-banner-wait-eol") => "request-banner",
            ("ssh", "response-in-progress" | "response-banner-wait-eol") => "response-banner",
            ("ssh", "request-banner-done") => "request-kex",
            ("ssh", "response-banner-done") => "response-kex",
            ("ssh", "request-finished") => "request-session",
            ("ssh", "response-finished") => "response-session",
            _ => "",
        };
        let message = format!("firewall policy: key '{key}' under firewall.policies.app.{proto} matches no {proto} state");
        if !hint.is_empty() {
            errors.push(format!("{message}: a state previously named '{key}' was renamed to '{hint}' in this release - use the new name"));
        } else if proto == "http2" {
            let section = rest.split('.').nth(1).is_some_and(|s| s.parse::<usize>().is_err());
            if section && !matches!(key, "stream" | "global") {
                println!("Warning: detect-parse: firewall policy: sub-state section '{key}' under firewall.policies.app.http2 matches no http2 sub-state and is ignored");
            } else if !section {
                println!("Warning: detect-parse: {message} and is ignored");
            }
        } else if let Ok(protocol) = Protocol::parse(proto) {
            let state = key.replace('-', "_");
            if !(0..2).any(|dir| protocol.names(dir).contains(&state.as_str()) || H2_GLOBAL[dir].contains(&state.as_str())) {
                println!("Warning: detect-parse: {message} and is ignored");
            }
        }
    }
}

impl Firewall {
    pub fn load(paths: &[std::path::PathBuf], config: &Config, analysis: bool, strict: Option<&str>,
                keywords: &crate::keywords::Extensions, hosts: &crate::hostbits::Table) -> Result<Self> {
        let mut entries = Vec::new();
        let mut catalog = crate::rules::Catalog::load(config, strict)?;
        catalog.keywords.clone_from(keywords);
        let mut errors = Vec::new();
        for path in paths {
            let input = std::fs::read_to_string(path).with_context(|| path.display().to_string())?;
            let mut pending = String::new();
            for (index, line) in input.lines().map(str::trim_end).enumerate() {
                let line = if pending.is_empty() { line.trim_start() } else { line };
                if line.is_empty() && pending.is_empty() { continue }
                if line.starts_with('#') { continue }
                if let Some(part) = line.strip_suffix('\\') {
                    pending.push_str(part);
                    continue;
                }
                pending.push_str(line);
                // The reference accepts an option list terminated by
                // its final semicolon. Keep the original for firewall.json.
                let mut source = None;
                if pending.trim_end().ends_with(';') && pending.contains('(') {
                    source = Some(pending.clone());
                    pending.push(')');
                }
                match Entry::parse(&pending, config, analysis, path.parent().unwrap_or(Path::new(".")), &mut catalog) {
                    Ok(mut entry) => {
                        if let Some(source) = source { entry.source = source; }
                        entry.rule.bind_hosts(hosts);
                        entries.push(entry);
                    }
                    Err(e) => {
                        let rule = source.as_deref().unwrap_or(&pending);
                        let detail = if e.is::<crate::Reported>() { String::new() }
                            else if crate::rules::flowbits_error(&e) { format!("Error: detect-flowbits: {e}\n") }
                            else { format!("Error: detect-parse: {e:#}\n") };
                        errors.push(format!("{detail}Error: detect: error parsing signature \"{rule}\" from file {} at line {}",
                            path.display(), index + 1));
                    }
                }
                pending.clear();
            }
            ensure!(pending.is_empty(), "unfinished rule in {}", path.display());
        }
        check_policy_names(config, &mut errors);
        if let Some(action) = config.get("firewall.policies.packet.pre-flow.0") {
            if let Some((_, scope)) = action.split_once(':') {
                if !matches!(scope, "packet" | "hook") {
                    errors.push(format!("firewall.policies.packet.pre-flow: action scope (\"{scope}\") is not valid. Valid scopes: packet/hook"));
                }
            }
        }
        let packet = Policy::load(config, &["packet.filter", "packet.default-policy", "default-policy"], "drop:packet");
        if let Err(e) = &packet { errors.push(e.to_string()); }
        if analysis || !errors.is_empty() {
            let summary = format!("Info: detect: {} rule files processed. {} rules successfully loaded, {} rules failed, 0 rules skipped", paths.len(), entries.len(), errors.len());
            for error in &mut errors {
                if !error.starts_with("Error: ") { error.insert_str(0, "Error: detect: "); }
            }
            let messages = errors.join("\n");
            if errors.is_empty() {
                crate::rules::log_load(config, &summary)?;
            } else {
                crate::rules::log_load(config, &format!("{messages}\n{summary}"))?;
                return Err(crate::Reported(messages).into());
            }
        }
        crate::threshold::validate_firewall(config, &entries.iter().map(|e| (e.rule.gid, e.rule.sid)).collect())?;
        let packet = packet?;
        let mut defaults = BTreeMap::new();
        for &protocol in Protocol::ALL {
            let name = match protocol {
                Protocol::Http => "http1",
                Protocol::HttpAny => "http",
                Protocol::DohStream | Protocol::DohGlobal => "doh2",
                Protocol::H2Stream | Protocol::H2Global => "http2",
                _ => protocol.name(),
            };
            for dir in 0..2 {
                for state in protocol.registered(dir) {
                    let key = format!("{}:{state}", protocol.name());
                    let legacy = state.replace("_in_progress", "_started").replace("client_", "request_").replace("server_", "response_").replace("_finished", "_complete");
                    let section = if matches!(protocol, Protocol::Http | Protocol::HttpAny) { name.to_string() }
                        else { protocol.name().replace(':', ".") };
                    let paths = [&format!("app.{section}.{}", state.replace('_', "-"))[..],
                        &format!("app.{name}.{}", state.replace('_', "-")),
                        &format!("app.{name}.{}", legacy.replace('_', "-")),
                        &format!("app.{section}.default-policy"),
                        &format!("app.{name}.default-policy"), "app.default-policy", "default-policy"];
                    defaults.insert(key, Policy::load(config, &paths, "drop:flow")?);
                }
            }
        }
        let default_rule = |name, sid| Rule::compile(&format!(
            "alert ip any any -> any any (msg:\"SURICATA FW default {name} policy\"; sid:{sid}; rev:1;)"), config);
        let after_detection = packet.alert || packet.block && packet.scope == Scope::Packet || entries.iter().any(|entry|
            (matches!(entry.hook, Hook::Packet { .. }) && (entry.policy.alert || entry.rule.tests_protocol() ||
                entry.policy.block && entry.policy.scope == Scope::Packet)) ||
            matches!(entry.hook, Hook::App { protocol: Protocol::Ssh | Protocol::DohGlobal | Protocol::DohStream, .. }) ||
            matches!(entry.hook, Hook::App { protocol: Protocol::Message(app), .. } if Protocol::tcp_message(app)));
        let has_pre_flow = entries.iter().any(|e| matches!(e.hook, Hook::PreFlow));
        let pre_stream = entries.iter().any(|e| matches!(e.hook, Hook::PreStream)).then(||
            Policy::load(config, &["packet.pre-stream", "packet.default-policy", "default-policy"],
                "accept:hook")).transpose()?;
        // A less-than hook needs a prefilter at each earlier stage.
        // If a stage is unnamed, the reference cannot register that
        // directional packet group. The packet default then applies.
        let mut missing_hooks: [Vec<usize>; 2] = Default::default();
        let mut imap_groups = [false; 2];
        let mut streams = crate::rules::FirewallStreams::default();
        for (id, entry) in entries.iter().enumerate() {
            if let Hook::App { protocol, dir, .. } = entry.hook {
                if protocol == Protocol::Imap { imap_groups[dir] = true; }
                streams.add(&entry.rule, dir);
            }
            if let Hook::App { prior: true, protocol, dir, index } = entry.hook {
                if protocol.names(dir)[..index].contains(&"unknown") {
                    missing_hooks[dir].push(id);
                }
            }
        }
        // The same transaction can have both DoH2 and HTTP/2
        // candidates. Preserve source order for engine analysis, and
        // use protocol ID, progress, then source order at runtime.
        let mut h2_order: Vec<_> = entries.iter().enumerate().filter_map(|(id, entry)| {
            let Hook::App { protocol, index, .. } = entry.hook else { return None };
            let outer = match protocol {
                Protocol::DohStream | Protocol::DohGlobal => false,
                Protocol::H2Stream | Protocol::H2Global => true,
                _ => return None,
            };
            Some((outer, index, id))
        }).collect();
        h2_order.sort_unstable();
        let h2_order = h2_order.into_iter().map(|(_, _, id)| id).collect();
        Ok(Self { after_detection, has_pre_flow, pre_stream, entries, h2_order, missing_hooks, imap_groups, streams, packet, defaults, packet_alert: default_rule("packet", 2201000)?,
            app_alert: default_rule("app", 2201001)? })
    }

    pub fn len(&self) -> usize { self.entries.len() }

    pub fn ssh_frames(&self, direction: usize) -> impl Iterator<Item=&Rule> {
        self.entries.iter().filter_map(move |entry| {
            let Hook::App { protocol: Protocol::Ssh, dir, .. } = entry.hook else { return None };
            (direction == dir && entry.rule.ssh_record()).then_some(&entry.rule)
        })
    }

    pub fn uses_ja3(&self) -> bool {
        self.entries.iter().any(|entry| entry.rule.uses_ja3())
    }

    pub(crate) fn magic_databases(&self) -> impl Iterator<Item = &str> {
        self.entries.iter().filter_map(|entry| entry.rule.magic_file.as_deref())
    }

    pub fn http_magic(&self, reverse: bool) -> Option<std::sync::Arc<str>> {
        self.entries.iter().find_map(|entry| entry.rule.http_magic(reverse))
    }

    pub fn http_raw_headers(&self) -> bool {
        self.entries.iter().any(|entry| entry.rule.http_raw_headers())
    }

    pub fn default_packet_drop(&self) -> bool { self.packet.block }

    /// The shutdown flush traverses packet policy without a flow, wire
    /// tuple or verdict. It contributes only to the detection counters.
    pub fn shutdown(&self, counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
        if self.packet.alert {
            counts.alerts += 1;
            output.firewall_shutdown(&self.packet_alert, self.packet.block)?;
        }
        Ok(())
    }

    pub(crate) fn reuse_datasets(&mut self, previous: &Self) {
        crate::rules::reuse_datasets(previous.entries.iter().map(|e| &e.rule),
            self.entries.iter_mut().map(|e| &mut e.rule));
    }

    pub fn save_datasets(&self, no_random: bool) -> Result<()> {
        crate::rules::save_datasets(self.entries.iter().map(|e| &e.rule), no_random)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn pre_flow(&self, packet: &Packet, wire: &crate::decoder_events::Wire, reassembled: bool,
                    counts: &mut Stats, output: &mut impl Sink, rules: &[Rule],
                    tags: &mut crate::tag::Table) -> io::Result<Option<bool>> {
        if !self.has_pre_flow { return Ok(None) }
        let carrier = matches!(counts.firewall.frame, Some((n, Some(_))) if n == counts.packets);
        // Host updates are visible before the packet enters the
        // flow table. Log the original match even if the update makes
        // its test false by the time we know the flow metadata.
        let index = self.entries.iter().position(|e| matches!(e.hook, Hook::PreFlow) &&
            (e.rule.wildcard_pre_flow() || e.rule.matches(packet, None, None) ||
                e.rule.link_matches(*wire, false, &[])) &&
            e.rule.packet_hosts(packet, wire.time.timestamp_micros()));
        counts.firewall.pre_flow_match = index.map(|i| (wire.number, i));
        let entry = index.map(|i| &self.entries[i]);
        // A dropped child sets the parent action before pre-flow. The
        // carrier runs the hook but never acquires a flow.
        let blocked = entry.is_some_and(|e| e.policy.block);
        if !carrier && !blocked && !entry.is_some_and(|e| e.rule.config_action) && packet.proto.wants_flow() {
            return Ok(None)
        }
        if let Some(entry) = entry.filter(|e| e.policy.alert) {
            counts.alerts += 1;
            output.alert(crate::driver::Alert { interface: wire.interface, datagram: None, timestamp_carry: wire.ingress.timestamp_carry, reject: None,
                time: wire.time, frame: wire.frame, link: wire.link, number: wire.number,
                packet, reassembled, dns: None, blocked: entry.policy.block, rule: &entry.rule, tracked: None,
                packet_verdict: None, pre_flow: Some(("packet:pre_flow", &entry.policy.text)), packet_vars: None,
            })?;
        }
        if entry.is_some_and(|e| e.rule.config_action) && !carrier {
            // Disabling tracking still leaves the packet filter and
            // stateless threat detection active for this packet.
            return self.untracked(packet, wire, reassembled, counts, output, rules, tags).map(Some)
        }
        if !blocked && !carrier {
            // The untracked packet still carries this alert into the
            // regular filter. Charge the queue again, as in pre_flow_alert.
            if entry.is_some_and(|e| e.policy.alert) { counts.alerts += 1; }
            return Ok(None)
        }
        counts.firewall.start(counts.packets);
        counts.firewall.decide("pre_flow_hook", entry.is_some_and(|e| e.policy.reject.is_some()));
        output.dropped(DropEvent { interface: wire.interface, timestamp_carry: wire.ingress.timestamp_carry, reject: None, time: wire.time, number: wire.number, packet,
            tracked: None, rule: entry.filter(|e| e.policy.block).map(|e| &e.rule), first: true,
            tx: None, reason: Some(if carrier { "tunnel packet drop" } else { "firewall pre flow hook" }) })?;
        Ok(Some(true))
    }

    fn link_pre_flow(&self, item: crate::driver::LinkEvent, events: &[&str]) -> Option<&Entry> {
        self.entries.iter().find(|e| matches!(e.hook, Hook::PreFlow) && e.rule.hosts.is_empty() && (e.rule.wildcard_pre_flow() ||
            item.context.gre.is_none() && e.rule.link_matches(item.wire, item.arp.is_some(), events)))
    }

    pub fn pre_flow_drop_link(&self, item: crate::driver::LinkEvent, events: &[&str],
                          counts: &mut Stats, output: &mut impl Sink) -> io::Result<bool> {
        let pre = self.link_pre_flow(item, events);
        if !pre.is_some_and(|e| e.policy.block) { return Ok(false) }
        self.inspect_link(item, events, pre, counts, output).map(|(blocked, _)| blocked)
    }

    pub fn link(&self, item: crate::driver::LinkEvent, events: &[&str],
                counts: &mut Stats, output: &mut impl Sink) -> io::Result<(bool, bool)> {
        self.inspect_link(item, events, self.link_pre_flow(item, events), counts, output)
    }

    fn inspect_link(&self, item: crate::driver::LinkEvent, events: &[&str], pre: Option<&Entry>,
                    counts: &mut Stats, output: &mut impl Sink) -> io::Result<(bool, bool)> {
        counts.firewall.start(counts.packets);
        // GRE supplies an ARP body without an inner Ethernet header.
        let matching = |entry: &Entry| item.context.gre.is_none() && entry.rule.hosts.is_empty() &&
            entry.rule.link_matches(item.wire, item.arp.is_some(), events);
        // Non-IP rules also participate in the regular Ethernet group.
        // A pre-flow alert remains queued for the second accounting pass.
        let filter = self.entries.iter().find(|e| matches!(e.hook, Hook::PreFlow | Hook::Packet { first: false })
            && matching(e));
        if pre.is_some_and(|e| e.policy.alert && !e.policy.block) { counts.alerts += 1; }
        let early = pre.map(|e| (&e.policy, &e.rule, "firewall pre flow hook", "pre_flow_hook"));
        let normal = filter.map_or(
            (&self.packet, &self.packet_alert, "firewall default packet policy", "default_packet_policy"),
            |e| (&e.policy, &e.rule, "firewall rules", "rules"));
        for (policy, rule, reason, counter) in early.into_iter().chain([normal]) {
            if policy.alert {
                counts.alerts += 1;
                output.link(crate::driver::LinkEvent { rule: Some(rule), firewall_drop: Some(policy.block), ..item })?;
            }
            if policy.block {
                if item.context.tunnel.is_some() || item.context.gre.is_some() {
                    // The inner verdict is charged to IPS on the wire carrier.
                    // A second filter decision must not count the same packet.
                    if counts.firewall.mark_blocked(counter) { counts.tunnel_filter_drops += 1; }
                } else {
                    counts.firewall.decide(counter, policy.reject.is_some());
                }
                output.firewall_decode_drop(LinkDrop { wire: item.wire, context: item.context, reason,
                    rule: policy.alert.then_some(rule) })?;
            }
            if policy.block || policy.pass.is_some() { return Ok((policy.block, policy.pass.is_some())) }
        }
        Ok((false, false))
    }

    /// Stateless protocols still traverse the packet filter even when
    /// they never enter the flow table.
    #[allow(clippy::too_many_arguments)]
    pub fn untracked(&self, packet: &Packet, wire: &crate::decoder_events::Wire, reassembled: bool,
                     counts: &mut Stats, output: &mut impl Sink, rules: &[Rule],
                    tags: &mut crate::tag::Table) -> io::Result<bool> {
        counts.firewall.start(counts.packets);
        let selected = self.entries.iter().find(|e|
            (matches!(e.hook, Hook::Packet { first: false }) ||
                matches!(e.hook, Hook::PreFlow) && !e.rule.config_action) &&
            e.rule.matches(packet, None, None) && e.rule.packet_hosts(packet, wire.time.timestamp_micros()));
        let hook = if selected.is_some_and(|e| matches!(e.hook, Hook::PreFlow)) {
            "packet:pre_flow"
        } else { "packet:filter" };
        let (policy, rule) = selected.map_or((&self.packet, &self.packet_alert), |e| (&e.policy, &e.rule));
        if policy.alert {
            counts.alerts += 1;
            output.alert(crate::driver::Alert { interface: wire.interface, datagram: None, timestamp_carry: wire.ingress.timestamp_carry, reject: None,
                time: wire.time, frame: wire.frame, link: wire.link, number: wire.number,
                packet, reassembled, dns: None, blocked: policy.block, rule, tracked: None,
                packet_verdict: None, pre_flow: Some((hook, &policy.text)), packet_vars: None,
            })?;
        }
        if policy.block {
            let (reason, counter) = if selected.is_some() { ("firewall rules", "rules") }
                else { ("firewall default packet policy", "default_packet_policy") };
            counts.firewall.decide(counter, policy.reject.is_some());
            output.dropped(DropEvent { interface: wire.interface, timestamp_carry: wire.ingress.timestamp_carry, reject: None, time: wire.time, number: wire.number, packet, tracked: None,
                rule: policy.alert.then_some(rule), first: true, tx: None, reason: Some(reason) })?;
            return Ok(true)
        }
        Ok(policy.pass.is_none() && crate::driver::untracked(packet, *wire, rules.into(), &mut Vec::new(), tags, counts, output)?)
    }

    pub fn has_pre_stream(&self) -> bool { self.pre_stream.is_some() }

    pub fn before_stream(&self, flow: &Flow, packet: &Packet, reverse: bool) -> Option<Decision<'_>> {
        if packet.proto != crate::decode::Protocol::Tcp { return None }
        let fallback = self.pre_stream.as_ref()?;
        if flow.firewall.accepted || flow.bypassed { return None }
        let entry = self.entries.iter().find(|e| matches!(e.hook, Hook::PreStream) &&
            e.rule.matches(packet, Some((flow, reverse)), None) && e.rule.application_hosts(flow, reverse));
        let (policy, rule) = entry.map_or((fallback, &self.packet_alert), |e| (&e.policy, &e.rule));
        if entry.is_none() && !policy.block && !policy.alert { return None }
        Some(Decision { applied: false, policy, rule, message: None, imap: None, hook: "packet:pre_stream".into(),
            tx: None, default: entry.is_none() })
    }

    fn packet_entry(&self, flow: &Flow, packet: &Packet, reverse: bool,
                    wire: Option<&crate::decoder_events::Wire>, commit: bool) -> Option<&Entry> {
        if self.missing_hooks[usize::from(reverse)].iter().any(|&i|
                self.entries[i].rule.header.flow_matches(flow, reverse)) { return None }
        self.entries.iter().find(|entry| {
            let first = match entry.hook {
                Hook::Packet { first } => first,
                // Early packet signatures also participate in the
                // regular packet group. Only TCP has a stream pass.
                Hook::PreStream if wire.is_some() => false,
                Hook::PreFlow if !entry.rule.config_action && wire.is_some() => false,
                _ => return false,
            };
            (!first || flow.packets[usize::from(reverse)] == 1) &&
                (entry.rule.matches(packet, Some((flow, reverse)), None) ||
                    !packet.proto.is_icmp() && wire.is_some_and(|w| entry.rule.link_matches(*w, false, &[]))) &&
                if commit { entry.rule.application_hosts(flow, reverse) } else { entry.rule.test_hosts(flow, reverse) }
        })
    }

    // A pre-flow alert survives until packet output. It sees the flow
    // and protocol selected since the hook, including a prior flow drop.
    pub fn pre_flow_alert(&self, flow: &mut Flow, packet: &Packet, reverse: bool,
                         wire: &crate::decoder_events::Wire, counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
        let Some(e) = counts.firewall.pre_flow_match.take().filter(|(number, _)| *number == wire.number)
                .map(|(_, i)| &self.entries[i]).filter(|e| e.policy.alert && !e.rule.config_action) else {
            return Ok(())
        };
        let alerted = flow.alerted;
        let stopped = flow.action == Some(Action::Drop);
        if !stopped { counts.alerts += 1; }
        if self.has_pre_stream() && packet.proto == crate::decode::Protocol::Tcp { counts.alerts += 1; }
        Decision { applied: true, policy: &e.policy, rule: &e.rule, message: None, imap: None,
            hook: "packet:pre_flow".into(), tx: None, default: false }
            .log(flow, packet, reverse, counts, output, stopped)?;
        flow.alerted = alerted;
        Ok(())
    }

    pub fn packet(&self, flow: &mut Flow, packet: &Packet, reverse: bool,
                  wire: Option<&crate::decoder_events::Wire>, counts: &mut Stats,
                  output: &mut impl Sink) -> io::Result<bool> {
        if let Some(wire) = wire.filter(|_| self.has_pre_flow) {
            self.pre_flow_alert(flow, packet, reverse, wire, counts, output)?;
        }
        if flow.firewall.accepted { return Ok(false) }
        // Pre-stream alerts remain on the packet for the normal
        // packet table. It charges the queue once more without
        // delivering those alerts a second time.
        if wire.is_some_and(|w| counts.firewall.stream_alert == Some(w.number)) {
            counts.alerts += 1;
        }
        let entry = self.packet_entry(flow, packet, reverse, wire, true);
        let (policy, rule) = entry.map_or((&self.packet, &self.packet_alert), |e| (&e.policy, &e.rule));
        flow.firewall.skip_app = policy.scope == Scope::Packet;
        if policy.pass.is_some() { flow.firewall.td_packet_drop = false; }
        let hook = match entry.map(|e| &e.hook) {
            Some(Hook::PreFlow) => "packet:pre_flow",
            Some(Hook::PreStream) => "packet:pre_stream",
            _ => "packet:filter",
        };
        Decision { applied: false, policy, rule, message: None, imap: None, hook: hook.into(), tx: None, default: entry.is_none() }
            .apply_verdict(flow, packet, reverse, counts, output, policy.block || flow.firewall.td_packet_drop)
    }

    // During a protocol change the stream engine delivers the peer
    // and sender before continuing with the wire packet. These are
    // separate detection passes on the original protocol.
    pub(crate) fn change_packet<'a>(&self, flow: &mut Flow, input: crate::driver::MessagePacket,
            peer: bool, messages: impl IntoIterator<Item = Message<'a>>, counts: &mut Stats,
            output: &mut impl Sink) -> io::Result<()> {
        self.change_filter(flow, input, peer, counts, output, |flow, end, reverse, counts, output| {
            if let Some(state) = flow.http.as_ref().filter(|_| !peer) {
                self.http(flow, input.packet, reverse, state.pending(usize::from(reverse)), counts, output)
            } else {
                self.messages(flow, end, reverse, messages, counts, output)
            }
        })
    }

    pub(crate) fn change_filter<S: Sink>(&self, flow: &mut Flow, input: crate::driver::MessagePacket,
            peer: bool, counts: &mut Stats, output: &mut S,
            inspect: impl FnOnce(&mut Flow, &Packet, bool, &mut Stats, &mut S) -> io::Result<bool>) -> io::Result<()> {
        if flow.firewall.blocked { return Ok(()) }
        let crate::driver::MessagePacket { packet, reverse, .. } = input;
        let mut end = *packet;
        end.payload = &[];
        if peer {
            std::mem::swap(&mut end.src, &mut end.dst);
            end.ports.swap(0, 1);
        }
        let skip = flow.firewall.skip_app;
        flow.firewall.stream_end = true;
        flow.with_protocol_flush(|flow| {
            if !self.packet(flow, &end, reverse ^ peer, None, counts, output)? &&
                    !flow.firewall.skip_app && !flow.firewall.accepted {
                inspect(flow, &end, reverse ^ peer, counts, output)?;
            }
            output.complete_packet()
        })?;
        flow.firewall.stream_end = false;
        flow.firewall.skip_app = skip;
        Ok(())
    }

    // NewKeys in both directions closes cleartext inspection. The stream
    // engine delivers the opposite side first, then the current side, before
    // the wire packet. Only the current session hook is still pending.
    pub fn ssh_end(&self, flow: &mut Flow, packet: &Packet, reverse: bool, counts: &mut Stats,
                   output: &mut impl Sink) -> io::Result<bool> {
        if flow.firewall.ssh_flushed || flow.firewall.accepted ||
                !flow.ssh.as_ref().is_some_and(|s| s.sides.iter().all(|side| side.new_keys)) {
            return Ok(false)
        }
        // A blocked triggering packet belongs to the wire direction. Let
        // packet() apply that policy without delivering an opposite-side EOF.
        if self.after_detection &&
                self.packet_entry(flow, packet, reverse, None, false).map_or(self.packet.block, |e| e.policy.block) {
            return Ok(false)
        }
        flow.firewall.ssh_flushed = true;
        flow.firewall.stream_end = true;
        let mut end = *packet;
        end.payload = &[];
        std::mem::swap(&mut end.src, &mut end.dst);
        end.ports.swap(0, 1);
        let blocked = self.packet(flow, &end, !reverse, None, counts, output)? || {
            // The peer logs the negotiated session before the
            // triggering direction reaches its synthetic hooks.
            crate::ssh::flush(flow, None, output)?;
            end = *packet;
            end.payload = &[];
            self.packet(flow, &end, reverse, None, counts, output)?
        };
        let mut blocked = blocked;
        if !blocked && !flow.firewall.skip_app && !flow.firewall.accepted {
            let mut queue = Vec::new();
            self.transaction(flow, reverse, (Protocol::Ssh, 0), &mut queue);
            order_transactions(&mut queue, Some(0));
            for (_, decision) in queue {
                if flow.with_protocol_flush(|flow| decision.apply(flow, &end, reverse, counts, output))? {
                    if flow.firewall.blocked { counts.firewall.preempt(); }
                    blocked = true;
                    break
                }
            }
        }
        flow.firewall.stream_end = false;
        // Both directions have finished plaintext inspection. The
        // synthetic logger already saw the final cleartext segments.
        if flow.ssh.as_ref().is_some_and(|s| s.detect_end) { flow.session.segments = None; }
        Ok(blocked)
    }

    // Message parsers keep their transaction on the stack. Publish the
    // probe result and decide packet:filter before inspecting that
    // transaction. Packets without a transaction use the driver pass.
    pub fn filter_message(&self, flow: &mut Flow, packet: &Packet, reverse: bool,
                           (replay, wire): (&crate::driver::Replay, &crate::decoder_events::Wire), counts: &mut Stats,
                           output: &mut impl Sink) -> io::Result<bool> {
        if flow.firewall.filter != Filter::Pending { return Ok(false) }
        flow.firewall.filter = Filter::Inspected;
        crate::app_proto::update(flow, packet, reverse, replay, replay.budget.reassembly_depth());
        // A verdict can end processing before the regular TCP accounting
        // pass. Both directional probes may already have completed.
        if packet.proto == crate::decode::Protocol::Tcp { flow.detection.account_tcp(counts, &replay.detect_only); }
        self.packet(flow, packet, reverse, Some(wire), counts, output)
    }

    pub(crate) fn dnp3_candidate(&self, flow: &Flow, tx: &crate::dnp3::Transaction) -> bool {
        let reverse = !tx.is_request;
        self.entries.iter().any(|entry| matches!(entry.hook, Hook::App {
                protocol: Protocol::Message(App::Dnp3), dir, .. } if dir == usize::from(reverse)) &&
            entry.rule.header.flow_matches(flow, reverse) && entry.rule.dnp3_candidate(tx))
    }

    pub(crate) fn ftp_groups(&self, flow: &Flow) -> [bool; 2] {
        self.groups(flow, Protocol::Ftp)
    }

    pub(crate) fn message_groups(&self, flow: &Flow, app: App) -> [bool; 2] {
        self.groups(flow, Protocol::Message(app))
    }

    fn groups(&self, flow: &Flow, protocol: Protocol) -> [bool; 2] {
        std::array::from_fn(|dir| self.entries.iter().any(|e| matches!(e.hook,
            Hook::App { protocol: proto, dir: side, .. } if proto == protocol && side == dir) &&
            e.rule.header.flow_matches(flow, dir == 1)))
    }

    // A one-sided message leaves work at EOF when only its sender
    // has a rule group, or a packet policy skipped both directions.
    pub(crate) fn pending_message(&self, flow: &Flow, app: App, dir: usize) -> [bool; 2] {
        if flow.firewall.skip_app { return [true; 2] }
        let groups = self.message_groups(flow, app);
        std::array::from_fn(|side| groups[dir] && !groups[side])
    }

    pub fn message(&self, flow: &mut Flow, packet: &Packet, reverse: bool,
                   message: Message<'_>, counts: &mut Stats, output: &mut impl Sink) -> io::Result<bool> {
        self.messages(flow, packet, reverse, [message], counts, output)
    }

    pub(crate) fn messages<'a>(&self, flow: &mut Flow, packet: &Packet, reverse: bool,
            messages: impl IntoIterator<Item = Message<'a>>, counts: &mut Stats, output: &mut impl Sink) -> io::Result<bool> {
        if flow.firewall.accepted || flow.firewall.skip_app { return Ok(false) }
        let mut queue = MessageQueue::default();
        for message in messages {
            self.enqueue(flow, packet, reverse, message, &mut queue);
        }
        queue.apply(flow, packet, reverse, counts, output)
    }

    fn enqueue<'a>(&'a self, flow: &mut Flow, packet: &Packet, reverse: bool,
            message: Message<'a>, queue: &mut MessageQueue<'a>) {
        let dir = usize::from(reverse);
        let MessageInspection { protocol, id, complete, status } = message.inspection(flow, dir);
        queue.end = Some(id as usize);
        queue.fallback = None;
        if status.map_or_else(|| flow.firewall.hooks().accepted_tx == Some((protocol, id as usize)),
                |state| state.accepted.get()) { return }
        let start = status.map(|s| s.start[dir].get()).unwrap_or_default();
        let mut exhausted = false;
        let progress = match message {
            Message::Pgsql(tx) => tx.progress(dir),
            _ => usize::from(complete),
        };
        for (step, name) in protocol.names(dir).iter().take(progress + 1).enumerate() {
            let mut deferred = false;
            // Field matches are stateful. A plain start hook is
            // reconsidered until the transaction reaches completion.
            if step == 0 && start != StartInspection::Pending {
                // A stateful match can supply the same verdict only at the
                // original progress. When the final transaction advances
                // without another applicable rule the packet table decides.
                if complete && start == StartInspection::Matched || start == StartInspection::Exhausted {
                    queue.fallback = Some(Decision { applied: false, policy: &self.packet,
                        rule: &self.packet_alert, hook: "packet:filter".into(), tx: None,
                        message: None, imap: None, default: true });
                }
                continue
            }
            let entry = self.entries.iter().enumerate().find(|(_, entry)| {
                let Hook::App { protocol: app, dir: side, index, .. } = entry.hook else { return false };
                if app != protocol || side != dir || !entry.rule.header.flow_matches(flow, reverse) { return false }
                deferred |= entry.hook.covers(step + 1);
                index == step && (match message {
                    Message::Dns(_, msg) => entry.rule.matches(packet, Some((flow, reverse)), Some(msg)),
                    Message::Datagram(tx) => entry.rule.matches_datagram(flow, tx, reverse),
                    Message::Dhcp(tx) => entry.rule.matches_dhcp(flow, tx, reverse),
                    Message::Tftp(_) => entry.rule.matches(packet, Some((flow, reverse)), None),
                    Message::Ike(tx) => entry.rule.matches_ike(flow, tx, reverse),
                    Message::Quic(_, tx) => entry.rule.matches_quic(flow, tx, &[]),
                    Message::Sip(tx) => entry.rule.matches_sip(flow, tx, reverse),
                    Message::Krb(tx) => entry.rule.matches_krb(flow, tx, reverse),
                    Message::Enip(tx) => entry.rule.matches_enip(flow, Some(tx), reverse, None),
                    Message::Mqtt(tx) => entry.rule.matches_mqtt(flow, tx),
                    Message::Dcerpc(tx) => entry.rule.matches_dcerpc(flow, tx, reverse, None),
                    Message::Modbus(tx) => entry.rule.matches_modbus(flow, tx, reverse),
                    Message::Pgsql(tx) => tx.matches(flow, reverse, &entry.rule),
                    Message::Rdp(_) => entry.rule.matches_hook_conditions(flow, reverse),
                    Message::Pop3(tx) => entry.rule.matches_pop3(flow, tx, reverse),
                    Message::Rfb(tx, _) => entry.rule.matches_rfb(flow, tx, reverse, &[]),
                    Message::Websocket(tx) => entry.rule.matches_websocket(flow, tx, reverse),
                    Message::Ldap(tx) => entry.rule.matches_ldap(flow, tx, reverse),
                    Message::Template(tx) => tx.matches(flow, reverse, &entry.rule),
                    Message::Nfs(tx) => {
                        exhausted |= entry.rule.nfs_file_buffer() && (tx.data.is_none() || reverse != tx.is_read());
                        entry.rule.matches_nfs(flow, tx, reverse, packet.payload)
                    }
                    Message::Smb(tx) => {
                        // Name inspection is terminal. A data buffer can
                        // still grow if there is an open transfer.
                        exhausted |= entry.rule.smb_file() &&
                            (tx.file.is_none() || entry.rule.smb_filename());
                        entry.rule.matches_smb_policy(flow, reverse, tx)
                    }
                    Message::Dnp3(tx) => entry.rule.matches_dnp3(flow, tx),
                }) && entry.rule.application_hosts(flow, reverse)
            });
            if queue.fallback.is_some() {
                if entry.is_none() { continue }
                queue.fallback = None;
            }
            if deferred && entry.is_none() { continue }
            if exhausted && !complete && entry.is_none() {
                if let Some(state) = status { state.start[dir].set(StartInspection::Exhausted); }
            }
            let hook = format!("{}:{name}", protocol.name());
            let (rank, policy, rule) = entry.map_or((usize::MAX, &self.defaults[&hook], &self.app_alert),
                |(index, e)| (index + 1, &e.policy, &e.rule));
            if step == 0 && !complete && entry.is_some() {
                if let Some(state) = status {
                    if progress > 0 { state.start[dir].set(StartInspection::Advanced); }
                    else if !rule.plain_conditions() { state.start[dir].set(StartInspection::Matched); }
                }
            }
            rule.vars.apply(&mut flow.vars);
            let rank = if entry.is_none() && policy.alert { 0 } else { rank };
            queue.decisions.push((rank, Decision { applied: true, policy, rule, hook, tx: Some(id as usize),
                message: Some(message), imap: None, default: entry.is_none() }));
            if policy.scope == Scope::Tx {
                if let Some(state) = status { state.accepted.set(true); }
                else { flow.firewall.hooks_mut().accepted_tx = Some((protocol, id as usize)); }
            }
            if policy.scope != Scope::Hook { break }
            if entry.is_some_and(|(rank, _)| self.skips_defaults(rank, progress)) {
                queue.fallback = Some(self.packet_default());
                break
            }
        }
    }

    pub(crate) fn imap(&self, state: &crate::imap::ImapState, flow: &mut Flow, packet: &Packet, reverse: bool,
            counts: &mut Stats, output: &mut impl Sink) -> io::Result<bool> {
        let dir = usize::from(reverse);
        // Only the most recent transaction can close the packet
        // table, even if it has already passed its hook in this direction.
        let mut queue = MessageQueue { end: state.latest_id(), ..Default::default() };
        for (tx, frames) in state.pending(dir, self.imap_groups[dir]) {
            let id = tx.map(|tx| (tx.tx_id - 1) as usize);
            if tx.is_some_and(|tx| tx.policy_accepted().get()) { continue }
            let complete = tx.is_some_and(|tx| tx.progress()[dir]);
            for (index, name) in IMAP[dir].iter().enumerate().take(1 + usize::from(complete)) {
                let mut deferred = false;
                let mut frame = None;
                let entry = self.entries.iter().enumerate().find(|(_, entry)| {
                    let Hook::App { protocol: Protocol::Imap, dir: side, index: step, .. } = entry.hook else { return false };
                    if side != dir || !entry.rule.header.flow_matches(flow, reverse) { return false }
                    deferred |= entry.hook.covers(index + 1);
                    if step != index { return false }
                    let matched = if entry.rule.imap_frame() {
                        frame = frames.iter().copied().find(|f| f.reverse == reverse &&
                            entry.rule.matches_imap(flow, tx, reverse, Some(&f.bytes)));
                        frame.is_some()
                    } else { tx.is_some() && entry.rule.matches_imap(flow, tx, reverse, None) };
                    matched && entry.rule.application_hosts(flow, reverse)
                });
                if entry.is_none() && (deferred || tx.is_none()) { continue }
                let hook = format!("imap:{name}");
                let (rank, policy, rule) = entry.map_or((usize::MAX, &self.defaults[&hook], &self.app_alert),
                    |(i, entry)| (i + 1, &entry.policy, &entry.rule));
                rule.vars.apply(&mut flow.vars);
                queue.decisions.push((rank, Decision { applied: true, policy, rule, hook, tx: id,
                    message: None, imap: Some(crate::imap::Inspection { tx, frame }), default: entry.is_none() }));
                if let Some(tx) = tx.filter(|_| policy.scope == Scope::Tx) { tx.policy_accepted().set(true); }
                if policy.scope != Scope::Hook { break }
                if entry.is_some_and(|(rank, _)| self.skips_defaults(rank, usize::from(complete))) {
                    if id == queue.end { queue.fallback = Some(self.packet_default()); }
                    break
                }
            }
        }
        queue.apply(flow, packet, reverse, counts, output)
    }

    /// Advance incomplete transactions at EOF. A policy can still
    /// decide the flow, but there is no wire packet to drop or count.
    pub fn finish(&self, flow: &mut Flow, counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
        if flow.firewall.accepted || flow.firewall.blocked || flow.firewall.skip_app ||
                flow.bypassed || flow.action.is_some() || flow.invalid_fin && flow.tls.is_none() ||
                (flow.http.is_none() && flow.tls.is_none() && flow.ssh.is_none()) {
            return Ok(())
        }
        // The synthetic HTTP packet has no wire header. Its packet
        // default must let inspection proceed to the application table.
        if flow.http.is_some() && (self.packet.block || self.packet.scope == Scope::Packet) { return Ok(()) }
        let closed = flow.state() == "closed";
        if closed && flow.tls.is_none() && flow.ssh.is_none() { return Ok(()) }
        flow.firewall.stream_end = true;
        flow.firewall.timeout = true;
        for dir in 0..2 {
            if closed && flow.tls.as_ref().is_some_and(|state| state.progress(dir, false) == TLS[dir].len() - 1) {
                continue
            }
            let packet = flow.endpoint_packet(dir == 1);
            if let Some(state) = &mut flow.tls {
                // An unused half of the handshake remains at Started.
                if state.progress(dir, false) != 0 { state.sides[dir].finish(); }
            }
            if flow.ssh.is_some() {
                // Resume from the last prefilter below the parser
                // progress, even after both peers sent NEWKEYS.
                let hooks = flow.firewall.hooks_mut();
                hooks.next[dir] = hooks.ssh_resume[dir];
            }
            if flow.tls.is_some() || flow.ssh.is_some() {
                // A timeout is a fresh detection packet. Its packet
                // default decides whether to inspect application EOF.
                let default = Decision { applied: false, policy: &self.packet, rule: &self.packet_alert,
                    message: None, imap: None, hook: "packet:filter".into(), tx: None, default: true };
                let blocked = default.apply(flow, &packet, dir == 1, counts, output)?;
                if blocked || self.packet.scope != Scope::Hook {
                    output.complete_packet()?;
                    if self.packet.scope == Scope::Flow { break }
                    continue
                }
            }
            let dropped = self.application(flow, &packet, dir == 1, counts, output)?;
            // EOF on each side is an independent pseudo packet.
            output.complete_packet()?;
            if flow.firewall.accepted || (dropped && flow.tls.is_none()) { break }
        }
        flow.firewall.timeout = false;
        flow.firewall.stream_end = false;
        Ok(())
    }

    pub fn application(&self, flow: &mut Flow, packet: &Packet, reverse: bool, counts: &mut Stats,
                       output: &mut impl Sink) -> io::Result<bool> {
        flow.firewall.http_td_limit = None;
        if (flow.firewall.accepted && flow.http2.is_none()) || flow.firewall.skip_app { return Ok(false) }
        if packet.payload.is_empty() && flow.state() != "closed" && !flow.firewall.timeout && !flow.protocol_switching { return Ok(false) }
        let dir = usize::from(reverse);
        // The wire packet still belongs to the HTTP response even
        // though both stream directions have switched parsers.
        if flow.detection.expecting_websocket() {
            if let Some(state) = flow.websocket.as_mut().and_then(|ws| ws.previous.take()) {
                let pending = state.pending(dir);
                flow.http = Some(state);
                let result = self.http(flow, packet, reverse, pending, counts, output);
                flow.websocket.as_mut().unwrap().previous = flow.http.take();
                return result
            }
        }
        if let Some(state) = flow.imap.take() {
            let verdict = self.imap(&state, flow, packet, reverse, counts, output);
            flow.imap = Some(state);
            return verdict;
        }
        if let Some(state) = &flow.ftp {
            let ids = state.pending.iter().filter(|t| t.updated).map(|t| t.id).collect::<Vec<_>>();
            let mut queue = Vec::new();
            let mut fallback = false;
            for &tx in &ids {
                fallback = self.transaction(flow, reverse, (Protocol::Ftp, tx), &mut queue);
            }
            order_transactions(&mut queue, ids.last().copied().filter(|_| !fallback));
            if fallback && !flow.firewall.stream_end { queue.push((usize::MAX, self.packet_default())); }
            for (_, decision) in queue {
                if decision.apply(flow, packet, reverse, counts, output)? { return Ok(true) }
                if flow.firewall.accepted { break }
            }
            return Ok(false)
        }
        if flow.http2.is_some() {
            return self.http2(flow, packet, reverse, counts, output)
        }
        let (protocol, tx) = if let Some(state) = &flow.smtp {
            if !state.started || (!flow.protocol_switching &&
                    (packet.payload.is_empty() || !state.policy_update)) { return Ok(false) }
            if state.progress[dir] == 0 && dir == 0 && !state.accepted.is_empty() { return Ok(false) }
            (Protocol::Smtp, state.id)
        } else if let Some(state) = &flow.http {
            let pending = state.pending(dir);
            return self.http(flow, packet, reverse, pending, counts, output)
        } else if let Some(transfer) = &flow.transfer {
            if flow.transactions == 0 || packet.payload.is_empty() && !transfer.closed { return Ok(false) }
            (Protocol::Transfer, 0)
        } else if let Some(state) = &flow.ssh {
            if !flow.firewall.timeout && (packet.payload.is_empty() || !state.policy_update ||
                    state.sides[dir].protocol.is_empty()) { return Ok(false) }
            // A record can arrive after the transaction has left its
            // banner hook. Frame inspection follows the record itself.
            if !flow.firewall.timeout && !state.firewall_frames.is_empty() {
                for entry in &self.entries {
                    let Hook::App { protocol: Protocol::Ssh, dir: side, index, .. } = entry.hook else { continue };
                    let rule = &entry.rule;
                    if side != dir || index >= SSH[dir].len() || !state.firewall_frames.contains_key(&(rule.gid, rule.sid)) ||
                            !rule.matches_ssh(flow, dir) || !rule.application_hosts(flow, reverse) { continue }
                    let decision = Decision { applied: false, policy: &entry.policy, rule, message: None,
                        imap: None, hook: format!("ssh:{}", SSH[dir][index]), tx: Some(0), default: false };
                    return decision.apply(flow, packet, reverse, counts, output);
                }
            }
            (Protocol::Ssh, 0)
        } else if flow.tls.is_some() {
            if packet.payload.is_empty() && !flow.firewall.timeout &&
                    (flow.session.previous == Some("closed") || packet.header.get(13).is_some_and(|f| f & 1 != 0)) {
                return Ok(false)
            }
            let closed = flow.state() == "closed";
            let upgraded = flow.starttls_protocol().is_some();
            let state = flow.tls.as_mut().unwrap();
            // Only the peer may have reached the TLS parser on an
            // alert-only upgrade without client protocol pickup.
            if closed && upgraded && state.sides[1 - dir].alert && state.record_version(dir) == 0 &&
                    flow.firewall.hooks().tx[dir] != Some((Protocol::Tls, 0)) { return Ok(false) }
            if state.smtp_reply && flow.app_error.is_some() && !flow.parser_failed { return Ok(false) }
            // Only the current direction has received EOF. The peer can
            // still be in its data hook until its timeout packet arrives.
            if closed { state.sides[dir].finish(); }
            let progress = state.progress(dir, false);
            if !upgraded && !flow.firewall.timeout && progress == 0 && state.sides[dir].alert && state.sides[dir].record_complete {
                return Ok(false)
            }
            if flow.firewall.timeout && state.sides.iter().any(|side| side.alert) &&
                    (0..2).all(|d| state.record_version(d) == 0) {
                // An alert-only exchange never crossed the initial
                // handshake hook. Apply the default at teardown.
                let hook = format!("tls:{}", TLS[dir][0]);
                let policy = &self.defaults[&hook];
                return Decision { applied: false, policy, rule: &self.app_alert, message: None, imap: None, hook, tx: Some(0), default: true }
                    .apply(flow, packet, reverse, counts, output);
            }
            // A hook runs both on entry and when the parser leaves that
            // state. Incomplete record fragments do not advance inspection.
            // If an LTE rule is waiting for more data at the current
            // hook, the preceding hook has already finished.
            let hooks = flow.firewall.hooks_mut();
            let pending = std::mem::take(&mut hooks.tls_pending[dir]);
            let next = &mut hooks.next[dir];
            let side = &state.sides[dir];
            let repeated = (progress == 2 && *next == 3 && side.record_complete) ||
                (progress == 3 && *next == 4 && (side.data || side.cipher_change || side.record_complete));
            // Only the prefilters crossed on the previous parser
            // update have advanced. Defaults do not retire a hook.
            if !pending && *next < TLS[dir].len() && (progress >= *next || repeated) {
                *next = hooks.tls_resume[dir];
            }
            (Protocol::Tls, 0)
        } else { return Ok(false) };
        let mut queue = Vec::new();
        if protocol == Protocol::Smtp && !reverse {
            while let Some(id) = flow.smtp.as_mut().and_then(|s| s.completed_request()) {
                self.transaction(flow, reverse, (protocol, id), &mut queue);
            }
        }
        let fallback = self.transaction(flow, reverse, (protocol, tx), &mut queue);
        // A TD packet drop owns the alert and drop record. Advance the
        // parser hooks anyway, retaining an independent firewall flow drop.
        if protocol == Protocol::Tls && flow.firewall.td_packet_drop {
            if let Some((_, decision)) = queue.iter().find(|(_, d)| d.policy.block) {
                if decision.policy.scope == Scope::Flow {
                    flow.firewall.blocked = true;
                    flow.action = Some(Action::Drop);
                }
                let (reason, counter) = if decision.default {
                    ("firewall default app policy", "default_app_policy")
                } else { ("firewall rules", "rules") };
                counts.firewall.decide(counter, decision.policy.reject.is_some());
                flow.firewall.td_drop_reason = Some(reason);
            }
            return Ok(false)
        }
        order_transactions(&mut queue, (!fallback).then_some(tx));
        if fallback && !flow.firewall.stream_end { queue.push((usize::MAX, self.packet_default())); }
        let verdict_drop = queue.iter().any(|(_, decision)| decision.policy.block);
        for (_, decision) in queue {
            if decision.apply_verdict(flow, packet, reverse, counts, output, verdict_drop)? { return Ok(true) }
        }
        if protocol == Protocol::Ssh && !flow.firewall.timeout && flow.firewall.hooks().ssh_kex[dir] &&
                flow.firewall.hooks().next[dir] == 2 && flow.ssh.as_ref().unwrap().sides[dir].new_keys {
            // The final packet default runs after alert finalization.
            // Synthetic flushes do not have a wire verdict.
            flow.firewall.hooks_mut().next[dir] = SSH[dir].len();
            let policy = Policy { alert: false, ..self.packet.clone() };
            return Decision { applied: false, policy: &policy, rule: &self.packet_alert,
                message: None, imap: None, hook: "packet:filter".into(), tx: None, default: true }
                .apply(flow, packet, reverse, counts, output);
        }
        Ok(false)
    }

    fn http(&self, flow: &mut Flow, packet: &Packet, reverse: bool, pending: std::ops::Range<usize>,
            counts: &mut Stats, output: &mut impl Sink) -> io::Result<bool> {
        let dir = usize::from(reverse);
        // Resolve the whole pipeline before committing an accept. A
        // later transaction can still drop this packet or flow.
        let mut queue = Vec::new();
        // The last transaction is defined by the entire pipeline,
        // even if this update only delivered an earlier response.
        let end = pending.end;
        let mut fallback = false;
        // Later requests may already be queued when only the first
        // response has arrived. They cannot supply a response verdict.
        for id in pending {
            if !flow.firewall.timeout {
                let Some(tx) = flow.http.as_ref().and_then(|state| state.transaction(id)) else { continue };
                let (request, response) = tx.progress();
                let progress = if reverse { response as usize } else { request as usize };
                if progress == 0 || packet.payload.is_empty() && progress < HTTP[dir].len() - 1 { break }
            }
            fallback = self.transaction(flow, reverse, (Protocol::Http, id), &mut queue) && id + 1 == end;
            // With no candidate rules a default drop terminates
            // the packet immediately, before later transactions.
            if queue.last().is_some_and(|(_, d)| d.policy.block) &&
                    (flow.firewall.timeout || !self.entries.iter().any(|e| matches!(e.hook,
                        Hook::App { protocol: Protocol::Http, dir: d, .. } if d == dir))) {
                break
            }
        }
        if let Some((_, drop)) = queue.iter().find(|(_, d)| d.policy.block) {
            if queue.iter().any(|(_, d)| d.policy.bypass) {
                return drop.apply(flow, packet, reverse, counts, output);
            }
        }
        // Bypass suppresses detection from that transaction onwards
        // even if an earlier flow accept wins the final verdict.
        flow.firewall.http_td_limit = queue.iter().find(|(_, d)| d.policy.bypass).and_then(|(_, d)| d.tx);
        order_transactions(&mut queue, end.checked_sub(1).filter(|_| !fallback));
        if fallback && !flow.firewall.stream_end { queue.push((usize::MAX, self.packet_default())); }
        let verdict_drop = queue.iter().any(|(_, d)| d.policy.block);
        for (_, decision) in queue {
            if decision.apply_verdict(flow, packet, reverse, counts, output, verdict_drop)? { return Ok(true) }
            if flow.firewall.accepted || decision.policy.scope == Scope::Packet {
                // A queued bypass suppresses IPS inspection on this
                // packet even when a previous accept keeps the flow active.
                if flow.firewall.http_td_limit.is_some() && !flow.bypassed {
                    counts.bypass_starts += 1;
                }
                if decision.default && decision.policy.scope == Scope::Flow {
                    flow.firewall.http_td_limit = decision.tx;
                }
                return Ok(false)
            }
        }
        Ok(false)
    }

    fn packet_default(&self) -> Decision<'_> {
        Decision { applied: false, policy: &self.packet, rule: &self.packet_alert, message: None,
            imap: None, hook: "packet:filter".into(), tx: None, default: true }
    }

    // An accept skips the remaining candidates at its own hook.
    // Only the last candidate there can run the trailing defaults.
    // A later inspection stage can still supply a verdict itself.
    fn skips_defaults(&self, rank: usize, progress: usize) -> bool {
        let Hook::App { protocol, dir, index, .. } = self.entries[rank].hook else { return false };
        if progress <= index { return false }
        let mut sibling = false;
        for (id, e) in self.entries.iter().enumerate() {
            let Hook::App { protocol: p, dir: d, index: level, prior } = e.hook else { continue };
            if p != protocol || d != dir { continue }
            if level == index && id > rank { sibling = true; }
            if level > index && (level <= progress || prior) { return false }
        }
        sibling
    }

    // Return true when the last inspection stage still needs the
    // packet default after delivering the queued alerts.
    fn transaction<'a>(&'a self, flow: &mut Flow, reverse: bool, (protocol, tx): (Protocol, usize),
                       queue: &mut Vec<(usize, Decision<'a>)>) -> bool {
        let dir = usize::from(reverse);
        if flow.firewall.hooks().tx[dir] != Some((protocol, tx)) {
            flow.firewall.hooks_mut().tx[dir] = Some((protocol, tx));
            flow.firewall.hooks_mut().next[dir] = 0;
        }
        if flow.firewall.hooks().accepted_tx == Some((protocol, tx)) ||
                (protocol == Protocol::Http && flow.firewall.hooks().http_accepted.contains(&tx)) { return false }
        let states = protocol.names(dir);
        let mut resume = flow.firewall.hooks().next[dir];
        let inspected_kex = protocol == Protocol::Ssh && flow.firewall.hooks().ssh_kex[dir];
        let mut skip_to = None;
        loop {
            let index = flow.firewall.hooks().next[dir];
            if index >= states.len() {
                // NewKeys triggers a final synthetic pass before
                // processing the wire record. Only lower prefilters
                // encountered there have advanced for that record.
                if protocol == Protocol::Ssh {
                    flow.firewall.hooks_mut().ssh_resume[dir] = resume;
                    if flow.firewall.stream_end { flow.firewall.hooks_mut().next[dir] = resume; }
                }
                return false
            }
            let Some(app) = Application::for_tx(flow, tx) else { return false };
            let progress = app.progress(dir, flow);
            let progress = if protocol == Protocol::Http && progress != 0 &&
                    (flow.firewall.timeout || flow.flags[dir] & 4 != 0) {
                states.len() - 1
            } else { progress };
            if index > progress {
                if protocol == Protocol::Ssh { flow.firewall.hooks_mut().ssh_resume[dir] = resume; }
                // The current hook is still open. Only candidates below
                // it advanced the prefilter. Default actions do not move
                // that cursor and can run again on the next parser update.
                if matches!(protocol, Protocol::Http | Protocol::Smtp | Protocol::Ftp | Protocol::Transfer | Protocol::Ssh) {
                    flow.firewall.hooks_mut().next[dir] = resume;
                }
                return false
            }
            // The stored software match still covers the exchange
            // without emitting another alert. Once the parser advances,
            // only an actual session candidate can supply a verdict.
            if inspected_kex && index == 1 {
                flow.firewall.hooks_mut().next[dir] += 1;
                if progress > index { resume = index + 1; }
                continue
            }
            let mut candidate = false;
            let mut pending = false;
            let mut matched = None;
            let mut future = false;
            let mut first = None;
            for (rank, entry) in self.entries.iter().enumerate() {
                let Hook::App { protocol: proto, dir: direction, index: level, prior } = entry.hook else { continue };
                if proto != protocol || direction != dir || level < index { continue }
                if prior { first = Some(first.map_or(level, |n: usize| n.min(level))); }
                if !entry.rule.header.flow_matches(flow, reverse) { continue }
                if level > index { future |= entry.hook.covers(index); continue }
                candidate = true;
                if protocol == Protocol::Http && !entry.rule.http_bits_match(flow, tx) { continue }
                if protocol == Protocol::Http && progress < entry.rule.http_ready() {
                    pending = true;
                    continue;
                }
                let Some(app) = Application::for_tx(flow, tx) else { return false };
                if let Application::Smtp(state) = &app {
                    if state.accepted.contains(&(entry.rule.gid, entry.rule.sid)) { continue }
                }
                if app.matches(&entry.rule, flow, dir) {
                    if let Some(script) = &entry.rule.script {
                        // Keep the parser separate while Lua updates the flow.
                        let Some(state) = flow.tls.take() else { continue };
                        let hit = script.matches(&entry.rule, Some(flow), crate::lua::Event::Tls(&state));
                        flow.tls = Some(state);
                        if !hit { continue }
                    }
                    if !entry.rule.application_hosts(flow, dir != 0) { continue }
                    matched = Some((rank, entry));
                    break;
                }
                // While DATA is open a partial LTE match defers its siblings.
                if matches!(protocol, Protocol::Smtp | Protocol::Tls) && prior && progress == index && index + 1 < states.len() && entry.rule.has_app_test() {
                    if protocol == Protocol::Tls { flow.firewall.hooks_mut().tls_pending[dir] = true; }
                    return false;
                }
                if protocol == Protocol::Tls {
                    // Version checks before the hello completes can still
                    // resolve on a later segment. A strict SNI hook needs
                    // an explicit fallback for incomplete records.
                    pending |= index + 1 < states.len() && entry.rule.tests_tls_version() && (progress < 2 || progress == index);
                    continue
                }
                if protocol == Protocol::Ssh && index == 1 { continue }
                pending |= entry.rule.has_app_test() && index + 1 < states.len() &&
                    progress == index;
            }
            if pending && matched.is_none() { return false }
            if inspected_kex && index == 2 && !candidate {
                flow.firewall.hooks_mut().ssh_resume[dir] = resume;
                return false
            }
            flow.firewall.hooks_mut().next[dir] += 1;
            if matched.is_none() && future { continue }
            let hook = format!("{}:{}", protocol.name(), states[first.unwrap_or(index).min(states.len() - 1)]);
            let (rank, policy, rule) = matched.map_or((usize::MAX, &self.defaults[&hook], &self.app_alert),
                |(rank, e)| (rank, &e.policy, &e.rule));
            if index < progress && (protocol == Protocol::Smtp && matched.is_some() ||
                    protocol == Protocol::Ssh && candidate) {
                resume = index + 1;
            }
            if protocol == Protocol::Ssh && index == 1 && matched.is_some() &&
                    policy.scope == Scope::Hook && rule.has_app_test() {
                flow.firewall.hooks_mut().ssh_kex[dir] = true;
            }
            if protocol == Protocol::Tls && matched.is_some() && (index < progress || rule.has_app_test()) {
                flow.firewall.hooks_mut().tls_resume[dir] = index + 1;
            }
            if protocol == Protocol::Http {
                if matched.is_some() && index < progress {
                    resume = index + 1;
                    // Between two candidates the accepted hook invokes
                    // the immediately following default. A final candidate
                    // sweeps all the remaining available states instead.
                    if policy.scope == Scope::Hook {
                        skip_to = self.entries.iter().filter_map(|e| match e.hook {
                            Hook::App { protocol: Protocol::Http, dir: d, index: level, prior: false }
                                if d == dir && level > index && level <= progress => Some(level),
                            _ => None,
                        }).min().filter(|&next| next > index + 2);
                    }
                } else if let Some(next) = skip_to.take() {
                    flow.firewall.hooks_mut().next[dir] = next;
                }
            }
            if policy.scope == Scope::Tx {
                if protocol == Protocol::Http {
                    flow.firewall.hooks_mut().http_accepted.insert(tx);
                } else {
                    flow.firewall.hooks_mut().accepted_tx = Some((protocol, tx));
                }
            }
            // Following hooks must see the effects of earlier matches
            // even when alert order is decided after the whole sweep.
            rule.vars.apply(&mut flow.vars);
            if protocol == Protocol::Http { rule.set_http_bits(flow, tx); }
            if let Some(tx) = flow.ftp.as_mut().and_then(|s| s.pending.iter_mut().find(|t| t.id == tx)) {
                tx.bits.record(rule);
            }
            if let Some(state) = flow.smtp.as_mut().and_then(|s| s.transaction_mut(tx)) {
                state.bits.extend(rule.tx_set.iter().cloned());
                if rule.has_app_test() && matched.is_some() { state.accepted.insert((rule.gid, rule.sid)); }
            }
            // TLS and SMTP use parser order ahead of rule declaration
            // order. Rank zero belongs to the alerting default.
            let rank = if matches!(protocol, Protocol::Tls | Protocol::Smtp) && matched.is_some() { index + 1 } else { rank };
            queue.push((rank, Decision { applied: true, policy, rule, message: None, imap: None, hook, tx: Some(tx), default: matched.is_none() }));
            if policy.block || policy.scope != Scope::Hook { return false }
            if matched.is_some_and(|(rank, _)| self.skips_defaults(rank, progress)) {
                if protocol == Protocol::Ssh { flow.firewall.hooks_mut().ssh_resume[dir] = resume; }
                return true
            }
        }
    }
}

#[test]
fn reject_is_a_block_with_an_independent_counter() {
    let policy = Policy::parse("rejectboth:flow,alert", false).unwrap();
    assert!(policy.block && policy.scope == Scope::Flow && policy.alert);
    assert_eq!(policy.reject, Some(crate::verdict::Reject::Both));
    let mut stats = crate::driver::Stats::default();
    stats.firewall.start(1);
    stats.firewall.start(1);
    assert_eq!(stats.firewall.accepted, 1);
    stats.firewall.decide("rules", true);
    stats.firewall.start(2);
    stats.firewall.decide("rules", false);
    assert_eq!(stats.firewall.rejected, 1);
    assert_eq!(stats.firewall.blocked, 1);
    assert_eq!(stats.firewall.blocked(), 2);
}

#[test]
fn stream_drop_precedes_packet_filter_accounting() {
    let mut counters = Counters::default();
    counters.start(1);
    counters.stream_error();
    counters.block("rules");
    assert_eq!((counters.accepted, counters.blocked), (1, 0));
    assert_eq!(counters.drop_reason["rules"], 0);
    counters.start(2);
    counters.block("rules");
    assert_eq!((counters.accepted, counters.blocked), (1, 1));
}

#[test]
fn secondary_pass_preserves_firewall_scope() {
    let policy = Policy::parse("accept:hook,pass:flow,alert", false).unwrap();
    assert!(policy.scope == Scope::Hook && policy.pass == Some(Scope::Flow));
    assert!(policy.alert && !policy.block);
    let policy = Policy::parse("accept:packet,pass", false).unwrap();
    assert!(policy.pass == Some(Scope::Packet));
    for invalid in ["drop:packet,pass:flow", "accept:hook,pass", "accept:flow,pass,pass:packet"] {
        assert!(Policy::parse(invalid, false).is_err());
    }
}

#[test]
fn aggregate_verdicts_without_inheriting_a_worker_cursor() {
    let part = Counters {
        accepted: 5, blocked: 2, rejected: 1, preempted: 1, discarded_alerts: 3,
        drop_reason: BTreeMap::from([("rules", 2), ("pre_flow_hook", 1)]),
        logged: 1, frame: Some((7, Some("rules"))), pre_flow_match: Some((7, 3)),
        stream_alert: Some(6),
    };
    let mut total = Counters::default();
    total.merge(&part);
    total.merge(&part);
    assert_eq!(total.blocked(), 8);
    assert_eq!(total, Counters {
        accepted: 10, blocked: 4, rejected: 2, preempted: 2, discarded_alerts: 6,
        drop_reason: BTreeMap::from([("rules", 4), ("pre_flow_hook", 2)]),
        ..Default::default()
    });
}
