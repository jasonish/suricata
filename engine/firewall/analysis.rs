//! Configuration analysis includes the reference state names even for
//! protocols whose hooks are not yet available during replay.
use super::{Config, Firewall, Hook, Policy, Protocol, Rule};
use anyhow::Result;
use serde_json::{json, Value};
use std::path::Path;

fn table(policy: &str, rules: Vec<&str>, packet: bool) -> Value {
    let mut row = json!({"policy":policy.replacen("reject:", "rejectsrc:", 1), "rules":rules});
    if !rules.iter().any(|r| r.starts_with("accept:")) {
        row["warnings"] = if packet {
            json!(["no accept rules for 'packet:filter', default policy will be applied"])
        } else {
            json!(["no accept rules for state, default policy will be applied"])
        };
    }
    row
}

impl Firewall {
    pub(crate) fn write_rules(&self, out: &mut impl std::io::Write) -> Result<()> {
        for entry in &self.entries {
            let mut row = crate::rules::analysis::rule_json(&entry.rule);
            row["class"] = json!("firewall");
            row["raw"] = json!(entry.source);
            let mut actions = Vec::new();
            if entry.policy.alert { actions.push("alert"); }
            if entry.policy.text.contains(",pass") { actions.push("pass"); }
            actions.push(if entry.rule.config_action { "config" } else if entry.policy.block { "drop" } else { "accept" });
            if let Some(reject) = entry.policy.reject { actions.push(reject.analysis()); }
            let scope = entry.policy.text.split_once(':').unwrap().1.split(',').next().unwrap();
            row["match_policy"] = json!({"actions":actions, "scope":scope});
            if let Hook::App { dir, index, .. } = entry.hook {
                let selector = entry.source.split_whitespace().nth(1).unwrap();
                row["type"] = json!("app_tx");
                let direction = ["toserver", "toclient"][dir];
                row["flags"].as_array_mut().unwrap().retain(|v| v != ["toclient", "toserver"][dir]);
                if row.get("engines").is_none() {
                    row["engines"] = json!([{"name":format!("{selector}:generic"),"direction":direction,
                        "is_mpm":false,"app_proto":row["app_proto"],"progress":index}]);
                }
            } else if matches!(entry.hook, Hook::Packet { .. }) {
                // The explicit packet hook takes precedence over the
                // IP-only classification of an unrestricted TCP header.
                row["type"] = json!("pkt");
            }
            writeln!(out, "{row}")?;
            if entry.source.split_whitespace().take_while(|v| !v.contains('(')).any(|v| v == "<>") {
                let flags = row["flags"].as_array_mut().unwrap();
                let mut changed = false;
                for (a, b) in [("src_any", "dst_any"), ("sp_any", "dp_any")] {
                    if flags.contains(&json!(a)) != flags.contains(&json!(b)) {
                        let flag = flags.iter_mut().find(|v| **v == a || **v == b).unwrap();
                        *flag = json!(if *flag == a { b } else { a });
                        changed = true;
                    }
                }
                if changed { writeln!(out, "{row}")?; }
            }
        }
        Ok(())
    }

    pub(crate) fn report(&self, config: &Config, rules: &[Rule]) -> Result<()> {
        if self.entries.is_empty() && rules.is_empty() { return Ok(()) }
        // The analyzer walks packet hooks first and then application
        // hooks by direction, protocol and progress, preserving ties.
        let mut entries: Vec<_> = self.entries.iter().collect();
        entries.sort_by_key(|entry| match entry.hook {
            Hook::PreFlow | Hook::PreStream | Hook::Packet { .. } => (0, 0, 0),
            Hook::App { protocol, dir, index, .. } => {
                let order = match protocol {
                    Protocol::Http => 0,
                    Protocol::Smtp | Protocol::Imap => 1,
                    Protocol::Tls => 2,
                    Protocol::Ftp => 0,
                    Protocol::Transfer => 3,
                    Protocol::Ssh | Protocol::Dns | Protocol::Dnp3 | Protocol::Ntp | Protocol::Snmp => 3,
                    Protocol::DohGlobal | Protocol::DohStream => 4,
                    Protocol::H2Global | Protocol::H2Stream => 5,
                };
                (dir + 1, order, index)
            }
        });
        let packet = entries.iter().filter(|e| matches!(e.hook, Hook::PreFlow | Hook::PreStream | Hook::Packet { .. }))
            .map(|e| e.source.as_str()).collect();
        let mut tables = json!({"packet:filter": table(&self.packet.text, packet, true),
            "packet:td":{"policy":"accept:hook","rules":[]}, "app:td":{"policy":"accept:hook","rules":[]}});
        let dnp3 = matches!(config.get("app-layer.protocols.dnp3.enabled").map(String::as_str), Some("yes" | "true" | "1"));
        for protocol in [Protocol::Ftp, Protocol::Transfer, Protocol::Dns, Protocol::Dnp3, Protocol::Ntp, Protocol::Snmp, Protocol::Http, Protocol::Tls, Protocol::Ssh, Protocol::Smtp, Protocol::Imap, Protocol::H2Stream, Protocol::H2Global, Protocol::DohStream, Protocol::DohGlobal] {
            let name = protocol.name();
            let group = name.split(':').next().unwrap();
            for dir in 0..2 {
                for (index, state) in protocol.names(dir).iter().enumerate() {
                    if protocol == Protocol::Dnp3 && !dnp3 && index > 0 { continue }
                    let key = format!("{name}:{state}");
                    let matches = entries.iter().filter_map(|entry| {
                        let Hook::App { protocol: p, dir: d, index: i, prior } = entry.hook else { return None };
                        if p == protocol && d == dir && (i == index || (prior && index < i)) {
                            Some(entry.source.as_str())
                        } else { None }
                    }).flat_map(|source| {
                        // Bidirectional headers with distinct endpoints are
                        // registered as two signatures at an application hook.
                        let words: Vec<_> = source.split_whitespace().take_while(|w| !w.contains('(')).collect();
                        let both = words.iter().position(|w| *w == "<>").is_some_and(|pos|
                            pos > 2 && words[2..pos] != words[pos + 1..]);
                        std::iter::repeat_n(source, 1 + usize::from(both))
                    }).collect();
                    let label = if matches!(protocol, Protocol::Dns | Protocol::Dnp3 | Protocol::Ntp | Protocol::Snmp | Protocol::Ftp | Protocol::Transfer) { key.replace('_', "-") } else { key.clone() };
                    tables[group][format!("app:{label}")] = table(&self.defaults[&key].text, matches, false);
                }
            }
        }
        let mut register = |name: &str, state: &str| -> Result<()> {
            let paths = [&format!("app.{name}.{}", state.replace('_', "-"))[..],
                &format!("app.{name}.default-policy"), "app.default-policy", "default-policy"];
            let policy = Policy::load(config, &paths, "drop:flow")?;
            tables[name][format!("app:{name}:{state}")] = table(&policy.text, Vec::new(), false);
            Ok(())
        };
        for dir in 0..2 {
            let side = ["request", "response"][dir];
            register("ssh", &format!("{side}-complete"))?;
            for name in ["jabber", "irc", "modbus", "pgsql", "template", "http_any"] {
                register(name, &format!("{side}-started"))?;
            }
            for name in ["smb", "dcerpc", "enip", "nfs", "tftp",
                         "ike", "krb5", "quic", "dhcp", "sip", "rfb", "mqtt", "telnet", "websocket",
                         "ldap", "rdp", "bittorrent-dht", "pop3", "mdns", "llmnr"] {
                register(name, &format!("{side}-started"))?;
                if name != "enip" || !matches!(config.get("app-layer.protocols.enip.enabled").map(String::as_str), Some("no" | "false")) {
                    register(name, &format!("{side}-complete"))?;
                }
            }
        }
        let fw: Vec<_> = entries.iter().map(|e| e.source.as_str()).collect();
        let td: Vec<_> = rules.iter().filter_map(|r| r.source.as_deref()).collect();
        for rule in rules {
            let key = if rule.app_protocol() { "app:td" } else { "packet:td" };
            if let Some(source) = &rule.source {
                tables[key]["rules"].as_array_mut().unwrap().push(json!(source));
            }
        }
        let all: Vec<_> = fw.iter().chain(&td).collect();
        let mut keywords = json!({});
        for rule in self.entries.iter().map(|e| &e.rule).chain(rules) {
            if let Some(phases) = rule.session_names() {
                keywords[rule.sid.to_string()] = json!({"tcp_session":phases});
            }
        }
        let report = json!({"tables":tables, "lists":{"firewall":{"rules":fw},
            "td":{"rules":td}, "all":{"rules":all}}, "keyword_info":keywords});
        let dir = Path::new(config.get("default-log-dir").map_or(".", String::as_str));
        std::fs::write(dir.join("firewall.json"), format!("{report}\n"))?;
        Ok(())
    }
}
