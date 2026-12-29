//! A packet postmatch operates on transaction zero of the active parser.
//! Hook and buffer matches use their own transaction's logging flags.
use super::{ByteValues, Packet, Rule, Selection};
use crate::app_proto::App;
use crate::flow::Flow;

// These are ordered so that a subsequent postmatch cannot undo a
// transaction policy already selected by an earlier config option.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum PostMatch {
    #[default]
    None,
    Other,
    Transaction,
    DisableLog,
}

impl PostMatch {
    pub(super) fn parse(option: &str) -> anyhow::Result<Self> {
        use anyhow::{ensure, Context};
        let mut pairs = option.split(',').map(|part| {
            let mut words = part.split_whitespace();
            match (words.next(), words.next(), words.next()) {
                (Some(k), Some(v), None) => Some((k, v)),
                _ => None,
            }
        });
        let (subsystem, action) = pairs.next().flatten().context("missing config action")?;
        let (key, kind) = pairs.next().flatten().context("missing config type")?;
        let (scope_key, scope) = pairs.next().flatten().context("missing config scope")?;
        ensure!(matches!(subsystem, "logging" | "tracking") && action == "disable" &&
            key == "type" && matches!(kind, "tx" | "flow") && scope_key == "scope" &&
            matches!(scope, "tx" | "flow" | "packet") && pairs.next().is_none(),
            "invalid config setting");
        ensure!((subsystem, kind, scope) != ("tracking", "flow", "packet"),
            "disabling flow tracking is only supported in the pre_flow hook");
        Ok(match (scope, kind) {
            ("tx", "tx") => Self::DisableLog,
            ("tx", _) => Self::Transaction,
            _ => Self::Other,
        })
    }
}

#[derive(Default)]
pub(crate) struct Policy {
    pub(crate) pending: Vec<App>,
    disabled: Option<App>,
}

impl Rule {
    pub(crate) fn disables_tx_log(&self) -> bool { self.config == PostMatch::DisableLog }

    pub(super) fn preview_log_policy(&self) -> bool {
        self.disables_tx_log() && !self.stream_only() && self.script.is_none() && self.hosts.is_empty() && self.stream_events.empty() &&
            !self.conditions.iter().any(|c| matches!(c, super::Condition::Dataset(_, test) if test.mutable()))
    }

    fn log_protocol(&self) -> App {
        if self.header.tls { return App::Tls }
        if self.header.ftp { return App::Ftp }
        if self.header.transfer { return App::FtpData }
        if self.header.ssh { return App::Ssh }
        if self.header.smtp { return App::Smtp }
        if self.header.smb { return App::Smb }
        if self.header.http {
            return match self.header.http_version {
                Some(1) => App::Http,
                Some(2) => App::Http2,
                _ => App::HttpAny,
            }
        }
        self.packet_protocol().unwrap_or(App::Unknown)
    }
}

impl Flow {
    // Some parsers log before the packet alert queue runs, including on
    // the very delivery which identifies the application. Check the wire
    // predicates here and leave the protocol test to the logger. Scripts,
    // host updates, thresholds and captures run only in normal inspection.
    pub(crate) fn prepare_config(&mut self, selected: Selection<'_>, packet: &Packet, reverse: bool) {
        if self.packet_policy.is_some() { self.clear_config(); }
        if self.passive_drop || self.action == Some(super::Action::Pass) { return }
        for rule in selected.packet_config() {
            let reverse = reverse && !self.pending_orientation(packet);
            if !rule.packet_tests::<true, false>(packet, Some((self, reverse)), None, &mut ByteValues::default(), None) {
                continue
            }
            let app = rule.log_protocol();
            let pending = &mut self.packet_policy.get_or_insert_with(Default::default).pending;
            if !pending.contains(&app) { pending.push(app); }
        }
    }

    pub(crate) fn configure_http_flush(&mut self, rules: Selection<'_>) {
        // The switching packet triggers a detect/log pair with no wire
        // payload. Its eligible protocol postmatches run on the old parser.
        for rule in rules.packet_config().filter(|rule| rule.protocol_flush()) {
            if [false, true].into_iter().any(|side| rule.matches(&self.endpoint_packet(side), Some((self, side)), None)) {
                self.confirm_config(None);
                break
            }
        }
    }

    pub(crate) fn confirm_config(&mut self, eof: Option<bool>) {
        let app = match self.detection.current() {
            // The upgrade transaction still belongs to HTTP/1 while
            // the HTTP/2 preface is pending.
            App::Http2 if self.http2.as_ref().is_some_and(|h| h.upgrade_pending) => App::Http,
            App::Unknown if eof == Some(true) && self.http.as_ref().is_some_and(|h| h.detected()) => App::Http,
            app => app,
        };
        // The timeout inspection can precede the parser's final drain.
        if (eof.is_some() || self.transactions != 0) && !matches!(app, App::Unknown | App::Failed) {
            self.packet_policy.get_or_insert_with(Default::default).disabled = Some(app);
        }
    }

    pub(crate) fn log_tx(&self, app: App, id: u64) -> bool {
        if id != 0 { return true }
        let Some(policy) = &self.packet_policy else { return true };
        policy.disabled != Some(app) && !policy.pending.iter().any(|&want|
            want == App::Unknown || want == app || want == App::HttpAny && matches!(app, App::Http | App::Http2) ||
            want == App::Dcerpc && app == App::Smb)
    }

    pub(crate) fn clear_config(&mut self) {
        if let Some(policy) = self.packet_policy.as_mut() { policy.pending.clear(); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::Compiled;
    use crate::decode::Protocol;

    const DISABLE: &str = "config: logging disable, type tx, scope tx;";

    #[test]
    fn config_uses_three_ordered_pairs() {
        for (setting, accepted) in [
            ("logging disable, type tx, scope tx", true),
            ("tracking disable, type tx, scope tx", true),
            ("tracking disable, type flow, scope packet", false),
            ("logging disable, type tx, scope packet", true),
            ("logging disable, type flow, scope tx", true),
            ("logging disable, type tx, scope flow", true),
            ("logging enable, type tx, scope tx", false),
            ("logging disable type, tx, scope tx", false),
            ("logging disable, scope tx, type tx", false),
            ("logging disable, type tx", false),
            ("logging disable, type tx, scope tx,", false),
        ] {
            let line = format!("alert ip any any -> any any (config:{setting}; sid:1;)");
            assert_eq!(Rule::parse(&line).is_ok(), accepted, "{setting}");
        }
    }

    #[test]
    fn scope_and_type_control_flow_requirements_and_logging() {
        let packet = crate::legacy::tcp_flow(25).endpoint_packet(false);
        for (kind, scope, untracked, disabled) in [
            ("flow", "tx", false, false),
            ("tx", "packet", true, false),
            ("tx", "tx", false, true),
        ] {
            let line = format!("alert tcp any any -> any any (config:logging disable, type {kind}, scope {scope}; sid:1;)");
            let rule = Rule::parse(&line).unwrap();
            assert_eq!(rule.matches(&packet, None, None), untracked);
            assert!(!rule.once_per_direction(Protocol::Tcp));
            assert_eq!(rule.disables_tx_log(), disabled);
        }
    }

    #[test]
    fn packet_policy_applies_only_to_the_first_active_transaction() {
        let mut flow = crate::legacy::tcp_flow(25);
        let line = format!("config smtp any any -> any 25 (flow:to_server; {DISABLE} sid:1;)");
        let compiled = Compiled::new(vec![Rule::parse(&line).unwrap()]);
        let selected = compiled.select(None);
        flow.prepare_config(selected, &flow.endpoint_packet(true), true);
        assert!(flow.log_tx(App::Smtp, 0));
        flow.prepare_config(selected, &flow.endpoint_packet(false), false);
        assert!(!flow.log_tx(App::Smtp, 0));
        assert!(flow.log_tx(App::Smtp, 1));
        assert!(flow.log_tx(App::Tls, 0));
        flow.confirm_config(None);
        flow.clear_config();
        assert!(flow.log_tx(App::Smtp, 0));

        flow.detection.identify_at_eof(App::Smtp);
        flow.transactions = 1;
        flow.confirm_config(None);
        flow.clear_config();
        assert!(!flow.log_tx(App::Smtp, 0));
        assert!(flow.log_tx(App::Smtp, 1));
        assert!(flow.log_tx(App::Tls, 0));
    }

    #[test]
    fn hook_rules_do_not_become_packet_rules() {
        let mut flow = crate::legacy::tcp_flow(80);
        let line = format!("alert http any any -> any any (http.uri; content:\"/page\"; {DISABLE} sid:1;)");
        let compiled = Compiled::new(vec![Rule::parse(&line).unwrap()]);
        flow.prepare_config(compiled.select(None), &flow.endpoint_packet(false), false);
        assert!(flow.log_tx(App::Http, 0));
        assert!(flow.packet_policy.is_none());
    }
}
