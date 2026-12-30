//! Per-flow rule variables. Evaluate all predicates before applying writes.
use anyhow::{bail, ensure, Context, Result};
use indexmap::{IndexMap, IndexSet};
use std::sync::Arc;

/// Indexed flow variables require a hash builder for lookup and insertion.
/// ```compile_fail,E0599
/// let mut values = indexmap::IndexMap::<String, Vec<u8>, _>::with_hasher(());
/// values.insert(String::from("test"), Vec::new());
/// ```
#[derive(Default, PartialEq)]
pub struct Variables {
    pub threshold: bool,
    // An entropy test records its measurement even when the comparison
    // fails. Values are keyed by inspection buffer, independent of rule ID.
    pub entropy: std::cell::RefCell<Vec<Score>>,
    pub packet: Option<Box<PacketVars>>,
    pub unnamed_bit: bool,
    named: Option<Box<Named>>,
}

// Packet variables and threshold state can be present without any
// rule ever writing a named flow variable. Share the empty maps on
// reads and create private storage only for writes.
#[derive(Default, PartialEq)]
pub(crate) struct Named {
    pub strings: FlowStrings,
    pub bits: IndexSet<Arc<str>>,
    pub integers: IndexMap<Arc<str>, u32>,
}

impl Named {
    fn is_empty(&self) -> bool {
        let Self { strings, bits, integers } = self;
        strings.is_empty() && bits.is_empty() && integers.is_empty()
    }
}

#[derive(PartialEq)]
pub(crate) struct Score {
    pub name: Arc<str>,
    pub value: f64,
    transaction: u64,
}

impl Variables {
    // Inspection visits some groups of transactions newest first to
    // preserve alert priority. The packet logger sees the final field
    // value in parser order, including the last transform on that field.
    pub(crate) fn begin_scores(&mut self) {
        for score in self.entropy.get_mut() { score.transaction = 0; }
    }

    pub(crate) fn score(&self, name: &Arc<str>, value: f64, transaction: u64) {
        let mut scores = self.entropy.borrow_mut();
        if let Some(score) = scores.iter_mut().find(|s| s.name == *name) {
            if score.transaction <= transaction {
                score.transaction = transaction;
                score.value = value;
            }
        } else {
            scores.push(Score { name: name.clone(), value, transaction });
        }
    }

    // Application callbacks collect transaction captures first. Publish
    // them after the packet and stream rules have run in signature order.
    pub(crate) fn prepend_packet_vars(&mut self, mut vars: PacketVars) {
        if let Some(later) = self.packet.take() {
            vars.extend(later.into_iter().take(MAX_PACKET_VARS.saturating_sub(vars.len())));
        }
        self.packet = Some(Box::new(vars));
    }

    pub(crate) fn named(&self) -> &Named {
        static EMPTY: std::sync::LazyLock<Named> = std::sync::LazyLock::new(Named::default);
        match &self.named { Some(value) => value, None => &EMPTY }
    }

    pub(crate) fn named_mut(&mut self) -> &mut Named {
        self.named.get_or_insert_with(Box::default)
    }

    // Only storage attached to the flow satisfies SIG_FLAG_REQUIRE_FLOWVAR.
    pub(crate) fn has_flowvar(&self) -> bool {
        self.threshold || self.unnamed_bit || self.named.as_ref().is_some_and(|n| !n.is_empty())
    }

    pub(crate) fn is_empty(&self) -> bool {
        // A compact flow must not discard any state. List every field
        // here so new kinds of variables require an explicit decision.
        let Self { threshold, entropy, packet, named, unnamed_bit } = self;
        !threshold && !unnamed_bit && packet.is_none() &&
            named.as_ref().is_none_or(|n| n.is_empty()) && entropy.borrow().is_empty()
    }
}

#[derive(Default)]
pub struct Operations {
    tests: Vec<Test>,
    writes: Vec<(Arc<str>, Update)>,
}

enum Test {
    Bits(Vec<Arc<str>>, bool),
    Present(Arc<str>, bool),
    Compare(Arc<str>, crate::uint::DetectUintMode, Target),
}

enum Update {
    Set, Unset, BitList(Vec<Arc<str>>, bool),
    Assign(Target), Add(Target), Subtract(Target),
}

enum Target {
    Value(u32),
    Variable(Arc<str>),
}

impl Target {
    fn resolve(&self, vars: &Variables) -> u32 {
        match self {
            Self::Value(n) => *n,
            Self::Variable(name) => vars.named().integers.get(name).copied().unwrap_or(0),
        }
    }

    fn describe(&self, name: &str, cmd: &str) -> serde_json::Value {
        use serde_json::json;
        let mut info = json!({"cmd":cmd, "var":name});
        match self {
            Self::Value(n) => info["value"] = json!(n),
            Self::Variable(key) => info["target"] = json!(key.as_ref()),
        }
        json!({"name":"flowint", "flowint":info})
    }
}

fn integer_name(text: &str, source: bool) -> bool {
    text.len() > 1 && text.as_bytes()[0].is_ascii_alphabetic() &&
        text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || (source && matches!(b, b'.' | b'/')))
}

impl Update {
    fn bit(&self) -> bool {
        matches!(self, Self::Set | Self::Unset | Self::BitList(..))
    }
}

pub(crate) fn noalert(text: &str) -> bool {
    // The reference reads the initial lowercase command, then an optional
    // comma immediately followed by its argument.
    let Some(suffix) = text.strip_prefix("noalert") else { return false };
    if let Some(name) = suffix.strip_prefix(',') { return name.trim().is_empty() }
    !suffix.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
}

pub(crate) enum BitUse { Set, Unset, IsSet, IsNotSet }

impl Operations {
    pub(crate) fn visit_bits(&self, mut visit: impl FnMut(&str, BitUse)) {
        for test in &self.tests {
            if let Test::Bits(names, set) = test {
                for name in names {
                    visit(name, if *set { BitUse::IsSet } else { BitUse::IsNotSet });
                }
            }
        }
        for (name, action) in &self.writes {
            match action {
                Update::Set => visit(name, BitUse::Set),
                Update::Unset => visit(name, BitUse::Unset),
                // Only tests expand an OR list into per-name counts.
                Update::BitList(..) | Update::Assign(_) | Update::Add(_) | Update::Subtract(_) => (),
            }
        }
    }

    pub fn set_bits(&self) -> impl Iterator<Item = &str> {
        self.writes.iter().filter_map(|(key, op)| matches!(op, Update::Set).then_some(key.as_ref()))
    }

    pub fn required_bits(&self) -> impl Iterator<Item = &str> {
        self.tests.iter().filter_map(|test| match test {
            Test::Bits(keys, true) => Some(keys.iter().map(AsRef::as_ref)),
            _ => None,
        }).flatten()
    }

    pub fn bit_count(&self) -> usize {
        self.tests.iter().filter(|t| matches!(t, Test::Bits(..))).count() +
            self.writes.iter().filter(|(_, op)| op.bit()).count()
    }

    pub fn bits(&mut self, text: &str) -> Result<Option<String>> {
        let (cmd, names) = text.split_once(',').context("missing flowbit name")?;
        let names = names.trim();
        ensure!(!names.is_empty() && names.len() <= 255, "invalid flowbit name length");
        let list = if names.contains('|') {
            let mut keys = Vec::new();
            for token in names.split('|').map(str::trim).filter(|s| !s.is_empty()) {
                ensure!(keys.len() < 100 && !token.contains(' '), "invalid flowbit list");
                keys.push(Arc::from(token));
            }
            ensure!(!keys.is_empty(), "empty flowbit list");
            Some(keys)
        } else {
            ensure!(!names.contains([' ', '\t']), "spaces not allowed in flowbit names");
            None
        };
        let previous_test = |want| self.tests.iter().any(|t| matches!(t, Test::Bits(keys, set)
            if *set == want && keys.len() == 1 && keys[0].as_ref() == names));
        let previous_write = |set| self.writes.iter().any(|(key, op)| key.as_ref() == names &&
            matches!((set, op), (true, Update::Set) | (false, Update::Unset)));
        // Tests run before writes regardless of their order in the rule.
        // Only contradictory tests make a signature unsatisfiable.
        let prior = match cmd {
            "isset" if previous_test(false) => bail!("invalid flowbit command combination in the same signature: isset and isnotset"),
            "isnotset" if previous_test(true) => bail!("invalid flowbit command combination in the same signature: isset and isnotset"),
            "set" if previous_test(true) => Some("isset"),
            "unset" if previous_test(false) => Some("isnotset"),
            "isset" | "unset" if previous_write(true) => Some("set"),
            "isnotset" | "set" if previous_write(false) => Some("unset"),
            _ => None,
        };
        let warning = prior.map(|old| format!("inconsequential flowbit command combination in the same signature: {old} and {cmd}"));
        let action = match cmd {
            "set" | "unset" if list.is_some() => Update::BitList(list.unwrap(), cmd == "set"),
            "set" => Update::Set,
            "unset" => Update::Unset,
            "isset" | "isnotset" => {
                let names = list.unwrap_or_else(|| vec![Arc::from(names)]);
                self.tests.push(Test::Bits(names, cmd == "isset"));
                return Ok(warning);
            }
            _ => bail!(r#"ERROR: flowbits action "{cmd}" is not supported."#),
        };
        self.writes.push((Arc::from(names), action));
        Ok(warning)
    }

    pub fn integer(&mut self, text: &str) -> Result<()> {
        use crate::uint::DetectUintMode::*;
        let (key, rest) = text.split_once(',').context("missing flowint modifier")?;
        let (key, rest) = (key.trim(), rest.trim());
        ensure!(integer_name(key, true), "invalid flowint name {key}");
        let op = ["isset", "isnotset", "notset", "==", "!=", "<=", ">=", "=", "+", "-", "<", ">"]
            .into_iter().find(|op| rest.starts_with(op)).context("invalid flowint modifier")?;
        // The separator after the modifier is optional, even before a variable.
        let rest = rest[op.len()..].trim_start();
        let value = rest.strip_prefix(',').unwrap_or(rest).trim_start();
        let numeric = !value.is_empty() && value.len() <= 10 && value.bytes().all(|b| b.is_ascii_digit());
        let presence = matches!(op, "isset" | "notset" | "isnotset");
        ensure!(numeric || integer_name(value, false) || (presence && value.is_empty()),
            "invalid flowint operand {value}");
        let key = Arc::from(key);
        if presence {
            self.tests.push(Test::Present(key, op == "isset"));
            return Ok(());
        }
        let target = if numeric { Target::Value(value.parse()?) } else { Target::Variable(Arc::from(value)) };
        let change = match op {
            "=" => Update::Assign(target),
            "+" => Update::Add(target),
            "-" => Update::Subtract(target),
            _ => {
                let mode = match op {
                    "==" => DetectUintModeEqual,
                    "!=" => DetectUintModeNe,
                    "<" => DetectUintModeLt,
                    ">" => DetectUintModeGt,
                    "<=" => DetectUintModeLte,
                    ">=" => DetectUintModeGte,
                    _ => unreachable!(),
                };
                self.tests.push(Test::Compare(key, mode, target));
                return Ok(());
            }
        };
        self.writes.push((key, change));
        Ok(())
    }

    pub fn describe(&self, checks: &mut Vec<serde_json::Value>, writes: &mut Vec<serde_json::Value>) {
        use serde_json::json;
        for test in &self.tests {
            if let Test::Present(key, set) = test {
                checks.push(json!({"name":"flowint","flowint":{
                    "cmd":if *set { "isset" } else { "isnotset" }, "var":key.as_ref()}}));
            } else if let Test::Compare(key, mode, target) = test {
                use crate::uint::DetectUintMode::*;
                let cmd = match mode {
                    DetectUintModeEqual => "eq", DetectUintModeNe => "ne",
                    DetectUintModeLt => "lt", DetectUintModeGt => "gt",
                    DetectUintModeLte => "lte", DetectUintModeGte => "gte",
                    _ => unreachable!("flowint has no range or bitmask operator"),
                };
                checks.push(target.describe(key, cmd));
            } else if let Test::Bits(names, set) = test {
                let names = names.iter().map(AsRef::as_ref).collect::<Vec<&str>>();
                let mut info = json!({"cmd":if *set { "isset" } else { "isnotset" }, "names":names});
                if names.len() > 1 { info["operator"] = json!("or"); }
                checks.push(json!({"name":"flowbits", "flowbits":info}));
            }
        }
        for (name, op) in &self.writes {
            let cmd = match op {
                Update::Set => "set", Update::Unset => "unset",
                Update::BitList(names, set) => {
                    let names = names.iter().map(AsRef::as_ref).collect::<Vec<&str>>();
                    writes.push(json!({"name":"flowbits","flowbits":{
                        "cmd":if *set { "set" } else { "unset" }, "operator":"or", "names":names}}));
                    continue;
                }
                Update::Assign(n) | Update::Add(n) | Update::Subtract(n) => {
                    let cmd = if matches!(op, Update::Assign(_)) { "set" }
                        else if matches!(op, Update::Add(_)) { "add" } else { "sub" };
                    writes.push(n.describe(name, cmd));
                    continue;
                }
            };
            writes.push(json!({"name":"flowbits","flowbits":{"cmd":cmd, "names":[name.as_ref()]}}));
        }
    }

    pub fn order(&self) -> (u8, u8) {
        // The flowbit comparator is applied before the flowint comparator.
        // Within each group, writers precede read-modify-write and readers.
        let order = |bits| {
            let read = self.tests.iter().any(|t| matches!(t, Test::Bits(..)) == bits);
            let write = self.writes.iter().any(|(_, op)| op.bit() == bits);
            match (read, write) {
                (false, true) => 0,
                (true, true) => 1,
                (true, false) => 2,
                (false, false) => 3,
            }
        };
        (order(true), order(false))
    }

    pub fn only_bit_sets(&self) -> bool {
        self.tests.is_empty() &&
            self.writes.iter().all(|(_, op)| matches!(op, Update::Set | Update::BitList(_, true)))
    }

    pub(crate) fn reads_bits(&self) -> bool { self.tests.iter().any(|t| matches!(t, Test::Bits(..))) }

    pub fn reads_flow(&self) -> bool { !self.tests.is_empty() }

    pub fn empty(&self) -> bool { self.tests.is_empty() && self.writes.is_empty() }

    pub fn matches(&self, vars: &Variables) -> bool {
        self.tests.iter().all(|test| match test {
            Test::Bits(names, want) => names.iter().any(|n| vars.named().bits.contains(n) == *want),
            Test::Present(key, want) => vars.named().integers.contains_key(key) == *want,
            Test::Compare(key, mode, target) => vars.named().integers.get(key).is_some_and(|value| {
                let cmp = crate::rules::Comparison { mode: mode.clone(), arg1: target.resolve(vars).into(), arg2: 0 };
                cmp.matches((*value).into())
            }),
        })
    }

    pub fn apply(&self, vars: &mut Variables) {
        for (key, change) in &self.writes {
            match change {
                Update::Set => { vars.named_mut().bits.insert(key.clone()); }
                Update::Unset => { vars.named_mut().bits.shift_remove(key); }
                // An OR list supplies alternatives to a test. For a write
                // the reference uses its unnamed slot, leaving all named
                // alternatives unchanged.
                Update::BitList(_, set) => vars.unnamed_bit = *set,
                Update::Assign(v) => {
                    let v = v.resolve(vars);
                    vars.named_mut().integers.insert(key.clone(), v);
                }
                Update::Add(v) => {
                    let v = v.resolve(vars);
                    let n = vars.named_mut().integers.entry(key.clone()).or_default();
                    *n = n.saturating_add(v);
                }
                Update::Subtract(v) => {
                    let v = v.resolve(vars);
                    if let Some(n) = vars.named_mut().integers.get_mut(key) { *n = n.saturating_sub(v); }
                }
            }
        }
    }
}

/// Flow variable names are owned, non-null strings.
/// ```compile_fail,E0308
/// let mut values = indexmap::IndexMap::<String, Vec<u8>>::new();
/// values.insert(None, b"test".to_vec());
/// ```
pub type FlowStrings = IndexMap<String, Vec<u8>>;

// PktVarAdd appends every successful signature's captures. PktVarGet
// returns the first one, while the loggers must visit all of them.
pub type PacketVars = Vec<(String, Vec<u8>)>;
const MAX_PACKET_VARS: usize = 64;

// Raw reassembly runs ahead of packet detection. Keep captures in reverse
// rank order so the next eligible write is at the end. Insert before
// equal ranks to preserve the order of groups from one signature.
#[derive(Default)]
pub(crate) struct StreamCaptures(Vec<(usize, (String, Vec<u8>))>);

impl StreamCaptures {
    pub(crate) fn clear(&mut self) { self.0.clear(); }

    pub(crate) fn stage(&mut self, rank: usize, vars: &mut PacketVars) {
        for entry in vars.drain(..).take(MAX_PACKET_VARS - self.0.len()) {
            let pos = self.0.partition_point(|(r, _)| *r > rank);
            self.0.insert(pos, (rank, entry));
        }
    }

    pub(crate) fn publish(&mut self, rank: usize, vars: &mut PacketVars) {
        while self.0.last().is_some_and(|(r, _)| *r <= rank) {
            let (_, entry) = self.0.pop().unwrap();
            if vars.len() < MAX_PACKET_VARS { vars.push(entry); }
        }
    }
}

pub struct Captures {
    pub field: Option<crate::http::Buffer>,
    pattern: suricata_pcre::Regex,
    targets: Vec<(Scope, String)>,
    pub anchor: Option<Vec<u8>>,
}

enum Scope { Packet, Flow, Alert }

impl Captures {
    pub(crate) fn target_count(&self) -> usize { self.targets.len() }

    pub(crate) fn register(&self, names: &crate::rules::analysis::Names) {
        use crate::rules::analysis::Kind;
        for (scope, name) in &self.targets {
            names.register(match scope {
                Scope::Packet => Kind::PacketVar, Scope::Flow => Kind::FlowVar,
                Scope::Alert => Kind::AlertVar,
            }, name);
        }
    }

    pub fn new(pattern: suricata_pcre::Regex, text: &str, field: Option<crate::http::Buffer>) -> Result<Self> {
        let mut targets = Vec::new();
        for spec in text.split(',') {
            let (scope, name) = spec.trim().split_once(':').context("expected capture scope and name")?;
            let scope = match scope {
                "flow" => Scope::Flow,
                "pkt" => Scope::Packet,
                "alert" => Scope::Alert,
                _ => bail!("unsupported capture scope"),
            };
            ensure!(!name.is_empty() && name.len() <= 255, "invalid capture name");
            targets.push((scope, name.to_owned()));
        }
        ensure!(targets.len() <= suricata_pcre::CAPTURE_MAX && targets.len() + 1 == pattern.captures_len(), "capture count mismatch");
        Ok(Self { field, pattern, targets, anchor: None })
    }

    pub fn order(&self) -> (bool, bool) {
        // Writers of both scopes precede single-scope writers.
        (!self.targets.iter().any(|t| matches!(t.0, Scope::Flow)),
         !self.targets.iter().any(|t| matches!(t.0, Scope::Packet)))
    }

    pub fn input<'a>(&self, data: &'a [u8]) -> Option<&'a [u8]> {
        let Some(anchor) = &self.anchor else { return Some(data) };
        let start = data.windows(anchor.len()).position(|w| w == anchor)?;
        Some(&data[start + anchor.len()..])
    }

    pub fn context(&self, event: &mut serde_json::Value, data: &[u8]) {
        if let Some(context) = self.alert_context(data, 0) {
            event["alert"]["context"] = context;
        }
    }

    pub fn alert_context(&self, data: &[u8], old: usize) -> Option<serde_json::Value> {
        if !self.targets.iter().any(|(scope, _)| matches!(scope, Scope::Alert)) { return None }
        let data = self.input(data)?;
        let groups = if old == 0 {
            self.pattern.captures(data)?
        } else {
            self.pattern.captures_iter(data).take(4096)
                .find(|groups| groups.get(0).is_some_and(|m| m.end() > old))?
        };
        let mut context = serde_json::Value::Null;
        for (index, (scope, name)) in self.targets.iter().enumerate() {
            if !matches!(scope, Scope::Alert) { continue }
            if let Some(value) = groups.get(index + 1) {
                context[name] = serde_json::json!(
                    String::from_utf8_lossy(&value.as_bytes()[..value.len().min(4096)]));
            }
        }
        (!context.is_null()).then_some(context)
    }

    pub fn apply(&self, flow: &mut Variables, data: &[u8], old: usize, packet: &mut PacketVars) -> bool {
        self.store(Some(flow), data, old, packet)
    }

    pub fn store(&self, mut flow: Option<&mut Variables>, data: &[u8], old: usize, packet: &mut PacketVars) -> bool {
        if self.targets.iter().all(|t| matches!(t.0, Scope::Alert)) { return false }
        let Some(data) = self.input(data) else { return false };
        let Some(groups) = self.pattern.captures_iter(data).take(4096)
            .find(|groups| groups.get(0).is_some_and(|m| m.end() > old)) else { return false };
        let start = packet.len();
        for (index, (local, name)) in self.targets.iter().enumerate() {
            let Some(value) = groups.get(index + 1) else { continue };
            let bytes = &value.as_bytes()[..value.len().min(4096)];
            match local {
                Scope::Packet => {
                    // Within one match the last capture replaces the
                    // earlier pending value before the rule commits.
                    if let Some((_, data)) = packet[start..].iter_mut().find(|(k, _)| k == name) {
                        *data = bytes.to_vec();
                    } else if packet.len() < MAX_PACKET_VARS {
                        packet.push((name.clone(), bytes.to_vec()));
                    }
                }
                Scope::Flow => {
                    let Some(vars) = flow.as_mut() else { continue };
                    let values = &mut vars.named_mut().strings;
                    if values.len() < 64 || values.contains_key(name) {
                        values.insert(name.clone(), bytes.to_vec());
                    }
                }
                Scope::Alert => (),
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_captures_follow_packet_rank_and_preserve_group_order() {
        let mut stream = StreamCaptures::default();
        let pair = |n| ("same".to_owned(), vec![n]);
        stream.stage(5, &mut vec![pair(4), pair(5)]);
        stream.stage(2, &mut vec![pair(1), pair(2)]);
        let mut packet = PacketVars::new();
        stream.publish(1, &mut packet);
        assert!(packet.is_empty());
        stream.publish(3, &mut packet);
        assert_eq!(packet, [pair(1), pair(2)]);
        packet.push(pair(3));
        stream.publish(usize::MAX, &mut packet);
        assert_eq!(packet, [pair(1), pair(2), pair(3), pair(4), pair(5)]);
        stream.stage(1, &mut vec![pair(6)]);
        stream.clear();
        stream.publish(usize::MAX, &mut packet);
        assert_eq!(packet.len(), 5);
    }

    #[test]
    fn reads_do_not_allocate_named_flow_state() {
        let mut vars = Variables::default();
        let mut ops = Operations::default();
        ops.bits("isnotset,seen").unwrap();
        assert!(ops.matches(&vars));
        assert!(vars.named().strings.is_empty() && vars.named.is_none());
        vars.named_mut().bits.insert("seen".into());
        assert!(!ops.matches(&vars) && vars.has_flowvar() && !vars.is_empty());
        assert!(ops.matches(&Variables::default()));
        vars.named_mut().bits.clear();
        assert!(!vars.has_flowvar() && vars.is_empty());
    }

    #[test]
    fn condition_before_update() {
        let mut ops = Operations::default();
        ops.bits("isnotset,seen").unwrap();
        ops.bits("set,seen").unwrap();
        ops.integer("count,+,1").unwrap();
        let mut vars = Variables::default();
        assert!(ops.matches(&vars));
        assert!(vars.named().integers.is_empty());
        ops.apply(&mut vars);
        assert!(!ops.matches(&vars));
        assert_eq!(vars.named().integers["count"], 1);
    }

    #[test]
    fn integer_limits() {
        let mut ops = Operations::default();
        for s in ["num,=,4294967294", "num,+,5", "min,=,0", "min,-,1"] { ops.integer(s).unwrap(); }
        let mut vars = Variables::default();
        ops.apply(&mut vars);
        assert_eq!(vars.named().integers["num"], u32::MAX);
        assert_eq!(vars.named().integers["min"], 0);
    }

    #[test]
    fn alert_context_is_local_even_without_a_flow() {
        let pattern = suricata_pcre::Regex::compile("([a-z]+)=([0-9]+)", "", true, Default::default()).unwrap();
        let captures = Captures::new(pattern, "flow:name,alert:value", None).unwrap();
        let mut packet = PacketVars::default();
        captures.store(None, b"sample=42", 0, &mut packet);
        assert!(packet.is_empty());
        let mut event = serde_json::json!({"alert": {}});
        captures.context(&mut event, b"sample=42");
        assert_eq!(event["alert"]["context"], serde_json::json!({"value": "42"}));
        let mut next = serde_json::json!({"alert": {}});
        captures.context(&mut next, b"no match");
        assert!(next["alert"].get("context").is_none());
        let second = captures.alert_context(b"first=11 second=22", 8).unwrap();
        assert_eq!(second, serde_json::json!({"value": "22"}));
        assert!(captures.alert_context(b"first=11", 8).is_none());
    }

    #[test]
    fn captures_respect_scope_and_reassembly_progress() {
        let pattern = suricata_pcre::Regex::compile("([a-z]+)=([0-9]+)", "", true, Default::default()).unwrap();
        assert!(Captures::new(pattern.clone(), "flow:name", None).is_err());
        assert!(Captures::new(pattern.clone(), "flow:name,unknown:value", None).is_err());
        let captures = Captures::new(pattern, "flow:name, pkt:value", None).unwrap();
        let mut flow = Variables::default();
        let mut packet = PacketVars::default();
        assert!(captures.apply(&mut flow, b"first=1", 0, &mut packet));
        assert_eq!(flow.named().strings["name"], b"first");
        assert_eq!(packet, [("value".into(), b"1".to_vec())]);
        packet.clear();
        assert!(!captures.apply(&mut flow, b"first=1", 7, &mut packet));
        assert!(packet.is_empty());
        assert!(captures.apply(&mut flow, b"first=1 next=2", 7, &mut packet));
        assert_eq!(flow.named().strings["name"], b"next");
        assert_eq!(packet, [("value".into(), b"2".to_vec())]);
    }
}
