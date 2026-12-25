// SPDX-FileCopyrightText: Copyright 2026 Open Information Security Foundation
// SPDX-License-Identifier: GPL-2.0-only

//! Rule parsing.
//!
//! The job of this module is to do its best at parsing out fields of
//! interest from a rule rather than to validate the rule.

use std::collections::HashMap;
use std::collections::HashSet;
use std::fmt;

/// Rule actions we expect to see.
const ACTIONS: &[&str] = &[
    "alert",
    "log",
    "pass",
    "activate",
    "dynamic",
    "drop",
    "reject",
    "sdrop",
    "rejectsrc",
    "rejectdst",
    "rejectboth",
];

/// The gid and sid of a rule.
pub type RuleId = (u64, u64);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleError {
    /// An option is not terminated by a semicolon.
    NoEndOfOption,
    /// The rule has no sid, or a sid of 0.
    BadSid,
    /// An option that must have a number as its value does not.
    BadNumber(String),
}

impl fmt::Display for RuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RuleError::NoEndOfOption => write!(f, "no end of option"),
            RuleError::BadSid => write!(f, "missing or bad sid"),
            RuleError::BadNumber(name) => write!(f, "invalid value for {name}"),
        }
    }
}

impl std::error::Error for RuleError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// False if the rule is commented out.
    pub enabled: bool,
    pub action: String,
    pub proto: Option<String>,
    pub source_addr: Option<String>,
    pub source_port: Option<String>,
    pub direction: Option<String>,
    pub dest_addr: Option<String>,
    pub dest_port: Option<String>,
    /// The name of the file the rule is from.
    pub group: Option<String>,
    pub gid: u64,
    pub sid: u64,
    pub rev: u64,
    pub msg: String,
    pub flowbits: Vec<String>,
    pub metadata: Vec<String>,
    pub noalert: bool,
    /// The rule uses JA3 keywords.
    pub ja3: bool,
    /// The rule without any leading comment characters.
    pub raw: String,
}

/// An option of a rule, with the location of the option in the raw rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleOption<'a> {
    /// Offset of the option, including leading white space.
    pub start: usize,
    /// Offset of the semicolon ending the option.
    pub end: usize,
    pub name: &'a str,
    pub value: Option<&'a str>,
}

/// Iterator over the options of a rule.
pub struct RuleOptions<'a> {
    raw: &'a str,
    pos: usize,
    end: usize,
}

impl<'a> RuleOptions<'a> {
    fn new(raw: &'a str) -> Self {
        // An opening parenthesis always comes before the options and the
        // rule always ends with a closing one.
        let pos = raw.find('(').map_or(raw.len(), |i| i + 1);
        let end = raw.rfind(')').unwrap_or(0).max(pos);
        Self { raw, pos, end }
    }
}

impl<'a> Iterator for RuleOptions<'a> {
    type Item = Result<RuleOption<'a>, RuleError>;

    fn next(&mut self) -> Option<Self::Item> {
        let start = self.pos;
        let rest = &self.raw[start..self.end];
        if rest.trim().is_empty() {
            return None;
        }
        let bytes = rest.as_bytes();
        let end = (0..bytes.len()).find(|&i| bytes[i] == b';' && (i == 0 || bytes[i - 1] != b'\\'));
        let Some(end) = end else {
            self.pos = self.end;
            return Some(Err(RuleError::NoEndOfOption));
        };
        self.pos = start + end + 1;
        let option = rest[..end].trim();
        let (name, value) = match option.split_once(':') {
            Some((name, value)) => (name.trim(), Some(value.trim())),
            None => (option, None),
        };
        Some(Ok(RuleOption {
            start,
            end: start + end,
            name,
            value,
        }))
    }
}

/// The parts of a rule header.
#[derive(Default)]
struct Header<'a> {
    action: &'a str,
    proto: Option<&'a str>,
    source_addr: Option<&'a str>,
    source_port: Option<&'a str>,
    direction: Option<&'a str>,
    dest_addr: Option<&'a str>,
    dest_port: Option<&'a str>,
}

impl<'a> Header<'a> {
    fn parse(header: &'a str) -> Option<Self> {
        // The header of a decoder rule is just the action.
        if !header.contains(char::is_whitespace) {
            return Some(Header {
                action: header,
                ..Default::default()
            });
        }
        let mut rem = header;
        let mut next = || -> Option<&'a str> {
            let token = next_header_token(rem)?;
            rem = rem[token.len()..].trim_start();
            Some(token)
        };
        Some(Header {
            action: next()?,
            proto: Some(next()?),
            source_addr: Some(next()?),
            source_port: Some(next()?),
            direction: Some(next()?),
            dest_addr: Some(next()?),
            dest_port: Some(next()?),
        })
    }
}

/// Return the first token of a header. Lists may contain white space.
fn next_header_token(buf: &str) -> Option<&str> {
    if buf.is_empty() {
        return None;
    }
    if !buf.trim_start_matches('!').starts_with('[') {
        return buf.split_whitespace().next();
    }
    let mut depth = 0;
    for (i, c) in buf.char_indices() {
        match c {
            '[' => depth += 1,
            ']' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&buf[..i + 1]);
                }
            }
            _ => {}
        }
    }
    None
}

fn parse_number(option: &RuleOption) -> Result<u64, RuleError> {
    option
        .value
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| RuleError::BadNumber(option.name.to_string()))
}

impl Rule {
    /// Parse a rule from a single line.
    ///
    /// Returns None if the line does not look like a rule, for example if
    /// it is a comment.
    pub fn parse(buf: &str, group: Option<&str>) -> Result<Option<Rule>, RuleError> {
        let buf = buf.trim();
        let enabled = !buf.starts_with('#');
        let raw = buf.trim_start_matches(|c: char| c == '#' || c.is_whitespace());

        // A modified rule may no longer be a single line.
        if !raw.ends_with(')') || raw.contains('\n') {
            return Ok(None);
        }
        let Some((header, _)) = raw.split_once('(') else {
            return Ok(None);
        };
        let header = header.trim();
        if header.is_empty() || header.contains(')') {
            return Ok(None);
        }
        let Some(header) = Header::parse(header) else {
            return Ok(None);
        };
        if !ACTIONS.contains(&header.action) {
            return Ok(None);
        }

        let owned = |v: Option<&str>| v.map(|v| v.to_string());
        let mut rule = Rule {
            enabled,
            action: header.action.to_string(),
            proto: owned(header.proto),
            source_addr: owned(header.source_addr),
            source_port: owned(header.source_port),
            direction: owned(header.direction),
            dest_addr: owned(header.dest_addr),
            dest_port: owned(header.dest_port),
            group: owned(group),
            gid: 1,
            sid: 0,
            rev: 0,
            msg: String::new(),
            flowbits: vec![],
            metadata: vec![],
            noalert: false,
            ja3: false,
            raw: raw.to_string(),
        };

        for option in RuleOptions::new(raw) {
            let option = option?;
            let value = option.value.unwrap_or_default();
            match option.name {
                "gid" => rule.gid = parse_number(&option)?,
                "sid" => rule.sid = parse_number(&option)?,
                "rev" => rule.rev = parse_number(&option)?,
                "metadata" => rule
                    .metadata
                    .extend(value.split(',').map(|v| v.trim().to_string())),
                "flowbits" => {
                    if value.contains("noalert") {
                        rule.noalert = true;
                    }
                    rule.flowbits.push(value.to_string());
                }
                "noalert" => rule.noalert = true,
                "msg" => {
                    let msg = value
                        .strip_prefix('"')
                        .and_then(|v| v.strip_suffix('"'))
                        .unwrap_or(value);
                    rule.msg = msg.to_string();
                }
                name if name.starts_with("ja3") => rule.ja3 = true,
                _ => {}
            }
        }

        if rule.sid == 0 {
            return Err(RuleError::BadSid);
        }

        Ok(Some(rule))
    }

    pub fn id(&self) -> RuleId {
        (self.gid, self.sid)
    }

    /// The gid and sid formatted like `[GID:SID]`.
    pub fn idstr(&self) -> String {
        format!("[{}:{}]", self.gid, self.sid)
    }

    /// A brief description of the rule.
    pub fn brief(&self) -> String {
        format!(
            "{}[{}:{}] {}",
            if self.enabled { "" } else { "# " },
            self.gid,
            self.sid,
            self.msg
        )
    }

    /// The options of the rule, in order.
    ///
    /// The rule was already parsed, so options that fail to parse are not
    /// expected.
    pub fn options(&self) -> impl Iterator<Item = RuleOption<'_>> {
        RuleOptions::new(&self.raw).map_while(Result::ok)
    }

    /// Make the rule a noalert rule, adding the noalert option if needed.
    pub fn set_noalert(&mut self) {
        self.noalert = true;
        // Not from the noalert field, as that is also set for a flowbit with
        // noalert in its name.
        let has_noalert = self.options().any(|o| match o.name {
            "noalert" => true,
            "flowbits" => o.value.is_some_and(|v| v.trim() == "noalert"),
            _ => false,
        });
        if has_noalert {
            return;
        }
        let sid = self.options().find(|o| o.name == "sid").map(|o| o.start);
        if let Some(offset) = sid {
            self.raw.insert_str(offset, " noalert;");
        }
    }
}

/// Formats the rule, commented out if it is disabled.
impl fmt::Display for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !self.enabled {
            f.write_str("# ")?;
        }
        f.write_str(&self.raw)
    }
}

/// A line of a rule file, after joining the lines of a multi-line rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleLine<'a> {
    /// The line or lines as found in the file.
    pub source: &'a [u8],
    /// The joined line, or None if not valid UTF-8.
    pub text: Option<String>,
}

/// Iterator over the lines of a rule file.
pub struct RuleLines<'a> {
    buf: &'a [u8],
}

impl<'a> RuleLines<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }
}

impl<'a> Iterator for RuleLines<'a> {
    type Item = RuleLine<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let mut text = String::new();
        let mut pos = 0;
        while pos < self.buf.len() {
            let len = self.buf[pos..]
                .iter()
                .position(|&b| b == b'\n')
                .map_or(self.buf.len() - pos, |i| i + 1);
            let line = std::str::from_utf8(&self.buf[pos..pos + len]);
            pos += len;
            // A line that is not valid also ends the rule its part of.
            let Ok(line) = line else {
                let (source, rest) = self.buf.split_at(pos);
                self.buf = rest;
                return Some(RuleLine { source, text: None });
            };
            let line = line.trim_end();
            if let Some(line) = line.strip_suffix('\\') {
                text.push_str(line);
                text.push(' ');
                continue;
            }
            text.push_str(line);
            let (source, rest) = self.buf.split_at(pos);
            self.buf = rest;
            return Some(RuleLine {
                source,
                text: Some(text),
            });
        }
        if pos == 0 {
            return None;
        }
        // The end of the file in the middle of a multi-line rule.
        let source = std::mem::take(&mut self.buf);
        Some(RuleLine {
            source,
            text: Some(text),
        })
    }
}

/// Parse all the rules in a file, logging those that fail to parse.
pub fn parse_rules(buf: &[u8], group: Option<&str>) -> Vec<Rule> {
    let mut rules = vec![];
    for line in RuleLines::new(buf) {
        let Some(text) = line.text else {
            crate::warning!(
                "Skipping rule due to encoding issue: {}",
                String::from_utf8_lossy(line.source).trim()
            );
            continue;
        };
        match Rule::parse(&text, group) {
            Ok(Some(rule)) => rules.push(rule),
            Ok(None) => {}
            Err(err) => crate::error!("Failed to parse rule: {}: {}", text.trim(), err),
        }
    }
    rules
}

/// Rules by ID, in the order they were added.
#[derive(Debug, Default)]
pub struct RuleMap {
    rules: Vec<Rule>,
    index: HashMap<RuleId, usize>,
}

impl RuleMap {
    /// Build a map from a list of rules.
    ///
    /// If there is more than one rule with an ID, the one with the higher
    /// revision is used.
    pub fn new(rules: Vec<Rule>) -> Self {
        let mut map = RuleMap::default();
        for rule in rules {
            let Some(&i) = map.index.get(&rule.id()) else {
                map.index.insert(rule.id(), map.rules.len());
                map.rules.push(rule);
                continue;
            };
            let existing = &mut map.rules[i];
            if rule.rev == existing.rev {
                crate::warning!(
                    "Found duplicate rule SID {} with same revision, keeping the first rule seen.",
                    rule.sid
                );
            } else if rule.rev > existing.rev {
                crate::warning!(
                    "Found duplicate rule SID {}, keeping the rule with greater revision.",
                    rule.sid
                );
                *existing = rule;
            }
        }
        map
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn enabled_count(&self) -> usize {
        self.rules.iter().filter(|r| r.enabled).count()
    }

    pub fn contains(&self, id: RuleId) -> bool {
        self.index.contains_key(&id)
    }

    /// The IDs the rules can be looked up by.
    pub fn ids(&self) -> impl Iterator<Item = RuleId> + '_ {
        self.index.keys().copied()
    }

    pub fn get(&self, id: RuleId) -> Option<&Rule> {
        self.index.get(&id).map(|&i| &self.rules[i])
    }

    pub fn get_mut(&mut self, id: RuleId) -> Option<&mut Rule> {
        self.index.get(&id).map(|&i| &mut self.rules[i])
    }

    pub fn iter(&self) -> impl Iterator<Item = &Rule> {
        self.rules.iter()
    }

    /// Iterate over the rules for modification. The gid and sid of a rule
    /// may be modified, but the rule can still only be looked up by its
    /// original ID.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut Rule> {
        self.rules.iter_mut()
    }
}

fn parse_flowbit(flowbit: &str) -> (&str, Option<&str>) {
    match flowbit.split_once(',') {
        Some((command, name)) => (command.trim(), Some(name.trim())),
        None => (flowbit.trim(), None),
    }
}

/// Enable the disabled rules that set flowbits checked by enabled rules.
///
/// The rules enabled are made noalert rules. Returns the number of rules
/// that were enabled.
pub fn resolve_flowbits(rules: &mut RuleMap) -> usize {
    let mut count = 0;
    loop {
        let required: HashSet<String> = rules
            .iter()
            .filter(|rule| rule.enabled)
            .flat_map(|rule| rule.flowbits.iter())
            .filter_map(|flowbit| match parse_flowbit(flowbit) {
                ("isset" | "isnotset", Some(name)) => Some(name.to_string()),
                _ => None,
            })
            .collect();
        let mut changed = false;
        for rule in rules.iter_mut().filter(|rule| !rule.enabled) {
            let needed = rule
                .flowbits
                .iter()
                .any(|flowbit| match parse_flowbit(flowbit) {
                    ("set" | "setx" | "unset" | "toggle", Some(name)) => required.contains(name),
                    _ => false,
                });
            if needed {
                crate::debug!("Enabling rule for flowbits: {}", rule.brief());
                rule.enabled = true;
                rule.set_noalert();
                count += 1;
                changed = true;
            }
        }
        if !changed {
            return count;
        }
    }
}

/// The names of the variables in a rule address or port.
pub fn parse_var_names(var: Option<&str>) -> Vec<&str> {
    let Some(var) = var else {
        return vec![];
    };
    var.split('$')
        .skip(1)
        .map(|v| {
            let end = v
                .find(|c: char| !c.is_alphanumeric() && c != '_')
                .unwrap_or(v.len());
            &v[..end]
        })
        .filter(|v| !v.is_empty())
        .collect()
}

#[cfg(test)]
mod test {
    use super::*;

    fn parse(buf: &str) -> Rule {
        Rule::parse(buf, None).unwrap().unwrap()
    }

    #[test]
    fn test_parse() {
        // Some mods have been made to this rule (flowbits) for the
        // purpose of testing.
        let rule = parse(
            r#"alert tcp $HOME_NET any -> $EXTERNAL_NET $HTTP_PORTS (msg:"ET CURRENT_EVENTS Request to .in FakeAV Campaign June 19 2012 exe or zip"; flow:established,to_server; content:"setup."; fast_pattern:only; http_uri; content:".in|0d 0a|"; flowbits:isset,somebit; flowbits:unset,otherbit; http_header; pcre:"/\/[a-f0-9]{16}\/([a-z0-9]{1,3}\/)?setup\.(exe|zip)$/U"; pcre:"/^Host\x3a\s.+\.in\r?$/Hmi"; metadata:stage,hostile_download; reference:url,isc.sans.edu/diary/+Vulnerabilityqueerprocessbrittleness/13501; classtype:trojan-activity; sid:2014929; rev:1;)"#,
        );
        assert!(rule.enabled);
        assert_eq!(rule.action, "alert");
        assert_eq!(rule.proto.as_deref(), Some("tcp"));
        assert_eq!(rule.direction.as_deref(), Some("->"));
        assert_eq!(rule.id(), (1, 2014929));
        assert_eq!(rule.rev, 1);
        assert_eq!(
            rule.msg,
            "ET CURRENT_EVENTS Request to .in FakeAV Campaign June 19 2012 exe or zip"
        );
        assert_eq!(rule.metadata, ["stage", "hostile_download"]);
        assert_eq!(rule.flowbits, ["isset,somebit", "unset,otherbit"]);
    }

    #[test]
    fn test_parse_actions() {
        for action in ["drop", "reject", "rejectsrc", "rejectdst", "rejectboth"] {
            let rule = parse(&format!(
                r#"{action} tcp any any -> any any (msg:"some message"; sid:1; rev:1;)"#
            ));
            assert_eq!(rule.action, action);
        }
        let rule = r#"unknown tcp any any -> any any (msg:"some message"; sid:1; rev:1;)"#;
        assert_eq!(Rule::parse(rule, None), Ok(None));
    }

    #[test]
    fn test_parse_disabled() {
        let raw = r#"alert tcp $HOME_NET any -> $EXTERNAL_NET any (msg:"some message"; sid:1;)"#;
        for prefix in ["# ", "#", "## ", "## #"] {
            let mut rule = parse(&format!("{prefix}{raw}"));
            assert!(!rule.enabled);
            assert_eq!(rule.raw, raw);
            assert_eq!(rule.to_string(), format!("# {raw}"));
            rule.enabled = true;
            assert_eq!(rule.to_string(), raw);
        }
    }

    #[test]
    fn test_parse_not_a_rule() {
        for buf in [
            "",
            "#",
            "# A comment.",
            "# A comment (with parenthesis)",
            "# alert if something happens (see below)",
            "()",
            "alert",
        ] {
            assert_eq!(Rule::parse(buf, None), Ok(None), "{buf}");
        }
    }

    #[test]
    fn test_parse_rules() {
        let rules = concat!(
            // Missing semicolon.
            "alert ( msg:\"DECODE_NOT_IPV4_DGRAM\" sid:3; gid:116; rev:1; metadata:rule-type decode; classtype:protocol-command-decode;) \n",
            // Missing sid.
            "# alert tcp $HOME_NET any -> $EXTERNAL_NET any (msg:\"some message\";) \n",
            "alert ( msg:\"DECODE_NOT_IPV4_DGRAM\"; sid:2; gid:116; rev:1; metadata:rule-type decode; classtype:protocol-command-decode;)"
        );
        let rules = format!("{rules}\n{rules}\n");
        let rules = parse_rules(rules.as_bytes(), Some("test.rules"));
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].id(), (116, 2));
        assert_eq!(rules[0].direction, None);
        assert_eq!(rules[0].proto, None);
        assert_eq!(rules[0].group.as_deref(), Some("test.rules"));
    }

    #[test]
    fn test_parse_multiline() {
        let buf = "
alert dnp3 any any -> any any (msg:\"SURICATA DNP3 Request flood detected\"; \\
      app-layer-event:dnp3.flooded; sid:2200104; rev:1;)
alert ip any any -> any any (sid:1;) \\";
        let rules = parse_rules(buf.as_bytes(), None);
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].sid, 2200104);
        assert!(!rules[0].raw.contains('\n'));
        assert_eq!(rules[1].sid, 1);
    }

    #[test]
    fn test_parse_encoding_issues() {
        let mut buf = vec![];
        let good = |buf: &mut Vec<u8>, sid| {
            buf.extend(format!("alert tcp any any -> any any (msg:\"ok\"; sid:{sid};)\n").bytes())
        };
        good(&mut buf, 1);
        buf.extend(b"alert tcp any any -> any any (msg:\"bad \xff\"; sid:2;)\n");
        good(&mut buf, 3);
        buf.extend(b"alert tcp any any -> any any (msg:\"ok\"; \\\n sid:4;)\n");
        buf.extend(b"alert tcp any any -> any any (msg:\"ok\"; \\\n content:\"\xe9\"; sid:5;)\n");
        good(&mut buf, 6);
        let sids: Vec<u64> = parse_rules(&buf, None).iter().map(|r| r.sid).collect();
        assert_eq!(sids, [1, 3, 4, 6]);
    }

    #[test]
    fn test_parse_unicode() {
        let rule = parse(r#"alert tcp any any -> any any (msg:"Ünïcödé ✓"; sid:1;)"#);
        assert_eq!(rule.msg, "Ünïcödé ✓");
    }

    #[test]
    fn test_parse_no_msg_or_rev() {
        let rule = parse(
            r#"alert ip any any -> any any (content:"uid=0|28|root|29|"; classtype:bad-unknown; sid:10000000;)"#,
        );
        assert_eq!(rule.msg, "");
        assert_eq!(rule.rev, 0);
    }

    #[test]
    fn test_noalert() {
        let rule = |option: &str| {
            parse(&format!(
                r#"alert ip any any -> any any (content:"root"; {option}sid:10000000; rev:1;)"#
            ))
        };
        assert!(!rule("").noalert);
        assert!(rule("flowbits:noalert; ").noalert);
        assert!(rule("noalert; ").noalert);

        let mut r = rule("");
        r.set_noalert();
        assert!(r.noalert);
        assert_eq!(
            r.to_string(),
            r#"alert ip any any -> any any (content:"root"; noalert; sid:10000000; rev:1;)"#
        );

        let mut r = rule("flowbits:noalert; ");
        r.set_noalert();
        assert_eq!(r, rule("flowbits:noalert; "));

        // Only the name of the flowbit has noalert in it.
        let mut r = rule("flowbits:set,noalert_a; ");
        r.set_noalert();
        assert_eq!(r, rule("flowbits:set,noalert_a; noalert; "));

        // Only the option is a sid.
        let mut r = parse(r#"alert ip any any -> any any (content:"a sid:1\; b";sid:1;)"#);
        r.set_noalert();
        assert_eq!(
            r.to_string(),
            r#"alert ip any any -> any any (content:"a sid:1\; b"; noalert;sid:1;)"#
        );
    }

    #[test]
    fn test_resolve_flowbits() {
        let rule = |enabled: bool, options: &str| {
            format!(
                "{}alert ip any any -> any any ({options} rev:1;)",
                if enabled { "" } else { "# " }
            )
        };
        let buf = [
            rule(false, "flowbits:set,bit1; sid:1;"),
            rule(
                false,
                "flowbits:isset,bit1; flowbits:set,bit2; flowbits:noalert; sid:2;",
            ),
            rule(true, "flowbits:isset, bit2; sid:3;"),
            rule(false, "flowbits:set,bit3; sid:4;"),
        ]
        .join("\n");
        let mut rules = RuleMap::new(parse_rules(buf.as_bytes(), None));
        assert_eq!(resolve_flowbits(&mut rules), 2);
        let formatted: Vec<String> = rules.iter().map(|r| r.to_string()).collect();
        assert_eq!(
            formatted,
            [
                rule(true, "flowbits:set,bit1; noalert; sid:1;"),
                rule(
                    true,
                    "flowbits:isset,bit1; flowbits:set,bit2; flowbits:noalert; sid:2;"
                ),
                rule(true, "flowbits:isset, bit2; sid:3;"),
                rule(false, "flowbits:set,bit3; sid:4;"),
            ]
        );
    }

    #[test]
    fn test_parse_message() {
        let rule = parse(
            r#"alert ip any any -> any any (msg:"TEST RULE\; and some"; content:"uid=0|28|root|29|"; tag:session,5,packets; classtype:bad-unknown; sid:10000000; rev:1;)"#,
        );
        assert_eq!(rule.msg, r"TEST RULE\; and some");

        let rule = parse(
            r#"alert tcp 93.174.88.0/21 any -> $HOME_NET any (msg:"SN: Inbound TCP traffic from suspect network (AS29073 - NL)"; flags:S; reference:url,https://suspect-networks.io/networks/cidr/13/; threshold: type limit, track by_dst, seconds 30, count 1; classtype:misc-attack; sid:71918985; rev:1;)"#,
        );
        assert_eq!(
            rule.msg,
            "SN: Inbound TCP traffic from suspect network (AS29073 - NL)"
        );
    }

    #[test]
    fn test_parse_multiple_metadata() {
        let rule = parse(
            r#"alert udp $HOME_NET any -> any 53 (msg:"ET TROJAN"; metadata: former_category TROJAN; sid:2024525; rev:2; metadata:attack_target Client_Endpoint, updated_at 2017_08_08;)"#,
        );
        assert_eq!(
            rule.metadata,
            [
                "former_category TROJAN",
                "attack_target Client_Endpoint",
                "updated_at 2017_08_08"
            ]
        );
    }

    #[test]
    fn test_parse_errors() {
        let parse = |options: &str| {
            Rule::parse(
                &format!("alert icmp any any -> $HOME_NET any ({options})"),
                None,
            )
        };
        assert_eq!(
            parse("msg:\"test\"; sid:10000001; metadata:policy drop"),
            Err(RuleError::NoEndOfOption)
        );
        assert_eq!(parse("msg:\"test\"; rev:1;"), Err(RuleError::BadSid));
        assert_eq!(parse("sid:0;"), Err(RuleError::BadSid));
        assert_eq!(parse("sid;"), Err(RuleError::BadNumber("sid".to_string())));
        assert_eq!(
            parse("sid:1; rev:a;"),
            Err(RuleError::BadNumber("rev".to_string()))
        );
    }

    #[test]
    fn test_parse_lists() {
        let parse = |header: &str| parse(&format!(r#"alert {header} (msg:"TEST"; sid:1; rev:1;)"#));
        let rule = parse("any [$HOME_NET, $OTHER_NET] [1, 2, 3] -> [!$XNET, $YNET] ![2200, 5500]");
        assert_eq!(rule.source_addr.as_deref(), Some("[$HOME_NET, $OTHER_NET]"));
        assert_eq!(rule.source_port.as_deref(), Some("[1, 2, 3]"));
        assert_eq!(rule.direction.as_deref(), Some("->"));
        assert_eq!(rule.dest_addr.as_deref(), Some("[!$XNET, $YNET]"));
        assert_eq!(rule.dest_port.as_deref(), Some("![2200, 5500]"));

        let list = "[any,![$EXTERNAL_IP,$REVERSE_PROXY_HOSTS,$ODD_HTTP_HOSTS]]";
        let rule = parse(&format!("http {list} any -> {list} 80"));
        assert_eq!(rule.source_addr.as_deref(), Some(list));
        assert_eq!(rule.source_port.as_deref(), Some("any"));
        assert_eq!(rule.dest_addr.as_deref(), Some(list));
        assert_eq!(rule.dest_port.as_deref(), Some("80"));

        assert_eq!(
            Rule::parse("alert any [any any -> any any (sid:1;)", None),
            Ok(None)
        );
    }

    #[test]
    fn test_parse_ja3() {
        for keyword in ["ja3_hash", "ja3.hash", "ja3s.string"] {
            let rule = parse(&format!(
                r#"alert tls any any -> any any (msg:"REQUIRES JA3"; {keyword}; content:"61d50e7771aee7f2f4b89a7200b4d45"; sid:1; rev:1;)"#
            ));
            assert!(rule.ja3);
        }
        assert!(!parse("alert tls any any -> any any (ja4.hash; sid:1;)").ja3);
    }

    #[test]
    fn test_parse_var_names() {
        assert!(parse_var_names(None).is_empty());
        assert!(parse_var_names(Some("any")).is_empty());
        assert_eq!(
            parse_var_names(Some("[$HOME_NET,!$EXTERNAL_NET, $A1]")),
            ["HOME_NET", "EXTERNAL_NET", "A1"]
        );
    }

    #[test]
    fn test_rule_map() {
        let rule = |sid, rev, msg| {
            parse(&format!(
                r#"alert ip any any -> any any (msg:"{msg}"; sid:{sid}; rev:{rev};)"#
            ))
        };
        let map = RuleMap::new(vec![
            rule(1, 1, "first"),
            rule(2, 1, "second"),
            rule(1, 2, "newer"),
            rule(2, 1, "same"),
            rule(1, 1, "older"),
        ]);
        let msgs: Vec<&str> = map.iter().map(|r| r.msg.as_str()).collect();
        assert_eq!(msgs, ["newer", "second"]);
        assert_eq!(map.get((1, 2)).unwrap().msg, "second");
        assert!(!map.contains((3, 1)));
    }
}
