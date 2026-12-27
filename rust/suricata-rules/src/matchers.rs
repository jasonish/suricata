// SPDX-FileCopyrightText: Copyright 2026 Open Information Security Foundation
// SPDX-License-Identifier: GPL-2.0-only

//! Matching of rules for disabling, enabling, converting to drop or
//! modification, and the filters that modify rules.

use std::collections::HashSet;

use crate::pyre::fnmatch;
use crate::pyre::split_words;
use crate::pyre::Regex;
use crate::pyre::Replacement;
use crate::rule::Rule;
use crate::rule::RuleId;

#[derive(Debug, Clone)]
pub enum Matcher {
    /// Matches all rules.
    All,
    /// Matches the protocol of a rule.
    Proto(String),
    /// Matches any of the IDs, or any of the IDs with a revision.
    Ids {
        ids: HashSet<RuleId>,
        revs: HashSet<(RuleId, u64)>,
    },
    /// Matches the full rule, but not that it is commented out.
    Regex(Regex),
    /// Matches the full name of the file the rule is from.
    Filename(String),
    /// Matches the base name of the file the rule is from, with or without
    /// the extension.
    Group(String),
    /// Matches a metadata key and value, both in lower case.
    Metadata(String, String),
}

fn basename(path: &str) -> &str {
    path.rsplit(std::path::is_separator).next().unwrap_or(path)
}

impl Matcher {
    pub fn parse(buf: &str) -> Option<Matcher> {
        let buf = buf.trim();
        if buf == "*" {
            return Some(Matcher::All);
        }
        if let Some(matcher) = Self::parse_ids(buf) {
            return Some(matcher);
        }
        if let Some(pattern) = buf.strip_prefix("re:") {
            return Regex::new(pattern.trim(), true).ok().map(Matcher::Regex);
        }
        if let Some(pattern) = buf.strip_prefix("filename:") {
            return Some(Matcher::Filename(pattern.trim().to_string()));
        }
        if let Some(pattern) = buf.strip_prefix("group:") {
            return Some(Matcher::Group(pattern.trim().to_string()));
        }
        if buf.ends_with(".rules") {
            return Some(Matcher::Group(buf.to_string()));
        }
        if let Some(metadata) = buf.strip_prefix("metadata:") {
            let (key, value) = metadata.trim().split_once(' ')?;
            return Some(Matcher::Metadata(
                key.trim().to_lowercase(),
                value.trim().to_lowercase(),
            ));
        }
        None
    }

    /// Parse a comma separated list of `sid`, `gid:sid` or `gid:sid:rev`.
    fn parse_ids(buf: &str) -> Option<Matcher> {
        let mut ids = HashSet::new();
        let mut revs = HashSet::new();
        for entry in buf.split(',') {
            let parts: Vec<u64> = entry
                .split(':')
                .map(|part| part.trim().parse().ok())
                .collect::<Option<_>>()?;
            match parts[..] {
                [sid] => {
                    ids.insert((1, sid));
                }
                [gid, sid] => {
                    ids.insert((gid, sid));
                }
                [gid, sid, rev] => {
                    revs.insert(((gid, sid), rev));
                }
                _ => return None,
            }
        }
        Some(Matcher::Ids { ids, revs })
    }

    pub fn is_match(&self, rule: &Rule) -> bool {
        let group = rule.group.as_deref();
        match self {
            Matcher::All => true,
            Matcher::Proto(proto) => rule.proto.as_ref() == Some(proto),
            Matcher::Ids { ids, revs } => {
                ids.contains(&rule.id()) || revs.contains(&(rule.id(), rule.rev))
            }
            Matcher::Regex(regex) => regex.is_match(&rule.raw),
            Matcher::Filename(pattern) => group.is_some_and(|group| fnmatch(group, pattern)),
            Matcher::Group(pattern) => group.is_some_and(|group| {
                let name = basename(group);
                let stem = name.rsplit_once('.').map_or(name, |(stem, _)| stem);
                fnmatch(name, pattern) || fnmatch(stem, pattern)
            }),
            Matcher::Metadata(key, value) => rule.metadata.iter().any(|entry| {
                entry.trim().split_once(' ').is_some_and(|(k, v)| {
                    k.trim().to_lowercase() == *key && v.trim().to_lowercase() == *value
                })
            }),
        }
    }
}

/// The lines of a filter file, without comments.
fn config_lines(buf: &str) -> impl Iterator<Item = &str> {
    buf.lines()
        .map(|line| line.trim())
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| line.split(" #").next().unwrap_or(line).trim())
}

/// Parse the contents of a file with a matcher per line. Lines that fail to
/// parse are logged.
pub fn parse_matchers(buf: &str) -> Vec<Matcher> {
    let mut matchers = vec![];
    // The IDs of all lines are combined, as that is much faster when there
    // are many of them.
    let mut all_ids = HashSet::new();
    let mut all_revs = HashSet::new();
    for line in config_lines(buf) {
        match Matcher::parse(line) {
            Some(Matcher::Ids { ids, revs }) => {
                all_ids.extend(ids);
                all_revs.extend(revs);
            }
            Some(matcher) => matchers.push(matcher),
            None => crate::warning!("Failed to parse: \"{}\"", line),
        }
    }
    if !all_ids.is_empty() || !all_revs.is_empty() {
        matchers.push(Matcher::Ids {
            ids: all_ids,
            revs: all_revs,
        });
    }
    matchers
}

/// Convert a rule to a drop rule. Rules that don't alert are not converted.
/// Returns None if the rule was not converted.
pub fn convert_to_drop(rule: &Rule) -> Option<Rule> {
    if rule.noalert {
        return None;
    }
    let options = rule.raw.strip_prefix(rule.action.as_str())?;
    Some(Rule {
        action: "drop".to_string(),
        raw: format!("drop{options}"),
        ..rule.clone()
    })
}

#[derive(Debug, Clone)]
enum Action {
    /// Replace what matches the regular expression.
    Replace(Regex, Replacement),
    /// Add a metadata key and value.
    AddMetadata(String, String),
}

/// A modification to make to the rules that match.
#[derive(Debug, Clone)]
pub struct ModifyFilter {
    matcher: Matcher,
    action: Action,
}

impl ModifyFilter {
    /// Parse a filter, one of:
    ///
    /// - `<match> <from> <to>`
    /// - `modifysid <match> <from> | <to>`
    /// - `metadata-add <match> <key> <value>`
    pub fn parse(line: &str) -> Result<ModifyFilter, String> {
        let parse_match =
            |buf: &str| Matcher::parse(buf).ok_or_else(|| format!("bad match string: {buf}"));
        if line.starts_with("metadata-add") {
            let words = split_words(line).map_err(|err| err.to_string())?;
            let [_, matcher, key, value] = &words[..] else {
                return Err("invalid number of arguments".to_string());
            };
            return Ok(ModifyFilter {
                matcher: parse_match(matcher)?,
                action: Action::AddMetadata(key.clone(), value.clone()),
            });
        }

        // Suricata-Update unescapes dollar signs.
        let words = split_words(&line.replace("\\$", "$")).map_err(|err| err.to_string())?;
        let (matcher, from, to) = match &words[..] {
            [matcher, from, to] => (matcher, from, to),
            [cmd, matcher, from, _, to, ..] if cmd == "modifysid" => (matcher, from, to),
            _ => return Err("invalid number of arguments".to_string()),
        };
        let regex = Regex::new(from, false).map_err(|err| err.to_string())?;
        let replacement = Replacement::new(&convert_oinkmaster_groups(to), &regex)
            .map_err(|err| err.to_string())?;
        Ok(ModifyFilter {
            matcher: parse_match(matcher)?,
            action: Action::Replace(regex, replacement),
        })
    }

    /// Apply the filter to a rule. Returns None if the rule doesn't match,
    /// or is not changed.
    pub fn apply(&self, rule: &Rule) -> Option<Rule> {
        if !self.matcher.is_match(rule) {
            return None;
        }
        let before = rule.to_string();
        let after = match &self.action {
            Action::Replace(regex, replacement) => regex.replace_all(&before, replacement)?,
            Action::AddMetadata(key, value) => {
                let options = before.strip_suffix(')')?.trim_end().strip_suffix(';')?;
                format!("{options}; metadata: {key} {value};)")
            }
        };
        if after == before {
            return None;
        }
        match Rule::parse(&after, rule.group.as_deref()) {
            Ok(Some(rule)) => Some(rule),
            Ok(None) => {
                crate::error!(
                    "Modification of rule {} results in invalid rule: {}",
                    rule.idstr(),
                    after
                );
                None
            }
            Err(err) => {
                crate::error!(
                    "Modification of rule {} results in invalid rule: {}: {}",
                    rule.idstr(),
                    err,
                    after
                );
                None
            }
        }
    }
}

/// Convert Oinkmaster group references, like `${1}`.
fn convert_oinkmaster_groups(buf: &str) -> String {
    let mut out = String::new();
    let mut rest = buf;
    while let Some(i) = rest.find("${") {
        let (before, after) = rest.split_at(i);
        out.push_str(before);
        match after[2..].split_once('}') {
            Some((n, r)) if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => {
                out.push_str(&format!("\\g<{n}>"));
                rest = r;
            }
            _ => {
                out.push_str("${");
                rest = &after[2..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Parse the contents of a file with a modify filter per line.
pub fn parse_modify_filters(buf: &str) -> Result<Vec<ModifyFilter>, String> {
    config_lines(buf)
        .map(|line| {
            ModifyFilter::parse(line)
                .map_err(|err| format!("Failed to parse modify filter: {line}: {err}"))
        })
        .collect()
}

#[cfg(test)]
mod test {
    use super::*;

    const RULE: &str = r#"alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"ET MALWARE Windows executable sent when remote host claims to send an image 2"; flow: established,from_server; content:"|0d 0a|Content-Type|3a| image/jpeg|0d 0a 0d 0a|MZ"; fast_pattern:12,20; classtype:trojan-activity; sid:2020757; rev:2;)"#;

    fn parse(buf: &str) -> Rule {
        Rule::parse(buf, Some("rules/malware.rules"))
            .unwrap()
            .unwrap()
    }

    fn matches(matcher: &str) -> bool {
        Matcher::parse(matcher).unwrap().is_match(&parse(RULE))
    }

    #[test]
    fn test_group_and_filename() {
        assert!(matches("group: malware.rules"));
        assert!(matches("group:malware"));
        assert!(matches("group:mal*"));
        assert!(matches("malware.rules"));
        assert!(!matches("group:trojan"));
        assert!(matches("filename: */malware.rules"));
        assert!(!matches("filename: malware.rules"));
    }

    #[test]
    #[cfg(windows)]
    fn test_group_of_local_file() {
        let rule = Rule::parse(RULE, Some(r"\\?\C:\rules\local.rules")).unwrap();
        let matcher = Matcher::parse("group:local.rules").unwrap();
        assert!(matcher.is_match(&rule.unwrap()));
    }

    #[test]
    fn test_ids() {
        for matcher in ["2020757", "1:2020757", "1, 2020757", "1:2020757:2"] {
            assert!(matches(matcher), "{matcher}");
        }
        for matcher in ["1", "2:2020757", "1:2020757:1", "2020757:1"] {
            assert!(!matches(matcher), "{matcher}");
        }
        for matcher in ["a", "1, a", "1a", "1:a", "1:2:3:4", ""] {
            assert!(Matcher::parse(matcher).is_none(), "{matcher}");
        }
    }

    #[test]
    fn test_regex() {
        assert!(matches("re:et malware windows"));
        assert!(matches("*"));
        assert!(!matches("re:linux"));
        assert!(Matcher::parse("re:(a").is_none());

        // With multiple colons and a negative look ahead.
        let matcher = Matcher::parse(
            r#"re:^.+\(msg:\"(ET|ETPRO)\s+(CURRENT|MALWARE|MOBILE_MALWARE|TROJAN|CNC|ACTIVEX|WORM|NETBIOS|USER_AGENTS).+\s+sid:\s?(?!(2026850|2809199);).*$"#,
        )
        .unwrap();
        assert!(matcher.is_match(&parse(RULE)));
        assert!(!matcher.is_match(&parse(&RULE.replace("2020757", "2026850"))));
    }

    #[test]
    fn test_metadata() {
        let rule = parse(
            "alert http any any -> any any (metadata:attack_target Server, deployment Perimeter, single; sid:1;)",
        );
        let matches = |m| Matcher::parse(m).unwrap().is_match(&rule);
        assert!(matches("metadata: deployment  perimeter"));
        assert!(matches("metadata:deployment perimeter"));
        assert!(!matches("metadata: deployment internal"));
        assert!(!matches("metadata: single value"));
    }

    #[test]
    fn test_parse_matchers() {
        let matchers = parse_matchers(
            "# A comment.\n\nfilename: */trojan.rules\nre:.# This is a comment*\n\
             1:100 # Trailing comment.\nbad\n3:1:2\n",
        );
        assert!(matches!(matchers[0], Matcher::Filename(_)));
        assert!(matches!(matchers[1], Matcher::Regex(_)));
        let Matcher::Ids { ids, revs } = &matchers[2] else {
            panic!("not an ID matcher");
        };
        assert!(ids.contains(&(1, 100)));
        assert!(revs.contains(&((3, 1), 2)));
        assert_eq!(matchers.len(), 3);
    }

    #[test]
    fn test_drop() {
        let rule = convert_to_drop(&parse(RULE)).unwrap();
        assert_eq!(rule.action, "drop");
        assert_eq!(rule, parse(&RULE.replacen("alert", "drop", 1)));

        let rule = convert_to_drop(&parse(&format!("# {RULE}"))).unwrap();
        assert!(!rule.enabled);
        assert!(rule.to_string().starts_with("# drop http"));

        for option in ["noalert", "flowbits: noalert"] {
            let rule = parse(&RULE.replace("rev:2;", &format!("rev:2; {option};")));
            assert_eq!(convert_to_drop(&rule), None);
        }
    }

    fn modify(filter: &str, rule: &str) -> Option<String> {
        ModifyFilter::parse(filter)
            .unwrap()
            .apply(&parse(rule))
            .map(|rule| rule.to_string())
    }

    #[test]
    fn test_modify() {
        let expected = RULE.replacen("|0d 0a|", "|ff ff|", 1);
        for matcher in ["2020757", "re:classtype:trojan-activity"] {
            let filter = format!(r#"{matcher} "\|0d 0a\|" "|ff ff|""#);
            assert_eq!(modify(&filter, RULE).unwrap(), expected);
        }
        assert_eq!(modify(r#"1 "alert" "drop""#, RULE), None);
        assert_eq!(modify(r#"* "nothing" "drop""#, RULE), None);
        // Invalid after modification.
        assert_eq!(modify(r#"* "^alert" "other""#, RULE), None);
        assert_eq!(modify(r#"* "sid:" "id:""#, RULE), None);
        assert_eq!(modify(r"* 'sid:' '\nsid:'", RULE), None);
        // Enable a rule by uncommenting it.
        assert_eq!(
            modify(r##"* "^# " """##, &format!("# {RULE}")).unwrap(),
            RULE
        );
    }

    #[test]
    fn test_modify_groups() {
        assert_eq!(
            modify(
                r#"re:classtype:trojan-activity "(alert)(.*)(from_server)(.*)" "drop\\2to_client\\4""#,
                RULE
            )
            .unwrap(),
            RULE.replace("alert", "drop")
                .replace("from_server", "to_client")
        );
        assert!(ModifyFilter::parse(r#"* "(a)" "\\2""#).is_err());
    }

    #[test]
    fn test_modify_oinkmaster() {
        let noalert = RULE
            .replace("alert", "drop")
            .replace("rev:2;", "noalert; rev:2;");
        let expected = RULE.replace("rev:2;", "noalert; rev:2;");
        for filter in [
            r#"* "^drop(.*)noalert(.*)" "alert${1}noalert${2}""#,
            r#"modifysid * "^drop(.*)noalert(.*)" | "alert${1}noalert${2}""#,
        ] {
            assert_eq!(modify(filter, &noalert).unwrap(), expected);
            assert_eq!(modify(filter, &RULE.replace("alert", "drop")), None);
        }
        assert!(modify(r#"modifysid malware.rules "^alert" | "drop""#, RULE)
            .unwrap()
            .starts_with("drop"));
        assert_eq!(convert_oinkmaster_groups("${1}0${a}${"), "\\g<1>0${a}${");
    }

    #[test]
    fn test_add_metadata() {
        let expected = RULE.replace("rev:2;)", "rev:2; metadata: evebox.action archive;)");
        let filter = r#"metadata-add re:"ET MALWARE" "evebox.action" "archive""#;
        assert_eq!(modify(filter, RULE).unwrap(), expected);
        assert!(ModifyFilter::parse("metadata-add * a").is_err());
    }

    #[test]
    fn test_parse_modify_filters() {
        let filters = parse_modify_filters("# comment\n\n1 a b # trailing\n* \"a\" \"b c\"\n");
        assert_eq!(filters.unwrap().len(), 2);
        assert!(parse_modify_filters("1 a\n").is_err());
        assert!(parse_modify_filters("bad a b\n").is_err());
    }
}
