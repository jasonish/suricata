// SPDX-FileCopyrightText: Copyright 2026 Open Information Security Foundation
// SPDX-License-Identifier: GPL-2.0-only

//! Generation of a threshold configuration from a template.

use std::ops::Range;

use crate::error::Error;
use crate::error::Result;
use crate::pyre::Regex;
use crate::rule::RuleMap;

/// Find the `re:` of a line. Returns the range to be replaced, and the
/// regular expression.
fn find_regex(line: &str) -> Option<(Range<usize>, &str)> {
    let starts = || {
        line.match_indices("re:")
            .map(|(i, _)| i)
            .filter(|&i| line[..i].ends_with(char::is_whitespace))
    };
    // First any that is quoted.
    let quoted = starts().find_map(|i| {
        let value = line[i + 3..].strip_prefix('"')?;
        let len = value.rfind('"')?;
        Some((i..i + 3 + len + 2, &value[..len]))
    });
    let unquoted = || {
        let i = starts().next()?;
        let value = &line[i + 3..];
        let len = value.find(',').unwrap_or(value.len());
        Some((i..i + 3 + len, &value[..len]))
    };
    quoted.or_else(unquoted).filter(|(_, re)| !re.is_empty())
}

/// Process a threshold template. Lines with a `re:` are replaced with a line
/// for each enabled rule that matches.
///
/// Returns the output, and the number of thresholds that were generated.
pub fn process(template: &str, rules: &RuleMap) -> Result<(String, usize)> {
    let mut out = String::new();
    let mut count = 0;
    for line in template.lines() {
        let line = line.trim_end();
        let found = if line.starts_with('#') {
            None
        } else {
            find_regex(line)
        };
        let Some((range, regex)) = found else {
            out.push_str(line);
            out.push('\n');
            continue;
        };
        let regex = Regex::new(regex, true)
            .map_err(|err| Error::new(format!("Failed to parse threshold: {line}: {err}")))?;
        for rule in rules.iter().filter(|rule| rule.enabled) {
            if regex.is_match(&rule.raw) {
                count += 1;
                out.push_str(&format!(
                    "# {}\n{}gen_id {}, sig_id {}{}\n\n",
                    rule.brief(),
                    &line[..range.start],
                    rule.gid,
                    rule.sid,
                    &line[range.end..]
                ));
            }
        }
    }
    Ok((out, count))
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::rule::parse_rules;

    #[test]
    fn test_find_regex() {
        let find = |line| find_regex(line).map(|(_, regex)| regex);
        for (line, expected) in [
            ("suppress re:java", "java"),
            (
                "suppress re:\"vulnerable java version\"",
                "vulnerable java version",
            ),
            (
                "suppress re:java, track <by_src|by_dst>, ip <ip|subnet>",
                "java",
            ),
            (
                "suppress re:\"vulnerable java version\", track <by_src|by_dst>, ip <ip|subnet>",
                "vulnerable java version",
            ),
            (
                "threshold re:\"a, b\", type threshold, track by_dst, count 1, seconds 10",
                "a, b",
            ),
        ] {
            assert_eq!(find(line), Some(expected));
        }
        assert_eq!(find("suppress gen_id 1, sig_id 2"), None);
        assert_eq!(find("suppress more:java"), None);
        assert_eq!(find("suppress re:"), None);
    }

    #[test]
    fn test_process() {
        let rules = RuleMap::new(parse_rules(
            b"alert ip any any -> any any (msg:\"ET MALWARE Windows\"; sid:1;)\n\
              alert ip any any -> any any (msg:\"ET MALWARE Linux\"; sid:2; gid:3;)\n\
              # alert ip any any -> any any (msg:\"ET MALWARE Disabled\"; sid:4;)\n\
              alert ip any any -> any any (msg:\"Other\"; sid:5;)\n",
            None,
        ));
        let (out, count) = process(
            "# suppress re:malware\n\nsuppress gen_id 1, sig_id 9\n\
             threshold re:malware, type threshold, track by_dst\nsuppress re:\"windows\"",
            &rules,
        )
        .unwrap();
        assert_eq!(count, 3);
        assert_eq!(
            out,
            "# suppress re:malware\n\nsuppress gen_id 1, sig_id 9\n\
             # [1:1] ET MALWARE Windows\n\
             threshold gen_id 1, sig_id 1, type threshold, track by_dst\n\n\
             # [3:2] ET MALWARE Linux\n\
             threshold gen_id 3, sig_id 2, type threshold, track by_dst\n\n\
             # [1:1] ET MALWARE Windows\nsuppress gen_id 1, sig_id 1\n\n"
        );
        assert!(process("suppress re:(", &rules).is_err());
    }
}
