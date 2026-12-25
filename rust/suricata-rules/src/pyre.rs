// SPDX-FileCopyrightText: Copyright 2026 Open Information Security Foundation
// SPDX-License-Identifier: GPL-2.0-only

//! Python compatible regular expressions and shell-like splitting.
//!
//! The configuration files with rule filters are shared with
//! Suricata-Update, where the regular expressions are those of the Python
//! `re` module. Most of the syntax is the same, but some characters that
//! are literals in Python are special here, so expressions are translated.

use std::fmt;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;

/// An error in a regular expression, a replacement, or a line to split.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyntaxError(String);

impl fmt::Display for SyntaxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SyntaxError {}

#[derive(Debug, Clone)]
pub struct Regex {
    regex: fancy_regex::Regex,
}

impl Regex {
    pub fn new(pattern: &str, ignore_case: bool) -> Result<Self, SyntaxError> {
        let regex = fancy_regex::RegexBuilder::new(&translate(pattern))
            .case_insensitive(ignore_case)
            .build()
            .map_err(|err| SyntaxError(err.to_string()))?;
        Ok(Self { regex })
    }

    pub fn is_match(&self, buf: &str) -> bool {
        self.regex.is_match(buf).unwrap_or_else(|err| {
            self.log_error(&err);
            false
        })
    }

    /// The text of the first group, for the first match.
    pub fn first_group<'a>(&self, buf: &'a str) -> Option<&'a str> {
        match self.regex.captures(buf) {
            Ok(captures) => Some(captures?.get(1)?.as_str()),
            Err(err) => {
                self.log_error(&err);
                None
            }
        }
    }

    /// Replace all matches. Returns None if there was no match.
    pub fn replace_all(&self, buf: &str, replacement: &Replacement) -> Option<String> {
        let mut out = String::new();
        let mut pos = 0;
        let mut found = false;
        for captures in self.regex.captures_iter(buf) {
            let captures = match captures {
                Ok(captures) => captures,
                Err(err) => {
                    // Don't use a partial replacement.
                    self.log_error(&err);
                    return None;
                }
            };
            let Some(all) = captures.get(0) else {
                continue;
            };
            found = true;
            out.push_str(&buf[pos..all.start()]);
            for part in &replacement.0 {
                match part {
                    Part::Literal(text) => out.push_str(text),
                    Part::Group(i) => {
                        out.push_str(captures.get(*i).map_or("", |m| m.as_str()));
                    }
                }
            }
            pos = all.end();
        }
        if !found {
            return None;
        }
        out.push_str(&buf[pos..]);
        Some(out)
    }

    // Matching only fails if an expression takes too long, which will
    // likely be the case for many rules, so only log it once.
    fn log_error(&self, err: &fancy_regex::Error) {
        static LOGGED: AtomicBool = AtomicBool::new(false);
        if !LOGGED.swap(true, Ordering::Relaxed) {
            crate::error!(
                "Failed to run regular expression {}: {}",
                self.regex.as_str(),
                err
            );
        }
    }
}

fn is_name(c: char) -> bool {
    c.is_ascii_alphanumeric()
}

/// Translate a Python regular expression.
fn translate(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len() + 8);
    let mut rest = pattern;
    let mut in_class = false;
    while let Some(c) = rest.chars().next() {
        let next = rest[c.len_utf8()..].chars().next();
        match (c, next) {
            ('\\', Some(e)) => {
                match e {
                    'Z' if !in_class => out.push_str("\\z"),
                    'b' if in_class => out.push_str("\\x08"),
                    '0' => out.push_str("\\x00"),
                    e if is_name(e) => {
                        out.push('\\');
                        out.push(e);
                    }
                    // An escaped character that is not a letter or a digit
                    // is always that character in Python, where `\<` for
                    // example is the start of a word here.
                    '<' | '>' | '"' | '\'' | ' ' | '/' | '%' | '@' | '`' | '_' => out.push(e),
                    e if e.is_ascii_punctuation() => {
                        out.push('\\');
                        out.push(e);
                    }
                    e => out.push(e),
                }
                rest = &rest[1 + e.len_utf8()..];
                continue;
            }
            // Sets can't be nested, and have no operators.
            ('[' | '&' | '~', _) if in_class => {
                out.push('\\');
                out.push(c);
            }
            ('-', Some('-')) if in_class => out.push_str("\\-"),
            (']', _) if in_class => {
                in_class = false;
                out.push(c);
            }
            ('[', _) => {
                in_class = true;
                out.push(c);
                rest = &rest[1..];
                if let Some(r) = rest.strip_prefix('^') {
                    out.push('^');
                    rest = r;
                }
                // The first character of a set is never the end of it.
                if let Some(r) = rest.strip_prefix(']') {
                    out.push_str("\\]");
                    rest = r;
                }
                continue;
            }
            ('{', _) if !in_class => {
                if let Some((len, repeat)) = parse_repeat(rest) {
                    out.push_str(&repeat);
                    rest = &rest[len..];
                    continue;
                }
                out.push_str("\\{");
            }
            ('}', _) if !in_class => out.push_str("\\}"),
            _ => out.push(c),
        }
        rest = &rest[c.len_utf8()..];
    }
    out
}

/// Parse a repeat like `{1}` or `{,3}`, returning the length and the
/// translated repeat. Anything else starting with a brace is a literal.
fn parse_repeat(buf: &str) -> Option<(usize, String)> {
    let end = buf.find('}')?;
    let inner = &buf[1..end];
    let (min, max) = match inner.split_once(',') {
        Some((min, max)) => (min, Some(max)),
        None => (inner, None),
    };
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    if !digits(min) || !digits(max.unwrap_or_default()) || (min.is_empty() && max.is_none()) {
        return None;
    }
    let min = if min.is_empty() { "0" } else { min };
    let repeat = match max {
        Some(max) => format!("{{{min},{max}}}"),
        None => format!("{{{min}}}"),
    };
    Some((end + 1, repeat))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Part {
    Literal(String),
    Group(usize),
}

/// The replacement for a match, with references like `\1` or `\g<1>` to the
/// groups of the match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Replacement(Vec<Part>);

impl Replacement {
    pub fn new(template: &str, regex: &Regex) -> Result<Self, SyntaxError> {
        let mut parts = vec![];
        let mut literal = String::new();
        let mut rest = template;
        while let Some(i) = rest.find('\\') {
            literal.push_str(&rest[..i]);
            rest = &rest[i + 1..];
            let Some(c) = rest.chars().next() else {
                return Err(SyntaxError("bad escape at end of replacement".to_string()));
            };
            let mut group = None;
            let mut len = c.len_utf8();
            match c {
                '1'..='9' => {
                    if rest[1..].starts_with(|c: char| c.is_ascii_digit()) {
                        len = 2;
                    }
                    group = Some(rest[..len].to_string());
                }
                'g' => {
                    let end = rest.find('>');
                    match end {
                        Some(end) if rest[1..].starts_with('<') => {
                            group = Some(rest[2..end].to_string());
                            len = end + 1;
                        }
                        _ => {
                            return Err(SyntaxError("bad group in replacement".to_string()));
                        }
                    }
                }
                '\\' => literal.push('\\'),
                'n' => literal.push('\n'),
                'r' => literal.push('\r'),
                't' => literal.push('\t'),
                c if is_name(c) => {
                    return Err(SyntaxError(format!("bad escape in replacement: \\{c}")));
                }
                // Python keeps the backslash for any other character.
                c => {
                    literal.push('\\');
                    literal.push(c);
                }
            }
            if let Some(name) = group {
                let index = match name.parse::<usize>() {
                    Ok(index) => index,
                    Err(_) => regex
                        .regex
                        .capture_names()
                        .position(|n| n == Some(name.as_str()))
                        .unwrap_or(usize::MAX),
                };
                if index >= regex.regex.captures_len() {
                    return Err(SyntaxError(format!("invalid group reference: {name}")));
                }
                if !literal.is_empty() {
                    parts.push(Part::Literal(std::mem::take(&mut literal)));
                }
                parts.push(Part::Group(index));
            }
            rest = &rest[len..];
        }
        literal.push_str(rest);
        if !literal.is_empty() {
            parts.push(Part::Literal(literal));
        }
        Ok(Self(parts))
    }
}

/// Split a line into words like a shell, compatible with the Python
/// `shlex.split` function.
pub fn split_words(line: &str) -> Result<Vec<String>, SyntaxError> {
    let mut words = vec![];
    let mut word: Option<String> = None;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' | '\r' | '\n' => words.extend(word.take()),
            '\\' => match chars.next() {
                Some(c) => word.get_or_insert_default().push(c),
                None => return Err(SyntaxError("no escaped character".to_string())),
            },
            '\'' | '"' => {
                let word = word.get_or_insert_default();
                loop {
                    match chars.next() {
                        None => return Err(SyntaxError("no closing quotation".to_string())),
                        Some(q) if q == c => break,
                        // In double quotes only these can be escaped, for
                        // others the backslash is kept.
                        Some('\\') if c == '"' => match chars.next_if(|&n| n == '"' || n == '\\') {
                            Some(n) => word.push(n),
                            None => word.push('\\'),
                        },
                        Some(n) => word.push(n),
                    }
                }
            }
            c => word.get_or_insert_default().push(c),
        }
    }
    words.extend(word);
    Ok(words)
}

/// Shell style pattern matching, compatible with the Python `fnmatch`
/// function: `*` also matches slashes.
pub fn fnmatch(name: &str, pattern: &str) -> bool {
    let name: Vec<char> = name.chars().collect();
    let pattern: Vec<char> = pattern.chars().collect();
    let (mut n, mut p) = (0, 0);
    // Where to continue if there is no match after a `*`.
    let mut retry: Option<(usize, usize)> = None;
    loop {
        let matched = match pattern.get(p) {
            Some('*') => {
                retry = Some((n + 1, p));
                p += 1;
                continue;
            }
            None if n == name.len() => return true,
            None => None,
            Some(&c) => name.get(n).and_then(|&n| match_one(&pattern[p..], c, n)),
        };
        match (matched, retry) {
            (Some(len), _) => {
                n += 1;
                p += len;
            }
            (None, Some((rn, rp))) if rn <= name.len() => {
                n = rn;
                p = rp;
            }
            _ => return false,
        }
    }
}

/// Match one character, returning the length of the pattern that matched.
fn match_one(pattern: &[char], first: char, c: char) -> Option<usize> {
    if first == '?' {
        return Some(1);
    }
    if first == '[' {
        let negate = pattern.get(1) == Some(&'!');
        let start = if negate { 2 } else { 1 };
        // The first character of a set is never the end of it.
        let end = (start + 1..pattern.len()).find(|&i| pattern[i] == ']');
        if let Some(end) = end {
            let set = &pattern[start..end];
            let mut found = false;
            let mut i = 0;
            while i < set.len() {
                if i + 2 < set.len() && set[i + 1] == '-' {
                    found |= (set[i]..=set[i + 2]).contains(&c);
                    i += 3;
                } else {
                    found |= set[i] == c;
                    i += 1;
                }
            }
            return (found != negate).then_some(end + 1);
        }
    }
    (first == c).then_some(1)
}

#[cfg(test)]
mod test {
    use super::*;

    fn is_match(pattern: &str, buf: &str) -> bool {
        Regex::new(pattern, false).unwrap().is_match(buf)
    }

    #[test]
    fn test_regex_literals() {
        assert!(is_match(r"\<script\>", "a <script> b"));
        assert!(is_match(r"a{b}", "a{b}"));
        assert!(is_match(r"a{,2}b", "aab"));
        assert!(is_match(r"^a{2}$", "aa"));
        assert!(!is_match(r"^a{2}$", "a{2}"));
        assert!(is_match(r"{", "{"));
        assert!(is_match(r"[[]a", "[a"));
        assert!(is_match(r"[]a]b", "]b"));
        assert!(is_match(r"[^]a]b", "cb"));
        assert!(!is_match(r"[^]a]b", "]b"));
        assert!(is_match(r"[a&&b]c", "&c"));
        assert!(is_match(r#"\"\/\ \-\_\%"#, r#""/ -_%"#));
        assert!(is_match(r"msg:\x22a", "msg:\"a"));
        assert!(is_match(r"end\Z", "the end"));
        assert!(is_match(r"(a)b\1", "aba"));
        assert!(is_match(r"\|0d 0a\|", "|0d 0a|"));
    }

    #[test]
    fn test_regex_case() {
        assert!(!is_match("HEART", "heartbleed"));
        assert!(Regex::new("HEART", true).unwrap().is_match("heartbleed"));
    }

    #[test]
    fn test_regex_error() {
        assert!(Regex::new("(a", false).is_err());
    }

    fn replace(pattern: &str, template: &str, buf: &str) -> Option<String> {
        let regex = Regex::new(pattern, false).unwrap();
        let replacement = Replacement::new(template, &regex).unwrap();
        regex.replace_all(buf, &replacement)
    }

    #[test]
    fn test_replace() {
        let replaced = |p, t, b| replace(p, t, b).unwrap();
        assert_eq!(replaced("a", "b", "aca"), "bcb");
        assert_eq!(replaced("(a)(c)?", r"<\1\2>", "aca"), "<ac><a>");
        assert_eq!(replaced("(a)", r"\g<1>0", "a"), "a0");
        assert_eq!(replaced("(?P<x>a)", r"\g<x>$1", "a"), "a$1");
        assert_eq!(replaced("a", r"\\\;\t", "a"), "\\\\;\t");
        assert_eq!(replace("a", "b", "c"), None);
    }

    #[test]
    fn test_replacement_errors() {
        let regex = Regex::new("(a)", false).unwrap();
        for template in [r"\2", r"\g<2>", r"\g<name>", r"\g", r"\q", "\\"] {
            assert!(Replacement::new(template, &regex).is_err(), "{template}");
        }
    }

    #[test]
    fn test_split_words() {
        let split = |line| split_words(line).unwrap();
        assert_eq!(split(r#"1 "a b"  'c "d'"#), ["1", "a b", "c \"d"]);
        assert_eq!(
            split(r#""\d+" "a\\1" '\1' \1 "\"""#),
            [r"\d+", r"a\1", r"\1", "1", "\""]
        );
        assert_eq!(split(r#"re:"a b"c """#), ["re:a bc", ""]);
        assert!(split_words("\"a").is_err());
        assert!(split_words("a\\").is_err());
    }

    #[test]
    fn test_fnmatch() {
        assert!(fnmatch("emerging-deleted.rules", "*deleted.rules"));
        assert!(fnmatch("rules/trojan.rules", "*/trojan.rules"));
        assert!(fnmatch("a/b/c", "a*c"));
        assert!(fnmatch("abc", "a?c"));
        assert!(fnmatch("abab", "*ab"));
        assert!(fnmatch("abc", "a[a-c]c"));
        assert!(!fnmatch("abc", "a[!a-c]c"));
        assert!(fnmatch("a[c", "a[c"));
        assert!(fnmatch("", "*"));
        assert!(!fnmatch("abc", "ab"));
        assert!(!fnmatch("ab", "abc"));
        assert!(!fnmatch("", "?"));
    }
}
