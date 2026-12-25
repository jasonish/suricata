// SPDX-FileCopyrightText: Copyright 2026 Open Information Security Foundation
// SPDX-License-Identifier: GPL-2.0-only

//! Reading of YAML files: the configuration, the source index and the
//! enabled sources.
//!
//! Scalars are kept as written, as values like a source parameter must not
//! be changed by resolving them to a number.

use saphyr_parser::Event;
use saphyr_parser::Parser;
use saphyr_parser::ScalarStyle;

use crate::bail;
use crate::error::Error;
use crate::error::Result;

const MAX_NESTING_DEPTH: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Yaml {
    Null,
    Scalar {
        text: String,
        /// The value was quoted, so it is always a string.
        quoted: bool,
    },
    Sequence(Vec<Yaml>),
    Mapping(Vec<(String, Yaml)>),
}

/// A sequence or mapping that is being read.
enum Frame {
    Sequence(Vec<Yaml>),
    Mapping(Vec<(String, Yaml)>, Option<String>),
}

impl Yaml {
    /// Parse the first document of a YAML file. An empty file is null.
    pub fn parse(buf: &str) -> Result<Yaml> {
        // The parser stops at a NUL as if it was the end of the file.
        if buf.contains('\0') {
            bail!("invalid character in YAML");
        }
        let mut frames: Vec<Frame> = vec![];
        for event in Parser::new_from_str(buf) {
            let (event, span) = event.map_err(|err| Error::new(err.to_string()))?;
            let line = span.start.line();
            let value = match event {
                Event::Scalar(text, style, _, _) => {
                    if let Some(Frame::Mapping(_, key @ None)) = frames.last_mut() {
                        *key = Some(text.into_owned());
                        continue;
                    }
                    let quoted = style != ScalarStyle::Plain;
                    if !quoted && matches!(&*text, "" | "~" | "null" | "Null" | "NULL") {
                        Yaml::Null
                    } else {
                        Yaml::Scalar {
                            text: text.into_owned(),
                            quoted,
                        }
                    }
                }
                Event::SequenceStart(..) | Event::MappingStart(..) => {
                    if let Some(Frame::Mapping(_, None)) = frames.last() {
                        bail!("line {line}: a mapping key must be a string");
                    }
                    if frames.len() >= MAX_NESTING_DEPTH {
                        bail!("line {line}: nested too deep");
                    }
                    frames.push(match event {
                        Event::SequenceStart(..) => Frame::Sequence(vec![]),
                        _ => Frame::Mapping(vec![], None),
                    });
                    continue;
                }
                Event::SequenceEnd | Event::MappingEnd => match frames.pop() {
                    Some(Frame::Sequence(items)) => Yaml::Sequence(items),
                    Some(Frame::Mapping(entries, _)) => Yaml::Mapping(entries),
                    None => bail!("line {line}: unexpected end of node"),
                },
                Event::Alias(_) => bail!("line {line}: aliases are not supported"),
                _ => continue,
            };
            match frames.last_mut() {
                None => return Ok(value),
                Some(Frame::Sequence(items)) => items.push(value),
                Some(Frame::Mapping(entries, key)) => {
                    let Some(key) = key.take() else {
                        bail!("line {line}: value without a key");
                    };
                    // The last one wins if there are duplicate keys.
                    match entries.iter_mut().find(|(k, _)| *k == key) {
                        Some(entry) => entry.1 = value,
                        None => entries.push((key, value)),
                    }
                }
            }
        }
        Ok(Yaml::Null)
    }

    pub fn load(path: &std::path::Path) -> Result<Yaml> {
        let buf = std::fs::read(path)
            .map_err(|err| Error::new(format!("Failed to read {}: {}", path.display(), err)))?;
        std::str::from_utf8(&buf)
            .map_err(|err| Error::new(err.to_string()))
            .and_then(Self::parse)
            .map_err(|err| Error::new(format!("Failed to parse {}: {}", path.display(), err)))
    }

    pub fn is_null(&self) -> bool {
        matches!(self, Yaml::Null)
    }

    /// Get a value of a mapping. Null values are as if not set.
    pub fn get(&self, key: &str) -> Option<&Yaml> {
        self.entries()
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
            .filter(|v| !v.is_null())
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Yaml::Scalar { text, .. } => Some(text),
            _ => None,
        }
    }

    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.get(key).and_then(Self::as_str)
    }

    /// The value as a boolean, using the names from YAML 1.1.
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Yaml::Scalar {
                text,
                quoted: false,
            } => match text.to_ascii_lowercase().as_str() {
                "true" | "yes" | "on" => Some(true),
                "false" | "no" | "off" => Some(false),
                _ => None,
            },
            _ => None,
        }
    }

    /// The entries of a mapping, empty if not a mapping.
    pub fn entries(&self) -> &[(String, Yaml)] {
        match self {
            Yaml::Mapping(entries) => entries,
            _ => &[],
        }
    }

    /// The strings of a sequence, where a single string is taken as a
    /// sequence of one.
    pub fn strings(&self) -> Option<Vec<String>> {
        match self {
            Yaml::Null => Some(vec![]),
            Yaml::Scalar { text, .. } => Some(vec![text.clone()]),
            Yaml::Sequence(items) => items
                .iter()
                .map(|item| item.as_str().map(|s| s.to_string()))
                .collect(),
            Yaml::Mapping(_) => None,
        }
    }
}

/// Format a string as a YAML scalar, quoted if there is any chance of it
/// not being read back as the same string.
pub fn quote(value: &str) -> String {
    let plain = value.starts_with(|c: char| c.is_ascii_alphabetic())
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/'))
        && !matches!(
            value.to_ascii_lowercase().as_str(),
            "true" | "false" | "yes" | "no" | "on" | "off" | "y" | "n" | "null"
        );
    if plain {
        return value.to_string();
    }
    if !value.contains(|c: char| c.is_control()) {
        return format!("'{}'", value.replace('\'', "''"));
    }
    let mut out = String::from("\"");
    for c in value.chars() {
        match c {
            '"' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            c if c.is_control() => out.push_str(&format!("\\u{:04X}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_parse() {
        let yaml = Yaml::parse(
            "%YAML 1.1\n---\na: 1.0\nb: [x, 'yes']\nc:\n  d: 'e: f'\n  g:\nh: no\na: 0123\n",
        )
        .unwrap();
        assert_eq!(yaml.get_str("a"), Some("0123"));
        assert_eq!(yaml.get("b").unwrap().strings().unwrap(), ["x", "yes"]);
        assert_eq!(yaml.get("c").unwrap().get_str("d"), Some("e: f"));
        assert_eq!(yaml.get("c").unwrap().get("g"), None);
        assert_eq!(yaml.get("h").unwrap().as_bool(), Some(false));
        assert_eq!(yaml.get("missing"), None);
        assert_eq!(yaml.entries().len(), 4);
    }

    #[test]
    fn test_parse_empty() {
        assert_eq!(Yaml::parse(""), Ok(Yaml::Null));
        assert_eq!(Yaml::parse("# comment\n"), Ok(Yaml::Null));
        assert_eq!(Yaml::parse("---\n"), Ok(Yaml::Null));
    }

    #[test]
    fn test_parse_errors() {
        for buf in ["a: [", "a: &x b\nc: *x\n", "a\0b", "[a]: b", "a: b: c"] {
            assert!(Yaml::parse(buf).is_err(), "{buf}");
        }
        assert!(Yaml::parse(&"[".repeat(1000)).is_err());
        let deep = format!("{}{}", "[".repeat(65), "]".repeat(65));
        assert!(Yaml::parse(&deep).is_err());
    }

    #[test]
    fn test_quote() {
        assert_eq!(quote("et/open"), "et/open");
        for value in [
            "",
            "no",
            "NULL",
            "0123",
            "1.0",
            "a: b",
            "a #b",
            "it's",
            "https://example.com/%(__version__)s?a=b&c",
            "a\n\"b\\\tc\u{7f}",
            "- a",
            "%a",
            "é",
            " a ",
        ] {
            let yaml = Yaml::parse(&format!("a: {}\n", quote(value))).unwrap();
            assert_eq!(yaml.get_str("a"), Some(value));
        }
    }
}
