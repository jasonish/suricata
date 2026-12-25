// SPDX-FileCopyrightText: Copyright 2026 Open Information Security Foundation
// SPDX-License-Identifier: GPL-2.0-only

//! Merging of classification files.

/// The classifications, in the order they were added.
#[derive(Debug, Default)]
pub struct Classifications(Vec<Classification>);

#[derive(Debug, PartialEq, Eq)]
struct Classification {
    name: String,
    priority: u32,
    line: String,
}

impl Classification {
    /// Parse a line like `config classification: name,description,priority`.
    fn parse(line: &str) -> Option<Self> {
        let (_, value) = line.split_once(':')?;
        let mut fields = value.split(',').map(|field| field.trim());
        let (name, _, priority) = (fields.next()?, fields.next()?, fields.next()?);
        if name.is_empty() || fields.next().is_some() {
            return None;
        }
        Some(Self {
            name: name.to_string(),
            priority: priority.parse().ok()?,
            line: line.to_string(),
        })
    }
}

impl Classifications {
    /// Add the classifications of a file. If a classification already exists
    /// the one with the higher priority is kept.
    pub fn add(&mut self, filename: &str, contents: &[u8]) {
        for line in String::from_utf8_lossy(contents).lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some(new) = Classification::parse(line) else {
                crate::warning!("Failed to parse classification in {}: {}", filename, line);
                continue;
            };
            match self.0.iter_mut().find(|c| c.name == new.name) {
                None => self.0.push(new),
                Some(existing) if new.priority > existing.priority => *existing = new,
                Some(existing) if new.priority < existing.priority => crate::warning!(
                    "Found classification with same shortname \"{}\", \
                     keeping the one with higher priority ({})",
                    existing.name,
                    existing.priority
                ),
                Some(_) => {}
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl std::fmt::Display for Classifications {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.iter().try_for_each(|c| writeln!(f, "{}", c.line))
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_merge() {
        let mut classifications = Classifications::default();
        assert!(classifications.is_empty());
        classifications.add(
            "1",
            b"# comment\n\nconfig classification: misc-attack,Misc Attack,2\n\
              config classification: a,A,10\nconfig classification: b,B,1\nbad\n\
              config classification: c,C,high\n",
        );
        classifications.add(
            "2",
            b"config classification: misc-attack,Misc Attack,5\n\
              config classification: a,Other,9\nconfig classification: d,D,3",
        );
        assert_eq!(
            classifications.to_string(),
            "config classification: misc-attack,Misc Attack,5\n\
             config classification: a,A,10\nconfig classification: b,B,1\n\
             config classification: d,D,3\n"
        );
    }
}
