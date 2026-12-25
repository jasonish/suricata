// SPDX-FileCopyrightText: Copyright 2026 Open Information Security Foundation
// SPDX-License-Identifier: GPL-2.0-only

//! Handling of the files used by rules, like datasets and Lua scripts.

use std::ops::Range;
use std::path::Component;
use std::path::Path;
use std::path::PathBuf;

use crate::error::Result;
use crate::extract::normalize;
use crate::extract::Files;
use crate::output::Output;
use crate::rule::Rule;
use crate::util;

/// Keywords where the value is a filename.
const FILE_KEYWORDS: &[&str] = &["filemd5", "filesha1", "filesha256", "lua"];

/// The directory for datasets, in the output directory.
const DATASET_DIRECTORY: &str = "datasets";

/// Where to find the files used by a rule.
enum Origin<'a> {
    /// The rule is from a file on this system, in this directory.
    Local(&'a Path),
    /// The rule is from a source, `root` is the prefix for all the files of
    /// the source, and `directory` is where the rule file is within it.
    Source { root: &'a str, directory: &'a str },
}

impl<'a> Origin<'a> {
    fn new(rule: &'a Rule) -> Option<Self> {
        let group = rule.group.as_deref()?;
        if Path::new(group).is_absolute() {
            return Path::new(group).parent().map(Origin::Local);
        }
        let (root, name) = group.split_once('/')?;
        let directory = name.rsplit_once('/').map_or("", |(directory, _)| directory);
        Some(Origin::Source { root, directory })
    }

    /// Get the name and the contents of a file used by the rule.
    ///
    /// For a rule from a source this is always a file from the same source.
    fn get(&self, files: &Files, filename: &str) -> Option<(String, Vec<u8>)> {
        match self {
            Origin::Local(directory) => {
                let path = directory.join(filename);
                if !path.is_file() {
                    return None;
                }
                match util::read_file(&path) {
                    Ok(contents) => Some((path.to_string_lossy().into_owned(), contents)),
                    Err(err) => {
                        crate::error!("Failed to read {}", err);
                        None
                    }
                }
            }
            Origin::Source { root, directory } => {
                if filename.starts_with('/') {
                    return None;
                }
                let name = if directory.is_empty() {
                    normalize(filename)?
                } else {
                    normalize(&format!("{directory}/{filename}"))?
                };
                let name = format!("{root}/{name}");
                let contents = files.get(&name)?.clone();
                Some((name, contents))
            }
        }
    }
}

/// Write the files used by a rule to the output directory, updating the rule
/// to use them. The rule may be disabled if that is not possible.
pub fn write_rule_files(
    rule: &mut Rule, files: &Files, directory: &Path, output: &mut Output,
) -> Result<()> {
    if !rule.enabled {
        return Ok(());
    }
    // Most rules don't use files.
    if !rule.raw.contains("dataset") && !FILE_KEYWORDS.iter().any(|k| rule.raw.contains(k)) {
        return Ok(());
    }
    write_datasets(rule, files, directory, output)?;
    write_embedded_files(rule, files, directory, output)
}

/// Find the filenames in the load options of the dataset keywords, as ranges
/// in the raw rule.
fn dataset_filenames(rule: &Rule) -> Vec<Range<usize>> {
    let offset = |s: &str| s.as_ptr() as usize - rule.raw.as_ptr() as usize;
    rule.options()
        .filter(|option| option.name == "dataset")
        .flat_map(|option| option.value.unwrap_or_default().split(','))
        .filter_map(|arg| {
            let filename = arg.trim().strip_prefix("load")?;
            if !filename.starts_with(char::is_whitespace) {
                return None;
            }
            let filename = filename.trim();
            Some(offset(filename)..offset(filename) + filename.len())
        })
        .collect()
}

fn write_datasets(
    rule: &mut Rule, files: &Files, directory: &Path, output: &mut Output,
) -> Result<()> {
    let mut raw = rule.raw.clone();
    let mut datasets = vec![];
    // In reverse, for the ranges to not be changed by replacing.
    for range in dataset_filenames(rule).into_iter().rev() {
        let filename = &rule.raw[range.clone()];
        let found = Origin::new(rule).and_then(|origin| origin.get(files, filename));
        let Some((name, contents)) = found else {
            crate::warning!(
                "Dataset file '{}' was not found for rule {}, rule will be disabled",
                filename,
                rule.idstr()
            );
            rule.enabled = false;
            return Ok(());
        };
        let hash = util::md5_hex(name.as_bytes());
        raw.replace_range(range, &format!("{DATASET_DIRECTORY}/{hash}"));
        datasets.push((hash, contents));
    }
    let directory = directory.join(DATASET_DIRECTORY);
    for (hash, contents) in datasets {
        util::create_dir(&directory)?;
        output.write(&directory.join(hash), &contents)?;
    }
    rule.raw = raw;
    Ok(())
}

fn write_embedded_files(
    rule: &mut Rule, files: &Files, directory: &Path, output: &mut Output,
) -> Result<()> {
    let embedded: Vec<(String, String)> = rule
        .options()
        .filter(|option| FILE_KEYWORDS.contains(&option.name))
        .filter_map(|option| {
            let filename = option.value?.trim_start_matches('!').trim();
            Some((option.name.to_string(), filename.to_string()))
        })
        .collect();
    for (keyword, filename) in embedded {
        let origin = Origin::new(rule);
        if matches!(origin, Some(Origin::Local(_))) && Path::new(&filename).is_absolute() {
            // Can be used from where it is.
            continue;
        }
        let Some((_, contents)) = origin.and_then(|origin| origin.get(files, &filename)) else {
            crate::error!(
                "{} file {} was not found for rule {}",
                keyword,
                filename,
                rule.idstr()
            );
            continue;
        };
        let Some(path) = output_path(directory, &filename) else {
            crate::warning!(
                "Refusing to write {} file outside of output directory {}: {} (rule: {}). \
                 Rule will be disabled.",
                keyword,
                directory.display(),
                filename,
                rule.brief()
            );
            rule.enabled = false;
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            util::create_dir(parent)?;
        }
        output.write(&path, &contents)?;
    }
    Ok(())
}

/// Get the path to write a file to, or None if it would be outside of the
/// output directory.
fn output_path(directory: &Path, filename: &str) -> Option<PathBuf> {
    let filename = normalize(filename)?;
    let relative = Path::new(&filename);
    if filename.is_empty()
        || !relative
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
    {
        return None;
    }
    let path = directory.join(relative);
    // There may be symbolic links in the output directory, so also check
    // where the closest directory that exists really is.
    let existing = path.ancestors().skip(1).find(|parent| parent.exists())?;
    let existing = existing.canonicalize().ok()?;
    existing
        .starts_with(directory.canonicalize().ok()?)
        .then_some(path)
}

#[cfg(test)]
#[cfg(unix)]
mod test {
    use super::*;

    struct Test {
        dir: tempfile::TempDir,
        files: Files,
    }

    impl Test {
        fn new(files: &[(&str, &str)]) -> Self {
            let dir = tempfile::tempdir().unwrap();
            std::fs::create_dir(dir.path().join("rules")).unwrap();
            let files = files
                .iter()
                .map(|(name, contents)| (name.to_string(), contents.as_bytes().to_vec()))
                .collect();
            Self { dir, files }
        }

        fn path(&self, name: &str) -> PathBuf {
            self.dir.path().join(name)
        }

        fn read(&self, name: &str) -> Option<String> {
            std::fs::read_to_string(self.path(name)).ok()
        }

        fn run(&self, group: &str, options: &str) -> Rule {
            let rule = format!("alert http any any -> any any (msg:\"test\"; {options}; sid:1;)");
            let mut rule = Rule::parse(&rule, Some(group)).unwrap().unwrap();
            write_rule_files(
                &mut rule,
                &self.files,
                &self.path("rules"),
                &mut Output::default(),
            )
            .unwrap();
            rule
        }
    }

    #[test]
    fn test_embedded() {
        let test = Test::new(&[("x/r/s/a.lua", "return true"), ("x/r/b.md5", "b")]);
        let rule = test.run("x/r/a.rules", "lua:s/a.lua; filemd5:!b.md5");
        assert!(rule.enabled);
        assert!(rule.raw.contains("lua:s/a.lua; filemd5:!b.md5;"));
        assert_eq!(test.read("rules/s/a.lua").unwrap(), "return true");
        assert_eq!(test.read("rules/b.md5").unwrap(), "b");
        // Not found, but may have been provided by the user.
        assert!(test.run("x/r/a.rules", "lua:c.lua").enabled);
        assert!(test.run("y/r/a.rules", "lua:s/a.lua").enabled);
    }

    #[test]
    fn test_embedded_path() {
        let test = Test::new(&[("x/outside/a.lua", "1"), ("x/r/link/a.lua", "2")]);
        assert!(!test.run("x/r/a.rules", "lua:../outside/a.lua").enabled);
        assert!(!test.path("outside").exists());

        std::fs::create_dir(test.path("target")).unwrap();
        std::os::unix::fs::symlink(test.path("target"), test.path("rules/link")).unwrap();
        assert!(!test.run("x/r/a.rules", "lua:link/a.lua").enabled);
        assert!(!test.path("target/a.lua").exists());
    }

    #[test]
    fn test_dataset() {
        let test = Test::new(&[("x/r/a.lst", "a"), ("x/b.lst", "b"), ("y/c.lst", "c")]);
        let rule = test.run(
            "x/r/a.rules",
            "http.host; dataset:isset,a, type string, load a.lst, memcap 1; \
             http.uri; dataset:isnotset,b,load ../b.lst",
        );
        let (a, b) = (util::md5_hex(b"x/r/a.lst"), util::md5_hex(b"x/b.lst"));
        assert!(rule.enabled);
        assert!(rule.raw.contains(&format!(
            "dataset:isset,a, type string, load datasets/{a}, memcap 1; \
             http.uri; dataset:isnotset,b,load datasets/{b};"
        )));
        assert_eq!(test.read(&format!("rules/datasets/{a}")).unwrap(), "a");
        assert_eq!(test.read(&format!("rules/datasets/{b}")).unwrap(), "b");

        // Does not load a file.
        let rule = test.run("x/a.rules", "dataset:set,loads,state /a/b.lst");
        assert!(rule.enabled);
        assert!(rule.raw.contains("state /a/b.lst"));
    }

    #[test]
    fn test_dataset_not_found() {
        let test = Test::new(&[("x/a.lst", "a"), ("y/c.lst", "c")]);
        let local = test.path("local.lst");
        std::fs::write(&local, "local").unwrap();
        for filename in ["b.lst", "../y/c.lst", local.to_str().unwrap()] {
            let rule = test.run("x/a.rules", &format!("dataset:isset,a,load {filename}"));
            assert!(!rule.enabled, "{filename}");
            assert!(rule.raw.contains(filename));
        }
        assert!(!test.path("rules/datasets").exists());
    }

    #[test]
    fn test_local_rule() {
        let test = Test::new(&[]);
        std::fs::create_dir(test.path("local")).unwrap();
        std::fs::write(test.path("local/a.lst"), "a").unwrap();
        std::fs::write(test.path("local/a.lua"), "lua").unwrap();
        let group = test.path("local/a.rules");
        let absolute = test.path("local/a.lst");
        for filename in ["a.lst", absolute.to_str().unwrap()] {
            let rule = test.run(
                group.to_str().unwrap(),
                &format!("dataset:isset,a,load {filename}; lua:a.lua"),
            );
            assert!(rule.enabled);
            let hash = util::md5_hex(absolute.to_str().unwrap().as_bytes());
            assert!(rule.raw.contains(&format!("load datasets/{hash};")));
            assert_eq!(test.read(&format!("rules/datasets/{hash}")).unwrap(), "a");
            assert_eq!(test.read("rules/a.lua").unwrap(), "lua");
        }
    }
}
