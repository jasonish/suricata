// SPDX-FileCopyrightText: Copyright 2026 Open Information Security Foundation
// SPDX-License-Identifier: GPL-2.0-only

//! Writing of the output files.

use std::path::Path;
use std::path::PathBuf;

use crate::error::Result;
use crate::util;

/// Writes files, keeping the previous contents so the changes can be
/// undone.
#[derive(Debug, Default)]
pub struct Output {
    files: Vec<OutputFile>,
}

#[derive(Debug)]
struct OutputFile {
    path: PathBuf,
    /// The contents before the first write, None if there was no file.
    before: Option<Vec<u8>>,
    changed: bool,
}

impl Output {
    /// Write a file, if its contents are different.
    pub fn write(&mut self, path: &Path, contents: &[u8]) -> Result<()> {
        let current = if path.exists() {
            Some(util::read_file(path)?)
        } else {
            None
        };
        let same = current.as_deref() == Some(contents);
        match self.files.iter_mut().find(|file| file.path == path) {
            Some(file) => file.changed = file.before.as_deref() != Some(contents),
            None => self.files.push(OutputFile {
                path: path.to_path_buf(),
                before: current,
                changed: !same,
            }),
        }
        if same {
            crate::debug!("Not writing {}, it is not changed", path.display());
            return Ok(());
        }
        crate::debug!("Writing {}", path.display());
        util::write_file(path, contents)
    }

    /// Return true if any of the files written was changed.
    pub fn changed(&self) -> bool {
        self.files.iter().any(|file| file.changed)
    }

    /// Restore the files to what they were before.
    pub fn restore(&mut self) {
        for file in self.files.drain(..).filter(|file| file.changed) {
            let result = match &file.before {
                Some(contents) => util::write_file(&file.path, contents),
                None => match std::fs::remove_file(&file.path) {
                    Err(err) if err.kind() != std::io::ErrorKind::NotFound => {
                        Err(crate::error::Error::new(format!(
                            "Failed to remove {}: {}",
                            file.path.display(),
                            err
                        )))
                    }
                    _ => Ok(()),
                },
            };
            if let Err(err) = result {
                crate::error!("Failed to restore: {}", err);
            }
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_output() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (dir.path().join("a"), dir.path().join("b"));
        std::fs::write(&a, "one").unwrap();

        let mut output = Output::default();
        output.write(&a, b"one").unwrap();
        assert!(!output.changed());
        output.write(&a, b"two").unwrap();
        assert!(output.changed());
        // Back to what it was at the start.
        output.write(&a, b"one").unwrap();
        assert!(!output.changed());

        output.write(&a, b"three").unwrap();
        output.write(&b, b"new").unwrap();
        assert!(output.changed());
        assert_eq!(std::fs::read(&a).unwrap(), b"three");
        output.restore();
        assert_eq!(std::fs::read(&a).unwrap(), b"one");
        assert!(!b.exists());
    }
}
