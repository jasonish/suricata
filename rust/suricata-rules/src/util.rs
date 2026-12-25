// SPDX-FileCopyrightText: Copyright 2026 Open Information Security Foundation
// SPDX-License-Identifier: GPL-2.0-only

use std::io::BufRead;
use std::io::IsTerminal;
use std::io::Write;
use std::path::Path;

use md5::Digest;

use crate::bail;
use crate::error::Error;
use crate::error::Result;

pub fn md5_hex(buf: &[u8]) -> String {
    let digest = md5::Md5::digest(buf);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn read_file(path: &Path) -> Result<Vec<u8>> {
    std::fs::read(path).map_err(|err| Error::new(format!("{}: {}", path.display(), err)))
}

pub fn read_text(path: &Path) -> Result<String> {
    String::from_utf8(read_file(path)?)
        .map_err(|err| Error::new(format!("{}: {}", path.display(), err)))
}

/// Create a directory and its parents, if it doesn't exist.
pub fn create_dir(path: &Path) -> Result<()> {
    if path.is_dir() {
        return Ok(());
    }
    crate::info!("Creating directory {}", path.display());
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o770);
    builder.create(path).map_err(|err| {
        Error::new(format!(
            "Failed to create directory {}: {}",
            path.display(),
            err
        ))
    })
}

/// Write a file. The file is replaced once all of the contents are written,
/// so there is never a partially written file.
pub fn write_file(path: &Path, contents: &[u8]) -> Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let result = std::fs::write(&tmp, contents).and_then(|_| std::fs::rename(&tmp, path));
    if let Err(err) = result {
        let _ = std::fs::remove_file(&tmp);
        bail!("Failed to write {}: {}", path.display(), err);
    }
    Ok(())
}

/// Ask for a value until there is one.
pub fn prompt(message: &str) -> Result<String> {
    loop {
        print!("{message}: ");
        let _ = std::io::stdout().flush();
        let mut line = String::new();
        match std::io::stdin().lock().read_line(&mut line) {
            Ok(0) => bail!("No value provided for: {}", message),
            Ok(_) if !line.trim().is_empty() => return Ok(line.trim().to_string()),
            Ok(_) => {}
            Err(err) => bail!("Failed to read input: {}", err),
        }
    }
}

/// Write a line to stdout. Errors are ignored, as there is nobody reading
/// the output if writing fails.
pub fn output(line: &str) {
    let _ = writeln!(std::io::stdout(), "{line}");
}

#[derive(Clone, Copy)]
pub enum Color {
    BrightCyan,
    BrightMagenta,
    Orange,
}

/// Color a message, if writing to a terminal.
pub fn color(color: Color, message: &str) -> String {
    if !std::io::stdout().is_terminal() {
        return message.to_string();
    }
    let code = match color {
        Color::BrightCyan => "\x1b[1;36m",
        Color::BrightMagenta => "\x1b[1;35m",
        Color::Orange => "\x1b[38;5;208m",
    };
    format!("{code}{message}\x1b[0m")
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_md5() {
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
    }

    #[test]
    fn test_write_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file");
        write_file(&path, b"one").unwrap();
        write_file(&path, b"two").unwrap();
        assert_eq!(read_text(&path).unwrap(), "two");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        assert!(write_file(&dir.path().join("missing/file"), b"").is_err());
    }
}
