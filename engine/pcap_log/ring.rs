//! Recover captures across restarts without treating arbitrary prefix
//! matches, links or the replay input as disposable ring entries.
use super::Writer;
use anyhow::{ensure, Result};
use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

pub(super) struct Entry {
    path: PathBuf,
    #[cfg(unix)]
    id: (u64, u64),
    #[cfg(not(unix))]
    id: same_file::Handle,
    saved: Option<(u64, SystemTime)>,
}

impl Entry {
    pub(super) fn new(path: PathBuf, file: &File) -> io::Result<Self> {
        #[cfg(unix)]
        let id = {
            let meta = file.metadata()?;
            (meta.dev(), meta.ino())
        };
        #[cfg(not(unix))]
        let id = same_file::Handle::from_file(file.try_clone()?)?;
        Ok(Self { path, id, saved: None })
    }

    fn eligible(meta: &Metadata) -> bool {
        #[cfg(unix)]
        if meta.nlink() != 1 { return false }
        meta.is_file()
    }

    fn previous(path: PathBuf, compressed: bool, input: Option<&same_file::Handle>) -> io::Result<Option<Self>> {
        if !Self::eligible(&path.symlink_metadata()?) { return Ok(None) }
        let mut options = File::options();
        options.read(true);
        #[cfg(unix)]
        options.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
        let mut file = options.open(&path)?;
        let meta = file.metadata()?;
        if !Self::eligible(&meta) { return Ok(None) }
        if let Some(input) = input {
            if *input == same_file::Handle::from_file(file.try_clone()?)? { return Ok(None) }
        }
        let mut header = [0; 4];
        if file.read_exact(&mut header).is_err() { return Ok(None) }
        let magic = u32::from_le_bytes(header);
        let capture = if compressed { meta.len() >= 11 && magic == 0x184d2204 } else {
            meta.len() >= 24 && matches!(magic, 0xa1b2c3d4 | 0xd4c3b2a1 | 0xa1b23c4d | 0x4d3cb2a1)
        };
        if !capture { return Ok(None) }
        let mut entry = Self::new(path, &file)?;
        entry.saved = Some((meta.len(), meta.modified()?));
        Ok(Some(entry))
    }

    pub(super) fn remove(self) -> io::Result<()> {
        let meta = match self.path.symlink_metadata() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            result => result?,
        };
        if !Self::eligible(&meta) { return Ok(()) }
        #[cfg(unix)]
        if self.id != (meta.dev(), meta.ino()) { return Ok(()) }
        #[cfg(not(unix))]
        if self.id != same_file::Handle::from_path(&self.path)? { return Ok(()) }
        if let Some(saved) = self.saved {
            if saved != (meta.len(), meta.modified()?) { return Ok(()) }
        }
        fs::remove_file(self.path)
    }
}

// Match only a complete generated timestamp, with an optional microsecond
// part. Other digits in the configured name (e.g. a thread number) are fixed.
fn timestamp(text: &str) -> Option<(u64, u32)> {
    let (secs, frac) = text.split_once('.').unwrap_or((text, "0"));
    if !secs.bytes().all(|b| b.is_ascii_digit()) || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None
    }
    let micros = frac.parse().ok()?;
    if micros >= 1_000_000 { return None }
    Some((secs.parse().ok()?, micros))
}

// A pre-existing destination is preserved by rotate with a numeric suffix
// after the complete generated file name (including .lz4 if enabled).
fn generated(name: &str, prefix: &str, suffix: &str) -> bool {
    let Some(rest) = name.strip_prefix(prefix) else { return false };
    let matches = |s: &str| s.strip_suffix(suffix).and_then(timestamp).is_some();
    if matches(rest) { return true }
    let Some((stem, attempt)) = rest.rsplit_once('.') else { return false };
    if !attempt.starts_with(|c: char| c.is_ascii_digit() && c != '0') { return false }
    matches!(attempt.parse::<u32>(), Ok(1..=super::MAX_COLLISIONS)) && matches(stem)
}

// PcapLogGetTimeOfFile sorts by the first run of digits, including
// a possible numeric worker prefix. Equal keys retain directory order.
fn sort_key(name: &str) -> Option<(u64, u32)> {
    let name = name.trim_start_matches(|c: char| !c.is_ascii_digit());
    let (secs, tail) = name.split_at(name.bytes().take_while(u8::is_ascii_digit).count());
    let frac = tail.strip_prefix('.').unwrap_or("");
    let micros = &frac[..frac.bytes().take_while(u8::is_ascii_digit).count()];
    Some((secs.parse().ok()?, if micros.is_empty() { 0 } else { micros.parse().ok()? }))
}

impl Writer {
    pub(super) fn seed(&mut self, input: Option<&same_file::Handle>, replay: Option<&String>) -> Result<()> {
        if self.max_files == 0 { return Ok(()) }
        let dir = self.basename.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        let name = self.basename.file_name().unwrap().to_string_lossy();
        ensure!(!self.multi || !name.contains("%i"), "Thread ID not allowed in ring buffer mode.");
        let pattern = if !self.multi {
            format!("{name}.%t")
        } else {
            name.replace("%n", &self.number.to_string())
        };
        let Some((prefix, tail)) = pattern.split_once("%t") else { return Ok(()) };
        // Directory replay may contain multiple inputs in the log directory.
        if let Some(source) = replay.map(Path::new).filter(|p| p.is_dir()) {
            if same_file::is_same_file(dir, source)? { return Ok(()) }
        }
        let suffix = if self.compressed { format!("{tail}.lz4") } else { tail.to_owned() };
        let mut found = Vec::new();
        for file in fs::read_dir(dir)? {
            let file = file?;
            let filename = file.file_name();
            let Some(text) = filename.to_str() else { continue };
            if !generated(text, prefix, &suffix) {
                continue
            }
            let Some(time) = sort_key(text) else { continue };
            match Entry::previous(file.path(), self.compressed, input) {
                Ok(Some(entry)) => found.push((time, entry)),
                Ok(None) => (),
                Err(e) => eprintln!("Retaining {}: {e}", file.path().display()),
            }
        }
        found.sort_by_key(|(time, _)| *time);
        self.files.extend(found.into_iter().map(|(_, file)| file));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn worker_number_may_precede_the_timestamp() {
        assert_eq!(super::sort_key("log.pcap.1-101.75.lz4"), Some((1, 0)));
        assert_eq!(super::sort_key("log.pcap.101.75-1.lz4"), Some((101, 75)));
    }

    #[test]
    fn matching_collision_suffixes() {
        for name in ["a.5-1.lz4", "a.5.50-1.lz4.1", "a.5-1.lz4.10000"] {
            assert!(super::generated(name, "a.", "-1.lz4"));
        }
        for name in ["a.5-1.lz4.0", "a.5-2.lz4.1", "a.5-1.lz4.01", "a.5-1.lz4.+1",
                "a.5-1.lz4.10001", "a.5-1.lz4.1.2", "a.5-1.lz4.notes"] {
            assert!(!super::generated(name, "a.", "-1.lz4"));
        }
        assert!(super::generated("a.5.7.1", "a.", ""));
    }

    #[test]
    fn preserve_modified_and_replaced_captures() -> super::io::Result<()> {
        use super::{Entry, fs};
        let dir = std::env::temp_dir().join(format!("sc-retain-{}-{}",
            std::process::id(), std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        fs::create_dir(&dir)?;
        let file = dir.join("log.pcap.10");
        let original = dir.join("original");
        let mut data = [0u8; 24];
        data[..4].copy_from_slice(&0xa1b2c3d4u32.to_le_bytes());
        fs::write(&file, data)?;
        let first = Entry::previous(file.clone(), false, None)?.unwrap();
        fs::rename(&file, &original)?;
        fs::write(&file, data)?;
        first.remove()?;
        assert_eq!(fs::read(&file)?, data);
        let second = Entry::previous(file.clone(), false, None)?.unwrap();
        fs::write(&file, b"new contents")?;
        second.remove()?;
        assert_eq!(fs::read(&file)?, b"new contents");
        fs::remove_file(original)?;
        fs::remove_file(file)?;
        fs::remove_dir(dir)
    }

    #[test]
    fn timestamp_is_numeric_and_complete() {
        assert_eq!(super::timestamp("100.07"), Some((100, 7)));
        assert_eq!(super::timestamp("999"), Some((999, 0)));
        for suffix in ["", "2.", "2.3.4", "2.1000000", "7.notes", "+123", "-2"] {
            assert_eq!(super::timestamp(suffix), None);
        }
    }
}
