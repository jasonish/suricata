//! Standalone process marker. An existing path, even a stale PID, is an error.
use anyhow::{Context, Result};
use same_file::Handle;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

pub struct PidFile {
    path: PathBuf,
    handle: Handle,
}

impl PidFile {
    pub fn create(path: &Path) -> Result<Self> {
        let mut options = OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o644);
        }
        let mut file = options.open(path).with_context(|| format!("unable to create pid file '{}'", path.display()))?;
        let guard = Self { path: path.to_owned(), handle: Handle::from_file(file.try_clone()?)? };
        writeln!(file, "{}", std::process::id())?;
        Ok(guard)
    }
}

impl Drop for PidFile {
    fn drop(&mut self) {
        if self.path.symlink_metadata().is_ok_and(|m| m.is_file()) &&
                Handle::from_path(&self.path).is_ok_and(|id| id == self.handle) {
            let _ = fs::remove_file(&self.path);
        }
    }
}
