//! Stream and HTTP transaction data logs. Text and raw outputs consume
//! the same chunks as streaming scripts, including delivery during drain.
use super::{Alert, DateTime, Flow, Log, Path, PathBuf, Result, Signals, Sink, Stats, Utc};
use crate::driver::Chunk;
use anyhow::{ensure, Context};
use std::io::{self, Write};
use std::sync::Arc;

pub(super) struct Data {
    http: bool,
    compress: bool,
    log: Option<Log>,
    directory: Option<PathBuf>,
    input: Option<Arc<same_file::Handle>>,
    logging: std::collections::BTreeMap<String, String>,
}

impl Data {
    pub(super) fn open<'a>(target: crate::control::Target<'_>, get: impl Fn(&str) -> Option<&'a str>, dir: &Path,
                           input: Option<Arc<same_file::Handle>>, signals: &Signals,
                           heartbeat: &super::Heartbeat) -> Result<Self> {
        let kind = target.kind;
        let config = target.config;
        let http = kind == "http-body-data";
        let mode = get("type").unwrap_or("file");
        ensure!(matches!(mode, "file" | "dir" | "both"), "invalid {kind} output type {mode}");
        let log = if mode != "dir" {
            let path = dir.join(get("filename").unwrap_or(&format!("{kind}.log")));
            Some(Log::open(path.clone(), input.clone(), signals, &get, heartbeat, target).with_context(|| path.display().to_string())?)
        } else { None };
        let directory = if mode != "file" {
            let path = dir.join(if http { "http" } else { "tcp" });
            let builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            let builder = {
                use std::os::unix::fs::DirBuilderExt;
                let mut builder = builder;
                builder.mode(0o700);
                builder
            };
            match builder.create(&path) {
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists && !path.symlink_metadata()?.is_symlink() => (),
                result => result.with_context(|| path.display().to_string())?,
            }
            Some(path)
        } else { None };
        let compress = get("ipv6-compress").and_then(crate::config::boolean) == Some(true);
        let logging = config.iter().filter(|(k, _)| *k == "default-log-dir" || k.starts_with("logging.outputs."))
            .map(|(k, v)| (k.clone(), v.clone())).collect();
        Ok(Self { http, compress, log, directory, input, logging })
    }

    fn write_data(&self, path: PathBuf, chunk: Chunk<'_>) -> io::Result<()> {
        // Do not truncate a capture, follow a symlink or write through a
        // hard link. A stream can span many chunks and concurrent flows.
        let mut options = std::fs::OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
        }
        let mut file = match options.open(&path) {
            Ok(file) => file,
            Err(e) => {
                let message = format!("Warning: log-tcp-data: failed to open '{}': {e}", path.display());
                eprintln!("{message}");
                crate::rules::log_load(&self.logging, &message).map_err(io::Error::other)?;
                return Ok(())
            }
        };
        let meta = file.metadata()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.nlink() != 1 { return Err(io::Error::other("linked stream data file")) }
        }
        if !meta.is_file() { return Err(io::Error::other("expected regular stream data file")) }
        if let Some(input) = &self.input {
            if **input == same_file::Handle::from_file(file.try_clone()?)? {
                return Err(io::Error::other("stream data output and input PCAP must be different files"));
            }
        }
        if chunk.open { file.set_len(0)?; }
        file.write_all(chunk.data)
    }
}

fn dump(mut text: Vec<u8>, bytes: &[u8]) -> io::Result<Vec<u8>> {
    const LIMIT: usize = 65535 - 1;
    for (n, row) in bytes.chunks(16).enumerate() {
        write!(text, " {:04X}  ", n * 16)?;
        for i in 0..16 {
            if let Some(byte) = row.get(i) { write!(text, "{byte:02X} ")?; }
            else { text.extend_from_slice(b"   "); }
            if i == 7 { text.push(b' '); }
        }
        text.extend_from_slice(b"  ");
        for (i, &byte) in row.iter().enumerate() {
            text.push(if (32..127).contains(&byte) { byte } else { b'.' });
            if i == 7 { text.push(b' '); }
        }
        text.push(b'\n');
        if text.len() >= LIMIT {
            text.truncate(LIMIT);
            break
        }
    }
    Ok(text)
}

impl Sink for Data {
    fn chunk(&mut self, flow: &Flow, chunk: Chunk<'_>) -> io::Result<()> {
        if chunk.data.is_empty() || chunk.http.is_some() != self.http { return Ok(()) }
        let ip = |addr| crate::eve::format_ip(addr, self.compress);
        let endpoints = format!("{}_{}-{}_{}", ip(flow.src), flow.ports[0], ip(flow.dst), flow.ports[1]);
        let dir = if chunk.reverse { "tc" } else { "ts" };
        if let Some(directory) = &self.directory {
            let tx = chunk.http.map_or_else(String::new, |(id, _)| id.to_string());
            self.write_data(directory.join(format!("{endpoints}-{tx}-{dir}.data")), chunk)?;
        }
        if let Some(log) = &mut self.log {
            let header = format!("{endpoints}-{dir}:\n");
            log.write_all(&dump(header.into_bytes(), chunk.data)?)?;
        }
        Ok(())
    }

    fn alert(&mut self, _: Alert<'_>) -> io::Result<()> { Ok(()) }
    fn flow(&mut self, _: &Flow) -> io::Result<()> { Ok(()) }
    fn stats(&mut self, _: DateTime<Utc>, _: &Stats) -> io::Result<()> { Ok(()) }
    fn flush(&mut self) -> io::Result<()> {
        if let Some(log) = &mut self.log { log.flush()?; }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::dump;

    #[test]
    fn split_hex_and_ascii_columns() {
        let text = dump(vec![], b"GET /base64-hell\x80\n").unwrap();
        assert_eq!(text, b" 0000  47 45 54 20 2F 62 61 73  65 36 34 2D 68 65 6C 6C   GET /bas e64-hell\n 0010  80 0A                                              ..\n");
    }
}
