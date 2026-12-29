//! Maintain one replay timeline across a directory of captures.
pub(crate) use crate::decode::CHECKSUM_SAMPLE;
use crate::logging::reader as write;
use crate::source::{Input, Source};
use anyhow::{ensure, Context, Result};
use same_file::Handle;
use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, File};
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

type Capture = Source<BufReader<File>>;

#[derive(Clone, Copy, PartialEq)]
enum Delete { Never, Always, Quiet }

impl Delete {
    fn parse(value: Option<&str>) -> Self {
        match value {
            Some("non-alerts") => Self::Quiet,
            Some(v) if enabled(v) => Self::Always,
            _ => Self::Never,
        }
    }

    fn remove(self, alerted: bool) -> bool {
        self == Self::Always || (self == Self::Quiet && !alerted)
    }
}

fn enabled(value: &str) -> bool {
    ["yes", "true", "1", "on"].iter().any(|s| value.eq_ignore_ascii_case(s))
}

pub struct Completed {
    path: PathBuf,
    handle: Handle,
    mode: Delete,
    modified: SystemTime,
}

impl Completed {
    pub fn finish(&self, alerted: bool) -> Result<()> {
        if !self.mode.remove(alerted) { return Ok(()) }
        // Never remove a replacement at the original capture path.
        let meta = match self.path.symlink_metadata() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            result => result?,
        };
        ensure!(meta.is_file() && self.modified == meta.modified()? && self.handle == Handle::from_path(&self.path)?,
            "input changed during replay, retaining {}", self.path.display());
        fs::remove_file(&self.path).with_context(|| format!("deleting {}", self.path.display()))
    }
}

type Config = BTreeMap<String, String>;

pub(crate) fn name(path: &Path) -> String {
    path.to_string_lossy().replace(['\n', '\r'], " ")
}

pub(crate) fn end(config: &Config, path: &Path) -> Result<()> {
    write(config, &format!("Info: pcap: pcap file {} end of file reached (pcap err code 0)", name(path)))
}

/// Publish the decision in reader order, before decoding the threshold
/// packet and before reporting EOF. Auto mode still reports zero failures
/// when the stream checksum validator is disabled.
pub(crate) fn sample_checksums(sample: &mut crate::decode::ChecksumSample, packets: u64,
                               previous: bool, config: &Config) -> Result<bool> {
    if packets == CHECKSUM_SAMPLE {
        if let Some(message) = checksum_diagnostic(packets, sample.failures()) {
            write(config, &message)?;
        }
    }
    Ok(sample.validate(packets, previous))
}

pub(crate) fn checksum_diagnostic(packets: u64, failures: u64) -> Option<String> {
    // Auto mode decides before decoding packet 1,000. For a shorter
    // replay the exit diagnostic alone describes the observed ratio.
    if packets < CHECKSUM_SAMPLE {
        let rate = packets.checked_div(failures)?;
        return Some(if rate < 10 {
            format!("Warning: pcap: 1/{rate}th of packets have an invalid checksum, consider setting pcap-file.checksum-checks variable to no or use '-k none' option on command line.")
        } else {
            format!("Info: pcap: 1/{rate}th of packets have an invalid checksum")
        });
    }
    if failures == 0 {
        return Some("Info: checksum: No packets with invalid checksum, assuming checksum offloading is NOT used".to_owned());
    }
    let (amount, used) = if failures > 100 { ("More", "used") } else { ("Less", "NOT used") };
    Some(format!("Info: checksum: {amount} than 1/10th of packets have an invalid checksum, assuming checksum offloading is {used} ({failures}/1000)"))
}

fn millis(time: SystemTime) -> u64 {
    time.duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_millis() as u64
}

pub struct Files {
    logging: Config,
    directory: Option<PathBuf>,
    pending: VecDeque<(SystemTime, PathBuf)>,
    filter: Option<String>,
    capacity: usize,
    packet_size: usize,
    continuous: bool,
    delay: Duration,
    poll: Duration,
    next_poll: Instant,
    latest: Option<SystemTime>,
    delete: Delete,
    current: Option<(Capture, Completed)>,
    announce: bool,
    at_end: bool,
    pub(crate) completed: u64,
}

fn capacity(value: Option<&str>) -> usize {
    if let Some(value) = value {
        match crate::flow::byte_size(value) {
            Ok(0) => return 1, // BufRead needs at least one byte for EOF detection.
            Ok(n @ 4096..=67108864) => return n,
            _ => eprintln!("Invalid pcap-file.buffer-size {value}, using 131072"),
        }
    }
    131072
}

fn collect(path: &Path, list: &mut VecDeque<(SystemTime, PathBuf)>) -> Result<()> {
    // The reference checks the recursive/continuous conflict but its
    // directory helper only processes files directly in this directory.
    let mut entries = Vec::new();
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let meta = entry.metadata()?;
        if meta.is_file() {
            // Preserve the input spelling in EVE and diagnostics, including
            // the separator after a directory that already ends in one.
            let mut name = path.as_os_str().to_owned();
            name.push(std::path::MAIN_SEPARATOR_STR);
            name.push(entry.file_name());
            entries.push((meta.modified()?, PathBuf::from(name)));
        }
    }
    entries.sort_by_key(|entry| entry.0);
    list.extend(entries);
    Ok(())
}

fn open_capture(path: &Path, filter: Option<&str>, capacity: usize, packet_size: usize, config: &Config,
                directory: bool) -> Result<(Capture, Handle)> {
    if let Some(expression) = filter {
        let expression = expression.replace(['\n', '\r'], " ");
        write(config, &format!("Info: pcap: using bpf-filter \"{expression}\""))?;
    }
    let (source, handle) = Capture::file(path, filter, capacity, packet_size)?;
    if let Source::Empty(status) = source {
        write(config, &format!("Error: pcap: failed to get first packet timestamp. pcap_next_ex(): {status}\n\
            Warning: pcap: Failed to init pcap file {}, skipping", name(path)))?;
        if !directory {
            write(config, "Error: pcap: pcap file reader thread failed to initialize")?;
        }
    }
    Ok((source, handle))
}

impl Files {
    pub fn open(path: &Path, filter: Option<&str>, config: &BTreeMap<String, String>) -> Result<(Capture, Option<Handle>)> {
        let get = |key: &str| config.get(&format!("pcap-file.{key}")).map(String::as_str);
        let yes = |key| get(key).is_some_and(enabled);
        let delete = Delete::parse(get("delete-when-done"));
        let capacity = capacity(get("buffer-size"));
        let packet_size = crate::config::packet_size(config)?;
        let directory = path.is_dir();
        let continuous = directory && yes("continuous");
        if directory {
            write(config, &format!("Info: pcap: Argument {} was a directory", name(path)))?;
            if continuous && yes("recursive") {
                let message = "Error, --pcap-file-continuous and --pcap-file-recursive cannot be used together.";
                write(config, &format!("Error: pcap: {message}"))?;
                return Err(crate::Reported(message.into()).into())
            }
        }
        let seconds = |key: &str, default: i64| -> Result<Duration> {
            if !directory { return Ok(Duration::ZERO) }
            let n = crate::config::integer_or_with(config, &format!("pcap-file.{key}"), default, write)?;
            if (1..i64::from(u32::MAX)).contains(&n) {
                Ok(Duration::from_secs(n as u64))
            } else {
                write(config, &format!("Error: pcap: {key} out of range"))?;
                Ok(Duration::from_secs(default as u64))
            }
        };
        let mut files = Self {
            logging: crate::logging::settings(config),
            directory: directory.then(|| path.to_owned()), pending: VecDeque::new(),
            filter: filter.map(str::to_owned), capacity, packet_size, continuous,
            delay: seconds("delay", 30)?, poll: seconds("poll-interval", 5)?,
            next_poll: Instant::now(), latest: None, delete, current: None, announce: false, at_end: false, completed: 0,
        };
        let id = if directory {
            write(config, &format!("Info: pcap: Starting directory run for {}", name(path)))?;
            files.scan()?;
            None
        } else {
            if delete != Delete::Never {
                ensure!(path.symlink_metadata()?.is_file(), "delete mode requires a regular capture file");
            }
            let (source, id) = open_capture(path, filter, capacity, packet_size, config, false)?;
            if delete == Delete::Never {
                return Ok((source, Some(id)));
            }
            let modified = path.metadata()?.modified()?;
            files.current = Some((source, Completed {
                path: path.to_owned(), handle: id, mode: delete, modified,
            }));
            files.announce = true;
            Some(Handle::from_path(path)?)
        };
        Ok((Source::Files(Box::new(files)), id))
    }

    pub(crate) fn empty_input(&self) -> bool {
        self.directory.is_none() && matches!(self.current, Some((Source::Empty(_), _)))
    }

    fn scan(&mut self) -> Result<()> {
        let path = self.directory.as_ref().unwrap();
        let before = self.continuous.then(|| SystemTime::now() - self.delay);
        // The unbounded directory window is LONG_MAX seconds in the
        // reference. Conversion to epoch milliseconds wraps at 64 bits.
        let upper = before.map_or((isize::MAX as u64).wrapping_mul(1000), millis);
        let lower = self.latest.map_or(0, millis);
        write(&self.logging, &format!("Info: pcap: Processing pcaps directory {}, files must be newer than {lower} and older than {upper}", name(path)))?;
        collect(path, &mut self.pending)?;
        if let Some(before) = before {
            self.pending.retain(|(mtime, _)| *mtime < before && self.latest.is_none_or(|last| *mtime > last));
            self.next_poll = Instant::now() + self.poll;
        }
        for (mtime, path) in &self.pending {
            write(&self.logging, &format!("Info: pcap: Found \"{}\" at {}", name(path), millis(*mtime)))?;
        }
        Ok(())
    }

    fn processed(logging: &Config, latest: Option<SystemTime>, continuous: bool) -> Result<()> {
        if let Some(time) = latest {
            write(logging, &format!("Info: pcap: Updating processed to {}", millis(time)))?;
        }
        if !continuous {
            write(logging, "Info: pcap: Directory run mode complete")?;
        }
        Ok(())
    }

    // The last capture may still produce alerts while draining flows at EOF.
    pub fn finish_last(&self, alerted: bool) -> Result<()> {
        if (self.at_end || self.empty_input()) && self.pending.is_empty() && !self.continuous {
            if let Some((_, file)) = &self.current { file.finish(alerted)?; }
        }
        Ok(())
    }

    pub fn next(&mut self) -> Result<Input<'_>> {
        if self.at_end {
            self.current = None;
            self.at_end = false;
        }
        if std::mem::take(&mut self.announce) {
            if self.empty_input() { return Ok(Input::End) }
            let (source, file) = self.current.as_ref().unwrap();
            return Ok(Input::File { link: source.link()?, path: &file.path })
        }
        if self.current.is_none() {
            if self.pending.is_empty() && self.continuous && Instant::now() >= self.next_poll { self.scan()?; }
            let Some((modified, path)) = self.pending.pop_front() else {
                if !self.continuous && self.latest.is_none() && self.directory.is_some() {
                    Self::processed(&self.logging, None, false)?;
                }
                return Ok(if self.continuous { Input::Idle } else { Input::End });
            };
            self.latest = Some(modified);
            let (source, handle) = match open_capture(&path, self.filter.as_deref(), self.capacity, self.packet_size, &self.logging, true) {
                Ok((Source::Empty(_), handle)) => {
                    // A valid header with no accepted packets is a quiet
                    // capture. Honor only an explicit deletion policy.
                    Completed { path, handle, mode: self.delete, modified }.finish(false)?;
                    if self.pending.is_empty() {
                        Self::processed(&self.logging, self.latest, self.continuous)?;
                    }
                    return Ok(Input::Skip);
                }
                Ok(file) => file,
                Err(e) if self.directory.is_some() => {
                    let detail = if e.to_string() == "expected classic PCAP" || crate::pcap::incomplete_record(&e) {
                        "unknown file format".to_owned()
                    } else {
                        format!("{e:#}").replace(['\n', '\r'], " ")
                    };
                    write(&self.logging, &format!("Error: pcap: {detail}\n\
                        Warning: pcap: Failed to init pcap file {}, skipping", name(&path)))?;
                    if self.pending.is_empty() {
                        Self::processed(&self.logging, self.latest, self.continuous)?;
                    }
                    eprintln!("Skipping {}: {e:#}", name(&path));
                    return Ok(Input::Skip);
                }
                Err(e) => return Err(e),
            };
            let link = source.link()?;
            let (_, file) = self.current.insert((source, Completed { path, handle, mode: self.delete, modified }));
            return Ok(Input::File { link, path: &file.path });
        }
        let (source, completed) = self.current.as_mut().unwrap();
        match source.next() {
            Ok(Input::End) => {
                self.completed += 1;
                if self.directory.is_some() { end(&self.logging, &completed.path)?; }
            }
            // A trailing read failure ends this dispatch. Keep the frames
            // already submitted, but only count files that reached EOF.
            Err(e) if crate::pcap::incomplete_record(&e) && self.directory.is_some() => {
                read_error(&self.logging, &completed.path, &crate::pcap::read_error(&e))?;
            }
            input => return input,
        }
        self.at_end = true;
        if self.directory.is_some() {
            write(&self.logging, &format!("Info: pcap: Processed file {}, processed up to {}",
                name(&completed.path), millis(completed.modified)))?;
            if self.pending.is_empty() {
                Self::processed(&self.logging, self.latest, self.continuous)?;
            }
        }
        if self.pending.is_empty() && !self.continuous { return Ok(Input::End) }
        Ok(Input::Complete(completed))
    }
}

pub(crate) fn read_error(config: &Config, path: &Path, detail: &str) -> Result<()> {
    write(config, &format!("Error: pcap: error code -1 {detail} for {}", name(path)))
}

#[cfg(test)]
mod legacy;
