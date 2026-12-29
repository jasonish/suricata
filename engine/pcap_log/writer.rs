//! A normal capture has one writer. Multi captures each own a file,
//! compressor, filter, byte counter and restart ring.
use super::{profile, ring, MAX_COLLISIONS};
use crate::driver::Stats;
use anyhow::Result;
use chrono::{DateTime, Utc};
use std::collections::{BTreeMap, VecDeque};
use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::PathBuf;

enum Capture {
    Plain(BufWriter<File>),
    Compressed(suricata_lz4::Encoder<BufWriter<File>>),
}

impl Capture {
    fn open(file: File, compressed: bool) -> io::Result<Self> {
        let file = BufWriter::new(file);
        if compressed { Ok(Self::Compressed(suricata_lz4::Encoder::new(file)?)) }
        else { Ok(Self::Plain(file)) }
    }

    fn writer(&mut self) -> &mut dyn Write {
        match self {
            Self::Plain(file) => file,
            Self::Compressed(encoder) => encoder,
        }
    }

    fn compressed_size(&self) -> usize {
        match self {
            Self::Plain(_) => 0,
            Self::Compressed(encoder) => encoder.written(),
        }
    }

    fn close(self) -> io::Result<()> {
        match self {
            Self::Plain(mut file) => file.flush(),
            Self::Compressed(encoder) => encoder.finish().map(|_| ()),
        }
    }
}

struct OpenFailure {
    path: PathBuf,
    error: io::Error,
}

pub(super) struct Writer {
    pub(super) basename: PathBuf,
    pub(super) multi: bool,
    pub(super) number: usize,
    pub(super) micros: bool,
    pub(super) limit: usize,
    pub(super) max_files: usize,
    pub(super) files: VecDeque<ring::Entry>,
    file: Option<Capture>,
    pub(super) opened: Option<String>,
    pub(super) compressed: bool,
    pub(super) profile: Option<profile::Profile>,
    pub(super) diagnostics: BTreeMap<String, String>,
    retry: Option<OpenFailure>,
    size: usize,
    filter: Option<String>,
    program: Option<pcap::BpfProgram>,
    link: Option<u32>,
}

impl Writer {
    pub(super) fn new(basename: PathBuf, multi: bool, compressed: bool, micros: bool,
                      limit: usize, max_files: usize, filter: Option<String>) -> Self {
        Self { basename, multi, number: 1, micros, limit, max_files, files: VecDeque::new(),
            file: None, opened: None, size: 0, compressed, profile: None, diagnostics: BTreeMap::new(),
            retry: None, filter, program: None, link: None }
    }

    pub(super) fn sibling(&self, number: usize) -> Self {
        let mut sibling = Self::new(self.basename.clone(), self.multi, self.compressed,
            self.micros, self.limit, self.max_files, self.filter.clone());
        sibling.number = number;
        sibling.profile = self.profile.as_ref().map(|_| profile::Profile::default());
        sibling.diagnostics.clone_from(&self.diagnostics);
        sibling
    }

    pub(super) fn begin(&mut self, link: u32) -> Result<()> {
        if self.link == Some(link) { return Ok(()) }
        self.close()?;
        if let Some(expr) = &self.filter {
            let dead = pcap::Capture::dead(pcap::Linktype(crate::pcap::datalink(link) as i32))?;
            self.program = Some(match dead.compile(expr, false) {
                Ok(program) => program,
                Err(e) => return super::settings::error(&self.diagnostics, &format!(
                    "Failed to compile BPF filter, aborting: {expr}: {}", crate::pcap::read_error(&e.into()))),
            });
        }
        self.link = Some(link);
        Ok(())
    }

    fn filename(&self, time: DateTime<Utc>) -> PathBuf {
        let mut stamp = (time.timestamp() as u32).to_string();
        if self.micros { stamp.push_str(&format!(".{}", time.timestamp_subsec_micros())); }
        let name = self.basename.file_name().unwrap().to_string_lossy();
        let file = if !self.multi { format!("{name}.{stamp}") }
        else {
            #[cfg(target_os = "linux")]
            let tid = nix::unistd::gettid().as_raw();
            #[cfg(not(target_os = "linux"))]
            let tid = std::process::id();
            name.replace("%n", &self.number.to_string()).replace("%t", &stamp).replace("%i", &tid.to_string())
        };
        let file = if self.compressed { format!("{file}.lz4") } else { file };
        self.basename.with_file_name(file)
    }

    fn create(&mut self, time: DateTime<Utc>) -> io::Result<Option<(File, PathBuf)>> {
        // Keep the filename selected by the first packet across open
        // failures. Retry only on a subsequent selected wire packet.
        let (mut path, error) = match self.retry.take() {
            Some(previous) => (previous.path, Some(previous.error)),
            None => {
                let opening = self.profile.as_ref().map(|_| std::time::Instant::now());
                let path = self.filename(time);
                if let Some(profile) = &mut self.profile { profile.open.add(opening); }
                (path, None)
            }
        };
        // Never truncate an existing capture, including the replay input.
        let mut base = None;
        let mut suffix = 0;
        loop {
            match File::create_new(&path) {
                Ok(file) => return Ok(Some((file, path))),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists && suffix < MAX_COLLISIONS => {
                    suffix += 1;
                    let mut next = base.get_or_insert_with(|| path.clone().into_os_string()).clone();
                    next.push(format!(".{suffix}"));
                    path = next.into();
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Err(e),
                Err(e) => {
                    // Plain PCAP reports once per failure streak. LZ4
                    // reports again when the underlying errno changes.
                    if error.as_ref().is_none_or(|prev|
                            self.compressed && prev.raw_os_error() != e.raw_os_error()) {
                        let detail = crate::logging::os_message(&e);
                        let message = if self.compressed {
                            format!("Error: log-pcap: Error opening file for compressed output: {detail}")
                        } else {
                            format!("Error: log-pcap: Error opening dump file {}: {detail}", path.display())
                        };
                        crate::config::diagnostic(&self.diagnostics, &message).map_err(io::Error::other)?;
                    }
                    if error.is_none() || suffix != 0 {
                        self.opened = Some(path.to_string_lossy().into_owned());
                    }
                    self.retry = Some(OpenFailure { path, error: e });
                    return Ok(None)
                }
            }
        }
    }

    fn rotate(&mut self, time: DateTime<Utc>) -> io::Result<()> {
        let rotate = self.file.is_some();
        let start = self.profile.as_ref().map(|_| std::time::Instant::now());
        self.close()?;
        let handles = self.profile.as_ref().map(|_| std::time::Instant::now());
        let Some((file, path)) = self.create(time)? else { return Ok(()) };
        let filename = path.to_string_lossy().into_owned();
        let entry = (self.max_files != 0).then(|| ring::Entry::new(path, &file)).transpose()?;
        let mut out = Capture::open(file, self.compressed)?;
        for value in [0xa1b2c3d4u32, 0x00040002, 0, 0, 262144, self.link.unwrap()] {
            out.writer().write_all(&value.to_le_bytes())?;
        }
        if let Some(profile) = &mut self.profile {
            profile.handles.add(handles);
            if rotate { profile.rotate.add(start); }
        }
        self.file = Some(out);
        self.opened = Some(filename);
        self.size = 0;
        if let Some(entry) = entry {
            // Do not prune on -T, an empty replay or a failed open.
            self.files.push_back(entry);
            while self.files.len() > self.max_files {
                if let Err(e) = self.files.pop_front().unwrap().remove() {
                    crate::logging::write(&self.diagnostics, &format!("Warning: log-pcap: Failed to remove PCAP file: {e}"))
                        .map_err(io::Error::other)?;
                }
            }
        }
        Ok(())
    }

    pub(super) fn write(&mut self, time: DateTime<Utc>, data: &[u8], counts: &mut Stats) -> io::Result<()> {
        self.prepare(time, data.len())?;
        self.append(time, data, counts)
    }

    // Select and rotate once per wire packet, before dumping any TCP
    // history. The entire batch belongs to that packet's file.
    pub(super) fn prepare(&mut self, time: DateTime<Utc>, length: usize) -> io::Result<()> {
        // The filename uses the time of the first selected packet, even
        // when the BPF filter excludes it from the file.
        // The reference rotates before filtering and excludes the global
        // header from its byte limit.
        if self.file.is_none() || self.size + 16 + length > self.limit {
            self.rotate(time)?;
        }
        Ok(())
    }

    pub(super) fn append(&mut self, time: DateTime<Utc>, data: &[u8], counts: &mut Stats) -> io::Result<()> {
        if self.retry.is_some() { return Ok(()) }
        // The profile includes work handed to the BPF program. The
        // pcap_log counters distinguish actual writes from exclusions.
        let start = self.profile.as_ref().map(|_| std::time::Instant::now());
        let result = self.packet(time, data, counts);
        if let Some(profile) = &mut self.profile {
            profile.write.add(start);
            if result.is_ok() { profile.bytes += (16 + data.len()) as u64; }
        }
        result
    }

    fn packet(&mut self, time: DateTime<Utc>, data: &[u8], counts: &mut Stats) -> io::Result<()> {
        if self.program.as_ref().is_some_and(|program| !program.filter(data)) {
            counts.pcap_filtered += 1;
            return Ok(())
        }
        let seconds = time.timestamp() as u32;
        let file = self.file.as_mut().unwrap();
        let before = file.compressed_size();
        let length = data.len() as u32;
        let mut header = [0u8; 16];
        for (dst, value) in header.as_chunks_mut::<4>().0.iter_mut().zip([seconds, time.timestamp_subsec_micros(), length, length]) {
            dst.copy_from_slice(&value.to_le_bytes());
        }
        file.writer().write_all(&header)?;
        file.writer().write_all(data)?;
        // Count complete LZ4 blocks at their compressed size. The current
        // packet and any subsequent records are estimated uncompressed
        // until another block is committed.
        if file.compressed_size() > before { self.size = file.compressed_size(); }
        self.size += 16 + data.len();
        counts.pcap_written += 1;
        Ok(())
    }

    pub(super) fn flush(&mut self) -> io::Result<()> {
        if let Some(file) = &mut self.file {
            file.writer().flush()?;
            if self.compressed { self.size = file.compressed_size(); }
        }
        Ok(())
    }

    pub(super) fn close(&mut self) -> io::Result<()> {
        if let Some(file) = self.file.take() {
            let start = self.profile.as_ref().map(|_| std::time::Instant::now());
            file.close()?;
            if let Some(profile) = &mut self.profile { profile.close.add(start); }
        }
        Ok(())
    }
}

impl Drop for Writer {
    fn drop(&mut self) { let _ = self.close(); }
}
