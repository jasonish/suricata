//! Classic PCAP output in per-flow order. Conditional logging retains a bounded
//! window of TCP payload segments for the first alert on a flow.
use crate::decoder_events::Wire;
use crate::driver::Stats;
use anyhow::{ensure, Result};
use chrono::{DateTime, Utc};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::{Rc, Weak};
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use writer::Writer;

mod profile;
mod ring;
mod writer;

const MAX_COLLISIONS: u32 = 10_000;

#[derive(Clone, Copy, PartialEq)]
enum Mode { All, Alerts, Tag }

struct Segment {
    time: DateTime<Utc>,
    bytes: Vec<u8>,
    headers: usize,
    _charge: crate::stream::Reservation,
}

impl Segment {
    fn save(wire: Wire<'_>, payload: &[u8], budget: &crate::stream::Budget) -> Option<Self> {
        let headers = wire.frame.len().checked_sub(payload.len())?;
        if headers == 0 { return None }
        let size = wire.frame.len().checked_add(std::mem::size_of::<Self>())?;
        let charge = budget.retain(size)?;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(wire.frame.len()).ok()?;
        bytes.extend_from_slice(&wire.frame[..headers]);
        bytes.extend_from_slice(payload);
        Some(Self { time: wire.time, bytes, headers, _charge: charge })
    }

    // The reference reconstructs the segment from the saved headers
    // and the data still present in the reassembly window.
    fn retained(mut self, length: usize) -> Self {
        if length < self.bytes.len() - self.headers {
            let from = self.bytes.len() - length;
            self.bytes.copy_within(from.., self.headers);
            self.bytes.truncate(self.headers + length);
        }
        self
    }
}

type Shared = Arc<Mutex<Writer>>;

fn lock(writer: &Shared) -> io::Result<MutexGuard<'_, Writer>> {
    writer.lock().map_err(|_| io::Error::other("PCAP writer failed"))
}

/// Transfer only the destination and policy to a new worker. Retained
/// segments carry local stream reservations and must stay on that worker.
#[derive(Clone)]
pub(crate) struct Worker {
    writer: Shared,
    order: usize,
    // A shared output can rotate on another worker. Only the thread
    // opening a file publishes its name to that thread's alert loggers.
    active: Option<String>,
    opened: Option<String>,
    mode: Mode,
    use_stream_depth: bool,
    honor_pass_rules: bool,
    timing: Option<Arc<profile::Locks>>,
}

impl Worker {
    // The rings were seeded before any thread could open an output.
    // Report each owned ring at startup, even on an idle worker. A
    // shared writer has only one ring, owned by the first worker.
    pub(crate) fn initialize(&self, index: Option<usize>) -> Result<()> {
        self.access(|out| Self::report_ring(out, index))
    }

    fn report_ring(out: &Writer, index: Option<usize>) -> Result<()> {
        if out.max_files == 0 || !out.multi && index.unwrap_or(0) != 0 { return Ok(()) }
        let kept = out.files.len().min(out.max_files - 1);
        let message = format!("Info: log-pcap: Initializing PCAP ring buffer for {}.\n\
            Notice: log-pcap: Ring buffer initialized with {kept} files.", crate::input_files::name(&out.basename));
        if index.is_some() { crate::logging::write(&out.diagnostics, &message) }
        else { crate::logging::single_worker(&out.diagnostics, &message) }
    }

    pub(crate) fn start(self) -> Logger {
        Logger { worker: self, extra: Vec::new(), input: None, replay: None,
            skip_packet: false, link: None, history: Default::default() }
    }

    // Profile the shared startup lock once per worker and once per
    // selected packet, independently of link changes and idle queues.
    fn access<T, E: From<io::Error>>(&self, f: impl FnOnce(&mut Writer) -> Result<T, E>) -> Result<T, E> {
        let start = self.timing.as_ref().map(|_| std::time::Instant::now());
        let mut writer = lock(&self.writer)?;
        if let Some(timing) = &self.timing { timing.lock.add(start.unwrap()); }
        let result = f(&mut writer);
        if let Some(timing) = &self.timing {
            let start = std::time::Instant::now();
            drop(writer);
            timing.unlock.add(start);
        }
        result
    }

    // Hold the writer across both the saved history and the packet that
    // selected it. A concurrent flow cannot split the batch or change its
    // link type halfway through.
    fn batch(&mut self, link: Option<u32>, write: impl FnOnce(&mut Writer) -> io::Result<()>) -> io::Result<()> {
        let link = link.ok_or_else(|| io::Error::other("PCAP batch without a packet"))?;
        let opened = self.access(|writer| -> io::Result<_> {
            // Another input can have changed the link since this worker's begin.
            writer.begin(link).map_err(io::Error::other)?;
            write(writer)?;
            Ok(writer.opened.take())
        })?;
        if opened.is_some() { self.opened = opened; }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct CaptureFiles<'a> {
    order: usize,
    previous: Option<&'a str>,
    current: Option<&'a str>,
}

impl<'a> CaptureFiles<'a> {
    pub(crate) fn at(self, order: usize) -> Option<&'a str> {
        if self.order < order { self.current } else { self.previous }
    }
}

pub struct Logger {
    worker: Worker,
    // The coordinator keeps the writers alive until after the last worker
    // joins, including workers that never receive a packet.
    extra: Vec<Shared>,
    input: Option<Arc<same_file::Handle>>,
    replay: Option<String>,
    skip_packet: bool,
    link: Option<u32>,
    history: Rc<RefCell<History>>,
}

#[derive(Default)]
struct History {
    // Input packet numbers can restart when switching capture files.
    serial: u64,
    pending: BTreeMap<u64, Segment>,
    retained: usize,
}

impl Logger {
    pub fn new<'a>(dir: &Path, get: impl Fn(&str) -> Option<&'a str>) -> Result<Self> {
        let multi = match get("mode").unwrap_or("normal").to_ascii_lowercase().as_str() {
            "multi" => true, "normal" => false, _ => anyhow::bail!("invalid pcap-log mode"),
        };
        let micros = match get("ts-format").unwrap_or("sec").to_ascii_lowercase().as_str() {
            "usec" => true, "sec" => false, _ => anyhow::bail!("invalid pcap-log ts-format"),
        };
        let compressed = match get("compression").unwrap_or("none").to_ascii_lowercase().as_str() {
            "none" => false, "lz4" => true,
            _ => anyhow::bail!("unsupported pcap-log compression"),
        };
        ensure!(!compressed || suricata_lz4::available(), "pcap-log requires liblz4 for compression");
        let flag = |key| -> Result<bool> {
            match get(key).unwrap_or("no").to_ascii_lowercase().as_str() {
                "no" | "false" | "0" | "off" => Ok(false),
                "yes" | "true" | "1" | "on" => Ok(true),
                _ => anyhow::bail!("log-pcap {} specified is invalid",
                    if key == "use-stream-depth" { "use_stream_depth" } else { key }),
            }
        };
        let use_stream_depth = flag("use-stream-depth")?;
        let honor_pass_rules = flag("honor-pass-rules")?;
        let mode = match get("conditional").unwrap_or("all").to_ascii_lowercase().as_str() {
            "all" => Mode::All,
            "alerts" => Mode::Alerts,
            "tag" => Mode::Tag,
            _ => anyhow::bail!("invalid pcap-log conditional mode"),
        };
        let dir = dir.join(get("dir").unwrap_or(""));
        ensure!(dir.is_dir(), "pcap-log directory {} does not exist", dir.display());
        let name = get("filename").unwrap_or("pcaplog");
        ensure!(name.len() <= 512, "invalid filename option. Max filename-length: 512");
        let basename = dir.join(name);
        ensure!(basename.file_name().is_some(), "missing pcap-log filename");
        ensure!(!multi || name.contains('%'), "Invalid filename for multimode. Need at least one %-sign option");
        // ParseFilename stores a literal and an expansion per option, then
        // one optional trailing literal, in an array of nine parts.
        for (i, token) in name.split('%').skip(1).enumerate() {
            ensure!(i < 4, "invalid filename option. Max 2 %-sign options");
            ensure!(token.starts_with(['n', 't', 'i']), "invalid filename option. Valid %-sign options: %n, %i and %t");
        }
        let limit = crate::flow::byte_size(get("limit").unwrap_or("100mb"))?;
        // Values below 4096 use the original megabyte convention.
        let limit = if limit < 4096 { limit * 1024 * 1024 } else {
            ensure!(limit >= 4 * 1024 * 1024, "pcap-log limit below minimum of 4mb");
            limit
        };
        let max_files = match get("max-files") {
            None => 0,
            Some(limit) => {
                let n: u32 = limit.parse().map_err(|_| anyhow::anyhow!(
                    "Failed to initialize pcap-log output, invalid number of files limit: {limit}"))?;
                ensure!(n != 0, "Failed to initialize pcap-log output, limit less than allowed minimum.");
                n as usize
            }
        };
        let writer = Writer::new(basename, multi, compressed, micros, limit, max_files,
            get("bpf-filter").map(str::to_owned));
        Ok(Worker { writer: Arc::new(Mutex::new(writer)), use_stream_depth,
            honor_pass_rules, mode, timing: None, order: 0, active: None, opened: None }.start())
    }

    pub fn configure(&mut self, dir: &Path, config: &BTreeMap<String, String>,
                     input: Option<Arc<same_file::Handle>>, order: usize) -> Result<()> {
        self.worker.order = order;
        let mut writer = lock(&self.worker.writer)?;
        let directory = writer.basename.parent().unwrap_or(dir);
        let compression = if writer.compressed { "lz4" } else { "none" };
        let conditional = match self.worker.mode { Mode::All => "all", Mode::Tag => "tag", Mode::Alerts => "alerts" };
        let mode = if writer.multi { "multi" } else { "normal" };
        crate::logging::write(config, &format!("Info: log-pcap: Using log dir {}\n\
            Info: log-pcap: Selected pcap-log compression method: {compression}\n\
            Info: log-pcap: Selected pcap-log conditional logging: {conditional}\n\
            Info: log-pcap: using {mode} logging", crate::input_files::name(directory)))?;
        writer.profile = profile::Profile::open(dir, config, input.as_deref())?;
        if writer.profile.is_some() && !writer.multi {
            self.worker.timing = Some(Arc::default());
        }
        writer.seed(input.as_deref(), config.get("pcap-file.file"))?;
        if writer.multi && writer.max_files != 0 {
            self.input = input;
            self.replay = config.get("pcap-file.file").cloned();
        }
        writer.diagnostics.extend(config.iter().filter(|(k, _)| k.starts_with("logging.outputs.") ||
            k.as_str() == "default-log-dir").map(|(k, v)| (k.clone(), v.clone())));
        Ok(())
    }

    pub(crate) fn workers(&mut self, count: usize) -> Result<Vec<Worker>> {
        let first = lock(&self.worker.writer)?;
        let mut workers = vec![self.worker.clone(); count];
        if first.multi {
            // Seed all rings before any worker can create a new capture.
            for (i, worker) in workers.iter_mut().enumerate().skip(1) {
                let mut next = first.sibling(i + 1);
                next.seed(self.input.as_deref(), self.replay.as_ref())?;
                worker.writer = Arc::new(Mutex::new(next));
                self.extra.push(worker.writer.clone());
            }
        }
        Ok(workers)
    }

    pub(crate) fn initialize(&self) -> Result<()> { self.worker.initialize(None) }

    pub(crate) fn captures(&self) -> CaptureFiles<'_> {
        let previous = self.worker.active.as_deref();
        CaptureFiles { order: self.worker.order, previous, current: self.worker.opened.as_deref().or(previous) }
    }

    pub(crate) fn commit_capture(&mut self) {
        if let Some(name) = self.worker.opened.take() { self.worker.active = Some(name); }
    }

    pub fn begin(&mut self, wire: Wire<'_>) -> Result<()> {
        self.skip_packet = false;
        if self.link != Some(wire.link) {
            lock(&self.worker.writer)?.begin(wire.link)?;
            self.history = Default::default();
            self.link = Some(wire.link);
        }
        Ok(())
    }

    /// A bypassed flow leaves the flow worker before packet output.
    pub fn bypass(&mut self) { self.skip_packet = true; }

    /// Exception policies set PKT_NOPACKET_INSPECTION on individual packets.
    /// A regular pass rule can skip detection without setting that flag.
    pub fn no_inspection(&mut self) { self.skip_packet |= self.worker.honor_pass_rules; }

    pub fn depth_reached(&mut self) { self.skip_packet |= self.worker.use_stream_depth; }

    pub fn record(&mut self, wire: Wire<'_>, counts: &mut Stats) -> io::Result<()> {
        if !self.skip_packet && self.worker.mode == Mode::All {
            self.worker.batch(self.link, |out| out.write(wire.time, wire.frame, counts))?;
        }
        Ok(())
    }

    pub(crate) fn saves_headers(&self) -> bool { !matches!(self.worker.mode, Mode::All) }

    pub(crate) fn save(&self, wire: Wire<'_>, payload: &[u8], budget: &crate::stream::Budget) -> Option<Saved> {
        const MAX_BYTES: usize = 16 * 1024 * 1024;
        if !self.saves_headers() || wire.frame.len() > MAX_BYTES { return None }
        let mut history = self.history.borrow_mut();
        while history.retained + wire.frame.len() > MAX_BYTES || history.pending.len() >= 16384 {
            let (_, oldest) = history.pending.pop_first().unwrap();
            history.retained -= oldest.bytes.len();
        }
        let segment = Segment::save(wire, payload, budget)?;
        let number = history.serial.checked_add(1)?;
        history.serial = number;
        history.retained += segment.bytes.len();
        history.pending.insert(number, segment);
        Some(Saved { owner: Rc::downgrade(&self.history), number })
    }

    pub fn conditional(&mut self, wire: Wire<'_>, flow: &crate::flow::Flow, first_alert: bool,
                       tagged: bool, counts: &mut Stats) -> io::Result<()> {
        if self.skip_packet { return Ok(()) }
        let selected = match self.worker.mode {
            Mode::All => return Ok(()),
            Mode::Tag => tagged,
            Mode::Alerts => flow.alerted,
        };
        if !selected { return Ok(()) }
        self.worker.batch(self.link, |out| {
            // The triggering packet can itself own a TCP segment. It is
            // written once in the segment dump and once as a wire event.
            out.prepare(wire.time, wire.frame.len())?;
            if first_alert { dump_segments(flow, out, counts)?; }
            out.append(wire.time, wire.frame, counts)
        })
    }

    pub fn change(&mut self, flow: &crate::flow::Flow, first: bool, time: DateTime<Utc>,
                  counts: &mut Stats) -> io::Result<()> {
        if self.worker.mode != Mode::All && !(self.worker.mode == Mode::Alerts && flow.alerted) { return Ok(()) }
        self.worker.batch(self.link, |out| {
            for reverse in [first, !first] {
                if let Some(bytes) = crate::eve::timeout::frame(&mut [0; 60], flow, reverse, true) {
                    out.write(time, bytes, counts)?;
                }
            }
            Ok(())
        })
    }

    pub fn finish(&mut self, flow: &crate::flow::Flow, was_alerted: bool, mut packets: [bool; 2],
                  counts: &mut Stats) -> io::Result<()> {
        // Unconditional logging omits pseudo stream-end packets.
        if self.worker.mode == Mode::All { return Ok(()) }
        let selected = self.worker.mode == Mode::Alerts && flow.alerted;
        if !selected { return Ok(()) }
        // An alert first raised on an EOF packet dumps pending segments in
        // place of that packet. The other direction is logged normally.
        if !was_alerted {
            if let Some(first) = packets.iter_mut().find(|p| **p) { *first = false; }
        }
        if !packets.contains(&true) && was_alerted { return Ok(()) }
        self.worker.batch(self.link, |out| {
            if !was_alerted {
                let size = crate::eve::timeout::frame(&mut [0; 60], flow, false, false)
                    .map_or(0, |frame| frame.len());
                out.prepare(flow.timeout_time, size)?;
                dump_segments(flow, out, counts)?;
            }
            for (dir, send) in packets.into_iter().enumerate() {
                if !send { continue }
                if let Some(bytes) = crate::eve::timeout::frame(&mut [0; 60], flow, dir != 0, false) {
                    out.write(flow.timeout_time, bytes, counts)?;
                }
            }
            Ok(())
        })
    }

    pub fn flush(&mut self) -> io::Result<()> {
        lock(&self.worker.writer)?.flush()?;
        for sibling in &self.extra { lock(sibling)?.flush()?; }
        Ok(())
    }

    pub fn shutdown(&mut self) -> io::Result<()> {
        let mut first = lock(&self.worker.writer)?;
        first.close()?;
        for sibling in self.extra.drain(..) {
            let mut sibling = lock(&sibling)?;
            sibling.close()?;
            if let (Some(profile), Some(part)) = (&mut first.profile, sibling.profile.take()) {
                profile.merge(part);
            }
        }
        if let Some(profile) = first.profile.take() { profile.report(self.worker.timing.as_deref())?; }
        Ok(())
    }
}

// Each live segment owns its entry in the worker's bounded history.
// A link change discards the whole history. A weak reference prevents
// an old segment from claiming a packet from the next input.
pub(crate) struct Saved {
    owner: Weak<RefCell<History>>,
    number: u64,
}

impl Saved {
    fn take(&self) -> Option<Segment> {
        let owner = self.owner.upgrade()?;
        let mut history = owner.borrow_mut();
        let frame = history.pending.remove(&self.number)?;
        history.retained -= frame.bytes.len();
        Some(frame)
    }
}

impl Drop for Saved {
    fn drop(&mut self) { self.take(); }
}

fn dump_segments(flow: &crate::flow::Flow, out: &mut Writer, counts: &mut Stats) -> io::Result<()> {
    let Some(window) = &flow.session.segments else { return Ok(()) };
    // Walk each direction in TCP sequence order, merging by timestamp.
    // The server's segment wins a tie, as in StreamTcpSegmentForSession.
    let take = |(saved, length): (&Saved, usize)| saved.take().map(|frame| frame.retained(length));
    let mut client = window.saved(0).filter_map(take).peekable();
    let mut server = window.saved(1).filter_map(take).peekable();
    loop {
        let next = match (client.peek(), server.peek()) {
            (Some(a), Some(b)) if a.time < b.time => client.next(),
            (_, Some(_)) => server.next(),
            _ => client.next(),
        };
        let Some(frame) = next else { break };
        out.append(frame.time, &frame.bytes, counts)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conditional_storage(limit: usize, expected: usize) -> Result<()> {
        let mut log = Logger::new(Path::new("."), |key| (key == "conditional").then_some("alerts"))?;
        let budget = crate::stream::Budget::new(0, limit);
        let frame = &crate::legacy::tcp_exchange(80, &[(false, b"abc")])[3];
        let wire = Wire { interface: None, ingress: Default::default(), time: DateTime::UNIX_EPOCH, link: 101, frame, number: 1 };
        log.begin(wire)?;
        let slot = log.save(wire, b"abc", &budget);
        assert_eq!(log.history.borrow().pending.len(), expected);
        assert_eq!(log.history.borrow().retained, expected * frame.len());
        assert_eq!(budget.usage().0, expected * (frame.len() + std::mem::size_of::<Segment>()));
        if let Some(saved) = log.history.borrow().pending.get(&1) {
            assert_eq!(&*saved.bytes, frame);
            assert_eq!(saved.time, wire.time);
        }
        drop(slot);
        assert_eq!(budget.usage().0, 0);
        assert_eq!(log.history.borrow().retained, 0);
        Ok(())
    }

    #[test]
    fn pcap_header_storage_memuse() -> Result<()> { conditional_storage(4096, 1) }

    #[test]
    fn pcap_header_storage_init_failure() -> Result<()> { conditional_storage(1, 0) }

    #[test]
    fn conditional_history_follows_segment_ownership() -> Result<()> {
        let mut log = Logger::new(Path::new("."), |key| (key == "conditional").then_some("alerts"))?;
        let budget = crate::stream::Budget::new(0, 8192);
        let frame = &crate::legacy::tcp_exchange(80, &[(false, b"abc")])[3];
        let packet = crate::decode::Packet::decode(101, frame, false).unwrap();
        let wire = Wire { interface: None, ingress: Default::default(), time: DateTime::UNIX_EPOCH, link: 101, frame, number: 1 };
        log.begin(wire)?;
        let mut flow = crate::legacy::established_tcp(80);
        assert!(budget.track_segment(&mut flow, 0, &packet, 0, false, &mut Stats::default()));
        let window = flow.session.segments.as_mut().unwrap();
        let base = budget.usage().0;
        window.save(0, &packet, || log.save(wire, packet.payload, &budget));
        window.save(0, &packet, || panic!("already saved this segment"));
        assert_eq!(window.saved(0).next().unwrap().1, 3);
        assert!(window.saved(1).next().is_none());
        assert_eq!(log.history.borrow().retained, frame.len());
        window.reverse();
        assert!(window.saved(0).next().is_none());
        assert_eq!(window.saved(1).count(), 1);
        window.return_segments();
        assert_eq!(log.history.borrow().retained, 0);
        assert_eq!(budget.usage().0, base);
        Ok(())
    }

    #[test]
    fn conditional_history_handles_capture_boundaries() -> Result<()> {
        let mut log = Logger::new(Path::new("."), |key| (key == "conditional").then_some("alerts"))?;
        let budget = crate::stream::Budget::new(0, 8192);
        let wire = Wire { interface: None, ingress: Default::default(), time: DateTime::UNIX_EPOCH,
            link: 101, frame: b"headabc", number: 1 };
        log.begin(wire)?;
        let first = log.save(wire, b"abc", &budget).unwrap();
        let next = log.save(wire, b"xyz", &budget).unwrap();
        assert_eq!(log.history.borrow().retained, 14);
        assert_eq!(next.take().unwrap().retained(2).bytes, b"headyz");
        assert!(next.take().is_none());
        assert_eq!(log.history.borrow().retained, 7);
        log.begin(Wire { link: 1, ..wire })?;
        assert_eq!(budget.usage().0, 0);
        let latest = log.save(wire, b"abc", &budget).unwrap();
        assert!(first.take().is_none());
        assert_eq!(latest.take().unwrap().bytes, b"headabc");
        assert_eq!(budget.usage().0, 0);
        Ok(())
    }

    #[test]
    fn retry_preserves_the_selected_name_and_a_new_occupant() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("sc-retry-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_nanos()));
        let mut out = Writer::new(dir.join("trace"), false, false, false, 0, 1, None);
        let mut counts = Stats::default();
        let first = DateTime::from_timestamp(123, 0).unwrap();
        let next = DateTime::from_timestamp(124, 0).unwrap();
        out.begin(1)?;
        out.write(first, b"missed", &mut counts)?;
        let selected = dir.join("trace.123");
        assert_eq!(out.opened.take().as_deref().map(Path::new), Some(selected.as_path()));
        assert_eq!(counts.pcap_written, 0);
        assert!(out.files.is_empty());

        // A different writer takes the name before this one can retry.
        std::fs::create_dir(&dir)?;
        std::fs::write(&selected, b"existing")?;
        out.write(next, b"saved", &mut counts)?;
        out.close()?;
        let path = dir.join("trace.123.1");
        assert_eq!(out.opened.as_deref().map(Path::new), Some(path.as_path()));
        assert_eq!(counts.pcap_written, 1);
        assert_eq!(out.files.len(), 1);
        assert_eq!(std::fs::read(&selected)?, b"existing");
        let data = std::fs::read(&path)?;
        let mut capture = crate::pcap::Capture::open(data.as_slice())?;
        assert_eq!(capture.next()?.unwrap(), crate::pcap::Record { time: next, bytes: b"saved", timestamp_carry: false });
        assert!(capture.next()?.is_none());
        std::fs::remove_file(path)?;
        std::fs::remove_file(selected)?;
        std::fs::remove_dir(dir)?;
        Ok(())
    }

    #[test]
    fn simultaneous_rotations_preserve_existing_files() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("sc-log-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_nanos()));
        std::fs::create_dir(&dir)?;
        let existing = dir.join("log.pcap.123");
        std::fs::write(&existing, b"existing")?;
        let mut log = Logger::new(&dir, |name| match name {
            "filename" => Some("log.pcap"),
            "limit" => Some("44"),
            "max-files" => Some("2"),
            _ => None,
        })?;
        assert_eq!(lock(&log.worker.writer)?.limit, 44 * 1024 * 1024);
        lock(&log.worker.writer)?.limit = 20;
        let mut counts = Stats::default();
        let time = DateTime::from_timestamp(123, 456000).unwrap();
        for number in 1..=3 {
            let wire = Wire { interface: None, ingress: Default::default(), time, link: 1, frame: &[number as u8; 4], number };
            log.begin(wire)?;
            log.record(wire, &mut counts)?;
            let names = log.captures();
            let path = |n| dir.join(format!("log.pcap.123.{n}"));
            assert_eq!(names.at(0).map(Path::new), (number != 1).then(|| path(number - 1)).as_deref());
            assert_eq!(names.at(1).map(Path::new), Some(path(number).as_path()));
            log.commit_capture();
        }
        log.flush()?;
        drop(log);
        assert_eq!(counts.pcap_written, 3);
        assert_eq!(std::fs::read(&existing)?, b"existing");
        assert!(!dir.join("log.pcap.123.1").exists());
        for n in 2..=3 {
            let path = dir.join(format!("log.pcap.123.{n}"));
            let data = std::fs::read(&path)?;
            let mut capture = crate::pcap::Capture::open(data.as_slice())?;
            assert_eq!(capture.next()?.unwrap(), crate::pcap::Record { time, bytes: &[n; 4], timestamp_carry: false });
            assert!(capture.next()?.is_none());
            std::fs::remove_file(path)?;
        }
        std::fs::remove_file(existing)?;
        std::fs::remove_dir(dir)?;
        Ok(())
    }
}
