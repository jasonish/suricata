//! Operation counts and monotonic elapsed times for PCAP logging.
//! Each tick is one nanosecond. Normal mode measures the shared writer lock.
use anyhow::{ensure, Result};
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

// Unlock timing is recorded outside the file mutex. Only the coordinator
// samples these counters, after all logging workers have stopped.
#[derive(Default)]
pub(super) struct Locks {
    pub lock: AtomicTimer,
    pub unlock: AtomicTimer,
}

#[derive(Default)]
pub(super) struct AtomicTimer {
    count: AtomicU64,
    ticks: AtomicU64,
}

impl AtomicTimer {
    pub(super) fn add(&self, start: Instant) {
        self.ticks.fetch_add(start.elapsed().as_nanos() as u64, Ordering::Relaxed);
        self.count.fetch_add(1, Ordering::Relaxed);
    }

    fn sample(&self) -> Timer {
        Timer { count: self.count.load(Ordering::Relaxed), ticks: self.ticks.load(Ordering::Relaxed) }
    }
}

#[derive(Default)]
pub(super) struct Timer {
    count: u64,
    ticks: u64,
}

impl Timer {
    fn merge(&mut self, part: Self) {
        self.count += part.count;
        self.ticks = self.ticks.saturating_add(part.ticks);
    }

    pub(super) fn add(&mut self, start: Option<Instant>) {
        self.count += 1;
        self.ticks = self.ticks.saturating_add(start.unwrap().elapsed().as_nanos() as u64);
    }
}

#[derive(Default)]
pub(super) struct Profile {
    output: Option<std::fs::File>,
    pub open: Timer,
    pub close: Timer,
    pub write: Timer,
    pub rotate: Timer,
    pub handles: Timer,
    pub bytes: u64,
}

fn number(n: u64, bytes: bool) -> String {
    let base = if bytes { 1024u64 } else { 1000 };
    let names = if bytes { ["KiB", "MiB", "GiB"] } else { ["k", "m", "b"] };
    for i in (1..=3).rev() {
        if n >= base.pow(i) {
            return format!("{:.1}{}", n as f64 / 1000u64.pow(i) as f64, names[i as usize - 1])
        }
    }
    n.to_string()
}

impl Profile {
    pub(super) fn open(dir: &Path, config: &BTreeMap<String, String>,
                       input: Option<&same_file::Handle>) -> Result<Option<Self>> {
        let get = |name| config.get(&format!("profiling.pcap-log.{name}")).map(String::as_str);
        if !matches!(get("enabled"), Some("yes" | "true" | "1")) { return Ok(None) }
        crate::logging::write(config, "Info: log-pcap: pcap-log profiling enabled")?;
        let mut profile = Self::default();
        if let Some(name) = get("filename") {
            let file = std::fs::OpenOptions::new().create(true).append(true).open(dir.join(name))?;
            if let Some(handle) = input {
                ensure!(*handle != same_file::Handle::from_file(file.try_clone()?)?, "PCAP profile would overwrite input");
            }
            let mode = if get("append").and_then(crate::config::boolean) == Some(false) {
                file.set_len(0)?;
                "w"
            } else { "a" };
            crate::logging::write(config, &format!("Info: log-pcap: pcap-log profiling output goes to {} (mode {mode})",
                crate::input_files::name(&dir.join(name))))?;
            profile.output = Some(file);
        }
        Ok(Some(profile))
    }

    pub(super) fn merge(&mut self, part: Self) {
        self.open.merge(part.open);
        self.close.merge(part.close);
        self.write.merge(part.write);
        self.rotate.merge(part.rotate);
        self.handles.merge(part.handles);
        self.bytes += part.bytes;
    }

    pub(super) fn report(mut self, timing: Option<&Locks>) -> io::Result<()> {
        let mut stdout = io::stdout().lock();
        let out: &mut dyn Write = match self.output.as_mut() { Some(file) => file, None => &mut stdout };
        writeln!(out, "\n\nOperation                    Cnt        Avg ticks  Total ticks")?;
        writeln!(out, "---------------------------- ---------- ---------- -----------")?;
        let lock = timing.map(|t| t.lock.sample()).unwrap_or_default();
        let unlock = timing.map(|t| t.unlock.sample()).unwrap_or_default();
        let mut total = 0u64;
        for (name, timer) in [("open", &self.open), ("close", &self.close), ("write", &self.write),
                ("rotate (incl open/close)", &self.rotate), ("handles", &self.handles),
                ("lock", &lock), ("unlock", &unlock)] {
            total = total.saturating_add(timer.ticks);
            let avg = timer.ticks.checked_div(timer.count).map_or_else(|| "n/a".into(), |n| number(n, false));
            writeln!(out, "{name:<28} {:<10} {avg:<10} {:<10}", number(timer.count, false), number(timer.ticks, false))?;
        }
        let avg = self.bytes.checked_div(self.write.count).unwrap_or_default();
        writeln!(out, "\nOverall: {} bytes written, average {avg} bytes per write.", self.bytes)?;
        writeln!(out, "         PCAP data structure overhead: {} per write.", std::mem::size_of::<pcap::PacketHeader>())?;
        writeln!(out, "         Size written: {}", number(self.bytes, true))?;
        for (name, unit) in [("MiB", 1 << 20), ("GiB", 1 << 30)] {
            let ticks = total.checked_div(self.bytes / unit).map_or_else(|| "n/a".into(), |n| number(n, false));
            writeln!(out, "         Ticks per {name}: {ticks}")?;
        }
        out.flush()
    }
}
