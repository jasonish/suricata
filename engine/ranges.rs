//! Reassemble complete HTTP byte ranges across requests to one origin.
use std::{collections::BTreeMap, net::IpAddr};
use std::sync::{Arc, Mutex, atomic::{AtomicUsize, Ordering}};

use suricata_htp::native::memory::{Budget, Range, RangeWriter};

// Bound native bookkeeping as well as payload. The reference table cap
// charges the full span for each block delayed by a gap.
const MIN_RETAINED: usize = 8 * 1024 * 1024;
const BLOCK: usize = 2 * size_of::<(usize, Delayed)>();

#[derive(Clone, PartialOrd, Ord, PartialEq, Eq)]
struct Key(Option<u32>, IpAddr, u16, Vec<u8>, Vec<u8>);

pub(crate) enum Source {
    // The decoded entity can be longer than the prefix admitted
    // by the response body limit. Validate the range against both.
    Http1 { length: u64, capacity: usize },
    Http2,
}

struct Delayed {
    reserved: usize,
    bytes: Vec<u8>,
}

// A declared object size is not a request to allocate that many bytes.
// Keep a contiguous prefix and the received blocks after the first hole.
struct Object {
    size: usize,
    // Both parsers use the byte-range table. Only HTTP/1 opens
    // its file with the libhtp streaming buffer allocator.
    stream: Option<Range>,
    prefix: Vec<u8>,
    later: BTreeMap<usize, Delayed>,
    buffered: usize,
    expires: i64,
}

impl Object {
    fn retained(&self) -> usize {
        self.prefix.len() + self.buffered + self.later.len() * BLOCK
    }

    fn append(&mut self, first: usize, bytes: &[u8], capacity: usize) -> bool {
        let overlap = (self.prefix.len() - first).min(bytes.len());
        if self.prefix[first..first + overlap] != bytes[..overlap] { return false }
        if let Some(stream) = &self.stream {
            if !stream.grow(first + bytes.len(), capacity) { return false }
        }
        self.prefix.extend_from_slice(&bytes[overlap..]);
        true
    }

    fn insert(&mut self, first: usize, span: usize, bytes: &[u8], capacity: usize, available: u64) -> bool {
        if first > self.prefix.len() {
            // Reserve the advertised span, but only append the bytes
            // the file handler received when the preceding hole closes.
            if let Some(old) = self.later.get_mut(&first) {
                let overlap = old.bytes.len().min(bytes.len());
                if bytes[..overlap] != old.bytes[..overlap] { return false }
                let growth = span.saturating_sub(old.reserved);
                if growth as u64 <= available {
                    old.reserved += growth;
                    self.buffered += growth;
                    old.bytes.extend_from_slice(&bytes[overlap..]);
                }
            } else if span as u64 <= available {
                self.buffered += span;
                self.later.insert(first, Delayed { reserved: span, bytes: bytes.to_vec() });
            }
            return true
        }
        // Only an in-order first range inherits the response file's
        // growth. A queued block is appended in a single write.
        let initial = if self.prefix.is_empty() { capacity } else { 0 };
        if !self.append(first, bytes, initial) { return false }
        while self.later.first_key_value().is_some_and(|(&start, _)| start <= self.prefix.len()) {
            let (start, block) = self.later.pop_first().unwrap();
            self.buffered -= block.reserved;
            if !self.append(start, &block.bytes, 0) { return false }
        }
        true
    }
}

mod limits;

#[derive(Default)]
pub(crate) struct Ranges {
    files: BTreeMap<Key, Object>,
    held: Arc<AtomicUsize>,
    limits: limits::Limits,
    budget: Budget,
    retained: usize,
    // The manager checks once per second. Individual deadlines retain
    // the packet clock's microsecond precision, including at a boundary.
    checked: Option<i64>,
    next: Option<i64>,
}

/// One table per capture. Protocol detection, rules, storage and all
/// output loggers observe the same completing transaction.
#[derive(Clone)]
pub(crate) struct Shared {
    table: Arc<Mutex<Ranges>>,
    pub(crate) budget: Budget,
}

impl Default for Shared {
    fn default() -> Self { Self::new(Ranges::default()) }
}

impl Shared {
    fn new(ranges: Ranges) -> Self {
        Self { budget: ranges.budget.clone(), table: Arc::new(Mutex::new(ranges)) }
    }

    pub(crate) fn load(config: &BTreeMap<String, String>) -> anyhow::Result<Self> {
        let mut ranges = Ranges::default();
        if crate::config::transports(config, "http")?[1] == crate::config::ParserMode::Parse {
            if let Some(value) = config.get("app-layer.protocols.http.memcap").filter(|s| !s.is_empty()) {
                let cap = crate::config::size::byte_size(value).map_err(|_|
                    anyhow::anyhow!("app-layer-htp-mem: Error parsing http.memcap from conf file - {value}.  Killing engine"))?;
                ranges.budget = Budget::new(cap);
                crate::logging::write(config, &format!("Info: app-layer-htp-mem: HTTP memcap: {cap}"))?;
            }
            ranges.limits = limits::Limits::load(config)?;
        }
        Ok(Self::new(ranges))
    }

    #[cfg(unix)]
    pub(crate) fn set_limit(&self, value: usize) -> Result<(), usize> {
        let mut table = self.table.lock().unwrap();
        let memory = &mut table.limits.memory;
        if value != 0 && value as u64 <= memory.memuse { return Err(memory.memuse as usize) }
        memory.memcap = value as u64;
        Ok(())
    }

    pub(crate) fn memory(&self) -> crate::stats::Allocation {
        self.table.lock().unwrap().limits.memory
    }

    pub(crate) fn tick(&self, time: chrono::DateTime<chrono::Utc>) {
        self.table.lock().unwrap().tick(time.timestamp_micros());
    }

    // Keep the shared stream alive while HTP is processing this
    // response. Commit the bytes only after verifying the full entity.
    pub fn begin(&self, flow: &crate::flow::Flow, host: &[u8], path: &[u8], range: &[u8]) -> Option<RangeWriter> {
        let (first, last, size) = parse(range)?;
        let origin = (flow.context.tenant_id, flow.dst, flow.ports[1]);
        let mut table = self.table.lock().ok()?;
        let key = table.prepare(true, origin, flow.end.timestamp_micros(),
            (host, path), last - first + 1, size)?;
        let object = table.files.get(&key)?;
        let offset = (first <= object.prefix.len()).then_some(first);
        Some(RangeWriter::new(object.stream.clone(), offset))
    }

    pub fn inspect(&self, source: Source, flow: &crate::flow::Flow, host: Option<&[u8]>,
                   path: Option<&[u8]>, range: &[u8], body: &[u8]) -> Option<Complete> {
        let origin = (flow.context.tenant_id, flow.dst, flow.ports[1]);
        let url = (host?, path?);
        let mut table = self.table.lock().ok()?;
        let object = table.insert(source, origin, flow.end.timestamp_micros(), url, range, body)?;
        let bytes = object.prefix;
        // A completed object is retained through the last consumer. It
        // continues to count against the same budget as partial ranges.
        table.held.fetch_add(bytes.len(), Ordering::Relaxed);
        let data = Arc::new(Body { bytes, _stream: object.stream, used: Arc::clone(&table.held) });
        Some(Complete { data, stored: None, magic_inspected: Default::default() })
    }
}

struct Body {
    _stream: Option<Range>,
    bytes: Vec<u8>,
    used: Arc<AtomicUsize>,
}

impl Drop for Body {
    fn drop(&mut self) { self.used.fetch_sub(self.bytes.len(), Ordering::Relaxed); }
}

// EVE marks an object as stored once filestore has assigned its ID.
// A later write failure increments the error counter but does not undo
// that decision. Only successfully published objects get a sidecar.
#[derive(Clone, Copy)]
pub(crate) struct Stored {
    pub id: u64,
    pub digest: [u8; 32],
    pub written: bool,
}

#[derive(Clone)]
pub(crate) struct Complete {
    data: Arc<Body>,
    pub stored: Option<Stored>,
    pub magic_inspected: std::cell::Cell<bool>,
}

impl std::ops::Deref for Complete {
    type Target = [u8];

    fn deref(&self) -> &[u8] { &self.data.bytes }
}

impl Stored {
    pub fn write(output: &mut impl crate::driver::Sink, counts: &mut crate::driver::Stats,
                 data: &[u8]) -> Option<Self> {
        use sha2::Digest;
        let digest = sha2::Sha256::digest(data).into();
        let reserved = output.reserve_file();
        match output.store_reserved(reserved, &digest, data) {
            Ok(id) => id.map(|id| Self { id, digest, written: true }),
            Err(err) => {
                counts.store_errors += 1;
                eprintln!("Error: file-store: {err}");
                reserved.map(|id| Self { id, digest, written: false })
            }
        }
    }
}

impl Complete {
    pub fn publish(&self, output: &mut impl crate::driver::Sink, counts: &mut crate::driver::Stats,
                   save: bool) -> Self {
        let stored = if save { Stored::write(output, counts, self) } else { None };
        Self { stored, ..self.clone() }
    }
}

mod parser {
    include!("../rust/src/http2/range_parse.rs");
}

/// A wildcard size or unsatisfied range is legal but cannot be assembled.
pub fn invalid(range: &[u8]) -> bool {
    parser::http2_parse_check_content_range(range).is_err()
}

pub fn parse(range: &[u8]) -> Option<(usize, usize, usize)> {
    let (span, size) = std::str::from_utf8(range).ok()?.strip_prefix("bytes ")?.split_once('/')?;
    let (first, last) = span.split_once('-')?;
    let first = first.parse::<usize>().ok()?;
    let last = last.parse::<usize>().ok()?;
    let size = size.parse::<usize>().ok()?;
    (first <= last && last < size).then_some((first, last, size))
}

// HTTP metadata still describes a range covering the entire object.
// The file tracker treats it as a normal file without range offsets.
pub fn partial(range: &[u8]) -> Option<(usize, usize)> {
    let (first, last, size) = parse(range)?;
    (last > 0 && (first != 0 || last != size - 1)).then_some((first, last))
}

impl Ranges {
    fn tick(&mut self, time: i64) {
        let second = time.div_euclid(1_000_000);
        if self.checked.is_some_and(|prev| second <= prev) { return }
        self.checked = Some(second);
        if self.next.is_none_or(|due| time < due) { return }

        self.next = None;
        self.files.retain(|key, obj| {
            if time < obj.expires || obj.stream.as_ref().is_some_and(Range::active) {
                self.next = Some(self.next.unwrap_or(obj.expires).min(obj.expires));
                return true
            }
            self.limits.memory.memuse -= obj.buffered as u64;
            self.retained -= Self::cost(key) + obj.retained();
            false
        });
    }

    fn prepare(&mut self, http1: bool, origin: (Option<u32>, IpAddr, u16), time: i64,
               (host, path): (&[u8], &[u8]), span: usize, size: usize) -> Option<Key> {
        if span == size || host.len() > 255 || path.len() > 8192 { return None }
        let host = host.strip_suffix(format!(":{}", origin.2).as_bytes()).unwrap_or(host);
        let key = Key(origin.0, origin.1, origin.2, host.to_ascii_lowercase(), path.into());
        let expires = time.saturating_add(self.limits.timeout * 1_000_000);
        if self.files.get(&key).is_some_and(|v| v.size != size) {
            let old = self.files.remove(&key).unwrap();
            self.limits.memory.memuse -= old.buffered as u64;
            self.retained -= Self::cost(&key) + old.retained();
        }
        let cap = match self.limits.memory.memcap {
            0 => usize::MAX,
            n => (n as usize).max(MIN_RETAINED),
        };
        let occupied = self.retained.saturating_add(self.held.load(Ordering::Relaxed));
        let available = cap.saturating_sub(occupied);
        let new = !self.files.contains_key(&key);
        let cost = Self::cost(&key);
        if span.saturating_add(BLOCK) > available.saturating_sub(if new { cost } else { 0 }) {
            return None
        }
        if new {
            if !self.limits.slot(self.files.len()) { return None }
            let stream = if http1 { Some(self.budget.range()?) } else { None };
            self.files.insert(key.clone(), Object {
                size, stream, prefix: Vec::new(), later: BTreeMap::new(), buffered: 0, expires,
            });
            self.retained += cost;
        }
        self.next = Some(self.next.unwrap_or(expires).min(expires));
        self.files.get_mut(&key).unwrap().expires = expires;
        Some(key)
    }

    fn insert(&mut self, source: Source, origin: (Option<u32>, IpAddr, u16), time: i64,
              (host, path): (&[u8], &[u8]), range: &[u8], body: &[u8]) -> Option<Object> {
        let (first, last, size) = parse(range)?;
        let span = last - first + 1;
        let (length, capacity) = match source {
            Source::Http1 { length, capacity } => (length, capacity),
            Source::Http2 => (body.len() as u64, 0),
        };
        if span as u64 != length || body.is_empty() || body.len() > span { return None }
        let http1 = matches!(source, Source::Http1 { .. });
        let key = self.prepare(http1, origin, time, (host, path), span, size)?;
        let obj = self.files.get_mut(&key).unwrap();
        self.retained -= obj.retained();
        let before = obj.buffered;
        let ok = obj.insert(first, span, body, capacity, self.limits.free());
        self.limits.memory.memuse -= before as u64;
        if !ok || obj.prefix.len() == size {
            // Never combine conflicting versions of an object.
            self.retained -= Self::cost(&key);
            return self.files.remove(&key).filter(|_| ok)
        }
        self.retained += obj.retained();
        self.limits.memory.memuse += obj.buffered as u64;
        None
    }

    fn cost(key: &Key) -> usize {
        2 * size_of::<(Key, Object)>() + key.3.len() + key.4.len()
    }

    #[cfg(test)]
    fn add(&mut self, origin: (Option<u32>, IpAddr, u16), time: i64, host: &str, path: &str,
           range: &[u8], body: &[u8]) -> Option<Vec<u8>> {
        let micros = time * 1_000_000;
        self.tick(micros);
        let source = Source::Http1 { length: body.len() as u64, capacity: 0 };
        self.insert(source, origin, micros, (host.as_bytes(), path.as_bytes()), range, body)
            .map(|v| v.prefix)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn http1(length: u64) -> Source {
        Source::Http1 { length, capacity: 0 }
    }

    #[test]
    fn file_range_offsets() {
        assert_eq!(partial(b"bytes 0-67/68"), None);
        assert_eq!(partial(b"bytes 0-0/68"), None);
        assert_eq!(partial(b"bytes 0-66/68"), Some((0, 66)));
        assert_eq!(partial(b"bytes 67-67/68"), Some((67, 67)));
    }

    #[test]
    fn range_file_keeps_the_budget_of_the_opening_parser() {
        let mut ranges = Ranges { budget: Budget::new(1), ..Ranges::default() };
        let origin = (None, "127.0.0.1".parse().unwrap(), 80);
        let base = ranges.limits.memory.memuse;
        let url = (b"a".as_slice(), b"/".as_slice());
        assert!(ranges.insert(Source::Http2, origin, 1, url, b"bytes 2-3/4", b"cd").is_none());
        assert_eq!(ranges.limits.memory.memuse, base + 2);
        assert_eq!(ranges.budget.stats(), (0, 1, 0));
        let output = ranges.insert(http1(2), origin, 2, url, b"bytes 0-1/4", b"ab").unwrap();
        assert_eq!(output.prefix, b"abcd");
        assert_eq!(ranges.limits.memory.memuse, base);
        assert_eq!(ranges.budget.stats(), (0, 1, 0));
        assert!(ranges.insert(http1(2), origin, 3, url, b"bytes 0-1/4", b"ab").is_none());
        assert_eq!(ranges.budget.stats(), (0, 1, 1));
    }

    #[test]
    fn live_body_pins_the_range_stream_until_the_next_idle_check() {
        let mut ranges = Ranges::default();
        ranges.limits.timeout = 1;
        let origin = (None, "127.0.0.1".parse().unwrap(), 80);
        let key = ranges.prepare(true, origin, 0, (b"a", b"/"), 2, 4).unwrap();
        let writer = RangeWriter::new(ranges.files[&key].stream.clone(), Some(0));
        ranges.tick(1_000_000);
        assert!(ranges.files.contains_key(&key));
        assert!(ranges.budget.stats().0 > 0);
        drop(writer);
        ranges.tick(2_000_000);
        assert!(ranges.files.is_empty());
        assert_eq!(ranges.budget.stats().0, 0);
        assert_eq!(ranges.retained, 0);
    }

    #[test]
    fn idle_clock_expires_incomplete_ranges_and_keeps_refreshed_files() {
        let mut ranges = Ranges::default();
        ranges.limits.timeout = 4;
        let origin = (None, "127.0.0.1".parse().unwrap(), 80);
        let base = ranges.limits.memory.memuse;
        for name in [b"/a", b"/b", b"/c"] {
            ranges.insert(http1(2), origin, 1_000_010, (b"a", name), b"bytes 2-3/4", b"cd");
        }
        ranges.insert(http1(1), origin, 2_000_000, (b"a", b"/b"), b"bytes 1-1/4", b"b");
        ranges.insert(http1(1), origin, 3_000_000, (b"a", b"/c"), b"bytes 1-1/4", b"b");
        ranges.tick(5_000_009);
        assert_eq!(ranges.files.len(), 3);
        ranges.tick(6_000_000);
        assert_eq!(ranges.files.len(), 1);
        assert_eq!(ranges.limits.memory.memuse, base + 3);
        assert_eq!(ranges.next, Some(7_000_000));
        ranges.tick(7_000_000);
        assert_eq!(ranges.retained, 0);
        assert_eq!(ranges.limits.memory.memuse, base);
        assert_eq!(ranges.budget.stats().0, 0);
        assert_eq!(ranges.next, None);
    }

    #[test]
    fn clipped_range_reserves_the_span_without_inventing_file_bytes() {
        let mut ranges = Ranges::default();
        let origin = (None, "127.0.0.1".parse().unwrap(), 80);
        let base = ranges.limits.memory.memuse;
        let url = (b"a".as_slice(), b"/".as_slice());
        let half = || http1(4);
        // A short transfer is different from a complete response whose
        // file callback only accepted two bytes.
        assert!(ranges.add(origin, 0, "a", "/", b"bytes 4-7/8", b"ef").is_none());
        assert!(ranges.files.is_empty());
        assert!(ranges.insert(half(), origin, 0, url, b"bytes 4-7/8", b"ef").is_none());
        assert!(ranges.insert(half(), origin, 1, url, b"bytes 0-3/8", b"ab").is_none());
        assert_eq!(ranges.limits.memory.memuse, base + 4);
        assert_eq!(ranges.add(origin, 1, "a", "/", b"bytes 2-3/8", b"cd"), None);
        assert_eq!(ranges.limits.memory.memuse, base);
        assert_eq!(ranges.files.values().next().unwrap().prefix, b"abcdef");
        assert_eq!(ranges.add(origin, 2, "a", "/", b"bytes 6-7/8", b"gh"), Some(b"abcdefgh".to_vec()));
        assert_eq!(ranges.retained, 0);
        assert_eq!(ranges.budget.stats().0, 0);
    }

    #[test]
    fn sparse_blocks_charge_growth_and_release_on_expiry_and_conflict() {
        let mut ranges = Ranges::default();
        let origin = (None, "127.0.0.1".parse().unwrap(), 80);
        let base = ranges.limits.memory.memuse;
        ranges.limits.timeout = 3;
        // A large declared length doesn't allocate the missing prefix.
        let delayed = b"bytes 99999999-99999999/100000000";
        for _ in 0..2 {
            assert!(ranges.add(origin, 1, "a", "/", delayed, b"x").is_none());
            assert_eq!(ranges.limits.memory.memuse, base + 1);
            assert!(ranges.retained < 2048);
        }
        assert!(ranges.add(origin, 5, "a", "/b", b"bytes 1-1/4", b"b").is_none());
        assert_eq!(ranges.files.len(), 1);
        assert!(ranges.add(origin, 6, "a", "/b", b"bytes 1-3/4", b"bcd").is_none());
        assert_eq!(ranges.limits.memory.memuse, base + 3);
        assert!(ranges.add(origin, 7, "a", "/b", b"bytes 0-1/4", b"ax").is_none());
        assert_eq!(ranges.limits.memory.memuse, base);
        assert_eq!(ranges.retained, 0);
        assert_eq!(ranges.budget.stats().0, 0);
    }

    #[test]
    fn preallocated_slots_are_reused_and_delayed_blocks_obey_exact_cap() {
        let mut ranges = Ranges::default();
        let origin = (None, "127.0.0.1".parse().unwrap(), 80);
        let base = ranges.limits.memory.memuse;
        ranges.limits.memory.memcap = base + 2;
        assert_eq!(ranges.add(origin, 0, "a", "/", b"bytes 2-3/4", b"cd"), None);
        assert_eq!(ranges.add(origin, 0, "b", "/", b"bytes 2-3/4", b"34"), None);
        assert_eq!(ranges.limits.free(), 0);
        assert_eq!(ranges.add(origin, 1, "a", "/", b"bytes 0-1/4", b"ab"), Some(b"abcd".to_vec()));
        assert_eq!(ranges.limits.free(), 2);
        assert_eq!(ranges.add(origin, 1, "b", "/", b"bytes 0-1/4", b"12"), None);
        assert_eq!(ranges.add(origin, 1, "b", "/", b"bytes 2-3/4", b"34"), Some(b"1234".to_vec()));
        assert_eq!(ranges.limits.memory.memuse, base);
        assert_eq!(ranges.retained, 0);
    }

    #[test]
    fn out_of_order_overlap_and_expiry() {
        let mut ranges = Ranges::default();
        let origin = (None, "127.0.0.1".parse().unwrap(), 8080);
        assert_eq!(ranges.add(origin, 1, "a", "/", b"bytes 1-2/3", b"bc"), None);
        assert_eq!(ranges.add(origin, 62, "a", "/", b"bytes 0-1/3", b"ab"), None);
        assert_eq!(ranges.add(origin, 63, "a:8080", "/", b"bytes 1-2/3", b"bc"), Some(b"abc".to_vec()));
        assert_eq!(ranges.add(origin, 64, "a", "/", b"bytes 1-2/3", b"bc"), None);
        assert_eq!(ranges.add(origin, 65, "a", "/", b"bytes 0-1/3", b"ax"), None);
        assert_eq!(ranges.add(origin, 66, "a", "/", b"bytes 0-0/3", b"a"), None);
    }
}

#[cfg(test)]
mod legacy;
