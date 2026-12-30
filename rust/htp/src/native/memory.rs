// SPDX-License-Identifier: BSD-3-Clause

//! HTTP accounting shared by connections, transaction data and range files.
//! These units describe Suricata's configured HTTP budget. They do not
//! include libhtp's own parser allocations or allocator bookkeeping.
use super::Session;
use std::sync::{Arc, Mutex, atomic::{AtomicUsize, Ordering}};

const STATE: usize = if cfg!(target_pointer_width = "64") { 104 } else { 76 };
const TX: usize = if cfg!(target_pointer_width = "64") { 232 } else { 164 };
const STREAM: usize = if cfg!(target_pointer_width = "64") { 48 } else { 36 };
const CHUNK: usize = if cfg!(target_pointer_width = "64") { 24 } else { 20 };
const PAGE: usize = 2048;

#[derive(Default)]
struct Accounting {
    limit: AtomicUsize,
    used: AtomicUsize,
    refusals: AtomicUsize,
}

/// The budget follows the capture across worker threads and reloads.
#[derive(Clone, Default)]
pub struct Budget(Arc<Accounting>);

impl Budget {
    /// A zero limit disables admission checks while retaining statistics.
    pub fn new(limit: usize) -> Self {
        Self(Arc::new(Accounting { limit: AtomicUsize::new(limit), ..Accounting::default() }))
    }

    /// Return the live charge, configured ceiling and allocation failures.
    pub fn stats(&self) -> (usize, usize, usize) {
        (self.0.used.load(Ordering::Relaxed), self.0.limit.load(Ordering::Relaxed),
            self.0.refusals.load(Ordering::Relaxed))
    }

    /// The single control writer can lower the cap only above live usage.
    pub fn set_limit(&self, value: usize) -> Result<(), usize> {
        let used = self.0.used.load(Ordering::Relaxed);
        if value != 0 && used >= value { return Err(used) }
        let old = self.0.limit.swap(value, Ordering::SeqCst);
        let used = self.0.used.load(Ordering::SeqCst);
        if value != 0 && used >= value {
            self.0.limit.store(old, Ordering::SeqCst);
            return Err(used)
        }
        Ok(())
    }

    fn reserve(&self, bytes: usize) -> Option<Charge> {
        let mut charge = Charge { budget: self.clone(), bytes: 0 };
        charge.add(bytes).then_some(charge)
    }

    /// Start accounting before any bytes reach the parser.
    pub fn attach(&self, session: &mut Session, limits: [usize; 2]) -> bool {
        let Some(charge) = self.reserve(STATE) else { return false };
        session.0.transactions.memory = Some(Connection { charge, limits, refused: false, response: None });
        true
    }

    /// A range container owns one file stream, even for a missing prefix.
    pub fn range(&self) -> Option<Range> {
        Some(Range(Arc::new(Mutex::new(self.reserve(STREAM + PAGE)?))))
    }
}

struct Charge {
    budget: Budget,
    bytes: usize,
}

impl Charge {
    // In-order streams grow by the larger of the required page count
    // and the current allocation (up to one extra MiB). Under pressure
    // the allocator retries with only the pages needed by this write.
    fn stream(&mut self, old: usize, len: usize, initial: usize) -> Option<usize> {
        let required = capacity(len).max(old);
        let mut target = required;
        if required > old {
            let size = old.saturating_sub(STREAM);
            let grown = size.saturating_add(size.min(1024 * 1024)).min(1 << 30);
            target = target.max(STREAM.saturating_add(grown.max(initial)));
        }
        let extra = target - old;
        if extra == 0 || self.add(extra) {
            Some(target)
        } else if target > required && self.add(required - old) {
            Some(required)
        } else {
            None
        }
    }

    fn release(&mut self, n: usize) {
        self.bytes -= n;
        self.budget.0.used.fetch_sub(n, Ordering::Relaxed);
    }

    fn add(&mut self, n: usize) -> bool {
        let shared = &self.budget.0;
        let limit = shared.limit.load(Ordering::Relaxed);
        let mut used = shared.used.load(Ordering::Relaxed);
        loop {
            if n > usize::MAX - used || (limit != 0 && used + n > limit) {
                shared.refusals.fetch_add(1, Ordering::Relaxed);
                return false
            }
            match shared.used.compare_exchange_weak(used, used + n, Ordering::SeqCst, Ordering::Relaxed) {
                Ok(_) => {
                    let limit = shared.limit.load(Ordering::SeqCst);
                    if limit != 0 && used + n > limit {
                        shared.used.fetch_sub(n, Ordering::Relaxed);
                        shared.refusals.fetch_add(1, Ordering::Relaxed);
                        return false
                    }
                    break
                }
                Err(next) => used = next,
            }
        }
        self.bytes += n;
        true
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        self.budget.0.used.fetch_sub(self.bytes, Ordering::Relaxed);
    }
}

fn capacity(len: usize) -> usize {
    STREAM.saturating_add(len.max(1).div_ceil(PAGE).saturating_mul(PAGE))
}

/// Reservation released with the last consumer of a reassembled file.
#[derive(Clone)]
pub struct Range(Arc<Mutex<Charge>>);

impl Range {
    /// Grow only for contiguous bytes actually appended.
    pub fn grow(&self, len: usize, initial: usize) -> bool {
        let mut charge = self.0.lock().unwrap();
        let old = charge.bytes;
        charge.stream(old, len, initial).is_some()
    }

    /// An active response owns a reference until it closes its range.
    pub fn active(&self) -> bool {
        Arc::strong_count(&self.0) > 1
    }
}

/// Reservation shared by the HTTP file table and the live body parser.
/// Delayed blocks grow the contiguous buffer only when the gap closes.
pub struct RangeWriter {
    stream: Option<Range>,
    offset: Option<usize>,
    pub(super) accepted: usize,
    failed: bool,
}

impl RangeWriter {
    /// An offset is present only when the block touches the prefix.
    pub fn new(stream: Option<Range>, offset: Option<usize>) -> Self {
        Self { stream, offset, accepted: 0, failed: false }
    }

    fn append(&mut self, len: usize, initial: usize) -> bool {
        if self.failed { return false }
        let end = self.accepted.saturating_add(len);
        if let (Some(stream), Some(start)) = (&self.stream, self.offset) {
            if !stream.grow(start.saturating_add(end), initial) {
                self.failed = true;
                return false
            }
        }
        self.accepted = end;
        true
    }
}

impl Session {
    /// File inspection has its own cursor. HTTP alert metadata uses
    /// the response bytes still held by the parser at the last callback.
    pub fn response_window(&mut self, minimum: usize, overlap: usize) {
        if let Some(memory) = &mut self.0.transactions.memory {
            memory.response = Some(BodyWindow::new(minimum, overlap));
        }
    }

    /// MIME processing enables request body pruning. A rule that reads
    /// the request buffer advances its inspection cursor. Even without
    /// such a rule, the parser limits how much uninspected data it keeps.
    pub fn multipart_progress(&mut self, id: usize, minimum: usize, overlap: usize, inspected: bool) {
        if let Some(memory) = self.0.tx_mut(id).and_then(|tx| tx.memory.as_mut()) {
            let window = memory.windows[0].get_or_insert_with(|| BodyWindow::new(minimum, overlap));
            if inspected { window.cursor = memory.inspected[0]; }
        }
    }

    /// Protocol detection survives a refused transaction allocation.
    pub fn transaction_refused(&self) -> bool {
        self.0.transactions.memory.as_ref().is_some_and(|m| m.refused)
    }
}

#[derive(Clone, Copy)]
struct BodyWindow {
    width: usize,
    overlap: usize,
    cursor: usize,
    start: usize,
}

impl BodyWindow {
    fn new(minimum: usize, overlap: usize) -> Self {
        Self { width: minimum.max(overlap), overlap, cursor: 0, start: 0 }
    }

    // HTP prunes before appending the next decoded chunk. Advancing
    // the inspection cursor alone leaves the current alert intact.
    fn prune(&mut self, end: usize) {
        if end.saturating_sub(self.cursor) > self.width.saturating_mul(3) {
            self.cursor = end.saturating_sub(self.width);
        }
        if self.cursor > self.width { self.start = self.cursor - self.overlap; }
    }
}

pub(crate) struct Connection {
    response: Option<BodyWindow>,
    refused: bool,
    charge: Charge,
    limits: [usize; 2],
}

impl Connection {
    pub(crate) fn transaction(&mut self) -> Option<Box<Transfer>> {
        let Some(charge) = self.charge.budget.reserve(TX) else {
            self.refused = true;
            return None
        };
        Some(Box::new(Transfer {
            charge, limits: self.limits, windows: [None, self.response], body: [0; 2], inspected: [0; 2],
            files: Default::default(), range: None, range_refused: false,
            response_file_gaps: 0, headers_lost: [false; 2],
        }))
    }
}

#[derive(Default)]
pub(super) struct File {
    allocated: usize,
    pub(super) start: usize,
    pub(super) size: usize,
    pub(super) lost: bool,
    pub(super) error: bool,
    pub(super) open_failed: bool,
}

impl File {
    fn append(&mut self, charge: &mut Charge, len: usize) -> bool {
        if self.lost || self.error || (self.allocated == 0 && self.size > 0) { return false }
        let opening = self.allocated == 0;
        if opening {
            if !charge.add(STREAM + PAGE) {
                self.lost = true;
                self.open_failed = true;
                return false
            }
            self.allocated = STREAM + PAGE;
        }
        // FileAppendData counts this write before growing the buffer.
        self.size = self.size.saturating_add(len);
        if let Some(size) = charge.stream(self.allocated, self.size, 0) {
            self.allocated = size;
            true
        } else {
            self.error = true;
            self.open_failed = opening;
            false
        }
    }

    pub(super) fn reported(&self) -> bool {
        self.error && self.allocated == 0
    }
}

pub(crate) struct Transfer {
    windows: [Option<BodyWindow>; 2],
    charge: Charge,
    limits: [usize; 2],
    body: [usize; 2],
    pub(super) inspected: [usize; 2],
    pub(super) files: [File; 2],
    pub(super) range: Option<Box<RangeWriter>>,
    pub(super) range_refused: bool,
    pub(super) response_file_gaps: u64,
    pub(super) headers_lost: [bool; 2],
}

impl Transfer {
    pub(super) fn alert_start(&self, response: bool) -> usize {
        self.windows[usize::from(response)].map_or(0, |w| w.start)
    }

    pub(super) fn select_depth(&mut self, dir: usize, depth: usize) {
        // Already admitted chunks remain available when selection
        // happens after a large decompression callback.
        self.limits[dir] = if depth == 0 { usize::MAX } else { depth.max(self.inspected[dir]) };
    }

    pub(super) fn depth(&self, dir: usize) -> usize { self.limits[dir] }

    // The file callback clips each gap to the current remaining
    // depth. A gap does not consume the captured body budget.
    pub(crate) fn response_gap(&mut self, captured: u64, missing: u64) {
        let left = (self.limits[1] as u64).saturating_sub(captured);
        self.response_file_gaps = self.response_file_gaps.saturating_add(missing.min(left));
    }

    pub(super) fn headers(&mut self, dir: usize, len: usize) {
        if len != 0 && !self.charge.add(len) { self.headers_lost[dir] = true; }
    }

    // Return the length admitted to at least one consumer. Hitting
    // configured depth is a successful short write, not an allocation
    // failure. The captured prefix uses the same decision as accounting.
    pub(super) fn body(&mut self, dir: usize, offset: usize, len: usize, open_file: bool) -> Option<usize> {
        let limit = self.limits[dir];
        // Only bytes accepted for body inspection consume its depth.
        // A file can still accept the same write after a chunk refusal.
        let start = self.inspected[dir];
        if dir == 0 || open_file {
            if let Some(window) = &mut self.windows[dir] { window.prune(start); }
        }
        let len = len.min(limit.saturating_sub(start));
        if len == 0 { return Some(0) }
        let end = start.saturating_add(len);
        let inspect = self.append_body(dir, end);
        if inspect { self.inspected[dir] = end; }
        // Body inspection can be active without a file handler.
        if !open_file { return inspect.then_some(len) }
        // Subsequent callbacks write the range before the individual
        // response file. They compete for the same HTTP budget.
        let ranged = dir == 1 && self.range.as_mut().is_some_and(|w| w.append(len, 0));
        let file = &mut self.files[dir];
        // The upload handler retries the open on a later chunk. The
        // response handler only attempts to open its file once.
        if dir == 0 && file.open_failed && (file.lost || file.reported()) {
            *file = File { start: offset, ..File::default() };
        }
        // FileAppendData counts the chunk before checking the file
        // state. A response can receive more data after a failed write
        // and before its next inspection releases the stream.
        if dir == 1 && file.error && !file.reported() {
            file.size = file.size.saturating_add(len);
        }
        (file.append(&mut self.charge, len) || inspect || ranged).then_some(len)
    }

    pub(super) fn start_range(&mut self, mut writer: RangeWriter) {
        // At open the individual file has already taken the first chunk.
        writer.append(self.files[1].size, self.response_capacity());
        self.range = Some(Box::new(writer));
    }

    fn append_body(&mut self, dir: usize, end: usize) -> bool {
        if self.body[dir] == 0 {
            if !self.charge.add(STREAM + PAGE) { return false }
            self.body[dir] = STREAM + PAGE;
        }
        // A refused chunk does not try to grow the buffer. A refused
        // growth gives back only the chunk, retaining the old stream.
        if !self.charge.add(CHUNK) { return false }
        if let Some(size) = self.charge.stream(self.body[dir], end, 0) {
            self.body[dir] = size;
            true
        } else {
            self.charge.release(CHUNK);
            false
        }
    }

    pub(super) fn release_file(&mut self, dir: usize) {
        let bytes = std::mem::take(&mut self.files[dir].allocated);
        if bytes != 0 { self.charge.release(bytes); }
    }

    pub(super) fn response_capacity(&self) -> usize {
        self.files[1].allocated.saturating_sub(STREAM)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admission_and_cleanup_are_shared_between_connections() {
        let cap = STATE * 2 + TX;
        let budget = Budget::new(cap);
        let open = || Session::new("127.0.0.1:12345".parse().unwrap(), "127.0.0.1:80".parse().unwrap());
        let (mut first, mut second) = (open(), open());
        assert!(budget.attach(&mut first, [1024; 2]));
        assert!(budget.attach(&mut second, [1024; 2]));
        first.feed(false, b"GET / HTTP/1.0\r\n");
        assert_eq!(budget.stats(), (cap, cap, 0));
        second.feed(false, b"GET / HTTP/1.0\r\n");
        assert!(second.transaction_refused());
        assert_eq!(second.count(), 0);
        drop(first);
        assert_eq!(budget.stats().0, STATE);
        drop(second);
        assert_eq!(budget.stats().0, 0);
    }

    #[test]
    fn response_metadata_slides_before_the_next_callback() {
        let budget = Budget::new(0);
        let mut session = Session::new("127.0.0.1:12345".parse().unwrap(), "127.0.0.1:80".parse().unwrap());
        assert!(budget.attach(&mut session, [PAGE; 2]));
        session.response_window(4, 2);
        session.feed_stream(false, b"GET /a HTTP/1.0\r\n\r\n");
        session.feed_stream(true, b"HTTP/1.0 200 OK\r\nContent-Length: 16\r\n\r\nabcdefghijkl");
        session.feed_stream(true, b"m");
        assert_eq!(session.get(0).unwrap().alert_body(true, PAGE), b"abcdefghijklm");
        session.feed_stream(true, b"nop");
        let tx = session.get(0).unwrap();
        assert_eq!(tx.alert_body(true, PAGE), b"hijklmnop");
        assert_eq!(tx.file_data(true).unwrap(), b"abcdefghijklmnop");
    }

    #[test]
    fn multipart_inspection_affects_only_later_alerts() {
        for inspected in [false, true] {
            let budget = Budget::new(0);
            let mut session = Session::new("127.0.0.1:12345".parse().unwrap(), "127.0.0.1:80".parse().unwrap());
            assert!(budget.attach(&mut session, [PAGE; 2]));
            session.feed_stream(false, b"POST /a HTTP/1.1\r\nHost: local\r\nContent-Length: 16\r\n\r\nabcdefghijklm");
            session.multipart_progress(0, 4, 2, inspected);
            assert_eq!(session.get(0).unwrap().alert_body(false, PAGE), b"abcdefghijklm");
            session.feed_stream(false, b"nop");
            let tx = session.get(0).unwrap();
            let expected: &[u8] = if inspected { b"lmnop" } else { b"hijklmnop" };
            assert_eq!(tx.alert_body(false, PAGE), expected);
            assert_eq!(tx.file_data(false).unwrap(), b"abcdefghijklmnop");
        }
    }

    #[test]
    fn selected_depth_is_local_to_the_decoded_transaction_side() {
        let budget = Budget::new(0);
        let mut session = Session::new("127.0.0.1:12345".parse().unwrap(), "127.0.0.1:80".parse().unwrap());
        assert!(budget.attach(&mut session, [4; 2]));
        session.feed_stream(false, b"PUT /a HTTP/1.1\r\nHost: local\r\nContent-Length: 11\r\n\r\nabc");
        session.select_file(0, false, 4, 8);
        session.feed_stream(false, b"defghi");
        let tx = session.get(0).unwrap();
        assert_eq!(tx.alert_body(false, 4), b"abcdefgh");
        assert!(!tx.past_body_limit(false, 8));
        session.feed_stream(false, b"jk");
        session.feed_stream(true, b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nreply");
        let tx = session.get(0).unwrap();
        assert!(tx.past_body_limit(false, 8));
        assert_eq!(tx.file_data(false).unwrap(), b"abcdefgh");
        assert_eq!(tx.request_length(), 11);
        assert_eq!(tx.alert_body(true, 4), b"repl");
        session.feed_stream(false, b"PUT /b HTTP/1.1\r\nHost: local\r\nContent-Length: 7\r\n\r\nexample");
        assert_eq!(session.get(1).unwrap().alert_body(false, 4), b"exam");
    }

    #[test]
    fn charge_post_gap_chunks_without_extending_inspection() {
        let budget = Budget::new(0);
        let mut session = Session::new("127.0.0.1:12345".parse().unwrap(), "127.0.0.1:80".parse().unwrap());
        assert!(budget.attach(&mut session, [PAGE; 2]));
        session.feed_stream(false, b"GET /file HTTP/1.0\r\n\r\n");
        session.feed_stream(true, b"HTTP/1.0 200 OK\r\nContent-Length: 12\r\n\r\nab");
        session.gap(true, 4);
        let before = budget.stats().0;
        session.feed_stream(true, b"gh");
        assert_eq!(budget.stats().0, before + CHUNK);
        let tx = session.get(0).unwrap();
        assert_eq!(tx.inspection_body(true, PAGE), b"ab");
        assert_eq!(tx.response_gap_bytes(), 4);
        drop(session);
        assert_eq!(budget.stats().0, 0);
    }

    #[test]
    fn response_inspection_requires_an_open_file() {
        let budget = Budget::new(0);
        let mut session = Session::new("127.0.0.1:12345".parse().unwrap(), "127.0.0.1:80".parse().unwrap());
        assert!(budget.attach(&mut session, [PAGE; 2]));
        session.feed(false, b"GET /file HTTP/1.0\r\n\r\n");
        session.feed(true, b"HTTP/1.0 200 OK\r\nContent-Length: 8\r\n\r\n");
        let cap = budget.stats().0 + STREAM + PAGE + CHUNK;
        budget.set_limit(cap).unwrap();
        session.feed(true, b"data");
        let tx = session.get(0).unwrap();
        assert_eq!(tx.inspection_body(true, PAGE), b"data");
        assert!(!tx.file_available(true));
        assert_eq!(tx.response_file_body(PAGE), None);
        assert_eq!(tx.with_response_file(b"whole").response_file_body(3), Some(b"who".as_slice()));
        assert_eq!(budget.stats(), (cap, cap, 1));
    }

    #[test]
    fn file_open_and_append_failures_have_different_lifetimes() {
        let budget = Budget::new(0);
        let mut session = Session::new("127.0.0.1:12345".parse().unwrap(), "127.0.0.1:80".parse().unwrap());
        assert!(budget.attach(&mut session, [4 * PAGE; 2]));
        session.feed(false, b"GET /file HTTP/1.0\r\n\r\n");
        session.feed(true, b"HTTP/1.0 200 OK\r\nContent-Length: 7000\r\n\r\n");
        let base = budget.stats().0;
        let stream = STREAM + PAGE;
        let cap = base + 2 * (stream + CHUNK) + PAGE;
        budget.set_limit(cap).unwrap();
        session.feed(true, &vec![1; PAGE]);
        session.feed(true, &[2]);
        let tx = session.get(0).unwrap();
        assert!(tx.file_available(true) && tx.file_error(true));
        assert_eq!(tx.file_length(true), (PAGE + 1) as u64);
        assert_eq!(tx.file_data(true), None);
        assert_eq!(budget.stats(), (cap, cap, 1));
        session.release_file(0, true);
        session.release_file(0, true);
        assert_eq!(budget.stats().0, cap - stream);
        session.feed(true, &[3]);
        assert_eq!(session.get(0).unwrap().file_length(true), (PAGE + 1) as u64);
        drop(session);
        assert_eq!(budget.stats().0, 0);
    }

    #[test]
    fn failed_response_counts_writes_until_release() {
        let budget = Budget::new(0);
        let mut session = Session::new("127.0.0.1:12345".parse().unwrap(), "127.0.0.1:80".parse().unwrap());
        assert!(budget.attach(&mut session, [4 * PAGE; 2]));
        session.feed(false, b"GET /file HTTP/1.0\r\n\r\n");
        session.feed(true, b"HTTP/1.0 200 OK\r\nContent-Length: 7000\r\n\r\n");
        let cap = budget.stats().0 + 2 * (STREAM + PAGE) + CHUNK + PAGE;
        budget.set_limit(cap).unwrap();
        session.feed(true, &vec![0; PAGE + 1]);
        assert!(session.get(0).unwrap().file_open_failed(true));
        session.feed(true, b"more");
        assert_eq!(session.get(0).unwrap().file_length(true), (PAGE + 5) as u64);
        session.release_file(0, true);
        session.feed(true, b"tail");
        assert_eq!(session.get(0).unwrap().file_length(true), (PAGE + 5) as u64);
    }

    #[test]
    fn retried_put_starts_at_the_next_chunk() {
        let budget = Budget::new(0);
        let mut session = Session::new("127.0.0.1:12345".parse().unwrap(), "127.0.0.1:80".parse().unwrap());
        assert!(budget.attach(&mut session, [4 * PAGE; 2]));
        session.feed(false, b"PUT /file HTTP/1.1\r\nHost: sample.local\r\nContent-Length: 4100\r\n\r\n");
        let base = budget.stats().0;
        budget.set_limit(base + 2 * STREAM + 3 * PAGE + CHUNK).unwrap();
        session.feed(false, &vec![1; 2 * PAGE]);
        let tx = session.get(0).unwrap();
        assert!(tx.file_open_failed(false) && tx.file_error(false));
        assert_eq!(tx.file_length(false), 4096);
        session.release_file(0, false);
        assert!(session.get(0).unwrap().upload_reported());
        budget.set_limit(0).unwrap();
        session.feed(false, b"tail");
        let tx = session.get(0).unwrap();
        assert_eq!(tx.request_length(), 4100);
        assert!(tx.file_complete(false) && !tx.file_open_failed(false));
        assert_eq!(tx.file_length(false), 4);
        assert_eq!(tx.file_data(false), Some(b"tail".as_slice()));
        drop(session);
        assert_eq!(budget.stats().0, 0);
    }

    #[test]
    fn dense_stream_growth_and_exact_page_fallback() {
        for (cap, pages, refusals) in [(0, 4, 0), (STREAM + 3 * PAGE, 3, 1)] {
            let budget = Budget::new(cap);
            let file = budget.range().unwrap();
            assert!(file.grow(2 * PAGE, 0));
            assert!(file.grow(2 * PAGE + 1, 0));
            assert_eq!(budget.stats(), (STREAM + pages * PAGE, cap, refusals));
            assert!(file.grow(PAGE, 0));
            assert_eq!(budget.stats().0, STREAM + pages * PAGE);
            drop(file);
            assert_eq!(budget.stats().0, 0);
        }
    }

    #[test]
    fn shared_stream_budget_lives_until_drop() {
        let budget = Budget::new(STREAM + 2 * PAGE);
        let file = budget.range().unwrap();
        assert!(budget.clone().range().is_none());
        assert!(file.grow(PAGE, 0));
        assert!(file.grow(PAGE + 1, 0));
        assert!(!file.grow(2 * PAGE + 1, 0));
        assert_eq!(budget.stats(), (STREAM + 2 * PAGE, STREAM + 2 * PAGE, 3));
        drop(file);
        assert_eq!(budget.stats().0, 0);
    }
}
