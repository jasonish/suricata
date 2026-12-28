// SPDX-License-Identifier: BSD-3-Clause

//! HTTP accounting shared by connections, transaction data and range files.
//! These units describe Suricata's configured HTTP budget. They do not
//! include libhtp's own parser allocations or allocator bookkeeping.
use super::Session;
use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};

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
        session.0.transactions.memory = Some(Connection { charge, limits, refused: false });
        true
    }

    /// A range container owns one file stream, even for a missing prefix.
    pub fn range(&self) -> Option<Range> {
        Some(Range(self.reserve(STREAM + PAGE)?))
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
pub struct Range(Charge);

impl Range {
    /// Grow only for contiguous bytes actually appended.
    pub fn grow(&mut self, len: usize, initial: usize) -> bool {
        self.0.stream(self.0.bytes, len, initial).is_some()
    }
}

impl Session {
    /// Protocol detection survives a refused transaction allocation.
    pub fn transaction_refused(&self) -> bool {
        self.0.transactions.memory.as_ref().is_some_and(|m| m.refused)
    }
}

pub(crate) struct Connection {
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
        Some(Box::new(Transfer { charge, limits: self.limits, body: [0; 2],
            file: [0; 2], failed_at: [0; 2], response_file_gaps: 0, headers_lost: [false; 2], file_lost: [false; 2] }))
    }
}

pub(crate) struct Transfer {
    charge: Charge,
    limits: [usize; 2],
    body: [usize; 2],
    file: [usize; 2],
    pub(super) failed_at: [usize; 2],
    pub(super) response_file_gaps: u64,
    pub(super) headers_lost: [bool; 2],
    pub(super) file_lost: [bool; 2],
}

impl Transfer {
    // The file callback clips each gap to the current remaining
    // depth. A gap does not consume the captured body budget.
    pub(crate) fn response_gap(&mut self, captured: u64, missing: u64) {
        let left = (self.limits[1] as u64).saturating_sub(captured);
        self.response_file_gaps = self.response_file_gaps.saturating_add(missing.min(left));
    }

    pub(super) fn headers(&mut self, dir: usize, len: usize) {
        if len != 0 && !self.charge.add(len) { self.headers_lost[dir] = true; }
    }

    pub(super) fn body(&mut self, dir: usize, start: usize, len: usize, selected: bool) -> bool {
        let limit = if selected { usize::MAX } else { self.limits[dir] };
        let len = len.min(limit.saturating_sub(start));
        if len == 0 { return true }
        let end = start.saturating_add(len);
        // Body inspection and file tracking each request a stream. File
        // tracking can still succeed if the extra body chunk did not fit.
        let inspect = self.append_body(dir, end);
        if !self.file_lost[dir] && self.failed_at[dir] == 0 {
            if self.file[dir] == 0 {
                if !self.charge.add(STREAM + PAGE) {
                    self.file_lost[dir] = true;
                    return inspect
                }
                self.file[dir] = STREAM + PAGE;
            }
            if let Some(size) = self.charge.stream(self.file[dir], end, 0) {
                self.file[dir] = size;
            } else {
                // Opening the stream succeeded. FileAppendData counts
                // this write before trying to grow the buffer.
                self.failed_at[dir] = end;
            }
        }
        inspect || (!self.file_lost[dir] && self.failed_at[dir] == 0)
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

    pub(super) fn release_failed_file(&mut self, dir: usize) {
        if self.failed_at[dir] == 0 { return }
        let bytes = std::mem::take(&mut self.file[dir]);
        if bytes != 0 { self.charge.release(bytes); }
    }

    pub(super) fn response_capacity(&self) -> usize {
        self.file[1].saturating_sub(STREAM)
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
        session.release_failed_file(0, true);
        session.release_failed_file(0, true);
        assert_eq!(budget.stats().0, cap - stream);
        session.feed(true, &[3]);
        assert_eq!(session.get(0).unwrap().file_length(true), (PAGE + 1) as u64);
        drop(session);
        assert_eq!(budget.stats().0, 0);
    }

    #[test]
    fn dense_stream_growth_and_exact_page_fallback() {
        for (cap, pages, refusals) in [(0, 4, 0), (STREAM + 3 * PAGE, 3, 1)] {
            let budget = Budget::new(cap);
            let mut file = budget.range().unwrap();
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
        let mut file = budget.range().unwrap();
        assert!(budget.clone().range().is_none());
        assert!(file.grow(PAGE, 0));
        assert!(file.grow(PAGE + 1, 0));
        assert!(!file.grow(2 * PAGE + 1, 0));
        assert_eq!(budget.stats(), (STREAM + 2 * PAGE, STREAM + 2 * PAGE, 3));
        drop(file);
        assert_eq!(budget.stats().0, 0);
    }
}
