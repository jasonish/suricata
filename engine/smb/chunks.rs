//! SMB file chunks have their own offsets, independent of TCP sequence numbers.
//! Only contiguous bytes can be inspected, hashed or written to a file.
use crate::filetracker::{Piece, Queue, Limits as QueueLimits};
use std::{cell::Cell, collections::BTreeMap, rc::Rc};

#[derive(Clone, Copy)]
pub struct Limits {
    pub(super) size: usize,
    pub(super) queue: QueueLimits,
}

#[derive(Clone, Copy)]
pub struct Settings {
    pub(super) limits: [Limits; 2],
    pub(super) max_tx: usize,
    pub(super) guid_cache: usize,
    pub(super) read_cache: usize,
    pub(super) tree_cache: usize,
    pub(super) fragment_cache: usize,
    pub(super) session_cache: usize,
    pub(super) stub_size: usize,
    pub(super) depth: usize,
}

impl Settings {
    #[cfg(test)]
    pub fn load(config: &BTreeMap<String, String>) -> anyhow::Result<Self> {
        Self::register(config, &mut Vec::new())
    }

    pub(crate) fn register(config: &BTreeMap<String, String>, log: &mut Vec<String>) -> anyhow::Result<Self> {
        let empty = BTreeMap::new();
        let config = if crate::config::transports(config, "smb")?[1].enabled() { config } else { &empty };
        let depth = config.get("app-layer.protocols.smb.stream-depth").map_or(0, |value| {
            crate::conf::get_memval(value).unwrap_or_else(|_| {
                log.push("Error: smb: Invalid depth value".into());
                0
            }) as u32 as usize
        });
        // Size limits accept units and zero, while transaction and
        // cache counts require a positive decimal integer. Keep errors
        // in registration order and retain the default for that key.
        let mut read = |name: &str, default| {
            let Some(value) = config.get(&format!("app-layer.protocols.smb.{name}")) else { return default };
            match crate::conf::get_memval(value) {
                Ok(size) if u32::try_from(size).is_ok() => return size as usize,
                Ok(_) => log.push(format!("Error: smb: value out of range for smb.{name}")),
                Err(_) => log.push(format!("Error: smb: Invalid {name} value")),
            }
            default
        };
        let read_size = read("max-read-size", 16 << 20);
        let write_size = read("max-write-size", 16 << 20);
        let mut limits = |dir: &str, size| Limits {
            size,
            queue: QueueLimits {
                bytes: read(&format!("max-{dir}-queue-size"), 64 << 20),
                chunks: read(&format!("max-{dir}-queue-cnt"), 64),
            },
        };
        let limits = [limits("write", write_size), limits("read", read_size)];
        let count = |name: &str, default, log: &mut Vec<String>| {
            let Some(value) = config.get(&format!("app-layer.protocols.smb.{name}")) else { return default };
            if let Ok(n) = value.parse::<std::num::NonZeroUsize>() { return n.get() }
            let message = if name == "max-tx" { "Invalid value for smb.max-tx".to_owned() }
                else { format!("Invalid {name} value") };
            log.push(format!("Error: smb: {message}"));
            default
        };
        let max_tx = count("max-tx", 1024, log);
        let guid_cache = count("max-guid-cache-size", 1024, log);
        let read_cache = count("max-read-offset-cache-size", 128, log);
        let tree_cache = count("max-tree-cache-size", 512, log);
        let fragment_cache = count("max-dcerpc-frag-cache-size", 128, log);
        let stub_size = crate::dcerpc::stub_size(config, "smb.dcerpc", log);
        let session_cache = count("max-session-cache-size", 512, log);
        Ok(Self { limits, max_tx, depth, stub_size,
            guid_cache, read_cache, tree_cache, fragment_cache, session_cache })
    }

    pub(crate) fn report(&self, log: &mut Vec<String>) {
        for (direction, limit) in [("read", self.limits[1]), ("write", self.limits[0])] {
            log.push(format!("Config: smb: {direction}: max record size: {}, max queued chunks {}, max queued size {}",
                limit.size, limit.queue.chunks, limit.queue.bytes));
        }
        log.push(format!("Config: smb: guid: max cache size: {}", self.guid_cache));
    }
}

// Shared across all SMB flows handled by one worker. A file relinquishes
// its charge when closed, rejected, expired or discarded by the flow table.
#[derive(Clone, Default)]
pub struct Budget(Rc<Cell<usize>>);

const MAX_BYTES: usize = 128 << 20;

pub(super) struct Chunks {
    budget: Budget,
    data: Vec<u8>,
    queued: Queue,
    pub(super) gap_end: Option<u64>,
    stopped: bool,
}

impl Drop for Chunks {
    fn drop(&mut self) {
        let used = &self.budget.0;
        used.set(used.get() - self.data.len() - self.queued.bytes);
    }
}

impl Chunks {
    pub fn new(budget: Budget) -> Self {
        Self { budget, data: Vec::new(), queued: Queue::default(), gap_end: None, stopped: false }
    }

    pub fn bytes(&self) -> &[u8] { &self.data }
    pub fn tracked(&self) -> u64 { self.gap_end.unwrap_or(self.data.len() as u64) }
    pub fn incomplete(&self) -> bool { self.stopped || self.queued.bytes != 0 }

    pub fn check(&self, offset: u64, len: usize, read: bool, limit: Limits) -> Option<&'static str> {
        if self.stopped || offset <= self.tracked() { return None }
        self.queued.check(read, limit.queue, offset, len).err()
    }

    #[cfg(test)]
    fn append(&mut self, offset: u64, bytes: &[u8], read: bool, limit: Limits) -> Option<&'static str> {
        self.append_part(offset, offset, Piece::Data(bytes), read, limit)
    }

    pub fn append_part(&mut self, origin: u64, offset: u64, piece: Piece<'_>, read: bool,
                       limit: Limits) -> Option<&'static str> {
        if self.stopped || piece.len() == 0 { return None }
        let end = self.tracked();
        let used = &self.budget.0;
        let start = self.queued.part_start(origin, offset);
        if let Some(event) = self.check(start, piece.len(), read, limit) { return Some(event) }
        let mut retained = used.get();
        if let Err(event) = self.queued.append_part(&mut self.data, &mut self.gap_end,
                (start, offset), piece, &mut retained, MAX_BYTES) {
            self.stopped = true;
            return Some(event)
        }
        used.set(retained);
        if self.queued.over_limit(limit.queue) {
            self.stopped = true;
            used.set(used.get() - self.queued.clear());
            return Some("truncated_file_data")
        }
        (offset < end).then_some("file_overlap")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMIT: Limits = Limits { size: 1024, queue: QueueLimits { bytes: 8, chunks: 2 } };

    fn backstops(values: &[(&str, &str)]) -> [QueueLimits; 2] {
        let config = values.iter().map(|(key, value)|
            (format!("app-layer.protocols.smb.max-{key}"), value.to_string())).collect();
        Settings::load(&config).unwrap().limits.map(|limit| limit.queue.backstop())
    }

    #[test]
    fn test_ooo_queue_backstop_thresholds() {
        assert_eq!(backstops(&[]).map(|l| l.bytes), [67108864; 2]);
        let custom = [("read-queue-size", "4096"), ("write-queue-size", "8192")];
        assert_eq!(backstops(&custom).map(|l| l.bytes), [8192, 4096]);
        let disabled = [("read-queue-size", "0"), ("write-queue-size", "0")];
        assert_eq!(backstops(&disabled).map(|l| l.bytes), [1 << 30; 2]);
    }

    #[test]
    fn test_ooo_queue_backstop_cnt_thresholds() {
        assert_eq!(backstops(&[]).map(|l| l.chunks), [64; 2]);
        let custom = [("read-queue-cnt", "16"), ("write-queue-cnt", "32")];
        assert_eq!(backstops(&custom).map(|l| l.chunks), [32, 16]);
        let disabled = [("read-queue-cnt", "0"), ("write-queue-cnt", "0")];
        assert_eq!(backstops(&disabled).map(|l| l.chunks), [1024; 2]);
    }

    #[test]
    fn backward_write_preserves_the_unseen_tail() {
        let budget = Budget::default();
        let mut data = Chunks::new(budget.clone());
        assert_eq!(data.append(0, b"abc", false, LIMIT), None);
        assert_eq!(data.append(1, b"XYdef", false, LIMIT), Some("file_overlap"));
        assert_eq!(data.bytes(), b"abcdef");
        assert_eq!(budget.0.get(), 6);
        drop(data);
        assert_eq!(budget.0.get(), 0);
    }

    #[test]
    fn drain_at_limit_and_release_redundant_bytes() {
        let budget = Budget::default();
        let mut data = Chunks::new(budget.clone());
        assert_eq!(data.append(5, b"fg", true, LIMIT), None);
        assert_eq!(data.append(2, b"cdef", true, LIMIT), None);
        assert_eq!(data.append(9, b"h", true, LIMIT), Some("read_queue_cnt_exceeded"));
        assert_eq!(data.append(8, b"ijk", true, LIMIT), Some("read_queue_size_exceeded"));
        assert_eq!(data.append(0, b"ab", true, LIMIT), None);
        assert_eq!(data.bytes(), b"abcdefg");
        assert!(!data.incomplete());
        assert_eq!(budget.0.get(), 7);
    }

    #[test]
    fn queued_gap_advances_size_only_after_the_prefix_arrives() {
        let budget = Budget::default();
        let mut data = Chunks::new(budget.clone());
        assert_eq!(data.append(4, b"ef", true, LIMIT), None);
        assert_eq!(data.append_part(4, 6, Piece::Gap(2), true, LIMIT), None);
        assert_eq!(data.append_part(4, 8, Piece::Data(b"ij"), true, LIMIT), None);
        assert_eq!(data.append(10, b"kl", true, LIMIT), None);
        assert_eq!(budget.0.get(), 8);
        assert_eq!(data.tracked(), 0);
        assert_eq!(data.gap_end, None);
        assert_eq!(data.append(0, b"abcd", true, LIMIT), None);
        assert_eq!(data.bytes(), b"abcdef");
        assert_eq!(data.tracked(), 12);
        assert_eq!(budget.0.get(), 6);
        assert!(!data.incomplete());
        assert_eq!(data.append(12, b"mn", true, LIMIT), None);
        assert_eq!(data.tracked(), 14);
        assert_eq!(data.bytes(), b"abcdef");
        drop(data);
        assert_eq!(budget.0.get(), 0);
    }

    #[test]
    fn sparse_offsets_never_extend_the_prefix() {
        let budget = Budget::default();
        let mut data = Chunks::new(budget.clone());
        assert_eq!(data.append(1 << 48, b"later", false, LIMIT), None);
        assert_eq!(data.append(1 << 48, b"again", false, LIMIT), Some("write_queue_size_exceeded"));
        assert!(data.bytes().is_empty());
        assert_eq!(data.append(u64::MAX, b"x", false, LIMIT), Some("truncated_file_data"));
        drop(data);
        assert_eq!(budget.0.get(), 0);
    }
}
