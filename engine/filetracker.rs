//! File offsets and out-of-order data shared by NFS and SMB.
use std::collections::BTreeMap;

/// A declared range of file bytes. RPC padding and bytes of the next
/// record never belong to the range, even on a split stream delivery.
pub struct Chunk {
    pub offset: u64,
    pub left: usize,
}

impl Chunk {
    pub fn new(offset: u64, length: usize) -> Option<Self> {
        offset.checked_add(length as u64)?;
        Some(Self { offset, left: length })
    }

    pub fn gap(&mut self, length: usize) -> usize {
        let n = length.min(self.left);
        self.left -= n;
        self.offset += n as u64;
        n
    }

    pub fn take<'a>(&mut self, bytes: &'a [u8]) -> (u64, &'a [u8]) {
        let start = self.offset;
        let n = self.gap(bytes.len());
        (start, &bytes[..n])
    }
}

#[derive(Clone, Copy)]
pub struct Limits {
    pub bytes: usize,
    pub chunks: usize,
}

impl Limits {
    pub fn backstop(self) -> Self {
        Self {
            bytes: if self.bytes == 0 { 1 << 30 } else { self.bytes },
            chunks: if self.chunks == 0 { 1024 } else { self.chunks },
        }
    }
}

pub enum Piece<'a> {
    Data(&'a [u8]),
    Gap(usize),
}

impl Piece<'_> {
    pub fn len(&self) -> usize {
        match self {
            Self::Data(data) => data.len(),
            Self::Gap(len) => *len,
        }
    }
}

// Only the bytes before the first hole can join the inspectable
// prefix. Keep the full length for queue limits and file size.
#[derive(Default)]
struct Part {
    data: Vec<u8>,
    len: usize,
}

#[derive(Default)]
pub struct Queue {
    parts: BTreeMap<u64, Part>,
    pub bytes: usize,
}

impl Queue {
    pub fn is_empty(&self) -> bool { self.parts.is_empty() }

    pub fn over_limit(&self, limit: Limits) -> bool {
        let max = limit.backstop();
        self.bytes > max.bytes || self.parts.len() > max.chunks
    }

    pub fn clear(&mut self) -> usize {
        self.parts.clear();
        std::mem::take(&mut self.bytes)
    }

    pub fn check_size(&self, read: bool, size: usize, add: usize) -> Result<(), &'static str> {
        if size != 0 && self.bytes.saturating_add(add) > size {
            return Err(if read { "read_queue_size_exceeded" } else { "write_queue_size_exceeded" })
        }
        Ok(())
    }

    // A new offset needs one entry. A continuation can only consume
    // bytes. In-order data may drain the queue even at the limit.
    pub fn check(&self, read: bool, limit: Limits, offset: u64, add: usize) -> Result<(), &'static str> {
        self.check_size(read, limit.bytes, add)?;
        if limit.chunks != 0 && self.parts.len() >= limit.chunks && !self.parts.contains_key(&offset) {
            return Err(if read { "read_queue_cnt_exceeded" } else { "write_queue_cnt_exceeded" })
        }
        Ok(())
    }

    // A single out-of-order file chunk can span TCP deliveries.
    // Only join a continuation at the end of the same queued chunk.
    pub fn part_start(&self, start: u64, offset: u64) -> u64 {
        if start < offset && self.parts.get(&start).is_some_and(|part| offset - start == part.len as u64) {
            start
        } else { offset }
    }

    /// Charge only unseen bytes to the caller's shared budget. The first
    /// contiguous copy takes precedence over a retransmission. A queued
    /// part can now start inside the prefix and extend beyond it.
    pub fn append(&mut self, data: &mut Vec<u8>, offset: u64, bytes: &[u8],
                  retained: &mut usize, capacity: usize) -> Result<(), &'static str> {
        self.append_part(data, &mut None, (offset, offset), Piece::Data(bytes), retained, capacity)
    }

    pub fn append_part(&mut self, data: &mut Vec<u8>, gap_end: &mut Option<u64>, (start, offset): (u64, u64),
                       piece: Piece<'_>, retained: &mut usize, capacity: usize) -> Result<(), &'static str> {
        let mut pos = gap_end.unwrap_or(data.len() as u64);
        let mut chunk = Chunk::new(offset, piece.len()).ok_or("truncated_file_data")?;
        let covered = if start != offset {
            debug_assert_eq!(self.part_start(start, offset), start);
            0
        } else if offset > pos {
            self.parts.get(&offset).map_or(0, |p| p.len)
        } else { usize::try_from(pos - offset).unwrap_or(usize::MAX) };
        let skip = chunk.gap(covered);
        if chunk.left == 0 { return Ok(()) }
        let tail = match piece {
            Piece::Data(bytes) => &bytes[skip..],
            Piece::Gap(_) => &[][..],
        };
        if offset > pos {
            if chunk.left > capacity.saturating_sub(*retained) { return Err("truncated_file_data") }
            let part = self.parts.entry(start).or_default();
            if part.data.len() == part.len { part.data.extend_from_slice(tail); }
            part.len += chunk.left;
            self.bytes += chunk.left;
            *retained += chunk.left;
        } else {
            if gap_end.is_none() {
                if tail.len() > capacity.saturating_sub(*retained) { return Err("truncated_file_data") }
                data.extend_from_slice(tail);
                *retained += tail.len();
            }
            pos += chunk.left as u64;
            // Reaching a previously queued gap can release later chunks
            // without making their contents eligible for file inspection.
            while let Some((&start, _)) = self.parts.first_key_value() {
                if start > pos { break }
                let part = self.parts.pop_first().unwrap().1;
                self.bytes -= part.len;
                *retained -= part.len;
                if pos == data.len() as u64 {
                    let skip = (data.len() - start as usize).min(part.data.len());
                    data.extend_from_slice(&part.data[skip..]);
                    *retained += part.data.len() - skip;
                }
                pos = pos.max(start + part.len as u64);
            }
            if pos > data.len() as u64 { *gap_end = Some(pos); }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct File {
        data: Vec<u8>,
        queue: Queue,
        retained: usize,
    }

    impl File {
        fn begin(&mut self, offset: u64, size: usize, bytes: &[u8]) -> Chunk {
            let mut range = Chunk::new(offset, size).unwrap();
            self.feed(&mut range, bytes);
            range
        }

        fn feed(&mut self, range: &mut Chunk, bytes: &[u8]) -> usize {
            let (offset, part) = range.take(bytes);
            self.queue.append(&mut self.data, offset, part, &mut self.retained, 1 << 20).unwrap();
            assert_eq!(self.retained, self.data.len() + self.queue.bytes);
            part.len()
        }
    }

    #[test]
    fn draining_overlapping_ranges_releases_only_the_covered_prefix() {
        let mut ft = File::default();
        ft.begin(3, 3, b"def");
        ft.begin(3, 5, b"xxxgh");
        ft.begin(6, 3, b"XXi");
        assert_eq!(ft.queue.bytes, 8);
        ft.begin(0, 4, b"abcd");
        assert_eq!(ft.data, b"abcdefghi");
        assert_eq!(ft.retained, 9);
        assert!(ft.queue.is_empty());
    }

    #[test]
    fn range_stops_at_the_declared_size() {
        let mut range = Chunk::new(8, 3).unwrap();
        assert_eq!(range.take(b"abcNEXT"), (8, b"abc".as_slice()));
        assert_eq!(range.gap(500), 0);
        assert_eq!(range.offset, 11);
        assert!(Chunk::new(u64::MAX, 1).is_none());
    }

    #[test]
    fn test_partial_overlap_chunk_keeps_tail_past_tracked() {
        let mut ft = File::default();
        let head = vec![0u8; 4096];
        ft.begin(0, 4096, &head);
        assert_eq!(ft.data.len(), 4096);
        let overlap = vec![0u8; 2048];
        ft.begin(3072, 2048, &overlap);
        assert_eq!(ft.data.len(), 5120);
    }

    #[test]
    fn test_partial_overlap_fragmented_chunk_keeps_logical_tail() {
        let mut ft = File::default();
        let head = vec![0u8; 4096];
        ft.begin(0, 4096, &head);
        assert_eq!(ft.data.len(), 4096);
        let frag1 = vec![0u8; 4096];
        let mut range = ft.begin(3072, 8192, &frag1);
        assert_eq!(ft.data.len(), 7168);
        let frag2 = vec![0u8; 4096];
        let consumed = ft.feed(&mut range, &frag2);
        assert_eq!(consumed, 4096);
        assert_eq!(ft.data.len(), 11264);
    }

    #[test]
    fn test_fully_covered_chunk_is_discarded() {
        let mut ft = File::default();
        let head = vec![0u8; 4096];
        ft.begin(0, 4096, &head);
        assert_eq!(ft.data.len(), 4096);
        let retrans = vec![0u8; 512];
        ft.begin(100, 512, &retrans);
        assert_eq!(ft.data.len(), 4096);
    }

    #[test]
    fn test_partial_overlap_fragment_inside_tracked_keeps_logical_tail() {
        let mut ft = File::default();
        let head = vec![0u8; 4096];
        ft.begin(0, 4096, &head);
        assert_eq!(ft.data.len(), 4096);
        let frag1 = vec![0xAAu8; 1000];
        let mut range = ft.begin(3072, 4096, &frag1);
        assert_eq!(ft.data.len(), 4096);
        let mut frag2 = vec![0xAAu8; 24];
        frag2.extend(vec![0xBBu8; 3072]);
        let consumed = ft.feed(&mut range, &frag2);
        assert_eq!(consumed, 3096);
        assert_eq!(ft.data.len(), 7168);
        let frag3 = vec![0xCCu8; 100];
        ft.begin(7168, 100, &frag3);
        assert_eq!(ft.data.len(), 7268);
        assert_eq!(&ft.data[4096..7168], &[0xBB; 3072]);
        assert_eq!(&ft.data[7168..], &[0xCC; 100]);
    }

    #[test]
    fn test_gap_advances_by_length_only() {
        let mut ft = File::default();
        let head = vec![0xAAu8; 4096];
        ft.begin(0, 4096, &head);
        assert_eq!(ft.data.len(), 4096);
        let frag = vec![0xBBu8; 3];
        let mut range = ft.begin(4096, 1 << 20, &frag);
        assert_eq!(ft.data.len(), 4099);
        assert_eq!(range.left, (1 << 20) - 3);
        let consumed = range.gap(128 << 20);
        assert_eq!(consumed, (1 << 20) - 3);
        assert_eq!(range.left, 0);
        assert_eq!(range.offset, 4096 + (1 << 20));
        assert_eq!(ft.retained, 4099);
        assert_eq!(range.gap(4096), 0);
        assert_eq!(range.offset, 4096 + (1 << 20));
    }
}
