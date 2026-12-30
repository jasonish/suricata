//! Linux packet-mmap receive rings. Only the owning worker sees a mapped
//! frame. Its borrow ends before the next pull can return the frame (V2)
//! or the entire retired block (V3) to the kernel.
use std::io;
use std::mem::offset_of;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU32, Ordering};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Version { V2, V3 }

#[derive(Clone, Copy, Debug)]
pub struct Settings {
    pub version: Version,
    pub frames: u32,
    pub snaplen: u32,
    pub block_size: Option<u32>,
    pub timeout: u32,
    pub locked: bool,
    pub emergency: bool,
    pub hardware_timestamp: bool,
    pub promisc: bool,
    /// Exclude locally transmitted packets on a forwarding pair.
    pub inbound_only: bool,
    pub buffer: Option<i32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    pub block_size: u32,
    pub blocks: u32,
    pub frame_size: u32,
    pub frames: u32,
    pub bytes: usize,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

pub fn page_size() -> io::Result<u32> {
    // SAFETY: sysconf takes only the integer query selector.
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    u32::try_from(size).ok().filter(|n| n.is_power_of_two())
        .ok_or_else(|| invalid("invalid system page size"))
}

impl Settings {
    fn layout(self, block_size: u32) -> io::Result<Layout> {
        // The V2 reference uses sizeof(tpacket_hdr) for sizing, but
        // tpacket2_hdr for access. Align the network payload after Ethernet.
        let header = match self.version {
            Version::V2 => size_of::<libc::tpacket_hdr>(),
            Version::V3 => size_of::<libc::tpacket3_hdr>(),
        };
        let align = |n: usize| n.next_multiple_of(libc::TPACKET_ALIGNMENT);
        let mac = align(align(header) + size_of::<libc::sockaddr_ll>() + 14) - 14;
        let frame_size = self.snaplen.checked_add(mac as u32)
            .and_then(|n| n.checked_next_multiple_of(libc::TPACKET_ALIGNMENT as u32))
            .ok_or_else(|| invalid("packet frame size overflow"))?;
        let per_block = block_size / frame_size;
        if per_block == 0 { return Err(invalid("Frame size bigger than block size")) }
        let blocks = (self.frames / per_block).checked_add(1)
            .ok_or_else(|| invalid("packet block count overflow"))?;
        let frames = blocks.checked_mul(per_block).ok_or_else(|| invalid("packet frame count overflow"))?;
        let bytes = (blocks as usize).checked_mul(block_size as usize)
            .filter(|&n| n <= isize::MAX as usize).ok_or_else(|| invalid("packet mapping too large"))?;
        Ok(Layout { block_size, blocks, frame_size, frames, bytes })
    }

    fn allocate(self, fd: &OwnedFd) -> io::Result<Layout> {
        let page = page_size()?;
        let mut size = self.block_size.unwrap_or(page << 5);
        if size == 0 || !size.is_multiple_of(page) {
            return Err(invalid("block size must be a multiple of pagesize"))
        }
        loop {
            let shape = self.layout(size)?;
            let request = libc::tpacket_req3 {
                tp_block_size: shape.block_size, tp_block_nr: shape.blocks,
                tp_frame_size: shape.frame_size, tp_frame_nr: shape.frames,
                tp_retire_blk_tov: self.timeout, tp_sizeof_priv: 0,
                tp_feature_req_word: libc::TP_FT_REQ_FILL_RXHASH,
            };
            // V2 uses the common prefix of the V3 request.
            let result = option(fd, libc::SOL_PACKET, libc::PACKET_RX_RING, &request);
            match result {
                Ok(()) => return Ok(shape),
                Err(err) if err.raw_os_error() == Some(libc::ENOMEM) && self.version == Version::V2
                    && self.block_size.is_none() && size > page => size /= 2,
                Err(err) => return Err(err),
            }
        }
    }
}

fn option<T>(fd: &OwnedFd, level: i32, name: i32, value: &T) -> io::Result<()> {
    // SAFETY: all options used here copy their value during setsockopt.
    // The descriptor and any referenced filter instructions are live
    // until it returns. The length is the size of the supplied object.
    let rc = unsafe { libc::setsockopt(fd.as_raw_fd(), level, name,
        std::ptr::from_ref(value).cast(), size_of::<T>() as libc::socklen_t) };
    if rc == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

/// Compile for the device snap length. Capture::dead fixes that length
/// at 65535, which changes both V3 truncation and the decoder counters.
pub fn compile(expression: &str, snaplen: u32) -> io::Result<pcap::BpfProgram> {
    unsafe extern "C" {
        fn pcap_open_dead(link: libc::c_int, snaplen: libc::c_int) -> *mut libc::c_void;
    }
    let length = i32::try_from(snaplen).map_err(|_| invalid("capture size exceeds 2 GB"))?;
    // SAFETY: libpcap accepts two integers. A non-null handle is a new
    // pcap_t, transferred exactly once into the owning Capture<Dead>.
    let raw = unsafe { pcap_open_dead(pcap::Linktype::ETHERNET.0, length) };
    let handle = NonNull::new(raw).ok_or_else(|| io::Error::other("opening libpcap filter compiler"))?;
    let capture = pcap::Capture::<pcap::Dead>::from(handle.cast());
    capture.compile(expression, true).map_err(io::Error::other)
}

fn attach(fd: &OwnedFd, filter: &pcap::BpfProgram) -> io::Result<()> {
    // BpfInstruction is transparent over libpcap's C bpf_insn, with the
    // same fields as Linux sock_filter. SO_ATTACH_FILTER copies them.
    const { assert!(size_of::<pcap::BpfInstruction>() == size_of::<libc::sock_filter>()) }
    let code = filter.get_instructions();
    let len = u16::try_from(code.len()).map_err(|_| invalid("capture filter too long"))?;
    let filter = libc::sock_fprog { len, filter: code.as_ptr().cast_mut().cast() };
    option(fd, libc::SOL_SOCKET, libc::SO_ATTACH_FILTER, &filter)
}

struct Mapping {
    base: NonNull<u8>,
    len: usize,
}

// SAFETY: one owner moves the mapping to a reader. No other worker
// can access it and packet borrows prevent a move during inspection.
unsafe impl Send for Mapping {}

impl Mapping {
    fn new(fd: &OwnedFd, len: usize, locked: bool) -> io::Result<Self> {
        let flags = libc::MAP_SHARED | if locked { libc::MAP_LOCKED } else { 0 };
        // SAFETY: no fixed address is requested. The kernel created this
        // socket's receive ring with exactly len bytes in Settings::allocate.
        let address = unsafe { libc::mmap(std::ptr::null_mut(), len,
            libc::PROT_READ | libc::PROT_WRITE, flags, fd.as_raw_fd(), 0) };
        if address == libc::MAP_FAILED { return Err(io::Error::last_os_error()) }
        let Some(base) = NonNull::new(address.cast()) else {
            // SAFETY: release this successful mapping at address zero.
            unsafe { libc::munmap(address, len); }
            return Err(invalid("null packet mapping"))
        };
        Ok(Self { base, len })
    }

    fn status(&self, offset: usize) -> &AtomicU32 {
        assert!(offset <= self.len - size_of::<u32>() && offset.is_multiple_of(align_of::<AtomicU32>()));
        // SAFETY: the page-aligned mapping contains this aligned status
        // word. The kernel publishes user ownership before we read data.
        unsafe { AtomicU32::from_ptr(self.base.as_ptr().add(offset).cast()) }
    }

    fn owned(&self, offset: usize, len: usize) -> &[u8] {
        assert!(offset <= self.len && len <= self.len - offset);
        // SAFETY: callers only take slices inside the current user-owned
        // slot after an acquire. Releasing the slot requires exclusive
        // access to its owner, hence all these borrows must have ended.
        unsafe { std::slice::from_raw_parts(self.base.as_ptr().add(offset), len) }
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        // SAFETY: this is the original range and its last borrow has ended.
        unsafe { libc::munmap(self.base.as_ptr().cast(), self.len); }
    }
}

fn malformed() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid packet ring record")
}

struct Packet {
    start: usize,
    captured: usize,
    original: u32,
    secs: u32,
    nanos: u32,
    status: u32,
    tci: u16,
    tpid: u16,
    outgoing: bool,
}

impl Packet {
    fn parse(bytes: &[u8], v3: bool) -> io::Result<(Self, usize)> {
        let (len, cap, mac, secs, nanos, status, tci, tpid, next, addr) = if v3 {
            let header = bytes.get(..size_of::<libc::tpacket3_hdr>()).ok_or_else(malformed)?;
            // SAFETY: header is a checked copy of a complete kernel header
            // with only integer fields and padding. Alignment is not assumed.
            let h = unsafe { header.as_ptr().cast::<libc::tpacket3_hdr>().read_unaligned() };
            (h.tp_len, h.tp_snaplen, h.tp_mac, h.tp_sec, h.tp_nsec, h.tp_status,
             h.hv1.tp_vlan_tci as u16, h.hv1.tp_vlan_tpid, h.tp_next_offset as usize, libc::TPACKET3_HDRLEN)
        } else {
            let header = bytes.get(..size_of::<libc::tpacket2_hdr>()).ok_or_else(malformed)?;
            // SAFETY: same as above for the V2 integer fields.
            let h = unsafe { header.as_ptr().cast::<libc::tpacket2_hdr>().read_unaligned() };
            (h.tp_len, h.tp_snaplen, h.tp_mac, h.tp_sec, h.tp_nsec, h.tp_status,
             h.tp_vlan_tci, h.tp_vlan_tpid, 0, libc::TPACKET2_HDRLEN)
        };
        let start = mac as usize;
        let captured = cap as usize;
        let end = if next == 0 { bytes.len() } else { next };
        if start < addr || end > bytes.len() || start > end || captured > end - start ||
            cap > len || nanos >= 1_000_000_000 {
            return Err(malformed())
        }
        let kind = addr - size_of::<libc::sockaddr_ll>() + offset_of!(libc::sockaddr_ll, sll_pkttype);
        let outgoing = bytes[kind] == libc::PACKET_OUTGOING;
        Ok((Self { start, captured, original: len, secs, nanos, status, tci, tpid, outgoing }, next))
    }

    fn frame<'a>(&self, data: &'a [u8], vlan: &'a mut Vec<u8>) -> Frame<'a> {
        let tagged = self.status & libc::TP_STATUS_VLAN_VALID != 0 || self.tci != 0;
        let data = if tagged && data.len() >= 14 {
            // Reinsert only the tag removed by the NIC. Keep any inner
            // tag, and never change the mapped packet in place.
            let tpid = if self.status & libc::TP_STATUS_VLAN_TPID_VALID != 0 { self.tpid } else { 0x8100 };
            vlan.clear();
            vlan.extend_from_slice(&data[..12]);
            vlan.extend_from_slice(&tpid.to_be_bytes());
            vlan.extend_from_slice(&self.tci.to_be_bytes());
            vlan.extend_from_slice(&data[12..]);
            vlan.as_slice()
        } else { data };
        Frame { data, secs: self.secs, micros: self.nanos / 1000, truncated: self.captured < self.original as usize,
            checksum_pending: self.status & libc::TP_STATUS_CSUMNOTREADY != 0 }
    }
}

const BLOCK_HEADER: usize = offset_of!(libc::tpacket_block_desc, hdr);

struct Block {
    left: u32,
    offset: usize,
    len: usize,
}

impl Block {
    fn parse(bytes: &[u8]) -> io::Result<Self> {
        let header = bytes.get(BLOCK_HEADER..BLOCK_HEADER + size_of::<libc::tpacket_hdr_v1>())
            .ok_or_else(malformed)?;
        // SAFETY: the complete V3 block header consists of integers.
        // The owning worker reads it only after acquiring the block.
        let h = unsafe { header.as_ptr().cast::<libc::tpacket_hdr_v1>().read_unaligned() };
        let offset = h.offset_to_first_pkt as usize;
        let len = h.blk_len as usize;
        if offset < size_of::<libc::tpacket_block_desc>() || offset > len || len > bytes.len() {
            return Err(malformed())
        }
        Ok(Self { left: h.num_pkts, offset, len })
    }
}

struct Slots {
    map: Mapping,
    shape: Layout,
    v3: bool,
    index: usize,
    block: Option<Block>,
    retire: bool,
}

impl Slots {
    fn count(&self) -> usize {
        if self.v3 { self.shape.blocks as usize } else { self.shape.frames as usize }
    }

    // V2 can leave unused bytes at the end of each block.
    fn slot(&self) -> (usize, usize, usize) {
        let block = self.shape.block_size as usize;
        if self.v3 {
            let base = self.index * block;
            (base, block, base + BLOCK_HEADER + offset_of!(libc::tpacket_hdr_v1, block_status))
        } else {
            let frame = self.shape.frame_size as usize;
            let per_block = block / frame;
            let base = self.index / per_block * block + self.index % per_block * frame;
            (base, frame, base + offset_of!(libc::tpacket2_hdr, tp_status))
        }
    }

    fn pull(&mut self, inbound_only: bool, emergency: bool) -> io::Result<Option<Packet>> {
        let mut flush = false;
        let mut skipped = 0;
        loop {
            if self.retire {
                self.map.status(self.slot().2).store(libc::TP_STATUS_KERNEL, Ordering::Release);
                self.index = (self.index + 1) % self.count();
                self.retire = false;
                self.block = None;
            }
            // Do not starve worker maintenance during a continuous flush.
            if skipped >= self.count() { return Ok(None) }
            let (base, len, status) = self.slot();
            if self.map.status(status).load(Ordering::Acquire) & libc::TP_STATUS_USER == 0 {
                return Ok(None)
            }
            let bytes = self.map.owned(base, len);
            let mut packet = if self.v3 {
                if self.block.is_none() { self.block = Some(Block::parse(bytes)?); }
                let block = self.block.as_mut().unwrap();
                if block.left == 0 {
                    self.retire = true;
                    skipped += 1;
                    continue
                }
                let (mut packet, next) = Packet::parse(&bytes[block.offset..block.len], true)?;
                packet.start += block.offset;
                block.left -= 1;
                self.retire = block.left == 0;
                if !self.retire && next == 0 { return Err(malformed()) }
                block.offset += next;
                packet
            } else {
                self.retire = true;
                let (packet, _) = Packet::parse(bytes, false)?;
                flush |= emergency && packet.status & libc::TP_STATUS_LOSING != 0;
                packet
            };
            if !(flush || inbound_only && packet.outgoing) {
                packet.start += base;
                return Ok(Some(packet))
            }
            if self.retire { skipped += 1; }
        }
    }
}

pub struct Frame<'a> {
    pub data: &'a [u8],
    pub secs: u32,
    pub micros: u32,
    pub truncated: bool,
    pub checksum_pending: bool,
}

pub struct Receiver {
    slots: Slots,
    fd: OwnedFd,
    inbound_only: bool,
    emergency: bool,
    vlan: Vec<u8>,
}

impl AsFd for Receiver {
    fn as_fd(&self) -> BorrowedFd<'_> { self.fd.as_fd() }
}

impl Receiver {
    pub fn open(name: &str, settings: Settings, filter: Option<&pcap::BpfProgram>,
                program: Option<&crate::filter::Loaded>) -> io::Result<Self> {
        let device = crate::Device::open(name)?;
        if !device.ethernet()? { return Err(invalid("AF_PACKET requires an Ethernet capture")) }
        let (index, loopback) = device.capture_info()?;
        // SAFETY: protocol zero keeps this descriptor idle until the ring
        // and filter are ready and bind selects the intended interface.
        let raw = unsafe { libc::socket(libc::AF_PACKET,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, 0) };
        if raw < 0 { return Err(io::Error::last_os_error()) }
        // SAFETY: socket returned a new descriptor, owned exactly once.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let v3 = settings.version == Version::V3;
        let version = if v3 { libc::tpacket_versions::TPACKET_V3 } else { libc::tpacket_versions::TPACKET_V2 };
        option(&fd, libc::SOL_PACKET, libc::PACKET_VERSION, &(version as i32))?;
        if settings.hardware_timestamp {
            if let Err(error) = option(&fd, libc::SOL_PACKET, libc::PACKET_TIMESTAMP,
                                       &libc::SOF_TIMESTAMPING_RAW_HARDWARE) {
                eprintln!("Warning: af-packet: {name}: failed to activate hardware timestamping on packet socket: {error}");
            }
        }
        if let Some(size) = settings.buffer.filter(|&n| n > 0) {
            option(&fd, libc::SOL_SOCKET, libc::SO_RCVBUF, &size)?;
        }
        if settings.promisc {
            let membership = libc::packet_mreq { mr_ifindex: index, mr_type: libc::PACKET_MR_PROMISC as u16,
                mr_alen: 0, mr_address: [0; 8] };
            option(&fd, libc::SOL_PACKET, libc::PACKET_ADD_MEMBERSHIP, &membership)?;
        }
        let shape = settings.allocate(&fd)?;
        let map = Mapping::new(&fd, shape.bytes, settings.locked)?;
        if let Some(program) = program {
            program.attach(fd.as_fd())?;
        } else if let Some(filter) = filter {
            attach(&fd, filter)?;
        }
        let address = libc::sockaddr_ll {
            sll_family: libc::AF_PACKET as u16, sll_protocol: (libc::ETH_P_ALL as u16).to_be(),
            sll_ifindex: index, sll_hatype: 0, sll_pkttype: 0, sll_halen: 0, sll_addr: [0; 8],
        };
        // SAFETY: bind reads one complete initialized sockaddr_ll.
        let rc = unsafe { libc::bind(fd.as_raw_fd(), std::ptr::from_ref(&address).cast(),
            size_of::<libc::sockaddr_ll>() as libc::socklen_t) };
        if rc != 0 { return Err(io::Error::last_os_error()) }
        let slots = Slots { map, shape, v3, index: 0, block: None, retire: false };
        Ok(Self { slots, fd, inbound_only: loopback || settings.inbound_only, emergency: settings.emergency, vlan: Vec::new() })
    }

    pub fn layout(&self) -> Layout { self.slots.shape }

    pub fn receive(&mut self) -> io::Result<Option<Frame<'_>>> {
        let Some(packet) = self.slots.pull(self.inbound_only, self.emergency)? else { return Ok(None) };
        let data = self.slots.map.owned(packet.start, packet.captured);
        Ok(Some(packet.frame(data, &mut self.vlan)))
    }

    /// Linux resets both counters at every successful read.
    pub fn statistics(&self) -> io::Result<(u32, u32)> {
        let mut stats = libc::tpacket_stats_v3 { tp_packets: 0, tp_drops: 0, tp_freeze_q_cnt: 0 };
        let mut len = size_of_val(&stats) as libc::socklen_t;
        // SAFETY: the initialized output buffer fits either version's
        // result. The kernel writes at most len bytes and reports the size.
        let rc = unsafe { libc::getsockopt(self.fd.as_raw_fd(), libc::SOL_PACKET, libc::PACKET_STATISTICS,
            std::ptr::from_mut(&mut stats).cast(), &mut len) };
        if rc != 0 { return Err(io::Error::last_os_error()) }
        if (len as usize) < size_of::<libc::tpacket_stats>() { return Err(malformed()) }
        Ok((stats.tp_packets, stats.tp_drops))
    }
}

#[cfg(test)]
impl Mapping {
    fn from_bytes(bytes: &[u8]) -> Self {
        use std::io::Write;
        // SAFETY: the name is a valid constant C string. memfd_create
        // returns a new descriptor with no directory entry.
        let fd = unsafe { libc::memfd_create(c"suricata-ring-test".as_ptr(), libc::MFD_CLOEXEC) };
        assert!(fd >= 0);
        // SAFETY: ownership is transferred to File exactly once.
        let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
        file.write_all(bytes).unwrap();
        Mapping::new(&file.into(), bytes.len(), false).unwrap()
    }
}

#[cfg(test)]
mod tests;
