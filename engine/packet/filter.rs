//! Linux AF_PACKET socket filters and fanout from trusted operator files.
//! libbpf owns the object, programs and maps. Validating a file reads
//! only its metadata. Loading is deferred until the live source opens.
use libloading::Library;
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{self, NonNull};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Section { Filter, LoadBalancer }

impl Section {
    fn name(self) -> &'static str {
        match self {
            Self::Filter => "filter",
            Self::LoadBalancer => "loadbalancer",
        }
    }
}

fn possible_cpus(value: i32) -> u16 { value.clamp(1, i32::from(u16::MAX)) as u16 }

// src/util-ebpf.h stores two addresses, two ports and two words of
// protocol/VLAN fields in the key. Values are packet and byte counters.
fn key_size(name: &[u8]) -> Option<u32> {
    match name {
        b"flow_table_v4" => Some(16),
        b"flow_table_v6" => Some(40),
        _ => None,
    }
}

fn check_table(name: &[u8], kind: u32, key: u32, value: u32, possible: i32, slots: u16) -> io::Result<()> {
    let Some(expected) = key_size(name) else { return Ok(()) };
    let table = String::from_utf8_lossy(name);
    if key != expected || value != 16 {
        return Err(io::Error::new(io::ErrorKind::InvalidData,
            format!("{table}: expected {expected}-byte keys and 16-byte values, got {key} and {value}")));
    }
    // Linux BPF_MAP_TYPE_PERCPU_HASH, PERCPU_ARRAY, LRU_PERCPU_HASH.
    let required = if matches!(kind, 5 | 6 | 10) { possible } else { 1 };
    if required <= 0 || required > i32::from(slots) {
        return Err(io::Error::new(io::ErrorKind::InvalidData,
            format!("{table}: {required} CPU values do not fit {slots} counter slots")));
    }
    Ok(())
}

type Open = unsafe extern "C" fn(*const c_char, *const c_void) -> *mut c_void;
type Close = unsafe extern "C" fn(*mut c_void);
type Next = unsafe extern "C" fn(*const c_void, *const c_void) -> *mut c_void;
type Name = unsafe extern "C" fn(*const c_void) -> *const c_char;
type Size = unsafe extern "C" fn(*const c_void) -> u32;
type Cpus = unsafe extern "C" fn() -> c_int;
type SetType = unsafe extern "C" fn(*mut c_void, u32) -> c_int;
type SetAuto = unsafe extern "C" fn(*mut c_void, bool) -> c_int;
type Load = unsafe extern "C" fn(*mut c_void) -> c_int;
type Fd = unsafe extern "C" fn(*const c_void) -> c_int;

/// The program loader uses libbpf 1.x at runtime. Checking availability
/// does not open an object or attach anything to a socket.
pub fn available() -> bool {
    // SAFETY: load the same ABI as Program::open, without retaining symbols.
    unsafe { Library::new("libbpf.so.1").is_ok() }
}

struct Object {
    raw: NonNull<c_void>,
    close: Close,
    library: Library,
}

impl Drop for Object {
    fn drop(&mut self) {
        // SAFETY: a unique successful open transfers one reference.
        // The matching libbpf is still held during this call.
        unsafe { (self.close)(self.raw.as_ptr()) }
    }
}

fn checked(rc: c_int) -> io::Result<c_int> {
    if rc < 0 { Err(io::Error::from_raw_os_error(rc.saturating_neg())) } else { Ok(rc) }
}

/// One inspected program from a trusted object. Keep this on the thread
/// that sets up the sockets. Its descriptor is never transferred to Rust.
pub struct Program {
    object: Object,
    program: NonNull<c_void>,
    section: Section,
}

impl Program {
    pub fn open(path: &Path, section: Section) -> io::Result<Self> {
        let path = CString::new(path.as_os_str().as_bytes())?;
        // SAFETY: use only the libbpf 1 ABI. Resolve the destructor
        // before opening, and keep the library loaded for all handles.
        let object = unsafe {
            let library = Library::new("libbpf.so.1").map_err(io::Error::other)?;
            let close = *library.get::<Close>(b"bpf_object__close").map_err(io::Error::other)?;
            let open = *library.get::<Open>(b"bpf_object__open_file").map_err(io::Error::other)?;
            let raw = NonNull::new(open(path.as_ptr(), ptr::null())).ok_or_else(io::Error::last_os_error)?;
            Object { raw, close, library }
        };
        let lib = &object.library;
        let obj = object.raw.as_ptr();

        // SAFETY: each iterator receives NULL or an entry from this
        // object. Names are object-owned NUL-terminated strings. No
        // pointers outlive the object or the supplying library.
        let program = unsafe {
            let cpus = lib.get::<Cpus>(b"libbpf_num_possible_cpus").map_err(io::Error::other)?;
            let next = lib.get::<Next>(b"bpf_object__next_map").map_err(io::Error::other)?;
            let name = lib.get::<Name>(b"bpf_map__name").map_err(io::Error::other)?;
            let pin = lib.get::<Name>(b"bpf_map__pin_path").map_err(io::Error::other)?;
            let kind = lib.get::<Size>(b"bpf_map__type").map_err(io::Error::other)?;
            let key = lib.get::<Size>(b"bpf_map__key_size").map_err(io::Error::other)?;
            let value = lib.get::<Size>(b"bpf_map__value_size").map_err(io::Error::other)?;
            let possible = cpus();
            let mut map = next(obj, ptr::null());
            while !map.is_null() {
                if !pin(map).is_null() {
                    return Err(io::Error::new(io::ErrorKind::Unsupported, "pinned socket filter map"));
                }
                let label = name(map);
                if label.is_null() { return Err(io::Error::other("unnamed socket filter map")) }
                check_table(CStr::from_ptr(label).to_bytes(), kind(map), key(map), value(map),
                    possible, possible_cpus(possible))?;
                map = next(obj, map);
            }

            let next = lib.get::<Next>(b"bpf_object__next_program").map_err(io::Error::other)?;
            let name = lib.get::<Name>(b"bpf_program__section_name").map_err(io::Error::other)?;
            let set_type = lib.get::<SetType>(b"bpf_program__set_type").map_err(io::Error::other)?;
            let autoload = lib.get::<SetAuto>(b"bpf_program__set_autoload").map_err(io::Error::other)?;
            let mut found = None;
            let mut item = next(obj, ptr::null());
            while !item.is_null() {
                let label = name(item);
                if found.is_none() && !label.is_null() && CStr::from_ptr(label).to_bytes() == section.name().as_bytes() {
                    checked(set_type(item, 1))?; // BPF_PROG_TYPE_SOCKET_FILTER
                    checked(autoload(item, true))?;
                    found = NonNull::new(item);
                } else {
                    checked(autoload(item, false))?;
                }
                item = next(obj, item);
            }
            found.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData,
                format!("missing socket program section '{}'", section.name())))?
        };
        Ok(Self { object, program, section })
    }

    pub fn load(self) -> io::Result<Loaded> {
        // SAFETY: only the selected socket section is enabled. The
        // program is owned by the object, which remains live until the
        // descriptor has been duplicated.
        unsafe {
            let lib = &self.object.library;
            let load = lib.get::<Load>(b"bpf_object__load").map_err(io::Error::other)?;
            let fd = lib.get::<Fd>(b"bpf_program__fd").map_err(io::Error::other)?;
            checked(load(self.object.raw.as_ptr()))?;
            let fd = BorrowedFd::borrow_raw(checked(fd(self.program.as_ptr()))?);
            Ok(Loaded { fd: fd.try_clone_to_owned()?, section: self.section })
        }
    }
}

/// One loaded program shared by all readers for the same capture device.
pub struct Loaded {
    fd: std::os::fd::OwnedFd,
    section: Section,
}

impl Loaded {
    pub fn attach(&self, socket: BorrowedFd<'_>) -> io::Result<()> {
        let (level, option) = match self.section {
            Section::Filter => (libc::SOL_SOCKET, libc::SO_ATTACH_BPF),
            Section::LoadBalancer => (libc::SOL_PACKET, libc::PACKET_FANOUT_DATA),
        };
        let fd = self.fd.as_raw_fd();
        // SAFETY: setsockopt copies one descriptor number. Both file
        // descriptors are borrowed for the duration of the call.
        let rc = unsafe {
            libc::setsockopt(socket.as_raw_fd(), level, option, std::ptr::from_ref(&fd).cast(),
                size_of::<c_int>() as libc::socklen_t)
        };
        if rc != 0 { return Err(io::Error::last_os_error()) }
        Ok(())
    }
}

#[cfg(test)]
mod legacy;
