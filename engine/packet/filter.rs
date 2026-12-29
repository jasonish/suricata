//! Linux AF_PACKET socket filters, fanout and XDP filters from trusted operator files.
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
pub enum Section { Filter, LoadBalancer, Xdp }

impl Section {
    fn name(self) -> &'static str {
        match self {
            Self::Filter => "filter",
            Self::LoadBalancer => "loadbalancer",
            Self::Xdp => "xdp",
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
                    // linux/bpf.h BPF_PROG_TYPE_XDP or BPF_PROG_TYPE_SOCKET_FILTER
                    checked(set_type(item, if section == Section::Xdp { 6 } else { 1 }))?;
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

    fn offload(&self, index: u32) -> io::Result<()> {
        let lib = &self.object.library;
        let obj = self.object.raw.as_ptr();
        // SAFETY: use only the selected program and maps in the open
        // libbpf object before loading it into the kernel.
        unsafe {
            let device = lib.get::<SetProgramDevice>(b"bpf_program__set_ifindex").map_err(io::Error::other)?;
            let map_device = lib.get::<SetMapDevice>(b"bpf_map__set_ifindex").map_err(io::Error::other)?;
            let next = lib.get::<Next>(b"bpf_object__next_map").map_err(io::Error::other)?;
            device(self.program.as_ptr(), index);
            let mut map = next(obj, ptr::null());
            while !map.is_null() {
                checked(map_device(map, index))?;
                map = next(obj, map);
            }
        }
        Ok(())
    }

    // Fill the private maps before publishing the program on a device.
    // No pinned or shared map is accepted by Program::open.
    fn set_cpus(&self, cpus: &[u32]) -> io::Result<()> {
        type Find = unsafe extern "C" fn(*const c_void, *const c_char) -> *mut c_void;
        type Update = unsafe extern "C" fn(*const c_void, *const c_void, usize,
            *const c_void, usize, u64) -> c_int;
        let lib = &self.object.library;
        let obj = self.object.raw.as_ptr();
        // SAFETY: libbpf borrows the map from this open object. All three
        // maps have u32 keys and values. The typed libbpf update verifies
        // both sizes and copies the supplied bytes before returning.
        unsafe {
            let find = lib.get::<Find>(b"bpf_object__find_map_by_name").map_err(io::Error::other)?;
            let kind = lib.get::<Size>(b"bpf_map__type").map_err(io::Error::other)?;
            let update = lib.get::<Update>(b"bpf_map__update_elem").map_err(io::Error::other)?;
            let require = |name: &CStr, expected| {
                let map = find(obj, name.as_ptr());
                if map.is_null() || kind(map) != expected {
                    return Err(io::Error::new(io::ErrorKind::InvalidData,
                        format!("missing or incompatible XDP map {}", name.to_string_lossy())));
                }
                Ok(map)
            };
            let put = |map: *mut c_void, key: u32, value: u32| {
                checked(update(map, ptr::from_ref(&key).cast(), size_of::<u32>(),
                    ptr::from_ref(&value).cast(), size_of::<u32>(), 0))
            };
            // linux/bpf.h BPF_MAP_TYPE_CPUMAP and BPF_MAP_TYPE_ARRAY.
            let queues = require(c"cpu_map", 16)?;
            let available = require(c"cpus_available", 2)?;
            let count = require(c"cpus_count", 2)?;
            let total = u32::try_from(cpus.len()).map_err(io::Error::other)?;
            for (slot, cpu) in cpus.iter().copied().enumerate() {
                put(queues, cpu, 4096)?;
                put(available, slot as u32, cpu)?;
            }
            put(count, 0, total)?;
        }
        Ok(())
    }

    pub fn load(self) -> io::Result<Loaded> {
        self.load_for_cpus(&[])
    }

    fn load_for_cpus(self, cpus: &[u32]) -> io::Result<Loaded> {
        // SAFETY: only the selected program section is enabled. The
        // program is owned by the object, which remains live until the
        // descriptor has been duplicated.
        unsafe {
            let lib = &self.object.library;
            let load = lib.get::<Load>(b"bpf_object__load").map_err(io::Error::other)?;
            let fd = lib.get::<Fd>(b"bpf_program__fd").map_err(io::Error::other)?;
            checked(load(self.object.raw.as_ptr()))?;
            if !cpus.is_empty() { self.set_cpus(cpus)?; }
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
            Section::Xdp => return Err(io::Error::new(io::ErrorKind::InvalidInput, "XDP requires an interface")),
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

/// Linux XDP mode flags from linux/if_link.h. AF_PACKET defaults to
/// generic (SKB) mode, independently of the AF_XDP queue configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum XdpMode { Auto = 0, Soft = 2, Driver = 4, Hardware = 8 }

const UPDATE_IF_NOEXIST: u32 = 1;
const REPLACE: u32 = 16;

// libbpf.h, bpf_xdp_attach_opts. Initialize the padding as well as
// the two fields because libbpf checks unused bytes for ABI extensions.
#[repr(C)]
struct AttachOptions {
    size: usize,
    old_prog_fd: c_int,
    #[cfg(target_pointer_width = "64")]
    reserved: u32,
}

type Attach = unsafe extern "C" fn(c_int, c_int, u32, *const AttachOptions) -> c_int;
type Detach = unsafe extern "C" fn(c_int, u32, *const AttachOptions) -> c_int;
type SetProgramDevice = unsafe extern "C" fn(*mut c_void, u32);
type SetMapDevice = unsafe extern "C" fn(*mut c_void, u32) -> c_int;

/// Check the linking API without opening an object or touching a device.
pub fn xdp_available() -> bool {
    // SAFETY: no symbol outlives the borrowed library.
    unsafe {
        let Ok(lib) = Library::new("libbpf.so.1") else { return false };
        lib.get::<Attach>(b"bpf_xdp_attach").is_ok() && lib.get::<Detach>(b"bpf_xdp_detach").is_ok()
    }
}

/// One interface, shared by all its readers. Keep a duplicate program
/// descriptor so detach can atomically compare it with the current one.
pub struct XdpLink {
    index: c_int,
    flags: u32,
    program: Loaded,
    detach: Detach,
    _library: Library,
}

impl XdpLink {
    pub fn attach(interface: &str, path: &Path, mode: XdpMode, cpus: &[u32]) -> io::Result<Self> {
        let name = CString::new(interface)?;
        // SAFETY: the string remains live and NUL terminated through the call.
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        if index == 0 { return Err(io::Error::last_os_error()) }
        let index = c_int::try_from(index).map_err(io::Error::other)?;
        let program = Program::open(path, Section::Xdp)?;
        let flags = mode as u32;
        // SAFETY: resolve both operations before attaching. The guard keeps
        // this library open independently of the temporary libbpf object.
        let (library, attach, detach) = unsafe {
            let library = Library::new("libbpf.so.1").map_err(io::Error::other)?;
            let attach = *library.get::<Attach>(b"bpf_xdp_attach").map_err(io::Error::other)?;
            let detach = *library.get::<Detach>(b"bpf_xdp_detach").map_err(io::Error::other)?;
            (library, attach, detach)
        };
        if mode == XdpMode::Hardware {
            program.offload(index as u32)?;
        }
        let program = program.load_for_cpus(cpus)?;
        let fd = program.fd.as_raw_fd();
        // libbpf treats zero as "no comparison" in old_prog_fd.
        if fd == 0 { return Err(io::Error::other("missing XDP program descriptor")) }
        // SAFETY: the descriptor belongs to this live loaded XDP program.
        // Request exclusive installation, even if another process raced us.
        checked(unsafe { attach(index, fd, flags | UPDATE_IF_NOEXIST, ptr::null()) })?;
        Ok(Self { index, flags, program, detach, _library: library })
    }
}

impl Drop for XdpLink {
    fn drop(&mut self) {
        let options = AttachOptions {
            size: size_of::<AttachOptions>(),
            old_prog_fd: self.program.fd.as_raw_fd(),
            #[cfg(target_pointer_width = "64")]
            reserved: 0,
        };
        // SAFETY: both the program and library are owned through Drop.
        // Only remove our own program, even after device or filter changes.
        let rc = unsafe { (self.detach)(self.index, self.flags | REPLACE, &options) };
        if let Err(error) = checked(rc) {
            if !matches!(error.raw_os_error(), Some(libc::ENODEV | libc::ENOENT | libc::EEXIST)) {
                eprintln!("Warning: af-packet: XDP detach on interface {}: {error}", self.index);
            }
        }
    }
}


#[cfg(test)]
mod legacy;
