//! Packet keyword API. The host owns compiled bytes and borrows the
//! current packet only for the duration of a match. Registrations and
//! their library handles live for at least as long as the loaded rules.
use libloading::Library;
use std::ffi::c_int;
use std::io;
use std::sync::Arc;

/// Earlier instances of this keyword in the packet match list, in
/// declaration order, regardless of intervening sticky buffers.
pub struct Prior<'a> {
    pub negated: bool,
    pub bytes: &'a [u8],
}

pub struct Packet<'a> {
    pub version: u8,
    pub protocol: u8,
    pub ttl: u8,
    pub ports: [u16; 2],
    pub ip: &'a [u8],
    pub transport: &'a [u8],
    pub payload: &'a [u8],
}

/// Implementations may be called simultaneously by multiple workers.
/// The engine handles negation after a positive match test.
pub trait Keyword: Send + Sync {
    fn name(&self) -> &str;
    fn description(&self) -> &str;
    /// A successful open is paired with one close on the same worker.
    fn open_worker(&self) -> io::Result<()> { Ok(()) }
    fn close_worker(&self) {}
    fn compile(&self, value: &str, negated: bool, previous: &[Prior<'_>]) -> io::Result<Vec<u8>>;
    /// None indicates a failed inspection. It cannot satisfy a negated test.
    fn matches(&self, compiled: &[u8], packet: &Packet<'_>) -> Option<bool>;
}

#[repr(C)]
struct Descriptor {
    name: [u8; 64],
    description: [u8; 256],
}

#[repr(C)]
struct Previous {
    data: *const u8,
    length: usize,
    negated: u8,
}

#[repr(C)]
struct View {
    version: u8,
    protocol: u8,
    ttl: u8,
    ports: [u16; 2],
    ip: *const u8,
    ip_len: usize,
    transport: *const u8,
    transport_len: usize,
    payload: *const u8,
    payload_len: usize,
}

type Register = unsafe extern "C" fn(usize, *mut Descriptor) -> c_int;
type Compile = unsafe extern "C" fn(usize, *const u8, usize, u8, *const Previous, usize,
                                    *mut u8, usize) -> isize;
type Matches = unsafe extern "C" fn(usize, *const u8, usize, *const View) -> c_int;

type WorkerOpen = unsafe extern "C" fn(usize) -> c_int;
type WorkerClose = unsafe extern "C" fn(usize);

struct External {
    worker: Option<(WorkerOpen, WorkerClose)>,
    _library: Arc<Library>,
    index: usize,
    name: String,
    description: String,
    compile: Compile,
    matches: Matches,
}

impl Keyword for External {
    fn name(&self) -> &str { &self.name }

    fn description(&self) -> &str { &self.description }

    fn open_worker(&self) -> io::Result<()> {
        if let Some((open, _)) = self.worker {
            // SAFETY: registration bounds the index. The trusted module
            // owns its thread-local state and must clean up on failure.
            if unsafe { open(self.index) } != 0 {
                return Err(io::Error::other("plugin worker initialization failed"));
            }
        }
        Ok(())
    }

    fn close_worker(&self) {
        if let Some((_, close)) = self.worker {
            // SAFETY: the engine pairs successful opens and closes on
            // this worker before releasing the library.
            unsafe { close(self.index) }
        }
    }

    fn compile(&self, value: &str, negated: bool, previous: &[Prior<'_>]) -> io::Result<Vec<u8>> {
        let history: Vec<_> = previous.iter().map(|p| Previous {
            data: p.bytes.as_ptr(), length: p.bytes.len(), negated: p.negated.into(),
        }).collect();
        let mut bytes = [0; 4096];
        // SAFETY: v1 borrows all input spans and the output array only
        // during the call. Never use a length outside the supplied array.
        let len = unsafe { (self.compile)(self.index, value.as_ptr(), value.len(), negated.into(),
            history.as_ptr(), history.len(), bytes.as_mut_ptr(), bytes.len()) };
        bytes.get(..len as usize).map(<[u8]>::to_vec)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid {} argument", self.name)))
    }

    fn matches(&self, compiled: &[u8], packet: &Packet<'_>) -> Option<bool> {
        let view = View {
            version: packet.version, protocol: packet.protocol, ttl: packet.ttl, ports: packet.ports,
            ip: packet.ip.as_ptr(), ip_len: packet.ip.len(),
            transport: packet.transport.as_ptr(), transport_len: packet.transport.len(),
            payload: packet.payload.as_ptr(), payload_len: packet.payload.len(),
        };
        // SAFETY: v1 takes a read-only view. All slices outlive the call.
        match unsafe { (self.matches)(self.index, compiled.as_ptr(), compiled.len(), &view) } {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }
}

fn text(field: &[u8]) -> io::Result<String> {
    let end = field.iter().position(|&b| b == 0).filter(|&n| n != 0)
        .ok_or_else(|| io::Error::other("empty or unterminated packet keyword field"))?;
    let value = std::str::from_utf8(&field[..end]).map_err(io::Error::other)?;
    if value.contains(['\n', '\r', ';']) { return Err(io::Error::other("invalid packet keyword field")) }
    Ok(value.to_owned())
}

pub(super) fn load(library: &Arc<Library>) -> io::Result<Vec<Arc<dyn Keyword>>> {
    let mut keywords: Vec<Arc<dyn Keyword>> = Vec::new();
    // SAFETY: only trusted modules are loaded. The three signatures must
    // follow suricata-rust.h. Store a library handle with every registration.
    unsafe {
        let Ok(register) = library.get::<Register>(b"sc_keyword_register_v1") else { return Ok(keywords) };
        let compile = *library.get::<Compile>(b"sc_keyword_compile_v1").map_err(io::Error::other)?;
        let matches = *library.get::<Matches>(b"sc_keyword_match_v1").map_err(io::Error::other)?;
        let worker = match (library.get::<WorkerOpen>(b"sc_keyword_worker_open_v1"),
                            library.get::<WorkerClose>(b"sc_keyword_worker_close_v1")) {
            (Ok(open), Ok(close)) => Some((*open, *close)),
            (Err(_), Err(_)) => None,
            _ => return Err(io::Error::other("packet keyword worker hooks must be paired")),
        };
        for index in 0..=256 {
            let mut info = Descriptor { name: [0; 64], description: [0; 256] };
            match register(index, &mut info) {
                0 => return Ok(keywords),
                1 if index < 256 => (),
                _ => return Err(io::Error::other("invalid packet keyword registration")),
            }
            keywords.push(Arc::new(External { worker, _library: Arc::clone(library), index,
                name: text(&info.name)?, description: text(&info.description)?, compile, matches }));
        }
    }
    Err(io::Error::other("too many packet keywords"))
}
