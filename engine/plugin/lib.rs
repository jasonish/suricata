//! Native capture and EVE destinations. Only load trusted modules from operator configuration.
use libloading::Library;
use std::ffi::{c_int, c_void};
use std::io::{self, Write};
use std::path::Path;
use std::sync::Arc;

type Open = unsafe extern "C" fn(*const u8, usize) -> *mut c_void;
type Record = unsafe extern "C" fn(*mut c_void, *const u8, usize) -> c_int;
type Close = unsafe extern "C" fn(*mut c_void) -> c_int;

type CaptureOpen = unsafe extern "C" fn(*const u8, usize, *const u8, usize, *mut u32) -> *mut c_void;
type Next = unsafe extern "C" fn(*mut c_void, *mut u8, usize, *mut i64) -> c_int;

pub mod api;
pub mod protocol;
pub mod keyword;
pub mod storage;

type LoggerOpen = unsafe extern "C" fn() -> *mut c_void;
type Observe = unsafe extern "C" fn(*mut c_void, *const api::Observation, *const u8, usize) -> c_int;
type Enrich = unsafe extern "C" fn(*mut c_void, u64, *const u8, usize, *mut u8, usize) -> isize;

#[derive(Clone, Copy)]
struct Hooks {
    open: LoggerOpen,
    observe: Option<Observe>,
    enrich: Option<Enrich>,
    close: Close,
}

/// All callbacks for this logger run on its opening thread. A plugin can
/// keep per-worker state in its opaque context and use flow IDs for storage.
pub struct Logger {
    _library: Arc<Library>,
    state: *mut c_void,
    hooks: Hooks,
    buffer: Vec<u8>,
}

impl Logger {
    pub fn observe(&mut self, event: &api::Observation, data: &[u8]) -> io::Result<()> {
        if let Some(call) = self.hooks.observe {
            // Both the fixed record and the binary span live through the call.
            if unsafe { call(self.state, event, data.as_ptr(), data.len()) } != 0 {
                return Err(io::Error::other("logger event failed"));
            }
        }
        Ok(())
    }

    pub fn enriches(&self) -> bool { self.hooks.enrich.is_some() }

    pub fn enrich(&mut self, id: u64, event: &[u8]) -> io::Result<&[u8]> {
        let Some(call) = self.hooks.enrich else { return Ok(&[]) };
        self.buffer.resize(65536, 0);
        // Never let the plugin's result length expose bytes outside the buffer.
        let len = unsafe { call(self.state, id, event.as_ptr(), event.len(),
            self.buffer.as_mut_ptr(), self.buffer.len()) };
        self.buffer.get(..len as usize).ok_or_else(|| io::Error::other("invalid logger enrichment length"))
    }

    pub fn finish(mut self) -> io::Result<()> { self.shutdown() }

    fn shutdown(&mut self) -> io::Result<()> {
        let state = std::mem::replace(&mut self.state, std::ptr::null_mut());
        if !state.is_null() && unsafe { (self.hooks.close)(state) } != 0 {
            return Err(io::Error::other("logger shutdown failed"));
        }
        Ok(())
    }
}

impl Drop for Logger {
    fn drop(&mut self) { let _ = self.shutdown(); }
}

pub struct Module {
    pub protocol: Option<protocol::Protocol>,
    pub keywords: Vec<Arc<dyn keyword::Keyword>>,
    hooks: Option<Hooks>,
    library: Arc<Library>,
    output: Option<(Open, Record, Close)>,
    input: Option<(CaptureOpen, Next, Close)>,
}

pub struct Destination {
    _library: Arc<Library>,
    state: *mut c_void,
    write: Record,
    close: Close,
    pending: Vec<u8>,
}

impl Module {
    pub fn load(path: &Path) -> io::Result<Self> {
        if !path.is_absolute() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "expected absolute plugin path"));
        }
        // The trusted module implements the v1 header. Resolve every symbol
        // before initializing and keep the library alive past the final close.
        unsafe {
            let library = Library::new(path).map_err(io::Error::other)?;
            let output = if let Ok(open) = library.get::<Open>(b"sc_eve_open_v1") {
                let write = *library.get::<Record>(b"sc_eve_write_v1").map_err(io::Error::other)?;
                let close = *library.get::<Close>(b"sc_eve_close_v1").map_err(io::Error::other)?;
                Some((*open, write, close))
            } else { None };
            let input = if let Ok(open) = library.get::<CaptureOpen>(b"sc_capture_open_v1") {
                let next = *library.get::<Next>(b"sc_capture_next_v1").map_err(io::Error::other)?;
                let close = *library.get::<Close>(b"sc_capture_close_v1").map_err(io::Error::other)?;
                Some((*open, next, close))
            } else { None };
            let hooks = if let Ok(open) = library.get::<LoggerOpen>(b"sc_logger_open_v1") {
                let observe = library.get::<Observe>(b"sc_logger_event_v1").ok().map(|symbol| *symbol);
                let enrich = library.get::<Enrich>(b"sc_logger_enrich_v1").ok().map(|symbol| *symbol);
                if observe.is_none() && enrich.is_none() {
                    return Err(io::Error::other("logger needs an event or enrichment handler"));
                }
                let close = *library.get::<Close>(b"sc_logger_close_v1").map_err(io::Error::other)?;
                Some(Hooks { open: *open, observe, enrich, close })
            } else { None };
            let library = Arc::new(library);
            let protocol = protocol::Protocol::load(&library)?;
            let keywords = keyword::load(&library)?;
            if input.is_none() && output.is_none() && hooks.is_none() && protocol.is_none() && keywords.is_empty() {
                return Err(io::Error::other("no supported plugin interface"));
            }
            Ok(Self { library, input, output, hooks, protocol, keywords })
        }
    }

    pub fn logger(&self) -> io::Result<Option<Logger>> {
        let Some(hooks) = self.hooks else { return Ok(None) };
        let state = unsafe { (hooks.open)() };
        if state.is_null() { return Err(io::Error::other("logger initialization failed")) }
        Ok(Some(Logger { _library: self.library.clone(), hooks, state, buffer: Vec::new() }))
    }

    pub fn open(&self, name: &str) -> Option<Destination> {
        // The plugin borrows the name for this call. Each accepted output
        // owns a context and keeps the module loaded until after close.
        let (open, write, close) = self.output?;
        let state = unsafe { open(name.as_ptr(), name.len()) };
        if state.is_null() { return None }
        Some(Destination { _library: Arc::clone(&self.library), state, write,
            close, pending: Vec::new() })
    }

    pub fn capture(&self, name: &str, args: &str) -> Option<Capture> {
        let (open, next, close) = self.input?;
        let mut link = u32::MAX;
        // Both strings and the link output slot are borrowed only during open.
        let state = unsafe { open(name.as_ptr(), name.len(), args.as_ptr(), args.len(), &mut link) };
        if state.is_null() { return None }
        Some(Capture { _library: Arc::clone(&self.library), state, next, close, link,
            buffer: vec![0; 262144] })
    }
}

pub enum Packet<'a> {
    Frame(i64, &'a [u8]),
    Idle,
    End,
}

pub struct Capture {
    _library: Arc<Library>,
    state: *mut c_void,
    next: Next,
    close: Close,
    pub link: u32,
    buffer: Vec<u8>,
}

impl Capture {
    pub fn receive(&mut self) -> io::Result<Packet<'_>> {
        if self.state.is_null() { return Ok(Packet::End) }
        let mut micros = 0;
        // The plugin writes into a fixed host allocation and must honor capacity.
        let size = unsafe { (self.next)(self.state, self.buffer.as_mut_ptr(), self.buffer.len(), &mut micros) };
        match size {
            0 => { self.shutdown()?; Ok(Packet::End) }
            -2 => Ok(Packet::Idle),
            n if n > 0 && n as usize <= self.buffer.len() =>
                Ok(Packet::Frame(micros, &self.buffer[..n as usize])),
            _ => Err(io::Error::other("capture plugin returned an error or invalid length")),
        }
    }

    pub fn shutdown(&mut self) -> io::Result<()> {
        let state = std::mem::replace(&mut self.state, std::ptr::null_mut());
        // Each accepted capture context is closed once, before unloading.
        if !state.is_null() && unsafe { (self.close)(state) } != 0 {
            return Err(io::Error::other("capture plugin shutdown failed"));
        }
        Ok(())
    }
}

impl Drop for Capture {
    fn drop(&mut self) { let _ = self.shutdown(); }
}

impl Destination {
    pub fn finish(mut self) -> io::Result<()> {
        self.flush()?;
        self.shutdown()
    }

    fn shutdown(&mut self) -> io::Result<()> {
        let state = std::mem::replace(&mut self.state, std::ptr::null_mut());
        // A successful open transfers one context, consumed exactly once.
        if !state.is_null() && unsafe { (self.close)(state) } != 0 {
            return Err(io::Error::other("plugin shutdown failed"));
        }
        Ok(())
    }
}

impl Write for Destination {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        // Rust formatting can split a single JSON object across many writes.
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            self.pending.extend_from_slice(&buf[..pos]);
            // The module borrows a complete record for the duration of this call.
            let rc = unsafe { (self.write)(self.state, self.pending.as_ptr(), self.pending.len()) };
            self.pending.clear();
            if rc != 0 { return Err(io::Error::other("plugin rejected EVE record")); }
            Ok(pos + 1)
        } else {
            self.pending.extend_from_slice(buf);
            Ok(buf.len())
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.pending.is_empty() { Ok(()) } else { Err(io::Error::other("incomplete EVE record")) }
    }
}

impl Drop for Destination {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}
