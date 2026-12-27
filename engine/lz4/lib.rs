//! Streaming frame compression with the installed liblz4. Compressed
//! lengths determine when the PCAP ring rotates, so the library version
//! must match the rest of the deployment.
use libloading::Library;
use std::ffi::{c_uint, c_void};
use std::io::{self, Write};
use std::ptr::{null, null_mut, NonNull};

type Create = unsafe extern "C" fn(*mut *mut c_void, c_uint) -> usize;
type Free = unsafe extern "C" fn(*mut c_void) -> usize;
type IsError = unsafe extern "C" fn(usize) -> c_uint;
type Bound = unsafe extern "C" fn(usize, *const c_void) -> usize;
type Output = unsafe extern "C" fn(*mut c_void, *mut c_void, usize, *const c_void) -> usize;
type Update = unsafe extern "C" fn(*mut c_void, *mut c_void, usize, *const c_void, usize, *const c_void) -> usize;

struct Api {
    create: Create,
    free: Free,
    is_error: IsError,
    bound: Bound,
    begin: Output,
    update: Update,
    flush: Output,
    end: Output,
    _library: Library,
}

impl Api {
    fn load() -> io::Result<Self> {
        #[cfg(target_os = "macos")]
        const NAME: &str = "liblz4.1.dylib";
        #[cfg(windows)]
        const NAME: &str = "liblz4.dll";
        #[cfg(not(any(windows, target_os = "macos")))]
        const NAME: &str = "liblz4.so.1";
        // SAFETY: the fixed library and signatures use the public LZ4F
        // ABI. The handle outlives every function pointer and context.
        unsafe {
            let lib = Library::new(NAME).map_err(io::Error::other)?;
            Ok(Self {
                create: *lib.get(b"LZ4F_createCompressionContext").map_err(io::Error::other)?,
                free: *lib.get(b"LZ4F_freeCompressionContext").map_err(io::Error::other)?,
                is_error: *lib.get(b"LZ4F_isError").map_err(io::Error::other)?,
                bound: *lib.get(b"LZ4F_compressBound").map_err(io::Error::other)?,
                begin: *lib.get(b"LZ4F_compressBegin").map_err(io::Error::other)?,
                update: *lib.get(b"LZ4F_compressUpdate").map_err(io::Error::other)?,
                flush: *lib.get(b"LZ4F_flush").map_err(io::Error::other)?,
                end: *lib.get(b"LZ4F_compressEnd").map_err(io::Error::other)?,
                _library: lib,
            })
        }
    }

    fn check(&self, code: usize) -> io::Result<usize> {
        // SAFETY: every size_t is valid, including LZ4F error values.
        if unsafe { (self.is_error)(code) } == 0 { Ok(code) }
        else { Err(io::Error::other(format!("LZ4 frame error {code}"))) }
    }
}

pub fn available() -> bool { Api::load().is_ok() }

struct Context {
    api: Api,
    handle: NonNull<c_void>,
}

// SAFETY: LZ4F_createCompressionContext uses the library's ordinary heap
// allocator. The context has no thread affinity and no borrowed source or
// destination buffers. Ownership may move, but every call (including free)
// still requires exclusive access. Encoder<W> also requires W: Send.
unsafe impl Send for Context {}

impl Drop for Context {
    fn drop(&mut self) {
        // SAFETY: the encoder owns this context exclusively and frees
        // it exactly once, including after a failed write or finish.
        unsafe { (self.api.free)(self.handle.as_ptr()); }
    }
}

pub struct Encoder<W> {
    context: Context,
    buffer: Vec<u8>,
    output: W,
    written: usize,
    failed: bool,
}

const CHUNK: usize = 256 * 1024;

impl<W: Write> Encoder<W> {
    pub fn new(output: W) -> io::Result<Self> {
        let api = Api::load()?;
        let mut ptr = null_mut();
        // SAFETY: LZ4F_VERSION is 100. On success the API returns an
        // owned context through the supplied out-pointer.
        api.check(unsafe { (api.create)(&mut ptr, 100) })?;
        let handle = NonNull::new(ptr).ok_or_else(|| io::Error::other("missing LZ4 context"))?;
        let context = Context { api, handle };
        // SAFETY: null preferences request the library's worst-case bound.
        let bound = context.api.check(unsafe { (context.api.bound)(CHUNK, null()) })?;
        let mut this = Self { context, buffer: vec![0; bound.max(19)], output, written: 0, failed: false };
        // The reference starts frames with null preferences, including
        // when lz4-level or lz4-checksum appears in the configuration.
        this.emit(this.context.api.begin)?;
        this.written = 0;
        Ok(this)
    }

    /// Compressed body bytes emitted, excluding the frame header.
    pub fn written(&self) -> usize { self.written }

    fn ready(&self) -> io::Result<()> {
        if self.failed { Err(io::Error::other("LZ4 frame already failed")) } else { Ok(()) }
    }

    fn emit(&mut self, op: Output) -> io::Result<()> {
        self.ready()?;
        // SAFETY: begin, flush and end each receive the live, exclusively
        // borrowed context, a writable buffer and default options.
        let size = unsafe { op(self.context.handle.as_ptr(), self.buffer.as_mut_ptr().cast(),
            self.buffer.len(), null()) };
        self.save(size)
    }

    fn save(&mut self, size: usize) -> io::Result<()> {
        self.failed = true;
        let n = self.context.api.check(size)?;
        self.output.write_all(&self.buffer[..n])?;
        self.written += n;
        self.failed = false;
        Ok(())
    }

    /// Finish exactly one frame. Callers must check this before rotation.
    pub fn finish(mut self) -> io::Result<W> {
        self.emit(self.context.api.end)?;
        self.output.flush()?;
        Ok(self.output)
    }
}

impl<W: Write> Write for Encoder<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.ready()?;
        if bytes.is_empty() { return Ok(0) }
        let n = bytes.len().min(CHUNK);
        // SAFETY: the non-overlapping slices are valid for the call and
        // the output buffer covers CHUNK. Null options leave stableSrc
        // unset, so the library may not retain the borrowed input.
        let size = unsafe { (self.context.api.update)(self.context.handle.as_ptr(),
            self.buffer.as_mut_ptr().cast(), self.buffer.len(), bytes.as_ptr().cast(), n, null()) };
        self.save(size)?;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.emit(self.context.api.flush)?;
        self.output.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_frame_and_footer() -> io::Result<()> {
        if !available() { return Ok(()) }
        let mut encoder = Encoder::new(Vec::new())?;
        encoder.write_all(b"pcap")?;
        assert_eq!(encoder.written(), 0);
        let bytes = encoder.finish()?;
        assert_eq!(bytes, [4, 34, 77, 24, 64, 64, 192, 4, 0, 0, 128, 112, 99, 97, 112, 0, 0, 0, 0]);
        Ok(())
    }

    #[test]
    fn move_open_frame_between_threads() -> io::Result<()> {
        if !available() { return Ok(()) }
        let mut encoder = Encoder::new(Vec::new())?;
        encoder.write_all(b"pc")?;
        let bytes = std::thread::spawn(move || {
            encoder.write_all(b"ap")?;
            encoder.finish()
        }).join().unwrap()?;
        let mut local = Encoder::new(Vec::new())?;
        local.write_all(b"pcap")?;
        assert_eq!(bytes, local.finish()?);
        Ok(())
    }

    #[test]
    fn failed_output_cannot_resume_frame() -> io::Result<()> {
        if !available() { return Ok(()) }
        let mut storage = [0; 7];
        let mut encoder = Encoder::new(&mut storage[..])?;
        assert!(encoder.write_all(&vec![1; CHUNK]).is_err());
        assert!(encoder.write(b"more").is_err());
        assert!(encoder.finish().is_err());
        Ok(())
    }
}
