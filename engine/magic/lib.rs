//! Per-worker libmagic context. The native library and database are optional
//! unless file identification has been enabled by the operator.
use libloading::Library;
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::io;
use std::ptr::NonNull;

type Open = unsafe extern "C" fn(c_int) -> *mut c_void;
type Load = unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int;
type Error = unsafe extern "C" fn(*mut c_void) -> *const c_char;
type Buffer = unsafe extern "C" fn(*mut c_void, *const c_void, usize) -> *const c_char;
type Close = unsafe extern "C" fn(*mut c_void);

struct Magic {
    cookie: NonNull<c_void>,
    buffer: Buffer,
    close: Close,
    _library: Library,
}

impl Magic {
    pub fn open(database: Option<&str>) -> io::Result<Self> {
        let path = database.filter(|s| !s.is_empty()).map(CString::new).transpose()?;
        #[cfg(target_os = "macos")]
        const LIBRARY: &str = "libmagic.1.dylib";
        #[cfg(windows)]
        const LIBRARY: &str = "libmagic-1.dll";
        #[cfg(not(any(windows, target_os = "macos")))]
        const LIBRARY: &str = "libmagic.so.1";
        // SAFETY: use the host libmagic ABI, retaining the library until after
        // close. Only the database path is configurable. All symbols resolve
        // before allocating the cookie and a failed load drops it immediately.
        unsafe {
            let library = Library::new(LIBRARY).map_err(io::Error::other)?;
            let open = *library.get::<Open>(b"magic_open").map_err(io::Error::other)?;
            let load = *library.get::<Load>(b"magic_load").map_err(io::Error::other)?;
            let error = *library.get::<Error>(b"magic_error").map_err(io::Error::other)?;
            let buffer = *library.get::<Buffer>(b"magic_buffer").map_err(io::Error::other)?;
            let close = *library.get::<Close>(b"magic_close").map_err(io::Error::other)?;
            let cookie = NonNull::new(open(0)).ok_or_else(|| io::Error::other("magic_open failed"))?;
            let context = Self { cookie, buffer, close, _library: library };
            if load(cookie.as_ptr(), path.as_ref().map_or(std::ptr::null(), |s| s.as_ptr())) != 0 {
                // The result belongs to the still-open cookie.
                let detail = error(cookie.as_ptr());
                let message = if detail.is_null() { "could not load the magic database".to_owned() }
                    else { CStr::from_ptr(detail).to_string_lossy().into_owned() };
                return Err(io::Error::other(format!("magic_load failed: {message}")))
            }
            Ok(context)
        }
    }

    pub fn identify(&mut self, bytes: &[u8]) -> Option<String> {
        if bytes.is_empty() { return None }
        // SAFETY: bytes remains valid for the call. libmagic owns and reuses
        // the result, so copy its NUL-terminated string under the exclusive borrow.
        unsafe {
            let result = (self.buffer)(self.cookie.as_ptr(), bytes.as_ptr().cast(), bytes.len());
            if result.is_null() { return None }
            Some(CStr::from_ptr(result).to_string_lossy().into_owned())
        }
    }
}

impl Drop for Magic {
    fn drop(&mut self) {
        // SAFETY: this is the sole owner of a non-null open cookie.
        unsafe { (self.close)(self.cookie.as_ptr()); }
    }
}

struct Local {
    database: String,
    magic: Magic,
}

thread_local! {
    static LOCAL: std::cell::RefCell<Option<Local>> = const { std::cell::RefCell::new(None) };
}

/// Include the feature in build information only if the runtime library
/// and the default database are usable on this host.
pub fn available() -> bool {
    Magic::open(None).is_ok()
}

/// Check the database before publishing a ruleset or admitting packets.
/// Leave the previous context intact if the replacement cannot be loaded.
pub fn prepare(database: &str) -> io::Result<()> {
    let magic = Magic::open(Some(database))?;
    LOCAL.set(Some(Local { database: database.to_owned(), magic }));
    Ok(())
}

/// Discard this worker's cookie at a ruleset boundary. A new ruleset
/// may refer to a different database at the same path.
pub fn reset() {
    LOCAL.set(None);
}

/// A writer can migrate between workers. Keep each native cookie confined
/// to its creating thread and replace it if the database path changes.
pub fn identify(database: &str, bytes: &[u8]) -> io::Result<Option<String>> {
    LOCAL.with_borrow_mut(|local| {
        if local.as_ref().is_none_or(|slot| slot.database != database) {
            let magic = Magic::open(Some(database))?;
            *local = Some(Local { database: database.to_owned(), magic });
        }
        Ok(local.as_mut().and_then(|slot| slot.magic.identify(bytes)))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_database_path_is_rejected() {
        assert_eq!(Magic::open(Some("a\0b")).err().unwrap().kind(), io::ErrorKind::InvalidInput);
        assert!(Magic::open(Some("/nonexistent/suricata/magic.mgc")).is_err());
    }

    #[test]
    fn failed_reload_preserves_the_worker_context() {
        if prepare("").is_err() { return }
        assert!(prepare("/nonexistent/suricata/magic.mgc").is_err());
        assert!(LOCAL.with_borrow(|slot| slot.as_ref().is_some_and(|local| local.database.is_empty())));
        reset();
        assert!(LOCAL.with_borrow(Option::is_none));
    }

    #[test]
    fn lookup_copies_results_when_available() {
        let Ok(mut magic) = Magic::open(None) else { return };
        assert!(magic.identify(&[]).is_none());
        let text = magic.identify(b"ordinary plain text\n").unwrap();
        let pdf = magic.identify(b"%PDF-1.5\n").unwrap();
        assert!(text.contains("text") && pdf.contains("PDF"));
    }
}

#[cfg(test)]
mod legacy;
