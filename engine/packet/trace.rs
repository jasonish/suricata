//! Scoped unexpected signal reporting for a standalone Linux process.
//! The kernel calls the local unwind adapter directly on the faulting thread.

pub const AVAILABLE: bool = cfg!(local_unwind);

#[cfg(not(local_unwind))]
pub struct Handlers;

#[cfg(not(local_unwind))]
pub fn install() -> std::io::Result<Option<Handlers>> { Ok(None) }

#[cfg(local_unwind)]
pub use supported::{install, Handlers};

#[cfg(local_unwind)]
mod supported {
    use std::io;
    use std::sync::atomic::{AtomicBool, Ordering};

    static ACTIVE: AtomicBool = AtomicBool::new(false);

    unsafe extern "C" {
        fn SCFatalSignal(sig: libc::c_int, info: *mut libc::siginfo_t, context: *mut libc::c_void);
    }

    pub struct Handlers(Vec<(libc::c_int, libc::sigaction)>);

    fn disposition(sig: libc::c_int, action: Option<&libc::sigaction>) -> io::Result<libc::sigaction> {
        let mut old = std::mem::MaybeUninit::uninit();
        // SAFETY: a null action requests a query. The kernel fills the
        // previous action on success and retains no pointers to our storage.
        let result = unsafe {
            libc::sigaction(sig, action.map_or(std::ptr::null(), std::ptr::from_ref), old.as_mut_ptr())
        };
        if result < 0 { return Err(io::Error::last_os_error()) }
        // SAFETY: sigaction succeeded with a non-null output pointer.
        Ok(unsafe { old.assume_init() })
    }

    pub fn install() -> io::Result<Option<Handlers>> {
        let entries = Vec::with_capacity(2);
        if ACTIVE.swap(true, Ordering::AcqRel) {
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, "signal handlers already installed"))
        }
        let mut guard = Handlers(entries);
        // SAFETY: Linux sigaction has a valid all-zero representation.
        // The handler has the three-argument ABI selected by SA_SIGINFO
        // and is statically linked for the lifetime of this process.
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = SCFatalSignal as *const () as usize;
        action.sa_flags = libc::SA_SIGINFO | libc::SA_RESETHAND | libc::SA_ONSTACK;
        for sig in [libc::SIGABRT, libc::SIGSEGV] {
            guard.0.push((sig, disposition(sig, Some(&action))?));
        }
        Ok(Some(guard))
    }

    impl Drop for Handlers {
        fn drop(&mut self) {
            for (sig, old) in self.0.drain(..).rev() {
                if disposition(sig, None).is_ok_and(|a| a.sa_sigaction == SCFatalSignal as *const () as usize) {
                    let _ = disposition(sig, Some(&old));
                }
            }
            ACTIVE.store(false, Ordering::Release);
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn scoped_handlers_restore_dispositions() {
            // Isolate the process-wide changes from unrelated tests.
            if std::env::var_os("SC_TEST_TRACE_CHILD").is_none() {
                let child = std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", "trace::supported::tests::scoped_handlers_restore_dispositions"])
                    .env("SC_TEST_TRACE_CHILD", "1").output().unwrap();
                assert!(child.status.success(), "{}", String::from_utf8_lossy(&child.stderr));
                assert!(String::from_utf8_lossy(&child.stdout).contains("1 passed"));
                return
            }
            let handlers = || [libc::SIGABRT, libc::SIGSEGV].map(|sig|
                disposition(sig, None).unwrap().sa_sigaction);
            let previous = handlers();
            let guard = install().unwrap().unwrap();
            assert_eq!(handlers(), [SCFatalSignal as *const () as usize; 2]);
            assert!(install().is_err());
            drop(guard);
            assert_eq!(handlers(), previous);
        }

        #[test]
        fn snapshot_uses_a_bounded_buffer() {
            unsafe extern "C" {
                fn SCFormatTrace(sig: libc::c_int, context: *mut libc::c_void, out: *mut u8, size: usize) -> usize;
            }
            let mut bytes = [0u8; 4096];
            for size in [3, 4, 44, bytes.len()] {
                // SAFETY: null selects the current stack. The output is
                // writable up to size. No signal is raised in this test.
                let len = unsafe {
                    SCFormatTrace(libc::SIGSEGV, std::ptr::null_mut(), bytes.as_mut_ptr(), size)
                };
                assert!(len <= size);
                if size < 4 { assert_eq!(len, 0); continue }
                if size < bytes.len() {
                    assert!(bytes[..len].ends_with(b"...\n"));
                } else {
                    assert!(bytes[..len].starts_with(b"Error: suricata: stacktrace:sig 11:"));
                    assert_eq!(bytes[len - 1], b'\n');
                }
            }
        }
    }
}
