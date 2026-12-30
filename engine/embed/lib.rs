//! Synchronous C boundary for the command and host-supplied packet APIs.
use std::ffi::{c_char, c_int, c_void, CStr, OsString};
use suricata::host::{Action, Session};

mod ffi;
#[path = "../../rust/src/utils/ipaddr.rs"]
pub mod ipaddr;
#[path = "../../rust/src/utils/duration.rs"]
pub mod duration;

// Copy before passing arguments to a worker. Preserve Unix file names verbatim.
unsafe fn arguments(argc: c_int, argv: *const *const c_char) -> Option<Vec<OsString>> {
    if argc < 1 || argv.is_null() { return None }
    let mut args = Vec::new();
    for index in 0..argc {
        // SAFETY: the caller guarantees this slot and its string are readable.
        let arg = unsafe { *argv.add(index as usize) };
        if arg.is_null() { return None }
        let arg = unsafe { CStr::from_ptr(arg) };
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            args.push(std::ffi::OsStr::from_bytes(arg.to_bytes()).to_owned());
        }
        #[cfg(not(unix))]
        args.push(OsString::from(arg.to_str().ok()?));
    }
    Some(args)
}

/// Run the command without exiting the host process.
///
/// # Safety
/// For positive argc, argv must address argc readable pointers. Each non-null
/// pointer must refer to an immutable NUL-terminated string until return.
#[no_mangle]
pub unsafe extern "C" fn sc_run_v1(argc: c_int, argv: *const *const c_char) -> c_int {
    std::panic::catch_unwind(|| {
        let Some(args) = (unsafe { arguments(argc, argv) }) else { return 1 };
        match suricata::run_from(args) {
            Ok(()) => 0,
            Err(error) => {
                eprintln!("Error: {error:#}");
                1
            }
        }
    }).unwrap_or(1)
}

#[repr(C)]
pub struct Device {
    name: *const c_char,
    link: u32,
}

#[repr(C)]
pub struct Packet {
    device: u32,
    timestamp_us: i64,
    data: *mut u8,
    caplen: u32,
    wire_len: u32,
}

#[repr(C)]
pub struct Verdict {
    alerts: u64,
    mark: u32,
    mask: u32,
    blocked: u8,
    replaced: u8,
}

#[repr(C)]
pub struct RateChange {
    gid: u32,
    sid: u32,
    rev: u32,
    original: u32,
    proposed: u32,
}

type RateFilter = unsafe extern "C" fn(*mut c_void, *const RateChange) -> u32;

fn action_code(action: Action) -> u32 {
    match action {
        Action::Alert => 1,
        Action::Drop => 2,
        Action::Pass => 3,
    }
}

/// Start a packet session. Returns an owned opaque handle or NULL.
///
/// # Safety
/// Argument pointers have the same requirements as sc_run_v1. Devices points
/// to count readable records with immutable NUL-terminated UTF-8 names.
/// No input pointers are retained past return.
#[no_mangle]
pub unsafe extern "C" fn sc_worker_open_v1(argc: c_int, argv: *const *const c_char,
                                          devices: *const Device, count: usize) -> *mut Session {
    std::panic::catch_unwind(|| {
        let args = unsafe { arguments(argc, argv) }?;
        if devices.is_null() || count == 0 || count > u16::MAX as usize { return None }
        let mut registered = Vec::with_capacity(count);
        for device in unsafe { std::slice::from_raw_parts(devices, count) } {
            if device.name.is_null() { return None }
            let name = unsafe { CStr::from_ptr(device.name) }.to_str().ok()?;
            registered.push((name.to_owned(), device.link));
        }
        match Session::open(args, registered) {
            Ok(worker) => Some(Box::into_raw(Box::new(worker))),
            Err(error) => {
                eprintln!("Worker startup failed: {error:#}");
                None
            }
        }
    }).ok().flatten().unwrap_or(std::ptr::null_mut())
}

/// Submit one frame and wait for its verdict. On failure the host must not
/// use the output. Caller-owned bytes change only for accepted replacements.
///
/// # Safety
/// The worker must be live and exclusively borrowed. Packet must be readable.
/// Its buffer (caplen bytes) and the verdict storage must be writable and
/// disjoint from all other arguments. The optional callback may access its
/// user state only and must not unwind or reenter this worker.
#[no_mangle]
pub unsafe extern "C" fn sc_worker_packet_v1(worker: *mut Session, packet: *const Packet,
        output: *mut Verdict, rate: Option<RateFilter>, user: *mut c_void) -> c_int {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if worker.is_null() || packet.is_null() || output.is_null() { return 1 }
        let worker = unsafe { &mut *worker };
        let packet = unsafe { &*packet };
        if packet.data.is_null() || packet.caplen == 0 || packet.caplen > packet.wire_len ||
                packet.caplen as usize > isize::MAX as usize { return 1 }
        let data = unsafe { std::slice::from_raw_parts_mut(packet.data, packet.caplen as usize) };
        let result = worker.process(packet.device as usize, packet.timestamp_us, data,
            packet.wire_len as usize, |change| {
                let Some(call) = rate else { return change.proposed };
                let request = RateChange { gid: change.gid, sid: change.sid, rev: change.rev,
                    original: action_code(change.original), proposed: action_code(change.proposed) };
                match unsafe { call(user, &request) } {
                    1 => Action::Alert,
                    2 => Action::Drop,
                    3 => Action::Pass,
                    _ => change.proposed,
                }
            });
        match result {
            Ok(v) => {
                unsafe { output.write(Verdict {
                    alerts: v.alerts, mark: v.mark, mask: v.mask,
                    blocked: v.blocked.into(), replaced: v.replaced.into(),
                }); }
                0
            }
            Err(error) => {
                eprintln!("Packet processing failed: {error:#}");
                1
            }
        }
    })).unwrap_or(1)
}

/// Drain and consume the session, including on error.
///
/// # Safety
/// Worker is NULL or the unique live handle returned by sc_worker_open_v1.
/// It may not be used again after this call.
#[no_mangle]
pub unsafe extern "C" fn sc_worker_close_v1(worker: *mut Session) -> c_int {
    if worker.is_null() { return 1 }
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let worker = unsafe { Box::from_raw(worker) };
        match worker.close() {
            Ok(()) => 0,
            Err(error) => {
                eprintln!("Worker shutdown failed: {error:#}");
                1
            }
        }
    })).unwrap_or(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_arguments_and_repeated_calls() {
        let name = c"suricata".as_ptr();
        let id = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("sc-embed-{}-{id}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = std::ffi::CString::new(dir.as_os_str().as_encoded_bytes()).unwrap();
        let good = [name, c"-T".as_ptr(), c"-l".as_ptr(), path.as_ptr()];
        let invalid = [name, std::ptr::null()];
        unsafe {
            assert_eq!(sc_run_v1(0, std::ptr::null()), 1);
            assert_eq!(sc_run_v1(2, invalid.as_ptr()), 1);
            assert_eq!(sc_run_v1(good.len() as c_int, good.as_ptr()), 0);
            assert_eq!(sc_run_v1(good.len() as c_int, good.as_ptr()), 0);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}
