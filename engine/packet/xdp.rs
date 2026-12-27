//! AF_XDP receive queue, exclusively owned by a single capture worker.
//! libxdp manages the program and map associated with the socket.
use std::io;
use std::os::fd::{AsFd, BorrowedFd, RawFd};

pub const AVAILABLE: bool = cfg!(af_xdp);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(i32)]
pub enum Mode { #[default] Auto, Skb, Driver }

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(i32)]
pub enum Binding { #[default] Auto, Copy, ZeroCopy }

#[derive(Clone, Copy, Debug, Default)]
pub struct Settings {
    pub mode: Mode,
    pub binding: Binding,
    pub unaligned: bool,
    pub promisc: bool,
}

pub struct Queue {
    fd: RawFd,
    #[cfg(af_xdp)]
    handle: std::ptr::NonNull<libc::c_void>,
    #[cfg(af_xdp)]
    data: Box<[u8; 4096]>,
}

impl AsFd for Queue {
    fn as_fd(&self) -> BorrowedFd<'_> {
        // SAFETY: libxdp keeps the fd open until this queue is dropped.
        unsafe { BorrowedFd::borrow_raw(self.fd) }
    }
}

#[cfg(af_xdp)]
mod native {
    use super::*;
    use libc::{c_char, c_int, c_void};
    use std::ffi::CString;
    use std::ptr::NonNull;

    unsafe extern "C" {
        fn SCAfxdpOpen(out: *mut *mut c_void, name: *const c_char, id: u32, mode: c_int,
                       binding: c_int, unaligned: c_int, promisc: c_int) -> c_int;
        fn SCAfxdpClose(queue: *mut c_void);
        fn SCAfxdpRecv(queue: *mut c_void, dest: *mut u8, capacity: usize) -> c_int;
        fn SCAfxdpDrops(fd: c_int, drops: *mut u64) -> c_int;
    }

    // SAFETY: all rings are owned by the queue. They can move to a worker
    // but cannot be shared or polled concurrently.
    unsafe impl Send for Queue {}

    fn check(status: c_int) -> io::Result<c_int> {
        if status < 0 { Err(io::Error::from_raw_os_error(-status)) } else { Ok(status) }
    }

    impl Queue {
        pub fn open(name: &str, id: u32, settings: Settings) -> io::Result<Self> {
            let iface = CString::new(name)?;
            let mut ptr = std::ptr::null_mut();
            // SAFETY: open borrows the interface name for setup only and
            // initializes one opaque handle, releasing partial state on error.
            let fd = check(unsafe { SCAfxdpOpen(&mut ptr, iface.as_ptr(), id, settings.mode as i32,
                settings.binding as i32, settings.unaligned.into(), settings.promisc.into()) })?;
            let handle = NonNull::new(ptr).ok_or_else(|| io::Error::other("missing AF_XDP handle"))?;
            Ok(Self { fd, handle, data: Box::new([0; 4096]) })
        }

        pub fn receive(&mut self) -> io::Result<Option<&[u8]>> {
            // SAFETY: our live queue is exclusively borrowed. The adapter
            // copies at most the supplied capacity and never retains dest.
            let n = check(unsafe {
                SCAfxdpRecv(self.handle.as_ptr(), self.data.as_mut_ptr(), self.data.len())
            })? as usize;
            Ok((n != 0).then_some(&self.data[..n]))
        }

        pub fn drops(&self) -> io::Result<u64> {
            let mut value = 0;
            // SAFETY: this is the queue's live fd and a writable u64.
            check(unsafe { SCAfxdpDrops(self.fd, &mut value) })?;
            Ok(value)
        }
    }

    impl Drop for Queue {
        fn drop(&mut self) {
            // SAFETY: this is the unique handle returned by SCAfxdpOpen.
            unsafe { SCAfxdpClose(self.handle.as_ptr()) }
        }
    }
}

#[cfg(not(af_xdp))]
impl Queue {
    pub fn open(_: &str, _: u32, _: Settings) -> io::Result<Self> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "AF_XDP not enabled"))
    }

    pub fn receive(&mut self) -> io::Result<Option<&[u8]>> { unreachable!() }
    pub fn drops(&self) -> io::Result<u64> { unreachable!() }
}

impl Queue {
    pub fn busy_poll(&self, time: i32, budget: i32) -> io::Result<()> {
        for (option, value) in [(libc::SO_PREFER_BUSY_POLL, 1), (libc::SO_BUSY_POLL, time),
                (libc::SO_BUSY_POLL_BUDGET, budget)] {
            // SAFETY: SO_* options here take an int by value via optval.
            let rc = unsafe { libc::setsockopt(self.fd, libc::SOL_SOCKET, option,
                std::ptr::from_ref(&value).cast(), std::mem::size_of_val(&value) as libc::socklen_t) };
            if rc != 0 { return Err(io::Error::last_os_error()) }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(af_xdp)]
    #[test]
    fn receive_recycles_frames_and_preserves_slots_on_retry() {
        #[link(name = "suricata_xsk_test", kind = "static")]
        unsafe extern "C" {
            fn SCAfxdpTestRings() -> libc::c_int;
        }
        // SAFETY: no arguments, kernel resources or shared state. The C
        // fixture returns the failing line number or zero.
        assert_eq!(unsafe { SCAfxdpTestRings() }, 0);
    }

    #[test]
    fn invalid_interface_does_not_open_a_socket() {
        let error = Queue::open("", 0, Settings::default()).err().unwrap();
        if AVAILABLE { assert_eq!(error.raw_os_error(), Some(libc::ENODEV)); }
        else { assert_eq!(error.kind(), io::ErrorKind::Unsupported); }
        assert!(Queue::open("lo\0alias", 0, Settings::default()).is_err());
    }
}
