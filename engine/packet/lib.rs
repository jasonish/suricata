//! Linux process and passive capture adapters. libpcap descriptors are
//! borrowed. Each AF_XDP queue owns its descriptor and UMEM mapping.
//! Rust pulls frames and no application callbacks cross this boundary.
#![cfg(target_os = "linux")]

pub mod filter;
pub mod ring;
pub mod trace;
pub mod xdp;

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};

mod device;
pub use device::{interface_mtu, Device, Offload};

/// Adjust the calling thread's nice level relative to its inherited value.
pub fn adjust_nice(increment: i32) -> io::Result<()> {
    // SAFETY: errno is local to the calling thread. Clear it to distinguish
    // a successful new priority of -1 from a failed nice(2) call.
    let result = unsafe {
        *libc::__errno_location() = 0;
        libc::nice(increment)
    };
    if result == -1 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(0) { return Err(error) }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Distribution {
    Flow { defrag: bool },
    RoundRobin,
    Cpu,
    Random,
    Queue,
    Program,
}

impl Distribution {
    fn option(self, group: Option<u16>) -> u32 {
        let mode = match self {
            Self::Flow { defrag } => libc::PACKET_FANOUT_HASH |
                if defrag { libc::PACKET_FANOUT_FLAG_DEFRAG } else { 0 },
            Self::RoundRobin => libc::PACKET_FANOUT_LB,
            Self::Cpu => libc::PACKET_FANOUT_CPU,
            Self::Random => libc::PACKET_FANOUT_RND,
            Self::Queue => libc::PACKET_FANOUT_QM,
            Self::Program => libc::PACKET_FANOUT_EBPF,
        };
        let allocate = if group.is_none() { libc::PACKET_FANOUT_FLAG_UNIQUEID } else { 0 };
        ((mode | allocate) << 16) | u32::from(group.unwrap_or(0))
    }

    /// Join the configured group or have Linux allocate one on the first
    /// socket. Use the returned group number for the remaining sockets.
    pub fn join(self, fd: BorrowedFd<'_>, group: Option<u16>) -> io::Result<u16> {
        let mut value = self.option(group);
        let size = size_of::<u32>() as libc::socklen_t;
        // SAFETY: fd is borrowed for the call and the option is a native
        // u32. The kernel copies exactly size bytes and retains no pointer.
        let rc = unsafe {
            libc::setsockopt(fd.as_raw_fd(), libc::SOL_PACKET, libc::PACKET_FANOUT,
                std::ptr::from_ref(&value).cast(), size)
        };
        if rc != 0 { return Err(io::Error::last_os_error()) }
        if let Some(group) = group { return Ok(group) }
        let mut len = size;
        // SAFETY: len describes the initialized output value, and both
        // addresses are valid and exclusively borrowed until return.
        let rc = unsafe {
            libc::getsockopt(fd.as_raw_fd(), libc::SOL_PACKET, libc::PACKET_FANOUT,
                std::ptr::from_mut(&mut value).cast(), &mut len)
        };
        if rc != 0 { return Err(io::Error::last_os_error()) }
        if len != size {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "short packet fanout option"))
        }
        Ok(value as u16)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsFd;

    #[test]
    fn group_and_flags_are_separate() {
        let flow = Distribution::Flow { defrag: true };
        assert_eq!(Distribution::Program.option(Some(19)), 0x00070013);
        assert_eq!(flow.option(Some(65535)), 0x8000ffff);
        assert_eq!(flow.option(None), 0xa0000000);
        assert_eq!(Distribution::RoundRobin.option(Some(3)), 0x10003);
        assert_eq!(Distribution::Flow { defrag: false }.option(Some(0)), 0);
    }

    #[test]
    fn invalid_socket_is_reported_to_the_owner() {
        let file = std::fs::File::open("/dev/null").unwrap();
        let error = Distribution::Cpu.join(file.as_fd(), None).unwrap_err();
        // A restricted test runner may deny setsockopt before descriptor lookup.
        assert!(matches!(error.raw_os_error(), Some(libc::ENOTSOCK | libc::EPERM)));
        assert!(file.metadata().is_ok());
    }
}
