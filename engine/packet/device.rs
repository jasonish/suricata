//! Linux network interface queries and capture offload settings.
//! Operations use the same network namespace for the lifetime of the socket.
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

fn socket() -> io::Result<OwnedFd> {
    // SAFETY: socket takes only integer constants. A successful call
    // returns a new descriptor, transferred to OwnedFd exactly once.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd == -1 { return Err(io::Error::last_os_error()) }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn request(name: &str) -> libc::ifreq {
    // SAFETY: zero initializes a valid ifreq including the terminating
    // NUL in the fixed-size interface name.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (dst, src) in request.ifr_name.iter_mut().zip(name.bytes().take(libc::IFNAMSIZ - 1)) {
        *dst = src as libc::c_char;
    }
    request
}

/// Query the MTU in the calling thread's network namespace. The socket
/// is never bound or connected and is closed on all return paths.
pub fn interface_mtu(name: &str) -> io::Result<i32> {
    let socket = socket()?;
    let mut request = request(name);
    // SAFETY: SIOCGIFMTU expects a writable ifreq on this datagram
    // socket and initializes the MTU member of its union on success.
    unsafe {
        if libc::ioctl(socket.as_raw_fd(), libc::SIOCGIFMTU, &mut request) == -1 {
            return Err(io::Error::last_os_error())
        }
        Ok(request.ifr_ifru.ifru_mtu)
    }
}

/// Only the paired ethtool_value get/set commands in linux/ethtool.h.
/// The set commands for this subset immediately follow their getters.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u32)]
pub enum Offload {
    RxChecksum = 0x14,
    TxChecksum = 0x16,
    ScatterGather = 0x18,
    Tso = 0x1e,
    Gso = 0x23,
    Lro = 0x25, // ETHTOOL_GFLAGS, shares a bitmap with other options
    Gro = 0x2b,
}

const ETH_FLAG_LRO: u32 = 1 << 15;

#[repr(C)]
struct Value {
    cmd: u32,
    data: u32,
}

fn index(socket: &OwnedFd, name: &str) -> io::Result<i32> {
    let mut request = request(name);
    // SAFETY: SIOCGIFINDEX writes the index member of the ifreq union.
    unsafe {
        if libc::ioctl(socket.as_raw_fd(), libc::SIOCGIFINDEX, &mut request) == -1 {
            return Err(io::Error::last_os_error())
        }
        Ok(request.ifr_ifru.ifru_ifindex)
    }
}

/// Control descriptor kept separate from capture handles owned by workers.
pub struct Device {
    socket: OwnedFd,
    name: String,
    index: i32,
}

impl Device {
    pub fn open(name: &str) -> io::Result<Self> {
        // Do not truncate or strip an address alias for a settings change.
        if name.is_empty() || name.len() >= libc::IFNAMSIZ || name.contains(['\0', ':']) {
            return Err(io::Error::from(io::ErrorKind::InvalidInput))
        }
        let socket = socket()?;
        let index = index(&socket, name)?;
        Ok(Self { socket, name: name.to_owned(), index })
    }

    pub(crate) fn capture_info(&self) -> io::Result<(i32, bool)> {
        let mut req = request(&self.name);
        // SAFETY: SIOCGIFFLAGS initializes ifru_flags on success.
        let flags = unsafe {
            if libc::ioctl(self.socket.as_raw_fd(), libc::SIOCGIFFLAGS, &mut req) == -1 {
                return Err(io::Error::last_os_error())
            }
            req.ifr_ifru.ifru_flags as i32
        };
        if flags & (libc::IFF_UP | libc::IFF_RUNNING) == 0 {
            return Err(io::Error::from_raw_os_error(libc::ENETDOWN))
        }
        Ok((self.index, flags & libc::IFF_LOOPBACK != 0))
    }

    pub fn ethernet(&self) -> io::Result<bool> {
        let mut request = request(&self.name);
        // SAFETY: SIOCGIFHWADDR initializes ifru_hwaddr on success.
        unsafe {
            if libc::ioctl(self.socket.as_raw_fd(), libc::SIOCGIFHWADDR, &mut request) == -1 {
                return Err(io::Error::last_os_error())
            }
            Ok(matches!(request.ifr_ifru.ifru_hwaddr.sa_family, libc::ARPHRD_ETHER | libc::ARPHRD_LOOPBACK))
        }
    }

    fn value(&self, feature: Offload, set: Option<u32>) -> io::Result<u32> {
        // A disconnected device's name can be recycled before shutdown.
        if set.is_some() && index(&self.socket, &self.name)? != self.index {
            return Err(io::Error::from_raw_os_error(libc::ENODEV))
        }
        let mut request = request(&self.name);
        let mut value = Value { cmd: feature as u32 + u32::from(set.is_some()), data: set.unwrap_or(0) };
        request.ifr_ifru.ifru_data = std::ptr::addr_of_mut!(value).cast();
        // SAFETY: the closed command list uses the two-u32 ethtool_value
        // layout exclusively. The kernel copies the value synchronously,
        // while both the request and its pointed-to storage remain live.
        unsafe {
            if libc::ioctl(self.socket.as_raw_fd(), libc::SIOCETHTOOL as _, &mut request) == -1 {
                return Err(io::Error::last_os_error())
            }
        }
        Ok(value.data)
    }

    pub fn enabled(&self, feature: Offload) -> io::Result<bool> {
        let flags = self.value(feature, None)?;
        Ok(if feature == Offload::Lro { flags & ETH_FLAG_LRO != 0 } else { flags != 0 })
    }

    pub fn set(&self, feature: Offload, enabled: bool) -> io::Result<()> {
        let data = if feature == Offload::Lro {
            // Use current flags during both setup and restoration.
            let flags = self.value(feature, None)?;
            if enabled { flags | ETH_FLAG_LRO } else { flags & !ETH_FLAG_LRO }
        } else {
            u32::from(enabled)
        };
        self.value(feature, Some(data)).map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_device_names() {
        for name in ["", "lo:1", "lo\0x", "0123456789abcdef"] {
            assert!(matches!(Device::open(name), Err(e) if e.kind() == io::ErrorKind::InvalidInput));
        }
    }
}
