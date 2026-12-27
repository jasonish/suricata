//! Unix standalone daemon startup with an explicit parent readiness channel.
use anyhow::{ensure, Context, Result};
use nix::unistd;
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Command, Stdio};

const PARENT: &str = "SURICATA_DAEMON_PARENT";

pub fn child() -> Result<bool> {
    let Some(pid) = std::env::var_os(PARENT) else { return Ok(false) };
    ensure!(pid == unistd::getppid().to_string().as_str(), "invalid daemon parent");
    Ok(true)
}

// Re-exec before opening any inputs, dropping privileges or creating workers.
// The command owns the child end, so drop it before waiting for EOF on error.
pub fn launch() -> Result<()> {
    let (mut rx, tx) = UnixStream::pair()?;
    let mut process = Command::new(std::env::current_exe()?)
        .args(std::env::args_os().skip(1))
        .env(PARENT, std::process::id().to_string())
        .stdin(Stdio::from(OwnedFd::from(tx)))
        .stdout(Stdio::null()).stderr(Stdio::null())
        .spawn().context("starting daemon")?;
    let mut byte = [0];
    if rx.read_exact(&mut byte).is_ok() && byte == [1] { return Ok(()) }
    let status = process.wait()?;
    anyhow::bail!("daemon initialization failed ({status})")
}

pub struct Startup(UnixStream);

impl Startup {
    pub fn begin() -> Result<Self> {
        unistd::setsid()?;
        let channel = UnixStream::from(unistd::dup(std::io::stdin())?);
        unistd::dup2_stdin(std::fs::File::open("/dev/null")?)?;
        Ok(Self(channel))
    }

    pub fn ready(mut self) -> Result<()> {
        self.0.write_all(&[1]).context("notifying daemon parent")
    }
}

pub fn default_pid() -> PathBuf {
    crate::installation::state_dir().join("run/suricata.pid")
}

/// Held only by the standalone coordinator. Both notifications fire
/// once, after capture, worker extensions and outputs are ready.
pub struct Readiness {
    parent: Option<Startup>,
    limit_nproc: bool,
    #[cfg(target_os = "linux")]
    notify: Option<std::os::unix::net::UnixDatagram>,
}

#[cfg(target_os = "linux")]
fn connect(path: &std::ffi::OsStr) -> std::io::Result<std::os::unix::net::UnixDatagram> {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::net::{SocketAddr, UnixDatagram};
    let socket = UnixDatagram::unbound()?;
    match path.as_bytes() {
        [b'@', name @ ..] => socket.connect_addr(&SocketAddr::from_abstract_name(name)?)?,
        [b'/', ..] => socket.connect(path)?,
        _ => return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid NOTIFY_SOCKET")),
    }
    Ok(socket)
}

impl Readiness {
    pub fn new(parent: Option<Startup>, limit_nproc: bool) -> Self {
        #[cfg(target_os = "linux")]
        let notify = std::env::var_os("NOTIFY_SOCKET").and_then(|path| match connect(&path) {
            Ok(socket) => Some(socket),
            Err(e) => {
                eprintln!("Warning: suricata: failed to connect to systemd notify socket: {e}");
                None
            }
        });
        Self { parent, limit_nproc, #[cfg(target_os = "linux")] notify }
    }

    pub fn ready(self) -> Result<()> {
        // RLIMIT_NPROC also applies to creating worker threads on Linux.
        // Apply it only after they exist and before notifying the caller.
        if self.limit_nproc {
            #[cfg(target_os = "linux")]
            {
                use nix::sys::resource::{setrlimit, Resource::RLIMIT_NPROC};
                if unistd::geteuid().is_root() {
                    eprintln!("Warning: suricata: setrlimit has no effect when running as root.");
                }
                if let Err(e) = setrlimit(RLIMIT_NPROC, 0, 0) {
                    eprintln!("Warning: suricata: setrlimit failed to prevent process creation: {e}");
                }
            }
            #[cfg(not(target_os = "linux"))]
            eprintln!("Warning: suricata: setrlimit unavailable.");
        }
        #[cfg(target_os = "linux")]
        if let Some(socket) = self.notify {
            if let Err(e) = socket.send(b"READY=1") {
                eprintln!("Warning: suricata: failed to notify systemd: {e}");
            }
        }
        if let Some(parent) = self.parent { parent.ready()?; }
        Ok(())
    }
}
