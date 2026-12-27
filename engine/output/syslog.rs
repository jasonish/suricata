//! Local alert syslog. Do not replace the process-wide openlog identity
//! or the facility used by engine messages and embedding applications.
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::Path;

fn facility(name: &str) -> Option<usize> {
    match name.to_ascii_lowercase().as_str() {
        "security" => Some(4),
        // The alert module accepts a smaller set than engine logging.
        "ntp" | "audit" | "alert" | "clock" => None,
        _ => crate::logging::syslog_facility(name),
    }
}

fn level(name: &str) -> usize {
    ["Emergency", "Alert", "Critical", "Error", "Warning", "Notice", "Info", "Debug"]
        .iter().position(|item| item.eq_ignore_ascii_case(name)).unwrap_or(3)
}

enum Socket {
    Datagram(UnixDatagram),
    Stream(UnixStream),
}

impl Socket {
    fn connect(path: &Path) -> io::Result<Self> {
        let socket = UnixDatagram::unbound()?;
        match socket.connect(path) {
            Ok(()) => Ok(Self::Datagram(socket)),
            Err(e) if e.raw_os_error() == Some(nix::libc::EPROTOTYPE) => UnixStream::connect(path).map(Self::Stream),
            Err(e) => Err(e),
        }
    }

    fn send(&mut self, data: &[u8]) -> io::Result<()> {
        match self {
            Self::Datagram(socket) => socket.send(data).map(|_| ()),
            Self::Stream(socket) => {
                socket.write_all(data)?;
                socket.write_all(&[0])
            }
        }
    }
}

pub(super) struct Writer {
    socket: Option<Socket>,
    path: &'static Path,
    identity: String,
    priority: usize,
    action: &'static [u8],
}

impl Writer {
    pub(super) fn open<'a>(config: &BTreeMap<String, String>,
            get: impl Fn(&str) -> Option<&'a str>) -> anyhow::Result<Self> {
        use crate::config::diagnostic;
        diagnostic(config, "Warning: alert-syslog: The syslog output has been deprecated and will be removed in Suricata 9.0.")?;
        let name = get("facility").unwrap_or("local0");
        let facility = if let Some(code) = facility(name) { code } else {
            diagnostic(config, &format!("Warning: alert-syslog: Invalid syslog facility: \"{name}\", now using \"local0\" as syslog facility"))?;
            16
        };
        let priority = facility * 8 + level(get("level").unwrap_or("Error"));
        let identity = get("identity").map(str::to_owned).unwrap_or_else(|| {
            std::env::args_os().next().and_then(|arg|
                Path::new(&arg).file_name().map(|n| n.to_string_lossy().into_owned()))
                .unwrap_or_else(|| "suricata".into())
        });
        let path = Path::new(if cfg!(any(target_os = "freebsd", target_os = "dragonfly")) {
            "/var/run/log"
        } else { "/dev/log" });
        let socket = Socket::connect(path).ok();
        diagnostic(config, "Info: alert-syslog: Syslog output initialized")?;
        Ok(Self { socket, path, identity, priority, action: &[] })
    }

    pub(super) fn begin_packet(&mut self) { self.action = &[]; }

    // Send a single selected alert. Like libc, retry once on daemon
    // restart and tolerate an unavailable system log service.
    pub(super) fn record(&mut self, message: &[u8]) {
        let mut bytes = format!("<{}>{} {}[{}]: ", self.priority,
            chrono::Local::now().format("%b %e %H:%M:%S"), self.identity, std::process::id()).into_bytes();
        // The alert syslog format keeps the drop action on subsequent
        // alerts of this packet. Observe only the final delivery order.
        if message.starts_with(b"[Drop] ") { self.action = b"[Drop] "; }
        else if message.starts_with(b"[wDrop] ") { self.action = b"[wDrop] "; }
        else { bytes.extend_from_slice(self.action); }
        bytes.extend_from_slice(message);
        for _ in 0..2 {
            if self.socket.is_none() { self.socket = Socket::connect(self.path).ok(); }
            let Some(socket) = &mut self.socket else { return };
            if socket.send(&bytes).is_ok() { return }
            self.socket = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn priority_uses_the_alert_facility_and_level_tables() {
        assert_eq!(facility("Local7"), Some(23));
        assert_eq!(facility("security"), facility("AUTH"));
        assert_eq!(facility("kern"), Some(0));
        assert_eq!(facility("ntp"), None);
        assert_eq!(level("ALERT"), 1);
        assert_eq!(level("warning"), 4);
        assert_eq!(level("warn"), 3);
    }

    #[test]
    fn each_record_has_its_own_identity_and_datagram() {
        let (send, recv) = UnixDatagram::pair().unwrap();
        let mut writer = Writer { socket: Some(Socket::Datagram(send)), path: Path::new(""),
            priority: 131, identity: "sensor".into(), action: &[] };
        writer.record(b"[Drop] first");
        writer.record(b"next");
        writer.begin_packet();
        writer.record(b"last");
        recv.set_nonblocking(true).unwrap();
        for text in ["[Drop] first", "[Drop] next", "last"] {
            let mut bytes = [0; 100];
            let n = recv.recv(&mut bytes).unwrap();
            let s = std::str::from_utf8(&bytes[..n]).unwrap();
            assert!(s.starts_with("<131>"));
            assert!(s.ends_with(&format!(" sensor[{}]: {text}", std::process::id())));
        }
    }
}
