//! Local alert and EVE syslog. Do not replace the process-wide openlog identity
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

fn level(name: &str) -> Option<usize> {
    ["Emergency", "Alert", "Critical", "Error", "Warning", "Notice", "Info", "Debug"]
        .iter().position(|item| item.eq_ignore_ascii_case(name))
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
        let writer = Self::connect(facility * 8 + get("level").and_then(level).unwrap_or(3), get("identity"));
        diagnostic(config, "Info: alert-syslog: Syslog output initialized")?;
        Ok(writer)
    }

    pub(super) fn eve<'a>(config: &BTreeMap<String, String>,
            get: impl Fn(&str) -> Option<&'a str>) -> anyhow::Result<Self> {
        use crate::config::diagnostic;
        let name = get("facility").unwrap_or("local0");
        let facility = if let Some(code) = facility(name) { code } else {
            diagnostic(config, &format!("Warning: output-eve-syslog: Invalid syslog facility: \"{name}\", now using \"local0\" as syslog facility"))?;
            16
        };
        // Unlike the text alert logger, the EVE context starts at zero
        // and keeps it if the level is absent or unrecognized.
        let severity = get("level").and_then(level).unwrap_or(0);
        let identity = get("identity");
        let writer = Self::connect(facility * 8 + severity, identity);
        diagnostic(config, &format!("Notice: output-eve-syslog: Syslog: facility {name}, level {}, ident {}",
            get("level").unwrap_or("(null)"), identity.unwrap_or("(null)")))?;
        Ok(writer)
    }

    fn connect(priority: usize, identity: Option<&str>) -> Self {
        let identity = identity.map(str::to_owned).unwrap_or_else(|| {
            std::env::args_os().next().and_then(|arg|
                Path::new(&arg).file_name().map(|n| n.to_string_lossy().into_owned()))
                .unwrap_or_else(|| "suricata".into())
        });
        let path = Path::new(if cfg!(any(target_os = "freebsd", target_os = "dragonfly")) {
            "/var/run/log"
        } else { "/dev/log" });
        let socket = Socket::connect(path).ok();
        Self { socket, path, identity, priority, action: &[] }
    }

    pub(super) fn begin_packet(&mut self) { self.action = &[]; }

    pub(super) fn record(&mut self, message: &[u8]) {
        // The text alert format keeps the drop action on subsequent
        // alerts of this packet. Observe only the final delivery order.
        let action = if message.starts_with(b"[Drop] ") {
            self.action = b"[Drop] ";
            &[][..]
        } else if message.starts_with(b"[wDrop] ") {
            self.action = b"[wDrop] ";
            &[][..]
        } else { self.action };
        self.send(action, message);
    }

    // Retry once on daemon restart and tolerate an unavailable service.
    fn send(&mut self, action: &[u8], message: &[u8]) {
        let mut bytes = format!("<{}>{} {}[{}]: ", self.priority,
            chrono::Local::now().format("%b %e %H:%M:%S"), self.identity, std::process::id()).into_bytes();
        bytes.extend_from_slice(action);
        bytes.extend_from_slice(message);
        for _ in 0..2 {
            if self.socket.is_none() { self.socket = Socket::connect(self.path).ok(); }
            let Some(socket) = &mut self.socket else { return };
            if socket.send(&bytes).is_ok() { return }
            self.socket = None;
        }
    }
}

// The EVE serializer writes one complete line per call. The local
// syslog transport supplies its own record boundary.
impl Write for Writer {
    fn write(&mut self, line: &[u8]) -> io::Result<usize> {
        self.send(&[], line.strip_suffix(b"\n").unwrap_or(line));
        Ok(line.len())
    }

    fn flush(&mut self) -> io::Result<()> { Ok(()) }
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
        assert_eq!(level("ALERT"), Some(1));
        assert_eq!(level("warning"), Some(4));
        assert_eq!(level("warn"), None);
    }

    #[test]
    fn eve_uses_one_message_per_record_without_the_text_action_or_newline() {
        let (send, recv) = UnixDatagram::pair().unwrap();
        let mut writer = Writer { socket: Some(Socket::Datagram(send)), path: Path::new(""),
            priority: 128, identity: "sensor".into(), action: b"[Drop] " };
        writer.write_all(b"EVE {\"event_type\":\"flow\"}\n").unwrap();
        recv.set_nonblocking(true).unwrap();
        let mut bytes = [0; 128];
        let n = recv.recv(&mut bytes).unwrap();
        let text = std::str::from_utf8(&bytes[..n]).unwrap();
        assert!(text.starts_with("<128>"));
        assert!(text.ends_with(&format!(" sensor[{}]: EVE {{\"event_type\":\"flow\"}}", std::process::id())));
        assert_eq!(recv.recv(&mut bytes).unwrap_err().kind(), io::ErrorKind::WouldBlock);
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
