//! Local log consumers can disconnect or start after Suricata. Keep the
//! capture running and retry on a subsequent record, with a short cooldown.
use super::Target;
use std::io::{self, Write};
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::PathBuf;
use std::time::{Duration, Instant};

const RETRY: Duration = Duration::from_millis(500);

enum Connection {
    Datagram(UnixDatagram),
    Stream(UnixStream),
}

impl Connection {
    fn send(&mut self, record: &[u8]) -> io::Result<usize> {
        match self {
            Self::Datagram(socket) => socket.send(record),
            Self::Stream(socket) => socket.write(record),
        }
    }
}

pub struct Socket {
    path: PathBuf,
    datagram: bool,
    live: bool,
    connection: Option<Connection>,
    retry: Option<Instant>,
    dropped: u64,
    eve: bool,
    logging: std::collections::BTreeMap<String, String>,
}

impl Socket {
    pub(super) fn open(path: PathBuf, datagram: bool, target: Target<'_>) -> Self {
        let logging = target.config.iter()
            .filter(|(k, _)| *k == "default-log-dir" || k.starts_with("logging.outputs."))
            .map(|(k, v)| (k.clone(), v.clone())).collect();
        let mut socket = Self { path, datagram, live: target.live, connection: None,
            retry: None, dropped: 0, eve: target.kind == "eve-log", logging };
        if let Err(e) = socket.connect() {
            socket.warn(&format!("Error connecting to socket \"{}\": {e} (will keep trying)", socket.path.display()));
        }
        socket
    }

    fn warn(&self, message: &str) {
        let _ = crate::logging::write(&self.logging, &format!("Warning: logopenfile: {message}"));
    }

    fn connect(&mut self) -> io::Result<()> {
        let socket = if self.datagram {
            let socket = UnixDatagram::unbound()?;
            socket.connect(&self.path)?;
            socket.set_nonblocking(self.live)?;
            Connection::Datagram(socket)
        } else {
            let socket = UnixStream::connect(&self.path)?;
            socket.set_nonblocking(self.live)?;
            Connection::Stream(socket)
        };
        self.connection = Some(socket);
        self.retry = None;
        Ok(())
    }

    fn reconnect(&mut self, report: bool) -> bool {
        self.connection = None;
        let now = Instant::now();
        if !report && self.retry.is_some_and(|time| time > now) { return false }
        if let Err(e) = self.connect() {
            self.retry = Some(now + RETRY);
            if report { self.warn(&format!("Reconnect failed: {e} (will keep trying)")); }
            return false
        }
        true
    }

    fn deliver(&mut self, record: &[u8]) -> bool {
        if self.connection.is_none() && !self.reconnect(false) { return false }
        let mut retry = true;
        let mut offset = 0;
        while offset < record.len() {
            let Some(socket) = self.connection.as_mut() else { return false };
            match socket.send(&record[offset..]) {
                Ok(0) => { self.connection = None; return false }
                Ok(n) => offset += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted && retry => retry = false,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    // A later record must not be appended to partial JSON.
                    if offset != 0 { self.connection = None; }
                    return false
                }
                Err(e) => {
                    self.connection = None;
                    if !retry { return false }
                    self.warn(&format!("Write error on Unix socket \"{}\": {e}; reconnecting...", self.path.display()));
                    if !self.reconnect(true) { return false }
                    offset = 0;
                    retry = false;
                }
            }
        }
        true
    }
}

impl Write for Socket {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        // Log sockets are best effort. A lost record is accounted once and
        // does not abort the other loggers or the running capture.
        if !self.deliver(bytes) { self.dropped += 1; }
        Ok(bytes.len())
    }

    fn write_fmt(&mut self, args: std::fmt::Arguments<'_>) -> io::Result<()> {
        self.write_all(std::fmt::format(args).as_bytes())
    }

    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}

impl Drop for Socket {
    fn drop(&mut self) {
        if self.eve && self.dropped != 0 {
            let _ = crate::logging::write(&self.logging, &format!(
                "Warning: output-json: {} events were dropped due to slow or disconnected socket", self.dropped));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn connected(connection: Connection) -> Socket {
        Socket {
            path: PathBuf::new(), datagram: matches!(connection, Connection::Datagram(_)),
            live: true, connection: Some(connection), retry: None, dropped: 0, eve: false,
            logging: Default::default(),
        }
    }

    #[test]
    fn formatted_alert_is_a_single_datagram() {
        let (sender, receiver) = UnixDatagram::pair().unwrap();
        receiver.set_nonblocking(true).unwrap();
        let mut log = connected(Connection::Datagram(sender));
        writeln!(log, "packet {} in flow {}", 123, 456).unwrap();
        let mut buf = [0; 64];
        let n = receiver.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"packet 123 in flow 456\n");
        assert_eq!(receiver.recv(&mut buf).unwrap_err().kind(), io::ErrorKind::WouldBlock);
    }

    #[test]
    fn slow_live_receiver_drops_record_and_resumes() {
        // Use same-size datagrams throughout so no shorter record can
        // accidentally fit after the queue has filled.
        let (sender, receiver) = UnixDatagram::pair().unwrap();
        sender.set_nonblocking(true).unwrap();
        receiver.set_nonblocking(true).unwrap();
        let mut log = connected(Connection::Datagram(sender));
        let mut count = 0;
        while log.dropped == 0 {
            log.write_all(b"full\n").unwrap();
            count += 1;
            assert!(count < 100_000);
        }
        assert!(count > 1);
        let mut buf = [0; 5];
        for _ in 1..count {
            assert_eq!(receiver.recv(&mut buf).unwrap(), 5);
            assert_eq!(&buf, b"full\n");
        }
        log.write_all(b"next\n").unwrap();
        assert_eq!(receiver.recv(&mut buf).unwrap(), 5);
        assert_eq!(&buf, b"next\n");
        assert_eq!(log.dropped, 1);
    }
}
