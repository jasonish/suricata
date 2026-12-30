use anyhow::{ensure, bail, Context, Result};
use chrono::{DateTime, Utc};
use std::io::BufRead;

// --pcap accepts either a name or the numeric address of a local
// interface. Never resolve DNS names when selecting a capture device.
pub(crate) fn device_name(value: &str) -> Result<String, String> {
    if let Some(suffix) = value.strip_prefix("DeviceNPF").filter(|s| !s.is_empty()) {
        return Ok(format!(r"\Device\NPF{suffix}"))
    }
    let address = value.split_once('%').map_or(value, |(a, _)| a);
    if let Ok(ip) = address.parse::<std::net::IpAddr>() {
        if let Some(device) = ::pcap::Device::list().unwrap_or_default().into_iter()
                .find(|device| device.addresses.iter().any(|a| a.addr == ip)) {
            return Ok(device.name)
        }
    }
    if value.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        return Err(format!("failed to find a pcap device for IP {value}"))
    }
    Ok(value.to_string())
}

// --reject-dev checks the selected interface during argument handling,
// before loading the YAML log settings. Consult only registered names.
#[cfg(target_os = "linux")]
pub(crate) fn report_mtu(name: &str) -> Result<()> {
    match suricata_packet::interface_mtu(name) {
        Ok(mtu) => {
            let mut config = Default::default();
            crate::logging::configure(&mut config, 0, true)?;
            crate::logging::write(&config, &format!("Info: ioctl: {name}: MTU {mtu}"))?;
        }
        Err(error) => eprintln!("Warning: ioctl: Failure when trying to get MTU for '{name}': {error}"),
    }
    Ok(())
}

// On Linux libpcap reports DLT_RAW (12) for captures stored with
// LINKTYPE_RAW (101). Internally the decoder uses the on-disk value.
pub fn datalink(link: u32) -> u32 {
    if cfg!(target_os = "linux") && link == 101 { 12 } else { link }
}

// libpcap and a classic PCAP header may identify the same input
// with different numbers. Keep a single link value across readers.
pub(crate) fn capture_link(kind: u32) -> Option<u32> {
    let link = if kind == datalink(101) { 101 } else { kind };
    matches!(link, 0 | 1 | 9 | 101 | 104 | 108 | 113 | 228 | 229 | 276 | 778).then_some(link)
}

// All four raw capture types select DecodeRaw. The version nibble
// selects the IP decoder. Preserve the capture type in packet logs.
pub(crate) fn decoder_link(link: u32) -> u32 {
    match link {
        228 | 229 | 778 => 101,
        _ => link,
    }
}

#[derive(Debug)]
pub struct InvalidLength(u32, u32);

impl std::fmt::Display for InvalidLength {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self(len, snaplen) = *self;
        if len > 262144 && len > snaplen {
            write!(f, "invalid packet capture length {len}, bigger than snaplen of {snaplen}")
        } else {
            write!(f, "invalid frame size {len}")
        }
    }
}

impl std::error::Error for InvalidLength {}

pub fn incomplete_record(error: &anyhow::Error) -> bool {
    error.is::<InvalidLength>() || matches!(error.downcast_ref::<::pcap::Error>(),
        Some(::pcap::Error::PcapError(_))) || error.downcast_ref::<std::io::Error>()
        .is_some_and(|e| e.kind() == std::io::ErrorKind::UnexpectedEof)
}

pub fn read_error(error: &anyhow::Error) -> String {
    match error.downcast_ref::<::pcap::Error>() {
        Some(::pcap::Error::PcapError(detail)) => detail.replace(['\n', '\r'], " "),
        _ => error.to_string(),
    }
}

// Preserve the amount read for libpcap-compatible short-record messages.
fn read_part(input: &mut impl BufRead, bytes: &mut [u8], part: &str) -> std::io::Result<()> {
    use std::io::{Error, ErrorKind};
    let mut got = 0;
    while got < bytes.len() {
        match input.read(&mut bytes[got..]) {
            Ok(0) => return Err(Error::new(ErrorKind::UnexpectedEof,
                format!("truncated dump file; tried to read {} {part} bytes, only got {got}", bytes.len()))),
            Ok(n) => got += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => (),
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[derive(Debug, PartialEq)]
pub struct Record<'a> {
    pub time: DateTime<Utc>,
    pub bytes: &'a [u8],
    pub timestamp_carry: bool,
}

pub struct Capture<R> {
    input: R,
    word: fn([u8; 4]) -> u32,
    nanos: bool,
    minor: u16,
    snaplen: u32,
    pub link: u32,
    frame: Vec<u8>,
    first: Option<(DateTime<Utc>, bool)>,
}

impl<R: BufRead> Capture<R> {
    pub fn open(mut input: R) -> Result<Self> {
        let mut header = [0; 24];
        input.read_exact(&mut header)?;
        let magic = u32::from_be_bytes(header[..4].try_into()?);
        let little = match magic {
            0xd4c3b2a1 | 0x4d3cb2a1 => true,
            0xa1b2c3d4 | 0xa1b23c4d => false,
            _ => bail!("expected classic PCAP"),
        };
        let word = if little { u32::from_le_bytes } else { u32::from_be_bytes };
        let version = word(header[4..8].try_into()?);
        let (major, minor) = if little { (version as u16, (version >> 16) as u16) }
            else { ((version >> 16) as u16, version as u16) };
        ensure!(major == 2 && minor <= 4, "unsupported PCAP version {major}.{minor}");
        let link = word(header[20..].try_into()?) & 0xffff;
        let link = capture_link(link).with_context(|| format!("unsupported PCAP link type {link}"))?;
        Ok(Self {
            input, word, link, minor, nanos: matches!(magic, 0x4d3cb2a1 | 0xa1b23c4d),
            snaplen: word(header[16..20].try_into()?), frame: Vec::new(), first: None,
        })
    }

    // The offline reader checks the first record before announcing a file.
    // Keep its bytes in the normal frame buffer until the first dispatch.
    pub(crate) fn prime(&mut self, packet_size: usize) -> Result<bool> {
        // Larger records remain valid up to the savefile and reader
        // limits. Reserve the direct packet size once for normal frames.
        self.frame.try_reserve_exact(packet_size.min(self.snaplen as usize).min(262144))?;
        self.first = self.next()?.map(|r| (r.time, r.timestamp_carry));
        Ok(self.first.is_some())
    }

    pub fn next(&mut self) -> Result<Option<Record<'_>>> {
        if let Some((time, timestamp_carry)) = self.first.take() {
            return Ok(Some(Record { time, bytes: &self.frame, timestamp_carry }))
        }
        if self.input.fill_buf()?.is_empty() {
            return Ok(None);
        }
        let mut header = [0; 16];
        read_part(&mut self.input, &mut header, "header")?;
        let mut fields = [0; 4];
        for (field, bytes) in fields.iter_mut().zip(header.as_chunks::<4>().0) {
            *field = (self.word)(*bytes);
        }
        // Older savefiles wrote the wire length first. Both orders occur in 2.3.
        if self.minor < 3 || (self.minor == 3 && fields[2] > fields[3]) { fields.swap(2, 3); }
        let [seconds, fraction, len, original] = fields;
        ensure!(len <= self.snaplen && len <= original && len <= 262144, InvalidLength(len, self.snaplen));
        // libpcap accepts oversized tv_usec fields. SCTime_t stores the
        // low 20 bits. Normalize any remaining carry for chrono.
        let ns = if self.nanos { fraction } else { (fraction & 0xfffff) * 1000 };
        let time = DateTime::from_timestamp(i64::from(seconds) + i64::from(ns / 1_000_000_000),
            ns % 1_000_000_000).unwrap();
        self.frame.resize(len as usize, 0);
        read_part(&mut self.input, &mut self.frame, "captured")?;
        Ok(Some(Record { time, bytes: &self.frame, timestamp_carry: !self.nanos && ns >= 1_000_000_000 }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_capture_types_keep_the_log_link() {
        for kind in [101, 228, 229, 778] {
            for little in [false, true] {
                let version = if little { 0x00040002 } else { 0x00020004 };
                let data: Vec<_> = [0xa1b2c3d4u32, version, 0, 0, 65535, kind]
                    .into_iter().flat_map(|n| if little { n.to_le_bytes() } else { n.to_be_bytes() })
                    .collect();
                let reader = Capture::open(data.as_slice()).unwrap();
                assert_eq!(reader.link, kind);
                assert_eq!(decoder_link(reader.link), 101);
                assert_eq!(capture_link(datalink(kind)), Some(kind));
            }
        }
        assert_eq!(capture_link(datalink(101)), Some(101));
        assert_eq!(decoder_link(1), 1);
        assert_eq!(capture_link(65535), None);
    }

    #[test]
    fn legacy_lengths() {
        for (version, first, second) in [(1, 40, 4), (3, 40, 4), (3, 4, 40), (4, 4, 40)] {
            let data: Vec<_> = [0xa1b2c3d4, 0x20000 + version, 0, 0, 64, 1, 12, 31, first, second, 0]
                .into_iter().flat_map(u32::to_be_bytes).collect();
            let mut cap = Capture::open(data.as_slice()).unwrap();
            assert_eq!(cap.next().unwrap().unwrap().bytes.len(), 4);
        }
    }

    #[test]
    fn oversized_microseconds_preserve_the_eve_fraction() {
        let data: Vec<_> = [0xa1b2c3d4, 0x20004, 0, 0, 64, 1, 12, 949999094, 4, 4, 0]
            .into_iter().flat_map(u32::to_be_bytes).collect();
        let mut cap = Capture::open(data.as_slice()).unwrap();
        let Record { time, timestamp_carry: carry, .. } = cap.next().unwrap().unwrap();
        assert!(carry);
        assert_eq!(time.timestamp_micros(), 13_037_814);
        let raw = crate::eve::capture_time(time, carry);
        let base = crate::eve::timestamp(DateTime::from_timestamp(12, 37814000).unwrap());
        assert_eq!(raw, base.replace(".037814", ".1037814"));
    }

    #[test]
    fn first_frame_is_delivered_once_before_a_short_read() {
        let data: Vec<_> = [0xa1b2c3d4, 0x20004, 0, 0, 64, 1, 12, 31, 4, 4, 123, 0]
            .into_iter().flat_map(u32::to_be_bytes).collect();
        let mut cap = Capture::open(data.as_slice()).unwrap();
        assert!(cap.prime(1514).unwrap());
        assert_eq!(cap.next().unwrap().unwrap().bytes, 123u32.to_be_bytes());
        let error = cap.next().unwrap_err();
        assert!(incomplete_record(&error));
        assert_eq!(read_error(&error), "truncated dump file; tried to read 16 header bytes, only got 4");
    }

    #[test]
    fn record_boundaries() {
        for (encode, magic, scale) in [
            (u32::to_le_bytes as fn(u32) -> [u8; 4], 0xa1b2c3d4, 1000),
            (u32::to_be_bytes, 0xa1b23c4d, 1),
        ] {
            let version = if scale == 1 { 0x20004 } else { 0x40002 };
            let data: Vec<_> = [magic, version, 0, 0, 64, 1, 12, 31, 4, 4, 0]
                .into_iter().flat_map(encode).collect();
            let mut cap = Capture::open(data.as_slice()).unwrap();
            let Record { time, bytes, timestamp_carry: carry } = cap.next().unwrap().unwrap();
            assert!(!carry);
            assert_eq!(time.timestamp_subsec_nanos(), 31 * scale);
            assert_eq!(bytes.len(), 4);
            assert!(cap.next().unwrap().is_none());
            for end in 25..data.len() {
                assert!(Capture::open(&data[..end]).unwrap().next().is_err());
            }
        }
    }
}
