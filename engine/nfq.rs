//! Linux NFQUEUE sockets. Each packet carries its queue, ID and original
//! mark to the worker that owns the flow. Only that worker issues a verdict.
//! Netlink headers and attribute lengths are native endian. nfnetlink
//! queue IDs, packet IDs and verdicts use network byte order.
use crate::source::Input;
use anyhow::{ensure, Context, Result};
use chrono::Utc;
use nix::errno::Errno;
use nix::sys::socket::{self, sockopt, AddressFamily, MsgFlags, NetlinkAddr, SockFlag,
    SockProtocol, SockType};
use nix::sys::time::{TimeVal, TimeValLike};
use crate::verdict::Mark;
use std::collections::BTreeMap;
use std::ops::RangeInclusive;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::sync::{Arc, Mutex};

const PACKET: u16 = 3 << 8;
const VERDICT: u16 = PACKET | 1;
const CONFIG: u16 = PACKET | 2;
const NLMSG_ERROR: u16 = 2;
const VERDICT_BATCH: u16 = PACKET | 3;
const DROP: u32 = 0;
const ACCEPT: u32 = 1;
const ROUTE: u32 = 3;
const REPEAT: u32 = 4;

// The reference parses %hu:%hu. A missing second conversion leaves a
// single ID. Use an inclusive iterator so the upper limit cannot wrap.
pub fn range(raw: &str) -> Result<RangeInclusive<u16>> {
    fn number(s: &str) -> Option<(u16, &str)> {
        let s = s.trim_start_matches(|c: char| c.is_ascii_whitespace());
        let rest = s.strip_prefix(['+', '-']).unwrap_or(s).trim_start_matches(|c: char| c.is_ascii_digit());
        let number = s[..s.len() - rest.len()].parse::<i64>().ok()?;
        Some((number as u16, rest))
    }
    let (start, tail) = number(raw).with_context(|| format!("specified queue(s) argument '{raw}' is not valid (allowed queue numbers are 0-65535)"))?;
    let end = tail.strip_prefix(':').and_then(number).map_or(start, |(n, _)| n);
    ensure!(start <= end, "start queue's number {start} is greater than ending number {end}");
    Ok(start..=end)
}

pub fn ids(ranges: &[RangeInclusive<u16>]) -> Result<Option<Vec<u16>>> {
    if ranges.is_empty() { return Ok(None) }
    let mut queues = Vec::new();
    for group in ranges {
        ensure!(queues.len() + group.len() <= 65535, "can not register more than 65535 Netfilter queues");
        queues.extend(group.clone());
    }
    Ok(Some(queues))
}

#[derive(Clone, Copy, Default)]
enum Mode {
    #[default]
    Accept,
    Route(u16),
    Repeat(Mark),
}

#[derive(Clone, Copy, Default)]
pub struct Settings {
    mode: Mode,
    bypass: Mark,
    fail_open: bool,
    batch: u8,
    maxlen: u32,
}

impl Settings {
    pub fn load(config: &BTreeMap<String, String>, workers: bool, pending: u64) -> Result<Self> {
        let get = |k: &str| config.get(k).map(String::as_str);
        let number = |k| get(k).and_then(crate::config::integer).unwrap_or_default();
        let mark = |key, mask| Mark::new(number(key) as u32, number(mask) as u32);
        let mode = match get("nfq.mode") {
            None | Some("accept") => Mode::Accept,
            Some("route") => Mode::Route(number("nfq.route-queue") as u16),
            Some("repeat") => Mode::Repeat(mark("nfq.repeat-mark", "nfq.repeat-mask")),
            Some(s) => anyhow::bail!("Unknown nfq.mode {s}"),
        };
        let batch = number("nfq.batchcount").clamp(0, 255) as u8;
        if batch > 1 && !workers {
            eprintln!("Error: nfq: nfq.batchcount is only valid in workers runmode.");
        }
        Ok(Self {
            mode, bypass: mark("nfq.bypass-mark", "nfq.bypass-mask"),
            fail_open: get("nfq.fail-open").and_then(crate::config::boolean) == Some(true),
            batch: if workers { batch } else { 0 },
            maxlen: u32::try_from(pending.saturating_mul(4)).unwrap_or(u32::MAX),
        })
    }

    fn bind(self, id: u16) -> Vec<u8> {
        // NFQNL_CFG_CMD_BIND and NFQNL_COPY_PACKET, maximum copy range.
        let maxlen = self.maxlen.to_be_bytes();
        let flag = 1u32.to_be_bytes(); // NFQA_CFG_F_FAIL_OPEN
        let mut attrs: Vec<(u16, &[u8])> = vec![(1, &[1, 0, 0, 0]), (2, &[0, 0, 255, 255, 2]), (3, &maxlen)];
        if self.fail_open { attrs.extend([(4, flag.as_slice()), (5, flag.as_slice())]); }
        request(CONFIG, id, &attrs)
    }

    fn decision(self, original: u32, blocked: bool, mut mark: Mark, bypass: bool) -> Decision {
        if bypass { mark.combine(self.bypass); }
        let mut updated = mark.active().then(|| mark.apply(original));
        let action = match self.mode {
            Mode::Accept => ACCEPT,
            Mode::Route(next) => ROUTE | (u32::from(next) << 16),
            Mode::Repeat(repeat) => {
                updated = Some(repeat.apply(updated.unwrap_or(original)));
                REPEAT
            }
        };
        Decision { action: if blocked { DROP } else { action }, mark: updated }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Decision {
    action: u32,
    mark: Option<u32>,
}

fn request(kind: u16, queue: u16, attrs: &[(u16, &[u8])]) -> Vec<u8> {
    let mut bytes = vec![0; 20];
    bytes[4..6].copy_from_slice(&kind.to_ne_bytes());
    // NLM_F_REQUEST, plus NLM_F_ACK during setup only.
    bytes[6..8].copy_from_slice(&(if kind == CONFIG { 5u16 } else { 1 }).to_ne_bytes());
    bytes[8..12].copy_from_slice(&1u32.to_ne_bytes());
    bytes[18..20].copy_from_slice(&queue.to_be_bytes());
    for (key, value) in attrs {
        bytes.extend_from_slice(&((value.len() + 4) as u16).to_ne_bytes());
        bytes.extend_from_slice(&key.to_ne_bytes());
        bytes.extend_from_slice(value);
        bytes.resize(bytes.len().next_multiple_of(4), 0);
    }
    let len = bytes.len() as u32;
    bytes[..4].copy_from_slice(&len.to_ne_bytes());
    bytes
}

fn message(bytes: &[u8]) -> Result<(u16, &[u8])> {
    ensure!(bytes.len() >= 20, "short netlink message");
    let len = u32::from_ne_bytes(bytes[..4].try_into()?) as usize;
    ensure!(len >= 20 && len <= bytes.len() && len.next_multiple_of(4) >= bytes.len(),
        "invalid netlink length");
    let kind = u16::from_ne_bytes(bytes[4..6].try_into()?);
    if kind == NLMSG_ERROR {
        let error = i32::from_ne_bytes(bytes[16..20].try_into()?);
        if error != 0 { return Err(std::io::Error::from_raw_os_error(error.saturating_neg()).into()) }
    }
    Ok((kind, &bytes[16..len]))
}

fn packet(queue: u16, body: &[u8]) -> Result<(u32, u32, &[u8])> {
    ensure!(body.len() >= 4 && body[2..4] == queue.to_be_bytes(), "wrong NFQUEUE");
    let mut attrs = &body[4..];
    let mut mark = 0;
    let (mut id, mut data, mut original) = (None, None, None);
    while !attrs.is_empty() {
        ensure!(attrs.len() >= 4, "short queue attribute");
        let len = usize::from(u16::from_ne_bytes(attrs[..2].try_into()?));
        let value = attrs.get(4..len).context("invalid queue attribute")?;
        match u16::from_ne_bytes(attrs[2..4].try_into()?) {
            1 if value.len() >= 7 => id = Some(u32::from_be_bytes(value[..4].try_into()?)),
            3 => mark = u32::from_be_bytes(value.try_into()?),
            10 => data = Some(value),
            13 => original = Some(u32::from_be_bytes(value.try_into()?) as usize),
            _ => (),
        }
        attrs = attrs.get(len.next_multiple_of(4)..).unwrap_or_default();
    }
    let bytes = data.context("missing NFQUEUE payload")?;
    ensure!(original.is_none_or(|len| len == bytes.len()), "truncated NFQUEUE packet");
    Ok((id.context("missing NFQUEUE id")?, mark, bytes))
}

fn verdict_request(queue: u16, id: u32, decision: Decision, data: Option<&[u8]>, batch: bool) -> Result<Vec<u8>> {
    let kind = if batch { VERDICT_BATCH } else { VERDICT };
    let mut header = [0; 8];
    header[..4].copy_from_slice(&decision.action.to_be_bytes());
    header[4..].copy_from_slice(&id.to_be_bytes());
    let verdict = (2, header.as_slice());
    let mark = decision.mark.map(u32::to_be_bytes);
    let data = data.filter(|_| decision.action != DROP);
    ensure!(data.is_none_or(|bytes| bytes.len() <= usize::from(u16::MAX) - 4), "oversized NFQUEUE verdict");
    Ok(match (mark.as_ref(), data) {
        (None, None) => request(kind, queue, &[verdict]),
        (Some(m), None) => request(kind, queue, &[verdict, (3, m)]),
        (None, Some(b)) => request(kind, queue, &[verdict, (10, b)]),
        (Some(m), Some(b)) => request(kind, queue, &[verdict, (3, m), (10, b)]),
    })
}

struct Batch {
    last: u32,
    decision: Decision,
    count: u8,
}

struct Destination {
    fd: OwnedFd,
    queue: u16,
    settings: Settings,
    // Batches are restricted to ordered, one-reader-per-queue operation.
    // Flow workers sharing a netlink fd always send individual verdicts.
    batch: Mutex<Option<Batch>>,
}

impl Destination {
    fn send(&self, bytes: &[u8]) -> Result<()> {
        let sent = socket::sendto(self.fd.as_raw_fd(), bytes, &NetlinkAddr::new(0, 0), MsgFlags::empty())?;
        ensure!(sent == bytes.len(), "short NFQUEUE write");
        Ok(())
    }

    fn flush(&self, pending: &mut Option<Batch>) -> Result<()> {
        if let Some(batch) = pending {
            self.send(&verdict_request(self.queue, batch.last, batch.decision, None, true)?)?;
            *pending = None;
        }
        Ok(())
    }

    fn submit(&self, id: u32, decision: Decision, data: Option<&[u8]>) -> Result<()> {
        if self.settings.batch > 1 {
            let mut pending = self.batch.lock().unwrap();
            if decision.action != DROP && data.is_none() &&
                    pending.as_ref().is_none_or(|b| b.decision == decision) {
                let batch = pending.get_or_insert(Batch { last: id, decision, count: 0 });
                batch.last = id;
                batch.count += 1;
                if batch.count == self.settings.batch { self.flush(&mut pending)?; }
                return Ok(())
            }
            self.flush(&mut pending)?;
        }
        self.send(&verdict_request(self.queue, id, decision, data, false)?)
    }
}

/// A verdict follows one packet, even if the owning worker outlives the
/// receiver. Failure to deliver a job must not strand it in the kernel.
pub struct Ticket {
    target: Option<Arc<Destination>>,
    id: u32,
    original: u32,
    pub bypass: bool,
}

impl Ticket {
    pub(crate) fn capture_bypass(&self) -> bool {
        self.target.as_ref().is_some_and(|target| target.settings.bypass.active())
    }

    pub fn finish(mut self, blocked: bool, mark: Mark, data: Option<&[u8]>) -> Result<()> {
        let target = self.target.as_ref().unwrap();
        let decision = target.settings.decision(self.original, blocked, mark, self.bypass);
        target.submit(self.id, decision, data)?;
        self.target = None;
        Ok(())
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        if let Some(target) = self.target.take() {
            let _ = target.submit(self.id, Decision { action: DROP, mark: None }, None);
        }
    }
}

pub struct Queue {
    target: Arc<Destination>,
    buffer: Vec<u8>,
}

impl AsFd for Queue {
    fn as_fd(&self) -> BorrowedFd<'_> { self.target.fd.as_fd() }
}

impl Queue {
    pub fn open(queue: u16, settings: Settings) -> Result<Self> {
        let fd = socket::socket(AddressFamily::Netlink, SockType::Raw, SockFlag::SOCK_CLOEXEC,
            SockProtocol::NetlinkNetFilter)?;
        socket::bind(fd.as_raw_fd(), &NetlinkAddr::new(0, 0))?;
        socket::setsockopt(&fd, sockopt::ReceiveTimeout, &TimeVal::seconds(2))?;
        let size = (settings.maxlen as usize).saturating_mul(1500).min(i32::MAX as usize);
        if let Err(e) = socket::setsockopt(&fd, sockopt::RcvBuf, &size) {
            eprintln!("Warning: nfq: unable to change netlink receive buffer size: {e}");
        }
        let target = Arc::new(Destination { fd, queue, settings, batch: Mutex::new(None) });
        let mut reader = Self { target, buffer: vec![0; 128 * 1024] };
        reader.target.send(&settings.bind(queue))?;
        let len = reader.receive()?.context("no NFQUEUE bind acknowledgement")?;
        let (kind, _) = message(&reader.buffer[..len]).context("binding NFQUEUE")?;
        ensure!(kind == NLMSG_ERROR, "unexpected NFQUEUE bind reply");
        socket::setsockopt(&reader.target.fd, sockopt::ReceiveTimeout, &TimeVal::milliseconds(50))?;
        Ok(reader)
    }

    fn receive(&mut self) -> Result<Option<usize>> {
        match socket::recvfrom::<NetlinkAddr>(self.target.fd.as_raw_fd(), &mut self.buffer) {
            Ok((n, Some(addr))) if addr.pid() == 0 => Ok(Some(n)),
            Ok(_) => anyhow::bail!("unexpected NFQUEUE sender"),
            Err(Errno::EAGAIN | Errno::EINTR) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    pub fn flush(&self) -> Result<()> {
        if self.target.settings.batch > 1 {
            self.target.flush(&mut self.target.batch.lock().unwrap())?;
        }
        Ok(())
    }

    pub fn next(&mut self, reader: usize) -> Result<Input<'_>> {
        let Some(n) = self.receive()? else { return Ok(Input::Idle) };
        let (kind, body) = message(&self.buffer[..n])?;
        ensure!(kind == PACKET, "unexpected NFQUEUE message");
        let (id, original, data) = packet(self.target.queue, body)?;
        if let Mode::Repeat(mark) = self.target.settings.mode {
            // A repeated packet already carrying our mark must not be
            // re-inspected or sent around the same chain a second time.
            if mark.apply(original) == original {
                self.target.submit(id, Decision { action: ACCEPT, mark: None }, None)?;
                return Ok(Input::Repeated)
            }
        }
        let ticket = Ticket { target: Some(Arc::clone(&self.target)), id, original, bypass: false };
        Ok(Input::Queued { time: Utc::now(), data, reader, ticket })
    }
}

impl Drop for Queue {
    fn drop(&mut self) {
        if let Err(e) = self.flush() { eprintln!("Error: nfq: flushing pending verdicts: {e}"); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_queue_options_preserve_ranges_and_order() {
        let ranges = [range("0:2").unwrap(), range("6").unwrap(), range("5:5").unwrap(),
            range("65534:65535").unwrap()];
        assert_eq!(ids(&ranges).unwrap().unwrap(), [0, 1, 2, 6, 5, 65534, 65535]);
        assert_eq!(range("+8:bad").unwrap(), 8..=8);
        assert_eq!(range("12: 13").unwrap(), 12..=13);
        assert!(range("not-a-number").is_err());
        assert!(range("8:2").is_err());
        assert!(ids(&[range("0:65535").unwrap()]).is_err());
        assert!(ids(&[]).unwrap().is_none());
    }

    #[test]
    fn repeat_route_and_bypass_marks_preserve_unrelated_bits() {
        let mut config = BTreeMap::from([
            ("nfq.mode".into(), "repeat".into()),
            ("nfq.repeat-mark".into(), "0x400".into()),
            ("nfq.repeat-mask".into(), "0x600".into()),
            ("nfq.bypass-mark".into(), "0x80".into()),
            ("nfq.bypass-mask".into(), "0x80".into()),
            ("nfq.route-queue".into(), "1025".into()),
        ]);
        let mark = Mark::parse("0x42/0xff").unwrap();
        let settings = Settings::load(&config, false, 1024).unwrap();
        assert_eq!(settings.decision(0x301, false, mark, false),
            Decision { action: REPEAT, mark: Some(0x542) });
        assert_eq!(settings.decision(0x301, false, mark, true),
            Decision { action: REPEAT, mark: Some(0x5c2) });
        assert_eq!(settings.decision(0x301, true, mark, false).action, DROP);
        config.insert("nfq.mode".into(), "route".into());
        let settings = Settings::load(&config, false, 1024).unwrap();
        let route = settings.decision(0x301, false, Mark::default(), false);
        assert_eq!(route, Decision { action: 0x4010003, mark: None });
        let wire = verdict_request(1, 9, route, None, false).unwrap();
        assert_eq!(&wire[24..28], &[4, 1, 0, 3]);
        assert_eq!(settings.decision(0x301, true, mark, false).action, DROP);
        config.insert("nfq.mode".into(), "other".into());
        assert!(Settings::load(&config, false, 1).is_err());
    }

    #[test]
    fn bind_sets_queue_capacity_and_optional_flags() {
        let config = BTreeMap::from([
            ("nfq.fail-open".into(), "On".into()),
            ("nfq.batchcount".into(), "400".into()),
        ]);
        let settings = Settings::load(&config, true, 256).unwrap();
        assert_eq!(settings.batch, 255);
        assert_eq!(Settings::load(&config, false, 256).unwrap().batch, 0);
        let bind = settings.bind(513);
        assert_eq!(&bind[18..20], &[2, 1]);
        for (header, (attr, expected)) in bind[40..].as_chunks::<8>().0.iter().zip([(3u16, 1024u32), (4, 1), (5, 1)]) {
            assert_eq!(&header[2..4], &attr.to_ne_bytes());
            assert_eq!(&header[4..], &expected.to_be_bytes());
        }
        assert_eq!(bind.len(), 64);
        let settings = Settings::load(&Default::default(), true, 256).unwrap();
        assert_eq!(settings.bind(513).len(), 48);
        let batch = verdict_request(1, 999, Decision { action: ACCEPT, mark: Some(0x101) }, None, true).unwrap();
        assert_eq!(message(&batch).unwrap().0, VERDICT_BATCH);
        assert_eq!(&batch[28..32], &999u32.to_be_bytes());
        assert_eq!(&batch[36..40], &0x101u32.to_be_bytes());
    }

    #[test]
    fn verdict_attributes_keep_payload_padding_out_of_the_packet() {
        let decision = Decision { action: ACCEPT, mark: Some(0x142) };
        let bytes = verdict_request(7, 100, decision, Some(b"abc"), false).unwrap();
        let (kind, body) = message(&bytes).unwrap();
        assert_eq!(kind, VERDICT);
        assert_eq!(&body[2..4], &7u16.to_be_bytes());
        assert_eq!(&body[6..8], &2u16.to_ne_bytes());
        assert_eq!(&body[8..16], &[0, 0, 0, 1, 0, 0, 0, 100]);
        assert_eq!(&body[18..20], &3u16.to_ne_bytes());
        assert_eq!(&body[20..24], &0x142u32.to_be_bytes());
        assert_eq!(&body[24..26], &7u16.to_ne_bytes());
        assert_eq!(&body[26..28], &10u16.to_ne_bytes());
        assert_eq!(&body[28..], b"abc\0");
        let drop = verdict_request(7, 100, Decision { action: DROP, mark: None }, Some(b"abc"), false).unwrap();
        assert_eq!(drop.len(), 32);
        assert_eq!(&drop[24..28], &[0; 4]);
        assert!(verdict_request(7, 1, decision, Some(&vec![0; 65532]), false).is_err());
    }

    #[test]
    fn decode_queue_attributes() {
        let mut bytes = request(PACKET, 513, &[(1, &[1, 2, 3, 4, 8, 0, 1]), (3, &[0, 1, 0, 2]), (10, b"abc")]);
        let (kind, data) = message(&bytes).unwrap();
        assert_eq!(kind, PACKET);
        assert_eq!(packet(513, data).unwrap(), (0x01020304, 0x10002, b"abc".as_slice()));
        assert!(packet(512, data).is_err());
        bytes[20..22].copy_from_slice(&0u16.to_ne_bytes());
        assert!(packet(513, message(&bytes).unwrap().1).is_err());
        assert!(message(&bytes[..20]).is_err());
    }
}
