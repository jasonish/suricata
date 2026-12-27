//! Host-supplied frames. A session owns one engine worker. Only owned data
//! crosses its rendezvous channels. All host code runs on the submitting thread.
use crate::source::{Input, Interface};
use anyhow::{ensure, Context, Result};
use chrono::{DateTime, Utc};
use std::ffi::OsString;
use std::sync::{Arc, mpsc::{sync_channel, Receiver, SyncSender}};
use std::thread::JoinHandle;

pub use crate::rules::Action;

/// The action proposed by a rate filter, before packet and flow verdicts.
#[derive(Clone, Copy, Debug)]
pub struct RateChange {
    pub gid: u32,
    pub sid: u32,
    pub rev: u32,
    pub original: Action,
    pub proposed: Action,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Verdict {
    pub blocked: bool,
    pub replaced: bool,
    pub alerts: u64,
    pub mark: u32,
    pub mask: u32,
}

struct Frame {
    device: usize,
    time: DateTime<Utc>,
    data: Vec<u8>,
    truncated: bool,
}

enum Reply {
    Ready,
    Rate(RateChange, SyncSender<Action>),
    Done(Verdict, Vec<u8>),
}

/// One ordered stream of packets across one or more registered devices.
pub struct Session {
    devices: usize,
    input: SyncSender<Frame>,
    replies: Receiver<Reply>,
    // Drop both channel ends before waiting for the worker.
    thread: WorkerThread,
    buffer: Vec<u8>,
}

impl Session {
    /// Supply argv including the program name and each (device name, datalink).
    /// The caller supplies capture, filtering and scheduling. Use --simulate-ips
    /// to receive inline decisions and apply equal-length packet replacements.
    pub fn open(argv: Vec<OsString>, devices: Vec<(String, u32)>) -> Result<Self> {
        ensure!(!argv.is_empty(), "missing program name");
        let count = devices.len();
        ensure!((1..=u16::MAX as usize).contains(&count), "invalid device count");
        let mut names = std::collections::HashSet::new();
        let mut interfaces = Vec::with_capacity(count);
        for (name, link) in devices {
            ensure!(!name.is_empty() && names.insert(name.clone()), "missing or repeated device name");
            interfaces.push(Arc::new(Interface {
                name: name.into(), link: crate::source::link_type(link.try_into()?)?,
                tracking: interfaces.len() as u16 + 1, ignore_checksums: false, packet: false,
                #[cfg(target_os = "linux")]
                forward: None,
            }));
        }
        let (input, frames) = sync_channel(0);
        let (send, replies) = sync_channel(0);
        let worker = Worker {
            interfaces, frames, send, current: None, alerts: 0, ready: false, packets: vec![0; count],
        };
        let thread = std::thread::Builder::new().name("SC-Host".into())
            .spawn(move || crate::execute(argv, false, Some(worker)))?;
        if !matches!(replies.recv(), Ok(Reply::Ready)) {
            drop(input);
            drop(replies);
            join(thread)?;
            anyhow::bail!("command completed without starting a packet worker");
        }
        Ok(Self { devices: count, input, replies, thread: WorkerThread(Some(thread)), buffer: Vec::new() })
    }

    /// Blocks until the entire frame has a verdict. Only accepted replacements
    /// change the frame. The callback runs synchronously on the calling thread.
    pub fn process(&mut self, device: usize, micros: i64, data: &mut [u8], wire_len: usize,
                   mut rate: impl FnMut(RateChange) -> Action) -> Result<Verdict> {
        ensure!(device < self.devices, "unregistered device");
        ensure!(!data.is_empty() && data.len() <= wire_len && wire_len <= u32::MAX as usize,
            "invalid frame length");
        let time = DateTime::from_timestamp_micros(micros).context("invalid frame timestamp")?;
        self.buffer.clear();
        self.buffer.extend_from_slice(data);
        self.input.send(Frame { device, time, data: std::mem::take(&mut self.buffer),
            truncated: data.len() < wire_len }).map_err(|_| anyhow::anyhow!("worker stopped"))?;
        loop {
            match self.replies.recv().context("worker exited during packet processing")? {
                Reply::Rate(change, response) =>
                    response.send(rate(change)).context("worker exited during rate filter")?,
                Reply::Done(verdict, frame) => {
                    if verdict.replaced {
                        ensure!(frame.len() == data.len(), "replacement changed frame length");
                        data.copy_from_slice(&frame);
                    }
                    self.buffer = frame;
                    return Ok(verdict);
                }
                Reply::Ready => anyhow::bail!("unexpected worker startup"),
            }
        }
    }

    /// Signal EOF, drain all flows, flush the outputs and join the worker.
    pub fn close(mut self) -> Result<()> {
        drop(self.input);
        drop(self.replies);
        self.thread.finish()
    }
}

struct WorkerThread(Option<JoinHandle<Result<()>>>);

impl WorkerThread {
    fn finish(&mut self) -> Result<()> {
        self.0.take().map_or(Ok(()), join)
    }
}

impl Drop for WorkerThread {
    fn drop(&mut self) { let _ = self.finish(); }
}

fn join(handle: JoinHandle<Result<()>>) -> Result<()> {
    handle.join().map_err(|_| anyhow::anyhow!("packet worker panicked"))?
}

pub(crate) struct Worker {
    pub interfaces: Vec<Arc<Interface>>,
    frames: Receiver<Frame>,
    send: SyncSender<Reply>,
    current: Option<Frame>,
    alerts: u64,
    ready: bool,
    packets: Vec<u64>,
}

impl Worker {
    pub fn configure(&mut self, track_device: bool) {
        if !track_device {
            for device in &mut self.interfaces { Arc::make_mut(device).tracking = 0; }
        }
    }

    pub fn filter(&self) -> Filter { Filter(self.send.clone()) }

    pub fn next(&mut self) -> Input<'_> {
        use std::sync::mpsc::RecvTimeoutError;
        let frame = match self.frames.recv_timeout(std::time::Duration::from_millis(100)) {
            Ok(frame) => self.current.insert(frame),
            Err(RecvTimeoutError::Timeout) => return Input::Idle,
            Err(RecvTimeoutError::Disconnected) => return Input::End,
        };
        self.packets[frame.device] += 1;
        Input::Live { time: frame.time, data: &frame.data, reader: frame.device,
            interface: self.interfaces[frame.device].clone(),
            ingress: crate::decoder_events::Ingress { truncated: frame.truncated, ..Default::default() } }
    }

    pub fn sample(&self, counters: &mut Vec<crate::stats::Capture>) {
        counters.resize_with(self.interfaces.len(), Default::default);
        for (index, counter) in counters.iter_mut().enumerate() {
            counter.name = Some(self.interfaces[index].name.clone());
            counter.number = 1;
            counter.packets = self.packets[index];
            counter.received = self.packets[index];
        }
    }

    pub fn complete(&mut self, blocked: bool, mark: crate::verdict::Mark, data: Option<Vec<u8>>,
                    alerts: u64) -> Result<()> {
        let reply = if let Some(frame) = self.current.take() {
            let replaced = !blocked && data.is_some();
            let (mark, mask) = mark.bits();
            let verdict = Verdict {
                blocked, replaced, alerts: alerts.saturating_sub(self.alerts), mark, mask,
            };
            Reply::Done(verdict, data.unwrap_or(frame.data))
        } else if self.ready {
            // Periodic idle maintenance has no submitting caller.
            self.alerts = alerts;
            return Ok(());
        } else {
            self.ready = true;
            Reply::Ready
        };
        self.alerts = alerts;
        self.send.send(reply).map_err(|_| anyhow::anyhow!("host disconnected"))
    }
}

pub(crate) struct Filter(SyncSender<Reply>);

impl Filter {
    pub fn resolve(&self, rule: &crate::rules::Rule, proposed: Action) -> Result<Action> {
        let (send, response) = sync_channel(0);
        let change = RateChange {
            gid: rule.gid, sid: rule.sid, rev: rule.rev, original: rule.action, proposed,
        };
        self.0.send(Reply::Rate(change, send)).map_err(|_| anyhow::anyhow!("host disconnected"))?;
        response.recv().context("rate filter disconnected")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(port: u16, data: &[u8]) -> Vec<u8> {
        let mut frame = vec![0x45, 0, 0, data.len() as u8 + 28, 0, 1, 0, 0, 64, 17, 0, 0,
            192, 0, 2, 1, 192, 0, 2, 2];
        frame.extend(port.to_be_bytes());
        frame.extend([0xa6, 0x37, 0, data.len() as u8 + 8, 0, 0]);
        frame.extend_from_slice(data);
        frame
    }

    #[test]
    fn rejects_invalid_sources_and_startup_errors() {
        let args = vec!["suricata".into()];
        let device = ("lib0".to_string(), 101);
        assert!(Session::open(args.clone(), vec![]).is_err());
        assert!(Session::open(args.clone(), vec![device.clone(), device.clone()]).is_err());
        assert!(Session::open(args, vec![("lib0".into(), 9876)]).is_err());
        for flag in ["--bogus-option", "--version", "-r", "--simulate-ips"] {
            let mut args = vec!["suricata".into(), flag.into()];
            if flag == "-r" { args.push("input.pcap".into()); }
            if flag == "--simulate-ips" { args.extend(["-c".into(), "/missing/config.yaml".into()]); }
            assert!(Session::open(args, vec![device.clone()]).is_err());
        }
    }

    #[test]
    fn host_packets_and_decisions() {
        let dir = std::env::temp_dir().join(format!("sc-host-{}-{}", std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap()));
        std::fs::create_dir(&dir).unwrap();
        let rules = dir.join("host.rules");
        let threshold = dir.join("threshold.config");
        std::fs::write(&rules, concat!(
            "drop udp any any -> any any (content:\"deny\"; sid:1;)\n",
            "alert udp any any -> any any (content:\"allow\"; sid:2; rev:7;)\n",
            "alert udp any any -> any any (content:\"label\"; nfq_set_mark:0x42/0xff; sid:3;)\n",
            "alert udp any any -> any any (content:\"blue\"; replace:\"****\"; sid:4;)\n",
        )).unwrap();
        std::fs::write(&threshold,
            "rate_filter gen_id 1, sig_id 2, track by_src, count 1, seconds 60, new_action drop, timeout 1000\n").unwrap();
        let args = vec!["suricata".into(), "-c".into(), "engine/suricata.yaml".into(),
            "-S".into(), rules.into_os_string(), "-k".into(), "none".into(), "-l".into(),
            dir.as_os_str().into(), "--simulate-ips".into(), "--set".into(),
            format!("threshold-file={}", threshold.display()).into()];
        let mut worker = Session::open(args, vec![("left".into(), 101), ("right".into(), 101)]).unwrap();
        let mut p = packet(1000, b"deny");
        assert!(worker.process(2, 0, &mut p, 32, |c| c.proposed).is_err());
        assert!(worker.process(0, 0, &mut p, 31, |c| c.proposed).is_err());
        let mut calls = 0;
        let now = Utc::now().timestamp_micros();
        for (i, text) in ["allow", "deny", "allow", "label", "key=blue", "allow", "other"].iter().enumerate() {
            let mut bytes = packet(1000 + i as u16, text.as_bytes());
            let len = bytes.len();
            let result = worker.process(i % 2, now + i as i64, &mut bytes, len, |change| {
                calls += 1;
                assert_eq!((change.gid, change.sid, change.rev), (1, 2, 7));
                assert_eq!(change.original, Action::Alert);
                assert_eq!(change.proposed, Action::Drop);
                if calls == 1 { change.original } else { change.proposed }
            }).unwrap();
            assert_eq!(result.blocked, matches!(i, 1 | 5), "{text}");
            assert_eq!(result.alerts, u64::from(i != 6), "{text}");
            assert_eq!(result.replaced, i == 4);
            if i == 4 { assert_eq!(&bytes[28..], b"key=****"); }
            assert_eq!((result.mark, result.mask), if i == 3 { (66, 255) } else { (0, 0) });
        }
        assert_eq!(calls, 2);
        worker.close().unwrap();
        let events = std::fs::read_to_string(dir.join("eve.json")).unwrap();
        let alerts: Vec<serde_json::Value> = events.lines().map(|line| serde_json::from_str(line).unwrap())
            .filter(|v: &serde_json::Value| v["event_type"] == "alert").collect();
        assert_eq!(alerts.len(), 6);
        for (i, alert) in alerts.iter().enumerate() {
            assert_eq!(alert["in_iface"], if i % 2 == 0 { "left" } else { "right" });
            assert_eq!(alert["alert"]["action"], if matches!(i, 1 | 5) { "blocked" } else { "allowed" });
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}
