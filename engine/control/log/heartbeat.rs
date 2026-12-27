//! Maintain scheduled files while a reader is idle. The output set owns
//! one maintenance thread, including for writers opened after startup.
//! Weak handles let numbered files be registered lazily without keeping
//! any descriptor alive after its output is closed.
use super::{Log, Regular};
use std::io::{self, Write};
use std::sync::{mpsc, Arc, Mutex, Weak};
use std::time::{Duration, Instant};

type Handle = Weak<Mutex<Regular>>;

type Config = std::collections::BTreeMap<String, String>;

enum Message {
    #[cfg(unix)]
    Begin,
    Register(Handle),
    Report(Config, Option<mpsc::Sender<anyhow::Result<()>>>),
}

struct Worker {
    sender: mpsc::Sender<Message>,
    thread: std::thread::JoinHandle<anyhow::Result<()>>,
}

#[derive(Default)]
pub struct Heartbeat {
    interval: u32,
    invalid: bool,
    worker: Mutex<Option<Worker>>,
}

impl Heartbeat {
    pub fn new(value: Option<&String>) -> Self {
        let value = value.and_then(|s| crate::config::integer(s)).unwrap_or(0);
        let invalid = !(0..=60).contains(&value);
        let interval = if invalid { 0 } else { value as u32 };
        Self { interval, invalid, worker: Mutex::new(None) }
    }

    fn sender(&self) -> io::Result<mpsc::Sender<Message>> {
        let mut worker = self.worker.lock().map_err(|_| io::Error::other("log maintenance failed"))?;
        let interval = self.interval;
        let sender = match &*worker {
            Some(w) => &w.sender,
            None => {
                let (sender, receiver) = mpsc::channel();
                let modules = crate::logging::modules();
                let thread = std::thread::Builder::new().name("HB".into())
                    .spawn(move || modules.scope(|| maintain(receiver, interval)))?;
                &worker.insert(Worker { sender, thread }).sender
            }
        };
        Ok(sender.clone())
    }

    #[cfg(unix)]
    pub(crate) fn prepare_queue(&self) -> io::Result<()> {
        self.sender().map(drop)
    }

    #[cfg(unix)]
    pub(crate) fn begin_job(&self) -> io::Result<()> {
        self.sender()?.send(Message::Begin).map_err(|_| io::Error::other("log maintenance stopped"))
    }

    #[cfg(unix)]
    pub(crate) fn finish_job(&self, config: &Config) -> anyhow::Result<()> {
        let (tx, rx) = mpsc::channel();
        self.sender()?.send(Message::Report(crate::logging::settings(config), Some(tx)))
            .map_err(|_| io::Error::other("log maintenance stopped"))?;
        rx.recv()?
    }

    pub(crate) fn start(&self, config: &Config) -> anyhow::Result<()> {
        // Establish the rotation clock before lazy (threaded) writers
        // register their first files. Eager outputs may have started it.
        self.sender()?;
        if self.invalid {
            crate::logging::write(config, "Config: log-maintenance: flush_interval must be 0 or less than 60; using 0")?;
        }
        let flush = match self.interval {
            0 => "disabled".to_owned(),
            n => format!("interval {n}s"),
        };
        crate::logging::unnamed(config, &format!(
            "Config: log-maintenance: Log maintenance thread started: rotation check every 1s, flush {flush}"))
    }

    pub(super) fn register(&self, file: Regular) -> io::Result<Log> {
        if file.schedule.is_none() && (self.interval == 0 || file.options.buffer == 0) {
            return Ok(Log::Local(file))
        }
        let sender = self.sender()?;
        let file = Arc::new(Mutex::new(file));
        sender.send(Message::Register(Arc::downgrade(&file))).map_err(|_| io::Error::other("log maintenance stopped"))?;
        Ok(Log::Shared(file))
    }
}

impl Heartbeat {
    pub(crate) fn shutdown(&self, config: Option<&Config>) -> anyhow::Result<()> {
        let worker = self.worker.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(worker) = worker {
            if let Some(settings) = config {
                // Emit the final report from the thread that owns the
                // counters. Join even after an early receiver failure.
                let _ = worker.sender.send(Message::Report(crate::logging::settings(settings), None));
            }
            drop(worker.sender);
            worker.thread.join().map_err(|_| anyhow::anyhow!("log maintenance thread failed"))??;
        }
        Ok(())
    }
}

impl Drop for Heartbeat {
    fn drop(&mut self) { let _ = self.shutdown(None); }
}

fn maintain(receiver: mpsc::Receiver<Message>, interval: u32) -> anyhow::Result<()> {
    let mut checks = 0;
    let mut flushes = 0;
    let mut files = Vec::new();
    let mut tick = Instant::now() + Duration::from_secs(1);
    let mut elapsed = 0u64;
    loop {
        match receiver.recv_timeout(tick.saturating_duration_since(Instant::now())) {
            #[cfg(unix)]
            Ok(Message::Begin) => {
                // A failed open can leave registrations behind. Neither
                // those nor time spent waiting for a job count in this run.
                files.clear();
                checks = 0;
                flushes = 0;
                elapsed = 0;
                tick = Instant::now() + Duration::from_secs(1);
            }
            Ok(Message::Register(handle)) => files.push(handle),
            Ok(Message::Report(config, reply)) => {
                let result = crate::logging::write(&config,
                    &format!("Info: log-maintenance: HB: performed {checks} rotation checks, {flushes} flushes"));
                let Some(reply) = reply else { return result };
                files.clear();
                let _ = reply.send(result);
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(()),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                checks += 1;
                elapsed += 1;
                let flush = interval != 0 && elapsed >= u64::from(interval);
                if flush { elapsed = 0; flushes += 1; }
                files.retain(|file| {
                    let Some(handle) = file.upgrade() else { return false };
                    let Ok(mut log) = handle.lock() else { return false };
                    let result = log.prepare().and_then(|_| if flush { log.flush() } else { Ok(()) });
                    if let Err(e) = result { eprintln!("Log maintenance failed for {}: {e}", log.path.display()); }
                    true
                });
                tick = Instant::now() + Duration::from_secs(1);
            }
        }
    }
}
