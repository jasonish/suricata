use super::*;
use chrono::TimeZone;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!("sc-rotation-{}-{}", std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)));
        std::fs::create_dir(&root).unwrap();
        Self(root)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
}

#[test]
fn truncation_checks_capture_identity_first() {
    let root = Scratch::new();
    let capture = root.0.join("input");
    let path = root.0.join("output");
    std::fs::write(&capture, b"capture").unwrap();
    std::fs::hard_link(&capture, &path).unwrap();
    let input = Arc::new(same_file::Handle::from_path(&capture).unwrap());
    assert!(Log::open(path, Some(input), &Signals::default(), |k| (k == "append").then_some("no"), &Heartbeat::default(), Target { kind: "eve-log", config: &Default::default(), live: false }).is_err());
    assert_eq!(std::fs::read(capture).unwrap(), b"capture");
}

#[test]
fn reopen_appends_and_failed_reopen_retains_previous_descriptor() {
    let root = Scratch::new();
    let path = root.0.join("a.log");
    let saved = root.0.join("old.log");
    std::fs::write(&path, b"replace me").unwrap();
    let signals = Signals::default();
    let mut log = Log::open(path.clone(), None, &signals, |k| (k == "append").then_some("no"), &Heartbeat::default(), Target { kind: "eve-log", config: &Default::default(), live: false }).unwrap();
    log.write_all(b"one").unwrap();
    signals.generation.fetch_add(1, Ordering::Relaxed);
    write!(log, "two").unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"onetwo");
    std::fs::rename(&path, &saved).unwrap();
    std::fs::create_dir(&path).unwrap();
    signals.generation.fetch_add(1, Ordering::Relaxed);
    log.write_all(b"three").unwrap();
    assert_eq!(std::fs::read(saved).unwrap(), b"onetwothree");
}

#[test]
fn interval_separates_records_and_drains_buffer() {
    let root = Scratch::new();
    let now = DateTime::from_timestamp(1_700_000_000, 0).unwrap();
    let path = root.0.join("nested/event-%s.json");
    let options = Options::load(|key| match key {
        "rotate-interval" => Some("2s"), "buffer-size" => Some("8kb"), _ => None,
    }).unwrap();
    let mut log = Regular::open(path.clone(), None, &Arc::default(), options).unwrap();
    log.schedule = Some(Schedule::new(Interval::Fixed(2), now));
    log.writer = options.writer(&path, &None, now, false).unwrap();
    log.writer.write_all(b"first").unwrap();
    let first = filename(&path, now);
    assert_eq!(std::fs::metadata(&first).unwrap().len(), 0);
    let later = now + chrono::Duration::seconds(2);
    log.check(0, later).unwrap();
    assert_eq!(std::fs::read(first).unwrap(), b"first");
    log.writer.write_all(b"next").unwrap();
    log.flush().unwrap();
    assert_eq!(std::fs::read(filename(&path, later)).unwrap(), b"next");
}

#[test]
fn local_time_pattern() {
    let local = Local.with_ymd_and_hms(2014, 1, 13, 4, 30, 0).earliest().unwrap();
    assert_eq!(filename(Path::new("%m/%d/%y-%H:%M:%S"), local.to_utc()), Path::new("01/13/14-04:30:00"));
}
