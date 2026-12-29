//! source-pcap-file-helper.c. A file owns its packet buffers until
//! dispatch finishes. Rust borrows replace the C packet reference counts.
//! Drive real file boundaries and finalization, including delayed cleanup.
use super::*;
use crate::legacy::{tcp_frame, Alerts};
use crate::rules::Rule;
use std::sync::atomic::{AtomicUsize, Ordering};

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!("sc-capture-{}-{}",
            std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn pcap(&self, name: &str, packets: u32) -> PathBuf {
        let path = self.0.join(name);
        let mut data: Vec<_> = [0xa1b2c3d4, 0x20004, 0, 0, 65535, 101u32]
            .into_iter().flat_map(u32::to_be_bytes).collect();
        for i in 0..packets {
            let frame = tcp_frame(80, 0, 1 + i, 0, 2, &[]);
            let len = frame.len() as u32;
            data.extend([1, i, len, len].into_iter().flat_map(u32::to_be_bytes));
            data.extend(frame);
        }
        fs::write(&path, data).unwrap();
        path
    }

    fn parse(&self, value: Option<&str>, force: bool) -> Delete {
        let path = self.0.join("test.yaml");
        let field = value.map_or(String::new(), |v| format!("  delete-when-done: {v}\n"));
        fs::write(&path, format!("%YAML 1.1\n---\npcap-file:\n{field}")).unwrap();
        let args: Vec<String> = force.then(|| "pcap-file.delete-when-done=true".into()).into_iter().collect();
        let values = crate::config::load(Some(&path), &[], &args, None).unwrap();
        Delete::parse(values.get("pcap-file.delete-when-done").and_then(|v| v.as_deref()))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
}

fn files(path: &Path, mode: &str) -> Files {
    let config = BTreeMap::from([("pcap-file.delete-when-done".into(), mode.into())]);
    let Source::Files(source) = Files::open(path, None, &config).unwrap().0 else { panic!("expected series") };
    *source
}

#[test]
fn directory_intervals_use_config_integer_bases_and_range() {
    let dir = Scratch::new();
    for (delay, poll, expected) in [
        ("010", "0x10", (8, 16)), ("+9", "1", (9, 1)), ("0", "4294967295", (30, 5)),
        ("08", "-1", (30, 5)), ("0x7fffffff", "4294967294", (2147483647, 4294967294)),
    ] {
        let config = BTreeMap::from([
            ("pcap-file.delay".into(), delay.into()), ("pcap-file.poll-interval".into(), poll.into()),
        ]);
        let Source::Files(reader) = Files::open(&dir.0, None, &config).unwrap().0 else {
            panic!("expected directory")
        };
        assert_eq!((reader.delay.as_secs(), reader.poll.as_secs()), expected);
    }
}

fn replay(path: &Path, mode: Option<&str>, rules: u32) -> Alerts {
    let config = mode.map(|v| ("pcap-file.delete-when-done".into(), v.into())).into_iter().collect();
    let source = Files::open(path, None, &config).unwrap().0;
    let rules = (1..=rules).map(|sid| Rule::parse(&format!(
        "alert tcp any any -> any any (flags:S; sid:{sid};)")).unwrap()).collect();
    let mut sink = Alerts::default();
    let policy = crate::flow::Policy::from_config(&config).unwrap();
    crate::driver::test_run_source(source, rules, false, policy, &mut sink).unwrap();
    sink
}

#[test]
fn file01() {
    assert!(Delete::Always.remove(false));
    assert!(Delete::Quiet.remove(false));
    assert!(!Delete::Quiet.remove(true));
    assert!(Delete::Always.remove(true));
    assert!(!Delete::Never.remove(true));
}

#[test]
fn file02() {
    let dir = Scratch::new();
    let first = dir.pcap("first.pcap", 1);
    let mut count = replay(&first, Some("non-alerts"), 5).count;
    assert_eq!(count, 5);
    count += replay(&first, Some("non-alerts"), 3).count;
    assert_eq!(count, 8);
    count += replay(&first, Some("non-alerts"), 0).count;
    assert_eq!(count, 8);
    assert!(!first.exists());
}

#[test]
fn file03() {
    let dir = Scratch::new();
    assert!(dir.parse(None, false) == Delete::Never);
    assert!(dir.parse(Some("false"), false) == Delete::Never);
    assert!(dir.parse(Some("true"), false) == Delete::Always);
    assert!(dir.parse(Some("non-alerts"), false) == Delete::Quiet);
    assert!(dir.parse(Some("invalid-value"), false) == Delete::Never);
}

#[test]
fn file04() {
    // With no current file the finalizer has nothing to delete.
    let dir = Scratch::new();
    let mut source = files(&dir.0, "true");
    assert!(matches!(source.next().unwrap(), Input::End));
    source.finish_last(false).unwrap();
    assert!(dir.0.is_dir());
}

#[test]
fn file05() {
    let dir = Scratch::new();
    let path = dir.pcap("test.pcap", 1);
    replay(&path, None, 0);
    assert!(path.is_file());
}

#[test]
fn file06() {
    let dir = Scratch::new();
    let path = dir.pcap("two.pcap", 2);
    let mut source = files(&path, "true");
    assert!(matches!(source.next().unwrap(), Input::File { .. }));
    assert!(matches!(source.next().unwrap(), Input::Frame(..)));
    source.finish_last(false).unwrap();
    assert!(path.is_file());
    assert!(matches!(source.next().unwrap(), Input::Frame(..)));
    assert!(matches!(source.next().unwrap(), Input::End));
    source.finish_last(false).unwrap();
    assert!(!path.exists());
}

#[test]
fn file07() {
    let dir = Scratch::new();
    let path = dir.pcap("test.pcap", 1);
    let mut source = files(&path, "non-alerts");
    while !matches!(source.next().unwrap(), Input::End) {}
    let counts = crate::driver::Stats { alerts: u64::MAX, ..Default::default() };
    source.finish_last(counts.alerts > 0).unwrap();
    assert!(path.exists());
}

#[test]
fn file08() {
    let dir = Scratch::new();
    for value in [Some("false"), Some("non-alerts"), None] {
        assert!(dir.parse(value, true) == Delete::Always);
    }
}

#[test]
fn file09() {
    let dir = Scratch::new();
    let path = dir.pcap("unit_del_test.pcap", 2);
    let mut source = files(&path, "non-alerts");
    assert!(matches!(source.next().unwrap(), Input::File { .. }));
    assert!(matches!(source.next().unwrap(), Input::Frame(..)));
    source.finish_last(false).unwrap();
    assert!(path.exists());
    assert!(matches!(source.next().unwrap(), Input::Frame(..)));
    assert!(matches!(source.next().unwrap(), Input::End));
    source.finish_last(true).unwrap();
    assert!(path.exists());
}

#[test]
fn file10() {
    let dir = Scratch::new();
    for alerts in [0, 1] {
        let path = dir.pcap("suri_ut_delete_always.pcap", 1);
        replay(&path, Some("true"), alerts);
        assert!(!path.exists());
    }
}

#[test]
fn file11() {
    // End-of-flow processing holds the last file until finish_last.
    let dir = Scratch::new();
    let path = dir.pcap("pending.pcap", 1);
    let mut source = files(&path, "non-alerts");
    while !matches!(source.next().unwrap(), Input::End) {}
    assert!(source.current.is_some());
    assert!(path.exists());
    source.finish_last(true).unwrap();
    assert!(path.exists());
}

#[test]
fn file12() {
    let dir = Scratch::new();
    let path = dir.pcap("ut_non_alerts.pcap", 1);
    assert_eq!(replay(&path, Some("non-alerts"), 2).count, 2);
    assert!(path.is_file());
}

#[test]
fn file13() {
    let dir = Scratch::new();
    let path = dir.pcap("ut_global_clear.pcap", 1);
    let mut source = files(&path, "non-alerts");
    assert!(matches!(source.next().unwrap(), Input::File { .. }));
    assert_eq!(source.current.as_ref().unwrap().1.path, path);
    while !matches!(source.next().unwrap(), Input::End) {}
    source.finish_last(true).unwrap();
    assert!(matches!(source.next().unwrap(), Input::End));
    assert!(source.current.is_none());
}

#[test]
fn file14() {
    let dir = Scratch::new();
    let path = dir.pcap("does-not-exist-ut.pcap", 1);
    let mut source = files(&path, "true");
    while !matches!(source.next().unwrap(), Input::End) {}
    fs::remove_file(&path).unwrap();
    source.finish_last(false).unwrap();
}

#[test]
fn file15() {
    let dir = Scratch::new();
    let path = dir.pcap("hooks.pcap", 1);
    let sink = replay(&path, Some("non-alerts"), 3);
    assert_eq!(sink.sids, [1, 2, 3]);
    assert_eq!(sink.count, 3);
    assert!(path.exists());
}

#[test]
fn different_file_at_the_same_path_is_retained() {
    let dir = Scratch::new();
    let path = dir.pcap("test.pcap", 1);
    let mut source = files(&path, "ON");
    while !matches!(source.next().unwrap(), Input::End) {}
    fs::rename(&path, dir.0.join("closed.pcap")).unwrap();
    fs::write(&path, "other").unwrap();
    assert!(source.finish_last(false).is_err());
    assert_eq!(fs::read(&path).unwrap(), b"other");
}
