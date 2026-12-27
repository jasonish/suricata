//! Reputation-file parsing and TCP rule tests from src/tests/reputation.c
//! and src/detect-iprep.c.
use super::*;
use crate::legacy::{replay_configured, tcp_frame};
use std::fs;
use std::net::Ipv4Addr;

const CATEGORIES: &str = "1,BadHosts,Know bad hosts";
const BOTH: &str = "1,BadHosts,Know bad hosts\n2,GoodHosts,Know good hosts\n";
const LOCAL: &str = "10.0.0.0/24,1,20";
const MIXED: &str = "0.0.0.0/0,1,10\n192.168.0.0/16,2,127";
const PRIVATE: &str = "192.168.0.0/16,1,127";

fn check(categories: &str, networks: &str, src: &str, dst: &str, rule: &str, count: usize) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!("sc-iprep-{}-{}",
        std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("categories"), categories).unwrap();
    fs::write(dir.join("networks"), networks).unwrap();
    let config = [
        ("default-reputation-path".into(), dir.display().to_string()),
        ("reputation-categories-file".into(), dir.join("categories").display().to_string()),
        ("reputation-files.0".into(), "networks".into()),
    ].into_iter().collect();
    let mut frame = tcp_frame(80, 0, 1, 1, 24, b"lalala");
    frame[12..16].copy_from_slice(&src.parse::<Ipv4Addr>().unwrap().octets());
    frame[16..20].copy_from_slice(&dst.parse::<Ipv4Addr>().unwrap().octets());
    let policy = crate::flow::Policy::from_config(&config).unwrap();
    let alerts = replay_configured(101, &[frame], &[rule], &config, policy, false);
    fs::remove_file(dir.join("networks")).unwrap();
    fs::remove_file(dir.join("categories")).unwrap();
    fs::remove_dir(dir).unwrap();
    assert_eq!(alerts.sids, vec![1; count]);
    assert_eq!(alerts.count as usize, count);
    assert!(alerts.actions.into_iter().all(|action| action.is_none()));
}

#[test]
fn detect_01() {
    check(CATEGORIES, LOCAL, "10.0.0.1", "198.51.100.1",
        r#"alert tcp any any -> any any (msg:"IPREP High value badhost"; iprep:any,BadHosts,>,1; sid:1;rev:1;)"#, 1);
}

#[test]
fn detect_02() {
    check(CATEGORIES, LOCAL, "10.0.0.1", "198.51.100.1",
        r#"alert tcp any any -> any any (msg:"IPREP High value badhost"; iprep:src,BadHosts,>,1; sid:1; rev:1;)"#, 1);
}

#[test]
fn detect_03() {
    check(CATEGORIES, LOCAL, "192.0.2.1", "10.0.0.2",
        r#"alert tcp any any -> any any (msg:"IPREP High value badhost"; iprep:dst,BadHosts,>,1; sid:1; rev:1;)"#, 1);
}

#[test]
fn detect_04() {
    check(CATEGORIES, LOCAL, "10.0.0.1", "10.0.0.2",
        r#"alert tcp any any -> any any (msg:"IPREP High value badhost"; iprep:both,BadHosts,>,1; sid:1; rev:1;)"#, 1);
}

#[test]
fn detect_05() {
    check(CATEGORIES, LOCAL, "1.0.0.1", "198.51.100.1",
        r#"alert tcp any any -> any any (msg:"IPREP High value badhost"; iprep:any,BadHosts,>,1; sid:1; rev:1;)"#, 0);
}

#[test]
fn detect_06() {
    check(CATEGORIES, MIXED, "1.0.0.1", "198.51.100.1",
        r#"alert tcp any any -> any any (msg:"IPREP High value badhost"; iprep:any,BadHosts,>,1; sid:1; rev:1;)"#, 1);
}

#[test]
fn detect_07() {
    check(CATEGORIES, MIXED, "192.0.2.1", "1.0.0.2",
        r#"alert tcp any any -> any any (msg:"IPREP High value badhost"; iprep:any,BadHosts,>,1; sid:1; rev:1;)"#, 1);
}

#[test]
fn detect_08() {
    check(CATEGORIES, LOCAL, "1.0.0.1", "1.0.0.2",
        r#"alert tcp any any -> any any (msg:"IPREP High value badhost"; iprep:any,BadHosts,>,1; sid:1; rev:1;)"#, 0);
}

#[test]
fn detect_09() {
    check(BOTH, MIXED, "192.168.0.1", "192.168.0.2",
        r#"alert tcp any any -> any any (msg:"test"; iprep:src,BadHosts,>,9; sid:1; rev:1;)"#, 1);
}

#[test]
fn detect_10() {
    check(BOTH, PRIVATE, "192.168.0.1", "192.168.0.2",
        r#"alert tcp any any -> any any (msg:"test"; iprep:src,BadHosts,isset; sid:1; rev:1;)"#, 1);
}

#[test]
fn detect_11() {
    check(BOTH, PRIVATE, "10.0.0.1", "10.0.0.2",
        r#"alert tcp any any -> any any (msg:"test"; iprep:src,BadHosts,isnotset; sid:1; rev:1;)"#, 1);
}

#[test]
fn file_01() {
    let (Entry::Host(ip), cat, score) = record("1.2.3.4,1,2").unwrap() else { panic!() };
    assert_eq!(ip.to_string(), "1.2.3.4");
    assert_eq!((cat, score), (1, 2));
}

#[test]
fn file_02() {
    assert!(record("1.1.1.1,").is_none());
}

#[test]
fn file_03() {
    assert_eq!(category("1,Shortname,Long Name"), Some((1, "Shortname")));
}

#[test]
fn file_04() {
    let (Entry::Network(net), cat, score) = record("10.0.0.0/16,1,2").unwrap() else { panic!() };
    assert_eq!(net.to_string(), "10.0.0.0/16");
    assert_eq!((cat, score), (1, 2));
}

#[test]
fn file_05() {
    let mut scores = Scores::default();
    assert!(matches!(record("10.0.0.0/16,1,20"), Some((Entry::Network(_), _, _))));
    scores.read("10.0.0.0/16,1,20");
    assert_eq!(scores.get("10.0.0.1".parse().unwrap(), 1), Some(20));
}

#[test]
fn file_06() {
    let mut scores = Scores::default();
    assert!(matches!(record("0.0.0.0/0,1,10\n"), Some((Entry::Network(_), _, _))));
    scores.read("0.0.0.0/0,1,10\n");
    assert!(matches!(record("192.168.0.0/16,2,127"), Some((Entry::Network(_), _, _))));
    scores.read("192.168.0.0/16,2,127");
    assert_eq!(scores.get("192.168.0.1".parse().unwrap(), 1), Some(10));
}

#[test]
fn file_07() {
    assert!(record("2000:0000:0000:0000:0000:0000:0000:0001,").is_none());
}

#[test]
fn file_08() {
    let mut scores = Scores::default();
    assert!(matches!(record("0.0.0.0/0,1,10\n"), Some((Entry::Network(_), _, _))));
    scores.read("0.0.0.0/0,1,10\n");
    assert!(matches!(record("192.168.0.0/16,2,127\n"), Some((Entry::Network(_), _, _))));
    scores.read("192.168.0.0/16,2,127\n");
    assert!(matches!(record("2000::/3,1,10\n"), Some((Entry::Network(_), _, _))));
    scores.read("2000::/3,1,10\n");
    assert!(matches!(record("FFFF::/127,2,127\n"), Some((Entry::Network(_), _, _))));
    scores.read("FFFF::/127,2,127\n");
    assert_eq!(scores.get("2000:0000:0000:0000:0000:0000:0000:0001".parse().unwrap(), 1), Some(10));
    assert_eq!(scores.get("ffff::1".parse().unwrap(), 2), Some(127));
}

#[test]
fn bounded_lines_resume_at_the_next_record() {
    let mut data = vec![b'#'; 8191];
    data.extend_from_slice(b"192.0.2.1,1,7\r\n\xff\n192.0.2.1,2,12\n192.0.2.2,1,127");
    let mut scores = Scores::default();
    read_lines(data.as_slice(), |line| scores.add(line)).unwrap();
    let ip = "192.0.2.1".parse().unwrap();
    assert_eq!(scores.get(ip, 1), Some(7));
    assert_eq!(scores.get(ip, 2), Some(12));
    assert_eq!(scores.get("192.0.2.2".parse().unwrap(), 1), Some(127));
}

#[test]
fn category_and_score_bounds() {
    assert_eq!(category("59,red,red team"), Some((59, "red")));
    assert_eq!(category("60,red,red team"), None);
    assert_eq!(category("1,12345678901234567890123456789012,x").unwrap().1.len(), 31);
    for bad in [" 192.0.2.1,1,1", "#skip", "192.0.2.1,60,0", "::1,59,128", "::1,1,-1"] {
        assert!(record(bad).is_none());
    }
}
