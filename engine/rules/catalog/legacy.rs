//! C classification and reference files are inputs to the real catalog
//! loader. Check both the loaded entries and the rules that consume them.
use super::*;
use crate::rules::Rule;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

fn catalog(key: &str, contents: &str, fatal: bool) -> Result<Catalog> {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!("sc-catalog-{}-{}", std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)));
    std::fs::File::create_new(&path)?.write_all(contents.as_bytes())?;
    let config = BTreeMap::from([(key.to_string(), path.to_str().unwrap().to_string())]);
    let table = Catalog::load_checked(&config, None, fatal, fatal);
    std::fs::remove_file(path)?;
    table
}

fn reference(contents: &str) -> Catalog {
    catalog("reference-config-file", contents, false).unwrap()
}

fn classification(contents: &str) -> Catalog {
    catalog("classification-file", contents, false).unwrap()
}

fn parse(table: &mut Catalog, signature: &str) -> Rule {
    Rule::compile_at(signature, &BTreeMap::new(), Path::new("."), false, table).unwrap()
}

const REF_1: &str = "\
config reference: one http://www.one.com\n\
config reference: two http://www.two.com\n\
config reference: three http://www.three.com\n\
config reference: one http://www.one.com\n\
config reference: three http://www.three.com\n";

const REF_2: &str = "\
config reference: one http://www.one.com\n\
config_ reference: two http://www.two.com\n\
config reference_: three http://www.three.com\n\
config reference: four\n\
config reference five http://www.five.com\n";

const REF_3: &str = "\
config reference one http://www.one.com\n\
config_ reference: two http://www.two.com\n\
config reference_: three http://www.three.com\n\
config reference: four\n";

const CLASS_1: &str = "\
config classification: nothing-wrong,Nothing Wrong With Us,3\n\
config classification: unknown,Unknown are we,3\n\
config classification: bad-unknown,We think it's bad, 2\n";

const CLASS_2: &str = "\
config classification: not-suspicious,Not Suspicious Traffic,3\n\
onfig classification: unknown,Unknown Traffic,3\n\
config classification: _badunknown,Potentially Bad Traffic, 2\n\
config classification: bamboola1,Unknown Traffic,3\n\
config classification: misc-activity,Misc activity,-1\n\
config classification: policy-violation,Potential Corporate config classification: bamboola,Unknown Traffic,3\n";

const CLASS_3: &str = "\
conig classification: not-suspicious,Not Suspicious Traffic,3\n\
onfig classification: unknown,Unknown Traffic,3\n\
config classification: _badunknown,Potentially Bad Traffic, 2\n\
config classification: misc-activity,Misc activity,-1\n";

#[test]
fn reference_file_1() {
    let table = reference(REF_1);
    assert_eq!(table.references.len(), 3);
}

#[test]
fn reference_file_2() {
    let table = reference(REF_3);
    assert_eq!(table.references.len(), 0);
}

#[test]
fn reference_file_3() {
    let table = reference(REF_2);
    assert_eq!(table.references.len(), 1);
}

#[test]
fn reference_file_4() {
    let table = reference(REF_1);
    assert_eq!(table.references.len(), 3);
    assert!(table.references.contains_key("one"));
    assert!(table.references.contains_key("two"));
    assert!(table.references.contains_key("three"));
    assert!(!table.references.contains_key("four"));
}

#[test]
fn reference_file_5() {
    let table = reference(REF_3);
    assert_eq!(table.references.len(), 0);
    assert!(!table.references.contains_key("one"));
    assert!(!table.references.contains_key("two"));
    assert!(!table.references.contains_key("three"));
    assert!(!table.references.contains_key("four"));
    assert!(!table.references.contains_key("five"));
}

#[test]
fn reference_file_6() {
    let table = reference(REF_2);
    assert_eq!(table.references.len(), 1);
    assert!(table.references.contains_key("one"));
    assert!(!table.references.contains_key("two"));
    assert!(!table.references.contains_key("three"));
    assert!(!table.references.contains_key("four"));
    assert!(!table.references.contains_key("five"));
}

#[test]
fn class_file_1() {
    let table = classification(CLASS_1);
    assert_eq!(table.classes.len(), 3);
}

#[test]
fn class_file_2() {
    let table = classification(CLASS_3);
    assert_eq!(table.classes.len(), 0);
}

#[test]
fn class_file_3() {
    assert!(catalog("classification-file", CLASS_2, true).is_err());
}

#[test]
fn class_file_4() {
    let mut table = classification(CLASS_1);
    assert_eq!(table.classes.len(), 3);
    table.strict_class = true;
    assert!(table.classification("unknown").is_ok());
    assert!(table.classification("unKnoWn").is_ok());
    assert!(table.classification("bamboo").is_err());
    assert!(table.classification("bad-unknown").is_ok());
    assert!(table.classification("BAD-UNKnOWN").is_ok());
    assert!(table.classification("bed-unknown").is_err());
}

#[test]
fn class_file_5() {
    let mut table = classification(CLASS_3);
    assert_eq!(table.classes.len(), 0);
    table.strict_class = true;
    assert!(table.classification("unknown").is_err());
    assert!(table.classification("unKnoWn").is_err());
    assert!(table.classification("bamboo").is_err());
    assert!(table.classification("bad-unknown").is_err());
    assert!(table.classification("BAD-UNKnOWN").is_err());
    assert!(table.classification("bed-unknown").is_err());
}

#[test]
fn resolve_reference_1() {
    let mut table = reference(REF_1);
    let rule = parse(&mut table, r#"alert icmp any any -> any any (msg:"One reference"; reference:one,001-2010; sid:2;)"#);
    assert_eq!(rule.references, ["http://www.one.com001-2010"]);
}

#[test]
fn resolve_reference_2() {
    let mut table = reference(REF_1);
    let rule = parse(&mut table, r#"alert icmp any any -> any any (msg:"Two references"; reference:one,openinfosecdoundation.txt; reference:two,001-2010; sid:2;)"#);
    assert_eq!(rule.references, ["http://www.one.comopeninfosecdoundation.txt", "http://www.two.com001-2010"]);
}

#[test]
fn resolve_reference_3() {
    let mut table = reference(REF_1);
    let rule = parse(&mut table, r#"alert icmp any any -> any any (msg:"invalid ref"; reference:unknownkey,001-2010; sid:2;)"#);
    assert_eq!(rule.references, ["undefined001-2010"]);
}

#[test]
fn class_priority_1() {
    let mut table = classification(CLASS_1);
    assert_eq!(parse(&mut table, r#"alert tcp any any -> any any (msg:"Classtype test"; Classtype:not_available; sid:1;)"#).priority, 3);
}

#[test]
fn class_priority_2() {
    let mut table = classification(CLASS_1);
    assert_eq!(parse(&mut table, "alert tcp any any -> any any (Classtype:bad-unknown; sid:1;)").priority, 2);
    assert_eq!(parse(&mut table, "alert tcp any any -> any any (Classtype:not-there; sid:2;)").priority, 3);
    assert_eq!(parse(&mut table, "alert tcp any any -> any any (Classtype:Bad-UnkNown; sid:3;)").priority, 2);
    assert_eq!(parse(&mut table, "alert tcp any any -> any any (Classtype:nothing-wrong; sid:4;)").priority, 3);
    assert_eq!(parse(&mut table, "alert tcp any any -> any any (Classtype:attempted_dos; Classtype:bad-unknown; sid:5;)").priority, 2);
    assert_eq!(parse(&mut table, "alert tcp any any -> any any (Classtype:nothing-wrong; Classtype:Bad-UnkNown; sid:6;)").priority, 2);
}

#[test]
fn class_priority_3() {
    let mut table = classification(CLASS_1);
    assert_eq!(parse(&mut table, r#"alert tcp any any -> any any (msg:"Classtype test"; Classtype:bad-unknown; priority:1; sid:1;)"#).priority, 1);
    assert_eq!(parse(&mut table, r#"alert tcp any any -> any any (msg:"Classtype test"; Classtype:unKnoWn; priority:3; sid:2;)"#).priority, 3);
    assert_eq!(parse(&mut table, r#"alert tcp any any -> any any (msg:"Classtype test"; Classtype:nothing-wrong; priority:1; sid:3;)"#).priority, 1);
    assert_eq!(parse(&mut table, r#"alert tcp any any -> any any (msg:"Classtype test"; Classtype:bad-unknown; Classtype:undefined; priority:5; sid:4;)"#).priority, 5);
}

#[test]
fn metadata_1() {
    let rule = Rule::compile("alert tcp any any -> any any (metadata: toto 1; sid:1; rev:1;)", &BTreeMap::new()).unwrap();
    assert!(rule.metadata.is_empty());
}

#[test]
fn metadata_2() {
    let config = crate::config::from_yaml("outputs: [{eve-log: {types: [alert]}}]");
    let rule = Rule::compile("alert tcp any any -> any any (metadata: toto 1; metadata: titi 2, jaivu gros_minet;sid:1; rev:1;)", &config).unwrap();
    assert_eq!(serde_json::to_string(&rule.metadata).unwrap(),
        r#"{"jaivu":["gros_minet"],"titi":["2"],"toto":["1"]}"#);
}

#[test]
fn target_destination() {
    let rule = Rule::compile("alert ip any any -> any any (target: dest_ip; sid:1; rev:1;)", &BTreeMap::new()).unwrap();
    assert_eq!(rule.target, Some(false));
}

#[test]
fn disable_transaction_log() {
    let rule = Rule::compile(r#"config dns any any -> any any (dns.query; content:"common.domain.com"; config:logging disable, type tx, scope tx; sid:1;)"#, &BTreeMap::new()).unwrap();
    assert!(rule.config_action && rule.disables_tx_log());
}

#[test]
fn fast_log_classification() {
    let mut table = classification(CLASS_1);
    let rule = parse(&mut table, r#"alert tcp any any -> any any (msg:"FastLog test"; content:"GET"; Classtype:unknown; sid:1;)"#);
    let bytes = crate::legacy::tcp_frame(80, 0, 10, 20, 0x10, b"GET /one/ HTTP/1.1\r\nHost: one.example.org\r\n");
    let packet = crate::decode::Packet::decode(101, &bytes, false).unwrap();
    assert!(rule.matches(&packet, None, None));
    assert_eq!(rule.category, "Unknown are we");
}

#[test]
fn fast_log_output() {
    let mut table = classification(CLASS_1);
    let rule = parse(&mut table, r#"alert tcp any any -> any any (msg:"FastLog test"; content:"GET"; Classtype:unknown; sid:1;)"#);
    let bytes = crate::legacy::tcp_frame(80, 0, 10, 20, 0x10, b"GET /one/ HTTP/1.1\r\nHost: one.example.org\r\n");
    let packet = crate::decode::Packet::decode(101, &bytes, false).unwrap();
    assert!(rule.matches(&packet, None, None));
    assert_eq!(rule.category, "Unknown are we");
    use crate::driver::{Alert, Sink};
    let path = std::env::temp_dir().join(format!("sc-fast-log-{}", std::process::id()));
    let file = std::fs::File::create_new(&path).unwrap();
    let config = BTreeMap::from([("outputs.0".into(), "fast".into()),
        ("outputs.0.fast.filename".into(), path.to_str().unwrap().into())]);
    let mut out = crate::output::Outputs::open(&config, None, &Default::default(), false,
        Default::default(), None, None).unwrap();
    out.alert(Alert { interface: None, datagram: None, timestamp_carry: false, time: chrono::DateTime::UNIX_EPOCH, number: 1, link: 101,
        packet: &packet, frame: &bytes, rule: &rule, tracked: None, dns: None,
        blocked: false, reject: None, pre_flow: None, packet_verdict: None, packet_vars: None, reassembled: false }).unwrap();
    out.flush().unwrap();
    drop(out);
    drop(file);
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::remove_file(path).unwrap();
    assert_eq!(text.lines().count(), 1);
    assert!(text.contains("FastLog test [**] [Classification: Unknown are we] [Priority: 3]"));
}
