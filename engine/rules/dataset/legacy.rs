//! Dataset configuration, table pressure and persistence from
//! detect-dataset.c and util-thash.c.
use super::*;
use crate::rules::{Catalog, Condition, Rule};
use std::fs;

struct File(PathBuf);

impl File {
    fn create(name: &str, contents: &[u8]) -> Self {
        let path = std::env::temp_dir().join(format!("sc-{}-{name}", std::process::id()));
        fs::File::create_new(&path).unwrap().write_all(contents).unwrap();
        Self(path)
    }
}

impl Drop for File {
    fn drop(&mut self) { fs::remove_file(&self.0).unwrap(); }
}

fn setup(name: &str, yaml: &str, rules: &[&str], path: Option<&Path>) -> Arc<Set> {
    let cfg = crate::config::from_yaml(yaml);
    let mut catalog = Catalog::load(&cfg, None).unwrap();
    for line in rules {
        let rule = line.replace("%s", path.and_then(Path::to_str).unwrap_or(""));
        Rule::compile_at(&rule, &cfg, Path::new("."), false, &mut catalog).unwrap();
    }
    let sets = catalog.sets.sets.0.read().unwrap();
    Arc::clone(&sets[name])
}

fn loaded(set: &Set) {
    let mut values = set.values.lock().unwrap();
    assert_eq!(values.lookup(b"foo", false), Some(&b"foo"[..]));
    assert_eq!(values.lookup(b"bar", false), Some(&b"bar"[..]));
}

fn round(path: &Path, fill: bool) -> (usize, usize) {
    let mut config = BTreeMap::new();
    config.insert("datasets.rules.allow-absolute-filenames".into(), "yes".into());
    let rule = Rule::compile(&format!("alert http any any -> any any (http.user_agent; \
        dataset:set,ut-state-reload,type string,state {}; sid:1;)", path.display()), &config).unwrap();
    let test = rule.conditions.iter().find_map(|c| match c {
        Condition::Dataset(_, test) => Some(test),
        _ => None,
    }).unwrap();
    if fill {
        loaded(&test.set);
        let mut values = test.set.values.lock().unwrap();
        for i in 0..1_000_000 {
            if values.reached { break }
            assert!(values.set(format!("v{i:08}").as_bytes()).unwrap());
        }
        assert!(values.reached);
    }
    test.save(&mut Default::default(), true).unwrap();
    let values = test.set.values.lock().unwrap();
    assert!(values.used <= values.limit);
    (values.used, values.limit)
}

fn value(index: u32, len: usize) -> Vec<u8> {
    let mut data = vec![b'x'; len];
    data[..4].copy_from_slice(&index.to_be_bytes());
    data
}

#[test]
fn set_no_memcap() {
    let set = setup("ut-set-no-memcap", "", &[
        "alert http any any -> any any (http.user_agent; dataset:set,ut-set-no-memcap,type string; sid:1;)",
    ], None);
    assert_eq!(set.values.lock().unwrap().limit, 32 << 20);
}

#[test]
fn save_no_memcap() {
    let set = setup("ut-save-no-memcap", "", &[
        "alert http any any -> any any (http.user_agent; dataset:set,ut-save-no-memcap,type string,save ut-save-no-memcap.lst; sid:1;)",
    ], None);
    assert_eq!(set.values.lock().unwrap().limit, 32 << 20);
}

#[test]
fn datarep_no_memcap() {
    let set = setup("ut-datarep-no-memcap", "", &[
        "alert http any any -> any any (http.user_agent; datarep:ut-datarep-no-memcap,>,1,type string; sid:1;)",
    ], None);
    assert_eq!(set.values.lock().unwrap().limit, 32 << 20);
}

#[test]
fn rule_sets_memcap() {
    let set = setup("ut-rule-memcap", "", &[
        "alert http any any -> any any (http.user_agent; dataset:set,ut-rule-memcap,type string,memcap 4mb; sid:1;)",
    ], None);
    assert_eq!(set.values.lock().unwrap().limit, 4 << 20);
}

#[test]
fn defaults_memcap() {
    let set = setup("ut-defaults-memcap", "%YAML 1.1\n---\ndatasets:\n  defaults:\n    memcap: 4mb\n", &[
        "alert http any any -> any any (http.user_agent; dataset:set,ut-defaults-memcap,type string; sid:1;)",
    ], None);
    assert_eq!(set.values.lock().unwrap().limit, 4 << 20);
}

#[test]
fn yaml_no_memcap() {
    let set = setup("ut-yaml-no-memcap", "%YAML 1.1\n---\ndatasets:\n  ut-yaml-no-memcap:\n    type: string\n", &[], None);
    assert_eq!(set.values.lock().unwrap().limit, 32 << 20);
}

#[test]
fn types_no_memcap() {
    for (name, rule) in [
        ("ut-md5-no-memcap",
         "alert http any any -> any any (http.user_agent; dataset:set,ut-md5-no-memcap,type md5; sid:1;)"),
        ("ut-sha256-no-memcap",
         "alert http any any -> any any (http.user_agent; dataset:set,ut-sha256-no-memcap,type sha256; sid:1;)"),
        ("ut-ipv4-no-memcap",
         "alert http any any -> any any (http.user_agent; dataset:set,ut-ipv4-no-memcap,type ipv4; sid:1;)"),
        ("ut-ip-no-memcap",
         "alert http any any -> any any (http.user_agent; dataset:set,ut-ip-no-memcap,type ip; sid:1;)"),
    ] {
        let set = setup(name, "", &[rule], None);
        assert_eq!(set.values.lock().unwrap().limit, 32 << 20);
    }
}

#[test]
fn rule_memcap_zero() {
    let set = setup("ut-memcap-zero", "", &[
        "alert http any any -> any any (http.user_agent; dataset:set,ut-memcap-zero,type string,memcap 0; sid:1;)",
    ], None);
    assert_eq!(set.values.lock().unwrap().limit, 32 << 20);
}

#[test]
fn rule_memcap_invalid() {
    let set = setup("ut-memcap-invalid", "", &[
        "alert http any any -> any any (http.user_agent; dataset:set,ut-memcap-invalid,type string,memcap bogus; sid:1;)",
    ], None);
    assert_eq!(set.values.lock().unwrap().limit, 32 << 20);
}

#[test]
fn defaults_memcap_invalid() {
    let set = setup("ut-defaults-invalid", "%YAML 1.1\n---\ndatasets:\n  defaults:\n    memcap: bogus\n", &[
        "alert http any any -> any any (http.user_agent; dataset:set,ut-defaults-invalid,type string; sid:1;)",
    ], None);
    assert_eq!(set.values.lock().unwrap().limit, 32 << 20);
}

#[test]
fn load_no_memcap() {
    let file = File::create("ut-load-no-memcap", b"Zm9v\nYmFy\n");
    let set = setup("ut-load-no-memcap", "", &[
        "alert http any any -> any any (http.user_agent; dataset:set,ut-load-no-memcap,type string,load %s; sid:1;)",
    ], Some(&file.0));
    loaded(&set);
    assert_eq!(set.values.lock().unwrap().limit, 32 << 20);
}

#[test]
fn state_no_memcap() {
    let file = File::create("ut-state-no-memcap", b"Zm9v\nYmFy\n");
    let set = setup("ut-state-no-memcap", "%YAML 1.1\n---\ndatasets:\n  rules:\n    allow-absolute-filenames: yes\n", &[
        "alert http any any -> any any (http.user_agent; dataset:set,ut-state-no-memcap,type string,state %s; sid:1;)",
    ], Some(&file.0));
    loaded(&set);
    assert_eq!(set.values.lock().unwrap().limit, 32 << 20);
}

#[test]
fn load_rule_sets_memcap() {
    let file = File::create("ut-load-rule-memcap", b"Zm9v\nYmFy\n");
    let set = setup("ut-load-rule-memcap", "", &[
        "alert http any any -> any any (http.user_agent; dataset:set,ut-load-rule-memcap,type string,load %s,memcap 4mb; sid:1;)",
    ], Some(&file.0));
    loaded(&set);
    assert_eq!(set.values.lock().unwrap().limit, 4 << 20);
}

#[test]
fn json_load_no_memcap() {
    let file = File::create("ut-json-load", b"{\"ua\":\"foo\"}\n{\"ua\":\"bar\"}\n");
    let set = setup("ut-json-load", "", &[
        "alert http any any -> any any (http.user_agent; dataset:isset,ut-json-load,type string,load %s,format ndjson,context_key ctx,value_key ua; sid:1;)",
    ], Some(&file.0));
    loaded(&set);
    assert_eq!(set.values.lock().unwrap().limit, 32 << 20);
}

#[test]
fn json_load_shared_with_set() {
    let file = File::create("ut-json-load-set", b"{\"ua\":\"foo\"}\n{\"ua\":\"bar\"}\n");
    let set = setup("ut-json-load-set", "", &[
        "alert http any any -> any any (http.user_agent; dataset:isset,ut-json-load-set,type string,load %s,format ndjson,context_key ctx,value_key ua; sid:1;)",
        "alert http any any -> any any (http.user_agent; dataset:set,ut-json-load-set,type string; sid:2;)",
    ], Some(&file.0));
    loaded(&set);
    assert_eq!(set.values.lock().unwrap().limit, 32 << 20);
}

#[test]
fn json_no_load_shared_with_set() {
    let set = setup("ut-json-no-load", "", &[
        "alert http any any -> any any (http.user_agent; dataset:isset,ut-json-no-load,type string,format ndjson,context_key ctx,value_key ua; sid:1;)",
        "alert http any any -> any any (http.user_agent; dataset:set,ut-json-no-load,type string; sid:2;)",
    ], None);
    assert_eq!(set.values.lock().unwrap().limit, 32 << 20);
}

#[test]
fn set_recycles() {
    let set = setup("ut-recycle", "", &[
        "alert http any any -> any any (http.user_agent; dataset:set,ut-recycle,type string; sid:1;)",
    ], None);
    let mut values = set.values.lock().unwrap();
    let mut key = vec![b'A'; 16384];
    key[7] = 0;
    for i in 0..2200 {
        key[..7].copy_from_slice(format!("v{i:06}").as_bytes());
        assert!(values.set(&key).unwrap());
    }
    assert_eq!(values.limit, 32 << 20);
    assert!(values.reached);
    assert!(values.used <= values.limit);
    let mut found = 0;
    for i in 0..2200 {
        key[..7].copy_from_slice(format!("v{i:06}").as_bytes());
        found += usize::from(values.lookup(&key, false).is_some());
    }
    assert!(found > 0 && found < 2200);
    assert_eq!(found, values.map.len());
}

#[test]
fn json_types_no_load() {
    for ty in ["string", "md5", "sha256", "ipv4", "ip"] {
        let name = format!("ut-json-{ty}");
        let rule = format!("alert http any any -> any any (http.user_agent; dataset:isset,{name},\
            type {ty},format ndjson,context_key ctx,value_key ua; sid:1;)");
        let set = setup(&name, "", &[&rule], None);
        assert_eq!(set.values.lock().unwrap().limit, 32 << 20);
    }
}

#[test]
fn load_large_file() {
    let file = File::create("ut-load-large", b"");
    let mut writer = BufWriter::new(fs::File::create(&file.0).unwrap());
    let text = "A".repeat(21848 - 6);
    for i in 0..2200 { writeln!(writer, "{i:06}{text}").unwrap(); }
    writer.flush().unwrap();
    let set = setup("ut-load-large", "", &[
        "alert http any any -> any any (http.user_agent; dataset:isset,ut-load-large,type string,load %s; sid:1;)",
    ], Some(&file.0));
    let values = set.values.lock().unwrap();
    assert_eq!(values.map.len(), 2200);
    assert!(values.used > 32 << 20);
    assert_eq!(values.limit, values.used);
}

#[test]
fn state_reload_keeps_memcap() {
    let file = File::create("ut-state-reload", b"Zm9v\nYmFy\n");
    let (used, first) = round(&file.0, true);
    let (loaded, second) = round(&file.0, false);
    assert_eq!(first, 32 << 20);
    assert!(used > first / 2);
    assert!(loaded > first / 2);
    assert!(second <= first);
}

#[test]
fn thash_memcap_01() {
    let mut values = Values::new(Kind::String, 1 << 20, 128).unwrap();
    for (count, size) in [(8000, 9), (64, 16384)] {
        for i in 0..count {
            assert!(values.set(&value(i, size)).unwrap());
            assert!(values.used <= values.limit);
        }
    }
    assert!(values.reached);
}

#[test]
fn thash_memcap_02() {
    let mut values = Values::new(Kind::String, 128 << 10, 32).unwrap();
    for i in 0..100 { assert!(values.set(&value(i, 9)).unwrap()); }
    let big = value(1, 160 << 10);
    assert!(values.set(&big).is_err());
    assert!(values.used <= values.limit && values.reached);
    assert!(values.lookup(&big, false).is_none());
    for i in 0..100 { assert!(values.lookup(&value(i, 9), false).is_some()); }
}

#[test]
fn thash_memcap_03() {
    let mut values = Values::new(Kind::String, 1 << 20, 128).unwrap();
    let mut n = 0;
    while n < 20000 && !values.reached {
        assert!(values.set(&value(n, 9)).unwrap());
        n += 1;
    }
    assert!(n >= 1000 && values.reached && values.used <= values.limit);
    let stored = values.map.len();
    let long = value(4711, 16384);
    assert!(values.set(&long).unwrap());
    assert!(values.used <= values.limit);
    let left = values.map.len();
    assert!(left < stored);
    assert!(values.lookup(&long, false).is_some());
    let found = (0..n).filter(|&i| values.lookup(&value(i, 9), false).is_some()).count();
    assert_eq!(found, left - 1);
}

#[test]
fn thash_memcap_04() {
    let mut values = Values::new(Kind::String, 1 << 20, 4096).unwrap();
    let big = value(1, values.limit - values.slot - values.rows * 64 + 1);
    for i in 0..2000 { assert!(values.set(&value(i, 9)).unwrap()); }
    let before = values.used;
    assert!(values.set(&big).is_err());
    assert_eq!(values.used, before);
    assert!(values.reached && values.used <= values.limit);
    for i in 0..2000 { assert!(values.lookup(&value(i, 9), false).is_some()); }
}
