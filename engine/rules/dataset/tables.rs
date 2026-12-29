//! util-hash.c and util-hashlist.c. The native engine uses a row index
//! for datasets and insertion order for named flow variables.
use super::*;
use crate::variables::FlowStrings;

fn table() -> Values {
    Values::new(Kind::String, DEFAULT_MEMCAP, 1024).unwrap()
}

#[test]
fn allocate_rows() {
    let t = table();
    assert_eq!(t.rows, 1024);
    assert!(t.map.is_empty() && t.order.is_empty());
}

#[test]
fn row_hash() {
    let mut t = table();
    let key = b"Four score and seven years ago";
    assert_eq!(t.row(key), 0x17770551 % 1024);
    assert!(t.set(key).unwrap());
    assert_eq!(t.order.first_key_value().unwrap().0.0, t.row(key));
}

#[test]
fn reject_empty_table() {
    assert!(Values::new(Kind::String, DEFAULT_MEMCAP, 0).is_err());
}

#[test]
fn default_byte_comparison() {
    let mut t = table();
    assert!(t.set(b"test").unwrap());
    assert!(!t.set(&b"test\0"[..4]).unwrap());
    for key in [&b"tes"[..], b"test\0", b"Test"] {
        assert!(t.lookup(key, false).is_none());
    }
}

#[test]
fn fixed_width_comparison() {
    let mut registry = Registry::default();
    let mut test = |s| registry.compile("dataset", s, Path::new("."), &BTreeMap::new()).unwrap();
    let add = test("set,addr,type ipv4");
    let has = test("isset,addr");
    assert!(add.matches(b"test"));
    assert!(has.matches(b"test"));
    for key in [&b"Test"[..], b"tes", b"test\0"] {
        assert!(!has.matches(key));
    }
}

#[test]
fn empty_slice() {
    let mut t = table();
    assert!(t.set(&b"test"[..0]).unwrap());
    assert_eq!(t.lookup(b"", false), Some(&b""[..]));
    assert!(t.lookup(b"test", false).is_none());
}

#[test]
fn add_lookup_remove() {
    let mut t = table();
    assert!(t.set(b"test").unwrap());
    assert_eq!(t.lookup(b"test", false), Some(&b"test"[..]));
    assert!(t.remove(b"test"));
    assert!(t.lookup(b"test", false).is_none());
    assert!(t.map.is_empty() && t.order.is_empty());
}

#[test]
fn absent_keeps_other_key() {
    let mut t = table();
    assert!(t.set(b"test").unwrap());
    assert!(t.lookup(b"test2", false).is_none());
    assert!(!t.remove(b"test2"));
    assert_eq!(t.lookup(b"test", false), Some(&b"test"[..]));
    assert!(t.remove(b"test"));
}

#[test]
fn remove_twice_from_same_row() {
    let mut t = Values::new(Kind::String, DEFAULT_MEMCAP, 1).unwrap();
    assert_eq!(t.row(b"abc"), t.row(b"iln"));
    assert!(t.set(b"abc").unwrap());
    assert!(t.set(b"iln").unwrap());
    assert!(t.touch(b"iln"));
    assert!(t.touch(b"abc"));
    assert!(t.remove(b"abc"));
    assert!(!t.touch(b"abc"));
    assert!(t.touch(b"iln"));
    assert!(!t.remove(b"abc"));
    assert!(t.touch(b"iln"));
    assert_eq!(t.map.len(), 1);
    assert_eq!(t.order.len(), 1);
    assert_eq!(&**t.order.values().next().unwrap(), b"iln");
}

#[test]
fn allocate_ordered() {
    let vars = FlowStrings::with_capacity(1024);
    assert!(vars.capacity() >= 1024);
    assert!(vars.first().is_none() && vars.last().is_none());
}

#[test]
fn borrowed_ordered_hash() {
    use std::hash::BuildHasher;
    let mut vars = FlowStrings::with_capacity(1024);
    vars.insert("test".into(), vec![1]);
    let key = vars.first().unwrap().0;
    assert_eq!(vars.hasher().hash_one(key), vars.hasher().hash_one("test"));
    assert_eq!(vars.get_index_of("test"), Some(0));
}

#[test]
fn empty_row_configuration() {
    // The ordered dataset index requires a nonzero row count. A
    // configured zero falls back to the default before allocation.
    assert!(Values::new(Kind::Ipv4, DEFAULT_MEMCAP, 0).is_err());
    let set = Registry::default().compile("dataset", "set,seen,type string,hashsize 0",
        Path::new("."), &BTreeMap::new()).unwrap();
    assert_eq!(set.set.values.lock().unwrap().rows, DEFAULT_ROWS);
    assert!(set.matches(b"test"));
}

#[test]
fn ordered_empty_key() {
    let mut vars = FlowStrings::default();
    assert_eq!(vars.insert("test"[..0].into(), Vec::new()), None);
    assert!(vars.contains_key(""));
}

#[test]
fn first_and_last() {
    let mut vars = FlowStrings::default();
    vars.insert("test".into(), Vec::new());
    assert_eq!(vars.first().unwrap().0, "test");
    assert_eq!(vars.first(), vars.last());
    vars.insert("second".into(), vec![1]);
    assert_eq!(vars.first().unwrap().0, "test");
    assert_eq!(vars.last().unwrap().0, "second");
}

#[test]
fn ordered_key_identity() {
    let mut vars = FlowStrings::default();
    vars.insert("test".into(), b"test".to_vec());
    let (key, data) = vars.first().unwrap();
    assert_eq!(data.as_slice(), b"test");
    assert!(std::ptr::eq(data, vars.get(key).unwrap()));
}

#[test]
fn ordered_add_lookup_remove() {
    let mut vars = FlowStrings::default();
    vars.insert("test".into(), b"test".to_vec());
    assert_eq!(vars.get("test").unwrap(), b"test");
    assert_eq!(vars.shift_remove("test").unwrap(), b"test");
    assert!(!vars.contains_key("test"));
    assert!(vars.first().is_none() && vars.last().is_none());
}

#[test]
fn ordered_remove_absent() {
    let mut vars = FlowStrings::default();
    vars.insert("test".into(), b"test".to_vec());
    assert!(!vars.contains_key("test2"));
    assert!(vars.shift_remove("test2").is_none());
    assert_eq!(vars.first().unwrap().0, "test");
    assert_eq!(vars.get("test").unwrap(), b"test");
    assert!(vars.shift_remove("test").is_some());
}
