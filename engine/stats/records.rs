//! output-json-stats.c serializes thread names as single JSON keys.
use super::*;

fn worker() -> (String, Value) {
    let mut value = json!({});
    insert(&mut value, "capture.kernel_packets", 42);
    insert(&mut value, "capture.kernel_drops", 4711);
    ("W#01-bond0.30".into(), value)
}

#[test]
fn thread_name_with_dot() {
    let value = json_tables(vec![worker()]);
    assert_eq!(value, json!({"threads": {"W#01-bond0.30": {
        "capture": {"kernel_packets": 42, "kernel_drops": 4711}
    }}}));
}

#[test]
fn dotted_names_and_sparse_threads() {
    let mut total = json!({});
    insert(&mut total, "tcp.syn", 1234);
    let mut manager = json!({});
    insert(&mut manager, "flow.mgr.full_hash_passes", 10);
    let value = json_tables(vec![("Total".into(), total), worker(), ("FM#01".into(), manager)]);
    assert_eq!(value, json!({"tcp":{"syn":1234}, "threads": {
        "W#01-bond0.30":{"capture":{"kernel_packets":42,"kernel_drops":4711}},
        "FM#01":{"flow":{"mgr":{"full_hash_passes":10}}}
    }}));
}
