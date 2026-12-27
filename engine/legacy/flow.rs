//! DetectFlowSigTest01 from src/detect-flow.c.
use super::{replay, tcp_exchange};

#[test]
fn sig01() {
    let frames = tcp_exchange(9000, &[(false, b"supernovaduper")]);
    assert_eq!(replay(101, &frames, &[
        r#"alert tcp any any -> any any (msg:"dummy"; content:"nova"; flow:no_stream; sid:1;)"#,
    ]), [1]);
}
