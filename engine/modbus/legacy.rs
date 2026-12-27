//! Packet and signature assertions from src/app-layer-modbus.c. These
//! tests exercise the engine adapter as well as the shared message parser.
use super::{State, Rule};
use crate::legacy::{established_tcp, replay_configured, tcp_exchange};
use sawp_modbus::{Data, Message, Read, Write};

const INVALID_FUNCTION_CODE: &[u8] = &[0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00];
const READ_COILS_REQ: &[u8] = &[0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x01, 0x78, 0x90, 0x00, 0x13];
const READ_COILS_RSP: &[u8] = &[0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x01, 0x03, 0xcd, 0x6b, 0x05];
const READ_COILS_ERROR_RSP: &[u8] = &[0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x81, 0xff];
const WRITE_SINGLE_REGISTER_REQ: &[u8] = &[0x00, 0x0a, 0x00, 0x00, 0x00, 0x06, 0x00, 0x06, 0x00, 0x01, 0x00, 0x03];
const INVALID_WRITE_SINGLE_REGISTER_REQ: &[u8] = &[0x00, 0x0a, 0x00, 0x00, 0x00, 0x04, 0x00, 0x06, 0x00, 0x01];
const WRITE_SINGLE_REGISTER_RSP: &[u8] = &[0x00, 0x0a, 0x00, 0x00, 0x00, 0x06, 0x00, 0x06, 0x00, 0x01, 0x00, 0x03];
const WRITE_MULTIPLE_REGISTERS_REQ: &[u8] = &[0x00, 0x0a, 0x00, 0x00, 0x00, 0x0b, 0x00, 0x10, 0x00, 0x01, 0x00, 0x02, 0x04, 0x00, 0x0a, 0x01, 0x02];
const WRITE_MULTIPLE_REGISTERS_RSP: &[u8] = &[0x00, 0x0a, 0x00, 0x00, 0x00, 0x06, 0x00, 0x10, 0x00, 0x01, 0x00, 0x02];
const MASK_WRITE_REGISTER_REQ: &[u8] = &[0x00, 0x0a, 0x00, 0x00, 0x00, 0x08, 0x00, 0x16, 0x00, 0x04, 0x00, 0xf2, 0x00, 0x25];
const INVALID_MASK_WRITE_REGISTER_REQ: &[u8] = &[0x00, 0x0a, 0x00, 0x00, 0x00, 0x06, 0x00, 0x16, 0x00, 0x04, 0x00, 0xf2];
const MASK_WRITE_REGISTER_RSP: &[u8] = &[0x00, 0x0a, 0x00, 0x00, 0x00, 0x08, 0x00, 0x16, 0x00, 0x04, 0x00, 0xf2, 0x00, 0x25];
const READ_WRITE_MULTIPLE_REGISTERS_REQ: &[u8] = &[0x12, 0x34, 0x00, 0x00, 0x00, 0x11, 0x00, 0x17, 0x00, 0x03, 0x00, 0x06, 0x00, 0x0e, 0x00, 0x03, 0x06, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc];
const READ_WRITE_MULTIPLE_REGISTERS_RSP: &[u8] = &[0x12, 0x34, 0x00, 0x00, 0x00, 0x0e, 0x00, 0x17, 0x0b, 0x00, 0xfe, 0x0a, 0xcd, 0x00, 0x01, 0x00, 0x03, 0x00, 0x0d, 0x00];
const FORCE_LISTEN_ONLY_MODE: &[u8] = &[0x0a, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x08, 0x00, 0x04, 0x00, 0x00];
const INVALID_PROTOCOL_ID_REQ: &[u8] = &[0x00, 0x00, 0x00, 0x01, 0x00, 0x06, 0x00, 0x01, 0x78, 0x90, 0x00, 0x13];
const INVALID_LENGTH_WRITE_MULTIPLE_REGISTERS_REQ: &[u8] = &[0x00, 0x0a, 0x00, 0x00, 0x00, 0x09, 0x00, 0x10, 0x00, 0x01, 0x00, 0x02, 0x04, 0x00, 0x0a, 0x01, 0x02];
const EXCEEDED_LENGTH_WRITE_MULTIPLE_REGISTERS_REQ: &[u8] = &[0x00, 0x0a, 0x00, 0x00, 0xff, 0xfa, 0x00, 0x10, 0x00, 0x01, 0x7f, 0xf9, 0xff];
const INVALID_LENGTH_PDUWRITE_MULTIPLE_REGISTERS_REQ: &[u8] = &[0x00, 0x0a, 0x00, 0x00, 0x00, 0x02, 0x00, 0x10];

fn feed(state: &mut State, dir: usize, data: &[u8]) {
    assert_eq!(state.feed(dir, data), data.len());
    assert!(!state.stopped);
}

fn request(state: &State) -> &Message {
    state.parser.transactions.last().unwrap().request.as_ref().unwrap()
}

fn check_coils(msg: &Message) {
    assert_eq!(msg.function.raw, 1);
    assert_eq!(msg.data, Data::Read(Read::Request { address: 0x7890, quantity: 19 }));
}

fn check_write(msg: &Message) {
    assert_eq!(msg.function.raw, 16);
    assert_eq!(msg.data, Data::Write(Write::MultReq {
        address: 1, quantity: 2, data: vec![0x00, 0x0a, 0x01, 0x02],
    }));
}

fn alert(state: &State, text: &str) {
    let flow = established_tcp(502);
    let config = [("app-layer.protocols.modbus.enabled".into(), "yes".into())].into_iter().collect();
    let rule = Rule::compile(text, &config).unwrap();
    assert_eq!(rule.sid, 1);
    assert!(state.parser.transactions.iter().any(|tx| rule.matches_modbus(&flow, tx, false)));
}

fn check_depth(messages: &[(bool, &[u8])]) {
    let config = [
        ("app-layer.protocols.modbus.enabled".into(), "yes".into()),
        ("stream.reassembly.depth".into(), "0".into()),
    ].into_iter().collect();
    let policy = crate::flow::Policy::from_config(&config).unwrap();
    let frames = tcp_exchange(502, messages);
    let rules = ["alert modbus any any -> any any (modbus.function:1; flow:to_server; sid:1;)"];
    let trace = replay_configured(101, &frames, &rules, &config, policy, true);
    assert_eq!(trace.sids, [1]);
    assert_eq!(trace.stream_depths.len(), frames.len());
    assert_eq!(trace.stream_depths.last(), Some(&[Some(0), Some(0)]));
    for pair in trace.stream_depths { assert!(pair.into_iter().flatten().all(|depth| depth == 0)); }
}

#[test]
fn parser_01() {
    let mut state = State::default();
    feed(&mut state, 0, READ_COILS_REQ);
    check_coils(request(&state));
    feed(&mut state, 1, READ_COILS_RSP);
    assert_eq!(state.parser.transactions.len(), 1);
    assert!(state.parser.transactions[0].response.is_some());
}

#[test]
fn parser_02() {
    let mut state = State::default();
    feed(&mut state, 0, WRITE_MULTIPLE_REGISTERS_REQ);
    check_write(request(&state));
    feed(&mut state, 1, WRITE_MULTIPLE_REGISTERS_RSP);
    assert_eq!(state.parser.transactions.len(), 1);
    assert!(state.parser.transactions[0].response.is_some());
}

#[test]
fn parser_03() {
    let mut state = State::default();
    feed(&mut state, 0, READ_WRITE_MULTIPLE_REGISTERS_REQ);
    let msg = request(&state);
    assert_eq!(msg.function.raw, 23);
    assert_eq!(msg.data, Data::ReadWrite {
        read: Read::Request { address: 3, quantity: 6 },
        write: Write::MultReq {
            address: 14, quantity: 3, data: vec![0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc],
        },
    });
    feed(&mut state, 1, READ_WRITE_MULTIPLE_REGISTERS_RSP);
    assert_eq!(state.parser.transactions.len(), 1);
    assert!(state.parser.transactions[0].response.is_some());
    alert(&state, r#"alert modbus any any -> any any (msg:"Modbus Data mismatch"; app-layer-event: modbus.value_mismatch; sid:1;)"#);
}

#[test]
fn parser_04() {
    let mut state = State::default();
    feed(&mut state, 0, FORCE_LISTEN_ONLY_MODE);
    let msg = request(&state);
    assert_eq!(msg.function.raw, 8);
    assert!(matches!(&msg.data, Data::Diagnostic { func, .. } if func.raw == 4));
}

#[test]
fn parser_05() {
    let mut state = State::default();
    feed(&mut state, 0, INVALID_PROTOCOL_ID_REQ);
    alert(&state, r#"alert modbus any any -> any any (msg:"Modbus invalid Protocol version"; app-layer-event: modbus.invalid_protocol_id; sid:1;)"#);
}

#[test]
fn parser_06() {
    let mut state = State::default();
    feed(&mut state, 1, READ_COILS_RSP);
    assert_eq!(state.parser.transactions.len(), 1);
    assert!(state.parser.transactions[0].request.is_none());
    assert!(state.parser.transactions[0].response.is_some());
    alert(&state, r#"alert modbus any any -> any any (msg:"Modbus unsolicited response"; app-layer-event: modbus.unsolicited_response; sid:1;)"#);
}

#[test]
fn parser_07() {
    let mut state = State::default();
    assert!(state.feed(0, INVALID_LENGTH_WRITE_MULTIPLE_REGISTERS_REQ) < INVALID_LENGTH_WRITE_MULTIPLE_REGISTERS_REQ.len());
    assert!(!state.stopped);
    alert(&state, r#"alert modbus any any -> any any (msg:"Modbus invalid Length"; app-layer-event: modbus.invalid_length; sid:1;)"#);
}

#[test]
fn parser_08() {
    let mut state = State::default();
    feed(&mut state, 0, READ_COILS_REQ);
    check_coils(request(&state));
    feed(&mut state, 1, READ_COILS_ERROR_RSP);
    assert_eq!(state.parser.transactions.len(), 1);
    assert!(state.parser.transactions[0].response.is_some());
    alert(&state, r#"alert modbus any any -> any any (msg:"Modbus Exception code invalid"; app-layer-event: modbus.invalid_exception_code; sid:1;)"#);
}

#[test]
fn parser_09() {
    let mut state = State::default();
    assert_eq!(state.feed(0, &READ_COILS_REQ[..9]), 0);
    assert!(state.parser.transactions.is_empty());
    feed(&mut state, 0, READ_COILS_REQ);
    check_coils(request(&state));
    assert_eq!(state.feed(1, &READ_COILS_RSP[..2]), 0);
    feed(&mut state, 1, READ_COILS_RSP);
    assert_eq!(state.parser.transactions.len(), 1);
    assert!(state.parser.transactions[0].response.is_some());
}

#[test]
fn parser_10() {
    let mut state = State::default();
    let requests = [READ_COILS_REQ, WRITE_MULTIPLE_REGISTERS_REQ].concat();
    feed(&mut state, 0, &requests);
    assert_eq!(state.parser.transactions.len(), 2);
    check_write(request(&state));
    let replies = [READ_COILS_RSP, WRITE_MULTIPLE_REGISTERS_RSP].concat();
    feed(&mut state, 1, &replies);
    assert_eq!(state.parser.transactions.len(), 2);
    assert!(state.parser.transactions.iter().all(|t| t.response.is_some()));
}

#[test]
fn parser_11() {
    let mut state = State::default();
    let mut data = EXCEEDED_LENGTH_WRITE_MULTIPLE_REGISTERS_REQ.to_vec();
    data.resize(65536, 0);
    feed(&mut state, 0, &data);
    alert(&state, r#"alert modbus any any -> any any (msg:"Modbus invalid Length"; app-layer-event: modbus.invalid_length; sid:1;)"#);
}

#[test]
fn parser_12() {
    let mut state = State::default();
    feed(&mut state, 0, INVALID_LENGTH_PDUWRITE_MULTIPLE_REGISTERS_REQ);
    alert(&state, r#"alert modbus any any -> any any (msg:"Modbus invalid Length"; app-layer-event: modbus.invalid_length; sid:1;)"#);
}

#[test]
fn parser_13() {
    let mut state = State::default();
    feed(&mut state, 0, MASK_WRITE_REGISTER_REQ);
    assert_eq!(request(&state).function.raw, 22);
    assert!(matches!(request(&state).data, Data::Write(Write::Mask { and_mask: 0xf2, or_mask: 0x25, .. })));
    feed(&mut state, 1, MASK_WRITE_REGISTER_RSP);
    assert_eq!(state.parser.transactions.len(), 1);
    assert!(state.parser.transactions[0].response.is_some());
}

#[test]
fn parser_14() {
    let mut state = State::default();
    feed(&mut state, 0, WRITE_SINGLE_REGISTER_REQ);
    assert_eq!(request(&state).function.raw, 6);
    assert_eq!(request(&state).data, Data::Write(Write::Other { address: 1, data: 3 }));
    feed(&mut state, 1, WRITE_SINGLE_REGISTER_RSP);
    assert_eq!(state.parser.transactions.len(), 1);
    assert!(state.parser.transactions[0].response.is_some());
}

#[test]
fn parser_15() {
    let mut state = State::default();
    feed(&mut state, 0, INVALID_MASK_WRITE_REGISTER_REQ);
    assert_eq!(request(&state).function.raw, 22);
    alert(&state, r#"alert modbus any any -> any any (msg:"Modbus invalid Length"; app-layer-event: modbus.invalid_length; sid:1;)"#);
    feed(&mut state, 1, MASK_WRITE_REGISTER_RSP);
    assert_eq!(state.parser.transactions.len(), 1);
    let response = state.parser.transactions[0].response.as_ref().unwrap();
    assert_eq!(response.function.raw, 22);
}

#[test]
fn parser_16() {
    let mut state = State::default();
    feed(&mut state, 0, INVALID_WRITE_SINGLE_REGISTER_REQ);
    assert_eq!(request(&state).function.raw, 6);
    assert_eq!(request(&state).data, Data::ByteVec(vec![0, 1]));
    alert(&state, r#"alert modbus any any -> any any (msg:"Modbus invalid Length"; app-layer-event: modbus.invalid_length; sid:1;)"#);
    feed(&mut state, 1, WRITE_SINGLE_REGISTER_RSP);
    assert_eq!(state.parser.transactions.len(), 1);
    let response = state.parser.transactions[0].response.as_ref().unwrap();
    assert_eq!(response.function.raw, 6);
    assert!(matches!(response.data, Data::Write(Write::Other { address: 1, .. })));
}

#[test]
fn parser_17() {
    check_depth(&[(false, READ_COILS_REQ), (true, READ_COILS_RSP)]);
}

#[test]
fn parser_18() {
    check_depth(&[
        (false, &READ_COILS_REQ[..9]), (false, &READ_COILS_REQ[9..]),
        (true, &READ_COILS_RSP[..2]), (true, &READ_COILS_RSP[2..]),
    ]);
}

#[test]
fn parser_19() {
    let mut state = State::default();
    feed(&mut state, 0, INVALID_FUNCTION_CODE);
    alert(&state, r#"alert modbus any any -> any any (msg:"Modbus invalid Function code"; app-layer-event: modbus.invalid_function_code; sid:1;)"#);
}

fn parser_depth(gap: bool) {
    use crate::stream::Budget;
    use crate::legacy::tcp_frame;
    const DEFAULT: usize = 1024 * 1024;
    const ELEVATED: usize = 4 * DEFAULT;
    let mut flow = established_tcp(502);
    let mut state = State::default();
    let budget = Budget::new(DEFAULT, 8 * DEFAULT);
    let mut counts = crate::driver::Stats::default();
    for stream in &mut flow.streams {
        let mut side = budget.stream();
        side.file_depth(Some(ELEVATED));
        *stream = Some(Box::new(side));
    }
    let send = |flow: &mut crate::flow::Flow, seq| {
        let frame = tcp_frame(502, 0, seq, 1, 24, READ_COILS_REQ);
        let packet = crate::decode::Packet::decode(101, &frame, false).unwrap();
        flow.streams[0].as_mut().unwrap().accept(&packet);
    };
    let depths = |flow: &crate::flow::Flow| flow.streams.each_ref().map(|s| s.as_ref().unwrap().depth());
    send(&mut flow, 100);
    assert!(state.deliver(&mut flow, 0, Some(112), &budget, &mut counts));
    assert_eq!(state.parser.transactions.len(), 1);
    assert_eq!(depths(&flow), [ELEVATED; 2]);
    if gap {
        send(&mut flow, 124);
        assert!(state.deliver(&mut flow, 0, Some(112), &budget, &mut counts));
        assert_eq!(depths(&flow), [ELEVATED; 2]);
        assert!(!state.deliver(&mut flow, 0, Some(136), &budget, &mut counts));
        assert!(state.stopped);
        assert_eq!(depths(&flow), [DEFAULT; 2]);
        assert_eq!(counts.modbus_gaps, 1);
        assert_eq!(flow.gap, [true, false]);
    } else {
        assert!(!state.stopped);
        assert_eq!(counts.modbus_gaps, 0);
    }
}

#[test]
fn reset_on_gap() {
    parser_depth(true);
}

#[test]
fn keep_parser_depth() {
    parser_depth(false);
}
