//! FTP control transactions and retained request/response buffers.
use super::*;
use crate::legacy::{Alerts, tcp_flow};

fn exchange(request: &[u8], response: &[u8], options: Settings) -> State {
    let mut state = State::default();
    let mut next = 0;
    assert_eq!(state.feed(0, request, options, &mut next), request.len());
    assert_eq!(state.feed(1, response, options, &mut next), response.len());
    assert!(!state.stopped);
    state
}

impl State {
    fn retained(&self) -> usize {
        self.storage.as_ref().unwrap().charge.bytes() - CONTROL - self.port_line_size
    }
}

fn settings() -> Settings {
    Settings::load(&BTreeMap::new()).unwrap()
}

fn release(state: &mut State) {
    let mut flow = tcp_flow(21);
    let mut output = Alerts::default();
    let mut counts = Stats::default();
    for dir in 0..2 {
        state.emit(&mut flow, Some(dir), Some(1), Default::default(), &mut counts, &mut output).unwrap();
    }
}

#[test]
fn active_request() {
    let state = exchange(b"PORT 192,168,1,1,0,80\r\n", b"", settings());
    assert_eq!(state.pending[0].command, Some("PORT"));
    assert_eq!(state.pending[0].proposed_port, Some(80));
}

#[test]
fn active_retr() {
    let mut state = exchange(b"PORT 192,168,1,1,0,80\r\n", b"227 OK\r\n", settings());
    let mut next = 1;
    assert_eq!(state.feed(0, b"RETR\r\n", settings(), &mut next), 6);
    assert_eq!(state.pending[1].command, Some("RETR"));
    assert_eq!(state.pending[1].events, ["file_without_name"]);
    assert!(state.pending[1].transfer.is_none());
    assert_eq!(state.port, Some((80, true)));
    let valid = b"RETR item.txt\r\n";
    assert_eq!(state.feed(0, valid, settings(), &mut next), valid.len());
    assert_eq!(state.pending[2].transfer.as_ref().map(|t| (t.port, t.active)), Some((80, true)));
}

#[test]
fn active_stor() {
    let mut state = exchange(b"PORT 192,168,1,1,0,80\r\n", b"227 OK\r\n", settings());
    let mut next = 1;
    assert_eq!(state.feed(0, b"STOR\r\n", settings(), &mut next), 6);
    assert_eq!(state.pending[1].command, Some("STOR"));
    assert_eq!(state.pending[1].events, ["file_without_name"]);
    assert!(state.pending[1].transfer.is_none());
    assert_eq!(state.port, Some((80, true)));
    let valid = b"STOR item.txt\r\n";
    assert_eq!(state.feed(0, valid, settings(), &mut next), valid.len());
    assert_eq!(state.pending[2].transfer.as_ref().map(|t| (t.port, t.active)), Some((80, true)));
}

#[test]
fn padded_request_accounting() {
    let mut state = exchange(b"USER anonymous                                        \r\n",
        b"230 OK\r\n", settings());
    let plain = exchange(b"USER anonymous\r\n", b"230 OK\r\n", settings());
    assert_eq!(state.pending[0].command, Some("USER"));
    assert_eq!(state.pending[0].request_line, b"USER anonymous\0");
    assert_eq!(state.pending[0].command_data().unwrap(), b"anonymous\0");
    assert_eq!(state.pending[0].argument(), b"anonymous");
    assert_eq!(state.retained(), plain.retained());
    release(&mut state);
    assert_eq!(state.retained(), 0);
}

#[test]
fn guessed_reply_releases_its_charge_after_packet_logging() {
    let mut state = exchange(b"NOOP\r\n", b"200 OK\r\n", settings());
    let retained = state.retained();
    assert!(retained > 0);
    state.guess_tx = true;
    release(&mut state);
    assert_eq!(state.pending.len(), 1);
    assert_eq!(state.retained(), retained);
    state.finish_packet();
    assert!(state.pending.is_empty());
    assert_eq!(state.retained(), 0);
    state.finish_packet();
    assert_eq!(state.retained(), 0);
}

#[test]
fn padded_active_request() {
    let state = exchange(b"PORT 192,168,1,1,0,80          \r\n", b"227 OK\r\n", settings());
    assert_eq!(state.pending[0].command, Some("PORT"));
    assert_eq!(state.pending[0].request_line, b"PORT 192,168,1,1,0,80\0");
    assert_eq!(state.pending[0].port_payload, b"PORT 192,168,1,1,0,80          \r\n");
    assert_eq!(state.port, Some((80, true)));
}

#[test]
fn preliminary_limit_retains_completion() {
    let options = settings();
    let mut response = b"150 \r\n".repeat(100);
    response.extend_from_slice(b"226 done\r\n");
    let state = exchange(b"USER anonymous\r\n", &response, options);
    assert_eq!(state.pending.len(), 1);
    let tx = &state.pending[0];
    assert_eq!(tx.preliminary, options.preliminary);
    assert_eq!(tx.codes.len(), options.preliminary + 1);
    assert_eq!(tx.codes.last().unwrap(), "226");
    assert_eq!(tx.events, ["too_many_preliminary_responses"]);
    assert!(tx.finished);
}

#[test]
fn multiline_features_are_not_preliminary() {
    let mut response = b"211-Features:\r\n".to_vec();
    response.extend(b"211-SIZE\r\n".repeat(100));
    response.extend_from_slice(b"211 End\r\n");
    let state = exchange(b"FEAT\r\n", &response, settings());
    assert_eq!(state.pending.len(), 1);
    let tx = &state.pending[0];
    assert_eq!(tx.replies.len(), 102);
    assert_eq!(tx.preliminary, 0);
    assert!(tx.events.is_empty());
    assert!(tx.finished);
}

#[test]
fn excess_truncated_responses_charge_nothing() {
    let options = settings();
    let mut response = b"150 \r\n".repeat(options.preliminary);
    let baseline = exchange(b"USER anonymous\r\n", &response, options);
    for _ in 0..3 {
        response.extend_from_slice(b"150 ");
        response.extend(vec![b'x'; options.line + 12]);
        response.extend_from_slice(b"\r\n");
    }
    let state = exchange(b"USER anonymous\r\n", &response,
        Settings { cap: CONTROL + baseline.retained(), ..options });
    let tx = &state.pending[0];
    assert_eq!(tx.preliminary, options.preliminary);
    assert_eq!(tx.events, ["too_many_preliminary_responses", "response_command_too_long"]);
    assert_eq!(state.retained(), baseline.retained());
    assert!(!tx.finished);
}

#[test]
fn shrinking_retained_transaction_storage() {
    // Rust releases owned lines as a transaction leaves the queue.
    // Allocate two 512-byte transactions, then retire only the first.
    let options = Settings { cap: 1024 * 1024, ..settings() };
    let mut requests = b"USER ".to_vec();
    requests.resize(308, b'a');
    requests.extend_from_slice(b"\r\nUSER ");
    requests.extend(vec![b'b'; 378]);
    requests.extend_from_slice(b"\r\n");
    let mut state = exchange(&requests, b"200 \r\n", options);
    assert_eq!(state.retained(), 1024);
    release(&mut state);
    assert_eq!(state.pending.len(), 1);
    assert_eq!(state.retained(), 512);
    assert_eq!(state.pending[0].argument().len(), 378);
}

#[test]
fn reservations_are_shared_by_connections_and_released_on_drop() {
    let options = Settings { cap: 2 * CONTROL + TRANSACTION + 5, ..settings() };
    let config = Config::new(options);
    let fresh = || State { storage: Some(config.tracker()), ..Default::default() };
    let mut next = 0;
    let mut first = fresh();
    first.feed(0, b"NOOP\r\n", options, &mut next);
    assert_eq!(config.used(), CONTROL + TRANSACTION + 5);
    let mut second = fresh();
    second.feed(0, b"QUIT\r\n", options, &mut next);
    assert!(second.initialized && second.stopped);
    assert_eq!(config.used(), options.cap);
    let mut third = fresh();
    third.feed(0, b"QUIT\r\n", options, &mut next);
    assert!(third.stopped && !third.initialized);
    assert_eq!(config.failures.load(Ordering::Relaxed), 2);
    drop(first);
    let mut fourth = fresh();
    fourth.feed(0, b"QUIT\r\n", options, &mut next);
    assert!(!fourth.stopped);
    assert_eq!(config.used(), options.cap);
    drop((second, third, fourth));
    assert_eq!(config.used(), 0);
}

#[test]
fn response_wrapper_admission_precedes_line_accounting() {
    let options = Settings { cap: CONTROL + TRANSACTION + RESPONSE_WRAPPER, ..settings() };
    let config = Config::new(options);
    let mut state = State { storage: Some(config.tracker()), ..Default::default() };
    let mut next = 0;
    state.feed(1, b"220 Ready\r\n", options, &mut next);
    assert_eq!(state.pending[0].codes, ["220"]);
    assert_eq!(config.used(), options.cap + RESPONSE_LINE + 8);
    assert_eq!(config.failures.load(Ordering::Relaxed), 0);
    release(&mut state);
    assert_eq!(config.used(), CONTROL);
    drop(state);
    assert_eq!(config.used(), 0);
}

#[test]
fn failed_request_copy_does_not_reject_the_transaction() {
    let options = Settings { cap: CONTROL + TRANSACTION, ..settings() };
    let config = Config::new(options);
    let mut state = State { storage: Some(config.tracker()), ..Default::default() };
    let mut next = 0;
    state.feed(0, b"NOOP\r\n", options, &mut next);
    assert_eq!(next, 1);
    assert!(!state.stopped);
    assert_eq!(state.pending[0].command, Some("NOOP"));
    assert!(state.pending[0].command_data().is_none());
    state.feed(1, b"200 OK\r\n", options, &mut next);
    assert!(state.pending[0].finished);
    assert!(state.pending[0].codes.is_empty());
    assert_eq!(config.failures.load(Ordering::Relaxed), 2);
    release(&mut state);
    assert_eq!(config.used(), CONTROL);
}

#[test]
fn preliminary_needs_a_whitespace_separator() {
    for reply in [b"150\r\n".as_slice(), b"150-Features\r\n"] {
        let state = exchange(b"USER anonymous\r\n", reply, settings());
        assert_eq!(state.pending[0].preliminary, 0);
        assert!(state.pending[0].finished);
    }
    let state = exchange(b"USER anonymous\r\n", b"150\tworking\r\n", settings());
    assert_eq!(state.pending[0].preliminary, 1);
    assert!(!state.pending[0].finished);
}
