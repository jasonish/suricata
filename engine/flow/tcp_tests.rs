//! Session tests replayed through the normal flow table and TCP window.
use super::*;
use crate::stream_events::StreamEvents as E;

struct Conversation {
    table: Table,
    number: u64,
}

impl Conversation {
    fn new(options: &[(&str, &str)]) -> Self {
        let settings = options.iter().map(|&(k, v)| (k.into(), v.into())).collect();
        Self { table: Table::new(Policy::from_config(&settings).unwrap()), number: 0 }
    }

    fn data(&mut self, dir: usize, seq: u32, ack: u32, flags: u8, data: &[u8]) -> &Flow {
        let frame = crate::legacy::tcp_frame(80, dir, seq, ack, flags, data);
        self.track(&frame)
    }

    fn track(&mut self, frame: &[u8]) -> &Flow {
        let p = Packet::decode(101, frame, false).unwrap();
        self.number += 1;
        let memory = self.table.policy.stream_memory.clone();
        let (flow, reverse) = self.table.track(&p, DateTime::UNIX_EPOCH, self.number, frame.len()).unwrap().unwrap();
        if !flow.invalid_fin && !flow.invalid_handshake && !flow.session.held_handshake && !flow.rejected_reset(&p) &&
                !flow.session.keepalive_octet && !flow.session.events.contains(E::PKT_INVALID_TIMESTAMP) &&
                !flow.finished_close() && !flow.session.repeated_fin(p.header[13]) &&
                !flow.session.events.rejected_handshake() {
            let established = flow.window_established();
            let base = crate::stream::ack_base(flow, usize::from(!reverse), false);
            flow.update_window(reverse, &p, established, base, &memory);
        }
        flow
    }

    fn send(&mut self, dir: usize, seq: u32, ack: u32, flags: u8) -> &Flow {
        self.data(dir, seq, ack, flags, b"")
    }

    fn handshake(&mut self, a: u32, b: u32) {
        assert_eq!(self.send(0, a, 0, 2).tcp_state, "syn_sent");
        assert_eq!(self.send(1, b, a.wrapping_add(1), 18).tcp_state, "syn_recv");
        assert_eq!(self.send(0, a.wrapping_add(1), b.wrapping_add(1), 16).tcp_state, "established");
    }
}

#[test]
fn compact_handshake_preserves_sequences_and_session_ownership() {
    let mut c = Conversation::new(&[]);
    c.send(0, 100, 0, 2);
    c.table.settle();
    assert_eq!((c.table.flows.len(), c.table.compact.tcp), (0, 1));
    c.send(1, 500, 101, 18);
    c.table.settle();
    assert_eq!(c.table.compact.tcp, 1);
    let f = c.send(0, 101, 501, 16);
    assert_eq!(f.tcp_state, "established");
    let public = f.public_id;
    c.table.settle();
    assert_eq!((c.table.flows.len(), c.table.compact.tcp), (0, 1));
    let f = c.data(0, 101, 501, 24, b"hello");
    assert_eq!((f.id, f.public_id, f.packets), (1, public, [3, 1]));
    assert_eq!(f.progress[0].next_seq(), Some(106));
    assert_eq!(f.progress[1].isn(), Some(500));
    c.table.settle();
    assert_eq!((c.table.flows.len(), c.table.compact.tcp), (1, 0));
    assert_eq!(c.table.total, 1);
    assert_eq!(c.table.session_counts().reused, 0);
}

#[test]
fn compact_tcp_obeys_state_specific_emergency_timeouts() {
    for (state, idle, deadline) in [("new", 1, 7), ("established", 5, 8), ("closed", 3, 9)] {
        let mut c = Conversation::new(&[("flow.hash-size", "1"), ("flow.prealloc", "0"),
            ("flow.memcap", "360"), ("flow-timeouts.tcp.emergency-new", "7"),
            ("flow-timeouts.tcp.emergency-established", "8"), ("flow-timeouts.tcp.emergency-closed", "9")]);
        match state {
            "new" => { c.send(0, 100, 0, 2); }
            "established" => c.handshake(100, 500),
            _ => {
                c.send(0, 100, 0, 2);
                c.send(1, 0, 101, 20);
            }
        }
        c.table.settle();
        assert_eq!(c.table.compact.tcp, 1);
        let (_, key) = c.table.compact.first().unwrap();
        let at = |s| DateTime::UNIX_EPOCH + TimeDelta::seconds(s);
        assert!(!c.table.compact.evictable(&key, at(idle)));
        assert!(c.table.compact.evictable(&key, at(idle + 1)));
        assert!(c.table.reserve(&super::tests::packet(), at(0)).is_err());
        assert_eq!(c.table.emergencies(), (1, 0));
        assert!(c.table.expire(at(deadline - 1)).is_none());
        let flow = c.table.expire(at(deadline)).unwrap();
        assert_eq!((flow.state(), flow.reason, flow.recycle), (state, "timeout", state != "established"));
        assert_eq!(c.table.compact.tcp, 0);
    }
}

#[test]
fn compact_established_session_precedes_newer_recycled_tuples() {
    let mut c = Conversation::new(&[("flow.hash-size", "1")]);
    c.handshake(100, 500);
    c.table.settle();
    let mut udp = super::tests::packet();
    udp.ports[0] += 5;
    c.table.track(&udp, DateTime::UNIX_EPOCH, 4, 52).unwrap();
    let next = crate::legacy::tcp_frame(81, 0, 3333, 0, 2, b"");
    let p = Packet::decode(101, &next, false).unwrap();
    c.table.track(&p, DateTime::UNIX_EPOCH, 5, next.len()).unwrap();
    c.table.settle();
    assert_eq!((c.table.compact.tcp, c.table.compact.len()), (2, 3));
    let (end, _) = c.table.shutdown(Flow::needs_reassembly).unwrap();
    let result = end.map(|f| (f.id, f.recycle)).collect::<Vec<_>>();
    assert_eq!(result, [(1, false), (5, true), (4, true)]);
}

#[test]
fn compact_closed_session_can_be_reused_before_shutdown() {
    let mut c = Conversation::new(&[]);
    c.send(0, 1111, 0, 2);
    assert_eq!(c.send(1, 0, 1112, 20).tcp_state, "closed");
    c.table.settle();
    assert_eq!(c.table.compact.tcp, 1);
    let frame = crate::legacy::tcp_frame(80, 0, 3333, 0, 2, b"");
    let retry = Packet::decode(101, &frame, false).unwrap();
    assert!(c.table.defer_reuse(&retry));
    assert_eq!(c.table.compact.tcp, 0);
    assert_eq!(c.track(&frame).id, 3);
    let prior = c.table.local_timeout().unwrap();
    assert_eq!((prior.id, prior.reason, prior.packets), (1, "tcp_reuse", [1, 1]));
    c.table.settle();
    assert_eq!(c.table.compact.tcp, 1);
    let (mut end, _) = c.table.shutdown(Flow::needs_reassembly).unwrap();
    let last = end.next().unwrap();
    assert_eq!((last.id, last.packets, last.recycle), (3, [1, 0], true));
    assert!(end.next().is_none());
}

#[test]
fn one_octet_keepalive_is_not_a_new_stream_byte() {
    let mut c = Conversation::new(&[]);
    c.handshake(100, 500);
    c.data(0, 101, 501, 24, b"data");
    c.send(1, 501, 105, 16);
    let probe = c.data(0, 104, 501, 16, b"a");
    assert!(probe.session.keepalive_octet);
    assert!(probe.session.packet_flags.contains(crate::stream_events::PacketFlags::KEEPALIVE));
    assert!(!probe.session.events.contains(E::PKT_SPURIOUS_RETRANSMISSION));
    assert_eq!(probe.progress[0].next_seq(), Some(105));
    let next = c.data(0, 105, 501, 16, b"b");
    assert!(!next.session.keepalive_octet);
    assert_eq!(next.progress[0].next_seq(), Some(106));
}

#[test]
fn repeated_fin_does_not_advance_the_peers_ack() {
    let mut c = Conversation::new(&[]);
    c.handshake(100, 500);
    c.data(1, 501, 101, 24, b"data");
    assert_eq!(c.send(0, 101, 501, 17).tcp_state, "close_wait");
    assert_eq!(c.send(1, 505, 102, 17).tcp_state, "last_ack");
    let repeated = c.send(0, 101, 505, 17);
    assert_eq!(repeated.tcp_state, "last_ack");
    assert_eq!(repeated.progress[0].last_ack(), Some(501));
    let ack = c.send(0, 102, 506, 16);
    assert_eq!(ack.tcp_state, "closed");
    assert_eq!(ack.progress[0].last_ack(), Some(506));
}

#[test]
fn ack_sequence_advances_wire_edge_without_delivering_missing_data() {
    let mut c = Conversation::new(&[]);
    c.handshake(0, u32::MAX - 2);
    let flow = c.send(1, 15, 1, 16);
    assert_eq!(flow.progress[1].sender_position(), Some(15));
    assert_eq!(flow.progress[1].next_seq(), Some(u32::MAX - 1));
    assert_eq!(flow.progress[1].stored_end, None);
    let earlier = c.send(1, 12, 1, 16);
    assert_eq!(earlier.progress[1].sender_position(), Some(15));
    let acked = c.send(0, 1, 15, 16);
    assert_eq!(acked.progress[1].next_seq(), Some(u32::MAX - 1));
    assert_eq!(acked.progress[1].detection_bytes(&acked.progress[0], false), 0);
}

#[test]
fn reset_ack_updates_progress_without_reopening_the_window() {
    let mut c = Conversation::new(&[]);
    c.handshake(100, 500);
    c.data(1, 501, 101, 24, b"data");
    let window = c.send(0, 101, 501, 17).progress[0].window();
    c.send(1, 505, 102, 17);
    let reset = c.send(0, 102, 505, 20);
    assert_eq!(reset.tcp_state, "closed");
    assert_eq!(reset.progress[0].last_ack(), Some(505));
    assert_eq!(reset.progress[0].window(), window);
}

#[test]
fn reset_with_zero_ack_reports_only_the_packet_error() {
    let mut c = Conversation::new(&[]);
    c.handshake(100, 100_000);
    let reset = c.send(0, 101, 0, 20);
    assert_eq!(reset.tcp_state, "closed");
    assert!(reset.session.events.contains(E::PKT_INVALID_ACK));
    assert!(!reset.session.events.contains(E::RST_INVALID_ACK));
    assert_eq!(reset.progress[0].last_ack(), Some(100_001));
}

#[test]
fn reset_before_synack_uses_peer_sequence() {
    let mut c = Conversation::new(&[]);
    c.send(0, 1111, 0, 2);
    assert_eq!(c.send(1, 2222, 0, 4).tcp_state, "syn_sent");
    let frame = crate::legacy::tcp_frame(80, 0, 3333, 0, 2, b"");
    let retry = Packet::decode(101, &frame, false).unwrap();
    assert!(!c.table.defer_reuse(&retry));
    assert_eq!(c.track(&frame).packets, [2, 1]);
    assert_eq!(c.send(1, 4444, 3334, 18).tcp_state, "syn_recv");

    let mut c = Conversation::new(&[]);
    c.send(0, 1111, 0, 2);
    assert_eq!(c.send(1, 0, 1112, 20).tcp_state, "closed");
    assert!(c.table.defer_reuse(&retry));
    assert_eq!(c.track(&frame).packets, [1, 0]);
    assert_eq!(c.table.session_counts().reused, 0);
    let retired = c.table.local_timeout().unwrap();
    assert_eq!(retired.reason, "tcp_reuse");
    assert_eq!(retired.packets, [1, 1]);
    assert!(!c.table.has_local_timeouts());
}

#[test]
fn closed_tuple_repeats_use_the_state_before_packet_processing() {
    let mut c = Conversation::new(&[]);
    assert!(!c.send(0, 1111, 0, 2).packet_established());
    let reset = c.send(1, 0, 1112, 20);
    assert_eq!(reset.tcp_state, "closed");
    assert!(!reset.packet_established());
    // Repeated SYN with the same sequence number stays on this flow.
    let syn = crate::legacy::tcp_frame(80, 0, 1111, 0, 2, b"");
    let retry = Packet::decode(101, &syn, false).unwrap();
    assert!(!c.table.defer_reuse(&retry));
    assert!(c.track(&syn).packet_established());
    assert!(c.send(1, 0, 1112, 20).packet_established());
}

#[test]
fn midstream_checks_precede_failed_allocation_and_exclude_resets() {
    let mut c = Conversation::new(&[("stream.prealloc-sessions", "0"), ("stream.memcap", "1"),
        ("stream.midstream", "yes"), ("exception-policy", "pass-flow")]);
    let f = c.send(0, 100, 300, 0x10);
    assert!(f.session.slot.midstream_check && f.session.slot.denied);
    let f = c.send(0, 100, 300, 0x11);
    assert!(f.session.slot.midstream_check && !f.session.slot.denied);
    assert!(f.session.events.contains(E::FIN_BUT_NO_SESSION));
    let f = c.send(0, 101, 300, 0x14);
    assert!(!f.session.slot.midstream_check && !f.session.slot.denied);
    assert!(f.session.events.contains(E::RST_BUT_NO_SESSION));
}

#[test]
fn bypass_preserves_midstream_orientation() {
    let mut c = Conversation::new(&[("stream.midstream", "true")]);
    c.table.policy.midstream_policy = crate::midstream::Policy::Bypass;
    for flags in [16, 18] {
        let mut run = Conversation { table: Table::new(c.table.policy.clone()), number: 0 };
        assert_eq!(run.send(1, 100, 20, flags).ports[0], 80);
        run.table.flows.values_mut().next().unwrap().bypassed = true;
        let flow = run.data(0, 20, 100, 24, b"GET / HTTP/1.1\r\n\r\n");
        assert_eq!(flow.ports[0], 80);
        assert_eq!(flow.packets, [1, 1]);
    }
}

#[test]
fn mqtt_port_alone_does_not_reverse_a_pickup() {
    let mut c = Conversation::new(&[("stream.midstream", "true"),
        ("app-layer.protocols.mqtt.enabled", "yes")]);
    let frame = crate::legacy::tcp_frame(1883, 1, 42, 88, 16, b"");
    let flow = c.track(&frame);
    assert_eq!(flow.ports[0], 1883);
    assert_eq!(flow.packets, [1, 0]);
}

#[test]
fn established_packet_rules_on_third_ack_require_in_order_payload() {
    for (offset, data, expected) in [(0, b"".as_slice(), false), (0, b"hello", true), (2, b"later", false)] {
        let mut conn = Conversation::new(&[]);
        conn.send(0, 1000, 0, 2);
        conn.send(1, 2000, 1001, 18);
        let ack = conn.data(0, 1001 + offset, 2001, 16, data);
        assert_eq!(ack.tcp_state, "established");
        assert_eq!(ack.packet_established(), expected);
        assert!(!ack.window_established());
        if offset == 0 {
            assert!(conn.send(1, 2001, 1001 + data.len() as u32, 16).window_established());
        }
    }
}

#[test]
fn third_ack_must_start_inside_the_advertised_window() {
    let mut conn = Conversation::new(&[]);
    conn.send(0, 1000, 0, 2);
    let right = conn.send(1, 2000, 1001, 18).progress[1].window().1;
    let outside = conn.send(0, right.wrapping_add(1), 2001, 16);
    assert!(outside.session.events.contains(E::THREE_WRONG_SEQ_WRONG_ACK));
    assert_eq!(outside.tcp_state, "syn_recv");
    assert_eq!(conn.send(0, right, 2001, 16).tcp_state, "established");
}

#[test]
fn old_packets_do_not_confirm_a_pending_handshake() {
    let mut conn = Conversation::new(&[("stream.midstream", "true")]);
    conn.send(0, 2000, 0, 2);
    conn.send(1, 1000, 2001, 18);
    let early = conn.send(1, 990, 1990, 16);
    assert_eq!(early.tcp_state, "syn_recv");
    assert!(early.session.events.contains(E::THREE_WRONG_SEQ_WRONG_ACK));
    let stale = conn.data(1, 997, 2001, 16, b"old");
    assert!(stale.session.events.contains(E::PKT_SPURIOUS_RETRANSMISSION));
    assert_eq!(stale.progress[1].wire_next(), Some(1001));
    assert_eq!(conn.send(0, 2002, 998, 16).tcp_state, "syn_recv");
    assert_eq!(conn.send(0, 2001, 1001, 16).tcp_state, "established");
}

#[test]
fn invalid_synack_cannot_establish_the_session() {
    let mut conn = Conversation::new(&[]);
    conn.send(0, 100, 0, 2);
    let flow = conn.send(1, 500, 100, 18);
    assert!(flow.session.events.contains(E::THREE_SYNACK_WITH_WRONG_ACK));
    assert_eq!(flow.tcp_state, "syn_sent");
    assert!(flow.syn_ack.is_none());
    assert_eq!(conn.send(0, 101, 501, 16).tcp_state, "syn_sent");
    assert_eq!(conn.send(1, 500, 101, 18).tcp_state, "syn_recv");
    assert_eq!(conn.send(0, 101, 501, 16).tcp_state, "established");
}

#[test]
fn simultaneous_open_preserves_the_server_sequence() {
    let mut conn = Conversation::new(&[]);
    conn.send(0, 100, 0, 2);
    conn.send(1, 500, 0, 2);
    let flow = conn.send(0, 100, 501, 18);
    assert_eq!(flow.syn_ack, Some(501));
    let flow = conn.send(1, 501, 101, 16);
    assert_eq!(flow.tcp_state, "established");
    assert_eq!(flow.client_seq, Some(101));
}

fn reset() -> Conversation {
    let mut conn = Conversation::new(&[]);
    conn.handshake(100, 500);
    let flow = conn.send(0, 101, 501, 20);
    assert_eq!(flow.tcp_state, "closed");
    assert_eq!(flow.state(), "closed");
    assert!(flow.session.received_reset(1));
    conn
}

#[test]
fn tcp_49() {
    let mut conn = reset();
    let flow = conn.data(0, 101, 501, 24, b"ABC");
    assert_eq!(flow.tcp_state, "established");
    assert!(flow.session.events.contains(E::SUSPECTED_RST_INJECT));
    assert!(!flow.session.received_reset(1));
}

#[test]
fn tcp_49_peer() {
    let mut conn = reset();
    let flow = conn.data(1, 501, 101, 24, b"ABC");
    assert_eq!(flow.tcp_state, "closed");
    assert_eq!(flow.progress[1].wire_next(), Some(501));
    assert!(!flow.session.events.contains(E::SUSPECTED_RST_INJECT));
    assert!(flow.session.received_reset(1));
}

#[test]
fn tcp_50() {
    let mut conn = reset();
    let flow = conn.send(0, 100, 501, 16);
    assert!(flow.session.received_reset(1));
    let reported = flow.session.events.contains(E::SUSPECTED_RST_INJECT);
    let flow = conn.data(0, 101, 501, 24, b"ABC");
    assert_eq!(flow.tcp_state, "established");
    assert!(reported || flow.session.events.contains(E::SUSPECTED_RST_INJECT));
}

#[test]
fn ack_after_reset_resumes_previous_state() {
    let mut conn = reset();
    let flow = conn.send(0, 101, 501, 16);
    assert_eq!(flow.tcp_state, "established");
    assert!(!flow.session.received_reset(1));
    assert!(flow.session.events.contains(E::SUSPECTED_RST_INJECT));
}

#[test]
fn tcp_51() {
    let mut conn = reset();
    let flow = conn.data(0, 101, 501, 24, b"ABC");
    assert_eq!(flow.state(), "established");
    assert_eq!(flow.tcp_state, "established");
    assert_eq!(flow.progress[0].wire_next(), Some(104));
}

fn linux() -> Conversation {
    let mut conn = Conversation::new(&[("host-os-policy.linux.0", "0.0.0.0/0")]);
    conn.handshake(0, 0);
    conn
}

fn reset_after(steps: &[(usize, u8, u32, u32, &str)], probes: &[(usize, u32, bool)]) {
    for &(sender, reset, accepted) in probes {
        let mut conn = linux();
        for &(dir, flags, seq, ack, expected) in steps {
            let flow = conn.send(dir, seq, ack, flags);
            assert_eq!(flow.tcp_state, expected, "seq {seq}, ack {ack}, direction {dir}");
        }
        let flow = conn.send(sender, reset, 0, 4);
        assert_eq!(flow.tcp_state == "closed", accepted, "reset {reset}, direction {sender}");
    }
}

#[test]
fn tcp_53() {
    for dir in [0, 1] {
        let mut conn = linux();
        assert_eq!(conn.send(dir, 2, 0, 4).tcp_state, "established");
        assert_eq!(conn.send(dir, 1, 0, 4).tcp_state, "closed");
    }
}

#[test]
fn tcp_53_fin() {
    for dir in [0, 1] {
        let mut conn = linux();
        assert_eq!(conn.send(dir, 0, 0, 4).tcp_state, "established");
        let state = ["close_wait", "fin_wait1"][dir];
        assert_eq!(conn.send(dir, 1, 1, 17).tcp_state, state);
        assert_eq!(conn.send(dir, 3, 0, 4).tcp_state, state);
        assert_eq!(conn.send(dir, 2 - dir as u32, 0, 4).tcp_state, "closed");
    }
}

#[test]
fn tcp_53_fin_acked() {
    reset_after(&[(0, 17, 1, 1, "close_wait"), (1, 16, 1, 2, "close_wait")],
        &[(0, 3, false), (0, 1, true)]);
}

#[test]
fn tcp_53_fin_midstream() {
    let mut conn = Conversation::new(&[("stream.midstream", "yes"), ("host-os-policy.linux.0", "0.0.0.0/0")]);
    let flow = conn.data(0, 10, 20, 17, b"abcd");
    assert_eq!(flow.tcp_state, "fin_wait1");
    assert_eq!(flow.progress[1].wire_next(), Some(20));
    assert_eq!(conn.send(1, 19, 0, 4).tcp_state, "fin_wait1");
}

#[test]
fn tcp_53_fin_inferred() {
    reset_after(&[
        (1, 17, 1, 1, "fin_wait1"),
        (1, 17, 1, 2, "time_wait"),
    ], &[
        (0, 1, false),
        (0, 3, false),
        (0, 2, true),
    ]);
}

#[test]
fn tcp_53_fin_hole() {
    reset_after(&[
        (1, 17, 1, 1, "fin_wait1"),
        (0, 17, 5, 2, "time_wait"),
    ], &[
        (0, 6, false),
        (0, 1, true),
    ]);
    reset_after(&[
        (0, 17, 5, 1, "close_wait"),
    ], &[
        (0, 6, false),
    ]);
}

#[test]
fn tcp_53_fin_both() {
    reset_after(&[
        (1, 17, 1, 1, "fin_wait1"),
        (0, 16, 1, 2, "fin_wait2"),
        (0, 17, 1, 2, "time_wait"),
    ], &[
        (0, 0, false),
        (0, 1, false),
        (0, 2, true),
        (1, 0, false),
        (1, 1, true),
        (1, 2, true),
        (1, 3, false),
    ]);
    reset_after(&[
        (0, 17, 1, 1, "close_wait"),
        (1, 17, 1, 2, "last_ack"),
    ], &[
        (0, 0, false),
        (0, 1, true),
        (0, 2, true),
        (0, 3, false),
        (1, 1, false),
        (1, 2, true),
        (1, 3, false),
    ]);
}

#[test]
fn tcp_01() {
    let flow = super::legacy::flow(Protocol::Tcp);
    assert_eq!(flow.tcp_state, "none");
    assert!(flow.detection.name().is_none());
    assert!(flow.streams.iter().all(Option::is_none));
}

fn flags_exchange(extra: u8) -> Conversation {
    let mut conn = Conversation::new(&[]);
    assert_eq!(conn.send(0, 0, 0, 2 | extra).tcp_state, "syn_sent");
    assert_eq!(conn.send(1, 0, 1, 18).tcp_state, "syn_recv");
    assert_eq!(conn.send(0, 1, 1, 16).tcp_state, "established");
    for seq in [2, 6] {
        for dir in 0..=1 {
            let flow = conn.data(dir, seq, 1, 24, b"AAA");
            assert_eq!(flow.tcp_state, "established");
            assert_eq!(flow.flags[0] & 0xc0, extra);
        }
    }
    conn
}

#[test]
fn tcp_02() {
    let conn = flags_exchange(0);
    assert_eq!(conn.table.len(), 1);
    let mut flows = conn.table.into_flows();
    let mut flow = flows.next().unwrap();
    assert!(flows.next().is_none());
    let budget = crate::stream::Budget::default();
    for (dir, slot) in flow.streams.iter_mut().enumerate() {
        let stream = slot.get_or_insert_with(|| Box::new(budget.stream()));
        stream.expect(1);
        for seq in [2, 6] {
            let frame = crate::legacy::tcp_frame(80, dir, seq, 1, 24, b"AAA");
            stream.accept(&Packet::decode(101, &frame, false).unwrap());
        }
    }
    assert!(budget.usage().0 >= 12);
    drop(flow);
    assert_eq!(budget.usage().0, 0);
}

#[test]
fn tcp_25() {
    flags_exchange(0x80);
}

#[test]
fn tcp_26() {
    flags_exchange(0x40);
}

#[test]
fn tcp_27() {
    flags_exchange(0xc0);
}

#[test]
fn tcp_03() {
    let mut conn = Conversation::new(&[("stream.midstream", "yes")]);
    assert_eq!(conn.send(1, 10, 20, 18).tcp_state, "syn_recv");
    conn.send(0, 20, 11, 16);
    let flow = conn.send(0, 19, 11, 24);
    assert_eq!(flow.tcp_state, "established");
    assert_eq!(flow.progress.each_ref().map(|p| p.next_seq()), [Some(20), Some(11)]);
}

#[test]
fn tcp_04() {
    let mut conn = Conversation::new(&[("stream.midstream", "yes")]);
    conn.send(0, 10, 20, 16);
    let flow = conn.send(0, 9, 19, 24);
    assert_eq!(flow.tcp_state, "established");
    assert_eq!(flow.progress.each_ref().map(|p| p.next_seq()), [Some(10), Some(20)]);
}

#[test]
fn tcp_05() {
    let mut conn = Conversation::new(&[("stream.midstream", "yes")]);
    conn.data(0, 10, 20, 24, b"AAA");
    conn.data(1, 20, 13, 24, b"BBB");
    conn.data(0, 13, 23, 24, b"CCC");
    let flow = conn.data(1, 19, 16, 24, b"DDD");
    assert_eq!(flow.tcp_state, "established");
    assert_eq!(flow.progress.each_ref().map(|p| p.next_seq()), [Some(16), Some(23)]);
}

#[test]
fn tcp_06() {
    let mut conn = Conversation::new(&[("stream.midstream", "yes")]);
    for (flags, event) in [(1, E::FIN_BUT_NO_SESSION), (4, E::RST_BUT_NO_SESSION)] {
        let flow = conn.send(0, 0, 0, flags);
        assert_eq!(flow.tcp_state, "none");
        assert!(flow.session.events.contains(event));
        assert!(!flow.progress[0].initialized());
    }
}

fn timestamp(dir: usize, seq: u32, ack: u32, flags: u8, data: &[u8], value: u32, echo: u32) -> Vec<u8> {
    let mut frame = crate::legacy::tcp_frame(80, dir, seq, ack, flags, data);
    frame[32] = 0x80;
    let mut options = vec![1, 1, 8, 10];
    options.extend(value.to_be_bytes());
    options.extend(echo.to_be_bytes());
    frame.splice(40..40, options);
    let len = frame.len() as u16;
    frame[2..4].copy_from_slice(&len.to_be_bytes());
    frame
}

fn paws(value: u32, ack: u32, valid: bool) {
    let mut conn = Conversation::new(&[("stream.midstream", "yes")]);
    conn.track(&timestamp(0, 10, 20, 24, b"A", 10, 11));
    let flow = conn.track(&timestamp(0, 11, ack, 24, b"A", value, 11));
    assert_eq!(flow.session.events.contains(E::PKT_INVALID_TIMESTAMP), !valid);
    assert_eq!(flow.progress[0].next_seq(), Some(if valid { 12 } else { 11 }));
}

#[test]
fn tcp_07() {
    paws(2, 23, false);
}

#[test]
fn tcp_08() {
    paws(12, 20, true);
}

#[test]
fn tcp_09() {
    let budget = crate::stream::Budget::new(1, 1024);
    let mut stream = budget.stream();
    for seq in [10, 12, 11] {
        let frame = crate::legacy::tcp_frame(80, 0, seq, 20, 24, b"A");
        stream.accept(&Packet::decode(101, &frame, false).unwrap());
    }
    assert!(stream.at_depth());
    assert_eq!(stream.pending(), b"A");
    assert_eq!(stream.regions().0, 1);
}

#[test]
fn handshake_counts_only_peers_seen_by_tcp() {
    let mut conn = Conversation::new(&[]);
    conn.send(0, 100, 0, 2);
    let frame = crate::legacy::tcp_frame(80, 1, 500, 101, 18, b"");
    let packet = Packet::decode(101, &frame, false).unwrap();
    conn.number += 1;
    conn.table.track_filtered(&packet, DateTime::UNIX_EPOCH, conn.number, frame.len(),
        None, |_, _| false).unwrap().unwrap();
    let flow = conn.send(0, 101, 501, 16);
    assert_eq!(flow.packets, [2, 1]);
    assert!(flow.session.asymmetric);
    assert_eq!(flow.tcp_state, "syn_sent");
    assert!(conn.send(0, 101, 501, 16).session.asymmetric);
    assert!(!conn.track(&frame).session.asymmetric);
}

#[test]
fn tcp_10() {
    let mut conn = Conversation::new(&[("stream.async-oneside", "yes")]);
    conn.send(0, 10, 0, 2);
    conn.send(0, 11, 11, 16);
    conn.data(0, 11, 11, 24, b"AAA");
    let flow = conn.data(0, 6, 11, 24, b"BBB");
    assert!(flow.session.asynchronous);
    assert_eq!(flow.tcp_state, "established");
    assert_eq!(flow.progress[1].next_seq(), Some(11));
}

#[test]
fn tcp_11() {
    let mut conn = Conversation::new(&[("stream.async-oneside", "yes")]);
    conn.send(1, 10, 1, 18);
    conn.send(1, 11, 1, 16);
    conn.data(1, 11, 1, 24, b"AAA");
    let flow = conn.data(1, 2, 1, 24, b"BBB");
    assert_eq!(flow.tcp_state, "established");
    assert!(flow.session.asynchronous);
    assert_eq!(flow.progress[1].next_seq(), Some(14));
}

#[test]
fn tcp_12() {
    let mut conn = Conversation::new(&[("stream.midstream", "yes"), ("stream.async-oneside", "yes")]);
    conn.send(0, 10, 11, 16);
    conn.data(0, 10, 11, 24, b"AAA");
    let flow = conn.data(0, 6, 11, 24, b"BBB");
    assert!(flow.session.asynchronous);
    assert_eq!(flow.tcp_state, "established");
    assert_eq!(flow.progress[0].wire_next(), Some(13));
}

#[test]
fn tcp_13() {
    let mut conn = Conversation::new(&[("stream.midstream", "yes"), ("stream.async-oneside", "yes")]);
    conn.send(0, 10, 11, 16);
    conn.data(0, 10, 11, 24, b"AAA");
    let flow = conn.data(0, 6, 11, 24, b"BBB");
    assert!(flow.session.asynchronous);
    assert_eq!(flow.tcp_state, "established");
    assert_eq!(flow.progress[0].wire_next(), Some(13));
    let flow = conn.data(1, 11, 9, 24, b"CCC");
    assert_eq!(flow.progress[1].last_ack(), Some(9));
    assert_eq!(flow.tcp_state, "established");
    assert!(!flow.session.asymmetric);
}

#[test]
fn simultaneous_syns_without_fast_open_do_not_advance_payload() {
    let mut conn = Conversation::new(&[]);
    let flow = conn.data(0, 10, 0, 2, b"hello");
    assert_eq!(flow.client_seq, Some(11));
    assert_eq!(flow.progress[0].wire_next(), Some(11));
    let flow = conn.data(1, 20, 0, 2, b"world");
    assert!(flow.session.simultaneous);
    assert_eq!(flow.progress[1].wire_next(), Some(21));
    assert_eq!(flow.progress[1].window().0, 0);
    let flow = conn.data(0, 11, 21, 24, b"before handshake");
    assert_eq!(flow.tcp_state, "syn_sent");
    assert_eq!(flow.progress[0].wire_next(), Some(11));
    assert_eq!(flow.progress[0].last_ack(), None);
}

#[test]
fn tcp_whs01() {
    let mut conn = Conversation::new(&[]);
    conn.send(0, 10, 0, 2);
    assert!(conn.send(1, 20, 0, 2).session.simultaneous);
    conn.send(0, 10, 21, 18);
    assert_eq!(conn.send(1, 21, 10, 16).tcp_state, "established");
}

#[test]
fn tcp_whs02() {
    let mut conn = Conversation::new(&[]);
    conn.send(0, 10, 0, 2);
    assert!(conn.send(1, 20, 0, 2).session.simultaneous);
    let flow = conn.send(0, 30, 21, 18);
    assert!(flow.session.events.contains(E::FOUR_SYNACK_WITH_WRONG_SYN));
}

#[test]
fn tcp_whs03() {
    let mut conn = Conversation::new(&[]);
    conn.send(0, 10, 0, 2);
    assert!(conn.send(1, 20, 0, 2).session.simultaneous);
    conn.send(1, 30, 11, 18);
    let flow = conn.send(0, 11, 31, 16);
    assert_eq!(flow.tcp_state, "established");
    assert_eq!(flow.progress[1].isn(), Some(30));
}

#[test]
fn tcp_28() {
    let pool = crate::memory::Pool::new(1024);
    let used = pool.used();
    let state = pool.claim(500).unwrap();
    assert_eq!(pool.used(), used + 500);
    drop(state);
    assert_eq!(pool.used(), used);
    assert!(pool.claim(500).is_some());
    assert!(pool.claim(1025).is_none());
}

fn reply_packet(dir: usize, seq: u32, ack: u32, flags: u8, window: u16, ts: Option<(u32, u32)>) -> Vec<u8> {
    let mut frame = if let Some((value, echo)) = ts {
        timestamp(dir, seq, ack, flags, b"", value, echo)
    } else {
        crate::legacy::tcp_frame(80, dir, seq, ack, flags, b"")
    };
    frame[34..36].copy_from_slice(&window.to_be_bytes());
    if flags & 2 != 0 {
        frame.splice(40..40, [1, 3, 3, 7]);
        frame[32] += 0x10;
        let len = frame.len() as u16;
        frame[2..4].copy_from_slice(&len.to_be_bytes());
    }
    frame
}

#[test]
fn original_syn_owns_the_client_window_scale() {
    let mut conn = Conversation::new(&[]);
    conn.track(&reply_packet(0, 100, 0, 2, 300, None));
    conn.send(1, 500, 101, 18);
    let flow = conn.track(&reply_packet(0, 101, 501, 16, 400, None));
    assert_eq!(flow.progress[0].window().0, 400 << 7);
    assert_eq!(flow.progress[1].window().2, 0);

    let mut conn = Conversation::new(&[]);
    conn.send(0, 100, 0, 2);
    conn.track(&reply_packet(1, 500, 101, 18, 300, None));
    conn.send(0, 101, 501, 16);
    let flow = conn.track(&reply_packet(1, 501, 101, 16, 400, None));
    assert_eq!(flow.progress[1].window().0, 400);
    assert_eq!(flow.progress[1].window().2, 0);
}

#[test]
fn repeated_fin_and_ack_leave_a_completed_window_closed() {
    use crate::stream_events::PacketFlags;
    let mut conn = Conversation::new(&[]);
    conn.handshake(100, 500);
    let first = conn.send(1, 501, 101, 17);
    assert!(!first.session.confirmed);
    assert!(!first.session.packet_flags.contains(PacketFlags::REPEAT_FIN));
    let repeated = conn.send(1, 501, 101, 17);
    assert!(repeated.session.packet_flags.contains(PacketFlags::REPEAT_FIN));
    assert!(!repeated.session.events.contains(E::PKT_RETRANSMISSION));
    conn.send(0, 101, 502, 16);
    conn.send(0, 101, 502, 17);
    let final_ack = conn.send(1, 502, 102, 16);
    assert_eq!(final_ack.tcp_state, "closed");
    let window = final_ack.progress[1].window();
    let duplicate = conn.track(&reply_packet(1, 502, 102, 16, 9000, None));
    assert!(duplicate.finished_close());
    assert_eq!(duplicate.progress[1].window(), window);
}

#[test]
fn fin_ack_progress_keeps_the_outstanding_window() {
    let mut conn = Conversation::new(&[]);
    conn.handshake(100, 500);
    conn.data(1, 501, 101, 24, b"reply");
    let fin = conn.send(1, 506, 101, 17);
    assert_eq!(fin.tcp_state, "fin_wait1");
    let previous = fin.progress[0].window().0;
    let earlier = conn.track(&reply_packet(0, 101, 506, 16, 4096, None));
    assert_eq!(earlier.progress[0].last_ack(), Some(506));
    assert_eq!(earlier.progress[0].window().0, previous);
    let later = conn.track(&reply_packet(0, 101, 507, 16, 4096, None));
    assert_eq!(later.progress[0].window().0, 4096);
}

fn replies(max: u8, seqs: &[u32], accepted: u32, inline: bool, ts: Option<u32>) -> Flow {
    let mut conn = Conversation::new(&[("stream.max-synack-queued", &max.to_string()),
        ("stream.inline", if inline { "yes" } else { "no" })]);
    conn.track(&reply_packet(0, 100, 0, 2, 5480, ts.map(|_| (10, 0))));
    for (index, &seq) in seqs.iter().enumerate() {
        let window = if index == 0 { 512 } else { 5480 };
        let stamp = if index == 0 { 0x70000000 } else { 50 };
        let flow = conn.track(&reply_packet(1, seq, 101, 18, window, ts.map(|_| (stamp, 10))));
        assert_eq!(flow.tcp_state, "syn_recv");
        assert_eq!(flow.progress[1].isn(), Some(seqs[0]));
        assert_eq!(flow.session.events.contains(E::THREE_SYNACK_FLOOD), index > max as usize);
    }
    conn.track(&reply_packet(0, 101, accepted + 1, 16, 5480, ts.map(|n| (n, 50))));
    let flow = conn.table.into_flows().next().unwrap();
    assert_eq!(flow.progress[0].isn(), Some(100));
    assert_eq!(flow.progress[0].offered_scale(), Some(7));
    flow
}

#[test]
fn tcp_42() {
    let flow = replies(10, &[500, 1000], 500, false, None);
    assert_eq!(flow.tcp_state, "established");
    assert_eq!(flow.progress[1].isn(), Some(500));
    assert_eq!(flow.progress[1].window().0, 512);
}

#[test]
fn tcp_43() {
    let flow = replies(10, &[500, 1000], 1000, false, None);
    assert_eq!(flow.tcp_state, "established");
    assert_eq!(flow.progress[1].isn(), Some(1000));
    assert_eq!(flow.progress[1].window().0, 5480);
}

#[test]
fn tcp_44() {
    let flow = replies(10, &[500, 1000], 3000, false, None);
    assert_eq!(flow.tcp_state, "syn_recv");
    assert_eq!(flow.progress[1].isn(), Some(500));
    assert_eq!(flow.progress[1].window().0, 512);
}

#[test]
fn tcp_45() {
    let flow = replies(2, &[500, 1000, 2000, 3000], 3000, false, None);
    assert_eq!(flow.tcp_state, "established");
    assert_eq!(flow.progress[1].isn(), Some(3000));
}

#[test]
fn tcp_45b() {
    for selected in [1000, 2000, 3000] {
        let flow = replies(2, &[500, 1000, 2000, 3000], selected, false, None);
        assert_eq!(flow.tcp_state, "established");
        assert_eq!(flow.progress[1].isn(), Some(selected));
        let evicted = selected == 1000;
        assert_eq!(flow.progress[1].window().0, if evicted { 65535 } else { 5480 });
        assert_eq!(flow.session.events.contains(E::THREE_RIGHT_SEQ_WRONG_ACK_EVASION), evicted);
    }
}

#[test]
fn tcp_52() {
    let mut conn = Conversation::new(&[]);
    let pool = conn.table.policy.stream_memory.clone();
    let mut urgent = crate::stream::inline_tests::Harness::new(false);
    urgent.start(101);
    urgent.accept(101, b"ABCX", Some(4));
    let frame = crate::legacy::tcp_frame(80, 0, 100, 0, 2, b"");
    let packet = Packet::decode(101, &frame, false).unwrap();
    let (flow, _) = conn.table.track(&packet, DateTime::UNIX_EPOCH, 1, 40).unwrap().unwrap();
    flow.urgent = Some(Box::new(urgent.state));
    for seq in [200, 300] {
        let flow = conn.send(0, seq, 0, 2);
        assert_eq!(flow.urgent.as_ref().unwrap().offsets(), [1, 0]);
        assert_eq!(flow.progress[0].isn(), Some(seq));
    }
    assert!(pool.used() > 0);
    drop(conn);
    assert_eq!(pool.used(), 0);
}

#[test]
fn tcp_61() {
    let flow = replies(0, &[500, 1000], 1000, false, None);
    assert_eq!(flow.tcp_state, "established");
    assert_eq!(flow.progress[1].isn(), Some(1000));
    assert_eq!(flow.progress[1].window().0, 65535);
    assert_eq!(flow.progress[1].offered_scale(), Some(14));
    assert!(flow.session.events.contains(E::THREE_RIGHT_SEQ_WRONG_ACK_EVASION));
}

#[test]
fn tcp_62() {
    let flow = replies(1, &[500, 1000, 2000], 1000, false, None);
    assert_eq!(flow.tcp_state, "established");
    assert_eq!(flow.progress[1].isn(), Some(1000));
    assert_eq!(flow.progress[1].window().0, 65535);
    assert_eq!(flow.progress[1].offered_scale(), Some(14));
    assert!(flow.session.events.contains(E::THREE_RIGHT_SEQ_WRONG_ACK_EVASION));
}

#[test]
fn tcp_63() {
    let flow = replies(1, &[500, 1000, 2000], 1000, true, None);
    assert_eq!(flow.tcp_state, "syn_recv");
    assert_eq!(flow.progress[1].isn(), Some(500));
    assert_eq!(flow.progress[1].window().0, 512);
    assert!(flow.session.held_handshake);
}

#[test]
fn tcp_64() {
    let refused = replies(0, &[500, 1000], 1000, false, Some(2));
    assert_eq!(refused.tcp_state, "syn_recv");
    assert_eq!(refused.progress[1].isn(), Some(500));
    assert_eq!(refused.timestamps[1], Some(0x70000000));
    assert!(refused.session.events.contains(E::PKT_INVALID_TIMESTAMP));
    let flow = replies(0, &[500, 1000], 1000, false, Some(11));
    assert_eq!(flow.tcp_state, "established");
    assert_eq!(flow.progress[1].isn(), Some(1000));
    assert_eq!(flow.timestamps[1], Some(50));
}

fn window(conn: &mut Conversation, dir: usize, seq: u32, ack: u32, flags: u8, size: u16, len: usize) -> &Flow {
    let mut frame = crate::legacy::tcp_frame(80, dir, seq, ack, flags, &vec![b'A'; len]);
    frame[34..36].copy_from_slice(&size.to_be_bytes());
    conn.track(&frame)
}

fn start_window(server: u16) -> Conversation {
    let mut conn = Conversation::new(&[]);
    window(&mut conn, 0, 0, 0, 2, 5480, 0);
    window(&mut conn, 1, 0, 1, 18, server, 0);
    assert_eq!(window(&mut conn, 0, 1, 1, 16, 5480, 0).tcp_state, "established");
    conn
}

#[test]
fn tcp_37() {
    let mut conn = start_window(5480);
    assert_eq!(conn.send(0, 4, 2, 17).tcp_state, "close_wait");
    let flow = conn.data(0, 1, 1, 24, b"ABC");
    assert_eq!(flow.progress[0].next_seq(), Some(4));
    let flow = conn.send(1, 2, 4, 16);
    assert_eq!(flow.tcp_state, "close_wait");
    assert!(flow.raw.is_none());
    assert_eq!(flow.progress[1].last_ack(), Some(4));
}

#[test]
fn tcp_38() {
    let mut conn = start_window(5480);
    let flow = window(&mut conn, 0, 2, 29847, 24, 5480, 3);
    assert_eq!(flow.progress[0].last_ack(), Some(1));
    let flow = window(&mut conn, 1, 1, 1, 24, 5480, 127);
    assert_eq!(flow.progress[1].wire_next(), Some(128));
    for (seq, ack) in [(5, 256), (8, 128)] {
        let flow = window(&mut conn, 0, seq, ack, 24, 5480, 3);
        assert_eq!(flow.progress[0].last_ack(), Some(256));
    }
}

#[test]
fn tcp_39() {
    let mut conn = start_window(5480);
    assert_eq!(conn.data(1, 1, 1, 24, b"AAA").progress[1].wire_next(), Some(4));
    assert_eq!(conn.data(0, 2, 4, 24, b"BBB").progress[0].last_ack(), Some(4));
    assert_eq!(conn.data(1, 4, 5, 24, b"CCC").progress[1].wire_next(), Some(7));
}

#[test]
fn tcp_54() {
    let mut conn = start_window(5480);
    window(&mut conn, 0, 1, 1, 24, 5480, 3);
    window(&mut conn, 1, 1, 4, 16, 5480, 0);
    let flow = window(&mut conn, 0, 4, 1, 17, 4096, 0);
    assert_eq!(flow.tcp_state, "close_wait");
    assert_eq!(flow.progress[0].last_ack(), Some(1));
    for seq in [1, 4001] {
        window(&mut conn, 1, seq, 4, 24, 5480, 4000);
        let flow = window(&mut conn, 0, 4, seq + 4000, 16, 4096, 0);
        assert_eq!(flow.progress[0].last_ack(), Some(seq + 4000));
        assert_eq!(flow.progress[0].window().1, seq + 4000 + 4096);
        assert!(flow.session.events.empty());
    }
}

#[test]
fn tcp_55() {
    let mut conn = start_window(4096);
    for seq in [1, 1001, 2001, 3001] {
        let flow = window(&mut conn, 0, seq, 1, 24, 5480, 1000);
        assert_eq!(flow.progress[1].window().1, 4097);
    }
    let flow = window(&mut conn, 1, 1, 4001, 17, 4096, 0);
    assert_eq!(flow.tcp_state, "fin_wait1");
    assert_eq!(flow.progress[1].last_ack(), Some(4001));
    assert_eq!(flow.progress[1].window().1, 8097);
    window(&mut conn, 0, 4001, 1, 24, 5480, 1000);
    let flow = window(&mut conn, 1, 2, 5001, 16, 4096, 0);
    assert_eq!(flow.progress[1].last_ack(), Some(5001));
    assert!(flow.session.events.empty());
}

fn fin_without_ack(conn: &mut Conversation, dir: usize, state: &str) {
    let flow = conn.data(dir, 1, 0, 1, b"FAKE");
    assert_eq!(flow.tcp_state, state);
    assert!(flow.invalid_fin);
    assert_eq!(flow.progress[dir].wire_next(), Some(1));
    let flow = conn.data(dir, 1, 1, 24, b"REAL");
    assert!(!flow.invalid_fin);
    assert_eq!(flow.progress[dir].wire_next(), Some(5));
    if state == "syn_recv" { assert_eq!(flow.tcp_state, "established"); }
}

#[test]
fn tcp_56_midstream() {
    let mut conn = Conversation::new(&[("stream.midstream", "yes")]);
    let flow = conn.data(0, 10, 0, 9, b"FAKE");
    assert_eq!(flow.tcp_state, "none");
    assert!(!flow.progress[0].initialized());
    let flow = conn.data(0, 10, 20, 24, b"REAL");
    assert_eq!(flow.tcp_state, "established");
    assert_eq!(flow.progress[0].wire_next(), Some(14));
}

#[test]
fn tcp_56() {
    fin_without_ack(&mut start_window(5480), 0, "established");
}

#[test]
fn tcp_57() {
    let mut conn = start_window(5480);
    conn.send(0, 1, 1, 17);
    fin_without_ack(&mut conn, 1, "close_wait");
}

#[test]
fn tcp_58() {
    let mut conn = start_window(5480);
    conn.send(1, 1, 1, 17);
    fin_without_ack(&mut conn, 0, "fin_wait1");
}

#[test]
fn tcp_59() {
    let mut conn = start_window(5480);
    let flow = conn.send(0, 1, 0, 5);
    assert!(!flow.invalid_fin);
    assert_eq!(flow.tcp_state, "closed");
}

#[test]
fn tcp_60() {
    let mut conn = Conversation::new(&[]);
    conn.send(0, 0, 0, 2);
    conn.send(1, 0, 1, 18);
    fin_without_ack(&mut conn, 0, "syn_recv");
}
