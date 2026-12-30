//! EVE TCP stream diagnostics, selected per EVE output.
use crate::decode::word;
use crate::stream_events::{PacketFlags, StreamEvents as E, Trace};
use serde_json::{json, Value};
use std::collections::BTreeMap;

#[derive(Default)]
pub(super) struct Triggers {
    all: bool,
    event: bool,
    update: bool,
    spurious: bool,
    reuse: bool,
}

impl Triggers {
    pub fn load(config: &BTreeMap<String, String>, prefix: &str) -> Self {
        let mut flags = Self::default();
        for (name, value) in config {
            let Some((_, setting)) = name.strip_prefix(prefix).and_then(|s| s.split_once(".stream.")) else { continue };
            let on = matches!(value.as_str(), "yes" | "true" | "1" | "on");
            match setting {
                "all" => flags.all = on,
                "event-set" => flags.event = on,
                "state-update" => flags.update = on,
                "spurious-retransmission" => flags.spurious = on,
                "tcp-session-reuse" => flags.reuse = on,
                _ => {}
            }
        }
        flags
    }

    pub(super) fn all(&self) -> bool { self.all }

    pub fn enabled(&self) -> bool {
        self.all || self.event || self.update || self.spurious || self.reuse
    }

    pub fn matches(&self, t: Trace) -> bool {
        self.all || self.event && !t.events.empty() || self.update && changed(t) ||
            self.spurious && t.events.contains(E::PKT_SPURIOUS_RETRANSMISSION) ||
            self.reuse && t.packet.is_some() && t.flow.session.reused
    }
}

fn changed(t: Trace) -> bool {
    t.packet.is_some() && t.flow.session.previous.is_some_and(|state| state != t.flow.tcp_state)
}

// A response-only reset can leave an unconsumed server probe. The
// client timeout precedes that final server-side classification.
fn response_pending(t: Trace) -> bool {
    t.flow.detection.response_eof && t.packet.is_none() && !t.reverse && t.flush_time.is_none()
}

fn side(t: Trace, dir: usize) -> Value {
    let flow = t.flow;
    let current = &flow.progress[dir];
    let peer = &flow.progress[1 - dir];
    let (window, next_win, scale) = peer.window();
    let mut flags = Vec::new();
    let trace = flow.session.trace_log.as_ref().map(|log| &log[dir]);
    if flow.gap[dir] { flags.push("has_gap"); }
    // The depth event still sees the final retained prefix. Post-log
    // pruning retires the direction before the following packet.
    let raw = flow.raw.as_ref().filter(|r| !flow.session.disable_raw && r.raw_group(dir));
    let encrypted = flow.tls.as_ref().is_some_and(|s| s.masked());
    let masked = encrypted && raw.is_some_and(|r| r.masked(dir)) &&
        !trace.is_some_and(|s| s.retired_before_mask);
    let ssh_end = flow.ssh.as_ref().is_some_and(|s| s.detect_end);
    let previous = t.after_first && usize::from(t.reverse) != dir;
    let flushing = t.flush_time.is_some();
    let connect_eof = trace.is_some_and(|s| s.connect_eof);
    let http_switch = flow.changing_from_http() || connect_eof || flow.protocol_switching;
    // Both upgrade flush packets precede their wire packet. The first
    // delivery still has the pre-prune window in its own direction.
    let crossing = if http_switch && current.at_depth() {
        flushing && !previous && trace.is_some_and(|s| !s.depth_seen)
    } else { usize::from(t.reverse) == dir && t.events.contains(E::REASSEMBLY_DEPTH_REACHED) };
    let bypass = trace.and_then(|s| s.bypass.as_ref());
    let bypassed = bypass.is_some() || ssh_end && (flow.bypassed || flow.bypass_pending);
    let active = bypass.map_or(raw.is_some(), |s| s.raw);
    let inline = bypass.map_or_else(|| raw.is_some_and(|r| r.inline()), |s| s.inline);
    let inspected = if inline { !flushing && usize::from(t.reverse) == dir }
        else { !flushing || previous || usize::from(t.reverse) == dir };
    let retired = previous && !flushing && raw.is_none() &&
            trace.is_some_and(|s| s.failed_eof) ||
        current.at_depth() && !crossing ||
        (ssh_end && !active || bypassed && (!active || !inline)) && (!flushing || previous);
    let stopped = flow.session.stopped[dir] || retired;
    if stopped { flags.push("noreassembly"); }
    if flow.session.probes[dir].contains(PacketFlags::KEEPALIVE) { flags.push("keepalive"); }
    if current.at_depth() { flags.push("depth_reached"); }
    let timeout = t.packet.is_none() && !flushing;
    // The probe can hold a short SMTP command until EOF. At this
    // point detection will deliver it, before logging the timeout.
    let eof = timeout && (t.after_first || usize::from(t.reverse) == dir);
    let flush_request = dir == 0 && eof && flow.smtp.as_ref().is_some_and(|s| s.request_pending()) &&
        flow.streams[0].as_ref().is_some_and(|s| s.pending_len(flow.raw.as_deref(), 0) != 0);
    let read = timeout && t.reverse && flow.nfs.as_ref().is_some_and(|s| s.read_at_eof());
    let triggered = if connect_eof { raw.is_none() || dir == 0 }
    else if read && (raw.is_none() || dir == 0) ||
            flush_request && (raw.is_none() || !flow.session.reset_before_parse) {
        true
    } else if let Some(raw) = raw {
        if masked {
            // Unsupported TLS gaps schedule a response flush even
            // when the gap occurred on the client side. A masked
            // search cannot consume that notification.
            dir == 1 && flow.failed_tls_gap() || trace.is_some_and(|s| s.raw_trigger(eof && !stopped))
        } else if flushing && flow.protocol_switching && flow.detection.http_upgrade() {
            // Trace each upgrade packet after its own rule decisions.
            !inspected || raw.triggered(dir)
        } else if flushing && http_switch {
            let ack = if flow.protocol_switching { peer.last_ack() } else { None };
            // CONNECT logs both traces ahead of raw inspection.
            !inspected || (flow.protocol_switching || raw.triggered(dir)) && !raw.flush_ready(dir, ack)
        } else if flushing && ssh_end {
            raw.inline() || !previous && usize::from(t.reverse) != dir
        } else if raw.inline() && current.at_depth() {
            http_switch && raw.triggered(dir)
        } else { raw.triggered(dir) && (!eof || (flow.tunnel || flow.connect_pending || flow.nfs.is_some()) && !raw.pending(dir)) }
    } else {
        flow.session.raw_requested[dir] || flushing && flow.protocol_switching ||
            eof && flow.tls.is_some() && flow.session.received_reset(dir) && flow.session.reset_pending[dir]
    };
    let triggered = if bypassed { !active || !inspected }
        else if (flow.websocket.is_some() || flow.http2.is_some()) && flow.tunnel &&
                (flow.action == Some(crate::rules::Action::Pass) || flow.passive_drop) {
            triggered || inline && flow.session.raw_requested[dir] || raw.is_some_and(|r| r.triggered(dir))
        }
        else if flow.http.is_some() && trace.is_some_and(|s|
                s.uninspected || timeout && !t.reverse && dir == 1 && s.trigger) { true }
        else if flow.session.skipped_group.contains(&true) && flow.http.is_some() {
            // Stream delivery continues after the pass, but no later
            // detection pass consumes the parser's flush requests.
            triggered || flow.session.raw_requested[dir]
        }
        else { triggered || trace.is_some_and(|s| s.trigger && (s.depth_seen || raw.is_none())) };
    if triggered { flags.push("trigger_raw"); }
    // The third packet of a one-sided handshake moves the timestamp
    // flag from the client stream to the session. A SYN/ACK pickup
    // supplies both clocks without a client SYN.
    let offered = dir == 0 && !flow.session.async_timestamp &&
        !(flow.session.midstream && flow.syn_ack.is_some());
    if flow.timestamps[dir].is_some() && (offered || flow.session.simultaneous) { flags.push("timestamp"); }
    if flow.timestamps[dir] == Some(0) { flags.push("zero_timestamp"); }
    let disabled = flow.skip_payload && flow.reassembly_error.is_some();
    let failed_eof = timeout && flow.session.trace_log.as_ref()
        .is_some_and(|log| log[usize::from(t.reverse)].failed_eof);
    let passive_tls = flow.tls.as_ref().is_some_and(|s| s.passive());
    let both_fin = flow.tcp_state == "closed" && flow.flags.iter().all(|f| f & 1 != 0);
    let completed = if t.reason == Some("flow drop") && flow.action == Some(crate::rules::Action::Drop) {
        true
    } else if response_pending(t) {
        false
    } else if eof && !current.at_depth() && (flow.smb.is_some() ||
            flow.session.asynchronous && flow.packets[dir] == 0 && flow.imap.is_some()) {
        true
    } else if eof && !current.at_depth() && flow.http.as_ref().is_some_and(|s| s.detected() && !s.parser_error()) {
        // An EOF handed to the HTTP parser finishes detection on
        // this side, even without a separate raw trace window.
        true
    } else if (both_fin || eof) && flow.session.reversed_detection && flow.http.is_some() {
        // The last ACK closes the probe for the missing request.
        true
    } else if passive_tls && flow.session.received_reset(dir) && !eof && flow.session.reset_pending[dir] &&
            (raw.is_some() || trace.is_none()) {
        trace.map_or(flow.session.raw_requested[dir], |s| s.detected)
    } else if failed_eof || connect_eof || flushing && flow.protocol_switching ||
            passive_tls && both_fin && !current.at_depth() {
        true
    } else if flow.http2.as_ref().is_some_and(|s| s.forced_probe(dir)) {
        // The forced protocol supplies both labels. A peer which
        // never ran a TCP probe cannot report probe completion.
        false
    } else if let Some(done) = crate::stream::trace::upgrade_complete(flow, dir) {
        done || eof && !current.at_depth()
    } else if let Some(side) = trace.filter(|_| raw.is_none()) {
        // A raw signature group on just one side leaves the peer
        // without an inspection window. Its HTTP probe can still
        // finish when this ACK delivers the peer's message.
        side.detected || flow.http.is_some() && !flow.session.disable_raw &&
            flow.detection.side_complete(dir)
    } else if flow.firewall.blocked {
        flow.firewall.hook_drop_reason.is_none() || flow.detection.side_complete(dir)
    } else if let Some(smtp) = &flow.smtp {
        if dir == 0 {
            // Close can finish a short request still buffered by
            // the probe without selecting a directional protocol.
            let closed = flow.tcp_state == "closed" && (!flow.session.reset_before_parse || eof);
            let pending = smtp.awaiting_probe(0) && current.stored_end.is_some();
            (closed && pending) || (flow.detection.side_complete(0) &&
                (!smtp.request_pending() || flow.detection.failed_request() || closed))
        } else {
            flow.detection.side_complete(1) || smtp.banner_replayed() ||
                flow.session.received_reset(0) && (eof || !flow.session.reset_before_parse)
        }
    } else { flow.detection.side_complete(dir) ||
        both_fin && flow.nfs.as_ref().is_some_and(|s| s.closed_probe()) };
    let probe_gap = flow.gap[dir] && flow.streams[dir].as_ref().is_some_and(|s| s.leading_gap());
    // StreamTcpDisableAppLayer retires both protocol probes on
    // parser failure, including a direction with no data yet.
    if completed || disabled || bypassed || flow.app_error.is_some() || probe_gap ||
            eof && (flow.tls.is_some() && !current.at_depth() || flow.nfs.is_some() &&
                flow.progress.iter().any(|s| s.stored_end.is_some())) {
        flags.push("appproto_detection_completed");
    }
    if disabled || encrypted || bypassed { flags.push("new_raw_disabled"); }
    let masked_eof = eof && encrypted && passive_tls && flow.session.received_reset(dir) &&
        flow.session.reset_pending[dir] && !stopped && raw.is_some();
    let selected = (!flow.session.midstream && (!flow.session.asynchronous || flow.tcp_state == "syn_sent")) || flow.packets[dir] != 0 ||
        eof && flow.action != Some(crate::rules::Action::Pass);
    if flow.session.raw_disabled_at_start || masked || masked_eof || bypassed && inspected ||
            !active && selected && !flow.session.skipped_group[dir] &&
                (current.initialized() || flow.session.received_reset(1 - dir) ||
                 flow.tcp_state == "syn_sent" && dir == 1 && flow.packets[dir] != 0) {
        flags.push("disable_raw");
    }
    if flow.session.received_reset(dir) { flags.push("rst_recv"); }
    // An inline probe can borrow all pending data. Its empty parser
    // cursor has no segment descriptors of its own.
    let stream = flow.streams[dir].as_deref().map(|s| s.delivery_stream(flow.raw.as_deref(), dir))
        .or_else(|| flow.raw.as_ref().map(|raw| raw.side(dir)));
    let (consumed, storage) = match flow.session.before_hook.as_deref() {
        Some(&(index, offset, mut snapshot)) if flow.firewall.blocked && index == dir => {
            // The region stops sliding on a drop. Segment descriptors
            // are still pruned after logging the deciding packet.
            if flow.firewall.hook_drop_reason.is_none() {
                snapshot.count = stream.map_or(0, |s| s.diagnostics().count);
            }
            if snapshot.capacity != 0 { snapshot.capacity = snapshot.capacity.max(2048); }
            (offset, snapshot)
        }
        _ => stream.map(|s| (s.consumed as u32, s.diagnostics())).unwrap_or_default(),
    };
    let base = current.isn().map_or(0, |n| n.wrapping_add(1));
    // A failed response-only probe leaves the request untouched.
    // Otherwise the second timeout sees the first after pruning.
    // Inline raw inspection retains its trailing chunk across EOF.
    let probed = !failed_eof || flow.session.trace_log.as_ref().is_some_and(|log| log[0].failed_eof);
    let release = if flow.session.skipped_group[dir] && !flow.session.raw_disabled_at_start {
        // Timeout delivery cannot advance a skipped raw inspection group.
        None
    } else if connect_eof && (timeout || previous) || failed_eof && probed && previous && !inline ||
            flushing && previous && (http_switch && raw.is_none() && completed ||
                ssh_end && raw.is_some_and(|r| !r.inline())) {
        peer.last_ack()
    } else if timeout && previous && completed && probed {
        let edge = peer.last_ack().and_then(|ack| match raw {
            Some(raw) if !masked => raw.timeout_edge(flow, ack),
            _ => Some(ack),
        });
        if let (Some(nfs), Some(side)) = (&flow.nfs, &flow.streams[dir]) {
            let pending = side.pending_len(flow.raw.as_deref(), dir);
            let parsed = nfs.file_progress(dir).min(pending);
            let base = side.base_seq().map(|n| n.wrapping_add(parsed as u32));
            edge.map(|ack| base.filter(|n| pending > parsed && ack.wrapping_sub(*n) as i32 > 0).unwrap_or(ack))
        } else { edge }
    } else { None };
    let retained = flow.session.segments.as_ref().filter(|_| !flow.firewall.blocked)
        .and_then(|w| w.diagnostics(dir, release));
    let (base, storage) = retained.unwrap_or((base.wrapping_add(consumed), storage));
    let base = if timeout && previous && ssh_end && raw.is_some_and(|r| !r.inline()) &&
            flow.session.segments.as_ref().is_some_and(|s| s.retained_length(dir) != 0) &&
            storage.count == 0 && peer.last_ack() == Some(base.wrapping_add(1)) && flow.flags[dir] & 1 != 0 {
        base.wrapping_add(1)
    } else { base };
    let edge = if crossing && retained.is_some() && !flow.gap[dir] {
        base.wrapping_add(storage.consecutive as u32)
    } else if let Some(window) = &flow.session.segments {
        window.reported_edge(dir, current.stored_end).unwrap_or(0)
    } else { current.stored_end.unwrap_or(0) };
    // With active frames the descriptor window still owns bytes
    // the parser already consumed. It also survives a parser drop.
    let framed = retained.is_some() && (flow.http.as_ref().is_some_and(|s| s.framing()) ||
        flow.tls.as_ref().is_some_and(|s| s.framing() || flow.app_error.is_some()));
    let (base, edge, storage) = if stopped { Default::default() }
        else { trace.filter(|_| !framed && !flow.session.skipped_group[dir] &&
                (!http_switch || release.is_none())).and_then(|s| s.snapshot())
            .unwrap_or((base, edge, storage)) };

    let next = if dir == 0 && flow.session.ignored_syn_data && flow.tcp_state == "syn_recv" {
        current.isn()
    } else { current.sender_position() };
    // The first packet inheriting an inline drop returns both
    // descriptor lists. The stream buffers still own their bytes.
    let segments = if t.reason == Some("flow drop") && flow.action == Some(crate::rules::Action::Drop) {
        0
    } else { storage.count };
    let mut data = json!({
        "isn": current.isn().unwrap_or(0), "next_seq": next.unwrap_or(0),
        "last_ack": peer.last_ack().unwrap_or(0), "next_win": next_win,
        "window": window, "wscale": scale, "flags": flags, "seg_cnt": segments,
        "sb_region_size": storage.capacity, "sb_region_data": storage.consecutive,
        "sb_region_defer": storage.deferred, "sb_tracked": storage.tracked,
    });
    if !stopped {
        data["base_seq"] = json!(base);
        data["segs_right_edge"] = json!(edge);
    }
    data
}

fn session(t: Trace) -> Value {
    let flow = t.flow;
    if flow.tcp_state == "none" { return json!({}) }
    let s = &flow.session;
    let mut flags = Vec::new();
    // A passive pickup still has its initial orientation before
    // the first ACK hands the response to the protocol detector.
    let pending = t.packet.is_some_and(|p| flow.pending_orientation(p));
    let confirmed = s.confirmed && !pending;
    if s.midstream {
        flags.push("midstream");
        if flow.syn_ack.is_none() && !confirmed && flow.tcp_state != "syn_recv" { flags.push("midstream_established"); }
        if flow.syn_ack.is_some() { flags.push("midstream_synack"); }
    }
    if s.async_timestamp || flow.timestamps.iter().all(Option::is_some) { flags.push("timestamp"); }
    if !s.midstream && flow.progress[0].window().2 != 0 { flags.push("server_wscale"); }
    if flow.tcp_state == "closed" && (s.received_reset(0) || s.received_reset(1)) {
        flags.push("closed_by_rst");
    }
    if s.simultaneous { flags.push("4whs"); }
    if s.handshake_anomaly { flags.push("detect_evasion_attempt"); }
    if s.client_sack { flags.extend(["client_sackok", "sackok"]); }
    if confirmed { flags.push("3whs_confirmed"); }
    let failed_eof = t.packet.is_none() && t.flush_time.is_none() &&
        s.trace_log.as_ref().is_some_and(|trace| trace[usize::from(t.reverse)].failed_eof);
    if flow.app_error.is_some() || failed_eof || flow.detection.failed() && !response_pending(t) ||
            flow.ssh.as_ref().is_some_and(|s| s.detect_end) ||
            flow.bypassed && flow.tls.is_some() ||
            (flow.skip_payload && flow.tls.is_none()) ||
            (t.reason == Some("flow drop") && flow.action == Some(crate::rules::Action::Drop)) ||
            (flow.firewall.blocked && flow.firewall.hook_drop_reason.is_none()) {
        flags.push("app_layer_disabled");
    }
    if flow.bypassed { flags.push("bypass"); }
    if s.fast_open { flags.push("tcp_fast_open"); }
    if s.ignored_syn_data { flags.push("tfo_data_ignored"); }
    let mut data = json!({"state":flow.tcp_state, "flags":{"flags":flags},
        "client":side(t, 0), "server":side(t, 1)});
    if pending {
        let client = data["client"].take();
        data["client"] = data["server"].take();
        data["server"] = client;
    }
    if changed(t) { data["pstate"] = json!(s.previous); }
    data
}

pub(super) fn ip_fields(packet: &mut Value, ip: &[u8], ipv4: bool) {
    if ipv4 {
        packet["len"] = json!(word(&ip[2..]));
        packet["tos"] = json!(ip[1]);
        packet["ttl"] = json!(ip[8]);
        packet["ipid"] = json!(word(&ip[4..]));
    } else {
        packet["len"] = json!(word(&ip[4..]));
        packet["tc"] = json!((word(ip) >> 4) & 255);
        packet["hoplimit"] = json!(ip[7]);
        packet["flowlbl"] = json!(u32::from_be_bytes(ip[..4].try_into().unwrap()) & 0xfffff);
    }
}

fn packet(t: Trace) -> Value {
    let mut flags = Vec::new();
    let wire = if t.packet.is_some() { t.flow.session.packet_flags } else { PacketFlags::empty() };
    if t.events.contains(E::PKT_RETRANSMISSION) || wire.contains(PacketFlags::REPEAT_FIN) {
        flags.push("retransmission");
    }
    if t.events.contains(E::PKT_SPURIOUS_RETRANSMISSION) { flags.push("spurious_retransmission"); }
    if wire.contains(PacketFlags::KEEPALIVE) { flags.push("keepalive"); }
    if wire.contains(PacketFlags::KEEPALIVE_ACK) { flags.push("keepalive_ack"); }
    if wire.contains(PacketFlags::WINDOW_UPDATE) { flags.push("window_update"); }
    if !t.events.empty() { flags.push("event_set"); }
    if changed(t) { flags.push("state_update"); }
    if wire.contains(PacketFlags::DUP_ACK) { flags.push("dup_ack"); }
    if wire.contains(PacketFlags::DSACK) { flags.push("dsack"); }
    if t.packet.is_some() && t.flow.session.ack_unseen { flags.push("ack_unseen_data"); }
    if t.packet.is_some() && t.flow.session.reused { flags.push("tcp_session_reuse"); }
    if wire.contains(PacketFlags::ZERO_PROBE) { flags.push("zero_window_probe"); }
    if wire.contains(PacketFlags::ZERO_PROBE_ACK) { flags.push("zero_window_probe_ack"); }
    let mut packet = json!({"flags": flags});
    let (seq, ack, win, bits, reserved, urgent) = if let Some(p) = t.packet {
        let h = p.header;
        ip_fields(&mut packet, p.ip_header, p.src.is_ipv4());
        (u32::from_be_bytes(h[4..8].try_into().unwrap()), u32::from_be_bytes(h[8..12].try_into().unwrap()),
            word(&h[14..]), h[13], h[12] & 15, word(&h[18..]))
    } else {
        let dir = usize::from(t.reverse);
        if t.flow.src.is_ipv4() {
            packet["len"] = json!(40);
            packet["tos"] = json!(0);
            packet["ttl"] = json!(64);
            packet["ipid"] = json!(0);
        } else {
            packet["len"] = json!(20);
            packet["tc"] = json!(0);
            packet["hoplimit"] = json!(64);
            packet["flowlbl"] = json!(0);
        }
        // Both synthetic packets write a native-endian 10 into the
        // wire window. Only the detect/log flush carries an ACK.
        if t.flush_time.is_some() {
            let (seq, ack) = super::timeout::flush_numbers(t.flow, dir);
            (seq, ack, u16::from_be(10), 0x10, 0, 0)
        } else {
            let seq = if dir == 0 && t.flow.session.ignored_syn_data && t.flow.tcp_state == "syn_recv" {
                t.flow.progress[dir].isn()
            } else { t.flow.progress[dir].sender_position() };
            (seq.unwrap_or(0), 0, u16::from_be(10), 0, 0, 0)
        }
    };
    packet["tcpseq"] = json!(seq);
    packet["tcpack"] = json!(ack);
    packet["tcpwin"] = json!(win);
    packet["tcpres"] = json!(reserved);
    packet["tcpurgp"] = json!(urgent);
    for (index, flag) in ["fin", "syn", "rst", "psh", "ack", "urg"].iter().enumerate() {
        packet[*flag] = json!(bits & (1 << index) != 0);
    }
    packet
}

pub(super) fn record(t: Trace) -> Value {
    let mut data = json!({"packet": packet(t), "session": session(t)});
    if !t.events.empty() {
        let mut names = t.events.packet_names(t.flow.session.overlap_events).collect::<Vec<_>>();
        // On the sending stream, insertion reaches depth before the
        // subsequent application delivery can declare a gap. A gap on
        // the opposing ACK is reported before insertion instead.
        if t.flow.gap[usize::from(t.reverse)] && t.events.contains(E::REASSEMBLY_DEPTH_REACHED) &&
                t.events.contains(E::REASSEMBLY_SEQ_GAP) {
            if let (Some(gap), Some(depth)) = (names.iter().position(|&n| n == "stream.reassembly_seq_gap"),
                    names.iter().position(|&n| n == "stream.reassembly_depth_reached")) {
                names.swap(gap, depth);
            }
        }
        data["events"] = json!(names);
    }
    if let Some(reason) = t.reason { data["reason"] = json!(reason); }
    data
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn triggers_apply_only_to_the_selected_logger() {
        let config = BTreeMap::from([
            ("outputs.0.eve-log.types.1.stream.event-set".into(), "yes".into()),
            ("outputs.0.eve-log.types.1.stream.state-update".into(), "false".into()),
            ("outputs.0.eve-log.types.2.anomaly.types.stream".into(), "yes".into()),
            ("outputs.1.eve-log.types.0.stream.all".into(), "true".into()),
        ]);
        let flags = Triggers::load(&config, "outputs.0.eve-log.types.");
        assert!(flags.event && !flags.all && !flags.update);
        assert!(Triggers::load(&config, "outputs.1.eve-log.types.").all);
        assert!(!Triggers::load(&config, "outputs.2.eve-log.types.").enabled());
    }
}
