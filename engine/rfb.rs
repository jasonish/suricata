//! RFB connection setup. Keep one bounded transaction per connection.
use crate::decode::Packet;
use crate::driver::{Replay, Sink, Stats};
use crate::flow::Flow;
use crate::rules::Rule;
use std::{collections::BTreeMap, io};

#[allow(dead_code)]
pub mod parser {
    use suricata_derive::EnumStringU32;
    include!("../rust/src/rfb/parser.rs");
}
mod logger {
    use super::RFBTransaction;
    include!("../rust/src/rfb/log.rs");
}
#[allow(clippy::module_inception)]
#[path = "../rust/src/rfb/native.rs"]
mod rfb;
pub use rfb::State;
use parser::RFBGlobalState::Skip;

pub(crate) mod detect {
    use super::parser::RFBSecurityResultStatus;
    use crate::uint::{detect_parse_uint_enum, DetectUintData};

    pub(crate) fn result(value: &str) -> Option<DetectUintData<u32>> {
        detect_parse_uint_enum::<u32, RFBSecurityResultStatus>(value)
    }

    include!("../rust/src/rfb/result_tests.rs");
}

#[derive(Clone)]
pub struct Settings {
    ports: Vec<u16>,
    max: u32,
    detect_only: bool,
}

impl Settings {
    pub fn load(config: &BTreeMap<String, String>) -> anyhow::Result<Option<Self>> {
        let get = |key| config.get(&format!("app-layer.protocols.rfb.{key}")).map(String::as_str);
        if matches!(get("enabled"), Some("false" | "no" | "0")) { return Ok(None) }
        let ports = if let Some(value) = get("detection-ports.dp") {
            value.trim_matches(['[', ']']).split(',').map(|s| s.trim().parse()).collect::<Result<_, _>>()?
        } else { (5900..=5909).collect() };
        let max = crate::config::size::protocol_limit(config, "rfb.max-string-length", 4096)?;
        Ok(Some(Self { ports, max, detect_only: get("enabled") == Some("detection-only") }))
    }

    pub fn accepts(&self, port: u16) -> bool { self.ports.contains(&port) }
}

#[derive(Default)]
pub struct RFBTransaction {
    bits: crate::hooks::Bits,
    pub error: Option<&'static str>,
    pub chosen_security_type: Option<u32>,
    tc_server_protocol_version: Option<parser::ProtocolVersion>,
    ts_client_protocol_version: Option<parser::ProtocolVersion>,
    tc_vnc_challenge: Option<parser::VncAuth>,
    ts_vnc_response: Option<parser::VncAuth>,
    ts_client_init: Option<parser::ClientInit>,
    pub tc_security_result: Option<parser::SecurityResult>,
    tc_failure_reason: Option<parser::FailureReason>,
    pub tc_server_init: Option<parser::ServerInit>,
}

impl RFBTransaction {
    pub fn metadata(&self) -> Option<serde_json::Value> {
        let mut builder = crate::jsonbuilder::JsonBuilder::try_new_object().ok()?;
        logger::log_rfb(self, &mut builder).ok()?;
        builder.close().ok()?;
        serde_json::from_str::<serde_json::Value>(builder.as_str()).ok()?.get_mut("rfb").map(|v| v.take())
    }
}

pub struct Frame {
    pub id: usize,
    pub offset: usize,
    pub length: usize,
    pub bytes: Vec<u8>,
}

impl Frame {
    pub(crate) fn view(&self) -> crate::frames::Frame<'_> {
        crate::frames::Frame { kind: "pdu", id: self.id as u64, offset: self.offset as u64,
            length: self.length as u64, bytes: &self.bytes, complete: self.length == self.bytes.len(), tx: None }
    }
}

#[derive(Clone, Copy)]
pub struct Event<'a> {
    pub flow: &'a Flow,
    pub number: Option<u64>,
    pub reverse: bool,
    pub rule: Option<&'a Rule>,
    pub tx: &'a RFBTransaction,
}

impl State {
    pub(crate) fn guess(&self) -> &RFBTransaction { &self.tx }

    pub(crate) fn complete(&self) -> bool { self.complete }

    fn inspect(&mut self, flow: &mut Flow, reverse: bool, delivery: Option<(u64, bool)>, rules: &[Rule],
               counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
        let number = delivery.map(|d| d.0);
        let inspect_hooks = delivery.is_none_or(|d| d.1);
        if self.tx.tc_server_protocol_version.is_none() { return Ok(()) }
        if flow.transactions == 0 { flow.transactions = 1; counts.rfb_tx += 1; }
        if let Some(error) = self.error.take() {
            self.tx.error = Some(error);
            output.anomaly(flow, number, reverse, "rfb", error, 0)?;
        }
        let side = usize::from(reverse);
        if inspect_hooks && std::mem::take(&mut self.hook_pending[side]) {
            for rule in rules {
                if rule.hook().is_some_and(|index| index <= usize::from(self.complete)) &&
                        rule.matches_rfb(flow, &self.tx, reverse, &[]) && rule.scoped_alert(flow, reverse, counts, 0, &self.tx.bits) {
                    output.rfb(Event { flow, number, reverse, tx: &self.tx, rule: Some(rule) })?;
                }
            }
        }
        // A message which failed to parse need not have a complete PDU.
        if self.tx.error.is_some() {
            for rule in rules {
                if rule.hook().is_some() || !rule.rfb_event() || rule.rfb_frame() || self.alerted.contains(&rule.sid) ||
                        !rule.matches_rfb(flow, &self.tx, reverse, &[]) { continue }
                self.alerted.push(rule.sid);
                if !rule.scoped_alert(flow, reverse, counts, 0, &self.tx.bits) { continue }
                output.rfb(Event { flow, number, reverse, tx: &self.tx, rule: Some(rule) })?;
            }
        }
        if !self.logged && (self.complete || number.is_none() || flow.state() == "closed" || flow.gap.contains(&true)) {
            output.rfb(Event { flow, tx: &self.tx, rule: None, reverse, number })?;
            self.logged = true;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn deliver(&mut self, flow: &mut Flow, dir: usize, number: Option<u64>, inline_update: bool,
            preview: Option<crate::frames::StreamInspection>, rules: &[Rule],
            counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
        let frames = &mut self.frames[dir];
        let ready = frames.iter().take_while(|frame| number.is_none() || frame.length == frame.bytes.len() ||
            frame.bytes.len() >= crate::stream::frame::WINDOW as usize).count();
        // Inline detection sees a new partial PDU ahead of the logger.
        let inspect = if inline_update { frames.len() } else { ready };
        let reverse = dir == 1;
        // The stream and a handshake PDU can both match on the same
        // packet. Apply their actions and alert cap in detection order.
        if inspect == 0 {
            if let Some(view) = preview {
                view.deliver(flow, number, rules, counts, output)?;
            }
            return Ok(())
        }
        for (index, rule) in rules.iter().enumerate() {
            if let Some(view) = preview.as_ref().filter(|v| v.matches.binary_search(&index).is_ok()) {
                if rule.frame_alert(flow, reverse, counts) {
                    output.application_frame(crate::frames::Event { flow, protocol: "rfb", number, reverse,
                        frame: view.frame(), rule: Some(rule) })?;
                }
            }
            if rule.hook().is_some() { continue }
            for frame in &frames[..inspect] {
                if !rule.matches_rfb(flow, &self.tx, reverse, &frame.bytes) { continue }
                if !rule.rfb_frame() {
                    if self.alerted.contains(&rule.sid) { continue }
                    self.alerted.push(rule.sid);
                }
                if rule.rfb_frame() {
                    if !rule.frame_alert(flow, reverse, counts) { continue }
                    output.application_frame(crate::frames::Event { flow, protocol: "rfb", number, reverse,
                        frame: frame.view(), rule: Some(rule) })?;
                } else {
                    if !rule.scoped_alert(flow, reverse, counts, 0, &self.tx.bits) { continue }
                    output.rfb(Event { flow, number, reverse, tx: &self.tx, rule: Some(rule) })?;
                }
            }
        }
        if let Some(view) = preview.filter(|v| v.log) {
            output.application_frame(crate::frames::Event { flow, protocol: "rfb", number, reverse,
                frame: view.frame(), rule: None })?;
        }
        for frame in frames.drain(..ready) {
            output.application_frame(crate::frames::Event { flow, protocol: "rfb", number, reverse,
                frame: frame.view(), rule: None })?;
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
pub fn packet(flow: &mut Flow, packet: &Packet, reverse: bool, settings: &Settings,
              replay: &Replay, rules: &[Rule], counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
    let mut state = flow.rfb.take().unwrap_or_else(|| {
        flow.detection.defer_counter(crate::app_proto::App::Rfb);
        let mut state = State::new(settings.max);
        if replay.log_frames || rules.iter().any(|r| r.stream_frame() == Some("rfb")) {
            state.ids = [1; 2];
        }
        Box::new(state)
    });
    if !settings.detect_only {
        let dir = usize::from(reverse);
        if !replay.inline && packet.header[13] & 0x16 == 0x10 && !flow.gap.contains(&true) &&
                flow.flags[1-dir] & 1 == 0 && flow.streams[1-dir].as_mut().is_some_and(|s| {
                    // RFB cannot resume after a gap. A cumulative ACK
                    // into the hole already confirms the missing prefix.
                    let ack = u32::from_be_bytes(packet.header[8..12].try_into().unwrap());
                    s.acknowledged_gap(ack) || s.partial_gap(ack).is_some()
                }) {
            flow.gap[1-dir] = true;
            counts.rfb_gaps += 1;
            flow.parser_failure(counts, "rfb");
            state.phase = Skip;
        }
        let frames = replay.log_frames || replay.budget.has_frame_rules();
        let pending = state.frames.iter().any(|frames| !frames.is_empty());
        if state.phase != Skip || (frames || pending) && !flow.gap.contains(&true) {
            let stream = flow.streams[dir].get_or_insert_with(|| Box::new(replay.budget.stream()));
            stream.observe("rfb", replay, rules);
            stream.accept(packet);
            let side = if replay.inline { dir } else { 1-dir };
            let ack = (!replay.inline).then(|| u32::from_be_bytes(packet.header[8..12].try_into().unwrap()));
            if let Some(stream) = &mut flow.streams[side] {
                stream.feed(ack, |data| {
                    state.frame_update[side] = true;
                    state.feed(side, data)
                });
            }
        } else if !flow.gap.contains(&true) {
            if let Some(stream) = &mut flow.streams[dir] {
                if replay.inline { stream.release_cursor(); }
                else { stream.track_tail(packet); }
            }
        }
        let number = Some(counts.packets);
        let mut preview = None;
        let updated = std::mem::take(&mut state.frame_update[dir]);
        if frames {
            let closed = flow.state() == "closed" && packet.header[13] & 4 != 0;
            let limit = flow.streams[dir].as_ref().is_some_and(|stream| stream.at_depth());
            if updated || closed || limit && replay.inline {
                preview = crate::frames::inspect_stream(flow, dir, "rfb", closed, rules.iter().enumerate());
            } else if let Some(stream) = &mut flow.streams[dir] {
                stream.slide_frame(flow.progress[1 - dir].last_ack());
            }
            crate::frames::log_stream(flow, dir, "rfb", number, closed, output)?;
            // The segment that exceeds the depth can trigger one last
            // inline inspection of the existing window. This is not an
            // EOF, and subsequent ACKs must not reopen the same frame.
            if limit { flow.streams[dir].as_mut().unwrap().take_frame(); }
        }
        let hooks = !replay.inline || updated || packet.header[13] & 5 != 0;
        state.inspect(flow, reverse, Some((counts.packets, hooks)), rules, counts, output)?;
        state.deliver(flow, dir, number, updated && replay.inline, preview, rules, counts, output)?;
    }
    flow.rfb = Some(state);
    Ok(())
}

pub(crate) fn drain(flow: &mut Flow, dir: usize) {
    if let (Some(state), Some(stream)) = (&mut flow.rfb, &mut flow.streams[dir]) {
        stream.feed(None, |data| state.feed(dir, data));
    }
}

pub fn finish(flow: &mut Flow, rules: &[Rule], counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
    if let Some(mut state) = flow.rfb.take() {
        for dir in [1, 0, 1] {
            if let Some(stream) = &mut flow.streams[dir] { stream.feed(None, |data| state.feed(dir, data)); }
        }
        // A timeout has one packet per direction. Stream frames
        // precede PDUs within each packet, and transaction logging
        // follows the last direction.
        for dir in 0..2 {
            let preview = crate::frames::inspect_stream(flow, dir, "rfb", true, rules.iter().enumerate());
            crate::frames::emit_stream(flow, dir, crate::frames::End::Timeout, rules, counts, output)?;
            if dir == 1 { state.inspect(flow, true, None, rules, counts, output)?; }
            state.deliver(flow, dir, None, false, preview, rules, counts, output)?;
            if dir == 0 { output.complete_packet()?; }
        }
        flow.rfb = Some(state);
    }
    Ok(())
}
