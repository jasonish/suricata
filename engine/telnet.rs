//! Telnet has no transaction logger. Expose the reassembled data, control
//! messages and their enclosing protocol data units as directional frames.
use crate::{decode::Packet, driver::{Replay, Sink, Stats}, flow::Flow, frames::{Event, Frame}, rules::{Action, Rule}};
use std::io;

#[path = "../rust/src/telnet/parser.rs"]
mod parser;

#[derive(Default, PartialEq)]
enum Phase {
    #[default]
    Banner,
    LoginPrompt,
    LoginLine,
    PasswordPrompt,
    PasswordLine,
    Session,
}

struct Message {
    offset: u64,
    id: u64,
    control: bool,
    complete: bool,
    bytes: Vec<u8>,
}

#[derive(Default)]
struct Side {
    count: u64,
    pending: Vec<Message>,
    updated: bool,
    end: u64,
}

#[derive(Default)]
struct Frames {
    stream: bool,
    pdu: bool,
    control: bool,
    data: bool,
}

impl Frames {
    fn enabled(log: bool, rules: &[Rule]) -> Self {
        let enabled = |kind| log || rules.iter().any(|r| r.telnet_frame() == Some(kind));
        Self { stream: log || rules.iter().any(|r| r.stream_frame() == Some("telnet")),
            pdu: enabled("pdu"), control: enabled("ctl"), data: enabled("data") }
    }

    fn typed(&self, control: bool) -> bool {
        if control { self.control } else { self.data }
    }
}

#[derive(Default)]
pub struct State {
    frames: Frames,
    phase: Phase,
    sides: [Side; 2],
    stopped: bool,
}

impl State {
    fn feed(&mut self, dir: usize, offset: u64, input: &[u8], eof: bool) -> usize {
        let side = &mut self.sides[dir];
        let mut pos = 0;
        while pos < input.len() && !self.stopped {
            let bytes = &input[pos..];
            let control = parser::peek_message_is_ctl(bytes).is_ok_and(|(_, ctl)| ctl);
            let result = if dir == 1 && matches!(self.phase, Phase::Banner | Phase::LoginLine) {
                parser::parse_welcome_message(bytes)
            } else {
                parser::parse_message(bytes)
            };
            let (len, complete) = match result {
                Ok((rest, item)) => {
                    use parser::TelnetMessageType;
                    use Phase::*;
                    match item {
                        TelnetMessageType::Control(ctl) => debug_assert!(!ctl.is_empty()),
                        TelnetMessageType::Data(line) => match (dir, &self.phase) {
                            (1, Banner) => self.phase = LoginPrompt,
                            (0, LoginPrompt) => self.phase = LoginLine,
                            (1, LoginLine) => self.phase = PasswordPrompt,
                            (0, PasswordPrompt) => self.phase = PasswordLine,
                            (1, PasswordLine) if !line.is_empty() => {
                                self.phase = if line == b"Login incorrect" { Banner } else { Session };
                            }
                            _ => {}
                        }
                    }
                    (bytes.len() - rest.len(), true)
                }
                Err(_) if eof => (bytes.len(), false),
                Err(_) => break,
            };
            if len == 0 || side.pending.len() >= 4096 {
                self.stopped = true;
                break
            }
            // IDs advance only for enabled types. The enclosing stream,
            // when enabled, owns the first slot in each direction.
            let count = u64::from(self.frames.pdu) + u64::from(self.frames.typed(control));
            if count != 0 {
                let id = side.count + u64::from(self.frames.stream) + 1;
                side.count += count;
                side.pending.push(Message { offset: offset + pos as u64, id,
                    bytes: bytes[..len].to_vec(), control, complete });
            }
            pos += len;
        }
        let end = offset + input.len() as u64;
        side.updated |= end > side.end;
        side.end = end;
        pos
    }

    fn inspect(&mut self, flow: &mut Flow, dir: usize, delivery: Option<(u64, bool)>, rules: &[Rule],
               counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
        let side = &mut self.sides[dir];
        let reverse = dir == 1;
        let number = delivery.map(|(n, _)| n);
        let end = match delivery {
            None => Some(crate::frames::End::Timeout),
            Some((n, true)) => Some(crate::frames::End::Ack(n)),
            _ => None,
        };
        let updated = std::mem::take(&mut side.updated);
        let stream = if self.frames.stream && (updated || end.is_some()) {
            crate::frames::inspect_stream_end(flow, dir, "telnet", end, rules.iter().enumerate())
        } else { None };
        let mut frames = Vec::with_capacity(side.pending.len() * 2);
        for msg in &side.pending {
            let pdu = Frame { kind: "pdu", id: msg.id, offset: msg.offset, length: msg.bytes.len() as u64,
                bytes: &msg.bytes, complete: msg.complete, tx: None };
            if self.frames.pdu { frames.push(pdu); }
            if self.frames.typed(msg.control) {
                frames.push(Frame { kind: if msg.control { "ctl" } else { "data" },
                    id: pdu.id + u64::from(self.frames.pdu), ..pdu });
            }
        }
        let mut batch = crate::rules::FrameBatch::new(flow, reverse);
        for (rank, rule) in rules.iter().enumerate() {
            if !rule.header.telnet {
                if let Some(view) = stream.as_ref().filter(|s| s.matched(rank)) {
                    view.alert(flow, number, rule, counts, output)?;
                }
                continue
            }
            for &frame in &frames {
                if rule.telnet_frame().is_some_and(|kind| kind != frame.kind) || !batch.allows(rule, frame.id, frame.bytes) ||
                        !rule.matches_telnet(flow, reverse, frame) { continue }
                if !rule.frame_alert(flow, reverse, counts) { continue }
                output.application_frame(Event { flow, protocol: "telnet", number, reverse, frame, rule: Some(rule) })?;
            }
            if flow.action == Some(Action::Pass) { break }
        }
        if let Some(view) = stream {
            view.log_frame(flow, number, output)?;
        }
        for frame in frames {
            output.application_frame(Event { flow, protocol: "telnet", number, reverse, frame, rule: None })?;
        }
        side.pending.clear();
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
pub fn packet(flow: &mut Flow, packet: &Packet, reverse: bool, parse: bool, replay: &Replay,
              rules: &[Rule], counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
    let mut state = flow.telnet.take().unwrap_or_else(|| {
        if parse {
            flow.detection.defer_counter(crate::app_proto::App::Telnet);
        } else {
            counts.telnet_flows += 1;
        }
        Box::new(State { frames: Frames::enabled(replay.log_frames, rules), ..Default::default() })
    });
    if parse {
        let dir = usize::from(reverse);
        if state.frames.stream {
            flow.streams[dir].get_or_insert_with(|| Box::new(replay.budget.stream()))
                .observe("telnet", replay, rules);
        }
        if !state.stopped && !crate::stream::application(flow, packet, reverse, replay,
                |side, offset, data| state.feed(side, offset, data, false)) {
            let other = usize::from(!reverse);
            if let Some(queue) = &mut flow.streams[other] {
                let ack = u32::from_be_bytes(packet.header[8..12].try_into().unwrap());
                queue.resume_line_gap(ack);
            }
        }
        // A trailing line without a terminator belongs to the EOF
        // packet, along with its enclosing stream frame.
        let closed = crate::frames::closes(flow, packet) &&
            flow.streams[dir].as_ref().is_none_or(|s| !s.incomplete());
        let delivery = (counts.packets, closed);
        state.inspect(flow, dir, Some(delivery), rules, counts, output)?;
    } else {
        flow.finish_probe();
        state.stopped = true;
    }
    flow.telnet = Some(state);
    Ok(())
}

pub fn finish(flow: &mut Flow, rules: &[Rule], counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
    if let Some(mut state) = flow.telnet.take() {
        if !state.stopped {
            crate::stream::finish_application(flow, |side, offset, data| state.feed(side, offset, data, true));
        }
        for dir in 0..2 {
            state.inspect(flow, dir, None, rules, counts, output)?;
            if dir == 0 { output.complete_packet()?; }
        }
        flow.telnet = Some(state);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_negotiation_and_lines() {
        let mut state = State { frames: Frames::enabled(true, &[]), ..Default::default() };
        assert_eq!(state.feed(0, 0, b"\xff\xfb", false), 0);
        assert_eq!(state.feed(0, 0, b"\xff\xfb\x01hello", false), 3);
        assert_eq!(state.feed(0, 3, b"hello\r\n", false), 7);
        assert_eq!(state.feed(0, 10, b"part", true), 4);
        let side = &state.sides[0];
        assert_eq!(side.end, 14);
        assert!(side.pending[0].control);
        assert_eq!(side.pending[1].offset, 3);
        assert_eq!(side.pending[1].id, 4);
        assert!(!side.pending[2].complete);
    }
}
