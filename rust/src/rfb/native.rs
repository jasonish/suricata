//! Bounded RFB negotiation state and PDU framing.
use super::{parser, Frame, RFBTransaction};
use parser::RFBGlobalState::{self as Phase, *};

pub struct State {
    pub(super) tx: RFBTransaction,
    pub(super) phase: Phase,
    max: u32,
    pub(super) frames: [Vec<Frame>; 2],
    offsets: [usize; 2],
    pub(super) ids: [usize; 2],
    pub(super) alerted: Vec<u32>,
    pub(super) error: Option<&'static str>,
    pub(super) complete: bool,
    pub(super) logged: bool,
    pub(super) hook_pending: [bool; 2],
    pub(super) frame_update: [bool; 2],
    // The stream reached depth. Retain only whether EVE still needs
    // the empty region, even if the preview has already been logged.
    pub(super) expired: [Option<bool>; 2],
}

impl State {
    pub(super) fn new(max: u32) -> Self {
        Self { tx: RFBTransaction::default(), phase: TCServerProtocolVersion, max,
            offsets: [0; 2], ids: [0; 2], frames: Default::default(), alerted: Vec::new(),
            error: None, complete: false, logged: false, hook_pending: [false; 2], frame_update: [false; 2],
            expired: [None; 2] }
    }

    fn choose(&mut self, choice: u32) -> Phase {
        match choice {
            0 => TCFailureReason,
            1 => TSClientInit,
            2 => TCVncChallenge,
            _ => {
                self.error = Some("unimplemented_security_type");
                Skip
            }
        }
    }

    fn consume<'a>(&mut self, input: &'a [u8]) -> nom8::IResult<&'a [u8], ()> {
        let tx = &mut self.tx;
        let rest = match self.phase {
            TCServerProtocolVersion => {
                let (rest, version) = parser::parse_protocol_version(input)?;
                tx.tc_server_protocol_version = Some(version);
                self.phase = TSClientProtocolVersion;
                rest
            }
            TSClientProtocolVersion => {
                let (rest, version) = parser::parse_protocol_version(input)?;
                self.phase = if version.major == "003" && version.minor == "003" {
                    TCServerSecurityType
                } else { TCSupportedSecurityTypes };
                tx.ts_client_protocol_version = Some(version);
                rest
            }
            TCSupportedSecurityTypes => {
                let (rest, types) = parser::parse_supported_security_types(input)?;
                self.phase = if types.number_of_types == 0 { TCFailureReason } else { TSSecurityTypeSelection };
                rest
            }
            TCServerSecurityType => {
                let (rest, selected) = parser::parse_server_security_type(input)?;
                tx.chosen_security_type = Some(selected.security_type);
                self.phase = self.choose(selected.security_type);
                rest
            }
            TSSecurityTypeSelection => {
                let (rest, selected) = parser::parse_security_type_selection(input)?;
                tx.chosen_security_type = Some(selected.security_type.into());
                self.phase = self.choose(selected.security_type.into());
                rest
            }
            TCVncChallenge | TSVncResponse => {
                let (rest, auth) = parser::parse_vnc_auth(input)?;
                if self.phase == TCVncChallenge {
                    tx.tc_vnc_challenge = Some(auth);
                    self.phase = TSVncResponse;
                } else {
                    tx.ts_vnc_response = Some(auth);
                    self.phase = TCSecurityResult;
                }
                rest
            }
            TCSecurityResult => {
                let (rest, result) = parser::parse_security_result(input)?;
                self.phase = match result.status {
                    0 => TSClientInit,
                    1 => TCFailureReason,
                    _ => {
                        self.error = Some("unknown_security_result");
                        self.complete = true;
                        Skip
                    }
                };
                tx.tc_security_result = Some(result);
                rest
            }
            TCFailureReason => {
                let (rest, reason) = parser::parse_failure_reason(input, self.max)?;
                if reason.to_skip > 0 { self.error = Some("too_long_string"); }
                tx.tc_failure_reason = Some(reason);
                self.phase = Skip;
                rest
            }
            TSClientInit => {
                let (rest, init) = parser::parse_client_init(input)?;
                tx.ts_client_init = Some(init);
                self.phase = TCServerInit;
                rest
            }
            TCServerInit => {
                let (rest, init) = parser::parse_server_init(input, self.max)?;
                if init.to_skip > 0 { self.error = Some("too_long_string"); }
                tx.tc_server_init = Some(init);
                self.phase = Skip;
                self.complete = true;
                rest
            }
            Skip => &input[input.len()..],
        };
        Ok((rest, ()))
    }

    pub(super) fn feed(&mut self, dir: usize, bytes: &[u8]) -> usize {
        let base = self.offsets[dir];
        let consumed = self.parse(dir, bytes);
        // A declared PDU may end beyond this delivery. Retain only
        // received bytes and stop extending a long preview once the
        // inspector can deliver it. Never reserve a wire length.
        for frame in &mut self.frames[dir] {
            let start = frame.offset.saturating_sub(base).min(consumed);
            let need = frame.length.saturating_sub(frame.bytes.len());
            let take = need.min(consumed - start);
            if frame.bytes.len() < crate::stream::frame::WINDOW as usize && take > 0 {
                frame.bytes.extend_from_slice(&bytes[start..start + take]);
            }
        }
        self.offsets[dir] = base.saturating_add(consumed);
        consumed
    }

    fn parse(&mut self, dir: usize, bytes: &[u8]) -> usize {
        let mut pos = 0;
        while pos < bytes.len() {
            if self.phase == Skip { return bytes.len() }
            let client = matches!(self.phase, TSClientProtocolVersion | TSSecurityTypeSelection |
                TSVncResponse | TSClientInit);
            if client != (dir == 0) {
                if self.tx.tc_server_protocol_version.is_some() {
                    self.error = Some("confused_state");
                    self.complete = true;
                }
                // A client version before the server banner retires
                // parsing without creating a transaction. The stream
                // frame still includes the delivered bytes.
                self.phase = Skip;
                return bytes.len()
            }
            let data = &bytes[pos..];
            let failure = self.phase == TCFailureReason;
            let server_init = self.phase == TCServerInit;
            match self.consume(data) {
                Ok((rest, ())) => {
                    let len = data.len() - rest.len();
                    self.hook_pending = [true; 2];
                    let offset = self.offsets[dir].saturating_add(pos);
                    pos += len;
                    // FailureReason updates the transaction without
                    // opening a PDU. Other RFB frames use the cumulative
                    // consumption of this parser call, plus any skipped
                    // server name bytes.
                    if !failure {
                        let skip = if server_init {
                            self.tx.tc_server_init.as_ref().map_or(0, |init| init.to_skip as usize)
                        } else { 0 };
                        self.ids[dir] += 1;
                        self.frames[dir].push(Frame { id: self.ids[dir], offset,
                            length: pos.saturating_add(skip), bytes: Vec::new() });
                    }
                }
                Err(nom8::Err::Incomplete(_)) => break,
                Err(_) => {
                    self.error = Some("malformed_message");
                    self.complete = self.tx.tc_server_protocol_version.is_some();
                    self.phase = Skip;
                    return bytes.len()
                }
            }
        }
        pos
    }
}

#[cfg(test)]
mod fixtures;

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_error_state() {
        let mut state = State::new(4096);
        // ServerInit is not a valid first message. The wire parser must
        // reject it before producing a frame or advancing the handshake.
        assert!(matches!(state.consume(fixtures::SERVER_INIT), Err(nom8::Err::Error(_))));
        assert_eq!(state.phase, TCServerProtocolVersion);
        assert_eq!(state.offsets, [0, 0]);
        state.feed(1, fixtures::SERVER_INIT);
        assert_eq!(state.error, Some("malformed_message"));
        assert_eq!(state.phase, Skip);
        assert_eq!(state.ids, [0, 0]);
    }

    #[test]
    fn test_rfb_state_machine() {
        let mut state = State::new(4096);
        for (direction, range, expected) in [
            (1, 0..12, TSClientProtocolVersion),
            (0, 0..12, TCSupportedSecurityTypes),
            (1, 12..14, TSSecurityTypeSelection),
            (0, 14..15, TCVncChallenge),
            (1, 15..31, TSVncResponse),
            (0, 15..31, TCSecurityResult),
            (1, 31..35, TSClientInit),
            (0, 35..36, TCServerInit),
            (1, 36..90, Skip),
        ] {
            let message = &fixtures::HANDSHAKE[range];
            assert_eq!(state.feed(direction, message), message.len());
            assert_eq!(state.phase, expected);
            assert_eq!(state.error, None);
        }
        assert!(state.complete);
        assert_eq!(state.ids, [4, 5]);
        assert_eq!(state.tx.chosen_security_type, Some(2));
        assert_eq!(state.tx.tc_security_result.unwrap().status, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragmented_banner_and_coalesced_failure() {
        let mut state = State::new(4);
        let banner = b"RFB 003.008\n";
        assert_eq!(state.feed(1, &banner[..7]), 0);
        assert_eq!(state.feed(1, banner), 12);
        assert_eq!(state.feed(0, banner), 12);
        let failure = b"\0\0\0\0\x06denied";
        assert_eq!(state.feed(1, failure), failure.len());
        assert_eq!(state.tx.tc_failure_reason.unwrap().reason_string, b"deni");
        assert_eq!(state.error, Some("too_long_string"));
        assert_eq!(state.phase, Skip);
        assert_eq!(state.ids, [1, 2]);
    }

    #[test]
    fn coalesced_client_messages_use_call_offsets() {
        let mut state = State::new(4096);
        let banner = b"RFB 003.008\n";
        assert_eq!(state.feed(1, banner), 12);
        assert_eq!(state.feed(0, banner), 12);
        assert_eq!(state.feed(1, &[1, 1]), 2);
        assert_eq!(state.feed(0, &[1, 1]), 2);
        assert_eq!(state.phase, TCServerInit);
        let frames = &state.frames[0];
        assert_eq!(frames.len(), 3);
        assert_eq!((frames[1].offset, frames[1].length, frames[1].bytes.len()), (12, 1, 1));
        assert_eq!((frames[2].offset, frames[2].length, frames[2].bytes.len()), (13, 2, 1));
        assert!(!frames[2].view().complete);
    }

    #[test]
    fn truncated_name_keeps_wire_range_across_deliveries() {
        let mut state = State::new(4);
        state.phase = TCServerInit;
        let init = &fixtures::HANDSHAKE[36..90];
        let first = 24 + 4;
        assert_eq!(state.feed(1, &init[..first]), first);
        assert_eq!(state.error, Some("too_long_string"));
        assert_eq!(state.phase, Skip);
        let frame = &state.frames[1][0];
        assert_eq!(frame.length, init.len());
        assert_eq!(frame.bytes, init[..first]);
        assert!(!frame.view().complete);
        assert_eq!(state.feed(1, &init[first..]), init.len() - first);
        assert_eq!(state.ids, [0, 1]);
        let frame = &state.frames[1][0];
        assert_eq!(frame.bytes, init);
        assert!(frame.view().complete);
        assert_eq!(state.tx.tc_server_init.unwrap().name.len(), 4);
    }

    #[test]
    fn legacy_server_selection() {
        let mut state = State::new(4096);
        let banner = b"RFB 003.003\n";
        assert_eq!(state.feed(1, banner), 12);
        assert_eq!(state.feed(0, banner), 12);
        assert_eq!(state.phase, TCServerSecurityType);
        assert_eq!(state.feed(1, &1u32.to_be_bytes()), 4);
        assert_eq!(state.phase, TSClientInit);
        assert_eq!(state.feed(0, &[1]), 1);
        assert_eq!(state.phase, TCServerInit);
    }
}
