//! Kerberos V5 over UDP and length-prefixed TCP. Each decoded KDC message
//! has its own transaction ID. The last request type links an error to its request.
use crate::{decode::Protocol, driver::{MessagePacket, Replay, Sink, Stats}, flow::Flow,
    rules::{Action, Rule}, uint::{detect_match_uint, detect_parse_uint, detect_parse_uint_enum, DetectUintData}};
use anyhow::{bail, Context, Result};
use der_parser::{asn1_rs::FromDer, ber::Class, der::der_read_element_header};
use kerberos_parser::{krb5::{EncryptionType, ErrorCode, KrbError, MessageType, PrincipalName, Realm}, krb5_parser};
use serde_json::{json, Value};
use std::io;

#[allow(clippy::needless_return)]
#[path = "../rust/src/krb/ticket.rs"]
mod ticket;
use ticket::{test_weak_encryption, DetectKrb5TicketEncryptionData, Krb5MessageType};

const PROBE_MAX: u32 = 16384;
const MAX_PENDING: usize = 256;

fn record_size(data: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(data.get(..4)?.try_into().ok()?))
}

pub fn probe(data: &[u8], tcp: bool) -> bool {
    let bytes = if tcp {
        if record_size(data).is_none_or(|len| len > PROBE_MAX) { return false }
        &data[4..]
    } else { data };
    if bytes.len() <= 10 { return false }
    let Ok((inner, app)) = der_read_element_header(bytes) else { return false };
    if app.class() != Class::Application || app.tag().0 > 30 || inner.first() != Some(&0x30) { return false }
    let Ok((seq, _)) = der_read_element_header(inner) else { return false };
    seq.len() > 5 && seq[2..5] == [2, 1, 5]
}

pub struct Transaction {
    bits: crate::hooks::Bits,
    pub id: u64,
    msg_type: MessageType,
    cname: Option<PrincipalName>,
    sname: Option<PrincipalName>,
    realm: Option<Realm>,
    etype: Option<EncryptionType>,
    ticket_etype: Option<EncryptionType>,
    error: Option<ErrorCode>,
    malformed: bool,
    request: Option<MessageType>,
}

impl Transaction {
    pub fn names(&self, client: bool) -> impl Iterator<Item = &[u8]> {
        let name = if client { &self.cname } else { &self.sname };
        name.iter().flat_map(|p| p.name_string.iter().map(|s| s.as_bytes()))
    }

    pub fn metadata(&self) -> Value {
        let principal = |p: &Option<PrincipalName>| p.as_ref().map_or_else(|| "<empty>".into(), ToString::to_string);
        let mut v = json!({
            "msg_type":format!("{:?}", self.msg_type), "cname":principal(&self.cname), "sname":principal(&self.sname),
            "realm":self.realm.as_ref().map_or("<empty>", |r| r.0.as_str()),
            "encryption":self.etype.map_or_else(|| "<none>".into(), |e| format!("{e:?}")),
            "weak_encryption":self.etype.is_some_and(test_weak_encryption),
        });
        if let Some(code) = self.error {
            v["error_code"] = json!(format!("{code:?}"));
            v["failed_request"] = json!(self.request.map_or_else(|| "UNKNOWN".into(), |t| format!("{t:?}")));
        }
        if let Some(e) = self.ticket_etype {
            v["ticket_encryption"] = json!(format!("{e:?}"));
            v["ticket_weak_encryption"] = json!(test_weak_encryption(e));
        }
        v
    }
}

pub enum Field {
    Message(DetectUintData<u32>),
    Error(DetectUintData<u32>),
    Ticket(Box<DetectKrb5TicketEncryptionData>),
    Weak,
    Malformed,
}

impl Field {
    pub fn parse(key: &str, arg: &str) -> Result<Self> {
        Ok(match key {
            "krb5_msg_type" => Self::Message(detect_parse_uint_enum::<_, Krb5MessageType>(arg).context("invalid Kerberos message type")?),
            "krb5_err_code" => Self::Error(detect_parse_uint(arg).ok().context("invalid Kerberos error code")?.1),
            "krb5.ticket_encryption" => Self::Ticket(Box::new(ticket::detect_parse_encryption(arg).ok().context("invalid Kerberos ticket encryption")?.1)),
            "app-layer-event" if arg == "krb5.malformed_data" => Self::Malformed,
            "app-layer-event" if arg == "krb5.weak_encryption" => Self::Weak,
            _ => bail!("unsupported Kerberos field {key}"),
        })
    }

    pub fn matches(&self, tx: &Transaction) -> bool {
        match self {
            Self::Message(m) => detect_match_uint(m, tx.msg_type.0),
            Self::Error(m) => tx.error.is_some_and(|e| detect_match_uint(m, e.0 as u32)),
            Self::Ticket(m) => tx.ticket_etype.is_some_and(|v| m.matches(v)),
            Self::Malformed => tx.malformed,
            Self::Weak => tx.etype.is_some_and(test_weak_encryption),
        }
    }
}

#[derive(Default)]
pub struct State {
    request: Option<MessageType>,
    pending: [Vec<Transaction>; 2],
    retired: Option<(usize, Box<Transaction>)>,
    next: u64,
    logged: u64,
    closing: bool,
    needed: [usize; 2],
    updated: [bool; 2],
    pending_inspection: [bool; 2],
    stopped: bool,
}

impl State {
    pub(crate) fn unfinished(&self, dir: usize) -> bool { self.pending_inspection[dir] }

    pub(crate) fn guess(&self, id: u64) -> Option<(usize, &Transaction)> {
        crate::packet_tx::message(&self.pending, &self.retired, id, |tx| tx.id)
    }

    pub(crate) fn first_pending(&self) -> u64 {
        self.pending.iter().filter_map(|txs| txs.first().map(|tx| tx.id))
            .min().unwrap_or(self.next)
    }

    fn parse(&mut self, data: &[u8], dir: usize) {
        let Ok((_, hdr)) = der_read_element_header(data) else {
            // The decoder attaches a header error to the most recent
            // transaction still available, without inventing a request.
            if let Some(tx) = self.pending.iter_mut().filter_map(|v| v.last_mut()).max_by_key(|t| t.id) {
                tx.malformed = true;
            }
            self.stopped = true;
            return
        };
        if hdr.class() != Class::Application { self.stopped = true; return }
        let mut tx = Transaction { id: self.next, bits: Default::default(), msg_type: MessageType(hdr.tag().0), cname: None, sname: None,
            realm: None, etype: None, ticket_etype: None, error: None, malformed: false, request: None };
        match tx.msg_type.0 {
            tag @ (10 | 12) => {
                self.request = Some(tx.msg_type);
                let parsed = if tag == 10 { krb5_parser::parse_as_req(data) } else { krb5_parser::parse_tgs_req(data) };
                let Ok((_, req)) = parsed else { return };
                tx.cname = req.req_body.cname;
                tx.sname = req.req_body.sname;
                tx.realm = Some(req.req_body.realm);
            }
            tag @ (11 | 13) => {
                tx.request = self.request.take();
                let parsed = if tag == 11 { krb5_parser::parse_as_rep(data) } else { krb5_parser::parse_tgs_rep(data) };
                let Ok((_, rep)) = parsed else { return };
                tx.cname = Some(rep.cname);
                tx.sname = Some(rep.ticket.sname);
                tx.realm = Some(rep.crealm);
                tx.etype = Some(rep.enc_part.etype);
                tx.ticket_etype = Some(rep.ticket.enc_part.etype);
            }
            14 => { self.request = Some(tx.msg_type); return }
            15 => { self.request = None; return }
            30 => {
                tx.request = self.request.take();
                let Ok((_, e)) = KrbError::from_der(data) else { return };
                tx.cname = e.cname;
                tx.sname = Some(e.sname);
                tx.realm = e.crealm;
                tx.error = Some(e.error_code);
            }
            _ => return,
        }
        if self.pending[dir].len() >= MAX_PENDING { self.stopped = true; return }
        self.next += 1;
        self.pending[dir].push(tx);
    }

    fn feed(&mut self, mut data: &[u8], dir: usize) -> usize {
        let len = data.len();
        if len < self.needed[dir] { return 0 }
        self.needed[dir] = 0;
        self.updated[dir] = true;
        while !self.stopped && !data.is_empty() {
            let Some(size) = record_size(data) else { self.needed[dir] = 4; break };
            let Some(end) = (size as usize).checked_add(4) else { self.stopped = true; break };
            let Some(record) = data.get(4..end) else { self.needed[dir] = end; break };
            self.parse(record, dir);
            data = &data[end..];
        }
        if self.stopped { len } else { len - data.len() }
    }

    // In passive TCP mode an ACK advances the peer's parser. Log those
    // messages now and inspect them on the next packet in their direction.
    fn inspect(&mut self, flow: &mut Flow, delivery: Option<(usize, u64)>, rules: &[Rule],
               counts: &mut Stats, output: &mut impl Sink, guess: bool) -> io::Result<()> {
        let number = delivery.map(|(_, n)| n);
        let old = self.logged;
        self.logged = self.next;
        counts.krb_tx[usize::from(flow.proto == Protocol::Tcp)] += self.next - flow.transactions;
        flow.transactions = self.next;
        for (dir, pending) in self.pending.iter().enumerate() {
            if delivery.is_some_and(|(d, _)| d != dir) { continue }
            let reverse = dir == 1;
            let updated = std::mem::take(&mut self.updated[dir]);
            let stream = if flow.proto == Protocol::Tcp &&
                    (updated || self.closing || number.is_none()) {
                let end = match number {
                    None => Some(crate::frames::End::Timeout),
                    Some(n) if self.closing => Some(crate::frames::End::Ack(n)),
                    _ => None,
                };
                crate::frames::inspect_stream_end(flow, dir, "krb5", end, rules.iter().enumerate())
            } else {
                if let Some(stream) = &mut flow.streams[dir] {
                    stream.slide_frame(flow.progress[1 - dir].last_ack());
                }
                None
            };
            flow.vars.begin_scores();
            let mut alerts = crate::frames::Alerts::new("krb5", reverse);
            for (rank, rule) in rules.iter().enumerate() {
                if let Some(view) = stream.as_ref().filter(|v| v.matched(rank)) {
                    if rule.frame_alert(flow, reverse, counts) { alerts.frame(rule, view.frame()); }
                }
                for tx in pending.iter().rev() {
                    if !rule.matches_krb(flow, tx, reverse) { continue }
                    if rule.scoped_alert(flow, reverse, counts, tx.id as usize, &tx.bits) {
                        alerts.transaction(rule, tx);
                    }
                }
                if flow.action == Some(Action::Pass) { break }
            }
            alerts.emit(flow, number, output, |output, rule, tx|
                output.krb(Event { flow, tx, number, reverse, rule: Some(rule) }))?;
            if let Some(view) = stream { view.log_frame(flow, number, output)?; }
            if number.is_none() && dir == 0 && flow.proto == Protocol::Tcp { output.complete_packet()?; }
        }
        for (dir, pending) in self.pending.iter_mut().enumerate() {
            let reverse = delivery.map_or(dir == 1, |(d, _)| d == 1);
            for tx in pending.iter().filter(|tx| tx.id >= old) {
                if tx.malformed {
                    output.anomaly(flow, number, reverse, "krb5", "malformed_data", tx.id as usize)?;
                }
                if tx.etype.is_some_and(test_weak_encryption) {
                    output.anomaly(flow, number, reverse, "krb5", "weak_encryption", tx.id as usize)?;
                }
                if tx.bits.log_enabled() && flow.log_tx(crate::app_proto::App::Krb, tx.id) {
                    output.krb(Event { flow, tx, number, reverse, rule: None })?;
                }
            }
            if delivery.is_none_or(|(d, _)| d == dir) {
                if guess { self.retired = pending.pop().map(|tx| (dir, Box::new(tx))); }
                pending.clear();
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Event<'a> {
    pub flow: &'a Flow,
    pub number: Option<u64>,
    pub reverse: bool,
    pub tx: &'a Transaction,
    pub rule: Option<&'a Rule>,
}

#[allow(clippy::too_many_arguments)]
pub fn packet(flow: &mut Flow, input: MessagePacket, parse: bool, replay: &Replay,
              mut packets: crate::driver::PacketRules<'_>, counts: &mut Stats, output: &mut impl Sink) -> io::Result<bool> {
    let MessagePacket { packet, reverse, .. } = input;
    let mut blocked = false;
    let tcp = flow.proto == Protocol::Tcp;
    let mut state = flow.krb.take().unwrap_or_else(|| {
        if tcp && replay.inline && parse { flow.detection.defer_counter(crate::app_proto::App::Krb); }
        else if tcp || flow.detection.first_datagram() { counts.krb_flows[usize::from(tcp)] += 1; }
        Box::new(State { stopped: !parse, ..State::default() })
    });
    if parse {
        let dir = usize::from(reverse);
        let stopped = state.stopped;
        if !stopped && tcp {
            flow.streams[dir].get_or_insert_with(|| Box::new(replay.budget.stream()))
                .observe("krb5", replay, packets.selected.rules);
            state.closing = crate::frames::closes(flow, packet);
            if !crate::stream::application(flow, packet, reverse, replay, |side, _, bytes| state.feed(bytes, side)) {
                state.stopped = true;
            }
        } else if !stopped { state.parse(packet.payload, dir); }
        if !stopped && state.stopped {
            counts.krb_errors[usize::from(tcp)] += 1;
            flow.parser_failure(counts, if tcp { "krb5_tcp" } else { "krb5_udp" });
        }
        if !tcp {
            if let Some(tx) = state.pending[dir].last() {
                packets.capture(crate::app_proto::App::Krb, tx.id, || Ok(tx.metadata()))?;
            }
        }
        if let Some((fw, _, _)) = input.firewall.filter(|_| !state.pending[dir].is_empty()) {
            // Keep the parser visible to protocol detection and packet
            // policies while the message hooks borrow the completed PDUs.
            let messages = std::mem::take(&mut state.pending[dir]);
            flow.krb = Some(state);
            for tx in &messages {
                if input.blocked(flow, crate::firewall::Message::Krb(tx), counts, output)? {
                    blocked = true;
                    break
                }
            }
            state = flow.krb.take().unwrap();
            state.pending[dir] = messages;
            if tcp {
                // Packet scope skips transaction inspection altogether.
                // Without rule groups on both sides, the last message
                // advances only the sender's inspection cursor.
                let paired = fw.message_groups(flow, crate::app_proto::App::Krb) == [true; 2];
                state.pending_inspection = std::array::from_fn(|side|
                    flow.firewall.skip_app || side != dir && !paired);
            }
        }
        let rules = if blocked { &[] } else { packets.selected.rules };
        state.inspect(flow, Some((dir, counts.packets)), rules, counts, output, tcp && replay.guess_tx)?;
    }
    flow.krb = Some(state);
    Ok(blocked)
}

pub(crate) fn drain(flow: &mut Flow, dir: usize, counts: &mut Stats) {
    if let Some(state) = flow.krb.as_mut().filter(|s| !s.stopped) {
        if let Some(stream) = &mut flow.streams[dir] {
            stream.feed_record(flow.raw.as_deref(), dir, None, |bytes| state.feed(bytes, dir));
        }
        counts.krb_tx[1] += state.next - flow.transactions;
        flow.transactions = state.next;
    }
}

pub fn finish(flow: &mut Flow, rules: &[Rule], counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
    if let Some(mut state) = flow.krb.take() {
        if flow.proto == Protocol::Tcp && !state.stopped {
            crate::stream::finish_application(flow, |dir, _, bytes| state.feed(bytes, dir));
        }
        state.inspect(flow, None, rules, counts, output, false)?;
        flow.krb = Some(state);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Minimal KDC request with options, realm, expiry, nonce and one etype.
    const REQUEST: &[u8] = b"\x6a\x43\x30\x41\xa1\x03\x02\x01\x05\xa2\x03\x02\x01\x0a\
        \xa4\x35\x30\x33\xa0\x07\x03\x05\x00\x00\x00\x00\x00\xa2\x09\x1b\x07EXAMPLE\
        \xa5\x11\x18\x0f20300101000000Z\xa7\x03\x02\x01\x01\xa8\x05\x30\x03\x02\x01\x12";

    #[test]
    fn datagram_and_split_records() {
        assert!(probe(REQUEST, false));
        assert!(!probe(REQUEST, true));
        let mut udp = State::default();
        udp.parse(REQUEST, 0);
        assert_eq!(udp.next, 1);
        assert_eq!(udp.pending[0][0].metadata()["realm"], "EXAMPLE");
        assert!(Field::parse("krb5_msg_type", "as_req").unwrap().matches(&udp.pending[0][0]));

        let mut record = (REQUEST.len() as u32).to_be_bytes().to_vec();
        record.extend(REQUEST);
        assert!(probe(&record, true));
        let mut tcp = State::default();
        for end in 0..record.len() {
            assert_eq!(tcp.feed(&record[..end], 0), 0);
        }
        assert_eq!(tcp.feed(&record.repeat(2), 0), record.len() * 2);
        assert_eq!(tcp.pending[0][1].id, 1);
        assert_eq!(tcp.pending[0][0].metadata(), udp.pending[0][0].metadata());
    }
}
