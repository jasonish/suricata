//! Transaction attribution for TCP packet signatures. A single live
//! transaction can be named by alerts in either direction. Its budget
//! survives ACKs and resets on a new transaction or a protocol switch.
use crate::{app_proto::App, flow::Flow};

pub(crate) fn log_limit(config: &std::collections::BTreeMap<String, String>) -> u8 {
    config.get("detect.stream-tx-log-limit").and_then(|s| s.parse().ok()).unwrap_or(4)
}

pub(crate) enum Transaction<'a> {
    Http2(&'a crate::http2::Transaction),
    Ssh(&'a crate::ssh::State),
    Smtp(&'a crate::smtp::State),
    Ftp(&'a crate::ftp::Transaction),
    FtpData(&'a crate::ftp::data::Transfer),
    Pgsql(&'a crate::pgsql::PgsqlTransaction),
    Mqtt(&'a crate::mqtt::Transaction),
    Dcerpc(&'a crate::dcerpc::Call),
    DcerpcRetired(&'a crate::dcerpc::Retired),
    Smb(&'a serde_json::Value),
    Ldap(&'a crate::ldap::Transaction),
    Nfs(&'a crate::nfs::Transaction),
    Websocket(&'a crate::websocket::Transaction),
    Krb(&'a crate::krb::Transaction),
    Sip(&'a crate::sip::Message),
    Rdp(&'a crate::rdp::Transaction),
    Rfb(&'a crate::rfb::RFBTransaction),
    Imap(&'a crate::imap::ImapTransaction),
    Pop3(&'a crate::pop3::Transaction),
    Modbus(&'a crate::modbus::Transaction),
    Enip(&'a crate::enip::Transaction),
    Dnp3(&'a crate::dnp3::Transaction),
    Template(&'a str, &'a crate::template::Transaction),
}

impl Transaction<'_> {
    pub(crate) fn id(&self) -> u64 {
        match self {
            Self::Http2(tx) => tx.id as u64,
            Self::Ssh(_) | Self::FtpData(_) => 0,
            Self::Smtp(tx) => tx.id as u64,
            Self::Ftp(tx) => tx.id as u64,
            Self::Pgsql(tx) => tx.tx_id - 1,
            Self::Mqtt(tx) => tx.id,
            Self::Dcerpc(tx) => tx.id,
            Self::DcerpcRetired(tx) => tx.id,
            Self::Smb(tx) => tx["id"].as_u64().unwrap() - 1,
            Self::Ldap(tx) => tx.id as u64,
            Self::Nfs(tx) => tx.id - 1,
            Self::Websocket(tx) => tx.id,
            Self::Krb(tx) => tx.id,
            Self::Sip(tx) => tx.id,
            Self::Rdp(tx) => tx.id - 1,
            Self::Rfb(_) => 0,
            Self::Imap(tx) => tx.tx_id - 1,
            Self::Pop3(tx) => tx.id,
            Self::Modbus(tx) => tx.id - 1,
            Self::Enip(tx) => tx.id,
            Self::Dnp3(tx) => tx.tx_num - 1,
            Self::Template(_, tx) => tx.id,
        }
    }
}

#[derive(Default)]
pub(crate) struct Cursor {
    app: App,
    id: u64,
    used: u16,
    // Each packet sees the inspection ID from before its own
    // transaction pass. An ACK may already have parsed the peer.
    inspected: [u64; 2],
    eligible: bool,
    http2: Option<usize>,
    packet: Option<u64>,
    imap: Option<Box<crate::imap::ImapTransaction>>,
    connect: Option<Box<crate::http::State>>,
}

impl Cursor {
    fn record(&mut self, app: App, id: u64) {
        if self.app != app { *self = Self { app, ..Default::default() }; }
        if self.id != id {
            self.id = id;
            self.used = 0;
        }
        self.used = self.used.saturating_add(1);
    }
}

// A one-sided message is either queued for inspection on the next
// packet in its direction, or already inspected on this packet.
// Retain only the last message released by this inspection pass.
pub(crate) fn message<'a, T>(pending: &'a [Vec<T>; 2], retired: &'a Option<(usize, Box<T>)>,
                             id: u64, key: impl Fn(&T) -> u64) -> Option<(usize, &'a T)> {
    if let Some((dir, tx)) = retired {
        if key(tx) == id { return Some((*dir, tx)) }
    }
    pending.iter().enumerate().find_map(|(dir, txs)|
        txs.iter().rev().find(|tx| key(tx) == id).map(|tx| (dir, tx)))
}

impl Flow {
    fn message(&self, app: App, id: u64) -> Option<(usize, Transaction<'_>)> {
        match app {
            App::Dnp3 => self.dnp3.as_ref()?.guess(id).map(|tx| (usize::from(!tx.is_request), Transaction::Dnp3(tx))),
            App::Krb => self.krb.as_ref()?.guess(id).map(|(d, tx)| (d, Transaction::Krb(tx))),
            App::Sip => self.sip.as_ref()?.guess(id).map(|(d, tx)| (d, Transaction::Sip(tx))),
            App::Rdp => self.rdp.as_ref()?.guess(id).map(|(d, tx)| (d, Transaction::Rdp(tx))),
            App::Websocket => self.websocket.as_ref()?.guess(id).map(|(d, tx)| (d, Transaction::Websocket(tx))),
            _ => None,
        }
    }

    fn prepare_message(&mut self, app: App, dir: usize, first: u64) {
        let start = self.packet_guess.as_ref().filter(|c| c.app == app)
            .map_or(0, |c| c.inspected[dir]);
        let count = self.transactions;
        // A new message from the peer can be delivered on
        // the ACK inspecting the previous message.
        let only = count == start + 1 || count == start + 2 &&
            self.message(app, start + 1).is_some_and(|(origin, _)| origin != dir);
        let cursor = self.packet_guess.get_or_insert_with(Default::default);
        if cursor.app != app { **cursor = Cursor { app, ..Default::default() }; }
        cursor.packet = only.then_some(start);
        cursor.inspected[dir] = self.dnp3.as_ref().map_or(count, |state| state.inspected());
        cursor.inspected[1 - dir] = cursor.inspected[1 - dir].max(first);
    }

    pub(crate) fn switch_imap(&mut self, tx: crate::imap::ImapTransaction) {
        let cursor = self.packet_guess.get_or_insert_with(Default::default);
        if cursor.app != App::Imap { **cursor = Cursor { app: App::Imap, ..Default::default() }; }
        cursor.imap = Some(Box::new(tx));
    }

    pub(crate) fn switch_connect(&mut self, http: Box<crate::http::State>) {
        let cursor = self.packet_guess.get_or_insert_with(Default::default);
        **cursor = Cursor { app: App::Http, connect: Some(http), ..Default::default() };
    }

    pub(crate) fn connect_guess(&self) -> Option<&crate::http::State> {
        self.packet_guess.as_ref()?.connect.as_deref()
    }

    pub(crate) fn http_guess(&self) -> Option<&crate::http::State> {
        self.http.as_deref().filter(|s| s.detected()).or_else(|| self.connect_guess())
            .or_else(|| self.websocket.as_ref()?.previous.as_deref())
    }

    pub(crate) fn prepare_flush_guess(&mut self, dir: usize) {
        if let Some(http) = self.http.as_mut().or_else(|| self.packet_guess.as_mut().and_then(|c| c.connect.as_mut())) {
            http.prepare_connect_guess(dir);
        }
        if let Some(http) = self.websocket.as_mut().and_then(|ws| ws.previous.as_mut()) {
            http.prepare_upgrade_guess(dir);
        }
        if let Some(cursor) = &mut self.packet_guess {
            if let Some(tx) = &cursor.imap {
                let start = cursor.inspected[dir];
                cursor.packet = (start + 1 == tx.tx_id).then_some(start);
                cursor.inspected[dir] = tx.tx_id;
            }
        }
    }

    pub(crate) fn finish_flush_guess(&mut self) {
        if let Some(cursor) = &mut self.packet_guess { cursor.imap = None; }
    }

    fn candidate(&self) -> Option<Transaction<'_>> {
        if self.protocol_switching {
            if let Some(cursor) = &self.packet_guess {
                if let Some(tx) = &cursor.imap {
                    return cursor.packet.map(|_| Transaction::Imap(tx))
                }
            }
        }
        if self.proto != crate::decode::Protocol::Tcp && !matches!(self.detection.current(), App::Nfs | App::Enip | App::Dcerpc) ||
                self.pending_starttls().is_some() {
            return None
        }
        Some(match self.detection.current() {
            App::Http2 | App::Doh2 => {
                let id = self.packet_guess.as_ref()?.http2?;
                Transaction::Http2(self.http2.as_ref()?.transactions.get(&id)?)
            }
            App::Ssh => Transaction::Ssh(self.ssh.as_deref()?),
            App::Smtp if self.transactions > 0 => Transaction::Smtp(self.smtp.as_deref()?),
            App::FtpData => Transaction::FtpData(self.transfer.as_ref().filter(|tx| tx.size > 0)?),
            App::Ftp => {
                let pending = &self.ftp.as_ref()?.pending;
                if pending.len() != 1 { return None }
                Transaction::Ftp(pending.front()?)
            }
            App::Pgsql => Transaction::Pgsql(self.pgsql.as_ref()?.guess()?),
            App::Mqtt => Transaction::Mqtt(self.mqtt.as_ref()?.guess()?),
            App::Dcerpc => self.dcerpc.as_ref()?.guess()?,
            App::Smb => Transaction::Smb(self.smb.as_ref()?.guess()?),
            App::Imap => Transaction::Imap(self.imap.as_ref()?.guess(self.packet_guess.as_ref()?.packet?)?),
            App::Pop3 => Transaction::Pop3(self.pop3.as_ref()?.guess(self.packet_guess.as_ref()?.packet?)?),
            App::Modbus => Transaction::Modbus(self.modbus.as_ref()?.guess(self.packet_guess.as_ref()?.packet?)?),
            App::Enip => Transaction::Enip(self.enip.as_ref()?.guess(self.packet_guess.as_ref()?.packet?)?),
            App::Template | App::Plugin(_) => {
                let state = self.template.as_ref()?;
                Transaction::Template(state.name(), state.guess(self.packet_guess.as_ref()?.packet?)?)
            }
            App::Nfs => Transaction::Nfs(self.nfs.as_ref()?.guess(self.packet_guess.as_ref()?.packet?)?),
            app @ (App::Websocket | App::Krb | App::Sip | App::Rdp | App::Dnp3) =>
                self.message(app, self.packet_guess.as_ref()?.packet?)?.1,
            App::Rfb if self.transactions > 0 => Transaction::Rfb(self.rfb.as_ref()?.guess()),
            App::Ldap => Transaction::Ldap(self.ldap.as_ref()?.guess()?),
            _ => return None,
        })
    }

    fn directional_guess(app: App) -> bool {
        matches!(app, App::Dcerpc | App::Smb | App::Ftp | App::FtpData | App::Pgsql | App::Smtp | App::Rfb)
    }

    pub(crate) fn prepare_packet_guess(&mut self, dir: usize, eof: bool, can_start: bool) {
        if let Some(cursor) = self.packet_guess.as_mut().filter(|c| c.connect.is_some()) {
            if self.session.change_at.is_none() || self.detection.current() != App::Http {
                cursor.connect = None;
            } else if let Some(http) = cursor.connect.as_mut() {
                http.prepare_connect_guess(dir);
                return
            }
        }
        if let Some(state) = &mut self.http {
            state.prepare_packet_guess(dir);
        }
        if let Some(http) = self.websocket.as_mut().and_then(|ws| ws.previous.as_mut()) {
            http.prepare_upgrade_guess(dir);
        }
        let app = self.detection.current();
        let first = match app {
            App::Websocket => self.websocket.as_ref().map(|s| s.first_pending()),
            App::Dnp3 => self.dnp3.as_ref().map(|s| s.first_pending()),
            App::Krb => self.krb.as_ref().map(|s| s.first_pending()),
            App::Sip => self.sip.as_ref().map(|s| s.first_pending(self.transactions)),
            App::Rdp => self.rdp.as_ref().map(|s| s.first_pending(dir, self.transactions)),
            _ => None,
        };
        if let Some(first) = first {
            self.prepare_message(app, dir, first);
            return
        }
        if matches!(app, App::Http2 | App::Doh2) {
            if let Some(state) = &self.http2 {
                let cursor = self.packet_guess.get_or_insert_with(Default::default);
                if cursor.app != app { **cursor = Cursor { app, ..Default::default() }; }
                cursor.http2 = None;
                if state.packet_version() != Some(2) { return }
                let start = cursor.inspected[dir] as usize;
                let count = self.transactions as usize;
                // A connection-level frame is a one-way transaction.
                // The other side can still name the preceding stream.
                if count == start + 1 || count == start + 2 &&
                        state.transactions.get(&(start + 1)).is_some_and(|tx|
                            tx.stream == 0 && tx.origin != dir) {
                    cursor.http2 = Some(start);
                }
                // An inline ACK can skip a connection frame owned by
                // the peer. It cannot start inspecting its own frames.
                cursor.inspected[dir] = state.transactions.range(start..).find_map(|(_, tx)| {
                    let ready = can_start || tx.stream == 0 && tx.origin != dir;
                    (!ready || !tx.complete()).then_some(tx.id as u64)
                }).unwrap_or(self.transactions);
            }
            return
        }
        let count = self.transactions;
        if count == 0 { return }
        let next = match app {
            App::Pop3 => self.pop3.as_ref().map(|state| state.inspected(dir)),
            App::Imap => self.imap.as_ref().map(|state| state.inspected(dir)),
            App::Nfs => self.nfs.as_ref().map(|state| (state.inspected(dir), state.active)),
            App::Modbus => self.modbus.as_ref().map(|state| (state.inspected(count), state.active)),
            App::Enip => self.enip.as_ref().map(|state| (state.inspected(dir), true)),
            App::Template | App::Plugin(_) => self.template.as_ref().map(|state| (state.inspected(), state.active)),
            _ => None,
        };
        if let Some((next, active)) = next {
            let cursor = self.packet_guess.get_or_insert_with(Default::default);
            if cursor.app != app { **cursor = Cursor { app, ..Default::default() }; }
            let mut start = cursor.inspected[dir];
            if let Some(state) = &self.imap { start = start.max(state.first_pending()); }
            let only = self.proto == crate::decode::Protocol::Udp || start + 1 == count ||
                start + 2 == count && self.imap.as_ref().is_some_and(|state| state.skipped(start + 1, dir));
            cursor.packet = (only && start < count).then_some(start);
            // A pure ACK without an application update can name
            // the previous transaction but cannot retire it.
            if active || eof { cursor.inspected[dir] = next; }
            return
        }
        if !Self::directional_guess(app) { return }
        let candidate = self.candidate();
        let reply_only = matches!(candidate, Some(Transaction::Ftp(tx)) if tx.command.is_none());
        let complete = match candidate {
            Some(Transaction::Rfb(_)) => self.rfb.as_ref().is_some_and(|s| s.complete()),
            Some(Transaction::Smtp(state)) => state.progress[dir] == 2,
            Some(Transaction::Ftp(tx)) => tx.finished || dir == 0,
            Some(Transaction::Pgsql(tx)) => tx.complete(dir),
            _ if app == App::FtpData => self.transfer.as_ref().is_none_or(|tx|
                tx.closed || tx.reverse != (dir == 1)),
            Some(Transaction::Smb(tx)) => tx[if dir == 0 { "request_done" } else { "response_done" }] == true,
            Some(Transaction::Dcerpc(tx)) => tx.complete[dir],
            Some(Transaction::DcerpcRetired(tx)) => tx.complete[dir],
            _ => true,
        };
        let cursor = self.packet_guess.get_or_insert_with(Default::default);
        if cursor.app != app { **cursor = Cursor { app, ..Default::default() }; }
        cursor.eligible = cursor.inspected[dir] + 1 == count;
        cursor.inspected[dir] = count - u64::from(!complete);
        if reply_only && dir == 1 && complete { cursor.inspected[0] = count; }
    }

    pub(crate) fn inspected_transaction(&self, app: App, count: u64) -> bool {
        self.packet_guess.as_ref().is_some_and(|cursor| cursor.app == app &&
            cursor.inspected.iter().all(|&next| next >= count))
    }

    pub(crate) fn record_packet_guess(&mut self) {
        if self.protocol_switching {
            if let Some(http) = self.http.as_mut() {
                http.record_guess(None);
                return
            }
        }
        if let Some(http) = self.packet_guess.as_mut().and_then(|c| c.connect.as_mut()) {
            http.record_guess(None);
            return
        }
        if let Some(http) = self.websocket.as_mut().and_then(|ws| ws.previous.as_mut()) {
            http.record_guess(None);
            return
        }
        if let Some(id) = self.candidate().map(|tx| tx.id()) {
            if self.packet_guess.as_ref().is_some_and(|cursor| cursor.app == self.detection.current() &&
                    Self::directional_guess(cursor.app) && !cursor.eligible) { return }
            self.packet_guess.get_or_insert_with(Default::default).record(self.detection.current(), id);
        }
    }

    pub(crate) fn packet_drop_tx(&self) -> Option<crate::driver::DropTransaction> {
        if let Some(http) = self.http.as_ref().filter(|s| s.detected()) {
            return http.packet_drop_tx()
        }
        if let Some(tls) = self.tls.as_ref().filter(|s| s.packet_alerts > 0) {
            return Some(crate::driver::DropTransaction::Packet { id: 0, ordinal: tls.packet_alerts })
        }
        let tx = self.guessed(u8::MAX)?;
        Some(crate::driver::DropTransaction::Packet {
            id: tx.id(), ordinal: self.packet_guess.as_ref()?.used,
        })
    }

    pub(crate) fn guessed(&self, limit: u8) -> Option<Transaction<'_>> {
        let cursor = self.packet_guess.as_ref()?;
        if cursor.app != self.detection.current() || !(1..=u16::from(limit)).contains(&cursor.used) ||
                Self::directional_guess(cursor.app) && !cursor.eligible {
            return None
        }
        self.candidate().filter(|tx| tx.id() == cursor.id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeout_packet_does_not_carry_a_reset() {
        let mut flow = crate::legacy::tcp_flow(443);
        flow.tcp_state = "close_wait";
        flow.flags[0] = 0x15;
        let packet = flow.endpoint_packet(false);
        assert!(!flow.rejected_reset(&packet));
        assert!(!flow.invalid_reset(&packet, false));
    }

    #[test]
    fn packet_alert_limit_follows_the_transaction() {
        let mut cursor = Cursor::default();
        for _ in 0..300 { cursor.record(App::Smtp, 0); }
        assert_eq!(cursor.used, 300);
        cursor.record(App::Smtp, 1);
        assert_eq!(cursor.used, 1);
        cursor.record(App::Smtp, 1);
        cursor.record(App::Tls, 1);
        assert_eq!(cursor.used, 1);
    }
}
