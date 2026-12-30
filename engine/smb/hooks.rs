//! Packet-direction inspection for the transaction hooks. A passive
//! ACK can both finish one transaction and start the next one. Keep the
//! latest metadata until both directions have inspected completion.
use super::{files::Inspection, Event, Selection, Sink};
use crate::hooks::{Transaction, Updates};
use serde_json::Value;
use std::{collections::BTreeMap, io};

struct Entry {
    version: u8,
    tx: Value,
    file: Option<(bool, Value)>,
    file_logged: bool,
    progress: [bool; 2],
    seen: Transaction,
    policy: crate::firewall::MessageStatus,
    bits: crate::hooks::Bits,
}

pub(super) struct Hooks {
    entries: BTreeMap<u64, Entry>,
    limit: usize,
    updates: Updates,
    pub parsed: Option<usize>,
    // A completed reply may precede this packet's transaction hooks.
    // Keep its log record until inspection when a rule can change it.
    deferred: Option<Vec<(Value, bool)>>,
}

impl Hooks {
    pub fn new(rules: Selection<'_>, limit: usize) -> Option<Box<Self>> {
        let config = rules.smb().any(|(_, r)| r.header.smb &&
            (r.disables_tx_log() || r.smb_metadata() && r.scores_metadata()));
        if !config && !rules.smb().any(|(_, r)| r.header.smb && (r.hook().is_some() || r.smb_metadata())) { return None }
        let mut hooks = Self::enabled(limit);
        hooks.deferred = config.then(Vec::new);
        Some(hooks)
    }

    pub fn enabled(limit: usize) -> Box<Self> {
        Box::new(Self {
            entries: BTreeMap::new(), limit,
            updates: Updates::default(), parsed: None, deferred: None,
        })
    }

    pub fn defer(&mut self, tx: &Value, reverse: bool) -> bool {
        let Some(queue) = &mut self.deferred else { return false };
        queue.push((tx.clone(), reverse));
        true
    }

    pub fn log_enabled(&self, tx: &Value) -> bool {
        tx["id"].as_u64().and_then(|id| self.entries.get(&id)).is_none_or(|e| e.bits.log_enabled())
    }

    pub fn retire(&mut self) {
        if self.deferred.is_some() { self.entries.retain(|_, e| !e.seen.finished()); }
    }

    pub fn update(&mut self, version: u8, tx: &Value, file: Option<(bool, Value)>) {
        let Some(id) = tx["id"].as_u64() else { return };
        if self.entries.len() >= self.limit && !self.entries.contains_key(&id) {
            self.entries.pop_first();
        }
        let prior = self.entries.remove(&id);
        let (file_logged, mut seen, bits, policy) = prior.map(|e| (e.file_logged, e.seen, e.bits, e.policy)).unwrap_or_default();
        seen.update();
        let response = tx["response_done"] == true;
        let request = if file.is_some() {
            response || tx["status"] == "STATUS_END_OF_FILE"
        } else { tx["request_done"] == true };
        self.entries.insert(id, Entry { version, bits, policy, tx: tx.clone(), file, file_logged, progress: [request, response], seen });
    }

    pub fn messages<'a>(&'a self, state: &'a super::State, reverse: bool)
            -> impl Iterator<Item = crate::firewall::Message<'a>> {
        let dir = usize::from(reverse);
        // Preview the same inspection window without consuming the
        // detection cursor. The normal pass also handles file cleanup.
        let mut updates = self.updates;
        let delivery = updates.packet(dir, self.parsed);
        self.entries.iter().filter_map(move |(&id, entry)| {
            let mut seen = entry.seen;
            let complete = entry.progress[dir];
            if !seen.visit(dir, complete, Some(delivery)) { return None }
            let info = entry.file.as_ref().filter(|f| !entry.file_logged && f.0 == reverse).map(|f| &f.1);
            Some(crate::firewall::Message::Smb(super::PolicyTransaction {
                id: id - 1, tx: &entry.tx, version: entry.version, policy: &entry.policy, complete,
                event: state.history.current(id), info, file: info.and_then(|_| state.files.view(id)),
                call: entry.tx.get("dcerpc").and_then(|_| state.pipes.call(id)),
            }))
        })
    }

    pub fn inspect(&mut self, packet: &mut Inspection<'_, impl Sink>) -> io::Result<()> {
        let reverse = packet.reverse;
        let dir = usize::from(reverse);
        let delivery = packet.number.map(|_| self.updates.packet(dir, self.parsed.take()));
        let mut ready = Vec::new();
        for entry in self.entries.values_mut().rev() {
            if entry.seen.visit(dir, entry.progress[dir], delivery) { ready.push(&*entry); }
        }
        // A later rule can contribute an entropy score to the same
        // transaction. Publish its alerts only after all predicates ran.
        let mut alerts = Vec::new();
        for (_, rule) in packet.rules.smb().filter(|(_, r)| r.header.smb && (r.hook().is_some() || r.smb_metadata())) {
            for &entry in &ready {
                if rule.hook() != Some(0) && !entry.progress[dir] { continue }
                if !rule.matches_smb(packet.flow, reverse, entry.version, &entry.tx, rule.smb_metadata()) ||
                        !rule.scoped_alert(packet.flow, reverse, packet.counts, (entry.tx["id"].as_u64().unwrap() - 1) as usize, &entry.bits) { continue }
                let file = entry.file.as_ref().filter(|f| !entry.file_logged && f.0 == reverse).map(|f| &f.1);
                alerts.push((rule, &entry.tx, file));
            }
        }
        for (rule, tx, file) in alerts {
            packet.output.smb(Event { flow: packet.flow, number: packet.number,
                reverse, tx, rule: Some(rule), file })?;
        }
        if let Some(mut queue) = self.deferred.take() {
            for (tx, reverse) in queue.drain(..) {
                if self.log_enabled(&tx) && packet.flow.log_smb(&tx) {
                    packet.output.smb(Event { flow: packet.flow, number: packet.number, reverse,
                        tx: &tx, rule: None, file: None })?;
                }
            }
            self.deferred = Some(queue);
        }
        // A read EOF closes the file before SMB CLOSE finishes the
        // transaction. Only the first inspection can still see the file.
        self.entries.retain(|_, e| {
            e.file_logged |= delivery.is_none_or(|d| d.active) && e.file.as_ref().is_some_and(|(read, info)|
                *read == reverse && info["state"] == "CLOSED");
            // A completed pipe can still be waiting for the packet
            // logger. Keep its policy until those replies are drained.
            !e.seen.finished() || !e.bits.log_enabled()
        });
        Ok(())
    }
}
