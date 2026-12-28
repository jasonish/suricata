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
}

impl Hooks {
    pub fn new(rules: Selection<'_>, limit: usize) -> Option<Box<Self>> {
        rules.smb().any(|(_, r)| r.header.smb && r.hook().is_some()).then(|| Self::enabled(limit))
    }

    pub fn enabled(limit: usize) -> Box<Self> {
        Box::new(Self {
            entries: BTreeMap::new(), limit,
            updates: Updates::default(), parsed: None,
        })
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
        for (_, rule) in packet.rules.smb().filter(|(_, r)| r.header.smb && r.hook().is_some()) {
            for &entry in &ready {
                if rule.hook() != Some(0) && !entry.progress[dir] { continue }
                if !rule.matches_smb(packet.flow, reverse, entry.version, &entry.tx, false) ||
                        !rule.scoped_alert(packet.flow, reverse, packet.counts, (entry.tx["id"].as_u64().unwrap() - 1) as usize, &entry.bits) { continue }
                let file = entry.file.as_ref().filter(|f| !entry.file_logged && f.0 == reverse).map(|f| &f.1);
                packet.output.smb(Event { flow: packet.flow, number: packet.number,
                    reverse, tx: &entry.tx, rule: Some(rule), file })?;
            }
        }
        // A read EOF closes the file before SMB CLOSE finishes the
        // transaction. Only the first inspection can still see the file.
        self.entries.retain(|_, e| {
            e.file_logged |= delivery.is_none_or(|d| d.active) && e.file.as_ref().is_some_and(|(read, info)|
                *read == reverse && info["state"] == "CLOSED");
            !e.seen.finished()
        });
        Ok(())
    }
}
