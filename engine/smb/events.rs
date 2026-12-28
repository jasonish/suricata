//! Transaction events can be reported together or on later updates.
//! Keep the rule conditions separate from the ordered anomaly records.
use serde_json::Value;
use std::collections::BTreeMap;

const NAMES: &[&str] = &[
    "internal_error", "malformed_data", "record_overflow", "malformed_ntlmssp_request",
    "malformed_ntlmssp_response", "duplicate_negotiate", "negotiate_malformed_dialects",
    "file_overlap", "request_to_client", "response_to_server", "negotiate_max_read_size_too_large",
    "negotiate_max_write_size_too_large", "read_request_too_large", "read_response_too_large",
    "read_queue_size_exceeded", "read_queue_cnt_exceeded", "write_request_too_large",
    "write_queue_size_exceeded", "write_queue_cnt_exceeded", "unusual_ntlmssp_order",
    "too_many_transactions", "truncated_file_data",
];
const _: () = assert!(NAMES.len() <= u32::BITS as usize);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Set(u32);

impl Set {
    pub(crate) fn insert(&mut self, name: &str) -> Option<()> {
        self.0 |= 1 << NAMES.iter().position(|&event| event == name)?;
        Some(())
    }

    pub(crate) fn matches(self, update: Update) -> bool {
        self.0 & update.all.0 == self.0 && self.0 & update.current.0 != 0
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Update {
    all: Set,
    current: Set,
}

#[derive(Default)]
pub(super) struct History {
    entries: BTreeMap<u64, Entry>,
    through: [u64; 2],
}

#[derive(Default)]
struct Entry {
    all: Set,
    live: bool,
    waiting: Option<Box<Waiting>>,
}

// A state event is added to the newest live transaction without
// advancing its parser progress. A transaction event updates both
// directions. A file can carry metadata only in its own direction.
pub(super) enum Origin {
    State,
    Transaction,
    ReadEof { request_pending: bool },
    File { read: bool, info: Value, active: [bool; 2] },
}

struct Waiting {
    tx: Value,
    version: u8,
    active: [bool; 2],
    seen: [Set; 2],
    origin: Origin,
}

pub(super) struct Pending {
    pub version: u8,
    pub tx: Value,
    pub update: Update,
    pub file: Option<Value>,
}

impl History {
    pub fn current(&self, id: u64) -> Option<Update> {
        self.entries.get(&id).map(|entry| Update { all: entry.all, current: entry.all })
    }

    pub fn report(&mut self, tx: &Value, names: &[&str]) -> Update {
        let mut current = Set::default();
        for name in names {
            current.insert(name).expect("registered SMB event");
        }
        let id = tx["id"].as_u64().expect("SMB transaction ID");
        let entry = self.entries.entry(id).or_default();
        entry.all.0 |= current.0;
        Update { all: entry.all, current }
    }

    pub fn schedule(&mut self, version: u8, tx: &Value, origin: Origin) {
        let id = tx["id"].as_u64().unwrap();
        let active = match origin {
            Origin::State => [id > self.through[0], id > self.through[1] || tx["response_done"] == true],
            Origin::Transaction => [id > self.through[0], true],
            Origin::ReadEof { request_pending } => [request_pending, false],
            Origin::File { active, .. } => active,
        };
        let entry = self.entries.get_mut(&id).expect("recorded SMB event");
        if let Some(pending) = &mut entry.waiting {
            for (current, ready) in pending.active.iter_mut().zip(active) { *current |= ready; }
            pending.tx.clone_from(tx);
            pending.origin = origin;
        } else {
            entry.waiting = Some(Box::new(Waiting {
                version, tx: tx.clone(), active, seen: Default::default(), origin,
            }));
        }
    }

    pub fn response(&mut self, tx: &Value) {
        if self.entries.is_empty() { return }
        let id = tx["id"].as_u64().unwrap();
        if let Some(pending) = self.entries.get_mut(&id).and_then(|entry| entry.waiting.as_mut()) {
            pending.active[1] = true;
            if let Origin::File { info, .. } = &mut pending.origin {
                // A READ can finish at EOF before CLOSE. That final
                // request inspection is not reopened by the response.
                if pending.tx["status"] != "STATUS_END_OF_FILE" { pending.active[0] = true; }
                info["state"] = Value::from("CLOSED");
            }
            pending.tx.clone_from(tx);
        }
    }

    pub fn pending(&self, side: usize) -> bool {
        self.entries.values().any(|e| e.waiting.as_ref().is_some_and(|p| p.active[side]))
    }

    pub fn collect(&mut self, side: usize, total: u64, eof: bool) -> Vec<Pending> {
        self.through[side] = total;
        let mut deliver = Vec::new();
        for entry in self.entries.values_mut() {
            let Some(pending) = &mut entry.waiting else { continue };
            if !(pending.active[side] || eof && side == 1) { continue }
            pending.active[side] = false;
            let current = Set(entry.all.0 & !pending.seen[side].0);
            if current.0 == 0 { continue }
            pending.seen[side] = entry.all;
            let file = match &pending.origin {
                Origin::File { read, info, .. } if usize::from(*read) == side => Some(info.clone()),
                _ => None,
            };
            deliver.push(Pending { version: pending.version, tx: pending.tx.clone(), file,
                update: Update { all: entry.all, current } });
        }
        deliver
    }

    pub fn retain<'a>(&mut self, live: impl Iterator<Item = &'a Value>) {
        if self.entries.is_empty() { return }
        for id in live.filter_map(|tx| tx["id"].as_u64()) {
            if let Some(entry) = self.entries.get_mut(&id) { entry.live = true; }
        }
        // Response inspection can trail completion by one delivery.
        self.entries.retain(|_, entry| std::mem::take(&mut entry.live) ||
            entry.waiting.as_ref().is_some_and(|p| p.active.contains(&true)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn state_event_waits_for_a_response_update() {
        let mut history = History::default();
        let mut tx = json!({"id":3, "response_done":false});
        for dir in [0, 1] { assert!(history.collect(dir, 4, false).is_empty()); }
        history.report(&tx, &["read_response_too_large"]);
        history.schedule(2, &tx, Origin::State);
        for dir in [0, 1] { assert!(history.collect(dir, 4, false).is_empty()); }
        tx["response_done"] = json!(true);
        history.response(&tx);
        assert!(!history.pending(0));
        assert!(history.pending(1));
        // Transaction cleanup can precede delivery of the peer packet.
        history.retain(std::iter::empty());
        let response = history.collect(1, 4, false);
        assert_eq!(response.len(), 1);
        assert_eq!(response[0].tx, tx);
        assert!(history.collect(1, 4, true).is_empty());
        history.retain(std::iter::empty());
        assert!(history.entries.is_empty());
    }

    #[test]
    fn file_metadata_follows_the_transfer_direction() {
        let mut history = History::default();
        let mut tx = json!({"id":5, "response_done":false});
        history.report(&tx, &["write_request_too_large"]);
        history.schedule(2, &tx, Origin::File {
            read: true, info: json!({"size":8, "state":"UNKNOWN"}), active: [true, false],
        });
        let requests = history.collect(0, 5, false);
        assert_eq!(requests.len(), 1);
        assert!(requests[0].file.is_none());
        tx["response_done"] = json!(true);
        history.response(&tx);
        assert!(history.collect(0, 5, false).is_empty());
        let replies = history.collect(1, 5, false);
        assert_eq!(replies.len(), 1);
        assert_eq!(replies[0].file, Some(json!({"size":8, "state":"CLOSED"})));
    }

    #[test]
    fn all_events_must_belong_to_the_same_transaction() {
        let mut rule = Set::default();
        rule.insert("file_overlap").unwrap();
        rule.insert("truncated_file_data").unwrap();
        rule.insert("file_overlap").unwrap();
        assert!(rule.insert("unregistered").is_none());
        let mut history = History::default();
        let a = json!({"id":1});
        let b = json!({"id":2});
        assert!(!rule.matches(history.report(&a, &["file_overlap"])));
        assert!(!rule.matches(history.report(&b, &["truncated_file_data"])));
        assert!(rule.matches(history.report(&a, &["truncated_file_data"])));
        assert!(!rule.matches(history.report(&a, &["malformed_data"])));
        history.retain([&b].into_iter());
        assert!(!rule.matches(history.report(&a, &["file_overlap"])));
        assert!(rule.matches(history.report(&b, &["file_overlap"])));
    }
}
