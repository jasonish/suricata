//! Packet tags are scoped to a session or to either endpoint of a packet.
use anyhow::{bail, ensure, Result};
use std::{collections::BTreeMap, net::IpAddr};
use std::sync::{Arc, Mutex, atomic::{AtomicBool, Ordering}};
use crate::{flow::Flow, rules::Rule};

#[derive(Clone, Copy)]
enum Metric { Packets, Bytes, Seconds }

#[derive(Clone, Copy)]
pub struct Tag {
    source: Option<bool>,
    count: u32,
    metric: Metric,
}

impl Tag {
    pub fn parse(input: &str) -> Result<Self> {
        let mut parts = input.split(',').map(str::trim);
        let host = match parts.next() {
            Some("host") => true,
            Some("session") => false,
            _ => bail!("expected host or session tag"),
        };
        let mut count = 256;
        let mut metric = Metric::Packets;
        if let Some(n) = parts.next() {
            ensure!(n.bytes().all(|b| b.is_ascii_digit()), "invalid tag count");
            count = n.parse()?;
            metric = match parts.next() {
                Some("packets") => { count = count.min(256); Metric::Packets }
                Some("seconds") => Metric::Seconds,
                Some("bytes") => Metric::Bytes,
                _ => bail!("invalid tag metric"),
            };
        }
        let source = match parts.next() {
            Some("src") => true,
            Some("dst") | None => false,
            _ => bail!("invalid tag direction"),
        };
        ensure!(parts.next().is_none(), "unexpected tag argument");
        Ok(Self { source: host.then_some(source), count, metric })
    }
}

#[derive(Ord, PartialOrd, PartialEq, Eq, Clone, Copy)]
enum Scope { Session(u64), Host(IpAddr) }

struct Entry {
    id: (u32, u32),
    tag: Tag,
    start: i64,
    last: i64,
    used: u64,
    refreshes: u8,
    first: bool,
}

impl Entry {
    fn advance(&mut self, now: i64, bytes: usize) -> bool {
        self.last = now;
        self.used = match self.tag.metric {
            Metric::Packets => self.used.saturating_add(1),
            Metric::Bytes => self.used.saturating_add(bytes as u64),
            Metric::Seconds => now.saturating_sub(self.start).max(0) as u64,
        };
        self.used <= u64::from(self.tag.count)
    }
}

#[derive(Default)]
pub(crate) struct Shared {
    populated: AtomicBool,
    entries: Mutex<Entries>,
}

#[derive(Default)]
struct Entries {
    active: BTreeMap<(Option<u32>, Scope), Vec<Entry>>,
    sweep: i64,
}

struct Pending {
    tag: Tag,
    key: (Option<u32>, Scope),
    id: (u32, u32),
}

#[derive(Default)]
pub struct Table {
    shared: Arc<Shared>,
    pending: Vec<Pending>,
}

impl Table {
    pub(crate) fn new(shared: Arc<Shared>) -> Self { Self { shared, pending: Vec::new() } }

    // A host tag is visible to other workers only once its triggering
    // packet has been charged. Collect directives locally until the end
    // of packet inspection, outside any logger or rule callback.
    pub fn install(&mut self, rule: &Rule, flow: &Flow, packet: &crate::decode::Packet) {
        let id = (rule.gid, rule.sid);
        for &tag in &rule.tags {
            let key = match tag.source {
                None => Scope::Session(flow.id),
                Some(src) => Scope::Host(if src { packet.src } else { packet.dst }),
            };
            self.pending.push(Pending { tag, key: (flow.context.tenant_id, key), id });
        }
    }

    pub fn check(&mut self, flow: &Flow, packet: &crate::decode::Packet, bytes: usize) -> bool {
        if self.pending.is_empty() && !self.shared.populated.load(Ordering::Acquire) { return false }
        let mut entries = self.shared.entries.lock().unwrap();
        entries.install(self.pending.drain(..), flow.end.timestamp());
        let emit = entries.check(flow, packet, bytes);
        self.shared.populated.store(!entries.active.is_empty(), Ordering::Release);
        emit
    }
}

impl Entries {
    fn install(&mut self, pending: impl Iterator<Item = Pending>, now: i64) {
        for Pending { tag, key, id } in pending {
            if self.active.len() >= 65536 && !self.active.contains_key(&key) { continue }
            let entries = self.active.entry(key).or_default();
            if let Some(entry) = entries.iter_mut().find(|e| e.id == id) {
                entry.refreshes = entry.refreshes.saturating_add(1);
                if entry.refreshes < 10 {
                    entry.start = now;
                    entry.used = 0;
                }
            } else if entries.len() < 50 {
                entries.push(Entry { id, tag, start: now, last: now, used: 0, refreshes: 0, first: true });
            }
        }
    }

    fn check(&mut self, flow: &Flow, packet: &crate::decode::Packet, bytes: usize) -> bool {
        if self.active.is_empty() { return false }
        let now = flow.end.timestamp();
        if now >= self.sweep {
            self.active.retain(|_, entries| {
                entries.retain(|e| now.saturating_sub(e.last) <= 600);
                !entries.is_empty()
            });
            self.sweep = now.saturating_add(60);
        }
        let mut emit = false;
        let keys = [Scope::Session(flow.id), Scope::Host(packet.src), Scope::Host(packet.dst)];
        for key in &keys[..if packet.src == packet.dst { 2 } else { 3 }] {
            let key = (flow.context.tenant_id, *key);
            if let Some(entries) = self.active.get_mut(&key) {
                entries.retain_mut(|entry| {
                    // Charge the triggering packet without logging it again.
                    let keep = entry.advance(now, bytes);
                    emit |= keep && !entry.first;
                    entry.first = false;
                    keep
                });
                if entries.is_empty() { self.active.remove(&key); }
            }
        }
        emit
    }
}

#[cfg(test)]
mod legacy;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inclusive_limits() {
        for (args, second, third) in [
            ("host,2,packets,src", 11, 11),
            ("host,20,bytes,dst", 11, 11),
            ("session,2,seconds", 12, 13),
        ] {
            let tag = Tag::parse(args).unwrap();
            let mut entry = Entry { id: (1,1), tag, start: 10, last: 10, used: 0, refreshes: 0, first: true };
            assert!(entry.advance(10, 10));
            assert!(entry.advance(second, 10));
            assert!(!entry.advance(third, 10));
        }
        assert_eq!(Tag::parse("session,500,packets").unwrap().count, 256);
        assert!(Tag::parse("host,2,packets,other").is_err());
    }
}
