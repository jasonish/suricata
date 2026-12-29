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

// A deferred tag must survive a parser handoff without retaining a
// signature rank into an old ruleset. None denotes the wire packet.
pub(crate) struct Deferred {
    direction: Option<bool>,
    id: (u32, u32),
    tag: Tag,
}

pub(crate) fn defer(flow: &mut Flow, rule: &Rule, direction: Option<bool>) {
    let id = (rule.gid, rule.sid);
    flow.pending_tags.extend(rule.tags.iter().map(|&tag| Deferred { direction, id, tag }));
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
    pub fn install(&mut self, rule: &Rule, flow: Option<&Flow>, packet: &crate::decode::Packet) {
        for &tag in &rule.tags { self.stage(tag, (rule.gid, rule.sid), flow, packet); }
    }

    fn stage(&mut self, tag: Tag, id: (u32, u32), flow: Option<&Flow>, packet: &crate::decode::Packet) {
        let key = match tag.source {
            None => {
                let Some(flow) = flow else { return };
                Scope::Session(flow.id)
            }
            Some(src) => Scope::Host(if src { packet.src } else { packet.dst }),
        };
        self.pending.push(Pending { tag, key: (packet.context.tenant_id, key), id });
    }

    pub(crate) fn deferred(&mut self, flow: &mut Flow, packet: &crate::decode::Packet,
                           direction: Option<bool>) -> bool {
        let mut deferred = std::mem::take(&mut flow.pending_tags);
        let before = deferred.len();
        deferred.retain(|entry| {
            if entry.direction != direction { return true }
            self.stage(entry.tag, entry.id, Some(flow), packet);
            false
        });
        flow.pending_tags = deferred;
        flow.pending_tags.len() < before
    }

    // Protocol changes deliver two raw IP/TCP packets before the
    // current wire packet. Each direction has its own tag actions.
    pub(crate) fn flush(&mut self, flow: &mut Flow, reverse: bool) -> bool {
        let packet = flow.endpoint_packet(reverse ^ flow.session.reversed_tuple);
        self.deferred(flow, &packet, Some(reverse));
        self.check(flow, &packet, if flow.src.is_ipv4() { 40 } else { 60 })
    }

    pub fn check(&mut self, flow: &Flow, packet: &crate::decode::Packet, bytes: usize) -> bool {
        self.charge(Some(flow.id), packet, bytes, flow.end.timestamp())
    }

    pub(crate) fn charge(&mut self, session: Option<u64>, packet: &crate::decode::Packet,
                         bytes: usize, now: i64) -> bool {
        if self.pending.is_empty() && !self.shared.populated.load(Ordering::Acquire) { return false }
        let mut entries = self.shared.entries.lock().unwrap();
        entries.install(self.pending.drain(..), now);
        let emit = entries.check(session, packet, bytes, now);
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

    fn check(&mut self, session: Option<u64>, packet: &crate::decode::Packet, bytes: usize, now: i64) -> bool {
        if self.active.is_empty() { return false }
        if now >= self.sweep {
            self.active.retain(|_, entries| {
                entries.retain(|e| now.saturating_sub(e.last) <= 600);
                !entries.is_empty()
            });
            self.sweep = now.saturating_add(60);
        }
        let mut emit = false;
        let hosts = [Scope::Host(packet.src), Scope::Host(packet.dst)];
        // The source and destination host lookups each charge their
        // tags, even when both addresses resolve to the same host.
        for scope in session.map(Scope::Session).into_iter().chain(hosts) {
            let key = (packet.context.tenant_id, scope);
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
    fn host_tag_charges_both_endpoints_on_loopback() {
        let mut flow = crate::legacy::tcp_flow(80);
        flow.dst = flow.src;
        let packet = flow.endpoint_packet(false);
        let rule = Rule::parse("alert tcp any any -> any any (tag:host,4,packets,src; sid:1;)").unwrap();
        let mut table = Table::default();
        table.install(&rule, Some(&flow), &packet);
        assert!(table.check(&flow, &packet, 40));
        assert!(table.check(&flow, &packet, 40));
        assert!(!table.check(&flow, &packet, 40));
    }

    #[test]
    fn deferred_tags_are_charged_on_their_own_delivery() {
        let mut flow = crate::legacy::tcp_flow(80);
        let packet = flow.endpoint_packet(false);
        let mut table = Table::default();
        for (sid, delivery) in [(1, Some(false)), (2, None)] {
            let rule = Rule::parse(&format!(
                "alert tcp any any -> any any (tag:session,2,packets; sid:{sid};)")).unwrap();
            defer(&mut flow, &rule, delivery);
        }
        assert!(!table.flush(&mut flow, false));
        assert!(table.flush(&mut flow, true));
        assert!(table.deferred(&mut flow, &packet, None));
        assert!(flow.pending_tags.is_empty());
        assert!(!table.check(&flow, &packet, 40));
        assert!(table.check(&flow, &packet, 40));
        assert!(!table.check(&flow, &packet, 40));
    }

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
