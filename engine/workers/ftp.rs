//! The control ACK can create an expectation just before the first data
//! packet, even when those packets are enqueued to different workers.
//! Order handoffs for candidate FTP peers without pinning unrelated TCP
//! sessions between the same hosts to a single core.
use super::{send, Job, Packet, Result, SyncSender};
use crate::decode::Protocol;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::mpsc;

#[derive(Default)]
pub(super) struct Order {
    peers: HashMap<(IpAddr, IpAddr), (usize, i64)>,
}

const LIMIT: usize = 1024;
const IDLE: i64 = 60;

fn control(packet: &Packet) -> bool {
    if packet.ports.contains(&21) { return true }
    let data = packet.payload;
    if !matches!(data.first().map(u8::to_ascii_uppercase),
            Some(b'U' | b'F' | b'P' | b'2' | b'E' | b'R' | b'S' | b'L' | b'N' | b'M')) {
        return false
    }
    // Include a segmented probe on a nonstandard port. This only
    // schedules a handoff. Protocol identification stays in the worker.
    [b"USER ".as_slice(), b"FEAT", b"PORT ", b"220 (", b"PASV", b"EPSV",
     b"EPRT", b"227 ", b"229 ", b"RETR", b"STOR", b"STOU", b"LIST", b"NLST", b"MLSD"]
        .iter().any(|probe| {
            let n = data.len().min(probe.len());
            data[..n].eq_ignore_ascii_case(&probe[..n])
        })
}

fn drain(queue: &SyncSender<Job>) -> Result<()> {
    let (reply, done) = mpsc::sync_channel(1);
    send(queue, Job::Fence(reply))?;
    done.recv().map(drop).map_err(|_| anyhow::anyhow!("flow worker stopped during FTP handoff"))
}

impl Order {
    pub(super) fn packet(&mut self, packet: &Packet, owner: usize, time: i64,
                          queues: &[SyncSender<Job>]) -> Result<()> {
        if packet.proto != Protocol::Tcp { return Ok(()) }
        let candidate = control(packet);
        if !candidate && self.peers.is_empty() { return Ok(()) }
        let key = (packet.src.min(packet.dst), packet.src.max(packet.dst));
        if let Some((previous, last)) = self.peers.get_mut(&key) {
            if *previous != owner {
                drain(&queues[*previous])?;
                *previous = owner;
            }
            if candidate { *last = time; }
        } else if candidate {
            if self.peers.len() >= LIMIT {
                let oldest = self.peers.iter().min_by_key(|(_, (_, t))| t).map(|(&k, _)| k);
                if let Some(key) = oldest { self.peers.remove(&key); }
            }
            self.peers.insert(key, (owner, time));
        }
        Ok(())
    }

    // Before a clock tick can expire a control flow or shutdown can
    // clean up its expectations, finish any queued data on another core.
    pub(super) fn flush(&mut self, queues: &[SyncSender<Job>], time: i64) -> Result<()> {
        if self.peers.is_empty() { return Ok(()) }
        let mut seen = vec![false; queues.len()];
        for &(owner, _) in self.peers.values() {
            if !std::mem::replace(&mut seen[owner], true) { drain(&queues[owner])?; }
        }
        self.peers.retain(|_, (_, last)| time <= last.saturating_add(IDLE));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handoff_fences_only_the_previous_owner_and_expires() {
        let mut order = Order::default();
        let mut packet = Packet {
            src: "192.0.2.1".parse().unwrap(), dst: "192.0.2.2".parse().unwrap(),
            ttl: 64, sctp: None, ignore_checksum: false, ip_header: &[], options: &[],
            ports: [4000, 2121], context: Default::default(), proto: Protocol::Tcp,
            header: &[], payload: b"GET / HTTP/1.1\r\n",
        };
        let (a, first) = mpsc::sync_channel(2);
        let (b, second) = mpsc::sync_channel(2);
        let queues = [a, b];
        order.packet(&packet, 0, 1, &queues).unwrap();
        assert!(order.peers.is_empty());
        packet.payload = b"US";
        order.packet(&packet, 0, 2, &queues).unwrap();
        packet.payload = b"ER user\r\n";
        order.packet(&packet, 0, 3, &queues).unwrap();
        assert_eq!(order.peers.len(), 1);
        packet.payload = b"";
        packet.ports = [4001, 20000];
        std::mem::swap(&mut packet.src, &mut packet.dst);
        let respond = |rx: mpsc::Receiver<Job>| {
            if let Job::Fence(reply) = rx.recv().unwrap() { reply.send(0).unwrap(); }
            else { panic!("expected fence"); }
        };
        std::thread::scope(|scope| {
            scope.spawn(move || respond(first));
            order.packet(&packet, 1, 4, &queues).unwrap();
            scope.spawn(move || respond(second));
            order.flush(&queues, 3 + IDLE).unwrap();
        });
        assert!(order.peers.is_empty());
        packet.ports[1] = 21;
        order.packet(&packet, 1, 90, &queues).unwrap();
        assert!(order.packet(&packet, 0, 91, &queues).is_err());
    }
}
