//! Flow-affine dispatch for replay and passive live capture. Only owned
//! packet bytes cross the queue.
//! Flow tables, parsers and their borrowed views stay on their worker.
use crate::control::Control;
use crate::decode::Packet;
use crate::driver::{self, Sink, Stats};
use crate::flow::Policy;
use crate::output::Outputs;
use crate::source::{Input, Source};
use anyhow::{ensure, Context, Result};
use chrono::{DateTime, Utc};
use std::io::BufRead;
use std::sync::{mpsc::{self, SyncSender}, Arc};
use std::sync::atomic::{AtomicUsize, Ordering};

/// Workers own separate allocations, but the reported pressure is relative
/// to the engine-wide caps. Only changes in retained bytes need publishing.
/// Keep the last observation before each worker drains its flows.
pub(crate) struct Usage {
    flows: AtomicUsize,
    streams: AtomicUsize,
    // Active reservations can be returned during shutdown. The stats
    // counters above retain the final sample from before the drain.
    reassembly: crate::memory::Pool,
    pub(crate) tags: Arc<crate::tag::Shared>,
    flow_memory: crate::memory::Pool,
    stream_memory: crate::memory::Pool,
}

impl Usage {
    fn new(policy: &Policy) -> Self {
        Self { flows: AtomicUsize::new(0), streams: AtomicUsize::new(0), reassembly: policy.reassembly_memory.clone(), tags: Arc::default(),
            flow_memory: policy.flow_memory.clone(), stream_memory: policy.stream_memory.clone() }
    }

    pub(crate) fn sample(&self, local: &mut driver::Memory, flows: usize, streams: usize) {
        fn update(total: &AtomicUsize, before: usize, after: usize) -> usize {
            if after == before { return total.load(Ordering::Relaxed) }
            let delta = after.wrapping_sub(before);
            total.fetch_add(delta, Ordering::Relaxed).wrapping_add(delta)
        }
        if (local.flow, local.reassembly) == (flows, streams) { return }
        let flow_bytes = update(&self.flows, local.flow, flows);
        let stream_bytes = update(&self.streams, local.reassembly, streams);
        local.sample((flow_bytes, self.flow_memory.limit()), (stream_bytes, self.reassembly.limit()));
        // Retain the worker's own contribution for its next delta.
        local.flow = flows;
        local.reassembly = streams;
    }

    fn finish(&self, aggregate: &mut driver::Memory) {
        // The pressure sample keeps the last active reservations. The
        // worker reports already exclude MAC and rate storage after
        // drain and include it at an in-flight sampling barrier.
        let retained = aggregate.flow;
        aggregate.sample((self.flows.load(Ordering::Relaxed), self.flow_memory.limit()),
            (self.streams.load(Ordering::Relaxed), self.reassembly.limit()));
        aggregate.flow = retained;
    }
}

type Buffers = crate::pool::Pools<Vec<u8>>;

const DISPATCH_CAPACITY: usize = 256;

fn queue_depth(workers: usize) -> usize { (DISPATCH_CAPACITY / workers).max(1) }

pub enum Frame {
    Reused(crate::pool::Lease<Vec<u8>>),
    Owned(Vec<u8>),
    #[cfg(target_os = "linux")]
    Forwarded(Arc<[u8]>),
}

impl Frame {
    fn copy(pools: &Buffers, worker: usize, direct: usize, bytes: &[u8], _pending: &crate::verdict::Pending) -> Result<Self> {
        #[cfg(target_os = "linux")]
        if let Some(ticket) = &_pending.copy {
            return Ok(Self::Forwarded(ticket.frame.clone()))
        }
        // Oversized packets get separate storage. A configured packet
        // size is a reservation, never a limit on the inspected bytes.
        if bytes.len() > direct { return Ok(Self::Owned(bytes.to_vec())) }
        let mut slot = pools.get(worker).context("packet worker buffer unavailable")?;
        slot.clear();
        if slot.capacity() < direct { slot.try_reserve_exact(direct)?; }
        slot.extend_from_slice(bytes);
        Ok(Self::Reused(slot))
    }

    pub fn as_slice(&self) -> &[u8] {
        match self {
            Self::Reused(slot) => slot, Self::Owned(bytes) => bytes,
            #[cfg(target_os = "linux")]
            Self::Forwarded(bytes) => bytes,
        }
    }
}

// In autofp the dispatcher inspects each wire fragment. Retain the
// completing one only while its IPS verdict can still be changed by the
// worker inspecting the datagram.
pub struct Reassembled {
    pub context: crate::decode::Context,
    pub fragment: Option<(Vec<u8>, u32)>,
}

// Shared pcap readers and offline replay both feed a Source::Worker.
// The dispatcher owns the clock and decides when a replay poll is due.
#[derive(Clone, Copy)]
pub enum Expiry {
    Live,
    Replay(Option<u32>),
}

pub enum Job {
    Frame { time: DateTime<Utc>, number: u64, bytes: Frame, reassembled: Option<Box<Reassembled>>, validate: bool, ingress: crate::decoder_events::Ingress, interface: Option<Arc<crate::source::Interface>>, verdict: crate::verdict::Pending },
    Clock(PacketTime, Expiry),
    Link(u32),
    Fence(SyncSender<u64>),
    Sample(SyncSender<Stats>),
    #[cfg(unix)]
    Lookup(u64, mpsc::Sender<serde_json::Value>),
    #[cfg(unix)]
    Interface(Arc<str>, mpsc::Sender<crate::socket::InterfaceStats>),
    Rules(Arc<crate::rules::Compiled>),
}

// Stateful detection tables are shared. Decoder events from fragments
// that do not reach a flow worker are inspected on the receiving queue.
pub fn eligible(control: &Control, output: &Outputs) -> bool {
    control.firewall.is_none() && output.share().is_some()
}

pub fn count(config: &std::collections::BTreeMap<String, String>, policy: &Policy,
             placement: &crate::affinity::Settings) -> usize {
    let threads = placement.workers();
    let requested = threads.unwrap_or_else(|| {
        let ratio = config.get("threading.detect-thread-ratio").map_or(1.0, |value|
            value.parse::<f32>().unwrap_or_else(|_| {
                eprintln!("Warning: invalid threading.detect-thread-ratio, using 1");
                1.0
            }));
        let cpus = std::thread::available_parallelism().map_or(1, usize::from);
        if ratio.is_finite() { (cpus as f32 * ratio) as usize } else { 1 }
    });
    requested.clamp(1, 1024).min(policy.slots())
}

fn merge(total: &mut Stats, part: Stats) {
    // The coordinator owns capture counts, including incomplete fragments.
    // Shared threshold allocation is sampled after collecting all workers.
    macro_rules! add {
        ($($field:ident),*) => { $(total.$field += part.$field;)* };
    }
    total.lua.detect.merge(part.lua.detect);
    total.lua.transform.merge(part.lua.transform);
    total.link.merge(part.link);
    for (max, count) in total.max_mac_addrs.iter_mut().zip(part.max_mac_addrs) {
        *max = (*max).max(count);
    }
    // Worker samples observe a single shared FTP memory pool.
    total.ftp_memuse = total.ftp_memuse.max(part.ftp_memuse);
    total.protocols.merge(part.protocols);
    total.sessions.merge(&part.sessions);
    total.thresholds.merge(&part.thresholds);
    add!(session_drops, session_rejects);
    total.capture.extend(part.capture);
    for (name, value) in part.message_protocols {
        let count = total.message_protocols.entry(name).or_default();
        count.flows += value.flows;
        count.tx += value.tx;
        count.errors += value.errors;
    }
    for (name, device) in part.devices {
        let counters = total.devices.entry(name).or_default();
        counters.invalid += device.invalid;
        counters.bypassed += device.bypassed;
    }
    total.pcap_enabled |= part.pcap_enabled;
    total.memory.merge(&part.memory);
    total.defrag.merge(&part.defrag);
    for index in 0..2 {
        total.fragments[index] += part.fragments[index];
        total.reassembled[index] += part.reassembled[index];
    }
    total.chunks.merge(part.chunks);
    total.flow_memcap_policy = total.flow_memcap_policy.or(part.flow_memcap_policy);
    total.app_error_policy = total.app_error_policy.or(part.app_error_policy);
    total.midstream_stats |= part.midstream_stats;
    total.midstream_enabled |= part.midstream_enabled;
    total.session_policy = total.session_policy.or(part.session_policy);
    for (proto, errors) in part.app_errors {
        *total.app_errors.entry(proto).or_default() += errors;
    }
    total.reassembly_policy = total.reassembly_policy.or(part.reassembly_policy);
    add!(segment_denied, segment_pool, segment_cache, segment_overlap, overlap_diff,
         insert_failed, overlap_failed, ack_unseen, tcp_pseudo);
    add!(reassembly_failures, reassembly_drops, reassembly_rejects);
    add!(flow_memcap, flow_forced, emerg_entered, emerg_over, repeated);
    add!(smtp_flows, ftp_flows, ftp_data_flows, ftp_data_alloc, ftp_data_errors, ftp_tx, ftp_errors, ftp_alloc, tftp_flows, tftp_tx);
    add!(tunnel_filter_drops, tunnel_stream_drops, tunnel_midstream_drops, tunnel_exception_drops, tunnel_reassembly_drops);
    add!(app_error_drops, app_error_rejects, store_hits, pcap_filtered, pcap_written, bitmap_memuse, bitmap_alloc_fail);
    add!(sctp, igmp, http_errors, http_alloc, tls_errors, tls_gaps, rfb_gaps, h2_flows, ssh_flows, ssh_errors);
    add!(failed_udp, failed_tcp, ike_flows, ike_tx, ike_errors, pop3_flows, pop3_tx, pop3_errors, telnet_flows, websocket_flows, websocket_tx, websocket_errors, quic_flows, quic_tx, quic_errors, urgent_packets, urgent_oob, urgent_drops, stream_depth, stream_gaps, pgsql_flows, pgsql_tx, gre, accepted_bypass, bypass_starts, bypass_packets, bypass_bytes, store_errors, replaced, rule_drops, rate_drops, flow_drops, stream_drops, midstream_drops, midstream_packet_drops, midstream_rejects, midstream_reject_both, rule_rejects, midstream_pass, midstream_bypass, exception_drops,
        suppressed, rdp_flows, rdp_tx, rdp_errors, rdp_gaps, rfb_flows, rfb_tx, modbus_flows, modbus_tx, modbus_errors, modbus_gaps, dnp3_flows, dnp3_tx, dnp3_errors, dnp3_gaps, imap_flows, imap_tx, smb_flows, smb_tx, smb_errors, mqtt_flows, mqtt_tx, mqtt_errors, mqtt_gaps, dhcp_flows, dhcp_tx, http_flows, http_tx, smtp_tx, smtp_errors, smtp_gaps, ftp_memcap,
        invalid, esp, icmpv4, icmpv6, vxlan, geneve, arp, ethernet, teredo, tcp, tcp_invalid, asymmetric, syn, synack, rst, midstream_pickups, udp, ipv4, ipv6, alerts, silent_pass, overflow, flows, tls);
    for (total, n) in total.elephant.iter_mut().zip(part.elephant) { *total += n; }
    for i in 0..2 {
        total.h2_tx[i] += part.h2_tx[i];
        total.h2_errors[i] += part.h2_errors[i];
        total.h2_gaps[i] += part.h2_gaps[i];
        total.krb_flows[i] += part.krb_flows[i];
        total.krb_tx[i] += part.krb_tx[i];
        total.krb_errors[i] += part.krb_errors[i];
        total.ldap_errors[i] += part.ldap_errors[i];
        total.ldap_flows[i] += part.ldap_flows[i];
        total.ldap_tx[i] += part.ldap_tx[i];
        total.enip_flows[i] += part.enip_flows[i];
        total.enip_tx[i] += part.enip_tx[i];
        total.enip_errors[i] += part.enip_errors[i];
        total.nfs_flows[i] += part.nfs_flows[i];
        total.nfs_tx[i] += part.nfs_tx[i];
        total.nfs_errors[i] += part.nfs_errors[i];
        total.dcerpc_flows[i] += part.dcerpc_flows[i];
        total.dcerpc_tx[i] += part.dcerpc_tx[i];
        total.dcerpc_errors[i] += part.dcerpc_errors[i];
        total.sip_flows[i] += part.sip_flows[i];
        total.sip_tx[i] += part.sip_tx[i];
        total.sip_errors[i] += part.sip_errors[i];
    }
    for i in 0..crate::dns::COUNTERS.len() {
        total.dns_errors[i] += part.dns_errors[i];
        total.dns_flows[i] += part.dns_flows[i];
        total.dns_tx[i] += part.dns_tx[i];
    }
    for i in 0..total.datagram_tx.len() {
        total.datagram_flows[i] += part.datagram_flows[i];
        total.datagram_tx[i] += part.datagram_tx[i];
        total.datagram_errors[i] += part.datagram_errors[i];
    }
    total.events.merge(&part.events);
    total.retired.merge(&part.retired);
    total.admission.merge(part.admission);
    crate::stats::flows::Manager::merge(&mut total.managers, &part.managers);
}

fn worker_queues(n: usize) -> impl ExactSizeIterator<Item = (SyncSender<Job>, mpsc::Receiver<Job>)> {
    (0..n).map(move |_| mpsc::sync_channel(queue_depth(n)))
}

fn send(queue: &SyncSender<Job>, job: Job) -> Result<()> {
    queue.send(job).map_err(|_| anyhow::anyhow!("flow worker stopped"))
}

mod ftp;
pub(crate) mod scheduler;
mod timeline;
pub(crate) use timeline::{PacketTime, Timeline};

// A sample request follows prior frame and clock messages. Each worker
// replies without draining or moving its active flows. Separate reply queues
// keep the thread names stable even when replies arrive in a different order.
struct Coordinator<'a> {
    queues: Vec<SyncSender<Job>>,
    transfers: ftp::Order,
    usage: &'a Usage,
    direct: bool,
    live: bool,
    file_alerts: Option<u64>,
    threads: bool,
    rules: Arc<crate::rules::Compiled>,
    next_tick: std::time::Instant,
    schedule: crate::stats::Schedule,
}

impl Coordinator<'_> {
    #[cfg(unix)]
    fn lookup_id(&self, id: u64) -> Option<serde_json::Value> {
        // The request follows previously queued packets. Only the owner
        // sends a value. Closing the last sender completes a miss.
        let (tx, rx) = mpsc::channel();
        for queue in &self.queues {
            queue.send(Job::Lookup(id, tx.clone())).ok()?;
        }
        drop(tx);
        rx.recv().ok()
    }

    #[cfg(unix)]
    fn interface(&self, counts: &Stats, iface: &str) -> Option<serde_json::Value> {
        let mut total = crate::socket::InterfaceStats::read(counts, iface);
        let name: Arc<str> = Arc::from(iface);
        let (tx, rx) = mpsc::channel();
        for queue in &self.queues {
            queue.send(Job::Interface(Arc::clone(&name), tx.clone())).ok()?;
        }
        drop(tx);
        for _ in &self.queues {
            total.merge(rx.recv().ok()?);
        }
        Some(total.json())
    }

    fn collect(&self, total: &mut Stats, part: Stats, threads: bool) {
        if self.direct {
            total.packets += part.packets;
            total.bytes += part.bytes;
            total.max_pkt_size = total.max_pkt_size.max(part.max_pkt_size);
        }
        if threads { total.workers.push(part.clone()); }
        merge(total, part);
    }

    fn sample(&self, control: &mut Control, output: &mut Outputs, mut counts: Stats, time: DateTime<Utc>) -> Result<()> {
        let mut replies = Vec::with_capacity(self.queues.len());
        for queue in &self.queues {
            let (tx, rx) = mpsc::sync_channel(1);
            send(queue, Job::Sample(tx))?;
            replies.push(rx);
        }
        for reply in replies {
            let part = reply.recv().context("flow worker stopped before stats collection")?;
            self.collect(&mut counts, part, self.threads);
        }
        // Sample the shared table once after every worker reaches the barrier.
        control.rules.thresholds.sample(&mut counts);
        counts.expectations = output.expectations().len();
        self.usage.finish(&mut counts.memory);
        counts.memory.include(counts.sessions.bytes, self.usage.stream_memory.limit());
        driver::publish(control, time, &mut counts, output)?;
        Ok(())
    }

    // Keep live flow state across capture files. Do not publish the
    // next filename or apply delete-when-done until every preceding
    // frame has completed and its logs have reached their destination.
    fn complete(&mut self, counts: &Stats, output: &mut Outputs, file: &crate::input_files::Completed) -> Result<()> {
        let (tx, rx) = mpsc::sync_channel(self.queues.len());
        for q in &self.queues { send(q, Job::Fence(tx.clone()))?; }
        drop(tx);
        let mut total = counts.file_alerts();
        for _ in &self.queues {
            total += rx.recv().context("worker stopped before capture file completion")?;
        }
        output.flush()?;
        let previous = self.file_alerts.replace(total).context("unexpected file completion")?;
        file.finish(previous != total)
    }

    fn poll(&mut self, control: &mut Control, output: &mut Outputs, counts: &mut Stats,
            last: Option<DateTime<Utc>>, mut refresh: impl FnMut(&mut Stats),
            fragments: Option<&crate::fragment::Counters>) -> Result<bool> {
        if !control.running()? { return Ok(false) }
        let check = self.live || self.file_alerts.is_some() || counts.packets.is_multiple_of(64);
        #[cfg(unix)]
        if check && !crate::socket::poll(control, &mut |query| match query {
            crate::socket::Query::Flow(id) => self.lookup_id(id),
            crate::socket::Query::Interface(iface) => {
                refresh(counts);
                self.interface(counts, iface)
            }
        })? { return Ok(false) }
        if !Arc::ptr_eq(&self.rules, &control.rules) {
            // Control validates the replacement before publishing it.
            // The queue order is also each worker's reload order.
            self.rules = Arc::clone(&control.rules);
            for q in &self.queues { send(q, Job::Rules(Arc::clone(&self.rules)))?; }
        }
        let tick = self.live && std::time::Instant::now() >= self.next_tick;
        if tick {
            let now = Utc::now();
            self.transfers.flush(&self.queues, now.timestamp())?;
            for q in &self.queues { send(q, Job::Clock(now.into(), Expiry::Live))?; }
            self.next_tick = std::time::Instant::now() + std::time::Duration::from_secs(1);
        }
        let due = check && self.schedule.due();
        if due {
            refresh(counts);
            let mut sample = counts.clone();
            sample.reports = control.reports.clone();
            sample.last_reload = control.last_reload;
            if let Some(defrag) = fragments { sample.defrag.merge(defrag); }
            let time = if self.live { Utc::now() } else { last.unwrap_or_else(Utc::now) };
            self.sample(control, output, sample, time)?;
        }
        if control.signals.rotate() || tick || due { output.flush()?; }
        Ok(true)
    }
}

fn dispatch(capture: &mut Source<impl BufRead>, control: &mut Control, policy: &Policy, mut verify: bool,
            output: &mut Outputs, coordinator: &mut Coordinator, counts: &mut Stats) -> Result<DateTime<Utc>> {
    let mut link = capture.link()?;
    let mut fragments = crate::fragment::Fragments::new(policy.defrag.clone())
        .with_memory(&policy.defrag_memory)
        .with_policies(policy.host_policies.clone());
    let sample_checksums = policy.sample_checksums && verify;
    let mut sample = crate::decode::ChecksumSample::new(sample_checksums);
    let mut last = None;
    let mut last_carry = false;
    let mut times = Timeline::new(coordinator.queues.len());
    let mut first_in_file = true;
    // One buffer per queued frame plus one for the dispatcher and one
    // under inspection. Fragments already own their rebuilt datagram.
    let n = coordinator.queues.len();
    // Keep the bounded free lists small even for unusual link sizes.
    let direct = policy.packet_size.min(65536);
    let buffers = Buffers::new(n, queue_depth(n) + 2, 2, |_| Vec::new())?;
    let live = capture.live_source();
    let waits = capture.waits_for_input();
    let mut pending = crate::verdict::Pending::default();
    let mut fragment_candidates = Vec::new();
    let mut fragment_tags = crate::tag::Table::new(coordinator.usage.tags.clone());
    'capture: loop {
        // Fragments that do not complete a datagram have no worker job.
        // Return their verdict before another read or a shutdown barrier.
        pending.finish(false, std::mem::take(&mut counts.pending_mark), None)?;
        let running = coordinator.poll(control, output, counts, last,
                |stats| capture.sample(&mut stats.capture), Some(&fragments.counters))?;
        let queues = &coordinator.queues;
        let rules = coordinator.rules.select(None).rules;
        let (time, frame, ingress, reader, interface) = match capture.receive(running) {
            Ok(Input::Frame(time, frame, ingress)) => (time, frame, ingress, 0, None),
            #[cfg(target_os = "linux")]
            Ok(Input::Repeated) => {
                counts.repeated += 1;
                continue
            }
            #[cfg(target_os = "linux")]
            Ok(Input::Queued { time, data, reader, ticket }) => {
                pending.queue = Some(ticket);
                (time, data, Default::default(), reader, None)
            }
            Ok(Input::Live { time, data, reader, interface, ingress }) => {
                #[cfg(target_os = "linux")]
                pending.capture(&interface, data, ingress.truncated);
                (time, data, ingress, reader, Some(interface))
            }
            Ok(Input::File { link: kind, path }) => {
                first_in_file = true;
                link = kind;
                output.input_file(path, counts.packets + 1)?;
                for q in queues { send(q, Job::Link(kind))?; }
                continue
            }
            Ok(Input::Complete(file)) => {
                coordinator.complete(counts, output, file)?;
                continue
            }
            Ok(Input::Idle) if coordinator.file_alerts.is_some() => {
                output.flush()?;
                std::thread::sleep(std::time::Duration::from_millis(50));
                continue
            }
            Ok(Input::End) => break,
            Ok(Input::Skip) => continue,
            Ok(Input::Idle) if live => {
                fragments.tick(Utc::now());
                if !waits { std::thread::sleep(std::time::Duration::from_millis(5)); }
                continue
            }
            Ok(_) => anyhow::bail!("unexpected input for flow workers"),
            Err(e) if counts.packets > 0 && crate::pcap::incomplete_record(&e) => {
                counts.pcap_error = Some(crate::pcap::read_error(&e));
                break;
            }
            Err(e) => return Err(e),
        };
        if ingress.truncated {
            counts.invalid += 1;
            counts.events.increment("afpacket.trunc_pkt");
        }
        let link = interface.as_ref().map_or(link, |d| d.link);
        let device = interface.as_ref().map_or(0, |d| d.tracking);
        let stamp = PacketTime { time, carry: ingress.timestamp_carry };
        last_carry = stamp.carry;
        if !live && (first_in_file || last.is_some_and(|prev: DateTime<Utc>| time.timestamp() > prev.timestamp())) {
            if first_in_file {
                times.initialize(stamp);
                first_in_file = false;
            }
            coordinator.transfers.flush(queues, time.timestamp())?;
            let current = times.minimum(stamp, std::time::Instant::now());
            // Range tracking still receives the clock between manager polls.
            let pressure = times.poll_manager(counts.packets, policy.max_pending_packets)
                .then(|| policy.manager_pressure());
            for q in &coordinator.queues { send(q, Job::Clock(current, Expiry::Replay(pressure)))?; }
        }
        if live {
            fragments.tick(time);
        } else if fragments.replay_due(counts.packets, policy.max_pending_packets) {
            let current = times.timestamp(stamp, std::time::Instant::now());
            fragments.replay_tick(current.time);
        }
        last = Some(time);
        counts.packets += 1;
        counts.bytes += frame.len() as u64;
        counts.max_pkt_size = counts.max_pkt_size.max(frame.len());
        // Use capture order for the sample. Workers can finish out of order.
        if policy.sample_checksums {
            verify = crate::input_files::sample_checksums(&mut sample, counts.packets, verify, &control.signals.diagnostics)?;
        }
        // Reassemble before hashing so noninitial fragments, quoted packets
        // and unfragmented traffic use the same flow owner.
        // The receiver and the flow owner can be different threads.
        // Reuse the affinity decode for requested per-socket counters.
        // Only reassemble fragments of the top-level packet here.
        // The owner walks IP tunnel children and charges them to the
        // same layer budget, including the saved outer envelopes.
        let mut budget = policy.max_layers;
        let mut headers = crate::decode::LinkCounters::default();
        if matches!(link, 228 | 229) { headers.raw += 1; }
        let decoded = Packet::decode_level(link, frame, false, &mut budget, &mut headers, false);
        if let Some(rx) = counts.readers.get_mut(reader) {
            rx.packets += 1;
            rx.bytes += frame.len() as u64;
            rx.max_pkt_size = rx.max_pkt_size.max(frame.len());
            rx.ethernet += u64::from(link == 1);
            rx.link.merge(headers.clone());
            match &decoded {
                Ok(packet) => rx.observe_protocol(packet),
                Err("ipv4.fragment") => rx.fragments[0] += 1,
                Err("ipv6.fragment") => rx.fragments[1] += 1,
                Err(_) => rx.invalid += 1,
            }
        }
        let mut owner_key = |packet: &Packet| -> Result<u64> {
            let key = policy.affinity(packet);
            if policy.ftp_enabled {
                coordinator.transfers.packet(packet, key as usize % queues.len(), time.timestamp(), queues)?;
            }
            Ok(key)
        };
        let (bytes, reassembled, key) = match decoded {
            Ok(mut packet) => {
                if sample.active() && packet.invalid_tcp_checksum() { sample.record_failure(); }
                packet.context.device = device;
                // GRE can own an inner flow. Keep its child packets on
                // the same worker even though the carrier is untracked.
                let key = if policy.scheduler == scheduler::Scheduler::IpPair ||
                        packet.proto.wants_flow() || packet.proto == crate::decode::Protocol::Gre {
                    Some(owner_key(&packet)?)
                } else { None };
                (None, None, key)
            }
            Err(mut name @ ("ipv4.fragment" | "ipv6.fragment")) => {
                // A completed IPv6 datagram can expose another fragment
                // header. Handle it in the same table as later arrivals,
                // sharing the decoder layer budget across completions.
                let mut nested: Option<(Vec<u8>, u32)> = None;
                loop {
                    let (data, data_link) = nested.as_ref().map_or((frame, link),
                        |(bytes, link)| (bytes.as_slice(), *link));
                    let piece = crate::fragment::Piece::parse(data_link, data).map(|p| p.on_device(device));
                    // IP-in-IP envelopes belong to the same worker as
                    // their tunnel children.
                    if nested.is_none() && piece.is_ok_and(|p| p.ip_tunnel()) {
                        if !live { times.record(0, stamp, std::time::Instant::now()); }
                        send(&queues[0], Job::Frame { time, number: counts.packets, bytes: Frame::copy(&buffers, 0, direct, frame, &pending)?,
                            reassembled: None, validate: verify, ingress, interface, verdict: std::mem::take(&mut pending) })?;
                        continue 'capture
                    }
                    if !live {
                        let queue = times.route(None);
                        times.record(queue, stamp, std::time::Instant::now());
                    }
                    let index = usize::from(name == "ipv6.fragment");
                    // Only completed datagrams reach a flow worker. Count
                    // their original link headers here, once per input.
                    if nested.is_none() {
                        counts.ethernet += u64::from(link == 1);
                        counts.link.merge(std::mem::take(&mut headers));
                    }
                    counts.fragments[index] += 1;
                    let wire = crate::decoder_events::Wire {
                        ingress, time, frame, link, number: counts.packets,
                        interface: interface.as_ref().map(|d| d.name.as_ref()),
                    };
                    if let Ok(piece) = piece {
                        let mut ip = piece.packet(nested.is_none() && (policy.ignore_checksums || ingress.checksum_pending ||
                            interface.as_ref().is_some_and(|d| d.ignore_checksums) ||
                            (sample_checksums && !verify)));
                        if !ip.options.is_empty() {
                            crate::decoder_events::ipv4_options(ip.options, |name| counts.events.increment(name));
                        }
                        policy.tunnels.apply(&mut ip.context, interface.as_ref().map(|d| d.name.as_ref()),
                            coordinator.rules.routes.as_deref());
                        let selected = coordinator.rules.select(ip.context.tenant_id);
                        pending.blocked |= driver::untracked(&ip, wire, selected, &mut fragment_candidates,
                            &mut fragment_tags, counts, output)?;
                    }
                    let result = match piece.and_then(|piece| fragments.push(piece, time)) {
                        Ok(result) => result,
                        Err(event) => {
                            counts.invalid += u64::from(!crate::decoder_events::advisory(event));
                            counts.events.increment(event);
                            pending.blocked |= wire.inspect(Some(event), None, rules, policy.alert_limit, counts, output)?;
                            continue 'capture
                        }
                    };
                    pending.blocked |= result.blocked;
                    if let Some(event) = result.overlap {
                        counts.events.increment(event);
                        pending.blocked |= wire.inspect(Some(event), None, rules, policy.alert_limit, counts, output)?;
                    } else if index == 1 || rules.iter().any(|r| r.decoder_rule()) {
                        pending.blocked |= wire.inspect(None, None, rules, policy.alert_limit, counts, output)?;
                    }
                    let Some((bytes, context, rebuilt_link)) = result.complete else {
                        continue 'capture
                    };
                    counts.reassembled[index] += 1;
                    let key = match Packet::decode_level(rebuilt_link, &bytes, false,
                            &mut budget, &mut Default::default(), true) {
                        Err(next @ ("ipv4.fragment" | "ipv6.fragment")) => {
                            name = next;
                            nested = Some((bytes, rebuilt_link));
                            continue
                        }
                        Ok(mut p) => {
                            if context.gre.is_some() { p.context = context; }
                            p.context.device = device;
                            Some(owner_key(&p)?)
                        }
                        Err(_) => None,
                    };
                    let fragment = (counts.ips && !pending.blocked).then(|| (frame.to_vec(), link));
                    break (Some(bytes), Some(Reassembled { context, fragment }), key)
                }
            }
            Err(_) => (None, None, None),
        };
        let owner = times.route(key);
        if !live { times.record(owner, stamp, std::time::Instant::now()); }
        let bytes = match bytes {
            Some(packet) => Frame::Owned(packet),
            None => Frame::copy(&buffers, owner, direct, frame, &pending)?,
        };
        pending.mark = std::mem::take(&mut counts.pending_mark);
        send(&queues[owner], Job::Frame {
            time, number: counts.packets, bytes, reassembled: reassembled.map(Box::new), validate: verify, ingress, interface,
            verdict: std::mem::take(&mut pending),
        })?;
    }
    if let Some(end) = last {
        coordinator.transfers.flush(&coordinator.queues, end.timestamp())?;
        let current = if live { Utc::now().into() } else {
            times.minimum(PacketTime { time: end, carry: last_carry }, std::time::Instant::now())
        };
        if live { fragments.sweep(end); } else { fragments.finish_replay(current.time); }
        let expiry = if live { Expiry::Live } else { Expiry::Replay(Some(policy.manager_pressure())) };
        for q in &coordinator.queues { send(q, Job::Clock(current, expiry))?; }
    }
    capture.sample(&mut counts.capture);
    counts.checksum_failures = sample.failures();
    counts.defrag.merge(&fragments.counters);
    Ok(last.unwrap_or_else(Utc::now))
}

pub(crate) enum Plan {
    Dispatch(usize),
    Shared(usize),
    // Transfer each active reader to its own packet worker.
    Sockets,
}

fn monitor(control: &mut Control, output: &mut Outputs, coordinator: &mut Coordinator,
           counts: &mut Stats) -> Result<DateTime<Utc>> {
    while coordinator.poll(control, output, counts, None, |_| {}, None)? {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    Ok(Utc::now())
}

pub fn run(capture: Source<impl BufRead>, control: &mut Control, verify: bool,
           policy: Policy, output: &mut Outputs, plan: Plan,
           mut placement: crate::affinity::Settings) -> Result<Stats> {
    let link = capture.link()?;
    let live = capture.live_source();
    let shared = matches!(plan, Plan::Shared(_));
    let (mut input, mut sockets, n) = match plan {
        Plan::Dispatch(n) | Plan::Shared(n) => (Some(capture), std::collections::VecDeque::new(), n),
        Plan::Sockets => {
            let Source::Readers(sockets) = capture else { anyhow::bail!("workers require live capture") };
            let count = sockets.len();
            (None, sockets, count)
        }
    };
    ensure!(n > 0 && n <= policy.slots(), "invalid worker count");
    let _slots = policy.reserve_sessions(n)?;
    let files = output.share().context("worker output requires regular files")?;
    let direct = input.is_none();
    let runmode = if direct || shared { "workers" } else { "autofp" };
    control.runmode = runmode;
    let usage = Usage::new(&policy);
    // Include saved packet headers in the pool reservation before any
    // worker can start retaining conditional PCAP segments.
    let headers = output.pcap_log().is_some_and(|log| log.saves_headers());
    let mut captures = output.pcap_log().map(|log| log.workers(n)).transpose()?
        .unwrap_or_default().into_iter();
    let segments = crate::stream::segments::allocation(policy.segment_prealloc, n, headers, usage.reassembly.limit())?;
    let _segments = usage.reassembly.claim(segments)
        .context("failed to setup/expand stream segment pool. Expand stream.reassembly.memcap?")?;
    let mut counts = Stats { ips: policy.ips, receiver: !direct && !shared,
        thresholds: policy.thresholds.usage(n),
        interface: output.stats_interface().map(str::to_owned), ..Stats::default() };
    // A new replay can reuse a compiled ruleset. Clear it once before
    // starting any worker, never from a worker racing its peers.
    for filter in control.rules.iter().filter_map(|rule| rule.threshold.as_ref()) {
        filter.clear(&mut counts);
    }
    let thread_stats = output.thread_stats() || control.collect_threads();
    if let Some(Source::Readers(sockets)) = &input {
        counts.pcap_readers = sockets.front().is_some_and(|r| !r.interface.packet);
        if thread_stats && sockets.len() > 1 {
            counts.readers.resize_with(sockets.len(), Stats::default);
        }
    }
    std::thread::scope(|scope| {
        let mut threads = Vec::new();
        let mut queues = Vec::with_capacity(n);
        let (ready, initialized) = mpsc::channel();
        let keywords = control.keywords;
        let barrier = files.threaded || !keywords.is_empty() || captures.len() != 0;
        for (i, (tx, rx)) in worker_queues(n).enumerate() {
            let rules = Arc::clone(&control.rules);
            let no_random = control.no_random;
            let hosts = control.hosts.clone();
            let files = files.clone();
            let pcap = captures.next();
            let policy = policy.partition(i, n);
            let usage = &usage;
            let socket = sockets.pop_front();
            let reader = match &input {
                Some(Source::Readers(readers)) if shared => readers.get(i),
                _ => socket.as_ref(),
            };
            let name = reader.map_or_else(|| format!("W#{:02}", i + 1), |r| r.worker_name());
            let affinity = placement.assign(crate::affinity::WORKER,
                reader.map(|r| r.interface.name.as_ref()));
            let mut worker = std::thread::Builder::new().name(name);
            if let Some(stack) = placement.stack { worker = worker.stack_size(stack); }
            let startup = barrier.then(|| ready.clone());
            threads.push(worker.spawn_scoped(scope, move || {
                if let Some(binding) = affinity { binding.apply(); }
                let _keywords = if let Some(ready) = startup {
                    let worker = crate::keywords::Worker::start(keywords).and_then(|worker| {
                        if let Some(log) = &pcap { log.initialize(Some(i))?; }
                        Ok(worker)
                    });
                    let (release, wait) = mpsc::channel();
                    let status = worker.as_ref().map(|_| release).map_err(ToString::to_string);
                    ready.send(status).map_err(|_| anyhow::anyhow!("worker startup cancelled"))?;
                    drop(ready);
                    let guard = worker?;
                    wait.recv().context("worker startup cancelled")?;
                    Some(guard)
                } else { None };
                let mut state = Control {
                    delayed: None, keywords, no_random, runmode, last_reload: None,
                    #[cfg(unix)]
                    server: None,
                    #[cfg(unix)]
                    readiness: None,
                    rules, reports: Default::default(), hosts, signals: Default::default(), firewall: None,
                    load: &|_| anyhow::bail!("only the dispatcher can load signatures"),
                };
                let source: Source<std::io::Empty> = match socket {
                    Some(reader) => Source::Direct { reader, index: i, count: n, commands: rx },
                    None => Source::Worker(link, rx),
                };
                driver::process(source, &mut state, verify, policy, &mut files.outputs(pcap), Some(usage))
            })?);
            queues.push(tx);
        }
        drop(ready);
        // No reader may consume packets until every worker has started.
        // Dropping the senders on an error unwinds all initialized peers.
        if barrier {
            let mut gates = Vec::with_capacity(n);
            for _ in 0..n {
                gates.push(initialized.recv().context("worker stopped during startup")?
                    .map_err(anyhow::Error::msg)?);
            }
            // A worker can finish initializing before its predecessor.
            // Register numbered EVE files in queue order while every
            // worker is still waiting on its startup gate.
            for handle in &threads {
                files.open_worker(handle.thread().id())?;
            }
            files.open_recyclers()?;
            for gate in gates { gate.send(()).context("worker stopped before capture")?; }
        }
        control.ready()?;
        if let Some(binding) = placement.coordinator { binding.apply(); }
        let kind = if direct { "capture" } else if shared { "shared pcap" }
            else if live { "live" } else { "offline" };
        eprintln!("Started {n} {kind} flow workers");
        let mut coordinator = Coordinator {
            queues, transfers: Default::default(), usage: &usage, direct, live, threads: thread_stats,
            file_alerts: matches!(&input, Some(Source::Files(_))).then_some(0),
            rules: Arc::clone(&control.rules), next_tick: std::time::Instant::now(),
            schedule: crate::stats::Schedule::new(output),
        };
        let dispatched = match &mut input {
            Some(capture) => dispatch(capture, control, &policy, verify, output, &mut coordinator, &mut counts),
            None => monitor(control, output, &mut coordinator, &mut counts),
        };
        counts.reports = control.reports.clone();
        counts.last_reload = control.last_reload;
        // Closing all senders unblocks idle workers and drains queued packets
        // on signal, EOF, input failure and output failure alike.
        coordinator.queues.clear();
        for handle in threads {
            let part = handle.join().map_err(|_| anyhow::anyhow!("flow worker panicked"))??;
            coordinator.collect(&mut counts, part, thread_stats);
        }
        usage.finish(&mut counts.memory);
        control.rules.thresholds.sample(&mut counts);
        let end = dispatched?;
        // Persist the active generation once, only after the workers
        // have delivered every pending transaction and released rules.
        crate::rules::save_loaded_datasets(control.rules.iter(), &control.reports, control.no_random)?;
        counts.memory.include(counts.sessions.bytes, usage.stream_memory.limit());
        driver::report(control, end, &mut counts, output)?;
        if let (Some(Source::Files(files)), Some(previous)) = (&input, coordinator.file_alerts) {
            counts.pcap_files = files.completed;
            files.finish_last(counts.file_alerts() != previous)?;
        }
        Ok(counts)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::Rule;

    #[test]
    fn minimum_excludes_idle_workers_only_after_the_stale_interval() {
        let start = PacketTime::from(DateTime::UNIX_EPOCH + chrono::TimeDelta::seconds(1));
        let at = |s| PacketTime::from(start.time + chrono::TimeDelta::seconds(s));
        let mut times = Timeline::new(2);
        times.initialize(start);
        let now = std::time::Instant::now();
        times.record(1, at(4), now);
        assert_eq!(times.minimum(at(5), now), start);
        assert_eq!(times.minimum(at(6), now), at(4));
        times.record(0, at(2), now);
        times.record(1, at(7), now);
        assert_eq!(times.minimum(at(10), now), at(2));
        times.record(0, at(1), now);
        times.record(1, at(1), now);
        // The newest packet is back inside the receive thread's
        // window. Re-evaluate the minimum on each sample.
        assert_eq!(times.minimum(at(1), now), start);
        times.initialize(start);
        assert_eq!(times.minimum(at(8), now), at(8));
    }

    #[test]
    fn shutdown_before_first_packet_still_reports() {
        let (tx, rx) = mpsc::sync_channel(0);
        drop(tx);
        let source: Source<std::io::Empty> = Source::Worker(101, rx);
        let mut output = crate::legacy::Alerts::default();
        let mut control = driver::test_control(Vec::new());
        let policy = Policy::from_config(&Default::default()).unwrap();
        let usage = Usage::new(&policy);
        let mut part = driver::process(source, &mut control, false, policy, &mut output, Some(&usage)).unwrap();
        assert_eq!(part.packets, 0);
        assert!(output.reports.is_empty());
        driver::report(&mut control, Utc::now(), &mut part, &mut output).unwrap();
        assert_eq!(output.reports, [0]);
    }

    #[test]
    fn queued_worker_distinguishes_live_ticks_from_deferred_replay_expiry() {
        let (tx, rx) = mpsc::sync_channel(5);
        let (reply, stats) = mpsc::sync_channel(2);
        let start = DateTime::from_timestamp(100, 0).unwrap();
        let late = DateTime::from_timestamp(10000, 0).unwrap();
        send(&tx, Job::Frame {
            time: start, number: 1, bytes: Frame::Owned(crate::legacy::tcp_frame(80, 0, 1, 0, 2, b"")),
            reassembled: None, validate: false, ingress: Default::default(), interface: None, verdict: Default::default(),
        }).unwrap();
        // A queued worker cannot tell which capture source owns its clock.
        send(&tx, Job::Clock(late.into(), Expiry::Replay(None))).unwrap();
        send(&tx, Job::Sample(reply.clone())).unwrap();
        send(&tx, Job::Clock(late.into(), Expiry::Live)).unwrap();
        send(&tx, Job::Sample(reply)).unwrap();
        drop(tx);
        let source: Source<std::io::Empty> = Source::Worker(101, rx);
        let mut output = crate::legacy::Alerts::default();
        let mut control = driver::test_control(Vec::new());
        let mut policy = Policy::from_config(&Default::default()).unwrap();
        let pool = crate::flow::maintenance::Pool::start("FM", 1, 1, &mut Default::default()).unwrap();
        policy.use_managers(&Arc::new(pool));
        let usage = Usage::new(&policy);
        driver::process(source, &mut control, false, policy, &mut output, Some(&usage)).unwrap();
        for expected in [0, 1] {
            let sample = stats.recv().unwrap();
            assert_eq!(sample.flows, 1);
            let retired = sample.retired.worker.states.values().chain(sample.retired.recycler.states.values());
            assert_eq!(retired.sum::<u64>(), expected);
        }
    }

    #[test]
    fn paused_worker_resumes_on_first_job() {
        let (tx, rx) = mpsc::sync_channel(0);
        let thread = std::thread::spawn(move || {
            let source: Source<std::io::Empty> = Source::Worker(101, rx);
            let mut output = crate::legacy::Alerts::default();
            let mut control = driver::test_control(vec![Rule::parse(
                "alert tcp any any -> any any (flags:S; sid:1;)").unwrap()]);
            let policy = Policy::from_config(&Default::default()).unwrap();
            let usage = Usage::new(&policy);
            let part = driver::process(source, &mut control, false, policy, &mut output, Some(&usage)).unwrap();
            assert_eq!(part.packets, 1);
            assert_eq!(output.sids, [1]);
            assert!(output.reports.is_empty());
        });
        let (reply, stats) = mpsc::sync_channel(1);
        send(&tx, Job::Sample(reply)).unwrap();
        assert_eq!(stats.recv().unwrap().packets, 0);
        send(&tx, Job::Frame {
            time: Utc::now(), number: 1, bytes: Frame::Owned(crate::legacy::tcp_frame(80, 0, 1, 0, 2, b"")),
            reassembled: None, validate: false, ingress: Default::default(), interface: None, verdict: Default::default(),
        }).unwrap();
        drop(tx);
        thread.join().unwrap();
    }

    #[test]
    fn merge_preserves_protocol_counters() {
        let mut total = Stats::default();
        let mut part = Stats { h2_flows: 1, h2_tx: [1, 3], h2_errors: [2, 0], h2_gaps: [1, 2], http_errors: 1,
            app_error_drops: 2, pcap_filtered: 3, pcap_written: 4, bitmap_memuse: 8192, bitmap_alloc_fail: 1,
            sctp: 3, igmp: 5, dhcp_tx: 2, datagram_errors: [2, 1, 0], ..Stats::default() };
        part.link.vntag = 3;
        part.link.nested_ethernet = 2;
        merge(&mut total, part.clone());
        assert_eq!(total, part);
        merge(&mut total, part);
        assert_eq!(total.h2_tx, [2, 6]);
        assert_eq!(total.h2_gaps, [2, 4]);
        assert_eq!(total.link.nested_ethernet, 4);
        assert_eq!(total.dhcp_tx, 4);
        assert_eq!(total.app_error_drops, 4);
    }

    #[test]
    fn offline_manager_sees_the_same_pressure_before_all_workers_start() {
        let policy = Policy::from_config(&Default::default()).unwrap();
        let initial = policy.manager_pressure();
        assert!(initial > 10 && initial < 50);
        let mut first = crate::flow::Table::worker(policy.partition(0, 4));
        first.usage();
        assert_eq!(policy.manager_pressure(), initial);
        let half = policy.reassembly_memory.claim(policy.reassembly_memory.limit() / 2).unwrap();
        assert_eq!(policy.manager_pressure(), 50);
        drop(half);
        assert_eq!(policy.manager_pressure(), initial);
    }

    #[test]
    fn aggregate_pressure_uses_configured_limits_through_release() {
        let policy = Policy::from_config(&[("stream.reassembly.memcap".into(), "1 MiB".into())].into()).unwrap();
        let usage = Usage::new(&policy);
        let mut a = driver::Memory::default();
        let mut b = driver::Memory::default();
        usage.sample(&mut a, 0, 256 * 1024);
        usage.sample(&mut b, 0, 128 * 1024);
        usage.sample(&mut b, 0, 128 * 1024);
        usage.sample(&mut a, 0, 0);
        a.merge(&b);
        usage.finish(&mut a);
        assert_eq!((a.reassembly, a.pressure, a.peak), (128 * 1024, 12, 37));
    }

    #[test]
    fn drained_flow_usage_keeps_pressure_and_returns_extension_bytes() {
        let policy = Policy::from_config(&Default::default()).unwrap();
        let usage = Usage::new(&policy);
        let half = policy.flow_memory.limit() / 2;
        let mut a = driver::Memory::default();
        let mut b = driver::Memory::default();
        usage.sample(&mut a, half, 0);
        usage.sample(&mut b, half / 2, 0);
        let mut current = a.clone();
        current.merge(&b);
        usage.finish(&mut current);
        assert_eq!((current.flow, current.pressure), (half + half / 2, 75));
        a.flow -= 56;
        b.flow -= 240;
        a.merge(&b);
        usage.finish(&mut a);
        assert_eq!((a.flow, a.pressure, a.peak), (half + half / 2 - 296, 75, 75));
    }

    #[test]
    fn partition_preserves_limits() {
        let policy = Policy::from_config(&[("stream.reassembly.memcap".into(), "1 MiB".into())].into()).unwrap();
        let parts: Vec<_> = (0..7).map(|i| policy.partition(i, 7)).collect();
        assert_eq!(parts.iter().map(Policy::slots).sum::<usize>(), policy.slots());
        assert!(parts.iter().all(|p| p.stream_cap == 1024 * 1024));
        for ratio in ["NaN", "inf", "-1", "0", "0.00001"] {
            let config = [("threading.detect-thread-ratio".into(), ratio.into())].into();
            assert_eq!(count(&config, &policy, &crate::affinity::Settings::load(&config).unwrap()), 1);
        }
    }

    #[test]
    fn affinity_worker_count_overrides_ratio_only_when_enabled() {
        let policy = Policy::from_config(&Default::default()).unwrap();
        let mut config = crate::config::from_yaml("threading:
  set-cpu-affinity: yes
  detect-thread-ratio: 0
  cpu-affinity:
  - worker-cpu-set:
      threads: 3");
        assert_eq!(count(&config, &policy, &crate::affinity::Settings::load(&config).unwrap()), 3);
        let key = "threading.cpu-affinity.worker-cpu-set.threads";
        config.insert(key.into(), "4".into());
        assert_eq!(count(&config, &policy, &crate::affinity::Settings::load(&config).unwrap()), 4);
        config.insert(key.into(), "auto".into());
        assert_eq!(count(&config, &policy, &crate::affinity::Settings::load(&config).unwrap()), 1);
        config.insert(key.into(), "4096".into());
        assert_eq!(count(&config, &policy, &crate::affinity::Settings::load(&config).unwrap()), 1024.min(policy.slots()));
        config.insert("threading.set-cpu-affinity".into(), "no".into());
        assert_eq!(count(&config, &policy, &crate::affinity::Settings::load(&config).unwrap()), 1);
    }

}

#[cfg(test)]
mod queues;
