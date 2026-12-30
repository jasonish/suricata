//! Match data connections to previously negotiated control transfers.
use super::{Flow, Replay, Rule, Selection, Sink, Stats, Storage};
use crate::decode::{Context, Packet};
use std::collections::BTreeMap;
use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

type Pair = (Context, IpAddr, IpAddr);

const MAX_PER_PAIR: usize = 10;
const MAX_PENDING: usize = 1024;
const TIMEOUT: i64 = 30;

fn pair(flow: &Flow) -> Pair {
    (flow.context, flow.src.min(flow.dst), flow.src.max(flow.dst))
}

const TRANSFER_COMMAND: usize = 32;
const DATA_STATE: usize = 104;
const STREAM_BUFFER: usize = 48;
const FILE_BLOCK: usize = 4096;
const FILENAME_MAX: usize = 4096;

// The command and filename outlive the control transaction. Move
// their reservation with the expectation, including across workers.
pub(super) struct Offer {
    pub(super) port: u16,
    pub(super) active: bool,
    command: &'static str,
    filename: Option<String>,
    storage: Storage,
}

impl Offer {
    pub(super) fn new(storage: &mut Storage, command: &'static str, port: u16, active: bool,
                      argument: &[u8]) -> Option<Self> {
        let mut transfer = storage.config.tracker();
        transfer.charge.account_allocated(TRANSFER_COMMAND);
        let name = match command {
            "LIST" | "NLST" | "MLSD" => None,
            "STOU" if argument.is_empty() => Some(b"<stou>".as_slice()),
            _ => Some(&argument[..argument.len().min(FILENAME_MAX - 1)]),
        };
        if let Some(data) = name {
            if !transfer.charge.grow(data.len() + 1) {
                storage.deny();
                return None
            }
        }
        let filename = name.map(|data| String::from_utf8_lossy(data).into_owned());
        Some(Self { port, active, command, filename, storage: transfer })
    }
}

struct Pending {
    owner: u64,
    source: IpAddr,
    port: u16,
    time: i64,
    transfer: Transfer,
}

impl Pending {
    fn matches(&self, flow: &Flow, directions: [bool; 2]) -> bool {
        self.source == flow.src && self.port == flow.ports[1] &&
            directions[usize::from(self.transfer.reverse)]
    }
}

#[derive(Default)]
struct Expectations {
    pairs: BTreeMap<Pair, Vec<Pending>>,
    count: usize,
}

// FTP control and data flows may be owned by different workers. Move
// a transfer exactly once and never hold the table lock across inspection,
// file output or any other work on the flow.
#[derive(Default)]
struct Table {
    pending: Mutex<Expectations>,
    count: AtomicUsize,
}

#[derive(Clone, Default)]
pub struct Shared(Arc<Table>);

impl Shared {
    fn update<R>(&self, f: impl FnOnce(&mut Expectations) -> R) -> R {
        let mut pending = self.0.pending.lock().unwrap_or_else(|e| e.into_inner());
        let result = f(&mut pending);
        self.0.count.store(pending.len(), Ordering::Release);
        result
    }

    pub fn len(&self) -> usize { self.0.count.load(Ordering::Acquire) }

    pub(super) fn insert(&self, flow: &Flow, offer: Offer) {
        self.update(|pending| pending.insert(flow, offer))
    }

    fn probing(&self, flow: &Flow) -> bool {
        self.len() != 0 && flow.transactions == 0 && flow.http.is_none() && flow.http2.is_none() &&
            flow.sip.is_none() && flow.ssh.is_none() && flow.smtp.is_none() && flow.tls.is_none()
    }

    pub(crate) fn offered(&self, flow: &Flow, reverse: bool) -> bool {
        if !self.probing(flow) || flow.transfer.is_some() { return false }
        let pending = self.0.pending.lock().unwrap_or_else(|e| e.into_inner());
        pending.pairs.get(&pair(flow)).is_some_and(|list|
            list.iter().any(|p| p.matches(flow, [!reverse, reverse])))
    }

    pub(crate) fn packet(&self, flow: &mut Flow, packet: &Packet, reverse: bool, inline: bool) -> bool {
        if flow.transfer.is_some() { return true }
        if !self.probing(flow) { return false }
        // The detector sees inline data immediately. In passive mode
        // the ACK delivers the peer's stream. A partial attempt must
        // not claim a transfer while a second connection can use it.
        let dir = usize::from(reverse);
        let directions = if flow.state() == "closed" && packet.header[13] & 1 == 0 {
            // The final ACK delivers both EOFs in passive mode. A
            // reset still closes only the stream in its own direction.
            if inline || packet.header[13] & 4 != 0 { [!reverse, reverse] } else { [true; 2] }
        } else if inline && !packet.payload.is_empty() {
            [!reverse, reverse]
        } else if !inline && (flow.progress[1 - dir].detection_bytes(&flow.progress[dir], false) > 0 ||
                flow.progress[dir].has_discarded_data()) {
            [reverse, !reverse]
        } else { return false };
        self.update(|pending| pending.attach(flow, directions))
    }

    pub(crate) fn timeout(&self, flow: &mut Flow) {
        if !self.probing(flow) || !flow.established() { return }
        // A negotiated but empty connection first reaches the detector
        // at stream EOF, even without a timeout rule or packet logger.
        let directions = [0, 1].map(|dir| crate::flow::needs_timeout(flow, dir, false));
        if directions != [false; 2] { self.update(|pending| pending.attach(flow, directions)); }
    }

    pub fn clean(&self, flow: &Flow) {
        if self.len() != 0 { self.update(|pending| pending.clean(flow)); }
    }
}

#[derive(Clone, Copy)]
struct Delivery {
    reverse: bool,
    number: u64,
    new_data: bool,
}

pub struct Transfer {
    storage: Storage,
    pub(crate) file_failed: bool,
    capacity: usize,
    bits: crate::hooks::Bits,
    pub parent: u64,
    pub command: &'static str,
    pub filename: Option<String>,
    pub reverse: bool,
    pub bytes: Vec<u8>,
    pub size: usize,
    pub closed: bool,
    pub stored: Option<crate::ranges::Stored>,
    pub magic: Option<String>,
    matched: Vec<(u32, u32)>,
    pub truncated: bool,
    pub file_sids: Vec<u32>,
    inspected: [bool; 2],
    pub(crate) pending_inspection: [bool; 2],
    hook_done: [bool; 2],
}

impl Expectations {
    fn insert(&mut self, flow: &Flow, offer: Offer) {
        let Offer { command, filename, port, active, storage } = offer;
        let source = if active { flow.dst } else { flow.src };
        let reverse = active ^ matches!(command, "LIST" | "NLST" | "MLSD" | "RETR");
        let key = pair(flow);
        let time = flow.end.timestamp();
        if self.count >= MAX_PENDING {
            self.pairs.retain(|_, list| {
                list.retain(|p| {
                    if time <= p.time + TIMEOUT { return true }
                    self.count -= 1;
                    false
                });
                !list.is_empty()
            });
            if self.count >= MAX_PENDING && !self.pairs.get(&key).is_some_and(|v| v.len() == MAX_PER_PAIR) {
                return
            }
        }
        let list = self.pairs.entry(key).or_default();
        if list.len() == MAX_PER_PAIR { list.pop(); } else { self.count += 1; }
        list.insert(0, Pending { owner: flow.id, source, port, time, transfer: Transfer {
            bits: Default::default(),
            storage, file_failed: false, capacity: 0, command, filename, reverse, parent: flow.public_id, bytes: Vec::new(), size: 0,
            inspected: [false; 2], pending_inspection: [false; 2], hook_done: [false; 2], magic: None, matched: Vec::new(), closed: false, stored: None, truncated: false, file_sids: Vec::new(),
        }});
    }

    pub fn attach(&mut self, flow: &mut Flow, directions: [bool; 2]) -> bool {
        if flow.transfer.is_some() { return true }
        if self.count == 0 || flow.transactions != 0 { return false }
        let key = pair(flow);
        let Some(list) = self.pairs.get_mut(&key) else { return false };
        // The reference consumes all matching entries, using the most
        // recent transfer. Expire nonmatches during the same lookup.
        let mut index = 0;
        while index < list.len() {
            let p = &list[index];
            if p.matches(flow, directions) {
                let pending = list.remove(index);
                self.count -= 1;
                flow.transfer.get_or_insert_with(|| Box::new(pending.transfer));
            } else if flow.end.timestamp() > p.time + TIMEOUT {
                list.remove(index);
                self.count -= 1;
            } else {
                index += 1;
            }
        }
        if list.is_empty() { self.pairs.remove(&key); }
        flow.transfer.is_some()
    }

    pub fn len(&self) -> usize { self.count }

    pub fn clean(&mut self, flow: &Flow) {
        let key = pair(flow);
        if let Some(list) = self.pairs.get_mut(&key) {
            let before = list.len();
            list.retain(|p| p.owner != flow.id);
            self.count -= before - list.len();
            if list.is_empty() { self.pairs.remove(&key); }
        }
    }
}

#[derive(Clone, Copy)]
pub struct Event<'a> {
    pub flow: &'a Flow,
    pub transfer: &'a Transfer,
    pub number: Option<u64>,
    pub alert: Option<(&'a Rule, bool)>,
    pub file: bool,
}

impl Transfer {
    // A FIN after discarded payload cannot close a partially delivered
    // file. A retransmission can still fill the missing tail before EOF.
    pub(crate) fn awaits_eof(&self, flow: &Flow) -> bool {
        if self.closed || self.truncated || self.size == 0 { return false }
        let side = &flow.progress[usize::from(self.reverse)];
        side.has_discarded_data() && side.isn().zip(side.wire_next()).is_some_and(|(isn, next)| {
            let delivered = isn.wrapping_add(1).wrapping_add(self.size as u32);
            next.wrapping_sub(delivered) as i32 > 0
        })
    }

    fn begin(&mut self, flow: &mut Flow, counts: &mut Stats) -> bool {
        if !self.storage.reserve(DATA_STATE) {
            counts.ftp_data_alloc += 1;
            counts.ftp_memcap += std::mem::take(&mut self.storage.denied);
            flow.parser_failure(counts, "ftp_data");
            self.closed = true;
            return false
        }
        flow.transactions = 1;
        true
    }

    fn extend_file(&mut self, bytes: &[u8]) -> bool {
        if self.capacity == 0 {
            if !self.storage.reserve(STREAM_BUFFER + FILE_BLOCK) { return false }
            self.capacity = FILE_BLOCK;
        }
        // In-order file data doubles the region up to 1 MiB of spare
        // capacity. If that fails, retry at the next block boundary.
        if self.size > self.capacity {
            let minimum = self.size.next_multiple_of(FILE_BLOCK);
            let target = minimum.max(self.capacity + self.capacity.min(1024 * 1024));
            if self.storage.reserve(target - self.capacity) {
                self.capacity = target;
            } else if target != minimum && self.storage.reserve(minimum - self.capacity) {
                self.capacity = minimum;
            } else { return false }
        }
        if self.size > self.bytes.capacity() {
            self.bytes.reserve_exact(self.capacity - self.bytes.len());
        }
        self.bytes.extend_from_slice(bytes);
        true
    }

    fn release_file(&mut self) {
        if self.capacity > 0 {
            self.storage.charge.release(STREAM_BUFFER + self.capacity);
            self.capacity = 0;
        }
        self.bytes = Vec::new();
    }

    fn consume(&mut self, bytes: &[u8]) -> usize {
        if self.file_failed || bytes.is_empty() { return bytes.len() }
        let first = self.size == 0;
        self.size += bytes.len();
        if self.filename.is_some() && !self.extend_file(bytes) {
            self.file_failed = true;
        }
        // The command remains charged while the file is opened.
        // The filename stays with the data state until teardown.
        if first { self.storage.charge.release(TRANSFER_COMMAND); }
        bytes.len()
    }

    fn check_file(&mut self, flow: &mut Flow, number: Option<u64>, counts: &mut Stats,
                  output: &mut impl Sink) -> io::Result<bool> {
        counts.ftp_memcap += std::mem::take(&mut self.storage.denied);
        if !self.file_failed { return Ok(true) }
        if !self.closed {
            self.closed = true;
            counts.ftp_data_errors += 1;
            // The transaction is already visible. Its unfinished
            // parser progress keeps the flow on the worker.
            self.pending_inspection = [true; 2];
            flow.parser_failure(counts, "ftp_data");
            // A failed open creates no file. A failed append reports
            // the partial file, including the length of that append.
            if self.capacity > 0 {
                output.transfer(Event { flow, transfer: self, number, alert: None, file: true })?;
            }
            if self.bits.log_enabled() && flow.log_tx(crate::app_proto::App::FtpData, 0) {
                output.transfer(Event { flow, transfer: self, number, alert: None, file: false })?;
            }
            self.release_file();
        }
        Ok(false)
    }

    fn command(&mut self, flow: &mut Flow, delivery: (bool, Option<u64>), complete: bool,
               rules: Selection<'_>, counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
        let (reverse, number) = delivery;
        let dir = usize::from(reverse);
        if self.size == 0 || self.hook_done[dir] { return Ok(()) }
        let prior = std::mem::replace(&mut self.inspected[dir], true);
        self.hook_done[dir] = complete;
        for rule in rules.ftp_data() {
            if !rule.command_only() || (prior && !rule.plain_hook()) ||
                    rule.hook().is_some_and(|min| min > usize::from(complete)) ||
                    !rule.matches_transfer(flow, self, reverse) { continue }
            if !rule.scoped_alert(flow, reverse, counts, 0, &self.bits) { continue }
            output.transfer(Event { flow, transfer: self, number, alert: Some((rule, reverse)), file: false })?;
        }
        Ok(())
    }

    fn emit(&mut self, flow: &mut Flow, delivery: Option<Delivery>, inline: bool, rules: Selection<'_>,
            counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
        if self.closed { return Ok(()) }
        let number = delivery.map(|p| p.number);
        self.closed = self.truncated || delivery.is_none() || flow.state() == "closed";
        if self.closed && self.size == 0 {
            // Traffic in the opposite direction can identify FTP data
            // without opening the expected file or binding its metadata.
            if self.bits.log_enabled() && flow.log_tx(crate::app_proto::App::FtpData, 0) {
                output.transfer(Event { flow, transfer: self, number, alert: None, file: false })?;
            }
            return Ok(())
        }
        // Inline file inspection sees the data on its original
        // packet. A partial file needs at least 512 bytes to identify.
        let inspect = self.closed || (inline && self.bytes.len() >= 512 &&
            delivery.is_some_and(|p| p.reverse == self.reverse));
        if inspect && self.magic.is_none() && self.filename.is_some() {
            self.magic = rules.ftp_data().find_map(|rule| rule.file_magic_group(flow.ports[1], self.reverse))
                .and_then(|db| crate::http::magic(&db, &self.bytes, self.closed));
        }
        if self.closed {
            flow.file_hashes = crate::rules::FileHashes::for_rules(rules.ftp_data().filter(|r| r.header.transfer));
        }
        let file_ready = self.size > 0 && self.filename.is_some() &&
            (self.closed || delivery.is_some_and(|p| p.reverse == self.reverse));
        if file_ready && self.file_sids.is_empty() {
            for rule in rules.ftp_data() {
                if !rule.filestore || !rule.matches_transfer(flow, self, self.reverse) { continue }
                self.file_sids.push(rule.sid);
                if rule.scoped_alert(flow, self.reverse, counts, 0, &self.bits) {
                    output.transfer(Event { flow, transfer: self, number, alert: Some((rule, self.reverse)), file: false })?;
                }
            }
        }
        if self.closed && self.filename.is_some() && self.size == self.bytes.len() &&
                (output.forced() || !self.file_sids.is_empty()) {
            use sha2::{Digest, Sha256};
            let digest = Sha256::digest(&self.bytes).into();
            match output.store_file(&digest, &self.bytes) {
                Ok(saved) => self.stored = saved.map(|id| crate::ranges::Stored { id, digest, written: true }),
                Err(err) => {
                    counts.store_errors += 1;
                    eprintln!("Error: file-store: {err}");
                }
            }
        }
        // File state and hashes are final when the closing ACK
        // delivers the completion hooks in its own direction.
        if inline && self.closed {
            if let Some(Delivery { reverse, number: n, .. }) = delivery {
                self.command(flow, (reverse, Some(n)), true, rules, counts, output)?;
                let groups = [false, true].map(|rev| rules.tcp_group(flow.ports[1], rev));
                self.pending_inspection = crate::rules::FinalInspection::inline_close(
                    groups, self.inspected, output.transaction_logs().ftp_data && self.bits.log_enabled() && flow.log_tx(crate::app_proto::App::FtpData, 0));
            }
        }
        // Passive reassembly inspects a command on the packet that
        // acknowledges the data. At EOF the client side flushes first.
        if !inline && self.size > 0 {
            let first = delivery.is_some_and(|p| p.reverse);
            for reverse in [first, !first] {
                if !self.closed && reverse != first { continue }
                if delivery.is_none() && !reverse && self.reverse && !self.inspected[1] { continue }
                self.command(flow, (reverse, number.or(Some(flow.last_packet))), true, rules, counts, output)?;
            }
        }
        for rule in rules.ftp_data() {
            if rule.filestore || rule.command_only() { continue }
            // Inspect the filename on the first delivery in the file's
            // direction. File contents, lengths and hashes wait for EOF.
            if !self.closed {
                let magic_ready = inspect && rule.magic_file.is_some() && self.magic.is_some();
                if rule.file_data() {
                    if !file_ready || self.bytes.len() < 32768 { continue }
                } else if !(magic_ready || file_ready && rule.transfer_name_only()) { continue }
            } else if inline && rule.transaction_payload() && !delivery.is_some_and(|p| p.new_data) {
                // The inline delivery already inspected the raw data.
                // A final empty ACK cannot start another stream match.
                continue
            }
            let key = (rule.gid, rule.sid);
            let reverse = self.reverse;
            if self.matched.contains(&key) || !rule.matches_transfer(flow, self, reverse) { continue }
            if !self.closed { self.matched.push(key); }
            if rule.scoped_alert(flow, reverse, counts, 0, &self.bits) {
                output.transfer(Event { flow, transfer: self, number, alert: Some((rule, reverse)), file: false })?;
            }
        }
        if self.closed {
            if self.filename.is_some() {
                output.transfer(Event { flow, transfer: self, number, alert: None, file: true })?;
            }
            if self.bits.log_enabled() && flow.log_tx(crate::app_proto::App::FtpData, 0) {
                output.transfer(Event { flow, transfer: self, number, alert: None, file: false })?;
            }
            self.release_file();
        }
        Ok(())
    }
}

pub fn packet(flow: &mut Flow, packet: &Packet, reverse: bool, replay: &Replay,
              rules: Selection<'_>, counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
    let mut transfer = flow.transfer.take().unwrap();
    if !transfer.closed {
        // A negotiated port alone does not start a transaction. The
        // detector sees both directions even if only one carries a file.
        // Passive delivery can acknowledge an entire missing prefix.
        // The expectation identifies the data channel even if there
        // are no file bytes to bind to the control transaction.
        if flow.transactions == 0 && (flow.had_payload ||
                !replay.inline && flow.progress[usize::from(reverse)].has_discarded_data()) {
            counts.ftp_data_flows += 1;
            if !transfer.begin(flow, counts) {
                flow.transfer = Some(transfer);
                return Ok(())
            }
        }
        if flow.transactions == 0 {
            if flow.state() == "closed" && packet.header[13] & 1 == 0 {
                counts.ftp_data_flows += 1;
                transfer.closed = true;
                // A reset only flushes the stream in its own direction.
                if packet.header[13] & 4 == 0 || reverse == transfer.reverse {
                    flow.detection.empty_transfer();
                    flow.detection.account_failure(false, counts);
                }
            }
            flow.transfer = Some(transfer);
            return Ok(())
        }
        let stream = flow.streams[usize::from(transfer.reverse)].get_or_insert_with(|| Box::new(replay.budget.stream()));
        stream.observe("ftp-data", replay, rules.rules);
        if output.forced() || !transfer.file_sids.is_empty() {
            stream.file_depth(output.file_depth());
        }
        let before = transfer.size;
        if transfer.reverse == reverse { stream.accept(packet); }
        transfer.truncated |= stream.at_depth();
        if replay.inline || reverse != transfer.reverse && packet.header[13] & 16 != 0 {
            let ack = (!replay.inline).then(|| u32::from_be_bytes(packet.header[8..12].try_into().unwrap()));
            stream.feed(ack, |bytes| transfer.consume(bytes));
        }
        if !transfer.check_file(flow, Some(counts.packets), counts, output)? {
            flow.transfer = Some(transfer);
            return Ok(())
        }
        // Inline inspection advances on data, not on a bare peer ACK.
        // The opposite direction can still match on a later EOF packet.
        if replay.inline && !packet.payload.is_empty() && flow.state() != "closed" {
            transfer.command(flow, (reverse, Some(counts.packets)), false, rules, counts, output)?;
        }
        if flow.state() != "closed" || (packet.header[13] & 1 == 0 &&
                (replay.inline || !transfer.awaits_eof(flow))) {
            let delivery = Delivery { reverse, number: counts.packets, new_data: transfer.size > before };
            transfer.emit(flow, Some(delivery), replay.inline, rules, counts, output)?;
            if replay.firewall && transfer.closed {
                transfer.pending_inspection[usize::from(!reverse)] = true;
            }
        }
    }
    flow.transfer = Some(transfer);
    Ok(())
}

pub fn finish(flow: &mut Flow, inline: bool, rules: Selection<'_>, counts: &mut Stats, output: &mut impl Sink) -> io::Result<()> {
    if flow.firewall.blocked { return Ok(()) }
    if let Some(mut transfer) = flow.transfer.take() {
        if flow.transactions == 0 && !transfer.closed {
            counts.ftp_data_flows += 1;
            if flow.had_payload && !transfer.begin(flow, counts) { return Ok(()) }
        }
        if flow.transactions == 0 {
            if !transfer.closed && flow.established() {
                flow.detection.empty_transfer();
                output.anomaly(flow, None, transfer.reverse, "unknown",
                    "APPLAYER_WRONG_DIRECTION_FIRST_DATA", 0)?;
            }
            return Ok(())
        }
        if let Some(stream) = &mut flow.streams[usize::from(transfer.reverse)] {
            stream.feed(None, |bytes| transfer.consume(bytes));
        }
        if !transfer.check_file(flow, None, counts, output)? {
            flow.transfer = Some(transfer);
            return Ok(())
        }
        if !inline && transfer.awaits_eof(flow) { transfer.truncated = true; }
        if inline {
            for reverse in [false, true] {
                transfer.command(flow, (reverse, None), true, rules, counts, output)?;
            }
        }
        transfer.emit(flow, None, inline, rules, counts, output)?;
        flow.transfer = Some(transfer);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::legacy::tcp_flow;
    use crate::ftp::{Config, Transaction};

    fn offer(tx: &Transaction, port: u16, active: bool) -> Offer {
        let mut storage = Config::load(&Default::default()).unwrap().tracker();
        Offer::new(&mut storage, tx.command.unwrap(), port, active, tx.argument()).unwrap()
    }

    #[test]
    fn only_an_eligible_direction_consumes_the_pending_transfer() {
        let state = Shared::default();
        let tx = Transaction { command: Some("RETR"), ..Default::default() };
        state.insert(&tcp_flow(21), offer(&tx, 6000, false));
        let mut attempt = tcp_flow(6000);
        assert!(state.offered(&attempt, true));
        assert!(!state.offered(&attempt, false));
        assert!(!state.offered(&tcp_flow(6001), true));
        let mut syn = attempt.endpoint_packet(false);
        let mut header = [0; 20];
        header[13] = 2;
        syn.header = &header;
        assert!(!state.packet(&mut attempt, &syn, false, false));
        assert!(!state.update(|pending| pending.attach(&mut attempt, [true, false])));
        assert_eq!(state.len(), 1);
        assert!(attempt.transfer.is_none());

        let mut data = tcp_flow(6000);
        assert!(state.update(|pending| pending.attach(&mut data, [false, true])));
        assert!(!state.offered(&attempt, true));
        assert_eq!(data.transfer.as_ref().unwrap().command, "RETR");
        assert_eq!(state.len(), 0);
        assert!(!state.update(|pending| pending.attach(&mut attempt, [true; 2])));
    }

    #[test]
    fn newest_expectation_wins_and_parent_cleanup_is_scoped() {
        let mut state = Expectations::default();
        let control = tcp_flow(21);
        let mut other = tcp_flow(21);
        other.id += 1;
        let mut tx = Transaction { command: Some("RETR"), ..Default::default() };
        for port in 6000..=6010 { state.insert(&control, offer(&tx, port, false)); }
        assert_eq!(state.len(), MAX_PER_PAIR);
        assert!(!state.attach(&mut tcp_flow(6000), [true; 2]));
        tx.command = Some("STOR");
        state.insert(&other, offer(&tx, 6010, false));
        let mut data = tcp_flow(6010);
        assert!(state.attach(&mut data, [true; 2]));
        assert_eq!(data.transfer.as_ref().unwrap().command, "STOR");
        assert_eq!(state.len(), MAX_PER_PAIR - 2);
        state.insert(&other, offer(&tx, 6011, false));
        state.clean(&control);
        assert_eq!(state.len(), 1);
        assert!(state.attach(&mut tcp_flow(6011), [true; 2]));
        assert_eq!(state.len(), 0);
        assert!(state.pairs.is_empty());
    }

    #[test]
    fn a_retransmitted_tail_can_complete_a_passive_file() {
        let mut state = Expectations::default();
        let tx = Transaction { command: Some("RETR"), ..Default::default() };
        state.insert(&tcp_flow(21), offer(&tx, 6000, false));
        let mut data = tcp_flow(6000);
        assert!(state.attach(&mut data, [true; 2]));
        let mut transfer = data.transfer.take().unwrap();
        // Use a wrapping sequence number and a discarded segment in
        // the other direction before losing the end of this file.
        data.progress[1].restart(u32::MAX - 4);
        data.progress[1].observe(u32::MAX - 3, false, 8);
        data.progress[0].discarded();
        transfer.consume(b"abcd");
        assert!(!transfer.awaits_eof(&data));
        data.progress[1].discarded();
        assert!(transfer.awaits_eof(&data));
        transfer.consume(b"efgh");
        assert!(!transfer.awaits_eof(&data));
    }

    #[test]
    fn only_named_transfers_expose_file_attributes() {
        let name = Rule::parse(r#"drop ftp-data any any -> any any (file.name; content:".txt"; sid:1;)"#).unwrap();
        let size = Rule::parse("pass ftp-data any any -> any any (filesize:>0; sid:2;)").unwrap();
        assert!(name.transfer_name_only());
        assert!(!size.transfer_name_only());
        for command in ["RETR", "LIST"] {
            let tx = Transaction { command: Some(command),
                request_line: format!("{command} test.txt\0").into_bytes(), ..Default::default() };
            let mut state = Expectations::default();
            state.insert(&tcp_flow(21), offer(&tx, 6000, false));
            let mut data = tcp_flow(6000);
            assert!(state.attach(&mut data, [true; 2]));
            let mut transfer = data.transfer.take().unwrap();
            transfer.consume(b"sample");
            assert_eq!(name.matches_transfer(&data, &transfer, true), command == "RETR");
            assert!(!size.matches_transfer(&data, &transfer, true));
            transfer.closed = true;
            assert_eq!(size.matches_transfer(&data, &transfer, true), command == "RETR");
        }
    }

    #[test]
    fn workers_claim_a_transfer_only_once() {
        let shared = Shared::default();
        let tx = Transaction { command: Some("RETR"), ..Default::default() };
        shared.insert(&tcp_flow(21), offer(&tx, 5010, false));
        assert_eq!(shared.len(), 1);
        let results = std::thread::scope(|scope| {
            let claims = (0..4).map(|_| {
                let reader = shared.clone();
                scope.spawn(move || {
                    let mut data = tcp_flow(5010);
                    let mut packet = data.endpoint_packet(true);
                    packet.payload = b"file";
                    let attached = reader.packet(&mut data, &packet, true, true);
                    assert_eq!(attached, reader.packet(&mut data, &packet, true, true));
                    attached
                })
            }).collect::<Vec<_>>();
            claims.into_iter().map(|claim| claim.join().unwrap()).filter(|&v| v).count()
        });
        assert_eq!(results, 1);
        assert_eq!(shared.len(), 0);
        shared.insert(&tcp_flow(21), offer(&tx, 5009, false));
        shared.clone().clean(&tcp_flow(21));
        assert_eq!(shared.len(), 0);
    }

    #[test]
    fn timeout_on_nonmatching_lookup_uses_whole_seconds() {
        let mut state = Expectations::default();
        let tx = Transaction { command: Some("LIST"), ..Default::default() };
        state.insert(&tcp_flow(21), offer(&tx, 5000, false));
        let mut probe = tcp_flow(5001);
        probe.end += chrono::TimeDelta::milliseconds(30999);
        assert!(!state.attach(&mut probe, [true; 2]));
        assert_eq!(state.len(), 1);
        probe.end += chrono::TimeDelta::milliseconds(1);
        assert!(!state.attach(&mut probe, [true; 2]));
        assert_eq!(state.len(), 0);
    }
}
