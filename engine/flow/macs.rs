//! Flow-local Ethernet addresses. Keep the first pair available without
//! allocating either side's history. The memory charge follows the flow
//! when a UDP record is compacted, expanded or handed off for final output.
use crate::memory::{Charge, Pool};

type Address = [u8; 6];
const MAX: usize = 10;
const HISTORY: usize = MAX * size_of::<Address>();
// Logical base charge in the reference release on 64-bit platforms.
const BASE: usize = 56;

pub(super) struct Set {
    first: [Address; 2],
    extra: [Option<Box<[Address; MAX - 1]>>; 2],
    counts: [u8; 2],
    charge: Charge,
}

impl Set {
    fn new(pool: &Pool, available: usize) -> Option<Box<Self>> {
        if available < BASE { return None }
        Some(Box::new(Self { first: [[0; 6]; 2], extra: [None, None], counts: [0, 0],
            charge: pool.claim(BASE)? }))
    }

    fn insert(&mut self, dir: usize, addr: Address, available: &mut usize) -> Option<u64> {
        let count = usize::from(self.counts[dir]);
        if count == 0 {
            self.first[dir] = addr;
        } else {
            if count == MAX || self.first[dir] == addr { return None }
            if self.extra[dir].is_none() {
                if *available < HISTORY || !self.charge.grow(HISTORY) { return None }
                self.extra[dir] = Some(Box::new([[0; 6]; MAX - 1]));
                *available -= HISTORY;
            }
            let extra = self.extra[dir].as_mut().unwrap();
            if extra[..count - 1].contains(&addr) { return None }
            extra[count - 1] = addr;
        }
        self.counts[dir] += 1;
        Some(self.counts[dir].into())
    }

    fn addresses(&self, dir: usize) -> impl Iterator<Item = &Address> {
        std::iter::once(&self.first[dir]).chain(self.extra[dir].iter().flat_map(|v| v.iter()))
            .take(usize::from(self.counts[dir]))
    }

    pub(super) fn swap(&mut self) {
        self.first.swap(0, 1);
        self.extra.swap(0, 1);
        self.counts.swap(0, 1);
    }
}

pub(crate) struct Observation {
    pub addresses: [Address; 2],
    pub added: [u64; 2],
}

impl Observation {
    pub(crate) fn from_frame(link: u32, frame: &[u8]) -> Option<Self> {
        if link != 1 || frame.len() < 14 { return None }
        Some(Self { addresses: [frame[6..12].try_into().unwrap(), frame[..6].try_into().unwrap()],
            added: [0; 2] })
    }
}

impl super::Flow {
    pub(crate) fn macs(&self) -> Option<[Address; 2]> { self.macs.as_ref().map(|set| set.first) }

    pub fn mac_addresses(&self, dir: usize) -> impl Iterator<Item = &Address> {
        self.macs.iter().flat_map(move |set| set.addresses(dir))
    }

    pub(super) fn observe_macs(&mut self, packet: &mut Observation, reverse: bool,
                              pool: &Pool, mut available: usize) {
        if self.macs.is_none() {
            self.macs = Set::new(pool, available);
            available = available.saturating_sub(BASE);
        }
        let Some(set) = self.macs.as_mut() else { return };
        for dir in 0..2 {
            let wire = dir ^ usize::from(reverse);
            if let Some(count) = set.insert(dir, packet.addresses[wire], &mut available) {
                packet.added[wire] = count;
            }
        }
    }
}

#[cfg(test)]
mod legacy;
