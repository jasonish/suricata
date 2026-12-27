//! Typed logger state, owned by one plugin context. Declare the old
//! registered storage slots as fields on the corresponding value type.
//! Use Option for a slot that has not yet been allocated. Values are
//! dropped on removal or when the logger closes.
use crate::api::{Observation, DNS, FLOW_END, FLOW_START, FLOW_UPDATE};
use std::collections::HashMap;
use std::net::IpAddr;

/// Direction-independent addresses, without ports.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct IpPair([IpAddr; 2]);

impl IpPair {
    pub fn new(a: IpAddr, b: IpAddr) -> Self { Self([a.min(b), a.max(b)]) }

    pub fn addresses(self) -> [IpAddr; 2] { self.0 }
}

/// Allocate one storage set in each logger's open function. Host and pair
/// lifetimes are independent of flow lifetimes. Remove expired entries
/// according to the plugin's own retention policy.
pub struct Storage<F = (), H = (), P = (), W = ()> {
    pub worker: W,
    pub flows: HashMap<u64, F>,
    pub hosts: HashMap<IpAddr, H>,
    pub pairs: HashMap<IpPair, P>,
}

impl<F, H, P, W: Default> Default for Storage<F, H, P, W> {
    fn default() -> Self { Self::new(W::default()) }
}

impl<F, H, P, W> Storage<F, H, P, W> {
    pub fn new(worker: W) -> Self {
        Self { worker, flows: HashMap::new(), hosts: HashMap::new(), pairs: HashMap::new() }
    }

    /// Initialize on FLOW_START, reuse on updates and DNS transactions,
    /// and remove before delivering the final observation. No row is
    /// created for a raw packet or an update without a start.
    pub fn on_flow<R>(&mut self, event: &Observation, init: impl FnOnce() -> F,
                      visit: impl FnOnce(&mut F) -> R) -> Option<R> {
        let id = event.flow_id;
        match event.kind {
            FLOW_START => Some(visit(self.flows.entry(id).insert_entry(init()).get_mut())),
            FLOW_UPDATE | DNS => self.flows.get_mut(&id).map(visit),
            FLOW_END => self.flows.remove(&id).map(|mut row| visit(&mut row)),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests;
