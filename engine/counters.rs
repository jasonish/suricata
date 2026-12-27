//! Per-worker named counters for decoder and stream events.
//! Counter IDs are local to one table. Merge workers by name because
//! events can be registered in different orders on each worker.
use indexmap::IndexMap;
use std::num::NonZeroUsize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Id(NonZeroUsize);

impl Id {
    pub fn index(self) -> usize { self.0.get() }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Counters(IndexMap<&'static str, u64>);

impl<const N: usize> From<[(&'static str, u64); N]> for Counters {
    fn from(values: [(&'static str, u64); N]) -> Self { Self(values.into()) }
}

impl Counters {
    /// Register a static event name or recover its existing one-based ID.
    /// A missing name cannot be registered.
    /// ```compile_fail,E0308
    /// let mut table = suricata::counters::Counters::default();
    /// table.register(None);
    /// ```
    pub fn register(&mut self, name: &'static str) -> Id {
        let entry = self.0.entry(name);
        let id = Id(NonZeroUsize::new(entry.index() + 1).unwrap());
        entry.or_default();
        id
    }

    /// Add to a slot returned by register on this table.
    pub fn add(&mut self, id: Id, value: u64) {
        let (_, slot) = self.0.get_index_mut(id.index() - 1).expect("counter ID outside this table");
        *slot = slot.wrapping_add(value);
    }

    pub fn increment(&mut self, name: &'static str) {
        let id = self.register(name);
        self.add(id, 1);
    }

    /// Copy the current values for publication. Zero is reserved so
    /// callers can index the snapshot directly with a registered ID.
    /// ```compile_fail,E0308
    /// let missing = None;
    /// suricata::counters::Counters::snapshot(missing);
    /// ```
    pub fn snapshot(&self) -> Vec<u64> {
        std::iter::once(0).chain(self.0.values().copied()).collect()
    }

    pub fn get(&self, name: &str) -> Option<u64> { self.0.get(name).copied() }

    pub fn iter(&self) -> impl Iterator<Item = (&'static str, u64)> + '_ {
        self.0.iter().map(|(&name, &value)| (name, value))
    }

    pub fn merge(&mut self, other: &Self) {
        for (name, count) in other.iter() {
            let id = self.register(name);
            self.add(id, count);
        }
    }
}

#[cfg(test)]
mod tests;
