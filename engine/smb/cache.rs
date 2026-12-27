//! Per-connection SMB lookup tables. Capacity is an entry limit, not
//! an instruction to allocate storage for every possible handle.
use std::collections::{BTreeMap, BTreeSet};

pub(super) struct Cache<K, V> {
    capacity: usize,
    clock: u64,
    entries: BTreeMap<K, (u64, V)>,
    order: BTreeSet<(u64, K)>,
}

impl<K: Copy + Ord, V> Cache<K, V> {
    pub(super) fn new(capacity: usize) -> Self {
        Self { capacity, clock: 0, entries: BTreeMap::new(), order: BTreeSet::new() }
    }

    pub(super) fn contains_key(&self, key: &K) -> bool { self.entries.contains_key(key) }

    pub(super) fn peek(&self, key: &K) -> Option<&V> {
        self.entries.get(key).map(|(_, value)| value)
    }

    pub(super) fn get(&mut self, key: &K) -> Option<&V> {
        let (age, value) = self.entries.get_mut(key)?;
        self.order.remove(&(*age, *key));
        self.clock += 1;
        *age = self.clock;
        self.order.insert((*age, *key));
        Some(value)
    }

    pub(super) fn insert(&mut self, key: K, value: V) {
        if self.capacity == 0 { return }
        if let Some((age, _)) = self.entries.remove(&key) {
            self.order.remove(&(age, key));
        } else if self.entries.len() == self.capacity {
            let (_, oldest) = self.order.pop_first().unwrap();
            self.entries.remove(&oldest);
        }
        self.clock += 1;
        self.entries.insert(key, (self.clock, value));
        self.order.insert((self.clock, key));
    }

    pub(super) fn remove(&mut self, key: &K) -> Option<V> {
        let (age, value) = self.entries.remove(key)?;
        self.order.remove(&(age, *key));
        Some(value)
    }

    pub(super) fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn least_recently_used_entry_ignores_key_order() {
        let mut cache = Cache::new(2);
        cache.insert(5, "a");
        cache.insert(42, "b");
        assert_eq!(cache.get(&5), Some(&"a"));
        cache.insert(2, "c");
        assert_eq!(cache.remove(&42), None);
        cache.insert(5, "d");
        cache.insert(77, "e");
        assert_eq!(cache.remove(&2), None);
        assert_eq!(cache.remove(&5), Some("d"));
        cache.clear();
        assert!(cache.entries.is_empty() && cache.order.is_empty());
    }

    #[test]
    fn capacity_does_not_allocate_until_first_insert() {
        let mut cache = Cache::new(usize::MAX);
        cache.insert(1, 1);
        assert_eq!(cache.remove(&1), Some(1));
        let mut empty = Cache::new(0);
        empty.insert(2, 2);
        assert_eq!(empty.get(&2), None);
    }
}
