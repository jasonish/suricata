//! Path-compressed binary radix trees for host and network lookups.
//! IPv4 and IPv6 have separate roots. Both use the most significant bit
//! first, so a default route is just a node with a zero-length prefix.
use ipnet::IpNet;
use std::net::IpAddr;

type Link<T> = Option<Box<Node<T>>>;

struct Node<T> {
    bits: u128,
    width: u8,
    value: Option<T>,
    children: [Link<T>; 2],
}

pub(crate) struct Tree<T> {
    roots: [Link<T>; 2],
}

impl<T> Default for Tree<T> {
    fn default() -> Self { Self { roots: [None, None] } }
}

fn key(address: IpAddr) -> (usize, u128) {
    match address {
        IpAddr::V4(ip) => (0, u128::from(u32::from(ip)) << 96),
        IpAddr::V6(ip) => (1, u128::from(ip)),
    }
}

fn branch(bits: u128, width: u8) -> usize {
    debug_assert!(width < 128);
    ((bits >> (127 - width)) & 1) as usize
}

impl<T> Node<T> {
    fn new(bits: u128, width: u8, value: Option<T>) -> Box<Self> {
        Box::new(Self { bits, width, value, children: [None, None] })
    }

    fn common(&self, bits: u128) -> u8 {
        ((self.bits ^ bits).leading_zeros() as u8).min(self.width)
    }

    // There is at most one branch point per bit. Only a divergence
    // needs a new intermediate node. Exact duplicates retain the
    // already registered value and leave both subtrees untouched.
    fn insert(slot: &mut Link<T>, bits: u128, width: u8, value: T) -> bool {
        let Some(node) = slot else {
            *slot = Some(Self::new(bits, width, Some(value)));
            return true
        };
        let shared = node.common(bits).min(width);
        if shared == node.width {
            if shared == width {
                if node.value.is_some() { return false }
                node.value = Some(value);
                return true
            }
            return Self::insert(&mut node.children[branch(bits, shared)], bits, width, value)
        }

        let old = branch(node.bits, shared);
        let mut parent = Self::new(bits, shared, None);
        parent.children[old] = slot.take();
        if width == shared {
            parent.value = Some(value);
        } else {
            parent.children[1 - old] = Some(Self::new(bits, width, Some(value)));
        }
        *slot = Some(parent);
        true
    }

    // The runtime builds immutable policy tables. Unit tests also
    // exercise removal and compaction of the original mutable tree.
    #[cfg(test)]
    fn remove(slot: &mut Link<T>, bits: u128, width: u8) -> Option<T> {
        let node = slot.as_mut()?;
        if node.width > width || node.common(bits) != node.width { return None }
        let value = if node.width == width {
            node.value.take()?
        } else {
            Self::remove(&mut node.children[branch(bits, node.width)], bits, width)?
        };
        if node.value.is_none() && node.children.iter().any(Option::is_none) {
            *slot = node.children[0].take().or_else(|| node.children[1].take());
        }
        Some(value)
    }
}

impl<T> Tree<T> {
    pub(crate) fn is_empty(&self) -> bool { self.roots.iter().all(Option::is_none) }

    pub(crate) fn insert(&mut self, net: IpNet, value: T) -> bool {
        let (family, bits) = key(net.network());
        Node::insert(&mut self.roots[family], bits, net.prefix_len(), value)
    }

    pub(crate) fn longest(&self, address: IpAddr) -> Option<&T> {
        let (family, bits) = key(address);
        let mut current = self.roots[family].as_deref();
        let mut best = None;
        while let Some(node) = current {
            if node.common(bits) < node.width { break }
            if let Some(value) = &node.value { best = Some(value); }
            if node.width == 128 { break }
            current = node.children[branch(bits, node.width)].as_deref();
        }
        best
    }

    #[cfg(test)]
    fn exact(&self, net: IpNet) -> Option<&T> {
        let (family, bits) = key(net.network());
        let mut current = self.roots[family].as_deref();
        while let Some(node) = current {
            if node.width > net.prefix_len() || node.common(bits) < node.width { break }
            if node.width == net.prefix_len() { return node.value.as_ref() }
            current = node.children[branch(bits, node.width)].as_deref();
        }
        None
    }

    #[cfg(test)]
    fn remove(&mut self, net: IpNet) -> Option<T> {
        let (family, bits) = key(net.network());
        Node::remove(&mut self.roots[family], bits, net.prefix_len())
    }
}

#[cfg(test)]
mod legacy;

#[test]
fn mixed_families_match_a_linear_prefix_search() {
    use std::collections::BTreeMap;
    use std::collections::btree_map::Entry;
    use std::net::{Ipv4Addr, Ipv6Addr};

    let mut oracle = BTreeMap::new();
    let mut tree = Tree::default();
    let mut state = 0x89ac_9635_d216_8ef2u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let address = |n: u64| {
        if n & 1 == 0 {
            IpAddr::V4(Ipv4Addr::from((n >> 32) as u32))
        } else {
            IpAddr::V6(Ipv6Addr::from((u128::from(n) << 64) | u128::from(n.rotate_left(11))))
        }
    };
    for i in 0..1024 {
        let ip = address(next());
        let limit = if ip.is_ipv4() { 33 } else { 129 };
        let net = IpNet::new(ip, (next() % limit) as u8).unwrap();
        if let Entry::Vacant(e) = oracle.entry(net.trunc()) {
            assert!(tree.insert(net, i));
            e.insert(i);
        } else {
            assert!(!tree.insert(net, i));
        }
        if i % 3 == 0 {
            let index = next() as usize % oracle.len();
            let network = *oracle.keys().nth(index).unwrap();
            assert_eq!(tree.remove(network), oracle.remove(&network));
            assert_eq!(tree.remove(network), None);
        }
        for query in [ip, address(next()), net.network()] {
            let expected = oracle.iter().filter(|(key, _)| key.contains(&query))
                .max_by_key(|(key, _)| key.prefix_len()).map(|(_, value)| value);
            assert_eq!(tree.longest(query), expected);
        }
    }
    for (net, value) in oracle { assert_eq!(tree.remove(net), Some(value)); }
    assert!(tree.is_empty());
}
