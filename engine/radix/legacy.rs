//! Network operations and lookup results from util-radix4-tree.c and
//! util-radix6-tree.c. Match nodes by their canonical prefix and value.
use super::*;

fn ip(address: &str) -> IpAddr { address.parse().unwrap() }

fn net(address: &str) -> IpNet {
    address.parse().unwrap_or_else(|_| IpNet::from(ip(address)))
}

fn add(tree: &mut Tree<IpNet>, text: &str) {
    let network = net(text);
    // Keep the original address as user data. Two differently written
    // /96 networks in ipv6_12 refer to the same node. The first
    // registration must remain associated with the canonical key.
    let previous = tree.exact(network).copied();
    assert_eq!(tree.insert(network, network), previous.is_none());
    assert_eq!(tree.exact(network), Some(&previous.unwrap_or(network)));
}

fn remove(tree: &mut Tree<IpNet>, text: &str) {
    let network = net(text);
    let expected = tree.exact(network).copied();
    assert_eq!(tree.remove(network), expected);
    assert!(tree.exact(network).is_none());
}

#[test]
fn ipv4_03() {
    let mut tree = Tree::default();
    add(&mut tree, "192.168.1.1");
    add(&mut tree, "192.168.1.2");
    add(&mut tree, "192.167.1.3");
    add(&mut tree, "192.167.1.4");
    add(&mut tree, "192.167.1.4");
    assert!(tree.exact(net("192.168.1.6")).is_none());
    assert!(tree.exact(net("192.167.1.4")).is_some());
    add(&mut tree, "220.168.1.2");
    add(&mut tree, "192.168.1.5");
    add(&mut tree, "192.168.1.18");
    assert!(tree.exact(net("192.168.1.3")).is_none());
    assert!(tree.exact(net("127.234.2.62")).is_none());
    assert!(tree.exact(net("192.168.1.1")).is_some());
    assert!(tree.exact(net("192.168.1.5")).is_some());
    assert!(tree.exact(net("192.168.1.2")).is_some());
    assert!(tree.exact(net("192.167.1.3")).is_some());
    assert!(tree.exact(net("192.167.1.4")).is_some());
    assert!(tree.exact(net("220.168.1.2")).is_some());
    assert!(tree.exact(net("192.168.1.18")).is_some());
}

#[test]
fn ipv4_04() {
    let mut tree = Tree::default();
    add(&mut tree, "192.168.1.1");
    add(&mut tree, "192.168.1.2");
    add(&mut tree, "192.167.1.3");
    add(&mut tree, "192.167.1.4");
    add(&mut tree, "220.168.1.2");
    add(&mut tree, "192.168.1.5");
    add(&mut tree, "192.168.1.18");
    remove(&mut tree, "192.168.1.1");
    remove(&mut tree, "192.167.1.3");
    remove(&mut tree, "192.167.1.4");
    remove(&mut tree, "192.168.1.18");
    assert!(tree.exact(net("192.167.1.1")).is_none());
    assert!(tree.exact(net("192.168.1.2")).is_some());
    remove(&mut tree, "192.167.1.3");
    remove(&mut tree, "220.168.1.2");
    assert!(tree.exact(net("192.168.1.5")).is_some());
    assert!(tree.exact(net("192.168.1.2")).is_some());
    remove(&mut tree, "192.168.1.2");
    remove(&mut tree, "192.168.1.5");
    assert!(tree.is_empty());
}

#[test]
fn ipv4_09() {
    let mut tree = Tree::default();
    add(&mut tree, "192.168.1.1");
    add(&mut tree, "192.168.1.2");
    add(&mut tree, "192.167.1.3");
    add(&mut tree, "192.167.1.4");
    add(&mut tree, "220.168.1.2");
    add(&mut tree, "192.168.1.5");
    add(&mut tree, "192.168.1.18");
    add(&mut tree, "192.168.0.0/16");
    add(&mut tree, "192.171.128.0/24");
    add(&mut tree, "192.171.192.0/18");
    add(&mut tree, "192.175.0.0/16");
    assert!(tree.exact(net("192.168.1.6")).is_none());
    assert!(tree.exact(net("192.170.1.6")).is_none());
    assert!(tree.longest(ip("192.171.128.145")).is_some());
    assert!(tree.exact(net("192.171.64.6")).is_none());
    assert!(tree.exact(net("192.171.191.6")).is_none());
    assert!(tree.longest(ip("192.171.224.6")).is_some());
    assert!(tree.exact(net("192.171.224.6")).is_none());
    assert!(tree.longest(ip("192.175.224.6")).is_some());
}

#[test]
fn ipv4_10() {
    let mut tree = Tree::default();
    add(&mut tree, "253.192.0.0/16");
    add(&mut tree, "253.192.235.0/24");
    add(&mut tree, "192.167.0.0/16");
    add(&mut tree, "192.167.1.4");
    add(&mut tree, "220.168.0.0/16");
    add(&mut tree, "253.224.1.5");
    add(&mut tree, "192.168.0.0/16");
    add(&mut tree, "192.171.128.0/24");
    add(&mut tree, "192.171.128.45");
    add(&mut tree, "192.171.0.0/18");
    add(&mut tree, "192.175.0.0/16");
    assert_eq!(tree.longest(ip("192.171.128.53")), Some(&net("192.171.128.0/24")));
    assert_eq!(tree.exact(net("192.171.128.45")), Some(&net("192.171.128.45")));
    assert_eq!(tree.longest(ip("192.171.128.45")), Some(&net("192.171.128.45")));
    assert_eq!(tree.longest(ip("192.171.128.78")), Some(&net("192.171.128.0/24")));
    remove(&mut tree, "192.171.128.0/24");
    assert!(tree.longest(ip("192.171.128.78")).is_none());
    assert!(tree.longest(ip("192.171.127.78")).is_none());
}

#[test]
fn ipv4_11() {
    let mut tree = Tree::default();
    add(&mut tree, "253.192.0.0/16");
    add(&mut tree, "253.192.235.0/24");
    add(&mut tree, "192.167.0.0/16");
    add(&mut tree, "192.167.1.4");
    add(&mut tree, "220.168.0.0/16");
    add(&mut tree, "253.224.1.5");
    add(&mut tree, "192.168.0.0/16");
    add(&mut tree, "192.171.128.0/24");
    add(&mut tree, "192.171.128.45");
    add(&mut tree, "192.171.0.0/18");
    add(&mut tree, "192.175.0.0/16");
    add(&mut tree, "0.0.0.0/0");
    assert!(tree.longest(ip("192.171.128.53")).is_some());
    assert!(tree.longest(ip("192.171.128.45")).is_some());
    assert!(tree.longest(ip("192.171.128.78")).is_some());
    assert_eq!(tree.longest(ip("192.171.127.78")), Some(&net("0.0.0.0/0")));
    assert_eq!(tree.longest(ip("1.1.1.1")), Some(&net("0.0.0.0/0")));
    assert_eq!(tree.longest(ip("192.255.254.25")), Some(&net("0.0.0.0/0")));
    assert_eq!(tree.longest(ip("169.255.254.25")), Some(&net("0.0.0.0/0")));
    assert_eq!(tree.longest(ip("0.0.0.0")), Some(&net("0.0.0.0/0")));
    assert!(tree.exact(net("253.224.1.5")).is_some());
    assert_ne!(tree.exact(net("253.224.1.5")), Some(&net("0.0.0.0/0")));
    assert!(tree.longest(ip("245.63.62.121")).is_some());
    assert_eq!(tree.longest(ip("245.63.62.121")), Some(&net("0.0.0.0/0")));
    assert!(tree.longest(ip("253.224.1.6")).is_some());
    assert_eq!(tree.longest(ip("253.224.1.6")), Some(&net("0.0.0.0/0")));
    remove(&mut tree, "0.0.0.0/0");
    assert!(tree.longest(ip("253.224.1.6")).is_none());
    assert!(tree.longest(ip("192.171.127.78")).is_none());
    assert!(tree.longest(ip("1.1.1.1")).is_none());
    assert!(tree.longest(ip("192.255.254.25")).is_none());
    assert!(tree.longest(ip("169.255.254.25")).is_none());
    assert!(tree.longest(ip("0.0.0.0")).is_none());
}

#[test]
fn ipv4_12() {
    let mut tree = Tree::default();
    add(&mut tree, "253.192.0.0/16");
    add(&mut tree, "253.192.235.0/24");
    add(&mut tree, "192.167.0.0/16");
    add(&mut tree, "192.167.1.4");
    add(&mut tree, "220.168.0.0/16");
    add(&mut tree, "253.224.1.5");
    add(&mut tree, "192.168.0.0/16");
    add(&mut tree, "192.171.128.0/24");
    add(&mut tree, "192.171.128.45");
    add(&mut tree, "192.171.0.0/18");
    add(&mut tree, "225.175.21.228/32");
    assert_eq!(tree.longest(ip("192.171.128.53")), Some(&net("192.171.128.0/24")));
    assert!(tree.exact(net("192.171.128.53")).is_none());
    assert_eq!(tree.exact(net("192.171.128.45")), Some(&net("192.171.128.45")));
    assert_eq!(tree.longest(ip("192.171.128.45")), Some(&net("192.171.128.45")));
    assert_eq!(tree.longest(ip("192.171.128.78")), Some(&net("192.171.128.0/24")));
    assert!(tree.exact(net("192.171.128.78")).is_none());
    assert!(tree.exact(net("225.175.21.228")).is_some());
    assert!(tree.exact(net("225.175.21.224")).is_none());
    assert!(tree.exact(net("225.175.21.229")).is_none());
    assert!(tree.exact(net("225.175.21.230")).is_none());
}

#[test]
fn ipv4_16() {
    let mut tree = Tree::default();
    let addr = ip("192.168.1.1");
    for width in 0..=32 {
        let network = IpNet::new(addr, width).unwrap();
        assert!(tree.insert(network, width));
        assert_eq!(tree.longest(addr), Some(&width));
    }
    for width in (0..=32).rev() {
        assert_eq!(tree.longest(addr), Some(&width));
        assert_eq!(tree.remove(IpNet::new(addr, width).unwrap()), Some(width));
    }
    assert!(tree.is_empty());
}

#[test]
fn ipv4_19() {
    let mut tree = Tree::default();
    assert!(tree.insert(net("0.0.0.0/0"), 100));
    assert_eq!(tree.longest(ip("192.168.1.15")), Some(&100));
    assert!(tree.insert(net("177.0.0.0/8"), 200));
    assert_eq!(tree.longest(ip("177.168.1.15")), Some(&200));
    assert_eq!(tree.longest(ip("178.168.1.15")), Some(&100));
    assert!(tree.insert(net("177.168.0.0/12"), 300));
    assert_eq!(tree.longest(ip("177.168.1.15")), Some(&300));
    assert_eq!(tree.longest(ip("177.167.1.15")), Some(&300));
    assert_eq!(tree.longest(ip("177.178.1.15")), Some(&200));
    assert_eq!(tree.longest(ip("197.178.1.15")), Some(&100));
}

#[test]
fn ipv4_25() {
    let mut tree = Tree::default();
    add(&mut tree, "192.168.0.0/16");
    assert!(tree.longest(ip("192.168.128.53")).is_some());
}

#[test]
fn ipv4_26() {
    let mut tree = Tree::default();
    assert!(tree.insert(net("0.0.0.0/0"), "Hello1"));
    assert!(tree.insert(net("176.0.0.1/5"), "Hello2"));
    assert!(tree.insert(net("0.0.0.0/7"), "Hello3"));
    assert_eq!(tree.longest(ip("0.0.0.0")), Some(&"Hello3"));
}

#[test]
fn ipv4_insert_remove() {
    let mut tree = Tree::default();
    add(&mut tree, "1.0.0.0/8");
    add(&mut tree, "1.1.1.0/24");
    add(&mut tree, "1.1.1.1");
    // In the compressed representation the mask is on its own node.
    // Verify the initial paths and that every extra level is pruned.
    let check = |tree: &Tree<IpNet>| {
        let mut node = tree.roots[0].as_deref();
        for expected in ["1.0.0.0/8", "1.1.1.0/24", "1.1.1.1"] {
            let current = node.unwrap();
            assert_eq!(current.value, Some(net(expected)));
            assert_eq!(current.width, net(expected).prefix_len());
            let mut children = current.children.iter().flatten();
            node = children.next().map(Box::as_ref);
            assert!(children.next().is_none());
        }
        assert!(node.is_none());
    };
    check(&tree);
    for key in ["1.0.0.0/8", "1.0.0.0/10", "1.0.0.0/12", "1.1.0.0/16",
                "1.1.0.0/18", "1.1.0.0/20", "1.1.1.0/24", "1.1.1.1"] {
        add(&mut tree, key);
    }
    for key in ["1.1.0.0/20", "1.1.0.0/18", "1.1.0.0/16", "1.0.0.0/12", "1.0.0.0/10"] {
        remove(&mut tree, key);
    }
    check(&tree);
}

#[test]
fn ipv6_03() {
    let mut tree = Tree::default();
    add(&mut tree, "2000:1::1");
    add(&mut tree, "2000:1::2");
    add(&mut tree, "2000:0::3");
    add(&mut tree, "2000:0::4");
    add(&mut tree, "2000:0::4");
    assert!(tree.exact(net("2000:1::6")).is_none());
    assert!(tree.exact(net("2000:0::4")).is_some());
    add(&mut tree, "2000:0::2");
    add(&mut tree, "2000:1::5");
    add(&mut tree, "2000:1::18");
    assert!(tree.exact(net("2000:1::3")).is_none());
    assert!(tree.exact(net("2001:1:2:3::62")).is_none());
    assert!(tree.exact(net("2000:1::1")).is_some());
    assert!(tree.exact(net("2000:1::5")).is_some());
    assert!(tree.exact(net("2000:1::2")).is_some());
    assert!(tree.exact(net("2000:0::3")).is_some());
    assert!(tree.exact(net("2000:0::4")).is_some());
    assert!(tree.exact(net("2000:0::2")).is_some());
    assert!(tree.exact(net("2000:1::18")).is_some());
}

#[test]
fn ipv6_04() {
    let mut tree = Tree::default();
    add(&mut tree, "2000:1::1");
    add(&mut tree, "2000:1::2");
    add(&mut tree, "2000:0::3");
    add(&mut tree, "2000:0::4");
    add(&mut tree, "1000:1::2");
    add(&mut tree, "2000:1::5");
    add(&mut tree, "2000:1::18");
    remove(&mut tree, "2000:1::1");
    remove(&mut tree, "2000:0::3");
    remove(&mut tree, "2000:0::4");
    remove(&mut tree, "2000:1::18");
    assert!(tree.exact(net("2000:0::1")).is_none());
    assert!(tree.exact(net("2000:1::2")).is_some());
    remove(&mut tree, "2000:0::3");
    remove(&mut tree, "1000:1::2");
    assert!(tree.exact(net("2000:1::5")).is_some());
    assert!(tree.exact(net("2000:1::2")).is_some());
    remove(&mut tree, "2000:1::2");
    remove(&mut tree, "2000:1::5");
    assert!(tree.is_empty());
}

#[test]
fn ipv6_09() {
    let mut tree = Tree::default();
    add(&mut tree, "2000::1:1");
    add(&mut tree, "2000::1:2");
    add(&mut tree, "2000::0:3");
    add(&mut tree, "2000::0:4");
    add(&mut tree, "1000::1:2");
    add(&mut tree, "2000::1:5");
    add(&mut tree, "2000::1:18");
    add(&mut tree, "2000::/16");
    add(&mut tree, "2000::192:171:128:0/120");
    add(&mut tree, "2000::192:171:192:0/114");
    add(&mut tree, "2000::192:175:0:0/112");
    assert!(tree.exact(net("2000:1::6")).is_none());
    assert!(tree.exact(net("2000::192:170:1:6")).is_none());
    assert!(tree.longest(ip("2000::192:171:128:145")).is_some());
    assert!(tree.exact(net("2000::192:171:64:6")).is_none());
    assert!(tree.exact(net("2000::192:171:191:6")).is_none());
    assert!(tree.longest(ip("2000::192:171:224:6")).is_some());
    assert!(tree.exact(net("2000::192:171:224:6")).is_none());
    assert!(tree.longest(ip("2000::192:175:224:6")).is_some());
}

#[test]
fn ipv6_10() {
    let mut tree = Tree::default();
    add(&mut tree, "2000::253:192:0:0/112");
    add(&mut tree, "2000::253:192:235:0/112");
    add(&mut tree, "2000::192:167:0:0/112");
    add(&mut tree, "2000:0::4");
    add(&mut tree, "2000::220:168:0:0/112");
    add(&mut tree, "2000::253:224:1:5");
    add(&mut tree, "2000::192:168:0:0/112");
    add(&mut tree, "2000::192:171:128:0/112");
    add(&mut tree, "2000::192:171:128:45");
    add(&mut tree, "2000::192:171:0:0/110");
    add(&mut tree, "2000::192:175:0:0/112");
    assert_eq!(tree.longest(ip("2000::192:171:128:53")), Some(&net("2000::192:171:128:0/112")));
    assert_eq!(tree.exact(net("2000::192:171:128:45")), Some(&net("2000::192:171:128:45")));
    assert_eq!(tree.longest(ip("2000::192:171:128:45")), Some(&net("2000::192:171:128:45")));
    assert_eq!(tree.longest(ip("2000::192:171:128:78")), Some(&net("2000::192:171:128:0/112")));
    remove(&mut tree, "2000::192:171:128:0/112");
    assert!(tree.longest(ip("2000::192:171:128:78")).is_none());
    assert!(tree.longest(ip("2000::192:171:127:78")).is_none());
}

#[test]
fn ipv6_11() {
    let mut tree = Tree::default();
    add(&mut tree, "2000::253:192:0:0/96");
    add(&mut tree, "2000::253:192:235:0/112");
    add(&mut tree, "2000::192:167:0:0/96");
    add(&mut tree, "2000:0::4");
    add(&mut tree, "2000::220:168:0:0/96");
    add(&mut tree, "2000::253:224:1:5");
    add(&mut tree, "2000::192:168:0:0/96");
    add(&mut tree, "2000::192:171:128:0/112");
    add(&mut tree, "2000::192:171:128:45");
    add(&mut tree, "2000::192:171:0:0/112");
    add(&mut tree, "2000::192:175:0:0/96");
    add(&mut tree, "::/0");
    assert!(tree.longest(ip("2000::192:171:128:53")).is_some());
    assert!(tree.longest(ip("2000::192:171:128:45")).is_some());
    assert!(tree.longest(ip("2000::192:171:128:78")).is_some());
    assert_eq!(tree.longest(ip("2000::192:171:127:78")), Some(&net("::/0")));
    assert_eq!(tree.longest(ip("2000::1:1:1:1")), Some(&net("::/0")));
    assert_eq!(tree.longest(ip("2000::192:255:254:25")), Some(&net("::/0")));
    assert_eq!(tree.longest(ip("2000::169:255:254:25")), Some(&net("::/0")));
    assert_eq!(tree.longest(ip("::")), Some(&net("::/0")));
    assert!(tree.exact(net("2000::253:224:1:5")).is_some());
    assert_ne!(tree.exact(net("2000::253:224:1:5")), Some(&net("::/0")));
    assert!(tree.longest(ip("2000::245:63:62:121")).is_some());
    assert_eq!(tree.longest(ip("2000::245:63:62:121")), Some(&net("::/0")));
    assert!(tree.longest(ip("2000::253:224:1:6")).is_some());
    assert_eq!(tree.longest(ip("2000::253:224:1:6")), Some(&net("::/0")));
    remove(&mut tree, "::/0");
    assert!(tree.longest(ip("2000::253:224:1:6")).is_none());
    assert!(tree.longest(ip("2000::192:171:127:78")).is_none());
    assert!(tree.longest(ip("2000::1:1:1:1")).is_none());
    assert!(tree.longest(ip("2000::192:255:254:25")).is_none());
    assert!(tree.longest(ip("2000::169:255:254:25")).is_none());
    assert!(tree.longest(ip("::")).is_none());
}

#[test]
fn ipv6_12() {
    let mut tree = Tree::default();
    add(&mut tree, "2000::253:192:0:0/96");
    add(&mut tree, "2000::253:192:235:0/112");
    add(&mut tree, "2000::192:167:0:0/96");
    add(&mut tree, "2000:0::4");
    add(&mut tree, "2000::220:168:0:0/96");
    add(&mut tree, "2000::253:224:1:5");
    add(&mut tree, "2000::192:168:0:0/96");
    add(&mut tree, "2000::192:171:128:0/96");
    add(&mut tree, "2000::192:171:128:45");
    add(&mut tree, "2000::192:171:0:0/96");
    add(&mut tree, "2000::225:175:21:228/128");
    assert_eq!(tree.longest(ip("2000::192:171:128:53")), Some(&net("2000::192:171:128:0/96")));
    assert!(tree.exact(net("2000::192:171:128:53")).is_none());
    assert_eq!(tree.exact(net("2000::192:171:128:45")), Some(&net("2000::192:171:128:45")));
    assert_eq!(tree.longest(ip("2000::192:171:128:45")), Some(&net("2000::192:171:128:45")));
    assert_eq!(tree.longest(ip("2000::192:171:128:78")), Some(&net("2000::192:171:128:0/96")));
    assert!(tree.exact(net("2000::192:171:128:78")).is_none());
    assert!(tree.exact(net("2000::225:175:21:228")).is_some());
    assert!(tree.exact(net("2000::225:175:21:224")).is_none());
    assert!(tree.exact(net("2000::225:175:21:229")).is_none());
    assert!(tree.exact(net("2000::225:175:21:230")).is_none());
}

#[test]
fn ipv6_16() {
    let mut tree = Tree::default();
    let addr = ip("2000:1::1");
    for width in 0..=128 {
        let network = IpNet::new(addr, width).unwrap();
        assert!(tree.insert(network, width));
        assert_eq!(tree.longest(addr), Some(&width));
    }
    for width in (0..=128).rev() {
        assert_eq!(tree.longest(addr), Some(&width));
        assert_eq!(tree.remove(IpNet::new(addr, width).unwrap()), Some(width));
    }
    assert!(tree.is_empty());
}

#[test]
fn ipv6_19() {
    let mut tree = Tree::default();
    assert!(tree.insert(net("::/0"), 100));
    assert_eq!(tree.longest(ip("2000:1::15")), Some(&100));
    assert!(tree.insert(net("2000:177::0:0:0/64"), 200));
    assert_eq!(tree.longest(ip("2000:177::168:1:15")), Some(&200));
    assert_eq!(tree.longest(ip("2000:178::168:1:15")), Some(&100));
    assert!(tree.insert(net("2000:177::168:0:0/92"), 300));
    assert_eq!(tree.longest(ip("2000:177::168:1:15")), Some(&300));
    assert_eq!(tree.longest(ip("2000:177::167:1:15")), Some(&300));
    assert_eq!(tree.longest(ip("2000:177::178:1:15")), Some(&200));
    assert_eq!(tree.longest(ip("2000:197::178:1:15")), Some(&100));
}

#[test]
fn ipv6_25() {
    let mut tree = Tree::default();
    add(&mut tree, "2000::192:168:0:0/16");
    assert!(tree.longest(ip("2000::192:168:128:53")).is_some());
}

#[test]
fn ipv6_26() {
    let mut tree = Tree::default();
    assert!(tree.insert(net("::/0"), "Hello1"));
    assert!(tree.insert(net("2000::176:0:0:1/5"), "Hello2"));
    assert!(tree.insert(net("::/7"), "Hello3"));
    assert_eq!(tree.longest(ip("::")), Some(&"Hello3"));
}
