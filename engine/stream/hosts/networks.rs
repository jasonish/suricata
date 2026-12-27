//! Host OS selection vectors from src/util-host-os-info.c.
use super::{Os, Policies, Tree};

fn check(ipv6: bool, hosts: &[(Os, &str)], probes: &[(&str, Option<Os>)]) {
    let mut networks = Tree::default();
    for &(policy, address) in hosts {
        let v6 = if address == "default" { ipv6 } else { address.contains(':') };
        Policies::add(&mut networks, policy, address, v6).unwrap();
    }
    let policies = Policies(networks.into());
    for &(address, expected) in probes {
        let actual = address.parse().ok().and_then(|ip| policies.0.longest(ip)).copied();
        assert_eq!(actual, expected, "{address}");
    }
}

#[test]
fn os_names() {
    for (name, expected) in [
        ("bamboo", None),
        ("linux", Some(Os::Linux)),
        ("windows", Some(Os::Windows)),
        ("solaris", Some(Os::Solaris)),
        ("hpux10", Some(Os::Hpux10)),
        ("hpux11", Some(Os::Hpux11)),
        ("irix", Some(Os::Irix)),
        ("bsd", Some(Os::Bsd)),
        ("old_linux", None),
        ("macos", Some(Os::Macos)),
        ("vista", Some(Os::Vista)),
        ("windows2k3", Some(Os::Windows2k3)),
    ] {
        assert_eq!(Os::parse(name), expected);
    }
}

#[test]
fn invalid_ipv4() {
    let mut networks = Tree::default();
    for address in ["192.168.1.566", "192.168.1", "192.", "192.168", "", "192.168.1.1/33"] {
        assert!(Policies::add(&mut networks, Os::Linux, address, false).is_err());
    }
    assert!(networks.is_empty());
}

#[test]
fn invalid_ipv6() {
    let mut networks = Tree::default();
    for address in ["2362:7322", "19YW:", "1235", "1922:236115:", "", "1921.6311:6241:6422:7352:ABBB:DDDD:EEEE/129"] {
        assert!(Policies::add(&mut networks, Os::Linux, address, true).is_err());
    }
    assert!(networks.is_empty());
}

#[test]
fn ipv4_prefixes() {
    check(false, &[
        (Os::Linux, "192.168.1.1"),
        (Os::Windows, "192.192.1.2"),
        (Os::Solaris, "192.168.1.100"),
        (Os::Hpux10, "192.168.2.4"),
        (Os::Linux, "192.192.1.5"),
        (Os::Vista, "192.168.10.20"),
        (Os::Solaris, "111.163.151.62"),
        (Os::Solaris, "11.1.120.210"),
        (Os::Linux, "19.18.110.210"),
        (Os::Windows, "19.18.120.110"),
        (Os::Hpux11, "191.168.11.128"),
        (Os::Vista, "191.168.11.192"),
    ], &[
        ("192.168.1.1", Some(Os::Linux)),
        ("192.168.1.2", None),
        ("192.168.1.100", Some(Os::Solaris)),
        ("192.192.2.4", None),
        ("192.168.2.4", Some(Os::Hpux10)),
        ("192.192.1.5", Some(Os::Linux)),
        ("192.168.10.20", Some(Os::Vista)),
        ("111.163.151.62", Some(Os::Solaris)),
        ("11.1.120.210", Some(Os::Solaris)),
        ("19.18.110.210", Some(Os::Linux)),
        ("19.18.120.110", Some(Os::Windows)),
        ("191.168.11.128", Some(Os::Hpux11)),
        ("191.168.11.192", Some(Os::Vista)),
        ("191.168.11.224", None),
    ]);
}

#[test]
fn ipv4_nested() {
    check(false, &[
        (Os::Linux, "192.168.1.1"),
        (Os::Windows, "192.192.1.2"),
        (Os::Solaris, "192.168.1.100"),
        (Os::Hpux10, "192.168.2.4"),
        (Os::Linux, "192.192.1.5"),
        (Os::Vista, "192.168.10.20"),
        (Os::Solaris, "111.163.151.62"),
        (Os::Hpux11, "111.162.208.124/20"),
        (Os::Windows, "111.162.240.1"),
        (Os::Solaris, "111.162.214.100"),
        (Os::Vista, "111.162.208.100"),
        (Os::Linux, "111.162.194.112"),
    ], &[
        ("192.168.1.1", Some(Os::Linux)),
        ("192.168.1.2", None),
        ("192.168.1.100", Some(Os::Solaris)),
        ("192.192.2.4", None),
        ("192.168.2.4", Some(Os::Hpux10)),
        ("192.192.1.5", Some(Os::Linux)),
        ("192.168.10.20", Some(Os::Vista)),
        ("111.163.151.62", Some(Os::Solaris)),
        ("111.162.208.0", Some(Os::Hpux11)),
        ("111.162.210.1", Some(Os::Hpux11)),
        ("111.162.214.1", Some(Os::Hpux11)),
        ("111.162.0.0", None),
        ("111.162.240.112", None),
        ("111.162.240.1", Some(Os::Windows)),
        ("111.162.214.100", Some(Os::Solaris)),
        ("111.162.208.100", Some(Os::Vista)),
        ("111.162.194.112", Some(Os::Linux)),
        ("111.162.208.200", Some(Os::Hpux11)),
        ("111.162.208.200", Some(Os::Hpux11)),
        ("111.162.200.201", None),
    ]);
}

#[test]
fn ipv6_prefixes() {
    check(true, &[
        (Os::Linux, "2351:2512:6211:6246:235A:6242:2352:62AD"),
        (Os::Windows, "6961:6121:2132:6241:423A:2135:2461:621D"),
        (Os::Solaris, "DD13:613D:F312:62DD:6213:421A:6212:2652"),
        (Os::Hpux10, "9891:2131:2151:6426:1342:674D:622F:2342"),
        (Os::Linux, "3525:2351:4223:6211:2311:2667:6242:2154"),
        (Os::Vista, "1511:6211:6726:7777:1212:2333:6222:7722"),
        (Os::Solaris, "2666:6222:7222:2335:6223:7722:3425:2362"),
        (Os::Solaris, "8762:2352:6241:7245:EE23:21AD:2312:622C"),
        (Os::Linux, "6422:EE1A:2621:34AD:2462:432D:642E:E13A"),
        (Os::Windows, "3521:7622:6241:6242:7277:1234:2352:6234"),
        (Os::Hpux11, "2141:6232:6252:2223:7734:2345:6245:6222"),
        (Os::Vista, "5222:6432:6432:2322:6662:3423:4322:3245"),
    ], &[
        ("2351:2512:6211:6246:235A:6242:2352:62AD", Some(Os::Linux)),
        ("2351:2512:6211:6246:235A:6242:2352:6FFFE", None),
        ("DD13:613D:F312:62DD:6213:421A:6212:2652", Some(Os::Solaris)),
        ("DD13:613D:F312:62DD:6213:421A:6212:2222", None),
        ("9891:2131:2151:6426:1342:674D:622F:2342", Some(Os::Hpux10)),
        ("3525:2351:4223:6211:2311:2667:6242:2154", Some(Os::Linux)),
        ("1511:6211:6726:7777:1212:2333:6222:7722", Some(Os::Vista)),
        ("2666:6222:7222:2335:6223:7722:3425:2362", Some(Os::Solaris)),
        ("8762:2352:6241:7245:EE23:21AD:2312:622C", Some(Os::Solaris)),
        ("6422:EE1A:2621:34AD:2462:432D:642E:E13A", Some(Os::Linux)),
        ("3521:7622:6241:6242:7277:1234:2352:6234", Some(Os::Windows)),
        ("2141:6232:6252:2223:7734:2345:6245:6222", Some(Os::Hpux11)),
        ("5222:6432:6432:2322:6662:3423:4322:3245", Some(Os::Vista)),
        ("5222:6432:6432:2322:6662:3423:4322:DDDD", None),
    ]);
}

#[test]
fn ipv6_nested() {
    check(true, &[
        (Os::Linux, "2351:2512:6211:6246:235A:6242:2352:62AD"),
        (Os::Windows, "6961:6121:2132:6241:423A:2135:2461:621D"),
        (Os::Solaris, "DD13:613D:F312:62DD:6213:421A:6212:2652"),
        (Os::Hpux10, "9891:2131:2151:6426:1342:674D:622F:2342"),
        (Os::Linux, "3525:2351:4223:6211:2311:2667:6242:2154"),
        (Os::Vista, "1511:6211:6726:7777:1212:2333:6222:7722"),
        (Os::Solaris, "2666:6222:7222:2335:6223:7722:3425:2362"),
        (Os::Solaris, "8762:2352:6241:7245:EE23:21AD:2312:622C/68"),
        (Os::Linux, "8762:2352:6241:7245:EE23:21AD:2412:622C"),
        (Os::Windows, "8762:2352:6241:7245:EE23:21AD:FFFF:622C"),
        (Os::Hpux11, "8762:2352:6241:7245:EE23:21AD:2312:62FF"),
        (Os::Vista, "8762:2352:6241:7245:EE23:21AD:2121:1212"),
    ], &[
        ("2351:2512:6211:6246:235A:6242:2352:62AD", Some(Os::Linux)),
        ("2351:2512:6211:6246:235A:6242:2352:6FFFE", None),
        ("DD13:613D:F312:62DD:6213:421A:6212:2652", Some(Os::Solaris)),
        ("DD13:613D:F312:62DD:6213:421A:6212:2222", None),
        ("9891:2131:2151:6426:1342:674D:622F:2342", Some(Os::Hpux10)),
        ("3525:2351:4223:6211:2311:2667:6242:2154", Some(Os::Linux)),
        ("1511:6211:6726:7777:1212:2333:6222:7722", Some(Os::Vista)),
        ("2666:6222:7222:2335:6223:7722:3425:2362", Some(Os::Solaris)),
        ("8762:2352:6241:7245:EE23:21AD:2312:622C", Some(Os::Solaris)),
        ("8762:2352:6241:7245:EE23:21AD:2412:622C", Some(Os::Linux)),
        ("8762:2352:6241:7245:EE23:21AD:FFFF:622C", Some(Os::Windows)),
        ("8762:2352:6241:7245:EE23:21AD:2312:62FF", Some(Os::Hpux11)),
        ("8762:2352:6241:7245:EE23:21AD:2121:1212", Some(Os::Vista)),
        ("5222:6432:6432:2322:6662:3423:4322:DDDD", None),
        ("8762:2352:6241:7245:EE23:21AD:2121:1DDD", Some(Os::Solaris)),
        ("8762:2352:6241:7245:EE23:FFFF:2121:1DDD", Some(Os::Solaris)),
        ("8762:2352:6241:7245:EE23:21AD:2312:622C", Some(Os::Solaris)),
        ("8762:2352:6241:7245:EE00:0000:0000:0000", Some(Os::Solaris)),
        ("8762:2352:6241:7245:E000:0000:0000:0000", Some(Os::Solaris)),
    ]);
}

#[test]
fn ipv6_default() {
    check(true, &[
        (Os::Linux, "2351:2512:6211:6246:235A:6242:2352:62AD"),
        (Os::Windows, "6961:6121:2132:6241:423A:2135:2461:621D"),
        (Os::Solaris, "DD13:613D:F312:62DD:6213:421A:6212:2652"),
        (Os::Hpux10, "9891:2131:2151:6426:1342:674D:622F:2342"),
        (Os::Linux, "3525:2351:4223:6211:2311:2667:6242:2154"),
        (Os::Vista, "1511:6211:6726:7777:1212:2333:6222:7722"),
        (Os::Solaris, "2666:6222:7222:2335:6223:7722:3425:2362"),
        (Os::Solaris, "8762:2352:6241:7245:EE23:21AD:2312:622C/68"),
        (Os::Linux, "8762:2352:6241:7245:EE23:21AD:2412:622C"),
        (Os::Windows, "8762:2352:6241:7245:EE23:21AD:FFFF:622C"),
        (Os::Hpux11, "8762:2352:6241:7245:EE23:21AD:2312:62FF"),
        (Os::Vista, "8762:2352:6241:7245:EE23:21AD:2121:1212"),
        (Os::Vista, "8.8.8.0/24"),
        (Os::Irix, "default"),
    ], &[
        ("2351:2512:6211:6246:235A:6242:2352:62AD", Some(Os::Linux)),
        ("2351:2512:6211:6246:235A:6242:2352:6FFF", Some(Os::Irix)),
        ("DD13:613D:F312:62DD:6213:421A:6212:2652", Some(Os::Solaris)),
        ("DD13:613D:F312:62DD:6213:421A:6212:2222", Some(Os::Irix)),
        ("9891:2131:2151:6426:1342:674D:622F:2342", Some(Os::Hpux10)),
        ("3525:2351:4223:6211:2311:2667:6242:2154", Some(Os::Linux)),
        ("1511:6211:6726:7777:1212:2333:6222:7722", Some(Os::Vista)),
        ("2666:6222:7222:2335:6223:7722:3425:2362", Some(Os::Solaris)),
        ("8762:2352:6241:7245:EE23:21AD:2312:622C", Some(Os::Solaris)),
        ("8762:2352:6241:7245:EE23:21AD:2412:622C", Some(Os::Linux)),
        ("8762:2352:6241:7245:EE23:21AD:FFFF:622C", Some(Os::Windows)),
        ("8762:2352:6241:7245:EE23:21AD:2312:62FF", Some(Os::Hpux11)),
        ("8762:2352:6241:7245:EE23:21AD:2121:1212", Some(Os::Vista)),
        ("5222:6432:6432:2322:6662:3423:4322:DDDD", Some(Os::Irix)),
        ("8762:2352:6241:7245:EE23:21AD:2121:1DDD", Some(Os::Solaris)),
        ("8762:2352:6241:7245:EE23:FFFF:2121:1DDD", Some(Os::Solaris)),
        ("8762:2352:6241:7245:EE23:21AD:2312:622C", Some(Os::Solaris)),
        ("8762:2352:6241:7245:EE00:0000:0000:0000", Some(Os::Solaris)),
        ("8762:2352:6241:7245:E000:0000:0000:0000", Some(Os::Solaris)),
        ("AD23:2DDA:6D1D:A223:E235:0232:1241:1666", Some(Os::Irix)),
        ("8.8.8.8", Some(Os::Vista)),
    ]);
}

#[test]
fn host_before_network() {
    let mut networks = Tree::default();
    for (os, address) in [
        (Os::Linux, "192.168.1.0"),
        (Os::Windows, "192.192.1.2"),
        (Os::Solaris, "192.168.1.0/16"),
        (Os::Macos, "192.168.1.0/20"),
    ] {
        Policies::add(&mut networks, os, address, false).unwrap();
    }
    let ip = |addr: &str| addr.parse().unwrap();
    assert_eq!(networks.longest(ip("192.168.1.0")), Some(&Os::Linux));
    Policies::add(&mut networks, Os::Vista, "192.168.50.128/25", false).unwrap();
    assert_eq!(networks.longest(ip("192.168.50.128")), Some(&Os::Vista));
    Policies::add(&mut networks, Os::Irix, "192.168.50.128", false).unwrap();
    assert_eq!(networks.longest(ip("192.168.50.128")), Some(&Os::Irix));
    assert_eq!(networks.longest(ip("192.168.1.100")), Some(&Os::Macos));
}

#[test]
fn config_networks() {
    let text = r#"%YAML 1.1
---
host-os-policy:
  bsd: [0.0.0.0/0]
  windows: [10.0.0.0/8, 192.168.1.0/24]
  linux: [10.0.0.5/32]
"#;
    let policies = Policies::load(&crate::config::from_yaml(text)).unwrap();
    for (address, expected) in [
        ("10.0.0.4", Os::Windows),
        ("10.0.0.5", Os::Linux),
        ("192.168.1.1", Os::Windows),
        ("172.168.1.1", Os::Bsd),
    ] {
        assert_eq!(policies.0.longest(address.parse().unwrap()), Some(&expected));
    }
}

#[test]
fn normalize_policy_names() {
    let text = r#"%YAML 1.1
---
host-os-policy:
  one-two: [0.0.0.0/0]
  one-two-three:
  four_five:
  six-seven_eight: [10.0.0.0/8, 192.168.1.0/24]
  nine_ten_eleven: [10.0.0.5/32]
"#;
    let nodes = crate::config::yaml_nodes(text);
    let names = nodes.keys().filter_map(|name| name.strip_prefix("host-os-policy."))
        .filter(|name| !name.contains('.')).collect::<Vec<_>>();
    assert_eq!(names, ["one-two", "one-two-three", "four-five", "six-seven-eight", "nine-ten-eleven"]);
    assert!(Policies::load(&crate::config::from_yaml(text)).is_err());
}

#[test]
fn hyphenated_names() {
    let text = r#"%YAML 1.1
---
host-os-policy:
  bsd-right: [0.0.0.1]
  old-linux: [0.0.0.2]
  old-solaris: [0.0.0.3]
  windows: [0.0.0.4]
  vista: [0.0.0.5]
"#;
    let policies = Policies::load(&crate::config::from_yaml(text)).unwrap();
    for (address, expected) in [
        ("0.0.0.1", Os::BsdRight),
        ("0.0.0.2", Os::OldLinux),
        ("0.0.0.3", Os::OldSolaris),
        ("0.0.0.4", Os::Windows),
        ("0.0.0.5", Os::Vista),
    ] {
        assert_eq!(policies.0.longest(address.parse().unwrap()), Some(&expected));
    }
}

#[test]
fn underscored_names() {
    let text = r#"%YAML 1.1
---
host-os-policy:
  bsd_right: [0.0.0.1]
  old_linux: [0.0.0.2]
  old_solaris: [0.0.0.3]
  windows: [0.0.0.4]
  vista: [0.0.0.5]
"#;
    let policies = Policies::load(&crate::config::from_yaml(text)).unwrap();
    for (address, expected) in [
        ("0.0.0.1", Os::BsdRight),
        ("0.0.0.2", Os::OldLinux),
        ("0.0.0.3", Os::OldSolaris),
        ("0.0.0.4", Os::Windows),
        ("0.0.0.5", Os::Vista),
    ] {
        assert_eq!(policies.0.longest(address.parse().unwrap()), Some(&expected));
    }
}

#[test]
fn mixed_names() {
    let text = r#"%YAML 1.1
---
host-os-policy:
  bsd_right: [0.0.0.1]
  old_linux: [0.0.0.2]
  old-solaris: [0.0.0.3]
  windows: [0.0.0.4]
  linux: [0.0.0.5]
"#;
    let policies = Policies::load(&crate::config::from_yaml(text)).unwrap();
    for (address, expected) in [
        ("0.0.0.1", Os::BsdRight),
        ("0.0.0.2", Os::OldLinux),
        ("0.0.0.3", Os::OldSolaris),
        ("0.0.0.4", Os::Windows),
        ("0.0.0.5", Os::Linux),
    ] {
        assert_eq!(policies.0.longest(address.parse().unwrap()), Some(&expected));
    }
}
