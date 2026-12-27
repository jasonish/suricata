use super::{address, Expression, Variables};
use crate::rules::Rule;

fn vars() -> Variables {
    crate::config::from_yaml(r#"vars:
  address-groups:
    HOME_NET: "[192.168.0.0/16,10.8.0.0/16,127.0.0.1,2001:888:13c5:5AFE::/64,2001:888:13c5:CAFE::/64]"
    EXTERNAL_NET: "[!192.168.0.0/16,2000::/3]"
    HTTP_SERVERS: "!192.168.0.0/16"
    SMTP_SERVERS: "!192.168.0.0/16"
    SQL_SERVERS: "!192.168.0.0/16"
    DNS_SERVERS: any
    TELNET_SERVERS: any
    AIM_SERVERS: any
  port-groups:
    HTTP_PORTS: "80:81,88"
    SHELLCODE_PORTS: 80
    ORACLE_PORTS: 1521
    SSH_PORTS: 22
"#)
}

#[test]
fn prefix_24() {
    assert_eq!(address("192.0.2.19/255.255.255.0").unwrap(), address("192.0.2.19/24").unwrap());
}

#[test]
fn prefix_noncontiguous() {
    assert!(address("192.0.2.19/255.255.0.42").is_err());
}

#[test]
fn prefix_0() {
    assert_eq!(address("192.0.2.19/0.0.0.0").unwrap(), address("192.0.2.19/0").unwrap());
}

#[test]
fn prefix_32() {
    assert_eq!(address("192.0.2.19/255.255.255.255").unwrap(), address("192.0.2.19/32").unwrap());
}

#[test]
fn configured_groups() {
    let cfg = vars();
    let mut expr = Expression::new(&cfg);
    for (group, key, expected) in [
        ("address", "$HOME_NET", "[192.168.0.0/16,10.8.0.0/16,127.0.0.1,2001:888:13c5:5AFE::/64,2001:888:13c5:CAFE::/64]"),
        ("address", "$EXTERNAL_NET", "[!192.168.0.0/16,2000::/3]"),
        ("address", "$HTTP_SERVERS", "!192.168.0.0/16"),
        ("address", "$SMTP_SERVERS", "!192.168.0.0/16"),
        ("address", "$SQL_SERVERS", "!192.168.0.0/16"),
        ("address", "$DNS_SERVERS", "any"),
        ("address", "$TELNET_SERVERS", "any"),
        ("address", "$AIM_SERVERS", "any"),
        ("address", " $AIM_SERVERS", "any"),
        ("port", "$HTTP_PORTS", "80:81,88"),
        ("port", "$SHELLCODE_PORTS", "80"),
        ("port", "$ORACLE_PORTS", "1521"),
        ("port", "$SSH_PORTS", "22"),
    ] {
        let key = expr.terms(key, group == "port").unwrap()[0].0;
        let value = expr.resolve(group, key.strip_prefix('$').unwrap());
        assert_eq!(value.unwrap(), expected);
    }
}

#[test]
fn unknown_groups() {
    let cfg = vars();
    let mut expr = Expression::new(&cfg);
    for (group, key) in [
        ("address", "$HOME_NETW"),
        ("address", "$home_net"),
        ("port", "$TOMCAT_PORTSW"),
        ("port", "$tomcat_ports"),
    ] {
        let key = expr.terms(key, group == "port").unwrap()[0].0;
        let value = expr.resolve(group, key.strip_prefix('$').unwrap());
        assert!(value.is_err());
    }
}

#[test]
fn nested_group_rules() {
    let cfg = vars();
    let rule = r#"alert tcp [$HTTP_SERVERS,$HOME_NET,192.168.2.5] $HTTP_PORTS -> $EXTERNAL_NET [80,[!$HTTP_PORTS,$ORACLE_PORTS]] (msg:"Rule Vars Test"; sid:1;)"#;
    Rule::compile(rule, &cfg).unwrap();
}

#[test]
fn invalid_group_rules() {
    let cfg = vars();
    let rule = r#"alert tcp $HTTP_SERVER any -> any any (msg:"Rule Vars Test"; sid:1;)"#;
    assert!(Rule::compile(rule, &cfg).is_err(), "{rule}");
    let rule = r#"alert tcp $http_servers any -> any any (msg:"Rule Vars Test"; sid:1;)"#;
    assert!(Rule::compile(rule, &cfg).is_err(), "{rule}");
    let rule = r#"alert tcp $http_servers any -> any $HTTP_PORTS (msg:"Rule Vars Test"; sid:1;)"#;
    assert!(Rule::compile(rule, &cfg).is_err(), "{rule}");
    let rule = r#"alert tcp !$TELNET_SERVERS !80 -> any !$SSH_PORTS (msg:"Rule Vars Test"; sid:1;)"#;
    assert!(Rule::compile(rule, &cfg).is_err(), "{rule}");
}

#[test]
fn tenant_variable_scope() {
    let base = crate::config::from_yaml(r#"%YAML 1.1
---
vars:
  address-groups:
    HOME_NET: "[1.2.3.4]"
  port-groups:
    HTTP_PORTS: "12345"
multi-detect:
  0:
    vars:
      address-groups:
        HOME_NET: "[8.8.8.8]"
      port-groups:
        HTTP_PORTS: "54321"
"#);
    let overrides = crate::tunnels::tenant_overrides(&base, 0);
    let cfg = crate::config::settings(crate::config::load(None, &[], &overrides, None).unwrap());
    let tenant = Expression::new(&cfg);
    let default = Expression::new(&base);
    assert_eq!(tenant.resolve("address", "HOME_NET").unwrap(), "[8.8.8.8]");
    assert_eq!(default.resolve("address", "HOME_NET").unwrap(), "[1.2.3.4]");
    assert_eq!(tenant.resolve("port", "HTTP_PORTS").unwrap(), "54321");
    assert_eq!(default.resolve("port", "HTTP_PORTS").unwrap(), "12345");
}
