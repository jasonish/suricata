//! Legacy DetectPortParse, PortParse and interval operations.
use super::*;

fn check_ports(input: &str, expected: &[(u16, u16)]) {
    assert_eq!(&*ports(input, &Variables::new()).unwrap(), expected);
}

macro_rules! port_tests {
    ($($name:ident, $input:literal, $expected:expr;)+) => {$(
        #[test]
        fn $name() { check_ports($input, &$expected); }
    )+};
}

port_tests! {
    parse01, "80", [(80, 80)];
    parse02, "80,22", [(22, 22), (80, 80)];
    parse03, "80:88,85:100", [(80, 84), (85, 88), (89, 100)];
    parse04, "!80:81", [(0, 79), (82, 65535)];
    parse05, "!80:81", [(0, 79), (82, 65535)];
    parse07, "!21:902", [(0, 20), (903, 65535)];
    parse09, "1024:", [(1024, 65535)];
    parse12, "1024:65535", [(1024, 65535)];
    parse14, "0:100,1000:65535", [(0, 100), (1000, 65535)];
    parse15, "![0:100,1000:3000]", [(101, 999), (3001, 65535)];
    functions04, "!200:300", [(0, 199), (301, 65535)];
    double_negation, "![!80]", [(80, 80)];
}

#[test]
fn parse08() {
    assert!(ports("[80:!80]", &Variables::new()).is_err());
}

#[test]
fn parse10() {
    assert!(ports("77777777777777777777777777777777777777777777", &Variables::new()).is_err());
}

#[test]
fn parse11() {
    assert!(ports("1024:65536", &Variables::new()).is_err());
}

#[test]
fn parse13() {
    assert!(ports("65536:65535", &Variables::new()).is_err());
}

#[test]
fn parse16() {
    let group = |depth| format!("{}1:65535{}", "[".repeat(depth), "]".repeat(depth));
    check_ports(&group(64), &[(1, 65535)]);
    assert!(ports(&group(65), &Variables::new()).is_err());
}

#[test]
fn functions02() {
    let parse = |s| ports(s, &Variables::new()).unwrap().into_vec();
    let mut positive = parse("![0:100,1000:65535]");
    assert_eq!(positive, [(101, 999)]);
    for negative in ["!200:300", "!100:500"] {
        let group = Ranges { positive, negative: parse(negative) };
        positive = group.compile(true).unwrap().into_vec();
        assert_eq!(positive, [(200, 300)]);
    }
}

#[test]
fn functions03() {
    check_ports("200:300,250:300", &[(200, 249), (250, 300)]);
    check_ports("0:500,250:750", &[(0, 249), (250, 500), (501, 750)]);
}

#[test]
fn functions07() {
    let vars = Variables::new();
    assert!(ports("[80:!99]", &vars).is_err());
    check_ports("[80:100,!99]", &[(80, 98), (100, 100)]);
    let port_set = ports("[1:80,![2,4]]", &vars).unwrap();
    assert_eq!(port_set[0].0, 1);
    assert!(contains(&port_set, 3));
    assert!(!contains(&port_set, 2));
    assert!(contains(&port_set, 80));
}

fn before_merge(input: &str) {
    let mut group = Ranges::default();
    group.add(input, &mut Expression::new(&Variables::new()), 0, false).unwrap();
    assert_eq!(group.positive, [(30, 50)]);
    assert_eq!(group.negative, [(45, 45)]);
}

#[test]
fn parse_do() {
    before_merge("[30:50, !45]");
}

#[test]
fn parse_do2() {
    before_merge("[30:50,              !45]");
}

#[test]
fn spaces_short() {
    assert_eq!(port("       45").unwrap(), (45, 45));
}

#[test]
fn spaces14() {
    assert_eq!(port("              45").unwrap(), (45, 45));
}

#[test]
fn spaces_long() {
    assert_eq!(port("                                   45").unwrap(), (45, 45));
}

fn config(external: &str, shellcode: &str, address_ok: bool, port_ok: bool) {
    let vars = crate::config::from_yaml(&format!(r#"%YAML 1.1
---
vars:
  address-groups:
    HOME_NET: "any"
    EXTERNAL_NET: {external}
  port-groups:
    HTTP_PORTS: "any"
    SHELLCODE_PORTS: {shellcode}
"#));
    assert_eq!(validate(&vars, true).is_ok(), address_ok);
    assert_eq!(validate(&vars, false).is_ok(), port_ok);
}

#[test]
fn conf01() {
    config(r#""!any""#, r#""!any""#, false, false);
}

#[test]
fn conf02() {
    config("any", r#""!any""#, true, false);
}

#[test]
fn conf03() {
    config(r#""!$HOME_NET""#, r#""!$HTTP_PORTS""#, false, false);
}

#[test]
fn conf04() {
    config("$HOME_NET", "$HTTP_PORTS", true, true);
}

#[test]
fn conf05() {
    config("[192.168.0.1]", "[80]", false, false);
}

#[test]
fn conf06() {
    // The original variable spans more than 8 KiB with repeated IPv6 hosts.
    let hosts = [2, 2, 2, 3, 4, 5, 6, 7].into_iter().chain([2, 3].into_iter().cycle().take(262))
        .map(|digit| format!("200{digit}:0000:3238:DFE1:63:0000:0000:FEFB"))
        .collect::<Vec<_>>().join(",");
    let vars = crate::config::from_yaml(&format!(r#"%YAML 1.1
---
vars:
  address-groups:
    HOME_NET: "[{hosts}]"
    EXTERNAL_NET: "any"
"#));
    validate(&vars, true).unwrap();
    assert_eq!(Networks::parse("$HOME_NET", &vars).unwrap().v6.len(), 6);
}

#[test]
fn decoder_recovery_does_not_change_rules() {
    let input = "[4789,bad,6081]";
    let (intervals, error) = decoder_ports(input, &Variables::new());
    assert_eq!(&*intervals, &[(4789, 4789)]);
    assert_eq!(error.as_deref(), Some(r#"Error: detect:  failed to parse port "bad""#));
    assert!(ports(input, &Variables::new()).is_err());
}
