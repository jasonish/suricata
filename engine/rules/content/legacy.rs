/* Copyright (C) 2007-2022 Open Information Security Foundation
 *
 * You can copy, redistribute or modify this Program under the terms of
 * the GNU General Public License version 2 as published by the Free
 * Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * version 2 along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA
 * 02110-1301, USA.
 */

//! Legacy content registration and packet tests from src/detect-content.c.
use super::{decode, Buffer, Condition};
use crate::decode::Packet;
use crate::legacy::{tcp_exchange, tcp_flow};
use crate::rules::{Content, Rule};

#[test]
fn parse01() { assert_eq!(decode(r"abc\:def").unwrap(), b"abc:def"); }
#[test]
fn parse02() { assert_eq!(decode(r"abc\;def").unwrap(), b"abc;def"); }
#[test]
fn parse03() { assert_eq!(decode(r#"abc\"def"#).unwrap(), b"abc\"def"); }
#[test]
fn parse04() { assert_eq!(decode(r"abc\\def").unwrap(), b"abc\\def"); }
#[test]
fn parse05() { assert!(decode(r"abc\def").is_err()); }
#[test]
fn parse06() { assert_eq!(decode("a|42|c|44|e|46|").unwrap(), b"aBcDeF"); }
#[test]
fn parse07() { assert!(decode("").is_err()); }
#[test]
fn parse08() { assert!(super::parse("\"\"").is_err()); }
#[test]
fn parse09() { assert_eq!(super::parse("\"boo\"").unwrap(), b"boo"); }

#[test]
fn parse17() {
    assert!(Rule::parse(r#"alert tcp any any -> any any (content:"one"; content:"two"; within:2; sid:1;)"#).is_err());
}

fn patterns(rule: &Rule) -> impl Iterator<Item = &Content> {
    rule.conditions.iter().filter_map(|condition| match condition {
        Condition::Content(c) => Some(c),
        _ => None,
    })
}

#[test]
fn parse18() {
    for proto in ["dcerpc", "tcp"] {
        let rule = Rule::parse(&format!(r#"alert {proto} any any -> any any (content:"one"; sid:1;)"#)).unwrap();
        assert_eq!(patterns(&rule).count(), 1);
        assert!(matches!(patterns(&rule).next().unwrap().buffer, Buffer::Payload));
    }
}

#[test]
fn parse19() {
    for (extra, distance) in [("", None), (r#"content:"two"; within:10;"#, None),
            (r#"content:"two"; within:10; distance:2;"#, Some(2))] {
        let rule = Rule::parse(&format!(r#"alert tcp any any -> any any (dce_iface:3919286a-b10c-11d0-9ba8-00c04fd92ef5; dce_stub_data; content:"one"; distance:0; {extra} sid:1;)"#)).unwrap();
        assert_eq!(patterns(&rule).count(), 1);
        let first = patterns(&rule).next().unwrap();
        assert!(matches!(first.buffer, Buffer::DceStub));
        assert_eq!(first.bytes, b"one");
        assert_eq!(first.modifiers.as_ref().unwrap().distance, Some(0));
        if extra.is_empty() { assert!(first.following.is_empty()); }
        else {
            let [second] = first.following.as_slice() else { panic!("expected one relative content") };
            assert!(matches!(second.buffer, Buffer::DceStub));
            assert_eq!(second.bytes, b"two");
            let modifier = second.modifiers.as_ref().unwrap();
            assert_eq!((modifier.distance, modifier.within), (distance, Some(10)));
        }
    }
    let rule = Rule::parse(r#"alert tcp any any -> any any (content:"one"; sid:4;)"#).unwrap();
    assert!(matches!(patterns(&rule).next().unwrap().buffer, Buffer::Payload));
}

fn udp(text: &str) -> anyhow::Result<Rule> {
    Rule::parse(&format!("alert udp any any -> any any (content:{text}; sid:238012;)"))
}

macro_rules! invalid {
    ($name:ident, $text:literal) => {
        #[test]
        fn $name() { assert!(udp($text).is_err()); }
    }
}

invalid!(parse20, "\"\"");
invalid!(parse21, "\"");
invalid!(parse22, "\"boo");
invalid!(parse23, "boo\"");

#[test]
fn parse24() {
    let rule = udp(" !\"boo\"").unwrap();
    let pattern = patterns(&rule).next().unwrap();
    assert!(pattern.negative);
    assert_eq!(pattern.bytes, b"boo");
}

invalid!(parse25, "\"|\"");
invalid!(parse26, "\"|af\"");
invalid!(parse27, "\"af|\"");
#[test]
fn parse28() { assert_eq!(patterns(&udp("\"|af|\"").unwrap()).next().unwrap().bytes, [0xaf]); }
invalid!(parse29, "\"aast|\"");
invalid!(parse30, "\"aast|af\"");
#[test]
fn parse31() { assert_eq!(patterns(&udp("\"aast|af|\"").unwrap()).next().unwrap().bytes, b"aast\xaf"); }
#[test]
fn parse32() { assert_eq!(patterns(&udp("\"|af|asdf\"").unwrap()).next().unwrap().bytes, b"\xafasdf"); }
invalid!(parse33, "\"|af|af|\"");
invalid!(parse34, "\"|af|af|af\"");
#[test]
fn parse35() { assert_eq!(patterns(&udp("\"|af|af|af|\"").unwrap()).next().unwrap().bytes, b"\xafaf\xaf"); }

#[test]
fn parse41() { assert_eq!(decode(&"a".repeat(255)).unwrap(), vec![b'a'; 255]); }
#[test]
fn parse42() { assert_eq!(decode(&"a".repeat(256)).unwrap(), vec![b'a'; 256]); }

fn encoded(len: usize) {
    let input = format!("|46|{}", "a".repeat(len - 4));
    let bytes = decode(&input).unwrap();
    assert_eq!(bytes.len(), len - 3);
    assert_eq!(bytes[0], b'F');
    assert!(bytes[1..].iter().all(|&b| b == b'a'));
}

#[test]
fn parse43() { encoded(258); }
#[test]
fn parse44() { encoded(259); }
#[test]
fn parse45() {
    assert!(Rule::parse(r#"alert tcp any any -> any any (content:"|ff|" content:"TEST"; sid:1;)"#).is_err());
}

#[test]
fn bad_bin() {
    for bad in ["|a|", "|aa b|", "|aa bz|", "|22 2 22|"] {
        assert!(udp(&format!("\"{bad}\"")).is_err(), "{bad}");
    }
}

#[test]
fn hex_separators() {
    assert_eq!(decode("|a A,42, 4 ,3|").unwrap(), [0xaa, b'B', b'C']);
    assert!(decode("|41\t42|").is_err());
    assert_eq!(decode("||").unwrap(), b"||");
    assert_eq!(decode("A|||42|").unwrap(), b"AB");
}

const SYN: &[u8] = &[
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00,
    0x45, 0x00, 0x00, 0x85, 0x00, 0x01, 0x00, 0x00, 0x40, 0x06, 0x7c, 0x70, 0x7f, 0x00,
    0x00, 0x01, 0x7f, 0x00, 0x00, 0x01, 0x00, 0x14, 0x00, 0x50, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x50, 0x02, 0x20, 0x00, 0xc9, 0xad, 0x00, 0x00, 0x48, 0x69,
    0x2c, 0x20, 0x74, 0x68, 0x69, 0x73, 0x20, 0x69, 0x73, 0x20, 0x61, 0x20, 0x62, 0x69,
    0x67, 0x20, 0x74, 0x65, 0x73, 0x74, 0x20, 0x74, 0x6f, 0x20, 0x63, 0x68, 0x65, 0x63,
    0x6b, 0x20, 0x63, 0x6f, 0x6e, 0x74, 0x65, 0x6e, 0x74, 0x20, 0x6d, 0x61, 0x74, 0x63,
    0x68, 0x65, 0x73, 0x20, 0x6f, 0x66, 0x20, 0x73, 0x70, 0x6c, 0x69, 0x74, 0x74, 0x65,
    0x64, 0x20, 0x70, 0x61, 0x74, 0x74, 0x65, 0x72, 0x6e, 0x73, 0x20, 0x62, 0x65, 0x74,
    0x77, 0x65, 0x65, 0x6e, 0x20, 0x6d, 0x75, 0x6c, 0x74, 0x69, 0x70, 0x6c, 0x65, 0x20,
    0x63, 0x68, 0x75, 0x6e, 0x6b, 0x73, 0x21,
];

macro_rules! pattern {
    ($name:ident, $rule:expr, $hit:literal) => {
        #[test]
        fn $name() {
            let packet = Packet::decode(1, SYN, false).unwrap();
            let flow = tcp_flow(80);
            let rule = Rule::parse($rule).unwrap();
            assert_eq!(rule.matches(&packet, Some((&flow, false)), None), $hit);
        }
    };
}

pattern!(pattern01, r#"alert tcp any any -> any any (msg:"Nothing.."; content:"Hi, this is a big test"; sid:1;)"#, true);
pattern!(pattern02, concat!(
    r#"alert tcp any any -> any any (msg:"Nothing.."; content:"Hi, this is a big test to check content matches of splitted patterns between multiple chunks!";"#,
    r#" sid:1; )"#), true);
pattern!(pattern03, concat!(
    r#"alert tcp any any -> any any (msg:"Nothing.."; content:"Hi, this is a big test to check content matches of splitted patterns between multiple splitted chunks!";"#,
    r#" sid:1; )"#), false);
pattern!(pattern04, concat!(
    r#"alert tcp any any -> any any (msg:"Nothing..";  content:"Hi, this is"; depth:15;"#,
    r#" content:"a big test"; within:15; content:"to check content matches of"; within:30;"#,
    r#" content:"splitted patterns"; distance:1; within:30; sid:1; )"#), true);
pattern!(pattern05, concat!(
    r#"alert tcp any any -> any any (msg:"Nothing..";  content:"Hi, this is a big"; depth:17;"#,
    r#" isdataat:30, relative; content:"test"; within: 5; distance:1; isdataat:15, relative;"#,
    r#" content:"of splitted"; within:37; distance:15; isdataat:20,relative; content:"patterns"; within:9;"#,
    r#" distance:1; isdataat:10, relative; sid:1; )"#), true);
pattern!(pattern06, concat!(
    r#"alert tcp any any -> any any (msg:"Nothing..";  content:"Hi, this is a big test to check cont";"#,
    r#" depth:36; content:"ent matches"; within:11; distance:0;"#,
    r#" content:"of splitted patterns between multiple"; within:38; distance:1; content:"chunks!";"#,
    r#" within: 8; distance:1; sid:1; )"#), true);
pattern!(pattern07, concat!(
    r#"alert tcp any any -> any any (msg:"Nothing..";  content:"chunks!"; content:"content matches";"#,
    r#" offset:32; depth:47; content:"of splitted patterns between multiple"; content:"Hi, this is a big";"#,
    r#" offset:0; depth:17; sid:1; )"#), true);
pattern!(pattern08, concat!(
    r#"alert tcp any any -> any any (msg:"Nothing..";  content:"ent matches";"#,
    r#" content:"of splitted patterns between multiple"; within:38; distance:1; content:"chunks!";"#,
    r#" within: 8; distance:1; content:"Hi, this is a big test to check cont"; depth:36; sid:1; )"#), true);
pattern!(pattern09, concat!(
    r#"alert tcp any any -> any any (msg:"Nothing..";  content:"ent matches";"#,
    r#" content:"of splitted patterns between multiple"; offset:47; depth:85; content:"chunks!"; within: 8;"#,
    r#" distance:1; content:"Hi, this is a big test to chec"; depth:36; content:"k cont"; distance:0;"#,
    r#" within:6; sid:1; )"#), true);
pattern!(pattern10, concat!(
    r#"alert tcp any any -> any any (msg:"Nothing..";  content:"Hi, this is a big test to check ";"#,
    r#" content:"con"; sid:1; )"#), true);
pattern!(pattern11, r#"alert tcp any any -> any any (msg:"Nothing..";  content:"H";  content:"i";  sid:1;)"#, true);

const POST: &[u8] = &[
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00,
    0x45, 0x00, 0x02, 0xd5, 0x4a, 0x18, 0x40, 0x00, 0x40, 0x06, 0xd7, 0xd6, 0x0a, 0x10,
    0x01, 0x0b, 0x0a, 0x10, 0x01, 0x0a, 0xdb, 0x36, 0x00, 0x50, 0xca, 0xc5, 0xcc, 0xd1,
    0x95, 0x77, 0x0f, 0x7d, 0x80, 0x18, 0x00, 0xe5, 0x77, 0x9d, 0x00, 0x00, 0x01, 0x01,
    0x08, 0x0a, 0x1d, 0xe0, 0x86, 0xc6, 0xfc, 0x73, 0x49, 0xf3,
];

fn long_content(n: usize, expected: bool) {
    let mut frame = POST.to_vec();
    frame.extend_from_slice(b"POST / HTTP/1.1\r\nUser-Agent: curl/7.37.0\r\nHost: 10.16.1.10\r\nAccept: */*\r\nContent-Length: 528\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nXXXXXXXX");
    frame.extend([b'A'; 512]);
    frame.extend([b'X'; 8]);
    assert_eq!(frame.len(), 739);
    let packet = Packet::decode(1, &frame, false).unwrap();
    let sig = format!(r#"alert tcp any any -> any any (content:"{}"; sid:1;)"#, "A".repeat(n));
    assert_eq!(Rule::parse(&sig).unwrap().matches(&packet, Some((&tcp_flow(80), false)), None), expected);
}

#[test]
fn long1() { long_content(256, true); }
#[test]
fn long2() { long_content(512, true); }
#[test]
fn long3() { long_content(513, false); }

macro_rules! negated {
    ($name:ident, $rule:literal, $payload:expr, $expected:literal) => {
        #[test]
        fn $name() {
            let frames = tcp_exchange(80, &[(false, $payload)]);
            let packet = Packet::decode(101, &frames[3], false).unwrap();
            let flow = tcp_flow(80);
            let rule = Rule::parse($rule).unwrap();
            assert_eq!(rule.matches(&packet, Some((&flow, false)), None), $expected, "{}", $rule);
        }
    };
}

const REQUESTS: &[u8] = b"GET /one/ HTTP/1.1\r\n Host: one.example.org\r\n\r\n\r\nGET /two/ HTTP/1.1\r\nHost: two.example.org\r\n\r\n\r\n";
const LOWER: &[u8] = b"aaa bbbb cccc dddddddd eeeeeeeeeee ffffffffff gggggggg hhhhhhhh";
const UPPER: &[u8] = b"aaa bbbb cccc dddddddd eeeeeeeeeee ffffffffff Ggggggggg hhhhhhhh";
const LOWER_LONG: &[u8] = b"aaa bbbb cccc dddddddd eeeeeeeeeee ffffffffff ggggggggg hhhhhhhh";

negated!(sig41, r#"alert tcp any any -> any any (msg:"HTTP URI cap"; content:!"GES"; sid:1;)"#,
    REQUESTS, true);
negated!(sig41a, r#"alert tcp any any -> any any (msg:"HTTP URI cap"; flow:to_server; content:"GET"; sid:1;)"#,
    REQUESTS, true);
negated!(sig42, r#"alert tcp any any -> any any (content:!"eeeeeeeeeee"; depth:22; offset:35; sid:1;)"#,
    LOWER, true);
negated!(sig43, r#"alert tcp any any -> any any (content:!"eeeeeeeeeee"; depth:34; offset:23; sid:1;)"#,
    LOWER, false);
negated!(sig44, r#"alert tcp any any -> any any (content:!"eeeeeeeeeee"; offset:40; depth:35; sid:1;)"#,
    LOWER, true);
negated!(sig45, r#"alert tcp any any -> any any (content:"aaa"; depth:5; content:!"eeeeeeeeeee"; depth:23; sid:1;)"#,
    LOWER, true);
negated!(sig46, r#"alert tcp any any -> any any (content:"aaaE"; content:!"eeeeeeeeeee"; depth:23; sid:1;)"#,
    LOWER, false);
negated!(sig47, r#"alert tcp any any -> any any (content:"aaa"; offset:5; content:!"eeeeeeeeeee"; depth:23; sid:1;)"#,
    LOWER, false);
negated!(sig48, r#"alert tcp any any -> any any (content:"GET"; content:!"GES"; within:26; sid:1;)"#,
    REQUESTS, true);
negated!(sig49, r#"alert tcp any any -> any any (content:"GET"; content:!"Host"; within:26; sid:1;)"#,
    REQUESTS, false);
negated!(sig50, r#"alert tcp any any -> any any (content:"GET"; content:!"GES"; distance:25; sid:1;)"#,
    REQUESTS, true);
negated!(sig51, r#"alert tcp any any -> any any (content:"GET"; content:!"Host"; distance:17; sid:1;)"#,
    b"GET /one/ HTTP/1.1\r\nHost: one.example.org\r\n\r\n\r\nGET /two/ HTTP/1.1\r\nHost: two.example.org\r\n\r\n\r\n", false);
negated!(sig52, r#"alert tcp any any -> any any (content:"GES"; content:!"BOO"; sid:1;)"#,
    REQUESTS, false);
negated!(sig53, r#"alert tcp any any -> any any (content:"aaa"; content:!"Ggggg"; within:56; sid:1;)"#,
    UPPER, false);
negated!(sig54, r#"alert tcp any any -> any any (content:"aaa"; content:!"gggggg"; within:20; sid:1;)"#,
    LOWER_LONG, true);
negated!(sig55, r#"alert tcp any any -> any any (content:!"aaa"; depth:5; sid:1;)"#,
    LOWER, false);
negated!(sig56, r#"alert tcp any any -> any any (content:"aaa"; content:"Ggggg"; within:56; sid:1;)"#,
    b"aaa bbbb cccc dddddddd eeeeeeeeeee ffffffffff Gggggggg hhhhhhhh", true);
negated!(sig57, r#"alert tcp any any -> any any (content:"aaa"; content:!"Ggggg"; within:56; sid:1;)"#,
    UPPER, false);
negated!(sig58, r#"alert tcp any any -> any any (content:"aaa"; content:!"Ggggg"; distance:57; sid:1;)"#,
    UPPER, true);
negated!(sig59, r#"alert tcp any any -> any any (content:"aaa"; content:!"Gggg"; distance:30; sid:1;)"#,
    UPPER, false);
negated!(sig60, r#"alert tcp any any -> any any (content:!"aaa"; content:"Ggggg"; sid:1;)"#,
    UPPER, false);
negated!(sig61, r#"alert tcp any any -> any any (content:"aaa"; depth:10; content:!"Ggggg"; within:30; sid:1;)"#,
    UPPER, true);
negated!(sig62, r#"alert tcp any any -> any any (content:"aaa"; depth:10; content:!"Gggggg"; within:49; sid:1;)"#,
    UPPER, false);
negated!(sig63, r#"alert tcp any any -> any any (content:"aaa"; depth:10; content:!"Gggggg"; within:56; sid:1;)"#,
    UPPER, false);
negated!(sig64, r#"alert tcp any any -> any any (content:"aaa"; depth:10; content:!"Gggggg"; within:30; sid:1;)"#,
    UPPER, true);
negated!(sig65, r#"alert tcp any any -> any any (content:"aaa"; depth:10; content:!"Gggggg"; distance:0; within:49; sid:1;)"#,
    UPPER, false);
negated!(sig66, r#"alert tcp any any -> any any (content:"aaa"; depth:10; content:!"Gggggg"; within:30; sid:1;)"#,
    UPPER, true);
negated!(sig67, r#"alert tcp any any -> any any (content:"aaa"; depth:10; content:!"XXXX"; within:56; sid:1;)"#,
    b"aaa bbbb cccc XXXXdddd eeeeeeeeeee ffffffffff XXXXggggg hhhhhhhh", false);
negated!(sig68, r#"alert tcp any any -> any any (content:"aaa"; depth:10; content:"cccc"; offset:8; content:!"Gggggg"; within:28; content:"hhhhhhhh"; sid:1;)"#,
    UPPER, true);
negated!(sig69, r#"alert tcp any any -> any any (content:"aaa"; depth:10; content:"cccc"; offset:8; content:!"Gggggg"; within:48; content:"hhhhhhhh"; sid:1;)"#,
    UPPER, false);
negated!(sig70, r#"alert tcp any any -> any any (content:"aaa"; content:!"Gggggg"; within:52; sid:1;)"#,
    UPPER, false);
negated!(sig71, r#"alert tcp any any -> any any (content:"aaa"; content:!"Gggggg"; within:40; distance:43; sid:1;)"#,
    UPPER, false);
negated!(sig72, r#"alert tcp any any -> any any (content:"aaa"; content:!"Gggggg"; within:49; distance:43; sid:1;)"#,
    UPPER, false);
negated!(sig73, r#"alert tcp any any -> any any (content:"aaa"; depth:5; content:!"eeeeeeeeeee"; depth:35; sid:1;)"#,
    LOWER_LONG, false);
negated!(sig74, r#"alert tcp any any -> any any (msg:"HTTP URI cap"; content:"USER"; content:!"PASS"; sid:1;)"#,
    b"USER apple", true);
negated!(sig75, r#"alert tcp any any -> any any (msg:"HTTP URI cap"; content:"USER"; content:"!PASS"; sid:1;)"#,
    b"USER !PASS", true);

#[test]
fn sig76() {
    // The original unit test inspects just the payload packet. A complete
    // connection adds a second hit when FIN releases the bounded stream.
    let frames = tcp_exchange(515, &[(false, b"test detect ${IFS} in traffic")]);
    assert_eq!(crate::legacy::replay(101, &frames, &[
        r#"alert tcp any any -> any 515 (msg:"detect IFS"; flow:to_server,established; content:"${IFS}"; depth:50; offset:0; sid:900091; rev:1;)"#,
    ]), [900091, 900091]);
}

#[test]
fn sig77() {
    let payload = [0x12, 0x23, 0x34, 0x35, 0x52, 0x52, 0x24, 0x42, 0x22, 0x24,
        0x52, 0x24, 0x82, 0, 0, 0, 0, 0, 0x24, 0x34];
    assert_eq!(crate::legacy::replay(101, &[crate::legacy::bytes::datagram(17, &payload)], &[
        r#"alert udp any any -> any 53 (msg:"dns testing"; content:"|00 00|"; depth:5; offset:13; sid:9436601; rev:1;)"#,
    ]), [9436601]);
}

#[test]
fn depth01() {
    let cases = include_str!("depth.txt").lines();
    assert_eq!(cases.clone().count(), 33);
    for case in cases {
        let mut fields = case.splitn(3, ' ');
        let offset: usize = fields.next().unwrap().parse().unwrap();
        let depth: usize = fields.next().unwrap().parse().unwrap();
        let options = fields.next().unwrap();
        let rule = Rule::parse(&format!("alert tcp any any -> any any ({options} sid:1; rev:1;)")).unwrap();
        let limits = crate::rules::sequence::payload_bounds(&rule.conditions);
        let last = limits.last().unwrap();
        assert_eq!((last.offset, last.depth.unwrap_or(0)), (offset, depth), "{options}");
    }
}
