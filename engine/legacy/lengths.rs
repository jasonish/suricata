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

// src/detect-dsize.c, src/detect-urilen.c, src/tests/detect-bsize.c
// and the content length validation tests from src/detect-parse.c.
use super::*;
use crate::rules::Comparison;
use crate::uint::DetectUintMode::*;

macro_rules! dsize {
    ($test:ident, $text:expr, $mode:ident, $a:expr, $b:expr) => {
        #[test]
        fn $test() {
            let test = Comparison::parse_bound($text, u16::MAX.into()).unwrap();
            assert_eq!((test.mode, test.arg1, test.arg2), ($mode, $a, $b));
        }
    };
}

dsize!(dsize_test_parse01, "1", DetectUintModeEqual, 1, 0);
dsize!(dsize_test_parse02, ">10", DetectUintModeGt, 10, 0);
dsize!(dsize_test_parse03, "<100", DetectUintModeLt, 100, 0);
dsize!(dsize_test_parse04, "1<>3", DetectUintModeRange, 1, 3);
dsize!(dsize_test_parse05, " 1 <> 3 ", DetectUintModeRange, 1, 3);
dsize!(dsize_test_parse06, "> 2 ", DetectUintModeGt, 2, 0);
dsize!(dsize_test_parse07, "<   12 ", DetectUintModeLt, 12, 0);
dsize!(dsize_test_parse08, "   12 ", DetectUintModeEqual, 12, 0);
dsize!(dsize_test_parse09, "!1", DetectUintModeNe, 1, 0);
dsize!(dsize_test_parse10, "! 1", DetectUintModeNe, 1, 0);

#[test]
fn dsize_test_parse11() {
    for value in ["A", ">10<>10", "<>10", "1<>", "", " ", "2<>1", "1!"] {
        assert!(Comparison::parse_bound(value, u16::MAX.into()).is_err(), "{value}");
    }
}

#[test]
fn dsize_test_match01() {
    assert!(Comparison::parse_bound("!2", u16::MAX.into()).unwrap().matches(1));
}

#[test]
fn dsize_test_match02() {
    assert!(!Comparison::parse_bound("!1", u16::MAX.into()).unwrap().matches(1));
}

#[test]
fn detect_dsize_icmpv6_test01() {
    let raw = vec![
        0x60, 0x00, 0x00, 0x00, 0x00, 0x30, 0x3a, 0xff,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xff, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x01, 0x00, 0x7b, 0x85, 0x00, 0x00, 0x00, 0x00,
        0x60, 0x4b, 0xe8, 0xbd, 0x00, 0x00, 0x3b, 0xff,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xff, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
    ];
    let alerts = replay(101, &[raw], &[
        r#"alert icmp any any -> any any (msg:"ICMP Large ICMP Packet"; dsize:>8; sid:1; rev:4;)"#,
        r#"alert icmp any any -> any any (msg:"ICMP Large ICMP Packet"; dsize:>800; sid:2; rev:4;)"#,
    ]);
    assert_eq!(alerts, [1]);
}

#[test]
fn sig_parse_test_content_gt_dsize01() {
    assert!(Rule::parse(r#"alert http any any -> any any (dsize:21; content:"0123456789001234567890|00 00|"; sid:1; rev:1;)"#).is_err());
}

#[test]
fn sig_parse_test_content_gt_dsize02() {
    assert!(Rule::parse(r#"alert http any any -> any any (dsize:21; content:"0123456789|00 00|"; offset:10; sid:1; rev:1;)"#).is_err());
}

macro_rules! urilen {
    ($test:ident, $text:expr, $mode:ident, $a:expr, $b:expr, $raw:expr) => {
        #[test]
        fn $test() {
            let (_, test) = crate::detect::uri::detect_parse_urilen($text).unwrap();
            assert_eq!(test.raw_buffer, $raw);
            assert_eq!((test.du16.mode, test.du16.arg1, test.du16.arg2), ($mode, $a, $b));
        }
    };
}

urilen!(detect_urilen_parse_test01, "10", DetectUintModeEqual, 10, 0, false);
urilen!(detect_urilen_parse_test02, " < 10  ", DetectUintModeLt, 10, 0, false);
urilen!(detect_urilen_parse_test03, " > 10 ", DetectUintModeGt, 10, 0, false);
urilen!(detect_urilen_parse_test04, " 5 <> 10 ", DetectUintModeRange, 5, 10, false);
urilen!(detect_urilen_parse_test05, "5<>10,norm", DetectUintModeRange, 5, 10, false);
urilen!(detect_urilen_parse_test06, "5<>10,raw", DetectUintModeRange, 5, 10, true);
urilen!(detect_urilen_parse_test07, ">10, norm ", DetectUintModeGt, 10, 0, false);
urilen!(detect_urilen_parse_test08, "<10, norm ", DetectUintModeLt, 10, 0, false);
urilen!(detect_urilen_parse_test09, ">10, raw ", DetectUintModeGt, 10, 0, true);
urilen!(detect_urilen_parse_test10, "<10, raw ", DetectUintModeLt, 10, 0, true);

#[test]
fn detect_urilen_setup_test01() {
    Rule::parse(r#"alert ip any any -> any any (msg:"Urilen test"; urilen:1 <> 3; sid:1;)"#).unwrap();
    let packets = tcp_exchange(80, &[(false, b"GET /a HTTP/1.0\r\n\r\n")]);
    assert_eq!(replay(101, &packets, &["alert ip any any -> any any (urilen:1 <> 3; sid:1;)"]), [1]);
    let (_, test) = crate::detect::uri::detect_parse_urilen("1 <> 3").unwrap();
    assert_eq!((test.du16.mode, test.du16.arg1, test.du16.arg2), (DetectUintModeRange, 1, 3));
}

#[test]
fn detect_urilen_sig_test01() {
    let input = b"POST /suricata HTTP/1.0\r\nHost: foo.bar.tld\r\n\r\n";
    let packets = tcp_exchange(80, &[(false, input)]);
    let alerts = replay(101, &packets, &[
        r#"alert tcp any any -> any any (msg:"Testing urilen"; urilen: <5; sid:1;)"#,
        r#"alert tcp any any -> any any (msg:"Testing http_method"; urilen: >5; sid:2;)"#,
    ]);
    assert_eq!(alerts, [2]);
}

#[test]
fn detect_bsize_test01() {
    for value in ["50", " 50", "  50", "  50 ", "  50  "] {
        let test = Comparison::parse_bound(value, u64::MAX).unwrap();
        assert_eq!((test.mode, test.arg1, test.arg2), (DetectUintModeEqual, 50, 0));
    }
    let test = Comparison::parse_bound("  1000000001  ", u64::MAX).unwrap();
    assert_eq!((test.mode, test.arg1, test.arg2), (DetectUintModeEqual, 1000000001, 0));
    for value in ["AA", "5A", "A5", "100000000000000000001"] {
        assert!(Comparison::parse_bound(value, u64::MAX).is_err(), "{value}");
    }
}

#[test]
fn detect_bsize_test02() {
    for value in [">50", "> 50", ">  50", " >50", " > 50", " >  50", " >50 ", " > 50  ", " >  50   "] {
        let test = Comparison::parse_bound(value, u64::MAX).unwrap();
        assert_eq!((test.mode, test.arg1, test.arg2), (DetectUintModeGt, 50, 0));
    }
    for value in [">>50", "<>50", " > 50A"] {
        assert!(Comparison::parse_bound(value, u64::MAX).is_err(), "{value}");
    }
}

#[test]
fn detect_bsize_test03() {
    for value in ["<50", "< 50", "<  50", " <50", " < 50", " <  50", " <50 ", " < 50  ", " <  50   "] {
        let test = Comparison::parse_bound(value, u64::MAX).unwrap();
        assert_eq!((test.mode, test.arg1, test.arg2), (DetectUintModeLt, 50, 0));
    }
    for value in [">>50", " < 50A"] {
        assert!(Comparison::parse_bound(value, u64::MAX).is_err(), "{value}");
    }
}

#[test]
fn detect_bsize_test04() {
    let test = Comparison::parse_bound("50<>100", u64::MAX).unwrap();
    assert_eq!((test.mode, test.arg1, test.arg2), (DetectUintModeRange, 50, 100));
    for value in ["50<$50", "100<>50", ">50<>100"] {
        assert!(Comparison::parse_bound(value, u64::MAX).is_err(), "{value}");
    }
}

#[test]
fn detect_bsize_sig_test01() {
    for (expected, text) in [
        (true, r#"alert http any any -> any any (http_request_line; bsize:10; sid:1;)"#),
        (true, r#"alert http any any -> any any (file_data; bsize:>1000; sid:2;)"#),
        (true, r#"alert http any any -> any any (http.uri; content:"/index.php"; bsize:>1024; sid:6;)"#),
        (true, r#"alert http any any -> any any (http.uri; content:"abcdefgh123456"; bsize:<20;  sid:9;)"#),
        (true, r#"alert http any any -> any any (http.uri; content:"abcdefgh123456"; bsize:15<>25; sid:10;)"#),
        (true, r#"alert http any any -> any any (http.uri; content:"abcdefgh123456"; bsize:10<>15; sid:13;)"#),
        (false, r#"alert tcp any any -> any any (content:"abc"; bsize:10; sid:3;)"#),
        (false, r#"alert http any any -> any any (content:"GET"; http_method; bsize:10; sid:4;)"#),
        (false, r#"alert http any any -> any any (http_request_line; content:"GET"; bsize:<10>; sid:5;)"#),
        (false, r#"alert http any any -> any any (http.uri; content:"abcdefgh123456"; bsize:2; sid:11;)"#),
        (false, r#"alert http any any -> any any (http.uri; content:"abcdefgh123456"; bsize:<13; sid:12;)"#),
        (false, r#"alert http any any -> any any (http.uri; content:"abcdef"; content: "g"; bsize:1; sid:7;)"#),
        (false, r#"alert http any any -> any any (http.uri; content:"abcdef"; content: "g"; bsize:4; sid:8;)"#),
        (false, r#"alert http any any -> any any (http.uri; content:"abcdefghi123456"; offset:12; bsize:3; sid:14;)"#),
        (false, r#"alert http any any -> any any (http.uri; content:"abc"; offset:3; depth:3; bsize:3; sid:15;)"#),
        (false, r#"alert http any any -> any any (http.uri; content:"abcdef"; content: "gh"; bsize:1; sid:16;)"#),
        (false, r#"alert http any any -> any any (http.uri; content:"abc"; offset:3; bsize:3; sid:17;)"#),
        (false, r#"alert http any any -> any any (http.uri; content:"abc"; offset:65535; bsize:3; sid:18;)"#),
        (false, r#"alert http any any -> any any (http.user_agent; content:"Suricata-UA"; bsize:11; content:!"abc"; distance:2; within:3;  sid: 19;)"#),
    ] {
        let parsed = Rule::parse(text);
        assert_eq!(parsed.is_ok(), expected, "{text} {:?}", parsed.err());
    }
}
