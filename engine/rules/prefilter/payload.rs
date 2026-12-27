//! Signature matches from src/detect-engine-payload.c. Compare the
//! selected signatures with direct inspection on the same TCP packet.
use super::{Index, Rule, Selection};
use crate::decode::Packet;
use crate::legacy::tcp_exchange;

fn check(data: &[u8], signature: &str, expected: bool) {
    let rules = [Rule::parse(signature).unwrap()];
    let index = Index::build(&rules, 1);
    let selected = Selection { rules: &rules, lookup: None, index: index.as_ref() };
    let frames = tcp_exchange(80, &[(false, data)]);
    let packet = Packet::decode(101, &frames[3], false).unwrap();
    let indexed = selected.candidates(data, &mut Vec::new())
        .any(|(_, rule)| rule.matches(&packet, None, None));
    assert_eq!(indexed, expected, "{signature}");
    assert_eq!(rules[0].matches(&packet, None, None), expected, "{signature}");
}

#[test]
fn payload01() {
    check(b"abcabcd",
        r#"alert tcp any any -> any any (content:"abc"; content:"d"; distance:0; within:1; sid:1;)"#, true);
}

#[test]
fn payload02() {
    check(b"abcaBcd",
        r#"alert tcp any any -> any any (content:"abc"; nocase; content:"d"; distance:0; within:1; sid:1;)"#, true);
}

#[test]
fn payload03() {
    check(b"abcaBcd",
        r#"alert tcp any any -> any any (content:"aBc"; nocase; content:"abca"; distance:-10; within:4; sid:1;)"#, true);
}

#[test]
fn payload04() {
    check(b"now this is is big big string now",
        r#"alert tcp any any -> any any (msg:"dummy"; content:"this"; content:"is"; within:6; content:"big"; within:8; content:"string"; within:8; sid:1;)"#, true);
}

#[test]
fn payload05() {
    check(b"now this is is is big big big string now",
        r#"alert tcp any any -> any any (msg:"dummy"; content:"this"; content:"is"; within:9; content:"big"; within:12; content:"string"; within:8; sid:1;)"#, true);
}

#[test]
fn payload06() {
    check(b"this this now is is     big string now",
        r#"alert tcp any any -> any any (msg:"dummy"; content:"now"; content:"this"; content:"is"; within:12; content:"big"; within:8; content:"string"; within:8; sid:1;)"#, true);
}

#[test]
fn payload07() {
    check(b"         thus thus is a big",
        r#"alert tcp any any -> any any (msg:"dummy"; content:"thus"; offset:8; content:"is"; within:6; content:"big"; within:8; sid:1;)"#, true);
}

#[test]
fn payload08() {
    check(b"we need to fix this and yes fix this now",
        r#"alert tcp any any -> any any (msg:"dummy"; content:"fix"; content:"this"; within:6; content:!"and"; distance:0; sid:1;)"#, true);
}

#[test]
fn payload09() {
    check(b"this is a super duper nova in super nova now",
        r#"alert tcp any any -> any any (msg:"dummy"; pcre:/super/; content:"nova"; within:7; sid:1;)"#, true);
}

#[test]
fn payload10() {
    check(b"this is a super duper nova in super nova now",
        r#"alert udp any any -> any any (msg:"crash"; byte_test:4,>,2,0,relative; sid:11;)"#, false);
}

#[test]
fn payload11() {
    check(b"this is a super duper nova in super nova now",
        r#"alert udp any any -> any any (msg:"crash"; byte_jump:1,0,relative; sid:11;)"#, false);
}

#[test]
fn payload12() {
    check(b"this is a super duper nova in super nova now",
        r#"alert udp any any -> any any (msg:"crash"; isdataat:10,relative; sid:11;)"#, false);
}

#[test]
fn payload13() {
    check(&[b'a'; 1120],
        r#"alert tcp any any -> any any (msg:"dummy"; content:"aa"; content:"aa"; distance:0; content:"aa"; distance:0; byte_test:1,>,200,0,relative; sid:1;)"#, false);
}

#[test]
fn payload14() {
    check(b"User-Agent: Mozilla/5.0 (Macintosh; U; Intel Mac OS X 10.5; en-US; rv:1.9.1b4) Gecko/20090423 Firefox/3.6 GTB5",
        r#"alert tcp any any -> any any (content:"User-Agent|3A| Mozilla/5.0 |28|Macintosh|3B| "; content:"Firefox/3."; distance:0; content:!"Firefox/3.6.12"; distance:-10; content:!"Mozilla/5.0 |28|Macintosh|3B| U|3B| Intel Mac OS X 10.5|3B| en-US|3B| rv|3A|1.9.1b4|29| Gecko/20090423 Firefox/3.6 GTB5"; sid:1; rev:1;)"#, false);
}

#[test]
fn payload15() {
    check(b"this is a super duper nova in super nova now",
        r#"alert tcp any any -> any any (msg:"dummy"; content:"nova"; isdataat:18,relative; sid:1;)"#, true);
}

#[test]
fn payload16() {
    check(b"this is a super duper nova in super nova now",
        r#"alert tcp any any -> any any (msg:"dummy"; content:"nova"; isdataat:!20,relative; sid:1;)"#, true);
}

#[test]
fn payload17() {
    check(b"\xeb)%8x%8x%",
        r#"alert tcp any any -> any any (msg:"dummy"; content:"%"; depth:4; offset:0; content:"%"; within:2; distance:1; sid:1;)"#, true);
}

#[test]
fn payload18() {
    check(b"\x01\x02\x03\x04\x05\x065\x07\x08\t\n\x0b\x0c\r\x0e\x0f",
        r#"alert tcp any any -> any any (msg:"dummy"; content:"|01 02 03 04|"; byte_extract:1,2,one,string,dec,relative; content:"|0C 0D 0E 0F|"; distance:one; sid:1;)"#, true);
}

#[test]
fn payload19() {
    check(b"\x01\x02\x03\x04\x05\x065\x07\x08\t\n\x0b\x0c\r\x0e\x0f",
        r#"alert tcp any any -> any any (msg:"dummy"; content:"|01 02 03 04|"; byte_extract:1,2,one,string,hex,relative; content:"|0C 0D 0E 0F|"; distance:one; sid:1;)"#, true);
}

#[test]
fn payload20() {
    check(b"\x01\x02\x03\x04\x05\x065\x07\x08\t\n\x0b\x0c\r\x0e\x0f",
        r#"alert tcp any any -> any any (msg:"dummy"; content:"|01 02 03 04|"; byte_extract:1,2,one,string,dec,relative; content:"|06 35 07 08|"; offset:one; sid:1;)"#, true);
}

#[test]
fn payload21() {
    check(b"\x01\x02\x03\x04\x05\x066\x07\x08\t\n\x0b\x0c\r\x0e\x0f",
        r#"alert tcp any any -> any any (msg:"dummy"; content:"|01 02 03 04|"; byte_extract:1,2,one,string,dec,relative; content:"|03 04 05 06|"; depth:one; sid:1;)"#, true);
}

#[test]
fn payload22() {
    check(b"\x01\x02\x03\x04\x05\x066\x07\x08\t\n\x0b\x0c\r\x0e\x0f",
        r#"alert tcp any any -> any any (msg:"dummy"; content:"|01 02 03 04|"; byte_extract:1,2,one,string,dec,relative; content:"|09 0A 0B 0C|"; within:one; sid:1;)"#, true);
}

#[test]
fn payload23() {
    check(b"\x01\x02\x03\x04\x05\x062\x07\x08\t3\x0b\x0c\r2\x0f",
        r#"alert tcp any any -> any any (msg:"dummy"; content:"|01 02 03 04|"; byte_extract:1,2,one,string,dec,relative; byte_extract:1,3,two,string,dec,relative; byte_test:1,=,one,two,string,dec,relative; sid:1;)"#, true);
}

#[test]
fn payload24() {
    check(b"\x01\x02\x03\x04\x05\x062\x07\x083\n\x0b\x0c\r\x0e\x0f",
        r#"alert tcp any any -> any any (msg:"dummy"; content:"|01 02 03 04|"; byte_extract:1,2,one,string,dec,relative; byte_jump:1,one,string,dec,relative; content:"|0D 0E 0F|"; distance:0; sid:1;)"#, true);
}

#[test]
fn payload25() {
    check(b"\x01\x02\x03\x04\x05\x065\x07\x08\t\n\x0b\x0c\r\x0e\x0f",
        r#"alert tcp any any -> any any (msg:"dummy"; content:"|35 07 08 09|"; byte_extract:1,-4,one,string,dec,relative; content:"|0C 0D 0E 0F|"; distance:one; sid:1;)"#, true);
}

#[test]
fn payload26() {
    check(b"\x01\x02\x03\x04\x05\x065\x07\x08\t\n\x0b\x0c\r\x0e\x0f",
        r#"alert tcp any any -> any any (msg:"dummy"; content:"|35 07 08 09|"; byte_extract:1,-3000,one,string,dec,relative; content:"|0C 0D 0E 0F|"; distance:one; sid:1;)"#, false);
}

#[test]
fn payload27() {
    check(b"dummypayload",
        r#"alert tcp any any -> any any (content:"dummy"; depth:5; sid:1;)"#, true);
}

#[test]
fn payload28() {
    check(b"dummypayload",
        r#"alert tcp any any -> any any (content:"payload"; offset:4; depth:12; sid:1;)"#, true);
}

#[test]
fn payload29() {
    check(b"this is a super dupernova in super nova now",
        r#"alert tcp any any -> any any (msg:"dummy"; pcre:/^.{4}/; content:"nova"; within:4; sid:1;)"#, false);
}

#[test]
fn payload30() {
    check(b"xyonexxxxxxtwojunkonetwo",
        r#"alert tcp any any -> any any (content:"one"; pcre:"/^two/R"; sid:1;)"#, true);
}

#[test]
fn payload31() {
    check(b"xyonexxxxxxtwojunkonetwo",
        r#"alert tcp any any -> any any (content:"one"; pcre:"/(fiv|^two)/R"; sid:1;)"#, true);
}

#[test]
fn payload32() {
    check(b"dummy2xxcardmessage",
        r#"alert tcp any any -> any any (msg:"crash"; content:"message"; byte_jump:2,-14,string,dec,relative; content:"card"; within:4; sid:1;)"#, true);
}

#[test]
fn payload33() {
    check(b"dummy2xxcardmessage",
        r#"alert tcp any any -> any any (msg:"crash"; content:"message"; byte_test:1,=,2,-14,string,dec,relative; sid:1;)"#, true);
}

#[test]
fn payload34() {
    check(b"dummy2xxcardmessage",
        r#"alert tcp any any -> any any (msg:"crash"; content:"message"; byte_extract:1,-14,boom,string,dec,relative; sid:1;)"#, true);
}
