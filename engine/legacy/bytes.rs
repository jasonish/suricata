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

// Packet fixtures from detect-bytejump.c, detect-bytemath.c and
// detect-isdataat.c, replayed through decoding and inspection.
use super::*;

const REQUEST: &[u8] = b"GET /AllWorkAndNoPlayMakesWillADullBoy HTTP/1.0User-Agent: Wget/1.11.4Accept: */*Host: www.google.comConnection: Keep-AliveDate: Mon, 04 Jan 2010 17:29:39 GMT";

macro_rules! tcp {
    ($test:ident, $input:expr, $rule:expr, $expected:expr) => {
        #[test]
        fn $test() {
            let frames = tcp_exchange(80, &[(false, $input)]);
            assert_eq!(replay(101, &frames, &[$rule]), $expected);
        }
    };
}

tcp!(jump01, REQUEST,
    r#"alert tcp any any -> any any (msg:"pcre + byte_test + relative"; pcre:"/AllWorkAndNoPlayMakesWillADullBoy/"; byte_jump:1,6,relative,string,dec; content:"0"; sid:134; rev:1;)"#, [134]);
tcp!(jump02, &[
        0x00, 0x00, 0x00, 0x77, 0xff, 0x53, 0x4d, 0x42, 0x2f, 0x00, 0x00, 0x00,
        0x00, 0x18, 0x01, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x92, 0xa4, 0x01, 0x08, 0x17, 0x5c,
        0x0e, 0xff, 0x00, 0x00, 0x00, 0x01, 0x40, 0x48, 0x00, 0x00, 0x00, 0xff,
    ],
    r#"alert tcp any any -> any any (msg:"byte_jump with byte_jump + relative"; byte_jump:1,13; byte_jump:4,0,relative; content:"|48 00 00|"; within:3; sid:144; rev:1;)"#, [144]);
#[test]
fn jump03() {
    // The reference cannot match this rule because its offset is
    // outside the permitted range, so it fails during setup.
    assert!(Rule::parse(r#"alert tcp any any -> any any (msg:"byte_jump"; byte_jump:1,214748364; sid:1; rev:1;)"#).is_err());
}

tcp!(jump04, b"XYZ04abcdABCD",
    r#"alert tcp any any -> any any (content:"XYZ"; byte_jump:2,0,relative,string,dec; content:"ABCD"; distance:0; within:4; sid:1; rev:1;)"#, [1]);
tcp!(jump05, b"XYZ04abcdABCD",
    r#"alert tcp any any -> any any (content:"XYZ"; byte_jump:2,0,relative,string,dec; content:"cdABCD"; within:6; sid:1; rev:1;)"#, Vec::<u32>::new());
tcp!(jump06, b"XX04abcdABCD",
    r#"alert tcp any any -> any any (content:"XX"; byte_jump:2,0,relative,string,dec,from_beginning; content:"ABCD"; distance:4; within:4; sid:1; rev:1;)"#, [1]);
tcp!(jump07, b"XX04abcdABCD",
    r#"alert tcp any any -> any any (content:"XX"; byte_jump:2,0,relative,string,dec,from_beginning; content:"abcdABCD"; distance:0; within:8; sid:1; rev:1;)"#, [1]);
tcp!(jump08, b"XX04abcdABCD",
    r#"alert tcp any any -> any any (content:"XX"; byte_jump:2,0,relative,string,dec,from_end, post_offset -8; content:"ABCD";  sid:1; rev:1;)"#, [1]);
tcp!(isdataat02, REQUEST,
    r#"alert tcp any any -> any any (msg:"pcre with isdataat + relative"; pcre:"/A(ll|pp)WorkAndNoPlayMakesWillADullBoy/"; isdataat:96,relative; sid:1;)"#, [1]);
tcp!(isdataat03, REQUEST,
    r#"alert tcp any any -> any any (msg:"byte_jump match = 0 with distance content HTTP/1. relative against HTTP/1.0"; byte_jump:1,46,string,dec; isdataat:87,relative; sid:109; rev:1;)"#, [109]);

pub(crate) fn datagram(protocol: u8, payload: &[u8]) -> Vec<u8> {
    let mut ip = vec![0x45, 0, 0, 0, 0, 1, 0, 0, 64, protocol, 0, 0, 192, 168, 1, 5, 192, 168, 1, 1];
    ip[2..4].copy_from_slice(&u16::try_from(payload.len() + 28).unwrap().to_be_bytes());
    if protocol == 17 {
        ip.extend(41424u16.to_be_bytes());
        ip.extend(53u16.to_be_bytes());
        ip.extend(u16::try_from(payload.len() + 8).unwrap().to_be_bytes());
        ip.extend([0, 0]);
    } else {
        ip.extend([8, 0, 0, 0, 0, 1, 0, 1]);
    }
    ip.extend_from_slice(payload);
    ip
}

#[test]
fn isdataat01() {
    let rules = [
        r#"alert ip any any -> any any (msg:"Testing window 1"; isdataat:6; sid:1;)"#,
        r#"alert ip any any -> any any (msg:"Testing window 2"; content:"all"; isdataat:1, relative; isdataat:6; sid:2;)"#,
        r#"alert ip any any -> any any (msg:"Testing window 3"; isdataat:8; sid:3;)"#,
        r#"alert ip any any -> any any (msg:"Testing window 4"; content:"Hi"; isdataat:5, relative; sid:4;)"#,
        r#"alert ip any any -> any any (msg:"Testing window 4"; content:"Hi"; isdataat:6, relative; sid:5;)"#,
    ];
    let input = b"Hi all!";
    for frames in [tcp_exchange(80, &[(false, input)]), vec![datagram(17, input)], vec![datagram(1, input)]] {
        let mut hits = replay(101, &frames, &rules);
        hits.sort_unstable();
        assert_eq!(hits, [1, 2, 4]);
    }
}

#[test]
fn math01() {
    let packet = datagram(17, &[
        0x38, 0x35, 0x6d, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x6d, 0x00, 0x01, 0x00,
    ]);
    let rules = [
        r#"alert udp any any -> any any (byte_extract: 1, 0, extracted_val, relative;byte_math: bytes 1, offset 1, oper +, rvalue extracted_val, result var;byte_test: 2, =, var, 13;msg:"Byte extract and byte math with byte test verification";sid:1;)"#,
        r#"alert udp any any -> any any (byte_extract: 1, 0, extracted_val, relative;byte_math: bytes 1, offset 1, oper +, rvalue extracted_val, result var;byte_test: 2, !=, var, 13;msg:"Byte extract and byte math with byte test verification";sid:2;)"#,
        r#"alert udp any any -> any any (byte_extract: 1, 0, extracted_val, relative;byte_math: bytes 1, offset 1, oper +, rvalue extracted_val, result var;byte_test: 2, <, var, 15;msg:"Byte extract and byte math with byte test verification";sid:3;)"#,
    ];
    assert_eq!(replay(101, &[packet], &rules), [1, 3]);
}

#[test]
fn math02() {
    let packet = datagram(17, &[
        0x38, 0x35, 0x6d, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x70, 0x00, 0x01, 0x00,
    ]);
    let rules = [
        r#"alert udp any any -> any any (byte_extract: 1, 0, extracted_val, relative;byte_math: bytes 1, offset -1, oper +, rvalue extracted_val, result var, relative;byte_test: 2, =, var, 13;msg:"Byte extract and byte math with byte test verification";sid:1;)"#,
        r#"alert udp any any -> any any (byte_extract: 1, 0, extracted_val, relative;byte_math: bytes 1, offset -1, oper +,  rvalue extracted_val, result var, relative;byte_test: 2, !=, var, 13;msg:"Byte extract and byte math with byte test verification";sid:2;)"#,
        r#"alert udp any any -> any any (byte_extract: 1, 0, extracted_val, relative;byte_math: bytes 1, offset -1, oper +, rvalue extracted_val, result var, relative;byte_test: 2, <, var, 15;msg:"Byte extract and byte math with byte test verification";sid:3;)"#,
    ];
    assert_eq!(replay(101, &[packet], &rules), [1, 3]);
}

#[test]
fn math03() {
    let packet = datagram(17, &[
        0x40, 0xff, 0x00,
    ]);
    let rules = [
        r#"alert udp any any -> any any (byte_extract: 1, 0, shift;byte_math: bytes 1, offset 1, oper >>, rvalue shift, result var;byte_test: 1, =, var, 2;sid:1;)"#,
    ];
    assert_eq!(replay(101, &[packet], &rules), [1]);
}
