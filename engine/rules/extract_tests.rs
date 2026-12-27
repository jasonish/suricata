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

// src/detect-byte-extract.c. The parser returns a borrowed name. The
// executable operation uses a numeric slot and validated byte widths.
use super::*;
use super::super::{Buffer, Condition, Content, Rule};
use crate::detect::byte_extract::*;
use crate::detect::ByteBase::*;
use crate::detect::ByteEndian::*;

const REL: u16 = DETECT_BYTE_EXTRACT_FLAG_RELATIVE;
const MULT: u16 = DETECT_BYTE_EXTRACT_FLAG_MULTIPLIER;
const ALIGN: u16 = DETECT_BYTE_EXTRACT_FLAG_ALIGN;
const ENDIAN: u16 = DETECT_BYTE_EXTRACT_FLAG_ENDIAN;
const STRING: u16 = DETECT_BYTE_EXTRACT_FLAG_STRING;
const BASE: u16 = DETECT_BYTE_EXTRACT_FLAG_BASE;

macro_rules! extract {
    ($name:ident, $text:literal, $offset:expr, $flags:expr, $endian:ident, $base:ident, $align:expr, $mult:expr) => {
        #[test]
        fn $name() {
            let (_, parsed) = parse_byteextract($text).unwrap();
            assert_eq!(parsed, ByteExtract {
                nbytes: 4, offset: $offset, name: "one", flags: $flags,
                endian: $endian, base: $base, align_value: $align, multiplier_value: $mult,
            });
            let mut names = Vec::new();
            let op = Operation::parse("byte_extract", $text, &mut names).unwrap();
            assert_eq!(names, ["one"]);
            assert_eq!(op.dce, $endian == EndianDCE);
            assert_eq!(op.little, $endian == LittleEndian);
            assert_eq!(op.relative, ($flags) & REL != 0);
            assert_eq!(op.align.unwrap_or(0), $align);
            assert_eq!(op.multiplier.unwrap_or(1), $mult);
        }
    };
}

extract!(test01, "4, 2, one", 2, 0, BigEndian, BaseDec, 0, 1);
extract!(test02, "4, 2, one, relative", 2, REL, BigEndian, BaseDec, 0, 1);
extract!(test03, "4, 2, one, multiplier 10", 2, MULT, BigEndian, BaseDec, 0, 10);
extract!(test04, "4, 2, one, relative, multiplier 10", 2, REL | MULT, BigEndian, BaseDec, 0, 10);
extract!(test05, "4, 2, one, big", 2, ENDIAN, BigEndian, BaseDec, 0, 1);
extract!(test06, "4, 2, one, little", 2, ENDIAN, LittleEndian, BaseDec, 0, 1);
extract!(test07, "4, 2, one, dce", 2, ENDIAN, EndianDCE, BaseDec, 0, 1);
extract!(test08, "4, 2, one, string, hex", 2, STRING | BASE, BigEndian, BaseHex, 0, 1);
extract!(test09, "4, 2, one, string, oct", 2, STRING | BASE, BigEndian, BaseOct, 0, 1);
extract!(test10, "4, 2, one, string, dec", 2, STRING | BASE, BigEndian, BaseDec, 0, 1);
extract!(test11, "4, 2, one, align 4", 2, ALIGN, BigEndian, BaseDec, 4, 1);
extract!(test12, "4, 2, one, align 4, relative", 2, ALIGN | REL, BigEndian, BaseDec, 4, 1);
extract!(test13, "4, 2, one, align 4, relative, big", 2, ALIGN | REL | ENDIAN, BigEndian, BaseDec, 4, 1);
extract!(test14, "4, 2, one, align 4, relative, dce", 2, ALIGN | REL | ENDIAN, EndianDCE, BaseDec, 4, 1);
extract!(test15, "4, 2, one, align 4, relative, little", 2, ALIGN | REL | ENDIAN, LittleEndian, BaseDec, 4, 1);
extract!(test16, "4, 2, one, align 4, relative, little, multiplier 2", 2, ALIGN | REL | ENDIAN | MULT, LittleEndian, BaseDec, 4, 2);
extract!(test63, "4, -2, one", -2, 0, BigEndian, BaseDec, 0, 1);
extract!(test_parse_no_base, "4, 2, one, string", 2, STRING, BigEndian, BaseDec, 0, 1);

macro_rules! accept {
    ($name:ident, $text:literal, $ok:expr) => {
        #[test]
        fn $name() {
            let result = Operation::parse("byte_extract", $text, &mut Vec::new());
            assert_eq!(result.is_ok(), $ok, "{}", $text);
        }
    };
}

accept!(test17, "4, 2, one, align 4, relative, little, multiplier 2, string hex", false);
accept!(test18, "4, 2, one, align 4, relative, little, multiplier 2, relative", false);
accept!(test19, "4, 2, one, align 4, relative, little, multiplier 2, little", false);
accept!(test20, "4, 2, one, align 4, relative, multiplier 2, align 2", false);
accept!(test21, "4, 2, one, align 4, multiplier 2, relative, multiplier 2", false);
accept!(test22, "4, 2, one, align 4, string hex, relative, string hex", false);
accept!(test23, "4, 2, one, align 4, string hex, relative, string oct", false);
accept!(test24, "24, 2, one, align 4, string hex, relative", false);
accept!(test25, "9, 2, one, align 4, little, relative", false);
accept!(test26, "4, 2, one, align 4, little, relative, multiplier 65536", false);
accept!(test27, "4, 2, one, align 4, little, relative, multiplier 0", false);
accept!(test28, "23, 2, one, string, oct", true);
accept!(test29, "24, 2, one, string, oct", false);
accept!(test30, "20, 2, one, string, dec", true);
accept!(test31, "21, 2, one, string, dec", false);
accept!(test32, "14, 2, one, string, hex", true);
accept!(test33, "15, 2, one, string, hex", true);

#[test]
fn test_string_max_bytes() {
    for (n, base, radix) in [(16, "hex", 16), (20, "dec", 10)] {
        let check = |n| Operation::parse("byte_extract", &format!("{n}, 0, one, string, {base}"), &mut Vec::new());
        let op = check(n).unwrap();
        assert_eq!(op.base, Some(radix));
        assert!(matches!(op.width, Operand::Number(w) if w == n));
        assert!(check(n + 1).is_err());
    }
}

// C checks linked lists and local IDs. The Rust compiler uses a linear
// program per buffer and shared slots across the buffers of a rule.
#[derive(Debug, PartialEq)]
enum Step<'a> {
    Literal(&'a [u8]),
    Bound(&'a [u8], Vec<(&'a str, usize)>),
    Regex,
    Extract(usize, u64, bool),
    Compare(u64, Operand, Operand),
    Jump(u64, Operand),
    Available(Operand, bool),
}

use Step::*;
use Operand::{Number, Slot};

fn step(content: &Content) -> Step<'_> {
    if let Some(modifiers) = &content.modifiers {
        if let Some(op) = &modifiers.operation {
            let Number(width) = op.width else { panic!("expected literal width") };
            return match op.action {
                Action::Extract(slot) => {
                    let Number(offset) = op.offset else { panic!("expected literal offset") };
                    assert_eq!((width, op.base, op.multiplier, op.align), (4, Some(16), None, None));
                    assert!(!op.backwards && !op.dce && !op.little);
                    Extract(slot, offset, op.relative)
                }
                Action::Test(Test::Equal, false, rhs) => Compare(width, rhs, op.offset),
                Action::Jump(_) => Jump(width, op.offset),
                Action::Available { negative: false, .. } => Available(op.offset, op.relative),
                _ => panic!("unexpected byte operation"),
            };
        }
        if !modifiers.variables.is_empty() {
            return Bound(&content.bytes, modifiers.variables.iter().map(|(k, v)| (k.as_str(), *v)).collect())
        }
    }
    if content.pattern.is_some() || content.literal_pcre { Regex } else { Literal(&content.bytes) }
}

fn check(text: &str, payload: &[Step<'_>], uri: &[Step<'_>], file: &[Step<'_>]) {
    let rule = Rule::parse(&format!("alert tcp any any -> any any ({text} sid:1;)")).unwrap();
    let mut compiled: [Vec<_>; 3] = Default::default();
    for cond in &rule.conditions {
        let Condition::Content(head) = cond else { panic!("unexpected condition") };
        for item in std::iter::once(head).chain(&head.following) {
            let buffer = match item.buffer {
                Buffer::Payload => 0,
                Buffer::Http(crate::http::Buffer::Uri) => 1,
                Buffer::Http(crate::http::Buffer::ResponseBody) => 2,
                _ => panic!("unexpected buffer"),
            };
            compiled[buffer].push(step(item));
        }
    }
    assert_eq!(compiled[0], payload, "packet payload");
    assert_eq!(compiled[1], uri, "HTTP URI");
    assert_eq!(compiled[2], file, "file data");
}

const ONE: Step<'static> = Literal(b"one");
const TWO: Step<'static> = Literal(b"two");
const FIRST: Step<'static> = Extract(0, 0, false);
const SECOND: Step<'static> = Extract(1, 0, false);
const RELATIVE: Step<'static> = Extract(0, 0, true);

#[test]
fn test34() {
    check(r#"content:"one"; byte_extract:4,2,two,relative,string,hex;"#,
        &[ONE, Extract(0, 2, true)], &[], &[]);
}

#[test]
fn test35() {
    check(r#"content:"one"; pcre:/asf/; byte_extract:4,0,two,relative,string,hex;"#,
        &[ONE, Regex, RELATIVE], &[], &[]);
}

#[test]
fn test36() {
    check(r#"content:"one"; byte_jump:1,13; byte_extract:4,0,two,relative,string,hex;"#,
        &[ONE, Jump(1, Number(13)), RELATIVE], &[], &[]);
}

#[test]
fn test37() {
    check(r#"content:"one"; uricontent:"two"; byte_extract:4,0,two,relative,string,hex;"#,
        &[ONE], &[TWO, RELATIVE], &[]);
}

#[test]
fn test38() {
    check(r#"content:"one"; uricontent:"two"; byte_extract:4,0,two,string,hex;"#,
        &[ONE, FIRST], &[TWO], &[]);
}

#[test]
fn test39() {
    check(r#"content:"one"; content:"two"; http_uri; byte_extract:4,0,two,relative,string,hex;"#,
        &[ONE], &[TWO, RELATIVE], &[]);
}

#[test]
fn test40() {
    check(r#"content:"one"; content:"two"; http_uri; byte_extract:4,0,two,string,hex;"#,
        &[ONE, FIRST], &[TWO], &[]);
}

#[test]
fn test41() {
    check(r#"content:"one"; byte_extract:4,0,two,string,hex; byte_extract:4,0,three,string,hex;"#,
        &[ONE, FIRST, SECOND], &[], &[]);
}

#[test]
fn test42() {
    check(r#"content:"one"; byte_extract:4,0,two,string,hex; uricontent: "three"; byte_extract:4,0,four,string,hex,relative; byte_extract:4,0,five,string,hex;"#,
        &[ONE, FIRST, Extract(2, 0, false)], &[Literal(b"three"), Extract(1, 0, true)], &[]);
}

#[test]
fn test43() {
    check(r#"content:"one"; byte_extract:4,0,two,string,hex; content: "three"; offset:two;"#,
        &[ONE, FIRST, Bound(b"three", vec![("offset", 0)])], &[], &[]);
}

#[test]
fn test44() {
    check(r#"content:"one"; byte_extract:4,0,two,string,hex; byte_extract:4,0,three,string,hex; content: "four"; offset:two; content: "five"; offset:three;"#,
        &[ONE, FIRST, SECOND, Bound(b"four", vec![("offset", 0)]), Bound(b"five", vec![("offset", 1)])], &[], &[]);
}

#[test]
fn test45() {
    check(r#"content:"one"; byte_extract:4,0,two,string,hex; content: "three"; depth:two;"#,
        &[ONE, FIRST, Bound(b"three", vec![("depth", 0)])], &[], &[]);
}

#[test]
fn test46() {
    check(r#"content:"one"; byte_extract:4,0,two,string,hex; byte_extract:4,0,three,string,hex; content: "four"; depth:two; content: "five"; depth:three;"#,
        &[ONE, FIRST, SECOND, Bound(b"four", vec![("depth", 0)]), Bound(b"five", vec![("depth", 1)])], &[], &[]);
}

#[test]
fn test47() {
    check(r#"content:"one"; byte_extract:4,0,two,string,hex; content: "three"; distance:two;"#,
        &[ONE, FIRST, Bound(b"three", vec![("distance", 0)])], &[], &[]);
}

#[test]
fn test48() {
    check(r#"content:"one"; byte_extract:4,0,two,string,hex; byte_extract:4,0,three,string,hex; content: "four"; distance:two; content: "five"; distance:three;"#,
        &[ONE, FIRST, SECOND, Bound(b"four", vec![("distance", 0)]), Bound(b"five", vec![("distance", 1)])], &[], &[]);
}

#[test]
fn test49() {
    check(r#"content:"one"; byte_extract:4,0,two,string,hex; content: "three"; within:two;"#,
        &[ONE, FIRST, Bound(b"three", vec![("within", 0)])], &[], &[]);
}

#[test]
fn test50() {
    check(r#"content:"one"; byte_extract:4,0,two,string,hex; byte_extract:4,0,three,string,hex; content: "four"; within:two; content: "five"; within:three;"#,
        &[ONE, FIRST, SECOND, Bound(b"four", vec![("within", 0)]), Bound(b"five", vec![("within", 1)])], &[], &[]);
}

#[test]
fn test51() {
    check(r#"content:"one"; byte_extract:4,0,two,string,hex; byte_test: 2,=,10, two;"#,
        &[ONE, FIRST, Compare(2, Number(10), Slot(0))], &[], &[]);
}

#[test]
fn test52() {
    check(r#"content:"one"; byte_extract:4,0,two,string,hex; byte_extract:4,0,three,string,hex; byte_test: 2,=,two,three; byte_test: 3,=,10,three;"#,
        &[ONE, FIRST, SECOND, Compare(2, Slot(0), Slot(1)), Compare(3, Number(10), Slot(1))], &[], &[]);
}

#[test]
fn test53() {
    check(r#"content:"one"; byte_extract:4,0,two,string,hex; byte_jump: 2,two;"#,
        &[ONE, FIRST, Jump(2, Slot(0))], &[], &[]);
}

#[test]
fn test54() {
    check(r#"content:"one"; byte_extract:4,0,two,string,hex; byte_extract:4,0,three,string,hex; byte_jump: 2,two; byte_jump: 3,three;"#,
        &[ONE, FIRST, SECOND, Jump(2, Slot(0)), Jump(3, Slot(1))], &[], &[]);
}

#[test]
fn test55() {
    check(r#"content:"one"; byte_extract:4,0,two,string,hex; byte_extract:4,0,three,string,hex; byte_extract:4,0,four,string,hex; byte_extract:4,0,five,string,hex; content: "four"; within:two; distance:three;"#,
        &[ONE, FIRST, SECOND, Extract(2, 0, false), Extract(3, 0, false), Bound(b"four", vec![("within", 0), ("distance", 1)])], &[], &[]);
}

#[test]
fn test56() {
    check(r#"uricontent:"urione"; content:"one"; byte_extract:4,0,two,string,hex; byte_extract:4,0,three,string,hex; byte_extract:4,0,four,string,hex; byte_extract:4,0,five,string,hex; content: "four"; within:two; distance:three;"#,
        &[ONE, FIRST, SECOND, Extract(2, 0, false), Extract(3, 0, false), Bound(b"four", vec![("within", 0), ("distance", 1)])], &[Literal(b"urione")], &[]);
}

#[test]
fn test57() {
    check(r#"content:"one"; uricontent: "urione"; byte_extract:4,0,two,string,hex,relative; byte_extract:4,0,three,string,hex,relative; byte_extract:4,0,four,string,hex,relative; byte_extract:4,0,five,string,hex,relative; uricontent: "four"; within:two; distance:three;"#,
        &[ONE], &[Literal(b"urione"), RELATIVE, Extract(1, 0, true), Extract(2, 0, true), Extract(3, 0, true), Bound(b"four", vec![("within", 0), ("distance", 1)])], &[]);
}

#[test]
fn test58() {
    check(r#"content:"one"; byte_extract:4,0,two,string,hex; byte_extract:4,0,three,string,hex; byte_jump: 2,two; byte_jump: 3,three; isdataat: three;"#,
        &[ONE, FIRST, SECOND, Jump(2, Slot(0)), Jump(3, Slot(1)), Available(Slot(1), false)], &[], &[]);
}

#[test]
fn test59() {
    check(r#"content:"one"; byte_extract:4,0,two,string,hex; byte_extract:4,0,three,string,hex; byte_jump: 2,two; byte_jump: 3,three; isdataat: three,relative;"#,
        &[ONE, FIRST, SECOND, Jump(2, Slot(0)), Jump(3, Slot(1)), Available(Slot(1), true)], &[], &[]);
}

#[test]
fn test60() {
    check(r#"content:"one"; byte_extract:4,0,two,string,hex,relative; uricontent: "three"; byte_extract:4,0,four,string,hex,relative; isdataat: two;"#,
        &[ONE, RELATIVE, Available(Slot(0), false)], &[Literal(b"three"), Extract(1, 0, true)], &[]);
}

#[test]
fn test61() {
    check(r#"content:"one"; byte_extract:4,0,two,string,hex,relative; uricontent: "three"; byte_extract:4,0,four,string,hex,relative; isdataat: four, relative;"#,
        &[ONE, RELATIVE], &[Literal(b"three"), Extract(1, 0, true), Available(Slot(1), true)], &[]);
}

#[test]
fn test62() {
    check(r#"file_data; byte_extract:4,2,two,relative,string,hex;"#,
        &[], &[], &[Extract(0, 2, true)]);
}
