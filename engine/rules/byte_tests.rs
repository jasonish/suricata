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

// Parser and rule-setup tests from detect-bytetest.c, detect-bytejump.c
// and detect-bytemath.c. Test the operations that the evaluator receives.
use super::*;
use super::super::{Buffer, Condition, Rule};
use Operand::Number;

fn operation(name: &str, text: &str) -> Operation {
    Operation::parse(name, text, &mut Vec::new()).unwrap()
}

fn selected(rule: &Rule) -> (Buffer, &Operation) {
    let mut operations = rule.conditions.iter().filter_map(|c| match c {
        Condition::Content(head) => Some(head),
        _ => None,
    }).flat_map(|head| std::iter::once(head).chain(&head.following))
      .filter_map(|part| Some((part.buffer, part.modifiers.as_ref()?.operation.as_ref()?)));
    let op = operations.next().expect("missing byte operation");
    assert!(operations.next().is_none());
    op
}

macro_rules! invalid {
    ($test:ident, $keyword:literal, $text:literal) => {
        #[test]
        fn $test() {
            assert!(Operation::parse($keyword, $text, &mut Vec::new()).is_err(), "{}", $text);
        }
    };
}

macro_rules! comparison {
    ($test:ident, $text:literal, $width:expr, $cmp:ident, $neg:expr, $rhs:expr,
        $base:expr, $rel:expr, $little:expr, $dce:expr, $mask:expr) => {
        #[test]
        fn $test() {
            let op = operation("byte_test", $text);
            let Action::Test(cmp, negated, value) = op.action else { panic!() };
            assert_eq!((cmp, negated, value), (Test::$cmp, $neg, Number($rhs)));
            assert_eq!((op.width, op.offset, op.base), (Number($width), Number(0), $base));
            assert_eq!((op.relative, op.little, op.dce, op.mask), ($rel, $little, $dce, $mask));
            if let Some(mask) = op.mask { assert_eq!(mask.trailing_zeros(), 3); }
        }
    };
}

comparison!(byte_test01, "4, =, 1 , 0", 4, Equal, false, 1, None, false, false, false, None);
comparison!(byte_test02, "4, !=, 1, 0", 4, Equal, true, 1, None, false, false, false, None);
comparison!(byte_test03, "4, !=, 1, 0, relative", 4, Equal, true, 1, None, true, false, false, None);
comparison!(byte_test04, "4, !=, 1, 0, string, oct", 4, Equal, true, 1, Some(8), false, false, false, None);
comparison!(byte_test05, "4, =, 1, 0, string, dec", 4, Equal, false, 1, Some(10), false, false, false, None);
comparison!(byte_test06, "4, >, 1, 0, string, hex", 4, Greater, false, 1, Some(16), false, false, false, None);
comparison!(byte_test07, "4, <, 5, 0, big", 4, Less, false, 5, None, false, false, false, None);
comparison!(byte_test08, "4, <, 5, 0, little", 4, Less, false, 5, None, false, true, false, None);
comparison!(byte_test09, "4, !, 5, 0", 4, Equal, true, 5, None, false, false, false, None);
comparison!(byte_test10, "\t4 , ! &, 5\t, 0 , little ", 4, And, true, 5, None, false, true, false, None);
comparison!(byte_test11, "4,!^,5,0,little,string,relative,hex", 4, Xor, true, 5, Some(16), true, true, false, None);
invalid!(byte_test12, "byte_test", "4, =, 1, 0, hex");
invalid!(byte_test13, "byte_test", "9, =, 1, 0");
comparison!(byte_test14, "23,=,0xffffffffffffffffULL,0,string,oct", 23, Equal, false, u64::MAX, Some(8), false, false, false, None);
invalid!(byte_test15, "byte_test", "24, =, 0xffffffffffffffffULL, 0, string");
invalid!(byte_test16, "byte_test", "4,=,0,0xffffffffffffffffULL");
comparison!(byte_test17, "4, <, 5, 0, dce", 4, Less, false, 5, None, false, false, true, None);
comparison!(byte_test18, "4, <, 5, 0", 4, Less, false, 5, None, false, false, false, None);
comparison!(byte_test23, "4, <, 5, 0, bitmask 0xf8", 4, Less, false, 5, None, false, false, false, Some(0xf8));
comparison!(byte_test24, "4, !<, 5, 0, relative,string,hex, big, bitmask 0xf8", 4, Less, true, 5, Some(16), true, false, false, Some(0xf8));
comparison!(byte_test25, "20, =, 1, 0, string, dec", 20, Equal, false, 1, Some(10), false, false, false, None);
invalid!(byte_test26, "byte_test", "21, =, 1, 0, string, dec");
comparison!(byte_test27, "16, =, 1, 0, string, hex", 16, Equal, false, 1, Some(16), false, false, false, None);
invalid!(byte_test28, "byte_test", "17, =, 1, 0, string, hex");

macro_rules! jump {
    ($test:ident, $text:literal, $width:expr, $base:expr, $origin:ident, $aligned:expr, $mult:expr, $post:expr) => {
        #[test]
        fn $test() {
            let op = operation("byte_jump", $text);
            let Action::Jump(jump) = op.action else { panic!() };
            assert_eq!((op.width, op.offset, op.base), (Number($width), Number(0), $base));
            assert_eq!((op.relative, op.little, jump.align), ($aligned, $aligned, $aligned));
            assert!(matches!(jump.origin, Origin::$origin));
            assert_eq!((jump.multiplier, jump.post_offset), ($mult, $post));
        }
    };
}

jump!(byte_jump01, "4,0", 4, None, Cursor, false, None, None);
jump!(byte_jump02, "4, 0", 4, None, Cursor, false, None, None);
jump!(byte_jump03, " 4,0 , relative , little, string, dec, align, from_beginning", 4, Some(10), Beginning, true, None, None);
jump!(byte_jump04, " 4,0 , relative , little, string, dec, align, from_beginning , multiplier 2 , post_offset -16 ", 4, Some(10), Beginning, true, Some(2), Some(-16));
invalid!(byte_jump05, "byte_jump", " 4,0 , relative , little, dec, align, from_beginning");
invalid!(byte_jump06, "byte_jump", "9, 0");
invalid!(byte_jump07, "byte_jump", "24, 0, string, dec");
invalid!(byte_jump08, "byte_jump", "4, 0xffffffffffffffff");
jump!(byte_jump13, " 4,0 , relative , little, string, dec, align, from_end", 4, Some(10), End, true, None, None);
invalid!(byte_jump14, "byte_jump", " 4,0 , relative , little, string, dec, align, from_beginning, from_end");
jump!(byte_jump17, "20, 0, string, dec", 20, Some(10), Cursor, false, None, None);
invalid!(byte_jump18, "byte_jump", "21, 0, string, dec");
jump!(byte_jump19, "16, 0, string, hex", 16, Some(16), Cursor, false, None, None);
invalid!(byte_jump20, "byte_jump", "17, 0, string, hex");

#[test]
fn byte_jump09() {
    for (input, valid) in [
        ("4,0, align, multiplier 2, post_offset -16,dce", true),
        ("4,0, multiplier 2, post_offset -16,dce", true),
        ("4,0,post_offset -16,dce", true),
        ("4,0,dce", true),
        ("4,0,dce", true),
        ("4,0, string, dce", false),
        ("4,0, big, dce", false),
        ("4,0, little, dce", false),
        ("4,0, string, dec, dce", false),
        ("4,0, string, oct, dce", false),
        ("4,0, string, hex, dce", false),
        ("4,0, from_beginning, dce", false),
    ] {
        let parsed = Operation::parse("byte_jump", input, &mut Vec::new());
        assert_eq!(parsed.is_ok(), valid, "{input}");
        if let Ok(op) = parsed { assert!(op.dce); }
    }
}

#[test]
fn byte_test19() {
    for (input, valid) in [
        ("1,=,1,6,dce", true),
        ("1,=,1,6,string,dce", false),
        ("1,=,1,6,big,dce", false),
        ("1,=,1,6,little,dce", false),
        ("1,=,1,6,hex,dce", false),
        ("1,=,1,6,oct,dce", false),
        ("1,=,1,6,dec,dce", false),
    ] {
        let parsed = Operation::parse("byte_test", input, &mut Vec::new());
        assert_eq!(parsed.is_ok(), valid, "{input}");
        if let Ok(op) = parsed { assert!(op.dce); }
    }
}

#[test]
fn byte_jump10() {
    let sig = r#"alert tcp any any -> any any (msg:"Testing bytejump_body"; dce_iface:3919286a-b10c-11d0-9ba8-00c04fd92ef5; dce_stub_data; content:"one"; distance:0; byte_jump:4,0,align,multiplier 2, post_offset -16,relative,dce; sid:1;)"#;
    let rule = Rule::parse(sig).unwrap();
    let (buffer, op) = selected(&rule);
    assert!(op.relative && op.base.is_none() && !op.little);
    assert!(matches!(buffer, Buffer::DceStub) && op.dce);
    let Action::Jump(jump) = &op.action else { panic!() };
    assert!(jump.align);
    assert_eq!((op.width, op.offset), (Number(4), Number(0)));
    assert_eq!((jump.multiplier, jump.post_offset), (Some(2), Some(-16)));
    assert_eq!(op.mask, None);
}

#[test]
fn byte_jump11() {
    let sig = r#"alert tcp any any -> any any (msg:"Testing bytejump_body"; dce_iface:3919286a-b10c-11d0-9ba8-00c04fd92ef5; dce_stub_data; content:"one"; byte_jump:4,0,align,multiplier 2, post_offset -16,string,dce; sid:1;)"#;
    assert!(Rule::parse(sig).is_err());
}

#[test]
fn byte_jump12() {
    let sig = r#"alert tcp any any -> any any (file_data; byte_jump:4,0,align,multiplier 2, post_offset -16,relative; sid:1;)"#;
    let rule = Rule::parse(sig).unwrap();
    let (buffer, op) = selected(&rule);
    assert!(op.relative && op.base.is_none() && !op.little);
    assert!(matches!(buffer, Buffer::Http(crate::http::Buffer::ResponseBody)) && !op.dce);
    let Action::Jump(jump) = &op.action else { panic!() };
    assert!(jump.align);
    assert_eq!((op.width, op.offset), (Number(4), Number(0)));
    assert_eq!((jump.multiplier, jump.post_offset), (Some(2), Some(-16)));
    assert_eq!(op.mask, None);
}

#[test]
fn byte_jump15() {
    let sig = r#"alert tcp any any -> any any (msg:"Testing bytejump_body"; dce_iface:3919286a-b10c-11d0-9ba8-00c04fd92ef5; dce_stub_data; content:"one"; distance:0; byte_jump:4,0,align,multiplier 2, post_offset -16,relative,bitmask 0x8f40,dce; sid:1;)"#;
    let rule = Rule::parse(sig).unwrap();
    let (buffer, op) = selected(&rule);
    assert!(op.relative && op.base.is_none() && !op.little);
    assert!(matches!(buffer, Buffer::DceStub) && op.dce);
    let Action::Jump(jump) = &op.action else { panic!() };
    assert!(jump.align);
    assert_eq!((op.width, op.offset), (Number(4), Number(0)));
    assert_eq!((jump.multiplier, jump.post_offset), (Some(2), Some(-16)));
    assert_eq!(op.mask, Some(0x8f40));
    assert_eq!(op.mask.unwrap().trailing_zeros(), 6);
}

#[test]
fn byte_jump16() {
    let sig = r#"alert tcp any any -> any any (msg:"Testing bytejump_body"; dce_iface:3919286a-b10c-11d0-9ba8-00c04fd92ef5; dce_stub_data; content:"one"; distance:0; byte_jump:4,0,align,multiplier 2, post_offset -16,relative,bitmask 5304,dce; sid:1;)"#;
    let rule = Rule::parse(sig).unwrap();
    let (buffer, op) = selected(&rule);
    assert!(op.relative && op.base.is_none() && !op.little);
    assert!(matches!(buffer, Buffer::DceStub) && op.dce);
    let Action::Jump(jump) = &op.action else { panic!() };
    assert!(jump.align);
    assert_eq!((op.width, op.offset), (Number(4), Number(0)));
    assert_eq!((jump.multiplier, jump.post_offset), (Some(2), Some(-16)));
    assert_eq!(op.mask, Some(5304));
    assert_eq!(op.mask.unwrap().trailing_zeros(), 3);
}

#[test]
fn byte_test20() {
    let sig = r#"alert tcp any any -> any any (msg:"Testing bytetest_body"; dce_iface:3919286a-b10c-11d0-9ba8-00c04fd92ef5; dce_stub_data; content:"one"; distance:0; byte_test:1,=,1,6,relative,dce; sid:1;)"#;
    let rule = Rule::parse(sig).unwrap();
    let (buffer, op) = selected(&rule);
    assert!(op.relative && op.base.is_none() && !op.little);
    assert!(matches!(buffer, Buffer::DceStub) && op.dce);
    assert!(matches!(op.action, Action::Test(Test::Equal, false, Number(1))));
    assert_eq!((op.width, op.offset), (Number(1), Number(6)));
}

#[test]
fn byte_test21() {
    let sig = r#"alert tcp any any -> any any (msg:"Testing bytetest_body"; dce_iface:3919286a-b10c-11d0-9ba8-00c04fd92ef5; content:"one"; byte_test:1,=,1,6,string,dce; sid:1;)"#;
    assert!(Rule::parse(sig).is_err());
}

#[test]
fn byte_test22() {
    let sig = r#"alert tcp any any -> any any (file_data; byte_test:1,=,1,6,relative; sid:1;)"#;
    let rule = Rule::parse(sig).unwrap();
    let (buffer, op) = selected(&rule);
    assert!(op.relative && op.base.is_none() && !op.little);
    assert!(matches!(buffer, Buffer::Http(crate::http::Buffer::ResponseBody)) && !op.dce);
    assert!(matches!(op.action, Action::Test(Test::Equal, false, Number(1))));
    assert_eq!((op.width, op.offset), (Number(1), Number(6)));
}

const RELATIVE: u8 = DETECT_BYTEMATH_FLAG_RELATIVE;
const TEXT: u8 = DETECT_BYTEMATH_FLAG_STRING;
const ENDIAN: u8 = DETECT_BYTEMATH_FLAG_ENDIAN;
const MASK: u8 = DETECT_BYTEMATH_FLAG_BITMASK;

macro_rules! math {
    ($name:ident, $text:literal, $width:expr, $offset:expr, $rhs:expr, $result:literal, $flags:expr, $endian:ident, $mask:expr) => {
        #[test]
        fn $name() {
            let (_, m) = parse_bytemath($text).unwrap();
            assert_eq!((m.nbytes, m.offset, m.rvalue, m.result.to_str().unwrap()), ($width, $offset, $rhs, $result));
            assert_eq!(m.oper, ByteMathOperator::Addition);
            assert_eq!((m.flags, m.endian, m.base), ($flags, ByteEndian::$endian, crate::detect::ByteBase::BaseDec));
            assert_eq!(m.bitmask_val, $mask);
            if m.bitmask_val != 0 { assert_eq!(m.bitmask_val.trailing_zeros(), 6); }
        }
    };
}

math!(byte_math01, "bytes 4, offset 2, oper +,rvalue 10, result bar", 4, 2, 10, "bar", 0, BigEndian, 0);
invalid!(byte_math02, "byte_math", "bytes 257, offset 2, oper +, rvalue 39, result bar");
invalid!(byte_math03, "byte_math", "bytes 11, offset 2, oper +, rvalue 39, result bar");
invalid!(byte_math04, "byte_math", "bytes 4, offset 70000, oper +, rvalue 39, result bar");
invalid!(byte_math05, "byte_math", "bytes 11, offset 16, oper &,rvalue 39, result bar");
math!(byte_math06, "bytes 4, offset 0, oper +,rvalue 248, result var, relative", 4, 0, 248, "var", RELATIVE, BigEndian, 0);

#[test]
fn byte_math07() {
    let input = "bytes 4, offset 2, oper +,rvalue foo, result bar";
    let (_, m) = parse_bytemath(input).unwrap();
    assert_eq!(m.rvalue_str.unwrap().to_str().unwrap(), "foo");
    assert_eq!(m.result.to_str().unwrap(), "bar");
    assert_eq!((m.nbytes, m.offset, m.oper), (4, 2, ByteMathOperator::Addition));
    assert_eq!((m.endian, m.base), (ByteEndian::BigEndian, crate::detect::ByteBase::BaseDec));
    let op = Operation::parse("byte_math", input, &mut vec!["foo".into()]).unwrap();
    assert!(matches!(op.action, Action::Math(1, ByteMathOperator::Addition, Operand::Slot(0))));
}

invalid!(byte_math08, "byte_math", "bytes 4, offset 2, oper +,rvalue foo, result bar");
math!(byte_math09, "bytes 4, offset 2, oper +,rvalue 39, result bar, relative", 4, 2, 39, "bar", RELATIVE, BigEndian, 0);
math!(byte_math10, "bytes 4, offset 2, oper +,rvalue 39, result bar, endian big", 4, 2, 39, "bar", ENDIAN, BigEndian, 0);
math!(byte_math11, "bytes 4, offset 2, oper +, rvalue 39, result bar, dce", 4, 2, 39, "bar", ENDIAN, EndianDCE, 0);
math!(byte_math12, "bytes 4, offset 2, oper +,rvalue 39, result bar, relative, string dec", 4, 2, 39, "bar", RELATIVE | TEXT, BigEndian, 0);
math!(byte_math13, "bytes 4, offset 2, oper +, rvalue 39, result bar, relative,  string dec, bitmask 0x8f40", 4, 2, 39, "bar", RELATIVE | TEXT | MASK, BigEndian, 0x8f40);
invalid!(byte_math14, "byte_math", "bytes 4, offset 2, oper +,rvalue foo");
invalid!(byte_math15, "byte_math", "bytes 4, offset 2, oper +, result bar");
math!(byte_math16, "bytes 4, offset -2, oper +, rvalue 39, result bar, relative,  string dec, bitmask 0x8f40", 4, -2, 39, "bar", RELATIVE | TEXT | MASK, BigEndian, 0x8f40);

#[test]
fn byte_math17() {
    for op in [">>", "<<"] {
        assert!(parse_bytemath(&format!("bytes 4, offset 2, oper {op}, rvalue 64, result foo")).is_err());
    }
    assert!(parse_bytemath("bytes 4, offset 2, oper >>, rvalue 63, result foo").is_ok());
}

math!(byte_math18, "bytes 10, offset 2, oper +, rvalue 39, result bar, string dec", 10, 2, 39, "bar", TEXT, BigEndian, 0);
invalid!(byte_math19, "byte_math", "bytes 5, offset 2, oper +, rvalue 39, result bar");
math!(byte_math20, "bytes 5, offset 2, oper +, rvalue 39, result bar, string dec", 5, 2, 39, "bar", TEXT, BigEndian, 0);

#[test]
fn byte_math_context01() {
    let rule = Rule::parse(r#"alert tcp any any -> any any (msg:"Testing bytemath_body";
        content:"|00 04 93 F3|"; content:"|00 00 00 07|"; distance:4; within:4;
        byte_math:bytes 4, offset 0, oper +, rvalue 248, result var, relative; sid:1;)"#).unwrap();
    let (buffer, op) = selected(&rule);
    assert!(matches!(buffer, Buffer::Payload));
    assert_eq!((op.width, op.offset), (Number(4), Number(0)));
    assert!(matches!(op.action, Action::Math(0, ByteMathOperator::Addition, Number(248))));
    assert!(op.relative && !op.dce && !op.little && op.base.is_none());
    let Condition::Content(head) = &rule.conditions[0] else { panic!() };
    let mut values = Values::default();
    assert!(head.matches_with_bytes(&[0, 4, 0x93, 0xf3, 0, 0, 0, 0, 0, 0, 0, 7, 0, 0, 0, 1], &mut values));
    assert_eq!(values.read(0), Some(249));
}

// src/detect-isdataat.c
macro_rules! isdataat {
    ($name:ident, $input:literal, $relative:expr, $raw:expr) => {
        #[test]
        fn $name() {
            let op = operation("isdataat", $input);
            assert!(matches!(op.action, Action::Available { negative: false, .. }));
            assert_eq!((op.offset, op.relative, op.rawbytes()), (Number(30), $relative, $raw));
        }
    };
}

isdataat!(isdataat01, "30 ", false, false);
isdataat!(isdataat02, "30 , relative", true, false);
isdataat!(isdataat03, "30,relative, rawbytes ", true, true);

#[test]
fn isdataat04() {
    for arg in ["30", "30,relative"] {
        let rule = Rule::parse(&format!("alert dcerpc any any -> any any (isdataat:{arg}; sid:1;)")).unwrap();
        let (buffer, op) = selected(&rule);
        assert!(matches!(buffer, Buffer::Payload));
        assert!(matches!(op.action, Action::Available { negative: false, .. }));
    }
}

#[test]
fn isdataat06() {
    for (space, sid) in [("", 1), (" ", 2)] {
        let rule = Rule::parse(&format!(r#"alert tcp any any -> any any (msg:"Testing bytejump_body"; content:"one"; isdataat:{space}!4,relative; sid:{sid};)"#)).unwrap();
        let (buffer, op) = selected(&rule);
        assert!(matches!(buffer, Buffer::Payload));
        assert!(matches!(op.action, Action::Available { negative: true, rawbytes: false }));
        assert_eq!((op.offset, op.relative), (Number(4), true));
    }
}

#[test]
fn byte_argument_bounds_and_order() {
    let accepts = |opts: &str| Rule::parse(&format!("alert tcp any any -> any any ({opts}; sid:1;)")).is_ok();
    for valid in ["byte_test:1,=,-1,0", "byte_test:1,=,5,-2147483648", "byte_jump:1,-65535",
                 "byte_jump:1,0,FROM_BEGINNING", "byte_jump:23,0,string", "byte_test:1,=,0,0,bitmask 0",
                 "byte_math:bytes 4, offset 2, oper +, rvalue 39, result bar, relative"] {
        assert!(accepts(valid), "{valid}");
    }
    for invalid in ["byte_test:1,=,5,2147483648", "byte_jump:1,65536", "byte_jump:1,0,multiplier 0",
                 "byte_jump:1,0,post_offset 65536", "byte_jump:1,0,bitmask 0x100000000", "isdataat:1,rawbytes",
                 "isdataat:1,rawbytes,relative", "isdataat:1,relative,relative", "isdataat:0x10",
                 "byte_math:bytes 4, offset 2, oper +, rvalue 39, result bar, dce"] {
        assert!(!accepts(invalid), "{invalid}");
    }
}
