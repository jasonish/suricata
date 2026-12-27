/* Copyright (C) 2007-2014 Open Information Security Foundation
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

//! Ported from util-mpm-ac.c, util-mpm-ac-ks.c and detect-fast-pattern.c.
//! Both AC implementations use the same test vectors. The Rust engine has
//! one matcher, so exercise the packet and stream consumers separately.
use super::{Index, Rule, Selection};
use crate::decode::Packet;
use crate::legacy::{tcp_exchange, tcp_flow};
use crate::rules::ByteValues;

fn rules(options: &[&str]) -> Vec<Rule> {
    options.iter().enumerate().map(|(i, option)| {
        Rule::parse(&format!("alert tcp any any -> any any ({option} sid:{};)", i + 1)).unwrap()
    }).collect()
}

fn check(stream: bool, options: &[&str], inputs: &[(&[u8], usize)]) {
    let rules = rules(options);
    let index = Index::build(&rules, 1).unwrap();
    let selected = Selection { rules: &rules, lookup: None, index: Some(&index) };
    let frames = tcp_exchange(80, &[(false, b"data")]);
    let packet = Packet::decode(101, &frames[3], false).unwrap();
    let flow = tcp_flow(80);
    let mut scratch = Vec::new();
    for &(data, expected) in inputs {
        let packet = Packet { payload: data, ..packet };
        let candidates: Vec<_> = selected.candidates(data, &mut scratch).collect();
        if options.iter().all(|s| !s.contains("endswith")) {
            assert_eq!(candidates.len(), expected, "{data:?}");
        }
        let count = candidates.iter().filter(|(_, rule)| {
            if stream {
                rule.stream_matches(&flow, false, data, 0, 0..data.len(), &mut ByteValues::default())
            } else {
                rule.matches(&packet, None, None)
            }
        }).count();
        assert_eq!(count, expected, "{data:?}");
    }
}

macro_rules! case {
    ($packet:ident, $stream:ident, $rules:expr, $inputs:expr) => {
        #[test]
        fn $packet() { check(false, $rules, $inputs); }
        #[test]
        fn $stream() { check(true, $rules, $inputs); }
    }
}

case!(ac01, tile01, &[r#"content:"abcd";"#],
    &[(b"abcdefghjiklmnopqrstuvwxyz", 1)]);
case!(ac02, tile02, &[r#"content:"abce";"#],
    &[(b"abcdefghjiklmnopqrstuvwxyz", 0)]);
case!(ac03, tile03, &[r#"content:"abcd";"#, r#"content:"bcde";"#, r#"content:"fghj";"#],
    &[(b"abcdefghjiklmnopqrstuvwxyz", 3)]);
case!(ac04, tile04, &[r#"content:"abcd";"#, r#"content:"bcdegh";"#, r#"content:"fghjxyz";"#],
    &[(b"abcdefghjiklmnopqrstuvwxyz", 1)]);
case!(ac05, tile05, &[r#"content:"ABCD"; nocase;"#, r#"content:"bCdEfG"; nocase;"#, r#"content:"fghJikl"; nocase;"#],
    &[(b"abcdefghjiklmnopqrstuvwxyz", 3)]);
case!(ac06, tile06, &[r#"content:"abcd";"#],
    &[(b"abcd", 1)]);
case!(ac07, tile07, &[r#"content:"A";"#, r#"content:"AA";"#, r#"content:"AAA";"#, r#"content:"AAAAA";"#, r#"content:"AAAAAAAAAA";"#, r#"content:"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";"#],
    &[(b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", 6)]);
case!(ac08, tile08, &[r#"content:"abcd";"#],
    &[(b"a", 0)]);
case!(ac09, tile09, &[r#"content:"ab";"#],
    &[(b"ab", 1)]);
case!(ac10, tile10, &[r#"content:"abcdefgh";"#],
    &[(b"0123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789abcdefgh0123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789", 1)]);
case!(ac11, tile11, &[r#"content:"he";"#, r#"content:"she";"#, r#"content:"his";"#, r#"content:"hers";"#],
    &[(b"he", 1), (b"she", 2), (b"his", 1), (b"hers", 2)]);
case!(ac12, tile12, &[r#"content:"wxyz";"#, r#"content:"vwxyz";"#],
    &[(b"abcdefghijklmnopqrstuvwxyz", 2)]);
case!(ac13, tile13, &[r#"content:"abcdefghijklmnopqrstuvwxyzABCD";"#],
    &[(b"abcdefghijklmnopqrstuvwxyzABCD", 1)]);
case!(ac14, tile14, &[r#"content:"abcdefghijklmnopqrstuvwxyzABCDE";"#],
    &[(b"abcdefghijklmnopqrstuvwxyzABCDE", 1)]);
case!(ac15, tile15, &[r#"content:"abcdefghijklmnopqrstuvwxyzABCDEF";"#],
    &[(b"abcdefghijklmnopqrstuvwxyzABCDEF", 1)]);
case!(ac16, tile16, &[r#"content:"abcdefghijklmnopqrstuvwxyzABC";"#],
    &[(b"abcdefghijklmnopqrstuvwxyzABC", 1)]);
case!(ac17, tile17, &[r#"content:"abcdefghijklmnopqrstuvwxyzAB";"#],
    &[(b"abcdefghijklmnopqrstuvwxyzAB", 1)]);
case!(ac18, tile18, &[r#"content:"abcdefghijklmnopqrstuvwxyz";"#],
    &[(b"abcdefghijklmnopqrstuvwxyz", 1)]);
case!(ac19, tile19, &[r#"content:"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";"#],
    &[(b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", 1)]);
case!(ac20, tile20, &[r#"content:"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";"#],
    &[(b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", 1)]);
case!(ac21, tile21, &[r#"content:"AA";"#],
    &[(b"AA", 1)]);
case!(ac22, tile22, &[r#"content:"abcd";"#, r#"content:"abcde";"#],
    &[(b"abcdefghijklmnopqrstuvwxyz", 2)]);
case!(ac23, tile23, &[r#"content:"AA";"#],
    &[(b"aa", 0)]);
case!(ac24, tile24, &[r#"content:"AA"; nocase;"#],
    &[(b"aa", 1)]);
case!(ac25, tile25, &[r#"content:"ABCD"; nocase;"#, r#"content:"bCdEfG"; nocase;"#, r#"content:"fghiJkl"; nocase;"#],
    &[(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ", 3)]);
case!(ac26, tile26, &[r#"content:"Works"; nocase;"#, r#"content:"Works";"#],
    &[(b"works", 1)]);
case!(ac27, tile27, &[r#"content:"ONE";"#],
    &[(b"tone", 0)]);
case!(ac28, tile28, &[r#"content:"one";"#],
    &[(b"tONE", 0)]);
case!(ac29, tile29, &[r#"content:"onetwothreefourfivesixseveneightnine";"#, r#"content:"onetwothreefourfivesixseveneightnine"; fast_pattern:3,3;"#],
    &[(b"onetwothreefourfivesixseveneightnine", 2)]);

#[test]
fn ac30() {
    check(false, &[r#"content:"xyz"; endswith;"#],
        &[(b"abcdefghijklmnopqrstuvwxyz", 1), (b"xyzxyzxyzxyzxyzxyzxyza", 0)]);
}

#[test]
fn fast14() {
    check(false, &[r#"content:"strings_string5"; content:"knight"; fast_pattern;"#,
        r#"content:"Dummy is our name";"#], &[(b"Dummy is our name.  Oh yes.  From right here right now, all the way to hangover.  right.  strings5_imp now here comes our dark knight strings_string5.  Yes here is our dark knight", 2)]);
}

#[test]
fn fast671() {
    let rules = rules(&[
        r#"content:"onetwothreefour";"#,
        r#"content:"onetwothreefour";"#,
        r#"content:"uniquepattern";"#,
        r#"content:"onetwothreefour"; fast_pattern:3,5;"#,
        r#"content:"twoth";"#,
        r#"content:"onetwothreefour"; fast_pattern:0,15;"#,
    ]);
    let index = Index::build(&rules, 1).unwrap();
    let matcher = &index.matchers[0];
    let mut ids = vec![usize::MAX; rules.len()];
    for (id, pair) in matcher.offsets.windows(2).enumerate() {
        for &rank in &matcher.ranks[pair[0]..pair[1]] { ids[rank] = id; }
    }
    assert_eq!(ids, [0, 0, 2, 1, 1, 0]);
    let selection = Selection { rules: &rules, lookup: None, index: Some(&index) };
    let mut scratch = Vec::new();
    let candidates: Vec<_> = selection.candidates(b"twoth", &mut scratch).collect();
    assert_eq!(candidates.iter().map(|(rank, _)| *rank).collect::<Vec<_>>(), [3, 4]);
    let frames = tcp_exchange(80, &[(false, b"twoth")]);
    let packet = Packet::decode(101, &frames[3], false).unwrap();
    assert!(!candidates[0].1.matches(&packet, None, None));
    assert!(candidates[1].1.matches(&packet, None, None));
}

#[test]
fn prefilter() {
    let rules = rules(&[r#"content:"one"; prefilter;"#]);
    let content = super::mandatory(&rules[0]).unwrap();
    assert!(content.fast_pattern && content.following.is_empty());
    assert_eq!(content.fast_bytes(), b"one");
}

#[test]
fn fast01() {
    use crate::http::Buffer::*;
    use crate::rules::{Buffer, Condition};
    let selectors = [
        ("", "", None),
        ("file.data", "", Some(ResponseBody)),
        ("http.uri", "http_uri", Some(Uri)),
        ("http.uri.raw", "http_raw_uri", Some(RawUri)),
        ("http.user_agent", "http_user_agent", Some(UserAgent)),
        ("http.header", "http_header", Some(Headers)),
        ("http.method", "http_method", Some(Method)),
        ("http.cookie", "http_cookie", Some(Cookie)),
        ("http.host", "http_host", Some(Host)),
        ("http.host.raw", "http_raw_host", Some(HostRaw)),
        ("http.stat_code", "http_stat_code", Some(Status)),
        ("http.stat_msg", "http_stat_msg", Some(StatusMessage)),
        ("http.request_body", "http_client_body", Some(RequestBody)),
    ];
    // The placeholder marks a sticky buffer or legacy content modifier.
    // Each successful template records the selected content and whether
    // the other contents can be tested independently.
    let cases = [
        (true, r#"@content:"one"; fast_pattern;"#, 1, "1"),
        (false, r#"content:"one"; @fast_pattern;"#, 1, "1"),
        (true, r#"@content:"one";"#, 0, "1"),
        (false, r#"content:"one"; @"#, 0, "1"),
        (true, r#"@content:"one"; fast_pattern:boo;"#, 1, ""),
        (true, r#"@content:"one"; fast_pattern:only; content:"two"; distance:10;"#, 1, ""),
        (true, r#"@content:"one"; content:"two"; fast_pattern:only; distance:10;"#, 2, ""),
        (true, r#"@content:"one"; content:"two"; distance:10; fast_pattern:only;"#, 2, ""),
        (true, r#"@content:"one"; fast_pattern:5,6;"#, 1, ""),
        (false, r#"content:"one"; @fast_pattern:boo;"#, 1, ""),
        (false, r#"content:"one"; @fast_pattern:only; content:"two"; @distance:10;"#, 1, ""),
        (false, r#"content:"one"; @ content:"two"; @distance:10; fast_pattern:only;"#, 2, ""),
        (false, r#"content:"one"; @fast_pattern:only; content:"two"; @within:10;"#, 1, ""),
        (false, r#"content:"one"; @ content:"two"; @within:10; fast_pattern:only;"#, 2, ""),
        (false, r#"content:"one"; @fast_pattern:only; offset:10;"#, 1, ""),
        (false, r#"content:"one"; @ offset:10; fast_pattern:only;"#, 1, ""),
        (false, r#"content:"one"; @fast_pattern:only; depth:10;"#, 1, ""),
        (false, r#"content:"one"; @ depth:10; fast_pattern:only;"#, 1, ""),
        (false, r#"content:"one"; @ content:!"two"; @fast_pattern:only;"#, 2, ""),
        (false, r#"content:"one"; @fast_pattern:5,6;"#, 1, ""),
        (false, r#"content:"one"; @fast_pattern:65977,2;"#, 1, ""),
        (false, r#"content:"one"; @fast_pattern:2,65977;"#, 1, ""),
        (false, r#"content:"one"; @fast_pattern:2,65534;"#, 1, ""),
        (false, r#"content:"one"; @fast_pattern:65534,2;"#, 1, ""),
        (false, r#"content:"one"; @content:!"two"; fast_pattern:1,2; @distance:10;"#, 2, ""),
        (false, r#"content:"one"; @content:!"two"; fast_pattern:1,2; @within:10;"#, 2, ""),
        (false, r#"content:"one"; @content:!"two"; fast_pattern:1,2; @depth:10;"#, 2, ""),
        (false, r#"content:"one"; @content:!"two"; fast_pattern:1,2; @offset:10;"#, 2, ""),
        (true, r#"@content:"one"; fast_pattern:only;"#, 1, "1"),
        (false, r#"content:"one"; @fast_pattern:only;"#, 1, "1"),
        (false, r#"content:"one"; @content:"two"; @fast_pattern:only;"#, 2, "11"),
        (false, r#"content:"one"; @content:"two"; distance:10; @content:"three"; @fast_pattern:only;"#, 3, "001"),
        (false, r#"content:"one"; @content:"two"; within:10; @content:"three"; @fast_pattern:only;"#, 3, "001"),
        (false, r#"content:"one"; @content:"two"; offset:10; @content:"three"; @fast_pattern:only;"#, 3, "101"),
        (false, r#"content:"one"; @content:"two"; depth:10; @content:"three"; @fast_pattern:only;"#, 3, "101"),
        (false, r#"content:!"one"; @fast_pattern; content:"two"; depth:10; @"#, 1, "10"),
        (true, r#"@content:"onetwothree"; fast_pattern:3,4;"#, 1, "1"),
        (true, r#"@content:"onetwothree"; fast_pattern:3,4; content:"xyz"; distance:10;"#, 1, "00"),
        (false, r#"content:"onetwothree"; @fast_pattern:3,4;"#, 1, "1"),
        (false, r#"content:!"onetwothree"; @fast_pattern:3,4;"#, 1, "1"),

    ];
    for (sticky, modifier, field) in selectors {
        for (first, template, marked, singles) in cases {
            if !first && field == Some(ResponseBody) { continue }
            let keyword = if first { sticky } else { modifier };
            let prefix = if keyword.is_empty() { String::new() } else { format!("{keyword}; ") };
            let options = template.replace('@', &prefix);
            let result = Rule::parse(&format!("alert tcp any any -> any any ({options} sid:1;)"));
            if singles.is_empty() {
                assert!(result.is_err(), "{options}");
                continue;
            }
            let rule = result.unwrap_or_else(|e| panic!("{options}: {e}"));
            let mut index = 0;
            for condition in &rule.conditions {
                let Condition::Content(head) = condition else { continue };
                for (part, c) in std::iter::once(head).chain(&head.following).enumerate() {
                    let actual = match c.buffer {
                        Buffer::Payload => None,
                        Buffer::Http(field) => Some(field),
                        _ => panic!("{options}"),
                    };
                    assert!(actual == field, "{options}");
                    let single = part == head.following.len() && c.modifiers.is_none() &&
                        c.depth.is_none() && !c.offset_set;
                    assert_eq!(single, singles.as_bytes()[index] == b'1', "{options}");
                    index += 1;
                    assert_eq!(c.fast_pattern, index == marked, "{options}");
                    assert_eq!(c.only, index == marked && options.contains(":only"), "{options}");
                    assert_eq!(c.negative, index == 1 && options.contains("content:!"), "{options}");
                    if index == marked && options.contains("fast_pattern:3,4") {
                        assert_eq!(c.fast_bytes(), b"twot", "{options}");
                    }
                }
            }
            assert_eq!(index, singles.len(), "{options}");
        }
    }
}
