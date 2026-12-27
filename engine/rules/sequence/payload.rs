//! Payload search and visit counts from src/tests/detect-engine-content-inspection.c.
use super::{visit, Condition, Search, Values, Window};
use crate::rules::Rule;

fn check(data: &[u8], options: &str, expected: bool, steps: usize) {
    let rule = Rule::parse(&format!("alert tcp any any -> any any ({options} sid:1; rev:1;)"))
        .unwrap_or_else(|err| panic!("{options}: {err}"));
    let mut budget = 4096;
    let mut values = Values::default();
    let matched = rule.conditions.iter().all(|condition| {
        let Condition::Content(first) = condition else { panic!("{options}") };
        visit(first, &first.following, data, 0, &mut values, Window::default(), &mut budget) == Search::Matched
    });
    assert_eq!(matched, expected, "match for {options} on {data:?}");
    assert_eq!(4096 - budget as usize, steps, "steps for {options} on {data:?}");
}

#[test]
fn inspect01() {
    check(b"ab", r#"content:"a"; content:"b";"#, true, 2);
    check(b"ab", r#"content:"a"; content:"b"; distance:0;"#, true, 2);
    check(b"ba", r#"content:"a"; content:"b"; distance:0;"#, false, 2);
}

#[test]
fn inspect02() {
    check(b"ab", r#"content:"a"; pcre:"/b/";"#, true, 2);
    check(b"ab", r#"content:"a"; pcre:"/b/R";"#, true, 2);
    check(b"ba", r#"content:"a"; pcre:"/b/R";"#, false, 2);
}

#[test]
fn inspect03() {
    check(b"ababc", r#"content:"a"; content:"b"; content:"c";"#, true, 3);
    check(b"ababc", r#"content:"a"; content:"b"; content:"d";"#, false, 3);
    check(b"ababc", r#"content:"a"; content:"b"; distance:0; content:"c"; distance:0;"#, true, 3);
    check(b"ababc", r#"content:"a"; content:"b"; distance:0; content:"d"; distance:0;"#, false, 3);
    check(b"ababc", r#"content:"a"; content:"b"; distance:0; within:1; content:"d"; distance:0; within:1;"#, false, 5);
    check(b"ababc", r#"content:"a"; content:"b"; distance:0; within:1; content:"c"; distance:0; within:1;"#, true, 5);
    check(b"ababc", r#"content:"a"; content:"b"; distance:0; within:1; content:"c"; distance:0; within:1; content:"bab";"#, true, 6);
    check(b"ababc", r#"content:"a"; content:"b"; distance:0; within:1; content:"c"; distance:0; within:1; content:"no";"#, false, 6);
    check(b"ababc", r#"content:"a"; content:"b"; distance:0; within:1; pcre:"/^c$/R";"#, true, 5);
    check(b"ababc", r#"content:"a"; content:"b"; distance:0; within:1; pcre:"/^c$/R"; content:"bab";"#, true, 6);
    check(b"ababc", r#"content:"a"; content:"b"; distance:0; within:1; pcre:"/^c$/R"; content:"no";"#, false, 6);
}

#[test]
fn inspect04() {
    check(b"ababc", r#"content:"a"; content:"b"; content:"c";"#, true, 3);
    check(b"ababc", r#"content:"a"; content:"b"; content:"d";"#, false, 3);
    check(b"ababc", r#"pcre:"/^a/"; pcre:"/^b/R"; pcre:"/c/R";"#, true, 3);
    check(b"ababc", r#"pcre:"/a/"; pcre:"/^b/R"; pcre:"/^c/R";"#, true, 5);
    check(b"ababc", r#"pcre:"/^a/"; pcre:"/^b/R"; pcre:"/d/R";"#, false, 3);
    check(b"ababc", r#"pcre:"/^a/"; pcre:"/^b/R"; pcre:"/c/R"; pcre:"/d/";"#, false, 4);
}

#[test]
fn inspect05() {
    check(b"ababc", r#"content:"a"; content:"b"; content:"c";"#, true, 3);
    check(b"ababc", r#"content:"a"; content:"b"; content:"d";"#, false, 3);
    check(b"ababc", r#"content:"a"; content:"b"; distance:0; within:1; content:"b"; content:"c"; distance:0; within:1;"#, true, 5);
}

#[test]
fn inspect06() {
    check(b"ababc", r#"content:"a"; content:"b"; content:"c";"#, true, 3);
    check(b"ababc", r#"content:"a"; content:"b"; content:"d";"#, false, 3);
    check(b"ababc", r#"content:"a"; content:"b"; distance:0; within:1; content:"c"; distance:0; within:1; isdataat:!1,relative;"#, true, 5);
    check(b"ababc", r#"content:"a"; content:"b"; distance:0; within:1; content:"c"; distance:0; within:1; isdataat:1,relative;"#, false, 6);
    check(b"abcabc", r#"content:"a"; content:"b"; distance:0; within:1; content:"c"; distance:0; within:1; isdataat:10,relative;"#, false, 4);
    check(b"ababcabc", r#"content:"a"; content:"b"; distance:0; within:1; content:"c"; distance:0; within:1; isdataat:!1,relative;"#, true, 7);
    check(b"ababcabc", r#"content:"a"; content:"b"; distance:0; within:1; content:"c"; distance:0; within:1; isdataat:1,relative;"#, true, 6);
    check(b"abcXYZ", r#"content:"abc"; content:"XYZ"; distance:0; within:3; isdataat:!1,relative;"#, true, 2);
    check(b"abcXYZ", r#"content:"XYZ"; distance:3; within:3; isdataat:!1,relative;"#, true, 1);
    check(b"abcXYZ", r#"content:"cXY"; distance:2; within:3; isdataat:!1,relative;"#, false, 1);
    check(b"xxxxxxxxxxxxxxxxxyYYYYYYYYYYYYYYYY", r#"content:"yYYYYYYYYYYYYYYYY"; distance:9; within:29; isdataat:!1,relative;"#, true, 1);
}

#[test]
fn inspect07() {
    check(b"abcabcabcabcabcabcabcabcabcabcd", r#"content:"a"; content:"b"; within:1; distance:0; content:"c"; distance:0; within:1; content:"d";"#, true, 4);
    check(b"abcabcabcabcabcabcabcabcabcabcd", r#"content:"a"; content:"b"; within:1; distance:0; content:"c"; distance:0; within:1; content:"d"; within:1; distance:0;"#, true, 31);
    check(b"abcabcabcabcabcabcabcabcabcabcx", r#"content:"a"; content:"b"; within:1; distance:0; content:"c"; distance:0; within:1; content:"d"; within:1; distance:0;"#, false, 31);
    check(b"abcabcabcabcabcabcabcabcabcabcx", r#"content:"a"; content:"b"; distance:0; content:"c"; distance:0; content:"d"; distance:0;"#, false, 4);
    check(b"abcabcabcabcabcabcabcabcabcabcx", r#"content:"a"; content:"b"; distance:0; content:"c"; distance:0; pcre:"/^d/R";"#, false, 13);
    check(b"abcabcabcabcabcabcabcabcabcabcx", r#"content:"a"; content:"b"; distance:0; content:"c"; distance:0; isdataat:!1,relative;"#, false, 3);
    check(b"abcdabcdabcdabcdabcdabcdabcdabcdabcdabcdx", r#"content:"a"; content:"b"; distance:0; content:"c"; distance:0; content:"d"; distance:0; content:"e"; distance:0;"#, false, 5);
    check(b"abcdabcdabcdabcdabcdabcdabcdabcdabcdabcdx", r#"content:"a"; content:"b"; distance:0; content:"c"; distance:0; content:"d"; distance:0; pcre:"/^e/R";"#, false, 14);
    check(b"abcdabcdabcdabcdabcdabcdabcdabcdabcdabcdx", r#"content:"a"; content:"b"; distance:0; content:"c"; distance:0; content:"d"; distance:0; isdataat:!1,relative;"#, false, 4);
    check(b"abcabcabcabcabcabcabcabcabcabcd", r#"content:"a"; content:"b"; within:1; distance:0; content:"c"; distance:0; within:1; pcre:"/d/";"#, true, 4);
    check(b"abcabcabcabcabcabcabcabcabcabcd", r#"content:"a"; content:"b"; within:1; distance:0; content:"c"; distance:0; within:1; pcre:"/d/R";"#, true, 4);
    check(b"abcabcabcabcabcabcabcabcabcabcd", r#"content:"a"; content:"b"; within:1; distance:0; content:"c"; distance:0; within:1; pcre:"/^d/R";"#, true, 31);
    check(b"abcabcabcabcabcabcabcabcabcabcx", r#"content:"a"; content:"b"; within:1; distance:0; content:"c"; distance:0; within:1; pcre:"/d/";"#, false, 4);
    check(b"abcabcabcabcabcabcabcabcabcabcx", r#"content:"a"; content:"b"; within:1; distance:0; content:"c"; distance:0; within:1; pcre:"/d/R";"#, false, 31);
    check(b"abcabcabcabcabcabcabcabcabcabcx", r#"content:"a"; content:"b"; within:1; distance:0; content:"c"; distance:0; within:1; pcre:"/^d/R";"#, false, 31);
}

#[test]
fn inspect08() {
    check(b"ababc", r#"content:"a"; content:"b"; content:!"d";"#, true, 3);
    check(b"ababc", r#"content:"a"; content:"b"; content:!"c";"#, false, 3);
    check(b"ababc", r#"content:"a"; content:"b"; distance:0; within:1; content:!"a"; distance:0; within:1;"#, true, 5);
    check(b"ababc", r#"content:"a"; content:"b"; distance:0; within:1; content:!"a"; distance:0;"#, true, 5);
    check(b"abcdefghy", r#"content:"a"; content:!"x"; content:"c"; distance:0; within:2;"#, true, 3);
    check(b"abcdefghx", r#"content:"a"; content:!"x"; content:"c"; distance:0; within:2;"#, false, 2);
    check(b"abcdefghy", r#"content:"a"; content:!"x"; content:!"c"; distance:2; within:1;"#, true, 3);
    check(b"aaabbbccc", r#"content:"ccc"; endswith; content:!"bccc"; endswith;"#, false, 2);
    check(b"aaabbbccc", r#"content:"ccc"; endswith; content:!"accc"; endswith;"#, true, 2);
    check(b"aaabbbccc", r#"content:"ccc"; endswith; content:!"bccc"; endswith; depth:4;"#, true, 2);
    check(b"aaabbbccc", r#"content:"ccc"; endswith; content:!"bccc"; endswith; depth:9;"#, false, 2);
}

#[test]
fn inspect09() {
    check(b"ababc", r#"content:"a"; content:"b"; content:!"d";"#, true, 3);
    check(b"ababc", r#"content:"a"; content:"b"; content:!"c";"#, false, 3);
    check(b"abc03abcxyz", r#"content:"abc"; byte_jump:2,0,relative,string,dec; content:"xyz"; within:3;"#, true, 3);
    check(b"abc03abc03abcxyz", r#"content:"abc"; byte_jump:2,0,relative,string,dec; content:"xyz"; within:3;"#, true, 5);
    check(b"abc03abc03abcxyz", r#"content:"abc"; byte_jump:2,0,relative,string,dec; content:"xyz"; within:3; isdataat:!1,relative;"#, true, 5);
    check(b"abc03abc03abcxyz", r#"content:"abc"; byte_jump:2,0,relative,string,dec; content:"xyz"; within:3; pcre:"/klm$/R";"#, false, 7);
    check(b"abc03abc03abcxyzklm", r#"content:"abc"; byte_jump:2,0,relative,string,dec; content:"xyz"; within:3; pcre:"/klm$/R";"#, true, 6);
    check(b"abc03abc03abcxyzklx", r#"content:"abc"; byte_jump:2,0,relative,string,dec; content:"xyz"; within:3; pcre:"/^klm$/R";"#, false, 7);
    check(b"abc03abc03abc03abcxyzklm", r#"content:"abc"; byte_jump:2,0,relative,string,dec; content:"xyz"; within:3; pcre:"/^klm$/R";"#, true, 8);
}

#[test]
fn inspect10() {
    check(b"9abcdefghi", "byte_extract:1,0,data_size,string; isdataat:data_size;", true, 2);
    check(b"9abcdefgh", "byte_extract:1,0,data_size,string; isdataat:!data_size;", true, 2);
    check(b"x9x9abcdefghi", r#"content:"x"; byte_extract:1,0,data_size,string,relative; isdataat:data_size,relative;"#, true, 3);
    check(b"x9x9abcdefgh", r#"content:"x"; byte_extract:1,0,data_size,string,relative; isdataat:!data_size,relative;"#, true, 5);
    check(b"x9x9abcdefgh", r#"content:"x"; depth:1; byte_extract:1,0,data_size,string,relative; isdataat:!data_size,relative;"#, false, 3);
    check(b"x9x5abcdef", r#"content:"x"; byte_extract:1,0,data_size,string,relative; isdataat:data_size,relative;"#, true, 5);
    check(b"100000000abcdefghi", "byte_extract:0,0,data_size,string; isdataat:data_size;", false, 2);
    check(b"100000000abcdefghi", "byte_extract:0,0,data_size,string; isdataat:!data_size;", true, 2);
}

#[test]
fn inspect11() {
    check(b"ab", r#"content:"a"; startswith; content:"b";"#, true, 2);
    check(b"ab", r#"content:"a"; startswith; content:"b"; within:1; distance:0;"#, true, 2);
    check(b"ab", r#"content:"ab"; startswith;"#, true, 1);
    check(b"ab", r#"content:"a"; startswith;"#, true, 1);
    check(b"ab", r#"content:"b"; startswith;"#, false, 1);
}

#[test]
fn inspect12() {
    check(b"ababc", r#"content:"a"; content:"b"; distance:0; within:1; content:"c"; distance:0; within:1; endswith;"#, true, 5);
    check(b"ababcabc", r#"content:"a"; content:"b"; distance:0; within:1; content:"c"; distance:0; within:1; endswith;"#, true, 7);
    check(b"abcXYZ", r#"content:"abc"; content:"XYZ"; distance:0; within:3; endswith;"#, true, 2);
    check(b"abcXYZ", r#"content:"XYZ"; distance:3; within:3; endswith;"#, true, 1);
    check(b"abcXYZ", r#"content:"cXY"; distance:2; within:3; endswith;"#, false, 1);
    check(b"abcXYZ", r#"content:!"cXY"; endswith;"#, true, 1);
    check(b"abcXYZ", r#"content:!"XYZ"; endswith;"#, false, 1);
    check(b"xxxxxxxxxxxxxxxxxyYYYYYYYYYYYYYYYY", r#"content:"yYYYYYYYYYYYYYYYY"; distance:9; within:29; endswith;"#, true, 1);
}

#[test]
fn inspect13() {
    check(b"ab", r#"content:"a"; startswith; content:"b"; endswith;"#, true, 2);
    check(b"ab", r#"content:"a"; startswith; content:"b"; within:1; distance:0; endswith;"#, true, 2);
    check(b"ab", r#"content:"ab"; startswith; endswith;"#, true, 1);
    check(b"ab", r#"content:"a"; startswith; endswith;"#, false, 1);
    check(b"ab", r#"content:"b"; startswith;"#, false, 1);
    check(b"ab", r#"content:"b"; startswith; endswith;"#, false, 1);
}

#[test]
fn inspect14() {
    check(b"XYZ_klm_1234abcd_XYZ_klm_5678abcd", r#"content:"XYZ"; content:"_klm_"; distance:0; content:"abcd"; distance:4; byte_test:4,=,1234,-8,relative,string;"#, true, 4);
    check(b"XYZ_klm_1234abcd_XYZ_klm_5678abcd", r#"content:"XYZ"; content:"_klm_"; distance:0; content:"abcd"; distance:4; byte_test:4,=,5678,-8,relative,string;"#, true, 5);
}

#[test]
fn inspect17() {
    check(b"aaabbbcccdddee", r#"content:"aaa"; content:"ee"; within:2; distance:9; content:"bbb"; within:3; distance:-11; content:"ccc"; within:3; distance:0;"#, true, 4);
}

#[test]
fn inspect18() {
    check(b"12", "byte_test:0,=,12,0,string,dec;", true, 1);
    check(b"12", "byte_test:0,=,12345,0,string,dec;", false, 1);
    check(b"ff", "byte_test:0,=,255,0,string,hex;", true, 1);
    check(b"00000000000000000000000099999", "byte_test:0,>,1000,0,string,dec;", true, 1);
    check(b"12", "byte_test:0,=,345,2,string,dec;", false, 1);
    check(b"X012", r#"content:"X"; byte_extract:1,0,n,relative,string,dec; byte_test:n,=,12,0,relative,string,dec;"#, true, 3);
    check(b"X012", r#"content:"X"; byte_extract:1,0,n,relative,string,dec; byte_test:n,=,12345,0,relative,string,dec;"#, false, 3);
}

#[test]
fn inspect19() {
    check(b"AB1", r#"byte_jump:0,2,string,dec,from_beginning; content:"B"; within:1;"#, true, 2);
    check(b"AB", "byte_jump:0,2,string,dec,from_beginning;", false, 1);
    check(b"12", r#"content:"12"; byte_jump:0,0,relative,string,dec,post_offset -1;"#, false, 2);
    check(b"X01", r#"content:"X"; byte_jump:0,0,relative,string,dec,post_offset -1; byte_test:2,=,1,-2,relative,string,dec;"#, true, 3);
    check(b"X00000000000000000000000001", r#"content:"X"; byte_jump:0,0,relative,string,dec,post_offset -1; isdataat:!1,relative;"#, true, 3);
    check(b"AX01", r#"content:"X"; byte_extract:1,0,n,relative,string,dec; byte_jump:n,0,relative,string,dec,from_beginning; content:"X"; within:1;"#, true, 4);
}

#[test]
fn inspect20() {
    check(b"12", "byte_extract:0,0,v,string,dec; byte_test:2,=,v,-2,relative,string,dec;", true, 2);
    check(b"000000000000000000000000012", "byte_extract:0,0,v,string,dec; isdataat:!1,relative; byte_test:2,=,v,-2,relative,string,dec;", true, 3);
    check(b"12", "byte_extract:0,2,v,string,dec; isdataat:1;", false, 1);
}
