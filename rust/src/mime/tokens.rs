/* Copyright (C) 2024 Open Information Security Foundation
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

use crate::common::nom8::take_until_and_consume;
use crate::url_decode::url_decode_transform_do;
use nom8::branch::alt;
use nom8::bytes::complete::{take_till, take_while};
use nom8::character::complete::char;
use nom8::combinator::{complete, opt, rest};
use nom8::error::{make_error, ErrorKind};
use nom8::{Err, IResult, Parser};
use std::collections::HashMap;

fn mime_skip_value_delimited(input: &[u8]) -> IResult<&[u8], &[u8]> {
    let (input, _) = char('"').parse(input)?;
    let mut escaping = false;
    for i in 0..input.len() {
        if escaping {
            escaping = false;
        } else if input[i] == b'\\' {
            escaping = true;
            continue;
        } else if input[i] == b'"' {
            return Ok((&input[i + 1..], &input[..i]));
        }
    }
    return Err(Err::Error(make_error(input, ErrorKind::Eof)));
}

fn mime_parse_value_delimited(input: &[u8]) -> IResult<&[u8], Vec<u8>> {
    let (input, _) = char('"').parse(input)?;
    let mut escaping = false;
    let mut r = Vec::new();
    for i in 0..input.len() {
        if escaping {
            escaping = false;
        } else if input[i] == b'\\' {
            escaping = true;
            continue;
        } else if input[i] == b'"' {
            return Ok((&input[i + 1..], r));
        }
        r.push(input[i]);
    }
    return Err(Err::Error(make_error(input, ErrorKind::Eof)));
}

fn mime_skip_value_until_semicolon(input: &[u8]) -> IResult<&[u8], &[u8]> {
    let (input, value) = alt((take_till(|ch: u8| ch == b';'), rest)).parse(input)?;
    for i in 0..value.len() {
        if !is_mime_space(value[value.len() - i - 1]) {
            return Ok((input, &value[..value.len() - i]));
        }
    }
    return Ok((input, value));
}

fn mime_parse_value_until_semicolon(input: &[u8]) -> IResult<&[u8], Vec<u8>> {
    let (input, value) = mime_skip_value_until_semicolon(input)?;
    return Ok((input, value.to_vec()));
}

#[inline]
fn is_mime_space(ch: u8) -> bool {
    ch == 0x20 || ch == 0x09 || ch == 0x0a || ch == 0x0d
}

// arbitrary value to avoid quadratic complexity
const MIME_MAX_CHARSETLANG_LEN: usize = 64;

fn is_attribute_char(c: u8) -> bool {
    match c {
        0..0x20 => false,
        0x80.. => false,
        b'(' | b')' | b'<' | b'>' | b'@' | b',' | b';' | b':' | b'\\' | b'"' | b'/' | b'['
        | b']' | b'?' | b'=' | b'*' | b'\'' | b'%' => false,
        _ => true,
    }
}

fn mime_parse_token_name(input: &[u8]) -> IResult<&[u8], (bool, &[u8])> {
    // handle RFC2331 part 4 "Parameter Value Character Set and Language Information"
    let mut star = false;
    for i in 0..input.len() {
        match input[i] {
            b'=' => {
                if star {
                    return Ok((&input[i + 1..], (star, &input[..i - 1])));
                } else {
                    return Ok((&input[i + 1..], (star, &input[..i])));
                }
            }
            b'*' => {
                star = true;
            }
            _ => {
                star = false;
            }
        }
    }
    Err(Err::Error(make_error(input, ErrorKind::Tag)))
}

pub fn mime_parse_header_token_name(input: &[u8]) -> IResult<&[u8], (bool, &[u8])> {
    // from RFC2047 : like ch.is_ascii_whitespace but without 0x0c FORM-FEED
    let (input, _) = take_while(is_mime_space).parse(input)?;
    let (input, (star, name)) = mime_parse_token_name(input)?;
    return Ok((input, (star, name)));
}

pub fn mime_skip_header_token_value(input: &[u8]) -> IResult<&[u8], ()> {
    let (input, _) =
        alt((mime_skip_value_delimited, mime_skip_value_until_semicolon)).parse(input)?;
    let (input, _) = take_while(is_mime_space).parse(input)?;
    let (input, _) = opt(complete(char(';'))).parse(input)?;
    return Ok((input, ()));
}

pub fn mime_parse_header_token_value(input: &[u8], star: bool) -> IResult<&[u8], Vec<u8>> {
    let (input, value) =
        alt((mime_parse_value_delimited, mime_parse_value_until_semicolon)).parse(input)?;
    let (input, _) = take_while(is_mime_space).parse(input)?;
    let (input, _) = opt(complete(char(';'))).parse(input)?;
    if star {
        let mut single_quotes = false;
        let mut start = 0;
        for (j, v) in value.iter().enumerate() {
            if *v == b'\'' {
                if single_quotes {
                    start = j + 1;
                    break;
                }
                single_quotes = true;
            } else if j > MIME_MAX_CHARSETLANG_LEN || !is_attribute_char(*v) {
                break;
            }
        }
        let mut decoded = vec![0; value.len() - start];
        let out_len = url_decode_transform_do(&value[start..], &mut decoded, false);
        decoded.truncate(out_len as usize);
        return Ok((input, decoded));
    }
    return Ok((input, value));
}

pub fn mime_find_header_token(header: &[u8], token: &[u8]) -> Option<Vec<u8>> {
    let (mut input, _) = take_until_and_consume::<nom8::error::Error<&[u8]>>(b";")
        .parse(header)
        .ok()?;

    // in case of multiple sections for the parameter cf RFC2231
    let mut current_section_slice = Vec::with_capacity(token.len() + 2);
    current_section_slice.extend_from_slice(token);
    current_section_slice.extend_from_slice(b"*0");
    let mut sections_values = Vec::new();
    let mut current_section_seen = 0;
    let mut sections = HashMap::new();

    while !input.is_empty() {
        match mime_parse_header_token_name(input) {
            Ok((rem, name)) => {
                let prev = input;
                if name.1 == token {
                    if let Ok((_, value)) = mime_parse_header_token_value(rem, name.0) {
                        return Some(value);
                    } else {
                        return None;
                    }
                } else if name.1 == current_section_slice {
                    if let Ok((rem2, value)) = mime_parse_header_token_value(rem, name.0) {
                        sections_values.extend_from_slice(&value);
                        input = rem2;
                    } else {
                        return None;
                    }
                    current_section_seen += 1;
                    let nbdigits = current_section_slice.len() - token.len() - 1;
                    current_section_slice.truncate(current_section_slice.len() - nbdigits);
                    current_section_slice
                        .extend_from_slice(current_section_seen.to_string().as_bytes());
                } else if name.1.len() > token.len() && &name.1[..token.len()] == token {
                    // prefix
                    if let Ok((rem2, value)) = mime_parse_header_token_value(rem, name.0) {
                        sections.insert(name.1, value);
                        input = rem2;
                    } else {
                        return None;
                    }
                } else if let Ok((rem2, _)) = mime_skip_header_token_value(rem) {
                    input = rem2;
                } else {
                    break;
                }

                // should never happen
                debug_validate_bug_on!(input.len() == prev.len());
                if input.len() == prev.len() {
                    //infinite loop
                    return None;
                }
            }
            Err(_) => {
                break;
            }
        }
    }
    if current_section_seen > 0 {
        loop {
            match sections.get(&current_section_slice[..]) {
                Some(value) => {
                    sections_values.extend_from_slice(value);
                    current_section_seen += 1;
                    let nbdigits = current_section_slice.len() - token.len() - 1;
                    current_section_slice.truncate(current_section_slice.len() - nbdigits);
                    current_section_slice
                        .extend_from_slice(current_section_seen.to_string().as_bytes());
                }
                None => return Some(sections_values),
            }
        }
    }
    return None;
}

pub fn mime_parse_header_line(input: &[u8]) -> IResult<&[u8], &[u8]> {
    let (input, name) = take_till(|ch: u8| ch == b':').parse(input)?;
    let (input, _) = char(':').parse(input)?;
    let (input, _) = take_while(is_mime_space).parse(input)?;
    return Ok((input, name));
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_mime_find_header_token() {
        let undelimok = mime_find_header_token(
            "attachment; filename=test;".as_bytes(),
            "filename".as_bytes(),
        )
        .unwrap();
        assert_eq!(undelimok, b"test");

        let delimok = mime_find_header_token(
            "attachment; filename=\"test2\";".as_bytes(),
            "filename".as_bytes(),
        )
        .unwrap();
        assert_eq!(delimok, b"test2");

        let escaped = mime_find_header_token(
            "attachment; filename=\"test\\\"2\";".as_bytes(),
            "filename".as_bytes(),
        )
        .unwrap();
        assert_eq!(escaped, b"test\"2");

        let evasion_othertoken = mime_find_header_token(
            "attachment; dummy=\"filename=wrong\"; filename=real;".as_bytes(),
            "filename".as_bytes(),
        )
        .unwrap();
        assert_eq!(evasion_othertoken, b"real");

        let evasion_suffixtoken = mime_find_header_token(
            "attachment; notafilename=wrong; filename=good;".as_bytes(),
            "filename".as_bytes(),
        )
        .unwrap();
        assert_eq!(evasion_suffixtoken, b"good");

        let badending = mime_find_header_token(
            "attachment; filename=oksofar; badending".as_bytes(),
            "filename".as_bytes(),
        )
        .unwrap();
        assert_eq!(badending, b"oksofar");

        let missend = mime_find_header_token(
            "attachment; filename=test".as_bytes(),
            "filename".as_bytes(),
        )
        .unwrap();
        assert_eq!(missend, b"test");

        let spaces = mime_find_header_token(
            "attachment; filename=test me wrong".as_bytes(),
            "filename".as_bytes(),
        )
        .unwrap();
        assert_eq!(spaces, b"test me wrong");

        let multi = mime_find_header_token(
            "attachment; filename*0=abc; filename*1=\"def\";".as_bytes(),
            "filename".as_bytes(),
        )
        .unwrap();
        assert_eq!(multi, b"abcdef");

        let multi = mime_find_header_token(
            "attachment; filename*1=456; filename*0=\"123\"".as_bytes(),
            "filename".as_bytes(),
        )
        .unwrap();
        assert_eq!(multi, b"123456");

        let multi = mime_find_header_token(
            "attachment; filename*=us-ascii'en-us'shell.php".as_bytes(),
            "filename".as_bytes(),
        )
        .unwrap();
        assert_eq!(multi, b"shell.php");

        let multi = mime_find_header_token(
            "attachment; filename*='en-us'shell.php".as_bytes(),
            "filename".as_bytes(),
        )
        .unwrap();
        assert_eq!(multi, b"shell.php");

        let multi = mime_find_header_token(
            "attachment; filename*=us-ascii''shell.php".as_bytes(),
            "filename".as_bytes(),
        )
        .unwrap();
        assert_eq!(multi, b"shell.php");

        let multi = mime_find_header_token(
            "attachment; filename=first; filename*=us-ascii''second;".as_bytes(),
            "filename".as_bytes(),
        )
        .unwrap();
        assert_eq!(multi, b"first");

        let multi = mime_find_header_token(
            "attachment; filename*=us-ascii''first; filename=second;".as_bytes(),
            "filename".as_bytes(),
        )
        .unwrap();
        assert_eq!(multi, b"first");

        let multi = mime_find_header_token(
            "attachment; filename*0*=us-ascii'en-us'shell; filename*1=\".php\"".as_bytes(),
            "filename".as_bytes(),
        )
        .unwrap();
        assert_eq!(multi, b"shell.php");

        let quote_after_lang = mime_find_header_token(
            "attachment; name=\"f\"; x*=a''\"; filename=\"shell.php\"".as_bytes(),
            "filename".as_bytes(),
        )
        .unwrap();
        assert_eq!(quote_after_lang, b"shell.php");

        let encoded = mime_find_header_token(
            "attachment; filename*=us-ascii'en-us'she%6c%6C.php".as_bytes(),
            "filename".as_bytes(),
        )
        .unwrap();
        assert_eq!(encoded, b"shell.php");

        let multi_encoded = mime_find_header_token(
            "attachment; filename*0*=us-ascii'en-us'sh%65; filename*1*=%6c%6C;filename*2=\".php\""
                .as_bytes(),
            "filename".as_bytes(),
        )
        .unwrap();
        assert_eq!(multi_encoded, b"shell.php");
    }
}
