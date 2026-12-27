/* Copyright (C) 2020-2024 Open Information Security Foundation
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

#[derive(Debug, PartialEq)]
pub(super) enum Http2Header<'a> {
    Single(&'a [u8]),
    Multiple(Vec<u8>),
}

impl AsRef<[u8]> for Http2Header<'_> {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Single(value) => value,
            Self::Multiple(value) => value,
        }
    }
}

/// Filter before checking repeated HPACK entries, as the repetition budget
/// is per inspected buffer. Borrow a single value without allocating.
pub(super) fn http2_join_header<'a>(
    blocks: impl IntoIterator<Item = &'a parser::HTTP2FrameHeaderBlock>, name: &[u8],
) -> Option<Http2Header<'a>> {
    let mut repeated = HTTP2RepeatedHeaders::default();
    let mut matches = blocks.into_iter().filter(|b| b.name() == name && !repeated.add(b));
    let first = matches.next()?.value();
    let Some(second) = matches.next() else {
        return Some(Http2Header::Single(first));
    };
    let mut values = first.to_vec();
    for block in std::iter::once(second).chain(matches) {
        values.extend_from_slice(b", ");
        values.extend_from_slice(block.value());
    }
    Some(Http2Header::Multiple(values))
}

pub(super) fn http2_normalize_host(ve: Http2Header) -> Http2Header {
    let vs = match &ve {
        Http2Header::Single(v) => v,
        Http2Header::Multiple(v) => v.as_slice(),
    };
    let start = match vs.iter().position(|&x| x == b'@') {
        Some(i) => i + 1,
        None => 0,
    };
    let end = match &vs[start..]
        .iter()
        .rev()
        .position(|&x| x == b':' || x == b']')
    {
        Some(j) => {
            if vs[vs.len() - 1 - j] == b']' {
                vs.len()
            } else {
                vs.len() - 1 - j
            }
        }
        None => vs.len(),
    };
    return match ve {
        Http2Header::Single(v) => {
            let mut need_transform = false;
            for c in v.iter().take(end).skip(start) {
                if c.is_ascii_uppercase() {
                    need_transform = true;
                    break;
                }
            }
            if need_transform {
                let mut vec: Vec<u8> = Vec::with_capacity(end - start);
                for c in v.iter().take(end).skip(start) {
                    vec.push(c.to_ascii_lowercase());
                }
                Http2Header::Multiple(vec)
            } else {
                Http2Header::Single(&v[start..end])
            }
        }
        Http2Header::Multiple(mut v) => {
            if end < v.len() {
                v.truncate(end);
            }
            if start > 0 {
                v.drain(0..start);
            }
            for e in &mut v {
                e.make_ascii_lowercase();
            }
            Http2Header::Multiple(v)
        }
    };
}

pub(super) fn http2_header_trimspaces(value: &[u8]) -> &[u8] {
    let mut start = 0;
    let mut end = value.len();
    while start < value.len() {
        if value[start] == b' ' || value[start] == b'\t' {
            start += 1;
        } else {
            break;
        }
    }
    while end > start {
        if value[end - 1] == b' ' || value[end - 1] == b'\t' {
            end -= 1;
        } else {
            break;
        }
    }
    return &value[start..end];
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn test_http2_normalize_host() {
        let buf0 = "aBC.com:1234".as_bytes();
        let r0 = http2_normalize_host(Http2Header::Single(buf0));
        assert_eq!(r0, Http2Header::Multiple("abc.com".as_bytes().to_vec()));
        let buf1 = "oisf.net".as_bytes();
        let r1 = http2_normalize_host(Http2Header::Single(buf1));
        assert_eq!(r1, Http2Header::Single("oisf.net".as_bytes()));
        let buf2 = "localhost:3000".as_bytes();
        let r2 = http2_normalize_host(Http2Header::Single(buf2));
        assert_eq!(r2, Http2Header::Single("localhost".as_bytes()));
        let buf3 = "user:pass@localhost".as_bytes();
        let r3 = http2_normalize_host(Http2Header::Single(buf3));
        assert_eq!(r3, Http2Header::Single("localhost".as_bytes()));
        let buf4 = "user:pass@localhost:123".as_bytes();
        let r4 = http2_normalize_host(Http2Header::Single(buf4));
        assert_eq!(r4, Http2Header::Single("localhost".as_bytes()));

        let buf5 = "[2001:db8::5]:443".as_bytes();
        let r5 = http2_normalize_host(Http2Header::Single(buf5));
        assert_eq!(r5, Http2Header::Single("[2001:db8::5]".as_bytes()));
        let buf6 = "[2001:db8::5]".as_bytes();
        let r6 = http2_normalize_host(Http2Header::Single(buf6));
        assert_eq!(r6, Http2Header::Single("[2001:db8::5]".as_bytes()));
        let buf7 = "user@[2001:db8::5]".as_bytes();
        let r7 = http2_normalize_host(Http2Header::Single(buf7));
        assert_eq!(r7, Http2Header::Single("[2001:db8::5]".as_bytes()));
    }

    #[test]
    fn test_http2_header_trimspaces() {
        let buf0 = "nospaces".as_bytes();
        let r0 = http2_header_trimspaces(buf0);
        assert_eq!(r0, "nospaces".as_bytes());
        let buf1 = " spaces\t".as_bytes();
        let r1 = http2_header_trimspaces(buf1);
        assert_eq!(r1, "spaces".as_bytes());
        let buf2 = " \t".as_bytes();
        let r2 = http2_header_trimspaces(buf2);
        assert_eq!(r2, "".as_bytes());
    }

    #[test]
    fn test_http2_frames_get_header_value() {
        let mut blocks = Vec::new();
        let b = parser::HTTP2FrameHeaderBlock::Value(parser::HTTP2NameValue {
            name: parser::HTTP2HeaderValue::Dynamic(b"Host".to_vec()),
            value: parser::HTTP2HeaderValue::Dynamic(b"abc.com".to_vec()),
        });
        blocks.push(b);
        let b2 = parser::HTTP2FrameHeaderBlock::Value(parser::HTTP2NameValue {
            name: parser::HTTP2HeaderValue::Dynamic(b"Host".to_vec()),
            value: parser::HTTP2HeaderValue::Dynamic(b"efg.net".to_vec()),
        });
        blocks.push(b2);
        match http2_join_header(&blocks, b"Host") {
            Some(Http2Header::Multiple(x)) => {
                assert_eq!(x, "abc.com, efg.net".as_bytes());
            }
            _ => {
                panic!("Result should have been a multiple header value");
            }
        }
    }
}
