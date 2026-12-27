//! Byte-oriented transforms run in rule order, before relative matching.
use crate::detect::transforms::{casechange::*, compress_whitespace::*, domain::*, dotprefix::*,
    hash::*, http_headers::*, json::*, strip_whitespace::*, urldecode::*};
use anyhow::Result;
use std::borrow::Cow;

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Transform { Lower, Upper, Strip, Compress, Domain, Tld, Json, Dot, Header, Pseudo, UrlDecode, Md5, Sha1, Sha256 }

impl Transform {
    const NAMES: &'static [(&'static str, Self)] = &[
        ("url_decode", Self::UrlDecode),
        ("domain", Self::Domain),
        ("tld", Self::Tld),
        ("json_normalize", Self::Json),
        ("to_md5", Self::Md5),
        ("to_sha1", Self::Sha1),
        ("to_sha256", Self::Sha256),
        ("to_lowercase", Self::Lower),
        ("to_uppercase", Self::Upper),
        ("strip_whitespace", Self::Strip),
        ("compress_whitespace", Self::Compress),
        ("dotprefix", Self::Dot),
        ("header_lowercase", Self::Header),
        ("strip_pseudo_headers", Self::Pseudo),
    ];

    pub fn parse(name: &str) -> Option<Self> {
        Self::NAMES.iter().find(|(key, _)| *key == name).map(|(_, value)| *value)
    }

    pub fn name(self) -> &'static str {
        Self::NAMES.iter().find(|(_, value)| *value == self).unwrap().0
    }

    pub fn validate(self, bytes: &[u8]) -> Result<()> {
        use Transform::*;
        let incompatible = match self {
            Lower => bytes.iter().any(u8::is_ascii_uppercase),
            Upper => bytes.iter().any(u8::is_ascii_lowercase),
            Strip => !strip_whitespace_validate_do(bytes),
            Compress => !compress_whitespace_validate_do(bytes),
            _ => false,
        };
        anyhow::ensure!(!incompatible, "content string incompatible with {} transform", self.name());
        Ok(())
    }

    pub fn apply(self, current: &mut Cow<'_, [u8]>) {
        use Transform::*;
        if self == UrlDecode {
            if let Cow::Owned(buffer) = current {
                let len = url_decode_in_place(buffer, true);
                buffer.truncate(len as usize);
                return
            }
        }
        let input = current.as_ref();
        let size = match self {
            Md5 => SC_MD5_LEN,
            Sha1 => SC_SHA1_LEN,
            Sha256 => SC_SHA256_LEN,
            _ => input.len() + usize::from(self == Dot),
        };
        let mut output = vec![0; size];
        match self {
            UrlDecode => {
                let len = url_decode_transform_do(input, &mut output, true);
                output.truncate(len as usize);
            }
            Md5 => md5_transform_do(input, &mut output),
            Sha1 => sha1_transform_do(input, &mut output),
            Sha256 => sha256_transform_do(input, &mut output),
            Lower => tolower_transform_do(input, &mut output),
            Upper => toupper_transform_do(input, &mut output),
            Header => header_lowertransform_do(input, &mut output),
            Dot => dot_prefix_transform_do(input, &mut output),
            Strip | Compress | Pseudo | Domain | Tld | Json => {
                let transform = match self {
                    Domain => get_domain,
                    Tld => get_tld,
                    Json => json_normalize_transform_do,
                    Strip => strip_whitespace_transform_do,
                    Compress => compress_whitespace_transform_do,
                    _ => strip_pseudo_transform_do,
                };
                let len = transform(input, &mut output);
                output.truncate(len as usize);
            }
        }
        *current = Cow::Owned(output);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_decoding_obeys_chain_order_and_reuses_owned_data() {
        let mut data = Cow::Borrowed(b"%41%252b+%4".as_slice());
        Transform::UrlDecode.apply(&mut data);
        Transform::Lower.apply(&mut data);
        assert_eq!(data.as_ref(), b"a%2b %4");
        Transform::UrlDecode.apply(&mut data);
        assert_eq!(data.as_ref(), b"a+ %4");
    }
}
