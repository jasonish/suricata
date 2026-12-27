#[allow(clippy::let_and_return)]
pub(crate) mod base64;
#[allow(clippy::needless_return)]
pub(crate) mod decompress;
pub(crate) mod casechange;
pub(crate) mod compress_whitespace;
pub(crate) mod domain;
pub(crate) mod dotprefix;
pub(crate) mod hash {
    // The root package currently uses digest 0.11 for SHA-256 and 0.10
    // for MD5 and SHA-1. The adapter crate uses 0.11 for all three.
    use sha2::Digest as _;
    include!("hash.rs");
}
pub(crate) mod http_headers;
pub(crate) mod json;
pub(crate) mod strip_whitespace;
pub(crate) mod subslice;
pub(crate) mod urldecode;
