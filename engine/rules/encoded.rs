//! Options and buffer semantics for base64_decode and from_base64.
use anyhow::{Context, Result};
use std::sync::LazyLock;
use crate::base64_codec::SCBase64Mode;
use crate::detect::transforms::base64::{decode_buffer, parse_transform_base64, DetectTransformFromBase64Data};
use crate::detect::transforms::decompress::{decompress_parse_do, gunzip_transform_do,
    zlib_deflate_transform_do, DEFAULT_MAX_SIZE};

#[derive(Clone, Copy, PartialEq)]
pub(super) struct Compression {
    gzip: bool,
    limit: usize,
}

impl Compression {
    pub fn parse(key: &str, args: &str) -> Result<Self> {
        let limit = if args.is_empty() {
            DEFAULT_MAX_SIZE
        } else {
            decompress_parse_do(args).ok_or_else(|| anyhow::anyhow!("invalid decompression options"))?.max_size
        } as usize;
        Ok(Self { gzip: key == "gunzip", limit })
    }

    pub fn name(self) -> &'static str {
        if self.gzip { "gunzip" } else { "zlib_deflate" }
    }

    pub fn expand(self, data: &[u8]) -> Vec<u8> {
        // The reference reads once, retaining the prefix on truncation.
        let mut output = vec![0; self.limit];
        let count = if self.gzip {
            gunzip_transform_do(data, &mut output)
        } else {
            zlib_deflate_transform_do(data, &mut output)
        };
        output.truncate(count.unwrap_or(0) as usize);
        output
    }
}

#[derive(Clone, Copy, PartialEq)]
pub(super) struct Settings {
    context: DetectTransformFromBase64Data,
    pub relative: bool,
    pub legacy: bool,
    pub standalone: bool,
}

impl Settings {
    pub fn parse(options: &str, legacy: bool) -> Result<Self> {
        if !legacy {
            let (_, context) = parse_transform_base64(options)
                .map_err(|e| anyhow::anyhow!("invalid from_base64 options: {e}"))?;
            return Ok(Self { context, relative: false, legacy, standalone: false });
        }
        let (bytes, offset, relative) = if options.is_empty() {
            (0, 0, false)
        } else {
            legacy_options(options)?
        };
        let mut context = DetectTransformFromBase64Data::default();
        context.offset = offset;
        context.nbytes = bytes.into();
        Ok(Self { context, relative, legacy, standalone: false })
    }

    pub fn decode(self, data: &[u8]) -> Option<Vec<u8>> {
        if !self.legacy { return self.context.transform(data) }
        let input = data.get(self.context.offset as usize..)?;
        let limit = match self.context.nbytes {
            0 => 65535,
            n => n as usize,
        };
        decode_buffer(&input[..limit.min(input.len())], SCBase64Mode::SCBase64ModeRFC4648)
    }
}

// The legacy keyword takes bytes before offset, with optional commas.
// The reference consumes the first trailing word as the relative flag.
fn legacy_options(options: &str) -> Result<(u16, u32, bool)> {
    static OPTIONS: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(
        r"(?-u)^\s*(?:bytes\s+(\d+),?)?\s*(?:offset\s+(\d+),?)?\s*(\w+)?").unwrap());
    let fields = OPTIONS.captures(options).context("invalid Base64 options")?;
    let bytes = fields.get(1).map(|v| v.as_str().parse()).transpose()?;
    let offset = fields.get(2).map(|v| v.as_str().parse()).transpose()?;
    let relative = fields.get(3).map(|v| v.as_str());
    anyhow::ensure!(matches!(relative, None | Some("relative")) &&
        (bytes.is_some() || offset.is_some() || relative.is_some()), "invalid Base64 options");
    Ok((bytes.unwrap_or(0), offset.unwrap_or(0), relative.is_some()))
}

#[cfg(test)]
mod legacy;
