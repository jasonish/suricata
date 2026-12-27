//! HTTP file inspection uses the uncompressed FWS representation. Storage,
//! file hashes, and the HTTP transaction still refer to the original bytes.
use anyhow::{bail, ensure, Result};
use indexmap::IndexMap;
use std::io::{self, Write};

const HEADER: usize = 8;
const DEFAULT_LIMIT: usize = 50_000_000;

#[derive(Clone, Copy, Debug)]
pub struct Settings {
    deflate: bool,
    lzma: bool,
    compress_depth: u32,
    decompress_depth: u32,
}

impl Settings {
    pub fn load(config: &IndexMap<String, String>, prefix: &str) -> Result<Option<Self>> {
        let get = |key: &str| config.get(&format!("{prefix}.swf-decompression.{key}")).map(String::as_str);
        let depth = |key: &str, max: usize| -> Result<u32> {
            let Some(value) = get(key) else { return Ok(0) };
            let size = crate::flow::byte_size(value)?;
            ensure!(size <= max, "Invalid swf-decompression.{key} value {value}: the maximum is {max} bytes");
            Ok(size as u32)
        };
        let compress_depth = depth("compress-depth", u32::MAX as usize - 13)?;
        let decompress_depth = depth("decompress-depth", (1usize << 31) - HEADER)?;
        let (deflate, lzma) = match get("type").unwrap_or("no").to_ascii_lowercase().as_str() {
            "no" => (false, false),
            "deflate" => (true, false),
            "lzma" => (false, true),
            "both" => (true, true),
            value => bail!("invalid swf-decompression.type: {value}"),
        };
        Ok(matches!(get("enabled"), Some("yes" | "true" | "1" | "on"))
            .then_some(Self { deflate, lzma, compress_depth, decompress_depth }))
    }

    pub fn decode(self, bytes: &[u8]) -> Option<Vec<u8>> {
        let version = *bytes.get(3)?;
        let offset = match bytes.get(..3)? {
            b"CWS" if self.deflate && version >= 6 => HEADER,
            b"ZWS" if self.lzma && version >= 13 => 17,
            _ => return None,
        };
        let mut input = bytes.get(offset..).filter(|data| !data.is_empty())?;
        if self.compress_depth > 0 {
            input = &input[..input.len().min(self.compress_depth as usize)];
        }
        let limit = if self.decompress_depth == 0 { DEFAULT_LIMIT } else { self.decompress_depth as usize };
        // Never allocate from the advertised SWF length. Only grow as the
        // decoder produces bytes, stopping at the configured output limit.
        let mut output = Output { bytes: bytes[..HEADER].to_vec(), remaining: limit };
        output.bytes[0] = b'F';
        if offset == HEADER {
            // File inspection can run before the trailer arrives. Drain
            // the available input without requiring an end-of-stream marker.
            use flate2::{Decompress, FlushDecompress, Status};
            let mut decoder = Decompress::new(true);
            let mut chunk = [0; 4096];
            while output.remaining != 0 {
                let (read, written) = (decoder.total_in(), decoder.total_out());
                let capacity = chunk.len().min(output.remaining);
                let status = decoder.decompress(input, &mut chunk[..capacity], FlushDecompress::None).ok()?;
                let produced = (decoder.total_out() - written) as usize;
                let consumed = (decoder.total_in() - read) as usize;
                output.write_all(&chunk[..produced]).ok()?;
                input = &input[consumed..];
                if status == Status::StreamEnd || (input.is_empty() && produced < capacity) { break }
                if consumed == 0 && produced == 0 { return None }
            }
        } else {
            // A ZWS payload omits the LZMA length field. Read through its
            // end marker instead of trusting the declared movie length.
            let mut header = [0xff; 13];
            header[..5].copy_from_slice(&bytes[12..17]);
            let options = lzma_rs::decompress::Options {
                memlimit: Some(DEFAULT_LIMIT), allow_incomplete: true, ..Default::default()
            };
            let mut stream = lzma_rs::decompress::Stream::new_with_options(&options, &mut output);
            let result = stream.write_all(&header).and_then(|_| stream.write_all(input))
                .and_then(|_| stream.finish().map(|_| ()).map_err(io::Error::other));
            if result.is_err() && output.remaining != 0 { return None }
        }
        Some(output.bytes)
    }
}

struct Output {
    bytes: Vec<u8>,
    remaining: usize,
}

impl Write for Output {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let len = data.len().min(self.remaining);
        let used = self.bytes.len();
        if used + len > self.bytes.capacity() {
            // Include the SWF header in each growth step and cap the
            // allocation at the actual configured output limit.
            let capacity = (used + len).next_power_of_two().min(used + self.remaining);
            self.bytes.try_reserve_exact(capacity - used).map_err(io::Error::other)?;
        }
        self.bytes.extend_from_slice(&data[..len]);
        self.remaining -= len;
        Ok(len)
    }

    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SETTINGS: Settings = Settings { deflate: true, lzma: true, compress_depth: 0, decompress_depth: 0 };

    // Original file inspection data from src/tests/detect-file-data.c.
    const ZWS: &[u8] = b"ZWS\x17\\$\x00\x00\xb7!\x00\x00]\x00\x00 \x00\x00;\xff\xfc\x8e\x19\xfa\xdf\xe7f\x08\xa0=>\x85\xf5uo\xd0~a5\x1b\x1a\x8b\x16M\xdf\x052\xfe\xa4LFI\xb7{ku\xf9+\\7)\x0b\x917\x017\x0e\xe9\xf2\xe1\xfc\x9ed\xdal\x11!3\xed\xa0\x0evp\xa0\xcd\x98.v\x80\xf0\xe0YV\x06\x08\xe9\xca\xeb\xa2\xc6\xdbZ\x86";

    fn cws(plain: &[u8], length: u32, level: flate2::Compression) -> Vec<u8> {
        let mut header = b"CWS\x06".to_vec();
        header.extend(length.to_le_bytes());
        let mut encoder = flate2::write::ZlibEncoder::new(header, level);
        encoder.write_all(plain).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn alloc01() {
        let invalid = b"CWS\x06\x80\xf0\xfa\x02\x00\x01\x02\x03\x04\x05\x06\x07";
        assert!(SETTINGS.decode(invalid).is_none());
    }

    #[test]
    fn alloc02() {
        let body = b"small compressed SWF body\0";
        let data = cws(body, DEFAULT_LIMIT as u32, flate2::Compression::best());
        let decoded = SETTINGS.decode(&data).unwrap();
        assert!(decoded.capacity() <= 4096);
        assert_eq!(&decoded[4..HEADER], &data[4..HEADER]);
        assert_eq!(&decoded[HEADER..], body);
    }

    #[test]
    fn alloc03() {
        let body: Vec<_> = (0..48 * 1024).map(|i| i as u8).collect();
        let data = cws(&body, (body.len() + HEADER) as u32, flate2::Compression::none());
        let decoded = SETTINGS.decode(&data).unwrap();
        assert!(decoded.capacity() <= 64 * 1024, "{}", decoded.capacity());
        assert_eq!(&decoded[HEADER..], body);
    }

    #[test]
    fn alloc04() {
        let invalid = b"ZWS\r\x80\xf0\xfa\x02\x01\x00\x00\x00\xff\xff\xff\xff\xff\x00";
        assert!(SETTINGS.decode(invalid).is_none());
    }

    #[test]
    fn file_length01() {
        let mut body = [b'A'; 16 * 1024];
        *body.last_mut().unwrap() = b'B';
        let data = cws(&body, 1, flate2::Compression::best());
        let decoded = SETTINGS.decode(&data).unwrap();
        assert_eq!(&decoded[4..HEADER], &data[4..HEADER]);
        assert_eq!(&decoded[HEADER..], body);
    }

    #[test]
    fn file_length02() {
        let mut data = ZWS.to_vec();
        data[4..HEADER].copy_from_slice(&1u32.to_le_bytes());
        let decoded = SETTINGS.decode(&data).unwrap();
        assert!(decoded.len() > HEADER + 1);
        assert_eq!(&decoded[4..HEADER], &data[4..HEADER]);
    }

    #[test]
    fn header01() {
        let body = b"small body\0";
        let data = cws(body, (HEADER + body.len()) as u32, flate2::Compression::best());
        let decoded = SETTINGS.decode(&data).unwrap();
        assert_eq!(&decoded[4..HEADER], &data[4..HEADER]);
    }

    #[test]
    fn depth01() {
        let mut body = [b'A'; 16 * 1024];
        *body.last_mut().unwrap() = b'B';
        let data = cws(&body, (HEADER + body.len()) as u32, flate2::Compression::best());
        let settings = Settings { decompress_depth: 5000, ..SETTINGS };
        assert_eq!(&settings.decode(&data).unwrap()[HEADER..], &body[..5000]);
    }

    #[test]
    fn depth02() {
        let settings = Settings { decompress_depth: 1, ..SETTINGS };
        assert_eq!(settings.decode(ZWS).unwrap().len(), HEADER + 1);
    }

    #[test]
    fn depth03() {
        for (name, largest) in [("compress-depth", u32::MAX - 13), ("decompress-depth", (1 << 31) - 8)] {
            let key = format!("config.swf-decompression.{name}");
            let options = |n: u32| IndexMap::from([(key.clone(), n.to_string())]);
            assert!(Settings::load(&options(largest), "config").is_ok());
            assert!(Settings::load(&options(largest + 1), "config").is_err());
        }
    }

    #[test]
    fn zlib_header_and_depth() {
        let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(b"frame").unwrap();
        let mut wire = b"CWS\x06\x0d\x00\x00\x00".to_vec();
        wire.extend(encoder.finish().unwrap());
        assert_eq!(SETTINGS.decode(&wire).unwrap(), b"FWS\x06\x0d\x00\x00\x00frame");
        assert_eq!(&Settings { decompress_depth: 3, ..SETTINGS }.decode(&wire).unwrap()[HEADER..], b"fra");
        wire[3] = 5;
        assert!(SETTINGS.decode(&wire).is_none());
    }

    #[test]
    fn lzma_properties_and_depth() {
        let mut encoded = Vec::new();
        lzma_rs::lzma_compress(&mut b"frame".as_slice(), &mut encoded).unwrap();
        let mut wire = b"ZWS\x0d\x0d\x00\x00\x00".to_vec();
        wire.extend_from_slice(&((encoded.len() - 8) as u32).to_le_bytes());
        wire.extend_from_slice(&encoded[..5]);
        wire.extend_from_slice(&encoded[13..]);
        assert_eq!(&SETTINGS.decode(&wire).unwrap()[HEADER..], b"frame");
        assert_eq!(&Settings { decompress_depth: 3, ..SETTINGS }.decode(&wire).unwrap()[HEADER..], b"fra");
        assert!(SETTINGS.decode(&wire[..16]).is_none());
    }

    fn assert_output_full(dict_size: u32) {
        let mut compressed = Vec::new();
        let input = [b'A'; 8192];
        lzma_rs::lzma_compress(&mut input.as_slice(), &mut compressed).unwrap();
        compressed[1..5].copy_from_slice(&dict_size.to_le_bytes());
        let mut wire = b"ZWS\x0d".to_vec();
        wire.extend_from_slice(&((input.len() + HEADER) as u32).to_le_bytes());
        wire.extend_from_slice(&((compressed.len() - 8) as u32).to_le_bytes());
        wire.extend_from_slice(&compressed[..5]);
        wire.extend_from_slice(&compressed[13..]);
        let settings = Settings { decompress_depth: 64, ..SETTINGS };
        let result = settings.decode(&wire).unwrap();
        assert_eq!(result.len(), HEADER + 64);
        assert_eq!(&result[HEADER..], &[b'A'; 64]);
    }

    #[test]
    fn output_full_during_finish() {
        assert_output_full(8 * 1024 * 1024);
    }

    #[test]
    fn output_full_during_write() {
        assert_output_full(4096);
    }

    #[test]
    fn invalid_limits_rejected_before_capture() {
        for field in ["compress-depth", "decompress-depth"] {
            let key = format!("app-layer.protocols.http.libhtp.default-config.swf-decompression.{field}");
            assert!(Settings::load(&IndexMap::from([(key, u32::MAX.to_string())]), "app-layer.protocols.http.libhtp.default-config").is_err());
        }
    }
}
