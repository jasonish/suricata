//! A bounded MIME entity. Decode transfer encoding before inspecting its data.
use crate::mime::mime_find_header_token;
use base64::{alphabet, engine::{general_purpose, DecodePaddingMode}, Engine};
use md5::{Digest, Md5};
use sha2::Sha256;

const LIMIT: usize = 2 * 1024 * 1024;

#[derive(Default)]
pub struct Part {
    pub content_type: Vec<u8>,
    pub disposition: Vec<u8>,
    pub encoding: Vec<u8>,
    pub filename: Option<String>,
    pub magic: Option<String>,
    bytes: Vec<u8>,
    // Only completed base64 quartets count towards the delivered size.
    padding: usize,
    eol: [u8; 2],
    pending_empty: usize,
    truncated: bool,
    inspected: usize,
    window: Vec<u8>,
}

#[derive(Default)]
pub struct Selection {
    pub sids: Vec<u32>,
    pub store: bool,
}

impl Selection {
    pub fn record(&mut self, sid: u32, store: bool) {
        if !self.sids.contains(&sid) { self.sids.push(sid); }
        self.store |= store;
    }
}

pub struct File {
    pub stored: Option<u64>,
    pub selection: Selection,
    pub name: String,
    pub data: Vec<u8>,
    pub magic: Option<String>,
    pub md5: [u8; 16],
    pub sha256: [u8; 32],
    pub truncated: bool,
}

impl File {
    pub fn new(name: String, data: Vec<u8>, truncated: bool) -> Self {
        use sha2::Digest as _;
        let md5 = Md5::digest(&data).into();
        let sha256 = Sha256::digest(&data).into();
        Self { stored: None, selection: Selection::default(), name, data, magic: None, md5, sha256, truncated }
    }
}

impl Part {
    pub(crate) fn header_name(&self) -> Option<(String, bool)> {
        let mut name = mime_find_header_token(&self.content_type, b"name")
            .or_else(|| mime_find_header_token(&self.disposition, b"filename"))
            .filter(|n| !n.is_empty())?;
        let long = name.len() > 255;
        name.truncate(255);
        Some((String::from_utf8_lossy(&name).into_owned(), long))
    }

    pub fn size(&self, partial: &[u8]) -> usize {
        if self.encoding.eq_ignore_ascii_case(b"base64") {
            let complete = self.bytes.len() / 4;
            let mut total = (complete * 3).saturating_sub(self.padding);
            let mut count = 0;
            let mut padding = 0;
            for &byte in self.bytes[complete * 4..].iter().chain(partial) {
                if byte == b'=' { padding += 1; }
                else if !byte.is_ascii_alphanumeric() && !matches!(byte, b'+' | b'/') { continue }
                count += 1;
                if count == 4 {
                    total += 3 - padding.min(3);
                    count = 0;
                    padding = 0;
                }
            }
            total
        } else if self.encoding.eq_ignore_ascii_case(b"quoted-printable") {
            self.bytes.len() + self.quoted_tail(partial).len()
        } else { self.bytes.len() + partial.len() }
    }

    // The stream retains a partial line. A trailing '=' or '=H' can
    // only be decoded after the next fragment arrives.
    fn quoted_tail(&self, partial: &[u8]) -> Vec<u8> {
        if partial.is_empty() { return Vec::new() }
        let mut output = Vec::with_capacity(partial.len() + self.pending_empty);
        output.extend_from_slice(&self.eol[..self.pending_empty]);
        quoted_into(partial, &mut output, true);
        output
    }

    /// Make the decoded range available without closing the attachment.
    /// Only complete base64 quartets have been delivered to the file
    /// tracker. The partial SMTP line is still owned by the stream.
    pub fn inspect(&mut self, partial: &[u8], minimum: usize, overlap: usize) {
        self.window.clear();
        if self.filename.is_none() || self.truncated { return }
        let start = self.inspected.saturating_sub(overlap);
        let mut bytes = std::mem::take(&mut self.window);
        let next = minimum.max(self.inspected.saturating_add(1));
        let end = self.decode_window(partial, start, next, &mut bytes).unwrap_or(0);
        self.window = bytes;
        if end < minimum || end <= self.inspected {
            self.window.clear();
        } else {
            self.inspected = end;
        }
    }

    // File type inspection starts at the first available prefix even
    // when file.data waits for a larger window. Do not advance its cursor.
    pub fn identify(&mut self, db: &str, partial: &[u8]) {
        if self.filename.is_none() || self.magic.is_some() || self.truncated { return }
        let mut bytes = Vec::new();
        if self.decode_window(partial, 0, 512, &mut bytes).is_some() {
            self.magic = crate::http::magic(db, &bytes, false);
        }
    }

    fn decode_window(&self, partial: &[u8], start: usize, minimum: usize, out: &mut Vec<u8>) -> Option<usize> {
        let tail = self.encoding.eq_ignore_ascii_case(b"quoted-printable")
            .then(|| self.quoted_tail(partial));
        let size = tail.as_ref().map_or_else(|| self.size(partial), |v| self.bytes.len() + v.len());
        if size < minimum || size <= start { return None }
        let end = if self.encoding.eq_ignore_ascii_case(b"base64") {
            // Padded encoding units can be followed by further data.
            // Use the decoded offset when a unit ended short of three bytes.
            let from = if self.padding == 0 { start / 3 * 4 } else { 0 };
            let mut input = self.bytes.get(from..).unwrap_or_default().to_vec();
            let skip = from.saturating_sub(self.bytes.len());
            input.extend(partial.iter().filter(|b| b.is_ascii_alphanumeric() ||
                matches!(b, b'+' | b'/' | b'=')).skip(skip));
            input.truncate(input.len() / 4 * 4);
            let decoded = decode_units(&input)?;
            let end = from / 4 * 3 + decoded.len();
            out.extend_from_slice(decoded.get(start - from / 4 * 3..).unwrap_or_default());
            end
        } else {
            let partial = tail.as_deref().unwrap_or(partial);
            out.extend_from_slice(self.bytes.get(start..).unwrap_or_default());
            out.extend_from_slice(partial.get(start.saturating_sub(self.bytes.len())..).unwrap_or_default());
            size
        };
        Some(end)
    }

    pub fn window(&self) -> Option<(usize, &[u8])> {
        (!self.window.is_empty()).then(|| (self.inspected - self.window.len(), self.window.as_slice()))
    }

    pub fn at_depth(&mut self, partial: &[u8]) {
        if !partial.is_empty() {
            // Do not append a hard line break to a partially delivered
            // quoted-printable line.
            self.append_line(partial, &[]);
        }
        // At stream depth the decoder never sees the end of the entity.
        if self.encoding.eq_ignore_ascii_case(b"base64") {
            self.bytes.truncate(self.bytes.len() / 4 * 4);
        }
    }

    #[cfg(test)]
    pub fn append(&mut self, line: &[u8]) {
        self.append_line(line, b"\r\n");
    }

    pub fn append_line(&mut self, line: &[u8], ending: &[u8]) {
        if self.truncated { return }
        if self.bytes.len() + line.len() + 2 > LIMIT {
            self.truncated = true;
            return;
        }
        if self.encoding.eq_ignore_ascii_case(b"base64") {
            let from = self.bytes.len() / 4 * 4;
            self.bytes.extend(line.iter().filter(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')));
            let complete = self.bytes.len() / 4 * 4;
            self.padding += self.bytes[from..complete].iter().filter(|&&b| b == b'=').count();
        } else if self.encoding.eq_ignore_ascii_case(b"quoted-printable") {
            // A hard line break is part of the decoded text. Defer an
            // empty line until it is followed by more data in this part.
            let n = ending.len().min(2);
            if self.bytes.len() + self.pending_empty + line.len() + n > LIMIT {
                self.truncated = true;
                return;
            }
            self.bytes.extend_from_slice(&self.eol[..self.pending_empty]);
            if line.is_empty() {
                self.pending_empty = n;
                self.eol[..n].copy_from_slice(&ending[..n]);
            } else {
                self.pending_empty = 0;
                if let Some(prefix) = line.strip_suffix(b"=").filter(|_| n != 0) {
                    quoted_into(prefix, &mut self.bytes, false);
                } else {
                    quoted_into(line, &mut self.bytes, false);
                    self.bytes.extend_from_slice(&ending[..n]);
                }
            }
        } else {
            self.bytes.extend_from_slice(line);
            // The native MIME parser retains a two-byte EOL slot and
            // appends both bytes before the next line, even for a bare LF.
            let n = ending.len().min(2);
            self.eol[..n].copy_from_slice(&ending[..n]);
            self.bytes.extend_from_slice(&self.eol);
        }
    }

    pub fn finish(mut self) -> (Option<String>, Vec<u8>, bool) {
        if self.encoding.eq_ignore_ascii_case(b"base64") {
            // MIME ignores non-alphabet characters and permits a final
            // partial quartet even when the sender omitted the padding.
            let len = self.bytes.len() - usize::from(self.bytes.len() % 4 == 1);
            self.truncated |= len != self.bytes.len();
            if let Some(decoded) = decode_units(&self.bytes[..len]) {
                self.bytes = decoded;
            } else {
                self.truncated = true;
                self.bytes.clear();
            }
        } else if !self.encoding.eq_ignore_ascii_case(b"quoted-printable") {
            self.bytes.truncate(self.bytes.len().saturating_sub(2));
        }
        (self.filename, self.bytes, self.truncated)
    }
}

fn decode_units(bytes: &[u8]) -> Option<Vec<u8>> {
    let decoder = general_purpose::GeneralPurpose::new(&alphabet::STANDARD,
        general_purpose::GeneralPurposeConfig::new()
            .with_decode_padding_mode(DecodePaddingMode::Indifferent)
            .with_decode_allow_trailing_bits(true));
    // A padded quartet ends one encoding unit. A subsequent
    // quartet in the same MIME entity starts another unit, even
    // when a line break splits the padding.
    let len = bytes.len();
    let mut decoded = Vec::with_capacity(len / 4 * 3);
    let mut start = 0;
    for (index, chunk) in bytes[..len].chunks(4).enumerate() {
        let end = index * 4 + chunk.len();
        if end == len || chunk.contains(&b'=') {
            if decoder.decode_vec(&bytes[start..end], &mut decoded).is_err() {
                return None
            }
            start = end;
        }
    }
    Some(decoded)
}

fn quoted_into(mut input: &[u8], output: &mut Vec<u8>, partial: bool) {
    while let Some((&first, rest)) = input.split_first() {
        if first == b'=' {
            if partial && rest.len() < 2 { break }
            if let Some([a, b]) = rest.get(..2) {
                if let (Some(high), Some(low)) = ((*a as char).to_digit(16), (*b as char).to_digit(16)) {
                    output.push((high * 16 + low) as u8);
                    input = &rest[2..];
                    continue;
                }
            }
        }
        output.push(first);
        input = rest;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_type_decoding_leaves_the_content_window_untouched() {
        let mut part = Part { filename: Some("sample".into()), encoding: b"base64".to_vec(),
            ..Default::default() };
        let encoded = b"YWJj".repeat(171);
        part.append(&encoded[..680]);
        part.inspect(b"", 1, 0);
        assert_eq!(part.window().unwrap().1.len(), 510);
        let mut prefix = Vec::new();
        assert_eq!(part.decode_window(&encoded[680..683], 0, 512, &mut prefix), None);
        assert_eq!(part.decode_window(&encoded[680..], 0, 512, &mut prefix), Some(513));
        assert_eq!(prefix, b"abc".repeat(171));
        assert_eq!(part.window().unwrap().1.len(), 510);
        part.inspect(&encoded[680..], 1, 1);
        assert_eq!(part.window(), Some((509, b"cabc".as_slice())));
    }

    #[test]
    fn padding_can_end_a_quartet_across_lines() {
        let mut part = Part { encoding: b"base64".to_vec(), ..Default::default() };
        part.filename = Some("a".into());
        part.append(b"NA=");
        assert_eq!(part.size(b""), 0);
        assert_eq!(part.size(b"=Mg"), 1);
        part.append(b"=Mg");
        assert_eq!(part.size(b""), 1);
        part.inspect(b"", 1, 0);
        assert_eq!(part.window(), Some((0, b"4".as_slice())));
        part.append(b"==");
        assert_eq!(part.size(b""), 2);
        part.inspect(b"", 1, 0);
        assert_eq!(part.window(), Some((1, b"2".as_slice())));
        let (_, decoded, truncated) = part.finish();
        assert_eq!(decoded, b"42");
        assert!(!truncated);
    }

    #[test]
    fn live_file_uses_complete_quartets_and_preserves_overlap() {
        let mut part = Part { encoding: b"base64".to_vec(), filename: Some("a".into()), ..Default::default() };
        part.append(b"YW");
        part.inspect(b"JjZ", 4, 2);
        assert!(part.window().is_none());
        part.inspect(b"JjZGVmZ", 4, 2);
        assert_eq!(part.window(), Some((0, b"abcdef".as_slice())));
        part.append(b"JjZGVmZ");
        part.inspect(b"2hp", 4, 2);
        assert_eq!(part.window(), Some((4, b"efghi".as_slice())));
        part.at_depth(b"2hpag");
        assert_eq!(part.finish().1, b"abcdefghi");
    }

    #[test]
    fn quoted_printable_window_holds_incomplete_escapes() {
        let mut part = Part { encoding: b"quoted-printable".to_vec(), filename: Some("a".into()), ..Default::default() };
        part.append(b"one=20=");
        assert_eq!(part.size(b"two=2"), 7);
        part.inspect(b"two=2", 1, 3);
        assert_eq!(part.window(), Some((0, b"one two".as_slice())));
        part.inspect(b"two=21=", 1, 3);
        assert_eq!(part.window(), Some((4, b"two!".as_slice())));
        part.append(b"two=21=");
        part.append(b"end");
        part.inspect(b"", 1, 3);
        assert_eq!(part.window(), Some((5, b"wo!end\r\n".as_slice())));
        assert_eq!(part.finish().1, b"one two!end\r\n");
    }

    #[test]
    fn quoted_printable_retains_hard_breaks_only() {
        let mut part = Part { encoding: b"quoted-printable".to_vec(), ..Default::default() };
        part.append(b"first=20line");
        part.append(b"");
        part.append(b"sec=");
        part.append(b"ond");
        part.append(b"");
        part.append(b"");
        assert_eq!(part.finish().1, b"first line\r\n\r\nsecond\r\n\r\n");
    }

    #[test]
    fn transfer_encoding_across_line_breaks() {
        let mut part = Part { encoding: b"base64".to_vec(), ..Default::default() };
        part.append(b"aG");
        part.append(b"VsbG8=");
        assert_eq!(part.finish().1, b"hello");
        let mut part = Part { encoding: b"quoted-printable".to_vec(), ..Default::default() };
        part.append(b"Hello=20w=");
        part.append_line(b"orld=21", b"");
        assert_eq!(part.finish().1, b"Hello world!");
    }
}

#[cfg(test)]
mod window;
