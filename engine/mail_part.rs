//! A bounded MIME entity. Decode transfer encoding before inspecting its data.
use crate::mime::mime_find_header_token;
use crate::base64_codec::{decode_rfc2045, Decoder};
use std::borrow::Cow;
use md5::{Digest, Md5};
use sha2::Sha256;

const LIMIT: usize = 2 * 1024 * 1024;

#[derive(Default)]
pub struct Part {
    pub content_type: Vec<u8>,
    pub disposition: Vec<u8>,
    pub encoding: Vec<u8>,
    pub filename: Option<String>,
    pub magic: std::cell::OnceCell<String>,
    bytes: Vec<u8>,
    // The file contains only delivered bytes. Partial base64 quartets
    // remain in the MIME decoder until another line or a boundary.
    decoder: Decoder,
    pub disabled: bool,
    eol: [u8; 2],
    pending_eol: usize,
    truncated: bool,
    pub inspected: usize,
    previous: usize,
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
    pub inspected: usize,
    pub magic: std::cell::OnceCell<String>,
    pub md5: [u8; 16],
    pub sha256: [u8; 32],
    pub truncated: bool,
}

impl File {
    pub fn new(name: String, data: Vec<u8>, truncated: bool) -> Self {
        use sha2::Digest as _;
        let md5 = Md5::digest(&data).into();
        let sha256 = Sha256::digest(&data).into();
        Self { stored: None, selection: Selection::default(), name, data, inspected: 0, magic: Default::default(), md5, sha256, truncated }
    }

    pub fn identify(&self, db: &str) -> Option<&str> {
        if self.magic.get().is_none() {
            if let Some(name) = crate::http::magic(db, &self.data, true) {
                let _ = self.magic.set(name);
            }
        }
        self.magic.get().map(String::as_str)
    }

    pub fn uninspected(&self) -> Option<(usize, &[u8])> {
        let tail = self.data.get(self.inspected..)?;
        (!tail.is_empty()).then_some((self.inspected, tail))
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
        self.bytes.len() + self.tail(partial).len()
    }

    // A preview must not consume the decoder state. The same bytes
    // are delivered again when the full line becomes available.
    fn tail<'a>(&self, partial: &'a [u8]) -> Cow<'a, [u8]> {
        if self.disabled || partial.is_empty() { return Cow::Borrowed(&[]) }
        if self.encoding.eq_ignore_ascii_case(b"base64") {
            let mut output = Vec::new();
            decode_line(&mut self.decoder.clone(), partial, &mut output);
            Cow::Owned(output)
        } else if self.encoding.eq_ignore_ascii_case(b"quoted-printable") {
            let mut output = Vec::with_capacity(partial.len() + self.pending_eol);
            let mut eol = self.eol;
            let mut pending = self.pending_eol;
            quoted_into(partial, &mut output, &[], &mut eol, &mut pending);
            Cow::Owned(output)
        } else if self.pending_eol != 0 {
            Cow::Owned([self.eol.as_slice(), partial].concat())
        } else {
            Cow::Borrowed(partial)
        }
    }

    /// Make the decoded range available without closing the attachment.
    /// Only complete base64 quartets have been delivered to the file
    /// tracker. The partial SMTP line is still owned by the stream.
    pub fn inspect(&mut self, partial: &[u8], minimum: usize, overlap: usize) {
        self.window.clear();
        if self.filename.is_none() || self.truncated { return }
        self.previous = self.inspected;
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
    pub fn identify(&self, db: &str, partial: &[u8]) {
        if self.filename.is_none() || self.magic.get().is_some() || self.truncated { return }
        let mut bytes = Vec::new();
        if self.decode_window(partial, 0, 512, &mut bytes).is_some() {
            if let Some(name) = crate::http::magic(db, &bytes, false) {
                let _ = self.magic.set(name);
            }
        }
    }

    fn decode_window(&self, partial: &[u8], start: usize, minimum: usize, out: &mut Vec<u8>) -> Option<usize> {
        let tail = self.tail(partial);
        let size = self.bytes.len() + tail.len();
        if size < minimum || size <= start { return None }
        out.extend_from_slice(self.bytes.get(start..).unwrap_or_default());
        out.extend_from_slice(tail.get(start.saturating_sub(self.bytes.len())..).unwrap_or_default());
        Some(size)
    }

    pub fn window(&self) -> Option<(usize, &[u8])> {
        (!self.window.is_empty()).then(|| (self.inspected - self.window.len(), self.window.as_slice()))
    }

    // The tracker can keep overlap for the next file window. SMTP
    // content inspection starts at the end of the previous delivery.
    pub fn uninspected(&self) -> Option<(usize, &[u8])> {
        let (base, window) = self.window()?;
        Some((self.previous, &window[self.previous - base..]))
    }

    pub fn at_depth(&mut self, partial: &[u8]) {
        if !partial.is_empty() {
            // Do not append a hard line break to a partially delivered
            // quoted-printable line.
            self.append_line(partial, &[]);
        }
    }

    // Only the multipart delimiter flushes the incomplete quartet.
    // The SMTP dot terminator and stream depth leave it undelivered.
    pub fn boundary(&mut self) {
        if self.encoding.eq_ignore_ascii_case(b"base64") && (1..4).contains(&self.decoder.nb) {
            self.append_line(&b"===="[usize::from(self.decoder.nb)..], &[]);
        }
    }

    pub fn decoded(&self) -> &[u8] { &self.bytes }

    pub fn decode_text(&mut self, line: &[u8]) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        decode_line(&mut self.decoder, line, &mut out).then_some(out)
    }

    #[cfg(test)]
    pub fn append(&mut self, line: &[u8]) {
        self.append_line(line, b"\r\n");
    }

    // Return false on a transfer encoding error. The file remains
    // open and its previously delivered contents are still valid.
    pub fn append_line(&mut self, line: &[u8], ending: &[u8]) -> bool {
        if self.disabled || self.truncated { return true }
        // An encoded fragment can be longer than the remaining file
        // budget. Near the limit count the actual output, including
        // padding and any separator pending from a previous delivery.
        let remaining = LIMIT - self.bytes.len();
        if line.len() + 4 <= remaining { return self.decode(line, ending) }
        let mut retained = std::mem::take(&mut self.bytes);
        let valid = self.decode(line, ending);
        self.truncated = self.bytes.len() > remaining;
        retained.extend_from_slice(&self.bytes[..self.bytes.len().min(remaining)]);
        self.bytes = retained;
        valid
    }

    fn decode(&mut self, line: &[u8], ending: &[u8]) -> bool {
        if self.encoding.eq_ignore_ascii_case(b"base64") {
            return decode_line(&mut self.decoder, line, &mut self.bytes)
        } else if self.encoding.eq_ignore_ascii_case(b"quoted-printable") {
            return quoted_into(line, &mut self.bytes, ending, &mut self.eol, &mut self.pending_eol)
        }
        // A plain part delivers the previous two-byte EOL slot only
        // when the next fragment arrives. It omits the last separator.
        if self.pending_eol != 0 { self.bytes.extend_from_slice(&self.eol); }
        self.bytes.extend_from_slice(line);
        self.pending_eol = ending.len().min(2);
        self.eol[..self.pending_eol].copy_from_slice(&ending[..self.pending_eol]);
        true
    }

    pub fn finish(self) -> (Option<String>, Vec<u8>, bool) {
        (self.filename, self.bytes, self.truncated)
    }
}

// The RFC 2045 decoder may have completed a prefix before reporting
// invalid padding. Only successful calls deliver bytes to the file.
fn decode_line(decoder: &mut Decoder, input: &[u8], out: &mut Vec<u8>) -> bool {
    let start = out.len();
    out.resize(start + (usize::from(decoder.nb) + input.len()) / 4 * 3, 0);
    let mut written = 0;
    let valid = decode_rfc2045(decoder, input, &mut out[start..], &mut written).is_ok();
    out.truncate(start + if valid { written as usize } else { 0 });
    valid
}

fn quoted_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn quoted_byte(first: u8, second: u8) -> Option<u8> {
    Some(quoted_digit(first)? * 16 + quoted_digit(second)?)
}

// The MIME parser gets a fragment at each delivery, even when a
// quoted-printable escape straddles the boundary. Empty lines also
// leave their separator pending until the next fragment.
fn quoted_into(mut input: &[u8], output: &mut Vec<u8>, ending: &[u8],
               eol: &mut [u8; 2], pending: &mut usize) -> bool {
    let empty = input.is_empty();
    let mut valid = true;
    let held = std::mem::take(pending);
    if held != 0 && eol[0] == b'=' {
        let byte = input.get(..2).and_then(|pair| if held == 1 {
            quoted_byte(pair[0], pair[1])
        } else { quoted_byte(eol[1], pair[0]) });
        if let Some(b) = byte { output.push(b); } else { valid = false; }
        input = input.get(3 - held..).unwrap_or_default();
    } else {
        output.extend_from_slice(&eol[..held]);
    }
    while let Some((&first, rest)) = input.split_first() {
        if first != b'=' {
            output.push(first);
            input = rest;
        } else if rest.len() < 2 {
            if ending.is_empty() {
                *pending = input.len();
                eol[..*pending].copy_from_slice(input);
                return valid
            }
            if rest.is_empty() { return valid }
            valid = false;
            break
        } else {
            if let Some(b) = quoted_byte(rest[0], rest[1]) {
                output.push(b);
            } else {
                valid = false;
            }
            input = &rest[2..];
        }
    }
    if empty {
        *pending = ending.len().min(2);
        eol[..*pending].copy_from_slice(&ending[..*pending]);
    } else {
        output.extend_from_slice(ending);
    }
    valid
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
    fn file_limit_counts_decoded_bytes_and_pending_separators() {
        let mut part = Part { bytes: vec![0; LIMIT - 2], encoding: b"base64".to_vec(),
            ..Default::default() };
        part.append(b"YWI=");
        assert!(!part.truncated);
        assert_eq!(&part.decoded()[LIMIT - 2..], b"ab");
        part.append(b"Yw==");
        assert!(part.truncated);
        assert_eq!(part.decoded().len(), LIMIT);

        let mut part = Part { bytes: vec![0; LIMIT - 4], ..Default::default() };
        part.append(b"a");
        part.append(b"bc");
        assert!(part.truncated);
        assert_eq!(&part.decoded()[LIMIT - 4..], b"a\r\nb");
    }

    #[test]
    fn partial_quartets_flush_only_at_a_multipart_boundary() {
        for (boundary, expected) in [(true, &b"abcde"[..]), (false, &b"abc"[..])] {
            let mut part = Part { encoding: b"base64".to_vec(), ..Default::default() };
            part.append(b"YWJjZG");
            assert_eq!(part.size(b"U="), 5);
            part.append(b"U");
            if boundary { part.boundary(); }
            assert_eq!(part.finish().1, expected);
        }
    }

    #[test]
    fn invalid_transfer_data_preserves_previous_file_bytes() {
        let mut base = Part { encoding: b"base64".to_vec(), ..Default::default() };
        base.append(b"YWJj");
        assert!(!base.append_line(b"YWJj=abc", b"\r\n"));
        assert_eq!(base.finish(), (None, b"abc".to_vec(), false));

        let mut quoted = Part { encoding: b"quoted-printable".to_vec(), ..Default::default() };
        assert!(quoted.append_line(b"one=2", b""));
        assert!(!quoted.append_line(b"0two=az=ab=3D", b"\r\n"));
        assert_eq!(quoted.finish(), (None, b"one two=\r\n".to_vec(), false));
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
        assert_eq!(part.uninspected(), Some((6, b"ghi".as_slice())));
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
