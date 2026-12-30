//! Walk the retained, contiguous request prefix with the same parser as HTP.
//! A part borrows the transaction bytes only for inspection and logging.
use crate::mime::{mime_process, mime_state_init, MimeParserResult::*, MimeStateHTTP, RS_MIME_MAX_TOKEN_LEN};
use suricata_htp::native::View;

#[cfg_attr(test, derive(Debug, Eq, PartialEq))]
pub struct Part<'a> {
    pub name: Vec<u8>,
    pub data: &'a [u8],
    pub closed: bool,
}

#[cfg_attr(test, derive(Debug, Eq, PartialEq))]
pub struct Report<'a> {
    pub parts: Vec<Part<'a>>,
    pub warnings: u32,
    pub consumed: usize,
}

pub fn parts(tx: View<'_>, limit: usize) -> Option<Vec<Part<'_>>> {
    report(tx, limit).map(|r| r.parts)
}

// Only resume in a file body. A partial header can change the start
// of a file on the next callback. A split delimiter can change the end.
// Keep offsets into the retained prefix, never slices across callbacks.
#[derive(Default)]
pub struct Cache(Option<Box<Cursor>>);

struct Cursor {
    id: usize,
    state: MimeStateHTTP,
    warnings: u32,
    closed: Vec<(Vec<u8>, std::ops::Range<usize>)>,
    open: Option<usize>,
    offset: usize,
}

impl Cache {
    pub fn retire(&mut self, id: usize) {
        if self.0.as_ref().is_some_and(|c| c.id == id) { self.0 = None; }
    }

    pub fn report<'a>(&mut self, id: usize, tx: View<'a>, limit: usize) -> Option<Report<'a>> {
        let cache = if tx.has_gap(false) || tx.separate_file(false) || tx.file_error(false) {
            self.retire(id);
            None
        } else { Some(self) };
        inspect(id, tx, limit, cache)
    }
}

pub fn report(tx: View<'_>, limit: usize) -> Option<Report<'_>> {
    inspect(0, tx, limit, None)
}

fn inspect<'a>(id: usize, tx: View<'a>, limit: usize, cache: Option<&mut Cache>) -> Option<Report<'a>> {
    let limit = tx.selected_depth(false).unwrap_or(limit);
    let header = tx.request_header(b"content-type")?;
    if !header.get(..10)?.eq_ignore_ascii_case(b"multipart/") { return None }
    let data = if tx.has_gap(false) { tx.body(false) }
        else { tx.file_data(false).unwrap_or_else(|| tx.body(false)) };
    let mut report = parse(id, header, &data[..limit.min(data.len())], cache)?;
    // The final body callback may reach the capture limit inside a
    // part. HTP closes that file normally if the message finishes on
    // this callback. A later callback would have truncated it.
    if data.len() > limit && tx.file_complete(false) && !tx.past_body_limit(false, limit) &&
            !tx.has_gap(false) {
        if let Some(part) = report.parts.last_mut() { part.closed = true; }
    }
    Some(report)
}

fn parse<'a>(id: usize, header: &[u8], data: &'a [u8], mut cache: Option<&mut Cache>) -> Option<Report<'a>> {
    let previous = cache.as_deref_mut().and_then(|c| c.0.take())
        .filter(|p| p.id == id && p.offset <= data.len());
    let mut cursor = if let Some(mut p) = previous {
        // Revisit a full boundary plus CRLF and the two leading dashes.
        // This also covers a lone CR at the end of the earlier callback.
        let overlap = RS_MIME_MAX_TOKEN_LEN + 4;
        p.offset = p.offset.saturating_sub(overlap).max(p.open?);
        p
    } else {
        Box::new(Cursor { id, state: mime_state_init(header)?, warnings: 0,
            closed: Vec::new(), open: None, offset: 0 })
    };
    let mut chunk = cursor.open.is_some();
    let mut name = cursor.open.map(|_| cursor.state.filename.clone());
    while cursor.offset < data.len() {
        let (result, used, flags) = mime_process(&mut cursor.state, &data[cursor.offset..]);
        cursor.warnings |= flags;
        cursor.offset += used as usize;
        match result {
            MimeFileOpen => {
                chunk = false;
                name = Some(cursor.state.filename.clone());
                cursor.open = Some(cursor.offset);
            }
            MimeFileClose => {
                if let (Some(name), Some(start)) = (name.take(), cursor.open.take()) {
                    let end = cursor.offset;
                    let len = data[start..end].strip_suffix(b"\r\n").map_or(end - start, <[_]>::len);
                    cursor.closed.push((name, start..start + len));
                }
                chunk = false;
            }
            MimeFileChunk => chunk = true,
            MimeNeedsMore => break,
        }
        // Closing an empty part changes state without consuming its boundary.
        if used == 0 && !matches!(result, MimeFileClose) { break }
    }
    // Bound retained metadata independently of the body depth. Larger
    // forms still use the full parser and keep all their files.
    let resume = cache.filter(|_| chunk && cursor.open.is_some() && cursor.closed.len() < 64 &&
        cursor.closed.iter().fold(cursor.state.filename.len(), |n, (name, _)|
            n.saturating_add(name.len())) <= 64 * 1024);
    let mut parts = Vec::with_capacity(cursor.closed.len() + usize::from(cursor.open.is_some()));
    for (name, range) in &mut cursor.closed {
        let name = if resume.is_some() { name.clone() } else { std::mem::take(name) };
        parts.push(Part { name, data: &data[range.clone()], closed: true });
    }
    if let (Some(name), Some(start)) = (name, cursor.open) {
        parts.push(Part { name, data: &data[start..cursor.offset], closed: false });
    }
    let report = Report { parts, warnings: cursor.warnings, consumed: cursor.offset };
    if let Some(cache) = resume { cache.0 = Some(cursor); }
    Some(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cached_progress_matches_every_prefix_and_split() {
        let header = b"multipart/form-data; boundary=example";
        let mut data = Vec::new();
        for name in ["first", "second"] {
            data.extend_from_slice(format!("--example\r\nContent-Disposition: form-data; filename={name}\r\n").as_bytes());
            data.extend_from_slice(b"Content-Type: text/plain\r\n\r\n");
            for _ in 0..32 { data.extend_from_slice(b"item\r\n--examiner\r\n"); }
            data.extend_from_slice(b"end\r\n");
        }
        data.extend_from_slice(b"--example--\r\n");
        let full = parse(1, header, &data, None).unwrap();
        assert_eq!(full.parts.len(), 2);
        let mut cache = Cache::default();
        let mut resumed = 0;
        for split in 0..=data.len() {
            let prefix = &data[..split];
            let expected = parse(1, header, prefix, None);
            assert_eq!(parse(1, header, prefix, Some(&mut cache)), expected, "prefix {split}");
            let mut once = Cache::default();
            assert_eq!(parse(1, header, prefix, Some(&mut once)), expected);
            if once.0.is_some() { resumed += 1; }
            assert_eq!(parse(1, header, &data, Some(&mut once)).unwrap(), full, "split {split}");
        }
        assert!(resumed > data.len() / 2);
    }

    #[test]
    fn long_boundary_and_many_parts_preserve_closed_files() {
        let token = "a".repeat(RS_MIME_MAX_TOKEN_LEN);
        let header = format!("multipart/form-data; boundary={token}");
        let mut data = Vec::new();
        let mut cache = Cache::default();
        for index in 0..65 {
            let part = format!("--{token}\r\nContent-Disposition: form-data; filename=file{index}\r\n\r\n");
            data.extend_from_slice(part.as_bytes());
            data.extend_from_slice(&[b'x'; 512]);
            let result = parse(0, header.as_bytes(), &data, Some(&mut cache)).unwrap();
            assert_eq!(result.parts.len(), index + 1);
            assert_eq!(cache.0.is_some(), index < 64);
            data.extend_from_slice(b"\r\n");
        }
        data.extend_from_slice(format!("--{token}--\r\n").as_bytes());
        let result = parse(0, header.as_bytes(), &data, Some(&mut cache)).unwrap();
        assert_eq!(result.parts.len(), 65);
        assert!(result.parts.iter().all(|p| p.closed && p.data == [b'x'; 512]));
    }

    #[test]
    fn cached_offsets_belong_to_one_request_and_valid_prefix() {
        let header = b"multipart/form-data; boundary=abc";
        let data = b"--abc\r\nContent-Disposition: form-data; filename=x\r\n\r\ncontent";
        let mut cache = Cache::default();
        parse(4, header, data, Some(&mut cache)).unwrap();
        assert!(cache.0.is_some());
        cache.retire(3);
        assert!(cache.0.is_some());
        let shorter = &data[..30];
        assert_eq!(parse(4, header, shorter, Some(&mut cache)), parse(4, header, shorter, None));
        parse(4, header, data, Some(&mut cache)).unwrap();
        let other = vec![b'a'; data.len() + 2];
        assert_eq!(parse(5, header, &other, Some(&mut cache)), parse(5, header, &other, None));
        parse(5, header, data, Some(&mut cache)).unwrap();
        cache.retire(5);
        assert!(cache.0.is_none());
    }

    #[test]
    fn separate_parts_and_trailing_prefix() {
        let data = b"--abc\r\nContent-Disposition: form-data; filename=x\r\n\r\none\r\n--abc\r\nContent-Disposition: form-data; filename*=utf-8''a%20b\r\n\r\ntwo";
        let Report { parts, warnings, consumed } = parse(0, b"multipart/form-data; boundary=abc", data, None).unwrap();
        assert_eq!(warnings, 0);
        assert_eq!(consumed, data.len());
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0].name, b"x");
        assert_eq!(parts[0].data, b"one");
        assert!(parts[0].closed);
        assert_eq!(parts[1].name, b"a b");
        assert_eq!(parts[1].data, b"two");
        assert!(!parts[1].closed);
    }
}
