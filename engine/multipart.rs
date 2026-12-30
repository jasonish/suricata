//! Walk the retained, contiguous request prefix with the same parser as HTP.
//! A part borrows the transaction bytes only for inspection and logging.
use crate::mime::{mime_process, mime_state_init, MimeParserResult::*};
use suricata_htp::native::View;

pub struct Part<'a> {
    pub name: Vec<u8>,
    pub data: &'a [u8],
    pub closed: bool,
}

pub struct Report<'a> {
    pub parts: Vec<Part<'a>>,
    pub warnings: u32,
    pub consumed: usize,
}

pub fn parts(tx: View<'_>, limit: usize) -> Option<Vec<Part<'_>>> {
    report(tx, limit).map(|r| r.parts)
}

pub fn report(tx: View<'_>, limit: usize) -> Option<Report<'_>> {
    let limit = tx.selected_depth(false).unwrap_or(limit);
    let header = tx.request_header(b"content-type")?;
    if !header.get(..10)?.eq_ignore_ascii_case(b"multipart/") { return None }
    let data = if tx.has_gap(false) { tx.body(false) }
        else { tx.file_data(false).unwrap_or_else(|| tx.body(false)) };
    let mut report = parse(header, &data[..limit.min(data.len())])?;
    // The final body callback may reach the capture limit inside a
    // part. HTP closes that file normally if the message finishes on
    // this callback. A later callback would have truncated it.
    if data.len() > limit && tx.file_complete(false) && !tx.past_body_limit(false, limit) &&
            !tx.has_gap(false) {
        if let Some(part) = report.parts.last_mut() { part.closed = true; }
    }
    Some(report)
}

fn parse<'a>(header: &[u8], data: &'a [u8]) -> Option<Report<'a>> {
    let mut state = mime_state_init(header)?;
    let mut files = Vec::new();
    let mut warnings = 0;
    let mut open = None;
    let mut offset = 0;
    while offset < data.len() {
        let (result, used, flags) = mime_process(&mut state, &data[offset..]);
        warnings |= flags;
        offset += used as usize;
        match result {
            MimeFileOpen => open = Some((state.filename.clone(), offset)),
            MimeFileClose => {
                if let Some((name, start)) = open.take() {
                    let bytes = &data[start..offset];
                    let data = bytes.strip_suffix(b"\r\n").unwrap_or(bytes);
                    files.push(Part { name, data, closed: true });
                }
            }
            MimeFileChunk => (),
            MimeNeedsMore => break,
        }
        // Closing an empty part changes state without consuming its boundary.
        if used == 0 && !matches!(result, MimeFileClose) { break }
    }
    if let Some((name, start)) = open {
        files.push(Part { name, data: &data[start..offset], closed: false });
    }
    Some(Report { parts: files, warnings, consumed: offset })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn separate_parts_and_trailing_prefix() {
        let data = b"--abc\r\nContent-Disposition: form-data; filename=x\r\n\r\none\r\n--abc\r\nContent-Disposition: form-data; filename*=utf-8''a%20b\r\n\r\ntwo";
        let Report { parts, warnings, consumed } = parse(b"multipart/form-data; boundary=abc", data).unwrap();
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
