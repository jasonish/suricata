//! A repeated file selector creates another inspection list. Tests within
//! one list share a part, while successive lists can use different parts.
use super::{prefilter, spm, Buffer, Content, Condition, Rule};
use crate::http::Buffer::{Filename, ResponseBody, Upload};
use crate::multipart::Part;

pub(crate) enum FileSide<'a> {
    Request(&'a mut UploadProgress),
    Response,
}

#[derive(Clone, Copy, Default, PartialEq)]
pub(crate) struct UploadProgress {
    names: usize,
    data: usize,
}

impl UploadProgress {
    pub(super) fn checked(&self, c: &Content) -> bool {
        self.names != 0 && matches!(c.buffer, Buffer::Http(Filename)) ||
            self.data != 0 && c.file_instance != 0
    }

    pub(super) fn advance(&mut self, rule: &Rule, names: &[Part<'_>], data: &[Part<'_>]) -> bool {
        advance(rule, names, true, &mut self.names) && advance(rule, data, false, &mut self.data)
    }
}

fn advance(rule: &Rule, files: &[Part<'_>], names: bool, done: &mut usize) -> bool {
    let selected = |c: &Content| c.side != Some(true) && if names {
        matches!(c.buffer, Buffer::Http(Filename))
    } else {
        c.file_instance != 0 && matches!(c.buffer, Buffer::Http(ResponseBody | Upload))
    };
    let lists = || rule.conditions.iter().filter_map(|condition| match condition {
        Condition::Content(c) if selected(c) => Some(c),
        _ => None,
    });
    if lists().nth(1).is_none() { return true }

    // Engines for the fast pattern's buffer are prepended in the
    // reference. A fresh candidate must first hit its literal. Name
    // matching can resume at the next list when a new file opens.
    let pattern = prefilter::pattern(rule).filter(|c| !c.negative && selected(c));
    if let Some(c) = pattern.filter(|_| *done == 0) {
        if !files.iter().any(|p| {
            let bytes = c.transforms.apply(if names { &p.name } else { p.data });
            let mut hits = spm::offsets(&bytes, c.fast_bytes(), c.nocase);
            hits.next().is_some()
        }) { return false }
    }
    let mut pending = lists();
    let mut matched = 0;
    while let Some(c) = if pattern.is_some() { pending.next_back() } else { pending.next() } {
        matched += 1;
        if matched <= *done { continue }
        if !files.iter().any(|p| c.matches(if names { &p.name } else { p.data })) {
            // file.data prefilters run on each newly available window.
            if pattern.is_some() && !names { *done = 0; }
            return false
        }
        *done = matched;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn upload(body: &str) -> Rule {
        Rule::parse(&format!("alert http any any -> any any (flow:to_server; {body} sid:1;)")).unwrap()
    }

    #[test]
    fn name_and_data_can_advance_on_separate_deliveries() {
        let files = [
            Part { name: b"first.txt".to_vec(), data: b"sample", closed: true },
            Part { name: b"second.txt".to_vec(), data: b"text", closed: true },
        ];
        for pair in ["file.name; bsize:9; file.name; bsize:10;",
                     "file.data; bsize:6; file.data; bsize:4;"] {
            let rule = upload(pair);
            let mut progress = UploadProgress::default();
            assert!(!progress.advance(&rule, &files[..1], &files[..1]));
            assert!(progress.advance(&rule, &files[1..], &files[1..]));
            let mut fresh = UploadProgress::default();
            assert!(!fresh.advance(&rule, &files[1..], &files[1..]));
            assert!(fresh.advance(&rule, &files, &files));
        }
    }

    #[test]
    fn fast_pattern_can_start_a_later_name_list() {
        let files = [
            Part { name: b"first.txt".to_vec(), data: b"", closed: true },
            Part { name: b"second.txt".to_vec(), data: b"", closed: true },
        ];
        let name = upload(r#"file.name; content:"second"; file.name; content:"first"; fast_pattern;"#);
        let mut progress = UploadProgress::default();
        assert!(!progress.advance(&name, &files[..1], &[]));
        assert!(progress.advance(&name, &files[1..], &[]));
        let mut fresh = UploadProgress::default();
        assert!(!fresh.advance(&name, &files[1..], &[]));
        assert!(!fresh.advance(&name, &files[..1], &[]));
    }
}
