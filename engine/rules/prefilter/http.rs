//! Share literal searches across HTTP transaction rules. Only inspect
//! buffers whose bytes are also used by the full matcher at this point.
use super::{field_literal, Buffer, Content, Fields, Rule, Selection};
use crate::http::Buffer as Field;
use crate::rules::FileHashes;
use std::sync::Arc;

#[derive(Clone, Copy, PartialEq)]
enum Pass { Http1, Body, Http2 }

pub(crate) struct HttpBody<'a> {
    pub id: usize,
    pub history: &'a mut BodyHistory,
    pub digests: &'a crate::http::Digests,
    pub view: crate::http::Inspection<'a>,
}

#[derive(Default)]
pub(crate) struct BodyHistory(Option<Box<Previous>>);

// Only one overlapping body per connection. The token identifies the
// exact rule ranks, including the tenant, across live rule replacement.
struct Previous {
    generation: Arc<()>,
    id: usize,
    reverse: bool,
    first: usize,
    start: usize,
    end: usize,
    hits: Vec<(usize, u64)>,
}

pub(super) struct Index {
    generation: Arc<()>,
    overlap: Option<usize>,
    after_headers: Vec<u64>,
    always: [Vec<u64>; 2],
    endpoints: super::endpoints::Table,
    fields: Fields<Field>,
    body_always: Vec<u64>,
    bodies: Fields<Field>,
    uploads: Vec<usize>,
    request_bodies: Vec<usize>,
    magic: Vec<usize>,
    hashes: FileHashes,
    frames: bool,
    payload: bool,
    raw_window: bool,
    raw_headers: bool,
    start_hook: bool,
}

fn literal(rule: &Rule) -> Option<(Field, &Content)> {
    if rule.header.dns.is_some() { return None }
    field_literal(rule, |buffer| match buffer {
        // A single lookup cannot see the same bytes as the complete
        // file, frame or repeated header instance matcher.
        Buffer::Http(Field::Stream | Field::Message(_) | Field::Frame(_) |
            Field::Upload | Field::RequestBody | Field::ResponseBody | Field::Filename |
            Field::Extension | Field::RequestHeader | Field::ResponseHeader) => None,
        Buffer::Http(field) => Some(*field),
        _ => None,
    })
}

// The HTTP/1 body window is a necessary input only if no earlier
// hook, file event or frame can independently make the rule ready.
fn body_literal(rule: &Rule) -> Option<(Field, &Content)> {
    if rule.http_phase(None) < 4 || rule.http_hook().is_some() || rule.filestore ||
            rule.magic_file.is_some() || rule.store_scope.is_some() ||
            rule.part_name_test() || rule.http_frame() { return None }
    field_literal(rule, |buffer| match buffer {
        Buffer::Http(field @ (Field::Upload | Field::RequestBody | Field::ResponseBody)) =>
            Some(*field),
        _ => None,
    })
}

impl Index {
    pub(super) fn build(rules: &[Rule]) -> Self {
        let mut always = [(); 2].map(|_| vec![0u64; rules.len().div_ceil(64)]);
        let mut after_headers = always[0].clone();
        for (rank, rule) in rules.iter().enumerate() {
            let h = &rule.header;
            let dns = h.dns == Some(crate::dns::Kind::Dns);
            // Raw application payload rules are dispatched by the packet
            // and stream paths. http_candidate rejects them unconditionally.
            if rule.app_payload || (!h.http && !dns) { continue }
            let bit = 1u64 << (rank % 64);
            if h.http && h.http_version != Some(2) && rule.inspection_width(false).is_none() {
                always[0][rank / 64] |= bit;
                if h.paired || rule.transaction_payload() || rule.http_ready() >= 4 {
                    after_headers[rank / 64] |= bit;
                }
            }
            if dns || (h.http && h.http_version != Some(1)) { always[1][rank / 64] |= bit; }
        }
        // A common status or header can select hundreds of signatures.
        // For mixed rules require both literals before evaluating either.
        let mut body_always = always[0].clone();
        let bodies = Fields::build(rules, std::slice::from_mut(&mut body_always), body_literal);
        // Text transformations can change bytes throughout the buffer
        // as the window moves. Only reuse searches on unmodified bytes.
        let overlap = bodies.0.iter().all(|(v, _)| v.transform.is_none()).then(||
            bodies.0.iter().flat_map(|(_, group)| group).map(|m| m.ac.max_pattern_len())
                .max().unwrap_or(1) - 1);
        let fields = Fields::build(rules, &mut always, literal);
        let http = || rules.iter().filter(|r| r.header.http);
        Self {
            generation: Arc::new(()), overlap,
            always, fields, body_always, bodies, after_headers,
            // Paired rules use request-oriented endpoints even during
            // response inspection. DNS can also be reached via DoH2.
            endpoints: super::endpoints::Table::build(rules, |r|
                r.header.http && !r.header.paired && r.header.dns.is_none()),
            request_bodies: rules.iter().enumerate().filter_map(|(rank, rule)|
                rule.http_buffer(Field::RequestBody).then_some(rank)).collect(),
            uploads: rules.iter().enumerate().filter_map(|(rank, rule)|
                rule.h2_request_buffer().map(|_| rank)).collect(),
            magic: rules.iter().enumerate().filter_map(|(i, r)|
                (r.header.http && r.magic_file.is_some()).then_some(i)).collect(),
            hashes: FileHashes::for_rules(http()),
            frames: rules.iter().any(Rule::http_frame),
            payload: http().any(Rule::http_payload),
            raw_window: http().any(Rule::http_raw_window),
            raw_headers: http().any(Rule::http_raw_headers),
            start_hook: http().any(|r| r.http_hook() == Some(1)),
        }
    }

    fn search_body(&self, body: HttpBody<'_>, tx: suricata_htp::native::View<'_>,
                   reverse: bool, limits: [usize; 2], mask: &mut [u64]) -> bool {
        let HttpBody { id, history, digests, mut view } = body;
        let start = view.body_start;
        let depth = crate::http::body_depth(tx, reverse, limits[usize::from(reverse)]);
        let end = tx.inspection_body(reverse, depth).len();
        let width = end.saturating_sub(start);
        // HTP appends decoded bytes to a contiguous prefix. A selected
        // file may truncate it. Parts, ranges and SWF have other cursors.
        let reusable = self.overlap.filter(|&n| width >= 4096 && width > n &&
            view.parts.is_none() && view.whole.is_none() && view.swf.is_none() &&
            !tx.selected_file(reverse));
        let mut first = start;
        if let (Some(overlap), Some(old)) = (reusable, &history.0) {
            if id == old.id && reverse == old.reverse && Arc::ptr_eq(&self.generation, &old.generation) &&
                    start >= old.start && end >= old.end && start < old.end && start - old.first < width {
                // Hits before the new start can only add candidates. The
                // full matcher still uses the exact current interval. Drop
                // these extra hits after advancing a window's width.
                for &(i, bits) in &old.hits { mask[i] |= bits; }
                first = old.first;
                view.body_start = start.max(old.end.saturating_sub(overlap));
            }
        }
        if !self.bodies.search(mask, |field, search|
                view.search_body(field, tx, reverse, limits, digests, search)) {
            history.0 = None;
            return false
        }
        if reusable.is_some() {
            let last = history.0.get_or_insert_with(|| Box::new(Previous {
                generation: self.generation.clone(), id, reverse, first, start, end, hits: Vec::new(),
            }));
            last.generation.clone_from(&self.generation);
            last.id = id;
            last.reverse = reverse;
            last.first = first;
            last.start = start;
            last.end = end;
            last.hits.clear();
            // Store only literal hits, before intersection with the header
            // mask. Bound retained memory independently of rule count.
            for (i, (&word, &always)) in mask.iter().zip(&self.body_always).enumerate() {
                let bits = word & !always;
                if bits == 0 { continue }
                if last.hits.len() == 64 {
                    history.0 = None;
                    break
                }
                last.hits.push((i, bits));
            }
        }
        true
    }

    // A pattern hit can add a rule for the other HTTP version. The full
    // matcher always checks the version. On an overloaded literal search,
    // drop the mask entirely so the scalar path checks every signature.
    #[allow(clippy::too_many_arguments)]
    fn search<'s>(&'s self, pass: Pass, rules: &[Rule], flow: &crate::flow::Flow,
                  reverse: bool, scratch: &'s mut Vec<u64>,
                  visit: impl FnMut(Field, &mut dyn FnMut(&[u8]) -> bool) -> bool,
                  search_body: impl FnOnce(&mut [u64]) -> bool)
            -> Option<&'s [u64]> {
        let always = &self.always[usize::from(pass == Pass::Http2)];
        if pass != Pass::Body && self.fields.is_empty() && self.endpoints.is_empty() &&
                (pass == Pass::Http2 || self.bodies.is_empty()) { return Some(always) }
        scratch.clear();
        scratch.extend_from_slice(always);
        if !self.fields.search(scratch, visit) { return None }
        if pass == Pass::Body {
            for (word, mask) in scratch.iter_mut().zip(&self.after_headers) { *word &= *mask; }
        }
        if pass != Pass::Http2 && !self.bodies.is_empty() {
            scratch.extend_from_slice(&self.body_always);
            let (headers, body) = scratch.split_at_mut(always.len());
            if !search_body(body) { return None }
            for (word, other) in headers.iter_mut().zip(body) { *word &= *other; }
            scratch.truncate(always.len());
        }
        if reverse {
            self.endpoints.filter(rules, flow.dst, flow.src, [flow.ports[1], flow.ports[0]], scratch);
        } else {
            self.endpoints.filter(rules, flow.src, flow.dst, flow.ports, scratch);
        }
        Some(scratch)
    }
}

impl<'a> Selection<'a> {
    fn http_index(self) -> Option<&'a Index> {
        self.lookup.map(|i| &i.scopes.http)
    }

    pub(crate) fn http<'s>(self, tx: suricata_htp::native::View<'_>, reverse: bool,
                           flow: &crate::flow::Flow, after_headers: bool, body: Option<HttpBody<'_>>,
                           scratch: &'s mut Vec<u64>)
            -> impl Iterator<Item = (usize, &'a Rule)> + 's where 'a: 's {
        let pass = if after_headers { Pass::Body } else { Pass::Http1 };
        let mask = self.http_index().and_then(|index| index.search(pass, self.rules, flow, reverse,
            scratch, |field, search| field.get(tx, reverse, flow.http_limits).is_none_or(|bytes| search(&bytes)),
            |mask| body.is_none_or(|window| index.search_body(window, tx, reverse, flow.http_limits, mask))));
        self.matching(mask)
    }

    // File and URI predicates can alert on a multipart request without
    // consuming the http.request_body inspection buffer.
    pub(crate) fn http_request_body(self, port: u16) -> bool {
        self.ranked(self.http_index().map(|i| i.request_bodies.as_slice())).any(|(_, r)|
            r.header.http && r.header.http_version != Some(2) && r.tcp_group(port, false) &&
            r.http_buffer(Field::RequestBody))
    }

    // A request body is consumed once. A literal on the body itself
    // runs the search even on a miss. A different fast pattern must
    // first select the rule before scalar body inspection can run.
    pub(crate) fn request_inspected(self, tx: suricata_htp::native::View<'_>,
            flow: &crate::flow::Flow, body: bool) -> bool {
        let index = if body { self.http_index().map(|i| i.request_bodies.as_slice()) } else { None };
        self.ranked(index).any(|(_, rule)| {
            if !rule.header.http || rule.header.http_version == Some(2) || !rule.tcp_group(flow.ports[1], false) ||
                    (body && !rule.http_buffer(Field::RequestBody)) || (!body && !rule.header.paired) ||
                    rule.response_pattern() { return false }
            let Some(content) = super::pattern(rule) else { return body };
            let Buffer::Http(field) = content.buffer else { return false };
            if field == Field::RequestBody { return body }
            if !body && content.file_buffer().is_some() { return false }
            field.get(tx, false, flow.http_limits).is_some_and(|data| content.matches(&data))
        })
    }

    // HTTP/2 exposes the same request bytes through http.request_body
    // and file.data. The two lists cache separate buffers but share
    // the file cursor. A pattern prefilter consumes the bytes before
    // a scalar inspection. When both prefilter, HTTP runs first.
    fn h2_request_list(self, flow: &crate::flow::Flow) -> Option<Field> {
        let ranks = self.http_index().map(|i| i.uploads.as_slice());
        if ranks.is_some_and(|r| r.len() < 2) { return None }
        self.ranked(ranks).filter_map(|(rank, rule)| {
            let field = rule.h2_request_buffer()?;
            if !rule.header.flow_matches(flow, false) { return None }
            let order = if super::pattern(rule).is_some_and(|c| c.buffer == Buffer::Http(field)) {
                usize::from(field == Field::Upload)
            } else { 2 };
            Some(((order, rank), field))
        }).min_by_key(|&(key, _)| key).map(|(_, field)| field)
    }

    pub(crate) fn http2<'s>(self, tx: &crate::http2::Transaction, dir: usize,
                            flow: &crate::flow::Flow, scratch: &'s mut Vec<u64>)
            -> impl Iterator<Item = (usize, &'a Rule)> + 's where 'a: 's {
        let mask = self.http_index().and_then(|index| index.search(Pass::Http2, self.rules, flow, dir == 1, scratch, |field, search| {
            // Side::matches stops on true. Search every instance and
            // collect all hits unless the search needs a scalar retry.
            !tx.sides[dir].matches(field, dir, tx.stream, |bytes| !search(bytes))
        }, |_| true));
        let request = if tx.sides[0].length > 0 { self.h2_request_list(flow) } else { None };
        self.matching(mask).filter(move |(_, rule)|
            dir == 1 && !rule.header.paired || request.is_none_or(|list| rule.h2_request_buffer().is_none_or(|field| field == list)))
    }

    pub(crate) fn http_magic(self, flow: &mut crate::flow::Flow, version: u8) {
        flow.file_magic = [None, None];
        flow.file_magic_prefilter = [false; 2];
        for (_, rule) in self.ranked(self.http_index().map(|i| i.magic.as_slice())) {
            if !rule.header.http || rule.header.http_version.is_some_and(|v| v != version) { continue }
            for dir in 0..2 {
                if flow.file_magic_prefilter[dir] { continue }
                if let Some(db) = rule.file_magic_group(flow.ports[1], dir != 0) {
                    flow.file_magic[dir] = Some(db);
                    flow.file_magic_prefilter[dir] = rule.magic_prefilter();
                }
            }
            if flow.file_magic_prefilter == [true; 2] { break }
        }
    }

    pub(crate) fn http_hashes(self) -> FileHashes {
        self.http_index().map_or_else(|| FileHashes::for_rules(self.rules.iter().filter(|r| r.header.http)),
                                     |i| i.hashes)
    }

    pub(crate) fn http_frames(self) -> bool {
        self.http_index().map_or_else(|| self.rules.iter().any(Rule::http_frame), |i| i.frames)
    }

    pub(crate) fn http_raw_window(self) -> bool {
        self.http_index().map_or_else(|| self.rules.iter().any(Rule::http_raw_window), |i| i.raw_window)
    }

    pub(crate) fn http_payload(self) -> bool {
        self.http_index().map_or_else(|| self.rules.iter().any(Rule::http_payload), |i| i.payload)
    }

    pub(crate) fn http_raw_headers(self) -> bool {
        self.http_index().map_or_else(|| self.rules.iter().any(Rule::http_raw_headers), |i| i.raw_headers)
    }

    pub(crate) fn http_start_hook(self) -> bool {
        self.http_index().map_or_else(|| self.rules.iter().any(|r| r.http_hook() == Some(1)), |i| i.start_hook)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::{Digests, Inspection};
    use crate::http2::wire::{HTTP2FrameHeaderBlock::Value, HTTP2HeaderValue::Dynamic, HTTP2NameValue};
    use crate::legacy::tcp_flow;
    use crate::rules::Compiled;
    use suricata_htp::native::Session;

    fn window<'a>(view: Inspection<'a>, digests: &'a Digests, history: &'a mut BodyHistory) -> HttpBody<'a> {
        HttpBody { id: 0, history, digests, view }
    }

    fn signatures(first: &str) -> Vec<Rule> {
        let mut entries = (0..72).map(|i| format!(r#"http.uri; content:"/{first}{i:02}";"#))
            .collect::<Vec<_>>();
        for body in [
            r#"http.uri; content:"/TEST00"; nocase;"#,
            r#"http.uri; content:"/test00"; fast_pattern:1,4;"#,
            r#"http.uri; content:!"absent";"#,
            r#"http.uri; to_lowercase; content:"/test00";"#,
            r#"http.uri; pcre:"/test[0-9]/";"#,
            r#"http.uri; content:"test"; content:"00"; distance:0; within:2;"#,
            r#"http.method; content:"GET"; http.uri; content:"/test00";"#,
            r#"http.user_agent; content:"example";"#,
            r#"http.response_body; content:"abc";"#,
        ] { entries.push(body.to_owned()); }
        entries.into_iter().enumerate().map(|(i, body)| {
            Rule::parse(&format!("alert http any any -> any any ({body} sid:{};)", i + 1)).unwrap()
        }).collect()
    }

    #[test]
    fn overlapping_windows_preserve_splits_and_reset_on_reload_or_a_new_transaction() {
        let rules = |word: &str| (0..80).map(|n| {
            Rule::parse(&format!(r#"alert http any any -> any any (http.response_body; content:"{word}{n:02}"; nocase; sid:{};)"#, n + 1)).unwrap()
        }).collect();
        let initial = Compiled::new(rules("item"));
        let updated = initial.reload(rules("data"));
        let mut flow = tcp_flow(80);
        flow.http_limits = [65536; 2];
        let mut parser = Session::new("192.0.2.1:12345".parse().unwrap(), "192.0.2.2:80".parse().unwrap());
        let mut history = BodyHistory::default();
        let mut scratch = Vec::new();
        let mut check = |parser: &Session, id, compiled: &Compiled, start, wanted: &[usize]| {
            let tx = parser.get(id).unwrap();
            let digests = Digests::default();
            let view = Inspection { body_start: start, parts: None, file_data: None, raw_matched: false,
                extra: Default::default(), swf: None, whole: None };
            let selection = compiled.select(None);
            let scalar = selection.rules.iter().enumerate()
                .filter(|(_, r)| r.matches_http(&flow, tx, true, None, &digests, view))
                .map(|(i, _)| i).collect::<Vec<_>>();
            assert_eq!(scalar, wanted);
            let body = HttpBody { id, history: &mut history, digests: &digests, view };
            let matches = selection.http(tx, true, &flow, true, Some(body), &mut scratch)
                .filter(|(_, r)| r.matches_http(&flow, tx, true, None, &digests, view))
                .map(|(i, _)| i).collect::<Vec<_>>();
            assert_eq!(matches, scalar);
            let previous = history.0.as_ref().unwrap();
            assert_eq!((previous.id, previous.start), (id, start));
        };
        let feed = |parser: &mut Session, data: &[u8]| {
            parser.feed(false, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
            parser.feed(true, b"HTTP/1.1 200 OK\r\nContent-Length: 12288\r\n\r\n");
            parser.feed(true, data);
        };
        let mut first = vec![b' '; 8192];
        first[..6].copy_from_slice(b"item01");
        first[512..518].copy_from_slice(b"DATA42");
        first[8187..].copy_from_slice(b"ItEm7");
        feed(&mut parser, &first);
        check(&parser, 0, &initial, 0, &[1]);
        parser.feed(true, b"9");
        check(&parser, 0, &initial, 0, &[1, 79]);
        check(&parser, 0, &initial, 256, &[79]);
        check(&parser, 0, &updated, 256, &[42]);
        check(&parser, 0, &initial, 0, &[1, 79]);
        parser.feed(true, &[b' '; 4095]);
        check(&parser, 0, &initial, 8192, &[]);
        check(&parser, 0, &initial, 0, &[1, 79]);
        let mut second = vec![b' '; 12288];
        second[..6].copy_from_slice(b"item60");
        feed(&mut parser, &second);
        check(&parser, 1, &initial, 0, &[60]);
    }

    #[test]
    fn mixed_rules_need_both_the_response_status_and_body() {
        let rules = (0..80).map(|n| {
            let status = if n % 2 == 0 { 200 } else { 404 };
            Rule::parse(&format!(r#"alert http any any -> any any (http.stat_code; content:"{status}"; file.data; content:"item{n:02}"; sid:{};)"#, n + 1)).unwrap()
        }).collect();
        let compiled = Compiled::new(rules);
        let selected = compiled.select(None);
        let mut flow = tcp_flow(80);
        flow.http_limits = [100; 2];
        let mut parser = Session::new("192.0.2.1:12345".parse().unwrap(), "192.0.2.2:80".parse().unwrap());
        parser.feed(false, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
        parser.feed(true, b"HTTP/1.1 200 OK\r\nContent-Length: 18\r\n\r\nitem00item65item66");
        let tx = parser.get(0).unwrap();
        let digests = Digests::default();
        let mut scratch = Vec::new();
        for (body_start, wanted) in [(0, vec![0, 66]), (6, vec![66]), (18, vec![])] {
            let view = Inspection { body_start, parts: None, file_data: None, raw_matched: false,
                extra: Default::default(), swf: None, whole: None };
            let matches = selected.rules.iter().enumerate()
                .filter(|(_, r)| r.matches_http(&flow, tx, true, None, &digests, view))
                .map(|(rank, _)| rank).collect::<Vec<_>>();
            assert_eq!(matches, wanted);
            let candidates = selected.http(tx, true, &flow, true, Some(window(view, &digests, &mut BodyHistory::default())), &mut scratch)
                .map(|(rank, _)| rank).collect::<Vec<_>>();
            assert_eq!(candidates, wanted);
        }
    }

    #[test]
    fn file_data_searches_ordinary_uploads_without_a_direction() {
        let rules = ["file.data", "http.response_body", "flow:to_client; file.data",
                     "flow:to_server; file.data", "http.request_body"];
        let compiled = Compiled::new(rules.into_iter().enumerate().map(|(i, field)|
            Rule::parse(&format!(r#"alert http any any -> any any ({field}; content:"sample"; sid:{};)"#, i + 1)).unwrap()
        ).collect());
        let mut flow = tcp_flow(80);
        flow.http_limits = [6, 6];
        let mut parser = Session::new("192.0.2.1:12345".parse().unwrap(), "192.0.2.2:80".parse().unwrap());
        parser.feed(false, b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 6\r\n\r\nsample");
        parser.feed(true, b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsample");
        let tx = parser.get(0).unwrap();
        let view = Inspection { body_start: 0, parts: None, file_data: None, raw_matched: false,
            extra: Default::default(), swf: None, whole: None };
        let digests = Digests::default();
        for (reverse, want) in [(false, vec![0, 3, 4]), (true, vec![0, 1, 2])] {
            let mut scratch = Vec::new();
            let candidates = compiled.select(None).http(tx, reverse, &flow, true,
                Some(window(view, &digests, &mut BodyHistory::default())), &mut scratch)
                .filter(|(_, rule)| rule.matches_http(&flow, tx, reverse, None, &digests, view))
                .map(|(i, _)| i).collect::<Vec<_>>();
            assert_eq!(candidates, want);
        }
    }

    #[test]
    fn body_windows_part_data_and_completed_ranges_share_the_scalar_inputs() {
        let mut rules = Vec::new();
        for field in ["http.request_body", "http.response_body", "flow:to_server; file.data"] {
            for n in 0..10 {
                rules.push(Rule::parse(&format!(
                    r#"alert http any any -> any any ({field}; content:"item{n}"; sid:{};)"#,
                    rules.len() + 1)).unwrap());
            }
        }
        let compiled = Compiled::new(rules);
        let selected = compiled.select(None);
        let mut flow = tcp_flow(80);
        flow.http_limits = [10, 10];
        let mut parser = Session::new("192.0.2.1:12345".parse().unwrap(), "192.0.2.2:80".parse().unwrap());
        parser.feed(false, b"POST / HTTP/1.1
Host: a
Content-Length: 10

item0item1");
        parser.feed(true, b"HTTP/1.1 200 OK
Content-Length: 15

item2item3item4");
        let tx = parser.get(0).unwrap();
        let parts = [b"item5", b"item6"].map(|data| crate::multipart::Part {
            name: Vec::new(), data, closed: true,
        });
        let ranges = crate::ranges::Shared::default();
        let put = |range: &[u8], bytes: &[u8]| {
            let source = crate::ranges::Source::Http1 { length: bytes.len() as u64, capacity: 0 };
            ranges.inspect(source, &flow, Some(b"a"), Some(b"/"), range, bytes)
        };
        assert!(put(b"bytes 0-4/10", b"item7").is_none());
        let whole = put(b"bytes 5-9/10", b"item8").unwrap();
        let mut scratch = Vec::new();
        for (reverse, start, wanted) in [(false, 0, vec![0, 1, 25, 26]),
                (false, 5, vec![1, 25, 26]), (true, 5, vec![13, 17, 18])] {
            let view = Inspection { body_start: start, parts: (!reverse).then_some(&parts),
                file_data: None, raw_matched: false, extra: Default::default(), swf: None, whole: reverse.then_some(&whole) };
            let digests = Digests::default();
            let matches = |s: Selection<'_>, v: &mut Vec<u64>| s.http(tx, reverse, &flow, false, Some(window(view, &digests, &mut BodyHistory::default())), v)
                .filter(|(_, rule)| rule.matches_http(&flow, tx, reverse, None, &digests, view))
                .map(|(i, _)| i).collect::<Vec<_>>();
            assert_eq!(matches(Selection::from(selected.rules), &mut scratch), wanted);
            assert_eq!(matches(selected, &mut scratch), wanted);
            // The response field also covers direction-neutral file.data
            // rules. Its two possible part hits are rejected by the matcher.
            let candidates = selected.http(tx, reverse, &flow, true, Some(window(view, &digests, &mut BodyHistory::default())), &mut scratch)
                .map(|(i, _)| i).collect::<Vec<_>>();
            let mut expected = wanted;
            if !reverse { expected.extend([15, 16]); }
            expected.sort_unstable();
            assert_eq!(candidates, expected);
            assert_eq!(selected.http(tx, reverse, &flow, true, None, &mut scratch).count(), 0);
        }
    }

    #[test]
    fn scalar_and_indexed_transaction_matches_preserve_ranks() {
        let compiled = Compiled::new(signatures("test"));
        let updated = compiled.reload(signatures("other"));
        let mut parser = Session::new("192.0.2.1:12345".parse().unwrap(), "192.0.2.2:80".parse().unwrap());
        parser.feed(false, b"GET /test00/test69 HTTP/1.1\r\nHost: a\r\nUser-Agent: example\r\n\r\n");
        parser.feed(true, b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc");
        let h1 = parser.get(0).unwrap();
        let mut h2 = crate::http2::Transaction::default();
        h2.stream = 1;
        h2.sides[0].progress = 3;
        for (name, value) in [(":method", "GET"), (":path", "/test00"), (":path", "/test69"),
                              ("user-agent", "example")] {
            h2.sides[0].headers.push(Value(HTTP2NameValue {
                name: Dynamic(name.as_bytes().to_vec()), value: Dynamic(value.as_bytes().to_vec()),
            }));
        }
        let flow = tcp_flow(80);
        let mut scratch = Vec::new();
        for generation in [compiled, updated] {
            let fast = generation.select(None);
            let full = Selection::from(fast.rules);
            // A body-only update must not restart URI, line or header
            // inspection. Returning to the full pass restores those ranks.
            let digests = Digests::default();
            let view = Inspection { whole: None, swf: None, body_start: 0,
                extra: Default::default(), parts: None, file_data: None, raw_matched: false };
            let ranks = fast.http(h1, true, &flow, true, Some(window(view, &digests, &mut BodyHistory::default())), &mut scratch)
                .map(|(rank, _)| rank).collect::<Vec<_>>();
            assert_eq!(ranks, [fast.rules.len() - 1]);
            for dir in 0..2 {
                let mut check = |selection: Selection<'_>| {
                    let mut hits = Vec::new();
                    let view = Inspection { whole: None, swf: None, body_start: 0,
                        extra: Default::default(), parts: None, file_data: None, raw_matched: false };
                    let digests = Digests::default();
                    for (rank, rule) in selection.http(h1, dir == 1, &flow, false, Some(window(view, &digests, &mut BodyHistory::default())), &mut scratch) {
                        if rule.matches_http(&flow, h1, dir == 1, None, &digests, view) {
                            hits.push((1, rank));
                        }
                    }
                    for (rank, rule) in selection.http2(&h2, dir, &flow, &mut scratch) {
                        if rule.matches_h2(&flow, &h2, dir, false) { hits.push((2, rank)); }
                    }
                    hits
                };
                let hits = check(full);
                assert_eq!(hits, check(fast));
                if dir == 0 {
                    assert!(hits.contains(&(1, 72)));
                    assert!(hits.contains(&(2, 72)));
                    assert_eq!(hits.contains(&(2, 69)), hits.contains(&(1, 69)));
                }
                assert!(fast.http2(&h2, dir, &flow, &mut scratch).count() < 16);
            }
        }
    }
}
