//! Relative content checks share a cursor only within one inspection buffer.
#[cfg(test)]
mod payload;

use super::bytes::{Operation, Values};
use super::{Buffer, Condition, Content};
use anyhow::{ensure, Context, Result};

#[derive(Default)]
pub(super) struct Modifiers {
    pub distance: Option<isize>,
    pub within: Option<usize>,
    pub(super) variables: Vec<(String, usize)>,
    pub operation: Option<Operation>,
    pub extract_original: bool,
}

impl Modifiers {
    pub fn set(&mut self, name: &str, value: &str, names: &[String]) -> Result<()> {
        match name {
            "distance" if value.parse::<isize>().is_ok() => self.distance = Some(value.parse()?),
            "within" if value.parse::<usize>().is_ok() => self.within = Some(value.parse()?),
            _ => {
                ensure!(!self.variables.iter().any(|(n, _)| n == name), "duplicate variable bound");
                let slot = names.iter().position(|s| s == value).context("unknown byte_extract variable")?;
                self.variables.push((name.into(), slot));
            }
        }
        Ok(())
    }
}

pub(super) fn pcre_anchor(conditions: &[Condition], field: Buffer, instance: usize) -> bool {
    conditions.iter().any(|condition| {
        let Condition::Content(prev) = condition else { return false };
        field == prev.buffer && prev.record_instance == instance && !prev.size_only() &&
            std::iter::once(prev).chain(&prev.following).any(|c|
            c.modifiers.as_ref().and_then(|m| m.operation.as_ref()).is_none_or(Operation::advances))
    })
}

pub(super) fn compile(conditions: &mut Vec<Condition>) -> Result<()> {
    // Start a byte chain at the first content on the same buffer, even if
    // absolute constraints precede the first cursor-dependent operation.
    let mut byte_buffer = conditions.iter().find_map(|condition| match condition {
        Condition::Content(c) if byte_operations(c) => Some((c.buffer, c.side)),
        _ => None,
    });
    let mut items = std::mem::take(conditions).into_iter();
    while let Some(item) = items.next() {
        let Condition::Content(mut content) = item else { conditions.push(item); continue };
        if content.size_only() {
            conditions.push(Condition::Content(content));
            continue
        }
        if let Some(settings) = content.transforms.decode {
            // Enter a decoded buffer once. Keep all its tests together so a
            // relative decode uses the cursor of the preceding raw match.
            let prior = conditions.iter_mut().rev().find_map(|c| match c {
                Condition::Content(c) if c.side == content.side && c.file_instance == content.file_instance &&
                    c.record_instance == content.record_instance && c.buffer == content.buffer && !c.size_only() => Some(c),
                _ => None,
            });
            let continuing = prior.as_ref().is_some_and(|p| p.transforms == content.transforms ||
                p.following.iter().any(|c| c.transforms == content.transforms));
            if continuing || (settings.relative && prior.is_some()) {
                let prior = prior.context("relative Base64 decode requires preceding content")?;
                ensure!(prior.following.len() < 64, "too many relative conditions");
                if continuing { content.transforms.decode = None; }
                prior.following.push(content);
                continue;
            }
            conditions.push(Condition::Content(content));
            continue;
        }
        let m = content.modifiers.as_deref();
        let operation = m.is_some_and(|m| m.operation.is_some());
        let variable = m.is_some_and(|m| !m.variables.is_empty());
        if operation || variable {
            let (buf, side) = *byte_buffer.get_or_insert((content.buffer, content.side));
            let header = |buffer| matches!(buffer, Buffer::Header(_) | Buffer::IpHeader(_));
            // A transaction shares byte variables across its payload and
            // HTTP fields, but each buffer has its own match cursor.
            let http = |buffer| matches!(buffer, Buffer::Payload | Buffer::Http(_));
            ensure!((buf == content.buffer || (header(buf) && header(content.buffer)) ||
                    (http(buf) && http(content.buffer))) &&
                side == content.side, "byte variables cannot cross buffers");
            if !matches!(content.buffer, Buffer::Payload) &&
                    m.and_then(|m| m.operation.as_ref()).is_some_and(Operation::needs_anchor) {
                ensure!(conditions.iter().any(|c| matches!(c, Condition::Content(prev) if prev.buffer == content.buffer)),
                    "relative specified without previous pattern match");
            }
            byte_buffer = Some((content.buffer, content.side));
        }
        let relative = m.is_some_and(|m| m.within.is_some() || m.distance.is_some() ||
            m.variables.iter().any(|(k, _)| matches!(k.as_str(), "distance" | "within")));
        // A sticky selector establishes its own initial cursor. A raw
        // payload expression with /R still needs a prior payload match.
        if relative && content.pattern.is_some() && matches!(content.buffer, Buffer::Payload) {
            ensure!(pcre_anchor(conditions, content.buffer, content.record_instance), "relative pcre needs preceding match");
        }
        if relative {
            ensure!(content.offset == 0 && content.depth.is_none() && !content.start &&
                !m.unwrap().variables.iter().any(|(k, _)| matches!(k.as_str(), "offset" | "depth")),
                "incompatible absolute and relative bounds");
        }
        // Multiple tests of one DNS name or TLS certificate must all
        // succeed on a single instance of that buffer.
        let repeated = content.file_instance != 0 || content.record_instance != 0 ||
            matches!(content.buffer, Buffer::Dns(_) | Buffer::Tls(_));
        // An independent negative test leaves the previous cursor
        // intact for a relative test that follows it in the same list.
        let keep_cursor = content.negative && items.as_slice().iter().find_map(|item| {
            let Condition::Content(next) = item else { return None };
            if !next.same_list(&content) || next.size_only() { return None }
            let relative = next.modifiers.as_ref().is_some_and(|m|
                m.distance.is_some() || m.within.is_some() || m.operation.as_ref().is_some_and(Operation::relative));
            (relative || !next.negative).then_some(relative)
        }).unwrap_or(false);
        if repeated || relative || keep_cursor || (!content.transforms.has_xor() &&
                byte_buffer.is_some_and(|(b, side)| content.buffer == b && side == content.side)) {
            if let Some(prior) = conditions.iter_mut().rev().find_map(|c| match c {
                Condition::Content(c) if c.same_list(&content) && !c.size_only() => Some(c),
                _ => None,
            }) {
                ensure!(prior.following.len() < 64, "too many relative conditions");
                ensure!(!relative || !prior.following.last().unwrap_or(prior).only,
                    "relative content cannot follow fast_pattern:only");
                prior.following.push(content);
                continue;
            }
        }
        conditions.push(Condition::Content(content));
    }
    validate_sizes(conditions)?;
    bind_record_sizes(conditions);
    Ok(())
}

#[derive(Debug)]
pub(super) struct SizeError {
    pub module: &'static str,
    length: usize,
    limit: String,
}

impl std::fmt::Display for SizeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "signature can't match as required content length {} exceeds {}", self.length, self.limit)
    }
}

impl std::error::Error for SizeError {}

// Absolute limits inferred at compile time. Keep them separate from the
// cursor-relative tests used during backtracking. Only explicit limits and
// buffer-wide caps are shown as depth in the rule analysis.
#[derive(Default)]
pub(super) struct Bounds {
    pub offset: usize,
    pub depth: Option<usize>,
    pub show_depth: bool,
}

pub(super) fn payload_bounds(conditions: &[Condition]) -> Vec<Bounds> {
    use crate::uint::DetectUintMode::*;
    let cap = conditions.iter().filter_map(|condition| {
        let Condition::Size(size) = condition else { return None };
        let limit = match size.mode {
            DetectUintModeEqual | DetectUintModeLt => size.arg1,
            DetectUintModeRange => size.arg2,
            _ => return None,
        };
        usize::try_from(limit).ok()
    }).min();
    let heads = conditions.iter().filter_map(|condition| match condition {
        Condition::Content(head) if matches!(head.buffer, Buffer::Payload) => Some(head),
        _ => None,
    });
    content_bounds(heads, cap)
}

// An end-anchored relative chain can impose a depth on its entire
// inspection buffer. Keep the cap local to that transformed instance.
pub(super) fn chain_bounds(head: &Content) -> Vec<Bounds> {
    if !matches!(head.buffer, Buffer::Http(_) | Buffer::Dns(_) | Buffer::Tls(_)) || head.following.is_empty() { return Vec::new() }
    content_bounds([head], None)
}

fn content_bounds<'a>(heads: impl IntoIterator<Item = &'a Content>, mut cap: Option<usize>) -> Vec<Bounds> {
    let mut bounds = Vec::new();
    let valid = |n: &usize| *n <= u16::MAX as usize;
    for head in heads {
        let mut minimum: usize = 0;
        let mut maximum: Option<usize> = None;
        for (index, c) in std::iter::once(head).chain(&head.following).enumerate() {
            let m = c.modifiers.as_deref();
            let distance = m.and_then(|m| m.distance);
            let within = m.and_then(|m| m.within);
            let mut offset = c.offset;
            let mut depth = if c.start { Some(c.bytes.len()) } else {
                c.depth.and_then(|n| offset.checked_add(n))
            };
            let mut show_depth = depth.is_some();
            if c.pattern.is_some() || c.literal_pcre {
                // A relative PCRE cannot move before the preceding match.
                // Its length is unknown, so the upper limit is lost.
                if distance.is_none() { minimum = 0; }
                maximum = None;
            } else if m.is_some_and(|m| m.operation.is_some() || !m.variables.is_empty()) {
                minimum = if c.negative { 0 } else { c.bytes.len() };
                maximum = None;
            } else {
                if index == 0 && convertible(distance, within) {
                    if let Some(d) = distance { offset = d as usize; }
                    if let Some(n) = within {
                        depth = offset.checked_add(n);
                        show_depth = true;
                    }
                } else if !c.negative && (within.is_some() || distance.is_some()) {
                    let start = distance.map_or(0, |d| minimum.saturating_add_signed(d));
                    if valid(&start) {
                        offset = start;
                        let skip = distance.unwrap_or(0).max(0) as usize;
                        depth = maximum.zip(within).and_then(|(prior, n)|
                            prior.checked_add(skip)?.checked_add(n)).filter(valid);
                    }
                }
                if c.negative {
                    minimum = 0;
                    maximum = None;
                } else {
                    minimum = offset.saturating_add(c.bytes.len());
                    maximum = depth;
                    if let Some(n) = depth.filter(|_| c.end) {
                        cap = Some(n.min(cap.unwrap_or(n)));
                    }
                }
            }
            bounds.push(Bounds { offset, depth, show_depth });
        }
    }
    if let Some(cap) = cap {
        for b in &mut bounds {
            b.depth = Some(cap.min(b.depth.unwrap_or(cap)));
            b.show_depth = true;
        }
    }
    bounds
}

pub(super) fn convertible(distance: Option<isize>, within: Option<usize>) -> bool {
    u16::try_from(distance.unwrap_or(0)).is_ok() && u16::try_from(within.unwrap_or(0)).is_ok()
}

fn validate_sizes(conditions: &[Condition]) -> Result<()> {
    use crate::uint::DetectUintMode::*;
    let plain = super::Transforms::default();
    for condition in conditions {
        let (buffer, size, transforms) = match condition {
            Condition::Content(c) if c.size_only() =>
                (c.buffer, &c.sizes[0].test, Some(&c.transforms)),
            Condition::Size(size) => (Buffer::Payload, size, None),
            Condition::DceSize(size) => (Buffer::DceStub, size, Some(&plain)),
            Condition::FrameSize(buffer, size) => (*buffer, size, Some(&plain)),
            Condition::BufferSize(field, size, tx, super::LengthKeyword::Buffer) =>
                (Buffer::Http(*field), size, Some(tx)),
            _ => continue,
        };
        // The compiler uses the literal upper edge. Strict inequalities
        // still apply when inspecting the packet or application record.
        let max = match size.mode {
            DetectUintModeEqual | DetectUintModeLt => size.arg1,
            DetectUintModeRange => size.arg2,
            DetectUintModeLte if transforms.is_none() => size.arg1,
            _ => continue,
        };
        let mut length = 0usize;
        let mut offset = 0usize;
        let mut first = true;
        for part in conditions {
            let Condition::Content(head) = part else { continue };
            if buffer != head.buffer || byte_operations(head) ||
                    matches!(condition, Condition::Content(c) if !c.same_list(head)) ||
                    transforms.is_some_and(|t| *t != head.transforms) { continue }
            for c in std::iter::once(head).chain(&head.following) {
                if c.pattern.is_some() || c.bytes.is_empty() { continue }
                let modifiers = c.modifiers.as_deref();
                let distance = modifiers.and_then(|m| m.distance);
                let within = modifiers.and_then(|m| m.within);
                if !first {
                    if distance.is_none() && within.is_none() { continue }
                    if c.negative {
                        let right = length.saturating_add_signed(distance.unwrap_or(0))
                            .saturating_add(within.unwrap_or(0));
                        if right as u64 > max { length = right; break }
                        continue
                    }
                }
                length = length.saturating_add(c.bytes.len()).saturating_add_signed(distance.unwrap_or(0));
                offset = offset.max(c.offset);
                first = false;
            }
        }
        if length as u64 <= max { length = length.saturating_add(offset); }
        if length as u64 > max {
            let (module, limit) = if transforms.is_none() {
                ("detect-content", format!("dsize value {max}"))
            } else if size.mode == DetectUintModeRange {
                ("detect-bsize", format!("bsize range: {}-{max}", size.arg1))
            } else {
                ("detect-bsize", format!("bsize value: {max}"))
            };
            return Err(SizeError { module, length, limit }.into())
        }
    }
    Ok(())
}

// Bind every bsize to the same record as its content, regardless of
// option order. A list containing only size tests still inspects one
// record, so two different names cannot satisfy disjoint bounds.
fn bind_record_sizes(conditions: &mut Vec<Condition>) {
    let mut index = 0;
    while index < conditions.len() {
        let Condition::Content(first) = &conditions[index] else { index += 1; continue };
        if !first.size_only() { index += 1; continue }
        let mut target = index;
        let mut sizes = Vec::new();
        let mut remove = Vec::new();
        for (i, condition) in conditions.iter().enumerate() {
            let Condition::Content(c) = condition else { continue };
            if !first.same_list(c) { continue }
            if c.size_only() {
                remove.push(i);
            } else if target == index {
                target = i;
            }
        }
        if target == index && remove.len() == 1 { index += 1; continue }
        for &i in &remove {
            let Condition::Content(c) = &mut conditions[i] else { unreachable!() };
            sizes.extend(std::mem::take(&mut c.sizes).into_vec());
        }
        let Condition::Content(c) = &mut conditions[target] else { unreachable!() };
        c.sizes = sizes.into_boxed_slice();
        for i in remove.into_iter().rev() {
            if i != target { conditions.remove(i); }
        }
        if target == index { index += 1; }
    }
}

pub(super) fn byte_operations(first: &Content) -> bool {
    std::iter::once(first).chain(&first.following).any(|c|
        c.modifiers.as_deref().is_some_and(|m| m.operation.is_some()))
}

pub(super) fn width(first: &Content) -> Option<usize> {
    // Byte offsets can be data-dependent. Retain the same bounded overlap
    // used for the longest relative content chains.
    if byte_operations(first) { return Some(65536) }
    // On the first payload literal, distance and within use the start
    // of this stream window as their cursor. They do not force a packet
    // inspection as an explicitly written offset or depth would.
    if first.transforms.decode.is_some() || first.negative || first.pattern.is_some() ||
            first.modifiers.as_ref().is_some_and(|m| !m.variables.is_empty()) { return None }
    let mut width = first.bytes.len();
    if !first.following.is_empty() && (first.offset != 0 || first.depth.is_some() || first.start || first.end) {
        return None;
    }
    for part in &first.following {
        let m = part.modifiers.as_ref()?;
        if !m.variables.is_empty() || m.operation.is_some() || part.negative ||
                part.pattern.is_some() || part.end { return None }
        let gap = usize::try_from(m.distance.unwrap_or(0)).ok()?;
        width = width.checked_add(gap)?.checked_add(m.within?)?;
        if width > 65536 { return None }
    }
    Some(width)
}

#[derive(Clone, Copy, Default)]
struct Window {
    // Absolute position of the first available byte in an application buffer.
    base: usize,
    // Raw stream matches must reach beyond the previously inspected bytes.
    old: usize,
}

impl Window {
    // bsize sees the transformed window plus the previously retired prefix.
    fn length(self, data: &[u8]) -> u64 {
        (self.base as u64).saturating_add(data.len() as u64)
    }
}

// Count recursive calls, including retries, across independent chains
// in one inspection buffer. The reference stops on entry to call N.
// Keep single chains allocation free. A static lower bound also covers
// protocol buffers whose independent tests use fresh byte slots.
pub(super) fn limits(conditions: &mut [Condition], limit: u32) {
    let attempts = if limit == 0 { u32::MAX } else { limit - 1 };
    for i in 0..conditions.len() {
        let (before, current) = conditions.split_at_mut(i);
        let Condition::Content(item) = &mut current[0] else { continue };
        item.attempts = attempts;
        for prior in before.iter_mut().rev() {
            let Condition::Content(c) = prior else { continue };
            if item.record_instance != c.record_instance || item.file_instance != c.file_instance || item.side != c.side ||
                    c.buffer != item.buffer || c.transforms != item.transforms { continue }
            let group = *c.inspection_group.get_or_insert(i);
            item.inspection_group = Some(group);
            item.minimum_calls = c.minimum_calls + 1 + c.following.len() as u32;
            break
        }
    }
}

pub(super) fn stream_matches(first: &Content, data: &[u8], old: usize, values: &mut Values) -> bool {
    search(first, data, values, Window { base: 0, old })
}

pub(super) fn window_matches(first: &Content, data: &[u8], base: usize, values: &mut Values) -> bool {
    search(first, data, values, Window { base, old: 0 })
}

pub(super) fn stub_matches(first: &Content, data: &[u8], little: bool) -> bool {
    let mut values = Values { little, ..Values::default() };
    first.matches_with_bytes(data, &mut values)
}

// Retry overlapping occurrences when a later test fails. Cap both the chain
// depth at compile time and the number of match attempts per inspection.
fn search(c: &Content, data: &[u8], values: &mut Values, bounds: Window) -> bool {
    if c.presence == super::Presence::Absent { return false }
    let mut used = c.minimum_calls;
    if let Some(index) = c.inspection_group {
        if values.calls.len() <= index { values.calls.resize(index + 1, 0); }
        if used > 0 { used = used.max(values.calls[index]); }
    }
    let mut remaining = c.attempts.saturating_sub(used);
    let matched = inspect(c, data, values, bounds, &mut remaining) == Search::Matched;
    if let Some(index) = c.inspection_group {
        values.calls[index] = c.attempts - remaining;
    }
    matched
}

#[derive(PartialEq)]
enum Search { Matched, Retry, Stop }

fn inspect(first: &Content, data: &[u8], values: &mut Values, bounds: Window,
           budget: &mut u32) -> Search {
    let mut current = Some((first, first.following.as_slice()));
    // byte_extract uses the current inspection list without activating
    // pending transforms. The first subsequent test switches to the
    // transformed list with a fresh cursor and the same variable slots.
    let raw = first.modifiers.as_ref().is_some_and(|m| m.extract_original);
    if raw {
        let mut cursor = 0;
        while let Some((head, rest)) = current {
            let Some(op) = head.modifiers.as_ref().and_then(|m| m.operation.as_ref())
                .filter(|op| op.is_extract()) else { break };
            if *budget == 0 { return Search::Stop }
            *budget -= 1;
            let Some(next) = op.apply(data, cursor, values) else { return Search::Retry };
            cursor = next;
            current = rest.split_first();
        }
        if current.is_none() && first.sizes.is_empty() { return Search::Matched }
    }
    let data = first.transforms.apply_with_values(data, values);
    // A size bound to the prefix still tests the transformed field, even
    // if no content condition follows the extraction.
    if raw && first.sizes.iter().any(|s| !s.matches(bounds.length(&data))) {
        return Search::Retry
    }
    match current {
        Some((head, rest)) => visit(head, rest, &data, 0, values, bounds, budget),
        None => Search::Matched,
    }
}

// A distance-only positive literal can search the entire remaining
// buffer. Moving its anchor cannot reveal a new occurrence. A bounded
// window, negation, relative regex or byte test can change the answer.
fn retry_anchor(next: &Content) -> bool {
    // A relative legacy decoder is terminal at the first raw match.
    if next.transforms.decode.is_some_and(|settings| settings.relative) { return false }
    let Some(m) = next.modifiers.as_deref() else { return false };
    if let Some(op) = &m.operation { return op.relative() }
    m.within.is_some() || m.variables.iter().any(|(k, _)| k == "within") ||
        ((next.negative || next.pattern.is_some()) &&
            (m.distance.is_some() || m.variables.iter().any(|(k, _)| k == "distance")))
}

fn visit(c: &Content, rest: &[Content], data: &[u8], cursor: usize,
         values: &mut Values, bounds: Window, budget: &mut u32) -> Search {
    use Search::{Matched, Retry, Stop};
    let Window { base, old } = bounds;
    if *budget == 0 { return Stop }
    *budget -= 1;
    let decoded;
    let (data, cursor) = if let Some(settings) = c.transforms.decode {
        let input = if settings.relative { &data[cursor..] } else { data };
        decoded = settings.decode(input);
        if settings.standalone { return Stop }
        let bytes = match decoded.as_deref() {
            Some(bytes) => bytes,
            None if settings.legacy => return Retry,
            None => input,
        };
        (bytes, 0)
    } else {
        (data, cursor)
    };
    if !c.sizes.is_empty() {
        if c.sizes.iter().any(|s| !s.matches(bounds.length(data))) { return Retry }
        if c.size_only() { return Matched }
    }
    let defaults = Modifiers::default();
    let m = c.modifiers.as_deref().unwrap_or(&defaults);
    let complete = |pos| if old == 0 || pos > old { Matched } else { Retry };
    if let Some(op) = &m.operation {
        let Some(next) = op.apply(data, cursor, values) else {
            return if op.final_miss() { Stop } else { Retry }
        };
        return rest.split_first().map_or(complete(next), |(part, tail)|
            visit(part, tail, data, next, values, bounds, budget));
    }
    let mut start = c.offset;
    let mut depth = c.depth;
    let mut distance = m.distance;
    let mut within = m.within;
    for (name, slot) in &m.variables {
        let n = usize::try_from(values.slots[*slot]).unwrap_or(usize::MAX);
        match name.as_str() {
            "distance" => distance = Some(n.min(i32::MAX as usize) as isize),
            "within" => within = Some(n),
            "offset" => start = n,
            "depth" => depth = Some(n),
            _ => return Retry,
        }
    }
    let mut end = depth.map_or(data.len(), |n| start.saturating_add(n));
    if distance.is_some() || within.is_some() {
        start = cursor.saturating_add_signed(distance.unwrap_or(0));
        if let Some(n) = within {
            // Constant bounds use signed comparison then an unsigned
            // depth. A negative end is clipped to the available buffer.
            // Variable within explicitly saturates negative ends at zero.
            let bound = cursor.saturating_add(n);
            end = bound.checked_add_signed(distance.unwrap_or(0)).unwrap_or_else(||
                if m.within.is_none() && distance.is_some_and(|v| v < 0) { 0 } else { data.len() });
            // With no previous match the upper bound is measured from
            // the start of the file, even on later inspection windows.
            if cursor == 0 && base != 0 {
                end = end.min(data.len());
                if end <= base { return Retry }
                end -= base;
            }
        }
    } else if base != 0 && depth.is_some() {
        // The reference clips depth to the absolute end of the inspection
        // interval, but applies offset to the bytes in this buffer.
        if end <= base { return Retry }
        end -= base;
    }
    let end = end.min(data.len());
    let mut advance = |pos: usize| {
        rest.split_first().map_or(complete(pos), |(part, tail)| visit(part, tail, data, pos, values, bounds, budget))
    };
    if let Some(pattern) = &c.pattern {
        let Some(window) = data.get(start..end) else { return Retry };
        if c.negative { return if pattern.is_miss(window) { advance(cursor) } else { Retry } }
        for found in pattern.find_iter(window).take(4096) {
            match advance(start + found.end()) {
                Retry => continue,
                result => return result,
            }
        }
        return Retry;
    }
    if c.end && end < data.len() {
        return if c.negative { advance(cursor) } else { Retry }
    }
    if let Some(window) = data.get(start..end) {
        for i in super::spm::search(window, &c.bytes, c.nocase, c.shifts.as_deref()) {
            let pos = start + i + c.bytes.len();
            if c.start && (base != 0 || start + i != 0) { break }
            if c.negative {
                // The reference decides negated endswith on the first
                // literal hit, before recursing to subsequent conditions.
                return if c.end && pos != window.len() { advance(cursor) } else { Retry }
            }
            if c.end && pos != data.len() { continue }
            match advance(pos) {
                Matched => {
                    if let Some(bytes) = &c.replacement {
                        values.edits.push((start + i, bytes.clone()));
                    }
                    return Matched
                }
                Stop => return Stop,
                // A later stream occurrence can still cross the cursor.
                Retry if old == 0 && rest.first().is_some_and(|n| !retry_anchor(n)) => return Stop,
                Retry => {}
            }
        }
    }
    if c.negative { advance(cursor) } else { Retry }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::Rule;

    fn content(options: &str) -> Content {
        let mut rule = Rule::parse(&format!("alert tcp any any -> any any ({options} sid:1;)")).unwrap();
        assert_eq!(rule.conditions.len(), 1);
        let Condition::Content(content) = rule.conditions.pop().unwrap() else { panic!() };
        content
    }

    #[test]
    fn http_frame_windows_follow_wire_offsets_across_a_gap() {
        let mut parser = suricata_htp::native::Session::new(
            "127.0.0.1:1234".parse().unwrap(), "127.0.0.1:80".parse().unwrap());
        parser.enable_frames(false);
        parser.feed(false, b"GET / HTTP/1.0\r\n\r\n");
        let prefix = b"HTTP/1.0 200 OK\r\nContent-Length: 8\r\n\r\nab";
        parser.feed(true, prefix);
        parser.gap(true, 4);
        parser.feed(true, b"gh");
        let frame = parser.get(0).unwrap().frame(true).unwrap();
        let matches = |options: &str| content(options)
            .matches_frame_from(frame, prefix.len() - 1, &mut Values::default());
        assert!(!matches(r#"content:"bg";"#));
        assert!(!matches(r#"content:"gh"; startswith;"#));
        // Depth is clipped to the absolute right edge of this
        // inspection region. The gap takes four wire positions.
        assert!(matches(&format!(r#"content:"gh"; depth:{};"#, prefix.len() + 6)));
        assert!(!matches(&format!(r#"content:"gh"; depth:{};"#, prefix.len() + 5)));
    }

    #[test]
    fn repeated_buffers_bind_lengths_and_relative_checks_to_one_record() {
        for options in [r#"dns.query; content:"www"; bsize:7; fast_pattern;"#,
                        r#"dns.query; bsize:7; content:"www"; fast_pattern;"#] {
            let c = content(options);
            assert!(c.fast_pattern);
            assert!(c.matches(b"www.org"));
            assert!(!c.matches(b"www.org.uk"));
            assert!(!c.matches(b"abc.org"));
        }
        let c = content(r#"tls.sni; dotprefix; content:".org"; endswith; bsize:4; fast_pattern;"#);
        assert!(c.matches(b"org"));
        assert!(!c.matches(b"www.org"));
        let c = content(r#"tls.certs; content:"start"; pcre:"/^x/R"; content:"y"; distance:0; within:1; bsize:7;"#);
        let mut state = crate::tls::State::default();
        state.chain = vec![b"startxy!".to_vec(), b"startzy".to_vec()];
        let Buffer::Tls(field) = c.buffer else { panic!() };
        assert!(!field.matches(&state, 1, |data| c.matches(data)));
        state.chain.push(b"startxy".to_vec());
        assert!(field.matches(&state, 1, |data| c.matches(data)));
    }

    #[test]
    fn repeated_size_bounds_share_one_transformed_record() {
        let sizes = content("dns.query; bsize:>6; bsize:<8;");
        assert!(!sizes.matches(b"a.co"));
        assert!(!sizes.matches(b"www.example"));
        assert!(sizes.matches(b"www.org"));
        for options in [r#"dns.query; bsize:>6; content:"org"; bsize:<8;"#,
                        r#"dns.query; content:"org"; bsize:>6; bsize:<8;"#,
                        r#"dns.query; bsize:>6; bsize:<8; content:"org";"#] {
            let check = content(options);
            assert!(check.matches(b"www.org"));
            assert!(!check.matches(b"www.net"));
            assert!(!check.matches(b"a.org"));
            assert!(!check.matches(b"www.example.org"));
        }
        let check = content(r#"tls.alpn; subslice:0,2; bsize:2; bsize:>1; content:"h";"#);
        assert!(check.matches(b"http/1.1"));
        assert!(!check.matches(b"h"));
    }

    #[test]
    fn size_is_measured_from_the_start_of_the_stream() {
        for options in [r#"file.data; bsize:32;"#, r#"file.data; content:"z"; bsize:32;"#] {
            let c = content(options);
            assert!(!c.matches(b"xyz"));
            assert!(!c.matches_at(b"xyz", 28, &mut Values::default()));
            assert!(c.matches_at(b"xyz", 29, &mut Values::default()));
        }
    }

    #[test]
    fn repeated_selectors_and_transformed_lists_start_new_cursors() {
        for options in [r#"dns.query; content:"abc"; dns.query; content:"a"; distance:0; bsize:1;"#,
                        r#"tls.alpn; content:"abc"; tls.alpn; content:"a"; distance:0; bsize:1;"#,
                        r#"http.host; content:"abc"; http.host; to_uppercase; content:"A"; within:1;"#] {
            let rule = Rule::parse(&format!("alert tcp any any -> any any ({options} sid:1;)")).unwrap();
            let [Condition::Content(first), Condition::Content(next)] = rule.conditions.as_slice() else { panic!() };
            assert!(first.matches(b"abc"));
            assert!(next.matches(b"a"));
            assert!(!next.matches(b"ba"));
        }
    }

    #[test]
    fn byte_operations_retry_and_share_slots() {
        let c = content(r#"content:"A"; byte_extract:1,0,n,relative; byte_test:1,=,n,0,relative; content:"X"; distance:n;"#);
        assert!(c.matches(b"A\x02\x01XA\x01\x01X"));
        assert!(!c.matches(b"A\x02\x01XA\x01"));
        let c = content(r#"byte_extract:1,0,a; byte_extract:1,1,b; content:"x"; offset:a; depth:b;"#);
        assert!(c.matches(b"\x03\x02--x"));
        assert!(!c.matches(b"\x03\x01--x"));
    }

    #[test]
    fn jumps_observe_buffer_boundaries() {
        let c = content(r#"byte_jump:0,0,string,dec,from_end,post_offset -14; content:"X"; distance:0; within:1;"#);
        assert!(c.matches(b"12X!"));
        assert!(!c.matches(b"13X!"));
        assert!(!c.matches(b""));
        let c = content(r#"byte_jump:0,0,post_offset -3; pcre:"/^start/R";"#);
        assert!(c.matches(b"start"));
        let c = content("byte_jump:1,0,align,multiplier 2; isdataat:!1,relative;");
        assert!(c.matches(&[1, 1, 2, 3, 4]));
        assert!(!c.matches(&[1, 1, 2, 3]));
    }

    #[test]
    fn arithmetic_result_and_limits() {
        let c = content("byte_math:bytes 1, offset 0, oper +, rvalue 1, result n, bitmask 0xf0; byte_test:1,=,n,1;");
        assert!(c.matches(&[0x2f, 3]));
        assert!(!c.matches(&[0x2f, 2]));
        let c = content("byte_extract:1,0,n; byte_math:bytes 1, offset 1, oper /, rvalue n, result v;");
        assert!(!c.matches(&[0, 5]));
        assert!(c.matches(&[2, 5]));
        let c = content("byte_extract:1,0,n; byte_math:bytes n, offset 1, oper +, rvalue 1, result v;");
        assert!(!c.matches(&[5, 1, 2, 3, 4, 5]));
    }

    #[test]
    fn byte_test_negates_only_a_successful_read() {
        let c = content(r#"content:"AB"; byte_test:1,!&,1,-1,relative;"#);
        assert!(c.matches(b"AB"));
        let c = content(r#"content:"AB"; byte_test:1,! &,1,-2,relative;"#);
        assert!(!c.matches(b"AB"));
        let c = content(r#"content:"AB"; byte_test:1,!,0,-3,relative;"#);
        assert!(!c.matches(b"AB"));
        let c = content("byte_extract:1,0,field.size; byte_test:1,!^,field.size,1;");
        assert!(c.matches(b"AA"));
        assert!(!c.matches(b"AB"));
        assert!(!c.matches(b"A"));
    }

    #[test]
    fn string_test_scans_to_end_of_number_in_current_buffer() {
        let c = content("byte_test:0,=,10,0,string;");
        for text in [b"10".as_slice(), b"  0xA", b"012!", b"+10x"] { assert!(c.matches(text)); }
        assert!(!c.matches(b"010"));
        assert!(!c.matches(b"18446744073709551616"));
        let c = content("byte_test:0,!=,0,0,string,dec;");
        assert!(c.matches(b"00000000000000000000000999991"));
        assert!(!c.matches(b"   "));
        assert!(!c.matches(b"foo"));
    }

    #[test]
    fn byte_bounds_and_endianness() {
        let c = content(r#"byte_test:2,=,0x12,0,little,bitmask 0xff00; isdataat:!2;"#);
        assert!(c.matches(b"\x34\x12"));
        assert!(!c.matches(b"\x12\x34"));
        assert!(!c.matches(b"\x34\x12\x00"));
        let c = content("byte_jump:1,0; isdataat:1,relative;");
        assert!(c.matches(b"\x01ab"));
        assert!(!c.matches(b"\x02ab"));
        assert!(!c.matches(b""));
    }

    #[test]
    fn asn1_uses_the_current_match_cursor() {
        let c = content(r#"content:"data:"; asn1:relative_offset 0, oversize_length 2;"#);
        assert!(c.matches(b"data:\x04\x03abc"));
        assert!(!c.matches(b"data:\x04\x02ab"));
        let c = content("asn1:absolute_offset 1, oversize_length 2;");
        assert!(c.matches(b"!\x04\x03abc"));
        assert!(!c.matches(b"!\x04\x02ab"));
    }

    #[test]
    fn legacy_decode_supports_stream_and_packet_content() {
        let c = content(r#"content:"="; base64_decode:bytes 4, relative; base64_data; content:"foo"; startswith;"#);
        assert!(c.matches(b"id=Zm9v"));
        assert!(!c.matches(b"id=YmFy id=Zm9v"));
        assert!(!c.matches(b"id=YmFy"));
    }

    #[test]
    fn relative_decode_inspects_first_raw_anchor() {
        let c = content(r#"http.uri; content:"="; base64_decode:bytes 4, relative; base64_data; content:"ab"; startswith; content:"c"; within:1;"#);
        assert!(c.matches(b"=YWJj"));
        assert!(!c.matches(b"=YWJk=YWJj"));
        assert!(!c.matches(b"=YWJk=YWJ4"));
        assert!(!c.matches(b"="));
    }

    #[test]
    fn base64_modes_and_bounds() {
        let c = content(r#"http.uri; from_base64:offset 2, mode rfc2045; content:"foo";"#);
        assert!(c.matches(b"xxZm 9v"));
        let c = content(r#"http.uri; from_base64:offset 2, mode strict; content:"foo";"#);
        assert!(!c.matches(b"xxZm 9v"));
        assert!(c.matches(b"xxZm9v"));
        let c = content(r#"http.uri; from_base64:bytes 4; content:"Zm9v";"#);
        assert!(c.matches(b"Zm9v"));
        assert!(!c.matches(b"Zm9v!"));
    }

    #[test]
    fn ordered_transforms_share_the_result_with_relative_content() {
        let c = content(r#"http.uri; url_decode; from_base64; to_lowercase; content:"hello"; startswith; content:"world"; distance:1; within:5; endswith;"#);
        assert!(c.matches(b"SGVsbG8gV29ybGQ%3D"));
        assert!(!c.matches(b"SGVsbG8gIFdvcmxk"));
        let c = content(r#"dns.query; from_base64; to_lowercase; pcrexform:"(example)"; subslice:1,5; subslice:1,3; bsize:3; content:"amp";"#);
        assert!(c.matches(b"RXhhbXBsZS5PUkc="));
        assert!(!c.matches(b"b3RoZXIub3Jn"));
        let c = content(r#"http.uri; to_lowercase; pcrexform:"(missing)"; subslice:1,2; content:"bc";"#);
        assert!(c.matches(b"ABCD"));
    }

    #[test]
    fn transform_count_includes_repeated_steps() {
        for count in [1, 9, 16, 17] {
            let chain = "to_lowercase; ".repeat(count);
            let rule = format!(r#"alert http any any -> any any (http.uri; {chain}content:"a"; sid:1;)"#);
            assert_eq!(Rule::parse(&rule).is_ok(), count <= 16);
        }
    }

    #[test]
    fn reject_invalid_decoders() {
        for opts in ["base64_decode:offset 1, bytes 4; base64_data", "base64_data",
                "from_base64:mode bad", "from_base64:offset 1,offset 2",
                "gunzip:max-size 0", "zlib_deflate:max-size 17mb"] {
            let rule = format!(r#"alert http any any -> any any (http.uri; {opts}; content:"ab"; sid:1;)"#);
            assert!(Rule::parse(&rule).is_err(), "{opts}");
        }
    }

    #[test]
    fn overlapping_occurrences_and_signed_distance() {
        let c = content(r#"content:"aa"; content:"b"; within:1;"#);
        assert!(c.matches(b"aaab"));
        assert!(!c.matches(b"aaxb"));
        let c = content(r#"content:"ab"; content:"bc"; distance:-1; within:2;"#);
        assert!(c.matches(b"abc"));
        assert!(!c.matches(b"abbc"));
        let c = content(r#"content:"ab"; content:"c"; distance:2; within:1;"#);
        assert!(c.matches(b"abxxc"));
    }

    #[test]
    fn byte_extract_names_widths_and_offsets() {
        let c = content("byte_extract:1,0,field-id; byte_extract:1,1,field-id; byte_test:1,=,field-id,2;");
        assert!(c.matches(b"ABA"));
        assert!(!c.matches(b"ABB"));
        let c = content("byte_extract:0,0,v; byte_test:1,=,v,0,relative;");
        assert!(c.matches(&[0]));
        assert!(!c.matches(&[1]));
        let c = content("byte_extract:1,0,n,multiplier 3,align 4; byte_test:1,=,n,0,relative;");
        assert!(c.matches(&[3, 12]));
        assert!(!c.matches(&[3, 9]));
        for arg in ["1,32768,n", "1,-32769,n", "9,0,n", "1,0,n,slice", "1,0,n,hex,string", "1,0,n,relative,relative"] {
            assert!(Rule::parse(&format!("alert tcp any any -> any any (byte_extract:{arg}; sid:1;)")).is_err(), "{arg}");
        }
    }

    #[test]
    fn relative_extraction_is_local_to_each_candidate() {
        let c = content(r#"uricontent:"a"; byte_extract:1,0,n,string,dec,relative; uricontent:"b"; within:n;"#);
        assert!(c.matches(b"a1xa2xb"));
        assert!(!c.matches(b"a1xa1xb"));
        assert!(!c.matches(b"axb"));
    }

    fn mqtt_buffers(body: &str) -> Vec<Content> {
        Rule::parse(&format!("alert mqtt any any -> any any ({body} sid:1;)")).unwrap()
            .conditions.into_iter().map(|condition| {
                let Condition::Content(content) = condition else { panic!() };
                content
            }).collect()
    }

    #[test]
    fn mqtt_topic_selectors_preserve_instance_boundaries() {
        let tests = mqtt_buffers(r#"mqtt.subscribe.topic; content:"topicX"; content:"topicY";"#);
        assert_eq!(tests.len(), 1);
        assert!(!tests[0].matches(b"topicX") && !tests[0].matches(b"topicY"));
        assert!(tests[0].matches(b"topicX topicY"));
        let tests = mqtt_buffers(r#"mqtt.subscribe.topic; to_lowercase; content:"topicx";
            mqtt.subscribe.topic; content:"topicY"; bsize:6;"#);
        assert_eq!(tests.len(), 2);
        assert!(tests[0].matches(b"topicX"));
        assert!(tests[1].matches(b"topicY"));
        assert!(!tests[1].matches(b"topicY2"));
        assert!(!tests[1].matches(b"topicy"));
    }

    #[test]
    fn pending_transforms_start_a_new_cursor_after_extraction() {
        let test = |options| {
            let tests = mqtt_buffers(&format!("mqtt.connect.protocol_string; {options}"));
            assert_eq!(tests.len(), 1);
            tests[0].matches(b"MQTT")
        };
        assert!(!test("to_lowercase; byte_extract:1,0,n; byte_test:1,=,n,0;"));
        assert!(test(r#"to_lowercase; content:"m"; byte_extract:1,0,n; byte_test:1,=,n,0;"#));
        assert!(test(r#"to_lowercase; byte_extract:1,0,n; content:"m"; within:1;"#));
        assert!(test("subslice:1,1; byte_extract:1,2,n; bsize:1;"));
        assert!(!test("subslice:1,1; byte_extract:1,2,n; bsize:2;"));
        assert!(test("subslice:1,1; isdataat:0;"));
        assert!(!test("subslice:1,1; isdataat:1;"));
    }

    #[test]
    fn application_buffer_cursors_use_the_selected_field() {
        let tests = mqtt_buffers(r#"mqtt.connect.protocol_string; pcre:"/M/R";
            content:!"z"; within:1; content:"Q"; distance:0; within:1;"#);
        assert_eq!(tests.len(), 1);
        assert!(tests[0].matches(b"MQTT"));
        assert!(!tests[0].matches(b"M"));
        assert!(!tests[0].matches(b"MZQ"));
        assert!(!tests[0].matches(b"QM"));
        let sizes = mqtt_buffers("mqtt.connect.protocol_string; subslice:0,2; bsize:2;");
        assert!(sizes[0].matches(b"MQTT"));
        assert!(!sizes[0].matches(b"M"));
    }

    #[test]
    fn application_size_validation_is_scoped_to_the_correct_buffer() {
        let parse = |options: &str| Rule::parse(&format!("alert http any any -> any any ({options} sid:1;)"));
        for (options, detail) in [
            (r#"http.uri; bsize:1; content:"abc"; offset:10;"#, "length 3 exceeds bsize value: 1"),
            (r#"http.uri; content:"abc"; offset:3; bsize:4;"#, "length 6 exceeds bsize value: 4"),
            (r#"http.uri; content:"abcd"; bsize:1<>3;"#, "length 4 exceeds bsize range: 1-3"),
        ] {
            let err = parse(options).err().unwrap();
            assert!(err.is::<SizeError>());
            assert!(err.to_string().contains(detail));
        }
        assert!(parse(r#"http.uri; content:"abcd"; http.method; bsize:3;"#).is_ok());
        assert!(parse(r#"http.uri; content:"ab"; content:"bc"; bsize:3;"#).is_ok());
    }

    #[test]
    fn byte_jump_cannot_use_a_variable_from_the_packet_list_in_an_http_field() {
        let err = Rule::parse("alert ip any any -> any any (byte_extract:1,4,len; http.connection; byte_jump:len,0; sid:1;)")
            .err().unwrap();
        assert!(err.to_string().contains("Unknown byte_extract var seen in byte_jump - len"));
    }

    #[test]
    fn reject_missing_variables_and_impossible_sizes() {
        for opts in [r#"content:"ab"; content:"c"; within:n;"#,
                     r#"dsize:3; content:"ab"; content:"c"; distance:1;"#] {
            assert!(Rule::parse(&format!("alert udp any any -> any any ({opts} sid:1;)")).is_err());
        }
    }

    #[test]
    fn repeated_absent_buffers() {
        // A missing buffer is represented by None. The callback only
        // borrows live data and there is no deferred list of buffer IDs.
        let mut tx = crate::tls::State::default();
        let side = crate::tls::Buffer::Sni;
        let calls = std::cell::Cell::new(0);
        let inspect = |data: &[u8]| {
            calls.set(calls.get() + 1);
            data == b"abc"
        };
        for _ in 0..12 { assert!(!side.matches(&tx, 0, inspect)); }
        assert_eq!(calls.get(), 0);
        tx.sni = Some(b"abc".to_vec());
        assert!(side.matches(&tx, 0, inspect));
        tx.sni = None;
        assert!(!side.matches(&tx, 0, inspect));
        assert_eq!(calls.get(), 1);
        tx.sni = Some(b"def".to_vec());
        assert!(!side.matches(&tx, 0, inspect));
        assert_eq!(calls.get(), 2);
    }
}
