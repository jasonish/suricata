//! Aggregate the compiled pattern lists in inspection order.
use super::{buffers, printable, Buffer, Condition, Content, Rule};
use super::super::Transforms;
use indexmap::IndexMap;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

// List IDs follow the built-in registration table. A new transformation
// chain takes the next ID on first use, including by non-content tests.
const FIRST_TRANSFORM: usize = 470;

#[derive(Default)]
pub(in crate::rules) struct Views {
    transformed: Vec<(String, Transforms)>,
    template: bool,
    omitted_hooks: usize,
    snmp_disabled: bool,
}

impl Views {
    pub(in crate::rules) fn new(config: &super::Config) -> Self {
        // The optional template keyword is registered between SIP and
        // LDAP whenever its configuration node exists, even if disabled.
        let template = config.contains_key("app-layer.protocols.template") ||
            config.keys().any(|key| key.starts_with("app-layer.protocols.template."));
        // SNMP uses a dynamic protocol ID. Without a detector neither
        // its four generic hooks nor its five keyword lists are present.
        let snmp_disabled = crate::inventory::registered(config, "snmp")
            .is_ok_and(|modes| !modes[0].enabled());
        let omitted_hooks = crate::inventory::omitted_hook_lists(config)
            + 4 * usize::from(snmp_disabled);
        Self { template, omitted_hooks, snmp_disabled, ..Default::default() }
    }

    pub(in crate::rules) fn id(&mut self, rule: &Rule, buffer: Buffer, transforms: &Transforms) -> (usize, String) {
        let name = buffers::name(rule, buffer);
        let frame = matches!(buffer, Buffer::Http(field) if field.frame_name().is_some());
        let id = if transforms.is_empty() && !frame {
            buffers::registration(&name).map_or(1, |(id, _)| id)
        } else if let Some(i) = self.transformed.iter().position(|(n, t)| n == &name && t == transforms) {
            FIRST_TRANSFORM + i
        } else {
            self.transformed.push((name.clone(), transforms.clone()));
            FIRST_TRANSFORM + self.transformed.len() - 1
        };
        let extra = self.template && id >= buffers::TEMPLATE && (name != "template.buffer" || !transforms.is_empty());
        let hooks = if id > 1 { self.omitted_hooks } else { 0 };
        let snmp = if self.snmp_disabled && id >= FIRST_TRANSFORM { 5 } else { 0 };
        (buffers::list_id(id) + usize::from(extra) - hooks - snmp, name)
    }

    pub(in crate::rules) fn register(&mut self, rule: &Rule) {
        for test in &rule.conditions {
            let (buffer, transforms) = match test {
                Condition::Content(c) => (c.buffer, &c.transforms),
                Condition::Dataset(buffer, set) => (*buffer, &set.transforms),
                Condition::Entropy(buffer, test) => (*buffer, &test.transforms),
                Condition::BufferSize(field, _, transforms, _) => (Buffer::Http(*field), transforms),
                _ => continue,
            };
            // The first use of a frame selector allocates its base
            // list before any transforms, in signature order.
            if matches!(buffer, Buffer::Http(field) if field.frame_name().is_some()) {
                self.id(rule, buffer, &Transforms::default());
            }
            if !transforms.is_empty() && !transforms.decode.is_some_and(|d| d.legacy) {
                self.id(rule, buffer, transforms);
            }
        }
    }
}

#[derive(Hash, Eq, PartialEq)]
struct Key {
    bytes: Vec<u8>,
    nocase: bool,
    negated: bool,
    depth: bool,
    offset: bool,
    end: bool,
}

// Use the same effective bounds as rules.json. A size test or a later
// relative match can constrain a content without an explicit depth.
pub(super) struct Entry<'a> {
    content: &'a Content,
    mpm: bool,
    key: Key,
}

impl<'a> Entry<'a> {
    pub(super) fn new(c: &'a Content, info: &Value, mpm: bool) -> Self {
        let key = Key {
            bytes: if c.nocase { c.bytes.to_ascii_lowercase() } else { c.bytes.clone() },
            nocase: c.nocase,
            negated: c.negative,
            depth: info.get("depth").is_some(),
            offset: info.get("offset").is_some(),
            end: c.end,
        };
        Self { content: c, mpm, key }
    }
}

#[derive(Default)]
struct Counts {
    total: usize,
    mpm: usize,
}

type Lists = BTreeMap<(usize, String), IndexMap<Key, Counts>>;

pub(super) struct Patterns {
    views: Views,
    lists: Lists,
}

// The static payload array and each inspection engine using that array
// count separately. Multiple transforms can share the same engine name.
fn copies(row: &Value, name: &str, c: &Content, paired: bool) -> usize {
    let raw = matches!(c.buffer, Buffer::Payload);
    let packet = row["pkt_engines"].as_array().into_iter().flatten()
        .filter(|e| e["name"] == name).count();
    let frames = row["frame_engines"].as_array().into_iter().flatten()
        .filter(|e| e["name"] == name && c.transforms.names().eq(e["transforms"].as_array()
            .into_iter().flatten().filter_map(|op| op["name"].as_str()))).count();
    let engine = if raw { "stream" } else { name };
    let mut app = BTreeSet::new();
    for e in row["engines"].as_array().into_iter().flatten() {
        // Each side of a paired list owns its own match array even
        // when both appear in the report under the same buffer name.
        if paired && c.side.is_some_and(|s| e["direction"] != if s { "toclient" } else { "toserver" }) {
            continue
        }
        if e["name"] == engine && c.transforms.names().eq(e["transforms"].as_array()
                .into_iter().flatten().filter_map(|op| op["name"].as_str())) {
            app.insert((e["app_proto"].as_str(), e["direction"].as_str(), e["sub_state"].as_str()));
        }
    }
    (packet + frames + app.len() + usize::from(raw && !row["lists"]["payload"].is_null())).max(1)
}

impl Patterns {
    pub(super) fn new(views: Views) -> Self { Self { views, lists: BTreeMap::new() } }

    pub(super) fn add(&mut self, rule: &Rule, row: &Value, mut entries: Vec<Entry<'_>>) {
        // Fast-pattern file engines are prepended on registration. When
        // a rule requests several instances of the same list, the last
        // one contributes patterns first. Keep order within each instance.
        if let Some(fast) = entries.iter().find(|e| e.mpm && e.content.file_buffer().is_some())
                .map(|e| e.content) {
            entries.sort_by_key(|e| {
                let c = e.content;
                std::cmp::Reverse(if c.file_buffer() == fast.file_buffer() && c.transforms == fast.transforms {
                    (c.record_instance, c.file_instance)
                } else { (0, 0) })
            });
        }
        for Entry { content, mpm, key } in entries {
            let list = self.views.id(rule, content.buffer, &content.transforms);
            let count = copies(row, &list.1, content, rule.header.paired && rule.header.http);
            let entry = self.lists.entry(list).or_default().entry(key).or_default();
            entry.total += count;
            if mpm { entry.mpm += count; }
        }
    }

    pub(super) fn report(self) -> Value {
        let mut buffers = Vec::new();
        for ((list_id, name), group) in self.lists {
            let entries: Vec<_> = group.into_iter().map(|(key, counts)| {
                json!({"pattern":printable(&key.bytes), "patlen":key.bytes.len(),
                    "cnt":counts.total, "mpm":counts.mpm,
                    "flags":{"nocase":key.nocase, "negated":key.negated, "depth":key.depth,
                        "offset":key.offset, "endswith":key.end}})
            }).collect();
            buffers.push(json!({"name":name, "list_id":list_id, "patterns":entries}));
        }
        json!({"buffers":buffers})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decoded_sequences_do_not_register_patterns_in_the_source_buffer() {
        let rule = Rule::parse(r#"alert http any any -> any any (http.method; content:"POST"; http.request_body; base64_decode:bytes 28; base64_data; content:"one"; content:"two"; pkt_data; content:"three"; fast_pattern; sid:1;)"#).unwrap();
        let mut patterns = Patterns::new(Views::default());
        let mut entries = Vec::new();
        let row = super::super::describe_rule(&rule, super::super::SubStates::ALL, Some(&mut entries));
        patterns.add(&rule, &row, entries);
        let report = patterns.report();
        let buffers = report["buffers"].as_array().unwrap();
        assert_eq!(buffers.len(), 2);
        assert_eq!(buffers[0]["patterns"][0]["pattern"], "three");
        assert_eq!(buffers[1]["name"], "http_method");
        assert_eq!(buffers[1]["patterns"][0]["pattern"], "POST");
    }
}
