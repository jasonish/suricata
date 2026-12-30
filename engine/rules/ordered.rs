//! Apply transforms in the order declared on a sticky buffer. A legacy
//! base64_decode operation uses the match cursor, so sequence::visit owns
//! that separate step, including entry into base64_data.
use super::{encoded, subslice_apply, text, xor, ByteValues, Extraction, Slice};
use anyhow::{ensure, Result};
use std::borrow::Cow;
use std::sync::Arc;

#[derive(Clone, PartialEq)]
pub(super) enum Step {
    Extract(Arc<Extraction>),
    Slice(Slice),
    Text(text::Transform),
    Decode(encoded::Settings),
    Expand(encoded::Compression),
    Lua(crate::lua::Script),
    Xor(xor::Transform),
}

#[derive(Clone, Default, PartialEq)]
pub(super) struct Transforms {
    steps: Vec<Step>,
    // Parameterized transforms allocate a distinct inspection list for
    // each declaration. Its predicates keep the same token when cloned.
    // Value equality still permits sharing the actual transformation.
    registration: Option<Arc<()>>,
    pub(super) decode: Option<encoded::Settings>,
}

impl Transforms {
    pub(super) fn push(&mut self, step: Step) -> Result<()> {
        ensure!(self.decode.is_none(), "transform after base64_data");
        ensure!(self.steps.len() < 16, "too many transforms");
        if !matches!(step, Step::Text(_)) { self.registration = Some(Arc::new(())); }
        self.steps.push(step);
        Ok(())
    }

    pub(super) fn shareable(&self) -> bool {
        self.registration.is_none() && self.decode.is_none()
    }

    pub(super) fn same_registration(&self, other: &Self) -> bool {
        match (&self.registration, &other.registration) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b) && self == other,
            (None, None) => self == other,
            _ => false,
        }
    }

    pub(super) fn validate(&self, content: &[u8]) -> Result<()> {
        for step in &self.steps {
            if let Step::Text(transform) = step { transform.validate(content)?; }
        }
        Ok(())
    }

    pub(super) fn is_empty(&self) -> bool { self.steps.is_empty() && self.decode.is_none() }

    // Field indexes can share the same byte transformation across rules
    // when it depends only on the input and has no cursor or side effects.
    pub(super) fn single_text(&self) -> Option<text::Transform> {
        match self.steps.as_slice() {
            [Step::Text(transform)] if self.decode.is_none() => Some(*transform),
            _ => None,
        }
    }

    pub(super) fn has_xor(&self) -> bool {
        self.steps.iter().any(|s| matches!(s, Step::Xor(_)))
    }

    pub(super) fn dynamic(&self) -> bool {
        self.steps.iter().any(|s| matches!(s, Step::Xor(x) if x.dynamic()))
    }

    pub(super) fn names(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.steps.iter().map(|step| match step {
            Step::Extract(_) => "pcrexform",
            Step::Slice(_) => "subslice",
            Step::Text(transform) => transform.name(),
            Step::Decode(_) => "from_base64",
            Step::Expand(op) => op.name(),
            Step::Lua(_) => "luaxform",
            Step::Xor(_) => "xor",
        })
    }

    pub(super) fn apply<'a>(&self, data: &'a [u8]) -> Cow<'a, [u8]> {
        if self.steps.is_empty() { return Cow::Borrowed(data) }
        self.apply_with_values(data, &ByteValues::default())
    }

    pub(super) fn apply_with_values<'a>(&self, data: &'a [u8], values: &ByteValues) -> Cow<'a, [u8]> {
        let mut current = Cow::Borrowed(data);
        for step in &self.steps {
            let bytes = match step {
                Step::Text(transform) => {
                    transform.apply(&mut current);
                    continue
                }
                Step::Decode(settings) => settings.decode(&current),
                Step::Expand(op) => Some(op.expand(&current)),
                Step::Lua(script) => script.apply(&current),
                Step::Xor(transform) => transform.apply(&current, values),
                Step::Extract(_) | Step::Slice(_) => {
                    // A missed capture leaves the current buffer intact.
                    // An empty subslice is a successful empty selection.
                    current = match current {
                        Cow::Borrowed(data) => Cow::Borrowed(step.select(data)),
                        Cow::Owned(data) => {
                            let selected = step.select(&data);
                            Cow::Owned(if selected.len() == data.len() { data } else { selected.to_vec() })
                        }
                    };
                    continue
                }
            };
            if let Some(output) = bytes { current = Cow::Owned(output); }
        }
        current
    }

    pub(super) fn size(&self, data: &[u8]) -> u64 { self.apply(data).len() as u64 }
}

impl Step {
    fn select<'a>(&self, data: &'a [u8]) -> &'a [u8] {
        match self {
            Self::Extract(x) => x.pattern.captures(data).and_then(|m| m.get(1))
                .map_or(data, |group| group.as_bytes()),
            Self::Slice(ctx) => subslice_apply(data, ctx).unwrap_or_default(),
            _ => unreachable!(),
        }
    }
}
