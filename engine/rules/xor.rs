//! Run the existing inspection transform with transaction-local byte slots.
//! Share an immutable context across a rule's contents. Independent
//! dynamic instances must stay distinct even when they read the same slot.
use crate::rules::ByteValues;
use std::sync::Arc;
use anyhow::{Context, Result, ensure};

macro_rules! SCLogError { ($($arg:tt)*) => {}; }

use super::varkey::{ByteVarKey, ByteVarSpec, VariableKeyLocation, parse_byte_var,
    parse_key_location, strip_keyword_prefix, variable_key_bytes};
include!("../../rust/src/detect/transforms/native/xor.rs");

#[derive(Clone, Debug)]
pub(crate) struct Transform(Arc<DetectTransformXorData>);

impl PartialEq for Transform {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0) || self.0.id_buf == other.0.id_buf
    }
}

impl Transform {
    pub fn parse(input: &str, names: &[String], widths: &[(bool, Option<u8>)]) -> Result<Self> {
        let parsed = xor_parse_options(input).context("invalid xor transform")?;
        let source = match parsed.key_spec {
            XorKeySpec::Hex(key) => XorKeySource::Static(key),
            XorKeySpec::Var(loc) => XorKeySource::Variable(loc),
            XorKeySpec::ByteVar(spec) => {
                // The packet payload and transaction buffers have separate
                // inspection passes. Only transaction variables are visible.
                let slot = names.iter().position(|n| n == &spec.name).filter(|i| widths[*i].0)
                    .with_context(|| format!("transform 'var': unknown byte_extract or byte_math variable '{}'", spec.name))?;
                let nbytes = spec.width.or(widths[slot].1)
                    .with_context(|| format!("transform 'var': variable '{}' has no default width", spec.name))?;
                ensure!((1..=8).contains(&nbytes), "transform 'var': key width must be 1-8 bytes");
                XorKeySource::ByteVar(ByteVarKey { local_id: slot as u8, nbytes })
            }
        };
        Ok(Self(Arc::new(build_xor_data(source, parsed.xor_offset.unwrap_or(0)))))
    }

    pub fn dynamic(&self) -> bool { matches!(self.0.key_source, XorKeySource::ByteVar(_)) }

    pub fn apply(&self, input: &[u8], values: &ByteValues) -> Option<Vec<u8>> {
        let offset = self.0.xor_offset as usize;
        if offset >= input.len() { return None }
        let slot;
        let key = match &self.0.key_source {
            XorKeySource::Static(key) => key.as_slice(),
            XorKeySource::Variable(loc) => variable_key_bytes(input, loc)?,
            XorKeySource::ByteVar(var) => {
                slot = values.read(usize::from(var.local_id))?.to_be_bytes();
                &slot[slot.len() - usize::from(var.nbytes)..]
            }
        };
        let mut output = vec![0; input.len()];
        xor_transform_do(input, &mut output, key, offset);
        Some(output)
    }
}

#[cfg(test)]
mod rule_tests {
    use super::*;

    #[test]
    fn transform_identity_survives_cloning_and_isolates_byte_variables() {
        let parse = |s| Transform::parse(s, &["slot".into()], &[(true, Some(1))]).unwrap();
        let first = parse("var slot");
        assert_eq!(first, first.clone());
        assert_ne!(first, parse("var slot"));
        assert_eq!(parse("42"), parse("42"));
        assert_ne!(parse("42"), parse("offset 1,42"));
        assert_ne!(parse("000001"), parse("extract 1 0"));
        assert_eq!(parse("extract 1 0"), parse("extract 1 0"));
    }
}
