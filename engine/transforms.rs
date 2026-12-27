//! Inspection buffer transforms and the native adapter for rule byte slots.
include!("../rust/src/detect/transforms/native/mod.rs");

#[path = "../rust/src/detect/transforms/native/varkey.rs"]
mod varkey;
#[path = "rules/xor.rs"]
pub(crate) mod xor;
