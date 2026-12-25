// SPDX-FileCopyrightText: Copyright 2026 Open Information Security Foundation
// SPDX-License-Identifier: GPL-2.0-only

//! Suricata rule download and management.
//!
//! This is a port of Suricata-Update to Rust.

// Allow these patterns as its a style we like.
#![allow(clippy::needless_return)]
#![allow(clippy::let_and_return)]
#![allow(clippy::uninlined_format_args)]

pub mod log;
pub mod matchers;
pub mod pyre;
pub mod rule;
