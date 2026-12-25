// SPDX-FileCopyrightText: Copyright 2026 Open Information Security Foundation
// SPDX-License-Identifier: GPL-2.0-only

//! Logging in the style of Suricata.
//!
//! Debug and info messages are written to stdout, warnings and errors to
//! stderr. Values registered as secrets are masked in all messages.

use std::fmt;
use std::io::IsTerminal;
use std::io::Write;
use std::sync::atomic::AtomicU8;
use std::sync::atomic::Ordering;
use std::sync::Mutex;

const GREEN: &str = "\x1b[32m";
const REDB: &str = "\x1b[1;31m";
const YELLOW: &str = "\x1b[33m";
const ORANGE: &str = "\x1b[38;5;208m";
const RESET: &str = "\x1b[0m";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Debug = 0,
    Info = 1,
    Warning = 2,
    Error = 3,
}

impl Level {
    fn name(self) -> &'static str {
        match self {
            Level::Debug => "Debug",
            Level::Info => "Info",
            Level::Warning => "Warning",
            Level::Error => "Error",
        }
    }
}

static LEVEL: AtomicU8 = AtomicU8::new(Level::Info as u8);
static SECRETS: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());

/// Set the minimum level that is logged.
pub fn set_level(level: Level) {
    LEVEL.store(level as u8, Ordering::Relaxed);
}

/// Return true if messages of this level are logged.
pub fn enabled(level: Level) -> bool {
    level as u8 >= LEVEL.load(Ordering::Relaxed)
}

/// Register a secret, it will be logged as `<replacement>`.
pub fn add_secret(secret: &str, replacement: &str) {
    if secret.is_empty() {
        return;
    }
    let mut secrets = SECRETS.lock().unwrap();
    if !secrets.iter().any(|(s, _)| s == secret) {
        secrets.push((secret.to_string(), replacement.to_string()));
        // Longest first, a secret may contain another one.
        secrets.sort_by_key(|(s, _)| std::cmp::Reverse(s.len()));
    }
}

fn mask_secrets(message: String) -> String {
    let secrets = SECRETS.lock().unwrap();
    secrets.iter().fold(message, |message, (secret, name)| {
        message.replace(secret, &format!("<{name}>"))
    })
}

#[cfg(unix)]
fn local_time() -> Option<libc::tm> {
    // SAFETY: time() accepts a null pointer, and localtime_r() only writes
    // to the provided tm, for which all zeroes is a valid value.
    unsafe {
        let now = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&now, &mut tm).is_null() {
            return None;
        }
        Some(tm)
    }
}

#[cfg(windows)]
fn local_time() -> Option<libc::tm> {
    // SAFETY: time() accepts a null pointer, and localtime_s() only writes
    // to the provided tm, for which all zeroes is a valid value.
    unsafe {
        let now = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_s(&mut tm, &now) != 0 {
            return None;
        }
        Some(tm)
    }
}

fn timestamp() -> String {
    match local_time() {
        Some(tm) => format!(
            "{}/{}/{} -- {:02}:{:02}:{:02}",
            tm.tm_mday,
            tm.tm_mon + 1,
            tm.tm_year + 1900,
            tm.tm_hour,
            tm.tm_min,
            tm.tm_sec
        ),
        None => "-".to_string(),
    }
}

pub fn log(level: Level, args: fmt::Arguments) {
    if !enabled(level) {
        return;
    }
    let message = mask_secrets(args.to_string());
    let time = timestamp();
    let name = level.name();
    let format = |color: bool| {
        if !color {
            return format!("{time} - <{name}> -- {message}\n");
        }
        let (level_color, message_color) = match level {
            Level::Error => (REDB, REDB),
            Level::Warning => (ORANGE, ORANGE),
            _ => (YELLOW, ""),
        };
        format!(
            "{GREEN}{time}{RESET} - <{level_color}{name}{RESET}> -- \
             {message_color}{message}{RESET}\n"
        )
    };
    // There is nothing to be done if logging fails, for example when
    // writing to a closed pipe.
    if level >= Level::Warning {
        let mut out = std::io::stderr().lock();
        let color = out.is_terminal();
        let _ = out.write_all(format(color).as_bytes());
    } else {
        let mut out = std::io::stdout().lock();
        let color = out.is_terminal();
        let _ = out.write_all(format(color).as_bytes());
        let _ = out.flush();
    }
}

#[macro_export]
macro_rules! debug {
    ($($arg:tt)*) => { $crate::log::log($crate::log::Level::Debug, format_args!($($arg)*)) };
}

#[macro_export]
macro_rules! info {
    ($($arg:tt)*) => { $crate::log::log($crate::log::Level::Info, format_args!($($arg)*)) };
}

#[macro_export]
macro_rules! warning {
    ($($arg:tt)*) => { $crate::log::log($crate::log::Level::Warning, format_args!($($arg)*)) };
}

#[macro_export]
macro_rules! error {
    ($($arg:tt)*) => { $crate::log::log($crate::log::Level::Error, format_args!($($arg)*)) };
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_mask_secrets() {
        add_secret("test-0123", "secret-code");
        add_secret("test-0123456", "secret-long");
        assert_eq!(
            mask_secrets("https://example.com/test-0123/a".to_string()),
            "https://example.com/<secret-code>/a"
        );
        assert_eq!(mask_secrets("test-0123456".to_string()), "<secret-long>");
    }
}
