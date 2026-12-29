//! Standalone process limits. A library invocation must never change the
//! embedding application's limits or its dumpable flag.
use std::collections::BTreeMap;
use anyhow::Result;
use nix::sys::resource::{getrlimit, rlim_t, setrlimit, Resource::RLIMIT_CORE, RLIM_INFINITY};

#[derive(Debug, PartialEq)]
enum Limit {
    Unlimited,
    Bytes(rlim_t),
}

impl Limit {
    fn parse(value: &str) -> Result<Self, String> {
        if value.eq_ignore_ascii_case("unlimited") { return Ok(Self::Unlimited) }
        if value.contains('-') { return Err("Negative value for core dump size; ignored.".into()) }
        // ByteExtractStringUint64 accepts the leading decimal value. This
        // setting has no multiplier for size suffixes.
        let value_start = value.trim_ascii_start();
        let number = value_start.strip_prefix('+').unwrap_or(value_start);
        let end = number.as_bytes().iter().take_while(|b| b.is_ascii_digit()).count();
        number[..end].parse().map(Self::Bytes).map_err(|_| format!("Illegal core dump size: {value}."))
    }

    fn limits(&self, hard: rlim_t) -> (rlim_t, rlim_t) {
        match *self {
            Self::Unlimited => (RLIM_INFINITY, RLIM_INFINITY),
            Self::Bytes(n) => (n, if hard == RLIM_INFINITY { hard } else { n.max(hard) }),
        }
    }
}

pub(super) fn configure(config: &BTreeMap<String, String>, null: bool) -> Result<()> {
    let log = |severity: &str, line: &str| crate::logging::write(config,
        &format!("{severity}: coredump-config: {line}"));
    if null { return log("Error", "malformed value for coredump.max-dump: NULL") }
    let Some(value) = config.get("coredump.max-dump") else { return Ok(()) };
    let limit = match Limit::parse(value) {
        Ok(limit) => limit,
        Err(message) => return log("Info", &message),
    };
    match limit {
        Limit::Bytes(0) => log("Info", "Max dump is 0, disable core dumping.")?,
        Limit::Bytes(max) => log("Info", &format!("Max dump is {max}"))?,
        Limit::Unlimited => (),
    }
    #[cfg(target_os = "linux")]
    if limit != Limit::Bytes(0) && nix::sys::prctl::set_dumpable(true).is_err() {
        log("Info", "Unable to make this process dumpable.")?;
    }
    let Ok((soft, hard)) = getrlimit(RLIMIT_CORE) else {
        return log("Info", "Can't read coredump limit for this process.")
    };
    let (target, maximum) = limit.limits(hard);
    if limit == Limit::Unlimited && (target, maximum) == (soft, hard) {
        return log("Config", "Core dump size is unlimited.")
    }
    match setrlimit(RLIMIT_CORE, target, maximum) {
        Ok(()) if limit == Limit::Unlimited => log("Config", "Core dump size set to unlimited."),
        Ok(()) => {
            log("Info", &format!("Core dump setting attempted is {target}"))?;
            if let Ok((actual, _)) = getrlimit(RLIMIT_CORE) {
                if actual == RLIM_INFINITY { log("Config", "Core dump size set to unlimited.")?; }
                else { log("Info", &format!("Core dump size set to {actual}"))?; }
            }
            Ok(())
        }
        Err(nix::errno::Errno::EPERM) if limit == Limit::Unlimited => {
            // The unlimited retry keeps the requested hard limit. Only
            // the numeric path restores the inherited hard limit.
            if soft == hard {
                log("Info", "Could not set core dump size to unlimited; it's set to the hard limit.")
            } else if setrlimit(RLIMIT_CORE, hard, maximum).is_ok() {
                log("Info", "Could not set core dump size to unlimited; core dump size set to the hard limit.")
            } else {
                log("Info", "Failed to set core dump size to unlimited or to the hard limit.")
            }
        }
        Err(nix::errno::Errno::EPERM | nix::errno::Errno::EINVAL)
                if limit != Limit::Unlimited && soft < hard && soft < target &&
                    setrlimit(RLIMIT_CORE, hard, hard).is_ok() => {
            log("Info", "Core dump size set to the hard limit.")
        }
        Err(_) => log("Info", &format!("Couldn't set coredump size to {value}.")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_limit_1() {
        let config = crate::config::from_yaml("%YAML 1.1\n---\ncoredump:\n  max-dump: unlimited\n");
        let limit = Limit::parse(&config["coredump.max-dump"]);
        assert_eq!(limit.unwrap(), Limit::Unlimited);
    }

    #[test]
    fn core_limit_2() {
        let config = crate::config::from_yaml("%YAML 1.1\n---\ncoredump:\n  max-dump: 1000000\n");
        let limit = Limit::parse(&config["coredump.max-dump"]);
        assert_eq!(limit.unwrap(), Limit::Bytes(1000000));
    }

    #[test]
    fn core_limit_3() {
        let config = crate::config::from_yaml("%YAML 1.1\n---\ncoredump:\n  max-dump: -1000000\n");
        let limit = Limit::parse(&config["coredump.max-dump"]);
        assert!(limit.is_err());
    }

    #[test]
    fn core_limit_4() {
        let config = crate::config::from_yaml("%YAML 1.1\n---\ncoredump:\n  max-dump: a\n");
        let limit = Limit::parse(&config["coredump.max-dump"]);
        assert!(limit.is_err());
    }

    #[test]
    fn core_limit_5() {
        let config = crate::config::from_yaml("%YAML 1.1\n---\ncoredump:\n  max-dump: 0\n");
        let limit = Limit::parse(&config["coredump.max-dump"]);
        assert_eq!(limit.unwrap(), Limit::Bytes(0));
    }

    #[test]
    fn system_limits_and_decimal_prefixes() {
        assert_eq!(Limit::Unlimited.limits(500), (RLIM_INFINITY, RLIM_INFINITY));
        assert_eq!(Limit::Bytes(0).limits(RLIM_INFINITY), (0, RLIM_INFINITY));
        assert_eq!(Limit::Bytes(100).limits(50), (100, 100));
        assert_eq!(Limit::Bytes(100).limits(500), (100, 500));
        assert_eq!(Limit::parse(" +10kb").unwrap(), Limit::Bytes(10));
        assert_eq!(Limit::parse("077").unwrap(), Limit::Bytes(77));
        assert!(Limit::parse("18446744073709551616").is_err());
    }
}
