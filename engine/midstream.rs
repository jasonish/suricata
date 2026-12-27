//! Exception policy when the first observed TCP segment is not the SYN.
use anyhow::{bail, Result};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Policy {
    #[default]
    Ignore,
    Pass,
    Bypass,
    Drop,
    PassPacket,
    DropPacket,
    Reject,
    RejectBoth,
}

impl Policy {
    pub fn permits_pickup(self) -> bool {
        matches!(self, Self::Ignore | Self::Pass)
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Ignore => "ignore",
            Self::Pass => "pass_flow",
            Self::Bypass => "bypass",
            Self::Drop => "drop_flow",
            Self::PassPacket => "pass_packet",
            Self::DropPacket => "drop_packet",
            Self::Reject => "reject",
            Self::RejectBoth => "reject_both",
        }
    }

    pub fn load(config: &BTreeMap<String, String>, enabled: bool, ips: bool,
                mut problem: impl FnMut(String) -> Result<()>) -> Result<Self> {
        let direct = config.get("stream.midstream-policy");
        let value = direct.or_else(|| config.get("exception-policy")).map_or("auto", String::as_str);
        let mut invalid = |detail: &str| {
            let setting = direct.map_or("(null)", String::as_str);
            problem(format!("Error parsing stream.midstream-policy from config file. \"{setting}\" {detail}"))
        };
        if enabled && direct.is_some() && !matches!(value, "ignore" | "pass-flow" | "auto") {
            invalid("is not a valid exception policy when midstream is enabled. Valid options are pass-flow and ignore.")?;
        }
        if direct.is_some() && !ips && value == "drop-flow" {
            invalid("is not a valid exception policy in IDS mode. See our documentation for a list of all possible values.")?;
        }
        let policy = match value {
            "auto" if ips && !enabled => Self::Drop,
            "auto" | "ignore" => Self::Ignore,
            "pass-flow" => Self::Pass,
            "bypass" => Self::Bypass,
            "drop-flow" | "drop-packet" if direct.is_none() && !ips => Self::Ignore,
            "drop-flow" => Self::Drop,
            "reject" => Self::Reject,
            "rejectboth" => Self::RejectBoth,
            "pass-packet" => Self::PassPacket,
            "drop-packet" => Self::DropPacket,
            _ => bail!("unsupported midstream policy {value}"),
        };
        if matches!(policy, Self::PassPacket | Self::DropPacket) {
            invalid("is not valid for this exception policy. See our documentation for a list of all possible values.")?;
        }
        Ok(policy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn automatic_and_explicit_policy() {
        let load = |config: &BTreeMap<_, _>, enabled, ips|
            Policy::load(config, enabled, ips, |message| bail!("{message}"));
        let mut config = BTreeMap::new();
        assert_eq!(load(&config, false, true).unwrap(), Policy::Drop);
        assert_eq!(load(&config, true, true).unwrap(), Policy::Ignore);
        config.insert("exception-policy".into(), "bypass".into());
        assert_eq!(load(&config, true, false).unwrap(), Policy::Bypass);
        config.insert("stream.midstream-policy".into(), "pass-flow".into());
        assert_eq!(load(&config, true, false).unwrap(), Policy::Pass);
        for (name, policy) in [("reject", Policy::Reject), ("rejectboth", Policy::RejectBoth)] {
            config.insert("stream.midstream-policy".into(), name.into());
            for ips in [false, true] {
                assert_eq!(load(&config, false, ips).unwrap(), policy);
            }
        }
        config.insert("stream.midstream-policy".into(), "drop-flow".into());
        assert!(load(&config, true, true).is_err());
        assert!(load(&config, false, false).is_err());
    }
}
