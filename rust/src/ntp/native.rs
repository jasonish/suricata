//! NTP messages and numeric rule tests.
#[allow(clippy::module_inception)]
#[path = "message.rs"]
pub(crate) mod ntp;
#[cfg(test)]
mod request;

pub(crate) mod detect {
    use super::ntp::Message;
    use crate::uint::{detect_match_uint, detect_parse_uint, detect_parse_uint_enum, DetectUintData};
    use anyhow::{Context, Result};
    use suricata_derive::EnumStringU8;

    pub(crate) enum Field {
        Version(DetectUintData<u8>),
        Mode(DetectUintData<u8>),
        Stratum(DetectUintData<u8>),
    }

    impl Field {
        pub fn parse(key: &str, value: &str) -> Result<Option<Self>> {
            Ok(Some(match key {
                "ntp.version" => Self::Version(detect_parse_uint(value).ok().context("invalid NTP version")?.1),
                "ntp.mode" => Self::Mode(detect_parse_uint_enum::<u8, NTPMode>(value).context("invalid NTP mode")?),
                "ntp.stratum" => Self::Stratum(detect_parse_uint(value).ok().context("invalid NTP stratum")?.1),
                _ => return Ok(None),
            }))
        }

        pub fn matches(&self, msg: &Message) -> bool {
            match self {
                Self::Version(test) => detect_match_uint(test, msg.version),
                Self::Mode(test) => detect_match_uint(test, msg.mode),
                Self::Stratum(test) => detect_match_uint(test, msg.stratum),
            }
        }
    }

    include!("mode.rs");
}
