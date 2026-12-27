//! ONC RPC call header tests operate on individual TCP or UDP packets.
use crate::decode::Protocol;
use anyhow::{ensure, Context, Result};

pub(super) struct Call {
    program: u32,
    version: Option<u32>,
    procedure: Option<u32>,
}

fn number(value: &str) -> Result<u32> {
    ensure!(value.len() <= 10 && value.bytes().all(|b| b.is_ascii_digit()), "invalid RPC number");
    Ok(value.parse()?)
}

impl Call {
    pub fn parse(value: &str) -> Result<Self> {
        let mut fields = value.split(',').map(str::trim);
        let program = number(fields.next().context("missing RPC program")?)?;
        let mut optional = || fields.next().filter(|&s| s != "*").map(number).transpose();
        let version = optional()?;
        let procedure = optional()?;
        ensure!(fields.next().is_none(), "extra RPC field");
        Ok(Self { program, version, procedure })
    }

    pub fn matches(&self, proto: Protocol, data: &[u8]) -> bool {
        let call = match proto {
            Protocol::Tcp if data.len() >= 28 => &data[4..],
            Protocol::Udp if data.len() >= 24 => data,
            _ => return false,
        };
        let field = |n: usize| u32::from_be_bytes(call[n..n + 4].try_into().unwrap());
        field(4) == 0 && field(12) == self.program &&
            self.version.is_none_or(|v| v == field(16)) &&
            self.procedure.is_none_or(|v| v == field(20))
    }
}

#[cfg(test)]
mod legacy;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn program_version_and_procedure() {
        let call = Call::parse("111,222,333").unwrap();
        assert_eq!((call.program, call.version, call.procedure), (111, Some(222), Some(333)));
        let bytes: Vec<u8> = [24_u32, 1, 0, 2, 111, 222, 333].into_iter()
            .flat_map(u32::to_be_bytes).collect();
        for rule in ["111,*,333", "111,222,*", "111,*,*", "111, 222", "111"] {
            let rule = Call::parse(rule).unwrap();
            assert!(rule.matches(Protocol::Tcp, &bytes));
            assert!(rule.matches(Protocol::Udp, &bytes[4..]));
            assert!(!rule.matches(Protocol::Tcp, &bytes[..27]));
            assert!(!rule.matches(Protocol::Udp, &bytes[5..]));
        }
        for rule in ["111,33", "111,*,3", "1", "111,222,334"] {
            assert!(!Call::parse(rule).unwrap().matches(Protocol::Tcp, &bytes));
        }
        let mut reply = bytes;
        reply[11] = 1;
        assert!(!call.matches(Protocol::Tcp, &reply));
    }

    #[test]
    fn malformed_fields() {
        for arg in ["", "*", "111,aaa,*", "1,,3", "1,2,3,4", "4294967296", "1,-1"] {
            assert!(Call::parse(arg).is_err(), "{arg}");
        }
    }
}
