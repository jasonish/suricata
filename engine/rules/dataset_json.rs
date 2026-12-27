//! Single-key dataset entries with optional structured alert context.
use super::{Values, LIMIT};
use anyhow::{bail, ensure, Context, Result};
use serde_json::Value;
use std::{io::Read, net::IpAddr, path::Path};

#[derive(Clone, Copy, Default, PartialEq)]
pub(super) enum Kind { #[default] String, Ip, Ipv4, Md5, Sha256 }

impl Kind {
    pub fn parse(value: &str) -> Result<Self> {
        Ok(match value {
            "string" => Self::String,
            "ip" | "ipv6" => Self::Ip,
            "ipv4" => Self::Ipv4,
            "md5" => Self::Md5,
            "sha256" => Self::Sha256,
            _ => bail!("invalid dataset type {value}"),
        })
    }

    pub fn address(self, addr: IpAddr) -> Option<Vec<u8>> {
        match (self, addr) {
            (Self::Ipv4, IpAddr::V4(ip)) => Some(ip.octets().to_vec()),
            (Self::Ip, IpAddr::V4(ip)) => Some(ip.to_ipv6_mapped().octets().to_vec()),
            (Self::Ip, IpAddr::V6(ip)) => Some(ip.octets().to_vec()),
            _ => None,
        }
    }

    pub fn decode(self, value: &str) -> Result<Vec<u8>> {
        match self {
            Self::String => Ok(value.as_bytes().to_vec()),
            Self::Ip | Self::Ipv4 => self.address(value.parse()?).context("invalid dataset IP"),
            Self::Md5 | Self::Sha256 => {
                ensure!(value.len() == if self == Self::Md5 { 32 } else { 64 }, "invalid digest length");
                Ok(hex::decode(value)?)
            }
        }
    }
}

#[derive(Default, PartialEq)]
pub(super) struct Json {
    pub format: String,
    pub key: String,
    pub array: String,
    pub remove: bool,
}

fn nested<'a>(value: &'a mut Value, path: &str) -> Option<&'a mut Value> {
    path.split('.').try_fold(value, |node, field| node.get_mut(field))
}

impl Json {
    pub fn load(&self, path: &Path, name: &str, mut values: Values) -> Result<Values> {
        let mut input = Vec::new();
        std::fs::File::open(path)?.take(LIMIT as u64 + 1).read_to_end(&mut input)?;
        ensure!(input.len() <= LIMIT, "JSON dataset too large");
        ensure!(!self.key.is_empty(), "missing value_key");
        let kind = values.kind;
        let mut add = |mut entry: Value| -> Result<()> {
            let (prefix, key) = self.key.rsplit_once('.').unwrap_or(("", &self.key));
            let parent = if prefix.is_empty() { &mut entry } else {
                let Some(node) = nested(&mut entry, prefix) else { return Ok(()) };
                node
            };
            let Some(value) = parent.get(key) else { return Ok(()) };
            let value = value.as_str()
                .with_context(|| format!("dataset: {name} failed to get value because it is not a string"))?;
            let data = kind.decode(value)?;
            // The reference removes a literal top-level key, including any dots.
            if self.remove { entry.as_object_mut().context("expected dataset object")?.remove(&self.key); }
            values.put_context(&data, 0, false, Some(entry))?;
            Ok(())
        };
        match self.format.as_str() {
            "json" => {
                let mut root: Value = serde_json::from_slice(&input).context("can't load JSON")?;
                let entries = if self.array.is_empty() { &mut root } else {
                    nested(&mut root, &self.array).context("missing array_key")?
                };
                for entry in entries.as_array_mut().context("expected JSON dataset array")?.drain(..) {
                    add(entry)?;
                }
            }
            "ndjson" => {
                ensure!(self.array.is_empty(), "array_key requires JSON");
                for line in input.split(|&b| b == b'\n') {
                    if !line.iter().all(u8::is_ascii_whitespace) {
                        add(serde_json::from_slice(line).context("can't load JSON")?)?;
                    }
                }
            }
            _ => bail!("invalid dataset format"),
        }
        Ok(values)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_dataset_keys() {
        let bytes = Kind::Ip.decode("192.0.2.1").unwrap();
        assert_eq!(bytes, Kind::Ip.decode("::ffff:192.0.2.1").unwrap());
        assert_eq!(Kind::Ipv4.decode("192.0.2.1").unwrap(), [192, 0, 2, 1]);
        assert!(Kind::Ipv4.decode("::1").is_err());
        assert!(Kind::Md5.decode("1234").is_err());
        assert!(Kind::Sha256.decode(&"gg".repeat(32)).is_err());
    }
}
