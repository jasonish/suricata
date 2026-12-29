//! HTTP size settings use three different numeric grammars. Validate
//! them in configuration order, before applying per-server randomness.
use super::{Body, Config};
use crate::config::{self, decimal_u32, size};
use anyhow::Result;
use std::collections::BTreeMap;
use std::hash::{BuildHasher, RandomState};

type Logging = BTreeMap<String, String>;

fn fatal<T>(cfg: &Logging, message: &str) -> Result<T> {
    config::fatal(cfg, "app-layer-htp", message)
}

fn invalid<T>(cfg: &Logging, key: &str, value: &str) -> Result<T> {
    fatal(cfg, &format!("failed to parse '{key}' from conf file - {value}."))
}

// StringParseInt8 with no length accepts a signed decimal prefix.
fn lzma_layers(cfg: &Logging, value: &str) -> Result<i8> {
    let text = value.trim_ascii_start();
    let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
    let n = digits.bytes().take_while(u8::is_ascii_digit).count();
    if n == 0 {
        config::diagnostic(cfg, "Error: byte: Invalid numeric value")?;
    } else if let Ok(layers) = text[..text.len() - digits.len() + n].parse::<i64>() {
        if let Ok(layers) = i8::try_from(layers) { return Ok(layers) }
    } else {
        config::diagnostic(cfg, "Error: byte: Numeric value out of range")?;
    }
    invalid(cfg, "lzma-enabled", value)
}

fn bytes(cfg: &Logging, key: &str, value: &str) -> Result<u32> {
    let parsed = if key == "compression-bomb-count" {
        size::size_u8(value).map(u32::from)
    } else {
        size::size_u32(value)
    };
    let Ok(n) = parsed else {
        size::diagnose(cfg, value)?;
        if key == "meta-field-limit" {
            return fatal(cfg, &format!("Error {key} from conf file - {value}.  Killing engine"))
        }
        if key.contains("-body-") {
            // This setting shares the window diagnostic in app-layer-htp.c.
            let field = if key == "response-body-decompress-layer-limit" { "response-body-inspect-window" } else { key };
            return fatal(cfg, &format!("Error parsing {field} from conf file - {value}.  Killing engine"))
        }
        return invalid(cfg, key, value)
    };
    if n == 0 {
        match key {
            "meta-field-limit" => return fatal(cfg, "Error meta-field-limit from conf file cannot be 0.  Killing engine"),
            "lzma-memlimit" | "compression-bomb-count" | "compression-bomb-limit" =>
                return fatal(cfg, &format!("'{key}' from conf file cannot be 0.")),
            _ => (),
        }
    }
    Ok(n)
}

pub(super) struct Limits {
    limit: [u32; 2],
    minimum: [u32; 2],
    window: [u32; 2],
    range: u32,
    meta: u32,
    transactions: u32,
    headers: u32,
    layers: u32,
    lzma: u32,
    memory: u32,
    bomb: u32,
    count: u8,
    micros: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            limit: [4096; 2], minimum: [32768; 2], window: [4096; 2], range: 10,
            meta: 18000, transactions: 512, headers: 1024, layers: 2, lzma: 0,
            memory: 1 << 20, bomb: 1 << 20, count: 3, micros: 100000,
        }
    }
}

impl Limits {
    pub(super) fn parse(&mut self, cfg: &Logging, key: &str, value: &str, log: &mut Vec<String>) -> Result<()> {
        let size = || bytes(cfg, key, value);
        match key {
            "request-body-limit" => self.limit[0] = size()?,
            "response-body-limit" => self.limit[1] = size()?,
            "request-body-minimal-inspect-size" => self.minimum[0] = size()?,
            "response-body-minimal-inspect-size" => self.minimum[1] = size()?,
            "request-body-inspect-window" => self.window[0] = size()?,
            "response-body-inspect-window" => self.window[1] = size()?,
            "response-body-decompress-layer-limit" => self.layers = size()?,
            "meta-field-limit" => self.meta = size()?,
            "randomize-inspection-range" => {
                let Some(range @ 0..=100) = decimal_u32(cfg, value)? else {
                    return fatal(cfg, &format!("Invalid value for randomize-inspection-range setting from conf file - \"{value}\". It should be a valid integer less than or equal to 100. Killing engine"))
                };
                self.range = range;
            }
            _ => return self.parse_decoder(cfg, key, value, log),
        }
        Ok(())
    }

    fn parse_decoder(&mut self, cfg: &Logging, key: &str, value: &str, log: &mut Vec<String>) -> Result<()> {
        let size = || bytes(cfg, key, value);
        let message = match key {
            "lzma-enabled" => {
                if let Some(enabled) = config::boolean(value) {
                    self.lzma = u32::from(enabled);
                    return Ok(())
                }
                let layers = lzma_layers(cfg, value)?;
                self.lzma = layers.max(0) as u32;
                format!("LZMA decompression layers to {}", layers as u32)
            }
            "lzma-memlimit" => {
                self.memory = size()?;
                format!("LZMA memory limit to {} bytes", self.memory)
            }
            "compression-bomb-count" => {
                self.count = size()? as u8;
                format!("compression bomb count limit to {}", self.count)
            }
            "compression-bomb-limit" => {
                self.bomb = size()?;
                format!("compression bomb limit to {} bytes", self.bomb)
            }
            "decompression-time-limit" => {
                let Some(n @ 1..=1_000_000) = decimal_u32(cfg, value)? else {
                    return invalid(cfg, key, value)
                };
                self.micros = n;
                format!("decompression time limit to {n} usec")
            }
            "max-tx" => {
                self.transactions = size()?;
                format!("max-tx limit to {} bytes", self.transactions)
            }
            "headers-limit" => {
                self.headers = size()?;
                format!("headers limit to {}", self.headers)
            }
            _ => return Ok(()),
        };
        log.push(format!("Config: app-layer-htp: Setting HTTP {message}"));
        Ok(())
    }

    pub(super) fn apply(self, cfg: &mut Config, inline: bool, randomize: bool) -> [Body; 2] {
        cfg.set_field_limit(self.meta as usize);
        cfg.set_transaction_limits(self.transactions, self.headers);
        cfg.set_decompression_layer_limit((self.layers != 0).then_some(self.layers));
        cfg.set_lzma_limits(self.memory as usize, self.lzma);
        cfg.set_decompression_limits(u64::from(self.bomb), self.count, self.micros);

        let seed = (randomize && self.range != 0).then(RandomState::new);
        let inspect_size = |i: usize, window: bool, n: u32| -> usize {
            let Some(seed) = &seed else { return n as usize };
            let sample = seed.hash_one((i, window)) as f64 / u64::MAX as f64;
            let delta = (f64::from(n) * (sample - 0.5) * f64::from(self.range) / 100.0) as i32;
            n.wrapping_add_signed(delta) as usize
        };
        [0, 1].map(|i| Body {
            limit: if self.limit[i] == 0 { usize::MAX } else { self.limit[i] as usize },
            minimum: inspect_size(i, false, self.minimum[i]),
            window: inspect_size(i, true, self.window[i]),
            inline,
        })
    }
}
