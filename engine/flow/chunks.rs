//! Per-engine stream inspection window sizes, indexed by direction.
use anyhow::Result;
use std::collections::BTreeMap;
use std::hash::{BuildHasher, RandomState};

use crate::config::{boolean, size::size_u16};

pub(super) fn load(config: &BTreeMap<String, String>, random: bool) -> Result<[usize; 2]> {
    let get = |key| config.get(&format!("stream.reassembly.{key}")).map(String::as_str);
    let parse = |key, fallback| -> Result<u16> {
        let Some(value) = get(key) else { return Ok(fallback) };
        if let Ok(n) = size_u16(value) { return Ok(n) }
        crate::config::size::diagnose(config, value)?;
        crate::config::fatal(config, "stream-tcp", &format!(
            "Error parsing stream.reassembly.{key} from conf file - {value}.  Killing engine"))
    };
    // Choose two independent sizes at startup, shared by all workers.
    // --no-random makes RandomGet return zero in the reference, which
    // differs from disabling randomize-chunk-size altogether.
    let vary = get("randomize-chunk-size").map_or(!cfg!(test), |s| boolean(s) == Some(true));
    let range = if vary { parse("randomize-chunk-range", 10)? } else { 0 };
    if range >= 100 {
        return crate::config::fatal(config, "stream-tcp",
            "stream.reassembly.randomize-chunk-range must be lower than 100")
    }
    let seed = (random && range > 0).then(RandomState::new);
    let chunk = |key| -> Result<usize> {
        let n = parse(key, 2560)?;
        let sample = seed.as_ref().map_or(0.0, |rng| rng.hash_one(key) as f64 / u64::MAX as f64);
        let delta = (f64::from(n) * (sample - 0.5) * f64::from(range) / 100.0) as i32;
        // The configured fields in stream_config are unsigned 16-bit.
        Ok(usize::from((i32::from(n) + delta) as u16))
    };
    Ok([chunk("toserver-chunk-size")?, chunk("toclient-chunk-size")?])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_range_is_used_only_when_enabled() {
        let mut c = BTreeMap::from([
            ("stream.reassembly.toserver-chunk-size".into(), "1 KiB".into()),
            ("stream.reassembly.toclient-chunk-size".into(), "2.5kb".into()),
            ("stream.reassembly.randomize-chunk-size".into(), "yes".into()),
        ]);
        assert_eq!(load(&c, false).unwrap(), [973, 2432]);
        let [ts, tc] = load(&c, true).unwrap();
        assert!((973..=1075).contains(&ts) && (2432..=2688).contains(&tc));
        c.insert("stream.reassembly.randomize-chunk-range".into(), "0".into());
        assert_eq!(load(&c, true).unwrap(), [1024, 2560]);
        c.insert("stream.reassembly.randomize-chunk-range".into(), "100".into());
        assert!(load(&c, false).is_err());
        c.insert("stream.reassembly.randomize-chunk-size".into(), "no".into());
        assert_eq!(load(&c, true).unwrap(), [1024, 2560]);
        for invalid in ["-1", "65535.1", "64kb", "bad"] {
            c.insert("stream.reassembly.toserver-chunk-size".into(), invalid.into());
            assert!(load(&c, false).is_err());
        }
    }
}
