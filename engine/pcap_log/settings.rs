//! Parse PCAP output settings in startup order. Invalid compression
//! disables this output unless initialization errors are fatal.
use super::{Logger, Mode, Worker, Writer};
use crate::config::{self, diagnostic};
use anyhow::Result;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

type Config = BTreeMap<String, String>;

pub(super) fn error<T>(cfg: &Config, reason: &str) -> Result<T> {
    diagnostic(cfg, &format!("Error: log-pcap: {reason}"))?;
    Err(crate::Reported(reason.to_owned()).into())
}

fn size(cfg: &Config, value: Option<&str>) -> Result<usize> {
    let Some(value) = value else { return Ok(100 * 1024 * 1024) };
    let Ok(size) = config::size::byte_size(value) else {
        config::size::diagnose(cfg, value)?;
        return error(cfg, &format!("Failed to initialize pcap output, invalid limit: {value}"))
    };
    if size < 4096 {
        diagnostic(cfg, &format!("Info: log-pcap: pcap-log \"limit\" value of {size} assumed to be pre-1.2 style: setting limit to {size}mb"))?;
        return Ok(size * 1024 * 1024)
    }
    if size < 4 * 1024 * 1024 {
        return error(cfg, "Fail to initialize pcap-log output, limit less than allowed minimum of 4194304 bytes.")
    }
    Ok(size)
}

fn ring_limit(cfg: &Config, value: Option<&str>) -> Result<usize> {
    let Some(value) = value else { return Ok(0) };
    let text = value.trim_ascii_start();
    let Ok(count) = text.parse::<u32>() else {
        let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
        let len = digits.bytes().take_while(u8::is_ascii_digit).count();
        if len != 0 && len < digits.len() {
            diagnostic(cfg, "Error: byte: Extra characters following numeric value")?;
        }
        return error(cfg, &format!("Failed to initialize pcap-log output, invalid number of files limit: {value}"))
    };
    if count == 0 {
        return error(cfg, "Failed to initialize pcap-log output, limit less than allowed minimum.")
    }
    Ok(count as usize)
}

fn filename(cfg: &Config, name: &str, multi: bool) -> Result<()> {
    if name.len() > 512 {
        return error(cfg, "invalid filename option. Max filename-length: 512")
    }
    if multi && !name.contains('%') {
        return error(cfg, "Invalid filename for multimode. Need at least one %-sign option")
    }
    // The reference stores a literal and substitution per token, then
    // one optional trailing literal, in an array of nine parts.
    for (i, token) in name.split('%').skip(1).enumerate() {
        if i >= 4 { return error(cfg, "invalid filename option. Max 2 %-sign options") }
        if !token.starts_with(['n', 't', 'i']) {
            return error(cfg, "invalid filename option. Valid %-sign options: %n, %i and %t")
        }
    }
    Ok(())
}

impl Logger {
    pub(crate) fn load(dir: &Path, cfg: &Config, index: usize) -> Result<Option<Self>> {
        let prefix = format!("outputs.{index}.");
        let get = |key: &str| cfg.get(&format!("{prefix}pcap-log.{key}")).map(String::as_str);
        let limit = size(cfg, get("limit"))?;
        let mode = get("mode").unwrap_or("normal");
        let multi = match mode.to_ascii_lowercase().as_str() {
            "multi" => true,
            "normal" => false,
            _ => return error(cfg, &format!("log-pcap: invalid mode \"{mode}\". Valid options: \"normal\"or \"multi\" mode ")),
        };
        let directory = get("dir").map_or_else(|| dir.to_owned(), |v| dir.join(v));
        let display = crate::input_files::name(&directory);
        if get("dir").is_some() && !directory.exists() {
            return error(cfg, &format!("The dir directory \"{display}\" supplied doesn't exist. Shutting down the engine"))
        }
        diagnostic(cfg, &format!("Info: log-pcap: Using log dir {display}"))?;
        let compression = get("compression").unwrap_or("none");
        let compressed = match compression {
            "none" => false,
            "lz4" if suricata_lz4::available() => {
                // The reference parses the level but starts each LZ4
                // frame with default preferences even after a parse error.
                config::child_integer(cfg, &prefix, Some("pcap-log"), None, "lz4-level")?;
                true
            }
            _ => {
                let reason = if compression == "lz4" {
                    "lz4 compression was selected in pcap-log, but suricata was not compiled with lz4 support.".to_owned()
                } else {
                    format!("Unsupported pcap-log compression format: {compression}")
                };
                diagnostic(cfg, &format!("Error: log-pcap: {reason}"))?;
                config::outputs::init_failure(cfg, "output module \"pcap-log\": setup failed")?;
                return Ok(None)
            }
        };
        diagnostic(cfg, &format!("Info: log-pcap: Selected pcap-log compression method: {compression}"))?;
        let conditional = get("conditional").unwrap_or("all");
        let mode = match conditional.to_ascii_lowercase().as_str() {
            "all" => Mode::All,
            "alerts" => Mode::Alerts,
            "tag" => Mode::Tag,
            _ => return error(cfg, &format!("log-pcap: invalid conditional \"{conditional}\". Valid options: \"all\", \"alerts\", or \"tag\" mode ")),
        };
        diagnostic(cfg, &format!("Info: log-pcap: Selected pcap-log conditional logging: {conditional}"))?;
        let name = get("filename").unwrap_or("pcaplog");
        filename(cfg, name, multi)?;
        let basename = directory.join(name);
        if basename.file_name().is_none() { return error(cfg, "missing pcap-log filename") }
        let method = if multi { "multi" } else { "normal" };
        diagnostic(cfg, &format!("Info: log-pcap: using {method} logging"))?;
        let max_files = ring_limit(cfg, get("max-files"))?;
        let format = get("ts-format").unwrap_or("sec");
        let micros = match format.to_ascii_lowercase().as_str() {
            "usec" => true,
            "sec" => false,
            _ => return error(cfg, &format!("log-pcap ts_format specified {format} is invalid must be \"sec\" or \"usec\"")),
        };
        let Some(use_stream_depth) = config::boolean(get("use-stream-depth").unwrap_or("no")) else {
            return error(cfg, "log-pcap use_stream_depth specified is invalid must be")
        };
        let Some(honor_pass_rules) = config::boolean(get("honor-pass-rules").unwrap_or("no")) else {
            return error(cfg, "log-pcap honor-pass-rules specified is invalid")
        };
        let writer = Writer::new(basename, multi, compressed, micros, limit, max_files,
            get("bpf-filter").map(str::to_owned));
        Ok(Some(Worker { writer: Arc::new(Mutex::new(writer)), use_stream_depth,
            honor_pass_rules, mode, timing: None, order: index, active: None, opened: None, failure: None }.start()))
    }
}
