//! The socket sees the same budgets as the active workers. A queued
//! capture creates fresh file state and inherits the most recent limits.
use crate::config::size::byte_size;
use crate::hostbits::Table;
use crate::memory::Pool;
use crate::ranges::Shared;
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::sync::{Arc, atomic::{AtomicU64, Ordering}};

const NAMES: [&str; 9] = ["stream", "stream-reassembly", "flow", "applayer-proto-http",
    "applayer-proto-http-byterange", "defrag", "ippair", "host", "ftp"];
const NOT_FOUND: &str = "Memcap value not found. Use 'memcap-list' to show all";

pub(super) struct Limits {
    sessions: Pool,
    streams: Pool,
    flows: Pool,
    flow_floor: usize,
    defrag: Pool,
    defrag_floor: usize,
    ftp: Arc<AtomicU64>,
    http: Shared,
    overrides: [Option<usize>; 2],
}

fn format(bytes: usize) -> String {
    if bytes == 0 { return "unlimited".into() }
    if bytes >= 1 << 30 { format!("{}gb", bytes >> 30) }
    else if bytes >= 1 << 20 { format!("{}mb", bytes >> 20) }
    else { format!("{}kb", bytes >> 10) }
}

impl Limits {
    pub(super) fn new(policy: &crate::flow::Policy, http: Shared) -> Self {
        Self { sessions: policy.stream_memory.clone(), streams: policy.reassembly_memory.clone(),
            flows: policy.flow_memory.clone(), flow_floor: policy.flow_initial(),
            defrag: policy.defrag_memory.clone(), defrag_floor: policy.defrag.reserved(),
            ftp: policy.ftp_failures.clone(), http, overrides: [None; 2] }
    }

    pub(super) fn attach(&mut self, http: Shared) -> Result<()> {
        if let Some(limit) = self.overrides[0] {
            http.budget.set_limit(limit).map_err(|_| anyhow::anyhow!("HTTP limit below current usage"))?;
        }
        if let Some(limit) = self.overrides[1] {
            http.set_limit(limit).map_err(|_| anyhow::anyhow!("range limit below table size"))?;
        }
        self.http = http;
        Ok(())
    }

    pub(super) fn ftp(&self) -> u64 { self.ftp.load(Ordering::Relaxed) }

    fn pool(&self, index: usize) -> Option<(&Pool, usize)> {
        match index {
            0 => Some((&self.sessions, 0)),
            1 => Some((&self.streams, 0)),
            2 => Some((&self.flows, self.flow_floor)),
            5 => Some((&self.defrag, self.defrag_floor)),
            _ => None,
        }
    }

    fn show(&self, index: usize, hosts: &Table) -> String {
        let bytes = if let Some((pool, _)) = self.pool(index) {
            match pool.limit() { usize::MAX => 0, value => value }
        } else {
            match index {
                3 => self.http.budget.stats().1,
                4 => self.http.memory().memcap as usize,
                6 | 7 => hosts.memory()[usize::from(index == 6)].memcap as usize,
                8 => self.ftp() as usize,
                _ => unreachable!(),
            }
        };
        format(bytes)
    }

    fn update(&mut self, index: usize, value: usize, hosts: &Table) -> Result<(), usize> {
        if let Some((pool, floor)) = self.pool(index) {
            if value <= floor && floor != 0 { return Err(pool.used().max(floor)) }
            return pool.set_limit(value)
        }
        match index {
            3 | 4 => {
                if index == 3 { self.http.budget.set_limit(value)?; }
                else { self.http.set_limit(value)?; }
                self.overrides[index - 3] = Some(value);
                Ok(())
            }
            6 | 7 => hosts.set_limit(index == 6, value),
            // The reference socket exposes FTPMemcapGlobalCounter, the
            // refusal counter. The independent FTP config limit stays put.
            8 => {
                if self.ftp.fetch_max(value as u64, Ordering::Relaxed) >= value as u64 {
                    return Err(0)
                }
                Ok(())
            }
            _ => unreachable!(),
        }
    }

    pub(super) fn command(&mut self, cmd: &str, args: &Value, hosts: &Table) -> Result<Value> {
        if cmd == "memcap-list" {
            return Ok(Value::Array(NAMES.iter().enumerate().map(|(i, name)|
                json!({"name":name, "value":self.show(i, hosts)})).collect()))
        }
        let set = cmd == "memcap-set";
        let name = args["config"].as_str().context(if set { "memcap key is not a string" }
            else { "memcap name is not a string" })?;
        let index = NAMES.iter().position(|&n| n == name);
        if !set { return Ok(json!({"value": self.show(index.context(NOT_FOUND)?, hosts)})) }
        let text = args["memcap"].as_str().context("memcap value is not a string")?;
        let value = byte_size(text).map_err(|_|
            anyhow::anyhow!("error parsing memcap specified, value not changed"))?;
        let index = index.context(NOT_FOUND)?;
        ensure!(value != 0 || matches!(index, 0 | 1 | 3 | 4),
            "Unlimited value is not allowed for '{name}'");
        if let Err(used) = self.update(index, value, hosts) {
            let detail = if used != 0 { format!(": {}", format(used)) } else { String::new() };
            bail!("memcap value specified for '{name}' is less than the memory in use{detail}")
        }
        let suffix = if value == 0 { "(unlimited)" } else { "" };
        Ok(json!(format!("memcap value for '{name}' updated: {value} {suffix}")))
    }
}

#[test]
fn sizes_follow_the_socket_unit_and_rounding_rules() {
    assert_eq!(format(0), "unlimited");
    assert_eq!(format(1023), "0kb");
    assert_eq!(format(2047), "1kb");
    assert_eq!(format(1_900_000), "1mb");
    assert_eq!(format(2 << 30), "2gb");
}
