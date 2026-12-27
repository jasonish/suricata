//! Dataset commands act on the active ruleset. Clone the selected set
//! under the registry lock, then release it before taking the value lock.
use super::{Kind, Set, Values};
use crate::rules::Report;
use anyhow::{bail, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::Value;
use std::sync::Arc;

fn find(reports: &[Report], name: &str, kind: Kind) -> Result<Arc<Set>> {
    for report in reports {
        let sets = report.datasets.0.read().map_err(|_| anyhow::anyhow!("dataset registry poisoned"))?;
        if let Some(set) = sets.get(&name.to_ascii_lowercase()) {
            if set.kind == kind { return Ok(set.clone()) }
            break
        }
    }
    bail!("set not found or wrong type")
}

fn decode(kind: Kind, value: &str) -> Option<Vec<u8>> {
    if value.is_empty() { return None }
    if kind == Kind::String {
        if value.len() > u16::MAX as usize { return None }
        STANDARD.decode(value).ok().filter(|v| !v.is_empty())
    } else {
        kind.decode(value).ok()
    }
}

fn context(text: &str) -> Option<Value> {
    if text.len() > 1024 { return None }
    let value = serde_json::from_str(text).ok()?;
    match value {
        Value::Null | Value::Bool(_) => None,
        _ => Some(value),
    }
}

impl Values {
    fn clear(&mut self) {
        // THash retains cleared entries on its spare queue. Return the
        // variable key/context bytes but keep the reusable slots charged.
        self.spares += self.map.len();
        self.used = self.rows * 64 + self.spares * self.slot;
        self.map.clear();
        self.context.clear();
        self.order.clear();
        self.next = 0;
    }
}

pub(crate) fn command(reports: &[Report], cmd: &str, args: &Value) -> Result<Value> {
    let name = args["setname"].as_str().context("setname is not a string")?;
    let ty = args["settype"].as_str().context("settype is not a string")?;
    let data = if cmd == "dataset-clear" { "" } else {
        args["datavalue"].as_str().context("datavalue is not string")?
    };
    // The socket uses "ip" for the dual-stack type. The additional
    // rule keyword spelling "ipv6" is not a control protocol type.
    let ty = ty.to_ascii_lowercase();
    ensure!(ty != "ipv6", "unknown settype");
    let kind = Kind::parse(&ty).context("unknown settype")?;
    let set = find(reports, name, kind)?;
    let key = decode(kind, data);
    let mut values = set.values.lock().map_err(|_| anyhow::anyhow!("dataset lock poisoned"))?;
    Ok(Value::from(match cmd {
        "dataset-clear" => {
            values.clear();
            "dataset cleared"
        }
        "dataset-lookup" => {
            ensure!(key.is_some_and(|v| values.touch(&v)), "item not found in set");
            "item found in set"
        }
        "dataset-remove" => {
            ensure!(key.is_some_and(|v| values.remove(&v)), "failed to remove data");
            values.used -= values.slot;
            "data removed"
        }
        "dataset-add" | "dataset-add-json" => {
            let error = "failed to add data";
            let key = key.context(error)?;
            let json = match (cmd, args["datajson"].as_str()) {
                ("dataset-add-json", Some(text)) => Some(context(text).context(error)?),
                _ => None,
            };
            if values.put_context(&key, 0, true, json).context(error)? {
                "data added"
            } else {
                "data already in set"
            }
        }
        _ => bail!("Unknown command"),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::dataset::Registry;
    use serde_json::json;

    #[test]
    fn live_entries_share_context_quota_and_state_with_the_rule() {
        let mut registry = Registry::default();
        let test = registry.compile("dataset", "isset,example,type string", std::path::Path::new("."), &Default::default()).unwrap();
        let report = Report { datasets: registry.sets, ..Default::default() };
        let reports = [report];
        let set = find(&reports, "EXAMPLE", Kind::String).unwrap();
        let before = set.values.lock().unwrap().used;
        let mut args = json!({"setname":"example","settype":"String","datavalue":"YQBi","datajson":"{\"code\":9}"});
        assert_eq!(command(&reports, "dataset-add-json", &args).unwrap(), "data added");
        assert!(test.matches(b"a\0b"));
        assert_eq!(test.context(b"a\0b"), Some(json!({"code":9})));
        assert!(set.values.lock().unwrap().used > before);
        args["datajson"] = json!("{\"code\":10}");
        assert_eq!(command(&reports, "dataset-add-json", &args).unwrap(), "data already in set");
        assert_eq!(test.context(b"a\0b"), Some(json!({"code":9})));
        command(&reports, "dataset-clear", &args).unwrap();
        assert!(!test.matches(b"a\0b"));
        assert_eq!(set.values.lock().unwrap().used, before);
        args["datajson"] = json!("{} ".repeat(350));
        assert!(command(&reports, "dataset-add-json", &args).is_err());
        assert!(!test.matches(b"a\0b"));
        assert!(test.context(b"a\0b").is_none());
    }

    #[test]
    fn configured_without_a_signature_survives_compatible_reload() {
        let config = [("datasets.hosts.type".into(), "ipv4".into())].into();
        let old = Registry::configured(&config).unwrap();
        let prior = [Report { datasets: old.sets, ..Default::default() }];
        let args = json!({"setname":"hosts","settype":"ipv4","datavalue":"192.0.2.1"});
        command(&prior, "dataset-add", &args).unwrap();
        let mut next = Registry::configured(&config).unwrap();
        let mut test = next.compile("dataset", "isset,hosts", std::path::Path::new("."), &config).unwrap();
        next.sets.reuse(&prior[0].datasets).unwrap();
        test.rebind();
        assert!(test.matches(&[192, 0, 2, 1]));
        command(&prior, "dataset-remove", &args).unwrap();
        assert!(!test.matches(&[192, 0, 2, 1]));
    }
}
