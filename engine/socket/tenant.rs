//! Load requested tenants before publishing a routing table and its rule
//! groups together. The coordinator sends one generation to each worker.
use super::{BTreeMap, Control, PathBuf, Value};
use crate::rules::Report;
use crate::tunnels::{self, Settings};
use anyhow::{bail, ensure, Context, Result};
use std::sync::Arc;

type Config = BTreeMap<String, String>;

pub(crate) struct Tenants {
    sources: BTreeMap<u32, PathBuf>,
    routes: Arc<Settings>,
    strict: Option<String>,
    next_loader: usize,
    config: Config,
}

fn tenant_id(args: &Value) -> Result<u32> {
    let number = args["id"].as_i64().context("id is not an integer")?;
    u32::try_from(number).context("tenant_id is not a uint32")
}

fn handler(routes: &mut Settings, args: &Value, add: bool) -> Result<&'static str> {
    let id = tenant_id(args)?;
    let kind = args["htype"].as_str().context("command is not a string")?;
    let number = args.get("hargs").map(|v| v.as_i64().context("hargs not a number")).transpose()?;
    let error = if add { "handler setup failure" } else { "handler unregister failure" };
    let vlan = match kind {
        "pcap" => None,
        "vlan" => {
            let arg = number.filter(|&v| v >= 0).context("vlan requires argument")?;
            Some(u16::try_from(arg).context("vlan argument out of range")?)
        }
        _ => bail!(error),
    };
    ensure!(routes.handler(id, vlan, add), error);
    Ok(if add { "handler added" } else { "handler removed" })
}

impl Tenants {
    pub(crate) fn new(config: &Config, routes: &Settings, strict: Option<&str>) -> Result<Option<Self>> {
        if !crate::config::flag(config, "multi-detect.enabled", false) { return Ok(None) }
        let sources: BTreeMap<_, _> = tunnels::tenant_files(config, false)?.into_iter()
            .filter(|(id, _)| routes.registered(*id)).collect();
        Ok(Some(Self {
            // conf-get uses the original YAML. Tenant loads need the
            // resolved logging destinations, levels and overrides.
            config: config.iter().filter(|(k, _)| k.starts_with("logging.") ||
                k.starts_with("multi-detect.") || k.as_str() == "default-log-dir")
                .map(|(k, v)| (k.clone(), v.clone())).collect(),
            next_loader: sources.len() % routes.loaders.max(1),
            sources,
            routes: Arc::new(routes.clone()),
            strict: strict.map(str::to_owned),
        }))
    }

    pub(super) fn command(&mut self, cmd: &str, args: &Value,
                         control: &mut Control) -> Result<Value> {
        ensure!(control.delayed.is_none(), "initial rule load is in progress");
        let mut routes = self.routes.clone();
        let mut sources = self.sources.clone();
        let mut reports = control.reports.to_vec();
        let mut changes = Vec::new();
        let mut removed = None;
        let loader = crate::rules::Loader { analysis: None, firewall: control.firewall.is_some(),
            strict: self.strict.as_deref(), fatal: true, strict_thresholds: true, config_test: false, keywords: control.keywords };
        let mut pending = Vec::new();
        let mut failure = "reload tenants failed";
        let mut load = |id: u32, path: &PathBuf, error: &'static str| -> Result<()> {
            let vars = tunnels::tenant_config(&self.config, id, path)
                .context(if cmd == "register-tenant" { "failed to load yaml" } else { error })?;
            ensure!(id != 0 && id != u32::MAX, error);
            let slot = if cmd == "register-tenant" {
                // Even a duplicate consumes a queue slot. A YAML failure
                // above is rejected before it reaches any loader.
                let current = self.next_loader;
                self.next_loader = (current + 1) % self.routes.loaders.max(1);
                current
            } else {
                ensure!(self.sources.contains_key(&id), error);
                control.reports.iter().find(|r| r.id == id).context(error)?.loader_id
            };
            pending.push((slot, id, vars));
            failure = error;
            Ok(())
        };
        let message = match cmd {
            "register-tenant-handler" | "unregister-tenant-handler" =>
                handler(Arc::make_mut(&mut routes), args, cmd == "register-tenant-handler")?,
            "register-tenant" | "reload-tenant" => {
                let add = cmd == "register-tenant";
                let id = tenant_id(args)?;
                let path = match args.get("filename") {
                    None if !add => sources.get(&id).context("reload tenant failed")?.clone(),
                    arg => {
                        let path = PathBuf::from(arg.and_then(Value::as_str).context("command is not a string")?);
                        ensure!(path.exists(), "file does not exist");
                        path
                    }
                };
                load(id, &path, if add { "adding tenant failed" } else { "reload tenant failed" })?;
                sources.insert(id, path);
                if add { Arc::make_mut(&mut routes).activate(id, true); }
                if add { "adding tenant succeeded" } else { "reloading tenant succeeded" }
            }
            "reload-tenants" => {
                for report in control.reports.iter().filter(|r| r.id != 0) {
                    let path = sources.get(&report.id).context("reload tenants failed")?;
                    load(report.id, path, "reload tenants failed")?;
                }
                "reloading tenants succeeded"
            }
            "unregister-tenant" => {
                let id = tenant_id(args)?;
                sources.remove(&id).context("tenant detect engine not found")?;
                reports.retain(|r| r.id != id);
                Arc::make_mut(&mut routes).activate(id, false);
                removed = Some(id);
                "removing tenant succeeded"
            }
            _ => bail!("Unknown command"),
        };
        let previous = (cmd != "register-tenant").then_some(control.rules.as_ref());
        let loaded = loader.batch(pending, &control.reports, previous).context(failure)?;
        for (group, report) in loaded {
            changes.push((report.id, group));
            reports.retain(|r: &Report| r.id != report.id);
            reports.insert(0, report);
        }
        ensure!(routes.has_selector(), "couldn't apply settings");
        control.signals.output_datasets.publish(&reports)?;
        control.rules = control.rules.tenants(routes.clone(), changes, removed);
        control.reports = reports.into();
        self.sources = sources;
        self.routes = routes;
        Ok(Value::from(message))
    }
}
