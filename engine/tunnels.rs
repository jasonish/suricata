//! Directed IPv4 tunnel lookup and selection of tenant rule groups.
use anyhow::{ensure, Context, Result};
use std::{collections::{BTreeMap, BTreeSet}, net::{IpAddr, Ipv4Addr}, path::{Path, PathBuf}};

type Config = BTreeMap<String, String>;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Session { Erspan(u8, u16), Vxlan(u32) }

#[derive(Clone, Copy, PartialEq, Eq)]
enum Selector { Direct, Vlan, Tunnel, Device }

#[derive(Clone, Default)]
pub struct Settings {
    pub(crate) loaders: usize,
    selector: Option<Selector>,
    devices: BTreeMap<String, u32>,
    direct: Option<u32>,
    tenants: BTreeSet<u32>,
    ids: BTreeMap<(Ipv4Addr, Ipv4Addr, Session), u32>,
    mappings: BTreeMap<u32, u32>,
}

fn enabled(config: &Config, key: &str) -> bool {
    config.get(key).is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "yes" | "true" | "on" | "1"))
}

pub fn use_default(config: &Config) -> bool {
    !enabled(config, "multi-detect.enabled") || enabled(config, "multi-detect.default")
}

fn entries<'a>(config: &'a Config, section: &'a str) -> impl Iterator<Item = usize> + 'a {
    config.keys().filter_map(move |key| key.strip_prefix(section)?.split_once('.')?.0.parse().ok())
        .collect::<std::collections::BTreeSet<_>>().into_iter()
}

type TenantFiles = Vec<(u32, PathBuf)>;

fn reported(config: &Config, message: String) -> anyhow::Error {
    match crate::config::diagnostic(config, &message) {
        Ok(()) => crate::Reported(message).into(),
        Err(err) => err,
    }
}

fn setup_error(config: &Config, cause: Option<&str>) -> anyhow::Error {
    let detail = cause.map_or_else(String::new, |msg| format!("Error: detect: {msg}\n"));
    reported(config, format!("{detail}Error: suricata: initializing multi-detect detection engine contexts failed."))
}

impl Settings {
    pub fn load(config: &Config, fatal: bool, queued: bool, devices: &[&str]) -> Result<(Self, TenantFiles)> {
        let mut count = 0;
        if enabled(config, "multi-detect.enabled") {
            let loaders = crate::config::integer_or(config, "multi-detect.loaders", 4)?;
            if !(1..=1024).contains(&loaders) {
                return Err(reported(config, format!("Error: detect: invalid multi-detect.loaders setting {loaders}")))
            }
            count = loaders as usize;
            crate::logging::write(config, &format!("Info: detect: using {count} detect loader threads"))?;
            if let Some(selector) = config.get("multi-detect.selector") {
                crate::logging::write(config, &format!("Config: detect: multi-tenant selector type {selector}"))?;
            }
        }
        let mut settings = Self::routes(config, fatal, queued, devices)
            .map_err(|err| setup_error(config, Some(&err.to_string())))?;
        settings.loaders = count;
        if count > 0 {
            if let Some(path) = config.get("multi-detect.config-path") {
                crate::logging::write(config, &format!("Config: detect: tenants config path: {path}"))?;
            }
        }
        let files = tenant_files(config, fatal)?;
        for &(id, _) in &files {
            ensure!(settings.tenants.insert(id), "duplicate tenant {id}");
        }
        Ok((settings, files))
    }

    fn routes(config: &Config, fatal: bool, queued: bool, devices: &[&str]) -> Result<Self> {
        let mut settings = Self::default();
        for i in entries(config, "decoder.tunnels.") {
            let get = |name| config.get(&format!("decoder.tunnels.{i}.{name}")).map(String::as_str);
            let parse = || {
                let id = get("id")?.parse().ok()?;
                if !(1..=32767).contains(&id) { return None; }
                let number = get("session")?.parse::<u32>().ok()?;
                let session = match get("type")? {
                    "erspan2" if number <= 1023 => Session::Erspan(2, number as u16),
                    "erspan3" if number <= 1023 => Session::Erspan(3, number as u16),
                    "vxlan" if number <= 0xffffff => Session::Vxlan(number),
                    _ => return None,
                };
                Some(((get("src")?.parse().ok()?, get("dst")?.parse().ok()?, session), id))
            };
            if let Some((key, id)) = parse() {
                if settings.ids.insert(key, id).is_some() {
                    eprintln!("Warning: duplicate decoder tunnel for {id}");
                }
            } else {
                eprintln!("Warning: invalid decoder tunnel at index {i}");
            }
        }
        if !enabled(config, "multi-detect.enabled") { return Ok(settings) }
        settings.set_pcap(config.get("pcap-file.tenant-id").and_then(|v| v.parse().ok()));
        let selector = match config.get("multi-detect.selector").map(String::as_str) {
            Some("vlan") => {
                ensure!(!config.contains_key("vlan.use-for-tracking") || enabled(config, "vlan.use-for-tracking"),
                    "vlan tracking is disabled, can't use multi-detect selector 'vlan'");
                Selector::Vlan
            }
            Some("tunnel") => {
                ensure!(entries(config, "decoder.tunnels.").next().is_some(),
                    "No decoder.tunnels section, can't use multi-detect selector 'tunnel'");
                Selector::Tunnel
            }
            Some("direct") => Selector::Direct,
            Some("device") => Selector::Device,
            None => return Ok(settings),
            Some(other) => anyhow::bail!("unknown value {other} multi-detect.selector"),
        };
        settings.selector = Some(selector);
        if selector == Selector::Direct { return Ok(settings) }
        let dynamic = queued && selector == Selector::Vlan;
        let mut valid = false;
        for i in entries(config, "multi-detect.mappings.") {
            let get = |field| config.get(&format!("multi-detect.mappings.{i}.{field}"));
            let mapping = || -> Result<Option<_>> {
                let Some(id) = get("tenant-id") else { return Ok(None) };
                let tenant = id.parse::<u32>().with_context(|| format!("tenant-id  of {id} is invalid"))?;
                if selector == Selector::Device {
                    let Some(name) = get("device") else { return Ok(None) };
                    ensure!(devices.contains(&name.as_str()), "device {name} not found");
                    if let Some(id) = settings.devices.get(name) {
                        anyhow::bail!("device {name} already mapped to tenant-id {id}");
                    }
                    return Ok(Some((tenant, 0, Some(name))));
                }
                let (field, label) = if selector == Selector::Tunnel { ("tunnel-id", "tunnel id") } else { ("vlan-id", "vlan-id") };
                let Some(value) = get(field) else { return Ok(None) };
                let key = value.parse::<u16>().with_context(|| format!("{label}  of {value} is invalid"))?;
                if selector == Selector::Tunnel {
                    ensure!((1..=32767).contains(&key), "tunnel id  of {value} is invalid: expects 1-32767");
                } else {
                    ensure!((1..=4094).contains(&key), "vlan-id  of {value} is invalid. Valid range 1-4094.");
                }
                Ok(Some((tenant, u32::from(key), None)))
            };
            match mapping() {
                Ok(Some((tenant, key, device))) => {
                    if let Some(name) = device {
                        settings.devices.insert(name.clone(), tenant);
                        crate::logging::write(config, &format!("Config: detect: device {name} connected to tenant-id {tenant}"))?;
                    } else if let std::collections::btree_map::Entry::Vacant(entry) = settings.mappings.entry(key) {
                        entry.insert(tenant);
                        let kind = if selector == Selector::Vlan { "vlan" } else { "tunnel" };
                        crate::logging::write(config, &format!("Config: detect: {kind} {key} connected to tenant-id {tenant}"))?;
                    } else {
                        // Duplicate numeric mappings stop the registration
                        // pass but leave the original owner intact.
                        valid = false;
                        break
                    }
                    valid = true;
                }
                other => {
                    if let Err(err) = other {
                        let level = if selector == Selector::Device { "Warning" } else { "Error" };
                        crate::config::diagnostic(config, &format!("{level}: detect: {err}"))?;
                    }
                    if fatal { valid = false; break }
                }
            }
        }
        if !valid && !dynamic {
            ensure!(!fatal, "no multi-detect mappings defined");
            crate::config::diagnostic(config, "Warning: detect: no multi-detect mappings defined")?;
        }
        Ok(settings)
    }

    pub fn validate_mode(&self, config: &Config, ips: bool, require_selector: bool) -> Result<()> {
        if require_selector && enabled(config, "multi-detect.enabled") && self.selector.is_none() {
            return Err(reported(config, "Error: detect: no tenant selector set: set using multi-detect.selector\n\
                Error: suricata: Engine initialization failed, aborting...".into()))
        }
        ensure!(!ips || self.selector != Some(Selector::Device), "multi-tenant 'device' mode not supported for IPS");
        Ok(())
    }

    pub fn loaded(&mut self, reports: &[crate::rules::Report]) {
        if self.tenants.is_empty() { return }
        self.tenants = reports.iter().filter_map(|r| (r.id != 0).then_some(r.id)).collect();
    }

    #[cfg(unix)]
    pub(crate) fn registered(&self, id: u32) -> bool { self.tenants.contains(&id) }

    pub fn set_pcap(&mut self, tenant: Option<u32>) {
        // Keep the requested ID. It may be registered after capture starts.
        self.direct = tenant;
    }

    pub fn apply(&self, ctx: &mut crate::decode::Context, device: Option<&str>, routes: Option<&Self>) {
        let routes = routes.unwrap_or(self);
        routes.tunnel(ctx);
        let id = match routes.selector {
            None => None,
            Some(Selector::Direct) => self.direct,
            Some(Selector::Vlan) => ctx.vlan().first().and_then(|&v| routes.mappings.get(&u32::from(v)).copied()),
            Some(Selector::Device) => device.and_then(|s| routes.devices.get(s).copied()),
            Some(Selector::Tunnel) => ctx.tunnel_id.and_then(|id| routes.mappings.get(&id).copied()),
        };
        // An ID above the largest registered tenant uses the default
        // engine. A hole skips inspection and has no EVE tenant ID.
        ctx.tenant_id = id.filter(|&id| id > 0 && routes.tenants.last().is_some_and(|&max| id <= max))
            .map(|id| if routes.tenants.contains(&id) { id } else { 0 });
    }

    #[cfg(unix)]
    pub(crate) fn has_selector(&self) -> bool { self.selector.is_some() }

    #[cfg(unix)]
    pub(crate) fn activate(&mut self, id: u32, active: bool) {
        if active { self.tenants.insert(id); } else { self.tenants.remove(&id); }
    }

    #[cfg(unix)]
    pub(crate) fn handler(&mut self, id: u32, vlan: Option<u16>, add: bool) -> bool {
        let (selector, key) = match vlan {
            Some(vlan) => (Selector::Vlan, u32::from(vlan)),
            None => (Selector::Direct, 0),
        };
        if add {
            if self.selector.is_some_and(|s| s != selector) || self.mappings.contains_key(&key) { return false }
            self.mappings.insert(key, id);
            self.selector = Some(selector);
        } else {
            if self.mappings.get(&key) != Some(&id) { return false }
            self.mappings.remove(&key);
        }
        true
    }

    fn tunnel(&self, ctx: &mut crate::decode::Context) {
        let Some((IpAddr::V4(src), IpAddr::V4(dst))) = ctx.tunnel else { return };
        let session = if let Some(vni) = ctx.overlay.and_then(|layer| layer.vxlan_vni) {
            Session::Vxlan(vni)
        } else if let Some((version, id)) = ctx.gre.and_then(|g| g.erspan) {
            Session::Erspan(version, id)
        } else { return };
        ctx.tunnel_id = self.ids.get(&(src, dst, session)).copied();
    }
}

pub(crate) fn tenant_overrides(config: &Config, id: u32) -> Vec<String> {
    let prefix = format!("multi-detect.{id}.");
    config.iter().filter_map(|(key, value)|
        Some(format!("{}={value}", key.strip_prefix(&prefix)?))).collect()
}

pub(crate) fn tenant_files(config: &Config, fatal: bool) -> Result<TenantFiles> {
    if !enabled(config, "multi-detect.enabled") { return Ok(Vec::new()) }
    let base = config.get("multi-detect.config-path").map_or(Path::new("."), Path::new);
    let mut files = Vec::new();
    for i in entries(config, "multi-detect.tenants.") {
        let get = |field| config.get(&format!("multi-detect.tenants.{i}.{field}"));
        let (Some(value), Some(path)) = (get("id"), get("yaml")) else {
            if fatal { return Err(setup_error(config, None)) }
            continue
        };
        let Ok(id) = value.parse::<u32>() else {
            let message = format!("tenant_id  of {value} is invalid");
            if fatal { return Err(setup_error(config, Some(&message))) }
            crate::config::diagnostic(config, &format!("Error: detect: {message}"))?;
            continue
        };
        ensure!(id > 0 && id < u32::MAX, "invalid tenant id {id}");
        files.push((id, base.join(path)));
    }
    // Mappings are allowed to name tenants loaded later by the socket.
    Ok(files)
}

pub(crate) fn initial_config(config: &Config, id: u32, path: &Path, fatal: bool) -> Result<Option<Config>> {
    match tenant_config(config, id, path) {
        Ok(vars) => Ok(Some(vars)),
        Err(err) => {
            let message = format!("failed to load yaml {}", path.display());
            if let Some(source) = err.downcast_ref::<std::io::Error>() {
                let detail = crate::logging::os_message(source);
                crate::config::diagnostic(config,
                    &format!("Error: conf-yaml-loader: failed to open file: {}: {detail}", path.display()))?;
            }
            if fatal { return Err(setup_error(config, Some(&message)).context(err)) }
            crate::config::diagnostic(config, &format!("Error: detect: {message}"))?;
            Ok(None)
        }
    }
}

pub(crate) fn tenant_config(config: &Config, id: u32, path: &Path) -> Result<Config> {
    let overrides = tenant_overrides(config, id);
    let mut vars = crate::config::settings(crate::config::load(Some(path), &[], &overrides, None)?);
    // Tenant initialization and reload share the engine logger.
    vars.retain(|key, _| !key.starts_with("logging."));
    for (key, value) in config {
        if key.starts_with("logging.") || key == "default-log-dir" {
            vars.insert(key.clone(), value.clone());
        }
    }
    Ok(vars)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absent_and_unloaded_tenants_have_different_fallbacks() {
        let mut routes = Settings { selector: Some(Selector::Direct), ..Default::default() };
        routes.tenants.extend([1, 3]);
        let mut ctx = crate::decode::Context::default();
        for (id, selected) in [(None, None), (Some(2), Some(0)), (Some(1), Some(1)), (Some(4), None)] {
            routes.set_pcap(id);
            routes.apply(&mut ctx, None, None);
            assert_eq!(ctx.tenant_id, selected);
        }
        routes.set_pcap(Some(2));
        routes.tenants.insert(2);
        routes.apply(&mut ctx, None, None);
        assert_eq!(ctx.tenant_id, Some(2));
    }

    #[test]
    fn vlan_queue_can_start_without_mappings() {
        let mut cfg = Config::from([
            ("multi-detect.enabled".into(), "yes".into()),
            ("multi-detect.selector".into(), "vlan".into()),
        ]);
        assert!(Settings::load(&cfg, true, false, &[]).is_err());
        assert!(Settings::load(&cfg, true, true, &[]).is_ok());
        cfg.insert("multi-detect.mappings.0.vlan-id".into(), "4094".into());
        cfg.insert("multi-detect.mappings.0.tenant-id".into(), "3".into());
        let (settings, _) = Settings::load(&cfg, true, false, &[]).unwrap();
        assert_eq!(settings.mappings[&4094], 3);
        cfg.insert("multi-detect.mappings.1.vlan-id".into(), "4094".into());
        cfg.insert("multi-detect.mappings.1.tenant-id".into(), "4".into());
        assert!(Settings::load(&cfg, true, false, &[]).is_err());
        let (settings, _) = Settings::load(&cfg, false, false, &[]).unwrap();
        assert_eq!(settings.mappings[&4094], 3);
    }

    #[test]
    fn device_mappings_use_only_selected_inputs() {
        let cfg = Config::from([
            ("multi-detect.enabled".into(), "yes".into()),
            ("multi-detect.selector".into(), "device".into()),
            ("multi-detect.mappings.0.device".into(), "eth0".into()),
            ("multi-detect.mappings.0.tenant-id".into(), "1".into()),
        ]);
        assert!(Settings::load(&cfg, true, false, &["eth1"]).is_err());
        let (mut routes, _) = Settings::load(&cfg, true, false, &["eth0", "eth1"]).unwrap();
        assert!(routes.validate_mode(&cfg, true, true).is_err());
        routes.tenants.insert(1);
        let mut ctx = crate::decode::Context::default();
        routes.apply(&mut ctx, Some("eth0"), None);
        assert_eq!(ctx.tenant_id, Some(1));
        routes.apply(&mut ctx, Some("eth1"), None);
        assert_eq!(ctx.tenant_id, None);
    }

    #[test]
    fn direction_and_session_are_part_of_the_key() {
        let cfg = Config::from([
            ("decoder.tunnels.0.id".into(), "7".into()),
            ("decoder.tunnels.0.type".into(), "vxlan".into()),
            ("decoder.tunnels.0.src".into(), "192.0.2.1".into()),
            ("decoder.tunnels.0.dst".into(), "192.0.2.2".into()),
            ("decoder.tunnels.0.session".into(), "123".into()),
            ("multi-detect.enabled".into(), "yes".into()),
            ("multi-detect.selector".into(), "tunnel".into()),
            ("multi-detect.tenants.0.id".into(), "42".into()),
            ("multi-detect.tenants.0.yaml".into(), "42.yaml".into()),
            ("multi-detect.mappings.0.tunnel-id".into(), "7".into()),
            ("multi-detect.mappings.0.tenant-id".into(), "42".into()),
        ]);
        let (settings, _) = Settings::load(&cfg, true, false, &[]).unwrap();
        let src = "192.0.2.1".parse().unwrap();
        let dst = "192.0.2.2".parse().unwrap();
        let mut ctx = crate::decode::Context::default();
        ctx.tunnel = Some((src, dst));
        ctx.overlay = Some(crate::overlay::Layer { kind: crate::overlay::Kind::Vxlan, vxlan_vni: Some(123), ports: [4789; 2] });
        settings.apply(&mut ctx, None, None);
        assert_eq!((ctx.tunnel_id, ctx.tenant_id), (Some(7), Some(42)));
        let mut next = ctx.overlay.unwrap();
        next.vxlan_vni = Some(124);
        let mut nested = ctx.child(dst, src, crate::decode::Protocol::Udp, Some(next));
        settings.apply(&mut nested, None, None);
        assert_eq!((nested.tunnel_id, nested.tenant_id), (Some(7), Some(42)));
        ctx.tunnel = Some((dst, src));
        settings.apply(&mut ctx, None, None);
        assert_eq!((ctx.tunnel_id, ctx.tenant_id), (None, None));
        ctx.tunnel = Some((src, dst));
        ctx.overlay.as_mut().unwrap().vxlan_vni = Some(124);
        settings.apply(&mut ctx, None, None);
        assert_eq!((ctx.tunnel_id, ctx.tenant_id), (None, None));
    }
}
