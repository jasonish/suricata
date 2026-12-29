use crate::rules::{Report, Rule};
use anyhow::Result;
use std::sync::{Arc, atomic::{AtomicBool, AtomicUsize, Ordering}};

#[derive(Default)]
pub struct Signals {
    pub stop: Arc<AtomicBool>,
    pub reload: Arc<AtomicBool>,
    pub reopen: Arc<AtomicBool>,
    generation: Arc<AtomicUsize>,
    pub(crate) eve_types: crate::config::outputs::EveTypes,
    pub(crate) diagnostics: std::collections::BTreeMap<String, String>,
    pub(crate) startup_notice: Option<String>,
    // Like log rotation, dataset publication reaches loggers that
    // outlive a rule generation. A failed reload leaves them untouched.
    pub(crate) output_datasets: crate::rules::dataset::ScriptSets,
    registrations: Vec<signal_hook::SigId>,
}

impl Signals {
    pub fn rotate(&self) -> bool {
        if !self.reopen.swap(false, Ordering::Relaxed) { return false }
        self.generation.fetch_add(1, Ordering::Relaxed);
        true
    }

    pub fn install(&mut self) -> Result<()> {
        use signal_hook::consts::{SIGINT, SIGTERM};
        #[cfg(unix)]
        use signal_hook::consts::{SIGHUP, SIGUSR2};
        for (signal, flag) in [
            (SIGINT, &self.stop), (SIGTERM, &self.stop),
            #[cfg(unix)]
            (SIGUSR2, &self.reload),
            #[cfg(unix)]
            (SIGHUP, &self.reopen),
        ] {
            self.registrations.push(signal_hook::flag::register(signal, Arc::clone(flag))?);
        }
        Ok(())
    }
}

impl Drop for Signals {
    fn drop(&mut self) {
        for id in self.registrations.drain(..) {
            signal_hook::low_level::unregister(id);
        }
    }
}

pub(crate) mod delayed;

type Loaded = (Vec<Rule>, Vec<Report>, Option<crate::firewall::Firewall>);
type Reload<'a> = dyn Fn(&[Report]) -> Result<Loaded> + 'a;

pub struct Control<'a> {
    pub(crate) delayed: Option<delayed::Pending>,
    pub keywords: &'a crate::keywords::Extensions,
    pub no_random: bool,
    pub last_reload: Option<chrono::DateTime<chrono::Utc>>,
    pub runmode: &'static str,
    #[cfg(unix)]
    pub server: Option<crate::socket::Server>,
    #[cfg(unix)]
    pub readiness: Option<crate::daemon::Readiness>,
    pub hosts: crate::hostbits::Table,
    pub firewall: Option<Arc<crate::firewall::Firewall>>,
    pub signals: Signals,
    pub rules: Arc<crate::rules::Compiled>,
    pub reports: Arc<[Report]>,
    pub load: &'a Reload<'a>,
}

impl Control<'_> {
    pub fn ready(&mut self) -> Result<()> {
        self.signals.output_datasets.publish(&self.reports)?;
        if let Some(message) = self.signals.startup_notice.take() {
            crate::logging::write(&self.signals.diagnostics, &message)?;
        }
        #[cfg(unix)]
        if let Some(notify) = self.readiness.take() { notify.ready()?; }
        if let Some(loader) = &mut self.delayed { loader.start()?; }
        Ok(())
    }

    pub fn collect_threads(&self) -> bool {
        #[cfg(unix)]
        { self.server.is_some() }
        #[cfg(not(unix))]
        { false }
    }

    pub fn reload(&mut self) -> Result<()> {
        anyhow::ensure!(self.delayed.is_none(), "initial rule load is in progress");
        if self.reports.iter().any(|r| r.stub) { return Ok(()) }
        let (mut rules, mut reports, mut firewall) = (self.load)(&self.reports)?;
        for report in &reports {
            if let Some(previous) = self.reports.iter().find(|r| r.id == report.id) {
                report.datasets.reuse(&previous.datasets)?;
            }
        }
        crate::rules::reuse_datasets(self.rules.iter(), &mut rules);
        reports.extend(self.reports.iter().filter(|r| r.id != 0).cloned());
        if let (Some(next), Some(previous)) = (&mut firewall, &self.firewall) {
            next.reuse_datasets(previous);
        }
        self.activate(self.rules.reload(rules), reports, firewall)
    }

    fn activate(&mut self, rules: Arc<crate::rules::Compiled>, mut reports: Vec<crate::rules::Report>,
                firewall: Option<crate::firewall::Firewall>) -> Result<()> {
        // Publish neither generation until both have loaded and dataset
        // publication succeeds. Delayed detection keeps the startup firewall.
        self.signals.output_datasets.publish(&reports)?;
        if let Some(firewall) = firewall { self.firewall = Some(Arc::new(firewall)); }
        self.rules = rules;
        self.last_reload = Some(chrono::Utc::now());
        if let (Some(report), Some(fw)) = (reports.first_mut(), &self.firewall) {
            report.loaded += fw.len();
        }
        self.reports = reports.into();
        Ok(())
    }

    pub fn running(&mut self) -> Result<bool> {
        if self.signals.stop.load(Ordering::Relaxed) { return Ok(false) }
        if let Some(loader) = &self.delayed {
            let Some((rules, reports)) = loader.poll()? else { return Ok(true) };
            self.activate(rules, reports, None)?;
            self.delayed.take().unwrap().activated()?;
        }
        if self.signals.reload.swap(false, Ordering::Relaxed) {
            self.reload_and_log();
        }
        Ok(true)
    }

    pub fn reload_and_log(&mut self) {
        let _ = crate::logging::write(&self.signals.diagnostics, "Notice: detect: rule reload starting");
        match self.reload() {
            Ok(()) => {
                let _ = crate::logging::write(&self.signals.diagnostics, "Notice: detect: rule reload complete");
                let count = self.rules.len() + self.firewall.as_ref().map_or(0, |fw| fw.len());
                eprintln!("Reloaded {count} rules");
            }
            Err(err) => eprintln!("Rule reload failed, retaining previous rules: {err:#}"),
        }
    }
}

mod log;
mod rotation;
pub use log::{EveLog, Heartbeat, Log, Target};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_reload_keeps_active_rules() {
        let mut control = Control {
            delayed: None, keywords: &Default::default(),
            no_random: false, last_reload: None,
            runmode: "single",
            reports: vec![crate::rules::Report::default()].into(),
            #[cfg(unix)]
            server: None,
            #[cfg(unix)]
            readiness: None,
            hosts: Default::default(), firewall: None,
            signals: Signals::default(),
            rules: crate::rules::Compiled::new(vec![Rule::parse("alert tcp any any -> any any (sid:4;)").unwrap()]),
            load: &|_| anyhow::bail!("load failed"),
        };
        control.signals.reload.store(true, Ordering::Relaxed);
        assert!(control.running().unwrap());
        assert_eq!(control.rules.select(None).rules[0].sid, 4);
        control.runmode = "autofp";
        assert!(control.reload().is_err());
        assert_eq!(control.rules.select(None).rules[0].sid, 4);
        assert_eq!(control.reports[0].skipped, 0);
        assert!(control.last_reload.is_none());
        control.load = &|_| Ok((vec![
            Rule::parse("alert tcp any any -> any any (tag:host,3,packets,src; sid:6;)")?,
            Rule::parse("alert udp any any -> any any (threshold:type limit,track by_src,count 1,seconds 5; sid:7;)")?,
            Rule::parse("alert dns any any -> any any (dns.query; dataset:set,names,type string; sid:8;)")?,
            Rule::parse("alert pkthdr any any -> any any (decode-event:ipv4.pkt_too_small; sid:9;)")?,
            Rule::parse("alert udp any any -> any any (xbits:set,flag,track ip_pair; sid:10;)")?,
            Rule::parse("alert tcp any any -> any any (tag:session,3,packets; sid:11;)")?,
        ], vec![crate::rules::Report { loaded: 6, ..Default::default() }], None));
        control.reload().unwrap();
        assert_eq!(control.rules.select(None).rules[0].sid, 6);
        assert_eq!(control.reports[0].loaded, 6);
        let active = control.rules.clone();
        let time = control.last_reload.unwrap();
        control.load = &|_| anyhow::bail!("malformed rule file");
        assert!(control.reload().is_err());
        assert!(Arc::ptr_eq(&active, &control.rules));
        assert_eq!(control.reports[0].loaded, 6);
        assert_eq!(control.last_reload, Some(time));
        control.load = &|_| Ok((Vec::new(), vec![Default::default()], None));
        control.signals.reload.store(true, Ordering::Relaxed);
        assert!(control.running().unwrap());
        assert!(control.rules.is_empty());
        control.signals.stop.store(true, Ordering::Relaxed);
        assert!(!control.running().unwrap());
    }
}
