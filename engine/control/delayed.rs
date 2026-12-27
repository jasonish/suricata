//! Live capture can start with an empty rule set. Compile off the packet
//! path and publish the completed generation at a normal reload boundary.
use crate::rules::{Compiled, Report, Rule};
use anyhow::{Context, Result};
use std::collections::BTreeMap;
use std::sync::{mpsc, Arc};
use std::thread;

type Config = BTreeMap<String, String>;
type Generation = (Arc<Compiled>, Vec<Report>);

pub(crate) fn enabled(config: &Config, offline: bool, disabled: bool) -> Result<bool> {
    if disabled { return Ok(false) }
    let configured = config.get("detect.delayed-detect").or_else(|| {
        config.iter().find_map(|(k, v)| {
            let index = k.strip_prefix("detect-engine.")?.strip_suffix(".delayed-detect")?;
            index.parse::<usize>().ok().map(|_| v)
        })
    });
    if !offline && configured.and_then(|s| crate::config::boolean(s)) == Some(true) {
        crate::logging::write(config, "Config: suricata: Delayed detect enabled\n\
            Info: suricata: Packets will start being processed before signatures are active.")?;
        Ok(true)
    } else {
        crate::logging::write(config, "Config: suricata: Delayed detect disabled")?;
        Ok(false)
    }
}

pub(crate) struct Pending {
    start: Option<mpsc::Sender<()>>,
    finished: mpsc::Receiver<Result<Generation>>,
    log: Config,
}

impl Pending {
    /// Create the loader before applying process thread limits. It waits
    /// for readiness. Any early error drops the sender and releases it.
    pub(crate) fn launch<'scope>(
        scope: &'scope thread::Scope<'scope, '_>, config: &'scope Config, skip_prefilter: bool,
        hosts: crate::hostbits::Table, load: impl FnOnce() -> Result<(Vec<Rule>, Vec<Report>)> + Send + 'scope,
    ) -> Result<Self> {
        let (start, wait) = mpsc::channel();
        let (send, finished) = mpsc::channel();
        let modules = crate::logging::modules();
        thread::Builder::new().name("DetectLoader".into()).spawn_scoped(scope, move || {
            if wait.recv().is_err() { return }
            let result = modules.scope(|| {
                crate::logging::write(config, "Notice: detect: rule reload starting")?;
                let (rules, reports) = load()?;
                Ok((Compiled::with_hosts(rules, skip_prefilter, hosts), reports))
            });
            let _ = send.send(result);
        })?;
        let log = crate::logging::settings(config);
        Ok(Self { start: Some(start), finished, log })
    }

    pub(super) fn start(&mut self) -> Result<()> {
        if let Some(start) = self.start.take() {
            start.send(()).context("delayed rule loader stopped before startup")?;
        }
        Ok(())
    }

    pub(super) fn poll(&self) -> Result<Option<Generation>> {
        match self.finished.try_recv() {
            Ok(result) => result.map(Some).context("loading delayed detection rules"),
            Err(mpsc::TryRecvError::Empty) => Ok(None),
            Err(mpsc::TryRecvError::Disconnected) => anyhow::bail!("delayed rule loader stopped"),
        }
    }

    pub(super) fn activated(&self) -> Result<()> {
        crate::logging::write(&self.log, "Notice: detect: rule reload complete\n\
            Notice: suricata: Signature(s) loaded, Detect thread(s) activated.")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn live_only_with_current_setting_taking_precedence() {
        let mut config = crate::config::from_yaml("detect-engine:\n  - delayed-detect: yes\n");
        assert!(enabled(&config, false, false).unwrap());
        assert!(!enabled(&config, true, false).unwrap());
        assert!(!enabled(&config, false, true).unwrap());
        config.insert("detect.delayed-detect".into(), "no".into());
        assert!(!enabled(&config, false, false).unwrap());
        config.insert("detect.delayed-detect".into(), "yes".into());
        assert!(enabled(&config, false, false).unwrap());
    }

    #[test]
    fn delayed_load_is_nonblocking_and_installs_a_complete_generation() {
        let config = Config::default();
        let (started, observed) = mpsc::channel();
        let (release, barrier) = mpsc::channel();
        thread::scope(|scope| {
            let mut control = crate::driver::test_control(Vec::new());
            control.delayed = Some(Pending::launch(scope, &config, false, control.hosts.clone(), move || {
                started.send(()).unwrap();
                barrier.recv_timeout(Duration::from_secs(5)).unwrap();
                Ok((vec![Rule::parse("alert udp any any -> any any (sid:720;)")?],
                    vec![Report { loaded: 1, ..Default::default() }]))
            }).unwrap());
            assert!(matches!(observed.try_recv(), Err(mpsc::TryRecvError::Empty)));
            control.ready().unwrap();
            observed.recv_timeout(Duration::from_secs(5)).unwrap();
            assert!(control.running().unwrap());
            assert!(control.rules.is_empty());
            assert!(control.reload().is_err());
            release.send(()).unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            while control.delayed.is_some() {
                assert!(control.running().unwrap());
                assert!(Instant::now() < deadline);
                thread::yield_now();
            }
            assert_eq!(control.rules.select(None).rules[0].sid, 720);
            assert_eq!(control.reports[0].loaded, 1);
            assert!(control.last_reload.is_some());
        });
    }

    #[test]
    fn early_shutdown_releases_the_waiting_loader() {
        let config = Config::default();
        thread::scope(|scope| {
            let pending = Pending::launch(scope, &config, false, Default::default(), || panic!("capture was not ready")).unwrap();
            drop(pending);
        });
    }
}
