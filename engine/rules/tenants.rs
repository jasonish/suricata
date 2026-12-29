//! Tenant rule loading. Assign new tenants round-robin, use the same
//! loader on reload and publish complete generations in request order.
use super::{dataset::ScriptSets, Compiled, Loader, Report, Rule};
use anyhow::Result;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

type Config = BTreeMap<String, String>;
type Group = (Vec<Rule>, Report);

#[derive(Clone)]
pub(super) struct Earlier {
    ready: Arc<[OnceLock<ScriptSets>]>,
    positions: Arc<BTreeMap<u32, usize>>,
    index: usize,
}

impl Earlier {
    pub(super) fn replaces(&self, tenant: u32) -> bool {
        self.positions.get(&tenant).is_some_and(|&index| index < self.index)
    }

    pub(super) fn registries(&self) -> impl Iterator<Item = &ScriptSets> {
        self.ready[..self.index].iter().map(OnceLock::wait)
    }
}

struct Job {
    id: u32,
    vars: Config,
    earlier: Earlier,
}

impl Job {
    fn run(self, loader: &Loader<'_>, slot: usize, active: &[Report], previous: Option<&Compiled>) -> Result<Group> {
        if previous.is_none() && active.iter().any(|report| report.id == self.id) {
            let message = format!("tenant {} already registered", self.id);
            crate::logging::write(&self.vars, &format!("Error: detect: {message}"))?;
            anyhow::bail!("{message}")
        }
        let (mut rules, mut report) = loader.tenant_after(self.id, &self.vars, active, Some(self.earlier.clone()))?;
        report.loader_id = slot;
        // Rebind compatible data before dependent rules can see this
        // registry. A failed batch never replaces the active generation.
        if let Some(old) = previous {
            if let Some(prior) = active.iter().find(|r| r.id == self.id) {
                report.datasets.reuse(&prior.datasets)?;
                super::reuse_datasets(old.select(Some(self.id)).rules, &mut rules);
            }
        }
        self.earlier.ready[self.earlier.index].get_or_init(|| report.datasets.clone());
        Ok((rules, report))
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        // Release downstream waiters on load failure, unwinding or a failed
        // spawn. The coordinator rejects the entire generation on error.
        self.earlier.ready[self.earlier.index].get_or_init(ScriptSets::default);
    }
}

fn queues(tenants: Vec<(usize, u32, Config)>) -> BTreeMap<usize, Vec<Job>> {
    let ready: Arc<[_]> = (0..tenants.len()).map(|_| OnceLock::new()).collect();
    let positions = Arc::new(tenants.iter().enumerate().map(|(i, (_, id, _))| (*id, i)).collect());
    let mut queues = BTreeMap::<usize, Vec<Job>>::new();
    for (index, (slot, id, vars)) in tenants.into_iter().enumerate() {
        let earlier = Earlier { ready: ready.clone(), positions: Arc::clone(&positions), index };
        queues.entry(slot).or_default().push(Job { id, vars, earlier });
    }
    queues
}

// A control command can arrive after security.limit-noproc has taken
// effect. Create the configured DL threads during startup, while thread
// creation is still allowed. A request owns its inputs until all loaders
// finish, including the active dataset registries and keyword modules.
mod runtime {
    use super::*;
    use std::sync::mpsc;

    struct Batch {
        jobs: Vec<Job>,
        fatal: bool,
        strict_thresholds: bool,
        active: Arc<[Report]>,
        previous: Option<Arc<Compiled>>,
        reply: mpsc::Sender<(usize, Result<Group>)>,
    }

    #[derive(Default)]
    pub(crate) struct RuntimeLoaders {
        queues: Vec<mpsc::Sender<Batch>>,
        threads: Vec<std::thread::JoinHandle<()>>,
    }

    impl RuntimeLoaders {
        pub(crate) fn new(count: usize, strict: Option<&str>, firewall: bool,
                          keywords: &crate::keywords::Extensions) -> Result<Self> {
            let mut pool = Self::default();
            for slot in 0..count {
                let (tx, rx) = mpsc::channel::<Batch>();
                let modules = crate::logging::modules();
                let strict = strict.map(str::to_owned);
                let keywords = keywords.clone();
                let thread = std::thread::Builder::new().name(format!("DL#{:02}", slot + 1));
                pool.threads.push(thread.spawn(move || modules.scope(|| {
                    for batch in rx {
                        let loader = Loader { analysis: None, firewall, strict: strict.as_deref(),
                            fatal: batch.fatal, strict_thresholds: batch.strict_thresholds,
                            config_test: false, keywords: &keywords };
                        for job in batch.jobs {
                            let index = job.earlier.index;
                            let group = job.run(&loader, slot, &batch.active, batch.previous.as_deref());
                            let _ = batch.reply.send((index, group));
                        }
                    }
                }))?);
                pool.queues.push(tx);
            }
            Ok(pool)
        }

        pub(crate) fn batch(&self, tenants: Vec<(usize, u32, Config)>, active: &Arc<[Report]>,
                            previous: Option<&Arc<Compiled>>, fatal: bool, strict_thresholds: bool) -> Result<Vec<Group>> {
            if tenants.is_empty() { return Ok(Vec::new()) }
            let count = tenants.len();
            let (tx, rx) = mpsc::channel();
            for (slot, jobs) in queues(tenants) {
                let queue = self.queues.get(slot).ok_or_else(|| anyhow::anyhow!("invalid loader slot"))?;
                queue.send(Batch { jobs, fatal, strict_thresholds, active: active.clone(),
                    previous: previous.cloned(), reply: tx.clone() })
                    .map_err(|_| anyhow::anyhow!("detect loader stopped"))?;
            }
            drop(tx);
            let mut results: Vec<_> = rx.into_iter().collect();
            anyhow::ensure!(results.len() == count, "detect loader stopped before completing batch");
            results.sort_unstable_by_key(|(index, _)| *index);
            results.into_iter().map(|(_, group)| group).collect()
        }
    }

    impl Drop for RuntimeLoaders {
        fn drop(&mut self) {
            self.queues.clear();
            for thread in self.threads.drain(..) { let _ = thread.join(); }
        }
    }
}

pub(crate) use runtime::RuntimeLoaders;

impl Loader<'_> {
    pub(crate) fn initial(&self, config: &Config, files: &[(u32, PathBuf)], loaders: usize,
                          active: &[Report], runtime: Option<&RuntimeLoaders>) -> Result<Vec<Group>> {
        let mut tenants = Vec::new();
        for (id, path) in files {
            if let Some(vars) = crate::tunnels::initial_config(config, *id, path, self.fatal)? {
                anyhow::ensure!(loaders > 0, "no detect loaders");
                tenants.push((tenants.len() % loaders, *id, vars));
            }
        }
        if let Some(pool) = runtime {
            return pool.batch(tenants, &Arc::from(active), None, self.fatal, self.strict_thresholds)
        }
        self.batch(tenants, active, None)
    }

    pub(crate) fn batch(&self, tenants: Vec<(usize, u32, Config)>, active: &[Report],
                        previous: Option<&Compiled>) -> Result<Vec<Group>> {
        if tenants.is_empty() { return Ok(Vec::new()) }
        let queues = queues(tenants);
        std::thread::scope(|scope| {
            let mut threads = Vec::new();
            for (i, jobs) in queues {
                let thread = std::thread::Builder::new().name(format!("DL#{:02}", i + 1));
                let modules = crate::logging::modules();
                threads.push(thread.spawn_scoped(scope, move || modules.scope(|| {
                    jobs.into_iter().map(|job| {
                        (job.earlier.index, job.run(self, i, active, previous))
                    }).collect::<Vec<_>>()
                }))?);
            }
            let mut results = Vec::new();
            for thread in threads {
                results.extend(thread.join().map_err(|_| anyhow::anyhow!("detect loader panicked"))?);
            }
            results.sort_unstable_by_key(|(index, _)| *index);
            results.into_iter().map(|(_, group)| group).collect()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn loader(keywords: &crate::keywords::Extensions) -> Loader<'_> {
        Loader { analysis: None, firewall: false, strict: None, fatal: true,
            strict_thresholds: true, config_test: false, keywords }
    }

    fn dataset(kind: &str) -> Config {
        [("datasets.seen.type".into(), kind.to_owned()),
            ("datasets.seen.hashsize".into(), "32".into())].into()
    }

    #[test]
    fn shared_across_queues_and_reload() -> Result<()> {
        let keywords = Default::default();
        let loader = loader(&keywords);
        let jobs = || vec![(1, 90, dataset("string")), (0, 12, Config::new()),
                           (1, 10, dataset("string")), (0, 35, dataset("string"))];
        let groups = loader.batch(jobs(), &[], None)?;
        let reports: Vec<_> = groups.into_iter().map(|(_, report)| report).collect();
        assert_eq!(reports.iter().map(|r| (r.loader_id, r.id)).collect::<Vec<_>>(),
            [(1, 90), (0, 12), (1, 10), (0, 35)]);
        assert!(!reports[1].datasets.has("seen"));
        for i in [0, 2, 3] {
            let set = reports[i].datasets.string("seen").unwrap();
            assert_eq!(set.add(b"item"), i32::from(i == 0));
        }
        let previous = Compiled::new(Vec::new());
        let groups = loader.batch(jobs(), &reports, Some(&previous))?;
        assert_eq!(groups[2].1.datasets.string("seen").unwrap().add(b"item"), 0);
        let failed = vec![(0, 90, dataset("ipv4")), (1, 10, dataset("string"))];
        assert!(loader.batch(failed, &reports, Some(&previous)).is_err());
        assert_eq!(reports[0].datasets.string("seen").unwrap().add(b"item"), 0);
        Ok(())
    }

    #[test]
    fn failed_job_releases_later_dataset_users() {
        let keywords = Default::default();
        let jobs = vec![(1, 90, dataset("invalid")), (0, 5, dataset("string")),
                        (1, 9, dataset("string")), (2, 7, dataset("string"))];
        assert!(loader(&keywords).batch(jobs, &[], None).is_err());
    }

    #[test]
    fn removed_declaration_does_not_shadow_new_owner() -> Result<()> {
        let keywords = Default::default();
        let loader = loader(&keywords);
        let old = loader.batch(vec![(0, 5, dataset("string"))], &[], None)?;
        let active = [old[0].1.clone()];
        let jobs = vec![(0, 5, Config::new()), (1, 7, dataset("ipv4"))];
        let next = loader.batch(jobs, &active, Some(&Compiled::new(Vec::new())))?;
        assert!(!next[0].1.datasets.has("seen"));
        assert!(!next[1].1.datasets.has("seen"));
        assert!(active[0].datasets.has("seen"));
        Ok(())
    }
}
