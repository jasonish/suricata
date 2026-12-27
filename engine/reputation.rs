//! Immutable IP reputation tables shared by the signatures in one ruleset.
use crate::rules::Comparison;
use anyhow::{Context, Result, bail};
use crate::radix::Tree;
use ipnet::IpNet;
use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, BufReader, Read};
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

const CATEGORY_COUNT: usize = 60;

#[derive(Default)]
struct Scores {
    // A host record has a slot for every category. A CIDR registration,
    // including a /32 or /128, belongs only to its specified category.
    hosts: HashMap<IpAddr, [u8; CATEGORY_COUNT]>,
    networks: BTreeMap<u8, Tree<u8>>,
}

enum Entry { Host(IpAddr), Network(IpNet) }

fn category(line: &str) -> Option<(u8, &str)> {
    if line.starts_with(['#', ' ', '\t']) { return None }
    let mut fields = line.split(',');
    let id = fields.next()?.parse::<u8>().ok()?;
    let name = fields.next()?;
    // The reference short name has a 32-byte buffer including its NUL.
    let name = name.get(..name.len().min(31))?;
    (usize::from(id) < CATEGORY_COUNT && !name.is_empty()).then_some((id, name))
}

fn record(line: &str) -> Option<(Entry, u8, u8)> {
    if line.starts_with(['#', ' ', '\t']) { return None }
    let mut fields = line.trim_end_matches(['\r', '\n']).split(',');
    let address = fields.next()?;
    let id = fields.next()?.parse::<u8>().ok()?;
    let score = fields.next()?.parse::<u8>().ok()?;
    if usize::from(id) >= CATEGORY_COUNT || score > 127 { return None }
    let entry = if address.contains('/') {
        Entry::Network(address.parse().ok()?)
    } else {
        Entry::Host(address.parse().ok()?)
    };
    Some((entry, id, score))
}

// The reference reader uses an 8192-byte fgets buffer. Reuse a
// bounded line buffer even for a long file without line breaks.
fn read_lines(mut reader: impl BufRead, mut accept: impl FnMut(&str)) -> std::io::Result<()> {
    let mut line = Vec::with_capacity(8192);
    loop {
        line.clear();
        if reader.by_ref().take(8191).read_until(b'\n', &mut line)? == 0 { return Ok(()) }
        if let Ok(text) = std::str::from_utf8(&line) {
            accept(text.trim_end_matches(['\r', '\n']));
        }
    }
}

impl Scores {
    fn add(&mut self, line: &str) {
        let Some((entry, id, score)) = record(line) else { return };
        match entry {
            Entry::Host(ip) => self.hosts.entry(ip).or_insert([0; CATEGORY_COUNT])[usize::from(id)] = score,
            Entry::Network(net) => { self.networks.entry(id).or_default().insert(net, score); }
        }
    }

    #[cfg(test)]
    fn read(&mut self, data: &str) {
        read_lines(data.as_bytes(), |line| self.add(line)).unwrap();
    }

    fn get(&self, addr: IpAddr, category: u8) -> Option<u8> {
        if let Some(host) = self.hosts.get(&addr) { return Some(host[usize::from(category)]) }
        self.networks.get(&category)?.longest(addr).copied()
    }
}

#[derive(Default)]
pub struct Database {
    categories: HashMap<String, u8>,
    scores: Arc<Scores>,
}

impl Database {
    pub fn load(config: &BTreeMap<String, String>, fatal: bool) -> Result<Self> {
        let log = |message: &str| crate::config::diagnostic(config, message);
        let categories = config.get("reputation-categories-file");
        if !config.contains_key("reputation-files") && !config.contains_key("reputation-files.0") {
            log(if categories.is_none() { "Config: reputation: IP reputation disabled" }
                else { r#"Error: reputation: "reputation-files" not set"# })?;
            return Ok(Self::default())
        }
        let Some(categories) = categories else {
            log(r#"Error: reputation: "reputation-categories-file" not set"#)?;
            return Ok(Self::default())
        };
        let open = |path: &Path, required: bool| -> Result<Option<std::fs::File>> {
            match std::fs::File::open(path) {
                Ok(file) => Ok(Some(file)),
                Err(error) => {
                    let reason = crate::logging::os_message(&error);
                    let message = format!("Error: reputation: opening ip rep file {}: {reason}", path.display());
                    log(&message)?;
                    if required { return Err(crate::Reported(message).into()) }
                    Ok(None)
                }
            }
        };
        let base = Path::new(config.get("default-reputation-path").map_or("", String::as_str));
        let Some(file) = open(Path::new(categories), false)? else {
            log(&format!("Error: reputation: failed to load reputation categories file {categories}"))?;
            return Ok(Self::default())
        };
        let mut names = BTreeMap::new();
        read_lines(BufReader::new(file), |line| {
            if let Some((id, name)) = category(line) { names.insert(id, name.to_owned()); }
        }).with_context(|| categories.clone())?;
        let mut categories = HashMap::new();
        for (id, name) in names { categories.entry(name).or_insert(id); }
        let mut scores = Scores::default();
        for index in 0.. {
            let Some(file) = config.get(&format!("reputation-files.{index}")) else { break };
            let path = base.join(file);
            crate::rules::log_load(config, &format!("Info: reputation: Loading reputation file: {}", path.display()))?;
            let Some(file) = open(&path, fatal)? else { continue };
            read_lines(BufReader::new(file), |line| scores.add(line))
                .with_context(|| path.display().to_string())?;
        }
        Ok(Self { categories, scores: Arc::new(scores) })
    }

    pub fn parse(&self, text: &str) -> Result<Test> {
        let fields = text.split(',').map(str::trim).collect::<Vec<_>>();
        let [side, category, rest @ ..] = fields.as_slice() else { bail!("expected iprep direction and category") };
        let side = match *side {
            "src" => Side::Source, "dst" => Side::Destination, "any" => Side::Any, "both" => Side::Both,
            _ => bail!("unknown iprep direction {side}"),
        };
        let &category = self.categories.get(*category).filter(|&&id| id != 0).with_context(|| format!("unknown iprep category {category}"))?;
        let test = match rest {
            ["isset"] => Check::Present(true),
            ["isnotset"] => Check::Present(false),
            [op, n] => {
                let (_, mode) = crate::uint::detect_parse_uint_mode(op)
                    .map_err(|_| anyhow::anyhow!("invalid iprep operator"))?;
                let score = n.parse::<u8>().context("invalid iprep score")?;
                Check::Value(Comparison { arg1: score.into(), arg2: 0, mode })
            }
            _ => bail!("expected iprep comparison"),
        };
        Ok(Test { scores: Arc::clone(&self.scores), category, side, test })
    }
}

enum Side { Source, Destination, Any, Both }
enum Check { Present(bool), Value(Comparison) }

pub struct Test {
    category: u8,
    scores: Arc<Scores>,
    side: Side,
    test: Check,
}

impl Test {
    pub fn matches(&self, src: IpAddr, dst: IpAddr) -> bool {
        let check = |ip| {
            let score = self.scores.get(ip, self.category);
            match &self.test {
                // The one-endpoint branches of DetectIPRepMatch also
                // compare an existing score to zero for isnotset.
                Check::Present(false) if matches!(self.side, Side::Source | Side::Destination) =>
                    score.is_none_or(|value| value == 0),
                Check::Present(want) => score.is_some() == *want,
                Check::Value(cmp) => score.is_some_and(|v| cmp.matches(v.into())),
            }
        };
        match self.side {
            Side::Source => check(src),
            Side::Destination => check(dst),
            Side::Any => check(src) || check(dst),
            Side::Both => check(src) && check(dst),
        }
    }
}

#[test]
fn zero_is_distinct_from_absence_and_overrides_a_prefix() {
    let mut scores = Scores::default();
    scores.read("192.0.2.0/24,1,12\n192.0.2.7/32,1,0\n2001:db8::/32,1,11");
    let db = Database { categories: [("test".into(), 1)].into(), scores: Arc::new(scores) };
    let host = "192.0.2.7".parse().unwrap();
    let other = "192.0.2.8".parse().unwrap();
    let absent = "198.51.100.1".parse().unwrap();
    assert!(db.parse("src,test,=,0").unwrap().matches(host, absent));
    assert!(db.parse("src,test,isnotset").unwrap().matches(host, other));
    assert!(db.parse("src,test,isset").unwrap().matches(host, other));
    assert!(!db.parse("any,test,isnotset").unwrap().matches(host, other));
    assert!(!db.parse("dst,test,!=,1").unwrap().matches(host, absent));
    assert!(db.parse("any,test,isnotset").unwrap().matches(host, absent));
    assert!(db.parse("both,test,>,10").unwrap().matches(other, "2001:db8::5".parse().unwrap()));
    assert!(!db.parse("both,test,isset").unwrap().matches(host, absent));
}

#[cfg(test)]
mod legacy;
