//! Rule registration metadata shared by CLI discovery and requires checks.
//! Keep the release's text feature labels separately from its JSON flags.
use serde_json::Value;
use std::collections::HashMap;
use std::sync::LazyLock;

type Entry = (&'static str, Value, Vec<&'static str>);

static TABLE: LazyLock<Vec<Entry>> = LazyLock::new(|| {
    serde_json::from_str(include_str!("keywords.json")).expect("invalid keyword metadata")
});

static NAMES: LazyLock<HashMap<&str, &str>> = LazyLock::new(|| {
    let mut names = HashMap::new();
    for (name, data, _) in TABLE.iter() {
        assert!(names.insert(*name, *name).is_none());
        if let Some(alias) = data.get("alias").and_then(Value::as_str) {
            assert!(names.insert(alias, *name).is_none());
        }
    }
    names
});

pub fn canonical(name: &str) -> Option<&'static str> {
    NAMES.get(name).copied()
}

pub(crate) fn check_strict(config: &std::collections::BTreeMap<String, String>,
        strict: Option<&str>, extensions: &Extensions) -> anyhow::Result<()> {
    let Some(names) = strict.filter(|s| *s != "all") else { return Ok(()) };
    for name in names.split(',').filter(|s| !s.is_empty()) {
        let key = name.to_ascii_lowercase();
        if canonical(&key).is_none() && !extensions.contains_key(&key) {
            crate::rules::log_load(config, &format!("Warning: detect-parse: 'strict' command line argument '{name}' not found"))?;
        }
    }
    Ok(())
}

pub(crate) type Extensions = std::collections::BTreeMap<String, std::sync::Arc<dyn suricata_plugin::keyword::Keyword>>;

// Thread-local plugin resources must be closed in reverse order by the
// worker that opened them. An early error also drops the partial list.
pub(crate) struct Worker<'a> {
    opened: Vec<&'a dyn suricata_plugin::keyword::Keyword>,
    local: std::marker::PhantomData<std::rc::Rc<()>>,
}

impl<'a> Worker<'a> {
    pub(crate) fn start(keywords: &'a Extensions) -> anyhow::Result<Self> {
        let mut worker = Self { opened: Vec::new(), local: Default::default() };
        for (name, keyword) in keywords {
            keyword.open_worker().map_err(|e| anyhow::anyhow!("keyword {name}: {e}"))?;
            worker.opened.push(keyword.as_ref());
        }
        Ok(worker)
    }
}

impl Drop for Worker<'_> {
    fn drop(&mut self) {
        for keyword in self.opened.iter().rev() { keyword.close_worker(); }
    }
}

pub(crate) fn register(modules: &[suricata_plugin::Module],
                       config: &std::collections::BTreeMap<String, String>) -> anyhow::Result<Extensions> {
    let mut extensions = Extensions::new();
    for keyword in modules.iter().flat_map(|m| &m.keywords) {
        let name = keyword.name();
        anyhow::ensure!(name.as_bytes().first().is_some_and(u8::is_ascii_lowercase) &&
            name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-')),
            "invalid packet keyword name {name}");
        anyhow::ensure!(canonical(name).is_none() && !name.strip_suffix(".buffer")
            .is_some_and(|proto| crate::template::registered(config, proto).is_some()) &&
            extensions.insert(name.to_owned(), keyword.clone()).is_none(), "duplicate keyword {name}");
    }
    Ok(extensions)
}

fn details(out: &mut impl std::io::Write, (_, data, flags): &Entry, prefix: &str) -> std::io::Result<()> {
    if let Some(text) = data["description"].as_str() { writeln!(out, "{prefix}Description: {text}")?; }
    writeln!(out, "{prefix}Features: {}", flags.join(","))?;
    if let Some(url) = data["doc"].as_str() { writeln!(out, "{prefix}Documentation: {url}")?; }
    if let Some(other) = data["alternative"].as_str() { writeln!(out, "{prefix}Replaced by: {other}")?; }
    Ok(())
}

pub fn show(mode: Option<&str>, config: &std::collections::BTreeMap<String, String>, keywords: &Extensions) -> anyhow::Result<()> {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    let extensions = crate::template::names(config).map(|name| format!("{name}.buffer"))
        .chain(keywords.keys().cloned()).collect::<Vec<_>>();
    let extra = |name: &str| -> Entry {
        if let Some(keyword) = keywords.get(name) {
            return ("", serde_json::json!({"description": keyword.description(),
                "features": ["negated"]}), vec!["negated"])
        }
        ("", serde_json::json!({"description":format!("inspect the {name} message body"),
            "features":["sticky_buffer"]}), vec!["sticky_buffer"])
    };
    let public = || TABLE.iter().filter(|entry| entry.0 != "template");
    match mode {
        None => {
            writeln!(out, "=====Supported keywords=====")?;
            for (name, _, _) in public() { writeln!(out, "- {name}")?; }
            for name in &extensions { writeln!(out, "- {name}")?; }
        }
        Some("json") => {
            use serde::ser::{SerializeMap, Serializer};
            let mut serializer = serde_json::Serializer::new(&mut out);
            let mut map = serializer.serialize_map(Some(TABLE.len() + extensions.len()))?;
            for (name, data, _) in TABLE.iter() { map.serialize_entry(name, data)?; }
            for name in &extensions { map.serialize_entry(name, &extra(name).1)?; }
            map.end()?;
        }
        Some("csv") => {
            writeln!(out, "name;description;app layer;features;documentation")?;
            for (name, data, flags) in public() {
                let flags = flags.join(":");
                writeln!(out, "{name};{};Unset;{flags};{};", data["description"].as_str().unwrap_or(""),
                    data["doc"].as_str().unwrap_or(""))?;
            }
            for name in &extensions {
                let (_, data, flags) = extra(name);
                writeln!(out, "{name};{};Unset;{};;", data["description"].as_str().unwrap_or(""), flags.join(":"))?;
            }
        }
        Some("all") => {
            for entry in public() {
                writeln!(out, "{}:", entry.0)?;
                details(&mut out, entry, "\t")?;
            }
            for name in &extensions {
                writeln!(out, "{name}:")?;
                details(&mut out, &extra(name), "\t")?;
            }
        }
        Some(name) if extensions.iter().any(|s| s == name) => {
            writeln!(out, "= {name} =")?;
            details(&mut out, &extra(name), "")?;
        }
        Some(name) => {
            let Some(entry) = TABLE.iter().find(|e| e.0 == name) else {
                writeln!(out, "Non existing keyword")?;
                anyhow::bail!("unknown keyword {name}");
            };
            writeln!(out, "= {name} =")?;
            details(&mut out, entry, "")?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_initialization_failure() {
        use std::io;
        use std::sync::{Arc, Mutex};
        use suricata_plugin::keyword::{Keyword, Packet, Prior};
        struct Test(&'static str, Arc<Mutex<Vec<(&'static str, bool)>>>);
        impl Keyword for Test {
            fn name(&self) -> &str { self.0 }
            fn description(&self) -> &str { "worker test" }
            fn compile(&self, _: &str, _: bool, _: &[Prior]) -> io::Result<Vec<u8>> { unreachable!() }
            fn matches(&self, _: &[u8], _: &Packet) -> Option<bool> { unreachable!() }
            fn open_worker(&self) -> io::Result<()> {
                self.1.lock().unwrap().push((self.0, true));
                if self.0 == "test_failing_keyword" { return Err(io::Error::other("initialization failed")) }
                Ok(())
            }
            fn close_worker(&self) { self.1.lock().unwrap().push((self.0, false)); }
        }
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut registered = Extensions::new();
        for name in ["first", "second", "test_failing_keyword", "unreached"] {
            registered.insert(name.to_owned(), Arc::new(Test(name, log.clone())));
        }
        let rules = vec![crate::rules::Rule::parse("alert tcp any any -> any any (sid:1;)").unwrap()];
        let mut control: crate::control::Control<'_> = crate::driver::test_control(rules);
        control.keywords = &registered;
        let failure = Worker::start(control.keywords).err().unwrap();
        assert!(failure.to_string().contains("test_failing_keyword"));
        assert_eq!(*log.lock().unwrap(), [("first", true), ("second", true),
            ("test_failing_keyword", true), ("second", false), ("first", false)]);
    }

    #[test]
    fn keyword_json_preserves_reference_field_order() {
        let (_, data, _) = TABLE.iter().find(|e| e.0 == "tcp.ack").unwrap();
        let keys: Vec<_> = data.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(keys, ["description", "doc", "alias", "features"]);
    }

    #[test]
    fn registered_names_and_aliases() {
        assert_eq!(canonical("http.uri.normalized"), Some("http.uri"));
        assert_eq!(canonical("flags"), Some("tcp.flags"));
        assert_eq!(canonical("unknown"), None);
        for (name, _, _) in TABLE.iter() {
            assert_eq!(canonical(name), Some(*name));
        }
    }
}
