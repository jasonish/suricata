//! Linux standalone restrictions. Build the allow list before opening
//! rule files, and before new threads inherit the caller's restrictions.
use anyhow::Result;
use landlock::{Access, AccessFs, AccessNet, BitFlags, NetPort, PathBeneath, Ruleset,
    RulesetAttr, RulesetCreated, RulesetCreatedAttr, RulesetStatus, ABI};
use nix::fcntl::{open, OFlag};
use nix::sys::stat::Mode;
use std::collections::BTreeMap;
use std::fs::File;
use std::path::Path;

type Config = BTreeMap<String, String>;

fn parent(path: &Path) -> &Path {
    path.parent().filter(|dir| !dir.as_os_str().is_empty()).unwrap_or(Path::new("."))
}

fn entries<'a>(config: &'a Config, name: &'a str) -> impl Iterator<Item = &'a str> {
    if config.get(name).is_some_and(|v| !v.is_empty()) {
        eprintln!("Warning: landlock: Invalid {name} configuration section: expected a list");
    }
    config.iter().filter_map(move |(key, value)| {
        let index = key.strip_prefix(name)?.strip_prefix('.')?;
        index.parse::<usize>().ok().map(|_| value.as_str())
    })
}

fn grant(rules: &mut RulesetCreated, path: &Path, access: BitFlags<AccessFs>) {
    let mut flags = OFlag::O_PATH | OFlag::O_CLOEXEC;
    if access.contains(AccessFs::ReadDir) || access.contains(AccessFs::MakeDir) {
        flags |= OFlag::O_DIRECTORY;
    }
    let fd = match open(path, flags, Mode::empty()) {
        Ok(fd) => File::from(fd),
        Err(e) => {
            eprintln!("Error: landlock: Can't open {}: {e}", path.display());
            return
        }
    };
    if let Err(e) = rules.add_rule(PathBeneath::new(fd, access)) {
        eprintln!("Error: landlock: Can't add rule for {}: {e}", path.display());
    }
}

// The reference reads YAML datasets before enabling Landlock. Rust
// loads them with the rules, so grant read access to the named file.
// Only a state file needs write and truncate access.
fn dataset(rules: &mut RulesetCreated, path: &Path, state: bool) {
    use std::os::unix::fs::OpenOptionsExt;
    let file = File::options().read(true).write(state).create(state).truncate(false)
        .custom_flags(nix::libc::O_NONBLOCK | nix::libc::O_NOFOLLOW).mode(0o644).open(path);
    match file {
        Ok(fd) if fd.metadata().is_ok_and(|m| m.is_file()) => {
            let mut access = BitFlags::from(AccessFs::ReadFile);
            if state { access |= AccessFs::WriteFile | AccessFs::Truncate; }
            if let Err(e) = rules.add_rule(PathBeneath::new(fd, access)) {
                eprintln!("Error: landlock: Can't add dataset rule for {}: {e}", path.display());
            }
        }
        _ => eprintln!("Warning: landlock: Can't grant dataset permission for {}", path.display()),
    }
}

pub fn apply(config: &Config, args: &crate::Cli, socket: bool) -> Result<()> {
    let value = |name: &str| config.get(name).map(String::as_str);
    if value("security.landlock.enabled").and_then(crate::config::boolean) != Some(true) {
        return crate::config::diagnostic(config, "Config: landlock: Landlock is not enabled in configuration")
    }
    // ABI 9 adds pathname UNIX socket resolution. The crate masks
    // unsupported rights on older kernels, as in util-landlock.c.
    let mut rules = Ruleset::default()
        .handle_access(AccessFs::from_all(ABI::V9))?
        .handle_access(AccessNet::BindTcp | AccessNet::ConnectTcp)?
        .create()?;
    let read = AccessFs::ReadDir | AccessFs::ReadFile;
    let write = AccessFs::WriteFile | AccessFs::MakeDir | AccessFs::MakeReg |
        AccessFs::RemoveFile | AccessFs::MakeSock | AccessFs::Truncate | AccessFs::IoctlDev;
    grant(&mut rules, Path::new(value("default-log-dir").unwrap_or(".")), write);
    let data = Path::new(value("default-data-dir").unwrap_or("/var/lib/suricata/data"));
    if data.is_dir() { grant(&mut rules, data, read | write); }
    for key in config.keys() {
        let Some(set) = key.strip_prefix("datasets.").and_then(|k| k.strip_suffix(".type")) else { continue };
        if set.contains('.') || matches!(set, "rules" | "defaults" | "limits") { continue }
        let state = value(&format!("datasets.{set}.state"));
        if let Some(name) = state.or_else(|| value(&format!("datasets.{set}.load"))).filter(|v| !v.is_empty()) {
            dataset(&mut rules, &data.join(name), state.is_some());
        }
    }
    if let Some(path) = &args.read {
        grant(&mut rules, if path.is_dir() { path } else { parent(path) }, read);
    }
    if let Some(path) = args.rules.as_deref().or(args.extra_rules.as_deref()) {
        grant(&mut rules, parent(path), read);
    }
    if let Some(path) = &args.pidfile { grant(&mut rules, parent(path), write); }
    if socket {
        let name = value("unix-command.filename");
        let path = crate::installation::socket(name);
        grant(&mut rules, parent(&path), write);
    }
    if args.rules.is_none() {
        if let Some(path) = value("default-rule-path") { grant(&mut rules, Path::new(path), read); }
    }
    for (setting, rights) in [("security.landlock.directories.read", read),
            ("security.landlock.directories.write", write),
            ("security.landlock.unix-sockets", AccessFs::ResolveUnix.into())] {
        for path in entries(config, setting) { grant(&mut rules, Path::new(path), rights); }
    }
    for (setting, access) in [("security.landlock.network.connect.tcp", AccessNet::ConnectTcp),
            ("security.landlock.network.bind.tcp", AccessNet::BindTcp)] {
        for text in entries(config, setting) {
            match text.parse::<u16>() {
                Ok(port @ 1..) => { rules = rules.add_rule(NetPort::new(port, access))?; }
                _ => eprintln!("Warning: landlock: Invalid port '{text}' in {setting}: expected a value in [1, 65535]"),
            }
        }
    }
    let status = rules.restrict_self()?;
    if status.ruleset == RulesetStatus::NotEnforced {
        eprintln!("Error: landlock: Kernel does not support Landlock");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configuration_paths_and_sequences() {
        assert_eq!(parent(Path::new("local.rules")), Path::new("."));
        assert_eq!(parent(Path::new("/foo/rules")), Path::new("/foo"));
        let c = Config::from([("list.0".into(), "first".into()), ("list.2".into(), "last".into()),
            ("list.1.name".into(), "nested".into()), ("lists.0".into(), "another".into())]);
        assert_eq!(entries(&c, "list").collect::<Vec<_>>(), ["first", "last"]);
    }
}
