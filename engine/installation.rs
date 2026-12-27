//! Shared, relocatable layout for the engine and its control client.
//! A binary in a Cargo build directory has no installation prefix.
use std::path::{Path, PathBuf};

fn from_exe(exe: &Path) -> Option<&Path> {
    let dir = exe.parent()?;
    if dir.ends_with("bin") || dir.ends_with("sbin") { dir.parent() } else { None }
}

pub fn prefix() -> Option<PathBuf> {
    from_exe(&std::env::current_exe().ok()?).map(Path::to_owned)
}

// Distribution packages under /usr generally keep their mutable files
// under /var. Honor the self-contained layout if installed there.
pub fn state_dir() -> PathBuf {
    match prefix() {
        Some(prefix) if prefix != Path::new("/usr") || prefix.join("var/run/suricata").is_dir() =>
            prefix.join("var"),
        _ => PathBuf::from("/var"),
    }
}

#[cfg(any(unix, test))]
pub fn socket(name: Option<&str>) -> PathBuf {
    state_dir().join("run/suricata").join(name.unwrap_or("suricata-command.socket"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installed_and_in_tree_programs() {
        assert_eq!(from_exe(Path::new("/opt/sc/bin/suricatasc")), Some(Path::new("/opt/sc")));
        assert_eq!(from_exe(Path::new("/sbin/suricata")), Some(Path::new("/")));
        assert_eq!(from_exe(Path::new("/work/target/debug/suricata")), None);
        assert_eq!(socket(Some("/tmp/test.socket")), Path::new("/tmp/test.socket"));
        assert!(socket(Some("custom.socket")).ends_with("run/suricata/custom.socket"));
    }
}
