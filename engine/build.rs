//! Build metadata presented by --build-info, including cross targets.
use std::env;
use std::path::Path;
use std::process::Command;

fn git(args: &[&str]) -> Option<String> {
    let output = Command::new("git").args(args).output().ok()?;
    if !output.status.success() { return None }
    Some(String::from_utf8(output.stdout).ok()?.trim().to_owned())
}

fn source_revision() -> Option<String> {
    if Path::new("SOURCE-REVISION").is_file() {
        println!("cargo:rerun-if-changed=SOURCE-REVISION");
        return std::fs::read_to_string("SOURCE-REVISION").ok();
    }
    // Never inherit a revision from a parent checkout when building
    // unpacked source. Support both a clone and a linked Git worktree.
    if !Path::new(".git").exists() { return None }
    let branch = git(&["symbolic-ref", "-q", "HEAD"]);
    for name in ["HEAD", "packed-refs"].into_iter().chain(branch.as_deref()) {
        if let Some(path) = git(&["rev-parse", "--git-path", name]) {
            if Path::new(&path).is_file() { println!("cargo:rerun-if-changed={path}"); }
        }
    }
    git(&["log", "-1", "--no-show-signature", "--format=%H %cs", "HEAD"])
}

fn program_version() -> String {
    let version = env::var("CARGO_PKG_VERSION").unwrap();
    if !version.contains("-dev") { return format!("{version} RELEASE") }
    if let Some(source) = source_revision() {
        if let Some((commit, date)) = source.trim().split_once(' ') {
            if matches!(commit.len(), 40 | 64) && commit.bytes().all(|c| c.is_ascii_hexdigit()) &&
                    date.len() == 10 && date.bytes().enumerate().all(|(i, c)|
                        if i == 4 || i == 7 { c == b'-' } else { c.is_ascii_digit() }) {
                return format!("{version} ({} {date})", &commit[..10])
            }
        }
    }
    version
}

fn main() {
    println!("cargo:rerun-if-changed=engine/build.rs");
    println!("cargo:rustc-env=SC_PROGRAM_VERSION={}", program_version());
    println!("cargo:rustc-env=SC_TARGET={}", env::var("TARGET").unwrap());
    for tool in ["RUSTC", "CARGO"] {
        let path = env::var_os(tool).unwrap();
        let version = Command::new(&path).arg("--version").output().unwrap();
        assert!(version.status.success());
        println!("cargo:rustc-env=SC_{tool}_VERSION={}", String::from_utf8_lossy(&version.stdout).trim());
        println!("cargo:rustc-env=SC_{tool}_PATH={}", path.to_string_lossy());
    }
}
