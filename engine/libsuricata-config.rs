//! Compiler and linker flags for migrated libsuricata clients.
#![forbid(unsafe_code)]
use clap::Parser;
use std::path::Path;

#[derive(Parser)]
#[command(name = "libsuricata-config", version)]
struct Options {
    #[arg(long)]
    cflags: bool,
    #[arg(long)]
    libs: bool,
    #[arg(long = "static")]
    archive: bool,
}

impl Options {
    fn flags(&self, include: &Path, lib: &Path) -> String {
        let mut flags = String::new();
        if self.cflags { flags.push_str(&format!(" -I{}", include.display())); }
        if self.libs {
            let shared = lib.join(format!("{}suricata_embed{}", std::env::consts::DLL_PREFIX,
                std::env::consts::DLL_SUFFIX));
            if self.archive || !shared.is_file() {
                flags.push_str(&format!(" {}/libsuricata_embed.a", lib.display()));
                // Native dependencies of the Linux staticlib, in rustc link order.
                #[cfg(target_os = "linux")]
                if suricata_packet::xdp::AVAILABLE { flags.push_str(" -lxdp"); }
                #[cfg(target_os = "linux")]
                if suricata_packet::trace::AVAILABLE { flags.push_str(" -lunwind"); }
                flags.push_str(" -lz -ldl -lpcap -lpcre2-8 -lgcc_s -lutil -lrt -lpthread -lm -ldl -lc");
            } else {
                flags.push_str(&format!(" -L{} -lsuricata_embed", lib.display()));
            }
        }
        flags
    }
}

fn main() -> anyhow::Result<()> {
    let opts = Options::parse();
    if std::env::args_os().len() == 1 {
        println!("usage: suricata-config [--cflags] [--libs] [--static]");
        return Ok(())
    }
    let exe = std::env::current_exe()?;
    let bin = exe.parent().unwrap();
    let prefix = bin.parent().unwrap_or(bin);
    let (include, lib) = if bin.ends_with("bin") {
        (prefix.join("include/suricata"), prefix.join("lib"))
    } else {
        (Path::new(env!("CARGO_MANIFEST_DIR")).join("engine"), bin.to_owned())
    };
    println!("{}", opts.flags(&include, &lib));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_flags_follow_includes_and_select_archive() {
        let opts = Options::parse_from(["config", "--libs", "--static", "--cflags"]);
        let flags = opts.flags(Path::new("/sdk/include"), Path::new("/sdk/lib"));
        assert!(flags.starts_with(" -I/sdk/include /sdk/lib/libsuricata_embed.a "));
        assert!(flags.contains(" -lpcap "));
        assert!(flags.contains(" -lpcre2-8 "));
    }
}
