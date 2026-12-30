//! Keep the feature tokens and support labels consumed by Suricata-Verify.
//! Distinguish the registered run modes from available implementations.

use std::io::{self, Write};

fn field(out: &mut impl Write, key: &str, value: impl std::fmt::Display) -> io::Result<()> {
    writeln!(out, "  {key:<41}{value}")
}

fn status(out: &mut impl Write, key: &str, enabled: bool) -> io::Result<()> {
    field(out, key, if enabled { "yes" } else { "no" })
}

pub fn show(out: &mut impl Write) -> io::Result<()> {
    let linux = cfg!(target_os = "linux");
    #[cfg(target_os = "linux")]
    let (xsk, bpf, xdp) = (suricata_packet::xdp::AVAILABLE, suricata_packet::filter::available(),
        suricata_packet::filter::xdp_available());
    #[cfg(not(target_os = "linux"))]
    let (xsk, bpf, xdp) = (false, false, false);
    let magic = suricata_magic::available();
    let jit = suricata_pcre::jit_available();
    let mut features = vec![];
    if cfg!(feature = "debug") { features.push("DEBUG"); }
    if cfg!(feature = "debug-validate") { features.push("DEBUG_VALIDATION"); }
    if linux { features.push("NFQ"); }
    features.push("PCAP_SET_BUFF");
    if linux { features.extend(["AF_PACKET", "HAVE_PACKET_FANOUT"]); }
    if jit { features.push("PCRE_JIT"); }
    features.extend(["HTTP2_DECOMPRESSION", "HAVE_LUA"]);
    if crate::config::JA3.built { features.push("HAVE_JA3"); }
    if crate::config::JA4.built { features.push("HAVE_JA4"); }
    if bpf { features.push("EBPF"); }
    if cfg!(unix) { features.push("UNIX_SOCKET"); }
    if magic { features.push("MAGIC"); }
    features.push("RUST");
    writeln!(out, "Features: {}", features.join(" "))?;
    let endian = if cfg!(target_endian = "little") { "Little" } else { "Big" };
    writeln!(out, "{}-bits, {endian}-endian architecture", usize::BITS)?;
    writeln!(out, "compiled with LibHTP v{}", env!("CARGO_PKG_VERSION"))?;
    writeln!(out, "\nSuricata Configuration:")?;
    status(out, "AF_PACKET support:", linux)?;
    status(out, "AF_XDP support:", xsk)?;
    status(out, "DPDK support:", false)?;
    status(out, "eBPF support:", bpf)?;
    status(out, "XDP support:", xdp)?;
    status(out, "PF_RING support:", false)?;
    status(out, "NFQueue support:", linux)?;
    for key in ["NFLOG support:", "IPFW support:", "Netmap support:", "DAG enabled:",
            "Napatech enabled:", "WinDivert enabled:", "Npcap support:"] {
        status(out, key, false)?;
    }
    writeln!(out)?;
    status(out, "Unix socket enabled:", cfg!(unix))?;
    status(out, "Detection enabled:", true)?;
    writeln!(out)?;
    status(out, "Libmagic support:", magic)?;
    status(out, "libjansson support:", false)?;
    status(out, "hiredis support:", false)?;
    status(out, "hiredis async with libevent:", false)?;
    status(out, "PCRE jit:", jit)?;
    status(out, "GeoIP2 support:", false)?;
    status(out, "JA3 support:", crate::config::JA3.built)?;
    status(out, "JA4 support:", crate::config::JA4.built)?;
    status(out, "Hyperscan support:", false)?;
    status(out, "Hwloc support:", false)?;
    status(out, "Libnet support:", false)?;
    status(out, "liblz4 support:", suricata_lz4::available())?;
    status(out, "Landlock support:", linux)?;
    status(out, "Systemd support:", linux)?;
    writeln!(out)?;
    field(out, "Application engine:", "Rust")?;
    field(out, "Rust compiler path:", env!("SC_RUSTC_PATH"))?;
    field(out, "Rust compiler version:", env!("SC_RUSTC_VERSION"))?;
    field(out, "Cargo path:", env!("SC_CARGO_PATH"))?;
    field(out, "Cargo version:", env!("SC_CARGO_VERSION"))?;
    writeln!(out)?;
    status(out, "Python support:", false)?;
    status(out, "Install suricatactl:", true)?;
    status(out, "Install suricatasc:", cfg!(unix))?;
    status(out, "Install suricata-update:", false)?;
    writeln!(out)?;
    for key in ["Profiling enabled:", "Profiling locks enabled:", "Profiling rules enabled:"] {
        status(out, key, false)?;
    }
    writeln!(out)?;
    status(out, "Plugin support (experimental):", true)?;
    status(out, "DPDK Bond PMD:", false)?;
    writeln!(out, "\nPlugins:")?;
    status(out, "nDPI:", false)?;
    writeln!(out, "\nDevelopment settings:")?;
    status(out, "Unit tests enabled:", cfg!(test))?;
    status(out, "Debug output enabled:", cfg!(feature = "debug"))?;
    status(out, "Debug validation enabled:", cfg!(feature = "debug-validate"))?;
    status(out, "QA-simulation enabled:", false)?;
    status(out, "Fuzz targets enabled:", false)?;
    writeln!(out, "\nGeneric build parameters:")?;
    if let Some(prefix) = crate::installation::prefix() {
        let config = crate::config::directory(&prefix);
        let state = crate::installation::state_dir();
        field(out, "Installation prefix:", prefix.display())?;
        field(out, "Configuration directory:", format_args!("{}/", config.display()))?;
        field(out, "Log directory:", format_args!("{}/", state.join("log/suricata").display()))?;
        writeln!(out)?;
        field(out, "--prefix", prefix.display())?;
        field(out, "--sysconfdir", config.parent().unwrap().display())?;
        field(out, "--localstatedir", state.display())?;
        field(out, "--datarootdir", prefix.join("share").display())?;
    } else {
        field(out, "Installation prefix:", "(uninstalled)")?;
        field(out, "Configuration directory:", "(embedded)")?;
        field(out, "Log directory:", ".")?;
    }
    writeln!(out)?;
    field(out, "Host:", env!("SC_TARGET"))?;
    field(out, "Compiler:", "rustc")?;
    Ok(())
}
