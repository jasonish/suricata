fn main() {
    println!("cargo:rustc-check-cfg=cfg(af_xdp)");
    println!("cargo:rustc-check-cfg=cfg(local_unwind)");
    println!("cargo:rerun-if-changed=trace.c");
    println!("cargo:rerun-if-changed=xdp.c");
    println!("cargo:rerun-if-changed=xdp.h");
    println!("cargo:rerun-if-changed=xdp-test.c");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux") { return }
    // The libunwind cursor and entry point names depend on the target.
    // Keep this independent of the optional AF_XDP capture library.
    if let Ok(unwind) = pkg_config::Config::new().atleast_version("1.4")
            .cargo_metadata(false).probe("libunwind") {
        cc::Build::new().includes(&unwind.include_paths).file("trace.c").compile("suricata_trace");
        for path in unwind.link_paths { println!("cargo:rustc-link-search=native={}", path.display()); }
        for lib in unwind.libs { println!("cargo:rustc-link-lib={lib}"); }
        println!("cargo:rustc-cfg=local_unwind");
    }
    // libxdp exposes ring operations as header-only functions. Keep
    // the rest of the capture sources available without its headers.
    let Ok(library) = pkg_config::Config::new().atleast_version("1.2")
        .cargo_metadata(false).probe("libxdp") else { return };
    cc::Build::new().includes(&library.include_paths).file("xdp.c").compile("suricata_xsk");
    // Only the test module requests this archive at link time.
    cc::Build::new().cargo_metadata(false).includes(&library.include_paths)
        .file("xdp-test.c").compile("suricata_xsk_test");
    for path in library.link_paths { println!("cargo:rustc-link-search=native={}", path.display()); }
    for lib in library.libs { println!("cargo:rustc-link-lib={lib}"); }
    println!("cargo:rustc-cfg=af_xdp");
}
