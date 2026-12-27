fn main() {
    // lua-src asks rustc to defer the vendored interpreter to the final
    // native link. C clients only have this static archive after staging.
    // Bundle the same Lua 5.4 archive from mlua-sys's native search path.
    println!("cargo:rustc-link-lib=static:+bundle=lua5.4");
    println!("cargo:rerun-if-changed=build.rs");
}
