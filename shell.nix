let
  pkgs = import <nixpkgs> {};

in with pkgs;
  pkgs.mkShell {
    name = "suri-shell";

    buildInputs = [
      bash
      cargo
      rustc
      rust-analyzer
      rustfmt
      tree-sitter-grammars.tree-sitter-rust
      clang
      libclang.python
      libllvm
      hiredis
      file
      pkg-config
      elfutils
      jansson
      libbpf
      libcap_ng
      libevent
      libmaxminddb
      libnet
      libnetfilter_log
      libnetfilter_queue
      libnfnetlink
      libpcap
      libyaml
      lz4
      pcre2
      vectorscan
      zlib
      sphinx
    ] ++ lib.optional (pkgs ? xdp-tools) pkgs.xdp-tools;

    # the following is needed to be able to build ebpf files
    hardeningDisable = [
      "zerocallusedregs"
    ];

    packages = [
      (pkgs.python3.withPackages (python-pkgs: [
        python-pkgs.pyyaml
        python-pkgs.requests
      ]))
    ];

}
