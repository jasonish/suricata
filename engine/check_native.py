"""Check the local code and native dependencies of the Linux release artifacts."""
from pathlib import Path
import re
import subprocess
import sys

from package import MANIFEST, ROOT


# Review new boundaries in NATIVE.md before extending this list. This counts
# source inputs, including cfg(test) blocks, rather than estimating binary size.
BOUNDARIES = {
    "engine/embed/hashing.rs", "engine/embed/lib.rs",
    "engine/lz4/lib.rs", "engine/magic/lib.rs",
    "engine/packet/device.rs", "engine/packet/filter.rs", "engine/packet/lib.rs",
    "engine/packet/ring.rs", "engine/packet/trace.rs", "engine/packet/xdp.rs",
    "engine/pcre/lib.rs",
    "engine/plugin/keyword.rs", "engine/plugin/lib.rs", "engine/plugin/protocol.rs",
    "rust/src/ffi/strings.rs", "rust/src/utils/duration.rs", "rust/src/utils/ipaddr.rs",
}
# The derive crate emits tokens for the old API only in non-native builds.
# These HTP sources also serve the C interoperability test harness.
CONDITIONAL = {
    "rust/derive/src/applayerevent.rs", "rust/htp/src/connection_parser.rs",
    "rust/htp/src/hook.rs", "rust/htp/src/transaction.rs",
}
NATIVE_INPUTS = {"engine/packet/trace.c", "engine/packet/xdp.c", "engine/packet/xdp.h", "engine/packet/xdp-test.c"}


def revision_inputs(root):
    # A linked worktree can keep these three Git dependencies outside
    # the checkout. Source archives have only the fixed-format stamp.
    if (root / "SOURCE-REVISION").is_file() or not (root / ".git").exists():
        return set()

    def git(*args):
        p = subprocess.run(["git", *args], cwd=root, capture_output=True, text=True)
        return p.stdout.strip() if not p.returncode else None

    names = ["HEAD", "packed-refs"]
    branch = git("symbolic-ref", "-q", "HEAD")
    if branch:
        names.append(branch)
    return {(root / path).absolute() for name in names
            if (path := git("rev-parse", "--git-path", name)) and (root / path).is_file()}


def inputs(root, depfile):
    # Cargo's top-level dep-info is a single make rule. File names may
    # contain escaped spaces, including in the checkout directory itself.
    _, sep, deps = depfile.read_text().partition(": ")
    if not sep or not deps.strip():
        raise ValueError(f"empty or missing prerequisites in {depfile}")
    result = set()
    git_files = revision_inputs(root)
    for item in re.split(r"(?<!\\)\s+", deps.strip()):
        entry = root / item.replace("\\ ", " ")
        if entry in git_files and not entry.is_symlink():
            continue
        path = entry.resolve(strict=True)
        relative = path.relative_to(root)
        if relative == Path("SOURCE-REVISION"):
            if not re.fullmatch(rb"(?:[a-f0-9]{40}|[a-f0-9]{64}) \d{4}-\d\d-\d\d\n", path.read_bytes()):
                raise ValueError("invalid source revision")
            continue
        if relative.parts[0] not in {"engine", "rust", "etc"}:
            raise ValueError(f"unexpected release input {relative}")
        result.add(relative.as_posix())
    return result


def check_source(name, source):
    if not name.endswith((".rs", ".json", ".yaml", ".config")) and name not in NATIVE_INPUTS:
        raise ValueError(f"unreviewed native source {name}")
    if name.endswith(".rs") and name not in BOUNDARIES | CONDITIONAL:
        if re.search(r"\bunsafe\b", source):
            raise ValueError(f"unreviewed unsafe boundary {name}")


def check_dynamic(name, dynamic):
    libraries = set(re.findall(r"\(NEEDED\).*?\[(.*?)\]", dynamic))
    if not libraries:
        raise ValueError(f"no dynamic dependencies reported for {name}")
    for lib in libraries:
        if "/" in lib or lib.startswith(("libsuricata", "libhtp.")):
            raise ValueError(f"{name} requires {lib}")
    if re.search(r"\((?:RUNPATH|RPATH)\)", dynamic):
        raise ValueError(f"unexpected loader search path in {name}")
    return libraries


def check(build):
    targets = MANIFEST["binaries"] + [x for x in MANIFEST["libraries"] if x.endswith(".so")]
    files = set()
    for name in targets:
        files |= inputs(ROOT, build / Path(name).with_suffix(".d"))
        dynamic = subprocess.check_output(["readelf", "-d", build / name], text=True)
        print(name, "requires", *sorted(check_dynamic(name, dynamic)))
    for required in ["engine/lib.rs", "engine/main.rs", "rust/htp/src/lib.rs", "engine/embed/lib.rs"]:
        if required not in files:
            raise ValueError(f"missing dependency information for {required}")
    lines = {"rust": 0, "native": 0, "test": 0}
    for name in sorted(files):
        source = (ROOT / name).read_text()
        check_source(name, source)
        if name.endswith(".rs"):
            kind = "rust"
        elif name in NATIVE_INPUTS:
            kind = "test" if name.endswith("-test.c") else "native"
        else:
            continue
        lines[kind] += len(source.splitlines())
    for library in MANIFEST["libraries"]:
        if library.endswith(".a"):
            symbols = subprocess.check_output(["nm", "-g", "--defined-only", build / library],
                                              text=True, stderr=subprocess.PIPE)
            if "SCAfxdpTestRings" in symbols:
                raise ValueError("XDP test code in the static embedding library")
    total = sum(lines.values())
    print(f"{len(files)} local inputs, {lines['rust']} Rust lines, {lines['native']} C/header lines, "
          f"{lines['test']} C test lines, {100 * lines['rust'] / total:.2f}% Rust including test code")
    tree = subprocess.check_output(["cargo", "tree", "--offline", "--locked", "--workspace",
                                    "--edges", "normal,build", "--prefix", "none"], text=True)
    bindings = {name for name in re.findall(r"^(\S+) v\d", tree, re.M)
                if name.endswith(("-sys", "-src"))}
    reviewed = {"libz-sys", "lua-src", "luajit-src", "mlua-sys", "pcre2-sys", "zstd-sys"}
    if bindings - reviewed:
        raise ValueError(f"unreviewed native dependencies {sorted(bindings - reviewed)}")
    print("Workspace sys and source crates", *sorted(bindings))


if __name__ == "__main__":
    check(Path(sys.argv[1] if len(sys.argv) > 1 else "target/debug"))
