"""Build and run Linux clients using only a staged Cargo installation."""
import json
from pathlib import Path
import shlex
import subprocess
import sys
import tarfile
import tempfile

from check_installation import check as check_installation
from check_shipped_rules import installed as check_installed_rules
from check_host import check as check_host, command_output
from check_observe import check as check_observe
from check_protocol_plugin import check as check_protocol
from check_keyword_plugin import check as check_keywords
from package import MANIFEST, ROOT, archive, stage


def check(build):
    root = Path(tempfile.mkdtemp(prefix="release.", dir=ROOT / "target"))
    print(root, flush=True)
    prefix = root / "installed"
    image = root / "image"
    stage(build, image, prefix)
    artifact = root / "suricata.tar.gz"
    archive(image, artifact)
    with tarfile.open(artifact) as package:
        # Only unpack into this private test directory.
        package.extractall(root / "unpacked", filter="data")
    (root / "unpacked" / prefix.relative_to("/")).rename(prefix)
    binary = prefix / "bin"
    assert sorted(p.name for p in binary.iterdir()) == sorted(MANIFEST["binaries"])
    for name in MANIFEST["binaries"]:
        subprocess.run([binary / name, "--help"], check=True, cwd=root, stdout=subprocess.DEVNULL)
    check_installation(binary)
    check_installed_rules(prefix, root)
    config = prefix / "etc/suricata/suricata.yaml"
    assert config.stat().st_mode & 0o777 == 0o600
    fixture = ROOT / "../../verify/master/tests/detect-icmp-id-01"
    args = ["-c", config, "-S", fixture / "test.rules", "-k", "none"]
    subprocess.run([binary / "suricata", "-T", *args], cwd=root, check=True)
    subprocess.run([binary / "suricata", "-T", *args[2:]], cwd=root, check=True)
    programs = [binary / "suricata"]
    includes = subprocess.check_output([binary / "libsuricata-config", "--cflags"], text=True, cwd=root)
    for name, plugin in [("loggers", "c-custom-loggers"), ("example", "c-json-filetype"), ("capture", "ci-capture")]:
        subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
                        ROOT / f"examples/plugins/{plugin}/rust-engine.c", *shlex.split(includes),
                        "-o", root / f"{name}.so"], check=True, cwd=root)
    check_protocol(build.resolve(), root / "protocol", programs[0])
    check_keywords(programs[0], root / "keywords", shlex.split(includes))
    for mode in ("shared", "static"):
        options = ["--cflags", "--libs"] + (["--static"] if mode == "static" else [])
        flags = subprocess.check_output([binary / "libsuricata-config", *options], text=True, cwd=root)
        program = root / mode
        subprocess.run(["cc", ROOT / "examples/lib/simple/rust-engine.c", "-o", program,
                        *shlex.split(flags), "-Wl,-rpath," + str(prefix / "lib")], cwd=root, check=True)
        programs.append(program)
        if mode == "shared":
            cpp = root / "cplusplus"
            subprocess.run(["c++", ROOT / "examples/lib/cplusplus/rust-engine.cpp", "-o", cpp,
                            *shlex.split(flags), "-Wl,-rpath," + str(prefix / "lib")], check=True, cwd=root)
            programs.append(cpp)
        for name in ("custom", "live", "simple/utilities"):
            source = f"{name}.c" if name == "simple/utilities" else f"{name}/rust-engine.c"
            client = root / f"{Path(name).name}-{mode}"
            subprocess.run(["cc", "-Wall", "-Wextra", "-Werror", ROOT / f"examples/lib/{source}",
                            "-o", client, *shlex.split(flags), "-lpcap", "-Wl,-rpath," + str(prefix / "lib")],
                           cwd=root, check=True)
            if name == "custom":
                check_host(client, config, root / f"worker-{mode}")
            elif name == "simple/utilities":
                subprocess.run([client], cwd=root, check=True)
    baseline = None
    for program in programs:
        check_observe(program, build.resolve(), root, config)
        folder = root / (program.name + "-logs")
        folder.mkdir()
        subprocess.run([program, *args, "-l", folder, "-r", fixture / "input.pcap"], cwd=root, check=True)
        events = command_output(folder / "eve.json")
        assert any(json.loads(line)["event_type"] == "alert" for line in events.splitlines())
        if baseline is None:
            baseline = events
        assert events == baseline
    print("CLI, shared and static C clients matched")


if __name__ == "__main__":
    check(Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "target/debug")
