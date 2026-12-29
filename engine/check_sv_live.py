"""Stage a private, rootless Suricata-Verify live run on Linux."""
import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile

import yaml


# Mount over the paths that ip netns and scripts use only after unshare has
# made a private mount tree. Never bring up or reconfigure a host interface.
RUN = """
test "$(ip -o link show | wc -l)" -eq 1
ip link show dev lo >/dev/null
mount --bind "$PWD/run" /run
mount --bind "$PWD/temp" /tmp
exec python3 -B live/run.py --exact "$@"
"""


def archive(sv, root):
    revision = subprocess.check_output(["git", "-C", sv, "rev-parse", "HEAD"], text=True).strip()
    print("SV", revision, flush=True)
    with subprocess.Popen(["git", "-C", sv, "archive", revision, "live", "lib"],
                          stdout=subprocess.PIPE) as proc:
        with tarfile.open(fileobj=proc.stdout, mode="r|") as files:
            files.extractall(root, filter="data")
        if proc.wait():
            raise RuntimeError("could not export live fixtures")
    # map-root-user maps just one group. The kernel rejects the full range
    # the runner uses for hosts with a complete GID map.
    runner = root / "live/run.py"
    source = runner.read_text()
    setting = "net.ipv4.ping_group_range=0 2147483647"
    runner.write_text(source.replace(setting, "net.ipv4.ping_group_range=0 0"))


def stage(root, reference, binaries):
    for name in ("src", "rust/target/release", "etc", "run", "temp"):
        (root / name).mkdir(parents=True)
    for name in ("suricata.yaml", "threshold.config", "etc/classification.config", "etc/reference.config"):
        shutil.copyfile(reference / name, root / name)
    (root / "rules").symlink_to(reference / "rules")
    for name in ("src/suricata", "rust/target/release/suricatasc"):
        program = binaries / Path(name).name if binaries else reference / name
        if not os.access(program, os.X_OK):
            raise FileNotFoundError(program)
        (root / name).symlink_to(program)
    subprocess.run([root / "src/suricata", "-V"], check=True)


def use_local_services(path, case):
    """Run the same client commands and server files without building images."""
    case["requires"]["command"].remove("podman")
    case["before"] = "\n".join(line for line in case["before"].splitlines()
                               if "podman build" not in line)
    client = case["client"].replace("\\\n", " ")
    client = re.sub(r"^(?:iid=|id=\$\(podman).*?$", "", client, flags=re.M)
    client = re.sub(r"podman run [^\n]*?/netns/client0\s+(?:-v \S+\s+)?"
                    r"(?:\$\{i{1,2}d\}|\$\(cat \S+/client\.iid\))", "ip netns exec client0", client)
    case["client"] = client.replace("/out/response.txt", '"$OUTDIR"/response.txt').replace("bash -lc", "bash -c")
    if "server" in case:
        subdir = path.parent / "server"
        ini = subdir / "Caddyfile"
        if ini.exists():
            ini.write_text(ini.read_text().replace("/srv", str(subdir)))
            case["server"] = 'exec ip netns exec server0 caddy run --config "$TESTDIR/server/Caddyfile"'
        elif (subdir / "server.sh").exists():
            case["server"] = (
                'ip netns exec server0 tshark -i server -f icmp -T json > "$OUTDIR/tshark-server.json" &\n'
                'exec ip netns exec server0 caddy file-server --listen :80 --root "$TESTDIR/server"\n'
            )
        else:
            raise ValueError(f"unrecognized service in {path}")
    result = yaml.safe_dump(case, sort_keys=False)
    if "podman" in result or yaml.safe_load(result)["checks"] != yaml.safe_load(path.read_text())["checks"]:
        raise ValueError(f"unexpected fixture change in {path}")
    path.write_text(result)


def select(root, names, local):
    tests = root / "live/tests"
    selected = []
    for path in sorted(tests.rglob("test.yaml")):
        name = str(path.parent.relative_to(tests))
        if names and name not in names:
            continue
        text = path.read_text()
        if ("podman" in text) != local:
            continue
        if local:
            use_local_services(path, yaml.safe_load(text))
        selected.append(name)
    missing = set(names).difference(selected)
    if missing or not selected:
        raise ValueError(f"no matching fixtures in this group for {sorted(missing)}")
    return selected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference", type=Path, help="configured C tree for common operator files")
    parser.add_argument("--bin-dir", type=Path, help="replace the two programs from the reference tree")
    parser.add_argument("--sv", type=Path, default=Path("../../verify/master"))
    parser.add_argument("--work", type=Path, help="parent of the retained live run directory")
    parser.add_argument("--local-services", action="store_true",
                        help="only run adapted Podman cases using local Caddy, tshark and clients")
    parser.add_argument("--exact", nargs="+", default=[], help="limit this group to the named cases")
    args = parser.parse_args()
    if os.geteuid() == 0:
        parser.error("run as an unprivileged user with user namespaces enabled")
    root = Path(tempfile.mkdtemp(dir=args.work, prefix="lv.")).resolve()
    print(root, flush=True)
    archive(args.sv, root)
    stage(root, args.reference.resolve(), args.bin_dir.resolve() if args.bin_dir else None)
    cases = select(root, args.exact, args.local_services)
    print("Local services" if args.local_services else "SV live", len(cases), flush=True)
    tmp = str(root / "temp")
    env = dict(os.environ, HOME=tmp, TMPDIR=tmp, TEMP=tmp, TMP=tmp, TZ="UTC", PYTHONDONTWRITEBYTECODE="1",
               XDG_CONFIG_HOME=tmp + "/config", XDG_DATA_HOME=tmp + "/data", XDG_CACHE_HOME=tmp + "/cache",
               XDG_RUNTIME_DIR=str(root / "run"))
    command = ["unshare", "--user", "--map-root-user", "--net", "--mount", "--propagation", "private",
               "--pid", "--fork", "--mount-proc", "bash", "-eu", "-c", RUN, "live", *cases]
    return subprocess.run(command, cwd=root, env=env).returncode


if __name__ == "__main__":
    raise SystemExit(main())
