"""Stage a Linux release from a bare Cargo build without configuring the C tree."""
import argparse
from pathlib import Path
import re
import shutil
import tarfile
import tomllib


ROOT = Path(__file__).resolve().parent.parent
MANIFEST = tomllib.loads((ROOT / "engine/release.toml").read_text())


def stage(build, destdir, prefix):
    if not prefix.is_absolute() or ".." in prefix.parts:
        raise ValueError("prefix must be an absolute installation path")
    if not re.fullmatch(r"[/a-zA-Z0-9_.+-]+", str(prefix)):
        raise ValueError("prefix contains characters unsupported in service and compiler flags")
    version = tomllib.loads((ROOT / "Cargo.toml").read_text())["package"]["version"]
    for name in MANIFEST["binaries"] + MANIFEST["libraries"]:
        if not (build / name).is_file():
            raise FileNotFoundError(build / name)
    # Only populate a fresh staging directory. Preserve installed operator files.
    destdir.mkdir(parents=True, exist_ok=False)
    base = destdir / prefix.relative_to("/")
    # Match installation::state_dir and config::directory. Distribution
    # packages put executables under /usr and keep /etc and /var separate.
    system = prefix == Path("/usr")
    state = Path("/") if system else prefix
    staged_state = destdir if system else base
    config = staged_state / "etc/suricata"
    share = base / "share/suricata"
    for folder in ("bin", "lib", "include/suricata", "share/suricata/rules"):
        (base / folder).mkdir(parents=True, exist_ok=True)
    for folder in ("etc/suricata", "var/log/suricata/files", "var/log/suricata/certs", "var/run/suricata",
                   "var/lib/suricata/data", "var/lib/suricata/cache/sgh", "var/lib/suricata/rules"):
        (staged_state / folder).mkdir(parents=True, exist_ok=True)
    for folder in ("var/run/suricata", "var/lib/suricata/data", "var/lib/suricata/cache/sgh"):
        (staged_state / folder).chmod(0o770)
    for name in MANIFEST["binaries"]:
        shutil.copy(build / name, base / "bin")
    for name in MANIFEST["libraries"]:
        shutil.copy(build / name, base / "lib")
    for name in MANIFEST["headers"]:
        shutil.copy(ROOT / "engine" / name, base / "include/suricata")
    for name in MANIFEST["configuration"]:
        src = ROOT / "etc" / name if name != "threshold.config" else ROOT / name
        shutil.copy(src, config)
        (config / name).chmod(0o600)
        if name != "threshold.config":
            shutil.copy(src, share)
    for rule in (ROOT / "rules").glob("*.rules"):
        shutil.copy(rule, share / "rules")
    shutil.copy(ROOT / "etc/schema.json", share)
    shutil.copy(ROOT / "COPYING", share)
    values = dict(PACKAGE_NAME="suricata", PACKAGE_VERSION=version,
                  MAJOR_MINOR=".".join(version.split(".")[:2]), prefix=str(prefix),
                  e_logdir=str(state / "var/log/suricata") + "/",
                  e_rundir=str(state / "var/run") + "/",
                  e_sysconfdir=str(state / "etc/suricata") + "/",
                  e_defaultruledir=str(state / "var/lib/suricata/rules"),
                  e_sghcachedir=str(state / "var/lib/suricata/cache/sgh"),
                  e_magic_file="", e_magic_file_comment="#", ndpi_comment="#",
                  pfring_comment="#", napatech_comment="#")
    for template, output in [("suricata.yaml.in", config / "suricata.yaml"),
                             ("etc/suricata.service.in", share / "suricata.service"),
                             ("etc/suricata.logrotate.in", share / "suricata.logrotate")]:
        text = re.sub(r"@(\w+)@", lambda m: values[m[1]], (ROOT / template).read_text())
        if template.endswith(".service.in"):
            text = text.replace("ExecStart=/sbin/suricata", f"ExecStart={prefix / 'bin/suricata'}")
            if system:
                text = text.replace("[Service]\n", "[Service]\nRuntimeDirectory=suricata\n")
        output.write_text(text)
    if system:
        units = base / "lib/systemd/system"
        units.mkdir(parents=True, exist_ok=True)
        shutil.copy(share / "suricata.service", units)
        rotation = destdir / "etc/logrotate.d"
        rotation.mkdir(parents=True, exist_ok=True)
        shutil.copy(share / "suricata.logrotate", rotation / "suricata")
    (config / "suricata.yaml").chmod(0o600)
    return base


def archive(destdir, output):
    with tarfile.open(output, "x:gz") as package:
        for entry in sorted(destdir.iterdir()):
            package.add(entry, arcname=entry.name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, default=ROOT / "target/debug")
    parser.add_argument("--prefix", type=Path, default=Path("/usr/local"))
    parser.add_argument("--destdir", type=Path, required=True)
    parser.add_argument("--archive", type=Path)
    args = parser.parse_args()
    print(stage(args.build, args.destdir, args.prefix))
    if args.archive:
        archive(args.destdir, args.archive)
