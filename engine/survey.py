"""Inventory SV using a private fixture tree and reviewed offline hooks."""
import argparse
from collections import Counter
from datetime import datetime
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

import yaml


def matching_banner(revision, banner):
    if not re.fullmatch("[0-9a-f]{40}|[0-9a-f]{64}", revision):
        return None
    match = re.fullmatch(r"(This is Suricata version \S+) \(([0-9a-f]{10}) (\d{4}-\d\d-\d\d)\)", banner)
    if not match or not revision.startswith(match[2]):
        return None
    try:
        datetime.strptime(match[3], "%Y-%m-%d")
    except ValueError:
        return None
    return banner, match[1]


def offline_hook(case, config, directory, private_tmp):
    """Classify hooks in the pinned SV suite. SV itself executes the checks."""
    if "setup" in config:
        setup = config["setup"]
        # SV runs setup in a new per-case output directory. The absolute
        # dataset path additionally needs a private /tmp mount.
        absolute = "/tmp/suricata-verify-datasets-load-save-absolute-runtime.csv"
        return (case == "/bug-5198" and
                setup == [{"script": "rm -rf ./noperms\nmkdir -p ./noperms\nchmod 555 ./noperms\n"}] or
                case == "/pcap-log-lz4-write" and
                setup == [{"script": "rm -rf pcap-log\nmkdir pcap-log\nchmod 555 pcap-log\n"}] or
                case == "/datasets/datasets-load-save-absolute" and private_tmp and
                not os.path.lexists(absolute) and setup == [{"script": f"rm -f {absolute}\n"}] or
                case.startswith("/pcap-file-delete-non-alerts-only-") and
                setup == [{"script": "cp -f $TEST_DIR/input.pcap.bak $TEST_DIR/input.pcap"}] or
                case == "/issue-8823-tcp-data-open-failure" and setup == [{"script": "touch tcp"}] or
                case == "/filestore-v2.3-fserror" and
                setup == [{"script": "mkdir -p filestore/48\nchmod 444 filestore/48\n"}]) and \
            "command" not in config and "pre-check" not in config
    if "pre-check" in config:
        return (case == "/bug-8861-eve-threaded-flow" and "command" not in config and
                config["pre-check"].strip() == "sed 's/^@cee:[[:space:]]*//' eve.*.json > merged.json")
    command = config["command"].replace("\\\n", "").strip()
    if command == "sh ${TEST_DIR}/run.sh":
        # These two scripts create a FIFO in their private output directory
        # and signal only the local reader they started.
        reload_scripts = {
            "/lua/lua-dataset-reload-stale": "266e147f83efaef20a0c3aafe7d60f7bb1620a446d1a4a335762f26547518716",
            "/lua/lua-rule-stale-signature": "33530fe6983aaeaa50d13636e2048975458dbfbb568e2123ccdf5bff33a6f790",
        }
        return (case in reload_scripts and
                hashlib.sha256((directory / "run.sh").read_bytes()).hexdigest() == reload_scripts[case] and
                hashlib.sha256((directory / "feed.py").read_bytes()).hexdigest() ==
                "df1f7c90cb82086e84c2ca1b625007f5bb736aff84838466e9e5988fb9f90b2e")
    prefixes = {
        "/pcap-file-stdin": "cat ${TEST_DIR}/input.pcap | ",
        "/filestore-fd-exhaustion": "ulimit -Sn 32 && ",
        "/security-8550": "timeout -k 5s 30s ",
    }
    command = command.removeprefix(prefixes.get(case, ""))
    if not command.startswith("${SRCDIR}/src/suricata "):
        return False
    if not (case == "/runmode-error-5711" or re.search(r"(?:-r\s|-T\b|--engine-analysis\b)", command)):
        return False
    command = re.sub(r"\$\{(?:SRCDIR|TEST_DIR|OUTPUT_DIR)\}|\$TEST_DIR\b", "", command)
    if case.startswith("/reputation-config/reputation-config-"):
        for filename in ("classification.config", "reference.config"):
            command = command.replace(f"`[ -f /etc/{filename} ] && printf '/etc'`", "")
    return not re.search(r"[$;&|\x60<>\n]", command)


def survey_batches(cases, layout):
    """Keep the original output paths in diagnostics from focused replays."""
    if layout is None:
        return dict(enumerate(batches_for(cases)))
    remaining = set(cases)
    batches = {}
    with layout.open() as rows:
        if next(rows, "").rstrip() != "test\tbatch":
            raise ValueError("expected a survey batches.tsv file")
        for line in rows:
            case, number = line.rstrip("\n").split("\t")
            if case not in remaining:
                continue
            remaining.remove(case)
            if not re.fullmatch("[0-9]+", number):
                raise ValueError(f"invalid batch for {case}")
            batch = batches.setdefault(int(number), {})
            name = Path(case).name
            if name in batch or len(batch) == 350:
                raise ValueError(f"invalid survey layout at {case}")
            batch[name] = case
    if remaining:
        raise ValueError(f"missing survey layout for {sorted(remaining)}")
    return batches


def batches_for(cases):
    """Reproduce SV output directories, including duplicate basenames."""
    batches = []
    for case in sorted(cases, key=lambda name: Path(name) / "test.yaml"):
        name = Path(case).name
        batch = next((b for b in batches if name not in b and len(b) < 350), None)
        if batch is None:
            batch = {}
            batches.append(batch)
        batch[name] = case
    return batches


def ok_status(reason):
    # SV prints OK for a case with no failures, even when every check was
    # skipped. Its totals count that case as skipped.
    match = re.match(r"OK \(checks: (\d+), skipped: (\d+)\)", reason)
    if match and int(match[1]) == int(match[2]) > 0:
        return "skipped"
    return "passed"


def validation_disabled(log):
    return "No schema.json to validate eve" in log or "validation will be disabled" in log


def runner_totals(log):
    totals = Counter()
    for label in ("passed", "failed", "skipped"):
        values = re.findall(rf"^{label.upper()}:\s+(\d+)\s*$", log, re.M)
        if len(values) != 1:
            raise ValueError(f"expected one SV {label} total, found {values}")
        totals[label] = int(values[0])
    return totals


def check_coverage(rows):
    """A matching SV summary alone cannot certify a passing suite."""
    if not any(status == "passed" for status, _ in rows.values()):
        yield "No passing cases in survey"
    for case, (status, reason) in sorted(rows.items()):
        if status not in ("passed", "skipped"):
            yield f"{case} {status} {reason}"


# Three SV feature probes and the Lua hashlib documentation check read
# historical source. Use the exact C revision of the unit test inventory
# even when a developer has since moved the main branch forward.
SV_SOURCES = ("src/util-lua-hashlib.c", "src/output-json-alert.c",
              "src/decode-ipv4.h", "src/app-layer-ssl.c")


def stage_reference(run):
    engine = Path(__file__).resolve().parent
    with (engine / "legacy/registrations.tsv").open() as inventory:
        name, revision = inventory.readline().strip().split("\t")
    if name != "revision" or not re.fullmatch("[0-9a-f]{40,64}", revision):
        raise ValueError("invalid legacy source revision")
    repository = os.environ.get("SURICATA_REFERENCE", engine.parent)
    for path in SV_SOURCES:
        try:
            content = subprocess.check_output(
                ["git", "-C", repository, "cat-file", "blob", f"{revision}:{path}"])
        except subprocess.CalledProcessError as exc:
            raise RuntimeError(f"SV needs {revision}:{path}. Set SURICATA_REFERENCE "
                               "to a checkout with that revision.") from exc
        (run / path).write_bytes(content)


def stage(source, binary, run, config=None):
    (run / "src").mkdir(parents=True)
    staged = run / "src" / ("suricata.exe" if os.name == "nt" else "suricata")
    shutil.copy2(binary, staged)
    rust = (source / "engine/suricata.yaml").is_file()
    default = "engine/suricata.yaml" if rust else "suricata.yaml"
    shutil.copy2(config or source / default, run / "suricata.yaml")
    if rust:
        stage_reference(run)
    else:
        for path in SV_SOURCES:
            shutil.copy2(source / path, run / path)
    # SV sets classification and reference overrides when it finds these.
    for path in ("etc/classification.config", "etc/reference.config", "etc/schema.json", "threshold.config",
                 "doc/userguide/lua/libs/hashlib.rst"):
        if (source / path).is_file():
            (run / path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source / path, run / path)
    return staged


def single_replay(config):
    """Opt-in diagnostic for default-mode tests, preserving explicit runmodes."""
    args = config.get("args", [])
    if "command" in config or any(re.search(r"(^|\s)--runmode(=|\s|$)", arg) for arg in args):
        return None
    return {**config, "args": ["--runmode single", *args]}


def fixed_replay(config):
    """Request reproducible flow IDs without overriding the test's runmode."""
    args = config.get("args", [])
    if "command" in config or any(re.search(r"(^|\s)--no-random(\s|$)", arg) for arg in args):
        return None
    return {**config, "args": ["--no-random", *args]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path.cwd(),
                        help="Rust workspace or C reference source tree")
    parser.add_argument("--verify", type=Path, default=Path("../../verify/master"),
                        help="Suricata-Verify checkout")
    parser.add_argument("--binary", type=Path,
                        help="stage this executable and engine/suricata.yaml for SV, leaving the checkout untouched")
    parser.add_argument("--config", type=Path,
                        help="stage this exact default YAML, preserving all per-test overrides")
    parser.add_argument("--layout", type=Path, help="preserve batch numbers from a full survey batches.tsv")
    parser.add_argument("--focus", type=Path, help="one exact survey test path per line, including leading slash")
    parser.add_argument("--single", action="store_true",
                        help="diagnostic only: request single mode for fixtures without a custom command or runmode")
    parser.add_argument("--no-random", action="store_true",
                        help="diagnostic only: fix the seed for ordinary replays in the disposable test copy")
    parser.add_argument("--strict", action="store_true",
                        help="fail when any case failed, was unresolved or had to be deferred")
    parser.add_argument("-j", "--jobs", default=4, type=int)
    parser.add_argument("--private-tmp", action="store_true",
                        help="enable the absolute-path setup only inside an isolated /tmp")
    args = parser.parse_args()
    source = args.source.resolve()
    rust = (source / "engine/suricata.yaml").is_file()
    default = "target/debug/suricata" if rust else "src/suricata"
    binary = args.binary.resolve() if args.binary else source / default
    revision = subprocess.check_output(["git", "-C", source, "rev-parse", "HEAD"], text=True).strip()
    sv = args.verify.resolve()
    Path("target").mkdir(exist_ok=True)
    out = Path(tempfile.mkdtemp(prefix="survey.", dir=Path("target").resolve()))
    print(out, flush=True)
    run_dir = source
    if rust or args.binary or args.config:
        run_dir = out / "run"
        binary = stage(source, binary, run_dir, args.config)
    # Capture metadata from the executable that SV will run. The original
    # build may be replaced while the test tree is being prepared.
    build_info = subprocess.check_output([binary, "--build-info"], text=True)
    banner = build_info.splitlines()[0]
    if not matching_banner(revision, banner):
        print(f"Warning: cannot associate {banner!r} with checkout {revision}. "
              "This survey cannot be used for audit_changes.py.", file=sys.stderr, flush=True)
    features = set(next(line for line in build_info.splitlines() if line.startswith("Features:")).split()[1:])
    tests = out / "tests"
    shutil.copytree(sv / "tests", tests, symlinks=True, ignore=shutil.ignore_patterns("output"))
    for sibling in ["etc", "pcaps"]:
        shutil.copytree(sv / sibling, out / sibling)
    rows = {}
    runnable = []
    selection = None if args.focus is None else set(args.focus.read_text().splitlines())
    if selection is not None:
        if not selection:
            parser.error("empty focus list")
        (out / "focus.txt").write_text("".join(case + "\n" for case in sorted(selection)))
    diagnostics = {}
    if args.single:
        diagnostics["single"] = single_replay
    if args.no_random:
        diagnostics["no-random"] = fixed_replay
    changed = {name: [] for name in diagnostics}
    for path in sorted(tests.rglob("test.yaml")):
        case = "/" + path.parent.relative_to(tests).as_posix()
        if selection is not None:
            if case not in selection:
                continue
            selection.remove(case)
        config = yaml.safe_load(path.read_bytes()) or {}
        hooks = set(config).intersection({"pre-check", "command", "setup"})
        required = config.get("requires") or {}
        # These optional hooks depend on debug-build internals. Do not
        # run the debugger or the disabled legacy unit harness in a survey.
        missing = next((f for f in required.get("features", [])
                        if f in ("DISABLED", "USE_GDB") and f not in features), None)
        if hooks and missing:
            rows[case] = ("skipped", "requires feature " + missing)
            continue
        if hooks and not offline_hook(case, config, path.parent, args.private_tmp):
            rows[case] = ("deferred", "custom hook " + ",".join(sorted(hooks)))
            continue
        replay = config
        for name, apply in diagnostics.items():
            updated = apply(replay)
            if updated is not None:
                replay = updated
                changed[name].append(case)
        if replay is not config:
            if path.is_symlink() or not path.resolve().is_relative_to(tests):
                raise ValueError(f"refusing to rewrite a linked fixture: {case}")
            path.write_text(yaml.safe_dump(replay, sort_keys=False))
        runnable.append(case)
    if selection:
        parser.error(f"unknown survey cases: {sorted(selection)}")
    for name, cases in changed.items():
        (out / f"{name}.txt").write_text("".join(case + "\n" for case in cases))
    batches = survey_batches(runnable, args.layout)
    with (out / "batches.tsv").open("w") as report:
        print("test\tbatch", file=report)
        for index, batch in batches.items():
            for case in batch.values():
                print(case, index, sep="\t", file=report)
    with (out / "versions.txt").open("w") as log:
        for cmd in [["uname", "-smr"], ["rustc", "-V"]]:
            subprocess.run(cmd, stdout=log, check=True)
        print(revision, file=log)
        print(subprocess.check_output(["git", "-C", sv, "rev-parse", "HEAD"], text=True).strip(), file=log)
        print(build_info.rstrip("\n"), file=log)
        config = run_dir / "suricata.yaml"
        print("Engine SHA256", hashlib.sha256(binary.read_bytes()).hexdigest(), file=log)
        print("Default YAML SHA256", hashlib.sha256(config.read_bytes()).hexdigest(), file=log)
    discrepancies = []
    for index, batch in batches.items():
        folder = out / str(index)
        folder.mkdir()
        command = [sys.executable, sv / "run.py", "--skip-unix-socket", "--testdir", tests,
                   "--outdir", folder, "-j", str(args.jobs), "--exact", *batch.values()]
        with (folder / "runner.log").open("w") as log:
            result = subprocess.run(command, cwd=run_dir, stdout=log, stderr=subprocess.STDOUT)
            if args.strict and result.returncode:
                discrepancies.append(f"batch {index} exited with {result.returncode}")
        log = (folder / "runner.log").read_text(errors="replace")
        if args.strict and os.name != "nt" and validation_disabled(log):
            discrepancies.append(f"batch {index} ran without EVE schema validation")
        # Parallel SV output can join the end of one line to another result.
        for line in re.split(r"\n|(?====> )", log):
            m = re.match(r"===> (.+?): (.*)", line)
            if not m:
                continue
            name = Path(m[1]).name
            case = batch.get(name)
            if case is None:
                continue
            reason = m[2]
            if reason.startswith("OK"):
                rows[case] = (ok_status(reason), reason)
            elif "FAIL" in reason:
                err = folder / name / "output/stderr"
                if err.is_file():
                    detail = err.read_text(errors="replace").strip().splitlines()
                    if detail:
                        diagnostic = next((s for s in detail if s.lower().startswith("error:")), detail[-1])
                        reason += " " + re.sub(r"^.*?\.rules:\d+: ", "", diagnostic)
                rows[case] = ("failed", reason)
            elif "SKIP" in reason and case not in rows:
                rows[case] = ("skipped", reason)
        for case in batch.values():
            rows.setdefault(case, ("unresolved", f"see {index}/runner.log"))
        reported = Counter(rows[c][0] for c in batch.values())
        print(index, reported, flush=True)
        try:
            totals = runner_totals(log)
            if reported != totals:
                discrepancies.append(f"batch {index} produced {reported}, SV reported {totals}")
        except ValueError as exc:
            discrepancies.append(f"batch {index} has no reliable totals ({exc})")
        with (out / "results.tsv").open("w") as report:
            print("test\tstatus\treason", file=report)
            for case, (status, reason) in sorted(rows.items()):
                print(case, status, reason.replace("\t", " ")[:512], sep="\t", file=report)
    print(Counter(row[0] for row in rows.values()))
    if args.strict:
        discrepancies.extend(check_coverage(rows))
    if discrepancies:
        raise SystemExit("\n".join(discrepancies))


if __name__ == "__main__":
    main()
