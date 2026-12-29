"""Check startup, classification and rule matches with a private magic database."""
import json
import struct
from pathlib import Path
import subprocess
import sys
import tempfile

from audit_records import compare


PCAP = Path(__file__).resolve().parents[3] / "verify/master/tests/filemagic-flowbits/pdf-dl.pcap"
RULES = {
    "ordinary": "alert tcp any any -> any any (sid:1;)",
    "legacy": 'alert tcp any any -> any any (filemagic:"offline document"; sid:2;)',
    "sticky": 'alert tcp any any -> any any (file.magic; content:"Offline document"; sid:3;)',
}
LOGGERS = {
    "off": "",
    "disabled": ", {files: {enabled: no, force-magic: yes}}",
    "files": ", files",
    "forced": ", {files: {force-magic: yes}}",
}


def config(path, types, store=False):
    text = ("%YAML 1.1\n---\nstats: {enabled: no}\n"
            "logging: {default-log-level: config, outputs: [{console: {enabled: yes}}]}\n"
            "outputs:\n  - eve-log: {enabled: yes, filename: eve.json, types: [alert, flow" + types + "]}\n")
    if store:
        text += "  - file-store: {enabled: yes, version: 2, force-magic: yes, force-filestore: yes, write-fileinfo: yes}\n"
    path.write_text(text)


def run(binary, folder, yaml, rules, database, test):
    folder.mkdir()
    args = [binary, "-c", yaml, "-S", rules, "-l", folder, "-k", "none", "--runmode", "single"]
    args.extend(["-T"] if test else ["-r", PCAP])
    if database is not None:
        args.extend(["--set", f"magic-file={database}"])
    process = subprocess.run(args, text=True, capture_output=True, timeout=30)
    if process.returncode not in (0, 1):
        raise RuntimeError(f"{binary} exited {process.returncode} in {folder}")
    messages = []
    for name, data in (("stdout", process.stdout), ("stderr", process.stderr)):
        (folder / name).write_text(data)
        for line in data.splitlines():
            if ": magic: " in line or "thread local detect ctx" in line or line.startswith("Error: output-tx:"):
                messages.append((name, line.split(" [")[0]))
    return process.returncode, messages


def paired(reference, native, root, db):
    pairs = records = rejected = 0
    missing = root / "missing.mgc"
    for logger, types in LOGGERS.items():
        yaml = root / f"{logger}.yaml"
        config(yaml, types)
        for name, rule in RULES.items():
            rules = root / f"{name}.rules"
            rules.write_text(rule + "\n")
            for database in (None, "", db, missing):
                for test in (False, True):
                    tag = f"{logger}-{name}-{pairs}"
                    left, right = root / (tag + "-c"), root / (tag + "-rust")
                    a = run(reference, left, yaml, rules, database, test)
                    b = run(native, right, yaml, rules, database, test)
                    assert a == b, (tag, a, b)
                    needs_db = logger in ("files", "forced") or name != "ordinary"
                    expect_error = not test and database == missing and needs_db
                    assert a[0] == int(expect_error), (tag, a)
                    pairs += 1
                    rejected += int(expect_error)
                    if test or expect_error:
                        continue
                    delta, count, other = compare(left / "eve.json", right / "eve.json")
                    assert not delta and count == other, (tag, delta)
                    events = [json.loads(line) for line in (right / "eve.json").read_text().splitlines()]
                    assert any(e["event_type"] == "flow" for e in events), tag
                    if name != "ordinary":
                        hits = [e["alert"]["signature_id"] for e in events if e["event_type"] == "alert"]
                        assert hits == ([2 if name == "legacy" else 3] if database == db else []), (tag, hits)
                    if logger == "forced" and database == db:
                        assert [e["fileinfo"]["magic"] for e in events if e["event_type"] == "fileinfo"] == [
                            "Offline document marker"], tag
                    records += len(events)
    print(f"Matched {pairs} magic database pairs including {rejected} rejections and {records} records", flush=True)


def samples(path, start):
    from check_protocol import write_stream

    with path.open("wb") as output:
        output.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        query = b"GET /sample.txt HTTP/1.1\r\nHost: host.local\r\n\r\n"
        reply = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 7\r\n\r\nexample"
        for i in range(start, start + 16):
            write_stream(output, i, 80, [(0, 2, b""), (1, 18, b""), (0, 16, b""), (0, 24, query),
                                        (1, 16, b""), (1, 24, reply), (0, 16, b""),
                                        (1, 17, b""), (0, 17, b""), (1, 16, b"")])


def native_reload(native, root, mode):
    from control_replay import active, with_traffic

    folder = root / f"reload-{mode}"
    folder.mkdir()
    db = folder / "entries"
    rules = folder / "local.rules"
    rules.write_text('alert icmp any any -> any any (itype:8; sid:5;)\n')
    yaml = ("%YAML 1.1\n---\nunix-command: {enabled: yes}\n"
            f"default-rule-path: {folder}\nrule-files: [local.rules]\nmagic-file: {db}\n"
            "outputs:\n  - eve-log: {enabled: yes, filename: eve.json, types: [alert]}\n")
    with active(native, folder, yaml, None, mode=mode) as (command, feed, _, _):
        prior = command("ruleset-reload-time")
        rules.write_text(RULES["sticky"] + "\n")
        assert with_traffic(feed, command, "reload-rules") == "done"
        assert command("ruleset-reload-time") == prior
        feed()
        db.write_text("0 string %PDF Offline document marker\n")
        assert with_traffic(feed, command, "reload-rules") == "done"
        assert command("ruleset-reload-time") != prior
        feed(PCAP)
        before, after = folder / "before.pcap", folder / "after.pcap"
        samples(before, 0)
        samples(after, 16)
        feed(before)
        # Refresh the contents without changing the configured path.
        db.write_text("0 string example Offline document marker\n")
        assert with_traffic(feed, command, "reload-rules") == "done"
        feed(after)
    rows = [json.loads(line) for line in (folder / "eve.json").read_text().splitlines()]
    hits = [e["alert"]["signature_id"] for e in rows if e["event_type"] == "alert"]
    assert len(hits) >= 19 and hits[-17:] == [3] * 17 and set(hits[:-17]) == {5}, (mode, hits)
    ports = {e["dest_port"] for e in rows if e["event_type"] == "alert" and e["alert"]["signature_id"] == 3}
    assert set(range(10016, 10032)) <= ports, (mode, ports)
    print(f"Rust {mode} validated rollback, repair and 16 alerts after replacing the database at the same path")


def native_store(native, root, db):
    # The reference stopped during a separate file-store configuration.
    # Exercise the storage path only on the candidate.
    yaml = root / "store.yaml"
    config(yaml, "", store=True)
    rules = root / "ordinary.rules"
    result, messages = run(native, root / "bad-store", yaml, rules, root / "missing.mgc", False)
    assert result == 1 and ("stderr", "Error: output-tx: failed to set up filedata thread data") in messages, messages
    out = root / "store"
    assert run(native, out, yaml, rules, db, False)[0] == 0
    assert any(p.is_file() and p.read_bytes().startswith(b"%PDF") for p in (out / "filestore").glob("*/*"))
    sidecar, = [json.loads(path.read_text()) for path in (out / "filestore").rglob("*.json")]
    assert sidecar["fileinfo"]["magic"] == "Offline document marker"
    print("Rust file-store startup, stored PDF and sidecar classification checked")


if __name__ == "__main__":
    reference, native = map(Path, sys.argv[1:])
    root = Path(tempfile.mkdtemp(prefix="magic.", dir="target")).resolve()
    print(root, flush=True)
    db = root / "definitions"
    db.write_text("0 string %PDF Offline document marker\n")
    build = subprocess.check_output([native, "--build-info"], text=True)
    if not any(line.split() == ["Compiler:", "rustc"] for line in build.splitlines()):
        raise ValueError("the second executable must be the Rust engine")
    paired(reference, native, root, db)
    native_store(native, root, db)
    for mode in ("single", "autofp"):
        native_reload(native, root, mode)
