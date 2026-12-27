"""Compare HTTP and FTP objects, metadata and the file-store error counter."""
import hashlib
import json
from pathlib import Path
import sys


def read(path, metadata):
    with (path / "eve.json").open() as source:
        events = list(map(json.loads, source))
    files = [e for e in events if e["event_type"] == "fileinfo"]
    pipeline = path.parent.name == "http-pipeline-files-with-gap"
    expected = 3 if pipeline else 1
    if len(files) != expected:
        sys.exit(f"{path}: expected {expected} file events")
    event = files[0]
    counters = [e["stats"]["file_store"] for e in events if "fs_errors" in e.get("stats", {}).get("file_store", {})]
    if counters and (counters[-1].get("open_files_max_hit") != 0 or counters[-1].get("open_files") != 0):
        sys.exit(f"{path}: unexpected retained file counters {counters[-1]}")
    errors = [c["fs_errors"] for c in counters]
    if (path.parent.name.startswith(("filestore-v2.1-", "filestore-v2.2-")) and not errors) or (errors and errors[-1]):
        sys.exit(f"{path}: missing counters or file storage error")
    selected = [e for e in events if e["event_type"] in ("fileinfo", "alert")]
    objects = [p for p in (path / "filestore").glob("*/*") if p.is_file()]
    data = [p for p in objects if p.suffix != ".json"]
    sidecars = [p for p in objects if p.suffix == ".json"]
    stored = [item["fileinfo"] for item in files if item["fileinfo"]["stored"]]
    if len(data) != len(stored) or len(sidecars) != int(metadata):
        sys.exit(f"{path}: unexpected objects")
    ids = {}
    for record in selected:
        for key in ("flow_id", "parent_id"):
            if key in record:
                value = record[key]
                record[key] = ids.setdefault(value, len(ids) + 1)
    if pipeline and (len(stored) != 3 or not stored[1].get("gaps") or stored[1]["size"] != 733):
        sys.exit(f"{path}: expected three objects with a gap in the middle file")
    bodies = []
    for index, info in enumerate(stored):
        digest = info["sha256"]
        obj = path / "filestore" / digest[:2] / digest
        if obj not in data:
            sys.exit(f"{path}: missing stored object")
        data.remove(obj)
        body = obj.read_bytes()
        # The middle response is entirely missing, so its logical length
        # includes the gap and the content-addressed file is empty.
        size = 0 if pipeline and index == 1 else info["size"]
        if hashlib.sha256(body).hexdigest() != digest or size != len(body):
            sys.exit(f"{path}: stored file differs from EVE metadata")
        bodies.append(body)
    if metadata:
        sidecar = json.loads(sidecars[0].read_text())
        value = sidecar["flow_id"]
        sidecar["flow_id"] = ids.setdefault(value, len(ids) + 1)
    if metadata and sidecar != event:
        sys.exit(f"{path}: metadata differs from EVE event")
    return bodies, selected, [p.name for p in sidecars]


def check(reference, rust):
    for case in Path(__file__).with_name("store-cases.txt").read_text().split():
        name = Path(case).name
        if name == "filestore-v2.5-both-enabled":
            for base in [reference, rust]:
                if 'output module "file-store": setup failed' not in (base / name / "output/stderr").read_text():
                    sys.exit(f"{name}: missing duplicate store diagnostic")
            continue
        metadata = name.endswith("-with-meta")
        a, b = [read(base / name / "output", metadata) for base in (reference, rust)]
        if a != b:
            sys.exit(f"{name}: stored bytes or fileinfo differ")
        print(f"{name} matched {sum(map(len, a[0]))} stored bytes and file metadata")


if __name__ == "__main__":
    check(Path(sys.argv[1]), Path(sys.argv[2]))
