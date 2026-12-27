"""Refresh descriptions for the native keyword subset from a matching build."""
import json
from pathlib import Path
import subprocess
import sys


def refresh(binary):
    path = Path(__file__).with_name("keywords.json")
    selected = {entry[0] for entry in json.loads(path.read_text())}

    def listing(mode):
        return subprocess.check_output([binary, "--list-keywords=" + mode], text=True)

    descriptions = json.loads(listing("json"))
    features = {}
    for row in listing("all").splitlines():
        if not row.startswith("\t"):
            name = row.removesuffix(":")
        elif row.startswith("\tFeatures: "):
            features[name] = row.removeprefix("\tFeatures: ").split(",")
    if missing := selected - descriptions.keys():
        sys.exit(f"Keywords missing from reference: {sorted(missing)}")
    # The template is present in JSON and the per-keyword view, but hidden
    # from the public text and CSV inventories.
    for name in selected - features.keys():
        row = next(line for line in listing(name).splitlines() if line.startswith("Features: "))
        features[name] = row.removeprefix("Features: ").split(",")
    rows = [json.dumps([key, value, features[key]], separators=(",", ":"))
            for key, value in descriptions.items() if key in selected]
    path.write_text("[\n" + ",\n".join(rows) + "\n]\n")


if __name__ == "__main__":
    refresh(sys.argv[1])
