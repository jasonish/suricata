"""Check the review inventory against the reference registry and paired SV lists."""
import csv
from pathlib import Path
import tomllib

HERE = Path(__file__).resolve().parent


def inventory():
    with (HERE / "feature-coverage.tsv").open() as source:
        return list(csv.DictReader(source, delimiter="\t"))


def same_set(label, actual, expected):
    if actual != expected:
        raise ValueError(f"{label}: missing {sorted(expected - actual)}, stale {sorted(actual - expected)}")


def validate(rows, protocols=None):
    dependencies = tomllib.loads((HERE.parent / "Cargo.toml").read_text())["dependencies"]
    cases = {path.name.removesuffix("-cases.txt"): path for path in HERE.glob("*-cases.txt")}
    cases["baseline"] = HERE / "cases.txt"
    groups = set()
    features = set()
    parsers = set()
    checks = set()
    for row in rows:
        feature = row["feature"]
        if None in row or not all(row.values()) or feature in features:
            raise ValueError(f"duplicate or incomplete feature: {feature}")
        features.add(feature)
        if row["kind"] == "parser":
            parsers.add(feature)
            if row["reuse"] == "-":
                raise ValueError(f"{feature}: parser reuse assessment required")
        sources = [HERE / item for item in row["implementation"].split(",")]
        for item in row["reuse"].split(","):
            if item != "-" and item not in dependencies:
                sources.append(HERE.parent / item)
        for name in row["checks"].split(","):
            checks.add(name)
            sources.append(HERE / f"check_{name}.py")
        for path in sources:
            if not path.is_file():
                raise ValueError(f"{feature}: missing source or check {path}")
        groups.update(row["groups"].split(","))
    same_set("SV groups", groups, set(cases))
    if protocols is not None:
        same_set("application protocols", parsers, set(protocols))
    for path in cases.values():
        if not path.read_text().split():
            raise ValueError(f"empty SV list: {path}")
    return len(features), len(parsers), len(groups), len(checks)


def check(protocols=None):
    features, parsers, groups, checks = validate(inventory(), protocols)
    print(f"Feature inventory covers {features} rows, {parsers} parsers, "
          f"{groups} SV lists and {checks} focused checks")


if __name__ == "__main__":
    check()
