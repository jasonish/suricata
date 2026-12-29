"""Inventory literal top-level SCConfGet calls in a separate reference checkout."""
from collections import Counter, defaultdict
import csv
import re


# Preserve strings (including URLs) and line numbers when removing comments.
TOKENS = re.compile(r"""("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')|//[^\n]*|/\*.*?\*/""", re.S)
LOOKUP = re.compile(r'\bSCConfGet(NonNull|Int|Bool|Double|Float|Time|Node)?'
                    r'\s*\(\s*"([-.\w]+)"\s*[,)]')
GUARD = re.compile(r'^\s*#\s*(ifdef|ifndef|if|else|elif|endif)\b(.*)')


def unit_guard(op, expr):
    """For simple UNITTESTS guards only, return a known non-test branch value."""
    expr = expr.strip()
    if expr == "UNITTESTS":
        return op == "ifndef"
    if re.fullmatch(r'!?\s*(?:defined\s*(?:\(\s*UNITTESTS\s*\)|UNITTESTS)|UNITTESTS)', expr):
        return expr.startswith("!")
    return None


def source_keys(source):
    # Retain both alternatives of optional feature guards. The inventory
    # records whether this particular release has the feature. Ignore
    # test-only branches with synthetic configuration names.
    source = TOKENS.sub(lambda m: m[1] or " " + "\n" * m[0].count("\n"), source)
    stack = []
    active = True
    lines = []
    for line in source.splitlines():
        guard = GUARD.match(line)
        if guard:
            op, expr = guard.groups()
            if op == "endif":
                active, _ = stack.pop()
            else:
                if op in ("elif", "else"):
                    parent, available = stack.pop()
                else:
                    parent = available = active
                branch = True if op == "else" else unit_guard(op, expr)
                stack.append((parent, available and branch is not True))
                active = available and branch is not False
        lines.append(line if active and not guard else "")
    body = "\n".join(lines)
    for match in LOOKUP.finditer(body):
        yield match[2], match[1] == "Node", body.count("\n", 0, match.start()) + 1


def inventory(source, index, out):
    # Restrict this check to direct literal lookups. Dynamically built
    # names, nested children and Rust-native config need separate tests.
    locations = defaultdict(list)
    scalars = set()
    for path in sorted(source.glob("*.[ch]")):
        for key, node, line in source_keys(path.read_text()):
            if not node:
                scalars.add(key)
            locations[key].append(f"{path.name}:{line}")
    assert locations, source
    states = Counter()
    missing = []
    with (out / "configuration-lookups.tsv").open("w", newline="") as stream:
        writer = csv.writer(stream, delimiter="\t", lineterminator="\n")
        writer.writerow(["path", "state", "sites"])
        for key, sites in sorted(locations.items()):
            if key in index:
                state = index[key]["state"]
            elif key not in scalars and any(path.startswith(key + ".") for path in index):
                state = "section"
            else:
                state = "missing"
                missing.append(key)
            states[state] += 1
            writer.writerow([key, state, ",".join(sites)])
    print(f"Classified {len(locations)} configuration keys at {sum(map(len, locations.values()))} "
          "literal reference lookups", dict(sorted(states.items())))
    assert not missing, ("Unclassified reference configuration lookups", missing)
