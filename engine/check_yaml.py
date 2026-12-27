"""Compare configuration exit codes and ordered --dump-config output."""
import subprocess
import sys
import tempfile
from pathlib import Path


HEADER = "%YAML 1.1\n---\n"


def cases():
    for data in ["", "# comments only\n", "key: value\n", "---\na: b\n",
                 "%YAML 1.2\n---\na: b\n", "%YAML 9.9\n---\na: b\n",
                 "%YAML 1.1\nkey: value\n", HEADER + "bad: [a, b\n",
                 HEADER + "a: b\n---\nc: d\n", HEADER + "include: absent.yaml\n"]:
        yield data, []
    for body in [
        "", "a: hello\n", "entry\n", "- first\n- second\n",
        "types: [0x100, -0xF, +100, 123, 00123, -1, +1, .0, 1.2300, 1e2, 0o12, 1_000]\n",
        "bool: [true, True, TRUE, false, False, FALSE, yes, no, on, off, y, n]\n",
        'nulls: [~, "~", null, "null", Null, "Null", NULL, "NULL", "" ]\nempty: ""\nnull_value:\n',
        "key: |-\n  line one\n  line two\nfolded: >\n  x\n  y\n",
        "x: one\ny: 2\nx: three\n",
        "test-key: first\nsecond: true\ntest_key: two\n",
        "test_key: first\ntest-key: two\n",
        "test_key: first\ntest_key: second\n",
        "simple_name: {dotted_key.literal_name: foo}\n",
        "vars: {port-groups: {HTTP_PORTS: 80}, address-groups: {HOME_NET: any}}\n"
        "vars.address-groups.HOME_NET: 10.0.0.0/8\nvars.port-groups.SSH_PORTS: 22\n",
        "vars.address-groups:\n  HOME_NET: any\n",
        "parent: {a: 1, b: two}\nparent: {c: 3}\n",
        "parent: {a: {b: val1}}\nparent.a: {c: val2}\n",
        "list: [{some_key: {leaf_key: one}}, {foo: bar}, three]\n",
        "x: &base value\ny: *base\n", "other: !example hello\n",
        "a: one\n" + HEADER + "b: two\n",
        "a: one\n...\n" + HEADER + "b: two\n",
        "include: first.yaml\ninclude: second.yaml\n",
        "include: [first.yaml, second.yaml]\n",
        "prefix: !include first.yaml\n",
        "include: first.yaml\nfirst.setting: user\n",
    ]:
        yield HEADER + body, []
    for data, overrides in [
        ("a: value\n", ["a = leading "]),
        ("root: {legacy_key: file}\n", ["root.legacy_key=cli"]),
        ("a: {x: 1}\na: {y: 2}\n", ["a.z=3"]),
        ("a: {x: 1}\na: {y: 2}\n", ["a.x=cli", "a.x=last"]),
        ("list: [one,two,three]\n", ["list.1=B"]),
        ("list: [one,two,three]\n", ["list.7=seven"]),
        ("list: [{a: one}, {b: two}, {c: three}]\n", ["list.1.b=B"]),
        ("list: [one,two,three]\n", ["list.2=last", "list.0=first"]),
        ("include: [first.yaml, second.yaml]\n", ["first.setting=CLI"]),
        ("a: 1\n", ["invalid"]),
    ]:
        yield HEADER + data, [arg for item in overrides for arg in ("--set", item)]


def run(binary, path, args):
    p = subprocess.run([binary, "-c", path, "--dump-config", *args], capture_output=True, timeout=15)
    assert p.returncode in (0, 1), (binary, p.returncode, p.stderr[-200:])
    # The reference also sends loader diagnostics with C source
    # locations to stdout. Keep every line of the actual dump in order.
    lines = (line for line in p.stdout.splitlines(keepends=True)
             if not line.startswith((b"Info: ", b"Notice: ", b"Warning: ")))
    return p.returncode, b"".join(lines)


def check(reference, native):
    with tempfile.TemporaryDirectory(dir="target") as tmp:
        root = Path(tmp)
        path = root / "input.yaml"
        (root / "first.yaml").write_text(HEADER + "first: {setting: initial, sibling: yes}\n")
        (root / "second.yaml").write_text(HEADER + "first.setting: next\nsecond: [10,20]\n")
        count = rows = 0
        for data, args in cases():
            path.write_text(data)
            a, b = [run(binary, path, args) for binary in (reference, native)]
            assert a == b, (data, args, a, b)
            count += 1
            rows += len(a[1].splitlines())
        print(f"Matched {count} YAML invocations and {rows} lines of ordered configuration output")


if __name__ == "__main__":
    check(*sys.argv[1:])
