"""Compare Lua rule permissions, numeric limits and transform execution."""
from collections import Counter
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from check_http_config import fixture


CONFIG = """%YAML 1.1
---
outputs:
  - eve-log:
      enabled: yes
      types: [alert, stats]
stats:
  enabled: yes
"""
RULES = """alert http any any -> any any (http.uri; content:"/"; lua:match.lua; sid:1;)
alert http any any -> any any (http.uri; luaxform:copy.lua; content:"/"; sid:2;)
"""
MATCH = """function init(args) return {} end
function match(args) return 1 end
"""
TRANSFORM = """function transform(input, args) return input, #input end
"""


DATASET = r"""
local config = require "suricata.config"
local dataset = require "suricata.dataset"
local s = dataset.new()
local f
local done
function init(args)
    return {type="packet"}
end
local function show(tag,...)
    local r,err=...
    f:write(tag .. " " .. tostring(select("#",...)) .. " " .. tostring(r) .. " " .. tostring(err) .. "\n")
end
function setup(args)
    f = assert(io.open(config.log_path() .. "/results", "w"))
    show("setup", s:get("sample"))
end
function log(args)
    if done then return end
    done = true
    show("unset", dataset.new():add("key",3))
    show("missing", s:get("absent"))
    show("found", s:get("sample"))
    show("string", s:add("one",3))
    show("prefix", s:add("ones",3))
    show("binary", s:add("a\0b",3))
    show("over", s:add("one",4))
    show("negative", s:add("one",-1))
    show("type", s:add({},0))
    show("size", s:add("one","3"))
    show("float", s:add("one",3.0))
    show("nil", s:get(nil))
    show("case", s:get("SAMPLE"))
    show("empty", s:add("",0))
    show("number", s:add(123,3))
    show("missing-after-get", s:get("absent"))
    show("same", s:add("one",3))
end
function deinit(args)
    f:close()
end
"""


def check_datasets(root, reference, native):
    (root / "dataset.lua").write_text(DATASET)
    cases = {
        "configured": ("", "datasets:\n  sample:\n    type: string\n    state: values.lst\n"),
        "mutable": ("dataset:isset,sample,type string,save values.lst", ""),
        "reputation": ("datarep:sample,>,1,type string,load scores.lst", ""),
        "typed": ("dataset:isset,sample,type ipv4", ""),
    }
    for name, (option, settings) in cases.items():
        results = []
        for i, binary in enumerate((reference, native)):
            out = root / f"dataset-{name}-{i}"
            out.mkdir()
            (out / "config.yaml").write_text(f"""%YAML 1.1
---
outputs:
  - lua:
      enabled: yes
      scripts-dir: {root}
      scripts: [dataset.lua]
default-data-dir: {out}
unix-command:
  enabled: no
{settings}""")
            (out / "scores.lst").write_text("b25l,42\n")
            rules = f"alert http any any -> any any (http.host; {option}; sid:1;)\n" if option else ""
            (out / "test.rules").write_text(rules)
            cmd = [Path(binary).resolve(), "-c", out / "config.yaml", "-l", out,
                   "-r", root / "input.pcap", "-S", out / "test.rules", "--runmode", "single",
                   "-k", "none", "--init-errors-fatal"]
            with (out / "console").open("wb") as log:
                subprocess.run(cmd, stdout=log, stderr=log, timeout=20, check=True, cwd=out)
            calls = (out / "results").read_text().splitlines()
            assert len(calls) == 18, (out, calls)
            # Record every Lua return count and error. Hash bucket order on
            # disk is process-specific, but key contents and multiplicity are not.
            saved = out / "values.lst"
            if name in ("configured", "mutable"):
                assert sorted(saved.read_bytes().splitlines()) == [b"", b"MTIz", b"YQBi", b"b25l"]
            else:
                assert not saved.exists()
            results.append(calls)
        assert results[0] == results[1], (name, list(zip(*results)))
        if name == "typed":
            assert "found 2 nil dataset not found" in results[0]
        else:
            assert "found 0 nil nil" in results[0] and "same 1 0.0 nil" in results[0]
            first = int(name != "reputation")
            assert f"string 1 {first}.0 nil" in results[0], (name, results[0])
    print(f"Matched {len(cases)} Lua output dataset configurations, binary values and saved keys")


def run(binary, root, label, settings, check):
    out = root / label
    out.mkdir()
    args = [binary, "-c", root / "test.yaml", "-l", out, "-S", root / "test.rules",
            "--set", f"default-rule-path={root}", "--runmode=single"]
    args.extend(["-T"] if check else ["-k", "none", "-r", root / "input.pcap"])
    for setting in settings:
        args += ["--set", "security.lua." + setting]
    with (out / "console.log").open("wb") as log, (out / "errors.log").open("wb") as err:
        status = subprocess.run(args, stdout=log, stderr=err, timeout=20).returncode
    assert status >= 0, (binary, settings, status)
    if check:
        # Retain the values and module names. Source locations naturally
        # differ in the two implementations.
        diagnostics = Counter()
        assert not any(s.startswith("Error:") for s in (out / "console.log").read_text().splitlines())
        for line in (out / "errors.log").read_text().splitlines():
            if "security.lua." in line or "error parsing signature" in line or "Loading signatures failed" in line:
                diagnostics[re.sub(r" \[[^]]+\]$", "", line)] += 1
        return status, diagnostics
    assert status == 0, (binary, settings, out)
    with (out / "eve.json").open() as lines:
        rows = list(map(json.loads, lines))
    alerts = Counter((e["src_port"], e["alert"]["signature_id"], e["tx_id"])
                     for e in rows if e["event_type"] == "alert")
    stats = [e["stats"] for e in rows if e["event_type"] == "stats"][-1]
    keys = ("errors", "memory_limit_errors", "instruction_limit_errors", "blocked_function_errors")
    errors = {group: {k: stats.get(group, {}).get("lua", {}).get(k, 0) for k in keys}
              for group in ("detect", "transform")}
    return alerts, errors


def check(reference, native):
    root = Path(tempfile.mkdtemp(prefix="lua-settings.", dir="target")).resolve()
    print(root, flush=True)
    fixture(root / "input.pcap")
    check_datasets(root, reference, native)
    (root / "test.yaml").write_text(CONFIG)
    (root / "test.rules").write_text(RULES)
    (root / "match.lua").write_text(MATCH)
    (root / "copy.lua").write_text(TRANSFORM)
    cases = [[], ["allow-rules=YeS"], ["allow-rules=off"], ["allow-rules=other"],
             ["allow-rules=1"], ["allow-rules=0"], ["allow-restricted-functions=on"]]
    for key in ("max-bytes", "max-instructions"):
        cases.extend([[f"{key}={n}"] for n in ("0", "500000", "0x7a120", "01720440",
                                               "invalid", "1kb", "-1", "-0", "9223372036854775808")])
    errors = []
    checks = 0
    for i, settings in enumerate(cases):
        a, b = [run(p, root, f"{i}-test-{side}", settings, True)
                for side, p in enumerate((reference, native))]
        if a != b:
            errors.append((settings, a, b))
        if a[0] or b[0]:
            continue
        left, right = [run(p, root, f"{i}-run-{side}", settings, False)
                       for side, p in enumerate((reference, native))]
        assert left == right and len(left[0]) == 6, (settings, left, right)
        checks += 1
    assert not errors, errors
    # The same short programs run once below each limit and once with
    # enough headroom. Verify the exact error category and the other rule.
    probes = [
        ("max-bytes", "65536", "500000", "local s = string.rep('A', 90000)", "memory_limit_errors"),
        ("max-instructions", "500", "500000", "local n = 0 for i=1,1000 do n=n+i end",
         "instruction_limit_errors"),
        ("allow-restricted-functions", "no", "true", "local m = getmetatable({})",
         "blocked_function_errors"),
    ]
    for key, low, high, body, category in probes:
        (root / "match.lua").write_text(MATCH.replace("return 1", body + " return 1"))
        for value in low, high:
            settings = [key + "=" + value]
            a, b = [run(p, root, f"{key}-{value}-{side}", settings, False)
                    for side, p in enumerate((reference, native))]
            assert a == b, (settings, a, b)
            assert a[1]["detect"][category] == (3 if value == low else 0), (key, value, a)
            assert len(a[0]) == (3 if value == low else 6), (key, value, a)
            checks += 1
    print(f"Matched {len(cases)} Lua configurations and {checks} replays with detection and transformation")


if __name__ == "__main__":
    check(*sys.argv[1:])
