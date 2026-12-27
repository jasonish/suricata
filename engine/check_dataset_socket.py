"""Compare live dataset commands, persisted values and subsequent EVE alerts."""
import json
from pathlib import Path
import sys
import tempfile

from control_replay import active, with_traffic


CONFIG = """%YAML 1.1
---
unix-command:
  enabled: yes
datasets:
  names:
    type: string
  md:
    type: md5
  sha:
    type: sha256
  peers:
    type: ip
outputs:
  - eve-log:
      enabled: yes
      types: [alert]
"""

RULES = """alert icmp any any -> any any (itype:8; ip.src; dataset:isset,watch,type ipv4,state watch.lst; sid:1;)
alert icmp any any -> any any (itype:8; ip.src; dataset:isset,tags,type ipv4,load tags.json,format ndjson,context_key source,value_key ip; sid:2;)
"""


def check(binary, root):
    config = CONFIG + f"default-data-dir: {root}\n"
    (root / "watch.lst").touch()
    (root / "tags.json").write_text('{"ip":"192.0.2.42","tag":"seed"}\n')
    with active(binary, root, config, RULES) as (command, feed, replies, _):
        for cmd in ("reload-rules", "ruleset-reload-rules", "ruleset-reload-nonblocking"):
            assert command(cmd, False) == "Live rule reload not possible if -s or -S option used at runtime."

        def operate(cmd, name, kind, value=None, ok=True, **extra):
            args = dict(setname=name, settype=kind, **extra)
            if value is not None:
                args["datavalue"] = value
            return command("dataset-" + cmd, ok, **args)

        for name, kind, key in [("names", "string", "YQBi"), ("md", "md5", "ab" * 16),
                                ("sha", "sha256", "CD" * 32), ("peers", "ip", "2001:db8::2"),
                                ("peers", "ip", "192.0.2.2")]:
            operate("lookup", name, kind, key, False)
            operate("add", name, kind, key)
            operate("add", name.upper(), kind.upper(), key)
            operate("lookup", name, kind, key)
            operate("remove", name, kind, key)
            operate("remove", name, kind, key, False)
            operate("lookup", name, kind, key, False)
        for name, kind, bad in [("names", "string", "!"), ("names", "string", ""),
                                ("md", "md5", "aa"), ("sha", "sha256", "00"),
                                ("watch", "ipv4", "::1"), ("peers", "ip", "x"),
                                ("unknown", "string", "YQ=="), ("names", "ipv4", "192.0.2.1"),
                                ("peers", "ipv6", "::1")]:
            for cmd in ("add", "lookup", "remove"):
                operate(cmd, name, kind, bad, False)
        command("dataset-clear", False, setname=1)
        command("dataset-lookup", False, setname="watch", settype=False)
        command("dataset-add", False, setname="watch", settype="ipv4", datavalue=42)
        address = "192.168.1.5"
        operate("add", "watch", "ipv4", address)
        operate("add-json", "tags", "ipv4", address, False, datajson="invalid")
        operate("lookup", "tags", "ipv4", address, False)
        operate("add-json", "tags", "ipv4", address, datajson='{"tag":"active","id":17}')
        operate("add-json", "tags", "ipv4", address, datajson='{"tag":"later"}')
        operate("lookup", "tags", "ipv4", address)
        command("dataset-dump")
        assert (root / "watch.lst").read_text().splitlines() == [address]
        feed()
        operate("clear", "tags", "ipv4")
        operate("lookup", "tags", "ipv4", address, False)
        operate("clear", "watch", "ipv4")
        operate("lookup", "watch", "ipv4", address, False)
        feed()
        command("dataset-dump")
        assert not (root / "watch.lst").read_bytes()
    alerts = [a for a in map(json.loads, (root / "eve.json").read_bytes().splitlines())
              if a["event_type"] == "alert"]
    assert [a["alert"]["signature_id"] for a in alerts] == [1, 2], alerts
    assert all(a["pcap_cnt"] == 2 for a in alerts)
    assert alerts[1]["alert"]["context"] == {"source": {"tag": "active", "id": 17}}
    # Both rules matched the same packet and flow. Only the generated
    # numeric identifier can differ between the two processes.
    assert len({a.pop("flow_id") for a in alerts}) == 1
    return replies, alerts


LOGGER = r"""
local config = require "suricata.config"
local dataset = require "suricata.dataset"
local s = dataset.new()
local f
local first = true
function init(args) return {type="packet"} end
function setup(args) f = assert(io.open(config.log_path() .. "/results", "w")) end
function log(args)
    if first then
        first = false
        local _,err = s:get("sAMPLE")
        if err then f:write(err .. "\n") end
    end
    local n,err = s:add("one", 3)
    if n ~= 0 then f:write(tostring(n) .. " " .. tostring(err) .. "\n") end
end
function deinit(args) f:close() end
"""


def check_logger_reload(binary, root):
    root.mkdir()
    config = f"""%YAML 1.1
---
unix-command:
  enabled: yes
outputs:
  - lua:
      enabled: yes
      scripts-dir: {root}
      scripts: [test.lua]
default-rule-path: {root}
rule-files: [test.rules]
"""
    (root / "test.lua").write_text(LOGGER)
    rules = root / "test.rules"
    rule = "alert http any any -> any any (http.host; dataset:isset,sample,type string; sid:1;)\n"
    rules.write_text(rule)
    args = dict(setname="sample", settype="string")
    with active(binary, root, config, None) as (command, feed, _, _):
        def lookup():
            assert command("dataset-lookup", **args, datavalue="b25l") == "item found in set"

        lookup()
        initial = command("ruleset-reload-time")
        for valid in (False, True):
            rules.write_text(rule.replace("sid:1", "sid:2") if valid else
                             "alert http any any -> any any (no-such-keyword:1; sid:1;)\n")
            assert with_traffic(feed, command, "reload-rules") == "done"
            # Acknowledgement covers a failed attempt too. Only a successful
            # load should change the timestamp. Both must preserve the key.
            assert (command("ruleset-reload-time") != initial) == valid
            assert command("ruleset-stats")[0]["rules_loaded"] == 1
            lookup()
            command("dataset-clear", **args)
            feed()
            lookup()
    # One insertion per phase. Workers may have seen additional duplicates
    # while acknowledging the new generation.
    assert (root / "results").read_text().splitlines() == ["1.0 nil"] * 3


def main(reference, rust):
    root = Path(tempfile.mkdtemp(prefix="dataset-socket.", dir="target")).resolve()
    print(root, flush=True)
    results = []
    for name, binary in (("reference", reference), ("rust", rust)):
        out = root / name
        out.mkdir()
        result = check(binary, out)
        check_logger_reload(binary, root / (name + "-reload"))
        (out / "replies.json").write_text(json.dumps(result, indent=2) + "\n")
        results.append(result)
    a, b = results
    assert a[0] == b[0], [(i, x, y) for i, (x, y) in enumerate(zip(a[0], b[0])) if x != y][:3]
    assert a[1] == b[1], (a[1], b[1])
    print(f"Matched {len(a[0])} dataset socket replies, state dumps, rule alerts and Lua handles across reloads")


if __name__ == "__main__":
    main(*sys.argv[1:])
