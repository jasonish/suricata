"""Compare all analysis reports for distribution, event and variable rules."""
from itertools import permutations, zip_longest
from pathlib import Path
import subprocess
import sys
import tempfile

from check_analysis_files import report
from check_event_rules import OPTIONAL, registrations
from check_rule_groups import entries
from check_shipped_rules import BASE, ROOT


MIXED = r"""alert tcp any any -> any any (flowbits:isset,X|Y; flowbits:isnotset,Z; sid:531;)
alert tcp any any -> any any (flowbits:unset,Z; sid:506;)
alert tcp any any -> any any (flowbits:set,Y; flowbits:set,X; sid:504;)
alert tcp any any -> any any (flowbits:set,X; flowbits:noalert; sid:507;)
alert tcp any any -> any any (flowbits:set,Y; priority:1; sid:700;)
alert tcp any any -> any any (flowbits:isnotset,X|Y; flowbits:set,Z; sid:61;)
alert tcp any any -> any any (flowbits:unset,X; flowbits:set,Z; sid:511;)
alert tcp any any -> any any (flowbits:isset,X; flowbits:isset,X; sid:777;)
"""
SHARED = r"""alert tcp any any -> any any (flowint:alpha,+,1; flowbits:set,alpha; sid:77;)
alert tcp any any -> any any (flowint:alpha,>=,1; hostbits:set,alpha; flowbits:isset,alpha; sid:78;)
alert tcp any any -> any any (xbits:set,alpha,track ip_src; xbits:set,alpha,track ip_pair; flowbits:set,bravo; sid:79;)
alert tcp any any -> any any (pcre:"/([A-Z]+)(abc)(def)/,flow:alpha,pkt:bravo,alert:charlie"; flowbits:set,charlie; sid:80;)
alert tcp any any -> any any (flowvar:alpha,"hi"; pktvar:bravo,"ok"; entropy: value > 3; flowbits:set,delta; sid:81;)
alert tcp any any -> any any (pcre:"/(?P<flow_bravo>[a-z]+)/"; flowbits:set,echo; sid:82;)
"""
REVISIONS = r"""alert udp any any -> any any (flowbits:set,old; sid:31; rev:1;)
alert udp any any -> any any (flowbits:set,current; sid:31; rev:2;)
alert udp any any -> any any (flowbits:set,duplicate; sid:31; rev:1;)
alert udp any any -> any any (flowbits:isset,current; sid:32;)
"""
LISTS = r"""alert tcp any any -> any any (flowbits:set,one|two; sid:51;)
alert tcp any any -> any any (flowbits:unset,two|three; sid:52;)
alert tcp any any -> any any (flowbits:isset,one|two|three; sid:53;)
"""

HTTP = r"""alert http any any -> any any (http.uri; entropy: value > 2; flowbits:set,a; sid:1;)
alert http any any -> any any (http.host; entropy: value > 2; flowbits:set,b; sid:2;)
alert http any any -> any any (http.host; content:"example"; entropy: value > 2; flowbits:set,c; sid:3;)
alert http any any -> any any (http.uri; pcre:"/([a-z]+)/,flow:abc"; flowbits:set,d; sid:4;)
alert http any any -> any any (flowbits:isset,a; http.host; content:"example"; sid:5;)
alert tcp any any -> any any (flowbits:isset,a; content:"test"; sid:6;)
"""
MANY = r"""alert tcp any any -> any any (flowbits:set,a; flowint:alpha,+,1; flowbits:isset,b; flowbits:set,c; flowint:alpha,>=,32; flowbits:set,d; sid:1;)
alert tcp any any -> any any (flowbits:isset,c; hostbits:isset,a; xbits:set,h,track ip_pair; flowbits:set,d; hostbits:unset,b; flowbits:isset,b; sid:2;)
alert tcp any any -> any any (flowbits:set,c; flowbits:set,c; flowbits:isset,d; pktvar:a,"hi"; flowbits:isnotset,a; flowint:alpha,>=,1; flowbits:isset,b; sid:3;)
alert tcp any any -> any any (flowbits:set,e; pcre:"/([A-Z]+)(abc)(def)/,flow:alpha,pkt:bravo,alert:charlie"; flowbits:unset,h; sid:4;)
alert tcp any any -> any any (xbits:set,h,track ip_src; flowbits:isset,b; xbits:isset,g,track ip_dst; flowbits:set,c; sid:5;)
"""


NAMES = r"""alert dns any any -> any any (dns.query; content:"example"; sid:41;)
alert dns any any -> any any (dns.query; to_lowercase; content:"lower"; sid:42;)
alert http any any -> any any (http.uri; content:"/index"; sid:43;)
alert http any any -> any any (http.uri; to_lowercase; content:"page"; sid:44;)
"""
TEMPLATE = r"""alert template any any -> any any (template.buffer; content:"example"; sid:45;)
alert template any any -> any any (flow:to_server; template.buffer; content:"hey"; sid:46;)
alert template any any -> any any (flow:to_client; template.buffer; content:"reply"; sid:47;)
alert template any any -> any any (template.buffer; to_lowercase; content:"lower"; sid:48;)
"""

def lua_rules(root):
    (root / "var.lua").write_text('''function init(args)
    return {payload = "true", flowvar = {"a","b"}, flowint = {"ce","aa"}}
end
function match(args)
    return 1
end
''')
    tables = f"""alert tcp any any -> any any (lua:{root / 'var.lua'}; flowbits:set,alpha; sid:1;)
alert tcp any any -> any any (flowvar:a,"hi"; flowbits:set,beta; sid:2;)
alert tcp any any -> any any (flowint:ce,+,1; flowbits:set,gamma; sid:3;)
"""
    (root / "one.lua").write_text('''local f = require "suricata.flowint"
local v = require "suricata.flowvar"
function init(args)
  local an = f.register("alpha")
  local bn = v.register("beta")
  return {}
end
function match(args) return 1 end
''')
    (root / "two.lua").write_text('''function init(args) return {packet = "true"} end
function match(args) return 1 end
''')
    registered = f'''alert tcp any any -> any any (lua:{root / "one.lua"}; flowbits:set,seen; sid:70;)
alert tcp any any -> any any (lua:{root / "two.lua"}; sid:71;)
alert http any any -> any any (http.uri; content:"/"; lua:{root / "one.lua"}; flowbits:set,web; sid:72;)
alert tcp any any -> any any (content:"text"; lua:{root / "one.lua"}; flowbits:set,text; sid:73;)
alert tcp any any -> any any (dsize:>2; lua:{root / "one.lua"}; flowbits:set,size; sid:74;)
'''
    return tables, registered


def variable_rules():
    opts = [
        'flowint:abc,+,1', 'flowint:abc,isset', 'flowbits:isset,a', 'flowbits:set,b',
        'flowbits:isnotset,c', 'flowbits:unset,d', 'hostbits:set,a', 'hostbits:isset,a',
        'xbits:isset,c,track ip_pair', 'xbits:set,a,track ip_src', 'flowvar:abc,"hi"',
        'pktvar:abc,"hi"', 'entropy: value > 3', 'pcre:"/([A-Z]+)/,flow:abc"',
        'pcre:"/([A-Z]+)/,pkt:abc"', 'pcre:"/([A-Z]+)/,alert:abc"', 'flow:established',
        'tcp.flags:S', 'dsize:>1',
    ]
    # One registration at a time, then both declaration orders. Each
    # PCRE here writes one target. Test multiple captures in SHARED.
    pairs = [(opt, '') for opt in opts] + list(permutations(opts, 2))
    for sid, (first, second) in enumerate(pairs, 2021):
        if first.startswith('pcre:') and second.startswith('pcre:'):
            continue
        tail = second + '; ' if second else ''
        yield f'alert tcp any any -> any any ({first}; {tail}sid:{sid};)\n'


COMBO = r"""alert dns any any -> any any (isdataat:129; app-layer-event:dns.malformed_data; sid:1;)
alert dns any any -> any any (app-layer-event:dns.malformed_data; isdataat:129; sid:2;)
alert dns any any -> any any (flow:to_server; app-layer-event:dns.malformed_data; isdataat:129; sid:3;)
alert dns any any -> any any (flow:to_client; isdataat:129; app-layer-event:dns.malformed_data; sid:4;)
alert dns any any -> any any (content:"text"; app-layer-event:dns.malformed_data; sid:5;)
alert dns any any -> any any (app-layer-event:dns.malformed_data; content:"text"; sid:6;)
alert dns any any -> any any (dns.query; content:"example"; app-layer-event:dns.malformed_data; sid:7;)
alert dns any any -> any any (app-layer-event:dns.malformed_data; dns.query; content:"example"; sid:8;)
alert dns any any -> any any (flowbits:isset,seen; app-layer-event:dns.malformed_data; flowbits:set,new; sid:9;)
alert dns any any -> any any (app-layer-event:dns.malformed_data; app-layer-event:dns.malformed_data; sid:10;)
alert dns any any -> any any (app-layer-event:dns.malformed_data; isdataat:20; isdataat:64; sid:11;)
alert dns any any -> any any (flow:to_client; app-layer-event:dns.malformed_data; content:"value"; sid:12;)
"""


def event_combinations():
    # A static stream list can precede or follow the event list even
    # when the declaration order is unchanged. Compare both directions
    # and both orders with and without a literal fast pattern.
    sid = 100
    for proto, event, buffer in (("dns", "dns.malformed_data", "dns.query"),
                                 ("http", "http.request_line_invalid", "http.uri"),
                                 ("tls", "tls.invalid_record_version", "tls.sni")):
        check = f"app-layer-event:{event};"
        for test in ('isdataat:7;', 'content:"abc";', 'pcre:"/abc/";', 'content:"abc"; isdataat:4;',
                     f'{buffer}; content:"exp";', f'{buffer}; pcre:"/exp/";'):
            for flow in ("", "flow:to_server; "):
                for first, second in ((test, check), (check, test)):
                    yield f"alert {proto} any any -> any any ({flow}{first} {second} sid:{sid};)\n"
                    sid += 1
    for proto in ("tcp", "udp", "dns"):
        for test in ('isdataat:8;', 'isdataat:3; isdataat:6;', 'isdataat:12; content:"abcd";',
                     'content:"abcd"; isdataat:12;'):
            yield f"alert {proto} any any -> any any ({test} sid:{sid};)\n"
            sid += 1


def profiles(root):
    yield "shipped", ROOT / "rules/*.rules", 473, "yes", True
    events = ''.join(f'alert {proto} any any -> any any (app-layer-event:{event}; sid:{sid};)\n'
                     for sid, (proto, event) in enumerate(registrations(), 1))
    tables, registered = lua_rules(root)
    for label, rules, count, expect in [
        ("registered", events, 340, False),
        ("template-missing", NAMES, 4, False),
        ("template-no", NAMES, 4, False),
        ("template-detection-only", NAMES, 4, False),
        ("template-yes", NAMES + TEMPLATE, 8, False),
        ("combined", COMBO, 12, True),
        ("events-stream", "".join(event_combinations()), 84, False),
        ("variables", ''.join(variable_rules()), 355, True),
        ("mixed", MIXED, 8, True),
        ("shared", SHARED, 6, True),
        ("revisions", REVISIONS, 2, True),
        ("lists", LISTS, 3, True),
        ("interleaved", MANY, 5, True),
        ("http", HTTP, 6, True),
        ("lua-tables", tables, 3, True),
        ("lua-init", registered, 5, True),
        ("no-bits", "alert tcp any any -> any any (flowint:abc,+,1; sid:1;)\n", 1, False),
    ]:
        path = root / (label + ".rules")
        path.write_text(rules)
        yield label, path, count, "yes", expect
    yield "fast-only", root / "mixed.rules", 0, "no", False
    yield "warnings", root / "mixed.rules", 8, "warnings-only", True
    yield "unwritable", root / "mixed.rules", 8, "yes", False


def generate(binary, out, label, path, mode):
    out.mkdir()
    if label == "unwritable":
        (out / "flowbits.json").mkdir()
    args = [binary, "-c", BASE, "-l", out, "-S", path, "--engine-analysis"]
    if label.startswith("lua-"):
        args.extend(["--set", "security.lua.allow-rules=yes"])
    if label != "revisions":
        args.append("--init-errors-fatal")
    for proto in OPTIONAL:
        status = "yes"
        if proto == "template" and label.startswith("template-"):
            status = label.removeprefix("template-")
            if status == "missing":
                continue
        args.extend(["--set", f"app-layer.protocols.{proto}.enabled={status}"])
    args.extend(["--set", f"engine-analysis.rules={mode}"])
    for option in ("dump-to-disk", "include-rules", "include-mpm-stats"):
        args.extend(["--set", f"detect.profiling.grouping.{option}=yes"])
    with (out / "log").open("wb") as log:
        if label in ("combined", "events-stream"):
            verify = out / "validate"
            verify.mkdir()
            validate = ["-T" if arg == "--engine-analysis" else arg for arg in args]
            validate[validate.index("-l") + 1] = verify
            subprocess.run(validate, cwd=out, stdout=log, stderr=log, check=True, timeout=60)
        subprocess.run(args, cwd=out, stdout=log, stderr=log, check=True, timeout=60)
    return {p.name: p for p in out.iterdir() if p.is_file() and p.suffix in (".txt", ".json") and p.name != "eve.json"}


def check(reference, native):
    root = Path(tempfile.mkdtemp(prefix="analysis-events.", dir="target")).resolve()
    print(root, flush=True)
    total = groups = bits = 0
    for label, path, count, mode, expect in profiles(root):
        a, b = [generate(Path(binary).resolve(), root / (label + "-" + side), label, path, mode)
                for binary, side in ((reference, "c"), (native, "rust"))]
        expected = {"rule_group.json", "rules_fast_pattern.txt"}
        if mode != "no":
            expected.update(("rules_analysis.txt", "rules.json", "patterns.json"))
        if expect:
            expected.add("flowbits.json")
        assert a.keys() == b.keys() == expected, (label, a.keys(), b.keys(), expected)
        for name in sorted(a):
            if name == "flowbits.json":
                assert a[name].read_bytes() == b[name].read_bytes(), (label, name)
                bits += 1
            elif name == "rule_group.json":
                assert entries(a[name]) == entries(b[name]), (label, name)
                groups += 1
            else:
                left, right = report(a[name]), report(b[name])
                for i, (x, y) in enumerate(zip_longest(left, right), 1):
                    assert x == y, (label, name, i, x, y)
                if name == "rules.json":
                    assert len(left) == count, (label, name, len(left), count)
                    total += len(left)
    print(f"Matched {total} event and variable rule descriptions, {groups} complete report sets "
          f"and {bits} byte-identical flowbits.json files")


if __name__ == "__main__":
    check(*sys.argv[1:])
