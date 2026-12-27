"""Compare per-flow state, including evaluation order and EVE metadata."""
from itertools import product
import sys

from check_flow import fixture
from check_packet_rules import check, signature


def declarations():
    for name in ("a", "1", "123", "_b", "x.y", "a.", "a-b", "ab3", "a/b", "A_", "abc*", "", "xy xy",
                 "x\ty", "foo|bar", "xy:", "$HOME_NET", "ab" * 130):
        for field in (f"{name},=,5", f"xyz,==,{name}", f"{name},isset"):
            yield signature("tcp", f"flowint:{field};")
    for op in ("=", "==", "+", "-", "!=", "<", "<=", ">", ">=", "isset", "notset", "isnotset", "ISSET", "eq", "+="):
        for target in ("1", "foo", "foo.1", "+5", "-2", "01", "4294967295", "4294967296", "00000000000", "", "1.0"):
            yield signature("tcp", f"flowint:count,{op},{target};")
        for target in ("4", " abc", ""):
            yield signature("tcp", f"flowint:count,{op}{target};")
    actions = ("isset", "isnotset", "set", "unset", "toggle")
    for action in actions + ("noalert", "SET", "notset", ""):
        for name in ("foo", "x", "_", "1", "a b", "a\tb", "foo|bar", "foo | bar", "a|b|c", "a||b", "a|", "|a",
                     "a,b", " foo ", '"x"', "x" * 255, "x" * 256, "x" * 512, "x" * 1600, ""):
            yield signature("tcp", f"flowbits:{action},{name};")
        for name in ("", " ,x", " x", ",a , b"):
            yield signature("tcp", f"flowbits:{action}{name};")
    for a, b in product(actions, repeat=2):
        yield signature("tcp", f"flowbits:{a},foo;flowbits:{b},foo;")
    for n in (99, 100, 101):
        yield signature("tcp", "flowbits:isset," + "|".join(["a"] * n) + ";")


def batches():
    for statements in [
        ["flowbits:set,aa|bb;", "flowbits:isset,aa;", "flowbits:isset,bb;", "flowbits:isset,aa|bb;",
         "flowbits:isnotset,aa|bb;"],
        ["flowbits:set,aa;", "flowbits:set,bb;", "flowbits:unset,aa|bb;", "flowbits:isset,aa;",
         "flowbits:isset,bb;", "flowbits:isnotset,aa|bb;"],
        ["flowint:it,+,1;", "flowint:copy,=,it;", "flowint:acc,+,copy;", "flowint:copy,==,it;",
         "flowint:copy,<,acc;", "flowint:miss,=,notthere;", "flowint:miss,==,0;"],
        ["flowint:index,=,2;flowint:from,=,index;flowint:from,+,index;flowint:from,-,index;",
         "flowint:from,==,index;", "flowint:unknown,-,5;", "flowint:unknown,isnotset;"],
        ["flowint:count,+,1;", "flowbits:set,seen;", "flowbits:isset,seen;flowint:count,isset;",
         "flowint:count,==,1;", "flowint:count,==,2;"],
        ["flowbits:isset,second;", "flowbits:isset,first;flowbits:set,second;", "flowbits:set,first;",
         "flowbits:isnotset,second;"],
        ["flowbits:set,foo;", "flowbits:unset,foo;", "flowbits:isset,foo;", "flowbits:isnotset,foo;"],
        ["flowint:big,=,4294967294;flowint:big,+,3;", "flowint:small,=,1;flowint:small,-,big;",
         "flowint:small,==,0;", "flowint:big,==,4294967295;"],
    ]:
        yield "single", "".join(signature("udp", statement, i) for i, statement in enumerate(statements, 1))


if __name__ == "__main__":
    check(*sys.argv[1:], "flow variable", declarations, fixture, batches(), stateful=True)
