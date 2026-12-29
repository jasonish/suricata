"""Compare MQTT transaction limits with and without a detection group."""
from itertools import product
from pathlib import Path
import sys
import tempfile

from check_frames import capture_path
from paired_limits import check_limits


RULES = """alert mqtt any any -> any any (app-layer-event:mqtt.too_many_messages; sid:1;)
alert mqtt any any -> any any (app-layer-event:mqtt.too_many_transactions; sid:2;)
alert mqtt any any -> any any (mqtt.type:PUBREC; sid:3;)
alert mqtt any any -> any any (mqtt.type:PUBREL; sid:4;)
alert mqtt any any -> any any (mqtt.type:PUBCOMP; sid:5;)
alert mqtt any any -> any any (mqtt.type:UNSUBACK; sid:6;)
alert mqtt any any -> any any (mqtt.type:CONNACK; sid:7;)
"""
CASES = ["mqtt-" + name for name in ("binary-message", "ping", "frames", "connect-rules",
                                     "pub-rules", "sub-rules", "unsub-rules")]
CASES += [f"mqtt{v}-{name}" for v in ("31", "311", "5")
          for name in ("pub-qos1", "pub-qos2", "unsub-qos1", "unsub-qos2")]
DETECTION = ["mqtt-unsub-rules", "mqtt-connect-rules", "mqtt31-pub-qos2",
             "mqtt311-pub-qos2", "mqtt5-pub-qos2", "mqtt5-unsub-qos1"]
OPTIONS = {
    "max-messages": ("0", "1", "2", "3", "4"),
    "max-tx": ("0", "1", "2"),
    "max-msg-length": ("8", "72", "1kb"),
}


def replays(cases):
    for case in cases:
        capture = capture_path(case)
        for key, values in OPTIONS.items():
            for value in values:
                yield capture, ["enabled=yes", f"{key}={value}"]


def check(programs):
    for inline, detection in product((False, True), repeat=2):
        with tempfile.TemporaryDirectory(dir="target", prefix="mqtt-limits.") as work:
            inputs = list(replays(DETECTION if detection else CASES))
            check_limits(programs, Path(work).resolve(), "mqtt", "alert,mqtt" if detection else "mqtt",
                         [], inputs, inline=inline, rules_text=RULES if detection else "",
                         extra="stream:\n  reassembly:\n    randomize-chunk-size: no\n")


if __name__ == "__main__":
    check(sys.argv[1:])
