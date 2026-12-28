"""Compare transaction policies, alert metadata and parser registration."""
from pathlib import Path
import subprocess
import sys
import tempfile

from check_message_hooks import STATES, check_declarations, check_profiles, compare_logs, debug_config, profiles
from check_shipped_rules import TESTS
from check_transport_modes import prepare


def exercise(programs, root, app, fields, samples, tests, *, packet=True, logger=None):
    root = root / app
    root.mkdir()
    options = ("--set", f"app-layer.protocols.{app}.enabled=yes")
    common = ("flow:to_server", "flow:to_client", "dsize:>0", "app-layer-state:request_started")
    rows = [f"accept:hook {app}:{state} any any -> any any ({key}; alert; sid:{i};)"
            for i, (state, key) in enumerate(
                ((s, k) for k in (*common, *fields) for s in STATES), 1)]
    check_declarations(programs, root, rows, options=options)
    cases = ((p, profile) for p in samples for profile in profiles(app, packet=packet, tests=tests))
    check_profiles(programs, root, cases, app, options=options, logger=logger)


def enip(programs, root):
    fields = [
        "enip_command:99", "enip.status:0", "cip_service:1",
        *(f"enip.{field}:1" for field in (
            "cip_status", "cip_extendedstatus", "cip_class", "cip_instance", "cip_attribute",
            "protocol_version", "capabilities", "device_type", "identity_status", "product_code",
            "revision", "vendor_id", "state", "serial")),
        'enip.product_name; content:"a"', 'enip.service_name; content:"a"',
        "app-layer-event:enip.invalid_pdu", "app-layer-event:enip.too_many_transactions",
    ]
    samples = ("enip-alert/enip_test1.pcap", "enip-keywords/enip_cip_example.pcap",
               root / "list-identity.pcap", root / "list-identity-replies.pcap")
    tests = [{0: "enip_command:99", 2: "enip_command:99"},
             {0: "enip.status:0", 2: "enip.status:0"},
             {0: "cip_service:1", 2: "enip.cip_status:0"},
             {0: "app-layer-event:enip.invalid_pdu", 2: "app-layer-event:enip.too_many_transactions"},
             {2: 'enip.product_name; content:"a"'}]
    exercise(programs, root, "enip", fields, samples, tests, logger="enip")


def mqtt(programs, root):
    fields = [
        "mqtt.type:CONNECT", "mqtt.reason_code:0", "mqtt.protocol_version:4", "mqtt.flags:dup",
        "mqtt.connect.flags:!clean_session", "mqtt.connack.session_present:0", "mqtt.qos:1",
        *(f"mqtt.{buffer}; bsize:>0" for buffer in (
            "connect.protocol_string", "connect.clientid", "connect.willtopic", "connect.willmessage",
            "publish.topic", "publish.message", "subscribe.topic", "unsubscribe.topic")),
        "app-layer-event:mqtt.invalid_qos_level",
    ]
    samples = (
        "mqtt311-pub-qos1/input.pcap", "mqtt5-pub-qos2/input.pcap", "mqtt311-unsub-qos1/input.pcap",
        "mqtt-ping/input.pcap", "mqtt311-pub-qos2/input.pcap", "mqtt5-unsub-qos2/input.pcap",
        "mqtt-pub-rules/mqtt5_pub_jpeg.pcap", "mqtt-midstream-split/mqtt-midstream-split.pcap",
    )
    tests = [{0: "mqtt.type:CONNECT", 2: "mqtt.type:CONNACK"},
             {0: "mqtt.type:PUBLISH", 2: "mqtt.type:PUBACK"}, {0: "mqtt.qos:1"},
             {0: "mqtt.publish.topic; bsize:>0"}, {0: "mqtt.protocol_version:5"},
             {0: "mqtt.connect.clientid; bsize:>0"}, {0: "app-layer-event:mqtt.invalid_qos_level"}]
    exercise(programs, root, "mqtt", fields, samples, tests, packet=False)

def detection(programs, root, app, samples, fields):
    # Compare the same transaction buffers in ordinary detection,
    # including alerts deferred until the final stream packet.
    rules = root / "detection.rules"
    rules.write_text("".join(f"alert {app} any any -> any any ({field}; sid:{i};)\n"
                             for i, field in enumerate(fields, 1)))
    config = root / "detection.yaml"
    config.write_text(debug_config())
    total = size = 0
    for index, capture in enumerate(samples):
        for inline in (False, True):
            paths = []
            for side, prog in enumerate(programs):
                out = root / f"det{index}.{int(inline)}.{side}"
                out.mkdir()
                args = [prog, "-c", config, "-l", out, "--runmode=single", "-k", "none", "--no-random",
                        "--init-errors-fatal", "-r", TESTS / capture, "-S", rules,
                        "--set", f"app-layer.protocols.{app}.enabled=yes"]
                if inline:
                    args.append("--simulate-ips")
                with (out / "log").open("wb") as log:
                    subprocess.run(args, cwd=out, stdout=log, stderr=subprocess.STDOUT, timeout=60, check=True)
                paths.append(out)
            records, length = compare_logs(paths, capture, index)
            total += records
            size += length
    print(f"Matched {len(samples) * 2} {app} detection profiles, {total} EVE records, counters and "
          f"{size} text log bytes", flush=True)


def dcerpc(programs, root):
    fields = ["dcerpc.opnum:0", "dce_opnum:1", "dcerpc.iface:12345678-1234-1234-1234-123456789abc",
              "dce_iface:12345678-1234-1234-1234-123456789abc", "dcerpc.stub_data; bsize:>0",
              "dce_stub_data; bsize:>0"]
    samples = [f"dcerpc/{name}/input.pcap" for name in (
        "dcerpc-dce-iface-02", "dcerpc-udp-scapy", "dcerpc-dce-stub-data-02",
        "dcerpc-dce-iface-many", "dce-gap-handling")]
    tests = [{0: "dcerpc.opnum:0", 2: "dce_opnum:0"},
             {0: "dcerpc.opnum:0-65535", 2: "dcerpc.opnum:0-65535"},
             {0: "dcerpc.stub_data; bsize:>0", 2: "dcerpc.stub_data; bsize:>0"},
             {0: "dce_iface:12345678-1234-1234-1234-123456789abc"}]
    exercise(programs, root, "dcerpc", fields, samples, tests)
    detection(programs, root / "dcerpc", "dcerpc", samples,
              ["dcerpc.opnum:0-65535", "dce_opnum:0", "dcerpc.stub_data; bsize:>0"])

def check(programs):
    root = Path(tempfile.mkdtemp(prefix="transaction-hooks.", dir="target")).resolve()
    print(root, flush=True)
    prepare(root)
    dcerpc(programs, root)
    enip(programs, root)
    mqtt(programs, root)


if __name__ == "__main__":
    check([Path(path).resolve() for path in sys.argv[1:]])
