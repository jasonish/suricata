"""Compare transaction policies, alert metadata and parser registration."""
from pathlib import Path
import sys
import tempfile

from check_message_hooks import STATES, check_declarations, check_profiles, profiles
from check_transport_modes import prepare


def declarations(programs, root, app, fields, options):
    common = ("flow:to_server", "flow:to_client", "dsize:>0", "app-layer-state:request_started")
    rows = [f"accept:hook {app}:{state} any any -> any any ({key}; alert; sid:{i};)"
            for i, (state, key) in enumerate(
                ((s, k) for k in (*common, *fields) for s in STATES), 1)]
    check_declarations(programs, root, rows, options=options)


def enip(programs, root):
    options = ("--set", "app-layer.protocols.enip.enabled=yes")
    fields = [
        "enip_command:99", "enip.status:0", "cip_service:1",
        *(f"enip.{field}:1" for field in (
            "cip_status", "cip_extendedstatus", "cip_class", "cip_instance", "cip_attribute",
            "protocol_version", "capabilities", "device_type", "identity_status", "product_code",
            "revision", "vendor_id", "state", "serial")),
        'enip.product_name; content:"a"', 'enip.service_name; content:"a"',
        "app-layer-event:enip.invalid_pdu", "app-layer-event:enip.too_many_transactions",
    ]
    declarations(programs, root, "enip", fields, options)
    samples = ("enip-alert/enip_test1.pcap", "enip-keywords/enip_cip_example.pcap",
               root / "list-identity.pcap", root / "list-identity-replies.pcap")
    tests = [{0: "enip_command:99", 2: "enip_command:99"},
             {0: "enip.status:0", 2: "enip.status:0"},
             {0: "cip_service:1", 2: "enip.cip_status:0"},
             {0: "app-layer-event:enip.invalid_pdu", 2: "app-layer-event:enip.too_many_transactions"},
             {2: 'enip.product_name; content:"a"'}]
    cases = ((p, profile) for p in samples for profile in profiles("enip", tests=tests))
    check_profiles(programs, root, cases, "ENIP", options=options, logger="enip")


def check(programs):
    root = Path(tempfile.mkdtemp(prefix="transaction-hooks.", dir="target")).resolve()
    print(root, flush=True)
    prepare(root)
    enip(programs, root)


if __name__ == "__main__":
    check([Path(path).resolve() for path in sys.argv[1:]])
