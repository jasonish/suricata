"""Exercise the Unix control protocol with the shipped client and an optional reference client."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time


def main():
    out = Path(tempfile.mkdtemp(prefix="socket.", dir="target")).resolve()
    print(out, flush=True)
    path = out / "control"
    rules = out / "suricata.rules"
    pcap = Path("../../verify/master/tests/detect-icmp-id-01/input.pcap").resolve()
    binary = Path(os.environ.get("SURICATA_BIN_DIR", "target/debug"))
    clients = [binary / "suricatasc", *sys.argv[1:]]
    installed = binary.name in {"bin", "sbin"} and (binary.parent / "etc/suricata/suricata.yaml").is_file()
    # Reload rereads rule-files from the YAML but keeps an explicit
    # default-rule-path. Stage the shipped file name in our own directory.
    setting = f"default-rule-path={out}" if installed else f"rule-files.0={rules}"

    def workers():
        if sys.platform != "linux" or not installed:
            return {}
        import resource
        assert resource.prlimit(process.pid, resource.RLIMIT_NPROC) == (0, 0)
        tasks = Path(f"/proc/{process.pid}/task")
        threads = {(item / "comm").read_text().strip(): item.name for item in tasks.iterdir()}
        return {name: threads[name] for name in ("FM#01", "FR#01", "CW", "HB")}

    def command(text, client=clients[0], success=True):
        result = subprocess.check_output([client, path, "-c", text], timeout=5)
        response = json.loads(result)
        assert response["return"] == ("OK" if success else "NOK"), response
        return response["message"]

    def replay(sid, client):
        directory = out / str(sid)
        directory.mkdir()
        command(f"pcap-file {pcap} {directory}", client)
        for _ in range(50):
            if not command("pcap-file-number") and command("pcap-current") == "None":
                break
            time.sleep(0.02)
        events = [json.loads(line) for line in (directory / "eve.json").read_text().splitlines()]
        assert [e["alert"]["signature_id"] for e in events if "alert" in e] == [sid]
        assert events[-1]["stats"]["decoder"]["pkts"] == 1
        counters = command("dump-counters", client)
        assert counters["decoder"]["pkts"] == 1
        assert counters["http"]["byterange"]["memcap"] == 1 << 20
        assert command("memcap-show applayer-proto-http", client) == {"value": "4mb"}
        assert counters["threads"]["W#01"]["detect"]["alert"] == 1
        assert counters["detect"]["engines"] == events[-1]["stats"]["detect"]["engines"]

    template = "alert icmp any any -> any any (icmp_id:21781; ip.src; dataset:isset,approved,type ipv4; sid:{};)\n"
    rules.write_text(template.format(1))
    with (out / "log").open("w") as log:
        process = subprocess.Popen([binary / "suricata", f"--unix-socket={path}",
                                    "--set", setting,
                                    "-l", out, "-k", "none"], stdout=log, stderr=log)
        try:
            for _ in range(100):
                if path.exists() or process.poll() is not None:
                    break
                time.sleep(0.02)
            assert path.is_socket(), (out / "log").read_text()
            for client in clients:
                assert command("capture-mode", client) == "UNIX_SOCKET"
                assert command("conf-get default-log-dir", client) == str(out)
                assert command("pcap-file-list", client) == {"count": 0, "files": []}
                assert command("ruleset-stats", client) == [
                    {"id": 0, "rules_loaded": 1, "rules_failed": 0, "rules_skipped": 0}]
                assert command("ruleset-failed-rules", client) == []
                assert command("dump-counters", client, success=False) == "stats not yet synchronized"
            limits = command("memcap-list")
            assert len(limits) == 9
            for client in clients:
                assert command("memcap-show stream", client) == {"value": "64mb"}
                assert command("memcap-show applayer-proto-http", client) == {"value": "unlimited"}
            command("memcap-set applayer-proto-http 4mb", clients[-1])
            command("memcap-set applayer-proto-http-byterange 1mb")
            # The installed command loads the shipped YAML. Running from
            # a build directory uses the engine's fallback without -c.
            initial_workers = workers()
            if installed:
                assert command("conf-get flow.memcap") == "128 MiB"
            flow_cap = {"value": "128mb" if installed else "32mb"}
            assert command("memcap-show flow") == flow_cap
            command("memcap-set flow 1", success=False)
            assert command("memcap-show flow") == flow_cap
            item = "approved ipv4 192.168.1.5"
            assert command(f"dataset-add {item}") == "data added"
            assert command(f"dataset-lookup {item}", clients[-1]) == "item found in set"
            initial = command("ruleset-reload-time")
            assert len(initial) == 1 and initial[0]["last_reload"]
            command(f"pcap-file {out / 'missing'} {out}", success=False)
            rules.write_text("invalid")
            assert command("ruleset-reload-rules") == "done"
            assert command("ruleset-reload-time", clients[-1]) == initial
            assert command(f"dataset-lookup {item}") == "item found in set"
            replay(1, clients[0])
            assert workers() == initial_workers
            rules.write_text(template.format(2))
            command("reload-rules", clients[-1])
            assert command("ruleset-reload-time") != initial
            assert command(f"dataset-add {item}", clients[-1]) == "data already in set"
            replay(2, clients[-1])
            assert workers() == initial_workers
            assert command(f"dataset-remove {item}", clients[-1]) == "data removed"
            assert command(f"dataset-lookup {item}", success=False) == "item not found in set"
            command("shutdown")
            assert process.wait(timeout=5) == 0
            assert not path.exists()
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=5)
    print("Queued replay, failed and successful rule replacement, command clients and shutdown passed")


if __name__ == "__main__":
    main()
