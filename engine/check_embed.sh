#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
cargo build --locked
out=$(mktemp -d "$PWD/target/embed.XXXXXXXX")
echo "$out"
lib="${CARGO_TARGET_DIR:-$PWD/target}/debug"
cc -std=c11 -Wall -Wextra -Werror -Iengine examples/lib/simple/utilities.c \
    -L"$lib" -lsuricata_embed -Wl,-rpath,"$lib" -o "$out/utilities"
"$out/utilities"
for name in custom live; do
    cc -Wall -Wextra -Werror -Iengine "examples/lib/$name/rust-engine.c" \
        -L"$lib" -lsuricata_embed -lpcap -Wl,-rpath,"$lib" -o "$out/$name"
done
python3 -B engine/check_host.py "$out/custom" "$out/custom-test"
cc -Wall -Wextra -Werror -Iengine examples/lib/simple/rust-engine.c \
    -L"$lib" -lsuricata_embed -Wl,-rpath,"$lib" -o "$out/simple"
c++ -Wall -Wextra -Werror -Iengine examples/lib/cplusplus/rust-engine.cpp \
    -L"$lib" -lsuricata_embed -Wl,-rpath,"$lib" -o "$out/cplusplus"
cc -Wall -Wextra -Werror -Iengine -shared -fPIC \
    examples/plugins/c-json-filetype/rust-engine.c -o "$out/example.so"
cc -Wall -Wextra -Werror -Iengine -shared -fPIC '-DEXAMPLE_NAME="second"' \
    examples/plugins/c-json-filetype/rust-engine.c -o "$out/second.so"
cat >"$out/multi.yaml" <<EOF
%YAML 1.1
---
plugins:
  - $out/example.so
# Match the parser registration in engine/suricata.yaml. With no
# override, ENIP registers counters even in a capture without ENIP.
app-layer:
  protocols:
    enip: {enabled: no}
logging:
  outputs:
    - file:
        filename: suricata.log
outputs:
  - eve-log:
      enabled: yes
      filetype: example
      types: [alert]
  - eve-log:
      enabled: yes
      filetype: second
      types: [flow]
  - eve-log:
      enabled: yes
      filetype: example
      types: [stats]
EOF
cp engine/suricata.yaml "$out/plugin.yaml"
printf '\nplugins:\n  - %s/example.so\n' "$out" >>"$out/plugin.yaml"
set -- -r ../../verify/master/tests/detect-icmp-id-01/input.pcap \
    -S ../../verify/master/tests/detect-icmp-id-01/test.rules -l "$out" -k none
"$lib/suricata" "$@"
grep -q '"event_type":"alert"' "$out/eve.json"
# The example uses stdout for JSON. Keep engine diagnostics in the
# regular log. The multi-output configuration already uses file logging.
for host in "$out/simple" "$out/cplusplus" "$lib/suricata"; do
    "$host" "$@" -c "$out/plugin.yaml" --set logging.outputs.0.console.enabled=no --set outputs.1.eve-log.filetype=example \
        >"$out/events" 2>"$out/log"
    python3 -B engine/check_host.py --compare "$out/eve.json" "$out/events"
    grep -Fx "EVE records: $(wc -l < "$out/events")" "$out/log"
    "$host" "$@" -c engine/suricata.yaml --plugin "$out/example.so" \
        --set logging.outputs.0.console.enabled=no --set outputs.1.eve-log.filetype=example >"$out/cli" 2>"$out/log"
    python3 -B engine/check_host.py --compare "$out/eve.json" "$out/cli"
    "$host" "$@" -c "$out/multi.yaml" --plugin "$out/second.so" >"$out/multi" 2>"$out/log"
    python3 -B engine/check_host.py --compare "$out/eve.json" "$out/multi"
    test "$(grep -c '^EVE records: 1$' "$out/log")" = 3
    if "$host" "$@" -c "$out/plugin.yaml" --set outputs.1.eve-log.filetype=unknown \
        >"$out/error" 2>&1; then
        echo "Plugin initialization should have failed" >&2
        exit 1
    fi
    grep -Fq 'Invalid JSON output option: unknown' "$out/error"
done
cc -std=c11 -Wall -Wextra -Werror -Iengine -shared -fPIC \
    examples/plugins/ci-capture/rust-engine.c -o "$out/capture.so"
set -- --plugin "$out/capture.so" --capture-plugin ci-capture -c "$out/plugin.yaml" \
    --set logging.outputs.0.console.enabled=no --set outputs.1.eve-log.filetype=example -k none -l "$out"
for host in "$out/simple" "$out/cplusplus" "$lib/suricata"; do
    "$host" "$@" >"$out/dns" 2>"$out/capture.log"
    grep -Fx 'Captured frames: 1' "$out/capture.log"
    grep -q '"event_type":"dns"' "$out/dns"
    grep -q '"rrname":"suricata.io"' "$out/dns"
    if "$host" "$@" --capture-plugin-args fail >"$out/dns-error" 2>"$out/failure.log"; then
        echo "Capture error should stop processing" >&2
        exit 1
    fi
    grep -Fx 'Captured frames: 0' "$out/failure.log"
    grep -Fx 'EVE records: 0' "$out/failure.log"
done
cc -std=c11 -Wall -Wextra -Werror -Iengine -shared -fPIC \
    examples/plugins/c-custom-loggers/rust-engine.c -o "$out/loggers.so"
python3 -B engine/check_observe.py "$lib" "$out"
python3 -B engine/check_protocol_plugin.py "$lib" "$out/protocol"
python3 -B engine/check_keyword_plugin.py "$lib/suricata" "$out/keywords"
