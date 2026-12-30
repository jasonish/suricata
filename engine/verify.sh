#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
cargo build --locked
# Stage a private SV tree, including the four source probes from main.
# Keep src/ and generated config files out of the Cargo checkout.
workspace=$PWD
stage_runner() {
    run=$1
    PYTHONPATH=engine python3 -B - "$run" <<'PYTHON'
from pathlib import Path
from survey import stage
import sys
stage(Path.cwd(), Path("target/debug/suricata"), Path(sys.argv[1]))
PYTHON
}
runner="$PWD/../../verify/master/run.py"
reference=${SURICATA_REFERENCE:-../main}
cases=$(cat engine/cases.txt)
groups="flow stream cursor payload config event-rules magic link link-events h2 h2-firewall transport xor reset ike pop3 websocket telnet krb quic change lua pcap-log packet tag reputation http-frame urgent http-exchange http-event subslice enip rdp ldap modbus depth text dht tunnels dcerpc bytes pgsql encoded rfb ssh anomaly metadata nfs netflow dnp3 truncated overlay gre filehash streamsize fragment decoder family store teredo bidir requires dataset http-gap localdns dns dnserr dnstx dnsv2 tls tls-action firewall app uri smtp ftp tftp community threshold limits midstream smb appproto sip dhcp datagram imap mqtt policies analysis http-file decisions"
verify() (
    if [ "$PWD" = "$workspace" ]; then cd "$run"; fi
    "$runner" --skip-unix-socket --exact \
        $cases "$@"
)
# Use one worker for cursor checks and for cross-connection file
# completion or dataset insertion, where scheduling changes the packet.
verify_single() (
    base="$out/single-$group-$1"
    mkdir "$base"
    if [ "$PWD" = "$workspace" ]; then cd "$run"; fi
    ln -s "$PWD/src" "$base/src"
    ln -s "$PWD/etc" "$base/etc"
    cat suricata.yaml >"$base/suricata.yaml"
    printf '\nrunmode: single\n' >>"$base/suricata.yaml"
    cd "$base"
    shift
    verify "$@"
)
if [ "${1:-}" = "--compare" ]; then
    shift
    out=$(mktemp -d "$PWD/target/compare.XXXXXXXX")
    echo "Comparison directory: $out"
    stage_runner "$out/run"
    {
        uname -smr
        rustc -V
        echo "Rust worktree base: $(git rev-parse HEAD)"
        echo "Reference source: $(git -C "$reference" rev-parse HEAD)"
        echo "Verify: $(git -C ../../verify/master rev-parse HEAD)"
        target/debug/suricata --build-info
        "$reference/src/suricata" --build-info
    } > "$out/build-info.txt"
    # Check the comparison helpers before trusting the replay results.
    python3 -B -m unittest discover -s engine
    # Run the fixed offline cases before the longer paired comparisons.
    python3 -B engine/check_regressions.py target/debug/suricata
    verify --outdir "$out/rust" "$@"
    (cd "$reference" && verify --outdir "$out/reference" "$@")
    for group in $groups; do
        cases=$(cat "engine/$group-cases.txt")
        if [ "$group" = subslice ] || [ "$group" = dataset ] || [ "$group" = cursor ]; then
            verify_single rust --outdir "$out/$group-rust" "$@"
            (cd "$reference" && verify_single reference --outdir "$out/$group-reference" "$@")
            continue
        fi
        verify --outdir "$out/$group-rust" "$@"
        (cd "$reference" && verify --outdir "$out/$group-reference" "$@")
    done
    # These offline tests require LIBNET1.1 even though no response
    # transmitter is involved in PCAP replay. Keep this exception separate
    # from feature discovery, all other groups and the regular survey.
    cases=$(cat engine/reject-cases.txt)
    verify --force --outdir "$out/reject-rust" "$@"
    (cd "$reference" && verify --outdir "$out/reject-reference" "$@")
    # Tunnel children may be handled on a different worker than the
    # carrier. Also replay the unchanged SV configuration and rules in
    # single mode to compare every parent and child decision in order.
    test_dir="$PWD/../../verify/master/tests/bug-5464-verdict-03"
    for side in rust reference; do
        binary=target/debug/suricata
        if [ "$side" = reference ]; then binary="$reference/src/suricata"; fi
        logs="$out/reject-$side/bug-5464-verdict-03/single"
        mkdir "$logs"
        TZ=UTC "$binary" --simulate-ips --runmode single --init-errors-fatal \
            -c "$test_dir/suricata.yaml" -r "$test_dir/../decode-teredo-01/input.pcap" \
            -S "$test_dir/input.rules" -l "$logs" >"$logs/stdout" 2>"$logs/stderr"
    done
    python3 engine/compare.py "$out" --extended
    python3 engine/check_store.py "$out/store-reference" "$out/store-rust"
    python3 -B engine/check_erf.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_protocol.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_response_detection.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_http_config.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_data.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_stream_logging.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_file_dispatch.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_raw_links.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_pcap_settings.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_pcap_ring.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_pcap_workers.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_pcap_history.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_frames.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_nfs_delivery.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_hooks.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_http_firewall.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_link_firewall.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_message_hooks.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_firewall_state.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_firewall_workers.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_transaction_hooks.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_transaction_bits.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_transaction_logging.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_packets.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_iponly.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_ip_protocol.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_flow.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_host_limits.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_flow_memory.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_exceptions.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_flow_report.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_flow_rate.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_inspection_sizes.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_reassembly.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_stream_content.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_etopen.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_stream_boundaries.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_stream_actions.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_payload_state.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_stream_settings.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_encryption_modes.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_segment_pool.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_tcp_counters.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_tcp_pickup.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_application_shutdown.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_application_records.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_http_gaps.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_eve_destinations.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_eve_identity.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_output_modules.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_alert_debug.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_alert_syslog.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_eve_transport.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_decisions.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_action_order.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_threshold.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_threshold_config.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_application_thresholds.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_application_state.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_threshold_workers.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_settings.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_rule_report.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_lua_settings.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_app_protocol.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_protocol_packets.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_protocol_payloads.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_sticky_buffers.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_record_lists.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_connect.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_protocol_actions.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_detection_sessions.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_probe_ports.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_pgsql_delivery.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_reputation.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_pass_logging.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_smb_events.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_smb_transactions.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_transaction_actions.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_application_actions.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_alert_queue.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_alert_pressure.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_shared_hosts.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_hostbits.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_tenants.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_tenant_startup.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_tags.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_base64_decode.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_transform_chains.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_inspection_reports.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_analysis_files.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_analysis_events.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_analysis_buffers.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_buffer_registration.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_transaction_buffers.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_absent_buffers.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_generic_buffers.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_rpc_buffers.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_rule_groups.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_http_fields.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_shipped_rules.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_http_ranges.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_http_depth.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_file_xff.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_file_metadata.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_paired_http.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_file_buffers.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_file_selection.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_magic_file.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_protocol_events.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_event_rules.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_engine_events.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_enip_limits.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_http2_limits.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_ftp_replies.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_ftp_limits.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_ftp_upgrade.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_ftp_probes.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_paired_transactions.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_mpm_sharing.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_smtp_shutdown.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_smtp_windows.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_ftp_channels.py "$reference/src/suricata" target/debug/suricata
    SURICATA_BIN=target/debug/suricata python3 -B engine/check_workers.py
    python3 -B engine/check_flow_maintenance.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_scheduler.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_ftp_workers.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_host_policies.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_fragment_policy.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_overlays.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_fragment_counts.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_fragment_limits.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_yaml.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_dataset_limits.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_dataset_workers.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_user_dirs.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_capture_diagnostics.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_engine_logging.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_logging_environment.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_dns_logging.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_coredump.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_sandbox.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_log_rotation.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_detection_limits.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_mac_history.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_eve_addresses.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_inferred_protocol.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_packet_buffers.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_content.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_fast_pattern.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_variables.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_headers.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_directions.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_smtp_rules.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_smtp_mime.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_recipients.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_revisions.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_rule_protocols.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_transport_modes.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_protocol_notifications.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_dnp3_detection.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_ldap.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_parser_limits.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_parser_depth.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_mqtt_limits.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_tls_features.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_hashing.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_stats.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_memcap_socket.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_dataset_socket.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_tenant_socket.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_rule_reload.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_flow_socket.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_thread_placement.py "$reference/src/suricata" target/debug/suricata
    python3 -B engine/check_cli.py "$reference" "$out"
    python3 engine/check_inventory.py "$reference/src/suricata" target/debug/suricata "$out"
else
    stage_runner "$(mktemp -d "$PWD/target/sv-run.XXXXXXXX")"
    for group in $groups; do
        # SV uses the basename for output. Isolate v2 and v3 fixtures.
        if [ "$group" = dnsv2 ]; then
            (cases=$(cat engine/dnsv2-cases.txt) && verify --outdir "$PWD/target/verify-v2" "$@")
        else
            cases="$cases $(cat "engine/$group-cases.txt")"
        fi
    done
    verify --outdir "$PWD/target/verify" "$@"
    cases=$(cat engine/reject-cases.txt)
    verify --force --outdir "$PWD/target/verify-reject" "$@"
fi
