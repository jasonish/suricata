"""Inventory reference registrations and reconcile Cargo tests and module moves.

A shared name is evidence for review, never a claim of behavioral parity.
The C runner and both workspaces are queried in list mode only.
"""
import argparse
from collections import Counter
from pathlib import Path
import re
import subprocess
import tempfile


def rust_cases(text):
    tests = Counter()
    current = None
    for line in text.splitlines():
        if match := re.fullmatch(r" +Running .+[/\\]([\w_]+)-[0-9a-f]+(?:\.exe)?\)", line):
            name = match[1]
        elif match := re.fullmatch(r" +Doc-tests (\w+)", line):
            name = "doc-" + match[1]
        elif line.endswith(": test"):
            if current is None:
                raise ValueError(f"test outside a harness: {line}")
            ident = line.removesuffix(": test")
            if current.startswith("doc-"):
                ident = ident.removeprefix("engine/derive/../../rust/")
            tests[current, ident] += 1
            count += 1
            continue
        elif match := re.fullmatch(r"(\d+) tests?, (\d+) benchmarks?", line):
            if current is None or int(match[1]) != count or int(match[2]):
                raise ValueError(f"unexpected harness total: {line}")
            current = None
            continue
        else:
            continue
        if current is not None:
            raise ValueError(f"missing total for {current}")
        current, count = name, 0
    if current is not None or not tests:
        raise ValueError("incomplete test list")
    return tests


def c_cases(text):
    _, marker, names = text.partition("* Done running Unittesting subsystem selftests...\n")
    if not marker or not names.strip():
        raise ValueError("need a reference built with unit tests enabled")
    return Counter(name for name in names.splitlines() if name.strip())


# Each entry is a reviewed module move under rust/src. A shared suffix
# alone is insufficient since several parsers reuse generic test names.
MOVED = (
    ("http2::range::tests", "ranges::parser::tests", "http2/range", "http2/range_parse"),
    ("applayertemplate::template::test", "template::state::test", "applayertemplate/template", "applayertemplate/template_tests"),
    ("applayertemplate::parser::tests", "template::parser::tests", "applayertemplate/parser", "applayertemplate/parser"),
    ("imap::imap::tests", "imap::tests", "imap/imap", "imap/state"),
    ("detect::requires::test", "rules::requires::test", "detect/requires", "detect/requires/native"),
    ("ssh::parser::tests", "ssh_parser::tests", "ssh/parser", "ssh/parser"),
    ("ftp::test", "ftp::parser::test", "ftp/mod", "ftp/parser"),
    ("rdp::log::tests", "rdp::fields::tests", "rdp/log", "rdp/fields"),
    ("tftp::tftp::test", "tftp::test", "tftp/tftp", "tftp/parser"),
    ("detect::uint::tests", "uint::tests", "detect/uint", "detect/uint_native"),
    ("sctp::detect::test", "sctp::test", "sctp/detect", "sctp/chunks"),
    ("http2::parser::tests", "http2::wire::tests", "http2/parser", "http2/parser"),
    ("ike::detect::tests", "ike::sa::tests", "ike/detect", "ike/sa"),
    ("krb::detect::tests", "krb::ticket::tests", "krb/detect", "krb/ticket"),
    ("smb::detect::tests", "smb::version::tests", "smb/detect", "smb/version"),
    ("x509::time::test", "tls::timestamp::test", "x509/time", "x509/timestamp"),
    ("mime::mime::test", "mime::tokens::test", "mime/mime", "mime/tokens"),
)


def function_body(source, name):
    """Extract a single, normally indented Rust test, including its signature."""
    matches = list(re.finditer(r"^( *)(?:pub )?fn " + re.escape(name) + r"\(", source, re.M))
    if len(matches) != 1:
        return None
    start = matches[0]
    block = source[start.start():]
    end = re.search("^" + start[1] + r"}", block, re.M)
    return block[:end.end()] if end else None


def moved_tests(legacy, native, read_source, moves=MOVED):
    used = set()
    for original, current, source, target in moves:
        before = read_source(source, True)
        after = read_source(target, False)
        for (crate, old), count in sorted((legacy - native).items()):
            prefix, _, name = old.rpartition("::")
            if crate != "suricata" or prefix != original or count != 1:
                continue
            new = current + "::" + name
            key = crate, new
            if key in used or native[key] != 1 or legacy[key]:
                continue
            left = function_body(before, name)
            right = function_body(after, name)
            if not left or not right:
                continue
            if left == right:
                status = "unchanged"
            elif original == "tftp::tftp::test" and name in (
                    "test_parse_tftp_read_request_1", "test_parse_tftp_write_request_1"):
                # The wire parser returns Request. ID and C transaction
                # data live outside the parser now. Check every assertion.
                adapted = left.replace("let tx = TFTPTransaction {", "let tx = Request {")
                adapted = adapted.replace("            id: 0,\n", "").replace(
                    "            tx_data: AppLayerTxData::for_direction(Direction::ToServer),\n", "")
                if adapted != right:
                    continue
                status = "adapted"
            else:
                continue
            used.add(key)
            yield crate, old, new, status, source + ".rs", target + ".rs"


def doc_entries(cases):
    for (crate, name), count in cases.items():
        if not crate.startswith("doc-") or count != 1:
            continue
        item = re.fullmatch(r"(([\w/]+\.rs) - .+) \(line (\d+)\)", name)
        if item:
            yield crate, name, item[1], item[2], int(item[3])


def doc_example(source, first):
    lines = source.splitlines()
    if first < 1 or first > len(lines) or not lines[first - 1].strip().startswith("/// ```"):
        return None
    for i in range(first, len(lines)):
        if lines[i].strip() == "/// ```":
            return lines[first - 1:i + 1]
    return None


def shifted_doctests(legacy, native, read_path):
    """Accept a new line number only for the same unique, unchanged example."""
    original = list(doc_entries(legacy - native))
    current = list(doc_entries(native - legacy))
    for crate, name, key, path, line in original:
        if sum(r[0] == crate and r[2] == key for r in original) != 1:
            continue
        matches = [r for r in current if r[0] == crate and r[2] == key]
        if len(matches) != 1:
            continue
        old = doc_example(read_path("rust/" + path, True), line)
        if old and old == doc_example(read_path("rust/" + path, False), matches[0][4]):
            yield crate, name, matches[0][1], "unchanged", path, path


# Rustdoc registrations carry line numbers. Check each unique item and
# its code fence in the original and replacement harnesses independently.
DOCUMENTATION = (
    ("suricata_ffi", "ffi/src/applayer.rs - applayer::get_event_info", "rust,ignore",
     "suricata_derive", "derive/src/lib.rs - derive_native_app_layer_event", ""),
    ("suricata_ffi", "ffi/src/eve.rs - eve::register_callback", "no_run",
     "suricata_plugin", "engine/plugin/api.rs - api::enrich", ""),
    ("suricata_ffi", "ffi/src/packet.rs - packet::Packet<'a>::flow", "compile_fail",
     "suricata_plugin", "engine/plugin/api.rs - api::Observation::flow", "compile_fail,E0594"),
    ("suricata_derive", "derive/src/applayerevent.rs - applayerevent::parse_name", "ignore",
     "suricata_derive", "derive/src/applayerevent.rs - applayerevent::parse_name", ""),
)


def ported_doctests(legacy, native, read_path, ports=DOCUMENTATION):
    def resolve(cases, crate, item, fence, original):
        matches = [e for e in doc_entries(cases) if e[0] == "doc-" + crate and e[2] == item]
        if len(matches) != 1:
            raise ValueError(f"missing or ambiguous doctest {crate} {item}")
        harness, name, _, path, line = matches[0]
        source = path if path.startswith("engine/") else "rust/" + path
        block = doc_example(read_path(source, original), line)
        if not block or block[0].strip() != "/// ```" + fence or len(block) < 3:
            raise ValueError(f"unexpected doctest source {name}")
        return harness, name, source

    for old, src, before, new, dst, after in ports:
        crate, name, path = resolve(legacy - native, old, src, before, True)
        target, replacement, dest = resolve(native - legacy, new, dst, after, False)
        yield crate, name, target + "::" + replacement, "adapted", path, dest


# Direct ports with matching fixtures and assertions. Keep the original
# registration name and the native harness path separate from name matches.
PORT = "header::ranges::tests"
ADDRESS = "header::ranges::addresses"
FLOW = "rules::flow_options::tests"
VARS = "legacy::variables"
CONTENT = "rules::content::legacy"
MPM = "rules::prefilter::legacy"
C_PORTS = {
    "EBPFCheckFlowTableTest01": "suricata_packet::filter::legacy::counter_capacity",
    "EBPFCheckFlowTableTest02": "suricata_packet::filter::legacy::table_layout",
    "EBPFPossibleCPUsToCountTest01": "suricata_packet::filter::legacy::possible_cpu_bounds",
    "DetectEngineThreadCtxInitKeywordFailTest": "keywords::tests::worker_initialization_failure",
    "SMBParserTxCleanupTest": "smb::legacy::transaction_cleanup",
    "IkeParserTest": "ike::legacy::transaction_cleanup",
    "AppLayerParserStreamDepthResetOnError": "modbus::legacy::reset_on_gap",
    "AppLayerParserStreamDepthKeptOnNoError": "modbus::legacy::keep_parser_depth",
    "DetectEngineStatefulFlagTest01": "tls::legacy::stateful_keyword_revisits_live_transaction",
    "TLSPhaseStateTestClient": "tls::phases::client_states",
    "TLSPhaseStateTestServer": "tls::phases::server_states",
    "TLSPhaseStateTestOldNamesGone": "tls::phases::old_names_gone",
    "TLSPhaseStateTestCompletion": "tls::phases::monotonic_completion",
    "TLSPhaseSuppressionTest": "tls::phases::failed_hello_and_incomplete_chain",
    "TLSPhaseWrongDirectionKeyxTest": "tls::phases::key_exchange_direction",
    "TLSPhaseCertChainSkipTest": "tls::phases::certificate_chain_skip",
    "InspectionBufferSetupOverflowUtest": "rules::sequence::tests::repeated_absent_buffers",
    "SCSigOrderingTest01": "legacy::ordering::test01",
    "TestDetectAlertPacketApplySignatureActions01": "legacy::actions::apply_reject",
    "TestDetectAlertPacketApplySignatureActions02": "legacy::actions::apply_drop",
    "SigGroupHeadTest01": "rules::groups::tests::registration_lifetime",
    "SigGroupHeadTest02": "rules::groups::tests::signature_membership",
    "SigGroupHeadTest03": "rules::groups::tests::clear_signature_group",
    "SigGroupHeadTest04": "rules::groups::tests::copy_signature_group",
    "SigGroupHeadTest05": "rules::groups::tests::ranked_match_array",
    "SigGroupHeadTest06": "rules::groups::tests::icmp_redirect_group",
    "AlertFastLogTest01": "rules::catalog::legacy::fast_log_classification",
    "AlertFastLogTest02": "rules::catalog::legacy::fast_log_output",
    "DetectEngineTest01": "rules::settings::legacy::unlimited",
    "DetectEngineTest02": "rules::settings::legacy::null_default",
    "DetectEngineTest03": "rules::settings::legacy::absent_default",
    "DetectEngineTest04": "rules::settings::legacy::explicit_recursion",
    "DetectEngineTest08": "rules::settings::legacy::custom_groups",
    "DetectEngineTest09": "rules::settings::legacy::invalid_groups",
    "DetectSslVersionTestParse01": "tls::versions::case_insensitive",
    "DetectSslVersionTestParse02": "tls::versions::invalid_lists",
    "DetectSslVersionTestParse03": "tls::versions::list_and_negated",
    "AppLayerHtpFileParseContentRangeTest01": "ranges::legacy::concrete_range",
    "AppLayerHtpFileParseContentRangeTest02": "ranges::legacy::missing_size",
    "AppLayerHtpFileParseContentRangeTest03": "ranges::legacy::missing_end",
    "AppLayerHtpFileParseContentRangeTest04": "ranges::legacy::unknown_total",
    "UtilPluginKeywordNegationTest": "rules::plugin::tests::negation",
    "UtilPluginKeywordLookupTest": "rules::plugin::tests::setup_after_sticky_buffer",
    "UtilPluginKeywordLookupDynamicListTest": "rules::plugin::tests::lookup_outside_packet_list",
    "DetectTemplateParseTest01": "rules::plugin::tests::template_argument",
    "DetectTemplateSignatureTest01": "rules::plugin::tests::template_rule",
    "FlowStorageTest01": "suricata_plugin::storage::tests::flow_many",
    "FlowStorageTest02": "suricata_plugin::storage::tests::flow_one",
    "FlowStorageTest03": "suricata_plugin::storage::tests::flow_mixed",
    "HostStorageTest01": "suricata_plugin::storage::tests::host_many",
    "HostStorageTest02": "suricata_plugin::storage::tests::host_one",
    "HostStorageTest03": "suricata_plugin::storage::tests::host_mixed",
    "IPPairStorageTest01": "suricata_plugin::storage::tests::pair_many",
    "IPPairStorageTest02": "suricata_plugin::storage::tests::pair_one",
    "IPPairStorageTest03": "suricata_plugin::storage::tests::pair_mixed",
    "ThreadStorageTest01": "suricata_plugin::storage::tests::worker_many",
    "ThreadStorageTest02": "suricata_plugin::storage::tests::worker_one",
    "ThreadStorageTest03": "suricata_plugin::storage::tests::worker_mixed",
    "FilePruneInspectWindowOverflowTest": "mail_part::window::large_file_inspection_window",
    "StreamTcpUtilTest01": "stream::utility::reassembly_context_lifecycle",
    "StreamTcpUtilStreamTest01": "stream::utility::ordered_segments",
    "StreamTcpUtilStreamTest02": "stream::utility::reordered_segments",
    "FlowTest01 -- Protocol Specific Timeouts": "flow::legacy::protocol_timeouts",
    "FlowTest02 -- Setting Protocol Specific Free Function": "flow::legacy::protocol_cleanup",
    "FlowTest07 -- Test flow Allocations when it reach memcap": "flow::legacy::pressure_after_2000s",
    "FlowTest08 -- Test flow Allocations when it reach memcap": "flow::legacy::pressure_after_20s",
    "FlowTest09 -- Test flow Allocations when it reach memcap": "flow::legacy::pressure_after_5s",
    "UTHBuildPacketRealTest01": "flow::legacy::explicit_tcp_packet",
    "UTHBuildPacketRealTest02": "flow::legacy::explicit_udp_packet",
    "UTHBuildPacketTest01": "flow::legacy::default_tcp_packet",
    "UTHBuildPacketTest02": "flow::legacy::default_udp_packet",
    "UTHBuildPacketSrcDstTest01": "flow::legacy::addresses_tcp_packet",
    "UTHBuildPacketSrcDstTest02": "flow::legacy::addresses_udp_packet",
    "UTHBuildPacketSrcDstPortsTest01": "flow::legacy::ports_tcp_packet",
    "UTHBuildPacketSrcDstPortsTest02": "flow::legacy::ports_udp_packet",
    "UTHBuildPacketOfFlowsTest01": "flow::legacy::hundred_flow_allocations",
    "CreateFormattedTimeStringTest01": "control::log::tests::local_time_pattern",
    "LogFileRotateTest01": "control::rotation::tests::calendar_boundaries_across_dst",
    "TmqhOutputFlowSetupCtxTest01": "workers::queues::existing_queues",
    "TmqhOutputFlowSetupCtxTest02": "workers::queues::single_queue",
    "TmqhOutputFlowSetupCtxTest03": "workers::queues::new_queues",
    "SCAtomicTest01": "workers::queues::publish_pointer",
    "CIDRFromMaskTest01": "header::ranges::groups::prefix_24",
    "CIDRFromMaskTest02": "header::ranges::groups::prefix_noncontiguous",
    "CIDRFromMaskTest03": "header::ranges::groups::prefix_0",
    "CIDRFromMaskTest04": "header::ranges::groups::prefix_32",
    "SCRuleVarsPositiveTest01": "header::ranges::groups::configured_groups",
    "SCRuleVarsNegativeTest02": "header::ranges::groups::unknown_groups",
    "SCRuleVarsPositiveTest03": "header::ranges::groups::nested_group_rules",
    "SCRuleVarsNegativeTest04": "header::ranges::groups::invalid_group_rules",
    "SCRuleVarsMTest01": "header::ranges::groups::tenant_variable_scope",
    "PoolTestInit01": "pool::legacy::initialize",
    "PoolTestInit02": "pool::legacy::allocation_and_cleanup",
    "PoolTestInit03": "pool::legacy::take_from_reserve",
    "PoolTestInit04": "pool::legacy::default_initializer",
    "PoolTestInit05": "pool::legacy::put_back",
    "PoolTestInit06": "pool::legacy::one_at_a_time",
    "PoolTestInit07": "pool::legacy::unbounded_allocation",
    "PoolThreadTestInit01": "pool::legacy::four_workers",
    "PoolThreadTestInit02": "pool::legacy::four_workers_with_cleanup",
    "PoolThreadTestGet01": "pool::legacy::get_by_worker",
    "PoolThreadTestGet02": "pool::legacy::get_with_cleanup",
    "PoolThreadTestReturn01": "pool::legacy::cross_thread_return",
    "PoolThreadTestGrow01": "pool::legacy::expand",
    "PoolThreadTestGrow02": "pool::legacy::expand_with_cleanup",
    "PoolThreadTestGrow03": "pool::legacy::expanded_worker",
    "ThreadMacrosTest01Mutex": "pool::legacy::mutex_busy",
    "ThreadMacrosTest02Spinlocks": "pool::legacy::nonblocking_exclusion",
    "ThreadMacrosTest03RWLocks": "pool::legacy::writer_exclusion",
    "ThreadMacrosTest04RWLocks": "pool::legacy::reader_exclusion",
    "MacSetTest01": "flow::macs::legacy::membership",
    "MacSetTest02": "flow::macs::legacy::duplicates",
    "MacSetTest03": "flow::macs::legacy::ten_per_endpoint",
    "MacSetTest04": "flow::macs::legacy::base_limit",
    "MacSetTest05": "flow::macs::legacy::extension_limit",
    "MacSetTest06": "flow::macs::legacy::first_pair",
    "CoredumpConfigTest01": "coredump::tests::core_limit_1",
    "CoredumpConfigTest02": "coredump::tests::core_limit_2",
    "CoredumpConfigTest03": "coredump::tests::core_limit_3",
    "CoredumpConfigTest04": "coredump::tests::core_limit_4",
    "CoredumpConfigTest05": "coredump::tests::core_limit_5",
    "MagicInitTest01": "suricata_magic::legacy::open_default",
    "MagicDetectTest01": "suricata_magic::legacy::direct_pdf",
    "MagicDetectTest03": "suricata_magic::legacy::direct_odt",
    "MagicDetectTest04": "suricata_magic::legacy::direct_open_office",
    "MagicDetectTest05": "suricata_magic::legacy::worker_pdf",
    "MagicDetectTest07": "suricata_magic::legacy::worker_odt",
    "MagicDetectTest08": "suricata_magic::legacy::worker_open_office",
    "MagicDetectTest10ValgrindError": "suricata_magic::legacy::worker_jpeg",
    "SigSetMultiAppProto": "rules::inference::tests::intersect_protocols",
    "DetectCsumValidArgsTestParse01": "rules::headers::checksum_values",
    "DetectCsumInvalidArgsTestParse02": "rules::headers::checksum_invalid_arguments",
    "DetectCsumValidArgsTestParse03": "rules::headers::checksum_polarity",
    "DetectCsumICMPV6Test01": "rules::headers::checksum_icmpv6",
    "FragBitsTestParse03": "rules::headers::fragment_bits_3",
    "FragBitsTestParse04": "rules::headers::fragment_bits_4",
    "DetectL3protoTestSig1": "rules::headers::l3_protocol_1",
    "DetectL3protoTestSig2": "rules::headers::l3_protocol_2",
    "DetectL3protoTestSig3": "rules::headers::l3_protocol_3",
    "DetectSeqSigTest01": "rules::headers::sequence_invalid",
    "DetectSeqSigTest02": "rules::headers::sequence_matches",
    "DetectAckSigTest01": "rules::headers::acknowledgement",
    "DetectSameipSigTest01": "rules::headers::same_ip",
    "MD5MatchTest01": "rules::headers::md5_lookup",
    "SHA1MatchTest01": "rules::headers::sha1_lookup",
    "SHA256MatchTest01": "rules::headers::sha256_lookup",
    "DetectEtherhdrParseTest01": "rules::headers::parse_etherhdr",
    "DetectIcmpv4HdrParseTest01": "rules::headers::parse_icmpv4hdr",
    "DetectICMPv6mtuParseTest01": "rules::headers::parse_icmpv6mtu",
    "DetectICMPv6hdrParseTest01": "rules::headers::parse_icmpv6hdr",
    "DetectIGMPHdrParseTest01": "rules::headers::parse_igmphdr",
    "DetectIPAddrParseTest01": "rules::headers::parse_ipaddr",
    "DetectIpv4hdrParseTest01": "rules::headers::parse_ipv4hdr",
    "DetectIpv6hdrParseTest01": "rules::headers::parse_ipv6hdr",
    "DetectTcphdrParseTest01": "rules::headers::parse_tcphdr",
    "DetectUdphdrParseTest01": "rules::headers::parse_udphdr",
    "DetectAsn1TestReal01": "rules::headers::asn1_real_1",
    "DetectAsn1TestReal02": "rules::headers::asn1_real_2",
    "DetectAsn1TestReal03": "rules::headers::asn1_real_3",
    "DetectAsn1TestReal04": "rules::headers::asn1_real_4",
    "SCLogTestInit01": "logging::legacy::defaults_and_environment",
    "SCLogTestInit02": "logging::legacy::independent_output_settings",
    "SCLogTestInit03": "logging::legacy::exclude_log_sources",
    "SCLogTestInit04": "logging::legacy::include_log_sources",
    "SCLogTestInit05": "logging::legacy::large_message",
    "OutputJsonStatsTest01": "stats::records::thread_name_with_dot",
    "OutputJsonStatsTest02": "stats::records::dotted_names_and_sparse_threads",
    "StatsTestCounterReg03": "counters::tests::first_id",
    "StatsTestCounterReg04": "counters::tests::duplicates_keep_id",
    "StatsTestGetCntArray06": "counters::tests::initialized_table",
    "StatsTestCntArraySize07": "counters::tests::reserved_zero_slot",
    "StatsTestUpdateCounter08": "counters::tests::increment_and_add",
    "StatsTestUpdateCounter09": "counters::tests::independent_slots",
    "StatsTestUpdateGlobalCounter10": "counters::tests::publish_worker_values",
    "StatsTestCounterValues11": "counters::tests::counter_width",
    "StatsTestCounterReg02": "doc-suricata::engine/counters.rs - counters::Counters::register",
    "StatsTestGetCntArray05": "doc-suricata::engine/counters.rs - counters::Counters::snapshot",
    "DetectIcmpSeqParseTest01": "rules::selectors::icmp_seq_01",
    "DetectIcmpSeqParseTest02": "rules::selectors::icmp_seq_02",
    "DetectIcmpSeqParseTest03": "rules::selectors::icmp_seq_03",
    "DetectWithinTestPacket01": "rules::selectors::within_01",
    "DetectWithinTestPacket02": "rules::selectors::within_02",
    "DetectWithinTestVarSetup": "rules::selectors::within_extracted",
    "DetectDistanceTest01 -- distance / within mix": "rules::selectors::distance_within",
    "DetectDistanceTestPacket01": "rules::selectors::jump_distance",
    "DetectFtpdataParseTest01": "rules::selectors::ftp_commands",
    "DetectFtpdataSignatureTest01": "rules::selectors::infer_ftp_data",
    "DetectFrameTestBadRules": "rules::selectors::frame_conflicts",
    "DetectAbsentTestParse01": "rules::selectors::absent_conflicts",
    "DetectJa4TestParse01": "rules::selectors::ja4_protocols",
    "DetectPktDataTest02": "rules::selectors::unused_transform",
    "SCRConfTest01": "rules::catalog::legacy::reference_file_1",
    "SCRConfTest02": "rules::catalog::legacy::reference_file_2",
    "SCRConfTest03": "rules::catalog::legacy::reference_file_3",
    "SCRConfTest04": "rules::catalog::legacy::reference_file_4",
    "SCRConfTest05": "rules::catalog::legacy::reference_file_5",
    "SCRConfTest06": "rules::catalog::legacy::reference_file_6",
    "SCClassConfTest01": "rules::catalog::legacy::class_file_1",
    "SCClassConfTest02": "rules::catalog::legacy::class_file_2",
    "SCClassConfTest03": "rules::catalog::legacy::class_file_3",
    "SCClassConfTest04": "rules::catalog::legacy::class_file_4",
    "SCClassConfTest05": "rules::catalog::legacy::class_file_5",
    "DetectReferenceParseTest01": "rules::catalog::legacy::resolve_reference_1",
    "DetectReferenceParseTest02": "rules::catalog::legacy::resolve_reference_2",
    "DetectReferenceParseTest03": "rules::catalog::legacy::resolve_reference_3",
    "DetectClasstypeTest01": "rules::catalog::legacy::class_priority_1",
    "DetectClasstypeTest02": "rules::catalog::legacy::class_priority_2",
    "DetectClasstypeTest03": "rules::catalog::legacy::class_priority_3",
    "DetectMetadataParseTest01": "rules::catalog::legacy::metadata_1",
    "DetectMetadataParseTest02": "rules::catalog::legacy::metadata_2",
    "DetectTargetSignatureTest01": "rules::catalog::legacy::target_destination",
    "DetectConfigTest01": "rules::catalog::legacy::disable_transaction_log",
    "LuaMatchTest01": "lua::tests::legacy::flow_counter_01",
    "LuaMatchTest01a": "lua::tests::legacy::flow_counter_01a",
    "LuaMatchTest02": "lua::tests::legacy::flow_counter_02",
    "LuaMatchTest02a": "lua::tests::legacy::flow_counter_02a",
    "LuaMatchTest03": "lua::tests::legacy::flow_counter_03",
    "LuaMatchTest03a": "lua::tests::legacy::flow_counter_03a",
    "LuaMatchTest04": "lua::tests::legacy::flow_counter_04",
    "LuaMatchTest04a": "lua::tests::legacy::flow_counter_04a",
    "LuaMatchTest05": "lua::tests::legacy::flow_counter_05",
    "LuaMatchTest05a": "lua::tests::legacy::flow_counter_05a",
    "LuaMatchTest06": "lua::tests::legacy::flow_counter_06",
    "LuaMatchTest06a": "lua::tests::legacy::flow_counter_06a",
    "SCLuaTestUserDataLiveTest": "lua::tests::legacy::live_handle",
    "SCLuaTestUserDataStaleTest": "lua::tests::legacy::stale_handle",
    "SCLuaTxRefResolveTest": "lua::tests::legacy::transaction_scope",
    "HashTableTestInit02": "doc-suricata::engine/rules/dataset.rs - rules::dataset::Values",
    "HashTableTestAdd02": "doc-suricata::engine/rules/dataset.rs - rules::dataset::Values::put",
    "HashListTableTestInit02": "doc-suricata::engine/variables.rs - variables::Variables",
    "HashListTableTestAdd02": "doc-suricata::engine/variables.rs - variables::FlowStrings",
    "HashTableTestInit01": "rules::dataset::tables::allocate_rows",
    "HashTableTestInit03": "rules::dataset::tables::row_hash",
    "HashTableTestInit04": "rules::dataset::tables::reject_empty_table",
    "HashTableTestInit05": "rules::dataset::tables::default_byte_comparison",
    "HashTableTestInit06": "rules::dataset::tables::fixed_width_comparison",
    "HashTableTestAdd01": "rules::dataset::tables::empty_slice",
    "HashTableTestFull01": "rules::dataset::tables::add_lookup_remove",
    "HashTableTestFull02": "rules::dataset::tables::absent_keeps_other_key",
    "HashTableTestCollisionBug": "rules::dataset::tables::remove_twice_from_same_row",
    "HashListTableTestInit01": "rules::dataset::tables::allocate_ordered",
    "HashListTableTestInit03": "rules::dataset::tables::borrowed_ordered_hash",
    "HashListTableTestInit04": "rules::dataset::tables::empty_row_configuration",
    "HashListTableTestAdd01": "rules::dataset::tables::ordered_empty_key",
    "HashListTableTestAdd03": "rules::dataset::tables::first_and_last",
    "HashListTableTestAdd04": "rules::dataset::tables::ordered_key_identity",
    "HashListTableTestFull01": "rules::dataset::tables::ordered_add_lookup_remove",
    "HashListTableTestFull02": "rules::dataset::tables::ordered_remove_absent",
    "UtilSpmBasicSearchTest01": "rules::spm::legacy::basic_search_test01",
    "UtilSpmBasicSearchNocaseTest01": "rules::spm::legacy::basic_search_nocase_test01",
    "UtilSpmBs2bmSearchTest01": "rules::spm::legacy::bs2bm_search_test01",
    "UtilSpmBs2bmSearchNocaseTest01": "rules::spm::legacy::bs2bm_search_nocase_test01",
    "UtilSpmBoyerMooreSearchTest01": "rules::spm::legacy::boyer_moore_search_test01",
    "UtilSpmBoyerMooreSearchNocaseTest01": "rules::spm::legacy::boyer_moore_search_nocase_test01",
    "UtilSpmBoyerMooreSearchNocaseTestIssue130": "rules::spm::legacy::boyer_moore_search_nocase_test_issue130",
    "UtilSpmBs2bmSearchTest02": "rules::spm::legacy::bs2bm_search_test02",
    "UtilSpmBs2bmSearchNocaseTest02": "rules::spm::legacy::bs2bm_search_nocase_test02",
    "UtilSpmBasicSearchTest02": "rules::spm::legacy::basic_search_test02",
    "UtilSpmBasicSearchNocaseTest02": "rules::spm::legacy::basic_search_nocase_test02",
    "UtilSpmBoyerMooreSearchTest02": "rules::spm::legacy::boyer_moore_search_test02",
    "UtilSpmBoyerMooreSearchNocaseTest02": "rules::spm::legacy::boyer_moore_search_nocase_test02",
    "UtilSpmSearchOffsetsTest01": "rules::spm::legacy::search_offsets_test01",
    "UtilSpmSearchOffsetsNocaseTest01": "rules::spm::legacy::search_offsets_nocase_test01",
    "SpmSearchTest01": "rules::spm::legacy::spm_search_test01",
    "SpmSearchTest02": "rules::spm::legacy::spm_search_test02",
    "DetectDatasetTestSetNoMemcap": "rules::dataset::legacy::set_no_memcap",
    "DetectDatasetTestSaveNoMemcap": "rules::dataset::legacy::save_no_memcap",
    "DetectDatasetTestDatarepNoMemcap": "rules::dataset::legacy::datarep_no_memcap",
    "DetectDatasetTestRuleSetsMemcap": "rules::dataset::legacy::rule_sets_memcap",
    "DetectDatasetTestDefaultsMemcap": "rules::dataset::legacy::defaults_memcap",
    "DetectDatasetTestYamlNoMemcap": "rules::dataset::legacy::yaml_no_memcap",
    "DetectDatasetTestTypesNoMemcap": "rules::dataset::legacy::types_no_memcap",
    "DetectDatasetTestRuleMemcapZero": "rules::dataset::legacy::rule_memcap_zero",
    "DetectDatasetTestRuleMemcapInvalid": "rules::dataset::legacy::rule_memcap_invalid",
    "DetectDatasetTestDefaultsMemcapInvalid": "rules::dataset::legacy::defaults_memcap_invalid",
    "DetectDatasetTestLoadNoMemcap": "rules::dataset::legacy::load_no_memcap",
    "DetectDatasetTestStateNoMemcap": "rules::dataset::legacy::state_no_memcap",
    "DetectDatasetTestLoadRuleSetsMemcap": "rules::dataset::legacy::load_rule_sets_memcap",
    "DetectDatasetTestJsonLoadNoMemcap": "rules::dataset::legacy::json_load_no_memcap",
    "DetectDatasetTestJsonLoadSharedWithSet": "rules::dataset::legacy::json_load_shared_with_set",
    "DetectDatasetTestJsonNoLoadSharedWithSet": "rules::dataset::legacy::json_no_load_shared_with_set",
    "DetectDatasetTestSetRecycles": "rules::dataset::legacy::set_recycles",
    "DetectDatasetTestJsonTypesNoLoad": "rules::dataset::legacy::json_types_no_load",
    "DetectDatasetTestLoadLargeFile": "rules::dataset::legacy::load_large_file",
    "DetectDatasetTestStateReloadKeepsMemcap": "rules::dataset::legacy::state_reload_keeps_memcap",
    "ThashMemcapTest01": "rules::dataset::legacy::thash_memcap_01",
    "ThashMemcapTest02": "rules::dataset::legacy::thash_memcap_02",
    "ThashMemcapTest03": "rules::dataset::legacy::thash_memcap_03",
    "ThashMemcapTest04": "rules::dataset::legacy::thash_memcap_04",
    "ConfTestGetNonExistant": "config::legacy::missing_scalar",
    "ConfSetTest": "config::legacy::separate_child_settings",
    "ConfTestSetAndGet": "config::legacy::scalar_round_trip",
    "ConfTestOverrideValue1": "config::legacy::ordinary_value_is_replaceable",
    "ConfTestOverrideValue2": "config::legacy::final_value_resists_replacement",
    "ConfTestGetInt": "config::legacy::signed_integer_bases",
    "ConfTestGetBool": "config::legacy::boolean_values",
    "ConfNodeLookupChildTest": "config::legacy::named_children",
    "ConfNodeLookupChildValueTest": "config::legacy::lookup_child_value",
    "ConfNodeRemoveTest": "config::legacy::remove_nested_parameter",
    "ConfGetChildValueWithDefaultTest": "config::legacy::device_cluster_type_fallback",
    "ConfGetChildValueIntWithDefaultTest": "config::legacy::device_threads_fallback",
    "ConfGetChildValueBoolWithDefaultTest": "config::legacy::device_use_mmap_fallback",
    "ConfGetNodeOrCreateTest": "config::legacy::repeated_paths_keep_siblings",
    "ConfNodePruneTest": "config::legacy::pruning_preserves_final_subtree",
    "ConfNodeIsSequenceTest": "config::legacy::sequence_and_mapping_have_distinct_types",
    "ConfSetFromStringTest": "config::legacy::assignment_whitespace",
    "ConfNodeHasChildrenTest": "config::legacy::leaves_and_branches",
    "ConfYamlSequenceTest": "config::legacy::rule_file_sequence",
    "ConfYamlLoggingOutputTest": "config::legacy::logging_output",
    "ConfYamlNonYamlFileTest": "config::legacy::reject_non_yaml_file",
    "ConfYamlBadYamlVersionTest": "config::legacy::reject_bad_yaml_version",
    "ConfYamlSecondLevelSequenceTest": "config::legacy::nested_profiles",
    "ConfYamlFileIncludeTest": "config::legacy::root_and_nested_include",
    "ConfYamlOverrideTest": "config::legacy::whole_subtrees_and_dotted_override",
    "ConfYamlOverrideFinalTest": "config::legacy::log_dir_is_final",
    "ConfYamlNull": "config::legacy::quoted_and_unquoted_null",
    "DefragInOrderSimpleTest": "fragment::reassembly::in_order_simple",
    "DefragReverseSimpleTest": "fragment::reassembly::reverse_simple",
    "DefragSturgesNovakBsdTest": "fragment::reassembly::sturges_novak_bsd",
    "DefragSturgesNovakLinuxIpv4Test": "fragment::reassembly::sturges_novak_linux_v4",
    "DefragSturgesNovakWindowsIpv4Test": "fragment::reassembly::sturges_novak_windows_v4",
    "DefragSturgesNovakSolarisTest": "fragment::reassembly::sturges_novak_solaris",
    "DefragSturgesNovakFirstTest": "fragment::reassembly::sturges_novak_first",
    "DefragSturgesNovakLastTest": "fragment::reassembly::sturges_novak_last",
    "DefragNoDataIpv4Test": "fragment::reassembly::no_data_v4",
    "DefragTooLargeIpv4Test": "fragment::reassembly::too_large_v4",
    "DefragInOrderSimpleIpv6Test": "fragment::reassembly::in_order_simple_v6",
    "DefragReverseSimpleIpv6Test": "fragment::reassembly::reverse_simple_v6",
    "DefragSturgesNovakBsdIpv6Test": "fragment::reassembly::sturges_novak_bsd_v6",
    "DefragSturgesNovakLinuxIpv6Test": "fragment::reassembly::sturges_novak_linux_v6",
    "DefragSturgesNovakWindowsIpv6Test": "fragment::reassembly::sturges_novak_windows_v6",
    "DefragSturgesNovakSolarisIpv6Test": "fragment::reassembly::sturges_novak_solaris_v6",
    "DefragSturgesNovakFirstIpv6Test": "fragment::reassembly::sturges_novak_first_v6",
    "DefragSturgesNovakLastIpv6Test": "fragment::reassembly::sturges_novak_last_v6",
    "DefragMfIpv4Test": "fragment::reassembly::mf_v4",
    "DefragMfIpv6Test": "fragment::reassembly::mf_v6",
    "DefragTestJeremyLinux": "fragment::reassembly::jeremy_linux",
    "DefragBsdFragmentAfterNoMfIpv4Test": "fragment::reassembly::bsd_fragment_after_no_mf_v4",
    "DefragBsdFragmentAfterNoMfIpv6Test": "fragment::reassembly::bsd_fragment_after_no_mf_v6",
    "DefragBsdSubsequentOverlapsStartOfOriginalIpv4Test": "fragment::reassembly::bsd_subsequent_overlaps_start_of_original_v4",
    "DefragBsdSubsequentOverlapsStartOfOriginalIpv6Test": "fragment::reassembly::bsd_subsequent_overlaps_start_of_original_v6",
    "DefragBsdSubsequentOverlapsStartOfOriginalIpv4Test_2": "fragment::reassembly::bsd_subsequent_overlaps_start_of_original_v4_2",
    "DefragBsdSubsequentOverlapsStartOfOriginalIpv6Test_2": "fragment::reassembly::bsd_subsequent_overlaps_start_of_original_v6_2",
    "DefragBsdMissingFragmentIpv4Test": "fragment::reassembly::bsd_missing_fragment_v4",
    "DefragBsdMissingFragmentIpv6Test": "fragment::reassembly::bsd_missing_fragment_v6",
    "DefragBsdOverlapAfterCoveredStartsInsidePrevIpv4Test": "fragment::reassembly::bsd_overlap_after_covered_starts_inside_prev_v4",
    "DefragBsdOverlapAfterCoveredStartsInsidePrevIpv6Test": "fragment::reassembly::bsd_overlap_after_covered_starts_inside_prev_v6",
    "DefragBsdOverlapAfterCoveredStartsBeforeIpv4Test": "fragment::reassembly::bsd_overlap_after_covered_starts_before_v4",
    "DefragBsdOverlapAfterCoveredStartsBeforeIpv6Test": "fragment::reassembly::bsd_overlap_after_covered_starts_before_v6",
    "DefragBsdFollowingStartsBeforeNewIpv4Test": "fragment::reassembly::bsd_following_starts_before_new_v4",
    "DefragBsdFollowingStartsBeforeNewIpv6Test": "fragment::reassembly::bsd_following_starts_before_new_v6",
    "DefragBsdNextLtrimNotLoweredIpv4Test": "fragment::reassembly::bsd_next_ltrim_not_lowered_v4",
    "DefragBsdNextLtrimNotLoweredIpv6Test": "fragment::reassembly::bsd_next_ltrim_not_lowered_v6",
    "DefragBsdTrimAllOverlappedStartsInsidePrevIpv4Test": "fragment::reassembly::bsd_trim_all_overlapped_starts_inside_prev_v4",
    "DefragBsdTrimAllOverlappedStartsInsidePrevIpv6Test": "fragment::reassembly::bsd_trim_all_overlapped_starts_inside_prev_v6",
    "DefragBsdTrimAllOverlappedStartsBeforeIpv4Test": "fragment::reassembly::bsd_trim_all_overlapped_starts_before_v4",
    "DefragBsdTrimAllOverlappedStartsBeforeIpv6Test": "fragment::reassembly::bsd_trim_all_overlapped_starts_before_v6",
    "DefragOutOfOrderFirstFragmentTest": "fragment::reassembly::out_of_order_first_fragment",
    "DefragSameOffsetPrecedingOverlapTest": "fragment::reassembly::same_offset_preceding_overlap",
    "DefragVlanTest": "fragment::reassembly::vlan",
    "DefragVlanQinQTest": "fragment::reassembly::q_in_q",
    "DefragVlanQinQinQTest": "fragment::reassembly::q_in_q_in_q",
    "DefragTrackerReuseTest": "fragment::reassembly::tracker_reuse",
    "DefragTimeoutTest": "fragment::reassembly::expire_trackers",
    "DefragTestBadProto": "fragment::reassembly::separate_protocols",
    "SCHInfoTestInvalidOSFlavour01": "stream::hosts::networks::os_names",
    "SCHInfoTestInvalidIPV4Address02": "stream::hosts::networks::invalid_ipv4",
    "SCHInfoTestInvalidIPV6Address03": "stream::hosts::networks::invalid_ipv6",
    "SCHInfoTestValidIPV4Address04": "stream::hosts::networks::ipv4_prefixes",
    "SCHInfoTestValidIPV4Address05": "stream::hosts::networks::ipv4_nested",
    "SCHInfoTestValidIPV6Address06": "stream::hosts::networks::ipv6_prefixes",
    "SCHInfoTestValidIPV6Address07": "stream::hosts::networks::ipv6_nested",
    "SCHInfoTestValidIPV6Address08": "stream::hosts::networks::ipv6_default",
    "SCHInfoTestValidIPV4Address09": "stream::hosts::networks::host_before_network",
    "SCHInfoTestLoadFromConfig01": "stream::hosts::networks::config_networks",
    "SCHInfoTestLoadFromConfig02": "stream::hosts::networks::normalize_policy_names",
    "SCHInfoTestLoadFromConfig03": "stream::hosts::networks::hyphenated_names",
    "SCHInfoTestLoadFromConfig04": "stream::hosts::networks::underscored_names",
    "SCHInfoTestLoadFromConfig05": "stream::hosts::networks::mixed_names",
    "DeStateTest01": "http::legacy::state::empty_detection_state",
    "DeStateTest02": "http::legacy::state::signature_storage_and_retirement",
    "DeStateTest03": "http::legacy::state::independent_signature_flags",
    "DeStateSigTest01": "http::legacy::state::signature_01",
    "DeStateSigTest02": "http::legacy::state::signature_02",
    "DeStateSigTest03": "http::legacy::state::signature_03",
    "DeStateSigTest04": "http::legacy::state::signature_04",
    "DeStateSigTest05": "http::legacy::state::signature_05",
    "DeStateSigTest06": "http::legacy::state::signature_06",
    "DeStateSigTest07": "http::legacy::state::signature_07",
    "DeStateSigTest08": "http::legacy::state::signature_08",
    "DeStateSigTest09": "http::legacy::state::signature_09",
    "DeStateSigTest10": "http::legacy::state::signature_10",
    "FTPParserTest01": "ftp::legacy::active_request",
    "FTPParserTest11": "ftp::legacy::active_retr",
    "FTPParserTest12": "ftp::legacy::active_stor",
    "FTPParserTest13": "ftp::legacy::padded_request_accounting",
    "FTPParserTest14": "ftp::legacy::padded_active_request",
    "FTPParserTest15": "ftp::legacy::preliminary_limit_retains_completion",
    "FTPParserTest16": "ftp::legacy::multiline_features_are_not_preliminary",
    "FTPParserTest17": "ftp::legacy::excess_truncated_responses_charge_nothing",
    "FTPParserTest18": "ftp::legacy::shrinking_retained_transaction_storage",
    "DetectBase64TestDecodeParse": "rules::encoded::legacy::option_order_and_spelling",
    "DetectBase64DecodeTestSetup": "rules::encoded::legacy::decode_and_raw_content",
    "DetectBase64DecodeTestDecode": "rules::encoded::legacy::whole_payload",
    "DetectBase64DecodeTestDecodeWithOffset": "rules::encoded::legacy::fixed_offset",
    "DetectBase64DecodeTestDecodeLargeOffset": "rules::encoded::legacy::past_end",
    "DetectBase64DecodeTestDecodeRelative": "rules::encoded::legacy::after_raw_content",
    "DetectBase64DataSetupTest01": "rules::encoded::legacy::smtp_decoded_content",
    "DetectBase64DataSetupTest04": "rules::encoded::legacy::tag_after_decoded_file_content",
    "TmThreadsTestWaitForUnpause01": "workers::tests::shutdown_before_first_packet_still_reports",
    "TmThreadsTestWaitForUnpause02": "workers::tests::paused_worker_resumes_on_first_job",
    "TmThreadsTestMinimalTimestamp01": "workers::timeline::tests::oldest_packet_time",
    "TmThreadsTestMinimalTimestamp02": "workers::timeline::tests::packet_lag_is_not_inactivity",
    "TmThreadsTestMinimalTimestamp03": "workers::timeline::tests::unused_at_boundary",
    "TmThreadsTestMinimalTimestamp04": "workers::timeline::tests::unused_behind",
    "TmThreadsTestMinimalTimestamp05": "workers::timeline::tests::reused_slot_has_no_time",
    "TmThreadsTestMinimalTimestamp06": "workers::timeline::tests::all_asleep_excludes_never_used_queues",
    "TmThreadsTestMinimalTimestamp07": "workers::timeline::tests::drain_preserves_last_packet_time",
    "TmThreadsTestMinimalTimestamp08": "workers::timeline::tests::new_replay_reanchors_all_worker_clocks",
    "UpdatePcapStatsValue64NoChange01": "stats::legacy::unchanged_low_word",
    "UpdatePcapStatsValue64NoChange02": "stats::legacy::unchanged_after_rollover",
    "UpdatePcapStatsValue64NoOverflow01": "stats::legacy::increasing_low_word",
    "UpdatePcapStatsValue64NoOverflow02": "stats::legacy::increasing_after_rollover",
    "UpdatePcapStatsValue64Overflow01": "stats::legacy::first_rollover",
    "UpdatePcapStatsValue64Overflow02": "stats::legacy::repeated_rollover",
    "UpdatePcapStatsValue64Overflow03": "stats::legacy::extended_counter_wrap",
    "UpdatePcapStats64Assorted01": "stats::legacy::independent_capture_counters",
    "DetectTagTestPacket01": "tag::legacy::packet01",
    "DetectTagTestPacket02": "tag::legacy::packet02",
    "DetectTagTestPacket03": "tag::legacy::packet03",
    "DetectTagTestPacket04": "tag::legacy::packet04",
    "DetectTagTestPacket05": "tag::legacy::packet05",
    "DetectTagTestPacket06": "tag::legacy::packet06",
    "DetectTagTestPacket07": "tag::legacy::packet07",
    "DetectTagTestParse01": "tag::legacy::parse01",
    "DetectTagTestParse02": "tag::legacy::parse02",
    "DetectTagTestParse03": "tag::legacy::parse03",
    "DetectTagTestParse04": "tag::legacy::parse04",
    "DetectTagTestParse05": "tag::legacy::parse05",
    "UtilActionTest01": "legacy::actions::action01",
    "UtilActionTest02": ("legacy::actions::action02", "legacy::actions::action02_reload"),
    "UtilActionTest03": "legacy::actions::action03",
    "UtilActionTest04": "legacy::actions::action04",
    "UtilActionTest05": "legacy::actions::action05",
    "UtilActionTest06": "legacy::actions::action06",
    "UtilActionTest07": "legacy::actions::action07",
    "UtilActionTest08": "legacy::actions::action08",
    "DetectIcmpIdParseTest01": "rules::packet_fields::icmp_id_parse01",
    "DetectIcmpIdParseTest02": "rules::packet_fields::icmp_id_parse02",
    "DetectIcmpIdParseTest03": "rules::packet_fields::icmp_id_parse03",
    "DetectIcmpIdParseTest04": "rules::packet_fields::icmp_id_parse04",
    "DetectIcmpIdParseTest05": "rules::packet_fields::icmp_id_parse05",
    "DetectIcmpIdMatchTest01": "rules::packet_fields::icmp_id_match01",
    "DetectIcmpIdMatchTest02": "rules::packet_fields::icmp_id_match02",
    "DetectIdTestParse01": "rules::packet_fields::id_parse01",
    "DetectIdTestParse02": "rules::packet_fields::id_parse02",
    "DetectIdTestParse03": "rules::packet_fields::id_parse03",
    "DetectIdTestParse04": "rules::packet_fields::id_parse04",
    "DetectIdTestMatch01": "rules::packet_fields::id_match01",
    "DetectWindowTestParse01": "rules::packet_fields::window_parse01",
    "DetectWindowTestParse02": "rules::packet_fields::window_parse02",
    "DetectWindowTestParse03": "rules::packet_fields::window_parse03",
    "DetectWindowTestParse04": "rules::packet_fields::window_parse04",
    "DetectWindowTestPacket01": "rules::packet_fields::window_packet01",
    "DetectRpcTestParse01": "rules::rpc::legacy::rpc_parse01",
    "DetectRpcTestParse02": "rules::rpc::legacy::rpc_parse02",
    "DetectRpcTestParse03": "rules::rpc::legacy::rpc_parse03",
    "DetectRpcTestParse04": "rules::rpc::legacy::rpc_parse04",
    "DetectRpcTestParse05": "rules::rpc::legacy::rpc_parse05",
    "DetectRpcTestSig01": "rules::packet_fields::rpc_sig01",
    "SidTestParse01": "rules::packet_fields::sid_parse01",
    "SidTestParse02": "rules::packet_fields::sid_parse02",
    "SidTestParse03": "rules::packet_fields::sid_parse03",
    "SidTestParse04": "rules::packet_fields::sid_parse04",
    "RevTestParse01": "rules::packet_fields::rev_parse01",
    "RevTestParse02": "rules::packet_fields::rev_parse02",
    "RevTestParse03": "rules::packet_fields::rev_parse03",
    "RevTestParse04": "rules::packet_fields::rev_parse04",
    "GidTestParse01": "rules::packet_fields::gid_parse01",
    "GidTestParse02": "rules::packet_fields::gid_parse02",
    "GidTestParse03": "rules::packet_fields::gid_parse03",
    "DetectPriorityTest01": "rules::packet_fields::priority01",
    "DetectPriorityTest02": "rules::packet_fields::priority02",
    "MarkTestParse01": "rules::packet_fields::mark_parse01",
    "MarkTestParse02": "rules::packet_fields::mark_parse02",
    "MarkTestParse03": "rules::packet_fields::mark_parse03",
    "MarkTestParse04": "rules::packet_fields::mark_parse04",
    "DetectTtlParseTest01": "rules::packet_fields::ttl_parse01",
    "DetectTtlParseTest02": "rules::packet_fields::ttl_parse02",
    "DetectTtlParseTest03": "rules::packet_fields::ttl_parse03",
    "DetectTtlParseTest04": "rules::packet_fields::ttl_parse04",
    "DetectTtlParseTest05": "rules::packet_fields::ttl_parse05",
    "DetectTtlParseTest06": "rules::packet_fields::ttl_parse06",
    "DetectTtlParseTest07": "rules::packet_fields::ttl_parse07",
    "DetectTtlSetupTest01": "rules::packet_fields::ttl_setup01",
    "DetectTtlTestSig1": "rules::packet_fields::ttl_sig1",
    "DetectSslStateTest01": "tls::handshake_tests::ssl_state01",
    "DetectSslStateTest02": "tls::handshake_tests::ssl_state02",
    "DetectSslStateTest03": "tls::handshake_tests::ssl_state03",
    "DetectSslStateTest04": "tls::handshake_tests::ssl_state04",
    "DetectSslStateTest05": "tls::handshake_tests::ssl_state05",
    "DetectSslStateTest06": "tls::handshake_tests::ssl_state06",
    "DetectSslStateTest08": "tls::handshake_tests::ssl_state08",
    "DetectSslStateTestParseNegate": "tls::handshake_tests::ssl_state_parse_negate",
    "ProtoTestParse01": "rules::packet_fields::proto_parse01",
    "ProtoTestParse02": "rules::packet_fields::proto_parse02",
    "ProtoTestParse03": "rules::packet_fields::proto_parse03",
    "ProtoTestParse04": "rules::packet_fields::proto_parse04",
    "ProtoTestParse05": "rules::packet_fields::proto_parse05",
    "ProtoTestParse06": "rules::packet_fields::proto_parse06",
    "ProtoTestParse07": "rules::packet_fields::proto_parse07",
    "DetectProtoTestSetup01": "rules::packet_fields::proto_setup01",
    "DetectProtoTestSetup02": "rules::packet_fields::proto_setup02",
    "DetectProtoTestSig01": "rules::packet_fields::proto_sig01",
    "EngineEventTestParse01": "rules::packet_fields::engine_event_parse01",
    "EngineEventTestParse02": "rules::packet_fields::engine_event_parse02",
    "EngineEventTestParse03": "rules::packet_fields::engine_event_parse03",
    "EngineEventTestParse04": "rules::packet_fields::engine_event_parse04",
    "EngineEventTestParse05": "rules::packet_fields::engine_event_parse05",
    "EngineEventTestParse06": "rules::packet_fields::engine_event_parse06",
    "DetectFragOffsetParseTest01": "rules::packet_fields::frag_offset_parse01",
    "DetectFragOffsetParseTest02": "rules::packet_fields::frag_offset_parse02",
    "DetectFragOffsetParseTest03": "rules::packet_fields::frag_offset_parse03",
    "DetectFragOffsetMatchTest01": "rules::packet_fields::frag_offset_match01",
    "SourcePcapFileHelperTest01": "input_files::legacy::file01",
    "SourcePcapFileHelperTest02": "input_files::legacy::file02",
    "SourcePcapFileHelperTest03": "input_files::legacy::file03",
    "SourcePcapFileHelperTest04": "input_files::legacy::file04",
    "SourcePcapFileHelperTest05": "input_files::legacy::file05",
    "SourcePcapFileHelperTest06": "input_files::legacy::file06",
    "SourcePcapFileHelperTest07": "input_files::legacy::file07",
    "SourcePcapFileHelperTest08": "input_files::legacy::file08",
    "SourcePcapFileHelperTest09": "input_files::legacy::file09",
    "SourcePcapFileHelperTest10": "input_files::legacy::file10",
    "SourcePcapFileHelperTest11": "input_files::legacy::file11",
    "SourcePcapFileHelperTest12": "input_files::legacy::file12",
    "SourcePcapFileHelperTest13": "input_files::legacy::file13",
    "SourcePcapFileHelperTest14": "input_files::legacy::file14",
    "SourcePcapFileHelperTest15": "input_files::legacy::file15",
    "DetectReplaceMatchTest01": "legacy::replace::match01",
    "DetectReplaceMatchTest02": "legacy::replace::match02",
    "DetectReplaceMatchTest03": "legacy::replace::match03",
    "DetectReplaceMatchTest04": "legacy::replace::match04",
    "DetectReplaceMatchTest05": "legacy::replace::match05",
    "DetectReplaceMatchTest06": "legacy::replace::match06",
    "DetectReplaceMatchTest07": "legacy::replace::match07",
    "DetectReplaceMatchTest08": "legacy::replace::match08",
    "DetectReplaceMatchTest09": "legacy::replace::match09",
    "DetectReplaceMatchTest10": "legacy::replace::match10",
    "DetectReplaceMatchTest11": "legacy::replace::match11",
    "DetectReplaceMatchTest12": "legacy::replace::match12",
    "DetectReplaceMatchTest13": "legacy::replace::match13",
    "DetectReplaceMatchTest14": "legacy::replace::match14",
    "DetectReplaceMatchTest15": "legacy::replace::match15",
    "DetectReplaceParseTest01": "legacy::replace::parse01",
    "DetectReplaceParseTest02": "legacy::replace::parse02",
    "DetectReplaceParseTest03": "legacy::replace::parse03",
    "DetectReplaceParseTest04": "legacy::replace::parse04",
    "DetectReplaceParseTest05": "legacy::replace::parse05",
    "DetectReplaceParseTest06": "legacy::replace::parse06",
    "DetectReplaceParseTest07": "legacy::replace::parse07",
    "DetectMsgParseTest01": "rules::messages::parse01",
    "DetectMsgParseTest02": "rules::messages::parse02",
    "DetectMsgParseTest03": "rules::messages::parse03",
    "HostBitTest01": "hostbits::legacy::host_bit01",
    "HostBitTest02": "hostbits::legacy::host_bit02",
    "HostBitTest03": "hostbits::legacy::host_bit03",
    "HostBitTest04": "hostbits::legacy::host_bit04",
    "HostBitTest05": "hostbits::legacy::host_bit05",
    "HostBitTest06": "hostbits::legacy::host_bit06",
    "HostBitTest07": "hostbits::legacy::host_bit07",
    "HostBitTest08": "hostbits::legacy::host_bit08",
    "HostBitTest09": "hostbits::legacy::host_bit09",
    "HostBitTest10": "hostbits::legacy::host_bit10",
    "HostBitTest11": "hostbits::legacy::host_bit11",
    "IPPairBitTest01": "hostbits::legacy::ip_pair_bit01",
    "IPPairBitTest02": "hostbits::legacy::ip_pair_bit02",
    "IPPairBitTest03": "hostbits::legacy::ip_pair_bit03",
    "IPPairBitTest04": "hostbits::legacy::ip_pair_bit04",
    "IPPairBitTest05": "hostbits::legacy::ip_pair_bit05",
    "IPPairBitTest06": "hostbits::legacy::ip_pair_bit06",
    "IPPairBitTest07": "hostbits::legacy::ip_pair_bit07",
    "IPPairBitTest08": "hostbits::legacy::ip_pair_bit08",
    "IPPairBitTest09": "hostbits::legacy::ip_pair_bit09",
    "IPPairBitTest10": "hostbits::legacy::ip_pair_bit10",
    "IPPairBitTest11": "hostbits::legacy::ip_pair_bit11",
    "HostBitsTestParse01": "hostbits::legacy::host_bits_parse01",
    "HostBitsTestSig01": "hostbits::legacy::host_bits_sig01",
    "HostBitsTestSig02": "hostbits::legacy::host_bits_sig02",
    "HostBitsTestSig03": "hostbits::legacy::host_bits_sig03",
    "XBitsTestParse01": "hostbits::legacy::xbits_parse01",
    "XBitsTestSig01": "hostbits::legacy::xbits_sig01",
    "XBitsTestSig02": "hostbits::legacy::xbits_sig02",
    "XBitsTestSig03": "hostbits::legacy::xbits_sig03",
    "XBitsTestSig04": "hostbits::legacy::xbits_sig04",
    "XBitsTestSig05": "hostbits::legacy::xbits_sig05",
    "XBitsTestSig06": "hostbits::legacy::xbits_sig06",
    "DetectXBitsTestBadRules": "hostbits::legacy::detect_xbits_bad_rules",
    "DetectXBitsTestGoodRules": "hostbits::legacy::detect_xbits_good_rules",
    "DetectIPRepTest01": "reputation::legacy::detect_01",
    "DetectIPRepTest02": "reputation::legacy::detect_02",
    "DetectIPRepTest03": "reputation::legacy::detect_03",
    "DetectIPRepTest04": "reputation::legacy::detect_04",
    "DetectIPRepTest05": "reputation::legacy::detect_05",
    "DetectIPRepTest06": "reputation::legacy::detect_06",
    "DetectIPRepTest07": "reputation::legacy::detect_07",
    "DetectIPRepTest08": "reputation::legacy::detect_08",
    "DetectIPRepTest09": "reputation::legacy::detect_09",
    "DetectIPRepTest10 -- isset": "reputation::legacy::detect_10",
    "DetectIPRepTest11 -- isnotset": "reputation::legacy::detect_11",
    "SRepTest01": "reputation::legacy::file_01",
    "SRepTest02": "reputation::legacy::file_02",
    "SRepTest03": "reputation::legacy::file_03",
    "SRepTest04": "reputation::legacy::file_04",
    "SRepTest05": "reputation::legacy::file_05",
    "SRepTest06": "reputation::legacy::file_06",
    "SRepTest07": "reputation::legacy::file_07",
    "SRepTest08": "reputation::legacy::file_08",
    "SCRadix4TestIPV4Insertion03": "radix::legacy::ipv4_03",
    "SCRadix4TestIPV4Removal04": "radix::legacy::ipv4_04",
    "SCRadix4TestIPV4NetblockInsertion09": "radix::legacy::ipv4_09",
    "SCRadix4TestIPV4NetblockInsertion10": "radix::legacy::ipv4_10",
    "SCRadix4TestIPV4NetblockInsertion11": "radix::legacy::ipv4_11",
    "SCRadix4TestIPV4NetblockInsertion12": "radix::legacy::ipv4_12",
    "SCRadix4TestIPV4NetBlocksAndBestSearch16": "radix::legacy::ipv4_16",
    "SCRadix4TestIPV4NetBlocksAndBestSearch19": "radix::legacy::ipv4_19",
    "SCRadix4TestIPV4NetblockInsertion25": "radix::legacy::ipv4_25",
    "SCRadix4TestIPV4NetblockInsertion26": "radix::legacy::ipv4_26",
    "SCRadix4TestIPV4InsertRemove01": "radix::legacy::ipv4_insert_remove",
    "SCRadix6TestIPV6Insertion03": "radix::legacy::ipv6_03",
    "SCRadix6TestIPV6Removal04": "radix::legacy::ipv6_04",
    "SCRadix6TestIPV6NetblockInsertion09": "radix::legacy::ipv6_09",
    "SCRadix6TestIPV6NetblockInsertion10": "radix::legacy::ipv6_10",
    "SCRadix6TestIPV6NetblockInsertion11": "radix::legacy::ipv6_11",
    "SCRadix6TestIPV6NetblockInsertion12": "radix::legacy::ipv6_12",
    "SCRadix6TestIPV6NetBlocksAndBestSearch16": "radix::legacy::ipv6_16",
    "SCRadix6TestIPV6NetBlocksAndBestSearch19": "radix::legacy::ipv6_19",
    "SCRadix6TestIPV6NetblockInsertion25": "radix::legacy::ipv6_25",
    "SCRadix6TestIPV6NetblockInsertion26": "radix::legacy::ipv6_26",
    "ModbusParserTest01 - Modbus Read Coils request": "modbus::legacy::parser_01",
    "ModbusParserTest02 - Modbus Write Multiple registers request": "modbus::legacy::parser_02",
    "ModbusParserTest03 - Modbus Read/Write Multiple registers request": "modbus::legacy::parser_03",
    "ModbusParserTest04 - Modbus Force Listen Only Mode request": "modbus::legacy::parser_04",
    "ModbusParserTest05 - Modbus invalid Protocol version": "modbus::legacy::parser_05",
    "ModbusParserTest06 - Modbus unsolicited response": "modbus::legacy::parser_06",
    "ModbusParserTest07 - Modbus invalid Length request": "modbus::legacy::parser_07",
    "ModbusParserTest08 - Modbus Exception code invalid": "modbus::legacy::parser_08",
    "ModbusParserTest09 - Modbus fragmentation - 1 ADU in 2 TCP packets": "modbus::legacy::parser_09",
    "ModbusParserTest10 - Modbus fragmentation - 2 ADU in 1 TCP packet": "modbus::legacy::parser_10",
    "ModbusParserTest11 - Modbus exceeded Length request": "modbus::legacy::parser_11",
    "ModbusParserTest12 - Modbus invalid PDU Length": "modbus::legacy::parser_12",
    "ModbusParserTest13 - Modbus Mask Write register request": "modbus::legacy::parser_13",
    "ModbusParserTest14 - Modbus Write single register request": "modbus::legacy::parser_14",
    "ModbusParserTest15 - Modbus invalid Mask Write register request": "modbus::legacy::parser_15",
    "ModbusParserTest16 - Modbus invalid Write single register request": "modbus::legacy::parser_16",
    "ModbusParserTest17 - Modbus stream depth": "modbus::legacy::parser_17",
    "ModbusParserTest18 - Modbus stream depth in 2 TCP packets": "modbus::legacy::parser_18",
    "ModbusParserTest19 - Modbus invalid Function code": "modbus::legacy::parser_19",
    "AppLayerProtoDetectTest15": "app_proto::legacy::probe_ports_15",
    "AppLayerTest01": "app_proto::sessions::layer_01",
    "AppLayerTest02": "app_proto::sessions::layer_02",
    "AppLayerTest03": "app_proto::sessions::layer_03",
    "AppLayerTest04": "app_proto::sessions::layer_04",
    "AppLayerTest05": "app_proto::sessions::layer_05",
    "AppLayerTest06": "app_proto::sessions::layer_06",
    "AppLayerTest07": "app_proto::sessions::layer_07",
    "AppLayerTest09": "app_proto::sessions::layer_09",
    "AppLayerTest10": "app_proto::sessions::layer_10",
    "AppLayerTest11": "app_proto::sessions::layer_11",
    "AppLayerProtoDetectTest01": "app_proto::patterns::legacy::pattern_01",
    "AppLayerProtoDetectTest02": "app_proto::patterns::legacy::pattern_02",
    "AppLayerProtoDetectTest03": "app_proto::patterns::legacy::pattern_03",
    "AppLayerProtoDetectTest04": "app_proto::patterns::legacy::pattern_04",
    "AppLayerProtoDetectTest05": "app_proto::patterns::legacy::pattern_05",
    "AppLayerProtoDetectTest06": "app_proto::patterns::legacy::pattern_06",
    "AppLayerProtoDetectTest07": "app_proto::patterns::legacy::pattern_07",
    "AppLayerProtoDetectTest08": "app_proto::patterns::legacy::pattern_08",
    "AppLayerProtoDetectTest09": "app_proto::patterns::legacy::pattern_09",
    "AppLayerProtoDetectTest10": "app_proto::patterns::legacy::pattern_10",
    "AppLayerProtoDetectTest11": "app_proto::patterns::legacy::pattern_11",
    "AppLayerProtoDetectTest13": "app_proto::patterns::legacy::pattern_13",
    "AppLayerProtoDetectTest14": "app_proto::patterns::legacy::pattern_14",
    "AppLayerProtoDetectTest12": "app_proto::patterns::legacy::pattern_12",
    "AppLayerProtoDetectTest16": "app_proto::patterns::legacy::pattern_16",
    "AppLayerProtoDetectTest17": "app_proto::patterns::legacy::pattern_17",
    "AppLayerProtoDetectTest18": "app_proto::patterns::legacy::pattern_18",
    "AppLayerProtoDetectTest19": "app_proto::patterns::legacy::pattern_19",
    "AppLayerProtoDetectTest20": "app_proto::patterns::legacy::pattern_20",
    "AppLayerProtoDetectTest21": "app_proto::patterns::legacy::pattern_21",
    "AppLayerProtoDetectTest22": "app_proto::patterns::legacy::pattern_22",
    "AppLayerProtoDetectTest23": "app_proto::patterns::legacy::pattern_23",
    "ThreadingAffinityTest01": "affinity::tests::threading_01",
    "ThreadingAffinityTest02": "affinity::tests::threading_02",
    "ThreadingAffinityTest03": "affinity::tests::threading_03",
    "ThreadingAffinityTest04": "affinity::tests::threading_04",
    "ThreadingAffinityTest05": "affinity::tests::threading_05",
    "ThreadingAffinityTest06": "affinity::tests::threading_06",
    "ThreadingAffinityTest07": "affinity::tests::threading_07",
    "ThreadingAffinityTest08": "affinity::tests::threading_08",
    "ThreadingAffinityTest09": "affinity::tests::threading_09",
    "ThreadingAffinityTest10": "affinity::tests::threading_10",
    "ThreadingAffinityTest11": "affinity::tests::threading_11",
    "ThreadingAffinityTest12": "affinity::tests::threading_12",
    "ThreadingAffinityTest13": "affinity::tests::threading_13",
    "ThreadingAffinityTest14": "affinity::tests::threading_14",
    "ThreadingAffinityTest15": "affinity::tests::threading_15",
    "ThreadingAffinityTest16": "affinity::tests::threading_16",
    "ThreadingAffinityTest17": "affinity::tests::threading_17",
    "ThreadingAffinityTest18": "affinity::tests::threading_18",
    "ThreadingAffinityTest19": "affinity::tests::threading_19",
    "ThreadingAffinityTest20": "affinity::tests::threading_20",
    "ThreadingAffinityTest21": "affinity::tests::threading_21",
    "ThreadingAffinityTest22": "affinity::tests::threading_22",
    "ThreadingAffinityTest23": "affinity::tests::threading_23",
    "ThreadingAffinityTest24": "affinity::tests::threading_24",
    "ThreadingAffinityTest25": "affinity::tests::threading_25",
    "ThreadingAffinityTest26": "affinity::tests::threading_26",
    "ThreadingAffinityTest27": "affinity::tests::threading_27",
    "HTPFileParserTest01": "http::legacy::files::upload_01",
    "HTPFileParserTest02": "http::legacy::files::upload_02",
    "HTPFileParserTest03": "http::legacy::files::upload_03",
    "HTPFileParserTest04": "http::legacy::files::upload_04",
    "HTPFileParserTest05": "http::legacy::files::upload_05",
    "HTPFileParserTest06": "http::legacy::files::upload_06",
    "HTPFileParserTest07": "http::legacy::files::upload_07",
    "HTPFileParserTest08": "http::legacy::files::upload_08",
    "HTPFileParserTest09": "http::legacy::files::upload_09",
    "HTPFileParserTest10": "http::legacy::files::upload_10",
    "HTPFileParserTest11": "http::legacy::files::upload_11",
    "HTPParserTest25": "http::legacy::parser::parser_25",
    "HTPParserTest26": "http::legacy::parser::parser_26",
    "HTPParserTest27": "http::legacy::parser::parser_27",
    "HTPParserDecodingTest01": "http::legacy::parser::decoding_01",
    "HTPParserDecodingTest01a": "http::legacy::parser::decoding_01a",
    "HTPParserDecodingTest02": "http::legacy::parser::decoding_02",
    "HTPParserDecodingTest03": "http::legacy::parser::decoding_03",
    "HTPParserDecodingTest04": "http::legacy::parser::decoding_04",
    "HTPParserDecodingTest05": "http::legacy::parser::decoding_05",
    "HTPParserDecodingTest06": "http::legacy::parser::decoding_06",
    "HTPParserDecodingTest07": "http::legacy::parser::decoding_07",
    "HTPParserDecodingTest08": "http::legacy::parser::decoding_08",
    "HTPParserDecodingTest09": "http::legacy::parser::decoding_09",
    "HTPParserConfigTest01": "http::legacy::parser::config_01",
    "HTPParserConfigTest02": "http::legacy::parser::config_02",
    "HTPParserConfigTest03": "http::legacy::parser::config_03",
    "HTPBodyReassemblyTest01": "http::legacy::parser::reassembly_01",
    "HTPSegvTest01": "http::legacy::parser::repeated_start",
    "HTPParserTest01": "http::legacy::parser::parser_01",
    "HTPParserTest01a": "http::legacy::parser::parser_01a",
    "HTPParserTest01b": "http::legacy::parser::parser_01b",
    "HTPParserTest01c": "http::legacy::parser::parser_01c",
    "HTPParserTest02": "http::legacy::parser::parser_02",
    "HTPParserTest03": "http::legacy::parser::parser_03",
    "HTPParserTest04": "http::legacy::parser::parser_04",
    "HTPParserTest07": "http::legacy::parser::parser_07",
    "HTPParserTest08": "http::legacy::parser::parser_08",
    "HTPParserTest09": "http::legacy::parser::parser_09",
    "HTPParserTest10": "http::legacy::parser::parser_10",
    "HTPParserTest11": "http::legacy::parser::parser_11",
    "HTPParserTest12": "http::legacy::parser::parser_12",
    "HTPParserTest13": "http::legacy::parser::parser_13",
    "HTPParserTest16": "http::legacy::parser::parser_16",
    "HTPParserTest05": "http::legacy::parser::parser_05",
    "HTPParserTest06": "http::legacy::parser::parser_06",
    "HTPParserTest20": "http::legacy::parser::parser_20",
    "HTPParserTest21": "http::legacy::parser::parser_21",
    "HTPParserTest22": "http::legacy::parser::parser_22",
    "HTPParserTest23": "http::legacy::parser::parser_23",
    "HTPParserTest24": "http::legacy::parser::parser_24",
    "HTPParserTest14": "http::legacy::parser::parser_14",
    "HTPParserTest15": "http::legacy::parser::parser_15",
    "StreamTcpTest37 -- Out of order FIN Test": "flow::tcp_tests::tcp_37",
    "StreamTcpTest38 -- validate ACK": "flow::tcp_tests::tcp_38",
    "StreamTcpTest39 -- update next_seq": "flow::tcp_tests::tcp_39",
    "StreamTcpTest54 -- next_win slides in CLOSE_WAIT": "flow::tcp_tests::tcp_54",
    "StreamTcpTest55 -- next_win slides on a FIN into FIN_WAIT1": "flow::tcp_tests::tcp_55",
    "StreamTcpTest56Midstream -- no midstream pickup on a FIN without ACK": "flow::tcp_tests::tcp_56_midstream",
    "StreamTcpTest56 -- FIN without ACK on established session": "flow::tcp_tests::tcp_56",
    "StreamTcpTest57 -- FIN without ACK on CLOSE_WAIT session": "flow::tcp_tests::tcp_57",
    "StreamTcpTest58 -- FIN without ACK on FIN_WAIT1 session": "flow::tcp_tests::tcp_58",
    "StreamTcpTest59 -- RST|FIN without ACK still closes the session": "flow::tcp_tests::tcp_59",
    "StreamTcpTest60 -- FIN without ACK on SYN_RECV session": "flow::tcp_tests::tcp_60",
    "StreamTcpTest46 -- ACK tracking past a stale reassembly base": "stream_size::tests::tcp_46",
    "StreamTcpTest47 -- ACK bound by base_seq while reassembling": "stream_size::tests::tcp_47",
    "StreamTcpTest48 -- #6865 ack shape on a stopped direction": "stream_size::tests::tcp_48",
    "StreamTcpTest42 -- SYN/ACK queue": "flow::tcp_tests::tcp_42",
    "StreamTcpTest43 -- SYN/ACK queue": "flow::tcp_tests::tcp_43",
    "StreamTcpTest44 -- SYN/ACK queue": "flow::tcp_tests::tcp_44",
    "StreamTcpTest45 -- SYN/ACK queue": "flow::tcp_tests::tcp_45",
    "StreamTcpTest45b -- SYN/ACK queue rotation evicts the oldest": "flow::tcp_tests::tcp_45b",
    "StreamTcpTest52 -- queued SYN keeps urgent state": "flow::tcp_tests::tcp_52",
    "StreamTcpTest61 -- ACK for a refused SYN/ACK": "flow::tcp_tests::tcp_61",
    "StreamTcpTest62 -- ACK for an evicted SYN/ACK": "flow::tcp_tests::tcp_62",
    "StreamTcpTest63 -- inline rejects the ACK for an evicted SYN/ACK": "flow::tcp_tests::tcp_63",
    "StreamTcpTest64 -- timestamp check before the ACK recovery": "flow::tcp_tests::tcp_64",
    "StreamTcpTest01 -- TCP session allocation": "flow::tcp_tests::tcp_01",
    "StreamTcpTest02 -- TCP session deallocation": "flow::tcp_tests::tcp_02",
    "StreamTcpTest25 -- test ecn/cwr sessions": "flow::tcp_tests::tcp_25",
    "StreamTcpTest26 -- test ecn/cwr sessions": "flow::tcp_tests::tcp_26",
    "StreamTcpTest27 -- test ecn/cwr sessions": "flow::tcp_tests::tcp_27",
    "StreamTcpTest03 -- SYN missed MidStream session": "flow::tcp_tests::tcp_03",
    "StreamTcpTest04 -- SYN/ACK missed MidStream session": "flow::tcp_tests::tcp_04",
    "StreamTcpTest05 -- 3WHS missed MidStream session": "flow::tcp_tests::tcp_05",
    "StreamTcpTest06 -- FIN, RST message MidStream session": "flow::tcp_tests::tcp_06",
    "StreamTcpTest07 -- PAWS invalid timestamp": "flow::tcp_tests::tcp_07",
    "StreamTcpTest08 -- PAWS valid timestamp": "flow::tcp_tests::tcp_08",
    "StreamTcpTest09 -- No Client Reassembly": "flow::tcp_tests::tcp_09",
    "StreamTcpTest10 -- No missed packet Async stream": "flow::tcp_tests::tcp_10",
    "StreamTcpTest11 -- SYN missed Async stream": "flow::tcp_tests::tcp_11",
    "StreamTcpTest12 -- SYN/ACK missed Async stream": "flow::tcp_tests::tcp_12",
    "StreamTcpTest13 -- opposite stream packets for Async stream": "flow::tcp_tests::tcp_13",
    "StreamTcp4WHSTest01": "flow::tcp_tests::tcp_whs01",
    "StreamTcp4WHSTest02": "flow::tcp_tests::tcp_whs02",
    "StreamTcp4WHSTest03": "flow::tcp_tests::tcp_whs03",
    "StreamTcpTest28 -- Memcap Test": "flow::tcp_tests::tcp_28",
    "StreamTcpTest23 -- stream memory leaks": "stream::reassembly_tests::tcp_23",
    "StreamTcpTest24 -- stream memory leaks": "stream::reassembly_tests::tcp_24",
    "StreamTcpTest14 -- setup OS policy": "stream::hosts::legacy::tcp_14",
    "StreamTcpTest15 -- setup OS policy": "stream::hosts::legacy::tcp_15",
    "StreamTcpTest16 -- setup OS policy": "stream::hosts::legacy::tcp_16",
    "StreamTcpTest17 -- setup OS policy": "stream::hosts::legacy::tcp_17",
    "StreamTcpTest18 -- setup OS policy": "stream::hosts::legacy::tcp_18",
    "StreamTcpTest19 -- setup OS policy": "stream::hosts::legacy::tcp_19",
    "StreamTcpTest20 -- setup OS policy": "stream::hosts::legacy::tcp_20",
    "StreamTcpTest21 -- setup OS policy": "stream::hosts::legacy::tcp_21",
    "StreamTcpTest22 -- setup OS policy": "stream::hosts::legacy::tcp_22",
    "StreamTcpTest49 -- RST in established state arms the post-RST check": "flow::tcp_tests::tcp_49",
    "StreamTcpTest49Peer -- data from the RST receiver does not resume the session": "flow::tcp_tests::tcp_49_peer",
    "StreamTcpTest50 -- keep-alive from the RST sender must not disarm the post-RST check": "flow::tcp_tests::tcp_50",
    "StreamTcpTest51 -- resuming after a RST restores the flow state": "flow::tcp_tests::tcp_51",
    "StreamTcpTest53 -- linux policy RST seq validation": "flow::tcp_tests::tcp_53",
    "StreamTcpTest53Fin -- linux policy RST next to the sender's FIN": "flow::tcp_tests::tcp_53_fin",
    "StreamTcpTest53FinAcked -- linux policy RST at an acked client FIN": "flow::tcp_tests::tcp_53_fin_acked",
    "StreamTcpTest53FinMidstream -- linux policy RST after a FIN pickup": "flow::tcp_tests::tcp_53_fin_midstream",
    "StreamTcpTest53FinInferred -- linux policy RST after an inferred client FIN": "flow::tcp_tests::tcp_53_fin_inferred",
    "StreamTcpTest53FinHole -- linux policy RST after a FIN behind a hole": "flow::tcp_tests::tcp_53_fin_hole",
    "StreamTcpTest53FinBoth -- linux policy RST once both sides sent a FIN": "flow::tcp_tests::tcp_53_fin_both",
    "StreamTcpReassembleTest39 -- app proto test": "stream::reassembly_tests::reassembly_test39",
    "StreamTcpReassembleTest40 -- app proto test": "stream::reassembly_tests::reassembly_test40",
    "StreamTcpReassembleTestMemusePcapHdrStorage -- pcap hdr storage memuse": "pcap_log::tests::pcap_header_storage_memuse",
    "StreamTcpReassembleTestPcapHdrStorageInitFail -- pcap hdr storage init fail": "pcap_log::tests::pcap_header_storage_init_failure",
    "StreamTcpReassembleUrgentReplacePendingTest -- a newer pointer beyond the segment replaces the promise": "urgent::legacy::replace_pending",
    "StreamingBufferTestStraddleAfterSlide": "stream::storage::legacy::straddle_after_slide",
    "StreamingBufferTest42 slid head with aux region": "stream::storage::legacy::streaming_buffer_42",
    "StreamingBufferTest02": "stream::storage::legacy::streaming_buffer_02",
    "StreamingBufferTest03": "stream::storage::legacy::streaming_buffer_03",
    "StreamingBufferTest04": "stream::storage::legacy::streaming_buffer_04",
    "StreamingBufferTest06": "stream::storage::legacy::streaming_buffer_06",
    "StreamingBufferTest07": "stream::storage::legacy::streaming_buffer_07",
    "StreamingBufferTest08": "stream::storage::legacy::streaming_buffer_08",
    "StreamingBufferTest09": "stream::storage::legacy::streaming_buffer_09",
    "StreamingBufferTest10": "stream::storage::legacy::streaming_buffer_10",
    "StreamingBufferTest11 Bug 6903": "stream::storage::legacy::streaming_buffer_11",
    "StreamingBufferTest12 Bug 6782": "stream::storage::legacy::streaming_buffer_12",
    "StreamingBufferTest13 sparse slide": "stream::storage::legacy::streaming_buffer_13",
    "StreamingBufferTest14 sparse straddle": "stream::storage::legacy::streaming_buffer_14",
    "StreamingBufferTest15 sparse repeated": "stream::storage::legacy::streaming_buffer_15",
    "StreamingBufferTest16 dense slide": "stream::storage::legacy::streaming_buffer_16",
    "StreamingBufferTest17 aux region": "stream::storage::legacy::streaming_buffer_17",
    "StreamingBufferTest19 deferred slide": "stream::storage::legacy::streaming_buffer_19",
    "StreamingBufferTest20 max-region-size": "stream::storage::legacy::streaming_buffer_20",
    "StreamingBufferTest21 deferred consume all": "stream::storage::legacy::streaming_buffer_21",
    "StreamingBufferTest22 limit with aux": "stream::storage::legacy::streaming_buffer_22",
    "StreamingBufferTest23 defer then compact": "stream::storage::legacy::streaming_buffer_23",
    "StreamingBufferTest24 struct sizes": "stream::storage::legacy::streaming_buffer_24",
    "StreamingBufferTest25 unaligned region cap": "stream::storage::legacy::streaming_buffer_25",
    "StreamingBufferTest26 aux region limit": "stream::storage::legacy::streaming_buffer_26",
    "StreamingBufferTest27 compact straddling block": "stream::storage::legacy::streaming_buffer_27",
    "StreamingBufferTest28 merge guard": "stream::storage::legacy::streaming_buffer_28",
    "StreamingBufferTest29 merge next bigger": "stream::storage::legacy::streaming_buffer_29",
    "StreamingBufferTest30 merge main bigger": "stream::storage::legacy::streaming_buffer_30",
    "StreamingBufferTest31 straddle relocate": "stream::storage::legacy::streaming_buffer_31",
    "StreamingBufferTest32 merge grow failure": "stream::storage::legacy::streaming_buffer_32",
    "StreamingBufferTest38 slide merge buf offset": "stream::storage::legacy::streaming_buffer_38",
    "StreamingBufferTest39 null buffer get data": "stream::storage::legacy::streaming_buffer_39",
    "StreamingBufferTest40 grow fallback": "stream::storage::legacy::streaming_buffer_40",
    "StreamingBufferTest41 grow modes": "stream::storage::legacy::streaming_buffer_41",
    "StreamingBufferTest43 compact many blocks": "stream::storage::legacy::streaming_buffer_43",
    "StreamingBufferTest44 max-region-size in order": "stream::storage::legacy::streaming_buffer_44",
    "StreamingBufferTest45 append block alloc failure": "stream::storage::legacy::streaming_buffer_45",
    "StreamingBufferTest46 merge block alloc failure": "stream::storage::legacy::streaming_buffer_46",
    "StreamTcpReassembleTest33 -- Bug test": "stream::reassembly_tests::reassembly_test33",
    "StreamTcpReassembleTest34 -- Bug test": "stream::reassembly_tests::reassembly_test34",
    "StreamTcpReassembleTest44 -- Memcap Test": "stream::reassembly_tests::reassembly_test44",
    "StreamTcpReassembleTest45 -- Depth Test": "stream::reassembly_tests::reassembly_test45",
    "StreamTcpReassembleTest46 -- Depth Test": "stream::reassembly_tests::reassembly_test46",
    "StreamTcpReassembleTest47 -- TCP Sequence Wraparound Test": "stream::reassembly_tests::reassembly_test47",
    "StreamTcpReassembleTest48 -- insert ENOMEM marks lossy": "stream::reassembly_tests::reassembly_test48",
    "StreamTcpReassembleTest49 -- cap clamps 0 and >cap": "stream::reassembly_tests::reassembly_test49",
    "StreamTcpReassembleTest50 -- raw reassembly gap beyond last ACK": "stream::reassembly_tests::reassembly_test50",
    "StreamTcpReassembleTest51 -- raw reassembly block straddling last ACK": "stream::reassembly_tests::reassembly_test51",
    "StreamTcpReassembleInlineTest01 -- inline RAW ra": "stream::reassembly_tests::reassembly_inline_test01",
    "StreamTcpReassembleInlineTest02 -- inline RAW ra 2": "stream::reassembly_tests::reassembly_inline_test02",
    "StreamTcpReassembleInlineTest03 -- inline RAW ra 3": "stream::reassembly_tests::reassembly_inline_test03",
    "StreamTcpReassembleInlineTest04 -- inline RAW ra 4": "stream::reassembly_tests::reassembly_inline_test04",
    "StreamTcpReassembleInlineTest08 -- inline RAW ra 8 cleanup": "stream::reassembly_tests::reassembly_inline_test08",
    "StreamTcpReassembleInlineTest09 -- inline RAW ra 9 GAP cleanup": "stream::reassembly_tests::reassembly_inline_test09",
    "StreamTcpReassembleInlineTest10 -- inline APP ra 10": "stream::reassembly_tests::reassembly_inline_test10",
    "StreamTcpReassembleInsertTest01 -- insert with overlap": "stream::reassembly_tests::reassembly_insert_test01",
    "StreamTcpReassembleInsertTest02 -- insert with overlap": "stream::reassembly_tests::reassembly_insert_test02",
    "StreamTcpReassembleInsertTest03 -- insert with overlap": "stream::reassembly_tests::reassembly_insert_test03",
    "StreamTcpReassembleTest25 -- Gap at Start Reassembly Test": "stream::reassembly_tests::gap_25",
    "StreamTcpReassembleTest26 -- Gap at middle Reassembly Test": "stream::reassembly_tests::gap_26",
    "StreamTcpReassembleTest27 -- Gap at after Reassembly Test": "stream::reassembly_tests::gap_27",
    "StreamTcpReassembleTest28 -- Gap at Start IDS missed packet Reassembly Test": "stream::reassembly_tests::gap_28",
    "StreamTcpReassembleTest29 -- Gap at Middle IDS missed packet Reassembly Test": "stream::reassembly_tests::gap_29",
    "StreamTcpReassembleRawTest01": "stream::reassembly_tests::raw_01",
    "StreamTcpReassembleRawTest02": "stream::reassembly_tests::raw_02",
    "StreamTcpReassembleRawTest03": "stream::reassembly_tests::raw_03",
    "StreamTcpReassembleRawTest04": "stream::reassembly_tests::raw_04",
    "StreamTcpReassembleRawTest05": "stream::reassembly_tests::raw_05",
    "StreamTcpReassembleRawTest06": "stream::reassembly_tests::raw_06",
    "StreamTcpReassembleRawTest07": "stream::reassembly_tests::raw_07",
    "StreamTcpReassembleRawTest08": "stream::reassembly_tests::raw_08",
    "StreamTcpReassembleTest01 -- BSD policy": "stream::overlap::overlap_01",
    "StreamTcpReassembleTest02 -- VISTA policy": "stream::overlap::overlap_02",
    "StreamTcpReassembleTest03 -- LINUX policy": "stream::overlap::overlap_03",
    "StreamTcpReassembleTest04 -- LINUX-OLD policy": "stream::overlap::overlap_04",
    "StreamTcpReassembleTest05 -- SOLARIS policy": "stream::overlap::overlap_05",
    "StreamTcpReassembleTest06 -- LAST policy": "stream::overlap::overlap_06",
    "StreamTcpReassembleTest30": "stream::overlap::overlap_30",
    "StreamTcpReassembleTest31": "stream::overlap::overlap_31",
    "StreamTcpReassembleTest32": "stream::overlap::overlap_32",
    "StreamTcpReassembleUrgentTest01 -- urgent oob drops the pointed octet": "urgent::legacy::urgent_01",
    "StreamTcpReassembleUrgentTest02 -- urgent oob on the last octet": "urgent::legacy::urgent_02",
    "StreamTcpReassembleUrgentTest03 -- held octet already out of band": "urgent::legacy::urgent_03",
    "StreamTcpReassembleUrgentInsertBoundTest -- holes an insert moves are bounded": "urgent::legacy::urgent_insert_bound",
    "StreamTcpReassembleUrgentHoleWindowTest -- holes in range and ascending": "urgent::legacy::urgent_hole_window",
    "StreamTcpReassembleUrgentMemcapTest -- urgent state within the memcap": "urgent::legacy::urgent_memcap",
    "StreamTcpReassembleUrgentTest04 -- hole state beside a 3WHS candidate": "stream_events::tests::urgent_04",
    "StreamTcpReassembleUrgentTest05 -- hole state follows a flow swap": "flow::tests::urgent_05",
    "StreamTcpReassembleUrgentTest06 -- a pointer of 0 names the first octet": "urgent::legacy::urgent_06",
    "StreamTcpReassembleUrgentZeroBsdTest -- BSD ignores a pointer of 0": "urgent::legacy::urgent_zero_bsd",
    "StreamTcpReassembleUrgentTest07 -- pointer beyond the segment": "urgent::legacy::urgent_07",
    "StreamTcpReassembleUrgentTest08 -- a newer pointer replaces a promise": "urgent::legacy::urgent_08",
    "StreamTcpReassembleUrgentNoDataTest -- URG ACK without data, Linux": "urgent::legacy::urgent_no_data",
    "StreamTcpReassembleUrgentNoDataBsdTest -- URG ACK without data, BSD": "urgent::legacy::urgent_no_data_bsd",
    "StreamTcpReassembleUrgentKeepAliveTest -- URG keep-alive before last ACK": "urgent::legacy::urgent_keep_alive",
    "StreamTcpReassembleUrgentTest09 -- a promise settles the segment above it": "urgent::legacy::urgent_09",
    "StreamTcpReassembleUrgentTest10 -- an octet the stream holds cannot be promised": "urgent::legacy::urgent_10",
    "StreamTcpReassembleUrgentTest11 -- a pointer at or before a promise is ignored": "urgent::legacy::urgent_11",
    "StreamTcpReassembleUrgentTest12 -- a pointer naming the promise settles it": "urgent::legacy::urgent_12",
    "StreamTcpReassembleUrgentTest13 -- a gap promise below stored data is refused": "urgent::legacy::urgent_13",
    "StreamTcpReassembleUrgentTest14 -- no hole at or below stored data": "urgent::legacy::urgent_14",
    "StreamTcpReassembleUrgentTest15 -- no promise for the last stored octet": "urgent::legacy::urgent_15",
    "StreamTcpReassembleUrgentDeliveredTest -- no hole in data delivered in order": "urgent::legacy::urgent_delivered",
    "StreamTcpReassembleUrgentBeyondBsdTest -- BSD makes no promise beyond the data": "urgent::legacy::urgent_beyond_bsd",
    "StreamTcpInlineTest01": "stream::inline_tests::inline_01",
    "StreamTcpInlineTest02": "stream::inline_tests::inline_02",
    "StreamTcpInlineTest03": "stream::inline_tests::inline_03",
    "StreamTcpInlineTest04": "stream::inline_tests::inline_04",
    "StreamTcpInlineTest05": "stream::inline_tests::inline_05",
    "StreamTcpInlineTest06": "stream::inline_tests::inline_06",
    "StreamTcpInlineTest07": "stream::inline_tests::inline_07",
    "StreamTcpInlineTest08": "stream::inline_tests::inline_08",
    "StreamTcpInlineTest09": "stream::inline_tests::inline_09",
    "StreamTcpInlineTest10": "stream::inline_tests::inline_10",
    "StreamTcpInlineTest11": "stream::inline_tests::inline_11",
    "StreamTcpInlineTest12 -- inline overlap with urgent data": "stream::inline_tests::inline_12",
    "StreamTcpInlineTest13 -- inline overlap shifted by urgent data": "stream::inline_tests::inline_13",
    "StreamTcpInlineTest14 -- inline overlap around the urgent octet": "stream::inline_tests::inline_14",
    "StreamTcpInlineTest15 -- inline retransmission before the urgent octet": "stream::inline_tests::inline_15",
    "StreamTcpInlineTest16 -- inline range between two urgent octets": "stream::inline_tests::inline_16",
    "StreamTcpInlineTest17 -- inline retransmission over two urgent octets": "stream::inline_tests::inline_17",
    "StreamTcpInlineTest18 -- inline rewrite between two urgent octets": "stream::inline_tests::inline_18",
    "StreamTcpInlineTest19 -- inline urgent pointer at a delivered octet": "stream::inline_tests::inline_19",
    "DecodeIPV4DefragTest01": "fragment::legacy::ipv4_defrag_01",
    "DecodeIPV4DefragTest02": "fragment::legacy::ipv4_defrag_02",
    "DecodeIPV4DefragTest03": "fragment::legacy::ipv4_defrag_03",
    "DecodeIPV6FragTest01": "fragment::legacy::ipv6_fragment_01",
    "DecodeIPV6RouteTest01": "fragment::legacy::ipv6_route_01",
    "DecodeIPV6HopTest01": "fragment::legacy::ipv6_hop_01",
    "DecodeIPV6PktTooSmallTest01": "fragment::legacy::ipv6_packet_too_small_01",
    "StreamTcpSackTest01 -- Insertion": "stream_size::sack::tests::selective_ack_01",
    "StreamTcpSackTest02 -- Insertion": "stream_size::sack::tests::selective_ack_02",
    "StreamTcpSackTest03 -- Insertion": "stream_size::sack::tests::selective_ack_03",
    "StreamTcpSackTest04 -- Insertion": "stream_size::sack::tests::selective_ack_04",
    "StreamTcpSackTest05 -- Insertion": "stream_size::sack::tests::selective_ack_05",
    "StreamTcpSackTest06 -- Insertion": "stream_size::sack::tests::selective_ack_06",
    "StreamTcpSackTest07 -- Pruning": "stream_size::sack::tests::selective_ack_07",
    "StreamTcpSackTest08 -- Pruning": "stream_size::sack::tests::selective_ack_08",
    "StreamTcpSackTest09 -- Pruning": "stream_size::sack::tests::selective_ack_09",
    "StreamTcpSackTest10 -- Pruning": "stream_size::sack::tests::selective_ack_10",
    "StreamTcpSackTest11 -- Insertion && Pruning": "stream_size::sack::tests::selective_ack_11",
    "StreamTcpSackTest12 -- Insertion && Pruning": "stream_size::sack::tests::selective_ack_12",
    "StreamTcpSackTest13 -- Insertion out of window": "stream_size::sack::tests::selective_ack_13",
    "StreamTcpSackTest14 -- Insertion out of window": "stream_size::sack::tests::selective_ack_14",
    "SCTPDecodeValidInitTest01": "sctp::legacy::decode_valid_init_01",
    "SCTPDecodePktTooSmallTest02": "sctp::legacy::decode_pkt_too_small_02",
    "SCTPDecodeChunkTooSmallTest03": "sctp::legacy::decode_chunk_too_small_03",
    "SCTPDecodeChunkLenInvalidTest04": "sctp::legacy::decode_chunk_len_invalid_04",
    "SCTPDecodeInitNonZeroVtagTest05": "sctp::legacy::decode_init_non_zero_vtag_05",
    "SCTPDecodeMultiChunkTest06": "sctp::legacy::decode_multi_chunk_06",
    "SCTPDecodeInitNotAloneTest07": "sctp::legacy::decode_init_not_alone_07",
    "SCTPDecodeDataPayloadTest08": "sctp::legacy::decode_data_payload_08",
    "SCTPDecodeNoDataPayloadTest09": "sctp::legacy::decode_no_data_payload_09",
    "SCTPDecodeDataOffsetTest10": "sctp::legacy::decode_data_offset_10",
    "SCTPDecodeMultiDataTest11": "sctp::legacy::decode_multi_data_11",
    "SCTPDecodeSmallDataChunkTest12": "sctp::legacy::decode_small_data_chunk_12",
    "TCPCalculateValidChecksumtest01": "decode::legacy::tcpv4_valid_checksum",
    "TCPCalculateInvalidChecksumtest02": "decode::legacy::tcpv4_invalid_checksum",
    "TCPV6CalculateValidChecksumtest03": "decode::legacy::tcpv6_valid_checksum",
    "TCPV6CalculateInvalidChecksumtest04": "decode::legacy::tcpv6_invalid_checksum",
    "TCPGetWscaleTest01": "decode::legacy::window_scale_01",
    "TCPGetWscaleTest02": "decode::legacy::window_scale_02",
    "TCPGetWscaleTest03": "decode::legacy::window_scale_03",
    "TCPGetSackTest01": "decode::legacy::selective_acknowledgements",
    "UDPV4CalculateValidChecksumtest01": "decode::legacy::udpv4_valid_checksum",
    "UDPV4CalculateInvalidChecksumtest02": "decode::legacy::udpv4_invalid_checksum",
    "UDPV6CalculateValidChecksumtest03": "decode::legacy::udpv6_valid_checksum",
    "UDPV6CalculateInvalidChecksumtest04": "decode::legacy::udpv6_invalid_checksum",
    "DecodeCHDLCTest01": "decode::link::legacy::chdlctest01",
    "DecodeESPTest01": "decode::link::legacy::esptest01",
    "DecodeESPTest02": "decode::link::legacy::esptest02",
    "DecodeESPTest03": "decode::link::legacy::esptest03",
    "DecodeESPTest04": "decode::link::legacy::esptest04",
    "DecodeETagTest01": "decode::link::legacy::etag_test01",
    "DecodeETagTest02": "decode::link::legacy::etag_test02",
    "DecodeETagTest03": "decode::link::legacy::etag_test03",
    "DecodeEthernetTest01": "decode::link::legacy::ethernet01",
    "DecodeEthernetTestDceNextTooSmall": "decode::link::legacy::ethernet_dce_next_too_small",
    "DecodeEthernetTestDceTooSmall": "decode::link::legacy::ethernet_dce_too_small",
    "DecodeGREtest01": "decode::link::legacy::gre_test01",
    "DecodeGREtest02": "decode::link::legacy::gre_test02",
    "DecodeGREtest03": "decode::link::legacy::gre_test03",
    "DecodeEthernetTestIPv4Opt": "decode::link::legacy::ethernet_ipv4opt",
    "DecodeMPLSTestHeaderTooSmall": "decode::link::legacy::mpls_header_too_small",
    "DecodeMPLSTestPacketTooSmall": "decode::link::legacy::mpls_packet_too_small",
    "DecodeMPLSTestBadLabelRouterAlert": "decode::link::legacy::mpls_bad_label_router_alert",
    "DecodeMPLSTestBadLabelImplicitNull": "decode::link::legacy::mpls_bad_label_implicit_null",
    "DecodeMPLSTestBadLabelReserved": "decode::link::legacy::mpls_bad_label_reserved",
    "DecodeMPLSTestUnknownPayloadType": "decode::link::legacy::mpls_unknown_payload_type",
    "DecodeNSHTestHeaderTooSmall": "decode::link::legacy::nsh_header_too_small",
    "DecodeNSHTestUnsupportedVersion": "decode::link::legacy::nsh_unsupported_version",
    "DecodeNSHTestPacketTooSmall": "decode::link::legacy::nsh_packet_too_small",
    "DecodeNSHTestReservedType": "decode::link::legacy::nsh_reserved_type",
    "DecodeNSHTestInvalidType": "decode::link::legacy::nsh_invalid_type",
    "DecodeNSHTestUnsupportedType": "decode::link::legacy::nsh_unsupported_type",
    "DecodeNSHTestUnknownPayload": "decode::link::legacy::nsh_unknown_payload",
    "DecodeRawTest01": "decode::link::legacy::raw_test01",
    "DecodeRawTest02": "decode::link::legacy::raw_test02",
    "DecodeRawTest03": "decode::link::legacy::raw_test03",
    "DecodeVLANtest01": "decode::link::legacy::vlan_test01",
    "DecodeVLANtest02": "decode::link::legacy::vlan_test02",
    "DecodeVLANtest03": "decode::link::legacy::vlan_test03",
    "DecodeVLANtest04": "decode::link::legacy::vlan_test04",
    "DecodeVNTagtest01": "decode::link::legacy::vntag_test01",
    "DecodeVNTagtest02": "decode::link::legacy::vntag_test02",
    "DecodeVNTagtest03": "decode::link::legacy::vntag_test03",
    "DecodePPPtest01": "decode::ppp::legacy::raw_01",
    "DecodePPPtest02": "decode::ppp::legacy::raw_02",
    "DecodePPPtest03": "decode::ppp::legacy::raw_03",
    "DecodePPPtest04": "decode::ppp::legacy::raw_04",
    "DecodePPPOEtest01": "decode::ppp::legacy::pppoe_01",
    "DecodePPPOEtest02": "decode::ppp::legacy::pppoe_02",
    "DecodePPPOEtest03": "decode::ppp::legacy::pppoe_03",
    "DecodePPPOEtest04": "decode::ppp::legacy::pppoe_04",
    "DecodePPPOEtest05": "decode::ppp::legacy::pppoe_05",
    "DecodePPPOEtest06": "decode::ppp::legacy::pppoe_06",
    "DecodePPPOEtest07": "decode::ppp::legacy::pppoe_07",
    "DecodePPPOEtest08": "decode::ppp::legacy::pppoe_08",
    "DecodePPPOEtest09": "decode::ppp::legacy::pppoe_09",
    "DecodePPPOEtest10": "decode::ppp::legacy::pppoe_10",
    "DecodePPPOEtest11": "decode::ppp::legacy::pppoe_11",
    "DecodePPPOEtest12": "decode::ppp::legacy::pppoe_12",
    "DecodeVXLANtest01": "overlay::legacy::vxlan_01",
    "DecodeVXLANtest02": "overlay::legacy::vxlan_02",
    "DecodeVXLANtest03": "overlay::legacy::vxlan_03",
    "DecodeVXLANtest04": "overlay::legacy::vxlan_04",
    "DecodeVXLANtest05": "overlay::legacy::vxlan_05",
    "DecodeVXLANtest06": "overlay::legacy::vxlan_06",
    "DecodeVXLANtest07": "overlay::legacy::vxlan_07",
    "DecodeGeneveTest01 -- Ethernet+IPv6 DHCP Request": "overlay::legacy::geneve_01",
    "DecodeGeneveTest02 -- IPv4 DNS Request": "overlay::legacy::geneve_02",
    "DecodeGeneveTest03 -- VLAN+IPv4 DNS Request": "overlay::legacy::geneve_03",
    "DecodeGeneveTest04 -- Non-standard port configuration": "overlay::legacy::geneve_04",
    "DecodeGeneveTest05 -- Inconsistent Geneve hdr option lens": "overlay::legacy::geneve_05",
    "DecodeICMPV4test01": "decode::legacy::v4_test_01",
    "DecodeICMPV4test02": "decode::legacy::v4_test_02",
    "DecodeICMPV4test03": "decode::legacy::v4_test_03",
    "DecodeICMPV4test04": "decode::legacy::v4_test_04",
    "DecodeICMPV4test05": "decode::legacy::v4_test_05",
    "ICMPV4CalculateValidChecksumtest05": "decode::legacy::v4_calculate_valid_checksum_05",
    "ICMPV4CalculateInvalidChecksumtest06": "decode::legacy::v4_calculate_invalid_checksum_06",
    "DecodeICMPV4InvalidType": "decode::legacy::v4_invalid_type",
    "DecodeICMPV4test08": "decode::legacy::v4_test_08",
    "DecodeICMPV4EmbOpts": "decode::legacy::v4_emb_opts",
    "DecodeICMPV4test09": "decode::legacy::v4_test_09",
    "ICMPV6CalculateValidChecksumtest01": "decode::legacy::v6_calculate_valid_checksum_01",
    "ICMPV6CalculateInvalidChecksumtest02": "decode::legacy::v6_calculate_invalid_checksum_02",
    "ICMPV6ParamProbTest01 (Valid)": "decode::legacy::v6_param_prob_test_01",
    "ICMPV6DestUnreachTest01 (Valid)": "decode::legacy::v6_dest_unreach_test_01",
    "ICMPV6PktTooBigTest01 (Valid)": "decode::legacy::v6_pkt_too_big_test_01",
    "ICMPV6TimeExceedTest01 (Valid)": "decode::legacy::v6_time_exceed_test_01",
    "ICMPV6EchoReqTest01 (Valid)": "decode::legacy::v6_echo_req_test_01",
    "ICMPV6EchoRepTest01 (Valid)": "decode::legacy::v6_echo_rep_test_01",
    "ICMPV6ParamProbTest02 (Invalid)": "decode::legacy::v6_param_prob_test_02",
    "ICMPV6DestUnreachTest02 (Invalid)": "decode::legacy::v6_dest_unreach_test_02",
    "ICMPV6PktTooBigTest02 (Invalid)": "decode::legacy::v6_pkt_too_big_test_02",
    "ICMPV6TimeExceedTest02 (Invalid)": "decode::legacy::v6_time_exceed_test_02",
    "ICMPV6EchoReqTest02 (Invalid)": "decode::legacy::v6_echo_req_test_02",
    "ICMPV6EchoRepTest02 (Invalid)": "decode::legacy::v6_echo_rep_test_02",
    "ICMPV6PayloadTest01": "decode::legacy::v6_payload_test_01",
    "ICMPV6RouterSolicitTestKnownCode": "decode::legacy::v6_router_solicit_test_known_code",
    "ICMPV6RouterSolicitTestUnknownCode": "decode::legacy::v6_router_solicit_test_unknown_code",
    "ICMPV6RouterAdvertTestKnownCode": "decode::legacy::v6_router_advert_test_known_code",
    "ICMPV6RouterAdvertTestUnknownCode": "decode::legacy::v6_router_advert_test_unknown_code",
    "ICMPV6NeighbourSolicitTestKnownCode": "decode::legacy::v6_neighbour_solicit_test_known_code",
    "ICMPV6NeighbourSolicitTestUnknownCode": "decode::legacy::v6_neighbour_solicit_test_unknown_code",
    "ICMPV6NeighbourAdvertTestKnownCode": "decode::legacy::v6_neighbour_advert_test_known_code",
    "ICMPV6NeighbourAdvertTestUnknownCode": "decode::legacy::v6_neighbour_advert_test_unknown_code",
    "ICMPV6RedirectTestKnownCode": "decode::legacy::v6_redirect_test_known_code",
    "ICMPV6RedirectTestUnknownCode": "decode::legacy::v6_redirect_test_unknown_code",
    "ICMPV6CalculateValidChecksumWithFCS": "decode::legacy::v6_calculate_valid_checksum_with_fcs",
    "DecodeIPV4OptionsNONETest01": "decoder_events::legacy::option_none_01",
    "DecodeIPV4OptionsEOLTest01": "decoder_events::legacy::option_eol_01",
    "DecodeIPV4OptionsNOPTest01": "decoder_events::legacy::option_nop_01",
    "DecodeIPV4OptionsRRTest01": "decoder_events::legacy::option_rr_01",
    "DecodeIPV4OptionsRRTest02": "decoder_events::legacy::option_rr_02",
    "DecodeIPV4OptionsRRTest03": "decoder_events::legacy::option_rr_03",
    "DecodeIPV4OptionsRRTest04": "decoder_events::legacy::option_rr_04",
    "DecodeIPV4OptionsQSTest01": "decoder_events::legacy::option_qs_01",
    "DecodeIPV4OptionsQSTest02": "decoder_events::legacy::option_qs_02",
    "DecodeIPV4OptionsTSTest01": "decoder_events::legacy::option_ts_01",
    "DecodeIPV4OptionsTSTest02": "decoder_events::legacy::option_ts_02",
    "DecodeIPV4OptionsTSTest03": "decoder_events::legacy::option_ts_03",
    "DecodeIPV4OptionsTSTest04": "decoder_events::legacy::option_ts_04",
    "DecodeIPV4OptionsSECTest01": "decoder_events::legacy::option_sec_01",
    "DecodeIPV4OptionsSECTest02": "decoder_events::legacy::option_sec_02",
    "DecodeIPV4OptionsESECTest01": "decoder_events::legacy::option_esec_01",
    "DecodeIPV4OptionsESECTest02": "decoder_events::legacy::option_esec_02",
    "DecodeIPV4OptionsLSRRTest01": "decoder_events::legacy::option_lsrr_01",
    "DecodeIPV4OptionsLSRRTest02": "decoder_events::legacy::option_lsrr_02",
    "DecodeIPV4OptionsLSRRTest03": "decoder_events::legacy::option_lsrr_03",
    "DecodeIPV4OptionsLSRRTest04": "decoder_events::legacy::option_lsrr_04",
    "DecodeIPV4OptionsCIPSOTest01": "decoder_events::legacy::option_cipso_01",
    "DecodeIPV4OptionsSIDTest01": "decoder_events::legacy::option_sid_01",
    "DecodeIPV4OptionsSIDTest02": "decoder_events::legacy::option_sid_02",
    "DecodeIPV4OptionsSSRRTest01": "decoder_events::legacy::option_ssrr_01",
    "DecodeIPV4OptionsSSRRTest02": "decoder_events::legacy::option_ssrr_02",
    "DecodeIPV4OptionsSSRRTest03": "decoder_events::legacy::option_ssrr_03",
    "DecodeIPV4OptionsSSRRTest04": "decoder_events::legacy::option_ssrr_04",
    "DecodeIPV4OptionsRTRALTTest01": "decoder_events::legacy::option_rtralt_01",
    "DecodeIPV4OptionsRTRALTTest02": "decoder_events::legacy::option_rtralt_02",
    "IPV4CalculateValidChecksumtest01": "decoder_events::legacy::checksum_valid",
    "IPV4CalculateInvalidChecksumtest02": "decoder_events::legacy::checksum_invalid",
    "IpOptsTestParse01": "decoder_events::legacy::ipopts_parse01",
    "IpOptsTestParse02": "decoder_events::legacy::ipopts_parse02",
    "IpOptsTestParse03": "decoder_events::legacy::ipopts_parse03",
    "IpOptsTestParse04": "decoder_events::legacy::ipopts_parse04",
    "IpOptsTestParse05": "decoder_events::legacy::ipopts_parse05",
    "IpOptsTestAny": "decoder_events::legacy::ipopts_any",
    "IpOptsTestAnyIPv6": "decoder_events::legacy::ipopts_anyipv6",
    "DetectDetectionFilterDistinctBoundaryNoAlert": "threshold::legacy::distinct_boundary_no_alert",
    "DetectDetectionFilterDistinctWindowReset": "threshold::legacy::distinct_window_reset",
    "DetectDetectionFilterDistinctAllocFailFallback": "threshold::legacy::distinct_alloc_fail_fallback",
    "DetectDetectionFilterUniqueOnProtoValidationFail": "threshold::legacy::unique_on_proto_validation_fail",
    "DetectDetectionFilterDistinctBitmapMemuseTracking": "threshold::legacy::distinct_bitmap_memuse_tracking",
    "DetectDetectionFilterDistinctAllocFailCounter": "threshold::legacy::distinct_alloc_fail_counter",
    "DetectDetectionFilterDistinctMultipleTrackers": "threshold::legacy::distinct_multiple_trackers",
    "DetectDetectionFilterDistinctBitmapExpiry": "threshold::legacy::distinct_bitmap_expiry",
    "DetectThresholdTestSig1": "threshold::legacy::threshold_sig_01",
    "DetectThresholdTestSig2": "threshold::legacy::threshold_sig_02",
    "DetectThresholdTestSig3": "threshold::legacy::threshold_sig_03",
    "DetectThresholdTestSig4": "threshold::legacy::threshold_sig_04",
    "DetectThresholdTestSig5": "threshold::legacy::threshold_sig_05",
    "DetectThresholdTestSig6Ticks": "threshold::legacy::threshold_sig_06",
    "DetectThresholdTestSig7": "threshold::legacy::threshold_sig_07",
    "DetectThresholdTestSig8": "threshold::legacy::threshold_sig_08",
    "DetectThresholdTestSig9": "threshold::legacy::threshold_sig_09",
    "DetectThresholdTestSig10": "threshold::legacy::threshold_sig_10",
    "DetectThresholdTestSig11": "threshold::legacy::threshold_sig_11",
    "DetectThresholdTestSig12": "threshold::legacy::threshold_sig_12",
    "DetectThresholdTestSig13": "threshold::legacy::threshold_sig_13",
    "DetectThresholdTestSig14": "threshold::legacy::threshold_sig_14",
    "DetectDetectionFilterTestSig1": "threshold::legacy::detection_sig_01",
    "DetectDetectionFilterTestSig2": "threshold::legacy::detection_sig_02",
    "DetectDetectionFilterTestSig3": "threshold::legacy::detection_sig_03",
    "SCThresholdConfTest01": "threshold::legacy::config_01",
    "SCThresholdConfTest02": "threshold::legacy::config_02",
    "SCThresholdConfTest03": "threshold::legacy::config_03",
    "SCThresholdConfTest04": "threshold::legacy::config_04",
    "SCThresholdConfTest05": "threshold::legacy::config_05",
    "SCThresholdConfTest06": "threshold::legacy::config_06",
    "SCThresholdConfTest07": "threshold::legacy::config_07",
    "SCThresholdConfTest08": "threshold::legacy::config_08",
    "SCThresholdConfTest09 - rate_filter": "threshold::legacy::config_09",
    "SCThresholdConfTest10 - rate_filter": "threshold::legacy::config_10",
    "SCThresholdConfTest11 - event_filter": "threshold::legacy::config_11",
    "SCThresholdConfTest12 - event_filter": "threshold::legacy::config_12",
    "SCThresholdConfTest13": "threshold::legacy::config_13",
    "SCThresholdConfTest14 - suppress": "threshold::legacy::config_14",
    "SCThresholdConfTest15 - suppress drop": "threshold::legacy::config_15",
    "SCThresholdConfTest16 - suppress drop": "threshold::legacy::config_16",
    "SCThresholdConfTest17 - suppress drop": "threshold::legacy::config_17",
    "SCThresholdConfTest18 - suppress parsing": "threshold::legacy::config_18",
    "SCThresholdConfTest19 - suppress parsing": "threshold::legacy::config_19",
    "SCThresholdConfTest20 - suppress parsing": "threshold::legacy::config_20",
    "SCThresholdConfTest21 - suppress parsing": "threshold::legacy::config_21",
    "SCThresholdConfTest22 - rate_filter by_both": "threshold::legacy::config_22",
    "SCThresholdConfTest23 - rate_filter by_both opposite": "threshold::legacy::config_23",
    "SCThresholdConfTest24 - rate_filter timeout expiry": "threshold::legacy::config_24",
    "SCThresholdConfTest25 - rate_filter timeout in window": "threshold::legacy::config_25",
    "SCThresholdConfTest26 - rate_filter timeout sub-second": "threshold::legacy::config_26",
    "FlowRateTest01": "flow::rate::legacy::rate_01",
    "FlowRateTest02": "flow::rate::legacy::rate_02",
    "FlowRateTest03": "flow::rate::legacy::rate_03",
    "FlowRateTest04": "flow::rate::legacy::rate_04",
    "FlowRateTest05": "flow::rate::legacy::rate_05",
    "FlowRateTest06": "flow::rate::legacy::rate_06",
    "FlowRateTest07": "flow::rate::legacy::rate_07",
    "ThresholdTestParse01": "threshold::legacy::threshold_parse_01",
    "ThresholdTestParseByFlow01": "threshold::legacy::threshold_parse_byflow01",
    "ThresholdTestParse02": "threshold::legacy::threshold_parse_02",
    "ThresholdTestParse03": "threshold::legacy::threshold_parse_03",
    "ThresholdTestParse04": "threshold::legacy::threshold_parse_04",
    "ThresholdTestParse05": "threshold::legacy::threshold_parse_05",
    "ThresholdTestParse06": "threshold::legacy::threshold_parse_06",
    "ThresholdTestParse07": "threshold::legacy::threshold_parse_07",
    "ThresholdTestParse08": "threshold::legacy::threshold_parse_08",
    "DetectDetectionFilterTestParse01": "threshold::legacy::detection_parse_01",
    "DetectDetectionFilterTestParse02": "threshold::legacy::detection_parse_02",
    "DetectDetectionFilterTestParse03": "threshold::legacy::detection_parse_03",
    "DetectDetectionFilterTestParse04": "threshold::legacy::detection_parse_04",
    "DetectDetectionFilterTestParse05": "threshold::legacy::detection_parse_05",
    "DetectDetectionFilterTestParse06": "threshold::legacy::detection_parse_06",
    "DetectDetectionFilterTestParseUnique01": "threshold::legacy::detection_parse_unique01",
    "SSHParserTest28 - failure freezes the failing direction at its state": "ssh::legacy::parser28",
    "SSHParserTest29 - stash and fragment deliveries mark the tx updated": "ssh::legacy::parser29",
    "SSHParserTest30 - long-banner continuation failure freezes at kex": "ssh::legacy::parser30",
    "SSHParserTest31 - failed flow admits the eve log condition": "ssh::legacy::parser31",
    "SSHParserTest32 - banner continuation marks the tx updated at parse entry": "ssh::legacy::parser32",
    "SSHParserTest33 - failed peer does not arm no-inspection": "ssh::legacy::parser33",
    "SSHParserTest34 - failure ends the flow's app-layer parsing (engine path)": "ssh::legacy::parser34",
    "SSHParserTest35 - split NewKeys arms the no-inspection/bypass flags": "ssh::legacy::parser35",
    "SSHParserTest01 - ToServer": "ssh::legacy::parser01",
    "SSHParserTest02 - ToServer": "ssh::legacy::parser02",
    "SSHParserTest03 - ToServer": "ssh::legacy::parser03",
    "SSHParserTest04 - ToClient": "ssh::legacy::parser04",
    "SSHParserTest05 - ToClient": "ssh::legacy::parser05",
    "SSHParserTest06 - ToClient": "ssh::legacy::parser06",
    "SSHParserTest07 - ToServer 2 chunks": "ssh::legacy::parser07",
    "SSHParserTest08 - ToServer 3 chunks": "ssh::legacy::parser08",
    "SSHParserTest09 - ToClient 2 chunks": "ssh::legacy::parser09",
    "SSHParserTest10 - ToClient 3 chunks": "ssh::legacy::parser10",
    "SSHParserTest11 - ToClient 4 chunks": "ssh::legacy::parser11",
    "SSHParserTest12 - ToClient 4 chunks": "ssh::legacy::parser12",
    "SSHParserTest13 - ToClient 4 chunks": "ssh::legacy::parser13",
    "SSHParserTest14 - ToClient 4 chunks": "ssh::legacy::parser14",
    "SSHParserTest15": "ssh::legacy::parser15",
    "SSHParserTest16": "ssh::legacy::parser16",
    "SSHParserTest17": "ssh::legacy::parser17",
    "SSHParserTest18": "ssh::legacy::parser18",
    "SSHParserTest19": "ssh::legacy::parser19",
    "SSHParserTest20": "ssh::legacy::parser20",
    "SSHParserTest21": "ssh::legacy::parser21",
    "SSHParserTest22": "ssh::legacy::parser22",
    "SSHParserTest23": "ssh::legacy::parser23",
    "SSHParserTest24": "ssh::legacy::parser24",
    "SSHParserTest25": "ssh::legacy::parser25",
    "SSHParserTest26 - State name table": "ssh::legacy::parser26",
    "SSHParserTest27 - Per-direction session state": "ssh::legacy::parser27",
    "DetectICodeParseTest01": "rules::legacy::packet::icodeparse01",
    "DetectICodeParseTest02": "rules::legacy::packet::icodeparse02",
    "DetectICodeParseTest03": "rules::legacy::packet::icodeparse03",
    "DetectICodeParseTest04": "rules::legacy::packet::icodeparse04",
    "DetectICodeParseTest05": "rules::legacy::packet::icodeparse05",
    "DetectICodeParseTest06": "rules::legacy::packet::icodeparse06",
    "DetectICodeParseTest07": "rules::legacy::packet::icodeparse07",
    "DetectICodeParseTest08": "rules::legacy::packet::icodeparse08",
    "DetectICodeParseTest09": "rules::legacy::packet::icodeparse09",
    "DetectICodeMatchTest01": "rules::legacy::packet::icodematch01",
    "DetectITypeParseTest01": "rules::legacy::packet::itypeparse01",
    "DetectITypeParseTest02": "rules::legacy::packet::itypeparse02",
    "DetectITypeParseTest03": "rules::legacy::packet::itypeparse03",
    "DetectITypeParseTest04": "rules::legacy::packet::itypeparse04",
    "DetectITypeParseTest05": "rules::legacy::packet::itypeparse05",
    "DetectITypeParseTest06": "rules::legacy::packet::itypeparse06",
    "DetectITypeParseTest07": "rules::legacy::packet::itypeparse07",
    "DetectITypeParseTest08": "rules::legacy::packet::itypeparse08",
    "DetectTcpSessionTest01": "rules::legacy::packet::tcpsession01",
    "DetectTcpSessionTest02": "rules::legacy::packet::tcpsession02",
    "DetectTcpSessionTest03": "rules::legacy::packet::tcpsession03",
    "DetectTcpSessionTest04": "rules::legacy::packet::tcpsession04",
    "DetectTcpSessionTest05": "rules::legacy::packet::tcpsession05",
    "DetectTcpSessionTest06": "rules::legacy::packet::tcpsession06",
    "DetectTcpSessionTest07": "rules::legacy::packet::tcpsession07",
    "DetectTcpSessionTest08": "rules::legacy::packet::tcpsession08",
    "DetectTcpSessionTest09": "rules::legacy::packet::tcpsession09",
    "DetectTcpSessionTest10": "rules::legacy::packet::tcpsession10",
    "DetectTcpSessionMatchExhaustive": "rules::legacy::packet::tcpsessionmatchexhaustive",
    "DetectTosTest01": "rules::legacy::packet::tos01",
    "DetectTosTest02": "rules::legacy::packet::tos02",
    "DetectTosTest04": "rules::legacy::packet::tos04",
    "DetectTosTest05": "rules::legacy::packet::tos05",
    "DetectTosTest06": "rules::legacy::packet::tos06",
    "DetectTosTest07": "rules::legacy::packet::tos07",
    "DetectTosTest08": "rules::legacy::packet::tos08",
    "DetectTosTest09": "rules::legacy::packet::tos09",
    "DetectTosTest10": "rules::legacy::packet::tos10",
    "DetectTosTest12": "rules::legacy::packet::tos12",
    "FlagsTestParse03": "rules::legacy::packet::flagsparse03",
    "FlagsTestParse04": "rules::legacy::packet::flagsparse04",
    "FlagsTestParse05": "rules::legacy::packet::flagsparse05",
    "FlagsTestParse06": "rules::legacy::packet::flagsparse06",
    "FlagsTestParse07": "rules::legacy::packet::flagsparse07",
    "FlagsTestParse08": "rules::legacy::packet::flagsparse08",
    "FlagsTestParse09": "rules::legacy::packet::flagsparse09",
    "FlagsTestParse10": "rules::legacy::packet::flagsparse10",
    "FlagsTestParse11": "rules::legacy::packet::flagsparse11",
    "FlagsTestParse12": "rules::legacy::packet::flagsparse12",
    "FlagsTestParse15": "rules::legacy::packet::flagsparse15",
    "FlagsTestParse16": "rules::legacy::packet::flagsparse16",
    "FlagsTestParse17": "rules::legacy::packet::flagsparse17",
    "DetectFwLteCoverageTest01": "firewall::legacy::lte_coverage01",
    "DetectFwLteCoverageTest02": "firewall::legacy::lte_coverage02",
    "DetectFwLteCoverageTest03": "firewall::legacy::lte_coverage03",
    "MemcmpTest01": "rules::legacy::memcmp::memcmp01",
    "MemcmpTest02": "rules::legacy::memcmp::memcmp02",
    "MemcmpTest03": "rules::legacy::memcmp::memcmp03",
    "MemcmpTest04": "rules::legacy::memcmp::memcmp04",
    "MemcmpTest05": "rules::legacy::memcmp::memcmp05",
    "MemcmpTest06": "rules::legacy::memcmp::memcmp06",
    "MemcmpTest07": "rules::legacy::memcmp::memcmp07",
    "MemcmpTest08": "rules::legacy::memcmp::memcmp08",
    "MemcmpTest09": "rules::legacy::memcmp::memcmp09",
    "MemcmpTest10": "rules::legacy::memcmp::memcmp10",
    "MemcmpTest11": "rules::legacy::memcmp::memcmp11",
    "MemcmpTest12": "rules::legacy::memcmp::memcmp12",
    "MemcmpTest13": "rules::legacy::memcmp::memcmp13",
    "MemcmpTest14": "rules::legacy::memcmp::memcmp14",
    "MemcmpTest15": "rules::legacy::memcmp::memcmp15",
    "MemcmpTest16": "rules::legacy::memcmp::memcmp16",
    "MemcmpTest17": "rules::legacy::memcmp::memcmp17",
    "MemcmpTest18": "rules::legacy::memcmp::memcmp18",
    "DetectAddressIPv4TestAddressCmp01": "header::ranges::legacy::ipv4testaddresscmp01",
    "DetectAddressIPv4IsCompleteIPSpace02": "header::ranges::legacy::ipv4iscompleteipspace02",
    "DetectAddressIPv4IsCompleteIPSpace03": "header::ranges::legacy::ipv4iscompleteipspace03",
    "DetectAddressIPv4IsCompleteIPSpace04": "header::ranges::legacy::ipv4iscompleteipspace04",
    "DetectAddressIPv4CutNot05": "header::ranges::legacy::ipv4cutnot05",
    "DetectAddressIPv4CutNot06": "header::ranges::legacy::ipv4cutnot06",
    "DetectAddressIPv4CutNot07": "header::ranges::legacy::ipv4cutnot07",
    "DetectAddressIPv4CutNot08": "header::ranges::legacy::ipv4cutnot08",
    "DetectAddressIPv4CutNot09": "header::ranges::legacy::ipv4cutnot09",
    "DetectAddressYamlParsing01": "rules::legacy::iponly::yamlparsing01",
    "DetectAddressYamlParsing02": "rules::legacy::iponly::yamlparsing02",
    "DetectAddressYamlParsing03": "rules::legacy::iponly::yamlparsing03",
    "DetectAddressYamlParsing04": "rules::legacy::iponly::yamlparsing04",
    "IPOnlyTestSig01": "rules::legacy::iponly::sig01",
    "IPOnlyTestSig02": "rules::legacy::iponly::sig02",
    "IPOnlyTestSig03": "rules::legacy::iponly::sig03",
    "IPOnlyTestSig04": "header::ranges::legacy::sig04",
    "IPOnlyTestSig05": "rules::legacy::iponly::sig05",
    "IPOnlyTestSig06": "rules::legacy::iponly::sig06",
    "IPOnlyTestSig08": "rules::legacy::iponly::sig08",
    "IPOnlyTestSig09": "rules::legacy::iponly::sig09",
    "IPOnlyTestSig10": "rules::legacy::iponly::sig10",
    "IPOnlyTestSig12": "rules::legacy::iponly::sig12",
    "IPOnlyTestSig13": "rules::legacy::iponly::sig13",
    "IPOnlyTestSig14": "rules::legacy::iponly::sig14",
    "IPOnlyTestSig15": "rules::legacy::iponly::sig15",
    "IPOnlyTestSig16": "rules::legacy::iponly::sig16",
    "IPOnlyTestSig17": "rules::legacy::iponly::sig17",
    "IPOnlyTestSig18": "rules::legacy::iponly::sig18",
    "IPOnlyTestBug5066v1": "rules::legacy::iponly::bug5066v1",
    "IPOnlyTestBug5066v2": "header::ranges::legacy::bug5066v2",
    "IPOnlyTestBug5066v3": "header::ranges::legacy::bug5066v3",
    "IPOnlyTestBug5066v4": "header::ranges::legacy::bug5066v4",
    "IPOnlyTestBug5066v5": "header::ranges::legacy::bug5066v5",
    "IPOnlyTestBug5168v1": "header::ranges::legacy::bug5168v1",
    "IPOnlyTestBug5168v2": "header::ranges::legacy::bug5168v2",
    "SigTest40NoPacketInspection01": "rules::legacy::actions::sig_40nopacketinspection01",
    "SigTest40NoPayloadInspection02": "rules::legacy::actions::sig_40nopayloadinspection02",
    "SigTestMemory01": "rules::legacy::actions::sig_memory01",
    "SigTestMemory02": "rules::legacy::actions::sig_memory02",
    "SigTestMemory03": "rules::legacy::actions::sig_memory03",
    "SigTestWithinReal01": "rules::legacy::actions::sig_withinreal01",
    "SigTestDetectAlertCounter": "rules::legacy::actions::sig_detectalertcounter",
    "SigTestDropFlow01": "rules::legacy::actions::sig_dropflow01",
    "SigTestDropFlow02": "rules::legacy::actions::sig_dropflow02",
    "SigTestDropFlow03": "rules::legacy::actions::sig_dropflow03",
    "SigTestPorts01": "rules::legacy::actions::sig_ports01",
    "SigTest24IPV4Keyword": "rules::legacy::checksum::case24",
    "SigTest25NegativeIPV4Keyword": "rules::legacy::checksum::case25",
    "SigTest26TCPV4Keyword": "rules::legacy::checksum::case26",
    "SigTest26TCPV4AndNegativeIPV4Keyword": "rules::legacy::checksum::case26_and_invalid_ipv4",
    "SigTest26TCPV4AndIPV4Keyword": "rules::legacy::checksum::case26_and_ipv4",
    "SigTest27NegativeTCPV4Keyword": "rules::legacy::checksum::case27",
    "SigTest28TCPV6Keyword": "rules::legacy::checksum::case28",
    "SigTest29NegativeTCPV6Keyword": "rules::legacy::checksum::case29",
    "SigTest30UDPV4Keyword": "rules::legacy::checksum::case30",
    "SigTest31NegativeUDPV4Keyword": "rules::legacy::checksum::case31",
    "SigTest32UDPV6Keyword": "rules::legacy::checksum::case32",
    "SigTest33NegativeUDPV6Keyword": "rules::legacy::checksum::case33",
    "SigTest34ICMPV4Keyword": "rules::legacy::checksum::case34",
    "SigTest35NegativeICMPV4Keyword": "rules::legacy::checksum::case35",
    "SigTest36ContentAndIsdataatKeywords01": "rules::legacy::checksum::case36",
    "SigTest37ContentAndIsdataatKeywords02": "rules::legacy::checksum::case37",
    "SigTest38 -- byte_test test (1)": "rules::legacy::checksum::case38",
    "SigTest39 -- byte_jump test (2)": "rules::legacy::checksum::case39",
    "SigTest01": "rules::legacy::signatures::sig01",
    "SigTest02 -- Offset/Depth match": "rules::legacy::signatures::sig02",
    "SigTest03 -- offset/depth mismatch": "rules::legacy::signatures::sig03",
    "SigTest04 -- distance/within match": "rules::legacy::signatures::sig04",
    "SigTest05 -- distance/within mismatch": "rules::legacy::signatures::sig05",
    "SigTest06 -- uricontent HTTP/1.1 match test": "rules::legacy::signatures::sig06",
    "SigTest07 -- uricontent HTTP/1.1 mismatch test": "rules::legacy::signatures::sig07",
    "SigTest08 -- uricontent HTTP/1.0 match test": "rules::legacy::signatures::sig08",
    "SigTest09 -- uricontent HTTP/1.0 mismatch test": "rules::legacy::signatures::sig09",
    "SigTest10 -- long content match, longer than pkt": "rules::legacy::signatures::sig10",
    "SigTest11 -- mpm searching": "rules::legacy::signatures::sig11",
    "SigTest12 -- content order matching, normal": "rules::legacy::signatures::sig12",
    "SigTest13 -- content order matching, diff order": "rules::legacy::signatures::sig13",
    "SigTest14 -- content order matching, distance 0": "rules::legacy::signatures::sig14",
    "SigTest15 -- port negation sig (no match)": "rules::legacy::signatures::sig15",
    "SigTest16 -- port negation sig (match)": "rules::legacy::signatures::sig16",
    "SigTest17 -- HTTP Host Pkt var capture": "rules::legacy::signatures::sig17",
    "SigTest18 -- Ftp negation sig test": "rules::legacy::signatures::sig18",
    "SigTest19 -- IP-ONLY test (1)": "rules::legacy::signatures::sig19",
    "SigTest20 -- IP-ONLY test (2)": "rules::legacy::signatures::sig20",
    "SigTest21 -- FLOWBIT test (1)": "rules::legacy::signatures::sig21",
    "SigTest22 -- FLOWBIT test (2)": "rules::legacy::signatures::sig22",
    "SigTest23 -- FLOWBIT test (3)": "rules::legacy::signatures::sig23",
    "SigTestContent01 -- 32 byte pattern": "rules::legacy::signatures::content01",
    "SigTestContent02 -- 32+31 byte pattern": "rules::legacy::signatures::content02",
    "SigTestContent03 -- 32 byte pattern, x2 + distance": "rules::legacy::signatures::content03",
    "SigTestContent04 -- 32 byte pattern, x2 + distance/within": "rules::legacy::signatures::content04",
    "SigTestContent05 -- distance/within": "rules::legacy::signatures::content05",
    "SigTestContent06 -- distance/within ip only": "rules::legacy::signatures::content06",
    "SigTestBug01": "rules::legacy::signatures::bug01",
    "SigTestDepthOffset01": "rules::legacy::signatures::depth_offset",
    **{f"PayloadTestSig{i:02}": f"rules::prefilter::payload::payload{i:02}"
       for i in range(1, 35)},
    **{f"DetectEngineContentInspectionTest{i:02}": f"rules::sequence::payload::inspect{i:02}"
       for i in range(1, 11)},
    "DetectEngineContentInspectionTest11 startswith": "rules::sequence::payload::inspect11",
    "DetectEngineContentInspectionTest12 endswith": "rules::sequence::payload::inspect12",
    "DetectEngineContentInspectionTest13 mix startswith/endswith": "rules::sequence::payload::inspect13",
    "DetectEngineContentInspectionTest14 byte_test negative offset": "rules::sequence::payload::inspect14",
    "DetectEngineContentInspectionTest17 negative distance": "rules::sequence::payload::inspect17",
    "DetectEngineContentInspectionTest18 byte_test string 0 bytes": "rules::sequence::payload::inspect18",
    "DetectEngineContentInspectionTest19 byte_jump string 0 bytes": "rules::sequence::payload::inspect19",
    "DetectEngineContentInspectionTest20 byte_extract string 0 bytes": "rules::sequence::payload::inspect20",
    **{f"DetectPcreParseTest{i:02}": f"rules::legacy::pcre::parse{i:02}"
       for i in (*range(1, 11), *range(15, 30))},
    "DetectPcreParseHttpHost": "rules::legacy::pcre::host",
    "DetectPcreParseCaptureTest": "rules::legacy::pcre::capture",
    "DetectPcreTestSig01": "rules::legacy::pcre::packet01",
    "DetectPcreTxBodyChunksTest01": "http::legacy::pcre_chunks01",
    **{f"DetectPcreTestSig{i:02} -- anchored pcre": f"rules::legacy::pcre::packet{i:02}"
       for i in (2, 3)},
    **{f"DetectPcreTxBodyChunksTest{i:02} -- modifier P, body chunks per tx": f"http::legacy::pcre_chunks{i:02}"
       for i in (2, 3)},
    **{f"DetectTransformPcrexformParseTest{i:02}": f"rules::legacy::pcre::transform{i:02}"
       for i in range(1, 4)},
    **{f"SMTPParserTest{i:02}": f"smtp::legacy::parser{i:02}"
       for i in (*range(1, 7), *range(12, 18))},
    "DetectEngineSMTPFiledataTest02": "rules::legacy::http::smtp_file",
    "DetectFilestoreTest01": "rules::legacy::http::filestore_bypass",
    "DetectFiledataParseTest04": "rules::legacy::http::smtp_file_direction",
    "DetectFilenameSignatureParseTest01": "rules::legacy::http::filename",
    **{f"DetectFilesizeParseTest{i:02}": f"rules::legacy::http::filesize{i:02}" for i in range(1, 6)},
    "DetectFilesizeSetpTest01": "rules::legacy::http::filesize_setup",
    "DetectFiledataHttpClosedFileTest01": "http::legacy::packets::multipart_closed_file",
    **{f"DetectFiledataSwfDecompressAllocTest{i:02}": f"http::swf::tests::alloc{i:02}"
       for i in range(1, 5)},
    **{f"DetectFiledataSwfDecompressFileLengthTest{i:02}": f"http::swf::tests::file_length{i:02}"
       for i in range(1, 3)},
    **{f"DetectFiledataSwfDecompressHeaderTest{i:02}": f"http::swf::tests::header{i:02}"
       for i in range(1, 2)},
    **{f"DetectFiledataSwfDecompressDepthTest{i:02}": f"http::swf::tests::depth{i:02}"
       for i in range(1, 4)},
    "DetectHttpRequestLineTest01": "rules::legacy::http::request_line",
    "DetectHttpResponseLineTest01": "rules::legacy::http::response_line",
    "DetectHTTP2frameTypeParseTest01": "rules::legacy::http::http2_frame_type",
    "DetectHTTP2errorCodeParseTest01": "rules::legacy::http::http2_error_code",
    "DetectHTTP2priorityParseTest01": "rules::legacy::http::http2_priority",
    "DetectHTTP2windowParseTest01": "rules::legacy::http::http2_window",
    "DetectHTTP2settingsParseTest01": "rules::legacy::http::http2_settings",
    "DetectHTTP2sizeUpdateParseTest01": "rules::legacy::http::http2_size_update",
    "DetectHttpHHTest06": "http::legacy::host06_content",
    "DetectHttpHHTest11": "http::legacy::host11_content",
    "DetectHttpHHTest12": "http::legacy::host12_content",
    "DetectHttpHHTest13": "http::legacy::host13_content",
    "DetectHttpHRHTest06": "http::legacy::raw_host06_content",
    "DetectHttpHRHTest11": "http::legacy::raw_host11_content",
    "DetectHttpHRHTest12": "http::legacy::raw_host12_content",
    "DetectHttpHRHTest13": "http::legacy::raw_host13_content",
    **{f"DetectHttpHeaderParserTest{i:02}": f"rules::legacy::http::header_parser{i:02}"
       for i in range(1, 3)},
    **{f"DetectHttpRawHeaderParserTest{i:02}": f"rules::legacy::http::raw_header_parser{i:02}"
       for i in range(1, 3)},
    **{f"DetectHttpClientBodyParserTest{i:02}": f"rules::legacy::http::client_body_parser{i:02}"
       for i in range(1, 3)},
    **{f"DetectHttpServerBodyParserTest{i:02}": f"rules::legacy::http::server_body_parser{i:02}"
       for i in range(1, 3)},
    **{f"DetectHttpMethodTest{i:02}": f"rules::legacy::http::method{i:02}"
       for i in range(1, 6)},
    **{f"DetectHttpUATest{i:02}": f"rules::legacy::http::user_agent{i:02}"
       for i in range(1, 6)},
    **{f"DetectHttpCookieTest{i:02}": f"rules::legacy::http::cookie{i:02}"
       for i in range(1, 3)},
    **{f"DetectHttpHHTest{i:02}": f"rules::legacy::http::host{i:02}"
       for i in (1, 3, 4, 5)},
    **{f"DetectHttpClientBodyTest{i:02}": f"rules::legacy::http::client_body{i:02}"
       for i in (1, 2, 3, 5, *range(22, 37))},
    "DetectHttpHeaderIsdataatParseTest": "rules::legacy::http::header_isdataat",
    "DetectHttpClientBodyIsdataatParseTest": "rules::legacy::http::client_body_isdataat",
    "DetectHttpHHTest05a": "rules::legacy::http::host05a",
    "DetectHttpMethodIsdataatParseTest": "rules::legacy::http::method_isdataat",
    "DetectHttpUriIsdataatParseTest": "rules::legacy::http::uri_isdataat",
    **{f"DetectHttpHeaderTest{i:02}": f"http::legacy::packets::header{i:02}"
       for i in (*range(6, 14), 28, 29, 30)},
    **{f"DetectEngineHttpHeaderTest{i:02}": f"http::legacy::packets::engine_header{i:02}"
       for i in (*range(1, 18), *range(20, 33))},
    **{f"DetectEngineHttpHeaderTest{i:02} -- Trailer": f"http::legacy::packets::engine_header{i:02}"
       for i in range(33, 36)},
    **{f"DetectHttpCookieSigTest{i:02}": f"http::legacy::packets::cookie_sig{i:02}"
       for i in range(1, 10)},
    **{f"DetectEngineHttpCookieTest{i:02}": f"http::legacy::packets::cookie{i:02}"
       for i in range(1, 18)},
    **{f"DetectHttpClientBodyTest{i:02}": f"http::legacy::packets::client_data{i:02}"
       for i in range(6, 16)},
    **{f"DetectHttpServerBodyTest{i:02}": f"http::legacy::packets::response{i:02}"
       for i in range(14, 16)},
    **{f"DetectHttpServerBodyFileDataTest{i:02}": f"http::legacy::packets::file_data{i:02}"
       for i in range(9, 11)},
    **{f"DetectEngineHttpServerBodyFileDataTest{i:02}": f"http::legacy::packets::server_file{i:02}"
       for i in range(3, 4)},
    **{f"DetectHttpHHTest{i:02}": f"http::legacy::packets::host_sig{i:02}"
       for i in (7, 8, 9, 10, 14)},
    **{f"DetectHttpHRHTest{i:02}": f"http::legacy::packets::raw_host_sig{i:02}"
       for i in (7, 8, 9, 10, 14, 37)},
    **{f"DetectHttpUATest{i:02}": f"http::legacy::packets::user_agent_sig{i:02}"
       for i in range(6, 15)},
    **{f"DetectHttpMethodSigTest{i:02}": f"http::legacy::packets::method_sig{i:02}"
       for i in range(1, 5)},
    **{f"DetectEngineHttpRawHeaderTest{i:02}": f"http::legacy::packets::engine_raw_header{i:02}"
       for i in (*range(1, 18), *range(20, 30), 31, 32)},
    **{f"DetectHttpRawHeaderTest{i:02}": f"http::legacy::packets::raw_header{i:02}"
       for i in range(6, 14)},
    **{f"DetectEngineHttpStatCodeTest{i:02}": f"http::legacy::packets::status_code{i:02}"
       for i in range(1, 16)},
    **{f"DetectHttpStatCodeSigTest{i:02}": f"http::legacy::packets::code_sig{i:02}"
       for i in range(1, 5)},
    **{f"DetectHttpStatMsgSigTest{i:02}": f"http::legacy::packets::message_sig{i:02}"
       for i in range(1, 4)},
    **{f"DetectEngineHttpStatMsgTest{i:02}": f"http::legacy::packets::status_msg{i:02}"
       for i in range(1, 16)},
    **{f"DetectEngineHttpClientBodyTest{i:02}": f"http::legacy::client_body{i:02}" for i in range(1, 32)},
    **{f"DetectEngineHttpMethodTest{i:02}": f"http::legacy::method{i:02}" for i in range(1, 18)},
    **{f"DetectEngineHttpServerBodyFileDataTest{i:02}": f"http::legacy::server_file{i:02}" for i in range(1, 30) if i != 3},
    **{f"DetectEngineHttpServerBodyTest{i:02}": f"http::legacy::server_body{i:02}" for i in range(1, 23)},
    **{f"DetectHttpServerBodyFileDataTest{i:02}": f"http::legacy::file_data{i:02}" for i in range(1, 9)},
    **{f"DetectHttpServerBodyTest{i:02}": f"http::legacy::response{i:02}" for i in range(6, 14)},
    **{f"DetectEngineHttpUATest{i:02}": f"http::legacy::user_agent{i:02}" for i in range(1, 18)},
    **{f"DetectEngineHttpHHTest{i:02}": f"http::legacy::host{i:02}" for i in range(1, 26)},
    **{f"DetectEngineHttpHRHTest{i:02}": f"http::legacy::raw_host{i:02}" for i in range(1, 26)},
    **{f"ValidityTestParse{i:02}": f"tls::legacy::validity_parse{i:02}" for i in range(1, 28)},
    **{f"{name}TestDetect01": f"tls::legacy::{name.lower()}_detect01"
       for name in ("Validity", "Valid", "Expired")},
    **{f"DetectTls{field}Test01": f"rules::legacy::tls_{field.lower()}01"
       for field in ("Certs", "Fingerprint", "Issuer", "Serial", "Subject")},
    **{f"DetectTls{field}Test02": f"tls::legacy::{field.lower()}02"
       for field in ("Certs", "Fingerprint", "Issuer", "Serial", "Subject")},
    **{f"DetectTlsVersionTestParse{i:02}": f"rules::legacy::tls_version{i:02}" for i in (1, 2)},
    **{f"DetectSetupDirection{i:02}": f"rules::direction::tests::setup{i:02}" for i in range(1, 5)},
    **{f"SigParseBidirecTest{i:02}": f"rules::legacy::bidirectional_parse{i:02}" for i in range(6, 15)},
    **{f"SigTestBidirec{i:02}": f"rules::legacy::bidirectional{i:02}" for i in range(1, 5)},
    **{f"SigParseBidirWithSameSrcAndDest{i:02}": f"rules::legacy::same_endpoints{i:02}" for i in (1, 2)},
    **{f"SigParseTestNegation{i:02}": f"rules::legacy::negation{i:02}" for i in range(1, 9)},
    **{f"SigParseTestMpm{i:02}": f"rules::legacy::mpm{i:02}" for i in (1, 2)},
    **{f"SigParseTestAppLayerTLS{i:02}": f"rules::legacy::tls{i:02}" for i in (1, 2, 3)},
    "SigParseTestActionReject": "rules::legacy::action_reject",
    "SigParseTestActionDrop": "rules::legacy::action_drop",
    "SigParseTestUnbalancedQuotes01": "rules::legacy::unbalanced_quotes01",
    "DetectParseTest01": "rules::legacy::default_revision",
    "DetectParseTestNoOpt": "rules::legacy::no_option_argument",
    "SigParseTestNegationNoWhitespace": "rules::legacy::no_space",
    "SigParseTestWhitespaceLessThan14": "rules::legacy::one_space",
    "SigParseTestWhitespace14Spaces": "rules::legacy::fourteen_spaces",
    "SigParseTestWhitespaceMoreThan14": "rules::legacy::many_spaces",
    **{f"SigParseTest{i:02}": f"rules::legacy::parse{i:02}" for i in range(1, 21)},
    "SigParseTest21 -- address with space": "rules::legacy::parse21",
    "SigParseTest22 -- address with space": "rules::legacy::parse22",
    "SigParseTest23 -- carriage return": "rules::legacy::parse23",
    **{f"SCSigOrderingTest{i:02}": f"legacy::ordering::test{i:02}" for i in range(2, 14)},
    **{f"SCACTest{i:02}": f"{MPM}::ac{i:02}" for i in range(1, 31)},
    **{f"SCACTileTest{i:02}": f"{MPM}::tile{i:02}" for i in range(1, 30)},
    "DetectFastPatternTest01": f"{MPM}::fast01",
    "DetectFastPatternTest14": f"{MPM}::fast14",
    "DetectFastPatternTest671": f"{MPM}::fast671",
    "DetectFastPatternPrefilter": f"{MPM}::prefilter",
    "DetectContentDepthTest01": f"{CONTENT}::depth01",
    **{f"DetectContentParseTest{i:02}": f"{CONTENT}::parse{i:02}"
       for i in (*range(1, 10), *range(17, 36), *range(41, 46))},
    "DetectBadBinContent": f"{CONTENT}::bad_bin",
    **{f"DetectContentLongPatternMatchTest{i:02}": f"{CONTENT}::pattern{i:02}" for i in range(1, 12)},
    **{f"DetectLongContentTest{i}": f"{CONTENT}::long{i}" for i in (1, 2, 3)},
    **{f"SigTest{i}TestNegatedContent": f"{CONTENT}::sig{i}" for i in (*range(41, 76), "41a")},
    "SigTest76TestBug134": f"{CONTENT}::sig76",
    "SigTest77TestBug139": f"{CONTENT}::sig77",
    **{f"DetectAppLayerProtocolTest{i:02}": f"app_proto::legacy::test{i:02}" for i in range(1, 34)},
    **{f"DetectStreamSizeParseTest{i:02}": f"stream_size::tests::parse{i:02}" for i in range(1, 5)},
    **{f"DetectFlowintTestParseVal{i:02}": f"{VARS}::value{i:02}" for i in range(1, 10)},
    **{f"DetectFlowintTestParseVar{i:02}": f"{VARS}::variable{i:02}" for i in range(1, 10)},
    "DetectFlowintTestParseIsset10": f"{VARS}::isset10",
    "DetectFlowintTestParseInvalidSyntaxis01": f"{VARS}::invalid_syntax01",
    **{f"DetectFlowintTestPacket{i:02}Real": f"{VARS}::packet{i:02}" for i in (1, 2, 3)},
    **{f"FlowBitTest{i:02}": f"{VARS}::bit{i:02}" for i in range(1, 12)},
    **{f"FlowBitsTestSig{i:02}": f"{VARS}::sig{i:02}" for i in range(1, 8)},
    "FlowBitsTestParse01": f"{VARS}::parse01",
    "FlowBitsTestPostRuleMatchQueue01": f"{VARS}::post_rule_match_queue01",
    "DetectFlowSigTest01": "legacy::flow::sig01",
    **{f"DetectFlowTestParse{i:02}": f"{FLOW}::parse{i:02}" for i in range(1, 23)},
    **{f"DetectFlowTestParseNocase{i:02}": f"{FLOW}::nocase{i:02}" for i in (*range(1, 12), 18, 20)},
    "DetectFlowTestParseNotEstablished": f"{FLOW}::not_established",
    "DetectFlowTestParseNoFrag": f"{FLOW}::no_frag",
    "DetectFlowTestParseOnlyFrag": f"{FLOW}::only_frag",
    "DetectFlowTestParseNoFragOnlyFrag": f"{FLOW}::fragment_conflict",
    "DetectFlowTestNoFragMatch": f"{FLOW}::no_frag_match",
    "DetectFlowTestOnlyFragMatch": f"{FLOW}::only_frag_match",
    "ProtoNameTest01": "ip_protocol::tests::proto_name_test01",
    **{f"DetectIPProtoTestParse{i:02}": f"ip_protocol::tests::parse{i:02}" for i in (1, 2)},
    **{f"DetectIPProtoTestSetup{i:02}": f"ip_protocol::tests::setup{i:02}"
       for i in (*range(1, 25), 33, 34, 36, 43, 44, 45, 56, 75, 76, 129, 130, 131, 132, 145)},
    **{f"DetectIPProtoTestSig{i}": f"legacy::ip_protocol::sig{i}" for i in (1, 2, 3)},
    "DetectDNP3FuncTest01": "rules::tests::detect_dnp3_func_test01",
    "DetectDNP3ObjSetupTest": "rules::tests::detect_dnp3_obj_setup_test",
    "DetectDNP3ObjParseTest": "rules::tests::detect_dnp3_obj_parse_test",
    **{f"PortTestMatchReal{i:02}": f"legacy::ports::real{i:02}" for i in range(1, 20)},
    **{f"PortTestParse{i:02}": f"{PORT}::parse{i:02}" for i in range(1, 17) if i != 6},
    **{f"PortTestFunctions{i:02}": f"{PORT}::functions{i:02}" for i in (2, 3, 4, 7)},
    "PortTestMatchDoubleNegation": f"{PORT}::double_negation",
    "DetectPortParseDoTest": f"{PORT}::parse_do",
    "DetectPortParseDoTest2": f"{PORT}::parse_do2",
    "PortParseTestLessThan14Spaces": f"{PORT}::spaces_short",
    "PortParseTest14Spaces": f"{PORT}::spaces14",
    "PortParseTestMoreThan14Spaces": f"{PORT}::spaces_long",
    **{f"AddressConfVarsTest{i:02} ": f"{PORT}::conf{i:02}" for i in range(1, 7)},
    **{f"AddressTest{label}{i:02}": f"{ADDRESS}::{name}{i:02}"
       for label, name, start, end in (
           ("Parse", "parse", 1, 37), ("ParseInvalidMask", "parseinvalidmask", 1, 3),
           ("Match", "match", 1, 11), ("Cmp", "cmp", 1, 12), ("CmpIPv4", "cmpipv4", 7, 8),
           ("CutIPv4", "cut", 1, 10), ("IPv6CutNot", "cut_not", 1, 5),
           ("AddressGroupSetup", "group", 1, 48), ("AddressGroupSetupIPv4", "groupipv4", 14, 16),
           ("IPv6AddOne", "add_one", 1, 2), ("IPv6SubOne", "sub_one", 1, 2),
           ("IPv6Gt", "gt", 1, 4), ("IPv6Lt", "lt", 1, 4), ("IPv6Eq", "eq", 1, 4),
           ("IPv6Ge", "ge", 1, 5), ("IPv6Le", "le", 1, 5))
       for i in range(start, end + 1)},
    "AddressTestParse04bug5081": f"{ADDRESS}::parse04bug5081",
    "AddressTestIPv6AddressCmp01": f"{ADDRESS}::ipv6_compare",
    **{f"DetectByteJumpTestPacket{i:02}": f"legacy::bytes::jump{i:02}" for i in range(1, 9)},
    **{f"DetectByteMathPacket{i:02}": f"legacy::bytes::math{i:02}" for i in range(1, 4)},
    **{f"DetectIsdataatTestPacket{i:02}": f"legacy::bytes::isdataat{i:02}" for i in range(1, 4)},
    **{f"DetectIsdataatTestParse{i:02}": f"rules::bytes::parser_tests::isdataat{i:02}" for i in (1, 2, 3, 4, 6)},
    **{f"DetectBytetestTestParse{i:02}": f"rules::bytes::parser_tests::byte_test{i:02}" for i in range(1, 29)},
    **{f"DetectBytejumpTestParse{i:02}": f"rules::bytes::parser_tests::byte_jump{i:02}" for i in range(1, 21)},
    **{f"DetectByteMathParseTest{i:02}": f"rules::bytes::parser_tests::byte_math{i:02}" for i in range(1, 21)},
    "DetectByteMathContext01": "rules::bytes::parser_tests::byte_math_context01",
    **{f"ByteTest{i:02}": f"rules::bytes::value::tests::byte_test{i:02}" for i in range(1, 19)},
    **{f"DetectByteExtractTest{i:02}": f"rules::bytes::legacy::test{i:02}"
       for i in range(1, 64)},
    "DetectByteExtractTestParseNoBase": "rules::bytes::legacy::test_parse_no_base",
    "DetectByteExtractTestStringMaxBytes": "rules::bytes::legacy::test_string_max_bytes",
    **{f"DsizeTestParse{i:02}": f"legacy::lengths::dsize_test_parse{i:02}" for i in range(1, 12)},
    **{f"DsizeTestMatch{i:02}": f"legacy::lengths::dsize_test_match{i:02}" for i in (1, 2)},
    "DetectDsizeIcmpv6Test01": "legacy::lengths::detect_dsize_icmpv6_test01",
    **{f"SigParseTestContentGtDsize{i:02}": f"legacy::lengths::sig_parse_test_content_gt_dsize{i:02}"
       for i in (1, 2)},
    **{f"DetectUrilenParseTest{i:02}": f"legacy::lengths::detect_urilen_parse_test{i:02}"
       for i in range(1, 11)},
    "DetectUrilenSetpTest01": "legacy::lengths::detect_urilen_setup_test01",
    "DetectUrilenSigTest01": "legacy::lengths::detect_urilen_sig_test01",
    **{f"DetectBsizeTest{i:02} {mode}": f"legacy::lengths::detect_bsize_test{i:02}"
       for i, mode in enumerate(("EQ", "GT", "LT", "RA"), 1)},
    "DetectBsizeSigTest01": "legacy::lengths::detect_bsize_sig_test01",
    "UtilMiscParseSizeStringTest01": "config::size::tests::util_misc_parse_size_string_test01",
    "UtilMiscParseSizeStringTest02": "config::size::tests::util_misc_parse_size_string_test02",
    "UtilMiscShortenStringTest01": "source::tests::util_misc_shorten_string_test01",
}


def c_ports(registered, native, mapping=C_PORTS):
    selected = set()
    # Some invalid C arguments (e.g. a missing hash callback) fail at
    # compile time in Rust. Require a unique registered doctest for that
    # item, independent of the line number. Count duplicates as ambiguous.
    counts = Counter()
    for (crate, name), count in native.items():
        if crate == "suricata":
            counts[name] += count
        elif crate in {"suricata_magic", "suricata_packet", "suricata_plugin"}:
            counts[crate + "::" + name] += count
        elif crate == "doc-suricata":
            if item := re.fullmatch(r"(.+\.rs - .+) \(line \d+\)", name):
                counts["doc-suricata::" + item[1]] += count
    for name, destinations in sorted(mapping.items()):
        # Some names are registered twice in C. Each occurrence still
        # requires a distinct native test. Partial mappings remain pending.
        targets = (destinations,) if isinstance(destinations, str) else destinations
        if not targets or registered[name] < len(targets):
            raise ValueError(f"too few C registrations for {name}")
        for target in targets:
            if target in selected or counts[target] != 1:
                raise ValueError(f"missing or ambiguous native test for {name}: {target}")
            selected.add(target)
            yield name, target


# Reviewed ports where the harness, transaction type or test helper changed.
# The original and native registrations must each be unique. Name-only
# matches across modules never enter this table automatically.
ADAPTED = (
    ("suricata", "smb::smb1::tests", "smb::files::tests", "rust/src/smb/smb1.rs", "engine/smb/files.rs",
     ("test_smb1_pipe_records_arm_no_promise",)),
    ("suricata", "smb::smb2::tests", "smb::files::tests", "rust/src/smb/smb2.rs", "engine/smb/files.rs",
     ("test_smb2_write_rejected_partial_arms_no_promise",)),
    ("suricata", "nfs::nfs::tests", "nfs::tests", "rust/src/nfs/nfs.rs", "engine/nfs.rs",
     ("test_v4_complete_record_write_claim_past_record", "test_v4_complete_record_malformed_compound",
      "test_v4_gss_envelope_over_bound_rejected", "test_v4_gss_envelope_past_record_rejected",
      "test_v4_gss_reply_unwrap_rejects_its_own_tx", "test_v4_gss_reply_unwrap_without_tx")),
    ("suricata", "nfs::nfs", "nfs", "rust/src/nfs/nfs.rs", "engine/nfs.rs",
     ("test_record_tail",)),
    ("suricata", "nfs::nfs::tests", "nfs::tests", "rust/src/nfs/nfs.rs", "engine/nfs.rs",
     ("test_chunk_queue_add",)),
    ("suricata", "smb::files::tests", "smb::chunks::tests", "rust/src/smb/files.rs", "engine/smb/chunks.rs",
     ("test_ooo_queue_backstop_thresholds", "test_ooo_queue_backstop_cnt_thresholds")),
    ("suricata", "nfs::nfs::tests", "nfs::tests", "rust/src/nfs/nfs.rs", "engine/nfs.rs",
     ("test_ooo_queue_backstop_thresholds", "test_nfs_queue_limit_projection")),
    ("suricata", "dcerpc::dcerpc::tests", "dcerpc::tests", "rust/src/dcerpc/dcerpc.rs", "engine/dcerpc.rs",
     ("test_process_bind_pdu", "test_handle_bindctxitem", "test_process_bindack_pdu",
      "test_process_request_pdu", "test_parse_dcerpc", "test_parse_bind_pdu",
      "test_parse_bind_pdu_ctx_id_non_zero", "test_parse_bindack_internal_ids",
      "test_bind_acks_alter_contexts_internal_ids")),
    ("suricata", "dcerpc::dcerpc_udp::tests", "dcerpc::tests", "rust/src/dcerpc/dcerpc_udp.rs", "engine/dcerpc.rs",
     ("test_process_header_udp_incomplete_hdr", "test_process_header_udp_perfect_hdr",
      "test_handle_fragment_data_udp_no_body", "test_handle_input_data_udp_full_body")),
    ("suricata", "pgsql::pgsql::test", "pgsql::tests", "rust/src/pgsql/pgsql.rs", "engine/pgsql.rs",
     ("test_response_probe", "test_request_events", "test_request_gap_resync",
      "test_request_gap_no_resync", "test_incomplete_request", "test_find_or_create_tx", "test_row_cnt")),
    ("suricata", "rdp::rdp::tests", "rdp::tests", "rust/src/rdp/rdp.rs", "engine/rdp.rs",
     ("test_probe_rdp", "test_probe_rdp_other", "test_probe_tls_handshake",
      "test_probe_tls_handshake_other", "test_parse_ts_rdp", "test_parse_ts_other",
      "test_parse_ts_overrun_then_rdp", "test_parse_tc_rdp", "test_parse_tc_other",
      "test_state_new_tx", "test_tx_skip_inspect_direction", "test_state_get_tx", "test_state_free_tx")),
    ("suricata_ffi", "direction::test", "direction::test",
     "rust/ffi/src/direction.rs", "rust/ffi/src/direction/value.rs", ("test_direction",)),
    ("suricata", "detect::float::tests", "detect::float_cases",
     "rust/src/detect/float.rs", "rust/src/detect/float_cases.rs",
     ("test_ffi_detect_match_valid", "test_ffi_detect_parse_valid")),
    ("suricata", "dhcp::dhcp::tests", "dhcp::tests", "rust/src/dhcp/dhcp.rs",
     "engine/dhcp.rs", ("test_tx_skip_inspect_direction",)),
    ("suricata", "lzma::tests", "http::swf::tests", "rust/src/lzma.rs",
     "engine/http/swf.rs", ("output_full_during_write", "output_full_during_finish")),
    ("suricata", "mime::smtp::test", "smtp::tests", "rust/src/mime/smtp.rs", "engine/smtp.rs",
     ("test_truncated_header_value_only_at_the_processing_cut",
      "test_truncated_header_value_not_for_stored_only_headers")),
    ("suricata", "ldap::ldap::tests", "ldap::tests", "rust/src/ldap/ldap.rs", "engine/ldap.rs",
     ("resync_accepts_parse_or_skip", "skip_counter_is_per_direction_and_decrements",
      "gap_fully_inside_skip_is_absorbed", "gap_reaching_past_skip_arms_resync",
      "gap_without_skip_arms_resync", "oversize_event_carrier_when_no_transaction",
      "oversize_event_rides_incomplete_tx", "oversize_event_at_queue_limit_gets_carrier",
      "oversize_carrier_does_not_consume_the_exchange_budget",
      "oversize_event_after_completed_exchange_gets_carrier")),
)


EMBEDDED = (
    ("suricata", "ffi::hashing::test", "ffi::hashing::test", "rust/src/ffi/hashing.rs", "engine/embed/hashing.rs",
     ("test_sha256", "test_md5")),
    ("suricata", "ffi::strings::test", "ffi::strings::test", "rust/src/ffi/strings.rs", "rust/src/ffi/strings.rs",
     ("test_copy_to_c_char", "test_copy_to_c_char_short_output")),
    ("suricata", "util::tests", "duration::tests", "rust/src/util.rs", "rust/src/utils/duration.rs",
     ("test_parse_time_duration_invalid", "test_parse_time_valid")),
    ("suricata", "utils::ipaddr::tests", "ipaddr::tests", "rust/src/utils/ipaddr.rs", "rust/src/utils/ipaddr.rs",
     ("test_ipv6_compress_success_zero_addr", "test_ipv6_compress_success_loopback",
      "test_ipv6_compress_success_normal_addr", "test_ipv6_compress_success_ipv4_mapped",
      "test_ipv6_compress_success_no_zero_compression", "test_ipv6_compress_fail_null_addr",
      "test_ipv6_compress_fail_null_out_buf", "test_ipv6_compress_fail_out_buf_too_small",
      "test_ipv6_compress_fail_exactly_one_byte_short", "test_ipv6_compress_writes_nul_terminator")),
)


def adapted_tests(legacy, native, read_path, ports=ADAPTED, destination="suricata"):
    for harness, original, current, source, target, names in ports:
        before, after = read_path(source, True), read_path(target, False)
        for name in names:
            old, new = original + "::" + name, current + "::" + name
            if legacy[harness, old] != 1 or native[destination, new] != 1:
                raise ValueError(f"missing or ambiguous test registration {old} -> {new}")
            if native[harness, old] or legacy[destination, new]:
                raise ValueError(f"already accounted for {old} -> {new}")
            if not function_body(before, name) or not function_body(after, name):
                raise ValueError(f"missing test source for {old} -> {new}")
            target_name = new if destination == "suricata" else destination + "::" + new
            status = "unchanged" if function_body(before, name) == function_body(after, name) else "adapted"
            yield harness, old, target_name, status, source, target


def save_registrations(out, registered, legacy):
    with (out / "registrations.tsv").open("x") as f:
        print("revision", (out / "revision").read_text().strip(), sep="\t", file=f)
        print("features", (out / "features").read_text().strip(), sep="\t", file=f)
        build = next(line for line in (out / "build-info").read_text().splitlines()
                     if line.startswith("Features: "))
        print("build", build.removeprefix("Features: ").strip(), sep="\t", file=f)
        for name, count in sorted(registered.items()):
            print("C", name, count, sep="\t", file=f)
        for (crate, name), count in sorted(legacy.items()):
            print(crate, name, count, sep="\t", file=f)


def load_registrations(text):
    revision, features, build, *cases = text.splitlines()
    if not (revision.startswith("revision\t") and features.startswith("features\t")
            and build.startswith("build\t") and "UNITTESTS" in build.split()):
        raise ValueError("missing reference metadata")
    registered, legacy = Counter(), Counter()
    for row in cases:
        harness, name, count = row.split("\t")
        if not harness or not name or int(count) < 1:
            raise ValueError("invalid test registration")
        if harness == "C":
            registered[name] += int(count)
        else:
            legacy[harness, name] += int(count)
    if not registered or not legacy:
        raise ValueError("empty test suite")
    return revision.split("\t")[1], registered, legacy


def report(out, reference=None, recorded=None):
    native = rust_cases((out / "native.log").read_text())
    if recorded:
        revision, registered, legacy = load_registrations(recorded.read_text())
        (out / "revision").write_text(revision + "\n")
    else:
        legacy = rust_cases((out / "legacy-rust.log").read_text())
        registered = c_cases((out / "legacy-c.log").read_text())
        save_registrations(out, registered, legacy)
    with (out / "inventory.tsv").open("w") as f:
        print("harness", "identifier", "reference", "native", sep="\t", file=f)
        for name, count in sorted(registered.items()):
            print("C", name, count, "-", sep="\t", file=f)
        for key in sorted(legacy.keys() | native.keys()):
            print(*key, legacy[key], native[key], sep="\t", file=f)
    root = Path(__file__).resolve().parent.parent
    revision = (out / "revision").read_text().strip()
    if not re.fullmatch("[0-9a-f]{40,64}", revision):
        raise ValueError("expected a reference commit ID")

    def read_path(path, original):
        if original:
            return subprocess.check_output(["git", "show", f"{revision}:{path}"],
                                           cwd=reference or root, text=True)
        return (root / path).read_text()

    ports = list(c_ports(registered, native))
    with (out / "c-ports.tsv").open("w") as f:
        print("reference", "native", sep="\t", file=f)
        for name, target in ports:
            print(name, target, sep="\t", file=f)
    pending_c = registered - Counter(name for name, _ in ports)
    with (out / "pending-c.tsv").open("w") as f:
        print("identifier", "count", sep="\t", file=f)
        for name, count in sorted(pending_c.items()):
            print(name, count, sep="\t", file=f)
    print("C test ports", len(ports), "unreconciled registrations", pending_c.total())

    def read_source(module, original):
        return read_path(f"rust/src/{module}.rs", original)

    moved = list(moved_tests(legacy, native, read_source))
    moved.extend(adapted_tests(legacy, native, read_path))
    moved.extend(adapted_tests(legacy, native, read_path, EMBEDDED, "suricata_embed"))
    moved.extend(shifted_doctests(legacy, native, read_path))
    moved.extend(ported_doctests(legacy, native, read_path))
    originals = {(row[0], row[1]) for row in moved}
    destinations = {row[2] for row in moved} | {name for _, name in ports}
    if len(originals) != len(moved) or len(destinations) != len(moved) + len(ports):
        raise ValueError("duplicate source or destination in test migrations")
    with (out / "moved.tsv").open("w") as f:
        print("harness", "reference", "native", "body", "old_file", "new_file", sep="\t", file=f)
        for row in moved:
            print(*row, sep="\t", file=f)
    pending = legacy - native
    for crate, old, *_ in moved:
        pending.subtract({(crate, old): 1})
    pending = +pending
    with (out / "pending-rust.tsv").open("w") as f:
        print("harness", "identifier", "count", sep="\t", file=f)
        for (crate, name), count in sorted(pending.items()):
            print(crate, name, count, sep="\t", file=f)
    print("Rust test moves", len(moved), "unreconciled registrations", pending.total())
    print("C registrations", registered.total(), "unique names", len(registered))
    print("harness reference native identical-names")
    for name in sorted({name for name, _ in legacy.keys() | native.keys()}):
        print(name, *(sum(v for (crate, _), v in table.items() if name == crate)
                      for table in (legacy, native, legacy & native)))

    if pending_c or pending:
        raise ValueError("unreconciled tests, see pending-c.tsv and pending-rust.tsv")
    return native.total()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference", nargs="?", type=Path,
                        help="configured UNITTESTS root, otherwise use saved registrations")
    parser.add_argument("--repository", type=Path,
                        help="repository containing the recorded source revision")
    parser.add_argument("--results", type=Path, help="check bare cargo test log against list")
    parser.add_argument("--features", default="ja3 ja4 debug")
    args = parser.parse_args()
    if args.reference and args.repository:
        parser.error("use either a configured reference or an existing repository")
    Path("target").mkdir(exist_ok=True)
    out = Path(tempfile.mkdtemp(prefix="unit.", dir="target")).resolve()
    print(out, flush=True)

    def run(name, cmd, cwd=None):
        with (out / name).open("w") as f:
            subprocess.run(cmd, cwd=cwd, stdout=f, stderr=subprocess.STDOUT, check=True)

    cmd = ["cargo", "test", "--workspace", "--locked", "--offline"]
    ref, recorded = args.repository, None
    if args.reference:
        ref = args.reference.resolve()
        run("revision", ["git", "rev-parse", "HEAD"], ref)
        run("build-info", [ref / "src/suricata", "--build-info"])
        run("legacy-c.log", [ref / "src/suricata", "-c", "engine/suricata.yaml",
                             "-l", out, "--list-unittests"])
        (out / "features").write_text(args.features + "\n")
        run("legacy-rust.log", [*cmd, "--features", args.features, "--target-dir",
                               out.parent / "unit-reference", "--", "--list"], ref / "rust")
    else:
        recorded = Path(__file__).parent / "legacy" / "registrations.tsv"
    run("native.log", [*cmd, "--", "--list"])
    total = report(out, ref, recorded)
    if args.results:
        check_results(args.results.read_text(), total)


def check_results(log, total):
    passed = 0
    for line in log.splitlines():
        if line.startswith("test result:"):
            match = re.match(r"test result: ok\. (\d+) passed; 0 failed; 0 ignored; "
                             r"0 measured; 0 filtered out;", line)
            if not match:
                raise ValueError(f"incomplete Cargo test results: {line}")
            passed += int(match[1])
    if passed != total:
        raise ValueError(f"bare Cargo ran {passed} of {total} listed tests")
    print(f"Bare Cargo passed all {passed} listed tests")


if __name__ == "__main__":
    main()
