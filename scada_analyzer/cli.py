"""Command-line interface for scada-analyzer.

Usage:
    python -m scada_analyzer.cli analyze <pcap_file> --protocol iec104
    python -m scada_analyzer.cli analyze <pcap_file> --protocol iec104 --timeline --details
    python -m scada_analyzer.cli analyze <pcap_file> --protocol dnp3 --json
    python -m scada_analyzer.cli live --interface ens33 --protocol iec104 --duration 60
    python -m scada_analyzer.cli live --interface ens33 --protocol dnp3 --duration 60 --port 20000
"""

import argparse
import os
import sys
import tempfile

from scada_analyzer.capture import tshark_runner
from scada_analyzer.parsers import iec104 as iec104_parser
from scada_analyzer.parsers import dnp3 as dnp3_parser
from scada_analyzer.parsers import iec101 as iec101_parser
from scada_analyzer.parsers import iccp as iccp_parser
from scada_analyzer.rules import iec104_deep, dnp3_deep, iec101_deep, iccp_deep
from scada_analyzer.reports import text_report, json_report, html_report

SUPPORTED_PROTOCOLS = ("iec104", "dnp3", "iec101", "iccp")


def _configure_stdio() -> None:
    """Prefer UTF-8 report output when the host console allows it."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(encoding="utf-8", errors="replace")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scada-analyzer",
        description="SCADA/ADMS protocol analyzer powered by tshark.",
    )
    parser.add_argument(
        "--version", "-V",
        action="version",
        version="%(prog)s " + __import__("scada_analyzer").__version__,
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    analyze = subparsers.add_parser(
        "analyze",
        help="Analyze a PCAP file for a given SCADA protocol.",
    )
    analyze.add_argument("pcap_file", help="Path to the .pcap or .pcapng capture file.")
    analyze.add_argument(
        "--protocol", "-p",
        required=True,
        choices=SUPPORTED_PROTOCOLS,
        help="Protocol to analyze (iec104 | dnp3).",
    )
    analyze.add_argument(
        "--json",
        action="store_true",
        dest="output_json",
        help="Emit JSON output instead of human-readable text.",
    )
    analyze.add_argument(
        "--timeline",
        action="store_true",
        help="Include a chronological protocol event timeline in the report.",
    )
    analyze.add_argument(
        "--details",
        action="store_true",
        help="Include per-packet detail rows in the report.",
    )
    analyze.add_argument(
        "--delay-threshold-ms",
        type=int,
        default=iec104_deep.DEFAULT_DELAY_THRESHOLD_MS,
        metavar="MS",
        dest="delay_threshold_ms",
        help=(
            f"Warn when IEC 104 ActCon delay exceeds this many milliseconds "
            f"(default: {iec104_deep.DEFAULT_DELAY_THRESHOLD_MS})."
        ),
    )
    analyze.add_argument(
        "--dnp3-delay-threshold-ms",
        type=int,
        default=dnp3_deep.DEFAULT_DELAY_THRESHOLD_MS,
        metavar="MS",
        dest="dnp3_delay_threshold_ms",
        help=(
            f"Warn when DNP3 response delay exceeds this many milliseconds "
            f"(default: {dnp3_deep.DEFAULT_DELAY_THRESHOLD_MS})."
        ),
    )
    analyze.add_argument(
        "--iec101-delay-threshold-ms",
        type=int,
        default=iec101_deep.DEFAULT_DELAY_THRESHOLD_MS,
        metavar="MS",
        dest="iec101_delay_threshold_ms",
        help=(
            f"Warn when IEC 101 ActCon delay exceeds this many milliseconds "
            f"(default: {iec101_deep.DEFAULT_DELAY_THRESHOLD_MS})."
        ),
    )
    analyze.add_argument(
        "--iccp-association-threshold-ms",
        type=int,
        default=iccp_deep.DEFAULT_ASSOCIATION_THRESHOLD_MS,
        metavar="MS",
        dest="iccp_association_threshold_ms",
        help=(
            f"Warn when ICCP AARQ→AARE delay exceeds this many milliseconds "
            f"(default: {iccp_deep.DEFAULT_ASSOCIATION_THRESHOLD_MS})."
        ),
    )
    analyze.add_argument(
        "--html-report",
        metavar="FILE",
        dest="html_report",
        help="Write a standalone HTML report to FILE (e.g. report.html).",
    )
    analyze.add_argument(
        "--decode",
        action="append",
        metavar="SPEC",
        dest="decode",
        default=[],
        help=(
            "Force tshark to decode a port/table as a specific dissector "
            "(e.g. tcp.port==23377,iec60870_104). May be repeated."
        ),
    )
    analyze.add_argument(
        "--port",
        type=int,
        default=None,
        metavar="PORT",
        dest="port",
        help=(
            "Non-standard TCP port carrying the protocol. "
            "Automatically adds a --decode hint unless --decode is already supplied."
        ),
    )
    analyze.add_argument(
        "--evidence",
        action="store_true",
        help="Include packet-level evidence (decoded fields + raw hex) in the report.",
    )
    analyze.add_argument(
        "--max-evidence-packets",
        type=int,
        default=100,
        metavar="N",
        dest="max_evidence_packets",
        help="Maximum number of packets to include in evidence (default: 100).",
    )
    analyze.add_argument(
        "--config",
        metavar="FILE",
        dest="config",
        default=None,
        help="Path to a JSON configuration file with site-specific defaults.",
    )

    # ------------------------------------------------------------------
    # live sub-command
    # ------------------------------------------------------------------
    live = subparsers.add_parser(
        "live",
        help="Capture live traffic from a network interface and analyze it.",
    )
    live.add_argument(
        "--interface", "-i",
        required=True,
        metavar="IFACE",
        help="Network interface to capture from (e.g. ens33, eth0).",
    )
    live.add_argument(
        "--protocol", "-p",
        required=True,
        choices=SUPPORTED_PROTOCOLS,
        help="Protocol to analyze (iec104 | dnp3 | iec101 | iccp).",
    )
    live.add_argument(
        "--duration",
        type=int,
        required=True,
        metavar="SECONDS",
        help="Capture duration in seconds.",
    )
    live.add_argument(
        "--port",
        type=int,
        default=None,
        metavar="PORT",
        help="Override the TCP port for the BPF capture filter.",
    )
    live.add_argument(
        "--output",
        metavar="FILE",
        default=None,
        help="Save the captured pcap to FILE (default: temporary file, deleted after analysis).",
    )
    live.add_argument(
        "--json",
        action="store_true",
        dest="output_json",
        help="Emit JSON output instead of human-readable text.",
    )
    live.add_argument(
        "--timeline",
        action="store_true",
        help="Include a chronological protocol event timeline in the report.",
    )
    live.add_argument(
        "--details",
        action="store_true",
        help="Include per-packet detail rows in the report.",
    )
    live.add_argument(
        "--html-report",
        metavar="FILE",
        dest="html_report",
        help="Write a standalone HTML report to FILE (e.g. report.html).",
    )
    live.add_argument(
        "--delay-threshold-ms",
        type=int,
        default=iec104_deep.DEFAULT_DELAY_THRESHOLD_MS,
        metavar="MS",
        dest="delay_threshold_ms",
        help=f"IEC 104 ActCon delay threshold in ms (default: {iec104_deep.DEFAULT_DELAY_THRESHOLD_MS}).",
    )
    live.add_argument(
        "--dnp3-delay-threshold-ms",
        type=int,
        default=dnp3_deep.DEFAULT_DELAY_THRESHOLD_MS,
        metavar="MS",
        dest="dnp3_delay_threshold_ms",
        help=f"DNP3 response delay threshold in ms (default: {dnp3_deep.DEFAULT_DELAY_THRESHOLD_MS}).",
    )
    live.add_argument(
        "--iec101-delay-threshold-ms",
        type=int,
        default=iec101_deep.DEFAULT_DELAY_THRESHOLD_MS,
        metavar="MS",
        dest="iec101_delay_threshold_ms",
        help=f"IEC 101 ActCon delay threshold in ms (default: {iec101_deep.DEFAULT_DELAY_THRESHOLD_MS}).",
    )
    live.add_argument(
        "--iccp-association-threshold-ms",
        type=int,
        default=iccp_deep.DEFAULT_ASSOCIATION_THRESHOLD_MS,
        metavar="MS",
        dest="iccp_association_threshold_ms",
        help=f"ICCP AARQ→AARE delay threshold in ms (default: {iccp_deep.DEFAULT_ASSOCIATION_THRESHOLD_MS}).",
    )
    live.add_argument(
        "--decode",
        action="append",
        metavar="SPEC",
        dest="decode",
        default=[],
        help=(
            "Force tshark to decode a port/table as a specific dissector "
            "(e.g. tcp.port==23377,iec60870_104). May be repeated."
        ),
    )
    live.add_argument(
        "--evidence",
        action="store_true",
        help="Include packet-level evidence (decoded fields + raw hex) in the report.",
    )
    live.add_argument(
        "--max-evidence-packets",
        type=int,
        default=100,
        metavar="N",
        dest="max_evidence_packets",
        help="Maximum number of packets to include in evidence (default: 100).",
    )
    live.add_argument(
        "--config",
        metavar="FILE",
        dest="config",
        default=None,
        help="Path to a JSON configuration file with site-specific defaults.",
    )

    # ------------------------------------------------------------------
    # compare sub-command
    # ------------------------------------------------------------------
    compare = subparsers.add_parser(
        "compare",
        help="Compare two PCAP files and show behavioral differences.",
    )
    compare.add_argument("pcap_a", help="First (before) PCAP file.")
    compare.add_argument("pcap_b", help="Second (after) PCAP file.")
    compare.add_argument(
        "--protocol", "-p",
        required=True,
        choices=SUPPORTED_PROTOCOLS,
        help="Protocol to compare (iec104 | dnp3 | iec101 | iccp).",
    )
    compare.add_argument(
        "--json",
        action="store_true",
        dest="output_json",
        help="Emit JSON output instead of human-readable text.",
    )
    compare.add_argument(
        "--html-report",
        metavar="FILE",
        dest="html_report",
        help="Write a standalone HTML comparison report to FILE.",
    )
    compare.add_argument(
        "--decode",
        action="append",
        metavar="SPEC",
        dest="decode",
        default=[],
        help="Force tshark to decode a port/table as a specific dissector. May be repeated.",
    )
    compare.add_argument(
        "--port",
        type=int,
        default=None,
        metavar="PORT",
        help="Non-standard TCP port carrying the protocol.",
    )
    compare.add_argument(
        "--delay-threshold-ms",
        type=int,
        default=iec104_deep.DEFAULT_DELAY_THRESHOLD_MS,
        metavar="MS",
        dest="delay_threshold_ms",
    )
    compare.add_argument(
        "--dnp3-delay-threshold-ms",
        type=int,
        default=dnp3_deep.DEFAULT_DELAY_THRESHOLD_MS,
        metavar="MS",
        dest="dnp3_delay_threshold_ms",
    )
    compare.add_argument(
        "--iec101-delay-threshold-ms",
        type=int,
        default=iec101_deep.DEFAULT_DELAY_THRESHOLD_MS,
        metavar="MS",
        dest="iec101_delay_threshold_ms",
    )
    compare.add_argument(
        "--iccp-association-threshold-ms",
        type=int,
        default=iccp_deep.DEFAULT_ASSOCIATION_THRESHOLD_MS,
        metavar="MS",
        dest="iccp_association_threshold_ms",
    )
    compare.add_argument(
        "--config",
        metavar="FILE",
        dest="config",
        default=None,
        help="Path to a JSON configuration file with site-specific defaults.",
    )

    return parser


def _load_config(args: argparse.Namespace) -> None:
    """Load --config file and merge into args if provided. Exits on error."""
    path = getattr(args, "config", None)
    if not path:
        args._effective_config = None
        return
    from scada_analyzer import config as cfg_mod
    try:
        cfg = cfg_mod.load(path)
    except cfg_mod.ConfigError as exc:
        _err(str(exc))
        raise SystemExit(2) from exc
    cfg_mod.apply(cfg, args)


def _build_evidence(args: argparse.Namespace, packets, protocol: str):
    """Return a list of EvidencePacket objects when --evidence is set, else None."""
    if not getattr(args, "evidence", False):
        return None
    from scada_analyzer.evidence import build_evidence
    max_n = getattr(args, "max_evidence_packets", 100)
    return build_evidence(packets, protocol, max_packets=max_n)


def _resolve_decode(args: argparse.Namespace) -> list[str]:
    """Return the final list of tshark -d override strings.

    If the user supplied explicit --decode values, use exactly those.
    Otherwise, auto-generate a hint when --port is given.
    Validates all values and raises SystemExit on malformed input.
    """
    explicit = list(getattr(args, "decode", None) or [])
    try:
        tshark_runner.validate_decode_values(explicit)
    except ValueError as exc:
        _err(str(exc))
        raise SystemExit(2) from exc

    if explicit:
        return explicit

    port = getattr(args, "port", None)
    return tshark_runner.auto_decode_hints(args.protocol, port)


def cmd_analyze(args: argparse.Namespace) -> int:
    """Execute the 'analyze' sub-command. Returns an exit code."""
    try:
        _load_config(args)
    except SystemExit:
        return 2

    pcap_path = args.pcap_file
    protocol = args.protocol.lower()

    # 1. Validate tshark
    try:
        tshark_runner.check_tshark()
    except RuntimeError as exc:
        _err(str(exc))
        return 2

    # 2. Resolve decode overrides
    try:
        decode_overrides = _resolve_decode(args)
    except SystemExit:
        return 2

    if decode_overrides:
        for d in decode_overrides:
            print(f"[*] Decode override  : -d {d}", file=sys.stderr)

    # 3. Run tshark
    print(
        f"[*] Running tshark on: {pcap_path}  (protocol: {protocol})",
        file=sys.stderr,
    )
    try:
        packets = tshark_runner.run_tshark(pcap_path, protocol,
                                            decode_overrides=decode_overrides)
    except FileNotFoundError as exc:
        _err(str(exc))
        return 2
    except RuntimeError as exc:
        _err(f"tshark execution failed: {exc}")
        return 3

    print(f"[*] Packets matching filter: {len(packets)}", file=sys.stderr)

    # 4. Build evidence if requested
    evidence = _build_evidence(args, packets, protocol)

    # 5. Parse → analyze → render
    if protocol == "iec104":
        output = _run_iec104(args, packets, pcap_path, decode_overrides, evidence)
    elif protocol == "dnp3":
        output = _run_dnp3(args, packets, pcap_path, decode_overrides, evidence)
    elif protocol == "iec101":
        output = _run_iec101(args, packets, pcap_path, decode_overrides, evidence)
    elif protocol == "iccp":
        output = _run_iccp(args, packets, pcap_path, decode_overrides, evidence)
    else:
        _err(f"Unsupported protocol: {protocol}")
        return 2

    print(output)
    return 0


def _run_iec104(args: argparse.Namespace, packets, pcap_path: str,
                decode_overrides: list[str] | None = None,
                evidence=None) -> str:
    parsed = iec104_parser.parse(packets)
    deep = iec104_deep.analyze_deep(parsed, delay_threshold_ms=args.delay_threshold_ms)
    eff_cfg = getattr(args, "_effective_config", None)

    if args.html_report:
        _write_html(
            args.html_report,
            html_report.render_iec104_deep(
                deep, pcap_path,
                show_timeline=args.timeline,
                show_details=args.details,
                decode_overrides=decode_overrides,
                evidence=evidence,
                effective_config=eff_cfg,
            ),
        )

    if args.output_json:
        return json_report.render_iec104_deep(deep, pcap_path,
                                               decode_overrides=decode_overrides,
                                               evidence=evidence,
                                               effective_config=eff_cfg)
    return text_report.render_iec104_deep(
        deep,
        pcap_path,
        show_timeline=args.timeline,
        show_details=args.details,
        decode_overrides=decode_overrides,
        evidence=evidence,
        effective_config=eff_cfg,
    )


def _run_iccp(args: argparse.Namespace, packets, pcap_path: str,
              decode_overrides: list[str] | None = None,
              evidence=None) -> str:
    parsed = iccp_parser.parse(packets)
    deep = iccp_deep.analyze_deep(
        parsed,
        association_threshold_ms=args.iccp_association_threshold_ms,
    )
    eff_cfg = getattr(args, "_effective_config", None)

    if args.html_report:
        _write_html(
            args.html_report,
            html_report.render_iccp_deep(
                deep, pcap_path,
                show_timeline=args.timeline,
                show_details=args.details,
                decode_overrides=decode_overrides,
                evidence=evidence,
                effective_config=eff_cfg,
            ),
        )

    if args.output_json:
        return json_report.render_iccp_deep(deep, pcap_path,
                                             decode_overrides=decode_overrides,
                                             evidence=evidence,
                                             effective_config=eff_cfg)
    return text_report.render_iccp_deep(
        deep, pcap_path,
        show_timeline=args.timeline,
        show_details=args.details,
        decode_overrides=decode_overrides,
        evidence=evidence,
        effective_config=eff_cfg,
    )


def _run_iec101(args: argparse.Namespace, packets, pcap_path: str,
                decode_overrides: list[str] | None = None,
                evidence=None) -> str:
    parsed = iec101_parser.parse(packets)
    deep = iec101_deep.analyze_deep(
        parsed, delay_threshold_ms=args.iec101_delay_threshold_ms
    )
    eff_cfg = getattr(args, "_effective_config", None)

    if args.html_report:
        _write_html(
            args.html_report,
            html_report.render_iec101_deep(
                deep, pcap_path,
                show_timeline=args.timeline,
                show_details=args.details,
                decode_overrides=decode_overrides,
                evidence=evidence,
                effective_config=eff_cfg,
            ),
        )

    if args.output_json:
        return json_report.render_iec101_deep(deep, pcap_path,
                                               decode_overrides=decode_overrides,
                                               evidence=evidence,
                                               effective_config=eff_cfg)
    return text_report.render_iec101_deep(
        deep, pcap_path,
        show_timeline=args.timeline,
        show_details=args.details,
        decode_overrides=decode_overrides,
        evidence=evidence,
        effective_config=eff_cfg,
    )


def _run_dnp3(args: argparse.Namespace, packets, pcap_path: str,
              decode_overrides: list[str] | None = None,
              evidence=None) -> str:
    parsed = dnp3_parser.parse(packets)
    deep = dnp3_deep.analyze_deep(parsed, delay_threshold_ms=args.dnp3_delay_threshold_ms)
    eff_cfg = getattr(args, "_effective_config", None)

    if args.html_report:
        _write_html(
            args.html_report,
            html_report.render_dnp3_deep(
                deep, pcap_path,
                show_timeline=args.timeline,
                show_details=args.details,
                decode_overrides=decode_overrides,
                evidence=evidence,
                effective_config=eff_cfg,
            ),
        )

    if args.output_json:
        return json_report.render_dnp3_deep(deep, pcap_path,
                                             decode_overrides=decode_overrides,
                                             evidence=evidence,
                                             effective_config=eff_cfg)
    return text_report.render_dnp3_deep(
        deep,
        pcap_path,
        show_timeline=args.timeline,
        show_details=args.details,
        decode_overrides=decode_overrides,
        evidence=evidence,
        effective_config=eff_cfg,
    )


def _write_html(path: str, content: str) -> None:
    try:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)
        print(f"[*] HTML report written to: {path}", file=sys.stderr)
    except OSError as exc:
        _err(f"Could not write HTML report to {path!r}: {exc}")


def _deep_analyze(pcap_path: str, protocol: str, args: argparse.Namespace,
                  decode_overrides: list[str] | None = None):
    """Run tshark + parse + deep-analyze for one pcap. Returns the deep summary object."""
    packets = tshark_runner.run_tshark(pcap_path, protocol,
                                       decode_overrides=decode_overrides or [])
    if protocol == "iec104":
        parsed = iec104_parser.parse(packets)
        return iec104_deep.analyze_deep(parsed, delay_threshold_ms=args.delay_threshold_ms)
    if protocol == "dnp3":
        parsed = dnp3_parser.parse(packets)
        return dnp3_deep.analyze_deep(parsed, delay_threshold_ms=args.dnp3_delay_threshold_ms)
    if protocol == "iec101":
        parsed = iec101_parser.parse(packets)
        return iec101_deep.analyze_deep(parsed, delay_threshold_ms=args.iec101_delay_threshold_ms)
    if protocol == "iccp":
        parsed = iccp_parser.parse(packets)
        return iccp_deep.analyze_deep(parsed,
                                      association_threshold_ms=args.iccp_association_threshold_ms)
    raise ValueError(f"Unknown protocol: {protocol!r}")


def cmd_compare(args: argparse.Namespace) -> int:
    """Execute the 'compare' sub-command. Returns an exit code."""
    try:
        _load_config(args)
    except SystemExit:
        return 2

    from scada_analyzer.compare import compare as do_compare
    from scada_analyzer.reports import compare_text, compare_json, compare_html

    protocol = args.protocol.lower()

    # Validate tshark
    try:
        tshark_runner.check_tshark()
    except RuntimeError as exc:
        _err(str(exc))
        return 2

    # Validate pcap paths
    for path in (args.pcap_a, args.pcap_b):
        if not os.path.isfile(path):
            _err(f"File not found: {path!r}")
            return 2

    # Resolve decode overrides
    try:
        decode_overrides = _resolve_decode(args)
    except SystemExit:
        return 2

    print(f"[*] Analyzing A: {args.pcap_a}", file=sys.stderr)
    try:
        deep_a = _deep_analyze(args.pcap_a, protocol, args, decode_overrides)
    except Exception as exc:
        _err(f"Failed to analyze {args.pcap_a!r}: {exc}")
        return 1

    print(f"[*] Analyzing B: {args.pcap_b}", file=sys.stderr)
    try:
        deep_b = _deep_analyze(args.pcap_b, protocol, args, decode_overrides)
    except Exception as exc:
        _err(f"Failed to analyze {args.pcap_b!r}: {exc}")
        return 1

    result = do_compare(protocol, deep_a, deep_b, args.pcap_a, args.pcap_b)

    if args.html_report:
        _write_html(args.html_report, compare_html.render(result))

    if args.output_json:
        print(compare_json.render(result))
    else:
        print(compare_text.render(result))

    return 0


def cmd_live(args: argparse.Namespace) -> int:
    """Execute the 'live' sub-command. Returns an exit code."""
    try:
        _load_config(args)
    except SystemExit:
        return 2

    from scada_analyzer.capture.live_capture import capture, find_capture_tool

    # Validate duration
    if args.duration <= 0:
        _err("--duration must be a positive integer.")
        return 2

    # Resolve decode overrides
    try:
        decode_overrides = _resolve_decode(args)
    except SystemExit:
        return 2

    # Validate capture tool availability early for a clear error message
    try:
        find_capture_tool()
    except RuntimeError as exc:
        _err(str(exc))
        return 2

    if decode_overrides:
        for d in decode_overrides:
            print(f"[*] Decode override  : -d {d}", file=sys.stderr)

    # Determine output pcap path
    keep_output = args.output is not None
    if keep_output:
        pcap_path = args.output
        tmp_file = None
    else:
        fd, pcap_path = tempfile.mkstemp(suffix=".pcap", prefix="scada_live_")
        os.close(fd)
        tmp_file = pcap_path

    try:
        # 1. Capture
        try:
            capture(
                interface=args.interface,
                protocol=args.protocol,
                duration=args.duration,
                output_path=pcap_path,
                port=args.port,
            )
        except RuntimeError as exc:
            _err(str(exc))
            return 3

        # 2. Analyze (reuse the analyze pipeline)
        print(f"[*] Analysis started  : {pcap_path}  (protocol: {args.protocol})",
              file=sys.stderr)
        try:
            packets = tshark_runner.run_tshark(pcap_path, args.protocol,
                                                decode_overrides=decode_overrides)
        except (FileNotFoundError, RuntimeError) as exc:
            _err(f"tshark analysis failed: {exc}")
            return 3

        print(f"[*] Packets matching filter: {len(packets)}", file=sys.stderr)

        protocol = args.protocol.lower()
        evidence = _build_evidence(args, packets, protocol)

        if protocol == "iec104":
            output = _run_iec104(args, packets, pcap_path, decode_overrides, evidence)
        elif protocol == "dnp3":
            output = _run_dnp3(args, packets, pcap_path, decode_overrides, evidence)
        elif protocol == "iec101":
            output = _run_iec101(args, packets, pcap_path, decode_overrides, evidence)
        elif protocol == "iccp":
            output = _run_iccp(args, packets, pcap_path, decode_overrides, evidence)
        else:
            _err(f"Unsupported protocol: {protocol}")
            return 2

        print(output)
        print("[*] Report generated.", file=sys.stderr)
        return 0

    finally:
        if tmp_file and os.path.exists(tmp_file):
            try:
                os.unlink(tmp_file)
            except OSError:
                pass


def main(argv: list[str] | None = None) -> int:
    _configure_stdio()
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "analyze":
        return cmd_analyze(args)
    if args.command == "live":
        return cmd_live(args)
    if args.command == "compare":
        return cmd_compare(args)

    parser.print_help()
    return 1


def _err(msg: str) -> None:
    print(f"[ERROR] {msg}", file=sys.stderr)


if __name__ == "__main__":
    sys.exit(main())
