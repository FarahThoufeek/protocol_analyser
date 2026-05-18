"""tshark subprocess wrapper — runs tshark and returns parsed JSON packet data."""

import json
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from typing import Any, Optional


@dataclass
class Packet:
    """Normalized representation of a single captured packet."""

    number: int
    timestamp: str           # raw tshark frame.time string
    timestamp_epoch: float   # seconds since epoch for arithmetic (0.0 if unavailable)
    src_ip: str
    dst_ip: str
    src_port: str
    dst_port: str
    protocol: str
    info: str
    raw: dict[str, Any] = field(default_factory=dict, repr=False)


# ---------------------------------------------------------------------------
# tshark field lists
# ---------------------------------------------------------------------------

# Fields requested for every packet, regardless of protocol.
# We request both "iec104.*" and "iec60870_104.*"/"iec60870_asdu.*" variants
# because tshark dissector names vary across Wireshark versions.
_BASE_FIELDS = [
    "frame.number",
    "frame.time",
    "frame.time_epoch",
    "ip.src",
    "ip.dst",
    "tcp.srcport",
    "tcp.dstport",
    "frame.protocols",
    "_ws.col.Info",
    # Raw frame bytes (present when tshark is run with -x or on some builds)
    "frame.len",
    "frame.cap_len",
]

_PROTOCOL_FIELDS: dict[str, list[str]] = {
    "iec101": [
        "iec101.link_addr",
        "iec60870_101.link_addr",
        "iec60870_101.lad",
        "iec60870_asdu.type",
        "iec60870_asdu.causetx",
        "iec60870_asdu.addr",
        "iec60870_asdu.ioa",
        "iec101.type_id",
        "iec101.causeTx",
        "iec101.addr",
        "iec101.ioa",
        "iec101.dir",
        "iec60870_101.dir",
        "iec101.fc",
        "iec60870_101.fc",
        "iec101.frame_type",
        "iec60870_101.frame_type",
    ],
    "iec104": [
        # Classic dissector names (Wireshark ≤ 3.x)
        "iec104.apci.type",
        "iec104.apci.uType",
        "iec104.type_id",
        "iec104.causeTx",
        "iec104.addr",
        "iec104.oa",
        "iec104.ioa",
        "iec104.asdulength",
        # Newer dissector names (Wireshark 4.x / iec60870 plugin)
        "iec60870_104.apci.type",
        "iec60870_104.apci.utype",
        "iec60870_asdu.type",
        "iec60870_asdu.causetx",
        "iec60870_asdu.addr",
        "iec60870_asdu.ioa",
    ],
    "dnp3": [
        # Link layer
        "dnp3.src",
        "dnp3.dst",
        "dnp3.dl.src",          # alternate name in some builds
        "dnp3.dl.dst",
        "dnp3.ctl.dir",
        "dnp3.ctl.fcv",
        # Application layer — function code and flags
        "dnp3.al.func",
        "dnp3.al.uns",          # unsolicited bit in AL control byte
        # Object descriptor (string form, e.g. "Group 2, Var 1")
        "dnp3.al.obj",
        # Per-object-block fields (may appear as lists when multiple objects present)
        "dnp3.al.oblock.g",     # object group number
        "dnp3.al.oblock.v",     # object variation number
        "dnp3.al.index",        # object index
        # Data values
        "dnp3.al.ana",          # analog input value
        "dnp3.al.anaout",       # analog output value
        "dnp3.al.cnt",          # counter value
        "dnp3.al.biq.b",        # binary input quality (bit 0 = value)
        "dnp3.al.boq.b",        # binary output quality
        "dnp3.al.val",          # generic value field
        # IIN bytes (Internal Indications)
        "dnp3.al.iin",          # raw IIN word (2 bytes)
        # IIN bit fields — naming varies across Wireshark versions
        "dnp3.al.iin.rst",      # IIN1.7 Device Restart
        "dnp3.al.iin.dt",       # IIN1.6 Device Trouble
        "dnp3.al.iin.dol",      # IIN1.5 Digital Outputs Local / Local Control
        "dnp3.al.iin.nl",       # IIN1.4 Need Time
        "dnp3.al.iin.ev3",      # IIN1.3 Class 3 events available
        "dnp3.al.iin.ev2",      # IIN1.2 Class 2 events available
        "dnp3.al.iin.ev1",      # IIN1.1 Class 1 events available
        "dnp3.al.iin.brd",      # IIN1.0 Broadcast received
        "dnp3.al.iin.nfunc",    # IIN2.0 No function code implemented
        "dnp3.al.iin.obju",     # IIN2.1 Object unknown
        "dnp3.al.iin.piok",     # IIN2.2 Parameter error
        "dnp3.al.iin.nsfev",    # IIN2.3 Event buffer overflow
        "dnp3.al.iin.oae",      # IIN2.4 Already executing
        "dnp3.al.iin.cc",       # IIN2.5 Config corrupt
    ],
    "iccp": [
        # TCP session flags (SYN/FIN/RST for connection lifecycle detection)
        "tcp.flags.syn",
        "tcp.flags.fin",
        "tcp.flags.reset",
        "tcp.flags.ack",
        # COTP layer
        "cotp.li",              # length indicator (presence = COTP data)
        "cotp.cause",           # disconnect/reject cause code
        "cotp.class",
        # ACSE layer — PDU element presence sentinels
        "acse.aarq_element",    # Associate-Request
        "acse.aare_element",    # Associate-Response
        "acse.rlrq_element",    # Release-Request
        "acse.rlre_element",    # Release-Response
        "acse.abrt_element",    # Abort
        # ACSE result and diagnostics
        "acse.pci",
        "acse.result",
        "acse.reason",
        "acse.abort_source",
        "acse.abort_diagnostic",
        # MMS PDU type presence sentinels (any non-null value = PDU present)
        "mms.initiate_RequestPDU_element",
        "mms.initiate_ResponsePDU_element",
        "mms.confirmed_requestPDU",
        "mms.confirmed_RequestPDU_element",
        "mms.confirmed_responsePDU",
        "mms.confirmed_ResponsePDU_element",
        "mms.confirmed_errorPDU",
        "mms.confirmed_ErrorPDU_element",
        "mms.rejectPDU_element",
        "mms.cancel_requestPDU",
        "mms.cancel_responsePDU",
        "mms.cancel_errorPDU",
        "mms.conclude_requestPDU",
        "mms.conclude_RequestPDU_element",
        "mms.conclude_responsePDU",
        "mms.conclude_ResponsePDU_element",
        "mms.conclude_errorPDU",
        "mms.conclude_ErrorPDU_element",
        # MMS service details
        "mms.invokeID",
        "mms.service",
        "mms.rejectReason",
    ],
}

_DISPLAY_FILTERS: dict[str, str] = {
    "iec101": "iec101 or iec60870_101",
    "iec104": "iec104 or iec60870_104",
    "dnp3": "dnp3",
    "iccp": "mms or acse or cotp or tcp.port==102",
}

# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Decode override helpers
# ---------------------------------------------------------------------------

# tshark -d selector format: <table_name>==<value>,<dissector>
# e.g. "tcp.port==23377,iec60870_104"
_DECODE_RE = re.compile(r"^[A-Za-z0-9_.]+==\S+,[A-Za-z0-9_.\-]+$")

# Auto-hint dissectors for non-standard ports, keyed by protocol
_AUTO_DISSECTORS: dict[str, str] = {
    "iec104": "iec60870_104",
    "dnp3":   "dnp3",
    "iec101": "iec60870_101",
    # iccp uses COTP/MMS stack — tshark decodes via cotp dissector on tcp
    "iccp":   "cotp",
}


def validate_decode_values(values: list[str]) -> None:
    """Raise ValueError listing every malformed -d value."""
    bad = [v for v in values if not _DECODE_RE.match(v)]
    if bad:
        raise ValueError(
            "Malformed --decode value(s). Expected format: <table>==<value>,<dissector>\n"
            + "\n".join(f"  bad: {v!r}" for v in bad)
            + "\nExample: tcp.port==23377,iec60870_104"
        )


def auto_decode_hints(protocol: str, port: Optional[int]) -> list[str]:
    """Return auto-generated decode hints for non-standard ports.

    Returns an empty list when no port is given or no dissector is known.
    """
    if port is None:
        return []
    dissector = _AUTO_DISSECTORS.get(protocol.lower())
    if dissector is None:
        return []
    return [f"tcp.port=={port},{dissector}"]


def check_tshark() -> str:
    """Return the path to tshark or raise RuntimeError if not found."""
    path = shutil.which("tshark")
    if path is None:
        raise RuntimeError(
            "tshark not found on PATH. Install Wireshark/tshark and ensure it is accessible."
        )
    return path


def run_tshark(
    pcap_path: str,
    protocol: str,
    decode_overrides: Optional[list[str]] = None,
) -> list[Packet]:
    """
    Invoke tshark on *pcap_path* filtered by *protocol* and return Packet objects.

    Args:
        pcap_path:        Path to the pcap/pcapng file.
        protocol:         Protocol key (iec104 | dnp3 | iec101 | iccp).
        decode_overrides: Optional list of -d selector strings
                          (e.g. ["tcp.port==23377,iec60870_104"]).

    Raises:
        RuntimeError: tshark missing or non-zero exit.
        FileNotFoundError: *pcap_path* does not exist.
    """
    import os

    if not os.path.isfile(pcap_path):
        raise FileNotFoundError(f"PCAP file not found: {pcap_path}")

    tshark_bin = check_tshark()
    protocol_key = protocol.lower()

    fields = list(_BASE_FIELDS)
    fields.extend(_PROTOCOL_FIELDS.get(protocol_key, []))

    display_filter = _DISPLAY_FILTERS.get(protocol_key)

    cmd = [tshark_bin, "-r", pcap_path, "-T", "json", "-n"]
    if display_filter:
        cmd += ["-Y", display_filter]
    for override in (decode_overrides or []):
        cmd += ["-d", override]
    for f in fields:
        cmd += ["-e", f]

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("tshark timed out after 120 seconds.") from exc

    if result.returncode not in (0, 1):
        raise RuntimeError(
            f"tshark exited with code {result.returncode}.\n"
            f"stderr: {result.stderr.strip()}"
        )

    raw_text = result.stdout.strip()
    if not raw_text or raw_text == "[]":
        return []

    try:
        raw_packets = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Failed to parse tshark JSON output: {exc}") from exc

    return [_parse_packet(p) for p in raw_packets]


# ---------------------------------------------------------------------------
# Field extraction helpers (public — used by parsers)
# ---------------------------------------------------------------------------


def first_value(layers: dict[str, Any], *keys: str, default: str = "") -> str:
    """
    Try each key in order and return the first non-empty string found.

    Handles tshark's tendency to return scalar strings, single-element lists,
    or multi-element lists depending on version and field type.
    """
    for key in keys:
        val = layers.get(key)
        if val is None:
            continue
        if isinstance(val, list):
            if val:
                return str(val[0])
        elif str(val):
            return str(val)
    return default


def first_value_opt(layers: dict[str, Any], *keys: str) -> Optional[str]:
    """Like first_value but returns None instead of empty string when absent."""
    v = first_value(layers, *keys)
    return v if v else None


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

# Matches tshark frame.time_epoch (plain float string) or falls back to
# parsing frame.time text for HH:MM:SS.fractional component.
_TIME_HMS_RE = re.compile(r"(\d{2}):(\d{2}):(\d{2})\.(\d+)")


def _parse_epoch(layers: dict[str, Any]) -> float:
    """Return a float epoch from frame.time_epoch or a best-effort parse of frame.time."""
    epoch_raw = first_value(layers, "frame.time_epoch")
    if epoch_raw:
        try:
            return float(epoch_raw)
        except ValueError:
            pass

    # Fallback: extract HMS from frame.time string and compute intra-day seconds.
    # This is only used for relative timing (delta calculations) so absolute
    # epoch accuracy does not matter — same-day captures remain comparable.
    time_str = first_value(layers, "frame.time")
    m = _TIME_HMS_RE.search(time_str)
    if m:
        h, mn, s, frac = m.groups()
        frac_sec = float(f"0.{frac}")
        return int(h) * 3600 + int(mn) * 60 + int(s) + frac_sec
    return 0.0


def _parse_packet(raw: dict) -> Packet:
    """Convert a raw tshark JSON object into a Packet dataclass."""
    source = raw.get("_source", {})
    layers = source.get("layers", {})

    number_raw = first_value(layers, "frame.number", default="0")
    try:
        number = int(number_raw)
    except ValueError:
        number = 0

    info = first_value(layers, "_ws.col.Info", "frame.coloring_rule.string")

    return Packet(
        number=number,
        timestamp=first_value(layers, "frame.time"),
        timestamp_epoch=_parse_epoch(layers),
        src_ip=first_value(layers, "ip.src"),
        dst_ip=first_value(layers, "ip.dst"),
        src_port=first_value(layers, "tcp.srcport"),
        dst_port=first_value(layers, "tcp.dstport"),
        protocol=first_value(layers, "frame.protocols"),
        info=info,
        raw=layers,
    )
