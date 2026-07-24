"""tshark subprocess wrapper — runs tshark and returns parsed JSON packet data."""



import functools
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
    "frame.len",
    "frame.cap_len",
]



# ---------------------------------------------------------------------------
# Version-specific field lists.
#
# Wireshark ≤3.x used the standalone "iec104"/"iec101" dissectors.
# Wireshark ≥4.x replaced them with the shared "iec60870_104"/"iec60870_101"
# (link layer) + "iec60870_asdu" (application layer) dissectors.
#
# NOTE: passing a field name via -e that doesn't exist in the running
# tshark's field registry causes tshark to exit 1 with "aren't valid" —
# so the two generations' field names CANNOT simply be concatenated into
# one request the way iec104 alone previously was. They must be selected
# based on the actual running version.
# ---------------------------------------------------------------------------



_PROTOCOL_FIELDS_V3: dict[str, list[str]] = {
    "iec101": [
        "iec101.link_addr",
        "iec101.type_id",
        "iec101.causeTx",
        "iec101.addr",
        "iec101.ioa",
        "iec101.dir",
        "iec101.fc",
        "iec101.frame_type",
    ],

    "iec104": [
        "iec104.apci.type",
        "iec104.apci.uType",
        "iec104.type_id",
        "iec104.causeTx",
        "iec104.causeTx.negative",
        "iec104.causeTx.test",
        "iec104.addr",
        "iec104.oa",
        "iec104.ioa",
        "iec104.asdulength",
    ],

}



_PROTOCOL_FIELDS_V4: dict[str, list[str]] = {

    "iec101": [
        "iec60870_101.link_addr",
        "iec60870_101.lad",
        "iec60870_101.dir",
        "iec60870_101.fc",
        "iec60870_101.frame_type",
        "iec60870_asdu.type",
        "iec60870_asdu.causetx"
        "iec60870_asdu.addr",
        "iec60870_asdu.ioa",
    ],

    "iec104": [

        "iec60870_104.type",
        "iec60870_104.utype",
        "iec60870_104.tx",
        "iec60870_104.rx",
        "iec60870_104.apdulen",
        "iec60870_asdu.typeid",
        "iec60870_asdu.causetx",
        "iec60870_asdu.causetx.negative",
        "iec60870_asdu.causetx.test",
        "iec60870_asdu.addr",
        "iec60870_asdu.oa",
        "iec60870_asdu.ioa",
        "iec60870_asdu.sq",
        "iec60870_asdu.numix",
        "iec60870_asdu.siq",
        "iec60870_asdu.diq",
        "iec60870_asdu.qds",
        "iec60870_asdu.float",
        "iec60870_asdu.normval",
        "iec60870_asdu.scalval",
        "iec60870_asdu.cp24time",
        "iec60870_asdu.cp56time",
        "iec60870_asdu.qoi",
    ],

    "dnp3": [
        # Newer Wireshark builds expose typed point index aliases. Older
        # tshark 2.x rejects these field names, so keep them out of COMMON.
        "dnp3.al.point_index",
        "dnp3.al.bi.index",
        "dnp3.al.bi.static.index",
        "dnp3.al.bi.event.index",
        "dnp3.al.dbi.index",
        "dnp3.al.dbi.static.index",
        "dnp3.al.dbi.event.index",
        "dnp3.al.bo.index",
        "dnp3.al.bo.static.index",
        "dnp3.al.bo.event.index",
        "dnp3.al.bo.cmnd.index",
        "dnp3.al.counter.index",
        "dnp3.al.counter.static.index",
        "dnp3.al.counter.event.index",
        "dnp3.al.ai.index",
        "dnp3.al.ai.static.index",
        "dnp3.al.ai.event.index",
        "dnp3.al.ao.index",
        "dnp3.al.ao.static.index",
        "dnp3.al.ao.event.index",
        "dnp3.al.ao.cmnd.index",
        "dnp3.al.os.index",
        "dnp3.al.os.static.index",
        "dnp3.al.os.event.index",
    ],

}

# Field names that are stable across Wireshark 3.x and 4.x — no version
# split needed.

_PROTOCOL_FIELDS_COMMON: dict[str, list[str]] = {

    "dnp3": [
        # Link layer
        "dnp3.src",
        "dnp3.dst",
        "dnp3.ctl.dir",
        "dnp3.ctl.fcv",
        # Application layer — function code and flags
        "dnp3.al.func",
        "dnp3.al.uns",
        # Object descriptor
        "dnp3.al.obj",
        "dnp3.al.oblock.g",
        "dnp3.al.oblock.v",
        "dnp3.al.index",
        "dnp3.al.range.abs",
        "dnp3.al.timestamp",
        "dnp3.al.reltimestamp",
        # Data values
        "dnp3.al.ana.int",
        "dnp3.al.ana.float",
        "dnp3.al.ana.double",
        "dnp3.al.anaout.int",
        "dnp3.al.anaout.float",
        "dnp3.al.anaout.double",
        "dnp3.al.cnt",
        "dnp3.al.bit",
        "dnp3.al.2bit",
        # Quality flags
        "dnp3.al.biq.b0",
        "dnp3.al.biq.b1",
        "dnp3.al.biq.b7",
        "dnp3.al.boq.b0",
        "dnp3.al.boq.b1",
        "dnp3.al.boq.b7",
        # IIN
        "dnp3.al.iin",
        "dnp3.al.iin.rst",
        "dnp3.al.iin.dt",
        "dnp3.al.iin.dol",
        "dnp3.al.iin.tsr",
        "dnp3.al.iin.cls3d",
        "dnp3.al.iin.cls2d",
        "dnp3.al.iin.cls1d",
        "dnp3.al.iin.bmsg",
        "dnp3.al.iin.fcni",
        "dnp3.al.iin.obju",
        "dnp3.al.iin.pioor",
        "dnp3.al.iin.ebo",
        "dnp3.al.iin.oae",
        "dnp3.al.iin.cc",
    ],

    "iccp": [
        "tcp.flags.syn",
        "tcp.flags.fin",
        "tcp.flags.reset",
        "tcp.flags.ack",
        "cotp.li",
        "cotp.cause",
        "cotp.class",
        "acse.aarq_element",
        "acse.aare_element",
        "acse.rlrq_element",
        "acse.rlre_element",
        "acse.abrt_element",
        "acse.pci",
        "acse.result",
        "acse.abort_source",
        "acse.abort_diagnostic",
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
        "mms.invokeID",
        "mms.service",
        "mms.rejectReason",
    ],
}



# Display (-Y) filters differ between generations too — "iec104" as a
# protocol name doesn't exist in Wireshark ≥4.x, and vice versa.

_DISPLAY_FILTERS_V3: dict[str, str] = {

    "iec101": "iec101",
    "iec104": "iec104",
    "dnp3": "dnp3",
    "iccp": "mms or acse or cotp or tcp.port==102",
}



_DISPLAY_FILTERS_V4: dict[str, str] = {

    "iec101": "iec60870_101 or iec60870_asdu",
    "iec104": "iec60870_104",
    "dnp3": "dnp3",
    "iccp": "mms or acse or cotp or tcp.port==102",
}

_PROTOCOL_FIELDS = _PROTOCOL_FIELDS_COMMON
_DISPLAY_FILTERS = _DISPLAY_FILTERS_V4



# ---------------------------------------------------------------------------
# Decode override helpers
# ---------------------------------------------------------------------------



_DECODE_RE = re.compile(r"^[A-Za-z0-9_.]+==\S+,[A-Za-z0-9_.\-]+$")
_TSHARK_TIMEOUT_SECONDS = 600
_AUTO_DISSECTORS_V3: dict[str, str] = {

    "iec104": "iec104",
    "dnp3":   "dnp3",
    "iec101": "iec101",
    "iccp":   "cotp",
}



_AUTO_DISSECTORS_V4: dict[str, str] = {

    "iec104": "iec60870_104",
    "dnp3":   "dnp3",
    "iec101": "iec60870_101",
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





def auto_decode_hints(protocol: str, port: Optional[int], legacy: bool = False) -> list[str]:

    """Return auto-generated decode hints for non-standard ports.
    *legacy* selects the Wireshark ≤3.x dissector name (e.g. "iec104")
    vs the ≥4.x name (e.g. "iec60870_104"). Defaults to the modern name.
    Returns an empty list when no port is given or no dissector is known.
    """

    if port is None:
        return []
    table = _AUTO_DISSECTORS_V3 if legacy else _AUTO_DISSECTORS_V4
    dissector = table.get(protocol.lower())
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

# ---------------------------------------------------------------------------
# Version detection
# ---------------------------------------------------------------------------

_VERSION_RE = re.compile(r"(\d+)\.(\d+)\.(\d+)")

@functools.lru_cache(maxsize=None)

def get_tshark_version(tshark_bin: str) -> tuple[int, int, int]:

    """
    Query `tshark --version` and return a (major, minor, patch) tuple.
    Returns (0, 0, 0) if the version can't be determined — callers should
    treat this as "unknown" (handled as legacy-first by `_is_legacy`, with
    the run_tshark retry-fallback catching a wrong guess).
    """

    try:
        result = subprocess.run(
            [tshark_bin, "--version"], capture_output=True, text=True, timeout=10
        )
    except (subprocess.TimeoutExpired, OSError):
        return (0, 0, 0)

    match = _VERSION_RE.search(result.stdout or result.stderr)
    if not match:
        return (0, 0, 0)
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


@functools.lru_cache(maxsize=None)
def _available_tshark_fields(tshark_bin: str) -> Optional[frozenset[str]]:
    """Return field abbreviations supported by this tshark, or None on failure."""
    try:
        result = subprocess.run(
            [tshark_bin, "-G", "fields"],
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (subprocess.TimeoutExpired, OSError):
        return None

    if result.returncode != 0:
        return None

    fields: set[str] = set()
    for line in result.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) >= 3 and parts[0] == "F":
            fields.add(parts[2])
    return frozenset(fields) if fields else None


def _filter_supported_fields(tshark_bin: str, fields: list[str]) -> list[str]:
    """Drop requested -e fields that this tshark build does not know."""
    available = _available_tshark_fields(tshark_bin)
    if available is None:
        return fields
    return [field for field in fields if field in available]


def _is_legacy(version: tuple[int, int, int]) -> bool:

    """True if this is Wireshark <=3.x (legacy iec104/iec101 dissector names)."""

    major = version[0]
    if major == 0:
        return True  # unknown — assume legacy first, retry logic corrects if wrong
    return major <= 3


def _fields_for(protocol_key: str, legacy: bool) -> list[str]:

    version_table = _PROTOCOL_FIELDS_V3 if legacy else _PROTOCOL_FIELDS_V4
    return version_table.get(protocol_key, []) + _PROTOCOL_FIELDS_COMMON.get(protocol_key, [])


def _display_filter_for(protocol_key: str, legacy: bool) -> Optional[str]:

    table = _DISPLAY_FILTERS_V3 if legacy else _DISPLAY_FILTERS_V4
    return table.get(protocol_key)



def _try_tshark_with_fields(

    tshark_bin: str,
    pcap_path: str,
    display_filter: Optional[str],
    decode_overrides: Optional[list[str]],
    fields: list[str],
) -> tuple[bool, str, str, int]:

    """
    Try running tshark with given fields.
    Returns:
        (success, stdout, stderr, returncode)
    """

    cmd = [tshark_bin, "-r", pcap_path, "-T", "json", "-n"]
    if display_filter:
        cmd += ["-Y", display_filter]
    for override in (decode_overrides or []):
        cmd += ["-d", override]
    for f in fields:
        cmd += ["-e", f]

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=_TSHARK_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired:
        return True, "", f"tshark timed out after {_TSHARK_TIMEOUT_SECONDS} seconds", -1

    if result.returncode == 1 and "aren't valid" in result.stderr:
        return False, result.stdout, result.stderr, result.returncode

    return True, result.stdout, result.stderr, result.returncode


def run_tshark(

    pcap_path: str,
    protocol: str,
    decode_overrides: Optional[list[str]] = None,
) -> list[Packet]:

    """
    Invoke tshark on *pcap_path* filtered by *protocol* and return Packet objects.
    Selects field names and display filter based on the detected tshark
    version: Wireshark ≤3.x uses the legacy "iec104"/"iec101" dissectors,
    Wireshark ≥4.x uses "iec60870_104"/"iec60870_101"/"iec60870_asdu".
    If the version-based guess is rejected by tshark (unknown version,
    custom build, mismatched plugin), it retries once with the other
    generation's field set before failing.

    Args:
        pcap_path:        Path to the pcap/pcapng file.
        protocol:         Protocol key (iec104 | dnp3 | iec101 | iccp).
        decode_overrides: Optional list of -d selector strings
                          (e.g. ["tcp.port==23377,iec60870_104"]).
    Raises:

        RuntimeError: tshark missing or non-zero exit.
        FileNotFoundError: *pcap_path* does not exist.
    """
    import os.path

    if not os.path.isfile(pcap_path):
        raise FileNotFoundError(f"PCAP file not found: {pcap_path}")



    tshark_bin = check_tshark()
    protocol_key = protocol.lower()
    version = get_tshark_version(tshark_bin)
    legacy = _is_legacy(version)
    base_fields = list(_BASE_FIELDS)
    all_fields = _filter_supported_fields(
        tshark_bin,
        base_fields + _fields_for(protocol_key, legacy),
    )
    display_filter = _display_filter_for(protocol_key, legacy)
    success, stdout, stderr, returncode = _try_tshark_with_fields(
        tshark_bin, pcap_path, display_filter, decode_overrides, all_fields
    )



    # Version-based guess was wrong (unknown version string, custom build,
    # mixed dissector plugins) — retry once with the other generation.

    if not success and "aren't valid" in stderr:
        other_legacy = not legacy
        retry_fields = _filter_supported_fields(
            tshark_bin,
            base_fields + _fields_for(protocol_key, other_legacy),
        )
        retry_filter = _display_filter_for(protocol_key, other_legacy)
        success, stdout, stderr, returncode = _try_tshark_with_fields(
            tshark_bin, pcap_path, retry_filter, decode_overrides, retry_fields
        )



    if not success:
        raise RuntimeError(
            f"tshark rejected one or more requested fields.\n"
            f"stderr: {stderr.strip()}"
        )

    if returncode != 0:
        raise RuntimeError(
            f"tshark exited with code {returncode}.\n"
            f"stderr: {stderr.strip()}"
        )

    raw_text = stdout.strip()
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

_TIME_HMS_RE = re.compile(r"(\d{2}):(\d{2}):(\d{2})\.(\d+)")

def _parse_epoch(layers: dict[str, Any]) -> float:
    """Return a float epoch from frame.time_epoch or a best-effort parse of frame.time."""
    epoch_raw = first_value(layers, "frame.time_epoch")
    if epoch_raw:
        try:
            return float(epoch_raw)
        except ValueError:
            pass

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
