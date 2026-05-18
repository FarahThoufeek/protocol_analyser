"""DNP3 packet parser — extracts structured fields from tshark Packet objects.

Field resolution tries multiple tshark key names to work across Wireshark versions:
  dnp3.*         — standard dissector fields
  dnp3.dl.*      — link-layer sub-dissector (some builds)
  dnp3.al.*      — application-layer sub-dissector
  dnp3.al.oblock.* — per-object-block fields (may be lists for multi-object APDUs)
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional

from scada_analyzer.capture.tshark_runner import Packet, first_value_opt, first_value

# ---------------------------------------------------------------------------
# Function code tables
# ---------------------------------------------------------------------------

# tshark may return function codes as decimal ints ("1", "129") or hex strings
# ("0x01", "0x81") depending on Wireshark version.  We normalise to decimal
# string keys and build both a decimal and hex look-up map.

_FC_NAMES: dict[str, str] = {
    "0":   "Confirm",
    "1":   "Read",
    "2":   "Write",
    "3":   "Select",
    "4":   "Operate",
    "5":   "Direct Operate",
    "6":   "Direct Operate No Ack",
    "7":   "Freeze",
    "8":   "Freeze No Ack",
    "9":   "Freeze Clear",
    "10":  "Freeze No Ack Clear",
    "11":  "Freeze At Time",
    "12":  "Freeze At Time No Ack",
    "13":  "Cold Restart",
    "14":  "Warm Restart",
    "15":  "Initialize Data",
    "16":  "Initialize Application",
    "17":  "Start Application",
    "18":  "Stop Application",
    "19":  "Enable Unsolicited",
    "20":  "Disable Unsolicited",
    "21":  "Assign Class",
    "22":  "Delay Measurement",
    "23":  "Record Current Time",
    "24":  "Open Time",
    "25":  "Close Time",
    "26":  "Delay Measurement",
    "27":  "Delete File",
    "28":  "Get File Info",
    "29":  "Authenticate File",
    "30":  "Abort File",
    "129": "Response",
    "130": "Unsolicited Response",
    "131": "Authentication Response",
}

# Hex aliases → decimal key  (tshark may emit "0x81" instead of "129")
_FC_HEX_TO_DEC: dict[str, str] = {
    f"0x{int(k):02x}": k for k in _FC_NAMES
}

# Function codes that carry CROB (control relay output block) — command activity
_FC_CONTROL = {"3", "4", "5", "6"}

# Function codes for unsolicited / response direction
_FC_UNSOLICITED = {"130"}
_FC_RESPONSE = {"129", "130"}

# ---------------------------------------------------------------------------
# Object group tables
# ---------------------------------------------------------------------------

_OBJ_GROUP_NAMES: dict[str, str] = {
    "1":  "Binary Input",
    "2":  "Binary Input Change",
    "3":  "Double-Bit Binary Input",
    "4":  "Double-Bit Binary Input Change",
    "10": "Binary Output",
    "11": "Binary Output Status",
    "12": "CROB",
    "20": "Counter",
    "21": "Frozen Counter",
    "22": "Counter Change Event",
    "23": "Frozen Counter Event",
    "30": "Analog Input",
    "31": "Frozen Analog Input",
    "32": "Analog Input Change",
    "40": "Analog Output Status",
    "41": "Analog Output Block",
    "42": "Analog Output Event",
    "50": "Time and Date",
    "51": "Time and Date CTO",
    "52": "Time Delay",
    "60": "Class Object",
    "70": "File Control",
    "80": "Internal Indications",
    "110": "Octet String",
    "111": "Octet String Event",
}

# Groups that represent binary input data
_BINARY_INPUT_GROUPS = {"1", "2", "3", "4"}
# Groups that represent analog/counter data
_ANALOG_GROUPS = {"30", "31", "32", "40", "41", "42"}
_COUNTER_GROUPS = {"20", "21", "22", "23"}

# ---------------------------------------------------------------------------
# IIN flag definitions
# (tshark field name, human label, is_abnormal)
# ---------------------------------------------------------------------------

IIN_FLAG_DEFS: list[tuple[str, str, bool]] = [
    ("dnp3.al.iin.rst",   "Device Restart",             True),
    ("dnp3.al.iin.dt",    "Device Trouble",              True),
    ("dnp3.al.iin.dol",   "Local Control",               True),
    ("dnp3.al.iin.nl",    "Need Time",                   False),
    ("dnp3.al.iin.ev3",   "Class 3 Events",              False),
    ("dnp3.al.iin.ev2",   "Class 2 Events",              False),
    ("dnp3.al.iin.ev1",   "Class 1 Events",              False),
    ("dnp3.al.iin.brd",   "Broadcast",                   False),
    ("dnp3.al.iin.nfunc", "No Function Code Impl",       True),
    ("dnp3.al.iin.obju",  "Object Unknown",              True),
    ("dnp3.al.iin.piok",  "Parameter Error",             True),
    ("dnp3.al.iin.nsfev", "Event Buffer Overflow",       True),
    ("dnp3.al.iin.oae",   "Already Executing",           True),
    ("dnp3.al.iin.cc",    "Config Corrupt",              True),
]

# Set of tshark field names that indicate an abnormal IIN condition
ABNORMAL_IIN_FIELDS: set[str] = {
    fld for fld, _, abnormal in IIN_FLAG_DEFS if abnormal
}

# ---------------------------------------------------------------------------
# Multi-key resolution aliases
# ---------------------------------------------------------------------------

_SRC_KEYS  = ("dnp3.src", "dnp3.dl.src")
_DST_KEYS  = ("dnp3.dst", "dnp3.dl.dst")
_FUNC_KEYS = ("dnp3.al.func",)
_UNS_KEYS  = ("dnp3.al.uns",)
_DIR_KEYS  = ("dnp3.ctl.dir",)
_OBJ_KEYS  = ("dnp3.al.obj",)
_GRP_KEYS  = ("dnp3.al.oblock.g",)
_VAR_KEYS  = ("dnp3.al.oblock.v",)
_IDX_KEYS  = ("dnp3.al.index",)
_ANA_KEYS  = ("dnp3.al.ana", "dnp3.al.anaout", "dnp3.al.val")
_CNT_KEYS  = ("dnp3.al.cnt",)
_BIQ_KEYS  = ("dnp3.al.biq.b", "dnp3.al.boq.b")


# ---------------------------------------------------------------------------
# Dataclass
# ---------------------------------------------------------------------------


@dataclass
class DNP3Packet:
    """Structured fields extracted from a single DNP3 packet."""

    packet_number: int
    timestamp: str
    timestamp_epoch: float
    src_ip: str
    dst_ip: str
    src_port: str
    dst_port: str
    info: str

    # DNP3 link-layer addresses (device-level, not IP-level)
    dnp3_src: Optional[str] = None
    dnp3_dst: Optional[str] = None

    # Application layer
    al_func: Optional[str] = None          # normalised decimal string, e.g. "1"
    al_func_label: Optional[str] = None    # human label, e.g. "Read"

    # Object info (first object block; full list in obj_blocks)
    al_obj: Optional[str] = None           # descriptor string, e.g. "Group 2, Var 1"
    obj_group: Optional[str] = None
    obj_variation: Optional[str] = None
    obj_index: Optional[str] = None        # first index value
    obj_value: Optional[str] = None        # first data value (analog/counter/BIQ)

    # All object blocks in the packet (group:variation strings)
    obj_blocks: list[str] = field(default_factory=list)

    # IIN flags — present only in Responses / Unsolicited Responses
    iin_raw: Optional[str] = None          # raw hex or decimal IIN word
    iin_set_flags: list[str] = field(default_factory=list)    # human labels of set bits
    iin_abnormal: bool = False             # True if any abnormal flag is set

    # Derived flags
    is_unsolicited: bool = False
    is_control: bool = False
    direction: Optional[str] = None        # "master→outstation" or "outstation→master"


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------


def parse(packets: list[Packet]) -> list[DNP3Packet]:
    """Return a list of DNP3Packet parsed from raw tshark Packet objects."""
    return [_parse_one(pkt) for pkt in packets]


def _parse_one(pkt: Packet) -> DNP3Packet:
    layers = pkt.raw

    # Function code — normalise hex/decimal variants to decimal string
    al_func_raw = first_value_opt(layers, *_FUNC_KEYS)
    al_func = _normalise_fc(al_func_raw)
    al_func_label = _FC_NAMES.get(al_func) if al_func else None

    # Direction
    dir_raw = first_value_opt(layers, *_DIR_KEYS)
    if dir_raw == "1":
        direction = "master→outstation"
    elif dir_raw == "0":
        direction = "outstation→master"
    else:
        direction = None

    # Unsolicited flag — tshark al.uns field OR func code 130
    uns_raw = first_value_opt(layers, *_UNS_KEYS)
    info_lower = pkt.info.lower()
    is_unsolicited = (
        al_func in _FC_UNSOLICITED or uns_raw == "1"
        if (al_func or uns_raw)
        else "unsolicited" in info_lower
    )

    # Control
    is_control = (
        al_func in _FC_CONTROL
        if al_func
        else any(kw in info_lower for kw in ("select", "operate", "direct operate", "crob"))
    )

    # Object blocks — handle scalar or list values from tshark
    groups = _all_values(layers, *_GRP_KEYS)
    variations = _all_values(layers, *_VAR_KEYS)
    obj_blocks: list[str] = []
    for g, v in zip(groups, variations):
        gname = _OBJ_GROUP_NAMES.get(g, f"Grp{g}")
        obj_blocks.append(f"{gname} Var{v}" if v else gname)
    # If we got groups but not via oblock, try the string descriptor
    al_obj = first_value_opt(layers, *_OBJ_KEYS)
    if not obj_blocks and al_obj:
        obj_blocks = [al_obj]

    obj_group = groups[0] if groups else None
    obj_var = variations[0] if variations else None
    obj_index = first_value_opt(layers, *_IDX_KEYS)
    obj_value = (
        first_value_opt(layers, *_ANA_KEYS)
        or first_value_opt(layers, *_CNT_KEYS)
        or _biq_value(first_value_opt(layers, *_BIQ_KEYS))
    )

    # IIN flags
    iin_raw = first_value_opt(layers, "dnp3.al.iin")
    iin_set: list[str] = []
    iin_abnormal = False
    for fld, label, is_bad in IIN_FLAG_DEFS:
        bit = first_value_opt(layers, fld)
        if bit and bit != "0" and bit.lower() not in ("false", "no"):
            iin_set.append(label)
            if is_bad:
                iin_abnormal = True
    # Fallback: if iin_raw is present and non-zero but no individual bits decoded,
    # mark as potentially abnormal for the report to note.
    if iin_raw and not iin_set:
        try:
            iin_word = int(iin_raw, 0)
            # Abnormal bits: IIN1.7(rst)=0x80, IIN1.6(dt)=0x40, IIN1.5(dol)=0x20
            # IIN2 byte: nfunc=0x01, obju=0x02, piok=0x04, nsfev=0x08, oae=0x10, cc=0x20
            # In a 16-bit IIN word: IIN1 is low byte, IIN2 is high byte
            iin1 = iin_word & 0xFF
            iin2 = (iin_word >> 8) & 0xFF
            if iin1 & 0xE0 or iin2 & 0x3F:  # any of the flagged bits
                iin_abnormal = True
        except (ValueError, TypeError):
            pass

    return DNP3Packet(
        packet_number=pkt.number,
        timestamp=pkt.timestamp,
        timestamp_epoch=pkt.timestamp_epoch,
        src_ip=pkt.src_ip,
        dst_ip=pkt.dst_ip,
        src_port=pkt.src_port,
        dst_port=pkt.dst_port,
        info=pkt.info,
        dnp3_src=first_value_opt(layers, *_SRC_KEYS),
        dnp3_dst=first_value_opt(layers, *_DST_KEYS),
        al_func=al_func,
        al_func_label=al_func_label,
        al_obj=al_obj,
        obj_group=obj_group,
        obj_variation=obj_var,
        obj_index=obj_index,
        obj_value=obj_value,
        obj_blocks=obj_blocks,
        iin_raw=iin_raw,
        iin_set_flags=iin_set,
        iin_abnormal=iin_abnormal,
        is_unsolicited=is_unsolicited,
        is_control=is_control,
        direction=direction,
    )


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _normalise_fc(raw: Optional[str]) -> Optional[str]:
    """Normalise tshark function code to a decimal string key.

    tshark may emit "0x01" (hex) or "1" (decimal) depending on version.
    Returns None if raw is None or unrecognised.
    """
    if raw is None:
        return None
    raw = raw.strip()
    # Try direct decimal lookup
    if raw in _FC_NAMES:
        return raw
    # Try hex lookup
    dec = _FC_HEX_TO_DEC.get(raw.lower())
    if dec:
        return dec
    # Try parsing as int (covers "0x81", "129", "0b10000001" etc.)
    try:
        return str(int(raw, 0))
    except (ValueError, TypeError):
        return raw  # return raw, label lookup will just return None


def _all_values(layers: dict, *keys: str) -> list[str]:
    """Return all values for the first key found, flattening list results."""
    for key in keys:
        val = layers.get(key)
        if val is None:
            continue
        if isinstance(val, list):
            return [str(v) for v in val if v is not None]
        return [str(val)]
    return []


def _biq_value(biq: Optional[str]) -> Optional[str]:
    """Extract the state bit from a binary input quality byte (bit 0)."""
    if biq is None:
        return None
    try:
        return str(int(biq, 0) & 0x01)
    except (ValueError, TypeError):
        return biq
