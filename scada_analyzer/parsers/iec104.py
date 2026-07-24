"""IEC 60870-5-104 packet parser — extracts structured fields from tshark Packet objects.

Field resolution tries multiple tshark key names so the parser works across
Wireshark versions that use different dissector naming conventions:
  iec104.*          — classic dissector (Wireshark ≤ 3.x)
  iec60870_104.*    — newer naming (Wireshark 4.x)
  iec60870_asdu.*   — ASDU sub-dissector
"""

from dataclasses import dataclass, field
from typing import Optional

from scada_analyzer.capture.tshark_runner import Packet, first_value_opt

# ---------------------------------------------------------------------------
# Look-up tables
# ---------------------------------------------------------------------------

# APCI type codes (decimal string as returned by tshark)
APCI_TYPE_LABELS: dict[str, str] = {
    "0": "I-frame",
    "1": "S-frame",
    "3": "U-frame",
}

# U-frame subtypes
UTYPE_LABELS: dict[str, str] = {
    "1": "STARTDT act",
    "2": "STARTDT con",
    "4": "STOPDT act",
    "8": "STOPDT con",
    "16": "TESTFR act",
    "32": "TESTFR con",
}

# Cause of Transmission numeric → label
COT_LABELS: dict[str, str] = {
    "1": "Periodic",
    "2": "Background",
    "3": "Spontaneous",
    "4": "Initialized",
    "5": "Request",
    "6": "Activation",
    "7": "ActCon",
    "8": "Deactivation",
    "9": "DeactCon",
    "10": "ActTerm",
    "11": "RetRemote",
    "12": "RetLocal",
    "13": "FileTransfer",
    "20": "Interrogation",
    "21": "CounterInterrogation",
    "40": "ParameterActivation",
    "44": "Test",
    "45": "ResetProcess",
    "46": "UnknownType",
    "47": "UnknownCOT",
    "48": "UnknownCA",
    "49": "UnknownIOA",
    "70": "EndOfInitialization",
}

# ASDU type numeric → mnemonic
TYPE_ID_LABELS: dict[str, str] = {
    "1": "M_SP_NA_1",
    "2": "M_SP_TA_1",
    "3": "M_DP_NA_1",
    "4": "M_DP_TA_1",
    "5": "M_ST_NA_1",
    "7": "M_BO_NA_1",
    "9": "M_ME_NA_1",
    "11": "M_ME_NB_1",
    "13": "M_ME_NC_1",
    "15": "M_IT_NA_1",
    "20": "M_PS_NA_1",
    "21": "M_ME_ND_1",
    "30": "M_SP_TB_1",
    "31": "M_DP_TB_1",
    "32": "M_ST_TB_1",
    "34": "M_BO_TB_1",
    "36": "M_ME_TD_1",
    "37": "M_ME_TE_1",
    "38": "M_ME_TF_1",
    "45": "C_SC_NA_1",
    "46": "C_DC_NA_1",
    "47": "C_RC_NA_1",
    "48": "C_SE_NA_1",
    "49": "C_SE_NB_1",
    "50": "C_SE_NC_1",
    "51": "C_BO_NA_1",
    "58": "C_SC_TA_1",
    "59": "C_DC_TA_1",
    "60": "C_RC_TA_1",
    "61": "C_SE_TA_1",
    "62": "C_SE_TB_1",
    "63": "C_SE_TC_1",
    "64": "C_BO_TA_1",
    "100": "C_IC_NA_1",
    "101": "C_CI_NA_1",
    "102": "C_RD_NA_1",
    "103": "C_CS_NA_1",
    "104": "C_TS_NA_1",
    "105": "C_RP_NA_1",
    "110": "P_ME_NA_1",
    "111": "P_ME_NB_1",
    "112": "P_ME_NC_1",
    "113": "P_AC_NA_1",
}

# Type IDs that represent interrogation commands
INTERROGATION_TYPE_IDS = {"100", "101"}

# Type IDs that represent command/control actions
CONTROL_TYPE_IDS = {
    "45", "46", "47", "48", "49", "50",
    "51", "58", "59", "60", "61", "62", "63", "64",
}

# COT values that represent control activity
CONTROL_COT_VALUES = {"3", "4", "5", "6", "7", "8", "9", "10"}

# ---------------------------------------------------------------------------
# Multi-key field resolution — ordered lists tried left-to-right
# ---------------------------------------------------------------------------

_APCI_TYPE_KEYS = ("iec104.apci.type", "iec60870_104.apci.type", "iec60870_104.type")
_UTYPE_KEYS = ("iec104.apci.uType", "iec60870_104.apci.utype", "iec60870_104.utype")
_TYPE_ID_KEYS = ("iec104.type_id", "iec60870_asdu.type", "iec60870_asdu.typeid")
_COT_KEYS = ("iec104.causeTx", "iec60870_asdu.causetx")
_NEGATIVE_KEYS = (
    "iec104.causeTx.negative",
    "iec104.causetx.negative",
    "iec60870_asdu.causetx.negative",
    "iec60870_asdu.negative",
)
_TEST_KEYS = (
    "iec104.causeTx.test",
    "iec104.causetx.test",
    "iec60870_asdu.causetx.test",
    "iec60870_asdu.test",
)
_ADDR_KEYS = ("iec104.addr", "iec60870_asdu.addr")
_OA_KEYS = ("iec104.oa", "iec60870_asdu.oa")
_IOA_KEYS = ("iec104.ioa", "iec60870_asdu.ioa")
_SQ_KEYS = ("iec104.sq", "iec60870_asdu.sq")
_NUMIX_KEYS = ("iec104.numix", "iec60870_asdu.numix")


# ---------------------------------------------------------------------------
# Dataclass
# ---------------------------------------------------------------------------


@dataclass
class IEC104Packet:
    """Structured fields extracted from a single IEC 104 packet."""

    packet_number: int
    timestamp: str           # raw frame.time string
    timestamp_epoch: float   # seconds since epoch (for timing calculations)
    src_ip: str
    dst_ip: str
    src_port: str
    dst_port: str
    info: str                # _ws.col.Info text

    # APCI layer
    apci_type: Optional[str] = None       # "I-frame" / "S-frame" / "U-frame"
    u_type_label: Optional[str] = None    # e.g. "STARTDT act"

    # ASDU fields (only present in I-frames)
    type_id: Optional[str] = None         # numeric string, e.g. "100"
    type_id_label: Optional[str] = None   # mnemonic, e.g. "C_IC_NA_1"
    type_ids: list[str] = field(default_factory=list)
    type_id_labels: list[str] = field(default_factory=list)
    cot: Optional[str] = None             # numeric string
    cot_label: Optional[str] = None       # human label, e.g. "Activation"
    negative: Optional[bool] = None
    test: Optional[bool] = None
    common_addr: Optional[str] = None
    originator_addr: Optional[str] = None
    ioa: Optional[str] = None
    ioas: list[str] = field(default_factory=list)
    sq: Optional[str] = None
    numix: Optional[str] = None

    # Derived flags
    is_interrogation: bool = False
    is_control: bool = False
    is_test_frame: bool = False


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------


def parse(packets: list[Packet]) -> list[IEC104Packet]:
    """Return a list of IEC104Packet parsed from raw tshark Packet objects."""
    return [_parse_one(pkt) for pkt in packets]


def _normalize_int_string(value: Optional[str]) -> Optional[str]:
    """Normalize tshark decimal/hex integer strings to plain decimal strings."""
    if value is None:
        return None
    try:
        return str(int(value, 0))
    except ValueError:
        return value


def _all_values(layers: dict, *keys: str) -> list[str]:
    """Return all values for the first key found, flattening list results."""
    for key in keys:
        val = layers.get(key)
        if val is None:
            continue
        if isinstance(val, list):
            return [str(v) for v in val if str(v)]
        if str(val):
            return [str(val)]
    return []


def _normalize_bool(value: Optional[str]) -> Optional[bool]:
    """Normalize tshark boolean/bit strings to bool."""
    if value is None:
        return None
    normalized = str(value).strip().lower()
    if normalized in ("1", "true", "yes", "set"):
        return True
    if normalized in ("0", "false", "no", "unset"):
        return False
    return None


def _parse_one(pkt: Packet) -> IEC104Packet:
    layers = pkt.raw

    apci_type_raw = _normalize_int_string(first_value_opt(layers, *_APCI_TYPE_KEYS))
    apci_label = APCI_TYPE_LABELS.get(apci_type_raw) if apci_type_raw else None

    u_raw = _normalize_int_string(first_value_opt(layers, *_UTYPE_KEYS))
    u_label = UTYPE_LABELS.get(u_raw) if u_raw else None

    type_ids = [
        normalized
        for normalized in (_normalize_int_string(value) for value in _all_values(layers, *_TYPE_ID_KEYS))
        if normalized is not None
    ]
    type_id = type_ids[0] if type_ids else None
    type_id_label = TYPE_ID_LABELS.get(type_id) if type_id else None
    type_id_labels = [TYPE_ID_LABELS.get(value, value) for value in type_ids]

    cot = _normalize_int_string(first_value_opt(layers, *_COT_KEYS))
    cot_label = COT_LABELS.get(cot) if cot else None
    negative = _normalize_bool(first_value_opt(layers, *_NEGATIVE_KEYS))
    test = _normalize_bool(first_value_opt(layers, *_TEST_KEYS))
    if cot is not None:
        negative = False if negative is None else negative
        test = False if test is None else test

    common_addr = first_value_opt(layers, *_ADDR_KEYS)
    oa = first_value_opt(layers, *_OA_KEYS)
    ioas = [
        normalized
        for normalized in (_normalize_int_string(value) for value in _all_values(layers, *_IOA_KEYS))
        if normalized is not None
    ]
    ioa = ioas[0] if ioas else None
    sq = _normalize_int_string(first_value_opt(layers, *_SQ_KEYS))
    numix = _normalize_int_string(first_value_opt(layers, *_NUMIX_KEYS))

    # Derived flags — prefer explicit fields, fall back to info-text heuristics
    info_lower = pkt.info.lower()

    is_test_frame = u_label in ("TESTFR act", "TESTFR con") if u_label else False

    if type_id is not None:
        is_interrogation = type_id in INTERROGATION_TYPE_IDS
        is_control = type_id in CONTROL_TYPE_IDS or (cot in CONTROL_COT_VALUES if cot else False)
    else:
        is_interrogation = "interrogation" in info_lower or "c_ic" in info_lower
        is_control = "command" in info_lower or "control" in info_lower or "c_sc" in info_lower

    return IEC104Packet(
        packet_number=pkt.number,
        timestamp=pkt.timestamp,
        timestamp_epoch=pkt.timestamp_epoch,
        src_ip=pkt.src_ip,
        dst_ip=pkt.dst_ip,
        src_port=pkt.src_port,
        dst_port=pkt.dst_port,
        info=pkt.info,
        apci_type=apci_label,
        u_type_label=u_label,
        type_id=type_id,
        type_id_label=type_id_label,
        type_ids=type_ids,
        type_id_labels=type_id_labels,
        cot=cot,
        cot_label=cot_label,
        negative=negative,
        test=test,
        common_addr=common_addr,
        originator_addr=oa,
        ioa=ioa,
        ioas=ioas,
        sq=sq,
        numix=numix,
        is_interrogation=is_interrogation,
        is_control=is_control,
        is_test_frame=is_test_frame,
    )
