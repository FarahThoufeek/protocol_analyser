"""DNP3 event detection — classifies parsed packets into named protocol events.

An event captures the semantic meaning of a DNP3 APDU: Read, Response,
Unsolicited Response, Select, Operate, etc.  Events feed the timeline builder
and timing analysis engine in rules/dnp3_deep.py.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

from scada_analyzer.parsers.dnp3 import DNP3Packet, _BINARY_INPUT_GROUPS, _ANALOG_GROUPS, _COUNTER_GROUPS


class DNP3EventType(str, Enum):
    # Master→Outstation requests
    READ                   = "Read"
    WRITE                  = "Write"
    SELECT                 = "Select"
    OPERATE                = "Operate"
    DIRECT_OPERATE         = "Direct Operate"
    DIRECT_OPERATE_NO_ACK  = "Direct Operate No Ack"
    FREEZE                 = "Freeze"
    COLD_RESTART           = "Cold Restart"
    WARM_RESTART           = "Warm Restart"
    ENABLE_UNSOLICITED     = "Enable Unsolicited"
    DISABLE_UNSOLICITED    = "Disable Unsolicited"
    CONFIRM                = "Confirm"

    # Outstation→Master responses
    RESPONSE               = "Response"
    UNSOLICITED_RESPONSE   = "Unsolicited Response"

    # Specialised data events (classified by object group)
    BINARY_INPUT_CHANGE    = "Binary Input Change"
    ANALOG_INPUT           = "Analog Input"
    COUNTER                = "Counter"

    # Abnormal IIN
    IIN_ABNORMAL           = "IIN Abnormal"

    # Fallback
    UNKNOWN                = "Unknown"


# Function code (decimal string) → base EventType
_FC_EVENT: dict[str, DNP3EventType] = {
    "0":   DNP3EventType.CONFIRM,
    "1":   DNP3EventType.READ,
    "2":   DNP3EventType.WRITE,
    "3":   DNP3EventType.SELECT,
    "4":   DNP3EventType.OPERATE,
    "5":   DNP3EventType.DIRECT_OPERATE,
    "6":   DNP3EventType.DIRECT_OPERATE_NO_ACK,
    "7":   DNP3EventType.FREEZE,
    "8":   DNP3EventType.FREEZE,
    "9":   DNP3EventType.FREEZE,
    "10":  DNP3EventType.FREEZE,
    "13":  DNP3EventType.COLD_RESTART,
    "14":  DNP3EventType.WARM_RESTART,
    "19":  DNP3EventType.ENABLE_UNSOLICITED,
    "20":  DNP3EventType.DISABLE_UNSOLICITED,
    "129": DNP3EventType.RESPONSE,
    "130": DNP3EventType.UNSOLICITED_RESPONSE,
    "131": DNP3EventType.RESPONSE,
}

# Info-text patterns → EventType (used when tshark fields are absent)
_INFO_PATTERNS: list[tuple[str, DNP3EventType]] = [
    ("unsolicited response",   DNP3EventType.UNSOLICITED_RESPONSE),
    ("unsolicited",            DNP3EventType.UNSOLICITED_RESPONSE),
    ("direct operate no ack",  DNP3EventType.DIRECT_OPERATE_NO_ACK),
    ("direct operate",         DNP3EventType.DIRECT_OPERATE),
    ("select",                 DNP3EventType.SELECT),
    ("operate",                DNP3EventType.OPERATE),
    ("response",               DNP3EventType.RESPONSE),
    ("confirm",                DNP3EventType.CONFIRM),
    ("read",                   DNP3EventType.READ),
    ("write",                  DNP3EventType.WRITE),
    ("cold restart",           DNP3EventType.COLD_RESTART),
    ("warm restart",           DNP3EventType.WARM_RESTART),
    ("enable unsolicited",     DNP3EventType.ENABLE_UNSOLICITED),
    ("disable unsolicited",    DNP3EventType.DISABLE_UNSOLICITED),
    ("binary input",           DNP3EventType.BINARY_INPUT_CHANGE),
    ("analog input",           DNP3EventType.ANALOG_INPUT),
    ("counter",                DNP3EventType.COUNTER),
]


@dataclass
class DNP3Event:
    """A single named protocol event derived from a DNP3Packet."""

    event_type: DNP3EventType
    packet_number: int
    timestamp: str
    timestamp_epoch: float
    src_ip: str
    dst_ip: str
    src_port: str
    dst_port: str
    dnp3_src: Optional[str]
    dnp3_dst: Optional[str]
    al_func: Optional[str]
    al_func_label: Optional[str]
    obj_group: Optional[str]
    obj_variation: Optional[str]
    obj_index: Optional[str]
    obj_value: Optional[str]
    obj_time: Optional[str]
    obj_blocks: list[str]
    iin_set_flags: list[str]
    iin_abnormal: bool
    is_unsolicited: bool
    direction: Optional[str]
    info: str
    obj_groups: list[str] = field(default_factory=list)
    obj_variations: list[str] = field(default_factory=list)
    obj_indices: list[str] = field(default_factory=list)
    obj_values: list[str] = field(default_factory=list)
    obj_times: list[str] = field(default_factory=list)

    @property
    def flow(self) -> str:
        src = f"{self.src_ip}:{self.src_port}" if self.src_port else self.src_ip
        dst = f"{self.dst_ip}:{self.dst_port}" if self.dst_port else self.dst_ip
        return f"{src} → {dst}"

    @property
    def dnp3_flow(self) -> str:
        """DNP3 link-layer address flow (device-level identification)."""
        s = self.dnp3_src or "?"
        d = self.dnp3_dst or "?"
        return f"DNP3 {s}→{d}"

    @property
    def hms(self) -> str:
        m = re.search(r"(\d{2}:\d{2}:\d{2}\.\d+)", self.timestamp)
        if m:
            return m.group(1)[:12]
        return self.timestamp[:12]


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def detect_events(packets: list[DNP3Packet]) -> list[DNP3Event]:
    """Classify each DNP3Packet into a DNP3Event."""
    return [_classify(pkt) for pkt in packets]


def _classify(pkt: DNP3Packet) -> DNP3Event:
    event_type = _determine_type(pkt)
    return DNP3Event(
        event_type=event_type,
        packet_number=pkt.packet_number,
        timestamp=pkt.timestamp,
        timestamp_epoch=pkt.timestamp_epoch,
        src_ip=pkt.src_ip,
        dst_ip=pkt.dst_ip,
        src_port=pkt.src_port,
        dst_port=pkt.dst_port,
        dnp3_src=pkt.dnp3_src,
        dnp3_dst=pkt.dnp3_dst,
        al_func=pkt.al_func,
        al_func_label=pkt.al_func_label,
        obj_group=pkt.obj_group,
        obj_variation=pkt.obj_variation,
        obj_index=pkt.obj_index,
        obj_value=pkt.obj_value,
        obj_time=pkt.obj_time,
        obj_blocks=pkt.obj_blocks,
        obj_groups=pkt.obj_groups,
        obj_variations=pkt.obj_variations,
        obj_indices=pkt.obj_indices,
        obj_values=pkt.obj_values,
        obj_times=pkt.obj_times,
        iin_set_flags=pkt.iin_set_flags,
        iin_abnormal=pkt.iin_abnormal,
        is_unsolicited=pkt.is_unsolicited,
        direction=pkt.direction,
        info=pkt.info,
    )


def _determine_type(pkt: DNP3Packet) -> DNP3EventType:
    # 1. Explicit function code
    if pkt.al_func:
        base = _FC_EVENT.get(pkt.al_func)
        if base is not None:
            # Specialise responses by object group if present
            if base in (DNP3EventType.RESPONSE, DNP3EventType.UNSOLICITED_RESPONSE):
                groups = set(pkt.obj_groups or ([pkt.obj_group] if pkt.obj_group else []))
                if groups & _BINARY_INPUT_GROUPS:
                    return DNP3EventType.BINARY_INPUT_CHANGE
                if groups & _ANALOG_GROUPS:
                    return DNP3EventType.ANALOG_INPUT
                if groups & _COUNTER_GROUPS:
                    return DNP3EventType.COUNTER
                # Abnormal IIN takes precedence for display
                if pkt.iin_abnormal:
                    return DNP3EventType.IIN_ABNORMAL
            return base

    # 2. Info-text heuristics
    info_lower = pkt.info.lower()
    for pattern, ev in _INFO_PATTERNS:
        if pattern in info_lower:
            return ev

    return DNP3EventType.UNKNOWN
