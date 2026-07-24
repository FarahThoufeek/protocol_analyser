"""IEC 60870-5-104 event detection — classifies parsed packets into named protocol events.

An "event" is a higher-level semantic action derived from (type_id, cot) pairs or
U-frame subtype labels.  Events are the inputs to timeline building and timing analysis.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

from scada_analyzer.parsers.iec104 import IEC104Packet


class EventType(str, Enum):
    # General interrogation lifecycle
    GI_ACT = "C_IC_NA_1 Act"
    GI_ACTCON = "C_IC_NA_1 ActCon"
    GI_ACTTERM = "C_IC_NA_1 ActTerm"

    # Counter interrogation
    CI_ACT = "C_CI_NA_1 Act"
    CI_ACTCON = "C_CI_NA_1 ActCon"
    CI_ACTTERM = "C_CI_NA_1 ActTerm"

    # Single command
    SC_ACT = "C_SC_NA_1 Act"
    SC_ACTCON = "C_SC_NA_1 ActCon"
    SC_ACTTERM = "C_SC_NA_1 ActTerm"
    SC_DEACT = "C_SC_NA_1 Deact"
    SC_DEACTCON = "C_SC_NA_1 DeactCon"

    # Double command
    DC_ACT = "C_DC_NA_1 Act"
    DC_ACTCON = "C_DC_NA_1 ActCon"
    DC_ACTTERM = "C_DC_NA_1 ActTerm"

    # Setpoint commands (normalized / scaled / float)
    SE_NA_ACT = "C_SE_NA_1 Act"
    SE_NA_ACTCON = "C_SE_NA_1 ActCon"
    SE_NB_ACT = "C_SE_NB_1 Act"
    SE_NB_ACTCON = "C_SE_NB_1 ActCon"
    SE_NC_ACT = "C_SE_NC_1 Act"
    SE_NC_ACTCON = "C_SE_NC_1 ActCon"

    # Session control (U-frames)
    TESTFR_ACT = "TESTFR act"
    TESTFR_CON = "TESTFR con"
    STARTDT_ACT = "STARTDT act"
    STARTDT_CON = "STARTDT con"
    STOPDT_ACT = "STOPDT act"
    STOPDT_CON = "STOPDT con"

    # Data (monitoring direction) — grouped
    MONITORING_DATA = "Monitoring data"

    # Fallback
    UNKNOWN = "Unknown"


@dataclass
class IEC104Event:
    """A single named protocol event derived from an IEC104Packet."""

    event_type: EventType
    packet_number: int
    timestamp: str
    timestamp_epoch: float
    src_ip: str
    dst_ip: str
    src_port: str
    dst_port: str
    type_id: Optional[str]
    type_id_label: Optional[str]
    cot: Optional[str]
    cot_label: Optional[str]
    common_addr: Optional[str]
    type_ids: list[str] = field(default_factory=list)
    type_id_labels: list[str] = field(default_factory=list)
    originator_addr: Optional[str] = None
    negative: Optional[bool] = None
    test: Optional[bool] = None
    ioa: Optional[str] = None
    ioas: list[str] = field(default_factory=list)
    sq: Optional[str] = None
    numix: Optional[str] = None
    info: str = ""

    @property
    def ioa_count(self) -> int:
        """Return the number of IOAs decoded for this event."""
        try:
            return int(self.numix) if self.numix is not None else len(self.ioas)
        except ValueError:
            return len(self.ioas) if self.ioas else (1 if self.ioa else 0)

    @property
    def first_ioa(self) -> Optional[str]:
        """Return the first decoded IOA."""
        return self.ioas[0] if self.ioas else self.ioa

    @property
    def last_ioa(self) -> Optional[str]:
        """Return the last decoded IOA."""
        if len(self.ioas) > 1:
            return self.ioas[-1]
        if self.sq == "1" and self.ioa:
            try:
                return str(int(self.ioa) + self.ioa_count - 1)
            except ValueError:
                return self.ioa
        return self.ioa

    @property
    def flow(self) -> str:
        """Return 'A.B.C.D:port → X.Y.Z.W:port' for display."""
        src = f"{self.src_ip}:{self.src_port}" if self.src_port else self.src_ip
        dst = f"{self.dst_ip}:{self.dst_port}" if self.dst_port else self.dst_ip
        return f"{src} → {dst}"

    @property
    def hms(self) -> str:
        """Return HH:MM:SS.mmm extracted from raw timestamp string."""
        import re
        m = re.search(r"(\d{2}:\d{2}:\d{2}\.\d+)", self.timestamp)
        if m:
            # Truncate to milliseconds
            return m.group(1)[:12]
        return self.timestamp[:12]


# ---------------------------------------------------------------------------
# (type_id, cot) → EventType mapping
# ---------------------------------------------------------------------------

# cot "6"=Activation "7"=ActCon "8"=Deact "9"=DeactCon "10"=ActTerm
_TYPE_COT_MAP: dict[tuple[str, str], EventType] = {
    # General interrogation
    ("100", "6"): EventType.GI_ACT,
    ("100", "7"): EventType.GI_ACTCON,
    ("100", "10"): EventType.GI_ACTTERM,
    # Counter interrogation
    ("101", "6"): EventType.CI_ACT,
    ("101", "7"): EventType.CI_ACTCON,
    ("101", "10"): EventType.CI_ACTTERM,
    # Single command
    ("45", "6"): EventType.SC_ACT,
    ("45", "7"): EventType.SC_ACTCON,
    ("45", "10"): EventType.SC_ACTTERM,
    ("45", "8"): EventType.SC_DEACT,
    ("45", "9"): EventType.SC_DEACTCON,
    # Double command
    ("46", "6"): EventType.DC_ACT,
    ("46", "7"): EventType.DC_ACTCON,
    ("46", "10"): EventType.DC_ACTTERM,
    # Setpoint normalized
    ("48", "6"): EventType.SE_NA_ACT,
    ("48", "7"): EventType.SE_NA_ACTCON,
    # Setpoint scaled
    ("49", "6"): EventType.SE_NB_ACT,
    ("49", "7"): EventType.SE_NB_ACTCON,
    # Setpoint float
    ("50", "6"): EventType.SE_NC_ACT,
    ("50", "7"): EventType.SE_NC_ACTCON,
}

# Monitoring-direction type IDs (data, not commands)
_MONITORING_TYPE_IDS = {
    "1", "2", "3", "4", "5", "7", "9", "11", "13", "15",
    "20", "21", "30", "31", "32", "34", "36", "37", "38",
}

# U-frame label → EventType
_UTYPE_EVENT_MAP: dict[str, EventType] = {
    "TESTFR act": EventType.TESTFR_ACT,
    "TESTFR con": EventType.TESTFR_CON,
    "STARTDT act": EventType.STARTDT_ACT,
    "STARTDT con": EventType.STARTDT_CON,
    "STOPDT act": EventType.STOPDT_ACT,
    "STOPDT con": EventType.STOPDT_CON,
}

# ---------------------------------------------------------------------------
# Info-text fallbacks (used when tshark fields are absent)
# ---------------------------------------------------------------------------

_INFO_PATTERNS: list[tuple[str, EventType]] = [
    ("c_ic_na_1", EventType.GI_ACT),          # refined below by cot keyword
    ("general interrogation", EventType.GI_ACT),
    ("actcon", EventType.GI_ACTCON),
    ("actterm", EventType.GI_ACTTERM),
    ("c_sc_na_1", EventType.SC_ACT),
    ("c_dc_na_1", EventType.DC_ACT),
    ("c_se_na_1", EventType.SE_NA_ACT),
    ("c_se_nb_1", EventType.SE_NB_ACT),
    ("c_se_nc_1", EventType.SE_NC_ACT),
    ("testfr act", EventType.TESTFR_ACT),
    ("testfr con", EventType.TESTFR_CON),
    ("startdt act", EventType.STARTDT_ACT),
    ("startdt con", EventType.STARTDT_CON),
]


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def detect_events(packets: list[IEC104Packet]) -> list[IEC104Event]:
    """Classify each IEC104Packet into an IEC104Event."""
    return [_classify(pkt) for pkt in packets]


def _classify(pkt: IEC104Packet) -> IEC104Event:
    event_type = _determine_event_type(pkt)
    return IEC104Event(
        event_type=event_type,
        packet_number=pkt.packet_number,
        timestamp=pkt.timestamp,
        timestamp_epoch=pkt.timestamp_epoch,
        src_ip=pkt.src_ip,
        dst_ip=pkt.dst_ip,
        src_port=pkt.src_port,
        dst_port=pkt.dst_port,
        type_id=pkt.type_id,
        type_id_label=pkt.type_id_label,
        type_ids=pkt.type_ids,
        type_id_labels=pkt.type_id_labels,
        cot=pkt.cot,
        cot_label=pkt.cot_label,
        common_addr=pkt.common_addr,
        originator_addr=pkt.originator_addr,
        negative=pkt.negative,
        test=pkt.test,
        ioa=pkt.ioa,
        ioas=pkt.ioas,
        sq=pkt.sq,
        numix=pkt.numix,
        info=pkt.info,
    )


def _determine_event_type(pkt: IEC104Packet) -> EventType:
    # 1. U-frame session control events
    if pkt.u_type_label:
        ev = _UTYPE_EVENT_MAP.get(pkt.u_type_label)
        if ev:
            return ev

    # 2. Exact (type_id, cot) match
    if pkt.type_id and pkt.cot:
        ev = _TYPE_COT_MAP.get((pkt.type_id, pkt.cot))
        if ev:
            return ev

    # 3. Monitoring data (measurement/status frames)
    if pkt.type_id and pkt.type_id in _MONITORING_TYPE_IDS:
        return EventType.MONITORING_DATA

    # 4. Info-text heuristics when tshark fields are absent
    info_lower = pkt.info.lower()
    for pattern, ev in _INFO_PATTERNS:
        if pattern in info_lower:
            return ev

    if pkt.apci_type in ("S-frame", "I-frame", "U-frame"):
        return EventType.UNKNOWN

    return EventType.UNKNOWN
