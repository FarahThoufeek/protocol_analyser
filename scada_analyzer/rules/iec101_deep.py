"""IEC 60870-5-101 deep analysis — timing, timeline, and warning rules.

This module classifies IEC101Packet objects into named protocol events, correlates
activation→confirmation→termination sequences, and produces an IEC101DeepSummary
containing:
  - all base statistics (delegated to iec101_rules.analyze)
  - a chronological protocol timeline
  - per-command timing measurements
  - enriched warnings derived from timing thresholds
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

from scada_analyzer.parsers.iec101 import IEC101Packet
from scada_analyzer.rules.engine import Issue
from scada_analyzer.rules.iec101_rules import IEC101Summary, analyze as _base_analyze

DEFAULT_DELAY_THRESHOLD_MS: int = 3000

_PROTO = "IEC101"


# ---------------------------------------------------------------------------
# Event classification
# ---------------------------------------------------------------------------

class IEC101EventType(str, Enum):
    # General interrogation (type_id 100)
    GI_ACT      = "C_IC_NA_1 Act"
    GI_ACTCON   = "C_IC_NA_1 ActCon"
    GI_ACTTERM  = "C_IC_NA_1 ActTerm"

    # Counter interrogation (type_id 101)
    CI_ACT      = "C_CI_NA_1 Act"
    CI_ACTCON   = "C_CI_NA_1 ActCon"
    CI_ACTTERM  = "C_CI_NA_1 ActTerm"

    # Single command (type_id 45)
    SC_ACT      = "C_SC_NA_1 Act"
    SC_ACTCON   = "C_SC_NA_1 ActCon"
    SC_ACTTERM  = "C_SC_NA_1 ActTerm"

    # Double command (type_id 46)
    DC_ACT      = "C_DC_NA_1 Act"
    DC_ACTCON   = "C_DC_NA_1 ActCon"
    DC_ACTTERM  = "C_DC_NA_1 ActTerm"

    # Regulating step command (type_id 47)
    RC_ACT      = "C_RC_NA_1 Act"
    RC_ACTCON   = "C_RC_NA_1 ActCon"
    RC_ACTTERM  = "C_RC_NA_1 ActTerm"

    # Setpoint commands (type_ids 48-51)
    SE_ACT      = "C_SE Act"
    SE_ACTCON   = "C_SE ActCon"

    # Link layer
    LINK_RESET  = "Link Reset"
    LINK_TEST   = "Link Test"
    LINK_STATUS = "Link Status"
    LINK_ACK    = "Link ACK"
    LINK_NACK   = "Link NACK"

    # Negative acknowledgement (COT 44-47)
    NEGATIVE_ACK = "Negative ACK"

    # Monitoring data (slave→master, no command type)
    MONITORING_DATA = "Monitoring data"

    UNKNOWN = "Unknown"


# COT values in IEC101/IEC104 ASDU layer
_COT_ACT     = "6"
_COT_ACTCON  = "7"
_COT_DEACT   = "8"
_COT_DEACTCON = "9"
_COT_ACTTERM = "10"
_COT_NEG     = {"44", "45", "46", "47"}

# type_id → base command name
_TYPEID_NAME: dict[str, str] = {
    "45": "C_SC_NA_1",
    "46": "C_DC_NA_1",
    "47": "C_RC_NA_1",
    "48": "C_SE_NA_1",
    "49": "C_SE_NB_1",
    "50": "C_SE_NC_1",
    "51": "C_SE_ND_1",
    "100": "C_IC_NA_1",
    "101": "C_CI_NA_1",
}

_ACT_MAP: dict[str, IEC101EventType] = {
    "C_IC_NA_1": IEC101EventType.GI_ACT,
    "C_CI_NA_1": IEC101EventType.CI_ACT,
    "C_SC_NA_1": IEC101EventType.SC_ACT,
    "C_DC_NA_1": IEC101EventType.DC_ACT,
    "C_RC_NA_1": IEC101EventType.RC_ACT,
}
_ACTCON_MAP: dict[str, IEC101EventType] = {
    "C_IC_NA_1": IEC101EventType.GI_ACTCON,
    "C_CI_NA_1": IEC101EventType.CI_ACTCON,
    "C_SC_NA_1": IEC101EventType.SC_ACTCON,
    "C_DC_NA_1": IEC101EventType.DC_ACTCON,
    "C_RC_NA_1": IEC101EventType.RC_ACTCON,
}
_ACTTERM_MAP: dict[str, IEC101EventType] = {
    "C_IC_NA_1": IEC101EventType.GI_ACTTERM,
    "C_CI_NA_1": IEC101EventType.CI_ACTTERM,
    "C_SC_NA_1": IEC101EventType.SC_ACTTERM,
    "C_DC_NA_1": IEC101EventType.DC_ACTTERM,
    "C_RC_NA_1": IEC101EventType.RC_ACTTERM,
}

# Commands that expect ActTerm
_EXPECTS_TERM = frozenset({"C_IC_NA_1", "C_CI_NA_1"})


# ---------------------------------------------------------------------------
# Result dataclasses
# ---------------------------------------------------------------------------

@dataclass
class IEC101Event:
    """A single named protocol event derived from an IEC101Packet."""

    event_type: IEC101EventType
    packet_number: int
    hms: str              # HH:MM:SS.mmm — last 12 chars of timestamp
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
    link_addr: Optional[str]
    ioa: Optional[str]
    direction: Optional[str]
    info: str


@dataclass
class IEC101TimelineEntry:
    """One row in the protocol timeline."""

    hms: str
    flow: str          # e.g. "master→slave" or "192.168.1.1→192.168.1.2"
    event_label: str
    detail: str        # e.g. "TypeID=100 CA=1"


@dataclass
class IEC101TimingRecord:
    """Measured delay between command activation and its confirmation/termination."""

    command_type: str          # e.g. "C_IC_NA_1"
    act_packet: int
    act_epoch: float
    con_packet: Optional[int] = None
    con_epoch: Optional[float] = None
    term_packet: Optional[int] = None
    term_epoch: Optional[float] = None

    @property
    def actcon_delay_ms(self) -> Optional[float]:
        if self.con_epoch is not None:
            return (self.con_epoch - self.act_epoch) * 1000
        return None

    @property
    def actterm_duration_ms(self) -> Optional[float]:
        if self.term_epoch is not None:
            return (self.term_epoch - self.act_epoch) * 1000
        return None


@dataclass
class IEC101DeepSummary:
    """Full deep-analysis result for an IEC 101 capture."""

    base: IEC101Summary
    events: list[IEC101Event] = field(default_factory=list)
    timeline: list[IEC101TimelineEntry] = field(default_factory=list)
    timings: list[IEC101TimingRecord] = field(default_factory=list)
    event_type_counts: dict[str, int] = field(default_factory=dict)
    warnings: list[Issue] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def analyze_deep(
    packets: list[IEC101Packet],
    delay_threshold_ms: int = DEFAULT_DELAY_THRESHOLD_MS,
) -> IEC101DeepSummary:
    """Run full deep analysis and return an IEC101DeepSummary."""
    base = _base_analyze(packets)
    events = _detect_events(packets)

    summary = IEC101DeepSummary(base=base, events=events)
    summary.event_type_counts = dict(Counter(ev.event_type.value for ev in events).most_common())
    summary.timeline = _build_timeline(events)
    summary.timings = _build_timings(events)
    summary.warnings = _run_deep_rules(events, summary.timings, delay_threshold_ms)

    return summary


# ---------------------------------------------------------------------------
# Event detection
# ---------------------------------------------------------------------------

def _detect_events(packets: list[IEC101Packet]) -> list[IEC101Event]:
    return [_classify(pkt) for pkt in packets]


def _classify(pkt: IEC101Packet) -> IEC101Event:
    hms = pkt.timestamp[-12:] if len(pkt.timestamp) >= 12 else pkt.timestamp
    cmd_name = _TYPEID_NAME.get(pkt.type_id or "", "") if pkt.type_id else ""

    # Link-layer events (no ASDU)
    if pkt.is_link_state:
        fc_label = (pkt.link_fc_label or "").lower()
        if "reset" in fc_label:
            etype = IEC101EventType.LINK_RESET
        elif "test" in fc_label:
            etype = IEC101EventType.LINK_TEST
        elif "nack" in fc_label:
            etype = IEC101EventType.LINK_NACK
        elif "ack" in fc_label:
            etype = IEC101EventType.LINK_ACK
        else:
            etype = IEC101EventType.LINK_STATUS
        return _make_event(etype, pkt, hms)

    # Negative ACK (COT 44-47)
    if pkt.is_negative_ack:
        return _make_event(IEC101EventType.NEGATIVE_ACK, pkt, hms)

    # Command lifecycle via (type_id, cot)
    if cmd_name and pkt.cot:
        if pkt.cot == _COT_ACT:
            etype = _ACT_MAP.get(cmd_name, IEC101EventType.UNKNOWN)
        elif pkt.cot == _COT_ACTCON:
            etype = _ACTCON_MAP.get(cmd_name, IEC101EventType.UNKNOWN)
        elif pkt.cot == _COT_ACTTERM:
            etype = _ACTTERM_MAP.get(cmd_name, IEC101EventType.UNKNOWN)
        elif pkt.cot in (_COT_DEACT, _COT_DEACTCON):
            etype = IEC101EventType.UNKNOWN
        elif cmd_name.startswith("C_SE"):
            etype = (IEC101EventType.SE_ACT if pkt.cot == _COT_ACT
                     else IEC101EventType.SE_ACTCON)
        else:
            etype = IEC101EventType.UNKNOWN
        return _make_event(etype, pkt, hms)

    # Monitoring data (slave→master, no command type_id)
    if pkt.type_id and pkt.direction == "slave→master":
        return _make_event(IEC101EventType.MONITORING_DATA, pkt, hms)

    # Info-text heuristics
    info_lower = pkt.info.lower()
    if "interrogation" in info_lower:
        if "actcon" in info_lower or "actterm" in info_lower:
            etype = IEC101EventType.GI_ACTCON if "actcon" in info_lower else IEC101EventType.GI_ACTTERM
        else:
            etype = IEC101EventType.GI_ACT
        return _make_event(etype, pkt, hms)

    return _make_event(IEC101EventType.UNKNOWN, pkt, hms)


def _make_event(etype: IEC101EventType, pkt: IEC101Packet, hms: str) -> IEC101Event:
    return IEC101Event(
        event_type=etype,
        packet_number=pkt.packet_number,
        hms=hms,
        timestamp_epoch=pkt.timestamp_epoch,
        src_ip=pkt.src_ip,
        dst_ip=pkt.dst_ip,
        src_port=pkt.src_port,
        dst_port=pkt.dst_port,
        type_id=pkt.type_id,
        type_id_label=pkt.type_id_label,
        cot=pkt.cot,
        cot_label=pkt.cot_label,
        common_addr=pkt.common_addr,
        link_addr=pkt.link_addr,
        ioa=pkt.ioa,
        direction=pkt.direction,
        info=pkt.info,
    )


# ---------------------------------------------------------------------------
# Timeline
# ---------------------------------------------------------------------------

def _build_timeline(events: list[IEC101Event]) -> list[IEC101TimelineEntry]:
    entries = []
    for ev in events:
        if ev.src_ip and ev.dst_ip:
            flow = f"{ev.src_ip}→{ev.dst_ip}"
        elif ev.direction:
            flow = ev.direction
        else:
            flow = "?"

        parts = []
        if ev.type_id_label:
            parts.append(f"TypeID={ev.type_id_label}")
        elif ev.type_id:
            parts.append(f"TypeID={ev.type_id}")
        if ev.common_addr:
            parts.append(f"CA={ev.common_addr}")
        if ev.link_addr:
            parts.append(f"LA={ev.link_addr}")
        if ev.ioa:
            parts.append(f"IOA={ev.ioa}")
        detail = "  ".join(parts) if parts else ev.info[:60]

        entries.append(IEC101TimelineEntry(
            hms=ev.hms,
            flow=flow,
            event_label=ev.event_type.value,
            detail=detail,
        ))
    return entries


# ---------------------------------------------------------------------------
# Timing
# ---------------------------------------------------------------------------

def _build_timings(events: list[IEC101Event]) -> list[IEC101TimingRecord]:
    """Match Act→ActCon→ActTerm by (cmd_name, common_addr, link_addr) key."""
    # open_acts maps key → IEC101TimingRecord (unmatched activations)
    open_acts: dict[tuple, IEC101TimingRecord] = {}
    records: list[IEC101TimingRecord] = []

    act_types   = set(_ACT_MAP.values())
    actcon_types = set(_ACTCON_MAP.values())
    actterm_types = set(_ACTTERM_MAP.values())

    # Build reverse maps  ActCon→cmd_name and ActTerm→cmd_name
    _con_to_cmd  = {v: k for k, v in _ACTCON_MAP.items()}
    _term_to_cmd = {v: k for k, v in _ACTTERM_MAP.items()}

    for ev in events:
        if ev.event_type in act_types:
            cmd = _con_to_cmd.get(  # use actcon map in reverse to get cmd from act
                _ACTCON_MAP.get(
                    next((k for k, v in _ACT_MAP.items() if v == ev.event_type), ""), ""),
                "")
            # Simpler: get cmd name from the Act map
            cmd = next((k for k, v in _ACT_MAP.items() if v == ev.event_type), "UNKNOWN")
            key = (cmd, ev.common_addr or "", ev.link_addr or "")
            rec = IEC101TimingRecord(
                command_type=cmd,
                act_packet=ev.packet_number,
                act_epoch=ev.timestamp_epoch,
            )
            open_acts[key] = rec
            records.append(rec)

        elif ev.event_type in actcon_types:
            cmd = _con_to_cmd.get(ev.event_type, "")
            key = (cmd, ev.common_addr or "", ev.link_addr or "")
            rec = open_acts.get(key)
            if rec and rec.con_packet is None:
                rec.con_packet = ev.packet_number
                rec.con_epoch  = ev.timestamp_epoch

        elif ev.event_type in actterm_types:
            cmd = _term_to_cmd.get(ev.event_type, "")
            key = (cmd, ev.common_addr or "", ev.link_addr or "")
            rec = open_acts.get(key)
            if rec:
                rec.term_packet = ev.packet_number
                rec.term_epoch  = ev.timestamp_epoch
                del open_acts[key]  # sequence complete

    return records


# ---------------------------------------------------------------------------
# Deep rules
# ---------------------------------------------------------------------------

def _run_deep_rules(
    events: list[IEC101Event],
    timings: list[IEC101TimingRecord],
    delay_threshold_ms: int,
) -> list[Issue]:
    from scada_analyzer.rules.iec101_rule_set import (
        IEC101RuleContext, deep_engine,
    )
    from scada_analyzer.rules.iec101_rules import IEC101Summary

    ctx = IEC101RuleContext(
        timings=timings,
        events=events,
        delay_threshold_ms=delay_threshold_ms,
    )
    return deep_engine().all_issues(ctx)
