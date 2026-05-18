"""IEC 60870-5-104 deep analysis — timing, timeline, and warning rules.

This module consumes IEC104Event objects produced by parsers.iec104_events
and produces an IEC104DeepSummary containing:
  - all base statistics (delegated to iec104_rules.analyze)
  - a chronological protocol timeline
  - per-command timing measurements (ActCon delay, ActTerm duration)
  - enriched warnings derived from timing thresholds
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Optional

from scada_analyzer.parsers.iec104 import IEC104Packet
from scada_analyzer.parsers.iec104_events import IEC104Event, EventType, detect_events
from scada_analyzer.rules.engine import Issue, Finding  # Finding = Issue alias
from scada_analyzer.rules.iec104_rules import IEC104Summary, analyze as _base_analyze

# Default confirmation delay threshold in milliseconds
DEFAULT_DELAY_THRESHOLD_MS: int = 3000


# ---------------------------------------------------------------------------
# Result dataclasses
# ---------------------------------------------------------------------------


@dataclass
class TimelineEntry:
    """One row in the protocol timeline."""

    hms: str
    flow: str
    event_label: str
    detail: str   # e.g. "CA=1 IOA=1024" or "ASDU=100/6"


@dataclass
class TimingRecord:
    """Measured delay between a command activation and its confirmation/termination."""

    command_type: str            # e.g. "C_IC_NA_1"
    act_packet: int
    act_epoch: float
    con_packet: Optional[int]
    con_epoch: Optional[float]
    term_packet: Optional[int]
    term_epoch: Optional[float]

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
class IEC104DeepSummary:
    """Full deep-analysis result for an IEC 104 capture."""

    base: IEC104Summary                         # statistics from milestone 1 rules
    events: list[IEC104Event] = field(default_factory=list)
    timeline: list[TimelineEntry] = field(default_factory=list)
    timings: list[TimingRecord] = field(default_factory=list)
    event_type_counts: dict[str, int] = field(default_factory=dict)
    warnings: list[Issue] = field(default_factory=list)   # deep-analysis warnings only


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------


def analyze_deep(
    packets: list[IEC104Packet],
    delay_threshold_ms: int = DEFAULT_DELAY_THRESHOLD_MS,
) -> IEC104DeepSummary:
    """Run full deep analysis and return an IEC104DeepSummary."""
    base = _base_analyze(packets)
    events = detect_events(packets)

    summary = IEC104DeepSummary(base=base, events=events)
    summary.event_type_counts = _count_events(events)
    summary.timeline = _build_timeline(events)
    summary.timings = _build_timings(events)
    summary.warnings = _run_deep_rules(packets, events, summary.timings, delay_threshold_ms)

    return summary


# ---------------------------------------------------------------------------
# Timeline builder
# ---------------------------------------------------------------------------


def _build_timeline(events: list[IEC104Event]) -> list[TimelineEntry]:
    timeline = []
    for ev in events:
        detail_parts = []
        if ev.common_addr:
            detail_parts.append(f"CA={ev.common_addr}")
        if ev.ioa:
            detail_parts.append(f"IOA={ev.ioa}")
        if ev.type_id and ev.cot:
            detail_parts.append(f"ASDU={ev.type_id}/{ev.cot}")

        timeline.append(
            TimelineEntry(
                hms=ev.hms,
                flow=ev.flow,
                event_label=ev.event_type.value,
                detail=" ".join(detail_parts),
            )
        )
    return timeline


# ---------------------------------------------------------------------------
# Timing analysis
# ---------------------------------------------------------------------------

# Maps activation EventType → (ActCon EventType, ActTerm EventType)
_ACT_TO_CON_TERM: dict[EventType, tuple[EventType, Optional[EventType]]] = {
    EventType.GI_ACT:    (EventType.GI_ACTCON,    EventType.GI_ACTTERM),
    EventType.CI_ACT:    (EventType.CI_ACTCON,    EventType.CI_ACTTERM),
    EventType.SC_ACT:    (EventType.SC_ACTCON,    EventType.SC_ACTTERM),
    EventType.DC_ACT:    (EventType.DC_ACTCON,    EventType.DC_ACTTERM),
    EventType.SE_NA_ACT: (EventType.SE_NA_ACTCON, None),
    EventType.SE_NB_ACT: (EventType.SE_NB_ACTCON, None),
    EventType.SE_NC_ACT: (EventType.SE_NC_ACTCON, None),
}

# Human-readable command name for TimingRecord.command_type
_ACT_LABEL: dict[EventType, str] = {
    EventType.GI_ACT:    "C_IC_NA_1",
    EventType.CI_ACT:    "C_CI_NA_1",
    EventType.SC_ACT:    "C_SC_NA_1",
    EventType.DC_ACT:    "C_DC_NA_1",
    EventType.SE_NA_ACT: "C_SE_NA_1",
    EventType.SE_NB_ACT: "C_SE_NB_1",
    EventType.SE_NC_ACT: "C_SE_NC_1",
}


def _build_timings(events: list[IEC104Event]) -> list[TimingRecord]:
    """Match each activation event to its subsequent confirmation and termination."""
    timings: list[TimingRecord] = []

    for i, ev in enumerate(events):
        if ev.event_type not in _ACT_TO_CON_TERM:
            continue

        con_type, term_type = _ACT_TO_CON_TERM[ev.event_type]
        con_ev: Optional[IEC104Event] = None
        term_ev: Optional[IEC104Event] = None

        # Scan forward for the first matching confirmation/termination.
        # We match on CA if available to handle multi-RTU captures.
        for later in events[i + 1:]:
            if later.event_type == con_type and _same_ca(ev, later) and con_ev is None:
                con_ev = later
            if term_type and later.event_type == term_type and _same_ca(ev, later) and term_ev is None:
                term_ev = later
            # Stop scanning once we have both (or hit the next activation of same type)
            if later.event_type == ev.event_type:
                break
            if con_ev and (term_ev or term_type is None):
                break

        timings.append(
            TimingRecord(
                command_type=_ACT_LABEL.get(ev.event_type, str(ev.event_type)),
                act_packet=ev.packet_number,
                act_epoch=ev.timestamp_epoch,
                con_packet=con_ev.packet_number if con_ev else None,
                con_epoch=con_ev.timestamp_epoch if con_ev else None,
                term_packet=term_ev.packet_number if term_ev else None,
                term_epoch=term_ev.timestamp_epoch if term_ev else None,
            )
        )
    return timings


def _same_ca(a: IEC104Event, b: IEC104Event) -> bool:
    """Return True if both events share the same common address (or either is unknown)."""
    if a.common_addr and b.common_addr:
        return a.common_addr == b.common_addr
    return True  # can't determine — allow match


# ---------------------------------------------------------------------------
# Warning rules — delegated to the rule engine
# ---------------------------------------------------------------------------


def _run_deep_rules(
    packets: list[IEC104Packet],
    events: list[IEC104Event],
    timings: list[TimingRecord],
    delay_threshold_ms: int,
) -> list[Issue]:
    """Run all IEC 104 deep rules via the engine and return a flat issue list."""
    from scada_analyzer.rules.iec104_rule_set import IEC104RuleContext, deep_engine

    ctx = IEC104RuleContext(
        packets=packets,
        events=events,
        timings=timings,
        summary=None,             # summary already computed; rules that need it use packets
        delay_threshold_ms=delay_threshold_ms,
    )
    return deep_engine().all_issues(ctx)


def _count_events(events: list[IEC104Event]) -> dict[str, int]:
    counter: Counter = Counter(ev.event_type.value for ev in events)
    return dict(counter.most_common())
