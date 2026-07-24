"""DNP3 deep analysis — timing, timeline, and warning rules.

Consumes DNP3Event objects produced by parsers.dnp3_events and produces a
DNP3DeepSummary containing:
  - all base statistics (from dnp3_rules.analyze)
  - a chronological protocol timeline
  - timing measurements for four DNP3 exchange patterns
  - enriched warnings
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Optional

from scada_analyzer.parsers.dnp3 import DNP3Packet
from scada_analyzer.parsers.dnp3_events import DNP3Event, DNP3EventType, detect_events
from scada_analyzer.rules.dnp3_rules import DNP3Summary, analyze as _base_analyze
from scada_analyzer.rules.engine import Issue

Finding = Issue  # backward-compat alias

DEFAULT_DELAY_THRESHOLD_MS: int = 3000


# ---------------------------------------------------------------------------
# Result dataclasses
# ---------------------------------------------------------------------------


@dataclass
class DNP3TimelineEntry:
    hms: str
    flow: str
    event_label: str
    detail: str


@dataclass
class DNP3TimingRecord:
    """Measured delay for one DNP3 request/response exchange."""

    exchange_type: str          # e.g. "Read→Response", "Select→Operate"
    request_packet: int
    request_epoch: float
    response_packet: Optional[int]
    response_epoch: Optional[float]
    dnp3_src: Optional[str]    # requester DNP3 address
    dnp3_dst: Optional[str]    # responder DNP3 address

    @property
    def delay_ms(self) -> Optional[float]:
        if self.response_epoch is not None:
            return (self.response_epoch - self.request_epoch) * 1000
        return None


@dataclass
class DNP3DeepSummary:
    """Full deep-analysis result for a DNP3 capture."""

    base: DNP3Summary
    events: list[DNP3Event] = field(default_factory=list)
    timeline: list[DNP3TimelineEntry] = field(default_factory=list)
    timings: list[DNP3TimingRecord] = field(default_factory=list)
    event_type_counts: dict[str, int] = field(default_factory=dict)
    object_summary: dict[str, int] = field(default_factory=dict)   # obj_block → count
    function_summary: dict[str, int] = field(default_factory=dict) # func_label → count
    iin_flag_counts: dict[str, int] = field(default_factory=dict)  # flag_label → count
    warnings: list[Issue] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------


def analyze_deep(
    packets: list[DNP3Packet],
    delay_threshold_ms: int = DEFAULT_DELAY_THRESHOLD_MS,
) -> DNP3DeepSummary:
    """Run full deep DNP3 analysis and return a DNP3DeepSummary."""
    base = _base_analyze(packets)
    events = detect_events(packets)

    summary = DNP3DeepSummary(base=base, events=events)
    summary.event_type_counts = _count_events(events)
    summary.object_summary = _count_objects(events)
    summary.function_summary = _count_functions(events)
    summary.iin_flag_counts = _count_iin_flags(events)
    summary.timeline = _build_timeline(events)
    summary.timings = _build_timings(events)
    summary.warnings = _run_deep_rules(packets, events, summary.timings, delay_threshold_ms)

    return summary


# ---------------------------------------------------------------------------
# Timeline
# ---------------------------------------------------------------------------


def _build_timeline(events: list[DNP3Event]) -> list[DNP3TimelineEntry]:
    entries = []
    for ev in events:
        detail_parts = []
        if ev.obj_blocks:
            detail_parts.append(", ".join(ev.obj_blocks))
        indices = ev.obj_indices or ([ev.obj_index] if ev.obj_index is not None else [])
        values = ev.obj_values or ([ev.obj_value] if ev.obj_value is not None else [])
        if indices:
            detail_parts.append(f"index={','.join(indices[:5])}")
        if values:
            detail_parts.append(f"value={','.join(values[:5])}")
        if ev.iin_set_flags:
            detail_parts.append("IIN:[" + ", ".join(ev.iin_set_flags) + "]")

        entries.append(
            DNP3TimelineEntry(
                hms=ev.hms,
                flow=ev.flow,
                event_label=ev.event_type.value,
                detail="  ".join(detail_parts),
            )
        )
    return entries


# ---------------------------------------------------------------------------
# Timing analysis
# ---------------------------------------------------------------------------

# Response types that can satisfy a Read or Operate request (fc=129 specialisations)
_RESPONSE_TYPES = frozenset({
    DNP3EventType.RESPONSE,
    DNP3EventType.BINARY_INPUT_CHANGE,
    DNP3EventType.ANALOG_INPUT,
    DNP3EventType.COUNTER,
    DNP3EventType.IIN_ABNORMAL,
})

# Exchange definitions: (trigger_predicate_name, resp_type, label)
# Using a named tuple avoids the issue of changing event_type on specialised responses.
@dataclass
class _Exchange:
    label: str
    resp_type: DNP3EventType


def _get_exchange(ev: DNP3Event) -> Optional[_Exchange]:
    """Return the exchange this event triggers, or None."""
    if ev.event_type == DNP3EventType.READ:
        return _Exchange("Read→Response", DNP3EventType.RESPONSE)
    if ev.event_type == DNP3EventType.SELECT:
        return _Exchange("Select→Operate", DNP3EventType.OPERATE)
    if ev.event_type == DNP3EventType.OPERATE:
        return _Exchange("Operate→Response", DNP3EventType.RESPONSE)
    # Any unsolicited APDU (may be specialised to BINARY_INPUT_CHANGE etc.) triggers Unsol→Confirm
    if ev.is_unsolicited:
        return _Exchange("Unsol→Confirm", DNP3EventType.CONFIRM)
    return None


def _build_timings(events: list[DNP3Event]) -> list[DNP3TimingRecord]:
    timings: list[DNP3TimingRecord] = []

    for i, ev in enumerate(events):
        exchange = _get_exchange(ev)
        if exchange is None:
            continue

        resp_ev = _find_response(events, i + 1, exchange.resp_type, ev)
        timings.append(
            DNP3TimingRecord(
                exchange_type=exchange.label,
                request_packet=ev.packet_number,
                request_epoch=ev.timestamp_epoch,
                response_packet=resp_ev.packet_number if resp_ev else None,
                response_epoch=resp_ev.timestamp_epoch if resp_ev else None,
                dnp3_src=ev.dnp3_src,
                dnp3_dst=ev.dnp3_dst,
            )
        )

    return timings


def _find_response(
    events: list[DNP3Event],
    start: int,
    resp_type: DNP3EventType,
    req_ev: DNP3Event,
) -> Optional[DNP3Event]:
    """Scan forward from *start* for the first response event on the same link pair."""
    for later in events[start:]:
        # Stop scanning when a new instance of the same request type starts
        if _get_exchange(later) is not None and _get_exchange(later) == _get_exchange(req_ev):
            break
        # Response type match — allow any specialised response type for fc=129 variants
        is_match = (
            later.event_type == resp_type
            or (resp_type == DNP3EventType.RESPONSE and later.event_type in _RESPONSE_TYPES)
        )
        if not is_match:
            continue
        if _same_link(req_ev, later):
            return later
    return None


def _same_link(a: DNP3Event, b: DNP3Event) -> bool:
    """True if both events belong to the same DNP3 link (same address pair, any direction).

    Using a frozenset so Select→Operate (master→outstation both ways) and
    Read→Response (request master→out, response out→master) are both handled correctly.
    """
    if a.dnp3_src and a.dnp3_dst and b.dnp3_src and b.dnp3_dst:
        return frozenset((a.dnp3_src, a.dnp3_dst)) == frozenset((b.dnp3_src, b.dnp3_dst))
    if a.src_ip and a.dst_ip and b.src_ip and b.dst_ip:
        return frozenset((a.src_ip, a.dst_ip)) == frozenset((b.src_ip, b.dst_ip))
    return True


# ---------------------------------------------------------------------------
# Warning rules
# ---------------------------------------------------------------------------


def _run_deep_rules(
    packets: list[DNP3Packet],
    events: list[DNP3Event],
    timings: list[DNP3TimingRecord],
    delay_threshold_ms: int,
) -> list[Issue]:
    """Run all DNP3 deep rules via the engine and return a flat issue list."""
    from scada_analyzer.rules.dnp3_rule_set import DNP3RuleContext, deep_engine

    ctx = DNP3RuleContext(
        packets=packets,
        events=events,
        timings=timings,
        summary=None,
        delay_threshold_ms=delay_threshold_ms,
    )
    return deep_engine().all_issues(ctx)


# ---------------------------------------------------------------------------
# Aggregation helpers
# ---------------------------------------------------------------------------


def _count_events(events: list[DNP3Event]) -> dict[str, int]:
    c: Counter = Counter(ev.event_type.value for ev in events)
    return dict(c.most_common())


def _count_objects(events: list[DNP3Event]) -> dict[str, int]:
    c: Counter = Counter()
    for ev in events:
        for blk in ev.obj_blocks:
            c[blk] += 1
    return dict(c.most_common())


def _count_functions(events: list[DNP3Event]) -> dict[str, int]:
    c: Counter = Counter(
        (ev.al_func_label or ev.al_func or "Unknown") for ev in events
    )
    return dict(c.most_common())


def _count_iin_flags(events: list[DNP3Event]) -> dict[str, int]:
    c: Counter = Counter()
    for ev in events:
        for flag in ev.iin_set_flags:
            c[flag] += 1
    return dict(c.most_common())
