"""ICCP/TASE.2 deep analysis — association timing, timeline, and deep rules.

This module consumes ICCPPacket objects produced by parsers.iccp and produces
an ICCPDeepSummary containing:
  - all base statistics (delegated to iccp_rules.analyze)
  - a flat list of ICCPEvent objects with extracted hms timestamps
  - a protocol timeline filtered to lifecycle events
  - per-association timing records (AARQ → AARE latency)
  - enriched warnings from deep analysis
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Optional

from scada_analyzer.parsers.iccp import ICCPPacket, ICCPEventType
from scada_analyzer.rules.engine import Issue
from scada_analyzer.rules.iccp_rules import ICCPSummary, analyze as _base_analyze

DEFAULT_ASSOCIATION_THRESHOLD_MS: int = 5000

_PROTO = "ICCP"

# Events worth showing in the timeline (skip pure data-transfer noise)
_TIMELINE_EVENT_TYPES = frozenset({
    ICCPEventType.TCP_SYN,
    ICCPEventType.TCP_FIN,
    ICCPEventType.TCP_RST,
    ICCPEventType.COTP_CR,
    ICCPEventType.COTP_CC,
    ICCPEventType.COTP_DR,
    ICCPEventType.COTP_DC,
    ICCPEventType.ACSE_AARQ,
    ICCPEventType.ACSE_AARE,
    ICCPEventType.ACSE_RLRQ,
    ICCPEventType.ACSE_RLRE,
    ICCPEventType.ACSE_ABRT,
    ICCPEventType.MMS_INITIATE_REQ,
    ICCPEventType.MMS_INITIATE_RSP,
    ICCPEventType.MMS_REJECT,
    ICCPEventType.MMS_CONFIRMED_ERR,
    ICCPEventType.MMS_CONCLUDE_REQ,
    ICCPEventType.MMS_CONCLUDE_RSP,
    ICCPEventType.MMS_CONCLUDE_ERR,
})


# ---------------------------------------------------------------------------
# Result dataclasses
# ---------------------------------------------------------------------------

@dataclass
class ICCPEvent:
    """A single named protocol event derived from an ICCPPacket."""

    event_type: ICCPEventType
    packet_number: int
    hms: str                  # HH:MM:SS.mmm — last 12 chars of timestamp
    timestamp_epoch: float
    src_ip: str
    dst_ip: str
    src_port: str
    dst_port: str

    # ACSE
    acse_result_label: Optional[str]
    acse_abort_source_label: Optional[str]
    acse_abort_diag_label: Optional[str]

    # MMS
    mms_service_label: Optional[str]
    mms_invoke_id: Optional[str]
    mms_reject_reason: Optional[str]
    mms_reject_label: Optional[str]

    # COTP
    cotp_cause_label: Optional[str]

    # Derived flags
    is_association_request: bool
    is_association_response: bool
    is_association_accepted: bool
    is_association_rejected: bool
    is_abort: bool
    is_mms_reject: bool
    is_mms_error: bool

    info: str


@dataclass
class ICCPTimelineEntry:
    """One row in the protocol timeline."""

    hms: str
    flow: str          # "src_ip:port → dst_ip:port"
    event_label: str   # e.g. "ACSE_AARQ"
    detail: str        # e.g. "result=accepted"


@dataclass
class ICCPAssociationRecord:
    """Measured latency between an AARQ and its AARE response."""

    src_ip: str
    dst_ip: str
    aarq_packet: int
    aarq_epoch: float
    aare_packet: Optional[int] = None
    aare_epoch: Optional[float] = None
    accepted: Optional[bool] = None    # None until AARE seen

    @property
    def response_delay_ms(self) -> Optional[float]:
        if self.aare_epoch is not None:
            return (self.aare_epoch - self.aarq_epoch) * 1000
        return None


@dataclass
class ICCPDeepSummary:
    """Full deep-analysis result for an ICCP/TASE.2 capture."""

    base: ICCPSummary
    events: list[ICCPEvent] = field(default_factory=list)
    timeline: list[ICCPTimelineEntry] = field(default_factory=list)
    associations: list[ICCPAssociationRecord] = field(default_factory=list)
    event_type_counts: dict[str, int] = field(default_factory=dict)
    warnings: list[Issue] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def analyze_deep(
    packets: list[ICCPPacket],
    association_threshold_ms: int = DEFAULT_ASSOCIATION_THRESHOLD_MS,
) -> ICCPDeepSummary:
    """Run full deep analysis and return an ICCPDeepSummary."""
    base = _base_analyze(packets)
    events = _build_events(packets)

    summary = ICCPDeepSummary(base=base, events=events)
    summary.event_type_counts = dict(Counter(ev.event_type.value for ev in events).most_common())
    summary.timeline = _build_timeline(events)
    summary.associations = _build_association_records(events)
    summary.warnings = _run_deep_rules(packets, events, summary.associations, association_threshold_ms)

    return summary


# ---------------------------------------------------------------------------
# Event building
# ---------------------------------------------------------------------------

def _build_events(packets: list[ICCPPacket]) -> list[ICCPEvent]:
    return [_to_event(pkt) for pkt in packets]


def _to_event(pkt: ICCPPacket) -> ICCPEvent:
    hms = pkt.timestamp[-12:] if len(pkt.timestamp) >= 12 else pkt.timestamp
    return ICCPEvent(
        event_type=pkt.event_type,
        packet_number=pkt.packet_number,
        hms=hms,
        timestamp_epoch=pkt.timestamp_epoch,
        src_ip=pkt.src_ip,
        dst_ip=pkt.dst_ip,
        src_port=pkt.src_port,
        dst_port=pkt.dst_port,
        acse_result_label=pkt.acse_result_label,
        acse_abort_source_label=pkt.acse_abort_source_label,
        acse_abort_diag_label=pkt.acse_abort_diag_label,
        mms_service_label=pkt.mms_service_label,
        mms_invoke_id=pkt.mms_invoke_id,
        mms_reject_reason=pkt.mms_reject_reason,
        mms_reject_label=pkt.mms_reject_label,
        cotp_cause_label=pkt.cotp_cause_label,
        is_association_request=pkt.is_association_request,
        is_association_response=pkt.is_association_response,
        is_association_accepted=pkt.is_association_accepted,
        is_association_rejected=pkt.is_association_rejected,
        is_abort=pkt.is_abort,
        is_mms_reject=pkt.is_mms_reject,
        is_mms_error=pkt.is_mms_error,
        info=pkt.info,
    )


# ---------------------------------------------------------------------------
# Timeline
# ---------------------------------------------------------------------------

def _build_timeline(events: list[ICCPEvent]) -> list[ICCPTimelineEntry]:
    entries = []
    for ev in events:
        if ev.event_type not in _TIMELINE_EVENT_TYPES:
            continue

        flow = (f"{ev.src_ip}:{ev.src_port} → {ev.dst_ip}:{ev.dst_port}"
                if ev.src_ip and ev.dst_ip else ev.info[:40] or "?")

        detail_parts = []
        if ev.acse_result_label:
            detail_parts.append(f"result={ev.acse_result_label}")
        if ev.acse_abort_source_label:
            detail_parts.append(f"src={ev.acse_abort_source_label}")
        if ev.acse_abort_diag_label:
            detail_parts.append(f"diag={ev.acse_abort_diag_label}")
        if ev.mms_service_label:
            detail_parts.append(f"svc={ev.mms_service_label}")
        if ev.mms_reject_label:
            detail_parts.append(f"reason={ev.mms_reject_label}")
        if ev.cotp_cause_label:
            detail_parts.append(f"cause={ev.cotp_cause_label}")
        if ev.mms_invoke_id:
            detail_parts.append(f"invoke={ev.mms_invoke_id}")
        detail = "  ".join(detail_parts) if detail_parts else ""

        entries.append(ICCPTimelineEntry(
            hms=ev.hms,
            flow=flow,
            event_label=ev.event_type.value,
            detail=detail,
        ))
    return entries


# ---------------------------------------------------------------------------
# Association timing
# ---------------------------------------------------------------------------

def _build_association_records(events: list[ICCPEvent]) -> list[ICCPAssociationRecord]:
    """Match AARQ→AARE by IP pair (src initiates, dst responds)."""
    open_aarq: dict[tuple[str, str], ICCPAssociationRecord] = {}
    records: list[ICCPAssociationRecord] = []

    for ev in events:
        if ev.is_association_request:
            key = (ev.src_ip, ev.dst_ip)
            rec = ICCPAssociationRecord(
                src_ip=ev.src_ip,
                dst_ip=ev.dst_ip,
                aarq_packet=ev.packet_number,
                aarq_epoch=ev.timestamp_epoch,
            )
            open_aarq[key] = rec
            records.append(rec)

        elif ev.is_association_response:
            # AARE flows dst→src relative to the AARQ, so key is reversed
            key = (ev.dst_ip, ev.src_ip)
            rec = open_aarq.get(key)
            if rec and rec.aare_packet is None:
                rec.aare_packet = ev.packet_number
                rec.aare_epoch  = ev.timestamp_epoch
                rec.accepted    = ev.is_association_accepted
                del open_aarq[key]

    return records


# ---------------------------------------------------------------------------
# Deep rules
# ---------------------------------------------------------------------------

def _run_deep_rules(
    packets: list[ICCPPacket],
    events: list[ICCPEvent],
    associations: list[ICCPAssociationRecord],
    association_threshold_ms: int,
) -> list[Issue]:
    from scada_analyzer.rules.iccp_rule_set import ICCPRuleContext, deep_engine

    ctx = ICCPRuleContext(
        packets=packets,
        events=events,
        associations=associations,
        delay_threshold_ms=association_threshold_ms,
    )
    return deep_engine().all_issues(ctx)
