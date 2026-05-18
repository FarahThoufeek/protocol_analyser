"""Compare two deep-analysis summaries and produce structured diff results.

Produces a CompareResult dataclass that report renderers (text/json/html)
can consume.  All four protocols share the same result structure; protocol-
specific counters are captured generically via a flat dict of named metrics.
"""

from __future__ import annotations

import statistics
from dataclasses import dataclass, field
from typing import Any, Optional


# ---------------------------------------------------------------------------
# Delta helpers
# ---------------------------------------------------------------------------

def _delta(a: int | float | None, b: int | float | None) -> Optional[float]:
    """Return b - a, or None if either value is absent."""
    if a is None or b is None:
        return None
    return b - a


def _pct(a: int | float, b: int | float) -> Optional[float]:
    """Return percentage change (b - a) / a * 100, or None when a == 0."""
    if a == 0:
        return None
    return (b - a) / a * 100


# ---------------------------------------------------------------------------
# Issue diff
# ---------------------------------------------------------------------------

@dataclass
class IssueDiff:
    new_in_b: list[str]        # issue codes present in B but not A
    resolved_in_b: list[str]   # issue codes present in A but not B
    unchanged: list[str]       # issue codes present in both


def _diff_issues(issues_a, issues_b) -> IssueDiff:
    codes_a = {i.code for i in issues_a}
    codes_b = {i.code for i in issues_b}
    return IssueDiff(
        new_in_b=sorted(codes_b - codes_a),
        resolved_in_b=sorted(codes_a - codes_b),
        unchanged=sorted(codes_a & codes_b),
    )


# ---------------------------------------------------------------------------
# Metric row
# ---------------------------------------------------------------------------

@dataclass
class MetricRow:
    name: str
    value_a: Any
    value_b: Any
    delta: Optional[float] = None
    pct_change: Optional[float] = None
    flag: str = ""   # "increased" | "decreased" | "new" | "gone" | ""


def _metric(name: str, a: int | float | None, b: int | float | None) -> MetricRow:
    d = _delta(a, b)
    pct = _pct(a or 0, b or 0) if (a is not None and b is not None) else None
    flag = ""
    if d is not None and d > 0:
        flag = "increased"
    elif d is not None and d < 0:
        flag = "decreased"
    return MetricRow(name=name, value_a=a, value_b=b, delta=d, pct_change=pct, flag=flag)


# ---------------------------------------------------------------------------
# Delay stats
# ---------------------------------------------------------------------------

@dataclass
class DelayStats:
    avg_ms: Optional[float]
    p50_ms: Optional[float]
    p95_ms: Optional[float]
    max_ms: Optional[float]
    count: int


def _delay_stats(delay_values: list[float]) -> DelayStats:
    if not delay_values:
        return DelayStats(None, None, None, None, 0)
    s = sorted(delay_values)
    n = len(s)
    return DelayStats(
        avg_ms=statistics.mean(s),
        p50_ms=s[int(n * 0.5)],
        p95_ms=s[min(int(n * 0.95), n - 1)],
        max_ms=s[-1],
        count=n,
    )


@dataclass
class DelayComparison:
    stats_a: DelayStats
    stats_b: DelayStats
    avg_delta_ms: Optional[float]
    flag: str   # "increased" | "decreased" | ""


def _compare_delays(delays_a: list[float], delays_b: list[float]) -> DelayComparison:
    sa = _delay_stats(delays_a)
    sb = _delay_stats(delays_b)
    avg_d: Optional[float] = None
    flag = ""
    if sa.avg_ms is not None and sb.avg_ms is not None:
        avg_d = sb.avg_ms - sa.avg_ms
        flag = "increased" if avg_d > 1 else ("decreased" if avg_d < -1 else "")
    return DelayComparison(stats_a=sa, stats_b=sb, avg_delta_ms=avg_d, flag=flag)


# ---------------------------------------------------------------------------
# Conversation comparison
# ---------------------------------------------------------------------------

@dataclass
class ConversationRow:
    pair: str
    count_a: int
    count_b: int
    delta: int


def _compare_conversations(pairs_a: list, pairs_b: list) -> list[ConversationRow]:
    map_a = {f"{p[0][0]}↔{p[0][1]}" if isinstance(p[0], tuple) else str(p[0]): p[1]
             for p in pairs_a}
    map_b = {f"{p[0][0]}↔{p[0][1]}" if isinstance(p[0], tuple) else str(p[0]): p[1]
             for p in pairs_b}
    all_keys = sorted(set(map_a) | set(map_b))
    rows = []
    for k in all_keys:
        ca = map_a.get(k, 0)
        cb = map_b.get(k, 0)
        rows.append(ConversationRow(pair=k, count_a=ca, count_b=cb, delta=cb - ca))
    return sorted(rows, key=lambda r: -(abs(r.delta) + max(r.count_a, r.count_b)))


# ---------------------------------------------------------------------------
# Main result
# ---------------------------------------------------------------------------

@dataclass
class CompareResult:
    protocol: str
    pcap_a: str
    pcap_b: str

    # Core packet metrics
    metrics: list[MetricRow] = field(default_factory=list)

    # Issue diff
    issue_diff: IssueDiff = field(default_factory=lambda: IssueDiff([], [], []))
    issue_count_a: int = 0
    issue_count_b: int = 0
    severity_counts_a: dict[str, int] = field(default_factory=dict)
    severity_counts_b: dict[str, int] = field(default_factory=dict)

    # Response delays
    delay_comparison: Optional[DelayComparison] = None

    # Conversations
    conversations: list[ConversationRow] = field(default_factory=list)

    # Missing protocol traffic flags
    no_traffic_a: bool = False
    no_traffic_b: bool = False


# ---------------------------------------------------------------------------
# Protocol-specific extractors
# ---------------------------------------------------------------------------

def _severity_counts(issues) -> dict[str, int]:
    counts: dict[str, int] = {}
    for iss in issues:
        sev = str(iss.severity)
        counts[sev] = counts.get(sev, 0) + 1
    return counts


def _iec104_delays(deep) -> list[float]:
    vals = []
    for t in deep.timings:
        d = t.actcon_delay_ms
        if d is not None:
            vals.append(d)
    return vals


def _dnp3_delays(deep) -> list[float]:
    vals = []
    for t in deep.timings:
        d = t.delay_ms
        if d is not None:
            vals.append(d)
    return vals


def _iec101_delays(deep) -> list[float]:
    vals = []
    for t in getattr(deep, "timings", []):
        d = getattr(t, "actcon_delay_ms", None) or getattr(t, "delay_ms", None)
        if d is not None:
            vals.append(d)
    return vals


def _iccp_delays(deep) -> list[float]:
    vals = []
    for assoc in getattr(deep, "associations", []):
        d = getattr(assoc, "setup_time_ms", None)
        if d is not None:
            vals.append(d)
    return vals


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def compare_iec104(deep_a, deep_b, pcap_a: str, pcap_b: str) -> CompareResult:
    ba, bb = deep_a.base, deep_b.base
    all_issues_a = list(ba.findings) + list(deep_a.warnings)
    all_issues_b = list(bb.findings) + list(deep_b.warnings)

    metrics = [
        _metric("Total packets",         ba.total_packets,         bb.total_packets),
        _metric("I-frames",               ba.i_frames,              bb.i_frames),
        _metric("S-frames",               ba.s_frames,              bb.s_frames),
        _metric("U-frames",               ba.u_frames,              bb.u_frames),
        _metric("Interrogation commands", ba.interrogation_count,   bb.interrogation_count),
        _metric("Control commands",       ba.control_count,         bb.control_count),
        _metric("Deep events",            len(deep_a.events),       len(deep_b.events)),
        _metric("Timeline entries",       len(deep_a.timeline),     len(deep_b.timeline)),
    ]

    result = CompareResult(
        protocol="IEC 60870-5-104",
        pcap_a=pcap_a,
        pcap_b=pcap_b,
        metrics=metrics,
        issue_diff=_diff_issues(all_issues_a, all_issues_b),
        issue_count_a=len(all_issues_a),
        issue_count_b=len(all_issues_b),
        severity_counts_a=_severity_counts(all_issues_a),
        severity_counts_b=_severity_counts(all_issues_b),
        delay_comparison=_compare_delays(_iec104_delays(deep_a), _iec104_delays(deep_b)),
        conversations=_compare_conversations(ba.top_pairs, bb.top_pairs),
        no_traffic_a=ba.total_packets == 0,
        no_traffic_b=bb.total_packets == 0,
    )
    return result


def compare_dnp3(deep_a, deep_b, pcap_a: str, pcap_b: str) -> CompareResult:
    ba, bb = deep_a.base, deep_b.base
    all_issues_a = list(ba.findings) + list(deep_a.warnings)
    all_issues_b = list(bb.findings) + list(deep_b.warnings)

    metrics = [
        _metric("Total packets",          ba.total_packets,         bb.total_packets),
        _metric("Unsolicited responses",  ba.unsolicited_count,     bb.unsolicited_count),
        _metric("Control commands",       ba.control_count,         bb.control_count),
        _metric("Master→Outstation",      ba.master_to_outstation,  bb.master_to_outstation),
        _metric("Outstation→Master",      ba.outstation_to_master,  bb.outstation_to_master),
        _metric("Deep events",            len(deep_a.events),       len(deep_b.events)),
    ]
    # IIN flags comparison
    flags_a = getattr(deep_a, "iin_flag_counts", {})
    flags_b = getattr(deep_b, "iin_flag_counts", {})
    for flag in sorted(set(flags_a) | set(flags_b)):
        metrics.append(_metric(f"IIN flag: {flag}", flags_a.get(flag, 0), flags_b.get(flag, 0)))

    result = CompareResult(
        protocol="DNP3",
        pcap_a=pcap_a,
        pcap_b=pcap_b,
        metrics=metrics,
        issue_diff=_diff_issues(all_issues_a, all_issues_b),
        issue_count_a=len(all_issues_a),
        issue_count_b=len(all_issues_b),
        severity_counts_a=_severity_counts(all_issues_a),
        severity_counts_b=_severity_counts(all_issues_b),
        delay_comparison=_compare_delays(_dnp3_delays(deep_a), _dnp3_delays(deep_b)),
        conversations=_compare_conversations(ba.top_pairs, bb.top_pairs),
        no_traffic_a=ba.total_packets == 0,
        no_traffic_b=bb.total_packets == 0,
    )
    return result


def compare_iec101(deep_a, deep_b, pcap_a: str, pcap_b: str) -> CompareResult:
    ba, bb = deep_a.base, deep_b.base
    all_issues_a = list(ba.findings) + list(deep_a.warnings)
    all_issues_b = list(bb.findings) + list(deep_b.warnings)

    metrics = [
        _metric("Total packets",              ba.total_packets,              bb.total_packets),
        _metric("Interrogation commands",      ba.interrogation_count,        bb.interrogation_count),
        _metric("Counter interrogation",       ba.counter_interrogation_count, bb.counter_interrogation_count),
        _metric("Control commands",            ba.control_count,              bb.control_count),
        _metric("Negative ACKs",               ba.negative_ack_count,         bb.negative_ack_count),
        _metric("Link state packets",          ba.link_state_count,           bb.link_state_count),
        _metric("Master→Slave",                ba.master_to_slave,            bb.master_to_slave),
        _metric("Slave→Master",                ba.slave_to_master,            bb.slave_to_master),
        _metric("Deep events",                 len(deep_a.events),            len(deep_b.events)),
    ]

    result = CompareResult(
        protocol="IEC 60870-5-101",
        pcap_a=pcap_a,
        pcap_b=pcap_b,
        metrics=metrics,
        issue_diff=_diff_issues(all_issues_a, all_issues_b),
        issue_count_a=len(all_issues_a),
        issue_count_b=len(all_issues_b),
        severity_counts_a=_severity_counts(all_issues_a),
        severity_counts_b=_severity_counts(all_issues_b),
        delay_comparison=_compare_delays(_iec101_delays(deep_a), _iec101_delays(deep_b)),
        conversations=_compare_conversations(ba.top_pairs, bb.top_pairs),
        no_traffic_a=ba.total_packets == 0,
        no_traffic_b=bb.total_packets == 0,
    )
    return result


def compare_iccp(deep_a, deep_b, pcap_a: str, pcap_b: str) -> CompareResult:
    ba, bb = deep_a.base, deep_b.base
    all_issues_a = list(ba.findings) + list(deep_a.warnings)
    all_issues_b = list(bb.findings) + list(deep_b.warnings)

    metrics = [
        _metric("Total packets",          ba.total_packets,             bb.total_packets),
        _metric("ACSE accepted",          ba.acse_accepted_count,       bb.acse_accepted_count),
        _metric("ACSE aborted",           ba.acse_abrt_count,           bb.acse_abrt_count),
        _metric("ACSE rejected",          ba.acse_rejected_count,       bb.acse_rejected_count),
        _metric("MMS requests",           ba.mms_confirmed_req_count,   bb.mms_confirmed_req_count),
        _metric("MMS responses",          ba.mms_confirmed_rsp_count,   bb.mms_confirmed_rsp_count),
        _metric("MMS errors",             ba.mms_confirmed_err_count,   bb.mms_confirmed_err_count),
        _metric("MMS rejects",            ba.mms_reject_count,          bb.mms_reject_count),
        _metric("MMS concludes",          ba.mms_conclude_count,        bb.mms_conclude_count),
        _metric("Deep events",            len(deep_a.events),           len(deep_b.events)),
    ]

    result = CompareResult(
        protocol="ICCP/TASE.2",
        pcap_a=pcap_a,
        pcap_b=pcap_b,
        metrics=metrics,
        issue_diff=_diff_issues(all_issues_a, all_issues_b),
        issue_count_a=len(all_issues_a),
        issue_count_b=len(all_issues_b),
        severity_counts_a=_severity_counts(all_issues_a),
        severity_counts_b=_severity_counts(all_issues_b),
        delay_comparison=_compare_delays(_iccp_delays(deep_a), _iccp_delays(deep_b)),
        conversations=_compare_conversations(ba.top_pairs, bb.top_pairs),
        no_traffic_a=ba.total_packets == 0,
        no_traffic_b=bb.total_packets == 0,
    )
    return result


_COMPARE_FNS = {
    "iec104": compare_iec104,
    "dnp3":   compare_dnp3,
    "iec101": compare_iec101,
    "iccp":   compare_iccp,
}


def compare(protocol: str, deep_a, deep_b, pcap_a: str, pcap_b: str) -> CompareResult:
    fn = _COMPARE_FNS.get(protocol.lower())
    if fn is None:
        raise ValueError(f"Unknown protocol for compare: {protocol!r}")
    return fn(deep_a, deep_b, pcap_a, pcap_b)
