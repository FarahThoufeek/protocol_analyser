"""IEC 60870-5-104 base analysis — statistics collection and base rule evaluation.

``Finding`` is now an alias for ``Issue`` from ``rules.engine`` so existing code
that imports ``Finding`` from this module continues to work unchanged.

The ``analyze()`` function delegates rule evaluation to ``IEC104RuleContext`` +
the base ``RuleEngine`` from ``iec104_rule_set``.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from scada_analyzer.parsers.iec104 import IEC104Packet
from scada_analyzer.rules.engine import Issue, RuleEngine, Severity

# Backward-compatible alias so ``from iec104_rules import Finding`` still works
Finding = Issue

# Re-export TimingRecord here so iec104_rule_set can import it without a circular dep
# (TimingRecord lives in iec104_deep; imported lazily where needed)
from scada_analyzer.rules.engine import Issue as _Issue  # noqa: F401 — keep engine in scope


@dataclass
class IEC104Summary:
    total_packets: int = 0
    interrogation_count: int = 0
    control_count: int = 0
    i_frames: int = 0
    s_frames: int = 0
    u_frames: int = 0
    top_pairs: list[tuple[str, int]] = field(default_factory=list)
    type_id_distribution: dict[str, int] = field(default_factory=dict)
    u_type_distribution: dict[str, int] = field(default_factory=dict)
    findings: list[Issue] = field(default_factory=list)


def analyze(packets: list[IEC104Packet]) -> IEC104Summary:
    """Collect statistics and run base IEC 104 rules via the rule engine."""
    from scada_analyzer.rules.iec104_rule_set import IEC104RuleContext, base_engine

    summary = IEC104Summary()
    summary.total_packets = len(packets)

    if packets:
        _collect_statistics(summary, packets)

    # Build context and run the base engine
    ctx = IEC104RuleContext(packets=packets, summary=summary)
    summary.findings = base_engine().all_issues(ctx)

    return summary


def _collect_statistics(summary: IEC104Summary, packets: list[IEC104Packet]) -> None:
    pair_counter: Counter = Counter()
    type_id_counter: Counter = Counter()
    u_type_counter: Counter = Counter()

    for pkt in packets:
        if pkt.apci_type == "I-frame":
            summary.i_frames += 1
        elif pkt.apci_type == "S-frame":
            summary.s_frames += 1
        elif pkt.apci_type == "U-frame":
            summary.u_frames += 1

        if pkt.is_interrogation:
            summary.interrogation_count += 1
        if pkt.is_control:
            summary.control_count += 1

        if pkt.src_ip and pkt.dst_ip:
            pair_counter[(pkt.src_ip, pkt.dst_ip)] += 1
        if pkt.type_id:
            type_id_counter[pkt.type_id] += 1
        if pkt.u_type_label:
            u_type_counter[pkt.u_type_label] += 1

    summary.top_pairs = pair_counter.most_common(5)
    summary.type_id_distribution = dict(type_id_counter.most_common())
    summary.u_type_distribution = dict(u_type_counter)
