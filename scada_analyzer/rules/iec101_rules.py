"""IEC 60870-5-101 base analysis — statistics collection and base rule evaluation."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from scada_analyzer.parsers.iec101 import IEC101Packet
from scada_analyzer.rules.engine import Issue, Severity

Finding = Issue


@dataclass
class IEC101Summary:
    total_packets: int = 0
    interrogation_count: int = 0
    counter_interrogation_count: int = 0
    control_count: int = 0
    negative_ack_count: int = 0
    link_state_count: int = 0
    master_to_slave: int = 0
    slave_to_master: int = 0
    type_id_distribution: dict[str, int] = field(default_factory=dict)
    cot_distribution: dict[str, int] = field(default_factory=dict)
    link_addr_set: list[str] = field(default_factory=list)
    top_pairs: list[tuple[str, int]] = field(default_factory=list)
    findings: list[Issue] = field(default_factory=list)


def analyze(packets: list[IEC101Packet]) -> IEC101Summary:
    """Collect statistics and run base IEC 101 rules via the rule engine."""
    from scada_analyzer.rules.iec101_rule_set import IEC101RuleContext, base_engine

    summary = IEC101Summary()
    summary.total_packets = len(packets)

    if packets:
        _collect_statistics(summary, packets)

    ctx = IEC101RuleContext(packets=packets, summary=summary)
    summary.findings = base_engine().all_issues(ctx)

    return summary


def _collect_statistics(summary: IEC101Summary, packets: list[IEC101Packet]) -> None:
    pair_counter: Counter = Counter()
    type_id_counter: Counter = Counter()
    cot_counter: Counter = Counter()
    link_addr_seen: set[str] = set()

    for pkt in packets:
        if pkt.is_interrogation:
            summary.interrogation_count += 1
        if pkt.is_counter_interrogation:
            summary.counter_interrogation_count += 1
        if pkt.is_control:
            summary.control_count += 1
        if pkt.is_negative_ack:
            summary.negative_ack_count += 1
        if pkt.is_link_state:
            summary.link_state_count += 1
        if pkt.direction == "master→slave":
            summary.master_to_slave += 1
        elif pkt.direction == "slave→master":
            summary.slave_to_master += 1
        if pkt.src_ip and pkt.dst_ip:
            pair_counter[(pkt.src_ip, pkt.dst_ip)] += 1
        if pkt.type_id:
            type_id_counter[pkt.type_id] += 1
        if pkt.cot:
            cot_counter[pkt.cot] += 1
        if pkt.link_addr:
            link_addr_seen.add(pkt.link_addr)

    summary.top_pairs = pair_counter.most_common(5)
    summary.type_id_distribution = dict(type_id_counter.most_common())
    summary.cot_distribution = dict(cot_counter.most_common())
    summary.link_addr_set = sorted(link_addr_seen)
