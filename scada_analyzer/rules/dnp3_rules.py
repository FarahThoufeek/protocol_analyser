"""DNP3 analysis rules — produces findings and statistics from parsed packets."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from scada_analyzer.parsers.dnp3 import DNP3Packet
from scada_analyzer.rules.engine import Issue, Severity

# Backward-compatible alias
Finding = Issue


@dataclass
class DNP3Summary:
    total_packets: int = 0
    unsolicited_count: int = 0
    control_count: int = 0
    master_to_outstation: int = 0
    outstation_to_master: int = 0
    top_pairs: list[tuple[str, int]] = field(default_factory=list)
    func_distribution: dict[str, int] = field(default_factory=dict)
    findings: list[Issue] = field(default_factory=list)


def analyze(packets: list[DNP3Packet]) -> DNP3Summary:
    """Run all DNP3 rules against *packets* and return a populated DNP3Summary."""
    from scada_analyzer.rules.dnp3_rule_set import DNP3RuleContext, base_engine

    summary = DNP3Summary()
    summary.total_packets = len(packets)

    if packets:
        _collect_statistics(summary, packets)

    ctx = DNP3RuleContext(packets=packets, summary=summary)
    summary.findings = base_engine().all_issues(ctx)

    return summary


def _collect_statistics(summary: DNP3Summary, packets: list[DNP3Packet]) -> None:
    pair_counter: Counter = Counter()
    func_counter: Counter = Counter()

    for pkt in packets:
        if pkt.is_unsolicited:
            summary.unsolicited_count += 1
        if pkt.is_control:
            summary.control_count += 1
        if pkt.direction == "master→outstation":
            summary.master_to_outstation += 1
        elif pkt.direction == "outstation→master":
            summary.outstation_to_master += 1

        if pkt.src_ip and pkt.dst_ip:
            pair_counter[(pkt.src_ip, pkt.dst_ip)] += 1

        label = pkt.al_func_label or pkt.al_func or "Unknown"
        func_counter[label] += 1

    summary.top_pairs = pair_counter.most_common(5)
    summary.func_distribution = dict(func_counter.most_common())
