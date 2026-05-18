"""JSON report renderer for CompareResult."""

from __future__ import annotations

import json

from scada_analyzer.compare import CompareResult


def render(result: CompareResult) -> str:
    dc = result.delay_comparison
    delay_data = None
    if dc:
        delay_data = {
            "a": _delay_stats_dict(dc.stats_a),
            "b": _delay_stats_dict(dc.stats_b),
            "avg_delta_ms": dc.avg_delta_ms,
            "flag": dc.flag,
        }

    payload = {
        "protocol": result.protocol,
        "pcap_a": result.pcap_a,
        "pcap_b": result.pcap_b,
        "no_traffic_a": result.no_traffic_a,
        "no_traffic_b": result.no_traffic_b,
        "metrics": [
            {
                "name": m.name,
                "value_a": m.value_a,
                "value_b": m.value_b,
                "delta": m.delta,
                "pct_change": round(m.pct_change, 1) if m.pct_change is not None else None,
                "flag": m.flag,
            }
            for m in result.metrics
        ],
        "issues": {
            "count_a": result.issue_count_a,
            "count_b": result.issue_count_b,
            "delta": result.issue_count_b - result.issue_count_a,
            "severity_a": result.severity_counts_a,
            "severity_b": result.severity_counts_b,
            "new_in_b": result.issue_diff.new_in_b,
            "resolved_in_b": result.issue_diff.resolved_in_b,
            "unchanged": result.issue_diff.unchanged,
        },
        "delay_comparison": delay_data,
        "conversations": [
            {
                "pair": row.pair,
                "count_a": row.count_a,
                "count_b": row.count_b,
                "delta": row.delta,
            }
            for row in result.conversations
        ],
    }
    return json.dumps(payload, indent=2)


def _delay_stats_dict(ds) -> dict:
    return {
        "count": ds.count,
        "avg_ms": round(ds.avg_ms, 3) if ds.avg_ms is not None else None,
        "p50_ms": round(ds.p50_ms, 3) if ds.p50_ms is not None else None,
        "p95_ms": round(ds.p95_ms, 3) if ds.p95_ms is not None else None,
        "max_ms": round(ds.max_ms, 3) if ds.max_ms is not None else None,
    }
