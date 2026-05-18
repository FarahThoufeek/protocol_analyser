"""Text report renderer for CompareResult."""

from __future__ import annotations

from scada_analyzer.compare import CompareResult, DelayComparison

_W = 72
_SEP = "=" * _W
_SUB = "-" * _W
_ARROW_UP   = "(+)"
_ARROW_DOWN = "(-)"
_ARROW_NEW  = "[NEW]"
_ARROW_GONE = "[GONE]"


def _flag_str(flag: str) -> str:
    if flag == "increased":
        return f"  {_ARROW_UP}"
    if flag == "decreased":
        return f"  {_ARROW_DOWN}"
    return ""


def _pct_str(pct: float | None) -> str:
    if pct is None:
        return ""
    sign = "+" if pct >= 0 else ""
    return f"  ({sign}{pct:.1f}%)"


def render(result: CompareResult) -> str:
    lines: list[str] = []

    # ── Header ────────────────────────────────────────────────────────────
    lines += [
        _SEP,
        f"  SCADA PROTOCOL COMPARISON  —  {result.protocol}",
        _SEP,
        f"  A (before): {result.pcap_a}",
        f"  B (after) : {result.pcap_b}",
        _SUB,
        "",
    ]

    # ── Traffic presence ──────────────────────────────────────────────────
    if result.no_traffic_a:
        lines.append(f"  [!] NO {result.protocol} TRAFFIC IN A (before)")
    if result.no_traffic_b:
        lines.append(f"  [!] NO {result.protocol} TRAFFIC IN B (after)")
    if result.no_traffic_a or result.no_traffic_b:
        lines.append("")

    # ── Metrics table ─────────────────────────────────────────────────────
    lines += [f"  {'METRIC':<34} {'A':>10} {'B':>10}  {'DELTA':>10}", _SUB]
    for m in result.metrics:
        va = "" if m.value_a is None else str(m.value_a)
        vb = "" if m.value_b is None else str(m.value_b)
        d  = "" if m.delta  is None else (f"+{m.delta:.0f}" if m.delta >= 0 else f"{m.delta:.0f}")
        flag = _flag_str(m.flag) + _pct_str(m.pct_change)
        lines.append(f"  {m.name:<34} {va:>10} {vb:>10}  {d:>10}{flag}")
    lines.append("")

    # ── Issue counts by severity ──────────────────────────────────────────
    lines += ["  ISSUES", _SUB]
    all_sevs = sorted(set(result.severity_counts_a) | set(result.severity_counts_b))
    for sev in all_sevs:
        ca = result.severity_counts_a.get(sev, 0)
        cb = result.severity_counts_b.get(sev, 0)
        d  = cb - ca
        ds = f"+{d}" if d >= 0 else str(d)
        lines.append(f"  {sev:<12} A={ca}  B={cb}  delta={ds}")
    lines.append(f"  {'TOTAL':<12} A={result.issue_count_a}  B={result.issue_count_b}"
                 f"  delta={result.issue_count_b - result.issue_count_a:+d}")
    lines.append("")

    # ── Issue diff ────────────────────────────────────────────────────────
    diff = result.issue_diff
    if diff.new_in_b:
        lines.append(f"  {_ARROW_NEW} Issues appearing in B (after):")
        for code in diff.new_in_b:
            lines.append(f"      {code}")
        lines.append("")
    if diff.resolved_in_b:
        lines.append(f"  {_ARROW_GONE} Issues resolved in B (after):")
        for code in diff.resolved_in_b:
            lines.append(f"      {code}")
        lines.append("")
    if not diff.new_in_b and not diff.resolved_in_b:
        lines.append("  Issue set unchanged between captures.")
        lines.append("")

    # ── Delay comparison ──────────────────────────────────────────────────
    dc: DelayComparison | None = result.delay_comparison
    if dc and (dc.stats_a.count > 0 or dc.stats_b.count > 0):
        lines += ["  RESPONSE DELAYS", _SUB]
        lines.append(f"  {'':30} {'A':>12} {'B':>12}")
        for label, va, vb in [
            ("Samples",     dc.stats_a.count,  dc.stats_b.count),
            ("Avg (ms)",    _fmt_ms(dc.stats_a.avg_ms),   _fmt_ms(dc.stats_b.avg_ms)),
            ("P50 (ms)",    _fmt_ms(dc.stats_a.p50_ms),   _fmt_ms(dc.stats_b.p50_ms)),
            ("P95 (ms)",    _fmt_ms(dc.stats_a.p95_ms),   _fmt_ms(dc.stats_b.p95_ms)),
            ("Max (ms)",    _fmt_ms(dc.stats_a.max_ms),   _fmt_ms(dc.stats_b.max_ms)),
        ]:
            lines.append(f"  {label:<30} {str(va):>12} {str(vb):>12}")
        if dc.flag:
            arrow = _ARROW_UP if dc.flag == "increased" else _ARROW_DOWN
            d_str = f"{dc.avg_delta_ms:+.1f} ms" if dc.avg_delta_ms is not None else ""
            lines.append(f"  {arrow} Average delay {dc.flag}  {d_str}")
        lines.append("")

    # ── Conversations ─────────────────────────────────────────────────────
    if result.conversations:
        lines += ["  TOP CONVERSATIONS", _SUB]
        lines.append(f"  {'PAIR':<40} {'A':>8} {'B':>8}  {'DELTA':>8}")
        for row in result.conversations[:15]:
            d = f"+{row.delta}" if row.delta >= 0 else str(row.delta)
            lines.append(f"  {row.pair:<40} {row.count_a:>8} {row.count_b:>8}  {d:>8}")
        lines.append("")

    lines += [_SEP, ""]
    return "\n".join(lines)


def _fmt_ms(v: float | None) -> str:
    return f"{v:.1f}" if v is not None else "—"
