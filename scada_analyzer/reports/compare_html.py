"""HTML comparison report renderer for CompareResult.

Produces a self-contained single-file HTML report reusing the same
visual design as html_report.py (same CSS variables, tab system, card
patterns).  No shared runtime dependency on html_report.py so this
module can be imported independently.
"""

from __future__ import annotations

import datetime
import html as _html_mod
from typing import Optional

from scada_analyzer.compare import CompareResult, DelayComparison, MetricRow

_e = _html_mod.escape

# ---------------------------------------------------------------------------
# Embedded CSS (shared palette + compare-specific delta styles)
# ---------------------------------------------------------------------------

_CSS = """
*, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
:root {
  --bg:#f5f7fa; --surface:#fff; --card:#fff; --border:#dde1ea;
  --header-bg:#1a3a6b; --header-text:#fff;
  --accent:#1a5fb4; --text:#1e2433; --muted:#6b7280;
  --warn:#b45309; --error:#c0392b; --ok:#1a7340;
  --row-alt:#f8f9fc;
  --mono:'JetBrains Mono','Fira Code',monospace;
  --up:#16a34a; --down:#dc2626; --new:#7c3aed; --gone:#6b7280;
}
body { font-family:system-ui,-apple-system,'Segoe UI',sans-serif;
       background:var(--bg); color:var(--text); font-size:14px; line-height:1.6; }
.wrapper { max-width:1280px; margin:0 auto; padding:0 0 60px; }
header { background:var(--header-bg); color:var(--header-text);
         padding:24px 32px 20px; }
header h1 { font-size:22px; font-weight:700; }
header p  { opacity:.8; font-size:13px; margin-top:4px; }
.nav { display:flex; flex-wrap:wrap; background:var(--header-bg);
       padding:0 32px; border-bottom:1px solid var(--border); gap:0; }
.nav a { padding:10px 18px; font-size:13px; font-weight:500;
         color:rgba(255,255,255,.7); border-bottom:3px solid transparent;
         margin-bottom:-1px; cursor:pointer; transition:color .15s,border-color .15s; }
.nav a:hover { color:#fff; }
.nav a.active { color:#fff; border-bottom-color:#4da3ff; }
.section { display:none; } .section.active { display:block; }
.content { padding:24px 32px; }
.card { background:var(--card); border:1px solid var(--border); border-radius:8px;
        padding:20px; margin-bottom:20px; box-shadow:0 1px 3px rgba(0,0,0,.06); }
.card h2 { font-size:12px; font-weight:700; text-transform:uppercase;
           letter-spacing:.7px; color:var(--muted); margin-bottom:14px;
           padding-bottom:8px; border-bottom:1px solid var(--border); }
.grid2 { display:grid; grid-template-columns:1fr 1fr; gap:16px; margin-bottom:20px; }
.stat-card { background:var(--card); border:1px solid var(--border);
             border-radius:8px; padding:16px 18px;
             box-shadow:0 1px 3px rgba(0,0,0,.06); }
.stat-card .label { font-size:11px; text-transform:uppercase;
                    letter-spacing:.8px; color:var(--muted); }
.stat-card .value { font-size:28px; font-weight:700; margin-top:4px; color:var(--accent); }
.tbl-wrap { overflow-x:auto; }
table { width:100%; border-collapse:collapse; font-size:13px; }
thead th { text-align:left; padding:9px 12px; font-weight:600; font-size:11px;
           text-transform:uppercase; letter-spacing:.6px; color:var(--muted);
           background:#f0f2f7; border-bottom:1px solid var(--border);
           white-space:nowrap; }
tbody tr { border-bottom:1px solid var(--border); }
tbody tr:last-child { border-bottom:none; }
tbody tr:nth-child(even) { background:var(--row-alt); }
tbody tr:hover { background:#eaf1fb; }
tbody td { padding:8px 12px; vertical-align:top; font-family:var(--mono); }
.no-mono td { font-family:inherit; }
.badge { display:inline-block; padding:2px 8px; border-radius:4px;
         font-size:11px; font-weight:700; letter-spacing:.4px;
         text-transform:uppercase; }
.badge-new  { background:#ede9fe; color:#5b21b6; }
.badge-gone { background:#f3f4f6; color:#4b5563; }
.badge-up   { background:#dcfce7; color:#15803d; }
.badge-down { background:#fee2e2; color:#b91c1c; }
.badge-same { background:#f0f2f7; color:var(--muted); }
.delta-up   { color:var(--up);   font-weight:600; }
.delta-down { color:var(--down); font-weight:600; }
.delta-zero { color:var(--muted); }
.alert-box { border-radius:6px; padding:12px 16px; margin-bottom:16px;
             font-size:13px; font-weight:500; }
.alert-warn { background:#fef9c3; border-left:4px solid #ca8a04; color:#78350f; }
.alert-ok   { background:#dcfce7; border-left:4px solid #16a34a; color:#14532d; }
.alert-err  { background:#fee2e2; border-left:4px solid #dc2626; color:#7f1d1d; }
.delay-tbl td:nth-child(3), .delay-tbl td:nth-child(4) { font-weight:600; }
.meta-grid { display:grid; grid-template-columns:max-content 1fr; gap:6px 20px;
             font-size:13px; }
.meta-grid dt { color:var(--muted); white-space:nowrap; font-weight:500; }
.meta-grid dd { font-family:var(--mono); word-break:break-all; }
.empty { color:var(--muted); font-style:italic; font-size:13px; padding:8px 0; }
footer { text-align:center; padding:20px 32px; font-size:12px; color:var(--muted);
         border-top:1px solid var(--border); margin-top:20px; background:var(--surface); }
"""

_JS = """
function showTab(id) {
  document.querySelectorAll('.section').forEach(s => s.classList.remove('active'));
  document.querySelectorAll('.nav a').forEach(a => a.classList.remove('active'));
  document.getElementById(id).classList.add('active');
  document.querySelector('.nav a[href="#' + id + '"]').classList.add('active');
}
window.addEventListener('DOMContentLoaded', function() {
  var hash = location.hash ? location.hash.slice(1) : null;
  var first = document.querySelector('.nav a');
  var target = hash && document.getElementById(hash) ? hash : first.getAttribute('href').slice(1);
  showTab(target);
});
"""


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _section(tab_id: str, content: str) -> str:
    return f'<div class="section content" id="{tab_id}">{content}</div>\n'


def _delta_cell(delta: float | None, pct: float | None = None) -> str:
    if delta is None:
        return '<td class="delta-zero">—</td>'
    if delta > 0:
        pct_str = f" ({pct:+.1f}%)" if pct is not None else ""
        return f'<td class="delta-up">+{delta:.0f}{_e(pct_str)}</td>'
    if delta < 0:
        pct_str = f" ({pct:+.1f}%)" if pct is not None else ""
        return f'<td class="delta-down">{delta:.0f}{_e(pct_str)}</td>'
    return '<td class="delta-zero">0</td>'


def _flag_badge(flag: str) -> str:
    if flag == "increased":
        return '<span class="badge badge-up">▲ increased</span>'
    if flag == "decreased":
        return '<span class="badge badge-down">▼ decreased</span>'
    return ""


def _fmt_ms(v: float | None) -> str:
    return f"{v:.1f}" if v is not None else "—"


# ---------------------------------------------------------------------------
# Section builders
# ---------------------------------------------------------------------------

def _overview_section(result: CompareResult) -> str:
    parts = []

    # Alert banners
    if result.no_traffic_a:
        parts.append(f'<div class="alert-box alert-err">No {_e(result.protocol)} traffic detected in A (before): {_e(result.pcap_a)}</div>')
    if result.no_traffic_b:
        parts.append(f'<div class="alert-box alert-err">No {_e(result.protocol)} traffic detected in B (after): {_e(result.pcap_b)}</div>')

    # Capture metadata
    parts.append('<div class="card"><h2>Capture Files</h2><dl class="meta-grid">')
    parts.append(f'<dt>A (before)</dt><dd>{_e(result.pcap_a)}</dd>')
    parts.append(f'<dt>B (after)</dt><dd>{_e(result.pcap_b)}</dd>')
    parts.append(f'<dt>Protocol</dt><dd>{_e(result.protocol)}</dd>')
    parts.append('</dl></div>')

    # Issue summary cards
    issue_delta = result.issue_count_b - result.issue_count_a
    issue_delta_badge = _flag_badge("increased" if issue_delta > 0 else ("decreased" if issue_delta < 0 else ""))
    issue_delta_str = f"{issue_delta:+d}"
    parts.append(f'''
<div class="grid2">
  <div class="stat-card">
    <div class="label">Issues in A (before)</div>
    <div class="value">{result.issue_count_a}</div>
  </div>
  <div class="stat-card">
    <div class="label">Issues in B (after)</div>
    <div class="value">{result.issue_count_b}</div>
  </div>
</div>
<div class="card"><h2>Issue Delta {issue_delta_badge}</h2>
  <p style="font-size:20px;font-weight:700;color:{'var(--error)' if issue_delta > 0 else 'var(--ok)' if issue_delta < 0 else 'var(--muted)'};">{issue_delta_str} issues</p>
</div>
''')

    # New / resolved alert boxes
    diff = result.issue_diff
    if diff.new_in_b:
        codes = ", ".join(_e(c) for c in diff.new_in_b[:10])
        more = f" +{len(diff.new_in_b) - 10} more" if len(diff.new_in_b) > 10 else ""
        parts.append(f'<div class="alert-box alert-err">▲ New issues in B: {codes}{_e(more)}</div>')
    if diff.resolved_in_b:
        codes = ", ".join(_e(c) for c in diff.resolved_in_b[:10])
        more = f" +{len(diff.resolved_in_b) - 10} more" if len(diff.resolved_in_b) > 10 else ""
        parts.append(f'<div class="alert-box alert-ok">▼ Resolved in B: {codes}{_e(more)}</div>')
    if not diff.new_in_b and not diff.resolved_in_b and result.issue_count_a == 0:
        parts.append('<div class="alert-box alert-ok">No issues in either capture.</div>')
    elif not diff.new_in_b and not diff.resolved_in_b:
        parts.append('<div class="alert-box alert-ok">Issue set unchanged between captures.</div>')

    return "".join(parts)


def _metrics_section(result: CompareResult) -> str:
    rows = "".join(
        f"<tr>"
        f"<td>{_e(m.name)}</td>"
        f"<td>{'' if m.value_a is None else _e(str(m.value_a))}</td>"
        f"<td>{'' if m.value_b is None else _e(str(m.value_b))}</td>"
        f"{_delta_cell(m.delta, m.pct_change)}"
        f"<td>{_flag_badge(m.flag)}</td>"
        f"</tr>"
        for m in result.metrics
    )
    return f"""
<div class="card"><h2>Protocol Metrics</h2>
<div class="tbl-wrap"><table>
<thead><tr>
  <th>Metric</th><th>A (before)</th><th>B (after)</th><th>Delta</th><th>Trend</th>
</tr></thead>
<tbody>{rows}</tbody>
</table></div></div>"""


def _issues_section(result: CompareResult) -> str:
    diff = result.issue_diff

    # Per-severity breakdown
    all_sevs = sorted(set(result.severity_counts_a) | set(result.severity_counts_b))
    sev_rows = "".join(
        f"<tr>"
        f"<td>{_e(sev)}</td>"
        f"<td>{result.severity_counts_a.get(sev, 0)}</td>"
        f"<td>{result.severity_counts_b.get(sev, 0)}</td>"
        f"{_delta_cell(result.severity_counts_b.get(sev, 0) - result.severity_counts_a.get(sev, 0))}"
        f"</tr>"
        for sev in all_sevs
    )

    # New / resolved lists
    def _code_list(codes: list[str], badge_cls: str) -> str:
        if not codes:
            return '<p class="empty">None</p>'
        items = "".join(f'<li style="margin-bottom:4px;"><span class="badge {badge_cls}">{_e(c)}</span></li>' for c in codes)
        return f'<ul style="list-style:none;padding:0;">{items}</ul>'

    return f"""
<div class="card"><h2>Issues by Severity</h2>
<div class="tbl-wrap"><table class="no-mono">
<thead><tr><th>Severity</th><th>A</th><th>B</th><th>Delta</th></tr></thead>
<tbody>{sev_rows}</tbody>
</table></div></div>

<div class="grid2">
  <div class="card"><h2>▲ New Issues in B</h2>
    {_code_list(diff.new_in_b, "badge-new")}
  </div>
  <div class="card"><h2>▼ Resolved Issues in B</h2>
    {_code_list(diff.resolved_in_b, "badge-gone")}
  </div>
</div>
<div class="card"><h2>Unchanged Issues ({len(diff.unchanged)})</h2>
  {_code_list(diff.unchanged, "badge-same")}
</div>"""


def _delays_section(result: CompareResult) -> str:
    dc: Optional[DelayComparison] = result.delay_comparison
    if dc is None or (dc.stats_a.count == 0 and dc.stats_b.count == 0):
        return '<div class="card"><h2>Response Delays</h2><p class="empty">No timing data available.</p></div>'

    def _row(label: str, va: str, vb: str, flag: str = "") -> str:
        return (
            f"<tr><td>{_e(label)}</td><td>{_e(va)}</td><td>{_e(vb)}</td>"
            f"<td>{_flag_badge(flag) if flag else ''}</td></tr>"
        )

    avg_flag = dc.flag
    rows = "".join([
        _row("Samples",  str(dc.stats_a.count),       str(dc.stats_b.count)),
        _row("Avg (ms)", _fmt_ms(dc.stats_a.avg_ms),  _fmt_ms(dc.stats_b.avg_ms),  avg_flag),
        _row("P50 (ms)", _fmt_ms(dc.stats_a.p50_ms),  _fmt_ms(dc.stats_b.p50_ms)),
        _row("P95 (ms)", _fmt_ms(dc.stats_a.p95_ms),  _fmt_ms(dc.stats_b.p95_ms)),
        _row("Max (ms)", _fmt_ms(dc.stats_a.max_ms),  _fmt_ms(dc.stats_b.max_ms)),
    ])

    delta_str = ""
    if dc.avg_delta_ms is not None:
        delta_str = f"<p style='margin-top:12px;font-size:13px;'>Average delay delta: <strong>{dc.avg_delta_ms:+.1f} ms</strong> {_flag_badge(dc.flag)}</p>"

    return f"""
<div class="card"><h2>Response Delays</h2>
<div class="tbl-wrap"><table class="delay-tbl no-mono">
<thead><tr><th>Metric</th><th>A (before)</th><th>B (after)</th><th>Trend</th></tr></thead>
<tbody>{rows}</tbody>
</table></div>
{delta_str}
</div>"""


def _conversations_section(result: CompareResult) -> str:
    if not result.conversations:
        return '<div class="card"><h2>Conversations</h2><p class="empty">No conversation data.</p></div>'

    rows = "".join(
        f"<tr><td>{_e(row.pair)}</td><td>{row.count_a}</td><td>{row.count_b}</td>"
        f"{_delta_cell(row.delta)}</tr>"
        for row in result.conversations[:20]
    )
    return f"""
<div class="card"><h2>Top Conversations</h2>
<div class="tbl-wrap"><table>
<thead><tr><th>Pair</th><th>A (before)</th><th>B (after)</th><th>Delta</th></tr></thead>
<tbody>{rows}</tbody>
</table></div></div>"""


# ---------------------------------------------------------------------------
# Page assembly
# ---------------------------------------------------------------------------

def render(result: CompareResult) -> str:
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")

    tabs = [
        ("tab-overview",       "Overview"),
        ("tab-metrics",        f"Metrics ({len(result.metrics)})"),
        ("tab-issues",         f"Issues (A={result.issue_count_a} B={result.issue_count_b})"),
        ("tab-delays",         "Delays"),
        ("tab-conversations",  f"Conversations ({len(result.conversations)})"),
    ]

    nav = "".join(
        f'<a href="#{tid}" onclick="showTab(\'{tid}\');return false;">{_e(label)}</a>'
        for tid, label in tabs
    )
    sections = "".join([
        _section("tab-overview",      _overview_section(result)),
        _section("tab-metrics",       _metrics_section(result)),
        _section("tab-issues",        _issues_section(result)),
        _section("tab-delays",        _delays_section(result)),
        _section("tab-conversations", _conversations_section(result)),
    ])

    first_tab = tabs[0][0]
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Compare — {_e(result.protocol)} — {_e(result.pcap_a)} vs {_e(result.pcap_b)}</title>
<style>{_CSS}</style>
</head>
<body>
<div class="wrapper">
<header>
  <h1>Protocol Comparison — {_e(result.protocol)}</h1>
  <p>{_e(result.pcap_a)} vs {_e(result.pcap_b)} &nbsp;·&nbsp; Generated {_e(now)}</p>
</header>
<nav class="nav">{nav}</nav>
{sections}
<footer>scada-analyzer &nbsp;·&nbsp; {_e(now)}</footer>
</div>
<script>{_JS}
window.addEventListener('DOMContentLoaded',function(){{showTab('{first_tab}');}});
</script>
</body>
</html>"""
