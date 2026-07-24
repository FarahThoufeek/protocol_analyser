"""Standalone HTML report renderer for all supported protocols.

Produces a single self-contained HTML file with embedded CSS/JS.
No external dependencies — everything is inlined so the file can be opened offline.

Public API
----------
render_iec104_deep(summary, pcap_path, *, show_timeline, show_details) -> str
render_dnp3_deep(summary, pcap_path, *, show_timeline, show_details) -> str
render_iec101(summary, pcap_path) -> str
render_iccp(summary, pcap_path) -> str
"""

from __future__ import annotations

import datetime
import html
from typing import Any


# ---------------------------------------------------------------------------
# CSS — light, professional theme
# ---------------------------------------------------------------------------

_CSS = """
*, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }

:root {
  --bg:      #f5f7fa;
  --surface: #ffffff;
  --card:    #ffffff;
  --border:  #dde1ea;
  --header-bg:   #1a3a6b;
  --header-text: #ffffff;
  --accent:  #1a5fb4;
  --accent2: #5c3d99;
  --text:    #1e2433;
  --muted:   #6b7280;
  --info:    #1a73e8;
  --warn:    #b45309;
  --error:   #c0392b;
  --crit:    #7b1fa2;
  --ok:      #1a7340;
  --row-alt: #f8f9fc;
  --mono:    'JetBrains Mono', 'Fira Code', 'Cascadia Code', monospace;
}

body {
  font-family: system-ui, -apple-system, 'Segoe UI', sans-serif;
  background: var(--bg);
  color: var(--text);
  font-size: 14px;
  line-height: 1.6;
}

a { color: var(--accent); text-decoration: none; }

/* ── Layout ── */

.wrapper { max-width: 1280px; margin: 0 auto; padding: 0 0 60px; }

header {
  background: var(--header-bg);
  color: var(--header-text);
  padding: 24px 32px 20px;
  margin-bottom: 0;
}
header h1 { font-size: 22px; font-weight: 700; letter-spacing: .3px; }
header p  { opacity: .8; font-size: 13px; margin-top: 4px; }

.content { padding: 24px 32px; }

/* ── Nav tabs ── */

.nav {
  display: flex;
  gap: 0;
  flex-wrap: wrap;
  background: var(--header-bg);
  padding: 0 32px;
  border-bottom: 1px solid var(--border);
}
.nav a {
  padding: 10px 18px;
  font-size: 13px;
  font-weight: 500;
  color: rgba(255,255,255,.7);
  border-bottom: 3px solid transparent;
  margin-bottom: -1px;
  transition: color .15s, border-color .15s;
  cursor: pointer;
}
.nav a:hover { color: #ffffff; }
.nav a.active {
  color: #ffffff;
  border-bottom-color: #4da3ff;
}

/* ── Sections ── */

.section { display: none; }
.section.active { display: block; }

/* ── Cards / grids ── */

.grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(200px, 1fr)); gap: 16px; margin-bottom: 24px; }

.stat-card {
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 16px 18px;
  box-shadow: 0 1px 3px rgba(0,0,0,.06);
}
.stat-card .label { font-size: 11px; text-transform: uppercase; letter-spacing: .8px; color: var(--muted); }
.stat-card .value { font-size: 28px; font-weight: 700; margin-top: 4px; color: var(--accent); }

.card {
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 20px;
  margin-bottom: 20px;
  box-shadow: 0 1px 3px rgba(0,0,0,.06);
}
.card h2 {
  font-size: 12px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: .7px;
  color: var(--muted);
  margin-bottom: 14px;
  padding-bottom: 8px;
  border-bottom: 1px solid var(--border);
}

/* ── Tables ── */

.tbl-wrap { overflow-x: auto; }

table {
  width: 100%;
  border-collapse: collapse;
  font-size: 13px;
}
thead th {
  text-align: left;
  padding: 9px 12px;
  font-weight: 600;
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: .6px;
  color: var(--muted);
  background: #f0f2f7;
  border-bottom: 1px solid var(--border);
  white-space: nowrap;
}
tbody tr { border-bottom: 1px solid var(--border); }
tbody tr:last-child { border-bottom: none; }
tbody tr:nth-child(even) { background: var(--row-alt); }
tbody tr:hover { background: #eaf1fb; }
tbody td { padding: 8px 12px; vertical-align: top; font-family: var(--mono); }
.no-mono td { font-family: inherit; }

/* ── Severity badges ── */

.badge {
  display: inline-block;
  padding: 2px 8px;
  border-radius: 4px;
  font-size: 11px;
  font-weight: 700;
  letter-spacing: .4px;
  text-transform: uppercase;
}
.badge-INFO     { background: #dbeafe; color: #1d4ed8; }
.badge-WARNING  { background: #fef3c7; color: #92400e; }
.badge-ERROR    { background: #fee2e2; color: #991b1b; }
.badge-CRITICAL { background: #f3e8ff; color: #6b21a8; }

/* ── Issue rows ── */

.issue {
  padding: 12px 16px;
  border-left: 4px solid var(--border);
  margin-bottom: 10px;
  border-radius: 0 6px 6px 0;
  background: #fafbfd;
  border-top: 1px solid var(--border);
  border-right: 1px solid var(--border);
  border-bottom: 1px solid var(--border);
}
.issue-INFO     { border-left-color: var(--info); }
.issue-WARNING  { border-left-color: var(--warn); }
.issue-ERROR    { border-left-color: var(--error); }
.issue-CRITICAL { border-left-color: var(--crit); }
.issue .msg  { font-weight: 600; font-size: 13px; margin-top: 4px; color: var(--text); }
.issue .det  { font-size: 12px; color: var(--muted); margin-top: 4px; }
.issue .rec  { font-size: 12px; color: var(--accent); margin-top: 4px; }
.issue .rec::before { content: '→ '; }
.issue .meta { font-size: 11px; color: var(--muted); margin-top: 4px; font-family: var(--mono); }

/* ── Timeline ── */

.timeline { list-style: none; position: relative; padding-left: 24px; }
.timeline::before {
  content: '';
  position: absolute;
  left: 7px; top: 6px; bottom: 6px;
  width: 2px;
  background: var(--border);
}
.timeline li {
  position: relative;
  margin-bottom: 8px;
  padding: 8px 12px;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 6px;
  font-size: 12px;
  box-shadow: 0 1px 2px rgba(0,0,0,.04);
}
.timeline li::before {
  content: '';
  position: absolute;
  left: -19px; top: 12px;
  width: 8px; height: 8px;
  border-radius: 50%;
  background: var(--accent);
  border: 2px solid var(--bg);
}
.tl-time  { font-family: var(--mono); color: var(--muted); margin-right: 8px; }
.tl-flow  { color: var(--accent); margin-right: 8px; font-family: var(--mono); }
.tl-event { font-weight: 600; margin-right: 6px; }
.tl-det   { color: var(--muted); }

/* ── Delay pills ── */

.delay-ok   { color: var(--ok); font-weight: 600; }
.delay-warn { color: var(--warn); font-weight: 600; }
.delay-miss { color: var(--muted); font-style: italic; }

/* ── Distribution bar ── */

.dist-row { display: flex; align-items: center; gap: 10px; margin-bottom: 6px; }
.dist-label { flex: 0 0 220px; font-family: var(--mono); font-size: 12px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; color: var(--text); }
.dist-bar-wrap { flex: 1; height: 8px; background: #e5e7eb; border-radius: 99px; overflow: hidden; }
.dist-bar { height: 100%; border-radius: 99px; background: var(--accent); }
.dist-count { flex: 0 0 50px; text-align: right; font-family: var(--mono); font-size: 12px; color: var(--muted); }

/* ── Capture meta ── */

.meta-grid { display: grid; grid-template-columns: max-content 1fr; gap: 6px 20px; font-size: 13px; }
.meta-grid dt { color: var(--muted); white-space: nowrap; font-weight: 500; }
.meta-grid dd { font-family: var(--mono); word-break: break-all; color: var(--text); }

/* ── Empty state ── */

.empty { color: var(--muted); font-style: italic; font-size: 13px; padding: 8px 0; }

/* ── Section heading ── */
.section-title {
  font-size: 16px;
  font-weight: 700;
  margin-bottom: 16px;
  padding-bottom: 8px;
  border-bottom: 2px solid var(--border);
  color: var(--text);
}

/* ── Footer ── */
footer {
  text-align: center;
  padding: 20px 32px;
  font-size: 12px;
  color: var(--muted);
  border-top: 1px solid var(--border);
  margin-top: 20px;
  background: var(--surface);
}
"""

# ---------------------------------------------------------------------------
# JavaScript (tab switching — pure vanilla, no deps)
# ---------------------------------------------------------------------------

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
function toggleEvidence(id) {
  var el = document.getElementById(id);
  if (el) el.style.display = el.style.display === 'none' ? 'block' : 'none';
}
"""

_EVIDENCE_CSS = """
.ev-card { border:1px solid var(--border); border-radius:6px; margin-bottom:8px; }
.ev-header { display:flex; justify-content:space-between; align-items:center;
             padding:8px 12px; background:var(--row-alt); cursor:pointer;
             font-family:var(--mono); font-size:0.82rem; }
.ev-header:hover { background:#e2e8f0; }
.ev-toggle { font-size:0.75rem; color:var(--muted); white-space:nowrap; padding-left:12px; }
.ev-body { padding:10px 12px; display:none; }
.ev-fields { display:grid; grid-template-columns:max-content 1fr; gap:2px 12px;
             font-size:0.8rem; margin-bottom:8px; }
.ev-fields dt { color:var(--muted); white-space:nowrap; }
.ev-fields dd { font-family:var(--mono); margin:0; word-break:break-all; }
.ev-hex { font-family:var(--mono); font-size:0.75rem; white-space:pre;
          background:#f1f5f9; border:1px solid var(--border); border-radius:4px;
          padding:6px 10px; overflow-x:auto; color:#334155; }
.ev-unavail { color:var(--muted); font-style:italic; font-size:0.8rem; }
"""


# ---------------------------------------------------------------------------
# HTML escaping helper
# ---------------------------------------------------------------------------

_e = html.escape


# ---------------------------------------------------------------------------
# Public renderers
# ---------------------------------------------------------------------------


def render_iec104_deep(
    summary,
    pcap_path: str,
    *,
    show_timeline: bool = True,
    show_details: bool = True,
    decode_overrides: list[str] | None = None,
    evidence=None,
    effective_config=None,
) -> str:
    """Render an IEC104DeepSummary as a standalone HTML string."""
    all_issues = list(summary.base.findings) + list(summary.warnings)
    protocol_label = "IEC 60870-5-104"

    tabs = [
        ("tab-summary",  "Summary"),
        ("tab-issues",   f"Issues ({len(all_issues)})"),
        ("tab-timing",   f"Timing ({len(summary.timings)})"),
        ("tab-timeline", f"Timeline ({len(summary.timeline)})"),
        ("tab-details",  f"Packets ({len(summary.events)})"),
        ("tab-evidence", f"Evidence ({len(evidence or [])})"),
    ]

    sections = "".join([
        _section("tab-summary",  _iec104_summary_section(summary, pcap_path, protocol_label,
                                                          decode_overrides=decode_overrides,
                                                          effective_config=effective_config)),
        _section("tab-issues",   _issues_section(all_issues)),
        _section("tab-timing",   _iec104_timing_section(summary.timings)),
        _section("tab-timeline", _timeline_section(summary.timeline)),
        _section("tab-details",  _iec104_details_section(summary.events)),
        _section("tab-evidence", _evidence_section(evidence or [])),
    ])

    return _page(
        title=f"{protocol_label} — {pcap_path}",
        tabs=tabs,
        sections=sections,
        protocol=protocol_label,
        pcap_path=pcap_path,
    )


def render_dnp3_deep(
    summary,
    pcap_path: str,
    *,
    show_timeline: bool = True,
    show_details: bool = True,
    decode_overrides: list[str] | None = None,
    evidence=None,
    effective_config=None,
) -> str:
    """Render a DNP3DeepSummary as a standalone HTML string."""
    all_issues = list(summary.base.findings) + list(summary.warnings)
    protocol_label = "DNP3"

    tabs = [
        ("tab-summary",  "Summary"),
        ("tab-issues",   f"Issues ({len(all_issues)})"),
        ("tab-timing",   f"Timing ({len(summary.timings)})"),
        ("tab-timeline", f"Timeline ({len(summary.timeline)})"),
        ("tab-details",  f"Packets ({len(summary.events)})"),
        ("tab-evidence", f"Evidence ({len(evidence or [])})"),
    ]

    sections = "".join([
        _section("tab-summary",  _dnp3_summary_section(summary, pcap_path, protocol_label,
                                                        decode_overrides=decode_overrides,
                                                        effective_config=effective_config)),
        _section("tab-issues",   _issues_section(all_issues)),
        _section("tab-timing",   _dnp3_timing_section(summary.timings)),
        _section("tab-timeline", _timeline_section(summary.timeline)),
        _section("tab-details",  _dnp3_details_section(summary.events)),
        _section("tab-evidence", _evidence_section(evidence or [])),
    ])

    return _page(
        title=f"{protocol_label} — {pcap_path}",
        tabs=tabs,
        sections=sections,
        protocol=protocol_label,
        pcap_path=pcap_path,
    )


def render_iec101(summary, pcap_path: str) -> str:
    """Render an IEC101Summary (base-only) as a standalone HTML string."""
    protocol_label = "IEC 60870-5-101"
    issues = list(summary.findings)

    tabs = [
        ("tab-summary", "Summary"),
        ("tab-issues",  f"Issues ({len(issues)})"),
    ]

    sections = "".join([
        _section("tab-summary", _iec101_summary_section(summary, pcap_path, protocol_label)),
        _section("tab-issues",  _issues_section(issues)),
    ])

    return _page(
        title=f"{protocol_label} — {pcap_path}",
        tabs=tabs,
        sections=sections,
        protocol=protocol_label,
        pcap_path=pcap_path,
    )


def render_iec101_deep(
    summary,
    pcap_path: str,
    *,
    show_timeline: bool = True,
    show_details: bool = True,
    decode_overrides: list[str] | None = None,
    evidence=None,
    effective_config=None,
) -> str:
    """Render an IEC101DeepSummary as a standalone HTML string."""
    protocol_label = "IEC 60870-5-101"
    all_issues = list(summary.base.findings) + list(summary.warnings)

    tabs = [
        ("tab-summary",  "Summary"),
        ("tab-issues",   f"Issues ({len(all_issues)})"),
        ("tab-timing",   f"Timing ({len(summary.timings)})"),
        ("tab-timeline", f"Timeline ({len(summary.timeline)})"),
        ("tab-details",  f"Packets ({len(summary.events)})"),
        ("tab-evidence", f"Evidence ({len(evidence or [])})"),
    ]

    sections = "".join([
        _section("tab-summary",  _iec101_deep_summary_section(summary, pcap_path, protocol_label,
                                                               decode_overrides=decode_overrides,
                                                               effective_config=effective_config)),
        _section("tab-issues",   _issues_section(all_issues)),
        _section("tab-timing",   _iec101_timing_section(summary.timings)),
        _section("tab-timeline", _timeline_section(summary.timeline)),
        _section("tab-details",  _iec101_details_section(summary.events)),
        _section("tab-evidence", _evidence_section(evidence or [])),
    ])

    return _page(
        title=f"{protocol_label} — {pcap_path}",
        tabs=tabs,
        sections=sections,
        protocol=protocol_label,
        pcap_path=pcap_path,
    )


def render_iccp_deep(
    summary,          # ICCPDeepSummary
    pcap_path: str,
    show_timeline: bool = False,
    show_details: bool = False,
    decode_overrides: list[str] | None = None,
    evidence=None,
    effective_config=None,
) -> str:
    """Render an ICCPDeepSummary as a standalone HTML string."""
    protocol_label = "ICCP/TASE.2"
    base = summary.base
    all_issues = list(base.findings) + list(summary.warnings)

    tabs = [
        ("tab-summary",  "Summary"),
        ("tab-issues",   f"Issues ({len(all_issues)})"),
        ("tab-timing",   f"Timing ({len(summary.associations)})"),
    ]
    if show_timeline:
        tabs.append(("tab-timeline", f"Timeline ({len(summary.timeline)})"))
    if show_details:
        tabs.append(("tab-packets", f"Packets ({len(summary.events)})"))
    tabs.append(("tab-evidence", f"Evidence ({len(evidence or [])})"))

    sections_html = "".join([
        _section("tab-summary",  _iccp_deep_summary_section(summary, pcap_path, protocol_label,
                                                             decode_overrides=decode_overrides,
                                                             effective_config=effective_config)),
        _section("tab-issues",   _issues_section(all_issues)),
        _section("tab-timing",   _iccp_timing_section(summary.associations)),
    ])
    if show_timeline:
        sections_html += _section("tab-timeline", _timeline_section(summary.timeline))
    if show_details:
        sections_html += _section("tab-packets", _iccp_details_section(summary.events))
    sections_html += _section("tab-evidence", _evidence_section(evidence or []))

    return _page(
        title=f"{protocol_label} Deep — {pcap_path}",
        tabs=tabs,
        sections=sections_html,
        protocol=protocol_label,
        pcap_path=pcap_path,
    )


def render_iccp(summary, pcap_path: str) -> str:
    """Render an ICCPSummary as a standalone HTML string."""
    protocol_label = "ICCP/TASE.2"
    issues = list(summary.findings)

    tabs = [
        ("tab-summary", "Summary"),
        ("tab-issues",  f"Issues ({len(issues)})"),
    ]

    sections = "".join([
        _section("tab-summary", _iccp_summary_section(summary, pcap_path, protocol_label)),
        _section("tab-issues",  _issues_section(issues)),
    ])

    return _page(
        title=f"{protocol_label} — {pcap_path}",
        tabs=tabs,
        sections=sections,
        protocol=protocol_label,
        pcap_path=pcap_path,
    )


# ---------------------------------------------------------------------------
# Page skeleton
# ---------------------------------------------------------------------------


def _page(*, title: str, tabs: list, sections: str, protocol: str, pcap_path: str) -> str:
    nav_links = "\n".join(
        f'<a href="#{tid}" onclick="showTab(\'{tid}\'); return false;">{_e(label)}</a>'
        for tid, label in tabs
    )
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_e(title)}</title>
<style>{_CSS}{_EVIDENCE_CSS}</style>
</head>
<body>
<div class="wrapper">
  <header>
    <h1>SCADA Protocol Analyzer &mdash; {_e(protocol)}</h1>
    <p>File: <code>{_e(pcap_path)}</code> &nbsp;&bull;&nbsp; Generated: {now}</p>
  </header>
  <nav class="nav">
    {nav_links}
  </nav>
  <div class="content">
    {sections}
  </div>
  <footer>Generated by <strong>scada-analyzer</strong> &mdash; {now}</footer>
</div>
<script>{_JS}</script>
</body>
</html>"""


def _section(tid: str, content: str) -> str:
    return f'<div class="section" id="{tid}">{content}</div>\n'


# ---------------------------------------------------------------------------
# IEC 104 section builders
# ---------------------------------------------------------------------------


def _iec104_summary_section(
    summary, pcap_path: str, protocol_label: str,
    decode_overrides: list[str] | None = None,
    effective_config=None,
) -> str:
    b = summary.base
    all_issues = list(b.findings) + list(summary.warnings)
    warn_count  = sum(1 for i in all_issues if i.severity == "WARNING")
    error_count = sum(1 for i in all_issues if i.severity in ("ERROR", "CRITICAL"))

    stat_cards = _stat_cards([
        ("Total Packets",    b.total_packets,          None),
        ("I-frames (ASDU)",  b.i_frames,               None),
        ("S-frames",         b.s_frames,               None),
        ("U-frames",         b.u_frames,               None),
        ("Interrogations",   b.interrogation_count,    None),
        ("Control Pkts",     b.control_count,          None),
        ("Warnings",         warn_count,               "warn" if warn_count else None),
        ("Errors / Critical", error_count,             "error" if error_count else None),
    ])

    meta       = _capture_meta(pcap_path, protocol_label, b.total_packets, decode_overrides,
                                effective_config=effective_config)
    type_dist  = _distribution_card("ASDU Type ID Distribution", b.type_id_distribution)
    utype_dist = _distribution_card("U-Frame Subtype Distribution", b.u_type_distribution)
    pairs      = _top_pairs_card(b.top_pairs)
    evt_dist   = _distribution_card("Event Type Distribution", summary.event_type_counts)

    return (
        f'<div class="section-title">Capture Summary</div>'
        f"{meta}"
        f'<div class="grid">{stat_cards}</div>'
        f"{type_dist}{utype_dist}{evt_dist}{pairs}"
    )


def _iec104_timing_section(timings: list) -> str:
    if not timings:
        return '<div class="section-title">Timing Analysis</div><p class="empty">No timing data.</p>'

    rows = []
    for rec in timings:
        delay = rec.actcon_delay_ms
        dur   = rec.actterm_duration_ms

        if delay is None:
            delay_html = '<span class="delay-miss">—</span>'
        elif delay > 3000:
            delay_html = f'<span class="delay-warn">{delay:.0f} ms ⚠</span>'
        else:
            delay_html = f'<span class="delay-ok">{delay:.0f} ms</span>'

        dur_html  = f"{dur:.0f} ms" if dur is not None else '<span class="delay-miss">—</span>'
        con_html  = f"#{rec.con_packet}" if rec.con_packet else '<span class="delay-miss">missing</span>'
        term_html = f"#{rec.term_packet}" if rec.term_packet else '<span class="delay-miss">—</span>'

        rows.append(
            f"<tr>"
            f"<td>{_e(rec.command_type)}</td>"
            f"<td>#{rec.act_packet}</td>"
            f"<td>{con_html}</td>"
            f"<td>{delay_html}</td>"
            f"<td>{term_html}</td>"
            f"<td>{dur_html}</td>"
            f"</tr>"
        )

    table = (
        '<div class="tbl-wrap"><table>'
        "<thead><tr>"
        "<th>Command</th><th>Act Pkt</th><th>ActCon Pkt</th>"
        "<th>ActCon Delay</th><th>ActTerm Pkt</th><th>Duration</th>"
        "</tr></thead>"
        f"<tbody>{''.join(rows)}</tbody>"
        "</table></div>"
    )

    return f'<div class="section-title">Timing Analysis</div><div class="card">{table}</div>'


def _iec104_details_section(events: list) -> str:
    if not events:
        return '<div class="section-title">Packet / Event Details</div><p class="empty">No events.</p>'

    rows = []
    for ev in events:
        type_id_values = getattr(ev, "type_id_labels", None) or getattr(ev, "type_ids", None) or []
        type_id_str = _e(", ".join(str(value) for value in type_id_values) if type_id_values else (ev.type_id_label or ev.type_id or ""))
        cot_str     = _e(ev.cot_label or ev.cot or "")
        ca_str      = _e(str(ev.common_addr) if ev.common_addr else "")
        ioa_count   = getattr(ev, "ioa_count", 1 if getattr(ev, "ioa", None) else 0)
        first_ioa   = getattr(ev, "first_ioa", None) or getattr(ev, "ioa", None)
        last_ioa    = getattr(ev, "last_ioa", None) or getattr(ev, "ioa", None)
        sq_str      = _e(str(getattr(ev, "sq", "") or ""))
        numix_str   = _e(str(getattr(ev, "numix", "") or ""))
        oa_str      = _e(str(getattr(ev, "originator_addr", "") or ""))
        negative_str = _e(_bool_cell(getattr(ev, "negative", None)))
        test_str     = _e(_bool_cell(getattr(ev, "test", None)))
        rows.append(
            f"<tr>"
            f"<td>#{ev.packet_number}</td>"
            f"<td>{_e(ev.hms)}</td>"
            f"<td>{_e(ev.src_ip)}:{_e(ev.src_port or '')}</td>"
            f"<td>{_e(ev.dst_ip)}:{_e(ev.dst_port or '')}</td>"
            f"<td>{_e(ev.event_type.value)}</td>"
            f"<td>{type_id_str}</td>"
            f"<td>{cot_str}</td>"
            f"<td>{ca_str}</td>"
            f"<td>{ioa_count}</td>"
            f"<td>{_e(str(first_ioa) if first_ioa else '')}</td>"
            f"<td>{_e(str(last_ioa) if last_ioa else '')}</td>"
            f"<td>{sq_str}</td>"
            f"<td>{numix_str}</td>"
            f"<td>{oa_str}</td>"
            f"<td>{negative_str}</td>"
            f"<td>{test_str}</td>"
            f"</tr>"
        )

    table = (
        '<div class="tbl-wrap"><table>'
        "<thead><tr>"
        "<th>Pkt</th><th>Time</th><th>Src</th><th>Dst</th>"
        "<th>Event</th><th>TypeID</th><th>COT</th><th>CA</th>"
        "<th>IOA Count</th><th>First IOA</th><th>Last IOA</th>"
        "<th>SQ</th><th>NumIx</th><th>OA</th><th>Negative</th><th>Test</th>"
        "</tr></thead>"
        f"<tbody>{''.join(rows)}</tbody>"
        "</table></div>"
    )

    return f'<div class="section-title">Packet / Event Details</div><div class="card">{table}</div>'


def _bool_cell(value) -> str:
    if value is True:
        return "True"
    if value is False:
        return "False"
    return ""


# ---------------------------------------------------------------------------
# DNP3 section builders
# ---------------------------------------------------------------------------


def _dnp3_summary_section(
    summary, pcap_path: str, protocol_label: str,
    decode_overrides: list[str] | None = None,
    effective_config=None,
) -> str:
    b = summary.base
    all_issues = list(b.findings) + list(summary.warnings)
    warn_count  = sum(1 for i in all_issues if i.severity == "WARNING")
    error_count = sum(1 for i in all_issues if i.severity in ("ERROR", "CRITICAL"))

    stat_cards = _stat_cards([
        ("Total Packets",        b.total_packets,        None),
        ("Master → Outstation",  b.master_to_outstation, None),
        ("Outstation → Master",  b.outstation_to_master, None),
        ("Unsolicited Resps",    b.unsolicited_count,    None),
        ("Control Pkts",         b.control_count,        None),
        ("Warnings",             warn_count,             "warn" if warn_count else None),
        ("Errors / Critical",    error_count,            "error" if error_count else None),
    ])

    meta      = _capture_meta(pcap_path, protocol_label, b.total_packets, decode_overrides,
                               effective_config=effective_config)
    func_dist = _distribution_card("Function Code Distribution", summary.function_summary)
    obj_dist  = _distribution_card("Object Group/Variation Summary",
                                   dict(list(summary.object_summary.items())[:20]))
    evt_dist  = _distribution_card("Event Type Distribution", summary.event_type_counts)
    iin_dist  = _distribution_card("IIN Flag Occurrences", summary.iin_flag_counts)
    pairs     = _top_pairs_card(b.top_pairs)

    return (
        f'<div class="section-title">Capture Summary</div>'
        f"{meta}"
        f'<div class="grid">{stat_cards}</div>'
        f"{func_dist}{obj_dist}{evt_dist}{iin_dist}{pairs}"
    )


def _dnp3_timing_section(timings: list) -> str:
    if not timings:
        return '<div class="section-title">Timing Analysis</div><p class="empty">No timing data.</p>'

    rows = []
    for rec in timings:
        delay = rec.delay_ms
        if delay is None:
            delay_html = '<span class="delay-miss">—</span>'
        elif delay > 3000:
            delay_html = f'<span class="delay-warn">{delay:.0f} ms ⚠</span>'
        else:
            delay_html = f'<span class="delay-ok">{delay:.0f} ms</span>'

        resp = f"#{rec.response_packet}" if rec.response_packet else '<span class="delay-miss">missing</span>'
        src  = _e(rec.dnp3_src or "—")
        dst  = _e(rec.dnp3_dst or "—")

        rows.append(
            f"<tr>"
            f"<td>{_e(rec.exchange_type)}</td>"
            f"<td>#{rec.request_packet}</td>"
            f"<td>{resp}</td>"
            f"<td>{delay_html}</td>"
            f"<td>{src}</td>"
            f"<td>{dst}</td>"
            f"</tr>"
        )

    table = (
        '<div class="tbl-wrap"><table>'
        "<thead><tr>"
        "<th>Exchange Type</th><th>Req Pkt</th><th>Resp Pkt</th>"
        "<th>Delay</th><th>DNP3 Src</th><th>DNP3 Dst</th>"
        "</tr></thead>"
        f"<tbody>{''.join(rows)}</tbody>"
        "</table></div>"
    )

    return f'<div class="section-title">Timing Analysis</div><div class="card">{table}</div>'


def _dnp3_details_section(events: list) -> str:
    if not events:
        return '<div class="section-title">Packet / Event Details</div><p class="empty">No events.</p>'

    rows = []
    for ev in events:
        obj_html = _e(", ".join(ev.obj_blocks)) if ev.obj_blocks else ""
        group_variations = _dnp3_group_variation_labels(ev)
        gv_html = _e(", ".join(group_variations)) if group_variations else ""
        timestamp_html = _dnp3_object_timestamp_html(ev)
        iin_html = _e(", ".join(ev.iin_set_flags))  if ev.iin_set_flags else ""
        indices = ev.obj_indices or ([ev.obj_index] if ev.obj_index is not None else [])
        values = ev.obj_values or ([ev.obj_value] if ev.obj_value is not None else [])
        idx_html = _e(", ".join(indices[:5])) if indices else ""
        val_html = _e(", ".join(values[:5])) if values else ""
        dir_html = _e(ev.direction or "")

        rows.append(
            f"<tr>"
            f"<td>#{ev.packet_number}</td>"
            f"<td>{_e(ev.hms)}</td>"
            f"<td>{_e(ev.src_ip)}:{_e(ev.src_port or '')}</td>"
            f"<td>{_e(ev.dst_ip)}:{_e(ev.dst_port or '')}</td>"
            f"<td>{_e(ev.dnp3_src or '—')}</td>"
            f"<td>{_e(ev.dnp3_dst or '—')}</td>"
            f"<td>{_e(ev.event_type.value)}</td>"
            f"<td>{_e(ev.al_func_label or ev.al_func or '')}</td>"
            f"<td>{obj_html}</td>"
            f"<td>{gv_html}</td>"
            f"<td>{idx_html}</td>"
            f"<td>{val_html}</td>"
            f"<td>{timestamp_html}</td>"
            f"<td>{iin_html}</td>"
            f"<td>{dir_html}</td>"
            f"</tr>"
        )

    table = (
        '<div class="tbl-wrap"><table>'
        "<thead><tr>"
        "<th>Pkt</th><th>Time</th><th>Src IP</th><th>Dst IP</th>"
        "<th>DNP3 Src</th><th>DNP3 Dst</th>"
        "<th>Event</th><th>Func</th><th>Objects</th>"
        "<th>Object G/V</th><th>Index</th><th>Value</th><th>Object Timestamp</th>"
        "<th>IIN Flags</th><th>Direction</th>"
        "</tr></thead>"
        f"<tbody>{''.join(rows)}</tbody>"
        "</table></div>"
    )

    return f'<div class="section-title">Packet / Event Details</div><div class="card">{table}</div>'


def _dnp3_group_variation_labels(ev) -> list[str]:
    groups = list(getattr(ev, "obj_groups", None) or [])
    variations = list(getattr(ev, "obj_variations", None) or [])

    if not groups and getattr(ev, "obj_group", None) is not None:
        groups = [ev.obj_group]
    if not variations and getattr(ev, "obj_variation", None) is not None:
        variations = [ev.obj_variation]

    labels: list[str] = []
    for idx, group in enumerate(groups):
        variation = variations[idx] if idx < len(variations) else None
        labels.append(f"G{group}" if variation is None else f"G{group}/V{variation}")
    return labels


_DNP3_WITH_TIME_OBJECTS: set[tuple[str, str]] = {
    ("2", "2"),
    ("2", "3"),
    ("4", "2"),
    ("4", "3"),
    ("21", "5"),
    ("21", "6"),
    ("21", "7"),
    ("21", "8"),
    ("22", "5"),
    ("22", "6"),
    ("22", "7"),
    ("22", "8"),
    ("23", "5"),
    ("23", "6"),
    ("23", "7"),
    ("23", "8"),
    ("32", "3"),
    ("32", "4"),
    ("32", "7"),
    ("32", "8"),
}


def _dnp3_object_timestamp_html(ev) -> str:
    pairs = _dnp3_group_variation_pairs(ev)
    if not any(pair in _DNP3_WITH_TIME_OBJECTS for pair in pairs):
        return ""

    times = list(getattr(ev, "obj_times", None) or [])
    if not times and getattr(ev, "obj_time", None) is not None:
        times = [ev.obj_time]
    return _e(", ".join(times[:5])) if times else ""


def _dnp3_group_variation_pairs(ev) -> list[tuple[str, str]]:
    groups = list(getattr(ev, "obj_groups", None) or [])
    variations = list(getattr(ev, "obj_variations", None) or [])

    if not groups and getattr(ev, "obj_group", None) is not None:
        groups = [ev.obj_group]
    if not variations and getattr(ev, "obj_variation", None) is not None:
        variations = [ev.obj_variation]

    return [
        (str(group), str(variations[idx]))
        for idx, group in enumerate(groups)
        if idx < len(variations)
    ]


# ---------------------------------------------------------------------------
# IEC 101 section builders
# ---------------------------------------------------------------------------


def _iec101_summary_section(summary, pcap_path: str, protocol_label: str) -> str:
    issues = list(summary.findings)
    warn_count  = sum(1 for i in issues if i.severity == "WARNING")
    error_count = sum(1 for i in issues if i.severity in ("ERROR", "CRITICAL"))

    stat_cards = _stat_cards([
        ("Total Packets",        summary.total_packets,                None),
        ("Master → Slave",       summary.master_to_slave,              None),
        ("Slave → Master",       summary.slave_to_master,              None),
        ("Interrogations",       summary.interrogation_count,          None),
        ("Counter Interrogations", summary.counter_interrogation_count, None),
        ("Control Pkts",         summary.control_count,                None),
        ("Negative ACKs",        summary.negative_ack_count,           "warn" if summary.negative_ack_count else None),
        ("Link-state Msgs",      summary.link_state_count,             None),
        ("Warnings",             warn_count,                           "warn" if warn_count else None),
        ("Errors / Critical",    error_count,                          "error" if error_count else None),
    ])

    meta      = _capture_meta(pcap_path, protocol_label, summary.total_packets)
    type_dist = _distribution_card("ASDU Type ID Distribution", summary.type_id_distribution)
    cot_dist  = _distribution_card("COT Distribution", summary.cot_distribution)
    pairs     = _top_pairs_card(summary.top_pairs)

    link_addrs_html = ""
    if summary.link_addr_set:
        items = ", ".join(_e(a) for a in sorted(summary.link_addr_set))
        link_addrs_html = (
            '<div class="card"><h2>Link Addresses Seen</h2>'
            f'<p style="font-family:var(--mono);font-size:13px;">{items}</p></div>'
        )

    return (
        f'<div class="section-title">Capture Summary</div>'
        f"{meta}"
        f'<div class="grid">{stat_cards}</div>'
        f"{type_dist}{cot_dist}{link_addrs_html}{pairs}"
    )


# ---------------------------------------------------------------------------
# IEC 101 deep section builders
# ---------------------------------------------------------------------------


def _iec101_deep_summary_section(
    summary, pcap_path: str, protocol_label: str,
    decode_overrides: list[str] | None = None,
    effective_config=None,
) -> str:
    base = summary.base
    all_issues = list(base.findings) + list(summary.warnings)
    warn_count  = sum(1 for i in all_issues if i.severity == "WARNING")
    error_count = sum(1 for i in all_issues if i.severity in ("ERROR", "CRITICAL"))

    stat_cards = _stat_cards([
        ("Total Packets",          base.total_packets,                None),
        ("Master → Slave",         base.master_to_slave,              None),
        ("Slave → Master",         base.slave_to_master,              None),
        ("Interrogations",         base.interrogation_count,          None),
        ("Counter Interrogations", base.counter_interrogation_count,  None),
        ("Control Pkts",           base.control_count,                None),
        ("Negative ACKs",          base.negative_ack_count,           "warn" if base.negative_ack_count else None),
        ("Link-state Msgs",        base.link_state_count,             None),
        ("Warnings",               warn_count,                        "warn" if warn_count else None),
        ("Errors / Critical",      error_count,                       "error" if error_count else None),
    ])

    meta      = _capture_meta(pcap_path, protocol_label, base.total_packets, decode_overrides,
                               effective_config=effective_config)
    type_dist = _distribution_card("ASDU Type ID Distribution", base.type_id_distribution)
    cot_dist  = _distribution_card("COT Distribution", base.cot_distribution)
    evt_dist  = _distribution_card("Event Type Distribution", summary.event_type_counts)
    pairs     = _top_pairs_card(base.top_pairs)

    link_addrs_html = ""
    if base.link_addr_set:
        items = ", ".join(_e(a) for a in sorted(base.link_addr_set))
        link_addrs_html = (
            '<div class="card"><h2>Link Addresses Seen</h2>'
            f'<p style="font-family:var(--mono);font-size:13px;">{items}</p></div>'
        )

    return (
        f'<div class="section-title">Capture Summary</div>'
        f"{meta}"
        f'<div class="grid">{stat_cards}</div>'
        f"{type_dist}{cot_dist}{evt_dist}{link_addrs_html}{pairs}"
    )


def _iec101_timing_section(timings: list) -> str:
    if not timings:
        return '<div class="section-title">Timing Analysis</div><p class="empty">No timing data.</p>'

    rows = []
    for rec in timings:
        delay = rec.actcon_delay_ms
        dur   = rec.actterm_duration_ms

        if delay is None:
            delay_html = '<span class="delay-miss">—</span>'
        elif delay > 3000:
            delay_html = f'<span class="delay-warn">{delay:.0f} ms ⚠</span>'
        else:
            delay_html = f'<span class="delay-ok">{delay:.0f} ms</span>'

        dur_html  = f"{dur:.0f} ms" if dur is not None else '<span class="delay-miss">—</span>'
        con_html  = f"#{rec.con_packet}"  if rec.con_packet  else '<span class="delay-miss">missing</span>'
        term_html = f"#{rec.term_packet}" if rec.term_packet else '<span class="delay-miss">—</span>'

        rows.append(
            f"<tr>"
            f"<td>{_e(rec.command_type)}</td>"
            f"<td>#{rec.act_packet}</td>"
            f"<td>{con_html}</td>"
            f"<td>{delay_html}</td>"
            f"<td>{term_html}</td>"
            f"<td>{dur_html}</td>"
            f"</tr>"
        )

    table = (
        '<div class="tbl-wrap"><table>'
        "<thead><tr>"
        "<th>Command</th><th>Act Pkt</th><th>ActCon Pkt</th>"
        "<th>ActCon Delay</th><th>ActTerm Pkt</th><th>Duration</th>"
        "</tr></thead>"
        f"<tbody>{''.join(rows)}</tbody>"
        "</table></div>"
    )
    return f'<div class="section-title">Timing Analysis</div><div class="card">{table}</div>'


def _iec101_details_section(events: list) -> str:
    if not events:
        return '<div class="section-title">Packet / Event Details</div><p class="empty">No events.</p>'

    rows = []
    for ev in events:
        src_str = f"{_e(ev.src_ip)}:{_e(ev.src_port or '')}" if ev.src_ip else _e(ev.direction or "")
        dst_str = f"{_e(ev.dst_ip)}:{_e(ev.dst_port or '')}" if ev.dst_ip else ""
        rows.append(
            f"<tr>"
            f"<td>#{ev.packet_number}</td>"
            f"<td>{_e(ev.hms)}</td>"
            f"<td>{src_str}</td>"
            f"<td>{dst_str}</td>"
            f"<td>{_e(ev.event_type.value)}</td>"
            f"<td>{_e(ev.type_id_label or ev.type_id or '')}</td>"
            f"<td>{_e(ev.cot_label or ev.cot or '')}</td>"
            f"<td>{_e(ev.common_addr or '')}</td>"
            f"<td>{_e(ev.link_addr or '')}</td>"
            f"<td>{_e(ev.ioa or '')}</td>"
            f"</tr>"
        )

    table = (
        '<div class="tbl-wrap"><table>'
        "<thead><tr>"
        "<th>Pkt</th><th>Time</th><th>Src</th><th>Dst</th>"
        "<th>Event</th><th>TypeID</th><th>COT</th><th>CA</th><th>LA</th><th>IOA</th>"
        "</tr></thead>"
        f"<tbody>{''.join(rows)}</tbody>"
        "</table></div>"
    )
    return f'<div class="section-title">Packet / Event Details</div><div class="card">{table}</div>'


# ---------------------------------------------------------------------------
# ICCP section builders
# ---------------------------------------------------------------------------


def _iccp_deep_summary_section(
    summary, pcap_path: str, protocol_label: str,
    decode_overrides: list[str] | None = None,
    effective_config=None,
) -> str:
    base = summary.base
    all_issues = list(base.findings) + list(summary.warnings)
    warn_count  = sum(1 for i in all_issues if i.severity == "WARNING")
    error_count = sum(1 for i in all_issues if i.severity in ("ERROR", "CRITICAL"))
    assoc_accepted = sum(1 for r in summary.associations if r.accepted is True)
    assoc_rejected = sum(1 for r in summary.associations if r.accepted is False)
    assoc_unanswered = sum(1 for r in summary.associations if r.aare_packet is None)

    stat_cards = _stat_cards([
        ("Total Packets",       base.total_packets,          None),
        ("TCP SYNs",            base.tcp_syn_count,          None),
        ("TCP RSTs",            base.tcp_rst_count,          "warn" if base.tcp_rst_count else None),
        ("ACSE AARQ",           base.acse_aarq_count,        None),
        ("ACSE Accepted",       assoc_accepted,              None),
        ("ACSE Rejected",       assoc_rejected,              "warn" if assoc_rejected else None),
        ("ACSE Aborts",         base.acse_abrt_count,        "error" if base.acse_abrt_count else None),
        ("Unanswered AARQ",     assoc_unanswered,            "warn" if assoc_unanswered else None),
        ("MMS Reject PDUs",     base.mms_reject_count,       "warn" if base.mms_reject_count else None),
        ("MMS Confirmed Err",   base.mms_confirmed_err_count,"warn" if base.mms_confirmed_err_count else None),
        ("Warnings",            warn_count,                  "warn" if warn_count else None),
        ("Errors / Critical",   error_count,                 "error" if error_count else None),
    ])

    meta     = _capture_meta(pcap_path, protocol_label, base.total_packets, decode_overrides,
                              effective_config=effective_config)
    evt_dist = _distribution_card("Event Type Distribution", summary.event_type_counts)
    svc_dist = _distribution_card("MMS Service Distribution", base.mms_service_counts)
    pairs    = _top_pairs_card(base.top_pairs)

    return (
        f'<div class="section-title">Capture Summary</div>'
        f"{meta}"
        f'<div class="grid">{stat_cards}</div>'
        f"{evt_dist}{svc_dist}{pairs}"
    )


def _iccp_timing_section(associations: list) -> str:
    if not associations:
        return '<div class="section-title">Association Timing</div><p class="empty">No association records.</p>'

    rows = []
    for rec in associations:
        delay = rec.response_delay_ms
        if delay is None:
            delay_html = '<span class="delay-miss">—</span>'
        elif delay > 5000:
            delay_html = f'<span class="delay-warn">{delay:.0f} ms ⚠</span>'
        else:
            delay_html = f'<span class="delay-ok">{delay:.0f} ms</span>'

        aare_html = f"#{rec.aare_packet}" if rec.aare_packet else '<span class="delay-miss">missing</span>'
        if rec.accepted is True:
            accepted_html = '<span class="delay-ok">accepted</span>'
        elif rec.accepted is False:
            accepted_html = '<span class="delay-warn">REJECTED</span>'
        else:
            accepted_html = '<span class="delay-miss">—</span>'

        rows.append(
            f"<tr>"
            f"<td>{_e(rec.src_ip)}</td>"
            f"<td>{_e(rec.dst_ip)}</td>"
            f"<td>#{rec.aarq_packet}</td>"
            f"<td>{aare_html}</td>"
            f"<td>{delay_html}</td>"
            f"<td>{accepted_html}</td>"
            f"</tr>"
        )

    table = (
        '<div class="tbl-wrap"><table>'
        "<thead><tr>"
        "<th>Client IP</th><th>Server IP</th><th>AARQ Pkt</th>"
        "<th>AARE Pkt</th><th>Response Delay</th><th>Result</th>"
        "</tr></thead>"
        f"<tbody>{''.join(rows)}</tbody>"
        "</table></div>"
    )

    return f'<div class="section-title">Association Timing</div><div class="card">{table}</div>'


def _iccp_details_section(events: list) -> str:
    if not events:
        return '<div class="section-title">Packet / Event Details</div><p class="empty">No events.</p>'

    rows = []
    for ev in events:
        acse_html = _e(ev.acse_result_label or "")
        mms_html  = _e(ev.mms_service_label or "")
        rows.append(
            f"<tr>"
            f"<td>#{ev.packet_number}</td>"
            f"<td>{_e(ev.hms)}</td>"
            f"<td>{_e(ev.src_ip)}:{_e(ev.src_port or '')}</td>"
            f"<td>{_e(ev.dst_ip)}:{_e(ev.dst_port or '')}</td>"
            f"<td>{_e(ev.event_type.value)}</td>"
            f"<td>{acse_html}</td>"
            f"<td>{mms_html}</td>"
            f"<td>{_e(ev.mms_invoke_id or '')}</td>"
            f"</tr>"
        )

    table = (
        '<div class="tbl-wrap"><table>'
        "<thead><tr>"
        "<th>Pkt</th><th>Time</th><th>Src</th><th>Dst</th>"
        "<th>Event</th><th>ACSE Result</th><th>MMS Service</th><th>Invoke ID</th>"
        "</tr></thead>"
        f"<tbody>{''.join(rows)}</tbody>"
        "</table></div>"
    )

    return f'<div class="section-title">Packet / Event Details</div><div class="card">{table}</div>'


def _iccp_summary_section(summary, pcap_path: str, protocol_label: str) -> str:
    issues = list(summary.findings)
    warn_count  = sum(1 for i in issues if i.severity == "WARNING")
    error_count = sum(1 for i in issues if i.severity in ("ERROR", "CRITICAL"))

    stat_cards = _stat_cards([
        ("Total Packets",       summary.total_packets,          None),
        ("TCP SYNs",            summary.tcp_syn_count,          None),
        ("TCP FINs",            summary.tcp_fin_count,          None),
        ("TCP RSTs",            summary.tcp_rst_count,          "warn" if summary.tcp_rst_count else None),
        ("COTP CR",             summary.cotp_cr_count,          None),
        ("COTP CC",             summary.cotp_cc_count,          None),
        ("ACSE AARQ",           summary.acse_aarq_count,        None),
        ("ACSE Accepted",       summary.acse_accepted_count,    None),
        ("ACSE Rejected",       summary.acse_rejected_count,    "warn" if summary.acse_rejected_count else None),
        ("ACSE Aborts",         summary.acse_abrt_count,        "error" if summary.acse_abrt_count else None),
        ("MMS Initiate Req",    summary.mms_initiate_req_count, None),
        ("MMS Initiate Rsp",    summary.mms_initiate_rsp_count, None),
        ("MMS Confirmed Req",   summary.mms_confirmed_req_count, None),
        ("MMS Confirmed Rsp",   summary.mms_confirmed_rsp_count, None),
        ("MMS Reject PDUs",     summary.mms_reject_count,       "warn" if summary.mms_reject_count else None),
        ("Warnings",            warn_count,                     "warn" if warn_count else None),
        ("Errors / Critical",   error_count,                    "error" if error_count else None),
    ])

    meta     = _capture_meta(pcap_path, protocol_label, summary.total_packets)
    evt_dist = _distribution_card("Event Type Distribution", summary.event_type_counts)
    svc_dist = _distribution_card("MMS Service Distribution", summary.mms_service_counts)
    pairs    = _top_pairs_card(summary.top_pairs)

    return (
        f'<div class="section-title">Capture Summary</div>'
        f"{meta}"
        f'<div class="grid">{stat_cards}</div>'
        f"{evt_dist}{svc_dist}{pairs}"
    )


# ---------------------------------------------------------------------------
# Shared section builders
# ---------------------------------------------------------------------------


def _evidence_section(evidence: list) -> str:
    """Render collapsible packet evidence cards."""
    title = '<div class="section-title">Packet Evidence</div>'
    if not evidence:
        return title + '<p class="empty">No evidence collected. Use --evidence to enable.</p>'

    cards = []
    for i, ep in enumerate(evidence):
        card_id = f"ev-body-{i}"
        # Header summary line
        ts_short = ep.timestamp[-19:] if len(ep.timestamp) > 19 else ep.timestamp
        header = (
            f'<span>#{ep.frame_number} &nbsp;·&nbsp; {_e(ts_short)}'
            f' &nbsp;·&nbsp; {_e(ep.src)} → {_e(ep.dst)}'
            f' &nbsp;·&nbsp; {_e(ep.info[:60])}</span>'
            f'<span class="ev-toggle">▼ expand</span>'
        )

        # Decoded field rows
        field_rows = "".join(
            f"<dt>{_e(k)}</dt><dd>{_e(v)}</dd>"
            for k, v in ep.key_fields.items()
        )
        fields_html = (
            f'<dl class="ev-fields">'
            f'<dt>Protocol</dt><dd>{_e(ep.protocol)}</dd>'
            f'<dt>Frame len</dt><dd>{ep.frame_len if ep.frame_len is not None else "—"}</dd>'
            + field_rows
            + '</dl>'
        )

        # Raw hex
        if ep.raw_hex_available:
            hex_content = f'<pre class="ev-hex">{_e(ep.hex_dump())}</pre>'
        else:
            hex_content = '<p class="ev-unavail">raw bytes unavailable</p>'

        cards.append(
            f'<div class="ev-card">'
            f'<div class="ev-header" onclick="toggleEvidence(\'{card_id}\')">{header}</div>'
            f'<div class="ev-body" id="{card_id}">'
            f'{fields_html}{hex_content}'
            f'</div>'
            f'</div>'
        )

    return title + '<div class="card">' + "".join(cards) + "</div>"


def _issues_section(issues: list) -> str:
    title = '<div class="section-title">Warnings &amp; Issues</div>'
    if not issues:
        return title + '<p class="empty">No issues found.</p>'

    grouped: dict[str, list] = {"CRITICAL": [], "ERROR": [], "WARNING": [], "INFO": []}
    for issue in issues:
        sev = issue.severity.value if hasattr(issue.severity, "value") else str(issue.severity).upper()
        grouped.setdefault(sev, []).append(issue)

    html_parts = [title]
    for sev in ("CRITICAL", "ERROR", "WARNING", "INFO"):
        bucket = grouped.get(sev, [])
        if not bucket:
            continue
        html_parts.append(f'<div class="card"><h2>{_e(sev)} ({len(bucket)})</h2>')
        for issue in bucket:
            title_text = getattr(issue, "title", None) or issue.message
            det   = f'<div class="det">{_e(issue.detail)}</div>' if issue.detail else ""
            rec   = (f'<div class="rec">{_e(issue.recommendation)}</div>'
                     if getattr(issue, "recommendation", None) else "")

            meta_parts = []
            pkt = getattr(issue, "packet_ref", None)
            if pkt is not None:
                meta_parts.append(f"pkt #{pkt}")
            ts = getattr(issue, "timestamp", None)
            if ts:
                meta_parts.append(_e(ts))
            conv = getattr(issue, "conversation", None)
            if conv:
                meta_parts.append(_e(conv))
            rid = getattr(issue, "rule_id", None)
            if rid:
                meta_parts.append(_e(rid))
            meta_html = (f'<div class="meta">{" &nbsp;·&nbsp; ".join(meta_parts)}</div>'
                         if meta_parts else "")

            html_parts.append(
                f'<div class="issue issue-{_e(sev)}">'
                f'<span class="badge badge-{_e(sev)}">{_e(sev)}</span>'
                f'<div class="msg">{_e(title_text)}</div>'
                + (f'<div class="det">{_e(issue.message)}</div>' if title_text != issue.message else "")
                + f"{det}{rec}{meta_html}"
                f"</div>"
            )
        html_parts.append("</div>")

    return "".join(html_parts)


def _timeline_section(timeline: list) -> str:
    title = '<div class="section-title">Protocol Timeline</div>'
    if not timeline:
        return title + '<p class="empty">No timeline entries.</p>'

    items = []
    for entry in timeline:
        det = f'<span class="tl-det">[{_e(entry.detail)}]</span>' if entry.detail else ""
        items.append(
            f"<li>"
            f'<span class="tl-time">{_e(entry.hms)}</span>'
            f'<span class="tl-flow">{_e(entry.flow)}</span>'
            f'<span class="tl-event">{_e(entry.event_label)}</span>'
            f"{det}"
            f"</li>"
        )

    return title + f'<ul class="timeline">{"".join(items)}</ul>'


# ---------------------------------------------------------------------------
# Reusable widget builders
# ---------------------------------------------------------------------------


def _capture_meta(
    pcap_path: str,
    protocol: str,
    total: int,
    decode_overrides: list[str] | None = None,
    effective_config=None,
) -> str:
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    decode_rows = ""
    for i, d in enumerate(decode_overrides or []):
        label = "Decode overrides" if i == 0 else ""
        decode_rows += f"<dt>{_e(label)}</dt><dd><code>-d {_e(d)}</code></dd>"
    config_rows = ""
    if effective_config:
        src = effective_config.get("source", "")
        if src:
            config_rows += f"<dt>Config file</dt><dd>{_e(src)}</dd>"
        for proto, settings in effective_config.get("protocol_defaults", {}).items():
            for k, v in settings.items():
                config_rows += (
                    f"<dt></dt><dd><code>{_e(proto)}.{_e(k)}: {_e(str(v))}</code></dd>"
                )
        for k, v in effective_config.get("report", {}).items():
            config_rows += f"<dt></dt><dd><code>report.{_e(k)}: {_e(str(v))}</code></dd>"
    return (
        '<div class="card">'
        '<h2>Capture Information</h2>'
        '<dl class="meta-grid">'
        f"<dt>PCAP file</dt><dd>{_e(pcap_path)}</dd>"
        f"<dt>Protocol</dt><dd>{_e(protocol)}</dd>"
        f"<dt>Total packets</dt><dd>{total}</dd>"
        f"<dt>Report generated</dt><dd>{now}</dd>"
        f"{decode_rows}"
        f"{config_rows}"
        "</dl></div>"
    )


def _stat_cards(stats: list[tuple]) -> str:
    color_map = {"warn": "#b45309", "error": "#c0392b"}
    cards = []
    for label, value, color_key in stats:
        color_style = f' style="color:{color_map[color_key]}"' if color_key else ""
        cards.append(
            f'<div class="stat-card">'
            f'<div class="label">{_e(str(label))}</div>'
            f'<div class="value"{color_style}>{_e(str(value))}</div>'
            f"</div>"
        )
    return "".join(cards)


def _distribution_card(title: str, dist: dict) -> str:
    if not dist:
        return ""
    max_val = max(dist.values()) or 1
    rows = []
    for label, count in list(dist.items())[:30]:
        pct = count / max_val * 100
        rows.append(
            f'<div class="dist-row">'
            f'<div class="dist-label" title="{_e(str(label))}">{_e(str(label))}</div>'
            f'<div class="dist-bar-wrap"><div class="dist-bar" style="width:{pct:.1f}%"></div></div>'
            f'<div class="dist-count">{count}</div>'
            f"</div>"
        )
    return (
        f'<div class="card"><h2>{_e(title)}</h2>'
        + "".join(rows)
        + "</div>"
    )


def _top_pairs_card(pairs: list) -> str:
    if not pairs:
        return ""
    rows = []
    for (src, dst), count in pairs:
        rows.append(
            f"<tr>"
            f"<td>{_e(src)}</td>"
            f"<td style='color:var(--muted);text-align:center'>→</td>"
            f"<td>{_e(dst)}</td>"
            f"<td style='text-align:right'>{count}</td>"
            f"</tr>"
        )
    return (
        '<div class="card"><h2>Top Conversations</h2>'
        '<div class="tbl-wrap"><table class="no-mono">'
        "<thead><tr><th>Source</th><th></th><th>Destination</th><th>Packets</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody>"
        "</table></div></div>"
    )
