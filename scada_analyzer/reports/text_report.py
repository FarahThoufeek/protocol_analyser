"""Plain-text report renderer for IEC 104, IEC 101, and DNP3 analysis summaries."""

from __future__ import annotations

from scada_analyzer.rules.iec104_rules import IEC104Summary
from scada_analyzer.rules.dnp3_rules import DNP3Summary

_SEP = "=" * 70
_SUB = "-" * 50


def _decode_block(decode_overrides: list[str] | None) -> list[str]:
    """Return lines for the decode override metadata section, or empty list."""
    if not decode_overrides:
        return []
    lines = ["DECODE OVERRIDES", _SUB]
    for d in decode_overrides:
        lines.append(f"  -d {d}")
    lines.append("")
    return lines


def _config_block(effective_config) -> list[str]:
    """Return lines summarising the effective configuration, or empty list."""
    if not effective_config:
        return []
    lines = ["EFFECTIVE CONFIGURATION", _SUB]
    if "source" in effective_config:
        lines.append(f"  Config file: {effective_config['source']}")
    proto_defs = effective_config.get("protocol_defaults", {})
    for proto, settings in proto_defs.items():
        for k, v in settings.items():
            lines.append(f"  {proto}.{k}: {v}")
    rep = effective_config.get("report", {})
    for k, v in rep.items():
        lines.append(f"  report.{k}: {v}")
    lines.append("")
    return lines


def _evidence_block(evidence, full_hex: bool = False) -> list[str]:
    """Return lines for the packet evidence section, or empty list when None."""
    if not evidence:
        return []
    lines = [f"PACKET EVIDENCE  ({len(evidence)} packets)", _SUB]
    for ep in evidence:
        lines.append(
            f"  #{ep.frame_number:<5}  {ep.timestamp[-19:] if len(ep.timestamp) > 19 else ep.timestamp}"
            f"  {ep.src} → {ep.dst}"
        )
        lines.append(f"         proto={ep.protocol}  info={ep.info}")
        for k, v in ep.key_fields.items():
            lines.append(f"         {k}: {v}")
        if full_hex:
            lines.append(ep.hex_dump())
        else:
            lines.append(f"         hex: {ep.hex_short()}")
            if ep.frame_len is not None:
                lines.append(f"         len: {ep.frame_len} bytes")
        lines.append("")
    return lines


# ---------------------------------------------------------------------------
# IEC 104 — milestone 1 (basic)
# ---------------------------------------------------------------------------


def render_iec104(summary: IEC104Summary, pcap_path: str) -> str:
    lines: list[str] = []
    lines += [
        _SEP,
        "  SCADA PROTOCOL ANALYZER — IEC 60870-5-104 Report",
        _SEP,
        f"  PCAP file : {pcap_path}",
        "",
    ]
    lines += _iec104_stats_block(summary)
    lines += _iec104_type_dist_block(summary)
    lines += _iec104_utype_block(summary)
    lines += _iec104_pairs_block(summary)
    lines += _findings_block(summary.findings)
    lines += ["", _SEP]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# IEC 104 — milestone 2 deep
# ---------------------------------------------------------------------------


def render_iec104_deep(
    summary,          # IEC104DeepSummary — avoid circular import with string hint
    pcap_path: str,
    show_timeline: bool = False,
    show_details: bool = False,
    decode_overrides: list[str] | None = None,
    evidence=None,
    effective_config=None,
) -> str:
    from scada_analyzer.rules.iec104_deep import IEC104DeepSummary  # local import

    lines: list[str] = []
    lines += [
        _SEP,
        "  SCADA PROTOCOL ANALYZER — IEC 60870-5-104 Deep Analysis Report",
        _SEP,
        f"  PCAP file : {pcap_path}",
        "",
    ]
    lines += _decode_block(decode_overrides)
    lines += _config_block(effective_config)

    # Base statistics
    lines += _iec104_stats_block(summary.base)
    lines += _iec104_type_dist_block(summary.base)
    lines += _iec104_utype_block(summary.base)
    lines += _iec104_pairs_block(summary.base)

    # Event counts
    if summary.event_type_counts:
        lines += ["EVENT TYPE DISTRIBUTION", _SUB]
        for label, count in summary.event_type_counts.items():
            lines.append(f"  {label:<35} : {count}")
        lines.append("")

    # Timing analysis
    if summary.timings:
        lines += ["TIMING ANALYSIS", _SUB]
        for rec in summary.timings:
            delay_str = (
                f"{rec.actcon_delay_ms:.1f} ms" if rec.actcon_delay_ms is not None else "—"
            )
            dur_str = (
                f"{rec.actterm_duration_ms:.1f} ms" if rec.actterm_duration_ms is not None else "—"
            )
            con_pkt = f"#{rec.con_packet}" if rec.con_packet else "missing"
            term_pkt = f"#{rec.term_packet}" if rec.term_packet else "—"
            lines.append(
                f"  {rec.command_type:<14}"
                f"  Act=#{rec.act_packet:<6}"
                f"  ActCon={con_pkt:<8}"
                f"  delay={delay_str:<12}"
                f"  ActTerm={term_pkt:<8}"
                f"  dur={dur_str}"
            )
        lines.append("")

    # Timeline
    if show_timeline and summary.timeline:
        lines += ["PROTOCOL TIMELINE", _SUB]
        for entry in summary.timeline:
            row = f"  {entry.hms}  {entry.flow:<45}  {entry.event_label}"
            if entry.detail:
                row += f"  [{entry.detail}]"
            lines.append(row)
        lines.append("")

    # Per-packet details
    if show_details and summary.events:
        lines += ["PACKET DETAILS", _SUB]
        for ev in summary.events:
            parts = [
                f"  #{ev.packet_number:<5}",
                f"{ev.hms}",
                f"{ev.src_ip}:{ev.src_port} → {ev.dst_ip}:{ev.dst_port}",
                f"{ev.event_type.value}",
            ]
            if ev.type_id_label:
                parts.append(f"TypeID={ev.type_id_label}")
            if ev.cot_label:
                parts.append(f"COT={ev.cot_label}")
            if ev.common_addr:
                parts.append(f"CA={ev.common_addr}")
            if ev.ioa:
                parts.append(f"IOA={ev.ioa}")
            lines.append("  ".join(parts))
        lines.append("")

    # Findings — merge base + deep warnings
    all_findings = list(summary.base.findings) + list(summary.warnings)
    lines += _evidence_block(evidence, full_hex=False)
    lines += _findings_block(all_findings, header="ISSUES BY SEVERITY")
    lines += ["", _SEP]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# DNP3 — milestone 2 deep
# ---------------------------------------------------------------------------


def render_dnp3_deep(
    summary,
    pcap_path: str,
    show_timeline: bool = False,
    show_details: bool = False,
    decode_overrides: list[str] | None = None,
    evidence=None,
    effective_config=None,
) -> str:
    lines: list[str] = []
    lines += [
        _SEP,
        "  SCADA PROTOCOL ANALYZER — DNP3 Deep Analysis Report",
        _SEP,
        f"  PCAP file : {pcap_path}",
        "",
    ]
    lines += _decode_block(decode_overrides)
    lines += _config_block(effective_config)

    # Base statistics
    base = summary.base
    lines += [
        "PACKET STATISTICS", _SUB,
        f"  Total DNP3 packets       : {base.total_packets}",
        f"  Master → Outstation      : {base.master_to_outstation}",
        f"  Outstation → Master      : {base.outstation_to_master}",
        f"  Unsolicited responses    : {base.unsolicited_count}",
        f"  Control/command packets  : {base.control_count}",
        "",
    ]

    # Function code summary
    if summary.function_summary:
        lines += ["FUNCTION CODE SUMMARY", _SUB]
        for label, count in summary.function_summary.items():
            lines.append(f"  {label:<35} : {count}")
        lines.append("")

    # Object group/variation summary
    if summary.object_summary:
        lines += ["OBJECT GROUP/VARIATION SUMMARY", _SUB]
        for blk, count in list(summary.object_summary.items())[:20]:  # cap at 20
            lines.append(f"  {blk:<40} : {count}")
        lines.append("")

    # Event type counts
    if summary.event_type_counts:
        lines += ["EVENT TYPE DISTRIBUTION", _SUB]
        for label, count in summary.event_type_counts.items():
            lines.append(f"  {label:<35} : {count}")
        lines.append("")

    # IIN flag counts
    if summary.iin_flag_counts:
        lines += ["IIN FLAG OCCURRENCES", _SUB]
        for flag, count in summary.iin_flag_counts.items():
            lines.append(f"  {flag:<30} : {count}")
        lines.append("")

    # Top pairs (from base)
    if base.top_pairs:
        lines += ["TOP SOURCE → DESTINATION PAIRS", _SUB]
        for (src, dst), count in base.top_pairs:
            lines.append(f"  {src:<20} → {dst:<20}  ({count} packets)")
        lines.append("")

    # Timing analysis
    if summary.timings:
        lines += ["TIMING ANALYSIS", _SUB]
        for rec in summary.timings:
            delay_str = f"{rec.delay_ms:.1f} ms" if rec.delay_ms is not None else "—"
            resp_pkt = f"#{rec.response_packet}" if rec.response_packet else "missing"
            lines.append(
                f"  {rec.exchange_type:<22}"
                f"  Req=#{rec.request_packet:<6}"
                f"  Resp={resp_pkt:<8}"
                f"  delay={delay_str}"
            )
        lines.append("")

    # Timeline
    if show_timeline and summary.timeline:
        lines += ["PROTOCOL TIMELINE", _SUB]
        for entry in summary.timeline:
            row = f"  {entry.hms}  {entry.flow:<45}  {entry.event_label}"
            if entry.detail:
                row += f"  [{entry.detail}]"
            lines.append(row)
        lines.append("")

    # Per-packet details
    if show_details and summary.events:
        lines += ["PACKET DETAILS", _SUB]
        for ev in summary.events:
            parts = [
                f"  #{ev.packet_number:<5}",
                f"{ev.hms}",
                f"{ev.src_ip}:{ev.src_port} → {ev.dst_ip}:{ev.dst_port}",
                f"{ev.event_type.value}",
            ]
            if ev.al_func_label:
                parts.append(f"fc={ev.al_func_label}")
            if ev.obj_blocks:
                parts.append(f"obj={','.join(ev.obj_blocks)}")
            indices = ev.obj_indices or ([ev.obj_index] if ev.obj_index is not None else [])
            values = ev.obj_values or ([ev.obj_value] if ev.obj_value is not None else [])
            if indices:
                parts.append(f"idx={','.join(indices[:5])}")
            if values:
                parts.append(f"val={','.join(values[:5])}")
            if ev.iin_set_flags:
                parts.append(f"IIN=[{','.join(ev.iin_set_flags)}]")
            lines.append("  ".join(parts))
        lines.append("")

    # Findings — merge base + deep warnings
    all_findings = list(base.findings) + list(summary.warnings)
    lines += _evidence_block(evidence, full_hex=False)
    lines += _findings_block(all_findings, header="ISSUES BY SEVERITY")
    lines += ["", _SEP]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# DNP3 — milestone 1 (basic)
# ---------------------------------------------------------------------------


def render_dnp3(summary: DNP3Summary, pcap_path: str) -> str:
    lines: list[str] = []
    lines += [
        _SEP,
        "  SCADA PROTOCOL ANALYZER — DNP3 Report",
        _SEP,
        f"  PCAP file : {pcap_path}",
        "",
    ]
    lines += [
        "PACKET STATISTICS", _SUB,
        f"  Total DNP3 packets       : {summary.total_packets}",
        f"  Master → Outstation      : {summary.master_to_outstation}",
        f"  Outstation → Master      : {summary.outstation_to_master}",
        f"  Unsolicited responses    : {summary.unsolicited_count}",
        f"  Control/command packets  : {summary.control_count}",
        "",
    ]

    if summary.func_distribution:
        lines += ["APPLICATION LAYER FUNCTION DISTRIBUTION", _SUB]
        for func, count in summary.func_distribution.items():
            lines.append(f"  {func:<30}: {count}")
        lines.append("")

    if summary.top_pairs:
        lines += ["TOP SOURCE → DESTINATION PAIRS", _SUB]
        for (src, dst), count in summary.top_pairs:
            lines.append(f"  {src:<20} → {dst:<20}  ({count} packets)")
        lines.append("")

    lines += _findings_block(summary.findings)
    lines += ["", _SEP]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


def _iec104_stats_block(summary: IEC104Summary) -> list[str]:
    return [
        "PACKET STATISTICS", _SUB,
        f"  Total IEC 104 packets : {summary.total_packets}",
        f"  I-frames (ASDU data)  : {summary.i_frames}",
        f"  S-frames (supervisory): {summary.s_frames}",
        f"  U-frames (session ctl): {summary.u_frames}",
        f"  Interrogation commands: {summary.interrogation_count}",
        f"  Control/command pkts  : {summary.control_count}",
        "",
    ]


def _iec104_type_dist_block(summary: IEC104Summary) -> list[str]:
    if not summary.type_id_distribution:
        return []
    lines = ["ASDU TYPE ID DISTRIBUTION", _SUB]
    for tid, count in summary.type_id_distribution.items():
        lines.append(f"  TypeID {tid:>5} : {count}")
    lines.append("")
    return lines


def _iec104_utype_block(summary: IEC104Summary) -> list[str]:
    if not summary.u_type_distribution:
        return []
    lines = ["U-FRAME SUBTYPE DISTRIBUTION", _SUB]
    for utype, count in summary.u_type_distribution.items():
        lines.append(f"  {utype:<20}: {count}")
    lines.append("")
    return lines


def _iec104_pairs_block(summary: IEC104Summary) -> list[str]:
    if not summary.top_pairs:
        return []
    lines = ["TOP SOURCE → DESTINATION PAIRS", _SUB]
    for (src, dst), count in summary.top_pairs:
        lines.append(f"  {src:<20} → {dst:<20}  ({count} packets)")
    lines.append("")
    return lines


def render_iec101(summary, pcap_path: str) -> str:
    """Render a plain-text IEC 101 base report (backward compat — stats only)."""
    lines: list[str] = []
    lines += [
        _SEP,
        "  SCADA PROTOCOL ANALYZER — IEC 60870-5-101 Report",
        _SEP,
        f"  PCAP file : {pcap_path}",
        "",
    ]
    lines += _iec101_stats_block(summary)
    lines += _iec101_dist_blocks(summary)
    lines += _findings_block(summary.findings)
    lines += ["", _SEP]
    return "\n".join(lines)


def render_iec101_deep(
    summary,          # IEC101DeepSummary
    pcap_path: str,
    show_timeline: bool = False,
    show_details: bool = False,
    decode_overrides: list[str] | None = None,
    evidence=None,
    effective_config=None,
) -> str:
    """Render a plain-text IEC 101 deep analysis report."""
    base = summary.base
    lines: list[str] = []
    lines += [
        _SEP,
        "  SCADA PROTOCOL ANALYZER — IEC 60870-5-101 Deep Analysis Report",
        _SEP,
        f"  PCAP file : {pcap_path}",
        "",
    ]
    lines += _decode_block(decode_overrides)
    lines += _config_block(effective_config)
    lines += _iec101_stats_block(base)
    lines += _iec101_dist_blocks(base)

    if summary.event_type_counts:
        lines += ["EVENT TYPE DISTRIBUTION", _SUB]
        for label, count in summary.event_type_counts.items():
            lines.append(f"  {label:<35} : {count}")
        lines.append("")

    if summary.timings:
        lines += ["TIMING ANALYSIS", _SUB]
        for rec in summary.timings:
            delay_str = (f"{rec.actcon_delay_ms:.1f} ms"
                         if rec.actcon_delay_ms is not None else "—")
            dur_str = (f"{rec.actterm_duration_ms:.1f} ms"
                       if rec.actterm_duration_ms is not None else "—")
            con_pkt  = f"#{rec.con_packet}"  if rec.con_packet  else "missing"
            term_pkt = f"#{rec.term_packet}" if rec.term_packet else "—"
            lines.append(
                f"  {rec.command_type:<14}"
                f"  Act=#{rec.act_packet:<6}"
                f"  ActCon={con_pkt:<8}"
                f"  delay={delay_str:<12}"
                f"  ActTerm={term_pkt:<8}"
                f"  dur={dur_str}"
            )
        lines.append("")

    if show_timeline and summary.timeline:
        lines += ["PROTOCOL TIMELINE", _SUB]
        for entry in summary.timeline:
            row = f"  {entry.hms}  {entry.flow:<45}  {entry.event_label}"
            if entry.detail:
                row += f"  [{entry.detail}]"
            lines.append(row)
        lines.append("")

    if show_details and summary.events:
        lines += ["PACKET DETAILS", _SUB]
        for ev in summary.events:
            parts = [
                f"  #{ev.packet_number:<5}",
                ev.hms,
            ]
            if ev.src_ip:
                parts.append(f"{ev.src_ip}:{ev.src_port} → {ev.dst_ip}:{ev.dst_port}")
            elif ev.direction:
                parts.append(ev.direction)
            parts.append(ev.event_type.value)
            if ev.type_id_label:
                parts.append(f"TypeID={ev.type_id_label}")
            if ev.cot_label:
                parts.append(f"COT={ev.cot_label}")
            if ev.common_addr:
                parts.append(f"CA={ev.common_addr}")
            if ev.link_addr:
                parts.append(f"LA={ev.link_addr}")
            if ev.ioa:
                parts.append(f"IOA={ev.ioa}")
            lines.append("  ".join(parts))
        lines.append("")

    all_findings = list(base.findings) + list(summary.warnings)
    lines += _evidence_block(evidence, full_hex=False)
    lines += _findings_block(all_findings, header="ISSUES BY SEVERITY")
    lines += ["", _SEP]
    return "\n".join(lines)


def _iec101_stats_block(summary) -> list[str]:
    return [
        "PACKET STATISTICS", _SUB,
        f"  Total IEC 101 packets    : {summary.total_packets}",
        f"  Master → Slave           : {summary.master_to_slave}",
        f"  Slave → Master           : {summary.slave_to_master}",
        f"  Interrogation commands   : {summary.interrogation_count}",
        f"  Counter interrogations   : {summary.counter_interrogation_count}",
        f"  Control/command packets  : {summary.control_count}",
        f"  Negative ACKs (COT 44-47): {summary.negative_ack_count}",
        f"  Link-state messages      : {summary.link_state_count}",
        "",
    ]


def _iec101_dist_blocks(summary) -> list[str]:
    lines: list[str] = []
    if summary.type_id_distribution:
        lines += ["ASDU TYPE ID DISTRIBUTION", _SUB]
        for tid, count in summary.type_id_distribution.items():
            lines.append(f"  TypeID {tid:>5} : {count}")
        lines.append("")
    if summary.cot_distribution:
        lines += ["COT DISTRIBUTION", _SUB]
        for cot, count in summary.cot_distribution.items():
            lines.append(f"  COT {cot:>5} : {count}")
        lines.append("")
    if summary.link_addr_set:
        lines += ["LINK ADDRESSES SEEN", _SUB]
        lines.append("  " + ", ".join(summary.link_addr_set))
        lines.append("")
    if summary.top_pairs:
        lines += ["TOP SOURCE → DESTINATION PAIRS", _SUB]
        for (src, dst), count in summary.top_pairs:
            lines.append(f"  {src:<20} → {dst:<20}  ({count} packets)")
        lines.append("")
    return lines


def render_iccp_deep(
    summary,          # ICCPDeepSummary
    pcap_path: str,
    show_timeline: bool = False,
    show_details: bool = False,
    decode_overrides: list[str] | None = None,
    evidence=None,
    effective_config=None,
) -> str:
    """Render a plain-text ICCP/TASE.2 deep analysis report."""
    base = summary.base
    lines: list[str] = [
        _SEP,
        "  SCADA PROTOCOL ANALYZER — ICCP/TASE.2 Deep Analysis Report",
        _SEP,
        f"  PCAP file : {pcap_path}",
        "",
    ]
    lines += _decode_block(decode_overrides)
    lines += _config_block(effective_config)
    lines += _iccp_stats_block(base)

    if summary.event_type_counts:
        lines += ["EVENT TYPE DISTRIBUTION", _SUB]
        for label, count in summary.event_type_counts.items():
            lines.append(f"  {label:<35} : {count}")
        lines.append("")

    if summary.associations:
        lines += ["ASSOCIATION TIMING", _SUB]
        for rec in summary.associations:
            delay_str = (f"{rec.response_delay_ms:.1f} ms"
                         if rec.response_delay_ms is not None else "—")
            aare_pkt = f"#{rec.aare_packet}" if rec.aare_packet else "missing"
            accepted = ""
            if rec.accepted is True:
                accepted = "  accepted"
            elif rec.accepted is False:
                accepted = "  REJECTED"
            lines.append(
                f"  {rec.src_ip} → {rec.dst_ip}"
                f"  AARQ=#{rec.aarq_packet}"
                f"  AARE={aare_pkt}"
                f"  delay={delay_str}"
                f"{accepted}"
            )
        lines.append("")

    if show_timeline and summary.timeline:
        lines += ["PROTOCOL TIMELINE", _SUB]
        for entry in summary.timeline:
            row = f"  {entry.hms}  {entry.flow:<50}  {entry.event_label}"
            if entry.detail:
                row += f"  [{entry.detail}]"
            lines.append(row)
        lines.append("")

    if show_details and summary.events:
        lines += ["PACKET DETAILS", _SUB]
        for ev in summary.events:
            parts = [f"  #{ev.packet_number:<5}", ev.hms]
            if ev.src_ip:
                parts.append(f"{ev.src_ip}:{ev.src_port} → {ev.dst_ip}:{ev.dst_port}")
            parts.append(ev.event_type.value)
            if ev.acse_result_label:
                parts.append(f"result={ev.acse_result_label}")
            if ev.mms_service_label:
                parts.append(f"svc={ev.mms_service_label}")
            if ev.mms_invoke_id:
                parts.append(f"invoke={ev.mms_invoke_id}")
            lines.append("  ".join(parts))
        lines.append("")

    all_findings = list(base.findings) + list(summary.warnings)
    lines += _evidence_block(evidence, full_hex=False)
    lines += _findings_block(all_findings, header="ISSUES BY SEVERITY")
    lines += ["", _SEP]
    return "\n".join(lines)


def _iccp_stats_block(summary) -> list[str]:
    return [
        "PACKET STATISTICS", _SUB,
        f"  Total ICCP packets         : {summary.total_packets}",
        "",
        "TCP SESSION",
        f"  SYN (connection attempts)  : {summary.tcp_syn_count}",
        f"  FIN (graceful close)       : {summary.tcp_fin_count}",
        f"  RST (ungraceful reset)     : {summary.tcp_rst_count}",
        "",
        "COTP",
        f"  Connection Requests (CR)   : {summary.cotp_cr_count}",
        f"  Connection Confirms (CC)   : {summary.cotp_cc_count}",
        f"  Disconnect Requests (DR)   : {summary.cotp_dr_count}",
        "",
        "ACSE ASSOCIATION",
        f"  Associate Requests (AARQ)  : {summary.acse_aarq_count}",
        f"  Associate Responses (AARE) : {summary.acse_aare_count}",
        f"  Accepted                   : {summary.acse_accepted_count}",
        f"  Rejected                   : {summary.acse_rejected_count}",
        f"  Release Requests (RLRQ)    : {summary.acse_rlrq_count}",
        f"  Release Responses (RLRE)   : {summary.acse_rlre_count}",
        f"  Aborts (ABRT)              : {summary.acse_abrt_count}",
        "",
        "MMS",
        f"  Initiate Requests          : {summary.mms_initiate_req_count}",
        f"  Initiate Responses         : {summary.mms_initiate_rsp_count}",
        f"  Confirmed Requests         : {summary.mms_confirmed_req_count}",
        f"  Confirmed Responses        : {summary.mms_confirmed_rsp_count}",
        f"  Confirmed Errors           : {summary.mms_confirmed_err_count}",
        f"  Reject PDUs                : {summary.mms_reject_count}",
        f"  Conclude PDUs              : {summary.mms_conclude_count}",
        "",
    ]


def render_iccp(summary, pcap_path: str) -> str:
    """Render a plain-text ICCP/TASE.2 report."""
    lines: list[str] = [
        _SEP,
        "  SCADA PROTOCOL ANALYZER — ICCP/TASE.2 Report",
        _SEP,
        f"  PCAP file : {pcap_path}",
        "",
    ]

    lines += [
        "PACKET STATISTICS", _SUB,
        f"  Total ICCP packets         : {summary.total_packets}",
        "",
        "TCP SESSION",
        f"  SYN (connection attempts)  : {summary.tcp_syn_count}",
        f"  FIN (graceful close)       : {summary.tcp_fin_count}",
        f"  RST (ungraceful reset)     : {summary.tcp_rst_count}",
        "",
        "COTP",
        f"  Connection Requests (CR)   : {summary.cotp_cr_count}",
        f"  Connection Confirms (CC)   : {summary.cotp_cc_count}",
        f"  Disconnect Requests (DR)   : {summary.cotp_dr_count}",
        "",
        "ACSE ASSOCIATION",
        f"  Associate Requests (AARQ)  : {summary.acse_aarq_count}",
        f"  Associate Responses (AARE) : {summary.acse_aare_count}",
        f"  Accepted                   : {summary.acse_accepted_count}",
        f"  Rejected                   : {summary.acse_rejected_count}",
        f"  Release Requests (RLRQ)    : {summary.acse_rlrq_count}",
        f"  Release Responses (RLRE)   : {summary.acse_rlre_count}",
        f"  Aborts (ABRT)              : {summary.acse_abrt_count}",
        "",
        "MMS",
        f"  Initiate Requests          : {summary.mms_initiate_req_count}",
        f"  Initiate Responses         : {summary.mms_initiate_rsp_count}",
        f"  Confirmed Requests         : {summary.mms_confirmed_req_count}",
        f"  Confirmed Responses        : {summary.mms_confirmed_rsp_count}",
        f"  Confirmed Errors           : {summary.mms_confirmed_err_count}",
        f"  Reject PDUs                : {summary.mms_reject_count}",
        f"  Conclude PDUs              : {summary.mms_conclude_count}",
        "",
    ]

    if summary.event_type_counts:
        lines += ["EVENT TYPE DISTRIBUTION", _SUB]
        for label, count in summary.event_type_counts.items():
            lines.append(f"  {label:<30} : {count}")
        lines.append("")

    if summary.mms_service_counts:
        lines += ["MMS SERVICE DISTRIBUTION", _SUB]
        for svc, count in summary.mms_service_counts.items():
            lines.append(f"  {svc:<30} : {count}")
        lines.append("")

    if summary.top_pairs:
        lines += ["TOP SOURCE → DESTINATION PAIRS", _SUB]
        for (src, dst), count in summary.top_pairs:
            lines.append(f"  {src:<20} → {dst:<20}  ({count} packets)")
        lines.append("")

    lines += _findings_block(summary.findings)
    lines += ["", _SEP]
    return "\n".join(lines)


def _findings_block(findings: list, header: str = "ISSUES BY SEVERITY") -> list[str]:
    lines = [header, _SUB]
    if not findings:
        lines.append("  No issues found.")
        return lines

    _SEV_ORDER = ("CRITICAL", "ERROR", "WARNING", "INFO")
    buckets: dict[str, list] = {s: [] for s in _SEV_ORDER}
    for f in findings:
        sev = f.severity.value if hasattr(f.severity, "value") else str(f.severity).upper()
        buckets.setdefault(sev, []).append(f)

    for sev in _SEV_ORDER:
        group = buckets.get(sev, [])
        if not group:
            continue
        lines.append(f"  {sev}")
        for f in group:
            title = getattr(f, "title", None) or f.message
            lines.append(f"    [{sev}] {title}")
            lines.append(f"           {f.message}")
            if f.detail:
                lines.append(f"           {f.detail}")
            if getattr(f, "recommendation", None):
                lines.append(f"           → {f.recommendation}")
            pkt = getattr(f, "packet_ref", None)
            ts = getattr(f, "timestamp", None)
            conv = getattr(f, "conversation", None)
            meta = []
            if pkt is not None:
                meta.append(f"pkt #{pkt}")
            if ts:
                meta.append(ts)
            if conv:
                meta.append(conv)
            if meta:
                lines.append(f"           ({', '.join(meta)})")
        lines.append("")
    return lines
