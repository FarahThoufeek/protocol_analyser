"""JSON report renderer — serializes analysis summaries to structured JSON strings."""

from __future__ import annotations

import json
from typing import Any

from scada_analyzer.rules.iec104_rules import IEC104Summary
from scada_analyzer.rules.dnp3_rules import DNP3Summary


# ---------------------------------------------------------------------------
# IEC 101
# ---------------------------------------------------------------------------


def render_iec101(summary, pcap_path: str) -> str:
    """Render a JSON IEC 101 base report (backward compat)."""
    data: dict[str, Any] = {
        "protocol": "IEC 60870-5-101",
        "pcap_file": pcap_path,
        "statistics": _iec101_stats_dict(summary),
        "type_id_distribution": summary.type_id_distribution,
        "cot_distribution": summary.cot_distribution,
        "link_addresses": summary.link_addr_set,
        "top_pairs": _pairs_list(summary.top_pairs),
        "findings": _findings_list(summary.findings),
        "issues": _findings_list(summary.findings),
    }
    return json.dumps(data, indent=2)


def render_iec101_deep(
    summary, pcap_path: str,
    decode_overrides: list[str] | None = None,
    evidence=None,
    effective_config=None,
) -> str:
    """Render a JSON IEC 101 deep analysis report."""
    base = summary.base
    all_findings = list(base.findings) + list(summary.warnings)
    data: dict[str, Any] = {
        "protocol": "IEC 60870-5-101",
        "pcap_file": pcap_path,
        "decode_overrides": list(decode_overrides or []),
        "config": effective_config,
        "statistics": _iec101_stats_dict(base),
        "type_id_distribution": base.type_id_distribution,
        "cot_distribution": base.cot_distribution,
        "link_addresses": base.link_addr_set,
        "top_pairs": _pairs_list(base.top_pairs),
        "event_type_counts": summary.event_type_counts,
        "events": [_iec101_event_dict(ev) for ev in summary.events],
        "timeline": [_iec101_timeline_dict(te) for te in summary.timeline],
        "timings": [_iec101_timing_dict(rec) for rec in summary.timings],
        "evidence": _evidence_list(evidence),
        "findings": _findings_list(all_findings),
        "issues": _findings_list(all_findings),
    }
    return json.dumps(data, indent=2)


# ---------------------------------------------------------------------------
# IEC 104 — milestone 1 (basic)
# ---------------------------------------------------------------------------


def render_iec104(summary: IEC104Summary, pcap_path: str) -> str:
    data: dict[str, Any] = {
        "protocol": "IEC 60870-5-104",
        "pcap_file": pcap_path,
        "statistics": _iec104_stats_dict(summary),
        "type_id_distribution": summary.type_id_distribution,
        "u_type_distribution": summary.u_type_distribution,
        "top_pairs": _pairs_list(summary.top_pairs),
        "findings": _findings_list(summary.findings),
        "issues": _findings_list(summary.findings),
    }
    return json.dumps(data, indent=2)


# ---------------------------------------------------------------------------
# IEC 104 — milestone 2 deep
# ---------------------------------------------------------------------------


def render_iec104_deep(
    summary, pcap_path: str,
    decode_overrides: list[str] | None = None,
    evidence=None,
    effective_config=None,
) -> str:  # summary: IEC104DeepSummary
    all_findings = list(summary.base.findings) + list(summary.warnings)
    data: dict[str, Any] = {
        "protocol": "IEC 60870-5-104",
        "pcap_file": pcap_path,
        "decode_overrides": list(decode_overrides or []),
        "config": effective_config,
        "statistics": _iec104_stats_dict(summary.base),
        "type_id_distribution": summary.base.type_id_distribution,
        "u_type_distribution": summary.base.u_type_distribution,
        "top_pairs": _pairs_list(summary.base.top_pairs),
        "event_type_counts": summary.event_type_counts,
        "events": [_event_dict(ev) for ev in summary.events],
        "timeline": [_timeline_dict(te) for te in summary.timeline],
        "timings": [_timing_dict(rec) for rec in summary.timings],
        "evidence": _evidence_list(evidence),
        "findings": _findings_list(all_findings),
        "issues": _findings_list(all_findings),
    }
    return json.dumps(data, indent=2)


# ---------------------------------------------------------------------------
# DNP3 — milestone 2 deep
# ---------------------------------------------------------------------------


def render_dnp3_deep(
    summary, pcap_path: str,
    decode_overrides: list[str] | None = None,
    evidence=None,
    effective_config=None,
) -> str:
    base = summary.base
    data: dict[str, Any] = {
        "protocol": "DNP3",
        "pcap_file": pcap_path,
        "decode_overrides": list(decode_overrides or []),
        "config": effective_config,
        "statistics": {
            "total_packets": base.total_packets,
            "master_to_outstation": base.master_to_outstation,
            "outstation_to_master": base.outstation_to_master,
            "unsolicited_count": base.unsolicited_count,
            "control_count": base.control_count,
        },
        "event_type_counts": summary.event_type_counts,
        "function_summary": summary.function_summary,
        "object_summary": summary.object_summary,
        "iin_flag_counts": summary.iin_flag_counts,
        "top_pairs": _pairs_list(base.top_pairs),
        "events": [_dnp3_event_dict(ev) for ev in summary.events],
        "timeline": [_dnp3_timeline_dict(te) for te in summary.timeline],
        "timings": [_dnp3_timing_dict(rec) for rec in summary.timings],
        "evidence": _evidence_list(evidence),
        "findings": _findings_list(list(base.findings) + list(summary.warnings)),
        "issues": _findings_list(list(base.findings) + list(summary.warnings)),
    }
    return json.dumps(data, indent=2)


# ---------------------------------------------------------------------------
# DNP3 — milestone 1 (basic)
# ---------------------------------------------------------------------------


def render_dnp3(summary: DNP3Summary, pcap_path: str) -> str:
    data: dict[str, Any] = {
        "protocol": "DNP3",
        "pcap_file": pcap_path,
        "statistics": {
            "total_packets": summary.total_packets,
            "master_to_outstation": summary.master_to_outstation,
            "outstation_to_master": summary.outstation_to_master,
            "unsolicited_count": summary.unsolicited_count,
            "control_count": summary.control_count,
        },
        "func_distribution": summary.func_distribution,
        "top_pairs": _pairs_list(summary.top_pairs),
        "findings": _findings_list(summary.findings),
        "issues": _findings_list(summary.findings),
    }
    return json.dumps(data, indent=2)


# ---------------------------------------------------------------------------
# Shared serialisation helpers
# ---------------------------------------------------------------------------


def _iec101_stats_dict(summary) -> dict[str, Any]:
    return {
        "total_packets": summary.total_packets,
        "master_to_slave": summary.master_to_slave,
        "slave_to_master": summary.slave_to_master,
        "interrogation_count": summary.interrogation_count,
        "counter_interrogation_count": summary.counter_interrogation_count,
        "control_count": summary.control_count,
        "negative_ack_count": summary.negative_ack_count,
        "link_state_count": summary.link_state_count,
    }


def _iec101_event_dict(ev) -> dict[str, Any]:
    return {
        "packet": ev.packet_number,
        "timestamp": ev.hms,
        "src": f"{ev.src_ip}:{ev.src_port}" if ev.src_port else ev.src_ip or "",
        "dst": f"{ev.dst_ip}:{ev.dst_port}" if ev.dst_port else ev.dst_ip or "",
        "event": ev.event_type.value,
        "type_id": ev.type_id,
        "type_id_label": ev.type_id_label,
        "cot": ev.cot,
        "cot_label": ev.cot_label,
        "common_addr": ev.common_addr,
        "link_addr": ev.link_addr,
        "ioa": ev.ioa,
        "direction": ev.direction,
        "info": ev.info,
    }


def _iec101_timeline_dict(te) -> dict[str, Any]:
    return {
        "time": te.hms,
        "flow": te.flow,
        "event": te.event_label,
        "detail": te.detail,
    }


def _iec101_timing_dict(rec) -> dict[str, Any]:
    return {
        "command_type": rec.command_type,
        "act_packet": rec.act_packet,
        "con_packet": rec.con_packet,
        "term_packet": rec.term_packet,
        "actcon_delay_ms": round(rec.actcon_delay_ms, 3) if rec.actcon_delay_ms is not None else None,
        "actterm_duration_ms": round(rec.actterm_duration_ms, 3) if rec.actterm_duration_ms is not None else None,
    }


def _iec104_stats_dict(summary: IEC104Summary) -> dict[str, Any]:
    return {
        "total_packets": summary.total_packets,
        "i_frames": summary.i_frames,
        "s_frames": summary.s_frames,
        "u_frames": summary.u_frames,
        "interrogation_count": summary.interrogation_count,
        "control_count": summary.control_count,
    }


def _evidence_list(evidence) -> list[dict]:
    """Serialize a list of EvidencePacket objects to JSON-safe dicts."""
    if not evidence:
        return []
    result = []
    for ep in evidence:
        entry: dict[str, Any] = {
            "frame_number": ep.frame_number,
            "timestamp": ep.timestamp,
            "src": ep.src,
            "dst": ep.dst,
            "protocol": ep.protocol,
            "info": ep.info,
            "key_fields": ep.key_fields,
            "frame_len": ep.frame_len,
            "raw_hex": ep.raw_hex,
            "raw_hex_available": ep.raw_hex_available,
        }
        result.append(entry)
    return result


def _pairs_list(pairs: list) -> list[dict]:
    return [{"src": src, "dst": dst, "count": count} for (src, dst), count in pairs]


def _findings_list(findings: list) -> list[dict]:
    result = []
    for f in findings:
        sev = f.severity.value if hasattr(f.severity, "value") else str(f.severity)
        entry: dict[str, Any] = {"severity": sev, "message": f.message}
        if f.detail:
            entry["detail"] = f.detail
        if getattr(f, "rule_id", None):
            entry["rule_id"] = f.rule_id
        if getattr(f, "protocol", None):
            entry["protocol"] = f.protocol
        if getattr(f, "title", None):
            entry["title"] = f.title
        if getattr(f, "packet_ref", None) is not None:
            entry["frame_number"] = f.packet_ref
        if getattr(f, "timestamp", None):
            entry["timestamp"] = f.timestamp
        if getattr(f, "conversation", None):
            entry["conversation"] = f.conversation
        if getattr(f, "recommendation", None):
            entry["recommendation"] = f.recommendation
        result.append(entry)
    return result


def _event_dict(ev) -> dict[str, Any]:
    return {
        "packet": ev.packet_number,
        "timestamp": ev.hms,
        "src": f"{ev.src_ip}:{ev.src_port}" if ev.src_port else ev.src_ip,
        "dst": f"{ev.dst_ip}:{ev.dst_port}" if ev.dst_port else ev.dst_ip,
        "event": ev.event_type.value,
        "type_id": ev.type_id,
        "type_id_label": ev.type_id_label,
        "cot": ev.cot,
        "cot_label": ev.cot_label,
        "common_addr": ev.common_addr,
        "ioa": ev.ioa,
        "info": ev.info,
    }


def _timeline_dict(te) -> dict[str, Any]:
    return {
        "time": te.hms,
        "flow": te.flow,
        "event": te.event_label,
        "detail": te.detail,
    }


def _timing_dict(rec) -> dict[str, Any]:
    return {
        "command_type": rec.command_type,
        "act_packet": rec.act_packet,
        "con_packet": rec.con_packet,
        "term_packet": rec.term_packet,
        "actcon_delay_ms": round(rec.actcon_delay_ms, 3) if rec.actcon_delay_ms is not None else None,
        "actterm_duration_ms": round(rec.actterm_duration_ms, 3) if rec.actterm_duration_ms is not None else None,
    }


def _dnp3_event_dict(ev) -> dict[str, Any]:
    return {
        "packet": ev.packet_number,
        "timestamp": ev.hms,
        "src": f"{ev.src_ip}:{ev.src_port}" if ev.src_port else ev.src_ip,
        "dst": f"{ev.dst_ip}:{ev.dst_port}" if ev.dst_port else ev.dst_ip,
        "dnp3_src": ev.dnp3_src,
        "dnp3_dst": ev.dnp3_dst,
        "event": ev.event_type.value,
        "func": ev.al_func,
        "func_label": ev.al_func_label,
        "obj_group": ev.obj_group,
        "obj_variation": ev.obj_variation,
        "obj_blocks": ev.obj_blocks,
        "obj_groups": ev.obj_groups,
        "obj_variations": ev.obj_variations,
        "obj_index": ev.obj_index,
        "obj_value": ev.obj_value,
        "obj_indices": ev.obj_indices,
        "obj_values": ev.obj_values,
        "iin_flags": ev.iin_set_flags,
        "iin_abnormal": ev.iin_abnormal,
        "direction": ev.direction,
        "info": ev.info,
    }


def _dnp3_timeline_dict(te) -> dict[str, Any]:
    return {
        "time": te.hms,
        "flow": te.flow,
        "event": te.event_label,
        "detail": te.detail,
    }


def render_iccp_deep(
    summary, pcap_path: str,
    decode_overrides: list[str] | None = None,
    evidence=None,
    effective_config=None,
) -> str:
    """Render a JSON ICCP/TASE.2 deep analysis report."""
    base = summary.base
    all_findings = list(base.findings) + list(summary.warnings)
    data: dict[str, Any] = {
        "protocol": "ICCP/TASE.2",
        "pcap_file": pcap_path,
        "decode_overrides": list(decode_overrides or []),
        "config": effective_config,
        "statistics": _iccp_stats_dict(base),
        "event_type_counts": summary.event_type_counts,
        "mms_service_counts": base.mms_service_counts,
        "top_pairs": _pairs_list(base.top_pairs),
        "events": [_iccp_event_dict(ev) for ev in summary.events],
        "associations": [_iccp_association_dict(rec) for rec in summary.associations],
        "timeline": [_iccp_timeline_dict(te) for te in summary.timeline],
        "evidence": _evidence_list(evidence),
        "findings": _findings_list(all_findings),
        "issues": _findings_list(all_findings),
    }
    return json.dumps(data, indent=2)


def render_iccp(summary, pcap_path: str) -> str:
    """Render an ICCP/TASE.2 analysis summary as JSON."""
    data: dict[str, Any] = {
        "protocol": "ICCP/TASE.2",
        "pcap_file": pcap_path,
        "statistics": {
            "total_packets":          summary.total_packets,
            "tcp_syn_count":          summary.tcp_syn_count,
            "tcp_fin_count":          summary.tcp_fin_count,
            "tcp_rst_count":          summary.tcp_rst_count,
            "cotp_cr_count":          summary.cotp_cr_count,
            "cotp_cc_count":          summary.cotp_cc_count,
            "cotp_dr_count":          summary.cotp_dr_count,
            "acse_aarq_count":        summary.acse_aarq_count,
            "acse_aare_count":        summary.acse_aare_count,
            "acse_accepted_count":    summary.acse_accepted_count,
            "acse_rejected_count":    summary.acse_rejected_count,
            "acse_rlrq_count":        summary.acse_rlrq_count,
            "acse_rlre_count":        summary.acse_rlre_count,
            "acse_abrt_count":        summary.acse_abrt_count,
            "mms_initiate_req_count": summary.mms_initiate_req_count,
            "mms_initiate_rsp_count": summary.mms_initiate_rsp_count,
            "mms_confirmed_req_count":summary.mms_confirmed_req_count,
            "mms_confirmed_rsp_count":summary.mms_confirmed_rsp_count,
            "mms_confirmed_err_count":summary.mms_confirmed_err_count,
            "mms_reject_count":       summary.mms_reject_count,
            "mms_conclude_count":     summary.mms_conclude_count,
        },
        "event_type_counts":    summary.event_type_counts,
        "mms_service_counts":   summary.mms_service_counts,
        "top_pairs":            _pairs_list(summary.top_pairs),
        "findings":             _findings_list(summary.findings),
        "issues":               _findings_list(summary.findings),
    }
    return json.dumps(data, indent=2)


def _dnp3_timing_dict(rec) -> dict[str, Any]:
    return {
        "exchange_type": rec.exchange_type,
        "request_packet": rec.request_packet,
        "response_packet": rec.response_packet,
        "delay_ms": round(rec.delay_ms, 3) if rec.delay_ms is not None else None,
        "dnp3_src": rec.dnp3_src,
        "dnp3_dst": rec.dnp3_dst,
    }


def _iccp_stats_dict(summary) -> dict[str, Any]:
    return {
        "total_packets":          summary.total_packets,
        "tcp_syn_count":          summary.tcp_syn_count,
        "tcp_fin_count":          summary.tcp_fin_count,
        "tcp_rst_count":          summary.tcp_rst_count,
        "cotp_cr_count":          summary.cotp_cr_count,
        "cotp_cc_count":          summary.cotp_cc_count,
        "cotp_dr_count":          summary.cotp_dr_count,
        "acse_aarq_count":        summary.acse_aarq_count,
        "acse_aare_count":        summary.acse_aare_count,
        "acse_accepted_count":    summary.acse_accepted_count,
        "acse_rejected_count":    summary.acse_rejected_count,
        "acse_rlrq_count":        summary.acse_rlrq_count,
        "acse_rlre_count":        summary.acse_rlre_count,
        "acse_abrt_count":        summary.acse_abrt_count,
        "mms_initiate_req_count": summary.mms_initiate_req_count,
        "mms_initiate_rsp_count": summary.mms_initiate_rsp_count,
        "mms_confirmed_req_count":summary.mms_confirmed_req_count,
        "mms_confirmed_rsp_count":summary.mms_confirmed_rsp_count,
        "mms_confirmed_err_count":summary.mms_confirmed_err_count,
        "mms_reject_count":       summary.mms_reject_count,
        "mms_conclude_count":     summary.mms_conclude_count,
    }


def _iccp_event_dict(ev) -> dict[str, Any]:
    return {
        "packet_number": ev.packet_number,
        "timestamp": ev.hms,
        "event_type": ev.event_type.value,
        "src_ip": ev.src_ip,
        "src_port": ev.src_port,
        "dst_ip": ev.dst_ip,
        "dst_port": ev.dst_port,
        "acse_result": ev.acse_result_label,
        "acse_abort_source": ev.acse_abort_source_label,
        "acse_abort_diag": ev.acse_abort_diag_label,
        "mms_service": ev.mms_service_label,
        "mms_invoke_id": ev.mms_invoke_id,
        "mms_reject_reason": ev.mms_reject_label,
        "cotp_cause": ev.cotp_cause_label,
        "info": ev.info,
    }


def _iccp_association_dict(rec) -> dict[str, Any]:
    return {
        "src_ip": rec.src_ip,
        "dst_ip": rec.dst_ip,
        "aarq_packet": rec.aarq_packet,
        "aare_packet": rec.aare_packet,
        "accepted": rec.accepted,
        "response_delay_ms": (
            round(rec.response_delay_ms, 3) if rec.response_delay_ms is not None else None
        ),
    }


def _iccp_timeline_dict(te) -> dict[str, Any]:
    return {
        "time": te.hms,
        "flow": te.flow,
        "event": te.event_label,
        "detail": te.detail,
    }
