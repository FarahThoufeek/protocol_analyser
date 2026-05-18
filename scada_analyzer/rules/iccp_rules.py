"""ICCP/TASE.2 base analysis — statistics and rule evaluation."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from scada_analyzer.parsers.iccp import ICCPPacket, ICCPEventType
from scada_analyzer.rules.engine import Issue

Finding = Issue


@dataclass
class ICCPSummary:
    total_packets: int = 0

    # Session counts
    tcp_syn_count: int = 0
    tcp_rst_count: int = 0
    tcp_fin_count: int = 0

    # COTP counts
    cotp_cr_count: int = 0
    cotp_cc_count: int = 0
    cotp_dr_count: int = 0

    # ACSE counts
    acse_aarq_count: int = 0
    acse_aare_count: int = 0
    acse_abrt_count: int = 0
    acse_rlrq_count: int = 0
    acse_rlre_count: int = 0
    acse_accepted_count: int = 0
    acse_rejected_count: int = 0

    # MMS counts
    mms_initiate_req_count: int = 0
    mms_initiate_rsp_count: int = 0
    mms_confirmed_req_count: int = 0
    mms_confirmed_rsp_count: int = 0
    mms_confirmed_err_count: int = 0
    mms_reject_count: int = 0
    mms_conclude_count: int = 0

    # Distributions
    event_type_counts: dict[str, int] = field(default_factory=dict)
    mms_service_counts: dict[str, int] = field(default_factory=dict)
    top_pairs: list[tuple[str, int]] = field(default_factory=list)

    findings: list[Issue] = field(default_factory=list)


def analyze(packets: list[ICCPPacket]) -> ICCPSummary:
    """Collect statistics and run ICCP rules via the engine."""
    from scada_analyzer.rules.iccp_rule_set import ICCPRuleContext, base_engine

    summary = ICCPSummary()
    summary.total_packets = len(packets)

    if packets:
        _collect_statistics(summary, packets)

    ctx = ICCPRuleContext(packets=packets, summary=summary)
    summary.findings = base_engine().all_issues(ctx)
    return summary


def _collect_statistics(summary: ICCPSummary, packets: list[ICCPPacket]) -> None:
    pair_counter: Counter = Counter()
    event_counter: Counter = Counter()
    service_counter: Counter = Counter()

    for pkt in packets:
        et = pkt.event_type

        # TCP
        if et == ICCPEventType.TCP_SYN:
            summary.tcp_syn_count += 1
        elif et == ICCPEventType.TCP_RST:
            summary.tcp_rst_count += 1
        elif et == ICCPEventType.TCP_FIN:
            summary.tcp_fin_count += 1

        # COTP
        elif et == ICCPEventType.COTP_CR:
            summary.cotp_cr_count += 1
        elif et == ICCPEventType.COTP_CC:
            summary.cotp_cc_count += 1
        elif et == ICCPEventType.COTP_DR:
            summary.cotp_dr_count += 1

        # ACSE
        if et == ICCPEventType.ACSE_AARQ or pkt.is_association_request:
            summary.acse_aarq_count += 1
        if et == ICCPEventType.ACSE_AARE or pkt.is_association_response:
            summary.acse_aare_count += 1
        if et == ICCPEventType.ACSE_ABRT or pkt.is_abort:
            summary.acse_abrt_count += 1
        if et == ICCPEventType.ACSE_RLRQ:
            summary.acse_rlrq_count += 1
        if et == ICCPEventType.ACSE_RLRE:
            summary.acse_rlre_count += 1
        if pkt.is_association_accepted:
            summary.acse_accepted_count += 1
        if pkt.is_association_rejected:
            summary.acse_rejected_count += 1

        # MMS
        if et == ICCPEventType.MMS_INITIATE_REQ:
            summary.mms_initiate_req_count += 1
        if et == ICCPEventType.MMS_INITIATE_RSP:
            summary.mms_initiate_rsp_count += 1
        if et == ICCPEventType.MMS_CONFIRMED_REQ:
            summary.mms_confirmed_req_count += 1
        if et == ICCPEventType.MMS_CONFIRMED_RSP:
            summary.mms_confirmed_rsp_count += 1
        if et == ICCPEventType.MMS_CONFIRMED_ERR or pkt.is_mms_error:
            summary.mms_confirmed_err_count += 1
        if et == ICCPEventType.MMS_REJECT or pkt.is_mms_reject:
            summary.mms_reject_count += 1
        if et in (ICCPEventType.MMS_CONCLUDE_REQ, ICCPEventType.MMS_CONCLUDE_RSP,
                  ICCPEventType.MMS_CONCLUDE_ERR):
            summary.mms_conclude_count += 1

        event_counter[et.value] += 1

        if pkt.mms_service_label:
            service_counter[pkt.mms_service_label] += 1
        elif pkt.mms_service:
            service_counter[f"service#{pkt.mms_service}"] += 1

        if pkt.src_ip and pkt.dst_ip:
            pair_counter[(pkt.src_ip, pkt.dst_ip)] += 1

    summary.event_type_counts = dict(event_counter.most_common())
    summary.mms_service_counts = dict(service_counter.most_common())
    summary.top_pairs = pair_counter.most_common(5)
