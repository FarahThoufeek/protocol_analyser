"""Tests for ICCP/TASE.2 parser, rules, and reports."""

from __future__ import annotations

import json
import pytest

from scada_analyzer.parsers.iccp import (
    ICCPPacket,
    ICCPEventType,
    parse,
    _parse_one,
    ACSE_RESULT_LABELS,
    ACSE_ABORT_SOURCE_LABELS,
    ACSE_ABORT_DIAG_LABELS,
    COTP_CAUSE_LABELS,
    MMS_SERVICE_LABELS,
    MMS_REJECT_REASON_LABELS,
)
from scada_analyzer.rules.iccp_rules import ICCPSummary, analyze
from scada_analyzer.rules.iccp_rule_set import (
    ICCPRuleContext,
    ICCPNoPacketsRule,
    ICCPNoMmsDecodeRule,
    ICCPAssociationFailedRule,
    ICCPAbortDetectedRule,
    ICCPRepeatedReconnectRule,
    ICCPMmsRejectRule,
    ICCPMmsErrorRule,
    ICCPTcpResetRule,
    ICCPAssociationLifecycleInfoRule,
    ICCPMmsInitiateInfoRule,
    base_engine,
)
from scada_analyzer.rules.engine import Severity
from scada_analyzer.reports import text_report, json_report
from scada_analyzer.capture.tshark_runner import Packet


# ---------------------------------------------------------------------------
# Packet factory helpers
# ---------------------------------------------------------------------------


def _raw_packet(**layers) -> Packet:
    """Build a bare Packet with the given raw layers dict."""
    return Packet(
        number=1,
        timestamp="00:00:01.000",
        timestamp_epoch=1.0,
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2",
        src_port="1024",
        dst_port="102",
        protocol="mms",
        info="",
        raw=layers,
    )


def _make_iccp(**kw) -> ICCPPacket:
    defaults = dict(
        packet_number=1,
        timestamp="00:00:01.000",
        timestamp_epoch=1.0,
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2",
        src_port="1024",
        dst_port="102",
        info="",
        event_type=ICCPEventType.UNKNOWN,
    )
    defaults.update(kw)
    return ICCPPacket(**defaults)


def _empty_summary() -> ICCPSummary:
    return ICCPSummary()


# ---------------------------------------------------------------------------
# Lookup tables
# ---------------------------------------------------------------------------


class TestLookupTables:
    def test_acse_result_accepted(self):
        assert ACSE_RESULT_LABELS["0"] == "accepted"

    def test_acse_result_rejected_permanent(self):
        assert ACSE_RESULT_LABELS["1"] == "rejected-permanent"

    def test_acse_abort_source_labels(self):
        assert ACSE_ABORT_SOURCE_LABELS["0"] == "acse-service-user"
        assert ACSE_ABORT_SOURCE_LABELS["1"] == "acse-service-provider"

    def test_acse_abort_diag_no_reason(self):
        assert ACSE_ABORT_DIAG_LABELS["0"] == "no-reason-given"

    def test_cotp_cause_normal(self):
        assert COTP_CAUSE_LABELS["128"] == "normal-disconnect"

    def test_mms_service_read(self):
        assert MMS_SERVICE_LABELS["4"] == "read"

    def test_mms_service_write(self):
        assert MMS_SERVICE_LABELS["5"] == "write"

    def test_mms_service_information_report(self):
        assert MMS_SERVICE_LABELS["79"] == "informationReport"

    def test_mms_reject_unrecognized_service(self):
        assert MMS_REJECT_REASON_LABELS["1"] == "unrecognized-service"


# ---------------------------------------------------------------------------
# Parser — field extraction
# ---------------------------------------------------------------------------


class TestParseOne:
    def test_empty_packet_returns_unknown(self):
        pkt = _raw_packet()
        result = _parse_one(pkt)
        assert result.event_type == ICCPEventType.UNKNOWN

    def test_tcp_syn_detected(self):
        pkt = _raw_packet(**{"tcp.flags.syn": "1", "tcp.flags.ack": "0"})
        result = _parse_one(pkt)
        assert result.event_type == ICCPEventType.TCP_SYN
        assert result.tcp_syn is True
        assert result.tcp_ack is False

    def test_tcp_syn_ack_not_classified_as_syn(self):
        # SYN+ACK → both flags set; our classifier checks syn-only first
        pkt = _raw_packet(**{"tcp.flags.syn": "1", "tcp.flags.ack": "1"})
        result = _parse_one(pkt)
        # SYN with ACK — our classifier: syn=True ack=True → NOT pure SYN branch
        assert result.tcp_syn is True
        assert result.tcp_ack is True

    def test_tcp_rst_detected(self):
        pkt = _raw_packet(**{"tcp.flags.reset": "1"})
        result = _parse_one(pkt)
        assert result.event_type == ICCPEventType.TCP_RST
        assert result.tcp_rst is True

    def test_tcp_fin_detected(self):
        pkt = _raw_packet(**{"tcp.flags.fin": "1", "tcp.flags.ack": "0"})
        result = _parse_one(pkt)
        assert result.event_type == ICCPEventType.TCP_FIN
        assert result.tcp_fin is True

    def test_acse_aarq_detected(self):
        pkt = _raw_packet(**{"acse.aarq_element": "00"})
        result = _parse_one(pkt)
        assert result.event_type == ICCPEventType.ACSE_AARQ
        assert result.is_association_request is True

    def test_acse_aare_accepted(self):
        pkt = _raw_packet(**{"acse.aare_element": "00", "acse.result": "0"})
        result = _parse_one(pkt)
        assert result.event_type == ICCPEventType.ACSE_AARE
        assert result.is_association_response is True
        assert result.is_association_accepted is True
        assert result.is_association_rejected is False
        assert result.acse_result_label == "accepted"

    def test_acse_aare_rejected(self):
        pkt = _raw_packet(**{"acse.aare_element": "00", "acse.result": "1"})
        result = _parse_one(pkt)
        assert result.is_association_rejected is True
        assert result.is_association_accepted is False
        assert result.acse_result_label == "rejected-permanent"

    def test_acse_abrt_detected(self):
        pkt = _raw_packet(**{"acse.abrt_element": "00", "acse.abort_source": "1",
                              "acse.abort_diagnostic": "1"})
        result = _parse_one(pkt)
        assert result.event_type == ICCPEventType.ACSE_ABRT
        assert result.is_abort is True
        assert result.acse_abort_source_label == "acse-service-provider"
        assert result.acse_abort_diag_label == "protocol-error"

    def test_acse_rlrq_detected(self):
        pkt = _raw_packet(**{"acse.rlrq_element": "00"})
        result = _parse_one(pkt)
        assert result.event_type == ICCPEventType.ACSE_RLRQ
        assert result.is_release is True

    def test_acse_rlre_detected(self):
        pkt = _raw_packet(**{"acse.rlre_element": "00"})
        result = _parse_one(pkt)
        assert result.event_type == ICCPEventType.ACSE_RLRE
        assert result.is_release is True

    def test_mms_initiate_req_detected(self):
        pkt = _raw_packet(**{"mms.initiate_RequestPDU_element": "00"})
        result = _parse_one(pkt)
        assert result.event_type == ICCPEventType.MMS_INITIATE_REQ

    def test_mms_initiate_rsp_detected(self):
        pkt = _raw_packet(**{"mms.initiate_ResponsePDU_element": "00"})
        result = _parse_one(pkt)
        assert result.event_type == ICCPEventType.MMS_INITIATE_RSP

    def test_mms_confirmed_req(self):
        pkt = _raw_packet(**{"mms.confirmed_requestPDU": "00",
                              "mms.invokeID": "42", "mms.service": "4"})
        result = _parse_one(pkt)
        assert result.event_type == ICCPEventType.MMS_CONFIRMED_REQ
        assert result.mms_invoke_id == "42"
        assert result.mms_service == "4"
        assert result.mms_service_label == "read"

    def test_mms_confirmed_rsp(self):
        pkt = _raw_packet(**{"mms.confirmed_responsePDU": "00", "mms.invokeID": "42"})
        result = _parse_one(pkt)
        assert result.event_type == ICCPEventType.MMS_CONFIRMED_RSP

    def test_mms_confirmed_err(self):
        pkt = _raw_packet(**{"mms.confirmed_errorPDU": "00"})
        result = _parse_one(pkt)
        assert result.event_type == ICCPEventType.MMS_CONFIRMED_ERR
        assert result.is_mms_error is True

    def test_mms_reject_pdu(self):
        pkt = _raw_packet(**{"mms.rejectPDU_element": "00", "mms.rejectReason": "1"})
        result = _parse_one(pkt)
        assert result.event_type == ICCPEventType.MMS_REJECT
        assert result.is_mms_reject is True
        assert result.mms_reject_label == "unrecognized-service"

    def test_mms_conclude_req(self):
        pkt = _raw_packet(**{"mms.conclude_requestPDU": "00"})
        result = _parse_one(pkt)
        assert result.event_type == ICCPEventType.MMS_CONCLUDE_REQ
        assert result.is_release is True

    def test_mms_conclude_rsp(self):
        pkt = _raw_packet(**{"mms.conclude_responsePDU": "00"})
        result = _parse_one(pkt)
        assert result.event_type == ICCPEventType.MMS_CONCLUDE_RSP

    def test_cotp_data_fallback(self):
        pkt = _raw_packet(**{"cotp.li": "3"})
        result = _parse_one(pkt)
        assert result.event_type == ICCPEventType.COTP_DT

    def test_cotp_cause_decoded(self):
        pkt = _raw_packet(**{"cotp.li": "4", "cotp.cause": "128"})
        result = _parse_one(pkt)
        assert result.cotp_cause == "128"
        assert result.cotp_cause_label == "normal-disconnect"

    def test_acse_pci_extracted(self):
        pkt = _raw_packet(**{"acse.pci": "0x60"})
        result = _parse_one(pkt)
        assert result.acse_pci == "0x60"

    def test_acse_reason_extracted(self):
        pkt = _raw_packet(**{"acse.aare_element": "00", "acse.result": "1",
                              "acse.reason": "2"})
        result = _parse_one(pkt)
        assert result.acse_reason == "2"

    def test_info_fallback_aarq(self):
        pkt = Packet(number=5, timestamp="", timestamp_epoch=0.0,
                     src_ip="1.1.1.1", dst_ip="2.2.2.2",
                     src_port="1024", dst_port="102",
                     protocol="", info="ACSE AARQ Associate request", raw={})
        result = _parse_one(pkt)
        assert result.event_type == ICCPEventType.ACSE_AARQ

    def test_info_fallback_abort(self):
        pkt = Packet(number=6, timestamp="", timestamp_epoch=0.0,
                     src_ip="1.1.1.1", dst_ip="2.2.2.2",
                     src_port="1024", dst_port="102",
                     protocol="", info="ACSE ABRT Abort", raw={})
        result = _parse_one(pkt)
        assert result.event_type == ICCPEventType.ACSE_ABRT

    def test_info_fallback_mms_reject(self):
        pkt = Packet(number=7, timestamp="", timestamp_epoch=0.0,
                     src_ip="1.1.1.1", dst_ip="2.2.2.2",
                     src_port="1024", dst_port="102",
                     protocol="", info="MMS Reject PDU received", raw={})
        result = _parse_one(pkt)
        assert result.event_type == ICCPEventType.MMS_REJECT

    def test_parse_list_of_packets(self):
        pkts = [_raw_packet(**{"tcp.flags.syn": "1"}),
                _raw_packet(**{"acse.aarq_element": "00"})]
        results = parse(pkts)
        assert len(results) == 2
        assert results[0].event_type == ICCPEventType.TCP_SYN
        assert results[1].event_type == ICCPEventType.ACSE_AARQ

    def test_empty_list_parse(self):
        assert parse([]) == []


# ---------------------------------------------------------------------------
# Statistics collection
# ---------------------------------------------------------------------------


class TestICCPStatistics:
    def _make_packets(self) -> list[ICCPPacket]:
        return [
            _make_iccp(event_type=ICCPEventType.TCP_SYN, src_ip="10.0.0.1", dst_ip="10.0.0.2"),
            _make_iccp(event_type=ICCPEventType.ACSE_AARQ, is_association_request=True,
                       src_ip="10.0.0.1", dst_ip="10.0.0.2"),
            _make_iccp(event_type=ICCPEventType.ACSE_AARE, is_association_response=True,
                       is_association_accepted=True, src_ip="10.0.0.2", dst_ip="10.0.0.1"),
            _make_iccp(event_type=ICCPEventType.MMS_INITIATE_REQ, src_ip="10.0.0.1", dst_ip="10.0.0.2"),
            _make_iccp(event_type=ICCPEventType.MMS_INITIATE_RSP, src_ip="10.0.0.2", dst_ip="10.0.0.1"),
            _make_iccp(event_type=ICCPEventType.MMS_CONFIRMED_REQ, mms_service_label="read",
                       src_ip="10.0.0.1", dst_ip="10.0.0.2"),
            _make_iccp(event_type=ICCPEventType.MMS_CONFIRMED_RSP, src_ip="10.0.0.2", dst_ip="10.0.0.1"),
            _make_iccp(event_type=ICCPEventType.ACSE_ABRT, is_abort=True,
                       src_ip="10.0.0.2", dst_ip="10.0.0.1"),
        ]

    def test_total_packets(self):
        summary = analyze(self._make_packets())
        assert summary.total_packets == 8

    def test_tcp_syn_count(self):
        summary = analyze(self._make_packets())
        assert summary.tcp_syn_count == 1

    def test_acse_aarq_count(self):
        summary = analyze(self._make_packets())
        assert summary.acse_aarq_count == 1

    def test_acse_accepted_count(self):
        summary = analyze(self._make_packets())
        assert summary.acse_accepted_count == 1

    def test_acse_abrt_count(self):
        summary = analyze(self._make_packets())
        assert summary.acse_abrt_count == 1

    def test_mms_initiate_counts(self):
        summary = analyze(self._make_packets())
        assert summary.mms_initiate_req_count == 1
        assert summary.mms_initiate_rsp_count == 1

    def test_mms_confirmed_counts(self):
        summary = analyze(self._make_packets())
        assert summary.mms_confirmed_req_count == 1
        assert summary.mms_confirmed_rsp_count == 1

    def test_event_type_counts_populated(self):
        summary = analyze(self._make_packets())
        assert "TCP_SYN" in summary.event_type_counts

    def test_mms_service_counts(self):
        summary = analyze(self._make_packets())
        assert summary.mms_service_counts.get("read", 0) == 1

    def test_top_pairs_populated(self):
        summary = analyze(self._make_packets())
        assert len(summary.top_pairs) > 0

    def test_empty_packets_zero_counts(self):
        summary = analyze([])
        assert summary.total_packets == 0
        assert summary.acse_aarq_count == 0
        assert summary.tcp_syn_count == 0


# ---------------------------------------------------------------------------
# Rule classes
# ---------------------------------------------------------------------------


class TestICCPNoPacketsRule:
    def test_fires_on_empty(self):
        ctx = ICCPRuleContext(packets=[])
        issues = ICCPNoPacketsRule().evaluate(ctx)
        assert len(issues) == 1
        assert issues[0].severity == Severity.WARNING

    def test_no_fire_with_packets(self):
        ctx = ICCPRuleContext(packets=[_make_iccp()])
        assert ICCPNoPacketsRule().evaluate(ctx) == []


class TestICCPNoMmsDecodeRule:
    def test_fires_when_all_undecoded(self):
        pkts = [
            _make_iccp(event_type=ICCPEventType.TCP_SYN),
            _make_iccp(event_type=ICCPEventType.TCP_FIN),
        ]
        ctx = ICCPRuleContext(packets=pkts)
        issues = ICCPNoMmsDecodeRule().evaluate(ctx)
        assert len(issues) == 1

    def test_no_fire_when_mms_decoded(self):
        ctx = ICCPRuleContext(packets=[
            _make_iccp(event_type=ICCPEventType.MMS_CONFIRMED_REQ, mms_invoke_id="1")
        ])
        assert ICCPNoMmsDecodeRule().evaluate(ctx) == []

    def test_no_fire_when_acse_present(self):
        ctx = ICCPRuleContext(packets=[
            _make_iccp(event_type=ICCPEventType.ACSE_AARQ, acse_pci="0x60")
        ])
        assert ICCPNoMmsDecodeRule().evaluate(ctx) == []


class TestICCPAssociationFailedRule:
    def test_fires_when_rejected(self):
        pkt = _make_iccp(packet_number=3, event_type=ICCPEventType.ACSE_AARE,
                         is_association_response=True, is_association_rejected=True,
                         acse_result="1", acse_result_label="rejected-permanent")
        ctx = ICCPRuleContext(packets=[pkt])
        issues = ICCPAssociationFailedRule().evaluate(ctx)
        assert len(issues) == 1
        assert issues[0].severity == Severity.ERROR
        assert issues[0].packet_ref == 3

    def test_no_fire_when_accepted(self):
        pkt = _make_iccp(event_type=ICCPEventType.ACSE_AARE,
                         is_association_response=True, is_association_accepted=True)
        ctx = ICCPRuleContext(packets=[pkt])
        assert ICCPAssociationFailedRule().evaluate(ctx) == []

    def test_no_fire_for_request(self):
        pkt = _make_iccp(event_type=ICCPEventType.ACSE_AARQ, is_association_request=True)
        ctx = ICCPRuleContext(packets=[pkt])
        assert ICCPAssociationFailedRule().evaluate(ctx) == []


class TestICCPAbortDetectedRule:
    def test_fires_on_abort(self):
        pkt = _make_iccp(packet_number=7, event_type=ICCPEventType.ACSE_ABRT,
                         is_abort=True, acse_abort_source="0",
                         acse_abort_source_label="acse-service-user",
                         acse_abort_diag="1", acse_abort_diag_label="protocol-error")
        ctx = ICCPRuleContext(packets=[pkt])
        issues = ICCPAbortDetectedRule().evaluate(ctx)
        assert len(issues) == 1
        assert issues[0].severity == Severity.ERROR
        assert "acse-service-user" in issues[0].message

    def test_no_fire_when_no_abort(self):
        ctx = ICCPRuleContext(packets=[_make_iccp(event_type=ICCPEventType.MMS_CONFIRMED_REQ)])
        assert ICCPAbortDetectedRule().evaluate(ctx) == []

    def test_multiple_aborts_emit_multiple_issues(self):
        pkts = [
            _make_iccp(packet_number=i, is_abort=True, event_type=ICCPEventType.ACSE_ABRT)
            for i in range(1, 4)
        ]
        ctx = ICCPRuleContext(packets=pkts)
        assert len(ICCPAbortDetectedRule().evaluate(ctx)) == 3


class TestICCPRepeatedReconnectRule:
    def test_fires_when_syn_count_exceeds_threshold(self):
        pkts = [
            _make_iccp(event_type=ICCPEventType.TCP_SYN, src_ip="10.0.0.1", dst_ip="10.0.0.2")
            for _ in range(5)
        ]
        ctx = ICCPRuleContext(packets=pkts)
        issues = ICCPRepeatedReconnectRule().evaluate(ctx)
        assert len(issues) == 1
        assert issues[0].severity == Severity.WARNING
        assert "10.0.0.1" in issues[0].message

    def test_no_fire_below_threshold(self):
        pkts = [
            _make_iccp(event_type=ICCPEventType.TCP_SYN, src_ip="10.0.0.1", dst_ip="10.0.0.2")
            for _ in range(3)
        ]
        ctx = ICCPRuleContext(packets=pkts)
        assert ICCPRepeatedReconnectRule().evaluate(ctx) == []

    def test_no_fire_for_non_syn_packets(self):
        pkts = [_make_iccp(event_type=ICCPEventType.MMS_CONFIRMED_REQ) for _ in range(10)]
        ctx = ICCPRuleContext(packets=pkts)
        assert ICCPRepeatedReconnectRule().evaluate(ctx) == []


class TestICCPMmsRejectRule:
    def test_fires_on_reject(self):
        pkt = _make_iccp(packet_number=9, is_mms_reject=True,
                         mms_reject_reason="1", mms_reject_label="unrecognized-service")
        ctx = ICCPRuleContext(packets=[pkt])
        issues = ICCPMmsRejectRule().evaluate(ctx)
        assert len(issues) == 1
        assert issues[0].severity == Severity.WARNING
        assert "unrecognized-service" in issues[0].message

    def test_no_fire_when_no_reject(self):
        ctx = ICCPRuleContext(packets=[_make_iccp(is_mms_reject=False)])
        assert ICCPMmsRejectRule().evaluate(ctx) == []


class TestICCPMmsErrorRule:
    def test_fires_on_confirmed_error(self):
        pkt = _make_iccp(packet_number=11, is_mms_error=True, mms_invoke_id="5")
        ctx = ICCPRuleContext(packets=[pkt])
        issues = ICCPMmsErrorRule().evaluate(ctx)
        assert len(issues) == 1
        assert issues[0].severity == Severity.WARNING
        assert "5" in issues[0].message

    def test_no_fire_when_no_error(self):
        ctx = ICCPRuleContext(packets=[_make_iccp(is_mms_error=False)])
        assert ICCPMmsErrorRule().evaluate(ctx) == []


class TestICCPTcpResetRule:
    def test_fires_on_rst(self):
        pkt = _make_iccp(packet_number=2, event_type=ICCPEventType.TCP_RST, tcp_rst=True,
                         src_ip="10.0.0.1", src_port="1024",
                         dst_ip="10.0.0.2", dst_port="102")
        ctx = ICCPRuleContext(packets=[pkt])
        issues = ICCPTcpResetRule().evaluate(ctx)
        assert len(issues) == 1
        assert issues[0].severity == Severity.WARNING

    def test_no_fire_without_rst(self):
        ctx = ICCPRuleContext(packets=[_make_iccp(event_type=ICCPEventType.TCP_SYN)])
        assert ICCPTcpResetRule().evaluate(ctx) == []


class TestICCPAssociationLifecycleInfoRule:
    def test_fires_with_association_events(self):
        s = ICCPSummary(acse_aarq_count=1, acse_aare_count=1,
                        acse_accepted_count=1, acse_abrt_count=0)
        ctx = ICCPRuleContext(summary=s)
        issues = ICCPAssociationLifecycleInfoRule().evaluate(ctx)
        assert len(issues) == 1
        assert issues[0].severity == Severity.INFO
        assert "AARQ=1" in issues[0].message

    def test_no_fire_with_no_acse(self):
        s = ICCPSummary()
        ctx = ICCPRuleContext(summary=s)
        assert ICCPAssociationLifecycleInfoRule().evaluate(ctx) == []

    def test_abort_included_in_summary(self):
        s = ICCPSummary(acse_abrt_count=2, acse_aarq_count=1)
        ctx = ICCPRuleContext(summary=s)
        issues = ICCPAssociationLifecycleInfoRule().evaluate(ctx)
        assert "abort=2" in issues[0].message


class TestICCPMmsInitiateInfoRule:
    def test_fires_when_initiate_seen(self):
        s = ICCPSummary(mms_initiate_req_count=1, mms_initiate_rsp_count=1)
        ctx = ICCPRuleContext(summary=s)
        issues = ICCPMmsInitiateInfoRule().evaluate(ctx)
        assert len(issues) == 1
        assert issues[0].severity == Severity.INFO

    def test_no_fire_when_no_initiate(self):
        s = ICCPSummary()
        ctx = ICCPRuleContext(summary=s)
        assert ICCPMmsInitiateInfoRule().evaluate(ctx) == []


class TestBaseEngine:
    def test_engine_runs_all_rules(self):
        engine = base_engine()
        assert len(engine.rules) == 10

    def test_engine_on_empty_returns_no_packets_warning(self):
        ctx = ICCPRuleContext(packets=[], summary=ICCPSummary())
        issues = base_engine().all_issues(ctx)
        rule_ids = [i.rule_id for i in issues]
        assert "ICCP_NO_PACKETS" in rule_ids

    def test_analyze_integration(self):
        pkts = [
            _make_iccp(packet_number=1, event_type=ICCPEventType.TCP_SYN,
                       src_ip="10.0.0.1", dst_ip="10.0.0.2"),
            _make_iccp(packet_number=2, event_type=ICCPEventType.ACSE_AARQ,
                       is_association_request=True, acse_pci="0x60",
                       src_ip="10.0.0.1", dst_ip="10.0.0.2"),
            _make_iccp(packet_number=3, event_type=ICCPEventType.ACSE_AARE,
                       is_association_response=True, is_association_accepted=True,
                       acse_result="0", acse_result_label="accepted",
                       acse_pci="0x61", src_ip="10.0.0.2", dst_ip="10.0.0.1"),
            _make_iccp(packet_number=4, event_type=ICCPEventType.MMS_INITIATE_REQ,
                       mms_invoke_id="1", src_ip="10.0.0.1", dst_ip="10.0.0.2"),
            _make_iccp(packet_number=5, is_mms_reject=True,
                       mms_reject_reason="1", mms_reject_label="unrecognized-service",
                       mms_invoke_id="1", src_ip="10.0.0.2", dst_ip="10.0.0.1"),
        ]
        summary = analyze(pkts)
        rule_ids = {i.rule_id for i in summary.findings}
        assert "ICCP_MMS_REJECT" in rule_ids
        assert "ICCP_NO_PACKETS" not in rule_ids


# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------


def _populated_summary() -> ICCPSummary:
    s = ICCPSummary(
        total_packets=20,
        tcp_syn_count=2,
        tcp_rst_count=1,
        tcp_fin_count=1,
        cotp_cr_count=2,
        cotp_cc_count=2,
        acse_aarq_count=2,
        acse_aare_count=2,
        acse_accepted_count=1,
        acse_rejected_count=1,
        acse_abrt_count=1,
        acse_rlrq_count=1,
        acse_rlre_count=1,
        mms_initiate_req_count=1,
        mms_initiate_rsp_count=1,
        mms_confirmed_req_count=5,
        mms_confirmed_rsp_count=5,
        mms_reject_count=1,
    )
    s.event_type_counts = {"TCP_SYN": 2, "ACSE_AARQ": 2, "MMS_CONFIRMED_REQ": 5}
    s.mms_service_counts = {"read": 3, "write": 2}
    s.top_pairs = [(("10.0.0.1", "10.0.0.2"), 12)]
    from scada_analyzer.rules.engine import Issue, Severity
    s.findings = [
        Issue(Severity.ERROR, "Association rejected", rule_id="ICCP_ASSOCIATION_FAILED"),
        Issue(Severity.WARNING, "Abort detected", rule_id="ICCP_ABORT_DETECTED"),
    ]
    return s


class TestTextReport:
    def test_renders_without_error(self):
        out = text_report.render_iccp(_populated_summary(), "test.pcap")
        assert isinstance(out, str)

    def test_contains_protocol_header(self):
        out = text_report.render_iccp(_populated_summary(), "test.pcap")
        assert "ICCP/TASE.2" in out

    def test_contains_pcap_path(self):
        out = text_report.render_iccp(_populated_summary(), "capture.pcap")
        assert "capture.pcap" in out

    def test_contains_statistics_section(self):
        out = text_report.render_iccp(_populated_summary(), "x.pcap")
        assert "PACKET STATISTICS" in out
        assert "20" in out

    def test_contains_acse_section(self):
        out = text_report.render_iccp(_populated_summary(), "x.pcap")
        assert "ACSE ASSOCIATION" in out
        assert "AARQ" in out

    def test_contains_mms_section(self):
        out = text_report.render_iccp(_populated_summary(), "x.pcap")
        assert "MMS" in out
        assert "Initiate" in out

    def test_contains_event_type_distribution(self):
        out = text_report.render_iccp(_populated_summary(), "x.pcap")
        assert "EVENT TYPE DISTRIBUTION" in out
        assert "TCP_SYN" in out

    def test_contains_mms_service_distribution(self):
        out = text_report.render_iccp(_populated_summary(), "x.pcap")
        assert "MMS SERVICE DISTRIBUTION" in out
        assert "read" in out

    def test_contains_top_pairs(self):
        out = text_report.render_iccp(_populated_summary(), "x.pcap")
        assert "10.0.0.1" in out
        assert "10.0.0.2" in out

    def test_contains_findings(self):
        out = text_report.render_iccp(_populated_summary(), "x.pcap")
        assert "Association rejected" in out
        assert "Abort detected" in out

    def test_empty_summary_renders(self):
        out = text_report.render_iccp(ICCPSummary(), "empty.pcap")
        assert "ICCP/TASE.2" in out
        assert "No issues found" in out


class TestJsonReport:
    def test_returns_valid_json(self):
        out = json_report.render_iccp(_populated_summary(), "test.pcap")
        data = json.loads(out)
        assert isinstance(data, dict)

    def test_protocol_field(self):
        data = json.loads(json_report.render_iccp(_populated_summary(), "x.pcap"))
        assert data["protocol"] == "ICCP/TASE.2"

    def test_pcap_file_field(self):
        data = json.loads(json_report.render_iccp(_populated_summary(), "cap.pcap"))
        assert data["pcap_file"] == "cap.pcap"

    def test_statistics_keys_present(self):
        data = json.loads(json_report.render_iccp(_populated_summary(), "x.pcap"))
        stats = data["statistics"]
        for key in ("total_packets", "tcp_syn_count", "acse_aarq_count",
                    "mms_initiate_req_count", "mms_reject_count"):
            assert key in stats, f"Missing key: {key}"

    def test_statistics_values(self):
        data = json.loads(json_report.render_iccp(_populated_summary(), "x.pcap"))
        assert data["statistics"]["total_packets"] == 20
        assert data["statistics"]["tcp_rst_count"] == 1

    def test_event_type_counts_present(self):
        data = json.loads(json_report.render_iccp(_populated_summary(), "x.pcap"))
        assert "event_type_counts" in data
        assert data["event_type_counts"]["TCP_SYN"] == 2

    def test_mms_service_counts_present(self):
        data = json.loads(json_report.render_iccp(_populated_summary(), "x.pcap"))
        assert "mms_service_counts" in data
        assert data["mms_service_counts"]["read"] == 3

    def test_top_pairs_present(self):
        data = json.loads(json_report.render_iccp(_populated_summary(), "x.pcap"))
        assert len(data["top_pairs"]) == 1
        assert data["top_pairs"][0]["src"] == "10.0.0.1"
        assert data["top_pairs"][0]["count"] == 12

    def test_findings_present(self):
        data = json.loads(json_report.render_iccp(_populated_summary(), "x.pcap"))
        assert len(data["findings"]) == 2
        severities = {f["severity"] for f in data["findings"]}
        assert "ERROR" in severities
        assert "WARNING" in severities

    def test_empty_summary_valid_json(self):
        out = json_report.render_iccp(ICCPSummary(), "empty.pcap")
        data = json.loads(out)
        assert data["statistics"]["total_packets"] == 0


# ---------------------------------------------------------------------------
# CLI integration
# ---------------------------------------------------------------------------


class TestCLI:
    def test_iccp_in_supported_protocols(self):
        from scada_analyzer.cli import SUPPORTED_PROTOCOLS
        assert "iccp" in SUPPORTED_PROTOCOLS

    def test_cli_parser_accepts_iccp(self):
        from scada_analyzer.cli import build_parser
        parser = build_parser()
        args = parser.parse_args(["analyze", "cap.pcap", "--protocol", "iccp"])
        assert args.protocol == "iccp"

    def test_cli_parser_iccp_json_flag(self):
        from scada_analyzer.cli import build_parser
        parser = build_parser()
        args = parser.parse_args(["analyze", "cap.pcap", "--protocol", "iccp", "--json"])
        assert args.output_json is True

    def test_tshark_runner_has_iccp_fields(self):
        from scada_analyzer.capture.tshark_runner import _PROTOCOL_FIELDS, _DISPLAY_FILTERS
        assert "iccp" in _PROTOCOL_FIELDS
        fields = _PROTOCOL_FIELDS["iccp"]
        assert any("acse" in f for f in fields)
        assert any("mms" in f for f in fields)
        assert any("cotp" in f for f in fields)
        assert any("tcp.flags" in f for f in fields)

    def test_tshark_runner_has_iccp_display_filter(self):
        from scada_analyzer.capture.tshark_runner import _DISPLAY_FILTERS
        assert "iccp" in _DISPLAY_FILTERS
        assert "102" in _DISPLAY_FILTERS["iccp"] or "mms" in _DISPLAY_FILTERS["iccp"]


# ---------------------------------------------------------------------------
# ICCP Deep Analysis Tests
# ---------------------------------------------------------------------------

from scada_analyzer.rules.iccp_deep import (
    analyze_deep,
    ICCPDeepSummary,
    ICCPEvent,
    ICCPAssociationRecord,
    ICCPTimelineEntry,
    DEFAULT_ASSOCIATION_THRESHOLD_MS,
    _build_events,
    _build_timeline,
    _build_association_records,
    _TIMELINE_EVENT_TYPES,
)
from scada_analyzer.rules.iccp_rule_set import (
    ICCPAarqNoAareRule,
    ICCPAssociationDelayRule,
    ICCPConnectionClosedUnexpectedlyRule,
    deep_engine,
)


def _make_iccp_seq(*event_types_and_kwargs):
    """Build a list of ICCPPackets from (event_type, extra_kwargs) tuples."""
    packets = []
    for i, item in enumerate(event_types_and_kwargs, start=1):
        if isinstance(item, tuple):
            et, kw = item
        else:
            et, kw = item, {}
        packets.append(_make_iccp(packet_number=i, event_type=et,
                                   timestamp_epoch=float(i), **kw))
    return packets


class TestBuildEvents:
    def test_event_count_matches_packets(self):
        pkts = _make_iccp_seq(ICCPEventType.TCP_SYN, ICCPEventType.ACSE_AARQ)
        events = _build_events(pkts)
        assert len(events) == 2

    def test_event_type_preserved(self):
        pkts = [_make_iccp(event_type=ICCPEventType.ACSE_AARQ)]
        events = _build_events(pkts)
        assert events[0].event_type == ICCPEventType.ACSE_AARQ

    def test_hms_extracted_from_timestamp(self):
        pkt = _make_iccp(timestamp="2024-01-01 12:34:56.789")
        events = _build_events([pkt])
        assert events[0].hms == "12:34:56.789"

    def test_hms_short_timestamp(self):
        pkt = _make_iccp(timestamp="12:34:56")
        events = _build_events([pkt])
        assert events[0].hms == "12:34:56"

    def test_association_request_flag_copied(self):
        pkt = _make_iccp(event_type=ICCPEventType.ACSE_AARQ, is_association_request=True)
        events = _build_events([pkt])
        assert events[0].is_association_request is True

    def test_acse_result_label_copied(self):
        pkt = _make_iccp(event_type=ICCPEventType.ACSE_AARE, acse_result_label="accepted",
                          is_association_response=True, is_association_accepted=True)
        events = _build_events([pkt])
        assert events[0].acse_result_label == "accepted"

    def test_mms_service_label_copied(self):
        pkt = _make_iccp(mms_service_label="read", event_type=ICCPEventType.MMS_CONFIRMED_RSP)
        events = _build_events([pkt])
        assert events[0].mms_service_label == "read"


class TestBuildTimeline:
    def test_timeline_filters_unknown(self):
        pkts = [
            _make_iccp(packet_number=1, event_type=ICCPEventType.UNKNOWN),
            _make_iccp(packet_number=2, event_type=ICCPEventType.TCP_SYN),
        ]
        events = _build_events(pkts)
        tl = _build_timeline(events)
        assert len(tl) == 1
        assert tl[0].event_label == ICCPEventType.TCP_SYN.value

    def test_timeline_includes_acse_aarq(self):
        pkts = [_make_iccp(event_type=ICCPEventType.ACSE_AARQ,
                            src_ip="1.1.1.1", dst_ip="2.2.2.2",
                            src_port="1024", dst_port="102")]
        events = _build_events(pkts)
        tl = _build_timeline(events)
        assert len(tl) == 1
        assert "1.1.1.1" in tl[0].flow

    def test_timeline_includes_mms_reject(self):
        pkts = [_make_iccp(event_type=ICCPEventType.MMS_REJECT)]
        events = _build_events(pkts)
        tl = _build_timeline(events)
        assert len(tl) == 1

    def test_timeline_detail_includes_acse_result(self):
        pkt = _make_iccp(event_type=ICCPEventType.ACSE_AARE,
                          acse_result_label="accepted",
                          is_association_response=True, is_association_accepted=True)
        events = _build_events([pkt])
        tl = _build_timeline(events)
        assert "accepted" in tl[0].detail

    def test_timeline_skips_data_transfer_events(self):
        pkts = [_make_iccp(event_type=ICCPEventType.MMS_CONFIRMED_RSP)]
        events = _build_events(pkts)
        tl = _build_timeline(events)
        assert len(tl) == 0


class TestBuildAssociationRecords:
    def test_aarq_with_aare_matched(self):
        pkts = [
            _make_iccp(packet_number=1, timestamp_epoch=1.0,
                        event_type=ICCPEventType.ACSE_AARQ,
                        src_ip="10.0.0.1", dst_ip="10.0.0.2",
                        is_association_request=True),
            _make_iccp(packet_number=2, timestamp_epoch=1.5,
                        event_type=ICCPEventType.ACSE_AARE,
                        src_ip="10.0.0.2", dst_ip="10.0.0.1",
                        is_association_response=True, is_association_accepted=True),
        ]
        events = _build_events(pkts)
        records = _build_association_records(events)
        assert len(records) == 1
        assert records[0].aare_packet == 2
        assert records[0].accepted is True
        assert abs(records[0].response_delay_ms - 500) < 1

    def test_aarq_without_aare(self):
        pkts = [_make_iccp(event_type=ICCPEventType.ACSE_AARQ,
                            src_ip="10.0.0.1", dst_ip="10.0.0.2",
                            is_association_request=True)]
        events = _build_events(pkts)
        records = _build_association_records(events)
        assert len(records) == 1
        assert records[0].aare_packet is None
        assert records[0].response_delay_ms is None

    def test_multiple_associations(self):
        pkts = [
            _make_iccp(packet_number=1, timestamp_epoch=1.0,
                        event_type=ICCPEventType.ACSE_AARQ,
                        src_ip="10.0.0.1", dst_ip="10.0.0.2",
                        is_association_request=True),
            _make_iccp(packet_number=2, timestamp_epoch=1.1,
                        event_type=ICCPEventType.ACSE_AARE,
                        src_ip="10.0.0.2", dst_ip="10.0.0.1",
                        is_association_response=True, is_association_accepted=True),
            _make_iccp(packet_number=3, timestamp_epoch=5.0,
                        event_type=ICCPEventType.ACSE_AARQ,
                        src_ip="10.0.0.3", dst_ip="10.0.0.2",
                        is_association_request=True),
        ]
        events = _build_events(pkts)
        records = _build_association_records(events)
        assert len(records) == 2

    def test_rejected_association_marked(self):
        pkts = [
            _make_iccp(packet_number=1, timestamp_epoch=1.0,
                        event_type=ICCPEventType.ACSE_AARQ,
                        src_ip="10.0.0.1", dst_ip="10.0.0.2",
                        is_association_request=True),
            _make_iccp(packet_number=2, timestamp_epoch=1.3,
                        event_type=ICCPEventType.ACSE_AARE,
                        src_ip="10.0.0.2", dst_ip="10.0.0.1",
                        is_association_response=True,
                        is_association_accepted=False,
                        is_association_rejected=True),
        ]
        events = _build_events(pkts)
        records = _build_association_records(events)
        assert records[0].accepted is False


class TestDeepRules:
    def _ctx(self, events=None, associations=None, threshold=None):
        from scada_analyzer.rules.iccp_rule_set import ICCPRuleContext
        return ICCPRuleContext(
            events=events or [],
            associations=associations or [],
            delay_threshold_ms=threshold or DEFAULT_ASSOCIATION_THRESHOLD_MS,
        )

    def test_aarq_no_aare_fires(self):
        rec = ICCPAssociationRecord(
            src_ip="10.0.0.1", dst_ip="10.0.0.2",
            aarq_packet=1, aarq_epoch=1.0,
            aare_packet=None,
        )
        ctx = self._ctx(associations=[rec])
        issues = ICCPAarqNoAareRule().evaluate(ctx)
        assert len(issues) == 1
        assert issues[0].severity.value == "WARNING"

    def test_aarq_no_aare_does_not_fire_when_answered(self):
        rec = ICCPAssociationRecord(
            src_ip="10.0.0.1", dst_ip="10.0.0.2",
            aarq_packet=1, aarq_epoch=1.0,
            aare_packet=2, aare_epoch=1.5,
            accepted=True,
        )
        ctx = self._ctx(associations=[rec])
        issues = ICCPAarqNoAareRule().evaluate(ctx)
        assert issues == []

    def test_association_delay_fires_when_exceeded(self):
        rec = ICCPAssociationRecord(
            src_ip="10.0.0.1", dst_ip="10.0.0.2",
            aarq_packet=1, aarq_epoch=1.0,
            aare_packet=2, aare_epoch=7.0,  # 6000 ms > 5000 threshold
        )
        ctx = self._ctx(associations=[rec], threshold=5000)
        issues = ICCPAssociationDelayRule().evaluate(ctx)
        assert len(issues) == 1
        assert "6000" in issues[0].message

    def test_association_delay_does_not_fire_below_threshold(self):
        rec = ICCPAssociationRecord(
            src_ip="10.0.0.1", dst_ip="10.0.0.2",
            aarq_packet=1, aarq_epoch=1.0,
            aare_packet=2, aare_epoch=2.0,  # 1000 ms < 5000 threshold
        )
        ctx = self._ctx(associations=[rec], threshold=5000)
        issues = ICCPAssociationDelayRule().evaluate(ctx)
        assert issues == []

    def test_connection_closed_unexpectedly_fires_for_rst_without_prior_release(self):
        ev = ICCPEvent(
            event_type=ICCPEventType.TCP_RST,
            packet_number=5, hms="00:00:05", timestamp_epoch=5.0,
            src_ip="10.0.0.1", dst_ip="10.0.0.2",
            src_port="1024", dst_port="102",
            acse_result_label=None, acse_abort_source_label=None, acse_abort_diag_label=None,
            mms_service_label=None, mms_invoke_id=None, mms_reject_reason=None, mms_reject_label=None,
            cotp_cause_label=None,
            is_association_request=False, is_association_response=False,
            is_association_accepted=False, is_association_rejected=False,
            is_abort=False, is_mms_reject=False, is_mms_error=False,
            info="",
        )
        ctx = self._ctx(events=[ev])
        issues = ICCPConnectionClosedUnexpectedlyRule().evaluate(ctx)
        assert len(issues) == 1
        assert "RST" in issues[0].message

    def test_connection_closed_unexpectedly_no_fire_when_graceful_close(self):
        fin_ev = ICCPEvent(
            event_type=ICCPEventType.TCP_FIN,
            packet_number=4, hms="00:00:04", timestamp_epoch=4.0,
            src_ip="10.0.0.1", dst_ip="10.0.0.2",
            src_port="1024", dst_port="102",
            acse_result_label=None, acse_abort_source_label=None, acse_abort_diag_label=None,
            mms_service_label=None, mms_invoke_id=None, mms_reject_reason=None, mms_reject_label=None,
            cotp_cause_label=None,
            is_association_request=False, is_association_response=False,
            is_association_accepted=False, is_association_rejected=False,
            is_abort=False, is_mms_reject=False, is_mms_error=False,
            info="",
        )
        rst_ev = ICCPEvent(
            event_type=ICCPEventType.TCP_RST,
            packet_number=5, hms="00:00:05", timestamp_epoch=5.0,
            src_ip="10.0.0.1", dst_ip="10.0.0.2",
            src_port="1024", dst_port="102",
            acse_result_label=None, acse_abort_source_label=None, acse_abort_diag_label=None,
            mms_service_label=None, mms_invoke_id=None, mms_reject_reason=None, mms_reject_label=None,
            cotp_cause_label=None,
            is_association_request=False, is_association_response=False,
            is_association_accepted=False, is_association_rejected=False,
            is_abort=False, is_mms_reject=False, is_mms_error=False,
            info="",
        )
        ctx = self._ctx(events=[fin_ev, rst_ev])
        issues = ICCPConnectionClosedUnexpectedlyRule().evaluate(ctx)
        assert issues == []

    def test_deep_engine_has_all_rules(self):
        engine = deep_engine()
        rule_ids = {r.rule_id for r in engine._rules}
        assert "ICCP_AARQ_NO_AARE" in rule_ids
        assert "ICCP_ASSOCIATION_DELAY" in rule_ids
        assert "ICCP_CONNECTION_CLOSED_UNEXPECTEDLY" in rule_ids


class TestAnalyzeDeep:
    def test_returns_deep_summary(self):
        pkts = _make_iccp_seq(ICCPEventType.TCP_SYN, ICCPEventType.ACSE_AARQ)
        result = analyze_deep(pkts)
        assert isinstance(result, ICCPDeepSummary)

    def test_event_type_counts_populated(self):
        pkts = _make_iccp_seq(ICCPEventType.TCP_SYN, ICCPEventType.TCP_SYN, ICCPEventType.ACSE_AARQ)
        result = analyze_deep(pkts)
        assert result.event_type_counts[ICCPEventType.TCP_SYN.value] == 2

    def test_associations_built(self):
        pkts = [
            _make_iccp(packet_number=1, timestamp_epoch=1.0,
                        event_type=ICCPEventType.ACSE_AARQ,
                        src_ip="10.0.0.1", dst_ip="10.0.0.2",
                        is_association_request=True),
            _make_iccp(packet_number=2, timestamp_epoch=1.2,
                        event_type=ICCPEventType.ACSE_AARE,
                        src_ip="10.0.0.2", dst_ip="10.0.0.1",
                        is_association_response=True, is_association_accepted=True),
        ]
        result = analyze_deep(pkts)
        assert len(result.associations) == 1
        assert result.associations[0].accepted is True

    def test_warnings_include_aarq_no_aare(self):
        pkts = [_make_iccp(packet_number=1, timestamp_epoch=1.0,
                            event_type=ICCPEventType.ACSE_AARQ,
                            src_ip="10.0.0.1", dst_ip="10.0.0.2",
                            is_association_request=True)]
        result = analyze_deep(pkts)
        rule_ids = [w.rule_id for w in result.warnings]
        assert "ICCP_AARQ_NO_AARE" in rule_ids

    def test_threshold_parameter_respected(self):
        pkts = [
            _make_iccp(packet_number=1, timestamp_epoch=1.0,
                        event_type=ICCPEventType.ACSE_AARQ,
                        src_ip="10.0.0.1", dst_ip="10.0.0.2",
                        is_association_request=True),
            _make_iccp(packet_number=2, timestamp_epoch=3.0,  # 2000 ms delay
                        event_type=ICCPEventType.ACSE_AARE,
                        src_ip="10.0.0.2", dst_ip="10.0.0.1",
                        is_association_response=True, is_association_accepted=True),
        ]
        # Below threshold of 5000 ms — no delay warning
        result_no_warn = analyze_deep(pkts, association_threshold_ms=5000)
        delay_warnings = [w for w in result_no_warn.warnings if w.rule_id == "ICCP_ASSOCIATION_DELAY"]
        assert delay_warnings == []

        # Below threshold of 1000 ms — should warn
        result_warn = analyze_deep(pkts, association_threshold_ms=1000)
        delay_warnings2 = [w for w in result_warn.warnings if w.rule_id == "ICCP_ASSOCIATION_DELAY"]
        assert len(delay_warnings2) == 1


class TestICCPDeepTextReport:
    def _make_deep_summary(self, packets=None) -> ICCPDeepSummary:
        pkts = packets or _make_iccp_seq(ICCPEventType.TCP_SYN, ICCPEventType.ACSE_AARQ)
        return analyze_deep(pkts)

    def test_renders_without_error(self):
        summary = self._make_deep_summary()
        result = text_report.render_iccp_deep(summary, "test.pcap")
        assert isinstance(result, str)
        assert len(result) > 0

    def test_contains_protocol_header(self):
        summary = self._make_deep_summary()
        result = text_report.render_iccp_deep(summary, "test.pcap")
        assert "ICCP/TASE.2" in result

    def test_contains_pcap_path(self):
        summary = self._make_deep_summary()
        result = text_report.render_iccp_deep(summary, "my_capture.pcap")
        assert "my_capture.pcap" in result

    def test_contains_statistics(self):
        summary = self._make_deep_summary()
        result = text_report.render_iccp_deep(summary, "test.pcap")
        assert "PACKET STATISTICS" in result

    def test_association_timing_shown(self):
        pkts = [
            _make_iccp(packet_number=1, timestamp_epoch=1.0,
                        event_type=ICCPEventType.ACSE_AARQ,
                        src_ip="10.0.0.1", dst_ip="10.0.0.2",
                        is_association_request=True),
            _make_iccp(packet_number=2, timestamp_epoch=2.0,
                        event_type=ICCPEventType.ACSE_AARE,
                        src_ip="10.0.0.2", dst_ip="10.0.0.1",
                        is_association_response=True, is_association_accepted=True),
        ]
        summary = analyze_deep(pkts)
        result = text_report.render_iccp_deep(summary, "test.pcap")
        assert "ASSOCIATION TIMING" in result
        assert "1000.0 ms" in result

    def test_timeline_hidden_by_default(self):
        pkts = _make_iccp_seq(ICCPEventType.TCP_SYN)
        summary = analyze_deep(pkts)
        result = text_report.render_iccp_deep(summary, "test.pcap")
        assert "PROTOCOL TIMELINE" not in result

    def test_timeline_shown_when_requested(self):
        pkts = _make_iccp_seq(ICCPEventType.TCP_SYN)
        summary = analyze_deep(pkts)
        result = text_report.render_iccp_deep(summary, "test.pcap", show_timeline=True)
        assert "PROTOCOL TIMELINE" in result

    def test_details_hidden_by_default(self):
        pkts = _make_iccp_seq(ICCPEventType.TCP_SYN)
        summary = analyze_deep(pkts)
        result = text_report.render_iccp_deep(summary, "test.pcap")
        assert "PACKET DETAILS" not in result

    def test_details_shown_when_requested(self):
        pkts = _make_iccp_seq(ICCPEventType.TCP_SYN)
        summary = analyze_deep(pkts)
        result = text_report.render_iccp_deep(summary, "test.pcap", show_details=True)
        assert "PACKET DETAILS" in result

    def test_issues_section_present(self):
        summary = self._make_deep_summary()
        result = text_report.render_iccp_deep(summary, "test.pcap")
        assert "ISSUES BY SEVERITY" in result


class TestICCPDeepJsonReport:
    def _make_deep_summary(self):
        pkts = [
            _make_iccp(packet_number=1, timestamp_epoch=1.0,
                        event_type=ICCPEventType.ACSE_AARQ,
                        src_ip="10.0.0.1", dst_ip="10.0.0.2",
                        is_association_request=True),
            _make_iccp(packet_number=2, timestamp_epoch=1.5,
                        event_type=ICCPEventType.ACSE_AARE,
                        src_ip="10.0.0.2", dst_ip="10.0.0.1",
                        is_association_response=True, is_association_accepted=True),
        ]
        return analyze_deep(pkts)

    def test_renders_valid_json(self):
        summary = self._make_deep_summary()
        result = json_report.render_iccp_deep(summary, "test.pcap")
        data = json.loads(result)
        assert isinstance(data, dict)

    def test_protocol_field(self):
        summary = self._make_deep_summary()
        data = json.loads(json_report.render_iccp_deep(summary, "test.pcap"))
        assert data["protocol"] == "ICCP/TASE.2"

    def test_has_statistics_key(self):
        summary = self._make_deep_summary()
        data = json.loads(json_report.render_iccp_deep(summary, "test.pcap"))
        assert "statistics" in data
        assert "total_packets" in data["statistics"]

    def test_has_events_key(self):
        summary = self._make_deep_summary()
        data = json.loads(json_report.render_iccp_deep(summary, "test.pcap"))
        assert "events" in data
        assert isinstance(data["events"], list)

    def test_has_associations_key(self):
        summary = self._make_deep_summary()
        data = json.loads(json_report.render_iccp_deep(summary, "test.pcap"))
        assert "associations" in data
        assert len(data["associations"]) == 1
        assoc = data["associations"][0]
        assert assoc["src_ip"] == "10.0.0.1"
        assert assoc["accepted"] is True
        assert assoc["response_delay_ms"] == pytest.approx(500, abs=1)

    def test_has_timeline_key(self):
        summary = self._make_deep_summary()
        data = json.loads(json_report.render_iccp_deep(summary, "test.pcap"))
        assert "timeline" in data

    def test_has_issues_and_findings_keys(self):
        summary = self._make_deep_summary()
        data = json.loads(json_report.render_iccp_deep(summary, "test.pcap"))
        assert "issues" in data
        assert "findings" in data

    def test_event_dict_has_required_fields(self):
        summary = self._make_deep_summary()
        data = json.loads(json_report.render_iccp_deep(summary, "test.pcap"))
        if data["events"]:
            ev = data["events"][0]
            assert "packet_number" in ev
            assert "event_type" in ev
            assert "src_ip" in ev


class TestICCPDeepHtmlReport:
    def _make_deep_summary(self):
        pkts = [
            _make_iccp(packet_number=1, timestamp_epoch=1.0,
                        event_type=ICCPEventType.ACSE_AARQ,
                        src_ip="10.0.0.1", dst_ip="10.0.0.2",
                        is_association_request=True),
            _make_iccp(packet_number=2, timestamp_epoch=1.5,
                        event_type=ICCPEventType.ACSE_AARE,
                        src_ip="10.0.0.2", dst_ip="10.0.0.1",
                        is_association_response=True, is_association_accepted=True),
        ]
        return analyze_deep(pkts)

    def test_renders_valid_html(self):
        from scada_analyzer.reports import html_report
        summary = self._make_deep_summary()
        result = html_report.render_iccp_deep(summary, "test.pcap")
        assert result.startswith("<!DOCTYPE html>")
        assert "</html>" in result

    def test_contains_protocol_label(self):
        from scada_analyzer.reports import html_report
        summary = self._make_deep_summary()
        result = html_report.render_iccp_deep(summary, "test.pcap")
        assert "ICCP/TASE.2" in result

    def test_contains_summary_tab(self):
        from scada_analyzer.reports import html_report
        summary = self._make_deep_summary()
        result = html_report.render_iccp_deep(summary, "test.pcap")
        assert "tab-summary" in result

    def test_contains_issues_tab(self):
        from scada_analyzer.reports import html_report
        summary = self._make_deep_summary()
        result = html_report.render_iccp_deep(summary, "test.pcap")
        assert "tab-issues" in result

    def test_contains_timing_tab(self):
        from scada_analyzer.reports import html_report
        summary = self._make_deep_summary()
        result = html_report.render_iccp_deep(summary, "test.pcap")
        assert "tab-timing" in result

    def test_timeline_tab_hidden_by_default(self):
        from scada_analyzer.reports import html_report
        summary = self._make_deep_summary()
        result = html_report.render_iccp_deep(summary, "test.pcap")
        assert "tab-timeline" not in result

    def test_timeline_tab_shown_when_requested(self):
        from scada_analyzer.reports import html_report
        pkts = _make_iccp_seq(ICCPEventType.TCP_SYN)
        summary = analyze_deep(pkts)
        result = html_report.render_iccp_deep(summary, "test.pcap", show_timeline=True)
        assert "tab-timeline" in result

    def test_packets_tab_hidden_by_default(self):
        from scada_analyzer.reports import html_report
        summary = self._make_deep_summary()
        result = html_report.render_iccp_deep(summary, "test.pcap")
        assert "tab-packets" not in result

    def test_packets_tab_shown_when_requested(self):
        from scada_analyzer.reports import html_report
        summary = self._make_deep_summary()
        result = html_report.render_iccp_deep(summary, "test.pcap", show_details=True)
        assert "tab-packets" in result

    def test_association_timing_table_present(self):
        from scada_analyzer.reports import html_report
        summary = self._make_deep_summary()
        result = html_report.render_iccp_deep(summary, "test.pcap")
        assert "Association Timing" in result
        assert "10.0.0.1" in result

    def test_light_theme(self):
        from scada_analyzer.reports import html_report
        summary = self._make_deep_summary()
        result = html_report.render_iccp_deep(summary, "test.pcap")
        assert "#f5f7fa" in result

    def test_footer_present(self):
        from scada_analyzer.reports import html_report
        summary = self._make_deep_summary()
        result = html_report.render_iccp_deep(summary, "test.pcap")
        assert "scada-analyzer" in result

    def test_xss_protection(self):
        from scada_analyzer.reports import html_report
        pkts = [_make_iccp(packet_number=1, timestamp_epoch=1.0,
                            event_type=ICCPEventType.TCP_SYN,
                            src_ip="<script>alert(1)</script>", dst_ip="10.0.0.2")]
        summary = analyze_deep(pkts)
        result = html_report.render_iccp_deep(summary, "test.pcap")
        assert "<script>alert(1)</script>" not in result


class TestICCPDeepCLI:
    def test_cli_parser_iccp_association_threshold(self):
        from scada_analyzer.cli import build_parser
        parser = build_parser()
        args = parser.parse_args([
            "analyze", "cap.pcap", "--protocol", "iccp",
            "--iccp-association-threshold-ms", "2000"
        ])
        assert args.iccp_association_threshold_ms == 2000

    def test_cli_parser_iccp_default_threshold(self):
        from scada_analyzer.cli import build_parser
        from scada_analyzer.rules.iccp_deep import DEFAULT_ASSOCIATION_THRESHOLD_MS
        parser = build_parser()
        args = parser.parse_args(["analyze", "cap.pcap", "--protocol", "iccp"])
        assert args.iccp_association_threshold_ms == DEFAULT_ASSOCIATION_THRESHOLD_MS

    def test_cli_parser_iccp_timeline_flag(self):
        from scada_analyzer.cli import build_parser
        parser = build_parser()
        args = parser.parse_args([
            "analyze", "cap.pcap", "--protocol", "iccp", "--timeline"
        ])
        assert args.timeline is True

    def test_cli_parser_iccp_details_flag(self):
        from scada_analyzer.cli import build_parser
        parser = build_parser()
        args = parser.parse_args([
            "analyze", "cap.pcap", "--protocol", "iccp", "--details"
        ])
        assert args.details is True
