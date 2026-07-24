"""Tests for the HTML report renderer."""

from __future__ import annotations

import pytest

from scada_analyzer.reports import html_report
from scada_analyzer.rules.iec104_deep import IEC104DeepSummary, TimelineEntry, TimingRecord
from scada_analyzer.rules.iec104_rules import IEC104Summary
from scada_analyzer.rules.dnp3_deep import DNP3DeepSummary, DNP3TimelineEntry, DNP3TimingRecord
from scada_analyzer.rules.dnp3_rules import DNP3Summary
from scada_analyzer.rules.engine import Issue, Severity
from scada_analyzer.parsers.iec104_events import IEC104Event, EventType
from scada_analyzer.parsers.dnp3_events import DNP3Event, DNP3EventType


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _empty_iec104_deep() -> IEC104DeepSummary:
    return IEC104DeepSummary(base=IEC104Summary())


def _empty_dnp3_deep() -> DNP3DeepSummary:
    return DNP3DeepSummary(base=DNP3Summary())


def _make_iec104_event(**kw) -> IEC104Event:
    defaults = dict(
        packet_number=1, timestamp="00:00:01.000", timestamp_epoch=1.0,
        src_ip="192.168.1.1", dst_ip="192.168.1.2",
        src_port="2404", dst_port="2404", info="",
        type_id="100", type_id_label="C_IC_NA_1",
        cot="6", cot_label="Activation",
        common_addr="1", originator_addr=None, negative=None, test=None, ioa="0",
        event_type=EventType.GI_ACT,
    )
    defaults.update(kw)
    return IEC104Event(**defaults)


def _make_dnp3_event(**kw) -> DNP3Event:
    defaults = dict(
        packet_number=1, timestamp="00:00:01.000", timestamp_epoch=1.0,
        src_ip="10.0.0.1", dst_ip="10.0.0.2",
        src_port="20000", dst_port="20000", info="",
        al_func="1", al_func_label="Read",
        dnp3_src="1", dnp3_dst="3",
        is_unsolicited=False, direction="master→outstation",
        obj_group="1", obj_variation="0",
        obj_blocks=["G1V0"], obj_index=None, obj_value=None, obj_time=None,
        iin_set_flags=[], iin_abnormal=False,
        event_type=DNP3EventType.READ,
    )
    defaults.update(kw)
    return DNP3Event(**defaults)


# ---------------------------------------------------------------------------
# IEC 104 HTML output
# ---------------------------------------------------------------------------


class TestIEC104HtmlReport:
    def test_returns_string(self):
        out = html_report.render_iec104_deep(_empty_iec104_deep(), "test.pcap")
        assert isinstance(out, str)

    def test_is_valid_html_skeleton(self):
        out = html_report.render_iec104_deep(_empty_iec104_deep(), "test.pcap")
        assert "<!DOCTYPE html>" in out
        assert "<html" in out
        assert "</html>" in out

    def test_contains_protocol_label(self):
        out = html_report.render_iec104_deep(_empty_iec104_deep(), "test.pcap")
        assert "IEC 60870-5-104" in out

    def test_contains_pcap_filename(self):
        out = html_report.render_iec104_deep(_empty_iec104_deep(), "capture.pcap")
        assert "capture.pcap" in out

    def test_no_external_resources(self):
        out = html_report.render_iec104_deep(_empty_iec104_deep(), "x.pcap")
        assert "http://" not in out
        assert "https://" not in out
        assert 'src="' not in out
        assert 'href="http' not in out

    def test_embedded_css(self):
        out = html_report.render_iec104_deep(_empty_iec104_deep(), "x.pcap")
        assert "<style>" in out

    def test_embedded_js(self):
        out = html_report.render_iec104_deep(_empty_iec104_deep(), "x.pcap")
        assert "<script>" in out

    def test_tab_ids_present(self):
        out = html_report.render_iec104_deep(_empty_iec104_deep(), "x.pcap")
        for tab_id in ("tab-summary", "tab-issues", "tab-timing", "tab-timeline", "tab-details"):
            assert tab_id in out

    def test_stat_cards_show_packet_count(self):
        summary = _empty_iec104_deep()
        summary.base.total_packets = 42
        summary.base.i_frames = 30
        out = html_report.render_iec104_deep(summary, "x.pcap")
        assert ">42<" in out
        assert ">30<" in out

    def test_issues_rendered(self):
        summary = _empty_iec104_deep()
        summary.warnings = [
            Issue(Severity.WARNING, "Test warning message", rule_id="TEST_RULE"),
            Issue(Severity.ERROR, "Test error message"),
        ]
        out = html_report.render_iec104_deep(summary, "x.pcap")
        assert "Test warning message" in out
        assert "Test error message" in out
        assert "badge-WARNING" in out
        assert "badge-ERROR" in out

    def test_xss_escaping(self):
        summary = _empty_iec104_deep()
        summary.warnings = [Issue(Severity.WARNING, "<script>alert(1)</script>")]
        out = html_report.render_iec104_deep(summary, "<evil>.pcap")
        assert "<script>alert(1)</script>" not in out
        assert "&lt;script&gt;" in out

    def test_timing_table_rendered(self):
        summary = _empty_iec104_deep()
        summary.timings = [
            TimingRecord(
                command_type="C_IC_NA_1",
                act_packet=1, act_epoch=0.0,
                con_packet=2, con_epoch=1.5,
                term_packet=5, term_epoch=10.0,
            )
        ]
        out = html_report.render_iec104_deep(summary, "x.pcap")
        assert "C_IC_NA_1" in out
        assert "1500" in out  # 1500 ms actcon delay

    def test_timing_missing_con_shown(self):
        summary = _empty_iec104_deep()
        summary.timings = [
            TimingRecord("C_SC_NA_1", act_packet=3, act_epoch=0.0,
                         con_packet=None, con_epoch=None,
                         term_packet=None, term_epoch=None)
        ]
        out = html_report.render_iec104_deep(summary, "x.pcap")
        assert "missing" in out

    def test_timeline_rendered(self):
        summary = _empty_iec104_deep()
        summary.timeline = [
            TimelineEntry(hms="00:00:01.000", flow="1.1.1.1→2.2.2.2",
                          event_label="GI_ACT", detail="CA=1")
        ]
        out = html_report.render_iec104_deep(summary, "x.pcap")
        assert "GI_ACT" in out
        assert "CA=1" in out

    def test_packet_details_rendered(self):
        summary = _empty_iec104_deep()
        summary.events = [_make_iec104_event()]
        out = html_report.render_iec104_deep(summary, "x.pcap")
        assert "C_IC_NA_1" in out
        assert "192.168.1.1" in out

    def test_packet_details_show_ioa_range_sequence_and_originator(self):
        summary = _empty_iec104_deep()
        summary.events = [_make_iec104_event(
            ioa="100",
            ioas=["100"],
            sq="1",
            numix="3",
            originator_addr="7",
        )]
        out = html_report.render_iec104_deep(summary, "x.pcap")
        assert "<th>IOA</th>" not in out
        assert "IOA Count" in out
        assert "First IOA" in out
        assert "Last IOA" in out
        assert "<th>SQ</th>" in out
        assert "<th>NumIx</th>" in out
        assert "<th>OA</th>" in out
        assert "<td>3</td>" in out
        assert "<td>100</td>" in out
        assert "<td>102</td>" in out
        assert "<td>1</td>" in out
        assert "<td>7</td>" in out

    def test_packet_details_show_negative_and_test_flags(self):
        summary = _empty_iec104_deep()
        summary.events = [_make_iec104_event(negative=True, test=False)]
        out = html_report.render_iec104_deep(summary, "x.pcap")
        assert "<th>Negative</th>" in out
        assert "<th>Test</th>" in out
        assert "<td>True</td>" in out
        assert "<td>False</td>" in out

    def test_packet_details_show_all_type_ids(self):
        summary = _empty_iec104_deep()
        summary.events = [_make_iec104_event(
            type_id="1",
            type_id_label="M_SP_NA_1",
            type_ids=["1", "30", "45"],
            type_id_labels=["M_SP_NA_1", "M_SP_TB_1", "C_SC_NA_1"],
        )]
        out = html_report.render_iec104_deep(summary, "x.pcap")
        assert "M_SP_NA_1, M_SP_TB_1, C_SC_NA_1" in out

    def test_type_id_distribution_bar(self):
        summary = _empty_iec104_deep()
        summary.base.type_id_distribution = {"100": 5, "101": 3}
        out = html_report.render_iec104_deep(summary, "x.pcap")
        assert "dist-bar" in out

    def test_top_pairs_rendered(self):
        summary = _empty_iec104_deep()
        summary.base.top_pairs = [(("10.0.0.1", "10.0.0.2"), 99)]
        out = html_report.render_iec104_deep(summary, "x.pcap")
        assert "10.0.0.1" in out
        assert "10.0.0.2" in out
        assert ">99<" in out

    def test_empty_timeline_shows_placeholder(self):
        summary = _empty_iec104_deep()
        out = html_report.render_iec104_deep(summary, "x.pcap")
        assert "No timeline entries" in out

    def test_no_issues_placeholder(self):
        out = html_report.render_iec104_deep(_empty_iec104_deep(), "x.pcap")
        assert "No issues found" in out

    def test_issue_packet_ref_shown(self):
        summary = _empty_iec104_deep()
        summary.warnings = [Issue(Severity.WARNING, "w", rule_id="R", packet_ref=77)]
        out = html_report.render_iec104_deep(summary, "x.pcap")
        assert "pkt #77" in out

    def test_rule_id_shown(self):
        summary = _empty_iec104_deep()
        summary.warnings = [Issue(Severity.ERROR, "e", rule_id="IEC104_NO_PACKETS")]
        out = html_report.render_iec104_deep(summary, "x.pcap")
        assert "IEC104_NO_PACKETS" in out

    def test_delay_warning_color_class(self):
        summary = _empty_iec104_deep()
        summary.timings = [
            TimingRecord("C_IC_NA_1", act_packet=1, act_epoch=0.0,
                         con_packet=2, con_epoch=5.0,  # 5000 ms > 3000 threshold
                         term_packet=None, term_epoch=None)
        ]
        out = html_report.render_iec104_deep(summary, "x.pcap")
        assert "delay-warn" in out


# ---------------------------------------------------------------------------
# DNP3 HTML output
# ---------------------------------------------------------------------------


class TestDNP3HtmlReport:
    def test_returns_string(self):
        out = html_report.render_dnp3_deep(_empty_dnp3_deep(), "test.pcap")
        assert isinstance(out, str)

    def test_contains_protocol_label(self):
        out = html_report.render_dnp3_deep(_empty_dnp3_deep(), "test.pcap")
        assert "DNP3" in out

    def test_no_external_resources(self):
        out = html_report.render_dnp3_deep(_empty_dnp3_deep(), "x.pcap")
        assert "http://" not in out
        assert 'src="' not in out

    def test_tab_ids_present(self):
        out = html_report.render_dnp3_deep(_empty_dnp3_deep(), "x.pcap")
        for tab_id in ("tab-summary", "tab-issues", "tab-timing", "tab-timeline", "tab-details"):
            assert tab_id in out

    def test_stat_cards_show_counts(self):
        summary = _empty_dnp3_deep()
        summary.base.total_packets = 55
        summary.base.master_to_outstation = 30
        summary.base.outstation_to_master = 25
        out = html_report.render_dnp3_deep(summary, "x.pcap")
        assert ">55<" in out
        assert ">30<" in out

    def test_issues_rendered(self):
        summary = _empty_dnp3_deep()
        summary.warnings = [Issue(Severity.ERROR, "DNP3 error", rule_id="DNP3_ABNORMAL_IIN")]
        out = html_report.render_dnp3_deep(summary, "x.pcap")
        assert "DNP3 error" in out
        assert "DNP3_ABNORMAL_IIN" in out

    def test_xss_escaping(self):
        summary = _empty_dnp3_deep()
        summary.warnings = [Issue(Severity.WARNING, '<img src=x onerror=alert(1)>')]
        out = html_report.render_dnp3_deep(summary, "x.pcap")
        assert '<img src=x onerror=alert(1)>' not in out

    def test_timing_table(self):
        summary = _empty_dnp3_deep()
        summary.timings = [
            DNP3TimingRecord(
                exchange_type="Read→Response",
                request_packet=1, request_epoch=0.0,
                response_packet=2, response_epoch=0.8,
                dnp3_src="1", dnp3_dst="3",
            )
        ]
        out = html_report.render_dnp3_deep(summary, "x.pcap")
        assert "Read→Response" in out
        assert "800" in out   # 800 ms delay

    def test_timeline_rendered(self):
        summary = _empty_dnp3_deep()
        summary.timeline = [
            DNP3TimelineEntry(hms="00:00:01.000", flow="10.0.0.1→10.0.0.2",
                              event_label="READ", detail="G1V0")
        ]
        out = html_report.render_dnp3_deep(summary, "x.pcap")
        assert "READ" in out
        assert "G1V0" in out

    def test_packet_details_rendered(self):
        summary = _empty_dnp3_deep()
        summary.events = [_make_dnp3_event()]
        out = html_report.render_dnp3_deep(summary, "x.pcap")
        assert "10.0.0.1" in out
        assert "G1V0" in out

    def test_packet_details_show_object_group_variation(self):
        summary = _empty_dnp3_deep()
        summary.events = [_make_dnp3_event(
            obj_group="2",
            obj_variation="3",
            obj_groups=["2", "32"],
            obj_variations=["3", "7"],
            obj_blocks=["0x0203", "0x2007"],
        )]
        out = html_report.render_dnp3_deep(summary, "x.pcap")
        assert "Object G/V" in out
        assert "G2/V3, G32/V7" in out

    def test_packet_details_show_timestamp_for_with_time_objects(self):
        summary = _empty_dnp3_deep()
        summary.events = [_make_dnp3_event(
            obj_group="2",
            obj_variation="2",
            obj_groups=["2"],
            obj_variations=["2"],
            obj_blocks=["0x0202"],
            obj_times=["Jul 21, 2026 10:15:30.123000000 India Standard Time"],
        )]
        out = html_report.render_dnp3_deep(summary, "x.pcap")
        assert "Object Timestamp" in out
        assert "Jul 21, 2026 10:15:30" in out

    def test_packet_details_hide_timestamp_for_non_time_objects(self):
        summary = _empty_dnp3_deep()
        summary.events = [_make_dnp3_event(
            obj_group="2",
            obj_variation="1",
            obj_groups=["2"],
            obj_variations=["1"],
            obj_blocks=["0x0201"],
            obj_times=["should not be shown"],
        )]
        out = html_report.render_dnp3_deep(summary, "x.pcap")
        assert "Object Timestamp" in out
        assert "should not be shown" not in out

    def test_iin_flag_distribution(self):
        summary = _empty_dnp3_deep()
        summary.iin_flag_counts = {"DEVICE_TROUBLE": 3, "RESTART": 1}
        out = html_report.render_dnp3_deep(summary, "x.pcap")
        assert "DEVICE_TROUBLE" in out
        assert "RESTART" in out

    def test_object_summary_capped(self):
        summary = _empty_dnp3_deep()
        # 25 entries — distribution_card caps at 30, obj summary at 20 before passing
        summary.object_summary = {f"G{i}V0": i for i in range(1, 26)}
        out = html_report.render_dnp3_deep(summary, "x.pcap")
        assert "G1V0" in out

    def test_top_pairs(self):
        summary = _empty_dnp3_deep()
        summary.base.top_pairs = [(("172.16.0.1", "172.16.0.2"), 7)]
        out = html_report.render_dnp3_deep(summary, "x.pcap")
        assert "172.16.0.1" in out
        assert ">7<" in out

    def test_unsolicited_count_in_stats(self):
        summary = _empty_dnp3_deep()
        summary.base.unsolicited_count = 8
        out = html_report.render_dnp3_deep(summary, "x.pcap")
        assert ">8<" in out

    def test_empty_timing_placeholder(self):
        out = html_report.render_dnp3_deep(_empty_dnp3_deep(), "x.pcap")
        assert "No timing data" in out


# ---------------------------------------------------------------------------
# CLI --html-report flag (smoke test via argument parser)
# ---------------------------------------------------------------------------


class TestHtmlReportCLI:
    def test_html_report_arg_accepted(self):
        from scada_analyzer.cli import build_parser
        parser = build_parser()
        args = parser.parse_args([
            "analyze", "capture.pcap",
            "--protocol", "iec104",
            "--html-report", "out.html",
        ])
        assert args.html_report == "out.html"

    def test_html_report_default_none(self):
        from scada_analyzer.cli import build_parser
        parser = build_parser()
        args = parser.parse_args(["analyze", "capture.pcap", "--protocol", "iec104"])
        assert args.html_report is None


# ---------------------------------------------------------------------------
# Light theme / professional styling assertions
# ---------------------------------------------------------------------------


class TestLightTheme:
    def _render(self):
        return html_report.render_iec104_deep(_empty_iec104_deep(), "theme.pcap")

    def test_white_background(self):
        out = self._render()
        assert "#f5f7fa" in out or "--bg" in out

    def test_blue_header_bg(self):
        out = self._render()
        assert "#1a3a6b" in out

    def test_info_badge_color(self):
        out = self._render()
        assert "#1d4ed8" in out or "badge-INFO" in out

    def test_warning_badge_color(self):
        out = self._render()
        assert "#92400e" in out or "badge-WARNING" in out

    def test_error_badge_color(self):
        out = self._render()
        assert "#991b1b" in out or "badge-ERROR" in out

    def test_critical_badge_color(self):
        out = self._render()
        assert "#6b21a8" in out or "badge-CRITICAL" in out

    def test_alternating_row_class(self):
        out = self._render()
        assert "nth-child(even)" in out or "row-alt" in out

    def test_footer_present(self):
        out = self._render()
        assert "scada-analyzer" in out
        assert "<footer" in out

    def test_no_dark_background_variable(self):
        out = self._render()
        assert "#0f1117" not in out


# ---------------------------------------------------------------------------
# Enriched Issue fields in HTML issues section
# ---------------------------------------------------------------------------


class TestEnrichedIssueFields:
    def test_recommendation_shown(self):
        summary = _empty_iec104_deep()
        summary.warnings = [Issue(
            Severity.WARNING, "High latency",
            rule_id="IEC104_DELAY_EXCEEDED",
            recommendation="Check network path latency.",
        )]
        out = html_report.render_iec104_deep(summary, "x.pcap")
        assert "Check network path latency" in out

    def test_timestamp_shown(self):
        summary = _empty_iec104_deep()
        summary.warnings = [Issue(
            Severity.WARNING, "ActCon missing",
            rule_id="IEC104_ACT_NO_CONFIRM",
            timestamp="00:01:23.456",
        )]
        out = html_report.render_iec104_deep(summary, "x.pcap")
        assert "00:01:23.456" in out

    def test_conversation_shown(self):
        summary = _empty_iec104_deep()
        summary.warnings = [Issue(
            Severity.ERROR, "Abort detected",
            rule_id="ICCP_ABORT",
            conversation="10.0.0.1:102 → 10.0.0.2:102",
        )]
        out = html_report.render_iec104_deep(summary, "x.pcap")
        assert "10.0.0.1:102" in out

    def test_title_shown_as_heading(self):
        summary = _empty_iec104_deep()
        summary.warnings = [Issue(
            Severity.WARNING, "Full message text",
            title="Short Title",
            rule_id="R1",
        )]
        out = html_report.render_iec104_deep(summary, "x.pcap")
        assert "Short Title" in out

    def test_dnp3_recommendation_shown(self):
        summary = _empty_dnp3_deep()
        summary.warnings = [Issue(
            Severity.WARNING, "Unsolicited not confirmed",
            rule_id="DNP3_UNSOL_NOT_CONFIRMED",
            recommendation="Ensure master sends Confirm within timeout.",
        )]
        out = html_report.render_dnp3_deep(summary, "x.pcap")
        assert "Ensure master sends Confirm" in out


# ---------------------------------------------------------------------------
# IEC 101 HTML renderer
# ---------------------------------------------------------------------------


class TestIEC101HtmlReport:
    def _make_summary(self):
        from scada_analyzer.rules.iec101_rules import IEC101Summary
        s = IEC101Summary()
        s.total_packets = 20
        s.master_to_slave = 10
        s.slave_to_master = 10
        s.interrogation_count = 2
        s.counter_interrogation_count = 0
        s.control_count = 1
        s.negative_ack_count = 0
        s.link_state_count = 3
        s.type_id_distribution = {"100": 2}
        s.cot_distribution = {"6": 2}
        s.link_addr_set = {"1", "2"}
        s.top_pairs = [(("192.168.1.1", "192.168.1.2"), 10)]
        return s

    def test_returns_string(self):
        out = html_report.render_iec101(self._make_summary(), "test.pcap")
        assert isinstance(out, str)

    def test_is_html(self):
        out = html_report.render_iec101(self._make_summary(), "test.pcap")
        assert "<!DOCTYPE html>" in out
        assert "</html>" in out

    def test_protocol_label(self):
        out = html_report.render_iec101(self._make_summary(), "test.pcap")
        assert "IEC 60870-5-101" in out

    def test_pcap_filename(self):
        out = html_report.render_iec101(self._make_summary(), "serial.pcap")
        assert "serial.pcap" in out

    def test_footer(self):
        out = html_report.render_iec101(self._make_summary(), "x.pcap")
        assert "scada-analyzer" in out

    def test_no_external_resources(self):
        out = html_report.render_iec101(self._make_summary(), "x.pcap")
        assert "http://" not in out
        assert 'src="' not in out

    def test_stat_cards_count(self):
        out = html_report.render_iec101(self._make_summary(), "x.pcap")
        assert ">20<" in out

    def test_link_addresses(self):
        out = html_report.render_iec101(self._make_summary(), "x.pcap")
        assert "Link Address" in out or "1" in out

    def test_issues_tab(self):
        out = html_report.render_iec101(self._make_summary(), "x.pcap")
        assert "tab-issues" in out

    def test_no_issues_placeholder(self):
        out = html_report.render_iec101(self._make_summary(), "x.pcap")
        assert "No issues found" in out

    def test_issues_rendered(self):
        s = self._make_summary()
        s.findings = [Issue(Severity.WARNING, "Link reset detected", rule_id="IEC101_LINK_RESET")]
        out = html_report.render_iec101(s, "x.pcap")
        assert "Link reset detected" in out
        assert "badge-WARNING" in out

    def test_xss_escaping(self):
        s = self._make_summary()
        out = html_report.render_iec101(s, "<evil>.pcap")
        assert "<evil>" not in out
        assert "&lt;evil&gt;" in out

    def test_top_pairs(self):
        out = html_report.render_iec101(self._make_summary(), "x.pcap")
        assert "192.168.1.1" in out

    def test_type_id_distribution_bar(self):
        out = html_report.render_iec101(self._make_summary(), "x.pcap")
        assert "dist-bar" in out


# ---------------------------------------------------------------------------
# ICCP HTML renderer
# ---------------------------------------------------------------------------


class TestICCPHtmlReport:
    def _make_summary(self):
        from scada_analyzer.rules.iccp_rules import ICCPSummary
        s = ICCPSummary()
        s.total_packets = 50
        s.tcp_syn_count = 3
        s.tcp_fin_count = 2
        s.tcp_rst_count = 1
        s.cotp_cr_count = 2
        s.cotp_cc_count = 2
        s.cotp_dr_count = 0
        s.acse_aarq_count = 2
        s.acse_aare_count = 2
        s.acse_accepted_count = 2
        s.acse_rejected_count = 0
        s.acse_rlrq_count = 1
        s.acse_rlre_count = 1
        s.acse_abrt_count = 0
        s.mms_initiate_req_count = 2
        s.mms_initiate_rsp_count = 2
        s.mms_confirmed_req_count = 10
        s.mms_confirmed_rsp_count = 10
        s.mms_confirmed_err_count = 0
        s.mms_reject_count = 0
        s.mms_conclude_count = 1
        s.event_type_counts = {"TCP_SYN": 3, "ACSE_AARQ": 2}
        s.mms_service_counts = {"read": 8}
        s.top_pairs = [(("10.0.0.1", "10.0.0.2"), 30)]
        return s

    def test_returns_string(self):
        out = html_report.render_iccp(self._make_summary(), "test.pcap")
        assert isinstance(out, str)

    def test_is_html(self):
        out = html_report.render_iccp(self._make_summary(), "x.pcap")
        assert "<!DOCTYPE html>" in out
        assert "</html>" in out

    def test_protocol_label(self):
        out = html_report.render_iccp(self._make_summary(), "x.pcap")
        assert "ICCP" in out or "TASE" in out

    def test_pcap_filename(self):
        out = html_report.render_iccp(self._make_summary(), "iccp_capture.pcap")
        assert "iccp_capture.pcap" in out

    def test_footer(self):
        out = html_report.render_iccp(self._make_summary(), "x.pcap")
        assert "scada-analyzer" in out

    def test_no_external_resources(self):
        out = html_report.render_iccp(self._make_summary(), "x.pcap")
        assert "http://" not in out
        assert 'src="' not in out

    def test_stat_cards_count(self):
        out = html_report.render_iccp(self._make_summary(), "x.pcap")
        assert ">50<" in out

    def test_event_distribution(self):
        out = html_report.render_iccp(self._make_summary(), "x.pcap")
        assert "TCP_SYN" in out

    def test_mms_service_distribution(self):
        out = html_report.render_iccp(self._make_summary(), "x.pcap")
        assert "read" in out

    def test_top_pairs(self):
        out = html_report.render_iccp(self._make_summary(), "x.pcap")
        assert "10.0.0.1" in out

    def test_no_issues_placeholder(self):
        out = html_report.render_iccp(self._make_summary(), "x.pcap")
        assert "No issues found" in out

    def test_issues_rendered(self):
        s = self._make_summary()
        s.findings = [Issue(Severity.ERROR, "ACSE abort detected", rule_id="ICCP_ABORT_DETECTED")]
        out = html_report.render_iccp(s, "x.pcap")
        assert "ACSE abort detected" in out
        assert "badge-ERROR" in out

    def test_xss_escaping(self):
        s = self._make_summary()
        s.findings = [Issue(Severity.WARNING, '<script>xss()</script>')]
        out = html_report.render_iccp(s, "x.pcap")
        assert "<script>xss()</script>" not in out
        assert "&lt;script&gt;" in out

    def test_rst_count_shown(self):
        out = html_report.render_iccp(self._make_summary(), "x.pcap")
        assert ">1<" in out  # tcp_rst_count=1


# ---------------------------------------------------------------------------
# CLI --html-report works for iec101 and iccp protocols
# ---------------------------------------------------------------------------


class TestHtmlReportCLIProtocols:
    def test_iec101_arg_accepted(self):
        from scada_analyzer.cli import build_parser
        parser = build_parser()
        args = parser.parse_args([
            "analyze", "capture.pcap",
            "--protocol", "iec101",
            "--html-report", "out.html",
        ])
        assert args.html_report == "out.html"

    def test_iccp_arg_accepted(self):
        from scada_analyzer.cli import build_parser
        parser = build_parser()
        args = parser.parse_args([
            "analyze", "capture.pcap",
            "--protocol", "iccp",
            "--html-report", "out.html",
        ])
        assert args.html_report == "out.html"
