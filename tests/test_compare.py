"""Tests for scada_analyzer.compare and compare report renderers."""

from __future__ import annotations

import json
import pytest
from unittest.mock import MagicMock, patch


# ---------------------------------------------------------------------------
# Helpers to build fake deep summaries
# ---------------------------------------------------------------------------

def _issue(code: str, severity: str = "WARNING"):
    iss = MagicMock()
    iss.code = code
    iss.severity = severity
    return iss


def _make_iec104_deep(
    total_packets=100,
    i_frames=80,
    s_frames=10,
    u_frames=10,
    interrogations=5,
    controls=3,
    findings=None,
    warnings=None,
    timings=None,
    events=None,
    timeline=None,
    top_pairs=None,
):
    base = MagicMock()
    base.total_packets = total_packets
    base.i_frames = i_frames
    base.s_frames = s_frames
    base.u_frames = u_frames
    base.interrogation_count = interrogations
    base.control_count = controls
    base.findings = findings or []
    base.top_pairs = top_pairs or []
    d = MagicMock()
    d.base = base
    d.warnings = warnings or []
    d.timings = timings or []
    d.events = events or []
    d.timeline = timeline or []
    return d


def _make_dnp3_deep(
    total_packets=50,
    unsolicited=2,
    control=1,
    m2o=25,
    o2m=25,
    findings=None,
    warnings=None,
    timings=None,
    events=None,
    top_pairs=None,
):
    base = MagicMock()
    base.total_packets = total_packets
    base.unsolicited_count = unsolicited
    base.control_count = control
    base.master_to_outstation = m2o
    base.outstation_to_master = o2m
    base.findings = findings or []
    base.top_pairs = top_pairs or []
    d = MagicMock()
    d.base = base
    d.warnings = warnings or []
    d.timings = timings or []
    d.events = events or []
    d.timeline = []
    d.iin_flag_counts = {}
    return d


def _make_iec101_deep(
    total_packets=40,
    interrogation=3,
    counter_interrogation=0,
    control=2,
    negative_ack=0,
    link_state=5,
    m2s=20,
    s2m=20,
    findings=None,
    warnings=None,
):
    base = MagicMock()
    base.total_packets = total_packets
    base.interrogation_count = interrogation
    base.counter_interrogation_count = counter_interrogation
    base.control_count = control
    base.negative_ack_count = negative_ack
    base.link_state_count = link_state
    base.master_to_slave = m2s
    base.slave_to_master = s2m
    base.findings = findings or []
    base.top_pairs = []
    d = MagicMock()
    d.base = base
    d.warnings = warnings or []
    d.timings = []
    d.events = []
    d.timeline = []
    return d


def _make_iccp_deep(
    total_packets=30,
    acse_accepted=2,
    acse_abrt=0,
    acse_rejected=0,
    mms_req=10,
    mms_rsp=10,
    mms_err=0,
    mms_reject=0,
    mms_conclude=0,
    findings=None,
    warnings=None,
):
    base = MagicMock()
    base.total_packets = total_packets
    base.acse_accepted_count = acse_accepted
    base.acse_abrt_count = acse_abrt
    base.acse_rejected_count = acse_rejected
    base.mms_confirmed_req_count = mms_req
    base.mms_confirmed_rsp_count = mms_rsp
    base.mms_confirmed_err_count = mms_err
    base.mms_reject_count = mms_reject
    base.mms_conclude_count = mms_conclude
    base.findings = findings or []
    base.top_pairs = []
    d = MagicMock()
    d.base = base
    d.warnings = warnings or []
    d.associations = []
    d.events = []
    d.timeline = []
    return d


# ---------------------------------------------------------------------------
# compare.py unit tests
# ---------------------------------------------------------------------------

class TestDeltaHelpers:
    def test_delta_basic(self):
        from scada_analyzer.compare import _delta
        assert _delta(10, 15) == 5
        assert _delta(15, 10) == -5

    def test_delta_none_when_either_none(self):
        from scada_analyzer.compare import _delta
        assert _delta(None, 5) is None
        assert _delta(5, None) is None

    def test_pct_basic(self):
        from scada_analyzer.compare import _pct
        assert _pct(100, 150) == pytest.approx(50.0)
        assert _pct(100, 50) == pytest.approx(-50.0)

    def test_pct_zero_denominator(self):
        from scada_analyzer.compare import _pct
        assert _pct(0, 5) is None


class TestDelayStats:
    def test_empty(self):
        from scada_analyzer.compare import _delay_stats
        s = _delay_stats([])
        assert s.count == 0
        assert s.avg_ms is None

    def test_single(self):
        from scada_analyzer.compare import _delay_stats
        s = _delay_stats([100.0])
        assert s.count == 1
        assert s.avg_ms == pytest.approx(100.0)
        assert s.max_ms == pytest.approx(100.0)

    def test_multiple(self):
        from scada_analyzer.compare import _delay_stats
        s = _delay_stats([10.0, 20.0, 30.0, 40.0, 50.0])
        assert s.avg_ms == pytest.approx(30.0)
        assert s.max_ms == pytest.approx(50.0)


class TestIssueDiff:
    def test_new_in_b(self):
        from scada_analyzer.compare import _diff_issues
        a = [_issue("A"), _issue("B")]
        b = [_issue("B"), _issue("C")]
        diff = _diff_issues(a, b)
        assert diff.new_in_b == ["C"]
        assert diff.resolved_in_b == ["A"]
        assert diff.unchanged == ["B"]

    def test_all_same(self):
        from scada_analyzer.compare import _diff_issues
        issues = [_issue("X"), _issue("Y")]
        diff = _diff_issues(issues, issues)
        assert diff.new_in_b == []
        assert diff.resolved_in_b == []
        assert sorted(diff.unchanged) == ["X", "Y"]

    def test_empty(self):
        from scada_analyzer.compare import _diff_issues
        diff = _diff_issues([], [])
        assert diff.new_in_b == []
        assert diff.resolved_in_b == []


class TestMetricRow:
    def test_increased_flag(self):
        from scada_analyzer.compare import _metric
        m = _metric("test", 10, 20)
        assert m.flag == "increased"
        assert m.delta == 10

    def test_decreased_flag(self):
        from scada_analyzer.compare import _metric
        m = _metric("test", 20, 10)
        assert m.flag == "decreased"
        assert m.delta == -10

    def test_zero_delta(self):
        from scada_analyzer.compare import _metric
        m = _metric("test", 10, 10)
        assert m.flag == ""
        assert m.delta == 0


class TestConversations:
    def test_basic(self):
        from scada_analyzer.compare import _compare_conversations
        pairs_a = [(("1.1.1.1", "2.2.2.2"), 10)]
        pairs_b = [(("1.1.1.1", "2.2.2.2"), 15), (("3.3.3.3", "4.4.4.4"), 5)]
        rows = _compare_conversations(pairs_a, pairs_b)
        assert len(rows) == 2
        existing = next(r for r in rows if "1.1.1.1" in r.pair)
        assert existing.count_a == 10
        assert existing.count_b == 15
        assert existing.delta == 5

    def test_new_pair(self):
        from scada_analyzer.compare import _compare_conversations
        rows = _compare_conversations([], [(("1.1.1.1", "2.2.2.2"), 7)])
        assert len(rows) == 1
        assert rows[0].count_a == 0
        assert rows[0].count_b == 7


# ---------------------------------------------------------------------------
# Protocol-specific compare functions
# ---------------------------------------------------------------------------

class TestCompareIEC104:
    def test_returns_result(self):
        from scada_analyzer.compare import compare_iec104
        r = compare_iec104(_make_iec104_deep(), _make_iec104_deep(), "a.pcap", "b.pcap")
        assert r.protocol == "IEC 60870-5-104"
        assert len(r.metrics) > 0

    def test_no_traffic_flagged(self):
        from scada_analyzer.compare import compare_iec104
        r = compare_iec104(_make_iec104_deep(total_packets=0), _make_iec104_deep(), "a.pcap", "b.pcap")
        assert r.no_traffic_a is True
        assert r.no_traffic_b is False

    def test_issue_diff_populated(self):
        from scada_analyzer.compare import compare_iec104
        da = _make_iec104_deep(findings=[_issue("OLD")])
        db = _make_iec104_deep(findings=[_issue("NEW")])
        r = compare_iec104(da, db, "a.pcap", "b.pcap")
        assert "NEW" in r.issue_diff.new_in_b
        assert "OLD" in r.issue_diff.resolved_in_b

    def test_delay_comparison_present(self):
        from scada_analyzer.compare import compare_iec104

        def _timing(delay_ms):
            t = MagicMock()
            t.actcon_delay_ms = delay_ms
            return t

        da = _make_iec104_deep(timings=[_timing(100.0), _timing(200.0)])
        db = _make_iec104_deep(timings=[_timing(300.0), _timing(400.0)])
        r = compare_iec104(da, db, "a.pcap", "b.pcap")
        assert r.delay_comparison is not None
        assert r.delay_comparison.stats_a.count == 2
        assert r.delay_comparison.stats_b.count == 2
        assert r.delay_comparison.flag == "increased"


class TestCompareDNP3:
    def test_returns_result(self):
        from scada_analyzer.compare import compare_dnp3
        r = compare_dnp3(_make_dnp3_deep(), _make_dnp3_deep(), "a.pcap", "b.pcap")
        assert r.protocol == "DNP3"

    def test_iin_flags_in_metrics(self):
        from scada_analyzer.compare import compare_dnp3
        da = _make_dnp3_deep()
        db = _make_dnp3_deep()
        da.iin_flag_counts = {"DEVICE_RESTART": 2}
        db.iin_flag_counts = {"DEVICE_RESTART": 5}
        r = compare_dnp3(da, db, "a.pcap", "b.pcap")
        names = [m.name for m in r.metrics]
        assert any("DEVICE_RESTART" in n for n in names)

    def test_no_traffic_both(self):
        from scada_analyzer.compare import compare_dnp3
        r = compare_dnp3(
            _make_dnp3_deep(total_packets=0),
            _make_dnp3_deep(total_packets=0),
            "a.pcap", "b.pcap",
        )
        assert r.no_traffic_a and r.no_traffic_b


class TestCompareIEC101:
    def test_returns_result(self):
        from scada_analyzer.compare import compare_iec101
        r = compare_iec101(_make_iec101_deep(), _make_iec101_deep(), "a.pcap", "b.pcap")
        assert r.protocol == "IEC 60870-5-101"
        assert any(m.name == "Negative ACKs" for m in r.metrics)


class TestCompareICCP:
    def test_returns_result(self):
        from scada_analyzer.compare import compare_iccp
        r = compare_iccp(_make_iccp_deep(), _make_iccp_deep(), "a.pcap", "b.pcap")
        assert r.protocol == "ICCP/TASE.2"
        assert any(m.name == "ACSE aborted" for m in r.metrics)

    def test_abort_increase_detected(self):
        from scada_analyzer.compare import compare_iccp
        r = compare_iccp(
            _make_iccp_deep(acse_abrt=0),
            _make_iccp_deep(acse_abrt=3),
            "a.pcap", "b.pcap",
        )
        abrt_row = next(m for m in r.metrics if m.name == "ACSE aborted")
        assert abrt_row.flag == "increased"


class TestCompareDispatch:
    def test_valid_protocols(self):
        from scada_analyzer.compare import compare
        for proto, factory in [
            ("iec104", _make_iec104_deep),
            ("dnp3",   _make_dnp3_deep),
            ("iec101", _make_iec101_deep),
            ("iccp",   _make_iccp_deep),
        ]:
            r = compare(proto, factory(), factory(), "a.pcap", "b.pcap")
            assert r.pcap_a == "a.pcap"

    def test_unknown_protocol_raises(self):
        from scada_analyzer.compare import compare
        with pytest.raises(ValueError, match="Unknown protocol"):
            compare("modbus", MagicMock(), MagicMock(), "a.pcap", "b.pcap")


# ---------------------------------------------------------------------------
# Text report
# ---------------------------------------------------------------------------

class TestCompareTextReport:
    def _result(self, **kwargs):
        from scada_analyzer.compare import compare_iec104
        da = _make_iec104_deep(**kwargs.get("a", {}))
        db = _make_iec104_deep(**kwargs.get("b", {}))
        return compare_iec104(da, db, "a.pcap", "b.pcap")

    def test_returns_string(self):
        from scada_analyzer.reports.compare_text import render
        txt = render(self._result())
        assert isinstance(txt, str)
        assert len(txt) > 0

    def test_header_present(self):
        from scada_analyzer.reports.compare_text import render
        txt = render(self._result())
        assert "COMPARISON" in txt
        assert "a.pcap" in txt
        assert "b.pcap" in txt

    def test_metrics_table(self):
        from scada_analyzer.reports.compare_text import render
        txt = render(self._result())
        assert "Total packets" in txt
        assert "I-frames" in txt

    def test_new_issues_shown(self):
        from scada_analyzer.reports.compare_text import render
        from scada_analyzer.compare import compare_iec104
        da = _make_iec104_deep(findings=[_issue("OLD_CODE")])
        db = _make_iec104_deep(findings=[_issue("NEW_CODE")])
        txt = render(compare_iec104(da, db, "a.pcap", "b.pcap"))
        assert "NEW_CODE" in txt
        assert "OLD_CODE" in txt

    def test_no_traffic_warning(self):
        from scada_analyzer.reports.compare_text import render
        from scada_analyzer.compare import compare_iec104
        da = _make_iec104_deep(total_packets=0)
        txt = render(compare_iec104(da, _make_iec104_deep(), "a.pcap", "b.pcap"))
        assert "NO" in txt or "no" in txt.lower()

    def test_delay_section(self):
        from scada_analyzer.reports.compare_text import render

        def _timing(v):
            t = MagicMock()
            t.actcon_delay_ms = v
            return t

        from scada_analyzer.compare import compare_iec104
        da = _make_iec104_deep(timings=[_timing(100.0)])
        db = _make_iec104_deep(timings=[_timing(200.0)])
        txt = render(compare_iec104(da, db, "a.pcap", "b.pcap"))
        assert "DELAYS" in txt or "Delay" in txt


# ---------------------------------------------------------------------------
# JSON report
# ---------------------------------------------------------------------------

class TestCompareJsonReport:
    def _result(self):
        from scada_analyzer.compare import compare_iec104
        return compare_iec104(_make_iec104_deep(), _make_iec104_deep(), "a.pcap", "b.pcap")

    def test_valid_json(self):
        from scada_analyzer.reports.compare_json import render
        data = json.loads(render(self._result()))
        assert isinstance(data, dict)

    def test_top_level_keys(self):
        from scada_analyzer.reports.compare_json import render
        data = json.loads(render(self._result()))
        for key in ("protocol", "pcap_a", "pcap_b", "metrics", "issues",
                    "delay_comparison", "conversations"):
            assert key in data, f"missing key: {key}"

    def test_metrics_list(self):
        from scada_analyzer.reports.compare_json import render
        data = json.loads(render(self._result()))
        assert isinstance(data["metrics"], list)
        assert all("name" in m and "value_a" in m and "value_b" in m for m in data["metrics"])

    def test_issues_structure(self):
        from scada_analyzer.reports.compare_json import render
        data = json.loads(render(self._result()))
        iss = data["issues"]
        assert "count_a" in iss and "count_b" in iss
        assert "new_in_b" in iss and "resolved_in_b" in iss

    def test_no_traffic_flags(self):
        from scada_analyzer.reports.compare_json import render
        from scada_analyzer.compare import compare_iec104
        r = compare_iec104(_make_iec104_deep(total_packets=0), _make_iec104_deep(), "a.pcap", "b.pcap")
        data = json.loads(render(r))
        assert data["no_traffic_a"] is True
        assert data["no_traffic_b"] is False

    def test_delay_comparison_null_when_no_timings(self):
        from scada_analyzer.reports.compare_json import render
        data = json.loads(render(self._result()))
        # delay_comparison key present; stats may show count=0
        if data["delay_comparison"] is not None:
            assert data["delay_comparison"]["a"]["count"] == 0


# ---------------------------------------------------------------------------
# HTML report
# ---------------------------------------------------------------------------

class TestCompareHtmlReport:
    def _result(self):
        from scada_analyzer.compare import compare_iec104
        return compare_iec104(_make_iec104_deep(), _make_iec104_deep(), "a.pcap", "b.pcap")

    def test_returns_string(self):
        from scada_analyzer.reports.compare_html import render
        html = render(self._result())
        assert isinstance(html, str)
        assert html.startswith("<!DOCTYPE html>")

    def test_contains_protocol(self):
        from scada_analyzer.reports.compare_html import render
        html = render(self._result())
        assert "IEC 60870-5-104" in html

    def test_contains_tabs(self):
        from scada_analyzer.reports.compare_html import render
        html = render(self._result())
        assert "tab-overview" in html
        assert "tab-metrics" in html
        assert "tab-issues" in html
        assert "tab-delays" in html
        assert "tab-conversations" in html

    def test_issue_diff_rendered(self):
        from scada_analyzer.reports.compare_html import render
        from scada_analyzer.compare import compare_iec104
        da = _make_iec104_deep(findings=[_issue("ISSUE_A")])
        db = _make_iec104_deep(findings=[_issue("ISSUE_B")])
        html = render(compare_iec104(da, db, "a.pcap", "b.pcap"))
        assert "ISSUE_A" in html
        assert "ISSUE_B" in html

    def test_no_traffic_banner(self):
        from scada_analyzer.reports.compare_html import render
        from scada_analyzer.compare import compare_iec104
        r = compare_iec104(_make_iec104_deep(total_packets=0), _make_iec104_deep(), "a.pcap", "b.pcap")
        html = render(r)
        assert "No" in html and "traffic" in html.lower()

    def test_increased_badge_present(self):
        from scada_analyzer.reports.compare_html import render
        from scada_analyzer.compare import compare_iec104
        r = compare_iec104(
            _make_iec104_deep(total_packets=50),
            _make_iec104_deep(total_packets=100),
            "a.pcap", "b.pcap",
        )
        html = render(r)
        assert "increased" in html or "▲" in html


# ---------------------------------------------------------------------------
# CLI parser
# ---------------------------------------------------------------------------

class TestCompareCLIParser:
    def test_compare_subcommand_parsed(self):
        from scada_analyzer.cli import build_parser
        parser = build_parser()
        args = parser.parse_args(["compare", "a.pcap", "b.pcap", "--protocol", "iec104"])
        assert args.command == "compare"
        assert args.pcap_a == "a.pcap"
        assert args.pcap_b == "b.pcap"
        assert args.protocol == "iec104"

    def test_json_flag(self):
        from scada_analyzer.cli import build_parser
        parser = build_parser()
        args = parser.parse_args(["compare", "a.pcap", "b.pcap", "--protocol", "dnp3", "--json"])
        assert args.output_json is True

    def test_html_report_flag(self):
        from scada_analyzer.cli import build_parser
        parser = build_parser()
        args = parser.parse_args(["compare", "a.pcap", "b.pcap",
                                   "--protocol", "iec104", "--html-report", "out.html"])
        assert args.html_report == "out.html"

    def test_decode_flag(self):
        from scada_analyzer.cli import build_parser
        parser = build_parser()
        args = parser.parse_args(["compare", "a.pcap", "b.pcap", "--protocol", "iec104",
                                   "--decode", "tcp.port==23377,iec60870_104"])
        assert args.decode == ["tcp.port==23377,iec60870_104"]

    def test_all_protocols_accepted(self):
        from scada_analyzer.cli import build_parser
        parser = build_parser()
        for proto in ("iec104", "dnp3", "iec101", "iccp"):
            args = parser.parse_args(["compare", "a.pcap", "b.pcap", "--protocol", proto])
            assert args.protocol == proto

    def test_missing_protocol_fails(self):
        from scada_analyzer.cli import build_parser
        parser = build_parser()
        with pytest.raises(SystemExit):
            parser.parse_args(["compare", "a.pcap", "b.pcap"])


# ---------------------------------------------------------------------------
# cmd_compare integration (mocked tshark)
# ---------------------------------------------------------------------------

class TestCmdCompare:
    def _args(self, protocol="iec104", output_json=False, html_report=None):
        from scada_analyzer.cli import build_parser
        argv = ["compare", "a.pcap", "b.pcap", "--protocol", protocol]
        if output_json:
            argv.append("--json")
        if html_report:
            argv += ["--html-report", html_report]
        return build_parser().parse_args(argv)

    def test_missing_file_returns_2(self, tmp_path):
        from scada_analyzer.cli import cmd_compare
        args = self._args()
        args.pcap_a = str(tmp_path / "nonexistent_a.pcap")
        args.pcap_b = str(tmp_path / "nonexistent_b.pcap")
        with patch("scada_analyzer.cli.tshark_runner.check_tshark"):
            rc = cmd_compare(args)
        assert rc == 2

    def test_successful_text_output(self, tmp_path, capsys):
        from scada_analyzer.cli import cmd_compare

        pcap_a = tmp_path / "a.pcap"
        pcap_b = tmp_path / "b.pcap"
        pcap_a.write_bytes(b"")
        pcap_b.write_bytes(b"")

        args = self._args()
        args.pcap_a = str(pcap_a)
        args.pcap_b = str(pcap_b)

        with patch("scada_analyzer.cli.tshark_runner.check_tshark"), \
             patch("scada_analyzer.cli._deep_analyze",
                   return_value=_make_iec104_deep()) as mock_da:
            rc = cmd_compare(args)

        assert rc == 0
        assert mock_da.call_count == 2
        captured = capsys.readouterr()
        assert "COMPARISON" in captured.out

    def test_json_output(self, tmp_path, capsys):
        from scada_analyzer.cli import cmd_compare

        pcap_a = tmp_path / "a.pcap"
        pcap_b = tmp_path / "b.pcap"
        pcap_a.write_bytes(b"")
        pcap_b.write_bytes(b"")

        args = self._args(output_json=True)
        args.pcap_a = str(pcap_a)
        args.pcap_b = str(pcap_b)

        with patch("scada_analyzer.cli.tshark_runner.check_tshark"), \
             patch("scada_analyzer.cli._deep_analyze",
                   return_value=_make_iec104_deep()):
            rc = cmd_compare(args)

        assert rc == 0
        data = json.loads(capsys.readouterr().out)
        assert data["protocol"] == "IEC 60870-5-104"

    def test_html_report_written(self, tmp_path, capsys):
        from scada_analyzer.cli import cmd_compare

        pcap_a = tmp_path / "a.pcap"
        pcap_b = tmp_path / "b.pcap"
        pcap_a.write_bytes(b"")
        pcap_b.write_bytes(b"")
        out_html = tmp_path / "compare.html"

        args = self._args(html_report=str(out_html))
        args.pcap_a = str(pcap_a)
        args.pcap_b = str(pcap_b)

        with patch("scada_analyzer.cli.tshark_runner.check_tshark"), \
             patch("scada_analyzer.cli._deep_analyze",
                   return_value=_make_iec104_deep()):
            rc = cmd_compare(args)

        assert rc == 0
        assert out_html.exists()
        assert "<!DOCTYPE html>" in out_html.read_text()

    def test_deep_analyze_error_returns_1(self, tmp_path, capsys):
        from scada_analyzer.cli import cmd_compare

        pcap_a = tmp_path / "a.pcap"
        pcap_b = tmp_path / "b.pcap"
        pcap_a.write_bytes(b"")
        pcap_b.write_bytes(b"")

        args = self._args()
        args.pcap_a = str(pcap_a)
        args.pcap_b = str(pcap_b)

        with patch("scada_analyzer.cli.tshark_runner.check_tshark"), \
             patch("scada_analyzer.cli._deep_analyze",
                   side_effect=RuntimeError("tshark failed")):
            rc = cmd_compare(args)

        assert rc == 1
