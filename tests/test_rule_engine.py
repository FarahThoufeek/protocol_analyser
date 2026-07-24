"""Tests for the generic rule engine (engine.py) and all protocol rule classes."""

from __future__ import annotations

import pytest

from scada_analyzer.rules.engine import (
    Finding,
    Issue,
    Rule,
    RuleContext,
    RuleEngine,
    RuleResult,
    Severity,
)


# ---------------------------------------------------------------------------
# Severity ordering
# ---------------------------------------------------------------------------


class TestSeverityOrdering:
    def test_info_lt_warning(self):
        assert Severity.INFO < Severity.WARNING

    def test_warning_lt_error(self):
        assert Severity.WARNING < Severity.ERROR

    def test_error_lt_critical(self):
        assert Severity.ERROR < Severity.CRITICAL

    def test_ge_same(self):
        assert Severity.WARNING >= Severity.WARNING

    def test_le_same(self):
        assert Severity.ERROR <= Severity.ERROR

    def test_max_severities(self):
        severities = [Severity.INFO, Severity.ERROR, Severity.WARNING]
        assert max(severities) == Severity.ERROR

    def test_str_comparison(self):
        # Severity inherits str — should compare equal to its string value
        assert Severity.WARNING == "WARNING"
        assert Severity.ERROR == "ERROR"


# ---------------------------------------------------------------------------
# Issue / Finding backward compatibility
# ---------------------------------------------------------------------------


class TestIssue:
    def test_positional_two_args(self):
        issue = Issue("WARNING", "Something went wrong")
        assert issue.severity == Severity.WARNING
        assert issue.message == "Something went wrong"
        assert issue.detail is None

    def test_positional_three_args(self):
        issue = Issue("WARNING", "msg", "detail text")
        assert issue.detail == "detail text"

    def test_severity_coercion_from_string(self):
        issue = Issue("ERROR", "error msg")
        assert isinstance(issue.severity, Severity)
        assert issue.severity == Severity.ERROR

    def test_keyword_args(self):
        issue = Issue(Severity.CRITICAL, "critical msg", rule_id="TEST_RULE", packet_ref=42)
        assert issue.rule_id == "TEST_RULE"
        assert issue.packet_ref == 42

    def test_is_actionable_warning(self):
        assert Issue("WARNING", "w").is_actionable is True

    def test_is_actionable_info(self):
        assert Issue("INFO", "i").is_actionable is False

    def test_is_actionable_error(self):
        assert Issue("ERROR", "e").is_actionable is True

    def test_finding_is_issue_alias(self):
        assert Finding is Issue

    def test_finding_backward_compat(self):
        f = Finding("WARNING", "old-style finding")
        assert f.severity == Severity.WARNING


# ---------------------------------------------------------------------------
# RuleEngine
# ---------------------------------------------------------------------------


class _AlwaysPassRule(Rule):
    rule_id = "PASS_RULE"
    name = "Always Pass"

    def evaluate(self, ctx: RuleContext) -> list[Issue]:
        return []


class _AlwaysFailRule(Rule):
    rule_id = "FAIL_RULE"
    name = "Always Fail"

    def evaluate(self, ctx: RuleContext) -> list[Issue]:
        return [Issue(Severity.WARNING, "always fails")]


class _ErrorRule(Rule):
    rule_id = "ERR_RULE"
    name = "Always Error"

    def evaluate(self, ctx: RuleContext) -> list[Issue]:
        return [Issue(Severity.ERROR, "error issue")]


class TestRuleEngine:
    def test_register_fluent(self):
        engine = RuleEngine().register(_AlwaysPassRule())
        assert len(engine.rules) == 1

    def test_register_all(self):
        engine = RuleEngine().register_all([_AlwaysPassRule(), _AlwaysFailRule()])
        assert len(engine.rules) == 2

    def test_run_returns_rule_results(self):
        engine = RuleEngine().register_all([_AlwaysPassRule(), _AlwaysFailRule()])
        ctx = RuleContext()
        results = engine.run(ctx)
        assert len(results) == 2
        assert all(isinstance(r, RuleResult) for r in results)

    def test_all_issues_flat(self):
        engine = RuleEngine().register_all([_AlwaysPassRule(), _AlwaysFailRule()])
        issues = engine.all_issues(RuleContext())
        assert len(issues) == 1
        assert issues[0].message == "always fails"

    def test_issues_at_or_above_filters(self):
        engine = RuleEngine().register_all([_AlwaysFailRule(), _ErrorRule()])
        # Both warning and error are at or above WARNING
        issues = engine.issues_at_or_above(RuleContext(), Severity.WARNING)
        assert len(issues) == 2
        # Only error at or above ERROR
        issues = engine.issues_at_or_above(RuleContext(), Severity.ERROR)
        assert len(issues) == 1
        assert issues[0].severity == Severity.ERROR


class TestRuleResult:
    def test_passed_when_no_issues(self):
        result = RuleResult("MY_RULE", "My Rule", [])
        assert result.passed is True

    def test_not_passed_when_has_issues(self):
        result = RuleResult("MY_RULE", "My Rule", [Issue("WARNING", "x")])
        assert result.passed is False

    def test_highest_severity_none_when_empty(self):
        result = RuleResult("MY_RULE", "My Rule", [])
        assert result.highest_severity is None

    def test_highest_severity(self):
        result = RuleResult("R", "R", [
            Issue("INFO", "a"),
            Issue("ERROR", "b"),
            Issue("WARNING", "c"),
        ])
        assert result.highest_severity == Severity.ERROR


# ---------------------------------------------------------------------------
# IEC 104 rule classes
# ---------------------------------------------------------------------------


from scada_analyzer.parsers.iec104 import IEC104Packet
from scada_analyzer.rules.iec104_rule_set import (
    IEC104RuleContext,
    IEC104ActivationNoConfirmRule,
    IEC104ControlInfoRule,
    IEC104DelayExceededRule,
    IEC104InterrogationInfoRule,
    IEC104MissingActTermRule,
    IEC104NoIFramesRule,
    IEC104NoPacketsRule,
    IEC104TcpOnlyRule,
)
from scada_analyzer.rules.iec104_rules import IEC104Summary
from scada_analyzer.rules.iec104_deep import TimingRecord


def _make_iec104_pkt(**kwargs) -> IEC104Packet:
    defaults = dict(
        packet_number=1, timestamp="00:00:00.000", timestamp_epoch=0.0,
        src_ip="1.1.1.1", dst_ip="2.2.2.2", src_port="2404", dst_port="2404",
        info="", apci_type=None, u_type_label=None, type_id=None,
        type_id_label=None, cot=None, cot_label=None, common_addr=None,
        originator_addr=None, ioa=None, is_interrogation=False,
        is_control=False, is_test_frame=False,
    )
    defaults.update(kwargs)
    return IEC104Packet(**defaults)


class TestIEC104NoPacketsRule:
    def test_fires_on_empty(self):
        ctx = IEC104RuleContext(packets=[])
        issues = IEC104NoPacketsRule().evaluate(ctx)
        assert len(issues) == 1
        assert issues[0].severity == Severity.WARNING

    def test_no_fire_with_packets(self):
        ctx = IEC104RuleContext(packets=[_make_iec104_pkt()])
        assert IEC104NoPacketsRule().evaluate(ctx) == []


class TestIEC104TcpOnlyRule:
    def test_fires_when_all_undecoded(self):
        pkt = _make_iec104_pkt(apci_type=None, type_id=None, u_type_label=None)
        ctx = IEC104RuleContext(packets=[pkt])
        issues = IEC104TcpOnlyRule().evaluate(ctx)
        assert len(issues) == 1

    def test_no_fire_when_decoded(self):
        pkt = _make_iec104_pkt(apci_type="I-frame")
        ctx = IEC104RuleContext(packets=[pkt])
        assert IEC104TcpOnlyRule().evaluate(ctx) == []


class TestIEC104NoIFramesRule:
    def test_fires_when_only_u_frames(self):
        summary = IEC104Summary(total_packets=5, i_frames=0)
        ctx = IEC104RuleContext(packets=[_make_iec104_pkt()], summary=summary)
        issues = IEC104NoIFramesRule().evaluate(ctx)
        assert len(issues) == 1

    def test_no_fire_with_i_frames(self):
        summary = IEC104Summary(total_packets=5, i_frames=3)
        ctx = IEC104RuleContext(packets=[_make_iec104_pkt()], summary=summary)
        assert IEC104NoIFramesRule().evaluate(ctx) == []


class TestIEC104InterrogationInfoRule:
    def test_fires_when_interrogation(self):
        summary = IEC104Summary(interrogation_count=2)
        ctx = IEC104RuleContext(packets=[_make_iec104_pkt()], summary=summary)
        issues = IEC104InterrogationInfoRule().evaluate(ctx)
        assert len(issues) == 1
        assert issues[0].severity == Severity.INFO

    def test_no_fire_when_zero(self):
        summary = IEC104Summary(interrogation_count=0)
        ctx = IEC104RuleContext(packets=[_make_iec104_pkt()], summary=summary)
        assert IEC104InterrogationInfoRule().evaluate(ctx) == []


class TestIEC104ControlInfoRule:
    def test_fires_when_control(self):
        summary = IEC104Summary(control_count=1)
        ctx = IEC104RuleContext(packets=[_make_iec104_pkt()], summary=summary)
        issues = IEC104ControlInfoRule().evaluate(ctx)
        assert len(issues) == 1
        assert issues[0].severity == Severity.INFO


def _timing(cmd="C_IC_NA_1", act=1, act_ep=0.0, con=None, con_ep=None, term=None, term_ep=None):
    return TimingRecord(
        command_type=cmd,
        act_packet=act,
        act_epoch=act_ep,
        con_packet=con,
        con_epoch=con_ep,
        term_packet=term,
        term_epoch=term_ep,
    )


class TestIEC104ActivationNoConfirmRule:
    def test_fires_when_no_confirmation(self):
        ctx = IEC104RuleContext(timings=[_timing(con=None)])
        issues = IEC104ActivationNoConfirmRule().evaluate(ctx)
        assert len(issues) == 1
        assert issues[0].severity == Severity.WARNING

    def test_no_fire_when_confirmed(self):
        ctx = IEC104RuleContext(timings=[_timing(con=2, con_ep=1.0)])
        assert IEC104ActivationNoConfirmRule().evaluate(ctx) == []


class TestIEC104DelayExceededRule:
    def test_fires_when_delay_exceeded(self):
        t = _timing(act=1, act_ep=0.0, con=2, con_ep=5.0)  # 5000 ms
        ctx = IEC104RuleContext(timings=[t], delay_threshold_ms=3000)
        issues = IEC104DelayExceededRule().evaluate(ctx)
        assert len(issues) == 1

    def test_no_fire_within_threshold(self):
        t = _timing(act=1, act_ep=0.0, con=2, con_ep=1.0)  # 1000 ms
        ctx = IEC104RuleContext(timings=[t], delay_threshold_ms=3000)
        assert IEC104DelayExceededRule().evaluate(ctx) == []

    def test_no_fire_without_confirmation(self):
        t = _timing(act=1, act_ep=0.0, con=None)
        ctx = IEC104RuleContext(timings=[t], delay_threshold_ms=3000)
        assert IEC104DelayExceededRule().evaluate(ctx) == []


class TestIEC104MissingActTermRule:
    def test_fires_for_gi_without_actterm(self):
        t = _timing(cmd="C_IC_NA_1", act=1, act_ep=0.0, con=2, con_ep=1.0, term=None)
        ctx = IEC104RuleContext(timings=[t])
        issues = IEC104MissingActTermRule().evaluate(ctx)
        assert len(issues) == 1

    def test_fires_for_ci_without_actterm(self):
        t = _timing(cmd="C_CI_NA_1", act=1, act_ep=0.0, con=2, con_ep=1.0, term=None)
        ctx = IEC104RuleContext(timings=[t])
        issues = IEC104MissingActTermRule().evaluate(ctx)
        assert len(issues) == 1

    def test_no_fire_when_actterm_present(self):
        t = _timing(cmd="C_IC_NA_1", act=1, act_ep=0.0, con=2, con_ep=1.0, term=3, term_ep=5.0)
        ctx = IEC104RuleContext(timings=[t])
        assert IEC104MissingActTermRule().evaluate(ctx) == []

    def test_no_fire_for_sc_act(self):
        t = _timing(cmd="C_SC_NA_1", act=1, act_ep=0.0, con=2, con_ep=1.0, term=None)
        ctx = IEC104RuleContext(timings=[t])
        assert IEC104MissingActTermRule().evaluate(ctx) == []

    def test_no_fire_when_no_confirmation(self):
        # GI confirmed=None, term=None — rule only fires when confirmed but no term
        t = _timing(cmd="C_IC_NA_1", act=1, act_ep=0.0, con=None)
        ctx = IEC104RuleContext(timings=[t])
        assert IEC104MissingActTermRule().evaluate(ctx) == []


# ---------------------------------------------------------------------------
# DNP3 rule classes
# ---------------------------------------------------------------------------


from scada_analyzer.parsers.dnp3 import DNP3Packet
from scada_analyzer.parsers.dnp3_events import DNP3Event, DNP3EventType
from scada_analyzer.rules.dnp3_rule_set import (
    DNP3AbnormalIINRule,
    DNP3ControlInfoRule,
    DNP3DirectionImbalanceRule,
    DNP3NoPacketsRule,
    DNP3OperateWithoutResponseRule,
    DNP3ResponseDelayRule,
    DNP3RuleContext,
    DNP3SelectWithoutOperateRule,
    DNP3TcpOnlyRule,
    DNP3UnsolicitedInfoRule,
    DNP3UnsolNotConfirmedRule,
)
from scada_analyzer.rules.dnp3_rules import DNP3Summary
from scada_analyzer.rules.dnp3_deep import DNP3TimingRecord


def _make_dnp3_pkt(**kwargs) -> DNP3Packet:
    defaults = dict(
        packet_number=1, timestamp="00:00:00.000", timestamp_epoch=0.0,
        src_ip="10.0.0.1", dst_ip="10.0.0.2", src_port="20000", dst_port="20000",
        info="", al_func=None, al_func_label=None, dnp3_src=None, dnp3_dst=None,
        is_unsolicited=False, is_control=False, direction=None,
        obj_blocks=[], iin_set_flags=[], iin_abnormal=False,
    )
    defaults.update(kwargs)
    return DNP3Packet(**defaults)


def _make_dnp3_event(**kwargs) -> DNP3Event:
    defaults = dict(
        packet_number=1, timestamp="00:00:00.000", timestamp_epoch=0.0,
        src_ip="10.0.0.1", dst_ip="10.0.0.2", src_port="20000", dst_port="20000",
        info="", al_func=None, al_func_label=None, dnp3_src=None, dnp3_dst=None,
        is_unsolicited=False, direction=None,
        obj_group=None, obj_variation=None,
        obj_blocks=[], iin_set_flags=[], iin_abnormal=False,
        obj_index=None, obj_value=None, obj_time=None, event_type=DNP3EventType.RESPONSE,
    )
    defaults.update(kwargs)
    return DNP3Event(**defaults)


def _dnp3_timing(etype="Read→Response", req=1, req_ep=0.0, resp=None, resp_ep=None):
    return DNP3TimingRecord(
        exchange_type=etype,
        request_packet=req,
        request_epoch=req_ep,
        response_packet=resp,
        response_epoch=resp_ep,
        dnp3_src=None,
        dnp3_dst=None,
    )


class TestDNP3NoPacketsRule:
    def test_fires_on_empty(self):
        ctx = DNP3RuleContext(packets=[])
        issues = DNP3NoPacketsRule().evaluate(ctx)
        assert len(issues) == 1

    def test_no_fire_with_packets(self):
        ctx = DNP3RuleContext(packets=[_make_dnp3_pkt()])
        assert DNP3NoPacketsRule().evaluate(ctx) == []


class TestDNP3TcpOnlyRule:
    def test_fires_when_all_undecoded(self):
        pkt = _make_dnp3_pkt(al_func=None, dnp3_src=None, obj_blocks=[])
        ctx = DNP3RuleContext(packets=[pkt])
        issues = DNP3TcpOnlyRule().evaluate(ctx)
        assert len(issues) == 1

    def test_no_fire_when_decoded(self):
        pkt = _make_dnp3_pkt(al_func="129")
        ctx = DNP3RuleContext(packets=[pkt])
        assert DNP3TcpOnlyRule().evaluate(ctx) == []


class TestDNP3UnsolicitedInfoRule:
    def test_fires_on_unsolicited(self):
        summary = DNP3Summary(unsolicited_count=3)
        ctx = DNP3RuleContext(packets=[_make_dnp3_pkt()], summary=summary)
        issues = DNP3UnsolicitedInfoRule().evaluate(ctx)
        assert len(issues) == 1
        assert issues[0].severity == Severity.INFO

    def test_no_fire_when_zero(self):
        summary = DNP3Summary(unsolicited_count=0)
        ctx = DNP3RuleContext(packets=[_make_dnp3_pkt()], summary=summary)
        assert DNP3UnsolicitedInfoRule().evaluate(ctx) == []


class TestDNP3ControlInfoRule:
    def test_fires_on_control(self):
        summary = DNP3Summary(control_count=2)
        ctx = DNP3RuleContext(packets=[_make_dnp3_pkt()], summary=summary)
        issues = DNP3ControlInfoRule().evaluate(ctx)
        assert len(issues) == 1
        assert issues[0].severity == Severity.INFO


class TestDNP3DirectionImbalanceRule:
    def test_fires_on_high_ratio(self):
        summary = DNP3Summary(master_to_outstation=100, outstation_to_master=5)
        ctx = DNP3RuleContext(packets=[_make_dnp3_pkt()], summary=summary)
        issues = DNP3DirectionImbalanceRule().evaluate(ctx)
        assert len(issues) == 1
        assert issues[0].severity == Severity.WARNING

    def test_no_fire_balanced(self):
        summary = DNP3Summary(master_to_outstation=10, outstation_to_master=10)
        ctx = DNP3RuleContext(packets=[_make_dnp3_pkt()], summary=summary)
        assert DNP3DirectionImbalanceRule().evaluate(ctx) == []

    def test_no_fire_below_min_packets(self):
        summary = DNP3Summary(master_to_outstation=9, outstation_to_master=0)
        ctx = DNP3RuleContext(packets=[_make_dnp3_pkt()], summary=summary)
        assert DNP3DirectionImbalanceRule().evaluate(ctx) == []


class TestDNP3UnsolNotConfirmedRule:
    def test_fires_when_not_confirmed(self):
        ev = _make_dnp3_event(packet_number=5, is_unsolicited=True)
        ctx = DNP3RuleContext(events=[ev], timings=[])
        issues = DNP3UnsolNotConfirmedRule().evaluate(ctx)
        assert len(issues) == 1

    def test_no_fire_when_confirmed(self):
        ev = _make_dnp3_event(packet_number=5, is_unsolicited=True)
        t = _dnp3_timing("Unsol→Confirm", req=5, req_ep=0.0, resp=6, resp_ep=0.1)
        ctx = DNP3RuleContext(events=[ev], timings=[t])
        assert DNP3UnsolNotConfirmedRule().evaluate(ctx) == []

    def test_no_fire_for_non_unsolicited(self):
        ev = _make_dnp3_event(packet_number=5, is_unsolicited=False)
        ctx = DNP3RuleContext(events=[ev], timings=[])
        assert DNP3UnsolNotConfirmedRule().evaluate(ctx) == []


class TestDNP3ResponseDelayRule:
    def test_fires_on_read_response_delay(self):
        t = _dnp3_timing("Read→Response", req=1, req_ep=0.0, resp=2, resp_ep=5.0)
        ctx = DNP3RuleContext(timings=[t], delay_threshold_ms=3000)
        issues = DNP3ResponseDelayRule().evaluate(ctx)
        assert len(issues) == 1

    def test_fires_on_operate_response_delay(self):
        t = _dnp3_timing("Operate→Response", req=1, req_ep=0.0, resp=2, resp_ep=5.0)
        ctx = DNP3RuleContext(timings=[t], delay_threshold_ms=3000)
        issues = DNP3ResponseDelayRule().evaluate(ctx)
        assert len(issues) == 1

    def test_no_fire_within_threshold(self):
        t = _dnp3_timing("Read→Response", req=1, req_ep=0.0, resp=2, resp_ep=1.0)
        ctx = DNP3RuleContext(timings=[t], delay_threshold_ms=3000)
        assert DNP3ResponseDelayRule().evaluate(ctx) == []

    def test_no_fire_for_unsol_type(self):
        t = _dnp3_timing("Unsol→Confirm", req=1, req_ep=0.0, resp=2, resp_ep=5.0)
        ctx = DNP3RuleContext(timings=[t], delay_threshold_ms=3000)
        assert DNP3ResponseDelayRule().evaluate(ctx) == []


class TestDNP3SelectWithoutOperateRule:
    def test_fires_when_no_operate(self):
        t = _dnp3_timing("Select→Operate", req=1, resp=None)
        ctx = DNP3RuleContext(timings=[t])
        issues = DNP3SelectWithoutOperateRule().evaluate(ctx)
        assert len(issues) == 1

    def test_no_fire_when_operate_found(self):
        t = _dnp3_timing("Select→Operate", req=1, resp=2, resp_ep=0.1)
        ctx = DNP3RuleContext(timings=[t])
        assert DNP3SelectWithoutOperateRule().evaluate(ctx) == []


class TestDNP3OperateWithoutResponseRule:
    def test_fires_when_no_response(self):
        t = _dnp3_timing("Operate→Response", req=1, resp=None)
        ctx = DNP3RuleContext(timings=[t])
        issues = DNP3OperateWithoutResponseRule().evaluate(ctx)
        assert len(issues) == 1

    def test_no_fire_when_response_present(self):
        t = _dnp3_timing("Operate→Response", req=1, resp=2, resp_ep=0.1)
        ctx = DNP3RuleContext(timings=[t])
        assert DNP3OperateWithoutResponseRule().evaluate(ctx) == []


class TestDNP3AbnormalIINRule:
    def test_fires_on_abnormal_iin(self):
        ev = _make_dnp3_event(packet_number=3, iin_abnormal=True, iin_set_flags=["DEVICE_TROUBLE"])
        ctx = DNP3RuleContext(events=[ev])
        issues = DNP3AbnormalIINRule().evaluate(ctx)
        assert len(issues) == 1
        assert issues[0].severity == Severity.ERROR

    def test_no_fire_when_normal(self):
        ev = _make_dnp3_event(packet_number=3, iin_abnormal=False, iin_set_flags=[])
        ctx = DNP3RuleContext(events=[ev])
        assert DNP3AbnormalIINRule().evaluate(ctx) == []
