"""Comprehensive tests for IEC 60870-5-101 support."""

from __future__ import annotations

import json

import pytest

from scada_analyzer.capture.tshark_runner import Packet
from scada_analyzer.parsers.iec101 import (
    IEC101Packet, parse, _parse_one, LINK_FC_LABELS,
    COUNTER_INTERROGATION_TYPE_IDS,
)
from scada_analyzer.rules.iec101_rules import IEC101Summary, analyze, Finding
from scada_analyzer.rules.iec101_rule_set import (
    IEC101RuleContext,
    IEC101NoPacketsRule,
    IEC101TcpOnlyRule,
    IEC101NegativeAckRule,
    IEC101InterrogationInfoRule,
    IEC101CounterInterrogationInfoRule,
    IEC101ControlInfoRule,
    IEC101LinkStateInfoRule,
    base_engine,
)
from scada_analyzer.reports import text_report, json_report
from scada_analyzer.cli import build_parser, SUPPORTED_PROTOCOLS


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_packet(raw: dict, number: int = 1, info: str = "") -> Packet:
    return Packet(
        number=number,
        timestamp="2024-01-01 00:00:00",
        timestamp_epoch=1704067200.0,
        src_ip="192.168.1.1",
        dst_ip="192.168.1.2",
        src_port="1234",
        dst_port="101",
        protocol="iec101",
        info=info,
        raw=raw,
    )


def _make_serial_packet(raw: dict, number: int = 1, info: str = "") -> Packet:
    """Packet with no IP (serial capture)."""
    return Packet(
        number=number,
        timestamp="2024-01-01 00:00:01",
        timestamp_epoch=1704067201.0,
        src_ip="",
        dst_ip="",
        src_port="",
        dst_port="",
        protocol="iec101",
        info=info,
        raw=raw,
    )


def _summary_with(**kwargs) -> IEC101Summary:
    s = IEC101Summary()
    for k, v in kwargs.items():
        setattr(s, k, v)
    return s


# ---------------------------------------------------------------------------
# IEC101Packet construction and defaults
# ---------------------------------------------------------------------------

class TestIEC101PacketDefaults:
    def test_required_fields(self):
        pkt = IEC101Packet(
            packet_number=1,
            timestamp="t",
            timestamp_epoch=0.0,
            src_ip="",
            dst_ip="",
            src_port="",
            dst_port="",
            info="",
        )
        assert pkt.link_addr is None
        assert pkt.direction is None
        assert pkt.type_id is None
        assert pkt.cot is None
        assert pkt.is_interrogation is False
        assert pkt.is_counter_interrogation is False
        assert pkt.is_control is False
        assert pkt.is_link_state is False
        assert pkt.is_negative_ack is False

    def test_all_optional_fields_settable(self):
        pkt = IEC101Packet(
            packet_number=5,
            timestamp="ts",
            timestamp_epoch=1.0,
            src_ip="1.1.1.1",
            dst_ip="2.2.2.2",
            src_port="100",
            dst_port="200",
            info="test",
            link_addr="3",
            direction="master→slave",
            type_id="100",
            type_id_label="C_IC_NA_1",
            cot="6",
            cot_label="Activation",
            common_addr="1",
            ioa="0",
            link_fc="3",
            link_fc_label="Send/confirm (expect reply)",
            is_interrogation=True,
        )
        assert pkt.type_id == "100"
        assert pkt.direction == "master→slave"


# ---------------------------------------------------------------------------
# _parse_one — full fields
# ---------------------------------------------------------------------------

class TestParseOneFull:
    def test_link_addr_classic(self):
        raw = {"iec101.link_addr": "5"}
        pkt = _parse_one(_make_packet(raw))
        assert pkt.link_addr == "5"

    def test_link_addr_new_dissector(self):
        raw = {"iec60870_101.link_addr": "7"}
        pkt = _parse_one(_make_packet(raw))
        assert pkt.link_addr == "7"

    def test_link_addr_lad_fallback(self):
        raw = {"iec60870_101.lad": "9"}
        pkt = _parse_one(_make_packet(raw))
        assert pkt.link_addr == "9"

    def test_type_id_and_label(self):
        raw = {"iec101.type_id": "100"}
        pkt = _parse_one(_make_packet(raw))
        assert pkt.type_id == "100"
        assert pkt.type_id_label == "C_IC_NA_1"

    def test_type_id_asdu_variant(self):
        raw = {"iec60870_asdu.type": "45"}
        pkt = _parse_one(_make_packet(raw))
        assert pkt.type_id == "45"
        assert pkt.type_id_label == "C_SC_NA_1"

    def test_cot_and_label(self):
        raw = {"iec101.causeTx": "6"}
        pkt = _parse_one(_make_packet(raw))
        assert pkt.cot == "6"
        assert pkt.cot_label == "Activation"

    def test_cot_asdu_variant(self):
        raw = {"iec60870_asdu.causetx": "7"}
        pkt = _parse_one(_make_packet(raw))
        assert pkt.cot == "7"
        assert pkt.cot_label == "ActCon"

    def test_common_addr(self):
        raw = {"iec101.addr": "1"}
        pkt = _parse_one(_make_packet(raw))
        assert pkt.common_addr == "1"

    def test_ioa(self):
        raw = {"iec101.ioa": "100"}
        pkt = _parse_one(_make_packet(raw))
        assert pkt.ioa == "100"

    def test_link_fc_and_label(self):
        raw = {"iec101.fc": "2"}
        pkt = _parse_one(_make_packet(raw))
        assert pkt.link_fc == "2"
        assert pkt.link_fc_label == "Test link"

    def test_link_fc_new_dissector(self):
        raw = {"iec60870_101.fc": "8"}
        pkt = _parse_one(_make_packet(raw))
        assert pkt.link_fc == "8"
        assert pkt.link_fc_label == "Request link status"

    def test_packet_number_and_timestamp(self):
        raw = {}
        p = _make_packet(raw, number=42)
        pkt = _parse_one(p)
        assert pkt.packet_number == 42
        assert pkt.timestamp == "2024-01-01 00:00:00"

    def test_src_dst_preserved(self):
        pkt = _parse_one(_make_packet({}, number=1))
        assert pkt.src_ip == "192.168.1.1"
        assert pkt.dst_ip == "192.168.1.2"


# ---------------------------------------------------------------------------
# _parse_one — empty raw dict fallback
# ---------------------------------------------------------------------------

class TestParseOneEmpty:
    def test_all_none_when_empty(self):
        pkt = _parse_one(_make_packet({}))
        assert pkt.link_addr is None
        assert pkt.type_id is None
        assert pkt.cot is None
        assert pkt.link_fc is None
        assert pkt.direction is None

    def test_no_flags_set_when_empty(self):
        pkt = _parse_one(_make_packet({}))
        assert pkt.is_interrogation is False
        assert pkt.is_counter_interrogation is False
        assert pkt.is_control is False
        assert pkt.is_link_state is False
        assert pkt.is_negative_ack is False


# ---------------------------------------------------------------------------
# Direction detection
# ---------------------------------------------------------------------------

class TestDirectionDetection:
    def test_dir_field_0_master_to_slave(self):
        raw = {"iec101.dir": "0"}
        pkt = _parse_one(_make_packet(raw))
        assert pkt.direction == "master→slave"

    def test_dir_field_1_slave_to_master(self):
        raw = {"iec101.dir": "1"}
        pkt = _parse_one(_make_packet(raw))
        assert pkt.direction == "slave→master"

    def test_dir_new_dissector_0(self):
        raw = {"iec60870_101.dir": "0"}
        pkt = _parse_one(_make_packet(raw))
        assert pkt.direction == "master→slave"

    def test_dir_new_dissector_1(self):
        raw = {"iec60870_101.dir": "1"}
        pkt = _parse_one(_make_packet(raw))
        assert pkt.direction == "slave→master"

    def test_info_text_primary(self):
        pkt = _parse_one(_make_packet({}, info="Primary frame send/confirm"))
        assert pkt.direction == "master→slave"

    def test_info_text_secondary(self):
        pkt = _parse_one(_make_packet({}, info="Secondary frame response"))
        assert pkt.direction == "slave→master"

    def test_info_text_master(self):
        pkt = _parse_one(_make_packet({}, info="Master sends interrogation"))
        assert pkt.direction == "master→slave"

    def test_info_text_slave(self):
        pkt = _parse_one(_make_packet({}, info="Slave responds with data"))
        assert pkt.direction == "slave→master"

    def test_no_direction_when_no_hint(self):
        pkt = _parse_one(_make_packet({}, info="some unrelated info"))
        assert pkt.direction is None


# ---------------------------------------------------------------------------
# is_interrogation / is_counter_interrogation flags
# ---------------------------------------------------------------------------

class TestInterrogationFlags:
    def test_type_100_is_interrogation(self):
        raw = {"iec101.type_id": "100"}
        pkt = _parse_one(_make_packet(raw))
        assert pkt.is_interrogation is True
        assert pkt.is_counter_interrogation is False

    def test_type_101_is_counter_interrogation(self):
        raw = {"iec101.type_id": "101"}
        pkt = _parse_one(_make_packet(raw))
        assert pkt.is_counter_interrogation is True

    def test_non_interrogation_type(self):
        raw = {"iec101.type_id": "1"}
        pkt = _parse_one(_make_packet(raw))
        assert pkt.is_interrogation is False
        assert pkt.is_counter_interrogation is False

    def test_info_text_interrogation_fallback(self):
        pkt = _parse_one(_make_packet({}, info="general interrogation request"))
        assert pkt.is_interrogation is True

    def test_info_text_c_ic_fallback(self):
        pkt = _parse_one(_make_packet({}, info="C_IC_NA_1 activation"))
        assert pkt.is_interrogation is True


# ---------------------------------------------------------------------------
# is_control flag
# ---------------------------------------------------------------------------

class TestControlFlag:
    def test_control_type_id(self):
        raw = {"iec101.type_id": "45"}
        pkt = _parse_one(_make_packet(raw))
        assert pkt.is_control is True

    def test_non_control_type_id(self):
        raw = {"iec101.type_id": "1"}
        pkt = _parse_one(_make_packet(raw))
        assert pkt.is_control is False

    def test_info_text_command_fallback(self):
        pkt = _parse_one(_make_packet({}, info="single command sent"))
        assert pkt.is_control is True

    def test_info_text_control_fallback(self):
        pkt = _parse_one(_make_packet({}, info="control action"))
        assert pkt.is_control is True


# ---------------------------------------------------------------------------
# is_link_state
# ---------------------------------------------------------------------------

class TestLinkState:
    def test_fc_label_reset(self):
        raw = {"iec101.fc": "0"}
        pkt = _parse_one(_make_packet(raw))
        assert pkt.is_link_state is True

    def test_fc_label_test(self):
        raw = {"iec101.fc": "2"}
        pkt = _parse_one(_make_packet(raw))
        assert pkt.is_link_state is True

    def test_fc_label_ack(self):
        raw = {"iec101.fc": "64"}
        pkt = _parse_one(_make_packet(raw))
        assert pkt.is_link_state is True

    def test_fc_label_nack(self):
        raw = {"iec101.fc": "65"}
        pkt = _parse_one(_make_packet(raw))
        assert pkt.is_link_state is True

    def test_fc_request_link_status(self):
        raw = {"iec101.fc": "8"}
        pkt = _parse_one(_make_packet(raw))
        assert pkt.is_link_state is True

    def test_info_text_reset_link(self):
        pkt = _parse_one(_make_packet({}, info="reset link frame"))
        assert pkt.is_link_state is True

    def test_info_text_test_link(self):
        pkt = _parse_one(_make_packet({}, info="test link request"))
        assert pkt.is_link_state is True

    def test_info_text_link_status(self):
        pkt = _parse_one(_make_packet({}, info="link status response"))
        assert pkt.is_link_state is True

    def test_info_text_send_confirm(self):
        pkt = _parse_one(_make_packet({}, info="send/confirm user data"))
        assert pkt.is_link_state is True

    def test_not_link_state_for_data_fc(self):
        raw = {"iec101.fc": "4"}  # Send/no-reply — no Reset/Test/ACK/NACK/link status
        pkt = _parse_one(_make_packet(raw, info="normal data"))
        assert pkt.is_link_state is False


# ---------------------------------------------------------------------------
# is_negative_ack
# ---------------------------------------------------------------------------

class TestNegativeAck:
    def test_cot_44(self):
        raw = {"iec101.causeTx": "44"}
        pkt = _parse_one(_make_packet(raw))
        assert pkt.is_negative_ack is True

    def test_cot_45(self):
        raw = {"iec101.causeTx": "45"}
        pkt = _parse_one(_make_packet(raw))
        assert pkt.is_negative_ack is True

    def test_cot_46(self):
        raw = {"iec101.causeTx": "46"}
        pkt = _parse_one(_make_packet(raw))
        assert pkt.is_negative_ack is True

    def test_cot_47(self):
        raw = {"iec101.causeTx": "47"}
        pkt = _parse_one(_make_packet(raw))
        assert pkt.is_negative_ack is True

    def test_cot_6_not_negative_ack(self):
        raw = {"iec101.causeTx": "6"}
        pkt = _parse_one(_make_packet(raw))
        assert pkt.is_negative_ack is False


# ---------------------------------------------------------------------------
# Rule: IEC101NoPacketsRule
# ---------------------------------------------------------------------------

class TestNoPacketsRule:
    def test_fires_when_empty(self):
        ctx = IEC101RuleContext(packets=[], summary=IEC101Summary())
        issues = IEC101NoPacketsRule().evaluate(ctx)
        assert len(issues) == 1
        assert issues[0].severity == "WARNING"

    def test_does_not_fire_with_packets(self):
        pkt = _parse_one(_make_packet({}))
        ctx = IEC101RuleContext(packets=[pkt], summary=IEC101Summary(total_packets=1))
        issues = IEC101NoPacketsRule().evaluate(ctx)
        assert issues == []


# ---------------------------------------------------------------------------
# Rule: IEC101TcpOnlyRule
# ---------------------------------------------------------------------------

class TestTcpOnlyRule:
    def test_fires_when_no_asdu_decoded(self):
        pkt = _parse_one(_make_packet({}))
        ctx = IEC101RuleContext(packets=[pkt], summary=IEC101Summary(total_packets=1))
        issues = IEC101TcpOnlyRule().evaluate(ctx)
        assert len(issues) == 1

    def test_does_not_fire_when_decoded(self):
        pkt = _parse_one(_make_packet({"iec101.type_id": "100"}))
        ctx = IEC101RuleContext(packets=[pkt], summary=IEC101Summary(total_packets=1))
        issues = IEC101TcpOnlyRule().evaluate(ctx)
        assert issues == []

    def test_does_not_fire_when_empty_packets(self):
        ctx = IEC101RuleContext(packets=[], summary=IEC101Summary())
        issues = IEC101TcpOnlyRule().evaluate(ctx)
        assert issues == []

    def test_does_not_fire_when_link_addr_present(self):
        pkt = _parse_one(_make_packet({"iec101.link_addr": "5"}))
        ctx = IEC101RuleContext(packets=[pkt], summary=IEC101Summary(total_packets=1))
        issues = IEC101TcpOnlyRule().evaluate(ctx)
        assert issues == []


# ---------------------------------------------------------------------------
# Rule: IEC101NegativeAckRule
# ---------------------------------------------------------------------------

class TestNegativeAckRule:
    def test_fires_per_negative_ack_packet(self):
        p1 = _parse_one(_make_packet({"iec101.causeTx": "44"}, number=10))
        p2 = _parse_one(_make_packet({"iec101.causeTx": "47"}, number=20))
        ctx = IEC101RuleContext(packets=[p1, p2], summary=IEC101Summary())
        issues = IEC101NegativeAckRule().evaluate(ctx)
        assert len(issues) == 2
        assert issues[0].packet_ref == 10
        assert issues[1].packet_ref == 20

    def test_does_not_fire_without_negative_ack(self):
        pkt = _parse_one(_make_packet({"iec101.causeTx": "6"}))
        ctx = IEC101RuleContext(packets=[pkt], summary=IEC101Summary())
        issues = IEC101NegativeAckRule().evaluate(ctx)
        assert issues == []

    def test_message_contains_pkt_number(self):
        pkt = _parse_one(_make_packet({"iec101.causeTx": "45"}, number=99))
        ctx = IEC101RuleContext(packets=[pkt], summary=IEC101Summary())
        issues = IEC101NegativeAckRule().evaluate(ctx)
        assert "#99" in issues[0].message


# ---------------------------------------------------------------------------
# Rule: IEC101InterrogationInfoRule
# ---------------------------------------------------------------------------

class TestInterrogationInfoRule:
    def test_fires_when_interrogation_count_gt0(self):
        s = _summary_with(interrogation_count=3)
        ctx = IEC101RuleContext(packets=[], summary=s)
        issues = IEC101InterrogationInfoRule().evaluate(ctx)
        assert len(issues) == 1
        assert issues[0].severity == "INFO"

    def test_does_not_fire_when_zero(self):
        ctx = IEC101RuleContext(packets=[], summary=IEC101Summary())
        issues = IEC101InterrogationInfoRule().evaluate(ctx)
        assert issues == []


# ---------------------------------------------------------------------------
# Rule: IEC101CounterInterrogationInfoRule
# ---------------------------------------------------------------------------

class TestCounterInterrogationInfoRule:
    def test_fires_when_count_gt0(self):
        s = _summary_with(counter_interrogation_count=2)
        ctx = IEC101RuleContext(packets=[], summary=s)
        issues = IEC101CounterInterrogationInfoRule().evaluate(ctx)
        assert len(issues) == 1
        assert issues[0].severity == "INFO"

    def test_does_not_fire_when_zero(self):
        ctx = IEC101RuleContext(packets=[], summary=IEC101Summary())
        issues = IEC101CounterInterrogationInfoRule().evaluate(ctx)
        assert issues == []


# ---------------------------------------------------------------------------
# Rule: IEC101ControlInfoRule
# ---------------------------------------------------------------------------

class TestControlInfoRule:
    def test_fires_when_control_count_gt0(self):
        s = _summary_with(control_count=5)
        ctx = IEC101RuleContext(packets=[], summary=s)
        issues = IEC101ControlInfoRule().evaluate(ctx)
        assert len(issues) == 1

    def test_does_not_fire_when_zero(self):
        ctx = IEC101RuleContext(packets=[], summary=IEC101Summary())
        issues = IEC101ControlInfoRule().evaluate(ctx)
        assert issues == []


# ---------------------------------------------------------------------------
# Rule: IEC101LinkStateInfoRule
# ---------------------------------------------------------------------------

class TestLinkStateInfoRule:
    def test_fires_when_link_state_count_gt0(self):
        s = _summary_with(link_state_count=4)
        ctx = IEC101RuleContext(packets=[], summary=s)
        issues = IEC101LinkStateInfoRule().evaluate(ctx)
        assert len(issues) == 1
        assert "4" in issues[0].message

    def test_does_not_fire_when_zero(self):
        ctx = IEC101RuleContext(packets=[], summary=IEC101Summary())
        issues = IEC101LinkStateInfoRule().evaluate(ctx)
        assert issues == []


# ---------------------------------------------------------------------------
# base_engine
# ---------------------------------------------------------------------------

class TestBaseEngine:
    def test_has_seven_rules(self):
        engine = base_engine()
        assert len(engine.rules) == 7

    def test_empty_packets_fires_no_packets_rule(self):
        ctx = IEC101RuleContext(packets=[], summary=IEC101Summary())
        issues = base_engine().all_issues(ctx)
        rule_ids = [i.rule_id for i in issues]
        assert "IEC101_NO_PACKETS" in rule_ids


# ---------------------------------------------------------------------------
# IEC101Summary statistics collection
# ---------------------------------------------------------------------------

class TestStatisticsCollection:
    def _build_packets(self):
        p1 = _parse_one(_make_packet(
            {"iec101.type_id": "100", "iec101.causeTx": "6", "iec101.link_addr": "1", "iec101.dir": "0"},
            number=1,
        ))
        p2 = _parse_one(_make_packet(
            {"iec101.type_id": "45", "iec101.causeTx": "6", "iec101.link_addr": "2", "iec101.dir": "1"},
            number=2,
        ))
        p3 = _parse_one(_make_packet(
            {"iec101.causeTx": "44", "iec101.link_addr": "1"},
            number=3,
        ))
        p4 = _parse_one(_make_packet(
            {"iec101.fc": "0"},  # Reset remote link → link state
            number=4,
        ))
        return [p1, p2, p3, p4]

    def test_total_packets(self):
        pkts = self._build_packets()
        s = analyze(pkts)
        assert s.total_packets == 4

    def test_interrogation_count(self):
        pkts = self._build_packets()
        s = analyze(pkts)
        assert s.interrogation_count == 1

    def test_control_count(self):
        pkts = self._build_packets()
        s = analyze(pkts)
        assert s.control_count == 1

    def test_negative_ack_count(self):
        pkts = self._build_packets()
        s = analyze(pkts)
        assert s.negative_ack_count == 1

    def test_link_state_count(self):
        pkts = self._build_packets()
        s = analyze(pkts)
        assert s.link_state_count == 1

    def test_direction_counts(self):
        pkts = self._build_packets()
        s = analyze(pkts)
        assert s.master_to_slave == 1
        assert s.slave_to_master == 1

    def test_type_id_distribution(self):
        pkts = self._build_packets()
        s = analyze(pkts)
        assert "100" in s.type_id_distribution
        assert "45" in s.type_id_distribution

    def test_cot_distribution(self):
        pkts = self._build_packets()
        s = analyze(pkts)
        assert "6" in s.cot_distribution
        assert s.cot_distribution["6"] == 2

    def test_link_addr_set_deduplicated(self):
        pkts = self._build_packets()
        s = analyze(pkts)
        # link_addr "1" appears in p1 and p3, "2" in p2
        assert sorted(s.link_addr_set) == ["1", "2"]
        # No duplicates
        assert len(s.link_addr_set) == len(set(s.link_addr_set))

    def test_link_addr_set_sorted(self):
        p1 = _parse_one(_make_packet({"iec101.link_addr": "5"}))
        p2 = _parse_one(_make_packet({"iec101.link_addr": "2"}))
        p3 = _parse_one(_make_packet({"iec101.link_addr": "9"}))
        s = analyze([p1, p2, p3])
        assert s.link_addr_set == sorted(s.link_addr_set)

    def test_top_pairs_skips_empty_ips(self):
        p1 = _parse_one(_make_serial_packet({}))
        s = analyze([p1])
        assert s.top_pairs == []


# ---------------------------------------------------------------------------
# Text report
# ---------------------------------------------------------------------------

class TestTextReport:
    def _make_summary(self):
        s = IEC101Summary(
            total_packets=10,
            master_to_slave=6,
            slave_to_master=4,
            interrogation_count=2,
            counter_interrogation_count=1,
            control_count=3,
            negative_ack_count=1,
            link_state_count=2,
            type_id_distribution={"100": 2, "45": 1},
            cot_distribution={"6": 3, "7": 2},
            link_addr_set=["1", "2"],
        )
        return s

    def test_renders_without_error(self):
        s = self._make_summary()
        result = text_report.render_iec101(s, "test.pcap")
        assert isinstance(result, str)

    def test_contains_header(self):
        result = text_report.render_iec101(self._make_summary(), "test.pcap")
        assert "IEC 60870-5-101" in result

    def test_contains_pcap_path(self):
        result = text_report.render_iec101(self._make_summary(), "/path/to/file.pcap")
        assert "/path/to/file.pcap" in result

    def test_contains_packet_statistics(self):
        result = text_report.render_iec101(self._make_summary(), "test.pcap")
        assert "PACKET STATISTICS" in result
        assert "10" in result

    def test_contains_type_id_distribution(self):
        result = text_report.render_iec101(self._make_summary(), "test.pcap")
        assert "ASDU TYPE ID DISTRIBUTION" in result

    def test_contains_cot_distribution(self):
        result = text_report.render_iec101(self._make_summary(), "test.pcap")
        assert "COT DISTRIBUTION" in result

    def test_contains_link_addresses(self):
        result = text_report.render_iec101(self._make_summary(), "test.pcap")
        assert "LINK ADDRESSES" in result

    def test_contains_findings(self):
        result = text_report.render_iec101(self._make_summary(), "test.pcap")
        assert "ISSUES" in result


# ---------------------------------------------------------------------------
# JSON report
# ---------------------------------------------------------------------------

class TestJsonReport:
    def _make_summary(self):
        return IEC101Summary(
            total_packets=5,
            master_to_slave=3,
            slave_to_master=2,
            type_id_distribution={"100": 1},
            cot_distribution={"6": 1},
            link_addr_set=["1"],
        )

    def test_renders_valid_json(self):
        s = self._make_summary()
        result = json_report.render_iec101(s, "test.pcap")
        data = json.loads(result)
        assert isinstance(data, dict)

    def test_protocol_key(self):
        data = json.loads(json_report.render_iec101(self._make_summary(), "test.pcap"))
        assert data["protocol"] == "IEC 60870-5-101"

    def test_pcap_file_key(self):
        data = json.loads(json_report.render_iec101(self._make_summary(), "my.pcap"))
        assert data["pcap_file"] == "my.pcap"

    def test_statistics_key(self):
        data = json.loads(json_report.render_iec101(self._make_summary(), "test.pcap"))
        assert "statistics" in data
        assert data["statistics"]["total_packets"] == 5

    def test_type_id_distribution_key(self):
        data = json.loads(json_report.render_iec101(self._make_summary(), "test.pcap"))
        assert "type_id_distribution" in data

    def test_cot_distribution_key(self):
        data = json.loads(json_report.render_iec101(self._make_summary(), "test.pcap"))
        assert "cot_distribution" in data

    def test_link_addresses_key(self):
        data = json.loads(json_report.render_iec101(self._make_summary(), "test.pcap"))
        assert "link_addresses" in data

    def test_top_pairs_key(self):
        data = json.loads(json_report.render_iec101(self._make_summary(), "test.pcap"))
        assert "top_pairs" in data

    def test_findings_key(self):
        data = json.loads(json_report.render_iec101(self._make_summary(), "test.pcap"))
        assert "findings" in data


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

class TestCLI:
    def test_iec101_in_supported_protocols(self):
        assert "iec101" in SUPPORTED_PROTOCOLS

    def test_parser_accepts_iec101(self):
        parser = build_parser()
        args = parser.parse_args(["analyze", "test.pcap", "--protocol", "iec101"])
        assert args.protocol == "iec101"

    def test_parser_iec101_json_flag(self):
        parser = build_parser()
        args = parser.parse_args(["analyze", "test.pcap", "--protocol", "iec101", "--json"])
        assert args.output_json is True

    def test_parser_rejects_invalid_protocol(self):
        parser = build_parser()
        with pytest.raises(SystemExit):
            parser.parse_args(["analyze", "test.pcap", "--protocol", "modbus"])


# ---------------------------------------------------------------------------
# LINK_FC_LABELS sanity
# ---------------------------------------------------------------------------

class TestLinkFcLabels:
    def test_reset_remote_link(self):
        assert LINK_FC_LABELS["0"] == "Reset remote link"

    def test_test_link(self):
        assert LINK_FC_LABELS["2"] == "Test link"

    def test_ack(self):
        assert LINK_FC_LABELS["64"] == "ACK"

    def test_nack(self):
        assert LINK_FC_LABELS["65"] == "NACK"

    def test_link_status(self):
        assert LINK_FC_LABELS["96"] == "Link status"


# ---------------------------------------------------------------------------
# COUNTER_INTERROGATION_TYPE_IDS
# ---------------------------------------------------------------------------

class TestCounterInterrogationTypeIds:
    def test_contains_101(self):
        assert "101" in COUNTER_INTERROGATION_TYPE_IDS

    def test_does_not_contain_100(self):
        assert "100" not in COUNTER_INTERROGATION_TYPE_IDS


# ---------------------------------------------------------------------------
# IEC101 deep analysis
# ---------------------------------------------------------------------------

from scada_analyzer.rules.iec101_deep import (
    IEC101DeepSummary, IEC101Event, IEC101EventType,
    IEC101TimingRecord, IEC101TimelineEntry,
    analyze_deep, DEFAULT_DELAY_THRESHOLD_MS,
    _detect_events, _build_timings, _build_timeline,
)
from scada_analyzer.rules.iec101_rule_set import (
    IEC101ActNoConfirmRule,
    IEC101InterrogationNoTermRule,
    IEC101ResponseDelayRule,
    IEC101NegativeAckDeepRule,
    deep_engine,
)


def _make_iec101_pkt(
    number: int = 1,
    timestamp: str = "2024-01-01 00:00:01.000",
    epoch: float = 0.0,
    type_id: str | None = None,
    cot: str | None = None,
    common_addr: str | None = None,
    link_addr: str | None = None,
    ioa: str | None = None,
    direction: str | None = None,
    is_interrogation: bool = False,
    is_control: bool = False,
    is_link_state: bool = False,
    is_negative_ack: bool = False,
    link_fc_label: str | None = None,
    src_ip: str = "192.168.1.1",
    dst_ip: str = "192.168.1.2",
    info: str = "",
) -> IEC101Packet:
    tid_labels = {"100": "C_IC_NA_1", "101": "C_CI_NA_1", "45": "C_SC_NA_1", "46": "C_DC_NA_1"}
    cot_labels = {"6": "Activation", "7": "ActivationCon", "10": "ActivationTerm",
                  "44": "Unknown type", "45": "Unknown CA", "46": "Unknown IOA"}
    return IEC101Packet(
        packet_number=number,
        timestamp=timestamp,
        timestamp_epoch=epoch,
        src_ip=src_ip, dst_ip=dst_ip,
        src_port="1234", dst_port="101",
        info=info,
        type_id=type_id,
        type_id_label=tid_labels.get(type_id or "") if type_id else None,
        cot=cot,
        cot_label=cot_labels.get(cot or "") if cot else None,
        common_addr=common_addr,
        link_addr=link_addr,
        ioa=ioa,
        direction=direction,
        is_interrogation=is_interrogation,
        is_counter_interrogation=type_id == "101",
        is_control=is_control,
        is_link_state=is_link_state,
        is_negative_ack=is_negative_ack,
        link_fc_label=link_fc_label,
    )


class TestIEC101EventDetection:
    def test_gi_act_classified(self):
        pkt = _make_iec101_pkt(type_id="100", cot="6", is_interrogation=True)
        events = _detect_events([pkt])
        assert events[0].event_type == IEC101EventType.GI_ACT

    def test_gi_actcon_classified(self):
        pkt = _make_iec101_pkt(type_id="100", cot="7")
        events = _detect_events([pkt])
        assert events[0].event_type == IEC101EventType.GI_ACTCON

    def test_gi_actterm_classified(self):
        pkt = _make_iec101_pkt(type_id="100", cot="10")
        events = _detect_events([pkt])
        assert events[0].event_type == IEC101EventType.GI_ACTTERM

    def test_ci_act_classified(self):
        pkt = _make_iec101_pkt(type_id="101", cot="6")
        events = _detect_events([pkt])
        assert events[0].event_type == IEC101EventType.CI_ACT

    def test_sc_act_classified(self):
        pkt = _make_iec101_pkt(type_id="45", cot="6", is_control=True)
        events = _detect_events([pkt])
        assert events[0].event_type == IEC101EventType.SC_ACT

    def test_sc_actcon_classified(self):
        pkt = _make_iec101_pkt(type_id="45", cot="7")
        events = _detect_events([pkt])
        assert events[0].event_type == IEC101EventType.SC_ACTCON

    def test_dc_act_classified(self):
        pkt = _make_iec101_pkt(type_id="46", cot="6", is_control=True)
        events = _detect_events([pkt])
        assert events[0].event_type == IEC101EventType.DC_ACT

    def test_negative_ack_classified(self):
        pkt = _make_iec101_pkt(type_id="100", cot="44", is_negative_ack=True)
        events = _detect_events([pkt])
        assert events[0].event_type == IEC101EventType.NEGATIVE_ACK

    def test_link_reset_classified(self):
        pkt = _make_iec101_pkt(is_link_state=True, link_fc_label="Reset remote link")
        events = _detect_events([pkt])
        assert events[0].event_type == IEC101EventType.LINK_RESET

    def test_link_test_classified(self):
        pkt = _make_iec101_pkt(is_link_state=True, link_fc_label="Test link")
        events = _detect_events([pkt])
        assert events[0].event_type == IEC101EventType.LINK_TEST

    def test_link_nack_classified(self):
        pkt = _make_iec101_pkt(is_link_state=True, link_fc_label="NACK")
        events = _detect_events([pkt])
        assert events[0].event_type == IEC101EventType.LINK_NACK

    def test_link_ack_classified(self):
        pkt = _make_iec101_pkt(is_link_state=True, link_fc_label="ACK")
        events = _detect_events([pkt])
        assert events[0].event_type == IEC101EventType.LINK_ACK

    def test_monitoring_data_classified(self):
        pkt = _make_iec101_pkt(type_id="1", cot="1", direction="slave→master")
        events = _detect_events([pkt])
        assert events[0].event_type == IEC101EventType.MONITORING_DATA

    def test_hms_extracted_from_timestamp(self):
        pkt = _make_iec101_pkt(timestamp="2024-01-01 12:34:56.789")
        events = _detect_events([pkt])
        assert "12:34:56.789" in events[0].hms

    def test_empty_list(self):
        assert _detect_events([]) == []


class TestIEC101TimingCorrelation:
    def _gi_sequence(self, con=True, term=True):
        packets = [
            _make_iec101_pkt(number=1, epoch=0.0,   type_id="100", cot="6",  common_addr="1"),
        ]
        if con:
            packets.append(
                _make_iec101_pkt(number=2, epoch=1.0, type_id="100", cot="7",  common_addr="1")
            )
        if term:
            packets.append(
                _make_iec101_pkt(number=3, epoch=5.0, type_id="100", cot="10", common_addr="1")
            )
        return packets

    def test_gi_act_actcon_actterm_matched(self):
        timings = _build_timings(_detect_events(self._gi_sequence()))
        assert len(timings) == 1
        rec = timings[0]
        assert rec.command_type == "C_IC_NA_1"
        assert rec.act_packet == 1
        assert rec.con_packet == 2
        assert rec.term_packet == 3

    def test_actcon_delay_ms(self):
        timings = _build_timings(_detect_events(self._gi_sequence()))
        assert timings[0].actcon_delay_ms == pytest.approx(1000.0)

    def test_actterm_duration_ms(self):
        timings = _build_timings(_detect_events(self._gi_sequence()))
        assert timings[0].actterm_duration_ms == pytest.approx(5000.0)

    def test_missing_actcon(self):
        timings = _build_timings(_detect_events(self._gi_sequence(con=False, term=False)))
        assert timings[0].con_packet is None
        assert timings[0].actcon_delay_ms is None

    def test_missing_actterm(self):
        timings = _build_timings(_detect_events(self._gi_sequence(term=False)))
        assert timings[0].con_packet == 2
        assert timings[0].term_packet is None

    def test_sc_command_correlated(self):
        pkts = [
            _make_iec101_pkt(number=1, epoch=0.0, type_id="45", cot="6",  common_addr="1"),
            _make_iec101_pkt(number=2, epoch=0.5, type_id="45", cot="7",  common_addr="1"),
        ]
        timings = _build_timings(_detect_events(pkts))
        assert timings[0].command_type == "C_SC_NA_1"
        assert timings[0].actcon_delay_ms == pytest.approx(500.0)

    def test_empty_list(self):
        assert _build_timings([]) == []


class TestIEC101TimelineBuilder:
    def test_timeline_entry_count(self):
        pkts = [
            _make_iec101_pkt(number=1, epoch=0.0, type_id="100", cot="6"),
            _make_iec101_pkt(number=2, epoch=1.0, type_id="100", cot="7"),
        ]
        timeline = _build_timeline(_detect_events(pkts))
        assert len(timeline) == 2

    def test_timeline_entry_has_flow_from_ip(self):
        pkt = _make_iec101_pkt(src_ip="10.0.0.1", dst_ip="10.0.0.2")
        tl = _build_timeline(_detect_events([pkt]))
        assert "10.0.0.1" in tl[0].flow

    def test_timeline_entry_has_direction_as_flow_when_no_ip(self):
        pkt = _make_iec101_pkt(src_ip="", dst_ip="", direction="master→slave")
        tl = _build_timeline(_detect_events([pkt]))
        assert tl[0].flow == "master→slave"

    def test_timeline_detail_includes_type_id_label(self):
        pkt = _make_iec101_pkt(type_id="100", cot="6", common_addr="1")
        tl = _build_timeline(_detect_events([pkt]))
        assert "C_IC_NA_1" in tl[0].detail

    def test_timeline_detail_includes_ca(self):
        pkt = _make_iec101_pkt(type_id="100", cot="6", common_addr="5")
        tl = _build_timeline(_detect_events([pkt]))
        assert "CA=5" in tl[0].detail

    def test_timeline_detail_includes_link_addr(self):
        pkt = _make_iec101_pkt(type_id="100", cot="6", link_addr="3")
        tl = _build_timeline(_detect_events([pkt]))
        assert "LA=3" in tl[0].detail


class TestIEC101DeepAnalyzeFull:
    def _run(self, packets, threshold=3000):
        return analyze_deep(packets, delay_threshold_ms=threshold)

    def test_returns_deep_summary(self):
        result = self._run([])
        assert isinstance(result, IEC101DeepSummary)

    def test_base_stats_populated(self):
        pkts = [_make_iec101_pkt(type_id="100", cot="6", is_interrogation=True)]
        result = self._run(pkts)
        assert result.base.total_packets == 1
        assert result.base.interrogation_count == 1

    def test_event_type_counts_populated(self):
        pkts = [
            _make_iec101_pkt(number=1, epoch=0.0, type_id="100", cot="6"),
            _make_iec101_pkt(number=2, epoch=1.0, type_id="100", cot="7"),
        ]
        result = self._run(pkts)
        assert result.event_type_counts.get("C_IC_NA_1 Act") == 1
        assert result.event_type_counts.get("C_IC_NA_1 ActCon") == 1

    def test_timeline_populated(self):
        pkts = [_make_iec101_pkt(type_id="100", cot="6")]
        result = self._run(pkts)
        assert len(result.timeline) == 1

    def test_timing_populated(self):
        pkts = [
            _make_iec101_pkt(number=1, epoch=0.0, type_id="100", cot="6", common_addr="1"),
            _make_iec101_pkt(number=2, epoch=1.5, type_id="100", cot="7", common_addr="1"),
        ]
        result = self._run(pkts)
        assert len(result.timings) == 1
        assert result.timings[0].actcon_delay_ms == pytest.approx(1500.0)

    def test_default_threshold(self):
        assert DEFAULT_DELAY_THRESHOLD_MS == 3000


class TestIEC101DeepRules:
    def _ctx(self, timings=None, events=None, threshold=3000):
        from scada_analyzer.rules.iec101_rule_set import IEC101RuleContext
        return IEC101RuleContext(
            timings=timings or [],
            events=events or [],
            delay_threshold_ms=threshold,
        )

    def test_act_no_confirm_fires(self):
        rec = IEC101TimingRecord("C_SC_NA_1", act_packet=1, act_epoch=0.0)
        issues = IEC101ActNoConfirmRule().evaluate(self._ctx(timings=[rec]))
        assert len(issues) == 1
        assert issues[0].rule_id == "IEC101_ACT_NO_CONFIRM"

    def test_act_no_confirm_silent_when_confirmed(self):
        rec = IEC101TimingRecord("C_SC_NA_1", act_packet=1, act_epoch=0.0,
                                  con_packet=2, con_epoch=0.5)
        issues = IEC101ActNoConfirmRule().evaluate(self._ctx(timings=[rec]))
        assert issues == []

    def test_interrogation_no_term_fires(self):
        rec = IEC101TimingRecord("C_IC_NA_1", act_packet=1, act_epoch=0.0,
                                  con_packet=2, con_epoch=1.0)
        issues = IEC101InterrogationNoTermRule().evaluate(self._ctx(timings=[rec]))
        assert len(issues) == 1
        assert issues[0].rule_id == "IEC101_INTERROGATION_NO_TERM"

    def test_interrogation_no_term_silent_when_complete(self):
        rec = IEC101TimingRecord("C_IC_NA_1", act_packet=1, act_epoch=0.0,
                                  con_packet=2, con_epoch=1.0,
                                  term_packet=3, term_epoch=5.0)
        issues = IEC101InterrogationNoTermRule().evaluate(self._ctx(timings=[rec]))
        assert issues == []

    def test_interrogation_no_term_silent_for_sc(self):
        # SC commands don't require ActTerm
        rec = IEC101TimingRecord("C_SC_NA_1", act_packet=1, act_epoch=0.0,
                                  con_packet=2, con_epoch=0.5)
        issues = IEC101InterrogationNoTermRule().evaluate(self._ctx(timings=[rec]))
        assert issues == []

    def test_response_delay_fires(self):
        rec = IEC101TimingRecord("C_SC_NA_1", act_packet=1, act_epoch=0.0,
                                  con_packet=2, con_epoch=5.0)
        issues = IEC101ResponseDelayRule().evaluate(self._ctx(timings=[rec], threshold=3000))
        assert len(issues) == 1
        assert issues[0].rule_id == "IEC101_RESPONSE_DELAY_EXCEEDED"

    def test_response_delay_silent_below_threshold(self):
        rec = IEC101TimingRecord("C_SC_NA_1", act_packet=1, act_epoch=0.0,
                                  con_packet=2, con_epoch=1.0)
        issues = IEC101ResponseDelayRule().evaluate(self._ctx(timings=[rec], threshold=3000))
        assert issues == []

    def test_response_delay_no_actcon_no_fire(self):
        rec = IEC101TimingRecord("C_SC_NA_1", act_packet=1, act_epoch=0.0)
        issues = IEC101ResponseDelayRule().evaluate(self._ctx(timings=[rec]))
        assert issues == []

    def test_negative_ack_deep_fires(self):
        from scada_analyzer.rules.iec101_deep import _detect_events
        pkt = _make_iec101_pkt(type_id="100", cot="44", is_negative_ack=True)
        events = _detect_events([pkt])
        issues = IEC101NegativeAckDeepRule().evaluate(self._ctx(events=events))
        assert len(issues) == 1
        assert issues[0].rule_id == "IEC101_NEGATIVE_ACK_DEEP"
        assert issues[0].severity == "ERROR"

    def test_deep_engine_runs_without_error(self):
        pkts = [_make_iec101_pkt(type_id="100", cot="6", is_interrogation=True)]
        result = analyze_deep(pkts)
        assert isinstance(result.warnings, list)

    def test_deep_engine_registers_deep_rules(self):
        engine = deep_engine()
        rule_ids = {r.rule_id for r in engine.rules}
        assert "IEC101_ACT_NO_CONFIRM" in rule_ids
        assert "IEC101_INTERROGATION_NO_TERM" in rule_ids
        assert "IEC101_RESPONSE_DELAY_EXCEEDED" in rule_ids
        assert "IEC101_NEGATIVE_ACK_DEEP" in rule_ids


class TestIEC101DeepTextReport:
    def _make_deep(self):
        pkts = [
            _make_iec101_pkt(number=1, epoch=0.0, type_id="100", cot="6",
                             common_addr="1", is_interrogation=True),
            _make_iec101_pkt(number=2, epoch=1.5, type_id="100", cot="7", common_addr="1"),
            _make_iec101_pkt(number=3, epoch=6.0, type_id="100", cot="10", common_addr="1"),
        ]
        return analyze_deep(pkts)

    def test_returns_string(self):
        result = text_report.render_iec101_deep(self._make_deep(), "t.pcap")
        assert isinstance(result, str)

    def test_contains_header(self):
        result = text_report.render_iec101_deep(self._make_deep(), "t.pcap")
        assert "IEC 60870-5-101" in result
        assert "Deep" in result

    def test_contains_timing_section(self):
        result = text_report.render_iec101_deep(self._make_deep(), "t.pcap")
        assert "TIMING ANALYSIS" in result

    def test_timeline_shown_when_requested(self):
        result = text_report.render_iec101_deep(self._make_deep(), "t.pcap",
                                                 show_timeline=True)
        assert "PROTOCOL TIMELINE" in result

    def test_timeline_hidden_by_default(self):
        result = text_report.render_iec101_deep(self._make_deep(), "t.pcap",
                                                 show_timeline=False)
        assert "PROTOCOL TIMELINE" not in result

    def test_details_shown_when_requested(self):
        result = text_report.render_iec101_deep(self._make_deep(), "t.pcap",
                                                 show_details=True)
        assert "PACKET DETAILS" in result

    def test_details_hidden_by_default(self):
        result = text_report.render_iec101_deep(self._make_deep(), "t.pcap",
                                                 show_details=False)
        assert "PACKET DETAILS" not in result

    def test_issues_section_present(self):
        result = text_report.render_iec101_deep(self._make_deep(), "t.pcap")
        assert "ISSUES" in result

    def test_event_type_distribution_shown(self):
        result = text_report.render_iec101_deep(self._make_deep(), "t.pcap")
        assert "EVENT TYPE DISTRIBUTION" in result


class TestIEC101DeepJsonReport:
    def _make_deep(self):
        pkts = [
            _make_iec101_pkt(number=1, epoch=0.0, type_id="100", cot="6", common_addr="1"),
            _make_iec101_pkt(number=2, epoch=2.0, type_id="100", cot="7", common_addr="1"),
        ]
        return analyze_deep(pkts)

    def test_returns_valid_json(self):
        data = json.loads(json_report.render_iec101_deep(self._make_deep(), "t.pcap"))
        assert isinstance(data, dict)

    def test_protocol_key(self):
        data = json.loads(json_report.render_iec101_deep(self._make_deep(), "t.pcap"))
        assert data["protocol"] == "IEC 60870-5-101"

    def test_events_key(self):
        data = json.loads(json_report.render_iec101_deep(self._make_deep(), "t.pcap"))
        assert "events" in data
        assert len(data["events"]) == 2

    def test_timings_key(self):
        data = json.loads(json_report.render_iec101_deep(self._make_deep(), "t.pcap"))
        assert "timings" in data
        assert data["timings"][0]["command_type"] == "C_IC_NA_1"

    def test_timeline_key(self):
        data = json.loads(json_report.render_iec101_deep(self._make_deep(), "t.pcap"))
        assert "timeline" in data

    def test_issues_key(self):
        data = json.loads(json_report.render_iec101_deep(self._make_deep(), "t.pcap"))
        assert "issues" in data

    def test_statistics_key(self):
        data = json.loads(json_report.render_iec101_deep(self._make_deep(), "t.pcap"))
        assert data["statistics"]["total_packets"] == 2

    def test_actcon_delay_in_timing(self):
        data = json.loads(json_report.render_iec101_deep(self._make_deep(), "t.pcap"))
        assert data["timings"][0]["actcon_delay_ms"] == pytest.approx(2000.0)


class TestIEC101DeepHtmlReport:
    from scada_analyzer.reports import html_report as _html

    def _make_deep(self):
        pkts = [
            _make_iec101_pkt(number=1, epoch=0.0, type_id="100", cot="6", common_addr="1"),
            _make_iec101_pkt(number=2, epoch=1.0, type_id="100", cot="7", common_addr="1"),
        ]
        return analyze_deep(pkts)

    def test_returns_string(self):
        from scada_analyzer.reports import html_report
        out = html_report.render_iec101_deep(self._make_deep(), "t.pcap")
        assert isinstance(out, str)

    def test_is_valid_html(self):
        from scada_analyzer.reports import html_report
        out = html_report.render_iec101_deep(self._make_deep(), "t.pcap")
        assert "<!DOCTYPE html>" in out
        assert "</html>" in out

    def test_protocol_label(self):
        from scada_analyzer.reports import html_report
        out = html_report.render_iec101_deep(self._make_deep(), "t.pcap")
        assert "IEC 60870-5-101" in out

    def test_five_tabs(self):
        from scada_analyzer.reports import html_report
        out = html_report.render_iec101_deep(self._make_deep(), "t.pcap")
        for tid in ("tab-summary", "tab-issues", "tab-timing", "tab-timeline", "tab-details"):
            assert tid in out

    def test_no_external_resources(self):
        from scada_analyzer.reports import html_report
        out = html_report.render_iec101_deep(self._make_deep(), "t.pcap")
        assert "http://" not in out
        assert 'src="' not in out

    def test_footer_present(self):
        from scada_analyzer.reports import html_report
        out = html_report.render_iec101_deep(self._make_deep(), "t.pcap")
        assert "scada-analyzer" in out

    def test_timing_table(self):
        from scada_analyzer.reports import html_report
        out = html_report.render_iec101_deep(self._make_deep(), "t.pcap")
        assert "C_IC_NA_1" in out
        assert "1000" in out  # 1000 ms actcon delay

    def test_issues_rendered(self):
        from scada_analyzer.reports import html_report
        # GI act without actterm → IEC101_INTERROGATION_NO_TERM warning
        pkts = [
            _make_iec101_pkt(number=1, epoch=0.0, type_id="100", cot="6", common_addr="1"),
            _make_iec101_pkt(number=2, epoch=1.0, type_id="100", cot="7", common_addr="1"),
            # no actterm
        ]
        deep = analyze_deep(pkts)
        out = html_report.render_iec101_deep(deep, "t.pcap")
        assert "badge-WARNING" in out

    def test_xss_escaping(self):
        from scada_analyzer.reports import html_report
        out = html_report.render_iec101_deep(self._make_deep(), "<evil>.pcap")
        assert "<evil>" not in out


class TestIEC101CLIDeepOptions:
    def test_iec101_delay_threshold_default(self):
        parser = build_parser()
        args = parser.parse_args(["analyze", "t.pcap", "--protocol", "iec101"])
        assert args.iec101_delay_threshold_ms == DEFAULT_DELAY_THRESHOLD_MS

    def test_iec101_delay_threshold_custom(self):
        parser = build_parser()
        args = parser.parse_args([
            "analyze", "t.pcap", "--protocol", "iec101",
            "--iec101-delay-threshold-ms", "5000",
        ])
        assert args.iec101_delay_threshold_ms == 5000

    def test_timeline_flag_accepted(self):
        parser = build_parser()
        args = parser.parse_args([
            "analyze", "t.pcap", "--protocol", "iec101", "--timeline",
        ])
        assert args.timeline is True

    def test_details_flag_accepted(self):
        parser = build_parser()
        args = parser.parse_args([
            "analyze", "t.pcap", "--protocol", "iec101", "--details",
        ])
        assert args.details is True

    def test_html_report_flag_accepted(self):
        parser = build_parser()
        args = parser.parse_args([
            "analyze", "t.pcap", "--protocol", "iec101", "--html-report", "out.html",
        ])
        assert args.html_report == "out.html"
