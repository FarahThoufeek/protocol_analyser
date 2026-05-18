"""Basic unit tests for parsers and rules — no tshark or PCAP file required."""

import unittest

from scada_analyzer.capture.tshark_runner import Packet
from scada_analyzer.parsers import iec104 as iec104_parser
from scada_analyzer.parsers import dnp3 as dnp3_parser
from scada_analyzer.rules import iec104_rules, dnp3_rules


def _make_packet(**kwargs) -> Packet:
    defaults = dict(
        number=1,
        timestamp="2024-01-01 00:00:00",
        timestamp_epoch=0.0,
        src_ip="192.168.1.1",
        dst_ip="192.168.1.2",
        src_port="2404",
        dst_port="2404",
        protocol="",
        info="",
        raw={},
    )
    defaults.update(kwargs)
    return Packet(**defaults)


class TestIEC104Parser(unittest.TestCase):
    def test_empty_input(self):
        result = iec104_parser.parse([])
        self.assertEqual(result, [])

    def test_interrogation_from_type_id(self):
        pkt = _make_packet(raw={"iec104.type_id": "100", "iec104.apci.type": "0"})
        result = iec104_parser.parse([pkt])
        self.assertTrue(result[0].is_interrogation)

    def test_interrogation_from_info_text(self):
        pkt = _make_packet(info="General interrogation command")
        result = iec104_parser.parse([pkt])
        self.assertTrue(result[0].is_interrogation)

    def test_control_from_type_id(self):
        pkt = _make_packet(raw={"iec104.type_id": "45", "iec104.apci.type": "0"})
        result = iec104_parser.parse([pkt])
        self.assertTrue(result[0].is_control)

    def test_apci_i_frame(self):
        pkt = _make_packet(raw={"iec104.apci.type": "0"})
        result = iec104_parser.parse([pkt])
        self.assertEqual(result[0].apci_type, "I-frame")

    def test_u_frame_startdt(self):
        pkt = _make_packet(raw={"iec104.apci.type": "3", "iec104.apci.uType": "1"})
        result = iec104_parser.parse([pkt])
        self.assertEqual(result[0].apci_type, "U-frame")
        self.assertEqual(result[0].u_type_label, "STARTDT act")


class TestIEC104Rules(unittest.TestCase):
    def test_no_packets_yields_warning(self):
        summary = iec104_rules.analyze([])
        severities = [f.severity for f in summary.findings]
        self.assertIn("WARNING", severities)

    def test_no_i_frames_yields_warning(self):
        pkts = iec104_parser.parse([_make_packet(raw={"iec104.apci.type": "3"})])
        summary = iec104_rules.analyze(pkts)
        messages = [f.message for f in summary.findings]
        self.assertTrue(any("I-frame" in m for m in messages))

    def test_interrogation_counted(self):
        pkt = _make_packet(raw={"iec104.type_id": "100", "iec104.apci.type": "0"})
        pkts = iec104_parser.parse([pkt])
        summary = iec104_rules.analyze(pkts)
        self.assertEqual(summary.interrogation_count, 1)


class TestDNP3Parser(unittest.TestCase):
    def test_empty_input(self):
        result = dnp3_parser.parse([])
        self.assertEqual(result, [])

    def test_unsolicited_from_func(self):
        pkt = _make_packet(raw={"dnp3.al.func": "0x82", "dnp3.ctl.dir": "0"})
        result = dnp3_parser.parse([pkt])
        self.assertTrue(result[0].is_unsolicited)

    def test_control_from_func(self):
        pkt = _make_packet(raw={"dnp3.al.func": "0x05", "dnp3.ctl.dir": "1"})
        result = dnp3_parser.parse([pkt])
        self.assertTrue(result[0].is_control)

    def test_direction_master(self):
        pkt = _make_packet(raw={"dnp3.ctl.dir": "1"})
        result = dnp3_parser.parse([pkt])
        self.assertEqual(result[0].direction, "master→outstation")

    def test_direction_outstation(self):
        pkt = _make_packet(raw={"dnp3.ctl.dir": "0"})
        result = dnp3_parser.parse([pkt])
        self.assertEqual(result[0].direction, "outstation→master")


class TestDNP3Rules(unittest.TestCase):
    def test_no_packets_yields_warning(self):
        summary = dnp3_rules.analyze([])
        self.assertTrue(any(f.severity == "WARNING" for f in summary.findings))

    def test_unsolicited_counted(self):
        pkt = _make_packet(raw={"dnp3.al.func": "0x82"})
        pkts = dnp3_parser.parse([pkt])
        summary = dnp3_rules.analyze(pkts)
        self.assertEqual(summary.unsolicited_count, 1)


if __name__ == "__main__":
    unittest.main()
