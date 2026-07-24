"""Deep-analysis tests for IEC 60870-5-104 — no tshark or PCAP file required.

All tests create Packet objects directly (simulating what tshark_runner would return)
and drive the parsers, event detector, timing engine, and warning rules in isolation.
"""

import unittest

from scada_analyzer.capture.tshark_runner import Packet
from scada_analyzer.parsers import iec104 as iec104_parser
from scada_analyzer.parsers.iec104_events import detect_events, EventType
from scada_analyzer.rules.iec104_deep import analyze_deep, DEFAULT_DELAY_THRESHOLD_MS


# ---------------------------------------------------------------------------
# Helpers — build synthetic Packet objects from layer dicts
# ---------------------------------------------------------------------------

def _pkt(
    number: int,
    layers: dict,
    src_ip: str = "10.0.0.1",
    dst_ip: str = "10.0.0.2",
    src_port: str = "2404",
    dst_port: str = "2404",
    timestamp: str = "Jan  1, 2024 12:00:00.000000000 UTC",
    epoch: float = 0.0,
    info: str = "",
) -> Packet:
    return Packet(
        number=number,
        timestamp=timestamp,
        timestamp_epoch=epoch,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol="eth:ethertype:ip:tcp:iec104",
        info=info,
        raw=layers,
    )


def _i_frame(number: int, type_id: str, cot: str, **kw) -> Packet:
    """I-frame packet with ASDU fields."""
    layers = {
        "iec104.apci.type": "0",
        "iec104.type_id": type_id,
        "iec104.causeTx": cot,
        "iec104.addr": "1",
        "iec104.ioa": "1024",
    }
    return _pkt(number, layers, **kw)


def _u_frame(number: int, utype: str, **kw) -> Packet:
    """U-frame packet."""
    layers = {
        "iec104.apci.type": "3",
        "iec104.apci.uType": utype,
    }
    return _pkt(number, layers, **kw)


# ---------------------------------------------------------------------------
# Parser tests
# ---------------------------------------------------------------------------


class TestIEC104ParserDeep(unittest.TestCase):
    def test_ports_extracted(self):
        pkt = _pkt(1, {}, src_port="12345", dst_port="2404")
        result = iec104_parser.parse([pkt])
        self.assertEqual(result[0].src_port, "12345")
        self.assertEqual(result[0].dst_port, "2404")

    def test_timestamp_epoch_propagated(self):
        pkt = _pkt(1, {}, epoch=1704067200.5)
        result = iec104_parser.parse([pkt])
        self.assertAlmostEqual(result[0].timestamp_epoch, 1704067200.5)

    def test_type_id_label_resolved(self):
        pkt = _i_frame(1, type_id="100", cot="6")
        result = iec104_parser.parse([pkt])
        self.assertEqual(result[0].type_id_label, "C_IC_NA_1")

    def test_cot_label_resolved(self):
        pkt = _i_frame(1, type_id="100", cot="7")
        result = iec104_parser.parse([pkt])
        self.assertEqual(result[0].cot_label, "ActCon")

    def test_extended_cot_labels_resolved(self):
        expected = {
            "20": "Interrogation",
            "21": "CounterInterrogation",
            "40": "ParameterActivation",
            "44": "Test",
            "45": "ResetProcess",
            "70": "EndOfInitialization",
        }
        for cot, label in expected.items():
            with self.subTest(cot=cot):
                pkt = _i_frame(1, type_id="100", cot=cot)
                result = iec104_parser.parse([pkt])
                self.assertEqual(result[0].cot_label, label)

    def test_fallback_to_iec60870_asdu_fields(self):
        """Parser must resolve iec60870_asdu.* field names (Wireshark 4.x variant)."""
        layers = {
            "iec104.apci.type": "0",
            "iec60870_asdu.type": "45",   # new-style field, no iec104.type_id
            "iec60870_asdu.causetx": "6",
            "iec60870_asdu.addr": "2",
            "iec60870_asdu.ioa": "512",
        }
        pkt = _pkt(5, layers)
        result = iec104_parser.parse([pkt])
        self.assertEqual(result[0].type_id, "45")
        self.assertEqual(result[0].type_id_label, "C_SC_NA_1")
        self.assertEqual(result[0].cot, "6")
        self.assertEqual(result[0].common_addr, "2")
        self.assertEqual(result[0].ioa, "512")

    def test_asdu_sequence_fields_and_ioa_range(self):
        layers = {
            "iec60870_104.apci.type": "0",
            "iec60870_asdu.typeid": "1",
            "iec60870_asdu.causetx": "3",
            "iec60870_asdu.addr": "2",
            "iec60870_asdu.oa": "7",
            "iec60870_asdu.ioa": ["100", "101", "102"],
            "iec60870_asdu.sq": "1",
            "iec60870_asdu.numix": "3",
        }
        pkt = _pkt(7, layers)
        result = iec104_parser.parse([pkt])
        self.assertEqual(result[0].originator_addr, "7")
        self.assertEqual(result[0].ioas, ["100", "101", "102"])
        self.assertEqual(result[0].ioa, "100")
        self.assertEqual(result[0].sq, "1")
        self.assertEqual(result[0].numix, "3")

    def test_multiple_type_ids_are_preserved(self):
        layers = {
            "iec60870_104.apci.type": "0",
            "iec60870_asdu.typeid": ["1", "30", "45"],
            "iec60870_asdu.causetx": "3",
        }
        pkt = _pkt(8, layers)
        result = iec104_parser.parse([pkt])
        self.assertEqual(result[0].type_id, "1")
        self.assertEqual(result[0].type_ids, ["1", "30", "45"])
        self.assertEqual(result[0].type_id_labels, ["M_SP_NA_1", "M_SP_TB_1", "C_SC_NA_1"])

    def test_cause_negative_and_test_flags(self):
        layers = {
            "iec60870_104.apci.type": "0",
            "iec60870_asdu.typeid": "45",
            "iec60870_asdu.causetx": "6",
            "iec60870_asdu.causetx.negative": "1",
            "iec60870_asdu.causetx.test": "0",
        }
        pkt = _pkt(9, layers)
        result = iec104_parser.parse([pkt])
        self.assertIs(result[0].negative, True)
        self.assertIs(result[0].test, False)

    def test_cause_flags_default_false_when_cot_present(self):
        layers = {
            "iec60870_104.apci.type": "0",
            "iec60870_asdu.typeid": "45",
            "iec60870_asdu.causetx": "6",
        }
        pkt = _pkt(10, layers)
        result = iec104_parser.parse([pkt])
        self.assertIs(result[0].negative, False)
        self.assertIs(result[0].test, False)

    def test_fallback_to_iec60870_104_apci_fields(self):
        """Parser must resolve iec60870_104.* APCI field names."""
        layers = {
            "iec60870_104.apci.type": "3",
            "iec60870_104.apci.utype": "16",   # TESTFR act
        }
        pkt = _pkt(6, layers)
        result = iec104_parser.parse([pkt])
        self.assertEqual(result[0].apci_type, "U-frame")
        self.assertEqual(result[0].u_type_label, "TESTFR act")
        self.assertTrue(result[0].is_test_frame)

    def test_is_test_frame_flag(self):
        pkt = _u_frame(2, utype="16")  # TESTFR act
        result = iec104_parser.parse([pkt])
        self.assertTrue(result[0].is_test_frame)

    def test_is_test_frame_false_for_startdt(self):
        pkt = _u_frame(3, utype="1")  # STARTDT act
        result = iec104_parser.parse([pkt])
        self.assertFalse(result[0].is_test_frame)


# ---------------------------------------------------------------------------
# Event detection tests
# ---------------------------------------------------------------------------


class TestIEC104EventDetection(unittest.TestCase):

    def _parse_and_detect(self, pkts):
        return detect_events(iec104_parser.parse(pkts))

    def test_gi_act(self):
        events = self._parse_and_detect([_i_frame(1, "100", "6", epoch=0.0)])
        self.assertEqual(events[0].event_type, EventType.GI_ACT)

    def test_gi_actcon(self):
        events = self._parse_and_detect([_i_frame(2, "100", "7", epoch=0.5)])
        self.assertEqual(events[0].event_type, EventType.GI_ACTCON)

    def test_gi_actterm(self):
        events = self._parse_and_detect([_i_frame(3, "100", "10", epoch=5.0)])
        self.assertEqual(events[0].event_type, EventType.GI_ACTTERM)

    def test_sc_act(self):
        events = self._parse_and_detect([_i_frame(4, "45", "6")])
        self.assertEqual(events[0].event_type, EventType.SC_ACT)

    def test_sc_actcon(self):
        events = self._parse_and_detect([_i_frame(5, "45", "7")])
        self.assertEqual(events[0].event_type, EventType.SC_ACTCON)

    def test_dc_act(self):
        events = self._parse_and_detect([_i_frame(6, "46", "6")])
        self.assertEqual(events[0].event_type, EventType.DC_ACT)

    def test_se_na_act(self):
        events = self._parse_and_detect([_i_frame(7, "48", "6")])
        self.assertEqual(events[0].event_type, EventType.SE_NA_ACT)

    def test_se_nb_act(self):
        events = self._parse_and_detect([_i_frame(8, "49", "6")])
        self.assertEqual(events[0].event_type, EventType.SE_NB_ACT)

    def test_se_nc_act(self):
        events = self._parse_and_detect([_i_frame(9, "50", "6")])
        self.assertEqual(events[0].event_type, EventType.SE_NC_ACT)

    def test_testfr_act(self):
        events = self._parse_and_detect([_u_frame(10, "16")])
        self.assertEqual(events[0].event_type, EventType.TESTFR_ACT)

    def test_testfr_con(self):
        events = self._parse_and_detect([_u_frame(11, "32")])
        self.assertEqual(events[0].event_type, EventType.TESTFR_CON)

    def test_startdt_act(self):
        events = self._parse_and_detect([_u_frame(12, "1")])
        self.assertEqual(events[0].event_type, EventType.STARTDT_ACT)

    def test_monitoring_data(self):
        events = self._parse_and_detect([_i_frame(13, "1", "3")])   # M_SP_NA_1 Spontaneous
        self.assertEqual(events[0].event_type, EventType.MONITORING_DATA)

    def test_info_text_fallback_gi(self):
        """Event detection must fall back to info text when tshark fields are absent."""
        pkt = _pkt(20, {}, info="C_IC_NA_1 General interrogation")
        events = self._parse_and_detect([pkt])
        self.assertEqual(events[0].event_type, EventType.GI_ACT)

    def test_info_text_fallback_testfr(self):
        pkt = _pkt(21, {}, info="TESTFR act")
        events = self._parse_and_detect([pkt])
        self.assertEqual(events[0].event_type, EventType.TESTFR_ACT)

    def test_event_hms_extraction(self):
        pkt = _i_frame(1, "100", "6", timestamp="Jan  1, 2024 12:01:10.350000000 UTC", epoch=1.0)
        events = self._parse_and_detect([pkt])
        self.assertIn("12:01:10", events[0].hms)

    def test_event_flow(self):
        pkt = _i_frame(1, "100", "6", src_ip="10.0.0.1", dst_ip="10.0.0.2",
                       src_port="12345", dst_port="2404")
        events = self._parse_and_detect([pkt])
        self.assertIn("10.0.0.1:12345", events[0].flow)
        self.assertIn("10.0.0.2:2404", events[0].flow)


# ---------------------------------------------------------------------------
# Timing analysis tests
# ---------------------------------------------------------------------------


class TestIEC104Timing(unittest.TestCase):

    def _make_gi_sequence(self, act_epoch=0.0, con_epoch=0.3, term_epoch=5.0):
        """Full GI: Act → ActCon → ActTerm."""
        return [
            _i_frame(1, "100", "6", epoch=act_epoch),
            _i_frame(2, "100", "7", epoch=con_epoch),
            _i_frame(3, "100", "10", epoch=term_epoch),
        ]

    def test_actcon_delay_calculated(self):
        pkts = self._make_gi_sequence(act_epoch=0.0, con_epoch=0.5)
        summary = analyze_deep(iec104_parser.parse(pkts))
        self.assertEqual(len(summary.timings), 1)
        self.assertAlmostEqual(summary.timings[0].actcon_delay_ms, 500.0, places=1)

    def test_actterm_duration_calculated(self):
        pkts = self._make_gi_sequence(act_epoch=0.0, con_epoch=0.3, term_epoch=6.0)
        summary = analyze_deep(iec104_parser.parse(pkts))
        self.assertAlmostEqual(summary.timings[0].actterm_duration_ms, 6000.0, places=1)

    def test_missing_actcon(self):
        pkts = [_i_frame(1, "100", "6", epoch=0.0)]  # activation only
        summary = analyze_deep(iec104_parser.parse(pkts))
        self.assertIsNone(summary.timings[0].con_packet)
        self.assertIsNone(summary.timings[0].actcon_delay_ms)

    def test_missing_actterm(self):
        pkts = [
            _i_frame(1, "100", "6", epoch=0.0),
            _i_frame(2, "100", "7", epoch=0.2),
        ]
        summary = analyze_deep(iec104_parser.parse(pkts))
        self.assertIsNone(summary.timings[0].term_packet)

    def test_multiple_commands_timed_independently(self):
        pkts = [
            _i_frame(1, "45", "6", epoch=0.0),   # SC Act
            _i_frame(2, "45", "7", epoch=0.1),   # SC ActCon
            _i_frame(3, "46", "6", epoch=1.0),   # DC Act
            _i_frame(4, "46", "7", epoch=1.4),   # DC ActCon
        ]
        summary = analyze_deep(iec104_parser.parse(pkts))
        sc_rec = next(r for r in summary.timings if r.command_type == "C_SC_NA_1")
        dc_rec = next(r for r in summary.timings if r.command_type == "C_DC_NA_1")
        self.assertAlmostEqual(sc_rec.actcon_delay_ms, 100.0, places=1)
        self.assertAlmostEqual(dc_rec.actcon_delay_ms, 400.0, places=1)


# ---------------------------------------------------------------------------
# Warning rules tests
# ---------------------------------------------------------------------------


class TestIEC104Warnings(unittest.TestCase):

    def _warnings(self, pkts, threshold=DEFAULT_DELAY_THRESHOLD_MS):
        summary = analyze_deep(iec104_parser.parse(pkts), delay_threshold_ms=threshold)
        return summary.warnings

    def test_no_packets_warning(self):
        w = self._warnings([])
        self.assertTrue(any("No IEC" in f.message for f in w))

    def test_activation_without_confirmation_warning(self):
        pkts = [_i_frame(1, "100", "6", epoch=0.0)]
        w = self._warnings(pkts)
        self.assertTrue(any("no confirmation" in f.message for f in w))

    def test_no_warning_when_actcon_present(self):
        pkts = [
            _i_frame(1, "100", "6", epoch=0.0),
            _i_frame(2, "100", "7", epoch=0.1),
        ]
        w = self._warnings(pkts)
        self.assertFalse(any("no confirmation" in f.message for f in w))

    def test_delay_threshold_warning_triggered(self):
        pkts = [
            _i_frame(1, "45", "6", epoch=0.0),
            _i_frame(2, "45", "7", epoch=5.0),   # 5000 ms
        ]
        w = self._warnings(pkts, threshold=3000)
        self.assertTrue(any("exceeds" in f.message for f in w))

    def test_delay_threshold_warning_not_triggered_below(self):
        pkts = [
            _i_frame(1, "45", "6", epoch=0.0),
            _i_frame(2, "45", "7", epoch=1.0),   # 1000 ms
        ]
        w = self._warnings(pkts, threshold=3000)
        self.assertFalse(any("exceeds" in f.message for f in w))

    def test_actterm_missing_warning_for_gi(self):
        pkts = [
            _i_frame(1, "100", "6", epoch=0.0),
            _i_frame(2, "100", "7", epoch=0.3),
            # no ActTerm
        ]
        w = self._warnings(pkts)
        self.assertTrue(any("ActTerm" in f.message for f in w))

    def test_no_actterm_warning_for_sc(self):
        """C_SC_NA_1 does not require ActTerm — no warning expected."""
        pkts = [
            _i_frame(1, "45", "6", epoch=0.0),
            _i_frame(2, "45", "7", epoch=0.1),
        ]
        w = self._warnings(pkts)
        self.assertFalse(any("ActTerm" in f.message for f in w))


# ---------------------------------------------------------------------------
# Timeline tests
# ---------------------------------------------------------------------------


class TestIEC104Timeline(unittest.TestCase):

    def test_timeline_ordering(self):
        pkts = [
            _i_frame(1, "100", "6", epoch=0.0, timestamp="Jan 1, 2024 12:00:00.000000 UTC"),
            _i_frame(2, "100", "7", epoch=0.3, timestamp="Jan 1, 2024 12:00:00.300000 UTC"),
            _i_frame(3, "100", "10", epoch=5.0, timestamp="Jan 1, 2024 12:00:05.000000 UTC"),
        ]
        summary = analyze_deep(iec104_parser.parse(pkts))
        events = [te.event_label for te in summary.timeline]
        self.assertEqual(events, ["C_IC_NA_1 Act", "C_IC_NA_1 ActCon", "C_IC_NA_1 ActTerm"])

    def test_timeline_includes_flow(self):
        pkt = _i_frame(1, "100", "6", src_ip="192.168.1.10", dst_ip="192.168.1.20",
                       src_port="12345", dst_port="2404")
        summary = analyze_deep(iec104_parser.parse([pkt]))
        entry = summary.timeline[0]
        self.assertIn("192.168.1.10", entry.flow)

    def test_timeline_detail_contains_ca_and_ioa(self):
        layers = {
            "iec104.apci.type": "0",
            "iec104.type_id": "100",
            "iec104.causeTx": "6",
            "iec104.addr": "3",
            "iec104.ioa": "0",
        }
        pkt = _pkt(1, layers)
        summary = analyze_deep(iec104_parser.parse([pkt]))
        self.assertIn("CA=3", summary.timeline[0].detail)

    def test_event_type_counts(self):
        pkts = [
            _i_frame(1, "100", "6", epoch=0.0),
            _i_frame(2, "100", "7", epoch=0.3),
            _i_frame(3, "100", "10", epoch=5.0),
            _u_frame(4, utype="16"),  # TESTFR act
        ]
        summary = analyze_deep(iec104_parser.parse(pkts))
        self.assertEqual(summary.event_type_counts.get("C_IC_NA_1 Act"), 1)
        self.assertEqual(summary.event_type_counts.get("C_IC_NA_1 ActCon"), 1)
        self.assertEqual(summary.event_type_counts.get("C_IC_NA_1 ActTerm"), 1)
        self.assertEqual(summary.event_type_counts.get("TESTFR act"), 1)


# ---------------------------------------------------------------------------
# JSON report smoke test
# ---------------------------------------------------------------------------


class TestJSONReportDeep(unittest.TestCase):

    def test_json_output_is_valid(self):
        import json
        from scada_analyzer.reports import json_report

        pkts = [
            _i_frame(1, "100", "6", epoch=0.0),
            _i_frame(2, "100", "7", epoch=0.25),
            _i_frame(3, "100", "10", epoch=4.0),
        ]
        summary = analyze_deep(iec104_parser.parse(pkts))
        output = json_report.render_iec104_deep(summary, "test.pcap")
        data = json.loads(output)

        self.assertEqual(data["protocol"], "IEC 60870-5-104")
        self.assertIn("statistics", data)
        self.assertIn("events", data)
        self.assertIn("timeline", data)
        self.assertIn("timings", data)
        self.assertIn("findings", data)
        self.assertEqual(len(data["events"]), 3)
        self.assertEqual(len(data["timings"]), 1)
        self.assertAlmostEqual(data["timings"][0]["actcon_delay_ms"], 250.0, places=1)
        self.assertAlmostEqual(data["timings"][0]["actterm_duration_ms"], 4000.0, places=1)


if __name__ == "__main__":
    unittest.main()
