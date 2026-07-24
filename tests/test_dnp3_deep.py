"""DNP3 deep-analysis tests — no tshark or PCAP file required.

All tests build Packet objects directly (simulating tshark_runner output)
and exercise parsers, event detection, timing, warnings, and reports
in isolation.
"""

import json
import unittest

from scada_analyzer.capture.tshark_runner import Packet
from scada_analyzer.parsers import dnp3 as dnp3_parser
from scada_analyzer.parsers.dnp3_events import detect_events, DNP3EventType
from scada_analyzer.rules.dnp3_deep import analyze_deep, DEFAULT_DELAY_THRESHOLD_MS


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _pkt(
    number: int,
    layers: dict,
    src_ip: str = "10.0.0.1",
    dst_ip: str = "10.0.0.2",
    src_port: str = "20000",
    dst_port: str = "20000",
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
        protocol="eth:ethertype:ip:tcp:dnp3",
        info=info,
        raw=layers,
    )


def _fc_pkt(number: int, fc: str, dnp3_src: str = "1", dnp3_dst: str = "2", **kw) -> Packet:
    """Packet with a function code and DNP3 link addresses."""
    layers = {
        "dnp3.al.func": fc,
        "dnp3.src": dnp3_src,
        "dnp3.dst": dnp3_dst,
        "dnp3.ctl.dir": "1" if fc not in ("129", "130") else "0",
    }
    return _pkt(number, layers, **kw)


def _unsol_pkt(number: int, dnp3_src: str = "2", dnp3_dst: str = "1",
               obj_group: str = "2", obj_var: str = "1",
               obj_index: str = "174", biq: str = "1", **kw) -> Packet:
    """Unsolicited Response with binary input change."""
    layers = {
        "dnp3.al.func": "130",
        "dnp3.src": dnp3_src,
        "dnp3.dst": dnp3_dst,
        "dnp3.ctl.dir": "0",
        "dnp3.al.oblock.g": obj_group,
        "dnp3.al.oblock.v": obj_var,
        "dnp3.al.index": obj_index,
        "dnp3.al.biq.b": biq,
    }
    return _pkt(number, layers, src_ip="10.0.0.2", dst_ip="10.0.0.1", **kw)


def _confirm_pkt(number: int, dnp3_src: str = "1", dnp3_dst: str = "2", **kw) -> Packet:
    layers = {
        "dnp3.al.func": "0",
        "dnp3.src": dnp3_src,
        "dnp3.dst": dnp3_dst,
        "dnp3.ctl.dir": "1",
    }
    return _pkt(number, layers, **kw)


def _iin_pkt(number: int, iin_flags: dict, **kw) -> Packet:
    """Response packet with IIN flags set."""
    layers = {
        "dnp3.al.func": "129",
        "dnp3.src": "2",
        "dnp3.dst": "1",
        "dnp3.ctl.dir": "0",
    }
    layers.update(iin_flags)
    return _pkt(number, layers, **kw)


# ---------------------------------------------------------------------------
# Parser tests
# ---------------------------------------------------------------------------

class TestDNP3ParserDeep(unittest.TestCase):

    def test_ports_propagated(self):
        pkt = _fc_pkt(1, "1", src_port="54321", dst_port="20000")
        result = dnp3_parser.parse([_pkt(1, {"dnp3.al.func": "1"}, src_port="54321")])
        self.assertEqual(result[0].src_port, "54321")

    def test_epoch_propagated(self):
        pkt = _pkt(1, {}, epoch=1704067200.5)
        result = dnp3_parser.parse([pkt])
        self.assertAlmostEqual(result[0].timestamp_epoch, 1704067200.5)

    def test_func_code_decimal(self):
        pkt = _pkt(1, {"dnp3.al.func": "1"})
        result = dnp3_parser.parse([pkt])
        self.assertEqual(result[0].al_func, "1")
        self.assertEqual(result[0].al_func_label, "Read")

    def test_func_code_hex_normalised(self):
        """tshark may emit hex function codes — must normalise to decimal."""
        pkt = _pkt(1, {"dnp3.al.func": "0x01"})
        result = dnp3_parser.parse([pkt])
        self.assertEqual(result[0].al_func, "1")
        self.assertEqual(result[0].al_func_label, "Read")

    def test_func_code_hex_response(self):
        pkt = _pkt(1, {"dnp3.al.func": "0x81"})
        result = dnp3_parser.parse([pkt])
        self.assertEqual(result[0].al_func, "129")
        self.assertEqual(result[0].al_func_label, "Response")

    def test_func_code_hex_unsolicited(self):
        pkt = _pkt(1, {"dnp3.al.func": "0x82"})
        result = dnp3_parser.parse([pkt])
        self.assertEqual(result[0].al_func, "130")
        self.assertTrue(result[0].is_unsolicited)

    def test_dnp3_src_dst_primary_key(self):
        pkt = _pkt(1, {"dnp3.src": "10", "dnp3.dst": "20"})
        result = dnp3_parser.parse([pkt])
        self.assertEqual(result[0].dnp3_src, "10")
        self.assertEqual(result[0].dnp3_dst, "20")

    def test_dnp3_dl_src_dst_fallback(self):
        """Parser must resolve dnp3.dl.src / dnp3.dl.dst fallback."""
        pkt = _pkt(1, {"dnp3.dl.src": "5", "dnp3.dl.dst": "6"})
        result = dnp3_parser.parse([pkt])
        self.assertEqual(result[0].dnp3_src, "5")
        self.assertEqual(result[0].dnp3_dst, "6")

    def test_obj_group_variation_extracted(self):
        pkt = _pkt(1, {"dnp3.al.func": "130", "dnp3.al.oblock.g": "2", "dnp3.al.oblock.v": "1"})
        result = dnp3_parser.parse([pkt])
        self.assertEqual(result[0].obj_group, "2")
        self.assertEqual(result[0].obj_variation, "1")
        self.assertEqual(result[0].obj_blocks, ["0x0201"])

    def test_obj_group_list_values(self):
        """tshark may return multiple object blocks as lists."""
        pkt = _pkt(1, {
            "dnp3.al.func": "129",
            "dnp3.al.oblock.g": ["2", "30"],
            "dnp3.al.oblock.v": ["1", "1"],
        })
        result = dnp3_parser.parse([pkt])
        self.assertEqual(len(result[0].obj_blocks), 2)
        self.assertEqual(result[0].obj_groups, ["2", "30"])
        self.assertEqual(result[0].obj_variations, ["1", "1"])
        self.assertIn("0x0201", result[0].obj_blocks)
        self.assertIn("0x1e01", result[0].obj_blocks)

    def test_event_classification_checks_all_object_groups(self):
        """A later object block should influence event classification too."""
        pkt = _pkt(1, {
            "dnp3.al.func": "129",
            "dnp3.al.oblock.g": ["60", "30"],
            "dnp3.al.oblock.v": ["2", "1"],
        })
        parsed = dnp3_parser.parse([pkt])
        events = detect_events(parsed)
        self.assertEqual(events[0].event_type, DNP3EventType.ANALOG_INPUT)

    def test_packed_obj_list_values_are_all_decoded(self):
        """Wireshark 4.x exposes DNP3 object blocks as repeated dnp3.al.obj values."""
        pkt = _pkt(1, {
            "dnp3.al.func": "1",
            "dnp3.al.obj": ["0x3c02", "0x3c03", "0x3c04", "0x3c01"],
        })
        result = dnp3_parser.parse([pkt])
        self.assertEqual(result[0].obj_groups, ["60", "60", "60", "60"])
        self.assertEqual(result[0].obj_variations, ["2", "3", "4", "1"])
        self.assertEqual(result[0].obj_group, "60")
        self.assertEqual(result[0].obj_variation, "2")
        self.assertEqual(result[0].obj_blocks, [
            "0x3c02",
            "0x3c03",
            "0x3c04",
            "0x3c01",
        ])

    def test_obj_index_extracted(self):
        pkt = _pkt(1, {"dnp3.al.index": "174"})
        result = dnp3_parser.parse([pkt])
        self.assertEqual(result[0].obj_index, "174")

    def test_point_indices_extracted_from_wireshark_point_fields(self):
        pkt = _pkt(1, {
            "dnp3.al.point_index": ["10", "11"],
            "dnp3.al.ai.index": ["10", "11"],
            "dnp3.al.counter.index": "12",
        })
        result = dnp3_parser.parse([pkt])
        self.assertEqual(result[0].obj_index, "10")
        self.assertEqual(result[0].obj_indices, ["10", "11", "12"])

    def test_analog_value_extracted(self):
        pkt = _pkt(1, {"dnp3.al.ana": "3.14"})
        result = dnp3_parser.parse([pkt])
        self.assertEqual(result[0].obj_value, "3.14")

    def test_counter_value_extracted(self):
        pkt = _pkt(1, {"dnp3.al.cnt": "42"})
        result = dnp3_parser.parse([pkt])
        self.assertEqual(result[0].obj_value, "42")

    def test_biq_value_bit0_extracted(self):
        """Binary input quality byte — bit 0 is the state."""
        pkt = _pkt(1, {"dnp3.al.biq.b": "0x81"})  # bit0=1 → state ON
        result = dnp3_parser.parse([pkt])
        self.assertEqual(result[0].obj_value, "1")

    def test_iin_abnormal_flagged(self):
        pkt = _iin_pkt(1, {"dnp3.al.iin.rst": "1"})
        result = dnp3_parser.parse([pkt])
        self.assertTrue(result[0].iin_abnormal)
        self.assertIn("Device Restart", result[0].iin_set_flags)

    def test_iin_multiple_flags(self):
        pkt = _iin_pkt(1, {"dnp3.al.iin.dt": "1", "dnp3.al.iin.dol": "1"})
        result = dnp3_parser.parse([pkt])
        self.assertIn("Device Trouble", result[0].iin_set_flags)
        self.assertIn("Local Control", result[0].iin_set_flags)

    def test_iin_non_abnormal_flag_not_abnormal(self):
        pkt = _iin_pkt(1, {"dnp3.al.iin.nl": "1"})  # Need Time — not abnormal
        result = dnp3_parser.parse([pkt])
        self.assertFalse(result[0].iin_abnormal)
        self.assertIn("Need Time", result[0].iin_set_flags)

    def test_direction_master_to_outstation(self):
        pkt = _pkt(1, {"dnp3.ctl.dir": "1"})
        result = dnp3_parser.parse([pkt])
        self.assertEqual(result[0].direction, "master→outstation")

    def test_direction_outstation_to_master(self):
        pkt = _pkt(1, {"dnp3.ctl.dir": "0"})
        result = dnp3_parser.parse([pkt])
        self.assertEqual(result[0].direction, "outstation→master")

    def test_is_control_select(self):
        pkt = _pkt(1, {"dnp3.al.func": "3"})
        result = dnp3_parser.parse([pkt])
        self.assertTrue(result[0].is_control)

    def test_info_text_fallback_unsolicited(self):
        pkt = _pkt(1, {}, info="Unsolicited Response, Binary Input")
        result = dnp3_parser.parse([pkt])
        self.assertTrue(result[0].is_unsolicited)

    def test_no_crash_on_empty_layers(self):
        pkt = _pkt(1, {})
        result = dnp3_parser.parse([pkt])
        self.assertIsNone(result[0].al_func)
        self.assertIsNone(result[0].dnp3_src)
        self.assertFalse(result[0].iin_abnormal)
        self.assertEqual(result[0].obj_blocks, [])


# ---------------------------------------------------------------------------
# Event detection tests
# ---------------------------------------------------------------------------

class TestDNP3EventDetection(unittest.TestCase):

    def _detect(self, pkts):
        return detect_events(dnp3_parser.parse(pkts))

    def test_read(self):
        evs = self._detect([_fc_pkt(1, "1")])
        self.assertEqual(evs[0].event_type, DNP3EventType.READ)

    def test_response(self):
        evs = self._detect([_fc_pkt(1, "129")])
        self.assertEqual(evs[0].event_type, DNP3EventType.RESPONSE)

    def test_unsolicited_response(self):
        evs = self._detect([_unsol_pkt(1)])
        self.assertEqual(evs[0].event_type, DNP3EventType.BINARY_INPUT_CHANGE)

    def test_unsolicited_response_no_object(self):
        """Unsolicited without object group → UNSOLICITED_RESPONSE."""
        pkt = _pkt(1, {"dnp3.al.func": "130"})
        evs = self._detect([pkt])
        self.assertEqual(evs[0].event_type, DNP3EventType.UNSOLICITED_RESPONSE)

    def test_confirm(self):
        evs = self._detect([_confirm_pkt(1)])
        self.assertEqual(evs[0].event_type, DNP3EventType.CONFIRM)

    def test_select(self):
        evs = self._detect([_fc_pkt(1, "3")])
        self.assertEqual(evs[0].event_type, DNP3EventType.SELECT)

    def test_operate(self):
        evs = self._detect([_fc_pkt(1, "4")])
        self.assertEqual(evs[0].event_type, DNP3EventType.OPERATE)

    def test_direct_operate(self):
        evs = self._detect([_fc_pkt(1, "5")])
        self.assertEqual(evs[0].event_type, DNP3EventType.DIRECT_OPERATE)

    def test_direct_operate_no_ack(self):
        evs = self._detect([_fc_pkt(1, "6")])
        self.assertEqual(evs[0].event_type, DNP3EventType.DIRECT_OPERATE_NO_ACK)

    def test_binary_input_change_via_group2(self):
        pkt = _pkt(1, {
            "dnp3.al.func": "129",
            "dnp3.al.oblock.g": "2",
            "dnp3.al.oblock.v": "1",
        })
        evs = self._detect([pkt])
        self.assertEqual(evs[0].event_type, DNP3EventType.BINARY_INPUT_CHANGE)

    def test_analog_input_via_group30(self):
        pkt = _pkt(1, {
            "dnp3.al.func": "129",
            "dnp3.al.oblock.g": "30",
            "dnp3.al.oblock.v": "1",
        })
        evs = self._detect([pkt])
        self.assertEqual(evs[0].event_type, DNP3EventType.ANALOG_INPUT)

    def test_counter_via_group20(self):
        pkt = _pkt(1, {
            "dnp3.al.func": "129",
            "dnp3.al.oblock.g": "20",
            "dnp3.al.oblock.v": "1",
        })
        evs = self._detect([pkt])
        self.assertEqual(evs[0].event_type, DNP3EventType.COUNTER)

    def test_iin_abnormal_overrides_response(self):
        pkt = _iin_pkt(1, {"dnp3.al.iin.rst": "1"})
        evs = self._detect([pkt])
        self.assertEqual(evs[0].event_type, DNP3EventType.IIN_ABNORMAL)

    def test_cold_restart(self):
        evs = self._detect([_fc_pkt(1, "13")])
        self.assertEqual(evs[0].event_type, DNP3EventType.COLD_RESTART)

    def test_enable_unsolicited(self):
        evs = self._detect([_fc_pkt(1, "19")])
        self.assertEqual(evs[0].event_type, DNP3EventType.ENABLE_UNSOLICITED)

    def test_info_text_fallback_read(self):
        pkt = _pkt(1, {}, info="Read, Class 0 poll")
        evs = self._detect([pkt])
        self.assertEqual(evs[0].event_type, DNP3EventType.READ)

    def test_info_text_fallback_unsolicited(self):
        pkt = _pkt(1, {}, info="Unsolicited Response Binary Input")
        evs = self._detect([pkt])
        self.assertEqual(evs[0].event_type, DNP3EventType.UNSOLICITED_RESPONSE)

    def test_hms_extraction(self):
        pkt = _fc_pkt(1, "1", timestamp="Jan  1, 2024 12:01:10.350000000 UTC")
        evs = self._detect([pkt])
        self.assertIn("12:01:10", evs[0].hms)

    def test_flow_contains_ip_and_port(self):
        pkt = _pkt(1, {"dnp3.al.func": "1"}, src_ip="10.1.2.3", dst_ip="10.4.5.6",
                   src_port="54321", dst_port="20000")
        evs = self._detect([pkt])
        self.assertIn("10.1.2.3:54321", evs[0].flow)
        self.assertIn("10.4.5.6:20000", evs[0].flow)


# ---------------------------------------------------------------------------
# Timing analysis
# ---------------------------------------------------------------------------

class TestDNP3Timing(unittest.TestCase):

    def _summarise(self, pkts, threshold=DEFAULT_DELAY_THRESHOLD_MS):
        return analyze_deep(dnp3_parser.parse(pkts), delay_threshold_ms=threshold)

    def test_read_response_delay(self):
        pkts = [
            _fc_pkt(1, "1", epoch=0.0),
            _pkt(2, {"dnp3.al.func": "129", "dnp3.src": "2", "dnp3.dst": "1",
                     "dnp3.ctl.dir": "0"}, epoch=0.3, src_ip="10.0.0.2", dst_ip="10.0.0.1"),
        ]
        s = self._summarise(pkts)
        rd = next((r for r in s.timings if r.exchange_type == "Read→Response"), None)
        self.assertIsNotNone(rd)
        self.assertAlmostEqual(rd.delay_ms, 300.0, places=1)

    def test_select_operate_matched(self):
        pkts = [
            _fc_pkt(1, "3", epoch=0.0),   # Select
            _fc_pkt(2, "4", epoch=0.15),  # Operate
        ]
        s = self._summarise(pkts)
        so = next((r for r in s.timings if r.exchange_type == "Select→Operate"), None)
        self.assertIsNotNone(so)
        self.assertAlmostEqual(so.delay_ms, 150.0, places=1)

    def test_unsol_confirm_matched(self):
        pkts = [
            _unsol_pkt(1, epoch=0.0),
            _confirm_pkt(2, epoch=0.05),
        ]
        s = self._summarise(pkts)
        uc = next((r for r in s.timings if r.exchange_type == "Unsol→Confirm"), None)
        self.assertIsNotNone(uc)
        self.assertAlmostEqual(uc.delay_ms, 50.0, places=1)

    def test_operate_response_delay(self):
        pkts = [
            _fc_pkt(1, "4", epoch=0.0),   # Operate
            _pkt(2, {"dnp3.al.func": "129", "dnp3.src": "2", "dnp3.dst": "1",
                     "dnp3.ctl.dir": "0"}, epoch=1.0, src_ip="10.0.0.2", dst_ip="10.0.0.1"),
        ]
        s = self._summarise(pkts)
        opr = next((r for r in s.timings if r.exchange_type == "Operate→Response"), None)
        self.assertIsNotNone(opr)
        self.assertAlmostEqual(opr.delay_ms, 1000.0, places=1)

    def test_missing_response_recorded(self):
        pkts = [_fc_pkt(1, "1", epoch=0.0)]  # Read with no response
        s = self._summarise(pkts)
        rd = next((r for r in s.timings if r.exchange_type == "Read→Response"), None)
        self.assertIsNotNone(rd)
        self.assertIsNone(rd.response_packet)
        self.assertIsNone(rd.delay_ms)


# ---------------------------------------------------------------------------
# Warning rules
# ---------------------------------------------------------------------------

class TestDNP3Warnings(unittest.TestCase):

    def _warnings(self, pkts, threshold=DEFAULT_DELAY_THRESHOLD_MS):
        return analyze_deep(dnp3_parser.parse(pkts), delay_threshold_ms=threshold).warnings

    def test_no_packets_warning(self):
        w = self._warnings([])
        self.assertTrue(any("No DNP3" in f.message for f in w))

    def test_unsolicited_not_confirmed_warning(self):
        pkts = [_unsol_pkt(1, epoch=0.0)]
        w = self._warnings(pkts)
        self.assertTrue(any("not confirmed" in f.message for f in w))

    def test_no_unconfirmed_warning_when_confirmed(self):
        pkts = [_unsol_pkt(1, epoch=0.0), _confirm_pkt(2, epoch=0.1)]
        w = self._warnings(pkts)
        self.assertFalse(any("not confirmed" in f.message for f in w))

    def test_response_delay_threshold_triggered(self):
        pkts = [
            _fc_pkt(1, "1", epoch=0.0),
            _pkt(2, {"dnp3.al.func": "129", "dnp3.src": "2", "dnp3.dst": "1",
                     "dnp3.ctl.dir": "0"}, epoch=5.0, src_ip="10.0.0.2", dst_ip="10.0.0.1"),
        ]
        w = self._warnings(pkts, threshold=3000)
        self.assertTrue(any("exceeds" in f.message for f in w))

    def test_response_delay_threshold_not_triggered(self):
        pkts = [
            _fc_pkt(1, "1", epoch=0.0),
            _pkt(2, {"dnp3.al.func": "129", "dnp3.src": "2", "dnp3.dst": "1",
                     "dnp3.ctl.dir": "0"}, epoch=1.0, src_ip="10.0.0.2", dst_ip="10.0.0.1"),
        ]
        w = self._warnings(pkts, threshold=3000)
        self.assertFalse(any("exceeds" in f.message for f in w))

    def test_select_without_operate_warning(self):
        pkts = [_fc_pkt(1, "3", epoch=0.0)]  # Select only
        w = self._warnings(pkts)
        self.assertTrue(any("Select" in f.message and "Operate" in f.message for f in w))

    def test_no_select_warning_when_operated(self):
        pkts = [_fc_pkt(1, "3", epoch=0.0), _fc_pkt(2, "4", epoch=0.1)]
        w = self._warnings(pkts)
        self.assertFalse(any("Select" in f.message and "Operate" in f.message for f in w))

    def test_operate_without_response_warning(self):
        pkts = [_fc_pkt(1, "4", epoch=0.0)]
        w = self._warnings(pkts)
        self.assertTrue(any("Operate" in f.message and "response" in f.message for f in w))

    def test_abnormal_iin_warning(self):
        pkts = [_iin_pkt(1, {"dnp3.al.iin.rst": "1"})]
        w = self._warnings(pkts)
        self.assertTrue(any("IIN" in f.message for f in w))

    def test_normal_iin_no_warning(self):
        pkts = [_iin_pkt(1, {})]  # no IIN bits set
        w = self._warnings(pkts)
        self.assertFalse(any("IIN" in f.message for f in w))


# ---------------------------------------------------------------------------
# Timeline tests
# ---------------------------------------------------------------------------

class TestDNP3Timeline(unittest.TestCase):

    def test_timeline_order_preserved(self):
        pkts = [
            _fc_pkt(1, "1", epoch=0.0, timestamp="Jan 1, 2024 12:00:00.000000 UTC"),
            _pkt(2, {"dnp3.al.func": "129", "dnp3.ctl.dir": "0"},
                 epoch=0.3, timestamp="Jan 1, 2024 12:00:00.300000 UTC"),
        ]
        s = analyze_deep(dnp3_parser.parse(pkts))
        labels = [te.event_label for te in s.timeline]
        self.assertEqual(labels[0], "Read")
        self.assertEqual(labels[1], "Response")

    def test_timeline_contains_object_detail(self):
        pkt = _unsol_pkt(1, obj_index="174", biq="1")
        s = analyze_deep(dnp3_parser.parse([pkt]))
        entry = s.timeline[0]
        self.assertIn("174", entry.detail)

    def test_timeline_contains_iin_flags(self):
        pkt = _iin_pkt(1, {"dnp3.al.iin.rst": "1"})
        s = analyze_deep(dnp3_parser.parse([pkt]))
        entry = s.timeline[0]
        self.assertIn("Device Restart", entry.detail)

    def test_event_type_counts(self):
        pkts = [
            _fc_pkt(1, "1"),
            _fc_pkt(2, "129"),
            _fc_pkt(3, "130"),
            _fc_pkt(4, "0"),
        ]
        s = analyze_deep(dnp3_parser.parse(pkts))
        self.assertEqual(s.event_type_counts.get("Read"), 1)
        self.assertEqual(s.event_type_counts.get("Confirm"), 1)


# ---------------------------------------------------------------------------
# Object and function summaries
# ---------------------------------------------------------------------------

class TestDNP3Summaries(unittest.TestCase):

    def test_object_summary_counted(self):
        pkts = [
            _pkt(1, {"dnp3.al.func": "129", "dnp3.al.oblock.g": "2", "dnp3.al.oblock.v": "1"}),
            _pkt(2, {"dnp3.al.func": "129", "dnp3.al.oblock.g": "2", "dnp3.al.oblock.v": "1"}),
            _pkt(3, {"dnp3.al.func": "129", "dnp3.al.oblock.g": "30", "dnp3.al.oblock.v": "1"}),
        ]
        s = analyze_deep(dnp3_parser.parse(pkts))
        self.assertEqual(s.object_summary.get("0x0201"), 2)
        self.assertEqual(s.object_summary.get("0x1e01"), 1)

    def test_function_summary_counted(self):
        pkts = [_fc_pkt(i, "1") for i in range(3)] + [_fc_pkt(10, "129")]
        s = analyze_deep(dnp3_parser.parse(pkts))
        self.assertEqual(s.function_summary.get("Read"), 3)
        self.assertEqual(s.function_summary.get("Response"), 1)

    def test_iin_flag_counts(self):
        pkts = [
            _iin_pkt(1, {"dnp3.al.iin.rst": "1"}),
            _iin_pkt(2, {"dnp3.al.iin.rst": "1", "dnp3.al.iin.dt": "1"}),
        ]
        s = analyze_deep(dnp3_parser.parse(pkts))
        self.assertEqual(s.iin_flag_counts.get("Device Restart"), 2)
        self.assertEqual(s.iin_flag_counts.get("Device Trouble"), 1)


# ---------------------------------------------------------------------------
# JSON report smoke test
# ---------------------------------------------------------------------------

class TestDNP3JSONReport(unittest.TestCase):

    def test_json_valid_and_complete(self):
        from scada_analyzer.reports import json_report

        pkts = [
            _fc_pkt(1, "1", epoch=0.0),
            _pkt(2, {"dnp3.al.func": "129", "dnp3.src": "2", "dnp3.dst": "1",
                     "dnp3.ctl.dir": "0", "dnp3.al.oblock.g": "2", "dnp3.al.oblock.v": "1",
                     "dnp3.al.index": "5", "dnp3.al.biq.b": "1"},
                 epoch=0.25, src_ip="10.0.0.2", dst_ip="10.0.0.1"),
            _unsol_pkt(3, epoch=1.0),
        ]
        s = analyze_deep(dnp3_parser.parse(pkts))
        output = json_report.render_dnp3_deep(s, "test.pcap")
        data = json.loads(output)

        self.assertEqual(data["protocol"], "DNP3")
        self.assertIn("statistics", data)
        self.assertIn("events", data)
        self.assertIn("timeline", data)
        self.assertIn("timings", data)
        self.assertIn("findings", data)
        self.assertIn("object_summary", data)
        self.assertIn("function_summary", data)
        self.assertIn("iin_flag_counts", data)
        self.assertEqual(len(data["events"]), 3)

        # Timing record for Read→Response should have a delay
        rd = next((r for r in data["timings"] if r["exchange_type"] == "Read→Response"), None)
        self.assertIsNotNone(rd)
        self.assertAlmostEqual(rd["delay_ms"], 250.0, places=1)

    def test_json_event_fields_present(self):
        from scada_analyzer.reports import json_report

        pkt = _unsol_pkt(1, obj_index="174", biq="1")
        s = analyze_deep(dnp3_parser.parse([pkt]))
        data = json.loads(json_report.render_dnp3_deep(s, "test.pcap"))
        ev = data["events"][0]

        self.assertIn("packet", ev)
        self.assertIn("dnp3_src", ev)
        self.assertIn("dnp3_dst", ev)
        self.assertIn("obj_group", ev)
        self.assertIn("obj_index", ev)
        self.assertIn("obj_value", ev)
        self.assertIn("iin_flags", ev)
        self.assertIn("direction", ev)


if __name__ == "__main__":
    unittest.main()
