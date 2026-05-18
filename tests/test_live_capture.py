"""Tests for live capture module and CLI live subcommand."""

from __future__ import annotations

import os
import subprocess
import tempfile
from unittest.mock import MagicMock, patch

import pytest

from scada_analyzer.capture.live_capture import (
    _bpf_filter,
    _dumpcap_cmd,
    _tshark_capture_cmd,
    find_capture_tool,
    capture,
)


# ---------------------------------------------------------------------------
# find_capture_tool
# ---------------------------------------------------------------------------

class TestFindCaptureTool:
    def test_prefers_dumpcap_over_tshark(self):
        with patch("shutil.which", side_effect=lambda x: f"/usr/bin/{x}"):
            name, path = find_capture_tool()
        assert name == "dumpcap"
        assert path == "/usr/bin/dumpcap"

    def test_falls_back_to_tshark_when_no_dumpcap(self):
        def _which(x):
            return "/usr/bin/tshark" if x == "tshark" else None
        with patch("shutil.which", side_effect=_which):
            name, path = find_capture_tool()
        assert name == "tshark"

    def test_raises_when_neither_found(self):
        with patch("shutil.which", return_value=None):
            with pytest.raises(RuntimeError, match="Neither dumpcap nor tshark"):
                find_capture_tool()


# ---------------------------------------------------------------------------
# _bpf_filter
# ---------------------------------------------------------------------------

class TestBpfFilter:
    def test_explicit_port_overrides_default(self):
        assert _bpf_filter("iec104", 9999) == "tcp port 9999"

    def test_iec104_default_port(self):
        assert _bpf_filter("iec104", None) == "tcp port 2404"

    def test_dnp3_default_port(self):
        assert _bpf_filter("dnp3", None) == "tcp port 20000"

    def test_iccp_default_port(self):
        assert _bpf_filter("iccp", None) == "tcp port 102"

    def test_iec101_no_default_port(self):
        assert _bpf_filter("iec101", None) is None

    def test_iec101_explicit_port(self):
        assert _bpf_filter("iec101", 5000) == "tcp port 5000"

    def test_case_insensitive_protocol(self):
        assert _bpf_filter("IEC104", None) == "tcp port 2404"


# ---------------------------------------------------------------------------
# Command builders
# ---------------------------------------------------------------------------

class TestCommandBuilders:
    def test_dumpcap_cmd_basic(self):
        cmd = _dumpcap_cmd("/usr/bin/dumpcap", "ens33", 60, "/tmp/out.pcap", None)
        assert "/usr/bin/dumpcap" in cmd
        assert "-i" in cmd and "ens33" in cmd
        assert "-a" in cmd and "duration:60" in cmd
        assert "-w" in cmd and "/tmp/out.pcap" in cmd
        assert "-f" not in cmd

    def test_dumpcap_cmd_with_bpf(self):
        cmd = _dumpcap_cmd("/usr/bin/dumpcap", "eth0", 30, "/tmp/out.pcap", "tcp port 2404")
        assert "-f" in cmd
        idx = cmd.index("-f")
        assert cmd[idx + 1] == "tcp port 2404"

    def test_tshark_capture_cmd_basic(self):
        cmd = _tshark_capture_cmd("/usr/bin/tshark", "ens33", 60, "/tmp/out.pcap", None)
        assert "/usr/bin/tshark" in cmd
        assert "-i" in cmd and "ens33" in cmd
        assert "-w" in cmd and "/tmp/out.pcap" in cmd

    def test_tshark_capture_cmd_with_bpf(self):
        cmd = _tshark_capture_cmd("/usr/bin/tshark", "eth0", 10, "/tmp/x.pcap", "tcp port 20000")
        assert "-f" in cmd
        idx = cmd.index("-f")
        assert cmd[idx + 1] == "tcp port 20000"


# ---------------------------------------------------------------------------
# capture() function
# ---------------------------------------------------------------------------

class TestCaptureFunction:
    def _mock_completed(self, returncode=0):
        proc = MagicMock()
        proc.returncode = returncode
        proc.stderr = ""
        return proc

    def test_successful_capture_with_dumpcap(self, tmp_path):
        out = str(tmp_path / "cap.pcap")

        def _fake_run(cmd, **kw):
            # Simulate dumpcap writing a file
            with open(out, "wb") as f:
                f.write(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)  # pcap magic + padding
            return self._mock_completed()

        with patch("shutil.which", side_effect=lambda x: f"/usr/bin/{x}"), \
             patch("subprocess.run", side_effect=_fake_run):
            capture("ens33", "iec104", 10, out)

        assert os.path.isfile(out)

    def test_raises_on_nonzero_exit(self, tmp_path):
        out = str(tmp_path / "cap.pcap")
        proc = self._mock_completed(returncode=1)
        proc.stderr = "generic error"

        with patch("shutil.which", side_effect=lambda x: f"/usr/bin/{x}"), \
             patch("subprocess.run", return_value=proc):
            with pytest.raises(RuntimeError, match="exited with code 1"):
                capture("ens33", "iec104", 10, out)

    def test_raises_on_permission_denied_in_stderr(self, tmp_path):
        out = str(tmp_path / "cap.pcap")
        proc = self._mock_completed(returncode=1)
        proc.stderr = "permission denied: socket"

        with patch("shutil.which", side_effect=lambda x: f"/usr/bin/{x}"), \
             patch("subprocess.run", return_value=proc):
            with pytest.raises(RuntimeError, match="[Pp]ermission"):
                capture("ens33", "iec104", 10, out)

    def test_raises_when_interface_not_found(self, tmp_path):
        out = str(tmp_path / "cap.pcap")
        proc = self._mock_completed(returncode=1)
        proc.stderr = "No such device: ens99"

        with patch("shutil.which", side_effect=lambda x: f"/usr/bin/{x}"), \
             patch("subprocess.run", return_value=proc):
            with pytest.raises(RuntimeError, match="[Nn]ot found|[Nn]o such device"):
                capture("ens99", "iec104", 10, out)

    def test_raises_when_no_output_file_written(self, tmp_path):
        out = str(tmp_path / "cap.pcap")
        # subprocess succeeds but writes nothing

        with patch("shutil.which", side_effect=lambda x: f"/usr/bin/{x}"), \
             patch("subprocess.run", return_value=self._mock_completed()):
            with pytest.raises(RuntimeError, match="no output file"):
                capture("ens33", "iec104", 10, out)

    def test_raises_on_timeout(self, tmp_path):
        out = str(tmp_path / "cap.pcap")

        with patch("shutil.which", side_effect=lambda x: f"/usr/bin/{x}"), \
             patch("subprocess.run", side_effect=subprocess.TimeoutExpired(cmd="dumpcap", timeout=90)):
            with pytest.raises(RuntimeError, match="timed out"):
                capture("ens33", "iec104", 10, out)

    def test_raises_when_tool_missing(self, tmp_path):
        out = str(tmp_path / "cap.pcap")
        with patch("shutil.which", return_value=None):
            with pytest.raises(RuntimeError, match="Neither dumpcap nor tshark"):
                capture("ens33", "iec104", 10, out)

    def test_uses_tshark_when_no_dumpcap(self, tmp_path):
        out = str(tmp_path / "cap.pcap")
        called_with = []

        def _fake_run(cmd, **kw):
            called_with.extend(cmd)
            with open(out, "wb") as f:
                f.write(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
            proc = MagicMock()
            proc.returncode = 0
            proc.stderr = ""
            return proc

        def _which(x):
            return "/usr/bin/tshark" if x == "tshark" else None

        with patch("shutil.which", side_effect=_which), \
             patch("subprocess.run", side_effect=_fake_run):
            capture("ens33", "iec104", 5, out)

        assert "/usr/bin/tshark" in called_with


# ---------------------------------------------------------------------------
# CLI live subcommand
# ---------------------------------------------------------------------------

class TestLiveCLIParser:
    def _parser(self):
        from scada_analyzer.cli import build_parser
        return build_parser()

    def test_live_subcommand_exists(self):
        args = self._parser().parse_args(
            ["live", "--interface", "ens33", "--protocol", "iec104", "--duration", "60"]
        )
        assert args.command == "live"

    def test_interface_required(self):
        with pytest.raises(SystemExit):
            self._parser().parse_args(["live", "--protocol", "iec104", "--duration", "60"])

    def test_protocol_required(self):
        with pytest.raises(SystemExit):
            self._parser().parse_args(["live", "--interface", "ens33", "--duration", "60"])

    def test_duration_required(self):
        with pytest.raises(SystemExit):
            self._parser().parse_args(["live", "--interface", "ens33", "--protocol", "iec104"])

    def test_protocol_choices_validated(self):
        with pytest.raises(SystemExit):
            self._parser().parse_args(
                ["live", "--interface", "ens33", "--protocol", "modbus", "--duration", "10"]
            )

    def test_optional_port(self):
        args = self._parser().parse_args(
            ["live", "--interface", "eth0", "--protocol", "dnp3",
             "--duration", "30", "--port", "20000"]
        )
        assert args.port == 20000

    def test_port_defaults_to_none(self):
        args = self._parser().parse_args(
            ["live", "--interface", "eth0", "--protocol", "dnp3", "--duration", "30"]
        )
        assert args.port is None

    def test_output_flag(self):
        args = self._parser().parse_args(
            ["live", "--interface", "ens33", "--protocol", "iec104",
             "--duration", "60", "--output", "capture.pcap"]
        )
        assert args.output == "capture.pcap"

    def test_output_defaults_to_none(self):
        args = self._parser().parse_args(
            ["live", "--interface", "ens33", "--protocol", "iec104", "--duration", "60"]
        )
        assert args.output is None

    def test_json_flag(self):
        args = self._parser().parse_args(
            ["live", "--interface", "ens33", "--protocol", "iec104",
             "--duration", "10", "--json"]
        )
        assert args.output_json is True

    def test_timeline_flag(self):
        args = self._parser().parse_args(
            ["live", "--interface", "ens33", "--protocol", "iec104",
             "--duration", "10", "--timeline"]
        )
        assert args.timeline is True

    def test_details_flag(self):
        args = self._parser().parse_args(
            ["live", "--interface", "ens33", "--protocol", "iec104",
             "--duration", "10", "--details"]
        )
        assert args.details is True

    def test_html_report_flag(self):
        args = self._parser().parse_args(
            ["live", "--interface", "ens33", "--protocol", "iec104",
             "--duration", "10", "--html-report", "report.html"]
        )
        assert args.html_report == "report.html"

    def test_all_protocol_choices_accepted(self):
        parser = self._parser()
        for proto in ("iec104", "dnp3", "iec101", "iccp"):
            args = parser.parse_args(
                ["live", "--interface", "ens33", "--protocol", proto, "--duration", "5"]
            )
            assert args.protocol == proto

    def test_short_interface_flag(self):
        args = self._parser().parse_args(
            ["live", "-i", "eth0", "--protocol", "iec104", "--duration", "10"]
        )
        assert args.interface == "eth0"

    def test_short_protocol_flag(self):
        args = self._parser().parse_args(
            ["live", "--interface", "eth0", "-p", "iec104", "--duration", "10"]
        )
        assert args.protocol == "iec104"

    def test_delay_threshold_forwarded(self):
        args = self._parser().parse_args(
            ["live", "--interface", "ens33", "--protocol", "iec104",
             "--duration", "10", "--delay-threshold-ms", "1500"]
        )
        assert args.delay_threshold_ms == 1500

    def test_iccp_association_threshold_forwarded(self):
        args = self._parser().parse_args(
            ["live", "--interface", "ens33", "--protocol", "iccp",
             "--duration", "10", "--iccp-association-threshold-ms", "3000"]
        )
        assert args.iccp_association_threshold_ms == 3000


class TestCmdLive:
    """Integration tests for cmd_live using mocks."""

    def _base_args(self, **kw):
        from scada_analyzer.cli import build_parser
        defaults = {
            "interface": "ens33", "protocol": "iec104", "duration": 10,
            "port": None, "output": None, "output_json": False,
            "timeline": False, "details": False, "html_report": None,
            "delay_threshold_ms": 3000, "dnp3_delay_threshold_ms": 3000,
            "iec101_delay_threshold_ms": 3000, "iccp_association_threshold_ms": 5000,
        }
        defaults.update(kw)
        ns = type("Args", (), defaults)()
        ns.command = "live"
        return ns

    def _make_pcap_side_effect(self, path_attr="output"):
        """Return a capture() side-effect that writes a dummy pcap to the path arg."""
        def _side_effect(interface, protocol, duration, output_path, port=None):
            with open(output_path, "wb") as f:
                f.write(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
        return _side_effect

    def test_invalid_duration_returns_2(self):
        from scada_analyzer.cli import cmd_live
        args = self._base_args(duration=0)
        rc = cmd_live(args)
        assert rc == 2

    def test_negative_duration_returns_2(self):
        from scada_analyzer.cli import cmd_live
        args = self._base_args(duration=-5)
        rc = cmd_live(args)
        assert rc == 2

    def test_missing_capture_tool_returns_2(self):
        from scada_analyzer.cli import cmd_live
        args = self._base_args()
        with patch("scada_analyzer.capture.live_capture.find_capture_tool",
                   side_effect=RuntimeError("Neither dumpcap nor tshark found")):
            rc = cmd_live(args)
        assert rc == 2

    def test_capture_error_returns_3(self):
        from scada_analyzer.cli import cmd_live
        args = self._base_args()
        with patch("scada_analyzer.capture.live_capture.find_capture_tool",
                   return_value=("dumpcap", "/usr/bin/dumpcap")), \
             patch("scada_analyzer.capture.live_capture.capture",
                   side_effect=RuntimeError("permission denied")):
            rc = cmd_live(args)
        assert rc == 3

    def test_successful_live_returns_0(self, tmp_path):
        from scada_analyzer.cli import cmd_live
        from scada_analyzer.capture.tshark_runner import Packet
        args = self._base_args()

        dummy_packets = []

        with patch("scada_analyzer.capture.live_capture.find_capture_tool",
                   return_value=("dumpcap", "/usr/bin/dumpcap")), \
             patch("scada_analyzer.capture.live_capture.capture",
                   side_effect=self._make_pcap_side_effect()), \
             patch("scada_analyzer.capture.tshark_runner.run_tshark",
                   return_value=dummy_packets):
            rc = cmd_live(args)
        assert rc == 0

    def test_temp_file_cleaned_up_on_success(self, tmp_path):
        from scada_analyzer.cli import cmd_live
        created_tmp = []

        original_mkstemp = tempfile.mkstemp

        def _fake_mkstemp(**kw):
            fd, path = original_mkstemp(**kw)
            created_tmp.append(path)
            return fd, path

        with patch("scada_analyzer.capture.live_capture.find_capture_tool",
                   return_value=("dumpcap", "/usr/bin/dumpcap")), \
             patch("scada_analyzer.capture.live_capture.capture",
                   side_effect=self._make_pcap_side_effect()), \
             patch("scada_analyzer.capture.tshark_runner.run_tshark",
                   return_value=[]), \
             patch("tempfile.mkstemp", side_effect=_fake_mkstemp):
            args = self._base_args()
            cmd_live(args)

        for path in created_tmp:
            assert not os.path.exists(path), f"Temp file not cleaned up: {path}"

    def test_output_pcap_kept_when_output_specified(self, tmp_path):
        from scada_analyzer.cli import cmd_live
        out_path = str(tmp_path / "kept.pcap")
        args = self._base_args(output=out_path)

        def _fake_capture(interface, protocol, duration, output_path, port=None):
            with open(output_path, "wb") as f:
                f.write(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)

        with patch("scada_analyzer.capture.live_capture.find_capture_tool",
                   return_value=("dumpcap", "/usr/bin/dumpcap")), \
             patch("scada_analyzer.capture.live_capture.capture",
                   side_effect=_fake_capture), \
             patch("scada_analyzer.capture.tshark_runner.run_tshark",
                   return_value=[]):
            rc = cmd_live(args)

        assert rc == 0
        assert os.path.isfile(out_path)
