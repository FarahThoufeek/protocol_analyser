"""Tests for scada_analyzer.config — loading, validation, and CLI arg merging."""

from __future__ import annotations

import json
import argparse
import pytest
from pathlib import Path


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _write_config(tmp_path: Path, data: dict) -> str:
    p = tmp_path / "site.json"
    p.write_text(json.dumps(data))
    return str(p)


def _minimal_args(**kwargs) -> argparse.Namespace:
    defaults = dict(
        protocol="iec104",
        port=None,
        decode=[],
        evidence=False,
        output_json=False,
        timeline=False,
        details=False,
        max_evidence_packets=100,
        delay_threshold_ms=3000,
        dnp3_delay_threshold_ms=3000,
        iec101_delay_threshold_ms=3000,
        iccp_association_threshold_ms=5000,
        html_report=None,
        config=None,
    )
    defaults.update(kwargs)
    return argparse.Namespace(**defaults)


# ---------------------------------------------------------------------------
# load() — valid configs
# ---------------------------------------------------------------------------

class TestLoadValid:
    def test_empty_config(self, tmp_path):
        from scada_analyzer.config import load
        path = _write_config(tmp_path, {})
        cfg = load(path)
        assert cfg.protocol_defaults == {}
        assert cfg.report.include_evidence is None

    def test_full_iec104_config(self, tmp_path):
        from scada_analyzer.config import load
        path = _write_config(tmp_path, {
            "protocol_defaults": {
                "iec104": {
                    "default_port": 23377,
                    "delay_threshold_ms": 1500,
                    "decode": ["tcp.port==23377,iec60870_104"],
                }
            }
        })
        cfg = load(path)
        pc = cfg.protocol_defaults["iec104"]
        assert pc.default_port == 23377
        assert pc.delay_threshold_ms == 1500
        assert pc.decode == ["tcp.port==23377,iec60870_104"]

    def test_iccp_association_threshold(self, tmp_path):
        from scada_analyzer.config import load
        path = _write_config(tmp_path, {
            "protocol_defaults": {"iccp": {"association_threshold_ms": 2000}}
        })
        cfg = load(path)
        assert cfg.protocol_defaults["iccp"].association_threshold_ms == 2000

    def test_report_section(self, tmp_path):
        from scada_analyzer.config import load
        path = _write_config(tmp_path, {
            "report": {
                "include_evidence": True,
                "max_evidence_packets": 50,
                "timeline": True,
                "details": False,
                "json": True,
            }
        })
        cfg = load(path)
        assert cfg.report.include_evidence is True
        assert cfg.report.max_evidence_packets == 50
        assert cfg.report.timeline is True
        assert cfg.report.details is False
        assert cfg.report.json is True

    def test_all_protocols(self, tmp_path):
        from scada_analyzer.config import load
        path = _write_config(tmp_path, {
            "protocol_defaults": {
                "iec104": {"default_port": 2404},
                "dnp3":   {"default_port": 20000, "delay_threshold_ms": 1000},
                "iec101": {"delay_threshold_ms": 2000},
                "iccp":   {"default_port": 102, "association_threshold_ms": 4000},
            }
        })
        cfg = load(path)
        assert cfg.protocol_defaults["iec104"].default_port == 2404
        assert cfg.protocol_defaults["dnp3"].delay_threshold_ms == 1000
        assert cfg.protocol_defaults["iccp"].association_threshold_ms == 4000

    def test_source_path_is_absolute(self, tmp_path):
        from scada_analyzer.config import load
        path = _write_config(tmp_path, {})
        cfg = load(path)
        import os
        assert os.path.isabs(cfg.source_path)

    def test_decode_empty_list(self, tmp_path):
        from scada_analyzer.config import load
        path = _write_config(tmp_path, {
            "protocol_defaults": {"iec104": {"decode": []}}
        })
        cfg = load(path)
        assert cfg.protocol_defaults["iec104"].decode == []

    def test_null_default_port_ignored(self, tmp_path):
        from scada_analyzer.config import load
        # null in JSON becomes None in Python — should be accepted without error
        path = _write_config(tmp_path, {
            "protocol_defaults": {"iec101": {"default_port": None}}
        })
        cfg = load(path)
        assert cfg.protocol_defaults["iec101"].default_port is None


# ---------------------------------------------------------------------------
# load() — error cases
# ---------------------------------------------------------------------------

class TestLoadErrors:
    def test_file_not_found(self):
        from scada_analyzer.config import load, ConfigError
        with pytest.raises(ConfigError, match="Cannot read"):
            load("/nonexistent/path/config.json")

    def test_invalid_json(self, tmp_path):
        from scada_analyzer.config import load, ConfigError
        p = tmp_path / "bad.json"
        p.write_text("{not valid json")
        with pytest.raises(ConfigError, match="not valid JSON"):
            load(str(p))

    def test_top_level_not_object(self, tmp_path):
        from scada_analyzer.config import load, ConfigError
        p = tmp_path / "bad.json"
        p.write_text("[1, 2, 3]")
        with pytest.raises(ConfigError, match="top-level value"):
            load(str(p))

    def test_unknown_top_level_key(self, tmp_path):
        from scada_analyzer.config import load, ConfigError
        path = _write_config(tmp_path, {"unknown_section": {}})
        with pytest.raises(ConfigError, match="unknown top-level key"):
            load(path)

    def test_unknown_protocol(self, tmp_path):
        from scada_analyzer.config import load, ConfigError
        path = _write_config(tmp_path, {
            "protocol_defaults": {"modbus": {"default_port": 502}}
        })
        with pytest.raises(ConfigError, match="unknown protocol"):
            load(path)

    def test_protocol_defaults_not_object(self, tmp_path):
        from scada_analyzer.config import load, ConfigError
        path = _write_config(tmp_path, {"protocol_defaults": "iec104"})
        with pytest.raises(ConfigError, match="must be an object"):
            load(path)

    def test_protocol_settings_not_object(self, tmp_path):
        from scada_analyzer.config import load, ConfigError
        path = _write_config(tmp_path, {
            "protocol_defaults": {"iec104": "2404"}
        })
        with pytest.raises(ConfigError, match="must be an object"):
            load(path)

    def test_unknown_protocol_key(self, tmp_path):
        from scada_analyzer.config import load, ConfigError
        path = _write_config(tmp_path, {
            "protocol_defaults": {"iec104": {"unknown_key": 1}}
        })
        with pytest.raises(ConfigError, match="unknown key"):
            load(path)

    def test_negative_port(self, tmp_path):
        from scada_analyzer.config import load, ConfigError
        path = _write_config(tmp_path, {
            "protocol_defaults": {"iec104": {"default_port": -1}}
        })
        with pytest.raises(ConfigError, match="non-negative integer"):
            load(path)

    def test_port_not_integer(self, tmp_path):
        from scada_analyzer.config import load, ConfigError
        path = _write_config(tmp_path, {
            "protocol_defaults": {"iec104": {"default_port": "2404"}}
        })
        with pytest.raises(ConfigError, match="non-negative integer"):
            load(path)

    def test_delay_not_integer(self, tmp_path):
        from scada_analyzer.config import load, ConfigError
        path = _write_config(tmp_path, {
            "protocol_defaults": {"iec104": {"delay_threshold_ms": 3.5}}
        })
        with pytest.raises(ConfigError, match="non-negative integer"):
            load(path)

    def test_decode_not_list(self, tmp_path):
        from scada_analyzer.config import load, ConfigError
        path = _write_config(tmp_path, {
            "protocol_defaults": {"iec104": {"decode": "tcp.port==2404,iec60870_104"}}
        })
        with pytest.raises(ConfigError, match="must be a list"):
            load(path)

    def test_decode_item_not_string(self, tmp_path):
        from scada_analyzer.config import load, ConfigError
        path = _write_config(tmp_path, {
            "protocol_defaults": {"iec104": {"decode": [123]}}
        })
        with pytest.raises(ConfigError, match="must be a string"):
            load(path)

    def test_report_not_object(self, tmp_path):
        from scada_analyzer.config import load, ConfigError
        path = _write_config(tmp_path, {"report": True})
        with pytest.raises(ConfigError, match="must be an object"):
            load(path)

    def test_unknown_report_key(self, tmp_path):
        from scada_analyzer.config import load, ConfigError
        path = _write_config(tmp_path, {"report": {"unknown": True}})
        with pytest.raises(ConfigError, match="unknown key"):
            load(path)

    def test_report_bool_not_bool(self, tmp_path):
        from scada_analyzer.config import load, ConfigError
        path = _write_config(tmp_path, {"report": {"include_evidence": "yes"}})
        with pytest.raises(ConfigError, match="true or false"):
            load(path)

    def test_max_evidence_not_positive(self, tmp_path):
        from scada_analyzer.config import load, ConfigError
        path = _write_config(tmp_path, {"report": {"max_evidence_packets": 0}})
        with pytest.raises(ConfigError, match="positive integer"):
            load(path)


# ---------------------------------------------------------------------------
# apply() — merging config into args
# ---------------------------------------------------------------------------

class TestApply:
    def _load_and_apply(self, tmp_path, data, **args_kwargs):
        from scada_analyzer.config import load, apply
        path = _write_config(tmp_path, data)
        cfg = load(path)
        args = _minimal_args(**args_kwargs)
        apply(cfg, args)
        return args

    def test_port_set_from_config(self, tmp_path):
        args = self._load_and_apply(tmp_path, {
            "protocol_defaults": {"iec104": {"default_port": 23377}}
        }, protocol="iec104")
        assert args.port == 23377

    def test_cli_port_overrides_config(self, tmp_path):
        args = self._load_and_apply(tmp_path, {
            "protocol_defaults": {"iec104": {"default_port": 23377}}
        }, protocol="iec104", port=9999)
        assert args.port == 9999

    def test_delay_threshold_set_from_config(self, tmp_path):
        args = self._load_and_apply(tmp_path, {
            "protocol_defaults": {"iec104": {"delay_threshold_ms": 500}}
        }, protocol="iec104")
        assert args.delay_threshold_ms == 500

    def test_cli_delay_overrides_config(self, tmp_path):
        args = self._load_and_apply(tmp_path, {
            "protocol_defaults": {"iec104": {"delay_threshold_ms": 500}}
        }, protocol="iec104", delay_threshold_ms=9999)
        assert args.delay_threshold_ms == 9999

    def test_decode_set_from_config(self, tmp_path):
        args = self._load_and_apply(tmp_path, {
            "protocol_defaults": {"iec104": {"decode": ["tcp.port==23377,iec60870_104"]}}
        }, protocol="iec104")
        assert args.decode == ["tcp.port==23377,iec60870_104"]

    def test_cli_decode_overrides_config(self, tmp_path):
        args = self._load_and_apply(tmp_path, {
            "protocol_defaults": {"iec104": {"decode": ["tcp.port==23377,iec60870_104"]}}
        }, protocol="iec104", decode=["tcp.port==9000,iec60870_104"])
        assert args.decode == ["tcp.port==9000,iec60870_104"]

    def test_evidence_set_from_config(self, tmp_path):
        args = self._load_and_apply(tmp_path, {
            "report": {"include_evidence": True}
        }, protocol="iec104")
        assert args.evidence is True

    def test_cli_evidence_true_not_overridden(self, tmp_path):
        args = self._load_and_apply(tmp_path, {
            "report": {"include_evidence": False}
        }, protocol="iec104", evidence=True)
        assert args.evidence is True

    def test_max_evidence_packets_from_config(self, tmp_path):
        args = self._load_and_apply(tmp_path, {
            "report": {"max_evidence_packets": 25}
        }, protocol="iec104")
        assert args.max_evidence_packets == 25

    def test_timeline_from_config(self, tmp_path):
        args = self._load_and_apply(tmp_path, {
            "report": {"timeline": True}
        }, protocol="iec104")
        assert args.timeline is True

    def test_effective_config_attached(self, tmp_path):
        from scada_analyzer.config import load, apply
        path = _write_config(tmp_path, {
            "protocol_defaults": {"iec104": {"default_port": 2404}}
        })
        cfg = load(path)
        args = _minimal_args(protocol="iec104")
        apply(cfg, args)
        assert hasattr(args, "_effective_config")
        assert args._effective_config is not None
        assert "source" in args._effective_config

    def test_empty_config_no_side_effects(self, tmp_path):
        from scada_analyzer.config import load, apply
        path = _write_config(tmp_path, {})
        cfg = load(path)
        args = _minimal_args(protocol="iec104")
        original_port = args.port
        apply(cfg, args)
        assert args.port == original_port  # None, unchanged

    def test_wrong_protocol_no_side_effects(self, tmp_path):
        args = self._load_and_apply(tmp_path, {
            "protocol_defaults": {"dnp3": {"default_port": 20000}}
        }, protocol="iec104")
        assert args.port is None  # iec104 not configured


# ---------------------------------------------------------------------------
# ScadaConfig.as_dict()
# ---------------------------------------------------------------------------

class TestAsDictMethod:
    def test_source_present(self, tmp_path):
        from scada_analyzer.config import load
        path = _write_config(tmp_path, {})
        cfg = load(path)
        d = cfg.as_dict()
        assert "source" in d

    def test_protocol_defaults_serialised(self, tmp_path):
        from scada_analyzer.config import load
        path = _write_config(tmp_path, {
            "protocol_defaults": {"iec104": {"default_port": 2404, "delay_threshold_ms": 1000}}
        })
        cfg = load(path)
        d = cfg.as_dict()
        assert d["protocol_defaults"]["iec104"]["default_port"] == 2404

    def test_report_serialised(self, tmp_path):
        from scada_analyzer.config import load
        path = _write_config(tmp_path, {"report": {"include_evidence": True}})
        cfg = load(path)
        d = cfg.as_dict()
        assert d["report"]["include_evidence"] is True

    def test_empty_sections_omitted(self, tmp_path):
        from scada_analyzer.config import load
        path = _write_config(tmp_path, {})
        cfg = load(path)
        d = cfg.as_dict()
        assert "protocol_defaults" not in d
        assert "report" not in d


# ---------------------------------------------------------------------------
# _load_config() CLI helper
# ---------------------------------------------------------------------------

class TestLoadConfigHelper:
    def test_no_config_sets_none(self, tmp_path):
        from scada_analyzer.cli import _load_config
        args = _minimal_args()
        _load_config(args)
        assert args._effective_config is None

    def test_valid_config_applied(self, tmp_path):
        from scada_analyzer.cli import _load_config
        path = _write_config(tmp_path, {
            "protocol_defaults": {"iec104": {"default_port": 23377}}
        })
        args = _minimal_args(config=path, protocol="iec104")
        _load_config(args)
        assert args.port == 23377

    def test_invalid_config_raises_system_exit(self, tmp_path):
        from scada_analyzer.cli import _load_config
        p = tmp_path / "bad.json"
        p.write_text("{bad")
        args = _minimal_args(config=str(p))
        with pytest.raises(SystemExit) as exc_info:
            _load_config(args)
        assert exc_info.value.code == 2

    def test_missing_file_raises_system_exit(self, tmp_path):
        from scada_analyzer.cli import _load_config
        args = _minimal_args(config=str(tmp_path / "nofile.json"))
        with pytest.raises(SystemExit) as exc_info:
            _load_config(args)
        assert exc_info.value.code == 2


# ---------------------------------------------------------------------------
# CLI --config flag parser
# ---------------------------------------------------------------------------

class TestCLIConfigFlag:
    def test_analyze_accepts_config(self):
        from scada_analyzer.cli import build_parser
        parser = build_parser()
        args = parser.parse_args(["analyze", "x.pcap", "--protocol", "iec104",
                                   "--config", "site.json"])
        assert args.config == "site.json"

    def test_live_accepts_config(self):
        from scada_analyzer.cli import build_parser
        parser = build_parser()
        args = parser.parse_args(["live", "-i", "eth0", "--protocol", "iec104",
                                   "--duration", "30", "--config", "site.json"])
        assert args.config == "site.json"

    def test_compare_accepts_config(self):
        from scada_analyzer.cli import build_parser
        parser = build_parser()
        args = parser.parse_args(["compare", "a.pcap", "b.pcap",
                                   "--protocol", "iec104", "--config", "site.json"])
        assert args.config == "site.json"

    def test_config_defaults_to_none(self):
        from scada_analyzer.cli import build_parser
        parser = build_parser()
        args = parser.parse_args(["analyze", "x.pcap", "--protocol", "iec104"])
        assert args.config is None


# ---------------------------------------------------------------------------
# JSON report effective_config field
# ---------------------------------------------------------------------------

class TestJsonReportConfig:
    def test_config_key_present(self):
        import json
        from scada_analyzer.reports.json_report import render_iec104_deep
        from unittest.mock import MagicMock
        s = MagicMock()
        s.base.findings = []
        s.warnings = []
        s.base.total_packets = 0
        s.base.i_frames = s.base.s_frames = s.base.u_frames = 0
        s.base.interrogation_count = s.base.control_count = 0
        s.base.type_id_distribution = {}
        s.base.u_type_distribution = {}
        s.base.top_pairs = []
        s.event_type_counts = {}
        s.events = []
        s.timeline = []
        s.timings = []
        eff = {"source": "/tmp/site.json", "protocol_defaults": {"iec104": {"default_port": 2404}}}
        data = json.loads(render_iec104_deep(s, "test.pcap", effective_config=eff))
        assert data["config"] == eff

    def test_config_null_when_not_provided(self):
        import json
        from scada_analyzer.reports.json_report import render_iec104_deep
        from unittest.mock import MagicMock
        s = MagicMock()
        s.base.findings = []
        s.warnings = []
        s.base.total_packets = 0
        s.base.i_frames = s.base.s_frames = s.base.u_frames = 0
        s.base.interrogation_count = s.base.control_count = 0
        s.base.type_id_distribution = {}
        s.base.u_type_distribution = {}
        s.base.top_pairs = []
        s.event_type_counts = {}
        s.events = []
        s.timeline = []
        s.timings = []
        data = json.loads(render_iec104_deep(s, "test.pcap"))
        assert data["config"] is None


# ---------------------------------------------------------------------------
# Text report effective_config block
# ---------------------------------------------------------------------------

class TestTextReportConfig:
    def test_config_block_shown(self):
        from scada_analyzer.reports.text_report import _config_block
        cfg = {"source": "/etc/site.json", "protocol_defaults": {"iec104": {"default_port": 2404}}}
        lines = _config_block(cfg)
        combined = "\n".join(lines)
        assert "EFFECTIVE CONFIGURATION" in combined
        assert "/etc/site.json" in combined
        assert "default_port" in combined

    def test_no_config_returns_empty(self):
        from scada_analyzer.reports.text_report import _config_block
        assert _config_block(None) == []
        assert _config_block({}) == []
