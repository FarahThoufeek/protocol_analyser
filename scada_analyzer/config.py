"""Configuration file support for scada-analyzer.

Loads a JSON config file and merges it with parsed CLI arguments so that
CLI flags always take precedence over config values.

Config schema (all sections optional):

{
  "protocol_defaults": {
    "iec104": {
      "default_port": 2404,
      "delay_threshold_ms": 3000,
      "decode": ["tcp.port==2404,iec60870_104"]
    },
    "dnp3": {
      "default_port": 20000,
      "delay_threshold_ms": 3000,
      "decode": []
    },
    "iec101": {
      "default_port": null,
      "delay_threshold_ms": 3000,
      "decode": []
    },
    "iccp": {
      "default_port": 102,
      "association_threshold_ms": 5000,
      "decode": []
    }
  },
  "report": {
    "include_evidence": false,
    "max_evidence_packets": 100,
    "html": false,
    "json": false,
    "timeline": false,
    "details": false
  }
}
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Any, Optional


# ---------------------------------------------------------------------------
# Schema constants
# ---------------------------------------------------------------------------

_KNOWN_PROTOCOLS = {"iec104", "dnp3", "iec101", "iccp"}

_PROTOCOL_INT_KEYS: dict[str, list[str]] = {
    "iec104": ["default_port", "delay_threshold_ms"],
    "dnp3":   ["default_port", "delay_threshold_ms"],
    "iec101": ["default_port", "delay_threshold_ms"],
    "iccp":   ["default_port", "association_threshold_ms"],
}

_REPORT_BOOL_KEYS = {"include_evidence", "html", "json", "timeline", "details"}
_REPORT_INT_KEYS  = {"max_evidence_packets"}

_TOP_LEVEL_KEYS = {"protocol_defaults", "report"}


# ---------------------------------------------------------------------------
# Config dataclass
# ---------------------------------------------------------------------------

@dataclass
class ProtocolConfig:
    default_port: Optional[int] = None
    delay_threshold_ms: Optional[int] = None          # iec104 / dnp3 / iec101
    association_threshold_ms: Optional[int] = None    # iccp only
    decode: list[str] = field(default_factory=list)


@dataclass
class ReportConfig:
    include_evidence: Optional[bool] = None
    max_evidence_packets: Optional[int] = None
    html: Optional[bool] = None
    json: Optional[bool] = None
    timeline: Optional[bool] = None
    details: Optional[bool] = None


@dataclass
class ScadaConfig:
    """Fully parsed, validated site configuration."""

    source_path: str                                   # absolute path to the config file
    protocol_defaults: dict[str, ProtocolConfig] = field(default_factory=dict)
    report: ReportConfig = field(default_factory=ReportConfig)

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable representation for report metadata."""
        proto = {}
        for name, pc in self.protocol_defaults.items():
            d: dict[str, Any] = {}
            if pc.default_port is not None:
                d["default_port"] = pc.default_port
            if pc.delay_threshold_ms is not None:
                d["delay_threshold_ms"] = pc.delay_threshold_ms
            if pc.association_threshold_ms is not None:
                d["association_threshold_ms"] = pc.association_threshold_ms
            if pc.decode:
                d["decode"] = list(pc.decode)
            if d:
                proto[name] = d

        rep: dict[str, Any] = {}
        for k in ("include_evidence", "max_evidence_packets",
                  "html", "json", "timeline", "details"):
            v = getattr(self.report, k)
            if v is not None:
                rep[k] = v

        result: dict[str, Any] = {"source": self.source_path}
        if proto:
            result["protocol_defaults"] = proto
        if rep:
            result["report"] = rep
        return result


# ---------------------------------------------------------------------------
# Loader & validator
# ---------------------------------------------------------------------------

class ConfigError(ValueError):
    """Raised for invalid config files with a human-friendly message."""


def load(path: str) -> ScadaConfig:
    """Load and validate a JSON config file.

    Args:
        path: Filesystem path to the JSON config file.

    Returns:
        A validated ScadaConfig instance.

    Raises:
        ConfigError: If the file cannot be read, is not valid JSON, or contains
                     unrecognised/malformed keys.
    """
    abs_path = os.path.abspath(path)

    try:
        with open(abs_path, encoding="utf-8") as fh:
            raw = fh.read()
    except OSError as exc:
        raise ConfigError(f"Cannot read config file {path!r}: {exc}") from exc

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ConfigError(
            f"Config file {path!r} is not valid JSON: {exc}"
        ) from exc

    if not isinstance(data, dict):
        raise ConfigError(
            f"Config file {path!r}: top-level value must be a JSON object, got {type(data).__name__}"
        )

    unknown = set(data) - _TOP_LEVEL_KEYS
    if unknown:
        raise ConfigError(
            f"Config file {path!r}: unknown top-level key(s): {sorted(unknown)}. "
            f"Allowed: {sorted(_TOP_LEVEL_KEYS)}"
        )

    cfg = ScadaConfig(source_path=abs_path)
    cfg.protocol_defaults = _parse_protocol_defaults(data.get("protocol_defaults", {}), path)
    cfg.report = _parse_report(data.get("report", {}), path)
    return cfg


def _parse_protocol_defaults(raw: Any, path: str) -> dict[str, ProtocolConfig]:
    if not isinstance(raw, dict):
        raise ConfigError(
            f"Config file {path!r}: 'protocol_defaults' must be an object."
        )
    result: dict[str, ProtocolConfig] = {}
    for proto, settings in raw.items():
        if proto not in _KNOWN_PROTOCOLS:
            raise ConfigError(
                f"Config file {path!r}: unknown protocol {proto!r} in 'protocol_defaults'. "
                f"Allowed: {sorted(_KNOWN_PROTOCOLS)}"
            )
        if not isinstance(settings, dict):
            raise ConfigError(
                f"Config file {path!r}: protocol_defaults.{proto} must be an object."
            )
        allowed_keys = set(_PROTOCOL_INT_KEYS.get(proto, [])) | {"decode"}
        unknown = set(settings) - allowed_keys
        if unknown:
            raise ConfigError(
                f"Config file {path!r}: unknown key(s) {sorted(unknown)} in "
                f"protocol_defaults.{proto}. Allowed: {sorted(allowed_keys)}"
            )
        pc = ProtocolConfig()
        for key in _PROTOCOL_INT_KEYS.get(proto, []):
            val = settings.get(key)
            if val is None:
                continue
            if not isinstance(val, int) or val < 0:
                raise ConfigError(
                    f"Config file {path!r}: protocol_defaults.{proto}.{key} "
                    f"must be a non-negative integer, got {val!r}."
                )
            setattr(pc, key, val)
        decode = settings.get("decode")
        if decode is not None:
            if not isinstance(decode, list):
                raise ConfigError(
                    f"Config file {path!r}: protocol_defaults.{proto}.decode must be a list."
                )
            for i, item in enumerate(decode):
                if not isinstance(item, str):
                    raise ConfigError(
                        f"Config file {path!r}: protocol_defaults.{proto}.decode[{i}] "
                        f"must be a string, got {type(item).__name__}."
                    )
            pc.decode = list(decode)
        result[proto] = pc
    return result


def _parse_report(raw: Any, path: str) -> ReportConfig:
    if not isinstance(raw, dict):
        raise ConfigError(f"Config file {path!r}: 'report' must be an object.")
    unknown = set(raw) - (_REPORT_BOOL_KEYS | _REPORT_INT_KEYS)
    if unknown:
        raise ConfigError(
            f"Config file {path!r}: unknown key(s) {sorted(unknown)} in 'report'. "
            f"Allowed: {sorted(_REPORT_BOOL_KEYS | _REPORT_INT_KEYS)}"
        )
    rc = ReportConfig()
    for key in _REPORT_BOOL_KEYS:
        val = raw.get(key)
        if val is None:
            continue
        if not isinstance(val, bool):
            raise ConfigError(
                f"Config file {path!r}: report.{key} must be true or false, got {val!r}."
            )
        setattr(rc, key, val)
    val = raw.get("max_evidence_packets")
    if val is not None:
        if not isinstance(val, int) or val < 1:
            raise ConfigError(
                f"Config file {path!r}: report.max_evidence_packets must be a positive integer."
            )
        rc.max_evidence_packets = val
    return rc


# ---------------------------------------------------------------------------
# CLI arg merger
# ---------------------------------------------------------------------------

# argparse defaults used to detect "was this flag actually supplied by user?"
_DELAY_DEFAULT = {
    "delay_threshold_ms":           3000,
    "dnp3_delay_threshold_ms":      3000,
    "iec101_delay_threshold_ms":    3000,
    "iccp_association_threshold_ms": 5000,
    "max_evidence_packets":         100,
}


def apply(cfg: ScadaConfig, args: "argparse.Namespace", *, _defaults: dict | None = None) -> None:  # noqa: F821
    """Merge *cfg* into *args* in-place.

    CLI flags beat config values.  A flag is considered "user-supplied" if its
    current value differs from the argparse default (stored in _DELAY_DEFAULT).
    For boolean flags, True on the CLI always wins.

    The effective config dict is attached as ``args._effective_config`` for
    report metadata use.
    """
    import argparse  # local import avoids circular dependency

    protocol: str = getattr(args, "protocol", "").lower()
    defaults = _defaults if _defaults is not None else _DELAY_DEFAULT

    pc: ProtocolConfig = cfg.protocol_defaults.get(protocol, ProtocolConfig())
    rc: ReportConfig = cfg.report

    # ── port ──────────────────────────────────────────────────────────────
    if getattr(args, "port", None) is None and pc.default_port is not None:
        args.port = pc.default_port

    # ── delay thresholds ──────────────────────────────────────────────────
    _apply_int(args, "delay_threshold_ms",
               pc.delay_threshold_ms, defaults)
    _apply_int(args, "dnp3_delay_threshold_ms",
               pc.delay_threshold_ms, defaults)
    _apply_int(args, "iec101_delay_threshold_ms",
               pc.delay_threshold_ms, defaults)
    _apply_int(args, "iccp_association_threshold_ms",
               pc.association_threshold_ms, defaults)

    # ── decode overrides ──────────────────────────────────────────────────
    if not getattr(args, "decode", None) and pc.decode:
        args.decode = list(pc.decode)

    # ── report options ─────────────────────────────────────────────────────
    _apply_bool(args, "evidence",          rc.include_evidence)
    _apply_bool(args, "output_json",       rc.json)
    _apply_bool(args, "timeline",          rc.timeline)
    _apply_bool(args, "details",           rc.details)
    _apply_int(args, "max_evidence_packets",
               rc.max_evidence_packets, defaults)

    args._effective_config = cfg.as_dict()


def _apply_int(args: Any, attr: str, cfg_val: Optional[int], defaults: dict) -> None:
    current = getattr(args, attr, None)
    if current is None:
        return
    # only override if CLI is still at argparse default
    if current == defaults.get(attr) and cfg_val is not None:
        setattr(args, attr, cfg_val)


def _apply_bool(args: Any, attr: str, cfg_val: Optional[bool]) -> None:
    if cfg_val is None:
        return
    current = getattr(args, attr, None)
    # only set from config when CLI flag is False/None (not user-supplied True)
    if not current:
        setattr(args, attr, cfg_val)
