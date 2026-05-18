"""IEC 60870-5-104 rule classes — one class per diagnostic check."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional, TYPE_CHECKING

from scada_analyzer.parsers.iec104 import IEC104Packet
from scada_analyzer.parsers.iec104_events import IEC104Event
from scada_analyzer.rules.engine import Issue, Rule, RuleContext, RuleEngine, Severity
from scada_analyzer.rules.iec104_rules import IEC104Summary

if TYPE_CHECKING:
    from scada_analyzer.rules.iec104_deep import TimingRecord

_PROTO = "IEC104"


# ---------------------------------------------------------------------------
# IEC 104 rule context
# ---------------------------------------------------------------------------


@dataclass
class IEC104RuleContext(RuleContext):
    packets: list[IEC104Packet] = field(default_factory=list)
    events: list[IEC104Event] = field(default_factory=list)
    timings: list = field(default_factory=list)   # list[TimingRecord]
    summary: Optional[IEC104Summary] = None


# ---------------------------------------------------------------------------
# Base rules
# ---------------------------------------------------------------------------


class IEC104NoPacketsRule(Rule):
    """Warn when the capture contains zero IEC 104 packets."""

    rule_id = "IEC104_NO_PACKETS"
    name = "No IEC 104 Packets"
    description = "Fires when tshark returns no packets matching the IEC 104 display filter."

    def evaluate(self, ctx: IEC104RuleContext) -> list[Issue]:
        if not ctx.packets:
            return [Issue(
                Severity.WARNING,
                "No IEC 60870-5-104 packets found in capture.",
                rule_id=self.rule_id,
                protocol=_PROTO,
                title="No IEC 104 Traffic",
                recommendation="Verify the capture filter and that the correct TCP port "
                               "(default 2404) is used.",
            )]
        return []


class IEC104TcpOnlyRule(Rule):
    """Warn when TCP packets are present but none carry decoded APDU fields."""

    rule_id = "IEC104_TCP_ONLY"
    name = "TCP Traffic Without IEC 104 Decode"

    def evaluate(self, ctx: IEC104RuleContext) -> list[Issue]:
        if not ctx.packets:
            return []
        if all(
            pkt.apci_type is None and not pkt.type_id and not pkt.u_type_label
            for pkt in ctx.packets
        ):
            return [Issue(
                Severity.WARNING,
                "TCP traffic captured on IEC 104 filter but no APDU fields decoded.",
                "tshark may not have recognised the port as IEC 104 (default: 2404). "
                "Try: tshark -d tcp.port==<your_port>,iec104",
                rule_id=self.rule_id,
                protocol=_PROTO,
                title="IEC 104 APDU Not Decoded",
                recommendation="Add -d tcp.port==<port>,iec104 to the tshark command.",
            )]
        return []


class IEC104NoIFramesRule(Rule):
    """Warn when a non-empty capture contains only S/U-frames and no I-frames."""

    rule_id = "IEC104_NO_I_FRAMES"
    name = "No I-Frames (No ASDU Data)"

    def evaluate(self, ctx: IEC104RuleContext) -> list[Issue]:
        s = ctx.summary
        if s and s.total_packets > 0 and s.i_frames == 0:
            return [Issue(
                Severity.WARNING,
                "No I-frames detected — no ASDU data exchanged.",
                "The capture contains only S/U-frames (session control), "
                "which may indicate an incomplete capture or a connection setup issue.",
                rule_id=self.rule_id,
                protocol=_PROTO,
                title="No ASDU Data Exchanged",
                recommendation="Check whether the capture was started after data transfer "
                               "began, or whether the RTU connection is stuck in session setup.",
            )]
        return []


class IEC104InterrogationInfoRule(Rule):
    """Info when general interrogation commands are observed."""

    rule_id = "IEC104_INTERROGATION_DETECTED"
    name = "Interrogation Commands Detected"

    def evaluate(self, ctx: IEC104RuleContext) -> list[Issue]:
        s = ctx.summary
        if s and s.interrogation_count > 0:
            return [Issue(
                Severity.INFO,
                f"Interrogation commands detected: {s.interrogation_count} packet(s).",
                rule_id=self.rule_id,
                protocol=_PROTO,
                title="General Interrogation Observed",
            )]
        return []


class IEC104ControlInfoRule(Rule):
    """Info when control/command packets are observed."""

    rule_id = "IEC104_CONTROL_DETECTED"
    name = "Control/Command Packets Detected"

    def evaluate(self, ctx: IEC104RuleContext) -> list[Issue]:
        s = ctx.summary
        if s and s.control_count > 0:
            return [Issue(
                Severity.INFO,
                f"Control/command packets detected: {s.control_count} packet(s).",
                "Verify that all commands were acknowledged (COT=7/8 or activation termination).",
                rule_id=self.rule_id,
                protocol=_PROTO,
                title="Control Commands Observed",
                recommendation="Verify all control commands received ActCon and ActTerm responses.",
            )]
        return []


# ---------------------------------------------------------------------------
# Deep rules  (operate on events and timings)
# ---------------------------------------------------------------------------


class IEC104ActivationNoConfirmRule(Rule):
    """Warn for each command activation that received no ActCon response."""

    rule_id = "IEC104_ACT_NO_CONFIRM"
    name = "Activation Without Confirmation"

    def evaluate(self, ctx: IEC104RuleContext) -> list[Issue]:
        return [
            Issue(
                Severity.WARNING,
                f"{rec.command_type} activation (pkt #{rec.act_packet}) has no confirmation.",
                "The RTU did not respond with ActCon within the capture window.",
                rule_id=self.rule_id,
                packet_ref=rec.act_packet,
                protocol=_PROTO,
                title="Missing ActCon",
                recommendation="Check RTU responsiveness and confirm the capture duration "
                               "covers the full command-response cycle.",
            )
            for rec in ctx.timings
            if rec.con_packet is None
        ]


class IEC104DelayExceededRule(Rule):
    """Warn when ActCon delay exceeds the configured threshold."""

    rule_id = "IEC104_DELAY_EXCEEDED"
    name = "ActCon Delay Exceeded Threshold"

    def evaluate(self, ctx: IEC104RuleContext) -> list[Issue]:
        issues = []
        for rec in ctx.timings:
            delay = rec.actcon_delay_ms
            if delay is not None and delay > ctx.delay_threshold_ms:
                issues.append(Issue(
                    Severity.WARNING,
                    f"{rec.command_type} ActCon delay {delay:.0f} ms exceeds "
                    f"threshold {ctx.delay_threshold_ms} ms "
                    f"(pkt #{rec.act_packet} → #{rec.con_packet}).",
                    rule_id=self.rule_id,
                    packet_ref=rec.act_packet,
                    protocol=_PROTO,
                    title="ActCon Delay Exceeded",
                    recommendation="Investigate RTU processing load or network latency "
                                   f"on the path. Threshold is {ctx.delay_threshold_ms} ms.",
                ))
        return issues


class IEC104MissingActTermRule(Rule):
    """Warn when a GI/CI command is confirmed but its ActTerm is not seen."""

    rule_id = "IEC104_MISSING_ACT_TERM"
    name = "Interrogation ActTerm Not Seen"
    _EXPECTS_TERM = ("C_IC_NA_1", "C_CI_NA_1")

    def evaluate(self, ctx: IEC104RuleContext) -> list[Issue]:
        return [
            Issue(
                Severity.WARNING,
                f"{rec.command_type} activation (pkt #{rec.act_packet}) "
                "confirmed but ActTerm not seen.",
                "Interrogation sequence may be incomplete or capture ended early.",
                rule_id=self.rule_id,
                packet_ref=rec.act_packet,
                protocol=_PROTO,
                title="Missing ActTerm",
                recommendation="Extend the capture to include the end of the interrogation "
                               "cycle, or check whether the RTU sent ActTerm on a different flow.",
            )
            for rec in ctx.timings
            if rec.command_type in self._EXPECTS_TERM
            and rec.con_packet is not None
            and rec.term_packet is None
        ]


# ---------------------------------------------------------------------------
# Canonical names requested in the unified engine specification
# (aliases for the classes above — old names remain importable)
# ---------------------------------------------------------------------------

NoIEC104TrafficRule    = IEC104NoPacketsRule
IEC104ActConDelayRule  = IEC104DelayExceededRule
IEC104MissingActConRule = IEC104ActivationNoConfirmRule
# IEC104MissingActTermRule already has the canonical name


# ---------------------------------------------------------------------------
# Pre-built engine factories
# ---------------------------------------------------------------------------


def base_engine() -> RuleEngine:
    return RuleEngine().register_all([
        IEC104NoPacketsRule(),
        IEC104TcpOnlyRule(),
        IEC104NoIFramesRule(),
        IEC104InterrogationInfoRule(),
        IEC104ControlInfoRule(),
    ])


def deep_engine() -> RuleEngine:
    return RuleEngine().register_all([
        IEC104NoPacketsRule(),
        IEC104TcpOnlyRule(),
        IEC104NoIFramesRule(),
        IEC104InterrogationInfoRule(),
        IEC104ControlInfoRule(),
        IEC104ActivationNoConfirmRule(),
        IEC104DelayExceededRule(),
        IEC104MissingActTermRule(),
    ])
