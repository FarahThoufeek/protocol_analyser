"""DNP3 rule classes — one class per diagnostic check."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from scada_analyzer.parsers.dnp3 import DNP3Packet
from scada_analyzer.parsers.dnp3_events import DNP3Event
from scada_analyzer.rules.engine import Issue, Rule, RuleContext, RuleEngine, Severity
from scada_analyzer.rules.dnp3_rules import DNP3Summary
from scada_analyzer.rules.dnp3_deep import DNP3TimingRecord

_PROTO = "DNP3"


# ---------------------------------------------------------------------------
# DNP3 rule context
# ---------------------------------------------------------------------------


@dataclass
class DNP3RuleContext(RuleContext):
    packets: list[DNP3Packet] = field(default_factory=list)
    events: list[DNP3Event] = field(default_factory=list)
    timings: list[DNP3TimingRecord] = field(default_factory=list)
    summary: Optional[DNP3Summary] = None


# ---------------------------------------------------------------------------
# Base rules
# ---------------------------------------------------------------------------


class DNP3NoPacketsRule(Rule):
    """Warn when the capture contains zero DNP3 packets."""

    rule_id = "DNP3_NO_PACKETS"
    name = "No DNP3 Packets"

    def evaluate(self, ctx: DNP3RuleContext) -> list[Issue]:
        if not ctx.packets:
            return [Issue(
                Severity.WARNING,
                "No DNP3 packets found in capture.",
                rule_id=self.rule_id,
                protocol=_PROTO,
                title="No DNP3 Traffic",
                recommendation="Verify the capture filter and that the correct TCP port "
                               "(default 20000) is used.",
            )]
        return []


class DNP3TcpOnlyRule(Rule):
    """Warn when TCP packets are present but no DNP3 application fields were decoded."""

    rule_id = "DNP3_TCP_ONLY"
    name = "TCP Traffic Without DNP3 Decode"

    def evaluate(self, ctx: DNP3RuleContext) -> list[Issue]:
        if not ctx.packets:
            return []
        if all(
            pkt.al_func is None and pkt.dnp3_src is None and not pkt.obj_blocks
            for pkt in ctx.packets
        ):
            return [Issue(
                Severity.WARNING,
                "TCP traffic captured on DNP3 filter but no application fields decoded.",
                "tshark may not recognise the port as DNP3 (default: 20000). "
                "Try: tshark -d tcp.port==<port>,dnp3",
                rule_id=self.rule_id,
                protocol=_PROTO,
                title="DNP3 Application Layer Not Decoded",
                recommendation="Add -d tcp.port==<port>,dnp3 to the tshark command.",
            )]
        return []


class DNP3UnsolicitedInfoRule(Rule):
    """Info when unsolicited responses are observed in the capture."""

    rule_id = "DNP3_UNSOLICITED_DETECTED"
    name = "Unsolicited Responses Detected"

    def evaluate(self, ctx: DNP3RuleContext) -> list[Issue]:
        s = ctx.summary
        if s and s.unsolicited_count > 0:
            return [Issue(
                Severity.INFO,
                f"Unsolicited responses detected: {s.unsolicited_count} packet(s).",
                "Confirm that the master is configured to accept unsolicited reporting "
                "and is sending Confirm (fc=0x00) replies.",
                rule_id=self.rule_id,
                protocol=_PROTO,
                title="Unsolicited Responses Observed",
                recommendation="Ensure the master sends Confirm (fc=0x00) within the "
                               "application layer confirm timeout.",
            )]
        return []


class DNP3ControlInfoRule(Rule):
    """Info when control/command packets are observed."""

    rule_id = "DNP3_CONTROL_DETECTED"
    name = "Control/Command Packets Detected"

    def evaluate(self, ctx: DNP3RuleContext) -> list[Issue]:
        s = ctx.summary
        if s and s.control_count > 0:
            return [Issue(
                Severity.INFO,
                f"Control/command packets detected: {s.control_count} packet(s).",
                "Check for corresponding Select-Before-Operate pairs if SBO mode is required.",
                rule_id=self.rule_id,
                protocol=_PROTO,
                title="Control Commands Observed",
                recommendation="Verify SBO sequences are complete (Select + Operate + Response).",
            )]
        return []


class DNP3DirectionImbalanceRule(Rule):
    """Warn when traffic direction is highly asymmetric (possible one-sided capture)."""

    rule_id = "DNP3_DIRECTION_IMBALANCE"
    name = "Asymmetric Traffic Direction"
    _THRESHOLD_RATIO = 5.0
    _MIN_PACKETS = 10

    def evaluate(self, ctx: DNP3RuleContext) -> list[Issue]:
        s = ctx.summary
        if not s:
            return []
        total = s.master_to_outstation + s.outstation_to_master
        if total < self._MIN_PACKETS:
            return []
        ratio = s.master_to_outstation / max(s.outstation_to_master, 1)
        if ratio > self._THRESHOLD_RATIO or ratio < 1 / self._THRESHOLD_RATIO:
            return [Issue(
                Severity.WARNING,
                "Highly asymmetric traffic direction detected.",
                f"master→outstation: {s.master_to_outstation}, "
                f"outstation→master: {s.outstation_to_master}. "
                "This may indicate a one-sided capture or communication issues.",
                rule_id=self.rule_id,
                protocol=_PROTO,
                title="One-Sided Traffic Capture",
                recommendation="Re-capture at the network level (e.g. span port) to ensure "
                               "both directions are visible.",
            )]
        return []


# ---------------------------------------------------------------------------
# Deep rules
# ---------------------------------------------------------------------------


class DNP3UnsolNotConfirmedRule(Rule):
    """Warn for each unsolicited response that was not confirmed by the master."""

    rule_id = "DNP3_UNSOL_NOT_CONFIRMED"
    name = "Unsolicited Response Not Confirmed"

    def evaluate(self, ctx: DNP3RuleContext) -> list[Issue]:
        confirmed_pkts = {
            rec.request_packet
            for rec in ctx.timings
            if rec.exchange_type == "Unsol→Confirm" and rec.response_packet is not None
        }
        issues = []
        for ev in ctx.events:
            if ev.is_unsolicited and ev.packet_number not in confirmed_pkts:
                conv = (f"{ev.src_ip}:{ev.src_port} → {ev.dst_ip}:{ev.dst_port}"
                        if ev.src_ip and ev.dst_ip else None)
                issues.append(Issue(
                    Severity.WARNING,
                    f"Unsolicited Response (pkt #{ev.packet_number}) not confirmed.",
                    "The master should send a Confirm (fc=0x00) within the application "
                    "layer confirm timeout. Missing confirms cause retransmissions.",
                    rule_id=self.rule_id,
                    packet_ref=ev.packet_number,
                    protocol=_PROTO,
                    title="Unsolicited Response Not Confirmed",
                    timestamp=ev.hms,
                    conversation=conv,
                    recommendation="Check master application layer confirm timeout "
                                   "and ensure Confirm messages are being sent.",
                ))
        return issues


class DNP3ResponseDelayRule(Rule):
    """Warn when Read→Response or Operate→Response delay exceeds the threshold."""

    rule_id = "DNP3_RESPONSE_DELAY_EXCEEDED"
    name = "Response Delay Exceeded Threshold"
    _CHECKED_EXCHANGES = ("Read→Response", "Operate→Response")

    def evaluate(self, ctx: DNP3RuleContext) -> list[Issue]:
        issues = []
        for rec in ctx.timings:
            if rec.exchange_type not in self._CHECKED_EXCHANGES:
                continue
            delay = rec.delay_ms
            if delay is not None and delay > ctx.delay_threshold_ms:
                conv = (f"DNP3 {rec.dnp3_src} → {rec.dnp3_dst}"
                        if rec.dnp3_src and rec.dnp3_dst else None)
                issues.append(Issue(
                    Severity.WARNING,
                    f"{rec.exchange_type} delay {delay:.0f} ms exceeds "
                    f"threshold {ctx.delay_threshold_ms} ms "
                    f"(pkt #{rec.request_packet} → #{rec.response_packet}).",
                    rule_id=self.rule_id,
                    packet_ref=rec.request_packet,
                    protocol=_PROTO,
                    title="DNP3 Response Delay",
                    conversation=conv,
                    recommendation=f"Investigate outstation processing load or network latency. "
                                   f"Threshold is {ctx.delay_threshold_ms} ms.",
                ))
        return issues


class DNP3SelectWithoutOperateRule(Rule):
    """Warn for each Select command that was not followed by an Operate."""

    rule_id = "DNP3_SELECT_WITHOUT_OPERATE"
    name = "Select Without Operate"

    def evaluate(self, ctx: DNP3RuleContext) -> list[Issue]:
        return [
            Issue(
                Severity.WARNING,
                f"Select (pkt #{rec.request_packet}) not followed by an Operate.",
                "SBO (Select-Before-Operate) sequence incomplete — the control was "
                "not executed. Check application timeout or master logic.",
                rule_id=self.rule_id,
                packet_ref=rec.request_packet,
                protocol=_PROTO,
                title="Incomplete SBO Sequence",
                recommendation="Check master SBO timeout configuration and verify the "
                               "Operate was sent within the select window.",
            )
            for rec in ctx.timings
            if rec.exchange_type == "Select→Operate" and rec.response_packet is None
        ]


class DNP3OperateWithoutResponseRule(Rule):
    """Warn for each Operate command that received no outstation response."""

    rule_id = "DNP3_OPERATE_WITHOUT_RESPONSE"
    name = "Operate Without Response"

    def evaluate(self, ctx: DNP3RuleContext) -> list[Issue]:
        return [
            Issue(
                Severity.WARNING,
                f"Operate (pkt #{rec.request_packet}) received no response.",
                "The outstation did not confirm the command. Check connection "
                "integrity and outstation status.",
                rule_id=self.rule_id,
                packet_ref=rec.request_packet,
                protocol=_PROTO,
                title="Operate Without Response",
                recommendation="Verify outstation connectivity and that the DNP3 link "
                               "layer is healthy.",
            )
            for rec in ctx.timings
            if rec.exchange_type == "Operate→Response" and rec.response_packet is None
        ]


class DNP3AbnormalIINRule(Rule):
    """Warn when any response carries abnormal IIN flag bits."""

    rule_id = "DNP3_ABNORMAL_IIN"
    name = "Abnormal IIN Flags"

    def evaluate(self, ctx: DNP3RuleContext) -> list[Issue]:
        issues = []
        for ev in ctx.events:
            if ev.iin_abnormal and ev.iin_set_flags:
                flags_str = ", ".join(ev.iin_set_flags)
                conv = (f"{ev.src_ip}:{ev.src_port} → {ev.dst_ip}:{ev.dst_port}"
                        if ev.src_ip and ev.dst_ip else None)
                issues.append(Issue(
                    Severity.ERROR,
                    f"Abnormal IIN flags in pkt #{ev.packet_number}: {flags_str}.",
                    "These flags indicate outstation-side problems that require investigation.",
                    rule_id=self.rule_id,
                    packet_ref=ev.packet_number,
                    protocol=_PROTO,
                    title="Outstation IIN Alert",
                    timestamp=ev.hms,
                    conversation=conv,
                    recommendation="Investigate outstation status for each reported flag. "
                                   "DEVICE_TROUBLE and RESTART require immediate attention.",
                ))
        return issues


# ---------------------------------------------------------------------------
# Canonical names from the unified engine specification
# (aliases — old names remain importable and identical in behaviour)
# ---------------------------------------------------------------------------

NoDNP3TrafficRule              = DNP3NoPacketsRule
DNP3UnsolicitedNotConfirmedRule = DNP3UnsolNotConfirmedRule
# DNP3ResponseDelayRule, DNP3SelectWithoutOperateRule,
# DNP3OperateWithoutResponseRule, DNP3AbnormalIINRule already use canonical names


# ---------------------------------------------------------------------------
# Pre-built engine factories
# ---------------------------------------------------------------------------


def base_engine() -> RuleEngine:
    return RuleEngine().register_all([
        DNP3NoPacketsRule(),
        DNP3TcpOnlyRule(),
        DNP3UnsolicitedInfoRule(),
        DNP3ControlInfoRule(),
        DNP3DirectionImbalanceRule(),
    ])


def deep_engine() -> RuleEngine:
    return RuleEngine().register_all([
        DNP3NoPacketsRule(),
        DNP3TcpOnlyRule(),
        DNP3UnsolicitedInfoRule(),
        DNP3ControlInfoRule(),
        DNP3DirectionImbalanceRule(),
        DNP3UnsolNotConfirmedRule(),
        DNP3ResponseDelayRule(),
        DNP3SelectWithoutOperateRule(),
        DNP3OperateWithoutResponseRule(),
        DNP3AbnormalIINRule(),
    ])
