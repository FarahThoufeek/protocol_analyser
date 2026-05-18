"""IEC 60870-5-101 rule classes — one class per diagnostic check."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional, TYPE_CHECKING

from scada_analyzer.parsers.iec101 import IEC101Packet
from scada_analyzer.rules.engine import Issue, Rule, RuleContext, RuleEngine, Severity
from scada_analyzer.rules.iec101_rules import IEC101Summary

if TYPE_CHECKING:
    from scada_analyzer.rules.iec101_deep import IEC101Event, IEC101TimingRecord

_PROTO = "IEC101"
_EXPECTS_TERM = frozenset({"C_IC_NA_1", "C_CI_NA_1"})


@dataclass
class IEC101RuleContext(RuleContext):
    """All data a rule needs to evaluate IEC 101 captures."""

    packets: list[IEC101Packet] = field(default_factory=list)
    summary: Optional[IEC101Summary] = None
    timings: list = field(default_factory=list)   # list[IEC101TimingRecord]
    events: list = field(default_factory=list)    # list[IEC101Event]


class IEC101NoPacketsRule(Rule):
    """Warn when the capture contains zero IEC 101 packets."""

    rule_id = "IEC101_NO_PACKETS"
    name = "No IEC 101 Packets"

    def evaluate(self, ctx: IEC101RuleContext) -> list[Issue]:
        if not ctx.packets:
            return [Issue(
                Severity.WARNING,
                "No IEC 60870-5-101 packets found in capture.",
                rule_id=self.rule_id,
            )]
        return []


class IEC101TcpOnlyRule(Rule):
    """Warn when packets have no decoded ASDU fields (serial capture decode hint)."""

    rule_id = "IEC101_TCP_ONLY"
    name = "No IEC 101 ASDU Fields Decoded"

    def evaluate(self, ctx: IEC101RuleContext) -> list[Issue]:
        if not ctx.packets:
            return []
        if all(
            pkt.type_id is None and pkt.link_addr is None and pkt.cot is None
            for pkt in ctx.packets
        ):
            return [Issue(
                Severity.WARNING,
                "IEC 101 packets captured but no ASDU fields decoded.",
                "Ensure tshark has the iec101/iec60870_101 dissector enabled for serial captures.",
                rule_id=self.rule_id,
            )]
        return []


class IEC101NegativeAckRule(Rule):
    """Warn for each negative-ack packet (COT 44–47)."""

    rule_id = "IEC101_NEGATIVE_ACK"
    name = "Negative Acknowledgement Detected"

    def evaluate(self, ctx: IEC101RuleContext) -> list[Issue]:
        issues = []
        for pkt in ctx.packets:
            if pkt.is_negative_ack:
                label = pkt.cot_label or pkt.cot or "unknown"
                issues.append(Issue(
                    Severity.WARNING,
                    f"Unknown ASDU/address detected in pkt #{pkt.packet_number} (COT={label}).",
                    f"COT {pkt.cot} indicates: {label}. Check ASDU type/CA/IOA configuration.",
                    rule_id=self.rule_id,
                    packet_ref=pkt.packet_number,
                ))
        return issues


class IEC101InterrogationInfoRule(Rule):
    """Info when general interrogation commands are observed."""

    rule_id = "IEC101_INTERROGATION_DETECTED"
    name = "Interrogation Commands Detected"

    def evaluate(self, ctx: IEC101RuleContext) -> list[Issue]:
        s = ctx.summary
        if s and s.interrogation_count > 0:
            return [Issue(
                Severity.INFO,
                f"Interrogation commands detected: {s.interrogation_count} packet(s).",
                rule_id=self.rule_id,
            )]
        return []


class IEC101CounterInterrogationInfoRule(Rule):
    """Info when counter interrogation commands are observed."""

    rule_id = "IEC101_COUNTER_INTERROGATION_DETECTED"
    name = "Counter Interrogation Commands Detected"

    def evaluate(self, ctx: IEC101RuleContext) -> list[Issue]:
        s = ctx.summary
        if s and s.counter_interrogation_count > 0:
            return [Issue(
                Severity.INFO,
                f"Counter interrogation commands detected: {s.counter_interrogation_count} packet(s).",
                rule_id=self.rule_id,
            )]
        return []


class IEC101ControlInfoRule(Rule):
    """Info when control/command packets are observed."""

    rule_id = "IEC101_CONTROL_DETECTED"
    name = "Control/Command Packets Detected"

    def evaluate(self, ctx: IEC101RuleContext) -> list[Issue]:
        s = ctx.summary
        if s and s.control_count > 0:
            return [Issue(
                Severity.INFO,
                f"Control/command packets detected: {s.control_count} packet(s).",
                rule_id=self.rule_id,
            )]
        return []


class IEC101LinkStateInfoRule(Rule):
    """Info when link state/test/reset messages are observed."""

    rule_id = "IEC101_LINK_STATE_DETECTED"
    name = "Link State Messages Detected"

    def evaluate(self, ctx: IEC101RuleContext) -> list[Issue]:
        s = ctx.summary
        if s and s.link_state_count > 0:
            return [Issue(
                Severity.INFO,
                f"Link state/test/reset messages seen: {s.link_state_count} packet(s).",
                rule_id=self.rule_id,
            )]
        return []


def base_engine() -> RuleEngine:
    """Return a RuleEngine loaded with all IEC 101 base rules."""
    return RuleEngine().register_all([
        IEC101NoPacketsRule(),
        IEC101TcpOnlyRule(),
        IEC101NegativeAckRule(),
        IEC101InterrogationInfoRule(),
        IEC101CounterInterrogationInfoRule(),
        IEC101ControlInfoRule(),
        IEC101LinkStateInfoRule(),
    ])


# ---------------------------------------------------------------------------
# Deep rules  (operate on events and timings from iec101_deep)
# ---------------------------------------------------------------------------


class IEC101ActNoConfirmRule(Rule):
    """Warn for each command activation that received no ActCon response."""

    rule_id = "IEC101_ACT_NO_CONFIRM"
    name = "Command Activation Without Confirmation"

    def evaluate(self, ctx: IEC101RuleContext) -> list[Issue]:
        return [
            Issue(
                Severity.WARNING,
                f"{rec.command_type} activation (pkt #{rec.act_packet}) has no confirmation.",
                "The RTU/outstation did not respond with ActCon (COT=7) within the capture window.",
                rule_id=self.rule_id,
                packet_ref=rec.act_packet,
                protocol=_PROTO,
                title="Missing ActCon",
                recommendation="Check RTU responsiveness and that the capture covers the full "
                               "command-response cycle. Verify link-layer connectivity.",
            )
            for rec in ctx.timings
            if rec.con_packet is None
        ]


class IEC101InterrogationNoTermRule(Rule):
    """Warn when a GI/CI command is confirmed but its ActTerm is not seen."""

    rule_id = "IEC101_INTERROGATION_NO_TERM"
    name = "Interrogation ActTerm Not Seen"

    def evaluate(self, ctx: IEC101RuleContext) -> list[Issue]:
        return [
            Issue(
                Severity.WARNING,
                f"{rec.command_type} activation (pkt #{rec.act_packet}) confirmed "
                "but ActTerm not seen.",
                "Interrogation sequence may be incomplete or capture ended early.",
                rule_id=self.rule_id,
                packet_ref=rec.act_packet,
                protocol=_PROTO,
                title="Missing ActTerm",
                recommendation="Extend the capture to include the end of the interrogation cycle, "
                               "or check whether the RTU sent ActTerm on a different flow.",
            )
            for rec in ctx.timings
            if rec.command_type in _EXPECTS_TERM
            and rec.con_packet is not None
            and rec.term_packet is None
        ]


class IEC101ResponseDelayRule(Rule):
    """Warn when ActCon delay exceeds the configured threshold."""

    rule_id = "IEC101_RESPONSE_DELAY_EXCEEDED"
    name = "Response Delay Exceeded Threshold"

    def evaluate(self, ctx: IEC101RuleContext) -> list[Issue]:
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
                    recommendation=f"Investigate RTU processing load or serial link quality. "
                                   f"Threshold is {ctx.delay_threshold_ms} ms.",
                ))
        return issues


class IEC101NegativeAckDeepRule(Rule):
    """Error for each negative-ack event (COT 44–47) with timestamp and link context."""

    rule_id = "IEC101_NEGATIVE_ACK_DEEP"
    name = "Negative Acknowledgement Detected"

    def evaluate(self, ctx: IEC101RuleContext) -> list[Issue]:
        from scada_analyzer.rules.iec101_deep import IEC101EventType
        issues = []
        for ev in ctx.events:
            if ev.event_type == IEC101EventType.NEGATIVE_ACK:
                conv = None
                if ev.src_ip and ev.dst_ip:
                    conv = f"{ev.src_ip}:{ev.src_port} → {ev.dst_ip}:{ev.dst_port}"
                elif ev.direction:
                    conv = ev.direction
                issues.append(Issue(
                    Severity.ERROR,
                    f"Negative ACK in pkt #{ev.packet_number} "
                    f"(COT={ev.cot_label or ev.cot or '?'}).",
                    f"COT {ev.cot} indicates an unknown ASDU type, address, or IOA at the RTU.",
                    rule_id=self.rule_id,
                    packet_ref=ev.packet_number,
                    protocol=_PROTO,
                    title="Negative ACK (RTU Error)",
                    timestamp=ev.hms,
                    conversation=conv,
                    recommendation="Verify ASDU type, common address, and IOA configuration "
                                   "in both master and RTU.",
                ))
        return issues


def deep_engine() -> RuleEngine:
    """Return a RuleEngine loaded with all IEC 101 base + deep rules."""
    return RuleEngine().register_all([
        IEC101NoPacketsRule(),
        IEC101TcpOnlyRule(),
        IEC101InterrogationInfoRule(),
        IEC101CounterInterrogationInfoRule(),
        IEC101ControlInfoRule(),
        IEC101LinkStateInfoRule(),
        IEC101ActNoConfirmRule(),
        IEC101InterrogationNoTermRule(),
        IEC101ResponseDelayRule(),
        IEC101NegativeAckDeepRule(),
    ])
