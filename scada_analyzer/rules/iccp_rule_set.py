"""ICCP/TASE.2 rule classes — one class per diagnostic check."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional, TYPE_CHECKING

from scada_analyzer.parsers.iccp import ICCPPacket, ICCPEventType
from scada_analyzer.rules.engine import Issue, Rule, RuleContext, RuleEngine, Severity
from scada_analyzer.rules.iccp_rules import ICCPSummary

if TYPE_CHECKING:
    from scada_analyzer.rules.iccp_deep import ICCPEvent, ICCPAssociationRecord

# Threshold: more SYN events than this on one pair → repeated-reconnect warning
_RECONNECT_THRESHOLD = 3
_PROTO = "ICCP"


@dataclass
class ICCPRuleContext(RuleContext):
    packets: list[ICCPPacket] = field(default_factory=list)
    summary: Optional[ICCPSummary] = None
    events: list = field(default_factory=list)          # list[ICCPEvent]
    associations: list = field(default_factory=list)    # list[ICCPAssociationRecord]


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------


class ICCPNoPacketsRule(Rule):
    rule_id = "ICCP_NO_PACKETS"
    name = "No ICCP/TASE.2 Packets"

    def evaluate(self, ctx: ICCPRuleContext) -> list[Issue]:
        if not ctx.packets:
            return [Issue(
                Severity.WARNING,
                "No ICCP/TASE.2 packets found in capture.",
                "Verify the capture filter: ICCP uses TCP port 102 (COTP/MMS stack). "
                "Try: tshark -Y 'tcp.port==102'",
                rule_id=self.rule_id,
            )]
        return []


class ICCPNoMmsDecodeRule(Rule):
    """Warn when packets are present but tshark decoded no MMS/ACSE fields."""

    rule_id = "ICCP_NO_MMS_DECODE"
    name = "No MMS/ACSE Fields Decoded"

    def evaluate(self, ctx: ICCPRuleContext) -> list[Issue]:
        if not ctx.packets:
            return []
        if all(
            pkt.acse_pci is None
            and pkt.mms_invoke_id is None
            and pkt.cotp_cause is None
            and pkt.event_type in (ICCPEventType.UNKNOWN, ICCPEventType.TCP_SYN,
                                    ICCPEventType.TCP_FIN, ICCPEventType.TCP_RST)
            for pkt in ctx.packets
        ):
            return [Issue(
                Severity.WARNING,
                "Packets captured but no MMS/ACSE/COTP fields decoded.",
                "Ensure tshark has the mms/acse/cotp dissectors active. "
                "If the server uses a non-standard port, add: -d tcp.port==<port>,cotp",
                rule_id=self.rule_id,
            )]
        return []


class ICCPAssociationFailedRule(Rule):
    """Error when any ACSE associate response carries a non-zero (rejected) result."""

    rule_id = "ICCP_ASSOCIATION_FAILED"
    name = "ICCP Association Rejected"

    def evaluate(self, ctx: ICCPRuleContext) -> list[Issue]:
        return [
            Issue(
                Severity.ERROR,
                f"ICCP association rejected in pkt #{pkt.packet_number} "
                f"(result={pkt.acse_result_label or pkt.acse_result or 'unknown'}).",
                f"ACSE reason: {pkt.acse_reason or '—'}. "
                "Check ACSE application context, authentication credentials, "
                "and bilateral table configuration.",
                rule_id=self.rule_id,
                packet_ref=pkt.packet_number,
            )
            for pkt in ctx.packets
            if pkt.is_association_rejected
        ]


class ICCPAbortDetectedRule(Rule):
    """Error for each ACSE abort (abnormal association termination)."""

    rule_id = "ICCP_ABORT_DETECTED"
    name = "ACSE Abort Detected"

    def evaluate(self, ctx: ICCPRuleContext) -> list[Issue]:
        issues = []
        for pkt in ctx.packets:
            if not pkt.is_abort:
                continue
            src_label = pkt.acse_abort_source_label or pkt.acse_abort_source or "unknown"
            diag_label = pkt.acse_abort_diag_label or pkt.acse_abort_diag or "—"
            issues.append(Issue(
                Severity.ERROR,
                f"ACSE abort in pkt #{pkt.packet_number} "
                f"(source={src_label}, diag={diag_label}).",
                "An abort indicates abnormal association termination. "
                "Check MMS protocol errors, timeout configuration, or bilateral table mismatch.",
                rule_id=self.rule_id,
                packet_ref=pkt.packet_number,
            ))
        return issues


class ICCPRepeatedReconnectRule(Rule):
    """Warning when any IP pair makes more SYN connections than the threshold."""

    rule_id = "ICCP_REPEATED_RECONNECT"
    name = "Repeated TCP Reconnections"

    def evaluate(self, ctx: ICCPRuleContext) -> list[Issue]:
        from collections import Counter
        syn_counter: Counter = Counter()
        for pkt in ctx.packets:
            if pkt.event_type == ICCPEventType.TCP_SYN and pkt.src_ip and pkt.dst_ip:
                syn_counter[(pkt.src_ip, pkt.dst_ip)] += 1
        return [
            Issue(
                Severity.WARNING,
                f"Repeated TCP reconnections from {src} → {dst}: {count} SYNs.",
                "Frequent reconnections may indicate association instability, "
                "keepalive misconfiguration, or an authentication loop.",
                rule_id=self.rule_id,
            )
            for (src, dst), count in syn_counter.items()
            if count > _RECONNECT_THRESHOLD
        ]


class ICCPMmsRejectRule(Rule):
    """Warning for each MMS Reject PDU."""

    rule_id = "ICCP_MMS_REJECT"
    name = "MMS Reject PDU"

    def evaluate(self, ctx: ICCPRuleContext) -> list[Issue]:
        return [
            Issue(
                Severity.WARNING,
                f"MMS Reject PDU in pkt #{pkt.packet_number}"
                + (f" (reason: {pkt.mms_reject_label or pkt.mms_reject_reason})." if pkt.mms_reject_reason else "."),
                "The peer rejected an MMS service request. "
                "Check for service not supported, PDU size limits, or invalid arguments.",
                rule_id=self.rule_id,
                packet_ref=pkt.packet_number,
            )
            for pkt in ctx.packets
            if pkt.is_mms_reject
        ]


class ICCPMmsErrorRule(Rule):
    """Warning for each MMS Confirmed-Error PDU."""

    rule_id = "ICCP_MMS_ERROR"
    name = "MMS Confirmed-Error PDU"

    def evaluate(self, ctx: ICCPRuleContext) -> list[Issue]:
        return [
            Issue(
                Severity.WARNING,
                f"MMS Confirmed-Error PDU in pkt #{pkt.packet_number}"
                + (f" (invoke={pkt.mms_invoke_id})." if pkt.mms_invoke_id else "."),
                "A confirmed MMS service returned an error response. "
                "Check variable names, access rights, and domain configuration.",
                rule_id=self.rule_id,
                packet_ref=pkt.packet_number,
            )
            for pkt in ctx.packets
            if pkt.is_mms_error
        ]


class ICCPTcpResetRule(Rule):
    """Warning for each TCP RST — indicates ungraceful connection termination."""

    rule_id = "ICCP_TCP_RESET"
    name = "TCP Reset Detected"

    def evaluate(self, ctx: ICCPRuleContext) -> list[Issue]:
        return [
            Issue(
                Severity.WARNING,
                f"TCP RST in pkt #{pkt.packet_number} "
                f"({pkt.src_ip}:{pkt.src_port} → {pkt.dst_ip}:{pkt.dst_port}).",
                "A TCP RST indicates an abrupt connection drop. "
                "This may cause ICCP association loss without a proper ACSE abort sequence.",
                rule_id=self.rule_id,
                packet_ref=pkt.packet_number,
            )
            for pkt in ctx.packets
            if pkt.event_type == ICCPEventType.TCP_RST
        ]


class ICCPAssociationLifecycleInfoRule(Rule):
    """Info summarising the observed ICCP association lifecycle."""

    rule_id = "ICCP_LIFECYCLE_SUMMARY"
    name = "ICCP Association Lifecycle Summary"

    def evaluate(self, ctx: ICCPRuleContext) -> list[Issue]:
        s = ctx.summary
        if not s:
            return []
        parts = []
        if s.acse_aarq_count:
            parts.append(f"AARQ={s.acse_aarq_count}")
        if s.acse_aare_count:
            parts.append(f"AARE={s.acse_aare_count}")
        if s.acse_accepted_count:
            parts.append(f"accepted={s.acse_accepted_count}")
        if s.acse_rejected_count:
            parts.append(f"rejected={s.acse_rejected_count}")
        if s.acse_rlrq_count or s.acse_rlre_count:
            parts.append(f"release={s.acse_rlrq_count + s.acse_rlre_count}")
        if s.acse_abrt_count:
            parts.append(f"abort={s.acse_abrt_count}")
        if not parts:
            return []
        return [Issue(
            Severity.INFO,
            "ICCP association lifecycle: " + ", ".join(parts) + ".",
            rule_id=self.rule_id,
        )]


class ICCPMmsInitiateInfoRule(Rule):
    """Info when MMS Initiate exchange is visible."""

    rule_id = "ICCP_MMS_INITIATE"
    name = "MMS Initiate Exchange Detected"

    def evaluate(self, ctx: ICCPRuleContext) -> list[Issue]:
        s = ctx.summary
        if s and (s.mms_initiate_req_count > 0 or s.mms_initiate_rsp_count > 0):
            return [Issue(
                Severity.INFO,
                f"MMS Initiate exchange: {s.mms_initiate_req_count} request(s), "
                f"{s.mms_initiate_rsp_count} response(s).",
                rule_id=self.rule_id,
            )]
        return []


# ---------------------------------------------------------------------------
# Engine factory
# ---------------------------------------------------------------------------


def base_engine() -> RuleEngine:
    return RuleEngine().register_all([
        ICCPNoPacketsRule(),
        ICCPNoMmsDecodeRule(),
        ICCPAssociationFailedRule(),
        ICCPAbortDetectedRule(),
        ICCPRepeatedReconnectRule(),
        ICCPMmsRejectRule(),
        ICCPMmsErrorRule(),
        ICCPTcpResetRule(),
        ICCPAssociationLifecycleInfoRule(),
        ICCPMmsInitiateInfoRule(),
    ])


# ---------------------------------------------------------------------------
# Deep rules  (operate on events and associations from iccp_deep)
# ---------------------------------------------------------------------------


class ICCPAarqNoAareRule(Rule):
    """Warn for each AARQ that received no AARE within the capture."""

    rule_id = "ICCP_AARQ_NO_AARE"
    name = "Association Request Without Response"

    def evaluate(self, ctx: ICCPRuleContext) -> list[Issue]:
        return [
            Issue(
                Severity.WARNING,
                f"ICCP AARQ (pkt #{rec.aarq_packet}) from {rec.src_ip} → {rec.dst_ip} "
                "received no AARE response.",
                "The server did not respond to the associate request. "
                "Check COTP connectivity, ACSE application context, and bilateral table.",
                rule_id=self.rule_id,
                packet_ref=rec.aarq_packet,
                protocol=_PROTO,
                title="AARQ Without AARE",
                conversation=f"{rec.src_ip} → {rec.dst_ip}",
                recommendation="Verify network path to TCP/102, COTP connection, and that "
                               "both sides share a matching ACSE application entity title.",
            )
            for rec in ctx.associations
            if rec.aare_packet is None
        ]


class ICCPAssociationDelayRule(Rule):
    """Warn when AARQ→AARE response time exceeds the configured threshold."""

    rule_id = "ICCP_ASSOCIATION_DELAY"
    name = "Association Response Delay Exceeded"

    def evaluate(self, ctx: ICCPRuleContext) -> list[Issue]:
        issues = []
        for rec in ctx.associations:
            delay = rec.response_delay_ms
            if delay is not None and delay > ctx.delay_threshold_ms:
                issues.append(Issue(
                    Severity.WARNING,
                    f"AARQ→AARE delay {delay:.0f} ms exceeds threshold "
                    f"{ctx.delay_threshold_ms} ms "
                    f"(pkt #{rec.aarq_packet} → #{rec.aare_packet}).",
                    rule_id=self.rule_id,
                    packet_ref=rec.aarq_packet,
                    protocol=_PROTO,
                    title="Slow Association Response",
                    conversation=f"{rec.src_ip} → {rec.dst_ip}",
                    recommendation=f"Investigate server processing delay or network latency. "
                                   f"Threshold is {ctx.delay_threshold_ms} ms.",
                ))
        return issues


class ICCPConnectionClosedUnexpectedlyRule(Rule):
    """Warn when a TCP RST occurs without a preceding graceful ACSE release or COTP DR."""

    rule_id = "ICCP_CONNECTION_CLOSED_UNEXPECTEDLY"
    name = "Connection Closed Unexpectedly"

    def evaluate(self, ctx: ICCPRuleContext) -> list[Issue]:
        # Build a set of flows that had a graceful close before any RST
        gracefully_closed: set[frozenset] = set()
        rst_events = []

        for ev in ctx.events:
            pair = frozenset({(ev.src_ip, ev.src_port), (ev.dst_ip, ev.dst_port)})
            if ev.event_type in (
                ICCPEventType.ACSE_RLRQ, ICCPEventType.ACSE_RLRE,
                ICCPEventType.COTP_DR, ICCPEventType.COTP_DC,
                ICCPEventType.TCP_FIN,
            ):
                gracefully_closed.add(pair)
            elif ev.event_type == ICCPEventType.TCP_RST:
                rst_events.append((ev, pair))

        issues = []
        for ev, pair in rst_events:
            if pair not in gracefully_closed:
                conv = (f"{ev.src_ip}:{ev.src_port} → {ev.dst_ip}:{ev.dst_port}"
                        if ev.src_ip and ev.dst_ip else None)
                issues.append(Issue(
                    Severity.WARNING,
                    f"TCP RST in pkt #{ev.packet_number} without prior graceful ACSE/COTP release.",
                    "An unexpected RST may indicate a host crash, firewall drop, or keepalive "
                    "timeout. The ICCP association was not cleanly terminated.",
                    rule_id=self.rule_id,
                    packet_ref=ev.packet_number,
                    protocol=_PROTO,
                    title="Unexpected Connection Reset",
                    timestamp=ev.hms,
                    conversation=conv,
                    recommendation="Check keepalive timers on both ICCP endpoints and "
                                   "verify no firewall is silently dropping idle connections.",
                ))
        return issues


def deep_engine() -> RuleEngine:
    """Return a RuleEngine loaded with all ICCP base + deep rules."""
    return RuleEngine().register_all([
        ICCPNoPacketsRule(),
        ICCPNoMmsDecodeRule(),
        ICCPAssociationFailedRule(),
        ICCPAbortDetectedRule(),
        ICCPRepeatedReconnectRule(),
        ICCPMmsRejectRule(),
        ICCPMmsErrorRule(),
        ICCPTcpResetRule(),
        ICCPAssociationLifecycleInfoRule(),
        ICCPMmsInitiateInfoRule(),
        ICCPAarqNoAareRule(),
        ICCPAssociationDelayRule(),
        ICCPConnectionClosedUnexpectedlyRule(),
    ])
