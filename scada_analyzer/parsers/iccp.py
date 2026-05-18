"""ICCP/TASE.2 packet parser.

ICCP (Inter-Control Center Communications Protocol) is built on TASE.2,
which runs over MMS → Presentation → Session → ACSE → COTP → TCP.
tshark decodes this stack as separate layers; there is no dedicated
"iccp" dissector — we reconstruct ICCP events from the visible stack.

Layer extraction priority:
  mms.*     — MMS application PDU type and invoke ID
  acse.*    — ACSE association result/abort/release
  cotp.*    — COTP connection/disconnect cause
  tcp.*     — TCP SYN/FIN/RST for session boundary detection
  _ws.col.Info — fallback for anything not decoded above
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

from scada_analyzer.capture.tshark_runner import Packet, first_value, first_value_opt


# ---------------------------------------------------------------------------
# Event classification
# ---------------------------------------------------------------------------


class ICCPEventType(str, Enum):
    """Classification of a single ICCP/TASE.2 protocol event."""

    # TCP session
    TCP_SYN          = "TCP_SYN"
    TCP_FIN          = "TCP_FIN"
    TCP_RST          = "TCP_RST"

    # COTP layer
    COTP_CR          = "COTP_CR"           # Connection Request
    COTP_CC          = "COTP_CC"           # Connection Confirm
    COTP_DR          = "COTP_DR"           # Disconnect Request
    COTP_DC          = "COTP_DC"           # Disconnect Confirm
    COTP_DT          = "COTP_DT"           # Data Transfer

    # ACSE layer
    ACSE_AARQ        = "ACSE_AARQ"         # Associate Request
    ACSE_AARE        = "ACSE_AARE"         # Associate Response
    ACSE_RLRQ        = "ACSE_RLRQ"         # Release Request
    ACSE_RLRE        = "ACSE_RLRE"         # Release Response
    ACSE_ABRT        = "ACSE_ABRT"         # Abort

    # MMS layer
    MMS_INITIATE_REQ = "MMS_INITIATE_REQ"  # Initiate-Request (client→server)
    MMS_INITIATE_RSP = "MMS_INITIATE_RSP"  # Initiate-Response (server→client)
    MMS_CONFIRMED_REQ= "MMS_CONFIRMED_REQ" # Confirmed service request
    MMS_CONFIRMED_RSP= "MMS_CONFIRMED_RSP" # Confirmed service response
    MMS_CONFIRMED_ERR= "MMS_CONFIRMED_ERR" # Confirmed error PDU
    MMS_UNCONFIRMED  = "MMS_UNCONFIRMED"   # Unconfirmed (reports/events)
    MMS_REJECT       = "MMS_REJECT"        # Reject PDU
    MMS_CANCEL_REQ   = "MMS_CANCEL_REQ"    # Cancel-Request
    MMS_CANCEL_RSP   = "MMS_CANCEL_RSP"    # Cancel-Response
    MMS_CANCEL_ERR   = "MMS_CANCEL_ERR"    # Cancel-Error
    MMS_CONCLUDE_REQ = "MMS_CONCLUDE_REQ"  # Conclude-Request
    MMS_CONCLUDE_RSP = "MMS_CONCLUDE_RSP"  # Conclude-Response
    MMS_CONCLUDE_ERR = "MMS_CONCLUDE_ERR"  # Conclude-Error

    UNKNOWN          = "UNKNOWN"


# ---------------------------------------------------------------------------
# ACSE result codes
# ---------------------------------------------------------------------------

ACSE_RESULT_LABELS: dict[str, str] = {
    "0": "accepted",
    "1": "rejected-permanent",
    "2": "rejected-transient",
}

ACSE_ABORT_SOURCE_LABELS: dict[str, str] = {
    "0": "acse-service-user",
    "1": "acse-service-provider",
}

ACSE_ABORT_DIAG_LABELS: dict[str, str] = {
    "0": "no-reason-given",
    "1": "protocol-error",
    "2": "authentication-mechanism-name-not-recognized",
    "3": "authentication-mechanism-name-required",
    "4": "authentication-failure",
    "5": "authentication-required",
}

COTP_CAUSE_LABELS: dict[str, str] = {
    "0":  "reason-not-specified",
    "1":  "congestion-at-tsap",
    "2":  "session-entity-not-attached-to-tsap",
    "3":  "address-unknown",
    "128": "normal-disconnect",
    "129": "remote-transport-entity-congestion",
    "130": "connection-negotiation-failed",
    "131": "duplicate-source-reference",
    "132": "mismatched-references",
    "133": "protocol-error",
    "135": "reference-overflow",
    "136": "connection-request-refused",
    "138": "header-or-parameter-length-invalid",
}

MMS_REJECT_REASON_LABELS: dict[str, str] = {
    "0":  "other",
    "1":  "unrecognized-service",
    "2":  "service-not-available",
    "3":  "service-not-supported",
    "4":  "other-referenced",
    "5":  "invalid-pdu",
    "6":  "max-services-outstanding-calling",
    "7":  "max-services-outstanding-called",
    "8":  "max-pdu-size-exceeded",
    "9":  "invalid-argument",
    "10": "invalid-response",
    "11": "pdu-size",
    "12": "other-referenced-mms",
}

MMS_SERVICE_LABELS: dict[str, str] = {
    "0":  "status",
    "1":  "getNameList",
    "2":  "identify",
    "3":  "rename",
    "4":  "read",
    "5":  "write",
    "6":  "getVariableAccessAttributes",
    "7":  "defineNamedVariable",
    "8":  "defineScatteredAccess",
    "9":  "getScatteredAccessAttributes",
    "10": "deleteVariableAccess",
    "11": "defineNamedVariableList",
    "12": "getNamedVariableListAttributes",
    "13": "deleteNamedVariableList",
    "14": "defineNamedType",
    "15": "getNamedTypeAttributes",
    "16": "deleteNamedType",
    "17": "input",
    "18": "output",
    "19": "takeControl",
    "20": "relinquishControl",
    "21": "defineSemaphore",
    "22": "deleteSemaphore",
    "23": "reportSemaphoreStatus",
    "24": "reportPoolSemaphoreStatus",
    "25": "reportSemaphoreEntryStatus",
    "26": "initiateDownloadSequence",
    "27": "downloadSegment",
    "28": "terminateDownloadSequence",
    "29": "initiateUploadSequence",
    "30": "uploadSegment",
    "31": "terminateUploadSequence",
    "32": "requestDomainDownload",
    "33": "requestDomainUpload",
    "34": "loadDomainContent",
    "35": "storeDomainContent",
    "36": "deleteDomain",
    "37": "getDomainAttributes",
    "38": "createProgramInvocation",
    "39": "deleteProgramInvocation",
    "40": "start",
    "41": "stop",
    "42": "resume",
    "43": "reset",
    "44": "kill",
    "45": "getProgramInvocationAttributes",
    "46": "obtainFile",
    "47": "defineEventCondition",
    "48": "deleteEventCondition",
    "49": "getEventConditionAttributes",
    "50": "reportEventConditionStatus",
    "51": "alterEventConditionMonitoring",
    "52": "triggerEvent",
    "53": "defineEventAction",
    "54": "deleteEventAction",
    "55": "getEventActionAttributes",
    "56": "reportActionStatus",
    "57": "defineEventEnrollment",
    "58": "deleteEventEnrollment",
    "59": "alterEventEnrollment",
    "60": "reportEventEnrollmentStatus",
    "61": "getEventEnrollmentAttributes",
    "62": "acknowledgeEventNotification",
    "63": "getAlarmSummary",
    "64": "getAlarmEnrollmentSummary",
    "65": "readJournal",
    "66": "writeJournal",
    "67": "initializeJournal",
    "68": "reportJournalStatus",
    "69": "createJournal",
    "70": "deleteJournal",
    "71": "getCapabilityList",
    "72": "fileOpen",
    "73": "fileRead",
    "74": "fileClose",
    "75": "fileRename",
    "76": "fileDelete",
    "77": "fileDirectory",
    "78": "unsolicitedStatus",
    "79": "informationReport",
    "80": "eventNotification",
    "81": "attachToEventCondition",
    "82": "attachToSemaphore",
    "83": "conclude",
    "84": "cancel",
}


# ---------------------------------------------------------------------------
# Field key aliases (multi-key resolution across Wireshark versions)
# ---------------------------------------------------------------------------

_ACSE_PCI_KEYS        = ("acse.pci",)
_ACSE_RESULT_KEYS     = ("acse.result",)
_ACSE_REASON_KEYS     = ("acse.reason",)
_ACSE_ABORT_SRC_KEYS  = ("acse.abort_source",)
_ACSE_ABORT_DIAG_KEYS = ("acse.abort_diagnostic",)
_COTP_CAUSE_KEYS      = ("cotp.cause",)
_MMS_INVOKE_KEYS      = ("mms.invokeID",)
_MMS_SERVICE_KEYS     = ("mms.service",)
_MMS_REJECT_KEYS      = ("mms.rejectReason",)
_TCP_SYN_KEYS         = ("tcp.flags.syn",)
_TCP_FIN_KEYS         = ("tcp.flags.fin",)
_TCP_RST_KEYS         = ("tcp.flags.reset",)
_TCP_ACK_KEYS         = ("tcp.flags.ack",)

# Presence sentinels — any non-None value in these keys means the PDU exists
_MMS_INIT_REQ_KEYS    = ("mms.initiate_RequestPDU_element",  "mms.initiate_RequestPDU",  "mms.initiate")
_MMS_INIT_RSP_KEYS    = ("mms.initiate_ResponsePDU_element", "mms.initiate_ResponsePDU")
_MMS_CONF_REQ_KEYS    = ("mms.confirmed_requestPDU",  "mms.confirmed_RequestPDU_element")
_MMS_CONF_RSP_KEYS    = ("mms.confirmed_responsePDU", "mms.confirmed_ResponsePDU_element")
_MMS_CONF_ERR_KEYS    = ("mms.confirmed_errorPDU",    "mms.confirmed_ErrorPDU_element")
_MMS_REJECT_KEYS_P    = ("mms.rejectPDU_element",)
_MMS_CANCEL_REQ_KEYS  = ("mms.cancel_requestPDU",)
_MMS_CANCEL_RSP_KEYS  = ("mms.cancel_responsePDU",)
_MMS_CANCEL_ERR_KEYS  = ("mms.cancel_errorPDU",)
_MMS_CONCL_REQ_KEYS   = ("mms.conclude_requestPDU",  "mms.conclude_RequestPDU_element")
_MMS_CONCL_RSP_KEYS   = ("mms.conclude_responsePDU", "mms.conclude_ResponsePDU_element")
_MMS_CONCL_ERR_KEYS   = ("mms.conclude_errorPDU",    "mms.conclude_ErrorPDU_element")
_ACSE_AARQ_KEYS       = ("acse.aarq_element",)
_ACSE_AARE_KEYS       = ("acse.aare_element",)
_ACSE_RLRQ_KEYS       = ("acse.rlrq_element",)
_ACSE_RLRE_KEYS       = ("acse.rlre_element",)
_ACSE_ABRT_KEYS       = ("acse.abrt_element",)


# ---------------------------------------------------------------------------
# Dataclass
# ---------------------------------------------------------------------------


@dataclass
class ICCPPacket:
    """Structured fields extracted from a single ICCP/TASE.2 packet."""

    packet_number: int
    timestamp: str
    timestamp_epoch: float
    src_ip: str
    dst_ip: str
    src_port: str
    dst_port: str
    info: str

    # Classified event
    event_type: ICCPEventType = ICCPEventType.UNKNOWN

    # ACSE fields
    acse_pci: Optional[str] = None          # raw PCI tag byte (e.g. "0x60" = AARQ)
    acse_result: Optional[str] = None       # "0"=accepted, "1"=rejected-permanent ...
    acse_result_label: Optional[str] = None
    acse_reason: Optional[str] = None
    acse_abort_source: Optional[str] = None
    acse_abort_source_label: Optional[str] = None
    acse_abort_diag: Optional[str] = None
    acse_abort_diag_label: Optional[str] = None

    # COTP fields
    cotp_cause: Optional[str] = None
    cotp_cause_label: Optional[str] = None

    # MMS fields
    mms_invoke_id: Optional[str] = None
    mms_service: Optional[str] = None       # numeric service code
    mms_service_label: Optional[str] = None
    mms_reject_reason: Optional[str] = None
    mms_reject_label: Optional[str] = None

    # TCP flags (for session detection)
    tcp_syn: bool = False
    tcp_fin: bool = False
    tcp_rst: bool = False
    tcp_ack: bool = False

    # Derived flags
    is_association_request: bool = False
    is_association_response: bool = False
    is_association_accepted: bool = False    # AARE with result=0
    is_association_rejected: bool = False    # AARE with result≠0
    is_abort: bool = False
    is_release: bool = False
    is_mms_reject: bool = False
    is_mms_error: bool = False


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------


def parse(packets: list[Packet]) -> list[ICCPPacket]:
    """Return a list of ICCPPacket parsed from raw tshark Packet objects."""
    return [_parse_one(pkt) for pkt in packets]


def _parse_one(pkt: Packet) -> ICCPPacket:  # noqa: C901
    layers = pkt.raw
    info_lower = pkt.info.lower()

    # TCP flags
    syn = first_value(layers, *_TCP_SYN_KEYS) == "1"
    fin = first_value(layers, *_TCP_FIN_KEYS) == "1"
    rst = first_value(layers, *_TCP_RST_KEYS) == "1"
    ack = first_value(layers, *_TCP_ACK_KEYS) == "1"

    # ACSE fields
    acse_pci          = first_value_opt(layers, *_ACSE_PCI_KEYS)
    acse_result_raw   = first_value_opt(layers, *_ACSE_RESULT_KEYS)
    acse_reason       = first_value_opt(layers, *_ACSE_REASON_KEYS)
    acse_abort_src    = first_value_opt(layers, *_ACSE_ABORT_SRC_KEYS)
    acse_abort_diag   = first_value_opt(layers, *_ACSE_ABORT_DIAG_KEYS)

    acse_result_label      = ACSE_RESULT_LABELS.get(acse_result_raw) if acse_result_raw else None
    acse_abort_src_label   = ACSE_ABORT_SOURCE_LABELS.get(acse_abort_src) if acse_abort_src else None
    acse_abort_diag_label  = ACSE_ABORT_DIAG_LABELS.get(acse_abort_diag) if acse_abort_diag else None

    # COTP fields
    cotp_cause       = first_value_opt(layers, *_COTP_CAUSE_KEYS)
    cotp_cause_label = COTP_CAUSE_LABELS.get(cotp_cause) if cotp_cause else None

    # MMS fields
    mms_invoke_id      = first_value_opt(layers, *_MMS_INVOKE_KEYS)
    mms_service_raw    = first_value_opt(layers, *_MMS_SERVICE_KEYS)
    mms_service_label  = MMS_SERVICE_LABELS.get(mms_service_raw) if mms_service_raw else None
    mms_reject_raw     = first_value_opt(layers, *_MMS_REJECT_KEYS)
    mms_reject_label   = MMS_REJECT_REASON_LABELS.get(mms_reject_raw) if mms_reject_raw else None

    # Classify event type (tshark field presence → event, then info-text fallback)
    event_type = _classify(layers, info_lower, syn, fin, rst, ack)

    # Derived flags
    has_aarq = _present(layers, *_ACSE_AARQ_KEYS)
    has_aare = _present(layers, *_ACSE_AARE_KEYS)
    has_abrt = _present(layers, *_ACSE_ABRT_KEYS) or event_type == ICCPEventType.ACSE_ABRT
    has_rlrq = _present(layers, *_ACSE_RLRQ_KEYS)
    has_rlre = _present(layers, *_ACSE_RLRE_KEYS)
    is_mms_reject_pdu = _present(layers, *_MMS_REJECT_KEYS_P) or event_type == ICCPEventType.MMS_REJECT
    is_mms_err        = _present(layers, *_MMS_CONF_ERR_KEYS) or event_type == ICCPEventType.MMS_CONFIRMED_ERR

    is_assoc_req      = has_aarq or event_type == ICCPEventType.ACSE_AARQ
    is_assoc_rsp      = has_aare or event_type == ICCPEventType.ACSE_AARE
    is_assoc_accepted = is_assoc_rsp and acse_result_raw == "0"
    is_assoc_rejected = is_assoc_rsp and acse_result_raw not in (None, "0")

    # Fallback: no field but info text says accepted/rejected
    if is_assoc_rsp and acse_result_raw is None:
        if "accepted" in info_lower:
            is_assoc_accepted = True
        elif "reject" in info_lower or "refused" in info_lower:
            is_assoc_rejected = True

    is_release = has_rlrq or has_rlre or event_type in (
        ICCPEventType.ACSE_RLRQ, ICCPEventType.ACSE_RLRE,
        ICCPEventType.MMS_CONCLUDE_REQ, ICCPEventType.MMS_CONCLUDE_RSP,
    )

    return ICCPPacket(
        packet_number=pkt.number,
        timestamp=pkt.timestamp,
        timestamp_epoch=pkt.timestamp_epoch,
        src_ip=pkt.src_ip,
        dst_ip=pkt.dst_ip,
        src_port=pkt.src_port,
        dst_port=pkt.dst_port,
        info=pkt.info,
        event_type=event_type,
        acse_pci=acse_pci,
        acse_result=acse_result_raw,
        acse_result_label=acse_result_label,
        acse_reason=acse_reason,
        acse_abort_source=acse_abort_src,
        acse_abort_source_label=acse_abort_src_label,
        acse_abort_diag=acse_abort_diag,
        acse_abort_diag_label=acse_abort_diag_label,
        cotp_cause=cotp_cause,
        cotp_cause_label=cotp_cause_label,
        mms_invoke_id=mms_invoke_id,
        mms_service=mms_service_raw,
        mms_service_label=mms_service_label,
        mms_reject_reason=mms_reject_raw,
        mms_reject_label=mms_reject_label,
        tcp_syn=syn,
        tcp_fin=fin,
        tcp_rst=rst,
        tcp_ack=ack,
        is_association_request=is_assoc_req,
        is_association_response=is_assoc_rsp,
        is_association_accepted=is_assoc_accepted,
        is_association_rejected=is_assoc_rejected,
        is_abort=has_abrt,
        is_release=is_release,
        is_mms_reject=is_mms_reject_pdu,
        is_mms_error=is_mms_err,
    )


# ---------------------------------------------------------------------------
# Classification helpers
# ---------------------------------------------------------------------------

# Info-text patterns for fallback classification (compiled once)
_INFO_PATTERNS: list[tuple[re.Pattern, ICCPEventType]] = [
    (re.compile(r"\bacse\b.*\baarq\b|\bassociate\s+request\b",          re.I), ICCPEventType.ACSE_AARQ),
    (re.compile(r"\bacse\b.*\baare\b|\bassociate\s+response\b",         re.I), ICCPEventType.ACSE_AARE),
    (re.compile(r"\bacse\b.*\brlrq\b|\brelease\s+request\b",           re.I), ICCPEventType.ACSE_RLRQ),
    (re.compile(r"\bacse\b.*\brlre\b|\brelease\s+response\b",          re.I), ICCPEventType.ACSE_RLRE),
    (re.compile(r"\bacse\b.*\babrt\b|\babort\b",                        re.I), ICCPEventType.ACSE_ABRT),
    (re.compile(r"\bmms\b.*\binitiate.?request\b|\binitiate.?req\b",    re.I), ICCPEventType.MMS_INITIATE_REQ),
    (re.compile(r"\bmms\b.*\binitiate.?response\b|\binitiate.?rsp\b",   re.I), ICCPEventType.MMS_INITIATE_RSP),
    (re.compile(r"\bconfirmed.?request\b|\bconfirmedrequest\b",         re.I), ICCPEventType.MMS_CONFIRMED_REQ),
    (re.compile(r"\bconfirmed.?response\b|\bconfirmedresponse\b",       re.I), ICCPEventType.MMS_CONFIRMED_RSP),
    (re.compile(r"\bconfirmed.?error\b|\bconfirmederror\b",             re.I), ICCPEventType.MMS_CONFIRMED_ERR),
    (re.compile(r"\breject\b",                                          re.I), ICCPEventType.MMS_REJECT),
    (re.compile(r"\bcancel\b",                                          re.I), ICCPEventType.MMS_CANCEL_REQ),
    (re.compile(r"\bconclude\b",                                        re.I), ICCPEventType.MMS_CONCLUDE_REQ),
    (re.compile(r"\bcotp\b.*\bcr\b|\bconnection\s+request\b",          re.I), ICCPEventType.COTP_CR),
    (re.compile(r"\bcotp\b.*\bcc\b|\bconnection\s+confirm\b",          re.I), ICCPEventType.COTP_CC),
    (re.compile(r"\bcotp\b.*\bdr\b|\bdisconnect\s+request\b",          re.I), ICCPEventType.COTP_DR),
    (re.compile(r"\bcotp\b.*\bdc\b|\bdisconnect\s+confirm\b",          re.I), ICCPEventType.COTP_DC),
]


def _classify(
    layers: dict,
    info_lower: str,
    syn: bool,
    fin: bool,
    rst: bool,
    ack: bool,
) -> ICCPEventType:
    """Classify a packet by tshark field presence first, then info text."""

    # TCP session boundaries
    if rst:
        return ICCPEventType.TCP_RST
    if fin and not ack:
        return ICCPEventType.TCP_FIN
    if syn and not ack:
        return ICCPEventType.TCP_SYN
    if fin:
        return ICCPEventType.TCP_FIN

    # ACSE — check element presence fields
    if _present(layers, *_ACSE_ABRT_KEYS):
        return ICCPEventType.ACSE_ABRT
    if _present(layers, *_ACSE_RLRE_KEYS):
        return ICCPEventType.ACSE_RLRE
    if _present(layers, *_ACSE_RLRQ_KEYS):
        return ICCPEventType.ACSE_RLRQ
    if _present(layers, *_ACSE_AARE_KEYS):
        return ICCPEventType.ACSE_AARE
    if _present(layers, *_ACSE_AARQ_KEYS):
        return ICCPEventType.ACSE_AARQ

    # MMS PDU types
    if _present(layers, *_MMS_CONCL_ERR_KEYS):
        return ICCPEventType.MMS_CONCLUDE_ERR
    if _present(layers, *_MMS_CONCL_RSP_KEYS):
        return ICCPEventType.MMS_CONCLUDE_RSP
    if _present(layers, *_MMS_CONCL_REQ_KEYS):
        return ICCPEventType.MMS_CONCLUDE_REQ
    if _present(layers, *_MMS_CANCEL_ERR_KEYS):
        return ICCPEventType.MMS_CANCEL_ERR
    if _present(layers, *_MMS_CANCEL_RSP_KEYS):
        return ICCPEventType.MMS_CANCEL_RSP
    if _present(layers, *_MMS_CANCEL_REQ_KEYS):
        return ICCPEventType.MMS_CANCEL_REQ
    if _present(layers, *_MMS_REJECT_KEYS_P):
        return ICCPEventType.MMS_REJECT
    if _present(layers, *_MMS_CONF_ERR_KEYS):
        return ICCPEventType.MMS_CONFIRMED_ERR
    if _present(layers, *_MMS_CONF_RSP_KEYS):
        return ICCPEventType.MMS_CONFIRMED_RSP
    if _present(layers, *_MMS_CONF_REQ_KEYS):
        return ICCPEventType.MMS_CONFIRMED_REQ
    if _present(layers, *_MMS_INIT_RSP_KEYS):
        return ICCPEventType.MMS_INITIATE_RSP
    if _present(layers, *_MMS_INIT_REQ_KEYS):
        return ICCPEventType.MMS_INITIATE_REQ

    # COTP plain data
    if _present(layers, "cotp.li"):
        return ICCPEventType.COTP_DT

    # Info-text fallback
    for pattern, event_type in _INFO_PATTERNS:
        if pattern.search(info_lower):
            return event_type

    return ICCPEventType.UNKNOWN


def _present(layers: dict, *keys: str) -> bool:
    """Return True if any of the keys exists and has a non-empty value."""
    for key in keys:
        val = layers.get(key)
        if val is not None and str(val) not in ("", "[]"):
            return True
    return False
