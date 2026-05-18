"""IEC 60870-5-101 packet parser."""

from dataclasses import dataclass
from typing import Optional

from scada_analyzer.capture.tshark_runner import Packet, first_value_opt
from scada_analyzer.parsers.iec104 import (
    COT_LABELS, TYPE_ID_LABELS, INTERROGATION_TYPE_IDS, CONTROL_TYPE_IDS,
)

COUNTER_INTERROGATION_TYPE_IDS = {"101"}

LINK_FC_LABELS: dict[str, str] = {
    "0": "Reset remote link",
    "1": "Reset process",
    "2": "Test link",
    "3": "Send/confirm (expect reply)",
    "4": "Send/no-reply",
    "8": "Request link status",
    "9": "Request class 1 data",
    "10": "Request class 2 data",
    "64": "ACK",
    "65": "NACK",
    "72": "Respond class 1 data",
    "73": "Respond class 2 data",
    "76": "No class 2 data",
    "96": "Link status",
}

_LINK_ADDR_KEYS = ("iec101.link_addr", "iec60870_101.link_addr", "iec60870_101.lad")
_DIR_KEYS = ("iec101.dir", "iec60870_101.dir")
_TYPE_ID_KEYS = ("iec101.type_id", "iec60870_asdu.type")
_COT_KEYS = ("iec101.causeTx", "iec60870_asdu.causetx")
_ADDR_KEYS = ("iec101.addr", "iec60870_asdu.addr")
_IOA_KEYS = ("iec101.ioa", "iec60870_asdu.ioa")
_FC_KEYS = ("iec101.fc", "iec60870_101.fc")


@dataclass
class IEC101Packet:
    """Structured fields extracted from a single IEC 101 packet."""

    packet_number: int
    timestamp: str
    timestamp_epoch: float
    src_ip: str
    dst_ip: str
    src_port: str
    dst_port: str
    info: str
    link_addr: Optional[str] = None
    direction: Optional[str] = None
    type_id: Optional[str] = None
    type_id_label: Optional[str] = None
    cot: Optional[str] = None
    cot_label: Optional[str] = None
    common_addr: Optional[str] = None
    ioa: Optional[str] = None
    link_fc: Optional[str] = None
    link_fc_label: Optional[str] = None
    is_interrogation: bool = False
    is_counter_interrogation: bool = False
    is_control: bool = False
    is_link_state: bool = False
    is_negative_ack: bool = False


def parse(packets: list[Packet]) -> list[IEC101Packet]:
    """Return a list of IEC101Packet parsed from raw tshark Packet objects."""
    return [_parse_one(pkt) for pkt in packets]


def _parse_one(pkt: Packet) -> IEC101Packet:
    layers = pkt.raw

    link_addr = first_value_opt(layers, *_LINK_ADDR_KEYS)
    type_id = first_value_opt(layers, *_TYPE_ID_KEYS)
    type_id_label = TYPE_ID_LABELS.get(type_id) if type_id else None
    cot = first_value_opt(layers, *_COT_KEYS)
    cot_label = COT_LABELS.get(cot) if cot else None
    common_addr = first_value_opt(layers, *_ADDR_KEYS)
    ioa = first_value_opt(layers, *_IOA_KEYS)
    link_fc = first_value_opt(layers, *_FC_KEYS)
    link_fc_label = LINK_FC_LABELS.get(link_fc) if link_fc else None

    # Direction detection
    dir_raw = first_value_opt(layers, *_DIR_KEYS)
    direction = _resolve_direction(dir_raw, pkt.info)

    info_lower = pkt.info.lower()

    # Derived flags
    if type_id is not None:
        is_interrogation = type_id in INTERROGATION_TYPE_IDS
        is_counter_interrogation = type_id in COUNTER_INTERROGATION_TYPE_IDS
        is_control = type_id in CONTROL_TYPE_IDS
    else:
        is_interrogation = "interrogation" in info_lower or "c_ic" in info_lower
        is_counter_interrogation = "counter interrogation" in info_lower or "c_ci" in info_lower
        is_control = "command" in info_lower or "control" in info_lower

    is_link_state = _detect_link_state(link_fc_label, info_lower)
    is_negative_ack = cot in {"44", "45", "46", "47"}

    return IEC101Packet(
        packet_number=pkt.number,
        timestamp=pkt.timestamp,
        timestamp_epoch=pkt.timestamp_epoch,
        src_ip=pkt.src_ip,
        dst_ip=pkt.dst_ip,
        src_port=pkt.src_port,
        dst_port=pkt.dst_port,
        info=pkt.info,
        link_addr=link_addr,
        direction=direction,
        type_id=type_id,
        type_id_label=type_id_label,
        cot=cot,
        cot_label=cot_label,
        common_addr=common_addr,
        ioa=ioa,
        link_fc=link_fc,
        link_fc_label=link_fc_label,
        is_interrogation=is_interrogation,
        is_counter_interrogation=is_counter_interrogation,
        is_control=is_control,
        is_link_state=is_link_state,
        is_negative_ack=is_negative_ack,
    )


def _resolve_direction(dir_raw: Optional[str], info: str) -> Optional[str]:
    """Return direction string from tshark field or info-text heuristic."""
    if dir_raw == "0":
        return "master→slave"
    if dir_raw == "1":
        return "slave→master"
    info_lower = info.lower()
    if "primary" in info_lower or "master" in info_lower or "→ slave" in info_lower:
        return "master→slave"
    if "secondary" in info_lower or "slave" in info_lower or "→ master" in info_lower:
        return "slave→master"
    return None


def _detect_link_state(fc_label: Optional[str], info_lower: str) -> bool:
    """Return True if the packet is a link state/test/reset message."""
    if fc_label:
        for kw in ("Reset", "Test", "link status", "ACK", "NACK"):
            if kw.lower() in fc_label.lower():
                return True
    for kw in ("reset link", "test link", "link status", "send/confirm"):
        if kw in info_lower:
            return True
    return False
