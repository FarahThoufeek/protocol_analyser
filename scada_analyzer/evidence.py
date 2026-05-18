"""Packet evidence extraction for scada-analyzer reports.

Extracts structured evidence from Packet objects: decoded fields, a short
summary row, and raw hex bytes when tshark makes them available.

tshark exposes raw bytes via the ``frame_raw`` key that appears alongside
normal field keys in the ``layers`` dict when tshark is invoked with ``-x``
(or on some Wireshark builds that always include it).  When absent we emit
"raw bytes unavailable" rather than crashing.
"""

from __future__ import annotations

import textwrap
from dataclasses import dataclass, field
from typing import Any, Optional

# tshark encodes raw bytes as a lower-case hex string under this key
_RAW_KEY = "frame_raw"

# Maximum displayed bytes in *short* text mode (one line)
_SHORT_HEX_BYTES = 16


# ---------------------------------------------------------------------------
# Evidence dataclass
# ---------------------------------------------------------------------------

@dataclass
class EvidencePacket:
    """Structured evidence extracted from a single captured packet."""

    frame_number: int
    timestamp: str
    src: str                # "ip:port"
    dst: str                # "ip:port"
    protocol: str
    info: str
    key_fields: dict[str, str]   # protocol-specific decoded fields
    raw_hex: Optional[str]       # full hex string, None when unavailable
    frame_len: Optional[int]

    @property
    def raw_hex_available(self) -> bool:
        return self.raw_hex is not None

    def hex_dump(self, bytes_per_row: int = 16) -> str:
        """Return a multi-line hex dump with ASCII sidebar, or the unavailable message."""
        if self.raw_hex is None:
            return "  raw bytes unavailable"
        try:
            raw = bytes.fromhex(self.raw_hex)
        except ValueError:
            return "  raw bytes unavailable (decode error)"
        lines = []
        for offset in range(0, len(raw), bytes_per_row):
            chunk = raw[offset: offset + bytes_per_row]
            hex_part = " ".join(f"{b:02x}" for b in chunk)
            ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
            lines.append(f"  {offset:04x}  {hex_part:<{bytes_per_row * 3}}  {ascii_part}")
        return "\n".join(lines)

    def hex_short(self, n: int = _SHORT_HEX_BYTES) -> str:
        """Return the first *n* bytes as a hex string followed by '…' if truncated."""
        if self.raw_hex is None:
            return "raw bytes unavailable"
        chunk = self.raw_hex[: n * 2]
        suffix = "…" if len(self.raw_hex) > n * 2 else ""
        return " ".join(chunk[i: i + 2] for i in range(0, len(chunk), 2)) + suffix


# ---------------------------------------------------------------------------
# Builder
# ---------------------------------------------------------------------------

def build_evidence(
    packets,                          # list[Packet]  from tshark_runner
    protocol: str,
    max_packets: int = 100,
) -> list[EvidencePacket]:
    """Convert raw Packet objects into EvidencePacket evidence records.

    Args:
        packets:     Packets from tshark_runner.run_tshark().
        protocol:    Protocol key (iec104 | dnp3 | iec101 | iccp).
        max_packets: Cap the number of evidence records produced.

    Returns:
        Up to *max_packets* EvidencePacket objects.
    """
    result: list[EvidencePacket] = []
    extractor = _KEY_FIELD_EXTRACTORS.get(protocol.lower(), _generic_extractor)

    for pkt in packets[:max_packets]:
        layers: dict[str, Any] = pkt.raw  # already the layers dict

        # Raw hex — tshark stores it under "frame_raw" as a list ["<hex>", "<offset>", ...]
        raw_hex: Optional[str] = None
        raw_val = layers.get(_RAW_KEY)
        if raw_val:
            candidate = raw_val[0] if isinstance(raw_val, list) else str(raw_val)
            if candidate and all(c in "0123456789abcdefABCDEF" for c in candidate):
                raw_hex = candidate.lower()

        # Frame length
        frame_len: Optional[int] = None
        len_raw = layers.get("frame.len") or layers.get("frame.cap_len")
        if len_raw:
            val = len_raw[0] if isinstance(len_raw, list) else len_raw
            try:
                frame_len = int(val)
            except (ValueError, TypeError):
                pass

        src_port = pkt.src_port or ""
        dst_port = pkt.dst_port or ""
        src = f"{pkt.src_ip}:{src_port}" if src_port else pkt.src_ip
        dst = f"{pkt.dst_ip}:{dst_port}" if dst_port else pkt.dst_ip

        result.append(EvidencePacket(
            frame_number=pkt.number,
            timestamp=pkt.timestamp,
            src=src,
            dst=dst,
            protocol=pkt.protocol or protocol,
            info=pkt.info,
            key_fields=extractor(layers),
            raw_hex=raw_hex,
            frame_len=frame_len,
        ))

    return result


# ---------------------------------------------------------------------------
# Protocol-specific key field extractors
# ---------------------------------------------------------------------------

def _get(layers: dict[str, Any], *keys: str) -> Optional[str]:
    """Return the first non-empty value for any of the given layer keys."""
    for k in keys:
        v = layers.get(k)
        if v is None:
            continue
        s = v[0] if isinstance(v, list) else str(v)
        if s:
            return s
    return None


def _iec104_extractor(layers: dict[str, Any]) -> dict[str, str]:
    fields: dict[str, str] = {}
    apci_type = _get(layers, "iec104.apci.type", "iec60870_104.apci.type")
    if apci_type:
        fields["APCI type"] = apci_type
    type_id = _get(layers, "iec104.type_id", "iec60870_asdu.type")
    if type_id:
        fields["Type ID"] = type_id
    cot = _get(layers, "iec104.causeTx", "iec60870_asdu.causetx")
    if cot:
        fields["COT"] = cot
    ca = _get(layers, "iec104.addr", "iec60870_asdu.addr")
    if ca:
        fields["Common addr"] = ca
    ioa = _get(layers, "iec104.ioa", "iec60870_asdu.ioa")
    if ioa:
        fields["IOA"] = ioa
    u_type = _get(layers, "iec104.apci.uType", "iec60870_104.apci.utype")
    if u_type:
        fields["U-type"] = u_type
    return fields


def _dnp3_extractor(layers: dict[str, Any]) -> dict[str, str]:
    fields: dict[str, str] = {}
    func = _get(layers, "dnp3.al.func")
    if func:
        fields["AL func"] = func
    src = _get(layers, "dnp3.src", "dnp3.dl.src")
    if src:
        fields["DNP3 src"] = src
    dst = _get(layers, "dnp3.dst", "dnp3.dl.dst")
    if dst:
        fields["DNP3 dst"] = dst
    obj = _get(layers, "dnp3.al.obj")
    if obj:
        fields["Objects"] = obj
    iin = _get(layers, "dnp3.al.iin")
    if iin:
        fields["IIN"] = iin
    return fields


def _iec101_extractor(layers: dict[str, Any]) -> dict[str, str]:
    fields: dict[str, str] = {}
    type_id = _get(layers, "iec60870_asdu.type", "iec101.type_id")
    if type_id:
        fields["Type ID"] = type_id
    cot = _get(layers, "iec60870_asdu.causetx", "iec101.causeTx")
    if cot:
        fields["COT"] = cot
    ca = _get(layers, "iec60870_asdu.addr", "iec101.addr")
    if ca:
        fields["Common addr"] = ca
    la = _get(layers, "iec101.link_addr", "iec60870_101.link_addr")
    if la:
        fields["Link addr"] = la
    ioa = _get(layers, "iec60870_asdu.ioa", "iec101.ioa")
    if ioa:
        fields["IOA"] = ioa
    direction = _get(layers, "iec101.dir", "iec60870_101.dir")
    if direction:
        fields["Direction"] = direction
    return fields


def _iccp_extractor(layers: dict[str, Any]) -> dict[str, str]:
    fields: dict[str, str] = {}
    pci = _get(layers, "acse.pci")
    if pci:
        fields["ACSE PCI"] = pci
    result = _get(layers, "acse.result")
    if result:
        fields["ACSE result"] = result
    invoke = _get(layers, "mms.invokeID")
    if invoke:
        fields["MMS invoke"] = invoke
    service = _get(layers, "mms.service")
    if service:
        fields["MMS service"] = service
    reject = _get(layers, "mms.rejectReason")
    if reject:
        fields["MMS reject reason"] = reject
    cotp = _get(layers, "cotp.li")
    if cotp:
        fields["COTP LI"] = cotp
    return fields


def _generic_extractor(layers: dict[str, Any]) -> dict[str, str]:
    return {}


_KEY_FIELD_EXTRACTORS = {
    "iec104": _iec104_extractor,
    "dnp3":   _dnp3_extractor,
    "iec101": _iec101_extractor,
    "iccp":   _iccp_extractor,
}
