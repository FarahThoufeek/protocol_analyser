"""Live traffic capture using dumpcap (preferred) or tshark.

Captures to a temporary file (or --output path) then hands the pcap off to
the existing analyze pipeline.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from typing import Optional


# ---------------------------------------------------------------------------
# Tool discovery
# ---------------------------------------------------------------------------

def find_capture_tool() -> tuple[str, str]:
    """Return (tool_name, path) for the best available capture binary.

    Prefers dumpcap over tshark because dumpcap requires fewer privileges
    on Linux (setuid/setcap) and has lower overhead.

    Raises RuntimeError if neither is found.
    """
    for name in ("dumpcap", "tshark"):
        path = shutil.which(name)
        if path is not None:
            return name, path
    raise RuntimeError(
        "Neither dumpcap nor tshark found on PATH. "
        "Install Wireshark/tshark and ensure it is accessible."
    )


# ---------------------------------------------------------------------------
# BPF capture filter builder
# ---------------------------------------------------------------------------

def _bpf_filter(protocol: str, port: Optional[int]) -> Optional[str]:
    """Return a BPF capture filter string, or None for no filter."""
    _DEFAULT_PORTS: dict[str, int] = {
        "iec104": 2404,
        "dnp3":   20000,
        "iec101": None,   # serial-over-IP, no standard port
        "iccp":   102,
    }

    if port is not None:
        return f"tcp port {port}"

    default = _DEFAULT_PORTS.get(protocol.lower())
    if default is not None:
        return f"tcp port {default}"

    return None


# ---------------------------------------------------------------------------
# Capture
# ---------------------------------------------------------------------------

def capture(
    interface: str,
    protocol: str,
    duration: int,
    output_path: str,
    port: Optional[int] = None,
) -> None:
    """Run a timed live capture.

    Args:
        interface:   Network interface name (e.g. "ens33", "eth0").
        protocol:    Protocol key used to derive the default BPF filter.
        duration:    Capture duration in seconds.
        output_path: Destination pcap file path.
        port:        Optional TCP port override for BPF filter.

    Raises:
        RuntimeError: capture tool missing, permission denied, non-zero exit,
                      or no packets written.
    """
    tool_name, tool_path = find_capture_tool()
    bpf = _bpf_filter(protocol, port)

    _print_progress(f"[*] Capture tool     : {tool_name} ({tool_path})")
    _print_progress(f"[*] Interface        : {interface}")
    _print_progress(f"[*] Duration         : {duration}s")
    _print_progress(f"[*] Output file      : {output_path}")
    if bpf:
        _print_progress(f"[*] Capture filter   : {bpf}")
    _print_progress("[*] Starting capture… (Ctrl-C to abort)")

    if tool_name == "dumpcap":
        cmd = _dumpcap_cmd(tool_path, interface, duration, output_path, bpf)
    else:
        cmd = _tshark_capture_cmd(tool_path, interface, duration, output_path, bpf)

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=duration + 30,
        )
    except subprocess.TimeoutExpired:
        raise RuntimeError(
            f"Capture timed out ({duration + 30}s). "
            "The capture tool may be hung or the interface unresponsive."
        )
    except PermissionError as exc:
        raise RuntimeError(
            f"Permission denied running {tool_name}. "
            "Try running as root or grant CAP_NET_RAW/CAP_NET_ADMIN to the binary."
        ) from exc

    if proc.returncode != 0:
        stderr = proc.stderr.strip()
        if "permission" in stderr.lower() or "Operation not permitted" in stderr:
            raise RuntimeError(
                f"Capture permission denied on interface {interface!r}. "
                "Run as root or grant CAP_NET_RAW to the capture binary.\n"
                f"Details: {stderr}"
            )
        if "no such device" in stderr.lower() or "No such device" in stderr:
            raise RuntimeError(
                f"Interface {interface!r} not found. "
                "Check available interfaces with: ip link show"
            )
        raise RuntimeError(
            f"{tool_name} exited with code {proc.returncode}.\n"
            f"stderr: {stderr}"
        )

    if not os.path.isfile(output_path) or os.path.getsize(output_path) == 0:
        raise RuntimeError(
            f"Capture completed but no output file was written to {output_path!r}. "
            "No matching packets may have been observed on the interface."
        )

    _print_progress(f"[*] Capture complete : {output_path}")


def _dumpcap_cmd(
    path: str, interface: str, duration: int, output: str, bpf: Optional[str]
) -> list[str]:
    cmd = [path, "-i", interface, "-a", f"duration:{duration}", "-w", output, "-q"]
    if bpf:
        cmd += ["-f", bpf]
    return cmd


def _tshark_capture_cmd(
    path: str, interface: str, duration: int, output: str, bpf: Optional[str]
) -> list[str]:
    cmd = [path, "-i", interface, "-a", f"duration:{duration}", "-w", output, "-q"]
    if bpf:
        cmd += ["-f", bpf]
    return cmd


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _print_progress(msg: str) -> None:
    print(msg, file=sys.stderr)
