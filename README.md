# scada-analyzer

A command-line SCADA/ADMS protocol analyzer that uses **tshark** as the underlying packet decoder and produces human-readable text, JSON, or standalone HTML reports focused on operational issues.

## Supported Protocols

| Protocol | Deep Analysis | Live Capture | Compare |
|---|---|---|---|
| IEC 60870-5-104 | ✅ | ✅ | ✅ |
| DNP3 | ✅ | ✅ | ✅ |
| IEC 60870-5-101 | ✅ | ✅ | ✅ |
| ICCP/TASE.2 | ✅ | ✅ | ✅ |

## Requirements

- Python ≥ 3.11
- [Wireshark / tshark](https://www.wireshark.org/download.html) installed and on `PATH`

## Installation

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -e .
scada-analyzer --help
```

After installation the `scada-analyzer` command is available globally in the active virtual environment.

To verify the installed version:

```bash
scada-analyzer --version
```

## Quick Start

### Analyze a PCAP — IEC 60870-5-104

```bash
scada-analyzer analyze capture.pcap --protocol iec104
```

### Analyze a PCAP — DNP3

```bash
scada-analyzer analyze capture.pcap --protocol dnp3
```

### Analyze a PCAP — IEC 60870-5-101

```bash
scada-analyzer analyze capture.pcap --protocol iec101
```

### Analyze a PCAP — ICCP/TASE.2

```bash
scada-analyzer analyze capture.pcap --protocol iccp
```

### JSON output

```bash
scada-analyzer analyze capture.pcap --protocol iec104 --json
scada-analyzer analyze capture.pcap --protocol iec104 --json > report.json
```

### HTML report

```bash
scada-analyzer analyze capture.pcap --protocol iec104 --html-report report.html
```

Open `report.html` in any browser — no server required, everything is self-contained.

### Timeline and per-packet details

```bash
scada-analyzer analyze capture.pcap --protocol iec104 --timeline --details
```

### Raw packet evidence (hex dump + decoded fields)

```bash
scada-analyzer analyze capture.pcap --protocol iec104 --evidence
scada-analyzer analyze capture.pcap --protocol iec104 --evidence --max-evidence-packets 200
```

### Decode override — non-standard port

Force tshark to decode traffic on a non-standard port as a specific dissector:

```bash
scada-analyzer analyze capture.pcap --protocol iec104 \
    --decode tcp.port==23377,iec60870_104

scada-analyzer analyze capture.pcap --protocol dnp3 \
    --decode tcp.port==21111,dnp3
```

Or use `--port` to generate the decode hint automatically:

```bash
scada-analyzer analyze capture.pcap --protocol iec104 --port 23377
```

### Live capture

```bash
scada-analyzer live --interface eth0 --protocol iec104 --duration 60
scada-analyzer live --interface ens33 --protocol dnp3 --duration 120 --port 20000
scada-analyzer live --interface eth0 --protocol iec104 --duration 60 \
    --html-report live_report.html --timeline
```

Save the captured traffic to a file while analyzing:

```bash
scada-analyzer live --interface eth0 --protocol iec104 --duration 60 \
    --output capture.pcap
```

### Compare two captures

```bash
scada-analyzer compare before.pcap after.pcap --protocol iec104
scada-analyzer compare before.pcap after.pcap --protocol dnp3 --json
scada-analyzer compare before.pcap after.pcap --protocol iec104 \
    --html-report compare.html
```

### Site configuration file

Create a `site.json` with site-specific defaults:

```json
{
  "protocol_defaults": {
    "iec104": {
      "default_port": 2404,
      "delay_threshold_ms": 1500,
      "decode": ["tcp.port==2404,iec60870_104"]
    },
    "dnp3": {
      "default_port": 20000,
      "delay_threshold_ms": 3000
    },
    "iccp": {
      "default_port": 102,
      "association_threshold_ms": 5000
    }
  },
  "report": {
    "include_evidence": true,
    "max_evidence_packets": 100,
    "timeline": true
  }
}
```

Then pass it to any subcommand:

```bash
scada-analyzer analyze capture.pcap --protocol iec104 --config site.json
scada-analyzer live -i eth0 --protocol dnp3 --config site.json --duration 60
scada-analyzer compare before.pcap after.pcap --protocol iec104 --config site.json
```

CLI flags always override config file values.

## Subcommand reference

```
scada-analyzer analyze <pcap>  --protocol <proto>  [options]
scada-analyzer live   -i <iface> --protocol <proto> --duration <s>  [options]
scada-analyzer compare <pcap_a> <pcap_b>  --protocol <proto>  [options]
```

Common options (all subcommands):

| Flag | Description |
|---|---|
| `--protocol` | `iec104` \| `dnp3` \| `iec101` \| `iccp` |
| `--json` | JSON output instead of human-readable text |
| `--html-report FILE` | Write self-contained HTML report to FILE |
| `--timeline` | Include chronological event timeline |
| `--details` | Include per-packet detail rows |
| `--evidence` | Include raw hex + decoded fields per packet |
| `--decode SPEC` | Force dissector, e.g. `tcp.port==23377,iec60870_104` (repeatable) |
| `--port PORT` | Non-standard port; auto-generates `--decode` hint |
| `--config FILE` | Load site-specific defaults from a JSON config file |

`analyze`-only:

| Flag | Default | Description |
|---|---|---|
| `--delay-threshold-ms` | 3000 | IEC 104 ActCon delay warning threshold |
| `--dnp3-delay-threshold-ms` | 3000 | DNP3 response delay threshold |
| `--iec101-delay-threshold-ms` | 3000 | IEC 101 ActCon delay threshold |
| `--iccp-association-threshold-ms` | 5000 | ICCP AARQ→AARE delay threshold |

`live`-only:

| Flag | Description |
|---|---|
| `-i / --interface` | Network interface to capture from |
| `--duration SECONDS` | Capture duration |
| `--output FILE` | Save pcap to FILE (default: temp file deleted after analysis) |

## Running tests

```bash
pip install -e .
python -m pytest tests/
```

## Project structure

```
scada_analyzer/
  cli.py                 — argparse CLI entry point (scada-analyzer command)
  config.py              — JSON config file loader and CLI arg merger
  compare.py             — Two-capture comparison logic
  evidence.py            — Raw packet evidence extraction
  capture/
    tshark_runner.py     — subprocess wrapper; returns Packet dataclasses
    live_capture.py      — dumpcap/tshark live capture
  parsers/
    iec104.py / iec104_events.py
    dnp3.py  / dnp3_events.py
    iec101.py
    iccp.py
  rules/
    iec104_rules.py / iec104_deep.py
    dnp3_rules.py  / dnp3_deep.py
    iec101_rules.py / iec101_deep.py
    iccp_rules.py  / iccp_deep.py
  reports/
    text_report.py
    json_report.py
    html_report.py
    compare_text.py
    compare_json.py
    compare_html.py
tests/
  test_basic.py
  test_iec104_deep.py
  test_dnp3_deep.py
  test_iec101.py
  test_iccp.py
  test_evidence.py
  test_compare.py
  test_config.py
  test_live_capture.py
  test_html_report.py
  test_rule_engine.py
```

## Extending

### Adding a new protocol

1. Create `scada_analyzer/parsers/<proto>.py` with `parse(packets) -> list[ProtoPacket]`.
2. Create `scada_analyzer/rules/<proto>_rules.py` with `analyze(packets) -> ProtoSummary`.
3. Add render functions to the `reports/` modules.
4. Register the protocol in `capture/tshark_runner.py` (`_DISPLAY_FILTERS`, `_PROTOCOL_FIELDS`).
5. Wire it up in `cli.py`.
