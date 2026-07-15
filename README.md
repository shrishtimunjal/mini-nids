# Mini NIDS — Network Intrusion Detection System

A small defensive cybersecurity project that integrates:

- Live packet-detail display (TCP, UDP, ICMP, IPv4)
- Network traffic monitoring
- Reconnaissance detection
- Enumeration-pattern detection
- Packet analysis / sniffing
- IDS alert generation
- Incident logging

## What it detects

### 1. Possible TCP Port Scan
A source IP touches many unique TCP destination ports inside a short sliding time window.

Default rule:

- 10 unique destination ports
- within 10 seconds
- severity: HIGH

### 2. Possible ICMP Sweep
A source IP sends ICMP Echo Requests to many unique destination hosts inside a short sliding time window.

Default rule:

- 6 unique destination hosts
- within 10 seconds
- severity: MEDIUM

## Project files

```text
mini_nids_project/
├── app.py
├── mini_nids/
│   ├── __init__.py
│   └── detector.py
├── tests/
│   └── test_detector.py
├── requirements.txt
├── requirements-dev.txt
└── README.md
```

## Quick demo — easiest for presentation

The demo sends **no packets** and performs **no scan**. It feeds safe synthetic observations into the same detection engine.

```bash
python app.py --demo
```

Expected result:

- HIGH `PORT_SCAN` alert
- MEDIUM `ICMP_SWEEP` alert
- alerts written to `alerts.log`

## Windows setup

1. Install Python 3.10 or newer.
2. For live packet capture, install Npcap.
3. Open Command Prompt or PowerShell in this project folder.
4. Create a virtual environment:

```powershell
python -m venv .venv
.venv\Scripts\activate
```

5. Install dependency:

```powershell
python -m pip install -r requirements.txt
```

6. First test demo mode:

```powershell
python app.py --demo
```

7. List interfaces:

```powershell
python app.py --list-interfaces
```

8. Open terminal as Administrator and run live mode:

```powershell
python app.py --live
```

Live mode now prints selected packet details, for example:

```text
[TRAFFIC] TCP  | 192.168.1.5:52344 -> 142.250.195.78:443 | Flags=PA
[TRAFFIC] UDP  | 192.168.1.5:55123 -> 8.8.8.8:53
[TRAFFIC] ICMP | 192.168.1.5 -> 192.168.1.1 | Type=8 Code=0
[INFO] Analysed 100 packets...
```

To avoid terminal flooding, the default maximum is 5 packet-detail lines per second. Detection still analyses every captured packet.

Or select a specific interface:

```powershell
python app.py --live --interface "YOUR_INTERFACE_NAME"
```

## Linux setup

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python app.py --demo
sudo .venv/bin/python app.py --live
```

## Live packet output rate

Default: maximum 5 packet-detail lines per second:

```bash
python app.py --live
```

Show up to 10 packet-detail lines per second:

```bash
python app.py --live --packet-output-rate 10
```

Disable output rate limiting and print every supported IPv4 packet detail:

```bash
python app.py --live --packet-output-rate 0
```

> Note: `0` can produce very fast terminal output on a busy network. The detector itself analyses all captured packets regardless of this display setting.

## Custom thresholds

Example:

```bash
python app.py --live --port-threshold 15 --icmp-threshold 8 --window 12
```

## Run tests

```bash
python -m pip install -r requirements-dev.txt
pytest -q
```

## How the detection logic works

The program keeps recent observations in a sliding time window:

1. TCP SYN packets are grouped by source IP.
2. Unique destination ports are counted.
3. If the threshold is reached, a `PORT_SCAN` alert is created.
4. ICMP Echo Requests are grouped by source IP.
5. Unique destination IPs are counted.
6. If the threshold is reached, an `ICMP_SWEEP` alert is created.
7. A cooldown prevents the same source from flooding the log with duplicate alerts.

## Viva explanation

**Project title:** Mini Network Intrusion Detection System (Mini NIDS)

**Problem:** Reconnaissance often happens before exploitation. Repeated access to many ports or many hosts in a short period may indicate discovery activity.

**Solution:** This project passively observes network traffic and uses sliding-window rules to flag suspicious multi-port TCP activity and ICMP host sweeps.

**Cybersecurity concepts integrated:** Reconnaissance, enumeration, sniffing, IDS, alerting, and incident logging.

**Limitation:** It is rule-based. Legitimate administration or monitoring tools may trigger false positives. Thresholds should be tuned for the environment.

## Ethics and safe use

This is a defensive monitoring project. Use live capture only on systems and networks you own or are explicitly authorized to monitor. The included demo mode is safe and does not transmit attack traffic.


## Windows live-capture troubleshooting

If you see `WARNING: No libpcap provider available` or live mode crashes while opening a capture socket:

1. Install the **Npcap runtime/installer** (not only the SDK).
2. During setup, leave **WinPcap API-compatible Mode** unchecked unless you specifically need legacy compatibility.
3. Close and reopen the terminal as **Administrator**.
4. Verify capture interfaces:

```bash
python app.py --list-interfaces
```

5. Start live mode:

```bash
python app.py --live
```

If Npcap was already installed, repair/reinstall it and reboot Windows before trying again.
