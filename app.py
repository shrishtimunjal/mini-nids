from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path
from typing import Optional

from mini_nids.detector import Alert, MiniNIDSDetector


def print_alert(alert: Alert) -> None:
    border = "=" * 72
    print(f"\n{border}")
    print(f"{alert.severity} ALERT: {alert.alert_type}")
    print(f"Source IP : {alert.source_ip}")
    print(f"Details   : {alert.details}")
    print(f"Time      : {alert.timestamp}")
    print(border)


def build_detector(args: argparse.Namespace) -> MiniNIDSDetector:
    return MiniNIDSDetector(
        port_scan_threshold=args.port_threshold,
        port_scan_window=args.window,
        icmp_sweep_threshold=args.icmp_threshold,
        icmp_sweep_window=args.window,
        alert_cooldown=args.cooldown,
        log_path=args.log,
    )


def run_demo(detector: MiniNIDSDetector) -> None:
    """Safe demonstration using synthetic observations only; sends no packets."""
    print("Mini NIDS demo mode")
    print("No network packets are generated. Synthetic events are fed to the detector.\n")

    base = time.time()
    source = "192.168.1.50"

    print("[1/2] Simulating rapid access to multiple TCP destination ports...")
    ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 443, 445, 3389]
    for index, port in enumerate(ports):
        for alert in detector.process_tcp_syn(source, port, base + index * 0.25):
            print_alert(alert)

    print("\n[2/2] Simulating ICMP echo requests to multiple destination hosts...")
    sweep_source = "192.168.1.77"
    targets = [f"192.168.1.{host}" for host in range(2, 11)]
    for index, target in enumerate(targets):
        for alert in detector.process_icmp_echo(sweep_source, target, base + 20 + index * 0.25):
            print_alert(alert)

    print(f"\nDemo complete. Alerts saved to: {detector.log_path.resolve()}")


def run_live(
    detector: MiniNIDSDetector,
    interface: Optional[str],
    packet_output_rate: float,
) -> None:
    try:
        from scapy.all import ICMP, IP, TCP, UDP, sniff  # type: ignore
        from scapy.error import Scapy_Exception  # type: ignore
    except ImportError as exc:
        raise SystemExit(
            "Scapy is not installed. Run: python -m pip install -r requirements.txt"
        ) from exc

    print("Mini NIDS live mode")
    print("Monitoring live IPv4 traffic plus TCP SYN and ICMP sweep patterns.")
    print("Press Ctrl+C to stop. Administrator/root privileges may be required.\n")

    packet_count = 0
    displayed_packet_count = 0
    last_packet_display = 0.0
    display_interval = 0.0 if packet_output_rate <= 0 else 1.0 / packet_output_rate

    def display_packet(packet, source_ip: str, destination_ip: str, now: float) -> None:
        """Print selected live packet details while rate-limiting terminal output."""
        nonlocal displayed_packet_count, last_packet_display

        if display_interval > 0 and (now - last_packet_display) < display_interval:
            return

        if TCP in packet:
            source_port = int(packet[TCP].sport)
            destination_port = int(packet[TCP].dport)
            flags = str(packet[TCP].flags)
            print(
                f"[TRAFFIC] TCP  | {source_ip}:{source_port} -> "
                f"{destination_ip}:{destination_port} | Flags={flags}",
                flush=True,
            )
        elif UDP in packet:
            source_port = int(packet[UDP].sport)
            destination_port = int(packet[UDP].dport)
            print(
                f"[TRAFFIC] UDP  | {source_ip}:{source_port} -> "
                f"{destination_ip}:{destination_port}",
                flush=True,
            )
        elif ICMP in packet:
            icmp_type = int(packet[ICMP].type)
            icmp_code = int(packet[ICMP].code)
            print(
                f"[TRAFFIC] ICMP | {source_ip} -> {destination_ip} "
                f"| Type={icmp_type} Code={icmp_code}",
                flush=True,
            )
        else:
            print(
                f"[TRAFFIC] IPv4 | {source_ip} -> {destination_ip} "
                f"| Proto={int(packet[IP].proto)}",
                flush=True,
            )

        displayed_packet_count += 1
        last_packet_display = now

    def handle_packet(packet) -> None:
        nonlocal packet_count
        packet_count += 1
        now = time.time()

        if IP not in packet:
            return

        source_ip = str(packet[IP].src)
        destination_ip = str(packet[IP].dst)

        # Show selected packet details. Output is rate-limited to avoid terminal spam.
        display_packet(packet, source_ip, destination_ip, now)

        # TCP SYN with ACK not set: typical new-connection attempt.
        if TCP in packet:
            flags = int(packet[TCP].flags)
            syn_set = bool(flags & 0x02)
            ack_set = bool(flags & 0x10)
            if syn_set and not ack_set:
                destination_port = int(packet[TCP].dport)
                for alert in detector.process_tcp_syn(source_ip, destination_port, now):
                    print_alert(alert)

        # ICMP Type 8 = Echo Request.
        if ICMP in packet and int(packet[ICMP].type) == 8:
            for alert in detector.process_icmp_echo(source_ip, destination_ip, now):
                print_alert(alert)

        if packet_count % 100 == 0:
            print(f"[INFO] Analysed {packet_count} packets...", flush=True)

    try:
        sniff(iface=interface, prn=handle_packet, store=False)
    except PermissionError as exc:
        raise SystemExit(
            "Permission denied. Re-run the terminal as Administrator/root."
        ) from exc
    except KeyboardInterrupt:
        print(f"\nStopped. Analysed {packet_count} packets.")
        print(f"Displayed {displayed_packet_count} selected packet details.")
        print(f"Alerts log: {detector.log_path.resolve()}")
    except (OSError, Scapy_Exception, RuntimeError) as exc:
        if sys.platform.startswith("win"):
            raise SystemExit(
                "Live packet capture failed on Windows. Mini NIDS requires the Npcap "
                "packet-capture driver. Install Npcap, reopen the terminal as Administrator, "
                "then run: python app.py --list-interfaces and python app.py --live. "
                f"Original error: {exc}"
            ) from exc
        raise SystemExit(f"Packet capture failed: {exc}") from exc


def list_interfaces() -> None:
    try:
        from scapy.all import get_if_list  # type: ignore
    except ImportError as exc:
        raise SystemExit(
            "Scapy is not installed. Run: python -m pip install -r requirements.txt"
        ) from exc

    print("Available interfaces:")
    for name in get_if_list():
        print(f"- {name}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Mini NIDS: detect rapid multi-port TCP activity and ICMP sweeps."
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--demo", action="store_true", help="Run safe synthetic demonstration")
    mode.add_argument("--live", action="store_true", help="Monitor live network traffic")
    mode.add_argument("--list-interfaces", action="store_true", help="Show Scapy interfaces")

    parser.add_argument("--interface", help="Interface name for live mode; default lets Scapy choose")
    parser.add_argument("--port-threshold", type=int, default=10, help="Unique ports before alert")
    parser.add_argument("--icmp-threshold", type=int, default=6, help="Unique ICMP targets before alert")
    parser.add_argument("--window", type=float, default=10.0, help="Sliding window in seconds")
    parser.add_argument("--cooldown", type=float, default=15.0, help="Repeat-alert cooldown in seconds")
    parser.add_argument("--log", default="alerts.log", help="Alert log file path")
    parser.add_argument(
        "--packet-output-rate",
        type=float,
        default=5.0,
        help="Maximum live packet detail lines per second; 0 disables rate limiting",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if args.list_interfaces:
        list_interfaces()
        return 0

    try:
        detector = build_detector(args)
    except ValueError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2

    if args.demo:
        run_demo(detector)
    elif args.live:
        run_live(detector, args.interface, args.packet_output_rate)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
