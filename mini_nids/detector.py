from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from threading import Lock
from typing import Deque, Dict, Iterable, List, Set, Tuple


@dataclass(frozen=True)
class Alert:
    timestamp: str
    severity: str
    alert_type: str
    source_ip: str
    details: str

    def format(self) -> str:
        return (
            f"[{self.timestamp}] [{self.severity}] {self.alert_type} | "
            f"Source={self.source_ip} | {self.details}"
        )


class MiniNIDSDetector:
    """Sliding-window detector for basic reconnaissance behaviour.

    Detects:
    1. TCP port scans: one source touches many destination ports quickly.
    2. ICMP sweeps: one source sends echo requests to many destination hosts quickly.
    """

    def __init__(
        self,
        *,
        port_scan_threshold: int = 10,
        port_scan_window: float = 10.0,
        icmp_sweep_threshold: int = 6,
        icmp_sweep_window: float = 10.0,
        alert_cooldown: float = 15.0,
        log_path: str | Path = "alerts.log",
    ) -> None:
        if min(port_scan_threshold, icmp_sweep_threshold) < 2:
            raise ValueError("Detection thresholds must be at least 2")
        if min(port_scan_window, icmp_sweep_window, alert_cooldown) <= 0:
            raise ValueError("Windows and cooldown must be positive")

        self.port_scan_threshold = port_scan_threshold
        self.port_scan_window = port_scan_window
        self.icmp_sweep_threshold = icmp_sweep_threshold
        self.icmp_sweep_window = icmp_sweep_window
        self.alert_cooldown = alert_cooldown
        self.log_path = Path(log_path)

        self._tcp_events: Dict[str, Deque[Tuple[float, int]]] = defaultdict(deque)
        self._icmp_events: Dict[str, Deque[Tuple[float, str]]] = defaultdict(deque)
        self._last_alert: Dict[Tuple[str, str], float] = {}
        self._lock = Lock()

    @staticmethod
    def _prune(events: Deque[Tuple[float, object]], now: float, window: float) -> None:
        cutoff = now - window
        while events and events[0][0] < cutoff:
            events.popleft()

    def _cooldown_ready(self, source_ip: str, alert_type: str, now: float) -> bool:
        key = (source_ip, alert_type)
        previous = self._last_alert.get(key)
        return previous is None or now - previous >= self.alert_cooldown

    def _make_alert(
        self, severity: str, alert_type: str, source_ip: str, details: str, now: float
    ) -> Alert:
        timestamp = datetime.fromtimestamp(now, tz=timezone.utc).astimezone().isoformat(timespec="seconds")
        alert = Alert(timestamp, severity, alert_type, source_ip, details)
        self._last_alert[(source_ip, alert_type)] = now
        self._write_alert(alert)
        return alert

    def _write_alert(self, alert: Alert) -> None:
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        with self.log_path.open("a", encoding="utf-8") as handle:
            handle.write(alert.format() + "\n")

    def process_tcp_syn(self, source_ip: str, destination_port: int, now: float) -> List[Alert]:
        """Process a TCP SYN observation and return any generated alerts."""
        alerts: List[Alert] = []
        with self._lock:
            events = self._tcp_events[source_ip]
            events.append((now, int(destination_port)))
            self._prune(events, now, self.port_scan_window)
            unique_ports: Set[int] = {port for _, port in events}

            if (
                len(unique_ports) >= self.port_scan_threshold
                and self._cooldown_ready(source_ip, "PORT_SCAN", now)
            ):
                sample = ", ".join(map(str, sorted(unique_ports)[:12]))
                alerts.append(
                    self._make_alert(
                        "HIGH",
                        "PORT_SCAN",
                        source_ip,
                        (
                            f"{len(unique_ports)} unique destination ports within "
                            f"{self.port_scan_window:g}s; sample ports: {sample}"
                        ),
                        now,
                    )
                )
        return alerts

    def process_icmp_echo(self, source_ip: str, destination_ip: str, now: float) -> List[Alert]:
        """Process an ICMP echo-request observation and return any generated alerts."""
        alerts: List[Alert] = []
        with self._lock:
            events = self._icmp_events[source_ip]
            events.append((now, destination_ip))
            self._prune(events, now, self.icmp_sweep_window)
            unique_targets: Set[str] = {target for _, target in events}

            if (
                len(unique_targets) >= self.icmp_sweep_threshold
                and self._cooldown_ready(source_ip, "ICMP_SWEEP", now)
            ):
                sample = ", ".join(sorted(unique_targets)[:8])
                alerts.append(
                    self._make_alert(
                        "MEDIUM",
                        "ICMP_SWEEP",
                        source_ip,
                        (
                            f"{len(unique_targets)} unique targets within "
                            f"{self.icmp_sweep_window:g}s; sample targets: {sample}"
                        ),
                        now,
                    )
                )
        return alerts
