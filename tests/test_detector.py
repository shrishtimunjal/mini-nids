from pathlib import Path

from mini_nids.detector import MiniNIDSDetector


def make_detector(tmp_path: Path, **kwargs) -> MiniNIDSDetector:
    defaults = dict(
        port_scan_threshold=4,
        port_scan_window=10,
        icmp_sweep_threshold=3,
        icmp_sweep_window=10,
        alert_cooldown=15,
        log_path=tmp_path / "alerts.log",
    )
    defaults.update(kwargs)
    return MiniNIDSDetector(**defaults)


def test_port_scan_alert(tmp_path: Path) -> None:
    detector = make_detector(tmp_path)
    alerts = []
    for index, port in enumerate([21, 22, 80, 443]):
        alerts.extend(detector.process_tcp_syn("10.0.0.5", port, 1000 + index))

    assert len(alerts) == 1
    assert alerts[0].alert_type == "PORT_SCAN"
    assert alerts[0].severity == "HIGH"


def test_duplicate_port_does_not_count_twice(tmp_path: Path) -> None:
    detector = make_detector(tmp_path)
    alerts = []
    for index, port in enumerate([80, 80, 80, 443]):
        alerts.extend(detector.process_tcp_syn("10.0.0.5", port, 1000 + index))
    assert alerts == []


def test_icmp_sweep_alert(tmp_path: Path) -> None:
    detector = make_detector(tmp_path)
    alerts = []
    for index, target in enumerate(["10.0.0.2", "10.0.0.3", "10.0.0.4"]):
        alerts.extend(detector.process_icmp_echo("10.0.0.9", target, 2000 + index))

    assert len(alerts) == 1
    assert alerts[0].alert_type == "ICMP_SWEEP"
    assert alerts[0].severity == "MEDIUM"


def test_old_events_are_pruned(tmp_path: Path) -> None:
    detector = make_detector(tmp_path, port_scan_window=5)
    alerts = []
    for index, port in enumerate([21, 22, 23]):
        alerts.extend(detector.process_tcp_syn("10.0.0.5", port, 1000 + index))
    alerts.extend(detector.process_tcp_syn("10.0.0.5", 80, 1010))
    assert alerts == []
