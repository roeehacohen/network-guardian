from __future__ import annotations

import sys
from dataclasses import asdict
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core.alert_manager import AlertManager
from core.base import AbstractPacketSource, AbstractVulnerabilityClient
from core.device_tracker import DeviceTracker
from models.database import AlertModel, create_db_engine, init_db
from sqlmodel import Session, select
from core.security_monitor_app import SecurityMonitor
from detection.behavior_analyzer import BehaviorAnalyzer
from detection.vulnerability_correlator import VulnerabilityCorrelator
from models.entities import CVERecord, PacketMetadata
from utils.config import DetectionConfig, MonitoringConfig, NVDConfig, StorageConfig
from utils.storage import JSONStorage


class FakePacketSource(AbstractPacketSource):
    def __init__(self, packets: list[PacketMetadata]) -> None:
        self._packets = packets

    def sniff(self) -> list[PacketMetadata]:
        return list(self._packets)


class FakeVulnerabilityClient(AbstractVulnerabilityClient):
    def __init__(self, mapping: dict[str, list[CVERecord]]) -> None:
        self.mapping = {key.lower(): value for key, value in mapping.items()}

    def lookup(self, software_name: str) -> list[CVERecord]:
        return list(self.mapping.get(software_name.lower(), []))


def build_config(tmp_path: Path) -> MonitoringConfig:
    return MonitoringConfig(
        internal_networks=("192.168.1.0/24",),
        nvd=NVDConfig(cache_path=tmp_path / "nvd_cache.json"),
        detection=DetectionConfig(
            beacon_min_events=4,
            beacon_window_seconds=600,
            beacon_interval_tolerance_seconds=5,
            bandwidth_spike_bytes=1000,
            bandwidth_window_seconds=600,
            dns_entropy_threshold=3.0,
            failed_dns_threshold=3,
            failed_dns_window_seconds=600,
            suspicious_dns_window_seconds=600,
            max_connections_per_device=500,
        ),
        storage=StorageConfig(alerts_path=tmp_path / "network_alerts.json"),
    )


def test_behavior_analyzer_detects_beaconing_and_bandwidth(tmp_path: Path):
    config = build_config(tmp_path)
    tracker = DeviceTracker(config.internal_networks)

    base_ts = 1_700_000_000.0
    packets = [
        PacketMetadata(
            timestamp=base_ts + offset,
            src_ip="192.168.1.10",
            dst_ip="8.8.8.8",
            src_port=50000 + index,
            dst_port=443,
            protocol="TCP",
            size=400,
            src_mac="aa:bb:cc:dd:ee:10",
            dst_mac="ff:ee:dd:cc:bb:aa",
            service_hint="https",
        )
        for index, offset in enumerate((0, 60, 120, 180))
    ]

    for packet in packets:
        tracker.update(packet)

    analyzer = BehaviorAnalyzer(config.detection)
    detections = analyzer.analyze_tracked_device(tracker.get_tracked_device("192.168.1.10"))
    detection_types = {item.detection_type for item in detections}

    assert "beaconing" in detection_types
    assert "bandwidth_anomaly" in detection_types


def test_behavior_analyzer_detects_dns_entropy_and_failures(tmp_path: Path):
    config = build_config(tmp_path)
    tracker = DeviceTracker(config.internal_networks)
    base_ts = 1_700_000_100.0

    queries = [
        ("aj3kf9qz.example", 3),
        ("ppp1x8n2.example", 3),
        ("zz91qp3k.example", 3),
        ("safe.example", 0),
    ]
    for index, (query, rcode) in enumerate(queries):
        tracker.update(
            PacketMetadata(
                timestamp=base_ts + index,
                src_ip="192.168.1.20",
                dst_ip="1.1.1.1",
                src_port=53000 + index,
                dst_port=53,
                protocol="UDP",
                size=120,
                src_mac="aa:bb:cc:dd:ee:20",
                dst_mac="ff:ee:dd:cc:bb:aa",
                dns_query=query,
                dns_response_code=rcode,
                service_hint="dns",
            )
        )

    analyzer = BehaviorAnalyzer(config.detection)
    detections = analyzer.analyze_tracked_device(tracker.get_tracked_device("192.168.1.20"))
    detection_types = {item.detection_type for item in detections}

    assert "suspicious_dns_entropy" in detection_types
    assert "repeated_failed_dns" in detection_types


def test_behavior_analyzer_snapshot_contract_is_implemented(tmp_path: Path):
    config = build_config(tmp_path)
    analyzer = BehaviorAnalyzer(config.detection)

    from models.entities import DeviceSnapshot

    detections = analyzer.analyze(
        DeviceSnapshot(
            ip="192.168.1.44",
            mac="aa:bb:cc:dd:ee:44",
            total_traffic_bytes=2_000,
            connection_count=config.detection.max_connections_per_device + 1,
            dns_queries=["aj3kf9qz.example", "zz91qp3k.example", "safe.example"],
            services={"https"},
            first_seen=1_700_000_000.0,
            last_seen=1_700_000_100.0,
            is_new=False,
        )
    )

    detection_types = {item.detection_type for item in detections}
    assert "connection_volume_anomaly" in detection_types
    assert "bandwidth_anomaly" in detection_types
    assert "suspicious_dns_entropy" in detection_types


def test_security_monitor_correlates_behavior_with_cves(tmp_path: Path):
    config = build_config(tmp_path)
    base_ts = 1_700_000_200.0
    packets = [
        PacketMetadata(
            timestamp=base_ts + offset,
            src_ip="192.168.1.30",
            dst_ip="9.9.9.9",
            src_port=51000 + index,
            dst_port=443,
            protocol="TCP",
            size=500,
            src_mac="aa:bb:cc:dd:ee:30",
            dst_mac="ff:ee:dd:cc:bb:aa",
            service_hint="https",
        )
        for index, offset in enumerate((0, 60, 120, 180))
    ]
    packet_source = FakePacketSource(packets)
    vulnerability_client = FakeVulnerabilityClient(
        {
            "https": [
                CVERecord(
                    cve_id="CVE-2024-9999",
                    severity="HIGH",
                    cvss_score=9.8,
                    description="Test vulnerability",
                )
            ]
        }
    )

    engine = create_db_engine(f"sqlite:///{tmp_path / 'alerts.db'}")
    init_db(engine)
    monitor = SecurityMonitor(
        config=config,
        packet_source=packet_source,
        device_tracker=DeviceTracker(config.internal_networks),
        analyzer=BehaviorAnalyzer(config.detection),
        vulnerability_client=vulnerability_client,
        correlator=VulnerabilityCorrelator(),
        alert_manager=AlertManager(engine),
    )

    alerts = monitor.run_once()

    assert alerts
    assert any(alert.related_cves for alert in alerts)
    assert all(alert.confidence >= 0.5 for alert in alerts)
    with Session(engine) as session:
        saved_alerts = session.exec(select(AlertModel)).all()
    assert len(saved_alerts) == len(alerts)
    assert any(alert.related_cves for alert in saved_alerts)


def test_nvd_client_cache_round_trip(tmp_path: Path):
    from integrations.nvd_client import NVDClient

    config = NVDConfig(cache_path=tmp_path / "nvd_cache.json")
    client = NVDClient(config)
    record = CVERecord(
        cve_id="CVE-2025-1111",
        severity="MEDIUM",
        cvss_score=5.4,
        description="Cached vulnerability",
    )
    client._store_cached("https", [record])

    second_client = NVDClient(config)
    cached = second_client.lookup("https")

    assert cached == [record]
