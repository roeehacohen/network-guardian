"""Traffic accounting and alert persistence over repeated capture cycles."""

from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace

from sqlmodel import Session, select

from core.alert_manager import AlertManager
from core.device_tracker import DeviceTracker
from core.security_monitor_app import SecurityMonitor
from detection.behavior_analyzer import BehaviorAnalyzer
from detection.vulnerability_correlator import VulnerabilityCorrelator
from models.database import AlertModel, create_db_engine, init_db
from models.entities import PacketMetadata
from utils.config import DetectionConfig, MonitoringConfig

BASE = PacketMetadata(1, "192.168.0.3", "1.1.1.1", 52000, 443, "TCP", 600)
LIMITS = DetectionConfig(bandwidth_spike_bytes=1000, bandwidth_window_seconds=600)


def monitor_for(*cycles, store=False):
    engine = create_db_engine("sqlite://")
    init_db(engine)
    source = iter(cycles)
    config = MonitoringConfig(detection=LIMITS, packet_store_enabled=store)
    return SecurityMonitor(
        config=config,
        packet_source=SimpleNamespace(sniff=lambda: next(source)),
        device_tracker=DeviceTracker(config.internal_networks),
        analyzer=BehaviorAnalyzer(config.detection),
        vulnerability_client=SimpleNamespace(lookup=lambda service: []),
        correlator=VulnerabilityCorrelator(),
        alert_manager=AlertManager(engine),
    )


def test_window_excludes_old_bytes_even_in_single_batch():
    monitor = monitor_for([BASE, replace(BASE, timestamp=1001)])
    assert not monitor.run_once()


def test_idle_cycle_does_not_persist_old_alerts():
    monitor = monitor_for([BASE, replace(BASE, timestamp=601)], [])
    assert monitor.run_once()[0].evidence["bytes_in_window"] == 1200
    assert monitor.run_once() == []
    with Session(monitor.alert_manager.engine) as session:
        assert len(session.exec(select(AlertModel)).all()) == 1


def test_same_flow_in_both_directions_counts_once_and_does_not_beacon():
    tracker = DeviceTracker()
    reply = replace(
        BASE,
        src_ip=BASE.dst_ip,
        dst_ip=BASE.src_ip,
        src_port=BASE.dst_port,
        dst_port=BASE.src_port,
    )
    for index in range(5000):
        tracker.update(
            replace(BASE if index % 2 else reply, timestamp=1 + index / 1000, size=60)
        )
    tracked = tracker.get_tracked_device(BASE.src_ip)
    assert tracked.snapshot.connection_count == 1
    assert not BehaviorAnalyzer(DetectionConfig()).analyze_tracked_device(tracked)
    assert not tracked.packets


def test_optional_packet_storage_expires_and_does_not_leak_into_dns_decisions():
    first = replace(BASE, dns_query="abc1234x9qzw.example", dns_response_code=3)
    monitor = monitor_for([first], [replace(BASE, timestamp=2000)], store=True)
    assert monitor.run_once()[0].type == "suspicious_dns_entropy"
    assert monitor.run_once() == []
    tracked = monitor.device_tracker.get_tracked_device(BASE.src_ip)
    assert [p.timestamp for p in tracked.packets] == [2000]
    assert not tracked.dns_failures
    assert not tracked.snapshot.dns_queries


def test_only_current_device_is_analyzed_after_another_device_becomes_active():
    monitor = monitor_for(
        [BASE, BASE], [replace(BASE, timestamp=3, src_ip="192.168.0.4")]
    )
    assert monitor.run_once()
    assert monitor.run_once() == []


def test_new_ip_for_known_mac_merges_anonymous_history():
    tracker = DeviceTracker()
    tracker.update(replace(BASE, src_mac="aa:bb:cc:dd:ee:01"))
    new_address = replace(BASE, src_ip="192.168.0.8", src_port=53000, timestamp=2)
    tracker.update(new_address)
    tracker.update(replace(new_address, src_mac="aa:bb:cc:dd:ee:01", timestamp=3))
    assert len(tracker.snapshots()) == 1
    snapshot = tracker.snapshots()[0].snapshot
    assert snapshot.ip == new_address.src_ip
    assert snapshot.connection_count == 2
    assert snapshot.total_traffic_bytes == 1800


def test_idle_flow_can_start_new_connection_after_window():
    monitor = monitor_for([BASE], [replace(BASE, timestamp=2000)])
    monitor.run_once()
    monitor.run_once()
    tracked = monitor.device_tracker.get_tracked_device(BASE.src_ip)
    assert tracked.destination_timestamps == {BASE.dst_ip: [2000]}


def test_profile_separates_two_existing_macs_after_address_reassignment():
    tracker = DeviceTracker(["invalid network", "192.168.0.0/24"])
    tracker.update({"src_ip": "invalid", "dst_ip": "192.168.0.1", "size": 1})
    tracker.update({})
    first = tracker.get_or_create_device(mac="02:00:00:00:00:01", ip="192.168.0.1")
    second = tracker.get_or_create_device(mac="02:00:00:00:00:02", ip="192.168.0.2")
    moved = tracker.get_or_create_device(mac="02:00:00:00:00:01", ip="192.168.0.2")
    assert moved.uid == first.uid
    assert not second.ips
    assert tracker.get_profile_by_ip("192.168.0.2").uid == first.uid


def test_profile_normalizes_metadata_without_ignoring_zero_time():
    from core.device_tracker import DeviceProfile

    profile = DeviceProfile(uid="stable")
    assert profile.get_primary_identifier() == "stable"
    profile.update({"mac": "AA:BB:CC:DD:EE:01", "timestamp": 0})
    assert profile.last_seen == 0
    assert profile.get_primary_identifier() == "aa:bb:cc:dd:ee:01"
    profile.update({"ip": "192.168.0.2", "hostname": "desk"})
    assert profile.to_dict()["primary_identifier"] == "desk"
    assert profile.to_dict()["ips"] == ["192.168.0.2"]


def test_idle_elapsed_time_expires_all_history(monkeypatch):
    from core import security_monitor_app

    ticks = iter((1, 2, 2002))
    monkeypatch.setattr(
        security_monitor_app, "time", SimpleNamespace(monotonic=lambda: next(ticks))
    )
    monitor = monitor_for([BASE], [], store=True)
    monitor.run_once()
    monitor.run_once()
    tracked = monitor.device_tracker.get_tracked_device(BASE.src_ip)
    assert not tracked.traffic and not tracked.packets and not tracked.connections
    assert tracked.snapshot.total_traffic_bytes == 0


def test_packet_retention_requires_explicit_json_true(tmp_path):
    path = tmp_path / "config.json"
    path.write_text('{"packet_store_enabled": "false"}')
    assert MonitoringConfig.from_file(path).packet_store_enabled is False
    path.write_text('{"packet_store_enabled": true}')
    assert MonitoringConfig.from_file(path).packet_store_enabled is True
