"""Offline report production, persistence, and backend exit behavior."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier
from types import SimpleNamespace
import os
import sys

import pytest

import guardian_main
import main
from core import flow_security_monitor as flow
from integrations.nvd_client import NVDClient
from models.entities import CVERecord
from utils.config import NVDConfig
from utils.storage import JSONStorage


def test_sample_snapshot_matches_current_risk_calculations():
    path = Path(__file__).resolve().parents[1] / "mock_data" / "security_snapshot.json"
    sample = JSONStorage(path).read()
    engine = flow.RiskEngine()
    assessments = []
    for device in sample["devices"]:
        assessment = engine.assess_device(
            device["device_ip"], device["services_detected"], device["cves_found"]
        )
        assert device["risk_level"] == assessment.risk_level
        assert device["reason"] == assessment.reason
        assessments.append(assessment)
    assert sample["network_summary"] == engine.assess_network(assessments)


@pytest.fixture
def report(tmp_path, monkeypatch):
    monkeypatch.setattr(
        flow,
        "ThreatIntelClient",
        lambda **kw: SimpleNamespace(is_malicious=lambda ip: False),
    )
    return flow.FlowSecurityMonitor(
        nvd_client=SimpleNamespace(lookup=lambda term: []),
        alerts_path=tmp_path / "network_alerts.json",
        active_scan=False,
    )


def test_passive_https_is_not_local_exposure(report):
    for _ in range(5):
        report.analyze_flow(
            {
                "src_ip": "192.168.1.1",
                "dst_ip": "1.1.1.1",
                "src_port": 52000,
                "dst_port": 443,
                "observed_port": 52000,
                "protocol": "TCP",
            }
        )
    [device] = report.generate_report()["devices"]
    assert device["risk_level"] == "LOW"
    assert device["open_ports"] == []
    assert "exposure" not in device["reason"]


def test_only_explicit_valid_ports_are_listed(report):
    report.analyze_flow(
        {
            "device_ip": "192.168.1.1",
            "open_port": 22,
            "open_ports": [22, 443, 0, False, 99999, -1, "text"],
        }
    )
    assert report.generate_report()["devices"][0]["open_ports"] == [22, 443]


def test_expired_entries_refreshed_and_ttl_preserved(tmp_path, report, monkeypatch):
    cache = JSONStorage(tmp_path / "nvd_cache.json")
    cache.write({"https": {"expires_at": 1, "records": []}})
    client = NVDClient(NVDConfig(cache_path=cache.path))
    monkeypatch.setattr(
        client, "_fetch_from_api", lambda key: [CVERecord("fixture", "LOW", 1, "test")]
    )
    monitor = flow.FlowSecurityMonitor(
        nvd_client=client, active_scan=False, alerts_path=report.storage.path
    )
    monitor.analyze_flow(
        {"device_ip": "192.168.0.1", "open_port": 443, "service_hint": "https"}
    )
    [row] = monitor.generate_report()["devices"]
    assert [item["cve_id"] for item in row["cves_found"]] == ["fixture"]
    assert cache.read()["https"]["expires_at"] > 1


def test_concurrent_writers_publish_complete_json(tmp_path, monkeypatch):
    storage = JSONStorage(tmp_path / "test.json")
    sync = os.fsync
    both = Barrier(2, timeout=5)

    def overlap(fd):
        sync(fd)
        both.wait()

    monkeypatch.setattr(os, "fsync", overlap)
    values = [{"items": [1] * 1000}, {"items": [2]}]
    with ThreadPoolExecutor(2) as pool:
        list(pool.map(storage.write, values))
    assert storage.read() in values
    assert list(tmp_path.iterdir()) == [storage.path]


def test_failed_write_preserves_last_value_and_cleans_temp(tmp_path):
    storage = JSONStorage(tmp_path / "state.json")
    storage.write({"value": 1})
    with pytest.raises(TypeError):
        storage.write({"value": object()})
    assert storage.read() == {"value": 1}
    assert list(tmp_path.iterdir()) == [storage.path]


def test_cli_propagates_failed_cycle(monkeypatch):
    def fail():
        raise PermissionError("simulated")

    monkeypatch.setattr(
        guardian_main, "build_monitor", lambda config: SimpleNamespace(run_once=fail)
    )
    monkeypatch.setattr(sys, "argv", ["guardian_main", "--once"])
    monkeypatch.setattr(guardian_main.signal, "signal", lambda *args: None)
    with pytest.raises(SystemExit) as failure:
        guardian_main.main()
    assert failure.value.code == 1


@pytest.mark.parametrize("entry", [main, guardian_main])
def test_backend_single_cycle(entry, tmp_path, monkeypatch):
    monkeypatch.setenv(
        "NETWORK_GUARDIAN_DB_URL", f"sqlite:///{tmp_path / 'monitor.db'}"
    )
    config = tmp_path / "config.json"
    JSONStorage(config).write({"nvd": {"cache_path": str(tmp_path / "cache.json")}})
    monkeypatch.setattr(main.PacketSniffer, "sniff", lambda self: [])
    monkeypatch.setattr(guardian_main.signal, "signal", lambda *args: None)
    flags = ["--once"] if entry is guardian_main else []
    monkeypatch.setattr(sys, "argv", ["monitor", "--config", str(config), *flags])
    entry.main()
    assert (tmp_path / "monitor.db").stat().st_size > 0


def test_backend_loop_can_stop_during_interval(monkeypatch):
    monkeypatch.setattr(guardian_main, "stop_flag", False)
    monkeypatch.setattr(guardian_main.signal, "signal", lambda *args: None)
    monkeypatch.setattr(
        guardian_main,
        "build_monitor",
        lambda config: SimpleNamespace(run_once=lambda: []),
    )
    monkeypatch.setattr(
        guardian_main.time,
        "sleep",
        lambda seconds: guardian_main.signal_handler(15, None),
    )
    monkeypatch.setattr(sys, "argv", ["guardian_main"])
    guardian_main.main()
    assert guardian_main.stop_flag


def test_passive_observation_does_not_inherit_remote_findings(report):
    report.nvd_client = SimpleNamespace(
        lookup=lambda key: [CVERecord("fixture", "HIGH", 8.1, "example")]
    )
    for _ in range(12):
        report.analyze_flow(
            {"src_ip": "192.168.1.5", "dst_ip": "1.1.1.1", "dst_port": 443}
        )
    [device] = report.generate_report()["devices"]
    assert device["cves_found"] == []
    assert device["risk_level"] == "LOW"


def test_legacy_enrichment_obeys_client_expiry():
    from core.device_tracker import DeviceTracker
    from core.flow_processor import FlowProcessor

    batches = iter(([CVERecord("fixture", "LOW", 1, "test")], []))
    processor = FlowProcessor(
        DeviceTracker(), SimpleNamespace(lookup=lambda _: next(batches)), None, None
    )
    assert processor._lookup_cves(["fixture"])
    assert not processor._lookup_cves(["fixture"])


def test_nonlocal_observation_is_skipped_and_report_uses_best_local_address(report):
    report.analyze_flow({"src_ip": "1.1.1.1", "dst_ip": "8.8.8.8"})
    report.analyze_flow({"src_ip": "invalid", "dst_ip": "also-invalid"})
    assert report.generate_report()["devices"] == []
    for ip in ("fe80::1", "fd00::1", "192.168.1.2"):
        report.analyze_flow(
            {
                "device_ip": ip,
                "mac_address": "02:00:00:00:00:01",
                "source_list": ["active_arp"],
                "manufacturer": "Example",
            }
        )
    [row] = report.generate_report()["devices"]
    assert row["device_ip"] == "192.168.1.2"
    assert row["manufacturer"] == "Example"


def test_observation_with_feed_match_has_separate_notification(report):
    report.threat_intel_client = SimpleNamespace(is_malicious=lambda ip: True)
    report.analyze_flow(
        {"src_ip": "192.168.0.2", "dst_ip": "1.1.1.1", "domain": "example.test"}
    )
    result = report.generate_report()
    [alert] = result["threat_intelligence_alerts"]
    assert alert["source_ip"] == "192.168.0.2"
    assert result["devices"][0]["open_ports"] == []


@pytest.mark.parametrize("score, expected", [(4.5, "MEDIUM"), (9.1, "CRITICAL")])
def test_duplicate_metadata_not_counted_twice(report, score, expected):
    record = CVERecord("sample", "fixture", score, "test")
    report.nvd_client = SimpleNamespace(lookup=lambda _: [record])
    report.analyze_flow({"device_ip": "192.168.0.2", "open_ports": [80, 443]})
    [row] = report.generate_report()["devices"]
    assert row["risk_level"] == expected
    assert len(row["cves_found"]) == 1


def test_legacy_risk_callers_can_still_pass_traffic_counters():
    assessment = flow.RiskEngine().assess_device(
        "192.168.0.2", ["https"], [], flow_count=500, risky_service_hits=500
    )
    assert assessment.risk_level == "LOW"
