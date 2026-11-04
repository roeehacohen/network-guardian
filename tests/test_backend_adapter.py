from __future__ import annotations

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from integration.backend_adapter import BackendAdapter  # noqa: E402


def test_backend_adapter_enriches_device_display_fields() -> None:
    adapter = BackendAdapter(
        alerts_path=ROOT / "mock_data" / "security_snapshot.json",
        audit_path=ROOT / "network_audit.json",
        mock_data_path=ROOT / "mock_data" / "security_snapshot.json",
    )

    snapshot = adapter.load_snapshot()
    device = next(item for item in snapshot.devices if item.primary_identifier == "office-workstation")

    assert device.primary_identifier == "office-workstation"
    assert device.device_name == "office-workstation"
    assert device.device_type == "Workstation"
    assert device.last_seen_display.endswith("Mar 20, 2026, 12:14:00")
    assert device.exposure_summary
    assert device.exposure_hint
    assert snapshot.captured_at_display


def test_backend_adapter_uses_audit_name_and_kind_when_available(tmp_path: Path) -> None:
    alerts_path = tmp_path / "network_alerts.json"
    audit_path = tmp_path / "network_audit.json"

    alerts_path.write_text(
        json.dumps(
            {
                "devices": [
                    {
                        "device_ip": "192.168.31.154",
                        "hostname": "Unknown",
                        "mac_address": "6e:2b:f6:47:be:b6",
                        "services_detected": ["https"],
                        "open_ports": [443],
                        "cves_found": [],
                        "risk_level": "LOW",
                        "reason": "",
                        "last_seen": "2026-03-20T15:52:59Z",
                    }
                ],
                "network_summary": {
                    "total_devices": 1,
                    "vulnerable_devices": 0,
                    "overall_network_risk": "LOW",
                    "overall_risk_score": 10,
                    "critical_findings": [],
                },
            }
        ),
        encoding="utf-8",
    )
    audit_path.write_text(
        json.dumps(
            {
                "new_devices": [
                    {
                        "ip": "192.168.31.154",
                        "mac": "6e:2b:f6:47:be:b6",
                        "name": "Dan iphone 15",
                        "kind": "iPhone",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    adapter = BackendAdapter(
        alerts_path=alerts_path,
        audit_path=audit_path,
        mock_data_path=alerts_path,
    )

    snapshot = adapter.load_snapshot()
    device = snapshot.devices[0]

    assert device.primary_identifier == "192.168.31.154"
    assert device.device_name == "Dan iphone 15"
    assert device.device_type == "iPhone"


def test_backend_adapter_does_not_use_ip_as_device_name(tmp_path: Path) -> None:
    alerts_path = tmp_path / "network_alerts.json"
    alerts_path.write_text(
        json.dumps(
            {
                "devices": [
                    {
                        "device_ip": "192.168.31.155",
                        "hostname": "Unknown",
                        "primary_identifier": "192.168.31.155",
                        "mac_address": "aa:bb:cc:dd:ee:ff",
                        "services_detected": [],
                        "open_ports": [],
                        "cves_found": [],
                        "risk_level": "LOW",
                        "reason": "",
                        "last_seen": "Unknown",
                    }
                ],
                "network_summary": {
                    "total_devices": 1,
                    "vulnerable_devices": 0,
                    "overall_network_risk": "LOW",
                    "overall_risk_score": 0,
                    "critical_findings": [],
                },
            }
        ),
        encoding="utf-8",
    )

    adapter = BackendAdapter(
        alerts_path=alerts_path,
        audit_path=tmp_path / "network_audit.json",
        mock_data_path=alerts_path,
    )

    snapshot = adapter.load_snapshot()
    device = snapshot.devices[0]

    assert device.device_name == "Unknown"


def test_backend_adapter_marks_stale_snapshot_data_clearly(tmp_path: Path) -> None:
    alerts_path = tmp_path / "network_alerts.json"
    alerts_path.write_text(
        json.dumps(
            {
                "devices": [
                    {
                        "device_ip": "192.168.31.155",
                        "hostname": "Unknown",
                        "mac_address": "aa:bb:cc:dd:ee:ff",
                        "services_detected": [],
                        "open_ports": [],
                        "cves_found": [],
                        "risk_level": "LOW",
                        "reason": "",
                        "last_seen": "2026-03-20T15:52:59Z",
                    }
                ],
                "network_summary": {
                    "total_devices": 1,
                    "vulnerable_devices": 0,
                    "overall_network_risk": "LOW",
                    "overall_risk_score": 0,
                    "critical_findings": [],
                },
                "generated_at": "2026-03-20T15:52:59Z",
            }
        ),
        encoding="utf-8",
    )

    adapter = BackendAdapter(
        alerts_path=alerts_path,
        audit_path=tmp_path / "network_audit.json",
        mock_data_path=alerts_path,
    )

    snapshot = adapter.load_snapshot()
    device = snapshot.devices[0]

    assert snapshot.is_stale is True
    assert snapshot.source_label == "Stale cached backend data"
    assert device.last_seen_display.startswith("Stale snapshot")


def test_backend_adapter_uses_router_inventory_as_authoritative_device_source(tmp_path: Path) -> None:
    alerts_path = tmp_path / "network_alerts.json"
    alerts_path.write_text(
        json.dumps(
            {
                "devices": [
                    {
                        "device_ip": "192.168.31.101",
                        "hostname": "Unknown",
                        "mac_address": "aa:bb:cc:dd:ee:01",
                        "services_detected": [],
                        "open_ports": [],
                        "cves_found": [],
                        "risk_level": "LOW",
                        "reason": "",
                        "last_seen": "2026-03-20T15:52:59Z",
                    },
                    {
                        "device_ip": "192.168.31.102",
                        "hostname": "Unknown",
                        "mac_address": "aa:bb:cc:dd:ee:02",
                        "services_detected": [],
                        "open_ports": [],
                        "cves_found": [],
                        "risk_level": "LOW",
                        "reason": "",
                        "last_seen": "2026-03-20T15:52:59Z",
                    },
                ],
                "network_summary": {
                    "total_devices": 2,
                    "vulnerable_devices": 0,
                    "overall_network_risk": "LOW",
                    "overall_risk_score": 0,
                    "critical_findings": [],
                },
            }
        ),
        encoding="utf-8",
    )

    adapter = BackendAdapter(
        alerts_path=alerts_path,
        audit_path=tmp_path / "network_audit.json",
        mock_data_path=alerts_path,
        router_client_provider=lambda: [
            {
                "device_ip": "192.168.31.154",
                "mac_address": "6e:2b:f6:47:be:b6",
                "device_name": "Dan iphone 15",
                "device_type": "iPhone",
                "last_seen": "2026-03-30T12:00:00Z",
            }
        ],
    )

    snapshot = adapter.load_snapshot()

    assert snapshot.source_label == "Hybrid inventory with router priority"
    assert snapshot.summary.total_devices == 1
    assert len(snapshot.devices) == 1
    assert snapshot.devices[0].ip_address == "192.168.31.154"
    assert snapshot.devices[0].device_name == "Dan iphone 15"
    assert snapshot.devices[0].device_type == "iPhone"
    assert snapshot.devices[0].last_seen == "2026-03-30T12:00:00Z"
    assert snapshot.devices[0].last_seen_display.endswith("Mar 30, 2026, 12:00:00")


def test_backend_adapter_merges_router_inventory_with_backend_findings(tmp_path: Path) -> None:
    alerts_path = tmp_path / "network_alerts.json"
    alerts_path.write_text(
        json.dumps(
            {
                "devices": [
                    {
                        "device_ip": "192.168.31.154",
                        "hostname": "Unknown",
                        "mac_address": "6e:2b:f6:47:be:b6",
                        "services_detected": ["https"],
                        "open_ports": [443],
                        "cves_found": [
                            {
                                "cve_id": "CVE-2026-0001",
                                "severity": "HIGH",
                                "cvss_score": 8.8,
                                "description": "Remote code execution in test service",
                            }
                        ],
                        "risk_level": "HIGH",
                        "reason": "services=https; max_cvss=8.8",
                        "last_seen": "2026-03-20T15:52:59Z",
                    }
                ],
                "network_summary": {
                    "total_devices": 1,
                    "vulnerable_devices": 1,
                    "overall_network_risk": "HIGH",
                    "overall_risk_score": 75,
                    "critical_findings": [],
                },
            }
        ),
        encoding="utf-8",
    )

    adapter = BackendAdapter(
        alerts_path=alerts_path,
        audit_path=tmp_path / "network_audit.json",
        mock_data_path=alerts_path,
        router_client_provider=lambda: [
            {
                "device_ip": "192.168.31.154",
                "mac_address": "6e:2b:f6:47:be:b6",
                "device_name": "Dan iphone 15",
                "device_type": "iPhone",
                "last_seen": "2026-03-30T12:00:00Z",
            }
        ],
    )

    snapshot = adapter.load_snapshot()
    device = snapshot.devices[0]

    assert snapshot.summary.total_devices == 1
    assert snapshot.summary.vulnerable_devices == 1
    assert snapshot.summary.overall_risk_level == "HIGH"
    assert device.device_name == "Dan iphone 15"
    assert device.vulnerabilities[0].cve_id == "CVE-2026-0001"
    assert device.last_seen == "2026-03-30T12:00:00Z"
    assert device.confidence == "high"
    assert device.active_status == "connected"
    assert "router_client_list" in device.source_list


def test_backend_adapter_keeps_quiet_router_only_device_in_inventory(tmp_path: Path) -> None:
    alerts_path = tmp_path / "network_alerts.json"
    alerts_path.write_text(json.dumps({"devices": [], "network_summary": {}}), encoding="utf-8")

    adapter = BackendAdapter(
        alerts_path=alerts_path,
        audit_path=tmp_path / "network_audit.json",
        mock_data_path=alerts_path,
        router_client_provider=lambda: [
            {
                "device_ip": "192.168.31.200",
                "mac_address": "aa:bb:cc:dd:ee:20",
                "device_name": "Quiet TV",
                "device_type": "TV",
                "source_list": ["router_client_list"],
                "last_seen": "2026-03-31T10:00:00Z",
            }
        ],
    )

    snapshot = adapter.load_snapshot()

    assert len(snapshot.devices) == 1
    assert snapshot.devices[0].device_name == "Quiet TV"
    assert snapshot.devices[0].confidence == "high"
    assert snapshot.devices[0].active_status == "connected"


def test_backend_adapter_merges_router_arp_and_passive_observations_by_mac(tmp_path: Path) -> None:
    alerts_path = tmp_path / "network_alerts.json"
    alerts_path.write_text(
        json.dumps(
            {
                "devices": [
                    {
                        "device_ip": "192.168.31.154",
                        "hostname": "dan-iphone",
                        "mac_address": "6e:2b:f6:47:be:b6",
                        "services_detected": ["https"],
                        "open_ports": [443],
                        "cves_found": [],
                        "risk_level": "LOW",
                        "reason": "",
                        "last_seen": "2026-03-30T11:00:00Z",
                        "source_list": ["active_arp", "passive_observation"],
                    }
                ],
                "network_summary": {},
            }
        ),
        encoding="utf-8",
    )

    adapter = BackendAdapter(
        alerts_path=alerts_path,
        audit_path=tmp_path / "network_audit.json",
        mock_data_path=alerts_path,
        router_client_provider=lambda: [
            {
                "device_ip": "192.168.31.154",
                "mac_address": "6e:2b:f6:47:be:b6",
                "device_name": "Dan iphone 15",
                "source_list": ["router_client_list"],
                "last_seen": "2026-03-31T10:00:00Z",
            }
        ],
    )

    snapshot = adapter.load_snapshot()
    device = snapshot.devices[0]

    assert len(snapshot.devices) == 1
    assert device.ip_addresses == ["192.168.31.154"]
    assert sorted(device.source_list) == ["active_arp", "passive_observation", "router_client_list"]
    assert device.confidence == "high"


def test_backend_adapter_filters_zero_ip_bootstrap_noise(tmp_path: Path) -> None:
    alerts_path = tmp_path / "network_alerts.json"
    alerts_path.write_text(
        json.dumps(
            {
                "devices": [
                    {
                        "device_ip": "0.0.0.0",
                        "hostname": "Unknown",
                        "mac_address": "Unknown",
                        "services_detected": [],
                        "open_ports": [],
                        "cves_found": [],
                        "risk_level": "LOW",
                        "reason": "",
                        "last_seen": "2026-03-31T10:00:00Z",
                        "source_list": ["router_dhcp_lease"],
                    }
                ],
                "network_summary": {},
            }
        ),
        encoding="utf-8",
    )

    adapter = BackendAdapter(
        alerts_path=alerts_path,
        audit_path=tmp_path / "network_audit.json",
        mock_data_path=alerts_path,
    )

    snapshot = adapter.load_snapshot()

    assert snapshot.devices == []


def test_backend_adapter_filters_standalone_link_local_device_from_default_view(tmp_path: Path) -> None:
    alerts_path = tmp_path / "network_alerts.json"
    alerts_path.write_text(
        json.dumps(
            {
                "devices": [
                    {
                        "device_ip": "fe80::1234",
                        "hostname": "Unknown",
                        "mac_address": "aa:bb:cc:dd:ee:ff",
                        "services_detected": [],
                        "open_ports": [],
                        "cves_found": [],
                        "risk_level": "LOW",
                        "reason": "",
                        "last_seen": "2026-03-31T10:00:00Z",
                        "source_list": ["neighbor_ndp_cache"],
                    }
                ],
                "network_summary": {},
            }
        ),
        encoding="utf-8",
    )

    adapter = BackendAdapter(
        alerts_path=alerts_path,
        audit_path=tmp_path / "network_audit.json",
        mock_data_path=alerts_path,
    )

    snapshot = adapter.load_snapshot()

    assert snapshot.devices == []


def test_backend_adapter_keeps_passive_only_device_with_low_confidence(tmp_path: Path) -> None:
    alerts_path = tmp_path / "network_alerts.json"
    alerts_path.write_text(
        json.dumps(
            {
                "devices": [
                    {
                        "device_ip": "192.168.31.88",
                        "hostname": "smart-speaker",
                        "mac_address": "aa:bb:cc:dd:ee:88",
                        "services_detected": [],
                        "open_ports": [],
                        "cves_found": [],
                        "risk_level": "LOW",
                        "reason": "",
                        "last_seen": "2026-03-31T10:00:00Z",
                        "source_list": ["passive_observation"],
                    }
                ],
                "network_summary": {},
            }
        ),
        encoding="utf-8",
    )

    adapter = BackendAdapter(
        alerts_path=alerts_path,
        audit_path=tmp_path / "network_audit.json",
        mock_data_path=alerts_path,
    )

    snapshot = adapter.load_snapshot()
    device = snapshot.devices[0]

    assert len(snapshot.devices) == 1
    assert device.confidence == "low"
    assert device.active_status == "observed"


def test_backend_adapter_merges_router_node_provenance_for_mesh_devices(tmp_path: Path) -> None:
    alerts_path = tmp_path / "network_alerts.json"
    alerts_path.write_text(json.dumps({"devices": [], "network_summary": {}}), encoding="utf-8")

    adapter = BackendAdapter(
        alerts_path=alerts_path,
        audit_path=tmp_path / "network_audit.json",
        mock_data_path=alerts_path,
        router_client_provider=lambda: [
            {
                "device_ip": "192.168.31.154",
                "mac_address": "6e:2b:f6:47:be:b6",
                "device_name": "Dan iphone 15",
                "device_type": "iPhone",
                "router_node_name": "Main Router",
                "router_nodes": ["Main Router"],
                "connection_type": "wifi",
                "connection_types": ["wifi"],
                "ssid": "Home WiFi",
                "ssids": ["Home WiFi"],
                "source_list": ["router_client_list"],
                "last_seen": "2026-03-31T10:00:00Z",
            },
            {
                "device_ip": "192.168.31.154",
                "mac_address": "6e:2b:f6:47:be:b6",
                "device_name": "Dan iphone 15",
                "device_type": "iPhone",
                "router_node_name": "Mesh Node",
                "router_nodes": ["Mesh Node"],
                "connection_type": "wifi",
                "connection_types": ["wifi"],
                "ssid": "Home WiFi",
                "ssids": ["Home WiFi"],
                "source_list": ["router_client_list"],
                "last_seen": "2026-03-31T10:01:00Z",
            },
        ],
    )

    snapshot = adapter.load_snapshot()
    device = snapshot.devices[0]

    assert snapshot.summary.total_devices == 1
    assert device.router_nodes == ["Main Router", "Mesh Node"]
    assert device.connection_types == ["wifi"]
    assert device.ssids == ["Home WiFi"]


def test_backend_adapter_enriches_manufacturer_and_type_from_vendor_metadata(tmp_path: Path) -> None:
    alerts_path = tmp_path / "network_alerts.json"
    alerts_path.write_text(
        json.dumps(
            {
                "devices": [
                    {
                        "device_ip": "192.168.31.206",
                        "hostname": "Unknown",
                        "mac_address": "20:1f:3b:f1:86:94",
                        "manufacturer": "Google, Inc.",
                        "services_detected": [],
                        "open_ports": [],
                        "cves_found": [],
                        "risk_level": "LOW",
                        "reason": "",
                        "last_seen": "2026-03-31T10:00:00Z",
                        "source_list": ["active_arp_scan"],
                    }
                ],
                "network_summary": {},
            }
        ),
        encoding="utf-8",
    )

    adapter = BackendAdapter(
        alerts_path=alerts_path,
        audit_path=tmp_path / "network_audit.json",
        mock_data_path=alerts_path,
    )

    snapshot = adapter.load_snapshot()
    device = snapshot.devices[0]

    assert device.manufacturer == "Google"
    assert device.device_name == "Google device"
    assert device.device_type == "Google Device"
