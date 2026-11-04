from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core.device_tracker import DeviceTracker  # noqa: E402
from integration.unified_inventory import merge_device_inventory  # noqa: E402


def test_same_mac_merge_keeps_valid_aliases() -> None:
    devices = merge_device_inventory(
        backend_devices=[
            {
                "device_ip": "192.168.31.10",
                "mac_address": "aa:bb:cc:dd:ee:10",
                "hostname": "iphone.local",
                "source_list": ["active_arp_scan"],
            }
        ],
        router_clients=[
            {
                "device_ip": "192.168.31.11",
                "mac_address": "aa:bb:cc:dd:ee:10",
                "device_name": "Dan iphone 15",
                "source_list": ["router_client_list"],
            }
        ],
        snapshot_is_stale=False,
    )

    assert len(devices) == 1
    assert set(devices[0]["ip_addresses"]) == {"192.168.31.10", "192.168.31.11"}
    assert sorted(devices[0]["source_list"]) == ["active_arp_scan", "router_client_list"]


def test_weak_source_shared_ip_does_not_over_merge() -> None:
    devices = merge_device_inventory(
        backend_devices=[
            {
                "device_ip": "192.168.31.50",
                "hostname": "alpha.local",
                "source_list": ["passive_observation"],
            },
            {
                "device_ip": "192.168.31.50",
                "hostname": "beta.local",
                "source_list": ["active_mdns"],
            },
        ],
        router_clients=[],
        snapshot_is_stale=False,
    )

    assert len(devices) == 2
    assert {device["hostname"] for device in devices} == {"alpha.local", "beta.local"}


def test_weak_source_alias_guardrail_prevents_unrelated_ip_buildup() -> None:
    devices = merge_device_inventory(
        backend_devices=[
            {
                "ip_addresses": ["192.168.31.60", "192.168.31.61", "192.168.31.62"],
                "hostname": "mystery.local",
                "source_list": ["neighbor_ndp_cache"],
            }
        ],
        router_clients=[],
        snapshot_is_stale=False,
    )

    assert len(devices) == 1
    assert len(devices[0]["ip_addresses"]) == 1
    assert devices[0]["ip_addresses"][0] in {"192.168.31.60", "192.168.31.61", "192.168.31.62"}


def test_router_inventory_merges_backend_findings_without_absorbing_weak_aliases() -> None:
    devices = merge_device_inventory(
        backend_devices=[
            {
                "ip_addresses": ["10.0.0.9", "192.168.31.200"],
                "hostname": "tv.local",
                "risk_level": "HIGH",
                "cves_found": [{"cve_id": "CVE-2026-1111", "severity": "HIGH"}],
                "source_list": ["passive_observation"],
            }
        ],
        router_clients=[
            {
                "device_ip": "192.168.31.200",
                "device_name": "Living Room TV",
                "source_list": ["router_client_list"],
            }
        ],
        snapshot_is_stale=False,
    )

    assert len(devices) == 1
    assert devices[0]["ip_addresses"] == ["192.168.31.200"]
    assert devices[0]["device_name"] == "Living Room TV"
    assert devices[0]["cves_found"] == [{"cve_id": "CVE-2026-1111", "severity": "HIGH"}]
    assert sorted(devices[0]["source_list"]) == ["passive_observation", "router_client_list"]


def test_device_tracker_does_not_merge_conflicting_mac_profiles_on_ip_reuse() -> None:
    tracker = DeviceTracker(("192.168.31.0/24",))

    first = tracker.get_or_create_device(mac="aa:bb:cc:dd:ee:10", ip="192.168.31.20", hostname="alpha")
    second = tracker.get_or_create_device(mac="aa:bb:cc:dd:ee:20", ip="192.168.31.20", hostname="beta")

    assert first.uid != second.uid
    assert first.macs == {"aa:bb:cc:dd:ee:10"}
    assert second.macs == {"aa:bb:cc:dd:ee:20"}
    assert "192.168.31.20" not in first.ips
    assert second.ips == {"192.168.31.20"}
    assert tracker.get_profile_by_ip("192.168.31.20") is second
