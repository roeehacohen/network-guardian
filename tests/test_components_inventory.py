"""Boundary conditions for mixed router and cached inventory observations."""

from __future__ import annotations

from integration.unified_inventory import UnifiedInventoryRecord, merge_device_inventory


def test_link_local_address_does_not_displace_routable_ipv6():
    (device,) = merge_device_inventory(
        router_clients=[
            {
                "ip_addresses": ["fe80::2%en0", "2606:4700:4700::1111"],
                "hostname": "workstation",
            }
        ],
        backend_devices=[],
        snapshot_is_stale=False,
    )
    assert device["device_ip"] == "2606:4700:4700::1111"


def test_mixed_observations_fill_gaps_and_preserve_strong_aliases():
    router = {
        "device_ip": "192.168.1.5",
        "hostname": "tv",
        "manufacturer": "(unknown vendor)",
        "last_seen": "invalid",
    }
    backend = [
        {
            "ip_addresses": ["192.168.1.5", "192.168.1.6"],
            "mac": "02:00:00:00:00:01",
            "name": "Living room TV",
            "type": "TV",
            "source_list": ["active_arp"],
            "last_seen": "2026-01-01T01:00:00Z",
            "vendor": "Example vendor",
            "cves_found": [{"id": "fixture"}],
        },
        {
            "device_ip": "192.168.1.6",
            "mac": "02:00:00:00:00:01",
            "device_type": "Smart TV",
            "last_seen": "2026-01-01T01:00:00+02:00",
            "cves_found": [{"id": "fixture"}, None],
        },
    ]
    (device,) = merge_device_inventory(
        router_clients=[router], backend_devices=backend, snapshot_is_stale=True
    )
    assert set(device["ip_addresses"]) == {"192.168.1.5", "192.168.1.6"}
    assert device["mac_address"] == "02:00:00:00:00:01"
    assert device["manufacturer"] == "Example vendor"
    assert device["device_name"] == "Living room TV"
    assert device["device_type"] == "Smart TV"
    assert device["last_seen"] == "2026-01-01T01:00:00Z"
    assert device["cves_found"] == [{"id": "fixture"}]
    assert not device["snapshot_is_stale"]


def test_invalid_address_and_bootstrap_filter_preserves_mac_only_device():
    (device,) = merge_device_inventory(
        backend_devices=[
            {"device_ip": "invalid", "mac": "missing"},
            {"device_ip": "0.0.0.0"},
            {"device_ip": "192.168.1.5", "hostname": "192.168.1.5"},
            {"device_ip": "0.0.0.0", "mac": "02:00:00:00:00:01"},
        ],
        router_clients=[{}, {"mac": "02:00:00:00:00:02"}],
        snapshot_is_stale=False,
    )
    assert device["mac_address"] == "02:00:00:00:00:02"
    assert device["device_ip"] == "Unknown"


def test_use_private_ipv4_over_other_addresses():
    (device,) = merge_device_inventory(
        backend_devices=[],
        router_clients=[
            {
                "ip_addresses": ["0.0.0.0", "1.1.1.1", "fd00::2", "192.168.1.5"],
                "mac": "02:00:00:00:00:03",
            }
        ],
        snapshot_is_stale=False,
    )
    assert device["device_ip"] == "192.168.1.5"
    assert device["ip_addresses"][-1] == "0.0.0.0"


def test_identity_requires_strong_evidence_for_the_specific_shared_address():
    shared = "192.168.1.1"
    first = UnifiedInventoryRecord(ip_addresses={shared}, source_list={"active_arp"})
    other = UnifiedInventoryRecord(ip_addresses={shared}, source_list={"active_mdns"})
    assert first.identity_matches(other)
    first.ip_source_map = {shared: {"active_mdns"}}
    assert not first.identity_matches(other)
    assert not first.identity_matches(
        UnifiedInventoryRecord(ip_addresses={"192.168.1.2"})
    )
    assert UnifiedInventoryRecord().active_status == "unknown"
