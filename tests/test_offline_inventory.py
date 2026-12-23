"""Local inventory normalization with synthetic metadata and offline adapters."""

from __future__ import annotations

from contextlib import nullcontext
from socket import inet_aton, inet_ntoa
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from integration import scan_service as service
from models.entities import PacketMetadata

LOCAL = "192.168.5.3"
MAC = "02:00:00:00:00:03"


def test_hostname_alias_has_same_normalization_as_primary(monkeypatch):
    monkeypatch.setattr(
        service.socket,
        "gethostbyaddr",
        lambda ip: (ip, ["unknown", " lab.test. "], [ip]),
    )
    entries = [{"device_ip": LOCAL}, {"device_ip": LOCAL}, {"hostname": "unchanged"}]
    service._enrich_discovery_hostnames(entries)
    assert [entry["hostname"] for entry in entries] == [
        "lab.test",
        "lab.test",
        "unchanged",
    ]
    assert service._reverse_lookup_hostname("invalid") is None


def test_snapshot_integrates_bounded_packet_and_inventory_sources_without_network(
    tmp_path, monkeypatch
):
    sample = PacketMetadata(
        10, LOCAL, "8.8.8.8", 52005, 443, "TCP", 123, src_mac=MAC, service_hint="https"
    )
    monkeypatch.setattr(service.PacketSniffer, "sniff", lambda self: [sample])
    monkeypatch.setattr(
        service,
        "_run_active_discovery",
        lambda observed: [
            {
                "device_ip": ip,
                "mac_address": MAC,
                "hostname": "lab.test",
                "source_list": ["active_arp"],
            }
            for ip in observed
        ],
    )
    monkeypatch.setattr(
        "core.flow_security_monitor.ThreatIntelClient",
        lambda **kwargs: SimpleNamespace(is_malicious=lambda _: False),
    )
    monkeypatch.setattr(
        "core.flow_security_monitor.ActiveServiceIdentifier", lambda **kwargs: None
    )
    monkeypatch.setattr(service.NVDClient, "lookup", lambda self, term: [])
    report, packets, devices = service.run_snapshot_scan(tmp_path)
    assert (packets, devices) == (1, 1)
    (merged,) = report["devices"]
    assert merged["device_ip"] == LOCAL
    assert merged["hostname"] == "lab.test"
    assert set(merged["source_list"]) == {"active_arp", "passive_observation"}


def test_inventory_metadata_merges_idempotently():
    records = {}
    for value in (None, "", "%bad", "bad", "8.8.8.8"):
        service._record_discovery(
            records, device_ip=value, mac_address=None, discovery_source="ignored"
        )
        assert not service._is_private_ipv4(value)
    assert records == {}
    for source in ("first", "second", "second"):
        service._record_discovery(
            records,
            device_ip=LOCAL,
            mac_address=MAC,
            discovery_source=source,
            manufacturer="DeviceCo" if source == "second" else "Unknown",
            hostname="lab.test." if source == "second" else "unknown",
        )
    (row,) = records.values()
    assert row["source_list"] == ["first", "second"]
    assert row["hostname"] == "lab.test" and row["manufacturer"] == "DeviceCo"
    assert service._normalize_mac("unknown") is None


@pytest.mark.parametrize(
    ("ip", "iface", "expected"),
    [
        ("bad", "en0", False),
        ("8.8.8.8", "en0", False),
        ("2001:4860:4860::8888", "en0", False),
        ("fd00::1", "en0", True),
        ("192.168.5.4", "en1", False),
    ],
)
def test_inventory_scope_filters_invalid_and_other_interface_rows(ip, iface, expected):
    assert (
        service._matches_scan_targets(
            device_ip=ip, interface_name=iface, networks=[], expected_interfaces={"en0"}
        )
        is expected
    )


def test_text_parsers_ignore_blank_lines_unknown_rows_and_unusable_networks():
    assert not service._scan_target_networks([service.ScanTarget("bad")])
    assert not service._parse_neighbor_cache_output("\nunsupported\n")
    (row,) = service._parse_arp_scan_output(f"\nHeader\n{LOCAL} {MAC}\n")
    assert row["manufacturer"] == "Unknown" and row["device_ip"] == LOCAL


def test_optional_helpers_can_be_missing_or_unavailable(tmp_path, monkeypatch):
    def missing(*args, **kwargs):
        raise FileNotFoundError("fixture")

    placeholder = tmp_path / "unavailable"
    monkeypatch.setattr(service.shutil, "which", lambda name: None)
    monkeypatch.setattr(service, "ARP_SCAN_BINARY_CANDIDATES", [str(placeholder)])
    monkeypatch.setattr(service.subprocess, "run", missing)
    entries = [service.ScanTarget("192.168.5.0/24")]
    assert not service._load_arp_scan_discoveries(entries)
    placeholder.touch()
    assert not service._load_arp_scan_discoveries(entries)
    assert not service._load_neighbor_cache_discoveries(entries)
    monkeypatch.setattr(
        service.subprocess, "run", lambda *args, **kwargs: SimpleNamespace(returncode=1)
    )
    assert not service._load_neighbor_cache_discoveries(entries)


def test_missing_platform_capabilities_and_malformed_routes(monkeypatch):
    def unavailable(*args):
        raise OSError("unavailable")

    monkeypatch.delenv(service.ACTIVE_SCAN_CIDRS_ENV, raising=False)
    monkeypatch.setattr(service, "fcntl", None)
    monkeypatch.setattr(service, "get_if_addr", unavailable)
    routes = [
        (),
        (0, 0, None, None, ""),
        (-1, 0, None, None, LOCAL),
        (0xC0A80500, 0xFFFFFF00, None, None, LOCAL),
    ]
    monkeypatch.setattr(
        service,
        "conf",
        SimpleNamespace(route=SimpleNamespace(routes=routes), iface=None),
    )
    assert service._local_interface_targets() == []
    assert service._local_ipv4() is None
    assert service._route_cidrs() == ["192.168.5.0/24"]
    assert service._scan_targets({LOCAL}) == ["192.168.5.0/24"]


def test_configuration_discards_invalid_entries_and_bounds_batches(monkeypatch):
    monkeypatch.setenv(service.ACTIVE_SCAN_CIDRS_ENV, "bad, 192.168.5.0/24, fd00::/64")
    (configured,) = service._scan_targets(set())
    assert configured == "192.168.5.0/24"
    monkeypatch.setattr(service, "ACTIVE_SCAN_MAX_HOSTS", 2)
    assert len(service._scan_target_batches(configured)[0]) == 2
    assert not service._scan_target_batches("fd00::/64")


def test_local_interface_rows_are_filtered_and_deduplicated(monkeypatch):
    import struct

    packed_values = iter(
        [
            "missing",
            LOCAL,
            "255.0.255.0",
            "8.8.8.8",
            "255.255.255.0",
            LOCAL,
            "255.255.255.0",
            "192.168.5.4",
            "255.255.255.0",
        ]
    )

    def read_field(*args):
        value = next(packed_values)
        if value == "missing":
            raise OSError("missing")
        return bytes(20) + inet_aton(value)

    offline = SimpleNamespace(
        socket=lambda *args: nullcontext(SimpleNamespace(fileno=lambda: -1)),
        AF_INET=2,
        SOCK_DGRAM=2,
        inet_ntoa=inet_ntoa,
        if_nameindex=lambda: enumerate(
            ["lo", "missing", "bad", "public", "lan", "duplicate"]
        ),
    )
    monkeypatch.setattr(service, "struct", struct)
    monkeypatch.setattr(service, "socket", offline)
    monkeypatch.setattr(service, "fcntl", SimpleNamespace(ioctl=read_field))
    assert service._local_interface_targets() == [
        service.ScanTarget("192.168.5.0/24", "lan", LOCAL)
    ]


def test_unavailable_services_return_partial_local_results(monkeypatch):
    udp = MagicMock()
    first, second = MagicMock(), MagicMock()
    first.__enter__.return_value.recvfrom.side_effect = [
        (b"", None),
        (b"", (LOCAL, 1)),
        (b"", (LOCAL, 1)),
        (b"", ("unknown", 1)),
        TimeoutError(),
    ]
    second.__enter__.return_value.recvfrom.side_effect = OSError("closed")
    udp.side_effect = [first, second, OSError("absent"), OSError("absent")]
    monkeypatch.setattr(service, "get_if_addr", lambda iface: LOCAL)
    monkeypatch.setattr(service.socket, "socket", udp)
    (row,) = service._load_service_discoveries([])
    assert row["device_ip"] == LOCAL and row["mac_address"] == "Unknown"
    assert not service._load_service_discoveries([])


def test_inventory_combines_labels_without_overwriting_existing_names(monkeypatch):
    monkeypatch.setattr(
        service, "_scan_target_specs", lambda _: [service.ScanTarget("192.168.5.0/30")]
    )
    monkeypatch.setattr(
        service,
        "srp",
        lambda *a, **kw: ([(None, SimpleNamespace(haslayer=lambda _: False))], []),
    )
    monkeypatch.setattr(service, "_load_neighbor_cache_discoveries", lambda _: [])
    monkeypatch.setattr(
        service,
        "_load_arp_scan_discoveries",
        lambda _: [
            {"device_ip": LOCAL, "mac_address": MAC, "manufacturer": "Test vendor"}
        ],
    )
    monkeypatch.setattr(
        service,
        "_load_service_discoveries",
        lambda _: [
            {"device_ip": LOCAL, "mac_address": MAC, "hostname": "first.test."},
            {"device_ip": LOCAL, "mac_address": MAC, "hostname": "second.test."},
            {"device_ip": "192.168.5.2", "hostname": "third.test."},
        ],
    )
    monkeypatch.setattr(
        service.socket, "gethostbyaddr", lambda ip: pytest.fail("unexpected lookup")
    )
    first, second = service._run_active_discovery(set())
    assert first["manufacturer"] == "Test vendor" and first["hostname"] == "first.test"
    assert second["hostname"] == "third.test"
