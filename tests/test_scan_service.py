from __future__ import annotations

from pathlib import Path
from subprocess import CompletedProcess
import sys

from scapy.all import ARP, Ether

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from integration import scan_service  # noqa: E402


def test_scan_target_specs_prefer_local_interface_targets(monkeypatch) -> None:
    monkeypatch.setattr(
        scan_service,
        "_local_interface_targets",
        lambda: [
            scan_service.ScanTarget(cidr="192.168.31.0/24", interface_name="en0"),
            scan_service.ScanTarget(cidr="10.0.0.0/24", interface_name="en7"),
        ],
    )
    monkeypatch.setattr(scan_service, "_route_cidrs", lambda: ["172.17.0.0/16"])
    monkeypatch.setattr(scan_service, "_local_ipv4", lambda: "192.168.31.10")

    targets = scan_service._scan_target_specs({"192.168.31.25"})

    assert targets == [
        scan_service.ScanTarget(cidr="192.168.31.0/24", interface_name="en0"),
        scan_service.ScanTarget(cidr="10.0.0.0/24", interface_name="en7"),
    ]
    assert scan_service._scan_targets({"192.168.31.25"}) == ["192.168.31.0/24", "10.0.0.0/24"]


def test_scan_target_specs_prefer_local_and_observed_networks_before_route_hosts(monkeypatch) -> None:
    monkeypatch.setattr(scan_service, "_local_interface_targets", lambda: [])
    monkeypatch.setattr(
        scan_service,
        "_route_cidrs",
        lambda: ["10.0.0.0/24", "192.168.31.0/24"],
    )
    monkeypatch.setattr(scan_service, "_local_ipv4", lambda: "192.168.31.156")

    targets = scan_service._scan_target_specs({"192.168.31.159"})

    assert targets[0] == scan_service.ScanTarget(cidr="192.168.31.0/24")
    assert targets[1] == scan_service.ScanTarget(cidr="10.0.0.0/24")


def test_route_cidrs_normalizes_private_host_routes(monkeypatch) -> None:
    monkeypatch.setattr(
        scan_service.conf,
        "route",
        type(
            "RouteTable",
            (),
            {
                "routes": [
                    (0x7F000000, 0xFFFFFF00, None, None, "127.0.0.1"),
                    (0xC0A81F01, 0xFFFFFFFF, None, None, "192.168.31.1"),
                    (0xC0A81F00, 0xFFFFFF00, None, None, "192.168.31.156"),
                ]
            },
        )(),
    )

    assert scan_service._route_cidrs() == ["192.168.31.0/24"]


def test_load_neighbor_cache_discoveries_filters_virtual_and_out_of_scope_entries(monkeypatch) -> None:
    def fake_run(command: list[str], *, capture_output: bool, text: bool, check: bool) -> CompletedProcess[str]:
        assert capture_output is True
        assert text is True
        assert check is False
        if command == ["arp", "-an"]:
            return CompletedProcess(
                args=command,
                returncode=0,
                stdout=(
                    "? (192.168.31.10) at aa:bb:cc:dd:ee:10 on en0 ifscope [ethernet]\n"
                    "? (192.168.31.11) at aa:bb:cc:dd:ee:11 on utun3 ifscope [ethernet]\n"
                    "? (10.0.0.5) at aa:bb:cc:dd:ee:12 on en0 ifscope [ethernet]\n"
                    "? (192.168.31.99) at (incomplete) on en0 ifscope [ethernet]\n"
                ),
                stderr="",
            )
        return CompletedProcess(
            args=command,
            returncode=0,
            stdout="192.168.31.12 dev en0 lladdr aa:bb:cc:dd:ee:12 REACHABLE\n",
            stderr="",
        )

    monkeypatch.setattr(scan_service.subprocess, "run", fake_run)

    discoveries = scan_service._load_neighbor_cache_discoveries(
        [scan_service.ScanTarget(cidr="192.168.31.0/24", interface_name="en0")]
    )

    assert discoveries == [
        {
            "device_ip": "192.168.31.10",
            "mac_address": "aa:bb:cc:dd:ee:10",
            "source_list": ["neighbor_arp_cache"],
            "discovery_source": "neighbor_arp_cache",
        },
        {
            "device_ip": "192.168.31.12",
            "mac_address": "aa:bb:cc:dd:ee:12",
            "source_list": ["neighbor_arp_cache"],
            "discovery_source": "neighbor_arp_cache",
        },
    ]


def test_run_active_discovery_merges_arp_and_neighbor_cache(monkeypatch) -> None:
    monkeypatch.setattr(
        scan_service,
        "_scan_target_specs",
        lambda _observed_internal_ips: [scan_service.ScanTarget(cidr="192.168.31.0/24", interface_name="en0")],
    )
    monkeypatch.setattr(scan_service, "_scan_target_batches", lambda _cidr: [["192.168.31.10", "192.168.31.20"]])
    monkeypatch.setattr(
        scan_service,
        "_load_neighbor_cache_discoveries",
        lambda _scan_targets: [
            {
                "device_ip": "192.168.31.20",
                "mac_address": "aa:bb:cc:dd:ee:20",
                "source_list": ["neighbor_arp_cache"],
                "discovery_source": "neighbor_arp_cache",
            },
            {
                "device_ip": "192.168.31.10",
                "mac_address": "aa:bb:cc:dd:ee:10",
                "source_list": ["neighbor_arp_cache"],
                "discovery_source": "neighbor_arp_cache",
            },
        ],
    )
    monkeypatch.setattr(scan_service, "_load_service_discoveries", lambda _scan_targets: [])
    monkeypatch.setattr(scan_service, "_load_arp_scan_discoveries", lambda _scan_targets: [])
    monkeypatch.setattr(
        scan_service.socket,
        "gethostbyaddr",
        lambda ip_text: ("printer.local", [], [ip_text]) if ip_text == "192.168.31.10" else (_ for _ in ()).throw(OSError()),
    )

    def fake_srp(packet, **kwargs):
        assert kwargs["iface"] == "en0"
        assert kwargs["timeout"] == scan_service.ACTIVE_SCAN_TIMEOUT_SECONDS
        assert kwargs["verbose"] is False
        assert packet[ARP].pdst == ["192.168.31.10", "192.168.31.20"]
        return (
            [
                (None, Ether() / ARP(psrc="192.168.31.10", hwsrc="aa:bb:cc:dd:ee:10")),
            ],
            [],
        )

    monkeypatch.setattr(scan_service, "srp", fake_srp)

    discoveries = scan_service._run_active_discovery(set())

    assert discoveries == [
        {
            "device_ip": "192.168.31.10",
            "mac_address": "aa:bb:cc:dd:ee:10",
            "hostname": "printer.local",
            "source_list": ["active_arp", "neighbor_arp_cache"],
            "discovery_source": "active_arp",
        },
        {
            "device_ip": "192.168.31.20",
            "mac_address": "aa:bb:cc:dd:ee:20",
            "source_list": ["neighbor_arp_cache"],
            "discovery_source": "neighbor_arp_cache",
        },
    ]


def test_run_active_discovery_enriches_hostnames_via_reverse_lookup(monkeypatch) -> None:
    monkeypatch.setattr(
        scan_service,
        "_scan_target_specs",
        lambda _observed_internal_ips: [scan_service.ScanTarget(cidr="192.168.31.0/24", interface_name="en0")],
    )
    monkeypatch.setattr(scan_service, "_scan_target_batches", lambda _cidr: [["192.168.31.10"]])
    monkeypatch.setattr(scan_service, "_load_neighbor_cache_discoveries", lambda _scan_targets: [])
    monkeypatch.setattr(scan_service, "_load_service_discoveries", lambda _scan_targets: [])
    monkeypatch.setattr(scan_service, "_load_arp_scan_discoveries", lambda _scan_targets: [])
    monkeypatch.setattr(
        scan_service.socket,
        "gethostbyaddr",
        lambda ip_text: ("office-printer.local", ["printer.local"], [ip_text]),
    )

    def fake_srp(packet, **kwargs):
        assert kwargs["iface"] == "en0"
        assert packet[ARP].pdst == ["192.168.31.10"]
        return (
            [
                (None, Ether() / ARP(psrc="192.168.31.10", hwsrc="aa:bb:cc:dd:ee:10")),
            ],
            [],
        )

    monkeypatch.setattr(scan_service, "srp", fake_srp)

    discoveries = scan_service._run_active_discovery(set())

    assert discoveries == [
        {
            "device_ip": "192.168.31.10",
            "mac_address": "aa:bb:cc:dd:ee:10",
            "hostname": "office-printer.local",
            "source_list": ["active_arp"],
            "discovery_source": "active_arp",
        }
    ]


def test_parse_neighbor_cache_output_parses_ipv6_ndp_entries() -> None:
    discoveries = scan_service._parse_neighbor_cache_output(
        "fe80::1234%en0 aa:bb:cc:dd:ee:ff en0 permanent R\n"
    )

    assert discoveries == [
        {
            "device_ip": "fe80::1234",
            "mac_address": "aa:bb:cc:dd:ee:ff",
            "interface_name": "en0",
            "discovery_source": "neighbor_ndp_cache",
        }
    ]


def test_load_service_discoveries_collects_ssdp_and_mdns_responders(monkeypatch) -> None:
    monkeypatch.setattr(scan_service, "_probe_ssdp", lambda *, local_ip: ["192.168.31.40"] if local_ip == "192.168.31.2" else [])
    monkeypatch.setattr(scan_service, "_probe_mdns", lambda *, local_ip: ["192.168.31.41"] if local_ip == "192.168.31.2" else [])

    discoveries = scan_service._load_service_discoveries(
        [scan_service.ScanTarget(cidr="192.168.31.0/24", interface_name="en0", local_ip="192.168.31.2")]
    )

    assert discoveries == [
        {
            "device_ip": "192.168.31.40",
            "mac_address": "Unknown",
            "source_list": ["active_ssdp"],
            "discovery_source": "active_ssdp",
        },
        {
            "device_ip": "192.168.31.41",
            "mac_address": "Unknown",
            "source_list": ["active_mdns"],
            "discovery_source": "active_mdns",
        },
    ]


def test_run_snapshot_scan_forwards_discovery_hostname_to_monitor(monkeypatch, tmp_path: Path) -> None:
    analyze_calls: list[dict[str, object]] = []

    class FakeMonitor:
        def __init__(self, **kwargs) -> None:
            del kwargs

        def analyze_flow(self, payload: dict[str, object]) -> None:
            analyze_calls.append(payload)

        def generate_report(self) -> dict[str, object]:
            return {"devices": [], "network_summary": {}}

    class FakeSniffer:
        def __init__(self, sniff_timeout: int) -> None:
            del sniff_timeout

        def sniff(self) -> list[object]:
            return []

    monkeypatch.setattr(scan_service, "FlowSecurityMonitor", FakeMonitor)
    monkeypatch.setattr(scan_service, "PacketSniffer", FakeSniffer)
    monkeypatch.setattr(
        scan_service,
        "_run_active_discovery",
        lambda _observed_internal_ips: [
            {
                "device_ip": "192.168.31.80",
                "mac_address": "aa:bb:cc:dd:ee:80",
                "hostname": "office-speaker.local",
                "source_list": ["active_mdns"],
                "discovery_source": "active_mdns",
            }
        ],
    )

    report, packet_count, discovered_count = scan_service.run_snapshot_scan(tmp_path)

    assert report == {"devices": [], "network_summary": {}}
    assert packet_count == 0
    assert discovered_count == 1
    assert analyze_calls == [
        {
            "device_ip": "192.168.31.80",
            "mac_address": "aa:bb:cc:dd:ee:80",
            "timestamp": analyze_calls[0]["timestamp"],
            "source_list": ["active_mdns"],
            "discovery_source": "active_mdns",
            "manufacturer": None,
            "hostname": "office-speaker.local",
        }
    ]


def test_load_arp_scan_discoveries_uses_optional_binary(monkeypatch) -> None:
    monkeypatch.setattr(scan_service.shutil, "which", lambda name: "/usr/local/bin/arp-scan" if name == "arp-scan" else None)

    def fake_run(command: list[str], *, capture_output: bool, text: bool, check: bool) -> CompletedProcess[str]:
        assert command == [
            "/usr/local/bin/arp-scan",
            "--plain",
            "--interface",
            "en0",
            "192.168.31.0/24",
        ]
        assert capture_output is True
        assert text is True
        assert check is False
        return CompletedProcess(
            args=command,
            returncode=0,
            stdout="192.168.31.50  aa:bb:cc:dd:ee:50  Example Vendor\n",
            stderr="",
        )

    monkeypatch.setattr(scan_service.subprocess, "run", fake_run)

    discoveries = scan_service._load_arp_scan_discoveries(
        [scan_service.ScanTarget(cidr="192.168.31.0/24", interface_name="en0", local_ip="192.168.31.2")]
    )

    assert discoveries == [
        {
            "device_ip": "192.168.31.50",
            "mac_address": "aa:bb:cc:dd:ee:50",
            "source_list": ["active_arp_scan"],
            "discovery_source": "active_arp_scan",
            "manufacturer": "Example Vendor",
        }
    ]


def test_load_arp_scan_discoveries_retries_without_interface(monkeypatch) -> None:
    monkeypatch.setattr(scan_service.shutil, "which", lambda name: "/usr/local/bin/arp-scan" if name == "arp-scan" else None)

    calls: list[list[str]] = []

    def fake_run(command: list[str], *, capture_output: bool, text: bool, check: bool) -> CompletedProcess[str]:
        calls.append(command)
        assert capture_output is True
        assert text is True
        assert check is False
        if "--interface" in command:
            return CompletedProcess(args=command, returncode=1, stdout="", stderr="interface failed")
        return CompletedProcess(
            args=command,
            returncode=0,
            stdout="192.168.31.51  aa:bb:cc:dd:ee:51  Samsung Electronics Co.,Ltd\n",
            stderr="",
        )

    monkeypatch.setattr(scan_service.subprocess, "run", fake_run)

    discoveries = scan_service._load_arp_scan_discoveries(
        [scan_service.ScanTarget(cidr="192.168.31.0/24", interface_name="en0", local_ip="192.168.31.2")]
    )

    assert calls == [
        ["/usr/local/bin/arp-scan", "--plain", "--interface", "en0", "192.168.31.0/24"],
        ["/usr/local/bin/arp-scan", "--plain", "192.168.31.0/24"],
    ]
    assert discoveries == [
        {
            "device_ip": "192.168.31.51",
            "mac_address": "aa:bb:cc:dd:ee:51",
            "source_list": ["active_arp_scan"],
            "discovery_source": "active_arp_scan",
            "manufacturer": "Samsung Electronics Co.,Ltd",
        }
    ]
