from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest
from scapy.all import ARP, DNS, DNSQR, Ether, IP, UDP


MODULE_DIR = Path(__file__).resolve().parents[1]
MODULE_PATH = MODULE_DIR / "sniffer_logic.py"


class FakeClock:
    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.now = start
        self.monotonic_now = start

    def time(self) -> float:
        return self.now

    def monotonic(self) -> float:
        return self.monotonic_now

    def advance(self, seconds: float) -> None:
        self.now += seconds
        self.monotonic_now += seconds


class BrokenDnsPacket:
    def haslayer(self, layer: object) -> bool:
        return layer is DNS

    def __getitem__(self, layer: object) -> object:
        raise ValueError("broken dns layer")

    def __len__(self) -> int:
        return 64


@pytest.fixture
def sniffer_logic(monkeypatch: pytest.MonkeyPatch):
    sys.path.insert(0, str(MODULE_DIR))
    spec = importlib.util.spec_from_file_location("network_guardian_sniffer_logic", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    monkeypatch.delenv(module.WIFI_L2_DETECTION_ENV, raising=False)
    monkeypatch.delenv(module.WIFI_L2_INTERFACE_ENV, raising=False)
    monkeypatch.delenv(module.AUTHORIZED_WIFI_MACS_ENV, raising=False)
    return module


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch, sniffer_logic):
    fake = FakeClock()
    monkeypatch.setattr(sniffer_logic.time, "time", fake.time)
    monkeypatch.setattr(sniffer_logic.time, "monotonic", fake.monotonic)
    monkeypatch.setattr(sniffer_logic.time, "sleep", lambda _seconds: None)
    return fake


@pytest.fixture
def guardian(tmp_path: Path, sniffer_logic, clock):
    return sniffer_logic.NetworkGuardian(tmp_path / "network_audit.json")


def build_arp_packet(ip_text: str, mac_text: str):
    return Ether(src=mac_text, dst="ff:ff:ff:ff:ff:ff") / ARP(
        psrc=ip_text,
        pdst="192.168.1.1",
        hwsrc=mac_text,
    )


def build_dns_packet(src_ip: str, domain: str):
    return (
        Ether(src="aa:bb:cc:dd:ee:01", dst="ff:ff:ff:ff:ff:ff")
        / IP(src=src_ip, dst="8.8.8.8")
        / UDP(sport=53000, dport=53)
        / DNS(qr=0, qd=DNSQR(qname=domain))
    )


@pytest.mark.parametrize(
    ("packet_factory", "expected_ip", "expected_domain"),
    [
        (lambda: build_dns_packet("192.168.1.20", "example.com"), "192.168.1.20", "example.com"),
    ],
)
def test_dns_query_extraction_logs_expected_fields(
    guardian,
    clock: FakeClock,
    packet_factory,
    expected_ip: str,
    expected_domain: str,
):
    guardian.handle_packet(packet_factory())

    assert guardian.dns_queries
    assert guardian.dns_queries[-1] == {"ip": expected_ip, "domain": expected_domain}
    assert guardian.global_dns_event_count == 1


def test_device_discovery_tracks_new_device_and_suppresses_duplicate_replays(guardian, clock: FakeClock):
    packet = build_arp_packet("192.168.1.10", "aa:bb:cc:dd:ee:10")

    guardian.handle_packet(packet)
    clock.advance(1)
    guardian.handle_packet(packet)

    assert len(guardian.known_devices) == 1
    assert len(guardian.new_devices) == 1
    assert guardian.new_devices[0]["ip"] == "192.168.1.10"
    assert guardian.new_devices[0]["mac"] == "aa:bb:cc:dd:ee:10"


def test_bandwidth_spike_detection_uses_windowed_counter(monkeypatch: pytest.MonkeyPatch, guardian, sniffer_logic):
    monkeypatch.setattr(sniffer_logic, "BANDWIDTH_SPIKE_BYTES", 100)
    packet = build_dns_packet("192.168.1.30", "big-upload.example")
    packet.wirelen = 128

    guardian.handle_packet(packet)

    assert guardian.bandwidth_alerts
    alert = guardian.bandwidth_alerts[-1]
    assert alert["ip"] == "192.168.1.30"
    assert alert["bytes"] >= 128
    assert alert["window_seconds"] == sniffer_logic.WINDOW_SECONDS


def test_json_output_contains_required_schema_fields(guardian, clock: FakeClock):
    guardian.handle_packet(build_arp_packet("192.168.1.40", "aa:bb:cc:dd:ee:40"))
    clock.advance(1)
    guardian.handle_packet(build_dns_packet("192.168.1.40", "schema.example"))
    guardian.shutdown()

    payload = json.loads(guardian.audit_path.read_text(encoding="utf-8"))

    assert {
        "timestamp",
        "new_devices",
        "new_device_bursts",
        "dns_queries",
        "bandwidth_alerts",
        "out_of_country_alerts",
        "suspicion_alerts",
        "security_events",
    }.issubset(payload)
    assert {"ip", "mac", "name", "kind"}.issubset(payload["new_devices"][0])
    assert {"ip", "domain"}.issubset(payload["dns_queries"][0])


def test_invalid_dns_packet_is_handled_without_crashing(guardian):
    guardian.handle_packet(BrokenDnsPacket())

    assert list(guardian.dns_queries) == []
    assert guardian.global_dns_event_count == 0


def test_permission_error_path_exits_cleanly(monkeypatch: pytest.MonkeyPatch, sniffer_logic):
    monkeypatch.setattr(sniffer_logic.os, "geteuid", lambda: 1000)

    with pytest.raises(SystemExit) as exc_info:
        sniffer_logic.ensure_root()

    assert exc_info.value.code == 1


def test_dns_tracking_is_globally_bounded(monkeypatch: pytest.MonkeyPatch, guardian, sniffer_logic, clock: FakeClock):
    monkeypatch.setattr(sniffer_logic, "DNS_TRACKED_EVENT_LIMIT", 5)

    for index in range(8):
        guardian.handle_packet(build_dns_packet(f"192.168.1.{50 + index}", f"host-{index}.example"))
        clock.advance(1)

    assert guardian.global_dns_event_count == 5
    assert sum(len(window) for window in guardian.device_dns_window.values()) == 5


def test_write_json_deduplicates_existing_duplicate_new_device_entries(guardian):
    duplicate = {"ip": "192.168.1.60", "mac": "aa:bb:cc:dd:ee:60", "name": None, "kind": None}
    guardian.new_devices.append(duplicate.copy())
    guardian.new_devices.append(duplicate.copy())

    guardian.shutdown()
    payload = json.loads(guardian.audit_path.read_text(encoding="utf-8"))

    assert len(payload["new_devices"]) == 1
    assert payload["new_devices"][0]["ip"] == "192.168.1.60"
