from __future__ import annotations

import sys
from pathlib import Path

from scapy.all import ARP, Ether
from scapy.layers.dot11 import Dot11, Dot11Deauth
from scapy.layers.inet6 import ICMPv6ND_NA, ICMPv6NDOptSrcLLAddr, IPv6

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core.device_tracker import DeviceTracker
from core.packet_processor import PacketProcessor


def test_arp_and_ndp_spoofing_share_same_claim_logic() -> None:
    processor = PacketProcessor(DeviceTracker())
    processor._extract_and_validate_mac_ip = lambda _packet: ("192.168.1.25", "aa:bb:cc:dd:ee:01")

    arp_first = Ether(src="aa:bb:cc:dd:ee:01", dst="ff:ff:ff:ff:ff:ff") / ARP()
    arp_second = Ether(src="aa:bb:cc:dd:ee:02", dst="ff:ff:ff:ff:ff:ff") / ARP()

    assert processor._detect_arp_spoofing(arp_first, ts=10.0) == []
    processor._extract_and_validate_mac_ip = lambda _packet: ("192.168.1.25", "aa:bb:cc:dd:ee:02")
    arp_alerts = processor._detect_arp_spoofing(arp_second, ts=20.0)
    assert arp_alerts[0]["alert_type"] == "ARP_SPOOFING"
    assert arp_alerts[0]["original_mac"] == "aa:bb:cc:dd:ee:01"
    assert arp_alerts[0]["conflicting_mac"] == "aa:bb:cc:dd:ee:02"

    ndp_first = (
        Ether(src="aa:bb:cc:dd:ee:11", dst="33:33:00:00:00:01")
        / IPv6(src="fe80::1", dst="ff02::1")
        / ICMPv6ND_NA(tgt="fe80::1234")
        / ICMPv6NDOptSrcLLAddr(lladdr="aa:bb:cc:dd:ee:11")
    )
    ndp_second = (
        Ether(src="aa:bb:cc:dd:ee:12", dst="33:33:00:00:00:01")
        / IPv6(src="fe80::2", dst="ff02::1")
        / ICMPv6ND_NA(tgt="fe80::1234")
        / ICMPv6NDOptSrcLLAddr(lladdr="aa:bb:cc:dd:ee:12")
    )

    processor._extract_and_validate_mac_ip = lambda _packet: ("fe80::1234", "aa:bb:cc:dd:ee:11")
    assert processor._detect_ndp_spoofing(ndp_first, ts=30.0) == []
    processor._extract_and_validate_mac_ip = lambda _packet: ("fe80::1234", "aa:bb:cc:dd:ee:12")
    ndp_alerts = processor._detect_ndp_spoofing(ndp_second, ts=40.0)
    assert ndp_alerts[0]["alert_type"] == "NDP_SPOOFING"
    assert ndp_alerts[0]["original_mac"] == "aa:bb:cc:dd:ee:11"
    assert ndp_alerts[0]["conflicting_mac"] == "aa:bb:cc:dd:ee:12"


def test_deauth_flood_detection_preserves_global_and_per_source_alerts() -> None:
    processor = PacketProcessor(DeviceTracker())

    packet = Dot11(
        addr1="11:22:33:44:55:66",
        addr2="aa:bb:cc:dd:ee:99",
        addr3="11:22:33:44:55:66",
    ) / Dot11Deauth()

    emitted_alerts = []
    for index in range(51):
        emitted_alerts.extend(processor._detect_deauth_flood(packet, ts=float(index)))

    alert_types = {alert["alert_type"] for alert in emitted_alerts}
    assert "GLOBAL_WIFI_DEAUTH_FLOOD" in alert_types
    assert "PER_SOURCE_WIFI_DEAUTH_FLOOD" in alert_types
