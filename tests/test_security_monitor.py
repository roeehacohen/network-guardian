#!/usr/bin/env python3
"""Deterministic offline tests for the security monitoring layer."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

from scapy.all import ARP, Ether
from scapy.layers.dot11 import Dot11, Dot11Auth, Dot11Deauth

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from models.entities import CVERecord
from core.flow_security_monitor import FlowSecurityMonitor
from security_monitor import NetworkSecurityManager, SecurityMonitor


class FakeNVDClient:
    def __init__(self, mapping):
        self.mapping = mapping

    def lookup(self, software_name: str):
        return list(self.mapping.get(software_name.lower(), []))


class SecurityMonitorTests(unittest.TestCase):
    def test_legacy_security_monitor_wraps_flow_monitor(self) -> None:
        monitor = SecurityMonitor(
            nvd_client=FakeNVDClient({}),
            alerts_path=Path(__file__).resolve().parent / "tmp-network-alerts.json",
            active_scan=False,
        )
        try:
            self.assertIsInstance(monitor, FlowSecurityMonitor)
        finally:
            (Path(__file__).resolve().parent / "tmp-network-alerts.json").unlink(missing_ok=True)
            (Path(__file__).resolve().parent / "nvd_cache.json").unlink(missing_ok=True)

    def test_vulnerability_assessment_report_generation(self) -> None:
        temp_alerts = Path(__file__).resolve().parent / "tmp-network-alerts.json"
        try:
            monitor = SecurityMonitor(
                nvd_client=FakeNVDClient(
                    {
                        "https": [
                            CVERecord(
                                cve_id="CVE-2025-9999",
                                severity="HIGH",
                                cvss_score=8.8,
                                description="Test HTTPS CVE",
                            )
                        ]
                    }
                ),
                alerts_path=temp_alerts,
            )
            monitor.analyze_flow(
                {
                    "src_ip": "192.168.1.70",
                    "dst_ip": "8.8.8.8",
                    "src_port": 50000,
                    "dst_port": 443,
                    "protocol": "TCP",
                    "dns_query": "api.example.com",
                }
            )
            report = monitor.generate_report()

            self.assertEqual(report["devices"][0]["device_ip"], "192.168.1.70")
            self.assertIn("https", report["devices"][0]["services_detected"])
            self.assertEqual(report["devices"][0]["risk_level"], "HIGH")
            self.assertEqual(report["network_summary"]["overall_network_risk"], "HIGH")
            self.assertTrue(temp_alerts.exists())
        finally:
            temp_alerts.unlink(missing_ok=True)
            (Path(__file__).resolve().parent / "nvd_cache.json").unlink(missing_ok=True)

    def test_inbound_external_flow_is_attributed_to_local_device(self) -> None:
        temp_alerts = Path(__file__).resolve().parent / "tmp-network-alerts.json"
        try:
            monitor = SecurityMonitor(
                nvd_client=FakeNVDClient({}),
                alerts_path=temp_alerts,
                active_scan=False,
            )
            monitor.analyze_flow(
                {
                    "src_ip": "149.154.166.110",
                    "dst_ip": "192.168.1.70",
                    "src_port": 443,
                    "dst_port": 52344,
                    "src_mac": "44:f7:70:b6:e6:d4",
                    "dst_mac": "aa:bb:cc:dd:ee:01",
                    "timestamp": 10.0,
                }
            )

            report = monitor.generate_report()

            self.assertEqual(len(report["devices"]), 1)
            self.assertEqual(report["devices"][0]["device_ip"], "192.168.1.70")
            self.assertEqual(report["devices"][0]["mac_address"], "aa:bb:cc:dd:ee:01")
        finally:
            temp_alerts.unlink(missing_ok=True)
            (Path(__file__).resolve().parent / "nvd_cache.json").unlink(missing_ok=True)

    def test_same_mac_is_merged_across_ipv4_and_ipv6_observations(self) -> None:
        temp_alerts = Path(__file__).resolve().parent / "tmp-network-alerts.json"
        try:
            monitor = SecurityMonitor(
                nvd_client=FakeNVDClient({}),
                alerts_path=temp_alerts,
                active_scan=False,
            )
            monitor.analyze_flow(
                {
                    "device_ip": "192.168.1.70",
                    "mac_address": "aa:bb:cc:dd:ee:01",
                    "timestamp": 10.0,
                }
            )
            monitor.analyze_flow(
                {
                    "src_ip": "fe80::1234",
                    "dst_ip": "2001:4860:4860::8888",
                    "src_mac": "aa:bb:cc:dd:ee:01",
                    "dst_mac": "44:f7:70:b6:e6:d4",
                    "timestamp": 20.0,
                }
            )

            report = monitor.generate_report()

            self.assertEqual(len(report["devices"]), 1)
            self.assertEqual(report["devices"][0]["device_ip"], "192.168.1.70")
            self.assertCountEqual(report["devices"][0]["ip_addresses"], ["192.168.1.70", "fe80::1234"])
        finally:
            temp_alerts.unlink(missing_ok=True)
            (Path(__file__).resolve().parent / "nvd_cache.json").unlink(missing_ok=True)

    def test_arp_identity_churn_detection(self) -> None:
        manager = NetworkSecurityManager()

        packets = [
            Ether(src="aa:bb:cc:dd:ee:01", dst="ff:ff:ff:ff:ff:ff") / ARP(psrc="192.168.1.60", hwsrc="aa:bb:cc:dd:ee:01"),
            Ether(src="aa:bb:cc:dd:ee:02", dst="ff:ff:ff:ff:ff:ff") / ARP(psrc="192.168.1.60", hwsrc="aa:bb:cc:dd:ee:02"),
            Ether(src="aa:bb:cc:dd:ee:03", dst="ff:ff:ff:ff:ff:ff") / ARP(psrc="192.168.1.60", hwsrc="aa:bb:cc:dd:ee:03"),
        ]

        self.assertEqual(manager.observe_packet(packets[0], ts_monotonic=10.0), [])
        self.assertEqual(manager.observe_packet(packets[1], ts_monotonic=200.0), [])
        events = manager.observe_packet(packets[2], ts_monotonic=400.0)

        churn_events = [event for event in events if event.get("type") == "arp_identity_churn_suspected"]
        self.assertEqual(len(churn_events), 1)
        self.assertEqual(churn_events[0]["attack_id"], "ARP_IDENTITY_CHURN")
        self.assertEqual(churn_events[0]["ip"], "192.168.1.60")
        self.assertEqual(churn_events[0]["count"], 3)

    def test_arp_conflict_detection(self) -> None:
        manager = NetworkSecurityManager()

        first = Ether(src="aa:bb:cc:dd:ee:01", dst="ff:ff:ff:ff:ff:ff") / ARP(
            psrc="192.168.1.50",
            hwsrc="aa:bb:cc:dd:ee:01",
        )
        second = Ether(src="aa:bb:cc:dd:ee:02", dst="ff:ff:ff:ff:ff:ff") / ARP(
            psrc="192.168.1.50",
            hwsrc="aa:bb:cc:dd:ee:02",
        )

        self.assertEqual(manager.observe_packet(first, ts_monotonic=10.0), [])
        events = manager.observe_packet(second, ts_monotonic=20.0)

        arp_events = [event for event in events if event.get("type") == "arp_spoofing_suspected"]
        self.assertEqual(len(arp_events), 1)
        self.assertEqual(arp_events[0]["attack_id"], "ARP_SPOOFING")
        self.assertEqual(arp_events[0]["ip"], "192.168.1.50")
        self.assertEqual(arp_events[0]["previous_mac"], "aa:bb:cc:dd:ee:01")
        self.assertEqual(arp_events[0]["mac"], "aa:bb:cc:dd:ee:02")

    def test_wifi_deauth_flood_detection(self) -> None:
        manager = NetworkSecurityManager(
            enable_wifi_l2_detection=True,
            capture_ready=True,
            authorized_macs=[],
        )

        last_events = []
        for index in range(11):
            packet = Dot11(addr1="11:22:33:44:55:66", addr2="aa:bb:cc:dd:ee:99", addr3="11:22:33:44:55:66") / Dot11Deauth()
            last_events = manager.observe_packet(packet, ts_monotonic=50.0 + index)

        deauth_events = [event for event in last_events if event.get("type") == "wifi_deauth_flood_suspected"]
        self.assertEqual(len(deauth_events), 1)
        self.assertEqual(deauth_events[0]["attack_id"], "WIFI_DEAUTH_FLOOD")
        self.assertEqual(deauth_events[0]["mac"], "aa:bb:cc:dd:ee:99")
        self.assertGreater(deauth_events[0]["count"], 10)

    def test_wifi_bruteforce_detection(self) -> None:
        manager = NetworkSecurityManager(
            enable_wifi_l2_detection=True,
            capture_ready=True,
            authorized_macs=[],
        )
        attacker_mac = "aa:bb:cc:dd:ee:ff"

        last_events = []
        for index in range(11):
            packet = Dot11(addr1="11:22:33:44:55:66", addr2=attacker_mac, addr3="11:22:33:44:55:66") / Dot11Auth()
            last_events = manager.observe_packet(packet, ts_monotonic=100.0 + index)

        brute_force_events = [event for event in last_events if event.get("type") == "wifi_bruteforce_suspected"]
        self.assertEqual(len(brute_force_events), 1)
        self.assertEqual(brute_force_events[0]["attack_id"], "WIFI_BRUTEFORCE")
        self.assertEqual(brute_force_events[0]["mac"], attacker_mac)
        self.assertGreater(brute_force_events[0]["count"], 10)


if __name__ == "__main__":
    unittest.main()
