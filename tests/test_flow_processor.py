from __future__ import annotations

import logging
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core.device_tracker import DeviceTracker
from core.flow_processor import FlowProcessor
from models.entities import CVERecord


class FakeNVDClient:
    def lookup(self, software_name: str):
        if software_name.lower() not in {"https", "nginx/1.24.0"}:
            return []
        return [
            CVERecord(
                cve_id="CVE-2026-0001",
                severity="HIGH",
                cvss_score=8.9,
                description="Example HTTPS vulnerability",
            )
        ]


class FakeThreatIntelClient:
    def __init__(self, malicious_ips: set[str] | None = None) -> None:
        self.malicious_ips = malicious_ips or set()

    def is_malicious(self, ip_address: str) -> bool:
        return ip_address in self.malicious_ips


class FakeActiveScanner:
    def identify_service(self, ip: str, port: int) -> str | None:
        if ip == "192.168.1.20" and port == 443:
            return "nginx/1.24.0"
        return None


def test_flow_processor_enriches_open_ports_with_versions_and_cves() -> None:
    tracker = DeviceTracker()
    profile = tracker.get_or_create_device(ip="192.168.1.20")
    profile.open_ports[443] = {"service": "https", "version": None}

    processor = FlowProcessor(
        device_tracker=tracker,
        nvd_client=FakeNVDClient(),
        threat_intel_client=FakeThreatIntelClient(),
        active_scanner=FakeActiveScanner(),
        logger=logging.getLogger("test"),
    )

    processor._enrich_single_profile(profile)

    port_info = profile.open_ports[443]
    assert port_info["service"] == "https"
    assert port_info["version"] == "nginx/1.24.0"
    assert port_info["cves"][0]["cve_id"] == "CVE-2026-0001"


def test_flow_processor_emits_threat_intel_alerts_for_outbound_hits() -> None:
    tracker = DeviceTracker()
    processor = FlowProcessor(
        device_tracker=tracker,
        nvd_client=FakeNVDClient(),
        threat_intel_client=FakeThreatIntelClient(malicious_ips={"8.8.8.8"}),
        active_scanner=FakeActiveScanner(),
        logger=logging.getLogger("test"),
    )

    alerts = processor.process_flow(
        {
            "src_ip": "192.168.1.20",
            "dst_ip": "8.8.8.8",
            "dst_port": 443,
        }
    )

    assert alerts
    assert alerts[0]["alert_type"] == "C2_COMMUNICATION"
