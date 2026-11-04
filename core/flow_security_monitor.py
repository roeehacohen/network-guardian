#!/usr/bin/env python3
"""Flow-based security assessment used by GUI scans and legacy integrations."""

from __future__ import annotations

import logging
import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from ipaddress import ip_address
from pathlib import Path
from typing import Optional

from core.active_scanner import ActiveServiceIdentifier
from integrations.nvd_client import NVDClient
from integrations.threat_intel_client import ThreatIntelClient
from utils.storage import JSONStorage


ATTACK_ID_THREAT_INTEL_HIT = "THREAT_INTEL_HIT"
DEFAULT_ALERTS_PATH = Path(__file__).resolve().parent.parent / "network_alerts.json"


@dataclass
class DeviceSecurityAssessment:
    """Structured per-device vulnerability assessment."""

    device_ip: str
    services_detected: list[str]
    cves_found: list[dict[str, object]]
    cvss_max: float
    risk_level: str
    reason: str
    service_versions: dict[str, str] = field(default_factory=dict)


class ServiceInferenceEngine:
    """Infer likely services from ports and DNS hints."""

    PORT_SERVICE_MAP: dict[int, str] = {
        21: "ftp",
        22: "ssh",
        23: "telnet",
        25: "smtp",
        53: "dns",
        80: "http",
        110: "pop3",
        143: "imap",
        443: "https",
        445: "smb",
        3306: "mysql",
        3389: "rdp",
        5432: "postgresql",
        6379: "redis",
        8080: "http",
        8443: "https",
    }
    DNS_HINTS: dict[str, str] = {
        "nginx": "nginx",
        "apache": "apache",
        "ssh": "ssh",
        "rdp": "rdp",
        "smb": "smb",
        "microsoft": "rdp",
        "postgres": "postgresql",
        "mysql": "mysql",
        "redis": "redis",
    }

    def infer_services(self, flow_data: dict[str, object]) -> list[str]:
        """Infer services from ports, domains, and existing service hints."""
        services: set[str] = set()
        for field_name in ("src_port", "dst_port"):
            port = flow_data.get(field_name)
            if isinstance(port, int):
                service = self.PORT_SERVICE_MAP.get(port)
                if service:
                    services.add(service)

        for field_name in ("dns_query", "domain", "hostname_hint", "service_hint"):
            value = flow_data.get(field_name)
            if not isinstance(value, str):
                continue
            lowered = value.lower()
            for token, service in self.DNS_HINTS.items():
                if token in lowered:
                    services.add(service)
        return sorted(services)


class RiskEngine:
    """Compute device and network risk from CVEs and observed behavior."""

    def assess_device(
        self,
        device_ip: str,
        services: list[str],
        cves: list[dict[str, object]],
        flow_count: int,
        risky_service_hits: int,
    ) -> DeviceSecurityAssessment:
        """Build one per-device security assessment."""
        cvss_values = [float(item["cvss_score"]) for item in cves if isinstance(item.get("cvss_score"), (int, float))]
        cvss_max = max(cvss_values, default=0.0)
        high_or_critical = sum(1 for item in cves if str(item.get("severity", "")).upper() in {"HIGH", "CRITICAL"})
        if cvss_max >= 9.0 or high_or_critical >= 3:
            risk_level = "CRITICAL"
        elif cvss_max >= 7.0 or high_or_critical >= 1 or risky_service_hits >= 5:
            risk_level = "HIGH"
        elif cvss_max >= 4.0 or flow_count >= 10:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"

        reason_parts: list[str] = []
        if services:
            reason_parts.append(f"services={', '.join(services)}")
        if cvss_max:
            reason_parts.append(f"max_cvss={cvss_max:.1f}")
        if high_or_critical:
            reason_parts.append(f"high_or_critical_cves={high_or_critical}")
        if risky_service_hits:
            reason_parts.append(f"repeated_high_risk_service_exposure={risky_service_hits}")
        if not reason_parts:
            reason_parts.append("no known vulnerable services detected")

        return DeviceSecurityAssessment(
            device_ip=device_ip,
            services_detected=services,
            cves_found=cves,
            cvss_max=cvss_max,
            risk_level=risk_level,
            reason="; ".join(reason_parts),
        )

    def assess_network(self, device_assessments: list[DeviceSecurityAssessment]) -> dict[str, object]:
        """Summarize overall network risk from all device assessments."""
        risk_order = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
        overall = "LOW"
        for assessment in device_assessments:
            if risk_order[assessment.risk_level] > risk_order[overall]:
                overall = assessment.risk_level
        vulnerable_devices = [item.device_ip for item in device_assessments if item.cves_found]
        critical_findings = [item.device_ip for item in device_assessments if item.risk_level == "CRITICAL"]
        vulnerable_services = sorted(
            {service for item in device_assessments for service in item.services_detected if item.cves_found}
        )
        score_map = {"LOW": 25, "MEDIUM": 50, "HIGH": 75, "CRITICAL": 95}
        overall_score = 0 if not device_assessments else max(score_map[item.risk_level] for item in device_assessments)
        return {
            "total_devices": len(device_assessments),
            "vulnerable_devices": len(vulnerable_devices),
            "critical_findings": critical_findings,
            "vulnerable_services_detected": vulnerable_services,
            "overall_network_risk": overall,
            "overall_risk_score": overall_score,
            "risky_devices": vulnerable_devices,
        }


class FlowSecurityMonitor:
    """Assess normalized flow data with threat intel and vulnerability enrichment."""

    def __init__(
        self,
        *,
        nvd_client: NVDClient,
        alerts_path: Path = DEFAULT_ALERTS_PATH,
        logger: logging.Logger | None = None,
        active_scan: bool = True,
    ) -> None:
        self.logger = logger or logging.getLogger(__name__)
        self.nvd_client = nvd_client
        self.threat_intel_client = ThreatIntelClient(logger=self.logger)
        self.storage = JSONStorage(alerts_path)
        self.service_inference = ServiceInferenceEngine()
        self.risk_engine = RiskEngine()
        self.active_scanner = ActiveServiceIdentifier(logger=self.logger) if active_scan else None
        self._device_flows: dict[str, list[dict[str, object]]] = defaultdict(list)
        self._device_services: dict[str, set[str]] = defaultdict(set)
        self._device_primary_ips: dict[str, str] = {}
        self._device_ip_aliases: dict[str, set[str]] = defaultdict(set)
        self._device_macs: dict[str, str] = {}
        self._device_hostnames: dict[str, str] = {}
        self._device_manufacturers: dict[str, str] = {}
        self._device_sources: dict[str, set[str]] = defaultdict(set)
        self._device_last_seen: dict[str, float] = {}
        self._device_open_ports: dict[str, set[int]] = defaultdict(set)
        self.threat_intel_alerts: list[dict[str, object]] = []
        self._nvd_cache_storage = JSONStorage(alerts_path.with_name("nvd_cache.json"))
        try:
            cached_data = self._nvd_cache_storage.read()
            self._service_cache = self._normalize_service_cache(cached_data) if isinstance(cached_data, dict) else {}
        except FileNotFoundError:
            self._service_cache: dict[str, list[dict[str, object]]] = {}

    def analyze_flow(self, flow_data: dict[str, object]) -> None:
        """Ingest one normalized flow record for later security assessment."""
        src_ip_str = flow_data.get("src_ip")
        dst_ip_str = flow_data.get("dst_ip")

        if isinstance(src_ip_str, str) and isinstance(dst_ip_str, str):
            try:
                src_ip = ip_address(src_ip_str)
                dst_ip = ip_address(dst_ip_str)
                if src_ip.is_private and not dst_ip.is_private and self.threat_intel_client.is_malicious(dst_ip_str):
                    alert = {
                        "type": "threat_intel_hit",
                        "attack_id": ATTACK_ID_THREAT_INTEL_HIT,
                        "source_ip": src_ip_str,
                        "destination_ip": dst_ip_str,
                        "timestamp": self._iso_timestamp(time.time()),
                        "evidence": f"Device {src_ip_str} communicated with a known malicious IP: {dst_ip_str}",
                    }
                    self.threat_intel_alerts.append(alert)
                    self.logger.warning("THREAT INTEL HIT: %s", alert["evidence"])
            except ValueError:
                self.logger.debug("Invalid IP address in flow: src=%s, dst=%s", src_ip_str, dst_ip_str)

        device_context = self._resolve_device_context(flow_data)
        if device_context is None:
            self.logger.debug("Skipping flow without usable device IP: %s", flow_data)
            return
        device_key, device_ip, device_mac, device_role = device_context
        normalized_flow = dict(flow_data)
        normalized_flow["device_ip"] = device_ip
        normalized_flow["device_role"] = device_role
        if device_mac:
            normalized_flow["device_mac"] = device_mac
        services = self.service_inference.infer_services(flow_data)
        self._device_flows[device_key].append(normalized_flow)
        self._device_services[device_key].update(services)
        self._update_device_context(device_key, device_ip, device_mac, normalized_flow)
        self.logger.debug("Analyzed flow for %s with services=%s", device_ip, services)

    def generate_report(self) -> dict[str, object]:
        """Generate and persist a structured network security assessment."""
        assessments: list[DeviceSecurityAssessment] = []
        report_devices: list[dict[str, object]] = []
        for device_key, flows in self._device_flows.items():
            device_ip = self._device_primary_ips.get(device_key, "Unknown")
            inferred_services = self._device_services.get(device_key, set())
            open_ports = self._device_open_ports.get(device_key, set())

            service_versions: dict[str, str] = {}
            if self.active_scanner:
                for port in open_ports:
                    version = self.active_scanner.identify_service(device_ip, port)
                    if version:
                        service_name = self.service_inference.PORT_SERVICE_MAP.get(port, f"port_{port}")
                        service_versions[service_name] = version
                        self.logger.info("Actively identified %s on %s:%d as %s", service_name, device_ip, port, version)

            cve_lookup_terms = set(inferred_services)
            cve_lookup_terms.update(service_versions.values())

            cves = self._lookup_cves_for_services(list(cve_lookup_terms))
            risky_service_hits = sum(1 for flow in flows if self.service_inference.infer_services(flow))

            assessment = self.risk_engine.assess_device(
                device_ip=device_ip,
                services=sorted(inferred_services),
                cves=cves,
                flow_count=len(flows),
                risky_service_hits=risky_service_hits,
            )
            assessment.service_versions = service_versions
            assessments.append(assessment)
            report_devices.append(
                {
                    "device_ip": device_ip,
                    "hostname": self._device_hostnames.get(device_key, "Unknown"),
                    "mac_address": self._device_macs.get(device_key, "Unknown"),
                    "manufacturer": self._device_manufacturers.get(device_key, "Unknown"),
                    "services_detected": assessment.services_detected,
                    "service_versions": assessment.service_versions,
                    "open_ports": sorted(self._device_open_ports.get(device_key, set())),
                    "cves_found": assessment.cves_found,
                    "cvss_max": assessment.cvss_max,
                    "risk_level": assessment.risk_level,
                    "reason": assessment.reason,
                    "last_seen": self._iso_timestamp(self._device_last_seen.get(device_key)),
                    "ip_addresses": sorted(self._device_ip_aliases.get(device_key, {device_ip})),
                    "source_list": sorted(self._device_sources.get(device_key, set())),
                }
            )

        summary = self.risk_engine.assess_network(assessments)
        report = {
            "devices": report_devices,
            "network_summary": summary,
            "threat_intelligence_alerts": self.threat_intel_alerts,
            "generated_at": self._iso_timestamp(time.time()),
        }
        self.storage.write(report)
        self._nvd_cache_storage.write(self._service_cache)
        return report

    def _update_device_context(
        self,
        device_key: str,
        device_ip: str,
        device_mac: str | None,
        flow_data: dict[str, object],
    ) -> None:
        """Update cached device metadata from one flow record."""
        self._remember_device_ip(device_key, device_ip)
        if device_mac:
            self._device_macs[device_key] = device_mac

        hostname = flow_data.get("hostname") or flow_data.get("hostname_hint")
        if isinstance(hostname, str) and hostname:
            self._device_hostnames[device_key] = hostname
        manufacturer = flow_data.get("manufacturer") or flow_data.get("vendor")
        if isinstance(manufacturer, str) and manufacturer and manufacturer.lower() != "unknown":
            self._device_manufacturers[device_key] = manufacturer

        source_list = flow_data.get("source_list")
        if isinstance(source_list, list):
            for source_name in source_list:
                if isinstance(source_name, str) and source_name:
                    self._device_sources[device_key].add(source_name)

        discovery_source = flow_data.get("discovery_source")
        if isinstance(discovery_source, str) and discovery_source:
            self._device_sources[device_key].add(discovery_source)
        elif not self._device_sources[device_key] and (
            isinstance(flow_data.get("src_ip"), str) or isinstance(flow_data.get("dst_ip"), str)
        ):
            self._device_sources[device_key].add("passive_observation")

        timestamp = flow_data.get("timestamp")
        if isinstance(timestamp, (int, float)):
            self._device_last_seen[device_key] = max(float(timestamp), self._device_last_seen.get(device_key, 0.0))

        for field_name in ("open_port", "observed_port", "src_port", "dst_port"):
            port_value = flow_data.get(field_name)
            if isinstance(port_value, int):
                self._device_open_ports[device_key].add(port_value)

        raw_open_ports = flow_data.get("open_ports")
        if isinstance(raw_open_ports, list):
            for port_value in raw_open_ports:
                if isinstance(port_value, int):
                    self._device_open_ports[device_key].add(port_value)

    def _lookup_cves_for_services(self, services: list[str]) -> list[dict[str, object]]:
        """Resolve and cache CVEs for all provided software or service names."""
        cves: list[dict[str, object]] = []
        for service in services:
            cache_key = service.lower()
            if cache_key not in self._service_cache:
                try:
                    self.logger.info("Performing NVD lookup for: %s", cache_key)
                    records = self.nvd_client.lookup(cache_key)
                except Exception as exc:  # pragma: no cover - defensive runtime protection
                    self.logger.warning("NVD lookup failed for %s: %s", service, exc)
                    records = []
                self._service_cache[cache_key] = [
                    {
                        "cve_id": record.cve_id,
                        "cvss_score": record.cvss_score,
                        "severity": record.severity,
                        "description": record.description,
                    }
                    for record in records
                ]
            cves.extend(self._service_cache[cache_key])
        return cves

    @staticmethod
    def _normalize_service_cache(cached_data: dict[str, object]) -> dict[str, list[dict[str, object]]]:
        """Normalize old and new cache layouts into one consistent structure."""
        normalized: dict[str, list[dict[str, object]]] = {}
        for service, payload in cached_data.items():
            if isinstance(payload, list):
                normalized[service] = [item for item in payload if isinstance(item, dict)]
                continue
            if not isinstance(payload, dict):
                continue
            records = payload.get("records", [])
            if isinstance(records, list):
                normalized[service] = [item for item in records if isinstance(item, dict)]
        return normalized

    def _resolve_device_context(
        self,
        flow_data: dict[str, object],
    ) -> Optional[tuple[str, str, str | None, str]]:
        """Resolve the local device identity represented by one flow."""
        explicit_ip = flow_data.get("device_ip") or flow_data.get("ip")
        if isinstance(explicit_ip, str) and explicit_ip:
            normalized_mac = self._normalize_mac(flow_data.get("mac_address") or flow_data.get("mac"))
            return self._build_device_context(explicit_ip, normalized_mac, role="explicit")

        src_ip = flow_data.get("src_ip")
        dst_ip = flow_data.get("dst_ip")
        src_local = self._is_local_device_ip(src_ip)
        dst_local = self._is_local_device_ip(dst_ip)

        if src_local and not dst_local and isinstance(src_ip, str):
            return self._build_device_context(src_ip, self._normalize_mac(flow_data.get("src_mac")), role="src")
        if dst_local and not src_local and isinstance(dst_ip, str):
            return self._build_device_context(dst_ip, self._normalize_mac(flow_data.get("dst_mac")), role="dst")
        if src_local and dst_local and isinstance(src_ip, str):
            return self._build_device_context(src_ip, self._normalize_mac(flow_data.get("src_mac")), role="src")
        return None

    @staticmethod
    def _build_device_context(
        device_ip: str,
        device_mac: str | None,
        *,
        role: str,
    ) -> tuple[str, str, str | None, str]:
        """Build a stable aggregation key for one device observation."""
        if device_mac:
            return (f"mac:{device_mac}", device_ip, device_mac, role)
        return (f"ip:{device_ip}", device_ip, None, role)

    def _remember_device_ip(self, device_key: str, device_ip: str) -> None:
        """Track all observed IPs for one device and keep the best display address."""
        self._device_ip_aliases[device_key].add(device_ip)
        current_ip = self._device_primary_ips.get(device_key)
        if current_ip is None or self._ip_priority(device_ip) > self._ip_priority(current_ip):
            self._device_primary_ips[device_key] = device_ip

    @staticmethod
    def _ip_priority(ip_text: str) -> int:
        """Rank candidate device IPs so the dashboard shows the best local address."""
        try:
            parsed_ip = ip_address(ip_text)
        except ValueError:
            return 0

        if parsed_ip.version == 4 and parsed_ip.is_private:
            return 4
        if parsed_ip.version == 6 and parsed_ip.is_private:
            return 3
        if parsed_ip.version == 6 and parsed_ip.is_link_local:
            return 2
        return 1

    @staticmethod
    def _is_local_device_ip(value: object) -> bool:
        """Return whether an IP should be treated as a local endpoint device."""
        if not isinstance(value, str) or not value:
            return False
        try:
            parsed_ip = ip_address(value)
        except ValueError:
            return False

        if parsed_ip.version == 4:
            return parsed_ip.is_private
        return parsed_ip.is_private or parsed_ip.is_link_local

    @staticmethod
    def _normalize_mac(value: object) -> str | None:
        """Normalize a MAC address to lowercase or return None."""
        if isinstance(value, str) and value:
            return value.lower()
        return None

    @staticmethod
    def _iso_timestamp(timestamp: float | None) -> str:
        """Serialize timestamps to a stable UTC string."""
        if not timestamp:
            return "Unknown"
        return datetime.fromtimestamp(timestamp, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


__all__ = [
    "ATTACK_ID_THREAT_INTEL_HIT",
    "DEFAULT_ALERTS_PATH",
    "DeviceSecurityAssessment",
    "FlowSecurityMonitor",
    "RiskEngine",
    "ServiceInferenceEngine",
]
