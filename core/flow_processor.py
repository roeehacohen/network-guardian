#!/usr/bin/env python3
"""
Processes aggregated network flows to analyze application-layer behavior,
identify vulnerabilities, and detect high-level threats.
"""

from __future__ import annotations

from dataclasses import asdict
import logging
import time
from ipaddress import ip_address
from typing import Any, Dict, List, Optional

from core.active_scanner import ActiveServiceIdentifier
from core.device_tracker import DeviceProfile, DeviceTracker
from integrations.nvd_client import NVDClient
from integrations.threat_intel_client import ThreatIntelClient


class FlowProcessor:
    """
    Analyzes network flows to build a comprehensive understanding of device
    behavior, enrich profiles with service information, and detect threats
    like communication with malicious hosts.
    """

    def __init__(
        self,
        device_tracker: DeviceTracker,
        nvd_client: NVDClient,
        threat_intel_client: ThreatIntelClient,
        active_scanner: ActiveServiceIdentifier,
        logger: Optional[logging.Logger] = None,
    ):
        self.logger = logger or logging.getLogger(__name__)
        self.device_tracker = device_tracker
        self.nvd_client = nvd_client
        self.threat_intel_client = threat_intel_client
        self.active_scanner = active_scanner
        self._cve_cache: Dict[str, List[Dict]] = {}

    def process_flow(self, flow: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Processes a single network flow, updates the relevant device profile,
        and checks for threats.
        """
        alerts = []
        src_ip, dst_ip = flow.get("src_ip"), flow.get("dst_ip")
        if not src_ip:
            return []

        # Identify the device associated with the flow
        profile = self.device_tracker.get_or_create_device(ip=src_ip)
        profile.last_seen = time.time()

        # Check for Threat Intelligence hits on outbound traffic
        if dst_ip:
            try:
                if ip_address(src_ip).is_private and not ip_address(dst_ip).is_private:
                    if self.threat_intel_client.is_malicious(dst_ip):
                        alerts.append({
                            "alert_type": "C2_COMMUNICATION",
                            "device_uid": profile.uid,
                            "source_ip": src_ip,
                            "destination_ip": dst_ip,
                            "reason": "Communication with known malicious host",
                            "timestamp": time.time(),
                        })
            except ValueError:
                pass  # Ignore invalid IP addresses

        # Update profile with port and service info
        if "dst_port" in flow:
            port = flow["dst_port"]
            if port not in profile.open_ports:
                profile.open_ports[port] = {"service": None, "version": None}

        return alerts

    def enrich_profiles(self):
        """
        Performs enrichment on all tracked devices. This is a heavier operation
        that should be run periodically, not on every flow.
        It performs active scanning and CVE lookups.
        """
        self.logger.info("Starting periodic profile enrichment...")
        for profile in self.device_tracker.get_all_profiles():
            self._enrich_single_profile(profile)
        self.logger.info("Profile enrichment complete.")

    def _enrich_single_profile(self, profile: DeviceProfile):
        """Enriches a single device profile with active scan and CVE data."""
        if not profile.ips:
            self.logger.debug("Skipping enrichment for %s because it has no known IPs.", profile.uid)
            return
        primary_ip = sorted(profile.ips)[0]

        # --- Active Service Scanning ---
        for port, port_info in profile.open_ports.items():
            if not isinstance(port_info, dict):
                profile.open_ports[port] = {"service": None, "version": None}
                port_info = profile.open_ports[port]

            inferred_service = self._infer_service_name(port, port_info)
            if inferred_service and not isinstance(port_info.get("service"), str):
                port_info["service"] = inferred_service

            # Only scan if we haven't identified the version yet
            if port_info["version"] is None:
                version = self.active_scanner.identify_service(
                    ip=primary_ip,
                    port=port,
                )
                if version:
                    self.logger.info(
                        "Enriched device %s port %d with version: %s",
                        profile.uid,
                        port,
                        version,
                    )
                    port_info["version"] = version
                    if not port_info.get("service"):
                        port_info["service"] = self._infer_service_from_banner(version)

            lookup_terms = self._build_lookup_terms(port, port_info)
            if not lookup_terms:
                continue

            cves = self._lookup_cves(lookup_terms)
            if cves:
                port_info["cves"] = cves
                port_info["last_enriched_at"] = time.time()

    def _lookup_cves(self, lookup_terms: List[str]) -> List[Dict[str, Any]]:
        """Lookup and cache CVEs for one or more service or version terms."""
        aggregated: list[Dict[str, Any]] = []
        seen_cves: set[str] = set()
        for term in lookup_terms:
            cache_key = term.lower().strip()
            if not cache_key:
                continue
            if cache_key not in self._cve_cache:
                self._cve_cache[cache_key] = [asdict(record) for record in self.nvd_client.lookup(cache_key)]
            for record in self._cve_cache[cache_key]:
                cve_id = record.get("cve_id")
                if not isinstance(cve_id, str) or cve_id in seen_cves:
                    continue
                aggregated.append(record)
                seen_cves.add(cve_id)
        return aggregated

    def _build_lookup_terms(self, port: int, port_info: Dict[str, Any]) -> List[str]:
        """Build normalized NVD lookup terms for one open port."""
        lookup_terms: list[str] = []
        service = port_info.get("service")
        version = port_info.get("version")
        if isinstance(service, str) and service:
            lookup_terms.append(service)
        if isinstance(version, str) and version:
            lookup_terms.append(version)
        if not lookup_terms:
            fallback = self._infer_service_name(port, port_info)
            if fallback:
                lookup_terms.append(fallback)
        return lookup_terms

    def _infer_service_name(self, port: int, port_info: Dict[str, Any]) -> Optional[str]:
        service = port_info.get("service")
        if isinstance(service, str) and service:
            return service
        return DeviceTracker.PORT_SERVICE_HINTS.get(port)

    @staticmethod
    def _infer_service_from_banner(version: str) -> Optional[str]:
        """Extract a service family from one captured version banner."""
        prefix = version.split("/", maxsplit=1)[0].split(" ", maxsplit=1)[0].strip().lower()
        return prefix or None
