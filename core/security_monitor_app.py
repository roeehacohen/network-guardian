"""Main OOP orchestrator for advanced threat hunting."""

from __future__ import annotations

from core.alert_manager import AlertManager
from core.base import AbstractPacketSource, AbstractVulnerabilityClient
from core.device_tracker import DeviceTracker
from detection.behavior_analyzer import BehaviorAnalyzer
from detection.vulnerability_correlator import VulnerabilityCorrelator
from models.entities import Alert
from utils.config import MonitoringConfig


class SecurityMonitor:
    """Coordinate packet capture, behavior analysis, enrichment, and alerting."""

    def __init__(
        self,
        *,
        config: MonitoringConfig,
        packet_source: AbstractPacketSource,
        device_tracker: DeviceTracker,
        analyzer: BehaviorAnalyzer,
        vulnerability_client: AbstractVulnerabilityClient,
        correlator: VulnerabilityCorrelator,
        alert_manager: AlertManager,
    ) -> None:
        self.config = config
        self.packet_source = packet_source
        self.device_tracker = device_tracker
        self.analyzer = analyzer
        self.vulnerability_client = vulnerability_client
        self.correlator = correlator
        self.alert_manager = alert_manager

    def run_once(self) -> list[Alert]:
        for metadata in self.packet_source.sniff():
            self.device_tracker.update(metadata)

        alerts: list[Alert] = []
        for tracked in self.device_tracker.snapshots():
            detections = self.analyzer.analyze_tracked_device(tracked)
            if not detections:
                continue
            cves_by_service = self._lookup_cves_for_device(tracked.snapshot.services)
            correlated = self.correlator.correlate(detections, cves_by_service)
            for detection, related_cves, confidence in correlated:
                alerts.append(self.alert_manager.build_alert(detection, related_cves, confidence))

        self.alert_manager.emit(alerts)
        return alerts

    def _lookup_cves_for_device(self, services: set[str]) -> dict[str, list]:
        cves_by_service: dict[str, list] = {}
        for service in sorted(services):
            cves_by_service[service.lower()] = self.vulnerability_client.lookup(service)
        return cves_by_service
