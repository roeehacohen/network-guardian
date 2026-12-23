"""Main OOP orchestrator for advanced threat hunting."""

from __future__ import annotations

import time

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
        self.device_tracker.packet_store_enabled = config.packet_store_enabled
        self.device_tracker.connection_window_seconds = config.detection.beacon_window_seconds
        self._last_cycle = time.monotonic()
        self._event_time = 0.0
        self.analyzer = analyzer
        self.vulnerability_client = vulnerability_client
        self.correlator = correlator
        self.alert_manager = alert_manager

    def run_once(self) -> list[Alert]:
        batch = self.packet_source.sniff()
        now = time.monotonic()
        latest = 0.0
        for metadata in batch:
            latest = max(latest, metadata.timestamp)
            self.device_tracker.update(metadata)

        self._event_time = (
            max(self._event_time, latest) if latest else self._event_time + now - self._last_cycle
        )
        self._last_cycle = now
        alerts: list[Alert] = []
        for tracked in self.device_tracker.snapshots():
            if not tracked.updated:
                tracked.trim(self._event_time, self.config.detection)
                continue
            detections = self.analyzer.analyze_tracked_device(tracked, now=self._event_time)
            if not detections:
                continue
            cves_by_service = self._lookup_cves_for_device(tracked.snapshot.services)
            correlated = self.correlator.correlate(detections, cves_by_service)
            for detection, related_cves, confidence in correlated:
                alerts.append(self.alert_manager.build_alert(detection, related_cves, confidence))

        self.alert_manager.emit(alerts)
        for tracked in self.device_tracker.snapshots():
            tracked.updated = False
        return alerts

    def _lookup_cves_for_device(self, services: set[str]) -> dict[str, list]:
        cves_by_service: dict[str, list] = {}
        for service in sorted(services):
            cves_by_service[service.lower()] = self.vulnerability_client.lookup(service)
        return cves_by_service
