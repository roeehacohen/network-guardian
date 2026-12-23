"""Behavior-based threat hunting analyzers."""

from __future__ import annotations

from collections import Counter
import math

from core.base import AbstractAnalyzer
from core.device_tracker import TrackedDevice
from models.entities import Detection, DeviceSnapshot
from utils.config import DetectionConfig


class BehaviorAnalyzer(AbstractAnalyzer):
    """Detect suspicious device behaviors from metadata only."""

    def __init__(self, config: DetectionConfig) -> None:
        self.config = config

    def analyze(self, device: DeviceSnapshot) -> list[Detection]:
        """Analyze snapshot-only device state when tracked history is unavailable."""
        detections: list[Detection] = []
        detections.extend(self._detect_snapshot_connection_volume(device))
        detections.extend(self._detect_snapshot_bandwidth_spike(device))
        detections.extend(self._detect_snapshot_dns_entropy(device))
        return detections

    def analyze_tracked_device(self, tracked: TrackedDevice, *, now: float | None = None) -> list[Detection]:
        tracked.trim(tracked.snapshot.last_seen if now is None else now, self.config)
        detections = self.analyze(tracked.snapshot)
        detections.extend(self._detect_beaconing(tracked))
        detections.extend(self._detect_repeated_dns_failures(tracked))
        return detections

    def _detect_beaconing(self, tracked: TrackedDevice) -> list[Detection]:
        detections: list[Detection] = []
        now = tracked.snapshot.last_seen
        cutoff = now - self.config.beacon_window_seconds
        for destination, timestamps in tracked.destination_timestamps.items():
            recent = [ts for ts in timestamps if ts >= cutoff]
            if len(recent) < self.config.beacon_min_events:
                continue
            intervals = [recent[idx] - recent[idx - 1] for idx in range(1, len(recent))]
            if not intervals:
                continue
            average = sum(intervals) / len(intervals)
            variance = sum((value - average) ** 2 for value in intervals) / len(intervals)
            stddev = math.sqrt(variance)
            if stddev > self.config.beacon_interval_tolerance_seconds:
                continue
            detections.append(
                Detection(
                    detection_type="beaconing",
                    severity="high" if len(recent) >= self.config.beacon_min_events * 2 else "medium",
                    device_ip=tracked.snapshot.ip,
                    description=f"Periodic connections observed to {destination}",
                    confidence=min(0.95, 0.5 + (len(recent) / (self.config.beacon_min_events * 2))),
                    evidence={
                        "destination": destination,
                        "connection_count": len(recent),
                        "average_interval_seconds": round(average, 2),
                        "interval_stddev_seconds": round(stddev, 2),
                    },
                    related_service=self._top_service_hint(tracked.snapshot.services),
                )
            )
        return detections

    def _detect_snapshot_connection_volume(self, device: DeviceSnapshot) -> list[Detection]:
        if device.connection_count < self.config.max_connections_per_device:
            return []
        return [
            Detection(
                detection_type="connection_volume_anomaly",
                severity="high",
                device_ip=device.ip,
                description="Connection count exceeded the configured per-device threshold",
                confidence=0.8,
                evidence={
                    "connection_count": device.connection_count,
                    "max_connections_per_device": self.config.max_connections_per_device,
                },
            )
        ]

    def _detect_snapshot_bandwidth_spike(self, device: DeviceSnapshot) -> list[Detection]:
        if device.total_traffic_bytes < self.config.bandwidth_spike_bytes:
            return []
        return [
            Detection(
                detection_type="bandwidth_anomaly",
                severity="high",
                device_ip=device.ip,
                description="Traffic volume exceeded expected baseline window",
                confidence=0.82,
                evidence={
                    "bytes_in_window": device.total_traffic_bytes,
                    "window_seconds": self.config.bandwidth_window_seconds,
                },
                related_service=self._top_service_hint(device.services),
            )
        ]

    def _detect_snapshot_dns_entropy(self, device: DeviceSnapshot) -> list[Detection]:
        queries = device.dns_queries[-500:]
        if not queries:
            return []
        high_entropy = [query for query in queries if self._entropy(query) >= self.config.dns_entropy_threshold]
        if not high_entropy:
            return []
        return [
            Detection(
                detection_type="suspicious_dns_entropy",
                severity="medium",
                device_ip=device.ip,
                description="High-entropy DNS queries suggest generated or randomized domains",
                confidence=min(0.9, 0.4 + len(high_entropy) / max(10, len(queries))),
                evidence={
                    "sample_queries": high_entropy[:5],
                    "count": len(high_entropy),
                },
                related_service="dns",
            )
        ]

    def _detect_repeated_dns_failures(self, tracked: TrackedDevice) -> list[Detection]:
        now = tracked.snapshot.last_seen
        failure_cutoff = now - self.config.failed_dns_window_seconds
        failed_count = sum(1 for timestamp in tracked.dns_failures if timestamp >= failure_cutoff)
        if failed_count < self.config.failed_dns_threshold:
            return []
        return [
            Detection(
                detection_type="repeated_failed_dns",
                severity="medium",
                device_ip=tracked.snapshot.ip,
                description="Repeated failed DNS lookups exceeded the configured threshold",
                confidence=0.78,
                evidence={
                    "failed_lookup_count": failed_count,
                    "window_seconds": self.config.failed_dns_window_seconds,
                },
                related_service="dns",
            )
        ]

    @staticmethod
    def _entropy(text: str) -> float:
        if not text:
            return 0.0
        counts = Counter(text.lower())
        length = len(text)
        return -sum((count / length) * math.log2(count / length) for count in counts.values())

    @staticmethod
    def _top_service_hint(services: set[str]) -> str | None:
        if not services:
            return None
        return sorted(services)[0]
