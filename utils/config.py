"""Configuration models for the advanced threat-hunting pipeline."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
import json
import os


@dataclass(frozen=True)
class NVDConfig:
    """NVD client runtime configuration."""

    base_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    api_key: str | None = None
    cache_path: Path = Path(__file__).resolve().parents[1] / "nvd_cache.json"
    cache_ttl_seconds: int = 6 * 60 * 60
    request_timeout_seconds: int = 10
    max_retries: int = 3
    backoff_seconds: float = 1.0


@dataclass(frozen=True)
class DetectionConfig:
    """Behavioral thresholds for threat hunting."""

    beacon_min_events: int = 8
    beacon_window_seconds: int = 15 * 60
    beacon_interval_tolerance_seconds: int = 10
    bandwidth_spike_bytes: int = 75 * 1024 * 1024
    bandwidth_window_seconds: int = 10 * 60
    dns_entropy_threshold: float = 3.5
    failed_dns_threshold: int = 15
    failed_dns_window_seconds: int = 10 * 60
    suspicious_dns_window_seconds: int = 10 * 60
    max_connections_per_device: int = 5000


@dataclass(frozen=True)
class StorageConfig:
    """Output file configuration."""

    alerts_path: Path = Path(__file__).resolve().parents[1] / "network_alerts.json"


@dataclass(frozen=True)
class MonitoringConfig:
    """Top-level application configuration."""

    internal_networks: tuple[str, ...] = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    trusted_domains: tuple[str, ...] = ()
    trusted_ips: tuple[str, ...] = ()
    packet_store_enabled: bool = False
    nvd: NVDConfig = field(default_factory=NVDConfig)
    detection: DetectionConfig = field(default_factory=DetectionConfig)
    storage: StorageConfig = field(default_factory=StorageConfig)

    @classmethod
    def from_file(cls, path: str | os.PathLike[str]) -> "MonitoringConfig":
        with Path(path).open("r", encoding="utf-8") as handle:
            raw = json.load(handle)
        return cls(
            internal_networks=tuple(raw.get("internal_networks", cls.internal_networks)),
            trusted_domains=tuple(raw.get("trusted_domains", ())),
            trusted_ips=tuple(raw.get("trusted_ips", ())),
            packet_store_enabled=bool(raw.get("packet_store_enabled", False)),
            nvd=_load_nvd_config(raw.get("nvd", {})),
            detection=_load_detection_config(raw.get("detection", {})),
            storage=_load_storage_config(raw.get("storage", {})),
        )


def _load_nvd_config(raw: dict[str, Any]) -> NVDConfig:
    return NVDConfig(
        base_url=raw.get("base_url", NVDConfig.base_url),
        api_key=raw.get("api_key"),
        cache_path=Path(raw.get("cache_path", NVDConfig.cache_path)),
        cache_ttl_seconds=int(raw.get("cache_ttl_seconds", NVDConfig.cache_ttl_seconds)),
        request_timeout_seconds=int(raw.get("request_timeout_seconds", NVDConfig.request_timeout_seconds)),
        max_retries=int(raw.get("max_retries", NVDConfig.max_retries)),
        backoff_seconds=float(raw.get("backoff_seconds", NVDConfig.backoff_seconds)),
    )


def _load_detection_config(raw: dict[str, Any]) -> DetectionConfig:
    return DetectionConfig(
        beacon_min_events=int(raw.get("beacon_min_events", DetectionConfig.beacon_min_events)),
        beacon_window_seconds=int(raw.get("beacon_window_seconds", DetectionConfig.beacon_window_seconds)),
        beacon_interval_tolerance_seconds=int(
            raw.get("beacon_interval_tolerance_seconds", DetectionConfig.beacon_interval_tolerance_seconds)
        ),
        bandwidth_spike_bytes=int(raw.get("bandwidth_spike_bytes", DetectionConfig.bandwidth_spike_bytes)),
        bandwidth_window_seconds=int(raw.get("bandwidth_window_seconds", DetectionConfig.bandwidth_window_seconds)),
        dns_entropy_threshold=float(raw.get("dns_entropy_threshold", DetectionConfig.dns_entropy_threshold)),
        failed_dns_threshold=int(raw.get("failed_dns_threshold", DetectionConfig.failed_dns_threshold)),
        failed_dns_window_seconds=int(
            raw.get("failed_dns_window_seconds", DetectionConfig.failed_dns_window_seconds)
        ),
        suspicious_dns_window_seconds=int(
            raw.get("suspicious_dns_window_seconds", DetectionConfig.suspicious_dns_window_seconds)
        ),
        max_connections_per_device=int(raw.get("max_connections_per_device", DetectionConfig.max_connections_per_device)),
    )


def _load_storage_config(raw: dict[str, Any]) -> StorageConfig:
    return StorageConfig(
        alerts_path=Path(raw.get("alerts_path", StorageConfig.alerts_path)),
    )
