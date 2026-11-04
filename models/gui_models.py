"""GUI-facing data models for the network security dashboard."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class VulnerabilityView:
    """One vulnerability shown in the GUI."""

    cve_id: str
    severity: str
    cvss_score: float
    description: str


@dataclass(frozen=True)
class DeviceView:
    """One device row and detail view in the GUI."""

    ip_address: str
    ip_addresses: list[str]
    hostname: str
    mac_address: str
    services: list[str]
    open_ports: list[int]
    vulnerabilities: list[VulnerabilityView]
    risk_level: str
    last_seen: str
    reason: str = ""
    device_uid: str = ""
    primary_identifier: str = ""
    device_name: str = ""
    manufacturer: str = ""
    device_type: str = "Device"
    last_seen_display: str = "Unknown"
    exposure_summary: str = ""
    exposure_hint: str = ""
    source_list: list[str] = field(default_factory=list)
    confidence: str = "low"
    active_status: str = "unknown"
    router_nodes: list[str] = field(default_factory=list)
    connection_types: list[str] = field(default_factory=list)
    ssids: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class NetworkSummaryView:
    """Summary metrics shown in the dashboard header."""

    total_devices: int
    vulnerable_devices: int
    overall_risk_level: str
    overall_risk_score: int
    critical_findings: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class SecuritySnapshotView:
    """Top-level GUI snapshot."""

    summary: NetworkSummaryView
    devices: list[DeviceView]
    source_label: str
    captured_at: str = "Unknown"
    captured_at_display: str = "Unknown"
    age_seconds: int | None = None
    is_stale: bool = False
