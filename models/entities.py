"""Core threat-hunting data models."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional


@dataclass(frozen=True)
class PacketMetadata:
    """Metadata extracted from one observed packet."""

    timestamp: float
    src_ip: Optional[str]
    dst_ip: Optional[str]
    src_port: Optional[int]
    dst_port: Optional[int]
    protocol: str
    size: int
    src_mac: Optional[str] = None
    dst_mac: Optional[str] = None
    dns_query: Optional[str] = None
    dns_response_code: Optional[int] = None
    service_hint: Optional[str] = None


@dataclass
class DeviceSnapshot:
    """Per-device behavioral state used for analysis."""

    ip: str
    mac: Optional[str]
    total_traffic_bytes: int = 0
    connection_count: int = 0
    dns_queries: list[str] = field(default_factory=list)
    services: set[str] = field(default_factory=set)
    first_seen: float = 0.0
    last_seen: float = 0.0
    is_new: bool = False


@dataclass(frozen=True)
class CVERecord:
    """Normalized NVD vulnerability record."""

    cve_id: str
    severity: Optional[str]
    cvss_score: Optional[float]
    description: str
    source: str = "NVD"


@dataclass(frozen=True)
class Detection:
    """One behavioral detection before alerting/correlation."""

    detection_type: str
    severity: str
    device_ip: str
    description: str
    confidence: float
    evidence: dict[str, object]
    related_service: Optional[str] = None


@dataclass(frozen=True)
class Alert:
    """Final structured alert output."""

    type: str
    severity: str
    device: str
    description: str
    related_cves: list[dict[str, object]]
    confidence: float
    timestamp: str
    evidence: dict[str, object]


@dataclass(frozen=True)
class EndpointCapability:
    """One capability reported or expected from a managed endpoint."""

    name: str
    supported: bool = True
    description: str = ""


@dataclass(frozen=True)
class ManagedEndpointStatus:
    """Controller-side view of one managed endpoint and its agent state."""

    device_uid: str
    management_ip: Optional[str] = None
    agent_id: Optional[str] = None
    agent_port: Optional[int] = None
    agent_enabled: bool = False
    agent_last_seen: Optional[str] = None
    agent_version: Optional[str] = None
    os_family: Optional[str] = None
    capabilities: list[EndpointCapability] = field(default_factory=list)


@dataclass(frozen=True)
class RemediationEvidence:
    """Structured evidence attached to a remediation request."""

    summary: str
    artifacts: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class RemediationRequest:
    """Controller-side request for a future endpoint remediation job."""

    action: str
    target_device_uid: str
    reason: str
    parameters: dict[str, Any] = field(default_factory=dict)
    requires_approval: bool = True
    evidence: list[RemediationEvidence] = field(default_factory=list)


@dataclass(frozen=True)
class EndpointJob:
    """Persistent description of one endpoint job owned by the controller."""

    job_id: str
    device_uid: str
    job_type: str
    status: str
    approval_status: str
    requested_by: str
    created_at: str
    updated_at: str
    request_payload: dict[str, Any] = field(default_factory=dict)
    agent_id: Optional[str] = None
    approved_by: Optional[str] = None
    error_message: Optional[str] = None


@dataclass(frozen=True)
class EndpointJobResult:
    """Persistent execution result for one endpoint job."""

    job_id: str
    device_uid: str
    success: bool
    completed_at: str
    output: dict[str, Any] = field(default_factory=dict)
    error_message: Optional[str] = None
