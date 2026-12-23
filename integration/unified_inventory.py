"""Unified hybrid inventory merge helpers for connected-device discovery."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
import ipaddress
from typing import Any, Iterable


CONFIDENCE_HIGH = "high"
CONFIDENCE_MEDIUM = "medium"
CONFIDENCE_LOW = "low"
MERGE_REASON_SAME_MAC = "same_mac"
MERGE_REASON_STRONG_SHARED_IP = "strong_shared_ip"

STRONG_SOURCES = {
    "router_client_list",
    "router_dhcp_lease",
    "router_arp_table",
    "active_arp",
    "active_arp_scan",
    "active_ndp",
}

WEAK_SOURCES = {
    "passive_observation",
    "neighbor_arp_cache",
    "neighbor_ndp_cache",
    "active_ssdp",
    "active_mdns",
}

SOURCE_WEIGHTS: dict[str, int] = {
    "router_client_list": 3,
    "router_dhcp_lease": 2,
    "router_arp_table": 2,
    "active_arp": 2,
    "active_arp_scan": 2,
    "active_ndp": 2,
    "active_ssdp": 1,
    "active_mdns": 1,
    "neighbor_arp_cache": 1,
    "neighbor_ndp_cache": 1,
    "passive_observation": 1,
}

GENERIC_TEXT_VALUES = {"", "unknown", "none", "null", "*", "(incomplete)"}
GENERIC_DEVICE_TYPES = {"device", "unknown", "wired", "wireless", "wifi", "ethernet"}
RISK_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


@dataclass
class UnifiedInventoryRecord:
    """Normalized device observation merged across multiple discovery sources."""

    ip_addresses: set[str] = field(default_factory=set)
    mac_address: str | None = None
    hostname: str | None = None
    device_name: str | None = None
    manufacturer: str | None = None
    device_type: str | None = None
    services_detected: set[str] = field(default_factory=set)
    open_ports: set[int] = field(default_factory=set)
    vulnerabilities: list[dict[str, Any]] = field(default_factory=list)
    risk_level: str = "LOW"
    reason: str = ""
    last_seen: str = "Unknown"
    source_list: set[str] = field(default_factory=set)
    router_nodes: set[str] = field(default_factory=set)
    connection_types: set[str] = field(default_factory=set)
    ssids: set[str] = field(default_factory=set)
    snapshot_is_stale: bool = False
    ip_source_map: dict[str, set[str]] = field(default_factory=dict, repr=False)
    device_uid: str | None = None

    def match_reason(self, other: "UnifiedInventoryRecord") -> str | None:
        """Return the merge reason when two normalized observations can merge."""
        if self.mac_address and other.mac_address and self.mac_address == other.mac_address:
            return MERGE_REASON_SAME_MAC
        if self.mac_address and other.mac_address and self.mac_address != other.mac_address:
            return None

        shared_ips = self.ip_addresses & other.ip_addresses
        if not shared_ips:
            return None
        if self.has_only_weak_sources and other.has_only_weak_sources:
            return None
        if any(self._ip_has_strong_evidence(ip_address) or other._ip_has_strong_evidence(ip_address) for ip_address in shared_ips):
            return MERGE_REASON_STRONG_SHARED_IP
        return None

    def identity_matches(self, other: "UnifiedInventoryRecord") -> bool:
        """Return whether two normalized observations describe the same device."""
        return self.match_reason(other) is not None

    def merge(self, other: "UnifiedInventoryRecord", *, reason: str) -> None:
        """Merge another observation into this record."""
        self._merge_ip_addresses(other, reason=reason)
        self.source_list.update(other.source_list)
        self.router_nodes.update(other.router_nodes)
        self.connection_types.update(other.connection_types)
        self.ssids.update(other.ssids)
        self.services_detected.update(other.services_detected)
        self.open_ports.update(other.open_ports)
        self.vulnerabilities = _merge_vulnerabilities(self.vulnerabilities, other.vulnerabilities)
        self.snapshot_is_stale = self.snapshot_is_stale and other.snapshot_is_stale

        if self.mac_address is None and other.mac_address:
            self.mac_address = other.mac_address
        self.device_uid = self.device_uid or other.device_uid
        self.device_name = _pick_text_value(other.device_name, current=self.device_name, human_only=True)
        self.manufacturer = _pick_manufacturer(other.manufacturer, current=self.manufacturer)
        self.hostname = _pick_text_value(other.hostname, current=self.hostname)
        self.device_type = _pick_device_type(other.device_type, current=self.device_type)
        if _is_newer_timestamp(other.last_seen, self.last_seen):
            self.last_seen = other.last_seen
        if _risk_value(other.risk_level) > _risk_value(self.risk_level):
            self.risk_level = other.risk_level
        if _reason_score(other.reason) > _reason_score(self.reason):
            self.reason = other.reason

    @property
    def has_strong_sources(self) -> bool:
        """Return whether this record includes at least one strong source."""
        return _has_strong_sources(self.source_list)

    @property
    def has_only_weak_sources(self) -> bool:
        """Return whether the record is built only from weak evidence."""
        return bool(self.source_list) and not self.has_strong_sources

    def _ip_has_strong_evidence(self, ip_address: str) -> bool:
        ip_sources = self.ip_source_map.get(ip_address)
        if ip_sources:
            return _has_strong_sources(ip_sources)
        return self.has_strong_sources

    def _merge_ip_addresses(self, other: "UnifiedInventoryRecord", *, reason: str) -> None:
        if reason == MERGE_REASON_SAME_MAC:
            for ip_address, sources in other.ip_source_map.items():
                self._merge_ip_source(ip_address, sources)
            for ip_address in other.ip_addresses:
                self._merge_ip_source(ip_address, other.source_list)
            return

        shared_ips = self.ip_addresses & other.ip_addresses
        for ip_address in shared_ips:
            self._merge_ip_source(ip_address, other.ip_source_map.get(ip_address, other.source_list))

        for ip_address, sources in other.ip_source_map.items():
            if ip_address in shared_ips:
                continue
            if _has_strong_sources(sources):
                self._merge_ip_source(ip_address, sources)

    def _merge_ip_source(self, ip_address: str, sources: set[str]) -> None:
        if not ip_address:
            return
        self.ip_addresses.add(ip_address)
        existing_sources = self.ip_source_map.setdefault(ip_address, set())
        existing_sources.update(source_name for source_name in sources if source_name)

    @property
    def confidence(self) -> str:
        """Return the confidence tier for this merged record."""
        highest_weight = max((SOURCE_WEIGHTS.get(source_name, 1) for source_name in self.source_list), default=1)
        if highest_weight >= 3:
            return CONFIDENCE_HIGH
        if highest_weight >= 2:
            return CONFIDENCE_MEDIUM
        return CONFIDENCE_LOW

    @property
    def active_status(self) -> str:
        """Return the user-facing connected-state label."""
        if self.confidence in {CONFIDENCE_HIGH, CONFIDENCE_MEDIUM}:
            return "connected"
        if self.source_list:
            return "observed"
        return "unknown"

    def to_payload(self) -> dict[str, Any]:
        """Serialize the merged record into the adapter-facing device payload."""
        primary_ip = _pick_primary_ip(self.ip_addresses)
        return {
            "device_uid": self.device_uid,
            "device_ip": primary_ip or "Unknown",
            "ip_addresses": _sort_ip_addresses(self.ip_addresses),
            "mac_address": self.mac_address or "Unknown",
            "hostname": self.hostname or "Unknown",
            "device_name": self.device_name or "Unknown",
            "manufacturer": self.manufacturer or "Unknown",
            "device_type": self.device_type or "Device",
            "services_detected": sorted(self.services_detected),
            "open_ports": sorted(self.open_ports),
            "cves_found": list(self.vulnerabilities),
            "risk_level": self.risk_level,
            "reason": self.reason,
            "last_seen": self.last_seen,
            "source_list": sorted(self.source_list),
            "confidence": self.confidence,
            "active_status": self.active_status,
            "router_nodes": sorted(self.router_nodes),
            "connection_types": sorted(self.connection_types),
            "ssids": sorted(self.ssids),
            "snapshot_is_stale": self.snapshot_is_stale and not self._has_live_presence_source(),
        }

    def _has_live_presence_source(self) -> bool:
        return any(source_name in {"router_client_list", "router_dhcp_lease", "router_arp_table"} for source_name in self.source_list)


def merge_device_inventory(
    *,
    backend_devices: list[dict[str, Any]],
    router_clients: list[dict[str, Any]],
    snapshot_is_stale: bool,
) -> list[dict[str, Any]]:
    """Merge backend and router observations into one hybrid device inventory."""
    merged_records: list[UnifiedInventoryRecord] = []

    for router_client in router_clients:
        record = _normalize_router_client(router_client)
        if record is not None:
            _merge_record(merged_records, record)

    for device in backend_devices:
        record = _normalize_backend_device(device, snapshot_is_stale=snapshot_is_stale)
        if record is not None:
            _merge_record(merged_records, record)

    filtered_records = [record for record in merged_records if _should_include_in_default_view(record)]
    if router_clients:
        filtered_records = [record for record in filtered_records if record.confidence != CONFIDENCE_LOW]
    filtered_records.sort(key=_device_sort_key)
    return [record.to_payload() for record in filtered_records]


def _merge_record(records: list[UnifiedInventoryRecord], incoming: UnifiedInventoryRecord) -> None:
    for record in records:
        merge_reason = record.match_reason(incoming)
        if merge_reason is not None:
            record.merge(incoming, reason=merge_reason)
            return
    records.append(incoming)


def _normalize_backend_device(item: dict[str, Any], *, snapshot_is_stale: bool) -> UnifiedInventoryRecord | None:
    ip_addresses = _normalize_ip_collection(
        item.get("ip_addresses"),
        item.get("device_ip"),
        item.get("ip_address"),
        item.get("ip"),
    )
    mac_address = _normalize_mac(item.get("mac_address") or item.get("mac"))
    source_list = _normalize_source_list(item.get("source_list")) or {"passive_observation"}
    vulnerabilities = [vulnerability for vulnerability in item.get("cves_found", item.get("vulnerabilities", [])) if isinstance(vulnerability, dict)]
    open_ports = {int(port) for port in item.get("open_ports", []) if isinstance(port, int)}
    services = {str(service) for service in item.get("services_detected", item.get("services", [])) if isinstance(service, str) and service}

    if not ip_addresses and mac_address is None:
        return None

    record = UnifiedInventoryRecord(
        device_uid=_normalize_label(item.get("device_uid") or item.get("uid")),
        ip_addresses=ip_addresses,
        mac_address=mac_address,
        hostname=_normalize_label(item.get("hostname")),
        device_name=_first_human_label(
            item.get("device_name"),
            item.get("name"),
            item.get("display_name"),
            item.get("friendly_name"),
            item.get("alias"),
            item.get("label"),
        ),
        manufacturer=_normalize_manufacturer(item.get("manufacturer") or item.get("vendor")),
        device_type=_normalize_device_type(item.get("device_type") or item.get("kind") or item.get("type")),
        services_detected=services,
        open_ports=open_ports,
        vulnerabilities=vulnerabilities,
        risk_level=_normalize_risk_level(item.get("risk_level")),
        reason=_normalize_reason(item.get("reason")),
        last_seen=_normalize_timestamp(item.get("last_seen")),
        source_list=source_list,
        router_nodes=_normalize_string_set(item.get("router_nodes")),
        connection_types=_normalize_string_set(item.get("connection_types")),
        ssids=_normalize_string_set(item.get("ssids")),
        snapshot_is_stale=snapshot_is_stale,
        ip_source_map=_build_ip_source_map(ip_addresses, source_list),
    )
    _apply_ip_alias_guardrails(record)
    return record


def _normalize_router_client(item: dict[str, Any]) -> UnifiedInventoryRecord | None:
    ip_addresses = _normalize_ip_collection(
        item.get("ip_addresses"),
        item.get("device_ip"),
        item.get("ip_address"),
        item.get("ip"),
    )
    mac_address = _normalize_mac(item.get("mac_address") or item.get("mac"))
    if not ip_addresses and mac_address is None:
        return None

    source_list = _normalize_source_list(item.get("source_list")) or {"router_client_list"}
    hostname = _normalize_label(item.get("hostname"))
    device_name = _first_human_label(item.get("device_name"), item.get("name"), item.get("hostname"))
    manufacturer = _normalize_manufacturer(item.get("manufacturer") or item.get("vendor"))
    device_type = _normalize_device_type(item.get("device_type") or item.get("type"))

    record = UnifiedInventoryRecord(
        device_uid=_normalize_label(item.get("device_uid") or item.get("uid")),
        ip_addresses=ip_addresses,
        mac_address=mac_address,
        hostname=hostname,
        device_name=device_name,
        manufacturer=manufacturer,
        device_type=device_type,
        last_seen=_normalize_timestamp(item.get("last_seen")),
        source_list=source_list,
        router_nodes=_normalize_string_set(item.get("router_nodes"), item.get("router_node_name")),
        connection_types=_normalize_string_set(item.get("connection_types"), item.get("connection_type")),
        ssids=_normalize_string_set(item.get("ssids"), item.get("ssid")),
        ip_source_map=_build_ip_source_map(ip_addresses, source_list),
    )
    _apply_ip_alias_guardrails(record)
    return record


def _normalize_ip_collection(*values: Any) -> set[str]:
    ip_addresses: set[str] = set()
    for value in values:
        if isinstance(value, list):
            for item in value:
                normalized_ip = _normalize_ip(item)
                if normalized_ip:
                    ip_addresses.add(normalized_ip)
            continue
        normalized_ip = _normalize_ip(value)
        if normalized_ip:
            ip_addresses.add(normalized_ip)
    return ip_addresses


def _normalize_ip(value: Any) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    stripped = value.split("%", 1)[0].strip()
    try:
        parsed_ip = ipaddress.ip_address(stripped)
    except ValueError:
        return None
    return str(parsed_ip)


def _normalize_mac(value: Any) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    normalized = value.strip().lower()
    return normalized if normalized.count(":") == 5 else None


def _normalize_source_list(value: Any) -> set[str]:
    if not isinstance(value, list):
        return set()
    return {str(item) for item in value if isinstance(item, str) and item}


def _normalize_string_set(*values: Any) -> set[str]:
    normalized_values: set[str] = set()
    for value in values:
        if isinstance(value, list):
            normalized_values.update(
                item.strip()
                for item in value
                if isinstance(item, str) and item.strip() and item.strip().lower() not in GENERIC_TEXT_VALUES
            )
            continue
        if isinstance(value, str) and value.strip() and value.strip().lower() not in GENERIC_TEXT_VALUES:
            normalized_values.add(value.strip())
    return normalized_values


def _build_ip_source_map(ip_addresses: set[str], source_list: set[str]) -> dict[str, set[str]]:
    return {
        ip_address: set(source_list)
        for ip_address in ip_addresses
    }


def _normalize_label(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    normalized = value.strip()
    if normalized.lower() in GENERIC_TEXT_VALUES:
        return None
    try:
        ipaddress.ip_address(normalized)
    except ValueError:
        return normalized
    return None


def _first_human_label(*values: Any) -> str | None:
    for value in values:
        normalized = _normalize_label(value)
        if normalized is not None:
            return normalized
    return None


def _normalize_device_type(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    normalized = value.strip()
    if normalized.lower() in GENERIC_DEVICE_TYPES or normalized.lower() in GENERIC_TEXT_VALUES:
        return None
    return normalized


def _normalize_manufacturer(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    normalized = value.strip()
    if not normalized or normalized.lower() in GENERIC_TEXT_VALUES:
        return None

    lowered = normalized.lower()
    aliases = (
        ("apple", "Apple"),
        ("google", "Google"),
        ("samsung", "Samsung"),
        ("synology", "Synology"),
        ("amazon", "Amazon"),
        ("sonos", "Sonos"),
        ("microsoft", "Microsoft"),
        ("nintendo", "Nintendo"),
        ("sony", "Sony"),
        ("brother", "Brother"),
        ("canon", "Canon"),
        ("hp", "HP"),
        ("epson", "Epson"),
    )
    for token, label in aliases:
        if token in lowered:
            return label
    if "(unknown" in lowered:
        return None
    return normalized


def _normalize_reason(value: Any) -> str:
    return value.strip() if isinstance(value, str) and value.strip() else ""


def _normalize_timestamp(value: Any) -> str:
    return value.strip() if isinstance(value, str) and value.strip() else "Unknown"


def _normalize_risk_level(value: Any) -> str:
    if not isinstance(value, str):
        return "LOW"
    normalized = value.strip().upper()
    return normalized if normalized in RISK_ORDER else "LOW"


def _has_strong_sources(source_names: Iterable[str]) -> bool:
    return any(source_name in STRONG_SOURCES for source_name in source_names)


def _apply_ip_alias_guardrails(record: UnifiedInventoryRecord) -> None:
    if len(record.ip_addresses) <= 1:
        return
    if record.mac_address is not None:
        return
    if not record.has_only_weak_sources:
        return

    primary_ip = _pick_primary_ip(record.ip_addresses)
    if primary_ip is None:
        return
    record.ip_addresses = {primary_ip}
    record.ip_source_map = {
        primary_ip: set(record.ip_source_map.get(primary_ip, record.source_list)),
    }


def _pick_text_value(candidate: str | None, *, current: str | None, human_only: bool = False) -> str | None:
    normalized_candidate = _normalize_label(candidate) if human_only else (candidate.strip() if isinstance(candidate, str) and candidate.strip() else None)
    normalized_current = _normalize_label(current) if human_only else (current.strip() if isinstance(current, str) and current.strip() else None)
    if normalized_candidate and not normalized_current:
        return normalized_candidate
    if normalized_candidate and normalized_current and len(normalized_candidate) > len(normalized_current):
        return normalized_candidate
    return normalized_current


def _pick_device_type(candidate: str | None, *, current: str | None) -> str | None:
    normalized_candidate = _normalize_device_type(candidate)
    normalized_current = _normalize_device_type(current)
    if normalized_candidate and not normalized_current:
        return normalized_candidate
    if normalized_candidate and normalized_current and len(normalized_candidate) > len(normalized_current):
        return normalized_candidate
    return normalized_current


def _pick_manufacturer(candidate: str | None, *, current: str | None) -> str | None:
    normalized_candidate = _normalize_manufacturer(candidate)
    normalized_current = _normalize_manufacturer(current)
    if normalized_candidate and not normalized_current:
        return normalized_candidate
    return normalized_current


def _merge_vulnerabilities(existing: list[dict[str, Any]], incoming: list[dict[str, Any]]) -> list[dict[str, Any]]:
    merged: dict[str, dict[str, Any]] = {}
    for vulnerability in [*existing, *incoming]:
        if not isinstance(vulnerability, dict):
            continue
        key = str(vulnerability.get("cve_id") or vulnerability.get("id") or vulnerability)
        merged[key] = vulnerability
    return list(merged.values())


def _is_newer_timestamp(candidate: str, current: str) -> bool:
    candidate_dt = _parse_timestamp(candidate)
    current_dt = _parse_timestamp(current)
    if candidate_dt is None:
        return False
    if current_dt is None:
        return True
    return candidate_dt > current_dt


def _parse_timestamp(value: str) -> datetime | None:
    if not value or value == "Unknown":
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        # Legacy snapshots used UTC without an explicit offset.
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    except ValueError:
        return None


def _risk_value(level: str) -> int:
    return RISK_ORDER.get(level.upper(), 0)


def _reason_score(value: str) -> tuple[int, int]:
    normalized = value.strip()
    return (1 if normalized else 0, len(normalized))


def _should_include_in_default_view(record: UnifiedInventoryRecord) -> bool:
    if not record.ip_addresses and record.mac_address is None:
        return False
    if _contains_only_zero_ip(record.ip_addresses) and record.mac_address is None:
        return False
    if _is_standalone_link_local_record(record):
        return False
    if _is_incomplete_bootstrap_record(record):
        return False
    return True


def _contains_only_zero_ip(ip_addresses: Iterable[str]) -> bool:
    values = {ip_address for ip_address in ip_addresses if ip_address}
    return bool(values) and values <= {"0.0.0.0"}


def _is_standalone_link_local_record(record: UnifiedInventoryRecord) -> bool:
    if not record.ip_addresses:
        return False
    parsed = [_safe_ip_address(ip_address) for ip_address in record.ip_addresses]
    valid = [item for item in parsed if item is not None]
    if not valid:
        return False
    return all(isinstance(item, ipaddress.IPv6Address) and item.is_link_local for item in valid)


def _is_incomplete_bootstrap_record(record: UnifiedInventoryRecord) -> bool:
    if record.mac_address is None and not record.ip_addresses:
        return True
    if _contains_only_zero_ip(record.ip_addresses):
        return True
    if record.device_name is None and record.hostname is None and record.mac_address is None:
        return True
    return False


def _pick_primary_ip(ip_addresses: Iterable[str]) -> str | None:
    ranked = sorted(ip_addresses, key=_ip_priority, reverse=True)
    return ranked[0] if ranked else None


def _sort_ip_addresses(ip_addresses: Iterable[str]) -> list[str]:
    return sorted(ip_addresses, key=_ip_priority, reverse=True)


def _ip_priority(ip_text: str) -> tuple[int, str]:
    parsed_ip = _safe_ip_address(ip_text)
    if parsed_ip is None:
        return (0, ip_text)
    if parsed_ip.is_link_local:
        return (1, ip_text)
    if isinstance(parsed_ip, ipaddress.IPv4Address):
        if str(parsed_ip) == "0.0.0.0":
            return (-1, ip_text)
        if parsed_ip.is_private:
            return (5, ip_text)
        return (2, ip_text)
    if parsed_ip.is_private:
        return (4, ip_text)
    return (2, ip_text)


def _safe_ip_address(ip_text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(ip_text)
    except ValueError:
        return None


def _device_sort_key(record: UnifiedInventoryRecord) -> tuple[int, int, str]:
    confidence_rank = {
        CONFIDENCE_HIGH: 3,
        CONFIDENCE_MEDIUM: 2,
        CONFIDENCE_LOW: 1,
    }.get(record.confidence, 0)
    identity = record.device_name or record.hostname or _pick_primary_ip(record.ip_addresses) or ""
    return (confidence_rank, _risk_value(record.risk_level), identity.lower())


__all__ = [
    "CONFIDENCE_HIGH",
    "CONFIDENCE_LOW",
    "CONFIDENCE_MEDIUM",
    "UnifiedInventoryRecord",
    "merge_device_inventory",
]
