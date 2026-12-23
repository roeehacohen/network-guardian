"""Adapter layer between GUI and backend security outputs."""

from __future__ import annotations

from datetime import UTC, datetime
import ipaddress
from pathlib import Path
import re
import time
from typing import Any, Callable

from integration.unified_inventory import merge_device_inventory
from models.gui_models import DeviceView, NetworkSummaryView, SecuritySnapshotView, VulnerabilityView
from utils.storage import JSONStorage


STALE_SNAPSHOT_THRESHOLD_SECONDS = 15 * 60


class BackendAdapter:
    """Load a dashboard snapshot from backend JSON or mock data."""

    def __init__(
        self,
        *,
        alerts_path: Path,
        audit_path: Path,
        mock_data_path: Path,
        router_client_provider: Callable[[], list[dict[str, Any]]] | None = None,
    ) -> None:
        self.alerts_path = alerts_path
        self.audit_path = audit_path
        self.mock_data_path = mock_data_path
        self.router_client_provider = router_client_provider

    def load_snapshot(self) -> SecuritySnapshotView:
        return self.load_snapshot_data()[0]

    def load_snapshot_data(self) -> tuple[SecuritySnapshotView, dict]:
        """Return the view and the raw input from one file read."""
        audit_metadata = self._load_audit_metadata()
        router_clients = self._load_router_clients()
        alerts_payload = JSONStorage(self.alerts_path).read()
        if isinstance(alerts_payload, dict) and alerts_payload:
            return self._from_backend_payload(
                alerts_payload,
                source_label="Live backend data",
                audit_metadata=audit_metadata,
                router_clients=router_clients,
            ), alerts_payload
        mock_payload = JSONStorage(self.mock_data_path).read()
        if not isinstance(mock_payload, dict):
            mock_payload = {}
        return self._from_backend_payload(
            mock_payload,
            source_label="Mock demonstration data",
            audit_metadata=audit_metadata,
            router_clients=router_clients,
        ), mock_payload

    def _from_backend_payload(
        self,
        payload: dict,
        *,
        source_label: str,
        audit_metadata: dict[str, dict[str, str]],
        router_clients: list[dict[str, Any]],
    ) -> SecuritySnapshotView:
        snapshot_meta = self._build_snapshot_metadata(payload, source_label=source_label)
        normalized_source_label = source_label
        if source_label == "Live backend data" and snapshot_meta["is_stale"]:
            normalized_source_label = "Stale cached backend data"
        devices_raw = [item for item in payload.get("devices", []) if isinstance(item, dict)]
        if router_clients:
            normalized_source_label = "Hybrid inventory with router priority"
        devices = self._build_devices(
            devices_raw,
            audit_metadata=audit_metadata,
            snapshot_is_stale=bool(snapshot_meta["is_stale"]) and source_label == "Live backend data",
            router_clients=router_clients,
        )
        summary = self._build_summary_view(
            payload.get("network_summary", {}),
            devices=devices,
            authoritative_router_inventory=bool(router_clients),
        )
        return SecuritySnapshotView(
            summary=summary,
            devices=devices,
            source_label=normalized_source_label,
            captured_at=snapshot_meta["captured_at"],
            captured_at_display=snapshot_meta["captured_at_display"],
            age_seconds=snapshot_meta["age_seconds"],
            is_stale=snapshot_meta["is_stale"],
        )

    @staticmethod
    def _score(value: object) -> float:
        try:
            score = float(value)
        except (ValueError, TypeError, OverflowError):
            return 0.0
        return score if 0 <= score <= 10 else 0.0

    @staticmethod
    def _build_device(
        item: dict,
        *,
        audit_metadata: dict[str, dict[str, str]],
        snapshot_is_stale: bool = False,
    ) -> DeviceView:
        vulnerabilities = [
            VulnerabilityView(
                cve_id=str(vuln.get("cve_id", "UNKNOWN")),
                severity=str(vuln.get("severity", "UNKNOWN")),
                cvss_score=BackendAdapter._score(vuln.get("cvss_score")),
                description=str(vuln.get("description", "")),
            )
            for vuln in item.get("cves_found", item.get("vulnerabilities", []))
            if isinstance(vuln, dict)
        ]
        ip_address = str(item.get("device_ip", item.get("ip_address", "Unknown")))
        ip_addresses = [
            str(candidate)
            for candidate in item.get("ip_addresses", [])
            if isinstance(candidate, str) and candidate
        ]
        if ip_address != "Unknown" and ip_address not in ip_addresses:
            ip_addresses.insert(0, ip_address)
        hostname = str(item.get("hostname", "Unknown"))
        mac_address = str(item.get("mac_address", "Unknown"))
        audit_match = BackendAdapter._match_audit_metadata(
            audit_metadata,
            ip_address=ip_address,
            mac_address=mac_address,
        )
        primary_identifier = BackendAdapter._resolve_device_uid(
            item,
            ip_address=ip_address,
            hostname=hostname,
            mac_address=mac_address,
        )
        display_identifier = str(item.get("primary_identifier", hostname if hostname != "Unknown" else ip_address))
        manufacturer = BackendAdapter._resolve_manufacturer(item)
        device_name = BackendAdapter._resolve_device_name(
            item,
            hostname=hostname,
            primary_identifier=display_identifier,
            audit_match=audit_match,
            manufacturer=manufacturer,
        )
        device_type = BackendAdapter._resolve_device_type(
            item,
            device_name=device_name,
            hostname=hostname,
            audit_match=audit_match,
            manufacturer=manufacturer,
        )
        last_seen = str(item.get("last_seen", "Unknown"))
        exposure_summary = BackendAdapter._build_exposure_summary(item, vulnerabilities)
        exposure_hint = BackendAdapter._build_exposure_hint(item, vulnerabilities)
        return DeviceView(
            ip_address=ip_address,
            ip_addresses=ip_addresses,
            hostname=hostname,
            mac_address=mac_address,
            services=list(item.get("services_detected", item.get("services", []))),
            open_ports=[int(port) for port in item.get("open_ports", []) if isinstance(port, int)],
            vulnerabilities=vulnerabilities,
            risk_level=str(item.get("risk_level", "UNKNOWN")),
            last_seen=last_seen,
            reason=str(item.get("reason", "")),
            device_uid=primary_identifier,
            primary_identifier=display_identifier,
            device_name=device_name,
            manufacturer=manufacturer,
            device_type=device_type,
            last_seen_display=BackendAdapter._format_last_seen(
                last_seen,
                stale=bool(item.get("snapshot_is_stale", snapshot_is_stale)),
            ),
            exposure_summary=exposure_summary,
            exposure_hint=exposure_hint,
            source_list=[str(source_name) for source_name in item.get("source_list", []) if isinstance(source_name, str)],
            confidence=str(item.get("confidence", "low")),
            active_status=str(item.get("active_status", "unknown")),
            router_nodes=[str(node_name) for node_name in item.get("router_nodes", []) if isinstance(node_name, str)],
            connection_types=[str(connection_type) for connection_type in item.get("connection_types", []) if isinstance(connection_type, str)],
            ssids=[str(ssid) for ssid in item.get("ssids", []) if isinstance(ssid, str)],
        )

    def _build_devices(
        self,
        devices_raw: list[dict[str, Any]],
        *,
        audit_metadata: dict[str, dict[str, str]],
        snapshot_is_stale: bool,
        router_clients: list[dict[str, Any]],
    ) -> list[DeviceView]:
        merged_inventory = merge_device_inventory(
            backend_devices=devices_raw,
            router_clients=router_clients,
            snapshot_is_stale=snapshot_is_stale,
        )
        return [
            self._build_device(
                item,
                audit_metadata=audit_metadata,
                snapshot_is_stale=snapshot_is_stale,
            )
            for item in merged_inventory
        ]

    @staticmethod
    def _resolve_device_uid(
        item: dict,
        *,
        ip_address: str,
        hostname: str,
        mac_address: str,
    ) -> str:
        """Derive a stable-ish device identifier for dashboard and job APIs."""
        for key in ("device_uid", "uid"):
            value = item.get(key)
            if isinstance(value, str) and value:
                return value
        if mac_address != "Unknown":
            return f"device:{mac_address.lower()}"
        if ip_address != "Unknown":
            return f"device:{ip_address}"
        if hostname != "Unknown":
            return f"device:{hostname}"
        return "device:unknown"

    @staticmethod
    def _build_summary_view(
        summary_raw: Any,
        *,
        devices: list[DeviceView],
        authoritative_router_inventory: bool,
    ) -> NetworkSummaryView:
        del summary_raw, authoritative_router_inventory

        critical_findings = [
            device.primary_identifier or device.hostname or device.ip_address
            for device in devices
            if device.risk_level.upper() == "CRITICAL"
        ]
        overall_risk_level = BackendAdapter._max_risk_level([device.risk_level for device in devices])
        return NetworkSummaryView(
            total_devices=len(devices),
            vulnerable_devices=sum(1 for item in devices if item.vulnerabilities),
            overall_risk_level=overall_risk_level,
            overall_risk_score=BackendAdapter._risk_score_for_level(overall_risk_level) if devices else 0,
            critical_findings=critical_findings,
        )

    @staticmethod
    def _resolve_device_name(
        item: dict,
        *,
        hostname: str,
        primary_identifier: str,
        audit_match: dict[str, str],
        manufacturer: str,
    ) -> str:
        """Resolve a user-friendly device name for UI rendering."""
        candidates: list[object] = [
            item.get("name"),
            item.get("device_name"),
            item.get("display_name"),
            item.get("friendly_name"),
            item.get("alias"),
            item.get("label"),
            audit_match.get("name"),
        ]
        hostnames = item.get("hostnames")
        if isinstance(hostnames, list):
            candidates.extend(hostnames)
        candidates.extend([hostname, item.get("primary_identifier"), primary_identifier])

        for candidate in candidates:
            if BackendAdapter._is_human_device_name(candidate):
                return str(candidate).strip()
        if manufacturer != "Unknown":
            return f"{manufacturer} device"
        return "Unknown"

    @staticmethod
    def _resolve_device_type(
        item: dict,
        *,
        device_name: str,
        hostname: str,
        audit_match: dict[str, str],
        manufacturer: str,
    ) -> str:
        """Resolve or infer a friendly device type."""
        for key in ("kind", "device_type", "type"):
            value = item.get(key)
            if isinstance(value, str) and value.strip() and value.strip().lower() not in {
                "device",
                "unknown",
                "wifi",
                "wired",
                "wireless",
                "ethernet",
            }:
                return BackendAdapter._normalize_device_type_label(value)
        if audit_match.get("kind"):
            return BackendAdapter._normalize_device_type_label(audit_match["kind"])

        services = item.get("services_detected", item.get("services", []))
        sample_services = " ".join(service for service in services if isinstance(service, str))
        sample = f"{device_name} {hostname} {manufacturer} {sample_services}".lower()
        heuristics = (
            ("nas", "NAS"),
            ("synology", "NAS"),
            ("tv", "TV"),
            ("chromecast", "TV / Streaming"),
            ("google tv", "TV / Streaming"),
            ("apple tv", "TV / Streaming"),
            ("fire tv", "TV / Streaming"),
            ("printer", "Printer"),
            ("laserjet", "Printer"),
            ("epson", "Printer"),
            ("canon", "Printer"),
            ("brother", "Printer"),
            ("camera", "Camera"),
            ("cam", "Camera"),
            ("laptop", "Laptop"),
            ("notebook", "Laptop"),
            ("macbook", "Laptop"),
            ("chromebook", "Laptop"),
            ("phone", "Phone"),
            ("iphone", "Phone"),
            ("pixel", "Phone"),
            ("android", "Phone"),
            ("ipad", "Tablet"),
            ("tablet", "Tablet"),
            ("speaker", "Smart Speaker"),
            ("google home", "Smart Speaker"),
            ("nest", "Smart Speaker"),
            ("alexa", "Smart Speaker"),
            ("echo", "Smart Speaker"),
            ("sonos", "Smart Speaker"),
            ("homepod", "Smart Speaker"),
            ("workstation", "Workstation"),
            ("desktop", "Workstation"),
            ("pc", "Workstation"),
            ("imac", "Workstation"),
            ("mac mini", "Workstation"),
            ("server", "Server"),
            ("router", "Router"),
            ("gateway", "Router"),
            ("playstation", "Game Console"),
            ("xbox", "Game Console"),
            ("switch", "Game Console"),
        )
        for token, label in heuristics:
            if re.search(rf"\b{re.escape(token)}\b", sample):
                return label
        manufacturer_defaults = {
            "Apple": "Apple Device",
            "Google": "Google Device",
            "Samsung": "Samsung Device",
            "Synology": "NAS",
            "Sonos": "Smart Speaker",
            "Brother": "Printer",
            "Canon": "Printer",
            "Epson": "Printer",
            "HP": "Printer",
            "Nintendo": "Game Console",
            "Sony": "Game Console",
        }
        if manufacturer in manufacturer_defaults:
            return manufacturer_defaults[manufacturer]
        return "Device"

    @staticmethod
    def _resolve_manufacturer(item: dict) -> str:
        for key in ("manufacturer", "vendor", "oui_vendor"):
            value = item.get(key)
            if isinstance(value, str) and value.strip() and value.strip().lower() not in {"unknown", "none", "null"}:
                return BackendAdapter._normalize_manufacturer_label(value)
        return "Unknown"

    def _load_audit_metadata(self) -> dict[str, dict[str, str]]:
        """Load device labels from the legacy audit file for dashboard enrichment."""
        payload = JSONStorage(self.audit_path).read()
        if not isinstance(payload, dict):
            return {}

        index: dict[str, dict[str, str]] = {}
        for item in payload.get("new_devices") or []:
            if not isinstance(item, dict):
                continue
            data: dict[str, str] = {}
            if isinstance(item.get("name"), str) and item["name"].strip():
                data["name"] = item["name"].strip()
            if isinstance(item.get("kind"), str) and item["kind"].strip():
                data["kind"] = item["kind"].strip()
            if not data:
                continue

            mac_address = self._normalize_mac(item.get("mac"))
            if mac_address:
                data["mac"] = mac_address
            ip_address = item.get("ip")
            if isinstance(ip_address, str) and ip_address.strip():
                self._merge_audit_index_entry(index, f"ip:{ip_address.strip()}", data)

            if mac_address:
                self._merge_audit_index_entry(index, f"mac:{mac_address.strip().lower()}", data)
        return index

    @staticmethod
    def _merge_audit_index_entry(
        index: dict[str, dict[str, str]],
        key: str,
        data: dict[str, str],
    ) -> None:
        existing = index.setdefault(key, {})
        for field_name, value in data.items():
            if value and not existing.get(field_name):
                existing[field_name] = value

    @staticmethod
    def _match_audit_metadata(
        audit_metadata: dict[str, dict[str, str]],
        *,
        ip_address: str,
        mac_address: str,
    ) -> dict[str, str]:
        """Find any audit metadata matching the device identity."""
        for key in (f"mac:{mac_address.lower()}", f"ip:{ip_address}"):
            label = audit_metadata.get(key)
            if label and (mac_address == "Unknown" or label.get("mac", mac_address.lower()) == mac_address.lower()):
                return label
        return {}

    def _load_router_clients(self) -> list[dict[str, Any]]:
        if not callable(self.router_client_provider):
            return []
        try:
            payload = self.router_client_provider()
        except Exception:
            return []
        if not isinstance(payload, list):
            return []

        normalized_clients: list[dict[str, Any]] = []
        for item in payload:
            if not isinstance(item, dict):
                continue
            normalized = self._normalize_router_client(item)
            if normalized is not None:
                normalized_clients.append(normalized)
        return normalized_clients

    @staticmethod
    def _normalize_router_client(item: dict[str, Any]) -> dict[str, Any] | None:
        ip_address = BackendAdapter._first_non_empty_string(
            item.get("device_ip"),
            item.get("ip_address"),
            item.get("ip"),
        )
        mac_address = BackendAdapter._normalize_mac(
            item.get("mac_address") or item.get("mac")
        )
        if ip_address:
            try:
                ipaddress.ip_address(ip_address)
            except ValueError:
                ip_address = None
        if ip_address is None and mac_address is None:
            return None

        last_seen = BackendAdapter._first_non_empty_string(item.get("last_seen")) or datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        return {
            "device_uid": BackendAdapter._first_non_empty_string(item.get("device_uid"), item.get("uid")),
            "device_ip": ip_address or "Unknown",
            "mac_address": mac_address or "Unknown",
            "device_name": BackendAdapter._first_non_empty_string(
                item.get("device_name"),
                item.get("name"),
                item.get("hostname"),
            ) or "Unknown",
            "hostname": BackendAdapter._first_non_empty_string(item.get("hostname")) or "Unknown",
            "manufacturer": BackendAdapter._first_non_empty_string(
                item.get("manufacturer"),
                item.get("vendor"),
                item.get("oui_vendor"),
            ) or "Unknown",
            "device_type": BackendAdapter._first_non_empty_string(
                item.get("device_type"),
                item.get("type"),
                item.get("connection_type"),
            ) or "Device",
            "connection_type": BackendAdapter._first_non_empty_string(item.get("connection_type")) or "unknown",
            "ssid": BackendAdapter._first_non_empty_string(item.get("ssid")) or "",
            "router_node_id": BackendAdapter._first_non_empty_string(item.get("router_node_id")) or "",
            "router_node_name": BackendAdapter._first_non_empty_string(item.get("router_node_name")) or "",
            "router_nodes": [
                str(node_name)
                for node_name in item.get("router_nodes", [])
                if isinstance(node_name, str) and node_name
            ],
            "connection_types": [
                str(connection_type)
                for connection_type in item.get("connection_types", [])
                if isinstance(connection_type, str) and connection_type
            ],
            "ssids": [
                str(ssid)
                for ssid in item.get("ssids", [])
                if isinstance(ssid, str) and ssid
            ],
            "last_seen": last_seen,
            "source_list": [
                str(source_name)
                for source_name in item.get("source_list", [])
                if isinstance(source_name, str) and source_name
            ],
        }

    @staticmethod
    def _match_router_client(
        item: dict[str, Any],
        *,
        router_clients_by_key: dict[str, dict[str, Any]],
    ) -> dict[str, Any] | None:
        ip_address = BackendAdapter._first_non_empty_string(item.get("device_ip"), item.get("ip_address"))
        mac_address = BackendAdapter._normalize_mac(item.get("mac_address"))
        keys = []
        if mac_address:
            keys.append(f"mac:{mac_address}")
        if ip_address:
            keys.append(f"ip:{ip_address}")
        for key in keys:
            if key in router_clients_by_key:
                return router_clients_by_key[key]
        return None

    @staticmethod
    def _router_client_key(router_client: dict[str, Any]) -> str:
        mac_address = BackendAdapter._normalize_mac(router_client.get("mac_address"))
        if mac_address:
            return f"mac:{mac_address}"
        return f"ip:{router_client.get('device_ip', 'Unknown')}"

    @staticmethod
    def _merge_device_payloads(existing: dict[str, Any] | None, incoming: dict[str, Any]) -> dict[str, Any]:
        if existing is None:
            return dict(incoming)
        if BackendAdapter._device_payload_score(incoming) > BackendAdapter._device_payload_score(existing):
            merged = dict(incoming)
            if not merged.get("cves_found") and existing.get("cves_found"):
                merged["cves_found"] = existing.get("cves_found", [])
            if not merged.get("reason") and existing.get("reason"):
                merged["reason"] = existing.get("reason", "")
            return merged
        merged = dict(existing)
        if not merged.get("cves_found") and incoming.get("cves_found"):
            merged["cves_found"] = incoming.get("cves_found", [])
        if not merged.get("reason") and incoming.get("reason"):
            merged["reason"] = incoming.get("reason", "")
        return merged

    @staticmethod
    def _device_payload_score(item: dict[str, Any]) -> int:
        score = 0
        if item.get("cves_found"):
            score += 5
        if item.get("services_detected"):
            score += 3
        if item.get("reason"):
            score += 2
        if item.get("hostname") not in {None, "", "Unknown"}:
            score += 1
        return score

    @staticmethod
    def _merge_router_metadata(
        payload_item: dict[str, Any] | None,
        router_client: dict[str, Any],
    ) -> dict[str, Any]:
        merged = dict(payload_item or {})
        merged["device_ip"] = router_client.get("device_ip", merged.get("device_ip", "Unknown"))
        merged["ip_address"] = merged["device_ip"]
        merged["mac_address"] = router_client.get("mac_address", merged.get("mac_address", "Unknown"))
        merged["hostname"] = BackendAdapter._preferred_value(
            router_client.get("hostname"),
            router_client.get("device_name"),
            merged.get("hostname"),
        )
        merged["device_name"] = BackendAdapter._preferred_value(
            router_client.get("device_name"),
            merged.get("device_name"),
            merged.get("name"),
        )
        merged["device_type"] = BackendAdapter._preferred_value(
            router_client.get("device_type"),
            router_client.get("connection_type"),
            merged.get("device_type"),
            merged.get("type"),
        )
        merged["last_seen"] = router_client.get("last_seen", merged.get("last_seen", "Unknown"))
        if isinstance(router_client.get("ssid"), str) and router_client["ssid"]:
            merged.setdefault("ssid", router_client["ssid"])
        if isinstance(router_client.get("connection_type"), str) and router_client["connection_type"]:
            merged.setdefault("connection_type", router_client["connection_type"])
        merged.setdefault("services_detected", [])
        merged.setdefault("open_ports", [])
        merged.setdefault("cves_found", [])
        merged.setdefault("risk_level", "LOW")
        merged.setdefault("reason", "")
        return merged

    @staticmethod
    def _preferred_value(*values: Any) -> str:
        for value in values:
            normalized = BackendAdapter._first_non_empty_string(value)
            if normalized is not None and normalized.lower() != "unknown":
                return normalized
        return "Unknown"

    @staticmethod
    def _first_non_empty_string(*values: Any) -> str | None:
        for value in values:
            if isinstance(value, str) and value.strip():
                return value.strip()
        return None

    @staticmethod
    def _normalize_mac(value: Any) -> str | None:
        if not isinstance(value, str) or not value.strip():
            return None
        normalized = value.strip().lower()
        return normalized if re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", normalized) else None

    @staticmethod
    def _is_human_device_name(value: object) -> bool:
        """Return whether a candidate value looks like a real device label."""
        if not isinstance(value, str):
            return False
        normalized = value.strip()
        if not normalized or normalized.lower() in {"unknown", "none", "null"}:
            return False
        try:
            ipaddress.ip_address(normalized)
        except ValueError:
            return True
        return False

    @staticmethod
    def _normalize_device_type_label(value: str) -> str:
        """Normalize device-kind labels without breaking common mixed-case names."""
        normalized = value.strip()
        if not normalized:
            return "Device"

        aliases = {
            "iphone": "iPhone",
            "ipad": "iPad",
            "ios device": "iPhone",
            "macbook": "MacBook",
            "nas": "NAS",
            "tv": "TV",
            "smart tv": "Smart TV",
        }
        return aliases.get(normalized.lower(), normalized if any(char.isupper() for char in normalized) else normalized.title())

    @staticmethod
    def _normalize_manufacturer_label(value: str) -> str:
        normalized = value.strip()
        lowered = normalized.lower()
        aliases = {
            "apple, inc.": "Apple",
            "google, inc.": "Google",
            "google llc": "Google",
            "samsung electronics co.,ltd": "Samsung",
            "synology incorporated": "Synology",
        }
        return aliases.get(lowered, normalized)

    @staticmethod
    def _max_risk_level(levels: list[str]) -> str:
        risk_order = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
        highest = "LOW"
        for level in levels:
            normalized = str(level).upper()
            if risk_order.get(normalized, 0) > risk_order[highest]:
                highest = normalized
        return highest if levels else "LOW"

    @staticmethod
    def _risk_score_for_level(level: str) -> int:
        return {
            "LOW": 25,
            "MEDIUM": 50,
            "HIGH": 75,
            "CRITICAL": 95,
        }.get(str(level).upper(), 0)

    def _build_snapshot_metadata(self, payload: dict, *, source_label: str) -> dict[str, object]:
        """Build freshness metadata for one loaded snapshot."""
        source_path = self.alerts_path if source_label == "Live backend data" else self.mock_data_path
        captured_at = self._resolve_snapshot_timestamp(payload, source_path=source_path)
        age_seconds = self._compute_age_seconds(captured_at)
        return {
            "captured_at": captured_at,
            "captured_at_display": self._format_last_seen(captured_at),
            "age_seconds": age_seconds,
            "is_stale": age_seconds is not None and age_seconds > STALE_SNAPSHOT_THRESHOLD_SECONDS,
        }

    @staticmethod
    def _resolve_snapshot_timestamp(payload: dict, *, source_path: Path) -> str:
        """Resolve the generation time of the current snapshot."""
        for key in ("generated_at", "timestamp", "captured_at"):
            value = payload.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()

        if source_path.exists():
            return datetime.fromtimestamp(source_path.stat().st_mtime).astimezone().isoformat()
        return "Unknown"

    @staticmethod
    def _compute_age_seconds(timestamp_text: str) -> int | None:
        """Convert a timestamp string into an age in seconds."""
        if not timestamp_text or timestamp_text == "Unknown":
            return None

        normalized = timestamp_text.replace("Z", "+00:00")
        try:
            parsed = datetime.fromisoformat(normalized)
        except ValueError:
            return None
        return max(0, int(time.time() - parsed.timestamp()))

    @staticmethod
    def _format_last_seen(value: str, *, stale: bool = False) -> str:
        """Format backend timestamps into a compact display string."""
        if not value or value == "Unknown":
            return "Stale snapshot" if stale else "Unknown"
        normalized = value.replace("Z", "+00:00")
        try:
            parsed = datetime.fromisoformat(normalized)
        except ValueError:
            return f"Stale snapshot · {value}" if stale else value
        formatted = parsed.strftime("%b %d, %Y, %H:%M:%S")
        return f"Stale snapshot · {formatted}" if stale else formatted

    @staticmethod
    def _build_exposure_summary(item: dict, vulnerabilities: list[VulnerabilityView]) -> str:
        """Build the main exposure text shown in both UI surfaces."""
        if vulnerabilities:
            descriptions = [vulnerability.description.strip() for vulnerability in vulnerabilities if vulnerability.description.strip()]
            if descriptions:
                return " ".join(descriptions[:2])
        reason = item.get("reason")
        if isinstance(reason, str) and reason.strip():
            return reason.strip()
        return "No additional exposure context available."

    @staticmethod
    def _build_exposure_hint(item: dict, vulnerabilities: list[VulnerabilityView]) -> str:
        """Build a short plain-language explanation of the main weakness."""
        if vulnerabilities:
            description = vulnerabilities[0].description.lower()
            if "remote code execution" in description:
                return "Can let an attacker run code remotely."
            if "privilege escalation" in description:
                return "Can let an attacker gain higher privileges."
            if "race condition" in description:
                return "Can trigger unsafe concurrent behavior."
            if "denial of service" in description:
                return "Can make the service unavailable."
            if "authentication" in description:
                return "Can weaken or bypass authentication checks."
            return "Known vulnerability on an exposed service."

        services = item.get("services_detected", item.get("services", []))
        if isinstance(services, list) and services:
            return "Exposed network services increase the attack surface."
        return "Visibility is limited but the device still needs review."
