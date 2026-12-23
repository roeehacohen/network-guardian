"""Shared runtime helpers for the desktop and web dashboards."""

from __future__ import annotations

from dataclasses import asdict
from pathlib import Path
from urllib.parse import urlparse
from typing import Any

from core.action_manager import ActionManager
from core.drivers.endpoint_action_driver import EndpointActionDriver
from core.device_tracker import DeviceProfile
from integration.backend_adapter import BackendAdapter
from models.entities import EndpointJob, EndpointJobResult
from models.gui_models import DeviceView, SecuritySnapshotView


DEFAULT_WEB_HOST = "127.0.0.1"
DEFAULT_WEB_PORT = 8080


def resolve_root_dir(root_dir: Path | None = None) -> Path:
    """Resolve the project root used by GUI entrypoints."""
    return (root_dir or Path(__file__).resolve().parents[1]).resolve()


def build_adapter(root_dir: Path | None = None, *, action_manager: ActionManager | None = None) -> BackendAdapter:
    """Create the shared backend adapter for GUI consumers."""
    project_root = resolve_root_dir(root_dir)
    router_client_provider = getattr(action_manager, "list_router_clients", None) if action_manager is not None else None
    return BackendAdapter(
        alerts_path=project_root / "network_alerts.json",
        audit_path=project_root / "network_audit.json",
        mock_data_path=project_root / "mock_data" / "security_snapshot.json",
        router_client_provider=router_client_provider if callable(router_client_provider) else None,
    )


def resolve_action_manager_config_path(root_dir: Path | None = None) -> Path:
    """Resolve the controller config file used by the web dashboard."""
    project_root = resolve_root_dir(root_dir)
    config_path = project_root / "config.json"
    if config_path.exists():
        return config_path
    example_path = project_root / "config.example.json"
    if example_path.exists():
        return example_path
    return config_path


def build_web_payload(snapshot: SecuritySnapshotView, raw_payload: dict[str, Any]) -> dict[str, Any]:
    """Serialize GUI snapshot data into the normalized web dashboard schema."""
    threat_alerts = raw_payload.get("threat_intelligence_alerts", []) if isinstance(raw_payload, dict) else []
    return {
        "summary": {
            "total_devices": snapshot.summary.total_devices,
            "vulnerable_devices": snapshot.summary.vulnerable_devices,
            "overall_risk_level": snapshot.summary.overall_risk_level,
            "overall_risk_score": snapshot.summary.overall_risk_score,
            "critical_findings": snapshot.summary.critical_findings,
        },
        "devices": [_serialize_web_device(device) for device in snapshot.devices],
        "alerts": build_alerts(snapshot.devices, threat_alerts)[:20],
        "source_label": snapshot.source_label,
        "snapshot": {
            "captured_at": snapshot.captured_at,
            "captured_at_display": snapshot.captured_at_display,
            "age_seconds": snapshot.age_seconds,
            "is_stale": snapshot.is_stale,
        },
    }


def build_device_profile(payload: dict[str, Any]) -> DeviceProfile:
    """Build a minimal device profile from a web/API payload."""
    uid = _first_non_empty(
        payload.get("device_uid"),
        payload.get("uid"),
        payload.get("primary_identifier"),
        payload.get("ip_address"),
        payload.get("ip"),
        payload.get("mac_address"),
        payload.get("mac"),
        "device:unknown",
    )
    profile = DeviceProfile(uid=uid)

    for ip in _listify(payload.get("ips"), payload.get("ip_address"), payload.get("ip")):
        if ip != "Unknown":
            profile.ips.add(ip)
    for mac in _listify(payload.get("macs"), payload.get("mac_address"), payload.get("mac")):
        if mac != "Unknown":
            profile.macs.add(mac.lower())
    hostname = payload.get("hostname")
    if isinstance(hostname, str) and hostname and hostname != "Unknown":
        profile.hostnames.add(hostname)
    return profile


def serialize_endpoint_job(job: EndpointJob, result: EndpointJobResult | None = None) -> dict[str, Any]:
    """Serialize one controller-side endpoint job with its optional result."""
    payload = asdict(job)
    payload["result"] = asdict(result) if result else None
    return payload


def list_serialized_jobs(
    manager: ActionManager, *, limit: int, jobs: list[EndpointJob] | None = None,
) -> list[dict[str, Any]]:
    """Return recent endpoint jobs, newest first."""
    if jobs is None:
        jobs = manager.list_jobs()
    active = [job for job in jobs if not is_hidden_legacy_job_type(job.job_type)]
    selected = list(reversed(active))[:max(0, limit)]
    batch = getattr(manager, "get_job_results", None)
    if callable(batch):
        results = batch([job.job_id for job in selected])
    else:
        results = {job.job_id: manager.get_job_result(job.job_id) for job in selected}
    return [serialize_endpoint_job(job, results.get(job.job_id)) for job in selected]


def is_hidden_legacy_job_type(job_type: object) -> bool:
    """Return whether one legacy controller job type should stay hidden from current surfaces."""
    return isinstance(job_type, str) and job_type.startswith("router_")


def build_agent_summary(manager: ActionManager, *, endpoints: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Describe the controller's current endpoint-agent configuration."""
    driver = manager.endpoint_driver
    if not isinstance(driver, EndpointActionDriver):
        return {"configured": False, "mode": "unavailable", "target": None}

    base_url = driver.config.get("base_url")
    port = driver.config.get("port", driver.config.get("agent_port", 8090))
    target = str(base_url) if isinstance(base_url, str) and base_url else f"per-device:{port}"
    summary = {
        "configured": True,
        "mode": "fixed" if isinstance(base_url, str) and base_url else "per_device",
        "target": target,
        "token_configured": bool(driver.config.get("token")),
    }
    if endpoints:
        installed_on = next(
            (
                endpoint.get("primary_identifier")
                for endpoint in endpoints
                if isinstance(endpoint, dict)
                and isinstance(endpoint.get("agent_status"), dict)
                and endpoint["agent_status"].get("scope") == "device_host"
            ),
            None,
        )
        if isinstance(installed_on, str) and installed_on:
            summary["installed_on"] = installed_on
    return summary


def resolve_target_device_uid(payload: dict[str, Any]) -> str | None:
    """Resolve the best available target device identifier from an action payload."""
    for key in ("device_uid", "target_device_uid", "primary_identifier", "ip_address", "ip", "mac_address", "mac"):
        value = payload.get(key)
        if isinstance(value, str) and value:
            return value
    return None


def build_endpoints(
    devices: list[DeviceView], manager: ActionManager, *, jobs: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Build endpoint summaries with agent-target context and recent jobs."""
    latest_jobs: dict[str, dict[str, Any]] = {}
    if jobs is None:
        jobs = list_serialized_jobs(manager, limit=100)
    for job in jobs:
        latest_jobs.setdefault(str(job.get("device_uid", "")), job)

    endpoints: list[dict[str, Any]] = []
    for device in devices:
        profile = build_device_profile(
            {
                "device_uid": device.device_uid,
                "ip_address": device.ip_address,
                "mac_address": device.mac_address,
                "hostname": device.hostname,
            }
        )
        endpoints.append(
            {
                "device_uid": device.device_uid,
                "primary_identifier": device.primary_identifier or (device.hostname if device.hostname != "Unknown" else device.ip_address),
                "ips": list(device.ip_addresses) if device.ip_addresses else ([device.ip_address] if device.ip_address != "Unknown" else []),
                "macs": [device.mac_address] if device.mac_address != "Unknown" else [],
                "risk_level": device.risk_level,
                "last_seen": device.last_seen,
                "source_list": list(device.source_list),
                "confidence": device.confidence,
                "active_status": device.active_status,
                "router_nodes": list(device.router_nodes),
                "connection_types": list(device.connection_types),
                "ssids": list(device.ssids),
                "agent_target": manager.resolve_endpoint_agent_target(profile),
                "agent_status": _probe_endpoint_agent(manager, profile, device=device),
                "latest_job": latest_jobs.get(device.device_uid),
            }
        )
    return endpoints

def _serialize_web_device(device: DeviceView) -> dict[str, Any]:
    """Serialize one device view into the web dashboard schema."""
    return {
        "device_uid": device.device_uid,
        "primary_identifier": device.primary_identifier or (device.hostname if device.hostname != "Unknown" else device.ip_address),
        "device_name": device.device_name or device.hostname,
        "manufacturer": device.manufacturer,
        "device_type": device.device_type,
        "kind": device.device_type,
        "hostname": device.hostname,
        "ips": list(device.ip_addresses) if device.ip_addresses else ([device.ip_address] if device.ip_address != "Unknown" else []),
        "macs": [device.mac_address] if device.mac_address != "Unknown" else [],
        "services": device.services,
        "open_ports": device.open_ports,
        "vulnerability_count": len(device.vulnerabilities),
        "top_cves": [item.cve_id for item in device.vulnerabilities[:3]],
        "risk_level": device.risk_level,
        "last_seen": device.last_seen,
        "last_seen_display": device.last_seen_display,
        "reason": device.reason,
        "exposure_summary": device.exposure_summary,
        "exposure_hint": device.exposure_hint,
        "source_list": list(device.source_list),
        "confidence": device.confidence,
        "active_status": device.active_status,
        "router_nodes": list(device.router_nodes),
        "connection_types": list(device.connection_types),
        "ssids": list(device.ssids),
    }


def _probe_endpoint_agent(manager: ActionManager, profile: DeviceProfile, *, device: DeviceView) -> dict[str, Any]:
    """Probe endpoint-agent reachability when the manager supports it."""
    probe_method = getattr(manager, "probe_endpoint_agent", None)
    if callable(probe_method):
        probe_result = probe_method(profile)
        if isinstance(probe_result, dict):
            target = manager.resolve_endpoint_agent_target(profile)
            if target and probe_result.get("mode") == "fixed":
                probe_result = dict(probe_result)
                if _shared_target_matches_device(device, target=target, status=probe_result):
                    probe_result["scope"] = "device_host"
                    probe_result["shared_target"] = True
                else:
                    probe_result["scope"] = "shared_target"
                    probe_result["shared_target"] = True
                    probe_result["state"] = "shared" if probe_result.get("reachable") else "shared_error"
            return probe_result
    return {
        "state": "unknown",
        "reachable": False,
        "target": manager.resolve_endpoint_agent_target(profile),
        "mode": "unknown",
    }


def _shared_target_matches_device(device: DeviceView, *, target: str, status: dict[str, Any]) -> bool:
    """Best-effort check whether the controller's fixed agent target is this device."""
    target_host = _extract_target_host(target)
    candidate_ips = {ip for ip in ([device.ip_address, *device.ip_addresses]) if isinstance(ip, str) and ip and ip != "Unknown"}
    if target_host and target_host in candidate_ips:
        return True

    target_hostname = status.get("hostname")
    if not isinstance(target_hostname, str) or not target_hostname.strip():
        return False

    normalized_target = _normalize_identity_token(target_hostname)
    if not normalized_target:
        return False

    candidates = [
        device.device_name,
        device.primary_identifier,
        device.hostname,
    ]
    for candidate in candidates:
        normalized_candidate = _normalize_identity_token(candidate)
        if not normalized_candidate:
            continue
        if normalized_target in normalized_candidate or normalized_candidate in normalized_target:
            return True
    return False


def _extract_target_host(target: str) -> str | None:
    try:
        parsed = urlparse(target)
    except ValueError:
        return None
    host = parsed.hostname
    if isinstance(host, str) and host:
        return host
    return None


def _normalize_identity_token(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    return "".join(character.lower() for character in value if character.isalnum())


def build_alerts(devices: list[DeviceView], threat_alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Build a compact alert list for the web dashboard."""
    alerts: list[dict[str, Any]] = []
    for device in devices:
        if device.risk_level.upper() not in {"HIGH", "CRITICAL"}:
            continue
        alerts.append(
            {
                "alert_type": device.risk_level.upper(),
                "title": device.hostname if device.hostname != "Unknown" else device.ip_address,
                "reason": device.reason or "High-risk exposure detected",
            }
        )

    for alert in threat_alerts:
        if not isinstance(alert, dict):
            continue
        alerts.append(
            {
                "alert_type": str(alert.get("attack_id", "THREAT_INTEL_HIT")),
                "title": str(alert.get("source_ip", "Unknown source")),
                "reason": str(alert.get("evidence", "Threat intelligence hit detected")),
            }
        )

    return alerts


def _listify(*values: Any) -> list[str]:
    """Normalize one or more string-or-list values into a flat string list."""
    items: list[str] = []
    for value in values:
        if isinstance(value, list):
            items.extend(str(item) for item in value if isinstance(item, str) and item)
        elif isinstance(value, str) and value:
            items.append(value)
    return items


def _first_non_empty(*values: Any) -> str:
    """Return the first non-empty string representation from a candidate list."""
    for value in values:
        if isinstance(value, str) and value:
            return value
    return ""
