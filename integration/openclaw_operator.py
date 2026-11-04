"""OpenClaw-facing orchestration helpers for Network Guardian."""

from __future__ import annotations

from datetime import UTC, datetime
import logging
from pathlib import Path
import time
from typing import Any, Callable

from core.action_manager import ActionManager
from core.job_store import APPROVAL_PENDING, JOB_STATUS_COMPLETED, JOB_STATUS_FAILED
from gui.runtime import build_web_payload, is_hidden_legacy_job_type, resolve_root_dir
from integration.backend_adapter import BackendAdapter
from integration.scan_service import DEFAULT_SCAN_TIMEOUT_SECONDS, run_snapshot_scan
from models.gui_models import DeviceView, SecuritySnapshotView
from utils.storage import JSONStorage


HOURLY_DISCOVERY_INTERVAL_SECONDS = 60 * 60
OPERATOR_STATE_FILENAME = "openclaw_operator_state.json"
EVENT_NEW_DEVICE = "new_device"
EVENT_ATTACK_SIGNAL = "attack_signal"
EVENT_APPROVAL_REQUEST = "approval_request"
EVENT_ACTION_RESULT = "action_result"

DEFAULT_EVENT_COOLDOWNS: dict[str, int] = {
    EVENT_NEW_DEVICE: 30 * 60,
    EVENT_ATTACK_SIGNAL: 15 * 60,
    EVENT_APPROVAL_REQUEST: 5 * 60,
    EVENT_ACTION_RESULT: 10 * 60,
}


class OpenClawOperator:
    """Coordinate inventory, events, approvals, and hourly discovery for OpenClaw."""

    def __init__(
        self,
        root_dir: Path | None = None,
        *,
        action_manager: ActionManager,
        backend_adapter: BackendAdapter,
        logger: logging.Logger | None = None,
        scan_runner: Callable[..., tuple[dict[str, Any], int, int]] | None = None,
        now_fn: Callable[[], float] | None = None,
    ) -> None:
        self.root_dir = resolve_root_dir(root_dir)
        self.action_manager = action_manager
        self.backend_adapter = backend_adapter
        self.logger = logger or logging.getLogger(__name__)
        self.scan_runner = scan_runner or self._default_scan_runner
        self.now_fn = now_fn or time.time
        self.state_storage = JSONStorage(self.root_dir / OPERATOR_STATE_FILENAME)
        self.alerts_storage = JSONStorage(self.backend_adapter.alerts_path)

    def build_status(self, *, job_limit: int = 12, run_hourly_if_due: bool = True) -> dict[str, Any]:
        """Build the orchestration-facing OpenClaw status contract."""
        if run_hourly_if_due:
            self.run_hourly_cycle_if_due()

        state = self._load_state()
        snapshot = self.backend_adapter.load_snapshot()
        raw_payload = self.alerts_storage.read()
        jobs = self.action_manager.list_jobs()
        inventory = self._build_inventory(snapshot)
        behavior_evidence = self._build_behavior_evidence(snapshot, raw_payload)
        pending_approvals = self._build_pending_approvals(jobs)[:job_limit]
        recommendations = self._build_recommendations(
            inventory_devices=inventory["devices"],
            behavior_evidence=behavior_evidence,
            pending_approvals=pending_approvals,
        )
        notifications = self._build_notifications(
            state=state,
            inventory_devices=inventory["devices"],
            behavior_evidence=behavior_evidence,
            pending_approvals=pending_approvals,
            jobs=jobs,
        )
        operator = self._build_operator_summary(
            inventory=inventory,
            behavior_evidence=behavior_evidence,
            pending_approvals=pending_approvals,
            recommendations=recommendations,
            notifications=notifications,
            hourly_loop=state.get("hourly_loop", {}),
        )
        self._persist_state(
            inventory_devices=inventory["devices"],
            notifications=notifications,
            state=state,
        )
        return {
            "inventory": inventory,
            "behavior_evidence": behavior_evidence,
            "events": notifications,
            "pending_approvals": pending_approvals,
            "recommendations": recommendations,
            "hourly_loop": dict(state.get("hourly_loop", {})),
            "operator": operator,
        }

    def refresh_inventory(self) -> dict[str, Any]:
        """Run one immediate active discovery cycle without approval."""
        cycle = self._run_hourly_cycle(reason="manual_refresh")
        status = self.build_status(run_hourly_if_due=False)
        return {
            "success": bool(cycle.get("success")),
            "hourly_loop": cycle,
            "inventory": status["inventory"],
            "operator": status["operator"],
            "events": status["events"],
        }

    def run_hourly_cycle_if_due(self) -> dict[str, Any]:
        """Run the hourly operator discovery loop when the interval has elapsed."""
        state = self._load_state()
        now = self.now_fn()
        hourly_loop = state.get("hourly_loop", {})
        if isinstance(hourly_loop, dict):
            if "last_run_ts" not in hourly_loop:
                hourly_loop = {
                    "interval_seconds": HOURLY_DISCOVERY_INTERVAL_SECONDS,
                    "last_run_at": None,
                    "last_run_ts": now,
                    "next_run_at": self._iso_timestamp(now + HOURLY_DISCOVERY_INTERVAL_SECONDS),
                    "reason": "scheduled_hourly",
                    "success": None,
                    "summary": None,
                }
                state["hourly_loop"] = hourly_loop
                self.state_storage.write(state)
                return dict(hourly_loop)

            last_run_ts = float(hourly_loop.get("last_run_ts", 0.0) or 0.0)
            if last_run_ts and now - last_run_ts < HOURLY_DISCOVERY_INTERVAL_SECONDS:
                return dict(hourly_loop)
        return self._run_hourly_cycle(reason="scheduled_hourly")

    def _run_hourly_cycle(self, *, reason: str) -> dict[str, Any]:
        """Execute one active discovery cycle and persist the operator-loop state."""
        now = self.now_fn()
        try:
            _report, packet_count, discovered_count = self.scan_runner(
                self.root_dir,
                scan_timeout_seconds=DEFAULT_SCAN_TIMEOUT_SECONDS,
            )
            success = True
            error_message = None
        except Exception as exc:  # pragma: no cover - defensive runtime protection
            self.logger.exception("Operator discovery cycle failed")
            packet_count = 0
            discovered_count = 0
            success = False
            error_message = str(exc)

        snapshot = self.backend_adapter.load_snapshot()
        raw_payload = self.alerts_storage.read()
        behavior_evidence = self._build_behavior_evidence(snapshot, raw_payload)
        summary = self._build_hourly_summary(
            snapshot=snapshot,
            behavior_evidence=behavior_evidence,
            discovered_count=discovered_count,
            packet_count=packet_count,
            success=success,
            error_message=error_message,
        )
        hourly_loop = {
            "interval_seconds": HOURLY_DISCOVERY_INTERVAL_SECONDS,
            "last_run_at": self._iso_timestamp(now),
            "last_run_ts": now,
            "next_run_at": self._iso_timestamp(now + HOURLY_DISCOVERY_INTERVAL_SECONDS),
            "reason": reason,
            "success": success,
            "packet_count": packet_count,
            "discovered_count": discovered_count,
            "summary": summary,
        }
        if error_message:
            hourly_loop["error_message"] = error_message

        state = self._load_state()
        state["hourly_loop"] = hourly_loop
        self.state_storage.write(state)
        return hourly_loop

    def _build_inventory(self, snapshot: SecuritySnapshotView) -> dict[str, Any]:
        devices = [self._serialize_inventory_device(device) for device in snapshot.devices]
        return {
            "devices": devices,
            "total_devices": snapshot.summary.total_devices,
            "source_label": snapshot.source_label,
            "captured_at": snapshot.captured_at,
            "captured_at_display": snapshot.captured_at_display,
            "is_stale": snapshot.is_stale,
        }

    def _build_behavior_evidence(
        self,
        snapshot: SecuritySnapshotView,
        raw_payload: dict[str, Any],
    ) -> dict[str, Any]:
        payload = build_web_payload(snapshot, raw_payload if isinstance(raw_payload, dict) else {})
        threat_hits = [
            dict(item)
            for item in raw_payload.get("threat_intelligence_alerts", [])
            if isinstance(item, dict)
        ] if isinstance(raw_payload, dict) else []
        high_risk_devices = [
            {
                "device_uid": device.device_uid,
                "primary_identifier": device.primary_identifier,
                "risk_level": device.risk_level,
                "reason": device.reason,
                "source_list": list(device.source_list),
            }
            for device in snapshot.devices
            if device.risk_level.upper() in {"HIGH", "CRITICAL"}
        ]
        return {
            "alerts": list(payload.get("alerts", [])),
            "threat_intelligence_hits": threat_hits,
            "high_risk_devices": high_risk_devices,
        }

    def _build_pending_approvals(self, jobs: list[Any]) -> list[dict[str, Any]]:
        pending: list[dict[str, Any]] = []
        for job in reversed(jobs):
            if is_hidden_legacy_job_type(getattr(job, "job_type", None)):
                continue
            if getattr(job, "approval_status", None) != APPROVAL_PENDING:
                continue
            payload = dict(job.request_payload)
            pending.append(
                {
                    "job_id": job.job_id,
                    "device_uid": job.device_uid,
                    "job_type": job.job_type,
                    "requested_by": job.requested_by,
                    "created_at": job.created_at,
                    "updated_at": job.updated_at,
                    "primary_identifier": str(payload.get("primary_identifier", job.device_uid)),
                    "requires_approval": True,
                    "request_payload": payload,
                }
            )
        return pending

    def _build_recommendations(
        self,
        *,
        inventory_devices: list[dict[str, Any]],
        behavior_evidence: dict[str, Any],
        pending_approvals: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        pending_by_device = {str(item.get("device_uid")) for item in pending_approvals}
        threat_hit_ips = {
            str(item.get("source_ip"))
            for item in behavior_evidence.get("threat_intelligence_hits", [])
            if isinstance(item, dict) and isinstance(item.get("source_ip"), str)
        }
        recommendations: list[dict[str, Any]] = []
        for device in inventory_devices:
            device_uid = str(device.get("device_uid", ""))
            if device_uid in pending_by_device:
                continue

            risk_level = str(device.get("risk_level", "LOW")).upper()
            ips = {
                ip
                for ip in device.get("ip_addresses", [])
                if isinstance(ip, str) and ip and ip != "Unknown"
            }
            if risk_level == "CRITICAL" or ips & threat_hit_ips:
                recommendations.append(
                    {
                        "device_uid": device_uid,
                        "primary_identifier": device.get("primary_identifier"),
                        "action": "submit_scan",
                        "requires_approval": True,
                        "priority": "high",
                        "reason": "Critical risk or threat-intelligence evidence suggests an endpoint investigation should be run immediately.",
                    }
                )
                continue
            if risk_level == "HIGH":
                recommendations.append(
                    {
                        "device_uid": device_uid,
                        "primary_identifier": device.get("primary_identifier"),
                        "action": "submit_scan",
                        "requires_approval": True,
                        "priority": "medium",
                        "reason": "High-risk evidence suggests running an endpoint investigation before remediation.",
                    }
                )
        return recommendations[:10]

    def _build_notifications(
        self,
        *,
        state: dict[str, Any],
        inventory_devices: list[dict[str, Any]],
        behavior_evidence: dict[str, Any],
        pending_approvals: list[dict[str, Any]],
        jobs: list[Any],
    ) -> list[dict[str, Any]]:
        now = self.now_fn()
        cooldowns = state.setdefault("event_cooldowns", {})
        known_devices = {
            str(item)
            for item in state.get("known_inventory_device_uids", [])
            if isinstance(item, str)
        }
        current_devices = {
            str(device.get("device_uid"))
            for device in inventory_devices
            if isinstance(device.get("device_uid"), str)
        }
        notifications: list[dict[str, Any]] = []

        if known_devices:
            for device in inventory_devices:
                device_uid = str(device.get("device_uid", ""))
                if not device_uid or device_uid in known_devices:
                    continue
                self._emit_event(
                    notifications,
                    cooldowns,
                    {
                        "fingerprint": f"new-device:{device_uid}",
                        "event_type": EVENT_NEW_DEVICE,
                        "severity": "info",
                        "title": "New device detected",
                        "summary": f"{device.get('primary_identifier', device_uid)} appeared in the connected-device inventory.",
                        "device_uid": device_uid,
                    },
                    now=now,
                )

        for alert in behavior_evidence.get("alerts", []):
            if not isinstance(alert, dict):
                continue
            alert_type = str(alert.get("alert_type", "ALERT"))
            severity = "high" if alert_type.upper() in {"CRITICAL", "HIGH", "THREAT_INTEL_HIT"} else "medium"
            fingerprint = f"alert:{alert_type}:{alert.get('title')}:{alert.get('reason')}"
            self._emit_event(
                notifications,
                cooldowns,
                {
                    "fingerprint": fingerprint,
                    "event_type": EVENT_ATTACK_SIGNAL,
                    "severity": severity,
                    "title": str(alert.get("title", alert_type)),
                    "summary": str(alert.get("reason", "Suspicious network behavior detected.")),
                    "alert_type": alert_type,
                },
                now=now,
            )

        for approval in pending_approvals:
            fingerprint = f"approval:{approval['job_id']}"
            self._emit_event(
                notifications,
                cooldowns,
                {
                    "fingerprint": fingerprint,
                    "event_type": EVENT_APPROVAL_REQUEST,
                    "severity": "medium",
                    "title": f"Approval required: {approval['job_type']}",
                    "summary": f"{approval['primary_identifier']} is waiting for approval before {approval['job_type']} can run.",
                    "device_uid": approval["device_uid"],
                    "job_id": approval["job_id"],
                },
                now=now,
            )

        for job in jobs:
            if is_hidden_legacy_job_type(getattr(job, "job_type", None)):
                continue
            if getattr(job, "status", None) not in {JOB_STATUS_COMPLETED, JOB_STATUS_FAILED}:
                continue
            fingerprint = f"job-result:{job.job_id}:{job.status}"
            success = job.status == JOB_STATUS_COMPLETED
            self._emit_event(
                notifications,
                cooldowns,
                {
                    "fingerprint": fingerprint,
                    "event_type": EVENT_ACTION_RESULT,
                    "severity": "info" if success else "medium",
                    "title": f"{job.job_type} {'completed' if success else 'failed'}",
                    "summary": job.error_message or f"{job.job_type} finished for {job.device_uid}.",
                    "device_uid": job.device_uid,
                    "job_id": job.job_id,
                },
                now=now,
            )

        state["known_inventory_device_uids"] = sorted(current_devices)
        state["event_cooldowns"] = cooldowns
        return notifications

    def _emit_event(
        self,
        target: list[dict[str, Any]],
        cooldowns: dict[str, float],
        event: dict[str, Any],
        *,
        now: float,
    ) -> None:
        fingerprint = str(event["fingerprint"])
        event_type = str(event["event_type"])
        cooldown_seconds = DEFAULT_EVENT_COOLDOWNS.get(event_type, 15 * 60)
        last_emitted_at = float(cooldowns.get(fingerprint, 0.0) or 0.0)
        if last_emitted_at and now - last_emitted_at < cooldown_seconds:
            return

        payload = dict(event)
        payload.pop("fingerprint", None)
        payload["cooldown_seconds"] = cooldown_seconds
        payload["emitted_at"] = self._iso_timestamp(now)
        target.append(payload)
        cooldowns[fingerprint] = now

    def _build_operator_summary(
        self,
        *,
        inventory: dict[str, Any],
        behavior_evidence: dict[str, Any],
        pending_approvals: list[dict[str, Any]],
        recommendations: list[dict[str, Any]],
        notifications: list[dict[str, Any]],
        hourly_loop: dict[str, Any],
    ) -> dict[str, Any]:
        total_devices = int(inventory.get("total_devices", 0))
        alert_count = len(behavior_evidence.get("alerts", []))
        approval_count = len(pending_approvals)
        recommendation_count = len(recommendations)

        if notifications:
            lead = notifications[0]
            summary_text = f"{lead.get('title')}: {lead.get('summary')}"
        elif approval_count:
            summary_text = f"{approval_count} approval-gated action(s) are waiting for a decision."
        elif alert_count:
            summary_text = f"{total_devices} devices are online. {alert_count} meaningful security signal(s) are currently visible."
        else:
            summary_text = f"{total_devices} devices are online. No critical operator actions are pending right now."

        return {
            "summary": summary_text,
            "notification_count": len(notifications),
            "approval_count": approval_count,
            "recommendation_count": recommendation_count,
            "last_hourly_summary": hourly_loop.get("summary") if isinstance(hourly_loop, dict) else None,
        }

    def _build_hourly_summary(
        self,
        *,
        snapshot: SecuritySnapshotView,
        behavior_evidence: dict[str, Any],
        discovered_count: int,
        packet_count: int,
        success: bool,
        error_message: str | None,
    ) -> str:
        if not success:
            return f"Hourly discovery failed: {error_message or 'unknown error'}"

        critical_devices = [
            device.primary_identifier
            for device in snapshot.devices
            if device.risk_level.upper() == "CRITICAL"
        ]
        if critical_devices:
            focus = ", ".join(str(item) for item in critical_devices[:2])
            return (
                f"Hourly network check: {snapshot.summary.total_devices} devices online, "
                f"{discovered_count} active discoveries, {packet_count} packets observed. "
                f"Critical findings remain on {focus}."
            )
        if behavior_evidence.get("alerts"):
            return (
                f"Hourly network check: {snapshot.summary.total_devices} devices online, "
                f"{len(behavior_evidence['alerts'])} meaningful alert(s) need attention."
            )
        return (
            f"Hourly network check: {snapshot.summary.total_devices} devices online, "
            f"{discovered_count} active discoveries, no new critical findings."
        )

    @staticmethod
    def _serialize_inventory_device(device: DeviceView) -> dict[str, Any]:
        return {
            "device_uid": device.device_uid,
            "primary_identifier": device.primary_identifier,
            "device_name": device.device_name,
            "manufacturer": device.manufacturer,
            "device_type": device.device_type,
            "hostname": device.hostname,
            "ip_address": device.ip_address,
            "ip_addresses": list(device.ip_addresses),
            "mac_address": device.mac_address,
            "risk_level": device.risk_level,
            "last_seen": device.last_seen,
            "source_list": list(device.source_list),
            "confidence": device.confidence,
            "active_status": device.active_status,
            "router_nodes": list(device.router_nodes),
            "connection_types": list(device.connection_types),
            "ssids": list(device.ssids),
            "vulnerability_count": len(device.vulnerabilities),
            "reason": device.reason,
            "exposure_summary": device.exposure_summary,
        }

    def _persist_state(
        self,
        *,
        inventory_devices: list[dict[str, Any]],
        notifications: list[dict[str, Any]],
        state: dict[str, Any],
    ) -> None:
        del notifications
        state["known_inventory_device_uids"] = sorted(
            {
                str(device.get("device_uid"))
                for device in inventory_devices
                if isinstance(device.get("device_uid"), str)
            }
        )
        self.state_storage.write(state)

    def _load_state(self) -> dict[str, Any]:
        payload = self.state_storage.read()
        if not isinstance(payload, dict):
            return {}
        payload.setdefault("known_inventory_device_uids", [])
        payload.setdefault("event_cooldowns", {})
        payload.setdefault("hourly_loop", {})
        return payload

    @staticmethod
    def _default_scan_runner(root_dir: Path, *, scan_timeout_seconds: int) -> tuple[dict[str, Any], int, int]:
        return run_snapshot_scan(root_dir, scan_timeout_seconds=scan_timeout_seconds)

    @staticmethod
    def _iso_timestamp(value: float) -> str:
        return datetime.fromtimestamp(value, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


__all__ = [
    "DEFAULT_EVENT_COOLDOWNS",
    "EVENT_ACTION_RESULT",
    "EVENT_APPROVAL_REQUEST",
    "EVENT_ATTACK_SIGNAL",
    "EVENT_NEW_DEVICE",
    "HOURLY_DISCOVERY_INTERVAL_SECONDS",
    "OPERATOR_STATE_FILENAME",
    "OpenClawOperator",
]
