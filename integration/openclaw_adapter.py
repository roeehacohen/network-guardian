"""Dedicated OpenClaw adapter for status queries and controlled actions."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from core.action_manager import ActionManager
from gui.runtime import (
    build_adapter,
    build_agent_summary,
    build_device_profile,
    build_endpoints,
    build_web_payload,
    list_serialized_jobs,
    resolve_action_manager_config_path,
    resolve_root_dir,
    resolve_target_device_uid,
    serialize_endpoint_job,
)
from integration.openclaw_operator import OpenClawOperator
from models.entities import RemediationRequest
from models.gui_models import SecuritySnapshotView


OPENCLAW_ACTIONS: tuple[dict[str, object], ...] = (
    {
        "name": "get_status",
        "description": "Return the normalized Network Guardian status contract for OpenClaw.",
        "requires_approval": False,
    },
    {
        "name": "refresh_inventory",
        "description": "Run one immediate connected-device discovery refresh and return the updated operator summary.",
        "requires_approval": False,
    },
    {
        "name": "submit_scan",
        "description": "Create one endpoint scan job for a managed device. Approval is required before execution.",
        "requires_approval": True,
    },
    {
        "name": "submit_remediation",
        "description": "Create one remediation job, with optional approval gating.",
        "requires_approval": True,
    },
    {
        "name": "approve_job",
        "description": "Approve one pending remediation job and execute it immediately.",
        "requires_approval": False,
    },
)


class OpenClawAdapter:
    """Expose a stable status-and-action contract for OpenClaw integrations."""

    def __init__(
        self,
        root_dir: Path | None = None,
        *,
        action_manager: ActionManager | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        self.root_dir = resolve_root_dir(root_dir)
        self.logger = logger or logging.getLogger(__name__)
        self.action_manager = action_manager or ActionManager(
            config_path=str(resolve_action_manager_config_path(self.root_dir)),
            logger=logging.getLogger("ActionManager"),
        )
        self.backend_adapter = build_adapter(self.root_dir, action_manager=self.action_manager)
        self.operator = OpenClawOperator(
            self.root_dir,
            action_manager=self.action_manager,
            backend_adapter=self.backend_adapter,
            logger=self.logger,
        )

    def get_status(self, *, job_limit: int = 12) -> dict[str, Any]:
        """Return the full OpenClaw-facing status contract."""
        return self.get_status_with_snapshot(job_limit=job_limit)[0]

    def get_status_with_snapshot(
        self, *, job_limit: int = 12,
    ) -> tuple[dict[str, Any], SecuritySnapshotView]:
        """Supply the desktop table and status cards from the same refresh."""
        job_limit = max(0, job_limit)
        self.operator.run_hourly_cycle_if_due()
        snapshot, raw_payload = self.backend_adapter.load_snapshot_data()
        all_jobs = self.action_manager.list_jobs()
        jobs = list_serialized_jobs(self.action_manager, limit=max(job_limit, 100), jobs=all_jobs)
        payload = build_web_payload(snapshot, raw_payload)
        payload["status"] = "ok"
        payload["jobs"] = jobs[:job_limit]
        payload["endpoints"] = build_endpoints(snapshot.devices, self.action_manager, jobs=jobs)
        payload["agent"] = build_agent_summary(self.action_manager, endpoints=payload["endpoints"])
        payload["capabilities"] = self.get_capabilities()
        payload["actions"] = list(OPENCLAW_ACTIONS)
        payload.update(self.operator.build_status(
            job_limit=job_limit, run_hourly_if_due=False,
            snapshot_data=(snapshot, raw_payload), jobs=all_jobs,
        ))
        return payload, snapshot

    def get_capabilities(self) -> dict[str, Any]:
        """Describe which integration features this project exposes to OpenClaw."""
        return {
            "skill_name": "network-guardian",
            "openclaw_ready": True,
            "supports_status_queries": True,
            "supports_endpoint_scans": True,
            "supports_remediation_jobs": True,
            "supports_router_inventory": True,
            "supports_dashboard_views": True,
            "supports_endpoint_agent": True,
            "supports_operator_loop": True,
            "supports_approval_workflow": True,
        }

    def list_devices(self) -> list[dict[str, Any]]:
        """Return normalized device summaries from the current status snapshot."""
        status = self.get_status(job_limit=12)
        inventory = status.get("inventory", {})
        if isinstance(inventory, dict):
            return list(inventory.get("devices", []))
        return list(status.get("devices", []))

    def list_alerts(self) -> list[dict[str, Any]]:
        """Return current alert summaries from the status snapshot."""
        status = self.get_status(job_limit=12)
        behavior_evidence = status.get("behavior_evidence", {})
        if isinstance(behavior_evidence, dict):
            return list(behavior_evidence.get("alerts", []))
        return list(status.get("alerts", []))

    def refresh_inventory(self) -> dict[str, Any]:
        """Run one immediate connected-device discovery cycle."""
        return self.operator.refresh_inventory()

    def list_jobs(self, *, limit: int = 25) -> list[dict[str, Any]]:
        """Return recent endpoint jobs in normalized form."""
        return list_serialized_jobs(self.action_manager, limit=max(1, limit))

    def get_job(self, job_id: str) -> dict[str, Any]:
        """Return one normalized endpoint job lookup result."""
        job = self.action_manager.get_job_status(job_id)
        if not job:
            return {"success": False, "error_message": "Job not found"}
        return {
            "success": True,
            "job": serialize_endpoint_job(job, self.action_manager.get_job_result(job_id)),
        }

    def submit_scan(self, payload: dict[str, Any], *, requested_by: str = "openclaw") -> dict[str, Any]:
        """Create one endpoint scan job from an OpenClaw request."""
        if not isinstance(payload, dict):
            return {"success": False, "error_message": "Invalid payload"}

        profile = build_device_profile(payload)
        job = self.action_manager.submit_endpoint_scan(profile, requested_by=requested_by, requires_approval=True)
        refreshed_job = self.action_manager.get_job_status(job.job_id)
        return {
            "success": True,
            "requires_approval": True,
            "job": serialize_endpoint_job(
                refreshed_job or job,
                self.action_manager.get_job_result(job.job_id),
            ),
        }

    def submit_remediation(
        self,
        payload: dict[str, Any],
        *,
        requested_by: str = "openclaw",
    ) -> dict[str, Any]:
        """Create one remediation job from an OpenClaw action request."""
        if not isinstance(payload, dict):
            return {"success": False, "error_message": "Invalid payload"}

        target_device_uid = resolve_target_device_uid(payload)
        if target_device_uid is None:
            return {"success": False, "error_message": "A target device identifier is required"}

        parameters = payload.get("parameters", {})
        if not isinstance(parameters, dict):
            return {"success": False, "error_message": "parameters must be an object"}

        request_model = RemediationRequest(
            action=str(payload.get("action", "remediate_threat")),
            target_device_uid=target_device_uid,
            reason=str(payload.get("reason", "Endpoint remediation requested")),
            parameters=parameters,
            requires_approval=True,
        )
        job = self.action_manager.submit_remediation_request(request_model, requested_by=requested_by)
        refreshed_job = self.action_manager.get_job_status(job.job_id)
        return {
            "success": True,
            "requires_approval": True,
            "job": serialize_endpoint_job(
                refreshed_job or job,
                self.action_manager.get_job_result(job.job_id),
            ),
        }

    def approve_job(self, job_id: str, *, approved_by: str = "openclaw") -> dict[str, Any]:
        """Approve one pending job and execute it immediately."""
        approved_job = self.action_manager.approve_job(job_id, approved_by)
        if not approved_job:
            return {"success": False, "error_message": "Job not found"}

        success = self.action_manager.execute_job(job_id)
        refreshed_job = self.action_manager.get_job_status(job_id)
        return {
            "success": success,
            "job": serialize_endpoint_job(
                refreshed_job or approved_job,
                self.action_manager.get_job_result(job_id),
            ),
        }


def create_openclaw_adapter(
    root_dir: Path | None = None,
    *,
    action_manager: ActionManager | None = None,
    logger: logging.Logger | None = None,
) -> OpenClawAdapter:
    """Construct the dedicated OpenClaw adapter with sensible project defaults."""
    return OpenClawAdapter(root_dir, action_manager=action_manager, logger=logger)


__all__ = ["OPENCLAW_ACTIONS", "OpenClawAdapter", "create_openclaw_adapter"]
