#!/usr/bin/env python3
"""Manages active response actions against network threats."""

from __future__ import annotations

from dataclasses import asdict
import logging
import os
from pathlib import Path
import time
from typing import Any, Dict, List, Optional

from agent.auth import AGENT_TOKEN_ENV
from agent.config import AGENT_HOST_ENV, AGENT_PORT_ENV, DEFAULT_AGENT_HOST, DEFAULT_AGENT_PORT
from core.api_security import get_router_password
# Import drivers and factory
from core.device_tracker import DeviceProfile
from core.drivers.base import BaseActionDriver
from core.drivers.endpoint_action_driver import EndpointActionDriver
from core.drivers.factory import RouterDriverFactory
from core.job_store import (
    APPROVAL_APPROVED,
    APPROVAL_NOT_REQUIRED,
    APPROVAL_PENDING,
    EndpointJobStore,
    JOB_STATUS_COMPLETED,
    JOB_STATUS_FAILED,
    JOB_STATUS_PENDING,
    JOB_STATUS_RUNNING,
)
from models.entities import EndpointJob, EndpointJobResult, RemediationRequest
from utils.storage import JSONStorage


class DummyActionDriver(BaseActionDriver):
    """A dummy driver for development and testing. It logs actions to the console."""

    def __init__(self, logger: logging.Logger, **kwargs):
        self.logger = logger

    def trigger_scan(self, profile: DeviceProfile) -> List[Dict[str, Any]]:
        self.logger.info("[ACTION] DUMMY: Triggering scan on device %s.", profile.get_primary_identifier())
        return [{"type": "DUMMY_FINDING", "reason": "Scan was simulated."}]

    def remediate_threat(self, threat_info: Dict[str, Any]) -> bool:
        self.logger.info("[ACTION] DUMMY: Remediating threat: %s", threat_info)
        return True


class ActionManager:
    """
    The central point for executing active response measures. It dynamically
    loads and manages drivers for both network gear and endpoints.
    """

    def __init__(self, config_path: str = "config.json", logger: Optional[logging.Logger] = None):
        self.logger = logger or logging.getLogger(__name__)
        self.config_path = Path(config_path)
        # Correctly initialize JSONStorage with a Path object
        self.config_storage = JSONStorage(self.config_path)
        self.config = self._load_config()
        self.job_store = EndpointJobStore(db_url=self._resolve_db_url())
        self._agent_probe_cache: Dict[str, tuple[float, Dict[str, Any]]] = {}
        self._router_client_cache: tuple[float, List[Dict[str, Any]], Dict[str, Any]] | None = None

        # Drivers for specific tasks
        self.endpoint_driver: Optional[BaseActionDriver] = self._load_endpoint_driver()
        self.router_drivers: List[BaseActionDriver] = self._load_router_drivers()
        self.router_driver: Optional[BaseActionDriver] = self.router_drivers[0] if self.router_drivers else DummyActionDriver(logger=self.logger)

    def quarantine_device(self, mac: str, reason: str) -> bool:
        """Network isolation is not implemented; never report simulated success."""
        return False

    def release_from_quarantine(self, mac: str) -> bool:
        """Network release is not implemented; never report simulated success."""
        return False

    def _load_config(self) -> Dict[str, Any]:
        """Loads configuration from a JSON file."""
        try:
            config_data = self.config_storage.read()
            if isinstance(config_data, dict):
                return config_data
            return {}
        except FileNotFoundError:
            self.logger.warning("Config file not found. Using empty default config.")
            return {}

    def _load_endpoint_driver(self) -> Optional[BaseActionDriver]:
        """Loads the dedicated endpoint driver."""
        self.logger.info("Loading EndpointActionDriver.")
        endpoint_config = self.config.get("endpoint_agent", self.config.get("agent", {}))
        if not isinstance(endpoint_config, dict):
            endpoint_config = {}
        endpoint_config = self._resolve_endpoint_settings(endpoint_config)
        return EndpointActionDriver(config=endpoint_config, logger=self.logger)

    def _resolve_db_url(self) -> str:
        """Resolve the database connection URL."""
        env_url = os.environ.get("NETWORK_GUARDIAN_DB_URL")
        if env_url:
            return env_url

        jobs_config = self.config.get("jobs", {})
        if isinstance(jobs_config, dict):
            configured_path = jobs_config.get("path")
            if isinstance(configured_path, str) and configured_path:
                job_path = Path(configured_path)
                if job_path.suffix == ".json":
                    job_path = job_path.with_suffix(".db")
                if not job_path.is_absolute():
                    job_path = self.config_path.parent / job_path
                return f"sqlite:///{job_path}"

        db_path = self.config_path.with_name("network_guardian.db")
        return f"sqlite:///{db_path}"

    def _load_router_drivers(self) -> List[BaseActionDriver]:
        """Load one or more configured router drivers."""
        router_configs = self._resolve_router_configs()
        if not router_configs:
            self.logger.info("No router model configured. Using a dummy network driver.")
            return [DummyActionDriver(logger=self.logger)]

        drivers: List[BaseActionDriver] = []
        for router_config in router_configs:
            model = router_config.get("model")
            if not model:
                continue
            driver = RouterDriverFactory.create_driver(
                model_name=str(model),
                config=router_config,
                logger=self.logger,
            )
            if not driver:
                self.logger.error(
                    "Failed to create router driver for model '%s' on node '%s'.",
                    model,
                    router_config.get("node_name", router_config.get("node_id", router_config.get("ip", "router"))),
                )
                continue
            drivers.append(driver)

        if drivers:
            return drivers

        self.logger.error("Failed to create any router drivers. Falling back to dummy.")
        return [DummyActionDriver(logger=self.logger)]

    def _resolve_router_configs(self) -> List[Dict[str, Any]]:
        """Return resolved router-node configs from either single-router or multi-router settings."""
        routers_config = self.config.get("routers")
        resolved_configs: List[Dict[str, Any]] = []

        if isinstance(routers_config, list):
            for index, item in enumerate(routers_config, start=1):
                if not isinstance(item, dict):
                    continue
                resolved = self._resolve_router_settings(item)
                resolved.setdefault("node_id", f"router-{index}")
                resolved.setdefault("node_name", str(resolved.get("ip", resolved["node_id"])))
                resolved_configs.append(resolved)
            if resolved_configs:
                return resolved_configs

        router_config = self.config.get("router", {})
        if not isinstance(router_config, dict):
            router_config = {}
        if not router_config:
            return []

        primary_router = self._resolve_router_settings(
            {
                key: value
                for key, value in router_config.items()
                if key != "mesh_nodes"
            }
        )
        primary_router.setdefault("node_id", "router-primary")
        primary_router.setdefault("node_name", str(primary_router.get("ip", "primary-router")))
        resolved_configs.append(primary_router)

        mesh_nodes = router_config.get("mesh_nodes")
        if isinstance(mesh_nodes, list):
            for index, item in enumerate(mesh_nodes, start=1):
                if not isinstance(item, dict):
                    continue
                merged_node = dict(primary_router)
                merged_node.update({key: value for key, value in item.items() if key != "password"})
                resolved_node = self._resolve_router_settings(merged_node)
                resolved_node.setdefault("node_id", f"router-mesh-{index}")
                resolved_node.setdefault("node_name", str(resolved_node.get("ip", resolved_node["node_id"])))
                resolved_configs.append(resolved_node)

        return resolved_configs

    def configure_router(self, model: str, settings: Dict[str, Any]):
        """
        Dynamically configures (or re-configures) the router driver.
        This method would be called by an API endpoint connected to the OpenClaw bot.
        """
        self.logger.info("Received request to configure router to model '%s'", model)
        sanitized_settings = {
            key: value
            for key, value in settings.items()
            if key != "password"
        }
        self.config["router"] = {"model": model, **sanitized_settings}
        self.config_storage.write(self.config)
        self.router_drivers = self._load_router_drivers()
        self.router_driver = self.router_drivers[0] if self.router_drivers else DummyActionDriver(logger=self.logger)
        self._router_client_cache = None
        if self.router_driver and not isinstance(self.router_driver, DummyActionDriver):
            self.logger.info("Successfully configured and loaded driver for %s.", model)
            return True
        self.logger.error("Failed to configure driver for %s.", model)
        return False

    # --- Network-level Actions ---
    def list_router_clients(self, *, max_age_seconds: float = 15.0) -> List[Dict[str, Any]]:
        """Return a cached router inventory when the active driver supports it."""
        drivers = self._active_router_drivers()
        if not drivers:
            return []

        current_time = time.time()
        if self._router_client_cache and current_time - self._router_client_cache[0] < max_age_seconds:
            return [dict(item) for item in self._router_client_cache[1]]

        normalized_clients: Dict[str, Dict[str, Any]] = {}
        diagnostics = {
            "router_count": len(drivers),
            "routers": [],
            "source_counts": {},
            "attempts": [],
        }

        for index, driver in enumerate(drivers, start=1):
            list_method = getattr(driver, "list_connected_clients", None)
            if not callable(list_method):
                continue

            node_meta = self._router_node_metadata(driver, index=index)
            try:
                clients = list_method()
            except Exception as exc:  # pragma: no cover - defensive runtime protection
                self.logger.warning(
                    "Router client inventory request failed for node %s: %s",
                    node_meta["node_name"],
                    exc,
                )
                diagnostics["routers"].append(
                    {
                        **node_meta,
                        "available": False,
                        "client_count": 0,
                        "error_message": str(exc),
                    }
                )
                continue

            if not isinstance(clients, list):
                self.logger.warning("Router client inventory returned an invalid payload for node %s.", node_meta["node_name"])
                diagnostics["routers"].append(
                    {
                        **node_meta,
                        "available": False,
                        "client_count": 0,
                        "error_message": "Invalid inventory payload",
                    }
                )
                continue

            client_count = 0
            for item in clients:
                if not isinstance(item, dict):
                    continue
                normalized = self._annotate_router_client(item, node_meta=node_meta)
                client_key = self._router_client_identity_key(normalized)
                existing = normalized_clients.get(client_key)
                normalized_clients[client_key] = (
                    self._merge_router_client_entries(existing, normalized)
                    if existing is not None
                    else normalized
                )
                client_count += 1

            node_diagnostics = self._router_driver_diagnostics(driver)
            diagnostics["routers"].append(
                {
                    **node_meta,
                    "available": client_count > 0,
                    "client_count": client_count,
                    "diagnostics": node_diagnostics,
                }
            )
            self._merge_router_diagnostics(diagnostics, node_diagnostics)

        aggregated_clients = list(normalized_clients.values())
        self._router_client_cache = (current_time, aggregated_clients, diagnostics)
        return [dict(item) for item in aggregated_clients]

    def describe_router_inventory(self, *, max_age_seconds: float = 15.0) -> Dict[str, Any]:
        """Return router inventory plus non-sensitive probing diagnostics."""
        clients = self.list_router_clients(max_age_seconds=max_age_seconds)
        diagnostics: Dict[str, Any] = {}
        if self._router_client_cache:
            diagnostics = dict(self._router_client_cache[2])
        return {
            "available": bool(clients),
            "client_count": len(clients),
            "clients": clients,
            "diagnostics": diagnostics,
        }

    def _active_router_drivers(self) -> List[BaseActionDriver]:
        """Return all active router drivers. Includes dummy if no real driver is available."""
        drivers = [driver for driver in self.router_drivers if not isinstance(driver, DummyActionDriver)]
        if drivers:
            return drivers
        # Fallback to the primary driver even if it is dummy, so actions can be simulated.
        if self.router_driver:
            return [self.router_driver]
        return []

    @staticmethod
    def _router_driver_diagnostics(driver: BaseActionDriver) -> Dict[str, Any]:
        diagnostics_method = getattr(driver, "get_inventory_diagnostics", None)
        if not callable(diagnostics_method):
            return {}
        payload = diagnostics_method()
        return dict(payload) if isinstance(payload, dict) else {}

    @staticmethod
    def _router_client_identity_key(item: Dict[str, Any]) -> str:
        mac = item.get("mac_address")
        if isinstance(mac, str) and mac:
            return f"mac:{mac.lower()}"
        ip_address = item.get("device_ip")
        return f"ip:{ip_address}"

    @staticmethod
    def _router_node_metadata(driver: BaseActionDriver, *, index: int) -> Dict[str, str]:
        config = getattr(driver, "config", {}) if isinstance(getattr(driver, "config", {}), dict) else {}
        node_id = str(config.get("node_id") or f"router-{index}")
        node_name = str(config.get("node_name") or config.get("ip") or node_id)
        router_ip = str(config.get("ip") or "")
        router_model = str(config.get("model") or driver.__class__.__name__)
        return {
            "node_id": node_id,
            "node_name": node_name,
            "router_ip": router_ip,
            "router_model": router_model,
        }

    @staticmethod
    def _annotate_router_client(item: Dict[str, Any], *, node_meta: Dict[str, str]) -> Dict[str, Any]:
        normalized = dict(item)
        normalized.setdefault("router_node_id", node_meta["node_id"])
        normalized.setdefault("router_node_name", node_meta["node_name"])
        normalized.setdefault("router_ip", node_meta["router_ip"])
        normalized.setdefault("router_model", node_meta["router_model"])
        normalized.setdefault("router_nodes", [node_meta["node_name"]])
        if isinstance(normalized.get("connection_type"), str) and normalized["connection_type"]:
            normalized.setdefault("connection_types", [normalized["connection_type"]])
        if isinstance(normalized.get("ssid"), str) and normalized["ssid"]:
            normalized.setdefault("ssids", [normalized["ssid"]])
        if isinstance(normalized.get("source_list"), list):
            normalized["source_list"] = [
                str(source_name)
                for source_name in normalized["source_list"]
                if isinstance(source_name, str) and source_name
            ]
        return normalized

    @staticmethod
    def _merge_router_client_entries(existing: Dict[str, Any], incoming: Dict[str, Any]) -> Dict[str, Any]:
        merged = dict(existing)
        for field_name in ("device_ip", "mac_address", "device_name", "hostname", "device_type", "manufacturer"):
            merged[field_name] = ActionManager._preferred_router_value(
                existing.get(field_name),
                incoming.get(field_name),
            )

        for list_field in ("source_list", "router_nodes", "connection_types", "ssids"):
            merged_values = {
                str(value)
                for value in merged.get(list_field, [])
                if isinstance(value, str) and value
            }
            merged_values.update(
                str(value)
                for value in incoming.get(list_field, [])
                if isinstance(value, str) and value
            )
            if merged_values:
                merged[list_field] = sorted(merged_values)

        merged_nodes = {
            str(value)
            for value in merged.get("router_nodes", [])
            if isinstance(value, str) and value
        }
        incoming_node_name = incoming.get("router_node_name")
        if isinstance(incoming_node_name, str) and incoming_node_name:
            merged_nodes.add(incoming_node_name)
        existing_node_name = merged.get("router_node_name")
        if isinstance(existing_node_name, str) and existing_node_name:
            merged_nodes.add(existing_node_name)
        if merged_nodes:
            merged["router_nodes"] = sorted(merged_nodes)
            if not merged.get("router_node_name"):
                merged["router_node_name"] = sorted(merged_nodes)[0]

        merged_connection_types = {
            str(value)
            for value in merged.get("connection_types", [])
            if isinstance(value, str) and value
        }
        incoming_connection_type = incoming.get("connection_type")
        if isinstance(incoming_connection_type, str) and incoming_connection_type:
            merged_connection_types.add(incoming_connection_type)
        existing_connection_type = merged.get("connection_type")
        if isinstance(existing_connection_type, str) and existing_connection_type:
            merged_connection_types.add(existing_connection_type)
        if merged_connection_types:
            merged["connection_types"] = sorted(merged_connection_types)
            merged["connection_type"] = ActionManager._preferred_router_value(
                existing.get("connection_type"),
                incoming.get("connection_type"),
            ) or sorted(merged_connection_types)[0]

        merged_ssids = {
            str(value)
            for value in merged.get("ssids", [])
            if isinstance(value, str) and value
        }
        for candidate in (merged.get("ssid"), incoming.get("ssid")):
            if isinstance(candidate, str) and candidate:
                merged_ssids.add(candidate)
        if merged_ssids:
            merged["ssids"] = sorted(merged_ssids)
            merged["ssid"] = ActionManager._preferred_router_value(
                existing.get("ssid"),
                incoming.get("ssid"),
            ) or sorted(merged_ssids)[0]

        merged["last_seen"] = ActionManager._preferred_router_value(
            existing.get("last_seen"),
            incoming.get("last_seen"),
        )
        return merged

    @staticmethod
    def _merge_router_diagnostics(target: Dict[str, Any], incoming: Dict[str, Any]) -> None:
        source_counts = target.setdefault("source_counts", {})
        for source_name, count in incoming.get("source_counts", {}).items():
            if not isinstance(source_name, str) or not isinstance(count, int):
                continue
            source_counts[source_name] = int(source_counts.get(source_name, 0)) + count

        attempts = target.setdefault("attempts", [])
        if isinstance(incoming.get("attempts"), list):
            attempts.extend(
                dict(item)
                for item in incoming["attempts"]
                if isinstance(item, dict)
            )

    @staticmethod
    def _preferred_router_value(existing: Any, incoming: Any) -> Any:
        for candidate in (incoming, existing):
            if not isinstance(candidate, str):
                continue
            if candidate.strip() and candidate.strip().lower() not in {"unknown", "none", "null"}:
                return candidate.strip()
        return incoming if incoming is not None else existing

    # --- Endpoint-level Actions ---
    def submit_endpoint_scan(
        self,
        profile: DeviceProfile,
        requested_by: str = "system",
        *,
        requires_approval: bool = True,
    ) -> EndpointJob:
        """Create a persistent scan job for one endpoint device."""
        request_payload = {
            "device_uid": profile.uid,
            "primary_identifier": profile.get_primary_identifier(),
            "ips": sorted(profile.ips),
            "macs": sorted(profile.macs),
            "action": "scan_endpoint",
        }
        return self.job_store.create_job(
            device_uid=profile.uid,
            job_type="scan_endpoint",
            requested_by=requested_by,
            request_payload=request_payload,
            requires_approval=requires_approval,
        )

    def submit_remediation_request(
        self,
        request: RemediationRequest,
        requested_by: str = "system",
    ) -> EndpointJob:
        """Create a persistent remediation job for a managed endpoint."""
        return self.job_store.create_job(
            device_uid=request.target_device_uid,
            job_type=request.action,
            requested_by=requested_by,
            request_payload=asdict(request),
            requires_approval=request.requires_approval,
        )

    def approve_job(self, job_id: str, approved_by: str) -> Optional[EndpointJob]:
        """Mark a pending job as approved by an operator."""
        return self.job_store.update_job(
            job_id,
            approval_status=APPROVAL_APPROVED,
            approved_by=approved_by,
        )

    def list_jobs(self) -> List[EndpointJob]:
        """Return all persisted endpoint jobs."""
        return self.job_store.list_jobs()

    def get_job_status(self, job_id: str) -> Optional[EndpointJob]:
        """Return one job by ID."""
        return self.job_store.get_job(job_id)

    def get_job_result(self, job_id: str) -> Optional[EndpointJobResult]:
        """Return one job result by ID."""
        return self.job_store.get_result(job_id)

    def resolve_endpoint_agent_target(self, profile: DeviceProfile) -> Optional[str]:
        """Return the configured or inferred agent target for one device."""
        if isinstance(self.endpoint_driver, EndpointActionDriver):
            return self.endpoint_driver.resolve_agent_target(profile=profile)
        return None

    def probe_endpoint_agent(self, profile: DeviceProfile) -> Dict[str, Any]:
        """Return a cached availability snapshot for one endpoint agent target."""
        if not isinstance(self.endpoint_driver, EndpointActionDriver):
            return {
                "state": "unavailable",
                "reachable": False,
                "target": None,
                "mode": "unavailable",
            }

        target = self.endpoint_driver.resolve_agent_target(profile=profile)
        if not target:
            return {
                "state": "unconfigured",
                "reachable": False,
                "target": None,
                "mode": "unconfigured",
            }

        cached_probe = self._agent_probe_cache.get(target)
        current_time = time.time()
        if cached_probe and current_time - cached_probe[0] < 15.0:
            return dict(cached_probe[1])

        probe_result = self.endpoint_driver.probe_agent(base_url=target)
        if not isinstance(probe_result, dict):
            probe_result = {
                "state": "error",
                "reachable": False,
                "target": target,
                "error_message": "Agent probe returned an invalid payload.",
            }
        probe_result.setdefault(
            "mode",
            "fixed" if self.endpoint_driver.config.get("base_url") else "per_device",
        )
        probe_result.setdefault("target", target)
        self._agent_probe_cache[target] = (current_time, dict(probe_result))
        return probe_result

    def execute_job(self, job_id: str) -> bool:
        """Execute one persisted endpoint job when its approval state allows it."""
        job = self.job_store.get_job(job_id)
        if not job:
            self.logger.warning("Cannot execute endpoint job %s: job not found.", job_id)
            return False

        if job.approval_status == APPROVAL_PENDING:
            self.logger.info("Endpoint job %s is waiting for approval.", job_id)
            self.job_store.update_job(job_id, status=JOB_STATUS_PENDING)
            return False
        if job.approval_status not in {APPROVAL_APPROVED, APPROVAL_NOT_REQUIRED}:
            self.logger.warning(
                "Endpoint job %s cannot execute with approval status %s.",
                job_id,
                job.approval_status,
            )
            self.job_store.update_job(
                job_id,
                status=JOB_STATUS_FAILED,
                error_message=f"Job cannot execute with approval status {job.approval_status}.",
            )
            return False

        # Only require endpoint_driver for endpoint-specific jobs
        if job.job_type in {"scan_endpoint", "remediate_threat"}:
            if not self.endpoint_driver:
                self.logger.warning("Cannot execute endpoint job %s: No endpoint driver is active.", job_id)
                self.job_store.update_job(job_id, status=JOB_STATUS_FAILED, error_message="No endpoint driver is active.")
                self.job_store.record_result(
                    job_id=job_id,
                    device_uid=job.device_uid,
                    success=False,
                    error_message="No endpoint driver is active.",
                )
                return False

        self.job_store.update_job(job_id, status=JOB_STATUS_RUNNING, error_message=None)
        if job.job_type == "scan_endpoint":
            return self._execute_scan_job(job)
        return self._execute_remediation_job(job)

    def trigger_scan(self, profile: DeviceProfile) -> List[Dict[str, Any]]:
        job = self.submit_endpoint_scan(profile)
        self.execute_job(job.job_id)
        result = self.job_store.get_result(job.job_id)
        if result and isinstance(result.output.get("findings"), list):
            return list(result.output["findings"])
        return []

    def remediate_threat(self, threat_info: Dict[str, Any]) -> bool:
        target_device_uid = self._resolve_target_device_uid(threat_info)
        if target_device_uid is None:
            self.logger.error("Cannot create remediation job without a target device identifier: %s", threat_info)
            return False
        request = RemediationRequest(
            action="remediate_threat",
            target_device_uid=target_device_uid,
            reason=str(threat_info.get("reason", "Endpoint remediation requested")),
            parameters=dict(threat_info),
            requires_approval=True,
        )
        job = self.submit_remediation_request(request)
        self.logger.info("Created remediation job %s and left it pending approval.", job.job_id)
        return False

    def _execute_scan_job(self, job: EndpointJob) -> bool:
        profile = self._build_profile_from_job(job)
        findings = self.endpoint_driver.trigger_scan(profile)
        driver_error = self._driver_error_message()
        success = driver_error is None
        self.job_store.record_result(
            job_id=job.job_id,
            device_uid=job.device_uid,
            success=success,
            output={"finding_count": len(findings), "findings": findings},
            error_message=driver_error,
        )
        self.job_store.update_job(
            job.job_id,
            status=JOB_STATUS_COMPLETED if success else JOB_STATUS_FAILED,
            error_message=driver_error,
        )
        return success

    def _execute_remediation_job(self, job: EndpointJob) -> bool:
        threat_info = self._build_threat_info_from_job(job)
        success = self.endpoint_driver.remediate_threat(threat_info)
        driver_error = self._driver_error_message()
        self.job_store.record_result(
            job_id=job.job_id,
            device_uid=job.device_uid,
            success=success,
            output={"threat_info": threat_info},
            error_message=None if success else driver_error or "Endpoint driver reported remediation failure.",
        )
        self.job_store.update_job(
            job.job_id,
            status=JOB_STATUS_COMPLETED if success else JOB_STATUS_FAILED,
            error_message=None if success else driver_error or "Endpoint driver reported remediation failure.",
        )
        return success

    @staticmethod
    def _build_profile_from_job(job: EndpointJob) -> DeviceProfile:
        """Reconstruct a minimal device profile from a persisted scan job."""
        payload = job.request_payload
        profile = DeviceProfile(uid=job.device_uid)
        for ip in payload.get("ips", []):
            if isinstance(ip, str) and ip:
                profile.ips.add(ip)
        for mac in payload.get("macs", []):
            if isinstance(mac, str) and mac:
                profile.macs.add(mac.lower())
        primary_identifier = payload.get("primary_identifier")
        if isinstance(primary_identifier, str) and primary_identifier and not primary_identifier.startswith("device:"):
            profile.hostnames.add(primary_identifier)
        return profile

    @staticmethod
    def _build_threat_info_from_job(job: EndpointJob) -> Dict[str, Any]:
        """Normalize one persisted remediation job into a driver threat payload."""
        payload = dict(job.request_payload)
        parameters = payload.get("parameters", {})
        threat_info = dict(parameters) if isinstance(parameters, dict) else {}
        threat_info.setdefault("device_uid", job.device_uid)
        reason = payload.get("reason")
        if isinstance(reason, str) and reason:
            threat_info.setdefault("reason", reason)
        requires_approval = payload.get("requires_approval")
        if isinstance(requires_approval, bool):
            threat_info.setdefault("requires_approval", requires_approval)
        return threat_info

    def _driver_error_message(self) -> Optional[str]:
        """Read the most recent endpoint-driver error message when available."""
        return getattr(self.endpoint_driver, "last_error_message", None)

    @staticmethod
    def _resolve_target_device_uid(threat_info: Dict[str, Any]) -> Optional[str]:
        """Resolve the best available target identifier for one remediation request."""
        for key in ("device_uid", "target_device_uid", "primary_identifier", "ip", "target_ip", "mac"):
            value = threat_info.get(key)
            if isinstance(value, str) and value:
                return value
        return None

    def _resolve_router_settings(self, settings: Dict[str, Any]) -> Dict[str, Any]:
        """Inject environment-backed router secrets without persisting them."""
        resolved_settings = dict(settings)
        router_password = get_router_password()
        if router_password:
            resolved_settings["password"] = router_password
        else:
            resolved_settings.pop("password", None)
        return resolved_settings

    def _resolve_endpoint_settings(self, settings: Dict[str, Any]) -> Dict[str, Any]:
        """Inject environment-backed endpoint-agent configuration without persisting it."""
        resolved_settings = dict(settings)

        agent_token = os.environ.get(AGENT_TOKEN_ENV)
        if agent_token and not resolved_settings.get("token"):
            resolved_settings["token"] = agent_token

        if resolved_settings.get("base_url"):
            return resolved_settings

        env_host = os.environ.get(AGENT_HOST_ENV)
        env_port = os.environ.get(AGENT_PORT_ENV)
        should_assume_local_agent = bool(agent_token or env_host or env_port)
        if not should_assume_local_agent:
            return resolved_settings

        host = env_host or str(resolved_settings.get("host") or resolved_settings.get("agent_host") or DEFAULT_AGENT_HOST)
        raw_port = env_port or resolved_settings.get("port") or resolved_settings.get("agent_port") or DEFAULT_AGENT_PORT
        try:
            port = int(raw_port)
        except (TypeError, ValueError):
            self.logger.warning("Invalid endpoint-agent port %r. Falling back to %s.", raw_port, DEFAULT_AGENT_PORT)
            port = DEFAULT_AGENT_PORT

        scheme = resolved_settings.get("scheme")
        if not isinstance(scheme, str) or not scheme:
            scheme = "http"
        resolved_settings["base_url"] = f"{scheme}://{host}:{port}"
        return resolved_settings
