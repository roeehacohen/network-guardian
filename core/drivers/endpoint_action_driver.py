#!/usr/bin/env python3
"""HTTP-backed action driver for endpoint-agent scans and remediation."""

from __future__ import annotations

import logging
from threading import local
from typing import Any, Dict, List, Optional

import requests

from core.drivers.base import BaseActionDriver
from core.device_tracker import DeviceProfile

DEFAULT_AGENT_SCHEME = "http"
DEFAULT_AGENT_HOST = "127.0.0.1"
DEFAULT_AGENT_PORT = 8090
DEFAULT_TIMEOUT_SECONDS = 30.0


class EndpointActionDriver(BaseActionDriver):
    """Execute endpoint actions by submitting authenticated jobs to an agent."""

    def __init__(
        self,
        config: Dict[str, Any],
        logger: logging.Logger,
        session: requests.Session | None = None,
    ) -> None:
        self.logger = logger
        self.config = dict(config)
        self.session = session or requests.Session()
        self.timeout_seconds = self._coerce_timeout(self.config.get("timeout_seconds"))
        self.verify_tls = bool(self.config.get("verify_tls", True))
        self._request_state = local()

    @property
    def last_error_message(self) -> str | None:
        return getattr(self._request_state, "error", None)

    @last_error_message.setter
    def last_error_message(self, message: str | None) -> None:
        self._request_state.error = message

    def trigger_scan(self, profile: DeviceProfile) -> List[Dict[str, Any]]:
        """Request a remote endpoint scan and return normalized findings."""
        self.last_error_message = None
        self.logger.info("Triggering agent scan for device %s", profile.get_primary_identifier())
        base_url = self.resolve_agent_target(profile=profile)
        if not base_url:
            self.last_error_message = "No agent target could be resolved."
            self.logger.error("Endpoint scan failed for %s: %s", profile.uid, self.last_error_message)
            return []

        payload = self._execute_job(
            base_url=base_url,
            job_type="scan_endpoint",
            parameters={
                "device_uid": profile.uid,
                "primary_identifier": profile.get_primary_identifier(),
                "ips": sorted(profile.ips),
                "macs": sorted(profile.macs),
                "hostnames": sorted(profile.hostnames),
            },
        )
        if payload is None:
            return []

        output = payload.get("output", {})
        if not isinstance(output, dict):
            self.last_error_message = "Endpoint scan returned a non-object output payload."
            self.logger.error("%s for %s", self.last_error_message, profile.uid)
            return []

        findings = output.get("findings", [])
        if not isinstance(findings, list):
            self.last_error_message = "Endpoint scan returned invalid findings."
            self.logger.error("%s for %s", self.last_error_message, profile.uid)
            return []
        return findings

    def remediate_threat(self, threat_info: Dict[str, Any]) -> bool:
        """Request remote remediation jobs from the endpoint agent."""
        self.last_error_message = None
        self.logger.warning("Attempting remote remediation via agent: %s", threat_info)
        base_url = self.resolve_agent_target(threat_info=threat_info)
        if not base_url:
            self.last_error_message = "No agent target could be resolved."
            self.logger.error("Remediation failed: %s", self.last_error_message)
            return False

        explicit_job_type = threat_info.get("agent_job_type")
        explicit_parameters = threat_info.get("parameters")
        if isinstance(explicit_job_type, str) and explicit_job_type:
            if not isinstance(explicit_parameters, dict):
                explicit_parameters = dict(threat_info)
            return self._execute_job(
                base_url=base_url,
                job_type=explicit_job_type,
                parameters=explicit_parameters,
            ) is not None

        pid = threat_info.get("pid")
        executable_path = threat_info.get("executable_path")
        if not isinstance(pid, int) or not isinstance(executable_path, str) or not executable_path:
            self.last_error_message = "Missing PID or executable path."
            self.logger.error("Remediation failed: %s", self.last_error_message)
            return False

        if self._execute_job(
            base_url=base_url,
            job_type="quarantine_process",
            parameters={"pid": pid},
        ) is None:
            return False

        file_job_type = "quarantine_file" if threat_info.get("file_action") == "quarantine" else "delete_file"
        if self._execute_job(
            base_url=base_url,
            job_type=file_job_type,
            parameters={"path": executable_path},
        ) is None:
            return False

        return True

    def quarantine_device(self, mac: str, reason: str) -> bool:
        """This driver does not manage network quarantine."""
        return False

    def release_from_quarantine(self, mac: str) -> bool:
        """This driver does not manage network quarantine."""
        return False

    def resolve_agent_target(
        self,
        *,
        profile: DeviceProfile | None = None,
        threat_info: Dict[str, Any] | None = None,
    ) -> str:
        """Return the target agent base URL for a profile or threat context."""
        return self._resolve_base_url(profile=profile, threat_info=threat_info)

    def _resolve_base_url(
        self,
        *,
        profile: DeviceProfile | None = None,
        threat_info: Dict[str, Any] | None = None,
    ) -> str:
        """Resolve the best agent base URL from threat, config, or device data."""
        threat_info = threat_info or {}

        for key in ("agent_base_url", "management_url"):
            value = threat_info.get(key)
            if isinstance(value, str) and value:
                return self._normalize_base_url(value)

        configured_base_url = self.config.get("base_url")
        if isinstance(configured_base_url, str) and configured_base_url:
            return self._normalize_base_url(configured_base_url)

        port = self._coerce_port(
            threat_info.get("agent_port", self.config.get("port", self.config.get("agent_port")))
        )
        for candidate in (
            threat_info.get("management_ip"),
            threat_info.get("agent_host"),
            threat_info.get("target_ip"),
            threat_info.get("ip"),
            self.config.get("host"),
            self.config.get("agent_host"),
            sorted(profile.ips)[0] if profile and profile.ips else None,
            DEFAULT_AGENT_HOST,
        ):
            if isinstance(candidate, str) and candidate:
                return self._build_base_url(candidate, port)

        return self._build_base_url(DEFAULT_AGENT_HOST, port)

    def _execute_job(
        self,
        *,
        base_url: str,
        job_type: str,
        parameters: Dict[str, Any],
    ) -> Optional[Dict[str, Any]]:
        """Submit one job to the endpoint agent and return the parsed response."""
        job_url = f"{base_url}/jobs/execute"
        try:
            response = self.session.post(
                job_url,
                json={"job_type": job_type, "parameters": parameters},
                headers=self._build_headers(),
                timeout=self.timeout_seconds,
                verify=self.verify_tls,
            )
        except requests.RequestException as exc:
            self.last_error_message = f"Agent request failed: {exc}"
            self.logger.error("Agent request failed for %s: %s", job_url, exc)
            return None

        try:
            payload = response.json()
        except ValueError:
            self.last_error_message = "Agent returned a non-JSON response."
            self.logger.error("%s for %s", self.last_error_message, job_url)
            return None

        if response.status_code >= 400:
            error_message = payload.get("error_message") if isinstance(payload, dict) else None
            self.last_error_message = error_message or f"Agent returned HTTP {response.status_code}."
            self.logger.error(
                "Agent rejected job %s at %s with status %s: %s",
                job_type,
                job_url,
                response.status_code,
                self.last_error_message,
            )
            return None

        if not isinstance(payload, dict):
            self.last_error_message = "Agent returned an invalid JSON body."
            self.logger.error("%s for %s", self.last_error_message, job_url)
            return None
        if payload.get("success") is not True:
            self.last_error_message = str(payload.get("error_message", "Unknown error"))
            self.logger.error(
                "Agent job %s failed at %s: %s",
                job_type,
                job_url,
                self.last_error_message,
            )
            return None
        return payload

    def probe_agent(self, *, base_url: str) -> Dict[str, Any]:
        """Probe an agent health endpoint and return a compact status summary."""
        health_url = f"{base_url}/health"
        try:
            response = self.session.get(
                health_url,
                timeout=min(self.timeout_seconds, 1.5),
                verify=self.verify_tls,
            )
        except requests.RequestException as exc:
            return {
                "state": "offline",
                "reachable": False,
                "target": base_url,
                "error_message": str(exc),
            }

        try:
            payload = response.json()
        except ValueError:
            payload = {}

        if response.status_code >= 400:
            return {
                "state": "error",
                "reachable": False,
                "target": base_url,
                "error_message": f"HTTP {response.status_code}",
            }

        if not isinstance(payload, dict):
            payload = {}

        return {
            "state": "online" if payload.get("status") == "ok" else "error",
            "reachable": payload.get("status") == "ok",
            "target": base_url,
            "hostname": payload.get("hostname"),
            "platform": payload.get("platform"),
            "auth_configured": payload.get("auth_configured"),
            "capabilities": payload.get("capabilities", []),
        }

    def _build_headers(self) -> Dict[str, str]:
        """Build the outbound headers for one agent request."""
        headers = {"Content-Type": "application/json"}
        token = self.config.get("token")
        if isinstance(token, str) and token:
            headers["Authorization"] = f"Bearer {token}"
        return headers

    def _build_base_url(self, host: str, port: int) -> str:
        """Build a normalized base URL from discrete host settings."""
        if host.startswith("http://") or host.startswith("https://"):
            return self._normalize_base_url(host)
        scheme = self.config.get("scheme")
        if not isinstance(scheme, str) or not scheme:
            scheme = DEFAULT_AGENT_SCHEME
        formatted_host = self._format_host(host)
        return f"{scheme}://{formatted_host}:{port}"

    @staticmethod
    def _normalize_base_url(base_url: str) -> str:
        """Remove a trailing slash so route joining stays stable."""
        return base_url.rstrip("/")

    @staticmethod
    def _format_host(host: str) -> str:
        """Bracket raw IPv6 addresses before composing a URL."""
        if ":" in host and not host.startswith("[") and not host.endswith("]"):
            return f"[{host}]"
        return host

    @staticmethod
    def _coerce_port(value: Any) -> int:
        """Parse the configured agent port or fall back to the default."""
        if isinstance(value, int):
            return value
        if isinstance(value, str) and value.isdigit():
            return int(value)
        return DEFAULT_AGENT_PORT

    @staticmethod
    def _coerce_timeout(value: Any) -> float:
        """Parse a request timeout or fall back to the default."""
        if isinstance(value, (int, float)) and value > 0:
            return float(value)
        if isinstance(value, str):
            try:
                parsed = float(value)
            except ValueError:
                return DEFAULT_TIMEOUT_SECONDS
            if parsed > 0:
                return parsed
        return DEFAULT_TIMEOUT_SECONDS
