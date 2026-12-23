"""Local execution engine for endpoint-agent jobs."""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, UTC
import os
from pathlib import Path
import platform
import shutil
import socket
from typing import TYPE_CHECKING, Any, Callable

from agent.config import AgentExecutionPolicy
from agent.models import AgentExecutionResult, AgentJobRequest

try:
    import psutil
except ModuleNotFoundError:  # pragma: no cover - optional runtime dependency
    psutil = None

if TYPE_CHECKING:
    from core.endpoint_scanner import EndpointScanner


@dataclass(frozen=True)
class AgentJobDefinition:
    """Static metadata about one supported job type."""

    name: str
    handler_name: str
    description: str
    destructive: bool = False
    requires_psutil: bool = False
    requires_file_path: bool = False


class AgentExecutor:
    """Execute a bounded set of local endpoint jobs."""

    _JOB_DEFINITIONS: tuple[AgentJobDefinition, ...] = (
        AgentJobDefinition(
            name="scan_endpoint",
            handler_name="_execute_scan_endpoint",
            description="Run a local endpoint scan and return any findings.",
        ),
        AgentJobDefinition(
            name="collect_processes",
            handler_name="_execute_collect_processes",
            description="Collect running-process metadata from the endpoint.",
            requires_psutil=True,
        ),
        AgentJobDefinition(
            name="collect_connections",
            handler_name="_execute_collect_connections",
            description="Collect active inet connections from the endpoint.",
            requires_psutil=True,
        ),
        AgentJobDefinition(
            name="quarantine_process",
            handler_name="_execute_quarantine_process",
            description="Terminate a running process by PID.",
            destructive=True,
            requires_psutil=True,
        ),
        AgentJobDefinition(
            name="quarantine_file",
            handler_name="_execute_quarantine_file",
            description="Move a file into the configured quarantine directory.",
            destructive=True,
            requires_file_path=True,
        ),
        AgentJobDefinition(
            name="delete_file",
            handler_name="_execute_delete_file",
            description="Delete one file from the local filesystem.",
            destructive=True,
            requires_file_path=True,
        ),
    )

    def __init__(
        self,
        *,
        quarantine_dir: Path | None = None,
        scanner_factory: Callable[[], "EndpointScanner"] | None = None,
        policy: AgentExecutionPolicy | None = None,
    ) -> None:
        resolved_policy = policy or AgentExecutionPolicy()
        if quarantine_dir is not None:
            resolved_policy = replace(resolved_policy, quarantine_dir=quarantine_dir)
        self.policy = resolved_policy
        self.quarantine_dir = self.policy.quarantine_dir
        self.scanner_factory = scanner_factory or self._default_scanner_factory
        self.execution_count = 0
        self.failure_count = 0

    def describe(self) -> dict[str, Any]:
        """Return endpoint metadata and supported capabilities."""
        capability_details = []
        enabled_capabilities = []
        for definition in self._JOB_DEFINITIONS:
            enabled, reason = self._check_definition_enabled(definition)
            if enabled:
                enabled_capabilities.append(definition.name)
            detail = {
                "name": definition.name,
                "description": definition.description,
                "destructive": definition.destructive,
                "enabled": enabled,
            }
            if reason:
                detail["reason"] = reason
            capability_details.append(detail)
        return {
            "hostname": socket.gethostname(),
            "platform": platform.system(),
            "platform_release": platform.release(),
            "agent_version": "0.1.0",
            "capabilities": enabled_capabilities,
            "capability_details": capability_details,
            "policy": self.policy.describe(),
        }

    def execute(self, request: AgentJobRequest) -> AgentExecutionResult:
        """Execute one requested job and return a structured result."""
        self.execution_count += 1
        definition = self._get_definition(request.job_type)
        if definition is None:
            self.failure_count += 1
            return AgentExecutionResult(success=False, error_message=f"Unsupported job type: {request.job_type}")

        enabled, reason = self._check_definition_enabled(definition, parameters=request.parameters)
        if not enabled:
            self.failure_count += 1
            return AgentExecutionResult(success=False, error_message=reason or "Job is disabled by policy.")

        handler = getattr(self, definition.handler_name)
        try:
            result = handler(request.parameters)
        except Exception as exc:
            result = AgentExecutionResult(
                success=False, error_message=f"Agent job failed ({type(exc).__name__})."
            )
        if not result.success:
            self.failure_count += 1
        return result

    def _execute_scan_endpoint(self, _parameters: dict[str, Any]) -> AgentExecutionResult:
        findings = self.scanner_factory().scan()
        return AgentExecutionResult(
            success=True,
            output={
                "finding_count": len(findings),
                "findings": findings,
            },
        )

    def _execute_collect_processes(self, _parameters: dict[str, Any]) -> AgentExecutionResult:
        if psutil is None:
            return AgentExecutionResult(success=False, error_message="psutil is not installed.")
        processes = []
        for proc in psutil.process_iter(["pid", "name", "exe", "username"]):
            try:
                processes.append(
                    {
                        "pid": proc.info["pid"],
                        "name": proc.info.get("name"),
                        "exe": proc.info.get("exe"),
                        "username": proc.info.get("username"),
                    }
                )
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        return AgentExecutionResult(success=True, output={"processes": processes})

    def _execute_collect_connections(self, _parameters: dict[str, Any]) -> AgentExecutionResult:
        if psutil is None:
            return AgentExecutionResult(success=False, error_message="psutil is not installed.")
        connections = []
        for conn in psutil.net_connections(kind="inet"):
            local = getattr(conn, "laddr", None)
            remote = getattr(conn, "raddr", None)
            connections.append(
                {
                    "pid": conn.pid,
                    "status": conn.status,
                    "local_address": f"{local.ip}:{local.port}" if local else None,
                    "remote_address": f"{remote.ip}:{remote.port}" if remote else None,
                }
            )
        return AgentExecutionResult(success=True, output={"connections": connections})

    def _execute_quarantine_process(self, parameters: dict[str, Any]) -> AgentExecutionResult:
        if psutil is None:
            return AgentExecutionResult(success=False, error_message="psutil is not installed.")
        pid = parameters.get("pid")
        if not isinstance(pid, int):
            return AgentExecutionResult(success=False, error_message="Missing or invalid integer PID.")
        try:
            process = psutil.Process(pid)
            process.kill()
            process.wait(timeout=10)
        except Exception as exc:
            return AgentExecutionResult(success=False, error_message=f"Failed to kill process {pid}: {exc}")
        return AgentExecutionResult(success=True, output={"pid": pid, "action": "killed"})

    def _execute_quarantine_file(self, parameters: dict[str, Any]) -> AgentExecutionResult:
        file_path = parameters.get("path")
        if not isinstance(file_path, str) or not file_path:
            return AgentExecutionResult(success=False, error_message="Missing file path.")
        source = Path(file_path).expanduser()
        if not source.exists():
            return AgentExecutionResult(success=False, error_message=f"File does not exist: {file_path}")

        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        timestamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        target = self.quarantine_dir / f"{timestamp}_{source.name}"
        shutil.move(str(source), target)
        return AgentExecutionResult(
            success=True,
            output={
                "original_path": str(source.resolve(strict=False)),
                "quarantine_path": str(target.resolve(strict=False)),
            },
        )

    def _execute_delete_file(self, parameters: dict[str, Any]) -> AgentExecutionResult:
        file_path = parameters.get("path")
        if not isinstance(file_path, str) or not file_path:
            return AgentExecutionResult(success=False, error_message="Missing file path.")
        normalized_path = Path(file_path).expanduser().resolve(strict=False)
        try:
            os.remove(normalized_path)
        except Exception as exc:
            return AgentExecutionResult(success=False, error_message=f"Failed to delete file {file_path}: {exc}")
        return AgentExecutionResult(success=True, output={"deleted_path": str(normalized_path)})

    def _get_definition(self, job_type: str) -> AgentJobDefinition | None:
        for definition in self._JOB_DEFINITIONS:
            if definition.name == job_type:
                return definition
        return None

    def _check_definition_enabled(
        self,
        definition: AgentJobDefinition,
        *,
        parameters: dict[str, Any] | None = None,
    ) -> tuple[bool, str | None]:
        if definition.requires_psutil and psutil is None:
            return False, "psutil is not installed."
        if definition.destructive and not self.policy.destructive_jobs_enabled:
            return False, "Destructive jobs are disabled by policy."
        if definition.name == "quarantine_process" and not self.policy.process_termination_enabled:
            return False, "Process termination is disabled by policy."
        if definition.requires_file_path and parameters is not None:
            file_path = parameters.get("path")
            if not isinstance(file_path, str) or not file_path:
                return False, "Missing file path."
            if not self.policy.is_path_allowed(Path(file_path)):
                return False, f"Path is outside the allowed roots: {file_path}"
        return True, None

    @staticmethod
    def _default_scanner_factory():
        from core.endpoint_scanner import EndpointScanner
        from integrations.threat_intel_manager import ThreatIntelManager

        return EndpointScanner(ThreatIntelManager(refresh_on_load=False))
