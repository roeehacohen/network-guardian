"""Runtime configuration helpers for the Network Guardian endpoint agent."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path


DEFAULT_AGENT_HOST = "127.0.0.1"
DEFAULT_AGENT_PORT = 8090
DEFAULT_QUARANTINE_DIR_NAME = "agent_quarantine"
AGENT_HOST_ENV = "NETWORK_GUARDIAN_AGENT_HOST"
AGENT_PORT_ENV = "NETWORK_GUARDIAN_AGENT_PORT"
AGENT_DEBUG_ENV = "NETWORK_GUARDIAN_AGENT_DEBUG"
AGENT_THREADED_ENV = "NETWORK_GUARDIAN_AGENT_THREADED"
AGENT_ENABLE_DESTRUCTIVE_JOBS_ENV = "NETWORK_GUARDIAN_AGENT_ENABLE_DESTRUCTIVE_JOBS"
AGENT_ALLOW_PROCESS_TERMINATION_ENV = "NETWORK_GUARDIAN_AGENT_ALLOW_PROCESS_TERMINATION"
AGENT_ALLOWED_FILE_ROOTS_ENV = "NETWORK_GUARDIAN_AGENT_ALLOWED_FILE_ROOTS"
AGENT_QUARANTINE_DIR_ENV = "NETWORK_GUARDIAN_AGENT_QUARANTINE_DIR"


@dataclass(frozen=True)
class AgentServerConfig:
    """Network binding and Flask runtime options for the endpoint agent."""

    host: str = DEFAULT_AGENT_HOST
    port: int = DEFAULT_AGENT_PORT
    debug: bool = False
    threaded: bool = True


@dataclass(frozen=True)
class AgentExecutionPolicy:
    """Local safety policy applied before destructive endpoint jobs run."""

    quarantine_dir: Path = Path(DEFAULT_QUARANTINE_DIR_NAME)
    destructive_jobs_enabled: bool = False
    process_termination_enabled: bool = False
    allowed_file_roots: tuple[Path, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "quarantine_dir", _normalize_path(self.quarantine_dir))
        object.__setattr__(
            self,
            "allowed_file_roots",
            tuple(_normalize_path(root) for root in self.allowed_file_roots),
        )

    def is_path_allowed(self, path: Path) -> bool:
        """Return whether a requested file path is inside the configured roots."""
        if not self.allowed_file_roots:
            return False
        normalized = _normalize_path(path)
        return any(normalized == root or root in normalized.parents for root in self.allowed_file_roots)

    def describe(self) -> dict[str, object]:
        """Return a JSON-safe representation of the active execution policy."""
        return {
            "quarantine_dir": str(self.quarantine_dir),
            "destructive_jobs_enabled": self.destructive_jobs_enabled,
            "process_termination_enabled": self.process_termination_enabled,
            "allowed_file_roots": [str(root) for root in self.allowed_file_roots],
        }


def load_server_config_from_env() -> AgentServerConfig:
    """Build the server runtime configuration from environment variables."""
    host = os.environ.get(AGENT_HOST_ENV, DEFAULT_AGENT_HOST).strip() or DEFAULT_AGENT_HOST
    port_text = os.environ.get(AGENT_PORT_ENV, str(DEFAULT_AGENT_PORT))
    try:
        port = int(port_text)
    except ValueError as exc:
        raise SystemExit(f"Invalid agent port: {port_text}") from exc
    return AgentServerConfig(
        host=host,
        port=port,
        debug=_parse_bool_env(AGENT_DEBUG_ENV, default=False),
        threaded=_parse_bool_env(AGENT_THREADED_ENV, default=True),
    )


def load_execution_policy_from_env() -> AgentExecutionPolicy:
    """Build the execution policy from environment variables."""
    raw_roots = os.environ.get(AGENT_ALLOWED_FILE_ROOTS_ENV, "")
    allowed_roots = tuple(
        Path(item.strip())
        for item in raw_roots.split(os.pathsep)
        if item.strip()
    )
    quarantine_dir = Path(os.environ.get(AGENT_QUARANTINE_DIR_ENV, DEFAULT_QUARANTINE_DIR_NAME))
    return AgentExecutionPolicy(
        quarantine_dir=quarantine_dir,
        destructive_jobs_enabled=_parse_bool_env(AGENT_ENABLE_DESTRUCTIVE_JOBS_ENV, default=False),
        process_termination_enabled=_parse_bool_env(AGENT_ALLOW_PROCESS_TERMINATION_ENV, default=False),
        allowed_file_roots=allowed_roots,
    )


def _parse_bool_env(name: str, *, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _normalize_path(path: Path) -> Path:
    return Path(path).expanduser().resolve(strict=False)
