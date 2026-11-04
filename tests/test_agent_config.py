from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agent.config import (
    AGENT_ALLOWED_FILE_ROOTS_ENV,
    AGENT_ALLOW_PROCESS_TERMINATION_ENV,
    AGENT_DEBUG_ENV,
    AGENT_ENABLE_DESTRUCTIVE_JOBS_ENV,
    AGENT_HOST_ENV,
    AGENT_PORT_ENV,
    AGENT_QUARANTINE_DIR_ENV,
    AGENT_THREADED_ENV,
    load_execution_policy_from_env,
    load_server_config_from_env,
)


def test_load_server_config_from_env(monkeypatch) -> None:
    monkeypatch.setenv(AGENT_HOST_ENV, "0.0.0.0")
    monkeypatch.setenv(AGENT_PORT_ENV, "9100")
    monkeypatch.setenv(AGENT_DEBUG_ENV, "true")
    monkeypatch.setenv(AGENT_THREADED_ENV, "false")

    config = load_server_config_from_env()

    assert config.host == "0.0.0.0"
    assert config.port == 9100
    assert config.debug is True
    assert config.threaded is False


def test_load_execution_policy_from_env(monkeypatch, tmp_path: Path) -> None:
    allowed_one = tmp_path / "one"
    allowed_two = tmp_path / "two"
    quarantine_dir = tmp_path / "quarantine"
    raw_roots = os.pathsep.join([str(allowed_one), str(allowed_two)])
    monkeypatch.setenv(AGENT_ALLOWED_FILE_ROOTS_ENV, raw_roots)
    monkeypatch.setenv(AGENT_ENABLE_DESTRUCTIVE_JOBS_ENV, "false")
    monkeypatch.setenv(AGENT_ALLOW_PROCESS_TERMINATION_ENV, "false")
    monkeypatch.setenv(AGENT_QUARANTINE_DIR_ENV, str(quarantine_dir))

    policy = load_execution_policy_from_env()

    assert policy.destructive_jobs_enabled is False
    assert policy.process_termination_enabled is False
    assert policy.quarantine_dir == quarantine_dir.resolve()
    assert policy.allowed_file_roots == (
        allowed_one.resolve(),
        allowed_two.resolve(),
    )


def test_execution_policy_defaults_are_read_only(monkeypatch, tmp_path: Path) -> None:
    for name in (AGENT_ENABLE_DESTRUCTIVE_JOBS_ENV, AGENT_ALLOW_PROCESS_TERMINATION_ENV, AGENT_ALLOWED_FILE_ROOTS_ENV):
        monkeypatch.delenv(name, raising=False)
    policy = load_execution_policy_from_env()
    assert policy.destructive_jobs_enabled is False
    assert policy.process_termination_enabled is False
    assert not policy.is_path_allowed(tmp_path / "file")
