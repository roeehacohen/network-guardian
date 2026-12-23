"""Endpoint startup, policy, and offline collection contracts."""

from __future__ import annotations

import runpy
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from flask import Flask

from agent import auth, config, executor, main
from agent.models import AgentJobRequest


@pytest.fixture
def cli(monkeypatch):
    for name in (
        auth.AGENT_JWT_SECRET_ENV,
        auth.AGENT_TOKEN_ENV,
        config.AGENT_PORT_ENV,
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(main, "setup_logging", lambda: None)
    monkeypatch.setattr(main, "get_logger", lambda name: Mock())
    monkeypatch.setenv(config.AGENT_HOST_ENV, "localhost")
    monkeypatch.setenv(config.AGENT_PORT_ENV, "9191")


@pytest.mark.parametrize("use_waitress", [True, False])
def test_startup_serves_configured_app(cli, monkeypatch, use_waitress):
    bindings = []

    def serve(app, **options):
        bindings.append((app, options))

    monkeypatch.setenv(auth.AGENT_TOKEN_ENV, "example-only")
    monkeypatch.setattr(main, "serve", serve if use_waitress else None)
    monkeypatch.setattr(Flask, "run", serve)
    main.main()
    ((app, options),) = bindings
    assert options["host"] == "localhost"
    assert options["port"] == 9191
    if not use_waitress:
        assert not options["use_reloader"]
    assert app.test_client().get("/health").get_json()["auth_configured"]


def test_startup_rejects_incomplete_settings(cli, monkeypatch):
    monkeypatch.setattr(
        main, "serve", lambda *a, **kw: pytest.fail("unexpected server startup")
    )
    with pytest.raises(SystemExit, match="Missing agent token"):
        main.main()
    monkeypatch.setenv(config.AGENT_PORT_ENV, "invalid")
    with pytest.raises(SystemExit, match="Invalid agent port"):
        main.main()


def test_wsgi_rejects_incorrect_body_before_counting_a_job(cli, monkeypatch):
    monkeypatch.setenv(auth.AGENT_TOKEN_ENV, "example-only")
    app = runpy.run_module("agent.wsgi")["app"]
    headers = {"Authorization": "Bearer " + auth.AgentAuth.from_env().create_token({})}
    client = app.test_client()
    response = client.post("/jobs/execute", headers=headers, json=["invalid"])
    assert response.status_code == 400
    assert not response.get_json()["success"]
    assert client.get("/metrics").get_json() == {"jobs_executed": 0, "failed_jobs": 0}


def test_collection_degrades_when_dependency_is_unavailable(monkeypatch):
    monkeypatch.setattr(executor, "psutil", None)
    runner = executor.AgentExecutor()
    assert runner.describe()["capabilities"] == ["scan_endpoint"]
    result = runner.execute(AgentJobRequest(job_type="collect_processes"))
    assert not result.success
    assert runner.failure_count == 1


def test_collection_skips_unreadable_process_and_formats_addresses(monkeypatch):
    class Vanished:
        @property
        def info(self):
            raise executor.psutil.NoSuchProcess(42)

    process = {"pid": 1, "username": "tester", "exe": None, "name": "local"}
    processes = [Vanished(), SimpleNamespace(info=process)]
    local = SimpleNamespace(ip="127.0.0.1", port=9000)
    connections = [
        SimpleNamespace(pid=1, status="LISTEN", laddr=local, raddr=()),
        SimpleNamespace(pid=1, status="ESTABLISHED", laddr=(), raddr=local),
    ]
    monkeypatch.setattr(executor.psutil, "process_iter", lambda attrs: processes)
    monkeypatch.setattr(executor.psutil, "net_connections", lambda kind: connections)
    runner = executor.AgentExecutor()
    result = runner.execute(AgentJobRequest(job_type="collect_processes"))
    assert result.output == {"processes": [process]}
    result = runner.execute(AgentJobRequest(job_type="collect_connections"))
    first, second = result.output["connections"]
    assert first["remote_address"] is second["local_address"] is None
    assert first["local_address"] == second["remote_address"] == "127.0.0.1:9000"


def test_file_job_reports_invalid_missing_and_successful_paths(tmp_path, monkeypatch):
    policy = config.AgentExecutionPolicy(
        allowed_file_roots=(tmp_path,), destructive_jobs_enabled=True
    )
    runner = executor.AgentExecutor(policy=policy, quarantine_dir=tmp_path / "archive")
    assert runner.quarantine_dir == (tmp_path / "archive").resolve()
    file_path = str(tmp_path / "synthetic")
    # Interpose a memory-only filesystem at the deletion boundary.
    files = {file_path}

    def remove(path):
        if str(path) not in files:
            raise FileNotFoundError(path)
        files.remove(str(path))

    monkeypatch.setattr(executor, "os", SimpleNamespace(remove=remove))
    assert not runner.execute(AgentJobRequest(job_type="delete_file")).success
    data = {"path": file_path}
    assert not runner.execute(
        AgentJobRequest(job_type="quarantine_file", parameters=data)
    ).success
    request = AgentJobRequest(job_type="delete_file", parameters=data)
    assert runner.execute(request).output["deleted_path"] == file_path
    assert not runner.execute(request).success
    assert runner.failure_count == 3


def test_termination_policy_and_process_disappearance(monkeypatch):
    # A local fake ensures no process table is read or changed.
    class SimulatedProcess:
        def __init__(self, pid):
            if pid != 1:
                raise ProcessLookupError(pid)
            self.running = True

        def kill(self):
            self.running = False

        def wait(self, timeout):
            if self.running:
                raise TimeoutError

    monkeypatch.setattr(executor, "psutil", SimpleNamespace(Process=SimulatedProcess))
    policy = config.AgentExecutionPolicy(
        destructive_jobs_enabled=True, process_termination_enabled=True
    )
    runner = executor.AgentExecutor(policy=policy)
    job = "quarantine_process"
    assert not runner.execute(AgentJobRequest(job_type=job)).success
    assert not runner.execute(
        AgentJobRequest(job_type=job, parameters={"pid": 2})
    ).success
    result = runner.execute(AgentJobRequest(job_type=job, parameters={"pid": 1}))
    assert result.output["pid"] == 1
    assert runner.failure_count == 2
