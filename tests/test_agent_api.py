from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agent.api import create_app
from agent.auth import AgentAuth
from agent.models import AgentExecutionResult, AgentJobRequest


class FakeExecutor:
    def describe(self) -> dict:
        return {
            "hostname": "test-host",
            "platform": "TestOS",
            "platform_release": "1.0",
            "agent_version": "0.1.0",
            "capabilities": ["scan_endpoint"],
        }

    def execute(self, request: AgentJobRequest) -> AgentExecutionResult:
        if request.job_type == "scan_endpoint":
            return AgentExecutionResult(success=True, output={"finding_count": 1})
        return AgentExecutionResult(success=False, error_message="unsupported")


def test_agent_health_and_capabilities_routes() -> None:
    app = create_app(auth=AgentAuth("secret-token"), executor=FakeExecutor())
    client = app.test_client()

    health = client.get("/health")
    capabilities = client.get("/capabilities")

    assert health.status_code == 200
    assert health.get_json()["status"] == "ok"
    assert health.get_json()["auth_configured"] is True

    assert capabilities.status_code == 200
    assert "scan_endpoint" in capabilities.get_json()["capabilities"]


def test_agent_execute_requires_authentication() -> None:
    app = create_app(auth=AgentAuth("secret-token"), executor=FakeExecutor())
    client = app.test_client()

    response = client.post("/jobs/execute", json={"job_type": "scan_endpoint", "parameters": {}})

    assert response.status_code == 401
    assert response.get_json()["success"] is False


def test_agent_execute_runs_authorized_job() -> None:
    app = create_app(auth=AgentAuth("secret-token"), executor=FakeExecutor())
    client = app.test_client()

    response = client.post(
        "/jobs/execute",
        json={"job_type": "scan_endpoint", "parameters": {}},
        headers={"Authorization": "Bearer secret-token"},
    )

    assert response.status_code == 200
    payload = response.get_json()
    assert payload["success"] is True
    assert payload["output"]["finding_count"] == 1


def test_agent_execute_rejects_invalid_request_without_execution() -> None:
    class RejectExecutor(FakeExecutor):
        def execute(self, request):
            raise AssertionError("Invalid payload reached the executor")

    client = create_app(auth=AgentAuth("secret-token"), executor=RejectExecutor()).test_client()
    for payload in ({}, {"job_type": ""}, {"job_type": "scan_endpoint", "parameters": []}):
        response = client.post("/jobs/execute", json=payload, headers={"Authorization": "Bearer secret-token"})
        assert response.status_code == 400
        assert response.get_json()["success"] is False
