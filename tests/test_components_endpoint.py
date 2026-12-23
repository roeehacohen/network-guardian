"""Offline integration between endpoint jobs, the agent API and its HTTP driver."""

from __future__ import annotations

import logging
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
import requests

from agent.api import create_app
from agent.auth import AgentAuth
from agent.executor import AgentExecutor
from agent.models import AgentJobRequest
from core import endpoint_scanner
from core.device_tracker import DeviceProfile
from core.drivers.endpoint_action_driver import EndpointActionDriver

LOGGER = logging.getLogger(__name__)


def test_scan_failure_is_counted_and_returned_to_caller():
    def unavailable():
        raise OSError("temporarily unavailable")

    executor = AgentExecutor(scanner_factory=unavailable)
    client = create_app(auth=AgentAuth("test"), executor=executor).test_client()
    response = client.post(
        "/jobs/execute",
        headers={"Authorization": "Bearer test"},
        json={"job_type": "scan_endpoint"},
    )
    assert response.is_json
    assert response.status_code >= 400
    assert response.get_json()["success"] is False
    assert client.get("/metrics").get_json() == {"jobs_executed": 1, "failed_jobs": 1}


@pytest.mark.parametrize("payload", [{}, {"success": None}, {"success": "false"}])
def test_incomplete_agent_reply_does_not_report_a_successful_scan(payload):
    session = Mock()
    session.post.return_value.status_code = 200
    session.post.return_value.json.return_value = payload
    driver = EndpointActionDriver({}, LOGGER, session=session)
    assert driver.trigger_scan(DeviceProfile()) == []
    assert driver.last_error_message


@pytest.mark.parametrize(
    ("payload", "status", "error"),
    [
        ([], 200, "invalid JSON body"),
        (ValueError(), 200, "non-JSON"),
        (None, 503, "HTTP 503"),
        ({"error_message": "not ready"}, 503, "not ready"),
        ({"success": False, "error_message": "busy"}, 200, "busy"),
        ({"success": True, "output": []}, 200, "non-object"),
        ({"success": True, "output": {"findings": 2}}, 200, "invalid findings"),
    ],
)
def test_bad_scan_reply_is_distinguishable_from_an_empty_result(payload, status, error):
    session = Mock()
    session.post.return_value.status_code = status
    session.post.return_value.json.side_effect = [payload]
    driver = EndpointActionDriver({}, LOGGER, session=session)
    assert driver.trigger_scan(DeviceProfile()) == []
    assert error in driver.last_error_message


def test_health_and_job_report_transport_failures():
    session = Mock()
    session.post.side_effect = session.get.side_effect = requests.Timeout("busy")
    driver = EndpointActionDriver({}, LOGGER, session=session)
    assert driver.trigger_scan(DeviceProfile()) == []
    assert "busy" in driver.last_error_message
    health = driver.probe_agent(base_url="https://agent.invalid")
    assert health["state"] == "offline"
    assert not health["reachable"]


@pytest.mark.parametrize(
    "payload, status", [(ValueError(), 200), ([], 200), ({"status": "ok"}, 500)]
)
def test_unusable_health_responses_are_not_online(payload, status):
    session = Mock()
    session.get.return_value.status_code = status
    session.get.return_value.json.side_effect = [payload]
    driver = EndpointActionDriver({}, LOGGER, session=session)
    health = driver.probe_agent(base_url="https://agent.invalid")
    assert health["state"] == "error"
    assert not health["reachable"]


@pytest.mark.parametrize(
    "config, expected, timeout",
    [
        (
            {"host": "2001:db8::1", "port": "8181", "timeout_seconds": "1.5"},
            "http://[2001:db8::1]:8181",
            1.5,
        ),
        (
            {"host": "https://agent.invalid/", "timeout_seconds": "invalid"},
            "https://agent.invalid",
            30.0,
        ),
        (
            {"host": "local.invalid", "scheme": "https", "timeout_seconds": "-1"},
            "https://local.invalid:8090",
            30.0,
        ),
    ],
)
def test_target_and_timeout_normalization(config, expected, timeout):
    driver = EndpointActionDriver(config, LOGGER)
    assert driver.resolve_agent_target() == expected
    assert driver.timeout_seconds == timeout
    assert driver.resolve_agent_target(
        threat_info={"management_url": "https://example.invalid/"}
    ) == ("https://example.invalid")


def test_driver_handles_endpoint_without_a_target(monkeypatch):
    driver = EndpointActionDriver({}, LOGGER, session=Mock())
    monkeypatch.setattr(driver, "resolve_agent_target", lambda **kwargs: "")
    assert driver.trigger_scan(DeviceProfile()) == []
    assert driver.last_error_message
    assert not driver.remediate_threat({})
    assert driver.last_error_message


@pytest.mark.parametrize("outcomes", [[False], [True, False]])
def test_driver_reports_partial_job_failure(outcomes):
    session = Mock()
    session.post.return_value.status_code = 200
    session.post.return_value.json.side_effect = [
        {"success": success, "error_message": "failed"} for success in outcomes
    ]
    driver = EndpointActionDriver({}, LOGGER, session=session)
    assert not driver.remediate_threat({"pid": 1, "executable_path": "placeholder"})
    assert driver.last_error_message == "failed"
    assert not driver.remediate_threat({})
    assert not driver.quarantine_device("unknown", "test")
    assert not driver.release_from_quarantine("unknown")


class InProcessAgent:
    """Exercise the driver's request and response contracts through Flask, without sockets."""

    def __init__(self, app):
        self.client = app.test_client()

    def post(self, url, *, json, headers, **kwargs):
        response = self.client.post(url, headers=headers, json=json)
        return SimpleNamespace(status_code=response.status_code, json=response.get_json)


def test_agent_and_controller_round_trip_with_synthetic_artifacts(
    monkeypatch, tmp_path
):
    sample = tmp_path / "sample.txt"
    sample.write_bytes(b"abc")
    expected_hash = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    intel = SimpleNamespace(
        is_malicious_hash=lambda value: value == expected_hash,
        is_malicious_ip=lambda ip: ip == "192.0.2.12",
    )
    scanner = endpoint_scanner.EndpointScanner(intel)
    records = [
        SimpleNamespace(info={"pid": 1, "name": "gone", "exe": None}),
        SimpleNamespace(
            info={"pid": 2, "name": "stale", "exe": str(tmp_path / "gone")}
        ),
        SimpleNamespace(info={"pid": 3, "name": "sample", "exe": str(sample)}),
    ]
    connection = SimpleNamespace(
        pid=3,
        status="ESTABLISHED",
        laddr=SimpleNamespace(ip="192.0.2.11", port=9999),
        raddr=SimpleNamespace(ip="192.0.2.12", port=443),
    )
    monkeypatch.setattr(endpoint_scanner.psutil, "process_iter", lambda attrs: records)
    monkeypatch.setattr(
        endpoint_scanner.psutil, "net_connections", lambda kind: [connection]
    )
    executor = AgentExecutor(scanner_factory=lambda: scanner)
    session = InProcessAgent(create_app(auth=AgentAuth("fixture"), executor=executor))
    driver = EndpointActionDriver({"token": "fixture"}, LOGGER, session=session)
    process, network = driver.trigger_scan(DeviceProfile(uid="sample"))
    assert process["file_hash"] == expected_hash
    assert process["pid"] == network["pid"] == 3
    assert network["remote_address"] == "192.0.2.12:443"
    assert driver.remediate_threat({"agent_job_type": "collect_processes"})
    assert not driver.remediate_threat(
        {"agent_job_type": "unsupported", "parameters": {}}
    )
    assert session.client.get("/metrics").get_json() == {
        "jobs_executed": 3,
        "failed_jobs": 1,
    }


def test_default_scanner_handles_disappearing_processes(monkeypatch, tmp_path):
    class Gone:
        @property
        def info(self):
            raise endpoint_scanner.psutil.NoSuchProcess(22)

    records = [
        Gone(),
        SimpleNamespace(info={"name": "incomplete"}),
        SimpleNamespace(info={"pid": 2, "name": "directory", "exe": str(tmp_path)}),
    ]
    monkeypatch.setattr(endpoint_scanner.psutil, "process_iter", lambda attrs: records)
    monkeypatch.setattr(endpoint_scanner.psutil, "net_connections", lambda kind: [])
    result = AgentExecutor().execute(AgentJobRequest(job_type="scan_endpoint"))
    assert result.success
    assert result.output == {"finding_count": 0, "findings": []}


@pytest.mark.parametrize("unavailable", ["process_iter", "net_connections"])
def test_provider_outage_does_not_report_a_clean_scan(monkeypatch, unavailable):
    def fail(*args, **kwargs):
        raise PermissionError("temporarily unavailable")

    monkeypatch.setattr(endpoint_scanner.psutil, "process_iter", lambda attrs: [])
    monkeypatch.setattr(endpoint_scanner.psutil, "net_connections", lambda kind: [])
    monkeypatch.setattr(endpoint_scanner.psutil, unavailable, fail)
    runner = AgentExecutor()
    result = runner.execute(AgentJobRequest(job_type="scan_endpoint"))
    assert not result.success
    assert result.error_message
    assert runner.failure_count == 1


@pytest.mark.parametrize(
    "data, expected",
    [
        (TimeoutError(), None),
        (OSError("unavailable"), None),
        (b"", None),
        (b"\xff\xfe", None),
        (b"fixture\nignored", "fixture"),
    ],
)
def test_service_metadata_handles_failed_or_incomplete_reads(
    monkeypatch, data, expected
):
    from contextlib import contextmanager
    from core import active_scanner

    closed = []

    @contextmanager
    def connection(*args, **kwargs):
        try:
            yield SimpleNamespace(recv=Mock(side_effect=[data]))
        finally:
            closed.append(True)

    monkeypatch.setattr(active_scanner.socket, "create_connection", connection)
    result = active_scanner.ActiveServiceIdentifier().identify_service(
        "fixture.invalid", 0
    )
    assert result == expected
    assert closed == [True]
