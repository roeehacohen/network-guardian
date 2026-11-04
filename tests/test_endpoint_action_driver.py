from __future__ import annotations

import json
import logging
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core.action_manager import ActionManager  # noqa: E402
from core.device_tracker import DeviceProfile  # noqa: E402
from core.drivers.endpoint_action_driver import EndpointActionDriver  # noqa: E402


class FakeResponse:
    def __init__(self, payload: dict, status_code: int = 200) -> None:
        self._payload = payload
        self.status_code = status_code

    def json(self) -> dict:
        return self._payload


class FakeSession:
    def __init__(self, responses: list[FakeResponse]) -> None:
        self.responses = list(responses)
        self.calls: list[dict] = []

    def post(self, url: str, json: dict, headers: dict, timeout: float, verify: bool) -> FakeResponse:
        self.calls.append(
            {
                "url": url,
                "json": json,
                "headers": headers,
                "timeout": timeout,
                "verify": verify,
            }
        )
        return self.responses.pop(0)

    def get(self, url: str, timeout: float, verify: bool) -> FakeResponse:
        self.calls.append(
            {
                "url": url,
                "timeout": timeout,
                "verify": verify,
                "method": "GET",
            }
        )
        return self.responses.pop(0)


def test_trigger_scan_uses_configured_agent_and_returns_findings() -> None:
    session = FakeSession(
        [
            FakeResponse(
                {
                    "success": True,
                    "output": {"finding_count": 1, "findings": [{"type": "MALWARE_HIT"}]},
                }
            )
        ]
    )
    driver = EndpointActionDriver(
        config={
            "base_url": "http://agent.example:8090/",
            "token": "secret-token",
            "timeout_seconds": 12,
            "verify_tls": False,
        },
        logger=logging.getLogger("test"),
        session=session,
    )
    profile = DeviceProfile(uid="device-1")
    profile.ips.add("192.168.1.25")
    profile.macs.add("aa:bb:cc:dd:ee:ff")

    findings = driver.trigger_scan(profile)

    assert findings == [{"type": "MALWARE_HIT"}]
    assert len(session.calls) == 1
    assert session.calls[0]["url"] == "http://agent.example:8090/jobs/execute"
    assert session.calls[0]["headers"]["Authorization"] == "Bearer secret-token"
    assert session.calls[0]["json"]["job_type"] == "scan_endpoint"
    assert session.calls[0]["timeout"] == 12.0
    assert session.calls[0]["verify"] is False


def test_trigger_scan_falls_back_to_device_ip_when_no_base_url_is_configured() -> None:
    session = FakeSession([FakeResponse({"success": True, "output": {"finding_count": 0, "findings": []}})])
    driver = EndpointActionDriver(config={}, logger=logging.getLogger("test"), session=session)
    profile = DeviceProfile(uid="device-2")
    profile.ips.add("192.168.1.77")

    findings = driver.trigger_scan(profile)

    assert findings == []
    assert session.calls[0]["url"] == "http://192.168.1.77:8090/jobs/execute"


def test_remediate_threat_submits_process_and_file_jobs() -> None:
    session = FakeSession(
        [
            FakeResponse({"success": True, "output": {"pid": 4321, "action": "killed"}}),
            FakeResponse({"success": True, "output": {"deleted_path": "/tmp/bad.bin"}}),
        ]
    )
    driver = EndpointActionDriver(
        config={"base_url": "https://agent.example:9443", "token": "secret-token"},
        logger=logging.getLogger("test"),
        session=session,
    )

    success = driver.remediate_threat({"pid": 4321, "executable_path": "/tmp/bad.bin"})

    assert success is True
    assert [call["json"]["job_type"] for call in session.calls] == ["quarantine_process", "delete_file"]
    assert session.calls[0]["url"] == "https://agent.example:9443/jobs/execute"


def test_action_manager_loads_endpoint_agent_config_from_file(tmp_path: Path) -> None:
    config_path = tmp_path / "config.json"
    config_path.write_text(
        json.dumps(
            {
                "endpoint_agent": {
                    "base_url": "http://agent.example:8090",
                    "token": "config-token",
                    "timeout_seconds": 20,
                }
            }
        ),
        encoding="utf-8",
    )

    manager = ActionManager(config_path=str(config_path), logger=logging.getLogger("test"))

    assert isinstance(manager.endpoint_driver, EndpointActionDriver)
    assert manager.endpoint_driver.config["base_url"] == "http://agent.example:8090"
    assert manager.endpoint_driver.config["token"] == "config-token"


def test_action_manager_loads_endpoint_agent_config_from_environment(
    tmp_path: Path,
    monkeypatch,
) -> None:
    config_path = tmp_path / "config.json"
    config_path.write_text("{}", encoding="utf-8")
    monkeypatch.setenv("NETWORK_GUARDIAN_AGENT_TOKEN", "env-token")
    monkeypatch.setenv("NETWORK_GUARDIAN_AGENT_HOST", "127.0.0.1")
    monkeypatch.setenv("NETWORK_GUARDIAN_AGENT_PORT", "8090")

    manager = ActionManager(config_path=str(config_path), logger=logging.getLogger("test"))

    assert isinstance(manager.endpoint_driver, EndpointActionDriver)
    assert manager.endpoint_driver.config["token"] == "env-token"
    assert manager.endpoint_driver.config["base_url"] == "http://127.0.0.1:8090"


def test_probe_agent_reports_online_status() -> None:
    session = FakeSession(
        [
            FakeResponse(
                {
                    "status": "ok",
                    "hostname": "dan-iphone-15",
                    "platform": "darwin",
                    "auth_configured": True,
                    "capabilities": ["scan_endpoint"],
                }
            )
        ]
    )
    driver = EndpointActionDriver(
        config={"base_url": "http://agent.example:8090", "timeout_seconds": 12, "verify_tls": False},
        logger=logging.getLogger("test"),
        session=session,
    )

    status = driver.probe_agent(base_url="http://agent.example:8090")

    assert status["state"] == "online"
    assert status["reachable"] is True
    assert status["hostname"] == "dan-iphone-15"
    assert session.calls[0]["url"] == "http://agent.example:8090/health"
    assert session.calls[0]["method"] == "GET"
    assert session.calls[0]["timeout"] == 1.5


def test_action_manager_probes_endpoint_agent_with_cache(tmp_path: Path) -> None:
    config_path = tmp_path / "config.json"
    config_path.write_text(
        json.dumps(
            {
                "endpoint_agent": {
                    "base_url": "http://agent.example:8090",
                    "token": "config-token",
                }
            }
        ),
        encoding="utf-8",
    )
    manager = ActionManager(config_path=str(config_path), logger=logging.getLogger("test"))
    profile = DeviceProfile(uid="device-7")
    profile.ips.add("192.168.1.77")

    probe_calls: list[str] = []

    def fake_probe_agent(*, base_url: str) -> dict:
        probe_calls.append(base_url)
        return {"state": "online", "reachable": True, "target": base_url}

    assert isinstance(manager.endpoint_driver, EndpointActionDriver)
    manager.endpoint_driver.probe_agent = fake_probe_agent  # type: ignore[method-assign]

    first = manager.probe_endpoint_agent(profile)
    second = manager.probe_endpoint_agent(profile)

    assert first["state"] == "online"
    assert second["state"] == "online"
    assert probe_calls == ["http://agent.example:8090"]
