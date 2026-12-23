"""Offline dashboard API, scheduling and startup behavior."""

from __future__ import annotations

import logging
import runpy
import socket
from types import SimpleNamespace

import pytest

from gui import web
from utils.storage import JSONStorage


@pytest.fixture
def dashboard(tmp_path, monkeypatch):
    monkeypatch.delenv("NETWORK_GUARDIAN_DB_URL", raising=False)
    (tmp_path / "config.json").write_text("{}")
    app = web.create_app(tmp_path)
    app.testing = True
    return app.test_client()


@pytest.mark.parametrize("value", [True, False, "²", "invalid", 2.5])
def test_invalid_interval_rejected_without_changing_schedule(dashboard, value):
    route = "/api/dashboard/auto-scan"
    before = dashboard.get(route).get_json()
    response = dashboard.post(route, json={"interval_minutes": value})
    assert response.status_code == 400
    assert dashboard.get(route).get_json() == before


@pytest.mark.parametrize("value", ["invalid", "-1", "65536"])
def test_invalid_configured_port_reports_usage_error(monkeypatch, value):
    monkeypatch.setenv(web.WEB_PORT_ENV, value)
    monkeypatch.setattr(web, "_is_port_available", lambda host, port: True)
    with pytest.raises(SystemExit, match=web.WEB_PORT_ENV):
        web.resolve_web_server_binding()


def test_invalid_interval_in_file_uses_default(tmp_path):
    storage = JSONStorage(tmp_path / "settings.json")
    storage.write({"interval_minutes": True})
    controller = web.WebAutoScanController(
        scan_runner=lambda: ({}, 0, 0),
        logger=logging.getLogger("test.ui"),
        settings_storage=storage,
    )
    assert controller.describe()["interval_minutes"] == 60


@pytest.mark.parametrize(
    ("route", "body"),
    [
        ("dashboard/auto-scan", []),
        ("dashboard/auto-scan", {}),
        ("dashboard/auto-scan", {"enabled": "off"}),
        ("jobs/scan", []),
        ("jobs/remediate", []),
        ("jobs/remediate", {"device_uid": "one", "parameters": []}),
    ],
)
def test_web_rejects_malformed_requests(dashboard, route, body):
    response = dashboard.post(f"/api/{route}", json=body)
    assert response.status_code == 400
    assert response.get_json()["success"] is False


def test_missing_job_returns_not_found(dashboard):
    assert dashboard.get("/api/jobs/absent").status_code == 404


def test_manual_refresh_updates_stats_and_reports_permission_failure(
    dashboard, monkeypatch
):
    route = "/api/dashboard/refresh"
    monkeypatch.setattr(web, "run_snapshot_scan", lambda *a, **kw: ({}, 12, 3))
    assert dashboard.post(route).status_code == 200

    def denied(*args, **kwargs):
        raise PermissionError("denied")

    monkeypatch.setattr(web, "run_snapshot_scan", denied)
    assert dashboard.post(route).status_code == 403
    state = dashboard.get("/api/dashboard/auto-scan").get_json()["auto_scan"]
    assert state["last_packet_count"] == 12
    assert state["last_discovered_count"] == 3
    assert state["last_completed_at"]


def test_interval_is_clamped_and_persisted(dashboard, tmp_path):
    route = "/api/dashboard/auto-scan"
    response = dashboard.post(route, json={"interval_minutes": "0"})
    assert response.get_json()["auto_scan"]["interval_display"] == "1m"
    response = dashboard.post(route, json={"enabled": False, "interval_minutes": 20000})
    assert response.get_json()["auto_scan"]["interval_minutes"] == 10080
    stored = JSONStorage(tmp_path / "dashboard_auto_scan.json").read()
    assert stored == {"enabled": False, "interval_minutes": 10080}


def test_schedule_changes_keep_one_worker_and_persist_state(tmp_path):
    storage = JSONStorage(tmp_path / "settings.json")
    storage.write({"interval_minutes": "25"})
    controller = web.WebAutoScanController(
        scan_runner=lambda: ({}, 1, 2),
        logger=logging.getLogger("test.ui"),
        settings_storage=storage,
    )
    assert controller.describe()["interval_display"] == "25m"
    assert controller.set_enabled(True)["next_run_at"]
    worker = controller._thread
    try:
        assert controller.set_enabled(True)["enabled"]
        assert worker is controller._thread
        state = controller.update_settings(interval_minutes=5)
        assert state["interval_seconds"] == 300
        assert state["next_run_at"]
        controller.record_manual_refresh(packet_count=8, discovered_count=3)
        assert controller.describe()["last_discovered_count"] == 3
        assert controller.set_enabled(False)["next_run_at"] is None
        assert storage.read() == {"enabled": False, "interval_minutes": 5}
    finally:
        controller._stop_event.set()
        worker.join(timeout=2)
    assert not worker.is_alive()


def test_scheduler_retries_after_failure_then_records_success(monkeypatch):
    now = [100]
    monkeypatch.setattr(web, "time", SimpleNamespace(time=lambda: now[0]))
    calls = []
    states = []

    def scan():
        calls.append(now[0])
        assert controller.describe()["running"]
        if len(calls) == 1:
            raise OSError("offline")
        return {}, 5, 3

    controller = web.WebAutoScanController(
        scan_runner=scan,
        logger=logging.getLogger("test.ui"),
        interval_seconds=30,
    )
    controller.enabled = True
    controller.next_run_at = 130
    ticks = iter([100, 130, 159, 160, None])

    def wait(_):
        states.append(controller.describe())
        now[0] = next(ticks)
        return now[0] is None

    monkeypatch.setattr(controller._stop_event, "wait", wait)
    controller._run_loop()
    assert calls == [130, 160]
    assert states[2]["last_error_message"] == "offline"
    assert states[2]["last_completed_at"] is None
    assert states[2]["interval_display"] == "30s"
    assert states[-1]["last_error_message"] is None
    assert states[-1]["last_packet_count"] == 5
    assert states[-1]["last_discovered_count"] == 3
    assert not states[-1]["running"]
    assert controller.next_run_at == 190


def test_web_entrypoint_honors_explicit_host_and_port(monkeypatch):
    launches = []
    monkeypatch.setenv(web.WEB_HOST_ENV, "::1")
    monkeypatch.setenv(web.WEB_PORT_ENV, "9100")
    monkeypatch.setattr(web, "_is_port_available", lambda host, port: True)
    monkeypatch.setattr(
        web, "create_app", lambda: SimpleNamespace(run=lambda **kw: launches.append(kw))
    )
    runpy.run_module("gui_main", run_name="__main__")
    assert launches == [{"host": "::1", "port": 9100, "debug": False}]


def test_port_selection_falls_back_only_when_unconfigured(monkeypatch):
    monkeypatch.delenv(web.WEB_PORT_ENV, raising=False)
    monkeypatch.delenv(web.WEB_HOST_ENV, raising=False)
    free = {9000}
    monkeypatch.setattr(web, "_is_port_available", lambda host, port: port in free)
    assert web.resolve_web_server_binding("localhost", 9000) == ("localhost", 9000)
    free.clear()
    with pytest.raises(SystemExit, match="no fallback"):
        web.resolve_web_server_binding("localhost", 9000)
    free.add(9002)
    assert web.resolve_web_server_binding("localhost", 9000) == ("localhost", 9002)
    monkeypatch.setenv(web.WEB_PORT_ENV, "9000")
    with pytest.raises(SystemExit, match="already in use"):
        web.resolve_web_server_binding("localhost", 9000)


@pytest.mark.parametrize(
    ("host", "family", "bind_address"),
    [
        ("0.0.0.0", socket.AF_INET, ""),
        ("::", socket.AF_INET6, ""),
        ("::1", socket.AF_INET6, "::1"),
    ],
)
def test_binding_probe_uses_expected_family_and_releases_socket(
    monkeypatch, host, family, bind_address
):
    from unittest.mock import MagicMock

    probe = MagicMock()
    probe.return_value.__enter__.return_value.bind.side_effect = [None, OSError()]
    monkeypatch.setattr(web.socket, "socket", probe)
    assert web._is_port_available(host, 9100)
    assert not web._is_port_available(host, 9100)
    probe.assert_called_with(family, socket.SOCK_STREAM)
    probe.return_value.__enter__.return_value.bind.assert_called_with(
        (bind_address, 9100)
    )
    assert probe.return_value.__exit__.call_count == 2


def test_fixed_agent_attaches_only_to_matching_device(dashboard, tmp_path, monkeypatch):
    manager = dashboard.application.config["ACTION_MANAGER"]
    driver = manager.endpoint_driver
    driver.config["base_url"] = "http://192.168.1.8:8090"
    monkeypatch.setattr(
        driver, "probe_agent", lambda **kw: {"reachable": True, "state": "online"}
    )
    JSONStorage(tmp_path / "network_alerts.json").write(
        {
            "devices": [
                {"device_ip": "192.168.1.8", "hostname": "desk"},
                {"device_ip": "192.168.1.9", "hostname": "tablet"},
            ],
            "threat_intelligence_alerts": [
                None,
                {"source_ip": "192.168.1.9", "evidence": "fixture"},
            ],
        }
    )
    data = dashboard.get("/api/endpoints").get_json()
    assert data["agent"]["installed_on"] == "desk"
    assert data["agent"]["mode"] == "fixed"
    endpoints = {e["primary_identifier"]: e for e in data["endpoints"]}
    assert endpoints["tablet"]["agent_status"]["scope"] == "shared_target"
    assert endpoints["desk"]["agent_status"]["scope"] == "device_host"
    job = dashboard.post("/api/jobs/scan", json=endpoints["desk"]).get_json()["job"]
    updated = dashboard.get("/api/dashboard").get_json()
    assert updated["alerts"][0]["reason"] == "fixture"
    latest = {e["primary_identifier"]: e["latest_job"] for e in updated["endpoints"]}
    assert latest["desk"]["job_id"] == job["job_id"]
    assert latest["tablet"] is None


@pytest.mark.parametrize(
    ("target", "host"),
    [
        ("http://[bad", "!!!"),
        ("not-a-url", None),
        ("http://other:123", "not-a-match"),
    ],
)
def test_incomplete_host_names_do_not_match_an_unrelated_endpoint(target, host):
    from gui.runtime import _shared_target_matches_device
    from models.gui_models import DeviceView

    view = DeviceView(
        ip_address="192.168.1.3",
        ip_addresses=[],
        hostname="tablet",
        mac_address="Unknown",
        services=[],
        open_ports=[],
        vulnerabilities=[],
        risk_level="LOW",
        last_seen="Unknown",
    )
    assert not _shared_target_matches_device(
        view, target=target, status={"hostname": host}
    )


def test_dashboard_handles_invalid_saved_settings(tmp_path):
    storage = JSONStorage(tmp_path / "settings.json")
    storage.path.write_text("[]")
    controller = web.WebAutoScanController(
        scan_runner=lambda: ({}, 1, 2),
        logger=logging.getLogger("test.ui"),
        settings_storage=storage,
    )
    assert not controller.describe()["enabled"]
    assert controller.describe()["interval_minutes"] == 60


def test_oversized_saved_interval_does_not_prevent_startup(tmp_path):
    import sys

    digit_limit = sys.get_int_max_str_digits()
    if not digit_limit:
        pytest.skip("Python integer conversion limit disabled")
    storage = JSONStorage(tmp_path / "settings.json")
    storage.write({"interval_minutes": "9" * (digit_limit + 1)})
    controller = web.WebAutoScanController(
        scan_runner=lambda: ({}, 0, 0),
        logger=logging.getLogger("test.ui"),
        settings_storage=storage,
    )
    assert controller.describe()["interval_minutes"] == 60


def test_port_fallback_stops_before_out_of_range(monkeypatch):
    monkeypatch.delenv(web.WEB_PORT_ENV, raising=False)
    monkeypatch.setattr(web, "_is_port_available", lambda host, port: port > 65535)
    with pytest.raises(SystemExit, match="no fallback"):
        web.resolve_web_server_binding("localhost", 65535)
