"""Local portal route and lifecycle tests using Flask's in-process client."""

from __future__ import annotations

from types import SimpleNamespace
from threading import Event

from core import captive_portal, management_portal
from core.api_security import MANAGEMENT_API_KEY_ENV
from core.device_tracker import DeviceTracker


def test_dashboard_and_captive_content_are_distinct():
    dashboard = management_portal.ManagementPortal(None, DeviceTracker(), [])
    captive = captive_portal.ManagementPortal(None)
    assert b"Network Guardian Dashboard" in dashboard.app.test_client().get("/").data
    client = captive.app.test_client()
    assert b"Security Alert" in client.get("/").data
    assert client.get("/redirected/page").data == client.get("/").data


def test_portal_rejects_invalid_inputs_and_reports_driver_failure(monkeypatch):
    manager = SimpleNamespace(configure_router=lambda model, settings: False)
    client = captive_portal.ManagementPortal(manager).app.test_client()
    route = "/api/configure_router"
    monkeypatch.delenv(MANAGEMENT_API_KEY_ENV, raising=False)
    assert client.post(route).status_code == 503
    monkeypatch.setenv(MANAGEMENT_API_KEY_ENV, "fixture")
    headers = {"X-API-Key": "fixture"}
    for body in ([], {}, {"model": "example", "settings": []}):
        assert client.post(route, json=body, headers=headers).status_code == 400
    response = client.post(
        route, json={"model": "example", "settings": {}}, headers=headers
    )
    assert response.status_code == 500
    assert response.get_json()["status"] == "error"


def test_start_is_idempotent_while_worker_is_alive(monkeypatch):
    portal = captive_portal.ManagementPortal(None, host="localhost", port=9191)
    started, release = Event(), Event()
    bindings = []

    def hold_worker(host, port):
        bindings.append((host, port))
        started.set()
        release.wait(timeout=5)

    monkeypatch.setattr(portal.app, "run", hold_worker)
    portal.start()
    worker = portal._thread
    try:
        assert started.wait(timeout=2)
        portal.start()
        assert portal._thread is worker
        assert bindings == [("localhost", 9191)]
    finally:
        release.set()
        worker.join(timeout=2)
        portal.stop()
    assert not worker.is_alive()
