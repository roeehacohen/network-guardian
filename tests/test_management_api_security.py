from __future__ import annotations

import logging
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core.captive_portal import ManagementPortal as CaptiveManagementPortal  # noqa: E402
from core.device_tracker import DeviceTracker  # noqa: E402
from core.management_portal import ManagementPortal as DashboardManagementPortal  # noqa: E402


class FakeActionManager:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict]] = []

    def configure_router(self, model: str, settings: dict) -> bool:
        self.calls.append((model, dict(settings)))
        return True


def test_dashboard_management_api_requires_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NETWORK_GUARDIAN_MANAGEMENT_API_KEY", "secret-key")
    portal = DashboardManagementPortal(
        action_manager=FakeActionManager(),
        device_tracker=DeviceTracker(),
        alerts_list=[],
        logger=logging.getLogger("test"),
    )
    client = portal.app.test_client()

    response = client.post(
        "/api/configure_router",
        json={"model": "xiaomi_be6500", "settings": {"ip": "192.168.31.1"}},
    )

    assert response.status_code == 401
    assert response.get_json()["status"] == "error"


def test_dashboard_management_api_accepts_valid_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NETWORK_GUARDIAN_MANAGEMENT_API_KEY", "secret-key")
    manager = FakeActionManager()
    portal = DashboardManagementPortal(
        action_manager=manager,
        device_tracker=DeviceTracker(),
        alerts_list=[],
        logger=logging.getLogger("test"),
    )
    client = portal.app.test_client()

    response = client.post(
        "/api/configure_router",
        json={"model": "xiaomi_be6500", "settings": {"ip": "192.168.31.1"}},
        headers={"X-API-Key": "secret-key"},
    )

    assert response.status_code == 200
    assert manager.calls == [("xiaomi_be6500", {"ip": "192.168.31.1"})]


def test_captive_management_api_requires_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NETWORK_GUARDIAN_MANAGEMENT_API_KEY", "secret-key")
    portal = CaptiveManagementPortal(
        action_manager=FakeActionManager(),
        logger=logging.getLogger("test"),
    )
    client = portal.app.test_client()

    response = client.post(
        "/api/configure_router",
        json={"model": "xiaomi_be6500", "settings": {"ip": "192.168.31.1"}},
    )

    assert response.status_code == 401
    assert response.get_json()["status"] == "error"


def test_dashboard_management_portal_exposes_dashboard_payload() -> None:
    tracker = DeviceTracker()
    tracker.get_or_create_device(ip="192.168.1.24", mac="aa:bb:cc:dd:ee:ff", hostname="workstation")
    portal = DashboardManagementPortal(
        action_manager=FakeActionManager(),
        device_tracker=tracker,
        alerts_list=[{"severity": "high", "title": "Test alert"}],
        logger=logging.getLogger("test"),
    )
    client = portal.app.test_client()

    response = client.get("/api/dashboard")
    payload = response.get_json()

    assert response.status_code == 200
    assert payload["system_status"] == "Running"
    assert payload["alerts"] == [{"severity": "high", "title": "Test alert"}]
    assert payload["devices"][0]["primary_identifier"] == "workstation"
