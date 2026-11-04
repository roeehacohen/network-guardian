from __future__ import annotations

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from gui_main import create_app  # noqa: E402
import gui.web as web_module  # noqa: E402
from gui.runtime import _shared_target_matches_device  # noqa: E402
from models.gui_models import DeviceView  # noqa: E402
from utils.storage import JSONStorage  # noqa: E402


class FakeAutoScanController:
    def __init__(self) -> None:
        self.enabled = False
        self.interval_minutes = 60

    def describe(self) -> dict[str, object]:
        return {
            "enabled": self.enabled,
            "running": False,
            "interval_seconds": self.interval_minutes * 60,
            "interval_minutes": self.interval_minutes,
            "interval_display": f"{self.interval_minutes}m" if self.interval_minutes != 60 else "1h",
            "next_run_at": None,
            "last_started_at": None,
            "last_completed_at": None,
            "last_packet_count": None,
            "last_discovered_count": None,
            "last_error_message": None,
        }

    def set_enabled(self, enabled: bool) -> dict[str, object]:
        self.enabled = enabled
        return self.describe()

    def update_settings(
        self,
        *,
        enabled: bool | None = None,
        interval_minutes: int | None = None,
    ) -> dict[str, object]:
        if enabled is not None:
            self.enabled = enabled
        if interval_minutes is not None:
            self.interval_minutes = interval_minutes
        return self.describe()

    def record_manual_refresh(self, *, packet_count: int, discovered_count: int) -> None:
        del packet_count, discovered_count


def test_web_dashboard_routes_render() -> None:
    class FakeManager:
        endpoint_driver = object()

        def list_jobs(self) -> list[object]:
            return []

        def get_job_result(self, _job_id: str):
            return None

        def list_router_clients(self) -> list[dict[str, str]]:
            return [{"device_ip": "192.168.31.154", "mac_address": "6e:2b:f6:47:be:b6"}]

        def describe_router_inventory(self, *, max_age_seconds: float = 15.0) -> dict[str, object]:
            del max_age_seconds
            return {
                "available": True,
                "client_count": 1,
                "clients": [{"device_ip": "192.168.31.154", "mac_address": "6e:2b:f6:47:be:b6"}],
                "diagnostics": {"source_counts": {"client_list": 1}, "attempts": []},
            }

        def resolve_endpoint_agent_target(self, profile) -> str:
            return f"http://{profile.get_primary_identifier()}:8090"

        def probe_endpoint_agent(self, _profile) -> dict[str, object]:
            return {
                "state": "online",
                "reachable": True,
                "target": "http://127.0.0.1:8090",
                "mode": "per_device",
                "hostname": "remote-agent",
            }

    app = create_app(
        ROOT,
        action_manager=FakeManager(),
        auto_scan_controller=FakeAutoScanController(),
    )
    client = app.test_client()

    root = client.get("/")
    api = client.get("/api/dashboard")
    health = client.get("/health")

    assert root.status_code == 200
    assert "Network Guardian Dashboard" in root.get_data(as_text=True)

    payload = api.get_json()
    assert api.status_code == 200
    assert "summary" in payload
    assert "devices" in payload
    assert "source_label" in payload
    assert "snapshot" in payload
    assert "jobs" in payload
    assert "agent" in payload
    assert "endpoints" in payload
    assert "router_inventory" in payload
    assert "auto_scan" in payload
    assert payload["router_inventory"]["client_count"] == 1
    assert isinstance(payload["endpoints"], list)
    if payload["endpoints"]:
        assert payload["endpoints"][0]["agent_status"]["state"] == "online"

    assert health.status_code == 200
    assert health.get_json()["status"] == "ok"


def test_web_dashboard_marks_fixed_agent_target_as_shared() -> None:
    class FakeManager:
        endpoint_driver = object()

        def list_jobs(self) -> list[object]:
            return []

        def get_job_result(self, _job_id: str):
            return None

        def list_router_clients(self) -> list[dict[str, str]]:
            return []

        def describe_router_inventory(self, *, max_age_seconds: float = 15.0) -> dict[str, object]:
            del max_age_seconds
            return {
                "available": False,
                "client_count": 0,
                "clients": [],
                "diagnostics": {"source_counts": {}, "attempts": []},
            }

        def resolve_endpoint_agent_target(self, _profile) -> str:
            return "http://127.0.0.1:8090"

        def probe_endpoint_agent(self, _profile) -> dict[str, object]:
            return {
                "state": "online",
                "reachable": True,
                "target": "http://127.0.0.1:8090",
                "mode": "fixed",
                "hostname": "shared-agent",
            }

    app = create_app(
        ROOT,
        action_manager=FakeManager(),
        auto_scan_controller=FakeAutoScanController(),
    )
    client = app.test_client()

    response = client.get("/api/dashboard")

    assert response.status_code == 200
    payload = response.get_json()
    assert isinstance(payload["endpoints"], list)
    if payload["endpoints"]:
        status = payload["endpoints"][0]["agent_status"]
        assert status["state"] == "shared"
        assert status["scope"] == "shared_target"


def test_web_router_clients_route_returns_inventory() -> None:
    class FakeManager:
        endpoint_driver = object()

        def list_jobs(self) -> list[object]:
            return []

        def get_job_result(self, _job_id: str):
            return None

        def list_router_clients(self) -> list[dict[str, str]]:
            return [{"device_ip": "192.168.31.154", "mac_address": "6e:2b:f6:47:be:b6"}]

        def describe_router_inventory(self, *, max_age_seconds: float = 15.0) -> dict[str, object]:
            del max_age_seconds
            return {
                "available": True,
                "client_count": 1,
                "clients": [{"device_ip": "192.168.31.154", "mac_address": "6e:2b:f6:47:be:b6"}],
                "diagnostics": {"source_counts": {"client_list": 1}, "attempts": []},
            }

        def resolve_endpoint_agent_target(self, _profile):
            return None

    app = create_app(
        ROOT,
        action_manager=FakeManager(),
        auto_scan_controller=FakeAutoScanController(),
    )
    client = app.test_client()

    response = client.get("/api/router/clients")

    assert response.status_code == 200
    payload = response.get_json()
    assert payload["success"] is True
    assert payload["client_count"] == 1
    assert payload["available"] is True
    assert payload["diagnostics"]["source_counts"]["client_list"] == 1


def test_web_dashboard_refresh_route_runs_scan(monkeypatch) -> None:
    app = create_app(ROOT, auto_scan_controller=FakeAutoScanController())
    client = app.test_client()

    def fake_run_snapshot_scan(_root_dir: Path, *, scan_timeout_seconds: int):
        assert scan_timeout_seconds == web_module.DEFAULT_SCAN_TIMEOUT_SECONDS
        return ({"devices": []}, 12, 3)

    monkeypatch.setattr(web_module, "run_snapshot_scan", fake_run_snapshot_scan)

    response = client.post("/api/dashboard/refresh", json={})

    assert response.status_code == 200
    payload = response.get_json()
    assert payload["success"] is True
    assert payload["packet_count"] == 12
    assert payload["discovered_count"] == 3


def test_web_dashboard_auto_scan_route_updates_state() -> None:
    controller = FakeAutoScanController()
    app = create_app(ROOT, auto_scan_controller=controller)
    client = app.test_client()

    response = client.post("/api/dashboard/auto-scan", json={"enabled": True, "interval_minutes": 15})

    assert response.status_code == 200
    payload = response.get_json()
    assert payload["success"] is True
    assert payload["auto_scan"]["enabled"] is True
    assert payload["auto_scan"]["interval_minutes"] == 15
    assert controller.enabled is True
    assert controller.interval_minutes == 15


def test_web_auto_scan_controller_loads_persisted_settings(tmp_path: Path) -> None:
    settings_path = tmp_path / "dashboard_auto_scan.json"
    JSONStorage(settings_path).write({"enabled": True, "interval_minutes": 25})

    controller = web_module.WebAutoScanController(
        scan_runner=lambda: ({}, 0, 0),
        logger=web_module.logging.getLogger("test"),
        settings_storage=JSONStorage(settings_path),
    )

    state = controller.describe()

    assert state["enabled"] is True
    assert state["interval_minutes"] == 25


def test_shared_target_match_detects_device_host_by_hostname() -> None:
    device = DeviceView(
        ip_address="192.168.31.154",
        ip_addresses=["192.168.31.154"],
        hostname="roees-macbook-pro.local",
        mac_address="aa:bb:cc:dd:ee:ff",
        services=[],
        open_ports=[],
        vulnerabilities=[],
        risk_level="LOW",
        last_seen="2026-03-31T10:00:00Z",
        device_name="Roee MacBook Pro",
        primary_identifier="Roee MacBook Pro",
    )

    assert _shared_target_matches_device(
        device,
        target="http://127.0.0.1:8090",
        status={"hostname": "MacBook-Pro"},
    ) is True


def test_dashboard_uses_packaged_template_with_separate_data_root(tmp_path: Path) -> None:
    app = create_app(tmp_path, auto_scan_controller=FakeAutoScanController())
    response = app.test_client().get("/")
    assert response.status_code == 200
    assert "Network Guardian Dashboard" in response.get_data(as_text=True)
