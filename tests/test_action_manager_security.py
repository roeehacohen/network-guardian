from __future__ import annotations

import json
import logging
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import core.action_manager as action_manager_module  # noqa: E402
from core.action_manager import ActionManager, DummyActionDriver  # noqa: E402


def test_action_manager_loads_router_password_from_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config_path = tmp_path / "config.json"
    config_path.write_text(
        json.dumps({"router": {"model": "xiaomi_be6500", "ip": "192.168.31.1"}}),
        encoding="utf-8",
    )
    monkeypatch.setenv("ROUTER_PASSWORD", "secret")

    manager = ActionManager(config_path=str(config_path), logger=logging.getLogger("test"))

    assert manager.router_driver is not None
    assert not isinstance(manager.router_driver, DummyActionDriver)
    assert manager.router_driver.__class__.__name__ == "XiaomiBE6500Driver"


def test_configure_router_does_not_persist_passwords(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config_path = tmp_path / "config.json"
    config_path.write_text("{}", encoding="utf-8")
    monkeypatch.setenv("ROUTER_PASSWORD", "secret")

    manager = ActionManager(config_path=str(config_path), logger=logging.getLogger("test"))

    success = manager.configure_router(
        "xiaomi_be6500",
        {"ip": "192.168.31.1", "password": "do-not-store"},
    )
    stored_config = json.loads(config_path.read_text(encoding="utf-8"))

    assert success is True
    assert stored_config["router"]["model"] == "xiaomi_be6500"
    assert stored_config["router"]["ip"] == "192.168.31.1"
    assert "password" not in stored_config["router"]


def test_action_manager_router_actions_fail_closed_in_dummy_mode(tmp_path: Path) -> None:
    config_path = tmp_path / "config.json"
    config_path.write_text("{}", encoding="utf-8")

    manager = ActionManager(config_path=str(config_path), logger=logging.getLogger("test"))

    assert isinstance(manager.router_driver, DummyActionDriver)
    assert manager.quarantine_device("aa:bb:cc:dd:ee:ff", reason="test") is False
    assert manager.release_from_quarantine("aa:bb:cc:dd:ee:ff") is False


def test_action_manager_lists_router_clients_when_driver_supports_it(tmp_path: Path) -> None:
    config_path = tmp_path / "config.json"
    config_path.write_text("{}", encoding="utf-8")
    manager = ActionManager(config_path=str(config_path), logger=logging.getLogger("test"))

    class FakeRouterDriver:
        def list_connected_clients(self) -> list[dict[str, str]]:
            return [{"device_ip": "192.168.31.154", "mac_address": "6e:2b:f6:47:be:b6"}]

    manager.router_driver = FakeRouterDriver()  # type: ignore[assignment]

    clients = manager.list_router_clients(max_age_seconds=0)

    assert clients == [
        {
            "device_ip": "192.168.31.154",
            "mac_address": "6e:2b:f6:47:be:b6",
            "router_node_id": "router-1",
            "router_node_name": "router-1",
            "router_ip": "",
            "router_model": "FakeRouterDriver",
            "router_nodes": ["router-1"],
        }
    ]


def test_action_manager_loads_mesh_router_nodes_from_single_router_config(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config_path = tmp_path / "config.json"
    config_path.write_text(
        json.dumps(
            {
                "router": {
                    "model": "xiaomi_be6500",
                    "ip": "192.168.31.1",
                    "mesh_nodes": [
                        {"ip": "192.168.31.2", "node_name": "Mesh Node"},
                    ],
                }
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("ROUTER_PASSWORD", "secret")

    created_configs: list[dict[str, object]] = []

    class FakeRouterDriver:
        def __init__(self, config: dict[str, object]) -> None:
            self.config = config

        def quarantine_device(self, mac: str, reason: str) -> bool:
            del mac, reason
            return True

        def release_from_quarantine(self, mac: str) -> bool:
            del mac
            return True

        def trigger_scan(self, profile):
            del profile
            return []

        def remediate_threat(self, threat_info):
            del threat_info
            return False

    def fake_create_driver(*, model_name: str, config: dict[str, object], logger):
        del logger
        created_configs.append({"model_name": model_name, **config})
        return FakeRouterDriver(config)

    monkeypatch.setattr(action_manager_module.RouterDriverFactory, "create_driver", fake_create_driver)

    manager = ActionManager(config_path=str(config_path), logger=logging.getLogger("test"))

    assert len(manager.router_drivers) == 2
    assert created_configs[0]["node_id"] == "router-primary"
    assert created_configs[1]["node_name"] == "Mesh Node"
    assert created_configs[1]["ip"] == "192.168.31.2"


def test_action_manager_aggregates_clients_from_multiple_router_nodes(tmp_path: Path) -> None:
    config_path = tmp_path / "config.json"
    config_path.write_text("{}", encoding="utf-8")
    manager = ActionManager(config_path=str(config_path), logger=logging.getLogger("test"))

    class FakeRouterDriver:
        def __init__(self, config: dict[str, str], clients: list[dict[str, object]]) -> None:
            self.config = config
            self._clients = clients

        def list_connected_clients(self) -> list[dict[str, object]]:
            return list(self._clients)

        def get_inventory_diagnostics(self) -> dict[str, object]:
            return {"source_counts": {"client_list": len(self._clients)}, "attempts": []}

        def quarantine_device(self, mac: str, reason: str) -> bool:
            del mac, reason
            return True

        def release_from_quarantine(self, mac: str) -> bool:
            del mac
            return True

        def trigger_scan(self, profile):
            del profile
            return []

        def remediate_threat(self, threat_info):
            del threat_info
            return False

    manager.router_drivers = [
        FakeRouterDriver(
            {"node_id": "router-primary", "node_name": "Main Router", "ip": "192.168.31.1", "model": "xiaomi_be6500"},
            [
                {
                    "device_ip": "192.168.31.154",
                    "mac_address": "6e:2b:f6:47:be:b6",
                    "device_name": "Dan iphone 15",
                    "source_list": ["router_client_list"],
                    "connection_type": "wifi",
                    "ssid": "Home WiFi",
                }
            ],
        ),
        FakeRouterDriver(
            {"node_id": "router-mesh-1", "node_name": "Mesh Node", "ip": "192.168.31.2", "model": "xiaomi_be6500"},
            [
                {
                    "device_ip": "192.168.31.154",
                    "mac_address": "6e:2b:f6:47:be:b6",
                    "device_name": "Dan iphone 15",
                    "source_list": ["router_client_list"],
                    "connection_type": "wifi",
                    "ssid": "Home WiFi",
                },
                {
                    "device_ip": "192.168.31.206",
                    "mac_address": "20:1f:3b:f1:86:94",
                    "device_name": "Google Nest",
                    "source_list": ["router_client_list"],
                    "connection_type": "wifi",
                    "ssid": "Home WiFi",
                },
            ],
        ),
    ]
    manager.router_driver = manager.router_drivers[0]

    clients = manager.list_router_clients(max_age_seconds=0)
    inventory = manager.describe_router_inventory(max_age_seconds=0)

    assert len(clients) == 2
    dan = next(client for client in clients if client["mac_address"] == "6e:2b:f6:47:be:b6")
    assert dan["router_nodes"] == ["Main Router", "Mesh Node"]
    assert dan["connection_types"] == ["wifi"]
    assert dan["ssids"] == ["Home WiFi"]
    assert inventory["diagnostics"]["router_count"] == 2
