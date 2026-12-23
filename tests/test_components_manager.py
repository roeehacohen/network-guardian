"""Controller-side settings, node attribution and cache behavior with fake drivers."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from core import action_manager
from core.action_manager import ActionManager, DummyActionDriver
from core.device_tracker import DeviceProfile


@pytest.fixture
def create_manager(monkeypatch, tmp_path):
    for key in (
        "NETWORK_GUARDIAN_DB_URL",
        "NETWORK_GUARDIAN_AGENT_TOKEN",
        "NETWORK_GUARDIAN_AGENT_HOST",
        "NETWORK_GUARDIAN_AGENT_PORT",
        "ROUTER_PASSWORD",
    ):
        monkeypatch.delenv(key, raising=False)

    def build(settings):
        config = tmp_path / "local.json"
        config.write_text(json.dumps(settings))
        return ActionManager(str(config))

    return build


def test_mesh_nodes_default_to_distinct_identities(monkeypatch, create_manager):
    monkeypatch.setattr(
        action_manager.RouterDriverFactory,
        "create_driver",
        lambda **kwargs: SimpleNamespace(config=kwargs["config"]),
    )
    manager = create_manager(
        {
            "router": {
                "model": "synthetic",
                "ip": "192.168.1.1",
                "mesh_nodes": [None, {"ip": "192.168.1.2"}, {"ip": "192.168.1.3"}],
            }
        }
    )
    settings = [node.config for node in manager.router_drivers]
    assert len({node["node_id"] for node in settings}) == 3
    assert [node["node_name"] for node in settings] == [
        "192.168.1.1",
        "192.168.1.2",
        "192.168.1.3",
    ]


def test_inventory_cache_cannot_be_changed_by_caller(create_manager):
    manager = create_manager({})
    manager.router_drivers = [
        SimpleNamespace(
            list_connected_clients=lambda: [
                {"device_ip": "192.168.1.9", "ssid": "example"}
            ],
            config={"node_name": "east"},
        )
    ]
    current = manager.describe_router_inventory()
    current["clients"][0]["ssids"].append("invalid")
    current["diagnostics"]["routers"].clear()
    cached = manager.describe_router_inventory()
    assert cached["clients"][0]["ssids"] == ["example"]
    assert cached["diagnostics"]["routers"][0]["node_name"] == "east"


@pytest.mark.parametrize("settings", [[], {"router": "invalid", "endpoint_agent": 123}])
def test_invalid_router_config_keeps_offline_defaults(create_manager, settings):
    manager = create_manager(settings)
    assert isinstance(manager.router_driver, DummyActionDriver)
    assert manager.list_router_clients() == []
    assert manager.resolve_endpoint_agent_target(
        DeviceProfile(ips={"192.168.1.1"})
    ) == ("http://192.168.1.1:8090")


def test_job_database_relative_path_and_environment_override(
    create_manager, monkeypatch, tmp_path
):
    settings = {"jobs": {"path": "jobs.json"}}
    manager = create_manager(settings)
    assert (tmp_path / "jobs.db").is_file()
    manager.submit_endpoint_scan(DeviceProfile(uid="fixture"))
    monkeypatch.setenv(
        "NETWORK_GUARDIAN_DB_URL", f"sqlite:///{tmp_path / 'override.db'}"
    )
    other = create_manager(settings)
    assert other.list_jobs() == []
    assert (tmp_path / "override.db").is_file()


def test_multi_router_config_filters_invalid_entries(create_manager, monkeypatch):
    def build_driver(**kwargs):
        return SimpleNamespace(config=kwargs["config"])

    monkeypatch.setattr(
        action_manager.RouterDriverFactory, "create_driver", build_driver
    )
    manager = create_manager(
        {
            "routers": [
                None,
                {},
                {"ip": "192.168.1.1", "model": "first"},
                {"model": "second"},
            ],
            "router": {"model": "legacy"},
        }
    )
    first, second = manager.router_drivers
    assert first.config["node_name"] == "192.168.1.1"
    assert second.config["node_name"] == second.config["node_id"]
    assert second.config["model"] == "second"
    assert manager.list_router_clients() == []


def test_invalid_driver_is_unavailable(create_manager):
    manager = create_manager({})
    assert not manager.configure_router("not-registered", {})
    assert isinstance(manager.router_driver, DummyActionDriver)
    manager.router_driver = None
    assert not manager.describe_router_inventory()["available"]


def test_multi_node_inventory_tolerates_malformed_siblings(create_manager):
    def router(name, records):
        return SimpleNamespace(
            config={"node_name": name},
            list_connected_clients=lambda: records,
            get_inventory_diagnostics=lambda: {
                "source_counts": {"devices": 1, "unavailable": None},
                "attempts": [None, {"source": name}],
            },
        )

    manager = create_manager({})
    manager.router_drivers = [
        router("offline", None),
        router(
            "main",
            [None, {"device_ip": "10.0.0.9", "router_node_name": "", "ssid": "lab"}],
        ),
        router(
            "mesh", [{"device_ip": "10.0.0.9", "device_name": "laptop", "ssid": "mesh"}]
        ),
    ]
    status = manager.describe_router_inventory()
    (client,) = status["clients"]
    assert client["device_name"] == "laptop"
    assert client["ssids"] == ["lab", "mesh"]
    assert client["router_nodes"] == ["main", "mesh"]
    diagnostics = status["diagnostics"]
    assert diagnostics["source_counts"] == {"devices": 2}
    assert diagnostics["attempts"] == [{"source": "main"}, {"source": "mesh"}]
    assert not diagnostics["routers"][0]["available"]


def test_router_cache_returns_fresh_data_at_expiry(monkeypatch, create_manager):
    manager = create_manager({})
    clock = SimpleNamespace(now=42)
    monkeypatch.setattr(action_manager, "time", SimpleNamespace(time=lambda: clock.now))
    observations = iter([[{"device_ip": "10.0.0.2"}], [{"device_ip": "10.0.0.3"}]])
    manager.router_drivers = [
        SimpleNamespace(list_connected_clients=lambda: next(observations))
    ]
    assert manager.list_router_clients()[0]["device_ip"] == "10.0.0.2"
    clock.now += 14
    assert manager.list_router_clients()[0]["device_ip"] == "10.0.0.2"
    clock.now += 1
    assert manager.list_router_clients()[0]["device_ip"] == "10.0.0.3"


def test_probe_caches_per_target_and_handles_unavailable_agent(
    monkeypatch, create_manager
):
    monkeypatch.setenv("NETWORK_GUARDIAN_AGENT_HOST", "agent.invalid")
    monkeypatch.setenv("NETWORK_GUARDIAN_AGENT_PORT", "invalid")
    manager = create_manager({})
    profile = DeviceProfile(uid="fixture")
    assert manager.resolve_endpoint_agent_target(profile) == "http://agent.invalid:8090"
    clock = SimpleNamespace(now=10)
    monkeypatch.setattr(action_manager, "time", SimpleNamespace(time=lambda: clock.now))
    replies = iter([{"state": "online", "reachable": True}, None])
    monkeypatch.setattr(
        manager.endpoint_driver, "probe_agent", lambda **kw: next(replies)
    )
    first = manager.probe_endpoint_agent(profile)
    assert first["mode"] == "fixed"
    first["state"] = "unavailable"
    assert manager.probe_endpoint_agent(profile)["state"] == "online"
    clock.now += 16
    assert manager.probe_endpoint_agent(profile)["state"] == "error"
    monkeypatch.setattr(
        manager.endpoint_driver, "resolve_agent_target", lambda **kw: None
    )
    assert manager.probe_endpoint_agent(profile)["state"] == "unconfigured"
    manager.endpoint_driver = None
    assert manager.resolve_endpoint_agent_target(profile) is None
    assert manager.probe_endpoint_agent(profile)["state"] == "unavailable"


def test_legacy_requests_stay_pending(create_manager):
    manager = create_manager({})
    manager.endpoint_driver = None
    assert not manager.trigger_scan(DeviceProfile(uid="device-1"))
    assert not manager.remediate_threat({"target_device_uid": "device-1"})
    jobs = manager.list_jobs()
    assert len(jobs) == 2
    assert all(job.approval_status == job.status == "pending" for job in jobs)
    assert manager.get_job_results([job.job_id for job in jobs]) == {}
