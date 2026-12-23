"""Router driver configuration, inventory normalization and offline browser lifecycle."""

from __future__ import annotations

import logging
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from core.device_tracker import DeviceProfile
from core.drivers import factory, tplink_archer_driver, web_ui_router_driver
from core.drivers.xiaomi_be6500_driver import XiaomiBE6500Driver
from integration.unified_inventory import merge_device_inventory


LOGGER = logging.getLogger(__name__)
CLIENT = {"ip": "192.168.1.10", "mac": "02:00:00:00:00:01"}


def inventory(monkeypatch, clients, leases):
    driver = XiaomiBE6500Driver(
        {
            "password": "fixture",
            "client_list_methods": ["unknown", "GET"],
            "client_list_paths": ["clients"] if clients else [],
            "dhcp_lease_paths": ["leases"],
            "arp_table_paths": [],
        },
        LOGGER,
    )
    monkeypatch.setattr(driver, "_login", lambda: True)
    replies = [Mock() for _ in range(2)]
    replies[0].json.return_value = {"data": {"clients": clients}}
    replies[1].json.return_value = leases
    session = Mock()
    session.get.side_effect = replies if clients else replies[1:]
    monkeypatch.setattr(driver, "_session", session)
    return driver.list_connected_clients()


def test_router_lease_survives_unified_inventory_filter(monkeypatch):
    leases = inventory(monkeypatch, [], [CLIENT])
    devices = merge_device_inventory(
        router_clients=leases, backend_devices=[], snapshot_is_stale=False
    )
    assert [device["device_ip"] for device in devices] == ["192.168.1.10"]


def test_lease_without_connection_type_preserves_wifi(monkeypatch):
    clients = inventory(monkeypatch, [dict(CLIENT, is_wireless=True)], [CLIENT])
    assert len(clients) == 1
    assert clients[0]["connection_type"] == "wifi"


def test_unusable_router_payloads_leave_inventory_empty(monkeypatch):
    assert not inventory(
        monkeypatch,
        [None, {"ip": "192.168.1.10"}, dict(CLIENT, ip="invalid")],
        {"code": 1, "clients": [CLIENT]},
    )
    assert not inventory(monkeypatch, [], {"data": {"status": "ok"}})


def test_router_registry_resolves_models_and_rejects_invalid_configs(monkeypatch):
    models = factory.get_available_drivers()
    assert {"tp_link_archer_c7", "xiaomi_be6500"}.issubset(models)
    with pytest.raises(ValueError, match="Duplicate"):
        factory.register_driver("tp_link_archer_c7")(
            tplink_archer_driver.TPLinkArcherDriver
        )

    create = factory.RouterDriverFactory.create_driver
    for name in ("tp_link_archer_c7", "xiaomi_be6500", "not-registered"):
        assert create(name, {}, LOGGER) is None
    monkeypatch.setitem(
        factory.DRIVER_MODULES, "missing", "missing_router_module_for_tests"
    )
    assert create("missing", {}, LOGGER) is None


def test_tplink_defaults_to_router_address_without_mutating_config():
    config = {"password": "fixture"}
    router = tplink_archer_driver.TPLinkArcherDriver(config, LOGGER)
    assert router.base_url == "http://192.168.0.1"
    assert router.config == config == {"password": "fixture"}


def test_tplink_rejects_non_text_password_like_other_browser_drivers():
    with pytest.raises(ValueError, match="password"):
        tplink_archer_driver.TPLinkArcherDriver({"password": 123}, LOGGER)


@pytest.fixture(
    params=[
        tplink_archer_driver.TPLinkArcherDriver,
        web_ui_router_driver.WebUIRouterDriver,
    ]
)
def browser_driver(request):
    return request.param(
        {"base_url": "https://router.invalid", "password": "fixture"}, LOGGER
    )


@pytest.mark.parametrize("config", [{}, {"ip": "router.invalid"}])
def test_web_driver_requires_complete_settings(config):
    with pytest.raises(ValueError):
        web_ui_router_driver.WebUIRouterDriver(config, LOGGER)


def test_driver_reuses_browser_until_close(browser_driver, monkeypatch):
    router = browser_driver
    first, second = Mock(), Mock()
    browsers = iter([first, second])
    monkeypatch.setattr(
        web_ui_router_driver,
        "webdriver",
        SimpleNamespace(
            ChromeOptions=Mock,
            Chrome=lambda **options: next(browsers),
        ),
    )
    monkeypatch.setattr(web_ui_router_driver, "ChromeService", SimpleNamespace)
    monkeypatch.setattr(
        web_ui_router_driver,
        "ChromeDriverManager",
        lambda: SimpleNamespace(install=lambda: "managed"),
    )
    assert router._build_driver_service().executable_path == "managed"
    router.config["chromedriver_path"] = "custom"
    assert router._build_driver_service().executable_path == "custom"
    assert router._get_driver() is router._get_driver() is first
    router.close()
    router.close()
    assert router._get_driver() is second
    router.close()


def test_missing_browser_dependencies_are_reported(browser_driver, monkeypatch):
    router = browser_driver
    monkeypatch.setattr(web_ui_router_driver, "webdriver", None)
    with pytest.raises(RuntimeError, match="Selenium"):
        router._get_driver()
    monkeypatch.setattr(web_ui_router_driver, "ChromeDriverManager", None)
    with pytest.raises(RuntimeError, match="webdriver-manager"):
        router._build_driver_service()


@pytest.mark.parametrize(
    "cls",
    [
        tplink_archer_driver.TPLinkArcherDriver,
        web_ui_router_driver.WebUIRouterDriver,
        XiaomiBE6500Driver,
    ],
)
def test_router_driver_does_not_report_unsupported_endpoint_actions(cls):
    router = cls({"ip": "router.invalid", "password": "fixture"}, LOGGER)
    assert router.trigger_scan(DeviceProfile()) == []
    assert not router.remediate_threat({})
    assert not router.quarantine_device("unavailable", "test")
    if cls is not XiaomiBE6500Driver:
        assert router.list_connected_clients() == []
        assert router.get_inventory_diagnostics() == {}


@pytest.mark.parametrize(
    "initial, fallback",
    [
        ({}, {}),
        ({"nonce": "fixture"}, {"code": 1}),
        ({"nonce": "fixture"}, {"code": 0}),
    ],
)
def test_incomplete_router_setup_returns_empty_inventory(
    monkeypatch, initial, fallback
):
    router = XiaomiBE6500Driver({"password": "fixture"}, LOGGER)
    transport = Mock()
    transport.get.return_value.json.return_value = initial
    transport.post.return_value.json.return_value = fallback
    monkeypatch.setattr(router, "_session", transport)
    assert router.list_connected_clients() == []
    assert router.get_inventory_diagnostics()["attempts"] == []
