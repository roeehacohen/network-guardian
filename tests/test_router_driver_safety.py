from __future__ import annotations

import logging
import sys
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core.drivers.base import BaseActionDriver  # noqa: E402
from core.drivers.tplink_archer_driver import TPLinkArcherDriver  # noqa: E402
from core.drivers.web_ui_router_driver import WebUIRouterDriver  # noqa: E402
from core.drivers.xiaomi_be6500_driver import XiaomiBE6500Driver  # noqa: E402


class FakeResponse:
    def __init__(self, payload: object, status_code: int = 200) -> None:
        self._payload = payload
        self.status_code = status_code
        self.text = payload if isinstance(payload, str) else ""

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise requests.HTTPError(f"HTTP {self.status_code}")

    def json(self):
        if isinstance(self._payload, str):
            raise ValueError("not json")
        return self._payload


class FakeSession:
    def __init__(self, responses: list[FakeResponse]) -> None:
        self.responses = list(responses)
        self.calls: list[dict] = []
        self.headers: dict[str, str] = {}

    def post(self, url: str, data: dict, timeout: float):
        self.calls.append({"method": "POST", "url": url, "data": dict(data), "timeout": timeout})
        if not self.responses:
            raise requests.ConnectionError("No fake response queued")
        return self.responses.pop(0)

    def get(self, url: str, timeout: float):
        self.calls.append({"method": "GET", "url": url, "timeout": timeout})
        if not self.responses:
            raise requests.ConnectionError("No fake response queued")
        return self.responses.pop(0)


def test_router_release_operations_fail_honestly_when_unimplemented() -> None:
    for driver_class in (TPLinkArcherDriver, WebUIRouterDriver):
        driver = driver_class.__new__(driver_class)
        driver.logger = logging.getLogger("test")
        assert driver.release_from_quarantine("aa:bb:cc:dd:ee:ff") is False


def test_xiaomi_driver_refuses_unimplemented_release_without_network() -> None:
    driver = XiaomiBE6500Driver(config={"password": "test-only"}, logger=logging.getLogger("test"))
    driver._session = FakeSession([])
    assert driver.release_from_quarantine("aa:bb:cc:dd:ee:ff") is False
    assert driver._session.calls == []


def test_xiaomi_driver_lists_connected_clients() -> None:
    driver = XiaomiBE6500Driver(
        config={"password": "secret"},
        logger=logging.getLogger("test"),
    )
    driver._session_token = "session-token"
    driver._session = FakeSession(
        [
            FakeResponse(
                {
                    "list": [
                        {
                            "ip": "192.168.31.154",
                            "mac": "6e:2b:f6:47:be:b6",
                            "name": "Dan iphone 15",
                            "model": "iPhone",
                            "is_wireless": True,
                            "ssid": "Home WiFi",
                        }
                    ]
                }
            ),
        ]
    )

    clients = driver.list_connected_clients()

    assert clients == [
        {
            "device_ip": "192.168.31.154",
            "mac_address": "6e:2b:f6:47:be:b6",
            "device_name": "Dan iphone 15",
            "hostname": "Dan iphone 15",
            "device_type": "iPhone",
            "connection_type": "wifi",
            "ssid": "Home WiFi",
            "last_seen": clients[0]["last_seen"],
            "source_list": ["router_client_list"],
        }
    ]
    assert driver._session.calls[0]["method"] == "GET"
    assert driver._session.calls[0]["url"] == "http://192.168.31.1/cgi-bin/luci/;stok=session-token/api/xqnetwork/get_connected_device_list"


def test_xiaomi_driver_falls_back_to_post_for_client_inventory() -> None:
    driver = XiaomiBE6500Driver(
        config={
            "password": "secret",
            "client_list_method": "GET",
            "client_list_paths": ["/cgi-bin/luci/api/xqnetwork/get_connected_device_list"],
        },
        logger=logging.getLogger("test"),
    )
    driver._session_token = "session-token"
    driver._session = FakeSession(
        [
            FakeResponse({}, status_code=404),
            FakeResponse(
                {
                    "devices": [
                        {
                            "ip": "192.168.31.200",
                            "mac": "aa:bb:cc:dd:ee:20",
                            "hostname": "office-tv",
                            "wireless": False,
                        }
                    ]
                }
            ),
        ]
    )

    clients = driver.list_connected_clients()

    assert clients[0]["device_ip"] == "192.168.31.200"
    assert clients[0]["connection_type"] == "wired"
    assert driver._session.calls[0]["method"] == "GET"
    assert any(call["method"] == "POST" for call in driver._session.calls[1:])


def test_xiaomi_driver_parses_dhcp_lease_text_fallback() -> None:
    driver = XiaomiBE6500Driver(
        config={
            "password": "secret",
            "client_list_paths": [],
            "dhcp_lease_paths": ["/cgi-bin/luci/api/misystem/dhcpleases"],
            "arp_table_paths": [],
        },
        logger=logging.getLogger("test"),
    )
    driver._session_token = "session-token"
    driver._session = FakeSession(
        [
            FakeResponse(
                "1743349600 6e:2b:f6:47:be:b6 192.168.31.154 Dan-iphone-15 *\n"
                "1743349601 aa:bb:cc:dd:ee:20 192.168.31.200 office-tv *\n"
            ),
        ]
    )

    clients = driver.list_connected_clients()
    diagnostics = driver.get_inventory_diagnostics()

    assert [client["device_ip"] for client in clients] == ["192.168.31.154", "192.168.31.200"]
    assert diagnostics["source_counts"]["dhcp_leases"] == 2
    assert diagnostics["attempts"][0]["source"] == "dhcp_leases"
    assert diagnostics["attempts"][0]["status"] == "ok"


def test_xiaomi_driver_parses_arp_table_text_fallback() -> None:
    driver = XiaomiBE6500Driver(
        config={
            "password": "secret",
            "client_list_paths": [],
            "dhcp_lease_paths": [],
            "arp_table_paths": ["/cgi-bin/luci/api/misystem/arp_table"],
        },
        logger=logging.getLogger("test"),
    )
    driver._session_token = "session-token"
    driver._session = FakeSession(
        [
            FakeResponse(
                "? (192.168.31.154) at 6e:2b:f6:47:be:b6 on br-lan ifscope [ethernet]\n"
                "192.168.31.200 dev br-lan lladdr aa:bb:cc:dd:ee:20 REACHABLE\n"
            ),
        ]
    )

    clients = driver.list_connected_clients()
    diagnostics = driver.get_inventory_diagnostics()

    assert [client["device_ip"] for client in clients] == ["192.168.31.154", "192.168.31.200"]
    assert diagnostics["source_counts"]["arp_table"] == 2


def test_web_ui_router_driver_uses_shared_base_action_driver() -> None:
    assert issubclass(WebUIRouterDriver, BaseActionDriver)


def test_tplink_driver_normalizes_ip_into_base_url() -> None:
    driver = TPLinkArcherDriver(
        config={"ip": "192.168.0.1", "password": "secret"},
        logger=logging.getLogger("test"),
    )

    assert driver.base_url == "http://192.168.0.1"
    assert driver.config["ip"] == "192.168.0.1"


def test_xiaomi_login_uses_injected_session_and_hashed_password() -> None:
    driver = XiaomiBE6500Driver(config={"password": "test-password"}, logger=logging.getLogger("test"))
    transport = FakeSession([FakeResponse({"nonce": "test-nonce"}), FakeResponse({"code": 0, "stok": "test-session"})])
    driver._session = transport
    assert driver._login() is True
    assert driver._session is transport
    assert driver._session_token == "test-session"
    assert transport.calls[0]["method"] == "GET"
    assert transport.calls[1]["method"] == "POST"
    assert transport.calls[1]["data"]["password"] != "test-password"
    assert len(transport.calls[1]["data"]["password"]) == 40


def test_xiaomi_login_rejects_http_error() -> None:
    driver = XiaomiBE6500Driver(config={"password": "test-password"}, logger=logging.getLogger("test"))
    driver._session = FakeSession([FakeResponse({"nonce": "untrusted"}, status_code=403)])
    assert driver._login() is False
    assert driver._session_token is None
    assert len(driver._session.calls) == 1
