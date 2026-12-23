"""TP-Link browser driver using the Archer factory address by default."""

from __future__ import annotations

from core.drivers.factory import register_driver
from core.drivers.web_ui_router_driver import WebUIRouterDriver


@register_driver("tp_link_archer_c7")
class TPLinkArcherDriver(WebUIRouterDriver):
    """Use the shared browser lifecycle for TP-Link Archer C7/A7 routers."""

    DEFAULT_BASE_URL = "http://192.168.0.1"
