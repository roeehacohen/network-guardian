#!/usr/bin/env python3
"""
Action driver for the TP-Link Archer C7/A7 series routers using Selenium.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

try:
    from selenium import webdriver
    from selenium.webdriver.chrome.service import Service as ChromeService
    from selenium.webdriver.remote.webdriver import WebDriver
except ModuleNotFoundError:  # pragma: no cover - optional runtime dependency
    webdriver = None
    ChromeService = None
    WebDriver = Any

try:
    from webdriver_manager.chrome import ChromeDriverManager
except ModuleNotFoundError:  # pragma: no cover - optional runtime dependency
    ChromeDriverManager = None

from core.drivers.base import BaseActionDriver
from core.drivers.factory import register_driver


@register_driver("tp_link_archer_c7")
class TPLinkArcherDriver(BaseActionDriver):
    """
    Manages a TP-Link Archer C7/A7 router via its web interface.
    """

    def __init__(self, config: Dict[str, Any], logger: logging.Logger):
        self.logger = logger
        self.config = dict(config)
        self.base_url = self._normalize_base_url(
            self.config.get("base_url") or self.config.get("ip") or "http://192.168.0.1"
        )
        self.password = self.config.get("password")
        if not self.password:
            raise ValueError("Router password is required for TPLinkArcherDriver.")
        self._driver: Optional[WebDriver] = None
        self._is_logged_in = False

    def _get_driver(self) -> WebDriver:
        if webdriver is None:
            raise RuntimeError(
                "Selenium is required for TPLinkArcherDriver. "
                "Install it before using this router driver."
            )
        if self._driver is None:
            options = webdriver.ChromeOptions()
            options.add_argument("--headless")
            options.add_argument("--no-sandbox")
            options.add_argument("--disable-dev-shm-usage")
            self.logger.info("Initializing headless Chrome driver for TP-Link router.")
            self._driver = webdriver.Chrome(
                service=self._build_driver_service(),
                options=options,
            )
        return self._driver

    def _build_driver_service(self) -> ChromeService:
        """Create a ChromeDriver service using config or webdriver-manager."""
        driver_path = self.config.get("chromedriver_path")
        if isinstance(driver_path, str) and driver_path:
            return ChromeService(executable_path=driver_path)
        if ChromeService is None or ChromeDriverManager is None:
            raise RuntimeError(
                "webdriver-manager is required for automatic ChromeDriver setup. "
                "Install it or set chromedriver_path in the router config."
            )
        try:
            return ChromeService(executable_path=ChromeDriverManager().install())
        except Exception as exc:  # pragma: no cover - network/runtime dependent
            raise RuntimeError(f"Failed to provision ChromeDriver automatically: {exc}") from exc

    @staticmethod
    def _normalize_base_url(value: str) -> str:
        return value if value.startswith(("http://", "https://")) else f"http://{value}"

    def close(self):
        """Closes the WebDriver session."""
        if self._driver:
            self.logger.info("Closing WebDriver session for TP-Link driver.")
            self._driver.quit()
            self._driver = None
            self._is_logged_in = False

    # --- Other abstract methods ---
    def trigger_scan(self, profile) -> List[Dict[str, Any]]:
        # This driver does not handle endpoint actions.
        return []

    def remediate_threat(self, threat_info: Dict[str, Any]) -> bool:
        # This driver does not handle endpoint actions.
        return False
