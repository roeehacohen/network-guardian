#!/usr/bin/env python3
"""
Action driver for controlling a standard home router via its web interface,
using Selenium for browser automation.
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


class WebUIRouterDriver(BaseActionDriver):
    """
    Implements actions by automating a router's web UI.
    """

    DEFAULT_BASE_URL: str | None = None

    def __init__(self, config: Dict[str, Any], logger: logging.Logger):
        self.logger = logger
        self.config = dict(config)
        base_url = self.config.get("base_url") or self.config.get("ip") or self.DEFAULT_BASE_URL
        if not isinstance(base_url, str) or not base_url:
            raise ValueError("Router base_url or ip is required.")
        self.base_url = self._normalize_base_url(base_url)
        password = self.config.get("password")
        if not isinstance(password, str) or not password:
            raise ValueError("Router password is required.")
        self.password = password
        self._driver: Optional[WebDriver] = None

    def _get_driver(self) -> WebDriver:
        """Initializes and returns a Selenium WebDriver instance."""
        if webdriver is None:
            raise RuntimeError(
                "Selenium is required for WebUIRouterDriver. "
                "Install it before using this router driver."
            )
        if self._driver is None:
            options = webdriver.ChromeOptions()
            options.add_argument("--headless")
            options.add_argument("--no-sandbox")
            options.add_argument("--disable-dev-shm-usage")
            self.logger.info("Initializing headless Chrome driver...")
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

    def trigger_scan(self, profile) -> List[Dict[str, Any]]:
        """This router driver does not provide endpoint scan execution."""
        return []

    def remediate_threat(self, threat_info: Dict[str, Any]) -> bool:
        """This router driver does not provide endpoint remediation."""
        return False

    def close(self):
        """Closes the WebDriver session."""
        if self._driver:
            self.logger.info("Closing WebDriver session.")
            self._driver.quit()
            self._driver = None
