#!/usr/bin/env python3
"""Dashboard-oriented management portal built on shared portal primitives."""

import logging
import time
from typing import Any, Optional

from flask import jsonify, render_template

from core.action_manager import ActionManager
from core.captive_portal import BaseManagementPortal
from core.device_tracker import DeviceTracker


class ManagementPortal(BaseManagementPortal):
    """Serve the dashboard UI and data APIs on top of the shared portal server."""

    def __init__(
        self,
        action_manager: ActionManager,
        device_tracker: DeviceTracker,
        alerts_list: list[dict[str, Any]],
        host: str = "0.0.0.0",
        port: int = 8080,
        logger: Optional[logging.Logger] = None,
    ) -> None:
        self.device_tracker = device_tracker
        self.alerts = alerts_list
        super().__init__(
            action_manager=action_manager,
            host=host,
            port=port,
            logger=logger or logging.getLogger(__name__),
            template_folder="../gui",
        )

    def _register_content_routes(self) -> None:
        """Register dashboard routes that extend the shared management API."""

        @self.app.route("/")
        def index() -> str:
            """Serve the main dashboard UI."""
            return render_template("index.html")

        @self.app.route("/api/dashboard", methods=["GET"])
        def get_dashboard_data() -> Any:
            """Return a snapshot of devices, alerts, and basic portal status."""
            devices = [profile.to_dict() for profile in self.device_tracker.get_all_profiles()]
            return jsonify(
                {
                    "devices": devices,
                    "alerts": self.alerts,
                    "system_status": "Running",
                    "last_updated": time.time(),
                }
            )
