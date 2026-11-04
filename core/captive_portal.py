#!/usr/bin/env python3
"""Portal server primitives for dashboard and captive flows."""

import logging
from threading import Thread
from typing import Any, Optional

from flask import Flask, jsonify, render_template_string, request

from core.action_manager import ActionManager
from core.api_security import authorize_management_request

# Basic HTML template for the portal page.
PORTAL_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Network Security Alert</title>
    <style>
        body { font-family: sans-serif; text-align: center; padding: 40px; background-color: #f8f9fa; }
        .container { max-width: 600px; margin: auto; background: white; padding: 20px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
        h1 { color: #dc3545; }
        p { color: #333; }
    </style>
</head>
<body>
    <div class="container">
        <h1>Security Alert</h1>
        <p>Your device has been temporarily isolated from the network due to suspicious activity.</p>
        <p><strong>Please contact your network administrator for assistance.</strong></p>
    </div>
</body>
</html>
"""


class BaseManagementPortal:
    """Shared Flask server for portal variants with management API support."""

    def __init__(
        self,
        action_manager: ActionManager,
        host: str = "0.0.0.0",
        port: int = 8080,
        logger: Optional[logging.Logger] = None,
        template_folder: str | None = None,
    ) -> None:
        self.logger = logger or logging.getLogger(__name__)
        self.app = Flask(__name__, template_folder=template_folder)
        self.host = host
        self.port = port
        self.action_manager = action_manager
        self._thread: Optional[Thread] = None
        self._register_content_routes()
        self._register_management_routes()

    def _register_content_routes(self) -> None:
        """Register portal-specific content routes."""
        raise NotImplementedError

    def _register_management_routes(self) -> None:
        """Register shared management endpoints."""
        @self.app.route("/api/configure_router", methods=["POST"])
        def configure_router() -> Any:
            """Configure the router driver through the authenticated API."""
            is_authorized, status_code, message = authorize_management_request(request.headers)
            if not is_authorized:
                return jsonify({"status": "error", "message": message}), status_code
            self.logger.info("Received API request to configure router.")
            payload = request.get_json(silent=True)
            if not isinstance(payload, dict):
                return jsonify({"status": "error", "message": "Invalid payload"}), 400
            model = payload.get("model")
            settings = payload.get("settings")
            if not isinstance(model, str) or not model or not isinstance(settings, dict):
                return jsonify({"status": "error", "message": "Invalid payload"}), 400

            success = self.action_manager.configure_router(model, settings)
            if success:
                return jsonify({"status": "success", "message": f"Router configured to {model}."})
            return jsonify({"status": "error", "message": f"Failed to configure driver for {model}."}), 500

    def start(self) -> None:
        """Starts the Flask server in a separate thread."""
        if self._thread and self._thread.is_alive():
            self.logger.warning("Management portal is already running.")
            return

        self.logger.info("Starting Management Portal on http://%s:%d", self.host, self.port)
        self._thread = Thread(
            target=self.app.run,
            kwargs={"host": self.host, "port": self.port},
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        """Placeholder for a graceful shutdown."""
        self.logger.info("Management portal will shut down with the main application.")


class ManagementPortal(BaseManagementPortal):
    """
    Flask server for captive-portal flows.

    This keeps the legacy import path stable while sharing the management API
    and server lifecycle with the richer dashboard portal implementation.
    """

    def _register_content_routes(self) -> None:
        """Register captive portal routes for quarantined devices."""

        @self.app.route("/")
        def index() -> str:
            return render_template_string(PORTAL_TEMPLATE)

        @self.app.route("/<path:path>")
        def catch_all(path: str) -> str:
            del path
            return render_template_string(PORTAL_TEMPLATE)
