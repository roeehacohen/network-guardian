"""Web dashboard implementation."""

from __future__ import annotations

from datetime import UTC, datetime
import logging
import os
from pathlib import Path
import socket
import threading
import time
from typing import Any

try:
    from flask import Flask, jsonify, render_template, request
except ModuleNotFoundError as exc:  # pragma: no cover - runtime dependency guard
    raise SystemExit(
        "Flask is required for the web dashboard. Install dependencies with "
        "`python -m pip install -r requirements.txt`."
    ) from exc

from core.action_manager import ActionManager
from models.entities import RemediationRequest
from gui.runtime import (
    DEFAULT_WEB_HOST,
    DEFAULT_WEB_PORT,
    build_adapter,
    build_agent_summary,
    build_device_profile,
    build_endpoints,
    build_web_payload,
    list_serialized_jobs,
    resolve_action_manager_config_path,
    resolve_root_dir,
    resolve_target_device_uid,
    serialize_endpoint_job,
)
from integration.scan_service import DEFAULT_SCAN_TIMEOUT_SECONDS, run_snapshot_scan
from utils.storage import JSONStorage


WEB_HOST_ENV = "NETWORK_GUARDIAN_WEB_HOST"
WEB_PORT_ENV = "NETWORK_GUARDIAN_WEB_PORT"
WEB_PORT_SCAN_LIMIT = 20
DEFAULT_AUTO_SCAN_INTERVAL_SECONDS = 60 * 60
AUTO_SCAN_SETTINGS_FILENAME = "dashboard_auto_scan.json"
MIN_AUTO_SCAN_INTERVAL_MINUTES = 1
MAX_AUTO_SCAN_INTERVAL_MINUTES = 7 * 24 * 60


class WebAutoScanController:
    """Run periodic dashboard scans in the background when enabled."""

    def __init__(
        self,
        *,
        scan_runner,
        logger: logging.Logger,
        interval_seconds: int = DEFAULT_AUTO_SCAN_INTERVAL_SECONDS,
        settings_storage: JSONStorage | None = None,
    ) -> None:
        self.scan_runner = scan_runner
        self.logger = logger
        self.interval_seconds = interval_seconds
        self.enabled = False
        self.running = False
        self.next_run_at: float | None = None
        self.last_started_at: str | None = None
        self.last_completed_at: str | None = None
        self.last_packet_count: int | None = None
        self.last_discovered_count: int | None = None
        self.last_error_message: str | None = None
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._settings_storage = settings_storage
        self._load_settings()
        if self.enabled:
            self.next_run_at = time.time() + self.interval_seconds
            self._ensure_thread_locked()

    def describe(self) -> dict[str, Any]:
        """Return the current automatic-scan state for the UI."""
        with self._lock:
            return {
                "enabled": self.enabled,
                "running": self.running,
                "interval_seconds": self.interval_seconds,
                "interval_minutes": self.interval_seconds // 60,
                "interval_display": self._format_interval(self.interval_seconds),
                "next_run_at": self._iso_timestamp(self.next_run_at),
                "last_started_at": self.last_started_at,
                "last_completed_at": self.last_completed_at,
                "last_packet_count": self.last_packet_count,
                "last_discovered_count": self.last_discovered_count,
                "last_error_message": self.last_error_message,
            }

    def set_enabled(self, enabled: bool) -> dict[str, Any]:
        """Enable or disable periodic scans."""
        return self.update_settings(enabled=enabled)

    def update_settings(
        self,
        *,
        enabled: bool | None = None,
        interval_minutes: int | None = None,
    ) -> dict[str, Any]:
        """Update automatic-scan settings and persist them."""
        with self._lock:
            if interval_minutes is not None:
                self.interval_seconds = interval_minutes * 60
            if enabled is not None:
                self.enabled = enabled
            if enabled:
                self.next_run_at = time.time() + self.interval_seconds
                self.last_error_message = None
                self._ensure_thread_locked()
            elif enabled is False:
                self.next_run_at = None
            elif self.enabled:
                self.next_run_at = time.time() + self.interval_seconds
            self._persist_settings_locked()
        return self.describe()

    def record_manual_refresh(self, *, packet_count: int, discovered_count: int) -> None:
        """Update scheduler metadata after one user-triggered refresh."""
        with self._lock:
            completed_at = self._iso_timestamp(time.time())
            self.last_completed_at = completed_at
            self.last_packet_count = packet_count
            self.last_discovered_count = discovered_count
            self.last_error_message = None
            if self.enabled:
                self.next_run_at = time.time() + self.interval_seconds
            self._persist_settings_locked()

    def _ensure_thread_locked(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._thread = threading.Thread(
            target=self._run_loop,
            name="network-guardian-auto-scan",
            daemon=True,
        )
        self._thread.start()

    def _run_loop(self) -> None:
        while not self._stop_event.wait(1.0):
            with self._lock:
                should_run = (
                    self.enabled
                    and not self.running
                    and self.next_run_at is not None
                    and time.time() >= self.next_run_at
                )
                if should_run:
                    self.running = True
                    self.last_started_at = self._iso_timestamp(time.time())
                    self.last_error_message = None
            if not should_run:
                continue

            try:
                _report, packet_count, discovered_count = self.scan_runner()
            except Exception as exc:  # pragma: no cover - background runtime protection
                self.logger.exception("Automatic dashboard scan failed")
                with self._lock:
                    self.running = False
                    self.last_error_message = str(exc)
                    if self.enabled:
                        self.next_run_at = time.time() + self.interval_seconds
                    self._persist_settings_locked()
                continue

            with self._lock:
                self.running = False
                self.last_completed_at = self._iso_timestamp(time.time())
                self.last_packet_count = packet_count
                self.last_discovered_count = discovered_count
                self.last_error_message = None
                if self.enabled:
                    self.next_run_at = time.time() + self.interval_seconds
                self._persist_settings_locked()

    def _load_settings(self) -> None:
        """Load persisted automatic-scan settings when available."""
        if self._settings_storage is None:
            return
        try:
            payload = self._settings_storage.read()
        except FileNotFoundError:
            return
        if not isinstance(payload, dict):
            return

        enabled = payload.get("enabled")
        if isinstance(enabled, bool):
            self.enabled = enabled

        raw_interval_minutes = payload.get("interval_minutes")
        if isinstance(raw_interval_minutes, int):
            interval_minutes = raw_interval_minutes
        elif isinstance(raw_interval_minutes, str) and raw_interval_minutes.isdigit():
            interval_minutes = int(raw_interval_minutes)
        else:
            interval_minutes = None
        if interval_minutes is not None:
            self.interval_seconds = self._validate_interval_minutes(interval_minutes) * 60

    def _persist_settings_locked(self) -> None:
        """Persist the current automatic-scan settings."""
        if self._settings_storage is None:
            return
        self._settings_storage.write(
            {
                "enabled": self.enabled,
                "interval_minutes": self.interval_seconds // 60,
            }
        )

    @staticmethod
    def _iso_timestamp(value: float | None) -> str | None:
        if value is None:
            return None
        return datetime.fromtimestamp(value, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    @staticmethod
    def _format_interval(seconds: int) -> str:
        if seconds % 3600 == 0:
            hours = seconds // 3600
            return f"{hours}h"
        if seconds % 60 == 0:
            minutes = seconds // 60
            return f"{minutes}m"
        return f"{seconds}s"

    @staticmethod
    def _validate_interval_minutes(value: int) -> int:
        return max(MIN_AUTO_SCAN_INTERVAL_MINUTES, min(value, MAX_AUTO_SCAN_INTERVAL_MINUTES))


def create_app(
    root_dir: Path | None = None,
    logger: logging.Logger | None = None,
    action_manager: ActionManager | None = None,
    auto_scan_controller: WebAutoScanController | None = None,
) -> Flask:
    """Build the Flask application for the web dashboard."""
    app_root = resolve_root_dir(root_dir)
    app_logger = logger or logging.getLogger(__name__)
    manager = action_manager or ActionManager(
        config_path=str(resolve_action_manager_config_path(app_root)),
        logger=logging.getLogger("ActionManager"),
    )
    adapter = build_adapter(app_root, action_manager=manager)
    template_dir = app_root / "gui"
    if not (template_dir / "index.html").is_file():
        template_dir = Path(__file__).resolve().parent
    app = Flask(__name__, template_folder=str(template_dir))
    app.config["ROOT_DIR"] = str(app_root)
    app.config["ACTION_MANAGER"] = manager
    scan_controller = auto_scan_controller or WebAutoScanController(
        scan_runner=lambda: run_snapshot_scan(
            app_root,
            scan_timeout_seconds=DEFAULT_SCAN_TIMEOUT_SECONDS,
        ),
        logger=app_logger,
        settings_storage=JSONStorage(app_root / AUTO_SCAN_SETTINGS_FILENAME),
    )
    app.config["AUTO_SCAN_CONTROLLER"] = scan_controller

    @app.route("/")
    def index() -> str:
        """Serve the dashboard shell."""
        return render_template("index.html")

    @app.route("/api/dashboard")
    def dashboard_data() -> Any:
        """Return a normalized dashboard payload for the web UI."""
        snapshot = adapter.load_snapshot()
        raw_payload = JSONStorage(adapter.alerts_path).read()
        payload = build_web_payload(snapshot, raw_payload if isinstance(raw_payload, dict) else {})
        router_inventory = manager.describe_router_inventory()
        payload["jobs"] = list_serialized_jobs(manager, limit=12)
        payload["endpoints"] = build_endpoints(snapshot.devices, manager)
        payload["agent"] = build_agent_summary(manager, endpoints=payload["endpoints"])
        payload["router_inventory"] = {
            "available": bool(router_inventory.get("available")),
            "client_count": int(router_inventory.get("client_count", 0)),
            "diagnostics": router_inventory.get("diagnostics", {}),
        }
        payload["auto_scan"] = scan_controller.describe()
        return jsonify(payload)

    @app.route("/api/dashboard/refresh", methods=["POST"])
    def refresh_dashboard_snapshot() -> Any:
        """Run one fresh local scan and persist a new dashboard snapshot."""
        try:
            _report, packet_count, discovered_count = run_snapshot_scan(
                app_root,
                scan_timeout_seconds=DEFAULT_SCAN_TIMEOUT_SECONDS,
            )
        except PermissionError:
            return jsonify(
                {
                    "success": False,
                    "error_message": "Packet capture requires elevated privileges. Start the dashboard with sudo to refresh live data.",
                }
            ), 403
        except Exception as exc:  # pragma: no cover - defensive runtime protection
            app_logger.exception("Web dashboard refresh scan failed")
            return jsonify({"success": False, "error_message": f"Dashboard refresh failed: {exc}"}), 500

        scan_controller.record_manual_refresh(
            packet_count=packet_count,
            discovered_count=discovered_count,
        )

        return jsonify(
            {
                "success": True,
                "packet_count": packet_count,
                "discovered_count": discovered_count,
            }
        )

    @app.route("/api/dashboard/auto-scan")
    def auto_scan_state() -> Any:
        """Return the current automatic-scan scheduler state."""
        return jsonify({"auto_scan": scan_controller.describe()})

    @app.route("/api/dashboard/auto-scan", methods=["POST"])
    def update_auto_scan_state() -> Any:
        """Enable or disable the periodic dashboard scan scheduler."""
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"success": False, "error_message": "Invalid JSON payload"}), 400

        enabled = payload.get("enabled")
        interval_minutes = payload.get("interval_minutes")
        if enabled is None and interval_minutes is None:
            return jsonify({"success": False, "error_message": "Provide enabled and/or interval_minutes"}), 400
        if enabled is not None and not isinstance(enabled, bool):
            return jsonify({"success": False, "error_message": "enabled must be a boolean"}), 400
        if interval_minutes is not None:
            if isinstance(interval_minutes, str) and interval_minutes.isdigit():
                interval_minutes = int(interval_minutes)
            if not isinstance(interval_minutes, int):
                return jsonify({"success": False, "error_message": "interval_minutes must be an integer"}), 400
            interval_minutes = WebAutoScanController._validate_interval_minutes(interval_minutes)

        state = scan_controller.update_settings(
            enabled=enabled if isinstance(enabled, bool) else None,
            interval_minutes=interval_minutes,
        )
        return jsonify({"success": True, "auto_scan": state})

    @app.route("/api/endpoints")
    def endpoints() -> Any:
        """Return managed endpoint metadata derived from the current snapshot."""
        snapshot = adapter.load_snapshot()
        endpoints = build_endpoints(snapshot.devices, manager)
        return jsonify({"endpoints": endpoints, "agent": build_agent_summary(manager, endpoints=endpoints)})

    @app.route("/api/router/clients")
    def router_clients() -> Any:
        """Return the normalized connected-client inventory from the router driver."""
        inventory = manager.describe_router_inventory(max_age_seconds=0.0)
        return jsonify({"success": True, **inventory})

    @app.route("/api/jobs")
    def list_jobs() -> Any:
        """Return serialized controller-side endpoint jobs."""
        limit = max(1, min(request.args.get("limit", default=25, type=int) or 25, 100))
        return jsonify({"jobs": list_serialized_jobs(manager, limit=limit)})

    @app.route("/api/jobs/<job_id>")
    def get_job(job_id: str) -> Any:
        """Return one controller-side job and its result."""
        job = manager.get_job_status(job_id)
        if not job:
            return jsonify({"success": False, "error_message": "Job not found"}), 404
        return jsonify({"success": True, "job": serialize_endpoint_job(job, manager.get_job_result(job_id))})

    @app.route("/api/jobs/scan", methods=["POST"])
    def create_scan_job() -> Any:
        """Create one endpoint scan job from the web UI and leave it pending approval."""
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"success": False, "error_message": "Invalid JSON payload"}), 400

        profile = build_device_profile(payload)
        job = manager.submit_endpoint_scan(profile, requested_by="web", requires_approval=True)
        refreshed_job = manager.get_job_status(job.job_id)
        job_payload = serialize_endpoint_job(refreshed_job or job, manager.get_job_result(job.job_id))
        return jsonify({"success": True, "requires_approval": True, "job": job_payload}), 202

    @app.route("/api/jobs/remediate", methods=["POST"])
    def create_remediation_job() -> Any:
        """Create one remediation job, optionally executing it immediately."""
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"success": False, "error_message": "Invalid JSON payload"}), 400

        target_device_uid = resolve_target_device_uid(payload)
        if target_device_uid is None:
            return jsonify({"success": False, "error_message": "A target device identifier is required"}), 400

        parameters = payload.get("parameters", {})
        if not isinstance(parameters, dict):
            return jsonify({"success": False, "error_message": "parameters must be an object"}), 400

        request_model = RemediationRequest(
            action=str(payload.get("action", "remediate_threat")),
            target_device_uid=target_device_uid,
            reason=str(payload.get("reason", "Endpoint remediation requested")),
            parameters=parameters,
            requires_approval=True,
        )
        job = manager.submit_remediation_request(request_model, requested_by="web")
        refreshed_job = manager.get_job_status(job.job_id)
        job_payload = serialize_endpoint_job(refreshed_job or job, manager.get_job_result(job.job_id))
        return jsonify({"success": True, "requires_approval": True, "job": job_payload}), 202

    @app.route("/health")
    def health() -> Any:
        """Simple health endpoint for local verification."""
        snapshot = adapter.load_snapshot()
        endpoints = build_endpoints(snapshot.devices, manager)
        return jsonify(
            {
                "status": "ok",
                "root_dir": str(app_root),
                "agent": build_agent_summary(manager, endpoints=endpoints),
                "auto_scan": scan_controller.describe(),
            }
        )

    app_logger.info("Configured web dashboard with data root %s", app_root)
    return app


def main() -> None:
    """Run the dashboard server."""
    logging.basicConfig(level=logging.INFO)
    app = create_app()
    host, port = resolve_web_server_binding()
    app.run(host=host, port=port, debug=False)


def resolve_web_server_binding(
    default_host: str = DEFAULT_WEB_HOST,
    default_port: int = DEFAULT_WEB_PORT,
) -> tuple[str, int]:
    """Resolve the host and port for the web dashboard, with fallback if needed."""
    host = os.environ.get(WEB_HOST_ENV, default_host)
    configured_port = os.environ.get(WEB_PORT_ENV)
    if configured_port is not None:
        try:
            preferred_port = int(configured_port)
        except ValueError as exc:
            raise SystemExit(f"Invalid {WEB_PORT_ENV} value: {configured_port}") from exc
        if _is_port_available(host, preferred_port):
            return host, preferred_port
        raise SystemExit(
            f"Port {preferred_port} is already in use. "
            f"Set {WEB_PORT_ENV} to a free port and try again."
        )

    if _is_port_available(host, default_port):
        return host, default_port

    fallback_port = _find_available_port(host, start_port=default_port + 1, attempts=WEB_PORT_SCAN_LIMIT)
    if fallback_port is None:
        raise SystemExit(
            f"Port {default_port} is already in use and no fallback port was found. "
            f"Set {WEB_PORT_ENV} to a free port and try again."
        )

    logging.getLogger(__name__).warning(
        "Port %s is already in use. Falling back to port %s. "
        "Override this with %s if needed.",
        default_port,
        fallback_port,
        WEB_PORT_ENV,
    )
    return host, fallback_port


def _find_available_port(host: str, *, start_port: int, attempts: int) -> int | None:
    """Find the next available TCP port for the dashboard."""
    for port in range(start_port, start_port + attempts):
        if _is_port_available(host, port):
            return port
    return None


def _is_port_available(host: str, port: int) -> bool:
    """Return whether one TCP port can be bound on the selected host."""
    probe_host = host if host not in {"0.0.0.0", "::"} else ""
    family = socket.AF_INET6 if ":" in host and host != "0.0.0.0" else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((probe_host, port))
        except OSError:
            return False
    return True
