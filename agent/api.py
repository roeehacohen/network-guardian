"""Flask API for the Network Guardian endpoint agent."""

from __future__ import annotations

import logging
import time
from typing import Any

from flask import Flask, jsonify, request
from pydantic import ValidationError

from agent.auth import AgentAuth
from agent.config import load_execution_policy_from_env
from agent.executor import AgentExecutor
from agent.models import AgentJobRequest

def create_app(
    *,
    auth: AgentAuth | None = None,
    executor: AgentExecutor | None = None,
    logger: logging.Logger | None = None,
) -> Flask:
    """Create the Flask application for the endpoint agent."""
    app = Flask(__name__)
    start_time = time.time()
    agent_auth = auth or AgentAuth.from_env()

    agent_executor = executor or AgentExecutor(policy=load_execution_policy_from_env())
    app_logger = logger or logging.getLogger(__name__)

    @app.route("/health")
    def health() -> Any:
        """Return basic health and identity information."""
        return jsonify(
            {
                "status": "ok",
                "auth_configured": agent_auth.is_configured(),
                "uptime_seconds": time.time() - start_time,
                **agent_executor.describe(),
            }
        )

    @app.route("/metrics")
    def metrics() -> Any:
        """Return simple execution metrics."""
        return jsonify(
            {
                "jobs_executed": agent_executor.execution_count,
                "failed_jobs": agent_executor.failure_count,
            }
        )

    @app.route("/capabilities")
    def capabilities() -> Any:
        """Return the supported agent capabilities."""
        return jsonify(agent_executor.describe())

    @app.route("/jobs/execute", methods=["POST"])
    def execute_job() -> Any:
        """Execute one authenticated job request locally on the endpoint."""
        if not agent_auth.is_authorized(request.headers.get("Authorization")):
            return jsonify({"success": False, "error_message": "Unauthorized"}), 401

        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"success": False, "error_message": "Invalid JSON payload"}), 400

        try:
            request_model = AgentJobRequest.model_validate(payload)
        except ValidationError as exc:
            return jsonify({"success": False, "error_message": f"Validation failed: {exc}"}), 400

        result = agent_executor.execute(request_model)
        app_logger.info("Executed agent job %s with success=%s", request_model.job_type, result.success)
        return jsonify(result.model_dump()), 200 if result.success else 400

    return app
