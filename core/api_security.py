"""Shared security helpers for management APIs and router secrets."""

from __future__ import annotations

import os
import secrets
from typing import Mapping


MANAGEMENT_API_KEY_ENV = "NETWORK_GUARDIAN_MANAGEMENT_API_KEY"
ROUTER_PASSWORD_ENV = "ROUTER_PASSWORD"


def authorize_management_request(headers: Mapping[str, str]) -> tuple[bool, int, str]:
    """Validate one management API request against the configured API key."""
    expected_api_key = os.environ.get(MANAGEMENT_API_KEY_ENV)
    if not expected_api_key:
        return False, 503, "Management API key is not configured."

    provided_api_key = headers.get("X-API-Key", "")
    if not isinstance(provided_api_key, str) or not secrets.compare_digest(provided_api_key, expected_api_key):
        return False, 401, "Unauthorized"
    return True, 200, ""


def get_router_password() -> str | None:
    """Return the router password from the environment, if configured."""
    password = os.environ.get(ROUTER_PASSWORD_ENV)
    return password if isinstance(password, str) and password else None
