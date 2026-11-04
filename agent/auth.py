"""Authentication helpers for the Network Guardian endpoint agent using JWT."""

from __future__ import annotations

import os
import secrets
import time

try:
    import jwt
except ImportError:
    jwt = None


AGENT_TOKEN_ENV = "NETWORK_GUARDIAN_AGENT_TOKEN"
AGENT_JWT_SECRET_ENV = "NETWORK_GUARDIAN_JWT_SECRET"


class AgentAuth:
    """JWT and Bearer-token validation for agent job execution endpoints."""

    def __init__(self, expected_token: str | None, jwt_secret: str | None = None) -> None:
        self.expected_token = expected_token.strip() if isinstance(expected_token, str) and expected_token.strip() else None
        self.jwt_secret = jwt_secret.strip() if isinstance(jwt_secret, str) and jwt_secret.strip() else None

    @classmethod
    def from_env(cls) -> "AgentAuth":
        """Build agent auth from process environment."""
        return cls(
            os.environ.get(AGENT_TOKEN_ENV),
            os.environ.get(AGENT_JWT_SECRET_ENV)
        )

    def is_configured(self) -> bool:
        """Return whether the agent has a usable execution token or JWT secret configured."""
        return self.expected_token is not None or self.jwt_secret is not None

    def is_authorized(self, auth_header: str | None) -> bool:
        """Validate an Authorization header against JWT or the configured bearer token."""
        if not auth_header:
            return False

        header_parts = auth_header.strip().split()
        if len(header_parts) != 2 or header_parts[0].lower() != "bearer":
            return False

        token = header_parts[1]

        # Try JWT validation if secret is configured
        if self.jwt_secret and jwt:
            try:
                jwt.decode(token, self.jwt_secret, algorithms=["HS256"], options={"require": ["exp"]})
                return True
            except jwt.PyJWTError:
                pass # Fallback to static token if JWT fails

        # Fallback to static token
        if not self.expected_token:
            return False
        return secrets.compare_digest(token.encode("utf-8"), self.expected_token.encode("utf-8"))

    def create_token(self, payload: dict, expires_in: int = 3600) -> str:
        """Create a JWT token if secret is configured, else return static token."""
        if self.jwt_secret and jwt:
            data = payload.copy()
            data.update({"exp": time.time() + expires_in})
            return jwt.encode(data, self.jwt_secret, algorithm="HS256")
        return self.expected_token or ""
