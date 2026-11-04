"""Authentication regression tests for endpoint job execution."""

from __future__ import annotations

import time

import jwt

from agent.auth import AgentAuth


def test_static_token_rejects_missing_wrong_and_malformed_headers():
    auth = AgentAuth("test-token")
    for header in (None, "", "test-token", "Basic test-token", "Bearer wrong", "Bearer café"):
        assert not auth.is_authorized(header)
    assert auth.is_authorized("Bearer test-token")


def test_jwt_requires_valid_signature_and_expiration():
    secret = "test-only-jwt-signing-secret-at-least-32-bytes"
    auth = AgentAuth(None, secret)
    valid = auth.create_token({"sub": "operator"})
    assert auth.is_authorized(f"Bearer {valid}")
    for payload in ({"sub": "operator"}, {"exp": time.time() - 60}):
        token = jwt.encode(payload, secret, algorithm="HS256")
        assert not auth.is_authorized(f"Bearer {token}")
    forged = jwt.encode({"exp": time.time() + 60}, "another-test-secret-at-least-32-bytes", algorithm="HS256")
    assert not auth.is_authorized(f"Bearer {forged}")
