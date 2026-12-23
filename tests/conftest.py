"""Tests must use synthetic responses for external HTTP services."""

from __future__ import annotations

import pytest
import requests


@pytest.fixture(autouse=True)
def offline_http(monkeypatch):
    def unexpected_request(*args, **kwargs):
        pytest.fail("Unexpected HTTP request. Supply an offline response in this test.")

    monkeypatch.setattr(requests.Session, "send", unexpected_request)
