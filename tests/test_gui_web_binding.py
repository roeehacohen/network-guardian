from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import gui.web as web_module


def test_web_binding_falls_back_when_default_port_is_busy(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NETWORK_GUARDIAN_WEB_HOST", raising=False)
    monkeypatch.delenv("NETWORK_GUARDIAN_WEB_PORT", raising=False)

    def fake_is_port_available(_host: str, port: int) -> bool:
        return port != 8080

    monkeypatch.setattr(web_module, "_is_port_available", fake_is_port_available)

    host, resolved_port = web_module.resolve_web_server_binding(
        default_host="127.0.0.1",
        default_port=8080,
    )

    assert host == "127.0.0.1"
    assert resolved_port == 8081
