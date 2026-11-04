from __future__ import annotations

import json
import logging
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from integrations.threat_intel_manager import ThreatIntelManager  # noqa: E402


class FakeResponse:
    def __init__(self, text: str) -> None:
        self.text = text

    def raise_for_status(self) -> None:
        return None


class FakeSession:
    def __init__(self, payloads: dict[str, str]) -> None:
        self.payloads = payloads
        self.calls: list[str] = []

    def get(self, url: str, headers: dict[str, str] | None = None, timeout: int = 20) -> FakeResponse:
        del headers, timeout
        self.calls.append(url)
        return FakeResponse(self.payloads[url])


def test_threat_intel_manager_updates_multiple_indicator_types(tmp_path: Path) -> None:
    session = FakeSession(
        {
            "https://example.test/ips.txt": "# comment\n1.2.3.4\n",
            "https://example.test/hashes.txt": "ABCDEF\n",
            "https://example.test/domains.txt": "evil.example\n",
        }
    )
    manager = ThreatIntelManager(
        config=[
            {"name": "IPs", "url": "https://example.test/ips.txt", "type": "ip", "format": "txt_ip"},
            {"name": "Hashes", "url": "https://example.test/hashes.txt", "type": "file_hash", "format": "txt_hash"},
            {"name": "Domains", "url": "https://example.test/domains.txt", "type": "domain", "format": "txt_domain"},
        ],
        logger=logging.getLogger("test"),
        cache_path=tmp_path / "threat_cache.json",
        session=session,
    )

    session.calls.clear()
    manager.update_feeds()

    assert manager.is_malicious_ip("1.2.3.4") is True
    assert manager.is_malicious_hash("abcdef") is True
    assert manager.is_malicious_domain("evil.example") is True
    assert len(session.calls) == 3


def test_threat_intel_manager_skips_placeholder_credentials(tmp_path: Path) -> None:
    session = FakeSession({"https://example.test/otx.csv": "indicator_type,indicator\nIPv4,1.1.1.1\n"})
    manager = ThreatIntelManager(
        config=[
            {
                "name": "OTX",
                "url": "https://example.test/otx.csv",
                "type": "ip",
                "format": "otx_csv",
                "headers": {"X-OTX-API-KEY": "YOUR_TOKEN_HERE"},
            }
        ],
        logger=logging.getLogger("test"),
        cache_path=tmp_path / "threat_cache.json",
        session=session,
    )

    manager.update_feeds()

    assert session.calls == []
    assert manager.iocs["ip"] == set()


def test_threat_intel_manager_uses_stale_cache_without_refresh_when_disabled(tmp_path: Path) -> None:
    cache_path = tmp_path / "threat_cache.json"
    cache_path.write_text(
        json.dumps(
            {
                "last_updated": 0,
                "ip": ["1.2.3.4"],
                "domain": [],
                "file_hash": [],
            }
        ),
        encoding="utf-8",
    )
    session = FakeSession({"https://example.test/ips.txt": "9.9.9.9\n"})

    manager = ThreatIntelManager(
        config=[
            {"name": "IPs", "url": "https://example.test/ips.txt", "type": "ip", "format": "txt_ip"},
        ],
        logger=logging.getLogger("test"),
        cache_path=cache_path,
        refresh_on_load=False,
        session=session,
    )

    assert session.calls == []
    assert manager.is_malicious_ip("1.2.3.4") is True
