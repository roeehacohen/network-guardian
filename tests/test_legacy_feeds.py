"""Offline feed cache consistency and normalization."""

from __future__ import annotations

import json
import time

import pytest
import requests

from integrations import threat_intel_client as client
from integrations import threat_intel_manager as manager


class FeedSession:
    def __init__(self, content):
        self.content = content

    def get(self, url, **kwargs):
        if self.content is None:
            raise requests.Timeout("offline")
        response = requests.Response()
        response.status_code = 200
        response._content = self.content.encode()
        return response


@pytest.mark.parametrize("kind", ["single", "multi"])
def test_refresh_timeout_keeps_last_good_indicators(kind, tmp_path, monkeypatch):
    cache = tmp_path / client.CACHE_FILE_NAME
    key = "ips" if kind == "single" else "ip"
    stale = {"last_updated": 1, key: ["192.0.2.3"]}
    cache.write_text(json.dumps(stale))
    offline = FeedSession(None)
    if kind == "single":
        monkeypatch.setattr(client.requests, "get", offline.get)
        feed = client.ThreatIntelClient(cache_dir=tmp_path)
        assert feed.is_malicious("192.0.2.3")
    else:
        feed = manager.ThreatIntelManager(cache_path=cache, session=offline)
        assert feed.is_malicious_ip("192.0.2.3")
    assert json.loads(cache.read_text()) == stale


@pytest.mark.parametrize(
    "initial", [[], {"last_updated": None}, {"last_updated": time.time(), "ips": None}]
)
def test_single_feed_refreshes_invalid_cache_and_restores_valid_cache(
    initial, tmp_path, monkeypatch
):
    cache = tmp_path / client.CACHE_FILE_NAME
    cache.write_text(json.dumps(initial))
    source = FeedSession("# ignored\n 192.0.2.5 \n192.0.2.5\n\n")
    monkeypatch.setattr(client.requests, "get", source.get)
    assert client.ThreatIntelClient(cache_dir=tmp_path).is_malicious("192.0.2.5")
    assert json.loads(cache.read_text())["ips"] == ["192.0.2.5"]
    source.content = "192.0.2.6"
    assert client.ThreatIntelClient(cache_dir=tmp_path).is_malicious("192.0.2.5")


def test_multi_feed_uses_cached_values_until_refresh(tmp_path):
    cache = tmp_path / "feeds.json"
    cache.write_text("[]")
    assert not manager.ThreatIntelManager(
        cache_path=cache, refresh_on_load=False
    ).is_malicious_ip("192.0.2.1")
    source = FeedSession("192.0.2.1")
    assert manager.ThreatIntelManager(cache_path=cache, session=source).is_malicious_ip(
        "192.0.2.1"
    )
    source.content = "192.0.2.2"
    again = manager.ThreatIntelManager(cache_path=cache, session=source)
    assert again.is_malicious_ip("192.0.2.1")
    assert not again.is_malicious_ip("192.0.2.2")


def test_csv_rejects_unknown_rows_and_normalizes_values():
    csv = "type,value\nIPv4,192.0.2.1\nmalformed\ndomain, Example.test\nFileHash-MD5,BCDE\nother,ignored"
    parse = manager.ThreatIntelManager._parse_otx_csv
    assert parse(csv) == {"192.0.2.1", "example.test", "bcde"}
    assert parse("") == set()


def test_invalid_feed_configuration_and_missing_dependency(tmp_path, monkeypatch):
    feeds = [
        False,
        {},
        dict(
            name="off",
            url="https://example.test",
            type="ip",
            format="txt_ip",
            enabled=False,
        ),
    ]
    instance = manager.ThreatIntelManager(
        feeds, cache_path=tmp_path / "cache", refresh_on_load=False
    )
    assert [feed.name for feed in instance.feeds] == ["off"]
    assert not instance._contains_placeholder([None])
    instance.update_feeds()
    assert not instance.is_malicious_ip("192.0.2.1")
    with pytest.raises(ValueError):
        instance._get_parser("bad format")
    monkeypatch.setattr(manager, "requests", None)
    instance.update_feeds()
    assert not instance.is_malicious_ip("192.0.2.1")


def test_partial_update_keeps_last_complete_cache(tmp_path):
    cache = tmp_path / "feeds.json"
    previous = {"ip": ["192.0.2.8"], "last_updated": 1}
    cache.write_text(json.dumps(previous))
    first = dict(name="sample", url="https://example.test", type="ip", format="txt_ip")
    feeds = [first, dict(first, format="unknown")]
    feed = manager.ThreatIntelManager(
        feeds, cache_path=cache, session=FeedSession("192.0.2.9")
    )
    assert feed.is_malicious_ip("192.0.2.8")
    assert feed.is_malicious_ip("192.0.2.9")
    assert json.loads(cache.read_text()) == previous
