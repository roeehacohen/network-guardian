"""Offline metadata cache and configuration tests with synthetic transport responses."""

from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest
import requests

from integrations import nvd_client
from integrations.nvd_client import NVDClient
from utils.config import MonitoringConfig
from utils.storage import JSONStorage


def response(*items):
    return SimpleNamespace(
        raise_for_status=lambda: None,
        json=lambda: {"vulnerabilities": list(items)},
    )


@pytest.fixture
def config(tmp_path, monkeypatch):
    path = tmp_path / "local.json"
    JSONStorage(path).write(
        {
            "nvd": {
                "cache_path": str(tmp_path / "cache.json"),
                "base_url": "https://fixture.invalid",
                "request_timeout_seconds": "2",
                "cache_ttl_seconds": 60,
                "backoff_seconds": 0.1,
                "max_retries": 2,
                "api_key": "dummy",
            },
            "detection": {
                "bandwidth_window_seconds": "15",
                "dns_entropy_threshold": "3.7",
            },
            "storage": {"alerts_path": str(tmp_path / "alerts.json")},
        }
    )
    settings = MonitoringConfig.from_file(path)
    assert settings.detection.bandwidth_window_seconds == 15
    assert settings.detection.dns_entropy_threshold == 3.7
    assert settings.storage.alerts_path == tmp_path / "alerts.json"
    monkeypatch.setattr(nvd_client, "time", lambda: 1000)
    monkeypatch.setattr(nvd_client, "sleep", lambda duration: None)
    return settings.nvd


def test_cached_timeout_must_not_mask_a_recovered_response(config, monkeypatch):
    def offline(*args, **kwargs):
        raise requests.Timeout("offline")

    monkeypatch.setattr(requests, "get", offline)
    assert NVDClient(config).lookup("fixture") == []
    monkeypatch.setattr(
        requests, "get", lambda *args, **kwargs: response({"cve": {"id": "result"}})
    )
    [record] = NVDClient(config).lookup("fixture")
    assert record.cve_id == "result"


@pytest.mark.parametrize(
    "payload",
    [
        [],
        {"fixture": []},
        {"fixture": {"expires_at": 1200, "records": [{"id": "obsolete"}]}},
        {"fixture": {"expires_at": 1200, "records": None}},
        {"fixture": {"expires_at": 970, "records": []}},
    ],
)
def test_stale_and_unreadable_cache_entries_are_replaceable(
    config, monkeypatch, payload
):
    import json

    config.cache_path.write_text(json.dumps(payload))
    monkeypatch.setattr(
        requests, "get", lambda *a, **kw: response({"cve": {"id": "recovered"}})
    )
    [record] = NVDClient(config).lookup("fixture")
    assert record.cve_id == "recovered"
    assert JSONStorage(config.cache_path).read()["fixture"]["expires_at"] == 1060


def test_partial_metadata_does_not_hide_adjacent_valid_records(config, monkeypatch):
    monkeypatch.setattr(
        requests,
        "get",
        lambda *a, **kw: response(
            None,
            {"cve": None},
            {"cve": {}},
            {"cve": {"id": "empty", "descriptions": None, "metrics": None}},
            {
                "cve": {
                    "id": "complete",
                    "descriptions": [{"lang": "en", "value": "sample"}],
                }
            },
        ),
    )
    records = NVDClient(config).lookup("fixture")
    assert [(r.cve_id, r.description) for r in records] == [
        ("empty", "No description available."),
        ("complete", "sample"),
    ]


def test_retry_normalizes_record_and_reuses_it_after_restart(config, monkeypatch):
    calls = []

    def respond(url, *, headers, timeout):
        calls.append((parse_qs(urlsplit(url).query), timeout, headers.get("apiKey")))
        if len(calls) == 1:
            raise requests.Timeout("slow")
        return response(
            {
                "cve": {
                    "id": "sample",
                    "descriptions": [
                        {"lang": "fr", "value": "exemple"},
                        {"lang": "en", "value": "example"},
                    ],
                    "metrics": {
                        "cvssMetricV31": [None],
                        "cvssMetricV2": [
                            {"baseSeverity": "LOW", "cvssData": {"baseScore": 2}},
                        ],
                    },
                }
            }
        )

    monkeypatch.setattr(requests, "get", respond)
    [record] = NVDClient(config).lookup("  Fixture & Data  ")
    assert (record.description, record.cvss_score, record.severity) == (
        "example",
        2.0,
        "LOW",
    )
    assert len(calls) == 2
    assert calls[1] == ({"keywordSearch": ["fixture & data"]}, 2, "dummy")
    monkeypatch.setattr(nvd_client, "requests", None)
    assert NVDClient(config).lookup("fixture & data") == [record]
    assert NVDClient(config).lookup("new") == []


def test_output_bound_and_disabled_attempts(config, monkeypatch):
    items = [{"cve": {"id": str(i)}} for i in range(23)]
    monkeypatch.setattr(requests, "get", lambda *args, **kwargs: response(*items))
    rows = NVDClient(config).lookup("fixture")
    assert len(rows) == 20
    assert rows[-1].cve_id == "19"
    assert NVDClient(replace(config, max_retries=0)).lookup("missing") == []


def test_invalid_envelope_does_not_poison_cache(config, monkeypatch):
    invalid = SimpleNamespace(
        raise_for_status=lambda: None, json=lambda: {"unexpected": []}
    )
    replies = iter([invalid, response({"cve": {"id": "ok"}})])
    monkeypatch.setattr(requests, "get", lambda *a, **kw: next(replies))
    client = NVDClient(config)
    assert client.lookup("fixture") == []
    [record] = client.lookup("fixture")
    assert record.cve_id == "ok"


def test_independent_cache_writers_preserve_unrelated_entries(config, monkeypatch):
    first, second = NVDClient(config), NVDClient(config)
    replies = iter([response({"cve": {"id": result}}) for result in ("one", "two")])
    monkeypatch.setattr(requests, "get", lambda *a, **kw: next(replies))
    first.lookup("alpha")
    second.lookup("beta")
    monkeypatch.setattr(nvd_client, "requests", None)
    reader = NVDClient(config)
    assert reader.lookup("alpha")[0].cve_id == "one"
    assert reader.lookup("beta")[0].cve_id == "two"
