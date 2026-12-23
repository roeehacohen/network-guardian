"""NVD REST API integration with bounded caching and retries."""

from __future__ import annotations

from dataclasses import asdict
from typing import Any
import json
import logging
from time import sleep, time
from urllib.parse import urlencode

try:
    import requests
except ImportError:  # pragma: no cover - optional runtime dependency
    requests = None

from core.base import AbstractVulnerabilityClient
from models.entities import CVERecord
from utils.config import NVDConfig
from utils.storage import JSONStorage


class NVDClient(AbstractVulnerabilityClient):
    """Fetch and cache NVD vulnerability records."""

    def __init__(self, config: NVDConfig) -> None:
        self.config = config
        self.storage = JSONStorage(config.cache_path)
        cached = self.storage.read()
        self.cache = cached if isinstance(cached, dict) else {}
        self.logger = logging.getLogger(__name__)

    def lookup(self, software_name: str) -> list[CVERecord]:
        cache_key = software_name.lower().strip()
        cached = self._get_cached(cache_key)
        if cached is not None:
            return cached

        records = self._fetch_from_api(cache_key)
        if records is None:
            return []
        self._store_cached(cache_key, records)
        return records

    def _get_cached(self, cache_key: str) -> list[CVERecord] | None:
        entry = self.cache.get(cache_key)
        if not isinstance(entry, dict):
            return None
        expires_at = entry.get("expires_at")
        if not isinstance(expires_at, (int, float)) or expires_at <= time():
            return None
        raw_records = entry.get("records", [])
        if not isinstance(raw_records, list):
            return None
        try:
            return [CVERecord(**item) for item in raw_records]
        except TypeError:
            return None

    def _store_cached(self, cache_key: str, records: list[CVERecord]) -> None:
        entry = {
            "expires_at": time() + self.config.cache_ttl_seconds,
            "records": [asdict(record) for record in records],
        }
        with self.storage.transaction() as cache:
            cache[cache_key] = entry
        self.cache = cache

    def _fetch_from_api(self, cache_key: str) -> list[CVERecord] | None:
        if requests is None:
            self.logger.warning("requests is not installed; NVD enrichment is disabled")
            return None

        params = urlencode({"keywordSearch": cache_key})
        target_url = f"{self.config.base_url}?{params}"
        headers = {"User-Agent": "network-guardian/1.0"}
        if self.config.api_key:
            headers["apiKey"] = self.config.api_key

        for attempt in range(self.config.max_retries):
            try:
                response = requests.get(
                    target_url,
                    headers=headers,
                    timeout=self.config.request_timeout_seconds,
                )
                response.raise_for_status()
                payload = response.json()
                if not isinstance(payload, dict) or not isinstance(payload.get("vulnerabilities"), list):
                    return None
                return self._normalize(payload)
            except (requests.RequestException, json.JSONDecodeError, ValueError) as exc:
                self.logger.warning("NVD lookup failed for %s: %s", cache_key, exc)
                if attempt == self.config.max_retries - 1:
                    return None
                sleep(self.config.backoff_seconds * (attempt + 1))
        return None

    def _normalize(self, payload: dict[str, Any]) -> list[CVERecord]:
        vulnerabilities = payload.get("vulnerabilities", [])
        normalized: list[CVERecord] = []
        for item in vulnerabilities:
            if not isinstance(item, dict):
                continue
            cve = item.get("cve", {})
            if not isinstance(cve, dict):
                continue
            cve_id = cve.get("id")
            if not isinstance(cve_id, str):
                continue
            description = self._extract_description(cve)
            metrics = cve.get("metrics", {})
            severity, score = self._extract_cvss(metrics if isinstance(metrics, dict) else {})
            normalized.append(
                CVERecord(
                    cve_id=cve_id,
                    severity=severity,
                    cvss_score=score,
                    description=description,
                )
            )
        return normalized[:20]

    @staticmethod
    def _extract_description(cve: dict[str, Any]) -> str:
        descriptions = cve.get("descriptions", [])
        for item in descriptions if isinstance(descriptions, list) else []:
            if isinstance(item, dict) and item.get("lang") == "en":
                value = item.get("value")
                if isinstance(value, str):
                    return value
        return "No description available."

    @staticmethod
    def _extract_cvss(metrics: dict[str, Any]) -> tuple[str | None, float | None]:
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            metric_list = metrics.get(key)
            if not isinstance(metric_list, list) or not metric_list:
                continue
            metric = metric_list[0]
            if not isinstance(metric, dict):
                continue
            severity = metric.get("baseSeverity")
            data = metric.get("cvssData", {})
            score = data.get("baseScore") if isinstance(data, dict) else None
            return severity if isinstance(severity, str) else None, float(score) if isinstance(score, (int, float)) else None
        return None, None
