#!/usr/bin/env python3
"""Threat intelligence feed manager with bounded caching and extensible parsing."""

from __future__ import annotations

from dataclasses import dataclass, field
import logging
from pathlib import Path
import time
from typing import Any, Iterable, Optional

try:
    import requests
except ModuleNotFoundError:  # pragma: no cover - optional runtime dependency
    requests = None

from utils.storage import JSONStorage


CACHE_FILE_NAME = "threat_intel_manager_cache.json"
CACHE_TTL_SECONDS = 4 * 60 * 60
PLACEHOLDER_MARKERS = ("YOUR_", "<set-", "CHANGEME")


@dataclass(frozen=True)
class ThreatIntelFeed:
    """Declarative description of one threat-intelligence source."""

    name: str
    url: str
    indicator_type: str
    format: str
    headers: dict[str, str] = field(default_factory=dict)
    enabled: bool = True


DEFAULT_FEEDS: tuple[ThreatIntelFeed, ...] = (
    ThreatIntelFeed(
        name="FeodoTracker IP Blocklist",
        url="https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
        indicator_type="ip",
        format="txt_ip",
    ),
)


class ThreatIntelManager:
    """Download, cache, and query multiple threat-intelligence indicator feeds."""

    def __init__(
        self,
        config: Optional[list[dict[str, Any]]] = None,
        logger: Optional[logging.Logger] = None,
        *,
        cache_path: Optional[Path] = None,
        refresh_on_load: bool = True,
        session: Optional["requests.Session"] = None,
    ) -> None:
        self.logger = logger or logging.getLogger(__name__)
        self.feeds = self._coerce_feeds(config)
        resolved_cache_path = cache_path or Path(__file__).with_name(CACHE_FILE_NAME)
        self.storage = JSONStorage(resolved_cache_path)
        self.refresh_on_load = refresh_on_load
        self.session = session
        self.iocs: dict[str, set[str]] = {"ip": set(), "domain": set(), "file_hash": set()}
        self._load_from_cache()

    def _load_from_cache(self) -> None:
        """Load cached indicators and refresh them when the cache is stale."""
        data = self.storage.read()
        if not isinstance(data, dict):
            if self.refresh_on_load:
                self.logger.info("Threat intel cache is missing or invalid. Fetching fresh feeds.")
                self.update_feeds()
            else:
                self.logger.info("Threat intel cache is missing or invalid. Skipping refresh on load.")
            return

        cached_iocs = {
            "ip": set(self._coerce_indicator_list(data.get("ip"))),
            "domain": set(self._coerce_indicator_list(data.get("domain"))),
            "file_hash": set(self._coerce_indicator_list(data.get("file_hash"))),
        }
        last_updated = data.get("last_updated", 0)
        if not isinstance(last_updated, (int, float)) or (time.time() - last_updated) > CACHE_TTL_SECONDS:
            self.iocs = cached_iocs
            if self.refresh_on_load:
                self.logger.info("Threat intel cache is stale. Fetching fresh feeds.")
                self.update_feeds()
            else:
                self.logger.info("Threat intel cache is stale. Using cached indicators without refreshing.")
            return

        self.logger.info("Loading threat intelligence from cache.")
        self.iocs = cached_iocs

    def update_feeds(self) -> None:
        """Refresh all configured feeds and replace the cached indicator sets."""
        if requests is None:
            self.logger.warning("requests is not installed; threat-intelligence updates are disabled.")
            return

        self.logger.info("Updating %d threat-intelligence feeds.", len(self.feeds))
        new_iocs: dict[str, set[str]] = {"ip": set(), "domain": set(), "file_hash": set()}
        session = self.session or requests.Session()
        refreshed = False
        failed = False

        for feed in self.feeds:
            if not feed.enabled:
                self.logger.info("Skipping disabled threat-intelligence feed: %s", feed.name)
                continue
            if self._contains_placeholder(feed.headers.values()):
                self.logger.warning("Skipping feed %s because it still contains placeholder credentials.", feed.name)
                continue

            try:
                self.logger.info("Fetching feed: %s", feed.name)
                response = session.get(feed.url, headers=feed.headers, timeout=20)
                response.raise_for_status()
                indicators = self._parse_feed(feed=feed, content=response.text)
                new_iocs[feed.indicator_type].update(indicators)
                refreshed = True
                self.logger.info("Added %d %s indicators from %s", len(indicators), feed.indicator_type, feed.name)
            except Exception as exc:
                failed = True
                self.logger.error("Failed to refresh threat-intelligence feed %s: %s", feed.name, exc)

        if self.session is None:
            session.close()
        if not refreshed:
            return
        if failed:
            # Keep the last complete cache on disk so a partial refresh is retried.
            for kind, values in new_iocs.items():
                self.iocs[kind].update(values)
            return
        self.iocs = new_iocs
        self._save_to_cache()

    def is_malicious_ip(self, ip: str) -> bool:
        return ip in self.iocs["ip"]

    def is_malicious_domain(self, domain: str) -> bool:
        return domain.lower() in self.iocs["domain"]

    def is_malicious_hash(self, file_hash: str) -> bool:
        return file_hash.lower() in self.iocs["file_hash"]

    def _save_to_cache(self) -> None:
        self.storage.write(
            {
                "last_updated": time.time(),
                "ip": sorted(self.iocs["ip"]),
                "domain": sorted(self.iocs["domain"]),
                "file_hash": sorted(self.iocs["file_hash"]),
            }
        )
        self.logger.info("Threat intelligence cache updated.")

    def _parse_feed(self, *, feed: ThreatIntelFeed, content: str) -> set[str]:
        parser = self._get_parser(feed.format)
        parsed = parser(content)
        if feed.indicator_type == "file_hash":
            return {indicator.lower() for indicator in parsed}
        if feed.indicator_type == "domain":
            return {indicator.lower() for indicator in parsed}
        return parsed

    def _get_parser(self, format_name: str):
        parsers = {
            "txt_ip": self._parse_txt_ip,
            "txt_domain": self._parse_txt_domain,
            "txt_hash": self._parse_txt_hash,
            "otx_csv": self._parse_otx_csv,
        }
        if format_name not in parsers:
            raise ValueError(f"Unknown feed format: {format_name}")
        return parsers[format_name]

    @staticmethod
    def _parse_txt_ip(content: str) -> set[str]:
        return {
            line.strip()
            for line in content.splitlines()
            if line.strip() and not line.strip().startswith("#")
        }

    @staticmethod
    def _parse_txt_domain(content: str) -> set[str]:
        return {
            line.strip().lower()
            for line in content.splitlines()
            if line.strip() and not line.strip().startswith("#")
        }

    @staticmethod
    def _parse_txt_hash(content: str) -> set[str]:
        return {
            line.strip().lower()
            for line in content.splitlines()
            if line.strip() and not line.strip().startswith("#")
        }

    @staticmethod
    def _parse_otx_csv(content: str) -> set[str]:
        indicators: set[str] = set()
        lines = content.splitlines()
        if not lines:
            return indicators
        for line in lines[1:]:
            parts = [part.strip() for part in line.split(",")]
            if len(parts) < 2:
                continue
            indicator_type, indicator = parts[0], parts[1]
            if indicator_type in {"IPv4", "IPv6"}:
                indicators.add(indicator)
            elif indicator_type == "domain":
                indicators.add(indicator.lower())
            elif indicator_type in {"FileHash-SHA256", "FileHash-MD5"}:
                indicators.add(indicator.lower())
        return indicators

    @staticmethod
    def _coerce_feeds(raw_feeds: Optional[list[dict[str, Any]]]) -> tuple[ThreatIntelFeed, ...]:
        if not raw_feeds:
            return DEFAULT_FEEDS
        feeds: list[ThreatIntelFeed] = []
        for item in raw_feeds:
            if not isinstance(item, dict):
                continue
            name = item.get("name")
            url = item.get("url")
            indicator_type = item.get("type", item.get("indicator_type"))
            feed_format = item.get("format")
            if not all(isinstance(value, str) and value for value in (name, url, indicator_type, feed_format)):
                continue
            headers = item.get("headers", {})
            feeds.append(
                ThreatIntelFeed(
                    name=name,
                    url=url,
                    indicator_type=indicator_type,
                    format=feed_format,
                    headers=dict(headers) if isinstance(headers, dict) else {},
                    enabled=bool(item.get("enabled", True)),
                )
            )
        return tuple(feeds) or DEFAULT_FEEDS

    @staticmethod
    def _coerce_indicator_list(value: object) -> list[str]:
        if not isinstance(value, list):
            return []
        return [item for item in value if isinstance(item, str) and item]

    @staticmethod
    def _contains_placeholder(values: Iterable[str]) -> bool:
        for value in values:
            if not isinstance(value, str):
                continue
            upper_value = value.upper()
            if any(marker in upper_value for marker in PLACEHOLDER_MARKERS):
                return True
        return False
