#!/usr/bin/env python3
"""Client for downloading and checking against threat intelligence feeds."""

from __future__ import annotations

import logging
import time
from pathlib import Path
from typing import Optional, Set

import requests

from utils.storage import JSONStorage

# URL for a reputable, free threat intelligence feed of known malicious IPs (e.g., C2 servers)
THREAT_FEED_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"
CACHE_FILE_NAME = "threat_intel_cache.json"
CACHE_TTL_SECONDS = 24 * 60 * 60  # 24 hours


class ThreatIntelClient:
    """
    Manages a local cache of malicious IP addresses from a public feed.
    """

    def __init__(
        self,
        logger: Optional[logging.Logger] = None,
        cache_dir: Optional[Path] = None,
    ):
        self.logger = logger or logging.getLogger(__name__)
        cache_dir = cache_dir or Path(__file__).parent.absolute()
        self.storage = JSONStorage(cache_dir / CACHE_FILE_NAME)
        self.malicious_ips: Set[str] = set()
        self._load_from_cache()

    def _load_from_cache(self) -> None:
        """Loads the IP set from a local JSON file and updates it if stale."""
        try:
            data = self.storage.read()
            if not isinstance(data, dict):
                self.logger.warning("Threat intel cache is malformed. Re-fetching.")
                self.update_feed()
                return

            last_updated = data.get("last_updated", 0)
            if time.time() - last_updated > CACHE_TTL_SECONDS:
                self.logger.info("Threat intelligence feed is stale. Updating.")
                self.update_feed()
            else:
                self.logger.info("Loading threat intelligence feed from cache.")
                self.malicious_ips = set(data.get("ips", []))
        except FileNotFoundError:
            self.logger.info("Threat intelligence cache not found. Fetching new feed.")
            self.update_feed()

    def update_feed(self) -> None:
        """
        Downloads the latest IP blocklist from the feed URL and updates the cache.
        """
        self.logger.info("Fetching latest threat intelligence feed from %s", THREAT_FEED_URL)
        try:
            response = requests.get(THREAT_FEED_URL, timeout=15)
            response.raise_for_status()

            # The list contains comments and headers, so we need to parse it.
            ip_set = set()
            for line in response.text.splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    ip_set.add(line)

            self.malicious_ips = ip_set
            self.logger.info("Successfully updated threat intelligence feed with %d IPs.", len(self.malicious_ips))

            # Save to cache
            cache_data = {
                "last_updated": time.time(),
                "source": THREAT_FEED_URL,
                "ips": list(self.malicious_ips),
            }
            self.storage.write(cache_data)

        except requests.RequestException as e:
            self.logger.error("Failed to fetch threat intelligence feed: %s", e)

    def is_malicious(self, ip_address: str) -> bool:
        """
        Checks if a given IP address is in the cached list of malicious IPs.

        Args:
            ip_address: The IP address to check.

        Returns:
            True if the IP is known to be malicious, False otherwise.
        """
        return ip_address in self.malicious_ips
