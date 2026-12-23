#!/usr/bin/env python3
"""
Action driver for Xiaomi routers (e.g., BE6500) which are typically managed
via a mobile app API rather than a traditional web interface.
"""

from __future__ import annotations

import logging
import ipaddress
from datetime import UTC, datetime
import re
from typing import Any, Dict, List, Optional

import requests

from core.drivers.base import BaseActionDriver
from core.drivers.factory import register_driver


# Standard regular expressions for parsing router tool outputs if needed
DEFAULT_MAC_RE = re.compile(r"(([0-9a-fA-F]{1,2}:){5}[0-9a-fA-F]{1,2})")
IP_FROM_ARP_RE = re.compile(
    r"(?P<ip>\d+\.\d+\.\d+\.\d+)\s+dev\s+(?P<iface>\S+)\s+lladdr\s+(?P<mac>(?:[0-9a-f]{1,2}:){5}[0-9a-f]{1,2})",
    re.IGNORECASE,
)
LINUX_ARP_TABLE_LINE_RE = re.compile(
    r"(?P<ip>\d+\.\d+\.\d+\.\d+)\s+\S+\s+\S+\s+(?P<mac>(?:[0-9a-f]{1,2}:){5}[0-9a-f]{1,2})\s+\S+\s+(?P<iface>\S+)",
    re.IGNORECASE,
)


@register_driver("xiaomi_be6500")
class XiaomiBE6500Driver(BaseActionDriver):
    """
    Manages a Xiaomi router (BE6500/AX series) using its private LuCI-based API.
    Handles nonce-based SHA1 authentication and stok-based URL sessions.
    """

    def __init__(self, config: Dict[str, Any], logger: logging.Logger):
        self.logger = logger
        self.config = dict(config)
        self.scheme = str(self.config.get("scheme", "http"))
        self.router_ip = str(self.config.get("ip", "192.168.31.1"))
        self.username = str(self.config.get("username", "admin"))
        self.password = self.config.get("password")
        self.login_path = str(self.config.get("login_path", "/cgi-bin/luci/api/xqsystem/login"))
        self.mac_filter_path = str(self.config.get("mac_filter_path", "/api/xqnetwork/set_mac_filter"))
        self.mac_filter_action_field = str(self.config.get("mac_filter_action_field", "add"))
        self.mac_filter_type_field = str(self.config.get("mac_filter_type_field", "type"))
        self.mac_filter_list_type = str(self.config.get("mac_filter_list_type", "blacklist"))
        self.quarantine_action_value = str(self.config.get("quarantine_action_value", "1"))
        self.release_action_value = str(self.config.get("release_action_value", "0"))

        self.token_field = str(self.config.get("token_field", "token"))
        self.success_field = str(self.config.get("success_field", "code"))
        self.success_value = self.config.get("success_value", 0)
        self.timeout_seconds = float(self.config.get("timeout_seconds", 10))

        if not self.password:
            raise ValueError("Router password is required for XiaomiBE6500Driver.")

        self._session = requests.Session()
        self._session_token: str | None = None
        self._last_inventory_diagnostics: Dict[str, Any] = {
            "source_counts": {},
            "attempts": [],
        }

        # Dynamic path discovery
        self.client_list_paths = [
            "/api/xqnetwork/get_connected_device_list",
            "/api/misystem/devicelist",
            "/api/xqnetwork/get_device_list",
        ]
        self.dhcp_lease_paths = ["/api/misystem/get_dhcp_client_list"]
        self.arp_table_paths = ["/api/misystem/get_arp_table"]
        self.client_list_methods = ["GET", "POST"]
        for name in ("client_list_paths", "dhcp_lease_paths", "arp_table_paths", "client_list_methods"):
            configured = self.config.get(name)
            if isinstance(configured, list):
                setattr(self, name, [str(item) for item in configured])
        preferred = self.config.get("client_list_method")
        if preferred in {"GET", "POST"}:
            self.client_list_methods = [preferred] + [method for method in self.client_list_methods if method != preferred]

    def _login(self) -> bool:
        """
        Robust modern Xiaomi authentication:
        1. Use a fresh session to avoid 'Invalid token' cookie issues.
        2. Get nonce from the login endpoint via GET.
        3. Use correct Xiaomi secret key for hashing.
        4. Extract 'stok' from response for URL-based session management.
        """
        if self._session_token:
            return True

        self.logger.info("Attempting clean authentication with Xiaomi router at %s...", self.router_ip)

        # Retain the configured session so transport injection and connection reuse work.
        self._session.headers.update({
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
            "Accept": "application/json, text/plain, */*"
        })

        try:
            import hashlib

            # Step 1: Obtain Nonce via GET
            login_url = f"{self.scheme}://{self.router_ip}/cgi-bin/luci/api/xqsystem/login"

            res = self._session.get(login_url, timeout=self.timeout_seconds)
            res.raise_for_status()
            data = res.json()
            nonce = data.get("nonce")

            if not nonce:
                # Fallback: some firmwares return nonce on POST with missing params
                res = self._session.post(login_url, data={"username": self.username}, timeout=self.timeout_seconds)
                res.raise_for_status()
                data = res.json()
                nonce = data.get("nonce")

            if not nonce:
                self.logger.error("Authentication failed: No nonce received from router.")
                return False

            # Step 2: Hash formula: sha1(nonce + sha1(password + "2&miwifi$7%1705"))
            secret_key = "2&miwifi$7%1705"
            inner_hash = hashlib.sha1(f"{self.password}{secret_key}".encode('utf-8')).hexdigest()
            final_hash = hashlib.sha1(f"{nonce}{inner_hash}".encode('utf-8')).hexdigest()

            # Step 3: Execute Login
            login_payload = {
                "username": self.username,
                "password": final_hash,
                "logintype": "1"
            }

            response = self._session.post(login_url, data=login_payload, timeout=self.timeout_seconds)
            response.raise_for_status()
            login_data = response.json()

            if login_data.get("code") != 0:
                self.logger.error("Xiaomi login failed: %s", login_data.get("msg", "Unknown error"))
                return False

            token = self._extract_token_from_response(login_data)
            if not token:
                self.logger.error("Login successful but no 'stok' token found in response.")
                return False

            self._session_token = str(token)
            self.logger.info("Successfully authenticated. Session token (stok) established.")
            return True

        except Exception as e:
            self.logger.error("Exception during Xiaomi login: %s", e)
            return False

    def _extract_token_from_response(self, data: Dict[str, Any]) -> str | None:
        """Extract 'stok' token from various possible Xiaomi response fields."""
        token = data.get(self.token_field) or data.get("token") or data.get("stok")
        if token:
            return str(token)

        url = data.get("url")
        if isinstance(url, str) and ";stok=" in url:
            match = re.search(r";stok=([^/]+)", url)
            if match:
                return match.group(1)
        return None

    def _build_api_url(self, api_path: str) -> str:
        """
        Build the correct Xiaomi API URL with embedded stok.
        Format: /cgi-bin/luci/;stok=<token>/api/...
        """
        clean_path = api_path.removeprefix("/cgi-bin/luci/").lstrip("/")
        if not clean_path.startswith("api/"):
            clean_path = f"api/{clean_path}"

        return f"{self.scheme}://{self.router_ip}/cgi-bin/luci/;stok={self._session_token}/{clean_path}"

    def list_connected_clients(self) -> List[Dict[str, Any]]:
        """Probe configured inventory sources with bounded GET/POST fallback."""
        self._last_inventory_diagnostics = {"source_counts": {}, "attempts": []}
        if not self._login():
            return []
        discovered: dict[str, Dict[str, Any]] = {}
        sources = (
            ("client_list", self.client_list_paths),
            ("dhcp_leases", self.dhcp_lease_paths),
            ("arp_table", self.arp_table_paths),
        )
        for source, paths in sources:
            for path in paths:
                for method in self.client_list_methods:
                    attempt = {"source": source, "method": method, "path": path, "status": "error"}
                    self._last_inventory_diagnostics["attempts"].append(attempt)
                    try:
                        url = self._build_api_url(path)
                        if method == "GET":
                            response = self._session.get(url, timeout=self.timeout_seconds)
                        elif method == "POST":
                            response = self._session.post(url, data={}, timeout=self.timeout_seconds)
                        else:
                            continue
                        response.raise_for_status()
                        try:
                            payload = response.json()
                        except ValueError:
                            records = self._parse_text_inventory(response.text, source)
                        else:
                            records = self._extract_inventory_records(payload)
                        clients = [self._normalize_client_record(record, source=source) for record in records if isinstance(record, dict)]
                        clients = [client for client in clients if client]
                        attempt["status"] = "ok"
                        self._last_inventory_diagnostics["source_counts"][source] = (
                            self._last_inventory_diagnostics["source_counts"].get(source, 0) + len(clients)
                        )
                        for client in clients:
                            key = client["mac_address"]
                            if key in discovered:
                                client["source_list"] = sorted(set(client["source_list"] + discovered[key]["source_list"]))
                                client = {**discovered[key], **{k: v for k, v in client.items() if v}}
                            discovered[key] = client
                        if clients:
                            break
                    except (requests.RequestException, ValueError, TypeError) as exc:
                        self.logger.debug("Inventory probe failed for %s via %s: %s", source, method, type(exc).__name__)
        return list(discovered.values())

    @staticmethod
    def _extract_inventory_records(payload: Any) -> list:
        if isinstance(payload, list):
            return payload
        if not isinstance(payload, dict) or payload.get("code", 0) != 0:
            return []
        for key in ("list", "devices", "pc", "clients", "data"):
            value = payload.get(key)
            if isinstance(value, list):
                return value
            if isinstance(value, dict):
                records = XiaomiBE6500Driver._extract_inventory_records(value)
                if records:
                    return records
        return []

    @staticmethod
    def _parse_text_inventory(text: str, source: str) -> list[dict]:
        records = []
        for line in text.splitlines():
            if source == "dhcp_leases":
                parts = line.split()
                if len(parts) >= 4 and DEFAULT_MAC_RE.fullmatch(parts[1]):
                    records.append({"ip": parts[2], "mac": parts[1], "name": parts[3] if parts[3] != "*" else ""})
            else:
                mac = DEFAULT_MAC_RE.search(line)
                ip = re.search(r"(?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9.])", line)
                if mac and ip:
                    records.append({"ip": ip.group(), "mac": mac.group()})
        return records

    def _normalize_client_record(self, record: Dict[str, Any], *, source: str = "client_list") -> Optional[Dict[str, Any]]:
        mac = record.get("mac") or record.get("mac_address")
        ip = record.get("ip") or record.get("device_ip")
        if not isinstance(mac, str) or not DEFAULT_MAC_RE.fullmatch(mac) or not isinstance(ip, str):
            return None
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return None
        name = record.get("name") or record.get("hostname", "")
        wireless = record.get("is_wireless", record.get("wireless"))
        if wireless is None and "type" in record:
            wireless = record["type"] in (1, 2)
        source_label = "router_dhcp_lease" if source == "dhcp_leases" else f"router_{source}"
        return {
            "mac_address": mac.lower(),
            "device_ip": ip,
            "device_name": name,
            "hostname": name,
            "device_type": record.get("model", ""),
            "connection_type": "" if wireless is None else ("wifi" if wireless else "wired"),
            "ssid": record.get("ssid", ""),
            "last_seen": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "source_list": [source_label],
        }

    def get_inventory_diagnostics(self) -> Dict[str, Any]:
        """Return probe metadata without credentials or session URLs."""
        return self._last_inventory_diagnostics

    def trigger_scan(self, profile) -> List[Dict[str, Any]]:
        return []

    def remediate_threat(self, threat_info: Dict[str, Any]) -> bool:
        return False
