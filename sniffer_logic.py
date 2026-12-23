#!/usr/bin/env python3
"""Passive network metadata monitor for the OpenClaw `network-guardian` skill.

Requires elevated privileges for packet capture on Linux/macOS:
    sudo python3 sniffer_logic.py

The script performs passive monitoring only. It does not scan the network,
inject packets, or inspect payload contents beyond DNS metadata needed for
situational awareness.
"""

from __future__ import annotations

import ipaddress
import json
import math
import os
import signal
import socket
import sys
import time
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
import fcntl
import struct
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Tuple

from scapy.all import ARP, BOOTP, DHCP, DNS, DNSQR, Ether, IP, IPv6, TCP, UDP, Packet, sniff, srp

from security_monitor import NetworkSecurityManager

try:
    import geoip2.database
    from geoip2.errors import AddressNotFoundError
except ImportError:  # pragma: no cover - optional runtime dependency
    geoip2 = None
    AddressNotFoundError = Exception


AUDIT_PATH = Path(__file__).with_name("network_audit.json")
WINDOW_SECONDS = 300
BANDWIDTH_SPIKE_BYTES = 50 * 1024 * 1024
DNS_QUERY_LIMIT = 1000
DNS_TRACKED_EVENT_LIMIT = 10000
BANDWIDTH_ALERT_LIMIT = 200
OUT_OF_COUNTRY_ALERT_LIMIT = 200
NEW_DEVICE_LIMIT = 200
NEW_DEVICE_BURST_LIMIT = 100
NEW_DEVICE_SAMPLE_LIMIT = 5
NEW_DEVICE_BURST_THRESHOLD = 5
NEW_DEVICE_WINDOW_SECONDS = 60
KNOWN_DEVICE_LIMIT = 4096
KNOWN_DEVICE_TTL_SECONDS = 24 * 60 * 60
SAVE_INTERVAL_SECONDS = 5
OUTBOUND_SPIKE_BYTES = 50 * 1024 * 1024
HOME_COUNTRY_ENV = "NETWORK_GUARDIAN_HOME_COUNTRY"
GEOIP_DB_ENV = "NETWORK_GUARDIAN_GEOIP_DB"
ERROR_LOG_INTERVAL_SECONDS = 30
DEVICE_EVAL_INTERVAL_SECONDS = 15
SUSPICION_ALERT_LIMIT = 200
SUSPICION_ALERT_COOLDOWN_SECONDS = 600
CONTACT_EVENT_MIN_GAP_SECONDS = 5
KNOWN_DESTINATION_LIMIT = 4096
KNOWN_DESTINATION_TTL_SECONDS = 30 * 24 * 60 * 60
NEW_DESTINATION_SIGNAL_WINDOW_SECONDS = 10 * 60
ACTIVE_SCAN_INTERVAL_SECONDS = 300
ACTIVE_SCAN_TIMEOUT_SECONDS = 2
ACTIVE_SCAN_ENV = "NETWORK_GUARDIAN_ACTIVE_SCAN"
ACTIVE_SCAN_CIDRS_ENV = "NETWORK_GUARDIAN_SCAN_CIDRS"
ACTIVE_SCAN_MAX_TARGETS = 8
ACTIVE_SCAN_DEBUG_ENV = "NETWORK_GUARDIAN_ACTIVE_SCAN_DEBUG"
ACTIVE_SCAN_INTERVAL_ENV = "NETWORK_GUARDIAN_ACTIVE_SCAN_INTERVAL_SECONDS"
ACTIVE_SCAN_MAX_HOSTS = 256
ACTIVE_SCAN_BATCH_SIZE = 32
ACTIVE_SCAN_BATCH_SLEEP_SECONDS = 0.05
WIFI_L2_DETECTION_ENV = "NETWORK_GUARDIAN_WIFI_L2_DETECTION"
AUTHORIZED_WIFI_MACS_ENV = "NETWORK_GUARDIAN_AUTHORIZED_WIFI_MACS"
WIFI_L2_INTERFACE_ENV = "NETWORK_GUARDIAN_WIFI_L2_INTERFACE"

# Upload thresholds
SUSPICIOUS_UPLOAD_10MIN_MB = 150
HIGH_UPLOAD_10MIN_MB = 500
SUSPICIOUS_UPLOAD_DAY_MB = 1000

# Beaconing thresholds
BEACON_MIN_EVENTS_30MIN = 20
BEACON_HIGH_EVENTS_1H = 60
BEACON_INTERVAL_MIN_SEC = 45
BEACON_INTERVAL_MAX_SEC = 90
BEACON_INTERVAL_MATCH_RATIO = 0.7
BEACON_INTERVAL_STDDEV_MAX_SEC = 15

# DNS thresholds
DNS_UNIQUE_FQDN_10MIN = 300

ABNORMAL_UPLOAD_POINTS = 40
BEACONING_POINTS = 35
SUSPICIOUS_DNS_POINTS = 35
NEW_DESTINATION_POINTS = 20
MEDIUM_SUSPICION_SCORE = 40
HIGH_SUSPICION_SCORE = 70

# Trusted destinations can be tuned to reduce noise from known good services.
TRUSTED_EXTERNAL_IPS: set[str] = set()
TRUSTED_EXTERNAL_DOMAINS: set[str] = set()

DEVICE_TYPE_THRESHOLDS: Dict[str, Dict[str, int]] = {
    "default": {
        "suspicious_upload_10min_mb": SUSPICIOUS_UPLOAD_10MIN_MB,
        "high_upload_10min_mb": HIGH_UPLOAD_10MIN_MB,
        "suspicious_upload_day_mb": SUSPICIOUS_UPLOAD_DAY_MB,
        "dns_unique_fqdn_10min": DNS_UNIQUE_FQDN_10MIN,
    }
}
# Extension point for device-specific overrides such as laptops, phones, IoT, NAS, and cameras.


@dataclass(frozen=True)
class DeviceRecord:
    ip: str
    mac: str


@dataclass
class DeviceDetails:
    mac: Optional[str] = None
    name: Optional[str] = None
    kind: Optional[str] = None


@dataclass(frozen=True)
class DestinationRecord:
    destination_ip: str
    country_code: str


@dataclass
class DeviceBurstWindow:
    started_at: float
    count: int
    samples: List[Dict[str, str]]


@dataclass
class SignalMatch:
    name: str
    level: str
    points: int
    reason: str
    stats: Dict[str, Any]
    destinations: List[str]


class GeoIPResolver:
    """Optional country resolver backed by a local MaxMind database."""

    def __init__(self) -> None:
        self.home_country = os.environ.get(HOME_COUNTRY_ENV, "").strip().upper()
        self.db_path = os.environ.get(GEOIP_DB_ENV, "").strip()
        self._reader: Optional[Any] = None
        self.enabled = False

        # Country-aware outbound checks are optional and only turn on when the
        # operator provides both a home country and a local GeoIP database.
        if not self.home_country or not self.db_path or geoip2 is None:
            return

        db_file = Path(self.db_path)
        if not db_file.exists():
            return

        self._reader = geoip2.database.Reader(str(db_file))
        self.enabled = True

    def resolve_out_of_country(self, ip_text: str) -> Optional[str]:
        if not self.enabled or self._reader is None:
            return None

        try:
            response = self._reader.country(ip_text)
        except (ValueError, OSError, AddressNotFoundError):
            return None

        country_code = getattr(response.country, "iso_code", None)
        if not country_code:
            return None

        country_code = country_code.upper()
        if country_code == self.home_country:
            return None
        return country_code

    def close(self) -> None:
        if self._reader is not None:
            self._reader.close()


class NetworkGuardian:
    """Maintains bounded monitoring state and persists it to JSON."""

    def __init__(self, audit_path: Path) -> None:
        self.audit_path = audit_path
        self.geoip = GeoIPResolver()
        self.active_scan_enabled = os.environ.get(ACTIVE_SCAN_ENV, "").strip().lower() in {"1", "true", "yes"}
        self.active_scan_debug = os.environ.get(ACTIVE_SCAN_DEBUG_ENV, "").strip().lower() in {"1", "true", "yes"}
        self.active_scan_interval_seconds = self._load_active_scan_interval()
        self.known_devices: Dict[DeviceRecord, float] = {}
        self.device_by_mac: Dict[str, DeviceRecord] = {}
        self.new_devices: Deque[Dict[str, str]] = deque(maxlen=NEW_DEVICE_LIMIT)
        self.new_device_bursts: Deque[Dict[str, Any]] = deque(maxlen=NEW_DEVICE_BURST_LIMIT)
        self.active_new_device_window: Optional[DeviceBurstWindow] = None
        self.device_metadata: Dict[str, DeviceDetails] = {}
        self.dns_queries: Deque[Dict[str, str]] = deque(maxlen=DNS_QUERY_LIMIT)
        self.bandwidth_alerts: Deque[Dict[str, Any]] = deque(maxlen=BANDWIDTH_ALERT_LIMIT)
        self.out_of_country_alerts: Deque[Dict[str, Any]] = deque(maxlen=OUT_OF_COUNTRY_ALERT_LIMIT)
        self.suspicion_alerts: Deque[Dict[str, Any]] = deque(maxlen=SUSPICION_ALERT_LIMIT)
        self.bandwidth_windows: Dict[str, Deque[Tuple[float, int]]] = defaultdict(deque)
        self.bandwidth_totals: Dict[str, int] = defaultdict(int)
        self.last_bandwidth_alert_at: Dict[str, float] = {}
        self.destination_windows: Dict[str, Dict[DestinationRecord, Deque[Tuple[float, int]]]] = defaultdict(
            lambda: defaultdict(deque)
        )
        self.destination_totals: Dict[str, Dict[DestinationRecord, int]] = defaultdict(
            lambda: defaultdict(int)
        )
        self.device_destination_buckets: Dict[str, Dict[str, Deque[Tuple[int, int]]]] = defaultdict(
            lambda: defaultdict(deque)
        )
        self.device_contact_events: Dict[str, Dict[str, Deque[float]]] = defaultdict(
            lambda: defaultdict(deque)
        )
        self.last_contact_event_at: Dict[str, Dict[str, float]] = defaultdict(dict)
        self.device_known_destinations: Dict[str, Dict[str, float]] = defaultdict(dict)
        self.device_recent_new_destinations: Dict[str, Deque[Tuple[float, str]]] = defaultdict(deque)
        self.device_dns_window: Dict[str, Deque[Tuple[float, str]]] = defaultdict(deque)
        self.device_dns_unique_counts: Dict[str, Counter[str]] = defaultdict(Counter)
        self.global_dns_event_count = 0
        self.last_out_of_country_alert_at: Dict[Tuple[str, DestinationRecord], float] = {}
        self.last_known_device_prune_at = 0.0
        self.last_destination_prune_at = 0.0
        self.last_active_scan_at = 0.0
        self.last_saved_at = 0.0
        self.last_error_logged_at: Dict[str, float] = {}
        self.last_device_alert_at: Dict[str, float] = {}
        self.last_device_alert_signature: Dict[str, Tuple[str, Tuple[str, ...], Tuple[str, ...]]] = {}
        self.last_device_eval_at: Dict[str, float] = {}
        self._dirty = False
        self.wifi_l2_interface = os.environ.get(WIFI_L2_INTERFACE_ENV, "").strip()
        self.security_manager = NetworkSecurityManager(
            enable_wifi_l2_detection=os.environ.get(WIFI_L2_DETECTION_ENV, "").strip().lower() in {"1", "true", "yes"},
            capture_ready=bool(self.wifi_l2_interface),
            authorized_macs=[
                mac.strip()
                for mac in os.environ.get(AUTHORIZED_WIFI_MACS_ENV, "").split(",")
                if mac.strip()
            ],
            event_limit=SUSPICION_ALERT_LIMIT,
        )
        self.security_events = self.security_manager.security_events
        self._ingest_security_events(self.security_manager.drain_startup_events())
        self._load_existing_state()

    def _load_existing_state(self) -> None:
        if not self.audit_path.exists():
            self._write_json(force=True)
            return

        try:
            data = json.loads(self.audit_path.read_text(encoding="utf-8"))
        except OSError as exc:
            self._report_error("audit_read", exc)
            self._write_json(force=True)
            return
        except json.JSONDecodeError as exc:
            self._report_error("audit_decode", exc)
            self._backup_corrupt_audit_file()
            self._write_json(force=True)
            return

        if not isinstance(data, dict):
            self._backup_corrupt_audit_file()
            self._write_json(force=True)
            return

        def rows(key: str):
            values = data.get(key)
            if isinstance(values, list):
                yield from (item for item in values if isinstance(item, dict))

        for item in rows("new_devices"):
            record = self._deserialize_device_record(item)
            if record is None:
                continue
            self.known_devices[record] = time.time()
            loaded_details = self._device_details_from_item(item)
            if not loaded_details.mac:
                loaded_details.mac = record.mac
            self.device_by_mac[record.mac] = record
            self._upsert_new_device_history(self._build_device_entry(record.ip, loaded_details))
            self.device_metadata[record.ip] = loaded_details

        for item in rows("new_device_bursts"):
            if self._is_valid_device_burst(item):
                self.new_device_bursts.append(item)

        for item in rows("dns_queries"):
            ip = item.get("ip")
            domain = item.get("domain")
            if ip and domain:
                self.dns_queries.append({"ip": ip, "domain": domain})

        for item in rows("bandwidth_alerts"):
            ip = item.get("ip")
            byte_count = item.get("bytes")
            window_seconds = item.get("window_seconds")
            if ip and isinstance(byte_count, int) and isinstance(window_seconds, int):
                self.bandwidth_alerts.append(
                    {"ip": ip, "bytes": byte_count, "window_seconds": window_seconds}
                )

        # Persisted out-of-country alerts are restored for continuity in the
        # user-facing audit log, but rolling counters themselves remain in-memory.
        for item in rows("out_of_country_alerts"):
            ip = item.get("ip")
            destination_ip = item.get("destination_ip")
            country_code = item.get("country_code")
            byte_count = item.get("bytes")
            window_seconds = item.get("window_seconds")
            if (
                ip
                and destination_ip
                and country_code
                and isinstance(byte_count, int)
                and isinstance(window_seconds, int)
            ):
                self.out_of_country_alerts.append(
                    {
                        "ip": ip,
                        "destination_ip": destination_ip,
                        "country_code": country_code,
                        "bytes": byte_count,
                        "window_seconds": window_seconds,
                    }
                )

        for item in rows("suspicion_alerts"):
            self.suspicion_alerts.append(item)

        security_events = data.get("security_events", [])
        if isinstance(security_events, list):
            self.security_manager.load_persisted_events(security_events)
            self.security_events = self.security_manager.security_events

    def handle_packet(self, packet: Packet) -> None:
        timestamp = time.time()
        ts_monotonic = time.monotonic()
        # Each packet is reduced to lightweight metadata signals. We do not keep
        # packet payload history in memory.
        try:
            self._ingest_security_events(self.security_manager.observe_packet(packet, ts_monotonic=ts_monotonic))
            self._flush_new_device_window_if_needed(timestamp)
            self._prune_known_devices_if_needed(timestamp)
            self._prune_destination_state_if_needed(timestamp)
            self._track_device(packet, timestamp)
            self._track_device_identity(packet)
            self._track_dns_query(packet)
            self.update_device_traffic(packet, timestamp)
            self._track_bandwidth(packet, timestamp)
            self._track_out_of_country_bandwidth(packet, timestamp)
            self._evaluate_device_from_packet(packet, timestamp)
            self._maybe_save(timestamp)
        except Exception as exc:
            self._report_error("packet_processing", exc)

    def _ingest_security_events(self, events: List[Dict[str, Any]]) -> None:
        if not events:
            return
        self._dirty = True

    def _track_device(self, packet: Packet, timestamp: float) -> None:
        mac = self._extract_mac(packet)
        ip = self._extract_ip(packet)
        if not mac or not ip or not self._is_monitored_internal_ip(ip):
            return

        record = DeviceRecord(ip=ip, mac=mac)
        canonical_record = self._normalize_device_record(record, timestamp)
        if canonical_record is None:
            return
        record = canonical_record
        details = self.device_metadata.get(ip, DeviceDetails())
        details.mac = mac
        inferred_kind = self._infer_kind_from_name(details.name)
        if inferred_kind and not details.kind:
            details.kind = inferred_kind
        self.device_metadata[record.ip] = details
        if record in self.known_devices:
            self.known_devices[record] = timestamp
            return

        self.known_devices[record] = timestamp
        self._record_new_device_event(record, timestamp)

    def _track_dns_query(self, packet: Packet) -> None:
        if not packet.haslayer(DNS):
            return

        try:
            dns_layer = packet[DNS]
        except Exception as exc:
            self._report_error("dns_layer", exc)
            return

        if dns_layer.qr != 0:
            return

        if not self._is_dns_transport(packet):
            return

        query = self._extract_dns_query_question(dns_layer)
        if query is None:
            return

        src_ip = self._extract_ip(packet)
        if not src_ip or not self._is_monitored_internal_ip(src_ip):
            return

        qname = self._extract_dns_name(query)
        if not qname:
            return

        self.dns_queries.append({"ip": src_ip, "domain": qname})
        if not self._is_trusted_domain(qname):
            self._record_dns_query(src_ip, qname, time.time())
        self._dirty = True

    def _track_device_identity(self, packet: Packet) -> None:
        if not packet.haslayer(DHCP):
            return
        try:
            bootp = packet[BOOTP]
            dhcp = packet[DHCP]
        except Exception as exc:
            self._report_error("device_identity", exc)
            return

        device_ip = None
        if getattr(bootp, "yiaddr", None) and bootp.yiaddr != "0.0.0.0":
            device_ip = str(bootp.yiaddr)
        else:
            device_ip = self._extract_ip(packet)
        if not device_ip or not self._is_monitored_internal_ip(device_ip):
            return

        details = self.device_metadata.get(device_ip, DeviceDetails())
        if not details.mac:
            details.mac = self._extract_mac(packet)

        hostname = self._extract_dhcp_option(dhcp, "hostname")
        vendor_class = self._extract_dhcp_option(dhcp, "vendor_class_id")
        param_request = self._extract_dhcp_option(dhcp, "param_req_list")

        if hostname:
            details.name = hostname
            inferred_kind = self._infer_kind_from_name(hostname)
            if inferred_kind:
                details.kind = inferred_kind

        if not details.kind:
            details.kind = self._infer_kind_from_vendor(vendor_class, param_request)

        self.device_metadata[device_ip] = details
        self._refresh_device_history(device_ip, details)
        self._dirty = True

    def _track_bandwidth(self, packet: Packet, timestamp: float) -> None:
        src_ip = self._extract_ip(packet)
        if not src_ip or not self._is_monitored_internal_ip(src_ip):
            return

        packet_size = self._get_packet_size(packet)
        if packet_size <= 0:
            return
        window = self.bandwidth_windows[src_ip]
        window.append((timestamp, packet_size))
        self.bandwidth_totals[src_ip] += packet_size
        self._prune_bandwidth_window(src_ip, timestamp)

        total_bytes = self.bandwidth_totals[src_ip]
        last_alert = self.last_bandwidth_alert_at.get(src_ip, 0.0)
        if total_bytes < BANDWIDTH_SPIKE_BYTES or (timestamp - last_alert) < WINDOW_SECONDS:
            return

        self.last_bandwidth_alert_at[src_ip] = timestamp
        self.bandwidth_alerts.append(
            {
                "ip": src_ip,
                "bytes": total_bytes,
                "window_seconds": WINDOW_SECONDS,
            }
        )
        self._dirty = True

    def _track_out_of_country_bandwidth(self, packet: Packet, timestamp: float) -> None:
        src_ip = self._extract_ip(packet)
        destination_ip = self._extract_destination_ip(packet)
        if not src_ip or not destination_ip:
            return
        if not self._is_monitored_internal_ip(src_ip) or self._is_monitored_internal_ip(destination_ip):
            return

        country_code = self.geoip.resolve_out_of_country(destination_ip)
        if not country_code:
            return

        # Track outbound volume per (internal source, external destination,
        # country) so large foreign transfers can be surfaced cleanly.
        packet_size = self._get_packet_size(packet)
        if packet_size <= 0:
            return
        destination_record = DestinationRecord(destination_ip=destination_ip, country_code=country_code)
        window = self.destination_windows[src_ip][destination_record]
        window.append((timestamp, packet_size))
        self.destination_totals[src_ip][destination_record] += packet_size
        self._prune_destination_window(src_ip, destination_record, timestamp)

        total_bytes = self.destination_totals[src_ip][destination_record]
        alert_key = (src_ip, destination_record)
        last_alert = self.last_out_of_country_alert_at.get(alert_key, 0.0)
        if total_bytes < OUTBOUND_SPIKE_BYTES or (timestamp - last_alert) < WINDOW_SECONDS:
            return

        self.last_out_of_country_alert_at[alert_key] = timestamp
        self.out_of_country_alerts.append(
            {
                "ip": src_ip,
                "destination_ip": destination_ip,
                "country_code": country_code,
                "bytes": total_bytes,
                "window_seconds": WINDOW_SECONDS,
            }
        )
        self._dirty = True

    def update_device_traffic(self, packet: Packet, timestamp: float) -> None:
        src_ip = self._extract_ip(packet)
        destination_ip = self._extract_destination_ip(packet)
        if not src_ip or not destination_ip:
            return
        if not self._is_monitored_internal_ip(src_ip) or self._is_monitored_internal_ip(destination_ip):
            return

        packet_size = self._get_packet_size(packet)
        if packet_size <= 0:
            return

        self._record_destination_upload(src_ip, destination_ip, timestamp, packet_size)
        self._record_contact_event(src_ip, destination_ip, timestamp)
        self._record_new_destination(src_ip, destination_ip, timestamp)

    def detect_upload_anomaly(self, device_ip: str, timestamp: float) -> Optional[SignalMatch]:
        thresholds = self._get_device_thresholds(device_ip)
        stats_10m = self._get_upload_stats(device_ip, 10 * 60, timestamp)
        stats_30m = self._get_upload_stats(device_ip, 30 * 60, timestamp)
        stats_1h = self._get_upload_stats(device_ip, 60 * 60, timestamp)
        stats_24h = self._get_upload_stats(device_ip, 24 * 60 * 60, timestamp)

        upload_10m_mb = self._bytes_to_mb(stats_10m["bytes"])
        upload_24h_mb = self._bytes_to_mb(stats_24h["bytes"])
        if upload_10m_mb >= thresholds["high_upload_10min_mb"]:
            return SignalMatch(
                name="abnormal_upload",
                level="high",
                points=ABNORMAL_UPLOAD_POINTS,
                reason=f"High suspicion: {upload_10m_mb:.0f}MB uploaded in 10 minutes to external destinations",
                stats={
                    "upload_10min_mb": round(upload_10m_mb, 2),
                    "upload_30min_mb": round(self._bytes_to_mb(stats_30m["bytes"]), 2),
                    "upload_1h_mb": round(self._bytes_to_mb(stats_1h["bytes"]), 2),
                    "upload_24h_mb": round(upload_24h_mb, 2),
                },
                destinations=stats_10m["destinations"] or stats_24h["destinations"],
            )

        if upload_24h_mb >= thresholds["suspicious_upload_day_mb"]:
            return SignalMatch(
                name="abnormal_upload",
                level="high",
                points=ABNORMAL_UPLOAD_POINTS,
                reason=f"High suspicion: {upload_24h_mb:.0f}MB uploaded in 24 hours to external non-whitelisted destinations",
                stats={
                    "upload_10min_mb": round(upload_10m_mb, 2),
                    "upload_30min_mb": round(self._bytes_to_mb(stats_30m["bytes"]), 2),
                    "upload_1h_mb": round(self._bytes_to_mb(stats_1h["bytes"]), 2),
                    "upload_24h_mb": round(upload_24h_mb, 2),
                },
                destinations=stats_24h["destinations"],
            )

        if upload_10m_mb >= thresholds["suspicious_upload_10min_mb"]:
            return SignalMatch(
                name="abnormal_upload",
                level="medium",
                points=ABNORMAL_UPLOAD_POINTS,
                reason=f"Medium suspicion: {upload_10m_mb:.0f}MB uploaded in 10 minutes to external non-whitelisted destinations",
                stats={
                    "upload_10min_mb": round(upload_10m_mb, 2),
                    "upload_30min_mb": round(self._bytes_to_mb(stats_30m["bytes"]), 2),
                    "upload_1h_mb": round(self._bytes_to_mb(stats_1h["bytes"]), 2),
                    "upload_24h_mb": round(upload_24h_mb, 2),
                },
                destinations=stats_10m["destinations"],
            )
        return None

    def detect_beaconing(self, device_ip: str, timestamp: float) -> Optional[SignalMatch]:
        best_match: Optional[SignalMatch] = None
        for destination, events in self.device_contact_events.get(device_ip, {}).items():
            recent_30m = [event for event in events if event >= timestamp - (30 * 60)]
            recent_1h = [event for event in events if event >= timestamp - (60 * 60)]
            medium_periodic = self._is_periodic_contact_pattern(recent_30m)
            high_periodic = self._is_periodic_contact_pattern(recent_1h)

            if len(recent_1h) >= BEACON_HIGH_EVENTS_1H and high_periodic["matched"]:
                match = SignalMatch(
                    name="beaconing",
                    level="high",
                    points=BEACONING_POINTS,
                    reason=(
                        f"High suspicion: {len(recent_1h)} repeated connections in 1 hour "
                        f"to {destination} with ~{high_periodic['average_interval']:.0f}s interval"
                    ),
                    stats={
                        "beacon_count_30min": len(recent_30m),
                        "beacon_count_1h": len(recent_1h),
                        "beacon_average_interval_sec": round(high_periodic["average_interval"], 2),
                        "beacon_interval_stddev_sec": round(high_periodic["stddev"], 2),
                    },
                    destinations=[destination],
                )
                if best_match is None or best_match.level != "high":
                    best_match = match
                continue

            if len(recent_30m) >= BEACON_MIN_EVENTS_30MIN and medium_periodic["matched"]:
                match = SignalMatch(
                    name="beaconing",
                    level="medium",
                    points=BEACONING_POINTS,
                    reason=(
                        f"Medium suspicion: {len(recent_30m)} repeated connections in 30 minutes "
                        f"to {destination} with ~{medium_periodic['average_interval']:.0f}s interval"
                    ),
                    stats={
                        "beacon_count_30min": len(recent_30m),
                        "beacon_count_1h": len(recent_1h),
                        "beacon_average_interval_sec": round(medium_periodic["average_interval"], 2),
                        "beacon_interval_stddev_sec": round(medium_periodic["stddev"], 2),
                    },
                    destinations=[destination],
                )
                if best_match is None:
                    best_match = match

        return best_match

    def detect_dns_anomaly(self, device_ip: str, timestamp: float) -> Optional[SignalMatch]:
        thresholds = self._get_device_thresholds(device_ip)
        self._prune_dns_window(device_ip, timestamp)
        unique_count = len(self.device_dns_unique_counts.get(device_ip, {}))
        if unique_count < thresholds["dns_unique_fqdn_10min"]:
            return None

        return SignalMatch(
            name="suspicious_dns",
            level="medium",
            points=SUSPICIOUS_DNS_POINTS,
            reason=f"Medium suspicion: {unique_count} unique FQDNs queried in 10 minutes",
            stats={
                "dns_unique_10min": unique_count,
                # Hooks for future improvements:
                "long_subdomain_hook": False,
                "high_entropy_hook": False,
                "repeated_root_domain_hook": False,
            },
            destinations=[],
        )

    def compute_device_score(self, device_ip: str, timestamp: float) -> Tuple[int, List[SignalMatch], List[str]]:
        signals: List[SignalMatch] = []
        upload_signal = self.detect_upload_anomaly(device_ip, timestamp)
        beacon_signal = self.detect_beaconing(device_ip, timestamp)
        dns_signal = self.detect_dns_anomaly(device_ip, timestamp)
        new_destination_signal = self._detect_new_destination_signal(device_ip, timestamp)

        for match in (upload_signal, beacon_signal, dns_signal, new_destination_signal):
            if match is not None:
                signals.append(match)

        score = sum(signal.points for signal in signals)
        destinations = sorted({dest for signal in signals for dest in signal.destinations})
        return score, signals, destinations

    def generate_alert(
        self, device_ip: str, severity: str, score: int, signals: List[SignalMatch], timestamp: float
    ) -> Dict[str, Any]:
        metadata = self.device_metadata.get(device_ip, DeviceDetails())
        stats = self._build_device_stats(device_ip, timestamp)
        reason = self._build_alert_reason(signals, stats, severity)
        return {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(timestamp)),
            "device": self._build_device_entry(device_ip, metadata),
            "severity": severity,
            "score": score,
            "triggered_signals": [signal.name for signal in signals],
            "traffic_stats": stats,
            "suspicious_destinations": sorted({dest for signal in signals for dest in signal.destinations}),
            "reason": reason,
        }

    def _evaluate_device_from_packet(self, packet: Packet, timestamp: float) -> None:
        device_ip = self._extract_ip(packet)
        if not device_ip or not self._is_monitored_internal_ip(device_ip):
            return
        if timestamp - self.last_device_eval_at.get(device_ip, 0.0) < DEVICE_EVAL_INTERVAL_SECONDS:
            return
        self.last_device_eval_at[device_ip] = timestamp
        self._evaluate_device_suspicion(device_ip, timestamp)

    def _evaluate_device_suspicion(self, device_ip: str, timestamp: float) -> None:
        score, signals, _destinations = self.compute_device_score(device_ip, timestamp)
        if not signals or score < MEDIUM_SUSPICION_SCORE:
            return

        medium_signal_count = sum(1 for signal in signals if signal.name != "new_destination")
        has_high_signal = any(signal.level == "high" for signal in signals)
        severity = "high" if has_high_signal or score >= HIGH_SUSPICION_SCORE or medium_signal_count >= 2 else "medium"
        alert = self.generate_alert(device_ip, severity, score, signals, timestamp)

        signature = (
            severity,
            tuple(sorted(alert["triggered_signals"])),
            tuple(alert["suspicious_destinations"]),
        )
        last_signature = self.last_device_alert_signature.get(device_ip)
        last_alert_at = self.last_device_alert_at.get(device_ip, 0.0)
        if signature == last_signature and (timestamp - last_alert_at) < SUSPICION_ALERT_COOLDOWN_SECONDS:
            return

        self.suspicion_alerts.append(alert)
        self.last_device_alert_signature[device_ip] = signature
        self.last_device_alert_at[device_ip] = timestamp
        self._dirty = True

    def maybe_active_scan(self, timestamp: float) -> None:
        if not self.active_scan_enabled:
            return
        if (timestamp - self.last_active_scan_at) < self.active_scan_interval_seconds:
            return

        self.last_active_scan_at = timestamp
        targets = self._get_active_scan_targets()
        if self.active_scan_debug:
            print(f"[network-guardian] active scan starting; targets={targets}", file=sys.stderr)
        for cidr in targets:
            try:
                discoveries = self._scan_cidr(cidr, timestamp)
                if self.active_scan_debug:
                    print(
                        f"[network-guardian] active scan finished; cidr={cidr} replies={discoveries}",
                        file=sys.stderr,
                    )
            except Exception as exc:
                self._report_error("active_scan", exc)

    def _scan_cidr(self, cidr: str, timestamp: float) -> int:
        discovered = 0
        for batch in self._scan_target_batches(cidr):
            answered, _unanswered = srp(
                Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=batch),
                timeout=ACTIVE_SCAN_TIMEOUT_SECONDS,
                verbose=False,
            )
            for _sent, received in answered:
                if not received.haslayer(ARP):
                    continue
                arp_layer = received[ARP]
                ip_text = getattr(arp_layer, "psrc", None)
                mac_text = getattr(arp_layer, "hwsrc", None)
                if not ip_text or not mac_text or not self._is_monitored_internal_ip(str(ip_text)):
                    continue
                record = DeviceRecord(ip=str(ip_text), mac=str(mac_text))
                canonical_record = self._normalize_device_record(record, timestamp)
                if canonical_record is None:
                    continue
                record = canonical_record
                details = self.device_metadata.get(record.ip, DeviceDetails(mac=record.mac))
                if not details.mac:
                    details.mac = record.mac
                self.device_metadata[record.ip] = details
                is_new_device = record not in self.known_devices
                self.known_devices[record] = timestamp
                discovered += 1
                if self.active_scan_debug:
                    print(
                        f"[network-guardian] active scan discovered ip={record.ip} mac={record.mac}",
                        file=sys.stderr,
                    )
                if is_new_device:
                    self._record_new_device_event(record, timestamp)
            time.sleep(ACTIVE_SCAN_BATCH_SLEEP_SECONDS)
        return discovered

    def _scan_target_batches(self, cidr: str) -> List[List[str]]:
        try:
            network = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            return []
        if not isinstance(network, ipaddress.IPv4Network):
            return []

        hosts: List[str] = []
        for host in network.hosts():
            hosts.append(str(host))
            if len(hosts) >= ACTIVE_SCAN_MAX_HOSTS:
                break
        return [hosts[index : index + ACTIVE_SCAN_BATCH_SIZE] for index in range(0, len(hosts), ACTIVE_SCAN_BATCH_SIZE)]

    def _prune_bandwidth_window(self, ip: str, timestamp: float) -> None:
        window = self.bandwidth_windows[ip]
        cutoff = timestamp - WINDOW_SECONDS
        while window and window[0][0] < cutoff:
            _, size = window.popleft()
            self.bandwidth_totals[ip] -= size

        # Drop empty state so long-running monitors do not accumulate stale keys.
        if self.bandwidth_totals[ip] <= 0 and not window:
            self.bandwidth_totals.pop(ip, None)
            self.bandwidth_windows.pop(ip, None)

    def _prune_destination_window(
        self, src_ip: str, destination_record: DestinationRecord, timestamp: float
    ) -> None:
        window = self.destination_windows[src_ip][destination_record]
        cutoff = timestamp - WINDOW_SECONDS
        while window and window[0][0] < cutoff:
            _, size = window.popleft()
            self.destination_totals[src_ip][destination_record] -= size

        if self.destination_totals[src_ip][destination_record] <= 0 and not window:
            self.destination_totals[src_ip].pop(destination_record, None)
            self.destination_windows[src_ip].pop(destination_record, None)

        if not self.destination_totals[src_ip]:
            self.destination_totals.pop(src_ip, None)
        if not self.destination_windows[src_ip]:
            self.destination_windows.pop(src_ip, None)

    def _record_destination_upload(self, device_ip: str, destination_ip: str, timestamp: float, packet_size: int) -> None:
        if self._is_trusted_destination_ip(destination_ip):
            return
        bucket_time = int(timestamp // 60) * 60
        buckets = self.device_destination_buckets[device_ip][destination_ip]
        if buckets and buckets[-1][0] == bucket_time:
            minute, total = buckets[-1]
            buckets[-1] = (minute, total + packet_size)
        else:
            buckets.append((bucket_time, packet_size))
        cutoff = bucket_time - (24 * 60 * 60)
        while buckets and buckets[0][0] < cutoff:
            buckets.popleft()

    def _record_contact_event(self, device_ip: str, destination_ip: str, timestamp: float) -> None:
        last_event = self.last_contact_event_at[device_ip].get(destination_ip, 0.0)
        if timestamp < last_event:
            self.device_contact_events[device_ip][destination_ip].clear()
            last_event = 0.0
        if (timestamp - last_event) < CONTACT_EVENT_MIN_GAP_SECONDS:
            return
        self.last_contact_event_at[device_ip][destination_ip] = timestamp
        events = self.device_contact_events[device_ip][destination_ip]
        events.append(timestamp)
        cutoff = timestamp - (60 * 60)
        while events and events[0] < cutoff:
            events.popleft()

    def _record_new_destination(self, device_ip: str, destination_ip: str, timestamp: float) -> None:
        if self._is_trusted_destination_ip(destination_ip):
            return
        seen_destinations = self.device_known_destinations[device_ip]
        if destination_ip not in seen_destinations:
            self.device_recent_new_destinations[device_ip].append((timestamp, destination_ip))
        seen_destinations[destination_ip] = timestamp
        self._prune_recent_new_destinations(device_ip, timestamp)

    def _record_dns_query(self, device_ip: str, fqdn: str, timestamp: float) -> None:
        window = self.device_dns_window[device_ip]
        counts = self.device_dns_unique_counts[device_ip]
        window.append((timestamp, fqdn))
        counts[fqdn] += 1
        self.global_dns_event_count += 1
        self._prune_dns_window(device_ip, timestamp)
        self._enforce_global_dns_limit()

    def _prune_dns_window(self, device_ip: str, timestamp: float) -> None:
        window = self.device_dns_window.get(device_ip)
        counts = self.device_dns_unique_counts.get(device_ip)
        if not window or counts is None:
            return
        cutoff = timestamp - (10 * 60)
        while window and window[0][0] < cutoff:
            _seen_at, fqdn = window.popleft()
            counts[fqdn] -= 1
            self.global_dns_event_count -= 1
            if counts[fqdn] <= 0:
                counts.pop(fqdn, None)
        if not window:
            self.device_dns_window.pop(device_ip, None)
            self.device_dns_unique_counts.pop(device_ip, None)

    def _enforce_global_dns_limit(self) -> None:
        while self.global_dns_event_count > DNS_TRACKED_EVENT_LIMIT:
            oldest_device_ip = None
            oldest_timestamp = None
            for device_ip, window in self.device_dns_window.items():
                if not window:
                    continue
                if oldest_timestamp is None or window[0][0] < oldest_timestamp:
                    oldest_timestamp = window[0][0]
                    oldest_device_ip = device_ip

            if oldest_device_ip is None:
                self.global_dns_event_count = 0
                return

            window = self.device_dns_window[oldest_device_ip]
            counts = self.device_dns_unique_counts[oldest_device_ip]
            _seen_at, fqdn = window.popleft()
            counts[fqdn] -= 1
            self.global_dns_event_count -= 1
            if counts[fqdn] <= 0:
                counts.pop(fqdn, None)
            if not window:
                self.device_dns_window.pop(oldest_device_ip, None)
                self.device_dns_unique_counts.pop(oldest_device_ip, None)

    def _prune_recent_new_destinations(self, device_ip: str, timestamp: float) -> None:
        recent = self.device_recent_new_destinations.get(device_ip)
        if recent is None:
            return
        cutoff = timestamp - NEW_DESTINATION_SIGNAL_WINDOW_SECONDS
        while recent and recent[0][0] < cutoff:
            recent.popleft()
        if not recent:
            self.device_recent_new_destinations.pop(device_ip, None)

    def _prune_destination_state_if_needed(self, timestamp: float) -> None:
        if timestamp - self.last_destination_prune_at < 60:
            return
        self.last_destination_prune_at = timestamp
        destination_cutoff = timestamp - KNOWN_DESTINATION_TTL_SECONDS

        for device_ip, destinations in list(self.device_known_destinations.items()):
            stale = [destination for destination, seen_at in destinations.items() if seen_at < destination_cutoff]
            for destination in stale:
                destinations.pop(destination, None)
                self.device_destination_buckets.get(device_ip, {}).pop(destination, None)
                self.device_contact_events.get(device_ip, {}).pop(destination, None)
                self.last_contact_event_at.get(device_ip, {}).pop(destination, None)
            if len(destinations) > KNOWN_DESTINATION_LIMIT:
                overflow = len(destinations) - KNOWN_DESTINATION_LIMIT
                oldest = sorted(destinations.items(), key=lambda item: item[1])[:overflow]
                for destination, _seen_at in oldest:
                    destinations.pop(destination, None)
            if not destinations:
                self.device_known_destinations.pop(device_ip, None)

        for device_ip, buckets_by_destination in list(self.device_destination_buckets.items()):
            for destination, buckets in list(buckets_by_destination.items()):
                cutoff_bucket = int((timestamp - (24 * 60 * 60)) // 60) * 60
                while buckets and buckets[0][0] < cutoff_bucket:
                    buckets.popleft()
                if not buckets:
                    buckets_by_destination.pop(destination, None)
            if not buckets_by_destination:
                self.device_destination_buckets.pop(device_ip, None)

        for device_ip, events_by_destination in list(self.device_contact_events.items()):
            for destination, events in list(events_by_destination.items()):
                cutoff = timestamp - (60 * 60)
                while events and events[0] < cutoff:
                    events.popleft()
                if not events:
                    events_by_destination.pop(destination, None)
            if not events_by_destination:
                self.device_contact_events.pop(device_ip, None)
        for device_ip in list(self.last_contact_event_at):
            if device_ip not in self.device_contact_events:
                self.last_contact_event_at.pop(device_ip, None)

    def _get_upload_stats(self, device_ip: str, window_seconds: int, timestamp: float) -> Dict[str, Any]:
        cutoff_bucket = int((timestamp - window_seconds) // 60) * 60
        total_bytes = 0
        destination_totals: Dict[str, int] = {}
        for destination, buckets in self.device_destination_buckets.get(device_ip, {}).items():
            destination_bytes = sum(byte_count for bucket_time, byte_count in buckets if bucket_time >= cutoff_bucket)
            if destination_bytes <= 0:
                continue
            total_bytes += destination_bytes
            destination_totals[destination] = destination_bytes

        top_destinations = [
            destination
            for destination, _total in sorted(destination_totals.items(), key=lambda item: item[1], reverse=True)[:3]
        ]
        return {"bytes": total_bytes, "destinations": top_destinations}

    @staticmethod
    def _is_periodic_contact_pattern(events: List[float]) -> Dict[str, Any]:
        if len(events) < 2:
            return {"matched": False, "average_interval": 0.0, "stddev": 0.0}
        intervals = [events[idx] - events[idx - 1] for idx in range(1, len(events))]
        matched_intervals = [
            interval
            for interval in intervals
            if BEACON_INTERVAL_MIN_SEC <= interval <= BEACON_INTERVAL_MAX_SEC
        ]
        if not intervals or (len(matched_intervals) / len(intervals)) < BEACON_INTERVAL_MATCH_RATIO:
            return {"matched": False, "average_interval": 0.0, "stddev": 0.0}
        average = sum(matched_intervals) / len(matched_intervals)
        variance = sum((interval - average) ** 2 for interval in matched_intervals) / len(matched_intervals)
        stddev = math.sqrt(variance)
        return {
            "matched": stddev <= BEACON_INTERVAL_STDDEV_MAX_SEC,
            "average_interval": average,
            "stddev": stddev,
        }

    def _detect_new_destination_signal(self, device_ip: str, timestamp: float) -> Optional[SignalMatch]:
        self._prune_recent_new_destinations(device_ip, timestamp)
        recent = self.device_recent_new_destinations.get(device_ip, deque())
        if not recent:
            return None
        latest_destinations = sorted({destination for _seen_at, destination in recent})
        return SignalMatch(
            name="new_destination",
            level="weak",
            points=NEW_DESTINATION_POINTS,
            reason=f"New external destination observed for {device_ip}",
            stats={"new_destination_count": len(latest_destinations)},
            destinations=latest_destinations[:3],
        )

    def _build_device_stats(self, device_ip: str, timestamp: float) -> Dict[str, Any]:
        self._prune_dns_window(device_ip, timestamp)
        upload_10m = self._get_upload_stats(device_ip, 10 * 60, timestamp)
        upload_30m = self._get_upload_stats(device_ip, 30 * 60, timestamp)
        upload_1h = self._get_upload_stats(device_ip, 60 * 60, timestamp)
        upload_24h = self._get_upload_stats(device_ip, 24 * 60 * 60, timestamp)
        beacon_30m = max(
            (len([event for event in events if event >= timestamp - (30 * 60)]) for events in self.device_contact_events.get(device_ip, {}).values()),
            default=0,
        )
        beacon_1h = max((len(events) for events in self.device_contact_events.get(device_ip, {}).values()), default=0)
        return {
            "upload_10min_mb": round(self._bytes_to_mb(upload_10m["bytes"]), 2),
            "upload_30min_mb": round(self._bytes_to_mb(upload_30m["bytes"]), 2),
            "upload_1h_mb": round(self._bytes_to_mb(upload_1h["bytes"]), 2),
            "upload_24h_mb": round(self._bytes_to_mb(upload_24h["bytes"]), 2),
            "beacon_count_30min": beacon_30m,
            "beacon_count_1h": beacon_1h,
            "dns_unique_10min": len(self.device_dns_unique_counts.get(device_ip, {})),
        }

    @staticmethod
    def _build_alert_reason(signals: List[SignalMatch], stats: Dict[str, Any], severity: str) -> str:
        if len(signals) >= 2:
            signal_names = " + ".join(signal.name for signal in signals if signal.name != "new_destination")
            if signal_names:
                return f"{severity.title()} suspicion: {signal_names} detected together"
        highest = max(signals, key=lambda signal: signal.points)
        if highest.name == "abnormal_upload":
            return (
                f"{severity.title()} suspicion: {stats['upload_10min_mb']:.0f}MB uploaded in 10 minutes "
                "to external destinations"
            )
        return highest.reason

    @staticmethod
    def _bytes_to_mb(byte_count: int) -> float:
        return byte_count / (1024 * 1024)

    @staticmethod
    def _is_trusted_destination_ip(destination_ip: str) -> bool:
        return destination_ip in TRUSTED_EXTERNAL_IPS

    @staticmethod
    def _is_trusted_domain(domain: str) -> bool:
        return any(domain == trusted or domain.endswith(f".{trusted}") for trusted in TRUSTED_EXTERNAL_DOMAINS)

    def _get_active_scan_targets(self) -> List[str]:
        configured = os.environ.get(ACTIVE_SCAN_CIDRS_ENV, "").strip()
        if configured:
            return [
                cidr
                for cidr in (item.strip() for item in configured.split(","))
                if self._is_valid_scan_cidr(cidr)
            ][:ACTIVE_SCAN_MAX_TARGETS]

        inferred_targets: List[str] = []
        seen_targets: set[str] = set()
        for cidr in self._get_local_ipv4_networks():
            if cidr not in seen_targets:
                seen_targets.add(cidr)
                inferred_targets.append(cidr)

        if inferred_targets:
            return inferred_targets[:ACTIVE_SCAN_MAX_TARGETS]

        for device_record in self.known_devices:
            cidr = self._infer_ipv4_scan_cidr(device_record.ip)
            if cidr and cidr not in seen_targets:
                seen_targets.add(cidr)
                inferred_targets.append(cidr)

        for local_ip in self._get_local_ipv4_candidates():
            cidr = self._infer_ipv4_scan_cidr(local_ip)
            if cidr and cidr not in seen_targets:
                seen_targets.add(cidr)
                inferred_targets.append(cidr)

        return inferred_targets[:ACTIVE_SCAN_MAX_TARGETS]

    @staticmethod
    def _is_valid_scan_cidr(cidr: str) -> bool:
        try:
            network = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            return False
        return isinstance(network, ipaddress.IPv4Network) and network.is_private and network.prefixlen <= 30

    @staticmethod
    def _infer_ipv4_scan_cidr(ip_text: str) -> Optional[str]:
        try:
            ip_obj = ipaddress.ip_address(ip_text)
        except ValueError:
            return None
        if not isinstance(ip_obj, ipaddress.IPv4Address) or not ip_obj.is_private:
            return None
        return str(ipaddress.ip_network(f"{ip_text}/24", strict=False))

    @staticmethod
    def _get_local_ipv4_candidates() -> List[str]:
        candidates: set[str] = set()
        try:
            host_name = socket.gethostname()
            for ip_text in socket.gethostbyname_ex(host_name)[2]:
                try:
                    ip_obj = ipaddress.ip_address(ip_text)
                except ValueError:
                    continue
                if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj.is_private:
                    candidates.add(ip_text)
        except OSError:
            pass
        return sorted(candidates)

    @staticmethod
    def _get_local_ipv4_networks() -> List[str]:
        networks: set[str] = set()
        for _index, ifname in socket.if_nameindex():
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                    ifreq = struct.pack("256s", ifname.encode("utf-8")[:15])
                    ip_bytes = fcntl.ioctl(sock.fileno(), 0x8915, ifreq)[20:24]
                    mask_bytes = fcntl.ioctl(sock.fileno(), 0x891b, ifreq)[20:24]
            except OSError:
                continue

            ip_text = socket.inet_ntoa(ip_bytes)
            mask_text = socket.inet_ntoa(mask_bytes)
            try:
                network = ipaddress.ip_network(f"{ip_text}/{mask_text}", strict=False)
            except ValueError:
                continue
            if isinstance(network, ipaddress.IPv4Network) and network.is_private:
                networks.add(str(network))
        return sorted(networks)

    def _maybe_save(self, timestamp: float) -> None:
        if not self._dirty or timestamp - self.last_saved_at < SAVE_INTERVAL_SECONDS:
            return

        if self._write_json():
            self.last_saved_at = timestamp
            self._dirty = False

    def _write_json(self, force: bool = False) -> bool:
        # Atomic replace prevents OpenClaw from reading a half-written audit file.
        self._flush_new_device_window_if_needed(time.time(), flush_active=force)
        payload = {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "new_devices": self._deduplicated_device_entries(list(self.new_devices)),
            "new_device_bursts": self._serialize_new_device_bursts(),
            "dns_queries": list(self.dns_queries),
            "bandwidth_alerts": list(self.bandwidth_alerts),
            "out_of_country_alerts": list(self.out_of_country_alerts),
            "suspicion_alerts": list(self.suspicion_alerts),
            "security_events": list(self.security_events),
        }
        temp_path = self.audit_path.with_suffix(".tmp")
        try:
            with temp_path.open("w", encoding="utf-8") as handle:
                json.dump(payload, handle, indent=2)
                handle.flush()
                os.fsync(handle.fileno())
            temp_path.replace(self.audit_path)
            return True
        except OSError as exc:
            self._report_error("audit_write", exc)
            try:
                temp_path.unlink(missing_ok=True)
            except OSError:
                pass
            return False

    @staticmethod
    def _extract_ip(packet: Packet) -> Optional[str]:
        if packet.haslayer(IP):
            return str(packet[IP].src)
        if packet.haslayer(IPv6):
            return str(packet[IPv6].src)
        if packet.haslayer(ARP):
            return str(packet[ARP].psrc)
        return None

    @staticmethod
    def _extract_mac(packet: Packet) -> Optional[str]:
        if packet.haslayer(Ether):
            return str(packet[Ether].src)
        if packet.haslayer(ARP):
            return str(packet[ARP].hwsrc)
        return None

    @staticmethod
    def _extract_destination_ip(packet: Packet) -> Optional[str]:
        if packet.haslayer(IP):
            return str(packet[IP].dst)
        if packet.haslayer(IPv6):
            return str(packet[IPv6].dst)
        if packet.haslayer(ARP):
            return str(packet[ARP].pdst)
        return None

    def _is_dns_transport(self, packet: Packet) -> bool:
        try:
            if packet.haslayer(UDP):
                udp_layer = packet[UDP]
                return udp_layer.sport == 53 or udp_layer.dport == 53
            if packet.haslayer(TCP):
                tcp_layer = packet[TCP]
                return tcp_layer.sport == 53 or tcp_layer.dport == 53
        except Exception as exc:
            self._report_error("dns_transport", exc)
        return False

    @staticmethod
    def _is_monitored_internal_ip(ip_text: str) -> bool:
        try:
            ip_obj = ipaddress.ip_address(ip_text)
        except ValueError:
            return False
        if ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified:
            return False
        return ip_obj.is_private

    @staticmethod
    def _extract_dns_query_question(dns_layer: DNS) -> Optional[DNSQR]:
        nested_query = dns_layer.getlayer(DNSQR)
        if isinstance(nested_query, DNSQR):
            return nested_query
        query = dns_layer.fields.get("qd")
        if isinstance(query, DNSQR):
            return query
        if isinstance(query, (list, tuple)):
            for item in query:
                if isinstance(item, DNSQR):
                    return item
                if item is not None and hasattr(item, "qname"):
                    return item
        if query is not None and hasattr(query, "qname"):
            return query
        return None

    def _get_device_thresholds(self, device_ip: str) -> Dict[str, int]:
        details = self.device_metadata.get(device_ip, DeviceDetails())
        device_kind = (details.kind or "default").lower().strip()
        default_thresholds = DEVICE_TYPE_THRESHOLDS["default"]
        kind_thresholds = DEVICE_TYPE_THRESHOLDS.get(device_kind, {})
        return {
            "suspicious_upload_10min_mb": kind_thresholds.get(
                "suspicious_upload_10min_mb", default_thresholds["suspicious_upload_10min_mb"]
            ),
            "high_upload_10min_mb": kind_thresholds.get(
                "high_upload_10min_mb", default_thresholds["high_upload_10min_mb"]
            ),
            "suspicious_upload_day_mb": kind_thresholds.get(
                "suspicious_upload_day_mb", default_thresholds["suspicious_upload_day_mb"]
            ),
            "dns_unique_fqdn_10min": kind_thresholds.get(
                "dns_unique_fqdn_10min", default_thresholds["dns_unique_fqdn_10min"]
            ),
        }

    @staticmethod
    def _extract_dns_name(query: DNSQR) -> Optional[str]:
        qname = getattr(query, "qname", None)
        if isinstance(qname, bytes):
            return qname.decode(errors="ignore").rstrip(".") or None
        if isinstance(qname, str):
            return qname.rstrip(".") or None
        return None

    @staticmethod
    def _load_active_scan_interval() -> int:
        configured = os.environ.get(ACTIVE_SCAN_INTERVAL_ENV, "").strip()
        if not configured:
            return ACTIVE_SCAN_INTERVAL_SECONDS
        try:
            interval = int(configured)
        except ValueError:
            return ACTIVE_SCAN_INTERVAL_SECONDS
        return max(300, interval)

    @staticmethod
    def _get_packet_size(packet: Packet) -> int:
        wirelen = getattr(packet, "wirelen", None)
        if isinstance(wirelen, int) and wirelen > 0:
            return wirelen
        try:
            return len(packet)
        except Exception:
            return 0

    @staticmethod
    def _deserialize_device_record(item: Any) -> Optional[DeviceRecord]:
        if not isinstance(item, dict):
            return None
        ip = item.get("ip")
        mac = item.get("mac")
        if not isinstance(ip, str) or not isinstance(mac, str):
            return None
        return DeviceRecord(ip=ip, mac=mac)

    @staticmethod
    def _device_details_from_item(item: Any) -> DeviceDetails:
        if not isinstance(item, dict):
            return DeviceDetails()
        return DeviceDetails(
            mac=item.get("mac") if isinstance(item.get("mac"), str) else None,
            name=item.get("name") if isinstance(item.get("name"), str) else None,
            kind=item.get("kind") if isinstance(item.get("kind"), str) else None,
        )

    @staticmethod
    def _build_device_entry(device_ip: str, details: DeviceDetails) -> Dict[str, Optional[str]]:
        return {
            "ip": device_ip,
            "mac": details.mac,
            "name": details.name,
            "kind": details.kind,
        }

    @staticmethod
    def _extract_dhcp_option(dhcp_layer: DHCP, option_name: str) -> Optional[Any]:
        for option in getattr(dhcp_layer, "options", []):
            if not isinstance(option, tuple) or len(option) < 2:
                continue
            key, value = option[0], option[1]
            if key != option_name:
                continue
            if isinstance(value, bytes):
                return value.decode(errors="ignore").strip() or None
            return value
        return None

    @staticmethod
    def _infer_kind_from_name(name: Optional[str]) -> Optional[str]:
        if not name:
            return None
        lowered = name.lower()
        if "iphone" in lowered:
            return "iPhone"
        if "ipad" in lowered:
            return "iPad"
        if "macbook" in lowered:
            return "MacBook"
        if "imac" in lowered or lowered.startswith("mac-"):
            return "Mac"
        if "apple-tv" in lowered or "appletv" in lowered:
            return "Apple TV"
        if "camera" in lowered:
            return "Camera"
        if "tv" in lowered:
            return "Smart TV"
        if "printer" in lowered:
            return "Printer"
        if "nas" in lowered:
            return "NAS"
        return None

    @staticmethod
    def _infer_kind_from_vendor(vendor_class: Optional[Any], param_request: Optional[Any]) -> Optional[str]:
        vendor_text = str(vendor_class).lower() if vendor_class is not None else ""
        if "iphone" in vendor_text or "ios" in vendor_text:
            return "iPhone"
        if "ipad" in vendor_text:
            return "iPad"
        if "android" in vendor_text:
            return "Android Device"
        if "apple" in vendor_text:
            return "Apple Device"
        if "camera" in vendor_text:
            return "Camera"
        if "printer" in vendor_text:
            return "Printer"
        if isinstance(param_request, list) and 77 in param_request:
            return "Mobile Device"
        return None

    def _normalize_device_record(self, record: DeviceRecord, timestamp: float) -> Optional[DeviceRecord]:
        existing = self.device_by_mac.get(record.mac)
        if existing is None:
            self.device_by_mac[record.mac] = record
            return record

        existing_score = self._device_record_priority(existing.ip)
        new_score = self._device_record_priority(record.ip)
        if new_score > existing_score or (new_score == existing_score == 4 and record.ip != existing.ip):
            self._replace_device_record(existing, record, timestamp)
            return record

        if record.ip == existing.ip:
            return existing
        return None

    def _replace_device_record(self, old_record: DeviceRecord, new_record: DeviceRecord, timestamp: float) -> None:
        old_details = self.device_metadata.pop(old_record.ip, DeviceDetails(mac=old_record.mac))
        new_details = self.device_metadata.get(new_record.ip, DeviceDetails())
        if not new_details.mac:
            new_details.mac = old_details.mac or new_record.mac
        if not new_details.name:
            new_details.name = old_details.name
        if not new_details.kind:
            new_details.kind = old_details.kind
        self.device_metadata[new_record.ip] = new_details

        if old_record in self.known_devices:
            self.known_devices.pop(old_record, None)
        self.known_devices[new_record] = timestamp
        self.device_by_mac[new_record.mac] = new_record
        self._refresh_device_history_mac(old_record, new_record, new_details)
        self._dirty = True

    @staticmethod
    def _device_record_priority(ip_text: str) -> int:
        try:
            ip_obj = ipaddress.ip_address(ip_text)
        except ValueError:
            return 0
        if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj.is_private:
            return 4
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.is_private:
            return 3
        if ip_obj.is_link_local:
            return 1
        return 0

    @staticmethod
    def _is_valid_device_burst(item: Any) -> bool:
        if not isinstance(item, dict):
            return False
        count = item.get("count")
        window_seconds = item.get("window_seconds")
        samples = item.get("sample", [])
        return isinstance(count, int) and isinstance(window_seconds, int) and isinstance(samples, list)

    def _record_new_device_event(self, record: DeviceRecord, timestamp: float) -> None:
        details = self.device_metadata.get(record.ip, DeviceDetails(mac=record.mac))
        if not details.mac:
            details.mac = record.mac
        self.device_metadata[record.ip] = details
        event = self._build_device_entry(record.ip, details)
        if self.active_new_device_window is None:
            self.active_new_device_window = DeviceBurstWindow(timestamp, 0, [])

        window = self.active_new_device_window
        if timestamp - window.started_at >= NEW_DEVICE_WINDOW_SECONDS:
            self._flush_new_device_window(timestamp, flush_active=True)
            self.active_new_device_window = DeviceBurstWindow(timestamp, 0, [])
            window = self.active_new_device_window

        window.count += 1
        if len(window.samples) < NEW_DEVICE_SAMPLE_LIMIT:
            self._upsert_new_device_history(event)
            self._upsert_window_sample(window, event)
        self._dirty = True

    def _upsert_new_device_history(self, event: Dict[str, Optional[str]]) -> None:
        existing_index = self._find_device_entry_index(self.new_devices, event)
        if existing_index is not None:
            existing_entry = self.new_devices[existing_index]
            existing_entry.update(event)
            self.new_devices.rotate(-existing_index)
            self.new_devices.popleft()
            self.new_devices.rotate(existing_index)
        self.new_devices.append(event.copy())

    @staticmethod
    def _upsert_window_sample(window: DeviceBurstWindow, event: Dict[str, Optional[str]]) -> None:
        for existing_entry in window.samples:
            if existing_entry.get("mac") == event.get("mac") or existing_entry.get("ip") == event.get("ip"):
                existing_entry.update(event)
                return
        window.samples.append(event.copy())

    @staticmethod
    def _find_device_entry_index(
        entries: Deque[Dict[str, Optional[str]]], event: Dict[str, Optional[str]]
    ) -> Optional[int]:
        event_mac = event.get("mac")
        event_ip = event.get("ip")
        for index, existing_entry in enumerate(entries):
            if event_mac and existing_entry.get("mac") == event_mac:
                return index
            if event_ip and existing_entry.get("ip") == event_ip:
                return index
        return None

    @staticmethod
    def _deduplicated_device_entries(
        entries: List[Dict[str, Optional[str]]]
    ) -> List[Dict[str, Optional[str]]]:
        deduped: List[Dict[str, Optional[str]]] = []
        seen_keys: set[Tuple[Optional[str], Optional[str]]] = set()
        for entry in reversed(entries):
            key = (entry.get("mac"), entry.get("ip"))
            if key in seen_keys:
                continue
            seen_keys.add(key)
            deduped.append(dict(entry))
        deduped.reverse()
        return deduped

    def _refresh_device_history(self, device_ip: str, details: DeviceDetails) -> None:
        refreshed_entry = self._build_device_entry(device_ip, details)
        for entry in self.new_devices:
            if entry.get("ip") == device_ip:
                entry.update(refreshed_entry)
        if self.active_new_device_window is None:
            return
        for entry in self.active_new_device_window.samples:
            if entry.get("ip") == device_ip:
                entry.update(refreshed_entry)

    def _refresh_device_history_mac(
        self, old_record: DeviceRecord, new_record: DeviceRecord, details: DeviceDetails
    ) -> None:
        refreshed_entry = self._build_device_entry(new_record.ip, details)
        for entry in self.new_devices:
            if entry.get("mac") == old_record.mac:
                entry.clear()
                entry.update(refreshed_entry)
        if self.active_new_device_window is None:
            return
        for entry in self.active_new_device_window.samples:
            if entry.get("mac") == old_record.mac:
                entry.clear()
                entry.update(refreshed_entry)

    def _flush_new_device_window_if_needed(
        self, timestamp: float, flush_active: bool = False
    ) -> None:
        if self.active_new_device_window is None:
            return
        if not flush_active and (timestamp - self.active_new_device_window.started_at) < NEW_DEVICE_WINDOW_SECONDS:
            return
        self._flush_new_device_window(timestamp, flush_active=flush_active)

    def _flush_new_device_window(self, timestamp: float, flush_active: bool) -> None:
        window = self.active_new_device_window
        if window is None:
            return
        if window.count > NEW_DEVICE_BURST_THRESHOLD:
            self.new_device_bursts.append(
                {
                    "count": window.count,
                    "window_seconds": NEW_DEVICE_WINDOW_SECONDS,
                    "sample": list(window.samples),
                    "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(window.started_at)),
                }
            )
        if flush_active:
            self.active_new_device_window = None
        else:
            self.active_new_device_window = DeviceBurstWindow(timestamp, 0, [])

    def _serialize_new_device_bursts(self) -> List[Dict[str, Any]]:
        bursts = list(self.new_device_bursts)
        window = self.active_new_device_window
        if window is not None and window.count > NEW_DEVICE_BURST_THRESHOLD:
            bursts.append(
                {
                    "count": window.count,
                    "window_seconds": NEW_DEVICE_WINDOW_SECONDS,
                    "sample": list(window.samples),
                    "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(window.started_at)),
                }
            )
        return bursts

    def _prune_known_devices_if_needed(self, timestamp: float) -> None:
        if timestamp - self.last_known_device_prune_at < 60:
            return
        self.last_known_device_prune_at = timestamp
        cutoff = timestamp - KNOWN_DEVICE_TTL_SECONDS
        stale_records = [record for record, seen_at in self.known_devices.items() if seen_at < cutoff]
        for record in stale_records:
            self.known_devices.pop(record, None)
            if self.device_by_mac.get(record.mac) == record:
                self.device_by_mac.pop(record.mac, None)

        if len(self.known_devices) <= KNOWN_DEVICE_LIMIT:
            return

        overflow = len(self.known_devices) - KNOWN_DEVICE_LIMIT
        oldest_records = sorted(self.known_devices.items(), key=lambda item: item[1])[:overflow]
        for record, _seen_at in oldest_records:
            self.known_devices.pop(record, None)
            if self.device_by_mac.get(record.mac) == record:
                self.device_by_mac.pop(record.mac, None)

    def _backup_corrupt_audit_file(self) -> None:
        if not self.audit_path.exists():
            return
        backup_path = self.audit_path.with_suffix(f".corrupt-{int(time.time())}.json")
        try:
            self.audit_path.replace(backup_path)
        except OSError as exc:
            self._report_error("audit_backup", exc)

    def _report_error(self, category: str, exc: Exception) -> None:
        now = time.time()
        last_logged = self.last_error_logged_at.get(category, 0.0)
        if now - last_logged < ERROR_LOG_INTERVAL_SECONDS:
            return
        self.last_error_logged_at[category] = now
        print(f"[network-guardian] {category}: {exc}", file=sys.stderr)

    def shutdown(self) -> None:
        try:
            self._write_json(force=True)
        finally:
            self.geoip.close()


def ensure_root() -> None:
    try:
        if os.geteuid() != 0:
            raise PermissionError
    except (AttributeError, PermissionError):
        print(
            "This passive sniffer needs elevated privileges. Run it with sudo on Linux/macOS.",
            file=sys.stderr,
        )
        raise SystemExit(1)


def build_packet_filter(enable_wifi_l2_detection: bool, wifi_l2_interface: str) -> Optional[str]:
    if enable_wifi_l2_detection and wifi_l2_interface:
        return (
            "arp or ip or ip6 or "
            "wlan type mgt subtype auth or "
            "wlan type mgt subtype assoc-req or "
            "wlan type mgt subtype assoc-resp"
        )
    return "arp or ip or ip6"


def main() -> None:
    ensure_root()
    guardian = NetworkGuardian(AUDIT_PATH)

    def _shutdown_handler(_signum: int, _frame: Optional[Any]) -> None:
        guardian.shutdown()
        raise SystemExit(0)

    signal.signal(signal.SIGINT, _shutdown_handler)
    signal.signal(signal.SIGTERM, _shutdown_handler)

    while True:
        try:
            sniff_kwargs: Dict[str, Any] = {
                "prn": guardian.handle_packet,
                "store": False,
                "timeout": 30,
            }
            if guardian.wifi_l2_interface:
                sniff_kwargs["iface"] = guardian.wifi_l2_interface
                sniff_kwargs["monitor"] = True
            packet_filter = build_packet_filter(
                guardian.security_manager.enable_wifi_l2_detection,
                guardian.wifi_l2_interface,
            )
            if packet_filter:
                sniff_kwargs["filter"] = packet_filter
            sniff(**sniff_kwargs)
            guardian.maybe_active_scan(time.time())
        except KeyboardInterrupt:
            guardian.shutdown()
            raise SystemExit(0)
        except SystemExit:
            guardian.shutdown()
            raise
        except Exception as exc:
            guardian._report_error("sniff_runtime", exc)
            guardian.shutdown()
            time.sleep(1)


if __name__ == "__main__":
    main()
