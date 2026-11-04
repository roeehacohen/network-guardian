#!/usr/bin/env python3
"""
Processes individual network packets in real-time to detect Layer 2/3 attacks.
"""

from __future__ import annotations

import logging
import time
from collections import defaultdict, deque
from typing import Any, Deque, Dict, Iterable, List, Optional

from core.device_tracker import DeviceTracker

# Import Scapy layers safely
try:
    from scapy.layers.l2 import ARP
    from scapy.layers.inet6 import ICMPv6ND_NA, ICMPv6NDOptSrcLLAddr, IPv6
    from scapy.layers.dot11 import Dot11, Dot11Deauth
except ImportError:
    ARP = IPv6 = ICMPv6ND_NA = ICMPv6NDOptSrcLLAddr = Dot11 = Dot11Deauth = None

# --- Constants for Attack Detection ---
WIFI_DEAUTH_THRESHOLD = 10
WIFI_DEAUTH_WINDOW_SECONDS = 60
# A higher threshold for a global flood to avoid false positives from normal network churn
GLOBAL_WIFI_DEAUTH_THRESHOLD = WIFI_DEAUTH_THRESHOLD * 5
ARP_CONFLICT_WINDOW_SECONDS = 120
# Use a long TTL for claim entries to prevent memory leaks, e.g., 1 hour
CLAIM_TTL_SECONDS = 3600


class PacketProcessor:
    """
    Analyzes raw packets to detect suspicious behavior like spoofing,
    deauthentication floods, and other network-level attacks.
    """

    def __init__(
        self,
        device_tracker: DeviceTracker,
        logger: Optional[logging.Logger] = None,
        authorized_macs: Optional[Iterable[str]] = None,
    ):
        self.logger = logger or logging.getLogger(__name__)
        self.device_tracker = device_tracker
        self.authorized_macs = {mac.lower() for mac in (authorized_macs or [])}

        # State for WiFi deauth flood detection
        self._deauth_counts: Dict[str, Deque[float]] = defaultdict(deque)
        self._global_deauth_count: Deque[float] = deque()

        # State for ARP/NDP spoofing detection (now with TTL)
        # Structure: { "ip": {"mac": "aa:bb..", "ts": 12345.67} }
        self._ip_mac_claims: Dict[str, Dict[str, Any]] = {}

        self._last_alert_at: Dict[str, float] = {}
        self._last_cleanup_ts: float = 0

    def process_packet(self, packet: Any) -> List[Dict[str, Any]]:
        """
        Main entry point for packet analysis. It dispatches the packet to
        various detection methods and returns a list of generated alerts.
        """
        if not packet:
            return []

        ts_monotonic = time.monotonic()
        alerts = []

        # --- Periodic Cleanup ---
        if ts_monotonic - self._last_cleanup_ts > CLAIM_TTL_SECONDS:
            self._cleanup_stale_claims(ts_monotonic)
            self._last_cleanup_ts = ts_monotonic

        # --- Device Tracking ---
        src_mac, src_ip = self._extract_and_validate_mac_ip(packet)
        if src_mac or src_ip:
            self.device_tracker.get_or_create_device(mac=src_mac, ip=src_ip)

        # --- Detection Modules ---
        alerts.extend(self._detect_arp_spoofing(packet, ts_monotonic))
        alerts.extend(self._detect_ndp_spoofing(packet, ts_monotonic))
        alerts.extend(self._detect_deauth_flood(packet, ts_monotonic))

        return alerts

    def _cleanup_stale_claims(self, current_ts: float):
        """Removes old entries from the IP-MAC claim dictionary to prevent memory leaks."""
        stale_ips = [
            ip for ip, claim in self._ip_mac_claims.items()
            if current_ts - claim["ts"] > CLAIM_TTL_SECONDS
        ]
        if stale_ips:
            self.logger.info("Cleaning up %d stale IP-MAC claims.", len(stale_ips))
            for ip in stale_ips:
                del self._ip_mac_claims[ip]

    def _should_emit_alert(self, alert_key: str, ts_monotonic: float, window_seconds: int) -> bool:
        """Prevents alert spam by enforcing a cooldown period for identical alerts."""
        last_alert = self._last_alert_at.get(alert_key)
        if last_alert and (ts_monotonic - last_alert) < window_seconds:
            return False
        self._last_alert_at[alert_key] = ts_monotonic
        return True

    def _extract_and_validate_mac_ip(self, packet: Any) -> tuple[Optional[str], Optional[str]]:
        """Extracts and validates source MAC and IP from a packet."""
        src_mac, src_ip = None, None
        if ARP and packet.haslayer(ARP):
            src_mac, src_ip = packet[ARP].hwsrc, packet[ARP].psrc
        elif IPv6 and packet.haslayer(IPv6):
            src_ip = packet[IPv6].src
            if packet.haslayer(ICMPv6NDOptSrcLLAddr):
                src_mac = packet[ICMPv6NDOptSrcLLAddr].lladdr
        elif packet.haslayer("Ether"):
            src_mac = packet["Ether"].src
            if packet.haslayer("IP"):
                src_ip = packet["IP"].src

        # --- Validation ---
        validated_mac = str(src_mac).lower() if src_mac else None
        if validated_mac and (validated_mac.startswith("ff:ff:ff") or validated_mac.startswith("01:00:5e") or validated_mac.startswith("33:33:")):
            validated_mac = None # Ignore broadcast/multicast MACs

        validated_ip = str(src_ip) if src_ip else None
        if validated_ip == "0.0.0.0":
            validated_ip = None # Ignore ARP probes

        return validated_mac, validated_ip

    def _detect_arp_spoofing(self, packet: Any, ts: float) -> List[Dict[str, Any]]:
        return self._detect_ip_claim_spoofing(
            packet=packet,
            ts=ts,
            layer=ARP,
            alert_key_prefix="arp-spoof",
            alert_type="ARP_SPOOFING",
        )

    def _detect_ndp_spoofing(self, packet: Any, ts: float) -> List[Dict[str, Any]]:
        return self._detect_ip_claim_spoofing(
            packet=packet,
            ts=ts,
            layer=ICMPv6ND_NA,
            alert_key_prefix="ndp-spoof",
            alert_type="NDP_SPOOFING",
        )

    def _detect_ip_claim_spoofing(
        self,
        *,
        packet: Any,
        ts: float,
        layer: Any,
        alert_key_prefix: str,
        alert_type: str,
    ) -> List[Dict[str, Any]]:
        """Detect rapid MAC changes for the same IP claim across ARP or NDP."""
        if layer is None or not packet.haslayer(layer):
            return []

        ip, mac = self._extract_and_validate_mac_ip(packet)
        if not ip or not mac:
            return []

        last_claim = self._ip_mac_claims.get(ip)
        if (
            last_claim is not None
            and mac != last_claim["mac"]
            and (ts - last_claim["ts"]) < ARP_CONFLICT_WINDOW_SECONDS
            and self._should_emit_alert(f"{alert_key_prefix}:{ip}", ts, ARP_CONFLICT_WINDOW_SECONDS)
        ):
            return [self._build_claim_alert(alert_type, ip, mac, last_claim["mac"])]

        self._ip_mac_claims[ip] = {"mac": mac, "ts": ts}
        return []

    def _build_claim_alert(
        self,
        alert_type: str,
        ip: str,
        conflicting_mac: str,
        original_mac: str,
    ) -> Dict[str, Any]:
        """Build a normalized ARP/NDP spoofing alert payload."""
        profile = self.device_tracker.get_profile_by_ip(ip)
        return {
            "alert_type": alert_type,
            "device_uid": profile.uid if profile else None,
            "ip": ip,
            "conflicting_mac": conflicting_mac,
            "original_mac": original_mac,
            "timestamp": time.time(),
        }

    def _detect_deauth_flood(self, packet: Any, ts: float) -> List[Dict[str, Any]]:
        if not Dot11 or not packet.haslayer(Dot11Deauth):
            return []

        alerts = []

        # --- 1. Global Flood Detection (Resistant to MAC spoofing) ---
        self._global_deauth_count.append(ts)
        while self._global_deauth_count and ts - self._global_deauth_count[0] > WIFI_DEAUTH_WINDOW_SECONDS:
            self._global_deauth_count.popleft()

        if len(self._global_deauth_count) > GLOBAL_WIFI_DEAUTH_THRESHOLD:
            if self._should_emit_alert("global-deauth-flood", ts, WIFI_DEAUTH_WINDOW_SECONDS):
                alerts.append({
                    "alert_type": "GLOBAL_WIFI_DEAUTH_FLOOD",
                    "count": len(self._global_deauth_count),
                    "window_seconds": WIFI_DEAUTH_WINDOW_SECONDS,
                    "timestamp": time.time(),
                })

        # --- 2. Per-Source MAC Flood Detection (For identifying noisy devices) ---
        source_mac = str(packet[Dot11].addr2).lower()
        if source_mac in self.authorized_macs:
            return alerts

        self._deauth_counts[source_mac].append(ts)
        while self._deauth_counts[source_mac] and ts - self._deauth_counts[source_mac][0] > WIFI_DEAUTH_WINDOW_SECONDS:
            self._deauth_counts[source_mac].popleft()

        if len(self._deauth_counts[source_mac]) > WIFI_DEAUTH_THRESHOLD:
            if self._should_emit_alert(f"deauth-flood:{source_mac}", ts, WIFI_DEAUTH_WINDOW_SECONDS):
                profile = self.device_tracker.get_or_create_device(mac=source_mac)
                alerts.append({
                    "alert_type": "PER_SOURCE_WIFI_DEAUTH_FLOOD",
                    "device_uid": profile.uid,
                    "source_mac": source_mac,
                    "count": len(self._deauth_counts[source_mac]),
                    "window_seconds": WIFI_DEAUTH_WINDOW_SECONDS,
                    "timestamp": time.time(),
                })

        return alerts
