#!/usr/bin/env python3
"""Legacy compatibility layer for flow monitoring and L2 security detection."""

from __future__ import annotations

import time
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Any, Iterable, Optional

from core.flow_security_monitor import (
    ATTACK_ID_THREAT_INTEL_HIT,
    DEFAULT_ALERTS_PATH,
    DeviceSecurityAssessment,
    FlowSecurityMonitor,
    RiskEngine,
    ServiceInferenceEngine,
)

try:
    from scapy.layers.l2 import ARP
except ImportError:  # pragma: no cover - optional runtime capability
    ARP = None

try:
    from scapy.layers.inet6 import ICMPv6ND_NA, ICMPv6NDOptSrcLLAddr, IPv6
except ImportError:  # pragma: no cover - optional runtime capability
    IPv6 = None
    ICMPv6ND_NA = None
    ICMPv6NDOptSrcLLAddr = None

try:
    from scapy.layers.dot11 import Dot11, Dot11AssoReq, Dot11AssoResp, Dot11Auth, Dot11Deauth
except ImportError:  # pragma: no cover - optional runtime capability
    Dot11 = None
    Dot11Auth = None
    Dot11AssoReq = None
    Dot11AssoResp = None
    Dot11Deauth = None


SECURITY_EVENT_LIMIT = 200
WIFI_BRUTEFORCE_THRESHOLD = 10
WIFI_BRUTEFORCE_WINDOW_SECONDS = 60
ARP_CONFLICT_WINDOW_SECONDS = 120
ARP_CHURN_WINDOW_SECONDS = 600
ARP_CHURN_MAC_THRESHOLD = 3
WIFI_DEAUTH_THRESHOLD = 10
WIFI_DEAUTH_WINDOW_SECONDS = 60
ATTACK_ID_WIFI_BRUTEFORCE = "WIFI_BRUTEFORCE"
ATTACK_ID_WIFI_L2_DISABLED = "WIFI_L2_DISABLED"
ATTACK_ID_ARP_SPOOFING = "ARP_SPOOFING"
ATTACK_ID_NDP_SPOOFING = "NDP_SPOOFING"
ATTACK_ID_ARP_IDENTITY_CHURN = "ARP_IDENTITY_CHURN"
ATTACK_ID_NDP_IDENTITY_CHURN = "NDP_IDENTITY_CHURN"
ATTACK_ID_WIFI_DEAUTH_FLOOD = "WIFI_DEAUTH_FLOOD"


class SecurityMonitor(FlowSecurityMonitor):
    """Backward-compatible alias for the legacy flow-monitor import path."""


@dataclass
class _WifiAttemptState:
    attempts: deque[float]
    last_monotonic: float


@dataclass
class _ArpClaimState:
    mac: str
    last_monotonic: float


@dataclass
class _ArpHistoryEntry:
    mac: str
    ts_monotonic: float


class NetworkSecurityManager:
    """Detect malicious L2 patterns using bounded state and monotonic timing."""

    def __init__(
        self,
        *,
        enable_wifi_l2_detection: bool = False,
        capture_ready: bool = False,
        authorized_macs: Optional[Iterable[str]] = None,
        wifi_bruteforce_threshold: int = WIFI_BRUTEFORCE_THRESHOLD,
        wifi_window_seconds: int = WIFI_BRUTEFORCE_WINDOW_SECONDS,
        event_limit: int = SECURITY_EVENT_LIMIT,
    ) -> None:
        self.enable_wifi_l2_detection = enable_wifi_l2_detection
        self.authorized_macs: set[str] = {
            mac.lower() for mac in (authorized_macs or []) if isinstance(mac, str) and mac
        }
        self.wifi_bruteforce_threshold = wifi_bruteforce_threshold
        self.wifi_window_seconds = wifi_window_seconds
        self.security_events: deque[dict[str, Any]] = deque(maxlen=event_limit)
        self.wifi_attempts_by_mac: dict[str, _WifiAttemptState] = {}
        self.wifi_deauth_by_mac: dict[str, _WifiAttemptState] = {}
        self.global_deauth_state = _WifiAttemptState(deque(), 0.0)
        self.arp_claims_by_ip: dict[str, _ArpClaimState] = {}
        self.arp_history_by_ip: dict[str, deque[_ArpHistoryEntry]] = defaultdict(deque)
        self._startup_events: list[dict[str, Any]] = []
        self._last_alert_at: dict[str, float] = {}

        self.wifi_l2_supported = (
            enable_wifi_l2_detection
            and capture_ready
            and Dot11 is not None
            and Dot11Auth is not None
            and Dot11AssoReq is not None
            and Dot11AssoResp is not None
            and Dot11Deauth is not None
        )
        if enable_wifi_l2_detection and not self.wifi_l2_supported:
            reason = "802.11 monitor-mode frame parsing is unavailable in this environment"
            if not capture_ready:
                reason = "Wi-Fi L2 detection requires an explicit monitor-mode interface configuration"
            self._startup_events.append(
                {
                    "type": "wifi_l2_detection_disabled",
                    "attack_id": ATTACK_ID_WIFI_L2_DISABLED,
                    "timestamp": self._wall_time(),
                    "reason": reason,
                }
            )

    def observe_packet(self, packet: Any, *, ts_monotonic: float) -> list[dict[str, Any]]:
        """Ingest one packet and return zero or more structured security events."""
        events: list[dict[str, Any]] = []
        if self._startup_events:
            events.extend(self._drain_startup_events())

        arp_event = self._observe_arp_packet(packet, ts_monotonic)
        if arp_event is not None:
            events.append(arp_event)

        arp_churn_event = self._observe_arp_identity_churn(packet, ts_monotonic)
        if arp_churn_event is not None:
            events.append(arp_churn_event)

        ndp_event = self._observe_ndp_packet(packet, ts_monotonic)
        if ndp_event is not None:
            events.append(ndp_event)

        ndp_churn_event = self._observe_ndp_identity_churn(packet, ts_monotonic)
        if ndp_churn_event is not None:
            events.append(ndp_churn_event)

        if self.wifi_l2_supported:
            deauth_event = self._observe_wifi_deauth_packet(packet, ts_monotonic)
            if deauth_event is not None:
                events.append(deauth_event)
            wifi_event = self._observe_wifi_packet(packet, ts_monotonic)
            if wifi_event is not None:
                events.append(wifi_event)
        return self._record_events(events)

    def load_persisted_events(self, events: Iterable[dict[str, Any]]) -> None:
        """Load persisted events into the bounded in-memory buffer."""
        for event in events:
            if isinstance(event, dict):
                self.security_events.append(event)

    def drain_startup_events(self) -> list[dict[str, Any]]:
        """Return and persist any startup capability warnings."""
        return self._record_events(self._drain_startup_events())

    def snapshot_events(self) -> list[dict[str, Any]]:
        """Return the current bounded event window."""
        return list(self.security_events)

    def _advance_attempt_window(
        self,
        state_map: dict[str, _WifiAttemptState],
        key: str,
        ts_monotonic: float,
        window_seconds: int,
    ) -> _WifiAttemptState:
        state = state_map.get(key)
        if state is None:
            state = _WifiAttemptState(attempts=deque(), last_monotonic=ts_monotonic)
            state_map[key] = state
        elif ts_monotonic < state.last_monotonic:
            state.attempts.clear()
        state.last_monotonic = ts_monotonic

        cutoff = ts_monotonic - window_seconds
        while state.attempts and state.attempts[0] < cutoff:
            state.attempts.popleft()
        state.attempts.append(ts_monotonic)
        return state

    def _should_emit_alert(self, alert_key: str, ts_monotonic: float, window_seconds: int) -> bool:
        last_alert = self._last_alert_at.get(alert_key)
        if last_alert is not None and (ts_monotonic - last_alert) < window_seconds:
            return False
        self._last_alert_at[alert_key] = ts_monotonic
        return True

    def _observe_arp_packet(self, packet: Any, ts_monotonic: float) -> dict[str, Any] | None:
        claim = self._extract_arp_claim(packet)
        if claim is None:
            return None
        ip_text, mac_text = claim
        return self._observe_claim_conflict(
            ip_text=ip_text,
            mac_text=mac_text,
            ts_monotonic=ts_monotonic,
            alert_key_prefix="arp",
            event_type="arp_spoofing_suspected",
            attack_id=ATTACK_ID_ARP_SPOOFING,
            evidence="The same IPv4 address was claimed by different MAC addresses within a short window",
        )

    def _observe_ndp_packet(self, packet: Any, ts_monotonic: float) -> dict[str, Any] | None:
        claim = self._extract_ndp_claim(packet)
        if claim is None:
            return None
        ip_text, mac_text = claim
        return self._observe_claim_conflict(
            ip_text=ip_text,
            mac_text=mac_text,
            ts_monotonic=ts_monotonic,
            alert_key_prefix="ndp",
            event_type="ndp_spoofing_suspected",
            attack_id=ATTACK_ID_NDP_SPOOFING,
            evidence="The same IPv6 address was claimed by different MAC addresses within a short window",
        )

    def _observe_wifi_packet(self, packet: Any, ts_monotonic: float) -> dict[str, Any] | None:
        if Dot11 is None or not packet.haslayer(Dot11):
            return None

        dot11 = packet[Dot11]
        source_mac = getattr(dot11, "addr2", None)
        if not source_mac:
            return None
        source_mac = source_mac.lower()

        if self.authorized_macs and source_mac in self.authorized_macs:
            return None

        if Dot11AssoResp is not None and packet.haslayer(Dot11AssoResp):
            response = packet[Dot11AssoResp]
            destination_mac = getattr(dot11, "addr1", None)
            if destination_mac and getattr(response, "status", 1) == 0:
                self.wifi_attempts_by_mac.pop(destination_mac.lower(), None)
            return None

        if not self._is_wifi_attempt_packet(packet):
            return None

        state = self._advance_attempt_window(
            self.wifi_attempts_by_mac,
            source_mac,
            ts_monotonic,
            self.wifi_window_seconds,
        )

        if len(state.attempts) <= self.wifi_bruteforce_threshold:
            return None
        if not self._should_emit_alert(source_mac, ts_monotonic, self.wifi_window_seconds):
            return None
        return {
            "type": "wifi_bruteforce_suspected",
            "attack_id": ATTACK_ID_WIFI_BRUTEFORCE,
            "mac": source_mac,
            "count": len(state.attempts),
            "window_seconds": self.wifi_window_seconds,
            "timestamp": self._wall_time(),
            "ts_monotonic": round(ts_monotonic, 3),
            "evidence": (
                "Repeated 802.11 authentication/association attempts without a normal completion signal. "
                "Note: In passive mode, successful responses might be missed, potentially causing false positives."
            ),
        }

    def _observe_wifi_deauth_packet(self, packet: Any, ts_monotonic: float) -> dict[str, Any] | None:
        if Dot11 is None or Dot11Deauth is None or not packet.haslayer(Dot11) or not packet.haslayer(Dot11Deauth):
            return None

        global_state = self._advance_attempt_window(
            {"global": self.global_deauth_state},
            "global",
            ts_monotonic,
            WIFI_DEAUTH_WINDOW_SECONDS,
        )
        self.global_deauth_state = global_state
        if len(global_state.attempts) > (WIFI_DEAUTH_THRESHOLD * 5):
            alert_key = "wifi_deauth:global"
            if self._should_emit_alert(alert_key, ts_monotonic, WIFI_DEAUTH_WINDOW_SECONDS):
                return {
                    "type": "wifi_deauth_flood_suspected",
                    "attack_id": ATTACK_ID_WIFI_DEAUTH_FLOOD,
                    "mac": "Multiple/Spoofed",
                    "count": len(global_state.attempts),
                    "window_seconds": WIFI_DEAUTH_WINDOW_SECONDS,
                    "timestamp": self._wall_time(),
                    "ts_monotonic": round(ts_monotonic, 3),
                    "evidence": "A massive number of 802.11 deauthentication frames were observed across the network",
                }

        source_mac = getattr(packet[Dot11], "addr2", None)
        if not source_mac:
            return None
        source_mac = str(source_mac).lower()

        if self.authorized_macs and source_mac in self.authorized_macs:
            return None

        state = self._advance_attempt_window(
            self.wifi_deauth_by_mac,
            source_mac,
            ts_monotonic,
            WIFI_DEAUTH_WINDOW_SECONDS,
        )

        if len(state.attempts) <= WIFI_DEAUTH_THRESHOLD:
            return None

        alert_key = f"wifi_deauth:{source_mac}"
        if not self._should_emit_alert(alert_key, ts_monotonic, WIFI_DEAUTH_WINDOW_SECONDS):
            return None
        return {
            "type": "wifi_deauth_flood_suspected",
            "attack_id": ATTACK_ID_WIFI_DEAUTH_FLOOD,
            "mac": source_mac,
            "count": len(state.attempts),
            "window_seconds": WIFI_DEAUTH_WINDOW_SECONDS,
            "timestamp": self._wall_time(),
            "ts_monotonic": round(ts_monotonic, 3),
            "evidence": "Repeated 802.11 deauthentication frames were observed from the same transmitter",
        }

    def _observe_arp_identity_churn(self, packet: Any, ts_monotonic: float) -> dict[str, Any] | None:
        claim = self._extract_arp_claim(packet)
        if claim is None:
            return None
        ip_text, mac_text = claim
        return self._observe_identity_churn(
            ip_text=ip_text,
            mac_text=mac_text,
            ts_monotonic=ts_monotonic,
            alert_key_prefix="arp_churn",
            event_type="arp_identity_churn_suspected",
            attack_id=ATTACK_ID_ARP_IDENTITY_CHURN,
            evidence="The same IPv4 address was claimed by multiple different MAC addresses over time",
        )

    def _observe_ndp_identity_churn(self, packet: Any, ts_monotonic: float) -> dict[str, Any] | None:
        claim = self._extract_ndp_claim(packet)
        if claim is None:
            return None
        ip_text, mac_text = claim
        return self._observe_identity_churn(
            ip_text=ip_text,
            mac_text=mac_text,
            ts_monotonic=ts_monotonic,
            alert_key_prefix="ndp_churn",
            event_type="ndp_identity_churn_suspected",
            attack_id=ATTACK_ID_NDP_IDENTITY_CHURN,
            evidence="The same IPv6 address was claimed by multiple different MAC addresses over time",
        )

    def _extract_arp_claim(self, packet: Any) -> tuple[str, str] | None:
        if ARP is None or not packet.haslayer(ARP):
            return None
        arp_layer = packet[ARP]
        ip_text = getattr(arp_layer, "psrc", None)
        mac_text = getattr(arp_layer, "hwsrc", None)
        if not ip_text or not mac_text:
            return None
        return str(ip_text), str(mac_text).lower()

    def _extract_ndp_claim(self, packet: Any) -> tuple[str, str] | None:
        if IPv6 is None or not packet.haslayer(ICMPv6ND_NA):
            return None
        na_layer = packet[ICMPv6ND_NA]
        ip_text = getattr(na_layer, "tgt", None)
        if not ip_text or not na_layer.haslayer(ICMPv6NDOptSrcLLAddr):
            return None
        mac_text = getattr(na_layer[ICMPv6NDOptSrcLLAddr], "lladdr", None)
        if not mac_text:
            return None
        return str(ip_text), str(mac_text).lower()

    def _observe_claim_conflict(
        self,
        *,
        ip_text: str,
        mac_text: str,
        ts_monotonic: float,
        alert_key_prefix: str,
        event_type: str,
        attack_id: str,
        evidence: str,
    ) -> dict[str, Any] | None:
        claim = self.arp_claims_by_ip.get(ip_text)
        if claim is not None and ts_monotonic < claim.last_monotonic:
            self.arp_claims_by_ip.pop(ip_text, None)
            claim = None

        if claim is not None:
            if (ts_monotonic - claim.last_monotonic) > ARP_CONFLICT_WINDOW_SECONDS:
                self.arp_claims_by_ip[ip_text] = _ArpClaimState(mac=mac_text, last_monotonic=ts_monotonic)
                return None
            if claim.mac != mac_text:
                self.arp_claims_by_ip[ip_text] = _ArpClaimState(mac=mac_text, last_monotonic=ts_monotonic)
                if not self._should_emit_alert(
                    f"{alert_key_prefix}:{ip_text}",
                    ts_monotonic,
                    ARP_CONFLICT_WINDOW_SECONDS,
                ):
                    return None
                return {
                    "type": event_type,
                    "attack_id": attack_id,
                    "ip": ip_text,
                    "mac": mac_text,
                    "previous_mac": claim.mac,
                    "window_seconds": ARP_CONFLICT_WINDOW_SECONDS,
                    "timestamp": self._wall_time(),
                    "ts_monotonic": round(ts_monotonic, 3),
                    "evidence": evidence,
                }

        self.arp_claims_by_ip[ip_text] = _ArpClaimState(mac=mac_text, last_monotonic=ts_monotonic)
        return None

    def _observe_identity_churn(
        self,
        *,
        ip_text: str,
        mac_text: str,
        ts_monotonic: float,
        alert_key_prefix: str,
        event_type: str,
        attack_id: str,
        evidence: str,
    ) -> dict[str, Any] | None:
        history = self.arp_history_by_ip[ip_text]
        if history and ts_monotonic < history[-1].ts_monotonic:
            history.clear()
        cutoff = ts_monotonic - ARP_CHURN_WINDOW_SECONDS
        while history and history[0].ts_monotonic < cutoff:
            history.popleft()
        history.append(_ArpHistoryEntry(mac=mac_text, ts_monotonic=ts_monotonic))

        distinct_macs = sorted({entry.mac for entry in history})
        if len(distinct_macs) < ARP_CHURN_MAC_THRESHOLD:
            return None
        if not self._should_emit_alert(
            f"{alert_key_prefix}:{ip_text}",
            ts_monotonic,
            ARP_CHURN_WINDOW_SECONDS,
        ):
            return None
        return {
            "type": event_type,
            "attack_id": attack_id,
            "ip": ip_text,
            "count": len(distinct_macs),
            "macs": distinct_macs,
            "window_seconds": ARP_CHURN_WINDOW_SECONDS,
            "timestamp": self._wall_time(),
            "ts_monotonic": round(ts_monotonic, 3),
            "evidence": evidence,
        }

    @staticmethod
    def _is_wifi_attempt_packet(packet: Any) -> bool:
        return (
            (Dot11Auth is not None and packet.haslayer(Dot11Auth))
            or (Dot11AssoReq is not None and packet.haslayer(Dot11AssoReq))
        )

    def _record_events(self, events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for event in events:
            self.security_events.append(event)
        return events

    def _drain_startup_events(self) -> list[dict[str, Any]]:
        events = list(self._startup_events)
        self._startup_events.clear()
        return events

    @staticmethod
    def _wall_time() -> str:
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


__all__ = [
    "ATTACK_ID_ARP_IDENTITY_CHURN",
    "ATTACK_ID_ARP_SPOOFING",
    "ATTACK_ID_NDP_IDENTITY_CHURN",
    "ATTACK_ID_NDP_SPOOFING",
    "ATTACK_ID_THREAT_INTEL_HIT",
    "ATTACK_ID_WIFI_BRUTEFORCE",
    "ATTACK_ID_WIFI_DEAUTH_FLOOD",
    "ATTACK_ID_WIFI_L2_DISABLED",
    "DEFAULT_ALERTS_PATH",
    "DeviceSecurityAssessment",
    "NetworkSecurityManager",
    "RiskEngine",
    "SecurityMonitor",
    "ServiceInferenceEngine",
]
