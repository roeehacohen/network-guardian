#!/usr/bin/env python3
"""Device identity tracking with compatibility for legacy and advanced flows."""

from __future__ import annotations

import ipaddress
import logging
import time
import uuid
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, Optional

from models.entities import DeviceSnapshot, PacketMetadata


@dataclass
class DeviceProfile:
    """Stable device identity used by the legacy dashboard and action pipeline."""

    uid: str = field(default_factory=lambda: f"device-{uuid.uuid4()}")
    macs: set[str] = field(default_factory=set)
    ips: set[str] = field(default_factory=set)
    hostnames: set[str] = field(default_factory=set)
    open_ports: dict[int, dict[str, Optional[str]]] = field(default_factory=dict)
    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    is_quarantined: bool = False

    def update(self, packet_info: Mapping[str, Any]) -> None:
        """Update the identity profile from generic packet or flow metadata."""
        timestamp = packet_info.get("timestamp")
        if isinstance(timestamp, (int, float)):
            self.last_seen = float(timestamp)
        else:
            self.last_seen = time.time()

        mac = packet_info.get("mac")
        if isinstance(mac, str) and mac:
            self.macs.add(mac.lower())

        ip = packet_info.get("ip")
        if isinstance(ip, str) and ip:
            self.ips.add(ip)

        hostname = packet_info.get("hostname")
        if isinstance(hostname, str) and hostname:
            self.hostnames.add(hostname)

    def get_primary_identifier(self) -> str:
        """Return the most stable human-readable identifier available."""
        if self.hostnames:
            return sorted(self.hostnames)[0]
        if self.ips:
            return sorted(self.ips)[0]
        if self.macs:
            return sorted(self.macs)[0]
        return self.uid

    def to_dict(self) -> dict[str, Any]:
        """Serialize the profile for simple JSON APIs."""
        return {
            "uid": self.uid,
            "primary_identifier": self.get_primary_identifier(),
            "ips": sorted(self.ips),
            "macs": sorted(self.macs),
            "hostnames": sorted(self.hostnames),
            "open_ports": self.open_ports,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "is_quarantined": self.is_quarantined,
        }


@dataclass
class TrackedDevice:
    """Behavioral state consumed by the advanced analyzer pipeline."""

    snapshot: DeviceSnapshot
    packets: list[PacketMetadata] = field(default_factory=list)
    destination_timestamps: dict[str, list[float]] = field(default_factory=dict)
    dns_failures: list[float] = field(default_factory=list)


class DeviceTracker:
    """Track stable device identities and per-device packet history."""

    PORT_SERVICE_HINTS: dict[int, str] = {
        22: "ssh",
        53: "dns",
        80: "http",
        443: "https",
        445: "smb",
        3389: "rdp",
    }

    def __init__(
        self,
        internal_networks: Iterable[str] = (),
        logger: Optional[logging.Logger] = None,
    ) -> None:
        self.logger = logger or logging.getLogger(__name__)
        self.internal_networks = self._parse_networks(internal_networks)
        self.devices_by_uid: dict[str, DeviceProfile] = {}
        self._tracked_by_uid: dict[str, TrackedDevice] = {}
        self._uid_by_mac: dict[str, str] = {}
        self._uid_by_ip: dict[str, str] = {}

    def update(self, metadata: PacketMetadata | Mapping[str, Any]) -> None:
        """Ingest normalized packet metadata for advanced behavior analysis."""
        packet = self._coerce_packet_metadata(metadata)
        device_ip, device_mac = self._select_device_identity(packet)
        if not device_ip:
            self.logger.debug("Skipping packet without a usable device IP: %s", packet)
            return

        profile = self.get_or_create_device(mac=device_mac, ip=device_ip)
        tracked = self._tracked_by_uid[profile.uid]
        snapshot = tracked.snapshot

        if snapshot.ip != device_ip:
            snapshot.ip = device_ip
        if device_mac and snapshot.mac is None:
            snapshot.mac = device_mac

        if snapshot.first_seen == 0.0:
            snapshot.first_seen = packet.timestamp
        else:
            snapshot.first_seen = min(snapshot.first_seen, packet.timestamp)
        snapshot.last_seen = max(snapshot.last_seen, packet.timestamp)
        snapshot.total_traffic_bytes += packet.size
        snapshot.connection_count += 1
        snapshot.is_new = len(tracked.packets) == 0

        service = packet.service_hint or self._infer_service(packet)
        if service:
            snapshot.services.add(service)

        if packet.dns_query:
            snapshot.dns_queries.append(packet.dns_query)
        if packet.dns_response_code not in (None, 0):
            tracked.dns_failures.append(packet.timestamp)

        destination_ip = packet.dst_ip if device_ip == packet.src_ip else packet.src_ip
        if destination_ip:
            tracked.destination_timestamps.setdefault(destination_ip, []).append(packet.timestamp)
        tracked.packets.append(packet)

        profile.last_seen = max(profile.last_seen, packet.timestamp)

    def snapshots(self) -> list[TrackedDevice]:
        """Return tracked devices for the advanced analysis pipeline."""
        return list(self._tracked_by_uid.values())

    def get_tracked_device(self, ip: str) -> TrackedDevice:
        """Return the tracked device state for one IP address."""
        uid = self._uid_by_ip[ip]
        return self._tracked_by_uid[uid]

    def get_or_create_device(
        self,
        mac: Optional[str] = None,
        ip: Optional[str] = None,
        hostname: Optional[str] = None,
    ) -> DeviceProfile:
        """Find or create a stable profile without blindly merging conflicting identities."""
        normalized_mac = mac.lower() if isinstance(mac, str) and mac else None
        normalized_ip = ip if isinstance(ip, str) and ip else None

        mac_uid = self._uid_by_mac.get(normalized_mac) if normalized_mac else None
        ip_uid = self._uid_by_ip.get(normalized_ip) if normalized_ip else None
        found_uid = mac_uid or ip_uid

        if normalized_mac and normalized_ip:
            if mac_uid and ip_uid and mac_uid != ip_uid:
                if self._profiles_can_merge(mac_uid, ip_uid):
                    self.logger.info("Merging device profiles for MAC %s and IP %s", normalized_mac, normalized_ip)
                    found_uid = self._merge_profiles(mac_uid, ip_uid).uid
                else:
                    self.logger.info(
                        "Keeping conflicting device profiles separate for MAC %s and IP %s",
                        normalized_mac,
                        normalized_ip,
                    )
                    found_uid = mac_uid
                    self._detach_ip_from_profile(normalized_ip, ip_uid)
            elif ip_uid and not mac_uid and self._profile_has_conflicting_mac(ip_uid, normalized_mac):
                self.logger.info(
                    "Rebinding IP %s from conflicting profile %s to new MAC %s",
                    normalized_ip,
                    ip_uid,
                    normalized_mac,
                )
                self._detach_ip_from_profile(normalized_ip, ip_uid)
                found_uid = None

        if found_uid:
            profile = self.devices_by_uid[found_uid]
        else:
            self.logger.info("Creating new device profile for MAC:%s, IP:%s", normalized_mac, normalized_ip)
            profile = DeviceProfile()
            self.devices_by_uid[profile.uid] = profile
            self._tracked_by_uid[profile.uid] = TrackedDevice(
                snapshot=DeviceSnapshot(ip=normalized_ip or "unknown", mac=normalized_mac)
            )

        if normalized_mac:
            profile.macs.add(normalized_mac)
            self._uid_by_mac[normalized_mac] = profile.uid
            if self._tracked_by_uid[profile.uid].snapshot.mac is None:
                self._tracked_by_uid[profile.uid].snapshot.mac = normalized_mac

        if normalized_ip:
            profile.ips.add(normalized_ip)
            self._uid_by_ip[normalized_ip] = profile.uid
            if self._tracked_by_uid[profile.uid].snapshot.ip == "unknown":
                self._tracked_by_uid[profile.uid].snapshot.ip = normalized_ip

        if hostname:
            profile.hostnames.add(hostname)

        profile.last_seen = time.time()
        return profile

    def _profiles_can_merge(self, primary_uid: str, secondary_uid: str) -> bool:
        """Return whether two profiles are compatible enough to merge."""
        primary = self.devices_by_uid[primary_uid]
        secondary = self.devices_by_uid[secondary_uid]
        if primary.macs and secondary.macs and primary.macs.isdisjoint(secondary.macs):
            return False
        return True

    def _profile_has_conflicting_mac(self, uid: str, normalized_mac: str) -> bool:
        """Return whether a profile already has a different stable MAC identity."""
        profile = self.devices_by_uid[uid]
        return bool(profile.macs and normalized_mac not in profile.macs)

    def _detach_ip_from_profile(self, normalized_ip: str, uid: str) -> None:
        """Remove an IP alias from a stale profile before rebinding it elsewhere."""
        profile = self.devices_by_uid.get(uid)
        if profile is not None:
            profile.ips.discard(normalized_ip)
        if self._uid_by_ip.get(normalized_ip) == uid:
            del self._uid_by_ip[normalized_ip]

    def _merge_profiles(self, uid1: str, uid2: str) -> DeviceProfile:
        """Merge two profiles and their tracked histories into one."""
        profile1 = self.devices_by_uid[uid1]
        profile2 = self.devices_by_uid[uid2]
        tracked1 = self._tracked_by_uid[uid1]
        tracked2 = self._tracked_by_uid[uid2]

        base_profile, other_profile = (
            (profile1, profile2) if profile1.first_seen <= profile2.first_seen else (profile2, profile1)
        )
        base_tracked, other_tracked = (
            (tracked1, tracked2) if base_profile.uid == profile1.uid else (tracked2, tracked1)
        )

        base_profile.macs.update(other_profile.macs)
        base_profile.ips.update(other_profile.ips)
        base_profile.hostnames.update(other_profile.hostnames)
        base_profile.open_ports.update(other_profile.open_ports)
        base_profile.first_seen = min(base_profile.first_seen, other_profile.first_seen)
        base_profile.last_seen = max(base_profile.last_seen, other_profile.last_seen)
        base_profile.is_quarantined = base_profile.is_quarantined or other_profile.is_quarantined

        base_snapshot = base_tracked.snapshot
        other_snapshot = other_tracked.snapshot
        if base_snapshot.ip == "unknown" and other_snapshot.ip != "unknown":
            base_snapshot.ip = other_snapshot.ip
        if base_snapshot.mac is None and other_snapshot.mac is not None:
            base_snapshot.mac = other_snapshot.mac
        base_snapshot.total_traffic_bytes += other_snapshot.total_traffic_bytes
        base_snapshot.connection_count += other_snapshot.connection_count
        base_snapshot.services.update(other_snapshot.services)
        base_snapshot.dns_queries.extend(other_snapshot.dns_queries)
        if base_snapshot.first_seen == 0.0:
            base_snapshot.first_seen = other_snapshot.first_seen
        elif other_snapshot.first_seen:
            base_snapshot.first_seen = min(base_snapshot.first_seen, other_snapshot.first_seen)
        base_snapshot.last_seen = max(base_snapshot.last_seen, other_snapshot.last_seen)
        base_snapshot.is_new = base_snapshot.is_new and other_snapshot.is_new

        base_tracked.packets.extend(other_tracked.packets)
        base_tracked.packets.sort(key=lambda packet: packet.timestamp)
        base_tracked.dns_failures.extend(other_tracked.dns_failures)
        base_tracked.dns_failures.sort()
        for destination, timestamps in other_tracked.destination_timestamps.items():
            merged = base_tracked.destination_timestamps.setdefault(destination, [])
            merged.extend(timestamps)
            merged.sort()

        for merged_mac in base_profile.macs:
            self._uid_by_mac[merged_mac] = base_profile.uid
        for merged_ip in base_profile.ips:
            self._uid_by_ip[merged_ip] = base_profile.uid

        del self.devices_by_uid[other_profile.uid]
        del self._tracked_by_uid[other_profile.uid]
        self.logger.info("Merged profile %s into %s", other_profile.uid, base_profile.uid)
        return base_profile

    def get_profile_by_ip(self, ip: str) -> Optional[DeviceProfile]:
        """Return the legacy profile for one IP address, if present."""
        uid = self._uid_by_ip.get(ip)
        return self.devices_by_uid.get(uid) if uid else None

    def get_all_profiles(self) -> list[DeviceProfile]:
        """Return all legacy profiles."""
        return list(self.devices_by_uid.values())

    def _select_device_identity(self, packet: PacketMetadata) -> tuple[Optional[str], Optional[str]]:
        src_is_internal = self._is_internal_ip(packet.src_ip)
        dst_is_internal = self._is_internal_ip(packet.dst_ip)

        if src_is_internal or not dst_is_internal:
            return packet.src_ip, packet.src_mac.lower() if isinstance(packet.src_mac, str) else packet.src_mac
        return packet.dst_ip, packet.dst_mac.lower() if isinstance(packet.dst_mac, str) else packet.dst_mac

    def _is_internal_ip(self, ip_text: Optional[str]) -> bool:
        if not ip_text:
            return False
        try:
            parsed_ip = ipaddress.ip_address(ip_text)
        except ValueError:
            return False
        if self.internal_networks:
            return any(parsed_ip in network for network in self.internal_networks)
        return parsed_ip.is_private

    @classmethod
    def _infer_service(cls, packet: PacketMetadata) -> Optional[str]:
        for port in (packet.dst_port, packet.src_port):
            if isinstance(port, int) and port in cls.PORT_SERVICE_HINTS:
                return cls.PORT_SERVICE_HINTS[port]
        return None

    def _parse_networks(
        self,
        internal_networks: Iterable[str],
    ) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
        parsed = []
        for value in internal_networks:
            try:
                parsed.append(ipaddress.ip_network(value, strict=False))
            except ValueError:
                self.logger.warning("Ignoring invalid internal network: %s", value)
        return tuple(parsed)

    @staticmethod
    def _coerce_packet_metadata(metadata: PacketMetadata | Mapping[str, Any]) -> PacketMetadata:
        if isinstance(metadata, PacketMetadata):
            return metadata

        timestamp = metadata.get("timestamp")
        return PacketMetadata(
            timestamp=float(timestamp) if isinstance(timestamp, (int, float)) else time.time(),
            src_ip=metadata.get("src_ip") if isinstance(metadata.get("src_ip"), str) else None,
            dst_ip=metadata.get("dst_ip") if isinstance(metadata.get("dst_ip"), str) else None,
            src_port=metadata.get("src_port") if isinstance(metadata.get("src_port"), int) else None,
            dst_port=metadata.get("dst_port") if isinstance(metadata.get("dst_port"), int) else None,
            protocol=str(metadata.get("protocol", "OTHER")),
            size=int(metadata.get("size", 0) or 0),
            src_mac=metadata.get("src_mac") if isinstance(metadata.get("src_mac"), str) else None,
            dst_mac=metadata.get("dst_mac") if isinstance(metadata.get("dst_mac"), str) else None,
            dns_query=metadata.get("dns_query") if isinstance(metadata.get("dns_query"), str) else None,
            dns_response_code=(
                metadata.get("dns_response_code") if isinstance(metadata.get("dns_response_code"), int) else None
            ),
            service_hint=metadata.get("service_hint") if isinstance(metadata.get("service_hint"), str) else None,
        )
