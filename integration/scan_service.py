"""Background scan helpers used by the GUI."""

from __future__ import annotations

import ipaddress
import logging
import os
import re
import shutil
import socket
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

try:
    import fcntl
    import struct
except ImportError:  # pragma: no cover - Windows fallback
    fcntl = None
    struct = None

from scapy.all import ARP, Ether, conf, get_if_addr, srp

from core.packet_sniffer import PacketSniffer
from core.flow_security_monitor import FlowSecurityMonitor
from integrations.nvd_client import NVDClient
from utils.config import NVDConfig


DEFAULT_SCAN_TIMEOUT_SECONDS = 12
ACTIVE_SCAN_TIMEOUT_SECONDS = 2
ACTIVE_SCAN_MAX_TARGETS = 4
ACTIVE_SCAN_MAX_HOSTS = 256
ACTIVE_SCAN_BATCH_SIZE = 32
SERVICE_DISCOVERY_TIMEOUT_SECONDS = 1.5
ACTIVE_SCAN_CIDRS_ENV = "NETWORK_GUARDIAN_SCAN_CIDRS"
SIOCGIFADDR = 0x8915
SIOCGIFNETMASK = 0x891B
VIRTUAL_INTERFACE_PREFIXES = (
    "lo",
    "docker",
    "br-",
    "veth",
    "vboxnet",
    "vmnet",
    "utun",
    "awdl",
    "llw",
    "bridge",
    "tap",
    "tun",
)
MACOS_ARP_ENTRY_RE = re.compile(
    r"\((?P<ip>\d+\.\d+\.\d+\.\d+)\)\s+at\s+(?P<mac>(?:[0-9a-f]{1,2}:){5}[0-9a-f]{1,2})\s+on\s+(?P<iface>\S+)",
    re.IGNORECASE,
)
LINUX_IP_NEIGH_RE = re.compile(
    r"(?P<ip>\d+\.\d+\.\d+\.\d+)\s+dev\s+(?P<iface>\S+)\s+lladdr\s+(?P<mac>(?:[0-9a-f]{1,2}:){5}[0-9a-f]{1,2})",
    re.IGNORECASE,
)
MACOS_NDP_ENTRY_RE = re.compile(
    r"(?P<ip>[0-9a-f:]+(?:%\S+)?)\s+(?P<mac>(?:[0-9a-f]{1,2}:){5}[0-9a-f]{1,2})\s+(?P<iface>\S+)",
    re.IGNORECASE,
)
LINUX_IP6_NEIGH_RE = re.compile(
    r"(?P<ip>[0-9a-f:]+(?:%\S+)?)\s+dev\s+(?P<iface>\S+)\s+lladdr\s+(?P<mac>(?:[0-9a-f]{1,2}:){5}[0-9a-f]{1,2})",
    re.IGNORECASE,
)
ARP_SCAN_LINE_RE = re.compile(
    r"^(?P<ip>\d+\.\d+\.\d+\.\d+)\s+(?P<mac>(?:[0-9a-f]{2}:){5}[0-9a-f]{2})(?:\s+(?P<manufacturer>.+))?$",
    re.IGNORECASE,
)
ARP_SCAN_BINARY_CANDIDATES = (
    "/opt/homebrew/bin/arp-scan",
    "/usr/local/bin/arp-scan",
    "/usr/bin/arp-scan",
)


@dataclass(frozen=True)
class ScanTarget:
    """One bounded active-discovery target."""

    cidr: str
    interface_name: str | None = None
    local_ip: str | None = None


def run_snapshot_scan(
    root_dir: Path,
    *,
    scan_timeout_seconds: int = DEFAULT_SCAN_TIMEOUT_SECONDS,
) -> tuple[dict, int, int]:
    """Run one bounded passive-plus-active scan and persist a fresh dashboard snapshot."""
    monitor = FlowSecurityMonitor(
        nvd_client=NVDClient(NVDConfig(cache_path=root_dir / "nvd_cache.json")),
        alerts_path=root_dir / "network_alerts.json",
    )
    sniffer = PacketSniffer(sniff_timeout=scan_timeout_seconds)
    packet_count = 0
    observed_internal_ips: set[str] = set()

    for metadata in sniffer.sniff():
        monitor.analyze_flow(
            {
                "timestamp": metadata.timestamp,
                "src_ip": metadata.src_ip,
                "dst_ip": metadata.dst_ip,
                "src_port": metadata.src_port,
                "dst_port": metadata.dst_port,
                "protocol": metadata.protocol,
                "size": metadata.size,
                "src_mac": metadata.src_mac,
                "dst_mac": metadata.dst_mac,
                "dns_query": metadata.dns_query,
                "service_hint": metadata.service_hint,
                "discovery_source": "passive_observation",
            }
        )
        for ip_text in (metadata.src_ip, metadata.dst_ip):
            if _is_private_ipv4(ip_text):
                observed_internal_ips.add(ip_text)
        packet_count += 1

    discovered_devices = _run_active_discovery(observed_internal_ips)
    discovery_timestamp = time.time()
    for device in discovered_devices:
        monitor.analyze_flow(
            {
                "device_ip": device["device_ip"],
                "mac_address": device["mac_address"],
                "timestamp": discovery_timestamp,
                "source_list": list(device.get("source_list", [])),
                "discovery_source": str(device.get("discovery_source", "")) or None,
                "manufacturer": device.get("manufacturer"),
                "hostname": device.get("hostname"),
            }
        )

    return monitor.generate_report(), packet_count, len(discovered_devices)


def _run_active_discovery(observed_internal_ips: set[str]) -> list[dict[str, str]]:
    """Run bounded LAN discovery using ARP plus the local neighbor cache."""
    discoveries: dict[tuple[str, str | None], dict[str, str | list[str]]] = {}
    scan_targets = _scan_target_specs(observed_internal_ips)
    for scan_target in scan_targets:
        srp_kwargs: dict[str, object] = {
            "timeout": ACTIVE_SCAN_TIMEOUT_SECONDS,
            "verbose": False,
        }
        if scan_target.interface_name:
            srp_kwargs["iface"] = scan_target.interface_name
        for batch in _scan_target_batches(scan_target.cidr):
            answered, _unanswered = srp(
                Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=batch),
                **srp_kwargs,
            )
            for _sent, received in answered:
                if not received.haslayer(ARP):
                    continue
                arp_layer = received[ARP]
                ip_text = getattr(arp_layer, "psrc", None)
                mac_text = getattr(arp_layer, "hwsrc", None)
                _record_discovery(
                    discoveries,
                    device_ip=ip_text,
                    mac_address=mac_text,
                    discovery_source="active_arp",
                )

    for discovery in _load_neighbor_cache_discoveries(scan_targets):
        _record_discovery(
            discoveries,
            device_ip=discovery["device_ip"],
            mac_address=discovery["mac_address"],
            discovery_source=str(discovery.get("discovery_source", "")) or "neighbor_cache",
        )

    for discovery in _load_arp_scan_discoveries(scan_targets):
        _record_discovery(
            discoveries,
            device_ip=discovery["device_ip"],
            mac_address=discovery["mac_address"],
            discovery_source=str(discovery.get("discovery_source", "")) or "active_arp_scan",
            manufacturer=(
                str(discovery.get("manufacturer"))
                if isinstance(discovery.get("manufacturer"), str)
                else None
            ),
        )

    for discovery in _load_service_discoveries(scan_targets):
        _record_discovery(
            discoveries,
            device_ip=discovery["device_ip"],
            mac_address=discovery.get("mac_address"),
            discovery_source=str(discovery.get("discovery_source", "")) or "service_discovery",
            hostname=(
                str(discovery.get("hostname"))
                if isinstance(discovery.get("hostname"), str)
                else None
            ),
        )

    discovery_list = list(discoveries.values())
    _enrich_discovery_hostnames(discovery_list)
    return discovery_list


def _scan_targets(observed_internal_ips: set[str]) -> list[str]:
    return [scan_target.cidr for scan_target in _scan_target_specs(observed_internal_ips)]


def _scan_target_specs(observed_internal_ips: set[str]) -> list[ScanTarget]:
    configured = os.environ.get(ACTIVE_SCAN_CIDRS_ENV, "").strip()
    if configured:
        targets = [ScanTarget(cidr=item.strip()) for item in configured.split(",") if _is_valid_cidr(item.strip())]
        return targets[:ACTIVE_SCAN_MAX_TARGETS]

    interface_targets = _local_interface_targets()
    if interface_targets:
        return interface_targets[:ACTIVE_SCAN_MAX_TARGETS]

    inferred: list[ScanTarget] = []
    seen: set[str] = set()

    local_ip = _local_ipv4()
    if local_ip is not None:
        cidr = _fallback_cidr(local_ip)
        if cidr not in seen:
            seen.add(cidr)
            inferred.append(ScanTarget(cidr=cidr))

    for ip_text in sorted(observed_internal_ips):
        cidr = _fallback_cidr(ip_text)
        if cidr not in seen:
            seen.add(cidr)
            inferred.append(ScanTarget(cidr=cidr))

    for cidr in _route_cidrs():
        if cidr not in seen:
            seen.add(cidr)
            inferred.append(ScanTarget(cidr=cidr))

    return inferred[:ACTIVE_SCAN_MAX_TARGETS]


def _scan_target_batches(cidr: str) -> list[list[str]]:
    network = ipaddress.ip_network(cidr, strict=False)
    if not isinstance(network, ipaddress.IPv4Network):
        return []
    hosts: list[str] = []
    for host in network.hosts():
        hosts.append(str(host))
        if len(hosts) >= ACTIVE_SCAN_MAX_HOSTS:
            break
    return [hosts[index : index + ACTIVE_SCAN_BATCH_SIZE] for index in range(0, len(hosts), ACTIVE_SCAN_BATCH_SIZE)]


def _route_cidrs() -> list[str]:
    cidrs: list[str] = []
    seen: set[str] = set()
    for route in getattr(conf.route, "routes", []):
        if len(route) < 5:
            continue
        network_int, netmask_int, _gateway, _iface, address = route[:5]
        if not isinstance(address, str) or not address or address == "0.0.0.0":
            continue
        try:
            network_address = str(ipaddress.IPv4Address(network_int))
            netmask = str(ipaddress.IPv4Address(netmask_int))
            network = ipaddress.IPv4Network((network_address, netmask), strict=False)
        except (ipaddress.AddressValueError, ValueError):
            continue
        if network.is_loopback or network.is_link_local or not network.is_private:
            continue
        if network.prefixlen >= 31:
            cidr = _fallback_cidr(address)
            if cidr not in seen:
                seen.add(cidr)
                cidrs.append(cidr)
            continue
        cidr = str(network)
        if cidr not in seen:
            seen.add(cidr)
            cidrs.append(cidr)
    return cidrs


def _local_ipv4() -> str | None:
    try:
        local_ip = get_if_addr(conf.iface)
    except Exception:
        return None
    return local_ip if _is_private_ipv4(local_ip) else None


def _fallback_cidr(ip_text: str) -> str:
    return str(ipaddress.ip_network(f"{ip_text}/24", strict=False))


def _is_valid_cidr(cidr: str) -> bool:
    try:
        network = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False
    return isinstance(network, ipaddress.IPv4Network) and network.is_private and network.prefixlen <= 30


def _is_private_ipv4(ip_text: object) -> bool:
    if not isinstance(ip_text, str) or not ip_text:
        return False
    try:
        ip_obj = ipaddress.ip_address(ip_text)
    except ValueError:
        return False
    return isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj.is_private


def _record_discovery(
    discoveries: dict[tuple[str, str | None], dict[str, str | list[str]]],
    *,
    device_ip: object,
    mac_address: object,
    discovery_source: str,
    manufacturer: str | None = None,
    hostname: str | None = None,
) -> None:
    if not _is_discoverable_ip(device_ip):
        return
    normalized_mac = _normalize_mac(mac_address)
    normalized_ip = _normalize_ip_text(device_ip)
    if normalized_ip is None:
        return
    key = (normalized_ip, normalized_mac)
    existing = discoveries.get(key)
    if existing is None:
        discoveries[key] = {
            "device_ip": normalized_ip,
            "mac_address": normalized_mac or "Unknown",
            "source_list": [discovery_source],
            "discovery_source": discovery_source,
        }
        if isinstance(manufacturer, str) and manufacturer and manufacturer.lower() != "unknown":
            discoveries[key]["manufacturer"] = manufacturer
        normalized_hostname = _normalize_hostname(hostname)
        if normalized_hostname:
            discoveries[key]["hostname"] = normalized_hostname
        return

    source_list = existing.setdefault("source_list", [])
    if isinstance(source_list, list) and discovery_source not in source_list:
        source_list.append(discovery_source)
    if isinstance(manufacturer, str) and manufacturer and manufacturer.lower() != "unknown" and not existing.get("manufacturer"):
        existing["manufacturer"] = manufacturer
    normalized_hostname = _normalize_hostname(hostname)
    if normalized_hostname and not existing.get("hostname"):
        existing["hostname"] = normalized_hostname


def _normalize_mac(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    normalized = value.strip().lower()
    if normalized.count(":") != 5:
        return None
    return normalized


def _normalize_ip_text(value: object) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    stripped = value.split("%", 1)[0].strip().lower()
    if not stripped:
        return None
    try:
        return str(ipaddress.ip_address(stripped))
    except ValueError:
        return None


def _normalize_hostname(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    normalized = value.strip().rstrip(".")
    if not normalized or normalized.lower() == "unknown":
        return None
    try:
        ipaddress.ip_address(normalized)
    except ValueError:
        return normalized
    return None


def _local_interface_targets() -> list[ScanTarget]:
    if fcntl is None or struct is None or not hasattr(socket, "if_nameindex"):
        return []

    targets: list[ScanTarget] = []
    seen: set[str] = set()
    for _index, ifname in socket.if_nameindex():
        if _is_virtual_interface_name(ifname):
            continue
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                ifreq = struct.pack("256s", ifname.encode("utf-8")[:15])
                ip_bytes = fcntl.ioctl(sock.fileno(), SIOCGIFADDR, ifreq)[20:24]
                mask_bytes = fcntl.ioctl(sock.fileno(), SIOCGIFNETMASK, ifreq)[20:24]
        except OSError:
            continue

        ip_text = socket.inet_ntoa(ip_bytes)
        mask_text = socket.inet_ntoa(mask_bytes)
        try:
            network = ipaddress.ip_network(f"{ip_text}/{mask_text}", strict=False)
        except ValueError:
            continue
        if not isinstance(network, ipaddress.IPv4Network) or not network.is_private:
            continue

        cidr = str(network)
        if cidr in seen:
            continue
        seen.add(cidr)
        targets.append(ScanTarget(cidr=cidr, interface_name=ifname, local_ip=ip_text))
    return targets


def _is_virtual_interface_name(ifname: str) -> bool:
    normalized = ifname.strip().lower()
    return any(normalized.startswith(prefix) for prefix in VIRTUAL_INTERFACE_PREFIXES)


def _load_service_discoveries(scan_targets: list[ScanTarget]) -> list[dict[str, str]]:
    """Probe common home-network multicast services to surface otherwise quiet devices."""
    discoveries: dict[tuple[str, str | None], dict[str, str | list[str]]] = {}
    local_ips = [
        scan_target.local_ip
        for scan_target in scan_targets
        if isinstance(scan_target.local_ip, str) and scan_target.local_ip
    ]
    if not local_ips:
        fallback_ip = _local_ipv4()
        if fallback_ip:
            local_ips = [fallback_ip]

    for local_ip in local_ips or [None]:
        for responder_ip in _probe_ssdp(local_ip=local_ip):
            _record_discovery(discoveries, device_ip=responder_ip, mac_address=None, discovery_source="active_ssdp")
        for responder_ip in _probe_mdns(local_ip=local_ip):
            _record_discovery(discoveries, device_ip=responder_ip, mac_address=None, discovery_source="active_mdns")
    return list(discoveries.values())


def _enrich_discovery_hostnames(discoveries: list[dict[str, str | list[str]]]) -> None:
    """Best-effort reverse-DNS hostname enrichment for active discoveries."""
    hostname_cache: dict[str, str | None] = {}
    for discovery in discoveries:
        device_ip = discovery.get("device_ip")
        if not isinstance(device_ip, str) or not device_ip or discovery.get("hostname"):
            continue
        if device_ip not in hostname_cache:
            hostname_cache[device_ip] = _reverse_lookup_hostname(device_ip)
        hostname = hostname_cache[device_ip]
        if hostname:
            discovery["hostname"] = hostname


def _reverse_lookup_hostname(ip_text: str) -> str | None:
    """Resolve one IP address to a hostname using best-effort reverse lookup."""
    normalized_ip = _normalize_ip_text(ip_text)
    if normalized_ip is None:
        return None
    try:
        hostname, aliases, _addresses = socket.gethostbyaddr(normalized_ip)
    except (OSError, socket.herror, socket.gaierror):
        return None

    candidates: list[str] = []
    normalized_hostname = _normalize_hostname(hostname)
    if normalized_hostname:
        candidates.append(normalized_hostname)
    candidates.extend(
        alias
        for alias in aliases
        if _normalize_hostname(alias) is not None
    )
    return next(
        (candidate for candidate in candidates if candidate.lower() != normalized_ip.lower()),
        None,
    )


def _load_arp_scan_discoveries(scan_targets: list[ScanTarget]) -> list[dict[str, str]]:
    """Run optional arp-scan if available to improve LAN host visibility."""
    arp_scan_binary = _resolve_arp_scan_binary()
    if not arp_scan_binary:
        return []

    discoveries: dict[tuple[str, str | None], dict[str, str | list[str]]] = {}
    for scan_target in scan_targets:
        results = _run_arp_scan_commands(arp_scan_binary, scan_target)
        stdout = next(
            (
                result.stdout
                for result in results
                if result.returncode == 0 and result.stdout.strip()
            ),
            "",
        )
        if not stdout:
            continue
        for discovery in _parse_arp_scan_output(stdout):
            _record_discovery(
                discoveries,
                device_ip=discovery["device_ip"],
                mac_address=discovery["mac_address"],
                discovery_source="active_arp_scan",
                manufacturer=discovery.get("manufacturer"),
            )
    return list(discoveries.values())


def _resolve_arp_scan_binary() -> str | None:
    binary = shutil.which("arp-scan")
    if binary:
        return binary
    for candidate in ARP_SCAN_BINARY_CANDIDATES:
        if Path(candidate).is_file():
            return candidate
    return None


def _run_arp_scan_commands(arp_scan_binary: str, scan_target: ScanTarget) -> list[subprocess.CompletedProcess[str]]:
    commands: list[list[str]] = []
    if scan_target.interface_name:
        commands.append(
            [
                arp_scan_binary,
                "--plain",
                "--interface",
                scan_target.interface_name,
                scan_target.cidr,
            ]
        )
    commands.append([arp_scan_binary, "--plain", scan_target.cidr])

    results: list[subprocess.CompletedProcess[str]] = []
    seen_commands: set[tuple[str, ...]] = set()
    for command in commands:
        command_key = tuple(command)
        if command_key in seen_commands:
            continue
        seen_commands.add(command_key)
        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                check=False,
            )
        except OSError:
            continue
        results.append(result)
        if result.returncode == 0 and result.stdout.strip():
            break
    return results


def _probe_ssdp(*, local_ip: str | None) -> list[str]:
    payload = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        "MAN: \"ssdp:discover\"\r\n"
        "MX: 1\r\n"
        "ST: ssdp:all\r\n\r\n"
    ).encode("ascii")
    return _probe_udp_multicast(
        multicast_ip="239.255.255.250",
        port=1900,
        payload=payload,
        local_ip=local_ip,
    )


def _probe_mdns(*, local_ip: str | None) -> list[str]:
    qname = b"".join(
        bytes((len(label),)) + label.encode("ascii")
        for label in ("_services", "_dns-sd", "_udp", "local")
    ) + b"\x00"
    payload = b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00" + qname + b"\x00\x0c\x00\x01"
    return _probe_udp_multicast(
        multicast_ip="224.0.0.251",
        port=5353,
        payload=payload,
        local_ip=local_ip,
    )


def _probe_udp_multicast(
    *,
    multicast_ip: str,
    port: int,
    payload: bytes,
    local_ip: str | None,
) -> list[str]:
    """Send one best-effort multicast probe and collect responder IPs."""
    responses: set[str] = set()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP) as sock:
            sock.settimeout(SERVICE_DISCOVERY_TIMEOUT_SECONDS)
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
            if local_ip:
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local_ip))
            sock.sendto(payload, (multicast_ip, port))
            while True:
                try:
                    _data, address = sock.recvfrom(4096)
                except TimeoutError:
                    break
                except OSError:
                    break
                if not address:
                    continue
                responder_ip = _normalize_ip_text(address[0])
                if responder_ip is not None and _is_discoverable_ip(responder_ip):
                    responses.add(responder_ip)
    except OSError:
        return []
    return sorted(responses)


def _parse_arp_scan_output(output: str) -> list[dict[str, str]]:
    discoveries: list[dict[str, str]] = []
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        match = ARP_SCAN_LINE_RE.match(stripped)
        if match is None:
            continue
        discoveries.append(
            {
                "device_ip": match.group("ip"),
                "mac_address": match.group("mac").lower(),
                "discovery_source": "active_arp_scan",
                "manufacturer": (match.group("manufacturer") or "").strip() or "Unknown",
            }
        )
    return discoveries


def _load_neighbor_cache_discoveries(scan_targets: list[ScanTarget]) -> list[dict[str, str]]:
    discoveries: dict[tuple[str, str], dict[str, str | list[str]]] = {}
    networks = _scan_target_networks(scan_targets)
    expected_interfaces = {item.interface_name for item in scan_targets if item.interface_name}

    for command in (["arp", "-an"], ["ip", "neigh"], ["ndp", "-an"], ["ip", "-6", "neigh"]):
        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                check=False,
            )
        except OSError:
            continue
        if result.returncode != 0 or not result.stdout.strip():
            continue
        for discovery in _parse_neighbor_cache_output(result.stdout):
            if not _matches_scan_targets(
                device_ip=discovery["device_ip"],
                interface_name=discovery["interface_name"],
                networks=networks,
                expected_interfaces=expected_interfaces,
            ):
                continue
            _record_discovery(
                discoveries,
                device_ip=discovery["device_ip"],
                mac_address=discovery["mac_address"],
                discovery_source=discovery["discovery_source"],
            )
    return list(discoveries.values())


def _scan_target_networks(scan_targets: list[ScanTarget]) -> list[ipaddress.IPv4Network]:
    networks: list[ipaddress.IPv4Network] = []
    for scan_target in scan_targets:
        try:
            network = ipaddress.ip_network(scan_target.cidr, strict=False)
        except ValueError:
            continue
        if isinstance(network, ipaddress.IPv4Network):
            networks.append(network)
    return networks


def _parse_neighbor_cache_output(output: str) -> list[dict[str, str]]:
    discoveries: list[dict[str, str]] = []
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        match = MACOS_ARP_ENTRY_RE.search(stripped)
        discovery_source = "neighbor_arp_cache"
        if match is None:
            match = LINUX_IP_NEIGH_RE.search(stripped)
        if match is None:
            match = MACOS_NDP_ENTRY_RE.search(stripped)
            discovery_source = "neighbor_ndp_cache"
        if match is None:
            match = LINUX_IP6_NEIGH_RE.search(stripped)
            discovery_source = "neighbor_ndp_cache"
        if match is None:
            continue
        discoveries.append(
            {
                "device_ip": match.group("ip").split("%", 1)[0],
                "mac_address": match.group("mac").lower(),
                "interface_name": match.group("iface"),
                "discovery_source": discovery_source,
            }
        )
    return discoveries


def _matches_scan_targets(
    *,
    device_ip: str,
    interface_name: str,
    networks: list[ipaddress.IPv4Network],
    expected_interfaces: set[str],
) -> bool:
    if _is_virtual_interface_name(interface_name):
        return False
    try:
        ip_obj = ipaddress.ip_address(device_ip)
    except ValueError:
        return False
    if isinstance(ip_obj, ipaddress.IPv4Address):
        if not ip_obj.is_private:
            return False
        if networks and not any(ip_obj in network for network in networks):
            return False
    elif not (ip_obj.is_private or ip_obj.is_link_local):
        return False
    if expected_interfaces and interface_name not in expected_interfaces:
        return False
    return True


def _is_discoverable_ip(value: object) -> bool:
    normalized_ip = _normalize_ip_text(value)
    if normalized_ip is None:
        return False
    try:
        parsed_ip = ipaddress.ip_address(normalized_ip)
    except ValueError:
        return False
    if isinstance(parsed_ip, ipaddress.IPv4Address):
        return parsed_ip.is_private
    return parsed_ip.is_private or parsed_ip.is_link_local
