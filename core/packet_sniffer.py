"""Packet capture and metadata extraction."""

from __future__ import annotations

from typing import Iterable, Iterator, Optional
import time
import queue
import threading

from scapy.all import DNS, DNSQR, Ether, IP, IPv6, TCP, UDP, Packet, sniff

from core.base import AbstractPacketSource
from models.entities import PacketMetadata


class PacketSniffer(AbstractPacketSource):
    """Scapy-backed metadata sniffer using callback-based processing."""

    def __init__(self, *, packet_filter: str = "arp or ip or ip6", sniff_timeout: int = 30) -> None:
        self.packet_filter = packet_filter
        self.sniff_timeout = sniff_timeout
        self._queue: queue.Queue[PacketMetadata] = queue.Queue(maxsize=10000)
        self._stop_event = threading.Event()

    def sniff(self) -> Iterable[PacketMetadata]:
        """Sniff packets for a specific timeout and return the collected metadata."""
        captured_metadata: list[PacketMetadata] = []

        def callback(packet: Packet):
            metadata = self.extract_metadata(packet)
            if metadata:
                captured_metadata.append(metadata)

        sniff(
            store=False,
            timeout=self.sniff_timeout,
            filter=self.packet_filter,
            prn=callback,
        )
        return captured_metadata

    def stream(self) -> Iterator[PacketMetadata]:
        """Stream metadata indefinitely or until sniff_timeout (if set)."""
        def packet_callback(packet: Packet):
            metadata = self.extract_metadata(packet)
            if metadata:
                try:
                    self._queue.put(metadata, block=False)
                except queue.Full:
                    pass # Drop metadata if queue is full

        errors: list[Exception] = []

        def capture() -> None:
            try:
                sniff(store=False, filter=self.packet_filter, timeout=self.sniff_timeout,
                      prn=packet_callback, stop_filter=lambda _: self._stop_event.is_set())
            except Exception as exc:
                errors.append(exc)

        worker = threading.Thread(target=capture, daemon=True)
        worker.start()
        try:
            while not self._stop_event.is_set() and (worker.is_alive() or not self._queue.empty()):
                try:
                    yield self._queue.get(timeout=0.1)
                except queue.Empty:
                    continue
            if errors:
                raise errors[0]
        finally:
            self.stop()
            worker.join(timeout=0.2)

    def stop(self):
        """Stop the streaming sniffer."""
        self._stop_event.set()

    def extract_metadata(self, packet: Packet) -> Optional[PacketMetadata]:
        src_ip = self._extract_ip(packet, source=True)
        dst_ip = self._extract_ip(packet, source=False)
        src_port, dst_port = self._extract_ports(packet)
        dns_query, dns_response_code = self._extract_dns_metadata(packet)
        protocol = self._extract_protocol(packet)
        if not any((src_ip, dst_ip, dns_query)):
            return None
        return PacketMetadata(
            timestamp=time.time(),
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol=protocol,
            size=self._packet_size(packet),
            src_mac=self._extract_mac(packet, source=True),
            dst_mac=self._extract_mac(packet, source=False),
            dns_query=dns_query,
            dns_response_code=dns_response_code,
            service_hint=self._service_hint(dst_port),
        )

    @staticmethod
    def _extract_ip(packet: Packet, *, source: bool) -> Optional[str]:
        if packet.haslayer(IP):
            return str(packet[IP].src if source else packet[IP].dst)
        if packet.haslayer(IPv6):
            return str(packet[IPv6].src if source else packet[IPv6].dst)
        return None

    @staticmethod
    def _extract_mac(packet: Packet, *, source: bool) -> Optional[str]:
        if not packet.haslayer(Ether):
            return None
        return str(packet[Ether].src if source else packet[Ether].dst)

    @staticmethod
    def _extract_ports(packet: Packet) -> tuple[Optional[int], Optional[int]]:
        if packet.haslayer(TCP):
            return int(packet[TCP].sport), int(packet[TCP].dport)
        if packet.haslayer(UDP):
            return int(packet[UDP].sport), int(packet[UDP].dport)
        return None, None

    @staticmethod
    def _extract_protocol(packet: Packet) -> str:
        if packet.haslayer(TCP):
            return "TCP"
        if packet.haslayer(UDP):
            return "UDP"
        if packet.haslayer(IP):
            return "IP"
        if packet.haslayer(IPv6):
            return "IPv6"
        return "OTHER"

    @staticmethod
    def _extract_dns_metadata(packet: Packet) -> tuple[Optional[str], Optional[int]]:
        if not packet.haslayer(DNS):
            return None, None
        dns_layer = packet[DNS]
        query = PacketSniffer._extract_dns_query_question(dns_layer)
        qname = None
        if isinstance(query, DNSQR):
            raw = getattr(query, "qname", None)
            if isinstance(raw, bytes):
                qname = raw.decode(errors="ignore").rstrip(".")
            elif isinstance(raw, str):
                qname = raw.rstrip(".")
        return qname or None, int(getattr(dns_layer, "rcode", 0))

    @staticmethod
    def _extract_dns_query_question(dns_layer: DNS) -> Optional[DNSQR]:
        query = dns_layer.getlayer(DNSQR)
        if isinstance(query, DNSQR):
            return query
        fallback = dns_layer.fields.get("qd")
        if isinstance(fallback, DNSQR):
            return fallback
        if isinstance(fallback, (list, tuple)):
            for item in fallback:
                if isinstance(item, DNSQR):
                    return item
        return None

    @staticmethod
    def _packet_size(packet: Packet) -> int:
        wirelen = getattr(packet, "wirelen", None)
        if isinstance(wirelen, int) and wirelen > 0:
            return wirelen
        return len(packet)

    @staticmethod
    def _service_hint(port: Optional[int]) -> Optional[str]:
        if port == 53:
            return "dns"
        if port == 80:
            return "http"
        if port == 443:
            return "https"
        if port == 445:
            return "smb"
        if port == 22:
            return "ssh"
        if port == 3389:
            return "rdp"
        return None
