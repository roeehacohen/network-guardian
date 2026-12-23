"""Metadata conversion and finite source lifecycle with in-memory packet samples."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, wait
from types import SimpleNamespace

import pytest
from scapy.all import DNS, DNSQR, IP, TCP, UDP, Ether, IPv6

from core import packet_sniffer
from core.device_tracker import DeviceTracker
from core.packet_processor import PacketProcessor
from core.packet_sniffer import PacketSniffer
from mock_data.mock_packets import MOCK_ARP_SPOOF_PACKET, MOCK_NORMAL_PACKET

LOCAL = "192.168.5.3"
PEER = "192.168.5.9"
MAC = "02:00:00:00:00:03"


def test_stream_returns_after_worker_finishes_with_no_more_frames(monkeypatch):
    def sample_source(*, prn, **kwargs):
        prn(IP(src=LOCAL, dst=PEER))

    monkeypatch.setattr(packet_sniffer, "sniff", sample_source)
    reader = PacketSniffer(sniff_timeout=1)
    with ThreadPoolExecutor(max_workers=1) as consumer:
        done = consumer.submit(list, reader.stream())
        try:
            assert wait([done], timeout=2).done, "stream blocked after source returned"
        finally:
            reader.stop()
        assert [row.src_ip for row in done.result()] == [LOCAL]


def test_stream_stops_and_propagates_source_errors(monkeypatch):
    def unavailable(**kwargs):
        raise PermissionError("simulated denial")

    monkeypatch.setattr(packet_sniffer, "sniff", unavailable)
    reader = PacketSniffer(sniff_timeout=1)
    with ThreadPoolExecutor(max_workers=1) as consumer:
        done = consumer.submit(list, reader.stream())
        try:
            assert wait([done], timeout=2).done, "stream blocked after source failed"
        finally:
            reader.stop()
        with pytest.raises(PermissionError, match="simulated denial"):
            done.result()


def test_metadata_conversion_keeps_dns_answer_and_discards_unusable_rows(monkeypatch):
    def fixture_source(*, prn, **kwargs):
        prn(Ether())
        packet = (
            Ether(src=MAC, dst="02:00:00:00:00:09")
            / IP(src=LOCAL, dst=PEER)
            / UDP(sport=53, dport=50001)
            / DNS(qr=1, rcode=3, qd=DNSQR(qname="demo.test."))
        )
        packet.wirelen = 126
        prn(packet)

    monkeypatch.setattr(packet_sniffer, "sniff", fixture_source)
    (row,) = PacketSniffer().sniff()
    assert (row.src_ip, row.dst_ip, row.src_mac, row.dst_mac) == (
        LOCAL,
        PEER,
        MAC,
        "02:00:00:00:00:09",
    )
    assert (row.dns_query, row.dns_response_code) == ("demo.test", 3)
    assert (row.protocol, row.src_port, row.dst_port, row.size) == (
        "UDP",
        53,
        50001,
        126,
    )


@pytest.mark.parametrize(
    ("port", "hint"),
    [
        (53, "dns"),
        (80, "http"),
        (443, "https"),
        (445, "smb"),
        (22, "ssh"),
        (3389, "rdp"),
        (50000, None),
    ],
)
def test_ipv6_transport_metadata_without_ethernet_header(port, hint):
    packet = IPv6(src="fd00::3", dst="fd00::9") / TCP(sport=51001, dport=port)
    row = PacketSniffer().extract_metadata(packet)
    assert (row.src_ip, row.dst_ip, row.protocol) == ("fd00::3", "fd00::9", "TCP")
    assert (row.src_port, row.dst_port, row.service_hint) == (51001, port, hint)
    assert row.src_mac is None and row.dst_mac is None
    assert row.size == 60


def test_ip_only_and_missing_dns_question():
    reader = PacketSniffer()
    assert (
        reader.extract_metadata(IPv6(src="fd00::1", dst="fd00::2")).protocol == "IPv6"
    )
    row = reader.extract_metadata(IP(src=LOCAL, dst=PEER) / DNS(qd=[]))
    assert row.protocol == "IP"
    assert row.dns_query is None and row.src_port is None


@pytest.mark.parametrize("use_list", [False, True])
def test_legacy_dns_fallback_when_layer_walk_returns_none(use_list):
    question = DNSQR(qname="demo.test")
    fallback = [None, question] if use_list else question
    layer = SimpleNamespace(fields={"qd": fallback}, getlayer=lambda _: None)
    assert PacketSniffer._extract_dns_query_question(layer) is question


def test_demo_packets_integrate_with_device_tracker():
    tracker = DeviceTracker()
    processor = PacketProcessor(tracker)
    for sample in (MOCK_NORMAL_PACKET, MOCK_ARP_SPOOF_PACKET):
        assert processor.process_packet(sample) == []
    assert tracker.get_profile_by_ip("192.168.1.101").macs == {"aa:bb:cc:dd:ee:ff"}
    assert tracker.get_profile_by_ip("192.168.1.1").macs == {"00:11:22:33:44:55"}


def test_explicit_stop_ends_idle_consumer(monkeypatch):
    from threading import Event

    released = Event()

    def idle(*, prn, stop_filter, **kwargs):
        prn(IP(src=LOCAL, dst=PEER))
        released.wait(2)
        if not stop_filter(None):
            raise AssertionError("stop not delivered")

    monkeypatch.setattr(packet_sniffer, "sniff", idle)
    reader = PacketSniffer()
    stream = reader.stream()
    assert next(stream).dst_ip == PEER
    reader.stop()
    released.set()
    assert list(stream) == []


def test_slow_consumer_gets_queued_row_when_buffer_fills(monkeypatch):
    from queue import Queue
    from threading import Event

    resume, finished = Event(), Event()
    reader = PacketSniffer()
    reader._queue = Queue(maxsize=1)

    def source(*, prn, **kwargs):
        prn(IP(src=LOCAL, dst=PEER))
        if resume.wait(2):
            prn(IP(src=PEER, dst=LOCAL))
            prn(IP(src=LOCAL, dst=PEER))
        finished.set()

    monkeypatch.setattr(packet_sniffer, "sniff", source)
    stream = reader.stream()
    try:
        assert next(stream).src_ip == LOCAL
        resume.set()
        assert finished.wait(2), "worker blocked on full queue"
        assert [row.src_ip for row in stream] == [PEER]
    finally:
        resume.set()
        stream.close()
