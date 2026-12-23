"""Device profile integration, event filtering and cooldowns using only local objects."""

from __future__ import annotations

from types import SimpleNamespace

from scapy.all import ARP, Ether, IP, IPv6
from scapy.layers.dot11 import Dot11, Dot11AssoResp, Dot11Auth, Dot11Deauth
from scapy.layers.inet6 import ICMPv6ND_NA, ICMPv6NDOptSrcLLAddr

from core import packet_processor
from core.device_tracker import DeviceTracker
from core.flow_processor import FlowProcessor
from core.packet_processor import PacketProcessor
from security_monitor import NetworkSecurityManager

MAC = "02:00:00:00:00:01"
OTHER = "02:00:00:00:00:02"
LOCAL = "192.168.1.4"


def test_packet_ingestion_handles_missing_and_transient_addresses(monkeypatch):
    tracker = DeviceTracker()
    processor = PacketProcessor(tracker)
    clock = SimpleNamespace(monotonic=lambda: 10, time=lambda: 10)
    monkeypatch.setattr(packet_processor, "time", clock)
    assert processor.process_packet(None) == []
    assert (
        processor.process_packet(ARP(psrc="0.0.0.0", hwsrc="ff:ff:ff:ff:ff:ff")) == []
    )
    assert not tracker.get_all_profiles()
    assert processor.process_packet(Ether(src=MAC) / IP(src=LOCAL)) == []
    assert tracker.get_profile_by_ip(LOCAL).macs == {MAC}
    assert processor.process_packet(ARP(psrc=LOCAL, hwsrc=MAC)) == []
    assert LOCAL in processor._ip_mac_claims
    clock.monotonic = lambda: 7200
    assert (
        processor.process_packet(
            IPv6(src="fd00::1") / ICMPv6NDOptSrcLLAddr(lladdr=OTHER)
        )
        == []
    )
    assert tracker.get_profile_by_ip("fd00::1").macs == {OTHER}
    assert LOCAL not in processor._ip_mac_claims


def test_wifi_processor_expires_old_samples_and_ignores_authorized_devices():
    processor = PacketProcessor(DeviceTracker(), authorized_macs=[MAC])
    assert not processor._detect_deauth_flood(Dot11(addr2=MAC) / Dot11Deauth(), 1)
    assert MAC not in processor._deauth_counts
    message = Dot11(addr2=OTHER) / Dot11Deauth()
    for timestamp in (1, 2, 90):
        assert not processor._detect_deauth_flood(message, timestamp)
    assert list(processor._global_deauth_count) == [90]
    assert list(processor._deauth_counts[OTHER]) == [90]


def test_startup_warning_emitted_once_and_event_buffer_bounded():
    monitor = NetworkSecurityManager(enable_wifi_l2_detection=True, event_limit=2)
    (notice,) = monitor.observe_packet(IP(), ts_monotonic=1)
    assert notice["type"] == "wifi_l2_detection_disabled"
    assert not monitor.observe_packet(IP(), ts_monotonic=2)
    monitor.load_persisted_events([None, {"seq": 1}, {"seq": 2}])
    assert monitor.snapshot_events() == [{"seq": 1}, {"seq": 2}]


def test_successful_association_resets_history_and_respects_clock_changes():
    monitor = NetworkSecurityManager(
        enable_wifi_l2_detection=True,
        capture_ready=True,
        authorized_macs=[OTHER],
        wifi_bruteforce_threshold=1,
        wifi_window_seconds=10,
    )
    request = Dot11(addr2=MAC) / Dot11Auth()
    response = Dot11(addr2="02:00:00:00:00:03", addr1=MAC) / Dot11AssoResp(status=0)
    for ts in (50, 5, 16):
        assert monitor.observe_packet(request, ts_monotonic=ts) == []
    assert not monitor.observe_packet(response, ts_monotonic=17)
    assert MAC not in monitor.wifi_attempts_by_mac
    assert not monitor.observe_packet(request, ts_monotonic=18)
    assert monitor.observe_packet(request, ts_monotonic=19)[0]["count"] == 2
    assert not monitor.observe_packet(request, ts_monotonic=20)
    for sample in (
        IP(),
        Dot11(addr2=OTHER) / Dot11Auth(),
        Dot11(addr2=OTHER) / Dot11Deauth(),
        Dot11(addr2=None) / Dot11Deauth(),
    ):
        assert not monitor.observe_packet(sample, ts_monotonic=21)


def test_wifi_events_are_deduplicated_per_source_and_globally(monkeypatch):
    monkeypatch.setattr("security_monitor.WIFI_DEAUTH_THRESHOLD", 1)
    monitor = NetworkSecurityManager(enable_wifi_l2_detection=True, capture_ready=True)
    event = Dot11(addr2=MAC) / Dot11Deauth()
    alerts = [
        alert
        for i in range(8)
        for alert in monitor.observe_packet(event, ts_monotonic=i)
    ]
    assert [item["count"] for item in alerts] == [2, 6]


def test_ipv6_history_does_not_join_separate_observation_windows():
    monitor = NetworkSecurityManager()
    address = "fd00::42"
    base = IPv6(src=address) / ICMPv6ND_NA(tgt=address)
    assert not monitor.observe_packet(base, ts_monotonic=0)
    events = []
    for ts, mac in [
        (10, MAC),
        (1, OTHER),
        (900, MAC),
        (901, OTHER),
        (902, "02:00:00:00:00:03"),
        (903, MAC),
    ]:
        observed = base / ICMPv6NDOptSrcLLAddr(lladdr=mac)
        events.extend(monitor.observe_packet(observed, ts_monotonic=ts))
    assert [entry["type"] for entry in events] == [
        "ndp_spoofing_suspected",
        "ndp_identity_churn_suspected",
    ]
    assert events[1]["count"] == 3


def test_offline_profile_enrichment_skips_missing_addresses_and_normalizes_rows():
    tracker = DeviceTracker()
    quiet = tracker.get_or_create_device(mac=MAC)
    profile = tracker.get_or_create_device(ip=LOCAL)
    profile.open_ports = {
        443: None,
        9999: {"version": None},
        9998: {"service": None, "version": None},
    }
    processor = FlowProcessor(
        tracker,
        nvd_client=SimpleNamespace(lookup=lambda term: []),
        threat_intel_client=SimpleNamespace(is_malicious=lambda ip: False),
        active_scanner=SimpleNamespace(
            identify_service=lambda ip, port: "Demo/1" if port == 9999 else None
        ),
    )
    assert not processor.process_flow({})
    assert not processor.process_flow({"src_ip": LOCAL, "dst_ip": "unknown"})
    processor.enrich_profiles()
    assert not quiet.open_ports
    assert profile.open_ports[443]["service"] == "https"
    assert profile.open_ports[9999] == {"service": "demo", "version": "Demo/1"}
    assert profile.open_ports[9998] == {"service": None, "version": None}
    assert processor._build_lookup_terms(53, {}) == ["dns"]
    assert processor._lookup_cves([" "]) == []


def test_outbound_flow_does_not_advertise_remote_port_locally():
    tracker = DeviceTracker()
    processor = FlowProcessor(
        tracker,
        nvd_client=None,
        threat_intel_client=SimpleNamespace(is_malicious=lambda ip: False),
        active_scanner=None,
    )
    assert not processor.process_flow(
        {"src_ip": LOCAL, "dst_ip": "8.8.8.8", "dst_port": 443}
    )
    assert not tracker.get_profile_by_ip(LOCAL).open_ports


def test_claim_conflict_carries_ip_and_both_mac_addresses(monkeypatch):
    processor = PacketProcessor(DeviceTracker())
    monkeypatch.setattr(
        packet_processor,
        "time",
        SimpleNamespace(monotonic=lambda: 100, time=lambda: 100),
    )
    assert not processor.process_packet(ARP(psrc=LOCAL, hwsrc=MAC))
    (alert,) = processor.process_packet(ARP(psrc=LOCAL, hwsrc=OTHER))
    assert (alert["ip"], alert["original_mac"], alert["conflicting_mac"]) == (
        LOCAL,
        MAC,
        OTHER,
    )
