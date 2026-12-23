"""Offline metadata aggregation, event windows and retention policies."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from scapy.all import DNS, DNSQR, IP, TCP, UDP

import sniffer_logic as legacy

NOW = 1_700_000_000
LOCAL = "192.168.1.99"
REMOTE = "8.8.8.8"
MB = 1024 * 1024


@pytest.fixture
def monitor(tmp_path, monkeypatch):
    monkeypatch.delenv(legacy.GEOIP_DB_ENV, raising=False)
    monkeypatch.delenv(legacy.ACTIVE_SCAN_ENV, raising=False)
    return legacy.NetworkGuardian(tmp_path / "state.json")


@pytest.mark.parametrize(
    ("mb", "elapsed", "level"),
    [
        (149, 0, None),
        (150, 0, "medium"),
        (500, 0, "high"),
        (500, 1200, None),
        (1000, 1200, "high"),
        (1500, 90000, None),
    ],
)
def test_upload_short_and_daily_thresholds(monitor, mb, elapsed, level):
    monitor._record_destination_upload(LOCAL, REMOTE, NOW, mb * MB)
    signal = monitor.detect_upload_anomaly(LOCAL, NOW + elapsed)
    if level is None:
        assert signal is None
    else:
        assert signal.level == level
        assert signal.stats["upload_24h_mb"] == mb
        assert signal.destinations == [REMOTE]


def test_repeated_signal_cooldown_and_escalation(monitor):
    monitor._record_destination_upload(LOCAL, REMOTE, NOW, 90 * MB)
    monitor._record_destination_upload(LOCAL, REMOTE, NOW, 60 * MB)
    monitor._evaluate_device_suspicion(LOCAL, NOW)
    monitor._evaluate_device_suspicion(LOCAL, NOW + 1)
    assert len(monitor.suspicion_alerts) == 1
    first = monitor.suspicion_alerts[0]
    assert first["severity"] == "medium"
    assert "150MB" in first["reason"]
    assert first["traffic_stats"]["upload_10min_mb"] == 150
    for index in range(300):
        monitor._record_dns_query(LOCAL, f"unit{index}.test", NOW)
    monitor._record_dns_query(LOCAL, "unit0.test", NOW)
    monitor._evaluate_device_suspicion(LOCAL, NOW + 2)
    second = monitor.suspicion_alerts[1]
    assert second["triggered_signals"] == ["abnormal_upload", "suspicious_dns"]
    assert second["score"] == 75 and second["severity"] == "high"
    assert second["traffic_stats"]["dns_unique_10min"] == 300
    assert monitor.detect_dns_anomaly(LOCAL, NOW + 601) is None
    assert monitor.global_dns_event_count == 0
    assert LOCAL not in monitor.device_dns_unique_counts


@pytest.mark.parametrize(
    ("count", "interval", "level"),
    [
        (19, 60, None),
        (20, 60, "medium"),
        (60, 60, "high"),
        (60, 30, None),
    ],
)
def test_periodicity_classifies_intervals_and_resets_on_clock_change(
    monitor, count, interval, level
):
    for index in range(count):
        monitor._record_contact_event(LOCAL, REMOTE, NOW + index * interval)
    last = NOW + (count - 1) * interval
    monitor._record_contact_event(LOCAL, REMOTE, last + 1)
    result = monitor.detect_beaconing(LOCAL, last + 1)
    if level is None:
        assert result is None
    else:
        assert result.level == level
        assert result.stats["beacon_count_1h"] == count
        assert result.stats["beacon_average_interval_sec"] == 60
        assert (
            monitor.generate_alert(LOCAL, level, 35, [result], last)["reason"]
            == result.reason
        )
    monitor._record_contact_event(LOCAL, REMOTE, NOW - 20)
    assert list(monitor.device_contact_events[LOCAL][REMOTE]) == [NOW - 20]


def test_expiration_removes_all_per_destination_state(monitor, monkeypatch):
    monkeypatch.setattr(legacy, "KNOWN_DESTINATION_LIMIT", 1)
    for index, dest in enumerate(["8.8.4.4", REMOTE]):
        monitor.update_device_traffic(IP(src=LOCAL, dst=dest), NOW + index)
    monitor._prune_destination_state_if_needed(NOW + 5)
    assert set(monitor.device_known_destinations[LOCAL]) == {REMOTE}
    later = NOW + 90_000
    monitor._record_contact_event(LOCAL, REMOTE, later)
    monitor._record_destination_upload(LOCAL, REMOTE, later, 42)
    assert list(monitor.device_contact_events[LOCAL][REMOTE]) == [later]
    assert monitor._get_upload_stats(LOCAL, 86400, later)["bytes"] == 42
    monitor._prune_destination_state_if_needed(later + 90_000)
    assert LOCAL not in monitor.device_contact_events
    assert LOCAL not in monitor.last_contact_event_at
    assert LOCAL not in monitor.device_destination_buckets
    monitor._prune_destination_state_if_needed(
        later + legacy.KNOWN_DESTINATION_TTL_SECONDS + 1
    )
    assert LOCAL not in monitor.device_known_destinations
    assert monitor.compute_device_score(LOCAL, later) == (0, [], [])


def test_allowlist_filters_new_destinations_and_queries(monitor, monkeypatch):
    monkeypatch.setattr(legacy, "TRUSTED_EXTERNAL_IPS", {REMOTE})
    monkeypatch.setattr(legacy, "TRUSTED_EXTERNAL_DOMAINS", {"example.test"})
    query = (
        IP(src=LOCAL, dst=REMOTE)
        / TCP(dport=53)
        / DNS(qd=DNSQR(qname="www.example.test"))
    )
    monitor.update_device_traffic(query, NOW)
    monitor._track_dns_query(query)
    assert monitor.dns_queries[-1]["domain"] == "www.example.test"
    assert monitor.global_dns_event_count == 0
    assert not monitor.device_destination_buckets
    assert not monitor.device_known_destinations


def test_ignored_dns_answers_and_incomplete_questions(monitor):
    for packet in (
        IP(src=LOCAL) / UDP(dport=53) / DNS(qr=1),
        IP(src=LOCAL) / DNS(),
        IP(src=REMOTE) / UDP(dport=53) / DNS(),
        IP(src=LOCAL) / UDP(dport=53) / DNS(qd=[]),
        IP(src=LOCAL) / UDP(dport=53) / DNS(qd=DNSQR(qname=".")),
    ):
        monitor._track_dns_query(packet)
    assert not monitor.dns_queries


@pytest.mark.parametrize("variant", ["single", "list", "duck", "duck_list"])
def test_dns_field_layouts(variant):
    question = (
        DNSQR(qname="item.test.")
        if "duck" not in variant
        else SimpleNamespace(qname="item.test.")
    )
    value = [None, question] if "list" in variant else question
    layer = SimpleNamespace(fields={"qd": value}, getlayer=lambda _: None)
    extracted = legacy.NetworkGuardian._extract_dns_query_question(layer)
    assert legacy.NetworkGuardian._extract_dns_name(extracted) == "item.test"
    assert legacy.NetworkGuardian._extract_dns_name(None) is None


def test_resolver_fallbacks_and_foreign_window(tmp_path, monkeypatch):
    path = tmp_path / "geo.db"
    monkeypatch.setenv(legacy.HOME_COUNTRY_ENV, "il")
    monkeypatch.setenv(legacy.GEOIP_DB_ENV, str(path))
    assert not legacy.GeoIPResolver().enabled
    path.touch()

    class Reader:
        closed = False

        def country(self, address):
            if address == "bad":
                raise ValueError
            country = {LOCAL: "il", REMOTE: "ca"}.get(address)
            return SimpleNamespace(country=SimpleNamespace(iso_code=country))

        def close(self):
            self.closed = True

    reader = Reader()
    monkeypatch.setattr(legacy.geoip2.database, "Reader", lambda _: reader)
    monitor = legacy.NetworkGuardian(tmp_path / "state.json")
    for address in ("bad", "unknown", LOCAL):
        assert monitor.geoip.resolve_out_of_country(address) is None
    packet = IP(src=LOCAL, dst=REMOTE)
    packet.wirelen = 30 * MB
    for timestamp in (NOW, NOW + 5, NOW + 6):
        monitor._track_out_of_country_bandwidth(packet, timestamp)
        monitor._track_bandwidth(packet, timestamp)
    assert len(monitor.out_of_country_alerts) == 1
    assert monitor.out_of_country_alerts[0]["bytes"] == 60 * MB
    assert monitor.out_of_country_alerts[0]["country_code"] == "CA"
    monitor._prune_destination_window(
        LOCAL, legacy.DestinationRecord(REMOTE, "CA"), NOW + 310
    )
    monitor._prune_bandwidth_window(LOCAL, NOW + 310)
    assert not monitor.destination_totals and not monitor.destination_windows
    assert not monitor.bandwidth_totals and not monitor.bandwidth_windows
    monitor.shutdown()
    assert reader.closed


def test_incomplete_packets_do_not_update_traffic(monitor):
    class Incomplete:
        def haslayer(self, layer):
            return layer in (IP, TCP)

        def __getitem__(self, layer):
            if layer is TCP:
                raise ValueError("short header")
            return SimpleNamespace(src=LOCAL, dst=REMOTE)

    packet = Incomplete()
    monitor.update_device_traffic(packet, NOW)
    monitor._track_bandwidth(packet, NOW)
    monitor.geoip.resolve_out_of_country = lambda _: "CA"
    monitor._track_out_of_country_bandwidth(packet, NOW)
    assert not monitor._is_dns_transport(packet)
    assert not monitor.bandwidth_totals and not monitor.destination_totals
    assert not monitor.device_known_destinations
    assert not monitor._is_monitored_internal_ip("bad")
    assert not monitor._is_monitored_internal_ip("127.0.0.1")
    monitor.handle_packet(object())
    assert "packet_processing" in monitor.last_error_logged_at
