"""Offline persistence and identity tests for the standalone monitor."""

from __future__ import annotations

import json

import pytest
from scapy.all import ARP, BOOTP, DHCP, Ether, IP, IPv6

import sniffer_logic as legacy

MAC = "02:00:00:00:00:01"
LOCAL = "192.168.5.1"


@pytest.fixture(autouse=True)
def isolated_settings(monkeypatch):
    for key in (
        legacy.ACTIVE_SCAN_ENV,
        legacy.GEOIP_DB_ENV,
        legacy.WIFI_L2_DETECTION_ENV,
    ):
        monkeypatch.delenv(key, raising=False)


@pytest.fixture
def audit(tmp_path):
    return tmp_path / "audit.json"


def frame(number):
    return ARP(
        psrc=f"192.168.5.{number}", hwsrc=f"02:00:00:00:00:{number:02x}", pdst=LOCAL
    )


@pytest.mark.parametrize(
    "content",
    [
        [],
        {"dns_queries": [None]},
        {"bandwidth_alerts": ["bad"]},
        {"out_of_country_alerts": [1]},
        {"new_devices": None},
    ],
)
def test_invalid_audit_shape_does_not_break_startup(audit, content):
    audit.write_text(json.dumps(content))
    guardian = legacy.NetworkGuardian(audit)
    assert not guardian.known_devices
    assert not guardian.dns_queries
    assert not guardian.bandwidth_alerts
    assert not guardian.out_of_country_alerts


def test_changed_address_for_same_mac_updates_device_in_place(audit):
    guardian = legacy.NetworkGuardian(audit)
    guardian.handle_packet(frame(1))
    guardian.handle_packet(ARP(psrc="192.168.5.2", hwsrc=MAC, pdst=LOCAL))
    guardian.shutdown()
    devices = json.loads(audit.read_text())["new_devices"]
    assert [(d["mac"], d["ip"]) for d in devices] == [(MAC, "192.168.5.2")]


def test_restore_mixed_state_preserves_valid_rows_and_resets_counters(audit):
    device = dict(ip=LOCAL, mac=MAC, name="my-Printer", kind="Printer")
    totals = dict(ip=LOCAL, bytes=80, window_seconds=60)
    foreign = dict(**totals, destination_ip="192.0.2.1", country_code="CA")
    burst = dict(count=8, window_seconds=60, sample=[device])
    audit.write_text(
        json.dumps(
            dict(
                new_devices=[{}, device, device, 0],
                new_device_bursts=[burst, None],
                dns_queries=[dict(ip=LOCAL, domain="demo.test"), {}],
                bandwidth_alerts=[totals, {}],
                out_of_country_alerts=[foreign, {}],
                suspicion_alerts=[{"score": 80}, "bad"],
                security_events=[{"type": "notice"}, False],
            )
        )
    )
    guardian = legacy.NetworkGuardian(audit)
    assert not guardian.bandwidth_totals
    assert not guardian.destination_totals
    assert guardian.global_dns_event_count == 0
    guardian.shutdown()
    restored = json.loads(audit.read_text())
    assert restored["new_devices"] == [device]
    assert restored["new_device_bursts"] == [burst]
    assert restored["dns_queries"] == [dict(ip=LOCAL, domain="demo.test")]
    assert restored["bandwidth_alerts"] == [totals]
    assert restored["out_of_country_alerts"] == [foreign]
    assert restored["suspicion_alerts"] == [{"score": 80}]
    assert restored["security_events"] == [{"type": "notice"}]


def test_corrupt_state_has_backup_and_new_audit(audit):
    audit.write_text("{")
    guardian = legacy.NetworkGuardian(audit)
    backups = list(audit.parent.glob("audit.corrupt-*.json"))
    assert len(backups) == 1 and backups[0].read_text() == "{"
    assert json.loads(audit.read_text())["dns_queries"] == []
    guardian._report_error("audit_decode", ValueError("again"))
    assert set(guardian.last_error_logged_at) == {"audit_decode"}


def test_failed_save_keeps_previous_audit(audit, monkeypatch):
    guardian = legacy.NetworkGuardian(audit)
    previous = audit.read_bytes()

    def disk_full(*args):
        raise OSError("disk full")

    monkeypatch.setattr(legacy.os, "fsync", disk_full)
    guardian.handle_packet(frame(1))
    assert audit.read_bytes() == previous
    assert guardian._dirty
    assert not audit.with_suffix(".tmp").exists()


def test_burst_survives_flush_and_samples_are_bounded(audit):
    guardian = legacy.NetworkGuardian(audit)
    for index in range(1, 9):
        guardian.handle_packet(frame(index))
    active = guardian._serialize_new_device_bursts()
    assert len(active) == 1
    assert active[0]["count"] == 8
    assert len(active[0]["sample"]) == 5
    guardian._flush_new_device_window_if_needed(
        guardian.active_new_device_window.started_at + 60
    )
    guardian.shutdown()
    assert json.loads(audit.read_text())["new_device_bursts"] == active


def test_known_device_eviction_removes_mac_aliases(audit, monkeypatch):
    guardian = legacy.NetworkGuardian(audit)
    monkeypatch.setattr(legacy, "KNOWN_DEVICE_LIMIT", 1)
    guardian._track_device(frame(1), 100)
    guardian._track_device(frame(2), 200)
    guardian._prune_known_devices_if_needed(300)
    assert set(guardian.device_by_mac) == {"02:00:00:00:00:02"}
    guardian._prune_known_devices_if_needed(100_000)
    assert not guardian.device_by_mac
    assert not guardian.known_devices


def test_ipv4_replaces_ipv6_and_keeps_dhcp_metadata(audit):
    guardian = legacy.NetworkGuardian(audit)
    guardian.handle_packet(Ether(src=MAC) / IPv6(src="fd00::1", dst="fd00::2"))
    guardian._track_device_identity(
        Ether(src=MAC) / BOOTP(yiaddr="0.0.0.0") / DHCP(options=[])
    )
    guardian.handle_packet(frame(1))
    guardian._track_device_identity(
        Ether(src=MAC)
        / BOOTP(yiaddr=LOCAL)
        / DHCP(options=["pad", ("hostname", b" MY-iPad "), "end"])
    )
    guardian.handle_packet(Ether(src=MAC) / IPv6(src="fd00::1", dst="fd00::2"))
    expected = dict(ip=LOCAL, mac=MAC, name="MY-iPad", kind="iPad")
    assert list(guardian.new_devices) == [expected]
    assert guardian.active_new_device_window.samples == [expected]
    assert set(guardian.known_devices) == {legacy.DeviceRecord(LOCAL, MAC)}


def test_vendor_class_without_hostname_uses_packet_ip(audit):
    guardian = legacy.NetworkGuardian(audit)
    packet = (
        Ether(src=MAC)
        / IP(src=LOCAL)
        / BOOTP()
        / DHCP(options=[("vendor_class_id", b"Android"), ("param_req_list", [77])])
    )
    guardian._track_device_identity(packet)
    assert guardian.device_metadata[LOCAL].kind == "Android Device"
    assert guardian.device_metadata[LOCAL].mac == MAC
    guardian._track_device_identity(DHCP())
    assert "device_identity" in guardian.last_error_logged_at


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("A-iPhone", "iPhone"),
        ("Library iPad", "iPad"),
        ("MacBook", "MacBook"),
        ("iMac", "Mac"),
        ("apple-tv", "Apple TV"),
        ("IP Camera", "Camera"),
        ("Family TV", "Smart TV"),
        ("printer", "Printer"),
        ("NAS", "NAS"),
        ("desk", None),
    ],
)
def test_host_labels(name, expected):
    assert legacy.NetworkGuardian._infer_kind_from_name(name) == expected


@pytest.mark.parametrize(
    ("vendor", "options", "expected"),
    [
        ("iOS", [], "iPhone"),
        ("iPad", [], "iPad"),
        ("Android", None, "Android Device"),
        ("Apple", [], "Apple Device"),
        ("camera", None, "Camera"),
        ("Printer", [], "Printer"),
        (None, [77], "Mobile Device"),
        (None, [], None),
    ],
)
def test_dhcp_fallbacks(vendor, options, expected):
    assert legacy.NetworkGuardian._infer_kind_from_vendor(vendor, options) == expected


@pytest.mark.parametrize(
    ("value", "seconds"), [("bad", 300), ("42", 300), ("601", 601)]
)
def test_scan_interval_has_lower_bound(value, seconds, monkeypatch):
    monkeypatch.setenv(legacy.ACTIVE_SCAN_INTERVAL_ENV, value)
    assert legacy.NetworkGuardian._load_active_scan_interval() == seconds


@pytest.mark.parametrize("end", [KeyboardInterrupt, SystemExit])
def test_runner_flushes_pending_snapshot_on_stop(audit, monkeypatch, end):
    monkeypatch.setattr(legacy, "AUDIT_PATH", audit)
    monkeypatch.setattr(legacy, "ensure_root", lambda: None)
    monkeypatch.setattr(legacy.signal, "signal", lambda *args: None)
    monkeypatch.setenv(legacy.WIFI_L2_DETECTION_ENV, "yes")
    monkeypatch.setenv(legacy.WIFI_L2_INTERFACE_ENV, "simulated")
    samples = iter([OSError("offline"), frame(1), end(0)])

    def capture(**kwargs):
        sample = next(samples)
        if isinstance(sample, BaseException):
            raise sample
        kwargs["prn"](sample)

    monkeypatch.setattr(legacy, "sniff", capture)
    monkeypatch.setattr(legacy.time, "sleep", lambda _: None)
    with pytest.raises(SystemExit) as exc:
        legacy.main()
    assert exc.value.code == 0
    assert json.loads(audit.read_text())["new_devices"][0]["mac"] == MAC


def test_scheduling_coalesces_duplicate_ticks_and_recovers_from_offline_source(
    audit, monkeypatch
):
    """Exercise the scheduler against synthetic inventory. No packet I/O."""
    monkeypatch.setenv(legacy.ACTIVE_SCAN_CIDRS_ENV, "bad, 192.168.5.0/30, 10.0.0.0/30")
    monkeypatch.setenv(legacy.ACTIVE_SCAN_ENV, "yes")
    monkeypatch.setenv(legacy.ACTIVE_SCAN_DEBUG_ENV, "yes")
    monkeypatch.delenv(legacy.ACTIVE_SCAN_INTERVAL_ENV, raising=False)
    guardian = legacy.NetworkGuardian(audit)
    replies = iter([OSError("offline"), [IP(), frame(1), frame(2), frame(1)]])

    def offline(*args, **kwargs):
        sample = next(replies)
        if isinstance(sample, OSError):
            raise sample
        return [(None, item) for item in sample], []

    monkeypatch.setattr(legacy, "srp", offline)
    monkeypatch.setattr(legacy.time, "sleep", lambda _: None)
    guardian.maybe_active_scan(1000)
    guardian.maybe_active_scan(1001)
    assert guardian.last_active_scan_at == 1000
    assert "active_scan" in guardian.last_error_logged_at
    assert {record.ip for record in guardian.known_devices} == {LOCAL, "192.168.5.2"}
    assert len(guardian.new_devices) == 2
    assert not guardian._scan_target_batches("bad")
    assert not guardian._scan_target_batches("fd00::/64")


def test_invalid_interface_metadata_has_safe_local_fallback(audit, monkeypatch):
    """Use local stubs for all platform-specific interface operations."""
    from socket import inet_aton, inet_ntoa
    from types import SimpleNamespace
    from contextlib import nullcontext

    monkeypatch.delenv(legacy.ACTIVE_SCAN_CIDRS_ENV, raising=False)
    guardian = legacy.NetworkGuardian(audit)
    addresses = iter(
        ["bad", "192.168.5.2", "255.255.255.0", "192.168.5.1", "255.0.255.0"]
    )

    def ioctl(*args):
        address = next(addresses)
        if address == "bad":
            raise OSError("absent")
        return bytes(20) + inet_aton(address)

    sock = SimpleNamespace(
        AF_INET=2,
        SOCK_DGRAM=2,
        inet_ntoa=inet_ntoa,
        gethostname=lambda: "simulated",
        socket=lambda *args: nullcontext(SimpleNamespace(fileno=lambda: -1)),
        if_nameindex=lambda: [(1, "missing"), (2, "internal"), (3, "malformed")],
        gethostbyname_ex=lambda name: (name, [], ["bad", "192.168.5.3", "10.0.0.2"]),
    )
    monkeypatch.setattr(legacy, "socket", sock)
    monkeypatch.setattr(legacy, "fcntl", SimpleNamespace(ioctl=ioctl))
    assert guardian._get_active_scan_targets() == ["192.168.5.0/24"]
    sock.if_nameindex = lambda: []
    guardian._track_device(frame(1), 10)
    guardian._track_device(Ether(src="02:00:00:00:00:ab") / IPv6(src="fd00::1"), 11)
    assert set(guardian._get_active_scan_targets()) == {"192.168.5.0/24", "10.0.0.0/24"}
    assert guardian._infer_ipv4_scan_cidr("bad") is None

    def unavailable(name):
        raise OSError(name)

    sock.gethostbyname_ex = unavailable
    assert guardian._get_local_ipv4_candidates() == []


def test_empty_capture_shutdown_persists_disabled_wifi_warning(audit, monkeypatch):
    callbacks = {}
    monkeypatch.setattr(legacy, "AUDIT_PATH", audit)
    monkeypatch.setenv(legacy.WIFI_L2_DETECTION_ENV, "yes")
    monkeypatch.delenv(legacy.WIFI_L2_INTERFACE_ENV, raising=False)
    monkeypatch.setattr(legacy, "ensure_root", lambda: None)
    monkeypatch.setattr(legacy.signal, "signal", callbacks.__setitem__)

    def stop(**kwargs):
        callbacks[legacy.signal.SIGTERM](legacy.signal.SIGTERM, None)

    monkeypatch.setattr(legacy, "sniff", stop)
    with pytest.raises(SystemExit) as exc:
        legacy.main()
    assert exc.value.code == 0
    events = json.loads(audit.read_text())["security_events"]
    assert [event["type"] for event in events] == ["wifi_l2_detection_disabled"]
