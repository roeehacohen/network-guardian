"""Check adapter compatibility and operator failure paths against offline snapshots."""

from __future__ import annotations

import pytest

from gui.runtime import build_adapter
from integration import openclaw_operator
from integration.openclaw_adapter import create_openclaw_adapter
from utils.storage import JSONStorage


@pytest.fixture
def api(tmp_path, monkeypatch):
    monkeypatch.delenv("NETWORK_GUARDIAN_DB_URL", raising=False)
    (tmp_path / "config.json").write_text("{}")
    adapter = create_openclaw_adapter(tmp_path)
    adapter.action_manager.endpoint_driver = None
    adapter.operator.now_fn = lambda: 10000
    monkeypatch.setattr(
        openclaw_operator, "run_snapshot_scan", lambda *a, **kw: ({}, 0, 0)
    )
    return adapter


def test_audit_name_follows_mac_after_ip_reassignment(tmp_path):
    adapter = build_adapter(tmp_path)
    JSONStorage(adapter.audit_path).write(
        {
            "new_devices": [
                None,
                {},
                {"ip": "192.168.1.1", "mac": "02:00:00:00:00:01", "name": "Old"},
                {"ip": "192.168.1.2", "mac": "02:00:00:00:00:02", "name": "Current"},
            ]
        }
    )
    JSONStorage(adapter.alerts_path).write(
        {
            "devices": [
                {"device_ip": "192.168.1.1", "mac_address": "02:00:00:00:00:02"},
            ]
        }
    )
    assert adapter.load_snapshot().devices[0].device_name == "Current"


def test_operator_recovers_from_invalid_saved_schedule(api):
    api.operator.state_storage.write({"hourly_loop": {"last_run_ts": "unknown"}})
    status = api.get_status()
    assert status["hourly_loop"]["next_run_at"]
    assert status["hourly_loop"]["success"] is None


def test_invalid_score_keeps_neighboring_devices_visible(api):
    api.operator.alerts_storage.write(
        {
            "devices": [
                {
                    "device_ip": "192.168.1.1",
                    "hostname": "desk",
                    "cves_found": [{"cvss_score": "N/A"}],
                },
                {"device_ip": "192.168.1.2", "hostname": "tablet"},
            ]
        }
    )
    assert {row["hostname"] for row in api.list_devices()} == {"desk", "tablet"}


@pytest.mark.parametrize(
    "provider",
    [
        lambda: {"error": "missing"},
        lambda: [None, {}, {"mac": "bad"}, {"ip": "not-an-address"}],
    ],
)
def test_unavailable_router_does_not_hide_snapshot(tmp_path, provider):
    adapter = build_adapter(tmp_path)
    adapter.router_client_provider = provider
    adapter.audit_path.write_text("[]")
    JSONStorage(adapter.alerts_path).write(
        {
            "generated_at": "unknown time",
            "devices": [
                {
                    "device_ip": "192.168.1.3",
                    "hostname": "desk",
                    "last_seen": "yesterday",
                }
            ],
        }
    )
    view = adapter.load_snapshot()
    assert view.age_seconds is None
    assert view.devices[0].last_seen_display == "yesterday"


def test_unreadable_inventory_sources_produce_empty_view(tmp_path):
    def unavailable():
        raise OSError("offline")

    adapter = build_adapter(tmp_path)
    adapter.router_client_provider = unavailable
    assert adapter.load_snapshot().age_seconds is None
    adapter.alerts_path.write_text("[]")
    adapter.mock_data_path.parent.mkdir()
    adapter.mock_data_path.write_text("null")
    view, raw = adapter.load_snapshot_data()
    assert raw == {}
    assert not view.devices
    assert view.summary.overall_risk_score == 0


@pytest.mark.parametrize(
    ("action", "payload"),
    [
        ("submit_scan", None),
        ("submit_remediation", []),
        ("submit_remediation", {}),
        ("submit_remediation", {"device_uid": "one", "parameters": 2}),
        ("get_job", "missing"),
        ("approve_job", "missing"),
    ],
)
def test_invalid_job_request_returns_failure_without_creating_jobs(
    api, action, payload
):
    result = getattr(api, action)(payload)
    assert result["success"] is False
    assert result["error_message"]
    assert not api.list_jobs()


def test_pending_and_historical_job_views_are_consistent(api):
    api.action_manager.job_store.create_job(
        device_uid="legacy",
        job_type="router_archive",
        requested_by="old",
        requires_approval=True,
    )
    job = api.submit_scan({"device_uid": "desk"})["job"]
    assert api.get_job(job["job_id"])["job"] == job
    assert api.list_jobs() == [job]
    first = api.get_status()
    assert first["operator"]["approval_count"] == 1
    assert [e["job_id"] for e in first["events"]] == [job["job_id"]]
    second = api.get_status()
    assert not second["events"]
    assert "waiting" in second["operator"]["summary"]


def test_failed_refresh_keeps_previous_inventory_and_records_error(api):
    def offline(*args, **kwargs):
        raise TimeoutError("offline")

    api.operator.scan_runner = offline
    api.operator.alerts_storage.write(
        {"devices": [{"device_ip": "192.168.1.3", "hostname": "desk"}]}
    )
    result = api.refresh_inventory()
    assert not result["success"]
    assert result["hourly_loop"]["error_message"] == "offline"
    assert "offline" in result["operator"]["last_hourly_summary"]
    assert result["inventory"]["devices"][0]["hostname"] == "desk"


@pytest.mark.parametrize(
    ("level", "summary", "priority"),
    [
        ("HIGH", "meaningful alert", "medium"),
        ("CRITICAL", "Critical findings", "high"),
    ],
)
def test_hourly_summary_and_recommendations_survive_event_cooldown(
    api, level, summary, priority
):
    api.operator.state_storage.path.write_text("[]")
    api.operator.alerts_storage.write(
        {
            "devices": [
                {"device_ip": "192.168.1.3", "hostname": "desk", "risk_level": level}
            ]
        }
    )
    refresh = api.refresh_inventory()
    assert summary in refresh["hourly_loop"]["summary"]
    status = api.get_status()
    assert status["recommendations"][0]["priority"] == priority
    assert "1 meaningful" in status["operator"]["summary"]
    assert api.list_alerts()[0]["title"] == "desk"
    assert api.list_devices()[0]["hostname"] == "desk"


@pytest.mark.parametrize(
    ("label", "note"),
    [
        ("denial of service", "unavailable"),
        ("authentication", "authentication"),
        ("generic", "Known vulnerability"),
    ],
)
def test_summary_preserves_existing_descriptions_and_display_notes(api, label, note):
    api.operator.alerts_storage.write(
        {
            "devices": [
                {
                    "device_ip": "192.168.1.5",
                    "hostname": "desk",
                    "cves_found": [{"description": label}],
                }
            ]
        }
    )
    row = api.get_status()["devices"][0]
    assert row["exposure_summary"] == label
    assert note in row["exposure_hint"]


def test_inventory_recovers_aliases_without_replacing_valid_observations(api):
    api.operator.alerts_storage.write(
        {
            "devices": [
                {
                    "device_ip": "192.168.1.5",
                    "name": "Desk",
                    "source_list": ["active_arp"],
                    "last_seen": "invalid",
                    "manufacturer": "(unknown)",
                    "device_type": "pc",
                },
                {
                    "device_ip": "192.168.1.5",
                    "ip_addresses": ["fd00::1", "fe80::1%en0"],
                    "mac_address": "02:00:00:00:00:05",
                    "name": "Desk laptop",
                    "manufacturer": "Acme",
                    "device_type": "Laptop",
                    "source_list": ["active_arp"],
                    "last_seen": "2026-02-03T12:00:00Z",
                },
                {"mac_address": "02:00:00:00:00:05", "last_seen": "older"},
                {"device_ip": "192.168.1.6", "name": "192.168.1.6"},
                {"device_ip": "invalid", "name": "missing"},
                {"device_ip": "0.0.0.0", "mac_address": "02:00:00:00:00:09"},
            ]
        }
    )
    [row] = api.operator.build_status()["inventory"]["devices"]
    assert row["ip_addresses"] == ["192.168.1.5", "fd00::1", "fe80::1"]
    assert row["mac_address"] == "02:00:00:00:00:05"
    assert row["device_name"] == "Desk laptop"
    assert row["manufacturer"] == "Acme"
    assert row["device_type"] == "Laptop"
    assert row["last_seen"] == "2026-02-03T12:00:00Z"


def test_router_only_identity_can_precede_ip_assignment(api):
    api.backend_adapter.router_client_provider = lambda: [
        {
            "mac": "02:00:00:00:00:01",
            "name": "New device",
        }
    ]
    [row] = api.list_devices()
    assert row["device_name"] == "New device"
    assert row["ip_addresses"] == []
    assert row["mac_address"] == "02:00:00:00:00:01"


def test_legacy_status_without_inventory_still_lists_devices_and_alerts(
    api, monkeypatch
):
    monkeypatch.setattr(
        api,
        "get_status",
        lambda **kwargs: {
            "inventory": None,
            "behavior_evidence": None,
            "devices": [{"device_uid": "one"}],
            "alerts": [{"title": "test"}],
        },
    )
    assert api.list_devices() == [{"device_uid": "one"}]
    assert api.list_alerts() == [{"title": "test"}]
