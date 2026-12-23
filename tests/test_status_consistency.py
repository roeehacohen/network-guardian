"""Cross-check operator decisions, inventory and dashboard with real local storage."""

from __future__ import annotations

import pytest
from sqlalchemy import event

from core.action_manager import ActionManager
from integration.openclaw_adapter import OpenClawAdapter
from integration.unified_inventory import merge_device_inventory
from utils.storage import JSONStorage


def device(n, *, address=None, **fields):
    return {
        "device_ip": f"192.168.0.{address or n}",
        "hostname": f"device-{n}",
        "mac_address": f"02:00:00:00:00:{n:02x}",
        **fields,
    }


@pytest.fixture
def api(tmp_path, monkeypatch):
    monkeypatch.delenv("NETWORK_GUARDIAN_DB_URL", raising=False)
    config = tmp_path / "config.json"
    config.write_text("{}")
    manager = ActionManager(str(config))
    manager.endpoint_driver = None
    api = OpenClawAdapter(tmp_path, action_manager=manager)
    api.operator.now_fn = lambda: 10000
    return api


def test_hourly_refresh_is_visible_in_every_view(api):
    data = api.operator.alerts_storage
    data.write({"devices": [device(1)]})
    assert api.get_status()["summary"]["total_devices"] == 1

    def refresh(*args, **kwargs):
        report = {"devices": [device(1), device(2)]}
        data.write(report)
        return report, 0, 2

    api.operator.scan_runner = refresh
    api.operator.now_fn = lambda: 13601
    status = api.get_status()
    assert (
        status["summary"]["total_devices"] == status["inventory"]["total_devices"] == 2
    )
    assert len(status["devices"]) == len(status["endpoints"]) == 2


def test_stable_identity_separates_history_on_ip_reuse(api):
    data = api.operator.alerts_storage
    data.write({"devices": [device(1)]})
    original = api.get_status()["devices"][0]
    api.submit_scan(original)
    data.write({"devices": [device(1, address=2), device(2, address=1)]})
    status = api.get_status()
    by_ip = {e["ips"][0]: e for e in status["endpoints"]}
    assert by_ip["192.168.0.2"]["device_uid"] == original["device_uid"]
    assert by_ip["192.168.0.2"]["latest_job"]
    assert by_ip["192.168.0.1"]["latest_job"] is None
    assert [
        e["device_uid"] for e in status["events"] if e["event_type"] == "new_device"
    ] == [by_ip["192.168.0.1"]["device_uid"]]


def test_same_ip_different_macs_remain_distinct(api):
    api.operator.alerts_storage.write({"devices": [device(1), device(2, address=1)]})
    assert len({d["device_uid"] for d in api.list_devices()}) == 2


def test_empty_inventory_has_zero_score(api):
    api.operator.alerts_storage.write({"devices": []})
    assert api.get_status()["summary"]["overall_risk_score"] == 0


def test_empty_baseline_does_not_hide_first_arrival(api):
    api.operator.alerts_storage.write({"devices": []})
    assert not api.get_status()["events"]
    api.operator.alerts_storage.write({"devices": [device(1)]})
    assert [e["event_type"] for e in api.get_status()["events"]] == ["new_device"]


def test_timestamp_without_offset_cannot_crash_merge():
    rows = merge_device_inventory(
        backend_devices=[device(1, last_seen="2026-01-02T00:00:00Z")],
        router_clients=[device(1, last_seen="2026-01-01T00:00:00")],
        snapshot_is_stale=False,
    )
    assert rows[0]["last_seen"] == "2026-01-02T00:00:00Z"


def test_pending_decisions_use_complete_queue_and_constant_queries(api):
    api.operator.alerts_storage.write({"devices": [device(1, risk_level="CRITICAL")]})
    api.submit_scan(api.get_status()["devices"][0])
    for index in range(12):
        api.submit_scan({"device_uid": f"other-{index}"})
    queries = []
    event.listen(
        api.action_manager.job_store.engine,
        "before_cursor_execute",
        lambda conn, cursor, sql, *args: queries.append(sql),
    )
    status = api.get_status()
    assert status["operator"]["approval_count"] == 13
    assert len(status["pending_approvals"]) == 12
    assert not status["recommendations"]
    assert len(queries) == 2


def test_operator_receives_alerts_beyond_web_limit(api):
    api.operator.alerts_storage.write(
        {
            "devices": [device(n, risk_level="HIGH") for n in range(1, 21)],
            "threat_intelligence_alerts": [
                {"source_ip": "192.168.0.53", "evidence": "fixture"}
            ],
        }
    )
    status = api.get_status()
    assert len(status["alerts"]) == 20
    assert len(status["behavior_evidence"]["alerts"]) == 21
    assert any(e.get("alert_type") == "THREAT_INTEL_HIT" for e in status["events"])


def test_finished_job_not_renotified_after_cooldown(api):
    job = api.submit_scan({"device_uid": "one"})["job"]
    api.approve_job(job["job_id"])
    assert any(e["event_type"] == "action_result" for e in api.get_status()["events"])
    api.operator.now_fn = lambda: 10700
    assert not api.get_status()["events"]


def test_concurrent_hourly_checks_run_only_once(api):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    api.operator.run_hourly_cycle_if_due()
    api.operator.now_fn = lambda: 13601
    started, finish = Event(), Event()
    calls = []

    def refresh(*args, **kwargs):
        calls.append(1)
        started.set()
        finish.wait(3)
        return {}, 0, 0

    api.operator.scan_runner = refresh
    with ThreadPoolExecutor(2) as pool:
        first = pool.submit(api.operator.run_hourly_cycle_if_due)
        assert started.wait(2)
        try:
            api.operator.run_hourly_cycle_if_due()
        finally:
            finish.set()
        assert first.result()["success"] is True
    assert len(calls) == 1


def test_partial_state_is_recovered_without_spurious_refresh(api):
    api.operator.state_storage.write(
        {
            "event_cooldowns": None,
            "hourly_loop": [],
            "known_inventory_device_uids": None,
        }
    )
    api.operator.scan_runner = lambda *a, **kw: pytest.fail(
        "invalid state triggered scan"
    )
    api.operator.alerts_storage.write({"devices": [device(1)]})
    assert not api.get_status()["events"]


def test_status_does_not_lose_hourly_update_during_snapshot_read(api, monkeypatch):
    operator = api.operator
    operator.run_hourly_cycle_if_due()
    read = api.backend_adapter.load_snapshot_data

    def concurrent():
        operator.state_storage.write({"hourly_loop": {"last_run_ts": 9900}})
        return read()

    monkeypatch.setattr(api.backend_adapter, "load_snapshot_data", concurrent)
    operator.build_status(run_hourly_if_due=False)
    assert operator.state_storage.read()["hourly_loop"]["last_run_ts"] == 9900


def test_reused_ip_does_not_inherit_another_macs_name(api):
    JSONStorage(api.backend_adapter.audit_path).write(
        {
            "new_devices": [
                {
                    "ip": "192.168.0.1",
                    "mac": "02:00:00:00:00:08",
                    "name": "Previous phone",
                }
            ]
        }
    )
    api.operator.alerts_storage.write({"devices": [device(1, hostname="Unknown")]})
    assert api.list_devices()[0]["device_name"] != "Previous phone"


def test_provider_uid_reaches_dashboard(tmp_path):
    from integration.backend_adapter import BackendAdapter

    adapter = BackendAdapter(
        alerts_path=tmp_path / "alerts.json",
        audit_path=tmp_path / "audit.json",
        mock_data_path=tmp_path / "mock.json",
        router_client_provider=lambda: [device(1, uid="router-stable")],
    )
    [view] = adapter.load_snapshot().devices
    assert view.device_uid == "router-stable"


def test_inventory_preserves_positional_mac_argument():
    from integration.unified_inventory import UnifiedInventoryRecord

    record = UnifiedInventoryRecord({"192.168.0.1"}, "02:00:00:00:00:01")
    assert record.mac_address == "02:00:00:00:00:01"
    assert record.device_uid is None
