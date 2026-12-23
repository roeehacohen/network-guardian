"""Controller lifecycle checks with a real SQLite database and offline endpoint."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from threading import Event
from types import SimpleNamespace

import pytest

from core.action_manager import ActionManager
from core.device_tracker import DeviceProfile
from integration.openclaw_adapter import OpenClawAdapter


@pytest.fixture
def manager(tmp_path, monkeypatch):
    monkeypatch.delenv("NETWORK_GUARDIAN_DB_URL", raising=False)
    config = tmp_path / "config.json"
    config.write_text("{}")
    return ActionManager(str(config))


def test_repeat_returns_saved_result_and_preserves_approver(manager, tmp_path):
    calls = []
    manager.endpoint_driver = SimpleNamespace(
        trigger_scan=lambda p: calls.append(p.uid) or []
    )
    api = OpenClawAdapter(tmp_path, action_manager=manager)
    job_id = api.submit_scan({"device_uid": "alice"})["job"]["job_id"]
    first = api.approve_job(job_id, approved_by="one")
    second = api.approve_job(job_id, approved_by="two")
    assert calls == ["alice"]
    assert first == second
    assert second["job"]["approved_by"] == "one"


def test_two_controllers_only_one_can_run_job(manager):
    started, release = Event(), Event()
    calls = []

    def run(profile):
        calls.append(profile.uid)
        started.set()
        release.wait(3)
        return []

    other = ActionManager(str(manager.config_path))
    manager.endpoint_driver = other.endpoint_driver = SimpleNamespace(trigger_scan=run)
    job = manager.submit_endpoint_scan(
        DeviceProfile(uid="one"), requires_approval=False
    )
    with ThreadPoolExecutor(2) as pool:
        first = pool.submit(manager.execute_job, job.job_id)
        try:
            assert started.wait(2)
            assert not other.execute_job(job.job_id)
        finally:
            release.set()
        assert first.result()
    assert calls == ["one"]


def test_driver_exception_is_terminal_and_does_not_replay(manager):
    def unavailable(profile):
        raise TimeoutError("timeout")

    manager.endpoint_driver = SimpleNamespace(trigger_scan=unavailable)
    job = manager.submit_endpoint_scan(DeviceProfile(), requires_approval=False)
    assert not manager.execute_job(job.job_id)
    assert manager.get_job_status(job.job_id).status == "failed"
    assert manager.get_job_result(job.job_id).success is False
    manager.endpoint_driver = SimpleNamespace(trigger_scan=lambda p: [])
    assert not manager.execute_job(job.job_id)


def test_missing_driver_records_failure(manager):
    manager.endpoint_driver = None
    job = manager.submit_endpoint_scan(DeviceProfile(), requires_approval=False)
    assert not manager.execute_job(job.job_id)
    assert manager.get_job_result(job.job_id).error_message
    assert not manager.execute_job("unknown")


def test_concurrent_driver_errors_do_not_cross_jobs(manager):
    driver = manager.endpoint_driver
    driver.last_error_message = "client busy"

    def unrelated_request():
        driver.last_error_message = None

    with ThreadPoolExecutor(1) as pool:
        pool.submit(unrelated_request).result()
    assert driver.last_error_message == "client busy"


def test_duplicate_result_cannot_replace_completed_history(manager):
    manager.endpoint_driver = SimpleNamespace(trigger_scan=lambda p: [])
    job = manager.submit_endpoint_scan(DeviceProfile(), requires_approval=False)
    assert manager.execute_job(job.job_id)
    with pytest.raises(ValueError):
        manager.job_store.record_result(
            job_id=job.job_id, device_uid=job.device_uid, success=False
        )
    assert manager.get_job_results([job.job_id])[job.job_id].success


@pytest.mark.parametrize("status", ["pending", "running"])
def test_legacy_updates_cannot_reopen_finished_jobs(manager, status):
    manager.endpoint_driver = SimpleNamespace(trigger_scan=lambda p: [])
    job = manager.submit_endpoint_scan(DeviceProfile(), requires_approval=True)
    manager.job_store.approve(job.job_id, "first")
    assert manager.execute_job(job.job_id)
    saved = manager.job_store.update_job(
        job.job_id, status=status, approved_by="second"
    )
    assert saved.status == "completed"
    assert saved.approved_by == "first"


def test_legacy_updates_cannot_start_unapproved_jobs(manager):
    job = manager.submit_endpoint_scan(DeviceProfile(), requires_approval=True)
    saved = manager.job_store.update_job(job.job_id, status="running")
    assert saved.status == "pending"
